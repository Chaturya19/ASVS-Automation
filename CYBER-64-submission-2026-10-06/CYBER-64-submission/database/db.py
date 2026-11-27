"""
CYBER-64: Database Manager & Relational Persistence Engine
Software Modelling & DevOps Specialization

Production SQLite persistence with ACID transactions, WAL journaling,
parameterized queries, explicit connection lifecycle management, and
zero hardcoded demo data.
"""

import sqlite3
import json
from contextlib import contextmanager
from pathlib import Path
from typing import Dict, Any, Iterator, List, Optional
from datetime import datetime, timezone

from core.config import get_settings
from database.models import (
    TargetModel,
    VerificationRunModel,
    UserAccountModel,
    AuditEventModel
)
from verifier.contracts import VerificationResult
from verifier.evidence.vault import CanonicalEvidenceRecord


class DatabaseManager:
    """Manages database lifecycle, migrations, and transactional CRUD operations."""

    DEFAULT_DB_PATH = Path("cyber64.db")

    def __init__(self, db_path: Optional[Path] = None):
        self.db_path = Path(db_path) if db_path else get_settings().database_path
        self.init_db()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        """Opens a transactional connection; commits on success, closes always."""
        conn = sqlite3.connect(self.db_path, timeout=10.0)
        try:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys = ON;")
            conn.execute("PRAGMA busy_timeout = 10000;")
            conn.execute("PRAGMA synchronous = NORMAL;")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def init_db(self):
        """Initializes relational tables and schema indexes. Zero fake data inserted."""
        schema_sql = """
        CREATE TABLE IF NOT EXISTS targets (
            target_id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            target_type TEXT NOT NULL,
            base_url TEXT,
            workspace_path TEXT,
            created_at TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'ACTIVE'
        );

        CREATE TABLE IF NOT EXISTS verification_runs (
            run_id TEXT PRIMARY KEY,
            target_id TEXT NOT NULL,
            target_version TEXT NOT NULL,
            profile TEXT NOT NULL,
            idempotency_key TEXT UNIQUE NOT NULL,
            started_at TEXT NOT NULL,
            completed_at TEXT,
            status TEXT NOT NULL,
            decision TEXT,
            exit_code INTEGER,
            rationale TEXT,
            FOREIGN KEY (target_id) REFERENCES targets(target_id)
        );

        CREATE TABLE IF NOT EXISTS findings (
            finding_id TEXT PRIMARY KEY,
            run_id TEXT NOT NULL,
            asvs_id TEXT NOT NULL,
            test_id TEXT NOT NULL,
            capability TEXT NOT NULL,
            applicability TEXT NOT NULL,
            status TEXT NOT NULL,
            severity TEXT NOT NULL,
            confidence TEXT NOT NULL,
            policy_mandatory INTEGER NOT NULL,
            adapter_name TEXT NOT NULL,
            adapter_version TEXT NOT NULL,
            adapter_state TEXT NOT NULL,
            reason TEXT NOT NULL,
            expected_json TEXT NOT NULL,
            observed_json TEXT NOT NULL,
            evidence_id TEXT,
            duration_ms REAL NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY (run_id) REFERENCES verification_runs(run_id)
        );

        CREATE TABLE IF NOT EXISTS stored_evidence (
            evidence_id TEXT PRIMARY KEY,
            run_id TEXT NOT NULL,
            sequence_number INTEGER NOT NULL,
            asvs_id TEXT NOT NULL,
            content_hash TEXT NOT NULL,
            previous_evidence_hash TEXT NOT NULL,
            signature TEXT NOT NULL,
            key_id TEXT NOT NULL,
            record_json TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY (run_id) REFERENCES verification_runs(run_id)
        );

        CREATE TABLE IF NOT EXISTS user_accounts (
            user_id TEXT PRIMARY KEY,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            salt TEXT NOT NULL,
            role TEXT NOT NULL,
            is_active INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS audit_events (
            event_id TEXT PRIMARY KEY,
            timestamp TEXT NOT NULL,
            actor TEXT NOT NULL,
            action TEXT NOT NULL,
            details TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS auth_sessions (
            token_hash TEXT PRIMARY KEY,
            csrf_token TEXT NOT NULL,
            user_id TEXT NOT NULL,
            username TEXT NOT NULL,
            role TEXT NOT NULL,
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            revoked INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS login_attempts (
            attempt_id INTEGER PRIMARY KEY AUTOINCREMENT,
            identifier TEXT NOT NULL,
            attempted_at TEXT NOT NULL,
            success INTEGER NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_runs_target ON verification_runs(target_id);
        CREATE INDEX IF NOT EXISTS idx_findings_run ON findings(run_id);
        CREATE INDEX IF NOT EXISTS idx_evidence_run ON stored_evidence(run_id);
        CREATE INDEX IF NOT EXISTS idx_sessions_user ON auth_sessions(user_id);
        CREATE INDEX IF NOT EXISTS idx_sessions_expires ON auth_sessions(expires_at);
        CREATE INDEX IF NOT EXISTS idx_login_attempts_identifier ON login_attempts(identifier, attempted_at);
        """
        with self._connect() as conn:
            # WAL journaling: concurrent readers never block the writing verifier.
            conn.execute("PRAGMA journal_mode = WAL;")
            conn.executescript(schema_sql)
            self._apply_lightweight_migrations(conn)

    def _apply_lightweight_migrations(self, conn: sqlite3.Connection) -> None:
        """Additive column migrations for databases created by earlier releases."""
        existing_columns = {
            row["name"] for row in conn.execute("PRAGMA table_info(user_accounts)").fetchall()
        }
        if "password_iterations" not in existing_columns:
            conn.execute("ALTER TABLE user_accounts ADD COLUMN password_iterations INTEGER")
        if "last_login_at" not in existing_columns:
            conn.execute("ALTER TABLE user_accounts ADD COLUMN last_login_at TEXT")

    # Targets
    def register_target(self, target: TargetModel) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO targets
                (target_id, name, target_type, base_url, workspace_path, created_at, status)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (target.target_id, target.name, target.target_type, target.base_url,
                 target.workspace_path, target.created_at, target.status)
            )
            conn.commit()

    def get_target(self, target_id: str) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            cursor = conn.execute("SELECT * FROM targets WHERE target_id = ?", (target_id,))
            row = cursor.fetchone()
            return dict(row) if row else None

    def list_targets(self) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            cursor = conn.execute("SELECT * FROM targets ORDER BY created_at DESC")
            return [dict(r) for r in cursor.fetchall()]

    # Runs
    def create_verification_run(self, run: VerificationRunModel) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO verification_runs
                (run_id, target_id, target_version, profile, idempotency_key, started_at, status)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (run.run_id, run.target_id, run.target_version, run.profile,
                 run.idempotency_key, run.started_at, run.status)
            )
            conn.commit()

    def get_run_by_idempotency_key(self, idempotency_key: str) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            cursor = conn.execute(
                "SELECT * FROM verification_runs WHERE idempotency_key = ?",
                (idempotency_key,)
            )
            row = cursor.fetchone()
            return dict(row) if row else None

    def get_verification_run(self, run_id: str) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            cursor = conn.execute("SELECT * FROM verification_runs WHERE run_id = ?", (run_id,))
            row = cursor.fetchone()
            return dict(row) if row else None

    def list_verification_runs(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            cursor = conn.execute("SELECT * FROM verification_runs ORDER BY started_at DESC LIMIT ?", (limit,))
            return [dict(r) for r in cursor.fetchall()]

    def update_verification_run(
        self,
        run_id: str,
        status: str,
        decision: Optional[str] = None,
        exit_code: Optional[int] = None,
        rationale: Optional[str] = None
    ) -> None:
        completed_at = datetime.now(timezone.utc).isoformat() if status in ("COMPLETED", "FAILED") else None
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE verification_runs
                SET status = ?, decision = ?, exit_code = ?, rationale = ?, completed_at = COALESCE(?, completed_at)
                WHERE run_id = ?
                """,
                (status, decision, exit_code, rationale, completed_at, run_id)
            )
            conn.commit()

    # Findings
    def save_finding(self, result: VerificationResult, evidence_id: Optional[str] = None) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO findings (
                    finding_id, run_id, asvs_id, test_id, capability, applicability,
                    status, severity, confidence, policy_mandatory, adapter_name,
                    adapter_version, adapter_state, reason, expected_json, observed_json,
                    evidence_id, duration_ms, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    result.verification_id,
                    result.run_id,
                    result.asvs_id,
                    result.test_id,
                    result.capability.value if hasattr(result.capability, "value") else str(result.capability),
                    result.applicability.value if hasattr(result.applicability, "value") else str(result.applicability),
                    result.status.value if hasattr(result.status, "value") else str(result.status),
                    result.severity.value if hasattr(result.severity, "value") else str(result.severity),
                    result.confidence,
                    1 if result.policy_mandatory else 0,
                    result.adapter_name,
                    result.adapter_version,
                    result.adapter_state.value if hasattr(result.adapter_state, "value") else str(result.adapter_state),
                    result.reason,
                    json.dumps(result.expected_behavior),
                    json.dumps(result.observed_behavior),
                    evidence_id,
                    result.duration_ms,
                    result.timestamp
                )
            )
            conn.commit()

    def list_findings_for_run(self, run_id: str) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            cursor = conn.execute("SELECT * FROM findings WHERE run_id = ? ORDER BY created_at ASC", (run_id,))
            return [dict(r) for r in cursor.fetchall()]

    # Evidence
    def save_evidence_record(self, record: CanonicalEvidenceRecord) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO stored_evidence (
                    evidence_id, run_id, sequence_number, asvs_id, content_hash,
                    previous_evidence_hash, signature, key_id, record_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.evidence_id,
                    record.run_id,
                    record.sequence_number,
                    record.asvs_id,
                    record.content_hash,
                    record.previous_evidence_hash,
                    record.signature,
                    record.key_id,
                    json.dumps(record.to_dict()),
                    record.timestamp
                )
            )
            conn.commit()

    def list_evidence_for_run(self, run_id: str) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            cursor = conn.execute("SELECT * FROM stored_evidence WHERE run_id = ? ORDER BY sequence_number ASC", (run_id,))
            rows = cursor.fetchall()
            return [json.loads(r["record_json"]) for r in rows]

    # Users
    def create_user(self, user: UserAccountModel) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO user_accounts
                (user_id, username, password_hash, salt, role, is_active, created_at,
                 password_iterations, last_login_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (user.user_id, user.username, user.password_hash, user.salt,
                 user.role, 1 if user.is_active else 0, user.created_at,
                 user.password_iterations, user.last_login_at)
            )
            conn.commit()

    def get_user(self, username: str) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            cursor = conn.execute("SELECT * FROM user_accounts WHERE username = ?", (username,))
            row = cursor.fetchone()
            return dict(row) if row else None

    def record_user_login(self, username: str) -> None:
        """Stamps the successful authentication time for a user account."""
        with self._connect() as conn:
            conn.execute(
                "UPDATE user_accounts SET last_login_at = ? WHERE username = ?",
                (datetime.now(timezone.utc).isoformat(), username)
            )

    def count_users(self) -> int:
        with self._connect() as conn:
            cursor = conn.execute("SELECT COUNT(*) as cnt FROM user_accounts")
            row = cursor.fetchone()
            return row["cnt"] if row else 0

    def get_latest_run(self) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            cursor = conn.execute("SELECT * FROM verification_runs ORDER BY started_at DESC LIMIT 1")
            row = cursor.fetchone()
            return dict(row) if row else None

    # Audit Events
    def log_audit_event(self, event: AuditEventModel) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO audit_events (event_id, timestamp, actor, action, details) VALUES (?, ?, ?, ?, ?)",
                (event.event_id, event.timestamp, event.actor, event.action, event.details)
            )
            conn.commit()

    def _audit_filter_sql(
        self,
        action: Optional[str] = None,
        actor: Optional[str] = None,
        since: Optional[str] = None,
        until: Optional[str] = None,
    ) -> (str, List[Any]):
        clauses: List[str] = []
        params: List[Any] = []
        if action:
            clauses.append("action = ?")
            params.append(action)
        if actor:
            clauses.append("actor = ?")
            params.append(actor)
        if since:
            clauses.append("timestamp >= ?")
            params.append(since)
        if until:
            clauses.append("timestamp <= ?")
            params.append(until)
        where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        return where, params

    def list_audit_events(
        self,
        limit: int = 100,
        offset: int = 0,
        action: Optional[str] = None,
        actor: Optional[str] = None,
        since: Optional[str] = None,
        until: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Filtered, paged audit trail read (newest first)."""
        where, params = self._audit_filter_sql(action, actor, since, until)
        with self._connect() as conn:
            cursor = conn.execute(
                f"SELECT * FROM audit_events{where} ORDER BY timestamp DESC, event_id DESC LIMIT ? OFFSET ?",
                (*params, limit, offset),
            )
            return [dict(r) for r in cursor.fetchall()]

    def count_audit_events(
        self,
        action: Optional[str] = None,
        actor: Optional[str] = None,
        since: Optional[str] = None,
        until: Optional[str] = None,
    ) -> int:
        where, params = self._audit_filter_sql(action, actor, since, until)
        with self._connect() as conn:
            cursor = conn.execute(f"SELECT COUNT(*) AS cnt FROM audit_events{where}", tuple(params))
            row = cursor.fetchone()
            return row["cnt"] if row else 0

    def list_distinct_audit_actions(self) -> List[str]:
        with self._connect() as conn:
            cursor = conn.execute("SELECT DISTINCT action FROM audit_events ORDER BY action ASC")
            return [r["action"] for r in cursor.fetchall()]

    # Alert feeds (SIEM export)
    def list_alert_findings(
        self,
        statuses: tuple = ("FAIL", "ERROR", "HOLD"),
        limit: int = 200,
    ) -> List[Dict[str, Any]]:
        """Findings whose verification status constitutes a security alert."""
        placeholders = ",".join("?" for _ in statuses)
        with self._connect() as conn:
            cursor = conn.execute(
                f"""
                SELECT * FROM findings
                WHERE status IN ({placeholders})
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (*statuses, limit),
            )
            return [dict(r) for r in cursor.fetchall()]

    # Authentication Sessions (DB-backed; survive restarts and span workers)
    def create_auth_session(
        self,
        token_hash: str,
        csrf_token: str,
        user_id: str,
        username: str,
        role: str,
        expires_at: str
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO auth_sessions
                (token_hash, csrf_token, user_id, username, role, created_at, expires_at, revoked)
                VALUES (?, ?, ?, ?, ?, ?, ?, 0)
                """,
                (token_hash, csrf_token, user_id, username, role,
                 datetime.now(timezone.utc).isoformat(), expires_at)
            )

    def get_auth_session(self, token_hash: str) -> Optional[Dict[str, Any]]:
        """Returns the session record for an active (non-revoked, unexpired) token."""
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            cursor = conn.execute(
                """
                SELECT token_hash, csrf_token, user_id, username, role, created_at, expires_at
                FROM auth_sessions
                WHERE token_hash = ?
                  AND revoked = 0
                  AND expires_at > ?
                """,
                (token_hash, now)
            )
            row = cursor.fetchone()
            return dict(row) if row else None

    def revoke_auth_session(self, token_hash: str) -> bool:
        with self._connect() as conn:
            cursor = conn.execute(
                "UPDATE auth_sessions SET revoked = 1 WHERE token_hash = ? AND revoked = 0",
                (token_hash,)
            )
            return cursor.rowcount > 0

    def delete_expired_auth_sessions(self) -> int:
        """Housekeeping: drops revoked and expired session rows."""
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            cursor = conn.execute(
                "DELETE FROM auth_sessions WHERE revoked = 1 OR expires_at <= ?",
                (now,)
            )
            return cursor.rowcount

    # Login throttling & lockout tracking
    def record_login_attempt(self, identifier: str, success: bool) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO login_attempts (identifier, attempted_at, success) VALUES (?, ?, ?)",
                (identifier, datetime.now(timezone.utc).isoformat(), 1 if success else 0)
            )

    def count_recent_failed_attempts(self, identifier: str, window_seconds: int) -> int:
        cutoff = datetime.now(timezone.utc).timestamp() - window_seconds
        cutoff_iso = datetime.fromtimestamp(cutoff, tz=timezone.utc).isoformat()
        with self._connect() as conn:
            cursor = conn.execute(
                """
                SELECT COUNT(*) AS cnt FROM login_attempts
                WHERE identifier = ? AND success = 0 AND attempted_at >= ?
                """,
                (identifier, cutoff_iso)
            )
            row = cursor.fetchone()
            return row["cnt"] if row else 0

    def latest_failed_attempt_at(self, identifier: str) -> Optional[str]:
        with self._connect() as conn:
            cursor = conn.execute(
                """
                SELECT MAX(attempted_at) AS latest FROM login_attempts
                WHERE identifier = ? AND success = 0
                """,
                (identifier,)
            )
            row = cursor.fetchone()
            return row["latest"] if row and row["latest"] else None

    def prune_login_attempts(self, retention_seconds: int) -> int:
        """Housekeeping: deletes stale attempt rows outside the retention window."""
        cutoff = datetime.now(timezone.utc).timestamp() - retention_seconds
        cutoff_iso = datetime.fromtimestamp(cutoff, tz=timezone.utc).isoformat()
        with self._connect() as conn:
            cursor = conn.execute(
                "DELETE FROM login_attempts WHERE attempted_at < ?", (cutoff_iso,)
            )
            return cursor.rowcount

