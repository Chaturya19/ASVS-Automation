# CYBER-64 Production Readiness Runbook

Operational guide for running the CYBER-64 platform as a production service.
Covers configuration, first-run bootstrap, TLS, keys, backups, monitoring,
incident response, and the verification checklist.

---

## 1. Runtime topology

| Component | Purpose | Default port |
| :--- | :--- | :--- |
| `mission-control` (`backend.app`) | Dashboard, REST API, auth, gate orchestration | 8000 |
| `target-workload` (`app.main`) | The microservice under verification (SUT) | 8001 (embedded) / 8000 (container service) |

Both roles run from the same image; the role is selected by the container
command. State lives in four places: the SQLite database, the evidence vault
(`evidence/`), recovery checkpoints (`recovery/checkpoints/`), and reports
(`reports/`). All four must be on persistent storage in production.

---

## 2. Environment variable reference

All variables are read by `core/config.py` (prefix `CYBER64_`). See
`.env.example` for the commented template. Key production values:

| Variable | Production default | Notes |
| :--- | :--- | :--- |
| `CYBER64_ENV` | `development` | Set to `production` to engage the fail-closed profile. |
| `CYBER64_HOST` / `CYBER64_PORT` | `127.0.0.1` / `8000` | Use `0.0.0.0` in containers. |
| `CYBER64_TARGET_URL` | `http://127.0.0.1:8001` | URL of the microservice under verification. |
| `CYBER64_DATABASE_PATH` | `./cyber64.db` | Point at a persistent volume (`/app/data/cyber64.db` in containers). |
| `CYBER64_EVIDENCE_DIR` / `CYBER64_CHECKPOINTS_DIR` / `CYBER64_REPORTS_DIR` | `./evidence`, `./recovery/checkpoints`, `./reports` | Persistent volumes. |
| `CYBER64_SIGNING_KEY` | unset (ephemeral) | 64 hex chars (32-byte Ed25519 seed). **Required** for verifiable evidence across restarts; startup fails fast if malformed. |
| `CYBER64_CSRF_ENABLED` | `true` in production | Double-submit enforcement for cookie mutations. |
| `CYBER64_COOKIE_SECURE` | `true` in production | Requires HTTPS; set `false` only for local HTTP evaluation. |
| `CYBER64_ENABLE_API_DOCS` | `false` in production | `/docs` and `/openapi.json` gating. |
| `CYBER64_ALLOW_SELF_REGISTRATION` | `false` in production | Non-privileged self-service registration. |
| `CYBER64_LOGIN_RATE_LIMIT_ENABLED` / `CYBER64_LOGIN_MAX_ATTEMPTS` / `CYBER64_LOGIN_WINDOW_SECONDS` / `CYBER64_LOGIN_LOCKOUT_SECONDS` | `true` / 10 / 300 / 900 | Per-IP+username lockout. |
| `CYBER64_TRUST_PROXY_HEADERS` | `false` | Honor `X-Forwarded-For`/`X-Forwarded-Proto`; only behind a trusted proxy. Must not be enabled while `CYBER64_COOKIE_SECURE=false` in production. |
| `CYBER64_LOG_FORMAT` / `CYBER64_LOG_LEVEL` | `json` / `INFO` | Structured logs for shipping. |
| `CYBER64_PBKDF2_ITERATIONS` | 600,000 | Per-record agility; raise over time. |
| `CYBER64_SESSION_TTL_HOURS` | 8 | Session lifetime. |

Environment variables always take precedence over the optional `.env` file.

---

## 3. First-run bootstrap

The **first registered account automatically becomes ADMIN** — this is the only
bootstrap path, and it is not affected by self-registration settings.

1. Start the service (see §4/§8) and open `http://<host>:8000/`.
2. The login screen detects zero users and shows the setup banner with the
   register tab pre-selected (role is forced to ADMIN).
3. Choose a username (`[a-zA-Z0-9._-]{3,64}`) and a password of at least 12
   characters in production (weak/common passwords are rejected).
4. Subsequent accounts: DEVELOPER and AUDITOR can self-register only if
   `CYBER64_ALLOW_SELF_REGISTRATION=true`; ADMIN accounts can only be created
   by an already-authenticated admin.

---

## 4. Docker Compose (production parity)

```bash
# Optional but recommended: persistent evidence-signing key
export CYBER64_SIGNING_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"

docker compose up --build --wait
```

The compose stack runs mission-control with the production profile behind
local HTTP (`CYBER64_COOKIE_SECURE=false` is set explicitly for this reason),
health-gated on the target workload. Named volumes persist database, evidence,
and checkpoints. **Before exposing beyond localhost:** put a TLS-terminating
proxy in front, set `CYBER64_COOKIE_SECURE=true` and
`CYBER64_TRUST_PROXY_HEADERS=true`.

---

## 5. TLS & reverse proxy

Terminate TLS at your ingress/proxy and forward to the app on plain HTTP.

* Set `CYBER64_COOKIE_SECURE=true` and `CYBER64_TRUST_PROXY_HEADERS=true`
  (validated combination; the app refuses the contradictory pair in production).
* HSTS (`Strict-Transport-Security`) is emitted automatically once the request
  is seen as HTTPS.
* Session cookies are `HttpOnly`, `SameSite=Lax`, and `Secure` in production.
* CSRF: the dashboard automatically attaches `X-CSRF-Token` to mutating
  requests. Bearer-token clients (CLI/CI) are exempt by design.

---

## 6. Key management

* **Generate once** (Ed25519 seed, hex): `python -c "import secrets; print(secrets.token_hex(32))"`.
* Store in your secret manager. In Kubernetes, replace the placeholder in
  `k8s/02-secrets.yaml` or create the secret out-of-band:
  ```bash
  kubectl -n security-verification create secret generic asvs-verifier-secrets \
    --from-literal=CYBER64_SIGNING_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"
  ```
* Without a key, signatures use an ephemeral key: evidence cannot be verified
  across restarts (a warning is emitted at startup; readiness reports
  `signing_key: ephemeral`).
* **Rotation:** old anchors remain verifiable with the old public key — archive
  the previous key's public component alongside the evidence vault whenever you
  rotate.

---

## 7. Backups & restore

Back up all four state stores on a schedule (the DB is WAL mode — copy
`.db`, `.db-wal`, `.db-shm`, or run `sqlite3 cyber64.db ".backup backup.db"`):

| Store | What it holds | Restore impact |
| :--- | :--- | :--- |
| `cyber64.db` | Users, sessions, findings, runs, audit events | Auth and history loss |
| `evidence/*.json` + `root_anchors.jsonl` | Signed evidence chain and anchors | Audit trail loss |
| `recovery/checkpoints/` | Interrupted-run checkpoints | Loses crash-recovery replay |
| `reports/` | Generated reports | Regenerable from evidence |

Restore = stop service, copy files back, start service, verify with
`GET /ready` and the Evidence tab integrity status.

---

## 8. Kubernetes

```bash
kubectl apply -k k8s/
```

* `01-configmaps.yaml` carries the production configuration; edit before
  applying if you change ports/targets.
* `02-secrets.yaml` contains only a placeholder — deployment fails fast until a
  real `CYBER64_SIGNING_KEY` is provided (intentional fail-closed behavior).
* The mission-control Deployment mounts PVCs for `/app/data`, `/app/evidence`,
  and `/app/recovery/checkpoints`; `/app/reports` uses an emptyDir.
* Probes: liveness `GET /health`, readiness `GET /ready` (checks DB + evidence
  store). Pod runs as UID/GID 10001 with dropped capabilities and a
  RuntimeDefault seccomp profile.
* The NetworkPolicy allows intra-namespace traffic, DNS, and egress 80/443 with
  cloud-metadata and RFC1918 ranges excluded.
* The Service is NodePort `30080` by default — front it with an Ingress for TLS.

---

## 9. Monitoring & observability

* **Liveness:** `GET /health` → `{"status": "ok"}`.
* **Readiness:** `GET /ready` → 200 with `checks.database`, `checks.evidence_store`,
  `checks.signing_key`; 503 when degraded (remove from load balancer).
* **Metrics:** `GET /metrics` (Prometheus text format). Key series:
  `cyber64_http_requests_total{status_class}`, `cyber64_http_request_duration_seconds`,
  `cyber64_http_requests_in_flight`, `cyber64_login_failures_total`,
  `cyber64_login_lockouts_total`, `cyber64_csrf_rejections_total`,
  `cyber64_verification_runs_total{decision}`, `cyber64_evidence_records_total`.

  Suggested alerts: sustained `login_failures_total` growth (credential
  stuffing), any `csrf_rejections_total` increase (possible CSRF attempt or a
  stale dashboard tab), `/ready` non-200 for >2 minutes, and `/health` failures
  at the orchestrator level.
* **Logs:** JSON in production with `ts`, `level`, `logger`, `message`,
  `request_id`, `method`, `path`, `status_code`, `duration_ms`, `client_ip`.
  `X-Request-ID` is returned on every response and echoed into logs — use it to
  correlate client reports with server events.

---

## 10. CI/CD

`.github/workflows/ci.yml` gates every push/PR on:

1. `ruff check .` (static analysis, zero-warning policy).
2. `pytest -v --cov=. --cov-report=term-missing --cov-report=xml` (160 tests).
3. `python run.py --pipeline` — the release gate itself; exit codes
   `0=ALLOW, 1=BLOCK, 2=HOLD, 3=ERROR` (fail-closed).
4. Artifacts: evidence records and coverage report.

---

## 11. Incident response

| Scenario | Action |
| :--- | :--- |
| Suspected credential compromise | Log in as admin, create a replacement account, then revoke the affected sessions (sessions are database rows in `auth_sessions`; set `revoked=1` via the API logout or SQL), rotate the password. |
| Leaked evidence-signing key | Generate a new `CYBER64_SIGNING_KEY`, restart, re-sign future runs; archive the old public key with historical evidence; treat evidence signed after the compromise window as untrusted. |
| CSRF rejection spikes | Check for stale dashboard tabs (token rotation on re-login) or active CSRF attempts in access logs (`cyber64_csrf_rejections_total`). |
| Lockout false positives | Inspect `login_attempts` rows for the identifier (format `ip\|username`); the window and lockout are configurable via `CYBER64_LOGIN_*`. |
| Degraded readiness | Check `GET /ready` details: `database` error ⇒ disk/permissions on `CYBER64_DATABASE_PATH`; `evidence_store` error ⇒ volume permissions on `CYBER64_EVIDENCE_DIR`. |

---

## 12. Verification checklist (pre-release)

```bash
python -m ruff check .          # static analysis
python -m pytest -q             # 160 tests
python run.py --pipeline        # gate run; check exit code
docker build -t cyber64:local . # image builds
docker compose up --build --wait  # stack healthy end-to-end
```

Then smoke-test in a browser: bootstrap admin → login → run a verification →
confirm dashboard decisions, evidence integrity status, and sign-out (POST
`/logout` revokes the session server-side).

---

## 13. Known limitations

* Local root-anchor log is not an external trust boundary (see
  `docs/THREAT_MODEL.md`); it does not by itself prevent rollback if an
  attacker can replace ledger and anchor together.
* Single-node SQLite: for horizontally scaled deployments, migrate to a
  server-grade database before running multiple mission-control replicas.
* The ASVS catalog shipped here is a 33-entry subset, not the full standard.
