# Architecture & Software Modelling Specification

**Project Title:** Automating Application Security Verification Against a Graded Standard  
**Dominant Specialization:** Software Modelling & DevOps  
**Security Standard:** OWASP Application Security Verification Standard (ASVS) v5.0.0 Graded System  
**Version:** 1.0  

---

## 1. System Overview and Modelling Principles

In traditional software release workflows, security verification is conducted as an isolated, manual activity immediately prior to release. Once the software is deployed, code modifications, container configuration updates, and dependency patches cause immediate **security and requirement drift**. Furthermore, automated tools frequently treat unverified or timed-out checks as implicit passes, creating a catastrophic false sense of security.

This system models and implements an **automated, continuous application security verification architecture** that:
1. Maps requirements to test harnesses and cryptographic evidence records bidirectionally.
2. Integrates security checks into every CI/CD commit to detect drift continuously.
3. Implements an explicit **5-State Decision Model** (`PASS`, `FAIL`, `UNVERIFIABLE`, `ERROR`, `HOLD`) where an unverified control **never** defaults to `PASS`.
4. Guarantees durable state preservation and crash recovery via atomic write-ahead checkpointing.

---

## 2. UML Component Architecture

```mermaid
graph TD
    subgraph ClientLayer["DevOps Pipeline & Client Interface"]
        CI["CI/CD Runner (ci/pipeline.py)"]
        Dashboard["Web Mission Control UI (FastAPI + Tailwind)"]
    end

    subgraph TargetApp["Target Workload (app/main.py)"]
        Gateway["REST API Gateway"]
        AuthModule["Token Auth & RBAC (REQ-AUTH-001..003, REQ-AC-001)"]
        HeadersMiddleware["Security Headers (REQ-CONF-002)"]
        StorageEngine["Path Traversal Guard (REQ-AC-002)"]
        InputSanitizer["Schema & SQLi Validator (REQ-INP-001)"]
    end

    subgraph VerifierEngine["Security Verifier Engine (verifier/)"]
        Registry["Requirement Registry (requirements.json)"]
        Traceability["Traceability Engine (NT-3 Guard)"]
        StaticAnalyzer["Static Analyzer (AST & Secret Scan)"]
        DynamicAnalyzer["Dynamic Analyzer (API Boundary Probes)"]
        Oracle["Independent Expected-Result Oracle"]
        O4Engine["O4 5-State Decision Engine"]
        CheckpointMgr["Durable Checkpoint Manager & WAL"]
        Reconciler["Crash Recovery & Replay Reconciler"]
    end

    subgraph StorageObservability["Evidence & Observability"]
        Vault[("Cryptographic Evidence Vault (SHA-256)")]
        Checkpoints[("Durable Checkpoint Store (JSON/WAL)")]
    end

    CI --> VerifierEngine
    Dashboard --> VerifierEngine
    VerifierEngine --> StaticAnalyzer
    VerifierEngine --> DynamicAnalyzer
    DynamicAnalyzer --> Gateway
    Gateway --> AuthModule
    Gateway --> HeadersMiddleware
    Gateway --> StorageEngine
    Gateway --> InputSanitizer

    StaticAnalyzer --> O4Engine
    DynamicAnalyzer --> O4Engine
    Oracle -.->|Independent Ground-Truth| O4Engine
    Registry --> Traceability
    Traceability --> O4Engine
    O4Engine --> Vault
    O4Engine --> CheckpointMgr
    CheckpointMgr --> Checkpoints
    Reconciler --> Checkpoints
```

---

## 3. Sequence Diagram: Continuous Delivery Verification & Gated Deployment

```mermaid
sequenceDiagram
    autonumber
    actor Dev as Developer / Committer
    participant CI as CI/CD Pipeline
    participant Verifier as Verifier Orchestrator
    participant App as Target Microservice
    participant Oracle as Independent Oracle
    participant Engine as O4 Decision Engine
    participant Vault as Evidence Vault

    Dev->>CI: Push Commit (e.g. Git PR or merge)
    CI->>Verifier: Trigger Full Verification Run
    Verifier->>App: Execute Dynamic Security Probes
    App-->>Verifier: Return Runtime HTTP Responses
    Verifier->>Oracle: Validate Observed against Ground Truth
    Oracle-->>Verifier: Return Oracle Verdict
    Verifier->>Engine: Synthesize 5-State Results
    Note over Engine: Critical O4 Policy:<br/>Unverifiable checks => HOLD<br/>(Never default to PASS!)
    Engine->>Vault: Write SHA-256 Signed Evidence Record
    Engine-->>CI: Emit Gate Decision (PASS / HOLD / BLOCK)
    alt Gate Decision == PASS
        CI->>Dev: Promote Build & Deploy to Kubernetes
    else Gate Decision == HOLD
        CI->>Dev: Halt Deployment: Requires Manual Compliance Sign-off
    else Gate Decision == BLOCK
        CI->>Dev: Block Deployment: Security Violations Detected
    end
```

---

## 4. UML Class Diagram

```mermaid
classDiagram
    class VerificationStatus {
        <<enumeration>>
        PASS
        FAIL
        UNVERIFIABLE
        ERROR
        HOLD
    }

    class Requirement {
        +str requirement_id
        +str category
        +str asvs_level
        +str title
        +str description
        +VerificationType verification_type
        +bool automatable
        +Severity severity
        +str test_id
        +str oracle_id
        +to_dict()
    }

    class VerificationFinding {
        +str finding_id
        +str run_id
        +str requirement_id
        +str test_id
        +VerificationStatus status
        +str reason
        +Any expected_result
        +Any observed_result
        +str evidence_hash
        +compute_evidence_hash()
    }

    class RequirementRegistry {
        +Dict~str, Requirement~ requirements
        +get(requirement_id)
        +get_automatable()
        +get_automatable_ratio()
    }

    class TraceabilityEngine {
        +RequirementRegistry registry
        +validate_traceability(finding)
        +enforce_traceability(finding)
    }

    class IndependentVerificationOracle {
        +judge_finding(finding)
    }

    class VerificationOrchestrator {
        +RequirementRegistry registry
        +TraceabilityEngine traceability
        +StaticSecurityAnalyzer static_analyzer
        +DynamicSecurityAnalyzer dynamic_analyzer
        +IndependentVerificationOracle oracle
        +run_full_verification()
    }

    RequirementRegistry o-- Requirement
    TraceabilityEngine --> RequirementRegistry
    VerificationOrchestrator --> TraceabilityEngine
    VerificationOrchestrator --> RequirementRegistry
    VerificationOrchestrator --> IndependentVerificationOracle
    VerificationFinding --> VerificationStatus
```

---

## 5. Deployment Topology (Docker / Local Kubernetes)

```mermaid
graph LR
    subgraph Host["Host Machine / Docker Engine"]
        subgraph Net["Bridge Network: appsec-net"]
            TargetContainer["Container: target-workload:1.0.0<br/>Port: 8000"]
            DashboardContainer["Container: mission-control:1.0.0<br/>Port: 8000"]
        end
        VolEvidence[("Volume: ./evidence")]
        VolCheckpoints[("Volume: ./recovery/checkpoints")]
    end

    DashboardContainer --> TargetContainer
    DashboardContainer --> VolEvidence
    DashboardContainer --> VolCheckpoints
```

---

## 6. The 5-State Contract & Quality Gate Rules

| State | Definition | Gate Action | Rationale |
| :--- | :--- | :--- | :--- |
| **`PASS`** | Control checked and assertions match Oracle. | Proceed | Validated compliance with ASVS standard. |
| **`FAIL`** | Vulnerability detected or assertion failed. | **BLOCK** | Security vulnerability must not reach production. |
| **`UNVERIFIABLE`** | Interface unavailable, manual audit required, or unsupported. | **HOLD** | **Critical rule:** Never default to PASS. Manual audit mandatory. |
| **`HOLD`** | Untraceable finding or ambiguous authorization state. | **HOLD** | Fulfills NT-3: Untraceable findings halted for review. |
| **`ERROR`** | Verifier defect or infrastructure outage. | **BLOCK** | Verifier crash must never be mistaken for application compliance. |
