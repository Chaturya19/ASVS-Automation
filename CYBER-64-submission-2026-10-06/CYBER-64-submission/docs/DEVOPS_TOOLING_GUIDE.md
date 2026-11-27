# DevOps Tooling Architecture & Setup Guide

**Project:** Automating Application Security Verification Against a Graded Standard (OWASP ASVS v5.0.0)  
**Specialization:** Software Modelling & DevOps  
**Integrated Tooling:** Git • GitHub • Docker • Docker Compose • Kubernetes (`kubectl` / Kustomize)

---

## 1. Tooling Architecture & Continuous Delivery Workflow

The project seamlessly integrates across modern DevOps tools to ensure that security verification is **continuous, reproducible, and automated at every stage of the delivery lifecycle**:

```mermaid
graph TD
    subgraph LocalDev["1. Local Developer Workflow (Git & Hooks)"]
        Dev["Developer edits code / config"]
        GitCommit["git commit -m 'feat: ...'"]
        PreCommit[".githooks/pre-commit Hook"]
        DevEngine["Local Verification Pipeline (run.py --pipeline)"]
        
        Dev --> GitCommit
        GitCommit --> PreCommit
        PreCommit --> DevEngine
        DevEngine -->|PASS / HOLD| AllowCommit["Commit Accepted into Git History"]
        DevEngine -->|FAIL / BLOCK| RejectCommit["Commit Aborted! (Violations Caught)"]
    end

    subgraph GitHubWorkflow["2. Remote CI/CD Automation (GitHub & Actions)"]
        GitPush["git push origin main"]
        GHActions[".github/workflows/ci.yml"]
        PytestJob["Job 1: Run 25 Test Suites (pytest -v)"]
        GatedJob["Job 2: Execute CI/CD Verification Runner"]
        EvidenceArchive["Job 3: Upload SHA-256 Evidence Artifacts"]

        AllowCommit --> GitPush
        GitPush --> GHActions
        GHActions --> PytestJob
        PytestJob --> GatedJob
        GatedJob --> EvidenceArchive
    end

    subgraph Containerization["3. Container Packaging (Docker & Docker Compose)"]
        DockerBuild["Multi-Stage Dockerfile"]
        ComposeUp["docker-compose up --build"]
        TargetContainer["Container: appsec-target-workload (Port 8001)"]
        ControlContainer["Container: appsec-mission-control (Port 8000)"]
        VolMount[("Volumes: ./evidence & ./checkpoints")]

        EvidenceArchive --> DockerBuild
        DockerBuild --> ComposeUp
        ComposeUp --> TargetContainer
        ComposeUp --> ControlContainer
        ControlContainer --> VolMount
    end

    subgraph KubernetesCluster["4. Orchestration & Resilience (Kubernetes)"]
        K8sApply["kubectl apply -k k8s/"]
        K8sNS["Namespace: security-verification"]
        K8sTarget["Deployment: target-workload"]
        K8sControl["Deployment: mission-control-verifier"]
        K8sPVC[("PVC: asvs-evidence-pvc & asvs-checkpoints-pvc")]
        K8sNetPol["NetworkPolicy: Zero-Trust Network Isolation"]

        ComposeUp --> K8sApply
        K8sApply --> K8sNS
        K8sNS --> K8sTarget
        K8sNS --> K8sControl
        K8sControl --> K8sPVC
        K8sNS --> K8sNetPol
    end
```

---

## 2. Tool-by-Tool Guide & Execution Instructions

### A. Git & Local Pre-Commit Enforcement
The repository includes a Git pre-commit hook that runs the verification pipeline on your local machine before any commit is finalized.

1. **Activate the Pre-Commit Hook:**
   Run the hook configuration script (only needed once):
   ```powershell
   python scripts/setup_git_hooks.py
   ```
   *(This configures `git config core.hooksPath .githooks`)*

2. **Test Git Verification in Action:**
   * **When code is compliant:**
     ```bash
     git add .
     git commit -m "feat: verified compliant change"
     ```
     The hook runs `run.py --pipeline`. If compliant or held for review, the commit succeeds.
   * **When security violations exist (e.g. vulnerable mode or hardcoded secrets):**
     The hook automatically aborts the commit with an exit code of `1` and prints the exact ASVS requirement violations that need remediation!

---

### B. GitHub & GitHub Actions CI/CD Pipeline
The workflow in `.github/workflows/ci.yml` automates verification in the cloud on every push or pull request.

1. **Create Remote Repository on GitHub:**
   ```bash
   git remote add origin https://github.com/<your-username>/appsec-verification-system.git
   git branch -M main
   git push -u origin main
   ```
2. **What Happens on GitHub:**
   * **Automated Runner:** GitHub spins up an Ubuntu container with Python.
   * **Test Suite:** Executes all 25 test suites (160 tests, `pytest -v`), including unit tests, negative tests (NT-1 to NT-5), and recovery tests.
   * **Continuous Drift Verification:** Runs `python run.py --pipeline`.
   * **Audit Evidence Preservation:** Uploads all SHA-256 hashed evidence files from `evidence/` as downloadable build artifacts.

---

### C. Docker & Docker Compose
Docker isolates the application, pins all dependencies, and ensures 100% reproducible execution across any OS.

1. **Build and Run with Docker Compose (Multi-Service Stack):**
   ```bash
   docker-compose up --build
   ```
   This orchestrates:
   * **`appsec-target-workload`:** The target microservice running on port `8001`.
   * **`appsec-mission-control`:** The verifier engine & Web GUI running on port `8000`.
   * **Persistent Volumes:** Mounts `./evidence` and `./recovery/checkpoints` so all audit logs and checkpoints persist on your host machine.

2. **Access the Web Dashboard in Docker:**
   Open your browser to: **`http://localhost:8000`**

3. **Stop the Docker Stack:**
   ```bash
   docker-compose down
   ```

4. **Single-Container Standalone Run:**
   ```bash
   # Build the image
   docker build -t appsec-verification-system:latest .

   # Run container
   docker run -p 8000:8000 -v ${PWD}/evidence:/app/evidence appsec-verification-system:latest
   ```

---

### D. Kubernetes (`kubectl` & Kustomize)
For cloud-native, distributed, and recoverable orchestration, production-ready manifests are organized in `k8s/`.

1. **Prerequisites:**
   Ensure a local or remote Kubernetes cluster is active (e.g., **Docker Desktop Kubernetes**, **Minikube**, or **Kind**).
   Check cluster connectivity:
   ```bash
   kubectl cluster-info
   ```

2. **One-Command Deployment (via Kustomize):**
   ```bash
   kubectl apply -k k8s/
   ```

3. **Verify Deployed Resources:**
   ```bash
   kubectl get all -n security-verification
   ```
   *Expected Output:*
   * `namespace/security-verification`
   * `deployment.apps/target-workload` (1/1 Ready)
   * `deployment.apps/mission-control-verifier` (1/1 Ready)
   * `service/target-service` (ClusterIP, Port 8000)
   * `service/mission-control-service` (NodePort, Port 8000:30080)
   * `persistentvolumeclaim/asvs-evidence-pvc` (Bound)
   * `persistentvolumeclaim/asvs-checkpoints-pvc` (Bound)
   * `networkpolicy.networking.k8s.io/security-verification-network-policy`

4. **Access the Mission Control Dashboard in Kubernetes:**
   * **Option 1: Port-Forward to Localhost:**
     ```bash
     kubectl port-forward svc/mission-control-service 8000:8000 -n security-verification
     ```
     Then open **`http://localhost:8000`**.
   * **Option 2: Via NodePort (30080):**
     Open **`http://localhost:30080`**.

5. **Test Resilience / Pod Auto-Healing in Kubernetes:**
   Simulate a worker failure by killing the verifier pod:
   ```bash
   kubectl delete pod -l app=mission-control-verifier -n security-verification
   ```
   Notice that Kubernetes immediately resurrects the pod, and because state is mounted to `asvs-checkpoints-pvc`, the verifier seamlessly recovers from the last durable checkpoint!

6. **Tear Down Kubernetes Resources:**
   ```bash
   kubectl delete -k k8s/
   ```

---

## 3. Summary of DevOps Artifacts in Repository

| Tool / Technology | Path / Artifact | Purpose & Role |
| :--- | :--- | :--- |
| **Git** | [`.githooks/pre-commit`](file:///C:/Users/HARSHITH%20RAJ/.gemini/antigravity/scratch/CYBER-64/.githooks/pre-commit) | Local pre-commit hook that gates commits against security verification. |
| **Git** | [`scripts/setup_git_hooks.py`](file:///C:/Users/HARSHITH%20RAJ/.gemini/antigravity/scratch/CYBER-64/scripts/setup_git_hooks.py) | Installer script that configures `core.hooksPath` to `.githooks`. |
| **GitHub Actions** | [`.github/workflows/ci.yml`](file:///C:/Users/HARSHITH%20RAJ/.gemini/antigravity/scratch/CYBER-64/.github/workflows/ci.yml) | Continuous delivery pipeline running tests, drift checks, and archiving evidence. |
| **Docker** | [`Dockerfile`](file:///C:/Users/HARSHITH%20RAJ/.gemini/antigravity/scratch/CYBER-64/Dockerfile) | Multi-stage, lean, secure OCI container specification with healthchecks. |
| **Docker Compose** | [`docker-compose.yml`](file:///C:/Users/HARSHITH%20RAJ/.gemini/antigravity/scratch/CYBER-64/docker-compose.yml) | Multi-service orchestration with persistent volumes and bridge network. |
| **Kubernetes** | [`k8s/`](file:///C:/Users/HARSHITH%20RAJ/.gemini/antigravity/scratch/CYBER-64/k8s/) | K8s manifests (Deployments, Services, ConfigMaps, Secrets, PVCs, NetworkPolicy). |
| **Kustomize** | [`k8s/kustomization.yaml`](file:///C:/Users/HARSHITH%20RAJ/.gemini/antigravity/scratch/CYBER-64/k8s/kustomization.yaml) | Declarative single-command cluster deployment (`kubectl apply -k k8s/`). |
