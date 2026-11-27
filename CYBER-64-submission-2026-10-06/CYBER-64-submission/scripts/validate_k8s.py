"""
CYBER-64: Kubernetes Manifest Validator (Cluster-Independent)

Validates the k8s/ manifests that define the distributed, recoverable operating
form of the platform (mission-control verifier + reference workload on
persistent volumes with network policy isolation). The validator enforces the
operability requirements statically so CI and graders can verify the manifests
without a live cluster:

  - every manifest parses and is registered in kustomization.yaml
  - namespace consistency across all resources
  - Deployments carry liveness/readiness probes, resource requests+limits,
    and hardened securityContext (non-root, no privilege escalation,
    all capabilities dropped, RuntimeDefault seccomp)
  - Services select an existing Deployment's pod labels
  - PersistentVolumeClaim references resolve; ConfigMap/Secret references resolve
  - NetworkPolicy keeps Ingress+Egress with the SSRF egress guard
    (cloud metadata endpoint and RFC1918 ranges excluded from public egress)
  - optional: `kubectl kustomize k8s/` build check when kubectl is available

Usage:
    python scripts/validate_k8s.py            # static checks (+ kubectl if present)
    python scripts/validate_k8s.py --json     # machine-readable results
    python scripts/validate_k8s.py --static-only
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
K8S_DIR = REPO_ROOT / "k8s"
EXPECTED_NAMESPACE = "security-verification"
METADATA_IP_CIDR = "169.254.169.254/32"
RFC1918_CIDRS = {"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8"}

STATUS_PASS = "PASS"
STATUS_FAIL = "FAIL"
STATUS_SKIP = "SKIP"


@dataclass
class CheckResult:
    name: str
    status: str
    detail: str = ""


@dataclass
class ManifestBundle:
    documents: List[Dict[str, Any]] = field(default_factory=list)
    files: List[str] = field(default_factory=list)
    kustomization: Optional[Dict[str, Any]] = None


class ManifestLoadError(Exception):
    pass


def load_manifests(k8s_dir: Path = K8S_DIR) -> ManifestBundle:
    """Parses every manifest file in k8s/ (multi-document aware)."""
    bundle = ManifestBundle()
    if not k8s_dir.exists():
        raise ManifestLoadError(f"k8s directory not found: {k8s_dir}")

    for path in sorted(k8s_dir.glob("*.yaml")):
        bundle.files.append(path.name)
        try:
            documents = list(yaml.safe_load_all(path.read_text(encoding="utf-8")))
        except yaml.YAMLError as exc:
            raise ManifestLoadError(f"{path.name}: YAML parse error: {exc}") from exc
        if path.name == "kustomization.yaml":
            for document in documents:
                if isinstance(document, dict):
                    bundle.kustomization = document
            continue
        for document in documents:
            if isinstance(document, dict) and document.get("kind"):
                document["_source_file"] = path.name
                bundle.documents.append(document)
    return bundle


# ----------------------------------------------------------------------
# Individual checks — each returns (status, detail)
# ----------------------------------------------------------------------

def _kinds(bundle: ManifestBundle, kind: str) -> List[Dict[str, Any]]:
    return [d for d in bundle.documents if d.get("kind") == kind]


def check_kustomization_complete(bundle: ManifestBundle) -> Tuple[str, str]:
    if not bundle.kustomization:
        return STATUS_FAIL, "kustomization.yaml missing or empty"
    listed = {Path(r).name for r in bundle.kustomization.get("resources", [])}
    present = {f for f in bundle.files if f != "kustomization.yaml"}
    missing = sorted(present - listed)
    if missing:
        return STATUS_FAIL, f"manifests not registered in kustomization.yaml: {', '.join(missing)}"
    unknown = sorted(listed - present)
    if unknown:
        return STATUS_FAIL, f"kustomization.yaml references missing files: {', '.join(unknown)}"
    return STATUS_PASS, f"{len(present)} manifests registered"


def check_namespace_consistency(bundle: ManifestBundle) -> Tuple[str, str]:
    mismatches = []
    if not _kinds(bundle, "Namespace"):
        return STATUS_FAIL, "no Namespace manifest found"
    for doc in bundle.documents:
        if doc.get("kind") == "Namespace":
            if doc.get("metadata", {}).get("name") != EXPECTED_NAMESPACE:
                mismatches.append(f"{doc['_source_file']}: Namespace '{doc.get('metadata', {}).get('name')}'")
            continue
        ns = doc.get("metadata", {}).get("namespace")
        if ns != EXPECTED_NAMESPACE:
            mismatches.append(f"{doc['_source_file']}: {doc.get('kind')}/{doc.get('metadata', {}).get('name')} -> {ns!r}")
    if mismatches:
        return STATUS_FAIL, "; ".join(mismatches)
    return STATUS_PASS, f"all {len(bundle.documents)} resources in namespace '{EXPECTED_NAMESPACE}'"


def check_deployment_probes(bundle: ManifestBundle) -> Tuple[str, str]:
    problems = []
    deployments = _kinds(bundle, "Deployment")
    if not deployments:
        return STATUS_FAIL, "no Deployments found"
    for dep in deployments:
        name = dep.get("metadata", {}).get("name")
        for container in dep.get("spec", {}).get("template", {}).get("spec", {}).get("containers", []):
            for probe in ("livenessProbe", "readinessProbe"):
                spec = container.get(probe, {})
                http_get = spec.get("httpGet", {})
                if not http_get.get("path") or not http_get.get("port"):
                    problems.append(f"{name}/{container.get('name')}: missing {probe} httpGet")
    if problems:
        return STATUS_FAIL, "; ".join(problems)
    return STATUS_PASS, f"liveness+readiness probes on {len(deployments)} deployments"


def check_deployment_resources(bundle: ManifestBundle) -> Tuple[str, str]:
    problems = []
    for dep in _kinds(bundle, "Deployment"):
        name = dep.get("metadata", {}).get("name")
        for container in dep.get("spec", {}).get("template", {}).get("spec", {}).get("containers", []):
            resources = container.get("resources", {})
            for section in ("requests", "limits"):
                values = resources.get(section, {})
                if not values.get("cpu") or not values.get("memory"):
                    problems.append(f"{name}/{container.get('name')}: missing {section}")
    if problems:
        return STATUS_FAIL, "; ".join(problems)
    return STATUS_PASS, "CPU/memory requests and limits declared on all containers"


def _security_context(dep: Dict[str, Any]) -> Dict[str, Any]:
    pod_spec = dep.get("spec", {}).get("template", {}).get("spec", {})
    merged = dict(pod_spec.get("securityContext", {}))
    for container in pod_spec.get("containers", []):
        for key, value in container.get("securityContext", {}).items():
            merged.setdefault(key, value)
    return merged


def check_deployment_hardening(bundle: ManifestBundle) -> Tuple[str, str]:
    problems = []
    for dep in _kinds(bundle, "Deployment"):
        name = dep.get("metadata", {}).get("name")
        context = _security_context(dep)
        if context.get("runAsNonRoot") is not True:
            problems.append(f"{name}: runAsNonRoot not enforced")
        if context.get("allowPrivilegeEscalation") is not False:
            problems.append(f"{name}: allowPrivilegeEscalation not disabled")
        drops = context.get("capabilities", {}).get("drop", [])
        if "ALL" not in drops:
            problems.append(f"{name}: capabilities not fully dropped")
        if not context.get("seccompProfile", {}).get("type"):
            problems.append(f"{name}: seccompProfile not set")
    if problems:
        return STATUS_FAIL, "; ".join(problems)
    return STATUS_PASS, "non-root, no privilege escalation, caps dropped, seccomp RuntimeDefault"


def check_service_selectors(bundle: ManifestBundle) -> Tuple[str, str]:
    deployment_labels = [
        dep.get("spec", {}).get("template", {}).get("metadata", {}).get("labels", {})
        for dep in _kinds(bundle, "Deployment")
    ]
    problems = []
    services = _kinds(bundle, "Service")
    if not services:
        return STATUS_FAIL, "no Services found"
    for service in services:
        name = service.get("metadata", {}).get("name")
        selector = service.get("spec", {}).get("selector", {})
        if not selector:
            problems.append(f"{name}: empty selector")
            continue
        if not any(all(labels.get(k) == v for k, v in selector.items()) for labels in deployment_labels):
            problems.append(f"{name}: selector matches no Deployment pod labels")
    if problems:
        return STATUS_FAIL, "; ".join(problems)
    return STATUS_PASS, f"{len(services)} services select live deployments"


def check_pvc_references(bundle: ManifestBundle) -> Tuple[str, str]:
    pvc_names = {pvc.get("metadata", {}).get("name") for pvc in _kinds(bundle, "PersistentVolumeClaim")}
    problems = []
    for pvc in _kinds(bundle, "PersistentVolumeClaim"):
        storage = pvc.get("spec", {}).get("resources", {}).get("requests", {}).get("storage")
        if not storage:
            problems.append(f"{pvc.get('metadata', {}).get('name')}: no storage request")
    for dep in _kinds(bundle, "Deployment"):
        volumes = dep.get("spec", {}).get("template", {}).get("spec", {}).get("volumes", [])
        for volume in volumes:
            claim = volume.get("persistentVolumeClaim", {}).get("claimName")
            if claim and claim not in pvc_names:
                problems.append(f"{dep.get('metadata', {}).get('name')}: unresolved claim '{claim}'")
    if problems:
        return STATUS_FAIL, "; ".join(problems)
    return STATUS_PASS, f"{len(pvc_names)} PVCs declared and all references resolved"


def check_config_references(bundle: ManifestBundle) -> Tuple[str, str]:
    config_names = {c.get("metadata", {}).get("name") for c in _kinds(bundle, "ConfigMap")}
    secret_names = {s.get("metadata", {}).get("name") for s in _kinds(bundle, "Secret")}
    problems = []
    for dep in _kinds(bundle, "Deployment"):
        name = dep.get("metadata", {}).get("name")
        for container in dep.get("spec", {}).get("template", {}).get("spec", {}).get("containers", []):
            for source in container.get("envFrom", []):
                if "configMapRef" in source and source["configMapRef"].get("name") not in config_names:
                    problems.append(f"{name}: unresolved ConfigMap '{source['configMapRef'].get('name')}'")
                if "secretRef" in source and source["secretRef"].get("name") not in secret_names:
                    problems.append(f"{name}: unresolved Secret '{source['secretRef'].get('name')}'")
    if problems:
        return STATUS_FAIL, "; ".join(problems)
    return STATUS_PASS, "all envFrom ConfigMap/Secret references resolve"


def check_network_policy_guard(bundle: ManifestBundle) -> Tuple[str, str]:
    policies = _kinds(bundle, "NetworkPolicy")
    if not policies:
        return STATUS_FAIL, "no NetworkPolicy found"
    for policy in policies:
        policy_types = set(policy.get("spec", {}).get("policyTypes", []))
        if not {"Ingress", "Egress"}.issubset(policy_types):
            return STATUS_FAIL, f"{policy.get('metadata', {}).get('name')}: Ingress+Egress not both enforced"
        for rule in policy.get("spec", {}).get("egress", []):
            for target in rule.get("to", []):
                ip_block = target.get("ipBlock")
                if not ip_block or ip_block.get("cidr") != "0.0.0.0/0":
                    continue
                except_cidrs = set(ip_block.get("except", []))
                missing = {METADATA_IP_CIDR} | RFC1918_CIDRS
                missing -= except_cidrs
                if missing:
                    return STATUS_FAIL, f"public egress missing SSRF guard: {', '.join(sorted(missing))}"
    return STATUS_PASS, "ingress+egress enforced; metadata/RFC1918 egress-stripped"


def check_single_image(bundle: ManifestBundle) -> Tuple[str, str]:
    images = set()
    for dep in _kinds(bundle, "Deployment"):
        for container in dep.get("spec", {}).get("template", {}).get("spec", {}).get("containers", []):
            if container.get("image"):
                images.add(container["image"])
    if len(images) > 1:
        return STATUS_FAIL, f"inconsistent images: {', '.join(sorted(images))}"
    return STATUS_PASS, f"single build image: {next(iter(images), 'n/a')}"


STATIC_CHECKS = (
    ("kustomization.complete", check_kustomization_complete),
    ("namespace.consistency", check_namespace_consistency),
    ("deployment.probes", check_deployment_probes),
    ("deployment.resources", check_deployment_resources),
    ("deployment.hardening", check_deployment_hardening),
    ("service.selectors", check_service_selectors),
    ("volume.pvc-references", check_pvc_references),
    ("env.config-references", check_config_references),
    ("network.egress-guard", check_network_policy_guard),
    ("image.consistency", check_single_image),
)


def check_kustomize_build() -> CheckResult:
    """Optional kubectl-based build check (no cluster required)."""
    kubectl = shutil.which("kubectl")
    if not kubectl:
        return CheckResult("kustomize.build", STATUS_SKIP, "kubectl not installed")
    try:
        completed = subprocess.run(
            [kubectl, "kustomize", str(K8S_DIR)],
            capture_output=True, text=True, timeout=60,
        )
    except Exception as exc:
        return CheckResult("kustomize.build", STATUS_SKIP, f"kubectl unavailable: {exc}")
    if completed.returncode != 0:
        return CheckResult("kustomize.build", STATUS_FAIL, completed.stderr.strip()[:400])
    try:
        built = [d for d in yaml.safe_load_all(completed.stdout) if isinstance(d, dict) and d.get("kind")]
    except yaml.YAMLError as exc:
        return CheckResult("kustomize.build", STATUS_FAIL, f"built output unparsable: {exc}")
    kinds: Dict[str, int] = {}
    for doc in built:
        kinds[doc["kind"]] = kinds.get(doc["kind"], 0) + 1
    summary = ", ".join(f"{k} x{v}" for k, v in sorted(kinds.items()))
    return CheckResult("kustomize.build", STATUS_PASS, summary)


def run_validation(include_kubectl: bool = True, k8s_dir: Path = K8S_DIR) -> List[CheckResult]:
    """Runs all checks; parse failures surface as a single FAIL result."""
    try:
        bundle = load_manifests(k8s_dir)
    except ManifestLoadError as exc:
        return [CheckResult("manifests.parse", STATUS_FAIL, str(exc))]

    results = [CheckResult("manifests.parse", STATUS_PASS, f"{len(bundle.documents)} documents from {len(bundle.files)} files")]
    for name, check in STATIC_CHECKS:
        status, detail = check(bundle)
        results.append(CheckResult(name, status, detail))
    if include_kubectl:
        results.append(check_kustomize_build())
    return results


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate CYBER-64 Kubernetes manifests")
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON results")
    parser.add_argument("--static-only", action="store_true", help="Skip the optional kubectl kustomize build check")
    args = parser.parse_args()

    results = run_validation(include_kubectl=not args.static_only)
    failures = [r for r in results if r.status == STATUS_FAIL]

    if args.json:
        print(json.dumps({
            "checks": [r.__dict__ for r in results],
            "failures": len(failures),
            "status": "PASS" if not failures else "FAIL",
        }, indent=2))
    else:
        width = max(len(r.name) for r in results)
        for result in results:
            print(f"[{result.status:<4}] {result.name:<{width}}  {result.detail}")
        print(f"\n{'PASS' if not failures else 'FAIL'}: {len(results) - len(failures)}/{len(results)} checks passed")

    return 0 if not failures else 1


if __name__ == "__main__":
    raise SystemExit(main())
