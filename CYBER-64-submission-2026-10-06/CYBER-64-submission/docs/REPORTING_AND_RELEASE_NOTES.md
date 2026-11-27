# Reporting and release-gate notes

## Generate a report from an existing run JSON

```bash
python -m reporting.generate_report path/to/run-or-evidence.json --out-dir reports
```

The command emits a normalized JSON report and a standalone HTML report. The renderer HTML-escapes all finding fields because report content may originate from a scanned target. It flags non-canonical ASVS identifiers, missing evidence payloads, and mismatches between expected and observed values on findings marked PASS.

## Interpret the report correctly

- Internal control IDs are not ASVS IDs. A control counts as mapped only when a verified canonical ID such as `v5.0.0-1.1.1` is supplied.
- Expected and observed values can differ while a test still correctly passes (for example, a rule can accept a range of outcomes); however, the test must contain a requirement-specific assertion. The report flags differences for reviewer attention rather than automatically rewriting the result.
- A SHA-256 digest detects modifications only when compared against a trusted digest. It does not authenticate the report creator or provide rollback protection by itself.
- A signature is not described as verified unless the input explicitly records a verification result. Presence of a signature alone is not verification.
- `UNVERIFIABLE` is distinct from `FAIL`. Mandatory unverifiable requirements must result in a release hold under the release policy.
- CYBER-64 is a verification aid, not an OWASP certification. Human-review requirements remain human-review requirements.

## Release hygiene

Do not publish local databases, virtual environments, Git object stores, generated evidence, checkpoints, or machine-specific scan caches in a source archive. Use a fresh clone/environment to test the source release. The checked-in ASVS catalog currently contains only the requirements included in `asvs/versions/5.0.0/requirements.json`; it must not be described as the complete official ASVS catalog unless it has been replaced with and verified against the complete official release asset.
