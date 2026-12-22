# Scan Findings — After Pipeline Implementation

After the full DevSecOps pipeline is in place, all 9 workflows run on
every push and pull request. The baseline noise from Juice Shop's
intentional vulnerabilities is suppressed by the ID-based ignore list
in `.github/baseline-criticals.json`.

## Current State (commit f4c8184 — all green)

### Secrets Scan (Gitleaks)
- **Status**: PASS (green)
- **Findings**: 0 — no secrets in codebase after Demo 1 revert

### SAST (Semgrep)
- **Status**: PASS (green, continue-on-error)
- **Findings**: 125 from custom rules across the submodule (8 ERROR, 117 WARNING)
- These are reported for visibility but do not block the gate

### CodeQL
- **Status**: PASS (green)
- **Findings**: JavaScript/TypeScript analysis complete

### Dependency Scan (OSV-Scanner)
- **Status**: PASS (green, continue-on-error)
- **Findings**: 11 Critical GHSAs — all in baseline, so gate ignores them

### Container Scan (Trivy)
- **Status**: PASS (green, continue-on-error)
- **Findings**: 9 Critical CVEs — all in baseline, so gate ignores them

### IaC Scan (Checkov)
- **Status**: PASS (green, continue-on-error)
- **Findings**: Informational only (Dockerfile best practices)

### Sign and Verify (cosign)
- **Status**: PASS (green)
- **Findings**: Image signed and verified with keyless cosign via Sigstore

### Staging Deploy and ZAP Scan (DAST)
- **Status**: PASS (green)
- **Findings**: OWASP ZAP baseline scan runs against deployed container

### Policy Gate
- **Status**: PASS (green)
- **Findings**: 0 new Criticals above baseline — deployment allowed

## What Changed
The pipeline itself does not "fix" Juice Shop's vulnerabilities — that's
not the goal. Instead it:
1. **Detects** every category of vulnerability (secrets, SAST, SCA,
   container CVEs, IaC misconfigs, unsigned images, DAST)
2. **Reports** all findings for developer awareness
3. **Blocks** only on NEW Critical findings or policy violations
4. **Signs** every container image cryptographically
5. **Gates** deployment on the combined result of all scans
