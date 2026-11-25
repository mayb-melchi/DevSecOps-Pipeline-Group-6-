# DevSecOps Pipeline with Security Gates

**Course:** CSSS 441 — Software Security I  
**Project 2:** CI/CD pipeline that scans, signs, and gates every change to OWASP Juice Shop, blocking vulnerable or unsigned builds from reaching deployment.

## Planned Tools

| Stage | Tool |
|-------|------|
| Secret detection | gitleaks (pre-commit + CI) |
| SAST | Semgrep, CodeQL |
| Dependency scan | OSV-Scanner |
| Container scan | Trivy |
| SBOM generation | Syft (CycloneDX) |
| IaC scan | Checkov |
| DAST | OWASP ZAP baseline |
| Signing | cosign (keyless, Sigstore) |
| Provenance | SLSA |
| Findings mgmt | DefectDojo |
| CI/CD | GitHub Actions |
| Runtime | Docker, kind / k3s |

## Team

| Role | Name |
|------|------|
| Lead / Pipeline architect | TBD |
| SAST and dependency scanning | TBD |
| Container security and signing | TBD |
| DAST and staging | TBD |
| Reporting and documentation | TBD |

## How to Run

> **TODO** — instructions will be added once the pipeline is implemented.

## Repository Layout

```
.github/workflows/   — CI/CD placeholder workflows
semgrep-rules/       — custom Semgrep rules (5 required + tests)
docs/                — architecture diagram, final report
evidence/            — screenshots of blocked builds and scan diffs
threat-model/        — Week 1 threat model deliverables
```
