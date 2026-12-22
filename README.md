# DevSecOps Pipeline with Security Gates

**Course:** CSSS 441 — Software Security I  
**Project 2:** CI/CD pipeline that scans, signs, and gates every change to OWASP Juice Shop, blocking vulnerable or unsigned builds from reaching deployment.

## Target Application

[OWASP Juice Shop](https://github.com/juice-shop/juice-shop) — an intentionally insecure web application for security training, included as a git submodule under `juice-shop/`. The pipeline builds it from source so Semgrep, CodeQL, and other SAST tools can scan the actual code, and Docker builds use our own hardened Dockerfile.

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

```bash
# Clone with the Juice Shop submodule
git clone --recurse-submodules https://github.com/mayb-melchi/DevSecOps-Pipeline-Group-6-.git
cd DevSecOps-Pipeline-Group-6-

# If already cloned without submodules
git submodule update --init --recursive

# Start Juice Shop (builds from source)
docker compose up --build

# Access at http://localhost:3000
```

## Repository Layout

```
juice-shop/          — OWASP Juice Shop (git submodule)
.github/workflows/   — CI/CD placeholder workflows
semgrep-rules/       — custom Semgrep rules (5 required + tests)
src/                 — input-validation kit (Pydantic schemas, DB, templates)
tests/               — negative unit tests for input validation
docs/                — architecture diagram, final report
evidence/            — screenshots of blocked builds and scan diffs
threat-model/        — Week 1 threat model deliverables
```
