# Threat Model Summary — DevSecOps Pipeline with Security Gates

This project builds a CI/CD pipeline with security gates for OWASP Juice Shop using GitHub Actions. The pipeline scans every change with gitleaks, Semgrep, CodeQL, OSV-Scanner, Trivy, and Checkov, signs container images with cosign (keyless Sigstore), and blocks vulnerable or unsigned builds from deployment. A policy gate enforces that all scans pass and images are signed before staging deploy.

## Target Application — OWASP Juice Shop

OWASP Juice Shop (v20.5.0) is an intentionally vulnerable Node.js web application used for security training. It is included as a git submodule and built from source so our SAST tools scan the actual code.

### Application Architecture

| Component | Technology | Attack Surface |
|-----------|-----------|----------------|
| Frontend | Angular SPA | XSS via reflected/stored user input |
| Backend API | Node.js / Express | SQL injection, command injection, SSRF |
| Database | SQLite (Sequelize ORM) | SQL injection via raw queries with string interpolation |
| Authentication | JWT (jsonwebtoken) | Weak signing key, algorithm confusion |
| File handling | multer, serve-index | Path traversal, unrestricted upload |
| Dependencies | 1400+ npm packages | Known CVEs in transitive dependencies |
| Container | Docker (Node 22 base) | OS-level CVEs, missing hardening |

### Why This Application Needs This Pipeline

Juice Shop contains **real vulnerability patterns** that mirror production code mistakes. Our pipeline catches these automatically:
- **SAST (Semgrep custom rules)** finds 125 code-level findings across the submodule (SQL injection, hardcoded keys, weak hashing, code injection, open redirects); 8 are ERROR severity and 7 sit in the three files we analysed to design the rules
- **SCA (OSV-Scanner)** identifies 11 Critical dependency vulnerabilities
- **Container scanning (Trivy)** finds 9 Critical CVEs in the Docker image
- **DAST (ZAP)** probes the running application for exploitable flaws
- **Secrets scanning (gitleaks)** prevents credential leaks
- **Image signing (cosign)** ensures only verified builds deploy

## Data Flow Diagram

The Level-1 DFD is in **[architecture-dfd.md](architecture-dfd.md)** (rendered Mermaid diagram), backed by the machine-readable model in **[threat-model.json](threat-model.json)**.

It shows 2 external entities, 7 processes, and 5 data stores connected by 13 data flows across 5 trust boundaries. Seven of those flows cross a boundary, and each carries at least one STRIDE threat.

The diagram models only components that are **actually deployed**. DefectDojo (T5, T11) and SBOM generation (T9's audit-trail store) were in the original Week 1 plan but were not built; they remain in [threats.csv](threats.csv) flagged as planned-not-deployed and are carried as residual risk in the final report.

Run `python threat-model/check_coverage.py` to validate the model. It exits 0 when every boundary-crossing flow has a threat, all six STRIDE categories appear, and every process and data store is covered.

## Risk Rating Methodology

Scores use our own 5x5 matrix (NIST SP 800-30 / OWASP Risk Rating): Score = Likelihood (1-5) x Impact (1-5). Bands: Low 1-4, Medium 5-9, High 10-16, Critical 20-25. All ratings are before controls.

## Top Threats

### Application-Level Threats (Juice Shop)

| # | Threat | Category | Score | Band | Pipeline Control |
|---|--------|----------|-------|------|-----------------|
| T15 | SQL injection via string interpolation | Tampering | 25 | Critical | Semgrep custom rule `sql-injection-string-concat` |
| T17 | Hardcoded RSA private key in source | Info Disclosure | 20 | Critical | Semgrep custom rule `hardcoded-private-key` |
| T18 | Critical CVEs in dependency tree | Tampering | 20 | Critical | OSV-Scanner + Trivy + Policy Gate baseline |
| T16 | Stored XSS via unescaped input | Tampering | 16 | High | ZAP baseline scan + CodeQL |

### Pipeline Infrastructure Threats

| # | Threat | Category | Score | Band | Mitigation |
|---|--------|----------|-------|------|------------|
| T1 | Malicious workflow edit bypasses gate | Tampering | 20 | Critical | CODEOWNERS + branch protection on workflows |
| T8 | Malicious PR edits CI workflow | Tampering | 16 | High | CODEOWNERS, two approvals for workflow changes |
| T2 | Stolen CI token exfiltrates secrets | Info Disclosure | 15 | High | Short-lived OIDC tokens, minimal permissions |
| T3 | Poisoned dependency injected | Tampering | 12 | High | Pin versions, OSV-Scanner, review new deps |
| T19 | Baseline ignore list widened to suppress findings | Tampering | 16 | High | Protect `baseline-criticals.json` under CODEOWNERS; justify every added ID |
| T9 | No audit trail of build approvals | Repudiation | 12 | High | Immutable log of gate decisions with identity |

**Note:** 11 of 19 threats rate High or Critical. The application-level threats (T15–T18) are intentional vulnerabilities in Juice Shop that our pipeline detects automatically on every push. T19 is a weakness of our own gate design: because the gate ignores every ID in the baseline file, enlarging that file silently disables blocking.

## Controls Implemented — Threat Coverage

| Control (Workflow) | Threats Mitigated | Status |
|--------------------|-------------------|--------|
| Secrets Scan (gitleaks) | T6, T17 | Implemented — catches hardcoded keys and credentials |
| SAST (Semgrep + 5 custom rules) | T15, T16, T17 | Implemented — 125 findings across Juice Shop source (8 ERROR severity) |
| CodeQL | T15, T16 | Implemented — deep semantic JS/TS analysis |
| Dependency Scan (OSV-Scanner) | T3, T18 | Implemented — 11 Critical GHSAs in baseline |
| Container Scan (Trivy) | T4, T18 | Implemented — 9 Critical CVEs in baseline |
| IaC Scan (Checkov) | T12 | Implemented — Dockerfile and workflow checks |
| Sign and Verify (cosign) | T4, T7, T13 | Implemented — keyless signing via Sigstore |
| Staging Deploy + ZAP (DAST) | T15, T16 | Implemented — runtime scan of deployed app |
| Policy Gate | T1, T3, T4, T18 | Implemented — blocks new Criticals above baseline |

## Trust Boundaries

1. **Developer Workstation** — Developer / Maintainer, Pre-commit Hook
2. **Source Control and CI Platform** — Git Repository, Scan Artifact Store, Baseline Ignore List, Policy Gate
3. **Ephemeral Build Runner** — CI Runner, Scanner Suite, Image Builder and Signer, CI Secrets Store
4. **Container Registry and Sigstore Services** — Container Registry (GHCR), Sigstore (Fulcio and Rekor)
5. **Staging Environment** — Staging Deployer and ZAP, Juice Shop Application
