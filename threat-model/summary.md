# Threat Model Summary — DevSecOps Pipeline with Security Gates

This project builds a CI/CD pipeline with security gates for OWASP Juice Shop using GitHub Actions. The pipeline scans every change with gitleaks, Semgrep, CodeQL, OSV-Scanner, Trivy, and Checkov, generates a CycloneDX SBOM with Syft, signs container images with cosign (keyless Sigstore), and blocks vulnerable or unsigned builds from deployment. A policy gate enforces that all scans pass, images are signed, and provenance is verified before staging or production deploy.

## Data Flow Diagram

The Level-1 DFD shows 2 external entities, 7 processes, and 5 data stores connected by 13 data flows across 6 trust boundaries (see below). Six flows cross boundary lines and each carries at least one STRIDE threat.

## Risk Rating Methodology

Scores use our own 5x5 matrix (NIST SP 800-30 / OWASP Risk Rating): Score = Likelihood (1-5) x Impact (1-5). Bands: Low 1-4, Medium 5-9, High 10-16, Critical 20-25. All ratings are before controls.

## Top 5 Threats

| # | Threat | Category | Score | Band | Mitigation |
|---|--------|----------|-------|------|------------|
| T1 | Malicious workflow edit bypasses gate | Tampering | 20 | Critical | CODEOWNERS + branch protection on workflows |
| T8 | Malicious PR edits CI workflow | Tampering | 16 | High | CODEOWNERS, two approvals for workflow changes |
| T2 | Stolen CI token exfiltrates secrets | Info Disclosure | 15 | High | Short-lived OIDC tokens, minimal permissions |
| T3 | Poisoned dependency injected | Tampering | 12 | High | Pin versions, OSV-Scanner, review new deps |
| T9 | No audit trail of build approvals | Repudiation | 12 | High | Immutable log of gate decisions with identity |

**Note:** 6 of 14 threats rate High or Critical (cap guideline is 5). All are genuine — none were downrated. The extra High (T9) reflects the ease of missing audit logging in early builds.

## Trust Boundaries

1. **Developer Workstation** — Developer / Maintainer
2. **Source Control and CI Platform** — Pre-commit Hook, Git Repository
3. **Ephemeral Build Runner** — CI Runner, Scanner Suite, CI Secrets Store
4. **Container Registry and Sigstore Services** — Container Registry, Signer (cosign), Sigstore (Fulcio and Rekor)
5. **Staging Cluster** — Staging Deployer and ZAP, SBOM and Artifact Store
6. **DefectDojo and Reporting** — DefectDojo, Policy Gate, Deploy Verifier
