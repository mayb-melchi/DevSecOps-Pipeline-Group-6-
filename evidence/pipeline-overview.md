# DevSecOps Pipeline Overview — Group 6

## Target Application
OWASP Juice Shop v20.5.0 — an intentionally vulnerable web application
used for security training, included as a git submodule.

## Pipeline Architecture
9 GitHub Actions workflows run on every push and pull request to the
master branch. Each workflow focuses on one security domain:

### 1. Secrets Scan (`secrets-scan.yml`)
- **Tool**: Gitleaks
- **Purpose**: Detect hardcoded credentials, API keys, tokens
- **OWASP**: A07:2021 — Identification and Authentication Failures

### 2. SAST (`sast.yml`)
- **Tool**: Semgrep (default + 5 custom rules)
- **Purpose**: Static analysis of source code for vulnerability patterns
- **OWASP**: A03:2021 — Injection, A02:2021 — Cryptographic Failures

### 3. CodeQL (`codeql.yml`)
- **Tool**: GitHub CodeQL
- **Purpose**: Deep semantic analysis of JavaScript/TypeScript
- **OWASP**: A03:2021 — Injection

### 4. Dependency Scan (`dependency-scan.yml`)
- **Tool**: OSV-Scanner
- **Purpose**: Check dependencies against the OSV vulnerability database
- **OWASP**: A06:2021 — Vulnerable and Outdated Components

### 5. Container Scan (`container-scan.yml`)
- **Tool**: Trivy
- **Purpose**: Scan Docker images for OS and library CVEs
- **OWASP**: A06:2021 — Vulnerable and Outdated Components

### 6. IaC Scan (`iac-scan.yml`)
- **Tool**: Checkov
- **Purpose**: Check Dockerfiles and workflow YAML for misconfigurations
- **OWASP**: A05:2021 — Security Misconfiguration

### 7. Sign and Verify (`sign-and-verify.yml`)
- **Tool**: cosign (keyless via Sigstore)
- **Purpose**: Cryptographically sign container images, verify signatures
- **OWASP**: A08:2021 — Software and Data Integrity Failures

### 8. Staging Deploy and ZAP Scan (`staging-zap.yml`)
- **Tool**: OWASP ZAP (baseline scan)
- **Purpose**: Dynamic analysis of running application
- **OWASP**: A03:2021 — Injection, A07:2021 — Auth Failures

### 9. Policy Gate (`gate.yml`)
- **Tool**: Custom shell script
- **Purpose**: Final enforcement — blocks deployment if any new Critical
  findings are detected above the baseline
- **Trigger**: `workflow_run` — fires after each scan workflow completes
- **Baseline**: `.github/baseline-criticals.json` — ID-based ignore list
  for known Juice Shop vulnerabilities

## Blocking Strategy
- Individual scan workflows use `continue-on-error` so baseline noise
  from Juice Shop's intentional vulnerabilities does not break every run.
- The Policy Gate is the single enforcement point: it downloads scan
  artifacts, extracts Critical finding IDs, compares them against the
  baseline, and blocks (exit 1) only on NEW findings.
- The Sign and Verify workflow independently blocks unsigned images.

## Custom Semgrep Rules (5 rules)
Located in `semgrep-rules/` with test cases in `semgrep-rules/tests/`:

| Rule | CWE | What it catches |
|------|-----|-----------------|
| sql-injection-string-concat | CWE-89 | Template-literal SQL injection |
| hardcoded-private-key | CWE-798 | RSA private keys in source |
| weak-hash-md5 | CWE-328 | MD5 for hashing |
| vm-code-injection | CWE-94 | vm.runInContext with user input |
| open-redirect-includes | CWE-601 | String.includes() URL bypass |

## Blocked-Build Demonstrations
3 demos proving the pipeline catches real issues:

1. **Planted secret** → Gitleaks detects leaked credentials (Demo 1)
2. **New Critical CVE** → Policy Gate blocks on findings outside baseline (Demo 2)
3. **Unsigned image** → cosign verify rejects unsigned container (Demo 3)

Evidence for each demo is in `evidence/demo-{1,2,3}-*/README.md`.
