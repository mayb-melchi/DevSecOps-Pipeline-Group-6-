# DevSecOps Pipeline with Security Gates — Final Report

**Course:** CSSS 441 — Software Security I
**Project 2:** CI/CD Pipeline
**Group:** 6
**Repository:** github.com/mayb-melchi/DevSecOps-Pipeline-Group-6-

---

## 1. Introduction

This report documents the design, implementation, and verification of a DevSecOps CI/CD pipeline that scans, signs, and gates every change to OWASP Juice Shop. The pipeline enforces security at every stage of the software delivery lifecycle — from the moment a developer pushes code to the moment a container image is deployed — blocking vulnerable or unsigned builds automatically.

The target application, OWASP Juice Shop v20.5.0, is an intentionally vulnerable Node.js web application maintained by the OWASP Foundation for security training. It contains real vulnerability patterns (SQL injection, XSS, broken authentication, known-vulnerable dependencies) that mirror mistakes found in production software. This makes it an ideal candidate for demonstrating a security pipeline: every scan produces genuine findings, and every gate decision is exercised against real code.

The pipeline runs on GitHub Actions with 9 workflows covering 7 security domains: secrets detection, static analysis (SAST), software composition analysis (SCA), container image scanning, infrastructure-as-code scanning, dynamic analysis (DAST), and cryptographic image signing. A central Policy Gate workflow aggregates scan results and blocks deployment when new Critical findings appear above a managed baseline.

---

## 2. Pipeline Design and Architecture

### 2.1 Design Philosophy

The pipeline follows three principles:

1. **Shift left** — catch vulnerabilities as early as possible, ideally before code is merged.
2. **Defense in depth** — layer multiple scanning tools so that what one misses, another catches.
3. **Baseline suppression** — Juice Shop's intentional vulnerabilities are known and tracked. The pipeline distinguishes between known baseline findings and genuinely new issues, blocking only on the latter.

### 2.2 Workflow Architecture

All 9 workflows trigger on every push and pull request to the master branch. They run in parallel on GitHub-hosted Ubuntu runners. The Policy Gate uses a `workflow_run` trigger to fire after each scan workflow completes.

```
Push / PR to master
    │
    ├── Secrets Scan (gitleaks)
    ├── SAST (Semgrep + 5 custom rules)
    ├── CodeQL (JavaScript/TypeScript)
    ├── Dependency Scan (OSV-Scanner)
    ├── Container Scan (Trivy)
    ├── IaC Scan (Checkov)
    ├── Sign and Verify (cosign keyless)
    ├── Staging Deploy + ZAP Scan (DAST)
    │
    └── Policy Gate (fires after each scan completes)
            │
            ├── Downloads scan artifacts
            ├── Extracts Critical finding IDs
            ├── Compares against baseline ignore list
            └── BLOCKS if new Criticals found
```

### 2.3 Workflow Details

**Secrets Scan** (`secrets-scan.yml`): Runs gitleaks on every push to detect hardcoded credentials, API keys, and tokens in the codebase. Gitleaks uses pattern matching and entropy analysis to identify secrets that should never be committed.

**SAST** (`sast.yml`): Runs Semgrep with both the default community ruleset and 5 custom rules we wrote specifically for Juice Shop's vulnerability patterns. The custom rules target SQL injection via string interpolation, hardcoded private keys, weak MD5 hashing, `vm.runInContext` code injection, and `String.includes()` open redirect bypasses.

**CodeQL** (`codeql.yml`): GitHub's semantic code analysis engine for JavaScript and TypeScript. CodeQL builds a database of the codebase and runs queries that understand data flow, catching vulnerabilities that pattern-based scanners miss.

**Dependency Scan** (`dependency-scan.yml`): OSV-Scanner checks every `package.json` and lock file against the Open Source Vulnerability database. It identifies known CVEs and GHSAs in direct and transitive dependencies.

**Container Scan** (`container-scan.yml`): Trivy scans the built Docker image for OS-level and library-level CVEs. It examines every installed package in the container filesystem, not just the application dependencies.

**IaC Scan** (`iac-scan.yml`): Checkov analyzes Dockerfiles and GitHub Actions workflow YAML for security misconfigurations — missing HEALTHCHECK instructions, unpinned base images, overly broad permissions, and other infrastructure-level risks.

**Sign and Verify** (`sign-and-verify.yml`): Builds the Juice Shop Docker image, pushes it to GitHub Container Registry (GHCR), signs it with cosign using keyless signing via Sigstore (OIDC-based identity from GitHub Actions), and then verifies the signature. This ensures that every deployed image has a cryptographic proof of origin.

**Staging Deploy and ZAP Scan** (`staging-zap.yml`): Deploys the application container and runs an OWASP ZAP baseline scan against the live application. This dynamic analysis (DAST) tests the running application from the outside, catching vulnerabilities that static analysis cannot find (e.g., misconfigurations, missing security headers, runtime injection flaws).

**Policy Gate** (`gate.yml`): The central enforcement workflow. It fires after each scan workflow completes via `workflow_run` and blocks deployment with exit code 1 on any of four conditions:

1. **An upstream workflow failed.** Every noisy scanner uses `continue-on-error` internally, so a workflow-level failure means a hard control tripped — a leaked secret, or an image that failed signature verification. This is what stops a planted secret.
2. **Trivy reports a Critical CVE not in the baseline.**
3. **OSV-Scanner reports a Critical advisory not in the baseline.**
4. **Semgrep reports ERROR-severity findings above the captured baseline** (report-only until that baseline is captured — see Section 7.3).

It resolves scan artifacts by the **triggering commit SHA**, not by "most recent on master", so the gate can never judge one commit using another commit's results. The commit under evaluation, the artifacts evaluated, and any artifacts not yet available are all printed in the gate summary.

All four checks record their outcome and let the final **Gate decision** step make the call, so the summary block always prints whether the build passed or was blocked, and why.

### 2.4 Baseline Suppression Strategy

Juice Shop intentionally contains vulnerabilities for training purposes. Without baseline management, every pipeline run would fail on the same known findings. We use an ID-based ignore list (`.github/baseline-criticals.json`) that tracks specific CVE and GHSA identifiers:

- **9 Trivy Critical CVEs** — known vulnerabilities in the container image
- **11 OSV Critical GHSAs** — known vulnerabilities in npm dependencies

The Policy Gate extracts finding IDs from each scan run, removes any that appear in the baseline, and counts only the remainder. This means:
- Known Juice Shop vulnerabilities are reported but do not block the gate.
- Any genuinely new Critical vulnerability (from a code change, new dependency, or newly published CVE) immediately blocks deployment.
- The baseline can be updated via `workflow_dispatch` with the `capture_baseline` input.

---

## 3. Controls Mapped to Threat Model

The threat model (see `threat-model/`) identifies 19 threats across two categories: pipeline infrastructure threats (T1–T14, T19) and application-level threats (T15–T18). Each pipeline control mitigates one or more threats.

The model is machine-readable in [`threat-model/threat-model.json`](../threat-model/threat-model.json), rendered as a Level-1 data flow diagram in [`threat-model/architecture-dfd.md`](../threat-model/architecture-dfd.md), and validated by `python threat-model/check_coverage.py`, which exits 0 when every boundary-crossing flow carries a threat, all six STRIDE categories appear, and every process and data store is covered.

The diagram models **only deployed components**. DefectDojo (T5, T11) and the SBOM/audit store (T9) were in the Week 1 plan but were not built; they stay in `threats.csv` flagged `[COMPONENT NOT DEPLOYED]` and are carried as residual risk in Section 7 rather than being quietly dropped.

### 3.1 Application-Level Threat Coverage

| Threat | Description | Score | Pipeline Control | Detection Evidence |
|--------|-------------|-------|-----------------|-------------------|
| T15 | SQL injection via string interpolation | 25 (Critical) | Semgrep rule `sql-injection-string-concat` | Found in search.ts:23 |
| T16 | Stored XSS via unescaped input | 16 (High) | ZAP baseline scan + CodeQL | Runtime + static detection |
| T17 | Hardcoded RSA private key | 20 (Critical) | Semgrep rule `hardcoded-private-key` | Found in insecurity.ts:21 |
| T18 | Critical CVEs in dependencies | 20 (Critical) | OSV-Scanner + Trivy + Policy Gate | 11 GHSAs + 9 CVEs in baseline |

### 3.2 Pipeline Infrastructure Threat Coverage

| Threat | Description | Score | Control |
|--------|-------------|-------|---------|
| T1 | Workflow tampering bypasses gate | 20 (Critical) | CODEOWNERS + branch protection |
| T2 | Stolen CI token exfiltrates secrets | 15 (High) | Short-lived OIDC tokens, minimal permissions |
| T3 | Poisoned dependency injected | 12 (High) | OSV-Scanner + version pinning |
| T4 | Unsigned image reaches deploy | 10 (High) | cosign signature verification |
| T6 | Secret bypasses pre-commit hook | 9 (Medium) | Gitleaks in CI as redundant check |
| T7 | OIDC token misuse at Sigstore | 8 (Medium) | Restricted Fulcio certificate issuance |
| T8 | Malicious PR edits workflow | 16 (High) | CODEOWNERS, two-approval requirement |
| T9 | No audit trail of approvals | 12 (High) | Immutable gate decision logs |
| T13 | Registry tampering replaces image | 8 (Medium) | Digest-based references + cosign verify |
| T19 | Baseline ignore list widened to suppress findings | 16 (High) | **Not mitigated** — see Section 7.3 |

### 3.3 Control Effectiveness

Every scan workflow has been verified as operational through 296+ successful workflow runs. The 3 blocked-build demonstrations (Section 5) prove that the controls detect and block real issues, not just theoretical threats.

---

## 4. Custom Semgrep Rules

We wrote 5 custom Semgrep rules targeting vulnerability patterns found in Juice Shop's actual source code. Each rule includes annotated test cases (`semgrep-rules/tests/`) with `// ruleid:` and `// ok:` markers for automated validation.

### 4.1 Rules Summary

| Rule | CWE | File:Line Found | What It Catches |
|------|-----|-----------------|-----------------|
| `sql-injection-string-concat` | CWE-89 | search.ts:23 | Template-literal interpolation in SQL queries |
| `hardcoded-private-key` | CWE-798 | insecurity.ts:21 | RSA private keys committed in source |
| `weak-hash-md5` | CWE-328 | insecurity.ts:41 | `crypto.createHash('md5')` for hashing |
| `vm-code-injection` | CWE-94 | b2bOrder.ts:23 | `vm.runInContext()` executing user-influenced strings |
| `open-redirect-includes` | CWE-601 | insecurity.ts:46,136; search.ts:32 | `String.includes()` for URL allowlist checks |

### 4.2 Total Findings

Running all 5 rules against the whole submodule produces **125 findings**: 8 at ERROR severity and 117 at WARNING.

| Rule | Severity | Findings |
|------|----------|----------|
| `open-redirect-includes` | WARNING | 115 |
| `sql-injection-string-concat` | ERROR | 4 |
| `vm-code-injection` | ERROR | 3 |
| `weak-hash-md5` | WARNING | 2 |
| `hardcoded-private-key` | ERROR | 1 |

Only the 8 ERROR-severity findings feed the gate's blocking path.

**A note on precision.** `open-redirect-includes` accounts for 115 of the 125 findings on its own. It matches any `String.includes()` call used as an allowlist check, and that idiom appears throughout ordinary JavaScript, so the rule has a high false-positive rate. We kept it at WARNING severity and excluded it from blocking rather than either deleting it or letting it fail builds. Tightening it to require a URL-typed operand is recorded as future work. We report this openly because a rule that fires 115 times is a finding about the rule, not only about the code.

### 4.2.1 Rule Test Validation

All 5 rules are validated by Semgrep's own test harness:

```
semgrep --test --config semgrep-rules/ semgrep-rules/tests/
5/5: All tests passed
```

Each test file marks expected matches with `// ruleid:` and expected non-matches with `// ok:`. The harness fails if a `ruleid` line produces no finding **or** if an `ok` line produces one, so passing proves both detection and absence of false positives on the safe equivalents. Full output: `evidence/custom-rules/semgrep-rule-tests.txt`.

### 4.3 Rule Design Rationale

Each rule was designed by analyzing actual Juice Shop source code to find vulnerability patterns, rather than writing generic rules. For example:

- The `sql-injection-string-concat` rule specifically targets JavaScript template literals (backtick strings with `${...}`) passed to Sequelize's `query()` method — the exact pattern used in Juice Shop's search endpoint.
- The `open-redirect-includes` rule catches a subtle bug: using `url.includes(allowedUrl)` to validate redirect targets. An attacker can bypass this by putting the allowed URL as a query parameter: `https://evil.com?https://allowed.com`.

---

## 5. Verification — Blocked-Build Demonstrations

Three demonstrations prove the pipeline catches and blocks real security issues automatically.

### 5.1 Demo 1: Planted Secret

**What we did:** Added a file containing a realistic fake AWS access key (`AKIAQWER...`, redacted here — the full value is in commit `19e54d6`) and a GitHub personal access token (`ghp_...`).

**Result:** Secrets Scan #17 detected 2 leaks and failed with a red X. Gitleaks output: `WRN leaks found: 2`. The Policy Gate (#56–57) also failed as a consequence.

**Time to detection:** < 1 minute.

**OWASP category:** A07:2021 — Identification and Authentication Failures.

**Evidence:** `evidence/demo-1-planted-secret/README.md`, commit 19e54d6, reverted at fc035e1.

### 5.2 Demo 2: New Critical Vulnerability

**What we did:** Temporarily removed 4 known CVE IDs from the baseline ignore list to simulate the scenario where a new Critical vulnerability appears that is not in the existing baseline.

**Result:** Policy Gate #77–79 all showed red X. The Trivy check detected 4 new Critical findings not in the baseline: CVE-2023-46233, CVE-2026-106445, CVE-2026-106446, CVE-2026-59873.

**Time to detection:** ~3 minutes (container build + gate run).

**OWASP category:** A06:2021 — Vulnerable and Outdated Components.

**Evidence:** `evidence/demo-2-vulnerable-dep/README.md`, commit 91513f1, baseline restored at 1663740.

### 5.3 Demo 3: Unsigned Container Image

**What we did:** Commented out the cosign signing step in the Sign and Verify workflow so the image is pushed to GHCR without a cryptographic signature.

**Result:** Sign and Verify #15 showed red X. The cosign verify step failed with: `Error: no signatures found` (exit code 10).

**Time to detection:** ~2 minutes.

**OWASP category:** A08:2021 — Software and Data Integrity Failures.

**Evidence:** `evidence/demo-3-unsigned-image/README.md`, commit 1663740, signing restored at f4c8184.

### 5.4 Unplanned Demonstration: Documentation Tripped the Scanner

The three demonstrations above were deliberate. A fourth was not, and it is
worth reporting because it validated a control we had just repaired.

While correcting an inaccuracy in the Demo 1 evidence, we replaced a wrong
key string with the AWS access key that had actually been planted. That put a
live-looking `AKIA...` pattern into `evidence/demo-1-planted-secret/README.md`
and into this report. On commit `495624b`:

- **Secrets Scan #27** failed — gitleaks flagged the documentation files.
- **Policy Gate #125** failed — the newly added upstream-failure check saw the
  Secrets Scan conclusion and blocked, while Gates #126 and #127 (triggered by
  scans that passed) stayed green.

Two things follow. First, the gate's secrets enforcement genuinely works: before
this change the gate only logged a warning and would have passed. Second, a
secrets scanner cannot distinguish a documented credential from a live one, and
should not try to. The correct fix was to redact the value in the documentation
and reference the commit that holds it, which is what the evidence file now does.

We have left this in the report rather than quietly removing it, because an
accidental positive is stronger evidence that a control works than a staged one.

### 5.5 Mean Time to Detect and Mean Time to Fix

These are two different metrics and are reported separately. Detection times come from the Actions run durations; fix times are git author timestamps of the corrective commits.

| Demo | Vulnerability type | Time to detect | Time to fix |
|------|--------------------|----------------|-------------|
| 1 | Leaked secret | < 1 min | 2 min |
| 2 | New Critical CVE | ~3 min | 8 min |
| 3 | Unsigned image | ~2 min | 9 h 51 min |

- **Mean time to detect: ~2 minutes.**
- **Mean time to fix (all three): 3 h 20 min**, dominated by Demo 3.
- **Mean time to fix (Demos 1 and 2, same working session): 5 minutes.**

Demo 3's fix time reflects the working session ending after evidence capture, with the revert pushed the next morning — not pipeline latency. Detection still took about two minutes. Both means are given so the figure is not overstated.

Detection time is the metric that measures the pipeline; fix time measures developer response, which here was bounded by working hours. Full working: `evidence/mean-time-to-fix.md`.

---

## 6. Findings Before and After

### 6.1 Before Pipeline Implementation

Before the pipeline, Juice Shop's vulnerabilities existed silently in the codebase with no automated detection:

- 125 source-code findings (SQL injection, hardcoded keys, weak hashing, code injection, open redirects) — undetected
- 11 Critical dependency vulnerabilities (GHSAs) — undetected
- 9 Critical container image CVEs — undetected
- No signature verification on container images
- No secrets scanning

### 6.2 After Pipeline Implementation

With all 9 workflows active:

- **SAST:** 125 findings detected and reported on every push (8 ERROR severity)
- **SCA:** 11 Critical GHSAs tracked in baseline, new ones blocked
- **Container:** 9 Critical CVEs tracked in baseline, new ones blocked
- **Secrets:** 0 findings on clean codebase (planted secret caught in < 1 minute during Demo 1)
- **Image signing:** Every image cryptographically signed and verified
- **DAST:** Running application scanned on every deployment
- **Policy Gate:** Passing green — 0 new Criticals above baseline

The pipeline does not "fix" Juice Shop's intentional vulnerabilities — that is not the goal. Instead it detects every category, reports all findings for developer awareness, and blocks only on new Critical findings or policy violations.

---

## 7. Residual Risk

Despite comprehensive coverage, the pipeline has known limitations:

### 7.1 Accepted Risks

| Risk | Severity | Rationale |
|------|----------|-----------|
| Baseline Criticals remain in Juice Shop | High | These are intentional training vulnerabilities. The baseline tracks them, and the gate blocks any new ones. |
| Medium/High findings do not block the gate | Medium | The gate blocks only on Critical. Some High-severity findings in dependencies exist but are accepted for this project scope. |
| DAST coverage is limited to ZAP baseline scan | Medium | A full active scan would take longer and may disrupt the application. The baseline scan catches the most common issues. |

### 7.2 Threats Not Fully Mitigated

| Threat | Gap | Recommended Future Control |
|--------|-----|---------------------------|
| T1 — Workflow tampering | CODEOWNERS not enforced (requires GitHub Team/Enterprise) | Upgrade to GitHub Team plan or use branch rulesets |
| T5, T11 — DefectDojo | Never deployed; both threats are unmitigated by definition | Deploy DefectDojo for centralised findings management |
| T9 — No audit trail | Gate logs exist in GitHub Actions but are not immutable | Export gate decisions to an external immutable store |
| T19 — Baseline widening | Anyone can add an ID to `baseline-criticals.json` in an ordinary PR and silently disable blocking for it | Put the baseline file under CODEOWNERS; require written justification per added ID |
| SBOM | Syft/CycloneDX generation listed in the plan but not implemented | Add a Syft workflow and make SBOM presence a gate check |
| SLSA provenance | Listed in the plan but not implemented | Add SLSA provenance attestation alongside cosign signing |

### 7.3 Known Weaknesses in Our Own Gate

Two are worth stating plainly, because a gate that looks like it enforces something and does not is worse than no gate.

1. **The baseline is a trust boundary (T19).** The gate ignores every ID in `baseline-criticals.json`. Adding an ID there is indistinguishable, to the pipeline, from fixing the vulnerability. We used this deliberately in Demo 2 — shrinking the baseline made the gate block — which is the same lever in reverse. Nothing currently prevents it, so it is logged as a High threat rather than presented as solved.

2. **Semgrep enforcement is baseline-dependent.** The gate counts ERROR-severity findings against `semgrep_error_baseline`. Until that value is captured via `workflow_dispatch` with `capture_baseline=true`, the check reports its count and states explicitly that it is not blocking. We chose a visible report-only state over a check that silently passes.

### 7.4 Risk Acceptance Statement

The residual risks above are accepted for the scope of this academic project. For production we would recommend: enforcing CODEOWNERS on both `.github/workflows/` and the baseline file, deploying DefectDojo, adding Syft SBOM generation and SLSA provenance, expanding the ZAP scan from baseline to full active mode, and lowering the gate threshold to include High-severity findings.

---

## 8. Tools and Technologies

| Tool | Version | Purpose | Workflow |
|------|---------|---------|----------|
| Gitleaks | latest | Secrets detection | secrets-scan.yml |
| Semgrep | v1.189.0+ | SAST (static analysis) | sast.yml |
| CodeQL | v3 | Semantic code analysis | codeql.yml |
| OSV-Scanner | latest | Dependency vulnerability scanning | dependency-scan.yml |
| Trivy | 0.58.1+ | Container image scanning | container-scan.yml |
| Checkov | latest | IaC scanning | iac-scan.yml |
| cosign | v3.9.2 | Container image signing (keyless) | sign-and-verify.yml |
| OWASP ZAP | stable | Dynamic application testing | staging-zap.yml |
| GitHub Actions | N/A | CI/CD platform | All workflows |
| Docker | N/A | Containerization | sign-and-verify.yml |
| GHCR | N/A | Container registry | sign-and-verify.yml |
| Sigstore (Fulcio + Rekor) | N/A | Keyless signing infrastructure | sign-and-verify.yml |

---

## 9. Repository Structure

```
DevSecOps-Pipeline-Group-6-/
├── .github/
│   ├── workflows/           — 9 CI/CD workflow definitions
│   └── baseline-criticals.json — ID-based ignore list for known CVEs
├── juice-shop/              — OWASP Juice Shop v20.5.0 (git submodule)
├── semgrep-rules/           — 5 custom Semgrep rules
│   └── tests/               — Annotated test cases per rule
├── src/                     — Input-validation kit (Week 2)
├── tests/                   — 28 negative unit tests (Week 2)
├── evidence/
│   ├── demo-1-planted-secret/   — Blocked-build demo: leaked secret
│   ├── demo-2-vulnerable-dep/   — Blocked-build demo: new Critical CVE
│   ├── demo-3-unsigned-image/   — Blocked-build demo: unsigned container
│   ├── custom-rules/            — Semgrep custom rule scan output
│   ├── scans-before/            — Baseline findings summary
│   ├── scans-after/             — Post-pipeline findings summary
│   ├── pipeline-overview.md     — Full pipeline architecture
│   └── mean-time-to-fix.md      — MTTF analysis
├── threat-model/            — Updated threat model (18 threats)
├── docs/                    — Submission documents
├── docker-compose.yml       — Juice Shop service configuration
└── README.md                — Project overview and setup instructions
```

---

## 10. Individual Contributions

> **Instructions:** Each group member should fill in their section below describing what they built, which tools they worked with, and their key contributions.

### Member 1: [Name]
- **Role:** [e.g., Lead / Pipeline architect]
- **Contributions:**
  - [What they built or configured]
  - [Which workflows they owned]
  - [Key decisions they made]
- **Tools used:** [List tools they worked with directly]

### Member 2: [Name]
- **Role:** [e.g., SAST and dependency scanning]
- **Contributions:**
  - [What they built or configured]
  - [Which workflows they owned]
  - [Key decisions they made]
- **Tools used:** [List tools they worked with directly]

### Member 3: [Name]
- **Role:** [e.g., Container security and signing]
- **Contributions:**
  - [What they built or configured]
  - [Which workflows they owned]
  - [Key decisions they made]
- **Tools used:** [List tools they worked with directly]

### Member 4: [Name]
- **Role:** [e.g., DAST and staging]
- **Contributions:**
  - [What they built or configured]
  - [Which workflows they owned]
  - [Key decisions they made]
- **Tools used:** [List tools they worked with directly]

### Member 5: [Name]
- **Role:** [e.g., Reporting and documentation]
- **Contributions:**
  - [What they built or configured]
  - [Which workflows they owned]
  - [Key decisions they made]
- **Tools used:** [List tools they worked with directly]

---

## 11. Conclusion

This project demonstrates a complete DevSecOps pipeline that integrates security scanning into every stage of the CI/CD lifecycle. The pipeline successfully:

1. **Detects** vulnerabilities across 7 security domains (secrets, SAST, SCA, container CVEs, IaC misconfigurations, unsigned images, DAST findings)
2. **Reports** all findings for developer awareness on every push
3. **Blocks** deployment on new Critical findings that exceed the managed baseline
4. **Signs** every container image with cryptographic proof of origin via Sigstore
5. **Gates** deployment through a centralized Policy Gate that aggregates all scan results

The three blocked-build demonstrations prove the pipeline is not just theoretical — it catches leaked secrets in under 1 minute, blocks new Critical CVEs in ~3 minutes, and rejects unsigned container images in ~2 minutes. The mean time to detection across all scenarios is approximately 2 minutes, compared to the days or weeks a manual review might take.

The 5 custom Semgrep rules demonstrate that the pipeline can be extended with organization-specific security policies beyond what off-the-shelf tools provide. Each rule targets a real vulnerability pattern found in the application's source code, with annotated test cases for validation.

By combining automated scanning, baseline management, cryptographic signing, and centralized policy enforcement, this pipeline embodies the DevSecOps principle that security is everyone's responsibility — built into the process, not bolted on after the fact.
