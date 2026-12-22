# Scan Findings — Before (Juice Shop v20.5.0 Baseline)

These are the known findings present in OWASP Juice Shop before any
pipeline changes. The pipeline is designed to report them but NOT block
on them, since they are intentional training vulnerabilities.

## SAST (Semgrep — Custom Rules)

**Full submodule scan: 125 findings** (8 ERROR, 117 WARNING) across 544 files.
See [`../custom-rules/semgrep-custom-rules-results.txt`](../custom-rules/semgrep-custom-rules-results.txt)
for the complete breakdown.

The 7 findings listed below are the subset in the three files we read to
design the rules. They are shown individually because each one is the
concrete pattern a rule was written against — not because they are the
whole result set.

| Rule | File | Line | CWE |
|------|------|------|-----|
| sql-injection-string-concat | routes/search.ts | 23 | CWE-89 |
| hardcoded-private-key | lib/insecurity.ts | 21 | CWE-798 |
| weak-hash-md5 | lib/insecurity.ts | 41 | CWE-328 |
| vm-code-injection | routes/b2bOrder.ts | 23 | CWE-94 |
| open-redirect-includes | lib/insecurity.ts | 46 | CWE-601 |
| open-redirect-includes | lib/insecurity.ts | 136 | CWE-601 |
| open-redirect-includes | routes/search.ts | 32 | CWE-601 |

## Dependency Scan (OSV-Scanner) — Critical Baseline
11 Critical GHSA IDs (all in `.github/baseline-criticals.json`):

- GHSA-23hp-3jrh-7fpw
- GHSA-5mrr-rgp6-x4gr
- GHSA-8r5x-fm3f-whwj
- GHSA-c7hr-j4mj-j2w6
- GHSA-ghv9-86vm-4v8m
- GHSA-jf85-cpcp-j695
- GHSA-jqcg-44mw-7w3h
- GHSA-p4f5-76q4-ffq7
- GHSA-p8wg-vrv2-v86f
- GHSA-rg76-677x-56q9
- GHSA-xwcq-pm8m-c4vf

## Container Scan (Trivy) — Critical Baseline
9 Critical CVEs/GHSAs (all in `.github/baseline-criticals.json`):

- CVE-2015-9235
- CVE-2019-10744
- CVE-2023-46233
- CVE-2026-106445
- CVE-2026-106446
- CVE-2026-59873
- CVE-2026-71851
- CVE-2026-90711
- GHSA-5mrr-rgp6-x4gr

## IaC Scan (Checkov)
Dockerfile and workflow YAML scans produce informational findings
(e.g., missing HEALTHCHECK, pinned action versions). These are
reported but do not block the gate.

## Secrets Scan (Gitleaks)
No findings on clean baseline — Juice Shop does not commit real
secrets to its repository.
