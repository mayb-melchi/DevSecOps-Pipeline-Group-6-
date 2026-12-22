# Demo 2: Known-Vulnerable Dependency (New Critical Blocks Gate)

## What we did
To demonstrate the Policy Gate blocking on new Critical findings, we
temporarily removed 4 known CVE IDs from `.github/baseline-criticals.json`.
This simulates the scenario where a new Critical vulnerability appears
that is NOT in the existing baseline — exactly what happens when a developer
adds a vulnerable dependency or a new CVE is published.

## Expected result
The Policy Gate detects Critical findings whose IDs are not in the baseline
ignore list and blocks deployment with exit code 1.

## Evidence
- **Workflow runs**: Policy Gate #77–79, commit 91513f1
- **Date**: Dec 21, 2024
- **Result**: Red X — gate blocked on new Critical findings
- **Error output**:
  ```
  Trivy NEW Critical findings (not in baseline): 4
  CVE-2023-46233
  CVE-2026-106445
  CVE-2026-106446
  CVE-2026-59873
  ```
- The Trivy check step exits with code 1 on finding new Criticals,
  which causes the workflow to fail — this IS the block mechanism.
- After evidence capture, the baseline was restored to its full set
  of known IDs (commit 1663740), and Policy Gates returned to green.

## OWASP category
A06:2021 — Vulnerable and Outdated Components
