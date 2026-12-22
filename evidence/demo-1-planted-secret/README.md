# Demo 1: Planted Secret Detection

## What we did
Added a file `demo-secret.cfg` containing a realistic fake AWS access key
(`AKIAQWER...`, redacted here — see commit `19e54d6` for the full value), a
fake AWS secret access key, and a fake GitHub personal access token
(`ghp_...`), to simulate a developer accidentally committing credentials.

> **The values are redacted in this file on purpose.** An earlier revision
> quoted the access key in full. Gitleaks promptly flagged *this evidence
> file* on commit `495624b`, failing Secrets Scan #27 and — through the new
> upstream-failure check — Policy Gate #125. The scanner cannot tell a
> documented secret from a live one, which is the correct behaviour. It is
> also an unplanned fourth demonstration that the gate blocks on leaked
> credentials.

## Expected result
The Secrets Scan (gitleaks) workflow detects the hardcoded secrets and
flags them, proving the pipeline catches leaked credentials before they
reach production.

## Evidence
- **Workflow run**: Secrets Scan #17, commit 19e54d6
- **Date**: 2026-12-21
- **Result**: Red X — gitleaks detected 2 leaks
- **Error output**:
  ```
  WRN leaks found: 2
  Leaks detected
  ```
- Policy Gate #56–57 also showed red X (triggered by upstream Secrets Scan failure)
- After evidence capture, the planted secret file was reverted (commit fc035e1)

## OWASP category
A07:2021 — Identification and Authentication Failures
