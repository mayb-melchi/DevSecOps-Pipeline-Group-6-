# Demo 3: Unsigned Container Image

## What we did
Temporarily modified the sign-and-verify workflow to skip the cosign
signing step. The image is built and pushed to GHCR, but without a
cryptographic signature. The verification step then fails because
no valid signature exists for the new digest.

## Expected result
The cosign verify step fails with "no matching signatures" error,
proving the pipeline enforces image signing and would block
deployment of unsigned containers.

## Evidence
- **Workflow run**: Sign and Verify #15, commit 1663740
- **Date**: Dec 21, 2024
- **Result**: Red X — Verify signature step failed
- **Error output**:
  ```
  Error: no signatures found
  error during command execution: no signatures found
  Error: Process completed with exit code 10.
  ```
- The image was built and pushed to GHCR successfully, but cosign verify
  detected no signature on the digest, proving the pipeline blocks
  unsigned images from passing verification.

## OWASP category
A08:2021 — Software and Data Integrity Failures
