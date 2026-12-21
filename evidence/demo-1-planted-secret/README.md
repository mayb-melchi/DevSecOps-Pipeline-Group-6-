# Demo 1: Planted Secret Detection

## What we did
Added a file containing a fake AWS access key to simulate a developer
accidentally committing credentials.

## Expected result
The Secrets Scan (gitleaks) workflow detects the hardcoded secret and
flags it. This demonstrates the pipeline catching leaked credentials
before they reach production.

## OWASP category
A07:2021 — Identification and Authentication Failures
