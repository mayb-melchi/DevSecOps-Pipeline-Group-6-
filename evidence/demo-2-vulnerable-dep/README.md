# Demo 2: Known-Vulnerable Dependency

## What we did
Added a package.json at the project root containing `lodash@4.17.4`,
which has Critical prototype pollution vulnerabilities (CVE-2018-16487,
CVE-2019-10744).

## Expected result
The Dependency Scan (OSV-Scanner) detects the vulnerable package.
The Policy Gate sees NEW Critical IDs not in the baseline and blocks
deployment.

## OWASP category
A06:2021 — Vulnerable and Outdated Components
