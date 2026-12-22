# Mean Time to Detect and Mean Time to Fix

## Definitions

Two distinct metrics are reported, because they measure different things and
an earlier version of this document conflated them.

- **Mean Time to Detect (MTTD)** — elapsed time from the vulnerable commit
  being pushed to the pipeline reporting it as a failure.
- **Mean Time to Fix (MTTF)** — elapsed time from the vulnerable commit being
  pushed to the corrective commit being pushed.

All timestamps are git author timestamps in UTC, taken from `git log`, not
estimates. Detection times are read from the GitHub Actions run durations.

---

## Demo 1: Planted Secret

| Event | Commit | Timestamp (UTC) |
|-------|--------|-----------------|
| Introduced | `19e54d6` | 2026-12-21 22:20 |
| Detected | Secrets Scan #17 | ~30 s after push |
| Fixed | `fc035e1` | 2026-12-21 22:22 |

- **Time to detect:** < 1 minute
- **Time to fix:** 2 minutes
- **Mechanism:** gitleaks scanned the push and reported `WRN leaks found: 2`,
  failing the Secrets Scan workflow.

A first attempt (`a05a1ed`, 22:16) used AWS documentation example keys, which
are on the gitleaks allowlist and were correctly *not* flagged. Replacing them
with realistic fake values in `19e54d6` triggered detection. The four minutes
between the two commits are rule-tuning, not detection latency, and are
excluded from the figures above.

---

## Demo 2: New Critical Vulnerability

| Event | Commit | Timestamp (UTC) |
|-------|--------|-----------------|
| Introduced | `91513f1` | 2026-12-21 22:38 |
| Detected | Policy Gate #77 | ~3 min after push |
| Fixed | `1663740` | 2026-12-21 22:46 |

- **Time to detect:** ~3 minutes (Container Scan build, then gate run)
- **Time to fix:** 8 minutes
- **Mechanism:** Trivy reported Critical CVEs absent from the baseline ignore
  list. The gate counted 4 new IDs and failed.

The corrective commit `1663740` restored the baseline file. It also introduced
Demo 3, so a single commit closes Demo 2 and opens Demo 3.

---

## Demo 3: Unsigned Container Image

| Event | Commit | Timestamp (UTC) |
|-------|--------|-----------------|
| Introduced | `1663740` | 2026-12-21 22:46 |
| Detected | Sign and Verify #15 | 2 min 2 s run duration |
| Fixed | `f4c8184` | 2026-12-22 08:37 |

- **Time to detect:** ~2 minutes
- **Time to fix:** 9 hours 51 minutes
- **Mechanism:** `cosign verify` found no signature on the image digest and
  exited with code 10 (`no signatures found`).

The long fix time is honest but not a property of the pipeline: the working
session ended after evidence capture and the revert was pushed the following
morning. Detection still completed in roughly two minutes. Treating this as a
representative repair time would overstate the metric, so both a full mean and
a session-hours mean are given below.

---

## Summary

| Demo | Vulnerability type | Time to detect | Time to fix |
|------|--------------------|----------------|-------------|
| 1 | Leaked secret | < 1 min | 2 min |
| 2 | New Critical CVE | ~3 min | 8 min |
| 3 | Unsigned image | ~2 min | 9 h 51 min |

- **Mean time to detect: ~2 minutes** across all three demos.
- **Mean time to fix (all three): 3 h 20 min** — dominated by the overnight gap
  in Demo 3.
- **Mean time to fix (Demos 1 and 2, same working session): 5 minutes.**

The detection figure is the one that measures the pipeline. The fix figure
measures how quickly a developer responded, which here was bounded by working
hours rather than by tooling.

---

## Why This Matters

Without the pipeline, none of these three issues produced any signal at all.
A leaked credential, a new Critical CVE, and an unsigned image would each have
sat undetected until someone performed a manual review — if one happened.

With the pipeline, each was surfaced automatically within about two minutes of
being pushed, with the specific finding named in the run log. That shortens the
window in which a vulnerable artifact could be promoted, and it puts the
finding in front of the developer while the change is still the thing they are
working on.
