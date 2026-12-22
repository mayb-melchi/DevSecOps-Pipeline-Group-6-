# Mean Time to Fix (MTTF) Analysis

## Definition
Mean Time to Fix measures the elapsed time from when a vulnerability is
introduced (committed and pushed) to when the pipeline detects it and
alerts the developer. In a DevSecOps pipeline, detection is automated —
the developer is notified within minutes of pushing.

## Measurements from Blocked-Build Demonstrations

### Demo 1: Planted Secret
- **Introduced**: Commit 19e54d6, pushed Dec 21, 2024 ~22:00 GMT
- **Detected**: Secrets Scan #17 completed in ~30 seconds
- **Time to detection**: < 1 minute
- **Mechanism**: Gitleaks scanned the diff on push and found 2 leaked
  credentials. The developer sees a red X on the commit immediately.

### Demo 2: New Critical Vulnerability
- **Introduced**: Commit 91513f1, pushed Dec 21, 2024 ~22:38 GMT
- **Detected**: Policy Gate #77 completed in ~33 seconds (after
  Container Scan uploaded its artifact)
- **Time to detection**: ~3 minutes (Container Scan build + Gate run)
- **Mechanism**: Trivy found Critical CVEs not in the baseline. The
  Policy Gate compared IDs against the ignore list, found 4 new ones,
  and blocked deployment.

### Demo 3: Unsigned Container Image
- **Introduced**: Commit 1663740, pushed Dec 21, 2024 ~22:46 GMT
- **Detected**: Sign and Verify #15 completed in 2 minutes 2 seconds
- **Time to detection**: ~2 minutes
- **Mechanism**: cosign verify found no signature on the image digest
  and exited with code 10 ("no signatures found").

## Summary

| Demo | Vulnerability Type | Time to Detection |
|------|--------------------|-------------------|
| 1 | Leaked secret | < 1 minute |
| 2 | New Critical CVE | ~3 minutes |
| 3 | Unsigned image | ~2 minutes |
| **Average** | | **~2 minutes** |

## Impact
Without this pipeline, these issues could remain undetected until a
manual security review — which might take days or weeks. The automated
pipeline reduces mean time to detection from days/weeks to minutes,
enabling developers to fix issues while the code is still fresh in
their minds.
