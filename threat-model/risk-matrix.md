# Risk Matrix

> **Note:** This matrix is our own, built from NIST SP 800-30 and the OWASP Risk Rating Methodology. The course did not provide a standard matrix.

## Scoring

**Score = Likelihood x Impact**

| Band | Score range |
|------|-------------|
| Low | 1 -- 4 |
| Medium | 5 -- 9 |
| High | 10 -- 16 |
| Critical | 20 -- 25 |

## Likelihood Scale (next 12 months of use)

| Value | Label | Description |
|-------|-------|-------------|
| 1 | Rare | Requires extraordinary circumstances |
| 2 | Unlikely | Requires insider access or two independent failures |
| 3 | Possible | Skilled attacker or a maintainer mistake |
| 4 | Likely | Low skill required, normal contributor account suffices |
| 5 | Almost certain | Automated, no special access needed |

## Impact Scale

| Value | Label | Description |
|-------|-------|-------------|
| 1 | Negligible | No security effect |
| 2 | Minor | One scan delayed; another control catches it |
| 3 | Moderate | One control bypassed for some builds, found later |
| 4 | Major | Vulnerable or unsigned build reaches deployment, or CI secrets leak |
| 5 | Severe | Attacker controls pipeline or signing |

## 5 x 5 Matrix

| | I1 Negligible | I2 Minor | I3 Moderate | I4 Major | I5 Severe |
|---|---|---|---|---|---|
| **L5 Almost certain** | 5 Med | 10 High | 15 High | 20 Crit | 25 Crit |
| **L4 Likely** | 4 Low | 8 Med | 12 High | 16 High | 20 Crit |
| **L3 Possible** | 3 Low | 6 Med | 9 Med | 12 High | 15 High |
| **L2 Unlikely** | 2 Low | 4 Low | 6 Med | 8 Med | 10 High |
| **L1 Rare** | 1 Low | 2 Low | 3 Low | 4 Low | 5 Med |

## Threat Dragon Severity Mapping

Threat Dragon supports only Low, Medium, and High. We map Critical to High and note "Score N (Critical)" in the threat description.

All ratings are **before controls** (inherent risk).
