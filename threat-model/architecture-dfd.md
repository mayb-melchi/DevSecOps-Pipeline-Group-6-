# Architecture and Level-1 Data Flow Diagram

This diagram is the rendered view of [`threat-model.json`](threat-model.json). The two are kept in step:
`check_coverage.py` validates the JSON, and every element and flow drawn below appears there under the
same name.

It models **only components that are actually deployed**. DefectDojo and SBOM generation appear in
[`threats.csv`](threats.csv) as T5, T9 and T11, marked as planned-but-not-deployed, and are carried in the
final report as residual risk. They are deliberately absent from this diagram so that it matches the
pipeline as built.

## Trust boundaries

| # | Boundary | Contains |
|---|----------|----------|
| 1 | Developer Workstation | Developer / Maintainer, Pre-commit Hook |
| 2 | Source Control and CI Platform | Git Repository, Scan Artifact Store, Baseline Ignore List, Policy Gate |
| 3 | Ephemeral Build Runner | CI Runner, Scanner Suite, Image Builder and Signer, CI Secrets Store |
| 4 | Container Registry and Sigstore Services | Container Registry (GHCR), Sigstore (Fulcio and Rekor) |
| 5 | Staging Environment | Staging Deployer and ZAP, Juice Shop Application |

## Level-1 DFD

```mermaid
flowchart TB

  subgraph B1["① Developer Workstation"]
    A1(["Developer / Maintainer"])
    P1["Pre-commit Hook<br/><i>gitleaks</i>"]
  end

  subgraph B2["② Source Control and CI Platform"]
    S1[("Git Repository")]
    S3[("Scan Artifact Store")]
    S4[("Baseline Ignore List<br/><i>baseline-criticals.json</i>")]
    P5["Policy Gate<br/><i>gate.yml</i>"]
  end

  subgraph B3["③ Ephemeral Build Runner"]
    P2["CI Runner"]
    P3["Scanner Suite<br/><i>gitleaks · Semgrep · CodeQL<br/>OSV · Trivy · Checkov</i>"]
    P4["Image Builder and Signer<br/><i>docker · cosign</i>"]
    S2[("CI Secrets Store")]
  end

  subgraph B4["④ Container Registry and Sigstore Services"]
    S5[("Container Registry<br/>GHCR")]
    A2(["Sigstore<br/>Fulcio and Rekor"])
  end

  subgraph B5["⑤ Staging Environment"]
    P6["Staging Deployer and ZAP"]
    P7["Juice Shop Application"]
  end

  A1 -->|"f1 Staged changes"| P1
  P1 ==>|"f2 Push commits"| S1
  S1 ==>|"f3 Checkout source and submodule"| P2
  P2 -->|"f4 Invoke scanners"| P3
  S2 -->|"f5 Inject OIDC token"| P2
  P3 ==>|"f6 Upload scan results"| S3
  P4 ==>|"f7 Build and push image"| S5
  P4 ==>|"f8 Request signing certificate"| A2
  S3 -->|"f9 Download scan artifacts"| P5
  S4 -->|"f10 Load baseline identifiers"| P5
  P5 ==>|"f11 Deploy approval"| P6
  S5 ==>|"f12 Pull signed image"| P6
  P6 -->|"f13 DAST probe"| P7

  classDef actor fill:#e8eaf6,stroke:#3949ab,stroke-width:2px,color:#1a237e
  classDef process fill:#e3f2fd,stroke:#1565c0,stroke-width:2px,color:#0d47a1
  classDef store fill:#fff8e1,stroke:#f9a825,stroke-width:2px,color:#e65100
  class A1,A2 actor
  class P1,P2,P3,P4,P5,P6,P7 process
  class S1,S2,S3,S4,S5 store
```

**Bold arrows cross a trust boundary.** There are 7 such flows: f2, f3, f6, f7, f8, f11, f12.

## Element inventory

2 external entities, 7 processes, 5 data stores, 13 data flows, 5 trust boundaries.

| ID | Element | Type | Boundary | Threats |
|----|---------|------|----------|---------|
| A1 | Developer / Maintainer | External entity | 1 | — |
| A2 | Sigstore (Fulcio and Rekor) | External entity | 4 | — |
| P1 | Pre-commit Hook | Process | 1 | T6 |
| P2 | CI Runner | Process | 3 | T10 |
| P3 | Scanner Suite | Process | 3 | T3 |
| P4 | Image Builder and Signer | Process | 3 | T7 |
| P5 | Policy Gate | Process | 2 | T1 |
| P6 | Staging Deployer and ZAP | Process | 5 | T12 |
| P7 | Juice Shop Application | Process | 5 | T15, T16, T17, T18 |
| S1 | Git Repository | Data store | 2 | T8 |
| S2 | CI Secrets Store | Data store | 3 | T2 |
| S3 | Scan Artifact Store | Data store | 2 | T14 |
| S4 | Baseline Ignore List | Data store | 2 | T19 |
| S5 | Container Registry (GHCR) | Data store | 4 | T4, T13 |

## Boundary-crossing flows and their threats

| Flow | From → To | Crosses | Threats |
|------|-----------|---------|---------|
| f2 Push commits | Pre-commit Hook → Git Repository | 1 → 2 | T6, T8 |
| f3 Checkout source and submodule | Git Repository → CI Runner | 2 → 3 | T8, T10 |
| f6 Upload scan results | Scanner Suite → Scan Artifact Store | 3 → 2 | T3, T14 |
| f7 Build and push image | Image Builder and Signer → Container Registry | 3 → 4 | T7, T4, T13 |
| f8 Request signing certificate | Image Builder and Signer → Sigstore | 3 → 4 | T7 |
| f11 Deploy approval | Policy Gate → Staging Deployer and ZAP | 2 → 5 | T1, T12 |
| f12 Pull signed image | Container Registry → Staging Deployer and ZAP | 4 → 5 | T4, T13, T12 |

## Validation

```bash
python threat-model/check_coverage.py
```

Checks that every boundary-crossing flow has at least one threat, all six STRIDE categories are
represented, every process and data store carries at least one threat, flow endpoints resolve, cell IDs
are unique, and the total threat count is at least 12. Exit code 0 means all checks passed.
