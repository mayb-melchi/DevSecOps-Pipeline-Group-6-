"""
Validate threat-model.json coverage:
  - Every boundary-crossing flow has at least one associated threat
  - All 6 STRIDE categories are represented
  - Every process and data store has at least one threat
  - Flow source/target IDs reference existing elements
  - All cell IDs are unique
  - Total threats >= 12
"""
import json
import sys
import os

MODEL_PATH = os.path.join(os.path.dirname(__file__), "threat-model.json")

# ── Explicit element-to-boundary map ──────────────────────────────────
# Keys are element names (as they appear in the model), values are boundary names.
ELEMENT_BOUNDARY = {
    "Developer / Maintainer":           "Developer Workstation",
    "Pre-commit Hook":                  "Source Control and CI Platform",
    "Git Repository":                   "Source Control and CI Platform",
    "CI Runner":                        "Ephemeral Build Runner",
    "Scanner Suite":                    "Ephemeral Build Runner",
    "CI Secrets Store":                 "Ephemeral Build Runner",
    "Container Registry":              "Container Registry and Sigstore Services",
    "Signer (cosign)":                 "Container Registry and Sigstore Services",
    "Sigstore (Fulcio and Rekor)":     "Container Registry and Sigstore Services",
    "Staging Deployer and ZAP":        "Staging Cluster",
    "SBOM and Artifact Store":         "Staging Cluster",
    "DefectDojo":                      "DefectDojo and Reporting",
    "Policy Gate":                     "DefectDojo and Reporting",
    "Deploy Verifier":                 "DefectDojo and Reporting",
}

ALL_STRIDE = {"Spoofing", "Tampering", "Repudiation",
              "Information disclosure", "Denial of service",
              "Elevation of privilege"}


def load_model():
    with open(MODEL_PATH, encoding="utf-8") as f:
        return json.load(f)


def main():
    model = load_model()
    errors = []
    warnings = []

    diagram = model["detail"]["diagrams"][0]
    cells = diagram["cells"]

    # Index cells by ID
    cell_by_id = {}
    id_list = []
    for c in cells:
        cid = c["id"]
        id_list.append(cid)
        cell_by_id[cid] = c

    # ── Check: unique IDs ─────────────────────────────────────────────
    seen = set()
    for cid in id_list:
        if cid in seen:
            errors.append(f"DUPLICATE ID: {cid}")
        seen.add(cid)

    # Separate cells by type
    elements = {}   # name -> cell
    elem_by_id = {} # id -> cell
    flows = []
    boundaries = {} # name -> cell
    boundary_by_id = {}

    for c in cells:
        dtype = c.get("data", {}).get("type", "")
        if dtype == "tm.BoundaryBox":
            boundaries[c["data"]["name"]] = c
            boundary_by_id[c["id"]] = c
        elif dtype == "tm.Flow":
            flows.append(c)
        elif dtype in ("tm.Actor", "tm.Process", "tm.Store"):
            elements[c["data"]["name"]] = c
            elem_by_id[c["id"]] = c

    # ── Check: flow source/target IDs exist ───────────────────────────
    for f in flows:
        src_id = f["source"]["cell"]
        tgt_id = f["target"]["cell"]
        if src_id not in elem_by_id:
            errors.append(f"Flow '{f['data']['name']}' source cell {src_id} not found")
        if tgt_id not in elem_by_id:
            errors.append(f"Flow '{f['data']['name']}' target cell {tgt_id} not found")

    # ── Determine boundary-crossing flows ─────────────────────────────
    def elem_boundary(cell_id):
        """Get the boundary name for an element by its ID."""
        if cell_id not in elem_by_id:
            return None
        name = elem_by_id[cell_id]["data"]["name"]
        return ELEMENT_BOUNDARY.get(name)

    # Collect all threats from all cells
    all_threats = []
    stride_seen = set()
    threats_by_element_id = {}

    for c in cells:
        threats = c.get("data", {}).get("threats", [])
        for t in threats:
            all_threats.append(t)
            stride_seen.add(t["type"])
        if c["id"] in elem_by_id:
            threats_by_element_id[c["id"]] = threats

    total_threats = len(all_threats)

    # ── Print boundary-crossing flows and their threat counts ─────────
    print("=" * 70)
    print("BOUNDARY-CROSSING DATA FLOWS")
    print("=" * 70)

    crossing_ok = True
    for f in flows:
        src_id = f["source"]["cell"]
        tgt_id = f["target"]["cell"]
        src_b = elem_boundary(src_id)
        tgt_b = elem_boundary(tgt_id)

        if src_b is None or tgt_b is None:
            continue
        if src_b == tgt_b:
            continue

        # Count threats: on the flow itself + on source element + on target element
        flow_threats = len(f.get("data", {}).get("threats", []))
        src_threats = len(threats_by_element_id.get(src_id, []))
        tgt_threats = len(threats_by_element_id.get(tgt_id, []))
        threat_count = flow_threats + src_threats + tgt_threats

        src_name = elem_by_id.get(src_id, {}).get("data", {}).get("name", "?")
        tgt_name = elem_by_id.get(tgt_id, {}).get("data", {}).get("name", "?")

        status = "OK" if threat_count > 0 else "FAIL"
        print(f"  [{status}] {f['data']['name']}")
        print(f"        {src_name} ({src_b}) -> {tgt_name} ({tgt_b})")
        print(f"        Threats: {threat_count} (flow={flow_threats}, src={src_threats}, tgt={tgt_threats})")
        print()

        if threat_count == 0:
            errors.append(f"Boundary-crossing flow '{f['data']['name']}' has ZERO threats")
            crossing_ok = False

    # ── Check: all 6 STRIDE categories ────────────────────────────────
    print("=" * 70)
    print("STRIDE COVERAGE")
    print("=" * 70)
    for s in sorted(ALL_STRIDE):
        present = "YES" if s in stride_seen else "NO"
        print(f"  {s}: {present}")
        if s not in stride_seen:
            errors.append(f"STRIDE category '{s}' not represented in any threat")
    print()

    # ── Check: every process and data store has >= 1 threat ───────────
    print("=" * 70)
    print("ELEMENT THREAT COVERAGE (processes and data stores)")
    print("=" * 70)
    for name, c in elements.items():
        dtype = c["data"]["type"]
        if dtype not in ("tm.Process", "tm.Store"):
            continue
        count = len(c["data"].get("threats", []))
        status = "OK" if count > 0 else "FAIL"
        print(f"  [{status}] {name} ({dtype}): {count} threat(s)")
        if count == 0:
            errors.append(f"Element '{name}' ({dtype}) has ZERO threats")
    print()

    # ── Check: total threats >= 12 ────────────────────────────────────
    print("=" * 70)
    print(f"TOTAL THREATS: {total_threats}")
    print("=" * 70)
    if total_threats < 12:
        errors.append(f"Total threats ({total_threats}) is less than 12")

    # ── Summary ───────────────────────────────────────────────────────
    print()
    if errors:
        print("ERRORS:")
        for e in errors:
            print(f"  ✗ {e}")
        print()
        sys.exit(1)
    else:
        print("All checks passed.")
        sys.exit(0)


if __name__ == "__main__":
    main()
