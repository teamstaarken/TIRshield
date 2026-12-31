from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path

from tirad import __version__
from tirad.core.catalog import validate_finding_dod
from tirad.core.database import db_stats, record_run
from tirad.core.risk import score_findings_business_risk
from tirad.core.scope import ScopeEngine
from tirad.core.validation import propagate_validation_to_attack_paths, validate_findings
from tirad.core.vault import verify_no_unredacted_secrets
from tirad.graph.attack_paths import (
    build_attack_graph,
    correlate_attack_paths,
    export_attack_path_artifacts,
    link_attack_paths_to_findings,
    render_chokepoint_svg,
    render_topology_svg,
)
from tirad.graph.correlation import correlate_identity_exposure
from tirad.graph.feasibility import compute_enhanced_blast_radius, evaluate_path_feasibility
from tirad.graph.simulator import run_default_remediation_simulations, simulate_remediation_scenario
from tirad.modules.ad.runner import run_ad_assessment
from tirad.modules.network.runner import run_network_assessment

FIXTURE_PATH = Path(__file__).resolve().parent.parent / "examples" / "sample_lab_snapshot.json"


def test_non_starving_bfs_weakest_link_cycles_and_chokepoints() -> None:
    edges = []
    for i in range(30):
        edges.append({"source": f"a_user_{i:02d}", "relation": "Step1", "target": f"mid1_{i:02d}", "evidence_state": "inferred", "evidence_ref": "E1"})
        edges.append({"source": f"mid1_{i:02d}", "relation": "Step2", "target": f"mid2_{i:02d}", "evidence_state": "inferred", "evidence_ref": "E2"})
        edges.append({"source": f"mid2_{i:02d}", "relation": "Step3", "target": "Tier-0: Domain Admins", "evidence_state": "inferred", "evidence_ref": "E3"})
    edges.append({"source": "z_admin_pivot", "relation": "DCSyncACL", "target": "Tier-0: Domain Admins", "evidence_state": "validated", "evidence_ref": "TIRAD-ACL-DCSYNC"})
    analysis = correlate_attack_paths(acl_graph={"edges": edges}, max_depth=5, max_paths=5)
    assert analysis["paths"][0]["entry_principal"] == "z_admin_pivot"
    assert analysis["paths"][0]["evidence_state"] == "validated"

    wl_edges = [
        {"source": "v_entry", "relation": "R1", "target": "v_mid", "evidence_state": "validated", "evidence_ref": "EV1"},
        {"source": "v_mid", "relation": "R2", "target": "Tier-0: Domain Admins", "evidence_state": "validated", "evidence_ref": "EV2"},
        {"source": "o_entry", "relation": "R1", "target": "o_mid", "evidence_state": "validated", "evidence_ref": "EO1"},
        {"source": "o_mid", "relation": "R2", "target": "Tier-0: Domain Admins", "evidence_state": "observed", "evidence_ref": "EO2"},
        {"source": "i_entry", "relation": "R1", "target": "i_mid", "evidence_state": "observed", "evidence_ref": "EI1"},
        {"source": "i_mid", "relation": "R2", "target": "Tier-0: Domain Admins", "evidence_state": "inferred", "evidence_ref": "EI2"},
        {"source": "cyc_a", "relation": "MemberOf", "target": "cyc_b", "evidence_state": "observed", "evidence_ref": "EC1"},
        {"source": "cyc_b", "relation": "MemberOf", "target": "cyc_a", "evidence_state": "observed", "evidence_ref": "EC2"},
    ]
    by_entry = {p["entry_principal"]: p["evidence_state"] for p in correlate_attack_paths(acl_graph={"edges": wl_edges}, max_depth=6, max_paths=20)["paths"]}
    assert by_entry["v_entry"] == "validated" and by_entry["o_entry"] == "observed" and by_entry["i_entry"] == "inferred"
    assert "cyc_a" not in by_entry

    cp_edges = [
        {"source": f"user_{i}", "relation": "MemberOf", "target": "shared_ops", "evidence_state": "observed", "evidence_ref": "M"}
        for i in range(4)
    ] + [{"source": "shared_ops", "relation": "WriteDACL", "target": "Tier-0: Domain Admins", "evidence_state": "observed", "evidence_ref": "TIRAD-ACL-001"}]
    cp_ap = correlate_attack_paths(acl_graph={"edges": cp_edges}, max_depth=4, max_paths=20)
    assert cp_ap["chokepoints"][0]["chokepoint_id"] == "CP-0001"
    assert cp_ap["chokepoints"][0]["paths_broken_if_remediated"] >= 4


def test_feasibility_blast_radius_correlation_simulator_and_svg_xss() -> None:
    edges = [
        {"source": "Zone:corp_user", "relation": "NTLMRelaySurface", "target": "Tier-0: Domain Controllers", "evidence_state": "validated", "evidence_ref": "TIRNET-NTLM-002"},
        {"source": "bob", "relation": "WriteDACL", "target": "Tier-0: Domain Admins", "evidence_state": "observed", "evidence_ref": "TIRAD-ACL-001"},
        {"source": "guest_ops", "relation": "TrustNoSIDFiltering", "target": "Tier-0: Domain Admins", "evidence_state": "inferred", "evidence_ref": "TIRAD-POSTURE-006"},
    ]
    ap = correlate_attack_paths(acl_graph={"edges": edges})
    ap = evaluate_path_feasibility(ap, compensating_controls=["smb_signing_enforced"])
    classes = {p["entry_principal"]: p["feasibility"]["classification"] for p in ap["paths"]}
    assert classes["Zone:corp_user"] == "blocked_path"
    assert classes["bob"] == "feasible_path"
    assert classes["guest_ops"] == "theoretical_path"

    blast = compute_enhanced_blast_radius(ap, ad_data={"domain": "corp.local", "users": [{"sam_account_name": "u1"}, {"sam_account_name": "u2"}]}, assets=[{"ip": "10.0.0.1"}])
    assert blast["users_potentially_affected"] == 2 and blast["tier0_assets_exposed_count"] >= 1

    sim = simulate_remediation_scenario(ap, {"type": "remove_acl", "source": "bob"})
    assert sim["paths_eliminated"] == 1 and sim["risk_reduction_points"] > 0
    suite = run_default_remediation_simulations(ap)
    assert suite["simulated_only"] is True and suite["production_changes_made"] is False

    corr_rep, corr_f = correlate_identity_exposure(
        ad_data={"domain": "corp.local", "users": [{"sam_account_name": "svc_x", "service_principal_names": ["S/1"], "password_never_expires": True, "admin_count": 1, "supported_encryption_types": 4}]},
        findings=[],
    )
    assert corr_rep["compound_count"] == 1 and corr_f[0].finding_id == "TIRAD-CORR-001"

    xss_ap = correlate_attack_paths(acl_graph={"edges": [{"source": "<script>alert(1)</script>", "relation": "Evil<b>Rel</b>", "target": "Tier-0: Domain Admins", "evidence_state": "observed", "evidence_ref": "X1"}]})
    assert "<script>" not in render_chokepoint_svg(xss_ap) and "&lt;script&gt;" in render_chokepoint_svg(xss_ap)
    assert "<script>" not in render_topology_svg(xss_ap) and "<b>Rel</b>" not in render_chokepoint_svg(xss_ap)

    backup_ap = correlate_attack_paths(acl_graph={"edges": [{"source": "Zone:corp_user", "relation": "Net", "target": "Zone:backup", "evidence_state": "observed", "evidence_ref": "SEG"}]})
    assert backup_ap["tier0_path_count"] == 1 and backup_ap["paths"][0]["target_zone"] == "backup"


def test_full_lab_cross_plane_validation_exports_and_scale_benchmark(tmp_path: Path) -> None:
    snap = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    scope = ScopeEngine.from_lists(allowlist=["10.10.0.0/16"], denylist=["10.10.99.0/24"])
    ad_s, ad_f = run_ad_assessment(ad_data=snap, scope=scope)
    net_s, net_f = run_network_assessment(snapshot_data=snap, scope=scope, ldap_records=ad_s["ldap_records"], adcs_records=ad_s["adcs_cas"])
    all_f = ad_f + net_f
    all_f, val_sum = validate_findings(all_f, max_evidence_age_days=30)
    # E31 removes circular NTLM-correlation self-validation; non-corroborated single-source findings stay observed.
    assert val_sum["observed_count"] >= 1 and val_sum["inferred_count"] >= 1

    graph = build_attack_graph(acl_graph=ad_s["acl_graph"], segmentation_edges=net_s["segmentation_edges"], findings=all_f, assets=net_s["assets"])
    ap = correlate_attack_paths(graph=graph, max_depth=6, max_paths=50)
    ap = propagate_validation_to_attack_paths(ap, all_f)
    assert ap["tier0_path_count"] >= 8
    link_attack_paths_to_findings(all_f, ap)
    all_f, risk_sum = score_findings_business_risk(all_f, assets=net_s["assets"], attack_paths=ap)
    assert risk_sum["overall_risk_band"] == "Critical" and risk_sum["flat_east_west_detected"] is True
    for f in all_f:
        assert validate_finding_dod(f)[0] is True
    assert verify_no_unredacted_secrets([f.to_dict() for f in all_f])[0] is True

    arts = export_attack_path_artifacts(tmp_path / "m19", ap)
    assert hashlib.sha256(Path(arts["attack_paths_json"]).read_bytes()).hexdigest() == arts["file_sha256"]
    db_p = tmp_path / "m19.db"
    record_run(db_p, engagement_id="AP-LAB", scope_summary="10.10.0.0/16", assessment_mode="unauth", tool_version=__version__, findings=all_f, assets=net_s["assets"], attack_paths=ap, report_sha256=arts["content_sha256"])
    assert db_stats(db_p)["counts"]["attack_paths"] == ap["tier0_path_count"]

    # 560+ node performance benchmark
    big_edges = (
        [{"source": f"user_{i:04d}", "relation": "MemberOf", "target": f"ops_{i % 50:02d}", "evidence_state": "observed", "evidence_ref": "G"} for i in range(500)]
        + [{"source": f"ops_{g:02d}", "relation": "GenericWrite", "target": f"inter_{g % 10:02d}", "evidence_state": "observed", "evidence_ref": "A"} for g in range(50)]
        + [{"source": f"inter_{m:02d}", "relation": "WriteDACL", "target": "Tier-0: Domain Admins", "evidence_state": "observed", "evidence_ref": "A"} for m in range(10)]
    )
    t0 = time.perf_counter()
    big_ap = correlate_attack_paths(acl_graph={"edges": big_edges}, max_depth=5, max_paths=50, max_expansions=20000)
    assert time.perf_counter() - t0 < 5.0
    assert big_ap["total_nodes"] >= 550 and big_ap["tier0_path_count"] == 50
