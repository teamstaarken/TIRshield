"""Tests for finding consolidation, safe PoC enrichment, and in.burgerking.android false-positive fixes."""

from __future__ import annotations

import zipfile
from pathlib import Path

from core.models import CheckStatus, Finding, Severity
from core.poc_and_merge import canonical_title_stem, consolidate_findings, enrich_pocs
from engines.static.advanced_threat_engine import AdvancedThreatEngine
from engines.static.asset_file_engine import AssetFileEngine
from engines.static.dex_analyzer import DexAnalyzer
from engines.static.framework_engine import FrameworkEngine, HERMES_MAGIC
from engines.static.privacy_engine import PrivacyEngine
from engines.static.secrets_engine import _FIREBASE_WEBCONFIG_RE


def _build_apk(path: Path, entries: dict[str, bytes]) -> str:
    with zipfile.ZipFile(path, "w") as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return str(path)


def test_canonical_stem_and_consolidate_findings_idempotent() -> None:
    raw = [
        Finding(
            check_id="AND-PLAT-08",
            title="Exported Unprotected Activity: com.example.MainActivity",
            category="MASVS-PLATFORM",
            tab_index=6,
            severity=Severity.HIGH,
            status=CheckStatus.FAIL,
            affected_component="com.example.MainActivity",
            description="Exported activity.",
            evidence="Component: com.example.MainActivity",
            remediation="Set exported=false.",
        ),
        Finding(
            check_id="AND-PLAT-08",
            title="Exported Unprotected Activity: com.example.DeepLinkActivity",
            category="MASVS-PLATFORM",
            tab_index=6,
            severity=Severity.HIGH,
            status=CheckStatus.FAIL,
            affected_component="com.example.DeepLinkActivity",
            description="Exported activity.",
            evidence="Component: com.example.DeepLinkActivity",
            remediation="Set exported=false.",
        ),
        Finding(
            check_id="STA-023",
            title="Insecure Random (classes.dex)",
            category="MASVS-CRYPTO",
            tab_index=3,
            severity=Severity.MEDIUM,
            status=CheckStatus.NEEDS_REVIEW,
            source_file="classes.dex",
            description="Weak PRNG.",
            evidence="java.util.Random in classes.dex",
            remediation="Use SecureRandom.",
        ),
        Finding(
            check_id="STA-023",
            title="Insecure Random (classes2.dex)",
            category="MASVS-CRYPTO",
            tab_index=3,
            severity=Severity.MEDIUM,
            status=CheckStatus.NEEDS_REVIEW,
            source_file="classes2.dex",
            description="Weak PRNG.",
            evidence="java.util.Random in classes2.dex",
            remediation="Use SecureRandom.",
        ),
        Finding(
            check_id="AND-CODE-02",
            title="Missing Stack Canary: libfoo.so",
            category="MASVS-CODE",
            tab_index=7,
            severity=Severity.LOW,
            status=CheckStatus.NEEDS_REVIEW,
            source_file="lib/arm64-v8a/libfoo.so",
            description="Missing canary.",
            evidence="Library: lib/arm64-v8a/libfoo.so",
            remediation="Compile with -fstack-protector-strong.",
        ),
        Finding(
            check_id="AND-CODE-02",
            title="Missing Stack Canary: libbar.so",
            category="MASVS-CODE",
            tab_index=7,
            severity=Severity.MEDIUM,
            status=CheckStatus.NEEDS_REVIEW,
            source_file="lib/arm64-v8a/libbar.so",
            description="Missing canary.",
            evidence="Library: lib/arm64-v8a/libbar.so",
            remediation="Compile with -fstack-protector-strong.",
        ),
    ]
    merged = consolidate_findings(raw)
    assert len(merged) == 3

    by_id = {f.check_id: f for f in merged}
    assert "2 occurrences" in by_id["AND-PLAT-08"].title
    assert "com.example.MainActivity" in by_id["AND-PLAT-08"].affected_component
    assert "com.example.DeepLinkActivity" in by_id["AND-PLAT-08"].affected_component
    assert by_id["AND-PLAT-08"].metadata["merged_count"] == 2
    assert by_id["STA-023"].metadata["merged_count"] == 2
    assert by_id["AND-CODE-02"].severity == Severity.MEDIUM
    assert canonical_title_stem(by_id["AND-CODE-02"].title) == "Missing Stack Canary"

    # Re-running consolidate_findings is idempotent
    merged_again = consolidate_findings(merged)
    assert len(merged_again) == 3


def test_enrich_pocs_attaches_safe_verification_commands() -> None:
    findings = [
        Finding(
            check_id="AND-NETW-01",
            title="Cleartext Traffic Allowed (usesCleartextTraffic=true)",
            category="MASVS-NETWORK",
            tab_index=5,
            severity=Severity.HIGH,
            status=CheckStatus.FAIL,
            description="Cleartext allowed.",
            evidence="usesCleartextTraffic=true",
        ),
        Finding(
            check_id="AND-PLAT-08",
            title="Exported Unprotected Activity (2 occurrences)",
            category="MASVS-PLATFORM",
            tab_index=6,
            severity=Severity.HIGH,
            status=CheckStatus.FAIL,
            affected_component="com.demo/.MainActivity",
            description="Exported.",
            evidence="Exported.",
            metadata={"merged_locations": ["com.demo/.MainActivity"]},
        ),
        Finding(
            check_id="STA-023",
            title="Insecure Random",
            category="MASVS-CRYPTO",
            tab_index=3,
            severity=Severity.MEDIUM,
            status=CheckStatus.NEEDS_REVIEW,
            description="Weak PRNG.",
            evidence="java.util.Random",
        ),
        Finding(
            check_id="AND-NETW-01",
            title="TLS Strong",
            category="MASVS-NETWORK",
            tab_index=5,
            severity=Severity.INFO,
            status=CheckStatus.PASS,
            description="Pass item.",
            evidence="OK",
        ),
    ]
    out = enrich_pocs(findings, package_name="com.demo", apk_name="demo.apk")
    assert "aapt2 dump xmltree demo.apk" in out[0].poc_command
    assert out[0].poc_expected and out[0].retest_procedure
    assert "adb shell am start -n com.demo/.MainActivity" in out[1].poc_command
    assert "java.util.Random" in out[2].poc_command
    assert not out[3].poc_command  # PASS items stay untouched


def test_hermes_magic_and_debugprobes_false_positives_fixed(tmp_path: Path) -> None:
    apk = _build_apk(
        tmp_path / "sample.apk",
        {
            "assets/index.android.bundle": HERMES_MAGIC + b"AsyncStorage\x00hello world",
            "DebugProbesKt.bin": b"\x00" * 64,
            "kotlin/internal/metadata.bin": b"\x00" * 32,
            "assets/models/classifier.tflite": b"TFL3" + b"\x00" * 32,
        },
    )
    eng = AdvancedThreatEngine(apk, "<manifest package='com.demo'/>")
    findings = eng.audit_all_advanced_threats()
    assert not any(f.check_id == "ADV-HYB-01" for f in findings)
    ai_findings = [f for f in findings if "AI/ML" in f.title or "classifier.tflite" in f.evidence]
    assert not any("DebugProbesKt.bin" in (f.evidence or "") for f in findings)
    assert not any("metadata.bin" in (f.evidence or "") for f in findings)
    assert any("classifier.tflite" in f.title or "classifier.tflite" in (f.evidence or "") for f in ai_findings)


def test_framework_secret_regex_ignores_minified_js_identifiers(tmp_path: Path) -> None:
    apk = _build_apk(
        tmp_path / "rn.apk",
        {
            "assets/index.android.bundle": (
                HERMES_MAGIC
                + b"\x00AuthTokenExpiryclientHeightScrollView\x00ApiKeygoogleMapIdMarker\x00"
            ),
        },
    )
    findings, details = FrameworkEngine(apk).audit()
    assert details["details"]["react_native"]["hermes_bytecode"] is True
    assert not any(f.check_id == "TIR-RN-SECRETS" for f in findings)

    # Real assignment with explicit separator DOES trigger without crashing on tuple capture
    apk_real = _build_apk(
        tmp_path / "rn_real.apk",
        {
            "assets/index.android.bundle": (
                HERMES_MAGIC + b'\x00api_key = "AbCdEfGhIjKlMnOpQrStUv1234"\x00'
            ),
        },
    )
    findings_real, _ = FrameworkEngine(apk_real).audit()
    assert any(f.check_id == "TIR-RN-SECRETS" for f in findings_real)


def test_nonprod_allowlist_and_firebase_webconfig_bound(tmp_path: Path) -> None:
    apk = _build_apk(
        tmp_path / "docs.apk",
        {
            "assets/help.txt": b"Docs: https://react.dev/reference and https://dev.vitejs.dev/guide\n",
        },
    )
    findings = AssetFileEngine(apk).audit_assets_and_resources()
    assert not any(f.check_id == "AND-RECON-05" for f in findings)

    blob = "https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=FAKEKEY1234567890RollOutRighttps://localhost:8080"
    m = _FIREBASE_WEBCONFIG_RE.search(blob)
    assert m is not None
    assert "localhost" not in m.group(0)


def test_dex_analyzer_filters_jdk_and_android_sdk_classes() -> None:
    blob = (
        "Ljava/io/InvalidObjectException;"
        "Lcom/acme/auth/TokenHelper;->build("
        "Landroid/renderscript/ScriptIntrinsicBlur;"
        "Landroid/provider/Settings;"
        "TARGET_POS"
    )
    cls_name, method_name = DexAnalyzer._extract_context(blob, blob.index("TARGET_POS"))
    assert cls_name == "com.acme.auth.TokenHelper"
    assert method_name == "build"


def test_privacy_aaid_finding_includes_remediation(tmp_path: Path) -> None:
    apk = _build_apk(
        tmp_path / "priv.apk",
        {
            "classes.dex": b"com/google/android/gms/ads/identifier/AdvertisingIdClient",
        },
    )
    findings = PrivacyEngine(apk, []).audit_tab09_privacy()
    aaid = [f for f in findings if f.check_id == "AND-PRIV-03"]
    assert aaid
    assert all(bool(f.remediation) for f in aaid)
