"""Regression tests for TIR Android v1.2 MAPT gap upgrades (TMS, WMS, Velocity, DMS, FocalX)."""

from __future__ import annotations

import zipfile
from pathlib import Path
from unittest.mock import patch

from engines.dynamic.component_audit_engine import ComponentAuditEngine
from engines.dynamic.logcat_watcher import LogcatWatcher
from engines.dynamic.memory_dump_scanner import scan_memory_dump_file
from engines.static.asset_file_engine import AssetFileEngine
from engines.static.code_resilience_engine import CodeResilienceEngine, EnhancedNativeEngine
from engines.static.intake_engine import IntakeEngine
from engines.static.rules.deeplink_analyzer import DeepLinkSecurityAnalyzer


def _build_synthetic_apk(apk_path: Path) -> None:
    dex_blob = (
        b"dex\n035\x00"
        b"Landroid/util/Log;->v(Ljava/lang/String;Ljava/lang/String;)I "
        b"HttpLoggingInterceptor LEVEL BODY "
        b"client_credentials client_secret "
        b"BarcodeEncoder getVin "
    )
    elf_blob = b"\x7fELF" + (b"\x00" * 64) + b".symtab .debug_info"
    with zipfile.ZipFile(apk_path, "w") as zf:
        zf.writestr("classes.dex", dex_blob)
        zf.writestr("lib/arm64-v8a/libsdk.so", elf_blob)
        zf.writestr(
            "assets/profile_dev.json",
            '{"is_superuser": true, "email": "QUJDREVGR0hJSktMTU5PUA==", "phone_number": "9876543210"}',
        )
        zf.writestr(
            "assets/profile_prod.json",
            '{"is_staff": true, "email": "QUJDREVGR0hJSktMTU5PUA==", "backend": "https://preprod.backend.example.com"}',
        )


def test_asset_engine_flags_seed_profiles_repeated_cipher_and_preprod(tmp_path: Path) -> None:
    apk = tmp_path / "sample.apk"
    _build_synthetic_apk(apk)
    findings = AssetFileEngine(str(apk)).audit_assets_and_resources()
    titles = " | ".join(f.title for f in findings)
    assert "Seed/Demo Profile Data" in titles
    assert "Identical Encoded User Identifiers" in titles
    assert "Non-Production Backend Reference" in titles


def test_code_resilience_and_native_detect_logv_okhttp_oauth_qr_and_unstripped_so(tmp_path: Path) -> None:
    apk = tmp_path / "sample.apk"
    _build_synthetic_apk(apk)
    res_findings = CodeResilienceEngine(str(apk)).audit_tab08_resilience()
    cids = {f.check_id for f in res_findings}
    assert {"AND-RESL-06", "AND-LOGM-01", "AND-LOGM-02", "AND-RECON-04", "AND-CODE-05"}.issubset(cids)

    nat_findings = EnhancedNativeEngine(str(apk)).audit_native_libraries()
    assert any(f.check_id == "AND-CODE-07" and "Unstripped" in f.title for f in nat_findings)


def test_intake_flags_personal_cn_cert() -> None:
    findings = IntakeEngine.audit_intake_findings(
        {
            "signing_schemes": ["v2"],
            "sha256": "abc",
            "sha512": "def",
            "certificate": {"subject": "CN=Pritam Bolenwar, O=Acme", "issuer": "CN=Pritam Bolenwar"},
        }
    )
    assert any("Individual Developer Identity" in f.title for f in findings)


def test_deeplink_logcat_pm_clear_guard_and_memory_dump_redaction(tmp_path: Path) -> None:
    dl = DeepLinkSecurityAnalyzer.audit_manifest_and_bytecode(
        "<manifest/>",
        {"classes.dex": "getQueryParameter callbackURL SharedPreferences putString"},
    )
    assert any("Token/CallbackURL" in f.title for f in dl)

    lw = LogcatWatcher()
    assert lw.sensitive_patterns["Analytics / User ID Log Leakage"].search("FocalxAnalytics: screen_view user_id=abc123")

    comp = ComponentAuditEngine("com.example.app")
    assert comp.audit_unauth_activity_launch(".MainActivity") == []
    with patch.object(comp, "_adb_exec", return_value="Status: ok") as m_exec:
        out = comp.audit_unauth_activity_launch(".MainActivity", allow_pm_clear=True)
        assert len(out) == 1 and m_exec.call_count == 2

    dump = tmp_path / "memdump.data"
    dump.write_bytes(
        b"Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1MSJ9.signature12345 "
        b'{"password":"SuperSecretValue99"} https://api.example.com/oauth/token'
    )
    assert scan_memory_dump_file(dump) == []
    mem_findings = scan_memory_dump_file(dump, opt_in=True)
    assert len(mem_findings) == 3
    joined_ev = " ".join(f.evidence for f in mem_findings)
    assert "SuperSecretValue99" not in joined_ev
