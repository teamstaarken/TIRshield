"""Tests for smart routing, artifact detection, and security utilities."""

from __future__ import annotations

import zipfile
from pathlib import Path

import pytest

from tirshield.models import ArtifactRecord
from tirshield.router import build_routing_plan, detect_artifact_kind
from tirshield.security import (
    ensure_within_dir,
    redact_command_args,
    redact_secrets,
    safe_extract_zip,
    sanitize_filename,
)


def _art(name: str, kind: str, ext: str | None = None) -> ArtifactRecord:
    return ArtifactRecord(
        id=f"ART-{name}",
        engagement_id="ENG-TEST",
        original_name=name,
        stored_path=f"/tmp/{name}",
        extension=ext or Path(name).suffix.lower(),
        size_bytes=123,
        sha256="a" * 64,
        detected_kind=kind,
    )


def test_router_artifact_dispatch_all_types() -> None:
    cases = [
        (_art("bank.apk", "android_package"), "tir"),
        (_art("app.ipa", "ios_package"), "tir_ios"),
        (_art("client.exe", "thick_client_artifact"), "tirtcp"),
        (_art("traffic.pcapng", "thick_client_artifact"), "tirtcp"),
        (_art("store.sqlite", "database_file"), "tirdb"),
        (_art("api.graphql", "api_spec"), "tirweb"),
        (_art("repo.zip", "source_archive"), "tirscr"),
        (_art("llm_manifest.yaml", "llm_manifest"), "tirllm"),
        (_art("cloud_posture.json", "cloud_snapshot"), "tircloud"),
    ]
    for artifact, expected in cases:
        plan = build_routing_plan("Assess uploaded artifact", [artifact])
        ids = [d.engine_id for d in plan.decisions]
        assert expected in ids, f"{artifact.original_name} did not route to {expected}: {ids}"


def test_router_prompt_entities_and_multi_engine_synthesis() -> None:
    plan = build_routing_plan(
        "Assess https://api.acme.in/graphql, OSINT on acme.in and security@acme.in, plus postgres://user:pass@10.0.0.5/db"
    )
    ids = {d.engine_id for d in plan.decisions}
    assert {"tirweb", "siig", "tirdb", "staarken_ai"}.issubset(ids)
    assert "https://api.acme.in/graphql" in plan.extracted_urls
    assert "security@acme.in" in plan.extracted_emails
    assert len(plan.extracted_db_targets) == 1


def test_router_keywords_wifi_cloud_llm_scr_siig_cin() -> None:
    assert "tirwifi" in {d.engine_id for d in build_routing_plan("Audit corporate Wi-Fi WPA3 and BLE").decisions}
    assert "tircloud" in {d.engine_id for d in build_routing_plan("Check AWS IAM arn:aws:s3:::prod-bucket posture").decisions}
    assert "tirllm" in {d.engine_id for d in build_routing_plan("Run defensive RAG guardrail audit on chatbot").decisions}
    assert "tirscr" in {d.engine_id for d in build_routing_plan("Run SAST and SCA secrets scan on repo").decisions}
    assert "tirinfra" in {d.engine_id for d in build_routing_plan("Audit FortiGate firewall, Hikvision CCTV, and VLAN segmentation").decisions}
    siig_plan = build_routing_plan("Lookup CIN U72900MH2020PTC123456 and GSTIN 27AABCU9603R1ZM")
    assert "siig" in {d.engine_id for d in siig_plan.decisions}

    offline_osint = build_routing_plan(
        "Run offline OSINT reconnaissance on staarkeninfosec.com and summarize external exposure",
        offline_mode=True,
    )
    osint_ids = {d.engine_id for d in offline_osint.decisions}
    assert "siig" in osint_ids
    assert "staarken_ai" in osint_ids
    assert "tirweb" not in osint_ids


def test_detect_artifact_kind_sniffing(tmp_path: Path) -> None:
    openapi = tmp_path / "spec.yaml"
    openapi.write_text("openapi: 3.0.3\ninfo:\n  title: Test\n", encoding="utf-8")
    assert detect_artifact_kind(openapi) == "api_spec"

    llm_manifest = tmp_path / "llm_manifest.yaml"
    llm_manifest.write_text("provider_type: ollama\nmodel_name: llama3\nguardrails: enabled\n", encoding="utf-8")
    assert detect_artifact_kind(llm_manifest) == "llm_manifest"


def test_secret_redaction_and_command_masking() -> None:
    raw = "AWS=AKIAIOSFODNN7EXAMPLE token=ghp_1234567890abcdefghij12345 uri=postgres://admin:S3cr3t!@db:5432/app"
    red = redact_secrets(raw)
    assert "AKIAIOSFODNN7EXAMPLE" not in red
    assert "ghp_1234567890abcdefghij12345" not in red
    assert "S3cr3t!" not in red

    cmd_preview = redact_command_args(["tirdb", "assess", "--password", "TopSecret!", "--api-key=MyKey123"])
    assert "TopSecret!" not in cmd_preview
    assert "MyKey123" not in cmd_preview


def test_filename_sanitization_and_traversal_guards(tmp_path: Path) -> None:
    assert ".." not in sanitize_filename("..\\..\\Windows\\system32\\cmd.exe")
    assert sanitize_filename("CON.txt").startswith("file_")
    with pytest.raises(ValueError):
        ensure_within_dir(tmp_path, tmp_path / ".." / "escape.txt")


def test_safe_extract_zip_blocks_zip_slip(tmp_path: Path) -> None:
    bad_zip = tmp_path / "evil.zip"
    with zipfile.ZipFile(bad_zip, "w") as zf:
        zf.writestr("../escape.txt", "boom")
    with pytest.raises(ValueError, match="Zip-Slip"):
        safe_extract_zip(bad_zip, tmp_path / "out")

    good_zip = tmp_path / "good.zip"
    with zipfile.ZipFile(good_zip, "w") as zf:
        zf.writestr("src/app.py", "print('ok')\n")
    dest = safe_extract_zip(good_zip, tmp_path / "good_out")
    assert (dest / "src" / "app.py").exists()
