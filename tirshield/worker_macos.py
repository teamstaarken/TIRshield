"""Optional lightweight macOS worker node for remote TIRiOS job dispatch.

Run on a macOS host with `tir-ios` installed and (optionally) a paired iOS device:
    TIRSHIELD_WORKER_TOKEN=<strong-secret> python -m tirshield.worker_macos --host 0.0.0.0 --port 8791
"""

from __future__ import annotations

import argparse
import hmac
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from fastapi import FastAPI, File, Form, Header, HTTPException, UploadFile

from tirshield.security import sanitize_filename, sha256_file

app = FastAPI(title="TIRshield macOS TIRiOS Worker Node", version="1.0.0")


def _verify_token(authorization: str | None) -> None:
    expected = os.environ.get("TIRSHIELD_WORKER_TOKEN", "").strip()
    if not expected:
        return  # Operator may bind to loopback/private tunnel; recommend setting token
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="Missing bearer token.")
    provided = authorization[7:].strip()
    if not hmac.compare_digest(provided, expected):
        raise HTTPException(status_code=403, detail="Invalid worker token.")


@app.get("/health")
def health() -> dict[str, str]:
    tir_ios_bin = shutil.which("tir-ios") or ""
    return {
        "status": "ok",
        "worker": "macos-tir-ios",
        "tir_ios_found": "true" if tir_ios_bin else "false",
    }


@app.post("/api/v1/tir-ios/scan")
async def scan_ipa(
    artifact: UploadFile = File(...),
    engagement_id: str = Form("ENG-REMOTE"),
    job_id: str = Form("JOB-REMOTE"),
    mode: str = Form("sast"),
    authorization: str | None = Header(default=None),
) -> dict:
    _verify_token(authorization)
    tir_ios_bin = shutil.which("tir-ios")
    if not tir_ios_bin:
        raise HTTPException(status_code=503, detail="tir-ios CLI not found on macOS worker PATH.")
    safe_name = sanitize_filename(artifact.filename or "app.ipa", "app.ipa")
    if not safe_name.lower().endswith(".ipa"):
        raise HTTPException(status_code=400, detail="Only .ipa artifacts are accepted.")
    with tempfile.TemporaryDirectory(prefix="tirshield_ios_") as tmp:
        tmp_path = Path(tmp)
        ipa_path = tmp_path / safe_name
        data = await artifact.read()
        if len(data) > 500 * 1024 * 1024:
            raise HTTPException(status_code=413, detail="IPA exceeds 500MB worker limit.")
        ipa_path.write_bytes(data)
        out_json = tmp_path / "report.json"
        cmd = [tir_ios_bin, "scan", str(ipa_path), "-o", str(out_json)]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=600, shell=False)
        if proc.returncode != 0 or not out_json.exists():
            raise HTTPException(
                status_code=500,
                detail=(proc.stderr or proc.stdout or "tir-ios scan failed")[:1000],
            )
        import json

        report = json.loads(out_json.read_text(encoding="utf-8", errors="replace"))
        return {
            "engagement_id": engagement_id,
            "job_id": job_id,
            "mode": mode,
            "artifact_sha256": sha256_file(ipa_path),
            "report": report,
        }


def main() -> None:
    import uvicorn

    parser = argparse.ArgumentParser(description="TIRshield optional macOS TIRiOS worker node")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8791)
    args = parser.parse_args()
    uvicorn.run(app, host=args.host, port=args.port)


if __name__ == "__main__":
    main()
