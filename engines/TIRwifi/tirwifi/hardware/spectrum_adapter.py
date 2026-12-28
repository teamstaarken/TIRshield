"""External RF Spectrum Hardware Adapter (RTL-SDR `rtl_power`, MetaGeek Wi-Spy/Chanalyzer CSV & JSON)."""

from __future__ import annotations

import csv
import io
import json
import platform
import shutil
import statistics
import subprocess
from pathlib import Path
from typing import Any

from ..core.models import Band, CapabilityStatus, RFSpectrumObservation
from .pcap_parser import freq_to_band_and_channel


def detect_spectrum_hardware(*, allow_subprocess: bool = True) -> dict[str, Any]:
    """Detect attached SDR / Wi-Spy spectrum hardware without overclaiming availability."""
    rtl_bin = shutil.which("rtl_power") or shutil.which("rtl_test")
    soapy_bin = shutil.which("SoapySDRUtil")
    spectool_bin = shutil.which("spectool_raw")
    devices: list[str] = []

    if allow_subprocess:
        if platform.system() == "Windows":
            proc = subprocess.run(
                [
                    "powershell",
                    "-NoProfile",
                    "-Command",
                    "Get-PnpDevice -PresentOnly -ErrorAction SilentlyContinue | "
                    "Where-Object { $_.FriendlyName -match 'RTL283|HackRF|Wi-Spy|Ettus|USRP|BladeRF|SDR' } | "
                    "Select-Object -ExpandProperty FriendlyName",
                ],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            devices.extend(ln.strip() for ln in (proc.stdout or "").splitlines() if ln.strip())
        elif rtl_bin:
            proc = subprocess.run(["rtl_test", "-t"], capture_output=True, text=True, timeout=4, check=False)
            combined = (proc.stdout or "") + (proc.stderr or "")
            if proc.returncode == 0 or "Found 1 device" in combined or "Found 2 device" in combined:
                devices.append("RTL-SDR USB Device")

    available = bool(devices)
    return {
        "available": available,
        "status": CapabilityStatus.SUPPORTED if available else CapabilityStatus.REQUIRES_EXTERNAL_HARDWARE,
        "tools_found": [t for t in ("rtl_power" if rtl_bin else "", "SoapySDRUtil" if soapy_bin else "", "spectool_raw" if spectool_bin else "") if t],
        "devices": devices,
    }


def parse_rtl_power_csv(
    csv_text: str,
    *,
    engagement_id: str = "",
    hardware_source: str = "RTL-SDR (rtl_power)",
    interference_threshold_db: float = -45.0,
) -> list[RFSpectrumObservation]:
    """Parse standard `rtl_power` CSV sweeps into RFSpectrumObservation records."""
    by_band_ch: dict[tuple[Band, int], list[float]] = {}
    reader = csv.reader(io.StringIO(csv_text))
    for row in reader:
        if len(row) < 7 or row[0].strip().startswith("#"):
            continue
        try:
            hz_low = float(row[2].strip())
            hz_step = float(row[4].strip())
            powers = [float(x.strip()) for x in row[6:] if x.strip()]
        except ValueError:
            continue
        if not powers:
            continue
        for idx, p_db in enumerate(powers):
            freq_mhz = int(round((hz_low + idx * hz_step) / 1_000_000.0))
            band, ch = freq_to_band_and_channel(freq_mhz)
            if band == Band.UNKNOWN or ch <= 0:
                continue
            by_band_ch.setdefault((band, ch), []).append(p_db)

    observations: list[RFSpectrumObservation] = []
    for (band, ch), vals in sorted(by_band_ch.items(), key=lambda kv: (kv[0][0].value, kv[0][1])):
        noise_dbm = int(round(statistics.median(vals)))
        max_db = max(vals)
        busy_cnt = sum(1 for v in vals if v >= (noise_dbm + 15.0) or v >= interference_threshold_db)
        util_pct = round(min(100.0, (busy_cnt / len(vals)) * 100.0), 1)
        non_wifi = max_db >= interference_threshold_db and util_pct >= 50.0
        observations.append(
            RFSpectrumObservation(
                engagement_id=engagement_id,
                band=band,
                channel=ch,
                frequency_mhz=(2407 + ch * 5) if band == Band.BAND_2_4GHZ else ((5950 + ch * 5) if band == Band.BAND_6GHZ else (5000 + ch * 5)),
                channel_utilization_pct=util_pct,
                noise_floor_dbm=noise_dbm,
                non_wifi_interference_detected=non_wifi,
                interference_source="Broadband/CW RF Energy (SDR Sweep)" if non_wifi else "",
                hardware_source=hardware_source,
                capability_status=CapabilityStatus.SUPPORTED,
            )
        )
    return observations


def load_spectrum_file(path: Path, *, engagement_id: str = "") -> list[RFSpectrumObservation]:
    """Load either TIRwifi JSON spectrum captures or `rtl_power` / Wi-Spy CSV sweeps."""
    p = Path(path)
    if p.suffix.lower() == ".csv":
        return parse_rtl_power_csv(p.read_text(encoding="utf-8", errors="replace"), engagement_id=engagement_id)
    raw = json.loads(p.read_text(encoding="utf-8"))
    items = raw.get("rf_observations", raw if isinstance(raw, list) else [])
    out: list[RFSpectrumObservation] = []
    for item in items:
        obs = RFSpectrumObservation.model_validate(item)
        obs.engagement_id = engagement_id
        out.append(obs)
    return out


def run_live_rtl_power_sweep(
    *,
    freq_range: str = "2400M:2485M:1M",
    duration_sec: int = 5,
    engagement_id: str = "",
) -> list[RFSpectrumObservation]:
    """Run a short bounded read-only `rtl_power` sweep when hardware is present."""
    if not shutil.which("rtl_power"):
        raise RuntimeError("External `rtl_power` tool/SDR hardware is not available.")
    proc = subprocess.run(
        ["rtl_power", "-f", freq_range, "-i", "1s", "-e", f"{max(2, duration_sec)}s", "-"],
        capture_output=True,
        text=True,
        timeout=max(10, duration_sec + 8),
        check=False,
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        raise RuntimeError(f"rtl_power sweep failed: {(proc.stderr or '').strip()}")
    return parse_rtl_power_csv(proc.stdout, engagement_id=engagement_id)
