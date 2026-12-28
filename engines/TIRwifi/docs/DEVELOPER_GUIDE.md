# TIRwifi Developer & Extension Guide

## 1. Repository Layout
- `tirwifi/core/`: Models (`models.py`), 12-table SQLite WAL storage (`storage.py`), safety guardrails (`safety.py`), encrypted vault & redaction (`secrets.py`), CVSS (`cvss.py`), compliance mapper (`compliance.py`), TIR ecosystem exchange (`ecosystem.py`), IEEE OUI/BT SIG registry (`oui.py`).
- `tirwifi/hardware/`: OS/driver capability detector (`capabilities.py`), pure-Python PCAP/PCAPNG + Radiotap + 802.11 IE/EAPOL parser (`pcap_parser.py`), multi-source Wi-Fi collector (`wifi_adapter.py`), Bluetooth/BLE collector (`bt_adapter.py`), bounded TCP/DNS/TLS prober (`network_probe.py`).
- `tirwifi/intel/`: Offline SQLite & online NVD CVE intelligence (`cve_manager.py`).
- `tirwifi/controllers/`: Authorized controller snapshot parser (`base.py`).
- `tirwifi/modules/`: 15 self-contained modules (`m01_discovery.py` through `m15_engagement.py`) inheriting `BaseWirelessModule`.
- `tirwifi/reporting/`: Jinja2 HTML/PDF templates + ReportLab fallback (`generator.py`), branding (`branding.py`).
- `tirwifi/engine/`: Full assessment orchestrator (`orchestrator.py`) and scheduled monitor (`scheduler.py`).
- `tirwifi/lab/`: Reproducible controlled wireless laboratory (`simulator.py`).

## 2. Adding a New Assessment Check
1. Inherit `BaseWirelessModule` (`tirwifi/modules/base.py`).
2. Tag every observation and finding with accurate `DetectionMethod` and `ValidationStatus`.
3. Never construct raw `Finding` dicts without calling `self.build_finding(...)` so CVSS, `SecretRedactor`, and `ComplianceMapper` apply automatically.
4. For any active network or controlled simulation check, accept `active_confirmed: bool = False` and enforce `SafetyGuard.assert_authorized(active_test=True, active_confirmed=active_confirmed)`.

## 3. Running Automated Tests & Linters
```bash
pytest
ruff check tirwifi tests
mypy tirwifi
```
