# TIRwifi Controlled Wireless Laboratory Validation Guide

## 1. Laboratory Topology & Reproducible Scenarios
TIRwifi ships an automated, isolated, reproducible laboratory simulator (`tirwifi/lab/simulator.py`) covering all Section 9 SOW requirements without emitting unauthorized RF interference:

| Lab Component | Simulated Artifact / Fixture | Expected Validation Outcome |
|---|---|---|
| **WPA2-Personal Test Network** | `Corp-WiFi-Legacy` (`00:1E:13:44:55:66`) in `lab_capture.pcap` | Detects WPS enabled, PMF disabled, and non-disclosing weak PSK policy flag |
| **WPA3-Personal Test Network** | `Corp-WPA3-Lab` (`00:0B:86:77:88:99`) in `lab_capture.pcap` | Protocol-specific SAE check detects missing H2E (`CVE-2019-9494`), avoids WPA2 cracking assumptions |
| **WPA-Enterprise Environment** | `Corp-Enterprise` (`00:0B:86:11:22:33`) + EAPOL LEAP + RADIUS config | Detects weak EAP (`LEAP`), legacy UDP RADIUS, and EAP downgrade allowance |
| **Guest & Corporate VLANs** | Ephemeral loopback TCP socket fixtures (`start_lab_network_fixtures`) | Flags reachable simulated internal TCP service (`Confirmed`), passes closed isolated port |
| **Authorized Rogue AP Simulation** | `02:AA:BB:CC:DD:EE` broadcasting `Corp-Enterprise` + `lab_controller.json` | Classified `confirmed_rogue`; external neighbor `Airtel_Neighbor_5G` classified `neighbor_unknown` (0 FP) |
| **Controlled Evil Twin Simulation** | Loopback TLS server with `TIRWIFI-SYNTHETIC-UNTRUSTED-CA` + test profiles | Confirms insecure Windows profile lacks CA/SAN pinning without collecting real credentials |
| **Bluetooth & BLE Test Devices** | `lab_bluetooth.json` (Beacon, Legacy BT2 Scanner, Exposed GATT Lock) | Flags legacy BT2 & exposed GATT; benign discoverable beacon produces 0 findings |
| **Multi-OS Client Profiles** | Windows WLAN XML (`insecure` + `open-auto`) + Linux `.nmconnection` | Flags missing cert validation & open auto-connect; validates hardened Linux profile |

## 2. Executing Laboratory Validation
```bash
tirwifi lab run --engagement-id ENG-LAB-001 --output-dir ./tirwifi_outputs/lab_reports
```
Or via pytest:
```bash
pytest tests/integration/test_controlled_lab_validation.py
```
