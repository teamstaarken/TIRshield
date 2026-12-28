# TIRwifi Hardware, OS Compatibility & Spectrum Regulatory Matrix (v2.0)

## 1. Operating System Feature Parity (Honest Platform Boundaries)

| Capability | Windows 10/11 / Server | Linux (Ubuntu/Debian/RHEL/Kali) | Capability Classification |
|---|---|---|---|
| **Standard Wi-Fi Discovery (`M01`)** | `Yes` (`netsh wlan`) | `Yes` (`iw`/`nmcli`) | `SUPPORTED` (2.4/5 GHz; 6 GHz NIC dependent) |
| **Raw 802.11 Monitoring (`M16`)** | Adapter/Npcap dependent (typically `REQUIRES_EXTERNAL_HARDWARE`) | Adapter/driver dependent (`mac80211` monitor) | `SUPPORTED` / `PARTIAL` / `REQUIRES_EXTERNAL_HARDWARE` |
| **Packet Capture Analysis** | `Yes` (imported `.pcap`/`.pcapng`/CSV) | `Yes` (live capture + imported `.pcap`/`.pcapng`) | `SUPPORTED` |
| **RF Spectrum Non-Wi-Fi Analysis (`M17`)** | `REQUIRES_EXTERNAL_HARDWARE` (Wi-Fi NIC offers Wi-Fi heuristic only) | `REQUIRES_EXTERNAL_HARDWARE` | `PARTIAL` (Wi-Fi) / `REQUIRES_EXTERNAL_HARDWARE` (non-Wi-Fi) |
| **Zigbee / Thread Discovery (`M20`)** | `REQUIRES_EXTERNAL_HARDWARE` (requires IEEE 802.15.4 radio) | `REQUIRES_EXTERNAL_HARDWARE` | `REQUIRES_EXTERNAL_HARDWARE` |
| **Bluetooth Discovery (`M07`)** | `Yes` (supported BT hardware / PnP) | `Yes` (BlueZ `bluetoothctl`/`hciconfig`) | `SUPPORTED` |
| **BLE GATT Testing (`M23`)** | Supported hardware / WinRT `bleak` API dependent | Supported hardware / BlueZ `bleak` dependent | `SUPPORTED` / `REQUIRES_EXTERNAL_HARDWARE` |
| **Network Isolation Validation (`M06`/`M19`)** | `Yes` | `Yes` | `SUPPORTED` |
| **Controller Config Analysis (`M08`/`M22`)** | `Yes` | `Yes` | `SUPPORTED` |
| **Secret Vault OS Protection** | Windows DPAPI (`CryptProtectData`) | OS Secret Service (`keyring`) / ACL fallback | `SUPPORTED` |

## 2. 5-State Hardware Capability Classification
`tirwifi doctor` classifies every wireless subsystem explicitly:
- `SUPPORTED`: Full capability verified on current OS/driver/hardware.
- `PARTIAL`: High-level scan/heuristic available; raw frame or sensor depth unavailable.
- `UNSUPPORTED`: Platform or driver lacks the capability (e.g., frame injection on Windows native driver).
- `NOT_TESTED`: Validated capability was not executed in the current run.
- `REQUIRES_EXTERNAL_HARDWARE`: Capability requires dedicated external hardware (Linux monitor NIC, Wi-Spy/SDR spectrum analyzer, IEEE 802.15.4 Zigbee/Thread dongle).

## 3. Spectrum & Regulatory Compliance (India WPC / DoT)
- **2.4 GHz ISM Band (`2400–2483.5 MHz`)**: Channels `1–13` allowed; Channel `14` prohibited.
- **5 GHz License-Exempt Bands**: UNII-1 (`36–48`), UNII-2/2e (`52–64`, `100–144` DFS), UNII-3 (`149–165`).
- **6 GHz Lower Band (`5925–6425 MHz`)**: Channels `1–93`; mandatory WPA3/OWE and PMF (`802.11w` Required).
