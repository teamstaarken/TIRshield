"""Optional online vulnerability intelligence updater (CISA KEV & FIRST EPSS).

Offline-first guarantee: never called automatically during offline assessments;
gracefully reports errors without breaking the platform.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import httpx

from tirfirewall.intelligence.store import IntelligenceStore

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
FIRST_EPSS_URL = "https://api.first.org/data/v1/epss"


def refresh_kev_and_epss(
    store: IntelligenceStore,
    timeout_seconds: float = 20.0,
) -> dict[str, Any]:
    """Fetch CISA KEV flags and FIRST EPSS probabilities for tracked CVEs."""
    updated_kev = 0
    updated_epss = 0
    errors: list[str] = []
    ts = datetime.now(UTC).isoformat()
    tracked_cves = [
        r[0] for r in store.conn.execute("SELECT DISTINCT cve_id FROM advisories").fetchall()
    ]

    with httpx.Client(timeout=timeout_seconds, verify=True, follow_redirects=False) as client:
        # CISA KEV
        try:
            resp = client.get(CISA_KEV_URL)
            resp.raise_for_status()
            kev_data = resp.json()
            kev_set = {v.get("cveID") for v in kev_data.get("vulnerabilities", []) if v.get("cveID")}
            for cve in tracked_cves:
                if cve in kev_set:
                    store.conn.execute(
                        "UPDATE advisories SET cisa_kev=1, retrieved_at=? WHERE cve_id=?", (ts, cve)
                    )
                    updated_kev += 1
            store.conn.commit()
        except Exception as exc:
            errors.append(f"CISA KEV refresh failed: {exc}")

        # FIRST EPSS
        if tracked_cves:
            try:
                resp = client.get(FIRST_EPSS_URL, params={"cve": ",".join(tracked_cves[:100])})
                resp.raise_for_status()
                epss_data = resp.json()
                for entry in epss_data.get("data", []):
                    cve = entry.get("cve")
                    val = entry.get("epss")
                    if cve and val is not None:
                        store.conn.execute(
                            "UPDATE advisories SET epss_score=?, retrieved_at=? WHERE cve_id=?",
                            (float(val), ts, cve),
                        )
                        updated_epss += 1
                store.conn.commit()
            except Exception as exc:
                errors.append(f"FIRST EPSS refresh failed: {exc}")

    return {
        "updated_kev": updated_kev,
        "updated_epss": updated_epss,
        "tracked_cves": len(tracked_cves),
        "errors": errors,
        "timestamp": ts,
    }
