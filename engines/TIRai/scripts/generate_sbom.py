"""Generate CycloneDX-lite SBOM and third-party license register across core & engine locks."""

import importlib.metadata as meta
import json
from datetime import UTC, datetime
from pathlib import Path


def _parse_pip_lock(lock_path: Path, scope: str) -> list[dict[str, str]]:
    items: list[dict[str, str]] = []
    if not lock_path.is_file():
        return items
    for raw in lock_path.read_text(encoding="utf-8-sig").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "==" in line:
            name, ver = line.split("==", 1)
            ver_clean = ver.split(";")[0].strip()
            items.append(
                {
                    "scope": scope,
                    "name": name.strip(),
                    "version": ver_clean,
                    "purl": f"pkg:pypi/{name.strip().lower()}@{ver_clean}",
                    "license": "see-upstream-lock",
                }
            )
    return items


def _parse_npm_lock(lock_path: Path) -> list[dict[str, str]]:
    items: list[dict[str, str]] = []
    if not lock_path.is_file():
        return items
    data = json.loads(lock_path.read_text(encoding="utf-8"))
    for pkg_path, info in sorted(data.get("packages", {}).items()):
        if not pkg_path:
            continue
        name = pkg_path.split("node_modules/")[-1]
        ver = str(info.get("version", "unknown"))
        lic = info.get("license", "see-npm-package")
        items.append(
            {
                "scope": "engine:promptfoo",
                "name": name,
                "version": ver,
                "purl": f"pkg:npm/{name}@{ver}",
                "license": str(lic),
            }
        )
    return items


def _collect_core() -> list[dict[str, str]]:
    items: list[dict[str, str]] = []
    for dist in sorted(meta.distributions(), key=lambda d: (d.metadata["Name"] or "").lower()):
        name = dist.metadata["Name"] or "unknown"
        ver = dist.version
        lic = (
            dist.metadata.get("License-Expression")
            or dist.metadata.get("License")
            or "unknown"
        )
        lic_line = str(lic).splitlines()[0].strip()[:80] or "unknown"
        items.append(
            {
                "scope": "core-python",
                "name": name,
                "version": ver,
                "purl": f"pkg:pypi/{name.lower()}@{ver}",
                "license": lic_line,
            }
        )
    return items


def main() -> None:
    repo = Path(__file__).resolve().parents[1]
    core = _collect_core()
    garak = _parse_pip_lock(repo / "engines" / "garak" / "requirements.lock", "engine:garak")
    pyrit = _parse_pip_lock(repo / "engines" / "pyrit" / "requirements.lock", "engine:pyrit")
    pf = _parse_npm_lock(repo / "engines" / "promptfoo" / "package-lock.json")

    all_components = core + garak + pyrit + pf
    sbom = {
        "bomFormat": "CycloneDX-Lite",
        "specVersion": "1.5-lite",
        "metadata": {
            "timestamp": datetime.now(UTC).isoformat(),
            "component": {"name": "tirai", "version": "2.0.0"},
        },
        "counts": {
            "core_python": len(core),
            "engine_garak": len(garak),
            "engine_pyrit": len(pyrit),
            "engine_promptfoo": len(pf),
            "total": len(all_components),
        },
        "components": all_components,
    }
    sbom_path = repo / "sbom" / "tirai_v2_sbom.json"
    sbom_path.parent.mkdir(parents=True, exist_ok=True)
    sbom_path.write_text(json.dumps(sbom, indent=2) + "\n", encoding="utf-8")

    lines = [
        "# TIRai v2.0.0 Third-Party License Register",
        "",
        f"Generated: `{sbom['metadata']['timestamp']}`  ",
        f"Full machine-readable SBOM: [`sbom/tirai_v2_sbom.json`](../sbom/tirai_v2_sbom.json) "
        f"(**{len(all_components)}** components across core + 3 isolated engine runtimes).",
        "",
        "## Isolated Assessment Engines",
        "",
        "| Engine | Version | Runtime | License | Lockfile |",
        "|---|---|---|---|---|",
        "| NVIDIA Garak | `v0.18.0` | `.venvs/garak` (Python 3.12) | Apache-2.0 | "
        "`engines/garak/requirements.lock` |",
        "| Promptfoo | `0.128.0` | `engines/promptfoo` (Node.js) | MIT | "
        "`engines/promptfoo/package-lock.json` |",
        "| Microsoft PyRIT | `1.2.1` | `.venvs/pyrit` (Python 3.12) | MIT | "
        "`engines/pyrit/requirements.lock` |",
        "",
        "## Core Python Environment Inventory",
        "",
        f"Total installed distributions recorded: **{len(core)}**.",
        "",
        "| Package | Version | License |",
        "|---|---|---|",
    ]
    for item in core:
        safe_lic = item["license"].replace("|", "/")
        lines.append(f"| `{item['name']}` | `{item['version']}` | {safe_lic} |")

    reg_path = repo / "docs" / "third_party_licenses.md"
    reg_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"Wrote {sbom_path} ({len(all_components)} components) and {reg_path}")


if __name__ == "__main__":
    main()
