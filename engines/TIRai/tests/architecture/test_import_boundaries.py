"""AST-enforced architectural import-boundary and dependency-hygiene tests."""

import ast
import tomllib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SRC_ROOT = REPO_ROOT / "src" / "tirai"


def _collect_imports(py_file: Path) -> set[str]:
    tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
    imports: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imports.add(alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imports.add(node.module)
    return imports


def _is_forbidden(imp: str, prefixes: tuple[str, ...]) -> bool:
    return any(imp == prefix or imp.startswith(f"{prefix}.") for prefix in prefixes)


def test_domain_contracts_ports_stay_pure() -> None:
    forbidden = (
        "tirai.application",
        "tirai.infrastructure",
        "tirai.adapters",
        "tirai.api",
        "tirai.cli",
        "sqlalchemy",
        "fastapi",
        "garak",
        "pyrit",
        "promptfoo",
    )
    for layer in ("domain", "contracts", "ports"):
        layer_dir = SRC_ROOT / layer
        for py_file in layer_dir.rglob("*.py"):
            for imp in _collect_imports(py_file):
                assert not _is_forbidden(imp, forbidden), (
                    f"{py_file.relative_to(REPO_ROOT)} violates layer purity by importing {imp!r}"
                )


def test_domain_uses_stdlib_only() -> None:
    for py_file in (SRC_ROOT / "domain").rglob("*.py"):
        for imp in _collect_imports(py_file):
            root_pkg = imp.split(".")[0]
            assert root_pkg in (
                "tirai",
                "enum",
                "os",
                "time",
                "uuid",
                "datetime",
                "__future__",
            ), f"Unexpected third-party import {imp!r} in pure domain file {py_file}"


def test_application_does_not_import_adapters_or_infrastructure() -> None:
    forbidden = (
        "tirai.adapters",
        "tirai.infrastructure",
        "tirai.api",
        "tirai.cli",
        "sqlalchemy",
        "fastapi",
        "garak",
        "pyrit",
        "promptfoo",
    )
    for py_file in (SRC_ROOT / "application").rglob("*.py"):
        for imp in _collect_imports(py_file):
            assert not _is_forbidden(imp, forbidden), (
                f"{py_file.relative_to(REPO_ROOT)} leaks boundary by importing {imp!r}"
            )


def test_adapters_are_isolated_from_each_other_and_db() -> None:
    adapters_root = SRC_ROOT / "adapters"
    adapter_dirs = [p for p in adapters_root.iterdir() if p.is_dir() and not p.name.startswith("_")]
    for adapter_dir in adapter_dirs:
        siblings = tuple(
            f"tirai.adapters.{other.name}"
            for other in adapter_dirs
            if other.name != adapter_dir.name
        )
        forbidden = siblings + ("tirai.infrastructure.db", "tirai.api", "tirai.cli")
        for py_file in adapter_dir.rglob("*.py"):
            for imp in _collect_imports(py_file):
                assert not _is_forbidden(imp, forbidden), (
                    f"{py_file.relative_to(REPO_ROOT)} violates adapter isolation "
                    f"by importing {imp!r}"
                )


def test_core_pyproject_has_no_engine_dependencies() -> None:
    data = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    deps = [d.lower() for d in data["project"]["dependencies"]]
    for engine in ("garak", "pyrit", "promptfoo"):
        assert not any(engine in dep for dep in deps), (
            f"Core dependencies must not include engine package {engine!r}"
        )
