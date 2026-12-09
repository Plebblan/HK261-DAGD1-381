"""AST-based architectural boundary tests for src/."""

from __future__ import annotations

import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT / "src"


def _iter_src_py_files() -> list[Path]:
    return sorted(SRC_DIR.rglob("*.py"))


def _imported_modules(path: Path) -> list[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    modules: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                modules.append(alias.name)
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            if mod:
                modules.append(mod)
                for alias in node.names:
                    modules.append(f"{mod}.{alias.name}")
    return modules


def test_src_never_imports_lab_apps_or_evaluate():
    forbidden_roots = {"lab_apps", "lab-apps", "recorder", "evaluate"}
    violations: list[str] = []
    for py_file in _iter_src_py_files():
        for mod in _imported_modules(py_file):
            top = mod.split(".", 1)[0]
            if top in forbidden_roots or "lab-apps" in mod or "lab_apps" in mod:
                violations.append(f"{py_file.relative_to(ROOT)} imports {mod}")
    assert not violations, f"Boundary violations found: {violations}"


def test_only_src_client_imports_http_libraries():
    forbidden_exact = {"requests", "httpx", "httpx2", "urllib.request", "http.client"}
    client_dir = SRC_DIR / "client"
    violations: list[str] = []
    for py_file in _iter_src_py_files():
        if client_dir in py_file.parents:
            continue
        for mod in _imported_modules(py_file):
            top = mod.split(".", 1)[0]
            if (
                top in {"requests", "httpx", "httpx2"}
                or mod == "urllib.request"
                or mod.startswith("urllib.request.")
                or mod == "http.client"
                or mod.startswith("http.client.")
            ):
                violations.append(f"{py_file.relative_to(ROOT)} imports {mod}")
    assert not violations, f"HTTP client boundary violations found: {violations}"
