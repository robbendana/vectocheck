#!/usr/bin/env python3
"""Fail if any manifest, lockfile, or Python source file in the repo introduces third-party dependencies.

VectoCheck's supply-chain guarantee is zero external packages: Python code uses only the
standard library (and repo-local modules), Rust crates declare zero external crates, and Go/Node
files declare zero third-party packages.
"""
from __future__ import annotations

import ast
import json
import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SKIP_DIRS = {".git", "target", ".venv", "node_modules", "__pycache__", ".pytest_cache"}
ALLOWED_BUILD_REQUIRES = {"setuptools"}
LOCAL_PYTHON_MODULES = frozenset({
    "_helpers",
    "conform_adapter",
    "expenses",
    "fuzz",
    "mock_server",
    "vectocheck",
    "vectocheck_dashboard",
    "vectocheck_engine",
    "vectocheck_glue",
    "vectocheck_py",
    "vectocheck_runtime",
})


def iter_files(pattern: str):
    for p in ROOT.rglob(pattern):
        if not SKIP_DIRS.intersection(p.relative_to(ROOT).parts):
            yield p


def _req_name(spec: str) -> str:
    return re.split(r"[<>=!~;\s\[]", spec.strip(), maxsplit=1)[0].lower()


def check_pyproject(path: Path) -> list[str]:
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    project = data.get("project", {})
    errors = []
    if project.get("dependencies"):
        errors.append(f"{path}: [project].dependencies must be empty, found {project['dependencies']}")
    if project.get("optional-dependencies"):
        errors.append(f"{path}: [project].optional-dependencies must be empty")
    if data.get("dependency-groups"):
        errors.append(f"{path}: [dependency-groups] must be empty")
    for req in data.get("build-system", {}).get("requires", []):
        if _req_name(req) not in ALLOWED_BUILD_REQUIRES:
            errors.append(f"{path}: [build-system].requires must not add external packages, found {req!r}")
    return errors


def check_cargo(path: Path) -> list[str]:
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    errors = []

    def scan(table: dict, prefix: str) -> None:
        for key in ("dependencies", "dev-dependencies", "build-dependencies"):
            if table.get(key):
                errors.append(f"{path}: [{prefix}{key}] must be empty, found {sorted(table[key])}")

    scan(data, "")
    for target, tbl in data.get("target", {}).items():
        if isinstance(tbl, dict):
            scan(tbl, f"target.{target}.")
    if data.get("workspace", {}).get("dependencies"):
        errors.append(f"{path}: [workspace.dependencies] must be empty")
    if data.get("patch"):
        errors.append(f"{path}: [patch] is forbidden")
    if data.get("replace"):
        errors.append(f"{path}: [replace] is forbidden")
    return errors


def check_cargo_lock(path: Path) -> list[str]:
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    pkgs = data.get("package", [])
    if len(pkgs) != 1:
        names = [p.get("name", "?") for p in pkgs]
        return [f"{path}: Cargo.lock must resolve to 1 local package only, found {len(pkgs)} ({names})"]
    if pkgs[0].get("source") or pkgs[0].get("checksum"):
        return [f"{path}: Cargo.lock package must be local with no external source/checksum"]
    return []


def check_go_mod(path: Path) -> list[str]:
    errors = []
    for lineno, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.split("//", 1)[0].strip()
        if line.startswith("require"):
            errors.append(f"{path}:{lineno}: go.mod must not require external modules ({line})")
    return errors


def check_package_json(path: Path) -> list[str]:
    data = json.loads(path.read_text(encoding="utf-8"))
    errors = []
    for key in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
        if data.get(key):
            errors.append(f"{path}: {key} must be empty, found {sorted(data[key])}")
    return errors


def check_requirements(path: Path) -> list[str]:
    lines = [
        raw.split("#", 1)[0].strip()
        for raw in path.read_text(encoding="utf-8").splitlines()
    ]
    non_empty = [ln for ln in lines if ln]
    if non_empty:
        return [f"{path}: requirements file must not declare third-party packages: {non_empty}"]
    return []


def check_python_imports(path: Path, stdlib: frozenset[str]) -> list[str]:
    errors = []
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    except SyntaxError as exc:
        return [f"{path}:{exc.lineno}: syntax error during import audit: {exc.msg}"]
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".", 1)[0]
                if top not in stdlib and top not in LOCAL_PYTHON_MODULES:
                    errors.append(f"{path}:{node.lineno}: non-stdlib import {alias.name!r}")
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            top = node.module.split(".", 1)[0]
            if top not in stdlib and top not in LOCAL_PYTHON_MODULES:
                errors.append(f"{path}:{node.lineno}: non-stdlib import from {node.module!r}")
    return errors


def main() -> int:
    errors: list[str] = []
    checked = 0
    for p in iter_files("pyproject.toml"):
        errors += check_pyproject(p)
        checked += 1
    for p in iter_files("Cargo.toml"):
        errors += check_cargo(p)
        checked += 1
    for p in iter_files("Cargo.lock"):
        errors += check_cargo_lock(p)
        checked += 1
    for p in iter_files("go.mod"):
        errors += check_go_mod(p)
        checked += 1
    for p in iter_files("package.json"):
        errors += check_package_json(p)
        checked += 1
    for p in iter_files("requirements*.txt"):
        errors += check_requirements(p)
        checked += 1

    stdlib = frozenset(sys.stdlib_module_names) | frozenset({"__future__"})
    py_count = 0
    for p in iter_files("*.py"):
        errors += check_python_imports(p, stdlib)
        py_count += 1

    if checked == 0 or py_count == 0:
        print("FATAL: no manifests or Python files found", file=sys.stderr)
        return 1
    if errors:
        for e in errors:
            print(f"DEPENDENCY VIOLATION: {e}", file=sys.stderr)
        return 1
    print(f"OK: {checked} manifests/lockfiles and {py_count} Python files declare zero third-party dependencies")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
