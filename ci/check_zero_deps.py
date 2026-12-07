#!/usr/bin/env python3
"""Fail if any pyproject.toml or Cargo.toml in the repo declares third-party dependencies.

VectoCheck's supply-chain guarantee is zero external packages: Python packages must have
`dependencies = []` and Rust crates must have no entries under any [*dependencies] table.
"""
from __future__ import annotations

import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SKIP_DIRS = {".git", "target", ".venv", "node_modules"}


def iter_manifests(name: str):
    for p in ROOT.rglob(name):
        if not SKIP_DIRS.intersection(p.relative_to(ROOT).parts):
            yield p


def check_pyproject(path: Path) -> list[str]:
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    project = data.get("project", {})
    errors = []
    if project.get("dependencies"):
        errors.append(f"{path}: [project].dependencies must be empty, found {project['dependencies']}")
    if project.get("optional-dependencies"):
        errors.append(f"{path}: [project].optional-dependencies must be empty")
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
        scan(tbl, f"target.{target}.")
    if data.get("workspace", {}).get("dependencies"):
        errors.append(f"{path}: [workspace.dependencies] must be empty")
    return errors


def main() -> int:
    errors: list[str] = []
    checked = 0
    for p in iter_manifests("pyproject.toml"):
        errors += check_pyproject(p)
        checked += 1
    for p in iter_manifests("Cargo.toml"):
        errors += check_cargo(p)
        checked += 1
    if checked == 0:
        print("FATAL: no manifests found", file=sys.stderr)
        return 1
    if errors:
        for e in errors:
            print(f"DEPENDENCY VIOLATION: {e}", file=sys.stderr)
        return 1
    print(f"OK: {checked} manifests declare zero third-party dependencies")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
