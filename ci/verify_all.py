#!/usr/bin/env python3
"""Cross-platform entry point running every VectoCheck verification check in CI order."""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EXE = ".exe" if os.name == "nt" else ""


def _base_env() -> dict[str, str]:
    env = os.environ.copy()
    env["PYTHONUTF8"] = "1"
    py_parts = [
        str(ROOT / "verifiers/python"),
        str(ROOT / "runtimes/python"),
        str(ROOT / "inspector/dashboard"),
        str(ROOT / "tools/vectocheck"),
        str(ROOT / "runtimes/engine/python"),
    ]
    if env.get("PYTHONPATH"):
        py_parts.append(env["PYTHONPATH"])
    env["PYTHONPATH"] = os.pathsep.join(py_parts)
    if os.name == "nt":
        extra_paths = [
            str(Path.home() / ".cargo" / "bin"),
            r"C:\msys64\mingw64\bin",
        ]
        existing = [p for p in extra_paths if Path(p).is_dir()]
        if existing:
            env["PATH"] = os.pathsep.join([env.get("PATH", "")] + existing)
        env.setdefault("RUSTFLAGS", "-C link-arg=-Wl,--stack,8388608")
        if shutil.which("rustup", path=env.get("PATH")):
            env.setdefault("RUSTUP_TOOLCHAIN", "stable-x86_64-pc-windows-gnu")
    return env


def _cargo_prefix(env: dict[str, str]) -> list[str]:
    if os.name == "nt":
        rustup = shutil.which("rustup", path=env.get("PATH"))
        if rustup:
            probe = subprocess.run([rustup, "toolchain", "list"], env=env, capture_output=True, text=True)
            if "stable-x86_64-pc-windows-gnu" in probe.stdout and not shutil.which("link.exe", path=env.get("PATH")):
                return [rustup, "run", "stable-x86_64-pc-windows-gnu", "cargo"]
    cargo = shutil.which("cargo", path=env.get("PATH")) or "cargo"
    return [cargo]


def step(title: str) -> None:
    print(f"\n==> {title}", flush=True)


def run(cmd: list[str], cwd: Path | None = None, env: dict[str, str] | None = None) -> None:
    proc = subprocess.run(cmd, cwd=str(cwd or ROOT), env=env)
    if proc.returncode != 0:
        raise SystemExit(proc.returncode)


def check_vectors(verifier_cmd: list[str], env: dict[str, str]) -> None:
    valid_dir = ROOT / "tests/fixtures/valid_vectors"
    invalid_dir = ROOT / "tests/fixtures/invalid_vectors"
    valid_files = sorted(valid_dir.glob("*.air"))
    if not valid_files:
        raise SystemExit("FATAL: no valid vectors found")
    for f in valid_files:
        p = subprocess.run(verifier_cmd + [str(f)], cwd=str(ROOT), env=env, capture_output=True, text=True)
        if p.returncode != 0:
            raise SystemExit(f"FATAL: valid fixture {f.name} rejected: {p.stderr or p.stdout}")
        print(f"accepted: {f.relative_to(ROOT).as_posix()}")

    listed = 0
    for line in (invalid_dir / "EXPECTED.tsv").read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        name, code = line.split("\t", 1)
        listed += 1
        p = subprocess.run(verifier_cmd + [str(invalid_dir / name)], cwd=str(ROOT), env=env, capture_output=True, text=True)
        out = (p.stdout or "") + (p.stderr or "")
        if p.returncode != 1 or f"[{code}]" not in out:
            raise SystemExit(f"FATAL: exploit vector {name}: expected exit 1 & [{code}], got {p.returncode}: {out}")
        print(f"rejected: {name} [{code}]")

    on_disk = len(list(invalid_dir.glob("*.air")))
    if listed != on_disk:
        raise SystemExit(f"FATAL: EXPECTED.tsv lists {listed} vectors but {on_disk} .air files exist")


def build_engines(cargo_prefix: list[str], env: dict[str, str]) -> None:
    rust_dir = ROOT / "verifiers/rust"
    dist = ROOT / "runtimes/engine/dist"
    dist.mkdir(parents=True, exist_ok=True)
    run(cargo_prefix + ["rustc", "--locked", "--lib", "--release", "--crate-type", "cdylib", "-q"], cwd=rust_dir, env=env)
    for fname, out_name in (
        ("libvectocheck_validator.so", "libvectocheck_engine.so"),
        ("libvectocheck_validator.dylib", "libvectocheck_engine.dylib"),
        ("vectocheck_validator.dll", "vectocheck_engine.dll"),
    ):
        src = rust_dir / "target/release" / fname
        if src.is_file():
            shutil.copy2(src, dist / out_name)
    wasm_env = env.copy()
    wasm_env.pop("RUSTFLAGS", None)
    run(
        cargo_prefix
        + [
            "rustc", "--locked", "--lib", "--release", "--target", "wasm32-unknown-unknown",
            "--crate-type", "cdylib", "-q", "--", "-C", "link-arg=-zstack-size=8388608", "-C", "strip=symbols",
        ],
        cwd=rust_dir,
        env=wasm_env,
    )
    shutil.copy2(rust_dir / "target/wasm32-unknown-unknown/release/vectocheck_validator.wasm", dist / "vectocheck_engine.wasm")
    print(f"wasm module -> {(dist / 'vectocheck_engine.wasm').stat().st_size} bytes")


def main() -> int:
    py = sys.executable
    env = _base_env()
    cargo = _cargo_prefix(env)

    step("Zero-dependency and Cargo.lock single-crate audit")
    run([py, "ci/check_zero_deps.py"], env=env)

    step("Python verifier: canonical contract and vector suite")
    run([py, "-m", "vectocheck_py.cli", "specs/contracts/agent_harness.air"], env=env)
    check_vectors([py, "-m", "vectocheck_py.cli"], env)

    step("Python unit tests (verifier, runtime, dashboard)")
    for d in ("verifiers/python", "runtimes/python", "inspector/dashboard"):
        run([py, "-m", "unittest", "discover", "-s", "tests", "-v"], cwd=ROOT / d, env=env)

    step("VectoCheck CLI, examples, doctor, mutator, skills, exported tests, and gateway checks")
    tools_dir = ROOT / "tools/vectocheck"
    run([py, "-m", "unittest", "discover", "-s", "tests", "-v"], cwd=tools_dir, env=env)
    for app in sorted((tools_dir / "examples").glob("*/app.air")):
        run([py, "-m", "vectocheck", "check", str(app.parent)], cwd=tools_dir, env=env)
    run([py, "-m", "vectocheck", "doctor"], cwd=tools_dir, env=env)
    run([py, "-m", "vectocheck", "mutate", "examples/tool_review"], cwd=tools_dir, env=env)
    run([py, "-m", "vectocheck", "mutate", "examples/connector_args"], cwd=tools_dir, env=env)
    run([py, "-m", "vectocheck", "skills", "--check"], cwd=tools_dir, env=env)
    for app in sorted((tools_dir / "examples").glob("*/app.air")):
        run([py, "-m", "vectocheck", "export-tests", str(app.parent), "--check"], cwd=tools_dir, env=env)
    run([py, "-m", "vectocheck", "gateway", "check", "examples/gateway_demo/vectocheck-gateway.json"], cwd=tools_dir, env=env)
    run([py, "-m", "vectocheck", "gateway", "check", "deploy/vercel/vectocheck-gateway.json"], cwd=ROOT, env=env)

    step("Red-team suite and property fuzzer")
    rt_env = env.copy()
    rt_env["PYTHONPATH"] = os.pathsep.join([env["PYTHONPATH"], "."])
    run([py, "-m", "unittest", "discover", "-s", "tests", "-v"], cwd=ROOT / "tests/redteam", env=rt_env)

    step("Rust validator tests and builds")
    rust_dir = ROOT / "verifiers/rust"
    run(cargo + ["metadata", "--locked", "--format-version", "1", "--no-deps"], cwd=rust_dir, env=env)
    run(cargo + ["test", "--locked"], cwd=rust_dir, env=env)
    run(cargo + ["build", "--locked", "-q"], cwd=rust_dir, env=env)

    step("Rust verifier: canonical contract and vector suite")
    rust_check = str(rust_dir / f"target/debug/vectocheck-check{EXE}")
    rust_run = str(rust_dir / f"target/debug/vectocheck-run{EXE}")
    run([rust_check, "specs/contracts/agent_harness.air"], env=env)
    check_vectors([rust_check], env)

    step("Python/Rust verifier differential fuzzer (3,000 mutations)")
    run([py, "tests/redteam/fuzz/differential_fuzzer.py", rust_check, "3000"], env=env)

    step("Rust engine runtime parity (vectocheck-run vs Python, 400 checks)")
    run([py, "tests/redteam/fuzz/runtime_differential_fuzzer.py", rust_run, "400"], env=env)

    step("WebAssembly & native engine builds, JS/Python tests, and runtime parity")
    build_engines(cargo, env)
    node = shutil.which("node", path=env.get("PATH")) or "node"
    run([node, "--test", "runtimes/engine/tests/engine.test.mjs"], env=env)
    run([py, "-m", "unittest", "discover", "-s", "tests", "-v"], cwd=ROOT / "runtimes/engine/python", env=env)
    run([py, "tests/redteam/fuzz/runtime_differential_fuzzer.py", f"{node} runtimes/engine/js/conformance.mjs runtimes/engine/dist/vectocheck_engine.wasm", "400"], env=env)
    run([py, "tests/redteam/fuzz/runtime_differential_fuzzer.py", f"{py} -m vectocheck_engine.conformance", "400"], env=env)

    step("Benchmark gate against benchmark/BASELINE.json")
    run([py, "-m", "vectocheck", "bench", "check"], env=env)

    step("ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
