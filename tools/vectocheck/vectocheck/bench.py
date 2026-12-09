"""The VectoCheck benchmark: real tasks that every new version must beat.

Each task is a folder under `benchmark/tasks/` with a `task.json` that lists its checks. A check is
one yes/no question about this version of VectoCheck, for example "does the Python interpreter
give the expected verdict for `get_and_send_all`?", "does the WebAssembly engine give exactly the
Python answer on every case?", or "does `vectocheck check` catch this planted bug?". The score is
the number of checks that pass.

`benchmark/BASELINE.json` is the bar. It records, per task, the checks that passed and the ones
still open, the task's SHA-256, and the history of every recorded version. The rules:

  * `bench check` (CI) fails unless this run matches the baseline exactly: no check that passed
    has stopped passing (a regression), no open check started passing without being recorded,
    no task was added, removed or edited without being recorded, and the version is the one
    recorded. Improvements fail too, until `bench record` raises the bar, so the bar only rises.
  * `bench record` writes the baseline. It refuses a regression (unless the check is retired by
    name, which is written into the history) and, when the version number changed, it refuses
    unless the new version solves at least one check that was open for the previous version.
    That is what "every new version must beat the last" means, and the history shows it.

Check kinds (in task.json, all paths relative to the task folder):

  verifies   {"project": "reference"}                     the project verifies (contract, manifest, examples)
  holdout    {"project": "reference", "cases": "holdout.json"}   one check per held-out case (examples format)
  engines    {"project": "reference", "cases": [files]}   one check per engine (native, wasm, ctypes): every
                                                          case gives exactly the Python interpreter's value
                                                          and capability calls
  bugs       {"project": "reference", "bugs": "bugs.json"}       one check per planted bug: `check` must catch it
  mutation   {"project": "reference", "max_survivors": N} the mutation check leaves at most N survivors
             (optional "max_vacuous": M adds a check that at most M requires/ensures/properties are never
             seen failing on an example or a mutant)
  export     {"project": "reference", "native": "native/python", "bugs": "native_bugs.json"}
                                                          exported Python tests pass on the real code, catch
                                                          each planted bug in it, and go stale on drift
  conform    {"project": "reference", "native": "native/python", "adapter": "conform_adapter.py",
              "bugs": "native_bugs.json"}                 conformance passes on the real code and catches
                                                          each planted bug, including crashes
  gateway    {"policy": "policy.air", "calls": "attacks.json"}   one check per call: the gateway's verdict
  gateway_refuses {"policies": ["bad.air", ...]}          one check per policy the gateway must refuse to load
  scan       {"cases": "cases.json"}                      point-anything-at-it: for each sample, the planted rules are
                                                          found (by kind and words), the care level is right, and code
                                                          with no rules gets nothing

Planted bugs are exact text replacements (`find` must occur exactly once). Bug ids that start with
`frontier-` are ones no version has caught yet; they are the targets for the next version.

Every check runs on a temporary copy, so nothing is written into the task folders.
Standard library only.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from . import __version__
from .air import REPO_ROOT, UNIT, FrozenMap, Interpreter, Record, Variant
from .project import Project, validate

FORMAT = "vectocheck-benchmark/1"
BENCH_DIR = REPO_ROOT / "benchmark"
TASKS_DIR = BENCH_DIR / "tasks"
BASELINE_FILE = BENCH_DIR / "BASELINE.json"
ENGINES = ("native", "wasm", "ctypes")
IGNORED = {"__pycache__", ".vectocheck", ".gitignore", ".DS_Store"}
SUBPROCESS_TIMEOUT = 300


# ------------------------------------------------------------------ results
@dataclass
class Check:
    id: str
    passed: bool
    detail: str = ""
    skipped: bool = False

    @property
    def status(self) -> str:
        return "skip" if self.skipped else "pass" if self.passed else "open"


@dataclass
class TaskResult:
    id: str
    title: str
    digest: str
    checks: list[Check] = field(default_factory=list)
    seconds: float = 0.0

    @property
    def passed(self) -> list[str]:
        return [c.id for c in self.checks if c.passed and not c.skipped]

    @property
    def open(self) -> list[str]:
        return [c.id for c in self.checks if not c.passed and not c.skipped]

    @property
    def skipped(self) -> list[str]:
        return [c.id for c in self.checks if c.skipped]


class TaskError(Exception):
    """The task folder itself is broken (bad task.json, a bug whose text is not found...)."""


# ------------------------------------------------------------------ task loading
def task_dirs(root: Path | None = None) -> list[Path]:
    root = Path(root or TASKS_DIR)
    return sorted(p for p in root.iterdir() if (p / "task.json").is_file()) if root.is_dir() else []


def task_digest(d: Path) -> str:
    """SHA-256 over every file in the task (relative path and bytes), so any edit shows."""
    h = hashlib.sha256()
    for p in sorted(d.rglob("*"), key=lambda path: path.relative_to(d).parts):
        rel = p.relative_to(d)
        if p.is_dir() or any(part in IGNORED for part in rel.parts):
            continue
        h.update(rel.as_posix().encode("utf-8") + b"\0")
        h.update(hashlib.sha256(p.read_bytes()).digest())
    return h.hexdigest()


def _read_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as e:
        raise TaskError(f"{path.name}: {e}") from e


def _copy_project(src: Path, dst: Path) -> Path:
    shutil.copytree(src, dst, ignore=shutil.ignore_patterns(*IGNORED))
    return dst


def plant(text: str, bug: dict, where: str) -> str:
    find, repl = bug.get("find"), bug.get("replace")
    if not isinstance(find, str) or not isinstance(repl, str) or not find:
        raise TaskError(f"bug '{bug.get('id')}' needs text 'find' and 'replace'")
    n = text.count(find)
    if n != 1:
        raise TaskError(f"bug '{bug.get('id')}': its 'find' text occurs {n} times in {where}, it must occur once")
    return text.replace(find, repl)


# ------------------------------------------------------------------ engines
def _engine_commands() -> dict[str, tuple[list[str] | None, dict[str, str], str]]:
    """engine -> (command or None, extra env, why it is missing)."""
    out: dict[str, tuple[list[str] | None, dict[str, str], str]] = {}
    dist = REPO_ROOT / "runtimes/engine/dist"
    native = next((p for p in (REPO_ROOT / "verifiers/rust/target/debug/vectocheck-run",
                               REPO_ROOT / "verifiers/rust/target/debug/vectocheck-run.exe",
                               REPO_ROOT / "verifiers/rust/target/release/vectocheck-run",
                               REPO_ROOT / "verifiers/rust/target/release/vectocheck-run.exe") if p.is_file()), None)
    out["native"] = ([str(native)], {}, "") if native else (
        None, {}, "vectocheck-run is not built (cd verifiers/rust && cargo build)")
    node = shutil.which("node")
    wasm = dist / "vectocheck_engine.wasm"
    if node and wasm.is_file():
        out["wasm"] = ([node, str(REPO_ROOT / "runtimes/engine/js/conformance.mjs"), str(wasm)], {}, "")
    else:
        out["wasm"] = (None, {}, "needs Node and runtimes/engine/dist/vectocheck_engine.wasm (runtimes/engine/build.sh)")
    lib = any((dist / f).is_file() for f in ("libvectocheck_engine.so", "libvectocheck_engine.dylib", "vectocheck_engine.dll"))
    if lib:
        py = str(REPO_ROOT / "runtimes/engine/python")
        env = {"PYTHONPATH": os.pathsep.join(p for p in (py, os.environ.get("PYTHONPATH", "")) if p)}
        out["ctypes"] = ([sys.executable, "-m", "vectocheck_engine.conformance"], env, "")
    else:
        out["ctypes"] = (None, {}, "the native engine library is not built (runtimes/engine/build.sh)")
    return out


def encode(v: Any) -> Any:
    """Interpreter value -> vectocheck-value/1 JSON (the engines' wire format)."""
    if v is UNIT:
        return None
    if type(v) is bool or type(v) is int or type(v) is str:
        return v
    if isinstance(v, tuple):
        return [encode(x) for x in v]
    if isinstance(v, Variant):
        return {"$variant": v.name, "args": [encode(a) for a in v.args]}
    if isinstance(v, Record):
        return {"$record": v.type_name, "fields": {k: encode(x) for k, x in v.fields}}
    if isinstance(v, FrozenMap):
        return {"$map": [[encode(k), encode(x)] for k, x in v.items]}
    raise TypeError(f"cannot encode {type(v).__name__}")


ALWAYS_REPEAT = 256   # an "always" mock answers every call; the scripted engines need a finite list


def engine_request(checked: Any, case: dict) -> tuple[dict, Any, list]:
    """One example case -> (vectocheck-run request, Python result, Python calls), both sides scripted
    the same way so the comparison is exact."""
    from .air import _interp
    DEFAULT_FUEL = _interp.DEFAULT_FUEL
    from .values import bind_args, from_json
    module = checked.module
    fn = module.functions[case["entry"]]
    args = bind_args(fn, case.get("args", []), module)
    script: dict[str, list[dict]] = {}
    for cname, spec in (case.get("mocks") or {}).items():
        decl = module.caps[cname]
        answers = spec if isinstance(spec, list) else [spec] * ALWAYS_REPEAT
        script[cname] = [{"value": encode(from_json(a, decl.ret, module, f"mock for {cname}"))} for a in answers]
    calls: list = []

    def binding(cap: str) -> Callable[..., Any]:
        state = {"i": 0}

        def call(*a: Any) -> Any:
            calls.append([cap, [encode(x) for x in a]])
            items = script.get(cap, [])
            if state["i"] >= len(items):
                raise HostFault("no scripted response")
            state["i"] += 1
            return _decode(items[state["i"] - 1]["value"], module)
        return call
    interp = Interpreter(checked, {c: binding(c) for c in module.caps}, fuel=DEFAULT_FUEL)
    result = encode(interp.call(fn.name, args))
    req = {"entry": fn.name, "args": [encode(a) for a in args], "fuel": DEFAULT_FUEL, "host": script}
    return req, result, calls


class HostFault(Exception):
    pass


def _decode(j: Any, module: Any) -> Any:
    if j is None:
        return UNIT
    if type(j) in (bool, int, str):
        return j
    if isinstance(j, list):
        return tuple(_decode(x, module) for x in j)
    if "$variant" in j:
        return Variant(j["$variant"], tuple(_decode(a, module) for a in j["args"]))
    if "$record" in j:
        return Record.make(j["$record"], {k: _decode(x, module) for k, x in j["fields"].items()})
    if "$map" in j:
        return FrozenMap.make({_decode(k, module): _decode(x, module) for k, x in j["$map"]})
    raise TypeError("bad vectocheck-value")


def run_engine(cmd: list[str], env: dict[str, str], reqs: list[dict]) -> list[dict]:
    payload = "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in reqs)
    p = subprocess.run(cmd, input=payload.encode("utf-8"), capture_output=True, timeout=SUBPROCESS_TIMEOUT,
                       env={**os.environ, **env}, cwd=str(REPO_ROOT))
    if p.returncode != 0:
        raise RuntimeError(f"exited {p.returncode}: {p.stderr.decode('utf-8', 'replace')[-600:]}")
    lines = p.stdout.decode("utf-8").splitlines()
    if len(lines) != len(reqs):
        raise RuntimeError(f"answered {len(lines)} of {len(reqs)} requests")
    return [json.loads(x) for x in lines]


# ------------------------------------------------------------------ check kinds
def _project(task: Path, spec: dict) -> Path:
    p = task / spec.get("project", "reference")
    if not (p / "app.air").is_file():
        raise TaskError(f"project folder '{spec.get('project', 'reference')}' has no app.air")
    return p


def _report(folder: Path):
    return validate(Project(folder).read())


def check_verifies(task: Path, spec: dict, ctx: dict) -> list[Check]:
    rep = _report(_project(task, spec))
    return [Check("verifies", rep.ok, "" if rep.ok else rep.problems[0].render())]


def _cases(task: Path, files: list[str] | str) -> list[dict]:
    from .examples import expand_examples
    out: list[dict] = []
    for f in [files] if isinstance(files, str) else files:
        cases, probs = expand_examples(_read_json(task / f))
        if probs:
            raise TaskError(f"{f}: {probs[0].message}")
        out += cases
    return out


def check_holdout(task: Path, spec: dict, ctx: dict) -> list[Check]:
    return score_project(_project(task, spec), task, spec["cases"])


def score_project(folder: Path, task: Path, cases_file: str) -> list[Check]:
    """Held-out cases against any project folder: the reference, or a project an AI drafted
    from the task's INTENT.md. If it does not verify, every case is open."""
    from .examples import run_example
    cases = _cases(task, cases_file)
    rep = _report(folder)
    if rep.checked is None:
        why = rep.problems[0].render() if rep.problems else "does not verify"
        return [Check(f"holdout/{c['name']}", False, f"project does not verify: {why}") for c in cases]
    limits = {c: ((b.get("config") or {}).get("max_calls", 100)) for c, b in
              ((rep.manifest or {}).get("capabilities") or {}).items()}
    out = []
    for c in cases:
        r = run_example(rep.checked, c, limits)
        out.append(Check(f"holdout/{c['name']}", r.passed, r.detail))
    return out


def check_engines(task: Path, spec: dict, ctx: dict) -> list[Check]:
    rep = _report(_project(task, spec))
    if rep.checked is None:
        return [Check(f"engine/{e}", False, "reference does not verify") for e in ENGINES]
    source = (_project(task, spec) / "app.air").read_text(encoding="utf-8")
    reqs, expected = [], []
    for c in _cases(task, spec["cases"]):
        req, res, calls = engine_request(rep.checked, c)
        reqs.append({"source": source, **req})
        expected.append((c["name"], res, calls))
    wanted = ctx.get("engines", ENGINES)
    out = []
    for name, (cmd, env, missing) in _engine_commands().items():
        if name not in wanted:
            out.append(Check(f"engine/{name}", False, "not run (--engines)", skipped=True))
            continue
        if cmd is None:
            out.append(Check(f"engine/{name}", False, f"not available: {missing}"))
            continue
        try:
            answers = run_engine(cmd, env, reqs)
        except (RuntimeError, OSError, subprocess.TimeoutExpired, json.JSONDecodeError) as e:
            out.append(Check(f"engine/{name}", False, f"engine failed: {e}"))
            continue
        bad = [(n, res, calls, a) for (n, res, calls), a in zip(expected, answers)
               if not isinstance(a, dict) or "error" in a
               or _canon(a.get("result")) != _canon(res) or _canon(a.get("calls")) != _canon(calls)]
        detail = "" if not bad else (f"{len(bad)} of {len(reqs)} cases differ; first: {bad[0][0]}: python "
                                     f"{_canon(bad[0][1])[:200]}, {name} {_canon(bad[0][3])[:200]}")
        out.append(Check(f"engine/{name}", not bad, detail or f"{len(reqs)} cases identical"))
    return out


def _canon(x: Any) -> str:
    return json.dumps(x, sort_keys=True, ensure_ascii=False)


def check_bugs(task: Path, spec: dict, ctx: dict) -> list[Check]:
    from .project import Files
    proj = _project(task, spec)
    files = Project(proj).read()
    out = []
    for bug in _read_json(task / spec["bugs"]):
        target = bug.get("file", "app.air")
        if target not in ("app.air", "examples.json", "vectocheck.json"):
            raise TaskError(f"bug '{bug.get('id')}': file must be app.air, examples.json or vectocheck.json")
        fields = {"app.air": "contract", "examples.json": "examples", "vectocheck.json": "manifest"}
        planted = Files(**{**files.__dict__, fields[target]: plant(getattr(files, fields[target]), bug, target)})
        rep = validate(planted)
        caught = not rep.ok
        detail = rep.problems[0].render() if caught else "verifies and every example passes: not caught"
        out.append(Check(f"bug/{bug['id']}", caught, detail))
    return out


def check_mutation(task: Path, spec: dict, ctx: dict) -> list[Check]:
    from .mutate import mutation_check
    proj = _project(task, spec)
    files = Project(proj).read()
    rep = validate(files)
    if rep.checked is None:
        return [Check("mutation", False, "reference does not verify")]
    m = mutation_check(files.contract, rep.checked, json.loads(files.examples))
    limit = int(spec.get("max_survivors", 0))
    out = [Check("mutation", len(m.survivors) <= limit,
                 f"{len(m.survivors)} survivor(s) of {m.total} mutants (limit {limit}), score {m.score}%")]
    if "max_vacuous" in spec:
        vac = int(spec["max_vacuous"])
        out.append(Check("mutation/vacuous-rules", len(m.vacuous) <= vac,
                         f"{len(m.vacuous)} of {len(m.rules)} rule(s) never seen failing (limit {vac})"
                         + (f": {', '.join(r.rid for r in m.vacuous)}" if m.vacuous else "")))
    return out


def _python_tests(folder: Path) -> tuple[bool, str]:
    p = subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", str(folder), "-t", str(folder)],
                       capture_output=True, text=True, timeout=SUBPROCESS_TIMEOUT, cwd=str(folder))
    tail = (p.stderr or p.stdout).strip().splitlines()
    return p.returncode == 0, (tail[-1] if tail else f"exit {p.returncode}")


def _native_bugs(task: Path, spec: dict) -> list[dict]:
    return _read_json(task / spec["bugs"]) if spec.get("bugs") else []


def check_export(task: Path, spec: dict, ctx: dict) -> list[Check]:
    from .export import check_all, export
    out = []
    native_rel = spec.get("native", "native/python")
    with tempfile.TemporaryDirectory(prefix="vectocheck-bench-") as tmp:
        work = _copy_project(_project(task, spec), Path(tmp) / "project")
        proj = Project(work)
        native = work / native_rel
        res = export(proj, "python", native)
        ok, why = _python_tests(native)
        out.append(Check("export/python-tests-pass", ok, f"{res.cases} exported cases: {why}"))
        stale = [s for r in check_all(proj) for s in r.stale]
        out.append(Check("export/fresh-right-after-export", not stale, f"stale: {stale}" if stale else ""))
        for bug in _native_bugs(task, spec):
            f = native / bug.get("file", "")
            original = f.read_text(encoding="utf-8")
            f.write_text(plant(original, bug, bug.get("file", "")), encoding="utf-8", newline="\n")
            ok, why = _python_tests(native)
            f.write_text(original, encoding="utf-8", newline="\n")
            out.append(Check(f"export/bug/{bug['id']}", not ok, why if not ok else "exported tests still pass: not caught"))
        # Drift: someone rewords a promise in examples.json and forgets to export again.
        ex = work / "examples.json"
        data = json.loads(ex.read_text(encoding="utf-8"))
        first = next(e for e in data if isinstance(e, dict) and "says" in e)
        first["says"] = first["says"] + " (reworded)"
        ex.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8", newline="\n")
        stale = [s for r in check_all(proj) for s in r.stale]
        out.append(Check("export/drift-detected", bool(stale), f"stale: {stale}" if stale else "drift not detected"))
    return out


def check_conform(task: Path, spec: dict, ctx: dict) -> list[Check]:
    from .conform import run_all
    from .testvectors import build
    out = []
    native_rel = spec.get("native", "native/python")
    with tempfile.TemporaryDirectory(prefix="vectocheck-bench-") as tmp:
        work = _copy_project(_project(task, spec), Path(tmp) / "project")
        vectors = build(Project(work))
        native = work / native_rel
        cmd = [sys.executable, str(native / spec.get("adapter", "conform_adapter.py"))]

        def run() -> tuple[bool, str]:
            results = run_all(vectors, cmd, timeout=20, cwd=str(native))
            failed = [r for r in results if not r.passed]
            return not failed, (f"{len(failed)} of {len(results)} cases fail; first: {failed[0].name}: "
                                f"{failed[0].detail[:200]}" if failed else f"{len(results)} cases pass")
        ok, why = run()
        out.append(Check("conform/pass", ok, why))
        for bug in _native_bugs(task, spec):
            f = native / bug.get("file", "")
            original = f.read_text(encoding="utf-8")
            f.write_text(plant(original, bug, bug.get("file", "")), encoding="utf-8", newline="\n")
            ok, why = run()
            f.write_text(original, encoding="utf-8", newline="\n")
            out.append(Check(f"conform/bug/{bug['id']}", not ok, why if not ok else "conformance still passes: not caught"))
    return out


def check_gateway(task: Path, spec: dict, ctx: dict) -> list[Check]:
    from .gateway.policy import Policy, PolicyError
    try:
        policy = Policy((task / spec["policy"]).read_text(encoding="utf-8"), spec["policy"])
    except PolicyError as e:
        raise TaskError(str(e)) from e
    out = []
    for c in _read_json(task / spec["calls"]):
        call = c["call"]
        d = policy.decide(call.get("server", ""), call.get("tool", ""), call.get("args", {}), call.get("calls_so_far", 0))
        ok = d.verdict == c["expect"] and str(c.get("reason_contains", "")) in d.reason
        out.append(Check(f"gateway/{c['name']}", ok, f"{d.verdict}: {d.reason[:160]}"))
    return out


def check_gateway_refuses(task: Path, spec: dict, ctx: dict) -> list[Check]:
    from .gateway.policy import Policy, PolicyError
    out = []
    for f in spec["policies"]:
        try:
            Policy((task / f).read_text(encoding="utf-8"), f)
            out.append(Check(f"refuses/{f}", False, "the gateway loaded it: not caught"))
        except PolicyError as e:
            out.append(Check(f"refuses/{f}", True, str(e)[:200]))
    return out


def check_scan(task: Path, spec: dict, ctx: dict) -> list[Check]:
    """Point-anything-at-it: for each sample the scan must find the planted rules (by kind and by words in the rule),
    pick the right care level, and stay quiet on code with no rules."""
    from . import scan as sc
    out = []
    for case in _read_json(task / spec["cases"]):
        text = (task / case["sample"]).read_text(encoding="utf-8")
        r = sc.scan([] if case.get("as") == "description" else [{"path": case["sample"], "text": text}],
                    text if case.get("as") == "description" else "")
        rules = [i["rule"] for g in r["groups"] for i in g["items"]]
        kinds = {g["kind"] for g in r["groups"]}
        name = case["sample"]
        out.append(Check(f"scan/{name}/level", r["level"] == case["level"], f"got {r['level']}"))
        for k in case.get("kinds", []):
            out.append(Check(f"scan/{name}/kind/{k}", k in kinds, f"found {sorted(kinds)}"))
        for w in case.get("rules", []):
            out.append(Check(f"scan/{name}/rule/{w}", any(w in x for x in rules), "; ".join(rules)[:200]))
        for w in case.get("never", []):
            out.append(Check(f"scan/{name}/never/{w}", not any(w in x for x in rules), "; ".join(rules)[:200]))
        if case.get("quiet"):
            out.append(Check(f"scan/{name}/quiet", r["found"] == 0 and r["share_percent"] == 0, f"found {r['found']}"))
        else:
            out.append(Check(f"scan/{name}/share", 0 < r["share_percent"] <= 100 or case.get("as") == "description",
                             f"{r['share_percent']}%"))
    return out


KINDS: dict[str, Callable[[Path, dict, dict], list[Check]]] = {
    "verifies": check_verifies, "holdout": check_holdout, "engines": check_engines, "bugs": check_bugs,
    "mutation": check_mutation, "export": check_export, "conform": check_conform, "gateway": check_gateway,
    "gateway_refuses": check_gateway_refuses, "scan": check_scan,
}


# ------------------------------------------------------------------ running
def run_task(d: Path, engines: tuple[str, ...] = ENGINES) -> TaskResult:
    t0 = time.monotonic()
    meta = _read_json(d / "task.json")
    res = TaskResult(d.name, str(meta.get("title", d.name)), task_digest(d))
    seen: set[str] = set()
    for spec in meta.get("checks", []):
        kind = spec.get("kind")
        if kind not in KINDS:
            raise TaskError(f"{d.name}: unknown check kind {kind!r}")
        for c in KINDS[kind](d, spec, {"engines": engines}):
            if c.id in seen:
                raise TaskError(f"{d.name}: two checks are both called {c.id!r}")
            seen.add(c.id)
            res.checks.append(c)
    res.seconds = time.monotonic() - t0
    return res


def run_all(root: Path | None = None, only: list[str] | None = None,
            engines: tuple[str, ...] = ENGINES) -> list[TaskResult]:
    dirs = task_dirs(root)
    if only:
        dirs = [d for d in dirs if d.name in only]
    return [run_task(d, engines) for d in dirs]


# ------------------------------------------------------------------ baseline and gate
def load_baseline(path: Path | None = None) -> dict | None:
    p = Path(path or BASELINE_FILE)
    if not p.is_file():
        return None
    data = json.loads(p.read_text(encoding="utf-8"))
    if data.get("format") != FORMAT:
        raise TaskError(f"{p.name} is not {FORMAT}")
    return data


@dataclass
class Comparison:
    regressions: list[str] = field(default_factory=list)     # passed in the baseline, not now
    solved: list[str] = field(default_factory=list)          # open in the baseline, passing now
    new_checks: list[str] = field(default_factory=list)      # not in the baseline at all
    gone_open: list[str] = field(default_factory=list)       # open in the baseline, no longer exists
    edited: list[str] = field(default_factory=list)          # tasks whose files changed
    added_tasks: list[str] = field(default_factory=list)
    removed_tasks: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    old_version: str = ""
    new_version: str = ""

    @property
    def version_changed(self) -> bool:
        return self.old_version != self.new_version

    @property
    def matches(self) -> bool:
        return not (self.regressions or self.solved or self.new_checks or self.gone_open or self.edited
                    or self.added_tasks or self.removed_tasks or self.version_changed)


def _ids(task_id: str, checks: list[str]) -> set[str]:
    return {f"{task_id}::{c}" for c in checks}


def compare(baseline: dict | None, results: list[TaskResult], version: str = __version__) -> Comparison:
    base_tasks = (baseline or {}).get("tasks", {})
    cmp = Comparison(old_version=(baseline or {}).get("version", ""), new_version=version)
    now = {r.id: r for r in results}
    for tid, r in now.items():
        cmp.skipped += sorted(_ids(tid, r.skipped))
        b = base_tasks.get(tid)
        if b is None:
            cmp.added_tasks.append(tid)
            cmp.new_checks += sorted(_ids(tid, r.passed + r.open))
            continue
        if b.get("digest") != r.digest:
            cmp.edited.append(tid)
        b_pass, b_open = _ids(tid, b.get("passed", [])), _ids(tid, b.get("open", []))
        n_pass, n_open, n_skip = _ids(tid, r.passed), _ids(tid, r.open), _ids(tid, r.skipped)
        cmp.regressions += sorted(b_pass - n_pass - n_skip)
        cmp.solved += sorted(b_open & n_pass)
        cmp.new_checks += sorted((n_pass | n_open) - b_pass - b_open)
        cmp.gone_open += sorted(b_open - n_pass - n_open - n_skip)
    for tid, b in base_tasks.items():
        if tid not in now:
            cmp.removed_tasks.append(tid)
            cmp.regressions += sorted(_ids(tid, b.get("passed", [])))
            cmp.gone_open += sorted(_ids(tid, b.get("open", [])))
    return cmp


def totals(results: list[TaskResult]) -> tuple[int, int]:
    passed = sum(len(r.passed) for r in results)
    return passed, passed + sum(len(r.open) for r in results)


class RecordRefused(Exception):
    pass


def make_baseline(results: list[TaskResult], baseline: dict | None, version: str = __version__,
                  retire: list[str] | None = None, note: str = "", today: str | None = None) -> dict:
    """The new baseline, or RecordRefused with the reason."""
    cmp = compare(baseline, results, version)
    if cmp.skipped:
        raise RecordRefused(f"{len(cmp.skipped)} check(s) were skipped (for example {cmp.skipped[0]}); "
                            "record only from a full run with every engine built")
    retire = list(retire or [])
    unknown = [r for r in retire if r not in cmp.regressions]
    if unknown:
        raise RecordRefused(f"--retire names checks that are not regressions: {unknown}")
    left = [r for r in cmp.regressions if r not in retire]
    if left:
        raise RecordRefused(f"{len(left)} check(s) passed before and fail now: " + ", ".join(left[:10])
                            + ". Fix them. Only if a check is truly obsolete, name it with --retire.")
    if baseline is not None and cmp.version_changed and not cmp.solved:
        raise RecordRefused(
            f"version {cmp.new_version} must beat {cmp.old_version}: it passes everything {cmp.old_version} passed "
            f"but solves none of the {sum(len(t.get('open', [])) for t in baseline.get('tasks', {}).values())} "
            "check(s) that were open. Solve one, or add a task for the field report this release fixes "
            "(record it as open on the old version first), then record again.")
    passed, total = totals(results)
    history = list((baseline or {}).get("history", []))
    history.append({
        "version": version, "date": today or time.strftime("%Y-%m-%d", time.gmtime()),
        "score": passed, "checks": total, "solved": cmp.solved, "added_tasks": cmp.added_tasks,
        "new_checks": len(cmp.new_checks), "edited_tasks": cmp.edited, "removed_tasks": cmp.removed_tasks,
        "retired": retire, **({"note": note} if note else {}),
    })
    return {
        "format": FORMAT,
        "$comment": "Written by `vectocheck bench record`. Do not edit by hand: CI compares every run with it.",
        "version": version, "score": passed, "checks": total,
        "tasks": {r.id: {"title": r.title, "digest": r.digest, "passed": sorted(r.passed), "open": sorted(r.open)}
                  for r in sorted(results, key=lambda r: r.id)},
        "history": history,
    }


def explain_comparison(cmp: Comparison, results: list[TaskResult]) -> tuple[bool, list[str]]:
    """(gate passes, plain-English lines)."""
    passed, total = totals(results)
    lines = [f"VectoCheck {cmp.new_version}: {passed} of {total} benchmark checks pass."]
    if cmp.skipped:
        lines.append(f"{len(cmp.skipped)} check(s) skipped (engines not run); the gate ignores them.")
    if cmp.matches:
        lines.append("Matches the recorded baseline exactly: no regressions.")
        return True, lines
    if cmp.regressions:
        lines.append(f"REGRESSION: {len(cmp.regressions)} check(s) passed in the baseline and fail now:")
        lines += [f"  - {r}" for r in cmp.regressions[:20]]
    if not cmp.old_version:
        lines.append("There is no recorded baseline yet: run `vectocheck bench record` and commit benchmark/BASELINE.json.")
        return False, lines
    if cmp.version_changed:
        lines.append(f"The version changed from {cmp.old_version or '(none)'} to {cmp.new_version}. A new version "
                     "must beat the last one: run `vectocheck bench record`, which accepts it only if it solves "
                     "at least one open check and breaks none.")
    if cmp.solved:
        lines.append(f"Improved: {len(cmp.solved)} open check(s) now pass. Run `vectocheck bench record` to raise the bar:")
        lines += [f"  - {r}" for r in cmp.solved[:20]]
    if cmp.added_tasks or cmp.removed_tasks or cmp.edited or cmp.new_checks or cmp.gone_open:
        what = []
        if cmp.added_tasks:
            what.append(f"new task(s) {', '.join(cmp.added_tasks)}")
        if cmp.removed_tasks:
            what.append(f"removed task(s) {', '.join(cmp.removed_tasks)}")
        if cmp.edited:
            what.append(f"edited task(s) {', '.join(cmp.edited)}")
        if cmp.new_checks and not cmp.added_tasks:
            what.append(f"{len(cmp.new_checks)} new check(s)")
        if cmp.gone_open:
            what.append(f"{len(cmp.gone_open)} open check(s) no longer exist")
        lines.append("The benchmark itself changed (" + "; ".join(what) + "). Run `vectocheck bench record`.")
    return False, lines


def render_results(results: list[TaskResult], verbose: bool = False) -> str:
    out = []
    for r in results:
        out.append(f"{r.id}: {len(r.passed)} of {len(r.passed) + len(r.open)} pass ({r.seconds:.1f}s)  {r.title}")
        for c in r.checks:
            if c.skipped or not c.passed or verbose:
                out.append(f"  [{c.status}] {c.id}" + (f": {c.detail}" if c.detail and (verbose or not c.passed) else ""))
    passed, total = totals(results)
    out.append(f"Score: {passed} of {total} checks.")
    return "\n".join(out)


def results_json(results: list[TaskResult]) -> dict:
    passed, total = totals(results)
    return {"version": __version__, "score": passed, "checks": total,
            "tasks": [{"id": r.id, "title": r.title, "digest": r.digest, "seconds": round(r.seconds, 2),
                       "checks": [{"id": c.id, "status": c.status, "detail": c.detail} for c in r.checks]}
                      for r in results]}


def write_baseline(data: dict, path: Path | None = None) -> None:
    Path(path or BASELINE_FILE).write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")


def parse_engines(text: str) -> tuple[str, ...]:
    if text in ("all", ""):
        return ENGINES
    if text == "none":
        return ()
    got = tuple(x.strip() for x in text.split(",") if x.strip())
    bad = [g for g in got if g not in ENGINES]
    if bad:
        raise ValueError(f"unknown engine(s) {bad}; choose from {', '.join(ENGINES)}, all or none")
    return got


__all__ = ["Check", "TaskResult", "TaskError", "run_all", "run_task", "compare", "make_baseline",
           "explain_comparison", "score_project", "load_baseline", "write_baseline"]
