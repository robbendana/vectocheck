"""Conformance runner: replay a verified project's examples against the REAL implementation.

`vectocheck conform <folder> -- <command...>` starts <command> once per example (no shell) and talks
to it over stdin/stdout, one JSON object per line ("vectocheck-conform/1"):

  runner  -> program   {"type": "call", "entry": "submit_expense", "args": {"amount": 900, ...}}
  program -> runner    {"type": "cap", "name": "boss.approve", "args": ["Approve $900 for laptop"]}
  runner  -> program   {"type": "cap_result", "result": {"ok": true}}
  ...                  (as many capability calls as the program makes)
  program -> runner    {"type": "result", "result": {"ok": {"tag": "Saved", "args": ["2026-11-28/laptop"]}}}

The program can be anything: a test binary, `botctl review --conform`, a Node script. It must keep
stdout for the protocol (log to stderr), answer within the timeout, and route every outside action
through a "cap" message, which is how the contract's capability promises get checked against
shipping code. Each case is judged with exactly the rules in testvectors.py.

A LABEL-ONLY difference is a failing case whose result has the same outcome as the contract's (the
same Ok variant, e.g. `Ask`) but different details inside it (e.g. `Ask("send_message")` against
`Ask("connector_write")`), with every capability promise kept. It is still a difference, so it does
not pass, but it is reported as its own class so a reader can tell "same decision, different card
text" from a wrong decision. `labels="ok"` counts these as holding.
"""
from __future__ import annotations

import json
import queue
import subprocess
import threading
import time
from dataclasses import dataclass, field
from typing import Any

PROTOCOL = "vectocheck-conform/1"
MAX_LINE = 1_000_000
MAX_MESSAGES = 10_000
MAX_STDERR = 65_536


class Caps:
    """The replay rules for capabilities; shared by the conformance runner and the tests of this module."""

    def __init__(self, mocks: dict, max_calls: dict):
        self.calls: list[str] = []
        self.faults: list[str] = []
        self._mocks, self._max = mocks, max_calls
        self._queues = {k: list(m["answers"]) for k, m in mocks.items() if m["mode"] == "sequence"}

    def call(self, name: str, *args: Any) -> Any:
        self.calls.append(name)
        if name not in self._max:
            self.faults.append(f"called '{name}', which the contract does not declare")
            return {"err": "UndeclaredCapability"}
        if self.calls.count(name) > self._max[name]:
            self.faults.append(f"called '{name}' more than its max_calls ({self._max[name]})")
            return {"err": "CallBudgetExceeded"}
        m = self._mocks.get(name)
        if m is None:
            self.faults.append(f"called '{name}' but the example gives no mock for it")
            return {"err": "NoMock"}
        if m["mode"] == "always":
            return json.loads(json.dumps(m["answers"][0]))
        if not self._queues[name]:
            self.faults.append(f"called '{name}' more times than the example has mocks for")
            return {"err": "NoMockLeft"}
        return self._queues[name].pop(0)


def _canon(x: Any) -> str:
    return json.dumps(x, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


LABEL_ONLY = "label-only difference"


def _outcome(x: Any) -> str | None:
    """The variant name inside an Ok result: {"ok": "Go"} and {"ok": {"tag": "Go", ...}} -> "Go"."""
    if not (isinstance(x, dict) and set(x) == {"ok"}):
        return None
    v = x["ok"]
    if isinstance(v, str):
        return v
    if isinstance(v, dict) and isinstance(v.get("tag"), str) and set(v) <= {"tag", "args"}:
        return v["tag"]
    return None


def label_only(want: Any, got: Any) -> bool:
    """Same Ok variant, different details."""
    a = _outcome(want)
    return a is not None and a == _outcome(got) and _canon(want) != _canon(got)


def judge(case: dict, got: Any, caps: Caps, calls_mode: str = "observed", errors_mode: str = "text") -> str | None:
    """None when the case passes, else why it failed. Order matches examples.run_example. A failure
    whose only problem is a label-only difference starts with LABEL_ONLY."""
    bad = [n for n in case["forbid_calls"] if n in caps.calls]
    if bad:
        return f"called forbidden capabilities {bad} (calls made: {caps.calls})"
    if caps.faults:
        return "; ".join(caps.faults)
    e = case["expect"]
    label = None
    if "err_contains" in e:
        if not (isinstance(got, dict) and set(got) == {"err"}):
            return f"expected an err, got {_canon(got)}"
        text = got["err"] if isinstance(got["err"], str) else _canon(got["err"])
        if errors_mode == "text" and e["err_contains"] not in text:
            return f"expected an error containing {e['err_contains']!r}, got {text!r}"
    elif "ok_kind" in e:
        if _outcome(got) != e["ok_kind"]:
            return f"expected {e['ok_kind']} (any details), got {_canon(got)}"
    elif _canon(got) != _canon(e):
        if not label_only(e, got):
            from .examples import mismatch
            return mismatch(e, got)
        label = f"{LABEL_ONLY}: same outcome {_outcome(e)}, expected {_canon(e)}, got {_canon(got)}"
    want_calls = case["observed_calls"] if calls_mode == "observed" else case["expect_calls"]
    if want_calls is not None and caps.calls != want_calls:
        return f"expected capability calls {want_calls}, got {caps.calls}"
    return label


@dataclass
class CaseResult:
    name: str
    says: str
    passed: bool
    detail: str = ""
    calls: list[str] = field(default_factory=list)
    result: Any = None
    seconds: float = 0.0
    stderr: str = ""
    label_only: bool = False      # failed only because of a label-only difference

    @property
    def status(self) -> str:
        return "PASS" if self.passed else ("LABEL" if self.label_only else "FAIL")

    def as_dict(self) -> dict:
        d = {"name": self.name, "says": self.says, "passed": self.passed, "calls": self.calls, "result": self.result,
             "seconds": round(self.seconds, 3)}
        if self.label_only:
            d["label_only"] = True
        if self.detail:
            d["detail"] = self.detail
        if self.stderr and not self.passed:
            d["stderr_tail"] = self.stderr[-2000:]
        return d


def _reader(stream, q: "queue.Queue[Any]") -> None:
    try:
        for line in iter(lambda: stream.readline(MAX_LINE + 1), ""):
            q.put(line)
    finally:
        q.put(None)


def _drain_stderr(stream, chunks: list[str], limit: int = MAX_STDERR) -> None:
    kept = 0
    try:
        while True:
            chunk = stream.read(4096)
            if not chunk:
                break
            if kept < limit:
                take = chunk[: limit - kept]
                chunks.append(take)
                kept += len(take)
    except (OSError, ValueError):
        pass


def run_case(command: list[str], case: dict, max_calls: dict, timeout: float = 10.0, cwd: str | None = None,
             calls_mode: str = "observed", errors_mode: str = "text", labels: str = "strict") -> CaseResult:
    res = CaseResult(case["name"], case.get("says", ""), False)
    caps = Caps(case["mocks"], max_calls)
    start = time.monotonic()
    try:
        proc = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                text=True, encoding="utf-8", cwd=cwd, bufsize=1)
    except OSError as e:
        res.detail = f"could not start {command[0]!r}: {e}"
        return res
    out_q: "queue.Queue[Any]" = queue.Queue()
    err_chunks: list[str] = []
    readers = [threading.Thread(target=_reader, args=(proc.stdout, out_q), daemon=True),
               threading.Thread(target=_drain_stderr, args=(proc.stderr, err_chunks), daemon=True)]
    for th in readers:
        th.start()

    def send(msg: dict) -> bool:
        try:
            proc.stdin.write(json.dumps(msg, ensure_ascii=False) + "\n")
            proc.stdin.flush()
            return True
        except (BrokenPipeError, OSError):
            return False

    got: Any = None
    finished = False
    try:
        if not send({"type": "call", "protocol": PROTOCOL, "entry": case["entry"], "args": case["args"]}):
            res.detail = "the program closed its input before reading the call"
            return res
        for _ in range(MAX_MESSAGES):
            left = timeout - (time.monotonic() - start)
            try:
                line = out_q.get(timeout=max(left, 0.001))
            except queue.Empty:
                res.detail = f"no answer within {timeout:g}s"
                return res
            if line is None:
                res.detail = "the program exited without sending a result"
                return res
            if len(line) > MAX_LINE:
                res.detail = "a protocol line was too long"
                return res
            if not line.strip():
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                res.detail = f"stdout must be protocol JSON only (log to stderr); got {line.strip()[:120]!r}"
                return res
            kind = msg.get("type") if isinstance(msg, dict) else None
            if kind == "cap" and isinstance(msg.get("name"), str):
                args = msg.get("args", [])
                answer = caps.call(msg["name"], *(args if isinstance(args, list) else [args]))
                send({"type": "cap_result", "result": answer})
            elif kind == "result" and "result" in msg:
                got, finished = msg["result"], True
                break
            else:
                res.detail = f"unexpected message {line.strip()[:120]!r}"
                return res
        if not finished:
            res.detail = f"more than {MAX_MESSAGES} messages"
            return res
        res.result, res.calls = got, list(caps.calls)
        why = judge(case, got, caps, calls_mode, errors_mode)
        res.passed, res.detail = why is None, why or ""
        res.label_only = bool(why and why.startswith(LABEL_ONLY))
        if res.label_only and labels == "ok":
            res.passed = True
        return res
    finally:
        res.calls = list(caps.calls)
        res.seconds = time.monotonic() - start
        try:
            proc.stdin.close()
        except OSError:
            pass
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        for th in readers:
            th.join(timeout=2)
        for stream in (proc.stdout, proc.stderr):
            try:
                stream.close()
            except OSError:
                pass
        res.stderr = "".join(err_chunks)


def run_all(vectors: dict, command: list[str], timeout: float = 10.0, cwd: str | None = None,
            only: list[str] | None = None, calls_mode: str = "observed", errors_mode: str = "text",
            labels: str = "strict") -> list[CaseResult]:
    max_calls = {k: c["max_calls"] for k, c in vectors["capabilities"].items()}
    cases = [c for c in vectors["cases"] if not only or c["name"] in only]
    return [run_case(command, c, max_calls, timeout, cwd, calls_mode, errors_mode, labels) for c in cases]


def summary(results: list[CaseResult]) -> str:
    """One line: how many hold, how many differ only in a label, how many fail."""
    passed = sum(r.passed for r in results)
    labels = sum(r.label_only and not r.passed for r in results)
    labels_ok = sum(r.label_only and r.passed for r in results)
    line = f"{passed} of {len(results)} examples hold for the real program."
    if labels:
        line += (f" {labels} differ only in a label (same decision, different detail), "
                 f"{len(results) - passed - labels} fail outright.")
    if labels_ok:
        line += f" ({labels_ok} of those holding differ only in a label, accepted with --labels ok.)"
    return line
