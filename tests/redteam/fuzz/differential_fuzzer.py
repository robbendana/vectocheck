"""
Python-vs-Rust Differential Fuzzer (`fuzz/differential_fuzzer.py`)

AGENTS.md invariant 6 requires both verifiers to accept and reject exactly the same inputs.
Both are now built on the same grammar, and the Rust one is a port of the Python one, so this
fuzzer holds them to a stricter standard than a shared verdict: for every sample they must
report the SAME ERROR CODE (or both accept). A difference in code means the two parsers
disagree about what the program is, which is how verifier bypasses start.

Samples are seeded mutations of the canonical contract, every valid fixture and every exploit
vector: character and token edits, line shuffles, splices between files, and grammar-aware
fragments (capability calls, contracts, type declarations, deep nesting, non-ASCII, and so on).

Usage: python3 differential_fuzzer.py <path-to-vectocheck-check> [iterations] [seed]
"""
from __future__ import annotations
import random
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from vectocheck_py.air_verifier import VerificationError, parse_and_verify_air

ROOT = Path(__file__).resolve().parents[3]
CANONICAL = ROOT / "specs" / "contracts" / "agent_harness.air"
VALID_DIR = ROOT / "tests" / "fixtures" / "valid_vectors"
INVALID_DIR = ROOT / "tests" / "fixtures" / "invalid_vectors"
ACCEPT = "ACCEPTED"

TOKENS = [
    " ", "\n", "\t", "  ", ".", " . ", "(", ")", "{", "}", "[", "]", ",", ":", "->", "=>", "?", "=", "==",
    "!=", "<=", ">=", "<", ">", "+", "-", "*", "_", '"', '""', '"\\"', '"\\q"', "//", "/*", "*/", "\\",
    "fn ", "\nfn ", "\n  fn ", "fn\t", "cap ", "type ", "let ", "if ", "else ", "match ", "return ", "with ",
    "and ", "or ", "not ", "true", "false", "where ", "self", "result", "Ok(", "Err(", "Some(", "None",
    "let kb = 1\n", 'kb.write("a", "b")', "kb .write(", "kb. write", "state.kb.write(", "kb.write.x(",
    "net.http.get(", "state.helper(", "system(1)", "Ghost(1)", "audit.log(Blocked(1, \"x\"))\n",
    "requires ", "ensures ", "requires kb.list() == Ok([])\n", "ensures execute_step(state) == result\n",
    "requires Ok(1) ? == 1\n", "effects []", "effects [kb.write]", "effects [kb.write, kb.write]",
    "Result[Unit, String]", "Int32", "List[", "Map[String, ", "Option[Int32]", "while", "for", "loop",
    "goto", "eval", "exec", "dispatch_verified", "dispatch_verified(state, call)", "execute_step(state)",
    "advance(state, \"x\")", "shell.run(1)", "é", " ", " ", "\r", "\x0b", "\x7f", "﻿",
    "module ", 'version ""', 'version "1"', "Record {", "Union {", "Record", "Union", "0", "00", "7",
    "2147483647", "2147483648", "99999999999999999999", "1x", "((((((((", "))))))))", "[[[[[[[[",
    "not not not ", "- - - ", ".a.b.c.d", "????", " + 1 + 1 + 1", "\nfn f(x: Int32) -> Result[Int32, String]\n  effects []\n{\n  return Ok(x)\n}\n",
    "\ntype T = Int32 where self >= 0\n", "\ntype U = Union { A, B(Int32) }\n", "\ncap a.b : () -> Result[Unit, String]\n",
    "match x { Ok(v) => v, Err(_) => 0 }", "x with { step: 1 }", "len(", "contains(", "clip(", "sha256(",
    "lower(", "upper(", "trim(", "starts_with(", "ends_with(", "parse_int(", "div(", "mod(", "div(x, 0)",
    # v0.4: text, bounded list ops, record literals, Json
    "split(", "words(", "index_of(", "replace(", "map(", "filter(", "all(", "any(", "map", "any",
    "map(xs, x => x)", "any(xs, x => kb.write(x, x))", "all(xs, x => x ?)", "filter(xs, x => f(x))",
    " x => ", "=> ", "map(map(xs, a => a), b => b)", "State { step: 1 }", "State { step: 1, goal: \"g\" }",
    "T { a: 1, a: 2 }", "Verdict { tag: 1 }", " { f: ", "Json", "JNull", "JStr(", "JObj(", "JList(", "JInt(",
    "JNum(", "JBool(", "json_parse(", "json_get(", "json_at(", "json_path(", "json_str(", "json_keys(",
    "\ntype Json = Record { raw: String }\n", "\ntype F = Union { JStr(Int32) }\n",
    "match j { JNull => 0, _ => 1 }",
    # v0.4.1 / v0.6: constants, words_plain, reserved Record/Union, cap/variant shadowing, type mismatches
    "const ", "const X: Int32 = 1\n", "const X: List[Json] = []\n", "const A: List[Option[Int32]] = []\n",
    "words_plain(", "words_plain(x)", "\ntype Record = Int32 where true\n", "\ntype Union = Int32 where true\n",
    "\ncap len.x : () -> Result[Unit, String]\n", "\ntype U = Union { Json, Int32 }\n",
    '1 + "x"', "true + 1", "if 1 {", "return Ok(1)", 'return Ok("x")', "x.missing", "1.a", "1 ?",
    "1 with { a: 1 }", '[1, "a"]', "map(1, n => n)", "filter([1], n => n)", "sha256(1)", "JObj(1)",
    'match 1 { "a" => 1, _ => 2 }', 'match 1 { 1 => "a", _ => 2 }', 'P { a: "x", b: 1 }',
]
_WORD = re.compile(r"[A-Za-z_][A-Za-z0-9_]*|[0-9]+|\"[^\"\n]*\"|\S")


def py_code(src: str) -> str:
    try:
        parse_and_verify_air(src)
        return ACCEPT
    except VerificationError as exc:
        return exc.code


def rust_code(rust_bin: str, path: Path) -> str:
    res = subprocess.run([rust_bin, str(path)], capture_output=True, timeout=20)
    if res.returncode == 0:
        return ACCEPT
    if res.returncode != 1:
        raise RuntimeError(f"vectocheck-check crashed (exit {res.returncode}): {res.stderr[-400:]!r}")
    m = re.match(rb"REJECTED \[([A-Z0-9_]+)\]", res.stderr)
    if not m:
        raise RuntimeError(f"vectocheck-check printed no error code: {res.stderr[-400:]!r}")
    return m.group(1).decode("ascii")


def mutate(rng: random.Random, src: str, corpus: list[str]) -> str:
    for _ in range(rng.randint(1, 4)):
        op = rng.randrange(9)
        if op == 0 and src:
            i = rng.randrange(len(src))
            src = src[:i] + src[i + 1:]
        elif op == 1:
            i = rng.randrange(len(src) + 1)
            src = src[:i] + rng.choice(TOKENS) + src[i:]
        elif op in (2, 3, 4):
            lines = src.split("\n")
            a, b = rng.randrange(len(lines)), rng.randrange(len(lines))
            if op == 2:
                lines[a], lines[b] = lines[b], lines[a]
            elif op == 3:
                lines.insert(a, lines[b])
            else:
                lines[a] = rng.choice(["  ", "\t", " "]) + lines[a]
            src = "\n".join(lines)
        elif op in (5, 6):
            # Token-level edit: replace, delete or duplicate one lexical token.
            toks = list(_WORD.finditer(src))
            if toks:
                m = rng.choice(toks)
                repl = rng.choice([rng.choice(TOKENS), "", m.group(0) + " " + m.group(0), rng.choice(toks).group(0)])
                src = src[:m.start()] + repl + src[m.end():]
        elif op == 7:
            # Splice a slice of another corpus file in.
            other = rng.choice(corpus)
            a = rng.randrange(len(other) + 1)
            b = min(len(other), a + rng.randint(1, 400))
            i = rng.randrange(len(src) + 1)
            src = src[:i] + other[a:b] + src[i:]
        else:
            # Delete a slice.
            a = rng.randrange(len(src) + 1)
            src = src[:a] + src[a + rng.randint(1, 60):]
    return src


def load_corpus() -> list[str]:
    files = [CANONICAL] + sorted(VALID_DIR.glob("*.air")) + sorted(INVALID_DIR.glob("*.air"))
    return [f.read_text(encoding="utf-8") for f in files]


def run_differential_campaign(rust_bin: str, iterations: int = 600, seed: int = 20261127) -> dict[str, int]:
    rng = random.Random(seed)
    corpus = load_corpus()
    stats = {"samples": 0, "both_accept": 0, "both_reject_same_code": 0, "distinct_codes": 0}
    codes: set[str] = set()
    mismatches: list[tuple[int, str, str, str]] = []
    with tempfile.TemporaryDirectory() as tmp:
        sample = Path(tmp) / "sample.air"
        for i in range(iterations):
            # Every 4th sample mutates the canonical contract, so the accept path is exercised.
            base = corpus[0] if i % 4 == 0 else rng.choice(corpus)
            src = mutate(rng, base, corpus)
            sample.write_text(src, encoding="utf-8", newline="\n")
            p, r = py_code(src), rust_code(rust_bin, sample)
            stats["samples"] += 1
            codes.add(p)
            if p != r:
                mismatches.append((i, p, r, src))
            elif p == ACCEPT:
                stats["both_accept"] += 1
            else:
                stats["both_reject_same_code"] += 1
    stats["distinct_codes"] = len(codes)
    if mismatches:
        i, p, r, src = mismatches[0]
        raise AssertionError(
            f"{len(mismatches)} Python/Rust mismatches in {iterations} samples; first at sample #{i} "
            f"(python={p}, rust={r}):\n{src[:4000]}"
        )
    return stats


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(__doc__)
        raise SystemExit(2)
    iters = int(sys.argv[2]) if len(sys.argv) > 2 else 600
    sd = int(sys.argv[3]) if len(sys.argv) > 3 else 20261127
    print(run_differential_campaign(sys.argv[1], iters, sd))
