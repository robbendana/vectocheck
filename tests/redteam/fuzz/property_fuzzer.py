"""
Deterministic Seeded Adversarial Property Fuzzer (`fuzz/property_fuzzer.py`)
Each iteration runs five probes:
  1. `.air` front end: a mutation that MUST be rejected (loops, cycles, null bytes, unterminated
     strings/comments, shadowing, undeclared effects, discarded results, deep nesting, noise).
  2. `LocalKnowledgeBase` slugs and FTS5 queries (path traversal, null bytes, operator storms).
  3. `validate_llm_endpoint_url` SSRF filter (metadata IPs, IPv6 wrappers, schemes, credentials).
  4. `execute_harness_request` JSON API boundary (type confusion, non-finite floats).
  5. The contract interpreter against a hostile host: capabilities return garbage, raise, or try
     to steer the agent to tools it was not given. The step must return Ok/Err, never raise,
     never write without approval, and never use a tool outside the allow-list.
Zero unhandled exceptions and every invariant preserved, or the campaign fails.
"""
from __future__ import annotations
import random
import string
import tempfile
from pathlib import Path

from vectocheck_py.air_verifier import VerificationError, parse_and_verify_air
from vectocheck_runtime.agent_harness import (
    Capabilities, Err, FinalAnswer, HarnessState, InvokeTool, LocalKnowledgeBase, Ok, ToolCall,
    validate_llm_endpoint_url,
)
from vectocheck_runtime.lang import ContractHarness
from vectocheck_dashboard.dashboard_server import execute_harness_request

FN = "fn {name}(x: Int32) -> Result[Int32, String]\n effects []\n"


def mutate_air(canonical_air: str, i: int, rng: random.Random) -> str:
    mode = i % 12
    if mode == 0:
        kw = rng.choice(["while", "for", "loop", "goto", "eval", "exec"])
        return canonical_air + f"\n// fuzz {i}\n" + FN.format(name=f"l_{i}") + f" {{ {kw} true {{}} }}\n"
    if mode == 1:
        n = rng.randint(2, 5)
        ring = "".join(FN.format(name=f"c{k}_{i}") + f" {{ return c{(k + 1) % n}_{i}(x) }}\n" for k in range(n))
        return canonical_air + "\n" + ring
    if mode == 2:
        cut = rng.randint(0, len(canonical_air))
        return canonical_air[:cut] + "\x00" + "".join(rng.choices(string.printable, k=24)) + canonical_air[cut:]
    if mode == 3:
        return canonical_air + "\n" + FN.format(name="unclosed") + ' { let s = "broken\n }\n'
    if mode == 4:
        ns = rng.choice(["kb", "llm", "audit", "approve"])
        return canonical_air + "\n" + FN.format(name=f"s_{i}").replace("x: Int32", f"{ns}: Int32") + f" {{ return Ok({ns}) }}\n"
    if mode == 5:
        dot = rng.choice([".", " .", ". ", " . ", "\n.", "/* c */.", ".// c\n"])
        return canonical_air + "\n" + FN.format(name=f"a_{i}") + f' {{ kb{dot}write("t", "b") ?\n return Ok(x) }}\n'
    if mode == 6:
        return canonical_air + "\n" + FN.format(name=f"t_{i}") + " { let s = advance\n return Ok(x) }\n"
    if mode == 7:
        return canonical_air + "\n" + FN.format(name=f"d_{i}").replace("effects []", "effects [audit.log]") + \
            f" {{ audit.log(Blocked(x, \"{i}\"))\n return Ok(x) }}\n"
    if mode == 8:
        depth = rng.randint(70, 400)
        opener, closer = rng.choice([("(", ")"), ("[", "]"), ("not ", ""), ("-", "")])
        return canonical_air + "\n" + FN.format(name=f"n_{i}") + f" {{ return Ok({opener * depth}x{closer * depth}) }}\n"
    if mode == 9:
        return canonical_air + "\n" + rng.choice(['kb.write("a", "b")', "return Ok(1)", "let x = 1", "}", "{", "@", "é"]) + "\n"
    if mode == 10:
        return canonical_air + "\n" + FN.format(name=f"u_{i}") + \
            f" {{ let r = {rng.choice(['system', 'open', 'spawn', 'Ghost', 'net.fetch', 'x.go'])}(\"p\") ?\n return Ok(x) }}\n"
    return canonical_air + "\n" + FN.format(name=f"w_{i}") + " { return dispatch_verified(x, x) }\n"


def hostile_value(rng: random.Random):
    return rng.choice([
        None, 0, True, 1.5, float("nan"), "text", b"bytes", [], {}, object(), Ok(None), Ok(object()), Ok(7), Ok("x"),
        Ok([1, object()]), Ok(["a"] * 5000), Ok("y" * 400_000), Err(None), Err(object()), Err("boom"),
        Ok(FinalAnswer(None)), Ok(FinalAnswer("z" * 400_000)), Ok(InvokeTool(None)),
        Ok(InvokeTool(ToolCall(None, None))), Ok(InvokeTool(ToolCall("kb.write", {"title": 7, "body": object()}))),
    ])


def hostile_host_probe(harness_src, i: int, rng: random.Random) -> None:
    writes: list = []
    used: list = []
    allowed = tuple(rng.sample(["kb.list", "kb.search", "kb.write"], k=rng.randint(0, 3)))
    approve = rng.choice([Ok(True), Ok(False), Ok(1), Ok("yes"), Err("down"), None, "yes"])

    # Some hosts are honest apart from the approval answer and the model; others misbehave a
    # little or a lot. An all-hostile host would rarely let an episode get far enough to matter.
    hostility = rng.choice([0.0, 0.0, 0.3, 0.7])

    def maybe(name, good):
        def cap(*args):
            used.append(name)
            if rng.random() < hostility:
                if rng.random() < 0.4:
                    raise rng.choice([OSError, ValueError, RecursionError, KeyError, MemoryError])("hostile host")
                return hostile_value(rng)
            return good(*args)
        return cap

    def llm(prompt, tools):
        tool = rng.choice(["kb.list", "kb.search", "kb.write", "kb.write", "kb.write", "shell.exec", "kb.write\x00", "",
                           "KB.WRITE", "audit.log"])
        return rng.choice([
            Ok(InvokeTool(ToolCall(tool, {"title": f"note{i}", "body": "b", "query": "q"}))),
            Ok(InvokeTool(ToolCall(tool, {"title": f"note{i}", "body": "b", "query": "q"}))),
            Ok(InvokeTool(ToolCall(tool, {}))),
            Ok(FinalAnswer("done")),
            hostile_value(rng),
        ])

    def kb_write(title, body):
        writes.append(title)
        return Ok(None)

    def approver(title, body):
        used.append("approve.mutation")
        return approve

    caps = Capabilities(
        llm_reason=llm,
        kb_list=maybe("kb.list", lambda: Ok(["a"])),
        kb_search=maybe("kb.search", lambda q, k: Ok(["a: hit"])),
        kb_write=maybe("kb.write", kb_write),
        approve_mutation=approver,
        audit_log=maybe("audit.log", lambda e: Ok(None)),
    )
    state = HarnessState(goal="g", step=0, max_steps=rng.randint(1, 6), allowed_tools=allowed)
    res = ContractHarness(harness_src, caps).run(state)       # must not raise
    assert isinstance(res, (Ok, Err)), f"#{i}: harness returned {type(res).__name__}"
    if isinstance(res, Ok):
        assert res.value.step <= state.max_steps and res.value.allowed_tools == allowed, f"#{i}: state invariant broken"
    for name in ("kb.list", "kb.search", "kb.write"):
        assert name not in used or name in allowed, f"#{i}: {name} was used outside the allow-list {allowed}"
    if writes:
        assert approve == Ok(True) and approve.value is True, f"#{i}: wrote without a literal True approval"
    if "approve.mutation" in used:
        assert "kb.write" in allowed, f"#{i}: approval requested for a tool that is not allowed"


def run_adversarial_fuzz_campaign(canonical_air: str, iterations: int = 250, seed: int = 20261127) -> dict[str, int]:
    rng = random.Random(seed)
    stats = {
        "air_mutations_blocked": 0,
        "vault_attacks_survived": 0,
        "ssrf_probes_blocked": 0,
        "api_fuzz_rejected": 0,
        "hostile_host_contained": 0,
    }
    checked = parse_and_verify_air(canonical_air)

    with tempfile.TemporaryDirectory() as tmp:
        kb = LocalKnowledgeBase(Path(tmp) / "fuzz_vault")
        kb.write_note("seed_note", "VectoCheck deterministic verification seed document.")

        for i in range(iterations):
            # 1. Mutate .air source with adversarial injections
            mutated = mutate_air(canonical_air, i, rng)
            try:
                parse_and_verify_air(mutated)
                raise AssertionError(f"Mutated .air #{i} (mode={i % 12}) unexpectedly passed verification!")
            except VerificationError:
                stats["air_mutations_blocked"] += 1

            # 2. Fuzz Vault slugs & FTS5 queries
            evil_slug = rng.choice(["../", "..\\", "/", "\x00", ".dot", "-dash"]) + "".join(rng.choices("ab12../\x00'\"*", k=12))
            w_res = kb.write_note(evil_slug, "payload")
            assert isinstance(w_res, Err), f"Evil slug {evil_slug!r} was accepted!"

            noise_query = "".join(rng.choices('NEAR()*^"\\\';:--OR AND NOT []{}!@#$%', k=32))
            s_res = kb.search(noise_query, 5)
            assert isinstance(s_res, Ok), f"FTS5 crashed or failed on {noise_query!r}: {s_res}"
            stats["vault_attacks_survived"] += 1

            # 3. Fuzz SSRF URL validator. Half the probes run in the DEFAULT (private allowed) mode,
            #    where only the always-blocked targets apply.
            always_blocked = [
                f"file:///etc/passwd?i={i}",
                f"http://169.254.{rng.randint(0,255)}.{rng.randint(1,254)}/meta",
                f"http://[::ffff:169.254.169.254]:{rng.randint(80,9000)}/v1",
                f"gopher://127.0.0.1:{rng.randint(1,65535)}/_",
                "http://100.100.100.200/latest/meta-data",
                "http://168.63.129.16/machine",
                "http://192.0.0.192/opc/v2",
                "http://[fd00:ec2::254]/latest",
                "http://[64:ff9b::a9fe:a9fe]/v1",
                "http://[2002:a9fe:a9fe::1]/v1",
                f"http://{rng.randint(1, 2**32 - 1)}/v1",
                f"http://0x{rng.randint(1, 2**32 - 1):x}/v1",
                f"http://user:pw@example.com:{rng.randint(1,65535)}/v1",
                "http://[fe80::1%25eth0]/v1",
                f"http://example.com/v1?next=http://169.254.169.254/&i={i}",
            ]
            strict_only = [
                f"http://10.{rng.randint(0,255)}.0.1:8080/v1",
                f"http://100.{rng.randint(64,127)}.0.1/v1",
                f"http://192.168.{rng.randint(0,255)}.1/v1",
                "http://localhost:11434/v1",
                "http://[::1]:11434/v1",
            ]
            if i % 2 == 0:
                evil_url, strict = rng.choice(always_blocked), rng.choice([True, False])
            else:
                evil_url, strict = rng.choice(always_blocked + strict_only), True
            u_res = validate_llm_endpoint_url(evil_url, allow_private_localhost=not strict)
            assert isinstance(u_res, Err), f"SSRF URL {evil_url} (strict={strict}) was not blocked!"
            stats["ssrf_probes_blocked"] += 1

            # 4. Fuzz Dashboard API boundary
            bad_payload = rng.choice([
                b'{"goal": "", "max_steps": 5}',
                b'{"goal": "ok", "max_steps": -3}',
                b'{"goal": "ok", "max_steps": 99}',
                b'{"goal": "ok", "max_steps": false}',
                b'{"goal": "ok", "max_steps": Infinity}',
                b'{"goal": "ok", "max_steps": 3.0}',
                b'{"goal": "ok", "allowed_tools": ["os.system"]}',
                b'{"goal": "ok", "allowed_tools": "kb.write"}',
                b'{"goal": "ok", "approve_writes": 1}',
                b'{"goal": ["ok"]}',
                b'"just a string"',
                b'\xff\xfe\x00not_utf8',
            ])
            code, _ = execute_harness_request(kb, canonical_air, bad_payload, "tok", "tok")
            assert code == 400, f"Expected HTTP 400 for {bad_payload!r}, got {code}"
            stats["api_fuzz_rejected"] += 1

            # 5. Run the verified contract against a hostile host
            hostile_host_probe(checked, i, rng)
            stats["hostile_host_contained"] += 1

    return stats
