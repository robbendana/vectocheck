"""The canonical contract executed by the interpreter, and the interpreter's own semantics."""
import hashlib
import tempfile
import unittest
from pathlib import Path

from vectocheck_runtime import agent_harness as rt
from vectocheck_runtime.lang import (
    UNIT, ContractHarness, Err, FrozenMap, Interpreter, Ok, Record, Variant, bindings_from_capabilities, load_air,
)

ROOT = Path(__file__).resolve().parents[3]
CANONICAL = (ROOT / "specs" / "contracts" / "agent_harness.air").read_text(encoding="utf-8")
TOUR = (ROOT / "tests" / "fixtures" / "valid_vectors" / "language_tour.air").read_text(encoding="utf-8")

HDR = 'module probe version "1"\ncap kb.write : (String, String) -> Result[Unit, String]\n'


def scripted_reasoner(script, prompts=None):
    steps = list(script)

    def _reason(prompt, tools):
        if prompts is not None:
            prompts.append(prompt)
        return steps.pop(0) if steps else rt.Ok(rt.FinalAnswer("done"))
    return _reason


def tool(name, **args):
    return rt.Ok(rt.InvokeTool(rt.ToolCall(name, args)))


class TestCanonicalContractRuns(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.kb = rt.LocalKnowledgeBase(Path(self.tmp.name) / "vault")
        self.kb.write_note("q3_roadmap", "Q3 roadmap: ship the verifier")
        self.audit = rt.HashChainedAuditLog(Path(self.tmp.name) / "audit.jsonl")
        self.checked = load_air(CANONICAL)
        self.approvals = []

    def tearDown(self):
        self.tmp.cleanup()

    def caps(self, script, approve=True, prompts=None, **over):
        def approver(title, body):
            self.approvals.append((title, body))
            return rt.Ok(approve)
        base = dict(
            llm_reason=scripted_reasoner(script, prompts), kb_list=self.kb.list_notes, kb_search=self.kb.search,
            kb_write=self.kb.write_note, approve_mutation=approver, audit_log=self.audit.append,
        )
        base.update(over)
        return rt.Capabilities(**base)

    def run_episode(self, script, approve=True, tools=("kb.list", "kb.search", "kb.write"), max_steps=5, **over):
        harness = ContractHarness(self.checked, self.caps(script, approve, **over))
        return harness.run(rt.HarnessState(goal="roadmap", step=0, max_steps=max_steps, allowed_tools=tuple(tools)))

    def events(self):
        return [e["event"] for e in self.audit.events()]

    def test_happy_path_list_search_write_finish(self):
        res = self.run_episode([
            tool("kb.list"),
            tool("kb.search", query="roadmap"),
            tool("kb.write", title="q3_brief", body="brief"),
            rt.Ok(rt.FinalAnswer("written")),
        ])
        self.assertIsInstance(res, rt.Ok)
        self.assertEqual((res.value.step, res.value.done), (4, True))
        self.assertEqual(self.kb.read_note("q3_brief").value, "brief")
        self.assertEqual(self.events(), ["ToolExecuted", "ToolExecuted", "WriteApproved", "ToolExecuted", "Completed"])
        self.assertTrue(self.audit.verify_integrity())
        self.assertTrue(any("q3_roadmap" in c for c in res.value.context_chunks))
        self.assertEqual(self.approvals, [("q3_brief", "brief")])
        # The audit chain commits to the exact bytes that were approved and written.
        approved = self.audit.events()[2]
        self.assertEqual(approved["args"], ["q3_brief", hashlib.sha256(b"brief").hexdigest()])
        self.assertEqual(approved["step"], 2)

    def test_prompt_injected_tool_is_blocked_and_audited(self):
        res = self.run_episode([tool("shell.exec", cmd="id")])
        self.assertEqual(res, rt.Err("UnauthorizedTool: shell.exec"))
        self.assertEqual(self.events(), ["Blocked", "StepFailed"])
        self.assertEqual(self.audit.events()[0]["args"], ["shell.exec"])

    def test_allowed_tool_the_contract_does_not_implement_is_refused(self):
        res = self.run_episode([tool("shell.exec", cmd="id")], tools=("shell.exec",))
        self.assertEqual(res, rt.Err("UnknownTool: shell.exec"))
        self.assertEqual(self.events(), ["Blocked", "StepFailed"])

    def test_tool_not_in_allow_list_cannot_be_used_even_if_the_contract_implements_it(self):
        res = self.run_episode([tool("kb.write", title="x", body="y")], tools=("kb.search",))
        self.assertEqual(res, rt.Err("UnauthorizedTool: kb.write"))
        self.assertEqual(self.approvals, [])
        self.assertNotIn("x", self.kb.list_notes().value)

    def test_human_denial_is_audited_and_nothing_written(self):
        res = self.run_episode([tool("kb.write", title="x", body="y")], approve=False)
        self.assertEqual(res, rt.Err("DeniedByHuman: kb.write x"))
        self.assertNotIn("x", self.kb.list_notes().value)
        self.assertEqual(self.events(), ["DeniedByHuman", "StepFailed"])

    def test_approval_error_is_audited_and_nothing_written(self):
        res = self.run_episode([tool("kb.write", title="x", body="y")], approve_mutation=lambda t, b: rt.Err("Timeout"))
        self.assertEqual(res, rt.Err("ApprovalError: Timeout"))
        self.assertNotIn("x", self.kb.list_notes().value)
        self.assertEqual(self.events(), ["ApprovalFailed", "StepFailed"])

    def test_tool_error_is_audited_not_silently_propagated(self):
        res = self.run_episode([tool("kb.write", title="../etc/passwd", body="y")])
        self.assertIn("PathTraversalBlocked", res.error)
        self.assertEqual(self.events(), ["WriteApproved", "ToolFailed", "StepFailed"])

    def test_model_failure_is_audited(self):
        res = self.run_episode([rt.Err("HTTP 500")])
        self.assertEqual(res, rt.Err("ModelError: HTTP 500"))
        self.assertEqual(self.events(), ["ModelFailed", "StepFailed"])

    def test_budget_is_enforced(self):
        res = self.run_episode([tool("kb.search")] * 30, max_steps=3)
        self.assertIsInstance(res, rt.Ok)
        self.assertEqual((res.value.step, res.value.done), (3, False))
        self.assertEqual(self.events(), ["ToolExecuted"] * 3 + ["BudgetExhausted"])

    def test_context_window_and_observations_are_bounded(self):
        self.kb.write_note("huge", "roadmap " * 15000)
        prompts = []
        harness = ContractHarness(self.checked, self.caps([tool("kb.search", query="roadmap")] * 20, prompts=prompts))
        res = harness.run(rt.HarnessState(goal="roadmap", step=0, max_steps=20, allowed_tools=("kb.search",),
                                          context_chunks=()))
        self.assertIsInstance(res, rt.Ok)
        self.assertLessEqual(len(res.value.context_chunks), 32)
        self.assertTrue(all(len(c) <= 8192 for c in res.value.context_chunks))
        # The model is shown at most the last six observations.
        self.assertTrue(all(p.count("kb.search ->") <= 6 for p in prompts))
        self.assertTrue(all(len(str(e)) < 2048 for e in self.audit.events()))

    def test_model_cannot_widen_its_own_permissions(self):
        harness = ContractHarness(self.checked, self.caps([tool("kb.search", query="x")]))
        st = rt.HarnessState(goal="g", step=0, max_steps=2, allowed_tools=("kb.search",))
        nxt = harness.step(st).value
        self.assertEqual((nxt.allowed_tools, nxt.max_steps, nxt.goal, nxt.step), (("kb.search",), 2, "g", 1))

    def test_host_faults_become_err(self):
        def boom(prompt, tools):
            raise OSError("disk on fire")
        res = self.run_episode([], llm_reason=boom)
        self.assertIsInstance(res, rt.Err)
        self.assertIn("llm.reason", res.error)
        self.assertEqual(self.events()[-1], "StepFailed")

    def test_host_returning_wrong_shape_is_rejected(self):
        for bad in (lambda p, t: "not a result", lambda p, t: rt.Ok("not an action"), lambda p, t: rt.Ok(None),
                    lambda p, t: rt.Ok(rt.InvokeTool(rt.ToolCall(7, {})))):
            res = self.run_episode([], llm_reason=bad)
            self.assertIsInstance(res, rt.Err)
        b = bindings_from_capabilities(self.caps([]))
        b["llm.reason"] = lambda goal, tools, ctx: Ok(Variant("InvokeTool", ("not a ToolCall record",)))
        interp = Interpreter(self.checked, b)
        st = Record.make("HarnessState", {"goal": "g", "step": 0, "max_steps": 3, "context_chunks": (),
                                          "allowed_tools": (), "done": False})
        res = interp.call("execute_step", [st])
        self.assertEqual(res.name, "Err")
        self.assertIn("llm.reason", res.args[0])

    def test_bindings_must_match_declared_caps(self):
        with self.assertRaises(ValueError):
            Interpreter(self.checked, {"llm.reason": lambda *a: Ok(UNIT)})

    def test_undeclared_capabilities_are_never_bound(self):
        """A contract that declares only llm.reason and audit.log cannot reach the vault."""
        small = ('module m version "1"\n'
                 "cap llm.reason : (String, List[String], List[String]) -> Result[AgentAction, String]\n"
                 "cap audit.log : (TraceEvent) -> Result[Unit, String]\n"
                 "type ToolCall = Record { tool_name: String, arguments: Map[String, String] }\n"
                 "type AgentAction = Union { InvokeTool(ToolCall), FinalAnswer(String) }\n"
                 "type TraceEvent = Union { Seen(Int32) }\n"
                 "type HarnessState = Record { goal: String, step: Int32, max_steps: Int32, context_chunks: List[String],"
                 " allowed_tools: List[String], done: Bool }\n"
                 "fn execute_step(state: HarnessState) -> Result[HarnessState, String]\n"
                 "  effects [llm.reason, audit.log]\n{\n"
                 "  let a = llm.reason(state.goal, state.allowed_tools, state.context_chunks) ?\n"
                 "  audit.log(Seen(state.step)) ?\n"
                 "  return Ok(state with { step: state.step + 1, done: true })\n}\n")
        harness = ContractHarness(small, self.caps([tool("kb.write", title="x", body="y")]))
        self.assertEqual(sorted(harness.interp.bindings), ["audit.log", "llm.reason"])
        res = harness.run(rt.HarnessState(goal="g", step=0, max_steps=3, allowed_tools=("kb.write",)))
        self.assertIsInstance(res, rt.Ok)
        self.assertNotIn("x", self.kb.list_notes().value)
        self.assertEqual(self.approvals, [])


class TestInterpreterSemantics(unittest.TestCase):
    def run_fn(self, src, fn, args, fuel=None):
        kw = {} if fuel is None else {"fuel": fuel}
        return Interpreter(load_air(HDR + src), {"kb.write": lambda a, b: Ok(UNIT)}, **kw).call(fn, args)

    def test_int32_overflow_is_err(self):
        res = self.run_fn("fn f(x: Int32) -> Result[Int32, String]\n effects []\n{ return Ok(x * x) }", "f", [2**20])
        self.assertEqual(res.name, "Err")
        self.assertIn("Int32 overflow", res.args[0])

    def test_bool_is_not_int(self):
        res = self.run_fn("fn f(x: Int32) -> Result[Int32, String]\n effects []\n{ return Ok(x) }", "f", [True])
        self.assertEqual(res.name, "Err")

    def test_requires_and_ensures_return_err(self):
        src = ("fn f(x: Int32) -> Result[Int32, String]\n effects []\n requires x >= 0\n"
               " ensures match result { Ok(v) => v == x + 1, Err(_) => true }\n{ return Ok(x + 2) }")
        self.assertEqual(self.run_fn(src, "f", [-1]), Err("RequiresViolated: f clause 1"))
        self.assertEqual(self.run_fn(src, "f", [1]), Err("EnsuresViolated: f clause 1"))

    def test_wrong_return_type_is_err(self):
        src = ("type Small = Int32 where self <= 3\n"
               "fn f(x: Int32) -> Result[Small, String]\n effects []\n{ return Ok(x + 10) }")
        res = self.run_fn(src, "f", [1])
        self.assertEqual(res.name, "Err")
        self.assertIn("does not conform", res.args[0])
        cap = ("cap tool.get : () -> Result[Int32, String]\n"
               "fn f() -> Result[Int32, String]\n effects [tool.get]\n{ return tool.get() }")
        bad = Interpreter(load_air(HDR + cap), {"kb.write": lambda a, b: Ok(UNIT),
                                                 "tool.get": lambda: Ok("text")}).call("f", [])
        self.assertEqual(bad.name, "Err")
        self.assertIn("HostContractViolation", bad.args[0])

    def test_try_propagates_err(self):
        src = ('fn g(x: Int32) -> Result[Int32, String]\n effects []\n{ return Err("boom") }\n'
               "fn f(x: Int32) -> Result[Int32, String]\n effects []\n{\n let y = g(x) ?\n return Ok(y)\n}")
        self.assertEqual(self.run_fn(src, "f", [1]), Err("boom"))

    def test_record_with_rechecks_refinements(self):
        src = ("type Small = Int32 where self <= 3\ntype S = Record { n: Small }\n"
               "fn f(s: S) -> Result[S, String]\n effects []\n{ return Ok(s with { n: s.n + 5 }) }")
        res = self.run_fn(src, "f", [Record.make("S", {"n": 1})])
        self.assertEqual(res.name, "Err")

    def test_clip_and_sha256_builtins(self):
        src = ("fn f(s: String) -> Result[String, String]\n effects []\n{ return Ok(concat(clip(s, 3), sha256(s))) }")
        self.assertEqual(self.run_fn(src, "f", ["abcdef"]), Ok("abc" + hashlib.sha256(b"abcdef").hexdigest()))
        self.assertEqual(self.run_fn(src, "f", ["aé"]), Ok("aé" + hashlib.sha256("aé".encode()).hexdigest()))
        neg = "fn f(s: String) -> Result[String, String]\n effects []\n{ return Ok(clip(s, 0 - 1)) }"
        self.assertEqual(self.run_fn(neg, "f", ["abc"]), Ok(""))
        good = "fn f(s: String) -> Result[String, String]\n effects []\n{ return Ok(sha256(s)) }"
        self.assertEqual(self.run_fn(good, "f", [1]).name, "Err")

    def test_v031_text_builtins(self):
        f = lambda body: "fn f(s: String) -> Result[String, String]\n effects []\n{ return Ok(" + body + ") }"
        self.assertEqual(self.run_fn(f("lower(s)"), "f", ["MiXeD Ünï"]), Ok("mixed Ünï"))   # ASCII only, on purpose
        self.assertEqual(self.run_fn(f("upper(s)"), "f", ["abc é"]), Ok("ABC é"))
        self.assertEqual(self.run_fn(f("trim(s)"), "f", ["  \t hi there \n"]), Ok("hi there"))
        b = lambda body: "fn f(s: String) -> Result[Bool, String]\n effects []\n{ return Ok(" + body + ") }"
        self.assertEqual(self.run_fn(b('contains(s, "@")'), "f", ["a@b"]), Ok(True))
        self.assertEqual(self.run_fn(b('contains(s, "@")'), "f", ["ab"]), Ok(False))
        self.assertEqual(self.run_fn(b('starts_with(s, "ab")'), "f", ["abc"]), Ok(True))
        self.assertEqual(self.run_fn(b('ends_with(s, "ab")'), "f", ["abc"]), Ok(False))
        self.assertEqual(self.run_fn(b('contains(s, "@")'), "f", [1]).name, "Err")

    def test_v031_parse_int(self):
        src = "fn f(s: String) -> Result[Int32, String]\n effects []\n{ return parse_int(s) }"
        for text, want in [("42", Ok(42)), ("-7", Ok(-7)), ("0007", Ok(7)), ("2147483647", Ok(2147483647)),
                           ("-2147483648", Ok(-2147483648)), ("2147483648", Err("OutOfRange")),
                           ("9999999999", Err("OutOfRange")), ("99999999999", Err("NotANumber")),
                           ("", Err("NotANumber")), ("-", Err("NotANumber")), ("+5", Err("NotANumber")),
                           (" 5", Err("NotANumber")), ("5x", Err("NotANumber")), ("1_000", Err("NotANumber")),
                           ("\u0663", Err("NotANumber"))]:   # Arabic-Indic three: Python's int() would accept it
            with self.subTest(text=text):
                self.assertEqual(self.run_fn(src, "f", [text]), want)

    def test_v031_div_and_mod_never_fault(self):
        d = "fn f(a: Int32, b: Int32) -> Result[Int32, String]\n effects []\n{ return div(a, b) }"
        m = "fn f(a: Int32, b: Int32) -> Result[Int32, String]\n effects []\n{ return mod(a, b) }"
        for a, b, q, r in [(7, 2, 3, 1), (-7, 2, -3, -1), (7, -2, -3, 1), (-7, -2, 3, -1), (0, 5, 0, 0)]:
            with self.subTest(a=a, b=b):
                self.assertEqual(self.run_fn(d, "f", [a, b]), Ok(q))
                self.assertEqual(self.run_fn(m, "f", [a, b]), Ok(r))
                self.assertEqual(q * b + r, a)
        self.assertEqual(self.run_fn(d, "f", [5, 0]), Err("DivideByZero"))
        self.assertEqual(self.run_fn(m, "f", [5, 0]), Err("DivideByZero"))
        self.assertEqual(self.run_fn(d, "f", [-(2**31), -1]), Err("Overflow"))
        self.assertEqual(self.run_fn(m, "f", [-(2**31), -1]), Ok(0))

    def test_v04_text_builtins(self):
        lst = lambda body: "fn f(s: String) -> Result[List[String], String]\n effects []\n{ return Ok(" + body + ") }"
        self.assertEqual(self.run_fn(lst('split(s, ",")'), "f", ["a,,b"]), Ok(("a", "", "b")))
        self.assertEqual(self.run_fn(lst('split(s, "")'), "f", ["abc"]), Ok(("abc",)))
        for name, want in [("get_and_send_all", ("get", "and", "send", "all")),
                           ("listAndDelete", ("list", "and", "delete")),
                           ("HTTPServerV2", ("http", "server", "v2")), ("IOError", ("io", "error")),
                           ("v2Api--x", ("v2", "api", "x")), ("caf\u00e9Bar", ("caf", "bar")), ("", ()), ("__", ())]:
            with self.subTest(name=name):
                self.assertEqual(self.run_fn(lst("words(s)"), "f", [name]), Ok(want))
        i = "fn f(s: String, p: String) -> Result[Int32, String]\n effects []\n{ return Ok(index_of(s, p)) }"
        self.assertEqual(self.run_fn(i, "f", ["h\u00e9llo", "llo"]), Ok(2))     # code points, not bytes
        self.assertEqual(self.run_fn(i, "f", ["abc", "z"]), Ok(-1))
        self.assertEqual(self.run_fn(i, "f", ["abc", ""]), Ok(0))
        r = "fn f(s: String, a: String, b: String) -> Result[String, String]\n effects []\n{ return Ok(replace(s, a, b)) }"
        self.assertEqual(self.run_fn(r, "f", ["aaa", "a", "bb"]), Ok("bbbbbb"))
        self.assertEqual(self.run_fn(r, "f", ["abc", "", "x"]), Ok("abc"))
        self.assertIn("string too long", self.run_fn(r, "f", ["a" * 1000, "a", "b" * 1000]).args[0])

    def test_v04_list_ops(self):
        src = ("fn g(n: Int32) -> Result[Int32, String]\n effects []\n{ return Ok(n * 2) }\n"
               "fn f(xs: List[Int32]) -> Result[List[Int32], String]\n effects []\n"
               "{ return Ok(map(filter(xs, x => x > 1), x => match g(x) { Ok(v) => v, Err(_) => 0 })) }")
        self.assertEqual(self.run_fn(src, "f", [(1, 2, 3)]), Ok((4, 6)))
        b = lambda body: "fn f(xs: List[Int32]) -> Result[Bool, String]\n effects []\n{ return Ok(" + body + ") }"
        self.assertEqual(self.run_fn(b("all(xs, x => x > 0)"), "f", [()]), Ok(True))
        self.assertEqual(self.run_fn(b("any(xs, x => x > 0)"), "f", [()]), Ok(False))
        self.assertEqual(self.run_fn(b("any(xs, x => x > 0)"), "f", [(0, 5)]), Ok(True))
        # all/any stop at the first decisive item: the division by zero later is never evaluated
        self.assertEqual(self.run_fn(b("any(xs, x => 10 * x > 0 and div(10, x) == Ok(1))"), "f", [(10, 0)]), Ok(True))
        self.assertEqual(self.run_fn(b("all(xs, x => x > 0)"), "f", [(True,)]).name, "Err")
        self.assertIn("fuel", self.run_fn(b("all(xs, x => x >= 0)"), "f", [tuple(range(1000))], fuel=500).args[0])

    def test_v04_record_literals_and_nested_fields(self):
        src = ("type In = Record { who: String }\ntype Out = Record { inner: In, n: Int32 }\n"
               "type Small = Int32 where self < 10\ntype Box = Record { v: Small }\n"
               "fn f(s: String) -> Result[String, String]\n effects []\n"
               "{ let o = Out { n: 1, inner: In { who: s } }\n return Ok(o.inner.who) }\n"
               "fn g(n: Int32) -> Result[Box, String]\n effects []\n{ return Ok(Box { v: n }) }")
        self.assertEqual(self.run_fn(src, "f", ["ann"]), Ok("ann"))
        self.assertEqual(self.run_fn(src, "g", [3]), Ok(Record.make("Box", {"v": 3})))
        self.assertIn("does not conform", self.run_fn(src, "g", [30]).args[0])     # refinements apply to literals

    def test_v04_json(self):
        parse = "fn f(s: String) -> Result[Json, String]\n effects []\n{ return json_parse(s) }"
        J = lambda n, *a: Variant(n, a)
        self.assertEqual(self.run_fn(parse, "f", ['{"b": [1, -0, 2.5, 1e3, 99999999999], "a": null}']),
                         Ok(J("JObj", FrozenMap.make({"a": J("JNull"), "b": J("JList", (J("JInt", 1), J("JInt", 0),
                             J("JNum", "2.5"), J("JNum", "1e3"), J("JNum", "99999999999")))}))))
        self.assertEqual(self.run_fn(parse, "f", ['"\\ud83d\\ude80 \\u00e9\\n"']), Ok(J("JStr", "\U0001F680 \u00e9\n")))
        for text, err in [("", "InvalidJson"), ("[1,]", "InvalidJson"), ("NaN", "InvalidJson"), ("01", "InvalidJson"),
                          ("{'a': 1}", "InvalidJson"), ("[1] x", "InvalidJson"), ('"\\ud800"', "InvalidJson"),
                          ('"\\udc00"', "InvalidJson"), ('"tab\there"', "InvalidJson"), ("\ufeff[]", "InvalidJson"),
                          ('{"a": 1, "a": 2}', "DuplicateKey"), ("[" * 17 + "]" * 17, "JsonTooDeep"),
                          ("[" + ",".join(["0"] * 1025) + "]", "JsonTooLarge"), ('[1, {"a": 1, "a": 2}, x]', "DuplicateKey")]:
            with self.subTest(text=text[:20]):
                self.assertEqual(self.run_fn(parse, "f", [text]), Err(err))
        self.assertEqual(self.run_fn(parse, "f", ["[" * 16 + "]" * 16]).name, "Ok")
        read = ("fn f(s: String) -> Result[List[String], String]\n effects []\n{\n let j = json_parse(s) ?\n"
                " let e = match json_str(json_path(j, \"event.attendees.1.email\")) { Some(x) => x, None => \"-\" }\n"
                " let n = match json_int(json_get(j, \"n\")) { Some(x) => int_to_string(x), None => \"-\" }\n"
                " let k = join(json_keys(j), \"+\")\n"
                " let c = int_to_string(len(json_list(json_get(json_get(j, \"event\"), \"attendees\"))))\n"
                " let miss = json_path(json_at(j, 0), \"x.y\") == JNull\n"
                " return Ok([e, n, k, c, match miss { true => \"t\", _ => \"f\" }])\n}")
        doc = '{"n": 7, "event": {"attendees": [{"email": "a@x"}, {"email": "b@x"}]}}'
        self.assertEqual(self.run_fn(read, "f", [doc]), Ok(("b@x", "7", "event+n", "2", "t")))
        self.assertEqual(self.run_fn(read, "f", ['{"n": "7"}']), Ok(("-", "-", "n", "0", "t")))
        # a capability that hands back a malformed Json value is a contract violation, not a crash
        cap = ("cap tool.input : () -> Result[Json, String]\nfn f() -> Result[Json, String]\n effects [tool.input]\n"
               "{ return tool.input() }")
        bad = Interpreter(load_air(HDR + cap), {"kb.write": lambda a, b: Ok(UNIT),
                                                 "tool.input": lambda: Ok(Variant("JInt", (True,)))}).call("f", [])
        self.assertIn("HostContractViolation", bad.args[0])
        # wrong-shape Json values passed at runtime fail boundary conformance cleanly
        wrap = "fn f(j: Json) -> Result[Int32, String]\n effects []\n{ return Ok(len(json_keys(j))) }"
        for bad_j in (Variant("JObj", (FrozenMap.make({"k": 5}),)), Variant("JObj", (1,))):
            res = self.run_fn(wrap, "f", [bad_j])
            self.assertEqual(res.name, "Err")
            self.assertIn("does not conform to Json", res.args[0])

    def test_bad_record_arg_is_err(self):
        fld = ("type S = Record { n: Int32 }\nfn f(s: S) -> Result[Int32, String]\n effects []\n{ return Ok(s.n) }")
        res = self.run_fn(fld, "f", [Record.make("S", {})])
        self.assertEqual(res.name, "Err")
        self.assertIn("does not conform to S", res.args[0])

    def test_fuel_bounds_equality_and_type_checks_on_shared_structures(self):
        """A value that is tiny in memory but exponential when walked cannot stall the harness."""
        src = ("type T = Union { Leaf(Int32), Node(T, T) }\n"
               "fn f(a: T, b: T) -> Result[Bool, String]\n effects []\n{ return Ok(a == b) }")
        a = Variant("Leaf", (1,))
        b = Variant("Leaf", (1,))
        for _ in range(25):                       # 2^25 nodes if walked naively
            a = Variant("Node", (a, a))
            b = Variant("Node", (b, b))
        res = self.run_fn(src, "f", [a, b], fuel=20_000)
        self.assertEqual(res.name, "Err")
        self.assertIn("fuel", res.args[0].lower())

    def test_fuel_exhaustion_is_err(self):
        src = "fn f(x: Int32) -> Result[Int32, String]\n effects []\n{ return Ok(x + 1 + 1 + 1 + 1 + 1 + 1 + 1) }"
        res = self.run_fn(src, "f", [1], fuel=3)
        self.assertEqual(res.name, "Err")

    def test_unknown_entry_and_wrong_arity_are_err(self):
        src = "fn f(x: Int32) -> Result[Int32, String]\n effects []\n{ return Ok(x) }"
        self.assertEqual(self.run_fn(src, "nope", [1]).name, "Err")
        self.assertEqual(self.run_fn(src, "f", [1, 2]).name, "Err")
        self.assertEqual(self.run_fn(src, "f", []).name, "Err")

    def test_hostile_argument_objects_cannot_raise_through_the_interpreter(self):
        class Evil:
            def __eq__(self, other):
                raise RuntimeError("gotcha")
            __hash__ = None
        src = "fn f(x: Int32) -> Result[Int32, String]\n effects []\n{ return Ok(x) }"
        for arg in (Evil(), object(), 1.5, float("nan"), b"bytes", [1], {"a": 1}, 2**40, None):
            self.assertEqual(self.run_fn(src, "f", [arg]).name, "Err", repr(arg))

    def test_language_tour_fixture_executes(self):
        checked = load_air(TOUR)
        self.assertGreaterEqual(len(checked.topological_order), 2)

    def test_v06_map_ordering_and_dedup(self):
        # Total deterministic ordering & dedup across mixed key types (Bool != Int32)
        m1 = FrozenMap.make([
            (Variant("B"), 2),
            (True, "bool_old"),
            (1, "int_val"),
            (Variant("A"), 1),
            (True, "bool_new"),
            (Record.make("R", {"x": 1}), 9),
        ])
        m2 = FrozenMap.make([
            (Record.make("R", {"x": 1}), 9),
            (Variant("A"), 1),
            (1, "int_val"),
            (True, "bool_new"),
            (Variant("B"), 2),
        ])
        self.assertEqual(m1, m2)
        self.assertEqual(len(m1.items), 5)
        mj1 = FrozenMap.make([
            (Variant("JStr", ("z",)), "z"),
            (Variant("JBool", (True,)), "old"),
            (Variant("JInt", (1,)), "int"),
            (Variant("JBool", (True,)), "new"),
        ])
        mj2 = FrozenMap.make([
            (Variant("JInt", (1,)), "int"),
            (Variant("JBool", (True,)), "new"),
            (Variant("JStr", ("z",)), "z"),
        ])
        src_json = "fn f(a: Map[Json, String], b: Map[Json, String]) -> Result[Bool, String]\n effects []\n{ return Ok(a == b) }"
        self.assertEqual(self.run_fn(src_json, "f", [mj1, mj2]), Ok(True))
        src = "fn f(a: Map[Int32, Int32], b: Map[Int32, Int32]) -> Result[Bool, String]\n effects []\n{ return Ok(a == b) }"
        mi1 = FrozenMap.make([(2, 20), (1, 10), (2, 200)])
        mi2 = FrozenMap.make([(1, 10), (2, 200)])
        self.assertEqual(self.run_fn(src, "f", [mi1, mi2]), Ok(True))
        with self.assertRaises(ValueError):
            FrozenMap.make([(i, i) for i in range(1025)])
        over = FrozenMap(tuple((i, i) for i in range(1025)))
        self.assertEqual(self.run_fn(src, "f", [over, over]).name, "Err")

    def test_v06_uncatchable_fuel_exhaustion(self):
        # Refinement predicate running out of fuel must report fuel exhausted, never "does not conform".
        ref_src = (
            "type Big = Int32 where self + 1 + 1 + 1 + 1 > 0\n"
            "fn f(x: Big) -> Result[Int32, String]\n effects []\n{ return Ok(x) }"
        )
        res = self.run_fn(ref_src, "f", [1], fuel=4)
        self.assertEqual(res, Err("RuntimeFault: evaluation fuel exhausted"))

        # Capability return check running out of fuel must report fuel exhausted, never HostContractViolation.
        cap_src = (
            "cap tool.list : () -> Result[List[Int32], String]\n"
            "fn f() -> Result[List[Int32], String]\n effects [tool.list]\n{ return tool.list() }"
        )
        interp = Interpreter(load_air(HDR + cap_src), {
            "kb.write": lambda a, b: Ok(UNIT),
            "tool.list": lambda: Ok(tuple(range(20))),
        }, fuel=10)
        res2 = interp.call("f", [])
        self.assertEqual(res2, Err("RuntimeFault: evaluation fuel exhausted"))

    def test_v06_dos_bounds_and_synthesized_err_validation(self):
        # split / words / words_plain / join bounds
        sp = 'fn f(s: String) -> Result[List[String], String]\n effects []\n{ return Ok(split(s, ",")) }'
        self.assertIn("list exceeds", self.run_fn(sp, "f", ["," * 2000]).args[0])
        wd = "fn f(s: String) -> Result[List[String], String]\n effects []\n{ return Ok(words(s)) }"
        self.assertIn("list exceeds", self.run_fn(wd, "f", ["a " * 2000]).args[0])
        wp = "fn f(s: String) -> Result[List[String], String]\n effects []\n{ return Ok(words_plain(s)) }"
        self.assertIn("list exceeds", self.run_fn(wp, "f", ["a " * 2000]).args[0])
        jn = 'fn f(xs: List[String], sep: String) -> Result[String, String]\n effects []\n{ return Ok(join(xs, sep)) }'
        self.assertIn("string too long", self.run_fn(jn, "f", [("a" * 1000,) * 300, ""]).args[0])

        # _need_json rejects malformed primitive Json payloads
        js = "fn f(j: Json) -> Result[Option[Int32], String]\n effects []\n{ return Ok(json_int(j)) }"
        for bad in (Variant("JInt", (2**31,)), Variant("JBool", (1,)), Variant("JStr", (1,))):
            self.assertEqual(self.run_fn(js, "f", [bad]).name, "Err")

        # Synthesized Err(String) is converted to RuntimeFault when declared error type is not String
        non_str_err = (
            "type MyErr = Union { BadInput }\n"
            "fn helper(x: Int32) -> Result[Int32, MyErr]\n effects []\n requires x > 0\n{ return Ok(x) }\n"
            "fn caller(x: Int32) -> Result[Int32, Int32]\n effects []\n"
            "{ match helper(x) { Ok(v) => { return Ok(v) }, Err(_) => { return Err(1) } } }"
        )
        res = self.run_fn(non_str_err, "caller", [-1])
        self.assertEqual(res.name, "Err")
        self.assertIn("RuntimeFault: RequiresViolated", res.args[0])


if __name__ == "__main__":
    unittest.main()
