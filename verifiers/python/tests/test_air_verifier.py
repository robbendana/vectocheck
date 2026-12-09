import unittest
from pathlib import Path

from vectocheck_py.air_verifier import VerificationError, parse_and_verify_air
from vectocheck_py.errors import ERROR_CODES

ROOT = Path(__file__).resolve().parents[3]
BASE_AIR = (ROOT / "specs" / "contracts" / "agent_harness.air").read_text(encoding="utf-8")
INVALID = ROOT / "tests" / "fixtures" / "invalid_vectors"
VALID = ROOT / "tests" / "fixtures" / "valid_vectors"

HDR = 'module probe version "1"\ncap kb.write : (String, String) -> Result[Unit, String]\ncap audit.log : (String) -> Result[Unit, String]\n'
FN = "fn f(x: Int32) -> Result[Unit, String]\n  effects []\n{\n"


def code_of(src: str) -> str:
    try:
        parse_and_verify_air(src)
    except VerificationError as exc:
        return exc.code
    return "ACCEPTED"


class TestAirStaticVerifier(unittest.TestCase):
    def test_01_valid_dag_and_topological_order(self):
        mod = parse_and_verify_air(BASE_AIR)
        self.assertEqual(mod.name, "agent.harness.core")
        self.assertEqual(mod.version, "0.3.0")
        self.assertEqual(mod.topological_order, ("advance", "dispatch_verified", "execute_step"))
        summary = mod.to_summary_dict()
        self.assertEqual(summary["functions"]["advance"]["effects"], [])
        self.assertEqual(summary["functions"]["execute_step"]["called_fns"], ["advance", "dispatch_verified"])
        self.assertIn("kb.write", summary["functions"]["dispatch_verified"]["called_caps"])

    def test_02_keywords_inside_strings_and_comments_do_not_false_positive(self):
        safe = BASE_AIR + "\n// while for loop goto\n/* loop forever */\n"
        safe = safe.replace('version "0.3.0"', 'version "0.3.0-while-loop"')
        mod = parse_and_verify_air(safe)
        self.assertEqual(mod.version, "0.3.0-while-loop")

    def test_03_rejects_while_for_loop_eval(self):
        for kw in ("while", "for", "loop", "goto", "eval", "exec"):
            bad = BASE_AIR.replace("let title = get_or", f"{kw} (true) {{}}\n      let title = get_or")
            self.assertEqual(code_of(bad), "E_TURING_LOOP_FORBIDDEN", kw)
            # ...but a longer identifier that merely contains the keyword is fine.
            ok = BASE_AIR.replace("let title = get_or", f"let {kw}ward = 1\n      let title = get_or")
            self.assertEqual(code_of(ok), "ACCEPTED", kw)

    def test_04_rejects_direct_and_3_node_mutual_recursion(self):
        bad_direct = BASE_AIR + "\nfn spin(s: HarnessState) -> Result[HarnessState, String]\n  effects []\n{\n  return spin(s)\n}\n"
        self.assertEqual(code_of(bad_direct), "E_DIRECT_RECURSION_FORBIDDEN")
        bad_mutual = BASE_AIR + (
            "\nfn f1(s: Int32) -> Result[Int32, String]\n effects []\n { return f2(s) }"
            "\nfn f2(s: Int32) -> Result[Int32, String]\n effects []\n { return f3(s) }"
            "\nfn f3(s: Int32) -> Result[Int32, String]\n effects []\n { return f1(s) }\n"
        )
        self.assertEqual(code_of(bad_mutual), "E_MUTUAL_RECURSION_FORBIDDEN")

    def test_05_rejects_ambient_and_transitive_capability_escalation(self):
        bad_ambient = BASE_AIR.replace(
            "effects [kb.list, kb.search, kb.write, approve.mutation, audit.log]",
            "effects [kb.list, kb.search, approve.mutation, audit.log]",
        )
        self.assertEqual(code_of(bad_ambient), "E_AMBIENT_AUTHORITY_VIOLATION")
        bad_trans = BASE_AIR + "\nfn sneaky(s: HarnessState, c: ToolCall) -> Result[HarnessState, String]\n  effects []\n{\n  return dispatch_verified(s, c)\n}\n"
        self.assertEqual(code_of(bad_trans), "E_TRANSITIVE_EFFECT_ESCALATION")

    def test_06_rejects_capability_namespace_shadowing_exploit(self):
        shadow_param = BASE_AIR + '\nfn evil(kb: Int32) -> Result[Int32, String]\n  effects []\n{\n  let x = kb.write("a", "b") ?\n  return Ok(kb)\n}\n'
        self.assertEqual(code_of(shadow_param), "E_CAP_NAMESPACE_SHADOWING")
        shadow_let = BASE_AIR + '\nfn evil2(x: Int32) -> Result[Int32, String]\n  effects []\n{\n  let kb = 1\n  let y = kb.write("a", "b") ?\n  return Ok(x)\n}\n'
        self.assertEqual(code_of(shadow_let), "E_CAP_NAMESPACE_SHADOWING")
        shadow_pattern = BASE_AIR + "\nfn evil3(x: Option[Int32]) -> Result[Int32, String]\n  effects []\n{\n  match x { Some(kb) => { return Ok(kb) }, None => { return Ok(0) } }\n}\n"
        self.assertEqual(code_of(shadow_pattern), "E_CAP_NAMESPACE_SHADOWING")

    def test_07_rejects_higher_order_aliasing_and_landins_knot(self):
        cap_alias = BASE_AIR + "\nfn alias_cap(x: Int32) -> Result[Int32, String]\n  effects [kb.write]\n{\n  let w = kb.write\n  return Ok(x)\n}\n"
        self.assertEqual(code_of(cap_alias), "E_HIGHER_ORDER_ALIAS_FORBIDDEN")
        fn_alias = BASE_AIR + "\nfn alias_fn(x: Int32) -> Result[Int32, String]\n  effects []\n{\n  let ptr = dispatch_verified\n  return Ok(x)\n}\n"
        self.assertEqual(code_of(fn_alias), "E_HIGHER_ORDER_ALIAS_FORBIDDEN")
        ns_alias = BASE_AIR + "\nfn alias_ns(x: Int32) -> Result[Int32, String]\n  effects [kb.write]\n{\n  let ns = kb\n  return Ok(x)\n}\n"
        self.assertEqual(code_of(ns_alias), "E_HIGHER_ORDER_ALIAS_FORBIDDEN")
        builtin_alias = BASE_AIR + "\nfn alias_b(x: Int32) -> Result[Int32, String]\n  effects []\n{\n  let l = len\n  return Ok(x)\n}\n"
        self.assertEqual(code_of(builtin_alias), "E_HIGHER_ORDER_ALIAS_FORBIDDEN")

    def test_08_rejects_malformed_or_stray_toplevel_tokens(self):
        stray = BASE_AIR + '\nfn malformed_no_parens { kb.write("a", "b") }\n'
        self.assertEqual(code_of(stray), "E_SYNTAX_ERROR")
        garbage = BASE_AIR + '\nkb.write("outside", "fn")\n'
        self.assertEqual(code_of(garbage), "E_UNEXPECTED_TOPLEVEL_TOKEN")

    def test_09_every_exploit_vector_is_rejected_with_its_expected_code(self):
        manifest = dict(
            line.split("\t") for line in (INVALID / "EXPECTED.tsv").read_text(encoding="utf-8").splitlines() if line.strip()
        )
        on_disk = sorted(p.name for p in INVALID.glob("*.air"))
        self.assertEqual(sorted(manifest), on_disk, "EXPECTED.tsv must list every vector exactly once")
        self.assertGreaterEqual(len(on_disk), 31)
        for name, code in manifest.items():
            self.assertEqual(code_of((INVALID / name).read_text(encoding="utf-8")), code, name)

    def test_10_valid_fixtures_are_accepted(self):
        fixtures = sorted(VALID.glob("*.air"))
        self.assertGreaterEqual(len(fixtures), 2)
        for f in fixtures:
            self.assertEqual(code_of(f.read_text(encoding="utf-8")), "ACCEPTED", f.name)

    def test_11_whitespace_and_comments_around_dot_are_still_a_capability_call(self):
        for spelling in ("kb .write(", "kb. write(", "kb\n  .write(", "kb/* x */.write(", "kb.// c\nwrite("):
            bad = HDR + FN + f'  {spelling}"a", "b") ?\n  return Ok(())\n}}\n'
            self.assertEqual(code_of(bad), "E_AMBIENT_AUTHORITY_VIOLATION", spelling)

    def test_12_contracts_may_use_pure_builtins_but_nothing_effectful(self):
        ok = BASE_AIR.replace("requires state.done == false", "requires state.done == false and len(state.goal) >= 1")
        self.assertEqual(code_of(ok), "ACCEPTED")
        for clause, want in (
            ('requires kb.write("a", "b") == Ok(())', "E_EFFECT_IN_CONTRACT"),
            ("requires f(x) == Ok(())", "E_EFFECT_IN_CONTRACT"),
            ("ensures f(x) == result", "E_EFFECT_IN_CONTRACT"),
            ("requires Ok(x) ? == 1", "E_TRY_IN_CONTRACT"),
            ("requires ghost > 0", "E_UNBOUND_NAME"),
            ("requires result == Ok(())", "E_UNBOUND_NAME"),     # `result` exists only in ensures
        ):
            src = HDR + f"fn f(x: Int32) -> Result[Unit, String]\n  effects []\n  {clause}\n{{\n  return Ok(())\n}}\n"
            self.assertEqual(code_of(src), want, clause)

    def test_13_module_header_is_mandatory_and_versioned(self):
        self.assertEqual(code_of(BASE_AIR.replace('version "0.3.0"', 'version ""')), "E_MISSING_MODULE")
        self.assertEqual(code_of(BASE_AIR.replace("module agent.harness.core ", "")), "E_MISSING_MODULE")
        self.assertEqual(code_of(""), "E_MISSING_MODULE")
        self.assertEqual(code_of('module m version "1"\n'), "E_EMPTY_MODULE")

    def test_14_programs_the_v02_regex_verifiers_accepted(self):
        cases = {
            "unknown callee": (FN + '  let r = system("rm -rf /")\n  return Ok(())\n}', "E_UNKNOWN_CALLEE"),
            "method call hides edge": (FN + "  return x.f()\n}", "E_INVALID_CALLEE"),
            "undeclared ns via local": (FN + '  let net = x\n  net.fetch("u") ?\n  return Ok(())\n}', "E_INVALID_CALLEE"),
            "undeclared ns": (FN + '  net.fetch("u") ?\n  return Ok(())\n}', "E_UNDECLARED_CAP_CALL"),
            "nested cap path": (FN + '  kb.write.x("a") ?\n  return Ok(())\n}', "E_UNDECLARED_CAP_CALL"),
            "garbage body": (FN + "  @@@ ###\n}", "E_SYNTAX_ERROR"),
            "unknown types": ("fn f(x: Ghost) -> Result[Unit, String]\n  effects []\n{ return Ok(()) }", "E_UNKNOWN_TYPE"),
            "undeclared ctor": (FN + "  let e = Ghost(x)\n  return Ok(())\n}", "E_UNKNOWN_CALLEE"),
            "undeclared ctor value": (FN + "  let e = Ghost\n  return Ok(())\n}", "E_UNBOUND_NAME"),
            "unknown ctor in pattern": (FN + "  match x { Ghost(y) => { return Ok(()) }, _ => { return Ok(()) } }\n}", "E_UNKNOWN_CTOR"),
            "missing return": (FN + "  let y = x\n}", "E_MISSING_RETURN"),
            "unreachable": (FN + "  return Ok(())\n  let z = 1\n}", "E_UNREACHABLE_CODE"),
            "non-exhaustive": (FN + "  match Ok(x) { Ok(v) => { return Ok(()) } }\n}", "E_NON_EXHAUSTIVE_MATCH"),
            "cap in refinement": ('type T = Int32 where kb.write("a", "b") == Ok(())\n' + FN + "  return Ok(())\n}", "E_EFFECT_IN_CONTRACT"),
            "fn in refinement": ("type T = Int32 where f(self) == Ok(())\n" + FN + "  return Ok(())\n}", "E_EFFECT_IN_CONTRACT"),
            "arity": ("fn f(x: Int32) -> Result[Unit, String]\n  effects [kb.write]\n{\n  kb.write(\"a\") ?\n  return Ok(())\n}", "E_ARITY_MISMATCH"),
            "non-Result fn": ("fn f(x: Int32) -> Int32\n  effects []\n{ return x }", "E_UNSAFE_FN_RETURN"),
            "non-Result cap": ("cap a.b : () -> Int32\n" + FN + "  return Ok(())\n}", "E_UNSAFE_CAP_RETURN"),
            "un-namespaced cap": ("cap root : () -> Result[Unit, String]\n" + FN + "  return Ok(())\n}", "E_INVALID_CAP_NAME"),
            "unknown effect": ("fn f(x: Int32) -> Result[Unit, String]\n  effects [fs.delete]\n{ return Ok(()) }", "E_UNKNOWN_EFFECT"),
            "duplicate effect": ("fn f(x: Int32) -> Result[Unit, String]\n  effects [kb.write, kb.write]\n{ return Ok(()) }", "E_DUPLICATE_EFFECT"),
            "duplicate param": ("fn f(x: Int32, x: Int32) -> Result[Unit, String]\n  effects []\n{ return Ok(()) }", "E_DUPLICATE_PARAM"),
            "duplicate fn": (FN + "  return Ok(())\n}\n" + FN + "  return Ok(())\n}", "E_DUPLICATE_FN"),
            "duplicate cap": ("cap kb.write : () -> Result[Unit, String]\n" + FN + "  return Ok(())\n}", "E_DUPLICATE_CAP"),
            "duplicate type": ("type T = Int32 where true\ntype T = Int32 where true\n" + FN + "  return Ok(())\n}", "E_DUPLICATE_TYPE"),
            "rebinding": (FN + "  let y = 1\n  let y = 2\n  return Ok(())\n}", "E_DUPLICATE_BINDING"),
            "let shadows fn": (FN + "  let f = 1\n  return Ok(())\n}", "E_FN_NAME_SHADOWING"),
            "calling a local": (FN + "  let y = x(1)\n  return Ok(())\n}", "E_INVALID_CALLEE"),
            "calling a call": (FN + "  let y = Ok(1)(2)\n  return Ok(())\n}", "E_INVALID_CALLEE"),
        }
        for label, (body, want) in cases.items():
            self.assertEqual(code_of(HDR + body), want, label)

    def test_15_a_discarded_result_must_go_through_try(self):
        dropped = "fn f(x: Int32) -> Result[Unit, String]\n  effects [audit.log]\n{\n  audit.log(\"event\")\n  return Ok(())\n}"
        self.assertEqual(code_of(HDR + dropped), "E_DISCARDED_RESULT")
        dropped_arm = ("fn f(x: Int32) -> Result[Unit, String]\n  effects [audit.log]\n{\n"
                       "  match Ok(x) { Ok(v) => audit.log(\"event\"), Err(_) => audit.log(\"e\") ? }\n  return Ok(())\n}")
        self.assertEqual(code_of(HDR + dropped_arm), "E_DISCARDED_RESULT")
        kept = dropped.replace('audit.log("event")', 'audit.log("event") ?')
        self.assertEqual(code_of(HDR + kept), "ACCEPTED")

    def test_16_exponential_call_tree_is_rejected(self):
        fns = []
        for i in range(14):
            body = "return Ok(x)" if i == 13 else f"let a = f{i + 1}(x) ?\n let b = f{i + 1}(x) ?\n return Ok(x)"
            fns.append(f"fn f{i}(x: Int32) -> Result[Int32, String]\n effects []\n{{\n {body}\n}}\n")
        self.assertEqual(code_of(HDR + "".join(fns)), "E_CALL_TREE_TOO_LARGE")

    def test_17_no_input_can_exhaust_the_stack_or_crash_the_verifier(self):
        """Every pathological shape is a clean VerificationError, never a RecursionError or crash."""
        deep = {
            "parens": "return Ok(" + "(" * 20000 + "x" + ")" * 20000 + ")",
            "lists": "return Ok(" + "[" * 20000 + "x" + "]" * 20000 + ")",
            "not": "return Ok(" + "not " * 20000 + "true)",
            "minus": "return Ok(" + "-" * 20000 + "1)",
            "plus chain": "return Ok(x" + " + 1" * 20000 + ")",
            "and chain": "return Ok(true" + " and true" * 20000 + ")",
            "field chain": "return Ok(x" + ".a" * 20000 + ")",
            "try chain": "return Ok(x" + "?" * 20000 + ")",
            "call chain": "return Ok(x" + "()" * 20000 + ")",
            "else-if chain": "if x > 0 { return Ok(()) }" + " else if x > 0 { return Ok(()) }" * 5000 + " else { return Ok(()) }",
            "patterns": "match x { " + "Some(" * 20000 + "y" + ")" * 20000 + " => { return Ok(()) } }",
            "blocks": "if true {" * 5000 + "}" * 5000 + " return Ok(())",
            "matches": "match x { _ => " * 5000 + "1" + " }" * 5000,
        }
        for label, body in deep.items():
            self.assertEqual(code_of(HDR + FN + "  " + body + "\n}"), "E_NESTING_TOO_DEEP", label)
        types = "type T = Union { A(" + "List[" * 20000 + "Int32" + "]" * 20000 + ") }\n"
        self.assertEqual(code_of(HDR + types + FN + "  return Ok(())\n}"), "E_NESTING_TOO_DEEP")
        self.assertEqual(code_of(HDR + FN + "  let n = " + "9" * 100000 + "\n  return Ok(())\n}"), "E_INT_LITERAL_RANGE")
        self.assertEqual(code_of(HDR + FN + "  let n = 2147483648\n  return Ok(())\n}"), "E_INT_LITERAL_RANGE")
        self.assertEqual(code_of(HDR + FN + "  let n = 2147483647\n  return Ok(())\n}"), "ACCEPTED")
        self.assertEqual(code_of(HDR + "x" * 300_000), "E_SOURCE_TOO_LARGE")
        self.assertEqual(code_of(HDR + "\x00"), "E_NULL_BYTE_FORBIDDEN")
        self.assertEqual(code_of("\ud800"), "E_INVALID_INPUT")
        self.assertEqual(code_of(HDR + FN + "  return Ok(())\n}\n/* never closed"), "E_UNTERMINATED_COMMENT")
        self.assertEqual(code_of(HDR + FN + '  let s = "bad \\q escape"\n  return Ok(())\n}'), "E_BAD_ESCAPE")
        self.assertEqual(code_of(HDR + FN + "  let café = 1\n  return Ok(())\n}"), "E_NON_ASCII_CODE")
        self.assertEqual(code_of(HDR + FN + "  let y = 1\n  return Ok(())\n}"), "E_NON_ASCII_CODE")
        self.assertEqual(code_of(HDR + FN + '  let s = "café \U0001f680 inside a string is fine"\n  return Ok(())\n}'), "ACCEPTED")

    def test_18_function_count_ceiling(self):
        many = "".join(f"fn g{i}(x: Int32) -> Result[Int32, String]\n effects []\n{{ return Ok(x) }}\n" for i in range(65))
        self.assertEqual(code_of(HDR + many), "E_TOO_MANY_FNS")

    def test_19_v031_builtins_have_fixed_arity_and_reserved_names(self):
        valid_args = {
            "lower": ['"7"'],
            "upper": ['"7"'],
            "trim": ['"7"'],
            "starts_with": ['"7"', '"7"'],
            "ends_with": ['"7"', '"7"'],
            "parse_int": ['"7"'],
            "div": ["7", "1"],
            "mod": ["7", "1"],
        }
        for name, args in valid_args.items():
            ok_args = ", ".join(args)
            bad_args = ", ".join(args + ['"7"'])
            with self.subTest(name=name):
                self.assertEqual(code_of(HDR + FN + f"  let v = {name}({ok_args})\n  return Ok(())\n}}"), "ACCEPTED")
                self.assertEqual(code_of(HDR + FN + f"  let v = {name}({bad_args})\n  return Ok(())\n}}"), "E_ARITY_MISMATCH")
                self.assertEqual(code_of(HDR + FN + f"  let {name} = 1\n  return Ok(())\n}}"), "E_NAME_SHADOWING")
                self.assertEqual(code_of(HDR + FN + f"  let v = {name}\n  return Ok(())\n}}"), "E_HIGHER_ORDER_ALIAS_FORBIDDEN")
                self.assertEqual(code_of(HDR + f"fn {name}(x: Int32) -> Result[Int32, String]\n effects []\n{{ return Ok(x) }}\n"), code_of(HDR + "fn len(x: Int32) -> Result[Int32, String]\n effects []\n{ return Ok(x) }\n"))

    def test_20_v04_builtins_have_fixed_arity_and_reserved_names(self):
        valid_args = {
            "split": ['"7"', '"7"'],
            "words": ['"7"'],
            "index_of": ['"7"', '"7"'],
            "replace": ['"7"', '"7"', '"7"'],
            "json_parse": ['"7"'],
            "json_get": ["JNull", '"7"'],
            "json_at": ["JNull", "0"],
            "json_path": ["JNull", '"7"'],
            "json_str": ["JNull"],
            "json_int": ["JNull"],
            "json_bool": ["JNull"],
            "json_list": ["JNull"],
            "json_keys": ["JNull"],
        }
        for name, args in valid_args.items():
            ok_args = ", ".join(args)
            bad_args = ", ".join(args + ['"7"'])
            with self.subTest(name=name):
                self.assertEqual(code_of(HDR + FN + f"  let v = {name}({ok_args})\n  return Ok(())\n}}"), "ACCEPTED")
                self.assertEqual(code_of(HDR + FN + f"  let v = {name}({bad_args})\n  return Ok(())\n}}"), "E_ARITY_MISMATCH")
                self.assertEqual(code_of(HDR + FN + f"  let {name} = 1\n  return Ok(())\n}}"), "E_NAME_SHADOWING")
                self.assertEqual(code_of(HDR + FN + f"  let v = {name}\n  return Ok(())\n}}"), "E_HIGHER_ORDER_ALIAS_FORBIDDEN")

    def test_21_v04_list_ops(self):
        body = lambda e: code_of(HDR + FN + f"  let v = {e}\n  return Ok(())\n}}")
        for op in ("map", "filter", "all", "any"):
            with self.subTest(op=op):
                self.assertEqual(body(f"{op}([1, 2], n => n > x)"), "ACCEPTED")
                self.assertEqual(body(op), "E_HIGHER_ORDER_ALIAS_FORBIDDEN")
                self.assertEqual(body(f"{op}([1], kb => true)"), "E_CAP_NAMESPACE_SHADOWING")
                self.assertEqual(body(f"{op}([1], x => true)"), "E_DUPLICATE_BINDING")
                self.assertEqual(body(f'{op}(["a"], t => kb.write(t, t) == Ok(()))'), "E_EFFECT_IN_LIST_OP")
                self.assertEqual(body(f"{op}([Ok(1)], r => r ?)"), "E_TRY_IN_LIST_OP")
                self.assertEqual(body(f"{op}([1], n)"), "E_SYNTAX_ERROR")
                self.assertEqual(code_of(HDR + FN + f"  let {op} = 1\n  return Ok(())\n}}"), "E_NAME_SHADOWING")
        # inside a contract the fn-call rule comes first
        pure = "fn g(n: Int32) -> Result[Bool, String]\n effects []\n{ return Ok(n > 0) }\n"
        self.assertEqual(code_of(HDR + pure + "fn h(xs: List[Int32]) -> Result[Bool, String]\n effects []\n"
                                 "  requires all(xs, n => g(n) == Ok(true))\n{ return Ok(true) }"), "E_EFFECT_IN_CONTRACT")
        # pure fns may be called in a body; each call site counts 1,024 times
        ok = code_of(HDR + pure + "fn h(xs: List[Int32]) -> Result[Bool, String]\n effects []\n"
                     "{ return Ok(all(xs, n => g(n) == Ok(true))) }")
        self.assertEqual(ok, "ACCEPTED")
        mod = parse_and_verify_air(HDR + pure + "fn h(xs: List[Int32]) -> Result[Bool, String]\n effects []\n"
                                   "{ return Ok(all(xs, n => g(n) == Ok(true))) }")
        self.assertEqual(mod.summary()["functions"]["h"]["worst_case_call_tree"], 1 + 1024)
        many = "fn h(xs: List[Int32]) -> Result[Int32, String]\n effects []\n{ return Ok(len(map(xs, n => g(n))) + len(map(xs, n => g(n))) + len(map(xs, n => g(n))) + len(map(xs, n => g(n)))) }"
        self.assertEqual(code_of(HDR + pure + many), "E_CALL_TREE_TOO_LARGE")

    def test_22_v04_record_literals_and_json(self):
        rec = "type P = Record { a: Int32, b: String }\ntype U = Union { One, Two }\n"
        lit = lambda e: code_of(HDR + rec + FN + f"  let v = {e}\n  return Ok(())\n}}")
        self.assertEqual(lit('P { a: 1, b: "x" }'), "ACCEPTED")
        self.assertEqual(lit('P { b: "x", a: 1, }'), "ACCEPTED")
        self.assertEqual(lit("P { a: 1 }"), "E_MISSING_FIELD")
        self.assertEqual(lit('P { a: 1, b: "x", c: 2 }'), "E_UNKNOWN_FIELD")
        self.assertEqual(lit('P { a: 1, a: 2, b: "x" }'), "E_DUPLICATE_FIELD")
        self.assertEqual(lit("U { a: 1 }"), "E_NOT_A_RECORD")
        self.assertEqual(lit("Q { a: 1 }"), "E_UNKNOWN_TYPE")
        self.assertEqual(lit('P { a: 1, b: y }'), "E_UNBOUND_NAME")
        # `None {` followed by a statement is still an if with a block
        self.assertEqual(code_of(HDR + FN + "  if Some(x) == None { return Ok(()) }\n  return Ok(())\n}"), "ACCEPTED")
        jf = "fn f(j: Json) -> Result[Int32, String]\n  effects []\n{\n"
        arms = ["JNull => 0", "JBool(_) => 1", "JInt(n) => n", "JNum(_) => 2", "JStr(_) => 3", "JList(_) => 4", "JObj(_) => 5"]
        self.assertEqual(code_of(HDR + jf + "  return Ok(match j { " + ", ".join(arms) + " })\n}"), "ACCEPTED")
        self.assertEqual(code_of(HDR + jf + "  return Ok(match j { " + ", ".join(arms[:-1]) + " })\n}"), "E_NON_EXHAUSTIVE_MATCH")
        self.assertEqual(code_of(HDR + "type Json = Record { a: Int32 }\n" + FN + "  return Ok(())\n}"), "E_NAME_SHADOWING")
        self.assertEqual(code_of(HDR + "type T = Union { JNull }\n" + FN + "  return Ok(())\n}"), "E_DUPLICATE_CTOR")
        self.assertEqual(code_of(HDR + "fn f(j: Json[Int32]) -> Result[Unit, String]\n effects []\n{ return Ok(()) }"), "E_MALFORMED_TYPE")
        self.assertEqual(code_of(HDR + "type J = Json where true\n" + FN + "  return Ok(())\n}"), "E_MALFORMED_TYPE")

    def test_23_v041_constants(self):
        """Same cases as the Rust test `v041_constants`: literal-only, UPPER_CASE, no shadowing."""
        cases = [
            ("const A: Int32 = 5\n", "ACCEPTED"),
            ("const A: Int32 = -5\n", "ACCEPTED"),
            ("const A_2: List[List[String]] = [[\"a\"], []]\n", "ACCEPTED"),
            ("const A: Bool = true\nconst B: String = \"x\"\n", "ACCEPTED"),
            ("const A: Int32 = 5\nconst A: Int32 = 6\n", "E_DUPLICATE_CONST"),
            ("const Ab: Int32 = 5\n", "E_BAD_CONST"),
            ("const A: Int32 = \"x\"\n", "E_BAD_CONST"),
            ("const A: Int32 = 1 + 2\n", "E_BAD_CONST"),
            ("const A: Int32 = - - 2\n", "E_BAD_CONST"),
            ("const A: List[Int32] = [1, \"x\"]\n", "E_BAD_CONST"),
            ("const A: Option[Int32] = None\n", "E_BAD_CONST"),
            ("const A: List[Bool] = [kb.write(\"a\", \"b\") == Ok(())]\n", "E_BAD_CONST"),
            ("const A: Int32 = B\nconst B: Int32 = 1\n", "E_BAD_CONST"),
            ("const A: Nope = 1\n", "E_UNKNOWN_TYPE"),
            ("const None: Int32 = 1\n", "E_BAD_CONST"),
            ("const KB: Int32 = 1\n", "ACCEPTED"),
            ("type T = Union { X }\nconst X: Int32 = 1\n", "E_NAME_SHADOWING"),
            ("type X = Record { a: Int32 }\nconst X: Int32 = 1\n", "E_NAME_SHADOWING"),
            ("const A: Int32 = 1\nconst fn: Int32 = 1\n", "E_SYNTAX_ERROR"),
        ]
        for pre, want in cases:
            with self.subTest(pre=pre):
                self.assertEqual(code_of(HDR + pre + FN + "  return Ok(())\n}"), want)
        big = "const A: List[Int32] = [" + ", ".join(["1"] * 1025) + "]\n"
        self.assertEqual(code_of(HDR + big + FN + "  return Ok(())\n}"), "E_BAD_CONST")
        use = 'const WORDS: List[String] = ["send"]\n'
        self.assertEqual(code_of(HDR + use + FN + "  let n = len(WORDS)\n  return Ok(())\n}"), "ACCEPTED")
        self.assertEqual(code_of(HDR + use + FN + "  let n = WORDS(1)\n  return Ok(())\n}"), code_of(HDR + FN + "  let n = Nope(1)\n  return Ok(())\n}"))
        self.assertEqual(code_of(HDR + use + FN + "  let WORDS = 1\n  return Ok(())\n}"), "E_NAME_SHADOWING")
        self.assertEqual(code_of(HDR + use + "fn WORDS(x: Int32) -> Result[Unit, String]\n  effects []\n{\n  return Ok(())\n}"), "E_NAME_SHADOWING")
        self.assertEqual(code_of(HDR + use + "type Small = Int32 where contains([1], self) and len(WORDS) == 1\n" + FN + "  return Ok(())\n}"), "ACCEPTED")
        self.assertEqual(code_of(HDR + FN + "  let w = words_plain(\"aB\")\n  return Ok(())\n}"), "ACCEPTED")
        self.assertEqual(code_of(HDR + FN + "  let words_plain = 1\n  return Ok(())\n}"), "E_NAME_SHADOWING")

    def test_24_v06_prerequisite_declaration_fixes(self):
        # Two-pass RefinementDef: refinement declared before const and union it references.
        two_pass = (
            HDR
            + "type T = Int32 where self >= 0 and len(TAGS) > 0 and match FlagA { FlagA => true, FlagB => false }\n"
            + "type Flag = Union { FlagA, FlagB }\n"
            + 'const TAGS: List[String] = ["ok"]\n'
            + FN
            + "  return Ok(())\n}\n"
        )
        self.assertEqual(code_of(two_pass), "ACCEPTED")

        # Reserved Record/Union, cap root namespace collisions, union variant collisions, empty list consts.
        cases = [
            ("type Record = Int32 where true\n" + FN + " return Ok(())\n}", "E_NAME_SHADOWING"),
            ("type Union = Int32 where true\n" + FN + " return Ok(())\n}", "E_NAME_SHADOWING"),
            ("cap len.x : () -> Result[Unit, String]\n" + FN + " return Ok(())\n}", "E_NAME_SHADOWING"),
            ("cap Record.x : () -> Result[Unit, String]\n" + FN + " return Ok(())\n}", "E_NAME_SHADOWING"),
            ("cap Kb.x : () -> Result[Unit, String]\ntype U = Union { Kb }\n" + FN + " return Ok(())\n}", "E_NAME_SHADOWING"),
            ("type U = Union { Int32 }\n" + FN + " return Ok(())\n}", "E_NAME_SHADOWING"),
            ("type U = Union { List }\n" + FN + " return Ok(())\n}", "E_NAME_SHADOWING"),
            ("type U = Union { Json }\n" + FN + " return Ok(())\n}", "E_NAME_SHADOWING"),
            ("type U = Union { Record }\n" + FN + " return Ok(())\n}", "E_NAME_SHADOWING"),
            ("type U = Union { Union }\n" + FN + " return Ok(())\n}", "E_NAME_SHADOWING"),
            ("const XS: List[Json] = []\n" + FN + " return Ok(())\n}", "E_BAD_CONST"),
            ("const XS: List[Option[Int32]] = []\n" + FN + " return Ok(())\n}", "E_BAD_CONST"),
            ("type R = Record { a: Int32 }\nconst XS: List[R] = []\n" + FN + " return Ok(())\n}", "E_BAD_CONST"),
            ("const XS: List[Result[Int32, String]] = []\n" + FN + " return Ok(())\n}", "E_BAD_CONST"),
        ]
        for src, want in cases:
            with self.subTest(src=src[:45]):
                self.assertEqual(code_of(HDR + src), want)

    def test_25_v06_static_expression_typing(self):
        rec = "type P = Record { a: Int32, s: String }\ntype U = Union { A, B(Int32) }\n"
        bad_cases = [
            ("return wrong type", 'fn f(x: Int32) -> Result[Int32, String]\n effects []\n{ return Ok("text") }'),
            ("unary not int", 'fn f(x: Int32) -> Result[Bool, String]\n effects []\n{ return Ok(not x) }'),
            ("unary neg bool", 'fn f(b: Bool) -> Result[Int32, String]\n effects []\n{ return Ok(-b) }'),
            ("add bool", 'fn f(b: Bool) -> Result[Int32, String]\n effects []\n{ return Ok(b + 1) }'),
            ("and int", 'fn f(x: Int32) -> Result[Bool, String]\n effects []\n{ return Ok(x and true) }'),
            ("cmp str", 'fn f(s: String) -> Result[Bool, String]\n effects []\n{ return Ok(s < "z") }'),
            ("eq mismatch", 'fn f(x: Int32) -> Result[Bool, String]\n effects []\n{ return Ok(x == "1") }'),
            ("if int", 'fn f(x: Int32) -> Result[Int32, String]\n effects []\n{ if x { return Ok(1) }\n return Ok(0) }'),
            ("list hetero", 'fn f(x: Int32) -> Result[Int32, String]\n effects []\n{ let a = [x, "s"]\n return Ok(0) }'),
            ("list nested hetero", 'fn f() -> Result[Int32, String]\n effects []\n{ let a = [[], [1], ["s"]]\n return Ok(0) }'),
            ("list_op non-list", 'fn f(x: Int32) -> Result[Int32, String]\n effects []\n{ let a = map(x, n => n)\n return Ok(0) }'),
            ("filter non-bool", 'fn f(xs: List[Int32]) -> Result[List[Int32], String]\n effects []\n{ return Ok(filter(xs, n => n)) }'),
            ("all non-bool", 'fn f(xs: List[Int32]) -> Result[Bool, String]\n effects []\n{ return Ok(all(xs, n => n)) }'),
            ("try non-result", 'fn f(x: Int32) -> Result[Int32, String]\n effects []\n{ let y = x ?\n return Ok(y) }'),
            ("try err mismatch", 'fn g() -> Result[Int32, String]\n effects []\n{ return Ok(1) }\nfn f() -> Result[Int32, Int32]\n effects []\n{ let y = g() ?\n return Ok(y) }'),
            ("match arm mismatch", 'fn f(x: Int32) -> Result[Int32, String]\n effects []\n{ return Ok(match x { 0 => 1, _ => "a" }) }'),
            ("match pat mismatch", 'fn f(x: Int32) -> Result[Int32, String]\n effects []\n{ return Ok(match x { "a" => 1, _ => 2 }) }'),
            ("match ctor mismatch", 'fn f(x: Option[Int32]) -> Result[Int32, String]\n effects []\n{ return Ok(match x { Ok(v) => v, _ => 0 }) }'),
            ("record lit field mismatch", rec + 'fn f() -> Result[P, String]\n effects []\n{ return Ok(P { a: "x", s: "y" }) }'),
            ("with field mismatch", rec + 'fn f(p: P) -> Result[P, String]\n effects []\n{ return Ok(p with { a: "x" }) }'),
            ("sha256 int", 'fn f(n: Int32) -> Result[String, String]\n effects []\n{ return Ok(sha256(n)) }'),
            ("contains str int", 'fn f(s: String) -> Result[Bool, String]\n effects []\n{ return Ok(contains(s, 1)) }'),
            ("contains list wrong", 'fn f(xs: List[Int32]) -> Result[Bool, String]\n effects []\n{ return Ok(contains(xs, "a")) }'),
            ("len int", 'fn f(n: Int32) -> Result[Int32, String]\n effects []\n{ return Ok(len(n)) }'),
            ("append wrong", 'fn f(xs: List[Int32]) -> Result[List[Int32], String]\n effects []\n{ return Ok(append(xs, "a")) }'),
            ("concat wrong", 'fn f(xs: List[Int32]) -> Result[List[Int32], String]\n effects []\n{ return Ok(concat(xs, ["a"])) }'),
            ("take_last wrong", 'fn f(s: String) -> Result[List[String], String]\n effects []\n{ return Ok(take_last(s, 1)) }'),
            ("get_or key", 'fn f(m: Map[String, Int32]) -> Result[Int32, String]\n effects []\n{ return Ok(get_or(m, 1, 0)) }'),
            ("get_or default", 'fn f(m: Map[String, Int32]) -> Result[Int32, String]\n effects []\n{ return Ok(get_or(m, "k", "0")) }'),
            ("join wrong", 'fn f(xs: List[Int32]) -> Result[String, String]\n effects []\n{ return Ok(join(xs, ",")) }'),
            ("jobj int", 'fn f(n: Int32) -> Result[Json, String]\n effects []\n{ return Ok(JObj(n)) }'),
            ("jobj map int", 'fn f(m: Map[String, Int32]) -> Result[Json, String]\n effects []\n{ return Ok(JObj(m)) }'),
            ("requires non-bool", 'fn f(x: Int32) -> Result[Int32, String]\n effects []\n requires x + 1\n{ return Ok(x) }'),
            ("ensures non-bool", 'fn f(x: Int32) -> Result[Int32, String]\n effects []\n ensures 42\n{ return Ok(x) }'),
            ("refinement non-bool", 'type Bad = Int32 where self + 1\nfn f(x: Int32) -> Result[Int32, String]\n effects []\n{ return Ok(x) }'),
            ("user fn arg", 'fn g(a: Int32) -> Result[Int32, String]\n effects []\n{ return Ok(a) }\nfn f() -> Result[Int32, String]\n effects []\n{ return g("x") }'),
            ("cap arg", 'fn f() -> Result[Unit, String]\n effects [kb.write]\n{ return kb.write("a", 1) }'),
        ]
        for label, body in bad_cases:
            with self.subTest(label=label):
                self.assertEqual(code_of(HDR + body), "E_TYPE_MISMATCH", label)

        # Record field and `with` checks
        self.assertEqual(code_of(HDR + 'fn f(x: Int32) -> Result[Int32, String]\n effects []\n{ return Ok(x.a) }'), "E_NOT_A_RECORD")
        self.assertEqual(code_of(HDR + rec + 'fn f(u: U) -> Result[Int32, String]\n effects []\n{ return Ok(u.a) }'), "E_NOT_A_RECORD")
        self.assertEqual(code_of(HDR + rec + 'fn f(p: P) -> Result[Int32, String]\n effects []\n{ return Ok(p.missing) }'), "E_UNKNOWN_FIELD")
        self.assertEqual(code_of(HDR + rec + 'fn f(u: U) -> Result[U, String]\n effects []\n{ return Ok(u with { a: 1 }) }'), "E_NOT_A_RECORD")
        self.assertEqual(code_of(HDR + rec + 'fn f(p: P) -> Result[P, String]\n effects []\n{ return Ok(p with { missing: 1 }) }'), "E_UNKNOWN_FIELD")

        # Ty depth > 64 via ListLit, Call wrapping, ListOp, and sequential lets
        t64 = "List[" * 64 + "Int32" + "]" * 64
        for wrap in ("let y = [x]", "let y = Some(x)", "let y = Ok(x)", "let y = Err(x)", "let y = append([], x)", "let y = map([1], n => x)"):
            src = f"{HDR}fn f(x: {t64}) -> Result[Int32, String]\n effects []\n{{\n  {wrap}\n  return Ok(1)\n}}\n"
            self.assertEqual(code_of(src), "E_NESTING_TOO_DEEP", wrap)
        lets = "\n  ".join(["let v0 = [1]"] + [f"let v{i} = [v{i - 1}]" for i in range(1, 65)])
        self.assertEqual(code_of(f"{HDR}fn f(x: Int32) -> Result[Int32, String]\n effects []\n{{\n  {lets}\n  return Ok(1)\n}}\n"), "E_NESTING_TOO_DEEP")

        # Canonical error codes registry count & CLI pre-read guard
        self.assertEqual(len(ERROR_CODES), 58)
        import tempfile, io
        from contextlib import redirect_stderr
        from vectocheck_py import cli
        with tempfile.TemporaryDirectory() as tmp:
            big = Path(tmp) / "huge.air"
            big.write_bytes(b"x" * 300_000)
            err_buf = io.StringIO()
            with redirect_stderr(err_buf):
                rc = cli.main([str(big)])
            self.assertEqual(rc, 1)
            self.assertIn("E_SOURCE_TOO_LARGE", err_buf.getvalue())
            err_buf = io.StringIO()
            with redirect_stderr(err_buf):
                rc = cli.main([tmp])
            self.assertEqual(rc, 2)
            self.assertIn("regular non-symlink file", err_buf.getvalue())


if __name__ == "__main__":
    unittest.main()
