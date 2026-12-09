use vectocheck_validator::verify_air_source;
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

const CANONICAL: &str = include_str!("../../../specs/contracts/agent_harness.air");

const HDR: &str = "module probe version \"1\"\ncap kb.write : (String, String) -> Result[Unit, String]\ncap audit.log : (String) -> Result[Unit, String]\n";
const FN: &str = "fn f(x: Int32) -> Result[Unit, String]\n  effects []\n{\n";

fn code_of(src: &str) -> String {
    match verify_air_source(src) {
        Ok(_) => "ACCEPTED".to_string(),
        Err(e) => e.code.to_string(),
    }
}

fn fixtures(dir: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures").join(dir)
}

fn air_files(dir: &str) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(fixtures(dir))
        .expect("fixture directory must exist")
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.ends_with(".air"))
        .collect();
    names.sort();
    names
}

#[test]
fn canonical_contract_verifies_with_expected_order() {
    let rep = verify_air_source(CANONICAL).expect("canonical must pass");
    assert_eq!(rep.module_name, "agent.harness.core");
    assert_eq!(rep.version, "0.3.0");
    assert_eq!(rep.topological_order, vec!["advance", "dispatch_verified", "execute_step"]);
}

#[test]
fn keywords_in_strings_and_comments_do_not_false_positive() {
    let safe = format!("{}\n// while for loop goto 🚀 café naïve\n/* loop forever */\n", CANONICAL)
        .replace("version \"0.3.0\"", "version \"0.3.0-while-loop\"");
    assert_eq!(verify_air_source(&safe).expect("must pass").version, "0.3.0-while-loop");
}

#[test]
fn blocks_loops_recursion_shadowing_aliasing_and_escalation() {
    for kw in ["while", "for", "loop", "goto", "eval", "exec"] {
        let bad = CANONICAL.replace("let title = get_or", &format!("{} (true) {{}}\n      let title = get_or", kw));
        assert_eq!(code_of(&bad), "E_TURING_LOOP_FORBIDDEN", "{}", kw);
        let ok = CANONICAL.replace("let title = get_or", &format!("let {}ward = 1\n      let title = get_or", kw));
        assert_eq!(code_of(&ok), "ACCEPTED", "{}", kw);
    }

    let direct = format!("{}\nfn spin(s: HarnessState) -> Result[HarnessState, String]\n  effects []\n{{\n  return spin(s)\n}}\n", CANONICAL);
    assert_eq!(code_of(&direct), "E_DIRECT_RECURSION_FORBIDDEN");

    let mutual = format!("{}\nfn a(x: Int32) -> Result[Int32, String]\n effects []\n {{ return b(x) }}\nfn b(x: Int32) -> Result[Int32, String]\n effects []\n {{ return c(x) }}\nfn c(x: Int32) -> Result[Int32, String]\n effects []\n {{ return a(x) }}\n", CANONICAL);
    assert_eq!(code_of(&mutual), "E_MUTUAL_RECURSION_FORBIDDEN");

    let shadow = format!("{}\nfn s(kb: Int32) -> Result[Int32, String]\n effects []\n {{ return Ok(kb) }}\n", CANONICAL);
    assert_eq!(code_of(&shadow), "E_CAP_NAMESPACE_SHADOWING");
    let shadow_let = format!("{}\nfn s(x: Int32) -> Result[Int32, String]\n effects []\n {{ let kb = 1\n return Ok(x) }}\n", CANONICAL);
    assert_eq!(code_of(&shadow_let), "E_CAP_NAMESPACE_SHADOWING");
    let shadow_pat = format!("{}\nfn s(x: Option[Int32]) -> Result[Int32, String]\n effects []\n {{ match x {{ Some(kb) => {{ return Ok(kb) }}, None => {{ return Ok(0) }} }} }}\n", CANONICAL);
    assert_eq!(code_of(&shadow_pat), "E_CAP_NAMESPACE_SHADOWING");

    for alias in ["kb.write", "dispatch_verified", "kb", "len"] {
        let bad = format!("{}\nfn al(x: Int32) -> Result[Int32, String]\n effects [kb.write]\n {{ let p = {}\n return Ok(x) }}\n", CANONICAL, alias);
        assert_eq!(code_of(&bad), "E_HIGHER_ORDER_ALIAS_FORBIDDEN", "{}", alias);
    }

    let ambient = CANONICAL.replace(
        "effects [kb.list, kb.search, kb.write, approve.mutation, audit.log]",
        "effects [kb.list, kb.search, approve.mutation, audit.log]",
    );
    assert_eq!(code_of(&ambient), "E_AMBIENT_AUTHORITY_VIOLATION");

    let trans = format!("{}\nfn wrap(s: HarnessState, c: ToolCall) -> Result[HarnessState, String]\n effects []\n {{ return dispatch_verified(s, c) }}\n", CANONICAL);
    assert_eq!(code_of(&trans), "E_TRANSITIVE_EFFECT_ESCALATION");
}

#[test]
fn every_exploit_vector_is_rejected_with_its_expected_code() {
    let manifest_text = fs::read_to_string(fixtures("invalid_vectors").join("EXPECTED.tsv")).expect("EXPECTED.tsv");
    let manifest: BTreeMap<String, String> = manifest_text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            let (name, code) = l.split_once('\t').expect("file<TAB>code");
            (name.to_string(), code.to_string())
        })
        .collect();
    let on_disk = air_files("invalid_vectors");
    assert_eq!(manifest.keys().cloned().collect::<Vec<_>>(), on_disk, "EXPECTED.tsv must list every vector exactly once");
    assert!(on_disk.len() >= 31);
    for (name, code) in &manifest {
        let bytes = fs::read(fixtures("invalid_vectors").join(name)).unwrap();
        let src = String::from_utf8_lossy(&bytes);
        assert_eq!(&code_of(&src), code, "{}", name);
    }
}

#[test]
fn valid_fixtures_are_accepted() {
    let files = air_files("valid_vectors");
    assert!(files.len() >= 2);
    for name in files {
        let src = fs::read_to_string(fixtures("valid_vectors").join(&name)).unwrap();
        assert_eq!(code_of(&src), "ACCEPTED", "{}", name);
    }
}

#[test]
fn whitespace_and_comments_around_dot_are_still_a_capability_call() {
    for spelling in ["kb .write(", "kb. write(", "kb\n  .write(", "kb/* x */.write(", "kb.// c\nwrite("] {
        let bad = format!("{}{}  {}\"a\", \"b\") ?\n  return Ok(())\n}}\n", HDR, FN, spelling);
        assert_eq!(code_of(&bad), "E_AMBIENT_AUTHORITY_VIOLATION", "{}", spelling);
    }
}

#[test]
fn contracts_and_refinements_are_pure() {
    for (clause, want) in [
        ("requires kb.write(\"a\", \"b\") == Ok(())", "E_EFFECT_IN_CONTRACT"),
        ("requires f(x) == Ok(())", "E_EFFECT_IN_CONTRACT"),
        ("ensures f(x) == result", "E_EFFECT_IN_CONTRACT"),
        ("requires Ok(x) ? == 1", "E_TRY_IN_CONTRACT"),
        ("requires ghost > 0", "E_UNBOUND_NAME"),
        ("requires result == Ok(())", "E_UNBOUND_NAME"),
    ] {
        let src = format!("{}fn f(x: Int32) -> Result[Unit, String]\n  effects []\n  {}\n{{\n  return Ok(())\n}}\n", HDR, clause);
        assert_eq!(code_of(&src), want, "{}", clause);
    }
    let refine = format!("{}type T = Int32 where kb.write(\"a\", \"b\") == Ok(())\n{}  return Ok(())\n}}", HDR, FN);
    assert_eq!(code_of(&refine), "E_EFFECT_IN_CONTRACT");
}

#[test]
fn module_header_is_mandatory() {
    assert_eq!(code_of(&CANONICAL.replace("version \"0.3.0\"", "version \"\"")), "E_MISSING_MODULE");
    assert_eq!(code_of(&CANONICAL.replace("module agent.harness.core ", "")), "E_MISSING_MODULE");
    assert_eq!(code_of(""), "E_MISSING_MODULE");
    assert_eq!(code_of("module m version \"1\"\n"), "E_EMPTY_MODULE");
}

#[test]
fn programs_the_v02_regex_verifiers_accepted() {
    let cases: Vec<(&str, String, &str)> = vec![
        ("unknown callee", format!("{}  let r = system(\"rm -rf /\")\n  return Ok(())\n}}", FN), "E_UNKNOWN_CALLEE"),
        ("method call hides edge", format!("{}  return x.f()\n}}", FN), "E_INVALID_CALLEE"),
        ("undeclared ns", format!("{}  net.fetch(\"u\") ?\n  return Ok(())\n}}", FN), "E_UNDECLARED_CAP_CALL"),
        ("nested cap path", format!("{}  kb.write.x(\"a\") ?\n  return Ok(())\n}}", FN), "E_UNDECLARED_CAP_CALL"),
        ("garbage body", format!("{}  @@@ ###\n}}", FN), "E_SYNTAX_ERROR"),
        ("unknown type", "fn f(x: Ghost) -> Result[Unit, String]\n  effects []\n{ return Ok(()) }".to_string(), "E_UNKNOWN_TYPE"),
        ("undeclared ctor", format!("{}  let e = Ghost(x)\n  return Ok(())\n}}", FN), "E_UNKNOWN_CALLEE"),
        ("missing return", format!("{}  let y = x\n}}", FN), "E_MISSING_RETURN"),
        ("unreachable", format!("{}  return Ok(())\n  let z = 1\n}}", FN), "E_UNREACHABLE_CODE"),
        ("non-exhaustive", format!("{}  match Ok(x) {{ Ok(v) => {{ return Ok(()) }} }}\n}}", FN), "E_NON_EXHAUSTIVE_MATCH"),
        ("non-Result fn", "fn f(x: Int32) -> Int32\n  effects []\n{ return x }".to_string(), "E_UNSAFE_FN_RETURN"),
        ("non-Result cap", format!("cap a.b : () -> Int32\n{}  return Ok(())\n}}", FN), "E_UNSAFE_CAP_RETURN"),
        ("unknown effect", "fn f(x: Int32) -> Result[Unit, String]\n  effects [fs.delete]\n{ return Ok(()) }".to_string(), "E_UNKNOWN_EFFECT"),
        ("rebinding", format!("{}  let y = 1\n  let y = 2\n  return Ok(())\n}}", FN), "E_DUPLICATE_BINDING"),
        ("discarded result", "fn f(x: Int32) -> Result[Unit, String]\n  effects [audit.log]\n{\n  audit.log(\"event\")\n  return Ok(())\n}".to_string(), "E_DISCARDED_RESULT"),
        ("stray toplevel", format!("{}  return Ok(())\n}}\nkb.write(\"outside\", \"fn\")\n", FN), "E_UNEXPECTED_TOPLEVEL_TOKEN"),
    ];
    for (label, body, want) in cases {
        assert_eq!(code_of(&format!("{}{}", HDR, body)), want, "{}", label);
    }
}

#[test]
fn exponential_call_tree_is_rejected() {
    let mut src = HDR.to_string();
    for i in 0..14 {
        let body = if i == 13 {
            "return Ok(x)".to_string()
        } else {
            format!("let a = f{}(x) ?\n let b = f{}(x) ?\n return Ok(x)", i + 1, i + 1)
        };
        src.push_str(&format!("fn f{}(x: Int32) -> Result[Int32, String]\n effects []\n{{\n {}\n}}\n", i, body));
    }
    assert_eq!(code_of(&src), "E_CALL_TREE_TOO_LARGE");
}

#[test]
fn no_input_can_exhaust_the_stack_or_crash_the_verifier() {
    let n = 20000;
    let deep: Vec<(&str, String)> = vec![
        ("parens", format!("return Ok({}x{})", "(".repeat(n), ")".repeat(n))),
        ("lists", format!("return Ok({}x{})", "[".repeat(n), "]".repeat(n))),
        ("not", format!("return Ok({}true)", "not ".repeat(n))),
        ("minus", format!("return Ok({}1)", "-".repeat(n))),
        ("plus chain", format!("return Ok(x{})", " + 1".repeat(n))),
        ("and chain", format!("return Ok(true{})", " and true".repeat(n))),
        ("field chain", format!("return Ok(x{})", ".a".repeat(n))),
        ("try chain", format!("return Ok(x{})", "?".repeat(n))),
        ("call chain", format!("return Ok(x{})", "()".repeat(n))),
        ("else-if chain", format!("if x > 0 {{ return Ok(()) }}{} else {{ return Ok(()) }}", " else if x > 0 { return Ok(()) }".repeat(5000))),
        ("patterns", format!("match x {{ {}y{} => {{ return Ok(()) }} }}", "Some(".repeat(n), ")".repeat(n))),
        ("blocks", format!("{}{} return Ok(())", "if true {".repeat(5000), "}".repeat(5000))),
        ("matches", format!("{}1{}", "match x { _ => ".repeat(5000), " }".repeat(5000))),
    ];
    for (label, body) in deep {
        assert_eq!(code_of(&format!("{}{}  {}\n}}", HDR, FN, body)), "E_NESTING_TOO_DEEP", "{}", label);
    }
    let types = format!("type T = Union {{ A({}Int32{}) }}\n", "List[".repeat(n), "]".repeat(n));
    assert_eq!(code_of(&format!("{}{}{}  return Ok(())\n}}", HDR, types, FN)), "E_NESTING_TOO_DEEP");
    assert_eq!(code_of(&format!("{}{}  let n = {}\n  return Ok(())\n}}", HDR, FN, "9".repeat(100000))), "E_INT_LITERAL_RANGE");
    assert_eq!(code_of(&format!("{}{}  let n = 2147483648\n  return Ok(())\n}}", HDR, FN)), "E_INT_LITERAL_RANGE");
    assert_eq!(code_of(&format!("{}{}  let n = 2147483647\n  return Ok(())\n}}", HDR, FN)), "ACCEPTED");
    assert_eq!(code_of(&format!("{}{}", HDR, "x".repeat(300_000))), "E_SOURCE_TOO_LARGE");
    assert_eq!(code_of(&format!("{}\0", HDR)), "E_NULL_BYTE_FORBIDDEN");
    assert_eq!(code_of(&format!("{}{}  return Ok(())\n}}\n/* never closed", HDR, FN)), "E_UNTERMINATED_COMMENT");
    assert_eq!(code_of(&format!("{}{}  let s = \"bad \\q escape\"\n  return Ok(())\n}}", HDR, FN)), "E_BAD_ESCAPE");
    assert_eq!(code_of(&format!("{}{}  let caf\u{e9} = 1\n  return Ok(())\n}}", HDR, FN)), "E_NON_ASCII_CODE");
    assert_eq!(code_of(&format!("{}{}  let\u{a0}y = 1\n  return Ok(())\n}}", HDR, FN)), "E_NON_ASCII_CODE");
    assert_eq!(code_of(&format!("{}{}  let s = \"caf\u{e9} \u{1f680} in a string is fine\"\n  return Ok(())\n}}", HDR, FN)), "ACCEPTED");
}

#[test]
fn function_count_ceiling() {
    let many: String = (0..65).map(|i| format!("fn g{}(x: Int32) -> Result[Int32, String]\n effects []\n{{ return Ok(x) }}\n", i)).collect();
    assert_eq!(code_of(&format!("{}{}", HDR, many)), "E_TOO_MANY_FNS");
}

#[test]
fn v031_builtins_have_fixed_arity_and_reserved_names() {
    let valid_args: [(&str, &[&str]); 8] = [
        ("lower", &["\"7\""]),
        ("upper", &["\"7\""]),
        ("trim", &["\"7\""]),
        ("starts_with", &["\"7\"", "\"7\""]),
        ("ends_with", &["\"7\"", "\"7\""]),
        ("parse_int", &["\"7\""]),
        ("div", &["7", "1"]),
        ("mod", &["7", "1"]),
    ];
    let len_fn = code_of(&format!("{}fn len(x: Int32) -> Result[Int32, String]\n effects []\n{{ return Ok(x) }}\n", HDR));
    for (name, args) in valid_args {
        let ok_args = args.join(", ");
        let mut bad = args.to_vec();
        bad.push("\"7\"");
        let bad_args = bad.join(", ");
        assert_eq!(code_of(&format!("{}{}  let v = {}({})\n  return Ok(())\n}}", HDR, FN, name, ok_args)), "ACCEPTED", "{}", name);
        assert_eq!(code_of(&format!("{}{}  let v = {}({})\n  return Ok(())\n}}", HDR, FN, name, bad_args)), "E_ARITY_MISMATCH", "{}", name);
        assert_eq!(code_of(&format!("{}{}  let {} = 1\n  return Ok(())\n}}", HDR, FN, name)), "E_NAME_SHADOWING", "{}", name);
        assert_eq!(code_of(&format!("{}{}  let v = {}\n  return Ok(())\n}}", HDR, FN, name)), "E_HIGHER_ORDER_ALIAS_FORBIDDEN", "{}", name);
        let as_fn = code_of(&format!("{}fn {}(x: Int32) -> Result[Int32, String]\n effects []\n{{ return Ok(x) }}\n", HDR, name));
        assert_eq!(as_fn, len_fn, "{}", name);
    }
}

#[test]
fn v04_builtins_have_fixed_arity_and_reserved_names() {
    let valid_args: [(&str, &[&str]); 13] = [
        ("split", &["\"7\"", "\"7\""]),
        ("words", &["\"7\""]),
        ("index_of", &["\"7\"", "\"7\""]),
        ("replace", &["\"7\"", "\"7\"", "\"7\""]),
        ("json_parse", &["\"7\""]),
        ("json_get", &["JNull", "\"7\""]),
        ("json_at", &["JNull", "0"]),
        ("json_path", &["JNull", "\"7\""]),
        ("json_str", &["JNull"]),
        ("json_int", &["JNull"]),
        ("json_bool", &["JNull"]),
        ("json_list", &["JNull"]),
        ("json_keys", &["JNull"]),
    ];
    for (name, args) in valid_args {
        let ok_args = args.join(", ");
        let mut bad = args.to_vec();
        bad.push("\"7\"");
        let bad_args = bad.join(", ");
        assert_eq!(code_of(&format!("{}{}  let v = {}({})\n  return Ok(())\n}}", HDR, FN, name, ok_args)), "ACCEPTED", "{}", name);
        assert_eq!(code_of(&format!("{}{}  let v = {}({})\n  return Ok(())\n}}", HDR, FN, name, bad_args)), "E_ARITY_MISMATCH", "{}", name);
        assert_eq!(code_of(&format!("{}{}  let {} = 1\n  return Ok(())\n}}", HDR, FN, name)), "E_NAME_SHADOWING", "{}", name);
        assert_eq!(code_of(&format!("{}{}  let v = {}\n  return Ok(())\n}}", HDR, FN, name)), "E_HIGHER_ORDER_ALIAS_FORBIDDEN", "{}", name);
    }
}

#[test]
fn v04_list_ops() {
    let body = |e: &str| code_of(&format!("{}{}  let v = {}\n  return Ok(())\n}}", HDR, FN, e));
    for op in ["map", "filter", "all", "any"] {
        assert_eq!(body(&format!("{}([1, 2], n => n > x)", op)), "ACCEPTED", "{}", op);
        assert_eq!(body(op), "E_HIGHER_ORDER_ALIAS_FORBIDDEN", "{}", op);
        assert_eq!(body(&format!("{}([1], kb => true)", op)), "E_CAP_NAMESPACE_SHADOWING", "{}", op);
        assert_eq!(body(&format!("{}([1], x => true)", op)), "E_DUPLICATE_BINDING", "{}", op);
        assert_eq!(body(&format!("{}([\"a\"], t => kb.write(t, t) == Ok(()))", op)), "E_EFFECT_IN_LIST_OP", "{}", op);
        assert_eq!(body(&format!("{}([Ok(1)], r => r ?)", op)), "E_TRY_IN_LIST_OP", "{}", op);
        assert_eq!(body(&format!("{}([1], n)", op)), "E_SYNTAX_ERROR", "{}", op);
        assert_eq!(code_of(&format!("{}{}  let {} = 1\n  return Ok(())\n}}", HDR, FN, op)), "E_NAME_SHADOWING", "{}", op);
    }
    let pure = "fn g(n: Int32) -> Result[Bool, String]\n effects []\n{ return Ok(n > 0) }\n";
    assert_eq!(
        code_of(&format!("{}{}fn h(xs: List[Int32]) -> Result[Bool, String]\n effects []\n  requires all(xs, n => g(n) == Ok(true))\n{{ return Ok(true) }}", HDR, pure)),
        "E_EFFECT_IN_CONTRACT"
    );
    assert_eq!(
        code_of(&format!("{}{}fn h(xs: List[Int32]) -> Result[Bool, String]\n effects []\n{{ return Ok(all(xs, n => g(n) == Ok(true))) }}", HDR, pure)),
        "ACCEPTED"
    );
    let many = "fn h(xs: List[Int32]) -> Result[Int32, String]\n effects []\n{ return Ok(len(map(xs, n => g(n))) + len(map(xs, n => g(n))) + len(map(xs, n => g(n))) + len(map(xs, n => g(n)))) }";
    assert_eq!(code_of(&format!("{}{}{}", HDR, pure, many)), "E_CALL_TREE_TOO_LARGE");
}

#[test]
fn v04_record_literals_and_json() {
    let rec = "type P = Record { a: Int32, b: String }\ntype U = Union { One, Two }\n";
    let lit = |e: &str| code_of(&format!("{}{}{}  let v = {}\n  return Ok(())\n}}", HDR, rec, FN, e));
    assert_eq!(lit("P { a: 1, b: \"x\" }"), "ACCEPTED");
    assert_eq!(lit("P { b: \"x\", a: 1, }"), "ACCEPTED");
    assert_eq!(lit("P { a: 1 }"), "E_MISSING_FIELD");
    assert_eq!(lit("P { a: 1, b: \"x\", c: 2 }"), "E_UNKNOWN_FIELD");
    assert_eq!(lit("P { a: 1, a: 2, b: \"x\" }"), "E_DUPLICATE_FIELD");
    assert_eq!(lit("U { a: 1 }"), "E_NOT_A_RECORD");
    assert_eq!(lit("Q { a: 1 }"), "E_UNKNOWN_TYPE");
    assert_eq!(lit("P { a: 1, b: y }"), "E_UNBOUND_NAME");
    assert_eq!(code_of(&format!("{}{}  if Some(x) == None {{ return Ok(()) }}\n  return Ok(())\n}}", HDR, FN)), "ACCEPTED");
    let jf = "fn f(j: Json) -> Result[Int32, String]\n  effects []\n{\n";
    let arms = ["JNull => 0", "JBool(_) => 1", "JInt(n) => n", "JNum(_) => 2", "JStr(_) => 3", "JList(_) => 4", "JObj(_) => 5"];
    assert_eq!(code_of(&format!("{}{}  return Ok(match j {{ {} }})\n}}", HDR, jf, arms.join(", "))), "ACCEPTED");
    assert_eq!(code_of(&format!("{}{}  return Ok(match j {{ {} }})\n}}", HDR, jf, arms[..6].join(", "))), "E_NON_EXHAUSTIVE_MATCH");
    assert_eq!(code_of(&format!("{}type Json = Record {{ a: Int32 }}\n{}  return Ok(())\n}}", HDR, FN)), "E_NAME_SHADOWING");
    assert_eq!(code_of(&format!("{}type T = Union {{ JNull }}\n{}  return Ok(())\n}}", HDR, FN)), "E_DUPLICATE_CTOR");
    assert_eq!(code_of(&format!("{}fn f(j: Json[Int32]) -> Result[Unit, String]\n effects []\n{{ return Ok(()) }}", HDR)), "E_MALFORMED_TYPE");
    assert_eq!(code_of(&format!("{}type J = Json where true\n{}  return Ok(())\n}}", HDR, FN)), "E_MALFORMED_TYPE");
}

#[test]
fn v041_constants() {
    // Same cases as the Python test `test_23_v041_constants`.
    let cases: [(&str, &str); 19] = [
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
    ];
    for (pre, want) in cases {
        assert_eq!(code_of(&format!("{}{}{}  return Ok(())\n}}", HDR, pre, FN)), want, "{}", pre);
    }
    let big = format!("const A: List[Int32] = [{}]\n", vec!["1"; 1025].join(", "));
    assert_eq!(code_of(&format!("{}{}{}  return Ok(())\n}}", HDR, big, FN)), "E_BAD_CONST");
    let use_ = "const WORDS: List[String] = [\"send\"]\n";
    assert_eq!(code_of(&format!("{}{}{}  let n = len(WORDS)\n  return Ok(())\n}}", HDR, use_, FN)), "ACCEPTED");
    assert_eq!(
        code_of(&format!("{}{}{}  let n = WORDS(1)\n  return Ok(())\n}}", HDR, use_, FN)),
        code_of(&format!("{}{}  let n = Nope(1)\n  return Ok(())\n}}", HDR, FN))
    );
    assert_eq!(code_of(&format!("{}{}{}  let WORDS = 1\n  return Ok(())\n}}", HDR, use_, FN)), "E_NAME_SHADOWING");
    assert_eq!(
        code_of(&format!("{}{}fn WORDS(x: Int32) -> Result[Unit, String]\n  effects []\n{{\n  return Ok(())\n}}", HDR, use_)),
        "E_NAME_SHADOWING"
    );
    assert_eq!(
        code_of(&format!("{}{}type Small = Int32 where contains([1], self) and len(WORDS) == 1\n{}  return Ok(())\n}}", HDR, use_, FN)),
        "ACCEPTED"
    );
    assert_eq!(code_of(&format!("{}{}  let w = words_plain(\"aB\")\n  return Ok(())\n}}", HDR, FN)), "ACCEPTED");
    assert_eq!(code_of(&format!("{}{}  let words_plain = 1\n  return Ok(())\n}}", HDR, FN)), "E_NAME_SHADOWING");
}

#[test]
fn v06_prerequisite_declaration_fixes_and_static_types() {
    let two_pass = format!(
        "{}type T = Int32 where self >= 0 and len(TAGS) > 0 and match FlagA {{ FlagA => true, FlagB => false }}\n\
         type Flag = Union {{ FlagA, FlagB }}\n\
         const TAGS: List[String] = [\"ok\"]\n{}  return Ok(())\n}}\n",
        HDR, FN
    );
    assert_eq!(code_of(&two_pass), "ACCEPTED");

    let decl_cases = [
        ("type Record = Int32 where true\n", "E_NAME_SHADOWING"),
        ("type Union = Int32 where true\n", "E_NAME_SHADOWING"),
        ("cap len.x : () -> Result[Unit, String]\n", "E_NAME_SHADOWING"),
        ("cap Record.x : () -> Result[Unit, String]\n", "E_NAME_SHADOWING"),
        ("cap Kb.x : () -> Result[Unit, String]\ntype U = Union { Kb }\n", "E_NAME_SHADOWING"),
        ("type U = Union { Int32 }\n", "E_NAME_SHADOWING"),
        ("type U = Union { List }\n", "E_NAME_SHADOWING"),
        ("type U = Union { Json }\n", "E_NAME_SHADOWING"),
        ("type U = Union { Record }\n", "E_NAME_SHADOWING"),
        ("type U = Union { Union }\n", "E_NAME_SHADOWING"),
        ("const XS: List[Json] = []\n", "E_BAD_CONST"),
        ("const XS: List[Option[Int32]] = []\n", "E_BAD_CONST"),
        ("type R = Record { a: Int32 }\nconst XS: List[R] = []\n", "E_BAD_CONST"),
        ("const XS: List[Result[Int32, String]] = []\n", "E_BAD_CONST"),
    ];
    for (pre, want) in decl_cases {
        assert_eq!(code_of(&format!("{}{}{}  return Ok(())\n}}", HDR, pre, FN)), want, "{}", pre);
    }

    let rec = "type P = Record { a: Int32, s: String }\ntype U = Union { A, B(Int32) }\n";
    let bad_types = [
        ("return wrong", "fn f(x: Int32) -> Result[Int32, String]\n effects []\n{ return Ok(\"text\") }"),
        ("sha256 int", "fn f(n: Int32) -> Result[String, String]\n effects []\n{ return Ok(sha256(n)) }"),
        ("contains str int", "fn f(s: String) -> Result[Bool, String]\n effects []\n{ return Ok(contains(s, 1)) }"),
        ("all non-bool", "fn f(xs: List[Int32]) -> Result[Bool, String]\n effects []\n{ return Ok(all(xs, x => x)) }"),
        ("jobj int", "fn f(n: Int32) -> Result[Json, String]\n effects []\n{ return Ok(JObj(n)) }"),
        ("jobj map int", "fn f(m: Map[String, Int32]) -> Result[Json, String]\n effects []\n{ return Ok(JObj(m)) }"),
        ("try err mismatch", "fn g() -> Result[Int32, String]\n effects []\n{ return Ok(1) }\nfn f() -> Result[Int32, Int32]\n effects []\n{ let y = g() ?\n return Ok(y) }"),
        ("with field mismatch", "type P = Record { a: Int32, s: String }\nfn f(p: P) -> Result[P, String]\n effects []\n{ return Ok(p with { a: \"x\" }) }"),
    ];
    for (label, body) in bad_types {
        assert_eq!(code_of(&format!("{}{}", HDR, body)), "E_TYPE_MISMATCH", "{}", label);
    }

    assert_eq!(code_of(&format!("{}fn f(x: Int32) -> Result[Int32, String]\n effects []\n{{ return Ok(x.a) }}", HDR)), "E_NOT_A_RECORD");
    assert_eq!(code_of(&format!("{}{}fn f(p: P) -> Result[Int32, String]\n effects []\n{{ return Ok(p.missing) }}", HDR, rec)), "E_UNKNOWN_FIELD");
    assert_eq!(code_of(&format!("{}{}fn f(u: U) -> Result[U, String]\n effects []\n{{ return Ok(u with {{ a: 1 }}) }}", HDR, rec)), "E_NOT_A_RECORD");
    assert_eq!(code_of(&format!("{}{}fn f(p: P) -> Result[P, String]\n effects []\n{{ return Ok(p with {{ missing: 1 }}) }}", HDR, rec)), "E_UNKNOWN_FIELD");

    let t64 = format!("{}Int32{}", "List[".repeat(64), "]".repeat(64));
    for wrap in ["let y = [x]", "let y = Some(x)", "let y = Ok(x)", "let y = Err(x)", "let y = append([], x)", "let y = map([1], n => x)"] {
        let src = format!("{}fn f(x: {}) -> Result[Int32, String]\n effects []\n{{\n  {}\n  return Ok(1)\n}}\n", HDR, t64, wrap);
        assert_eq!(code_of(&src), "E_NESTING_TOO_DEEP", "{}", wrap);
    }
    let mut lets = String::from("let v0 = [1]\n");
    for i in 1..65 {
        lets.push_str(&format!("  let v{} = [v{}]\n", i, i - 1));
    }
    assert_eq!(
        code_of(&format!("{}fn f(x: Int32) -> Result[Int32, String]\n effects []\n{{\n  {}  return Ok(1)\n}}\n", HDR, lets)),
        "E_NESTING_TOO_DEEP"
    );
}
