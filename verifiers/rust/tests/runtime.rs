//! Runtime tests for the Rust interpreter. The exhaustive parity check against the Python
//! interpreter is tests/redteam/fuzz/runtime_differential_fuzzer.py; these pin the embedding
//! API and the behaviours an embedding app relies on.
use vectocheck_validator::json;
use vectocheck_validator::runtime::{Bindings, Engine, Value, DEFAULT_FUEL};
use std::cell::RefCell;
use std::fs;
use std::path::PathBuf;
use std::rc::Rc;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn review_engine() -> Rc<Engine> {
    let src = fs::read_to_string(root().join("runtimes/engine/examples/connector_review.air")).unwrap();
    Rc::new(Engine::load(&src).expect("example verifies"))
}

fn show(v: &Value) -> String {
    json::write(&json::value_to_json(v))
}

fn decision(engine: &Rc<Engine>, tool: &str) -> String {
    let b = Bindings::new()
        .bind("user.confirm", |_| Ok(Value::ok(Value::Bool(false))))
        .bind("connector.run", |_| Ok(Value::ok(Value::str("ran"))));
    let mut inst = engine.with_bindings(b, DEFAULT_FUEL).unwrap();
    match inst.call("classify", vec![Value::str(tool)]).as_variant() {
        Some(("Ok", a)) => a[0].as_variant().unwrap().0.to_string(),
        other => panic!("unexpected {:?}", other),
    }
}

#[test]
fn connector_review_rules() {
    let e = review_engine();
    assert_eq!(decision(&e, "list_labels"), "GoAhead");
    assert_eq!(decision(&e, "READ_MESSAGE"), "GoAhead");
    assert_eq!(decision(&e, "get_and_send_all"), "Ask", "a send word beats a read prefix");
    assert_eq!(decision(&e, "send_message"), "Ask");
    assert_eq!(decision(&e, "custom_unlisted_tool"), "Ask", "anything unlisted asks");
    assert_eq!(decision(&e, "trash_thread"), "AlwaysAsk");
}

#[test]
fn host_is_only_reached_through_declared_effects() {
    let e = review_engine();
    let log: Rc<RefCell<Vec<String>>> = Rc::new(RefCell::new(Vec::new()));
    let (l1, l2) = (log.clone(), log.clone());
    let b = Bindings::new()
        .bind("user.confirm", move |a| {
            l1.borrow_mut().push(format!("confirm {}", show(&a[0])));
            Ok(Value::ok(Value::Bool(false)))
        })
        .bind("connector.run", move |a| {
            l2.borrow_mut().push(format!("run {}", show(&a[0])));
            Ok(Value::ok(Value::str("ran")))
        });
    let mut inst = e.with_bindings(b, DEFAULT_FUEL).unwrap();
    assert_eq!(show(&inst.call("review_and_run", vec![Value::str("list_labels")])), r#"{"$variant":"Ok","args":["ran"]}"#);
    assert_eq!(show(&inst.call("review_and_run", vec![Value::str("send_all")])), r#"{"$variant":"Ok","args":["declined"]}"#);
    assert_eq!(*log.borrow(), vec!["run \"list_labels\"", "confirm \"Allow send_all\""], "declined means nothing ran");
}

#[test]
fn host_faults_and_bad_answers_become_err_values() {
    let e = review_engine();
    let b = Bindings::new()
        .bind("user.confirm", |_| Err("TimeoutError: no answer".into()))
        .bind("connector.run", |_| Ok(Value::Int(42))); // not a Result[String, String]
    let mut inst = e.with_bindings(b, DEFAULT_FUEL).unwrap();
    assert_eq!(
        show(&inst.call("review_and_run", vec![Value::str("send")])),
        r#"{"$variant":"Err","args":["HostCapabilityFault(user.confirm): TimeoutError: no answer"]}"#
    );
    assert_eq!(
        show(&inst.call("review_and_run", vec![Value::str("list_labels")])),
        r#"{"$variant":"Err","args":["HostContractViolation(connector.run): result of capability 'connector.run' does not conform to Result[String, String]"]}"#
    );
}

#[test]
fn arguments_are_checked_against_refinements() {
    let e = review_engine();
    let b = Bindings::new().bind("user.confirm", |_| Ok(Value::ok(Value::Bool(true)))).bind("connector.run", |_| Ok(Value::ok(Value::str(""))));
    let mut inst = e.with_bindings(b, DEFAULT_FUEL).unwrap();
    assert_eq!(
        show(&inst.call("classify", vec![Value::str("")])),
        r#"{"$variant":"Err","args":["RuntimeFault: argument 'tool' of 'classify' does not conform to ToolName"]}"#
    );
    assert_eq!(show(&inst.call("nope", vec![])), r#"{"$variant":"Err","args":["UnknownEntry: nope"]}"#);
}

#[test]
fn bindings_must_match_declared_caps_exactly() {
    let e = review_engine();
    let err = e.with_bindings(Bindings::new().bind("user.confirm", |_| Ok(Value::Unit)), DEFAULT_FUEL).err().unwrap();
    assert_eq!(err, "Host bindings must match declared caps exactly (missing=['connector.run'], extra=[])");
    let extra = Bindings::new()
        .bind("user.confirm", |_| Ok(Value::Unit))
        .bind("connector.run", |_| Ok(Value::Unit))
        .bind("shell.exec", |_| Ok(Value::Unit));
    assert!(e.with_bindings(extra, DEFAULT_FUEL).is_err(), "no undeclared capability can be bound");
}

#[test]
fn fuel_and_overflow_fail_closed() {
    let src = "module m version \"1\"\nfn f(x: Int32) -> Result[Int32, String]\n  effects []\n{\n  return Ok(x * x)\n}\n";
    let e = Rc::new(Engine::load(src).unwrap());
    let mut inst = e.with_bindings(Bindings::new(), DEFAULT_FUEL).unwrap();
    assert_eq!(show(&inst.call("f", vec![Value::Int(46341)])), r#"{"$variant":"Err","args":["RuntimeFault: Int32 overflow"]}"#);
    assert_eq!(show(&inst.call("f", vec![Value::Int(3)])), r#"{"$variant":"Ok","args":[9]}"#);
    let mut tight = e.with_bindings(Bindings::new(), 3).unwrap();
    assert_eq!(show(&tight.call("f", vec![Value::Int(3)])), r#"{"$variant":"Err","args":["RuntimeFault: evaluation fuel exhausted"]}"#);
}

#[test]
fn verification_failures_keep_their_codes() {
    let src = "module m version \"1\"\ncap kb.write : (String) -> Result[Unit, String]\nfn f() -> Result[Unit, String]\n  effects []\n{\n  return kb.write(\"x\")\n}\n";
    let err = Engine::load(src).err().unwrap();
    assert_eq!(err.code, "E_AMBIENT_AUTHORITY_VIOLATION");
}

#[test]
fn deep_programs_hit_the_depth_bound_not_the_stack() {
    let mut src = String::from("module m version \"1\"\nfn f0(x: Int32) -> Result[Int32, String]\n  effects []\n{\n  return Ok(x)\n}\n");
    for i in 1..64 {
        let mut e = format!("(f{}(x) ?)", i - 1);
        for _ in 0..25 {
            e = format!("({} + 0)", e);
        }
        src.push_str(&format!("fn f{}(x: Int32) -> Result[Int32, String]\n  effects []\n{{\n  return Ok({})\n}}\n", i, e));
    }
    let e = Rc::new(Engine::load(&src).unwrap());
    let mut inst = e.with_bindings(Bindings::new(), DEFAULT_FUEL).unwrap();
    assert_eq!(show(&inst.call("f63", vec![Value::Int(1)])), r#"{"$variant":"Err","args":["RuntimeFault: evaluation too deep"]}"#);
    assert_eq!(show(&inst.call("f5", vec![Value::Int(1)])), r#"{"$variant":"Ok","args":[1]}"#);
}

#[test]
fn v04_text_lists_records_and_json() {
    let src = r#"module m version "1"
type P = Record { a: Int32, s: String }
fn f(name: String, doc: String) -> Result[List[String], String]
  effects []
{
  let ws = words(name)
  let p = P { a: len(filter(ws, w => len(w) > 3)), s: replace(name, "_", "-") }
  let j = json_parse(doc) ?
  let e = match json_str(json_path(j, "ev.at.1.m")) { Some(x) => x, None => "-" }
  let up = map(split("a,b", ","), x => upper(x))
  return Ok([join(ws, "+"), int_to_string(p.a), p.s, e, join(up, ""), int_to_string(index_of("été", "é")),
    match all(ws, w => len(w) > 0) { true => "t", _ => "f" }])
}
fn g(n: Int32) -> Result[Int32, String]
  effects []
{
  return Ok(len(json_keys(JObj(n))))
}
"#;
    let e = Rc::new(Engine::load(src).unwrap());
    let mut inst = e.with_bindings(Bindings::new(), DEFAULT_FUEL).unwrap();
    let doc = r#"{"ev": {"at": [{"m": "a@x"}, {"m": "b@x"}]}}"#;
    assert_eq!(
        show(&inst.call("f", vec![Value::str("HTTPServer_getAndSendAll"), Value::str(doc)])),
        r#"{"$variant":"Ok","args":[["http+server+get+and+send+all","3","HTTPServer-getAndSendAll","b@x","AB","0","t"]]}"#
    );
    assert_eq!(
        show(&inst.call("f", vec![Value::str("x"), Value::str(r#"{"a": 1, "a": 2}"#)])),
        r#"{"$variant":"Err","args":["DuplicateKey"]}"#
    );
    assert_eq!(
        show(&inst.call("g", vec![Value::Int(1)])),
        r#"{"$variant":"Err","args":["RuntimeFault: json_keys() needs a Json value"]}"#
    );
}
