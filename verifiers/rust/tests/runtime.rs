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
fn g(j: Json) -> Result[Int32, String]
  effects []
{
  return Ok(len(json_keys(j)))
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
        r#"{"$variant":"Err","args":["RuntimeFault: argument 'j' of 'g' does not conform to Json"]}"#
    );
}

#[test]
fn v06_map_ordering_uncatchable_fuel_and_bounds() {
    // 1. Canonical Map ordering & dedup (last dup wins, Bool != Int).
    let m = Value::map(vec![
        (Value::Int(1), Value::str("int1")),
        (Value::Bool(true), Value::str("bool_true")),
        (Value::Bool(false), Value::str("bool_false")),
        (Value::Int(0), Value::str("int0")),
        (Value::Int(1), Value::str("int1_new")),
        (Value::str("z"), Value::str("z")),
        (Value::str("a"), Value::str("a")),
        (Value::variant("Some", vec![Value::Int(1)]), Value::str("v")),
        (Value::record("R", vec![("x".to_string(), Value::Int(1))]), Value::str("r")),
    ]);
    let entries = match &m {
        Value::Map(es) => es,
        _ => panic!("expected Map"),
    };
    assert_eq!(entries.len(), 8);
    assert_eq!(show(&entries[0].0), "false");
    assert_eq!(show(&entries[1].0), "true");
    assert_eq!(show(&entries[2].0), "0");
    assert_eq!(show(&entries[3].0), "1");
    assert_eq!(entries[3].1.as_str(), Some("int1_new"));

    // 2. Uncatchable fuel exhaustion inside refinement & call_cap return check.
    let src = r#"
module p6 version "0.6"
type Hot = Int32 where (self + 1 > 0 and self + 2 > 0 and self + 3 > 0 and self + 4 > 0 and self + 5 > 0)
type MyErr = Union { Bad(String) }
cap probe.echo: (Int32) -> Result[Hot, String]
fn ref_check(x: Hot) -> Result[Int32, String]
  effects []
{
  return Ok(x)
}
fn cap_check(x: Int32) -> Result[Hot, String]
  effects [probe.echo]
{
  return probe.echo(x)
}
fn need_custom_err(x: Int32) -> Result[Int32, MyErr]
  effects []
  requires x > 0
{
  return Ok(x)
}
fn catch_custom_err() -> Result[Int32, String]
  effects []
{
  match need_custom_err(0) {
    Ok(v) => { return Ok(v) },
    Err(_) => { return Ok(99) }
  }
}
fn join_boom(s: String) -> Result[String, String]
  effects []
{
  let xs = [s, s]
  return Ok(join(xs, ""))
}
fn bad_json(s: String) -> Result[Json, String]
  effects []
{
  return json_parse(s)
}
"#;
    let e = Rc::new(Engine::load(src).unwrap());
    let mk_b = || Bindings::new().bind("probe.echo", |_| Ok(Value::ok(Value::Int(7))));

    // Fuel runs out evaluating `Hot` on parameter entry -> must report OutOfFuel, not conformance failure.
    let mut inst = e.with_bindings(mk_b(), 3).unwrap();
    assert_eq!(
        show(&inst.call("ref_check", vec![Value::Int(1)])),
        r#"{"$variant":"Err","args":["RuntimeFault: evaluation fuel exhausted"]}"#
    );

    // Fuel runs out inside `call_cap` return `Hot` conformance check -> must report OutOfFuel.
    let mut inst_cap = e.with_bindings(mk_b(), 4).unwrap();
    assert_eq!(
        show(&inst_cap.call("cap_check", vec![Value::Int(1)])),
        r#"{"$variant":"Err","args":["RuntimeFault: evaluation fuel exhausted"]}"#
    );

    // Synthesized `requires` Err(String) is not valid for `Result[Int32, MyErr]` -> becomes uncatchable RuntimeFault.
    let mut inst_full = e.with_bindings(mk_b(), DEFAULT_FUEL).unwrap();
    let err_res = show(&inst_full.call("catch_custom_err", vec![]));
    assert!(
        err_res.contains("RuntimeFault: RequiresViolated: need_custom_err clause 1"),
        "expected uncatchable RuntimeFault for non-conforming synthesized Err, got {err_res}"
    );

    // Pre-checked join() length limit (> 262_144 chars).
    let big = "a".repeat(200_000);
    let join_res = show(&inst_full.call("join_boom", vec![Value::str(&big)]));
    assert!(join_res.contains("string too long"), "unexpected join_res: {join_res}");

    // json_parse burns node fuel even on syntax errors (small error succeeds with fuel=8, larger malformed input exhausts it).
    let mut inst_small = e.with_bindings(mk_b(), 8).unwrap();
    assert!(show(&inst_small.call("bad_json", vec![Value::str("[")]))
        .contains("JsonError") || show(&inst_small.call("bad_json", vec![Value::str("[")])).contains("Err"));
    let mut inst_tiny = e.with_bindings(mk_b(), 8).unwrap();
    assert_eq!(
        show(&inst_tiny.call("bad_json", vec![Value::str("[1,2,3,4,5,6,7,8,")])),
        r#"{"$variant":"Err","args":["RuntimeFault: evaluation fuel exhausted"]}"#
    );
}

#[test]
fn v06_ffi_zero_fuel_alloc_guards_and_reentry() {
    use std::ffi::c_void;
    use vectocheck_validator::ffi::{
        vectocheck_alloc, vectocheck_call, vectocheck_drop, vectocheck_free, vectocheck_load,
        vectocheck_output_len, vectocheck_output_ptr, vectocheck_set_host, HOST_FAULT, HOST_OK,
    };

    unsafe fn take_output() -> String {
        let ptr = vectocheck_output_ptr();
        let len = vectocheck_output_len();
        std::str::from_utf8(std::slice::from_raw_parts(ptr, len)).unwrap().to_string()
    }

    unsafe extern "C" fn host_zero_len_fault(
        _user: *mut c_void,
        _cap: *const u8,
        _cap_len: usize,
        _args: *const u8,
        _args_len: usize,
        out_ptr: *mut *mut u8,
        out_len: *mut usize,
    ) -> i32 {
        // Return a non-null vectocheck_alloc pointer with zero length to ensure FfiHost frees it without UB.
        *out_ptr = vectocheck_alloc(8);
        *out_len = 0;
        HOST_FAULT
    }

    static BAD_STACK_BYTE: u8 = 0;

    unsafe extern "C" fn host_unallocated_ptr(
        _user: *mut c_void,
        _cap: *const u8,
        _cap_len: usize,
        _args: *const u8,
        _args_len: usize,
        out_ptr: *mut *mut u8,
        out_len: *mut usize,
    ) -> i32 {
        *out_ptr = (&BAD_STACK_BYTE as *const u8).cast_mut();
        *out_len = 1;
        HOST_OK
    }

    unsafe extern "C" fn host_oversized_len(
        _user: *mut c_void,
        _cap: *const u8,
        _cap_len: usize,
        _args: *const u8,
        _args_len: usize,
        out_ptr: *mut *mut u8,
        out_len: *mut usize,
    ) -> i32 {
        *out_ptr = vectocheck_alloc(4);
        *out_len = 999;
        HOST_OK
    }

    unsafe extern "C" fn host_reenter_and_drop(
        user: *mut c_void,
        _cap: *const u8,
        _cap_len: usize,
        _args: *const u8,
        _args_len: usize,
        out_ptr: *mut *mut u8,
        out_len: *mut usize,
    ) -> i32 {
        let id = *(user as *const u32);
        let fn_name = b"ping";
        let args = b"[1]";
        let rc = vectocheck_call(id, fn_name.as_ptr(), fn_name.len(), args.as_ptr(), args.len());
        assert_eq!(rc, 1);
        assert!(take_output().contains("engine busy"));
        vectocheck_drop(id);
        let payload = br#"{"$variant":"Ok","args":[42]}"#;
        let p = vectocheck_alloc(payload.len());
        std::ptr::copy_nonoverlapping(payload.as_ptr(), p, payload.len());
        *out_ptr = p;
        *out_len = payload.len();
        HOST_OK
    }

    let src = br#"
module ffi_edge version "0.6"
cap h.ping: (Int32) -> Result[Int32, String]
fn ping(x: Int32) -> Result[Int32, String]
  effects [h.ping]
{
  return h.ping(x)
}
"#;
    let caps = br#"["h.ping"]"#;

    unsafe {
        // Explicit fuel = 0 means literal 0 fuel (NOT default 100,000).
        let id0 = vectocheck_load(src.as_ptr(), src.len(), caps.as_ptr(), caps.len(), 0);
        assert_ne!(id0, 0, "load failed: {}", take_output());
        assert_eq!(vectocheck_set_host(id0, host_zero_len_fault, std::ptr::null_mut()), 0);
        let rc0 = vectocheck_call(id0, b"ping".as_ptr(), 4, b"[1]".as_ptr(), 3);
        assert_eq!(rc0, 0);
        assert!(take_output().contains("evaluation fuel exhausted"));
        vectocheck_drop(id0);

        // u32::MAX uses DEFAULT_FUEL; zero-length non-null fault buffer returns HostCapabilityFault cleanly.
        let id1 = vectocheck_load(src.as_ptr(), src.len(), caps.as_ptr(), caps.len(), u32::MAX);
        assert_ne!(id1, 0);
        assert_eq!(vectocheck_set_host(id1, host_zero_len_fault, std::ptr::null_mut()), 0);
        let rc1 = vectocheck_call(id1, b"ping".as_ptr(), 4, b"[1]".as_ptr(), 3);
        assert_eq!(rc1, 0);
        assert_eq!(take_output(), r#"{"$variant":"Err","args":["HostCapabilityFault(h.ping): "]}"#);

        // Unallocated pointer from host callback is rejected without dereferencing/freeing it.
        assert_eq!(vectocheck_set_host(id1, host_unallocated_ptr, std::ptr::null_mut()), 0);
        assert_eq!(vectocheck_call(id1, b"ping".as_ptr(), 4, b"[1]".as_ptr(), 3), 0);
        assert!(take_output().contains("was not allocated with vectocheck_alloc"));

        // Oversized length from host callback is rejected and buffer freed safely.
        assert_eq!(vectocheck_set_host(id1, host_oversized_len, std::ptr::null_mut()), 0);
        assert_eq!(vectocheck_call(id1, b"ping".as_ptr(), 4, b"[1]".as_ptr(), 3), 0);
        assert!(take_output().contains("exceeds allocated buffer"));

        // Safe vectocheck_alloc/vectocheck_free including spurious/unallocated pointer free no-op.
        let p = vectocheck_alloc(16);
        assert!(!p.is_null());
        vectocheck_free(p, 16);
        vectocheck_free((&BAD_STACK_BYTE as *const u8).cast_mut(), 1);

        // Same engine id1 handles re-entrant call ("engine busy") and deferred vectocheck_drop.
        let mut id_copy = id1;
        assert_eq!(
            vectocheck_set_host(id1, host_reenter_and_drop, (&mut id_copy as *mut u32).cast()),
            0
        );
        let rc_reenter = vectocheck_call(id1, b"ping".as_ptr(), 4, b"[1]".as_ptr(), 3);
        assert_eq!(rc_reenter, 0);
        assert_eq!(take_output(), r#"{"$variant":"Ok","args":[42]}"#);
        // After vectocheck_drop inside callback + RestoreSlot drop, id1 is gone.
        let rc_after = vectocheck_call(id1, b"ping".as_ptr(), 4, b"[1]".as_ptr(), 3);
        assert_eq!(rc_after, 1);
        assert!(take_output().contains("unknown engine id"));
    }
}
