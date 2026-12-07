//! `vectocheck-run`: executes verified VectoCheck contracts with the Rust interpreter.
//!
//! Batch mode (stdin -> stdout, one JSON object per line), used by the runtime differential
//! fuzzer and handy for conformance tests in any language:
//!
//! ```text
//! {"source": "<.air text>", "entry": "fn_name", "args": [...], "fuel": 100000,
//!  "host": {"kb.read": [{"value": {"$variant": "Ok", "args": ["x"]}}, {"fault": "boom"}]}}
//! ```
//!
//! Each capability answers with its scripted responses in order; `{"fault": m}` behaves like a
//! host exception `HostFault(m)`, and a capability with no responses left faults with
//! "no scripted response". The output line is
//! `{"load": {"ok": ...} | {"error": {...}}, "result": <value>, "calls": [["cap", [args]], ...]}`.
//!
//! Single run: `vectocheck-run <file.air> <fn> '<JSON array of args>'` (capabilities all fault).

use vectocheck_validator::json::{self, Json};
use vectocheck_validator::runtime::{Engine, Host, Value, DEFAULT_FUEL};
use std::collections::BTreeMap;
use std::io::{self, BufRead, Write};
use std::rc::Rc;

struct Scripted {
    responses: BTreeMap<String, (Vec<Json>, usize)>,
    calls: Vec<Json>,
}

impl Host for Scripted {
    fn call(&mut self, cap: &str, args: &[Value]) -> Result<Value, String> {
        self.calls.push(Json::Arr(vec![
            Json::str(cap),
            Json::Arr(args.iter().map(json::value_to_json).collect()),
        ]));
        let fault = |m: &str| Err(format!("HostFault: {}", m.chars().take(256).collect::<String>()));
        let slot = match self.responses.get_mut(cap) {
            Some(s) => s,
            None => return fault("no scripted response"),
        };
        if slot.1 >= slot.0.len() {
            return fault("no scripted response");
        }
        let r = slot.0[slot.1].clone();
        slot.1 += 1;
        if let Some(m) = r.get("fault") {
            return fault(m.as_str().unwrap_or(""));
        }
        match r.get("value") {
            Some(v) => json::value_from_json(v).map_err(|e| format!("HostFault: {}", e)),
            None => fault("bad scripted response"),
        }
    }
}

fn run_case(req: &Json) -> Json {
    let src = req.get("source").and_then(|s| s.as_str()).unwrap_or("");
    let engine = match Engine::load(src) {
        Ok(e) => Rc::new(e),
        Err(f) => {
            return Json::obj(vec![(
                "load",
                Json::obj(vec![(
                    "error",
                    Json::obj(vec![("code", Json::str(f.code)), ("message", Json::Str(f.message)), ("line", Json::Int(f.line as i64))]),
                )]),
            )])
        }
    };
    let mut responses = BTreeMap::new();
    if let Some(Json::Obj(h)) = req.get("host") {
        for (k, v) in h {
            if let Json::Arr(items) = v {
                responses.insert(k.clone(), (items.clone(), 0usize));
            }
        }
    }
    let fuel = match req.get("fuel") {
        Some(Json::Int(n)) => *n,
        _ => DEFAULT_FUEL,
    };
    let bound: Vec<String> = match req.get("bind") {
        Some(Json::Arr(b)) => b.iter().filter_map(|x| x.as_str().map(str::to_string)).collect(),
        _ => engine.capabilities(),
    };
    let mut inst = match engine.instantiate(Scripted { responses, calls: Vec::new() }, &bound, fuel) {
        Ok(i) => i,
        Err(m) => return Json::obj(vec![("load", Json::obj(vec![("error", Json::obj(vec![("code", Json::str("E_HOST_BINDINGS")), ("message", Json::Str(m))]))]))]),
    };
    let entry = req.get("entry").and_then(|s| s.as_str()).unwrap_or("");
    let args = match req.get("args") {
        Some(Json::Arr(a)) => match a.iter().map(json::value_from_json).collect::<Result<Vec<_>, _>>() {
            Ok(v) => v,
            Err(e) => return Json::obj(vec![("error", Json::Str(format!("bad args: {}", e)))]),
        },
        _ => vec![],
    };
    let result = inst.call(entry, args);
    let calls = std::mem::take(&mut inst.host().calls);
    Json::obj(vec![
        ("load", Json::obj(vec![("ok", Json::Bool(true))])),
        ("result", json::value_to_json(&result)),
        ("calls", Json::Arr(calls)),
    ])
}

fn main() {
    let argv: Vec<String> = std::env::args().collect();
    if argv.len() == 4 {
        let src = match std::fs::read_to_string(&argv[1]) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("IO Error reading '{}': {}", argv[1], e);
                std::process::exit(2);
            }
        };
        let args = match json::parse(&argv[3]) {
            Ok(j) => j,
            Err(e) => {
                eprintln!("bad args JSON: {}", e);
                std::process::exit(2);
            }
        };
        let req = Json::obj(vec![("source", Json::Str(src)), ("entry", Json::str(&argv[2])), ("args", args)]);
        println!("{}", json::write(&run_case(&req)));
        return;
    }
    if argv.len() != 1 {
        eprintln!("Usage: vectocheck-run < requests.jsonl   |   vectocheck-run <file.air> <fn> '<JSON args>'");
        std::process::exit(2);
    }
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();
    for line in stdin.lock().lines() {
        let line = match line {
            Ok(l) => l,
            Err(_) => break,
        };
        if line.trim().is_empty() {
            continue;
        }
        let resp = match json::parse(&line) {
            Ok(req) => run_case(&req),
            Err(e) => Json::obj(vec![("error", Json::Str(format!("bad request JSON: {}", e)))]),
        };
        let _ = writeln!(out, "{}", json::write(&resp));
    }
}
