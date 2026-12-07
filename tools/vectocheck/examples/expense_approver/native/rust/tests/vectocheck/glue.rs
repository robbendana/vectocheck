// Glue between the VectoCheck contract tests and the expenses crate. Written once; this file is ours.
use super::{Caps, Value};
use expenses::{lookup_expense, submit_expense, Decision, World};

struct CapsWorld<'a>(&'a mut Caps);

impl CapsWorld<'_> {
    fn call(&mut self, name: &str, args: Vec<Value>) -> Result<Value, String> {
        let r = self.0.call(name, args);
        match (r.get("ok"), r.get("err")) {
            (Some(v), None) => Ok(v.clone()),
            (_, Some(e)) => Err(e.as_str().map(str::to_string).unwrap_or_else(|| e.to_json())),
            _ => Err(format!("bad answer from {}", name)),
        }
    }
}

impl World for CapsWorld<'_> {
    fn approve(&mut self, prompt: &str) -> Result<bool, String> {
        Ok(self.call("boss.approve", vec![Value::str(prompt)])?.as_bool().unwrap_or(false))
    }
    fn today(&mut self) -> Result<String, String> {
        Ok(self.call("clock.today", vec![])?.as_str().unwrap_or_default().to_string())
    }
    fn save(&mut self, key: &str, value: &str) -> Result<(), String> {
        self.call("ledger.save", vec![Value::str(key), Value::str(value)]).map(|_| ())
    }
    fn load(&mut self, key: &str) -> Result<Option<String>, String> {
        Ok(self.call("ledger.load", vec![Value::str(key)])?.as_str().map(str::to_string))
    }
}

fn result<T>(r: Result<T, String>, ok: impl FnOnce(T) -> Value) -> Value {
    match r {
        Ok(v) => Value::ok(ok(v)),
        Err(e) => Value::err(Value::str(&e)),
    }
}

pub fn run(entry: &str, args: &Value, caps: &mut Caps) -> Value {
    let mut w = CapsWorld(caps);
    let s = |k: &str| args.get(k).and_then(Value::as_str).unwrap_or_default().to_string();
    match entry {
        "submit_expense" => {
            let amount = args.get("amount").and_then(Value::as_i64).unwrap_or(0);
            result(submit_expense(amount, &s("category"), &s("note"), &mut w), |d| match d {
                Decision::Saved(k) => Value::tag("Saved", vec![Value::str(&k)]),
                Decision::Rejected(why) => Value::tag("Rejected", vec![Value::str(&why)]),
                Decision::Denied(n) => Value::tag("Denied", vec![Value::str(&n)]),
            })
        }
        "lookup_expense" => result(lookup_expense(&s("key"), &mut w), |v| v.map(|x| Value::str(&x)).unwrap_or(Value::Null)),
        _ => Value::err(Value::str(&format!("unknown entrypoint {}", entry))),
    }
}
