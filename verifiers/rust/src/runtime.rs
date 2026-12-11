//! Total, capability-gated interpreter for checked VectoCheck v0.4 modules.
//!
//! This is a port of `runtimes/python/vectocheck_runtime/lang/interpreter.py` with the same
//! semantics, the same error texts and the same fuel accounting, so a contract gives the same
//! answer whether it runs in Python, natively in Rust, or as WebAssembly inside a browser,
//! Node or any other Wasm host. `tests/redteam/fuzz/runtime_differential_fuzzer.py` holds the
//! two interpreters to that in CI.
//!
//! `Instance::call(fn, args)` never panics on contract input and never returns a Rust error:
//! every fault (contract violation, type violation, Int32 overflow, fuel exhaustion,
//! misbehaving host capability) becomes the value `Err("...")`, exactly as in Python.
//!
//! Host effects go through the [`Host`] trait. The embedding application implements it; the
//! interpreter calls it only for a capability that the module declares, that the current
//! function lists in `effects [...]`, and with arguments that conform to the declared types.
//! Whatever the host returns is checked against the declared return type before the contract
//! sees it.

use crate::{
    check_air_source, ArmBody, Block, CheckedAir, Expr, FnDecl, LitVal, MatchExpr, Pattern, Stmt, TypeDef, TypeRef,
    VerificationFailure, VerifiedReport,
};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::rc::Rc;

pub const INT32_MIN: i64 = -2_147_483_648;
pub const INT32_MAX: i64 = 2_147_483_647;
pub const DEFAULT_FUEL: i64 = 100_000;
pub const MAX_LIST_LEN: usize = 1_024;
pub const MAX_MAP_LEN: usize = 1_024;
pub const MAX_STRING_CHARS: usize = 262_144;
/// Nested calls, blocks, statements, expressions, type checks and equality steps open at once;
/// the same counter at the same points as Python's `MAX_EVAL_DEPTH`.
pub const MAX_EVAL_DEPTH: usize = 256;
const ASCII_SPACE: [char; 6] = [' ', '\t', '\n', '\r', '\u{0b}', '\u{0c}'];
/// Nested arrays/objects in one Json value, and items in one array or members in one object.
pub const MAX_JSON_DEPTH: usize = 16;
pub const MAX_JSON_ITEMS: usize = 1_024;

/// A runtime value. Values are immutable and share structure.
#[derive(Debug, Clone)]
pub enum Value {
    /// Always within Int32 once it has passed a type check; i64 so that out-of-range host
    /// values can be represented and rejected rather than silently wrapped.
    Int(i64),
    Bool(bool),
    Str(Rc<str>),
    Unit,
    List(Rc<[Value]>),
    /// Entries sorted by key (see [`Value::map`]).
    Map(Rc<[(Value, Value)]>),
    Variant(Rc<str>, Rc<[Value]>),
    /// Type name and fields sorted by field name.
    Record(Rc<str>, Rc<[(Rc<str>, Value)]>),
}

impl Value {
    pub fn str(s: &str) -> Value {
        Value::Str(Rc::from(s))
    }
    pub fn list(items: Vec<Value>) -> Value {
        Value::List(Rc::from(items))
    }
    pub fn variant(name: &str, args: Vec<Value>) -> Value {
        Value::Variant(Rc::from(name), Rc::from(args))
    }
    pub fn ok(v: Value) -> Value {
        Value::variant("Ok", vec![v])
    }
    pub fn err(v: Value) -> Value {
        Value::variant("Err", vec![v])
    }
    pub fn err_str(msg: &str) -> Value {
        Value::err(Value::str(msg))
    }
    pub fn some(v: Value) -> Value {
        Value::variant("Some", vec![v])
    }
    pub fn none() -> Value {
        Value::variant("None", vec![])
    }
    /// A record; fields are sorted by name, the last duplicate wins.
    pub fn record(type_name: &str, fields: Vec<(String, Value)>) -> Value {
        let mut m: BTreeMap<String, Value> = BTreeMap::new();
        for (k, v) in fields {
            m.insert(k, v);
        }
        Value::Record(Rc::from(type_name), m.into_iter().map(|(k, v)| (Rc::from(k.as_str()), v)).collect())
    }
    /// A map with total deterministic key ordering and deduplication (last duplicate wins)
    /// across all key types, matching Python's `FrozenMap.make`.
    pub fn map(entries: Vec<(Value, Value)>) -> Value {
        let mut indexed: Vec<(usize, Value, Value)> = entries
            .into_iter()
            .enumerate()
            .map(|(i, (k, v))| (i, k, v))
            .collect();
        indexed.sort_by(|(i1, k1, _), (i2, k2, _)| cmp_value(k1, k2).then_with(|| i1.cmp(i2)));
        let mut deduped: Vec<(Value, Value)> = Vec::with_capacity(indexed.len());
        for (_, k, v) in indexed {
            if let Some((last_k, last_v)) = deduped.last_mut() {
                if cmp_value(last_k, &k) == std::cmp::Ordering::Equal {
                    *last_k = k;
                    *last_v = v;
                    continue;
                }
            }
            deduped.push((k, v));
        }
        Value::Map(Rc::from(deduped))
    }

    /// `Some((name, args))` for `Ok`/`Err`/`Some`/`None` and union variants.
    pub fn as_variant(&self) -> Option<(&str, &[Value])> {
        match self {
            Value::Variant(n, a) => Some((n, a)),
            _ => None,
        }
    }
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(s) => Some(s),
            _ => None,
        }
    }
    pub fn field(&self, name: &str) -> Option<&Value> {
        match self {
            Value::Record(_, fs) => fs.iter().find(|(k, _)| &**k == name).map(|(_, v)| v),
            _ => None,
        }
    }
}

/// The embedding application's side of every capability.
///
/// `Ok(value)` is the capability's answer (normally `Ok(..)` or `Err(..)` as declared; anything
/// that does not conform becomes `Err("HostContractViolation(...)")` for the contract).
/// `Err(message)` means the host itself failed, like a Python exception; the contract sees
/// `Err("HostCapabilityFault(<cap>): <message>")`.
pub trait Host {
    fn call(&mut self, capability: &str, args: &[Value]) -> Result<Value, String>;
}

type HostFn = Box<dyn FnMut(&[Value]) -> Result<Value, String>>;

/// A [`Host`] built from one closure per capability.
#[derive(Default)]
pub struct Bindings {
    fns: BTreeMap<String, HostFn>,
}

impl Bindings {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn bind(mut self, capability: &str, f: impl FnMut(&[Value]) -> Result<Value, String> + 'static) -> Self {
        self.fns.insert(capability.to_string(), Box::new(f));
        self
    }
    pub fn names(&self) -> Vec<String> {
        self.fns.keys().cloned().collect()
    }
}

impl Host for Bindings {
    fn call(&mut self, capability: &str, args: &[Value]) -> Result<Value, String> {
        match self.fns.get_mut(capability) {
            Some(f) => f(args),
            None => Err(format!("KeyError: '{}'", capability)),
        }
    }
}

/// A verified contract, ready to instantiate.
pub struct Engine {
    air: CheckedAir,
    fn_index: HashMap<String, usize>,
    type_index: HashMap<String, usize>,
    cap_index: HashMap<String, usize>,
}

impl Engine {
    /// Parses and statically checks `src` with the same checker as `vectocheck-check`.
    pub fn load(src: &str) -> Result<Engine, VerificationFailure> {
        let air = check_air_source(src)?;
        let fn_index = air.module.functions.iter().enumerate().map(|(i, f)| (f.name.clone(), i)).collect();
        let type_index = air.module.types.iter().enumerate().map(|(i, t)| (t.name.clone(), i)).collect();
        let cap_index = air.module.caps.iter().enumerate().map(|(i, c)| (c.name.clone(), i)).collect();
        Ok(Engine { air, fn_index, type_index, cap_index })
    }

    pub fn report(&self) -> &VerifiedReport {
        &self.air.report
    }

    /// Declared capabilities, sorted.
    pub fn capabilities(&self) -> Vec<String> {
        self.air.report.capabilities.clone()
    }

    /// Declared `cap` signatures as text, e.g. `("kb.write", "(String, String) -> Result[Unit, String]")`.
    pub fn capability_signatures(&self) -> Vec<(String, String)> {
        let mut out: Vec<(String, String)> = self
            .air
            .module
            .caps
            .iter()
            .map(|c| {
                let ps: Vec<String> = c.params.iter().map(|p| p.to_string()).collect();
                (c.name.clone(), format!("({}) -> {}", ps.join(", "), c.ret))
            })
            .collect();
        out.sort();
        out
    }

    /// Binds the host. As in Python, the bound names must equal the declared capabilities.
    pub fn instantiate<H: Host>(self: &Rc<Self>, host: H, bound: &[String], fuel: i64) -> Result<Instance<H>, String> {
        let declared: BTreeSet<&str> = self.air.module.caps.iter().map(|c| c.name.as_str()).collect();
        let given: BTreeSet<&str> = bound.iter().map(|s| s.as_str()).collect();
        let missing: Vec<&str> = declared.difference(&given).copied().collect();
        let extra: Vec<&str> = given.difference(&declared).copied().collect();
        if !missing.is_empty() || !extra.is_empty() {
            return Err(format!(
                "Host bindings must match declared caps exactly (missing={}, extra={})",
                py_list(&missing),
                py_list(&extra)
            ));
        }
        Ok(Instance {
            engine: Rc::clone(self), host, max_fuel: fuel, fuel, depth: 0,
            #[cfg(test)]
            root_false_postcondition: None,
        })
    }

    /// Convenience for [`Bindings`]: the bound names are the closures' names.
    pub fn with_bindings(self: &Rc<Self>, b: Bindings, fuel: i64) -> Result<Instance<Bindings>, String> {
        let names = b.names();
        self.instantiate(b, &names, fuel)
    }
}

fn py_list(items: &[&str]) -> String {
    let parts: Vec<String> = items.iter().map(|s| format!("'{}'", s)).collect();
    format!("[{}]", parts.join(", "))
}

/// Why evaluation stopped early.
enum Sig {
    /// Becomes `Err("RuntimeFault: ...")` at the top unless something on the way handles it.
    Fault(String),
    /// A `return` (or `?` on an `Err`) unwinding to the enclosing function call.
    Ret(Value),
    /// Interpreter recursion limit; like Python's RecursionError it is never caught on the way.
    TooDeep,
    /// Fuel exhausted; never caught by refinements or host result checks.
    OutOfFuel,
}

type R<T> = Result<T, Sig>;

fn fault<T>(msg: impl Into<String>) -> R<T> {
    Err(Sig::Fault(msg.into()))
}

type Env = HashMap<Rc<str>, Value>;

pub struct Instance<H: Host> {
    engine: Rc<Engine>,
    host: H,
    max_fuel: i64,
    fuel: i64,
    depth: usize,
    #[cfg(test)]
    root_false_postcondition: Option<usize>,
}

impl<H: Host> Instance<H> {
    pub fn host(&mut self) -> &mut H {
        &mut self.host
    }

    /// Calls `fn_name` with `args`. Never fails: every fault is an `Err(String)` value.
    pub fn call(&mut self, fn_name: &str, args: Vec<Value>) -> Value {
        self.fuel = self.max_fuel;
        self.depth = 0;
        #[cfg(test)]
        { self.root_false_postcondition = None; }
        let engine = Rc::clone(&self.engine);
        let f = match engine.fn_index.get(fn_name) {
            Some(&i) => &engine.air.module.functions[i],
            None => return Value::err_str(&format!("UnknownEntry: {}", fn_name)),
        };
        match self.call_fn(&engine, f, args) {
            Ok(v) => v,
            Err(Sig::Fault(m)) => Value::err_str(&format!("RuntimeFault: {}", m)),
            Err(Sig::OutOfFuel) => Value::err_str("RuntimeFault: evaluation fuel exhausted"),
            Err(Sig::TooDeep) => Value::err_str("RuntimeFault: evaluation too deep"),
            Err(Sig::Ret(_)) => Value::err_str("RuntimeFault: internal error _ReturnSignal"),
        }
    }

    #[cfg(test)]
    pub(crate) fn root_false_postcondition(&self) -> Option<usize> {
        self.root_false_postcondition
    }

    fn enter(&mut self) -> R<()> {
        self.depth += 1;
        if self.depth > MAX_EVAL_DEPTH {
            return Err(Sig::TooDeep);
        }
        Ok(())
    }

    fn burn(&mut self) -> R<()> {
        self.burn_n(1)
    }

    fn burn_n(&mut self, k: i64) -> R<()> {
        self.fuel -= k;
        if self.fuel < 0 {
            return Err(Sig::OutOfFuel);
        }
        Ok(())
    }

    // ------------------------------------------------------------ functions
    fn call_fn(&mut self, en: &Engine, f: &FnDecl, args: Vec<Value>) -> R<Value> {
        self.enter()?;
        let r = self.call_fn_inner(en, f, args);
        self.depth -= 1;
        r
    }

    fn call_fn_inner(&mut self, en: &Engine, f: &FnDecl, args: Vec<Value>) -> R<Value> {
        self.burn()?;
        if args.len() != f.params.len() {
            return fault(format!("'{}' takes {} arguments", f.name, f.params.len()));
        }
        let mut env: Env = HashMap::new();
        for (p, a) in f.params.iter().zip(args) {
            self.check_type(en, &a, &p.ty, &format!("argument '{}' of '{}'", p.name, f.name))?;
            env.insert(Rc::from(p.name.as_str()), a);
        }
        for (idx, r) in f.requires.iter().enumerate() {
            let v = self.eval(en, r, &env, None)?;
            if !as_bool(&v, "requires")? {
                let msg = format!("RequiresViolated: {} clause {}", f.name, idx + 1);
                let err_val = Value::err_str(&msg);
                if self.conforms(en, &err_val, &f.ret, 0)? {
                    return Ok(err_val);
                }
                return fault(msg);
            }
        }
        let result = match self.block(en, &f.body, &env, f) {
            Ok(()) => return fault(format!("'{}' finished without return", f.name)),
            Err(Sig::Ret(v)) => v,
            Err(other) => return Err(other),
        };
        self.check_type(en, &result, &f.ret, &format!("return value of '{}'", f.name))?;
        let mut post = env;
        post.insert(Rc::from("result"), result.clone());
        for (idx, e) in f.ensures.iter().enumerate() {
            let v = self.eval(en, e, &post, None)?;
            if !as_bool(&v, "ensures")? {
                #[cfg(test)]
                if self.depth == 1 {
                    self.root_false_postcondition = Some(idx + 1);
                }
                let msg = format!("EnsuresViolated: {} clause {}", f.name, idx + 1);
                let err_val = Value::err_str(&msg);
                if self.conforms(en, &err_val, &f.ret, 0)? {
                    return Ok(err_val);
                }
                return fault(msg);
            }
        }
        Ok(result)
    }

    fn block(&mut self, en: &Engine, b: &Block, env: &Env, f: &FnDecl) -> R<()> {
        self.enter()?;
        let mut local = env.clone();
        let mut r = Ok(());
        for s in &b.stmts {
            r = self.stmt(en, s, &mut local, f);
            if r.is_err() {
                break;
            }
        }
        self.depth -= 1;
        r
    }

    fn stmt(&mut self, en: &Engine, s: &Stmt, env: &mut Env, f: &FnDecl) -> R<()> {
        self.enter()?;
        let r = self.stmt_inner(en, s, env, f);
        self.depth -= 1;
        r
    }

    fn stmt_inner(&mut self, en: &Engine, s: &Stmt, env: &mut Env, f: &FnDecl) -> R<()> {
        self.burn()?;
        match s {
            Stmt::Let { name, value, .. } => {
                let v = self.eval(en, value, env, Some(f))?;
                env.insert(Rc::from(name.as_str()), v);
                Ok(())
            }
            Stmt::Return { value, .. } => {
                let v = self.eval(en, value, env, Some(f))?;
                Err(Sig::Ret(v))
            }
            Stmt::If { cond, then, orelse, .. } => {
                let c = self.eval(en, cond, env, Some(f))?;
                if as_bool(&c, "if")? {
                    self.block(en, then, env, f)
                } else if let Some(o) = orelse {
                    self.block(en, o, env, f)
                } else {
                    Ok(())
                }
            }
            Stmt::Match(m) => {
                let val = self.eval(en, &m.scrutinee, env, Some(f))?;
                let (ai, binds) = select_arm(m, &val)?;
                let mut arm_env = env.clone();
                arm_env.extend(binds);
                match &m.arms[ai].body {
                    ArmBody::Block(b) => self.block(en, b, &arm_env, f),
                    ArmBody::Expr(e) => self.eval(en, e, &arm_env, Some(f)).map(|_| ()),
                }
            }
            Stmt::Expr { expr, .. } => self.eval(en, expr, env, Some(f)).map(|_| ()),
        }
    }

    // ------------------------------------------------------------ expressions
    fn eval(&mut self, en: &Engine, e: &Expr, env: &Env, f: Option<&FnDecl>) -> R<Value> {
        self.enter()?;
        let r = self.eval_inner(en, e, env, f);
        self.depth -= 1;
        r
    }

    fn eval_inner(&mut self, en: &Engine, e: &Expr, env: &Env, f: Option<&FnDecl>) -> R<Value> {
        self.burn()?;
        match e {
            Expr::Lit { value, .. } => Ok(match value {
                LitVal::Int(i) => Value::Int(*i),
                LitVal::Str(s) => Value::str(s),
                LitVal::Bool(b) => Value::Bool(*b),
                LitVal::Unit => Value::Unit,
            }),
            Expr::Name { ident, .. } => {
                if let Some(v) = env.get(ident.as_str()) {
                    return Ok(v.clone());
                }
                // v0.4.1: a constant is its literal, evaluated where it is used (same fuel as Python).
                if let Some(k) = en.air.module.consts.iter().find(|k| k.name == *ident) {
                    return self.eval(en, &k.value, &Env::new(), f);
                }
                if ident == "None" || ident == "JNull" {
                    return Ok(Value::variant(ident, vec![]));
                }
                if en.air.ctors.contains(ident) {
                    return Ok(Value::variant(ident, vec![]));
                }
                fault(format!("unbound name '{}'", ident))
            }
            Expr::Field { obj, name, .. } => {
                let o = self.eval(en, obj, env, f)?;
                match &o {
                    Value::Record(tn, _) => match o.field(name) {
                        Some(v) => Ok(v.clone()),
                        None => fault(format!("record '{}' has no field '{}'", tn, name)),
                    },
                    _ => fault(format!("field '.{}' on non-record", name)),
                }
            }
            Expr::Call { callee, args, .. } => self.call_expr(en, callee, args, env, f),
            Expr::Try { expr, .. } => {
                let v = self.eval(en, expr, env, f)?;
                match v.as_variant() {
                    Some(("Ok", a)) if !a.is_empty() => Ok(a[0].clone()),
                    Some(("Err", _)) => Err(Sig::Ret(v)),
                    _ => fault("`?` applied to a non-Result value"),
                }
            }
            Expr::With { obj, updates, .. } => self.with_expr(en, obj, updates, env, f),
            Expr::Unary { op, operand, .. } => {
                let v = self.eval(en, operand, env, f)?;
                if *op == "not" {
                    return Ok(Value::Bool(!as_bool(&v, "not")?));
                }
                Ok(Value::Int(int32(-int_arg(&v, "-")?)?))
            }
            Expr::Binary { op, left, right, .. } => self.binary(en, op, left, right, env, f),
            Expr::ListLit { items, .. } => {
                let mut out = Vec::with_capacity(items.len());
                for x in items {
                    out.push(self.eval(en, x, env, f)?);
                }
                mk_list(out)
            }
            Expr::Match(m) => {
                let val = self.eval(en, &m.scrutinee, env, f)?;
                let (ai, binds) = select_arm(m, &val)?;
                let mut arm_env = env.clone();
                arm_env.extend(binds);
                match &m.arms[ai].body {
                    ArmBody::Expr(b) => self.eval(en, b, &arm_env, f),
                    ArmBody::Block(_) => fault("cannot evaluate Block"),
                }
            }
            Expr::ListOp { op, seq, var, body, .. } => self.list_op(en, op, seq, var, body, env, f),
            Expr::RecordLit { type_name, fields, .. } => self.record_lit(en, type_name, fields, env, f),
        }
    }

    // with_expr, record_lit and list_op are kept out of eval_inner so that their locals don't widen
    // its frame: eval_inner is on every recursive path, and MAX_EVAL_DEPTH nested frames must fit
    // in a 2 MiB thread stack even in a debug build.
    #[inline(never)]
    fn with_expr(&mut self, en: &Engine, obj: &Expr, updates: &[(String, Expr)], env: &Env, f: Option<&FnDecl>) -> R<Value> {
        let o = self.eval(en, obj, env, f)?;
        let (tn, fields) = match &o {
            Value::Record(tn, fs) => (tn.clone(), fs.clone()),
            _ => return fault("`with` on non-record"),
        };
        let mut d: BTreeMap<Rc<str>, Value> = fields.iter().cloned().collect();
        for (fname, ve) in updates {
            if !d.contains_key(fname.as_str()) {
                return fault(format!("record '{}' has no field '{}'", tn, fname));
            }
            let v = self.eval(en, ve, env, f)?;
            d.insert(Rc::from(fname.as_str()), v);
        }
        let new = Value::Record(tn.clone(), d.into_iter().collect());
        let t = TypeRef { name: tn.to_string(), args: vec![], line: 0 };
        self.check_type(en, &new, &t, "`with` result")?;
        Ok(new)
    }

    #[inline(never)]
    fn record_lit(
        &mut self,
        en: &Engine,
        type_name: &str,
        fields: &[(String, Expr)],
        env: &Env,
        f: Option<&FnDecl>,
    ) -> R<Value> {
        let mut vals = Vec::with_capacity(fields.len());
        for (fname, fe) in fields {
            vals.push((fname.clone(), self.eval(en, fe, env, f)?));
        }
        let new = Value::record(type_name, vals);
        let t = TypeRef { name: type_name.to_string(), args: vec![], line: 0 };
        self.check_type(en, &new, &t, "record literal")?;
        Ok(new)
    }

    /// map / filter / all / any. One fuel per item on top of the body's own cost; all/any stop early.
    #[allow(clippy::too_many_arguments)]
    #[inline(never)]
    fn list_op(
        &mut self,
        en: &Engine,
        op: &str,
        seq: &Expr,
        var: &str,
        body: &Expr,
        env: &Env,
        f: Option<&FnDecl>,
    ) -> R<Value> {
        let items = match self.eval(en, seq, env, f)? {
            Value::List(l) => l,
            _ => return fault(format!("{}() needs a List", op)),
        };
        let mut out = Vec::new();
        let key: Rc<str> = Rc::from(var);
        for item in items.iter() {
            self.burn()?;
            let mut item_env = env.clone();
            item_env.insert(key.clone(), item.clone());
            let v = self.eval(en, body, &item_env, f)?;
            if op == "map" {
                out.push(v);
                continue;
            }
            let b = as_bool(&v, op)?;
            match op {
                "filter" => {
                    if b {
                        out.push(item.clone());
                    }
                }
                "all" if !b => return Ok(Value::Bool(false)),
                "any" if b => return Ok(Value::Bool(true)),
                _ => {}
            }
        }
        match op {
            "all" => Ok(Value::Bool(true)),
            "any" => Ok(Value::Bool(false)),
            _ => mk_list(out),
        }
    }

    fn binary(&mut self, en: &Engine, op: &str, l: &Expr, r: &Expr, env: &Env, f: Option<&FnDecl>) -> R<Value> {
        if op == "and" || op == "or" {
            let a = self.eval(en, l, env, f)?;
            let a = as_bool(&a, op)?;
            if (op == "and" && !a) || (op == "or" && a) {
                return Ok(Value::Bool(a));
            }
            let b = self.eval(en, r, env, f)?;
            return Ok(Value::Bool(as_bool(&b, op)?));
        }
        let a = self.eval(en, l, env, f)?;
        let b = self.eval(en, r, env, f)?;
        match op {
            "==" => Ok(Value::Bool(self.equal(&a, &b)?)),
            "!=" => Ok(Value::Bool(!self.equal(&a, &b)?)),
            "<" | "<=" | ">" | ">=" => {
                let x = int_arg(&a, op)?;
                let y = int_arg(&b, op)?;
                Ok(Value::Bool(match op {
                    "<" => x < y,
                    "<=" => x <= y,
                    ">" => x > y,
                    _ => x >= y,
                }))
            }
            _ => {
                let x = int_arg(&a, op)?;
                let y = int_arg(&b, op)?;
                Ok(Value::Int(int32(match op {
                    "+" => x + y,
                    "-" => x - y,
                    _ => x * y,
                })?))
            }
        }
    }

    fn call_expr(&mut self, en: &Engine, callee: &Expr, args: &[Expr], env: &Env, f: Option<&FnDecl>) -> R<Value> {
        let mut vals = Vec::with_capacity(args.len());
        for a in args {
            vals.push(self.eval(en, a, env, f)?);
        }
        if let Expr::Name { ident, .. } = callee {
            if let Some(&i) = en.fn_index.get(ident.as_str()) {
                return self.call_fn(en, &en.air.module.functions[i], vals);
            }
            if crate::builtin_ctor_arity(ident).is_some() || en.air.ctors.contains(ident) {
                return Ok(Value::variant(ident, vals));
            }
            return self.builtin(ident, vals);
        }
        let path = match crate::dotted(callee) {
            Some(p) if en.cap_index.contains_key(&p) => p,
            _ => return fault("invalid callee"),
        };
        match f {
            Some(fd) if fd.effects.contains(&path) => {}
            _ => return fault(format!("capability '{}' not granted to this frame", path)),
        }
        self.call_cap(en, &path, vals)
    }

    fn call_cap(&mut self, en: &Engine, path: &str, args: Vec<Value>) -> R<Value> {
        let decl = &en.air.module.caps[en.cap_index[path]];
        for (i, (a, t)) in args.iter().zip(decl.params.iter()).enumerate() {
            self.check_type(en, a, t, &format!("argument {} of capability '{}'", i + 1, path))?;
        }
        let res = match self.host.call(path, &args) {
            Ok(v) => v,
            Err(msg) => {
                let msg: String = msg.chars().take(1_024).collect();
                let full = format!("HostCapabilityFault({}): {}", path, msg);
                let err_val = Value::err_str(&full);
                if self.conforms(en, &err_val, &decl.ret, 0)? {
                    return Ok(err_val);
                }
                return fault(full);
            }
        };
        match self.check_type(en, &res, &decl.ret, &format!("result of capability '{}'", path)) {
            Ok(()) => Ok(res),
            Err(Sig::Fault(m)) => {
                let full = format!("HostContractViolation({}): {}", path, m);
                let err_val = Value::err_str(&full);
                if self.conforms(en, &err_val, &decl.ret, 0)? {
                    return Ok(err_val);
                }
                fault(full)
            }
            Err(other) => Err(other),
        }
    }

    fn builtin(&mut self, n: &str, args: Vec<Value>) -> R<Value> {
        let arg = |i: usize| -> R<&Value> {
            args.get(i)
                .ok_or_else(|| Sig::Fault(format!("'{}' missing argument {}", n, i + 1)))
        };
        match n {
            "contains" => {
                let (seq, x) = (arg(0)?, arg(1)?);
                if let Value::Str(s) = seq {
                    return match x {
                        Value::Str(p) => Ok(Value::Bool(s.contains(&**p))),
                        _ => fault("contains() on a String needs a String to look for"),
                    };
                }
                let items = match seq {
                    Value::List(items) => items.clone(),
                    _ => return fault("contains() needs a List or a String"),
                };
                for i in items.iter() {
                    if self.equal(i, x)? {
                        return Ok(Value::Bool(true));
                    }
                }
                Ok(Value::Bool(false))
            }
            "len" => match arg(0)? {
                Value::Str(s) => Ok(Value::Int(int32(s.chars().count() as i64)?)),
                Value::List(l) => Ok(Value::Int(int32(l.len() as i64)?)),
                Value::Map(m) => Ok(Value::Int(int32(m.len() as i64)?)),
                _ => fault("len() needs a String, List or Map"),
            },
            "append" => match arg(0)? {
                Value::List(l) => {
                    let mut v = l.to_vec();
                    v.push(arg(1)?.clone());
                    mk_list(v)
                }
                _ => fault("append() needs a List"),
            },
            "concat" => match (arg(0)?, arg(1)?) {
                (Value::List(a), Value::List(b)) => {
                    let mut v = a.to_vec();
                    v.extend(b.iter().cloned());
                    mk_list(v)
                }
                (Value::Str(a), Value::Str(b)) => {
                    if a.chars().count() + b.chars().count() > MAX_STRING_CHARS {
                        return fault("string too long");
                    }
                    Ok(Value::str(&format!("{}{}", a, b)))
                }
                _ => fault("concat() needs two Lists or two Strings"),
            },
            "take_last" => {
                let l = match arg(0)? {
                    Value::List(l) => l.clone(),
                    _ => return fault("take_last() needs a List"),
                };
                let k = int_arg(arg(1)?, "take_last")?;
                if k <= 0 {
                    return Ok(Value::list(vec![]));
                }
                let k = (k as usize).min(l.len());
                Ok(Value::list(l[l.len() - k..].to_vec()))
            }
            "join" => {
                let parts: Option<Vec<&str>> = match arg(0)? {
                    Value::List(l) => l.iter().map(|x| x.as_str()).collect(),
                    _ => None,
                };
                match (parts, arg(1)?) {
                    (Some(p), Value::Str(sep)) => {
                        if !p.is_empty() {
                            let sep_chars = sep.chars().count();
                            let mut total = (p.len() - 1).saturating_mul(sep_chars);
                            for s in &p {
                                total = total.saturating_add(s.chars().count());
                                if total > MAX_STRING_CHARS {
                                    return fault("string too long");
                                }
                            }
                        }
                        Ok(Value::str(&p.join(sep)))
                    }
                    _ => fault("join() needs a List[String] and a String"),
                }
            }
            "get_or" => {
                let entries = match arg(0)? {
                    Value::Map(m) => m.clone(),
                    _ => return fault("get_or() needs a Map"),
                };
                let key = arg(1)?;
                for (k, v) in entries.iter() {
                    if self.equal(k, key)? {
                        return Ok(v.clone());
                    }
                }
                Ok(arg(2)?.clone())
            }
            "int_to_string" => Ok(Value::str(&int_arg(arg(0)?, "int_to_string")?.to_string())),
            "clip" => {
                let s = match arg(0)? {
                    Value::Str(s) => s.clone(),
                    _ => return fault("clip() needs a String"),
                };
                let k = int_arg(arg(1)?, "clip")?;
                if k <= 0 {
                    return Ok(Value::str(""));
                }
                let out: String = s.chars().take(k as usize).collect();
                Ok(Value::str(&out))
            }
            "sha256" => match arg(0)? {
                Value::Str(s) => Ok(Value::str(&crate::sha256::hex_digest(s.as_bytes()))),
                _ => fault("sha256() needs a String"),
            },
            "lower" | "upper" | "trim" => {
                let s = match arg(0)? {
                    Value::Str(s) => s.clone(),
                    _ => return fault(format!("{}() needs a String", n)),
                };
                Ok(Value::str(&match n {
                    "trim" => s.trim_matches(&ASCII_SPACE[..]).to_string(),
                    "lower" => s.to_ascii_lowercase(),
                    _ => s.to_ascii_uppercase(),
                }))
            }
            "starts_with" | "ends_with" => match (arg(0)?, arg(1)?) {
                (Value::Str(t), Value::Str(p)) => {
                    Ok(Value::Bool(if n == "starts_with" { t.starts_with(&**p) } else { t.ends_with(&**p) }))
                }
                _ => fault(format!("{}() needs two Strings", n)),
            },
            "parse_int" => {
                let text = match arg(0)? {
                    Value::Str(s) => s.clone(),
                    _ => return fault("parse_int() needs a String"),
                };
                let digits = text.strip_prefix('-').unwrap_or(&text);
                let count = digits.chars().count();
                if !(1..=10).contains(&count) || !digits.chars().all(|c| c.is_ascii_digit()) {
                    return Ok(Value::err_str("NotANumber"));
                }
                let mut v: i64 = digits.parse::<i64>().unwrap_or(i64::MAX);
                if text.starts_with('-') {
                    v = -v;
                }
                if !(INT32_MIN..=INT32_MAX).contains(&v) {
                    return Ok(Value::err_str("OutOfRange"));
                }
                Ok(Value::ok(Value::Int(v)))
            }
            "div" | "mod" => {
                let a = int_arg(arg(0)?, n)?;
                let b = int_arg(arg(1)?, n)?;
                if b == 0 {
                    return Ok(Value::err_str("DivideByZero"));
                }
                let q = a / b; // i64 division truncates toward zero, like the Python code
                if n == "div" {
                    if !(INT32_MIN..=INT32_MAX).contains(&q) {
                        return Ok(Value::err_str("Overflow"));
                    }
                    return Ok(Value::ok(Value::Int(q)));
                }
                Ok(Value::ok(Value::Int(a - q * b)))
            }
            "split" => {
                let (t, sep) = match (arg(0)?, arg(1)?) {
                    (Value::Str(t), Value::Str(sep)) => (t.clone(), sep.clone()),
                    _ => return fault("split() needs two Strings"),
                };
                let parts: Vec<Value> = if sep.is_empty() {
                    vec![Value::Str(t)]
                } else {
                    t.splitn(MAX_LIST_LEN + 1, &*sep).map(Value::str).collect()
                };
                let k = parts.len() as i64;
                let out = mk_list(parts)?;
                self.burn_n(k)?;
                Ok(out)
            }
            "words" => {
                let t = match arg(0)? {
                    Value::Str(t) => t.clone(),
                    _ => return fault("words() needs a String"),
                };
                let ws: Vec<Value> = words(&t, MAX_LIST_LEN + 1).iter().map(|w| Value::str(w)).collect();
                let k = ws.len() as i64;
                let out = mk_list(ws)?;
                self.burn_n(k)?;
                Ok(out)
            }
            "words_plain" => {
                let t = match arg(0)? {
                    Value::Str(t) => t.clone(),
                    _ => return fault("words_plain() needs a String"),
                };
                let ws: Vec<Value> = words_plain(&t, MAX_LIST_LEN + 1).iter().map(|w| Value::str(w)).collect();
                let k = ws.len() as i64;
                let out = mk_list(ws)?;
                self.burn_n(k)?;
                Ok(out)
            }
            "index_of" => match (arg(0)?, arg(1)?) {
                (Value::Str(t), Value::Str(p)) => Ok(Value::Int(match t.find(&**p) {
                    Some(b) => t[..b].chars().count() as i64,
                    None => -1,
                })),
                _ => fault("index_of() needs two Strings"),
            },
            "replace" => match (arg(0)?, arg(1)?, arg(2)?) {
                (Value::Str(t), Value::Str(old), Value::Str(new)) => {
                    if old.is_empty() {
                        return Ok(Value::Str(t.clone()));
                    }
                    // Bound the size before building it: len(text) + count * (len(new) - len(old)).
                    let count = t.matches(&**old).count() as i64;
                    let size = t.chars().count() as i64
                        + count * (new.chars().count() as i64 - old.chars().count() as i64);
                    if size > MAX_STRING_CHARS as i64 {
                        return fault("string too long");
                    }
                    Ok(Value::str(&t.replace(&**old, new)))
                }
                _ => fault("replace() needs three Strings"),
            },
            "json_parse" => {
                let t = match arg(0)? {
                    Value::Str(t) => t.clone(),
                    _ => return fault("json_parse() needs a String"),
                };
                let mut p = JsonParser { s: t.chars().collect(), i: 0, depth: 0, nodes: 0 };
                match p.parse() {
                    Ok(v) => {
                        self.burn_n(p.nodes)?;
                        Ok(Value::ok(v))
                    }
                    Err(e) => {
                        self.burn_n(p.nodes)?;
                        Ok(Value::err_str(e))
                    }
                }
            }
            "json_get" | "json_at" | "json_path" => {
                let j = arg(0)?;
                need_json(j, n)?;
                match n {
                    "json_get" => match arg(1)? {
                        Value::Str(k) => Ok(json_field(j, k)),
                        _ => fault("json_get() needs a String key"),
                    },
                    "json_at" => Ok(json_index(j, int_arg(arg(1)?, n)?)),
                    _ => {
                        let path = match arg(1)? {
                            Value::Str(k) => k.clone(),
                            _ => return fault("json_path() needs a String path"),
                        };
                        let mut cur = j.clone();
                        if !path.is_empty() {
                            for seg in path.split('.') {
                                self.burn()?;
                                need_json(&cur, n)?;
                                cur = match cur.as_variant() {
                                    Some(("JObj", _)) => json_field(&cur, seg),
                                    Some(("JList", _))
                                        if (1..=10).contains(&seg.len()) && seg.bytes().all(|c| c.is_ascii_digit()) =>
                                    {
                                        json_index(&cur, seg.parse::<i64>().unwrap_or(i64::MAX))
                                    }
                                    _ => jnull(),
                                };
                            }
                        }
                        Ok(cur)
                    }
                }
            }
            "json_str" | "json_int" | "json_bool" | "json_list" | "json_keys" => {
                let j = arg(0)?;
                need_json(j, n)?;
                let (name, a) = j.as_variant().unwrap_or(("", &[]));
                match n {
                    "json_list" => Ok(if name == "JList" { a[0].clone() } else { Value::list(vec![]) }),
                    "json_keys" => match (name, a.first()) {
                        ("JObj", Some(Value::Map(m))) => mk_list(m.iter().map(|(k, _)| k.clone()).collect()),
                        _ => Ok(Value::list(vec![])),
                    },
                    _ => {
                        let want = match n {
                            "json_str" => "JStr",
                            "json_int" => "JInt",
                            _ => "JBool",
                        };
                        Ok(if name == want { Value::some(a[0].clone()) } else { Value::none() })
                    }
                }
            }
            _ => fault(format!("unknown builtin '{}'", n)),
        }
    }

    // ------------------------------------------------------------ dynamic types
    fn check_type(&mut self, en: &Engine, v: &Value, t: &TypeRef, what: &str) -> R<()> {
        if !self.conforms(en, v, t, 0)? {
            return fault(format!("{} does not conform to {}", what, t));
        }
        Ok(())
    }

    fn conforms(&mut self, en: &Engine, v: &Value, t: &TypeRef, depth: usize) -> R<bool> {
        self.enter()?;
        let r = self.conforms_inner(en, v, t, depth);
        self.depth -= 1;
        r
    }

    fn conforms_inner(&mut self, en: &Engine, v: &Value, t: &TypeRef, depth: usize) -> R<bool> {
        self.burn()?;
        if depth > 32 {
            return Ok(false);
        }
        match t.name.as_str() {
            "Int32" => return Ok(matches!(v, Value::Int(i) if (INT32_MIN..=INT32_MAX).contains(i))),
            "Bool" => return Ok(matches!(v, Value::Bool(_))),
            "String" => return Ok(matches!(v, Value::Str(s) if s.chars().count() <= MAX_STRING_CHARS)),
            "Unit" => return Ok(matches!(v, Value::Unit)),
            "List" => {
                let items = match v {
                    Value::List(l) if l.len() <= MAX_LIST_LEN => l.clone(),
                    _ => return Ok(false),
                };
                for x in items.iter() {
                    if !self.conforms(en, x, &t.args[0], depth + 1)? {
                        return Ok(false);
                    }
                }
                return Ok(true);
            }
            "Map" => {
                let entries = match v {
                    Value::Map(m) if m.len() <= MAX_MAP_LEN => m.clone(),
                    _ => return Ok(false),
                };
                for (k, x) in entries.iter() {
                    if !self.conforms(en, k, &t.args[0], depth + 1)? || !self.conforms(en, x, &t.args[1], depth + 1)? {
                        return Ok(false);
                    }
                }
                return Ok(true);
            }
            "Option" => {
                return match v.as_variant() {
                    Some(("None", a)) if a.is_empty() => Ok(true),
                    Some(("Some", a)) if a.len() == 1 => self.conforms(en, &a[0], &t.args[0], depth + 1),
                    _ => Ok(false),
                };
            }
            "Result" => {
                return match v.as_variant() {
                    Some(("Ok", a)) if a.len() == 1 => self.conforms(en, &a[0], &t.args[0], depth + 1),
                    Some(("Err", a)) if a.len() == 1 => self.conforms(en, &a[0], &t.args[1], depth + 1),
                    _ => Ok(false),
                };
            }
            "Json" => return self.json_ok(v, 0),
            _ => {}
        }
        let td = match en.type_index.get(&t.name) {
            Some(&i) => &en.air.module.types[i],
            None => return Ok(false),
        };
        match &td.definition {
            TypeDef::Refinement { base, predicate } => {
                if !self.conforms(en, v, base, depth + 1)? {
                    return Ok(false);
                }
                let mut env: Env = HashMap::new();
                env.insert(Rc::from("self"), v.clone());
                match self.eval(en, predicate, &env, None) {
                    Ok(Value::Bool(b)) => Ok(b),
                    Ok(_) | Err(Sig::Fault(_)) => Ok(false),
                    Err(other) => Err(other),
                }
            }
            TypeDef::Record(decl) => {
                let fields = match v {
                    Value::Record(tn, fs) if **tn == *t.name => fs.clone(),
                    _ => return Ok(false),
                };
                let have: BTreeSet<&str> = fields.iter().map(|(k, _)| &**k).collect();
                let want: BTreeSet<&str> = decl.iter().map(|(k, _)| k.as_str()).collect();
                if have != want {
                    return Ok(false);
                }
                for (fname, ft) in decl {
                    let fv = fields.iter().find(|(k, _)| **k == **fname).map(|(_, x)| x.clone());
                    match fv {
                        Some(x) => {
                            if !self.conforms(en, &x, ft, depth + 1)? {
                                return Ok(false);
                            }
                        }
                        None => return Ok(false),
                    }
                }
                Ok(true)
            }
            TypeDef::Union(variants) => {
                let (name, args) = match v {
                    Value::Variant(n, a) => (n.clone(), a.clone()),
                    _ => return Ok(false),
                };
                for (vname, vargs) in variants {
                    if **vname == *name {
                        if vargs.len() != args.len() {
                            return Ok(false);
                        }
                        for (a, at) in args.iter().zip(vargs.iter()) {
                            if !self.conforms(en, a, at, depth + 1)? {
                                return Ok(false);
                            }
                        }
                        return Ok(true);
                    }
                }
                Ok(false)
            }
        }
    }

    /// Json conformance. `containers` counts the arrays/objects enclosing v (at most MAX_JSON_DEPTH).
    /// One fuel per node; like Python's `_json_ok` it does not count toward MAX_EVAL_DEPTH.
    fn json_ok(&mut self, v: &Value, containers: usize) -> R<bool> {
        self.burn()?;
        let (name, a) = match v.as_variant() {
            Some((n, a)) if crate::JSON_CTORS.iter().any(|(c, k)| *c == n && *k == a.len()) => (n, a),
            _ => return Ok(false),
        };
        match (name, a.first()) {
            ("JNull", _) => Ok(true),
            ("JBool", Some(x)) => Ok(matches!(x, Value::Bool(_))),
            ("JInt", Some(x)) => Ok(matches!(x, Value::Int(i) if (INT32_MIN..=INT32_MAX).contains(i))),
            ("JNum", Some(x)) | ("JStr", Some(x)) => {
                Ok(matches!(x, Value::Str(s) if s.chars().count() <= MAX_STRING_CHARS))
            }
            _ if containers >= MAX_JSON_DEPTH => Ok(false),
            ("JList", Some(Value::List(items))) => {
                if items.len() > MAX_JSON_ITEMS {
                    return Ok(false);
                }
                for x in items.iter() {
                    if !self.json_ok(x, containers + 1)? {
                        return Ok(false);
                    }
                }
                Ok(true)
            }
            ("JObj", Some(Value::Map(m))) => {
                if m.len() > MAX_JSON_ITEMS {
                    return Ok(false);
                }
                for (k, x) in m.iter() {
                    if !matches!(k, Value::Str(s) if s.chars().count() <= MAX_STRING_CHARS) || !self.json_ok(x, containers + 1)? {
                        return Ok(false);
                    }
                }
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    // ------------------------------------------------------------ equality
    // Fuel is charged exactly as Python's `_equal` charges it: one unit per node, where a
    // Variant's args, a Record's field tuple, a Map's item tuple and every (key, value) pair
    // are themselves tuple nodes in the Python representation.
    fn equal(&mut self, a: &Value, b: &Value) -> R<bool> {
        self.enter()?;
        let r = self.equal_inner(a, b);
        self.depth -= 1;
        r
    }

    fn equal_inner(&mut self, a: &Value, b: &Value) -> R<bool> {
        self.burn()?;
        match (a, b) {
            (Value::Int(x), Value::Int(y)) => Ok(x == y),
            (Value::Bool(x), Value::Bool(y)) => Ok(x == y),
            (Value::Str(x), Value::Str(y)) => Ok(x == y),
            (Value::Unit, Value::Unit) => Ok(true),
            (Value::List(x), Value::List(y)) => self.equal_items(x, y),
            (Value::Variant(n1, a1), Value::Variant(n2, a2)) => {
                if n1 != n2 {
                    return Ok(false);
                }
                self.enter()?;
                let r = self.burn().and_then(|_| self.equal_items(a1, a2));
                self.depth -= 1;
                r
            }
            (Value::Record(t1, f1), Value::Record(t2, f2)) => {
                if t1 != t2 {
                    return Ok(false);
                }
                self.enter()?;
                let r = self.burn().and_then(|_| {
                    if f1.len() != f2.len() {
                        return Ok(false);
                    }
                    for ((k1, v1), (k2, v2)) in f1.iter().zip(f2.iter()) {
                        let ka = Value::Str(k1.clone());
                        let kb = Value::Str(k2.clone());
                        if !self.equal_pair(&ka, v1, &kb, v2)? {
                            return Ok(false);
                        }
                    }
                    Ok(true)
                });
                self.depth -= 1;
                r
            }
            (Value::Map(x), Value::Map(y)) => {
                self.enter()?;
                let r = self.burn().and_then(|_| {
                    if x.len() != y.len() {
                        return Ok(false);
                    }
                    for ((k1, v1), (k2, v2)) in x.iter().zip(y.iter()) {
                        if !self.equal_pair(k1, v1, k2, v2)? {
                            return Ok(false);
                        }
                    }
                    Ok(true)
                });
                self.depth -= 1;
                r
            }
            _ => Ok(false),
        }
    }

    /// The elementwise part of a tuple comparison (the tuple's own node is already paid for).
    fn equal_items(&mut self, x: &[Value], y: &[Value]) -> R<bool> {
        if x.len() != y.len() {
            return Ok(false);
        }
        for (p, q) in x.iter().zip(y.iter()) {
            if !self.equal(p, q)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// A `(key, value)` 2-tuple compared with another: one node for the pair, then its items.
    fn equal_pair(&mut self, k1: &Value, v1: &Value, k2: &Value, v2: &Value) -> R<bool> {
        self.enter()?;
        let r = self.burn().and_then(|_| Ok(self.equal(k1, k2)? && self.equal(v1, v2)?));
        self.depth -= 1;
        r
    }
}

// ------------------------------------------------------------ patterns
fn select_arm(m: &MatchExpr, val: &Value) -> R<(usize, Vec<(Rc<str>, Value)>)> {
    for (i, arm) in m.arms.iter().enumerate() {
        let mut binds = Vec::new();
        if match_pat(&arm.pattern, val, &mut binds) {
            return Ok((i, binds));
        }
    }
    fault("no match arm applies")
}

fn match_pat(p: &Pattern, v: &Value, binds: &mut Vec<(Rc<str>, Value)>) -> bool {
    match p {
        Pattern::Wild => true,
        Pattern::Bind { name, .. } => {
            binds.push((Rc::from(name.as_str()), v.clone()));
            true
        }
        Pattern::Lit { value: l, .. } => match (l, v) {
            (LitVal::Int(a), Value::Int(b)) => a == b,
            (LitVal::Str(a), Value::Str(b)) => a.as_str() == &**b,
            (LitVal::Bool(a), Value::Bool(b)) => a == b,
            _ => false,
        },
        Pattern::Ctor { name, args, .. } => match v {
            Value::Variant(n, a) if **n == **name && a.len() == args.len() => {
                args.iter().zip(a.iter()).all(|(sp, sv)| match_pat(sp, sv, binds))
            }
            _ => false,
        },
    }
}

// ------------------------------------------------------------ helpers
fn as_bool(v: &Value, ctx: &str) -> R<bool> {
    match v {
        Value::Bool(b) => Ok(*b),
        _ => fault(format!("{} needs a Bool", ctx)),
    }
}

fn int_arg(v: &Value, ctx: &str) -> R<i64> {
    match v {
        Value::Int(i) => Ok(*i),
        _ => fault(format!("'{}' needs Int32 operands", ctx)),
    }
}

fn int32(v: i64) -> R<i64> {
    if !(INT32_MIN..=INT32_MAX).contains(&v) {
        return fault("Int32 overflow");
    }
    Ok(v)
}

fn mk_list(items: Vec<Value>) -> R<Value> {
    if items.len() > MAX_LIST_LEN {
        return fault(format!("list exceeds {} items", MAX_LIST_LEN));
    }
    Ok(Value::list(items))
}

fn value_rank(v: &Value) -> u8 {
    match v {
        Value::Unit => 0,
        Value::Bool(_) => 1,
        Value::Int(_) => 2,
        Value::Str(_) => 3,
        Value::List(_) => 4,
        Value::Map(_) => 5,
        Value::Variant(_, _) => 6,
        Value::Record(_, _) => 7,
    }
}

fn cmp_value_slice(xs: &[Value], ys: &[Value]) -> std::cmp::Ordering {
    for (x, y) in xs.iter().zip(ys.iter()) {
        let c = cmp_value(x, y);
        if c != std::cmp::Ordering::Equal {
            return c;
        }
    }
    xs.len().cmp(&ys.len())
}

fn cmp_value(a: &Value, b: &Value) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    let ra = value_rank(a);
    let rb = value_rank(b);
    if ra != rb {
        return ra.cmp(&rb);
    }
    match (a, b) {
        (Value::Unit, Value::Unit) => Ordering::Equal,
        (Value::Bool(x), Value::Bool(y)) => x.cmp(y),
        (Value::Int(x), Value::Int(y)) => x.cmp(y),
        (Value::Str(x), Value::Str(y)) => x.cmp(y),
        (Value::List(xs), Value::List(ys)) => cmp_value_slice(xs, ys),
        (Value::Map(xs), Value::Map(ys)) => {
            for ((k1, v1), (k2, v2)) in xs.iter().zip(ys.iter()) {
                let c = cmp_value(k1, k2).then_with(|| cmp_value(v1, v2));
                if c != Ordering::Equal {
                    return c;
                }
            }
            xs.len().cmp(&ys.len())
        }
        (Value::Variant(n1, a1), Value::Variant(n2, a2)) => n1.cmp(n2).then_with(|| cmp_value_slice(a1, a2)),
        (Value::Record(t1, f1), Value::Record(t2, f2)) => t1.cmp(t2).then_with(|| {
            for ((k1, v1), (k2, v2)) in f1.iter().zip(f2.iter()) {
                let c = k1.cmp(k2).then_with(|| cmp_value(v1, v2));
                if c != Ordering::Equal {
                    return c;
                }
            }
            f1.len().cmp(&f2.len())
        }),
        _ => unreachable!(),
    }
}

// ------------------------------------------------------------ v0.4 text helpers
/// Split a name into lowercase ASCII words: `get_and_send_all`, `getAndSendAll`, `HTTPServer2`.
/// Same rules as Python's `_words`.
fn words(text: &str, limit: usize) -> Vec<String> {
    let cs: Vec<char> = text.chars().collect();
    let mut out = Vec::new();
    let mut cur = String::new();
    for (i, &c) in cs.iter().enumerate() {
        if !c.is_ascii_alphanumeric() {
            if !cur.is_empty() {
                out.push(cur.to_ascii_lowercase());
                cur.clear();
                if out.len() >= limit {
                    return out;
                }
            }
            continue;
        }
        if !cur.is_empty() && c.is_ascii_uppercase() {
            let prev = cs[i - 1];
            let next = cs.get(i + 1).copied().unwrap_or('\0');
            if prev.is_ascii_lowercase()
                || prev.is_ascii_digit()
                || (prev.is_ascii_uppercase() && next.is_ascii_lowercase())
            {
                out.push(cur.to_ascii_lowercase());
                cur.clear();
                if out.len() >= limit {
                    return out;
                }
            }
        }
        cur.push(c);
    }
    if !cur.is_empty() {
        out.push(cur.to_ascii_lowercase());
    }
    out
}

/// Split only at characters that are not ASCII letters or digits, then lowercase. No camelCase
/// split. Same rules as Python's `_words_plain`.
fn words_plain(text: &str, limit: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for c in text.chars() {
        if c.is_ascii_alphanumeric() {
            cur.push(c);
        } else if !cur.is_empty() {
            out.push(cur.to_ascii_lowercase());
            cur.clear();
            if out.len() >= limit {
                return out;
            }
        }
    }
    if !cur.is_empty() {
        out.push(cur.to_ascii_lowercase());
    }
    out
}

// ------------------------------------------------------------ v0.4 JSON
fn jnull() -> Value {
    Value::variant("JNull", vec![])
}

/// A Json-shaped value at the top level (deeper nodes are checked when a reader reaches them).
fn need_json(v: &Value, ctx: &str) -> R<()> {
    let ok = match v.as_variant() {
        Some((n, a)) if crate::JSON_CTORS.iter().any(|(c, k)| *c == n && *k == a.len()) => match n {
            "JNull" => true,
            "JBool" => matches!(a[0], Value::Bool(_)),
            "JInt" => matches!(a[0], Value::Int(i) if (INT32_MIN..=INT32_MAX).contains(&i)),
            "JNum" | "JStr" => matches!(&a[0], Value::Str(s) if s.chars().count() <= MAX_STRING_CHARS),
            "JObj" => matches!(a[0], Value::Map(_)),
            "JList" => matches!(a[0], Value::List(_)),
            _ => false,
        },
        _ => false,
    };
    if !ok {
        return fault(format!("{}() needs a Json value", ctx));
    }
    Ok(())
}

fn json_field(j: &Value, key: &str) -> Value {
    if let Some(("JObj", a)) = j.as_variant() {
        if let Some(Value::Map(m)) = a.first() {
            for (k, v) in m.iter() {
                if matches!(k, Value::Str(s) if &**s == key) {
                    return v.clone();
                }
            }
        }
    }
    jnull()
}

fn json_index(j: &Value, i: i64) -> Value {
    if let Some(("JList", a)) = j.as_variant() {
        if let Some(Value::List(items)) = a.first() {
            if i >= 0 && (i as u64) < items.len() as u64 {
                return items[i as usize].clone();
            }
        }
    }
    jnull()
}

/// Strict RFC 8259 parser into Json values, the same as Python's `_JsonParser`: errors
/// InvalidJson, JsonTooDeep, JsonTooLarge (checked after each item), DuplicateKey. An integer
/// without fraction or exponent that fits Int32 is JInt; every other number is JNum (source text).
struct JsonParser {
    s: Vec<char>,
    i: usize,
    depth: usize,
    nodes: i64,
}

type JR<T> = Result<T, &'static str>;
const INVALID: &str = "InvalidJson";

impl JsonParser {
    fn parse(&mut self) -> JR<Value> {
        self.ws();
        let v = self.value()?;
        self.ws();
        if self.i != self.s.len() {
            return Err(INVALID);
        }
        Ok(v)
    }

    fn peek(&self) -> Option<char> {
        self.s.get(self.i).copied()
    }

    fn peek_digit(&self) -> bool {
        matches!(self.peek(), Some(c) if c.is_ascii_digit())
    }

    fn ws(&mut self) {
        while matches!(self.peek(), Some(' ' | '\t' | '\n' | '\r')) {
            self.i += 1;
        }
    }

    fn lit(&mut self, word: &str) -> JR<()> {
        for w in word.chars() {
            if self.peek() != Some(w) {
                return Err(INVALID);
            }
            self.i += 1;
        }
        Ok(())
    }

    fn value(&mut self) -> JR<Value> {
        self.nodes += 1;
        match self.peek() {
            Some('{') => self.container('}'),
            Some('[') => self.container(']'),
            Some('"') => Ok(Value::variant("JStr", vec![Value::str(&self.string()?)])),
            Some('t') => self.lit("true").map(|_| Value::variant("JBool", vec![Value::Bool(true)])),
            Some('f') => self.lit("false").map(|_| Value::variant("JBool", vec![Value::Bool(false)])),
            Some('n') => self.lit("null").map(|_| jnull()),
            Some(c) if c == '-' || c.is_ascii_digit() => self.number(),
            _ => Err(INVALID),
        }
    }

    fn container(&mut self, close: char) -> JR<Value> {
        self.depth += 1;
        if self.depth > MAX_JSON_DEPTH {
            return Err("JsonTooDeep");
        }
        self.i += 1;
        let mut items: Vec<Value> = Vec::new();
        let mut members: BTreeMap<String, Value> = BTreeMap::new();
        self.ws();
        if self.peek() == Some(close) {
            self.i += 1;
        } else {
            loop {
                self.ws();
                let count = if close == '}' {
                    if self.peek() != Some('"') {
                        return Err(INVALID);
                    }
                    let key = self.string()?;
                    self.ws();
                    if self.peek() != Some(':') {
                        return Err(INVALID);
                    }
                    self.i += 1;
                    self.ws();
                    let val = self.value()?;
                    if members.contains_key(&key) {
                        return Err("DuplicateKey");
                    }
                    members.insert(key, val);
                    members.len()
                } else {
                    let v = self.value()?;
                    items.push(v);
                    items.len()
                };
                if count > MAX_JSON_ITEMS {
                    return Err("JsonTooLarge");
                }
                self.ws();
                match self.peek() {
                    Some(',') => self.i += 1,
                    Some(c) if c == close => {
                        self.i += 1;
                        break;
                    }
                    _ => return Err(INVALID),
                }
            }
        }
        self.depth -= 1;
        if close == '}' {
            let entries = members.into_iter().map(|(k, v)| (Value::str(&k), v)).collect();
            return Ok(Value::variant("JObj", vec![Value::map(entries)]));
        }
        Ok(Value::variant("JList", vec![Value::list(items)]))
    }

    fn hex4(&mut self) -> JR<u32> {
        if self.i + 4 > self.s.len() {
            return Err(INVALID);
        }
        let mut v = 0u32;
        for k in 0..4 {
            v = v * 16 + self.s[self.i + k].to_digit(16).ok_or(INVALID)?;
        }
        self.i += 4;
        Ok(v)
    }

    fn string(&mut self) -> JR<String> {
        self.i += 1;
        let mut buf = String::new();
        let mut chars = 0usize;
        loop {
            let c = self.peek().ok_or(INVALID)?;
            if c == '"' {
                self.i += 1;
                break;
            }
            if c < ' ' {
                return Err(INVALID);
            }
            chars += 1;
            if c != '\\' {
                buf.push(c);
                self.i += 1;
                continue;
            }
            let esc = self.s.get(self.i + 1).copied();
            self.i += 2;
            let simple = match esc {
                Some('"') => Some('"'),
                Some('\\') => Some('\\'),
                Some('/') => Some('/'),
                Some('b') => Some('\u{08}'),
                Some('f') => Some('\u{0c}'),
                Some('n') => Some('\n'),
                Some('r') => Some('\r'),
                Some('t') => Some('\t'),
                _ => None,
            };
            if let Some(x) = simple {
                buf.push(x);
                continue;
            }
            if esc != Some('u') {
                return Err(INVALID);
            }
            let mut u = self.hex4()?;
            if (0xDC00..=0xDFFF).contains(&u) {
                return Err(INVALID);
            }
            if (0xD800..=0xDBFF).contains(&u) {
                if self.s.get(self.i) != Some(&'\\') || self.s.get(self.i + 1) != Some(&'u') {
                    return Err(INVALID);
                }
                self.i += 2;
                let lo = self.hex4()?;
                if !(0xDC00..=0xDFFF).contains(&lo) {
                    return Err(INVALID);
                }
                u = 0x10000 + ((u - 0xD800) << 10) + (lo - 0xDC00);
            }
            buf.push(char::from_u32(u).ok_or(INVALID)?);
        }
        if chars > MAX_STRING_CHARS {
            return Err("JsonTooLarge");
        }
        Ok(buf)
    }

    fn number(&mut self) -> JR<Value> {
        let start = self.i;
        if self.peek() == Some('-') {
            self.i += 1;
        }
        if self.peek() == Some('0') {
            self.i += 1;
        } else if matches!(self.peek(), Some('1'..='9')) {
            while self.peek_digit() {
                self.i += 1;
            }
        } else {
            return Err(INVALID);
        }
        let mut integral = true;
        if self.peek() == Some('.') {
            integral = false;
            self.i += 1;
            if !self.peek_digit() {
                return Err(INVALID);
            }
            while self.peek_digit() {
                self.i += 1;
            }
        }
        if matches!(self.peek(), Some('e' | 'E')) {
            integral = false;
            self.i += 1;
            if matches!(self.peek(), Some('+' | '-')) {
                self.i += 1;
            }
            if !self.peek_digit() {
                return Err(INVALID);
            }
            while self.peek_digit() {
                self.i += 1;
            }
        }
        let text: String = self.s[start..self.i].iter().collect();
        if integral && text.len() <= 11 {
            if let Ok(v) = text.parse::<i64>() {
                if (INT32_MIN..=INT32_MAX).contains(&v) {
                    return Ok(Value::variant("JInt", vec![Value::Int(v)]));
                }
            }
        }
        Ok(Value::variant("JNum", vec![Value::str(&text)]))
    }
}
