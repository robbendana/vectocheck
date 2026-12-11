//! Offline proof adapter for a bounded fragment of pure AIR functions.

use std::{collections::BTreeMap, rc::Rc};

use crate::{
    parse_module, solver::{solve, Bound, Outcome}, verify_air_source, ArmBody, Block, Expr, LitVal, MatchExpr, Pattern, Stmt, TypeDecl, TypeDef,
    runtime::{Bindings, Engine, Value as RuntimeValue, DEFAULT_FUEL}, TypeRef,
};

#[derive(Clone, Copy, Debug)]
struct Term {
    slot: usize,
    offset: i64,
}

impl Term {
    fn literal(offset: i64) -> Self {
        Self { slot: 0, offset }
    }

    fn le(self, other: Self, delta: i64) -> Option<Bound> {
        Some(Bound {
            left: self.slot,
            right: other.slot,
            limit: delta.checked_add(other.offset)?.checked_sub(self.offset)?,
        })
    }
}

#[derive(Clone, Copy, Debug)]
enum Value {
    Int(Term),
    Bool(Term),
    Record(usize),
    OkInt(Term),
    Choice(usize, Term),
    OkChoice(usize, Term),
}

type Env = BTreeMap<String, Value>;

#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    Verified,
    Refuted { clause: usize, witness: Vec<i32> },
    Inconclusive,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Eligibility {
    Unknown,
    Witnessed,
    ProvedEmpty,
}

#[derive(Debug, PartialEq, Eq)]
struct Report {
    verdict: Verdict,
    eligibility: Eligibility,
}

// Each concrete route in this set represents reachable inputs on which
// the condition completed with the given truth value. Unknown alternatives
// are tracked separately and prevent a universal result.
const MAX_CONDITION_ROUTES: usize = 64;
#[derive(Default)]
struct ConditionPaths {
    routes: Vec<(bool, Vec<Bound>)>,
    unresolved: bool,
}

impl ConditionPaths {
    fn add(&mut self, truth: bool, guard: Vec<Bound>) {
        if self.routes.len() == MAX_CONDITION_ROUTES {
            self.unresolved = true;
        } else {
            self.routes.push((truth, guard));
        }
    }
}

struct Adapter {
    slots: usize,
    records: Vec<Env>,
    choices: BTreeMap<String, (usize, i64)>,
    assumptions: Vec<Bound>,
    budget: usize,
}

impl Adapter {
    fn step(&mut self) -> Option<()> {
        self.budget = self.budget.checked_sub(1)?;
        Some(())
    }

    fn next_slot(&mut self) -> Option<Term> {
        self.step()?;
        if self.slots >= 32 { return None; }
        self.slots += 1;
        Some(Term { slot: self.slots, offset: 0 })
    }

    fn countermodel(&mut self, claim: Bound) -> Option<Option<Vec<i32>>> {
        self.step()?;
        let opposite = opposite(claim)?;
        self.assumptions.push(opposite);
        let outcome = solve(self.slots, &self.assumptions, &mut self.budget);
        let checked = match outcome {
            Outcome::Feasible(witness) => {
                if self.valid_witness(&witness) { Some(Some(witness)) } else { None }
            }
            Outcome::Contradiction(_) => Some(None),
            Outcome::Inconclusive => None,
        };
        self.assumptions.pop();
        checked
    }

    fn valid_witness(&mut self, witness: &[i32]) -> bool {
        if witness.len() != self.slots {
            return false;
        }
        let read = |index: usize| {
            if index == 0 { Some(0) } else { witness.get(index - 1).map(|n| i64::from(*n)) }
        };
        for i in 0..self.assumptions.len() {
            if self.step().is_none() {
                return false;
            }
            let bound = self.assumptions[i];
            let (Some(a), Some(b)) = (read(bound.left), read(bound.right)) else { return false };
            if a - b > bound.limit {
                return false;
            }
        }
        true
    }

    fn proves(&mut self, claim: Bound) -> Option<bool> {
        Some(self.countermodel(claim)?.is_none())
    }

    fn term(&mut self, expr: &Expr, env: &Env) -> Option<Term> {
        self.step()?;
        match expr {
            Expr::Lit { value: LitVal::Int(value), .. } => {
                i32::try_from(*value).ok()?;
                Some(Term::literal(*value))
            }
            Expr::Name { ident, .. } => match env.get(ident)? {
                Value::Int(t) => Some(*t),
                _ => None,
            },
            Expr::Field { .. } => match self.value(expr, env)? {
                Value::Int(t) => Some(t),
                _ => None,
            },
            Expr::Unary { op: "-", operand, .. } => match operand.as_ref() {
                Expr::Lit { value: LitVal::Int(v), .. } => {
                    self.step()?;
                    i32::try_from(*v).ok()?;
                    Some(Term::literal(v.checked_neg()?))
                }
                _ => None,
            },
            Expr::Binary { op, left, right, .. } if matches!(*op, "+" | "-") => {
                let mut a = self.term(left, env)?;
                let mut b = self.term(right, env)?;
                if *op == "+" && a.slot == 0 && b.slot != 0 {
                    std::mem::swap(&mut a, &mut b);
                }
                if b.slot != 0 {
                    return None;
                }
                let offset = if *op == "+" {
                    a.offset.checked_add(b.offset)?
                } else {
                    a.offset.checked_sub(b.offset)?
                };
                let t = Term { slot: a.slot, offset };
                let lo = Term::literal(i64::from(i32::MIN)).le(t, 0)?;
                let hi = t.le(Term::literal(i64::from(i32::MAX)), 0)?;
                (self.proves(lo)? && self.proves(hi)?).then_some(t)
            }
            _ => None,
        }
    }

    fn value(&mut self, expr: &Expr, env: &Env) -> Option<Value> {
        if let Expr::Lit { value: LitVal::Bool(value), .. } = expr {
            self.step()?;
            return Some(Value::Bool(Term::literal(i64::from(*value))));
        }
        if let Expr::Name { ident, .. } = expr {
            self.step()?;
            return env.get(ident).copied().or_else(|| {
                self.choices.get(ident).map(|(ty, ordinal)| Value::Choice(*ty, Term::literal(*ordinal)))
            });
        }
        if let Expr::Field { obj, name, .. } = expr {
            self.step()?;
            let Expr::Name { ident, .. } = obj.as_ref() else { return None };
            let Value::Record(index) = env.get(ident)? else { return None };
            return self.records.get(*index)?.get(name).copied();
        }
        if let Expr::Call { callee, args, .. } = expr {
            self.step()?;
            if let (Expr::Name { ident, .. }, [arg]) = (callee.as_ref(), args.as_slice()) {
                if ident == "Ok" && !env.contains_key(ident) {
                    if let Expr::Name { .. } = arg {
                        return match self.value(arg, env)? {
                            Value::Int(term) => Some(Value::OkInt(term)),
                            Value::Choice(ty, term) => Some(Value::OkChoice(ty, term)),
                            _ => None,
                        };
                    }
                    return Some(Value::OkInt(self.term(arg, env)?));
                }
            }
            return None;
        }
        Some(Value::Int(self.term(expr, env)?))
    }

    fn comparison(&mut self, op: &str, left: &Expr, right: &Expr, env: &Env) -> Option<Vec<Bound>> {
        let (a, b) = (self.value(left, env)?, self.value(right, env)?);
        Some(match (a, b, op) {
            (Value::Int(a), Value::Int(b), "<") => vec![a.le(b, -1)?],
            (Value::Int(a), Value::Int(b), "<=") => vec![a.le(b, 0)?],
            (Value::Int(a), Value::Int(b), ">") => vec![b.le(a, -1)?],
            (Value::Int(a), Value::Int(b), ">=") => vec![b.le(a, 0)?],
            (Value::Int(a), Value::Int(b), "==")
            | (Value::OkInt(a), Value::OkInt(b), "==")
            | (Value::Bool(a), Value::Bool(b), "==") => vec![a.le(b, 0)?, b.le(a, 0)?],
            (Value::Choice(at, a), Value::Choice(bt, b), "==")
            | (Value::OkChoice(at, a), Value::OkChoice(bt, b), "==") if at == bt =>
                vec![a.le(b, 0)?, b.le(a, 0)?],
            _ => return None,
        })
    }

    fn reachable(&mut self, guard: &[Bound]) -> Outcome {
        let mark = self.assumptions.len();
        self.assumptions.extend_from_slice(guard);
        let outcome = solve(self.slots, &self.assumptions, &mut self.budget);
        self.assumptions.truncate(mark);
        outcome
    }

    fn record_feasible(&mut self, out: &mut ConditionPaths, truth: bool, guard: Vec<Bound>) {
        match self.reachable(&guard) {
            Outcome::Feasible(_) => out.add(truth, guard),
            Outcome::Contradiction(_) => {}
            Outcome::Inconclusive => out.unresolved = true,
        }
    }

    fn condition(&mut self, expr: &Expr, env: &Env, depth: usize) -> ConditionPaths {
        let mut out = ConditionPaths::default();
        if depth >= 64 || self.step().is_none() {
            out.unresolved = true;
            return out;
        }
        match expr {
            Expr::Lit { value: LitVal::Bool(value), .. } => out.add(*value, Vec::new()),
            Expr::Name { .. } | Expr::Field { .. } => {
                let Some(Value::Bool(t)) = self.value(expr, env) else {
                    out.unresolved = true;
                    return out;
                };
                let (Some(on), Some(off)) = (Term::literal(1).le(t, 0), t.le(Term::literal(0), 0))
                    else { out.unresolved = true; return out; };
                self.record_feasible(&mut out, true, vec![on]);
                self.record_feasible(&mut out, false, vec![off]);
            }
            Expr::Unary { op: "not", operand, .. } => {
                out = self.condition(operand, env, depth + 1);
                for (truth, _) in &mut out.routes {
                    *truth = !*truth;
                }
            }
            Expr::Binary { op, left, right, .. } if matches!(*op, "and" | "or") => {
                let run_rhs_when = *op == "and";
                let left_paths = self.condition(left, env, depth + 1);
                out.unresolved = left_paths.unresolved;
                for (truth, guard) in left_paths.routes {
                    if out.routes.len() == MAX_CONDITION_ROUTES {
                        out.unresolved = true;
                        break;
                    }
                    if truth != run_rhs_when {
                        out.add(truth, guard);
                        continue;
                    }
                    let mark = self.assumptions.len();
                    self.assumptions.extend_from_slice(&guard);
                    let rhs = self.condition(right, env, depth + 1);
                    self.assumptions.truncate(mark);
                    out.unresolved |= rhs.unresolved;
                    for (truth, suffix) in rhs.routes {
                        out.add(truth, guard.iter().copied().chain(suffix).collect());
                    }
                }
            }
            Expr::Binary { op, left, right, .. } => {
                let equal_when_true = *op != "!=";
                let base = if equal_when_true { *op } else { "==" };
                let Some(bounds) = self.comparison(base, left, right, env) else {
                    out.unresolved = true;
                    return out;
                };
                // Not all bounds hold iff the first failed bound has a
                // satisfied prefix. These alternatives cannot overlap.
                let mut candidates = vec![(equal_when_true, bounds.clone())];
                let mut prefix = Vec::new();
                for bound in bounds {
                    let Some(failed) = opposite(bound) else {
                        out.unresolved = true;
                        return out;
                    };
                    let mut guard = prefix.clone();
                    guard.push(failed);
                    candidates.push((!equal_when_true, guard));
                    prefix.push(bound);
                }
                for (truth, guard) in candidates {
                    self.record_feasible(&mut out, truth, guard);
                }
            }
            _ => out.unresolved = true,
        }
        out
    }

}

fn opposite(bound: Bound) -> Option<Bound> {
    Some(Bound {
        left: bound.right,
        right: bound.left,
        limit: (-1_i64).checked_sub(bound.limit)?,
    })
}

fn scalar(ty: &TypeRef, name: &str) -> bool {
    ty.name == name && ty.args.is_empty()
}

#[derive(Clone, Copy)]
enum ScalarKind {
    Int,
    Bool,
}

impl ScalarKind {
    fn from_type(ty: &TypeRef) -> Option<Self> {
        if scalar(ty, "Int32") { Some(Self::Int) }
        else if scalar(ty, "Bool") { Some(Self::Bool) }
        else { None }
    }

    fn model(self, adapter: &mut Adapter) -> Option<Value> {
        let slot = adapter.next_slot()?;
        Some(match self {
            Self::Int => Value::Int(slot),
            Self::Bool => {
                adapter.assumptions.push(Term::literal(0).le(slot, 0)?);
                adapter.assumptions.push(slot.le(Term::literal(1), 0)?);
                Value::Bool(slot)
            }
        })
    }

    fn decode(self, witness: &mut impl Iterator<Item = i32>) -> Option<RuntimeValue> {
        let number = witness.next()?;
        match (self, number) {
            (Self::Int, n) => Some(RuntimeValue::Int(i64::from(n))),
            (Self::Bool, 0) => Some(RuntimeValue::Bool(false)),
            (Self::Bool, 1) => Some(RuntimeValue::Bool(true)),
            _ => None,
        }
    }
}

// Use exactly the declared order for both solver ordinals and witnesses.
fn bounded_tags(definition: &TypeDef) -> Option<Vec<&str>> {
    let TypeDef::Union(variants) = definition else { return None };
    if variants.is_empty() || variants.len() > 8 {
        return None;
    }
    let mut tags = Vec::new();
    for (tag, args) in variants {
        if !args.is_empty() || tags.contains(&tag.as_str()) {
            return None;
        }
        tags.push(tag.as_str());
    }
    Some(tags)
}

enum ArgShape<'a> {
    Scalar(ScalarKind),
    Choice(usize, Vec<&'a str>),
    Record(&'a str, Vec<(&'a str, ScalarKind)>),
}

impl<'a> ArgShape<'a> {
    fn new(ty: &TypeRef, types: &'a [TypeDecl]) -> Option<Self> {
        if let Some(kind) = ScalarKind::from_type(ty) {
            return Some(Self::Scalar(kind));
        }
        if !ty.args.is_empty() { return None; }
        let (index, decl) = types.iter().enumerate().find(|(_, decl)| decl.name == ty.name)?;
        if let Some(tags) = bounded_tags(&decl.definition) {
            return Some(Self::Choice(index, tags));
        }
        let TypeDef::Record(fields) = &decl.definition else { return None };
        if fields.is_empty() || fields.len() > 8 { return None; }
        let fields = fields.iter().map(|(name, ty)| {
            Some((name.as_str(), ScalarKind::from_type(ty)?))
        }).collect::<Option<Vec<_>>>()?;
        Some(Self::Record(&decl.name, fields))
    }

    fn model(&self, adapter: &mut Adapter) -> Option<Value> {
        match self {
            Self::Scalar(kind) => kind.model(adapter),
            Self::Choice(ty, tags) => {
                let slot = adapter.next_slot()?;
                adapter.assumptions.push(Term::literal(0).le(slot, 0)?);
                adapter.assumptions.push(slot.le(Term::literal(i64::try_from(tags.len() - 1).ok()?), 0)?);
                Some(Value::Choice(*ty, slot))
            }
            Self::Record(_, fields) => {
                let record = fields.iter().map(|(name, kind)| {
                    Some(((*name).to_owned(), kind.model(adapter)?))
                }).collect::<Option<Env>>()?;
                let index = adapter.records.len();
                adapter.records.push(record);
                Some(Value::Record(index))
            }
        }
    }

    fn decode(&self, witness: &mut impl Iterator<Item = i32>) -> Option<RuntimeValue> {
        match self {
            Self::Scalar(kind) => kind.decode(witness),
            Self::Choice(_, tags) => {
                let index = usize::try_from(witness.next()?).ok()?;
                Some(RuntimeValue::variant(tags.get(index)?, vec![]))
            }
            Self::Record(name, fields) => {
                let fields = fields.iter().map(|(key, kind)| {
                    Some(((*key).to_owned(), kind.decode(witness)?))
                }).collect::<Option<Vec<_>>>()?;
                Some(RuntimeValue::record(name, fields))
            }
        }
    }
}

fn witness_args(source: &str, name: &str, witness: &[i32]) -> Option<Vec<RuntimeValue>> {
    let module = parse_module(source).ok()?;
    let decl = module.functions.iter().find(|decl| decl.name == name)?;
    let mut flat = witness.iter().copied();
    let args = decl.params.iter().map(|param| {
        ArgShape::new(&param.ty, &module.types)?.decode(&mut flat)
    }).collect::<Option<Vec<_>>>()?;
    flat.next().is_none().then_some(args)
}

// Fixture transport only: identifiers outside the simple ASCII grammar
// are not emitted. The runtime sees typed values from ArgShape::decode.
fn json_ident(s: &str) -> Option<String> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return None;
    }
    Some(format!(r#""{s}""#))
}

fn json_value(value: &RuntimeValue) -> Option<String> {
    match value {
        RuntimeValue::Int(n) => Some(n.to_string()),
        RuntimeValue::Bool(b) => Some(b.to_string()),
        RuntimeValue::Variant(tag, args) if args.is_empty() =>
            Some(format!(r#"{{"variant":{}}}"#, json_ident(tag)?)),
        RuntimeValue::Record(name, fields) => {
            let entries = fields.iter().map(|(key, value)| {
                Some(format!("{}:{}", json_ident(key)?, json_value(value)?))
            }).collect::<Option<Vec<_>>>()?;
            Some(format!(r#"{{"type":{},"fields":{{{}}}}}"#, json_ident(name)?, entries.join(",")))
        }
        _ => None,
    }
}

fn witness_json(source: &str, name: &str, witness: &[i32]) -> Option<String> {
    let values = witness_args(source, name, witness)?.iter().map(json_value)
        .collect::<Option<Vec<_>>>()?;
    Some(format!("[{}]", values.join(",")))
}

fn replay(source: &str, name: &str, witness: &[i32]) -> Option<usize> {
    let engine = Rc::new(Engine::load(source).ok()?);
    let args = witness_args(source, name, witness)?;
    let mut instance = engine.with_bindings(Bindings::new(), DEFAULT_FUEL).ok()?;
    instance.call(name, args);
    instance.root_false_postcondition()
}

fn prove(source: &str, name: &str, budget: usize, eligibility: &mut Eligibility) -> Option<Verdict> {
    if source.len() > 16_384 || budget > 1_000_000 {
        return None;
    }
    verify_air_source(source).ok()?;
    let module = parse_module(source).ok()?;
    if !module.caps.is_empty() || !module.consts.is_empty()
        || module.functions.len() != 1 {
        return None;
    }
    let decl = &module.functions[0];
    if decl.name == "Ok" || decl.name != name || !decl.effects.is_empty() || decl.ensures.is_empty()
        || decl.params.len() > 16 || decl.ret.name != "Result" {
        return None;
    }
    let [ok, err] = decl.ret.args.as_slice() else { return None };
    if !scalar(err, "String") {
        return None;
    }
    let return_choice = if scalar(ok, "Int32") {
        None
    } else {
        let ArgShape::Choice(index, _) = ArgShape::new(ok, &module.types)? else { return None };
        Some(index)
    };
    let mut choices = BTreeMap::new();
    for (index, ty) in module.types.iter().enumerate() {
        if let Some(tags) = bounded_tags(&ty.definition) {
            for (ordinal, tag) in tags.into_iter().enumerate() {
                if tag == name || choices.insert(tag.to_owned(), (index, i64::try_from(ordinal).ok()?)).is_some() {
                    return None;
                }
            }
        }
    }
    let mut adapter = Adapter { slots: 0, records: vec![], choices, assumptions: vec![], budget };
    let mut entry = Env::new();
    for p in &decl.params {
        let value = ArgShape::new(&p.ty, &module.types)?.model(&mut adapter)?;
        entry.insert(p.name.clone(), value);
    }
    let body = Body { source, name, entry, ensures: &decl.ensures, return_choice };
    let verdict = body.check_entry(&mut adapter, &decl.body.stmts, &decl.requires, eligibility, 0);
    if verdict == Verdict::Verified && *eligibility == Eligibility::Unknown {
        *eligibility = Eligibility::ProvedEmpty;
    }
    Some(verdict)

}

// Suspended outer blocks retain their own lexically scoped bindings.
// Integer constraints from the selected branch continue to hold after it exits.
type Frame<'a> = (&'a [Stmt], Env);

struct Body<'a> {
    source: &'a str,
    name: &'a str,
    entry: Env,
    ensures: &'a [Expr],
    return_choice: Option<usize>,
}

impl<'a> Body<'a> {
    fn check_entry(
        &self, adapter: &mut Adapter, statements: &'a [Stmt], mut requires: &'a [Expr],
        eligibility: &mut Eligibility, depth: usize,
    ) -> Verdict {
        while let Some((expr, tail)) = requires.split_first() {
            let paths = adapter.condition(expr, &self.entry, 0);
            // A known false precondition rejects this route immediately.
            // Unknown evaluation is not rejection, even if a later clause
            // would be false for every input.
            let mut passing: Vec<_> = paths.routes.into_iter()
                .filter_map(|(truth, guard)| truth.then_some(guard)).collect();
            let mut unresolved = paths.unresolved;
            if !unresolved && passing.len() == 1 {
                adapter.assumptions.extend(passing.pop().expect("one passing route"));
                requires = tail;
                continue;
            }
            if depth >= 64 && !passing.is_empty() {
                return Verdict::Inconclusive;
            }
            for guard in passing {
                let mark = adapter.assumptions.len();
                adapter.assumptions.extend(guard);
                let verdict = self.check_entry(adapter, statements, tail, eligibility, depth + 1);
                adapter.assumptions.truncate(mark);
                match verdict {
                    Verdict::Refuted { .. } => return verdict,
                    Verdict::Inconclusive => unresolved = true,
                    Verdict::Verified => {}
                }
            }
            return if unresolved { Verdict::Inconclusive } else { Verdict::Verified };
        }
        match solve(adapter.slots, &adapter.assumptions, &mut adapter.budget) {
            Outcome::Contradiction(_) => Verdict::Verified,
            Outcome::Feasible(model) if adapter.valid_witness(&model) => {
                *eligibility = Eligibility::Witnessed;
                self.walk(adapter, statements, self.entry.clone(), Vec::new(), 0)
            }
            _ => Verdict::Inconclusive,
        }
    }

    fn walk(
        &self, adapter: &mut Adapter, mut statements: &'a [Stmt], mut env: Env,
        mut stack: Vec<Frame<'a>>, depth: usize,
    ) -> Verdict {
        loop {
            let Some((stmt, tail)) = statements.split_first() else {
                let Some((resume, outer)) = stack.pop() else {
                    return Verdict::Inconclusive;
                };
                statements = resume;
                env = outer;
                continue;
            };
            if adapter.step().is_none() {
                return Verdict::Inconclusive;
            }
            match stmt {
                Stmt::Let { name, value, .. } => {
                    let Some(value) = adapter.value(value, &env) else {
                        return Verdict::Inconclusive;
                    };
                    env.insert(name.clone(), value);
                }
                Stmt::Return { value, .. } => {
                    return self.check_return(adapter, value, &env);
                }
                Stmt::If { cond, then, orelse, .. } => {
                    if depth >= 64 {
                        return Verdict::Inconclusive;
                    }
                    stack.push((tail, env.clone()));
                    let conditions = adapter.condition(cond, &env, 0);
                    let mut unresolved = conditions.unresolved;
                    for (polarity, guard) in conditions.routes {
                        let arm = if polarity { then.stmts.as_slice() }
                            else { orelse.as_ref().map_or(&[][..], |b| b.stmts.as_slice()) };
                        let mark = adapter.assumptions.len();
                        adapter.assumptions.extend(guard);
                        let verdict = self.walk(adapter, arm, env.clone(), stack.clone(), depth + 1);
                        adapter.assumptions.truncate(mark);
                        match verdict {
                            Verdict::Refuted { .. } => return verdict,
                            Verdict::Inconclusive => unresolved = true,
                            Verdict::Verified => {}
                        }
                    }
                    return if unresolved { Verdict::Inconclusive } else { Verdict::Verified };
                }
                Stmt::Match(m) => {
                    return self.match_routes(adapter, m, &env, depth, stack, tail);
                }
                _ => return Verdict::Inconclusive,
            }
            statements = tail;
        }
    }

    // Enumerate the bounded declared domain, not the arms. This makes every
    // reachable tag account for exactly its first matching arm.
    fn match_routes(
        &self, adapter: &mut Adapter, m: &'a MatchExpr, env: &Env, depth: usize,
        mut stack: Vec<Frame<'a>>, tail: &'a [Stmt],
    ) -> Verdict {
        if depth >= 64 {
            return Verdict::Inconclusive;
        }
        let Some(Value::Choice(ty, scrutinee)) = adapter.value(&m.scrutinee, env) else {
            return Verdict::Inconclusive;
        };
        let mut choices: Vec<_> = adapter.choices.values().filter_map(|(id, ordinal)| {
            (*id == ty).then_some(*ordinal)
        }).collect();
        if choices.is_empty() {
            return Verdict::Inconclusive;
        }
        choices.sort_unstable();
        stack.push((tail, env.clone()));
        let mut unresolved = false;
        for ordinal in choices {
            let number = Term::literal(ordinal);
            let (Some(lo), Some(hi)) = (number.le(scrutinee, 0), scrutinee.le(number, 0)) else {
                return Verdict::Inconclusive;
            };
            match adapter.reachable(&[lo, hi]) {
                Outcome::Contradiction(_) => continue,
                Outcome::Inconclusive => { unresolved = true; continue; }
                Outcome::Feasible(_) => {}
            }
            let Some(block) = Self::first_match(adapter, m, ty, ordinal) else {
                unresolved = true;
                continue;
            };
            let mark = adapter.assumptions.len();
            adapter.assumptions.extend([lo, hi]);
            let verdict = self.walk(adapter, &block.stmts, env.clone(), stack.clone(), depth + 1);
            adapter.assumptions.truncate(mark);
            match verdict {
                Verdict::Refuted { .. } => return verdict,
                Verdict::Inconclusive => unresolved = true,
                Verdict::Verified => {}
            }
        }
        if unresolved { Verdict::Inconclusive } else { Verdict::Verified }
    }

    fn first_match(
        adapter: &mut Adapter, m: &'a MatchExpr, ty: usize, ordinal: i64,
    ) -> Option<&'a Block> {
        for arm in &m.arms {
            adapter.step()?;
            let matches = match &arm.pattern {
                Pattern::Wild => true,
                Pattern::Ctor { name, args, .. } if args.is_empty() => {
                    let (expected_type, expected_value) = *adapter.choices.get(name)?;
                    if expected_type != ty { return None; }
                    expected_value == ordinal
                }
                _ => return None,
            };
            if matches {
                return match &arm.body {
                    ArmBody::Block(block) => Some(block),
                    ArmBody::Expr(_) => None,
                };
            }
        }
        None
    }

    fn check_return(&self, adapter: &mut Adapter, value: &Expr, env: &Env) -> Verdict {
        let result = match adapter.value(value, env) {
            Some(value @ Value::OkInt(_)) if self.return_choice.is_none() => value,
            Some(value @ Value::OkChoice(ty, _)) if self.return_choice == Some(ty) => value,
            _ => return Verdict::Inconclusive,
        };
        let mut post_env = self.entry.clone();
        post_env.insert("result".into(), result);
        let mark = adapter.assumptions.len();
        let verdict = self.check_ensures(adapter, &post_env, 0, 0);
        adapter.assumptions.truncate(mark);
        verdict
    }

    fn check_ensures(&self, adapter: &mut Adapter, env: &Env, mut index: usize, depth: usize) -> Verdict {
        while let Some(expr) = self.ensures.get(index) {
            let paths = adapter.condition(expr, env, 0);
            let mut unresolved = paths.unresolved;
            let mut passing = Vec::new();
            for (truth, guard) in paths.routes {
                if truth {
                    passing.push(guard);
                    continue;
                }
                let mark = adapter.assumptions.len();
                adapter.assumptions.extend(guard);
                let witness = match solve(adapter.slots, &adapter.assumptions, &mut adapter.budget) {
                    Outcome::Feasible(witness) if adapter.valid_witness(&witness) => Some(witness),
                    _ => None,
                };
                adapter.assumptions.truncate(mark);
                if let Some(witness) = witness {
                    if replay(self.source, self.name, &witness) == Some(index + 1) {
                        return Verdict::Refuted { clause: index + 1, witness };
                    }
                }
                unresolved = true;
            }
            index += 1;
            if !unresolved && passing.len() == 1 {
                adapter.assumptions.extend(passing.pop().expect("one passing route"));
                continue;
            }
            if depth >= 64 {
                return Verdict::Inconclusive;
            }
            for guard in passing {
                let mark = adapter.assumptions.len();
                adapter.assumptions.extend(guard);
                let verdict = self.check_ensures(adapter, env, index, depth + 1);
                adapter.assumptions.truncate(mark);
                match verdict {
                    Verdict::Refuted { .. } => return verdict,
                    Verdict::Inconclusive => unresolved = true,
                    Verdict::Verified => {}
                }
            }
            return if unresolved { Verdict::Inconclusive } else { Verdict::Verified };
        }
        Verdict::Verified
    }

}

fn check(source: &str, name: &str, budget: usize) -> Report {
    let mut eligibility = Eligibility::Unknown;
    let verdict = prove(source, name, budget, &mut eligibility).unwrap_or(Verdict::Inconclusive);
    Report { verdict, eligibility }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FEE: &str = r#"module demo.fee version "0.1.0"
fn quote(x: Int32) -> Result[Int32, String] effects []
    requires x < 2147483647
    ensures result == Ok(x + 1)
{ let amount = 1 + x return Ok(amount) }
"#;

    #[test]
    fn record_layout_is_declared_order_and_rejects_wrong_shapes() {
        let src = include_str!("../../../tests/fixtures/solver_parity/record_quote_wrong.air");
        assert_eq!(replay(src, "quote", &[1, 7]), Some(1));
        assert_eq!(replay(src, "quote", &[0, 7]), None);
        assert!(witness_args(src, "quote", &[7, 1]).is_none());
        assert!(witness_args(src, "quote", &[1, 7, 9]).is_none());
        let nested = src.replace("type Quote = Record { wantsFee: Bool, amount: Int32 }",
                                  "type Amount = Record { raw: Int32 }
 type Quote = Record { wantsFee: Bool, amount: Amount }")
            .replace(".amount", ".amount.raw");
        assert!(verify_air_source(&nested).is_ok());
        assert_eq!(check(&nested, "quote", 50_000),
                   Report { verdict: Verdict::Inconclusive, eligibility: Eligibility::Unknown });
    }

    #[test]
    fn boolean_witnesses_are_checked_and_not_coerced_to_integers() {
        let source = include_str!("../../../tests/fixtures/solver_parity/bool_quote_wrong.air");
        assert!(witness_args(source, "quote", &[2, 7]).is_none());
        assert!(witness_args(source, "quote", &[1]).is_none());
        assert_eq!(witness_json(source, "quote", &[0, 7]).as_deref(), Some("[false,7]"));
        assert_eq!(witness_json(source, "quote", &[1, 7]).as_deref(), Some("[true,7]"));
        assert_eq!(replay(source, "quote", &[1, 7]), Some(1));
        assert_eq!(replay(source, "quote", &[0, 7]), None);
    }

    #[test]
    fn admitted_entry_is_distinct_from_unresolved_entry() {
        let source = r#"module demo.fee version "0.1.0"
fn quote(x: Int32) -> Result[Int32, String] effects []
    requires x < 0 or x + 1 <= 100
    ensures result == Ok(x)
{ return Ok(x) }"#;
        let correct = check(source, "quote", 50_000);
        assert_eq!(correct, Report { verdict: Verdict::Inconclusive, eligibility: Eligibility::Witnessed });
        let wrong = source.replace("{ return Ok(x) }", "{ return Ok(0) }");
        let refuted = check(&wrong, "quote", 50_000);
        assert_eq!(refuted.eligibility, Eligibility::Witnessed);
        let Verdict::Refuted { witness, clause } = refuted.verdict else {
            panic!("the admitted side has a real failed promise");
        };
        assert!(witness[0] < 0);
        assert_eq!(replay(&wrong, "quote", &witness), Some(clause));
    }

    #[test]
    fn condition_caps_cannot_discard_an_unresolved_alternative() {
        let wrong = include_str!("../../../tests/fixtures/solver_parity/fee_split_positive.air");
        for budget in 0..256 {
            let report = check(wrong, "quote", budget);
            assert_ne!(report.eligibility, Eligibility::ProvedEmpty);
            assert_ne!(report.verdict, Verdict::Verified);
        }
        let params = (0..7).map(|i| format!("x{i}: Int32")).collect::<Vec<_>>().join(", ");
        let cond = (0..7).map(|i| format!("x{i} != 0")).collect::<Vec<_>>().join(" and ");
        let source = format!(
            r#"module demo.fee version "0.1.0"
fn quote({params}) -> Result[Int32, String] effects []
    ensures result == Ok(x0)
{{ if {cond} {{ return Ok(x0) }} return Ok(x0) }}"#,
        );
        assert_eq!(check(&source, "quote", 1_000_000),
                   Report { verdict: Verdict::Inconclusive, eligibility: Eligibility::Witnessed });
    }

    #[test]
    fn branch_budget_does_not_turn_an_unresolved_case_into_proof() {
        let source = include_str!("../../../tests/fixtures/solver_parity/fee_sibling_refuted.air");
        for budget in 0..400 {
            assert_ne!(check(source, "quote", budget).verdict, Verdict::Verified);
        }
        let report = check(source, "quote", 50_000);
        assert!(matches!(report.verdict, Verdict::Refuted { clause: 2, .. }));
    }

    #[test]
    fn ordered_conditions_share_budget_and_restore_scope() {
        let source = include_str!("../../../tests/fixtures/solver_parity/guarded_conjunction.air");
        for budget in 0..250 {
            let report = check(source, "quote", budget);
            assert_ne!(report.eligibility, Eligibility::ProvedEmpty);
            assert!(matches!(report.verdict, Verdict::Verified | Verdict::Inconclusive));
        }
        assert_eq!(check(source, "quote", 0).verdict, Verdict::Inconclusive);
        assert_eq!(check(source, "quote", 50_000).verdict, Verdict::Verified);
        let module = parse_module(source).unwrap();
        let entry = Env::from([("x".to_owned(), Value::Int(Term { slot: 1, offset: 0 }))]);
        let expr = &module.functions[0].requires[0];
        for budget in [1, 10, 30, 100, 1_000, 50_000] {
            let mut adapter = Adapter { slots: 1, records: vec![], choices: BTreeMap::new(), assumptions: vec![], budget };
            let result = adapter.condition(expr, &entry, 0);
            assert!(adapter.assumptions.is_empty(), "guard leaked at budget {budget}");
            if budget == 50_000 {
                assert!(!result.unresolved && !result.routes.is_empty());
            }
        }
    }

    #[test]
    fn report_parity_fixtures() {
        macro_rules! fixtures {
            ($($name:literal),+ $(,)?) => {
                [$(($name, include_str!(concat!(
                    "../../../tests/fixtures/solver_parity/", $name, ".air"
                )))),+]
            };
        }
        for (name, source) in fixtures!(
            "early_amount", "guarded_debit", "guarded_fee", "impossible_limit",
            "guarded_conjunction", "early_conjunction", "stopped_conjunction",
            "stopped_disjunction", "ordered_negation",
            "pruned_fee_arm", "fee_sibling_refuted", "fee_sibling_unknown",
            "scoped_fee_fallthrough", "nested_fee_return", "fee_limit_ordered",
            "fee_limit_reversed", "fee_continuation_limit",
            "fee_split_ordered", "fee_split_reversed", "fee_split_zero",
            "fee_split_positive", "fee_split_negation", "promise_ordered",
            "promise_reversed", "promise_second_fee", "promise_second_fee_wrong",
            "promise_first_fee_fault_later", "entry_two_bands", "entry_second_band_wrong",
            "entry_split_both_reject", "entry_later_rejection_fault_first",
            "bool_quote_opt_in", "bool_quote_disabled", "bool_quote_wrong",
            "bool_quote_equality", "record_quote", "record_quote_wrong",
            "record_quote_two_inputs", "record_quote_two_inputs_wrong",
            "enum_match_ordered", "enum_match_fault", "enum_match_wrong",
            "enum_input_echo", "enum_input_quote", "enum_input_quote_wrong", "enum_quote", "enum_quote_wrong", "missing_fee", "unguarded_fee", "unreachable_amount",
        ) {
            let report = check(source, "quote", 50_000);
            let eligibility = match report.eligibility {
                Eligibility::Unknown => "unknown",
                Eligibility::Witnessed => "witnessed",
                Eligibility::ProvedEmpty => "proved_empty",
            };
            let (verdict, clause, witness) = match report.verdict {
                Verdict::Verified => ("Verified", "null".to_owned(), "null".to_owned()),
                Verdict::Inconclusive => ("Inconclusive", "null".to_owned(), "null".to_owned()),
                Verdict::Refuted { clause, witness } => {
                    assert_eq!(replay(source, "quote", &witness), Some(clause));
                    ("Refuted", clause.to_string(), witness_json(source, "quote", &witness).unwrap())
                }
            };
            // These are fixed fixture names; the only payload is scalar test data.
            println!(r#"AIR_PARITY ["{name}","{verdict}","{eligibility}",{clause},{witness}]"#);
        }
    }

    #[test]
    fn wildcard_only_receives_remaining_declared_choices() {
        let source = include_str!("../../../tests/fixtures/solver_parity/enum_match_ordered.air")
            .replace("Economy =>", "_ =>");
        assert_eq!(check(&source, "quote", 50_000).verdict, Verdict::Verified);
        let wrong = source.replace("_ => { let economy = 2 }", "_ => { return Ok(amount) }");
        let Verdict::Refuted { clause, witness } = check(&wrong, "quote", 50_000).verdict else {
            panic!("wrong wildcard fee must refute");
        };
        assert_eq!(witness[0], 2);
        assert_eq!(clause, 2);
        assert_eq!(replay(&wrong, "quote", &witness), Some(clause));
    }

    #[test]
    fn choice_witness_uses_declared_variant_order() {
        let source = include_str!("../../../tests/fixtures/solver_parity/enum_input_quote.air");
        for (slot, tag) in ["Standard", "Express", "Economy"].iter().enumerate() {
            let values = witness_args(source, "quote", &[i32::try_from(slot).unwrap(), 7]).unwrap();
            assert!(matches!(&values[0], RuntimeValue::Variant(actual, args) if actual.as_ref() == *tag && args.is_empty()));
        }
        assert!(witness_args(source, "quote", &[-1, 7]).is_none());
        assert!(witness_args(source, "quote", &[3, 7]).is_none());
    }

    #[test]
    fn choices_require_a_bounded_payload_free_return_union() {
        let source = include_str!("../../../tests/fixtures/solver_parity/enum_quote.air");
        assert_eq!(check(source, "quote", 50_000).verdict, Verdict::Verified);
        let payload = source.replace("Standard, Express", "Standard, Express(Int32)")
            .replace("Ok(Express)", "Ok(Express(amount))");
        assert!(verify_air_source(&payload).is_ok());
        assert_eq!(check(&payload, "quote", 50_000).verdict, Verdict::Inconclusive);
        let wide = source.replace("Standard, Express", "Standard, Express, A, B, C, D, E, F, G");
        assert!(verify_air_source(&wide).is_ok());
        assert_eq!(check(&wide, "quote", 50_000).verdict, Verdict::Inconclusive);
    }

    #[test]
    fn proves_guarded_fee_and_debit() {
        assert_eq!(check(FEE, "quote", 10_000).verdict, Verdict::Verified);
        let debit = FEE.replace("x < 2147483647", "x > (-2147483647 - 1)")
            .replace("x + 1", "x - 1").replace("1 + x", "x - 1");
        assert_eq!(check(&debit, "quote", 10_000).verdict, Verdict::Verified);
    }

    #[test]
    fn unsupported_failed_and_overflowing_cases_are_inconclusive() {
        let unguarded = FEE.replace("requires x < 2147483647", "");
        let unsafe_intermediate = FEE.replace("requires x < 2147483647", "")
            .replace("Ok(x + 1)", "Ok(x)").replace("1 + x", "(x + 1) - 1");
        let unsupported = FEE.replace("1 + x", "x * 1");
        for source in [&unguarded, &unsafe_intermediate, &unsupported] {
            assert_eq!(check(source, "quote", 10_000).verdict, Verdict::Inconclusive, "{source}");
        }
        assert_eq!(check(FEE, "quote", 1).verdict, Verdict::Inconclusive);
        assert_eq!(check(FEE, "missing", 10_000).verdict, Verdict::Inconclusive);
    }
    #[test]
    fn refutes_the_wrong_fee_at_the_actual_clause() {
        let wrong = FEE.replace("1 + x", "x")
            .replace("ensures result == Ok(x + 1)", "ensures true ensures result == Ok(x + 1)");
        let Verdict::Refuted { clause, witness } = check(&wrong, "quote", 10_000).verdict else {
            panic!("expected replayed fee discrepancy");
        };
        assert_eq!(clause, 2);
        assert_eq!(replay(&wrong, "quote", &witness), Some(2));
        assert!(witness[0] < i32::MAX);
        assert_eq!(replay(FEE, "quote", &[i32::MAX]), None); // requires rejected input
        let unguarded = FEE.replace("requires x < 2147483647", "");
        assert_eq!(replay(&unguarded, "quote", &[i32::MAX]), None); // arithmetic stops early
    }

    #[test]
    fn reports_entry_eligibility_in_evaluation_order() {
        let impossible = FEE.replace("x < 2147483647", "x > 2147483647");
        let unreachable = FEE.replace("x < 2147483647", "false requires x + 1 > 0");
        for source in [&impossible, &unreachable] {
            assert_eq!(check(source, "quote", 10_000),
                       Report { verdict: Verdict::Verified, eligibility: Eligibility::ProvedEmpty });
        }
        let possible_fault = FEE.replace("x < 2147483647", "x + 1 > 0 requires false");
        assert_eq!(check(&possible_fault, "quote", 10_000),
                   Report { verdict: Verdict::Inconclusive, eligibility: Eligibility::Unknown });
        assert_eq!(check(FEE, "quote", 10_000).eligibility, Eligibility::Witnessed);
        let unguarded = FEE.replace("requires x < 2147483647", "");
        assert_eq!(check(&unguarded, "quote", 10_000),
                   Report { verdict: Verdict::Inconclusive, eligibility: Eligibility::Witnessed });
    }

}
