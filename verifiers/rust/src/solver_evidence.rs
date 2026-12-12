//! Experimental offline arithmetic proof checking. Expected obligations and bounds
//! belong to the checker and cover only explicitly supported AIR paths.

use std::collections::BTreeMap;

use crate::solver::{check_cycle, solve, Bound, Outcome};

const MAX_OBLIGATIONS: usize = 256;
const MAX_ATOMS: usize = 1024;
const MAX_SLOTS: usize = 32;
const MAX_AIR_BYTES: usize = 16_384;
// 3 routes × 32 promise sites fit below this disjoint range.
const RANGE_SITE_BASE: u32 = 128;
const MAX_RETURN_OPS: usize = 2;
// Each operation has two checks per route, and at most three routes.
const RANGE_SITES_PER_OP: u32 = 6;

// Opaque IDs assigned by the caller; translation and source addressing are
// separate. Atom IDs are local to an obligation, not relaxation positions.
struct Obligation<'a> {
    site: u32,
    slots: usize,
    atoms: &'a [(u32, Bound)],
}

#[derive(Clone, Copy)]
enum Edge {
    Atom(u32),
    Domain { slot: usize, upper: bool },
}

#[derive(Clone)]
struct Evidence {
    site: u32,
    edges: Vec<Edge>,
}

impl Obligation<'_> {
    fn prepare(&self, budget: &mut usize) -> Option<(BTreeMap<u32, usize>, Vec<Bound>)> {
        if self.slots > MAX_SLOTS || self.atoms.len() > MAX_ATOMS {
            return None;
        }
        *budget = budget.checked_sub(1 + self.atoms.len())?;
        let mut ids = BTreeMap::new();
        let mut bounds = Vec::with_capacity(self.atoms.len());
        for &(id, bound) in self.atoms {
            if bound.left > self.slots || bound.right > self.slots
                || ids.insert(id, bounds.len()).is_some()
            {
                return None;
            }
            bounds.push(bound);
        }
        Some((ids, bounds))
    }

    fn produce(&self, budget: &mut usize) -> Option<Evidence> {
        let (_, bounds) = self.prepare(budget)?;
        let Outcome::Contradiction(proof) = solve(self.slots, &bounds, budget) else { return None };
        *budget = budget.checked_sub(proof.len())?;
        let edges = proof.into_iter().map(|index| {
            if let Some(&(id, _)) = self.atoms.get(index) {
                Edge::Atom(id)
            } else {
                let domain = index - self.atoms.len();
                Edge::Domain { slot: domain / 2 + 1, upper: domain % 2 == 0 }
            }
        }).collect();
        Some(Evidence { site: self.site, edges })
    }

    fn check(&self, evidence: &Evidence, budget: &mut usize) -> Option<()> {
        let (ids, bounds) = self.prepare(budget)?;
        if evidence.site != self.site || evidence.edges.is_empty() || evidence.edges.len() > self.slots + 1 {
            return None;
        }
        *budget = budget.checked_sub(evidence.edges.len())?;
        let proof = evidence.edges.iter().map(|edge| match *edge {
            Edge::Atom(id) => ids.get(&id).copied(),
            Edge::Domain { slot, upper } if (1..=self.slots).contains(&slot) =>
                Some(bounds.len() + 2 * (slot - 1) + usize::from(!upper)),
            _ => None,
        }).collect::<Option<Vec<_>>>()?;
        check_cycle(self.slots, &bounds, &proof, budget).then_some(())
    }
}

fn check_transcript(
    expected: &[Obligation<'_>], evidence: &[Evidence], budget: &mut usize,
) -> Option<()> {
    if expected.is_empty() || expected.len() > MAX_OBLIGATIONS || expected.len() != evidence.len() {
        return None;
    }
    *budget = budget.checked_sub(evidence.len())?;
    let mut by_site = BTreeMap::new();
    for hint in evidence {
        if by_site.insert(hint.site, hint).is_some() { return None; }
    }
    for obligation in expected {
        obligation.check(by_site.remove(&obligation.site)?, budget)?;
    }
    by_site.is_empty().then_some(())
}

#[test]
fn checks_reordered_bounds_and_distinct_quote_sites() {
    let upper = Bound { left: 1, right: 0, limit: 8 };
    let lower = Bound { left: 0, right: 1, limit: -9 };
    let edge = Bound { left: 0, right: 1, limit: -(i64::from(i32::MAX) + 1) };
    let a = Obligation { site: 7, slots: 1, atoms: &[(11, upper), (12, lower)] };
    let b = Obligation { site: 8, slots: 1, atoms: &[(29, edge)] };
    let ea = a.produce(&mut 128).unwrap();
    let eb = b.produce(&mut 128).unwrap();
    let reordered = Obligation { atoms: &[(12, lower), (11, upper)], ..a };
    let expected = [reordered, b];
    assert!(check_transcript(&expected, &[eb.clone(), ea.clone()], &mut 128).is_some());
    assert!(check_transcript(&expected, &[ea.clone()], &mut 128).is_none());
    assert!(check_transcript(&expected, &[ea.clone(), ea.clone()], &mut 128).is_none());
    let swapped = Evidence { site: ea.site, edges: eb.edges.clone() };
    assert!(check_transcript(&expected, &[swapped, eb.clone()], &mut 128).is_none());
    let unknown = Evidence { site: 9, edges: eb.edges.clone() };
    assert!(check_transcript(&expected, &[ea.clone(), unknown], &mut 128).is_none());
    assert!(check_transcript(&expected, &[ea, eb], &mut 4).is_none());
}

#[test]
fn rejects_changed_bounds_and_invalid_domain_identity() {
    let lower = Bound { left: 0, right: 1, limit: -(i64::from(i32::MAX) + 1) };
    let original = Obligation { site: 7, slots: 1, atoms: &[(4, lower)] };
    let hint = original.produce(&mut 128).unwrap();
    let exact_max = Bound { limit: lower.limit + 1, ..lower };
    let changed = Obligation { atoms: &[(4, exact_max)], ..original };
    assert!(changed.check(&hint, &mut 128).is_none());
    let wrong_slot = Evidence { site: 7, edges: vec![Edge::Atom(4), Edge::Domain { slot: 0, upper: true }] };
    assert!(original.check(&wrong_slot, &mut 128).is_none());
    let duplicated = Obligation { atoms: &[(4, lower), (4, exact_max)], ..original };
    assert!(duplicated.check(&hint, &mut 128).is_none());
}

// A deliberately small source-owned manifest for a pure Int32 quote
// with at most one numeric branch. It checks implication for admitted inputs; it does not certify
// eligibility, general AIR execution, or the identity of deployed source.
use crate::{parse_module, verify_air_source, Expr, LitVal, Stmt, TypeRef};

#[derive(Clone, Copy)]
struct IntTerm {
    slot: usize,
    offset: i64,
}

impl IntTerm {
    fn le(self, right: Self, strict: bool) -> Bound {
        Bound {
            left: self.slot,
            right: right.slot,
            // At most three Int32 terms contribute to an offset.
            limit: right.offset - self.offset - i64::from(strict),
        }
    }
}

struct AirManifest {
    slots: usize,
    obligations: Vec<(u32, Vec<(u32, Bound)>)>,
}

fn primitive(ty: &TypeRef, name: &str) -> bool {
    ty.name == name && ty.args.is_empty()
}

fn direct_int(expr: &Expr, parameters: &BTreeMap<&str, usize>) -> Option<IntTerm> {
    match expr {
        Expr::Name { ident, .. } => Some(IntTerm { slot: *parameters.get(ident.as_str())?, offset: 0 }),
        Expr::Lit { value: LitVal::Int(value), .. } =>
            Some(IntTerm { slot: 0, offset: i64::from(i32::try_from(*value).ok()?) }),
        _ => None,
    }
}

fn ok_arg<'a>(expr: &'a Expr, parameters: &BTreeMap<&str, usize>) -> Option<&'a Expr> {
    let Expr::Call { callee, args, .. } = expr else { return None };
    let Expr::Name { ident, .. } = callee.as_ref() else { return None };
    let [arg] = args.as_slice() else { return None };
    if ident != "Ok" || parameters.contains_key("Ok") { return None; }
    Some(arg)
}

fn direct_ok(expr: &Expr, parameters: &BTreeMap<&str, usize>) -> Option<IntTerm> {
    direct_int(ok_arg(expr, parameters)?, parameters)
}

#[derive(Clone)]
struct ReturnValue {
    term: IntTerm,
    steps: Vec<IntTerm>,
}

fn checked_return_term(
    arg: &Expr, parameters: &BTreeMap<&str, usize>, remaining: usize,
) -> Option<ReturnValue> {
    if let Some(term) = direct_int(arg, parameters) {
        return Some(ReturnValue { term, steps: Vec::new() });
    }
    let remaining = remaining.checked_sub(1)?;
    let Expr::Binary { op, left, right, .. } = arg else { return None };
    let Expr::Lit { value: LitVal::Int(constant), .. } = right.as_ref() else { return None };
    let constant = i64::from(i32::try_from(*constant).ok()?);
    let delta = match *op {
        "+" => constant,
        "-" => -constant,
        _ => return None,
    };
    let mut value = checked_return_term(left, parameters, remaining)?;
    value.term.offset += delta;
    // Preserve the actual intermediate, even if a later operation undoes it.
    value.steps.push(value.term);
    Some(value)
}

fn comparison(
    expr: &Expr, parameters: &BTreeMap<&str, usize>, result: Option<IntTerm>,
) -> Option<Vec<Bound>> {
    let Expr::Binary { op, left, right, .. } = expr else { return None };
    let returned = |e: &Expr| -> Option<IntTerm> {
        if matches!(e, Expr::Name { ident, .. } if ident == "result") {
            result
        } else {
            direct_ok(e, parameters)
        }
    };
    let (a, b) = if let (Some(a), Some(b)) =
        (direct_int(left, parameters), direct_int(right, parameters))
    {
        (a, b)
    } else if result.is_some() && *op == "==" {
        // Wrapped Result operands may only be compared to each other.
        (returned(left)?, returned(right)?)
    } else {
        return None;
    };
    Some(match *op {
        "<" => vec![a.le(b, true)],
        "<=" => vec![a.le(b, false)],
        ">" => vec![b.le(a, true)],
        ">=" => vec![b.le(a, false)],
        "==" => vec![a.le(b, false), b.le(a, false)],
        _ => return None,
    })
}

fn complement(bound: Bound) -> Bound {
    Bound { left: bound.right, right: bound.left, limit: -bound.limit - 1 }
}

fn only_return(body: &[Stmt], parameters: &BTreeMap<&str, usize>) -> Option<ReturnValue> {
    let [Stmt::Return { value, .. }] = body else { return None };
    checked_return_term(ok_arg(value, parameters)?, parameters, MAX_RETURN_OPS)
}

// Route zero takes the branch. For an equality, the fallback is split into
// strictly less and strictly greater, with the same body for both. The
// manifest never accepts route conditions from the proof producer.
fn return_routes(
    body: &[Stmt], parameters: &BTreeMap<&str, usize>,
) -> Option<Vec<(Vec<Bound>, ReturnValue)>> {
    let (cond, yes, no) = match body {
        [Stmt::Return { .. }] => return Some(vec![(Vec::new(), only_return(body, parameters)?)]),
        [Stmt::If { cond, then, orelse: Some(other), .. }] =>
            (cond, then.stmts.as_slice(), other.stmts.as_slice()),
        [Stmt::If { cond, then, orelse: None, .. }, tail @ Stmt::Return { .. }] =>
            (cond, then.stmts.as_slice(), std::slice::from_ref(tail)),
        _ => return None,
    };
    let checks = comparison(cond, parameters, None)?;
    let yes = only_return(yes, parameters)?;
    let no = only_return(no, parameters)?;
    Some(match checks.as_slice() {
        [guard] => vec![(vec![*guard], yes), (vec![complement(*guard)], no)],
        [le, ge] => vec![
            (vec![*le, *ge], yes),
            (vec![complement(*ge)], no.clone()),
            (vec![complement(*le)], no),
        ],
        _ => return None,
    })
}

impl AirManifest {
    fn derive(source: &str, function: &str) -> Option<Self> {
        if source.len() > MAX_AIR_BYTES { return None; }
        verify_air_source(source).ok()?;
        let module = parse_module(source).ok()?;
        let [decl] = module.functions.as_slice() else { return None };
        if decl.name != function || decl.name == "Ok" || !module.caps.is_empty()
            || !module.types.is_empty() || !module.consts.is_empty() || !decl.effects.is_empty()
            || decl.params.len() > 16 || decl.requires.len() > 16
            || decl.ensures.is_empty() || decl.ensures.len() > 16
            || decl.ret.name != "Result"
        {
            return None;
        }
        let [ok, err] = decl.ret.args.as_slice() else { return None };
        if !primitive(ok, "Int32") || !primitive(err, "String") { return None; }
        let mut parameters = BTreeMap::new();
        for (i, param) in decl.params.iter().enumerate() {
            if !primitive(&param.ty, "Int32") || param.name == "result"
                || parameters.insert(param.name.as_str(), i + 1).is_some()
            {
                return None;
            }
        }
        let routes = return_routes(&decl.body.stmts, &parameters)?;
        let mut assumptions = Vec::new();
        for (i, clause) in decl.requires.iter().enumerate() {
            for (role, bound) in comparison(clause, &parameters, None)?.into_iter().enumerate() {
                // Contract side, clause ordinal, bound role: no source line
                // numbers or search-array positions are trusted.
                assumptions.push((u32::try_from(2 * i + role).ok()?, bound));
            }
        }
        let mut obligations = Vec::new();
        for (route, (guards, result)) in routes.into_iter().enumerate() {
            let route = u32::try_from(route).ok()?;
            let mut route_atoms = assumptions.clone();
            for (side, guard) in guards.into_iter().enumerate() {
                route_atoms.push((64 + 2 * route + u32::try_from(side).ok()?, guard));
            }
            for (step, term) in result.steps.iter().copied().enumerate() {
                // These obligations depend on entry and route conditions only,
                // never on the promised result or on any assumed safe arithmetic.
                let min = IntTerm { slot: 0, offset: i64::from(i32::MIN) };
                let max = IntTerm { slot: 0, offset: i64::from(i32::MAX) };
                for (side, bound) in [min.le(term, false), term.le(max, false)]
                    .into_iter().enumerate()
                {
                    let id = RANGE_SITES_PER_OP * u32::try_from(step).ok()?
                        + 2 * route + u32::try_from(side).ok()?;
                    let mut atoms = route_atoms.clone();
                    atoms.push((96 + id, complement(bound)));
                    obligations.push((RANGE_SITE_BASE + id, atoms));
                }
            }
            for (i, clause) in decl.ensures.iter().enumerate() {
                for (role, bound) in comparison(clause, &parameters, Some(result.term))?.into_iter().enumerate() {
                    let local_site = u32::try_from(2 * i + role).ok()?;
                    let mut atoms = route_atoms.clone();
                    // Even a contradictory route needs arithmetic evidence.
                    atoms.push((32 + local_site, complement(bound)));
                    obligations.push((32 * route + local_site, atoms));
                }
            }
        }
        Some(Self { slots: parameters.len(), obligations })
    }

    fn view(&self) -> impl Iterator<Item = Obligation<'_>> {
        self.obligations.iter().map(|(site, atoms)| Obligation {
            site: *site, slots: self.slots, atoms,
        })
    }

    fn produce(&self, budget: &mut usize) -> Option<Vec<Evidence>> {
        self.view().map(|obligation| obligation.produce(budget)).collect()
    }
}

fn check_air_implication(
    source: &str, function: &str, hints: &[Evidence], budget: &mut usize,
) -> Option<()> {
    let manifest = AirManifest::derive(source, function)?;
    let expected = manifest.view().collect::<Vec<_>>();
    check_transcript(&expected, hints, budget)
}

#[cfg(test)]
const SIMPLE_AIR: &str = r#"
module demo.quote version "0.1.0"
fn quote(amount: Int32) -> Result[Int32, String] effects []
  requires amount >= 0 requires amount <= 100
  ensures result == Ok(amount) ensures amount <= 100
{ return Ok(amount) }
"#;

#[test]
fn derives_each_same_line_promise_and_equality_half_from_air() {
    let manifest = AirManifest::derive(SIMPLE_AIR, "quote").unwrap();
    let hints = manifest.produce(&mut 4096).unwrap();
    assert_eq!(hints.iter().map(|hint| hint.site).collect::<Vec<_>>(), vec![0, 1, 2]);
    assert!(check_air_implication(SIMPLE_AIR, "quote", &hints, &mut 4096).is_some());
    assert!(check_air_implication(SIMPLE_AIR, "quote", &hints[..2], &mut 4096).is_none());
    let changed = SIMPLE_AIR.replace("ensures amount <= 100", "ensures amount <= 99");
    assert!(check_air_implication(&changed, "quote", &hints, &mut 4096).is_none());
    let changed = SIMPLE_AIR.replace("return Ok(amount)", "return Ok(0)");
    assert!(check_air_implication(&changed, "quote", &hints, &mut 4096).is_none());
    let unknown = SIMPLE_AIR.replace("return Ok(amount)", "return Ok(((amount + 1) + 1) + 1)");
    assert!(AirManifest::derive(&unknown, "quote").is_none());
}

#[test]
fn concrete_quote_confirms_the_changed_promise_can_fail() {
    use crate::runtime::{Bindings, Engine, Value, DEFAULT_FUEL};
    use std::rc::Rc;
    for promise in [100, 99] {
        let source = SIMPLE_AIR.replace("ensures amount <= 100", &format!("ensures amount <= {promise}"));
        let engine = Rc::new(Engine::load(&source).unwrap());
        let mut runner = engine.with_bindings(Bindings::new(), DEFAULT_FUEL).unwrap();
        let result = runner.call("quote", vec![Value::Int(100)]);
        if promise == 100 {
            assert!(matches!(result.as_variant(), Some(("Ok", [Value::Int(100)]))));
            assert_eq!(runner.root_false_postcondition(), None);
        } else {
            assert_eq!(runner.root_false_postcondition(), Some(2));
        }
    }
}

#[cfg(test)]
const TWO_RETURN_AIR: &str = r#"
module demo.quote version "0.1.0"
fn quote(amount: Int32) -> Result[Int32, String] effects []
  requires amount >= 0 requires amount <= 100
  ensures result == Ok(amount) ensures amount <= 100
{ if amount <= 0 { return Ok(0) } return Ok(amount) }
"#;

#[test]
fn evidence_covers_both_same_line_returns() {
    let manifest = AirManifest::derive(TWO_RETURN_AIR, "quote").unwrap();
    let hints = manifest.produce(&mut 8192).unwrap();
    assert_eq!(hints.iter().map(|hint| hint.site).collect::<Vec<_>>(), vec![0, 1, 2, 32, 33, 34]);
    assert!(check_air_implication(TWO_RETURN_AIR, "quote", &hints, &mut 8192).is_some());
    assert!(check_air_implication(TWO_RETURN_AIR, "quote", &hints[..3], &mut 8192).is_none());
    let mut swapped = hints.clone();
    for hint in &mut swapped {
        hint.site ^= 32;
    }
    assert!(check_air_implication(TWO_RETURN_AIR, "quote", &swapped, &mut 8192).is_none());
    let explicit = TWO_RETURN_AIR.replace("} return Ok(amount)", "} else { return Ok(amount) }");
    assert!(check_air_implication(&explicit, "quote", &hints, &mut 8192).is_some());
}

#[test]
fn detects_swapped_returns_at_positive_amount() {
    use crate::runtime::{Bindings, Engine, Value, DEFAULT_FUEL};
    use std::rc::Rc;
    let hints = AirManifest::derive(TWO_RETURN_AIR, "quote").unwrap().produce(&mut 8192).unwrap();
    let swapped_body = TWO_RETURN_AIR.replace("return Ok(0) } return Ok(amount)", "return Ok(amount) } return Ok(0)");
    assert!(check_air_implication(&swapped_body, "quote", &hints, &mut 8192).is_none());
    let engine = Rc::new(Engine::load(&swapped_body).unwrap());
    let mut runner = engine.with_bindings(Bindings::new(), DEFAULT_FUEL).unwrap();
    runner.call("quote", vec![Value::Int(1)]);
    assert_eq!(runner.root_false_postcondition(), Some(1));
}

// An offline proof artifact owns the exact bytes and entry name. Its contents
// are untrusted until checked against the candidate independently. There is
// no wire format, signature, or claim of applicability to a live policy.
const SNAPSHOT_FORMAT: u8 = 1;
const MAX_ENTRY_BYTES: usize = 256;

#[derive(Clone)]
struct AirProofArtifact {
    format: u8,
    source: Box<str>,
    entry: Box<str>,
    hints: Vec<Evidence>,
}

#[derive(Debug, PartialEq, Eq)]
enum SnapshotError {
    UnsupportedFormat,
    SizeOrBudget,
    SourceMismatch,
    EntryMismatch,
    UnprovedImplication,
}

#[derive(Debug, PartialEq, Eq)]
struct CheckedAirSnapshot<'a> {
    source: &'a str,
    entry: &'a str,
}

impl AirProofArtifact {
    fn produce(source: &str, entry: &str, budget: &mut usize) -> Option<Self> {
        if entry.len() > MAX_ENTRY_BYTES || source.len() > MAX_AIR_BYTES { return None; }
        *budget = budget.checked_sub(source.len() + entry.len())?;
        let hints = AirManifest::derive(source, entry)?.produce(budget)?;
        Some(Self { format: SNAPSHOT_FORMAT, source: source.into(), entry: entry.into(), hints })
    }

    fn check<'a>(
        &'a self, candidate_source: &str, candidate_entry: &str, budget: &mut usize,
    ) -> Result<CheckedAirSnapshot<'a>, SnapshotError> {
        if self.format != SNAPSHOT_FORMAT {
            return Err(SnapshotError::UnsupportedFormat);
        }
        if self.source.len() > MAX_AIR_BYTES || candidate_source.len() > MAX_AIR_BYTES
            || self.entry.len() > MAX_ENTRY_BYTES || candidate_entry.len() > MAX_ENTRY_BYTES
        {
            return Err(SnapshotError::SizeOrBudget);
        }
        *budget = budget.checked_sub(self.source.len() + self.entry.len())
            .ok_or(SnapshotError::SizeOrBudget)?;
        if self.source.as_bytes() != candidate_source.as_bytes() {
            return Err(SnapshotError::SourceMismatch);
        }
        if self.entry.as_bytes() != candidate_entry.as_bytes() {
            return Err(SnapshotError::EntryMismatch);
        }
        check_air_implication(&self.source, &self.entry, &self.hints, budget)
            .ok_or(SnapshotError::UnprovedImplication)?;
        // The offline caller can consume this same immutable snapshot rather
        // than loading whatever happens to be at a candidate path later.
        Ok(CheckedAirSnapshot { source: &self.source, entry: &self.entry })
    }
}

// Bound the public API independently of the internal test harness.
const OFFLINE_PROOF_BUDGET: usize = 1_000_000;

/// An in-memory proof for the experimental offline Int32 return subset.
///
/// This concerns the declared ensures clauses on inputs admitted by the
/// requires clauses. It does not prove that an admitted input exists, check
/// intent outside the source, or authorize a policy for live use.
pub struct Int32ReturnProof(AirProofArtifact);

/// The exact bytes and entry point whose implication was checked.
pub struct CheckedInt32Return<'a>(CheckedAirSnapshot<'a>);

impl Int32ReturnProof {
    /// Try to construct evidence for a pure, single-function AIR program.
    ///
    /// The supported subset uses Int32 arguments, direct comparisons, at most
    /// one numeric branch, and direct Ok returns or two bounded arithmetic
    /// steps per return. None means no proof was constructed; it does not
    /// distinguish an unsupported rule from a false claim or a work limit.
    pub fn try_prove(source: &str, entry: &str) -> Option<Self> {
        let mut budget = OFFLINE_PROOF_BUDGET;
        AirProofArtifact::produce(source, entry, &mut budget).map(Self)
    }

    /// Construct evidence and additionally prove + replay a non-vacuous Ok input.
    ///
    /// Rejects policies whose `requires` clauses are contradictory (`VERIFIED_VACUOUS`)
    /// or where no admitted input replays cleanly to `Ok(...)`.
    pub fn try_prove_non_vacuous(source: &str, entry: &str) -> Option<Self> {
        let proof = Self::try_prove(source, entry)?;
        let report = crate::solver_air::verify_policy(source, entry, OFFLINE_PROOF_BUDGET);
        if report.verdict == crate::solver_air::PolicyVerdict::Verified && report.activation_eligible {
            Some(proof)
        } else {
            None
        }
    }

    /// Independently check the evidence against the exact candidate.
    ///
    /// A successful result borrows the proof's immutable source and entry,
    /// not the caller's candidate or a filesystem path.
    pub fn check<'a>(&'a self, source: &str, entry: &str) -> Option<CheckedInt32Return<'a>> {
        let mut budget = OFFLINE_PROOF_BUDGET;
        self.0.check(source, entry, &mut budget)
            .ok().map(CheckedInt32Return)
    }
}

impl CheckedInt32Return<'_> {
    /// The byte-exact checked AIR source, suitable for offline interpretation.
    pub fn source(&self) -> &str { self.0.source }

    /// The entry name checked in this source.
    pub fn entry(&self) -> &str { self.0.entry }
}

#[test]
fn checked_snapshot_transfers_exact_source_and_entry_to_interpreter() {
    use crate::runtime::{Bindings, Engine, Value, DEFAULT_FUEL};
    use std::rc::Rc;
    let mut candidate = TWO_RETURN_AIR.to_owned();
    let artifact = AirProofArtifact::produce(&candidate, "quote", &mut 8192).unwrap();
    let checked = artifact.check(&candidate, "quote", &mut 8192).unwrap();
    // A later edit to the caller's copy does not alter what was checked.
    candidate = candidate.replace("return Ok(amount)", "return Ok(0)");
    assert_eq!(artifact.check(&candidate, "quote", &mut 8192), Err(SnapshotError::SourceMismatch));
    let engine = Rc::new(Engine::load(checked.source).unwrap());
    let mut interpreter = engine.with_bindings(Bindings::new(), DEFAULT_FUEL).unwrap();
    assert!(matches!(interpreter.call(checked.entry, vec![Value::Int(7)]).as_variant(),
        Some(("Ok", [Value::Int(7)]))));
    assert_eq!(interpreter.root_false_postcondition(), None);
}

#[test]
fn source_matching_and_evidence_validation_are_separate_requirements() {
    let artifact = AirProofArtifact::produce(TWO_RETURN_AIR, "quote", &mut 8192).unwrap();
    let whitespace = format!("{TWO_RETURN_AIR}\n");
    assert!(check_air_implication(&whitespace, "quote", &artifact.hints, &mut 8192).is_some());
    assert_eq!(artifact.check(&whitespace, "quote", &mut 8192), Err(SnapshotError::SourceMismatch));
    assert_eq!(artifact.check(TWO_RETURN_AIR, "fee", &mut 8192), Err(SnapshotError::EntryMismatch));
    assert_eq!(artifact.check(TWO_RETURN_AIR, "quote", &mut 0), Err(SnapshotError::SizeOrBudget));
    let different_format = AirProofArtifact { format: 2, ..artifact.clone() };
    assert_eq!(different_format.check(TWO_RETURN_AIR, "quote", &mut 8192), Err(SnapshotError::UnsupportedFormat));
    let mut incomplete = artifact.clone();
    incomplete.hints.pop();
    assert_eq!(incomplete.check(TWO_RETURN_AIR, "quote", &mut 8192), Err(SnapshotError::UnprovedImplication));
    let different_rule = TWO_RETURN_AIR.replace("ensures amount <= 100", "ensures amount <= 99");
    let relabeled = AirProofArtifact { source: different_rule.clone().into(), ..artifact };
    assert_eq!(relabeled.check(&different_rule, "quote", &mut 8192), Err(SnapshotError::UnprovedImplication));
}

#[cfg(test)]
const BOUNDED_QUOTE: &str = r#"
module demo.quote version "0.1.0"
fn quote(amount: Int32) -> Result[Int32, String] effects []
  ensures amount <= 2147483647
{ if amount < 2147483647 { return Ok(amount + 1) } return Ok(amount - 1) }
"#;

#[test]
fn every_computed_return_requires_both_range_sides() {
    let proof = AirProofArtifact::produce(BOUNDED_QUOTE, "quote", &mut 8192).unwrap();
    assert_eq!(proof.hints.iter().map(|hint| hint.site).collect::<Vec<_>>(),
        vec![RANGE_SITE_BASE, RANGE_SITE_BASE + 1, 0, RANGE_SITE_BASE + 2, RANGE_SITE_BASE + 3, 32]);
    assert!(proof.check(BOUNDED_QUOTE, "quote", &mut 8192).is_ok());
    for site in RANGE_SITE_BASE..RANGE_SITE_BASE + 4 {
        let mut missing = proof.clone();
        missing.hints.retain(|hint| hint.site != site);
        assert_eq!(missing.check(BOUNDED_QUOTE, "quote", &mut 8192),
            Err(SnapshotError::UnprovedImplication));
    }
}

#[test]
fn refuses_an_unguarded_fee_outside_int32_even_if_promise_holds() {
    use crate::runtime::{Bindings, Engine, Value, DEFAULT_FUEL};
    use std::rc::Rc;
    for (operator, edge) in [("+", i32::MAX), ("-", i32::MIN)] {
        let without_guard = BOUNDED_QUOTE.replace(
            "if amount < 2147483647 { return Ok(amount + 1) } return Ok(amount - 1)",
            &format!("return Ok(amount {operator} 1)"),
        );
        assert!(AirManifest::derive(&without_guard, "quote").is_some());
        assert!(AirProofArtifact::produce(&without_guard, "quote", &mut 8192).is_none());
        let engine = Rc::new(Engine::load(&without_guard).unwrap());
        let mut runner = engine.with_bindings(Bindings::new(), DEFAULT_FUEL).unwrap();
        let actual = runner.call("quote", vec![Value::Int(i64::from(edge))]);
        assert!(matches!(actual.as_variant(), Some(("Err", _))));
        assert_eq!(runner.root_false_postcondition(), None);
    }
}

#[test]
fn interpreter_agrees_at_endpoints_on_checked_quote() {
    use crate::runtime::{Bindings, Engine, Value, DEFAULT_FUEL};
    use std::rc::Rc;
    let proof = AirProofArtifact::produce(BOUNDED_QUOTE, "quote", &mut 8192).unwrap();
    let checked = proof.check(BOUNDED_QUOTE, "quote", &mut 8192).unwrap();
    let engine = Rc::new(Engine::load(checked.source).unwrap());
    for (amount, expected) in [(i32::MIN, i32::MIN + 1), (i32::MAX - 1, i32::MAX),
                              (i32::MAX, i32::MAX - 1)] {
        let mut runner = engine.with_bindings(Bindings::new(), DEFAULT_FUEL).unwrap();
        let actual = runner.call(checked.entry, vec![Value::Int(i64::from(amount))]);
        assert!(matches!(actual.as_variant(), Some(("Ok", [Value::Int(n)])) if *n == i64::from(expected)));
        assert_eq!(runner.root_false_postcondition(), None);
    }
}

#[test]
fn range_evidence_does_not_replace_proof_of_the_fee() {
    let quote = SIMPLE_AIR
        .replace("requires amount >= 0 requires amount <= 100", "requires amount == 10")
        .replace("ensures result == Ok(amount)", "ensures result == Ok(11)")
        .replace("return Ok(amount)", "return Ok(amount + 1)");
    let proof = AirProofArtifact::produce(&quote, "quote", &mut 8192).unwrap();
    assert!(proof.check(&quote, "quote", &mut 8192).is_ok());
    let wrong_fee = quote.replace("amount + 1", "amount + 2");
    let manifest = AirManifest::derive(&wrong_fee, "quote").unwrap();
    for range_check in manifest.view().filter(|obligation| obligation.site >= RANGE_SITE_BASE) {
        assert!(range_check.produce(&mut 8192).is_some());
    }
    assert!(manifest.produce(&mut 8192).is_none());
}

#[cfg(test)]
const EQUALITY_QUOTE: &str = r#"
module demo.quote version "0.1.0"
fn quote(amount: Int32) -> Result[Int32, String] effects []
  requires amount >= 0 requires amount <= 200
  ensures result == Ok(amount)
{ if amount == 100 { return Ok(100) } else { return Ok(amount + 0) } }
"#;

#[test]
fn equality_guard_proves_both_sides_of_one_fallback() {
    use crate::runtime::{Bindings, Engine, Value, DEFAULT_FUEL};
    use std::rc::Rc;
    let proof = AirProofArtifact::produce(EQUALITY_QUOTE, "quote", &mut 16384).unwrap();
    assert_eq!(
        proof.hints.iter().map(|hint| hint.site).collect::<Vec<_>>(),
        vec![0, 1, 130, 131, 32, 33, 132, 133, 64, 65],
    );
    let checked = proof.check(EQUALITY_QUOTE, "quote", &mut 16384).unwrap();
    let engine = Rc::new(Engine::load(checked.source).unwrap());
    for amount in [99, 100, 101] {
        let mut runner = engine.with_bindings(Bindings::new(), DEFAULT_FUEL).unwrap();
        let actual = runner.call(checked.entry, vec![Value::Int(amount)]);
        assert!(matches!(actual.as_variant(), Some(("Ok", [Value::Int(n)])) if *n == amount));
        assert_eq!(runner.root_false_postcondition(), None);
    }
    for removed in [[0, 1], [32, 33], [64, 65]] {
        let mut incomplete = proof.clone();
        incomplete.hints.retain(|hint| !removed.contains(&hint.site));
        assert_eq!(incomplete.check(EQUALITY_QUOTE, "quote", &mut 16384),
            Err(SnapshotError::UnprovedImplication));
    }
    let shifted = EQUALITY_QUOTE.replace("amount == 100", "amount == 99");
    assert!(AirProofArtifact::produce(&shifted, "quote", &mut 16384).is_none());

    // Inspect the independently generated guard bounds. Both halves of
    // equality are needed, and each false bound excludes exactly 100.
    let manifest = AirManifest::derive(EQUALITY_QUOTE, "quote").unwrap();
    let routes = [0, 32, 64].map(|site| {
        manifest.view().find(|obligation| obligation.site == site).unwrap().atoms
            .iter().filter(|(id, _)| (64..96).contains(id))
            .map(|(id, bound)| (*id, bound.left, bound.right, bound.limit))
            .collect::<Vec<_>>()
    });
    assert_eq!(routes, [
        vec![(64, 1, 0, 100), (65, 0, 1, -100)],
        vec![(66, 1, 0, 99)],
        vec![(68, 0, 1, -101)],
    ]);
}

#[test]
fn equality_at_int32_max_still_checks_impossible_greater_route() {
    let quote = EQUALITY_QUOTE
        .replace("requires amount >= 0 requires amount <= 200", "")
        .replace("ensures result == Ok(amount)", "ensures amount <= 2147483647")
        .replace("amount == 100 { return Ok(100) } else { return Ok(amount + 0) }",
                 "amount == 2147483647 { return Ok(amount) } return Ok(amount + 1)");
    let proof = AirProofArtifact::produce(&quote, "quote", &mut 16384).unwrap();
    assert!(proof.check(&quote, "quote", &mut 16384).is_ok());
    let mut missing = proof.clone();
    missing.hints.retain(|hint| hint.site != RANGE_SITE_BASE + 5);
    assert_eq!(missing.check(&quote, "quote", &mut 16384),
        Err(SnapshotError::UnprovedImplication));
}

#[test]
fn checks_every_arithmetic_step_even_when_final_value_is_unchanged() {
    use crate::runtime::{Bindings, Engine, Value, DEFAULT_FUEL};
    use std::rc::Rc;
    for (ops, requirement, last_safe, adjacent) in [
        ("(amount + 1) - 1", "requires amount < 2147483647", i32::MAX - 1, i32::MAX),
        ("(amount - 1) + 1", "requires amount >= 0", 0, i32::MIN),
    ] {
        let quote = SIMPLE_AIR.replace("requires amount >= 0 requires amount <= 100", requirement)
            .replace(" ensures amount <= 100", "")
            .replace("return Ok(amount)", &format!("return Ok({ops})"));
        let proof = AirProofArtifact::produce(&quote, "quote", &mut 8192).unwrap();
        let checked = proof.check(&quote, "quote", &mut 8192).unwrap();
        let sites = proof.hints.iter().map(|hint| hint.site).collect::<Vec<_>>();
        assert_eq!(sites, vec![128, 129, 134, 135, 0, 1]);
        for site in &sites[..4] {
            let mut missing = proof.clone();
            missing.hints.retain(|hint| hint.site != *site);
            assert_eq!(missing.check(&quote, "quote", &mut 8192),
                Err(SnapshotError::UnprovedImplication));
        }
        let unguarded = quote.replace(requirement, "");
        let manifest = AirManifest::derive(&unguarded, "quote").unwrap();
        for rest in manifest.view().filter(|o| ![128, 129].contains(&o.site)) {
            assert!(rest.produce(&mut 8192).is_some());
        }
        assert!(manifest.produce(&mut 8192).is_none());
        for (source, amount, expect_ok) in [(checked.source, last_safe, true),
                                            (unguarded.as_str(), adjacent, false)] {
            let engine = Rc::new(Engine::load(source).unwrap());
            let mut runner = engine.with_bindings(Bindings::new(), DEFAULT_FUEL).unwrap();
            let actual = runner.call("quote", vec![Value::Int(i64::from(amount))]);
            if expect_ok {
                assert!(matches!(actual.as_variant(), Some(("Ok", [Value::Int(n)]))
                    if *n == i64::from(amount)));
            } else {
                assert!(matches!(actual.as_variant(), Some(("Err", _))));
            }
            assert_eq!(runner.root_false_postcondition(), None);
        }
    }
}

#[test]
fn right_nested_arithmetic_stays_outside_the_supported_return_subset() {
    let quote = SIMPLE_AIR.replace("return Ok(amount)", "return Ok(amount + (2 - 1))");
    assert!(verify_air_source(&quote).is_ok());
    assert!(AirManifest::derive(&quote, "quote").is_none());
}
