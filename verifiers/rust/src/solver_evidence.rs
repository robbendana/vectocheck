//! Test-only arithmetic evidence experiment. Expected obligations and bounds
//! belong to the checker. This module does not derive AIR path coverage.

use std::collections::BTreeMap;

use crate::solver::{check_cycle, solve, Bound, Outcome};

const MAX_OBLIGATIONS: usize = 256;
const MAX_ATOMS: usize = 1024;
const MAX_SLOTS: usize = 32;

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
