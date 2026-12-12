//! Experimental offline Int32 difference-constraints kernel.
//! AIR translation, proof format and interpreter replay are separate layers.

#[derive(Clone, Copy, Debug)]
pub(crate) struct Bound {
    /// Slot zero denotes the fixed constant zero. Other slots are Int32.
    pub left: usize,
    pub right: usize,
    /// left - right <= limit.
    pub limit: i64,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    Feasible(Vec<i32>),
    Contradiction(Vec<usize>),
    Inconclusive,
}

const MAX_SLOTS: usize = 4_096;
const MAX_BOUNDS: usize = 32_768;

fn spend(budget: &mut usize, count: usize) -> bool {
    match budget.checked_sub(count) {
        Some(remaining) => {
            *budget = remaining;
            true
        }
        None => false,
    }
}

fn domain_bound(slot: usize, upper: bool) -> Bound {
    if upper {
        Bound { left: slot, right: 0, limit: i64::from(i32::MAX) }
    } else {
        Bound { left: 0, right: slot, limit: -i64::from(i32::MIN) }
    }
}

// Edges point from right to left. Proof indices are in predecessor order;
// following each edge backwards must return to the starting vertex. The
// checker reads the original constraints and implicit domain, never distances
// or predecessor metadata from the search.
pub(crate) fn check_cycle(
    slots: usize, constraints: &[Bound], proof: &[usize], budget: &mut usize,
) -> bool {
    if slots > MAX_SLOTS || constraints.len() > MAX_BOUNDS || proof.is_empty()
        || proof.len() > slots + 1 || !spend(budget, proof.len())
    {
        return false;
    }
    let mut start = None;
    let mut previous_right = None;
    let mut sum = 0_i128;
    for &index in proof {
        let bound = if let Some(bound) = constraints.get(index) {
            *bound
        } else {
            let domain_index = index - constraints.len();
            if domain_index >= 2 * slots {
                return false;
            }
            domain_bound(domain_index / 2 + 1, domain_index % 2 == 0)
        };
        if bound.left > slots || bound.right > slots
            || previous_right.is_some_and(|right| right != bound.left)
        {
            return false;
        }
        start.get_or_insert(bound.left);
        previous_right = Some(bound.right);
        sum += i128::from(bound.limit);
    }
    start == previous_right && sum < 0
}

fn extract_cycle(
    bounds: &[Bound], predecessors: &[Option<usize>], mut vertex: usize, budget: &mut usize,
) -> Option<Vec<usize>> {
    let edge = |v: usize| -> Option<(usize, usize)> {
        let index = *predecessors.get(v)?.as_ref()?;
        let bound = bounds.get(index)?;
        (bound.left == v).then_some((index, bound.right))
    };
    for _ in 0..predecessors.len() {
        if !spend(budget, 1) { return None; }
        vertex = edge(vertex)?.1;
    }
    let start = vertex;
    let mut proof = Vec::new();
    for _ in 0..predecessors.len() {
        if !spend(budget, 1) { return None; }
        let (index, next) = edge(vertex)?;
        proof.push(index);
        vertex = next;
        if vertex == start {
            return Some(proof);
        }
    }
    None
}

pub(crate) fn solve(slots: usize, constraints: &[Bound], budget: &mut usize) -> Outcome {
    if slots > MAX_SLOTS || constraints.len() > MAX_BOUNDS {
        return Outcome::Inconclusive;
    }
    let nodes = slots + 1;
    if !spend(budget, nodes + constraints.len())
        || constraints.iter().any(|b| b.left >= nodes || b.right >= nodes)
    {
        return Outcome::Inconclusive;
    }
    let mut bounds = Vec::with_capacity(constraints.len() + 2 * slots);
    bounds.extend_from_slice(constraints);
    for slot in 1..nodes {
        if !spend(budget, 2) {
            return Outcome::Inconclusive;
        }
        bounds.push(domain_bound(slot, true));
        bounds.push(domain_bound(slot, false));
    }
    // Zero initialization is equivalent to a synthetic origin connected to
    // every vertex. i128 keeps edge sums exact for all allowed work sizes.
    let mut potential = vec![0_i128; nodes];
    let mut predecessors = vec![None; nodes];
    for iteration in 0..nodes {
        let mut last = None;
        for (index, b) in bounds.iter().enumerate() {
            if !spend(budget, 1) {
                return Outcome::Inconclusive;
            }
            let candidate = potential[b.right] + i128::from(b.limit);
            if candidate < potential[b.left] {
                potential[b.left] = candidate;
                predecessors[b.left] = Some(index);
                last = Some(b.left);
            }
        }
        let Some(last) = last else {
            if !spend(budget, nodes) {
                return Outcome::Inconclusive;
            }
            let anchor = potential[0];
            return match potential[1..].iter().map(|p| i32::try_from(*p - anchor)).collect() {
                Ok(values) => Outcome::Feasible(values),
                Err(_) => Outcome::Inconclusive,
            };
        };
        if iteration + 1 == nodes {
            return match extract_cycle(&bounds, &predecessors, last, budget) {
                Some(proof) if check_cycle(slots, constraints, &proof, budget) =>
                    Outcome::Contradiction(proof),
                _ => Outcome::Inconclusive,
            };
        }
    }
    Outcome::Inconclusive
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b(left: usize, right: usize, limit: i64) -> Bound {
        Bound { left, right, limit }
    }

    #[test]
    fn int32_endpoints_and_wide_limits() {
        let lo = i64::from(i32::MIN);
        let hi = i64::from(i32::MAX);
        assert_eq!(solve(1, &[b(1, 0, lo)], &mut 100), Outcome::Feasible(vec![i32::MIN]));
        assert_eq!(solve(1, &[b(0, 1, -hi)], &mut 100), Outcome::Feasible(vec![i32::MAX]));
        assert!(matches!(solve(1, &[b(0, 1, -hi - 1)], &mut 100), Outcome::Contradiction(_)));
        assert!(matches!(solve(1, &[b(1, 0, lo - 1)], &mut 100), Outcome::Contradiction(_)));
        assert!(matches!(solve(2, &[b(1, 2, i64::MIN)], &mut 100), Outcome::Contradiction(_)));
        assert_eq!(solve(0, &[], &mut 100), Outcome::Feasible(vec![]));
    }

    #[test]
    fn checker_rejects_empty_open_nonnegative_and_unavailable_edges() {
        let bounds = [b(1, 0, 8), b(0, 1, -9), b(0, 2, -9), b(0, 1, -8)];
        assert!(check_cycle(2, &bounds, &[0, 1], &mut 10));
        assert!(check_cycle(2, &bounds, &[1, 0], &mut 10));
        for invalid in [&[][..], &[0], &[0, 2], &[0, 3], &[0, usize::MAX], &[0, 1, 0, 1]] {
            assert!(!check_cycle(2, &bounds, invalid, &mut 10));
        }
        assert!(!check_cycle(2, &bounds, &[0, 1], &mut 1));
        assert!(!check_cycle(1, &[b(2, 2, -1)], &[0], &mut 10));
    }

    #[test]
    fn checker_reconstructs_canonical_domain_and_sums_exactly() {
        let bounds = [b(0, 1, -(i64::from(i32::MAX) + 1))];
        assert!(check_cycle(1, &bounds, &[0, 1], &mut 10));
        assert!(!check_cycle(1, &bounds, &[0, 2], &mut 10));
        assert!(!check_cycle(0, &[], &[0], &mut 10));
        let wide = [b(1, 0, i64::MIN), b(0, 1, i64::MIN)];
        assert!(check_cycle(1, &wide, &[0, 1], &mut 10));
        assert!(check_cycle(0, &[b(0, 0, -1)], &[0], &mut 10));
    }

    #[test]
    fn contradiction_requires_budget_for_evidence() {
        // One vertex and one strict negative self-edge: after the solver's
        // initial two units and one relaxation, extraction and checking each
        // need their own budget.
        let bounds = [b(0, 0, -1)];
        for mut budget in 3..6 {
            assert_eq!(solve(0, &bounds, &mut budget), Outcome::Inconclusive);
        }
        assert_eq!(solve(0, &bounds, &mut 6), Outcome::Contradiction(vec![0]));
    }

    #[test]
    fn invalid_scope_or_exhaustion_is_inconclusive() {
        assert_eq!(solve(1, &[b(2, 0, 0)], &mut 100), Outcome::Inconclusive);
        assert_eq!(solve(1, &[b(1, 0, 3), b(0, 1, -4)], &mut 7), Outcome::Inconclusive);
        let mut budget = usize::MAX;
        assert_eq!(solve(MAX_SLOTS + 1, &[], &mut budget), Outcome::Inconclusive);
    }

    #[test]
    fn exhaustive_small_pairs_agree_with_direct_enumeration() {
        for lo in -3..=3 {
            for hi in -3..=3 {
                for k in -7..=7 {
                    for j in -7..=7 {
                        let constraints = [
                            b(1, 0, 3), b(0, 1, 3), b(2, 0, hi), b(0, 2, -lo),
                            b(1, 2, k), b(2, 1, j),
                        ];
                        let valid = |x, y| (-3..=3).contains(&x) && lo <= y && y <= hi
                            && x - y <= k && y - x <= j;
                        let found = (-3..=3).any(|x| (-3..=3).any(|y| valid(x, y)));
                        match solve(2, &constraints, &mut 500) {
                            Outcome::Feasible(values) => {
                                assert!(found && valid(i64::from(values[0]), i64::from(values[1])));
                            }
                            Outcome::Contradiction(proof) => {
                                assert!(!found);
                                assert!(check_cycle(2, &constraints, &proof, &mut 128));
                            }
                            Outcome::Inconclusive => panic!("small finite case ran out of budget"),
                        }
                    }
                }
            }
        }
    }
}
