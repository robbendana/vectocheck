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
    Contradiction,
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
        bounds.push(Bound { left: slot, right: 0, limit: i64::from(i32::MAX) });
        bounds.push(Bound { left: 0, right: slot, limit: -i64::from(i32::MIN) });
    }
    // Zero initialization is equivalent to a synthetic origin connected to
    // every vertex. i128 keeps edge sums exact for all allowed work sizes.
    let mut potential = vec![0_i128; nodes];
    for iteration in 0..nodes {
        let mut changed = false;
        for b in &bounds {
            if !spend(budget, 1) {
                return Outcome::Inconclusive;
            }
            let candidate = potential[b.right] + i128::from(b.limit);
            if candidate < potential[b.left] {
                potential[b.left] = candidate;
                changed = true;
            }
        }
        if !changed {
            if !spend(budget, nodes) {
                return Outcome::Inconclusive;
            }
            let anchor = potential[0];
            return match potential[1..].iter().map(|p| i32::try_from(*p - anchor)).collect() {
                Ok(values) => Outcome::Feasible(values),
                Err(_) => Outcome::Inconclusive,
            };
        }
        if iteration + 1 == nodes {
            return Outcome::Contradiction;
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
        assert_eq!(solve(1, &[b(0, 1, -hi - 1)], &mut 100), Outcome::Contradiction);
        assert_eq!(solve(1, &[b(1, 0, lo - 1)], &mut 100), Outcome::Contradiction);
        assert_eq!(solve(2, &[b(1, 2, i64::MIN)], &mut 100), Outcome::Contradiction);
        assert_eq!(solve(0, &[], &mut 100), Outcome::Feasible(vec![]));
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
                            Outcome::Contradiction => assert!(!found),
                            Outcome::Inconclusive => panic!("small finite case ran out of budget"),
                        }
                    }
                }
            }
        }
    }
}
