# Tip splitter

Source: the first project built end to end in Claude Code with the VectoCheck plugin (2026-11-28).

A tiny tip splitter for a team: someone enters the bill total as text like ' 120 ' and the number
of people (1 to 20). It returns each person's share in whole dollars and the leftover dollars.
Reject bad numbers.

## Interface (a drafted project must match it to be scored)

- Entrypoint `split_bill(bill_text: String, people: People) -> Result[Outcome, String]`
- `type People = Int32 where self >= 1 and self <= 20` (a bad count is refused with an error naming People)
- `type Outcome = Union { Split(Int32, Int32), Rejected(String) }`: dollars each, dollars left over
- A bad bill is `Rejected("the bill must be a whole number of dollars, 1 or more")`.

The cases in `holdout.json` are hidden from the drafting model.
