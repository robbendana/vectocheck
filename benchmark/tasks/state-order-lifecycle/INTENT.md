# Order lifecycle

Source: an unrelated kind of project, added 2026-11-28 to stop the benchmark leaning on approval rules.

An order moves through steps. Given the order's current state and an event (both typed as text, any
capitalisation, with stray spaces), say the new state or why it is not allowed.

Allowed steps: cart + pay = paid; cart + cancel = cancelled; paid + pack = packed; paid + cancel = refunded;
packed + ship = shipped; shipped + deliver = delivered; delivered + return = refunded. Everything else is
not allowed, and a state that is not one of cart, paid, packed, shipped, delivered, cancelled, refunded
is "unknown state <state>".

## Interface (a drafted project must match it to be scored)

- Entrypoint `next_state(state: String, event: String) -> Result[Outcome, String]`
- `type Outcome = Union { Moved(String), NotAllowed(String) }`
- Not allowed carries `an order that is <state> cannot <event>`, using the trimmed lower-case words.

The cases in `holdout.json` are hidden from the drafting model.
