# Refund limit

Source: an unrelated kind of project, added 2026-11-28 to stop the benchmark leaning on approval rules.

Refund part or all of an order. The customer can be refunded up to what is left of what they paid (paid
minus already refunded), within 30 days of buying (day 30 still counts). Asking for $0 does nothing.
Money moves only through one capability, `payments.refund(order_id, amount_as_text)`, called only when the
refund is allowed. If the payment provider fails, the error is passed on.

## Interface (a drafted project must match it to be scored)

- Capability `payments.refund : (String, String) -> Result[Unit, String]` (the amount as text, in cents)
- Entrypoint `refund(order_id: String, paid: Cents, already_refunded: Cents, amount: Cents, days_since_purchase: Int32) -> Result[Outcome, String]`
- `type Cents = Int32 where self >= 0 and self <= 100000000`
- `type Outcome = Union { Refunded(Int32), TooMuch(Int32), Expired, NothingToRefund }`; TooMuch carries what is left.
- Records that say more was already refunded than paid, or an empty order id, are refused (a failed `requires`).

The cases in `holdout.json` are hidden from the drafting model.
