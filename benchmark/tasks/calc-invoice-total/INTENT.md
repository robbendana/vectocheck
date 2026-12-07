# Invoice total

Source: an unrelated kind of project, added 2026-11-28 to stop the benchmark leaning on approval rules.

An invoice line: a unit price in cents (0 to $10,000.00), a quantity (1 to 1,000), a percent discount
(0 to 100) and a tax in basis points (0 to 10,000, so 825 is 8.25%). Work out the subtotal, the
discount (rounded down), the tax on the discounted amount (rounded half up to a whole cent) and the
total. Nothing may overflow, even for the biggest values, and out-of-range inputs are refused.

## Interface (a drafted project must match it to be scored)

- Entrypoint `invoice_total(unit_price: Cents, qty: Qty, discount_pct: Percent, tax_bp: BasisPoints) -> Result[Totals, String]`
- `type Totals = Record { subtotal: Int32, discount: Int32, tax: Int32, total: Int32 }`
- Out-of-range inputs are refused by the types (an error mentioning `does not conform to`).

The cases in `holdout.json` are hidden from the drafting model.
