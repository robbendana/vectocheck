# Intent

When my agent wants to call a connector tool, decide from the tool's name alone whether it can go
ahead, or which kind of approval card to show: delete, payment, public_share, send or change.

# Interface

`fn review(name: String) -> Result[Card, String]` with `type Card = Union { Go, Ask(String) }`.
A name with no letters or digits is refused (`requires`).

# Rules

- Names are split into words, camelCase too (`showAndShare` is show, and, share).
- In this order: a delete word (delete, remove, trash, drop, purge, erase, wipe) asks "delete"; a
  payment word (pay, buy, charge, refund, subscribe) or the joined-up spellings checkout, payment,
  purchase (so `check_out`, `CheckOut` and `getPaymentLink` count) asks "payment"; share, publish
  or public asks "public_share"; send, forward, reply, email, post, invite or notify asks "send".
- A name goes ahead only when its first word is a read verb (get, list, search, read, find, fetch,
  query, view, show) and no word is a write word (create, update, write, add, set, move, edit,
  insert, upload, rename, merge, submit, label, unlabel, archive).
- Anything else asks "change": `check_in`, `checkIn`, `whoami`, `getaway_plans`.
