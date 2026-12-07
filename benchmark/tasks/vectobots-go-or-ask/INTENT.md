# Intent

When my agent wants to call a connector tool, decide from the tool's name alone whether it goes ahead
or asks me first. I only care about go or ask. The label on the approval card (delete, payment,
send, change) can change later and must not break my checks.

# Interface

`fn review(name: String) -> Result[Card, String]` with `type Card = Union { Go, Ask(String) }`.
A name with no letters or digits is refused (`requires`).

# Rules

Same rules as `vectobots-approval-kinds`: a name goes ahead only when its first word is a read verb
(get, list, search, read, find, fetch, query, view, show) and no word writes, deletes, pays, shares
or sends. Anything else asks.

The examples say `{"ok_kind": "Go"}` or `{"ok_kind": "Ask"}` so one table covers every name, whatever
card it shows.
