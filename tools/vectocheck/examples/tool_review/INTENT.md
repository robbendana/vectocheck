# Intent

When my agent wants to call a connector tool, decide from the tool's name and its JSON input
whether the call can go ahead on its own, should ask me first, or must always ask me (never
auto-approved). Reads can go ahead. Anything that sends, writes or changes something asks.
Deleting or trashing, inviting other people, and SQL that changes data always ask.

# Assumptions

- The name is split into words, so `get_events`, `getEvents` and `GetEvents` are read the same way.
- A call goes ahead only when the first word is a read verb (get, list, search, read, find, fetch,
  query, view, lookup) and no other word is a write word. `get_and_send_all` asks, because it sends.
- Delete-like words (delete, remove, trash, drop, purge, erase, destroy, wipe) anywhere in the name
  always ask, even after a read verb.
- An input with attendees (top level or under event), an rsvp or a response_status always asks,
  because it involves other people.
- SQL in the input's "sql" field that contains insert, update, delete, drop, alter, truncate or grant
  as a word always asks.
- An empty name, or a name with no letters or digits, always asks.
- Anything else asks first.
