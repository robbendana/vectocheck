# Intent

Worked example for rules that read a connector tool call's JSON arguments, not only its name
(field report from VectoBots, 2026-11-28: "Calendar guest checks, notificationLevel, SQL text and
calendarId rules are not covered"). Decide whether the call goes ahead, asks first, or always asks,
and say which kind of approval card to show.

# Assumptions

- The name decides first. A delete-like word anywhere (delete, remove, trash, drop, purge, erase)
  always asks with a "delete" card, even after a read verb (`get_then_trash`).
- SQL in the `sql` or `query` argument that contains insert, update, delete, drop, alter, truncate
  or grant as a word always asks ("sql_write"). Words are split with `words_plain`, so a column
  called `updated_at` is not the command UPDATE, and `select 1;delete from t` still asks.
- A call that would email other people always asks ("notifies_people"): guests under `attendees` or
  `event.attendees` (a list, one address as text, one address as an object, `true`, or a number),
  or `sendUpdates` / `notificationLevel` set to anything but none, false or blank (any case, spaces
  trimmed). An empty, null, false or blank guest field names nobody. A non-text sendUpdates is
  ignored.
- A change (any write word) on a `calendarId` other than `primary` or blank always asks
  ("shared_calendar"). Reading a shared calendar goes ahead.
- Any other change asks ("change"). A name goes ahead only when its first word is a read verb and
  no word is a write word. Anything else asks ("unknown").
- A blank tool name is refused before any rule runs.

# How it is written

- The word lists are named constants (`const WRITE_WORDS: List[String] = [...]`), used by every rule.
- The examples are tables: one row per input, so 97 cases fit in 7 entries. The table "every word in
  the shared lists" has one row per word, so `vectocheck mutate` catches any word dropped from a list.
- The `ensures` names its words directly rather than through the lists, so it still breaks when a
  list loses a word.
