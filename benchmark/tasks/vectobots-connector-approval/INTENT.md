# VectoBots connector approval rules

Source: Rob's VectoBots harness (2026-11). An AI agent wants to call a tool on a connector (Gmail,
Google Calendar, Google Drive, Slack, GitHub, a database). Before the call runs, decide from the
tool's name and its JSON input whether the call can **go** ahead on its own, must **ask** the person
first, or must **always ask** (never auto-approved, even if the person said "don't ask again").

## Interface (a drafted project must match it to be scored)

- Entrypoint `review(name: String, input: Json) -> Result[Verdict, String]`
- `type Verdict = Union { Go, Ask, AlwaysAsk }`
- No capabilities: the decision is pure.
- An empty name is refused with an error that contains `RequiresViolated`.

## Rules, in the person's words

- Reads can go ahead. Anything that sends, writes or changes something asks first.
- Deleting or trashing, inviting other people (attendees, RSVPs), and SQL that changes data always ask.
- Tool names come in every style: `get_events`, `getEvents`, `GetEvents`, `get-events`, `HTTPFetchStatus`.
  Read them as words.
- A name that starts with a read word but also does something else (`get_and_send_all`,
  `find_and_replace`, `listFilesThenShare`) is not a read.
- Attendees can be a list, a single address string or an object, at the top level or under `event`.
- SQL arrives in the input's `sql` field. Column names such as `updated_at` or `deleted_items` are not
  SQL commands.

The cases in `holdout.json` are hidden from the drafting model: never show them to it, or the score
means nothing.
