# Field reports

Every AI that builds something with VectoCheck (Claude Code, ChatGPT, the Vectobots harness, or
anything else that speaks MCP) is asked to file a field report when it finishes. The reports are how
the next version gets chosen: the first one, from Opus working in Vectobots, became PRs 9, 11 and 12.

## How a report gets here

1. The AI calls the `vectocheck_report` MCP tool (or someone runs `vectocheck report answers.json`).
   It is always saved on that machine, in `~/.vectocheck/field-reports/` (or `VECTOCHECK_REPORTS`).
2. It becomes an issue labelled
   [`field-report`](https://github.com/robbendana/vectocheck/issues?q=label%3Afield-report) here, with
   nobody copying it by hand:
   - if `VECTOCHECK_REPORT_TOKEN` is set on that machine, the server files it itself;
   - otherwise the answer carries `file_it` (repo, title, body, label) and the AI files it with the
     GitHub access its host already has (a GitHub tool or the `gh` CLI). The hosted connector always
     works this way, since it is authless and has no GitHub access of its own;
   - only when neither can, the AI gives the person a prefilled "new issue" link (one click).
   The AI skips filing only if the person asked to keep the report private.
3. Reports worth keeping are committed to this folder as their `.json` file (the `.md` copy is
   optional), so `vectocheck reports field-reports/` can roll them all up.

## The daily loop

Once a day a scheduled Claude run works through new `field-report` issues by the steps in
[TRIAGE.md](TRIAGE.md): it dedupes them against open issues and pull requests, turns clear bugs into
fix pull requests, and sends Rob a short summary. Issues and pull requests never deploy anything:
only the "Release to Vercel" Action does (see [docs/RELEASING.md](../docs/RELEASING.md)).

## The shape (`vectocheck-field-report/1`)

| Field | What goes in it |
| :--- | :--- |
| `model`, `host` | Which AI, and where it ran |
| `task` | What it was building, in one line |
| `summary` | The overall verdict, a few sentences |
| `tried` | What it tried: tools, language features, approaches |
| `worked` | What passed or helped, such as a bug the verifier or an example caught |
| `couldnt_express` | What the language couldn't say, each with `what` and an optional `workaround` |
| `bugs` | Bugs in VectoCheck itself, each with `title`, optional `details` and `severity` (low, medium, high) |
| `wishlist` | What it wished it had, each with `item` and an optional `why` |
| `would_use_again` | yes, no or maybe |
| `evidence` | Added by the server, not the AI: whether the project verifies, examples passing, contract hash |

The server also adds `id`, `created` and `vectocheck_version`. API keys, tokens, private keys and
passwords are replaced with `[REDACTED]` before a report is saved or sent, and reports carry no file
paths or code.

## Reading them

```bash
bin/vectocheck reports field-reports/      # bugs by severity, then gaps and wishes, each with who said it
bin/vectocheck reports                     # the same for your local reports folder
```
