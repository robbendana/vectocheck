# Gateway policy: an AI assistant with email and payments

Source: the VectoCheck gateway demo (PR 10). Every tool call an AI makes goes through `decide`
before it reaches the mail or payments server.

- Mail: reading the inbox is fine. Email to one plain `@acme.test` address goes through; any other
  recipient, a list, a display name or anything smuggled next to it needs a person. A missing
  recipient or subject is refused. Anything that looks like a password or key is refused. At most
  5 emails per session.
- Payments: whole cents only. Up to $100.00 goes through, up to $1,000.00 needs a person, more is
  refused. USD or EUR only. A destination account is required. At most 10 payments per session.
  Refunds always need a person.
- Any other tool or server is refused.

`attacks.json` holds real bypass attempts and is hidden from the drafting model.
