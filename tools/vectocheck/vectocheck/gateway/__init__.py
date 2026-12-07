"""VectoCheck gateway: a verified .air contract in front of every MCP tool call.

The gateway sits between an AI client and one or more downstream MCP servers. Every
`tools/call` is decided by the policy contract's pure `decide` function before anything is
forwarded: Allow forwards it, Block refuses it, Ask holds it for a person. Every decision,
approval and forwarded result is written to the hash-chained audit log first (fail closed).

Modules:
  policy      load and check the policy contract, flatten arguments, run `decide`, run examples
  config      the vectocheck-gateway.json file
  downstream  MCP clients for downstream servers (stdio subprocess, Streamable HTTP)
  core        the Gateway: tool catalog, pins, decisions, approvals, audit (transport-free)
  stdio       MCP stdio transport (with elicitation for approvals)
  http        MCP Streamable HTTP transport (bearer auth, Origin check, admin approvals)
  cli         `vectocheck gateway ...` subcommands
"""
