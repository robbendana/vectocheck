# Gateway demo: email and payments behind a verified policy

* `mock_server.py`: two mock MCP servers, `mail` and `pay`. Nothing is sent anywhere.
* `policy.air`: the policy contract the gateway runs on every call.
* `policy_examples.json`: 23 promised behaviours, checked by `vectocheck gateway check`.
* `vectocheck-gateway.json`: wires the policy to the two servers.

```bash
vectocheck gateway check vectocheck-gateway.json
vectocheck gateway run vectocheck-gateway.json      # point an MCP client at this command
```

See [docs/GATEWAY.md](../../../../docs/GATEWAY.md) for what each rule does and how to connect a client.
