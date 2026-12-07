"""`vectocheck gateway ...`: put a verified policy contract in front of MCP servers.

  vectocheck gateway check <config>               verify the policy and run its examples (no servers started)
  vectocheck gateway run <config>                 MCP gateway on stdio (point Claude Code / Desktop at this)
  vectocheck gateway serve <config> [--port N]    MCP gateway over Streamable HTTP (bearer tokens; see docs/GATEWAY.md)
  vectocheck gateway tools <config>               list the tools the gateway would expose
  vectocheck gateway lock <config>                pin every downstream tool definition (rug-pull protection)
  vectocheck gateway approvals <config>           list pending and decided approvals
  vectocheck gateway approve <config> <id> [--deny]  approve (or deny) a held call; needs a person at a terminal
  vectocheck gateway audit <config> [--last N]    verify the audit log and show recent events
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

from .config import ConfigError, load_config
from .policy import PolicyError, load_policy, run_policy_examples


def _cfg(args, resolve_env: bool = True):
    return load_config(args.config, resolve_env=resolve_env)


def _gateway(args):
    from .core import Gateway
    return Gateway(_cfg(args))


def cmd_check(args) -> int:
    cfg = _cfg(args, resolve_env=False)
    pol = load_policy(cfg.policy_path)
    print(f"Policy {cfg.policy_path.name}: verified ({pol.module_name} {pol.version}), sha256 {pol.sha256}")
    if cfg.policy_sha256 and cfg.policy_sha256 != pol.sha256:
        print(f"  but the config pins policy_sha256 {cfg.policy_sha256}: the policy changed. Review it, then update the pin.")
        return 1
    if cfg.examples_path is None:
        print("No examples file configured; add \"examples\" to the config to promise behaviour.")
        return 0
    try:
        examples = json.loads(cfg.examples_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as e:
        print(f"Examples file unreadable: {e}")
        return 1
    outs, probs = run_policy_examples(pol, examples)
    for p in probs:
        print(f"  - {p.render(with_hint=False)}")
    for o in outs:
        print(f"  {'PASS' if o.passed else 'FAIL'}  {o.name}" + ("" if o.passed else f"\n        {o.detail}"))
    passed = sum(o.passed for o in outs)
    print(f"{passed} of {len(outs)} examples pass.")
    return 0 if passed == len(outs) and not probs else 1


def cmd_run(args) -> int:
    from .stdio import StdioTransport
    gw = _gateway(args)
    print(f"vectocheck gateway '{gw.cfg.name}' on stdio; policy sha256 {gw.policy.sha256[:16]}...", file=sys.stderr)
    return StdioTransport(gw).serve()


def cmd_serve(args) -> int:
    from .http_transport import AuthConfigError, serve
    gw = _gateway(args)
    try:
        srv = serve(gw, args.host, args.port)
    except AuthConfigError as e:
        print(str(e), file=sys.stderr)
        gw.close()
        return 2
    print(f"vectocheck gateway '{gw.cfg.name}' on http://{args.host}:{args.port}/mcp  (Ctrl+C stops)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
        gw.close()
    return 0


def cmd_tools(args) -> int:
    gw = _gateway(args)
    try:
        tools = gw.list_tools()
    finally:
        gw.close()
    for t in tools:
        print(f"{t['name']:32} {t['description'][:90]}")
    if gw.pins is not None:
        print(f"(pinned by {gw.pins_path.name}; new or changed tools are hidden)")
    return 0


def cmd_lock(args) -> int:
    gw = _gateway(args)
    try:
        tools = gw.write_pins()
    finally:
        gw.close()
    print(f"Pinned {len(tools)} tool definitions in {gw.pins_path}. Commit it with the config.")
    return 0


def cmd_approvals(args) -> int:
    from .core import ApprovalStore
    cfg = _cfg(args, resolve_env=False)
    items = ApprovalStore(cfg.state_dir, cfg.approval_ttl).all()
    if not items:
        print("No approvals.")
    for v in items:
        age = int(time.time() - v["created"])
        print(f"{v['id']}  {v['status']:8}  {v['server']}.{v['tool']}  ({age}s ago)\n    {v['reason']}\n    "
              + json.dumps(v["args"], ensure_ascii=False)[:300])
    return 0


def cmd_approve(args) -> int:
    from .core import ApprovalStore
    if not sys.stdin.isatty():
        # An AI with a shell must not be able to approve its own calls.
        print("approve needs a person at a terminal (stdin is not a TTY).", file=sys.stderr)
        return 2
    cfg = _cfg(args, resolve_env=False)
    store = ApprovalStore(cfg.state_dir, cfg.approval_ttl)
    match = [v for v in store.all() if v["id"] == args.id.strip().upper()]
    if not match:
        print(f"No approval with id {args.id}.", file=sys.stderr)
        return 1
    v = match[0]
    verb = "DENY" if args.deny else "APPROVE"
    print(f"{v['server']}.{v['tool']}: {v['reason']}\n" + json.dumps(v["args"], indent=2, ensure_ascii=False))
    try:
        typed = input(f"Type {verb.lower()} to {verb} this exact call: ").strip().lower()
    except EOFError:
        typed = ""
    if typed != verb.lower():
        print("Nothing changed.")
        return 1
    try:
        store.decide(v["id"], not args.deny, "terminal")
    except (KeyError, ValueError) as e:
        print(str(e), file=sys.stderr)
        return 1
    print(f"{'Denied' if args.deny else 'Approved'} {v['id']}. "
          + ("" if args.deny else "The AI can now retry the call with the same arguments (once)."))
    return 0


def cmd_audit(args) -> int:
    from vectocheck_runtime.agent_harness import Err as RtErr
    from vectocheck_runtime.agent_harness import HashChainedAuditLog
    import os
    cfg = _cfg(args, resolve_env=False)
    path = cfg.state_dir / "audit.jsonl"
    if not path.exists():
        print("No audit log yet.")
        return 0
    key_hex = os.environ.get("VECTOCHECK_AUDIT_KEY", "").strip()
    res = HashChainedAuditLog.verify_and_load_jsonl(path, hmac_key=bytes.fromhex(key_hex) if key_hex else None)
    if isinstance(res, RtErr):
        print(f"The audit log FAILED verification: {res.error}. Treat it as tampered.")
        return 1
    events = res.value
    print(f"Audit log intact: {len(events)} events, hash chain verified.")
    for e in events[-args.last:]:
        print(json.dumps({k: v for k, v in e.items() if k not in ("prev_hash", "hash")}, ensure_ascii=False)[:400])
    return 0


def add_subparser(sub) -> None:
    g = sub.add_parser("gateway", help="put a verified policy contract in front of MCP servers",
                       description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    gs = g.add_subparsers(dest="gateway_cmd", required=True)
    for name, fn, h in (("check", cmd_check, "verify the policy and run its examples"),
                        ("run", cmd_run, "run the gateway on stdio"),
                        ("tools", cmd_tools, "list exposed tools"),
                        ("lock", cmd_lock, "pin downstream tool definitions"),
                        ("approvals", cmd_approvals, "list approvals")):
        p = gs.add_parser(name, help=h)
        p.add_argument("config")
        p.set_defaults(fn=fn)
    p = gs.add_parser("serve", help="run the gateway over Streamable HTTP")
    p.add_argument("config")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8787)
    p.set_defaults(fn=cmd_serve)
    p = gs.add_parser("approve", help="approve or deny a held call")
    p.add_argument("config")
    p.add_argument("id")
    p.add_argument("--deny", action="store_true")
    p.set_defaults(fn=cmd_approve)
    p = gs.add_parser("audit", help="verify and show the audit log")
    p.add_argument("config")
    p.add_argument("--last", type=int, default=20)
    p.set_defaults(fn=cmd_audit)


def run(args) -> int:
    try:
        return args.fn(args)
    except (ConfigError, PolicyError) as e:
        print(str(e), file=sys.stderr)
        return 2
