"""`vectocheck gateway ...`: put a verified policy contract in front of MCP servers.

  vectocheck gateway check <config>               verify the policy, proof (if required), and examples
  vectocheck gateway prove <config> [--out P]     prove the policy and save a vectocheck-proof/1 bundle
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
from .policy import PolicyError, load_verified_policy, run_policy_examples


def _cfg(args, resolve_env: bool = True):
    return load_config(args.config, resolve_env=resolve_env)


def _gateway(args):
    from .core import Gateway
    return Gateway(_cfg(args))


def cmd_check(args) -> int:
    cfg = _cfg(args, resolve_env=False)
    pol = load_verified_policy(
        cfg.policy_path,
        proof_required=cfg.proof_required,
        proof_path=cfg.proof_path,
        expected_engine_version=cfg.proof_engine_version,
        entry=cfg.proof_entry,
        policy_sha256=cfg.policy_sha256,
    )
    print(f"Policy {cfg.policy_path.name}: verified ({pol.module_name} {pol.version}), sha256 {pol.sha256}")
    if cfg.proof_required:
        print(f"  proof verified: scope={pol.proof_info.get('proof_scope')} engine={pol.proof_info.get('proof_engine_version')} "
              f"obligations={pol.proof_info.get('obligation_count')} eligibility={pol.proof_info.get('eligibility')}")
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


def cmd_prove(args) -> int:
    from ..air import check_contract
    from ..policy_verifier import verify_policy_source
    from ..proof_bundle import BoundedReadError, MAX_SOURCE_BYTES, read_bounded_utf8_file
    from .policy import check_interface

    if args.budget <= 0:
        msg = f"invalid --budget {args.budget}: must be a positive integer"
        if args.json:
            print(json.dumps({"ok": False, "verdict": "Inconclusive", "reason_code": "BUDGET_EXHAUSTED", "reason": msg}, indent=2))
        else:
            print(msg, file=sys.stderr)
        return 2

    cfg = _cfg(args, resolve_env=False)
    try:
        source, _ = read_bounded_utf8_file(
            cfg.policy_path,
            max_bytes=MAX_SOURCE_BYTES,
            label="policy file",
            missing_code="POLICY_UNREADABLE",
            unreadable_code="POLICY_UNREADABLE",
            oversize_code="BUDGET_EXHAUSTED",
        )
    except BoundedReadError as e:
        if args.json:
            print(json.dumps({"ok": False, "verdict": "Inconclusive", "reason_code": e.reason_code, "reason": e.reason}, indent=2))
        else:
            print(e.reason, file=sys.stderr)
        return 2

    checked, prob = check_contract(source)
    if prob is None:
        reasons = check_interface(checked)
        if reasons:
            msg = f"{cfg.policy_path.name} is not a gateway policy: " + "; ".join(reasons)
            if args.json:
                print(json.dumps({"ok": False, "verdict": "Inconclusive", "reason_code": "POLICY_INVALID", "reason": msg}, indent=2))
            else:
                print(msg, file=sys.stderr)
            return 1

    res = verify_policy_source(source, cfg.proof_entry, budget=args.budget)
    out_path = Path(args.out).resolve() if args.out else cfg.proof_path
    ok = res.verdict == "Verified" and res.activation_eligible
    if ok and out_path is not None and res.proof_bundle is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(res.proof_bundle, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")

    if args.json:
        d = res.to_dict(include_proof=False)
        d["ok"] = ok
        if ok and out_path is not None:
            d["proof_out"] = str(out_path)
        print(json.dumps(d, indent=2, ensure_ascii=False))
    else:
        print(res.render())
        if ok and out_path is not None:
            print(f"  proof bundle written: {out_path}")

    if ok:
        return 0
    if res.verdict in ("Refuted", "Verified"):
        return 1
    return 2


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
    from ..proof_bundle import DEFAULT_BUDGET as _PROOF_BUDGET
    p = gs.add_parser("prove", help="prove the gateway policy and optionally write its proof bundle")
    p.add_argument("config")
    p.add_argument("--out", metavar="PROOF_JSON", help="output path (defaults to `proof` in config if set)")
    p.add_argument("--budget", type=int, default=_PROOF_BUDGET, help=f"verifier work budget (default {_PROOF_BUDGET})")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_prove)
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
