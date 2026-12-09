"""vectocheck.json: binds every capability the contract declares to a vetted adapter with limits.

{
  "name": "expense-approver",
  "description": "one line",
  "entrypoints": ["submit_expense"],
  "capabilities": {
    "ledger.save": {"adapter": "kv.put", "config": {"namespace": "ledger"}}
  }
}
"""
from __future__ import annotations

from typing import Any

from .adapters import CATALOG, norm_sig
from .air import Problem

TOP_KEYS = {"name", "description", "entrypoints", "capabilities"}


def validate_manifest(manifest: Any, module: Any, from_model: bool = False) -> list[Problem]:
    P = lambda code, msg, where="": Problem("manifest", code, msg, 0, where)  # noqa: E731
    if not isinstance(manifest, dict):
        return [P("M_NOT_OBJECT", "vectocheck.json must be a JSON object")]
    out: list[Problem] = []
    extra = set(manifest) - TOP_KEYS
    if extra:
        out.append(P("M_UNKNOWN_KEY", f"unknown top-level keys {sorted(extra)}; allowed: {sorted(TOP_KEYS)}"))
    name = manifest.get("name")
    if not isinstance(name, str) or not name.strip() or any(ord(c) < 32 or ord(c) == 127 for c in name):
        out.append(P("M_NAME", "\"name\" must be a non-empty single-line string without control characters"))
    eps = manifest.get("entrypoints")
    if not isinstance(eps, list) or not eps or not all(isinstance(e, str) for e in eps):
        out.append(P("M_ENTRYPOINTS", "\"entrypoints\" must be a non-empty list of function names"))
        eps = []
    for e in eps:
        if e not in module.functions:
            out.append(P("M_UNKNOWN_ENTRYPOINT", f"entrypoint '{e}' is not a function in the contract", e))
    caps = manifest.get("capabilities", {})
    if not isinstance(caps, dict):
        return out + [P("M_CAPABILITIES", "\"capabilities\" must be an object")]
    for cname in sorted(set(module.caps) - set(caps)):
        out.append(P("M_UNBOUND_CAP", f"capability '{cname}' is declared in the contract but not bound to an adapter", cname))
    for cname in sorted(set(caps) - set(module.caps)):
        out.append(P("M_EXTRA_CAP", f"'{cname}' is bound but the contract does not declare it; remove it", cname))
    for cname in sorted(set(caps) & set(module.caps)):
        b = caps[cname]
        if not isinstance(b, dict) or not isinstance(b.get("adapter"), str):
            out.append(P("M_BINDING", "binding must be {\"adapter\": \"<kind>\", \"config\": {...}}", cname))
            continue
        if set(b) - {"adapter", "config"}:
            out.append(P("M_BINDING", f"unknown binding keys {sorted(set(b) - {'adapter', 'config'})}", cname))
        a = CATALOG.get(b["adapter"])
        if a is None:
            out.append(P("M_UNKNOWN_ADAPTER", f"no adapter '{b['adapter']}'; available: {sorted(CATALOG)}", cname))
            continue
        decl = module.caps[cname]
        got = f"({', '.join(str(t) for t in decl.params)}) -> {decl.ret}"
        if norm_sig(got) != norm_sig(a.signature):
            out.append(P("M_SIGNATURE_MISMATCH",
                         f"contract declares '{cname} : {got}' but adapter {a.kind} is '{a.signature}'. "
                         f"Declare the cap with exactly the adapter's signature.", cname))
        cfg = b.get("config", {})
        if not isinstance(cfg, dict):
            out.append(P("M_CONFIG", "config must be an object", cname))
            continue
        for msg in a.validate(cfg, from_model):
            out.append(P("M_CONFIG", f"{a.kind}: {msg}", cname))
    return out
