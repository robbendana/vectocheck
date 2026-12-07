"""Glue between the VectoCheck contract tests and expenses.py. Written once; this file is ours.

The same glue serves both the native unit tests and `vectocheck conform` (see conform_adapter.py).
"""
import expenses


class _World:
    """Routes every outside action through the contract's capabilities."""

    def __init__(self, caps):
        self.caps = caps

    def _do(self, name, *args):
        r = self.caps.call(name, *args)
        if "err" in r:
            raise expenses.ExpenseError(r["err"])
        return r["ok"]

    def approve(self, prompt):
        return self._do("boss.approve", prompt)

    def today(self):
        return self._do("clock.today")

    def save(self, key, value):
        self._do("ledger.save", key, value)

    def load(self, key):
        return self._do("ledger.load", key)


def run(entry, args, caps):
    world = _World(caps)
    try:
        if entry == "submit_expense":
            tag, detail = expenses.submit_expense(args["amount"], args["category"], args["note"], world)
            return {"ok": {"tag": tag, "args": [detail]}}
        if entry == "lookup_expense":
            return {"ok": expenses.lookup_expense(args["key"], world)}
    except expenses.ExpenseError as e:
        return {"err": str(e)}
    return {"err": f"unknown entrypoint {entry}"}
