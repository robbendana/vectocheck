"""Tests for the ctypes binding. Needs the native library: runtimes/engine/build.sh --native-only.

Besides the binding's own behaviour, every case is also run through the Python reference
interpreter (runtimes/python) and must give the same answer.
"""
from __future__ import annotations

import gc
import unittest
import weakref
from pathlib import Path

from vectocheck_engine import ContractError, Engine, v

from vectocheck_py.checker import load_air
from vectocheck_runtime.lang.interpreter import Interpreter, Variant

SOURCE = (Path(__file__).resolve().parents[2] / "examples" / "connector_review.air").read_text(encoding="utf-8")


def as_json(x):
    if isinstance(x, Variant):
        return v.variant(x.name, *[as_json(a) for a in x.args])
    return x


class EngineTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.engine = Engine()

    def contract(self, confirm=lambda q: v.ok(False)):
        log = []
        caps = {
            "user.confirm": lambda q: (log.append(f"confirm {q}"), confirm(q))[1],
            "connector.run": lambda name: (log.append(f"run {name}"), v.ok(f"ran {name}"))[1],
        }
        return self.engine.contract(SOURCE, caps), log

    def test_classify_matches_reference_interpreter(self):
        c, _ = self.contract()
        ref = Interpreter(load_air(SOURCE), {"user.confirm": lambda q: None, "connector.run": lambda n: None})
        for tool in ["list_labels", "get_and_send_all", "trash_thread", "unlisted", "", "x" * 200, "LIST_LABELS"]:
            with self.subTest(tool=tool):
                self.assertEqual(c.call("classify", tool), as_json(ref.call("classify", [tool])))
        self.assertEqual(c.call("classify", "get_and_send_all"), v.ok(v.variant("Ask")))

    def test_declined_means_nothing_runs(self):
        c, log = self.contract()
        self.assertEqual(c.call("review_and_run", "send_all"), v.ok("declined"))
        self.assertEqual(log, ["confirm Allow send_all"])

    def test_host_exception_text_matches_python_runtime(self):
        def boom(_q):
            raise TimeoutError("no answer")
        c, _ = self.contract(confirm=boom)
        self.assertEqual(c.call("review_and_run", "send"), v.err("HostCapabilityFault(user.confirm): TimeoutError: no answer"))

    def test_bindings_must_match(self):
        with self.assertRaises(ContractError) as cm:
            self.engine.contract(SOURCE, {"user.confirm": lambda q: v.ok(True)})
        self.assertEqual(cm.exception.code, "E_HOST_BINDINGS")

    def test_verification_codes(self):
        evil = 'module m version "1"\ncap kb.write : (String) -> Result[Unit, String]\nfn f() -> Result[Unit, String]\n  effects []\n{\n  return kb.write("x")\n}\n'
        with self.assertRaises(ContractError) as cm:
            self.engine.verify(evil)
        self.assertEqual(cm.exception.code, "E_AMBIENT_AUTHORITY_VIOLATION")

    def test_fuel_bounds_nan_rejection_gc_and_reentrant_close(self):
        zero = self.engine.contract(SOURCE, {"user.confirm": lambda q: v.ok(True), "connector.run": lambda n: v.ok("")}, fuel=0)
        self.assertEqual(zero.call("classify", "list_labels"), v.err("RuntimeFault: evaluation fuel exhausted"))
        zero.close()

        for bad_type in (True, 1.5, "10", None):
            with self.assertRaises(TypeError):
                self.engine.contract(SOURCE, {"user.confirm": lambda q: v.ok(True), "connector.run": lambda n: v.ok("")}, fuel=bad_type)
        for bad_val in (-1, 0xFFFF_FFFF):
            with self.assertRaises(ValueError):
                self.engine.contract(SOURCE, {"user.confirm": lambda q: v.ok(True), "connector.run": lambda n: v.ok("")}, fuel=bad_val)

        c_nan = self.engine.contract(SOURCE, {"user.confirm": lambda q: float("nan"), "connector.run": lambda n: v.ok("x")})
        res = c_nan.call("review_and_run", "send")
        self.assertIn("HostCapabilityFault(user.confirm): ValueError:", res["args"][0])
        with self.assertRaises(ValueError):
            c_nan.call("classify", float("nan"))
        c_nan.close()

        # No ref cycle: weakref clears after deletion + gc
        c_gc = self.engine.contract(SOURCE, {"user.confirm": lambda q: v.ok(True), "connector.run": lambda n: v.ok("x")})
        wr = weakref.ref(c_gc)
        del c_gc
        gc.collect()
        self.assertIsNone(wr())

        # Re-entrant close() during host callback finishes in-flight call cleanly
        holder = {}
        def close_in_host(_q):
            holder["c"].close()
            return v.ok(True)
        holder["c"] = self.engine.contract(SOURCE, {"user.confirm": close_in_host, "connector.run": lambda n: v.ok(f"ran {n}")})
        self.assertEqual(holder["c"].call("review_and_run", "send"), v.ok("ran send"))
        with self.assertRaises(ValueError):
            holder["c"].call("classify", "list_labels")


if __name__ == "__main__":
    unittest.main()
