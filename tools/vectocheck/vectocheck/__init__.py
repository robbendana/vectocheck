"""vectocheck: plain-language intent -> verified .air contract -> running product.

Pipeline:
  1. author   Claude drafts a contract (app.air), a capability manifest (vectocheck.json) and
              example cases (examples.json) from a plain-English intent.
  2. check    The VectoCheck checker verifies the contract, the manifest is matched against it,
              and the examples run in the interpreter with mocked capabilities. Every problem is
              fed back to Claude until the project passes or the round budget is spent.
  3. run/serve The verified contract itself is interpreted. Side effects only happen through a
              small catalog of vetted, configurable adapters, and every call is written to the
              hash-chained audit log. Nothing runs unless `check` stamped the exact files.

Standard library only (VectoCheck's zero-dependency rule).
"""
__version__ = "0.6.0"
