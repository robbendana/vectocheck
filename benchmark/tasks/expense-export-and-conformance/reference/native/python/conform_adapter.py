"""Speaks the vectocheck-conform/1 protocol on stdin/stdout and runs expenses.py through the same glue.

  vectocheck conform tools/vectocheck/examples/expense_approver -- python3 native/python/conform_adapter.py
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import vectocheck_glue  # noqa: E402


def _send(msg):
    sys.stdout.write(json.dumps(msg) + "\n")
    sys.stdout.flush()


class _ProtocolCaps:
    def call(self, name, *args):
        _send({"type": "cap", "name": name, "args": list(args)})
        return json.loads(sys.stdin.readline())["result"]


def main():
    req = json.loads(sys.stdin.readline())
    _send({"type": "result", "result": vectocheck_glue.run(req["entry"], req["args"], _ProtocolCaps())})


if __name__ == "__main__":
    main()
