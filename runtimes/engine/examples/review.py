"""python3 runtimes/engine/examples/review.py   (after runtimes/engine/build.sh --native-only)

The same contract a Rust app would embed, running through the Rust engine from Python.
"""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "python"))

from vectocheck_engine import Engine, v  # noqa: E402


def confirm(question: str):
    print(f"  [card] {question}")
    return v.ok(False)  # the user taps "Don't allow"


engine = Engine()
with engine.contract((HERE / "connector_review.air").read_text(encoding="utf-8"),
                     {"user.confirm": confirm, "connector.run": lambda tool: v.ok(f"ran {tool}")}) as review:
    for tool in ["list_labels", "get_and_send_all", "trash_thread", "brand_new_tool"]:
        decision = review.call("classify", tool)["args"][0]["$variant"]
        print(f"{tool:<18} {decision:<10} {review.call('review_and_run', tool)}")
