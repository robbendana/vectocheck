import json
import os
import unittest
from unittest import mock

from vectocheck.llm import ClaudeClient, LLMError, parse_sse


def sse(*events):
    out = []
    for e in events:
        out.append(f"event: {e['type']}\n".encode())
        out.append(f"data: {json.dumps(e)}\n".encode())
        out.append(b"\n")
    return out


class TestLLM(unittest.TestCase):
    def test_parse_stream_text_only(self):
        c = parse_sse(sse(
            {"type": "message_start", "message": {"model": "claude-opus-5-5", "usage": {"input_tokens": 10}}},
            {"type": "content_block_delta", "index": 0, "delta": {"type": "thinking_delta", "thinking": "secret"}},
            {"type": "content_block_delta", "index": 1, "delta": {"type": "text_delta", "text": "Hello "}},
            {"type": "content_block_delta", "index": 1, "delta": {"type": "text_delta", "text": "Rob"}},
            {"type": "message_delta", "delta": {"stop_reason": "end_turn"}, "usage": {"output_tokens": 3}},
        ))
        self.assertEqual(c.text, "Hello Rob")
        self.assertEqual(c.model, "claude-opus-5-5")
        self.assertEqual(c.usage["output_tokens"], 3)

    def test_refusal_and_truncation_raise(self):
        for reason in ("refusal", "max_tokens"):
            with self.assertRaises(LLMError):
                parse_sse(sse({"type": "message_delta", "delta": {"stop_reason": reason}}))

    def test_request_shape(self):
        body = ClaudeClient()._body("sys", "hi")
        self.assertEqual(body["model"], "claude-opus-5-5")
        self.assertEqual(body["thinking"], {"type": "adaptive"})
        self.assertNotIn("budget_tokens", json.dumps(body))
        self.assertNotIn("temperature", body)
        self.assertEqual(body["system"][0]["cache_control"], {"type": "ephemeral"})
        self.assertTrue(body["stream"])

    def test_missing_credentials_message(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(LLMError) as cm:
                ClaudeClient(retries=0)._once("s", "u")
            self.assertIn("ANTHROPIC_API_KEY", str(cm.exception))


class TestFileExchange(unittest.TestCase):
    def test_round_trip_through_files(self):
        import tempfile
        import threading
        from pathlib import Path
        from vectocheck.llm import FileExchangeLLM
        with tempfile.TemporaryDirectory() as d:
            llm = FileExchangeLLM(d, timeout=10, poll=0.05)

            def answer():
                req = Path(d) / "request-01.md"
                while not req.exists():
                    pass
                (Path(d) / "response-01.md").write_text("the draft", encoding="utf-8")
            t = threading.Thread(target=answer)
            t.start()
            c = llm.complete("SYSTEM", "USER")
            t.join()
            self.assertEqual(c.text, "the draft")
            self.assertEqual((Path(d) / "system.md").read_text(), "SYSTEM")
            self.assertEqual((Path(d) / "request-01.md").read_text(), "USER")


if __name__ == "__main__":
    unittest.main()
