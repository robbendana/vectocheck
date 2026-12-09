import io
import json
import os
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from vectocheck_runtime.agent_harness import HashChainedAuditLog, Ok as RtOk
from vectocheck.adapters import CATALOG, AdapterContext
from vectocheck.cli import parse_kv_args
from vectocheck.project import Project
from vectocheck.runner import NotReady, Runtime, make_server
from _helpers import TmpDir, copy_example


def stamped(tmp):
    p = Project(copy_example(tmp))
    p.stamp(p.read())
    return p


class TestRuntime(unittest.TestCase):
    def test_refuses_unverified_or_edited_project(self):
        with TmpDir() as tmp:
            p = Project(copy_example(tmp))
            with self.assertRaises(NotReady):
                Runtime(p)
            p.stamp(p.read())
            (p.root / "vectocheck.json").write_text(p.read().manifest.replace('"max_calls": 1}', '"max_calls": 5}'), encoding="utf-8")
            with self.assertRaises(NotReady):
                Runtime(p)

    def test_end_to_end_with_persistence_and_audit(self):
        with TmpDir() as tmp:
            p = stamped(tmp)
            asked = []
            rt = Runtime(p, approver=lambda prompt: asked.append(prompt) or True, echo=False)
            out = rt.call("submit_expense", {"amount": 900, "category": "equipment", "note": "laptop"})
            self.assertTrue(out.ok, out.error)
            self.assertEqual(out.result["ok"]["tag"], "Saved")
            self.assertEqual(asked, ["Approve $900 for laptop"])
            key = out.result["ok"]["args"][0]
            got = rt.call("lookup_expense", {"key": key})
            self.assertEqual(got.result, {"ok": "900"})
            self.assertEqual(rt.call("lookup_expense", ["nope"]).result, {"ok": None})
            rt.close()
            log = HashChainedAuditLog.verify_and_load_jsonl(p.state / "audit.jsonl")
            self.assertIsInstance(log, RtOk)
            events = [e["event"] for e in log.value]
            self.assertEqual(events[:5], ["RunStarted", "CapabilityCall", "CapabilityCall", "CapabilityCall", "RunFinished"])

    def test_denied_when_nobody_answers(self):
        with TmpDir() as tmp:
            rt = Runtime(stamped(tmp), approver=lambda prompt: False, echo=False)
            out = rt.call("submit_expense", {"amount": 900, "category": "equipment", "note": "laptop"})
            self.assertEqual(out.result["ok"]["tag"], "Denied")
            self.assertEqual(out.calls, ["boss.approve"])
            rt.close()

    def test_only_entrypoints_and_typed_args(self):
        with TmpDir() as tmp:
            rt = Runtime(stamped(tmp), echo=False)
            self.assertIn("not an entrypoint", rt.call("needs_approval", [10]).error)
            self.assertIn("BadArguments", rt.call("submit_expense", {"amount": "9"}).error)
            self.assertIn("BadArguments", rt.call("submit_expense", {"amount": True, "category": "x", "note": "y"}).error)
            rt.close()

    def test_tampered_audit_log_stops_the_runtime(self):
        with TmpDir() as tmp:
            p = stamped(tmp)
            rt = Runtime(p, approver=lambda s: True, echo=False)
            rt.call("lookup_expense", {"key": "k"})
            rt.close()
            log = p.state / "audit.jsonl"
            log.write_text(log.read_text().replace('"k"', '"j"'), encoding="utf-8")
            with self.assertRaises(RuntimeError):
                Runtime(p, echo=False)

    def test_call_budget(self):
        with TmpDir() as tmp:
            p = Project(copy_example(tmp))
            m = json.loads(p.read().manifest)
            m["capabilities"]["clock.today"]["config"] = {"max_calls": 1}
            (p.root / "vectocheck.json").write_text(json.dumps(m), encoding="utf-8")
            p.stamp(p.read())
            rt = Runtime(p, echo=False)
            # One call per run is fine; the budget resets for each run.
            for _ in range(2):
                self.assertTrue(rt.call("submit_expense", {"amount": 5, "category": "meals", "note": "a"}).ok)
            rt.close()


class TestAdapters(unittest.TestCase):
    def ctx(self, tmp):
        return AdapterContext(Path(tmp), Path(tmp) / ".vectocheck", console=lambda s: None)

    def test_fs_confinement(self):
        with TmpDir() as tmp:
            ctx = self.ctx(tmp)
            w = CATALOG["fs.write_text"].make({"root": "data"}, ctx)
            r = CATALOG["fs.read_text"].make({"root": "data", "max_bytes": 10}, ctx)
            ls = CATALOG["fs.list"].make({"root": "data"}, ctx)
            self.assertEqual(w("notes/a.txt", "hello").name, "Ok")
            self.assertEqual(r("notes/a.txt").args[0], "hello")
            self.assertEqual(ls("notes").args[0], ("notes/a.txt",))
            for bad in ("../x", "/etc/passwd", "notes/../../x", "a\\b", "C:/x"):
                self.assertEqual(r(bad).name, "Err", bad)
                self.assertEqual(w(bad, "x").name, "Err", bad)
            secret = Path(tmp) / "secret.txt"
            secret.write_text("s3cret")
            try:
                os.symlink(secret, Path(tmp) / "data" / "link.txt")
                self.assertEqual(r("link.txt").args[0], "PathEscapesRoot")
            except OSError as exc:
                if not (os.name == "nt" and getattr(exc, "winerror", None) == 1314):
                    raise
            self.assertEqual(w("big.txt", "x" * 2000).name, "Ok")
            self.assertIn("FileTooLarge", r("big.txt").args[0])

    def test_http_allowlist(self):
        class FakeResp(io.BytesIO):
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        class FakeOpener:
            def __init__(self):
                self.urls = []

            def open(self, req, timeout):
                self.urls.append(req.full_url)
                return FakeResp(b"rates")
        with TmpDir() as tmp:
            ctx = self.ctx(tmp)
            ctx.opener = FakeOpener()
            get = CATALOG["http.get_text"].make({"allow_hosts": ["api.example.com", ".data.org"]}, ctx)
            self.assertEqual(get("https://api.example.com/v1").args[0], "rates")
            self.assertEqual(get("https://x.data.org/").args[0], "rates")
            for bad in ("http://api.example.com/", "https://evil.com/", "https://data.org/",
                        "https://api.example.com.evil.com/", "https://user:pw@api.example.com/", "file:///etc/passwd"):
                self.assertEqual(get(bad).name, "Err", bad)
            self.assertEqual(len(ctx.opener.urls), 2)

    def test_kv(self):
        with TmpDir() as tmp:
            ctx = self.ctx(tmp)
            put = CATALOG["kv.put"].make({"namespace": "a"}, ctx)
            get_a = CATALOG["kv.get"].make({"namespace": "a"}, ctx)
            get_b = CATALOG["kv.get"].make({"namespace": "b"}, ctx)
            keys = CATALOG["kv.keys"].make({"namespace": "a"}, ctx)
            put("k1", "v")
            self.assertEqual(get_a("k1").args[0].args, ("v",))
            self.assertEqual(get_b("k1").args[0].name, "None")
            self.assertEqual(keys("k").args[0], ("k1",))
            ctx.close()

    def test_llm_adapter_errors_become_err(self):
        def factory(cfg):
            def f(p):
                raise RuntimeError("no credentials")
            return f
        with TmpDir() as tmp:
            ctx = self.ctx(tmp)
            ctx.llm_factory = factory
            res = CATALOG["llm.complete"].make({}, ctx)("hi")
            self.assertEqual(res.name, "Err")


class TestServe(unittest.TestCase):
    def test_local_json_api(self):
        with TmpDir() as tmp:
            rt = Runtime(stamped(tmp), approver=lambda s: False, echo=False)
            srv = make_server(rt, port=0)
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                base = f"http://127.0.0.1:{port}"
                info = json.loads(urllib.request.urlopen(base + "/").read())
                self.assertIn("submit_expense", info["entrypoints"])

                def post(path, body, ctype="application/json"):
                    req = urllib.request.Request(base + path, data=json.dumps(body).encode(), method="POST",
                                                 headers={"Content-Type": ctype})
                    try:
                        r = urllib.request.urlopen(req)
                        return r.status, json.loads(r.read())
                    except urllib.error.HTTPError as e:
                        return e.code, json.loads(e.read())
                code, body = post("/call/submit_expense", {"amount": 50, "category": "meals", "note": "tea"})
                self.assertEqual(code, 200)
                self.assertEqual(body["result"]["ok"]["tag"], "Saved")
                self.assertEqual(post("/call/submit_expense", {}, "text/plain")[0], 415)
                self.assertEqual(post("/call/needs_approval", [1])[0], 422)
            finally:
                srv.shutdown()
                srv.server_close()
                rt.close()

    def test_refuses_non_loopback(self):
        with TmpDir() as tmp:
            rt = Runtime(stamped(tmp), echo=False)
            with self.assertRaises(ValueError):
                make_server(rt, host="0.0.0.0")
            rt.close()


class TestCliArgs(unittest.TestCase):
    def test_key_value_args(self):
        self.assertEqual(parse_kv_args(["amount=900", "note=new laptop", "ok=true"]),
                         {"amount": 900, "note": "new laptop", "ok": True})
        self.assertEqual(parse_kv_args(['{"a": 1}']), {"a": 1})
        self.assertEqual(parse_kv_args(["zip=02134"]), {"zip": "02134"})


if __name__ == "__main__":
    unittest.main()
