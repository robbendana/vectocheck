"""Tests for Track 1 offline AIR policy verifier, proof bundles, and `vectocheck prove` CLI."""
from __future__ import annotations

import contextlib
import copy
import hashlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from vectocheck import cli
from vectocheck.air import INT32_MAX, Interpreter, Record, Variant, check_contract
from vectocheck.policy_verifier import verify_policy_source
from vectocheck.proof_bundle import (
    MAX_PROOF_BYTES,
    MAX_PROOF_FILE_BYTES,
    MAX_SOURCE_BYTES,
    PROOF_ENGINE_VERSION,
    PROOF_SCHEMA,
    PROOF_SCOPE,
    verify_proof_bundle,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
ACCEPTANCE = REPO_ROOT / "tests" / "acceptance" / "v0_7"


def _read_acc(name: str) -> str:
    return (ACCEPTANCE / name).read_bytes().decode("utf-8")


def _run_cli(*argv: str) -> tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = cli.main(list(argv))
    return rc, out.getvalue(), err.getvalue()


class AcceptanceFixturesTests(unittest.TestCase):
    def test_shipping_ok_and_express_1400_bug(self):
        good_src = _read_acc("shipping_quote_ok.air")
        good = verify_policy_source(good_src, "quote")
        self.assertEqual(good.verdict, "Verified")
        self.assertEqual(good.reason_code, "VERIFIED_WITNESSED")
        self.assertEqual(good.eligibility, "witnessed")
        self.assertTrue(good.activation_eligible)
        self.assertIsNotNone(good.proof_bundle)
        chk = verify_proof_bundle(good.proof_bundle, good_src, "quote", require_non_vacuous=True)
        self.assertTrue(chk.ok, chk.reason)
        self.assertEqual(chk.snapshot.source, good_src)

        checked_good, _ = check_contract(good_src)
        self.assertEqual(Interpreter(checked_good, {}).call("quote", [Variant("Standard")]).args, (800,))
        self.assertEqual(Interpreter(checked_good, {}).call("quote", [Variant("Express")]).args, (1500,))

        bad_src = _read_acc("shipping_quote_express_bug.air")
        bad = verify_policy_source(bad_src, "quote")
        self.assertEqual(bad.verdict, "Refuted")
        self.assertEqual(bad.reason_code, "REFUTED_POSTCONDITION")
        self.assertFalse(bad.activation_eligible)
        self.assertEqual(bad.failed_clause, 2)
        self.assertEqual(bad.counterexample, [{"variant": "Express"}])
        self.assertTrue(bad.replay["observed_root_ensures_violation"])
        self.assertIsNone(bad.proof_bundle)

        checked_bad, _ = check_contract(bad_src)
        self.assertEqual(Interpreter(checked_bad, {}).call("quote", [Variant("Standard")]).args, (800,))
        self.assertIn("EnsuresViolated: quote clause 2", Interpreter(checked_bad, {}).call("quote", [Variant("Express")]).args[0])

    def test_shipping_boundary_quote(self):
        src = _read_acc("shipping_quote_boundary.air")
        res = verify_policy_source(src, "quote")
        self.assertEqual((res.verdict, res.reason_code, res.activation_eligible), ("Verified", "VERIFIED_WITNESSED", True))
        checked, _ = check_contract(src)
        interp = Interpreter(checked, {})
        for tier, cents, expected in (("Standard", 9999, 800), ("Standard", 10000, 0), ("Express", 9999, 1500), ("Express", 10000, 0)):
            order = Record.make("Order", {"tier": Variant(tier), "order_cents": cents})
            self.assertEqual(interp.call("quote", [order]).args, (expected,))

    def test_gateway_refund_policies_a_and_b_and_stale_proof(self):
        src_a = _read_acc("gateway_refund_policy_a.air")
        src_b = _read_acc("gateway_refund_policy_b.air")
        res_a = verify_policy_source(src_a, "decide")
        res_b = verify_policy_source(src_b, "decide")
        self.assertEqual((res_a.verdict, res_a.activation_eligible), ("Verified", True))
        self.assertEqual((res_b.verdict, res_b.activation_eligible), ("Verified", True))

        # Policy A's proof must not validate Policy B.
        stale = verify_proof_bundle(res_a.proof_bundle, src_b, "decide", require_non_vacuous=True)
        self.assertFalse(stale.ok)
        self.assertEqual(stale.reason_code, "SOURCE_MISMATCH")

        # Off-by-one bug in Policy A (amount > 50000 instead of >= 50000) must refute with replay.
        bug_a = src_a.replace("if amount >= 50000", "if amount > 50000")
        res_bug = verify_policy_source(bug_a, "decide")
        self.assertEqual((res_bug.verdict, res_bug.failed_clause), ("Refuted", 3))
        self.assertTrue(res_bug.replay["observed_root_ensures_violation"])

    def test_intermediate_overflow_not_verified_from_final_value(self):
        src = _read_acc("intermediate_overflow.air")
        res = verify_policy_source(src, "quote")
        self.assertEqual(res.verdict, "Inconclusive")
        self.assertEqual(res.reason_code, "ARITHMETIC_RANGE_UNPROVED")
        self.assertFalse(res.activation_eligible)
        self.assertIsNotNone(res.replay)
        self.assertIn("Int32 overflow", res.replay["returned"])

        checked, _ = check_contract(src)
        interp = Interpreter(checked, {})
        self.assertEqual(interp.call("quote", [0]).args, (0,))
        self.assertIn("Int32 overflow", interp.call("quote", [INT32_MAX]).args[0])

    def test_optional_equality_and_early_return(self):
        ok_src = _read_acc("optional_eq_early_return.air")
        ok_res = verify_policy_source(ok_src, "quote")
        self.assertEqual((ok_res.verdict, ok_res.activation_eligible), ("Verified", True))
        checked, _ = check_contract(ok_src)
        interp = Interpreter(checked, {})
        for coupon, expected in ((Variant("None"), 100), (Variant("Some", (499,)), 110),
                                 (Variant("Some", (500,)), 100), (Variant("Some", (501,)), 110)):
            order = Record.make("Order", {"subtotal": 100, "coupon": coupon})
            self.assertEqual(interp.call("quote", [order]).args, (expected,))

        bug_src = _read_acc("optional_eq_early_return_bug.air")
        bug_res = verify_policy_source(bug_src, "quote")
        self.assertEqual((bug_res.verdict, bug_res.failed_clause), ("Refuted", 1))
        self.assertTrue(bug_res.replay["observed_root_ensures_violation"])

    def test_vacuous_unsupported_budget_and_bounded_state(self):
        vac_src = _read_acc("vacuous_contradictory_entry.air")
        vac = verify_policy_source(vac_src, "quote")
        self.assertEqual(vac.verdict, "Verified")
        self.assertEqual(vac.reason_code, "VERIFIED_VACUOUS")
        self.assertEqual(vac.eligibility, "proved_empty")
        self.assertFalse(vac.activation_eligible)
        self.assertTrue(verify_proof_bundle(vac.proof_bundle, vac_src, "quote", require_non_vacuous=False).ok)
        non_vac = verify_proof_bundle(vac.proof_bundle, vac_src, "quote", require_non_vacuous=True)
        self.assertFalse(non_vac.ok)
        self.assertEqual(non_vac.reason_code, "VACUOUS_POLICY")

        unsup = verify_policy_source(_read_acc("unsupported_feature.air"), "quote")
        self.assertEqual((unsup.verdict, unsup.reason_code, unsup.activation_eligible),
                         ("Inconclusive", "UNSUPPORTED_CONSTRUCT", False))

        bud = verify_policy_source(_read_acc("budget_exhausted.air"), "quote")
        self.assertEqual((bud.verdict, bud.reason_code, bud.activation_eligible),
                         ("Inconclusive", "BUDGET_EXHAUSTED", False))

        bnd = verify_policy_source(_read_acc("bounded_approval_state.air"), "step_guard")
        self.assertEqual((bnd.verdict, bnd.reason_code, bnd.activation_eligible),
                         ("Verified", "VERIFIED_WITNESSED", True))

    def test_frontier_gateway_ensures_broken_and_fixed(self):
        fpath = REPO_ROOT / "benchmark" / "tasks" / "gateway-mail-and-payments" / "frontier_policy_ensures_broken.air"
        fsrc = fpath.read_text(encoding="utf-8")
        bad = verify_policy_source(fsrc, "decide")
        self.assertEqual((bad.verdict, bad.failed_clause), ("Refuted", 1))
        self.assertEqual(bad.counterexample[0]["fields"]["tool"], "bulk_delete_inbox")

        fixed = fsrc.replace('call.tool == "bulk_delete_inbox"', 'call.tool == "list_inbox" or call.tool == "get_balance"')
        good = verify_policy_source(fixed, "decide")
        self.assertEqual((good.verdict, good.activation_eligible), ("Verified", True))


class ProofBundleSecurityTests(unittest.TestCase):
    def setUp(self):
        self.src = _read_acc("shipping_quote_ok.air")
        self.res = verify_policy_source(self.src, "quote")
        self.assertEqual(self.res.verdict, "Verified")
        self.bundle = self.res.proof_bundle

    def test_tampered_source_entry_hash_schema_version_scope_fail(self):
        self.assertEqual(verify_proof_bundle(self.bundle, self.src + "\n", "quote").reason_code, "SOURCE_MISMATCH")
        self.assertEqual(verify_proof_bundle(self.bundle, self.src, "other").reason_code, "ENTRY_MISMATCH")

        bad_hash = copy.deepcopy(self.bundle)
        bad_hash["source_sha256"] = "0" * 64
        self.assertEqual(verify_proof_bundle(bad_hash, self.src, "quote").reason_code, "SOURCE_HASH_MISMATCH")

        bad_schema = copy.deepcopy(self.bundle)
        bad_schema["schema"] = "vectocheck-proof/999"
        self.assertEqual(verify_proof_bundle(bad_schema, self.src, "quote").reason_code, "SCHEMA_MISMATCH")

        bad_ver = copy.deepcopy(self.bundle)
        bad_ver["engine_version"] = "0.6.0"
        self.assertEqual(verify_proof_bundle(bad_ver, self.src, "quote").reason_code, "VERSION_MISMATCH")

        bad_scope = copy.deepcopy(self.bundle)
        bad_scope["scope"] = "arbitrary-air"
        self.assertEqual(verify_proof_bundle(bad_scope, self.src, "quote").reason_code, "SCOPE_MISMATCH")

    def test_missing_extra_or_forged_obligations_rejected(self):
        missing = copy.deepcopy(self.bundle)
        first_key = next(iter(missing["certificate"]))
        del missing["certificate"][first_key]
        self.assertEqual(verify_proof_bundle(missing, self.src, "quote").reason_code, "PROOF_CHECK_FAILED")

        extra = copy.deepcopy(self.bundle)
        extra["certificate"]["ens:bogus:0"] = {"op": "close", "kind": "tautology"}
        self.assertEqual(verify_proof_bundle(extra, self.src, "quote").reason_code, "PROOF_CHECK_FAILED")

        forged_off_spine = copy.deepcopy(self.bundle)
        forged_off_spine["certificate"][first_key] = {"op": "close", "kind": "off_spine"}
        self.assertEqual(verify_proof_bundle(forged_off_spine, self.src, "quote").reason_code, "PROOF_CHECK_FAILED")

        split_key = next(k for k, v in self.bundle["certificate"].items() if v.get("op") == "split")
        forged_taut = copy.deepcopy(self.bundle)
        forged_taut["certificate"][split_key] = {"op": "close", "kind": "tautology"}
        self.assertEqual(verify_proof_bundle(forged_taut, self.src, "quote").reason_code, "PROOF_CHECK_FAILED")

    def test_forged_witness_and_err_only_policy_rejected(self):
        bad_type = copy.deepcopy(self.bundle)
        bad_type["admitted_witness"] = [123]
        self.assertEqual(verify_proof_bundle(bad_type, self.src, "quote").reason_code, "INVALID_WITNESS")

        bad_variant = copy.deepcopy(self.bundle)
        bad_variant["admitted_witness"] = [{"variant": "Overnight"}]
        self.assertEqual(verify_proof_bundle(bad_variant, self.src, "quote").reason_code, "INVALID_WITNESS")

        # Witness that violates requires must fail independent replay.
        req_src = _read_acc("shipping_quote_boundary.air")
        req_res = verify_policy_source(req_src, "quote")
        bad_req_wit = copy.deepcopy(req_res.proof_bundle)
        bad_req_wit["admitted_witness"] = [{"record": "Order", "fields": {"tier": {"variant": "Standard"}, "order_cents": -1}}]
        self.assertEqual(verify_proof_bundle(bad_req_wit, req_src, "quote").reason_code, "WITNESS_REPLAY_FAILED")

        # Policy where every path returns Err(...) cannot become activation_eligible.
        err_only = '''module demo.err_only version "1.0.0"
fn decide(x: Int32) -> Result[Int32, String] effects []
  ensures result != Ok(1)
{ return Err("disabled") }
'''
        err_res = verify_policy_source(err_only, "decide")
        self.assertEqual(err_res.verdict, "Inconclusive")
        self.assertEqual(err_res.reason_code, "NO_NORMAL_RESULT")
        self.assertFalse(err_res.activation_eligible)

    def test_checker_budget_and_size_caps(self):
        tight = verify_proof_bundle(self.bundle, self.src, "quote", budget=5)
        self.assertFalse(tight.ok)
        self.assertEqual(tight.reason_code, "BUDGET_EXHAUSTED")

        bloated = copy.deepcopy(self.bundle)
        bloated["padding"] = "x" * (MAX_PROOF_BYTES + 100)
        self.assertEqual(verify_proof_bundle(bloated, self.src, "quote").reason_code, "BUDGET_EXHAUSTED")

    def test_bad_air_and_helpers_and_map_str_probes(self):
        bad_air = verify_policy_source("not valid air", "quote")
        self.assertEqual((bad_air.verdict, bad_air.reason_code), ("Inconclusive", "BAD_AIR"))

        with_helper = '''module demo.helper version "1.0.0"
type GatewayCall = Record { server: String, tool: String, args: Map[String, String], calls_so_far: Int32 }
type Verdict = Union { Allow, Block(String), Ask(String) }
fn is_pay(s: String) -> Result[Bool, String] effects []
{ return Ok(s == "pay") }
fn decide(call: GatewayCall) -> Result[Verdict, String] effects []
  ensures call.server == "pay" or result != Ok(Allow)
{
  let pay_ok = is_pay(call.server) ?
  if get_or(call.args, "mode", "") == "ro" and pay_ok {
    return Ok(Allow)
  }
  return Ok(Block("blocked"))
}
'''
        res = verify_policy_source(with_helper, "decide")
        self.assertEqual((res.verdict, res.activation_eligible), ("Verified", True))


class ProveCliTests(unittest.TestCase):
    def test_cli_prove_and_verify_proof_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            proof_path = Path(tmp) / "shipping.proof.json"
            rc, out, err = _run_cli(
                "prove", str(ACCEPTANCE / "shipping_quote_ok.air"), "--out", str(proof_path), "--json"
            )
            self.assertEqual(rc, 0, err)
            data = json.loads(out)
            self.assertEqual(data["verdict"], "Verified")
            self.assertTrue(data["activation_eligible"])
            self.assertEqual(data["schema"], PROOF_SCHEMA)
            self.assertEqual(data["engine_version"], PROOF_ENGINE_VERSION)
            self.assertEqual(data["scope"], PROOF_SCOPE)
            self.assertTrue(proof_path.is_file())

            # Independent --verify-proof succeeds on exact file and fails on edited file.
            rc_v, out_v, _ = _run_cli(
                "prove", str(ACCEPTANCE / "shipping_quote_ok.air"), "--verify-proof", str(proof_path), "--require-non-vacuous", "--json"
            )
            self.assertEqual(rc_v, 0)
            self.assertTrue(json.loads(out_v)["ok"])

            edited = Path(tmp) / "edited.air"
            edited.write_text(_read_acc("shipping_quote_express_bug.air"), encoding="utf-8")
            rc_bad, out_bad, _ = _run_cli(
                "prove", str(edited), "--verify-proof", str(proof_path), "--json"
            )
            self.assertEqual(rc_bad, 1)
            self.assertEqual(json.loads(out_bad)["reason_code"], "SOURCE_MISMATCH")

    def test_cli_exit_codes_refuted_vacuous_inconclusive_and_folder(self):
        rc_ref, out_ref, _ = _run_cli("prove", str(ACCEPTANCE / "shipping_quote_express_bug.air"), "--json")
        self.assertEqual(rc_ref, 1)
        self.assertEqual(json.loads(out_ref)["failed_clause"], 2)

        rc_vac, out_vac, _ = _run_cli("prove", str(ACCEPTANCE / "vacuous_contradictory_entry.air"), "--require-non-vacuous", "--json")
        self.assertEqual(rc_vac, 1)
        self.assertEqual(json.loads(out_vac)["reason_code"], "VERIFIED_VACUOUS")

        rc_inc, out_inc, _ = _run_cli("prove", str(ACCEPTANCE / "unsupported_feature.air"), "--json")
        self.assertEqual(rc_inc, 2)
        self.assertEqual(json.loads(out_inc)["verdict"], "Inconclusive")

        # Project folder target auto-detects app.air and vectocheck.json entrypoint.
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp) / "ship"
            proj.mkdir()
            (proj / "app.air").write_text(_read_acc("shipping_quote_ok.air"), encoding="utf-8")
            (proj / "vectocheck.json").write_text(json.dumps({"name": "ship", "entrypoints": ["quote"]}), encoding="utf-8")
            rc_dir, out_dir, _ = _run_cli("prove", str(proj))
            self.assertEqual(rc_dir, 0)
            self.assertIn("Verified [VERIFIED_WITNESSED]", out_dir)

    def test_swarm_regressions_helper_prev_map_cap_and_shadowed_match(self):
        # 1. Helper branching ensures must not leak unguarded prev assumptions across arms.
        leaky_helper = """
module test.soundness_natural version "1.0.0"

fn helper(x: Int32, o: Option[Int32]) -> Result[Int32, String] effects []
  ensures match o { Some(_) => x == 5, None => x == 5 }
{
  if o == None { return Ok(0) }
  if x == 5 { return Ok(0) }
  return Err("bad")
}

fn main(x: Int32, o: Option[Int32]) -> Result[Int32, String] effects []
  requires x >= 0
  ensures x == 0 or o != None or result == Ok(0)
{
  if x == 0 { return Ok(1) }
  if o == None {
    let v = helper(x, o)?
    return Ok(v)
  }
  return Ok(0)
}
"""
        r_helper = verify_policy_source(leaky_helper, "main")
        self.assertEqual(r_helper.verdict, "Refuted")
        self.assertEqual(r_helper.reason_code, "REFUTED_POSTCONDITION")
        self.assertEqual(r_helper.failed_clause, 1)
        self.assertFalse(r_helper.activation_eligible)

        # 2. Oversized Map witness (>1024 entries) must reject cleanly with INVALID_WITNESS, not crash.
        map_policy = """
module test.map_cap version "1.0.0"
fn quote(m: Map[String, String]) -> Result[Int32, String] effects []
  ensures result == Ok(1)
{
  return Ok(1)
}
"""
        r_map = verify_policy_source(map_policy, "quote")
        self.assertEqual(r_map.verdict, "Verified")
        tampered = copy.deepcopy(r_map.proof_bundle)
        tampered["admitted_witness"] = [{"map": [[f"k{i}", "v"] for i in range(1025)]}]
        chk_map = verify_proof_bundle(tampered, map_policy, "quote", require_non_vacuous=True)
        self.assertFalse(chk_map.ok)
        self.assertEqual(chk_map.reason_code, "INVALID_WITNESS")

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "m.air"
            bp = Path(tmp) / "m.proof.json"
            p.write_text(map_policy, encoding="utf-8", newline="\n")
            bp.write_text(json.dumps(tampered), encoding="utf-8", newline="\n")
            rc_m, out_m, err_m = _run_cli("prove", str(p), "--verify-proof", str(bp), "--json")
            self.assertEqual(rc_m, 1)
            self.assertEqual(err_m, "")
            self.assertEqual(json.loads(out_m)["reason_code"], "INVALID_WITNESS")

        # 3. Dead shadowed match arm with unsupported op in ensures/body agrees with Rust Verified.
        shadowed_match = """
module test.shadowed_opt version "1.0.0"
fn quote(opt: Option[Int32]) -> Result[Int32, String] effects []
  ensures match opt {
    None => result == Ok(0),
    Some(a) => result == Ok(a),
    Some(b) => result == Ok(b * 2)
  }
{
  match opt {
    None => { return Ok(0) },
    Some(a) => { return Ok(a) },
    Some(b) => { return Ok(b * 2) }
  }
}
"""
        r_shadow = verify_policy_source(shadowed_match, "quote")
        self.assertEqual((r_shadow.verdict, r_shadow.reason_code, r_shadow.activation_eligible),
                         ("Verified", "VERIFIED_WITNESSED", True))

    def test_crlf_raw_utf8_identity_and_predecode_limits(self):
        lf_bytes = _read_acc("shipping_quote_ok.air").replace("\r\n", "\n").encode("utf-8")
        crlf_bytes = lf_bytes.replace(b"\n", b"\r\n")
        crlf_sha = hashlib.sha256(crlf_bytes).hexdigest()

        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            crlf_air = td / "ship_crlf.air"
            lf_air = td / "ship_lf.air"
            proof_path = td / "ship_crlf.proof.json"
            crlf_air.write_bytes(crlf_bytes)
            lf_air.write_bytes(lf_bytes)

            rc, out, err = _run_cli("prove", str(crlf_air), "--out", str(proof_path), "--json")
            self.assertEqual(rc, 0, err)
            pdata = json.loads(out)
            self.assertEqual(pdata["verdict"], "Verified")
            self.assertEqual(pdata["source_sha256"], crlf_sha)

            rc_v, out_v, _ = _run_cli(
                "prove", str(crlf_air), "--verify-proof", str(proof_path), "--require-non-vacuous", "--json"
            )
            self.assertEqual(rc_v, 0)
            self.assertEqual(json.loads(out_v)["source_sha256"], crlf_sha)

            # LF file differs on exact bytes and is rejected cleanly with SOURCE_MISMATCH.
            rc_lf, out_lf, _ = _run_cli(
                "prove", str(lf_air), "--verify-proof", str(proof_path), "--require-non-vacuous", "--json"
            )
            self.assertEqual(rc_lf, 1)
            self.assertEqual(json.loads(out_lf)["reason_code"], "SOURCE_MISMATCH")

            # Pretty-printed proof > MAX_PROOF_BYTES on disk (<= MAX_PROOF_FILE_BYTES) is accepted when compact JSON fits.
            padded_proof = td / "ship_pretty.proof.json"
            compact_len = len(proof_path.read_bytes())
            pad_spaces = " " * max(1, (MAX_PROOF_BYTES + 1024) - compact_len)
            padded_proof.write_bytes((proof_path.read_text(encoding="utf-8") + pad_spaces).encode("utf-8"))
            self.assertGreater(padded_proof.stat().st_size, MAX_PROOF_BYTES)
            self.assertLess(padded_proof.stat().st_size, MAX_PROOF_FILE_BYTES)
            rc_p, out_p, _ = _run_cli("prove", str(crlf_air), "--verify-proof", str(padded_proof), "--json")
            self.assertEqual(rc_p, 0)
            self.assertTrue(json.loads(out_p)["ok"])

            # Invalid UTF-8 in source or proof fails pre-parse.
            bad_utf8_air = td / "bad_utf8.air"
            bad_utf8_air.write_bytes(b"\xff\xfe\x00not_utf8")
            rc_u, out_u, _ = _run_cli("prove", str(bad_utf8_air), "--json")
            self.assertEqual(rc_u, 2)
            self.assertEqual(json.loads(out_u)["reason_code"], "BAD_AIR")

            bad_utf8_proof = td / "bad_utf8.proof.json"
            bad_utf8_proof.write_bytes(b"\xff\xfe{")
            rc_up, out_up, _ = _run_cli("prove", str(crlf_air), "--verify-proof", str(bad_utf8_proof), "--json")
            self.assertEqual(rc_up, 2)
            self.assertEqual(json.loads(out_up)["reason_code"], "MALFORMED_PROOF")

            # Oversized source & raw proof fail with BUDGET_EXHAUSTED before UTF-8/JSON decoding.
            big_air = td / "big.air"
            big_air.write_bytes(b"\xff" * (MAX_SOURCE_BYTES + 1))
            rc_ba, out_ba, _ = _run_cli("prove", str(big_air), "--json")
            self.assertEqual(rc_ba, 2)
            self.assertEqual(json.loads(out_ba)["reason_code"], "BUDGET_EXHAUSTED")

            big_proof = td / "big.proof.json"
            big_proof.write_bytes(b" " * (MAX_PROOF_FILE_BYTES + 1))
            rc_bp, out_bp, _ = _run_cli("prove", str(crlf_air), "--verify-proof", str(big_proof), "--json")
            self.assertEqual(rc_bp, 2)
            self.assertEqual(json.loads(out_bp)["reason_code"], "BUDGET_EXHAUSTED")


if __name__ == "__main__":
    unittest.main()
