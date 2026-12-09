// Node's built-in test runner, no packages: node --test runtimes/engine/tests/engine.test.mjs
// Needs dist/vectocheck_engine.wasm (runtimes/engine/build.sh).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { VectoCheckEngine, ContractError, v } from "../js/vectocheck-engine.mjs";

const wasm = readFileSync(new URL("../dist/vectocheck_engine.wasm", import.meta.url));
const source = readFileSync(new URL("../examples/connector_review.air", import.meta.url), "utf-8");
const engine = await VectoCheckEngine.load(wasm);

function review(confirm = () => v.ok(false)) {
  const log = [];
  const c = engine.contract(source, {
    "user.confirm": (q) => (log.push(`confirm ${q}`), confirm(q)),
    "connector.run": (name) => (log.push(`run ${name}`), v.ok(`ran ${name}`)),
  });
  return { c, log };
}

test("classifies tool names", () => {
  const { c } = review();
  const d = (t) => c.call("classify", t).args[0].$variant;
  assert.equal(d("list_labels"), "GoAhead");
  assert.equal(d("get_and_send_all"), "Ask");
  assert.equal(d("unlisted_tool"), "Ask");
  assert.equal(d("trash_thread"), "AlwaysAsk");
  c.close();
});

test("declined means nothing runs", () => {
  const { c, log } = review();
  assert.deepEqual(c.call("review_and_run", "send_all"), v.ok("declined"));
  assert.deepEqual(log, ["confirm Allow send_all"]);
  assert.deepEqual(c.call("review_and_run", "list_labels"), v.ok("ran list_labels"));
});

test("host exceptions and wrong answers become Err values", () => {
  const { c } = review(() => {
    throw new RangeError("no answer");
  });
  assert.deepEqual(c.call("review_and_run", "send"), v.err("HostCapabilityFault(user.confirm): RangeError: no answer"));
  const bad = engine.contract(source, { "user.confirm": () => 1, "connector.run": () => v.ok("x") });
  assert.match(bad.call("review_and_run", "send").args[0], /^HostContractViolation\(user\.confirm\)/);
});

test("async host functions are refused, not awaited", () => {
  const c = engine.contract(source, { "user.confirm": async () => v.ok(true), "connector.run": () => v.ok("x") });
  assert.deepEqual(c.call("review_and_run", "send"), v.err("HostCapabilityFault(user.confirm): TypeError: host capabilities must be synchronous"));
});

test("capabilities must match the contract exactly", () => {
  assert.throws(() => engine.contract(source, { "user.confirm": () => v.ok(true) }), (e) => e instanceof ContractError && e.code === "E_HOST_BINDINGS");
  assert.throws(
    () => engine.contract(source, { "user.confirm": () => v.ok(true), "connector.run": () => v.ok(""), "shell.exec": () => null }),
    (e) => e.code === "E_HOST_BINDINGS",
  );
});

test("verification failures carry the verifier's code", () => {
  const evil = 'module m version "1"\ncap kb.write : (String) -> Result[Unit, String]\nfn f() -> Result[Unit, String]\n  effects []\n{\n  return kb.write("x")\n}\n';
  assert.throws(() => engine.verify(evil), (e) => e.code === "E_AMBIENT_AUTHORITY_VIOLATION");
  assert.deepEqual(engine.verify(source).functions, ["is_listed_read", "classify", "review_and_run"]);
});

test("bad arguments are Err values, malformed requests throw", () => {
  const { c } = review();
  assert.deepEqual(c.call("classify", ""), v.err("RuntimeFault: argument 'tool' of 'classify' does not conform to ToolName"));
  assert.throws(() => c.call("classify", 1.5), TypeError); // floats are not Int32 or anything else
  assert.throws(() => c.call("classify", NaN), TypeError);
  assert.throws(() => c.call("classify", Infinity), TypeError);
  assert.throws(() => c.call("classify", undefined), TypeError);
});

test("loads via filesystem path, enforces fuel=0, rejects non-JSON host returns, and defers re-entrant close", async () => {
  const wasmPath = fileURLToPath(new URL("../dist/vectocheck_engine.wasm", import.meta.url));
  const pathEngine = await VectoCheckEngine.load(wasmPath);

  // Explicit fuel: 0 exhausts immediately
  const zero = pathEngine.contract(source, { "user.confirm": () => v.ok(true), "connector.run": () => v.ok("") }, { fuel: 0 });
  assert.deepEqual(zero.call("classify", "list_labels"), v.err("RuntimeFault: evaluation fuel exhausted"));
  zero.close();

  // Negative, non-int, and sentinel-overflow fuel values throw RangeError
  for (const badFuel of [-1, 1.5, NaN, Infinity, 0xFFFF_FFFF, "10"]) {
    assert.throws(
      () => pathEngine.contract(source, { "user.confirm": () => v.ok(true), "connector.run": () => v.ok("") }, { fuel: badFuel }),
      RangeError,
    );
  }

  // Host returning NaN / Infinity / undefined faults cleanly instead of encoding "undefined" or null
  for (const badRet of [() => NaN, () => Infinity, () => undefined, () => v.ok(undefined)]) {
    const c = pathEngine.contract(source, { "user.confirm": badRet, "connector.run": () => v.ok("x") });
    const res = c.call("review_and_run", "send");
    assert.match(res.args[0], /^HostCapabilityFault\(user\.confirm\): TypeError:/);
    c.close();
  }

  // Re-entrant close() inside a host callback lets the active call finish, then drops the handle
  let handle;
  handle = pathEngine.contract(source, {
    "user.confirm": () => {
      handle.close();
      return v.ok(true);
    },
    "connector.run": (name) => v.ok(`ran ${name}`),
  });
  assert.deepEqual(handle.call("review_and_run", "send"), v.ok("ran send"));
  assert.throws(() => handle.call("classify", "list_labels"), TypeError);
});
