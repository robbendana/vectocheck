// Conformance runner: the same JSON-lines protocol as `vectocheck-run`, executed by the WebAssembly
// engine. tests/redteam/fuzz/runtime_differential_fuzzer.py uses it to hold the Wasm build to
// the Python interpreter's exact answers.
//
// Usage: node conformance.mjs <vectocheck_engine.wasm> < requests.jsonl > answers.jsonl
import { readFileSync } from "node:fs";
import { VectoCheckEngine, ContractError } from "./vectocheck-engine.mjs";

class HostFault extends Error {
  constructor(m) {
    super(m);
    this.name = "HostFault";
  }
}

const engine = await VectoCheckEngine.load(readFileSync(process.argv[2]));
const out = [];
for (const line of readFileSync(0, "utf-8").split("\n")) {
  if (!line.trim()) continue;
  const req = JSON.parse(line);
  let info;
  try {
    info = engine.verify(req.source);
  } catch (e) {
    if (!(e instanceof ContractError)) throw e;
    out.push(JSON.stringify({ load: { error: { code: e.code, message: e.message, line: e.line } } }));
    continue;
  }
  const script = req.host || {};
  const calls = [];
  const caps = {};
  for (const cap of info.capabilities) {
    let i = 0;
    caps[cap] = (...args) => {
      calls.push([cap, args]);
      const items = script[cap] || [];
      if (i >= items.length) throw new HostFault("no scripted response");
      const r = items[i++];
      if ("fault" in r) throw new HostFault(r.fault);
      return r.value;
    };
  }
  const contract = engine.contract(req.source, caps, { fuel: req.fuel ?? 100000 });
  const result = contract.call(req.entry, ...(req.args || []));
  contract.close();
  out.push(JSON.stringify({ load: { ok: true }, result, calls }));
}
process.stdout.write(out.map((l) => l + "\n").join(""));
