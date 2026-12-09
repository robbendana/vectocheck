// VectoCheck engine for JavaScript and TypeScript (browser, Node, Deno, Bun, workers).
//
// Loads vectocheck_engine.wasm (the Rust interpreter compiled to WebAssembly, no JS
// dependencies) and runs verified .air contracts. Host capabilities are plain synchronous
// functions you pass in; the contract can reach nothing else.
//
//   import { VectoCheckEngine, v } from "./vectocheck-engine.mjs";
//   const engine = await VectoCheckEngine.load(wasmBytesOrUrl);
//   const contract = engine.contract(source, { "user.confirm": (q) => v.ok(true), ... });
//   contract.call("review_and_run", "list_labels");   // -> { $variant: "Ok", args: [...] }
//
// Values use the "vectocheck-value/1" JSON encoding (see verifiers/rust/src/json.rs):
//   Int32 -> number, Bool -> boolean, String -> string, Unit -> null, List -> array,
//   variants -> { $variant, args }, records -> { $record, fields }, maps -> { $map: [[k, v], ...] }.

const enc = new TextEncoder();
const dec = new TextDecoder("utf-8", { fatal: true });
const MAX_FUEL = 0xFFFF_FFFE;

/** Value helpers. */
export const v = {
  variant: (name, ...args) => ({ $variant: name, args }),
  ok: (x) => ({ $variant: "Ok", args: [x] }),
  err: (e) => ({ $variant: "Err", args: [e] }),
  some: (x) => ({ $variant: "Some", args: [x] }),
  none: () => ({ $variant: "None", args: [] }),
  unit: null,
  record: (type, fields) => ({ $record: type, fields }),
  map: (entries) => ({ $map: entries }),
  isOk: (x) => !!x && x.$variant === "Ok",
  isErr: (x) => !!x && x.$variant === "Err",
};

/** Raised for a contract that fails verification or a host that does not match its caps. */
export class ContractError extends Error {
  constructor(code, message, line) {
    super(`[${code}] (line ${line}): ${message}`);
    this.name = "ContractError";
    this.code = code;
    this.line = line;
  }
}

function hostFault(e) {
  const name = (e && e.name) || "Error";
  const msg = Array.from(String(e && e.message !== undefined ? e.message : e)).slice(0, 256).join("");
  return `${name}: ${msg}`;
}

function strictJson(val, ctx = "value") {
  const seen = new Set();
  function check(item) {
    if (item === null || typeof item === "boolean" || typeof item === "string") return;
    if (typeof item === "number") {
      if (!Number.isFinite(item)) throw new TypeError(`${ctx} contains non-finite number`);
      return;
    }
    if (typeof item !== "object") {
      throw new TypeError(`${ctx} contains unsupported ${typeof item}`);
    }
    if (seen.has(item)) throw new TypeError(`${ctx} contains circular reference`);
    seen.add(item);
    if (Array.isArray(item)) {
      for (let i = 0; i < item.length; i++) check(item[i]);
    } else {
      for (const k of Object.keys(item)) check(item[k]);
    }
    seen.delete(item);
  }
  check(val);
  return JSON.stringify(val);
}

export class VectoCheckEngine {
  /** @param {BufferSource | URL | string | Response | WebAssembly.Module} source */
  static async load(source) {
    let module;
    if (source instanceof WebAssembly.Module) {
      module = source;
    } else if (typeof Response !== "undefined" && source instanceof Response) {
      module = await WebAssembly.compile(await source.arrayBuffer());
    } else if (source instanceof URL) {
      if (source.protocol === "file:") {
        const { readFile } = await import("node:fs/promises");
        module = await WebAssembly.compile(await readFile(source));
      } else {
        module = await WebAssembly.compile(await (await fetch(source)).arrayBuffer());
      }
    } else if (typeof source === "string") {
      if (/^(https?|file|data):/i.test(source)) {
        const url = new URL(source);
        if (url.protocol === "file:") {
          const { readFile } = await import("node:fs/promises");
          module = await WebAssembly.compile(await readFile(url));
        } else {
          module = await WebAssembly.compile(await (await fetch(url)).arrayBuffer());
        }
      } else if (typeof process !== "undefined" && process.versions?.node) {
        const { readFile } = await import("node:fs/promises");
        const { pathToFileURL } = await import("node:url");
        const { resolve } = await import("node:path");
        module = await WebAssembly.compile(await readFile(pathToFileURL(resolve(source))));
      } else {
        const url = new URL(source, import.meta.url);
        module = await WebAssembly.compile(await (await fetch(url)).arrayBuffer());
      }
    } else {
      module = await WebAssembly.compile(source);
    }
    const engine = new VectoCheckEngine();
    const instance = await WebAssembly.instantiate(module, {
      env: { vectocheck_host_call: (...a) => engine.#hostCall(...a) },
    });
    engine.#x = instance.exports;
    return engine;
  }

  #x = null;
  #hosts = new Map(); // engine id -> { caps, depth, pendingDrop }
  #registry = typeof FinalizationRegistry === "function"
    ? new FinalizationRegistry((id) => this.#dropNow(id))
    : null;

  #bytes(ptr, len) {
    return new Uint8Array(this.#x.memory.buffer, ptr, len);
  }

  #pass(text) {
    if (typeof text !== "string") {
      throw new TypeError("expected string input");
    }
    const b = enc.encode(text);
    const ptr = this.#x.vectocheck_alloc(b.length);
    if (b.length) this.#bytes(ptr, b.length).set(b);
    return [ptr, b.length];
  }

  #output() {
    const ptr = this.#x.vectocheck_output_ptr();
    const len = this.#x.vectocheck_output_len();
    return JSON.parse(dec.decode(this.#bytes(ptr, len).slice()));
  }

  #hostCall(id, capPtr, capLen, argsPtr, argsLen, outPtrPtr, outLenPtr) {
    let status = 0;
    let answer;
    try {
      const cap = dec.decode(this.#bytes(capPtr, capLen).slice());
      const args = JSON.parse(dec.decode(this.#bytes(argsPtr, argsLen).slice()));
      const fn = this.#hosts.get(id)?.caps[cap];
      if (typeof fn !== "function") throw Object.assign(new Error(`'${cap}'`), { name: "KeyError" });
      const result = fn(...args);
      if (result && typeof result.then === "function") {
        throw Object.assign(new Error("host capabilities must be synchronous"), { name: "TypeError" });
      }
      answer = strictJson(result, "host capability result");
    } catch (e) {
      status = 1;
      answer = hostFault(e);
    }
    const [ptr, len] = this.#pass(answer);
    const view = new DataView(this.#x.memory.buffer);
    view.setUint32(outPtrPtr, ptr, true);
    view.setUint32(outLenPtr, len, true);
    return status;
  }

  /** Verifies `source` without running it. Returns its info, or throws ContractError. */
  verify(source) {
    if (typeof source !== "string") throw new TypeError("source must be a string");
    const [sp, sl] = this.#pass(source);
    let ok;
    try {
      ok = this.#x.vectocheck_check(sp, sl);
    } finally {
      this.#x.vectocheck_free(sp, sl);
    }
    const out = this.#output();
    if (!ok) throw new ContractError(out.error.code, out.error.message, out.error.line);
    return out.ok;
  }

  /**
   * Verifies `source` and binds `capabilities` (an object of functions keyed by the .air
   * capability name; the keys must equal the declared capabilities exactly).
   */
  contract(source, capabilities = {}, { fuel = 100000 } = {}) {
    if (typeof source !== "string") throw new TypeError("source must be a string");
    if (capabilities === null || typeof capabilities !== "object" || Array.isArray(capabilities)) {
      throw new TypeError("capabilities must be a plain object");
    }
    if (typeof fuel !== "number" || !Number.isInteger(fuel) || fuel < 0 || fuel > MAX_FUEL) {
      throw new RangeError(`fuel must be an integer between 0 and ${MAX_FUEL}`);
    }
    const [sp, sl] = this.#pass(source);
    let id = 0;
    try {
      const [cp, cl] = this.#pass(JSON.stringify(Object.keys(capabilities)));
      try {
        id = this.#x.vectocheck_load(sp, sl, cp, cl, fuel);
      } finally {
        this.#x.vectocheck_free(cp, cl);
      }
    } finally {
      this.#x.vectocheck_free(sp, sl);
    }
    const out = this.#output();
    if (!id) {
      const e = out.error;
      throw new ContractError(e.code, e.message, e.line);
    }
    this.#hosts.set(id, { caps: { ...capabilities }, depth: 0, pendingDrop: false });
    const contract = new Contract(
      this,
      id,
      out.ok,
      (name, args) => this.#call(id, name, args),
      () => this.#drop(id, contract),
    );
    this.#registry?.register(contract, id, contract);
    return contract;
  }

  #call(id, name, args) {
    if (typeof name !== "string") throw new TypeError("function name must be a string");
    const entry = this.#hosts.get(id);
    if (!entry || entry.pendingDrop) throw new TypeError("contract is closed");
    const encodedArgs = strictJson(args, "call arguments");
    const [np, nl] = this.#pass(name);
    let rc;
    entry.depth += 1;
    try {
      const [ap, al] = this.#pass(encodedArgs);
      try {
        rc = this.#x.vectocheck_call(id, np, nl, ap, al);
      } finally {
        this.#x.vectocheck_free(ap, al);
      }
    } finally {
      this.#x.vectocheck_free(np, nl);
      entry.depth -= 1;
      if (entry.depth === 0 && entry.pendingDrop) {
        this.#dropNow(id);
      }
    }
    const out = this.#output();
    if (rc !== 0) throw new TypeError(out.error);
    return out;
  }

  #drop(id, token) {
    if (token) this.#registry?.unregister(token);
    const entry = this.#hosts.get(id);
    if (!entry) return;
    if (entry.depth > 0) {
      entry.pendingDrop = true;
      return;
    }
    this.#dropNow(id);
  }

  #dropNow(id) {
    if (!this.#hosts.delete(id)) return;
    this.#x.vectocheck_drop(id);
  }
}

export class Contract {
  constructor(engine, id, info, call, drop) {
    this.engine = engine;
    this.id = id;
    /** { module, version, capabilities, signatures, functions } */
    this.info = info;
    this._call = call;
    this._drop = drop;
  }

  /** Runs `fn(...args)`. Never throws for contract faults: they come back as Err values. */
  call(fn, ...args) {
    return this._call(fn, args);
  }

  close() {
    if (this.id) {
      this.id = 0;
      this._drop();
    }
  }
}
