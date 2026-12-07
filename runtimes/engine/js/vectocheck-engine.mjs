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

export class VectoCheckEngine {
  /** @param {BufferSource | URL | string | Response | WebAssembly.Module} source */
  static async load(source) {
    let module;
    if (source instanceof WebAssembly.Module) {
      module = source;
    } else if (typeof Response !== "undefined" && source instanceof Response) {
      module = await WebAssembly.compile(await source.arrayBuffer());
    } else if (typeof source === "string" || source instanceof URL) {
      const url = source instanceof URL ? source : new URL(source, import.meta.url);
      if (url.protocol === "file:") {
        const { readFile } = await import("node:fs/promises");
        module = await WebAssembly.compile(await readFile(url));
      } else {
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
  #hosts = new Map(); // engine id -> { caps }

  #bytes(ptr, len) {
    return new Uint8Array(this.#x.memory.buffer, ptr, len);
  }

  #pass(text) {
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
      answer = JSON.stringify(result === undefined ? null : result);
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
    const [sp, sl] = this.#pass(source);
    const ok = this.#x.vectocheck_check(sp, sl);
    this.#x.vectocheck_free(sp, sl);
    const out = this.#output();
    if (!ok) throw new ContractError(out.error.code, out.error.message, out.error.line);
    return out.ok;
  }

  /**
   * Verifies `source` and binds `capabilities` (an object of functions keyed by the .air
   * capability name; the keys must equal the declared capabilities exactly).
   */
  contract(source, capabilities = {}, { fuel = 100000 } = {}) {
    const [sp, sl] = this.#pass(source);
    const [cp, cl] = this.#pass(JSON.stringify(Object.keys(capabilities)));
    const id = this.#x.vectocheck_load(sp, sl, cp, cl, fuel >>> 0);
    this.#x.vectocheck_free(sp, sl);
    this.#x.vectocheck_free(cp, cl);
    const out = this.#output();
    if (!id) {
      const e = out.error;
      throw new ContractError(e.code, e.message, e.line);
    }
    this.#hosts.set(id, { caps: { ...capabilities } });
    return new Contract(this, id, out.ok, (name, args) => this.#call(id, name, args), () => this.#drop(id));
  }

  #call(id, name, args) {
    const [np, nl] = this.#pass(name);
    const [ap, al] = this.#pass(JSON.stringify(args));
    const rc = this.#x.vectocheck_call(id, np, nl, ap, al);
    this.#x.vectocheck_free(np, nl);
    this.#x.vectocheck_free(ap, al);
    const out = this.#output();
    if (rc !== 0) throw new TypeError(out.error);
    return out;
  }

  #drop(id) {
    this.#hosts.delete(id);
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
    this._drop();
  }
}
