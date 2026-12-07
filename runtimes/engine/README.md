# VectoCheck engine: one interpreter, every app

The Rust interpreter in `verifiers/rust/src/runtime.rs` runs verified `.air` contracts with
exactly the semantics of the Python reference interpreter (`runtimes/python`): same results,
same `Err` texts, same capability calls, same fuel and depth limits. This folder packages it so
any app can embed a contract and have it enforced in-process:

| Your app is written in | Use | Built by `build.sh` as |
|---|---|---|
| Rust (for example Vectobots `review.rs`) | the crate directly: `vectocheck_validator::runtime` | (no build step; path or git dependency on `verifiers/rust`) |
| JavaScript / TypeScript (browser, Node, Deno, Bun, workers) | `js/vectocheck-engine.mjs` + `.d.ts` | `dist/vectocheck_engine.wasm` (about 370 KB) |
| Python | `python/vectocheck_engine` (ctypes, standard library only) | `dist/libvectocheck_engine.so` / `.dylib` / `vectocheck_engine.dll` |
| Anything with a Wasm runtime or a C FFI (Go, Java, C#, Swift, C) | the C ABI below | either file |

Nothing here has a third-party dependency: no crates, no npm packages, no pip packages.

```bash
runtimes/engine/build.sh                 # needs: rustup target add wasm32-unknown-unknown
node runtimes/engine/examples/review.mjs
python3 runtimes/engine/examples/review.py
(cd verifiers/rust && cargo run --example connector_review)
```

All three examples run `examples/connector_review.air`, a small version of "which connector
tool calls go ahead and which ask first", and print the same decisions.

## How embedding works

1. **Load = verify.** `Engine::load` / `engine.contract(...)` runs the same parser and checker as
   `vectocheck-check`. A rejected contract never runs; you get its error code (`E_...`) and line.
2. **Bind the host.** You pass one function per declared capability. The names must equal the
   contract's `cap` declarations exactly: a missing or extra one is refused
   (`E_HOST_BINDINGS`). The contract can reach nothing else, and a function can only call the
   capabilities in its own `effects [...]`.
3. **Call.** `call("fn", args...)` always returns a value, never throws for contract problems:
   `RequiresViolated`, `EnsuresViolated`, Int32 overflow, fuel exhaustion and so on come back as
   `Err("...")`. Arguments are type-checked (including refinements) before the body runs.
4. **Host answers are checked.** A host function returns the declared result (normally
   `Ok(..)`/`Err(..)`). Anything that does not conform becomes
   `Err("HostContractViolation(cap): ...")`; a host exception becomes
   `Err("HostCapabilityFault(cap): ErrorName: message")`. Host functions are synchronous
   (an async JS function is refused); do async work before the call and pass the result in.

## Values (vectocheck-value/1)

| VectoCheck | JSON / JS / Python |
|---|---|
| Int32, Bool, String | number, boolean, string |
| Unit `()` | `null` / `None` |
| List | array / list |
| `Ok(x)`, `Err(e)`, `Some(x)`, `None`, union variants | `{"$variant": "Ok", "args": [x]}` |
| Record | `{"$record": "Type", "fields": {"a": 1}}` |
| Map | `{"$map": [[key, value], ...]}` |

The bindings export helpers (`v.ok(x)`, `v.err(e)`, `v.variant("Ask")`, `v.record(...)`).
Floats, integers outside i64, lone surrogates and objects of any other shape are rejected.

## C ABI (also the WebAssembly interface)

Documented in `verifiers/rust/src/ffi.rs`: `vectocheck_alloc`, `vectocheck_free`, `vectocheck_check`,
`vectocheck_load`, `vectocheck_call`, `vectocheck_drop`, `vectocheck_output_ptr`, `vectocheck_output_len`, plus the
host callback (`env.vectocheck_host_call` import in Wasm, `vectocheck_set_host` natively). All data is
UTF-8 JSON in the engine's memory.

## How parity is enforced

`tests/redteam/fuzz/runtime_differential_fuzzer.py` runs thousands of samples (real contracts
with random arguments and scripted host answers, plus random generated programs, deep values and
call chains on both sides of the depth bound, and calls re-run at exactly the fuel they used and
one unit less) through the Python interpreter and through each build of the Rust engine, and
fails on any difference in result, host call log or fault. CI runs it three times: native
`vectocheck-run`, the `.wasm` inside Node (`js/conformance.mjs`), and the native library through
ctypes (`python -m vectocheck_engine.conformance`). Ten deliberately planted interpreter bugs
(wrong fuel charge, wrong division rounding, Unicode `trim`, byte instead of character length,
missing short-circuit, unchecked host answer, and others) were each caught before this landed.

When the language grows (a new builtin or form), port it to `runtime.rs` (`builtin()` or
`eval_inner()`) in the same PR as the Python change, charging fuel at the same points; the
fuzzer will point at any drift.

## Limits and tradeoffs

* **Python loads the native library, not the `.wasm`.** Running Wasm from Python needs a
  third-party runtime (wasmtime, wasmer), which this repository does not allow. The native
  library is the same Rust code compiled for the host instead.
* **One thread per engine.** Engine state is per thread (natively) or per Wasm instance. A host
  function may not call back into the engine that is running it ("engine busy").
* **Prebuilt binaries are not committed.** `dist/` is built locally or in CI from source.
* **Strings are Unicode scalar values.** Python strings can hold lone surrogates; the Rust
  engine and JSON cannot, so such inputs are rejected at the boundary.
