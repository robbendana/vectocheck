# `vectocheck-validator`: zero-dependency Rust verifier and engine

Crate `0.3.0` (`Cargo.toml`), implementing the `.air` static verifier and runtime engine. It is a line-for-line port of `verifiers/python/vectocheck_py` (lexer, parser, AST checker) with no external crates. It accepts exactly the programs the Python verifier accepts and rejects the rest with the same error code; `tests/redteam/fuzz/differential_fuzzer.py` checks that on every CI run. The crate also executes verified contracts: `src/runtime.rs` ports the Python interpreter (`runtimes/python/vectocheck_runtime/lang/interpreter.py`) with the same results, error texts, fuel accounting and depth bound, and `tests/redteam/fuzz/runtime_differential_fuzzer.py` checks that on every CI run. `src/ffi.rs` exposes it through a C ABI that is also the WebAssembly interface; see `runtimes/engine/README.md` for the JavaScript/TypeScript and Python bindings.

```rust
use vectocheck_validator::runtime::{Bindings, Engine, Value, DEFAULT_FUEL};
let engine = std::rc::Rc::new(Engine::load(source)?);           // verifies first
let host = Bindings::new()
    .bind("user.confirm", |args| Ok(Value::ok(Value::Bool(false))))
    .bind("connector.run", |args| Ok(Value::ok(Value::str("done"))));
let mut review = engine.with_bindings(host, DEFAULT_FUEL)?;    // names must equal the declared caps
let decision = review.call("classify", vec![Value::str("get_and_send_all")]); // Ok(Ask)
```

The crate defines two binaries: `vectocheck-check` (static verifier) and `vectocheck-run` (JSON-lines contract runner on stdin, `src/run_main.rs`). `cargo run --example connector_review` runs a full embedded example.

## Build & Test
```bash
cargo test --locked
cargo run --locked --bin vectocheck-check -- ../../specs/contracts/agent_harness.air     # VERIFIED ... or REJECTED [CODE] ...
```
