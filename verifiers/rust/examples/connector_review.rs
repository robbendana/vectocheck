//! Embedding a verified contract in a native Rust app (for example a `review.rs` that decides
//! which connector tool calls go ahead). Run: `cargo run --example connector_review`.
//!
//! The app keeps its own I/O; the contract decides. The contract can only reach the two
//! capabilities bound below, and every answer the app gives is type-checked on the way in.
use vectocheck_validator::json;
use vectocheck_validator::runtime::{Bindings, Engine, Value, DEFAULT_FUEL};
use std::rc::Rc;

const CONTRACT: &str = include_str!("../../../runtimes/engine/examples/connector_review.air");

fn main() {
    let engine = Rc::new(Engine::load(CONTRACT).unwrap_or_else(|e| panic!("contract rejected: {}", e)));
    let host = Bindings::new()
        .bind("user.confirm", |args| {
            println!("  [card] {}", args[0].as_str().unwrap_or(""));
            Ok(Value::ok(Value::Bool(false))) // the user taps "Don't allow"
        })
        .bind("connector.run", |args| Ok(Value::ok(Value::str(&format!("ran {}", args[0].as_str().unwrap_or(""))))));
    let mut review = engine.with_bindings(host, DEFAULT_FUEL).expect("bindings match the declared caps");

    for tool in ["list_labels", "get_and_send_all", "trash_thread", "brand_new_tool"] {
        let decision = review.call("classify", vec![Value::str(tool)]);
        let outcome = review.call("review_and_run", vec![Value::str(tool)]);
        println!(
            "{:<18} classify -> {}  review_and_run -> {}",
            tool,
            json::write(&json::value_to_json(&decision)),
            json::write(&json::value_to_json(&outcome))
        );
    }
}
