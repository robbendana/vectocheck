use std::rc::Rc;
use vectocheck_validator::runtime::{Bindings, Engine, Value, DEFAULT_FUEL};
use vectocheck_validator::Int32ReturnProof;

const QUOTE: &str = r#"
module demo.quote version "0.1.0"
fn quote(amount: Int32) -> Result[Int32, String] effects []
  requires amount < 2147483647
  ensures result == Ok(amount)
{ return Ok((amount + 1) - 1) }
"#;

#[test]
fn external_caller_loads_the_exact_checked_source() {
    let mut draft = QUOTE.to_owned();
    let proof = Int32ReturnProof::try_prove(&draft, "quote").unwrap();
    let snapshot = proof.check(&draft, "quote").unwrap();
    draft.push('\n');
    assert!(proof.check(&draft, "quote").is_none());
    assert!(proof.check(QUOTE, "estimate").is_none());
    assert_eq!(snapshot.source(), QUOTE);
    let engine = Rc::new(Engine::load(snapshot.source()).unwrap());
    let mut runner = engine.with_bindings(Bindings::new(), DEFAULT_FUEL).unwrap();
    let actual = runner.call(snapshot.entry(), vec![Value::Int(2147483646)]);
    assert!(matches!(actual.as_variant(), Some(("Ok", [Value::Int(2147483646)]))));
}

#[test]
fn unsupported_or_unsafe_quotes_do_not_yield_a_proof() {
    let unbounded = QUOTE.replace("requires amount < 2147483647", "");
    let unsupported = QUOTE.replace("(amount + 1) - 1", "amount * 2");
    let wrong_fee = QUOTE.replace("(amount + 1) - 1", "(amount + 1) - 2");
    for source in [unbounded, unsupported, wrong_fee] {
        assert!(Int32ReturnProof::try_prove(&source, "quote").is_none());
    }
    let oversized = format!("{QUOTE}{}", " ".repeat(16_384));
    assert!(Int32ReturnProof::try_prove(&oversized, "quote").is_none());
}

#[test]
fn an_implication_proof_does_not_claim_any_valid_inputs_exist() {
    let no_inputs = QUOTE.replace("requires amount < 2147483647",
        "requires amount < 0 requires amount >= 0");
    let proof = Int32ReturnProof::try_prove(&no_inputs, "quote").unwrap();
    let snapshot = proof.check(&no_inputs, "quote").unwrap();
    let engine = Rc::new(Engine::load(snapshot.source()).unwrap());
    for amount in [-1, 0] {
        let mut runner = engine.with_bindings(Bindings::new(), DEFAULT_FUEL).unwrap();
        let actual = runner.call(snapshot.entry(), vec![Value::Int(amount)]);
        assert!(matches!(actual.as_variant(), Some(("Err", _))));
    }
}
