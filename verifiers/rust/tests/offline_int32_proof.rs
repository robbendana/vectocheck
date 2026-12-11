use std::rc::Rc;
use vectocheck_validator::runtime::{Bindings, Engine, Value, DEFAULT_FUEL};
use vectocheck_validator::{
    verify_policy, Int32ReturnProof, PolicyEligibility, PolicyVerdict,
};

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

#[test]
fn try_prove_non_vacuous_rejects_contradictory_entry() {
    let vacuous = include_str!("../../../tests/acceptance/v0_7/vacuous_contradictory_entry.air");
    assert!(Int32ReturnProof::try_prove(vacuous, "quote").is_some());
    assert!(Int32ReturnProof::try_prove_non_vacuous(vacuous, "quote").is_none());

    let valid_proof = Int32ReturnProof::try_prove_non_vacuous(QUOTE, "quote").unwrap();
    let snap = valid_proof.check(QUOTE, "quote").unwrap();
    assert_eq!(snap.source(), QUOTE);
}

#[test]
fn verify_policy_matches_acceptance_matrix() {
    let shipping_ok = include_str!("../../../tests/acceptance/v0_7/shipping_quote_ok.air");
    let r = verify_policy(shipping_ok, "quote", 100_000);
    assert_eq!(r.verdict, PolicyVerdict::Verified);
    assert_eq!(r.eligibility, PolicyEligibility::Witnessed);
    assert!(r.activation_eligible);
    assert_eq!(r.reason_code, "VERIFIED_WITNESSED");

    let shipping_bug = include_str!("../../../tests/acceptance/v0_7/shipping_quote_express_bug.air");
    let r = verify_policy(shipping_bug, "quote", 100_000);
    assert_eq!(r.verdict, PolicyVerdict::Refuted);
    assert_eq!(r.failed_clause, Some(2));
    assert!(!r.activation_eligible);
    assert_eq!(r.reason_code, "REFUTED_POSTCONDITION");
    assert_eq!(r.witness_json.as_deref(), Some(r#"[{"variant":"Express"}]"#));

    let boundary = include_str!("../../../tests/acceptance/v0_7/shipping_quote_boundary.air");
    let r = verify_policy(boundary, "quote", 100_000);
    assert_eq!(r.verdict, PolicyVerdict::Verified);
    assert!(r.activation_eligible);

    let opt_ok = include_str!("../../../tests/acceptance/v0_7/optional_eq_early_return.air");
    let r = verify_policy(opt_ok, "quote", 100_000);
    assert_eq!(r.verdict, PolicyVerdict::Verified);
    assert!(r.activation_eligible);

    let opt_bug = include_str!("../../../tests/acceptance/v0_7/optional_eq_early_return_bug.air");
    let r = verify_policy(opt_bug, "quote", 100_000);
    assert_eq!(r.verdict, PolicyVerdict::Refuted);
    assert_eq!(r.failed_clause, Some(1));
    assert!(!r.activation_eligible);
    assert!(r.witness_json.is_some());

    let overflow = include_str!("../../../tests/acceptance/v0_7/intermediate_overflow.air");
    let r = verify_policy(overflow, "quote", 100_000);
    assert_eq!(r.verdict, PolicyVerdict::Inconclusive);
    assert_eq!(r.reason_code, "ARITHMETIC_RANGE_UNPROVED");
    assert!(!r.activation_eligible);

    let vacuous = include_str!("../../../tests/acceptance/v0_7/vacuous_contradictory_entry.air");
    let r = verify_policy(vacuous, "quote", 100_000);
    assert_eq!(r.verdict, PolicyVerdict::Verified);
    assert_eq!(r.eligibility, PolicyEligibility::ProvedEmpty);
    assert_eq!(r.reason_code, "VERIFIED_VACUOUS");
    assert!(!r.activation_eligible);

    let unsup = include_str!("../../../tests/acceptance/v0_7/unsupported_feature.air");
    let r = verify_policy(unsup, "quote", 100_000);
    assert_eq!(r.verdict, PolicyVerdict::Inconclusive);
    assert_eq!(r.reason_code, "UNSUPPORTED_CONSTRUCT");

    let budget = include_str!("../../../tests/acceptance/v0_7/budget_exhausted.air");
    let r = verify_policy(budget, "quote", 100_000);
    assert_eq!(r.verdict, PolicyVerdict::Inconclusive);
    assert_eq!(r.reason_code, "BUDGET_EXHAUSTED");

    let approval = include_str!("../../../tests/acceptance/v0_7/bounded_approval_state.air");
    let r = verify_policy(approval, "step_guard", 100_000);
    assert_eq!(r.verdict, PolicyVerdict::Verified);
    assert!(r.activation_eligible);
    assert_eq!(r.reason_code, "VERIFIED_WITNESSED");

    let shadowed = r#"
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
"#;
    let r = verify_policy(shadowed, "quote", 100_000);
    assert_eq!(r.verdict, PolicyVerdict::Verified);
    assert!(r.activation_eligible);
    assert_eq!(r.reason_code, "VERIFIED_WITNESSED");
}
