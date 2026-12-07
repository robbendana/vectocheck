//! A hand-written expense approver in Rust: the "real code" the contract's examples check.
//! The outside world comes in as `World`, so production passes real services and tests pass mocks.

pub trait World {
    fn approve(&mut self, prompt: &str) -> Result<bool, String>;
    fn today(&mut self) -> Result<String, String>;
    fn save(&mut self, key: &str, value: &str) -> Result<(), String>;
    fn load(&mut self, key: &str) -> Result<Option<String>, String>;
}

#[derive(Debug, PartialEq)]
pub enum Decision {
    Saved(String),
    Rejected(String),
    Denied(String),
}

const APPROVAL_OVER: i64 = 500;
const CATEGORIES: [&str; 3] = ["travel", "meals", "equipment"];

pub fn submit_expense(amount: i64, category: &str, note: &str, w: &mut dyn World) -> Result<Decision, String> {
    if !(1..=100_000).contains(&amount) {
        return Err("amount must be between 1 and 100000".into());
    }
    if note.is_empty() {
        return Err("RequiresViolated: every expense needs a note".into());
    }
    if !CATEGORIES.contains(&category) {
        return Ok(Decision::Rejected(format!("unknown category: {}", category)));
    }
    if amount > APPROVAL_OVER && !w.approve(&format!("Approve ${} for {}", amount, note))? {
        return Ok(Decision::Denied(note.to_string()));
    }
    let key = format!("{}/{}", w.today()?, note);
    w.save(&key, &amount.to_string())?;
    Ok(Decision::Saved(key))
}

pub fn lookup_expense(key: &str, w: &mut dyn World) -> Result<Option<String>, String> {
    w.load(key)
}
