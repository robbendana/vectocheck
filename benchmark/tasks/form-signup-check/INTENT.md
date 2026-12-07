# Sign-up form check

Source: an unrelated kind of project, added 2026-11-28 to stop the benchmark leaning on approval rules.

Check a sign-up form and say the first problem found, or accept it. The email is trimmed and lower-cased.
An email needs exactly one @ with something before it, no spaces, and a dot in the part after the @ that
is neither first nor last. The password needs at least 8 characters and may not be the email. The age is
typed as text: it must be a whole number, 13 or older, and at most 120. Check in this order: email,
password length, password not the email, age.

## Interface (a drafted project must match it to be scored)

- Entrypoint `signup(email: String, password: String, age_text: String) -> Result[Outcome, String]`
- `type Outcome = Union { Accepted(String), Problem(String) }`; Accepted carries the cleaned-up email.
- Problem texts: `that email address does not look right`, `the password needs at least 8 characters`,
  `the password cannot be the same as the email`, `enter your age as a number`, `you must be 13 or older`,
  `that age does not look right`.

The cases in `holdout.json` are hidden from the drafting model.
