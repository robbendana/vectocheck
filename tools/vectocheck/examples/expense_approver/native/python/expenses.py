"""A hand-written expense approver: the 'real code' the contract's examples are checked against.

The outside world comes in as `world`, so production passes real services and tests pass mocks.
"""
CATEGORIES = ("travel", "meals", "equipment")
APPROVAL_OVER = 500


class ExpenseError(Exception):
    pass


def submit_expense(amount: int, category: str, note: str, world) -> tuple[str, str]:
    """Returns (outcome, detail) where outcome is Saved, Rejected or Denied."""
    if not 1 <= amount <= 100_000:
        raise ExpenseError("amount must be between 1 and 100000")
    if not note:
        raise ExpenseError("RequiresViolated: every expense needs a note")
    if category not in CATEGORIES:
        return "Rejected", f"unknown category: {category}"
    if amount > APPROVAL_OVER and not world.approve(f"Approve ${amount} for {note}"):
        return "Denied", note
    key = f"{world.today()}/{note}"
    world.save(key, str(amount))
    return "Saved", key


def lookup_expense(key: str, world) -> str | None:
    return world.load(key)
