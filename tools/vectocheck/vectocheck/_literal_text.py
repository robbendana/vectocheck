"""Exact, search-free implications for two predicates on one AIR String."""

PREDICATES = ("contains", "starts_with", "ends_with")
STRING_ATOMS = ("equal", *PREDICATES)


def holds(op, text, literal):
    if op == "equal":
        return text == literal
    if op == "contains":
        return literal in text
    if op == "starts_with":
        return text.startswith(literal)
    if op == "ends_with":
        return text.endswith(literal)
    raise ValueError("unknown literal string predicate")


def contradicts(first, second):
    """True only when the two signed predicates immediately contradict."""
    for (op, lit, yes), (other, word, other_yes) in ((first, second), (second, first)):
        if not yes:
            continue
        if op == "equal" and holds(other, lit, word) != other_yes:
            return True
        if op == other and op in ("starts_with", "ends_with"):
            if not other_yes and holds(op, lit, word):
                return True
            if other_yes and not holds(op, lit, word) and not holds(op, word, lit):
                return True
        if op in PREDICATES and other == "contains" and not other_yes and word in lit:
            return True
    return False
