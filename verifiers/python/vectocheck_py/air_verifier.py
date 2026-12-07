"""VectoCheck (.air) static verifier, v0.3.

Parses the source with a real lexer and recursive-descent parser (lexer.py, parser.py) and
checks the resulting AST (checker.py). Nothing is matched with regular expressions, so the
program that is checked is exactly the program the runtime interprets.

`parse_and_verify_air` and `VerificationError` keep their v0.2 names for callers.
"""
from __future__ import annotations

from .checker import CheckedModule, check_module, load_air
from .errors import AirError
from .lexer import MAX_SOURCE_BYTES
from .parser import parse_module

VerificationError = AirError
AirModule = CheckedModule
MAX_AST_FUNCTIONS = 64


def parse_and_verify_air(source: str) -> CheckedModule:
    """Returns the checked module, or raises VerificationError with a stable `.code`."""
    return load_air(source)


__all__ = [
    "AirModule", "CheckedModule", "MAX_AST_FUNCTIONS", "MAX_SOURCE_BYTES", "VerificationError",
    "check_module", "load_air", "parse_and_verify_air", "parse_module",
]
