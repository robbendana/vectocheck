"""Error type shared by the VectoCheck lexer, parser and checker."""
from __future__ import annotations


class AirError(Exception):
    def __init__(self, code: str, message: str, line: int = 0):
        super().__init__(f"[{code}] (line {line}): {message}" if line else f"[{code}]: {message}")
        self.code = code
        self.message = message
        self.line = line
