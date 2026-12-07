"""Tokenizer for VectoCheck v0.3 (see specs/grammar/vectocheck_v0_3.ebnf).

Every byte of the source is consumed by exactly one token,
comment or whitespace run, so nothing can be skipped or smuggled past later stages.
"""
from __future__ import annotations
from dataclasses import dataclass

from .errors import AirError

MAX_SOURCE_BYTES = 262_144
INT32_MAX = 2**31 - 1
FORBIDDEN_KEYWORDS = frozenset({"while", "for", "loop", "goto", "eval", "exec"})
KEYWORDS = frozenset({
    "module", "version", "cap", "type", "fn", "effects", "requires", "ensures",
    "let", "if", "else", "match", "return", "with", "and", "or", "not", "true", "false", "where", "const",
})
# Longest first so `->` wins over `-`, `==` over `=`, and so on.
PUNCT = ("->", "=>", "==", "!=", "<=", ">=", "(", ")", "{", "}", "[", "]", ",", ":", ".", "?",
         "=", "<", ">", "+", "-", "*")


@dataclass(frozen=True)
class Token:
    kind: str   # "ident" | "int" | "string" | "kw" | "punct" | "eof"
    text: str
    value: object
    line: int
    col: int


def _is_ident_start(c: str) -> bool:
    return ("a" <= c <= "z") or ("A" <= c <= "Z") or c == "_"


def _is_ident_char(c: str) -> bool:
    return _is_ident_start(c) or ("0" <= c <= "9")


def tokenize(src: str) -> list[Token]:
    if not isinstance(src, str):
        raise AirError("E_INVALID_INPUT", "Source must be a str", 1)
    try:
        encoded_len = len(src.encode("utf-8"))
    except UnicodeEncodeError:
        raise AirError("E_INVALID_INPUT", "Source is not valid Unicode text", 1) from None
    if encoded_len > MAX_SOURCE_BYTES:
        raise AirError("E_SOURCE_TOO_LARGE", f"Source exceeds {MAX_SOURCE_BYTES} bytes", 1)
    if "\x00" in src:
        raise AirError("E_NULL_BYTE_FORBIDDEN", "Null byte in source", src[: src.index("\x00")].count("\n") + 1)

    toks: list[Token] = []
    i, n, line, col = 0, len(src), 1, 1

    def adv(k: int) -> None:
        nonlocal i, line, col
        for _ in range(k):
            if src[i] == "\n":
                line, col = line + 1, 1
            else:
                col += 1
            i += 1

    while i < n:
        c = src[i]
        if c in " \t\r\n":
            adv(1)
            continue
        if src.startswith("//", i):
            while i < n and src[i] != "\n":
                adv(1)
            continue
        if src.startswith("/*", i):
            start_line = line
            adv(2)
            while i < n and not src.startswith("*/", i):
                adv(1)
            if i >= n:
                raise AirError("E_UNTERMINATED_COMMENT", "Unterminated block comment", start_line)
            adv(2)
            continue
        tl, tc = line, col
        if c == '"':
            adv(1)
            buf: list[str] = []
            while True:
                if i >= n or src[i] == "\n":
                    raise AirError("E_UNTERMINATED_STRING", "Unterminated string literal", tl)
                ch = src[i]
                if ch == '"':
                    adv(1)
                    break
                if ch == "\\":
                    if i + 1 >= n:
                        raise AirError("E_UNTERMINATED_STRING", "Unterminated string literal", tl)
                    esc = src[i + 1]
                    mapping = {'"': '"', "\\": "\\", "n": "\n", "t": "\t"}
                    if esc not in mapping:
                        raise AirError("E_BAD_ESCAPE", f"Unknown escape '\\{esc}'", line)
                    buf.append(mapping[esc])
                    adv(2)
                    continue
                buf.append(ch)
                adv(1)
            toks.append(Token("string", "", "".join(buf), tl, tc))
            continue
        if not (" " <= c <= "~"):
            raise AirError("E_NON_ASCII_CODE", f"Character {c!r} outside strings/comments", line)
        if "0" <= c <= "9":
            j = i
            while j < n and "0" <= src[j] <= "9":
                j += 1
            if j < n and _is_ident_char(src[j]):
                raise AirError("E_SYNTAX_ERROR", f"Malformed number literal near {src[i:j + 1]!r}", line)
            text = src[i:j]
            if len(text) > 1 and text[0] == "0":
                raise AirError("E_SYNTAX_ERROR", f"Leading zeros are not allowed: {text}", line)
            # Bounded before int(): no huge-literal parsing cost, and no value outside Int32.
            if len(text) > 10 or int(text) > INT32_MAX:
                raise AirError("E_INT_LITERAL_RANGE", f"Integer literal exceeds Int32: {text[:16]}", line)
            toks.append(Token("int", text, int(text), tl, tc))
            adv(j - i)
            continue
        if _is_ident_start(c):
            j = i
            while j < n and _is_ident_char(src[j]):
                j += 1
            text = src[i:j]
            if j < n and src[j] > "~":
                # `for` + `e-acute`: report the non-ASCII character, not a keyword that is not there.
                raise AirError("E_NON_ASCII_CODE", f"Character {src[j]!r} outside strings/comments", line)
            if text in FORBIDDEN_KEYWORDS:
                raise AirError("E_TURING_LOOP_FORBIDDEN", f"Keyword '{text}' is forbidden", line)
            toks.append(Token("kw" if text in KEYWORDS else "ident", text, text, tl, tc))
            adv(j - i)
            continue
        for p in PUNCT:
            if src.startswith(p, i):
                toks.append(Token("punct", p, p, tl, tc))
                adv(len(p))
                break
        else:
            raise AirError("E_SYNTAX_ERROR", f"Unexpected character {c!r}", line)
    toks.append(Token("eof", "", None, line, col))
    return toks
