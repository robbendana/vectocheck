"""Error type and canonical error-code registry shared by the VectoCheck lexer, parser and checker."""
from __future__ import annotations

# All 58 canonical static-verification error codes enforced in lockstep by Python and Rust.
# (`E_INTERNAL` is an unreachable internal invariant guard; `E_IO_ERROR` is CLI-only.)
ERROR_CODES: dict[str, str] = {
    # Lexical (10)
    "E_INVALID_INPUT": "Source is not a str or is invalid Unicode text.",
    "E_SOURCE_TOO_LARGE": "Source exceeds MAX_SOURCE_BYTES (262,144 bytes).",
    "E_NULL_BYTE_FORBIDDEN": "Source contains a NUL byte.",
    "E_UNTERMINATED_COMMENT": "Block comment `/* ... */` is not closed before EOF.",
    "E_UNTERMINATED_STRING": "String literal is unclosed before newline or EOF.",
    "E_BAD_ESCAPE": "Unknown escape sequence inside a string literal.",
    "E_NON_ASCII_CODE": "Non-printable or non-ASCII character outside strings and comments.",
    "E_INT_LITERAL_RANGE": "Integer literal exceeds Int32 range (2,147,483,647).",
    "E_TURING_LOOP_FORBIDDEN": "Forbidden keyword (`while`, `for`, `loop`, `goto`, `eval`, `exec`).",
    "E_SYNTAX_ERROR": "Lexical error (malformed number, unexpected char) or grammar syntax error.",
    # Module & Parser (7)
    "E_MISSING_MODULE": "Missing or malformed `module <path> version \"<semver>\"` header.",
    "E_DUPLICATE_CAP": "Capability path declared more than once.",
    "E_DUPLICATE_TYPE": "Type name declared more than once.",
    "E_DUPLICATE_CONST": "Constant name declared more than once.",
    "E_DUPLICATE_FN": "Function name declared more than once.",
    "E_UNEXPECTED_TOPLEVEL_TOKEN": "Top-level token outside `cap`, `type`, `const`, or `fn`.",
    "E_NESTING_TOO_DEEP": "AST nesting or resolved type (`Ty`) depth exceeds 64.",
    # Declarations & Name Resolution (19)
    "E_EMPTY_MODULE": "Module declares zero functions.",
    "E_TOO_MANY_FNS": "Module exceeds MAX_FUNCTIONS (64).",
    "E_INVALID_CAP_NAME": "Capability name is not namespaced (`namespace.name`).",
    "E_UNSAFE_CAP_RETURN": "Capability return type is not `Result[T, E]`.",
    "E_UNSAFE_FN_RETURN": "Function return type is not `Result[T, E]`.",
    "E_MALFORMED_TYPE": "Invalid type/constructor casing, generic arity, args on prim/Json, or non-prim refinement base.",
    "E_UNKNOWN_TYPE": "Reference to an undeclared type name.",
    "E_NAME_SHADOWING": "Name collides with a reserved keyword/builtin/type/ctor/cap-root or constant.",
    "E_DUPLICATE_CTOR": "Union constructor declared twice or collides with builtin ctor or type name.",
    "E_DUPLICATE_FIELD": "Field repeated in a Record definition, record literal, or `with` update.",
    "E_DUPLICATE_PARAM": "Function declares duplicate parameter names.",
    "E_UNKNOWN_EFFECT": "Function `effects` lists an undeclared capability.",
    "E_DUPLICATE_EFFECT": "Function `effects` lists the same capability more than once.",
    "E_BAD_CONST": "Invalid constant name, non-constant type, non-literal initializer, or list length > 1,024.",
    "E_CAP_NAMESPACE_SHADOWING": "Local binding shadows a capability namespace.",
    "E_FN_NAME_SHADOWING": "Local binding shadows a declared function name.",
    "E_DUPLICATE_BINDING": "Local binding rebinds a name already in scope.",
    "E_UNBOUND_NAME": "Name is not bound in scope, constants, or zero-arg constructors.",
    "E_UNKNOWN_CTOR": "Pattern references an unknown constructor.",
    # Control Flow, Effects, Call Graph & Static Types (22)
    "E_MISSING_RETURN": "Not every control-flow path through a function ends in `return`.",
    "E_UNREACHABLE_CODE": "Statement appears after a returning statement in a block.",
    "E_DISCARDED_RESULT": "Expression statement or expression match arm does not end in `?`.",
    "E_NON_EXHAUSTIVE_MATCH": "Match expression/statement does not cover all variants/Json ctors or end with wildcard.",
    "E_HIGHER_ORDER_ALIAS_FORBIDDEN": "Function, builtin, list op, capability, or cap namespace used as a value.",
    "E_TRY_IN_CONTRACT": "`?` used inside `requires`, `ensures`, or a refinement predicate.",
    "E_TRY_IN_LIST_OP": "`?` used inside a `map`/`filter`/`all`/`any` body.",
    "E_EFFECT_IN_CONTRACT": "Function or capability called inside `requires`, `ensures`, or a refinement predicate.",
    "E_EFFECT_IN_LIST_OP": "Capability or effectful function called inside a `map`/`filter`/`all`/`any` body.",
    "E_NOT_A_RECORD": "Record literal, `.field` access, or `with` update used on a non-Record type.",
    "E_UNKNOWN_FIELD": "Record literal, `.field` access, or `with` update references an unknown field.",
    "E_MISSING_FIELD": "Record literal omits a declared field of the Record type.",
    "E_INVALID_CALLEE": "Call target is a local variable, method access, or non-callee expression.",
    "E_UNKNOWN_CALLEE": "Call target is an undeclared function or constructor.",
    "E_ARITY_MISMATCH": "Wrong number of arguments in a call, constructor reference, or pattern.",
    "E_UNDECLARED_CAP_CALL": "Dotted callee whose root is not in scope names an undeclared capability.",
    "E_AMBIENT_AUTHORITY_VIOLATION": "Function calls a capability not listed in its `effects`.",
    "E_DIRECT_RECURSION_FORBIDDEN": "Function calls itself directly.",
    "E_MUTUAL_RECURSION_FORBIDDEN": "Call graph contains a cycle of two or more functions.",
    "E_TRANSITIVE_EFFECT_ESCALATION": "Function calls a callee whose `effects` are not a subset of the caller's `effects`.",
    "E_CALL_TREE_TOO_LARGE": "Worst-case call tree size exceeds MAX_CALL_TREE (4,096).",
    "E_TYPE_MISMATCH": "Static type mismatch in expression, operator, call, pattern, contract, or refinement.",
}


class AirError(Exception):
    def __init__(self, code: str, message: str, line: int = 0):
        super().__init__(f"[{code}] (line {line}): {message}" if line else f"[{code}]: {message}")
        self.code = code
        self.message = message
        self.line = line
