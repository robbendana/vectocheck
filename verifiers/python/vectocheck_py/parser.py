"""Recursive-descent parser for VectoCheck v0.3.

Produces a typed AST (below). The grammar is in specs/grammar/vectocheck_v0_3.ebnf. The parser
is newline-insensitive: a statement ends where the next token cannot continue it.

Every construct that deepens the AST (blocks, parentheses, operator chains, postfix chains,
patterns, type arguments) counts against one nesting budget, MAX_NESTING. That bounds the depth
of every later recursive walk, here and in the Rust port, so no input can exhaust the stack.
"""
from __future__ import annotations
from dataclasses import dataclass, field
from typing import Optional, Union

from .errors import AirError
from .lexer import Token, tokenize

MAX_NESTING = 64
LIST_OPS = ("map", "filter", "all", "any")

# ---------------------------------------------------------------- AST: types
@dataclass(frozen=True)
class TypeRef:
    name: str                      # Int32 | Bool | String | Unit | Result | List | Map | Option | <TypeName>
    args: tuple["TypeRef", ...] = ()
    line: int = 0

    def __str__(self) -> str:
        return self.name + (f"[{', '.join(map(str, self.args))}]" if self.args else "")


@dataclass
class CapDecl:
    name: str
    params: tuple[TypeRef, ...]
    ret: TypeRef
    line: int


@dataclass
class RefinementDef:
    base: TypeRef
    predicate: "Expr"


@dataclass
class RecordDef:
    fields: tuple[tuple[str, TypeRef], ...]


@dataclass
class UnionDef:
    variants: tuple[tuple[str, tuple[TypeRef, ...]], ...]


@dataclass
class TypeDecl:
    name: str
    definition: Union[RefinementDef, RecordDef, UnionDef]
    line: int


# ---------------------------------------------------------------- AST: expressions
@dataclass
class Lit:
    value: object          # int | str | bool | None (unit)
    line: int


@dataclass
class Name:
    ident: str
    line: int


@dataclass
class Field:
    obj: "Expr"
    name: str
    line: int


@dataclass
class Call:
    callee: "Expr"
    args: list["Expr"]
    line: int


@dataclass
class Try:                 # postfix `?`
    expr: "Expr"
    line: int


@dataclass
class With:                # record update `expr with { f: e, ... }`
    obj: "Expr"
    updates: list[tuple[str, "Expr"]]
    line: int


@dataclass
class Unary:
    op: str                # "not" | "-"
    operand: "Expr"
    line: int


@dataclass
class Binary:
    op: str
    left: "Expr"
    right: "Expr"
    line: int


@dataclass
class ListLit:
    items: list["Expr"]
    line: int


@dataclass
class ListOp:              # v0.4 `map(xs, x => body)`, also filter / all / any. Never a value.
    op: str                # "map" | "filter" | "all" | "any"
    seq: "Expr"
    var: str
    body: "Expr"
    line: int


@dataclass
class RecordLit:           # v0.4 `TypeName { field: expr, ... }`
    type_name: str
    fields: list[tuple[str, "Expr"]]
    line: int


@dataclass
class Pattern:
    kind: str              # "wild" | "bind" | "ctor" | "lit"
    name: str = ""
    args: list["Pattern"] = field(default_factory=list)
    value: object = None
    line: int = 0


@dataclass
class MatchArm:
    pattern: Pattern
    body: Union["Block", "Expr"]
    line: int


@dataclass
class MatchExpr:
    scrutinee: "Expr"
    arms: list[MatchArm]
    line: int


Expr = Union[Lit, Name, Field, Call, Try, With, Unary, Binary, ListLit, MatchExpr, ListOp, RecordLit]


# ---------------------------------------------------------------- AST: statements
@dataclass
class Let:
    name: str
    value: Expr
    line: int


@dataclass
class If:
    cond: Expr
    then: "Block"
    orelse: Optional["Block"]
    line: int


@dataclass
class Return:
    value: Expr
    line: int


@dataclass
class ExprStmt:
    expr: Expr
    line: int


Stmt = Union[Let, If, Return, ExprStmt, MatchExpr]


@dataclass
class Block:
    stmts: list[Stmt]
    line: int


@dataclass
class Param:
    name: str
    type: TypeRef
    line: int


@dataclass
class FnDecl:
    name: str
    params: list[Param]
    ret: TypeRef
    effects: list[str]
    requires: list[Expr]
    ensures: list[Expr]
    body: Block
    line: int


@dataclass
class ConstDecl:            # v0.4.1 `const NAME: Type = literal`
    name: str
    type: TypeRef
    value: "Expr"
    line: int
    end_line: int           # line of the initializer's last token (the mutation check uses it)


@dataclass
class Module:
    name: str
    version: str
    caps: dict[str, CapDecl]
    types: dict[str, TypeDecl]
    functions: dict[str, FnDecl]
    order: list[str]                         # declaration order of functions
    consts: dict[str, ConstDecl] = field(default_factory=dict)


# ---------------------------------------------------------------- parser
class _Parser:
    def __init__(self, toks: list[Token]):
        self.toks = toks
        self.i = 0
        self.depth = 0

    # -- token helpers
    @property
    def tok(self) -> Token:
        return self.toks[self.i]

    def at(self, text: str) -> bool:
        t = self.tok
        return t.kind in ("kw", "punct") and t.text == text

    def at_ident(self) -> bool:
        return self.tok.kind == "ident"

    def peek(self, k: int) -> Token:
        return self.toks[min(self.i + k, len(self.toks) - 1)]

    def peek_is(self, k: int, text: str) -> bool:
        t = self.peek(k)
        return t.kind == "punct" and t.text == text

    def next(self) -> Token:
        t = self.tok
        if t.kind != "eof":
            self.i += 1
        return t

    def expect(self, text: str) -> Token:
        if not self.at(text):
            self.fail(f"expected '{text}'")
        return self.next()

    def ident(self) -> Token:
        if not self.at_ident():
            self.fail("expected identifier")
        return self.next()

    def fail(self, msg: str) -> None:
        t = self.tok
        shown = t.text if t.kind != "string" else repr(t.value)
        raise AirError("E_SYNTAX_ERROR", f"{msg}, found {shown or t.kind!r}", t.line)

    def enter(self) -> None:
        self.depth += 1
        if self.depth > MAX_NESTING:
            raise AirError("E_NESTING_TOO_DEEP", f"Nesting exceeds {MAX_NESTING}", self.tok.line)

    def leave(self, levels: int = 1) -> None:
        self.depth -= levels

    # -- module
    def module(self) -> Module:
        try:
            self.expect("module")
            name = self.path()
            self.expect("version")
            if self.tok.kind != "string" or not self.tok.value:
                self.fail("expected non-empty version string")
        except AirError as exc:
            raise AirError(
                "E_MISSING_MODULE", 'Missing valid `module <name> version "<semver>"` header at top of file', exc.line,
            ) from None
        version = self.next().value
        caps: dict[str, CapDecl] = {}
        types: dict[str, TypeDecl] = {}
        fns: dict[str, FnDecl] = {}
        order: list[str] = []
        consts: dict[str, ConstDecl] = {}
        while self.tok.kind != "eof":
            line = self.tok.line
            if self.at("cap"):
                c = self.cap_decl()
                if c.name in caps:
                    raise AirError("E_DUPLICATE_CAP", f"Duplicate capability '{c.name}'", line)
                caps[c.name] = c
            elif self.at("type"):
                t = self.type_decl()
                if t.name in types:
                    raise AirError("E_DUPLICATE_TYPE", f"Duplicate type '{t.name}'", line)
                types[t.name] = t
            elif self.at("const"):
                k = self.const_decl()
                if k.name in consts:
                    raise AirError("E_DUPLICATE_CONST", f"Duplicate constant '{k.name}'", line)
                consts[k.name] = k
            elif self.at("fn"):
                f = self.fn_decl()
                if f.name in fns:
                    raise AirError("E_DUPLICATE_FN", f"Duplicate function '{f.name}'", line)
                fns[f.name] = f
                order.append(f.name)
            else:
                raise AirError("E_UNEXPECTED_TOPLEVEL_TOKEN", f"Unexpected top-level token '{self.tok.text}'", line)
        return Module(name, version, caps, types, fns, order, consts)

    def path(self) -> str:
        parts = [self.ident().text]
        while self.at("."):
            self.next()
            parts.append(self.ident().text)
        return ".".join(parts)

    def cap_decl(self) -> CapDecl:
        line = self.expect("cap").line
        name = self.path()
        self.expect(":")
        self.expect("(")
        params: list[TypeRef] = []
        if not self.at(")"):
            params.append(self.type_ref())
            while self.at(","):
                self.next()
                params.append(self.type_ref())
        self.expect(")")
        self.expect("->")
        return CapDecl(name, tuple(params), self.type_ref(), line)

    def type_ref(self) -> TypeRef:
        t = self.ident()
        args: list[TypeRef] = []
        if self.at("["):
            self.next()
            self.enter()
            args.append(self.type_ref())
            while self.at(","):
                self.next()
                args.append(self.type_ref())
            self.expect("]")
            self.leave()
        return TypeRef(t.text, tuple(args), t.line)

    def type_decl(self) -> TypeDecl:
        line = self.expect("type").line
        name = self.ident().text
        self.expect("=")
        if self.at_ident() and self.tok.text == "Record":
            self.next()
            self.expect("{")
            fields: list[tuple[str, TypeRef]] = []
            while not self.at("}"):
                fname = self.ident().text
                self.expect(":")
                fields.append((fname, self.type_ref()))
                if not self.at("}"):
                    self.expect(",")
            self.expect("}")
            return TypeDecl(name, RecordDef(tuple(fields)), line)
        if self.at_ident() and self.tok.text == "Union":
            self.next()
            self.expect("{")
            variants: list[tuple[str, tuple[TypeRef, ...]]] = []
            while not self.at("}"):
                vname = self.ident().text
                vargs: list[TypeRef] = []
                if self.at("("):
                    self.next()
                    vargs.append(self.type_ref())
                    while self.at(","):
                        self.next()
                        vargs.append(self.type_ref())
                    self.expect(")")
                variants.append((vname, tuple(vargs)))
                if not self.at("}"):
                    self.expect(",")
            self.expect("}")
            return TypeDecl(name, UnionDef(tuple(variants)), line)
        base = self.type_ref()
        self.expect("where")
        return TypeDecl(name, RefinementDef(base, self.expr()), line)

    def const_decl(self) -> ConstDecl:
        line = self.expect("const").line
        name = self.ident().text
        self.expect(":")
        t = self.type_ref()
        self.expect("=")
        value = self.expr()
        return ConstDecl(name, t, value, line, self.toks[self.i - 1].line)

    def fn_decl(self) -> FnDecl:
        line = self.expect("fn").line
        name = self.ident().text
        self.expect("(")
        params: list[Param] = []
        if not self.at(")"):
            while True:
                p = self.ident()
                self.expect(":")
                params.append(Param(p.text, self.type_ref(), p.line))
                if not self.at(","):
                    break
                self.next()
        self.expect(")")
        self.expect("->")
        ret = self.type_ref()
        self.expect("effects")
        self.expect("[")
        effects: list[str] = []
        if not self.at("]"):
            effects.append(self.path())
            while self.at(","):
                self.next()
                effects.append(self.path())
        self.expect("]")
        requires: list[Expr] = []
        ensures: list[Expr] = []
        while self.at("requires"):
            self.next()
            requires.append(self.expr())
        while self.at("ensures"):
            self.next()
            ensures.append(self.expr())
        body = self.block()
        return FnDecl(name, params, ret, effects, requires, ensures, body, line)

    # -- statements
    def block(self) -> Block:
        line = self.expect("{").line
        self.enter()
        stmts: list[Stmt] = []
        while not self.at("}"):
            if self.tok.kind == "eof":
                self.fail("unclosed block")
            stmts.append(self.stmt())
        self.expect("}")
        self.leave()
        return Block(stmts, line)

    def stmt(self) -> Stmt:
        line = self.tok.line
        if self.at("let"):
            self.next()
            name = self.ident().text
            self.expect("=")
            return Let(name, self.expr(), line)
        if self.at("return"):
            self.next()
            return Return(self.expr(), line)
        if self.at("if"):
            return self.if_stmt()
        if self.at("match"):
            m = self.match_expr(stmt_level=True)
            if self.at("?"):
                self.fail("`?` cannot follow a match statement")
            return m
        return ExprStmt(self.expr(), line)

    def if_stmt(self) -> If:
        line = self.expect("if").line
        cond = self.expr()
        then = self.block()
        orelse: Optional[Block] = None
        if self.at("else"):
            self.next()
            if self.at("if"):
                self.enter()            # an `else if` chain nests one level per link
                nested = self.if_stmt()
                self.leave()
                orelse = Block([nested], nested.line)
            else:
                orelse = self.block()
        return If(cond, then, orelse, line)

    def match_expr(self, stmt_level: bool) -> MatchExpr:
        line = self.expect("match").line
        self.enter()
        scrut = self.expr()
        self.expect("{")
        arms: list[MatchArm] = []
        while not self.at("}"):
            pat = self.pattern()
            arm_line = self.expect("=>").line
            body: Union[Block, Expr] = self.block() if (stmt_level and self.at("{")) else self.expr()
            arms.append(MatchArm(pat, body, arm_line))
            if not self.at("}"):
                self.expect(",")
        self.expect("}")
        self.leave()
        if not arms:
            raise AirError("E_SYNTAX_ERROR", "match needs at least one arm", line)
        return MatchExpr(scrut, arms, line)

    def pattern(self) -> Pattern:
        t = self.tok
        if t.kind == "int":
            self.next()
            return Pattern("lit", value=t.value, line=t.line)
        if t.kind == "string":
            self.next()
            return Pattern("lit", value=t.value, line=t.line)
        if self.at("true") or self.at("false"):
            self.next()
            return Pattern("lit", value=(t.text == "true"), line=t.line)
        name = self.ident()
        if name.text == "_":
            return Pattern("wild", line=name.line)
        if "A" <= name.text[0] <= "Z":
            args: list[Pattern] = []
            if self.at("("):
                self.next()
                self.enter()
                args.append(self.pattern())
                while self.at(","):
                    self.next()
                    args.append(self.pattern())
                self.expect(")")
                self.leave()
            return Pattern("ctor", name=name.text, args=args, line=name.line)
        return Pattern("bind", name=name.text, line=name.line)

    # -- expressions (precedence climbing)
    def expr(self) -> Expr:
        self.enter()
        e = self.or_expr()
        self.leave()
        return e

    def or_expr(self) -> Expr:
        e = self.and_expr()
        links = 0
        while self.at("or"):
            line = self.next().line
            self.enter()
            links += 1
            e = Binary("or", e, self.and_expr(), line)
        self.leave(links)
        return e

    def and_expr(self) -> Expr:
        e = self.not_expr()
        links = 0
        while self.at("and"):
            line = self.next().line
            self.enter()
            links += 1
            e = Binary("and", e, self.not_expr(), line)
        self.leave(links)
        return e

    def not_expr(self) -> Expr:
        if self.at("not"):
            line = self.next().line
            self.enter()
            e = Unary("not", self.not_expr(), line)
            self.leave()
            return e
        return self.cmp_expr()

    def cmp_expr(self) -> Expr:
        e = self.add_expr()
        for op in ("==", "!=", "<=", ">=", "<", ">"):
            if self.at(op):
                line = self.next().line
                e = Binary(op, e, self.add_expr(), line)
                for op2 in ("==", "!=", "<=", ">=", "<", ">"):
                    if self.at(op2):
                        self.fail("comparison operators do not chain")
                break
        return e

    def add_expr(self) -> Expr:
        e = self.mul_expr()
        links = 0
        while self.at("+") or self.at("-"):
            t = self.next()
            self.enter()
            links += 1
            e = Binary(t.text, e, self.mul_expr(), t.line)
        self.leave(links)
        return e

    def mul_expr(self) -> Expr:
        e = self.unary()
        links = 0
        while self.at("*"):
            t = self.next()
            self.enter()
            links += 1
            e = Binary("*", e, self.unary(), t.line)
        self.leave(links)
        return e

    def unary(self) -> Expr:
        if self.at("-"):
            line = self.next().line
            self.enter()
            e = Unary("-", self.unary(), line)
            self.leave()
            return e
        return self.postfix()

    def postfix(self) -> Expr:
        e = self.primary()
        links = 0
        while True:
            if self.at(".") or self.at("(") or self.at("?") or self.at("with"):
                self.enter()
                links += 1
            if self.at("."):
                self.next()
                name = self.ident()
                e = Field(e, name.text, name.line)
            elif self.at("("):
                line = self.next().line
                args: list[Expr] = []
                if not self.at(")"):
                    args.append(self.expr())
                    while self.at(","):
                        self.next()
                        args.append(self.expr())
                self.expect(")")
                e = Call(e, args, line)
            elif self.at("?"):
                e = Try(e, self.next().line)
            elif self.at("with"):
                line = self.next().line
                self.expect("{")
                updates: list[tuple[str, Expr]] = []
                while not self.at("}"):
                    fname = self.ident().text
                    self.expect(":")
                    updates.append((fname, self.expr()))
                    if not self.at("}"):
                        self.expect(",")
                self.expect("}")
                if not updates:
                    raise AirError("E_SYNTAX_ERROR", "`with {}` needs at least one field", line)
                e = With(e, updates, line)
            else:
                self.leave(links)
                return e

    def primary(self) -> Expr:
        t = self.tok
        if t.kind == "int":
            self.next()
            return Lit(t.value, t.line)
        if t.kind == "string":
            self.next()
            return Lit(t.value, t.line)
        if self.at("true") or self.at("false"):
            self.next()
            return Lit(t.text == "true", t.line)
        if self.at("("):
            self.next()
            if self.at(")"):
                self.next()
                return Lit(None, t.line)
            e = self.expr()
            self.expect(")")
            return e
        if self.at("["):
            self.next()
            items: list[Expr] = []
            if not self.at("]"):
                items.append(self.expr())
                while self.at(","):
                    self.next()
                    items.append(self.expr())
            self.expect("]")
            return ListLit(items, t.line)
        if self.at("match"):
            return self.match_expr(stmt_level=False)
        if t.kind == "ident" and t.text in LIST_OPS and self.peek_is(1, "("):
            return self.list_op()
        if (t.kind == "ident" and "A" <= t.text[0] <= "Z" and self.peek_is(1, "{")
                and self.peek(2).kind == "ident" and self.peek_is(3, ":")):
            return self.record_lit()
        if t.kind == "ident":
            self.next()
            return Name(t.text, t.line)
        self.fail("expected expression")
        raise AssertionError("unreachable")

    def list_op(self) -> ListOp:
        """`op(seq, var => body)`. The `var => body` part is not an expression: it exists only here."""
        t = self.next()
        self.expect("(")
        self.enter()
        seq = self.expr()
        self.expect(",")
        var = self.ident().text
        self.expect("=>")
        body = self.expr()
        self.expect(")")
        self.leave()
        return ListOp(t.text, seq, var, body, t.line)

    def record_lit(self) -> RecordLit:
        t = self.next()
        self.expect("{")
        self.enter()
        fields: list[tuple[str, Expr]] = []
        while not self.at("}"):
            fname = self.ident().text
            self.expect(":")
            fields.append((fname, self.expr()))
            if not self.at("}"):
                self.expect(",")
        self.expect("}")
        self.leave()
        return RecordLit(t.text, fields, t.line)


def parse_module(src: str) -> Module:
    return _Parser(tokenize(src)).module()
