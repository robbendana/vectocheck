//! Zero-dependency Rust static verifier for VectoCheck (`.air`) v0.6.
//!
//! This is a line-for-line port of the Python front end in `verifiers/python/vectocheck_py`
//! (`lexer.py`, `parser.py`, `checker.py`). It parses the source with a real lexer and a
//! recursive-descent parser and checks the AST; nothing is matched with text scans.
//!
//! Both verifiers must report the same error code for every input. The checks below are
//! therefore performed in exactly the order the Python code performs them. The differential
//! fuzzer (`tests/redteam/fuzz/differential_fuzzer.py`) enforces this in CI.
//!
//! Grammar: `specs/grammar/vectocheck_v0_3.ebnf`.

use std::collections::{BTreeMap, BTreeSet};

pub const MAX_SOURCE_BYTES: usize = 262_144;
pub const MAX_NESTING: usize = 64;
pub const MAX_FUNCTIONS: usize = 64;
pub const MAX_AST_FUNCTIONS: usize = MAX_FUNCTIONS;
/// Worst-case fn + cap invocations reachable from any single entry.
pub const MAX_CALL_TREE: u64 = 4_096;
/// Runtime list cap; a call inside a map/filter/all/any body counts this many times.
pub const MAX_LIST_LEN: u64 = 1_024;
pub const MAX_TY_DEPTH: usize = 64;
const INT32_MAX: u64 = 2_147_483_647;

const FORBIDDEN_KEYWORDS: [&str; 6] = ["while", "for", "loop", "goto", "eval", "exec"];
const KEYWORDS: [&str; 21] = [
    "module", "version", "cap", "type", "fn", "effects", "requires", "ensures", "let", "if", "else",
    "match", "return", "with", "and", "or", "not", "true", "false", "where", "const",
];
/// Longest first so `->` wins over `-`, `==` over `=`, and so on.
const PUNCT: [&str; 22] = [
    "->", "=>", "==", "!=", "<=", ">=", "(", ")", "{", "}", "[", "]", ",", ":", ".", "?", "=", "<", ">",
    "+", "-", "*",
];
const PRIMS: [&str; 4] = ["Int32", "Bool", "String", "Unit"];
/// Pure, total, first-order builtins: name and arity.
const BUILTINS: [(&str, usize); 32] = [
    ("contains", 2),
    ("len", 1),
    ("append", 2),
    ("concat", 2),
    ("take_last", 2),
    ("join", 2),
    ("get_or", 3),
    ("int_to_string", 1),
    ("clip", 2),
    ("sha256", 1),
    // v0.3.1 text and arithmetic; parse_int, div and mod return Result[Int32, String].
    ("lower", 1),
    ("upper", 1),
    ("trim", 1),
    ("starts_with", 2),
    ("ends_with", 2),
    ("parse_int", 1),
    ("div", 2),
    ("mod", 2),
    // v0.4 text: split a string, split a name into lowercase words (camelCase too), find, replace.
    ("split", 2),
    ("words", 1),
    ("index_of", 2),
    ("replace", 3),
    // v0.4.1: split a name only at non-letter/digit characters, never inside camelCase.
    ("words_plain", 1),
    // v0.4 JSON: parse strictly, read nested values. Readers return JNull / None / [] when absent.
    ("json_parse", 1),
    ("json_get", 2),
    ("json_at", 2),
    ("json_path", 2),
    ("json_str", 1),
    ("json_int", 1),
    ("json_bool", 1),
    ("json_list", 1),
    ("json_keys", 1),
];
/// The builtin Json type is a union with these constructors (v0.4).
const JSON_CTORS: [(&str, usize); 7] =
    [("JNull", 0), ("JBool", 1), ("JInt", 1), ("JNum", 1), ("JStr", 1), ("JList", 1), ("JObj", 1)];
const BUILTIN_CTORS: [(&str, usize); 11] = [
    ("Ok", 1),
    ("Err", 1),
    ("Some", 1),
    ("None", 0),
    ("JNull", 0),
    ("JBool", 1),
    ("JInt", 1),
    ("JNum", 1),
    ("JStr", 1),
    ("JList", 1),
    ("JObj", 1),
];
const BUILTIN_TYPES: [&str; 1] = ["Json"];
/// v0.4 bounded list operations, parsed as special forms `op(seq, var => body)`; never values.
const LIST_OPS: [&str; 4] = ["map", "filter", "all", "any"];

fn generic_arity(name: &str) -> Option<usize> {
    match name {
        "Result" | "Map" => Some(2),
        "List" | "Option" => Some(1),
        _ => None,
    }
}

fn builtin_arity(name: &str) -> Option<usize> {
    BUILTINS.iter().find(|(n, _)| *n == name).map(|(_, a)| *a)
}

fn builtin_ctor_arity(name: &str) -> Option<usize> {
    BUILTIN_CTORS.iter().find(|(n, _)| *n == name).map(|(_, a)| *a)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationFailure {
    pub code: &'static str,
    pub message: String,
    pub line: usize,
}

impl std::fmt::Display for VerificationFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.line > 0 {
            write!(f, "[{}] (line {}): {}", self.code, self.line, self.message)
        } else {
            write!(f, "[{}]: {}", self.code, self.message)
        }
    }
}

type Res<T> = Result<T, VerificationFailure>;

fn fail<T>(code: &'static str, message: impl Into<String>, line: usize) -> Res<T> {
    Err(VerificationFailure { code, message: message.into(), line })
}

#[derive(Debug, Clone)]
pub struct VerifiedReport {
    pub module_name: String,
    pub version: String,
    pub capabilities: Vec<String>,
    pub functions: Vec<String>,
    pub topological_order: Vec<String>,
}

// ====================================================================== lexer

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Ident,
    Int,
    Str,
    Kw,
    Punct,
    Eof,
}

#[derive(Debug, Clone)]
struct Token {
    kind: Kind,
    text: String,
    /// Decoded value of a string literal (empty for every other token kind).
    value: String,
    line: usize,
}

fn is_ident_start(c: char) -> bool {
    c.is_ascii_alphabetic() || c == '_'
}

fn is_ident_char(c: char) -> bool {
    is_ident_start(c) || c.is_ascii_digit()
}

fn starts_with(src: &[char], i: usize, pat: &str) -> bool {
    let mut k = i;
    for pc in pat.chars() {
        if k >= src.len() || src[k] != pc {
            return false;
        }
        k += 1;
    }
    true
}

fn tokenize(source: &str) -> Res<Vec<Token>> {
    if source.len() > MAX_SOURCE_BYTES {
        return fail("E_SOURCE_TOO_LARGE", format!("Source exceeds {} bytes", MAX_SOURCE_BYTES), 1);
    }
    let src: Vec<char> = source.chars().collect();
    let n = src.len();
    if let Some(pos) = src.iter().position(|&c| c == '\0') {
        let line = src[..pos].iter().filter(|&&c| c == '\n').count() + 1;
        return fail("E_NULL_BYTE_FORBIDDEN", "Null byte in source", line);
    }

    let mut toks: Vec<Token> = Vec::new();
    let mut i = 0usize;
    let mut line = 1usize;

    while i < n {
        let c = src[i];
        if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
            if c == '\n' {
                line += 1;
            }
            i += 1;
            continue;
        }
        if starts_with(&src, i, "//") {
            while i < n && src[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if starts_with(&src, i, "/*") {
            let start_line = line;
            i += 2;
            while i < n && !starts_with(&src, i, "*/") {
                if src[i] == '\n' {
                    line += 1;
                }
                i += 1;
            }
            if i >= n {
                return fail("E_UNTERMINATED_COMMENT", "Unterminated block comment", start_line);
            }
            i += 2;
            continue;
        }
        let tl = line;
        if c == '"' {
            i += 1;
            let mut value = String::new();
            loop {
                if i >= n || src[i] == '\n' {
                    return fail("E_UNTERMINATED_STRING", "Unterminated string literal", tl);
                }
                let ch = src[i];
                if ch == '"' {
                    i += 1;
                    break;
                }
                if ch == '\\' {
                    if i + 1 >= n {
                        return fail("E_UNTERMINATED_STRING", "Unterminated string literal", tl);
                    }
                    let esc = src[i + 1];
                    if !(esc == '"' || esc == '\\' || esc == 'n' || esc == 't') {
                        return fail("E_BAD_ESCAPE", format!("Unknown escape '\\{}'", esc), line);
                    }
                    value.push(match esc {
                        'n' => '\n',
                        't' => '\t',
                        other => other,
                    });
                    i += 2;
                    continue;
                }
                value.push(ch);
                i += 1;
            }
            toks.push(Token { kind: Kind::Str, text: String::new(), value, line: tl });
            continue;
        }
        if !(' '..='~').contains(&c) {
            return fail("E_NON_ASCII_CODE", format!("Character {:?} outside strings/comments", c), line);
        }
        if c.is_ascii_digit() {
            let mut j = i;
            while j < n && src[j].is_ascii_digit() {
                j += 1;
            }
            if j < n && is_ident_char(src[j]) {
                return fail("E_SYNTAX_ERROR", "Malformed number literal", line);
            }
            let text: String = src[i..j].iter().collect();
            if text.len() > 1 && text.starts_with('0') {
                return fail("E_SYNTAX_ERROR", format!("Leading zeros are not allowed: {}", text), line);
            }
            // Bounded before parsing: no huge-literal cost, and no value outside Int32.
            if text.len() > 10 || text.parse::<u64>().map(|v| v > INT32_MAX).unwrap_or(true) {
                return fail("E_INT_LITERAL_RANGE", "Integer literal exceeds Int32", line);
            }
            toks.push(Token { kind: Kind::Int, text, value: String::new(), line: tl });
            i = j;
            continue;
        }
        if is_ident_start(c) {
            let mut j = i;
            while j < n && is_ident_char(src[j]) {
                j += 1;
            }
            let text: String = src[i..j].iter().collect();
            if j < n && src[j] > '~' {
                return fail("E_NON_ASCII_CODE", format!("Character {:?} outside strings/comments", src[j]), line);
            }
            if FORBIDDEN_KEYWORDS.contains(&text.as_str()) {
                return fail("E_TURING_LOOP_FORBIDDEN", format!("Keyword '{}' is forbidden", text), line);
            }
            let kind = if KEYWORDS.contains(&text.as_str()) { Kind::Kw } else { Kind::Ident };
            toks.push(Token { kind, text, value: String::new(), line: tl });
            i = j;
            continue;
        }
        let mut matched = false;
        for p in PUNCT {
            if starts_with(&src, i, p) {
                toks.push(Token { kind: Kind::Punct, text: p.to_string(), value: String::new(), line: tl });
                i += p.chars().count();
                matched = true;
                break;
            }
        }
        if !matched {
            return fail("E_SYNTAX_ERROR", format!("Unexpected character {:?}", c), line);
        }
    }
    toks.push(Token { kind: Kind::Eof, text: String::new(), value: String::new(), line });
    Ok(toks)
}

// ====================================================================== AST

#[derive(Debug, Clone)]
struct TypeRef {
    name: String,
    args: Vec<TypeRef>,
    line: usize,
}

impl std::fmt::Display for TypeRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.name)?;
        if !self.args.is_empty() {
            let parts: Vec<String> = self.args.iter().map(|a| a.to_string()).collect();
            write!(f, "[{}]", parts.join(", "))?;
        }
        Ok(())
    }
}

#[derive(Debug)]
struct CapDecl {
    name: String,
    params: Vec<TypeRef>,
    ret: TypeRef,
    line: usize,
}

#[derive(Debug)]
enum TypeDef {
    Refinement { base: TypeRef, predicate: Expr },
    Record(Vec<(String, TypeRef)>),
    Union(Vec<(String, Vec<TypeRef>)>),
}

#[derive(Debug)]
struct TypeDecl {
    name: String,
    definition: TypeDef,
    line: usize,
}

/// The value of a literal: an Int32, a decoded string, a Bool, or `()`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LitVal {
    Int(i64),
    Str(String),
    Bool(bool),
    Unit,
}

#[derive(Debug)]
enum Expr {
    Lit { value: LitVal, line: usize },
    Name { ident: String, line: usize },
    Field { obj: Box<Expr>, name: String, line: usize },
    Call { callee: Box<Expr>, args: Vec<Expr>, line: usize },
    Try { expr: Box<Expr>, line: usize },
    With { obj: Box<Expr>, updates: Vec<(String, Expr)>, line: usize },
    Unary { op: &'static str, operand: Box<Expr>, line: usize },
    Binary { op: &'static str, left: Box<Expr>, right: Box<Expr>, line: usize },
    ListLit { items: Vec<Expr>, line: usize },
    Match(Box<MatchExpr>),
    /// `map(xs, x => body)` and filter / all / any.
    ListOp { op: String, seq: Box<Expr>, var: String, body: Box<Expr>, line: usize },
    /// `TypeName { field: expr, ... }`
    RecordLit { type_name: String, fields: Vec<(String, Expr)>, line: usize },
}

impl Expr {
    fn line(&self) -> usize {
        match self {
            Expr::Lit { line, .. }
            | Expr::Name { line, .. }
            | Expr::Field { line, .. }
            | Expr::Call { line, .. }
            | Expr::Try { line, .. }
            | Expr::With { line, .. }
            | Expr::Unary { line, .. }
            | Expr::Binary { line, .. }
            | Expr::ListLit { line, .. }
            | Expr::ListOp { line, .. }
            | Expr::RecordLit { line, .. } => *line,
            Expr::Match(m) => m.line,
        }
    }
}

#[derive(Debug)]
enum Pattern {
    Wild,
    Lit { value: LitVal, line: usize },
    Bind { name: String, line: usize },
    Ctor { name: String, args: Vec<Pattern>, line: usize },
}

#[derive(Debug)]
enum ArmBody {
    Block(Block),
    Expr(Expr),
}

#[derive(Debug)]
struct MatchArm {
    pattern: Pattern,
    body: ArmBody,
}

#[derive(Debug)]
struct MatchExpr {
    scrutinee: Expr,
    arms: Vec<MatchArm>,
    line: usize,
}

#[derive(Debug)]
enum Stmt {
    Let { name: String, value: Expr, line: usize },
    If { cond: Expr, then: Block, orelse: Option<Block>, line: usize },
    Return { value: Expr, line: usize },
    Expr { expr: Expr, line: usize },
    Match(MatchExpr),
}

impl Stmt {
    fn line(&self) -> usize {
        match self {
            Stmt::Let { line, .. } | Stmt::If { line, .. } | Stmt::Return { line, .. } | Stmt::Expr { line, .. } => *line,
            Stmt::Match(m) => m.line,
        }
    }
}

#[derive(Debug)]
struct Block {
    stmts: Vec<Stmt>,
}

#[derive(Debug)]
struct Param {
    name: String,
    ty: TypeRef,
    line: usize,
}

#[derive(Debug)]
struct FnDecl {
    name: String,
    params: Vec<Param>,
    ret: TypeRef,
    effects: Vec<String>,
    requires: Vec<Expr>,
    ensures: Vec<Expr>,
    body: Block,
    line: usize,
}

/// v0.4.1 `const NAME: Type = literal`.
#[derive(Debug)]
pub(crate) struct ConstDecl {
    pub(crate) name: String,
    ty: TypeRef,
    pub(crate) value: Expr,
    line: usize,
}

/// Declarations in source order (the Python dicts preserve insertion order, and the checker
/// walks them in that order).
#[derive(Debug)]
struct Module {
    name: String,
    version: String,
    caps: Vec<CapDecl>,
    types: Vec<TypeDecl>,
    functions: Vec<FnDecl>,
    consts: Vec<ConstDecl>,
}

// ====================================================================== parser

struct Parser {
    toks: Vec<Token>,
    i: usize,
    depth: usize,
}

impl Parser {
    fn tok(&self) -> &Token {
        &self.toks[self.i]
    }

    fn at(&self, text: &str) -> bool {
        let t = self.tok();
        (t.kind == Kind::Kw || t.kind == Kind::Punct) && t.text == text
    }

    fn at_ident(&self) -> bool {
        self.tok().kind == Kind::Ident
    }

    fn at_ident_text(&self, text: &str) -> bool {
        self.at_ident() && self.tok().text == text
    }

    fn next(&mut self) -> Token {
        let t = self.tok().clone();
        if t.kind != Kind::Eof {
            self.i += 1;
        }
        t
    }

    fn syntax<T>(&self, msg: &str) -> Res<T> {
        let t = self.tok();
        fail("E_SYNTAX_ERROR", format!("{}, found '{}'", msg, t.text), t.line)
    }

    fn expect(&mut self, text: &str) -> Res<Token> {
        if !self.at(text) {
            return self.syntax(&format!("expected '{}'", text));
        }
        Ok(self.next())
    }

    fn ident(&mut self) -> Res<Token> {
        if !self.at_ident() {
            return self.syntax("expected identifier");
        }
        Ok(self.next())
    }

    fn enter(&mut self) -> Res<()> {
        self.depth += 1;
        if self.depth > MAX_NESTING {
            return fail("E_NESTING_TOO_DEEP", format!("Nesting exceeds {}", MAX_NESTING), self.tok().line);
        }
        Ok(())
    }

    fn leave(&mut self, levels: usize) {
        self.depth -= levels;
    }

    // -- module
    fn header(&mut self) -> Res<String> {
        self.expect("module")?;
        let name = self.path()?;
        self.expect("version")?;
        if self.tok().kind != Kind::Str || self.tok().value.is_empty() {
            return self.syntax("expected non-empty version string");
        }
        Ok(name)
    }

    fn module(&mut self) -> Res<Module> {
        let name = match self.header() {
            Ok(n) => n,
            Err(e) => {
                return fail(
                    "E_MISSING_MODULE",
                    "Missing valid `module <name> version \"<semver>\"` header at top of file",
                    e.line,
                )
            }
        };
        let version = self.next().value;
        let mut caps: Vec<CapDecl> = Vec::new();
        let mut types: Vec<TypeDecl> = Vec::new();
        let mut fns: Vec<FnDecl> = Vec::new();
        let mut consts: Vec<ConstDecl> = Vec::new();
        while self.tok().kind != Kind::Eof {
            let line = self.tok().line;
            if self.at("cap") {
                let c = self.cap_decl()?;
                if caps.iter().any(|x| x.name == c.name) {
                    return fail("E_DUPLICATE_CAP", format!("Duplicate capability '{}'", c.name), line);
                }
                caps.push(c);
            } else if self.at("type") {
                let t = self.type_decl()?;
                if types.iter().any(|x| x.name == t.name) {
                    return fail("E_DUPLICATE_TYPE", format!("Duplicate type '{}'", t.name), line);
                }
                types.push(t);
            } else if self.at("const") {
                let k = self.const_decl()?;
                if consts.iter().any(|x| x.name == k.name) {
                    return fail("E_DUPLICATE_CONST", format!("Duplicate constant '{}'", k.name), line);
                }
                consts.push(k);
            } else if self.at("fn") {
                let f = self.fn_decl()?;
                if fns.iter().any(|x| x.name == f.name) {
                    return fail("E_DUPLICATE_FN", format!("Duplicate function '{}'", f.name), line);
                }
                fns.push(f);
            } else {
                return fail(
                    "E_UNEXPECTED_TOPLEVEL_TOKEN",
                    format!("Unexpected top-level token '{}'", self.tok().text),
                    line,
                );
            }
        }
        Ok(Module { name, version, caps, types, functions: fns, consts })
    }

    fn path(&mut self) -> Res<String> {
        let mut parts = vec![self.ident()?.text];
        while self.at(".") {
            self.next();
            parts.push(self.ident()?.text);
        }
        Ok(parts.join("."))
    }

    fn cap_decl(&mut self) -> Res<CapDecl> {
        let line = self.expect("cap")?.line;
        let name = self.path()?;
        self.expect(":")?;
        self.expect("(")?;
        let mut params = Vec::new();
        if !self.at(")") {
            params.push(self.type_ref()?);
            while self.at(",") {
                self.next();
                params.push(self.type_ref()?);
            }
        }
        self.expect(")")?;
        self.expect("->")?;
        let ret = self.type_ref()?;
        Ok(CapDecl { name, params, ret, line })
    }

    fn type_ref(&mut self) -> Res<TypeRef> {
        let t = self.ident()?;
        let mut args = Vec::new();
        if self.at("[") {
            self.next();
            self.enter()?;
            args.push(self.type_ref()?);
            while self.at(",") {
                self.next();
                args.push(self.type_ref()?);
            }
            self.expect("]")?;
            self.leave(1);
        }
        Ok(TypeRef { name: t.text, args, line: t.line })
    }

    fn type_decl(&mut self) -> Res<TypeDecl> {
        let line = self.expect("type")?.line;
        let name = self.ident()?.text;
        self.expect("=")?;
        if self.at_ident_text("Record") {
            self.next();
            self.expect("{")?;
            let mut fields = Vec::new();
            while !self.at("}") {
                let fname = self.ident()?.text;
                self.expect(":")?;
                fields.push((fname, self.type_ref()?));
                if !self.at("}") {
                    self.expect(",")?;
                }
            }
            self.expect("}")?;
            return Ok(TypeDecl { name, definition: TypeDef::Record(fields), line });
        }
        if self.at_ident_text("Union") {
            self.next();
            self.expect("{")?;
            let mut variants = Vec::new();
            while !self.at("}") {
                let vname = self.ident()?.text;
                let mut vargs = Vec::new();
                if self.at("(") {
                    self.next();
                    vargs.push(self.type_ref()?);
                    while self.at(",") {
                        self.next();
                        vargs.push(self.type_ref()?);
                    }
                    self.expect(")")?;
                }
                variants.push((vname, vargs));
                if !self.at("}") {
                    self.expect(",")?;
                }
            }
            self.expect("}")?;
            return Ok(TypeDecl { name, definition: TypeDef::Union(variants), line });
        }
        let base = self.type_ref()?;
        self.expect("where")?;
        let predicate = self.expr()?;
        Ok(TypeDecl { name, definition: TypeDef::Refinement { base, predicate }, line })
    }

    fn const_decl(&mut self) -> Res<ConstDecl> {
        let line = self.expect("const")?.line;
        let name = self.ident()?.text;
        self.expect(":")?;
        let ty = self.type_ref()?;
        self.expect("=")?;
        let value = self.expr()?;
        Ok(ConstDecl { name, ty, value, line })
    }

    fn fn_decl(&mut self) -> Res<FnDecl> {
        let line = self.expect("fn")?.line;
        let name = self.ident()?.text;
        self.expect("(")?;
        let mut params = Vec::new();
        if !self.at(")") {
            loop {
                let p = self.ident()?;
                self.expect(":")?;
                let ty = self.type_ref()?;
                params.push(Param { name: p.text, ty, line: p.line });
                if !self.at(",") {
                    break;
                }
                self.next();
            }
        }
        self.expect(")")?;
        self.expect("->")?;
        let ret = self.type_ref()?;
        self.expect("effects")?;
        self.expect("[")?;
        let mut effects = Vec::new();
        if !self.at("]") {
            effects.push(self.path()?);
            while self.at(",") {
                self.next();
                effects.push(self.path()?);
            }
        }
        self.expect("]")?;
        let mut requires = Vec::new();
        let mut ensures = Vec::new();
        while self.at("requires") {
            self.next();
            requires.push(self.expr()?);
        }
        while self.at("ensures") {
            self.next();
            ensures.push(self.expr()?);
        }
        let body = self.block()?;
        Ok(FnDecl { name, params, ret, effects, requires, ensures, body, line })
    }

    // -- statements
    fn block(&mut self) -> Res<Block> {
        self.expect("{")?;
        self.enter()?;
        let mut stmts = Vec::new();
        while !self.at("}") {
            if self.tok().kind == Kind::Eof {
                return self.syntax("unclosed block");
            }
            stmts.push(self.stmt()?);
        }
        self.expect("}")?;
        self.leave(1);
        Ok(Block { stmts })
    }

    fn stmt(&mut self) -> Res<Stmt> {
        let line = self.tok().line;
        if self.at("let") {
            self.next();
            let name = self.ident()?.text;
            self.expect("=")?;
            let value = self.expr()?;
            return Ok(Stmt::Let { name, value, line });
        }
        if self.at("return") {
            self.next();
            let value = self.expr()?;
            return Ok(Stmt::Return { value, line });
        }
        if self.at("if") {
            return self.if_stmt();
        }
        if self.at("match") {
            let m = self.match_expr(true)?;
            if self.at("?") {
                return self.syntax("`?` cannot follow a match statement");
            }
            return Ok(Stmt::Match(m));
        }
        let expr = self.expr()?;
        Ok(Stmt::Expr { expr, line })
    }

    fn if_stmt(&mut self) -> Res<Stmt> {
        let line = self.expect("if")?.line;
        let cond = self.expr()?;
        let then = self.block()?;
        let mut orelse = None;
        if self.at("else") {
            self.next();
            if self.at("if") {
                self.enter()?; // an `else if` chain nests one level per link
                let nested = self.if_stmt()?;
                self.leave(1);
                orelse = Some(Block { stmts: vec![nested] });
            } else {
                orelse = Some(self.block()?);
            }
        }
        Ok(Stmt::If { cond, then, orelse, line })
    }

    fn match_expr(&mut self, stmt_level: bool) -> Res<MatchExpr> {
        let line = self.expect("match")?.line;
        self.enter()?;
        let scrutinee = self.expr()?;
        self.expect("{")?;
        let mut arms = Vec::new();
        while !self.at("}") {
            let pattern = self.pattern()?;
            self.expect("=>")?;
            let body = if stmt_level && self.at("{") {
                ArmBody::Block(self.block()?)
            } else {
                ArmBody::Expr(self.expr()?)
            };
            arms.push(MatchArm { pattern, body });
            if !self.at("}") {
                self.expect(",")?;
            }
        }
        self.expect("}")?;
        self.leave(1);
        if arms.is_empty() {
            return fail("E_SYNTAX_ERROR", "match needs at least one arm", line);
        }
        Ok(MatchExpr { scrutinee, arms, line })
    }

    fn pattern(&mut self) -> Res<Pattern> {
        let kind = self.tok().kind;
        if kind == Kind::Int || kind == Kind::Str {
            let t = self.next();
            let line = t.line;
            return Ok(Pattern::Lit { value: lit_of(&t), line });
        }
        if self.at("true") || self.at("false") {
            let t = self.next();
            return Ok(Pattern::Lit { value: LitVal::Bool(t.text == "true"), line: t.line });
        }
        let name = self.ident()?;
        if name.text == "_" {
            return Ok(Pattern::Wild);
        }
        if is_upper(&name.text) {
            let mut args = Vec::new();
            if self.at("(") {
                self.next();
                self.enter()?;
                args.push(self.pattern()?);
                while self.at(",") {
                    self.next();
                    args.push(self.pattern()?);
                }
                self.expect(")")?;
                self.leave(1);
            }
            return Ok(Pattern::Ctor { name: name.text, args, line: name.line });
        }
        Ok(Pattern::Bind { name: name.text, line: name.line })
    }

    // -- expressions (precedence climbing)
    fn expr(&mut self) -> Res<Expr> {
        self.enter()?;
        let e = self.or_expr()?;
        self.leave(1);
        Ok(e)
    }

    fn or_expr(&mut self) -> Res<Expr> {
        let mut e = self.and_expr()?;
        let mut links = 0;
        while self.at("or") {
            let line = self.next().line;
            self.enter()?;
            links += 1;
            let right = self.and_expr()?;
            e = Expr::Binary { op: "or", left: Box::new(e), right: Box::new(right), line };
        }
        self.leave(links);
        Ok(e)
    }

    fn and_expr(&mut self) -> Res<Expr> {
        let mut e = self.not_expr()?;
        let mut links = 0;
        while self.at("and") {
            let line = self.next().line;
            self.enter()?;
            links += 1;
            let right = self.not_expr()?;
            e = Expr::Binary { op: "and", left: Box::new(e), right: Box::new(right), line };
        }
        self.leave(links);
        Ok(e)
    }

    fn not_expr(&mut self) -> Res<Expr> {
        if self.at("not") {
            let line = self.next().line;
            self.enter()?;
            let operand = self.not_expr()?;
            self.leave(1);
            return Ok(Expr::Unary { op: "not", operand: Box::new(operand), line });
        }
        self.cmp_expr()
    }

    fn cmp_expr(&mut self) -> Res<Expr> {
        const OPS: [&str; 6] = ["==", "!=", "<=", ">=", "<", ">"];
        let mut e = self.add_expr()?;
        for op in OPS {
            if self.at(op) {
                let line = self.next().line;
                let right = self.add_expr()?;
                e = Expr::Binary { op, left: Box::new(e), right: Box::new(right), line };
                for op2 in OPS {
                    if self.at(op2) {
                        return self.syntax("comparison operators do not chain");
                    }
                }
                break;
            }
        }
        Ok(e)
    }

    fn add_expr(&mut self) -> Res<Expr> {
        let mut e = self.mul_expr()?;
        let mut links = 0;
        while self.at("+") || self.at("-") {
            let op = if self.at("+") { "+" } else { "-" };
            let line = self.next().line;
            self.enter()?;
            links += 1;
            let right = self.mul_expr()?;
            e = Expr::Binary { op, left: Box::new(e), right: Box::new(right), line };
        }
        self.leave(links);
        Ok(e)
    }

    fn mul_expr(&mut self) -> Res<Expr> {
        let mut e = self.unary()?;
        let mut links = 0;
        while self.at("*") {
            let line = self.next().line;
            self.enter()?;
            links += 1;
            let right = self.unary()?;
            e = Expr::Binary { op: "*", left: Box::new(e), right: Box::new(right), line };
        }
        self.leave(links);
        Ok(e)
    }

    fn unary(&mut self) -> Res<Expr> {
        if self.at("-") {
            let line = self.next().line;
            self.enter()?;
            let operand = self.unary()?;
            self.leave(1);
            return Ok(Expr::Unary { op: "-", operand: Box::new(operand), line });
        }
        self.postfix()
    }

    fn postfix(&mut self) -> Res<Expr> {
        let mut e = self.primary()?;
        let mut links = 0;
        loop {
            if self.at(".") || self.at("(") || self.at("?") || self.at("with") {
                self.enter()?;
                links += 1;
            }
            if self.at(".") {
                self.next();
                let name = self.ident()?;
                e = Expr::Field { obj: Box::new(e), name: name.text, line: name.line };
            } else if self.at("(") {
                let line = self.next().line;
                let mut args = Vec::new();
                if !self.at(")") {
                    args.push(self.expr()?);
                    while self.at(",") {
                        self.next();
                        args.push(self.expr()?);
                    }
                }
                self.expect(")")?;
                e = Expr::Call { callee: Box::new(e), args, line };
            } else if self.at("?") {
                let line = self.next().line;
                e = Expr::Try { expr: Box::new(e), line };
            } else if self.at("with") {
                let line = self.next().line;
                self.expect("{")?;
                let mut updates = Vec::new();
                while !self.at("}") {
                    let fname = self.ident()?.text;
                    self.expect(":")?;
                    updates.push((fname, self.expr()?));
                    if !self.at("}") {
                        self.expect(",")?;
                    }
                }
                self.expect("}")?;
                if updates.is_empty() {
                    return fail("E_SYNTAX_ERROR", "`with {}` needs at least one field", line);
                }
                e = Expr::With { obj: Box::new(e), updates, line };
            } else {
                self.leave(links);
                return Ok(e);
            }
        }
    }

    fn primary(&mut self) -> Res<Expr> {
        let t = self.tok().clone();
        if t.kind == Kind::Int || t.kind == Kind::Str {
            self.next();
            return Ok(Expr::Lit { value: lit_of(&t), line: t.line });
        }
        if self.at("true") || self.at("false") {
            self.next();
            return Ok(Expr::Lit { value: LitVal::Bool(t.text == "true"), line: t.line });
        }
        if self.at("(") {
            self.next();
            if self.at(")") {
                self.next();
                return Ok(Expr::Lit { value: LitVal::Unit, line: t.line });
            }
            let e = self.expr()?;
            self.expect(")")?;
            return Ok(e);
        }
        if self.at("[") {
            self.next();
            let mut items = Vec::new();
            if !self.at("]") {
                items.push(self.expr()?);
                while self.at(",") {
                    self.next();
                    items.push(self.expr()?);
                }
            }
            self.expect("]")?;
            return Ok(Expr::ListLit { items, line: t.line });
        }
        if self.at("match") {
            return Ok(Expr::Match(Box::new(self.match_expr(false)?)));
        }
        if t.kind == Kind::Ident && LIST_OPS.contains(&t.text.as_str()) && self.peek_is(1, "(") {
            return self.list_op();
        }
        if t.kind == Kind::Ident
            && is_upper(&t.text)
            && self.peek_is(1, "{")
            && self.peek(2).kind == Kind::Ident
            && self.peek_is(3, ":")
        {
            return self.record_lit();
        }
        if t.kind == Kind::Ident {
            self.next();
            return Ok(Expr::Name { ident: t.text, line: t.line });
        }
        self.syntax("expected expression")
    }

    fn peek(&self, k: usize) -> &Token {
        let idx = std::cmp::min(self.i + k, self.toks.len() - 1);
        &self.toks[idx]
    }

    fn peek_is(&self, k: usize, text: &str) -> bool {
        let t = self.peek(k);
        t.kind == Kind::Punct && t.text == text
    }

    /// `op(seq, var => body)`. The `var => body` part is not an expression: it exists only here.
    fn list_op(&mut self) -> Res<Expr> {
        let t = self.next();
        self.expect("(")?;
        self.enter()?;
        let seq = self.expr()?;
        self.expect(",")?;
        let var = self.ident()?.text;
        self.expect("=>")?;
        let body = self.expr()?;
        self.expect(")")?;
        self.leave(1);
        Ok(Expr::ListOp { op: t.text.clone(), seq: Box::new(seq), var, body: Box::new(body), line: t.line })
    }

    fn record_lit(&mut self) -> Res<Expr> {
        let t = self.next();
        self.expect("{")?;
        self.enter()?;
        let mut fields = Vec::new();
        while !self.at("}") {
            let fname = self.ident()?.text;
            self.expect(":")?;
            fields.push((fname, self.expr()?));
            if !self.at("}") {
                self.expect(",")?;
            }
        }
        self.expect("}")?;
        self.leave(1);
        Ok(Expr::RecordLit { type_name: t.text, fields, line: t.line })
    }
}

fn lit_of(t: &Token) -> LitVal {
    if t.kind == Kind::Int {
        // The lexer already bounded the literal to 0..=INT32_MAX.
        LitVal::Int(t.text.parse::<i64>().unwrap_or(0))
    } else {
        LitVal::Str(t.value.clone())
    }
}

fn parse_module(src: &str) -> Res<Module> {
    let toks = tokenize(src)?;
    let mut p = Parser { toks, i: 0, depth: 0 };
    p.module()
}

// ====================================================================== checker

fn is_upper(name: &str) -> bool {
    name.as_bytes().first().map(|b| b.is_ascii_uppercase()).unwrap_or(false)
}

/// `a.b.c` for a chain of field accesses rooted at a name; None otherwise.
fn is_const_name(name: &str) -> bool {
    is_upper(name) && name.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
}

fn is_const_type(t: &TypeRef) -> bool {
    let name = t.name.as_str();
    if matches!(name, "Int32" | "Bool" | "String") && t.args.is_empty() {
        return true;
    }
    if name == "List" && t.args.len() == 1 {
        return is_const_type(&t.args[0]);
    }
    false
}

/// True when `e` is a literal of type `t`. Recursion depth is bounded by the parser's nesting budget.
fn const_fits(e: &Expr, t: &TypeRef) -> bool {
    if !is_const_type(t) {
        return false;
    }
    let name = t.name.as_str();
    if name == "Int32" && t.args.is_empty() {
        let inner = match e {
            Expr::Unary { op: "-", operand, .. } => operand.as_ref(),
            other => other,
        };
        return matches!(inner, Expr::Lit { value: LitVal::Int(_), .. });
    }
    if name == "String" && t.args.is_empty() {
        return matches!(e, Expr::Lit { value: LitVal::Str(_), .. });
    }
    if name == "Bool" && t.args.is_empty() {
        return matches!(e, Expr::Lit { value: LitVal::Bool(_), .. });
    }
    if name == "List" && t.args.len() == 1 {
        return match e {
            Expr::ListLit { items, .. } => {
                items.len() as u64 <= MAX_LIST_LEN && items.iter().all(|x| const_fits(x, &t.args[0]))
            }
            _ => false,
        };
    }
    false
}

fn dotted(e: &Expr) -> Option<String> {
    let mut parts: Vec<&str> = Vec::new();
    let mut cur = e;
    loop {
        match cur {
            Expr::Field { obj, name, .. } => {
                parts.push(name);
                cur = obj;
            }
            Expr::Name { ident, .. } => {
                parts.push(ident);
                parts.reverse();
                return Some(parts.join("."));
            }
            _ => return None,
        }
    }
}

fn root_of(path: &str) -> &str {
    path.split('.').next().unwrap_or("")
}

type Scope = BTreeSet<String>;

#[derive(Default)]
struct FnInfo {
    /// One entry per call site.
    called_fns: Vec<String>,
    called_caps: Vec<String>,
    /// Per called_fns entry: 1, or 1024^k inside k nested list ops.
    weights: Vec<u64>,
    call_tree: u64,
}

struct Checker<'a> {
    m: &'a Module,
    cap_names: BTreeSet<&'a str>,
    cap_ns: BTreeSet<&'a str>,
    type_names: BTreeSet<&'a str>,
    fn_index: BTreeMap<&'a str, usize>,
    /// ctor -> (union type, arity). Filled while walking the type declarations in order.
    ctors: BTreeMap<String, (String, usize)>,
    info: BTreeMap<String, FnInfo>,
    /// > 0 while checking the body of map / filter / all / any.
    list_op_depth: u32,
}

impl<'a> Checker<'a> {
    fn new(m: &'a Module) -> Self {
        let cap_names: BTreeSet<&str> = m.caps.iter().map(|c| c.name.as_str()).collect();
        let cap_ns: BTreeSet<&str> = m.caps.iter().map(|c| root_of(&c.name)).collect();
        let type_names: BTreeSet<&str> = m.types.iter().map(|t| t.name.as_str()).collect();
        let fn_index: BTreeMap<&str, usize> = m.functions.iter().enumerate().map(|(i, f)| (f.name.as_str(), i)).collect();
        let info = m.functions.iter().map(|f| (f.name.clone(), FnInfo::default())).collect();
        Checker { m, cap_names, cap_ns, type_names, fn_index, ctors: BTreeMap::new(), info, list_op_depth: 0 }
    }

    fn is_reserved(name: &str) -> bool {
        builtin_arity(name).is_some()
            || builtin_ctor_arity(name).is_some()
            || PRIMS.contains(&name)
            || generic_arity(name).is_some()
            || BUILTIN_TYPES.contains(&name)
            || LIST_OPS.contains(&name)
            || name == "self"
            || name == "result"
            || name == "_"
            || name == "Record"
            || name == "Union"
    }

    fn ctor_arity(&self, name: &str) -> Option<usize> {
        builtin_ctor_arity(name).or_else(|| self.ctors.get(name).map(|(_, a)| *a))
    }

    // ------------------------------------------------------------ declarations
    fn check_decls(&mut self) -> Res<()> {
        let m = self.m;
        if m.functions.is_empty() {
            return fail("E_EMPTY_MODULE", "Module must define at least one fn", 1);
        }
        if m.functions.len() > MAX_FUNCTIONS {
            return fail("E_TOO_MANY_FNS", format!("Module exceeds {} functions", MAX_FUNCTIONS), 1);
        }
        for cap in &m.caps {
            if !cap.name.contains('.') {
                return fail("E_INVALID_CAP_NAME", format!("Capability '{}' must be namespaced", cap.name), cap.line);
            }
            let ns = root_of(&cap.name);
            if Self::is_reserved(ns) {
                return fail("E_NAME_SHADOWING", format!("Capability namespace '{}' shadows a reserved name", ns), cap.line);
            }
            if cap.ret.name != "Result" {
                return fail("E_UNSAFE_CAP_RETURN", format!("Capability '{}' must return Result[T, E]", cap.name), cap.line);
            }
            for t in &cap.params {
                self.check_type_ref(t)?;
            }
            self.check_type_ref(&cap.ret)?;
        }
        // Pass 1: validate type names, record/union definitions, and refinement bases before predicates.
        for td in &m.types {
            let tname = td.name.as_str();
            if !is_upper(tname) {
                return fail("E_MALFORMED_TYPE", format!("Type name '{}' must start uppercase", tname), td.line);
            }
            if Self::is_reserved(tname) || self.cap_ns.contains(tname) {
                return fail("E_NAME_SHADOWING", format!("Type '{}' shadows a reserved or capability name", tname), td.line);
            }
            match &td.definition {
                TypeDef::Union(variants) => {
                    for (vname, vargs) in variants {
                        if self.ctors.contains_key(vname)
                            || builtin_ctor_arity(vname).is_some()
                            || self.type_names.contains(vname.as_str())
                        {
                            return fail("E_DUPLICATE_CTOR", format!("Constructor '{}' declared twice", vname), td.line);
                        }
                        if !is_upper(vname) {
                            return fail("E_MALFORMED_TYPE", format!("Constructor '{}' must start uppercase", vname), td.line);
                        }
                        if Self::is_reserved(vname) || self.cap_ns.contains(vname.as_str()) {
                            return fail(
                                "E_NAME_SHADOWING",
                                format!("Constructor '{}' shadows a reserved or capability name", vname),
                                td.line,
                            );
                        }
                        for t in vargs {
                            self.check_type_ref(t)?;
                        }
                        self.ctors.insert(vname.clone(), (tname.to_string(), vargs.len()));
                    }
                }
                TypeDef::Record(fields) => {
                    let mut seen: BTreeSet<&str> = BTreeSet::new();
                    for (fname, ftype) in fields {
                        if !seen.insert(fname.as_str()) {
                            return fail("E_DUPLICATE_FIELD", format!("Field '{}' repeated in '{}'", fname, tname), td.line);
                        }
                        self.check_type_ref(ftype)?;
                    }
                }
                TypeDef::Refinement { base, .. } => {
                    if !PRIMS.contains(&base.name.as_str()) || !base.args.is_empty() {
                        return fail("E_MALFORMED_TYPE", format!("Refinement '{}' must refine a primitive", tname), td.line);
                    }
                }
            }
        }
        for k in &m.consts {
            self.check_const(k)?;
        }
        // Pass 2: validate refinement predicates after all constructors and constants are registered.
        for td in &m.types {
            if let TypeDef::Refinement { predicate, .. } = &td.definition {
                let mut scope = Scope::new();
                scope.insert("self".to_string());
                let wher = format!("refinement '{}'", td.name);
                self.expr(predicate, &scope, None, &wher)?;
            }
        }
        for f in &m.functions {
            let fname = f.name.as_str();
            if Self::is_reserved(fname)
                || self.cap_ns.contains(fname)
                || self.ctors.contains_key(fname)
                || self.type_names.contains(fname)
            {
                return fail(
                    "E_NAME_SHADOWING",
                    format!("Function '{}' shadows a reserved, type or capability name", fname),
                    f.line,
                );
            }
            if f.ret.name != "Result" {
                return fail("E_UNSAFE_FN_RETURN", format!("Function '{}' must return Result[T, E]", fname), f.line);
            }
            self.check_type_ref(&f.ret)?;
            let mut seen_p: BTreeSet<&str> = BTreeSet::new();
            for p in &f.params {
                self.check_local_name(&p.name, p.line)?;
                if !seen_p.insert(p.name.as_str()) {
                    return fail("E_DUPLICATE_PARAM", format!("Duplicate parameter '{}' in '{}'", p.name, fname), p.line);
                }
                self.check_type_ref(&p.ty)?;
            }
            let mut seen_e: BTreeSet<&str> = BTreeSet::new();
            for e in &f.effects {
                if !self.cap_names.contains(e.as_str()) {
                    return fail("E_UNKNOWN_EFFECT", format!("Function '{}' declares unknown capability '{}'", fname, e), f.line);
                }
                if !seen_e.insert(e.as_str()) {
                    return fail("E_DUPLICATE_EFFECT", format!("Duplicate effect '{}' in '{}'", e, fname), f.line);
                }
            }
        }
        Ok(())
    }

    /// v0.4.1 `const NAME: Type = literal`: an UPPER_CASE name, a type built from Int32, Bool, String and
    /// List, and an initializer made only of literals of that type. A constant is data, never code.
    fn check_const(&self, k: &ConstDecl) -> Res<()> {
        let kname = k.name.as_str();
        if !is_const_name(kname) {
            return fail("E_BAD_CONST", format!("Constant '{}' must be UPPER_CASE (A-Z, 0-9, _)", kname), k.line);
        }
        if Self::is_reserved(kname)
            || self.cap_ns.contains(kname)
            || self.ctors.contains_key(kname)
            || self.type_names.contains(kname)
            || self.fn_index.contains_key(kname)
        {
            return fail(
                "E_NAME_SHADOWING",
                format!("Constant '{}' shadows a reserved, type, constructor, function or capability name", kname),
                k.line,
            );
        }
        self.check_type_ref(&k.ty)?;
        if !const_fits(&k.value, &k.ty) {
            return fail(
                "E_BAD_CONST",
                format!(
                    "Constant '{}' must be a literal of type {} (numbers, text, true/false, or a list of them, at most {} items per list)",
                    kname, k.ty, MAX_LIST_LEN
                ),
                k.line,
            );
        }
        Ok(())
    }

    fn check_type_ref(&self, t: &TypeRef) -> Res<()> {
        let name = t.name.as_str();
        if PRIMS.contains(&name) || BUILTIN_TYPES.contains(&name) {
            if !t.args.is_empty() {
                return fail("E_MALFORMED_TYPE", format!("'{}' takes no type arguments", name), t.line);
            }
            return Ok(());
        }
        if let Some(arity) = generic_arity(name) {
            if t.args.len() != arity {
                return fail("E_MALFORMED_TYPE", format!("'{}' takes {} type arguments", name, arity), t.line);
            }
            for a in &t.args {
                self.check_type_ref(a)?;
            }
            return Ok(());
        }
        if self.type_names.contains(name) && t.args.is_empty() {
            return Ok(());
        }
        fail("E_UNKNOWN_TYPE", format!("Unknown type '{}'", t), t.line)
    }

    fn check_local_name(&self, name: &str, line: usize) -> Res<()> {
        if self.cap_ns.contains(name) {
            return fail("E_CAP_NAMESPACE_SHADOWING", format!("'{}' shadows capability namespace", name), line);
        }
        if self.fn_index.contains_key(name) {
            return fail("E_FN_NAME_SHADOWING", format!("'{}' shadows a function", name), line);
        }
        if builtin_arity(name).is_some()
            || LIST_OPS.contains(&name)
            || name == "self"
            || name == "result"
            || name == "_"
            || is_upper(name)
        {
            return fail("E_NAME_SHADOWING", format!("'{}' is reserved", name), line);
        }
        Ok(())
    }

    // ------------------------------------------------------------ function bodies
    fn check_fn(&mut self, f: &'a FnDecl) -> Res<()> {
        let params: Scope = f.params.iter().map(|p| p.name.clone()).collect();
        let req_where = format!("requires of '{}'", f.name);
        for r in &f.requires {
            self.expr(r, &params, None, &req_where)?;
        }
        let mut post = params.clone();
        post.insert("result".to_string());
        let ens_where = format!("ensures of '{}'", f.name);
        for e in &f.ensures {
            self.expr(e, &post, None, &ens_where)?;
        }
        if !self.block(&f.body, &params, f)? {
            return fail("E_MISSING_RETURN", format!("Not every path through '{}' ends in `return`", f.name), f.line);
        }
        Ok(())
    }

    /// Checks a block in a fresh child scope. Returns true if every path returns.
    fn block(&mut self, b: &'a Block, scope: &Scope, f: &'a FnDecl) -> Res<bool> {
        let mut local = scope.clone();
        for (idx, s) in b.stmts.iter().enumerate() {
            if self.stmt(s, &mut local, f)? {
                if idx != b.stmts.len() - 1 {
                    return fail(
                        "E_UNREACHABLE_CODE",
                        format!("Statement after `return` in '{}'", f.name),
                        b.stmts[idx + 1].line(),
                    );
                }
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn stmt(&mut self, s: &'a Stmt, scope: &mut Scope, f: &'a FnDecl) -> Res<bool> {
        match s {
            Stmt::Let { name, value, line } => {
                self.expr(value, scope, Some(f), "")?;
                self.check_local_name(name, *line)?;
                if scope.contains(name) {
                    return fail("E_DUPLICATE_BINDING", format!("'{}' is already bound in '{}'", name, f.name), *line);
                }
                scope.insert(name.clone());
                Ok(false)
            }
            Stmt::Return { value, .. } => {
                self.expr(value, scope, Some(f), "")?;
                Ok(true)
            }
            Stmt::If { cond, then, orelse, .. } => {
                self.expr(cond, scope, Some(f), "")?;
                let t = self.block(then, scope, f)?;
                let o = match orelse {
                    Some(b) => self.block(b, scope, f)?,
                    None => false,
                };
                Ok(t && o)
            }
            Stmt::Match(m) => {
                self.expr(&m.scrutinee, scope, Some(f), "")?;
                self.check_exhaustive(m)?;
                let mut all_return = true;
                for arm in &m.arms {
                    let mut arm_scope = scope.clone();
                    arm_scope.extend(self.pattern(&arm.pattern, &*scope)?);
                    match &arm.body {
                        ArmBody::Block(b) => {
                            all_return = self.block(b, &arm_scope, f)? && all_return;
                        }
                        ArmBody::Expr(e) => {
                            self.expr(e, &arm_scope, Some(f), "")?;
                            Self::check_not_discarded(e, f)?;
                            all_return = false;
                        }
                    }
                }
                Ok(all_return)
            }
            Stmt::Expr { expr, .. } => {
                self.expr(expr, scope, Some(f), "")?;
                Self::check_not_discarded(expr, f)?;
                Ok(false)
            }
        }
    }

    /// A statement whose value is thrown away must end in `?`. Otherwise `audit.log(event)` on
    /// its own line would drop a failed audit silently, which breaks fail-closed auditing.
    fn check_not_discarded(e: &Expr, f: &FnDecl) -> Res<()> {
        if !matches!(e, Expr::Try { .. }) {
            return fail(
                "E_DISCARDED_RESULT",
                format!("Statement in '{}' discards its value; end it with `?` or bind it with `let`", f.name),
                e.line(),
            );
        }
        Ok(())
    }

    fn pattern(&self, p: &Pattern, scope: &Scope) -> Res<Scope> {
        match p {
            Pattern::Wild | Pattern::Lit { .. } => Ok(Scope::new()),
            Pattern::Bind { name, line } => {
                self.check_local_name(name, *line)?;
                if scope.contains(name) {
                    return fail("E_DUPLICATE_BINDING", format!("Pattern rebinds '{}'", name), *line);
                }
                let mut out = Scope::new();
                out.insert(name.clone());
                Ok(out)
            }
            Pattern::Ctor { name, args, line } => {
                let arity = match self.ctor_arity(name) {
                    Some(a) => a,
                    None => return fail("E_UNKNOWN_CTOR", format!("Unknown constructor '{}' in pattern", name), *line),
                };
                if args.len() != arity {
                    return fail("E_ARITY_MISMATCH", format!("'{}' takes {} arguments in a pattern", name, arity), *line);
                }
                let mut out = Scope::new();
                for a in args {
                    let mut inner = scope.clone();
                    inner.extend(out.iter().cloned());
                    let bound = self.pattern(a, &inner)?;
                    out.extend(bound);
                }
                Ok(out)
            }
        }
    }

    fn check_exhaustive(&self, m: &MatchExpr) -> Res<()> {
        if m.arms.iter().any(|a| matches!(a.pattern, Pattern::Wild | Pattern::Bind { .. })) {
            return Ok(());
        }
        let mut names: BTreeSet<&str> = BTreeSet::new();
        let mut unions: BTreeSet<&str> = BTreeSet::new();
        for arm in &m.arms {
            if let Pattern::Ctor { name, args, .. } = &arm.pattern {
                if args.iter().all(|x| matches!(x, Pattern::Wild | Pattern::Bind { .. })) {
                    names.insert(name.as_str());
                }
                if let Some((u, _)) = self.ctors.get(name) {
                    unions.insert(u.as_str());
                }
            }
        }
        if (names.contains("Ok") && names.contains("Err"))
            || (names.contains("Some") && names.contains("None"))
            || JSON_CTORS.iter().all(|(c, _)| names.contains(c))
        {
            return Ok(());
        }
        if unions.len() == 1 {
            let u = *unions.iter().next().unwrap();
            if let Some(td) = self.m.types.iter().find(|t| t.name == u) {
                if let TypeDef::Union(variants) = &td.definition {
                    if variants.iter().all(|(v, _)| names.contains(v.as_str())) {
                        return Ok(());
                    }
                }
            }
        }
        fail("E_NON_EXHAUSTIVE_MATCH", "match must cover every variant or end with `_`", m.line)
    }

    /// `f` is None inside contracts and refinements (a pure context described by `contract`).
    fn expr(&mut self, e: &'a Expr, scope: &Scope, f: Option<&'a FnDecl>, contract: &str) -> Res<()> {
        match e {
            Expr::Lit { .. } => Ok(()),
            Expr::Name { ident, line } => self.value_name(ident, *line, scope),
            Expr::Field { obj, line, .. } => {
                if let Some(path) = dotted(e) {
                    if self.cap_ns.contains(root_of(&path)) {
                        return fail(
                            "E_HIGHER_ORDER_ALIAS_FORBIDDEN",
                            format!("Capability path '{}' used as a value", path),
                            *line,
                        );
                    }
                }
                self.expr(obj, scope, f, contract)
            }
            Expr::Call { callee, args, line } => self.call(callee, args, *line, scope, f, contract),
            Expr::Try { expr, line } => {
                if f.is_none() {
                    return fail("E_TRY_IN_CONTRACT", format!("`?` is not allowed in {}", contract), *line);
                }
                if self.list_op_depth > 0 {
                    return fail("E_TRY_IN_LIST_OP", "`?` is not allowed inside map/filter/all/any", *line);
                }
                self.expr(expr, scope, f, contract)
            }
            Expr::With { obj, updates, line } => {
                self.expr(obj, scope, f, contract)?;
                let mut seen: BTreeSet<&str> = BTreeSet::new();
                for (fname, v) in updates {
                    if !seen.insert(fname.as_str()) {
                        return fail("E_DUPLICATE_FIELD", format!("Field '{}' updated twice", fname), *line);
                    }
                    self.expr(v, scope, f, contract)?;
                }
                Ok(())
            }
            Expr::Unary { operand, .. } => self.expr(operand, scope, f, contract),
            Expr::Binary { left, right, .. } => {
                self.expr(left, scope, f, contract)?;
                self.expr(right, scope, f, contract)
            }
            Expr::ListLit { items, .. } => {
                for it in items {
                    self.expr(it, scope, f, contract)?;
                }
                Ok(())
            }
            Expr::Match(m) => {
                self.expr(&m.scrutinee, scope, f, contract)?;
                self.check_exhaustive(m)?;
                for arm in &m.arms {
                    let mut arm_scope = scope.clone();
                    arm_scope.extend(self.pattern(&arm.pattern, scope)?);
                    match &arm.body {
                        ArmBody::Expr(body) => self.expr(body, &arm_scope, f, contract)?,
                        ArmBody::Block(_) => return fail("E_INTERNAL", "block arm in expression match", m.line),
                    }
                }
                Ok(())
            }
            // Bounded iteration: the list has at most MAX_LIST_LEN items and the body cannot call a
            // capability, an effectful fn, or `?`, so the call graph and effect analysis still hold.
            Expr::ListOp { seq, var, body, line, .. } => {
                self.expr(seq, scope, f, contract)?;
                self.check_local_name(var, *line)?;
                if scope.contains(var) {
                    return fail("E_DUPLICATE_BINDING", format!("'{}' is already bound", var), *line);
                }
                let mut inner = scope.clone();
                inner.insert(var.clone());
                self.list_op_depth += 1;
                self.expr(body, &inner, f, contract)?;
                self.list_op_depth -= 1;
                Ok(())
            }
            Expr::RecordLit { type_name, fields, line } => {
                let td = match self.m.types.iter().find(|t| t.name == *type_name) {
                    Some(td) => td,
                    None => {
                        return fail("E_UNKNOWN_TYPE", format!("Unknown type '{}' in record literal", type_name), *line)
                    }
                };
                let declared: Vec<&str> = match &td.definition {
                    TypeDef::Record(fs) => fs.iter().map(|(n, _)| n.as_str()).collect(),
                    _ => return fail("E_NOT_A_RECORD", format!("'{}' is not a Record type", type_name), *line),
                };
                let mut seen: BTreeSet<&str> = BTreeSet::new();
                for (fname, v) in fields {
                    if !seen.insert(fname.as_str()) {
                        return fail("E_DUPLICATE_FIELD", format!("Field '{}' given twice", fname), *line);
                    }
                    if !declared.contains(&fname.as_str()) {
                        return fail(
                            "E_UNKNOWN_FIELD",
                            format!("Record '{}' has no field '{}'", type_name, fname),
                            *line,
                        );
                    }
                    self.expr(v, scope, f, contract)?;
                }
                for d in &declared {
                    if !seen.contains(d) {
                        return fail(
                            "E_MISSING_FIELD",
                            format!("Record literal '{}' is missing field '{}'", type_name, d),
                            *line,
                        );
                    }
                }
                Ok(())
            }
        }
    }

    fn value_name(&self, n: &str, line: usize, scope: &Scope) -> Res<()> {
        if scope.contains(n) {
            return Ok(());
        }
        if self.m.consts.iter().any(|k| k.name == n) {
            return Ok(());
        }
        if self.fn_index.contains_key(n) || builtin_arity(n).is_some() || LIST_OPS.contains(&n) {
            return fail("E_HIGHER_ORDER_ALIAS_FORBIDDEN", format!("Function '{}' used as a value", n), line);
        }
        if self.cap_ns.contains(n) {
            return fail("E_HIGHER_ORDER_ALIAS_FORBIDDEN", format!("Capability namespace '{}' used as a value", n), line);
        }
        if let Some(arity) = self.ctor_arity(n) {
            if arity != 0 {
                return fail("E_ARITY_MISMATCH", format!("Constructor '{}' needs {} arguments", n, arity), line);
            }
            return Ok(());
        }
        fail("E_UNBOUND_NAME", format!("Unknown name '{}'", n), line)
    }

    fn arity(name: &str, want: usize, got: usize, line: usize) -> Res<()> {
        if want != got {
            return fail("E_ARITY_MISMATCH", format!("'{}' takes {} arguments, got {}", name, want, got), line);
        }
        Ok(())
    }

    fn call(
        &mut self,
        callee: &'a Expr,
        args: &'a [Expr],
        line: usize,
        scope: &Scope,
        f: Option<&'a FnDecl>,
        contract: &str,
    ) -> Res<()> {
        for a in args {
            self.expr(a, scope, f, contract)?;
        }
        if let Expr::Name { ident, .. } = callee {
            let n = ident.as_str();
            if scope.contains(n) {
                return fail("E_INVALID_CALLEE", format!("Local '{}' is not callable", n), line);
            }
            if let Some(&idx) = self.fn_index.get(n) {
                let cur = match f {
                    Some(cur) => cur,
                    None => return fail("E_EFFECT_IN_CONTRACT", format!("{} calls function '{}'", contract, n), line),
                };
                if n == cur.name {
                    return fail("E_DIRECT_RECURSION_FORBIDDEN", format!("'{}' calls itself", n), line);
                }
                if self.list_op_depth > 0 && !self.m.functions[idx].effects.is_empty() {
                    return fail(
                        "E_EFFECT_IN_LIST_OP",
                        format!("map/filter/all/any body calls '{}', which has effects", n),
                        line,
                    );
                }
                Self::arity(n, self.m.functions[idx].params.len(), args.len(), line)?;
                let weight = MAX_LIST_LEN.saturating_pow(self.list_op_depth);
                let inf = self.info.get_mut(&cur.name).unwrap();
                inf.called_fns.push(n.to_string());
                inf.weights.push(weight);
                return Ok(());
            }
            if let Some(a) = builtin_arity(n) {
                return Self::arity(n, a, args.len(), line);
            }
            if let Some(a) = self.ctor_arity(n) {
                return Self::arity(n, a, args.len(), line);
            }
            return fail("E_UNKNOWN_CALLEE", format!("Call to unknown function '{}'", n), line);
        }
        // A dotted callee is a capability path unless its root is a local value. `shell.run(x)`
        // with no `shell` capability is an undeclared capability; `state.helper()` is a method
        // call, which the language does not have.
        if let Some(path) = dotted(callee) {
            if !scope.contains(root_of(&path)) {
                let cap = match self.m.caps.iter().find(|c| c.name == path) {
                    Some(c) => c,
                    None => return fail("E_UNDECLARED_CAP_CALL", format!("Call to undeclared capability '{}'", path), line),
                };
                let cur = match f {
                    Some(cur) => cur,
                    None => return fail("E_EFFECT_IN_CONTRACT", format!("{} calls capability '{}'", contract, path), line),
                };
                if self.list_op_depth > 0 {
                    return fail(
                        "E_EFFECT_IN_LIST_OP",
                        format!("map/filter/all/any body calls capability '{}'", path),
                        line,
                    );
                }
                if !cur.effects.iter().any(|e| *e == path) {
                    return fail(
                        "E_AMBIENT_AUTHORITY_VIOLATION",
                        format!("'{}' calls '{}' without declaring it in effects {:?}", cur.name, path, cur.effects),
                        line,
                    );
                }
                Self::arity(&path, cap.params.len(), args.len(), line)?;
                self.info.get_mut(&cur.name).unwrap().called_caps.push(path);
                return Ok(());
            }
        }
        fail("E_INVALID_CALLEE", "Only functions, capabilities, builtins and constructors are callable", line)
    }

    // ------------------------------------------------------------ call graph
    fn check_graph(&mut self) -> Res<Vec<String>> {
        let names: Vec<String> = self.info.keys().cloned().collect(); // BTreeMap: sorted
        let mut color: BTreeMap<String, u8> = names.iter().map(|n| (n.clone(), 0u8)).collect();
        let mut order: Vec<String> = Vec::new();
        for f in &names {
            if color[f] == 0 {
                self.dfs(f, &mut color, &mut order, &mut Vec::new())?;
            }
        }
        // Worst-case call tree per function (topological order guarantees callees first).
        for f in &order {
            let (caps, callees, weights) = {
                let inf = &self.info[f];
                (inf.called_caps.len() as u64, inf.called_fns.clone(), inf.weights.clone())
            };
            let mut tree: u64 = 1 + caps;
            for (g, w) in callees.iter().zip(weights.iter()) {
                let sub = std::cmp::min(w.saturating_mul(self.info[g].call_tree), MAX_CALL_TREE + 1);
                tree = tree.saturating_add(sub);
            }
            self.info.get_mut(f).unwrap().call_tree = tree;
            if tree > MAX_CALL_TREE {
                let line = self.m.functions[self.fn_index[f.as_str()]].line;
                return fail(
                    "E_CALL_TREE_TOO_LARGE",
                    format!("'{}' can make {} calls in one evaluation (limit {})", f, tree, MAX_CALL_TREE),
                    line,
                );
            }
        }
        Ok(order)
    }

    fn dfs(&self, u: &str, color: &mut BTreeMap<String, u8>, order: &mut Vec<String>, stack: &mut Vec<String>) -> Res<()> {
        color.insert(u.to_string(), 1);
        let fu = &self.m.functions[self.fn_index[u]];
        let callees: BTreeSet<&String> = self.info[u].called_fns.iter().collect();
        for v in callees {
            let c = color[v.as_str()];
            if c == 1 {
                let mut cycle = stack.clone();
                cycle.push(u.to_string());
                cycle.push(v.clone());
                return fail("E_MUTUAL_RECURSION_FORBIDDEN", format!("Cycle {}", cycle.join(" -> ")), fu.line);
            }
            if c == 0 {
                stack.push(u.to_string());
                let r = self.dfs(v, color, order, stack);
                stack.pop();
                r?;
            }
            let fv = &self.m.functions[self.fn_index[v.as_str()]];
            let missing: Vec<&String> = fv.effects.iter().filter(|e| !fu.effects.contains(e)).collect();
            if !missing.is_empty() {
                return fail(
                    "E_TRANSITIVE_EFFECT_ESCALATION",
                    format!("'{}' calls '{}' without declaring transitive effects {:?}", u, v, missing),
                    fu.line,
                );
            }
        }
        color.insert(u.to_string(), 2);
        order.push(u.to_string());
        Ok(())
    }

    // ------------------------------------------------------------ static expression types
    fn resolve(&self, t: &TypeRef) -> Res<Ty> {
        match t.name.as_str() {
            "Int32" => Ok(Ty::Int32),
            "Bool" => Ok(Ty::Bool),
            "String" => Ok(Ty::String),
            "Unit" => Ok(Ty::Unit),
            "Json" => Ok(Ty::Json),
            "List" => check_ty_depth(Ty::List(Box::new(self.resolve(&t.args[0])?)), t.line),
            "Option" => check_ty_depth(Ty::Option(Box::new(self.resolve(&t.args[0])?)), t.line),
            "Map" => check_ty_depth(
                Ty::Map(Box::new(self.resolve(&t.args[0])?), Box::new(self.resolve(&t.args[1])?)),
                t.line,
            ),
            "Result" => check_ty_depth(
                Ty::Result(Box::new(self.resolve(&t.args[0])?), Box::new(self.resolve(&t.args[1])?)),
                t.line,
            ),
            other => {
                let td = self.m.types.iter().find(|td| td.name == other).unwrap();
                match &td.definition {
                    TypeDef::Refinement { base, .. } => self.resolve(base),
                    TypeDef::Record(_) | TypeDef::Union(_) => Ok(Ty::Named(other.to_string())),
                }
            }
        }
    }

    fn check_types(&self) -> Res<()> {
        for td in &self.m.types {
            if let TypeDef::Refinement { base, predicate } = &td.definition {
                let mut env = TypeEnv::new();
                env.insert("self".to_string(), self.resolve(base)?);
                let pt = self.ty_expr(predicate, &env, None)?;
                if !fits(&pt, &Ty::Bool, predicate.line())? {
                    return fail(
                        "E_TYPE_MISMATCH",
                        format!("Refinement predicate for '{}' must be Bool, got {}", td.name, pt),
                        predicate.line(),
                    );
                }
            }
        }
        for f in &self.m.functions {
            let ret_ty = self.resolve(&f.ret)?;
            let fn_err = match &ret_ty {
                Ty::Result(_, err) => err.as_ref().clone(),
                _ => return fail("E_INTERNAL", "fn return type is not Result", f.line),
            };
            let mut params_env = TypeEnv::new();
            for p in &f.params {
                params_env.insert(p.name.clone(), self.resolve(&p.ty)?);
            }
            for r in &f.requires {
                let rt = self.ty_expr(r, &params_env, None)?;
                if !fits(&rt, &Ty::Bool, r.line())? {
                    return fail(
                        "E_TYPE_MISMATCH",
                        format!("requires of '{}' must be Bool, got {}", f.name, rt),
                        r.line(),
                    );
                }
            }
            let mut post_env = params_env.clone();
            post_env.insert("result".to_string(), ret_ty.clone());
            for e in &f.ensures {
                let et = self.ty_expr(e, &post_env, None)?;
                if !fits(&et, &Ty::Bool, e.line())? {
                    return fail(
                        "E_TYPE_MISMATCH",
                        format!("ensures of '{}' must be Bool, got {}", f.name, et),
                        e.line(),
                    );
                }
            }
            self.ty_block(&f.body, &params_env, &ret_ty, &fn_err)?;
        }
        Ok(())
    }

    fn ty_block(&self, b: &Block, env: &TypeEnv, ret_ty: &Ty, fn_err: &Ty) -> Res<()> {
        let mut local = env.clone();
        for s in &b.stmts {
            self.ty_stmt(s, &mut local, ret_ty, fn_err)?;
        }
        Ok(())
    }

    fn ty_stmt(&self, s: &Stmt, env: &mut TypeEnv, ret_ty: &Ty, fn_err: &Ty) -> Res<()> {
        match s {
            Stmt::Let { name, value, .. } => {
                let vt = self.ty_expr(value, env, Some(fn_err))?;
                env.insert(name.clone(), vt);
                Ok(())
            }
            Stmt::Return { value, line } => {
                let vt = self.ty_expr(value, env, Some(fn_err))?;
                if !fits(&vt, ret_ty, *line)? {
                    return fail(
                        "E_TYPE_MISMATCH",
                        format!("Return value has type {}, expected {}", vt, ret_ty),
                        *line,
                    );
                }
                Ok(())
            }
            Stmt::If { cond, then, orelse, .. } => {
                let ct = self.ty_expr(cond, env, Some(fn_err))?;
                if !fits(&ct, &Ty::Bool, cond.line())? {
                    return fail(
                        "E_TYPE_MISMATCH",
                        format!("`if` condition must be Bool, got {}", ct),
                        cond.line(),
                    );
                }
                self.ty_block(then, env, ret_ty, fn_err)?;
                if let Some(b) = orelse {
                    self.ty_block(b, env, ret_ty, fn_err)?;
                }
                Ok(())
            }
            Stmt::Match(m) => {
                let scrut_t = self.ty_expr(&m.scrutinee, env, Some(fn_err))?;
                for arm in &m.arms {
                    let mut arm_env = env.clone();
                    self.ty_pattern(&arm.pattern, &scrut_t, &mut arm_env)?;
                    match &arm.body {
                        ArmBody::Block(b) => self.ty_block(b, &arm_env, ret_ty, fn_err)?,
                        ArmBody::Expr(e) => {
                            self.ty_expr(e, &arm_env, Some(fn_err))?;
                        }
                    }
                }
                Ok(())
            }
            Stmt::Expr { expr, .. } => {
                self.ty_expr(expr, env, Some(fn_err))?;
                Ok(())
            }
        }
    }

    fn ty_pattern(&self, p: &Pattern, expected: &Ty, bindings: &mut TypeEnv) -> Res<()> {
        match p {
            Pattern::Wild => Ok(()),
            Pattern::Bind { name, .. } => {
                bindings.insert(name.clone(), expected.clone());
                Ok(())
            }
            Pattern::Lit { value, line } => {
                let lit_t = match value {
                    LitVal::Bool(_) => Ty::Bool,
                    LitVal::Int(_) => Ty::Int32,
                    LitVal::Str(_) => Ty::String,
                    LitVal::Unit => Ty::Unit,
                };
                if !fits(&lit_t, expected, *line)? {
                    return fail(
                        "E_TYPE_MISMATCH",
                        format!("Literal pattern of type {} does not match {}", lit_t, expected),
                        *line,
                    );
                }
                Ok(())
            }
            Pattern::Ctor { name, args, line } => match name.as_str() {
                "Ok" => {
                    let ok_t = match expected {
                        Ty::Result(ok, _) => ok.as_ref().clone(),
                        Ty::Any => Ty::Any,
                        _ => return fail("E_TYPE_MISMATCH", format!("Pattern 'Ok' does not match {}", expected), *line),
                    };
                    self.ty_pattern(&args[0], &ok_t, bindings)
                }
                "Err" => {
                    let err_t = match expected {
                        Ty::Result(_, err) => err.as_ref().clone(),
                        Ty::Any => Ty::Any,
                        _ => return fail("E_TYPE_MISMATCH", format!("Pattern 'Err' does not match {}", expected), *line),
                    };
                    self.ty_pattern(&args[0], &err_t, bindings)
                }
                "Some" => {
                    let el_t = match expected {
                        Ty::Option(el) => el.as_ref().clone(),
                        Ty::Any => Ty::Any,
                        _ => return fail("E_TYPE_MISMATCH", format!("Pattern 'Some' does not match {}", expected), *line),
                    };
                    self.ty_pattern(&args[0], &el_t, bindings)
                }
                "None" => {
                    if !matches!(expected, Ty::Option(_) | Ty::Any) {
                        return fail("E_TYPE_MISMATCH", format!("Pattern 'None' does not match {}", expected), *line);
                    }
                    Ok(())
                }
                "JNull" | "JBool" | "JInt" | "JNum" | "JStr" | "JList" | "JObj" => {
                    if !matches!(expected, Ty::Json | Ty::Any) {
                        return fail("E_TYPE_MISMATCH", format!("Pattern '{}' does not match {}", name, expected), *line);
                    }
                    let payload_t = match name.as_str() {
                        "JNull" => return Ok(()),
                        "JBool" => Ty::Bool,
                        "JInt" => Ty::Int32,
                        "JNum" | "JStr" => Ty::String,
                        "JList" => Ty::List(Box::new(Ty::Json)),
                        "JObj" => Ty::Map(Box::new(Ty::String), Box::new(Ty::Json)),
                        _ => unreachable!(),
                    };
                    self.ty_pattern(&args[0], &payload_t, bindings)
                }
                other => {
                    let (union_name, _) = &self.ctors[other];
                    let union_ty = Ty::Named(union_name.clone());
                    if !fits(&union_ty, expected, *line)? {
                        return fail(
                            "E_TYPE_MISMATCH",
                            format!("Pattern '{}' of union '{}' does not match {}", other, union_name, expected),
                            *line,
                        );
                    }
                    let td = self.m.types.iter().find(|t| t.name == *union_name).unwrap();
                    let variants = match &td.definition {
                        TypeDef::Union(vs) => vs,
                        _ => unreachable!(),
                    };
                    let vargs = &variants.iter().find(|(vn, _)| vn == other).unwrap().1;
                    for (arg_pat, arg_tref) in args.iter().zip(vargs.iter()) {
                        let resolved = self.resolve(arg_tref)?;
                        self.ty_pattern(arg_pat, &resolved, bindings)?;
                    }
                    Ok(())
                }
            },
        }
    }

    fn record_fields(&self, t: &Ty, ctx: &str, line: usize) -> Res<BTreeMap<String, Ty>> {
        let name = match t {
            Ty::Named(n) => n,
            _ => return fail("E_NOT_A_RECORD", format!("{} requires a Record type, got {}", ctx, t), line),
        };
        let td = match self.m.types.iter().find(|td| td.name == *name) {
            Some(td) => td,
            None => return fail("E_NOT_A_RECORD", format!("'{}' is not a Record type", name), line),
        };
        let fields = match &td.definition {
            TypeDef::Record(fs) => fs,
            _ => return fail("E_NOT_A_RECORD", format!("'{}' is not a Record type", name), line),
        };
        let mut out = BTreeMap::new();
        for (fname, ftype) in fields {
            out.insert(fname.clone(), self.resolve(ftype)?);
        }
        Ok(out)
    }

    fn ty_expr(&self, e: &Expr, env: &TypeEnv, fn_err: Option<&Ty>) -> Res<Ty> {
        match e {
            Expr::Lit { value, .. } => Ok(match value {
                LitVal::Bool(_) => Ty::Bool,
                LitVal::Int(_) => Ty::Int32,
                LitVal::Str(_) => Ty::String,
                LitVal::Unit => Ty::Unit,
            }),
            Expr::Name { ident, .. } => {
                if let Some(t) = env.get(ident.as_str()) {
                    return Ok(t.clone());
                }
                if let Some(k) = self.m.consts.iter().find(|k| k.name == *ident) {
                    return self.resolve(&k.ty);
                }
                if ident == "None" {
                    return Ok(Ty::Option(Box::new(Ty::Any)));
                }
                if ident == "JNull" {
                    return Ok(Ty::Json);
                }
                Ok(Ty::Named(self.ctors[ident.as_str()].0.clone()))
            }
            Expr::Field { obj, name, line } => {
                if let Some(path) = dotted(e) {
                    if self.cap_ns.contains(root_of(&path)) {
                        return fail(
                            "E_HIGHER_ORDER_ALIAS_FORBIDDEN",
                            format!("Capability path '{}' used as a value", path),
                            *line,
                        );
                    }
                }
                let obj_t = self.ty_expr(obj, env, fn_err)?;
                let fields = self.record_fields(&obj_t, &format!("Field access '.{}'", name), *line)?;
                match fields.get(name.as_str()) {
                    Some(t) => Ok(t.clone()),
                    None => fail("E_UNKNOWN_FIELD", format!("Record '{}' has no field '{}'", obj_t, name), *line),
                }
            }
            Expr::With { obj, updates, line } => {
                let obj_t = self.ty_expr(obj, env, fn_err)?;
                let fields = self.record_fields(&obj_t, "`with`", *line)?;
                let mut seen: BTreeSet<&str> = BTreeSet::new();
                for (fname, v) in updates {
                    if !seen.insert(fname.as_str()) {
                        return fail("E_DUPLICATE_FIELD", format!("Field '{}' updated twice", fname), *line);
                    }
                    let fty = match fields.get(fname.as_str()) {
                        Some(t) => t,
                        None => return fail("E_UNKNOWN_FIELD", format!("Record '{}' has no field '{}'", obj_t, fname), *line),
                    };
                    let vt = self.ty_expr(v, env, fn_err)?;
                    if !fits(&vt, fty, v.line())? {
                        return fail(
                            "E_TYPE_MISMATCH",
                            format!("Field '{}' of '{}' expects {}, got {}", fname, obj_t, fty, vt),
                            v.line(),
                        );
                    }
                }
                Ok(obj_t)
            }
            Expr::RecordLit { type_name, fields, .. } => {
                let td = self.m.types.iter().find(|t| t.name == *type_name).unwrap();
                let decl_fields = match &td.definition {
                    TypeDef::Record(fs) => fs,
                    _ => unreachable!(),
                };
                let mut field_map = BTreeMap::new();
                for (fname, ftype) in decl_fields {
                    field_map.insert(fname.as_str(), self.resolve(ftype)?);
                }
                for (fname, v) in fields {
                    let vt = self.ty_expr(v, env, fn_err)?;
                    let fty = &field_map[fname.as_str()];
                    if !fits(&vt, fty, v.line())? {
                        return fail(
                            "E_TYPE_MISMATCH",
                            format!("Field '{}' of '{}' expects {}, got {}", fname, type_name, fty, vt),
                            v.line(),
                        );
                    }
                }
                Ok(Ty::Named(type_name.clone()))
            }
            Expr::Try { expr, line } => {
                let inner_t = self.ty_expr(expr, env, fn_err)?;
                match inner_t {
                    Ty::Result(ok_t, err_t) => {
                        if let Some(ferr) = fn_err {
                            if !fits(&err_t, ferr, *line)? {
                                return fail(
                                    "E_TYPE_MISMATCH",
                                    format!("`?` error type {} does not match enclosing error type {}", err_t, ferr),
                                    *line,
                                );
                            }
                        }
                        Ok(*ok_t)
                    }
                    Ty::Any => Ok(Ty::Any),
                    other => fail("E_TYPE_MISMATCH", format!("`?` requires Result[T, E], got {}", other), *line),
                }
            }
            Expr::Unary { op, operand, line } => {
                let ot = self.ty_expr(operand, env, fn_err)?;
                if *op == "not" {
                    if !fits(&ot, &Ty::Bool, *line)? {
                        return fail("E_TYPE_MISMATCH", format!("`not` requires Bool, got {}", ot), *line);
                    }
                    Ok(Ty::Bool)
                } else {
                    if !fits(&ot, &Ty::Int32, *line)? {
                        return fail("E_TYPE_MISMATCH", format!("Unary `-` requires Int32, got {}", ot), *line);
                    }
                    Ok(Ty::Int32)
                }
            }
            Expr::Binary { op, left, right, line } => {
                let lt = self.ty_expr(left, env, fn_err)?;
                let rt = self.ty_expr(right, env, fn_err)?;
                match *op {
                    "and" | "or" => {
                        if !fits(&lt, &Ty::Bool, *line)? || !fits(&rt, &Ty::Bool, *line)? {
                            return fail(
                                "E_TYPE_MISMATCH",
                                format!("Operator '{}' requires Bool operands, got {} and {}", op, lt, rt),
                                *line,
                            );
                        }
                        Ok(Ty::Bool)
                    }
                    "+" | "-" | "*" => {
                        if !fits(&lt, &Ty::Int32, *line)? || !fits(&rt, &Ty::Int32, *line)? {
                            return fail(
                                "E_TYPE_MISMATCH",
                                format!("Operator '{}' requires Int32 operands, got {} and {}", op, lt, rt),
                                *line,
                            );
                        }
                        Ok(Ty::Int32)
                    }
                    "<" | "<=" | ">" | ">=" => {
                        if !fits(&lt, &Ty::Int32, *line)? || !fits(&rt, &Ty::Int32, *line)? {
                            return fail(
                                "E_TYPE_MISMATCH",
                                format!("Operator '{}' requires Int32 operands, got {} and {}", op, lt, rt),
                                *line,
                            );
                        }
                        Ok(Ty::Bool)
                    }
                    _ => {
                        if !fits(&lt, &rt, *line)? {
                            return fail(
                                "E_TYPE_MISMATCH",
                                format!("Operator '{}' cannot compare {} and {}", op, lt, rt),
                                *line,
                            );
                        }
                        Ok(Ty::Bool)
                    }
                }
            }
            Expr::ListLit { items, line } => {
                let mut elem_t = Ty::Any;
                for it in items {
                    let it_t = self.ty_expr(it, env, fn_err)?;
                    elem_t = match join_ty(&elem_t, &it_t, it.line())? {
                        Some(t) => t,
                        None => {
                            return fail(
                                "E_TYPE_MISMATCH",
                                format!("List element has type {}, incompatible with {}", it_t, elem_t),
                                it.line(),
                            )
                        }
                    };
                }
                check_ty_depth(Ty::List(Box::new(elem_t)), *line)
            }
            Expr::ListOp { op, seq, var, body, line } => {
                let seq_t = self.ty_expr(seq, env, fn_err)?;
                let el_t = match seq_t {
                    Ty::List(el) => *el,
                    Ty::Any => Ty::Any,
                    other => return fail("E_TYPE_MISMATCH", format!("'{}' requires a List, got {}", op, other), *line),
                };
                let mut body_env = env.clone();
                body_env.insert(var.clone(), el_t.clone());
                let bt = self.ty_expr(body, &body_env, fn_err)?;
                if op == "map" {
                    return check_ty_depth(Ty::List(Box::new(bt)), *line);
                }
                if !fits(&bt, &Ty::Bool, *line)? {
                    return fail(
                        "E_TYPE_MISMATCH",
                        format!("'{}' predicate must return Bool, got {}", op, bt),
                        *line,
                    );
                }
                if op == "filter" {
                    return check_ty_depth(Ty::List(Box::new(el_t)), *line);
                }
                Ok(Ty::Bool)
            }
            Expr::Match(m) => {
                let scrut_t = self.ty_expr(&m.scrutinee, env, fn_err)?;
                let mut out_t = Ty::Any;
                for arm in &m.arms {
                    let mut arm_env = env.clone();
                    self.ty_pattern(&arm.pattern, &scrut_t, &mut arm_env)?;
                    let body_expr = match &arm.body {
                        ArmBody::Expr(be) => be,
                        ArmBody::Block(_) => return fail("E_INTERNAL", "block arm in expression match", m.line),
                    };
                    let bt = self.ty_expr(body_expr, &arm_env, fn_err)?;
                    out_t = match join_ty(&out_t, &bt, body_expr.line())? {
                        Some(t) => t,
                        None => {
                            return fail(
                                "E_TYPE_MISMATCH",
                                format!("Match arm has type {}, incompatible with {}", bt, out_t),
                                body_expr.line(),
                            )
                        }
                    };
                }
                Ok(out_t)
            }
            Expr::Call { callee, args, line } => self.ty_call(callee, args, *line, env, fn_err),
        }
    }

    fn ty_call(&self, callee: &Expr, args: &[Expr], line: usize, env: &TypeEnv, fn_err: Option<&Ty>) -> Res<Ty> {
        let mut arg_ts = Vec::with_capacity(args.len());
        for a in args {
            arg_ts.push(self.ty_expr(a, env, fn_err)?);
        }
        if let Expr::Name { ident, .. } = callee {
            let n = ident.as_str();
            if let Some(&idx) = self.fn_index.get(n) {
                let fn_decl = &self.m.functions[idx];
                for (i, (at, p)) in arg_ts.iter().zip(fn_decl.params.iter()).enumerate() {
                    let pt = self.resolve(&p.ty)?;
                    if !fits(at, &pt, args[i].line())? {
                        return fail(
                            "E_TYPE_MISMATCH",
                            format!("Argument {} of '{}' expects {}, got {}", i + 1, n, pt, at),
                            args[i].line(),
                        );
                    }
                }
                return self.resolve(&fn_decl.ret);
            }
            if builtin_arity(n).is_some() {
                return self.ty_builtin(n, &arg_ts, args, line);
            }
            return self.ty_ctor_call(n, &arg_ts, args, line);
        }
        let path = dotted(callee).unwrap();
        let cap_decl = self.m.caps.iter().find(|c| c.name == path).unwrap();
        for (i, (at, pt_ref)) in arg_ts.iter().zip(cap_decl.params.iter()).enumerate() {
            let pt = self.resolve(pt_ref)?;
            if !fits(at, &pt, args[i].line())? {
                return fail(
                    "E_TYPE_MISMATCH",
                    format!("Argument {} of capability '{}' expects {}, got {}", i + 1, path, pt, at),
                    args[i].line(),
                );
            }
        }
        self.resolve(&cap_decl.ret)
    }

    fn ty_builtin(&self, n: &str, arg_ts: &[Ty], args: &[Expr], line: usize) -> Res<Ty> {
        if let Some((param_tys, ret_ty)) = mono_builtin_sig(n) {
            for (i, (at, pt)) in arg_ts.iter().zip(param_tys.iter()).enumerate() {
                if !fits(at, pt, args[i].line())? {
                    return fail(
                        "E_TYPE_MISMATCH",
                        format!("Argument {} of '{}' expects {}, got {}", i + 1, n, pt, at),
                        args[i].line(),
                    );
                }
            }
            return Ok(ret_ty);
        }
        match n {
            "contains" => {
                let (seq, x) = (&arg_ts[0], &arg_ts[1]);
                match seq {
                    Ty::String => {
                        if !fits(x, &Ty::String, args[1].line())? {
                            return fail("E_TYPE_MISMATCH", format!("contains(String, ...) expects String, got {}", x), args[1].line());
                        }
                        Ok(Ty::Bool)
                    }
                    Ty::List(el) => {
                        if !fits(x, el, args[1].line())? {
                            return fail("E_TYPE_MISMATCH", format!("contains({}, ...) expects {}, got {}", seq, el, x), args[1].line());
                        }
                        Ok(Ty::Bool)
                    }
                    Ty::Any => Ok(Ty::Bool),
                    other => fail("E_TYPE_MISMATCH", format!("contains() expects String or List, got {}", other), args[0].line()),
                }
            }
            "len" => match &arg_ts[0] {
                Ty::String | Ty::List(_) | Ty::Map(_, _) | Ty::Any => Ok(Ty::Int32),
                other => fail("E_TYPE_MISMATCH", format!("len() expects String, List or Map, got {}", other), args[0].line()),
            },
            "append" => {
                let (seq, x) = (&arg_ts[0], &arg_ts[1]);
                match seq {
                    Ty::List(el) => {
                        let joined = match join_ty(el, x, line)? {
                            Some(t) => t,
                            None => {
                                return fail(
                                    "E_TYPE_MISMATCH",
                                    format!("append({}, ...) expects {}, got {}", seq, el, x),
                                    args[1].line(),
                                )
                            }
                        };
                        check_ty_depth(Ty::List(Box::new(joined)), line)
                    }
                    Ty::Any => check_ty_depth(Ty::List(Box::new(x.clone())), line),
                    other => fail("E_TYPE_MISMATCH", format!("append() expects List, got {}", other), args[0].line()),
                }
            }
            "concat" => {
                let (a, b) = (&arg_ts[0], &arg_ts[1]);
                match a {
                    Ty::String => {
                        if !fits(b, &Ty::String, args[1].line())? {
                            return fail("E_TYPE_MISMATCH", format!("concat(String, ...) expects String, got {}", b), args[1].line());
                        }
                        Ok(Ty::String)
                    }
                    Ty::List(el_a) => match b {
                        Ty::List(el_b) => {
                            let joined = match join_ty(el_a, el_b, line)? {
                                Some(t) => t,
                                None => {
                                    return fail(
                                        "E_TYPE_MISMATCH",
                                        format!("concat({}, {}) element types differ", a, b),
                                        args[1].line(),
                                    )
                                }
                            };
                            check_ty_depth(Ty::List(Box::new(joined)), line)
                        }
                        Ty::Any => Ok(a.clone()),
                        _ => fail("E_TYPE_MISMATCH", format!("concat({}, ...) expects List, got {}", a, b), args[1].line()),
                    },
                    Ty::Any => match b {
                        Ty::String | Ty::List(_) | Ty::Any => Ok(b.clone()),
                        _ => fail("E_TYPE_MISMATCH", format!("concat() expects String or List, got {}", b), args[1].line()),
                    },
                    _ => fail("E_TYPE_MISMATCH", format!("concat() expects String or List, got {}", a), args[0].line()),
                }
            }
            "take_last" => {
                let (seq, k) = (&arg_ts[0], &arg_ts[1]);
                if !matches!(seq, Ty::List(_) | Ty::Any) {
                    return fail("E_TYPE_MISMATCH", format!("take_last() expects List, got {}", seq), args[0].line());
                }
                if !fits(k, &Ty::Int32, args[1].line())? {
                    return fail("E_TYPE_MISMATCH", format!("take_last() count expects Int32, got {}", k), args[1].line());
                }
                if matches!(seq, Ty::List(_)) {
                    Ok(seq.clone())
                } else {
                    Ok(Ty::List(Box::new(Ty::Any)))
                }
            }
            "get_or" => {
                let (mp, key, default) = (&arg_ts[0], &arg_ts[1], &arg_ts[2]);
                match mp {
                    Ty::Map(mk, mv) => {
                        if !fits(key, mk, args[1].line())? {
                            return fail("E_TYPE_MISMATCH", format!("get_or() key expects {}, got {}", mk, key), args[1].line());
                        }
                        match join_ty(mv, default, args[2].line())? {
                            Some(t) => Ok(t),
                            None => fail(
                                "E_TYPE_MISMATCH",
                                format!("get_or() default expects {}, got {}", mv, default),
                                args[2].line(),
                            ),
                        }
                    }
                    Ty::Any => Ok(default.clone()),
                    other => fail("E_TYPE_MISMATCH", format!("get_or() expects Map, got {}", other), args[0].line()),
                }
            }
            "join" => {
                let (seq, sep) = (&arg_ts[0], &arg_ts[1]);
                let list_str = Ty::List(Box::new(Ty::String));
                if !fits(seq, &list_str, args[0].line())? {
                    return fail("E_TYPE_MISMATCH", format!("join() expects List[String], got {}", seq), args[0].line());
                }
                if !fits(sep, &Ty::String, args[1].line())? {
                    return fail("E_TYPE_MISMATCH", format!("join() separator expects String, got {}", sep), args[1].line());
                }
                Ok(Ty::String)
            }
            _ => unreachable!(),
        }
    }

    fn ty_ctor_call(&self, n: &str, arg_ts: &[Ty], args: &[Expr], line: usize) -> Res<Ty> {
        match n {
            "Ok" => check_ty_depth(Ty::Result(Box::new(arg_ts[0].clone()), Box::new(Ty::Any)), line),
            "Err" => check_ty_depth(Ty::Result(Box::new(Ty::Any), Box::new(arg_ts[0].clone())), line),
            "Some" => check_ty_depth(Ty::Option(Box::new(arg_ts[0].clone())), line),
            "None" => Ok(Ty::Option(Box::new(Ty::Any))),
            "JNull" => Ok(Ty::Json),
            "JBool" | "JInt" | "JNum" | "JStr" | "JList" | "JObj" => {
                let want = match n {
                    "JBool" => Ty::Bool,
                    "JInt" => Ty::Int32,
                    "JNum" | "JStr" => Ty::String,
                    "JList" => Ty::List(Box::new(Ty::Json)),
                    "JObj" => Ty::Map(Box::new(Ty::String), Box::new(Ty::Json)),
                    _ => unreachable!(),
                };
                if !fits(&arg_ts[0], &want, args[0].line())? {
                    return fail(
                        "E_TYPE_MISMATCH",
                        format!("Constructor '{}' expects {}, got {}", n, want, arg_ts[0]),
                        args[0].line(),
                    );
                }
                Ok(Ty::Json)
            }
            other => {
                let (union_name, _) = &self.ctors[other];
                let td = self.m.types.iter().find(|t| t.name == *union_name).unwrap();
                let variants = match &td.definition {
                    TypeDef::Union(vs) => vs,
                    _ => unreachable!(),
                };
                let vargs = &variants.iter().find(|(vn, _)| vn == other).unwrap().1;
                for (i, (at, vt_ref)) in arg_ts.iter().zip(vargs.iter()).enumerate() {
                    let vt = self.resolve(vt_ref)?;
                    if !fits(at, &vt, args[i].line())? {
                        return fail(
                            "E_TYPE_MISMATCH",
                            format!("Argument {} of constructor '{}' expects {}, got {}", i + 1, other, vt, at),
                            args[i].line(),
                        );
                    }
                }
                Ok(Ty::Named(union_name.clone()))
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Ty {
    Int32,
    Bool,
    String,
    Unit,
    Json,
    Named(String),
    List(Box<Ty>),
    Option(Box<Ty>),
    Map(Box<Ty>, Box<Ty>),
    Result(Box<Ty>, Box<Ty>),
    Any,
}

impl std::fmt::Display for Ty {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Ty::Int32 => write!(f, "Int32"),
            Ty::Bool => write!(f, "Bool"),
            Ty::String => write!(f, "String"),
            Ty::Unit => write!(f, "Unit"),
            Ty::Json => write!(f, "Json"),
            Ty::Named(n) => write!(f, "{}", n),
            Ty::List(a) => write!(f, "List[{}]", a),
            Ty::Option(a) => write!(f, "Option[{}]", a),
            Ty::Map(k, v) => write!(f, "Map[{}, {}]", k, v),
            Ty::Result(ok, err) => write!(f, "Result[{}, {}]", ok, err),
            Ty::Any => write!(f, "Any"),
        }
    }
}

type TypeEnv = BTreeMap<String, Ty>;

fn ty_depth(t: &Ty) -> usize {
    match t {
        Ty::Int32 | Ty::Bool | Ty::String | Ty::Unit | Ty::Json | Ty::Named(_) | Ty::Any => 0,
        Ty::List(a) | Ty::Option(a) => 1 + ty_depth(a),
        Ty::Map(a, b) | Ty::Result(a, b) => 1 + std::cmp::max(ty_depth(a), ty_depth(b)),
    }
}

fn check_ty_depth(t: Ty, line: usize) -> Res<Ty> {
    if ty_depth(&t) > MAX_TY_DEPTH {
        return fail("E_NESTING_TOO_DEEP", format!("Type depth exceeds {}", MAX_TY_DEPTH), line);
    }
    Ok(t)
}

fn join_ty(a: &Ty, b: &Ty, line: usize) -> Res<Option<Ty>> {
    match (a, b) {
        (Ty::Any, _) => check_ty_depth(b.clone(), line).map(Some),
        (_, Ty::Any) => check_ty_depth(a.clone(), line).map(Some),
        (Ty::Int32, Ty::Int32) => Ok(Some(Ty::Int32)),
        (Ty::Bool, Ty::Bool) => Ok(Some(Ty::Bool)),
        (Ty::String, Ty::String) => Ok(Some(Ty::String)),
        (Ty::Unit, Ty::Unit) => Ok(Some(Ty::Unit)),
        (Ty::Json, Ty::Json) => Ok(Some(Ty::Json)),
        (Ty::Named(x), Ty::Named(y)) if x == y => Ok(Some(Ty::Named(x.clone()))),
        (Ty::List(x), Ty::List(y)) => match join_ty(x, y, line)? {
            Some(inner) => check_ty_depth(Ty::List(Box::new(inner)), line).map(Some),
            None => Ok(None),
        },
        (Ty::Option(x), Ty::Option(y)) => match join_ty(x, y, line)? {
            Some(inner) => check_ty_depth(Ty::Option(Box::new(inner)), line).map(Some),
            None => Ok(None),
        },
        (Ty::Map(k1, v1), Ty::Map(k2, v2)) => match (join_ty(k1, k2, line)?, join_ty(v1, v2, line)?) {
            (Some(k), Some(v)) => check_ty_depth(Ty::Map(Box::new(k), Box::new(v)), line).map(Some),
            _ => Ok(None),
        },
        (Ty::Result(o1, e1), Ty::Result(o2, e2)) => match (join_ty(o1, o2, line)?, join_ty(e1, e2, line)?) {
            (Some(o), Some(e)) => check_ty_depth(Ty::Result(Box::new(o), Box::new(e)), line).map(Some),
            _ => Ok(None),
        },
        _ => Ok(None),
    }
}

fn fits(a: &Ty, b: &Ty, line: usize) -> Res<bool> {
    Ok(join_ty(a, b, line)?.is_some())
}

fn mono_builtin_sig(name: &str) -> Option<(Vec<Ty>, Ty)> {
    let opt_str = || Ty::Option(Box::new(Ty::String));
    let opt_int = || Ty::Option(Box::new(Ty::Int32));
    let opt_bool = || Ty::Option(Box::new(Ty::Bool));
    let list_str = || Ty::List(Box::new(Ty::String));
    let list_json = || Ty::List(Box::new(Ty::Json));
    let res_int = || Ty::Result(Box::new(Ty::Int32), Box::new(Ty::String));
    let res_json = || Ty::Result(Box::new(Ty::Json), Box::new(Ty::String));
    match name {
        "int_to_string" => Some((vec![Ty::Int32], Ty::String)),
        "clip" => Some((vec![Ty::String, Ty::Int32], Ty::String)),
        "sha256" | "lower" | "upper" | "trim" => Some((vec![Ty::String], Ty::String)),
        "starts_with" | "ends_with" => Some((vec![Ty::String, Ty::String], Ty::Bool)),
        "parse_int" => Some((vec![Ty::String], res_int())),
        "div" | "mod" => Some((vec![Ty::Int32, Ty::Int32], res_int())),
        "split" => Some((vec![Ty::String, Ty::String], list_str())),
        "words" | "words_plain" => Some((vec![Ty::String], list_str())),
        "index_of" => Some((vec![Ty::String, Ty::String], Ty::Int32)),
        "replace" => Some((vec![Ty::String, Ty::String, Ty::String], Ty::String)),
        "json_parse" => Some((vec![Ty::String], res_json())),
        "json_get" | "json_path" => Some((vec![Ty::Json, Ty::String], Ty::Json)),
        "json_at" => Some((vec![Ty::Json, Ty::Int32], Ty::Json)),
        "json_str" => Some((vec![Ty::Json], opt_str())),
        "json_int" => Some((vec![Ty::Json], opt_int())),
        "json_bool" => Some((vec![Ty::Json], opt_bool())),
        "json_list" => Some((vec![Ty::Json], list_json())),
        "json_keys" => Some((vec![Ty::Json], list_str())),
        _ => None,
    }
}

/// Parses and checks an `.air` module. On failure the `code` is stable and identical to the
/// code the Python verifier reports for the same input.
pub fn verify_air_source(src: &str) -> Result<VerifiedReport, VerificationFailure> {
    check_air_source(src).map(|c| c.report)
}

/// A parsed module that passed every static check, kept for the runtime to interpret.
pub(crate) struct CheckedAir {
    pub(crate) module: Module,
    /// User-declared union constructors (the builtin Ok/Err/Some/None are not in here).
    pub(crate) ctors: BTreeSet<String>,
    pub(crate) report: VerifiedReport,
}

pub(crate) fn check_air_source(src: &str) -> Result<CheckedAir, VerificationFailure> {
    let module = parse_module(src)?;
    let (order, ctors) = {
        let mut checker = Checker::new(&module);
        checker.check_decls()?;
        for f in &module.functions {
            checker.check_fn(f)?;
        }
        let order = checker.check_graph()?;
        checker.check_types()?;
        (order, checker.ctors.keys().cloned().collect::<BTreeSet<String>>())
    };
    let mut capabilities: Vec<String> = module.caps.iter().map(|c| c.name.clone()).collect();
    capabilities.sort();
    let report = VerifiedReport {
        module_name: module.name.clone(),
        version: module.version.clone(),
        capabilities,
        functions: module.functions.iter().map(|f| f.name.clone()).collect(),
        topological_order: order,
    };
    Ok(CheckedAir { module, ctors, report })
}

pub mod ffi;
pub mod json;
pub mod runtime;
mod sha256;

mod solver;
mod solver_air;
mod solver_evidence;

pub use solver_air::{verify_policy, PolicyEligibility, PolicyReport, PolicyVerdict};
pub use solver_evidence::{CheckedInt32Return, Int32ReturnProof};
