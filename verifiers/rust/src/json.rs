//! A small, strict JSON reader and writer (standard library only) and the JSON encoding of
//! runtime values that every binding (C ABI, WebAssembly, `vectocheck-run`) shares.
//!
//! Value encoding ("vectocheck-value/1"):
//!
//! | VectoCheck value          | JSON                                              |
//! |-------------------------|---------------------------------------------------|
//! | Int32                   | integer                                           |
//! | Bool                    | `true` / `false`                                  |
//! | String                  | string                                            |
//! | Unit `()`               | `null`                                            |
//! | List                    | array                                             |
//! | Ok(x), Err(e), Some(x), None, union variants | `{"$variant": "Ok", "args": [x]}` (`args` may be omitted when empty) |
//! | Record                  | `{"$record": "TypeName", "fields": {"a": 1}}`     |
//! | Map                     | `{"$map": [[key, value], ...]}`                   |
//!
//! Limits: 32 MiB of text, nesting depth 512 (a value level is up to two JSON levels), integers within i64, no floats, no lone
//! surrogates. Anything else is an error, never a guess.

use crate::runtime::Value;
use std::fmt::Write as _;

pub const MAX_JSON_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_JSON_DEPTH: usize = 512;

#[derive(Debug, Clone, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Int(i64),
    Str(String),
    Arr(Vec<Json>),
    /// Keys in document order; duplicates are kept (readers decide; values use the last).
    Obj(Vec<(String, Json)>),
}

impl Json {
    pub fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(kv) => kv.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s),
            _ => None,
        }
    }
    pub fn obj(pairs: Vec<(&str, Json)>) -> Json {
        Json::Obj(pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
    }
    pub fn str(s: &str) -> Json {
        Json::Str(s.to_string())
    }
}

// ---------------------------------------------------------------- reader

pub fn parse(text: &str) -> Result<Json, String> {
    if text.len() > MAX_JSON_BYTES {
        return Err("JSON input too large".into());
    }
    let mut p = Reader { s: text.as_bytes(), i: 0 };
    p.ws();
    let v = p.value(0)?;
    p.ws();
    if p.i != p.s.len() {
        return Err(format!("trailing characters at byte {}", p.i));
    }
    Ok(v)
}

struct Reader<'a> {
    s: &'a [u8],
    i: usize,
}

impl<'a> Reader<'a> {
    fn ws(&mut self) {
        while self.i < self.s.len() && matches!(self.s[self.i], b' ' | b'\t' | b'\n' | b'\r') {
            self.i += 1;
        }
    }

    fn lit(&mut self, word: &str, v: Json) -> Result<Json, String> {
        if self.s[self.i..].starts_with(word.as_bytes()) {
            self.i += word.len();
            Ok(v)
        } else {
            Err(format!("invalid literal at byte {}", self.i))
        }
    }

    fn value(&mut self, depth: usize) -> Result<Json, String> {
        if depth > MAX_JSON_DEPTH {
            return Err("JSON nested too deeply".into());
        }
        match self.s.get(self.i) {
            None => Err("unexpected end of JSON".into()),
            Some(b'n') => self.lit("null", Json::Null),
            Some(b't') => self.lit("true", Json::Bool(true)),
            Some(b'f') => self.lit("false", Json::Bool(false)),
            Some(b'"') => Ok(Json::Str(self.string()?)),
            Some(b'[') => {
                self.i += 1;
                let mut items = Vec::new();
                self.ws();
                if self.s.get(self.i) == Some(&b']') {
                    self.i += 1;
                    return Ok(Json::Arr(items));
                }
                loop {
                    self.ws();
                    items.push(self.value(depth + 1)?);
                    self.ws();
                    match self.s.get(self.i) {
                        Some(b',') => self.i += 1,
                        Some(b']') => {
                            self.i += 1;
                            return Ok(Json::Arr(items));
                        }
                        _ => return Err(format!("expected ',' or ']' at byte {}", self.i)),
                    }
                }
            }
            Some(b'{') => {
                self.i += 1;
                let mut kv = Vec::new();
                self.ws();
                if self.s.get(self.i) == Some(&b'}') {
                    self.i += 1;
                    return Ok(Json::Obj(kv));
                }
                loop {
                    self.ws();
                    if self.s.get(self.i) != Some(&b'"') {
                        return Err(format!("expected object key at byte {}", self.i));
                    }
                    let k = self.string()?;
                    self.ws();
                    if self.s.get(self.i) != Some(&b':') {
                        return Err(format!("expected ':' at byte {}", self.i));
                    }
                    self.i += 1;
                    self.ws();
                    let v = self.value(depth + 1)?;
                    kv.push((k, v));
                    self.ws();
                    match self.s.get(self.i) {
                        Some(b',') => self.i += 1,
                        Some(b'}') => {
                            self.i += 1;
                            return Ok(Json::Obj(kv));
                        }
                        _ => return Err(format!("expected ',' or '}}' at byte {}", self.i)),
                    }
                }
            }
            Some(c) if *c == b'-' || c.is_ascii_digit() => self.number(),
            Some(_) => Err(format!("unexpected character at byte {}", self.i)),
        }
    }

    fn number(&mut self) -> Result<Json, String> {
        let start = self.i;
        if self.s[self.i] == b'-' {
            self.i += 1;
        }
        let ds = self.i;
        while self.i < self.s.len() && self.s[self.i].is_ascii_digit() {
            self.i += 1;
        }
        if self.i == ds {
            return Err(format!("invalid number at byte {}", start));
        }
        if self.i - ds > 1 && self.s[ds] == b'0' {
            return Err(format!("leading zero in number at byte {}", start));
        }
        if matches!(self.s.get(self.i), Some(b'.') | Some(b'e') | Some(b'E')) {
            return Err(format!("only integers are supported (byte {})", start));
        }
        let text = std::str::from_utf8(&self.s[start..self.i]).map_err(|_| "bad number")?;
        text.parse::<i64>().map(Json::Int).map_err(|_| format!("integer out of range at byte {}", start))
    }

    fn hex4(&mut self) -> Result<u32, String> {
        if self.i + 4 > self.s.len() {
            return Err("truncated \\u escape".into());
        }
        let h = std::str::from_utf8(&self.s[self.i..self.i + 4]).map_err(|_| "bad \\u escape")?;
        let v = u32::from_str_radix(h, 16).map_err(|_| "bad \\u escape")?;
        self.i += 4;
        Ok(v)
    }

    fn string(&mut self) -> Result<String, String> {
        self.i += 1; // opening quote
        let mut out = String::new();
        loop {
            let start = self.i;
            while self.i < self.s.len() && self.s[self.i] != b'"' && self.s[self.i] != b'\\' && self.s[self.i] >= 0x20 {
                self.i += 1;
            }
            out.push_str(std::str::from_utf8(&self.s[start..self.i]).map_err(|_| "invalid UTF-8 in string")?);
            match self.s.get(self.i) {
                None => return Err("unterminated string".into()),
                Some(b'"') => {
                    self.i += 1;
                    return Ok(out);
                }
                Some(b'\\') => {
                    self.i += 1;
                    let e = *self.s.get(self.i).ok_or("unterminated string")?;
                    self.i += 1;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{08}'),
                        b'f' => out.push('\u{0c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hi = self.hex4()?;
                            let cp = if (0xD800..0xDC00).contains(&hi) {
                                if self.s.get(self.i) != Some(&b'\\') || self.s.get(self.i + 1) != Some(&b'u') {
                                    return Err("lone surrogate in string".into());
                                }
                                self.i += 2;
                                let lo = self.hex4()?;
                                if !(0xDC00..0xE000).contains(&lo) {
                                    return Err("lone surrogate in string".into());
                                }
                                0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00)
                            } else if (0xDC00..0xE000).contains(&hi) {
                                return Err("lone surrogate in string".into());
                            } else {
                                hi
                            };
                            out.push(char::from_u32(cp).ok_or("bad code point")?);
                        }
                        _ => return Err("bad escape in string".into()),
                    }
                }
                Some(_) => return Err("control character in string".into()),
            }
        }
    }
}

// ---------------------------------------------------------------- writer

pub fn write(v: &Json) -> String {
    let mut out = String::new();
    write_into(v, &mut out);
    out
}

fn write_str(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || c == '\u{2028}' || c == '\u{2029}' => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write_into(v: &Json, out: &mut String) {
    match v {
        Json::Null => out.push_str("null"),
        Json::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Json::Int(i) => {
            let _ = write!(out, "{}", i);
        }
        Json::Str(s) => write_str(s, out),
        Json::Arr(items) => {
            out.push('[');
            for (i, x) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_into(x, out);
            }
            out.push(']');
        }
        Json::Obj(kv) => {
            out.push('{');
            for (i, (k, x)) in kv.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_str(k, out);
                out.push(':');
                write_into(x, out);
            }
            out.push('}');
        }
    }
}

// ---------------------------------------------------------------- values

pub fn value_to_json(v: &Value) -> Json {
    match v {
        Value::Int(i) => Json::Int(*i),
        Value::Bool(b) => Json::Bool(*b),
        Value::Str(s) => Json::Str(s.to_string()),
        Value::Unit => Json::Null,
        Value::List(items) => Json::Arr(items.iter().map(value_to_json).collect()),
        Value::Variant(n, args) => Json::obj(vec![
            ("$variant", Json::str(n)),
            ("args", Json::Arr(args.iter().map(value_to_json).collect())),
        ]),
        Value::Record(t, fields) => Json::obj(vec![
            ("$record", Json::str(t)),
            ("fields", Json::Obj(fields.iter().map(|(k, x)| (k.to_string(), value_to_json(x))).collect())),
        ]),
        Value::Map(entries) => Json::obj(vec![(
            "$map",
            Json::Arr(entries.iter().map(|(k, x)| Json::Arr(vec![value_to_json(k), value_to_json(x)])).collect()),
        )]),
    }
}

pub fn value_from_json(j: &Json) -> Result<Value, String> {
    Ok(match j {
        Json::Null => Value::Unit,
        Json::Bool(b) => Value::Bool(*b),
        Json::Int(i) => Value::Int(*i),
        Json::Str(s) => Value::str(s),
        Json::Arr(items) => Value::list(items.iter().map(value_from_json).collect::<Result<Vec<_>, _>>()?),
        Json::Obj(kv) => {
            let keys: Vec<&str> = kv.iter().map(|(k, _)| k.as_str()).collect();
            if let Some(name) = j.get("$variant") {
                if keys.iter().any(|k| *k != "$variant" && *k != "args") {
                    return Err("a $variant object takes only \"$variant\" and \"args\"".into());
                }
                let name = name.as_str().ok_or("\"$variant\" must be a string")?;
                let args = match j.get("args") {
                    None => vec![],
                    Some(Json::Arr(a)) => a.iter().map(value_from_json).collect::<Result<Vec<_>, _>>()?,
                    Some(_) => return Err("\"args\" must be an array".into()),
                };
                Value::variant(name, args)
            } else if let Some(name) = j.get("$record") {
                if keys.iter().any(|k| *k != "$record" && *k != "fields") {
                    return Err("a $record object takes only \"$record\" and \"fields\"".into());
                }
                let name = name.as_str().ok_or("\"$record\" must be a string")?;
                let fields = match j.get("fields") {
                    Some(Json::Obj(f)) => {
                        f.iter().map(|(k, x)| Ok((k.clone(), value_from_json(x)?))).collect::<Result<Vec<_>, String>>()?
                    }
                    _ => return Err("\"fields\" must be an object".into()),
                };
                Value::record(name, fields)
            } else if let Some(entries) = j.get("$map") {
                if keys.len() != 1 {
                    return Err("a $map object takes only \"$map\"".into());
                }
                let entries = match entries {
                    Json::Arr(e) => e,
                    _ => return Err("\"$map\" must be an array of [key, value] pairs".into()),
                };
                let mut out = Vec::with_capacity(entries.len());
                for e in entries {
                    match e {
                        Json::Arr(p) if p.len() == 2 => out.push((value_from_json(&p[0])?, value_from_json(&p[1])?)),
                        _ => return Err("\"$map\" must be an array of [key, value] pairs".into()),
                    }
                }
                Value::map(out)
            } else {
                return Err("objects must be {\"$variant\"...}, {\"$record\"...} or {\"$map\"...}".into());
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let src = r#"{"$variant":"Ok","args":[[1,-2,"a\"\n\u00e9\ud83d\ude00",true,null,{"$record":"T","fields":{"b":1,"a":2}},{"$map":[["k",1]]}]]}"#;
        let v = value_from_json(&parse(src).unwrap()).unwrap();
        let back = write(&value_to_json(&v));
        let v2 = value_from_json(&parse(&back).unwrap()).unwrap();
        assert_eq!(write(&value_to_json(&v2)), back);
        assert!(back.contains("\"a\":2,\"b\":1"), "record fields are sorted: {}", back);
    }

    #[test]
    fn rejects_bad_input() {
        for bad in ["1.5", "01", "[1,]", "\"\\ud800\"", "{\"x\":1}", "nul", "[", "9223372036854775808"] {
            let r = parse(bad).and_then(|j| value_from_json(&j).map(|_| ()));
            assert!(r.is_err(), "{} should be rejected", bad);
        }
        let deep = "[".repeat(600) + &"]".repeat(600);
        assert!(parse(&deep).is_err());
    }
}
