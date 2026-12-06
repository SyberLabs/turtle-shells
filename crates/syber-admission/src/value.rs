//! Values with Python's JSON data model, the wire parser, and Python's text forms.
//!
//! The parser accepts what CPython's `json.dumps` writes and `json.loads` reads: JSON plus
//! the tokens `NaN`, `Infinity` and `-Infinity`. An integer literal stays an int and a
//! literal with a fraction or exponent is a float, as in `json.loads`. Objects keep
//! insertion order; a repeated key keeps its first position and its last value.
//!
//! Not reproduced (Unsupported): integers outside i64 (Python ints are unbounded), strings
//! holding an unpaired surrogate (Rust strings cannot), nesting deeper than `MAX_DEPTH`.
//!
//! NaN identity: `json.loads` returns one shared NaN object for every `NaN` token, so
//! Python's identity shortcut (containment, container equality, dict and set lookup) treats
//! any two parsed NaNs as the same object. `py::eq_bool` reproduces that.

use crate::{unsupported, AdmissionError, R};
use std::collections::HashMap;

pub const MAX_DEPTH: usize = 512;

#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    None,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    List(Vec<Value>),
    Dict(Dict),
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Dict(pub Vec<(String, Value)>);

impl Dict {
    pub fn get(&self, key: &str) -> Option<&Value> {
        self.0.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }
}

fn malformed(msg: &str) -> AdmissionError {
    AdmissionError::Malformed(format!("malformed JSON: {msg}"))
}

pub fn parse(text: &str) -> R<Value> {
    let mut p = Parser {
        s: text.as_bytes(),
        i: 0,
        depth: 0,
    };
    p.ws();
    let value = p.value()?;
    p.ws();
    if p.i != p.s.len() {
        return Err(malformed("extra data"));
    }
    Ok(value)
}

struct Parser<'a> {
    s: &'a [u8],
    i: usize,
    depth: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.s.get(self.i).copied()
    }

    fn ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.i += 1;
        }
    }

    fn lit(&mut self, word: &str) -> bool {
        let found = self.s[self.i..].starts_with(word.as_bytes());
        if found {
            self.i += word.len();
        }
        found
    }

    fn digits(&mut self) {
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.i += 1;
        }
    }

    fn enter(&mut self) -> R<()> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err(unsupported(format!("nesting deeper than {MAX_DEPTH}")));
        }
        Ok(())
    }

    fn value(&mut self) -> R<Value> {
        let literals = [
            ("null", Value::None),
            ("true", Value::Bool(true)),
            ("false", Value::Bool(false)),
            ("NaN", Value::Float(f64::NAN)),
            ("Infinity", Value::Float(f64::INFINITY)),
            ("-Infinity", Value::Float(f64::NEG_INFINITY)),
        ];
        for (word, value) in literals {
            if self.lit(word) {
                return Ok(value);
            }
        }
        match self.peek() {
            Some(b'{') => self.object(),
            Some(b'[') => self.array(),
            Some(b'"') => Ok(Value::Str(self.string()?)),
            Some(b'-' | b'0'..=b'9') => self.number(),
            _ => Err(malformed("expecting value")),
        }
    }

    fn number(&mut self) -> R<Value> {
        let start = self.i;
        if self.peek() == Some(b'-') {
            self.i += 1;
        }
        match self.peek() {
            Some(b'0') => self.i += 1,
            Some(b'1'..=b'9') => self.digits(),
            _ => return Err(malformed("expecting value")),
        }
        let mut float = false;
        if self.peek() == Some(b'.') && matches!(self.s.get(self.i + 1), Some(b'0'..=b'9')) {
            float = true;
            self.i += 1;
            self.digits();
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            let mut j = self.i + 1;
            if matches!(self.s.get(j), Some(b'+' | b'-')) {
                j += 1;
            }
            if matches!(self.s.get(j), Some(b'0'..=b'9')) {
                float = true;
                self.i = j;
                self.digits();
            }
        }
        let text =
            std::str::from_utf8(&self.s[start..self.i]).map_err(|_| malformed("bad number"))?;
        if float {
            text.parse::<f64>()
                .map(Value::Float)
                .map_err(|_| malformed("bad number"))
        } else {
            text.parse::<i64>()
                .map(Value::Int)
                .map_err(|_| unsupported("an integer outside the signed 64-bit range"))
        }
    }

    fn hex4(&self, at: usize) -> R<u32> {
        let bytes = self
            .s
            .get(at..at + 4)
            .ok_or_else(|| malformed("invalid \\u escape"))?;
        if !bytes.iter().all(u8::is_ascii_hexdigit) {
            return Err(malformed("invalid \\u escape"));
        }
        let text = std::str::from_utf8(bytes).map_err(|_| malformed("invalid \\u escape"))?;
        u32::from_str_radix(text, 16).map_err(|_| malformed("invalid \\u escape"))
    }

    fn string(&mut self) -> R<String> {
        self.i += 1;
        let mut out = String::new();
        loop {
            let start = self.i;
            while let Some(b) = self.peek() {
                if b == b'"' || b == b'\\' || b < 0x20 {
                    break;
                }
                self.i += 1;
            }
            out.push_str(
                std::str::from_utf8(&self.s[start..self.i])
                    .map_err(|_| malformed("invalid UTF-8"))?,
            );
            match self.peek() {
                None => return Err(malformed("unterminated string")),
                Some(b'"') => {
                    self.i += 1;
                    return Ok(out);
                }
                Some(b'\\') => {
                    self.i += 1;
                    let c = match self.peek() {
                        Some(b'"') => '"',
                        Some(b'\\') => '\\',
                        Some(b'/') => '/',
                        Some(b'b') => '\u{8}',
                        Some(b'f') => '\u{c}',
                        Some(b'n') => '\n',
                        Some(b'r') => '\r',
                        Some(b't') => '\t',
                        Some(b'u') => {
                            let hi = self.hex4(self.i + 1)?;
                            self.i += 4;
                            if (0xD800..0xDC00).contains(&hi)
                                && self.s.get(self.i + 1) == Some(&b'\\')
                                && self.s.get(self.i + 2) == Some(&b'u')
                            {
                                let lo = self.hex4(self.i + 3)?;
                                if !(0xDC00..0xE000).contains(&lo) {
                                    return Err(unsupported("a string with an unpaired surrogate"));
                                }
                                self.i += 6;
                                char::from_u32(0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00))
                                    .ok_or_else(|| malformed("invalid surrogate pair"))?
                            } else {
                                char::from_u32(hi).ok_or_else(|| {
                                    unsupported("a string with an unpaired surrogate")
                                })?
                            }
                        }
                        _ => return Err(malformed("invalid escape")),
                    };
                    self.i += 1;
                    out.push(c);
                }
                Some(_) => return Err(malformed("invalid control character in string")),
            }
        }
    }

    fn object(&mut self) -> R<Value> {
        self.enter()?;
        self.i += 1;
        let mut dict = Dict::default();
        let mut index: HashMap<String, usize> = HashMap::new();
        self.ws();
        if self.peek() == Some(b'}') {
            self.i += 1;
            self.depth -= 1;
            return Ok(Value::Dict(dict));
        }
        loop {
            if self.peek() != Some(b'"') {
                return Err(malformed("expecting property name"));
            }
            let key = self.string()?;
            self.ws();
            if self.peek() != Some(b':') {
                return Err(malformed("expecting ':' delimiter"));
            }
            self.i += 1;
            self.ws();
            let value = self.value()?;
            match index.get(&key) {
                Some(&at) => dict.0[at].1 = value,
                None => {
                    index.insert(key.clone(), dict.0.len());
                    dict.0.push((key, value));
                }
            }
            self.ws();
            match self.peek() {
                Some(b',') => {
                    self.i += 1;
                    self.ws();
                }
                Some(b'}') => {
                    self.i += 1;
                    self.depth -= 1;
                    return Ok(Value::Dict(dict));
                }
                _ => return Err(malformed("expecting ',' delimiter")),
            }
        }
    }

    fn array(&mut self) -> R<Value> {
        self.enter()?;
        self.i += 1;
        let mut items = Vec::new();
        self.ws();
        if self.peek() == Some(b']') {
            self.i += 1;
            self.depth -= 1;
            return Ok(Value::List(items));
        }
        loop {
            items.push(self.value()?);
            self.ws();
            match self.peek() {
                Some(b',') => {
                    self.i += 1;
                    self.ws();
                }
                Some(b']') => {
                    self.i += 1;
                    self.depth -= 1;
                    return Ok(Value::List(items));
                }
                _ => return Err(malformed("expecting ',' delimiter")),
            }
        }
    }
}

/// `canonical.canonical`: `json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)`.
pub fn canonical(value: &Value) -> String {
    let mut out = String::new();
    write_canonical(value, &mut out);
    out
}

/// `canonical.digest`: SHA-256 hex of the canonical form.
pub fn digest(value: &Value) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(canonical(value).as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn write_canonical(value: &Value, out: &mut String) {
    match value {
        Value::None => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Int(i) => out.push_str(&i.to_string()),
        Value::Float(f) => out.push_str(&json_float(*f)),
        Value::Str(s) => json_string(s, out),
        Value::List(items) => {
            out.push('[');
            for (n, item) in items.iter().enumerate() {
                if n > 0 {
                    out.push(',');
                }
                write_canonical(item, out);
            }
            out.push(']');
        }
        Value::Dict(d) => {
            let mut entries: Vec<&(String, Value)> = d.0.iter().collect();
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            out.push('{');
            for (n, (k, v)) in entries.into_iter().enumerate() {
                if n > 0 {
                    out.push(',');
                }
                json_string(k, out);
                out.push(':');
                write_canonical(v, out);
            }
            out.push('}');
        }
    }
}

/// Python's `json` float form: `float.__repr__`, with NaN, Infinity and -Infinity.
pub fn json_float(f: f64) -> String {
    if f.is_nan() {
        "NaN".into()
    } else if f == f64::INFINITY {
        "Infinity".into()
    } else if f == f64::NEG_INFINITY {
        "-Infinity".into()
    } else {
        float_repr(f)
    }
}

/// `ensure_ascii=False` string escaping, as CPython's `c_encode_basestring`.
fn json_string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// `float.__repr__`: shortest round-trip digits, exponent form when the decimal point
/// position is at most -4 or above 16, otherwise fixed with at least one fractional digit.
pub fn float_repr(f: f64) -> String {
    if f.is_nan() {
        return "nan".into();
    }
    if f.is_infinite() {
        return if f > 0.0 { "inf".into() } else { "-inf".into() };
    }
    let sci = format!("{:e}", f.abs());
    let (mantissa, exponent) = sci.split_once('e').unwrap_or((sci.as_str(), "0"));
    let exponent: i32 = exponent.parse().unwrap_or(0);
    let digits: String = mantissa.chars().filter(|c| *c != '.').collect();
    let decpt = exponent + 1;
    let mut out = String::new();
    if f.is_sign_negative() {
        out.push('-');
    }
    if decpt <= -4 || decpt > 16 {
        out.push_str(&digits[..1]);
        if digits.len() > 1 {
            out.push('.');
            out.push_str(&digits[1..]);
        }
        let e = decpt - 1;
        out.push('e');
        out.push(if e < 0 { '-' } else { '+' });
        out.push_str(&format!("{:02}", e.abs()));
    } else if decpt <= 0 {
        out.push_str("0.");
        for _ in 0..(-decpt) {
            out.push('0');
        }
        out.push_str(&digits);
    } else if (decpt as usize) < digits.len() {
        out.push_str(&digits[..decpt as usize]);
        out.push('.');
        out.push_str(&digits[decpt as usize..]);
    } else {
        out.push_str(&digits);
        for _ in 0..(decpt as usize - digits.len()) {
            out.push('0');
        }
        out.push_str(".0");
    }
    out
}

/// `str(value)`, as an f-string writes it.
pub fn str_of(value: &Value) -> R<String> {
    match value {
        Value::Str(s) => Ok(s.clone()),
        other => repr(other),
    }
}

/// `repr(value)`.
pub fn repr(value: &Value) -> R<String> {
    Ok(match value {
        Value::None => "None".into(),
        Value::Bool(true) => "True".into(),
        Value::Bool(false) => "False".into(),
        Value::Int(i) => i.to_string(),
        Value::Float(f) => float_repr(*f),
        Value::Str(s) => str_repr(s)?,
        Value::List(items) => {
            let parts = items.iter().map(repr).collect::<R<Vec<_>>>()?;
            format!("[{}]", parts.join(", "))
        }
        Value::Dict(d) => {
            let parts =
                d.0.iter()
                    .map(|(k, v)| Ok(format!("{}: {}", str_repr(k)?, repr(v)?)))
                    .collect::<R<Vec<_>>>()?;
            format!("{{{}}}", parts.join(", "))
        }
    })
}

/// `repr(str)` for ASCII text. Non-ASCII needs Python's Unicode database (isprintable).
fn str_repr(s: &str) -> R<String> {
    if !s.is_ascii() {
        return Err(unsupported(
            "repr of a non-ASCII str (Python's isprintable table)",
        ));
    }
    let quote = if s.contains('\'') && !s.contains('"') {
        '"'
    } else {
        '\''
    };
    let mut out = String::new();
    out.push(quote);
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c if c == quote => {
                out.push('\\');
                out.push(c);
            }
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {
                out.push_str(&format!("\\x{:02x}", c as u32))
            }
            c => out.push(c),
        }
    }
    out.push(quote);
    Ok(out)
}
