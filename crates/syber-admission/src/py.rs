//! The Python operations the reference performs on documents, with Python's results and
//! with an error wherever Python raises. Exception types are carried in the message for
//! diagnosis only; parity requires only that the kernel errors where Python raises.

use crate::value::{Dict, Value};
use crate::{raises, unsupported, AdmissionError, R};
use std::cmp::Ordering;
use std::collections::HashSet;

pub static NONE: Value = Value::None;
pub static FALSE: Value = Value::Bool(false);
pub static EMPTY_DICT: Value = Value::Dict(Dict(Vec::new()));
pub static EMPTY_LIST: Value = Value::List(Vec::new());
pub static EMPTY_STR: Value = Value::Str(String::new());

const TWO63: f64 = 9_223_372_036_854_775_808.0;

pub fn type_name(v: &Value) -> &'static str {
    match v {
        Value::None => "NoneType",
        Value::Bool(_) => "bool",
        Value::Int(_) => "int",
        Value::Float(_) => "float",
        Value::Str(_) => "str",
        Value::List(_) => "list",
        Value::Dict(_) => "dict",
    }
}

pub fn no_attribute(v: &Value, name: &str) -> AdmissionError {
    raises(
        "AttributeError",
        format!("'{}' object has no attribute '{name}'", type_name(v)),
    )
}

pub fn unhashable(v: &Value) -> AdmissionError {
    raises("TypeError", format!("unhashable type: '{}'", type_name(v)))
}

/// `container["key"]` with a str key.
pub fn item<'a>(container: &'a Value, key: &str) -> R<&'a Value> {
    match container {
        Value::Dict(d) => d
            .get(key)
            .ok_or_else(|| raises("KeyError", format!("'{key}'"))),
        other => Err(raises(
            "TypeError",
            format!("'{}' object is not subscriptable by str", type_name(other)),
        )),
    }
}

/// `container[key]` with any key.
pub fn getitem<'a>(container: &'a Value, key: &Value) -> R<&'a Value> {
    match (container, key) {
        (_, Value::Str(k)) => item(container, k),
        (Value::Dict(_), Value::List(_) | Value::Dict(_)) => Err(unhashable(key)),
        (Value::Dict(_), _) => Err(raises("KeyError", type_name(key))),
        (Value::List(items), Value::Int(_) | Value::Bool(_)) => {
            let i = match key {
                Value::Int(i) => *i,
                Value::Bool(b) => *b as i64,
                _ => 0,
            };
            let n = items.len() as i64;
            let j = if i < 0 { i + n } else { i };
            if (0..n).contains(&j) {
                Ok(&items[j as usize])
            } else {
                Err(raises("IndexError", "list index out of range"))
            }
        }
        (Value::Str(_), Value::Int(_) | Value::Bool(_)) => {
            Err(unsupported("indexing a str by an integer"))
        }
        (other, _) => Err(raises(
            "TypeError",
            format!(
                "'{}' object cannot be indexed by '{}'",
                type_name(other),
                type_name(key)
            ),
        )),
    }
}

/// `container.get(key)`: None when missing; AttributeError on a non-dict.
pub fn get<'a>(container: &'a Value, key: &str) -> R<Option<&'a Value>> {
    match container {
        Value::Dict(d) => Ok(d.get(key)),
        other => Err(no_attribute(other, "get")),
    }
}

/// `container.get(key, default)`.
pub fn get_or<'a>(container: &'a Value, key: &str, default: &'a Value) -> R<&'a Value> {
    Ok(get(container, key)?.unwrap_or(default))
}

/// `container.get(key, default)` with any key.
pub fn get_dyn_or<'a>(container: &'a Value, key: &Value, default: &'a Value) -> R<&'a Value> {
    match (container, key) {
        (Value::Dict(d), Value::Str(k)) => Ok(d.get(k).unwrap_or(default)),
        (Value::Dict(_), Value::List(_) | Value::Dict(_)) => Err(unhashable(key)),
        (Value::Dict(_), _) => Ok(default),
        (other, _) => Err(no_attribute(other, "get")),
    }
}

/// `value.get(component) if isinstance(value, dict) else None`
pub fn dict_get_or_none<'a>(value: &'a Value, component: &str) -> &'a Value {
    match value {
        Value::Dict(d) => d.get(component).unwrap_or(&NONE),
        _ => &NONE,
    }
}

/// `values.at_path`
pub fn at_path<'a>(value: &'a Value, path: &Value) -> R<&'a Value> {
    let Value::Str(path) = path else {
        return Err(no_attribute(path, "split"));
    };
    let mut found = value;
    for part in path.split('.') {
        found = dict_get_or_none(found, part);
    }
    Ok(found)
}

/// `value[n:]` followed by a str method: anything but a str raises.
pub fn slice_from(value: &Value, n: usize) -> R<String> {
    match value {
        Value::Str(s) => Ok(s.chars().skip(n).collect()),
        other => Err(raises(
            "TypeError",
            format!("cannot slice and split '{}'", type_name(other)),
        )),
    }
}

pub fn truthy(v: &Value) -> bool {
    match v {
        Value::None => false,
        Value::Bool(b) => *b,
        Value::Int(i) => *i != 0,
        Value::Float(f) => *f != 0.0,
        Value::Str(s) => !s.is_empty(),
        Value::List(items) => !items.is_empty(),
        Value::Dict(d) => !d.0.is_empty(),
    }
}

/// `value is True`
pub fn is_true(v: &Value) -> bool {
    matches!(v, Value::Bool(true))
}

pub fn is_dict(v: &Value) -> bool {
    matches!(v, Value::Dict(_))
}

/// `v == "literal"`
pub fn eq_str(v: &Value, s: &str) -> bool {
    matches!(v, Value::Str(x) if x == s)
}

#[derive(Clone, Copy)]
enum Num {
    I(i64),
    F(f64),
}

fn num(v: &Value) -> Option<Num> {
    match v {
        Value::Bool(b) => Some(Num::I(*b as i64)),
        Value::Int(i) => Some(Num::I(*i)),
        Value::Float(f) => Some(Num::F(*f)),
        _ => None,
    }
}

/// Exact int-float ordering, as CPython's float_richcompare.
fn int_float_cmp(i: i64, f: f64) -> Option<Ordering> {
    if f.is_nan() {
        return None;
    }
    if f >= TWO63 {
        return Some(Ordering::Less);
    }
    if f < -TWO63 {
        return Some(Ordering::Greater);
    }
    let t = f.trunc();
    match i.cmp(&(t as i64)) {
        Ordering::Equal => {
            let frac = f - t;
            Some(if frac > 0.0 {
                Ordering::Less
            } else if frac < 0.0 {
                Ordering::Greater
            } else {
                Ordering::Equal
            })
        }
        other => Some(other),
    }
}

fn num_cmp(a: Num, b: Num) -> Option<Ordering> {
    match (a, b) {
        (Num::I(x), Num::I(y)) => Some(x.cmp(&y)),
        (Num::F(x), Num::F(y)) => x.partial_cmp(&y),
        (Num::I(x), Num::F(y)) => int_float_cmp(x, y),
        (Num::F(x), Num::I(y)) => int_float_cmp(y, x).map(Ordering::reverse),
    }
}

/// The `==` operator.
pub fn eq(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::None, Value::None) => true,
        (Value::Str(x), Value::Str(y)) => x == y,
        (Value::List(x), Value::List(y)) => {
            x.len() == y.len() && x.iter().zip(y).all(|(p, q)| eq_bool(p, q))
        }
        (Value::Dict(x), Value::Dict(y)) => {
            x.0.len() == y.0.len()
                && x.0
                    .iter()
                    .all(|(k, p)| y.get(k).is_some_and(|q| eq_bool(p, q)))
        }
        _ => match (num(a), num(b)) {
            (Some(p), Some(q)) => num_cmp(p, q) == Some(Ordering::Equal),
            _ => false,
        },
    }
}

/// `PyObject_RichCompareBool(a, b, Py_EQ)`: identity first, so the shared NaN equals itself.
pub fn eq_bool(a: &Value, b: &Value) -> bool {
    matches!((a, b), (Value::Float(x), Value::Float(y)) if x.is_nan() && y.is_nan()) || eq(a, b)
}

/// The `!=` operator.
pub fn ne(a: &Value, b: &Value) -> bool {
    !eq(a, b)
}

#[derive(Clone, Copy)]
pub enum Op {
    Lt,
    Le,
    Gt,
    Ge,
}

/// `<`, `<=`, `>`, `>=`: numbers (bool included), str by code point, list lexicographically;
/// any other pairing raises TypeError.
pub fn compare(a: &Value, op: Op, b: &Value) -> R<bool> {
    let ord = match (a, b) {
        (Value::Str(x), Value::Str(y)) => Some(x.as_str().cmp(y.as_str())),
        (Value::List(x), Value::List(y)) => match x.iter().zip(y).position(|(p, q)| !eq_bool(p, q))
        {
            Some(i) => return compare(&x[i], op, &y[i]),
            None => Some(x.len().cmp(&y.len())),
        },
        _ => match (num(a), num(b)) {
            (Some(p), Some(q)) => num_cmp(p, q),
            _ => {
                return Err(raises(
                    "TypeError",
                    format!(
                        "comparison not supported between '{}' and '{}'",
                        type_name(a),
                        type_name(b)
                    ),
                ))
            }
        },
    };
    Ok(match (ord, op) {
        (None, _) => false,
        (Some(o), Op::Lt) => o == Ordering::Less,
        (Some(o), Op::Le) => o != Ordering::Greater,
        (Some(o), Op::Gt) => o == Ordering::Greater,
        (Some(o), Op::Ge) => o != Ordering::Less,
    })
}

/// A hashable value under Python's hash and equality: 1, 1.0 and True are one key.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Key {
    None,
    Int(i64),
    Float(u64),
    NaN,
    Str(String),
}

pub fn key(v: &Value) -> R<Key> {
    Ok(match v {
        Value::None => Key::None,
        Value::Bool(b) => Key::Int(*b as i64),
        Value::Int(i) => Key::Int(*i),
        Value::Float(f) if f.is_nan() => Key::NaN,
        Value::Float(f) if f.fract() == 0.0 && *f >= -TWO63 && *f < TWO63 => Key::Int(*f as i64),
        Value::Float(f) => Key::Float(f.to_bits()),
        Value::Str(s) => Key::Str(s.clone()),
        Value::List(_) | Value::Dict(_) => return Err(unhashable(v)),
    })
}

/// Iteration: list items, dict keys, str characters; anything else raises TypeError.
pub fn iterate(v: &Value) -> R<Vec<Value>> {
    match v {
        Value::List(items) => Ok(items.clone()),
        Value::Dict(d) => Ok(d.0.iter().map(|(k, _)| Value::Str(k.clone())).collect()),
        Value::Str(s) => Ok(s.chars().map(|c| Value::Str(c.to_string())).collect()),
        other => Err(raises(
            "TypeError",
            format!("'{}' object is not iterable", type_name(other)),
        )),
    }
}

/// `set(v)`
pub fn key_set(v: &Value) -> R<HashSet<Key>> {
    iterate(v)?.iter().map(key).collect()
}

/// `item in container`
pub fn contains(container: &Value, probe: &Value) -> R<bool> {
    match container {
        Value::Dict(d) => match probe {
            Value::Str(s) => Ok(d.get(s).is_some()),
            Value::List(_) | Value::Dict(_) => Err(unhashable(probe)),
            _ => Ok(false),
        },
        Value::List(items) => Ok(items.iter().any(|x| eq_bool(x, probe))),
        Value::Str(s) => match probe {
            Value::Str(t) => Ok(s.contains(t.as_str())),
            other => Err(raises(
                "TypeError",
                format!(
                    "'in <string>' requires string as left operand, not {}",
                    type_name(other)
                ),
            )),
        },
        other => Err(raises(
            "TypeError",
            format!("argument of type '{}' is not iterable", type_name(other)),
        )),
    }
}

/// `prefix + v`
pub fn concat(prefix: &str, v: &Value) -> R<String> {
    match v {
        Value::Str(s) => Ok(format!("{prefix}{s}")),
        other => Err(raises(
            "TypeError",
            format!(
                "can only concatenate str (not \"{}\") to str",
                type_name(other)
            ),
        )),
    }
}

/// `clock.as_seconds`. An int is microseconds, divided with Python's correctly rounded
/// true division (computed exactly through a decimal string). `float(str)` is not ported.
pub fn as_seconds(v: &Value) -> R<f64> {
    match v {
        Value::Int(i) => {
            let a = i.unsigned_abs();
            let text = format!(
                "{}{}.{:06}",
                if *i < 0 { "-" } else { "" },
                a / 1_000_000,
                a % 1_000_000
            );
            Ok(text.parse::<f64>().unwrap_or(f64::NAN))
        }
        Value::Float(f) => Ok(*f),
        Value::Bool(b) => Ok(if *b { 1.0 } else { 0.0 }),
        Value::Str(_) => Err(unsupported(
            "as_seconds of a str (Python float() string parsing)",
        )),
        other => Err(raises(
            "TypeError",
            format!(
                "float() argument must be a string or a real number, not '{}'",
                type_name(other)
            ),
        )),
    }
}

/// `acc + v` for a float `acc`.
pub fn add_float(acc: f64, v: &Value) -> R<f64> {
    match num(v) {
        Some(Num::I(i)) => Ok(acc + i as f64),
        Some(Num::F(f)) => Ok(acc + f),
        None => Err(raises(
            "TypeError",
            format!(
                "unsupported operand type(s) for +: 'float' and '{}'",
                type_name(v)
            ),
        )),
    }
}

/// `round(x, ndigits)` for a float: correctly rounded, ties to even; NaN and inf unchanged.
pub fn round_float(x: f64, ndigits: usize) -> f64 {
    if !x.is_finite() {
        return x;
    }
    format!("{:.*}", ndigits, x).parse::<f64>().unwrap_or(x)
}

/// `round(v, ndigits)` for the result of `py_sum`: an int is returned unchanged.
pub fn round_value(v: Value, ndigits: usize) -> Value {
    match v {
        Value::Float(f) => Value::Float(round_float(f, ndigits)),
        other => other,
    }
}

/// Builtin `sum(values)` with start 0. CPython keeps an int sum until the first float, then
/// a float sum. Python 3.12 changed float summation to Neumaier compensation; when that and
/// the 3.11 sum disagree, or ints follow two or more float-phase additions, the result
/// depends on the interpreter and this returns Unsupported.
pub fn py_sum(values: &[Value]) -> R<Value> {
    let mut acc: i64 = 0;
    let mut rest = values.iter();
    let start: f64;
    loop {
        let Some(v) = rest.next() else {
            return Ok(Value::Int(acc));
        };
        match num(v) {
            Some(Num::I(i)) => {
                acc = acc
                    .checked_add(i)
                    .ok_or_else(|| unsupported("sum() beyond the signed 64-bit range"))?;
            }
            Some(Num::F(f)) => {
                start = acc as f64 + f;
                break;
            }
            None => {
                return Err(raises(
                    "TypeError",
                    format!(
                        "unsupported operand type(s) for +: 'int' and '{}'",
                        type_name(v)
                    ),
                ))
            }
        }
    }
    let tail: Vec<&Value> = rest.collect();
    let mut naive = start;
    for v in &tail {
        naive = add_float(naive, v)?;
    }
    if tail.len() <= 1 {
        return Ok(Value::Float(naive));
    }
    let mut f = start;
    let mut c = 0.0f64;
    for v in &tail {
        let Value::Float(x) = v else {
            return Err(unsupported(
                "sum() with ints after floats (interpreter dependent)",
            ));
        };
        let t = f + x;
        if f.abs() >= x.abs() {
            c += (f - t) + x;
        } else {
            c += (x - t) + f;
        }
        f = t;
    }
    if c != 0.0 && c.is_finite() {
        f += c;
    }
    if f.to_bits() == naive.to_bits() || (f.is_nan() && naive.is_nan()) {
        Ok(Value::Float(naive))
    } else {
        Err(unsupported(
            "sum() of floats where Python 3.11 and 3.12+ differ",
        ))
    }
}

/// `str.isspace` for `str.strip()`: Unicode White_Space plus U+001C..U+001F.
pub fn py_isspace(c: char) -> bool {
    c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)
}

/// `len(s.strip())`
pub fn strip_len(s: &str) -> usize {
    s.trim_matches(py_isspace).chars().count()
}
