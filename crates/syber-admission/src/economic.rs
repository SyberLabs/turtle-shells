//! Port of the parts of `syberlabs/economic.py` that admission calls: `units`, `denial`,
//! and `dollars` (used by `evolution.spend_total`).

use crate::admission::Reservation;
use crate::py::*;
use crate::value::Value;
use crate::{unsupported, R};
use std::collections::HashSet;

pub const MAX_UNITS: u64 = (1u64 << 63) - 1;
pub const DOLLAR_PLACES: usize = 6;

const INTENT: [&str; 7] = [
    "operation",
    "amount_units",
    "asset",
    "counterparty",
    "purpose",
    "evidence",
    "expires_at",
];

/// Only canonical positive integer strings fit for exact accounting.
pub fn units(value: &Value) -> Option<u64> {
    let Value::Str(s) = value else { return None };
    if s.chars().count() > 19 {
        return None;
    }
    let bytes = s.as_bytes();
    if bytes.is_empty()
        || !(b'1'..=b'9').contains(&bytes[0])
        || !bytes.iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    let number: u64 = s.parse().ok()?;
    (number <= MAX_UNITS).then_some(number)
}

/// `round(sum(values), DOLLAR_PLACES)`
pub fn dollars(values: &[Value]) -> R<Value> {
    Ok(round_value(py_sum(values)?, DOLLAR_PLACES))
}

/// `economic.denial`. `budget_reserved` carries what the caller's callable returned for each
/// `(budget_id, asset)` it precomputed; a pair it did not precompute is Unsupported.
pub fn denial(
    config: &Value,
    policy_action: &Value,
    local: &Value,
    history: &[Value],
    args: &Value,
    now: &Value,
    budget_reserved: Option<&[Reservation]>,
) -> R<Option<String>> {
    let reason = |r: &str| -> R<Option<String>> { Ok(Some(r.to_string())) };
    let now = as_seconds(now)?;
    let economic = get_or(policy_action, "economic", &NONE)?;
    if !is_dict(economic) {
        return reason("economic_policy_missing");
    }
    let intent: HashSet<Key> = INTENT.iter().map(|k| Key::Str(k.to_string())).collect();
    if key_set(args)? != intent {
        return reason("economic_intent_invalid");
    }
    let binding = get_or(
        get_or(local, "arguments", &EMPTY_DICT)?,
        "amount_units",
        &EMPTY_STR,
    )?;
    let mut required_keys: HashSet<Key> = HashSet::new();
    for r in iterate(get_or(local, "required_facts", &EMPTY_LIST)?)? {
        if let Value::Dict(d) = &r {
            if truthy(d.get("verified").unwrap_or(&NONE)) {
                required_keys.insert(key(d.get("key").unwrap_or(&NONE))?);
            }
        }
    }
    let bound = match binding {
        Value::Str(s) => match s.strip_prefix("fact:") {
            Some(rest) => {
                required_keys.contains(&Key::Str(rest.split('.').next().unwrap_or("").to_string()))
            }
            None => false,
        },
        _ => false,
    };
    if !bound {
        return reason("economic_amount_unbound");
    }
    let Some(amount) = units(get_or(args, "amount_units", &NONE)?) else {
        return reason("economic_intent_invalid");
    };
    let operation = get_or(args, "operation", &NONE)?;
    if !eq_str(operation, "purchase_capability") && !eq_str(operation, "transfer") {
        return reason("economic_intent_invalid");
    }
    if ne(
        item(args, "operation")?,
        get_or(config, "operation", &NONE)?,
    ) {
        return reason("economic_operation_denied");
    }
    for name in ["asset", "rail"] {
        if ne(get_or(economic, name, &NONE)?, get_or(config, name, &NONE)?) {
            return reason("economic_policy_mismatch");
        }
    }
    let allowed = get_or(economic, "counterparties", &NONE)?;
    if !matches!(allowed, Value::List(_))
        || ne(
            get_or(args, "asset", &NONE)?,
            get_or(config, "asset", &NONE)?,
        )
        || ne(
            get_or(args, "counterparty", &NONE)?,
            get_or(config, "counterparty", &NONE)?,
        )
        || !contains(allowed, get_or(config, "counterparty", &NONE)?)?
    {
        return reason("economic_destination_denied");
    }
    let purpose_ok = match get_or(args, "purpose", &NONE)? {
        Value::Str(s) => (1..=500).contains(&strip_len(s)),
        _ => false,
    };
    if !purpose_ok {
        return reason("economic_purpose_required");
    }
    let expiry = get_or(args, "expires_at", &NONE)?;
    let fresh = match expiry {
        Value::Int(_) | Value::Float(_) => {
            compare(&Value::Float(now), Op::Lt, expiry)?
                && compare(expiry, Op::Le, &Value::Float(now + 3600.0))?
        }
        _ => false,
    };
    if !fresh {
        return reason("economic_expired");
    }
    let required = get_or(local, "required_facts", &EMPTY_LIST)?;
    if !truthy(required) {
        return reason("economic_verified_evidence_required");
    }
    for r in iterate(required)? {
        if !truthy(get_or(&r, "verified", &NONE)?) {
            return reason("economic_verified_evidence_required");
        }
    }
    let mut expected: Vec<&Value> = Vec::new();
    for requirement in iterate(required)? {
        let mut fact = None;
        for event in history.iter().rev() {
            if eq_str(item(event, "kind")?, "observed")
                && eq(
                    item(item(event, "body")?, "key")?,
                    item(&requirement, "key")?,
                )
            {
                fact = Some(event);
                break;
            }
        }
        let Some(fact) = fact else {
            return reason("economic_evidence_mismatch");
        };
        if !truthy(get_or(item(fact, "body")?, "verified", &NONE)?) {
            return reason("economic_evidence_mismatch");
        }
        expected.push(item(fact, "hash")?);
    }
    let Value::List(evidence) = get_or(args, "evidence", &NONE)? else {
        return reason("economic_evidence_mismatch");
    };
    let distinct: HashSet<Key> = expected.iter().map(|h| key(h)).collect::<R<_>>()?;
    if distinct.len() != expected.len()
        || evidence.len() != expected.len()
        || !evidence.iter().zip(&expected).all(|(a, b)| eq_bool(a, b))
    {
        return reason("economic_evidence_mismatch");
    }
    let budget_id = get_or(economic, "budget_id", &NONE)?;
    let cap = units(get_or(economic, "budget_units", &NONE)?);
    let mut limits = vec![units(get_or(economic, "max_amount_units", &NONE)?)];
    if contains(local, &Value::Str("max_amount_units".into()))? {
        limits.push(units(item(local, "max_amount_units")?));
    }
    let budget_ok = matches!(budget_id, Value::Str(s) if !s.is_empty());
    let (Some(cap), true, false) = (cap, budget_ok, limits.contains(&None)) else {
        return reason("economic_policy_invalid");
    };
    let limit = limits.iter().flatten().copied().min().unwrap_or(0);
    if amount > limit {
        return reason("economic_limit_exceeded");
    }
    let reserved = match budget_reserved {
        None => Value::Int(0),
        Some(entries) => {
            let asset = item(config, "asset")?;
            match entries
                .iter()
                .find(|e| eq_bool(&e.budget_id, budget_id) && eq_bool(&e.asset, asset))
            {
                Some(entry) => entry.amount.clone(),
                None => {
                    return Err(unsupported(
                        "budget_reserved has no entry for this (budget_id, asset)",
                    ))
                }
            }
        }
    };
    match reserved {
        Value::Int(r) if (r as i128) > (cap as i128) - (amount as i128) => {
            reason("economic_budget_exceeded")
        }
        Value::Int(_) => Ok(None),
        _ => reason("economic_policy_invalid"),
    }
}
