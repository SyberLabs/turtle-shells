//! The admission.syberlabs.space/v0alpha1 messages: decode one request line, encode one response.
//!
//! Request: { apiVersion, kind: "AdmissionRequest", contract, policy, history, proposal, now,
//! installed_actions, action_configs?, budget_reserved? }. Checks run in this order: the line
//! parses (malformed), it is an object (malformed), apiVersion matches (version_mismatch), no
//! unknown top-level field (unknown_field), kind and required fields are present (malformed).

use crate::admission::{admit, AdmissionContext, Decision, Reservation};
use crate::py::{key, Key};
use crate::value::{canonical, parse, Dict, Value};
use crate::{unsupported, AdmissionError, API_VERSION, R};
use std::collections::HashSet;

const FIELDS: [&str; 10] = [
    "apiVersion",
    "kind",
    "contract",
    "policy",
    "history",
    "proposal",
    "now",
    "installed_actions",
    "action_configs",
    "budget_reserved",
];

fn malformed(message: impl Into<String>) -> AdmissionError {
    AdmissionError::Malformed(message.into())
}

fn required(top: &Dict, name: &str) -> R<Value> {
    top.get(name)
        .cloned()
        .ok_or_else(|| malformed(format!("{name} is required")))
}

/// One `budget_reserved` entry: exactly `budget_id`, `asset` and `amount`.
fn reservation(entry: &Value) -> R<Reservation> {
    let shape = "budget_reserved entries are objects with budget_id, asset and amount";
    let Value::Dict(fields) = entry else {
        return Err(malformed(shape));
    };
    let names: HashSet<&str> = fields.0.iter().map(|(name, _)| name.as_str()).collect();
    if names != HashSet::from(["budget_id", "asset", "amount"]) {
        return Err(malformed(shape));
    }
    let field = |name: &str| fields.get(name).cloned().ok_or_else(|| malformed(shape));
    Ok(Reservation {
        budget_id: field("budget_id")?,
        asset: field("asset")?,
        amount: field("amount")?,
    })
}

pub fn decode(line: &str) -> R<AdmissionContext> {
    let Value::Dict(top) = parse(line)? else {
        return Err(malformed("a request is a JSON object"));
    };
    match top.get("apiVersion") {
        Some(Value::Str(version)) if version == API_VERSION => {}
        Some(other) => {
            return Err(AdmissionError::VersionMismatch(format!(
                "apiVersion must be {API_VERSION}, got {}",
                canonical(other)
            )))
        }
        None => {
            return Err(AdmissionError::VersionMismatch(format!(
                "apiVersion {API_VERSION} is required"
            )))
        }
    }
    if let Some((name, _)) = top
        .0
        .iter()
        .find(|(name, _)| !FIELDS.contains(&name.as_str()))
    {
        return Err(AdmissionError::UnknownField(format!(
            "unknown field {name}"
        )));
    }
    if !matches!(top.get("kind"), Some(Value::Str(kind)) if kind == "AdmissionRequest") {
        return Err(malformed("kind must be AdmissionRequest"));
    }
    let history = match required(&top, "history")? {
        Value::List(events) => events,
        _ => return Err(unsupported("a history that is not a list")),
    };
    let installed_actions = match required(&top, "installed_actions")? {
        Value::List(items) => items
            .iter()
            .map(|value| {
                key(value).map_err(|_| malformed("installed_actions holds an unhashable value"))
            })
            .collect::<R<HashSet<Key>>>()?,
        _ => return Err(malformed("installed_actions must be an array")),
    };
    let budget_reserved = match top.get("budget_reserved") {
        None | Some(Value::None) => None,
        Some(Value::List(entries)) => Some(entries.iter().map(reservation).collect::<R<Vec<_>>>()?),
        Some(_) => return Err(malformed("budget_reserved must be null or an array")),
    };
    Ok(AdmissionContext {
        contract: required(&top, "contract")?,
        policy: required(&top, "policy")?,
        history,
        proposal: required(&top, "proposal")?,
        now: required(&top, "now")?,
        installed_actions,
        action_configs: top.get("action_configs").cloned().unwrap_or(Value::None),
        budget_reserved,
    })
}

pub fn encode_decision(decision: &Decision) -> String {
    serde_json::json!({
        "apiVersion": API_VERSION,
        "kind": "AdmissionDecision",
        "status": decision.status,
        "reason": decision.reason,
        "rule": decision.rule,
    })
    .to_string()
}

pub fn encode_error(error: &AdmissionError) -> String {
    serde_json::json!({
        "apiVersion": API_VERSION,
        "kind": "AdmissionError",
        "code": error.code(),
        "message": error.to_string(),
    })
    .to_string()
}

/// One request line in, one response line out (without the newline).
pub fn handle_line(line: &str) -> String {
    match decode(line).and_then(|ctx| admit(&ctx)) {
        Ok(decision) => encode_decision(&decision),
        Err(error) => encode_error(&error),
    }
}
