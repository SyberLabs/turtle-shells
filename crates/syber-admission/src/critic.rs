//! Port of the parts of `syberlabs/critic.py` that admission calls.

use crate::py::{eq, eq_str, get_or, is_dict, is_true, item, NONE};
use crate::value::Value;
use crate::R;

pub const KEY: &str = "critic";
pub const HOST: &str = "syberlabs.host";

pub fn is_critic(name: &Value) -> bool {
    matches!(name, Value::Str(s) if s == "critic" || s.starts_with("critic."))
}

pub fn critic_checks(names: &[Value]) -> Vec<String> {
    names
        .iter()
        .filter_map(|name| match name {
            Value::Str(s) if is_critic(name) => Some(s.clone()),
            _ => None,
        })
        .collect()
}

pub fn observation<'a>(
    history: &'a [Value],
    candidate_id: &Value,
    check: &str,
    output_digest: &Value,
) -> R<Option<&'a Value>> {
    let source = format!("check:{check}");
    for event in history.iter().rev() {
        if !eq_str(get_or(event, "kind", &NONE)?, "observed") {
            continue;
        }
        let body = item(event, "body")?;
        let found = get_or(body, "value", &NONE)?;
        if eq_str(get_or(body, "key", &NONE)?, KEY)
            && is_true(get_or(body, "verified", &NONE)?)
            && eq_str(get_or(body, "actor", &NONE)?, HOST)
            && eq_str(get_or(body, "source", &NONE)?, &source)
            && eq(get_or(body, "version", &NONE)?, output_digest)
            && is_dict(found)
            && eq(get_or(found, "candidate", &NONE)?, candidate_id)
            && eq_str(get_or(found, "check", &NONE)?, check)
            && is_dict(get_or(found, "counts", &NONE)?)
            && is_dict(get_or(found, "reviewer", &NONE)?)
        {
            return Ok(Some(found));
        }
    }
    Ok(None)
}
