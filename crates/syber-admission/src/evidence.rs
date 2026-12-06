//! Port of `syberlabs/evidence.py`: `verified_reconciliation`.

use crate::py::{eq_str, get_or, is_dict, is_true, item, truthy, NONE};
use crate::value::Value;
use crate::R;

/// Note that `event["body"]` is read first, for every event kind.
pub fn verified_reconciliation(event: &Value) -> R<bool> {
    let body = item(event, "body")?;
    if !eq_str(item(event, "kind")?, "reconciled") || !is_true(get_or(body, "success", &NONE)?) {
        return Ok(false);
    }
    let proof = get_or(body, "proof", &NONE)?;
    if !is_dict(proof) {
        return Ok(false);
    }
    Ok(is_true(get_or(proof, "verified", &NONE)?)
        && truthy(get_or(proof, "external_id", &NONE)?)
        && truthy(get_or(proof, "response_digest", &NONE)?))
}
