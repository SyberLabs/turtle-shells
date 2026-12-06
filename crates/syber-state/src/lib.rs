//! Pure fold of hash-chained state events.

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

pub const API_VERSION: &str = "state.syberlabs.space/v0alpha1";

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StateEvent {
    #[serde(rename = "apiVersion")]
    pub api_version: String,
    pub rev: u64,
    pub prev_hash: String,
    pub kind: String,
    pub payload: Map<String, Value>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StateSnapshot {
    #[serde(rename = "apiVersion")]
    pub api_version: String,
    pub rev: u64,
    pub head_hash: String,
    pub state: Map<String, Value>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StateError {
    #[serde(rename = "apiVersion")]
    pub api_version: String,
    pub code: String,
    pub message: String,
}

impl StateError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            api_version: API_VERSION.to_string(),
            code: code.into(),
            message: message.into(),
        }
    }
}

pub fn genesis() -> StateSnapshot {
    StateSnapshot {
        api_version: API_VERSION.to_string(),
        rev: 0,
        head_hash: "0".repeat(64),
        state: Map::new(),
    }
}

pub fn fold(snapshot: &StateSnapshot, event: &StateEvent) -> Result<StateSnapshot, StateError> {
    if snapshot.api_version != API_VERSION || event.api_version != API_VERSION {
        return Err(StateError::new(
            "api_version",
            format!("apiVersion must be {API_VERSION}"),
        ));
    }
    require_hash(&snapshot.head_hash, "head_hash")?;
    require_hash(&event.prev_hash, "prev_hash")?;
    let expected_rev = snapshot
        .rev
        .checked_add(1)
        .ok_or_else(|| StateError::new("rev", "rev overflow"))?;
    if event.rev != expected_rev {
        return Err(StateError::new(
            "rev",
            format!("rev must be {expected_rev}, got {}", event.rev),
        ));
    }
    if event.prev_hash != snapshot.head_hash {
        return Err(StateError::new(
            "prev_hash",
            "prev_hash does not match head_hash",
        ));
    }
    let state = apply(&snapshot.state, event)?;
    let head_hash = chain_hash(&event.prev_hash, event)?;
    Ok(StateSnapshot {
        api_version: API_VERSION.to_string(),
        rev: event.rev,
        head_hash,
        state,
    })
}

/// Fold NDJSON events from [`genesis`]. A trailing newline is ignored.
pub fn fold_ndjson(input: &str) -> Result<StateSnapshot, StateError> {
    let mut snapshot = genesis();
    if input.is_empty() {
        return Ok(snapshot);
    }
    let mut lines: Vec<&str> = input.split('\n').collect();
    if input.ends_with('\n') {
        lines.pop();
    }
    for line in lines {
        if line.is_empty() {
            return Err(StateError::new("message", "empty line"));
        }
        let event: StateEvent = serde_json::from_str(line)
            .map_err(|err| StateError::new("message", err.to_string()))?;
        snapshot = fold(&snapshot, &event)?;
    }
    Ok(snapshot)
}

fn require_hash(value: &str, field: &str) -> Result<(), StateError> {
    let ok = value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
    if ok {
        Ok(())
    } else {
        Err(StateError::new(
            "hash",
            format!("{field} must be 64 lowercase hex characters"),
        ))
    }
}

fn apply(state: &Map<String, Value>, event: &StateEvent) -> Result<Map<String, Value>, StateError> {
    match event.kind.as_str() {
        "set" => {
            exact_fields(&event.payload, &["key", "value"])?;
            let key = string_field(&event.payload, "key")?;
            let value = event
                .payload
                .get("value")
                .cloned()
                .ok_or_else(|| StateError::new("payload", "missing value"))?;
            let mut next = state.clone();
            next.insert(key.to_string(), value);
            Ok(next)
        }
        "delete" => {
            exact_fields(&event.payload, &["key"])?;
            let key = string_field(&event.payload, "key")?;
            let mut next = state.clone();
            next.remove(key);
            Ok(next)
        }
        _ => Err(StateError::new(
            "kind",
            format!("unknown kind `{}`", event.kind),
        )),
    }
}

fn exact_fields(payload: &Map<String, Value>, allowed: &[&str]) -> Result<(), StateError> {
    for key in payload.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(StateError::new(
                "payload",
                format!("unknown payload field `{key}`"),
            ));
        }
    }
    for key in allowed {
        if !payload.contains_key(*key) {
            return Err(StateError::new(
                "payload",
                format!("missing payload field `{key}`"),
            ));
        }
    }
    Ok(())
}

fn string_field<'a>(payload: &'a Map<String, Value>, name: &str) -> Result<&'a str, StateError> {
    match payload.get(name) {
        Some(Value::String(value)) => Ok(value.as_str()),
        Some(_) => Err(StateError::new(
            "payload",
            format!("{name} must be a string"),
        )),
        None => Err(StateError::new("payload", format!("missing {name}"))),
    }
}

// head_hash = sha256(prev_hash || compact JSON). Object keys are sorted.
fn chain_hash(prev_hash: &str, event: &StateEvent) -> Result<String, StateError> {
    let value =
        serde_json::to_value(event).map_err(|err| StateError::new("message", err.to_string()))?;
    let canonical =
        serde_json::to_string(&value).map_err(|err| StateError::new("message", err.to_string()))?;
    let mut hasher = Sha256::new();
    hasher.update(prev_hash.as_bytes());
    hasher.update(canonical.as_bytes());
    Ok(hex::encode(hasher.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};
    use sha2::{Digest, Sha256};

    fn set_event(rev: u64, prev_hash: &str, key: &str, value: Value) -> StateEvent {
        let payload = json!({"key": key, "value": value});
        StateEvent {
            api_version: API_VERSION.to_string(),
            rev,
            prev_hash: prev_hash.to_string(),
            kind: "set".to_string(),
            payload: payload.as_object().unwrap().clone(),
        }
    }

    #[test]
    fn fold_set_then_delete() {
        let snapshot = genesis();
        let set = set_event(1, &snapshot.head_hash, "a", json!(1));
        let after_set = fold(&snapshot, &set).unwrap();
        assert_eq!(after_set.api_version, API_VERSION);
        assert_eq!(after_set.rev, 1);
        assert_eq!(after_set.state.get("a"), Some(&json!(1)));
        assert_ne!(after_set.head_hash, snapshot.head_hash);

        let delete = StateEvent {
            api_version: API_VERSION.to_string(),
            rev: 2,
            prev_hash: after_set.head_hash.clone(),
            kind: "delete".to_string(),
            payload: json!({"key": "a"}).as_object().unwrap().clone(),
        };
        let after_delete = fold(&after_set, &delete).unwrap();
        assert_eq!(after_delete.rev, 2);
        assert!(after_delete.state.is_empty());
    }

    #[test]
    fn rev_gap_is_rejected() {
        let snapshot = genesis();
        let event = set_event(2, &snapshot.head_hash, "a", json!(1));
        let err = fold(&snapshot, &event).unwrap_err();
        assert_eq!(err.code, "rev");
        assert_eq!(err.api_version, API_VERSION);
    }

    #[test]
    fn malformed_hash_is_rejected() {
        let mut snapshot = genesis();
        snapshot.head_hash.clear();
        let event = set_event(1, "", "a", json!(1));
        let err = fold(&snapshot, &event).unwrap_err();
        assert_eq!(err.code, "hash");
        assert_eq!(err.api_version, API_VERSION);

        let snapshot = genesis();
        let event = set_event(1, &"A".repeat(64), "a", json!(1));
        let err = fold(&snapshot, &event).unwrap_err();
        assert_eq!(err.code, "hash");
    }

    #[test]
    fn wrong_prev_hash_is_rejected() {
        let snapshot = genesis();
        let event = set_event(1, &"a".repeat(64), "a", json!(1));
        let err = fold(&snapshot, &event).unwrap_err();
        assert_eq!(err.code, "prev_hash");
    }

    #[test]
    fn wrong_api_version_is_rejected() {
        let snapshot = genesis();
        let mut event = set_event(1, &snapshot.head_hash, "a", json!(1));
        event.api_version = "other.example/v1".to_string();
        let err = fold(&snapshot, &event).unwrap_err();
        assert_eq!(err.code, "api_version");
        assert_eq!(err.api_version, API_VERSION);

        let mut bad_snapshot = genesis();
        bad_snapshot.api_version = "other.example/v1".to_string();
        let event = set_event(1, &bad_snapshot.head_hash, "a", json!(1));
        let err = fold(&bad_snapshot, &event).unwrap_err();
        assert_eq!(err.code, "api_version");
    }

    #[test]
    fn unknown_payload_field_is_rejected() {
        let snapshot = genesis();
        let mut event = set_event(1, &snapshot.head_hash, "a", json!(1));
        event.payload.insert("extra".to_string(), json!(true));
        let err = fold(&snapshot, &event).unwrap_err();
        assert_eq!(err.code, "payload");
    }

    #[test]
    fn unknown_kind_is_rejected() {
        let snapshot = genesis();
        let mut event = set_event(1, &snapshot.head_hash, "a", json!(1));
        event.kind = "rename".to_string();
        let err = fold(&snapshot, &event).unwrap_err();
        assert_eq!(err.code, "kind");
    }

    #[test]
    fn same_events_yield_the_same_head_hash() {
        let snapshot = genesis();
        let event = set_event(1, &snapshot.head_hash, "a", json!(1));
        let first = fold(&snapshot, &event).unwrap();
        let second = fold(&snapshot, &event).unwrap();
        assert_eq!(first.head_hash, second.head_hash);

        let canonical = format!(
            r#"{{"apiVersion":"{API_VERSION}","kind":"set","payload":{{"key":"a","value":1}},"prev_hash":"{}","rev":1}}"#,
            event.prev_hash
        );
        let mut hasher = Sha256::new();
        hasher.update(event.prev_hash.as_bytes());
        hasher.update(canonical.as_bytes());
        assert_eq!(first.head_hash, hex::encode(hasher.finalize()));
    }

    #[test]
    fn schema_examples_round_trip() {
        let schema: Value = serde_json::from_str(include_str!("../schema/state-v0alpha1.json"))
            .expect("schema json");
        let defs = schema
            .get("$defs")
            .and_then(|value| value.as_object())
            .expect("schema defs");
        assert_eq!(defs.len(), 3);
        for (name, def) in defs {
            let examples = def
                .get("examples")
                .and_then(|value| value.as_array())
                .unwrap_or_else(|| panic!("{name} missing examples"));
            assert!(!examples.is_empty(), "{name} has no examples");
            for example in examples {
                let rendered = match name.as_str() {
                    "StateEvent" => {
                        let parsed: StateEvent = serde_json::from_value(example.clone())
                            .unwrap_or_else(|err| panic!("{name}: {err}"));
                        serde_json::to_value(parsed).unwrap()
                    }
                    "StateSnapshot" => {
                        let parsed: StateSnapshot = serde_json::from_value(example.clone())
                            .unwrap_or_else(|err| panic!("{name}: {err}"));
                        serde_json::to_value(parsed).unwrap()
                    }
                    "StateError" => {
                        let parsed: StateError = serde_json::from_value(example.clone())
                            .unwrap_or_else(|err| panic!("{name}: {err}"));
                        serde_json::to_value(parsed).unwrap()
                    }
                    other => panic!("unknown schema def {other}"),
                };
                assert_eq!(&rendered, example, "{name} round-trip");
            }
        }
    }
}
