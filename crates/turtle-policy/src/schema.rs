//! Embedded JSON Schema. Validation does not retrieve network resources.

use serde_json::Value;

use crate::error::PolicyError;

pub const SCHEMA_JSON: &str = include_str!("../../../schemas/turtle-policy-v0alpha1.schema.json");

/// Checks required and unknown keys at the top level and in `spec`.
///
/// # Panics
///
/// Never in practice: the embedded schema is a fixed, valid JSON file.
pub fn validate_instance(instance: &Value) -> Result<(), PolicyError> {
    let schema: Value = serde_json::from_str(SCHEMA_JSON)
        .expect("embedded turtle-policy schema must be valid JSON");
    check_object(instance, &schema)?;
    let spec_schema = schema
        .pointer("/properties/spec")
        .ok_or_else(|| PolicyError::schema("embedded schema missing spec"))?;
    let spec = instance
        .get("spec")
        .ok_or_else(|| PolicyError::schema("missing spec"))?;
    check_object(spec, spec_schema)
}

/// Checks one object level: required keys first, then unknown keys.
fn check_object(instance: &Value, schema: &Value) -> Result<(), PolicyError> {
    let obj = instance
        .as_object()
        .ok_or_else(|| PolicyError::schema("expected object"))?;
    let required = schema["required"].as_array().into_iter().flatten();
    if let Some(name) = required
        .filter_map(Value::as_str)
        .find(|n| !obj.contains_key(*n))
    {
        return Err(PolicyError::schema(format!(
            "missing required field `{name}`"
        )));
    }
    let known = schema["properties"].as_object();
    match obj
        .keys()
        .find(|key| known.is_some_and(|props| !props.contains_key(*key)))
    {
        Some(key) => Err(PolicyError::schema(format!("unknown field `{key}`"))),
        None => Ok(()),
    }
}
