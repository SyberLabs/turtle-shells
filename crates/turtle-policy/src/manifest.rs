//! Strict manifest parse and compile.

use std::collections::BTreeSet;

use serde::Deserialize;
use serde_json::{Map, Value};

use crate::actions::is_registered_action;
use crate::constraints::{ApprovalObligation, ConstraintSet, ObligationSet};
use crate::error::PolicyError;
use crate::grant::{
    AuditSpec, ClauseEffect, DelegationPolicy, DisclosureEnvelope, FilesystemSpec, GrantClause,
    Lifetime, LimitSet, McpSpec, RuntimeSpec, TurtlePolicy,
};
use crate::ids::{
    ActionId, ClauseId, CredentialBindingId, PolicyName, RecipientId, ResourceId, TemplateId,
};
use crate::limits::{MAX_GRANT_CLAUSES, MAX_RESOURCE_IDS_PER_CLAUSE};
use crate::path::RelPath;
use crate::schema::validate_instance;
use crate::yaml::yaml_to_json;

const ALLOWED_MOUNT: &str = "/workspace/repo";
const ALLOWED_CWD: &str = "/workspace/repo";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct WireDoc {
    api_version: String,
    kind: String,
    metadata: WireMeta,
    spec: WireSpec,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireMeta {
    name: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct WireSpec {
    profile: String,
    runtime: RuntimeSpec,
    lifetime: WireLifetime,
    filesystem: WireFilesystem,
    network: WireNetwork,
    data: WireData,
    credentials: WireCredentials,
    grants: Vec<Value>,
    mcp: McpSpec,
    limits: LimitSet,
    delegation: WireDelegation,
    audit: AuditSpec,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct WireLifetime {
    max_seconds: u64,
    #[serde(default)]
    expires_at: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct WireFilesystem {
    snapshot_ref: String,
    mount_at: String,
    writable_subtrees: Vec<String>,
    #[serde(rename = "scratchMiB")]
    scratch_mib: u64,
    export_subtrees: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct WireNetwork {
    mode: String,
    raw_destinations: Vec<Value>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct WireData {
    readable_classes: Vec<String>,
    recipients: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireCredentials {
    bindings: Vec<String>,
    export: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct WireDelegation {
    max_depth: u8,
    max_live_children: u32,
    max_total_descendants: u32,
    allowed_templates: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireGrant {
    id: String,
    #[serde(default)]
    effect: Option<String>,
    #[serde(default)]
    action: Option<String>,
    #[serde(default)]
    actions: Option<Vec<String>>,
    #[serde(default)]
    resource: Option<String>,
    #[serde(default)]
    resources: Option<Vec<String>>,
    #[serde(default)]
    credential: Option<String>,
    recipients: Vec<String>,
    #[serde(default)]
    constraints: Map<String, Value>,
    #[serde(default)]
    obligations: Option<WireObligations>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireObligations {
    #[serde(default)]
    approval: Option<String>,
}

pub fn parse_manifest(bytes: &[u8]) -> Result<TurtlePolicy, PolicyError> {
    let json = yaml_to_json(bytes)?;
    validate_instance(&json)?;
    let wire: WireDoc =
        serde_json::from_value(json).map_err(|e| PolicyError::schema(e.to_string()))?;
    compile_wire(wire)
}

/// The first failed rule, in the order the rules are listed.
fn first_failure(rules: Vec<(bool, PolicyError)>) -> Result<(), PolicyError> {
    match rules.into_iter().find(|(failed, _)| *failed) {
        Some((_, err)) => Err(err),
        None => Ok(()),
    }
}

fn check_header(wire: &WireDoc) -> Result<PolicyName, PolicyError> {
    first_failure(vec![
        (
            wire.api_version != crate::API_VERSION,
            PolicyError::schema("unsupported apiVersion"),
        ),
        (
            wire.kind != "TurtlePolicy",
            PolicyError::schema("kind must be TurtlePolicy"),
        ),
        (
            wire.spec.profile != "strict-local-v1",
            PolicyError::unsupported("unsupported profile"),
        ),
    ])?;
    PolicyName::new(wire.metadata.name.clone())
}

fn check_spec(spec: &WireSpec) -> Result<(), PolicyError> {
    first_failure(vec![
        (
            spec.runtime.cwd != ALLOWED_CWD,
            PolicyError::schema(format!("cwd must be {ALLOWED_CWD} in P0")),
        ),
        (
            spec.filesystem.mount_at != ALLOWED_MOUNT,
            PolicyError::schema(format!("mountAt must be {ALLOWED_MOUNT} in P0")),
        ),
        (
            spec.network.mode != "broker-only",
            PolicyError::unsupported("network.mode must be broker-only"),
        ),
        (
            !spec.network.raw_destinations.is_empty(),
            PolicyError::unsupported("rawDestinations are not allowed"),
        ),
        (
            spec.credentials.export,
            PolicyError::unsupported("credential export is not allowed"),
        ),
        (
            !(1..=86_400).contains(&spec.lifetime.max_seconds),
            PolicyError::schema("maxSeconds out of range"),
        ),
        (
            spec.delegation.max_depth > crate::limits::MAX_DELEGATION_DEPTH,
            PolicyError::schema("delegation depth exceeds maximum of 4"),
        ),
        (
            spec.audit.payload_mode != "digest-and-metadata",
            PolicyError::unsupported("unsupported audit payloadMode"),
        ),
    ])
}

fn compile_wire(wire: WireDoc) -> Result<TurtlePolicy, PolicyError> {
    let name = check_header(&wire)?;
    let spec = wire.spec;
    check_spec(&spec)?;
    let filesystem = compile_filesystem(spec.filesystem)?;
    let disclosure = DisclosureEnvelope {
        recipients: id_set(spec.data.recipients, RecipientId::new)?,
        readable_classes: spec.data.readable_classes.into_iter().collect(),
    };
    let bindings = id_set(spec.credentials.bindings, CredentialBindingId::new)?;
    let clauses = compile_grants(spec.grants, &bindings, &disclosure.recipients)?;
    let lifetime = Lifetime {
        max_seconds: spec.lifetime.max_seconds,
        expires_at: parse_expires_at(spec.lifetime.expires_at.as_deref())?,
    };
    let delegation = DelegationPolicy {
        allowed_templates: id_set(spec.delegation.allowed_templates, TemplateId::new)?,
        max_depth: spec.delegation.max_depth,
        max_live_children: spec.delegation.max_live_children,
        max_total_descendants: spec.delegation.max_total_descendants,
    };
    let canonical = serde_json::json!({
        "apiVersion": crate::API_VERSION,
        "kind": "TurtlePolicy",
        "metadata": { "name": name.as_str() },
        "spec": {
            "profile": "strict-local-v1",
            "runtime": spec.runtime,
            "lifetime": lifetime,
            "filesystem": filesystem,
            "network": { "mode": "broker-only", "rawDestinations": [] },
            "data": disclosure,
            "credentials": { "bindings": bindings, "export": false },
            "grants": clauses,
            "mcp": spec.mcp,
            "limits": spec.limits,
            "delegation": delegation,
            "audit": spec.audit,
        }
    });
    Ok(TurtlePolicy {
        name: name.as_str().to_string(),
        canonical,
        clauses,
        limits: spec.limits,
        delegation,
        lifetime,
        disclosure,
        filesystem,
    })
}

fn compile_filesystem(wire: WireFilesystem) -> Result<FilesystemSpec, PolicyError> {
    let filesystem = FilesystemSpec {
        writable_subtrees: parse_paths(&wire.writable_subtrees)?,
        export_subtrees: parse_paths(&wire.export_subtrees)?,
        snapshot_ref: wire.snapshot_ref,
        mount_at: wire.mount_at,
        scratch_mib: wire.scratch_mib,
    };
    reject_overlaps(&filesystem.writable_subtrees)?;
    reject_overlaps(&filesystem.export_subtrees)?;
    Ok(filesystem)
}

fn id_set<T: Ord>(
    raw: Vec<String>,
    parse: impl Fn(String) -> Result<T, PolicyError>,
) -> Result<BTreeSet<T>, PolicyError> {
    raw.into_iter().map(parse).collect()
}

fn compile_grants(
    grants: Vec<Value>,
    bindings: &BTreeSet<CredentialBindingId>,
    envelope_recipients: &BTreeSet<RecipientId>,
) -> Result<Vec<GrantClause>, PolicyError> {
    if grants.len() > MAX_GRANT_CLAUSES {
        return Err(PolicyError::schema("too many grant clauses"));
    }
    let mut clauses: Vec<GrantClause> = Vec::new();
    for grant in grants {
        let clause = compile_grant(grant, bindings, envelope_recipients)?;
        if clauses.iter().any(|c| c.id == clause.id) {
            return Err(PolicyError::schema(format!(
                "duplicate grant id `{}`",
                clause.id
            )));
        }
        clauses.push(clause);
    }
    Ok(clauses)
}

fn compile_grant(
    value: Value,
    bindings: &BTreeSet<CredentialBindingId>,
    envelope_recipients: &BTreeSet<RecipientId>,
) -> Result<GrantClause, PolicyError> {
    let wire: WireGrant =
        serde_json::from_value(value).map_err(|e| PolicyError::schema(e.to_string()))?;
    let actions = exclusive_set(wire.action, wire.actions, "action")?;
    let resources = exclusive_set(wire.resource, wire.resources, "resource")?;
    if resources.len() > MAX_RESOURCE_IDS_PER_CLAUSE {
        return Err(PolicyError::schema("too many resource IDs in clause"));
    }
    let actions = id_set(actions, parse_action)?;
    let resources = id_set(resources, ResourceId::new)?;
    let recipients = id_set(wire.recipients, |raw| {
        let id = RecipientId::new(raw)?;
        if envelope_recipients.contains(&id) {
            return Ok(id);
        }
        Err(PolicyError::schema(format!(
            "recipient `{id}` is not in the disclosure envelope"
        )))
    })?;
    let credential = wire.credential.map(CredentialBindingId::new).transpose()?;
    if let Some(id) = credential.as_ref().filter(|id| !bindings.contains(id)) {
        return Err(PolicyError::schema(format!(
            "credential binding `{id}` is not declared"
        )));
    }
    let constraints = ConstraintSet::from_yaml_map(&wire.constraints)?;
    let mut obligations = ObligationSet::from_constraints(&constraints);
    if let Some(approval) = wire.obligations.and_then(|o| o.approval) {
        obligations.approval = ApprovalObligation::parse(&approval)?;
    }
    let effect = match wire.effect.as_deref() {
        None | Some("permit") => ClauseEffect::Permit,
        Some("deny") => ClauseEffect::Deny,
        Some(other) => return Err(PolicyError::schema(format!("unsupported effect `{other}`"))),
    };
    Ok(GrantClause {
        id: ClauseId::new(wire.id)?,
        effect,
        actions,
        resources,
        credential,
        recipients,
        constraints,
        obligations,
    })
}

fn parse_action(raw: String) -> Result<ActionId, PolicyError> {
    if !is_registered_action(&raw) {
        return Err(PolicyError::unknown_action(format!(
            "unknown action `{raw}`"
        )));
    }
    ActionId::new(raw)
}

fn exclusive_set(
    singular: Option<String>,
    plural: Option<Vec<String>>,
    field: &str,
) -> Result<Vec<String>, PolicyError> {
    match (singular, plural) {
        (Some(one), None) => Ok(vec![one]),
        (None, Some(many)) if many.is_empty() => {
            Err(PolicyError::schema(format!("{field}s must not be empty")))
        }
        (None, Some(many)) => Ok(many),
        (Some(_), Some(_)) => Err(PolicyError::schema(format!(
            "specify `{field}` or `{field}s`, not both"
        ))),
        (None, None) => Err(PolicyError::schema(format!("missing {field}"))),
    }
}

fn parse_paths(items: &[String]) -> Result<Vec<RelPath>, PolicyError> {
    if items.len() > crate::limits::MAX_PATH_ROOTS {
        return Err(PolicyError::schema("too many path roots"));
    }
    items.iter().map(|p| RelPath::parse(p)).collect()
}

fn reject_overlaps(paths: &[RelPath]) -> Result<(), PolicyError> {
    for (i, a) in paths.iter().enumerate() {
        if let Some(b) = paths[i + 1..].iter().find(|b| a.overlaps(b)) {
            return Err(PolicyError::schema(format!(
                "overlapping path roots `{a}` and `{b}`"
            )));
        }
    }
    Ok(())
}

fn parse_expires_at(raw: Option<&str>) -> Result<Option<u64>, PolicyError> {
    let parse = |raw: &str| raw.parse::<u64>();
    raw.map(parse)
        .transpose()
        .map_err(|_| PolicyError::schema("expiresAt must be a decimal unix timestamp string"))
}
