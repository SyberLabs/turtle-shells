//! Deterministic policy evaluation. Subject and grant come from trusted context.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::actions::is_registered_action;
use crate::budget::{BudgetLedger, BudgetMetric};
use crate::constraints::Constraint;
use crate::digest::Digest;
use crate::grant::{ClauseEffect, EffectiveGrant, GrantClause};
use crate::ids::{ActionId, OperationKey, RecipientId, ResourceId};
use crate::path::RelPath;
use crate::reason::{Decision, DecisionEvidence, Denial, ReasonCode};

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Preconditions {
    #[serde(default)]
    pub elapsed_seconds: u64,
    pub input_bytes: Option<u64>,
    pub output_tokens: Option<u64>,
    pub response_bytes: Option<u64>,
    pub path: Option<RelPath>,
    pub model: Option<String>,
    #[serde(default)]
    pub approval_stale: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct EffectRequest {
    pub operation_key: OperationKey,
    pub action: ActionId,
    pub resource: ResourceId,
    pub arguments_digest: Digest,
    pub recipient: RecipientId,
    pub preconditions: Preconditions,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustedContext {
    pub subject: crate::grant::TurtleIdentity,
    pub turtle_active: bool,
    pub ancestors_active: bool,
    pub adapter_valid: bool,
    pub approval_valid: bool,
    pub now: u64,
    pub layers: Vec<EffectiveGrant>,
}

impl TrustedContext {
    pub fn for_grant(grant: EffectiveGrant) -> Self {
        Self {
            subject: grant.identity.clone(),
            turtle_active: true,
            ancestors_active: true,
            adapter_valid: false,
            approval_valid: false,
            now: 0,
            layers: vec![grant],
        }
    }
}

pub fn evaluate(
    grant: &EffectiveGrant,
    request: &EffectRequest,
    ctx: &TrustedContext,
    budget: Option<&BudgetLedger>,
) -> Decision {
    let mut ctx = ctx.clone();
    if ctx.layers.is_empty() {
        ctx.layers = vec![grant.clone()];
    }
    evaluate_layers(&ctx, request, budget)
}

pub fn evaluate_layers(
    ctx: &TrustedContext,
    request: &EffectRequest,
    budget: Option<&BudgetLedger>,
) -> Decision {
    match decide(ctx, request, budget) {
        Ok(evidence) => Decision::Allow(evidence),
        Err(denial) => Decision::Deny(denial),
    }
}

fn decide(
    ctx: &TrustedContext,
    request: &EffectRequest,
    budget: Option<&BudgetLedger>,
) -> Result<DecisionEvidence, Denial> {
    Denial::first_broken(&[
        (
            !ctx.turtle_active,
            ReasonCode::ENotActive,
            "turtle is not active",
        ),
        (
            !ctx.ancestors_active,
            ReasonCode::EAncestorRevoked,
            "an ancestor turtle is revoked",
        ),
        (
            !is_registered_action(request.action.as_str()),
            ReasonCode::EUnknownAction,
            "action is not registered",
        ),
        (
            ctx.layers.is_empty(),
            ReasonCode::EIdentity,
            "missing trusted grant layers",
        ),
    ])?;
    for layer in &ctx.layers {
        check_lifetime(layer, request)?;
    }
    Denial::first_broken(&[(
        !ctx.adapter_valid,
        ReasonCode::EUnsupportedEnforcement,
        "adapter validity was unsatisfied",
    )])?;
    let (index, clause) = last_permit(ctx, request)?;
    Denial::first_broken(&[
        (
            request.preconditions.approval_stale,
            ReasonCode::EApprovalStale,
            "approval is stale",
        ),
        (
            !clause.obligations.is_satisfied(ctx.approval_valid),
            ReasonCode::EApprovalRequired,
            "exact approval is required",
        ),
    ])?;
    reserve_budget(request, budget)?;
    Ok(DecisionEvidence {
        clause_id: clause.id.as_str().to_string(),
        layer: layer_name(index),
        policy_digest: String::new(),
    })
}

/// Every layer must permit; the last layer's clause supplies obligations and evidence.
fn last_permit<'a>(
    ctx: &'a TrustedContext,
    request: &EffectRequest,
) -> Result<(usize, &'a GrantClause), Denial> {
    let mut matched = None;
    for (index, layer) in ctx.layers.iter().enumerate() {
        matched = Some((index, permitting_clause(layer, request)?));
    }
    matched.ok_or_else(|| Denial::new(ReasonCode::EIdentity, "missing trusted grant layers"))
}

fn layer_name(index: usize) -> String {
    if index == 0 {
        "owner".to_string()
    } else {
        format!("layer-{index}")
    }
}

fn check_lifetime(grant: &EffectiveGrant, request: &EffectRequest) -> Result<(), Denial> {
    if request.preconditions.elapsed_seconds > grant.lifetime.max_seconds {
        return Err(Denial::new(
            ReasonCode::EExpired,
            "elapsed runtime exceeds maxSeconds",
        ));
    }
    if grant.lifetime.expires_at == Some(0) {
        return Err(Denial::new(ReasonCode::EExpired, "grant expiry is invalid"));
    }
    Ok(())
}

/// The last matching permit clause in `layer`, or the first reason the layer denies.
fn permitting_clause<'a>(
    layer: &'a EffectiveGrant,
    request: &EffectRequest,
) -> Result<&'a GrantClause, Denial> {
    if !layer.disclosure.recipients.contains(&request.recipient) {
        return Err(Denial::new(
            ReasonCode::EDisclosure,
            "recipient is outside the disclosure envelope",
        ));
    }
    if !disclosure_compatible(
        &layer.disclosure.readable_classes,
        request.recipient.as_str(),
    ) {
        return Err(Denial::new(
            ReasonCode::EDisclosure,
            "recipient is incompatible with readable data classes",
        ));
    }
    let mut permit = None;
    for clause in layer.clauses.iter().filter(|c| clause_matches(c, request)) {
        if let Some(denial) = constraint_denial(clause, &request.preconditions) {
            return Err(denial);
        }
        match clause.effect {
            ClauseEffect::Deny => {
                return Err(Denial::new(ReasonCode::EPolicyDeny, "matching deny clause")
                    .with_constraint(clause.id.as_str()));
            }
            ClauseEffect::Permit => permit = Some(clause),
        }
    }
    permit.ok_or_else(|| {
        Denial::new(
            ReasonCode::EResourceOutsideGrant,
            "no complete grant clause matches the request",
        )
    })
}

fn clause_matches(clause: &GrantClause, request: &EffectRequest) -> bool {
    clause.actions.contains(&request.action)
        && clause.resources.contains(&request.resource)
        && clause.recipients.contains(&request.recipient)
}

fn constraint_denial(clause: &GrantClause, pre: &Preconditions) -> Option<Denial> {
    clause
        .constraints
        .iter()
        .find_map(|(name, constraint)| check_constraint(name, constraint, pre, clause.id.as_str()))
}

fn precondition(explanation: String) -> Denial {
    Denial::new(ReasonCode::EPrecondition, explanation)
}

fn check_constraint(
    name: &str,
    constraint: &Constraint,
    pre: &Preconditions,
    clause_id: &str,
) -> Option<Denial> {
    match constraint {
        Constraint::NumericMax { value, .. } => check_max(name, *value, pre, clause_id),
        Constraint::NumericMin { value, .. } => match pre.input_bytes {
            None => Some(precondition(format!("missing precondition for `{name}`"))),
            Some(actual) if actual < *value => Some(precondition(format!("`{name}` not met"))),
            Some(_) => None,
        },
        Constraint::Exact { value, .. } => match pre.model.as_deref() {
            None => Some(precondition("missing exact model".to_string())),
            Some(model) if model != value => Some(precondition("exact field mismatch".to_string())),
            Some(_) => None,
        },
        Constraint::PathSubtrees { paths } => match &pre.path {
            None => Some(precondition("missing path".to_string())),
            Some(path) if !paths.iter().any(|root| path.is_under(root)) => Some(Denial::new(
                ReasonCode::EResourceOutsideGrant,
                "path is outside granted subtrees",
            )),
            Some(_) => None,
        },
        Constraint::Approval { .. } => None,
    }
}

fn check_max(name: &str, max: u64, pre: &Preconditions, clause_id: &str) -> Option<Denial> {
    let actual = match name {
        "maxInputBytes" => pre.input_bytes,
        "maxOutputTokens" => pre.output_tokens,
        "maxResponseBytes" => pre.response_bytes,
        _ => {
            return Some(Denial::new(
                ReasonCode::EUnsupportedEnforcement,
                format!("unsupported numeric maximum `{name}`"),
            ));
        }
    };
    match actual {
        None => Some(precondition(format!("missing precondition for `{name}`"))),
        Some(actual) if actual > max => {
            Some(precondition(format!("`{name}` exceeded")).with_constraint(clause_id))
        }
        Some(_) => None,
    }
}

/// Only `internal-source` is a known readable class, and only these recipients may see it.
fn disclosure_compatible(readable: &BTreeSet<String>, recipient: &str) -> bool {
    readable.iter().all(|class| {
        class == "internal-source"
            && matches!(
                recipient,
                "owner-local" | "approved-inference-provider" | "approved-code-provider"
            )
    })
}

fn reserve_budget(request: &EffectRequest, budget: Option<&BudgetLedger>) -> Result<(), Denial> {
    let costs = costs_for(request);
    if costs.iter().all(|(_, amount)| *amount == 0) {
        return Ok(());
    }
    let ledger = budget.ok_or_else(|| {
        Denial::new(
            ReasonCode::EBudget,
            "budget ledger missing for a costly operation",
        )
    })?;
    for (metric, amount) in costs {
        ledger.try_reserve(metric, amount, &request.operation_key)?;
    }
    Ok(())
}
fn costs_for(request: &EffectRequest) -> Vec<(BudgetMetric, u64)> {
    match request.action.as_str() {
        "github.repository.read" => vec![(BudgetMetric::ProviderAttempts, 1)],
        "github.repository.write" => vec![
            (BudgetMetric::ProviderAttempts, 1),
            (BudgetMetric::ExternalMutations, 1),
        ],
        "inference.generate" => vec![
            (BudgetMetric::ProviderAttempts, 1),
            (
                BudgetMetric::InferenceOutputTokens,
                request.preconditions.output_tokens.unwrap_or(1),
            ),
        ],
        "artifact.export" => vec![(
            BudgetMetric::OutboundPayloadBytes,
            request.preconditions.response_bytes.unwrap_or(1),
        )],
        _ => vec![],
    }
}
