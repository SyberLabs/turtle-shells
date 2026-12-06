//! Port of `syberlabs/admission.py` at SyberWork@f5f4a1b644: the registry in order, `admit`,
//! and the helpers the rules use (`deny`, `latest_observation`, `_finished_proposal_ids`,
//! `approval_roles`). `rule_provenance`, `explain` and `proposal_prefix` are out of scope.
//!
//! Each rule follows its Python expression in Python's evaluation order and short-circuiting,
//! so it decides where Python decides and errors where Python raises.

use crate::evidence::verified_reconciliation;
use crate::py::*;
use crate::value::{digest, str_of, Value};
use crate::{critic, economic, evolution, raises, R};
use serde::Serialize;
use std::collections::{HashMap, HashSet};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Allowed,
    NeedsApproval,
    Denied,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Decision {
    pub status: Status,
    pub reason: String,
    pub rule: String,
}

/// What A1's `budget_reserved(budget_id, asset)` callable returned for one argument pair.
/// `amount` stays a value because `economic.denial` checks `type(reserved) is not int`.
#[derive(Clone, Debug, PartialEq)]
pub struct Reservation {
    pub budget_id: Value,
    pub asset: Value,
    pub amount: Value,
}

#[derive(Clone, Debug)]
pub struct AdmissionContext {
    pub contract: Value,
    pub policy: Value,
    pub history: Vec<Value>,
    pub proposal: Value,
    /// A1 annotates `now: float`, but replay in syberwork/core.py passes an event's `at`,
    /// which may be integer microseconds. It stays a value and goes through `as_seconds`.
    pub now: Value,
    /// Membership as a Python set: hash, then equality. An unhashable action raises.
    pub installed_actions: HashSet<Key>,
    /// `None` when absent, as the dataclass default.
    pub action_configs: Value,
    pub budget_reserved: Option<Vec<Reservation>>,
}

impl AdmissionContext {
    /// `self.proposal["action"]`
    pub fn action(&self) -> R<&Value> {
        item(&self.proposal, "action")
    }

    /// `self.proposal["args"]`
    pub fn args(&self) -> R<&Value> {
        item(&self.proposal, "args")
    }

    /// `self.contract["actions"][self.action]`
    pub fn local_action(&self) -> R<&Value> {
        getitem(item(&self.contract, "actions")?, self.action()?)
    }

    /// `self.policy["actions"][self.action]`
    pub fn global_action(&self) -> R<&Value> {
        getitem(item(&self.policy, "actions")?, self.action()?)
    }

    /// `configs = self.action_configs or {}`; `configs.get(self.action)` hashes the action,
    /// so an unhashable action raises even on an empty dict.
    pub fn action_config(&self) -> R<&Value> {
        let configs = if truthy(&self.action_configs) {
            &self.action_configs
        } else {
            &EMPTY_DICT
        };
        let found = if is_dict(configs) {
            get_dyn_or(configs, self.action()?, &NONE)?
        } else {
            &NONE
        };
        Ok(if is_dict(found) { found } else { &EMPTY_DICT })
    }
}

pub type Rule = fn(&AdmissionContext) -> R<Option<Decision>>;

static INT_0: Value = Value::Int(0);
static INT_86400: Value = Value::Int(86_400);

fn deny(reason: impl Into<String>, rule: &str) -> R<Option<Decision>> {
    Ok(Some(Decision {
        status: Status::Denied,
        reason: reason.into(),
        rule: rule.into(),
    }))
}

/// `event["kind"] == kind`
fn kind_is(event: &Value, kind: &str) -> R<bool> {
    Ok(eq_str(item(event, "kind")?, kind))
}

/// `event["kind"] == "effect_succeeded" and event["body"]["action"] == action or
///  verified_reconciliation(event) and event["body"]["action"] == action`
fn completes(event: &Value, action: &Value) -> R<bool> {
    if kind_is(event, "effect_succeeded")? && eq(item(item(event, "body")?, "action")?, action) {
        return Ok(true);
    }
    Ok(verified_reconciliation(event)? && eq(item(item(event, "body")?, "action")?, action))
}

pub fn latest_observation<'a>(history: &'a [Value], wanted: &Value) -> R<Option<&'a Value>> {
    for event in history.iter().rev() {
        if kind_is(event, "observed")? && eq(item(item(event, "body")?, "key")?, wanted) {
            return Ok(Some(event));
        }
    }
    Ok(None)
}

fn case_not_cancelled(ctx: &AdmissionContext) -> R<Option<Decision>> {
    for event in &ctx.history {
        if kind_is(event, "case_cancelled")? {
            return deny("case_cancelled", "case.not_cancelled");
        }
    }
    Ok(None)
}

fn proposal_shape(ctx: &AdmissionContext) -> R<Option<Decision>> {
    if !is_dict(ctx.args()?) || !matches!(get_or(&ctx.proposal, "roles", &NONE)?, Value::List(_)) {
        return deny("invalid_proposal_shape", "proposal.shape");
    }
    Ok(None)
}

fn contract_action_listed(ctx: &AdmissionContext) -> R<Option<Decision>> {
    let action = ctx.action()?;
    if !contains(item(&ctx.contract, "actions")?, action)? {
        return deny("action_not_in_contract", "contract.action_listed");
    }
    Ok(None)
}

fn policy_action_listed(ctx: &AdmissionContext) -> R<Option<Decision>> {
    let action = ctx.action()?;
    if !contains(item(&ctx.policy, "actions")?, action)? {
        return deny("action_not_in_global_policy", "policy.action_listed");
    }
    Ok(None)
}

fn action_installed(ctx: &AdmissionContext) -> R<Option<Decision>> {
    if !ctx.installed_actions.contains(&key(ctx.action()?)?) {
        return deny("action_not_installed", "action.installed");
    }
    Ok(None)
}

/// `set(roles).intersection(proposal["roles"])` hashes every element of the proposal's roles.
fn actor_role(ctx: &AdmissionContext) -> R<Option<Decision>> {
    let allowed = key_set(get_or(ctx.global_action()?, "roles", &EMPTY_LIST)?)?;
    let mut any = false;
    for role in iterate(item(&ctx.proposal, "roles")?)? {
        any |= allowed.contains(&key(&role)?);
    }
    if !any {
        return deny("actor_role_missing", "actor.role");
    }
    Ok(None)
}

fn resolution_current(ctx: &AdmissionContext) -> R<Option<Decision>> {
    const RULE: &str = "resolution.current";
    let resolutions = get_or(&ctx.contract, "resolutions", &EMPTY_DICT)?;
    let Value::Dict(resolutions) = resolutions else {
        return Err(no_attribute(resolutions, "items"));
    };
    for (name, resolution) in &resolutions.0 {
        let action = ctx.action()?;
        if !contains(item(resolution, "blocks_actions")?, action)? {
            continue;
        }
        let name_value = Value::Str(name.clone());
        let mut task = None;
        for event in &ctx.history {
            if kind_is(event, "resolution_requested")?
                && eq(item(item(event, "body")?, "key")?, &name_value)
            {
                task = Some(event);
                break;
            }
        }
        let Some(task) = task else { continue };
        let mut closed = None;
        for event in &ctx.history {
            if kind_is(event, "resolution_completed")?
                && eq(
                    item(item(event, "body")?, "task_id")?,
                    item(item(task, "body")?, "id")?,
                )
            {
                closed = Some(event);
                break;
            }
        }
        let Some(closed) = closed else {
            return deny(format!("resolution_open:{name}"), RULE);
        };
        let result_spec = item(resolution, "result")?;
        let latest = latest_observation(&ctx.history, item(result_spec, "key")?)?;
        let changed = match latest {
            None => true,
            Some(latest) => {
                let body = item(latest, "body")?;
                !truthy(get_or(body, "verified", &NONE)?)
                    || ne(item(body, "source")?, item(result_spec, "source")?)
                    || ne(
                        at_path(item(body, "value")?, item(result_spec, "value_path")?)?,
                        item(item(closed, "body")?, "choice")?,
                    )
                    || ne(
                        at_path(item(body, "value")?, item(result_spec, "identity_path")?)?,
                        item(item(task, "body")?, "record_key")?,
                    )
            }
        };
        if changed {
            return deny(format!("resolution_changed:{name}"), RULE);
        }
    }
    Ok(None)
}

fn effect_not_completed(ctx: &AdmissionContext) -> R<Option<Decision>> {
    let action = ctx.action()?;
    for event in &ctx.history {
        if completes(event, action)? {
            return deny("action_already_completed", "effect.not_completed");
        }
    }
    Ok(None)
}

/// `_finished_proposal_ids`: proposals whose effect has succeeded, been rejected, or been verified.
fn finished_proposal_ids(history: &[Value]) -> R<HashSet<Key>> {
    let mut finished = HashSet::new();
    for event in history {
        let kind = get_or(event, "kind", &NONE)?;
        let raw_body = get_or(event, "body", &NONE)?;
        let body = if truthy(raw_body) {
            raw_body
        } else {
            &EMPTY_DICT
        };
        if eq_str(kind, "effect_succeeded")
            || eq_str(kind, "effect_rejected")
            || verified_reconciliation(event)?
        {
            let proposal_id = get_or(body, "proposal_id", &NONE)?;
            if !matches!(proposal_id, Value::None) {
                finished.insert(key(proposal_id)?);
            }
        }
    }
    Ok(finished)
}

fn effect_unresolved(ctx: &AdmissionContext) -> R<Option<Decision>> {
    const RULE: &str = "effect.unresolved";
    let mut proposals: HashMap<Key, Value> = HashMap::new();
    for event in &ctx.history {
        if kind_is(event, "proposed")? {
            let id = item(item(event, "body")?, "id")?;
            let action = item(item(event, "body")?, "action")?;
            proposals.insert(key(id)?, action.clone());
        }
    }
    let settled = finished_proposal_ids(&ctx.history)?;
    let action = ctx.action()?;
    for event in &ctx.history {
        if !kind_is(event, "effect_unknown")? {
            continue;
        }
        let effect = item(event, "body")?;
        // `effect.get` is looked up before the default argument is evaluated.
        if !is_dict(effect) {
            return Err(no_attribute(effect, "get"));
        }
        let proposal_id = key(item(effect, "proposal_id")?)?;
        let fallback = proposals.get(&proposal_id).unwrap_or(&NONE);
        if eq(get_or(effect, "action", fallback)?, action) && !settled.contains(&proposal_id) {
            return deny(concat("effect_unresolved:", action)?, RULE);
        }
    }
    for event in &ctx.history {
        if !kind_is(event, "effect_started")? {
            continue;
        }
        let effect = item(event, "body")?;
        if eq(get_or(effect, "action", &NONE)?, action)
            && !settled.contains(&key(get_or(effect, "proposal_id", &NONE)?)?)
        {
            return deny(concat("effect_unresolved:", action)?, RULE);
        }
    }
    Ok(None)
}

fn limits_amount(ctx: &AdmissionContext) -> R<Option<Decision>> {
    const RULE: &str = "limits.amount";
    // The tuple is built first, so both lookups happen before either spec is read.
    let specs = [ctx.global_action()?, ctx.local_action()?];
    let field = Value::Str("max_amount".into());
    for spec in specs {
        if !contains(spec, &field)? {
            continue;
        }
        let amount = get_or(ctx.args()?, "amount", &NONE)?;
        let finite = match amount {
            Value::Int(_) => true,
            Value::Float(f) => f.is_finite(),
            _ => false,
        };
        if !finite {
            return deny("amount_required", RULE);
        }
        if compare(amount, Op::Gt, item(spec, "max_amount")?)? || compare(amount, Op::Lt, &INT_0)? {
            return deny("amount_exceeds_limit", RULE);
        }
    }
    Ok(None)
}

fn effect_prior(ctx: &AdmissionContext) -> R<Option<Decision>> {
    let required = get_or(ctx.local_action()?, "requires_effect", &NONE)?;
    if !truthy(required) {
        return Ok(None);
    }
    for event in &ctx.history {
        if completes(event, required)? {
            return Ok(None);
        }
    }
    deny("required_prior_effect_missing", "effect.prior")
}

fn facts_required(ctx: &AdmissionContext) -> R<Option<Decision>> {
    const RULE: &str = "facts.required";
    for requirement in iterate(get_or(ctx.local_action()?, "required_facts", &EMPTY_LIST)?)? {
        let wanted = item(&requirement, "key")?;
        let Some(fact) = latest_observation(&ctx.history, wanted)? else {
            return deny(concat("missing_fact:", wanted)?, RULE);
        };
        let body = item(fact, "body")?;
        if ne(item(body, "source")?, item(&requirement, "source")?) {
            return deny(concat("untrusted_fact_source:", wanted)?, RULE);
        }
        if truthy(get_or(&requirement, "verified", &NONE)?)
            && !truthy(get_or(body, "verified", &NONE)?)
        {
            return deny(concat("source_verification_required:", wanted)?, RULE);
        }
        let age = as_seconds(&ctx.now)? - as_seconds(item(fact, "at")?)?;
        if compare(
            &Value::Float(age),
            Op::Gt,
            get_or(&requirement, "max_age_seconds", &INT_86400)?,
        )? {
            return deny(concat("stale_fact:", wanted)?, RULE);
        }
    }
    Ok(None)
}

fn economic_reserve(ctx: &AdmissionContext) -> R<Option<Decision>> {
    const RULE: &str = "economic.reserve";
    let config = ctx.action_config()?;
    let policy_action = ctx.global_action()?;
    if !eq_str(get_or(config, "kind", &NONE)?, "economic_http") {
        if is_dict(policy_action) && contains(policy_action, &Value::Str("economic".into()))? {
            return deny("economic_adapter_required", RULE);
        }
        return Ok(None);
    }
    let reason = economic::denial(
        config,
        policy_action,
        ctx.local_action()?,
        &ctx.history,
        ctx.args()?,
        &ctx.now,
        ctx.budget_reserved.as_deref(),
    )?;
    match reason {
        Some(reason) => deny(reason, RULE),
        None => Ok(None),
    }
}

fn bindings_inputs(ctx: &AdmissionContext) -> R<Option<Decision>> {
    let mut created = None;
    for event in &ctx.history {
        if kind_is(event, "case_created")? {
            created = Some(event);
            break;
        }
    }
    let bindings = get_or(&ctx.contract, "input_bindings", &EMPTY_DICT)?;
    let Value::Dict(bindings) = bindings else {
        return Err(no_attribute(bindings, "items"));
    };
    for (input_key, binding) in &bindings.0 {
        let rest = slice_from(binding, 5)?;
        let mut parts = rest.split('.');
        let fact_key = Value::Str(parts.next().unwrap_or("").to_string());
        let fact = latest_observation(&ctx.history, &fact_key)?;
        let mut value = match fact {
            Some(fact) => item(item(fact, "body")?, "value")?,
            None => &NONE,
        };
        for component in parts {
            value = dict_get_or_none(value, component);
        }
        let failed = match (created, fact) {
            (Some(created), Some(_)) if !matches!(value, Value::None) => ne(
                value,
                getitem(
                    item(item(created, "body")?, "inputs")?,
                    &Value::Str(input_key.clone()),
                )?,
            ),
            _ => true,
        };
        if failed {
            return deny(format!("input_provenance:{input_key}"), "bindings.inputs");
        }
    }
    Ok(None)
}

fn bindings_arguments(ctx: &AdmissionContext) -> R<Option<Decision>> {
    const RULE: &str = "bindings.arguments";
    let arguments = get_or(ctx.local_action()?, "arguments", &EMPTY_DICT)?;
    let Value::Dict(arguments) = arguments else {
        return Err(no_attribute(arguments, "items"));
    };
    for (param, binding) in &arguments.0 {
        let Value::Str(text) = binding else {
            return Err(no_attribute(binding, "startswith"));
        };
        if let Some(name) = text.strip_prefix("version:") {
            let fact = latest_observation(&ctx.history, &Value::Str(name.to_string()))?;
            let failed = match fact {
                None => true,
                Some(fact) => ne(
                    get_or(ctx.args()?, param, &NONE)?,
                    item(item(fact, "body")?, "version")?,
                ),
            };
            if failed {
                return deny(format!("argument_provenance:{param}"), RULE);
            }
        } else if let Some(rest) = text.strip_prefix("fact:") {
            let mut parts = rest.split('.');
            let name = Value::Str(parts.next().unwrap_or("").to_string());
            let fact = latest_observation(&ctx.history, &name)?;
            let mut expected = match fact {
                Some(fact) => item(item(fact, "body")?, "value")?,
                None => &NONE,
            };
            for component in parts {
                expected = dict_get_or_none(expected, component);
            }
            let args = ctx.args()?;
            let failed = fact.is_none()
                || matches!(expected, Value::None)
                || !contains(args, &Value::Str(param.clone()))?
                || ne(item(args, param)?, expected);
            if failed {
                return deny(format!("argument_provenance:{param}"), RULE);
            }
        }
    }
    Ok(None)
}

fn candidate_promotable(ctx: &AdmissionContext) -> R<Option<Decision>> {
    match evolution::promotion_denial(&ctx.contract, &ctx.history, &ctx.proposal, &ctx.now)? {
        Some(reason) => deny(reason, "candidate.promotable"),
        None => Ok(None),
    }
}

fn critic_no_high_finding(ctx: &AdmissionContext) -> R<Option<Decision>> {
    const RULE: &str = "critic.no_high_finding";
    let Some(config) = evolution::settings(&ctx.contract)? else {
        return Ok(None);
    };
    if ne(ctx.action()?, config.promotion_action) {
        return Ok(None);
    }
    let names = critic::critic_checks(&config.required);
    if names.is_empty() {
        return Ok(None);
    }
    let candidate =
        evolution::registered(&ctx.history, item(ctx.args()?, "candidate")?)?.unwrap_or(&NONE);
    let evaluation = evolution::latest_evaluation(&ctx.history, candidate)?.unwrap_or(&NONE);
    let mut results: HashMap<Key, Value> = HashMap::new();
    for check in iterate(item(item(evaluation, "body")?, "checks")?)? {
        let name = key(item(&check, "name")?)?;
        results.insert(name, check);
    }
    for name in &names {
        let candidate_id = item(candidate, "id")?;
        let check = results
            .get(&Key::Str(name.clone()))
            .ok_or_else(|| raises("KeyError", format!("'{name}'")))?;
        let found = critic::observation(
            &ctx.history,
            candidate_id,
            name,
            item(check, "output_digest")?,
        )?;
        let Some(found) = found else {
            return deny(format!("critic_observation_missing:{name}"), RULE);
        };
        let high = get_or(item(found, "counts")?, "high", &NONE)?;
        if !matches!(high, Value::Int(h) if *h <= 0) {
            return deny(format!("high_finding:{name}:{}", str_of(high)?), RULE);
        }
    }
    Ok(None)
}

fn budget_search(ctx: &AdmissionContext) -> R<Option<Decision>> {
    match evolution::search_budget_denial(&ctx.contract, &ctx.history, &ctx.proposal)? {
        Some(reason) => deny(reason, "budget.search"),
        None => Ok(None),
    }
}

fn budget_promotion(ctx: &AdmissionContext) -> R<Option<Decision>> {
    match evolution::promotion_budget_denial(&ctx.contract, &ctx.history, &ctx.proposal)? {
        Some(reason) => deny(reason, "budget.promotion"),
        None => Ok(None),
    }
}

/// `approval_roles`: `list(dict.fromkeys(role for role in roles if role))`.
pub fn approval_roles(contract: &Value, policy: &Value, action: &Value) -> R<Vec<Value>> {
    let from_policy = get(
        get_dyn_or(item(policy, "actions")?, action, &EMPTY_DICT)?,
        "approval_role",
    )?
    .unwrap_or(&NONE);
    let from_contract = get(
        get_dyn_or(item(contract, "actions")?, action, &EMPTY_DICT)?,
        "approval_role",
    )?
    .unwrap_or(&NONE);
    let mut roles = Vec::new();
    let mut seen = HashSet::new();
    for role in [from_policy, from_contract] {
        if truthy(role) && seen.insert(key(role)?) {
            roles.push(role.clone());
        }
    }
    Ok(roles)
}

fn approval_required(ctx: &AdmissionContext) -> R<Option<Decision>> {
    let roles = approval_roles(&ctx.contract, &ctx.policy, ctx.action()?)?;
    if roles.is_empty() {
        return Ok(None);
    }
    // digest() cannot raise here: proposal.shape has passed, so args is a dict.
    let args_digest = Value::Str(digest(ctx.args()?));
    for role in &roles {
        let mut approved = false;
        for event in &ctx.history {
            if !kind_is(event, "approved")? {
                continue;
            }
            if !eq(
                get_or(item(event, "body")?, "proposal_id", &NONE)?,
                item(&ctx.proposal, "id")?,
            ) {
                continue;
            }
            if !eq(item(item(event, "body")?, "role")?, role) {
                continue;
            }
            if eq(
                get_or(item(event, "body")?, "args_hash", &NONE)?,
                &args_digest,
            ) {
                approved = true;
                break;
            }
        }
        if !approved {
            return Ok(Some(Decision {
                status: Status::NeedsApproval,
                reason: concat("approval_required:", role)?,
                rule: "approval.required".into(),
            }));
        }
    }
    Ok(None)
}

fn admission_passed(_ctx: &AdmissionContext) -> R<Option<Decision>> {
    Ok(Some(Decision {
        status: Status::Allowed,
        reason: "all_checks_passed".into(),
        rule: "admission.passed".into(),
    }))
}

/// A1's registry, in order.
pub static RULES: &[(&str, Rule)] = &[
    ("case.not_cancelled", case_not_cancelled as Rule),
    ("proposal.shape", proposal_shape as Rule),
    ("contract.action_listed", contract_action_listed as Rule),
    ("policy.action_listed", policy_action_listed as Rule),
    ("action.installed", action_installed as Rule),
    ("actor.role", actor_role as Rule),
    ("resolution.current", resolution_current as Rule),
    ("effect.not_completed", effect_not_completed as Rule),
    ("effect.unresolved", effect_unresolved as Rule),
    ("limits.amount", limits_amount as Rule),
    ("effect.prior", effect_prior as Rule),
    ("facts.required", facts_required as Rule),
    ("economic.reserve", economic_reserve as Rule),
    ("bindings.inputs", bindings_inputs as Rule),
    ("bindings.arguments", bindings_arguments as Rule),
    ("candidate.promotable", candidate_promotable as Rule),
    ("critic.no_high_finding", critic_no_high_finding as Rule),
    ("budget.search", budget_search as Rule),
    ("budget.promotion", budget_promotion as Rule),
    ("approval.required", approval_required as Rule),
    ("admission.passed", admission_passed as Rule),
];

/// `admit`: the first rule that returns a decision stops the chain. An error means the Python
/// reference raises on this context (or, as `Unsupported`, that the port does not reproduce it).
pub fn admit(ctx: &AdmissionContext) -> R<Decision> {
    for (_name, rule) in RULES {
        if let Some(decision) = rule(ctx)? {
            return Ok(decision);
        }
    }
    Err(raises(
        "RuntimeError",
        "admission registry returned no decision",
    ))
}
