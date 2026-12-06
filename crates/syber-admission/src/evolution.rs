//! Port of the parts of `syberlabs/evolution.py` that admission calls: `settings` (every
//! lookup it performs, since any of them can raise), `registered`, `priced`,
//! `latest_evaluation`, `evaluation_denial`, `spend_total`, `_budget_proposal`,
//! `search_budget_denial`, `promotion_budget_denial`, `promotion_denial`.

use crate::economic::dollars;
use crate::py::*;
use crate::value::Value;
use crate::{raises, R};
use std::collections::{HashMap, HashSet};

pub const AUTOMATION_ROLES: [&str; 3] = ["model", "compiled", "search"];

static INT_600: Value = Value::Int(600);
static INT_3600: Value = Value::Int(3600);

/// The fields of `settings(contract)` that admission reads.
pub struct Settings<'a> {
    pub promotion_action: &'a Value,
    pub promotion_roles: Vec<Value>,
    pub required: Vec<Value>,
    pub max_age_seconds: &'a Value,
    /// `config["budget"]["prices"] is not None`
    pub priced: bool,
    pub max_seconds: &'a Value,
    pub max_dollars: &'a Value,
    pub strict: &'a Value,
}

/// `dict(rates)`: only whether it raises matters here.
fn dict_constructor(rates: &Value) -> R<()> {
    let elements = match rates {
        Value::Dict(_) => return Ok(()),
        Value::List(items) => items,
        Value::Str(s) if s.is_empty() => return Ok(()),
        Value::Str(_) => {
            return Err(raises(
                "ValueError",
                "dictionary update sequence element #0 has length 1; 2 is required",
            ))
        }
        other => {
            return Err(raises(
                "TypeError",
                format!("'{}' object is not iterable", type_name(other)),
            ))
        }
    };
    for element in elements {
        let pair = match element {
            Value::List(pair) if pair.len() == 2 => {
                key(&pair[0])?;
                true
            }
            Value::List(_) => false,
            Value::Str(s) => s.chars().count() == 2,
            Value::Dict(d) => d.0.len() == 2,
            other => {
                return Err(raises(
                    "TypeError",
                    format!(
                        "cannot convert dictionary update sequence element '{}' to a sequence",
                        type_name(other)
                    ),
                ))
            }
        };
        if !pair {
            return Err(raises(
                "ValueError",
                "dictionary update sequence element needs length 2",
            ));
        }
    }
    Ok(())
}

pub fn settings(contract: &Value) -> R<Option<Settings<'_>>> {
    let evolution = get_or(contract, "evolution", &NONE)?;
    if !is_dict(evolution) {
        return Ok(None);
    }
    let scope = item(evolution, "scope")?;
    let budget = item(evolution, "budget")?;
    let evaluation = item(evolution, "evaluation")?;
    let promotion = item(evolution, "promotion")?;
    // "scope": clean_path never raises; the iterations can.
    iterate(item(scope, "paths")?)?;
    iterate(get_or(scope, "exclude", &EMPTY_LIST)?)?;
    // "operators"
    iterate(item(evolution, "operators")?)?;
    // "budget"
    item(budget, "max_candidates")?;
    let max_seconds = get_or(budget, "max_seconds", &INT_600)?;
    let priced = match get_or(budget, "prices", &NONE)? {
        Value::Dict(prices) => {
            for (_, rates) in &prices.0 {
                dict_constructor(rates)?;
            }
            true
        }
        _ => false,
    };
    let max_dollars = get_or(budget, "max_dollars", &NONE)?;
    let strict = get_or(budget, "strict", &FALSE)?;
    // "evaluation"
    let checks = item(evaluation, "checks")?;
    let Value::Dict(checks) = checks else {
        return Err(no_attribute(checks, "items"));
    };
    for (_, check) in &checks.0 {
        iterate(item(check, "argv")?)?;
    }
    let required = iterate(item(evaluation, "required")?)?;
    let max_age_seconds = get_or(evaluation, "max_age_seconds", &INT_3600)?;
    // "promotion"
    let promotion_action = item(promotion, "action")?;
    let promotion_roles = iterate(item(promotion, "roles")?)?;
    Ok(Some(Settings {
        promotion_action,
        promotion_roles,
        required,
        max_age_seconds,
        priced,
        max_seconds,
        max_dollars,
        strict,
    }))
}

pub fn registered<'a>(history: &'a [Value], candidate_id: &Value) -> R<Option<&'a Value>> {
    for event in history {
        if eq_str(item(event, "kind")?, "candidate_registered")
            && eq(get_or(item(event, "body")?, "id", &NONE)?, candidate_id)
        {
            return Ok(Some(item(event, "body")?));
        }
    }
    Ok(None)
}

pub fn latest_evaluation<'a>(history: &'a [Value], candidate: &Value) -> R<Option<&'a Value>> {
    for event in history.iter().rev() {
        if eq_str(item(event, "kind")?, "candidate_evaluated")
            && eq(
                item(item(event, "body")?, "candidate")?,
                item(candidate, "id")?,
            )
            && eq(
                item(item(event, "body")?, "commit")?,
                item(candidate, "commit")?,
            )
            && eq(
                item(item(event, "body")?, "tree")?,
                item(candidate, "tree")?,
            )
        {
            return Ok(Some(event));
        }
    }
    Ok(None)
}

pub fn evaluation_denial(
    config: &Settings,
    evaluation: Option<&Value>,
    now: &Value,
) -> R<Option<String>> {
    let Some(evaluation) = evaluation else {
        return Ok(Some("candidate_not_evaluated".into()));
    };
    let mut states: HashMap<Key, Value> = HashMap::new();
    for check in iterate(item(item(evaluation, "body")?, "checks")?)? {
        let name = item(&check, "name")?;
        let state = item(&check, "state")?;
        states.insert(key(name)?, state.clone());
    }
    for name in &config.required {
        match states.get(&key(name)?) {
            None => return Ok(Some(concat("candidate_check_missing:", name)?)),
            Some(state) if !eq_str(state, "passed") => {
                return Ok(Some(concat("candidate_check_failed:", name)?))
            }
            Some(_) => {}
        }
    }
    let age = as_seconds(now)? - as_seconds(item(evaluation, "at")?)?;
    if compare(&Value::Float(age), Op::Gt, config.max_age_seconds)? {
        return Ok(Some("candidate_evidence_stale".into()));
    }
    Ok(None)
}

/// The parts of `spend_total(history)` that `promotion_budget_denial` reads.
pub struct SpendTotal {
    pub dollars: Value,
    pub unknown_models: Vec<Value>,
}

pub fn spend_total(history: &[Value]) -> R<SpendTotal> {
    let mut seconds = 0.0f64;
    let mut host_observed = Value::Bool(false);
    let mut unknown_models: Vec<Value> = Vec::new();
    let mut priced_calls: Vec<Value> = Vec::new();
    for event in history {
        if !eq_str(item(event, "kind")?, "search_finished") {
            continue;
        }
        let spend = get_or(item(event, "body")?, "spend", &NONE)?;
        if !truthy(spend) {
            continue;
        }
        priced_calls.push(item(spend, "dollars")?.clone());
        seconds = round_float(add_float(seconds, item(spend, "seconds")?)?, 3);
        if !truthy(&host_observed) {
            host_observed = item(spend, "host_observed")?.clone();
        }
        let mut fresh = Vec::new();
        for model in iterate(item(spend, "unknown_models")?)? {
            if !unknown_models.iter().any(|known| eq_bool(known, &model)) {
                fresh.push(model);
            }
        }
        unknown_models.extend(fresh);
    }
    let _ = (seconds, host_observed);
    Ok(SpendTotal {
        dollars: dollars(&priced_calls)?,
        unknown_models,
    })
}

fn budget_proposal<'a>(
    contract: &'a Value,
    history: &'a [Value],
    proposal: &'a Value,
) -> R<Option<(Settings<'a>, &'a Value)>> {
    let Some(config) = settings(contract)? else {
        return Ok(None);
    };
    if !config.priced || ne(item(proposal, "action")?, config.promotion_action) {
        return Ok(None);
    }
    let candidate = match get_or(proposal, "args", &NONE)? {
        Value::Dict(args) => match args.get("candidate") {
            Some(id @ Value::Str(_)) => registered(history, id)?,
            _ => None,
        },
        _ => None,
    };
    Ok(candidate.map(|c| (config, c)))
}

pub fn search_budget_denial(
    contract: &Value,
    history: &[Value],
    proposal: &Value,
) -> R<Option<String>> {
    let Some((config, candidate)) = budget_proposal(contract, history, proposal)? else {
        return Ok(None);
    };
    let spend = get_or(candidate, "spend", &NONE)?;
    if matches!(spend, Value::None) {
        return Ok(Some(concat("spend_unrecorded:", item(candidate, "id")?)?));
    }
    if compare(item(spend, "seconds")?, Op::Gt, config.max_seconds)? {
        return Ok(Some("search_over_budget:seconds".into()));
    }
    if !matches!(config.max_dollars, Value::None)
        && !matches!(item(spend, "dollars")?, Value::None)
        && compare(item(spend, "dollars")?, Op::Gt, config.max_dollars)?
    {
        return Ok(Some("search_over_budget:dollars".into()));
    }
    Ok(None)
}

pub fn promotion_budget_denial(
    contract: &Value,
    history: &[Value],
    proposal: &Value,
) -> R<Option<String>> {
    let Some((config, _candidate)) = budget_proposal(contract, history, proposal)? else {
        return Ok(None);
    };
    let total = spend_total(history)?;
    if !matches!(config.max_dollars, Value::None)
        && compare(&total.dollars, Op::Gt, config.max_dollars)?
    {
        return Ok(Some("over_budget:dollars".into()));
    }
    if truthy(config.strict) && !total.unknown_models.is_empty() {
        return Ok(Some(concat("unknown_spend:", &total.unknown_models[0])?));
    }
    Ok(None)
}

pub fn promotion_denial(
    contract: &Value,
    history: &[Value],
    proposal: &Value,
    now: &Value,
) -> R<Option<String>> {
    let Some(config) = settings(contract)? else {
        return Ok(None);
    };
    if ne(item(proposal, "action")?, config.promotion_action) {
        return Ok(None);
    }
    let roles = get_or(proposal, "roles", &NONE)?;
    let roles = if truthy(roles) { roles } else { &EMPTY_LIST };
    if !eq_str(get_or(proposal, "origin", &NONE)?, "human") {
        return Ok(Some("candidate_promotion_origin".into()));
    }
    let mut automated = false;
    for role in iterate(roles)? {
        if let Key::Str(s) = key(&role)? {
            automated |= AUTOMATION_ROLES.contains(&s.as_str());
        }
    }
    if automated {
        return Ok(Some("candidate_promotion_origin".into()));
    }
    let allowed: HashSet<Key> = config.promotion_roles.iter().map(key).collect::<R<_>>()?;
    let mut permitted = false;
    for role in iterate(roles)? {
        permitted |= allowed.contains(&key(&role)?);
    }
    if !permitted {
        return Ok(Some("candidate_promotion_role".into()));
    }
    let args = item(proposal, "args")?;
    let expected: HashSet<Key> = ["candidate", "commit", "base"]
        .iter()
        .map(|k| Key::Str(k.to_string()))
        .collect();
    if key_set(args)? != expected {
        return Ok(Some("candidate_args_invalid".into()));
    }
    let Value::Dict(fields) = args else {
        return Err(no_attribute(args, "values"));
    };
    if fields.0.iter().any(|(_, v)| !matches!(v, Value::Str(_))) {
        return Ok(Some("candidate_args_invalid".into()));
    }
    let Some(candidate) = registered(history, item(args, "candidate")?)? else {
        return Ok(Some("candidate_unknown".into()));
    };
    if ne(item(candidate, "commit")?, item(args, "commit")?)
        || ne(item(candidate, "base")?, item(args, "base")?)
    {
        return Ok(Some("candidate_mismatch".into()));
    }
    if truthy(item(candidate, "scope_violations")?) || truthy(item(candidate, "limit_violations")?)
    {
        return Ok(Some("candidate_out_of_scope".into()));
    }
    evaluation_denial(&config, latest_evaluation(history, candidate)?, now)
}
