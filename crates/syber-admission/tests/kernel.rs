//! Kernel tests: each rule's deny path (or its only outcome), the inner orders A1's tests check,
//! the wire contract, value forms, and properties.

use proptest::prelude::*;
use serde_json::{json, Map, Value as J};
use syber_admission::value::{canonical, digest, float_repr, parse};
use syber_admission::wire::handle_line;
use syber_admission::{API_VERSION, RULES};

const EXPECTED_ORDER: [&str; 21] = [
    "case.not_cancelled",
    "proposal.shape",
    "contract.action_listed",
    "policy.action_listed",
    "action.installed",
    "actor.role",
    "resolution.current",
    "effect.not_completed",
    "effect.unresolved",
    "limits.amount",
    "effect.prior",
    "facts.required",
    "economic.reserve",
    "bindings.inputs",
    "bindings.arguments",
    "candidate.promotable",
    "critic.no_high_finding",
    "budget.search",
    "budget.promotion",
    "approval.required",
    "admission.passed",
];

/// The `context()` helper of tests/test_admission.py, as a request.
fn base() -> J {
    json!({
        "apiVersion": API_VERSION,
        "kind": "AdmissionRequest",
        "contract": {"actions": {"review": {}}, "resolutions": {}, "input_bindings": {}},
        "policy": {"actions": {"review": {"roles": ["operator"]}}},
        "history": [],
        "proposal": {"id": "p1", "action": "review", "args": {}, "actor": "operator", "roles": ["operator"], "origin": "human"},
        "now": 1_000_000.0,
        "installed_actions": ["review"],
        "action_configs": null,
        "budget_reserved": null
    })
}

fn send(line: &str) -> J {
    serde_json::from_str(&handle_line(line)).expect("the kernel writes one JSON object")
}

fn expect(req: &J, status: &str, reason: &str, rule: &str) {
    let out = send(&req.to_string());
    assert_eq!(out["apiVersion"], API_VERSION, "{out}");
    assert_eq!(out["kind"], "AdmissionDecision", "{out}");
    assert_eq!(
        (
            out["status"].as_str(),
            out["reason"].as_str(),
            out["rule"].as_str()
        ),
        (Some(status), Some(reason), Some(rule)),
        "{out}"
    );
}

fn denied(req: &J, reason: &str, rule: &str) {
    expect(req, "denied", reason, rule)
}

fn passes(req: &J) {
    expect(req, "allowed", "all_checks_passed", "admission.passed")
}

fn error_code(line: &str) -> String {
    let out = send(line);
    assert_eq!(out["kind"], "AdmissionError", "{out}");
    out["code"].as_str().expect("code").to_string()
}

fn push(req: &mut J, event: J) {
    req["history"].as_array_mut().expect("history").push(event);
}

fn hex(c: char) -> String {
    std::iter::repeat(c).take(40).collect()
}

fn observed(key: &str, source: &str, value: J, verified: bool, at: f64) -> J {
    json!({"kind": "observed", "at": at, "hash": format!("h-{key}"), "body": {"key": key, "source": source, "value": value, "verified": verified}})
}

#[test]
fn registry_order() {
    let names: Vec<&str> = RULES.iter().map(|(name, _)| *name).collect();
    assert_eq!(names, EXPECTED_ORDER);
}

#[test]
fn passes_by_default() {
    passes(&base());
}

#[test]
fn case_not_cancelled() {
    let mut req = base();
    req["proposal"]["args"] = json!([]);
    push(&mut req, json!({"kind": "case_cancelled", "body": {}}));
    denied(&req, "case_cancelled", "case.not_cancelled");
}

#[test]
fn proposal_shape() {
    let mut req = base();
    req["proposal"]["args"] = json!([]);
    denied(&req, "invalid_proposal_shape", "proposal.shape");
    let mut req = base();
    req["proposal"]["roles"] = json!("operator");
    denied(&req, "invalid_proposal_shape", "proposal.shape");
}

#[test]
fn contract_action_listed() {
    let mut req = base();
    req["proposal"]["action"] = json!("missing");
    denied(&req, "action_not_in_contract", "contract.action_listed");
}

#[test]
fn policy_action_listed() {
    let mut req = base();
    req["policy"]["actions"] = json!({});
    denied(&req, "action_not_in_global_policy", "policy.action_listed");
}

#[test]
fn action_installed() {
    let mut req = base();
    req["installed_actions"] = json!([]);
    denied(&req, "action_not_installed", "action.installed");
}

#[test]
fn actor_role() {
    let mut req = base();
    req["proposal"]["roles"] = json!(["guest"]);
    denied(&req, "actor_role_missing", "actor.role");
}

fn site_resolution() -> J {
    json!({"site": {"blocks_actions": ["review"], "result": {"key": "request", "source": "requisitions", "value_path": "site_id", "identity_path": "id"}}})
}

#[test]
fn resolution_current() {
    let mut req = base();
    req["contract"]["resolutions"] = site_resolution();
    push(
        &mut req,
        json!({"kind": "resolution_requested", "body": {"id": "t1", "key": "site", "record_key": "REQ"}}),
    );
    denied(&req, "resolution_open:site", "resolution.current");
    push(
        &mut req,
        json!({"kind": "resolution_completed", "body": {"task_id": "t1", "choice": "DC"}}),
    );
    denied(&req, "resolution_changed:site", "resolution.current");
    push(
        &mut req,
        observed(
            "request",
            "requisitions",
            json!({"site_id": "DC", "id": "REQ"}),
            true,
            1_000_000.0,
        ),
    );
    passes(&req);
}

#[test]
fn resolution_inner_order() {
    // Raw JSON so that the order of "site" and "quote" is the one written.
    let line = concat!(
        r#"{"apiVersion":"admission.syberlabs.space/v0alpha1","kind":"AdmissionRequest","#,
        r#""contract":{"actions":{"review":{}},"resolutions":{"#,
        r#""site":{"blocks_actions":["review"],"result":{"key":"request","source":"requisitions","value_path":"site_id","identity_path":"id"}},"#,
        r#""quote":{"blocks_actions":["review"],"result":{"key":"quote","source":"supplier","value_path":"id","identity_path":"request_id"}}"#,
        r#"},"input_bindings":{}},"#,
        r#""policy":{"actions":{"review":{"roles":["operator"]}}},"#,
        r#""history":[{"kind":"resolution_requested","body":{"id":"site-task","key":"site","record_key":"REQ"}},"#,
        r#"{"kind":"resolution_completed","body":{"task_id":"site-task","choice":"DC"}},"#,
        r#"{"kind":"resolution_requested","body":{"id":"quote-task","key":"quote","record_key":"REQ"}}],"#,
        r#""proposal":{"id":"p1","action":"review","args":{},"actor":"operator","roles":["operator"],"origin":"human"},"#,
        r#""now":1000000.0,"installed_actions":["review"]}"#
    );
    let out = send(line);
    assert_eq!(out["reason"], "resolution_changed:site", "{out}");
}

#[test]
fn effect_not_completed() {
    let mut req = base();
    push(
        &mut req,
        json!({"kind": "effect_succeeded", "body": {"action": "review"}}),
    );
    denied(&req, "action_already_completed", "effect.not_completed");
    let mut req = base();
    push(
        &mut req,
        json!({"kind": "reconciled", "body": {"action": "review", "success": true, "proof": {"verified": true, "external_id": "x", "response_digest": "d"}}}),
    );
    denied(&req, "action_already_completed", "effect.not_completed");
}

#[test]
fn effect_unresolved() {
    let mut req = base();
    push(
        &mut req,
        json!({"kind": "effect_unknown", "body": {"action": "review", "proposal_id": "old"}}),
    );
    denied(&req, "effect_unresolved:review", "effect.unresolved");
    let mut req = base();
    push(
        &mut req,
        json!({"kind": "proposed", "body": {"id": "old", "action": "review"}}),
    );
    push(
        &mut req,
        json!({"kind": "effect_started", "body": {"action": "review", "proposal_id": "old"}}),
    );
    denied(&req, "effect_unresolved:review", "effect.unresolved");
    push(
        &mut req,
        json!({"kind": "effect_rejected", "body": {"action": "review", "proposal_id": "old"}}),
    );
    passes(&req);
}

#[test]
fn limits_amount() {
    let mut req = base();
    req["policy"]["actions"]["review"]["max_amount"] = json!(10);
    denied(&req, "amount_required", "limits.amount");
    req["proposal"]["args"]["amount"] = json!(true);
    denied(&req, "amount_required", "limits.amount");
    req["proposal"]["args"]["amount"] = json!(11);
    denied(&req, "amount_exceeds_limit", "limits.amount");
    req["proposal"]["args"]["amount"] = json!(-1);
    denied(&req, "amount_exceeds_limit", "limits.amount");
    req["proposal"]["args"]["amount"] = json!(10.0);
    passes(&req);
    req["proposal"]["args"]["amount"] = json!("NAN-SENTINEL");
    let line = req.to_string().replace("\"NAN-SENTINEL\"", "NaN");
    assert_eq!(send(&line)["reason"], "amount_required");
}

#[test]
fn limits_amount_global_before_local() {
    let mut req = base();
    req["contract"]["actions"]["review"]["max_amount"] = json!(100);
    req["policy"]["actions"]["review"]["max_amount"] = json!(40);
    req["proposal"]["args"] = json!({"amount": 50});
    denied(&req, "amount_exceeds_limit", "limits.amount");
}

#[test]
fn effect_prior() {
    let mut req = base();
    req["contract"]["actions"]["review"]["requires_effect"] = json!("other");
    denied(&req, "required_prior_effect_missing", "effect.prior");
    push(
        &mut req,
        json!({"kind": "effect_succeeded", "body": {"action": "other"}}),
    );
    passes(&req);
}

#[test]
fn facts_required() {
    let mut req = base();
    req["contract"]["actions"]["review"]["required_facts"] =
        json!([{"key": "part", "source": "inventory"}]);
    denied(&req, "missing_fact:part", "facts.required");
    push(
        &mut req,
        observed("part", "user", json!("P"), true, 1_000_000.0),
    );
    denied(&req, "untrusted_fact_source:part", "facts.required");

    let mut req = base();
    req["contract"]["actions"]["review"]["required_facts"] =
        json!([{"key": "part", "source": "inventory", "verified": true}]);
    push(
        &mut req,
        observed("part", "inventory", json!("P"), false, 1_000_000.0),
    );
    denied(&req, "source_verification_required:part", "facts.required");

    let mut req = base();
    req["contract"]["actions"]["review"]["required_facts"] =
        json!([{"key": "part", "source": "inventory", "verified": true, "max_age_seconds": 10}]);
    push(
        &mut req,
        observed("part", "inventory", json!("P"), true, 0.0),
    );
    denied(&req, "stale_fact:part", "facts.required");

    // Integer `at` is microseconds: 999_995 s is 5 s old.
    let mut req = base();
    req["contract"]["actions"]["review"]["required_facts"] =
        json!([{"key": "part", "source": "inventory", "max_age_seconds": 10}]);
    push(
        &mut req,
        json!({"kind": "observed", "at": 999_995_000_000i64, "body": {"key": "part", "source": "inventory", "value": "P"}}),
    );
    passes(&req);
}

#[test]
fn facts_inner_order() {
    let mut req = base();
    req["contract"]["actions"]["review"]["required_facts"] = json!([
        {"key": "a", "source": "inventory", "verified": true, "max_age_seconds": 10},
        {"key": "b", "source": "inventory"}
    ]);
    push(&mut req, observed("a", "inventory", json!("P"), true, 0.0));
    denied(&req, "stale_fact:a", "facts.required");
}

fn economic(reserved: J) -> J {
    let mut req = base();
    req["contract"]["actions"] = json!({"pay": {"arguments": {"amount_units": "fact:quote.amount"},
        "required_facts": [{"key": "quote", "source": "supplier", "verified": true}]}});
    req["policy"]["actions"] = json!({"pay": {"roles": ["operator"], "economic": {"budget_id": "ops", "asset": "USD",
        "rail": "card", "counterparties": ["acme"], "budget_units": "1000", "max_amount_units": "500"}}});
    req["history"] = json!([{"kind": "observed", "at": 1_000_000.0, "hash": "hq",
        "body": {"key": "quote", "source": "supplier", "value": {"amount": "100"}, "verified": true}}]);
    req["proposal"] = json!({"id": "p1", "action": "pay", "args": {"operation": "transfer", "amount_units": "100",
        "asset": "USD", "counterparty": "acme", "purpose": "parts", "evidence": ["hq"], "expires_at": 1_000_060.0},
        "actor": "operator", "roles": ["operator"], "origin": "human"});
    req["installed_actions"] = json!(["pay"]);
    req["action_configs"] = json!({"pay": {"kind": "economic_http", "operation": "transfer", "asset": "USD",
        "rail": "card", "counterparty": "acme"}});
    req["budget_reserved"] = reserved;
    req
}

#[test]
fn economic_reserve() {
    let mut req = base();
    req["policy"]["actions"]["review"]["economic"] = json!({"budget_id": "ops"});
    denied(&req, "economic_adapter_required", "economic.reserve");

    passes(&economic(json!(null)));
    passes(&economic(
        json!([{"budget_id": "ops", "asset": "USD", "amount": 900}]),
    ));
    denied(
        &economic(json!([{"budget_id": "ops", "asset": "USD", "amount": 950}])),
        "economic_budget_exceeded",
        "economic.reserve",
    );
    denied(
        &economic(json!([{"budget_id": "ops", "asset": "USD", "amount": true}])),
        "economic_policy_invalid",
        "economic.reserve",
    );

    let mut req = economic(json!(null));
    req["proposal"]["args"]["amount_units"] = json!("600");
    denied(&req, "economic_limit_exceeded", "economic.reserve");
    let mut req = economic(json!(null));
    req["proposal"]["args"]["purpose"] = json!("   ");
    denied(&req, "economic_purpose_required", "economic.reserve");
    let mut req = economic(json!(null));
    req["proposal"]["args"]["expires_at"] = json!(1_003_601.0);
    denied(&req, "economic_expired", "economic.reserve");
    let mut req = economic(json!(null));
    req["proposal"]["args"]["evidence"] = json!(["other"]);
    denied(&req, "economic_evidence_mismatch", "economic.reserve");

    // The callable's answer for this pair was not precomputed.
    assert_eq!(error_code(&economic(json!([])).to_string()), "unsupported");
}

#[test]
fn bindings_inputs() {
    let mut req = base();
    req["contract"]["input_bindings"] = json!({"part": "fact:part"});
    push(
        &mut req,
        json!({"kind": "case_created", "body": {"inputs": {"part": "P-104"}}}),
    );
    push(
        &mut req,
        observed("part", "inventory", json!("P-999"), true, 1_000_000.0),
    );
    denied(&req, "input_provenance:part", "bindings.inputs");
    push(
        &mut req,
        observed("part", "inventory", json!("P-104"), true, 1_000_000.0),
    );
    passes(&req);
}

#[test]
fn bindings_arguments() {
    let mut req = base();
    req["contract"]["actions"]["review"]["arguments"] = json!({"part": "fact:part"});
    req["proposal"]["args"] = json!({"part": "P-999"});
    push(
        &mut req,
        observed("part", "inventory", json!("P-104"), true, 1_000_000.0),
    );
    denied(&req, "argument_provenance:part", "bindings.arguments");
    req["proposal"]["args"] = json!({"part": "P-104"});
    passes(&req);
}

fn evolution(checks: &[&str], priced: bool) -> J {
    let mut declared = Map::new();
    for name in checks {
        declared.insert(name.to_string(), json!({"argv": ["true"]}));
    }
    let budget = if priced {
        json!({"max_candidates": 4, "max_seconds": 60, "max_dollars": 1.0, "strict": true,
               "prices": {"m": {"input_per_million": 3, "output_per_million": 15}}})
    } else {
        json!({"max_candidates": 4})
    };
    json!({"scope": {"paths": ["src/"]}, "operators": ["patch"], "budget": budget,
           "evaluation": {"checks": declared, "required": checks, "max_age_seconds": 60},
           "promotion": {"action": "promote", "roles": ["developer"]}})
}

fn promote(evolution: J, history: Vec<J>) -> J {
    let mut req = base();
    req["contract"]["actions"] = json!({"promote": {}});
    req["contract"]["evolution"] = evolution;
    req["policy"]["actions"] = json!({"promote": {"roles": ["developer", "model", "reviewer"]}});
    req["installed_actions"] = json!(["promote"]);
    req["proposal"] = json!({"id": "p1", "action": "promote", "args": {"candidate": "c1", "commit": hex('a'), "base": hex('c')},
                             "actor": "operator", "roles": ["developer"], "origin": "human"});
    req["history"] = J::Array(history);
    req
}

fn candidate(extra: J) -> J {
    let mut body = json!({"id": "c1", "commit": hex('a'), "tree": hex('b'), "base": hex('c'), "parents": [],
        "operator": "patch", "provider": {"name": "p", "revision": "1"}, "changed_paths": ["src/a.py"],
        "scope_violations": [], "limit_violations": [], "diff": {"digest": "d".repeat(64), "bytes": 1, "files": 1},
        "signal": null, "note": "", "actor": "host"});
    if let J::Object(extra) = extra {
        for (name, value) in extra {
            body.as_object_mut().expect("body").insert(name, value);
        }
    }
    json!({"kind": "candidate_registered", "at": 1_000_000.0, "hash": "h", "body": body})
}

fn evaluation(at: f64, states: &[(&str, &str)]) -> J {
    let checks: Vec<J> = states
        .iter()
        .map(|(name, state)| {
            let code = if *state == "passed" { 0 } else { 1 };
            json!({"name": name, "state": state, "exit_code": code, "duration_ms": 1,
                   "output_digest": "0".repeat(64), "output_tail": ""})
        })
        .collect();
    json!({"kind": "candidate_evaluated", "at": at, "hash": "e",
           "body": {"candidate": "c1", "commit": hex('a'), "tree": hex('b'), "evaluator": "host", "checks": checks}})
}

fn critic_observed(high: i64) -> J {
    json!({"kind": "observed", "at": 1_000_000.0, "hash": "o", "body": {"key": "critic", "source": "check:critic",
        "version": "0".repeat(64), "actor": "syberlabs.host", "verified": true,
        "value": {"candidate": "c1", "check": "critic", "reviewer": {"name": "rules", "revision": "1"},
                  "counts": {"high": high, "medium": 0, "low": 0}, "findings_digest": "0".repeat(64), "findings": []}}})
}

fn finished(dollars: f64, unknown: &[&str]) -> J {
    json!({"kind": "search_finished", "at": 1_000_000.0, "hash": "s", "body": {"id": "s1", "stopped": "completed",
        "candidates": ["c1"], "recommended": [], "evaluations": 1, "elapsed_ms": 5, "error": null, "actor": "host",
        "spend": {"dollars": dollars, "seconds": 0.005, "evaluations": 1, "candidates": 1, "host_observed": true,
                  "unknown_models": unknown}}})
}

#[test]
fn candidate_promotable() {
    let evo = evolution(&["tests", "lint"], false);
    let both = [("tests", "passed"), ("lint", "passed")];
    let mut cases = Vec::new();
    let mut req = promote(evo.clone(), vec![]);
    req["proposal"]["roles"] = json!(["developer", "model"]);
    req["proposal"]["origin"] = json!("model");
    cases.push(("candidate_promotion_origin", req));
    let mut req = promote(evo.clone(), vec![]);
    req["proposal"]["roles"] = json!(["reviewer"]);
    cases.push(("candidate_promotion_role", req));
    let mut req = promote(evo.clone(), vec![]);
    req["proposal"]["args"] = json!({"candidate": "c1"});
    cases.push(("candidate_args_invalid", req));
    cases.push(("candidate_unknown", promote(evo.clone(), vec![])));
    cases.push((
        "candidate_mismatch",
        promote(evo.clone(), vec![candidate(json!({"commit": hex('f')}))]),
    ));
    cases.push((
        "candidate_out_of_scope",
        promote(
            evo.clone(),
            vec![candidate(json!({"scope_violations": ["setup.py"]}))],
        ),
    ));
    cases.push((
        "candidate_not_evaluated",
        promote(evo.clone(), vec![candidate(json!({}))]),
    ));
    cases.push((
        "candidate_check_missing:lint",
        promote(
            evo.clone(),
            vec![
                candidate(json!({})),
                evaluation(1_000_000.0, &[("tests", "passed")]),
            ],
        ),
    ));
    cases.push((
        "candidate_check_failed:tests",
        promote(
            evo.clone(),
            vec![
                candidate(json!({})),
                evaluation(1_000_000.0, &[("tests", "failed"), ("lint", "passed")]),
            ],
        ),
    ));
    cases.push((
        "candidate_evidence_stale",
        promote(
            evo.clone(),
            vec![candidate(json!({})), evaluation(0.0, &both)],
        ),
    ));
    for (reason, req) in &cases {
        denied(req, reason, "candidate.promotable");
    }
    passes(&promote(
        evo,
        vec![candidate(json!({})), evaluation(1_000_000.0, &both)],
    ));
}

#[test]
fn critic_no_high_finding() {
    let evo = evolution(&["tests", "critic"], false);
    let history = vec![
        candidate(json!({})),
        evaluation(1_000_000.0, &[("tests", "passed"), ("critic", "passed")]),
    ];
    denied(
        &promote(evo.clone(), history.clone()),
        "critic_observation_missing:critic",
        "critic.no_high_finding",
    );
    let mut high = history.clone();
    high.push(critic_observed(1));
    denied(
        &promote(evo.clone(), high),
        "high_finding:critic:1",
        "critic.no_high_finding",
    );
    let mut clean = history;
    clean.push(critic_observed(0));
    passes(&promote(evo, clean));
}

#[test]
fn budget_rules() {
    let evo = evolution(&["tests"], true);
    let eval = evaluation(1_000_000.0, &[("tests", "passed")]);
    let within = json!({"dollars": 0.4, "seconds": 2.5, "host_observed": true});
    denied(
        &promote(evo.clone(), vec![candidate(json!({})), eval.clone()]),
        "spend_unrecorded:c1",
        "budget.search",
    );
    denied(
        &promote(
            evo.clone(),
            vec![
                candidate(json!({"spend": {"dollars": 0.4, "seconds": 61, "host_observed": true}})),
                eval.clone(),
            ],
        ),
        "search_over_budget:seconds",
        "budget.search",
    );
    denied(
        &promote(
            evo.clone(),
            vec![
                candidate(
                    json!({"spend": {"dollars": 1.5, "seconds": 2.5, "host_observed": true}}),
                ),
                eval.clone(),
            ],
        ),
        "search_over_budget:dollars",
        "budget.search",
    );
    denied(
        &promote(
            evo.clone(),
            vec![
                candidate(json!({"spend": within})),
                eval.clone(),
                finished(0.4, &[]),
                finished(0.7, &[]),
            ],
        ),
        "over_budget:dollars",
        "budget.promotion",
    );
    denied(
        &promote(
            evo.clone(),
            vec![
                candidate(json!({"spend": within})),
                eval.clone(),
                finished(0.4, &["other"]),
            ],
        ),
        "unknown_spend:other",
        "budget.promotion",
    );
    passes(&promote(
        evo,
        vec![
            candidate(json!({"spend": within})),
            eval,
            finished(0.4, &[]),
        ],
    ));
}

#[test]
fn approval_required() {
    let mut req = base();
    req["policy"]["actions"]["review"]["approval_role"] = json!("manager");
    expect(
        &req,
        "needs_approval",
        "approval_required:manager",
        "approval.required",
    );
    let args_hash = digest(&parse("{}").expect("json"));
    push(
        &mut req,
        json!({"kind": "approved", "body": {"proposal_id": "p1", "role": "manager", "args_hash": "stale"}}),
    );
    expect(
        &req,
        "needs_approval",
        "approval_required:manager",
        "approval.required",
    );
    push(
        &mut req,
        json!({"kind": "approved", "body": {"proposal_id": "p1", "role": "manager", "args_hash": args_hash}}),
    );
    passes(&req);
}

#[test]
fn reference_raises_is_an_error() {
    let mut req = base();
    req["proposal"]
        .as_object_mut()
        .expect("proposal")
        .remove("args");
    assert_eq!(error_code(&req.to_string()), "reference_raises");
    let mut req = base();
    req["proposal"]["action"] = json!(["review"]);
    assert_eq!(error_code(&req.to_string()), "reference_raises");
}

#[test]
fn canonical_and_digest() {
    let value = parse(r#"{"b":1,"a":[1.0,true,null,"é\n",-0.0]}"#).expect("json");
    assert_eq!(
        canonical(&value),
        r#"{"a":[1.0,true,null,"é\n",-0.0],"b":1}"#
    );
    assert_eq!(
        digest(&parse("{}").expect("json")),
        "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"
    );
    for (f, text) in [
        (0.1, "0.1"),
        (1e16, "1e+16"),
        (1e15, "1000000000000000.0"),
        (1e-5, "1e-05"),
        (0.0001, "0.0001"),
        (123456789012345680.0, "1.2345678901234568e+17"),
        (-0.0, "-0.0"),
        (2.5, "2.5"),
    ] {
        assert_eq!(float_repr(f), text);
    }
}

#[test]
fn wire_errors() {
    let mut req = base();
    req["apiVersion"] = json!("admission.syberlabs.space/v9");
    assert_eq!(error_code(&req.to_string()), "version_mismatch");
    let mut req = base();
    req.as_object_mut().expect("request").remove("apiVersion");
    assert_eq!(error_code(&req.to_string()), "version_mismatch");
    let mut req = base();
    req["extra"] = json!(1);
    assert_eq!(error_code(&req.to_string()), "unknown_field");
    let mut req = base();
    req["kind"] = json!("AdmissionDecision");
    assert_eq!(error_code(&req.to_string()), "malformed");
    let mut req = base();
    req.as_object_mut().expect("request").remove("contract");
    assert_eq!(error_code(&req.to_string()), "malformed");
    let mut req = base();
    req["installed_actions"] = json!([["review"]]);
    assert_eq!(error_code(&req.to_string()), "malformed");
    assert_eq!(error_code("{"), "malformed");
    assert_eq!(error_code(""), "malformed");
    assert_eq!(error_code("   "), "malformed");
    assert_eq!(error_code("[]"), "malformed");
    assert_eq!(error_code("{\"a\":1} x"), "malformed");
    let big = base()
        .to_string()
        .replace("1000000.0", "18446744073709551616");
    assert_eq!(error_code(&big), "unsupported");
    let surrogate = base().to_string().replace("\"p1\"", "\"\\ud800\"");
    assert_eq!(error_code(&surrogate), "unsupported");
}

fn simple(action: &str, role: &str, amount: i64, max: i64) -> J {
    let mut local = Map::new();
    local.insert(action.to_string(), json!({"max_amount": max}));
    let mut global = Map::new();
    global.insert(action.to_string(), json!({"roles": [role]}));
    let mut req = base();
    req["contract"]["actions"] = J::Object(local);
    req["policy"]["actions"] = J::Object(global);
    req["installed_actions"] = json!([action]);
    req["proposal"]["action"] = json!(action);
    req["proposal"]["roles"] = json!([role]);
    req["proposal"]["args"] = json!({"amount": amount});
    req
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn any_line_gets_one_response(line in "(?s).{0,256}") {
        let first = handle_line(&line);
        prop_assert_eq!(&first, &handle_line(&line));
        let out: J = serde_json::from_str(&first).expect("JSON");
        prop_assert!(out["kind"] == "AdmissionDecision" || out["kind"] == "AdmissionError");
    }

    #[test]
    fn schema_valid_requests_decide_the_same_way(
        action in "[a-z]{1,8}", role in "[a-z]{1,8}", amount in any::<i64>(), max in any::<i64>()
    ) {
        let line = simple(&action, &role, amount, max).to_string();
        let first = handle_line(&line);
        prop_assert_eq!(&first, &handle_line(&line));
        let out: J = serde_json::from_str(&first).expect("JSON");
        prop_assert_eq!(out["kind"].as_str(), Some("AdmissionDecision"));
        let expected = if amount > max || amount < 0 { "amount_exceeds_limit" } else { "all_checks_passed" };
        prop_assert_eq!(out["reason"].as_str(), Some(expected));
    }
}
