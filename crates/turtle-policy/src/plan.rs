//! Machine-readable enforcement plan. P0 never claims runtime enforcement.

use serde::{Deserialize, Serialize};

use crate::digest::policy_digest;
use crate::grant::TurtlePolicy;
use crate::CLAIM_CEILING;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EnforcementStatus {
    Enforced,
    Unsupported,
    NotRequested,
    ExternalAssumption,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnforcementRequirement {
    pub constraint_id: String,
    pub plane: String,
    pub mechanism: String,
    pub backend_version: Option<String>,
    pub status: EnforcementStatus,
    pub test_profile: Option<String>,
    pub limitation: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnforcementPlan {
    pub policy_digest: String,
    pub claim_ceiling: String,
    pub requirements: Vec<EnforcementRequirement>,
}

/// (constraint id, plane, mechanism). None of these is deployed in P0.
const UNSUPPORTED: [(&str, &str, &str); 8] = [
    ("grants", "policy", "semantic-check-only"),
    ("attenuation", "policy", "semantic-check-only"),
    ("budgets", "accounting", "in-memory-simulated-ledger"),
    ("filesystem", "sandbox", "snapshot-and-writable-subtrees"),
    ("network", "sandbox", "broker-only-dataplane"),
    ("credentials", "broker", "driver-held-bindings"),
    ("mcp", "broker", "typed-tool-gateway"),
    ("occupancy", "cgroup", "memory-pid-cpu"),
];

const NO_MUTATION: (&str, &str, &str) = ("external-mutations", "policy", "no-mutation-grant");

pub fn enforcement_plan(policy: &TurtlePolicy) -> EnforcementPlan {
    let digest = policy_digest(policy).map_or_else(|_| "unknown".to_string(), |d| d.hex());
    let mut requirements: Vec<_> = UNSUPPORTED
        .iter()
        .map(|row| req(*row, EnforcementStatus::Unsupported))
        .collect();
    if policy.filesystem.writable_subtrees.is_empty()
        && policy.limits.domain.external_mutations == 0
    {
        requirements.push(req(NO_MUTATION, EnforcementStatus::NotRequested));
    }
    EnforcementPlan {
        policy_digest: digest,
        claim_ceiling: CLAIM_CEILING.to_string(),
        requirements,
    }
}

fn req(
    (constraint_id, plane, mechanism): (&str, &str, &str),
    status: EnforcementStatus,
) -> EnforcementRequirement {
    EnforcementRequirement {
        constraint_id: constraint_id.to_string(),
        plane: plane.to_string(),
        mechanism: mechanism.to_string(),
        backend_version: None,
        status,
        test_profile: None,
        limitation: "not deployed in P0".to_string(),
    }
}
