//! Stable public reason codes. Serialized representations are part of the P0 contract.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// Stable, machine-readable denial/error code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
#[allow(clippy::enum_variant_names)] // Codes are specified as E_* in the design contract.
pub enum ReasonCode {
    ESchema,
    EUnknownAction,
    EIdentity,
    ENotActive,
    EAncestorRevoked,
    EExpired,
    EPolicyDeny,
    EResourceOutsideGrant,
    EDisclosure,
    EApprovalRequired,
    EApprovalStale,
    EBudget,
    EDelegationWidens,
    EDepth,
    EUnsupportedEnforcement,
    EDriverDrift,
    EPrecondition,
    EOperationConflict,
    EOutcomeUnknown,
    EAuditUnavailable,
}

impl ReasonCode {
    pub fn retryable(self) -> bool {
        matches!(self, Self::EBudget | Self::EApprovalRequired)
    }
}

/// Writes the stable `E_*` spelling, the same one serde uses.
impl fmt::Display for ReasonCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match serde_json::to_value(self) {
            Ok(serde_json::Value::String(code)) => f.write_str(&code),
            _ => Err(fmt::Error),
        }
    }
}

impl FromStr for ReasonCode {
    type Err = ParseReasonCodeError;

    /// Parses the same spelling that serde writes and `as_str` returns.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        serde_json::from_value(serde_json::Value::String(s.to_string()))
            .map_err(|_| ParseReasonCodeError(s.to_string()))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseReasonCodeError(pub String);

impl fmt::Display for ParseReasonCodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "unknown reason code {}", self.0)
    }
}

impl std::error::Error for ParseReasonCodeError {}

/// Public denial payload. Explanations must not include secrets or unrelated resource identities.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Denial {
    pub code: ReasonCode,
    pub constraint_id: Option<String>,
    pub explanation: String,
    pub retryable: bool,
}

/// A rule that denies with `code` when its flag is true.
pub type Rule<'a> = (bool, ReasonCode, &'a str);

impl Denial {
    /// Denies with the first rule whose flag is true, in list order.
    pub fn first_broken(rules: &[Rule<'_>]) -> Result<(), Denial> {
        match rules.iter().find(|(broken, _, _)| *broken) {
            Some(&(_, code, explanation)) => Err(Denial::new(code, explanation)),
            None => Ok(()),
        }
    }

    pub fn new(code: ReasonCode, explanation: impl Into<String>) -> Self {
        Self {
            code,
            constraint_id: None,
            explanation: explanation.into(),
            retryable: code.retryable(),
        }
    }

    #[must_use]
    pub fn with_constraint(mut self, constraint_id: impl Into<String>) -> Self {
        self.constraint_id = Some(constraint_id.into());
        self
    }
}

/// Evidence for an allow decision. P0 records which clause matched; it is not an enforcement proof.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionEvidence {
    pub clause_id: String,
    pub layer: String,
    pub policy_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "lowercase")]
pub enum Decision {
    Allow(DecisionEvidence),
    Deny(Denial),
}

impl Decision {
    pub fn deny(code: ReasonCode, explanation: impl Into<String>) -> Self {
        Self::Deny(Denial::new(code, explanation))
    }

    pub fn is_allow(&self) -> bool {
        matches!(self, Self::Allow(_))
    }
}
