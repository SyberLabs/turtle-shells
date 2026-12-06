//! Conservative one-parent-clause subsumption. Unions are rejected.

use crate::constraints::{Constraint, ConstraintSet};
use crate::grant::{ClauseEffect, EffectiveGrant, GrantClause};
use crate::reason::{Denial, ReasonCode, Rule};

pub fn check_attenuation(parent: &EffectiveGrant, child: &EffectiveGrant) -> Result<(), Denial> {
    let (c, p) = (child, parent);
    Denial::first_broken(&[
        (
            c.identity.root_id != p.identity.root_id,
            ReasonCode::EIdentity,
            "child root_id does not match parent root",
        ),
        (
            c.identity.parent_id.as_deref() != Some(p.identity.id.as_str()),
            ReasonCode::EIdentity,
            "child parent_id does not match parent id",
        ),
        (
            c.delegation.max_depth > p.delegation.max_depth.saturating_sub(1),
            ReasonCode::EDepth,
            "child delegation depth exceeds remaining ancestor capacity",
        ),
    ])?;
    Denial::first_broken(&widening_rules(c, p))?;
    match c
        .clauses
        .iter()
        .find(|clause| !p.clauses.iter().any(|pc| clause_subsumes(pc, clause)))
    {
        Some(clause) => Err(Denial::new(
            ReasonCode::EDelegationWidens,
            format!(
                "no single parent clause subsumes child clause `{}`",
                clause.id
            ),
        )),
        None => Ok(()),
    }
}

/// Ceilings a child may lower but never raise.
fn widening_rules(c: &EffectiveGrant, p: &EffectiveGrant) -> [Rule<'static>; 6] {
    let (cd, pd) = (&c.limits.domain, &p.limits.domain);
    let widens = ReasonCode::EDelegationWidens;
    [
        (
            c.delegation.max_live_children > p.delegation.max_live_children,
            widens,
            "child live-children ceiling exceeds parent",
        ),
        (
            c.delegation.max_total_descendants > p.delegation.max_total_descendants,
            widens,
            "child descendant ceiling exceeds parent",
        ),
        (
            c.lifetime.max_seconds > p.lifetime.max_seconds,
            widens,
            "child lifetime exceeds parent",
        ),
        (
            matches!((c.lifetime.expires_at, p.lifetime.expires_at), (Some(ce), Some(pe)) if ce > pe),
            widens,
            "child expires later than parent",
        ),
        (
            c.lifetime.expires_at.is_none() && p.lifetime.expires_at.is_some(),
            widens,
            "child removes parent expiry",
        ),
        (
            cd.provider_attempts > pd.provider_attempts
                || cd.external_mutations > pd.external_mutations
                || cd.inference_output_tokens > pd.inference_output_tokens
                || cd.outbound_payload_bytes > pd.outbound_payload_bytes,
            widens,
            "child domain budget exceeds parent",
        ),
    ]
}

pub fn clause_subsumes(parent: &GrantClause, child: &GrantClause) -> bool {
    let effect_ok = !(child.effect == ClauseEffect::Permit && parent.effect == ClauseEffect::Deny);
    let credential_ok = child.credential.is_none() || child.credential == parent.credential;
    effect_ok
        && credential_ok
        && child.actions.is_subset(&parent.actions)
        && child.resources.is_subset(&parent.resources)
        && child.recipients.is_subset(&parent.recipients)
        && constraints_subsume(&parent.constraints, &child.constraints)
        && child
            .obligations
            .approval
            .is_stronger_or_equal(parent.obligations.approval)
}

fn constraints_subsume(parent: &ConstraintSet, child: &ConstraintSet) -> bool {
    parent.iter().all(|(name, parent_c)| {
        child
            .get(name)
            .is_some_and(|child_c| constraint_narrower_or_equal(parent_c, child_c))
    })
}

fn constraint_narrower_or_equal(parent: &Constraint, child: &Constraint) -> bool {
    match (parent, child) {
        (Constraint::NumericMax { value: p, .. }, Constraint::NumericMax { value: c, .. }) => {
            c <= p
        }
        (Constraint::NumericMin { value: p, .. }, Constraint::NumericMin { value: c, .. }) => {
            c >= p
        }
        (Constraint::Exact { value: p, .. }, Constraint::Exact { value: c, .. }) => p == c,
        (Constraint::PathSubtrees { paths: p }, Constraint::PathSubtrees { paths: c }) => c
            .iter()
            .all(|child_path| p.iter().any(|parent_path| child_path.is_under(parent_path))),
        (Constraint::Approval { obligation: p }, Constraint::Approval { obligation: c }) => {
            c.is_stronger_or_equal(*p)
        }
        _ => false,
    }
}
