//! Semantic authority diff. Unclassifiable changes are potentially widening.

use std::collections::BTreeSet;
use std::fmt::Display;

use serde::{Deserialize, Serialize};

use crate::grant::{GrantClause, TurtlePolicy};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffEntry {
    pub dimension: String,
    pub detail: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorityDiff {
    pub widening: Vec<DiffEntry>,
    pub narrowing: Vec<DiffEntry>,
    pub potentially_widening: bool,
}

impl AuthorityDiff {
    fn push(&mut self, wider: bool, dimension: &str, detail: String) {
        let side = if wider {
            &mut self.widening
        } else {
            &mut self.narrowing
        };
        side.push(DiffEntry {
            dimension: dimension.to_string(),
            detail,
        });
    }

    /// For every number here, a higher value grants more authority.
    fn number(&mut self, dimension: &str, old: u64, new: u64) {
        if old != new {
            self.push(new > old, dimension, format!("{old} -> {new}"));
        }
    }

    fn members(&mut self, dimension: &str, old: &[String], new: &[String]) {
        for item in new.iter().filter(|item| !old.contains(item)) {
            self.push(true, dimension, format!("added {item}"));
        }
        for item in old.iter().filter(|item| !new.contains(item)) {
            self.push(false, dimension, format!("removed {item}"));
        }
    }

    fn clause(&mut self, old: &GrantClause, new: &GrantClause) {
        let id = new.id.as_str();
        let sets = [
            ("actions", set_change(&old.actions, &new.actions)),
            ("resources", set_change(&old.resources, &new.resources)),
            ("recipients", set_change(&old.recipients, &new.recipients)),
        ];
        for (dimension, change) in sets {
            if let Some(wider) = change {
                let word = if wider { "widened" } else { "narrowed" };
                self.push(wider, dimension, format!("clause {id} {dimension} {word}"));
            }
        }
        match (&old.credential, &new.credential) {
            (Some(old_c), Some(new_c)) if old_c != new_c => {
                self.push(
                    true,
                    "credentials",
                    format!("clause {id} credential substituted"),
                );
            }
            (None, Some(new_c)) => {
                self.push(
                    true,
                    "credentials",
                    format!("clause {id} added credential {new_c}"),
                );
            }
            (Some(_), None) => {
                self.push(
                    false,
                    "credentials",
                    format!("clause {id} removed credential"),
                );
            }
            _ => {}
        }
    }

    fn clauses(&mut self, old: &[GrantClause], new: &[GrantClause]) {
        for new_clause in new {
            match old.iter().find(|c| c.id == new_clause.id) {
                None => self.push(true, "grants", format!("added clause {}", new_clause.id)),
                Some(old_clause) => self.clause(old_clause, new_clause),
            }
        }
        for old_clause in old.iter().filter(|o| !new.iter().any(|c| c.id == o.id)) {
            self.push(false, "grants", format!("removed clause {}", old_clause.id));
        }
        let unclassified =
            old.len() != new.len() && self.widening.is_empty() && self.narrowing.is_empty();
        if unclassified {
            let detail = "grant clause count changed in an unclassifiable way".to_string();
            self.push(true, "grants", detail);
        }
    }
}

/// `Some(true)` if `new` adds members, `Some(false)` if it only removes some, `None` if equal.
fn set_change<T: Ord>(old: &BTreeSet<T>, new: &BTreeSet<T>) -> Option<bool> {
    if !new.is_subset(old) {
        Some(true)
    } else if !old.is_subset(new) {
        Some(false)
    } else {
        None
    }
}

fn strings<T: Display>(items: impl IntoIterator<Item = T>) -> Vec<String> {
    items.into_iter().map(|item| item.to_string()).collect()
}

pub fn diff_authority(old: &TurtlePolicy, new: &TurtlePolicy) -> AuthorityDiff {
    let mut diff = AuthorityDiff::default();
    let (old_d, new_d) = (&old.limits.domain, &new.limits.domain);
    diff.number(
        "maxSeconds",
        old.lifetime.max_seconds,
        new.lifetime.max_seconds,
    );
    diff.number(
        "providerAttempts",
        old_d.provider_attempts,
        new_d.provider_attempts,
    );
    diff.number(
        "externalMutations",
        old_d.external_mutations,
        new_d.external_mutations,
    );
    diff.number(
        "maxDepth",
        u64::from(old.delegation.max_depth),
        u64::from(new.delegation.max_depth),
    );
    diff.members(
        "childTemplates",
        &strings(&old.delegation.allowed_templates),
        &strings(&new.delegation.allowed_templates),
    );
    diff.members(
        "writePaths",
        &strings(&old.filesystem.writable_subtrees),
        &strings(&new.filesystem.writable_subtrees),
    );
    diff.clauses(&old.clauses, &new.clauses);
    diff.potentially_widening = !diff.widening.is_empty();
    diff
}
