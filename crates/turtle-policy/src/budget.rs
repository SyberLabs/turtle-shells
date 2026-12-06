//! Simulated cumulative domain budgets. Occupancy limits are not reserved here.

use std::collections::HashMap;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use crate::grant::DomainBudgets;
use crate::ids::OperationKey;
use crate::reason::{Denial, ReasonCode};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum BudgetMetric {
    ProviderAttempts,
    ExternalMutations,
    InferenceOutputTokens,
    OutboundPayloadBytes,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reservation {
    pub operation_key: OperationKey,
    pub amount: u64,
    pub metric: BudgetMetric,
}

#[derive(Debug)]
struct Inner {
    ceilings: DomainBudgets,
    reserved: HashMap<BudgetMetric, u64>,
    by_key: HashMap<(String, BudgetMetric), u64>,
}

/// Simulated ledger. Reservations are never settled in P0, so nothing is ever "spent".
#[derive(Debug)]
pub struct BudgetLedger {
    inner: Mutex<Inner>,
}

impl BudgetLedger {
    pub fn new(ceilings: DomainBudgets) -> Self {
        Self {
            inner: Mutex::new(Inner {
                ceilings,
                reserved: HashMap::new(),
                by_key: HashMap::new(),
            }),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Reserves `amount` once per (operation key, metric); a retry returns the first reservation.
    pub fn try_reserve(
        &self,
        metric: BudgetMetric,
        amount: u64,
        operation_key: &OperationKey,
    ) -> Result<Reservation, Denial> {
        let reservation = |amount| Reservation {
            operation_key: operation_key.clone(),
            amount,
            metric,
        };
        if amount == 0 {
            return Ok(reservation(0));
        }
        let mut inner = self.lock();
        let key = (operation_key.as_str().to_string(), metric);
        if let Some(existing) = inner.by_key.get(&key) {
            return Ok(reservation(*existing));
        }
        let reserved = inner.reserved.get(&metric).copied().unwrap_or(0);
        if reserved.saturating_add(amount) > ceiling(&inner.ceilings, metric) {
            return Err(Denial::new(
                ReasonCode::EBudget,
                "shared domain budget exhausted",
            ));
        }
        inner.by_key.insert(key, amount);
        *inner.reserved.entry(metric).or_insert(0) += amount;
        Ok(reservation(amount))
    }

    pub fn reserved(&self, metric: BudgetMetric) -> u64 {
        self.lock().reserved.get(&metric).copied().unwrap_or(0)
    }
}
fn ceiling(domain: &DomainBudgets, metric: BudgetMetric) -> u64 {
    match metric {
        BudgetMetric::ProviderAttempts => domain.provider_attempts,
        BudgetMetric::ExternalMutations => domain.external_mutations,
        BudgetMetric::InferenceOutputTokens => domain.inference_output_tokens,
        BudgetMetric::OutboundPayloadBytes => domain.outbound_payload_bytes,
    }
}
