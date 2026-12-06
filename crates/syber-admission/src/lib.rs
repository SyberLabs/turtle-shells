//! Admission kernel for SyberWork: a port of A1 `admit` from `syberlabs/admission.py`
//! at SyberWork@f5f4a1b6447c5f2595852538eff5e6abe945fc5f, with the call closure it needs
//! (evolution, critic, economic, evidence, clock, values, canonical).
//!
//! The kernel decides only. It executes no effect and writes no history.
//!
//! Documents are `Value`s with Python's JSON data model (int and float stay distinct,
//! NaN and infinities are representable, dicts keep insertion order). The `py` module
//! reproduces each Python operation the reference performs on them, including the inputs
//! on which Python raises: those return `AdmissionError::ReferenceRaises`. A construct this
//! port does not reproduce returns `AdmissionError::Unsupported` for exactly the inputs
//! that reach it.

pub mod admission;
pub mod critic;
pub mod economic;
pub mod evidence;
pub mod evolution;
pub mod py;
pub mod value;
pub mod wire;

pub use admission::{admit, AdmissionContext, Decision, Reservation, Rule, Status, RULES};
pub use value::Value;

pub const API_VERSION: &str = "admission.syberlabs.space/v0alpha1";

pub type R<T> = Result<T, AdmissionError>;

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum AdmissionError {
    /// `apiVersion` is missing or is not `API_VERSION`.
    #[error("{0}")]
    VersionMismatch(String),
    /// A top-level request field the kernel does not own.
    #[error("{0}")]
    UnknownField(String),
    /// The line is not a request in the wire grammar.
    #[error("{0}")]
    Malformed(String),
    /// An input this port does not reproduce faithfully.
    #[error("{what}")]
    Unsupported { what: String },
    /// The Python reference raises on this context. The message names the exception.
    #[error("{0}")]
    ReferenceRaises(String),
    /// A kernel failure (a bug). Never a decision.
    #[error("{0}")]
    Internal(String),
}

impl AdmissionError {
    pub fn code(&self) -> &'static str {
        match self {
            AdmissionError::VersionMismatch(_) => "version_mismatch",
            AdmissionError::UnknownField(_) => "unknown_field",
            AdmissionError::Malformed(_) => "malformed",
            AdmissionError::Unsupported { .. } => "unsupported",
            AdmissionError::ReferenceRaises(_) => "reference_raises",
            AdmissionError::Internal(_) => "internal_error",
        }
    }
}

pub(crate) fn raises(kind: &str, detail: impl std::fmt::Display) -> AdmissionError {
    AdmissionError::ReferenceRaises(format!("{kind}: {detail}"))
}

pub(crate) fn unsupported(what: impl Into<String>) -> AdmissionError {
    AdmissionError::Unsupported { what: what.into() }
}
