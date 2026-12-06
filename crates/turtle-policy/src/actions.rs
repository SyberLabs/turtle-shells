//! Closed v0 action registry. Unknown actions fail closed.

pub const REGISTERED_ACTIONS: &[&str] = &[
    "inference.generate",
    "github.repository.read",
    "github.repository.write",
    "turtle.delegate",
    "artifact.export",
];

pub fn is_registered_action(action: &str) -> bool {
    REGISTERED_ACTIONS.contains(&action)
}
