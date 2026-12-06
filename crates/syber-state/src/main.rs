//! Read NDJSON state events on stdin and print the folded snapshot.

#![forbid(unsafe_code)]

use std::io::{self, Read};
use std::process::ExitCode;

use syber_state::{fold_ndjson, StateError, API_VERSION};

fn main() -> ExitCode {
    let mut input = String::new();
    if let Err(err) = io::stdin().read_to_string(&mut input) {
        return print_line(
            &StateError::new("message", err.to_string()),
            ExitCode::from(1),
        );
    }
    match fold_ndjson(&input) {
        Ok(snapshot) => print_line(&snapshot, ExitCode::SUCCESS),
        Err(err) => print_line(&err, ExitCode::from(1)),
    }
}

fn print_line(value: &impl serde::Serialize, code: ExitCode) -> ExitCode {
    match serde_json::to_string(value) {
        Ok(line) => {
            println!("{line}");
            code
        }
        Err(err) => {
            println!(
                "{}",
                serde_json::json!({
                    "apiVersion": API_VERSION,
                    "code": "message",
                    "message": err.to_string(),
                })
            );
            ExitCode::from(1)
        }
    }
}
