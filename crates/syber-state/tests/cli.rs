use std::io::Write;
use std::process::{Command, Stdio};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_syber-state")
}

fn run(input: &str) -> std::process::Output {
    let mut child = Command::new(bin())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn syber-state");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn empty_stdin_prints_genesis() {
    let output = run("");
    assert!(output.status.success(), "{output:?}");
    let line = std::str::from_utf8(&output.stdout).unwrap();
    let snapshot: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
    assert_eq!(snapshot["rev"], 0);
    assert_eq!(
        snapshot["head_hash"],
        "0000000000000000000000000000000000000000000000000000000000000000"
    );
    assert_eq!(snapshot["state"], serde_json::json!({}));
    assert_eq!(line.trim().lines().count(), 1);
}

#[test]
fn one_set_event_prints_snapshot() {
    let zeros = "0".repeat(64);
    let input = format!(
        r#"{{"apiVersion":"state.syberlabs.space/v0alpha1","rev":1,"prev_hash":"{zeros}","kind":"set","payload":{{"key":"a","value":1}}}}"#
    );
    let output = run(&input);
    assert!(output.status.success(), "{output:?}");
    let stdout = std::str::from_utf8(&output.stdout).unwrap();
    assert_eq!(stdout.lines().count(), 1, "{stdout}");
    let snapshot: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap();
    assert_eq!(snapshot["apiVersion"], "state.syberlabs.space/v0alpha1");
    assert_eq!(snapshot["rev"], 1);
    assert_eq!(snapshot["state"]["a"], 1);
}

#[test]
fn bad_event_prints_one_error_line() {
    let output = run("{\"apiVersion\":\"state.syberlabs.space/v0alpha1\",\"rev\":2,\"prev_hash\":\"0000000000000000000000000000000000000000000000000000000000000000\",\"kind\":\"set\",\"payload\":{\"key\":\"a\",\"value\":1}}\n");
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let stdout = std::str::from_utf8(&output.stdout).unwrap();
    assert_eq!(stdout.lines().count(), 1, "{stdout}");
    let err: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap();
    assert_eq!(err["code"], "rev");
    assert_eq!(err["apiVersion"], "state.syberlabs.space/v0alpha1");
}
