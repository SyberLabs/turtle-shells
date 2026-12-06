//! stdio NDJSON: one request per input line, one response per output line, flushed per line.
//! Exits on end of input or when stdout closes. Bad input yields an AdmissionError line.

use std::io::{self, BufRead, Write};
use syber_admission::wire::{encode_error, handle_line};
use syber_admission::AdmissionError;

fn main() {
    let stdin = io::stdin();
    let mut input = stdin.lock();
    let stdout = io::stdout();
    let mut output = stdout.lock();
    let mut line = Vec::new();
    loop {
        line.clear();
        match input.read_until(b'\n', &mut line) {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
        if line.last() == Some(&b'\n') {
            line.pop();
        }
        let response = match std::str::from_utf8(&line) {
            Ok(text) => std::panic::catch_unwind(|| handle_line(text)).unwrap_or_else(|_| {
                encode_error(&AdmissionError::Internal("kernel panicked".into()))
            }),
            Err(_) => encode_error(&AdmissionError::Malformed(
                "request line is not UTF-8".into(),
            )),
        };
        let written = output
            .write_all(response.as_bytes())
            .and_then(|()| output.write_all(b"\n"))
            .and_then(|()| output.flush());
        if written.is_err() {
            return;
        }
    }
}
