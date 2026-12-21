use std::io::{self, Read, Write};
use std::process::ExitCode;
use tera_rrj_autonomous_v2::local_document_plan::{MAX_INPUT_BYTES, run};

fn main() -> ExitCode {
    if std::env::args_os().len() != 1 {
        eprintln!("Usage: run-document-plan < UTF-8 text");
        return ExitCode::from(2);
    }
    let mut bytes = Vec::new();
    if io::stdin()
        .lock()
        .take((MAX_INPUT_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .is_err()
        || bytes.len() > MAX_INPUT_BYTES
    {
        eprintln!("Document could not be read or exceeds 32 KiB");
        return ExitCode::FAILURE;
    }
    let Ok(text) = std::str::from_utf8(&bytes) else {
        eprintln!("Document is not valid UTF-8");
        return ExitCode::FAILURE;
    };
    let Ok(result) = run(text, 3) else {
        eprintln!("Document plan did not finish");
        return ExitCode::FAILURE;
    };
    let mut stdout = io::stdout().lock();
    if serde_json::to_writer(&mut stdout, &result).is_err() || writeln!(stdout).is_err() {
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
