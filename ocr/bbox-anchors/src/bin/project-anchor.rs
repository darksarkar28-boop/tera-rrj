use std::io::{self, Read};
use std::process::ExitCode;
use tera_rrj_bbox_anchors::geometry::{Projection, project_anchor};

const MAX_INPUT: u64 = 8192;

fn main() -> ExitCode {
    let mut payload = Vec::new();
    if io::stdin()
        .lock()
        .take(MAX_INPUT + 1)
        .read_to_end(&mut payload)
        .is_err()
        || payload.len() as u64 > MAX_INPUT
    {
        eprintln!("expected one bounded JSON projection request");
        return ExitCode::from(2);
    }
    let Ok(input) = serde_json::from_slice::<Projection>(&payload) else {
        eprintln!("invalid projection JSON");
        return ExitCode::from(2);
    };
    match project_anchor(&input) {
        Ok(anchor) => {
            if serde_json::to_writer(io::stdout().lock(), &anchor).is_err() {
                return ExitCode::from(1);
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("{error}");
            ExitCode::from(2)
        }
    }
}
