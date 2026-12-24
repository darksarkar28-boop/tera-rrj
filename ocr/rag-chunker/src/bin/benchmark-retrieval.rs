use std::io::{self, Read, Write};
use tera_rrj_rag_chunker::retrieval_eval::{BenchmarkInput, evaluate};

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let mut bytes = Vec::new();
    io::stdin().take(1024 * 1024 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > 1024 * 1024 {
        return Err("benchmark input limit".into());
    }
    let input: BenchmarkInput = serde_json::from_slice(&bytes)?;
    let report = evaluate(&input)?;
    let mut output = serde_json::to_vec(&report)?;
    output.push(b'\n');
    io::stdout().lock().write_all(&output)?;
    Ok(())
}

fn main() {
    if run().is_err() {
        eprintln!("Invalid benchmark input or evaluation failure.");
        std::process::exit(1);
    }
}
