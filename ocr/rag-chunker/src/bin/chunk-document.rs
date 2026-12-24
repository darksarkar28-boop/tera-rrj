use std::io::{self, Read, Write};
use tera_rrj_rag_chunker::ast::{AstDocument, chunk_document};

fn run() -> Result<(), Box<dyn std::error::Error>> {
    const MAX_JSON: u64 = 1024 * 1024;
    let mut input = Vec::new();
    io::stdin().take(MAX_JSON + 1).read_to_end(&mut input)?;
    if input.len() as u64 > MAX_JSON {
        return Err("JSON input limit exceeded".into());
    }
    let doc: AstDocument = serde_json::from_slice(&input)?;
    let result = chunk_document(&doc)?;
    let mut output = serde_json::to_vec(&result)?;
    output.push(b'\n');
    io::stdout().lock().write_all(&output)?;
    Ok(())
}

fn main() {
    if run().is_err() {
        eprintln!("Document chunking failed: invalid or unsupported input.");
        std::process::exit(1);
    }
}
