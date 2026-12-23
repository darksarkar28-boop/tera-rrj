use std::io::{self, Read};
use tera_rrj_invoice_extractor::{InvoiceExtractorRequest, verify_fields};

fn main() {
    let mut input = Vec::new();
    let result = io::stdin()
        .take(1024 * 1024 + 1)
        .read_to_end(&mut input)
        .ok()
        .filter(|_| input.len() <= 1024 * 1024)
        .and_then(|_| serde_json::from_slice::<InvoiceExtractorRequest>(&input).ok())
        .and_then(|req| verify_fields(&req).ok());
    match result {
        Some(value) => println!("{value}"),
        None => {
            eprintln!("invoice fields malformed, unsupported or unreconciled");
            std::process::exit(2);
        }
    }
}
