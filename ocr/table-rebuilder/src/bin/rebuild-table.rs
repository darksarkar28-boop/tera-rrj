use serde::Deserialize;
use std::io::{self, Read as _};
use tera_rrj_table_rebuilder::stitch::{Format, TablePage, rebuild};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    format: Format,
    pages: Vec<TablePage>,
}

fn run() -> Result<(), &'static str> {
    const LIMIT: u64 = 512 * 1024;
    let mut input = Vec::new();
    io::stdin()
        .take(LIMIT + 1)
        .read_to_end(&mut input)
        .map_err(|_| "input read failed")?;
    if input.len() as u64 > LIMIT {
        return Err("input limit exceeded");
    }
    let req: Request = serde_json::from_slice(&input).map_err(|_| "invalid table request")?;
    let result = rebuild(&req.pages, req.format)?;
    serde_json::to_writer(io::stdout().lock(), &result).map_err(|_| "output write failed")
}

fn main() {
    if let Err(error) = run() {
        eprintln!("{error}");
        std::process::exit(1);
    }
}
