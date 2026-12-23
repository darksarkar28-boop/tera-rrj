use std::io::{self, Read, Write};
use tera_rrj_image_enhancer::raster::{Gray, MAX_PIXELS, enhance};

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let allow_curl = match args.next().as_deref() {
        None => false,
        Some("--dewarp-2d") => true,
        _ => return Err("unsupported option".into()),
    };
    if args.next().is_some() {
        return Err("unsupported arguments".into());
    }
    let mut input = Vec::new();
    io::stdin()
        .take((MAX_PIXELS + 129) as u64)
        .read_to_end(&mut input)?;
    if input.len() > MAX_PIXELS + 128 {
        return Err("input too large".into());
    }
    let image = Gray::parse(&input)?;
    let (output, report) = enhance(image, allow_curl)?;
    let report = serde_json::to_string(&report)?;
    io::stdout().write_all(&output.encode())?;
    eprintln!("{report}");
    Ok(())
}
fn main() {
    if let Err(e) = run() {
        eprintln!("{e}");
        std::process::exit(2);
    }
}
