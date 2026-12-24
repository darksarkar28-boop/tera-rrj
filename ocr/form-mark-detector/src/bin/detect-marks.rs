use std::io::{self, Read};
use tera_rrj_form_mark_detector::pixels::{InkZoneKind, MAX_INPUT, detect, inspect_ink_zones};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut zones = Vec::new();
    let mut args = std::env::args().skip(1);
    while let Some(flag) = args.next() {
        if flag != "--zone" || zones.len() >= 64 {
            return Err("expected at most 64 --zone kind x0 y0 x1 y1 arguments".into());
        }
        let kind = match args.next().as_deref() {
            Some("stamp") => InkZoneKind::StampZone,
            Some("signature") => InkZoneKind::SignatureZone,
            _ => return Err("unsupported template zone kind".into()),
        };
        let mut bbox = [0usize; 4];
        for n in &mut bbox {
            *n = args.next().ok_or("missing zone coordinate")?.parse()?;
        }
        zones.push((kind, bbox));
    }
    let mut data = Vec::new();
    io::stdin()
        .lock()
        .take((MAX_INPUT + 1) as u64)
        .read_to_end(&mut data)?;
    let output = detect(&data)?;
    let ink = inspect_ink_zones(&data, &zones)?;
    let mut json = serde_json::to_value(output)?;
    json["template_ink_zones"] = serde_json::to_value(ink)?;
    println!("{}", serde_json::to_string(&json)?);
    Ok(())
}
