use std::io::{self, Read, Write};
use tera_rrj_global_kyc_parser::{current_time_ms, td3_review};
use zeroize::Zeroizing;

const CAP: usize = 2048 * 2048 + 128;

fn pgm(bytes: &[u8]) -> Option<(usize, usize, &[u8])> {
    // Deliberately accept only canonical single-frame P5 grayscale, no arbitrary codecs or comments.
    let mut lines = bytes.splitn(4, |b| *b == b'\n');
    if lines.next()? != b"P5" {
        return None;
    }
    let dims = std::str::from_utf8(lines.next()?).ok()?;
    let (w, h) = dims.split_once(' ')?;
    if w.len() > 4 || h.len() > 4 {
        return None;
    }
    let (w, h): (usize, usize) = (w.parse().ok()?, h.parse().ok()?);
    if !(32..=2048).contains(&w) || !(32..=2048).contains(&h) || lines.next()? != b"255" {
        return None;
    }
    let pixels = lines.next()?;
    if pixels.len() != w * h {
        return None;
    }
    Some((w, h, pixels))
}

fn quality(w: usize, h: usize, p: &[u8]) -> serde_json::Value {
    let mut bins = [0_usize; 256];
    let mut gradient = 0_u64;
    for (i, v) in p.iter().enumerate() {
        bins[*v as usize] += 1;
        if i % w > 0 {
            gradient += u64::from(v.abs_diff(p[i - 1]));
        }
        if i >= w {
            gradient += u64::from(v.abs_diff(p[i - w]));
        }
    }
    let quantile = |target: usize| -> usize {
        let mut sum = 0;
        bins.iter()
            .position(|n| {
                sum += n;
                sum >= target
            })
            .unwrap_or(255)
    };
    let spread = quantile(p.len() * 95 / 100).saturating_sub(quantile(p.len() * 5 / 100));
    let edge = gradient as f64 / (2 * w * h - w - h) as f64;
    // These are conservative crop-specific contrast/sharpness proxies, not glare or tamper classifiers.
    serde_json::json!({"contrast_p95_minus_p5": spread, "mean_neighbor_difference": edge,
        "quality_review": if spread < 30 || edge < 0.75 {"insufficient_pixel_detail"} else {"detail_present"},
        "glare_verified": false, "tamper_verified": false})
}

struct Counter(usize);
impl Write for Counter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.0 + buf.len() > 4096 {
            return Err(io::Error::other("QR payload limit"));
        }
        self.0 += buf.len();
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn decode_qr(w: usize, h: usize, pixels: &[u8]) -> bool {
    let mut prepared = rqrr::PreparedImage::prepare_from_greyscale(w, h, |x, y| pixels[y * w + x]);
    let grids = prepared.detect_grids();
    if grids.len() != 1 {
        return false;
    }
    let mut counter = Counter(0);
    grids[0].decode_to(&mut counter).is_ok() && counter.0 > 0
}

fn run(mode: &str, bytes: &[u8]) -> Option<serde_json::Value> {
    if mode == "mrz-text" {
        if bytes.len() > 100 {
            return None;
        }
        let text = std::str::from_utf8(bytes).ok()?;
        let mut lines = text.lines();
        let (upper, lower) = (lines.next()?, lines.next()?);
        if lines.next().is_some() {
            return None;
        }
        return Some(td3_review(upper, lower, current_time_ms()));
    }
    let (w, h, pixels) = pgm(bytes)?;
    let q = quality(w, h, pixels);
    match mode {
        "quality" => Some(q),
        "qr" => {
            let decoded = q["quality_review"] == "detail_present" && decode_qr(w, h, pixels);
            Some(
                serde_json::json!({"qr_payload_decoded": decoded, "quality":q, "issuer_signature_verified":false,
                "authenticity_verified":false,"kyc_approved":false,"review_required":true}),
            )
        }
        _ => None,
    }
}

fn main() {
    let mode = std::env::args().nth(1).unwrap_or_default();
    let mut bytes = Zeroizing::new(Vec::new());
    let result = io::stdin()
        .take((CAP + 1) as u64)
        .read_to_end(&mut bytes)
        .ok()
        .filter(|_| bytes.len() <= CAP)
        .and_then(|_| run(&mode, &bytes));
    match result {
        Some(v) => println!("{v}"),
        None => {
            eprintln!("unsupported or malformed local identity crop");
            std::process::exit(2);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn actual_qr_decode_does_not_output_payload() {
        let payload = b"SYNTHETIC-QA-ONLY-NOT-IDENTITY";
        let code = qrcode::QrCode::new(payload).unwrap();
        let modules = code.width();
        let side = (modules + 8) * 8;
        let mut pixels = vec![255_u8; side * side];
        for y in 0..modules {
            for x in 0..modules {
                if code[(x, y)] == qrcode::Color::Dark {
                    for dy in 0..8 {
                        for dx in 0..8 {
                            pixels[((y + 4) * 8 + dy) * side + (x + 4) * 8 + dx] = 0;
                        }
                    }
                }
            }
        }
        let mut decoded =
            rqrr::PreparedImage::prepare_from_greyscale(side, side, |x, y| pixels[y * side + x]);
        let grids = decoded.detect_grids();
        assert_eq!(grids.len(), 1);
        let mut output = Vec::new();
        grids[0].decode_to(&mut output).unwrap();
        assert_eq!(output, payload);
        let mut input = format!("P5\n{side} {side}\n255\n").into_bytes();
        input.extend_from_slice(&pixels);
        let report = run("qr", &input).unwrap();
        assert_eq!(report["qr_payload_decoded"], true);
        assert_eq!(report["kyc_approved"], false);
        assert!(!report.to_string().contains("SYNTHETIC-QA"));
        assert!(decode_qr(side, side, &pixels));
    }
    #[test]
    fn blank_and_bad_dimensions_reject() {
        let mut input = b"P5\n64 64\n255\n".to_vec();
        input.extend(vec![255; 64 * 64]);
        let report = run("qr", &input).unwrap();
        assert_eq!(report["qr_payload_decoded"], false);
        assert_eq!(
            report["quality"]["quality_review"],
            "insufficient_pixel_detail"
        );
        assert!(run("qr", b"P5\n9999 9999\n255\n").is_none());
    }
}
