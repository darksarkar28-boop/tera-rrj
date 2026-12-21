use std::time::Duration;
use tera_rrj_ingest_ocr::tesseract_page::{PageOcrError, TesseractPage};

fn page() -> Vec<u8> {
    hex::decode(
        include_str!("sample_page.hex")
            .split_whitespace()
            .collect::<String>(),
    )
    .unwrap()
}

#[test]
fn invalid_and_excessive_dimensions_are_rejected_before_spawn() {
    let engine = TesseractPage::new("/no-such-engine", Duration::from_secs(1)).unwrap();
    assert_eq!(
        engine.extract_png(b"not a png").unwrap_err(),
        PageOcrError::InvalidImage
    );
    let mut oversized = page();
    oversized[16..20].copy_from_slice(&10_000_u32.to_be_bytes());
    assert_eq!(
        engine.extract_png(&oversized).unwrap_err(),
        PageOcrError::InvalidImage
    );
    assert_eq!(
        engine.extract_png(&page()).unwrap_err(),
        PageOcrError::EngineUnavailable
    );
}

#[test]
fn extracts_real_words_and_normalized_bounds() {
    let binary =
        std::env::var("TEST_TESSERACT_BIN").unwrap_or_else(|_| "/usr/bin/tesseract".into());
    let engine = TesseractPage::new(binary, Duration::from_secs(5)).unwrap();
    let output = engine.extract_png(&page()).unwrap();
    assert_eq!((output.width, output.height), (420, 90));
    let words: Vec<_> = output.words.iter().map(|word| word.text.as_str()).collect();
    assert_eq!(words, ["SAMPLE", "PAGE"]);
    for word in output.words {
        let [left, top, right, bottom] = word.bounds;
        assert!(0.0 <= left && left < right && right <= 1.0);
        assert!(0.0 <= top && top < bottom && bottom <= 1.0);
        assert!(word.confidence > 0.5 && word.confidence <= 1.0);
    }
}

#[cfg(unix)]
#[test]
fn stops_and_reaps_a_timed_out_engine() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let binary = dir.path().join("busy-engine");
    std::fs::write(&binary, b"#!/bin/sh\nwhile :; do :; done\n").unwrap();
    std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o700)).unwrap();
    let engine = TesseractPage::new(binary, Duration::from_millis(100)).unwrap();
    assert_eq!(
        engine.extract_png(&page()).unwrap_err(),
        PageOcrError::Timeout
    );
}
