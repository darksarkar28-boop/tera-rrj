use std::time::Duration;
use tera_rrj_ingest_ocr::tesseract_page::TesseractPage;

#[test]
fn extracts_real_words_and_normalized_bounds() {
    let binary = std::env::var("TEST_TESSERACT_BIN")
        .expect("set TEST_TESSERACT_BIN to the installed Tesseract executable");
    let engine = TesseractPage::new(binary, Duration::from_secs(5)).unwrap();
    let output = engine
        .extract_png(
            &hex::decode(
                include_str!("sample_page.hex")
                    .split_whitespace()
                    .collect::<String>(),
            )
            .unwrap(),
        )
        .unwrap();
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
