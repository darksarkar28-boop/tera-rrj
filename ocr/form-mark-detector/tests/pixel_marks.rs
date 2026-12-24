use std::io::Write;
use std::process::{Command, Stdio};
use tera_rrj_form_mark_detector::pixels::{MarkKind, MarkState, detect};
use tera_rrj_kernel::sha256_hex;

struct Page {
    width: usize,
    height: usize,
    data: Vec<u8>,
    ink: u8,
}

impl Page {
    fn new(width: usize, height: usize, background: u8, ink: u8) -> Self {
        Self {
            width,
            height,
            data: vec![background; width * height],
            ink,
        }
    }
    fn put(&mut self, x: usize, y: usize) {
        self.data[y * self.width + x] = self.ink;
    }
    fn square(&mut self, x: usize, y: usize, size: usize, mark: bool) {
        for yy in 0..size {
            for xx in 0..size {
                if xx < 2
                    || yy < 2
                    || xx >= size - 2
                    || yy >= size - 2
                    || (mark
                        && xx >= 5
                        && xx < size - 5
                        && yy >= 5
                        && yy < size - 5
                        && (xx.abs_diff(yy) <= 1 || xx.abs_diff(size - 1 - yy) <= 1))
                {
                    self.put(x + xx, y + yy);
                }
            }
        }
    }
    fn circle(&mut self, x: usize, y: usize, size: usize, mark: bool) {
        let center = (size as f64 - 1.0) / 2.0;
        let r = center + 0.45;
        for yy in 0..size {
            for xx in 0..size {
                let distance = ((xx as f64 - center).powi(2) + (yy as f64 - center).powi(2)).sqrt();
                if (distance <= r && distance >= r - 2.5) || (mark && distance <= r * 0.40) {
                    self.put(x + xx, y + yy);
                }
            }
        }
    }
    fn pgm(&self) -> Vec<u8> {
        let mut out = format!("P5\n{} {}\n255\n", self.width, self.height).into_bytes();
        out.extend_from_slice(&self.data);
        out
    }
}

#[test]
fn actual_controls_on_page_and_uncertain_mark() {
    for (background, ink) in [(255, 0), (230, 190), (245, 220)] {
        let mut page = Page::new(260, 130, background, ink);
        page.square(10, 10, 24, false);
        page.square(60, 10, 28, true);
        page.circle(110, 10, 26, false);
        page.circle(160, 10, 30, true);
        page.square(210, 10, 24, false);
        page.put(222, 22); // isolated speck, never silently classified as unchecked
        // non-control text-like line
        for x in 15..85 {
            page.put(x, 90);
        }
        let pgm = page.pgm();
        let result = detect(&pgm).unwrap();
        assert_eq!(result.source_sha256, sha256_hex(&pgm));
        assert!(result.requires_review);
        assert!(!result.accuracy_target_met);
        assert_eq!(result.marks.len(), 5, "{:#?}", result.marks);
        let mut marks = result.marks;
        marks.sort_by_key(|m| m.bbox[0]);
        let expected = [
            (MarkKind::Checkbox, MarkState::Unchecked, [10, 10, 34, 34]),
            (MarkKind::Checkbox, MarkState::Checked, [60, 10, 88, 38]),
            (MarkKind::Radio, MarkState::Unselected, [110, 10, 136, 36]),
            (MarkKind::Radio, MarkState::Selected, [160, 10, 190, 40]),
            (
                MarkKind::Checkbox,
                MarkState::Indeterminate,
                [210, 10, 234, 34],
            ),
        ];
        for (actual, (kind, state, bbox)) in marks.iter().zip(expected) {
            assert_eq!(
                (actual.kind, actual.state, actual.bbox),
                (kind, state, bbox),
                "{actual:?}"
            );
        }
        assert_eq!(
            marks[0].normalized_bbox,
            [10.0 / 260.0, 10.0 / 130.0, 34.0 / 260.0, 34.0 / 130.0]
        );
    }
}

#[test]
fn blank_truncated_and_low_contrast() {
    let blank = Page::new(120, 120, 245, 244);
    assert!(detect(&blank.pgm()).unwrap().marks.is_empty());
    let mut faint = blank;
    faint.square(20, 20, 30, true);
    let uncertain = detect(&faint.pgm()).unwrap();
    assert!(
        uncertain.marks.is_empty()
            && uncertain.otsu_threshold.is_none()
            && uncertain.requires_review
    );
    for bad in [
        b"P5\n3000 3000\n255\n".as_slice(),
        b"P5\n16 16\n255\n",
        b"P5\n+16 16\n255\n",
    ] {
        assert!(detect(bad).is_err());
    }
    let mut extra = faint.pgm();
    extra.push(0);
    assert!(detect(&extra).is_err());
}

#[test]
fn cropped_or_irregular_outline_is_not_reported_as_known_control() {
    let mut page = Page::new(100, 100, 255, 0);
    page.square(0, 15, 24, true);
    for i in 20..60 {
        page.put(i, 80);
        page.put(80, i);
    }
    assert!(detect(&page.pgm()).unwrap().marks.is_empty());
}

#[test]
fn compiled_cli_returns_actual_state_and_atomic_error() {
    let mut page = Page::new(120, 120, 250, 0);
    page.square(20, 20, 28, true);
    let input = page.pgm();
    for (data, valid) in [(input.as_slice(), true), (b"broken".as_slice(), false)] {
        let mut child = Command::new(env!("CARGO_BIN_EXE_detect-marks"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(data).unwrap();
        let out = child.wait_with_output().unwrap();
        assert_eq!(out.status.success(), valid);
        if valid {
            let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
            assert_eq!(json["marks"][0]["state"], "checked");
            assert_eq!(json["source_sha256"], sha256_hex(data));
            assert_eq!(json["latency_budget_met"], false);
        } else {
            assert!(out.stdout.is_empty());
        }
    }
}

#[test]
fn actual_stamp_signature_template_ink_not_authenticity() {
    use tera_rrj_form_mark_detector::pixels::{InkState, InkZoneKind, inspect_ink_zones};
    let mut page = Page::new(210, 120, 250, 55);
    // Printed baseline only: blank field.
    for x in 10..90 {
        page.put(x, 45);
    }
    // Ink strokes in signature field.
    for x in 110..180 {
        page.put(x, 20 + (x % 14));
        page.put(x, 21 + (x % 14));
    }
    for x in 110..190 {
        page.put(x, 45);
    }
    // Stamp-like glyphs (not evidence of actual stamp identity).
    for y in 70..95 {
        for x in 25..50 {
            if (x + y) % 4 == 0 {
                page.put(x, y);
            }
        }
    }
    let zones = [
        (InkZoneKind::SignatureZone, [10, 10, 90, 50]),
        (InkZoneKind::SignatureZone, [110, 10, 190, 50]),
        (InkZoneKind::StampZone, [10, 60, 90, 110]),
        (InkZoneKind::StampZone, [110, 60, 190, 110]),
    ];
    let result = inspect_ink_zones(&page.pgm(), &zones).unwrap();
    assert_eq!(
        result.iter().map(|r| r.state).collect::<Vec<_>>(),
        [
            InkState::Blank,
            InkState::InkPresent,
            InkState::InkPresent,
            InkState::Blank
        ]
    );
    assert!(result.iter().all(|r| r.requires_review));
    assert_eq!(result[0].ignored_baseline_rows, 1);
    assert!(inspect_ink_zones(&page.pgm(), &[zones[0], zones[0]]).is_err());
    assert!(inspect_ink_zones(&page.pgm(), &[(InkZoneKind::StampZone, [0, 0, 999, 999])]).is_err());
}

#[test]
fn synthetic_page_latency_and_state_smoke() {
    let mut page = Page::new(1200, 1600, 230, 185);
    let mut truth = Vec::new();
    for row in 0..10 {
        for col in 0..8 {
            let x = 30 + col * 140;
            let y = 30 + row * 140;
            let size = 24 + (col % 3) * 4;
            let selected = col % 2 == 1;
            let (kind, state) = if row % 2 == 0 {
                page.square(x, y, size, selected);
                (
                    MarkKind::Checkbox,
                    if selected {
                        MarkState::Checked
                    } else {
                        MarkState::Unchecked
                    },
                )
            } else {
                page.circle(x, y, size, selected);
                (
                    MarkKind::Radio,
                    if selected {
                        MarkState::Selected
                    } else {
                        MarkState::Unselected
                    },
                )
            };
            truth.push((kind, state, [x, y, x + size, y + size]));
        }
    }
    let pgm = page.pgm();
    let mut samples = Vec::new();
    for _ in 0..12 {
        let start = std::time::Instant::now();
        let result = detect(&pgm).unwrap();
        samples.push(start.elapsed().as_secs_f64() * 1000.0);
        let actual: Vec<_> = result
            .marks
            .iter()
            .map(|r| (r.kind, r.state, r.bbox))
            .collect();
        assert_eq!(actual, truth);
    }
    samples.sort_by(f64::total_cmp);
    // 12 runs, nearest-rank p95 = max. Report, do not make a production claim.
    println!(
        "synthetic page: {} controls; 12 repetitions; p95_ms={:.3}; median_ms={:.3}",
        truth.len(),
        samples[11],
        (samples[5] + samples[6]) / 2.0
    );
}
