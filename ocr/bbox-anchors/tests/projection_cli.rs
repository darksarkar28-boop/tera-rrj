use serde_json::{Value, json};
use std::io::Write;
use std::process::{Command, Output, Stdio};

fn invoke(body: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_project-anchor"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(body).unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn local_cli_aligns_a_skewed_citation_with_source_pixels() {
    let body = json!({
        "source_size_px": [300, 200], "ocr_size_px": [150, 150],
        "ocr_box_px": [10, 20, 30, 40],
        "source_from_ocr": [0.8, -0.6, 100.25, 0.6, 0.8, 40.25],
    });
    let output = invoke(body.to_string().as_bytes());
    assert!(output.status.success());
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["source_box_px"], json!([84, 62, 113, 91]));
    assert_eq!(result["source_quad_px"].as_array().unwrap().len(), 4);
}

#[test]
fn local_cli_does_not_emit_a_partial_or_out_of_frame_anchor() {
    let body = json!({
        "source_size_px": [100, 100], "ocr_size_px": [100, 100],
        "ocr_box_px": [0, 0, 30, 40],
        "source_from_ocr": [1, 0, -2, 0, 1, 0],
    });
    for payload in [body.to_string().into_bytes(), vec![b' '; 8193]] {
        let output = invoke(&payload);
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
    }
}
