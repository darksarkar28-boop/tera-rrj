use std::{
    io::Write,
    process::{Command, Stdio},
};
use tera_rrj_autonomous_v2::local_document_plan::{MAX_INPUT_BYTES, PlanError, PlanResult, run};

#[test]
fn real_command_returns_normalized_text_and_unicode_word_count() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_run-document-plan"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all("  বাংলা   বাংলা\n hello  ".as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let data: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(data["status"], "completed");
    assert_eq!(data["steps"], 3);
    assert_eq!(data["word_count"], 3);
    assert_eq!(data["preview"], "বাংলা বাংলা hello");
    assert_eq!(data["truncated"], false);
}

#[test]
fn empty_input_falls_back_and_short_budget_discloses_no_partial_result() {
    assert_eq!(run(" \u{2003}\n", 1), Ok(PlanResult::NoText { steps: 1 }));
    for steps in 0..3 {
        assert_eq!(run("example", steps), Err(PlanError::StepBudgetExhausted));
    }
    assert_eq!(
        run(&"x".repeat(MAX_INPUT_BYTES + 1), 3),
        Err(PlanError::InputTooLarge)
    );
}

#[test]
fn preview_keeps_graphemes_whole_and_has_a_separate_byte_limit() {
    let text = "e\u{301}".repeat(161);
    let PlanResult::Completed {
        preview, truncated, ..
    } = run(&text, 3).unwrap()
    else {
        panic!("expected a completed plan")
    };
    assert_eq!(preview, "e\u{301}".repeat(160));
    assert!(truncated);
    let long_cluster = format!("e{}", "\u{301}".repeat(1100));
    let PlanResult::Completed {
        preview, truncated, ..
    } = run(&long_cluster, 3).unwrap()
    else {
        panic!("expected a completed plan")
    };
    assert!(preview.is_empty() && truncated);
}
