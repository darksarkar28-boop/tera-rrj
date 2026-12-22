use std::io::Write;
use std::process::{Command, Stdio};
use tera_rrj_rag_chunker::retrieval_eval::{BenchmarkInput, BenchmarkReport, evaluate};

fn fixture() -> BenchmarkInput {
    serde_json::from_str(include_str!("../fixtures/cbo_table3_4.json")).unwrap()
}

#[test]
fn real_cbo_fixed_budget_retrieval_smoke_reports_observed_not_target() {
    let input = fixture();
    let result = evaluate(&input).unwrap();
    assert_eq!(result.query_count, 12);
    assert_eq!((result.naive_chunks, result.structured_chunks), (7, 12));
    assert_eq!(result.chunk_tokens, 500);
    assert_eq!(result.top_k, 5);
    assert_eq!(
        result
            .queries
            .iter()
            .filter(|q| q.naive_row_rank.is_some())
            .count(),
        10
    );
    assert_eq!(
        result
            .queries
            .iter()
            .filter(|q| q.structured_row_rank.is_some())
            .count(),
        12
    );
    assert_eq!(
        result
            .queries
            .iter()
            .filter(|q| q.naive_header_and_row_rank.is_some())
            .count(),
        3
    );
    assert_eq!(
        result
            .queries
            .iter()
            .filter(|q| q.structured_header_and_row_rank.is_some())
            .count(),
        12
    );
    assert!((result.row_recall_at_5.relative_lift_pct.unwrap() - 20.).abs() < 1e-9);
    assert!((result.row_recall_at_5.absolute_points - 100. / 6.).abs() < 1e-9);
    assert_eq!(result, evaluate(&input).unwrap());
    println!(
        "CBO table smoke report: {}",
        serde_json::to_string(&result).unwrap()
    );
}

#[test]
fn benchmark_cannot_accept_forged_labels_scope_or_unequal_budget() {
    let mut input = fixture();
    input.queries[0].expected_value = "not a published cell".into();
    assert!(evaluate(&input).is_err());
    input = fixture();
    input.queries[0].allowed_acl_tags.clear();
    assert!(evaluate(&input).is_err());
    input = fixture();
    input.documents[0].max_chunk_tokens = 64;
    assert!(evaluate(&input).is_err());
    input = fixture();
    input.queries.push(input.queries[0].clone());
    assert!(evaluate(&input).is_err());
}

#[test]
fn cli_uses_real_fixture_and_rejects_invalid_input_without_partial_report() {
    fn run(data: &[u8]) -> std::process::Output {
        let mut p = Command::new(env!("CARGO_BIN_EXE_benchmark-retrieval"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        p.stdin.take().unwrap().write_all(data).unwrap();
        p.wait_with_output().unwrap()
    }
    let input = fixture();
    let result = run(&serde_json::to_vec(&input).unwrap());
    assert!(result.status.success());
    let report: BenchmarkReport = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(report, evaluate(&input).unwrap());
    let invalid = run(b"{\"documents\":[],\"queries\":[]}");
    assert!(!invalid.status.success());
    assert!(invalid.stdout.is_empty());
}
