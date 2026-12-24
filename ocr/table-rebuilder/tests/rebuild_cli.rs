use serde_json::{Value, json};
use std::{
    io::Write as _,
    process::{Command, Stdio},
};

fn execute(input: &[u8]) -> std::process::Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_rebuild-table"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    child.wait_with_output().unwrap()
}

fn request(format: &str, pages: Value) -> Value {
    let output = execute(&serde_json::to_vec(&json!({"format":format,"pages":pages})).unwrap());
    assert!(output.status.success(), "{:?}", output.stderr);
    serde_json::from_slice(&output.stdout).unwrap()
}

fn fixture() -> Value {
    json!([
        {"page":1,"headers":["Group","Sales","Cost"],"rows":[
            [{"text":"<East>","rowspan":2},{"text":"H1","colspan":2}],
            [{"text":"10"},{"text":"-3"}]
        ]},
        {"page":2,"headers":["Group","Sales","Cost"],"continues_previous":true,
         "rows":[[{"text":"West"},{"text":"X|Y"},{"text":"=1+1"}]]}
    ])
}

#[test]
fn renders_joined_html_and_single_header_with_both_spans() {
    let tables = request("html", fixture());
    assert_eq!(tables.as_array().unwrap().len(), 1);
    assert_eq!(tables[0]["first_page"], 1);
    assert_eq!(tables[0]["last_page"], 2);
    assert_eq!(
        tables[0]["content"],
        "<table><thead><tr><th>Group</th><th>Sales</th><th>Cost</th></tr></thead><tbody><tr><td rowspan=\"2\">&lt;East&gt;</td><td colspan=\"2\">H1</td></tr><tr><td>10</td><td>-3</td></tr><tr><td>West</td><td>X|Y</td><td>=1+1</td></tr></tbody></table>"
    );
}

#[test]
fn flat_formats_put_text_at_span_origin_and_escape_literal_values() {
    let md = request("markdown", fixture());
    assert_eq!(
        md[0]["content"],
        "| Group | Sales | Cost |\n| --- | --- | --- |\n| &lt;East&gt; | H1 |  |\n|  | 10 | -3 |\n| West | X\\|Y | =1+1 |\n"
    );
    let csv = request("csv", fixture());
    assert_eq!(
        csv[0]["content"],
        "\"Group\",\"Sales\",\"Cost\"\r\n\"<East>\",\"H1\",\"\"\r\n\"\",\"10\",\"-3\"\r\n\"West\",\"X|Y\",\"'=1+1\"\r\n"
    );
}

#[test]
fn refuses_to_join_on_page_gap_or_different_header() {
    let mut pages = fixture();
    pages[1]["page"] = 3.into();
    for v in [pages, {
        let mut p = fixture();
        p[1]["headers"][2] = "Changed".into();
        p
    }] {
        let tables = request("html", v);
        assert_eq!(tables.as_array().unwrap().len(), 2);
        assert_eq!(tables[0]["last_page"], 1);
        assert_eq!(tables[1]["separated_continuation"], true);
        assert!(tables[0]["content"].as_str().unwrap().ends_with("</table>"));
        assert!(
            tables[1]["content"]
                .as_str()
                .unwrap()
                .starts_with("<table>")
        );
    }
}

#[test]
fn malformed_or_overlapping_spans_produce_no_partial_output() {
    let mut pages = fixture();
    pages[1]["rows"][0][0]["rowspan"] = 2.into();
    let overlap = json!([{"page":1,"headers":["a","b","c"],"rows":[
        [{"text":"a"},{"text":"b","rowspan":2}],
        [{"text":"c","colspan":2}]
    ]}]);
    for value in [pages, overlap] {
        let output = execute(&serde_json::to_vec(&json!({"format":"html","pages":value})).unwrap());
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
    }
    let output = execute(&vec![b' '; 512 * 1024 + 1]);
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert_eq!(output.stderr, b"input limit exceeded\n");
}

#[test]
fn joins_explicit_split_row_and_preserves_a_matching_column_span() {
    let pages = json!([
        {"page":3,"headers":["Account","Notes","Period"],"rows":[
            [{"text":"A"},{"text":"Start of note","colspan":2}]
        ]},
        {"page":4,"headers":["Account","Notes","Period"],"continues_previous":true,
         "continues_split_row":true,"rows":[
            [{"text":""},{"text":"continued note","colspan":2}],
            [{"text":"B"},{"text":"Paid"},{"text":"June"}]
        ]}
    ]);
    let html = request("html", pages.clone());
    assert_eq!(html.as_array().unwrap().len(), 1);
    assert_eq!(html[0]["last_page"], 4);
    let content = html[0]["content"].as_str().unwrap();
    assert!(content.contains(
        "<tr><td>A</td><td colspan=\"2\">Start of note\ncontinued note</td></tr><tr><td>B"
    ));
    assert_eq!(content.matches("<tr>").count(), 3);
    let csv = request("csv", pages);
    assert!(
        csv[0]["content"]
            .as_str()
            .unwrap()
            .contains("\"A\",\"Start of note\ncontinued note\",\"\"\r\n")
    );
}

#[test]
fn ambiguous_split_rows_keep_both_fragments_without_data_loss() {
    let mut pages = json!([
        {"page":3,"headers":["a","b"],"rows":[[{"text":"left","colspan":2}]]},
        {"page":4,"headers":["a","b"],"continues_previous":true,
         "continues_split_row":true,"rows":[[{"text":"right"},{"text":"other"}]]}
    ]);
    let result = request("html", pages.clone());
    assert_eq!(result.as_array().unwrap().len(), 2);
    assert_eq!(result[1]["separated_continuation"], true);
    assert!(result[0]["content"].as_str().unwrap().contains("left"));
    assert!(result[1]["content"].as_str().unwrap().contains("right"));
    pages[0]["rows"] = json!([[{"text":"above","rowspan":2},{"text":"first"}],[{"text":"tail"}]]);
    let result = request("html", pages.clone());
    assert_eq!(result.as_array().unwrap().len(), 2);
    assert!(result[0]["content"].as_str().unwrap().contains("tail"));
    pages[1]["continues_split_row"] = false.into();
    let result = request("html", pages);
    assert_eq!(result.as_array().unwrap().len(), 1);
    assert!(
        result[0]["content"]
            .as_str()
            .unwrap()
            .contains("<tr><td>tail</td></tr><tr><td>right")
    );
}
