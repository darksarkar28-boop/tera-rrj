use std::io::Write;
use std::process::{Command, Stdio};
use tera_rrj_rag_chunker::ast::{AstDocument, Block, ChunkBatch, Source, chunk_document};
use tiktoken_rs::cl100k_base;

fn sample() -> AstDocument {
    let rows = (0..25)
        .map(|i| {
            vec![
                format!("item-{i}"),
                format!("quantity {i} | αβ\nsecond line"),
            ]
        })
        .collect();
    AstDocument {
        tenant_id: "tenant-a".into(),
        document_id: "doc-1".into(),
        revision: "rev-1".into(),
        acl_tags: vec!["tenant:a".into(), "dept:engineering".into()],
        max_chunk_tokens: 64,
        blocks: vec![
            Block::Heading {
                id: "h1".into(),
                page: 1,
                level: 1,
                text: "Inventory".into(),
            },
            Block::Heading {
                id: "h2".into(),
                page: 1,
                level: 2,
                text: "Spare parts".into(),
            },
            Block::Paragraph {
                id: "p1".into(),
                page: 1,
                text: "भारत 中文 한글 abc <|endoftext|>  ".repeat(90),
            },
            Block::Table {
                id: "t1".into(),
                page: 2,
                header: vec!["Part | code".into(), "Quantity".into()],
                rows,
            },
            Block::Heading {
                id: "h3".into(),
                page: 3,
                level: 1,
                text: "Warranty".into(),
            },
            Block::Paragraph {
                id: "p2".into(),
                page: 3,
                text: "Replacement requires proof of purchase.".into(),
            },
        ],
    }
}

#[test]
fn actual_token_budget_heading_context_and_lossless_unicode_ranges() {
    let doc = sample();
    let batch = chunk_document(&doc).unwrap();
    let tokenizer = cl100k_base().unwrap();
    assert_eq!(batch.tokenizer, "cl100k_base");
    let Block::Paragraph { text: original, .. } = &doc.blocks[2] else {
        panic!()
    };
    let mut reconstructed = String::new();
    let mut expected_start = 0;
    let mut p_count = 0;
    for chunk in &batch.chunks {
        assert_eq!(
            chunk.token_count,
            tokenizer.encode_ordinary(&chunk.text).len()
        );
        assert!(chunk.token_count <= 64);
        assert_eq!(chunk.acl_tags, doc.acl_tags);
        if let Source::Paragraph {
            block_id,
            page,
            byte_start,
            byte_end,
        } = &chunk.source
        {
            if block_id == "p1" {
                assert_eq!(*page, 1);
                assert_eq!(*byte_start, expected_start);
                assert!(original.is_char_boundary(*byte_end));
                let fragment = &original[*byte_start..*byte_end];
                assert_eq!(
                    chunk.text,
                    format!("# Inventory\n## Spare parts\n{fragment}")
                );
                reconstructed.push_str(fragment);
                expected_start = *byte_end;
                p_count += 1;
            } else {
                assert_eq!(block_id, "p2");
                assert_eq!(chunk.heading_path.len(), 1);
                assert_eq!(chunk.heading_path[0].text, "Warranty");
                assert!(!chunk.text.contains("Spare parts"));
            }
        }
    }
    assert!(p_count > 3);
    assert_eq!(reconstructed, *original);
}

#[test]
fn repeated_table_headers_preserve_whole_ordered_rows_and_cells() {
    let doc = sample();
    let batch = chunk_document(&doc).unwrap();
    let Block::Table { header, rows, .. } = &doc.blocks[3] else {
        panic!()
    };
    let mut restored = Vec::<Vec<String>>::new();
    let mut count = 0;
    for chunk in batch.chunks {
        if let Source::Table {
            block_id,
            page,
            row_start,
            row_end,
        } = chunk.source
        {
            assert_eq!(block_id, "t1");
            assert_eq!(page, 2);
            assert_eq!(row_start, restored.len());
            assert!(row_end > row_start);
            let mut lines = chunk.text.lines();
            assert_eq!(lines.next(), Some("# Inventory"));
            assert_eq!(lines.next(), Some("## Spare parts"));
            let parsed: Vec<String> = serde_json::from_str(
                lines
                    .next()
                    .unwrap()
                    .strip_prefix("Table header: ")
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(&parsed, header);
            for line in lines {
                restored.push(serde_json::from_str(line.strip_prefix("Row: ").unwrap()).unwrap());
            }
            assert_eq!(restored.len(), row_end);
            count += 1;
        }
    }
    assert!(count > 1);
    assert_eq!(&restored, rows);
}

#[test]
fn deterministic_scoped_ids_and_manifest_change_on_actual_content() {
    let doc = sample();
    let a = chunk_document(&doc).unwrap();
    assert_eq!(a, chunk_document(&doc).unwrap());
    let mut other = doc.clone();
    other.tenant_id = "tenant-b".into();
    let b = chunk_document(&other).unwrap();
    assert_ne!(a.manifest_blake3, b.manifest_blake3);
    assert!(a.chunks.iter().zip(&b.chunks).all(|(a, b)| a.id != b.id));
    other = doc.clone();
    other.revision = "rev-2".into();
    assert_ne!(
        a.manifest_blake3,
        chunk_document(&other).unwrap().manifest_blake3
    );
    other = doc.clone();
    if let Block::Paragraph { text, .. } = &mut other.blocks[2] {
        text.push_str("new text");
    }
    assert_ne!(
        a.manifest_blake3,
        chunk_document(&other).unwrap().manifest_blake3
    );
}

#[test]
fn refuses_unrepresentable_rows_invalid_scope_and_bad_geometry() {
    let mut doc = sample();
    doc.blocks = vec![Block::Table {
        id: "t".into(),
        page: 1,
        header: vec!["Header".into()],
        rows: vec![vec!["long item ".repeat(300)]],
    }];
    assert!(chunk_document(&doc).is_err());
    doc = sample();
    doc.acl_tags.push("dept:*".into());
    assert!(chunk_document(&doc).is_err());
    doc = sample();
    doc.blocks.push(doc.blocks[0].clone());
    assert!(chunk_document(&doc).is_err());
    doc = sample();
    doc.max_chunk_tokens = 63;
    assert!(chunk_document(&doc).is_err());
    doc = sample();
    if let Block::Table { rows, .. } = &mut doc.blocks[3] {
        rows[0].pop();
    }
    assert!(chunk_document(&doc).is_err());
    doc = sample();
    if let Block::Heading { text, .. } = &mut doc.blocks[0] {
        *text = "long title ".repeat(100);
    }
    assert!(chunk_document(&doc).is_err());
}

fn cli(data: &[u8]) -> std::process::Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_chunk-document"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(data).unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn cli_actual_ast_and_failure_atomicity() {
    let doc = sample();
    let response = cli(&serde_json::to_vec(&doc).unwrap());
    assert!(
        response.status.success(),
        "{}",
        String::from_utf8_lossy(&response.stderr)
    );
    let actual: ChunkBatch = serde_json::from_slice(&response.stdout).unwrap();
    assert_eq!(actual, chunk_document(&doc).unwrap());
    let mut invalid = sample();
    if let Block::Table { rows, .. } = &mut invalid.blocks[3] {
        rows[0][0] = "oversized row ".repeat(200);
    }
    let response = cli(&serde_json::to_vec(&invalid).unwrap());
    assert!(!response.status.success());
    assert!(response.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&response.stderr).contains("oversized row"));
    let mut injected = serde_json::to_value(&doc).unwrap();
    injected["recall_at_5_lift_pct"] = serde_json::json!(99);
    let response = cli(&serde_json::to_vec(&injected).unwrap());
    assert!(!response.status.success());
    assert!(response.stdout.is_empty());
}
