//! Offline fixed-retriever comparison of two chunkers over a common labeled AST.
use crate::ast::{AstDocument, Block, Source, chunk_document};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use tera_rrj_kernel::KernelError;
use tiktoken_rs::{CoreBPE, cl100k_base};

const BUDGET: usize = 500;
const TOP_K: usize = 5;
const MAX_INDEX_CHUNKS: usize = 8192;

fn invalid(message: &str) -> KernelError {
    KernelError::Validation(message.into())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Query {
    pub id: String,
    pub text: String,
    pub tenant_id: String,
    pub allowed_acl_tags: Vec<String>,
    pub document_id: String,
    pub table_id: String,
    pub row_index: usize,
    pub column_index: usize,
    pub expected_value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BenchmarkInput {
    pub documents: Vec<AstDocument>,
    pub queries: Vec<Query>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct QueryResult {
    pub id: String,
    pub naive_row_rank: Option<usize>,
    pub structured_row_rank: Option<usize>,
    pub naive_header_and_row_rank: Option<usize>,
    pub structured_header_and_row_rank: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Recall {
    pub naive: f64,
    pub structured: f64,
    pub absolute_points: f64,
    pub relative_lift_pct: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BenchmarkReport {
    pub retriever: String,
    pub tokenizer: String,
    pub chunk_tokens: usize,
    pub top_k: usize,
    pub corpus_blake3: String,
    pub queries_blake3: String,
    pub query_count: usize,
    pub naive_chunks: usize,
    pub structured_chunks: usize,
    pub row_recall_at_5: Recall,
    pub header_and_row_recall_at_5: Recall,
    pub queries: Vec<QueryResult>,
}

#[derive(Debug, Clone, Eq, PartialEq, Ord, PartialOrd)]
struct Evidence {
    table_id: String,
    row: usize,
}

struct IndexedChunk {
    tenant: String,
    document: String,
    ordinal: usize,
    acl: Vec<String>,
    terms: BTreeMap<String, usize>,
    length: usize,
    rows: BTreeSet<Evidence>,
    complete: BTreeSet<Evidence>,
}

fn terms(text: &str) -> BTreeMap<String, usize> {
    let mut counts = BTreeMap::new();
    for term in text
        .split(|ch: char| !ch.is_alphanumeric())
        .filter(|s| !s.is_empty())
    {
        *counts.entry(term.to_lowercase()).or_insert(0) += 1;
    }
    counts
}

fn indexed(
    doc: &AstDocument,
    ordinal: usize,
    text: &str,
    rows: BTreeSet<Evidence>,
    complete: BTreeSet<Evidence>,
) -> IndexedChunk {
    let terms = terms(text);
    IndexedChunk {
        tenant: doc.tenant_id.clone(),
        document: doc.document_id.clone(),
        ordinal,
        acl: doc.acl_tags.clone(),
        length: terms.values().sum(),
        terms,
        rows,
        complete,
    }
}

struct RowSpan {
    evidence: Evidence,
    header_start: usize,
    header_end: usize,
    row_start: usize,
    row_end: usize,
}

fn flatten(doc: &AstDocument) -> Result<(String, Vec<RowSpan>), KernelError> {
    let mut text = String::new();
    let mut spans = Vec::new();
    for block in &doc.blocks {
        match block {
            Block::Heading {
                level, text: title, ..
            } => {
                text.push_str(&format!("{} {title}\n", "#".repeat(*level as usize)));
            }
            Block::Paragraph { text: body, .. } => {
                text.push_str(body);
                text.push('\n');
            }
            Block::Table {
                id, header, rows, ..
            } => {
                let header_start = text.len();
                text.push_str(&format!(
                    "Table header: {}\n",
                    serde_json::to_string(header)?
                ));
                let header_end = text.len();
                for (row, cells) in rows.iter().enumerate() {
                    let row_start = text.len();
                    text.push_str(&format!("Row: {}\n", serde_json::to_string(cells)?));
                    spans.push(RowSpan {
                        evidence: Evidence {
                            table_id: id.clone(),
                            row,
                        },
                        header_start,
                        header_end,
                        row_start,
                        row_end: text.len(),
                    });
                }
            }
        }
    }
    Ok((text, spans))
}

/// Slice the original encoding into non-overlapping 500-token windows. If
/// a window ends between UTF-8 bytes, retreat to a valid token boundary.
fn naive(doc: &AstDocument, tokenizer: &CoreBPE) -> Result<Vec<IndexedChunk>, KernelError> {
    let (flat, spans) = flatten(doc)?;
    let tokens = tokenizer.encode_ordinary(&flat);
    let mut token_start = 0;
    let mut byte_start = 0;
    let mut chunks = Vec::new();
    while token_start < tokens.len() {
        let mut end = (token_start + BUDGET).min(tokens.len());
        let decoded = loop {
            if end == token_start {
                return Err(invalid("no UTF-8 baseline token boundary"));
            }
            let bytes = tokenizer
                .decode_bytes(&tokens[token_start..end])
                .map_err(|_| invalid("baseline token decode failed"))?;
            if let Ok(text) = String::from_utf8(bytes) {
                break text;
            }
            end -= 1;
        };
        let byte_end = byte_start + decoded.len();
        if flat.get(byte_start..byte_end) != Some(decoded.as_str()) {
            return Err(invalid("baseline text did not round-trip"));
        }
        let mut rows = BTreeSet::new();
        let mut complete = BTreeSet::new();
        for span in &spans {
            if span.row_start >= byte_start && span.row_end <= byte_end {
                rows.insert(span.evidence.clone());
                if span.header_start >= byte_start && span.header_end <= byte_end {
                    complete.insert(span.evidence.clone());
                }
            }
        }
        chunks.push(indexed(doc, chunks.len(), &decoded, rows, complete));
        token_start = end;
        byte_start = byte_end;
    }
    if byte_start != flat.len() {
        return Err(invalid("baseline text coverage incomplete"));
    }
    Ok(chunks)
}

fn structured(doc: &AstDocument) -> Result<Vec<IndexedChunk>, KernelError> {
    let batch = chunk_document(doc)?;
    Ok(batch
        .chunks
        .iter()
        .enumerate()
        .map(|(ordinal, chunk)| {
            let evidence: BTreeSet<Evidence> = match &chunk.source {
                Source::Table {
                    block_id,
                    row_start,
                    row_end,
                    ..
                } => (*row_start..*row_end)
                    .map(|row| Evidence {
                        table_id: block_id.clone(),
                        row,
                    })
                    .collect(),
                _ => BTreeSet::new(),
            };
            // The AST chunker emits whole row groups with their repeated header,
            // so these source ranges carry both the row and column context.
            indexed(doc, ordinal, &chunk.text, evidence.clone(), evidence)
        })
        .collect())
}

fn allowed(tenant: &str, acl: &[String], query: &Query) -> bool {
    tenant == query.tenant_id && acl.iter().all(|tag| query.allowed_acl_tags.contains(tag))
}

fn rank(index: &[IndexedChunk], query: &Query) -> (Option<usize>, Option<usize>) {
    // Apply identical fixture access policy before ranking/IDF in both arms.
    let visible: Vec<_> = index
        .iter()
        .filter(|c| allowed(&c.tenant, &c.acl, query))
        .collect();
    if visible.is_empty() {
        return (None, None);
    }
    let n = visible.len() as f64;
    let avg_len = (visible.iter().map(|c| c.length).sum::<usize>() as f64 / n).max(1.);
    let tokens = terms(&query.text);
    let idf: BTreeMap<_, _> = tokens
        .keys()
        .map(|term| {
            let df = visible
                .iter()
                .filter(|c| c.terms.contains_key(term))
                .count() as f64;
            (term, (1. + (n - df + 0.5) / (df + 0.5)).ln())
        })
        .collect();
    let mut scored: Vec<_> = visible
        .into_iter()
        .filter_map(|c| {
            let score: f64 = idf
                .iter()
                .map(|(term, weight)| {
                    let tf = *c.terms.get(*term).unwrap_or(&0) as f64;
                    let norm = 1.2 * (1. - 0.75 + 0.75 * c.length as f64 / avg_len);
                    weight * (tf * 2.2 / (tf + norm))
                })
                .sum();
            (score > 0.).then_some((score, c))
        })
        .collect();
    scored.sort_by(|(a, x), (b, y)| {
        b.total_cmp(a)
            .then_with(|| x.document.cmp(&y.document))
            .then_with(|| x.ordinal.cmp(&y.ordinal))
    });
    let target = Evidence {
        table_id: query.table_id.clone(),
        row: query.row_index,
    };
    let mut row_rank = None;
    let mut full_rank = None;
    for (i, (_, c)) in scored.into_iter().take(TOP_K).enumerate() {
        if c.document == query.document_id {
            if row_rank.is_none() && c.rows.contains(&target) {
                row_rank = Some(i + 1);
            }
            if full_rank.is_none() && c.complete.contains(&target) {
                full_rank = Some(i + 1);
            }
        }
    }
    (row_rank, full_rank)
}

fn recall(naive_hits: usize, structured_hits: usize, n: usize) -> Recall {
    let naive = naive_hits as f64 / n as f64;
    let structured = structured_hits as f64 / n as f64;
    Recall {
        naive,
        structured,
        absolute_points: (structured - naive) * 100.,
        relative_lift_pct: (naive_hits > 0).then(|| (structured - naive) / naive * 100.),
    }
}

pub fn evaluate(input: &BenchmarkInput) -> Result<BenchmarkReport, KernelError> {
    if !(1..=16).contains(&input.documents.len())
        || !(1..=128).contains(&input.queries.len())
        || serde_json::to_vec(input)?.len() > 1024 * 1024
    {
        return Err(invalid("benchmark input budget exceeded"));
    }
    let tokenizer = cl100k_base().map_err(|_| invalid("tokenizer unavailable"))?;
    let mut documents = BTreeMap::new();
    let mut baseline = Vec::new();
    let mut candidate = Vec::new();
    for doc in &input.documents {
        if doc.max_chunk_tokens != BUDGET
            || documents
                .insert((&doc.tenant_id, &doc.document_id), doc)
                .is_some()
        {
            return Err(invalid(
                "benchmark requires unique scoped documents and 500 tokens in both arms",
            ));
        }
        // Validate and run the actual candidate before using this AST for baseline.
        candidate.extend(structured(doc)?);
        baseline.extend(naive(doc, &tokenizer)?);
        if baseline.len() > MAX_INDEX_CHUNKS || candidate.len() > MAX_INDEX_CHUNKS {
            return Err(invalid("benchmark index budget exceeded"));
        }
    }
    let mut ids = BTreeSet::new();
    let mut results = Vec::new();
    for query in &input.queries {
        if query.id.is_empty()
            || !ids.insert(&query.id)
            || query.text.trim().is_empty()
            || query.text.len() > 4096
            || query.allowed_acl_tags.len() > 32
        {
            return Err(invalid("invalid query or duplicate label"));
        }
        let doc = documents
            .get(&(&query.tenant_id, &query.document_id))
            .ok_or_else(|| invalid("unknown gold document"))?;
        if !allowed(&doc.tenant_id, &doc.acl_tags, query) {
            return Err(invalid("gold document not visible under fixture ACL"));
        }
        let valid = doc.blocks.iter().any(|b| match b {
            Block::Table { id, rows, .. } if id == &query.table_id => {
                rows.get(query.row_index)
                    .and_then(|r| r.get(query.column_index))
                    == Some(&query.expected_value)
            }
            _ => false,
        });
        if !valid {
            return Err(invalid("gold cell does not match source AST"));
        }
        let (nr, nf) = rank(&baseline, query);
        let (sr, sf) = rank(&candidate, query);
        results.push(QueryResult {
            id: query.id.clone(),
            naive_row_rank: nr,
            structured_row_rank: sr,
            naive_header_and_row_rank: nf,
            structured_header_and_row_rank: sf,
        });
    }
    let n = results.len();
    Ok(BenchmarkReport {
        retriever: "BM25(k1=1.2,b=0.75; Unicode alphanumeric lowercase; ACL before ranking)".into(),
        tokenizer: "cl100k_base".into(),
        chunk_tokens: BUDGET,
        top_k: TOP_K,
        corpus_blake3: blake3::hash(&serde_json::to_vec(&input.documents)?)
            .to_hex()
            .to_string(),
        queries_blake3: blake3::hash(&serde_json::to_vec(&input.queries)?)
            .to_hex()
            .to_string(),
        query_count: n,
        naive_chunks: baseline.len(),
        structured_chunks: candidate.len(),
        row_recall_at_5: recall(
            results
                .iter()
                .filter(|r| r.naive_row_rank.is_some())
                .count(),
            results
                .iter()
                .filter(|r| r.structured_row_rank.is_some())
                .count(),
            n,
        ),
        header_and_row_recall_at_5: recall(
            results
                .iter()
                .filter(|r| r.naive_header_and_row_rank.is_some())
                .count(),
            results
                .iter()
                .filter(|r| r.structured_header_and_row_rank.is_some())
                .count(),
            n,
        ),
        queries: results,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn inaccessible_chunks_do_not_affect_rank_or_inverse_document_frequency() {
        let doc = AstDocument {
            tenant_id: "t".into(),
            document_id: "d".into(),
            revision: "v".into(),
            acl_tags: vec!["dept:a".into()],
            max_chunk_tokens: 500,
            blocks: vec![],
        };
        let mut query = Query {
            id: "q".into(),
            text: "spare part".into(),
            tenant_id: "t".into(),
            allowed_acl_tags: vec!["dept:a".into()],
            document_id: "d".into(),
            table_id: "table".into(),
            row_index: 0,
            column_index: 0,
            expected_value: "unused".into(),
        };
        let evidence = BTreeSet::from([Evidence {
            table_id: "table".into(),
            row: 0,
        }]);
        let authorized = indexed(&doc, 0, "spare part", evidence.clone(), evidence.clone());
        let mut wrong = doc.clone();
        wrong.tenant_id = "other".into();
        let denied = indexed(
            &wrong,
            0,
            "spare part".repeat(20).as_str(),
            evidence.clone(),
            evidence.clone(),
        );
        assert_eq!(rank(&[authorized, denied], &query), (Some(1), Some(1)));
        query.allowed_acl_tags.clear();
        let denied = indexed(&doc, 0, "spare part", evidence.clone(), evidence);
        assert_eq!(rank(&[denied], &query), (None, None));
    }

    #[test]
    fn no_baseline_hits_has_undefined_relative_lift() {
        assert_eq!(recall(0, 2, 3).relative_lift_pct, None);
        assert_eq!(recall(2, 3, 4).absolute_points, 25.);
        assert_eq!(recall(2, 3, 4).relative_lift_pct, Some(50.));
    }
}
