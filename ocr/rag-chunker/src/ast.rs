//! Actual bounded, deterministic AST-to-chunk transformation. No network or persistence.
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use tera_rrj_kernel::KernelError;
use tiktoken_rs::{CoreBPE, cl100k_base};

const MAX_INPUT_BYTES: usize = 1024 * 1024;
const MAX_BLOCK_BYTES: usize = 64 * 1024;
const MAX_BLOCKS: usize = 1024;
const MAX_CHUNKS: usize = 2048;
const MAX_OUTPUT_BYTES: usize = 8 * 1024 * 1024;
const TOKENIZER: &str = "cl100k_base";

fn invalid(message: &str) -> KernelError {
    KernelError::Validation(message.into())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AstDocument {
    pub tenant_id: String,
    pub document_id: String,
    pub revision: String,
    pub acl_tags: Vec<String>,
    pub max_chunk_tokens: usize,
    pub blocks: Vec<Block>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Block {
    Heading {
        id: String,
        page: u32,
        level: u8,
        text: String,
    },
    Paragraph {
        id: String,
        page: u32,
        text: String,
    },
    Table {
        id: String,
        page: u32,
        header: Vec<String>,
        rows: Vec<Vec<String>>,
    },
}

impl Block {
    fn identity(&self) -> (&str, u32) {
        match self {
            Self::Heading { id, page, .. }
            | Self::Paragraph { id, page, .. }
            | Self::Table { id, page, .. } => (id, *page),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Heading {
    pub id: String,
    pub level: u8,
    pub text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Source {
    Heading {
        block_id: String,
        page: u32,
    },
    Paragraph {
        block_id: String,
        page: u32,
        byte_start: usize,
        byte_end: usize,
    },
    Table {
        block_id: String,
        page: u32,
        row_start: usize,
        row_end: usize,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Chunk {
    pub id: String,
    pub source: Source,
    pub heading_path: Vec<Heading>,
    pub text: String,
    pub token_count: usize,
    pub acl_tags: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChunkBatch {
    pub tenant_id: String,
    pub document_id: String,
    pub revision: String,
    pub tokenizer: String,
    pub max_chunk_tokens: usize,
    pub chunks: Vec<Chunk>,
    pub manifest_blake3: String,
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'))
        && !id.contains("..")
}

fn validate(doc: &AstDocument) -> Result<(), KernelError> {
    if !valid_id(&doc.tenant_id)
        || !valid_id(&doc.document_id)
        || !valid_id(&doc.revision)
        || !(64..=8192).contains(&doc.max_chunk_tokens)
        || !(1..=MAX_BLOCKS).contains(&doc.blocks.len())
        || !(1..=32).contains(&doc.acl_tags.len())
    {
        return Err(invalid("invalid document scope, budget, or block count"));
    }
    let mut seen = BTreeSet::<String>::new();
    for tag in &doc.acl_tags {
        if !valid_id(tag) || tag.eq_ignore_ascii_case("public:all") || !seen.insert(tag.clone()) {
            return Err(invalid("invalid ACL metadata"));
        }
    }
    seen.clear();
    let mut total = 0usize;
    let mut previous_page = 0;
    for block in &doc.blocks {
        let (id, page) = block.identity();
        if !valid_id(id) || !seen.insert(id.to_string()) || page == 0 || page < previous_page {
            return Err(invalid("invalid or duplicate block identity or page order"));
        }
        previous_page = page;
        let len = match block {
            Block::Heading { level, text, .. } => {
                if !(1..=6).contains(level) || text.trim().is_empty() || text.len() > 4096 {
                    return Err(invalid("invalid heading"));
                }
                text.len()
            }
            Block::Paragraph { text, .. } => {
                if text.trim().is_empty() {
                    return Err(invalid("empty paragraph"));
                }
                text.len()
            }
            Block::Table { header, rows, .. } => {
                if !(1..=64).contains(&header.len())
                    || !(1..=2048).contains(&rows.len())
                    || rows.iter().any(|r| r.len() != header.len())
                {
                    return Err(invalid("invalid table shape"));
                }
                let mut bytes = 0usize;
                for cell in header.iter().chain(rows.iter().flatten()) {
                    if cell.len() > 4096 {
                        return Err(invalid("table cell too large"));
                    }
                    bytes = bytes.saturating_add(cell.len() + 2);
                }
                bytes
            }
        };
        if len > MAX_BLOCK_BYTES {
            return Err(invalid("block byte limit exceeded"));
        }
        total = total.saturating_add(len);
        if total > MAX_INPUT_BYTES {
            return Err(invalid("document byte limit exceeded"));
        }
    }
    Ok(())
}

fn prefix(path: &[Heading]) -> String {
    path.iter()
        .map(|h| format!("{} {}\n", "#".repeat(h.level as usize), h.text))
        .collect()
}

struct Builder<'a> {
    doc: &'a AstDocument,
    tokenizer: CoreBPE,
    path: Vec<Heading>,
    chunks: Vec<Chunk>,
    output_bytes: usize,
}

impl Builder<'_> {
    fn tokens(&self, text: &str) -> usize {
        self.tokenizer.encode_ordinary(text).len()
    }

    fn emit(&mut self, text: String, source: Source) -> Result<(), KernelError> {
        let token_count = self.tokens(&text);
        if token_count > self.doc.max_chunk_tokens || self.chunks.len() >= MAX_CHUNKS {
            return Err(invalid("chunk token/count limit exceeded"));
        }
        let identity = serde_json::to_vec(&(
            "r34-f46-chunk-v1",
            TOKENIZER,
            &self.doc.tenant_id,
            &self.doc.document_id,
            &self.doc.revision,
            self.doc.max_chunk_tokens,
            &self.doc.acl_tags,
            &source,
            &self.path,
            &text,
        ))?;
        let chunk = Chunk {
            id: blake3::hash(&identity).to_hex().to_string(),
            source,
            heading_path: self.path.clone(),
            text,
            token_count,
            acl_tags: self.doc.acl_tags.clone(),
        };
        self.output_bytes = self
            .output_bytes
            .saturating_add(serde_json::to_vec(&chunk)?.len() + 1);
        if self.output_bytes > MAX_OUTPUT_BYTES {
            return Err(invalid("serialized chunk output limit exceeded"));
        }
        self.chunks.push(chunk);
        Ok(())
    }

    fn paragraph(&mut self, id: &str, page: u32, text: &str) -> Result<(), KernelError> {
        let context = prefix(&self.path);
        let mut start = 0;
        while start < text.len() {
            let remaining = &text[start..];
            // Restrict the search window even for highly compressible strings.
            let mut window = remaining.len().min(self.doc.max_chunk_tokens * 8);
            while !remaining.is_char_boundary(window) {
                window -= 1;
            }
            let mut ends: Vec<usize> = remaining[..window].char_indices().map(|(i, _)| i).collect();
            ends.push(window);
            let mut lo = 1;
            let mut hi = ends.len() - 1;
            let mut best = 0;
            // BPE counts need not be strictly monotone; this is a bounded
            // search for a fitting prefix, not a claim of optimal packing.
            while lo <= hi {
                let mid = lo + (hi - lo) / 2;
                let candidate = format!("{context}{}", &remaining[..ends[mid]]);
                if self.tokens(&candidate) <= self.doc.max_chunk_tokens {
                    best = ends[mid];
                    lo = mid + 1;
                } else {
                    hi = mid - 1;
                }
            }
            if best == 0 {
                let first = ends[1];
                if self.tokens(&format!("{context}{}", &remaining[..first]))
                    > self.doc.max_chunk_tokens
                {
                    return Err(invalid("heading context leaves no paragraph token budget"));
                }
                best = first;
            }
            if best < remaining.len()
                && let Some((i, ch)) = remaining[..best]
                    .char_indices()
                    .rev()
                    .find(|(_, ch)| ch.is_whitespace())
            {
                let boundary = i + ch.len_utf8();
                if boundary >= best / 2
                    && self.tokens(&format!("{context}{}", &remaining[..boundary]))
                        <= self.doc.max_chunk_tokens
                {
                    best = boundary;
                }
            }
            let end = start + best;
            self.emit(
                format!("{context}{}", &text[start..end]),
                Source::Paragraph {
                    block_id: id.into(),
                    page,
                    byte_start: start,
                    byte_end: end,
                },
            )?;
            start = end;
        }
        Ok(())
    }

    fn table(
        &mut self,
        id: &str,
        page: u32,
        header: &[String],
        rows: &[Vec<String>],
    ) -> Result<(), KernelError> {
        // Structured row arrays preserve column boundaries, embedded newlines,
        // pipes and literal cells without interpreting Markdown or formulas.
        let header_text = format!(
            "{}Table header: {}\n",
            prefix(&self.path),
            serde_json::to_string(header)?
        );
        let mut body = header_text.clone();
        let mut start = 0;
        for (i, row) in rows.iter().enumerate() {
            let line = format!("Row: {}\n", serde_json::to_string(row)?);
            let candidate = format!("{body}{line}");
            if self.tokens(&candidate) > self.doc.max_chunk_tokens {
                if i == start {
                    return Err(invalid(
                        "table header plus one row exceeds chunk token budget",
                    ));
                }
                self.emit(
                    body,
                    Source::Table {
                        block_id: id.into(),
                        page,
                        row_start: start,
                        row_end: i,
                    },
                )?;
                start = i;
                body = format!("{header_text}{line}");
                if self.tokens(&body) > self.doc.max_chunk_tokens {
                    return Err(invalid(
                        "table header plus one row exceeds chunk token budget",
                    ));
                }
            } else {
                body = candidate;
            }
        }
        self.emit(
            body,
            Source::Table {
                block_id: id.into(),
                page,
                row_start: start,
                row_end: rows.len(),
            },
        )
    }
}

/// Transform a validated document AST. ACL tags are carried as metadata; the
/// caller must obtain grants from a trusted authorization boundary.
pub fn chunk_document(doc: &AstDocument) -> Result<ChunkBatch, KernelError> {
    validate(doc)?;
    let tokenizer = cl100k_base().map_err(|_| invalid("tokenizer unavailable"))?;
    let mut builder = Builder {
        doc,
        tokenizer,
        path: Vec::new(),
        chunks: Vec::new(),
        output_bytes: 0,
    };
    for block in &doc.blocks {
        match block {
            Block::Heading {
                id,
                page,
                level,
                text,
            } => {
                builder.path.retain(|h| h.level < *level);
                builder.path.push(Heading {
                    id: id.clone(),
                    level: *level,
                    text: text.clone(),
                });
                builder.emit(
                    prefix(&builder.path),
                    Source::Heading {
                        block_id: id.clone(),
                        page: *page,
                    },
                )?;
            }
            Block::Paragraph { id, page, text } => builder.paragraph(id, *page, text)?,
            Block::Table {
                id,
                page,
                header,
                rows,
            } => builder.table(id, *page, header, rows)?,
        }
    }
    let manifest = serde_json::to_vec(&(
        "r34-f46-manifest-v1",
        TOKENIZER,
        &doc.tenant_id,
        &doc.document_id,
        &doc.revision,
        doc.max_chunk_tokens,
        &doc.acl_tags,
        &builder.chunks,
    ))?;
    Ok(ChunkBatch {
        tenant_id: doc.tenant_id.clone(),
        document_id: doc.document_id.clone(),
        revision: doc.revision.clone(),
        tokenizer: TOKENIZER.into(),
        max_chunk_tokens: doc.max_chunk_tokens,
        chunks: builder.chunks,
        manifest_blake3: blake3::hash(&manifest).to_hex().to_string(),
    })
}
