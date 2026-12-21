//! Deterministic offline handling of one bounded UTF-8 document.
use serde::Serialize;
use unicode_segmentation::UnicodeSegmentation;

pub const MAX_INPUT_BYTES: usize = 32 * 1024;
pub const MAX_PREVIEW_GRAPHEMES: usize = 160;
pub const MAX_PREVIEW_BYTES: usize = 2048;

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum PlanResult {
    Completed {
        steps: u8,
        word_count: usize,
        preview: String,
        truncated: bool,
    },
    NoText {
        steps: u8,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanError {
    InputTooLarge,
    StepBudgetExhausted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    Normalize,
    Count,
    Preview,
}

/// Execute the fixed document plan. Input is ordinary text, never instructions.
/// Return no partial preview if the caller supplies fewer steps than the run needs.
pub fn run(input: &str, max_steps: u8) -> Result<PlanResult, PlanError> {
    if input.len() > MAX_INPUT_BYTES {
        return Err(PlanError::InputTooLarge);
    }
    let mut stage = Stage::Normalize;
    let mut normalized = String::new();
    let mut word_count = 0;
    for steps in 1..=max_steps.min(3) {
        stage = match stage {
            Stage::Normalize => {
                for token in input.split_whitespace() {
                    if !normalized.is_empty() {
                        normalized.push(' ');
                    }
                    normalized.push_str(token);
                }
                if normalized.is_empty() {
                    return Ok(PlanResult::NoText { steps });
                }
                Stage::Count
            }
            Stage::Count => {
                word_count = normalized.unicode_words().count();
                Stage::Preview
            }
            Stage::Preview => {
                let mut preview = String::new();
                let mut truncated = false;
                for (i, grapheme) in normalized.graphemes(true).enumerate() {
                    if i >= MAX_PREVIEW_GRAPHEMES
                        || preview.len() + grapheme.len() > MAX_PREVIEW_BYTES
                    {
                        truncated = true;
                        break;
                    }
                    preview.push_str(grapheme);
                }
                return Ok(PlanResult::Completed {
                    steps,
                    word_count,
                    preview,
                    truncated,
                });
            }
        };
    }
    Err(PlanError::StepBudgetExhausted)
}
