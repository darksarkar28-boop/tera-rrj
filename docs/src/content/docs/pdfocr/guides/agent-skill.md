---
title: Agent Skill
description: Add PdfOcr as a skill for coding agents like Claude Code, Cursor, and others.
sidebar:
  order: 11
---

Coding agents can invoke the local `pdfocr` CLI after a source build. This repository does not publish a separate agent-skill package.

## Setup

Build the CLI using the repository's source instructions, then give the agent access to `target/release/pdfocr` (or install with `cargo install --path crates/pdfocr --locked`). Verify with `pdfocr --version`.

The [upstream agent skill](https://github.com/run-llama/llamaparse-agent-skills/blob/main/skills/liteparse/SKILL.md) belongs to a separate project. Its package, command names, and ranked-search helper are not provided by this fork; adapt its commands to `pdfocr` before use.

LibreOffice is required for Office conversion. No API key is required for local PDF parsing.

## Useful agent patterns

These extraction patterns keep repeated document work small and predictable.

- **Parse once to a file, then search that file.** Each `pdfocr parse` re-extracts the whole document,
  so the skill has the agent parse to a temp file and run all subsequent searches against it.
- **Minimize round-trips.** Fetch a match and its surrounding context in a single command, and batch
  independent lookups together rather than spending a turn per search term.
- **Bound every output.** Results are capped so a single lookup can't flood the context window.
- **Escalate to ranked search** when keyword matching stalls, instead of firing off keyword variants
  one turn at a time.

## Example prompts

Once the CLI is installed, you can ask your coding agent things like:

- "Parse this PDF and extract the text as JSON"
- "Extract text from all the DOCX files in the `./contracts` folder"
- "Screenshot pages 1-5 of this PDF at 300 DPI"
- "Parse this scanned document using the PaddleOCR server on localhost:8828"
- "Get the bounding boxes for all text on page 3"

## Related

PdfOcr is one of several ways to give an agent document-processing capabilities. For cloud parsing
of complex documents, MCP servers, and workflow nodes, see
[Using LlamaIndex with AI Agents](/for-agents/).
