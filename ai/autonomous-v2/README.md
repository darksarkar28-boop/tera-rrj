# Local document plan

The standalone command performs three fixed operations on UTF-8 text:
normalize whitespace, count Unicode words, and emit a short grapheme-safe
preview. Empty text is a distinct result. Input and output are bounded, and
a plan with too few steps fails without exposing a partial result.

```sh
printf 'Sample   document\n' | cargo run --locked \
  --manifest-path ai/autonomous-v2/Cargo.toml --bin run-document-plan
```

The command does not run user-supplied instructions, invoke tools, contact a
model or external service, or persist the input. It is not mounted on the
public agent route. The existing trajectory metadata does not become evidence
of model execution, self-improvement, R11/R38 integration, or sandbox speed.
