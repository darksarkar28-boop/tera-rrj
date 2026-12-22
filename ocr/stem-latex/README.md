# R34-F49 local formula images and exact polynomial checks

The opt-in CPU CLI `recognize_formula.py` executes the official Apache-2.0
[Paddle PP-FormulaNet-S model](https://huggingface.co/PaddlePaddle/PP-FormulaNet-S/tree/0572450e501be9eb1b1cdb7e00fccf4b22fab4df)
using the native Paddle 3.0 inference runtime. The exact graph, weights
and tokenizer configuration are size- and SHA-256-verified before loading.
Its grayscale preprocessing follows the published [PaddleX formula
processor](https://github.com/PaddlePaddle/PaddleX/tree/develop/paddlex/inference/models/formula_recognition).
This model is not ONNX UniMERNet/dots.ocr; no chemical diagram recognition
or domain fine-tune is implemented by this adapter.

Provision Linux x86-64 CPython 3.12 dependencies and the three official
model files outside inference, using the pins in the dedicated CI workflow.
Keep artifacts in operator-controlled immutable storage.

```sh
python -m pip install --only-binary=:all: --require-hashes -r requirements-formula.txt
python recognize_formula.py --models /operator/verified-formula < cropped-formula.pgm
printf '%s' '{"latex":"(x+1)^2","reference":"x^2+2x+1"}' | python symbolic.py
```

Input is one pre-cropped upright formula, strict binary P5 grayscale with
bounded dimensions and pixels. CPU only, fixed 384x384 preprocessing,
bounded subprocess CPU/address space/output/deadline and no core dumps;
no named images, no inference-time download or remote model fallback.
The runtime does not intentionally make network calls; this is not proof
of OS-enforced zero egress or zero retention. Use an isolated runtime.

The generated token sequence must contain EOS, bounded known token IDs and
nonempty printable output. The raw recognized LaTeX remains **untrusted**:
never execute it or pass it to a TeX engine. Output always requires source
review; there is no fabricated confidence, caller BLEU or claimed SLA.
The symbolic check is separate. Only an explicitly bounded subset of
rational multivariate polynomials (addition/subtraction, multiplication,
literal positive/negative rational coefficients, nonzero constant
denominators, small nonnegative integer exponents, constant perfect
square roots, balanced grouping and at most one equals sign) is parsed.
No eval, sympify / parse_expr of user strings, arbitrary macros,
variable denominators, non-polynomial functions, integrals, ambiguous
implicit multiplication after division, or unbounded symbolic expansion.
All arithmetic uses exact SymPy QQ polynomials and limits degree, terms,
coefficient bit length, variables, nesting and token count. An equality
marked non-identity may still hold for some variable values; it is not
solved or declared universally false. A reference comparison matches
expressions or equation sides (including swapped sides), not arbitrary
solution-set equivalence. Symbolic validity is not image accuracy.

CI uses three synthetic rendered formulas (linear equation, true stacked
fraction and superscript), independently labeled token exact-match,
unsmoothed corpus BLEU-4 and symbolic match. It also checks corrupt model,
blank/malformed inputs, unsupported TeX, coefficient/complexity bounds
and decoder truncation. The three-case synthetic BLEU is not representative
acceptance evidence. The model card's English BLEU is 87%, not 96%.

The legacy Rust WAL service is metadata-only, not a model runner. It no
longer asserts measured BLEU, block grouping or verified zero-egress
from request flags. The historic formula digest binds framed metadata,
not source-image accuracy. Remaining: actual layout/multiline proof
grouping, licensed generalized math/chemical recognition, representative
independent >96% BLEU evidence, authenticated R38/R41/R42 integration and
production isolation/review. No user documents are used in the fixtures.
