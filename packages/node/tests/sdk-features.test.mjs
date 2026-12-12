// Exercise the public renamed SDK through the native boundary with real fixtures.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";
import PdfOcr, { PdfOcr as NamedPdfOcr, searchItems } from "pdfocr";

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), "../../..");
const fixture = (name) => join(repoRoot, "integration_tests_data", name);
const options = { ocrEnabled: false, quiet: true };

test("renamed default and named SDK exports preserve spatial extraction and metadata", async () => {
  assert.equal(PdfOcr, NamedPdfOcr);
  const parser = new PdfOcr({
    ...options,
    extractDocumentMetadata: true,
    extractContentBounds: true,
    extractBlocks: true,
    emitWordBoxes: true,
    includeComplexity: true,
  });
  const result = await parser.parse(new Uint8Array(readFileSync(fixture("sample.pdf"))));
  assert.ok(result.totalPages > 0);
  const page = result.pages[0];
  assert.match(page.text, /Sample/);
  assert.ok(page.textItems.some((item) => item.width > 0 && item.height > 0));
  assert.ok(page.blocks.length > 0);
  assert.ok(page.contentBounds.width > 0);
  assert.equal(result.docMeta.rawFileSize, readFileSync(fixture("sample.pdf")).length);
  assert.equal(page.complexity.pageNumber, 1);
  assert.ok(searchItems(page.textItems, { phrase: "Sample" }).length > 0);
  assert.ok((await parser.isComplex(fixture("sample.pdf"))).length > 0);
});

test("AcroForm values and annotations survive native SDK conversion", async () => {
  const parser = new PdfOcr({ ...options, extractFormFields: true, extractAnnotations: true });
  const form = await parser.parse(fixture("filled_acroform.pdf"));
  assert.ok(form.pages.some((page) => page.formFields?.some((field) => field.value)));
  const annotated = await parser.parse(fixture("annotation_text.pdf"));
  assert.ok(annotated.pages.some((page) => page.annotations?.length > 0));
});

test("rendering and image extraction return real image bytes", async () => {
  const parser = new PdfOcr({ ...options, extractImages: true });
  // Full-page scans are deliberately excluded from figure extraction. Use a
  // PDF with a real inline image, large enough to pass the figure-size filter.
  const content = "q 100 0 0 100 50 50 cm /Im1 Do Q";
  const image = "00FFFF00>";
  const objects = [
    "<< /Type /Catalog /Pages 2 0 R >>",
    "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
    "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 600 800] /Contents 4 0 R /Resources << /XObject << /Im1 5 0 R >> >> >>",
    `<< /Length ${content.length} >>\nstream\n${content}\nendstream`,
    `<< /Type /XObject /Subtype /Image /Width 2 /Height 2 /ColorSpace /DeviceGray /BitsPerComponent 8 /Filter /ASCIIHexDecode /Length ${image.length} >>\nstream\n${image}\nendstream`,
  ];
  let pdf = "%PDF-1.7\n";
  const offsets = [];
  objects.forEach((object, i) => {
    offsets.push(Buffer.byteLength(pdf));
    pdf += `${i + 1} 0 obj\n${object}\nendobj\n`;
  });
  const xref = Buffer.byteLength(pdf);
  pdf += `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n`;
  pdf += offsets.map((offset) => `${String(offset).padStart(10, "0")} 00000 n \n`).join("");
  pdf += `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xref}\n%%EOF\n`;
  const images = await parser.parse(Buffer.from(pdf));
  assert.ok(images.images.length > 0);
  assert.ok(images.images.some((image) => image.bytes.length > 0));
  const [screenshot] = await parser.screenshot(fixture("sample.pdf"), [1]);
  assert.ok(screenshot.width > 0 && screenshot.height > 0);
  assert.deepEqual([...screenshot.imageBuffer.subarray(0, 8)], [137, 80, 78, 71, 13, 10, 26, 10]);
});

test("invalid document data rejects through the public asynchronous API", async () => {
  await assert.rejects(new PdfOcr(options).parse(Buffer.from("not a PDF")));
});
