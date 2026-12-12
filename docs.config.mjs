export default {
  section: "pdfocr",
  label: "PdfOcr",
  content: [
    { src: "./docs/src/content/docs/pdfocr", dest: "pdfocr" },
  ],
  sidebar: [{
    label: "PdfOcr",
    content: { type: "autogenerate", directory: "pdfocr", collapsed: true },
  }],
};
