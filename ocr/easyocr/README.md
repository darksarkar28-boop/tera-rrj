# EasyOCR Service

This is a simple Flask server that wraps EasyOCR to conform to the PdfOcr OCR API specification (see `../../OCR_API_SPEC.md`).

## Build and Run

```bash
# install and run (in one command)
uv run server.py
```

## Usage

The service exposes a single endpoint:

- `POST /ocr` - Perform OCR on an uploaded image

### Parameters

- `file` - Image file (multipart/form-data)
- `language` - Language code (e.g., 'en', 'fr', 'de')

### Example

```bash
curl -X POST -F "file=@image.png" -F "language=en" http://localhost:8828/ocr
```

### Response Format

```json
{
  "results": [
    {
      "text": "recognized text",
      "bbox": [x1, y1, x2, y2],
      "confidence": 0.95
    }
  ]
}
```

This conforms to the PdfOcr OCR API specification.

## Supported Languages

EasyOCR supports 80+ languages. Common language codes:

- `en` - English
- `fr` - French
- `de` - German
- `es` - Spanish
- `zh` - Chinese
- `ja` - Japanese
- `ko` - Korean
- `ar` - Arabic

Full list: https://www.jaided.ai/easyocr/

## Use with PdfOcr

Once the server is running, use it with PdfOcr OSS:

```bash
# Parse with EasyOCR
pdfocr parse document.pdf --ocr-server-url http://localhost:8828/ocr

# With specific language
pdfocr parse document.pdf --ocr-server-url http://localhost:8828/ocr --ocr-language zh
```

Or in code:

```typescript
import { PdfOcr } from 'pdfocr';

const parser = new PdfOcr({
  ocrServerUrl: 'http://localhost:8828/ocr',
  ocrLanguage: 'en',
});

const result = await parser.parse('document.pdf');
```

## Testing

If you make changes to the server, make sure to adapt and run tests:

```bash
uv run pytest test_server.py
```
