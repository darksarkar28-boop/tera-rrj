# PdfOcr से PDF और स्कैन पढ़ें

[English](../README.md) · [कमांड की पूरी सूची](USAGE.md#cli-reference) · [सैंपल फ़ाइलें](../integration_tests_data)

PdfOcr PDF में मौजूद टेक्स्ट सीधे पढ़ता है। स्कैन की हुई रसीद या फ़ोटो के लिए यह OCR का इस्तेमाल करता है। दोनों काम आपके कंप्यूटर पर हो सकते हैं।

## 1. प्रोजेक्ट तैयार करें

[स्थिर Rust टूलचेन](https://rustup.rs/) और Git इंस्टॉल करें। नीचे दिए गए कमांड Debian और Ubuntu के लिए हैं। दूसरे सिस्टम के लिए [बिल्ड गाइड](USAGE.md#building) देखें।

```sh
sudo apt-get install build-essential pkg-config libtesseract-dev libleptonica-dev tesseract-ocr-eng tesseract-ocr-hin
git clone https://github.com/darksarkar28-boop/tera-rrj.git
cd tera-rrj
cargo build --locked -p pdfocr --features system-tesseract
```

पहले बिल्ड में इंटरनेट की ज़रूरत होगी। इसके बाद नीचे दिए गए कमांड रेपो के मुख्य फ़ोल्डर से चलाएँ।

## 2. साथ आई फ़ाइलों से जाँचें

टेक्स्ट वाली PDF का पहला पेज पढ़ें। आउटपुट में `Apple Inc.` दिखना चाहिए।

```sh
./target/debug/pdfocr parse demo/docs/apple-10k-2024.pdf --no-ocr --max-pages 1
```

[स्कैन की हुई रसीद](../integration_tests_data/receipt_scan.pdf) को JSON में बदलें।

```sh
./target/debug/pdfocr parse integration_tests_data/receipt_scan.pdf --format json -o receipt.json
```

`receipt.json` में `pages[0].text` के अंदर दुकान का नाम और कुल रकम देखें। `text_items` में हर अंश की जगह और OCR का कॉन्फ़िडेंस स्कोर मिलता है।

## 3. अपनी फ़ाइल पढ़ें

नीचे `scan.pdf` की जगह अपनी फ़ाइल का पाथ लिखें। `hin+eng` किसी पेज पर हिंदी और अंग्रेज़ी दोनों को पढ़ने के लिए है।

```sh
./target/debug/pdfocr parse scan.pdf --ocr-language hin+eng --format markdown -o output.md
```

अगर भाषा की फ़ाइलें पहले से इंस्टॉल हैं, तो `--tessdata-path` के साथ उस फ़ोल्डर का पाथ दें जिसमें `hin.traineddata` और `eng.traineddata` रखी हैं। [OCR सेटअप](USAGE.md#ocr-setup) में और विकल्प मिलेंगे।
