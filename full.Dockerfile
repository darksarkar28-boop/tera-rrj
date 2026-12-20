# Standalone pdfocr change: build the CLI and install PDFium for runtime discovery.
# Stage 1: Build from source
FROM rust:1-bookworm AS builder

RUN apt-get update && apt-get install -y \
    libclang-dev \
    libtesseract-dev \
    libleptonica-dev \
    cmake \
    g++ \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY crates/ ./crates/
COPY core/ ./core/

# Enterprise proxies may supply a trusted CA bundle without embedding it in the image:
# docker build --secret id=ca-certificates,src=/path/to/trusted-ca-bundle.pem .
RUN --mount=type=secret,id=ca-certificates,target=/etc/ssl/certs/ca-certificates.crt \
    cargo build --locked --release -p pdfocr --features system-tesseract -j 2

# Stage 2: Runtime image with conversion tools
FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    libtesseract5 \
    liblept5  \
    tesseract-ocr-eng \
    ca-certificates \
    libreoffice \
    && rm -rf /var/lib/apt/lists/*

COPY LICENSE /usr/share/doc/pdfocr/LICENSE
COPY --from=builder /build/target/release/pdfocr /usr/local/bin/pdfocr
COPY --from=builder /root/.cache/pdfium-rs/*/*/lib/libpdfium.so /usr/local/lib/pdfium-rs/
ENV PDFIUM_LIB_PATH="/usr/local/lib/pdfium-rs"
ENV TESSDATA_PREFIX="/usr/share/tesseract-ocr/5/tessdata"

CMD ["/bin/sh"]
