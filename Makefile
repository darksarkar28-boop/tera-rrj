.PHONY: test lint lint-strict format format-check build

all: test lint format

test:
	$(info ****************** running tests ******************)
	cargo test --workspace --exclude pdfocr-python --exclude pdfocr-napi

lint-strict:
	$(info ****************** running clippy in strict mode ******************)
	cargo clippy --workspace --all-targets --exclude pdfocr-python --exclude pdfocr-napi -- -D warnings  # treat warnings as errors

lint:
	$(info ****************** running clippy in strict mode ******************)
	cargo clippy --workspace --all-targets --exclude pdfocr-python --exclude pdfocr-napi

lint-fix:
	$(info ****************** running clippy in strict mode ******************)
	cargo clippy --fix --allow-dirty --workspace --all-targets --exclude pdfocr-python --exclude pdfocr-napi

format:
	$(info ****************** formatting ******************)
	cargo fmt --all

format-check:
	$(info ****************** checking formatting ******************)
	cargo fmt --all --check

build:
	$(info ****************** building ******************)
	cargo build -p pdfocr
