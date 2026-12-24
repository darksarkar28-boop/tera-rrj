# Offline document QA appliance (R34-F62)

This is a runnable **CPU document-page quality appliance**, not an OCR/VLM or full sovereign platform. It renders real PDFs with PDFium and runs a fixed, inspectable ONNX graph (ReduceMean over a normalized 64×64 grayscale ink raster). The resulting density can flag blank pages for review; it does not recognize text, make an identity/legal determination or establish a general document accuracy metric. The graph is 188 bytes, generated with ONNX opset 13/IR 8, input float32 [1,1,64,64], output [1,1,1,1]. Its actual SHA-256 is checked before runtime. The CPU-only image intentionally has no GPU libraries; TensorRT/CUDA provider unavailability falls back to real ONNX Runtime CPU. If using a separately approved GPU runtime, the code tries configured providers with silent CPU fallback disabled and checks the numerical result; physical GPU execution is not validated here.

## Build/stage (connected, approved build host only)

Linux/amd64, CPython 3.12, Docker Engine/Compose. Review dependency licenses and base image before deployment. Fetch the exact base digest and hash-locked wheels before the isolated install:

```sh
python3.12 -m pip download --only-binary=:all: --require-hashes -r requirements.lock -d wheels
docker pull --platform linux/amd64 python@sha256:139b4d7d7a59d354cc889099e972f4b3e1652b71ee03209024e74c76660d8ac7
python3 bundle.py build --wheelhouse wheels --out offline-bundle
```

The builder verifies each wheel and metadata against the lock, installs with no index and Docker RUN network disabled, saves the content-addressed local image, and produces an archive SHA-256, exact image ID, locked Compose config and Python wheel/license inventory. This is a partial component inventory, not a complete OS/transitive native SBOM or legal license certification. BuildKit may need registry metadata during staging; this is not a claim of byte-for-byte reproducible Docker archives or a physically disconnected build.

## Transfer/import (operator-controlled offline host)

Transfer the bundle directory and the trusted verifier plus expected SHA-256 of bundle.json via an independently approved channel. The verifier and bundle directory must not be writable by untrusted callers while importing.

```sh
python3 bundle.py verify --bundle offline-bundle --expected-manifest-sha256 "$TRUSTED_SHA256"
python3 bundle.py load --bundle offline-bundle --expected-manifest-sha256 "$TRUSTED_SHA256"
docker compose -f offline-bundle/compose.json run --rm -T --no-deps --pull never \
  -v /operator/approved/document.pdf:/input/document.pdf:ro document-probe \
  /input/document.pdf --page 1 --backend tensorrt
```

The loader rejects mismatched manifest/Compose/archive before import; the loaded image ID must match the approved manifest. Compose uses pull never, network none, read-only root, nonroot user, dropped capabilities, no-new-privileges, bounded process/memory/CPU and temporary RAM filesystem. The worker refuses unless the network namespace has only loopback and an external route attempt fails; it checks interfaces before and after inference. The reported zero non-loopback packets concerns this isolated process/namespace, not the host or a complete cluster. Use operator-controlled read-only document mounts, an external deadline, trusted local source and patched container host. Limit 16 MiB PDF, 500 pages, one page at a time, bounded render size. No named raster, model download, or external service.

The Rust service is a metadata planner, not an attestation source. It records configuration SHA-256 separately; artifact digest and effective backend are unverified, no verified FIPS/egress/SLA or deployment billing. Historical records remain intact but their response claims are sanitized. `--require-fips` explicitly refuses because there is no independently validated cryptographic module. Required before full acceptance: actual trained local OCR/VLM, TensorRT/CUDA hardware and provider verification, PostgreSQL and R08/R22 scoped secrets/authorization, complete signed inventory/SBOM, Helm and disconnected-cluster install/upgrade, certified FIPS attestation and representative end-to-end acceptance. No customer data or production deployment is needed for the included test.

Tests: `python -m unittest -v test_appliance` with the locked wheels installed. Hosted workflow stages the image, builds, saves, removes the image tag, refuses a tampered archive, reloads, and executes the three actual pages with network disabled. The blank/half-black/full-black test is an exact arithmetic fixture, not a production benchmark.
