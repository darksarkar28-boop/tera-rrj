FROM python@sha256:139b4d7d7a59d354cc889099e972f4b3e1652b71ee03209024e74c76660d8ac7
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1
COPY requirements.lock /app/requirements.lock
COPY wheelhouse /wheels
RUN python -m pip install --no-cache-dir --no-index --find-links=/wheels --require-hashes -r /app/requirements.lock && python -m pip check && python -c "import onnxruntime,pypdfium2,numpy" && rm -rf /wheels
COPY worker.py page-density.onnx.b64 /app/
USER 65532:65532
ENTRYPOINT ["python","/app/worker.py"]
