"""Create one fixture bucket in the loopback-only S3 protocol emulator."""
import socket
import time

import boto3
from botocore.config import Config

for attempt in range(60):
    try:
        with socket.create_connection(("127.0.0.1", 5000), timeout=0.5):
            break
    except OSError:
        time.sleep(0.25)
else:
    raise RuntimeError("Loopback S3 fixture unavailable")

s3 = boto3.client(
    "s3",
    endpoint_url="http://127.0.0.1:5000",
    region_name="us-east-1",
    aws_access_key_id="synthetic-fixture-access",
    aws_secret_access_key="synthetic-fixture-secret",
    config=Config(connect_timeout=2, read_timeout=2, retries={"max_attempts": 0}),
)
s3.create_bucket(Bucket="f55-fixture")
