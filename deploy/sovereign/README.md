# Offline OCI image preflight

Check an already extracted, read-only [OCI image layout](https://github.com/opencontainers/image-spec/blob/main/image-layout.md)
against image digests from the trusted release record:

```sh
cargo run --locked --manifest-path deploy/sovereign/Cargo.toml \
  --bin verify-oci-layout -- /staging/oci-image "sha256:$APPROVED_IMAGE_DIGEST"
```

The verifier reads actual manifest, config and layer bytes, checks descriptor
sizes and SHA-256 digests, rejects missing blobs and symlinks, and never uses
the network. The supplied pins have to match all root manifest entries.
It accepts direct OCI image manifests only, not nested platform indexes or
Docker archive format. Stage the files in a directory that cannot be changed
while checking and importing. A match proves content integrity against the
supplied pins, not the provenance of the pins themselves. This command does
not install a chart, import or execute a container, or deploy to a cluster.
