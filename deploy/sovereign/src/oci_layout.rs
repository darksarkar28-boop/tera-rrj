//! Offline verification of explicitly pinned OCI image layout files.
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs::{File, symlink_metadata};
use std::io::{self, Read, Write};
use std::path::Path;

const IMAGE: &str = "application/vnd.oci.image.manifest.v1+json";
const CONFIG: &str = "application/vnd.oci.image.config.v1+json";
const JSON_LIMIT: u64 = 4 * 1024 * 1024;
const MAX_TOTAL: u64 = 64 * 1024 * 1024 * 1024;
const MAX_DESCRIPTORS: usize = 4096;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Descriptor {
    media_type: String,
    digest: String,
    size: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Layout {
    image_layout_version: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Index {
    schema_version: u32,
    manifests: Vec<Descriptor>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Manifest {
    schema_version: u32,
    config: Descriptor,
    layers: Vec<Descriptor>,
}

#[derive(Debug)]
pub struct VerifiedLayout {
    pub images: usize,
    pub descriptors: usize,
}

fn invalid(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

fn digest_hex(digest: &str) -> io::Result<&str> {
    let hex = digest
        .strip_prefix("sha256:")
        .ok_or_else(|| invalid("expected sha256 digest"))?;
    if hex.len() != 64
        || !hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(invalid("invalid sha256 digest encoding"));
    }
    Ok(hex)
}

fn regular_file(path: &Path) -> io::Result<File> {
    if !symlink_metadata(path)?.is_file() {
        return Err(invalid("expected a regular OCI file"));
    }
    let file = File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err(invalid("expected a regular OCI file"));
    }
    Ok(file)
}

fn read_json(file: File) -> io::Result<Vec<u8>> {
    let mut data = Vec::new();
    file.take(JSON_LIMIT + 1).read_to_end(&mut data)?;
    if data.len() as u64 > JSON_LIMIT {
        return Err(invalid("OCI JSON exceeds read limit"));
    }
    Ok(data)
}

fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> io::Result<T> {
    serde_json::from_slice(bytes).map_err(|_| invalid("invalid OCI JSON"))
}

struct Budget {
    bytes: u64,
    descriptors: usize,
}

impl Budget {
    fn open(&mut self, dir: &Path, desc: &Descriptor) -> io::Result<File> {
        let hex = digest_hex(&desc.digest)?;
        self.descriptors += 1;
        self.bytes = self
            .bytes
            .checked_add(desc.size)
            .ok_or_else(|| invalid("OCI byte budget exceeded"))?;
        if self.descriptors > MAX_DESCRIPTORS || self.bytes > MAX_TOTAL {
            return Err(invalid("OCI verification budget exceeded"));
        }
        let file = regular_file(&dir.join(hex))?;
        if file.metadata()?.len() != desc.size {
            return Err(invalid("OCI descriptor size mismatch"));
        }
        Ok(file)
    }

    fn json<T: serde::de::DeserializeOwned>(
        &mut self,
        dir: &Path,
        desc: &Descriptor,
    ) -> io::Result<T> {
        let data = read_json(self.open(dir, desc)?)?;
        if data.len() as u64 != desc.size
            || hex::encode(Sha256::digest(&data)) != digest_hex(&desc.digest)?
        {
            return Err(invalid("OCI descriptor digest or size mismatch"));
        }
        decode(&data)
    }

    fn stream(&mut self, dir: &Path, desc: &Descriptor) -> io::Result<()> {
        struct ShaWriter(Sha256);
        impl Write for ShaWriter {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.0.update(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut reader = self.open(dir, desc)?.take(desc.size + 1);
        let mut writer = ShaWriter(Sha256::new());
        let size = io::copy(&mut reader, &mut writer)?;
        if size != desc.size || hex::encode(writer.0.finalize()) != digest_hex(&desc.digest)? {
            return Err(invalid("OCI descriptor digest or size mismatch"));
        }
        Ok(())
    }
}

/// Verify an extracted, read-only layout staged by the operator. The pins must
/// come from the approved release record, not from the layout being verified.
/// Only direct OCI image manifests are supported; nested indexes fail closed.
pub fn verify_layout(root: &Path, pins: &[String]) -> io::Result<VerifiedLayout> {
    if pins.is_empty() || pins.len() > MAX_DESCRIPTORS {
        return Err(invalid("supply at least one approved OCI image digest"));
    }
    let mut expected = BTreeSet::new();
    for pin in pins {
        digest_hex(pin)?;
        if !expected.insert(pin.as_str()) {
            return Err(invalid("duplicate approved OCI image digest"));
        }
    }
    let blobs = root.join("blobs").join("sha256");
    for dir in [root, root.join("blobs").as_path(), blobs.as_path()] {
        if !symlink_metadata(dir)?.is_dir() {
            return Err(invalid("expected ordinary OCI directories"));
        }
    }
    let layout: Layout = decode(&read_json(regular_file(&root.join("oci-layout"))?)?)?;
    let index: Index = decode(&read_json(regular_file(&root.join("index.json"))?)?)?;
    if layout.image_layout_version != "1.0.0"
        || index.schema_version != 2
        || index.manifests.len() != expected.len()
    {
        return Err(invalid(
            "unsupported OCI layout version or unexpected manifest count",
        ));
    }
    let mut budget = Budget {
        bytes: 0,
        descriptors: 0,
    };
    for image in &index.manifests {
        if image.media_type != IMAGE || !expected.remove(image.digest.as_str()) {
            return Err(invalid("unapproved or unsupported OCI image manifest"));
        }
        let manifest: Manifest = budget.json(&blobs, image)?;
        if manifest.schema_version != 2 || manifest.config.media_type != CONFIG {
            return Err(invalid("unsupported OCI image configuration"));
        }
        let _: serde_json::Map<String, serde_json::Value> =
            budget.json(&blobs, &manifest.config)?;
        for layer in &manifest.layers {
            if !matches!(
                layer.media_type.as_str(),
                "application/vnd.oci.image.layer.v1.tar"
                    | "application/vnd.oci.image.layer.v1.tar+gzip"
                    | "application/vnd.oci.image.layer.v1.tar+zstd"
            ) {
                return Err(invalid("unsupported OCI layer media type"));
            }
            budget.stream(&blobs, layer)?;
        }
    }
    Ok(VerifiedLayout {
        images: index.manifests.len(),
        descriptors: budget.descriptors,
    })
}
