use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{fs, path::Path, process::Command};
use tera_rrj_sovereign::oci_layout::verify_layout;

fn blob(root: &Path, media: &str, content: &[u8]) -> Value {
    let hex = hex::encode(Sha256::digest(content));
    fs::write(root.join("blobs/sha256").join(&hex), content).unwrap();
    json!({"mediaType":media,"digest": format!("sha256:{hex}"),"size":content.len()})
}
fn fixture(root: &Path) -> (String, String) {
    fs::create_dir_all(root.join("blobs/sha256")).unwrap();
    fs::write(root.join("oci-layout"), r#"{"imageLayoutVersion":"1.0.0"}"#).unwrap();
    let tar = [0; 1024];
    let layer = blob(root, "application/vnd.oci.image.layer.v1.tar", &tar);
    let layer_pin = layer["digest"].as_str().unwrap().to_owned();
    let config = blob(
        root,
        "application/vnd.oci.image.config.v1+json",
        &serde_json::to_vec(&json!({"architecture":"amd64","os":"linux","config":{},
                "rootfs":{"type":"layers","diff_ids":[layer_pin]}}))
        .unwrap(),
    );
    let image = blob(
        root,
        "application/vnd.oci.image.manifest.v1+json",
        &serde_json::to_vec(&json!({"schemaVersion":2,"config":config,"layers":[layer]})).unwrap(),
    );
    let pin = image["digest"].as_str().unwrap().to_owned();
    fs::write(
        root.join("index.json"),
        serde_json::to_vec(&json!({"schemaVersion":2,"manifests":[image]})).unwrap(),
    )
    .unwrap();
    (pin, layer_pin)
}

#[test]
fn verified_cli_reads_manifest_config_and_layer() {
    let dir = tempfile::tempdir().unwrap();
    let (pin, _) = fixture(dir.path());
    let output = Command::new(env!("CARGO_BIN_EXE_verify-oci-layout"))
        .arg(dir.path())
        .arg(pin)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("1 pinned image(s) and 3 descriptor(s)")
    );
}

#[test]
fn fails_closed_on_same_length_byte_change_or_missing_layer() {
    let dir = tempfile::tempdir().unwrap();
    let (pin, layer) = fixture(dir.path());
    let path = dir
        .path()
        .join("blobs/sha256")
        .join(layer.strip_prefix("sha256:").unwrap());
    let mut change = [0; 1024];
    change[8] = 1;
    fs::write(&path, change).unwrap();
    assert!(verify_layout(dir.path(), std::slice::from_ref(&pin)).is_err());
    fs::remove_file(path).unwrap();
    assert!(verify_layout(dir.path(), &[pin]).is_err());
}

#[test]
fn rejects_unapproved_or_repeated_pins() {
    let dir = tempfile::tempdir().unwrap();
    let (pin, layer) = fixture(dir.path());
    assert!(verify_layout(dir.path(), &[layer]).is_err());
    assert!(verify_layout(dir.path(), &[pin.clone(), pin]).is_err());
}

#[cfg(unix)]
#[test]
fn refuses_symlinks_even_with_matching_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let (pin, layer) = fixture(dir.path());
    let path = dir
        .path()
        .join("blobs/sha256")
        .join(layer.strip_prefix("sha256:").unwrap());
    let other = dir.path().join("same-bytes");
    fs::rename(&path, &other).unwrap();
    std::os::unix::fs::symlink(other, path).unwrap();
    assert!(verify_layout(dir.path(), &[pin]).is_err());
}
