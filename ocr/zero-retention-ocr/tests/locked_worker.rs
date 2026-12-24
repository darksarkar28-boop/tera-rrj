#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{AeadInPlace, KeyInit},
};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::{
    fs::File,
    io::Write,
    os::fd::{AsRawFd, FromRawFd},
    os::unix::process::{CommandExt, ExitStatusExt},
    process::{Child, Command, Output, Stdio},
    time::{Duration, Instant},
};
use tempfile::tempdir;

const CANARY: &[u8] = b"SYNTHETIC-ONLY-ZDR-CANARY";
const KEYS: [u8; 64] = [
    4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4,
    7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
];

fn packet(nonce: u8, plaintext: &[u8], aad: &str) -> Vec<u8> {
    let mut data = plaintext.to_vec();
    let n = [nonce; 12];
    let cipher = Aes256Gcm::new_from_slice(&KEYS[..32]).unwrap();
    let tag = cipher
        .encrypt_in_place_detached(Nonce::from_slice(&n), aad.as_bytes(), &mut data)
        .unwrap();
    let mut frame = b"ZDR1".to_vec();
    frame.extend_from_slice(&n);
    frame.extend_from_slice(&(data.len() as u32).to_be_bytes());
    frame.extend_from_slice(&data);
    frame.extend_from_slice(&tag);
    frame
}

fn spawn(
    tenant: &str,
    session: &str,
    key_id: &str,
    fail_lock: bool,
    cwd: &std::path::Path,
) -> (Child, File) {
    let mut fds = [0i32; 2];
    assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
    // SAFETY: pipe2 returned uniquely owned open descriptors.
    let reader = unsafe { File::from_raw_fd(fds[0]) };
    let writer = unsafe { File::from_raw_fd(fds[1]) };
    let fd = reader.as_raw_fd();
    let mut command = Command::new(env!("CARGO_BIN_EXE_locked-buffer"));
    command
        .args(["decrypt", tenant, session, key_id])
        .current_dir(cwd)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // SAFETY: only async-signal-safe syscalls before exec, no other
    // threads/allocations used in the callback.
    unsafe {
        command.pre_exec(move || {
            if libc::dup2(fd, 3) < 0 || libc::fcntl(3, libc::F_SETFD, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            if fail_lock {
                let limit = libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                };
                if libc::setrlimit(libc::RLIMIT_MEMLOCK, &limit) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    let child = command.spawn().unwrap();
    drop(reader);
    (child, writer)
}

fn run(
    tenant: &str,
    session: &str,
    key_id: &str,
    keys: &[u8],
    data: &[u8],
    fail_lock: bool,
) -> Output {
    let dir = tempdir().unwrap();
    let (mut child, mut writer) = spawn(tenant, session, key_id, fail_lock, dir.path());
    let _ = writer.write_all(keys);
    drop(writer);
    let _ = child.stdin.take().unwrap().write_all(data);
    let result = child.wait_with_output().unwrap();
    assert_eq!(
        std::fs::read_dir(dir.path()).unwrap().count(),
        0,
        "unexpected worker disk output"
    );
    result
}
fn denied(out: Output) {
    assert!(!out.status.success());
    assert!(out.stdout.is_empty(), "unexpected receipt");
    assert!(!String::from_utf8_lossy(&out.stderr).contains(std::str::from_utf8(CANARY).unwrap()));
}

#[test]
fn actual_aead_and_independently_verified_receipt() {
    let frame = packet(1, CANARY, "rrj-f53-buffer-v1\0tenant-a\0session-a\0key-1");
    let out = run("tenant-a", "session-a", "key-1", &KEYS, &frame, false);
    assert!(out.status.success(), "{:?}", out.stderr);
    assert!(!String::from_utf8_lossy(&out.stdout).contains(std::str::from_utf8(CANARY).unwrap()));
    let result: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let receipt = &result["receipt"];
    assert_eq!(receipt["authenticated_bytes"], CANARY.len());
    assert_eq!(receipt["nonce_hex"], "010101010101010101010101");
    assert_eq!(receipt["authenticated_decryption"], true);
    assert_eq!(receipt["owned_plaintext_buffer_wiped"], true);
    assert_eq!(receipt["process_memory_locked"], true);
    assert_eq!(receipt["core_dumps_disabled"], true);
    assert_eq!(receipt["file_network_syscalls_denied"], true);
    assert_eq!(receipt["production_zero_retention_verified"], false);
    assert_eq!(receipt["ocr_performed"], false);
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&KEYS[32..]).unwrap();
    mac.update(&serde_json::to_vec(receipt).unwrap());
    mac.verify_slice(&hex::decode(result["hmac_sha256"].as_str().unwrap()).unwrap())
        .unwrap();
    let mut changed = receipt.clone();
    changed["tenant"] = "forged".into();
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&KEYS[32..]).unwrap();
    mac.update(&serde_json::to_vec(&changed).unwrap());
    assert!(
        mac.verify_slice(&hex::decode(result["hmac_sha256"].as_str().unwrap()).unwrap())
            .is_err()
    );
}

#[test]
fn rejects_wrong_scope_wrong_key_and_corruption() {
    let good = packet(2, CANARY, "rrj-f53-buffer-v1\0tenant-a\0session-a\0key-1");
    for (tenant, session, key) in [
        ("tenant-b", "session-a", "key-1"),
        ("tenant-a", "session-b", "key-1"),
        ("tenant-a", "session-a", "key-2"),
    ] {
        denied(run(tenant, session, key, &KEYS, &good, false));
    }
    let mut wrong = KEYS;
    wrong[0] ^= 1;
    denied(run("tenant-a", "session-a", "key-1", &wrong, &good, false));
    let mut altered = good.clone();
    *altered.last_mut().unwrap() ^= 1;
    denied(run(
        "tenant-a",
        "session-a",
        "key-1",
        &KEYS,
        &altered,
        false,
    ));
    denied(run(
        "tenant-a",
        "session-a",
        "key-1",
        &KEYS[..63],
        &good,
        false,
    ));
    denied(run(
        "tenant-a",
        "session-a",
        "key-1",
        &[1u8; 64],
        &good,
        false,
    ));
}

#[test]
fn rejects_bad_frames_and_lock_failure() {
    let good = packet(3, CANARY, "rrj-f53-buffer-v1\0tenant-a\0session-a\0key-1");
    let mut extra = good.clone();
    extra.push(0);
    let mut over = good.clone();
    over[16..20].copy_from_slice(&u32::MAX.to_be_bytes());
    for data in [
        extra,
        over,
        good[..good.len() - 1].to_vec(),
        b"invalid".to_vec(),
    ] {
        denied(run("tenant-a", "session-a", "key-1", &KEYS, &data, false));
    }
    denied(run("tenant-a", "session-a", "key-1", &KEYS, &good, true));
}

#[test]
fn real_seccomp_probe() {
    let out = Command::new(env!("CARGO_BIN_EXE_locked-buffer"))
        .arg("probe")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert!(out.status.success(), "{:?}", out.stderr);
    let proof: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(proof["file_denied"], true);
    assert_eq!(proof["socket_denied"], true);
}

fn wait_locked(child: &mut Child) {
    let path = format!("/proc/{}/status", child.id());
    let start = Instant::now();
    loop {
        let status = std::fs::read_to_string(&path).unwrap_or_default();
        let locked = status
            .lines()
            .find_map(|s| s.strip_prefix("VmLck:"))
            .and_then(|s| s.split_whitespace().next()?.parse::<u64>().ok())
            .unwrap_or(0);
        if locked > 0
            && status
                .lines()
                .any(|s| s.starts_with("NoNewPrivs:") && s.ends_with('1'))
        {
            break;
        }
        assert!(
            child.try_wait().unwrap().is_none(),
            "worker failed before locking"
        );
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "worker never locked its address space"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn cancellation_and_crash_issue_no_receipt_or_core_file() {
    for sig in [libc::SIGTERM, libc::SIGABRT] {
        let dir = tempdir().unwrap();
        let (mut child, mut writer) = spawn("tenant-a", "session-a", "key-1", false, dir.path());
        wait_locked(&mut child);
        writer.write_all(&KEYS).unwrap();
        drop(writer);
        // Encrypted partial frame, no EOF or tag; no plaintext authenticated.
        child.stdin.as_mut().unwrap().write_all(b"ZDR1").unwrap();
        assert_eq!(unsafe { libc::kill(child.id() as i32, sig) }, 0);
        let out = child.wait_with_output().unwrap();
        assert_eq!(out.status.signal(), Some(sig));
        assert!(out.stdout.is_empty());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }
}

#[test]
fn blocked_ingress_hits_process_deadline_without_receipt() {
    let dir = tempdir().unwrap();
    let (mut child, writer) = spawn("tenant-a", "session-a", "key-1", false, dir.path());
    wait_locked(&mut child);
    let start = Instant::now();
    // Keep the trusted key pipe open but never supply data.
    while child.try_wait().unwrap().is_none() {
        if start.elapsed() > Duration::from_secs(24) {
            let _ = child.kill();
            panic!("worker deadline did not fire");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    drop(writer);
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.signal(), Some(libc::SIGALRM));
    assert!(out.stdout.is_empty());
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
}
