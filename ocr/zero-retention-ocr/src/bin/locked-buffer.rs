//! One-shot Linux x86_64 worker. Trusted launcher supplies independent keys on
//! fd 3; encrypted input comes from stdin. No plaintext or proof on failure.
#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
fn main() {
    std::process::exit(1);
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod worker {
    use aes_gcm::{
        Aes256Gcm, Nonce, Tag,
        aead::{AeadInPlace, KeyInit},
    };
    use hmac::{Hmac, Mac};
    use serde::Serialize;
    use sha2::Sha256;
    use zeroize::{Zeroize, Zeroizing};

    const MAX_PAYLOAD: usize = 256 * 1024;
    const MAGIC: &[u8; 4] = b"ZDR1";
    const DOMAIN: &str = "rrj-f53-buffer-v1";
    type Result<T> = std::result::Result<T, ()>;

    fn id(s: &str) -> bool {
        !s.is_empty()
            && s.len() <= 64
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
    }

    fn pipe(fd: i32, access: i32) -> Result<()> {
        // SAFETY: zeroed stat storage is initialized by fstat on success.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(fd, &mut st) } != 0
            || st.st_mode & libc::S_IFMT != libc::S_IFIFO
            || unsafe { libc::fcntl(fd, libc::F_GETFL) } & libc::O_ACCMODE != access
        {
            return Err(());
        }
        Ok(())
    }

    fn setup(probe: bool) -> Result<()> {
        pipe(0, libc::O_RDONLY)?;
        pipe(1, libc::O_WRONLY)?;
        pipe(2, libc::O_WRONLY)?;
        if !probe {
            pipe(3, libc::O_RDONLY)?;
        }
        // SAFETY: all calls operate on this dedicated one-shot process. Apply
        // irreversible restrictions before admitting keys or ciphertext.
        unsafe {
            if libc::syscall(
                libc::SYS_close_range,
                if probe { 3u32 } else { 4u32 },
                u32::MAX,
                0u32,
            ) != 0
            {
                return Err(());
            }
            let no_core = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            if libc::setrlimit(libc::RLIMIT_CORE, &no_core) != 0
                || libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) != 0
                || libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) != 0
                || libc::mlockall(libc::MCL_CURRENT | libc::MCL_FUTURE) != 0
                || libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
            {
                return Err(());
            }
            // A blocked launcher cannot keep sensitive input alive indefinitely.
            if libc::signal(libc::SIGALRM, libc::SIG_DFL) == libc::SIG_ERR {
                return Err(());
            }
            let mut signals: libc::sigset_t = std::mem::zeroed();
            if libc::sigemptyset(&mut signals) != 0
                || libc::sigaddset(&mut signals, libc::SIGALRM) != 0
                || libc::sigprocmask(libc::SIG_UNBLOCK, &signals, std::ptr::null_mut()) != 0
            {
                return Err(());
            }
            libc::alarm(20);
        }
        restrict_syscalls()
    }

    fn restrict_syscalls() -> Result<()> {
        // Classic BPF over seccomp_data; reject other architectures (including
        // x32 syscall numbers, which cannot match this exact allowlist).
        // No filesystem opens, sockets, connect, fork, exec, ptrace, io_uring,
        // process_vm_* or privilege changes. All inherited FDs are pipes.
        const LD_WORD_ABS: u16 = 0x20;
        const JEQ: u16 = 0x15;
        const RET: u16 = 0x06;
        const ALLOW: u32 = 0x7fff0000;
        const ERRNO: u32 = 0x00050000 | libc::EPERM as u32;
        const KILL: u32 = 0x80000000;
        let mut code = vec![
            libc::sock_filter {
                code: LD_WORD_ABS,
                jt: 0,
                jf: 0,
                k: 4,
            },
            libc::sock_filter {
                code: JEQ,
                jt: 1,
                jf: 0,
                k: 0xc000003e,
            },
            libc::sock_filter {
                code: RET,
                jt: 0,
                jf: 0,
                k: KILL,
            },
            libc::sock_filter {
                code: LD_WORD_ABS,
                jt: 0,
                jf: 0,
                k: 0,
            },
        ];
        for call in [
            libc::SYS_read,
            libc::SYS_write,
            libc::SYS_close,
            libc::SYS_brk,
            libc::SYS_mmap,
            libc::SYS_munmap,
            libc::SYS_mremap,
            libc::SYS_mprotect,
            libc::SYS_madvise,
            libc::SYS_futex,
            libc::SYS_rt_sigreturn,
            libc::SYS_rt_sigprocmask,
            libc::SYS_exit,
            libc::SYS_exit_group,
            libc::SYS_clock_gettime,
            libc::SYS_getrandom,
            libc::SYS_sigaltstack,
            libc::SYS_getpid,
            libc::SYS_gettid,
        ] {
            code.push(libc::sock_filter {
                code: JEQ,
                jt: 0,
                jf: 1,
                k: call as u32,
            });
            code.push(libc::sock_filter {
                code: RET,
                jt: 0,
                jf: 0,
                k: ALLOW,
            });
        }
        code.push(libc::sock_filter {
            code: RET,
            jt: 0,
            jf: 0,
            k: ERRNO,
        });
        let program = libc::sock_fprog {
            len: code.len() as u16,
            filter: code.as_mut_ptr(),
        };
        // SAFETY: kernel copies the live BPF buffer when installing the filter.
        if unsafe {
            libc::prctl(
                libc::PR_SET_SECCOMP,
                2,
                &program as *const libc::sock_fprog,
                0,
                0,
            )
        } != 0
        {
            return Err(());
        }
        Ok(())
    }

    fn read_exact(fd: i32, mut out: &mut [u8]) -> Result<()> {
        while !out.is_empty() {
            // SAFETY: valid, exclusively borrowed destination for read.
            let n = unsafe { libc::read(fd, out.as_mut_ptr().cast(), out.len()) };
            if n < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            if n <= 0 {
                return Err(());
            }
            out = &mut out[n as usize..];
        }
        Ok(())
    }

    fn eof(fd: i32) -> Result<()> {
        let mut byte = Zeroizing::new([0u8; 1]);
        if unsafe { libc::read(fd, byte.as_mut_ptr().cast(), 1) } == 0 {
            Ok(())
        } else {
            Err(())
        }
    }

    fn write_all(fd: i32, mut bytes: &[u8]) -> Result<()> {
        while !bytes.is_empty() {
            let n = unsafe { libc::write(fd, bytes.as_ptr().cast(), bytes.len()) };
            if n < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            if n <= 0 {
                return Err(());
            }
            bytes = &bytes[n as usize..];
        }
        Ok(())
    }

    #[derive(Serialize)]
    struct Receipt<'a> {
        protocol: &'static str,
        tenant: &'a str,
        session: &'a str,
        key_id: &'a str,
        nonce_hex: String,
        authenticated_bytes: usize,
        authenticated_decryption: bool,
        owned_plaintext_buffer_wiped: bool,
        process_memory_locked: bool,
        core_dumps_disabled: bool,
        file_network_syscalls_denied: bool,
        ocr_performed: bool,
        production_zero_retention_verified: bool,
    }

    fn process(tenant: &str, session: &str, key_id: &str) -> Result<()> {
        if ![tenant, session, key_id].into_iter().all(id) {
            return Err(());
        }
        setup(false)?;
        // No keys in argv, env, or files. Independent decrypt and receipt
        // keys supplied via a trusted pipe after the OS protections succeed.
        let mut keys = Zeroizing::new([0u8; 64]);
        read_exact(3, keys.as_mut())?;
        eof(3)?;
        unsafe {
            libc::close(3);
        }
        if keys[..32].iter().all(|&v| v == 0)
            || keys[32..].iter().all(|&v| v == 0)
            || keys[..32] == keys[32..]
        {
            return Err(());
        }
        let mut header = [0u8; 20]; // magic, nonce, BE ciphertext length
        read_exact(0, &mut header)?;
        if &header[..4] != MAGIC {
            return Err(());
        }
        let size = u32::from_be_bytes(header[16..20].try_into().map_err(|_| ())?) as usize;
        if size == 0 || size > MAX_PAYLOAD {
            return Err(());
        }
        let mut payload = Zeroizing::new(vec![0; size]);
        read_exact(0, payload.as_mut_slice())?;
        let mut tag = [0u8; 16];
        read_exact(0, &mut tag)?;
        eof(0)?;
        let aad = format!("{DOMAIN}\0{tenant}\0{session}\0{key_id}");
        {
            let cipher = Aes256Gcm::new_from_slice(&keys[..32]).map_err(|_| ())?;
            cipher
                .decrypt_in_place_detached(
                    Nonce::from_slice(&header[4..16]),
                    aad.as_bytes(),
                    payload.as_mut_slice(),
                    Tag::from_slice(&tag),
                )
                .map_err(|_| ())?;
        }
        // No configurable plaintext callback, upload, inference or echo.
        // This is authenticated-buffer handling, not an OCR implementation.
        payload.as_mut_slice().zeroize();
        if payload.iter().any(|&v| v != 0) {
            return Err(());
        }
        drop(payload);
        let receipt = Receipt {
            protocol: DOMAIN,
            tenant,
            session,
            key_id,
            nonce_hex: hex::encode(&header[4..16]),
            authenticated_bytes: size,
            authenticated_decryption: true,
            owned_plaintext_buffer_wiped: true,
            process_memory_locked: true,
            core_dumps_disabled: true,
            file_network_syscalls_denied: true,
            ocr_performed: false,
            production_zero_retention_verified: false,
        };
        let receipt = serde_json::to_value(receipt).map_err(|_| ())?;
        let body = serde_json::to_vec(&receipt).map_err(|_| ())?;
        let signature = {
            let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&keys[32..]).map_err(|_| ())?;
            mac.update(&body);
            hex::encode(mac.finalize().into_bytes())
        };
        keys.as_mut().zeroize();
        let message = serde_json::json!({"receipt":receipt,"hmac_sha256":signature});
        let mut out = serde_json::to_vec(&message).map_err(|_| ())?;
        out.push(b'\n');
        write_all(1, &out)
    }

    fn probe() -> Result<()> {
        setup(true)?;
        // Prove the actual worker filter denies both a harmless local file
        // open and socket creation. No data or network request is involved.
        let file = unsafe { libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY) };
        if file >= 0 {
            unsafe {
                libc::close(file);
            }
            return Err(());
        }
        if std::io::Error::last_os_error().raw_os_error() != Some(libc::EPERM) {
            return Err(());
        }
        let socket = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
        if socket >= 0 {
            unsafe {
                libc::close(socket);
            }
            return Err(());
        }
        if std::io::Error::last_os_error().raw_os_error() != Some(libc::EPERM) {
            return Err(());
        }
        write_all(1,b"{\"file_denied\":true,\"socket_denied\":true,\"memory_locked\":true,\"core_dumps_disabled\":true}\n")
    }

    pub fn main() {
        std::panic::set_hook(Box::new(|_| {}));
        let args: Vec<String> = std::env::args().skip(1).collect();
        let result = match args.as_slice() {
            [mode] if mode == "probe" => probe(),
            [mode, tenant, session, key] if mode == "decrypt" => process(tenant, session, key),
            _ => Err(()),
        };
        if result.is_err() {
            let _ = write_all(
                2,
                b"Encrypted buffer worker refused input or required OS controls.\n",
            );
            std::process::exit(1);
        }
        std::process::exit(0);
    }
}
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn main() {
    worker::main();
}
