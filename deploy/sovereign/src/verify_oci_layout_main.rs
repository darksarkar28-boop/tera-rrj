use std::path::Path;
use std::process::ExitCode;
use tera_rrj_sovereign::oci_layout::verify_layout;

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let Some(root) = args.next() else {
        eprintln!("Usage: verify-oci-layout DIRECTORY sha256:DIGEST [sha256:DIGEST ...]");
        return ExitCode::from(2);
    };
    let pins = args.map(|s| s.into_string()).collect::<Result<Vec<_>, _>>();
    let Ok(pins) = pins else {
        eprintln!("OCI pins must be ASCII SHA-256 digests");
        return ExitCode::from(2);
    };
    match verify_layout(Path::new(&root), &pins) {
        Ok(result) => {
            println!(
                "Verified {} pinned image(s) and {} descriptor(s)",
                result.images, result.descriptors
            );
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("OCI verification failed: {error}");
            ExitCode::FAILURE
        }
    }
}
