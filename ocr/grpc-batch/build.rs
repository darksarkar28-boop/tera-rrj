fn main() {
    #[cfg(feature = "transport")]
    {
        let mut config = prost_build::Config::new();
        config.protoc_executable(protoc_bin_vendored::protoc_bin_path().expect("vendored protoc"));
        tonic_prost_build::configure()
            .compile_with_config(config, &["proto/batch.proto"], &["proto"])
            .expect("compile F50 batch contract");
        println!("cargo:rerun-if-changed=proto/batch.proto");
    }
}
