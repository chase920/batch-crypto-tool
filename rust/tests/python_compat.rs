use batch_crypto_tool::legacy_container::{decrypt_file, encrypt_file};
use std::fs;
use std::path::PathBuf;

#[test]
fn reads_python_v1_and_v2_fixtures_and_writes_rust_v2() {
    let fixture_v1 = PathBuf::from(std::env::var("BENC_PYTHON_V1").expect("v1 fixture path"));
    let fixture_v2 = PathBuf::from(std::env::var("BENC_PYTHON_V2").expect("v2 fixture path"));
    let output_dir = PathBuf::from(std::env::var("BENC_COMPAT_OUT").expect("output directory"));
    fs::create_dir_all(&output_dir).unwrap();

    let expected = b"Python to Rust compatibility fixture\x00\xff";
    for (fixture, name) in [(fixture_v1, "v1"), (fixture_v2, "v2")] {
        let output = output_dir.join(format!("rust-read-{name}.bin"));
        decrypt_file(&fixture, &output, "Compat-Pass-2026").unwrap();
        assert_eq!(fs::read(output).unwrap(), expected);
    }

    let source = output_dir.join("rust-source.bin");
    fs::write(&source, expected).unwrap();
    let encrypted = output_dir.join("rust-v2.enc");
    encrypt_file(&source, &encrypted, "Compat-Pass-2026").unwrap();
}
