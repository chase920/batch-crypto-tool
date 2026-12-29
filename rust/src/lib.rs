//! Rust rewrite foundation. File-format support is intentionally not
//! advertised until real compatibility and round-trip tests exist.

pub mod aes_zip;
pub mod batch;
pub mod checkpoint;
pub mod content_probe;
pub mod csv_tsv;
pub mod file_dispatch;
pub mod journal;
pub mod legacy_container;
pub mod password_policy;
pub mod pdf;
pub mod safe_fs;
pub mod scan;

use sha2::{Digest, Sha256};
use std::io::{self, Read};

/// Hash a stream without loading the complete file into memory.
pub fn sha256_reader<R: Read>(mut reader: R) -> io::Result<[u8; 32]> {
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let count = reader.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }
    Ok(hasher.finalize().into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_streamed_content() {
        let digest = sha256_reader(&b"abc"[..]).expect("hash should succeed");
        assert_eq!(
            digest
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
