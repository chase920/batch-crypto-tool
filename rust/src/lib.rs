//! Rust rewrite foundation.
//!
//! This crate is intentionally a small, auditable starting point. Format
//! handlers must be added only after their compatibility and round-trip tests
//! are in place. Never report a format as supported merely because its
//! extension is recognized.

use sha2::{Digest, Sha256};
use std::io::{self, Read};

/// Hash a stream without loading the entire file into memory.
pub fn sha256_reader<R: Read>(mut reader: R) -> io::Result<[u8; 32]> {
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];

    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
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
            digest.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
