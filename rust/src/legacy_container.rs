//! Backward-compatible BENC1F1E encrypted-file container.
//!
//! Version 2 matches the Python implementation: PBKDF2-HMAC-SHA256 derives
//! separate AES-256-CTR and HMAC-SHA256 keys; the MAC covers the header and
//! ciphertext. Authentication is checked before plaintext is published.
//! Version 1 AES-256-GCM files remain readable for legacy compatibility.

use aes::Aes256;
use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use anyhow::{anyhow, bail, Context, Result};
use ctr::cipher::{KeyIvInit, StreamCipher};
use hmac::{Hmac, Mac};
use pbkdf2::pbkdf2_hmac;
use rand::{rngs::OsRng, RngCore};
use sha2::Sha256;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use zeroize::Zeroizing;

use crate::safe_fs::write_new_atomically;

const MAGIC: &[u8; 8] = b"BENC1F1E";
const VERSION_GCM: u8 = 1;
const VERSION_STREAM: u8 = 2;
const ITERATIONS: u32 = 200_000;
const MIN_ITERATIONS: u32 = 10_000;
const MAX_ITERATIONS: u32 = 10_000_000;
const SALT_LEN: usize = 16;
const GCM_NONCE_LEN: usize = 12;
const CTR_IV_LEN: usize = 16;
const TAG_LEN: usize = 32;
const GCM_TAG_LEN: usize = 16;
const V1_HEADER_LEN: usize = 8 + 1 + 4 + SALT_LEN + GCM_NONCE_LEN;
const V2_HEADER_LEN: usize = 8 + 1 + 4 + SALT_LEN + CTR_IV_LEN;
const CHUNK_SIZE: usize = 256 * 1024;

type HmacSha256 = Hmac<Sha256>;
type Aes256Ctr = ctr::Ctr128BE<Aes256>;

fn derive_keys(
    password: &str,
    salt: &[u8; SALT_LEN],
    iterations: u32,
) -> Result<Zeroizing<[u8; 64]>> {
    if password.is_empty() {
        bail!("密码不能为空");
    }
    if !(MIN_ITERATIONS..=MAX_ITERATIONS).contains(&iterations) {
        bail!("加密文件的 PBKDF2 迭代次数超出安全允许范围");
    }
    let mut material = Zeroizing::new([0u8; 64]);
    pbkdf2_hmac::<Sha256>(password.as_bytes(), salt, iterations, &mut *material);
    Ok(material)
}

fn make_header(version: u8, salt: &[u8; SALT_LEN], iv: &[u8]) -> Vec<u8> {
    let mut header = Vec::with_capacity(if version == VERSION_GCM {
        V1_HEADER_LEN
    } else {
        V2_HEADER_LEN
    });
    header.extend_from_slice(MAGIC);
    header.push(version);
    header.extend_from_slice(&ITERATIONS.to_be_bytes());
    header.extend_from_slice(salt);
    header.extend_from_slice(iv);
    header
}

fn parse_iterations(header: &[u8]) -> Result<u32> {
    if header.len() < 13 || &header[..8] != MAGIC {
        bail!("不是本工具的加密文件（魔数不匹配）");
    }
    let version = header[8];
    if version != VERSION_GCM && version != VERSION_STREAM {
        bail!("不支持的加密格式版本：{version}");
    }
    let iterations = u32::from_be_bytes(header[9..13].try_into()?);
    if !(MIN_ITERATIONS..=MAX_ITERATIONS).contains(&iterations) {
        bail!("加密文件的 PBKDF2 迭代次数超出安全允许范围");
    }
    Ok(iterations)
}

/// Encrypt a file using the same streaming v2 format as the Python baseline.
/// The destination must not already exist; the source is never deleted.
pub fn encrypt_file(
    source: impl AsRef<Path>,
    destination: impl AsRef<Path>,
    password: &str,
) -> Result<u64> {
    if password.is_empty() {
        bail!("密码不能为空");
    }
    let source = source.as_ref();
    let source_size = source.metadata().context("无法读取源文件信息")?.len();

    let mut salt = [0u8; SALT_LEN];
    let mut iv = [0u8; CTR_IV_LEN];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut iv);
    let header = make_header(VERSION_STREAM, &salt, &iv);
    let keys = derive_keys(password, &salt, ITERATIONS)?;
    let mut cipher = Aes256Ctr::new_from_slices(&keys[..32], &iv)
        .map_err(|_| anyhow!("无法初始化 AES-256-CTR"))?;
    let mut mac = <HmacSha256 as Mac>::new_from_slice(&keys[32..])
        .map_err(|_| anyhow!("无法初始化 HMAC-SHA256"))?;
    mac.update(&header);

    write_new_atomically(destination, |output| {
        let mut input = File::open(source)?;
        output.write_all(&header)?;
        let mut buffer = vec![0u8; CHUNK_SIZE];
        loop {
            let count = input.read(&mut buffer)?;
            if count == 0 {
                break;
            }
            cipher.apply_keystream(&mut buffer[..count]);
            mac.update(&buffer[..count]);
            output.write_all(&buffer[..count])?;
        }
        output.write_all(&mac.finalize().into_bytes())?;
        Ok(())
    })?;
    Ok(source_size)
}

/// Decrypt either legacy v1 AES-GCM or streaming v2 AES-CTR/HMAC files.
/// Authentication is verified before a destination file is published.
pub fn decrypt_file(
    source: impl AsRef<Path>,
    destination: impl AsRef<Path>,
    password: &str,
) -> Result<u64> {
    if password.is_empty() {
        bail!("密码不能为空");
    }
    let source = source.as_ref();
    let mut input = File::open(source).context("无法打开加密文件")?;
    let mut prefix = [0u8; 9];
    input.read_exact(&mut prefix).context("加密文件头不完整")?;
    if &prefix[..8] != MAGIC {
        bail!("不是本工具的加密文件（魔数不匹配）");
    }

    match prefix[8] {
        VERSION_GCM => {
            let mut blob = prefix.to_vec();
            input.read_to_end(&mut blob)?;
            let plaintext = decrypt_v1_bytes(&blob, password)?;
            let size = plaintext.len() as u64;
            write_new_atomically(destination, |output| {
                output.write_all(&plaintext)?;
                Ok(())
            })?;
            Ok(size)
        }
        VERSION_STREAM => decrypt_v2_stream(&mut input, destination, password),
        version => bail!("不支持的加密格式版本：{version}"),
    }
}

fn decrypt_v1_bytes(blob: &[u8], password: &str) -> Result<Vec<u8>> {
    if blob.len() < V1_HEADER_LEN + GCM_TAG_LEN {
        bail!("加密文件已损坏");
    }
    let iterations = parse_iterations(blob)?;
    let salt: [u8; SALT_LEN] = blob[13..13 + SALT_LEN].try_into()?;
    let nonce_start = 13 + SALT_LEN;
    let nonce = Nonce::from_slice(&blob[nonce_start..nonce_start + GCM_NONCE_LEN]);
    let keys = derive_keys(password, &salt, iterations)?;
    let cipher =
        Aes256Gcm::new_from_slice(&keys[..32]).map_err(|_| anyhow!("无法初始化 AES-256-GCM"))?;
    cipher
        .decrypt(nonce, &blob[V1_HEADER_LEN..])
        .map_err(|_| anyhow!("密码错误或文件已损坏"))
}

fn decrypt_v2_stream(
    input: &mut File,
    destination: impl AsRef<Path>,
    password: &str,
) -> Result<u64> {
    let file_size = input.metadata()?.len();
    if file_size < (V2_HEADER_LEN + TAG_LEN) as u64 {
        bail!("加密文件已损坏");
    }

    input.seek(SeekFrom::Start(0))?;
    let mut header = vec![0u8; V2_HEADER_LEN];
    input.read_exact(&mut header)?;
    let iterations = parse_iterations(&header)?;
    let salt: [u8; SALT_LEN] = header[13..13 + SALT_LEN].try_into()?;
    let iv: [u8; CTR_IV_LEN] = header[13 + SALT_LEN..V2_HEADER_LEN].try_into()?;
    let keys = derive_keys(password, &salt, iterations)?;
    let ciphertext_len = file_size - V2_HEADER_LEN as u64 - TAG_LEN as u64;

    // First pass: authenticate the complete ciphertext without creating plaintext.
    let mut verifier = <HmacSha256 as Mac>::new_from_slice(&keys[32..])
        .map_err(|_| anyhow!("无法初始化 HMAC-SHA256"))?;
    verifier.update(&header);
    input.seek(SeekFrom::Start(V2_HEADER_LEN as u64))?;
    let mut remaining = ciphertext_len;
    let mut buffer = vec![0u8; CHUNK_SIZE];
    while remaining > 0 {
        let take = remaining.min(buffer.len() as u64) as usize;
        input.read_exact(&mut buffer[..take])?;
        verifier.update(&buffer[..take]);
        remaining -= take as u64;
    }
    let mut stored_tag = [0u8; TAG_LEN];
    input.read_exact(&mut stored_tag)?;
    verifier
        .verify_slice(&stored_tag)
        .map_err(|_| anyhow!("密码错误或文件已损坏"))?;

    // Second pass: decrypt into a private temporary file and authenticate again
    // before atomic publication, protecting against source changes between passes.
    let mut cipher = Aes256Ctr::new_from_slices(&keys[..32], &iv)
        .map_err(|_| anyhow!("无法初始化 AES-256-CTR"))?;
    let mut second_mac = <HmacSha256 as Mac>::new_from_slice(&keys[32..])
        .map_err(|_| anyhow!("无法初始化 HMAC-SHA256"))?;
    second_mac.update(&header);

    write_new_atomically(destination, |output| {
        input.seek(SeekFrom::Start(V2_HEADER_LEN as u64))?;
        let mut left = ciphertext_len;
        let mut chunk = vec![0u8; CHUNK_SIZE];
        while left > 0 {
            let take = left.min(chunk.len() as u64) as usize;
            input.read_exact(&mut chunk[..take])?;
            second_mac.update(&chunk[..take]);
            cipher.apply_keystream(&mut chunk[..take]);
            output.write_all(&chunk[..take])?;
            left -= take as u64;
        }
        let mut final_tag = [0u8; TAG_LEN];
        input.read_exact(&mut final_tag)?;
        second_mac.verify_slice(&final_tag).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "密码错误或文件已损坏")
        })?;
        Ok(())
    })?;
    Ok(ciphertext_len)
}

/// True when the file begins with the historical BENC1F1E container marker.
pub fn is_encrypted(path: impl AsRef<Path>) -> bool {
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(_) => return false,
    };
    let mut magic = [0u8; 8];
    file.read_exact(&mut magic).is_ok() && &magic == MAGIC
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn streams_binary_files_and_round_trips() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("input.bin");
        let encrypted = dir.path().join("input.bin.enc");
        let decrypted = dir.path().join("restored.bin");
        let original: Vec<u8> = (0..=255).cycle().take(900_123).collect();
        fs::write(&source, &original).unwrap();

        assert_eq!(
            encrypt_file(&source, &encrypted, "correct horse").unwrap(),
            original.len() as u64
        );
        assert!(is_encrypted(&encrypted));
        assert_eq!(
            decrypt_file(&encrypted, &decrypted, "correct horse").unwrap(),
            original.len() as u64
        );
        assert_eq!(fs::read(&decrypted).unwrap(), original);
        assert_eq!(fs::read(&source).unwrap(), original);
    }

    #[test]
    fn decrypts_legacy_v1_gcm_container() {
        let password = "legacy-password";
        let salt = [0x13u8; SALT_LEN];
        let nonce = [0x37u8; GCM_NONCE_LEN];
        let keys = derive_keys(password, &salt, ITERATIONS).unwrap();
        let cipher = Aes256Gcm::new_from_slice(&keys[..32]).unwrap();
        let plaintext = b"legacy v1 container fixture";
        let encrypted = cipher
            .encrypt(Nonce::from_slice(&nonce), plaintext.as_ref())
            .unwrap();
        let mut blob = make_header(VERSION_GCM, &salt, &nonce);
        blob.extend_from_slice(&encrypted);

        assert_eq!(decrypt_v1_bytes(&blob, password).unwrap(), plaintext);
    }

    #[test]
    fn wrong_password_does_not_publish_plaintext() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("input.txt");
        let encrypted = dir.path().join("input.enc");
        let output = dir.path().join("output.txt");
        fs::write(&source, b"confidential").unwrap();
        encrypt_file(&source, &encrypted, "right").unwrap();

        assert!(decrypt_file(&encrypted, &output, "wrong").is_err());
        assert!(!output.exists());
        assert_eq!(fs::read(&source).unwrap(), b"confidential");
    }

    #[test]
    fn modified_ciphertext_is_rejected_without_output() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("input.txt");
        let encrypted = dir.path().join("input.enc");
        let output = dir.path().join("output.txt");
        fs::write(&source, b"authenticated content").unwrap();
        encrypt_file(&source, &encrypted, "password").unwrap();

        let mut bytes = fs::read(&encrypted).unwrap();
        bytes[V2_HEADER_LEN + 1] ^= 0x40;
        fs::write(&encrypted, bytes).unwrap();

        assert!(decrypt_file(&encrypted, &output, "password").is_err());
        assert!(!output.exists());
    }

    #[test]
    fn existing_destination_is_never_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("input.txt");
        let encrypted = dir.path().join("input.enc");
        fs::write(&source, b"content").unwrap();
        fs::write(&encrypted, b"do not replace").unwrap();

        assert!(encrypt_file(&source, &encrypted, "password").is_err());
        assert_eq!(fs::read(&encrypted).unwrap(), b"do not replace");
    }
}
