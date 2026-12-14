//! WinZip AES-256 container helpers for formats without native password support.
//! A container contains exactly one regular file, preserving its original bytes.

use anyhow::{bail, Context, Result};
use std::fs::File;
use std::io::{Read, Write};
use std::path::Path;
use zip::write::SimpleFileOptions;
use zip::{AesMode, CompressionMethod, ZipArchive, ZipWriter};

use crate::safe_fs::write_new_atomically;

const COPY_BUFFER: usize = 256 * 1024;

pub fn encrypt_single_file(
    source: impl AsRef<Path>,
    destination: impl AsRef<Path>,
    password: &str,
    entry_name: &str,
) -> Result<u64> {
    if password.is_empty() {
        bail!("密码不能为空");
    }
    if entry_name.is_empty() || entry_name.contains('/') || entry_name.contains('\\') {
        bail!("压缩包内部文件名无效");
    }
    let source = source.as_ref();
    let size = source.metadata().context("无法读取源文件信息")?.len();
    let options = SimpleFileOptions::default()
        .compression_method(CompressionMethod::Deflated)
        .with_aes_encryption(AesMode::Aes256, password);

    write_new_atomically(destination, |output| {
        let mut archive = ZipWriter::new(output);
        archive.start_file(entry_name, options)
            .map_err(std::io::Error::other)?;
        let mut input = File::open(source)?;
        let mut buffer = vec![0u8; COPY_BUFFER];
        loop {
            let count = input.read(&mut buffer)?;
            if count == 0 { break; }
            archive.write_all(&buffer[..count])?;
        }
        archive.finish().map_err(std::io::Error::other)?;
        Ok(())
    })?;
    Ok(size)
}

pub fn decrypt_single_file(
    source: impl AsRef<Path>,
    destination: impl AsRef<Path>,
    password: &str,
) -> Result<u64> {
    if password.is_empty() {
        bail!("密码不能为空");
    }
    let destination = destination.as_ref();
    let file = File::open(source).context("无法打开 ZIP 文件")?;
    let mut archive = ZipArchive::new(file).context("不是有效的 ZIP 压缩包")?;
    let mut selected = None;
    for index in 0..archive.len() {
        let entry = archive.by_index(index)?;
        if !entry.is_dir() {
            if selected.is_some() {
                bail!("该压缩包包含多个文件，单文件容器模式拒绝自动解包");
            }
            selected = Some(index);
        }
    }
    let index = selected.ok_or_else(|| anyhow::anyhow!("压缩包内没有文件"))?;
    write_new_atomically(destination, |output| {
        let mut entry = archive.by_index_decrypt(index, password.as_bytes())
            .map_err(std::io::Error::other)?;
        std::io::copy(&mut entry, output)?;
        Ok(())
    })?;
    Ok(destination.metadata()?.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn encrypted_zip_round_trip_preserves_binary_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("report.csv");
        let encrypted = dir.path().join("report.csv.zip");
        let restored = dir.path().join("report.csv.restored");
        let bytes = b"account,amount\r\n001,2\r\nraw,\x00\xff\r\n";
        fs::write(&source, bytes).unwrap();

        encrypt_single_file(&source, &encrypted, "Zip-Password-2026", "report.csv").unwrap();
        assert!(ZipArchive::new(File::open(&encrypted).unwrap()).is_ok());
        decrypt_single_file(&encrypted, &restored, "Zip-Password-2026").unwrap();
        assert_eq!(fs::read(restored).unwrap(), bytes);
    }

    #[test]
    fn wrong_password_does_not_publish_file() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("report.csv");
        let encrypted = dir.path().join("report.zip");
        let restored = dir.path().join("restored.csv");
        fs::write(&source, b"secret").unwrap();
        encrypt_single_file(&source, &encrypted, "correct", "report.csv").unwrap();

        assert!(decrypt_single_file(&encrypted, &restored, "wrong").is_err());
        assert!(!restored.exists());
    }
}
