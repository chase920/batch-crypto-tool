//! CSV/TSV business entry points.
//!
//! CSV and TSV are encrypted as WinZip AES-256 single-file containers.
//! Payload bytes are preserved without decoding, conversion, or normalization.

use crate::aes_zip::{decrypt_single_file, encrypt_single_file};
use anyhow::{bail, Context, Result};
use std::path::{Path, PathBuf};

fn is_csv_tsv(path: &Path) -> bool {
    match path
        .extension()
        .and_then(|v| v.to_str())
        .map(|v| v.to_ascii_lowercase())
    {
        Some(ext) => ext == "csv" || ext == "tsv",
        None => false,
    }
}

/// Encrypt to a sibling <filename>.zip, retaining the original source.
pub fn encrypt_csv_tsv(source: impl AsRef<Path>, password: &str) -> Result<PathBuf> {
    let source = source.as_ref();
    if !is_csv_tsv(source) {
        bail!("仅支持 CSV 或 TSV 文件");
    }
    let name = source.file_name().context("源文件名无效")?;
    let entry_name = name.to_str().context("文件名不是有效 UTF-8")?;
    let mut output_name = name.to_os_string();
    output_name.push(".zip");
    let destination = source.with_file_name(output_name);
    encrypt_single_file(source, &destination, password, entry_name)?;
    Ok(destination)
}

/// Decrypt to an explicit CSV/TSV destination, never overwriting existing files.
pub fn decrypt_csv_tsv(
    source: impl AsRef<Path>,
    destination: impl AsRef<Path>,
    password: &str,
) -> Result<u64> {
    let destination = destination.as_ref();
    if !is_csv_tsv(destination) {
        bail!("解密目标必须使用 .csv 或 .tsv 扩展名");
    }
    decrypt_single_file(source, destination, password)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn csv_round_trip_preserves_original_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("ledger.CSV");
        let bytes = b"\xef\xbb\xbfa,b,,\r\n=\"000123\",x,,\r\nraw,\x00\xff\r\n";
        fs::write(&source, bytes).unwrap();
        let encrypted = encrypt_csv_tsv(&source, "csv-password").unwrap();
        assert_eq!(encrypted.file_name().unwrap(), "ledger.CSV.zip");
        assert!(source.exists());
        let restored = dir.path().join("restored.csv");
        decrypt_csv_tsv(&encrypted, &restored, "csv-password").unwrap();
        assert_eq!(fs::read(restored).unwrap(), bytes);
    }

    #[test]
    fn tsv_round_trip_and_wrong_password_are_safe() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("data.tsv");
        fs::write(&source, b"a\tb\r\n001\t2\r\n").unwrap();
        let encrypted = encrypt_csv_tsv(&source, "correct").unwrap();
        let restored = dir.path().join("restored.tsv");
        assert!(decrypt_csv_tsv(&encrypted, &restored, "wrong").is_err());
        assert!(!restored.exists());
        decrypt_csv_tsv(&encrypted, &restored, "correct").unwrap();
        assert_eq!(fs::read(restored).unwrap(), b"a\tb\r\n001\t2\r\n");
    }

    #[test]
    fn rejects_other_extensions_and_preserves_existing_destination() {
        let dir = tempfile::tempdir().unwrap();
        let wrong = dir.path().join("data.xlsx");
        fs::write(&wrong, b"not csv").unwrap();
        assert!(encrypt_csv_tsv(&wrong, "pw").is_err());
        let source = dir.path().join("source.csv");
        fs::write(&source, b"a,b\n1,2\n").unwrap();
        let encrypted = encrypt_csv_tsv(&source, "pw").unwrap();
        let existing = dir.path().join("existing.csv");
        fs::write(&existing, b"keep me").unwrap();
        assert!(decrypt_csv_tsv(&encrypted, &existing, "pw").is_err());
        assert_eq!(fs::read(existing).unwrap(), b"keep me");
    }
}
