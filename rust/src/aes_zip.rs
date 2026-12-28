//! WinZip AES-256 container helpers.
//!
//! Supports both:
//! - Single-file AES-256 ZIP wrapping for formats without native open passwords.
//! - Native in-place AES-256 encryption/decryption for existing `.zip` archives,
//!   preserving directories, comments, POSIX permissions, and GBK entry names.

use anyhow::{bail, Context, Result};
use encoding_rs::GB18030;
use std::fs::File;
use std::io::{Read, Write};
use std::path::Path;
use zip::write::SimpleFileOptions;
use zip::{AesMode, CompressionMethod, ZipArchive, ZipWriter};

use crate::safe_fs::{replace_with_backup, write_new_atomically};

const COPY_BUFFER: usize = 256 * 1024;
pub const ARCHIVE_ORIGIN_MARKER: &[u8] = b"BENC_ARCHIVE_ORIGIN:";

/// Validate the WinZip AES extra field for AES-256 (strength 3).
/// ZIP extra fields are TLV records; malformed lengths are rejected.
pub fn has_winzip_aes256_extra(mut extra: &[u8]) -> bool {
    while extra.len() >= 4 {
        let id = u16::from_le_bytes([extra[0], extra[1]]);
        let size = u16::from_le_bytes([extra[2], extra[3]]) as usize;
        extra = &extra[4..];
        if size > extra.len() {
            return false;
        }
        let data = &extra[..size];
        if id == 0x9901 {
            return size >= 7 && &data[2..4] == b"AE" && data[4] == 3;
        }
        extra = &extra[size..];
    }
    false
}

/// Decode raw ZIP entry names: valid UTF-8 is kept verbatim; legacy Windows
/// non-UTF-8 bytes are decoded as GB18030 so Chinese names do not turn into
/// CP437 mojibake.
pub fn decode_entry_name(raw: &[u8]) -> String {
    if let Ok(utf8) = std::str::from_utf8(raw) {
        return utf8.to_string();
    }
    let (decoded, _, _) = GB18030.decode(raw);
    decoded.into_owned()
}

/// Return true if any entry in a valid ZIP archive carries the encrypted flag.
pub fn is_zip_encrypted(path: impl AsRef<Path>) -> bool {
    let Ok(file) = File::open(path.as_ref()) else {
        return false;
    };
    let Ok(mut archive) = ZipArchive::new(file) else {
        return false;
    };
    for i in 0..archive.len() {
        if let Ok(entry) = archive.by_index_raw(i) {
            if entry.encrypted() {
                return true;
            }
        }
    }
    false
}

/// Return true if a valid ZIP archive has at least one WinZip AES-256 entry
/// (and is not merely carrying legacy ZipCrypto flags).
pub fn is_winzip_aes_zip(path: impl AsRef<Path>) -> bool {
    let Ok(file) = File::open(path.as_ref()) else {
        return false;
    };
    let Ok(mut archive) = ZipArchive::new(file) else {
        return false;
    };
    let mut found_aes = false;
    for i in 0..archive.len() {
        if let Ok(entry) = archive.by_index_raw(i) {
            if entry.encrypted() {
                if entry.extra_data().is_some_and(has_winzip_aes256_extra) {
                    found_aes = true;
                } else {
                    return false;
                }
            }
        }
    }
    found_aes
}

/// Read the `BENC_ARCHIVE_ORIGIN:<ext>` marker from a ZIP comment if present.
pub fn archive_origin_ext(path: impl AsRef<Path>) -> Option<String> {
    let file = File::open(path.as_ref()).ok()?;
    let archive = ZipArchive::new(file).ok()?;
    let comment = archive.comment();
    if !comment.starts_with(ARCHIVE_ORIGIN_MARKER) {
        return None;
    }
    let ext = std::str::from_utf8(&comment[ARCHIVE_ORIGIN_MARKER.len()..]).ok()?;
    let ext = ext.trim().trim_start_matches('.').to_ascii_lowercase();
    const ALLOWED: &[&str] = &["gz", "tgz", "tar", "bz2", "tbz2", "xz", "txz"];
    if ALLOWED.contains(&ext.as_str()) {
        Some(format!(".{ext}"))
    } else {
        None
    }
}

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
        archive
            .start_file(entry_name, options)
            .map_err(std::io::Error::other)?;
        let mut input = File::open(source)?;
        let mut buffer = vec![0u8; COPY_BUFFER];
        loop {
            let count = input.read(&mut buffer)?;
            if count == 0 {
                break;
            }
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
    if archive.len() != 1 {
        bail!("单文件容器必须且只能包含一个条目");
    }
    write_new_atomically(destination, |output| {
        let mut entry = archive
            .by_index_decrypt(0, password.as_bytes())
            .map_err(std::io::Error::other)?;
        if entry.is_dir() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "压缩包条目不是普通文件",
            ));
        }
        std::io::copy(&mut entry, output)?;
        Ok(())
    })?;
    Ok(destination.metadata()?.len())
}

fn rewrite_zip(path: &Path, password: &str, encrypt: bool) -> Result<usize> {
    let source_file = File::open(path).context("无法打开 ZIP 文件")?;
    let mut src = ZipArchive::new(source_file).context("不是有效的 ZIP 压缩包")?;
    let comment = src.comment().to_vec();
    let total = src.len();
    let file_count = std::cell::Cell::new(0usize);

    replace_with_backup(
        path,
        |output| {
            let mut dst = ZipWriter::new(output);
            if !comment.is_empty() {
                dst.set_raw_comment(comment.clone().into_boxed_slice());
            }
            let mut buffer = vec![0u8; COPY_BUFFER];
            for i in 0..total {
                let (name, is_dir, mode, last_modified, method, was_encrypted) = {
                    let raw = src.by_index_raw(i).map_err(std::io::Error::other)?;
                    (
                        decode_entry_name(raw.name_raw()),
                        raw.is_dir(),
                        raw.unix_mode(),
                        raw.last_modified(),
                        raw.compression(),
                        raw.encrypted(),
                    )
                };
                let mut opts = SimpleFileOptions::default().compression_method(match method {
                    CompressionMethod::Stored => CompressionMethod::Stored,
                    _ => CompressionMethod::Deflated,
                });
                if let Some(m) = mode {
                    opts = opts.unix_permissions(m);
                }
                if let Some(ts) = last_modified {
                    opts = opts.last_modified_time(ts);
                }
                if is_dir {
                    dst.add_directory(&name, opts)
                        .map_err(std::io::Error::other)?;
                    continue;
                }
                if encrypt {
                    opts = opts.with_aes_encryption(AesMode::Aes256, password);
                }
                dst.start_file(&name, opts).map_err(std::io::Error::other)?;
                if was_encrypted {
                    let mut entry = src
                        .by_index_decrypt(i, password.as_bytes())
                        .map_err(std::io::Error::other)?;
                    loop {
                        let count = entry.read(&mut buffer)?;
                        if count == 0 {
                            break;
                        }
                        dst.write_all(&buffer[..count])?;
                    }
                } else {
                    let mut entry = src.by_index(i).map_err(std::io::Error::other)?;
                    loop {
                        let count = entry.read(&mut buffer)?;
                        if count == 0 {
                            break;
                        }
                        dst.write_all(&buffer[..count])?;
                    }
                }
                file_count.set(file_count.get() + 1);
            }
            dst.finish().map_err(std::io::Error::other)?;
            Ok(())
        },
        |target| {
            let encrypted_now = is_zip_encrypted(target);
            if encrypt {
                Ok(file_count.get() == 0 || encrypted_now)
            } else {
                Ok(!encrypted_now)
            }
        },
    )
    .context("ZIP 原位重写失败，原文件已保留")?;

    Ok(file_count.get())
}

/// Encrypt all file entries inside an existing `.zip` archive in place using
/// WinZip AES-256 while preserving directories, comments, POSIX modes, and
/// decoding legacy GBK names to UTF-8.
pub fn encrypt_zip_inplace(path: impl AsRef<Path>, password: &str) -> Result<usize> {
    if password.is_empty() {
        bail!("密码不能为空");
    }
    let path = path.as_ref();
    if is_zip_encrypted(path) {
        bail!("压缩包已经设置了密码");
    }
    rewrite_zip(path, password, true)
}

/// Remove passwords from an encrypted `.zip` archive in place, preserving
/// structure, comments, and filenames.
pub fn decrypt_zip_inplace(path: impl AsRef<Path>, password: &str) -> Result<usize> {
    if password.is_empty() {
        bail!("密码不能为空");
    }
    let path = path.as_ref();
    if !is_zip_encrypted(path) {
        bail!("压缩包未加密");
    }
    rewrite_zip(path, password, false)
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
        assert!(is_zip_encrypted(&encrypted));
        assert!(is_winzip_aes_zip(&encrypted));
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

    #[test]
    fn zip_inplace_round_trip_preserves_structure_and_comment() {
        let dir = tempfile::tempdir().unwrap();
        let zip_path = dir.path().join("bundle.zip");
        {
            let file = File::create(&zip_path).unwrap();
            let mut w = ZipWriter::new(file);
            w.set_comment("测试备注");
            w.add_directory("docs/", SimpleFileOptions::default())
                .unwrap();
            w.start_file(
                "docs/报告.txt",
                SimpleFileOptions::default().unix_permissions(0o640),
            )
            .unwrap();
            w.write_all(b"hello nested file").unwrap();
            w.start_file("data.bin", SimpleFileOptions::default())
                .unwrap();
            w.write_all(b"\x00\x01\x02\xff").unwrap();
            w.finish().unwrap();
        }

        assert!(!is_zip_encrypted(&zip_path));
        let count = encrypt_zip_inplace(&zip_path, "Inplace-Pass-2026").unwrap();
        assert_eq!(count, 2);
        assert!(is_zip_encrypted(&zip_path));
        assert!(is_winzip_aes_zip(&zip_path));

        // Duplicate encryption is rejected.
        assert!(encrypt_zip_inplace(&zip_path, "another").is_err());

        // Wrong password leaves encrypted archive intact.
        assert!(decrypt_zip_inplace(&zip_path, "wrong-pass").is_err());
        assert!(is_zip_encrypted(&zip_path));

        let dec_count = decrypt_zip_inplace(&zip_path, "Inplace-Pass-2026").unwrap();
        assert_eq!(dec_count, 2);
        assert!(!is_zip_encrypted(&zip_path));

        let mut archive = ZipArchive::new(File::open(&zip_path).unwrap()).unwrap();
        assert_eq!(archive.comment(), "测试备注".as_bytes());
        assert_eq!(archive.len(), 3);
        let mut txt = String::new();
        archive
            .by_name("docs/报告.txt")
            .unwrap()
            .read_to_string(&mut txt)
            .unwrap();
        assert_eq!(txt, "hello nested file");
        let mut bin = Vec::new();
        archive
            .by_name("data.bin")
            .unwrap()
            .read_to_end(&mut bin)
            .unwrap();
        assert_eq!(bin, b"\x00\x01\x02\xff");
    }

    #[test]
    fn decodes_gbk_zip_entry_names_to_utf8() {
        let (gbk_bytes, _, had_errors) = GB18030.encode("财务报表.txt");
        assert!(!had_errors);
        assert_eq!(decode_entry_name(&gbk_bytes), "财务报表.txt");
        assert_eq!(decode_entry_name("报告.csv".as_bytes()), "报告.csv");
    }

    #[test]
    fn reads_archive_origin_marker_comment() {
        let dir = tempfile::tempdir().unwrap();
        let zip_path = dir.path().join("archive.zip");
        {
            let file = File::create(&zip_path).unwrap();
            let mut w = ZipWriter::new(file);
            w.set_comment("BENC_ARCHIVE_ORIGIN:tgz");
            w.start_file("a.txt", SimpleFileOptions::default()).unwrap();
            w.write_all(b"x").unwrap();
            w.finish().unwrap();
        }
        assert_eq!(archive_origin_ext(&zip_path).as_deref(), Some(".tgz"));
    }
}
