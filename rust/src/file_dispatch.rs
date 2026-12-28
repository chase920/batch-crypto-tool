//! Content-aware file encryption dispatch.
//!
//! Policy:
//! - Native open-password encryption wherever supported without format conversion
//!   (currently PDF AES-256 and in-place WinZip AES-256 for `.zip`; OOXML and
//!   BIFF8 `.xls`/`.xlt`/`.et`/`.ett` land in M2).
//! - Formats without native passwords (CSV/TSV, plain text, binary assets, etc.)
//!   are wrapped into WinZip AES-256 `.zip` so users can open them with password
//!   alone.
//! - Legacy `BENC1F1E` v1/v2 containers remain strictly read-only for decryption.
//! - Decryption is selected by container signature, never by filename extension.

use anyhow::{bail, Context, Result};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use zip::ZipArchive;

use crate::{aes_zip, csv_tsv, pdf};

const BENC_MAGIC: &[u8; 8] = b"BENC1F1E";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContainerKind {
    Benc1f1e,
    WinZipAes,
    Pdf,
}

/// Identify supported encrypted containers from their on-disk signatures.
pub fn detect_container(path: impl AsRef<Path>) -> Result<ContainerKind> {
    let path = path.as_ref();
    let mut file = File::open(path).context("无法打开待识别文件")?;
    let mut prefix = [0u8; 8];
    let count = file.read(&mut prefix)?;
    if count >= BENC_MAGIC.len() && &prefix == BENC_MAGIC {
        return Ok(ContainerKind::Benc1f1e);
    }
    if count >= 5 && &prefix[..5] == b"%PDF-" && pdf::is_encrypted(path)? {
        return Ok(ContainerKind::Pdf);
    }
    if count >= 4 && &prefix[..2] == b"PK" && aes_zip::is_winzip_aes_zip(path) {
        return Ok(ContainerKind::WinZipAes);
    }
    bail!("无法识别的加密容器格式");
}

/// Encrypt a file using the native-first handler selected by its source format.
/// - `.pdf`: sibling `.protected.pdf` (PDF 2.0 AES-256).
/// - `.zip`: native in-place WinZip AES-256 (backup -> replace -> verify -> rollback).
/// - `.csv`/`.tsv`: sibling `.zip` (byte-preserving WinZip AES-256).
/// - Other formats without native passwords: sibling `<filename>.zip` (WinZip AES-256).
pub fn encrypt_path(source: impl AsRef<Path>, password: &str) -> Result<PathBuf> {
    let source = source.as_ref();
    let extension = source.extension().and_then(|v| v.to_str()).unwrap_or("");
    if extension.eq_ignore_ascii_case("pdf") {
        if !pdf::is_pdf(source)? {
            bail!("PDF 扩展名与文件内容不匹配");
        }
        let destination = pdf::protected_sibling_path(source)?;
        pdf::encrypt_to_new(source, &destination, password)?;
        return Ok(destination);
    }
    if extension.eq_ignore_ascii_case("zip") {
        aes_zip::encrypt_zip_inplace(source, password)?;
        return Ok(source.to_path_buf());
    }
    if extension.eq_ignore_ascii_case("csv") || extension.eq_ignore_ascii_case("tsv") {
        return csv_tsv::encrypt_csv_tsv(source, password);
    }
    let file_name = source
        .file_name()
        .context("源文件名无效")?
        .to_string_lossy()
        .into_owned();
    let destination = source.with_file_name(format!("{file_name}.zip"));
    aes_zip::encrypt_single_file(source, &destination, password, &file_name)?;
    Ok(destination)
}

/// Decrypt according to the container signature into an explicit destination.
pub fn decrypt_path(
    source: impl AsRef<Path>,
    destination: impl AsRef<Path>,
    password: &str,
) -> Result<u64> {
    let source = source.as_ref();
    let destination = destination.as_ref();
    match detect_container(source)? {
        ContainerKind::Benc1f1e => {
            crate::legacy_container::decrypt_file(source, destination, password)
        }
        ContainerKind::Pdf => {
            let extension = destination
                .extension()
                .and_then(|v| v.to_str())
                .unwrap_or("");
            if !extension.eq_ignore_ascii_case("pdf") {
                bail!("PDF 原生密文的解密目标必须是 PDF");
            }
            pdf::decrypt_to_new(source, destination, password)
        }
        ContainerKind::WinZipAes => {
            if source == destination {
                aes_zip::decrypt_zip_inplace(source, password)?;
                return Ok(destination.metadata()?.len());
            }
            let file = File::open(source).context("无法打开 ZIP 文件")?;
            let mut archive = ZipArchive::new(file).context("不是有效的 ZIP 压缩包")?;
            if archive.len() != 1 {
                bail!("多条目加密 ZIP 请指定与源文件相同的路径执行原位解密");
            }
            let inner_name = {
                let raw = archive
                    .by_index_raw(0)
                    .context("无法读取加密 ZIP 条目信息")?;
                aes_zip::decode_entry_name(raw.name_raw())
            };
            let inner_ext = Path::new(&inner_name)
                .extension()
                .and_then(|v| v.to_str())
                .unwrap_or("");
            if inner_ext.eq_ignore_ascii_case("csv") || inner_ext.eq_ignore_ascii_case("tsv") {
                let dst_ext = destination
                    .extension()
                    .and_then(|v| v.to_str())
                    .unwrap_or("");
                if !dst_ext.eq_ignore_ascii_case("csv") && !dst_ext.eq_ignore_ascii_case("tsv") {
                    bail!("AES ZIP 单文件容器的解密目标必须是 CSV 或 TSV");
                }
            }
            drop(archive);
            aes_zip::decrypt_single_file(source, destination, password)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn dispatches_csv_and_detects_zip_by_signature() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("table.csv");
        let bytes = b"\xef\xbb\xbfcode,value\r\n001,2\r\nraw,\x00\xff\r\n";
        fs::write(&source, bytes).unwrap();
        let encrypted = encrypt_path(&source, "dispatch-password").unwrap();
        assert_eq!(
            detect_container(&encrypted).unwrap(),
            ContainerKind::WinZipAes
        );
        let restored = dir.path().join("restored.csv");
        decrypt_path(&encrypted, &restored, "dispatch-password").unwrap();
        assert_eq!(fs::read(restored).unwrap(), bytes);
        assert!(source.exists());
    }

    #[test]
    fn dispatches_other_files_to_aes_zip_and_keeps_legacy_benc_readable() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("report.txt");
        fs::write(&source, b"plain text payload\n").unwrap();
        let encrypted = encrypt_path(&source, "dispatch-password").unwrap();
        assert_eq!(encrypted.file_name().unwrap(), "report.txt.zip");
        assert_eq!(
            detect_container(&encrypted).unwrap(),
            ContainerKind::WinZipAes
        );
        let restored = dir.path().join("restored.txt");
        decrypt_path(&encrypted, &restored, "dispatch-password").unwrap();
        assert_eq!(fs::read(restored).unwrap(), fs::read(&source).unwrap());

        // Legacy BENC1F1E remains strictly readable for decryption.
        let legacy_enc = dir.path().join("old.enc");
        crate::legacy_container::encrypt_file(&source, &legacy_enc, "old-pass").unwrap();
        assert_eq!(
            detect_container(&legacy_enc).unwrap(),
            ContainerKind::Benc1f1e
        );
        let legacy_out = dir.path().join("old-restored.txt");
        decrypt_path(&legacy_enc, &legacy_out, "old-pass").unwrap();
        assert_eq!(fs::read(legacy_out).unwrap(), fs::read(&source).unwrap());

        let unknown = dir.path().join("unknown.bin");
        fs::write(&unknown, b"plain bytes").unwrap();
        assert!(detect_container(&unknown).is_err());
    }

    #[test]
    fn dispatches_zip_inplace_preserving_filename() {
        use std::io::Write;
        use zip::write::SimpleFileOptions;

        let dir = tempfile::tempdir().unwrap();
        let archive_path = dir.path().join("docs.zip");
        {
            let file = File::create(&archive_path).unwrap();
            let mut w = zip::ZipWriter::new(file);
            w.start_file("a.txt", SimpleFileOptions::default()).unwrap();
            w.write_all(b"alpha").unwrap();
            w.start_file("b.txt", SimpleFileOptions::default()).unwrap();
            w.write_all(b"beta").unwrap();
            w.finish().unwrap();
        }
        let out = encrypt_path(&archive_path, "zip-inplace-pw").unwrap();
        assert_eq!(out, archive_path);
        assert_eq!(
            detect_container(&archive_path).unwrap(),
            ContainerKind::WinZipAes
        );
        decrypt_path(&archive_path, &archive_path, "zip-inplace-pw").unwrap();
        assert!(detect_container(&archive_path).is_err());
        let mut archive = ZipArchive::new(File::open(&archive_path).unwrap()).unwrap();
        let mut content = String::new();
        archive
            .by_name("b.txt")
            .unwrap()
            .read_to_string(&mut content)
            .unwrap();
        assert_eq!(content, "beta");
    }

    #[test]
    fn dispatches_pdf_to_native_encryption_and_detects_status() {
        use lopdf::{dictionary, Document, Object, Stream};
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("report.pdf");
        let mut doc = Document::with_version("1.5");
        let pages_id = doc.new_object_id();
        let page_id = doc.new_object_id();
        let resources_id = doc.add_object(dictionary! {});
        let content_id = doc.add_object(Stream::new(dictionary! {}, Vec::new()));
        doc.objects.insert(
            page_id,
            Object::Dictionary(dictionary! {
                "Type" => "Page", "Parent" => pages_id,
                "MediaBox" => vec![0.into(), 0.into(), 300.into(), 300.into()],
                "Contents" => content_id, "Resources" => resources_id,
            }),
        );
        doc.objects.insert(
            pages_id,
            Object::Dictionary(dictionary! {
                "Type" => "Pages", "Kids" => vec![Object::Reference(page_id)], "Count" => 1,
            }),
        );
        let catalog_id = doc.add_object(dictionary! { "Type" => "Catalog", "Pages" => pages_id });
        doc.trailer.set("Root", catalog_id);
        doc.save(&source).unwrap();

        let encrypted = encrypt_path(&source, "dispatch-pdf-password").unwrap();
        assert_eq!(encrypted.file_name().unwrap(), "report.protected.pdf");
        assert_eq!(detect_container(&encrypted).unwrap(), ContainerKind::Pdf);
        let restored = dir.path().join("restored.pdf");
        decrypt_path(&encrypted, &restored, "dispatch-pdf-password").unwrap();
        assert!(!pdf::is_encrypted(&restored).unwrap());
        assert!(source.exists());
    }

    #[test]
    fn ordinary_unencrypted_zip_is_not_misidentified_as_encrypted() {
        use std::io::Write;
        use zip::write::SimpleFileOptions;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ordinary.zip");
        let file = File::create(&path).unwrap();
        let mut writer = zip::ZipWriter::new(file);
        writer
            .start_file("notes.txt", SimpleFileOptions::default())
            .unwrap();
        writer.write_all(b"plain archive content").unwrap();
        writer.finish().unwrap();

        assert!(detect_container(&path).is_err());
    }

    #[test]
    fn zipcrypto_flag_is_not_misidentified_as_winzip_aes() {
        use std::io::Write;
        use zip::write::SimpleFileOptions;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("legacy-encrypted-flag.zip");
        let file = File::create(&path).unwrap();
        let mut writer = zip::ZipWriter::new(file);
        writer
            .start_file("legacy.txt", SimpleFileOptions::default())
            .unwrap();
        writer.write_all(b"fixture payload").unwrap();
        writer.finish().unwrap();

        // Mark the local and central directory headers as encrypted without
        // changing the Deflate method. This models the ZIP structural marker
        // used by legacy ZipCrypto, not a WinZip AES method-99 entry.
        let mut bytes = fs::read(&path).unwrap();
        let local = bytes
            .windows(4)
            .position(|window| window == [0x50, 0x4b, 0x03, 0x04])
            .unwrap();
        let central = bytes
            .windows(4)
            .position(|window| window == [0x50, 0x4b, 0x01, 0x02])
            .unwrap();
        bytes[local + 6] |= 1;
        bytes[central + 8] |= 1;
        fs::write(&path, bytes).unwrap();

        assert!(detect_container(&path).is_err());
    }

    #[test]
    fn refuses_wrong_output_extension_for_aes_zip() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("table.tsv");
        fs::write(&source, b"a\tb\r\n1\t2\r\n").unwrap();
        let encrypted = encrypt_path(&source, "pw").unwrap();
        let output = dir.path().join("restored.xlsx");
        assert!(decrypt_path(&encrypted, &output, "pw").is_err());
        assert!(!output.exists());
    }
}
