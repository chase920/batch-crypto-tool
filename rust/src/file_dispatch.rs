//! Content-aware file encryption dispatch.
//!
//! CSV/TSV inputs use a byte-preserving WinZip AES-256 wrapper. Other file
//! types use the BENC1F1E streaming container. Decryption is selected by
//! container signature, never by a user-controlled filename extension.

use anyhow::{bail, Context, Result};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use zip::ZipArchive;

use crate::{aes_zip, csv_tsv, legacy_container, pdf};

const BENC_MAGIC: &[u8; 8] = b"BENC1F1E";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContainerKind {
    Benc1f1e,
    WinZipAes,
    Pdf,
}

/// Validate the WinZip AES extra field for AES-256 (strength 3).
/// ZIP extra fields are TLV records; malformed lengths are rejected.
fn has_winzip_aes256_extra(mut extra: &[u8]) -> bool {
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

/// Identify supported encrypted containers from their on-disk signatures.
pub fn detect_container(path: impl AsRef<Path>) -> Result<ContainerKind> {
    let mut file = File::open(path.as_ref()).context("无法打开待识别文件")?;
    let mut prefix = [0u8; 8];
    let count = file.read(&mut prefix)?;
    if count >= BENC_MAGIC.len() && &prefix == BENC_MAGIC {
        return Ok(ContainerKind::Benc1f1e);
    }
    if count >= 5 && &prefix[..5] == b"%PDF-" && pdf::is_encrypted(path.as_ref())? {
        return Ok(ContainerKind::Pdf);
    }
    if count >= 4 && &prefix[..2] == b"PK" {
        // A ZIP signature alone does not mean that the archive is encrypted.
        // Only our one-entry encrypted ZIP container is accepted here.
        let zip_file = File::open(path.as_ref()).context("无法重新打开 ZIP 文件")?;
        if let Ok(mut archive) = ZipArchive::new(zip_file) {
            if archive.len() == 1 {
                if let Ok(entry) = archive.by_index_raw(0) {
                    // The encrypted flag also covers legacy ZipCrypto. WinZip AES
                    // is identified by the 0x9901 extra field (vendor "AE").
                    if entry.encrypted() && entry.extra_data().is_some_and(has_winzip_aes256_extra)
                    {
                        return Ok(ContainerKind::WinZipAes);
                    }
                }
            }
        }
    }
    bail!("无法识别的加密容器格式");
}

/// Encrypt a file using the handler selected by its source extension.
/// CSV/TSV becomes a sibling .zip; other files become a sibling .enc.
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
    if extension.eq_ignore_ascii_case("csv") || extension.eq_ignore_ascii_case("tsv") {
        return csv_tsv::encrypt_csv_tsv(source, password);
    }
    let mut output_name = source.file_name().context("源文件名无效")?.to_os_string();
    output_name.push(".enc");
    let destination = source.with_file_name(output_name);
    legacy_container::encrypt_file(source, &destination, password)?;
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
        ContainerKind::Benc1f1e => legacy_container::decrypt_file(source, destination, password),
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
            let extension = destination
                .extension()
                .and_then(|v| v.to_str())
                .unwrap_or("");
            if !extension.eq_ignore_ascii_case("csv") && !extension.eq_ignore_ascii_case("tsv") {
                bail!("AES ZIP 单文件容器的解密目标必须是 CSV 或 TSV");
            }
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
    fn dispatches_other_files_to_benc_and_rejects_unknown_data() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("report.txt");
        fs::write(&source, b"plain text payload\n").unwrap();
        let encrypted = encrypt_path(&source, "dispatch-password").unwrap();
        assert_eq!(
            detect_container(&encrypted).unwrap(),
            ContainerKind::Benc1f1e
        );
        let restored = dir.path().join("restored.pdf");
        decrypt_path(&encrypted, &restored, "dispatch-password").unwrap();
        assert_eq!(fs::read(restored).unwrap(), fs::read(source).unwrap());

        let unknown = dir.path().join("unknown.bin");
        fs::write(&unknown, b"plain bytes").unwrap();
        assert!(detect_container(&unknown).is_err());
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
