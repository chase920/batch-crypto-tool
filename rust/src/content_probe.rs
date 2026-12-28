//! Conservative content probing for safe format routing.
//!
//! Probing is advisory only: it never proves that a file is safe, plaintext,
//! or supported for encryption. Unknown and malformed inputs remain explicit.

use std::fs::File;
use std::io::Read;
use std::path::Path;

use anyhow::{Context, Result};
use zip::ZipArchive;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentKind {
    Pdf,
    OleCompound,
    Ooxml,
    ZipArchive,
    Utf8Text,
    Unknown,
}

/// Inspect a file signature and a bounded text prefix without loading the file.
pub fn probe_content(path: impl AsRef<Path>) -> Result<ContentKind> {
    let path = path.as_ref();
    let mut file = File::open(path)
        .with_context(|| format!("无法打开文件进行内容探测: {}", path.display()))?;
    let mut prefix = [0_u8; 8192];
    let count = file.read(&mut prefix)?;
    let bytes = &prefix[..count];

    if bytes.starts_with(b"%PDF-") {
        return Ok(ContentKind::Pdf);
    }
    if bytes.starts_with(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]) {
        return Ok(ContentKind::OleCompound);
    }
    if bytes.starts_with(b"PK\x03\x04")
        || bytes.starts_with(b"PK\x05\x06")
        || bytes.starts_with(b"PK\x07\x08")
    {
        let zip_file = File::open(path)?;
        let mut archive = match ZipArchive::new(zip_file) {
            Ok(archive) => archive,
            Err(_) => return Ok(ContentKind::Unknown),
        };
        let has_content_types = archive.by_name("[Content_Types].xml").is_ok();
        let has_document_parts = [
            "word/document.xml",
            "xl/workbook.xml",
            "ppt/presentation.xml",
        ]
        .iter()
        .any(|name| archive.by_name(name).is_ok());
        if has_content_types && has_document_parts {
            return Ok(ContentKind::Ooxml);
        }
        return Ok(ContentKind::ZipArchive);
    }
    if !bytes.is_empty() && !bytes.contains(&0) && std::str::from_utf8(bytes).is_ok() {
        return Ok(ContentKind::Utf8Text);
    }
    Ok(ContentKind::Unknown)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn identifies_pdf_ole_text_and_unknown_signatures() {
        let dir = tempfile::tempdir().unwrap();
        let pdf = dir.path().join("renamed.bin");
        fs::write(&pdf, b"%PDF-1.7\n").unwrap();
        assert_eq!(probe_content(&pdf).unwrap(), ContentKind::Pdf);

        let ole = dir.path().join("legacy.doc");
        fs::write(&ole, [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]).unwrap();
        assert_eq!(probe_content(&ole).unwrap(), ContentKind::OleCompound);

        let text = dir.path().join("table.csv");
        fs::write(&text, b"a,b\r\n001,2\r\n").unwrap();
        assert_eq!(probe_content(&text).unwrap(), ContentKind::Utf8Text);

        let binary = dir.path().join("opaque.bin");
        fs::write(&binary, [0x00, 0xff, 0x81]).unwrap();
        assert_eq!(probe_content(&binary).unwrap(), ContentKind::Unknown);
    }

    #[test]
    fn distinguishes_regular_zip_from_ooxml_package() {
        use std::io::Write;
        use zip::write::SimpleFileOptions;

        let dir = tempfile::tempdir().unwrap();
        let regular = dir.path().join("regular.zip");
        let mut writer = zip::ZipWriter::new(fs::File::create(&regular).unwrap());
        writer
            .start_file("readme.txt", SimpleFileOptions::default())
            .unwrap();
        writer.write_all(b"hello").unwrap();
        writer.finish().unwrap();
        assert_eq!(probe_content(&regular).unwrap(), ContentKind::ZipArchive);

        let office = dir.path().join("renamed.dat");
        let mut writer = zip::ZipWriter::new(fs::File::create(&office).unwrap());
        writer
            .start_file("[Content_Types].xml", SimpleFileOptions::default())
            .unwrap();
        writer.write_all(b"<Types/>").unwrap();
        writer
            .start_file("word/document.xml", SimpleFileOptions::default())
            .unwrap();
        writer.write_all(b"<document/>").unwrap();
        writer.finish().unwrap();
        assert_eq!(probe_content(&office).unwrap(), ContentKind::Ooxml);
    }

    #[test]
    fn rejects_truncated_zip_signature_as_unknown() {
        let dir = tempfile::tempdir().unwrap();
        let truncated = dir.path().join("truncated.zip");
        fs::write(&truncated, b"PK\x03\x04incomplete").unwrap();
        assert_eq!(probe_content(&truncated).unwrap(), ContentKind::Unknown);
    }

    #[test]
    fn reports_missing_file_as_io_error() {
        let dir = tempfile::tempdir().unwrap();
        assert!(probe_content(dir.path().join("missing")).is_err());
    }
}
