//! Native PDF Standard Security Handler integration.
//!
//! PDF encryption is distinct from the BENC container: readers open the PDF
//! directly and request the supplied password. All writes go through a private
//! sibling temporary directory and are published with no-clobber semantics.

use anyhow::{bail, Context, Result};
use lopdf::Document;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::safe_fs;

/// Return whether the file starts with a PDF header. This is a signature check,
/// not proof that the remainder of the document is well-formed.
pub fn is_pdf(path: impl AsRef<Path>) -> Result<bool> {
    let mut file = File::open(path.as_ref()).context("无法打开 PDF 文件")?;
    let mut prefix = [0_u8; 5];
    let count = file.read(&mut prefix)?;
    Ok(count == prefix.len() && &prefix == b"%PDF-")
}

/// Detect a PDF's encryption dictionary without treating a filename suffix as
/// evidence. A malformed PDF returns an error rather than "not encrypted".
pub fn is_encrypted(path: impl AsRef<Path>) -> Result<bool> {
    let path = path.as_ref();
    if !is_pdf(path)? {
        return Ok(false);
    }
    let document = Document::load(path).context("PDF 结构解析失败，无法确认加密状态")?;
    Ok(document.is_encrypted())
}

fn private_output_dir(destination: &Path) -> Result<tempfile::TempDir> {
    let parent = destination
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    tempfile::Builder::new()
        .prefix(".benc-pdf-")
        .tempdir_in(parent)
        .context("无法在输出目录创建 PDF 临时工作区")
}

/// Validate that a PDF password complies with SASLprep (ISO 32000-2 R6).
/// Rejects empty passwords, emoji, and prohibited control/symbol characters.
pub fn validate_password(password: &str) -> Result<()> {
    if password.is_empty() {
        bail!("PDF 密码不能为空");
    }
    if let Err(err) = stringprep::saslprep(password) {
        bail!("PDF 密码不支持 Emoji 或特殊禁止字符，请改用字母、数字、常见符号或汉字（{err}）");
    }
    Ok(())
}

/// Encrypt an unencrypted PDF with the PDF 2.0 AES-256 Standard Security
/// Handler. The original is retained and the destination is never overwritten.
pub fn encrypt_to_new(
    source: impl AsRef<Path>,
    destination: impl AsRef<Path>,
    password: &str,
) -> Result<u64> {
    validate_password(password)?;
    let source = source.as_ref();
    let destination = destination.as_ref();
    if !is_pdf(source)? {
        bail!("输入文件不是 PDF");
    }
    if is_encrypted(source)? {
        bail!("PDF 已加密，拒绝重复加密");
    }
    if destination.exists() {
        bail!("目标文件已存在，拒绝覆盖");
    }

    let work = private_output_dir(destination)?;
    let staged = work.path().join("encrypted.pdf");
    pdf_encrypt::encrypt_pdf(source, &staged, password).context("PDF AES-256 加密失败")?;

    Document::load_with_password(&staged, password)
        .context("PDF 加密后无法使用指定密码重新打开，拒绝发布")?;
    if !is_encrypted(&staged)? {
        bail!("PDF 加密校验失败：输出缺少加密字典");
    }

    let bytes = std::fs::metadata(&staged)?.len();
    safe_fs::copy_new_atomically(File::open(&staged)?, destination)
        .context("无法安全发布已验证的 PDF 密文")?;
    Ok(bytes)
}

/// Decrypt a password-protected PDF to a new path. Wrong passwords and
/// malformed inputs never publish a final destination.
pub fn decrypt_to_new(
    source: impl AsRef<Path>,
    destination: impl AsRef<Path>,
    password: &str,
) -> Result<u64> {
    validate_password(password)?;
    let source = source.as_ref();
    let destination = destination.as_ref();
    if !is_pdf(source)? {
        bail!("输入文件不是 PDF");
    }
    if !is_encrypted(source)? {
        bail!("PDF 未加密，拒绝按密文解密");
    }
    if destination.exists() {
        bail!("目标文件已存在，拒绝覆盖");
    }

    let work = private_output_dir(destination)?;
    let staged = work.path().join("decrypted.pdf");
    pdf_encrypt::decrypt_pdf(source, &staged, password)
        .context("PDF 解密失败，请检查密码或文件完整性")?;

    let verified = Document::load(&staged).context("PDF 解密输出结构校验失败")?;
    if verified.is_encrypted() {
        bail!("PDF 解密校验失败：输出仍包含加密字典");
    }

    let bytes = std::fs::metadata(&staged)?.len();
    safe_fs::copy_new_atomically(File::open(&staged)?, destination)
        .context("无法安全发布已验证的 PDF 明文")?;
    Ok(bytes)
}

/// Choose a non-destructive sibling name: report.protected.pdf.
pub fn protected_sibling_path(source: impl AsRef<Path>) -> Result<PathBuf> {
    let source = source.as_ref();
    let name = source
        .file_name()
        .context("PDF 文件名无效")?
        .to_string_lossy();
    let stem = source
        .file_stem()
        .context("PDF 文件名无效")?
        .to_string_lossy();
    if !name.to_ascii_lowercase().ends_with(".pdf") {
        bail!("PDF 文件扩展名无效");
    }
    Ok(source.with_file_name(format!("{stem}.protected.pdf")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use lopdf::{dictionary, Document, Object, Stream};
    use std::fs;

    fn create_minimal_pdf(path: &Path) {
        let mut doc = Document::with_version("1.5");
        let pages_id = doc.new_object_id();
        let page_id = doc.new_object_id();
        let resources_id = doc.add_object(dictionary! {});
        let content_id = doc.add_object(Stream::new(dictionary! {}, Vec::new()));
        let page = dictionary! {
            "Type" => "Page",
            "Parent" => pages_id,
            "MediaBox" => vec![0.into(), 0.into(), 300.into(), 300.into()],
            "Contents" => content_id,
            "Resources" => resources_id,
        };
        doc.objects.insert(page_id, Object::Dictionary(page));
        let pages = dictionary! {
            "Type" => "Pages",
            "Kids" => vec![Object::Reference(page_id)],
            "Count" => 1,
        };
        doc.objects.insert(pages_id, Object::Dictionary(pages));
        let catalog_id = doc.add_object(dictionary! {
            "Type" => "Catalog",
            "Pages" => pages_id,
        });
        doc.trailer.set("Root", catalog_id);
        doc.compress();
        doc.save(path).expect("minimal PDF fixture should save");
    }

    #[test]
    fn pdf_encrypt_decrypt_round_trip_and_preserve_source() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("report.pdf");
        let encrypted = dir.path().join("report.protected.pdf");
        let restored = dir.path().join("restored.pdf");
        create_minimal_pdf(&source);
        let original = fs::read(&source).unwrap();

        assert!(!is_encrypted(&source).unwrap());
        let emoji_err = encrypt_to_new(&source, &encrypted, "密码🔐").unwrap_err();
        assert!(emoji_err.to_string().contains("Emoji"));
        assert!(!encrypted.exists());

        encrypt_to_new(&source, &encrypted, "密码-2026!#").unwrap();
        assert!(is_encrypted(&encrypted).unwrap());
        assert_eq!(fs::read(&source).unwrap(), original);

        assert!(encrypt_to_new(&encrypted, dir.path().join("twice.pdf"), "密码-2026!#").is_err());
        assert!(decrypt_to_new(&encrypted, &restored, "wrong").is_err());
        assert!(!restored.exists());

        decrypt_to_new(&encrypted, &restored, "密码-2026!#").unwrap();
        assert!(!is_encrypted(&restored).unwrap());
        assert!(Document::load(&restored).is_ok());
        assert_eq!(fs::read(&source).unwrap(), original);
    }

    #[test]
    fn refuses_to_overwrite_existing_pdf_destination() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("plain.pdf");
        let destination = dir.path().join("existing.pdf");
        create_minimal_pdf(&source);
        fs::write(&destination, b"do not replace").unwrap();

        assert!(encrypt_to_new(&source, &destination, "pw").is_err());
        assert_eq!(fs::read(&destination).unwrap(), b"do not replace");
    }

    #[test]
    fn rejects_non_pdf_and_bad_pdf_without_claiming_plaintext() {
        let dir = tempfile::tempdir().unwrap();
        let non_pdf = dir.path().join("renamed.pdf");
        fs::write(&non_pdf, b"not a PDF").unwrap();
        assert!(!is_encrypted(&non_pdf).unwrap());
        assert!(encrypt_to_new(&non_pdf, dir.path().join("out.pdf"), "pw").is_err());

        let damaged = dir.path().join("damaged.pdf");
        fs::write(&damaged, b"%PDF-1.7\ntrailer << /Encrypt").unwrap();
        assert!(is_encrypted(&damaged).is_err());
    }
}
