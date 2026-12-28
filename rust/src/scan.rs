//! Deterministic, non-destructive filesystem discovery for batch workflows.
//!
//! The scanner skips symbolic links observed during enumeration and never
//! labels arbitrary ZIP archives as encrypted. Path-based std::fs operations
//! are not race-proof: concurrent replacement can create TOCTOU windows, so
//! this scanner is not a sandbox against a hostile process modifying the tree. "NotOurContainer" means only that this application
//! did not recognize its own supported encryption container; it is not a
//! claim that the file is plaintext or safe to encrypt.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use crate::content_probe::{self, ContentKind};
use crate::file_dispatch::{self, ContainerKind};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanKind {
    Encrypted(ContainerKind),
    NotOurContainer,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanEntry {
    pub path: PathBuf,
    pub kind: ScanKind,
    /// Best-effort content classification for unrecognized containers.
    /// `None` means the file is already encrypted by a supported container.
    pub content: Option<ContentKind>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanIssue {
    pub path: PathBuf,
    pub error: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScanReport {
    pub entries: Vec<ScanEntry>,
    pub issues: Vec<ScanIssue>,
    pub skipped_symlinks: usize,
}

impl ScanReport {
    pub fn encrypted_count(&self) -> usize {
        self.entries
            .iter()
            .filter(|entry| matches!(&entry.kind, ScanKind::Encrypted(_)))
            .count()
    }

    pub fn unrecognized_count(&self) -> usize {
        self.entries
            .iter()
            .filter(|entry| entry.kind == ScanKind::NotOurContainer)
            .count()
    }
}

/// Scan files in the supplied roots. Results are sorted by path and duplicate
/// paths are emitted once. Directory recursion is opt-in. Symlinks are always
/// skipped to avoid escaping the selected tree or creating traversal cycles.
pub fn scan_paths<P: AsRef<Path>>(roots: &[P], recursive: bool) -> ScanReport {
    let mut report = ScanReport::default();
    let mut pending: Vec<PathBuf> = roots
        .iter()
        .map(|path| path.as_ref().to_path_buf())
        .collect();
    pending.sort();
    pending.reverse();

    let mut visited = BTreeSet::new();
    while let Some(path) = pending.pop() {
        if !visited.insert(path.clone()) {
            continue;
        }

        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) => {
                report.issues.push(ScanIssue {
                    path,
                    error: format!("无法读取文件信息: {error}"),
                });
                continue;
            }
        };

        if metadata.file_type().is_symlink() {
            report.skipped_symlinks += 1;
            continue;
        }

        if metadata.is_dir() {
            if !recursive {
                continue;
            }
            let directory = match fs::read_dir(&path) {
                Ok(directory) => directory,
                Err(error) => {
                    report.issues.push(ScanIssue {
                        path,
                        error: format!("无法读取目录: {error}"),
                    });
                    continue;
                }
            };
            let mut children = Vec::new();
            for item in directory {
                match item {
                    Ok(item) => children.push(item.path()),
                    Err(error) => report.issues.push(ScanIssue {
                        path: path.clone(),
                        error: format!("读取目录项失败: {error}"),
                    }),
                }
            }
            children.sort();
            children.reverse();
            pending.extend(children);
            continue;
        }

        if !metadata.is_file() {
            continue;
        }

        let (kind, content) = match file_dispatch::detect_container(&path) {
            Ok(container) => (ScanKind::Encrypted(container), None),
            Err(_) => {
                let content = match content_probe::probe_content(&path) {
                    Ok(content) => Some(content),
                    Err(error) => {
                        report.issues.push(ScanIssue {
                            path: path.clone(),
                            error: format!("内容探测失败: {error:#}"),
                        });
                        Some(ContentKind::Unknown)
                    }
                };
                (ScanKind::NotOurContainer, content)
            }
        };
        report.entries.push(ScanEntry {
            path,
            kind,
            content,
        });
    }

    report
        .entries
        .sort_by(|left, right| left.path.cmp(&right.path));
    report
        .issues
        .sort_by(|left, right| left.path.cmp(&right.path));
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn recursively_scans_in_stable_order_and_deduplicates_roots() {
        let dir = tempfile::tempdir().unwrap();
        let nested = dir.path().join("nested");
        fs::create_dir(&nested).unwrap();
        let z = dir.path().join("z.csv");
        let a = nested.join("a.txt");
        fs::write(&z, b"x,y\n1,2\n").unwrap();
        fs::write(&a, b"plain text").unwrap();

        let roots: [&Path; 2] = [dir.path(), z.as_path()];
        let report = scan_paths(&roots, true);
        assert_eq!(report.entries.len(), 2);
        assert_eq!(report.entries[0].path, a);
        assert_eq!(report.entries[1].path, z);
        assert_eq!(report.unrecognized_count(), 2);
        assert_eq!(report.entries[0].content, Some(ContentKind::Utf8Text));
        assert_eq!(report.entries[1].content, Some(ContentKind::Utf8Text));
        assert!(report.issues.is_empty());
    }

    #[test]
    fn detects_our_aes_zip_but_not_an_ordinary_zip() {
        use zip::write::SimpleFileOptions;
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("payload.csv");
        let encrypted = dir.path().join("payload.csv.zip");
        let ordinary = dir.path().join("ordinary.zip");
        fs::write(&source, b"c,d\r\n1,2\r\n").unwrap();
        crate::aes_zip::encrypt_single_file(&source, &encrypted, "scan-password", "payload.csv")
            .unwrap();

        let ordinary_file = fs::File::create(&ordinary).unwrap();
        let mut writer = zip::ZipWriter::new(ordinary_file);
        writer
            .start_file("note.txt", SimpleFileOptions::default())
            .unwrap();
        writer.write_all(b"ordinary archive").unwrap();
        writer.finish().unwrap();

        let report = scan_paths(&[dir.path()], true);
        let encrypted_entry = report
            .entries
            .iter()
            .find(|entry| entry.path == encrypted)
            .unwrap();
        assert_eq!(
            encrypted_entry.kind,
            ScanKind::Encrypted(ContainerKind::WinZipAes)
        );
        let ordinary_entry = report
            .entries
            .iter()
            .find(|entry| entry.path == ordinary)
            .unwrap();
        assert_eq!(ordinary_entry.kind, ScanKind::NotOurContainer);
        assert_eq!(ordinary_entry.content, Some(ContentKind::ZipArchive));
        assert_eq!(report.encrypted_count(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn does_not_follow_symbolic_links() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let target = outside.path().join("secret.txt");
        fs::write(&target, b"outside").unwrap();
        let link = dir.path().join("linked-secret.txt");
        symlink(&target, &link).unwrap();

        let report = scan_paths(&[dir.path()], true);
        assert!(report.entries.is_empty());
        assert_eq!(report.skipped_symlinks, 1);
    }

    #[test]
    fn identifies_content_by_signature_even_when_extension_is_misleading() {
        let dir = tempfile::tempdir().unwrap();
        let renamed_pdf = dir.path().join("document.csv");
        fs::write(&renamed_pdf, b"%PDF-1.7\n").unwrap();

        let report = scan_paths(&[&renamed_pdf], false);
        assert_eq!(report.entries.len(), 1);
        assert_eq!(report.entries[0].kind, ScanKind::NotOurContainer);
        assert_eq!(report.entries[0].content, Some(ContentKind::Pdf));
    }

    #[test]
    fn reports_missing_roots_without_panicking() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("does-not-exist");
        let report = scan_paths(std::slice::from_ref(&missing), true);
        assert!(report.entries.is_empty());
        assert_eq!(report.issues.len(), 1);
        assert_eq!(report.issues[0].path, missing);
    }
}
