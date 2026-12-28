//! Sequential batch execution with per-file error isolation.
//! Failed items never prevent later items from running. Sources are retained.
//! Cancellation is cooperative: an active file operation finishes before the
//! executor observes the cancellation flag and skips remaining items.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::file_dispatch;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BatchAction {
    Encrypt,
    Decrypt,
}

#[derive(Debug, Clone)]
pub struct BatchItem {
    pub source: PathBuf,
    /// Required for decryption. Encryption derives a sibling .zip/.enc name.
    pub destination: Option<PathBuf>,
    /// Best-effort type hint copied from the scan preview; execution does not trust it.
    pub content: Option<crate::content_probe::ContentKind>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchSuccess {
    pub source: PathBuf,
    pub destination: PathBuf,
    pub bytes: u64,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchFailure {
    pub source: PathBuf,
    pub error: String,
}
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BatchReport {
    /// Number of items submitted, including items skipped after cancellation.
    pub total: usize,
    /// Number of items actually attempted.
    pub completed: usize,
    pub successes: Vec<BatchSuccess>,
    pub failures: Vec<BatchFailure>,
    /// True when cancellation was observed before all submitted items ran.
    pub cancelled: bool,
}
impl BatchReport {
    pub fn failed(&self) -> usize {
        self.failures.len()
    }
    pub fn succeeded(&self) -> usize {
        self.successes.len()
    }
    pub fn pending(&self) -> usize {
        self.total.saturating_sub(self.completed)
    }
}

/// A dry-run selection derived from the scanner. Unrecognized files are
/// never queued unless the caller explicitly confirms that they may be
/// encrypted; they may belong to another encryption product or format.
#[derive(Debug, Clone, Default)]
pub struct BatchPreview {
    pub items: Vec<BatchItem>,
    pub already_encrypted: Vec<PathBuf>,
    pub awaiting_confirmation: Vec<PathBuf>,
    pub issues: Vec<crate::scan::ScanIssue>,
}

/// Build an encryption preview without touching the filesystem.
pub fn preview_encrypt(scan: &crate::scan::ScanReport, confirm_unrecognized: bool) -> BatchPreview {
    let mut preview = BatchPreview {
        issues: scan.issues.clone(),
        ..BatchPreview::default()
    };

    for entry in &scan.entries {
        match &entry.kind {
            crate::scan::ScanKind::Encrypted(_) => {
                preview.already_encrypted.push(entry.path.clone());
            }
            crate::scan::ScanKind::NotOurContainer if confirm_unrecognized => {
                preview.items.push(BatchItem {
                    source: entry.path.clone(),
                    destination: None,
                    content: entry.content,
                });
            }
            crate::scan::ScanKind::NotOurContainer => {
                preview.awaiting_confirmation.push(entry.path.clone());
            }
        }
    }

    preview
}

/// Backwards-compatible non-cancellable batch execution.
pub fn run_batch<F>(
    action: BatchAction,
    items: &[BatchItem],
    password: &str,
    on_item: F,
) -> BatchReport
where
    F: FnMut(usize, usize, &BatchItem, bool),
{
    run_batch_with_cancel(action, items, password, &AtomicBool::new(false), on_item)
}

/// Run items in input order and check cancellation between file operations.
///
/// The caller may set `cancel` from another thread. An operation already in
/// progress is not interrupted; it completes (or fails) safely, then no later
/// item is started. The callback fires once after each attempted item.
pub fn run_batch_with_cancel<F>(
    action: BatchAction,
    items: &[BatchItem],
    password: &str,
    cancel: &AtomicBool,
    mut on_item: F,
) -> BatchReport
where
    F: FnMut(usize, usize, &BatchItem, bool),
{
    let mut report = BatchReport {
        total: items.len(),
        ..BatchReport::default()
    };
    for (index, item) in items.iter().enumerate() {
        if cancel.load(Ordering::Acquire) {
            report.cancelled = true;
            break;
        }

        let result = match action {
            BatchAction::Encrypt => {
                file_dispatch::encrypt_path(&item.source, password).and_then(|destination| {
                    let bytes = std::fs::metadata(&destination)?.len();
                    Ok((destination, bytes))
                })
            }
            BatchAction::Decrypt => match item.destination.as_ref() {
                Some(destination) => {
                    file_dispatch::decrypt_path(&item.source, destination, password)
                        .map(|bytes| (destination.clone(), bytes))
                }
                None => Err(anyhow::anyhow!("解密任务缺少目标路径")),
            },
        };
        let succeeded = match result {
            Ok((destination, bytes)) => {
                report.successes.push(BatchSuccess {
                    source: item.source.clone(),
                    destination,
                    bytes,
                });
                true
            }
            Err(error) => {
                report.failures.push(BatchFailure {
                    source: item.source.clone(),
                    error: format!("{error:#}"),
                });
                false
            }
        };
        report.completed += 1;
        on_item(index + 1, items.len(), item, succeeded);
    }
    // Also report a cancellation requested by the callback on the last item
    // only when there are still unattempted items.
    if report.completed < report.total && cancel.load(Ordering::Acquire) {
        report.cancelled = true;
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::AtomicBool;

    #[test]
    fn continues_after_bad_item_and_reports_progress() {
        let dir = tempfile::tempdir().unwrap();
        let good1 = dir.path().join("one.csv");
        let bad = dir.path().join("missing.csv");
        let good2 = dir.path().join("two.tsv");
        fs::write(&good1, b"a,b\r\n001,2\r\n").unwrap();
        fs::write(&good2, b"a\tb\r\n003\t4\r\n").unwrap();
        let items = vec![
            BatchItem {
                source: good1.clone(),
                destination: None,
                content: None,
            },
            BatchItem {
                source: bad,
                destination: None,
                content: None,
            },
            BatchItem {
                source: good2.clone(),
                destination: None,
                content: None,
            },
        ];
        let mut progress = Vec::new();
        let report = run_batch(
            BatchAction::Encrypt,
            &items,
            "batch-password",
            |n, total, _, ok| progress.push((n, total, ok)),
        );
        assert_eq!(
            (
                report.total,
                report.completed,
                report.succeeded(),
                report.failed()
            ),
            (3, 3, 2, 1)
        );
        assert_eq!(progress, vec![(1, 3, true), (2, 3, false), (3, 3, true)]);
        assert!(good1.exists() && good2.exists());
        assert!(dir.path().join("one.csv.zip").exists());
        assert!(dir.path().join("two.tsv.zip").exists());
    }

    #[test]
    fn decrypt_batch_requires_destination_and_isolates_wrong_password() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("source.csv");
        fs::write(&source, b"x,y\r\n1,2\r\n").unwrap();
        let encrypted = crate::csv_tsv::encrypt_csv_tsv(&source, "right").unwrap();
        let wrong_source = dir.path().join("wrong-source.csv");
        fs::write(&wrong_source, b"secret,data\r\n9,8\r\n").unwrap();
        let encrypted_wrong =
            crate::csv_tsv::encrypt_csv_tsv(&wrong_source, "different-password").unwrap();
        let items = vec![
            BatchItem {
                source: encrypted.clone(),
                destination: None,
                content: None,
            },
            BatchItem {
                source: encrypted_wrong,
                destination: Some(dir.path().join("wrong.csv")),
                content: None,
            },
            BatchItem {
                source: encrypted,
                destination: Some(dir.path().join("restored.csv")),
                content: None,
            },
        ];
        let report = run_batch(BatchAction::Decrypt, &items, "right", |_, _, _, _| {});
        assert_eq!((report.succeeded(), report.failed()), (1, 2));
        assert_eq!(
            fs::read(dir.path().join("restored.csv")).unwrap(),
            b"x,y\r\n1,2\r\n"
        );
        assert!(!dir.path().join("wrong.csv").exists());
    }

    #[test]
    fn cancellation_before_start_skips_every_item() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("never-encrypted.csv");
        fs::write(&source, b"a,b\n1,2\n").unwrap();
        let items = vec![BatchItem {
            source: source.clone(),
            destination: None,
            content: None,
        }];
        let cancel = AtomicBool::new(true);
        let report =
            run_batch_with_cancel(BatchAction::Encrypt, &items, "pw", &cancel, |_, _, _, _| {
                panic!("callback must not run for skipped items");
            });
        assert_eq!(report.total, 1);
        assert_eq!(report.completed, 0);
        assert_eq!(report.pending(), 1);
        assert!(report.cancelled);
        assert!(!dir.path().join("never-encrypted.csv.zip").exists());
    }

    #[test]
    fn cancellation_from_progress_callback_stops_before_next_item() {
        let dir = tempfile::tempdir().unwrap();
        let first = dir.path().join("first.csv");
        let second = dir.path().join("second.csv");
        fs::write(&first, b"a,b\n1,2\n").unwrap();
        fs::write(&second, b"a,b\n3,4\n").unwrap();
        let items = vec![
            BatchItem {
                source: first.clone(),
                destination: None,
                content: None,
            },
            BatchItem {
                source: second.clone(),
                destination: None,
                content: None,
            },
        ];
        let cancel = AtomicBool::new(false);
        let report =
            run_batch_with_cancel(BatchAction::Encrypt, &items, "pw", &cancel, |_, _, _, _| {
                cancel.store(true, Ordering::Release);
            });
        assert_eq!(report.completed, 1);
        assert_eq!(report.succeeded(), 1);
        assert_eq!(report.pending(), 1);
        assert!(report.cancelled);
        assert!(dir.path().join("first.csv.zip").exists());
        assert!(!dir.path().join("second.csv.zip").exists());
    }

    #[test]
    fn preview_never_queues_unrecognized_files_without_confirmation() {
        let scan = crate::scan::ScanReport {
            entries: vec![
                crate::scan::ScanEntry {
                    path: PathBuf::from("already.csv.zip"),
                    kind: crate::scan::ScanKind::Encrypted(
                        crate::file_dispatch::ContainerKind::WinZipAes,
                    ),
                    content: None,
                },
                crate::scan::ScanEntry {
                    path: PathBuf::from("possibly-protected.pdf"),
                    kind: crate::scan::ScanKind::NotOurContainer,
                    content: Some(crate::content_probe::ContentKind::Pdf),
                },
            ],
            issues: vec![crate::scan::ScanIssue {
                path: PathBuf::from("unreadable"),
                error: "permission denied".to_string(),
            }],
            skipped_symlinks: 1,
        };

        let safe = preview_encrypt(&scan, false);
        assert!(safe.items.is_empty());
        assert_eq!(
            safe.already_encrypted,
            vec![PathBuf::from("already.csv.zip")]
        );
        assert_eq!(
            safe.awaiting_confirmation,
            vec![PathBuf::from("possibly-protected.pdf")]
        );
        assert_eq!(safe.issues.len(), 1);

        let confirmed = preview_encrypt(&scan, true);
        assert_eq!(confirmed.items.len(), 1);
        assert_eq!(
            confirmed.items[0].source,
            PathBuf::from("possibly-protected.pdf")
        );
        assert_eq!(
            confirmed.items[0].content,
            Some(crate::content_probe::ContentKind::Pdf)
        );
        assert!(confirmed.awaiting_confirmation.is_empty());
        assert_eq!(confirmed.already_encrypted, safe.already_encrypted);
    }

    #[test]
    fn empty_batch_is_a_valid_noop() {
        let report = run_batch(BatchAction::Encrypt, &[], "pw", |_, _, _, _| {
            panic!("no callback")
        });
        assert_eq!(report, BatchReport::default());
    }
}
