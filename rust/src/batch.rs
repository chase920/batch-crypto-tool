//! Sequential batch execution with per-file error isolation.
//! Failed items never prevent later items from running. Sources are retained.

use std::path::PathBuf;
use crate::file_dispatch;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BatchAction { Encrypt, Decrypt }

#[derive(Debug, Clone)]
pub struct BatchItem {
    pub source: PathBuf,
    /// Required for decryption. Encryption derives a sibling .zip/.enc name.
    pub destination: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchSuccess { pub source: PathBuf, pub destination: PathBuf, pub bytes: u64 }
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchFailure { pub source: PathBuf, pub error: String }
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BatchReport {
    pub total: usize,
    pub completed: usize,
    pub successes: Vec<BatchSuccess>,
    pub failures: Vec<BatchFailure>,
}
impl BatchReport {
    pub fn failed(&self) -> usize { self.failures.len() }
    pub fn succeeded(&self) -> usize { self.successes.len() }
}

/// Run items in input order. The callback fires once after each item completes.
pub fn run_batch<F>(action: BatchAction, items: &[BatchItem], password: &str, mut on_item: F) -> BatchReport
where F: FnMut(usize, usize, &BatchItem, bool) {
    let mut report = BatchReport { total: items.len(), ..BatchReport::default() };
    for (index, item) in items.iter().enumerate() {
        let result = match action {
            BatchAction::Encrypt => file_dispatch::encrypt_path(&item.source, password).and_then(|destination| {
                let bytes = std::fs::metadata(&destination)?.len();
                Ok((destination, bytes))
            }),
            BatchAction::Decrypt => match item.destination.as_ref() {
                Some(destination) => file_dispatch::decrypt_path(&item.source, destination, password)
                    .map(|bytes| (destination.clone(), bytes)),
                None => Err(anyhow::anyhow!("解密任务缺少目标路径")),
            },
        };
        let succeeded = match result {
            Ok((destination, bytes)) => {
                report.successes.push(BatchSuccess { source: item.source.clone(), destination, bytes });
                true
            }
            Err(error) => {
                report.failures.push(BatchFailure { source: item.source.clone(), error: format!("{error:#}") });
                false
            }
        };
        report.completed += 1;
        on_item(index + 1, items.len(), item, succeeded);
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn continues_after_bad_item_and_reports_progress() {
        let dir = tempfile::tempdir().unwrap();
        let good1 = dir.path().join("one.csv");
        let bad = dir.path().join("missing.csv");
        let good2 = dir.path().join("two.tsv");
        fs::write(&good1, b"a,b\\r\\n001,2\\r\\n").unwrap();
        fs::write(&good2, b"a\\tb\\r\\n003\\t4\\r\\n").unwrap();
        let items = vec![
            BatchItem { source: good1.clone(), destination: None },
            BatchItem { source: bad, destination: None },
            BatchItem { source: good2.clone(), destination: None },
        ];
        let mut progress = Vec::new();
        let report = run_batch(BatchAction::Encrypt, &items, "batch-password", |n, total, _, ok| progress.push((n, total, ok)));
        assert_eq!((report.total, report.completed, report.succeeded(), report.failed()), (3, 3, 2, 1));
        assert_eq!(progress, vec![(1, 3, true), (2, 3, false), (3, 3, true)]);
        assert!(good1.exists() && good2.exists());
        assert!(dir.path().join("one.csv.zip").exists());
        assert!(dir.path().join("two.tsv.zip").exists());
    }

    #[test]
    fn decrypt_batch_requires_destination_and_isolates_wrong_password() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("source.csv");
        fs::write(&source, b"x,y\\r\\n1,2\\r\\n").unwrap();
        let encrypted = crate::csv_tsv::encrypt_csv_tsv(&source, "right").unwrap();
        let wrong_source = dir.path().join("wrong-source.csv");
        fs::write(&wrong_source, b"secret,data\\r\\n9,8\\r\\n").unwrap();
        let encrypted_wrong = crate::csv_tsv::encrypt_csv_tsv(&wrong_source, "different-password").unwrap();
        let items = vec![
            BatchItem { source: encrypted.clone(), destination: None },
            BatchItem { source: encrypted_wrong, destination: Some(dir.path().join("wrong.csv")) },
            BatchItem { source: encrypted, destination: Some(dir.path().join("restored.csv")) },
        ];
        let report = run_batch(BatchAction::Decrypt, &items, "right", |_, _, _, _| {});
        assert_eq!((report.succeeded(), report.failed()), (1, 2));
        assert_eq!(fs::read(dir.path().join("restored.csv")).unwrap(), b"x,y\\r\\n1,2\\r\\n");
        assert!(!dir.path().join("wrong.csv").exists());
    }

    #[test]
    fn empty_batch_is_a_valid_noop() {
        let report = run_batch(BatchAction::Encrypt, &[], "pw", |_, _, _, _| panic!("no callback"));
        assert_eq!(report, BatchReport::default());
    }
}
