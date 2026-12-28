//! Safe output primitives. They never overwrite an existing destination.
//! Temporary files are created beside the destination so the final rename
//! stays on the same filesystem.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

/// Write a new file atomically. Existing destinations are never overwritten.
pub fn write_new_atomically<F>(destination: impl AsRef<Path>, write_data: F) -> io::Result<PathBuf>
where
    F: FnOnce(&mut File) -> io::Result<()>,
{
    let destination = destination.as_ref();
    let parent = destination
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    if destination.exists() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "destination already exists",
        ));
    }

    let mut temporary = tempfile::Builder::new()
        .prefix(".benc-tmp-")
        .tempfile_in(parent)?;

    write_data(temporary.as_file_mut())?;
    temporary.as_file_mut().flush()?;
    temporary.as_file().sync_all()?;

    temporary
        .persist_noclobber(destination)
        .map_err(|error| error.error)?;

    // Best-effort directory sync makes the rename durable on Unix filesystems.
    #[cfg(unix)]
    if let Ok(directory) = File::open(parent) {
        let _ = directory.sync_all();
    }

    Ok(destination.to_path_buf())
}

/// Stream-copy into a new destination without loading the source into memory.
pub fn copy_new_atomically<R: Read>(
    mut source: R,
    destination: impl AsRef<Path>,
) -> io::Result<PathBuf> {
    write_new_atomically(destination, |output| {
        io::copy(&mut source, output)?;
        Ok(())
    })
}

/// Replace an existing file atomically using a backup -> stage -> replace ->
/// verify -> rollback workflow.
///
/// The replacement bytes are fully written and synced to a sibling temporary
/// file before touching the target. A sibling backup of the original file is
/// synced before replacing. If `verify` returns `Ok(false)` or `Err`, the
/// original backup is restored and the error is returned.
pub fn replace_with_backup<F, V>(
    target: impl AsRef<Path>,
    write_data: F,
    verify: V,
) -> io::Result<u64>
where
    F: FnOnce(&mut File) -> io::Result<()>,
    V: FnOnce(&Path) -> io::Result<bool>,
{
    let target = target.as_ref();
    if !target.exists() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "target file does not exist",
        ));
    }
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    // 1. Stage new content in a sibling temporary file.
    let mut staged = tempfile::Builder::new()
        .prefix(".benc-tmp-")
        .tempfile_in(parent)?;
    write_data(staged.as_file_mut())?;
    staged.as_file_mut().flush()?;
    staged.as_file().sync_all()?;
    let new_size = staged.as_file().metadata()?.len();

    // 2. Snapshot the original file to a sibling backup before replacement.
    let mut backup = tempfile::Builder::new()
        .prefix(".benc-bak-")
        .tempfile_in(parent)?;
    {
        let mut orig = File::open(target)?;
        io::copy(&mut orig, backup.as_file_mut())?;
        backup.as_file_mut().flush()?;
        backup.as_file().sync_all()?;
    }
    let backup_path = backup.into_temp_path();

    // 3. Replace target atomically on the same filesystem.
    staged.persist(target).map_err(|error| error.error)?;
    #[cfg(unix)]
    if let Ok(directory) = File::open(parent) {
        let _ = directory.sync_all();
    }

    // 4. Verify the replaced file on disk; restore backup on any failure.
    let verify_result = verify(target);
    let ok = matches!(verify_result, Ok(true));
    if !ok {
        let restore_err = backup_path.persist(target).err().map(|e| e.error);
        #[cfg(unix)]
        if let Ok(directory) = File::open(parent) {
            let _ = directory.sync_all();
        }
        return match verify_result {
            Err(err) => {
                if let Some(re) = restore_err {
                    Err(io::Error::new(
                        err.kind(),
                        format!("{err} (rollback also failed: {re})"),
                    ))
                } else {
                    Err(err)
                }
            }
            Ok(false) => {
                if let Some(re) = restore_err {
                    Err(io::Error::other(format!(
                        "post-write verification failed (rollback also failed: {re})"
                    )))
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "post-write verification failed; original file restored",
                    ))
                }
            }
            Ok(true) => unreachable!(),
        };
    }

    // 5. Verification passed; explicitly discard backup.
    drop(backup_path);
    Ok(new_size)
}

/// Remove a file only when the caller has independently verified it is safe
/// to remove. This helper deliberately does not delete source files itself.
pub fn remove_file(path: impl AsRef<Path>) -> io::Result<()> {
    fs::remove_file(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn writes_and_commits_a_new_file() {
        let directory = tempfile::tempdir().unwrap();
        let target = directory.path().join("result.bin");
        write_new_atomically(&target, |file| file.write_all(b"verified")).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"verified");
    }

    #[test]
    fn refuses_to_overwrite_existing_file() {
        let directory = tempfile::tempdir().unwrap();
        let target = directory.path().join("important.txt");
        fs::write(&target, b"original").unwrap();

        let error =
            write_new_atomically(&target, |file| file.write_all(b"replacement")).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&target).unwrap(), b"original");
    }

    #[test]
    fn failed_write_does_not_publish_partial_destination() {
        let directory = tempfile::tempdir().unwrap();
        let target = directory.path().join("partial.bin");
        let result = write_new_atomically(&target, |file| {
            file.write_all(b"partial")?;
            Err(io::Error::other("simulated disk failure"))
        });
        assert!(result.is_err());
        assert!(!target.exists());
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 0);
    }

    #[test]
    fn copies_stream_without_changing_bytes() {
        let directory = tempfile::tempdir().unwrap();
        let target = directory.path().join("copy.dat");
        let input = b"csv,bytes\n001,2\n\x00\xff";
        copy_new_atomically(Cursor::new(input), &target).unwrap();
        assert_eq!(fs::read(target).unwrap(), input);
    }

    #[test]
    fn replace_with_backup_commits_when_verified() {
        let directory = tempfile::tempdir().unwrap();
        let target = directory.path().join("doc.bin");
        fs::write(&target, b"before").unwrap();

        let size = replace_with_backup(
            &target,
            |file| file.write_all(b"after-verified"),
            |path| Ok(fs::read(path)? == b"after-verified"),
        )
        .unwrap();

        assert_eq!(size, 14);
        assert_eq!(fs::read(&target).unwrap(), b"after-verified");
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 1);
    }

    #[test]
    fn replace_with_backup_rolls_back_on_verify_failure() {
        let directory = tempfile::tempdir().unwrap();
        let target = directory.path().join("doc.bin");
        fs::write(&target, b"original-precious").unwrap();

        let err = replace_with_backup(&target, |file| file.write_all(b"corrupted"), |_| Ok(false))
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(fs::read(&target).unwrap(), b"original-precious");
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 1);

        let err2 = replace_with_backup(
            &target,
            |file| file.write_all(b"bad"),
            |_| Err(io::Error::other("verifier crashed")),
        )
        .unwrap_err();
        assert!(err2.to_string().contains("verifier crashed"));
        assert_eq!(fs::read(&target).unwrap(), b"original-precious");
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 1);
    }

    #[test]
    fn replace_with_backup_rejects_missing_target_and_write_error() {
        let directory = tempfile::tempdir().unwrap();
        let missing = directory.path().join("missing.bin");
        let err =
            replace_with_backup(&missing, |file| file.write_all(b"x"), |_| Ok(true)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);

        let target = directory.path().join("existing.bin");
        fs::write(&target, b"keep-me").unwrap();
        let err = replace_with_backup(
            &target,
            |file| {
                file.write_all(b"half")?;
                Err(io::Error::other("disk full"))
            },
            |_| Ok(true),
        )
        .unwrap_err();
        assert!(err.to_string().contains("disk full"));
        assert_eq!(fs::read(&target).unwrap(), b"keep-me");
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 1);
    }
}
