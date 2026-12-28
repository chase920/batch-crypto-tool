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
}
