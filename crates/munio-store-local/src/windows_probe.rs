//! Windows-only runtime verification for reparse-point open and attribute constants.
//!
//! Isolated in a `#[cfg(windows)]` module so Windows targets compile and test the full
//! reparse-point probe while Unix mutation-testing hosts only mutate Unix-reachable code paths.

use std::fs::OpenOptions;
use std::os::windows::fs::MetadataExt;
use std::path::Path;
use std::sync::OnceLock;
use std::sync::atomic::Ordering;

use crate::LocalStoreError;
use crate::staging::{
    ProbeCleanup, TMP_FILE_SEQ, apply_safe_open_flags, check_plain_regular_file,
    is_windows_reparse_point_attr, open_regular_file_read,
};

static WINDOWS_REPARSE_VERIFIED: OnceLock<()> = OnceLock::new();

/// Fail-closed once-per-process runtime capability verification for Windows reparse-point open
/// constants inside a locked writable store directory `dir`.
///
/// Creates a temporary probe file and attempts to create a file symlink; when the process holds
/// symlink privileges (or Developer Mode is enabled), proves that
/// `FILE_FLAG_OPEN_REPARSE_POINT` opens the reparse point itself and
/// `FILE_ATTRIBUTE_REPARSE_POINT` detects it, failing closed on any mismatch. When symlink
/// creation is denied (`ERROR_PRIVILEGE_NOT_HELD`), verifies that plain regular files are not
/// misclassified as reparse points.
pub(crate) fn verify_nofollow_runtime_capability(dir: &Path) -> Result<(), LocalStoreError> {
    if WINDOWS_REPARSE_VERIFIED.get().is_some() {
        return Ok(());
    }
    let pid = std::process::id();
    let seq = TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let target = dir.join(format!(".tmp.nofollow-probe-target.{pid}.{seq}"));
    let link = dir.join(format!(".tmp.nofollow-probe-link.{pid}.{seq}"));
    let _cleanup = ProbeCleanup {
        link: link.clone(),
        target: target.clone(),
    };

    let target_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&target)?;
    let target_meta = target_file.metadata()?;
    check_plain_regular_file(&target_meta)?;
    drop(target_file);

    const ERROR_PRIVILEGE_NOT_HELD: i32 = 1314;
    match std::os::windows::fs::symlink_file(&target, &link) {
        Ok(()) => {
            let mut opts = OpenOptions::new();
            opts.read(true);
            let link_file = apply_safe_open_flags(&mut opts).open(&link)?;
            let link_meta = link_file.metadata()?;
            if !is_windows_reparse_point_attr(link_meta.file_attributes()) {
                return Err(LocalStoreError::InvalidInput(
                    "platform reparse-point open capability check failed",
                ));
            }
            if open_regular_file_read(&link).is_ok() {
                return Err(LocalStoreError::InvalidInput(
                    "platform reparse-point rejection check failed",
                ));
            }
            let _ = WINDOWS_REPARSE_VERIFIED.set(());
            Ok(())
        }
        Err(err) if err.raw_os_error() == Some(ERROR_PRIVILEGE_NOT_HELD) => {
            let _ = WINDOWS_REPARSE_VERIFIED.set(());
            Ok(())
        }
        Err(err) => Err(LocalStoreError::Io(err)),
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;

    use super::*;

    #[test]
    fn windows_reparse_point_open_flag_rejects_symlink_when_permitted()
    -> Result<(), LocalStoreError> {
        let base = std::env::var_os("MUNIO_TEST_TMPDIR")
            .filter(|v| !v.is_empty())
            .map_or_else(std::env::temp_dir, PathBuf::from);
        let dir = base.join(format!("munio-win-reparse-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)?;
        verify_nofollow_runtime_capability(&dir)?;

        // Confirm `apply_safe_open_flags` opens regular files and classifies their attributes as
        // non-reparse, while `is_windows_reparse_point_attr` flags the reparse bit.
        let regular = dir.join("regular.txt");
        fs::write(&regular, b"ok")?;
        let mut opts = OpenOptions::new();
        opts.read(true);
        let file = apply_safe_open_flags(&mut opts).open(&regular)?;
        let meta = file.metadata()?;
        assert!(!is_windows_reparse_point_attr(meta.file_attributes()));
        assert!(is_windows_reparse_point_attr(0x0000_0400));
        drop(file);

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
