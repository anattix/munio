//! Windows-only runtime verification for reparse-point open and attribute constants.
//!
//! Isolated in a `#[cfg(windows)]` module so Windows targets compile and test the full
//! reparse-point probe while Unix mutation-testing hosts only mutate Unix-reachable code paths.

use std::fs::{self, OpenOptions};
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::Ordering;

use crate::LocalStoreError;
use crate::staging::{
    DirIdentity, TMP_FILE_SEQ, apply_safe_open_flags, check_plain_regular_file,
    is_windows_reparse_point_attr, open_regular_file_read,
};

struct ProbeCleanup {
    link: PathBuf,
    target: PathBuf,
    active: bool,
}

impl ProbeCleanup {
    fn cleanup(mut self) -> Result<(), LocalStoreError> {
        self.active = false;
        let link_res = match fs::remove_file(&self.link) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(LocalStoreError::Io(err)),
        };
        let target_res = match fs::remove_file(&self.target) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(LocalStoreError::Io(err)),
        };
        link_res.and(target_res)
    }
}

impl Drop for ProbeCleanup {
    fn drop(&mut self) {
        if self.active {
            let _ = fs::remove_file(&self.link);
            let _ = fs::remove_file(&self.target);
        }
    }
}

static WINDOWS_REPARSE_VERIFIED: OnceLock<()> = OnceLock::new();

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WindowsReparseProbeOutcome {
    /// Symlink creation succeeded and both `FILE_FLAG_OPEN_REPARSE_POINT` attribute detection
    /// and `open_regular_file_read` rejection were verified against a live file symlink.
    VerifiedSymlinkRejection,
    /// Symlink creation returned `ERROR_PRIVILEGE_NOT_HELD`; regular-file non-reparse
    /// classification was still verified.
    PrivilegeNotHeld,
}

/// Runs one uncached Windows reparse-point capability probe inside `dir` and returns whether
/// full file-symlink round-trip verification ran or symlink creation lacked privilege.
pub(crate) fn probe_nofollow_runtime_capability(
    dir: &Path,
) -> Result<WindowsReparseProbeOutcome, LocalStoreError> {
    let pid = std::process::id();
    let seq = TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let target = dir.join(format!(".tmp.nofollow-probe-target.{pid}.{seq}"));
    let link = dir.join(format!(".tmp.nofollow-probe-link.{pid}.{seq}"));
    let cleanup = ProbeCleanup {
        link: link.clone(),
        target: target.clone(),
        active: true,
    };

    let probe_res = (|| -> Result<WindowsReparseProbeOutcome, LocalStoreError> {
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
                Ok(WindowsReparseProbeOutcome::VerifiedSymlinkRejection)
            }
            Err(err) if err.raw_os_error() == Some(ERROR_PRIVILEGE_NOT_HELD) => {
                Ok(WindowsReparseProbeOutcome::PrivilegeNotHeld)
            }
            Err(err) => Err(LocalStoreError::Io(err)),
        }
    })();

    let cleanup_res = cleanup.cleanup();
    match (probe_res, cleanup_res) {
        (Ok(outcome), Ok(())) => Ok(outcome),
        (Err(err), _) => Err(err),
        (Ok(_), Err(err)) => Err(err),
    }
}

/// Fail-closed once-per-process runtime capability verification for Windows reparse-point open
/// constants inside a locked writable store directory `dir`.
///
/// Creates a temporary probe file and attempts to create a file symlink; when the process holds
/// symlink privileges (or Developer Mode is enabled), proves that
/// `FILE_FLAG_OPEN_REPARSE_POINT` opens the reparse point itself and
/// `FILE_ATTRIBUTE_REPARSE_POINT` detects it, failing closed on any mismatch. When symlink
/// creation is denied (`ERROR_PRIVILEGE_NOT_HELD`), verifies that plain regular files are not
/// misclassified as reparse points.
pub(crate) fn verify_nofollow_runtime_capability(
    dir: &Path,
    _expected_dir_id: &DirIdentity,
) -> Result<(), LocalStoreError> {
    if WINDOWS_REPARSE_VERIFIED.get().is_some() {
        return Ok(());
    }
    let _outcome = probe_nofollow_runtime_capability(dir)?;
    let _ = WINDOWS_REPARSE_VERIFIED.set(());
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::process::Command;

    use crate::{DurableReceiptJournal, LocalFloorStore, LocalStagingStore};

    use super::*;

    fn test_temp_dir(label: &str) -> Result<PathBuf, LocalStoreError> {
        let base = std::env::var_os("MUNIO_TEST_TMPDIR")
            .filter(|v| !v.is_empty())
            .map_or_else(std::env::temp_dir, PathBuf::from);
        let seq = TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = base.join(format!("munio-{label}-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)?;
        Ok(dir)
    }

    #[test]
    fn windows_reparse_point_open_flag_rejects_symlink_when_permitted()
    -> Result<(), LocalStoreError> {
        let dir = test_temp_dir("win-reparse")?;
        let outcome = probe_nofollow_runtime_capability(&dir)?;
        if std::env::var("MUNIO_REQUIRE_WINDOWS_SYMLINK_PROBE").as_deref() == Ok("1") {
            assert_eq!(
                outcome,
                WindowsReparseProbeOutcome::VerifiedSymlinkRejection,
                "CI runner with MUNIO_REQUIRE_WINDOWS_SYMLINK_PROBE=1 must verify live Windows file-symlink rejection"
            );
        }
        let dir_id = crate::staging::capture_dir_identity(&dir)?;
        verify_nofollow_runtime_capability(&dir, &dir_id)?;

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

    struct JunctionTestGuard {
        root: PathBuf,
        junctions: Vec<PathBuf>,
    }

    impl Drop for JunctionTestGuard {
        fn drop(&mut self) {
            for junction in self.junctions.iter().rev() {
                let _ = fs::remove_dir(junction);
            }
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn validate_cmd_mklink_path(path: &Path) -> Result<&str, LocalStoreError> {
        let s = path
            .to_str()
            .ok_or(LocalStoreError::InvalidInput("non-UTF-8 test path"))?;
        if s.is_empty()
            || !s.chars().all(|ch| {
                ch.is_ascii_alphanumeric()
                    || matches!(ch, '\\' | '/' | ':' | '.' | '_' | '-' | ' ' | '~')
            })
        {
            return Err(LocalStoreError::InvalidInput(
                "unsafe character in Windows junction test path",
            ));
        }
        Ok(s)
    }

    #[test]
    fn validate_cmd_mklink_path_accepts_short_paths_and_rejects_cmd_metacharacters() {
        assert!(
            validate_cmd_mklink_path(Path::new(r"C:\Users\RUNNER~1\AppData\Local\Temp\j")).is_ok()
        );
        for bad in [
            "",
            r"C:\temp\a&whoami",
            r"C:\temp\a|b",
            r"C:\temp\%TEMP%",
            r"C:\temp\a^b",
            "C:\\temp\\a\"b",
        ] {
            assert!(matches!(
                validate_cmd_mklink_path(Path::new(bad)),
                Err(LocalStoreError::InvalidInput(_))
            ));
        }
    }

    fn create_ntfs_junction(junction: &Path, target: &Path) -> Result<(), LocalStoreError> {
        let junction_str = validate_cmd_mklink_path(junction)?;
        let target_str = validate_cmd_mklink_path(target)?;
        let status = Command::new("cmd")
            .args(["/C", "mklink", "/J", junction_str, target_str])
            .status()?;
        assert!(
            status.success(),
            "mklink /J must succeed for unprivileged Windows directory junction creation"
        );
        Ok(())
    }

    #[test]
    fn windows_ntfs_directory_junction_rejected_by_stores() -> Result<(), LocalStoreError> {
        let dir = test_temp_dir("win-junction-stores")?;
        let mut guard = JunctionTestGuard {
            root: dir.clone(),
            junctions: Vec::new(),
        };
        let target_dir = dir.join("outside-target");
        fs::create_dir_all(&target_dir)?;
        let sentinel = target_dir.join("sentinel.txt");
        fs::write(&sentinel, b"untouched")?;

        let root_junction = dir.join("root-junction");
        guard.junctions.push(root_junction.clone());
        create_ntfs_junction(&root_junction, &target_dir)?;

        assert!(crate::staging::has_non_directory_ancestor(
            &root_junction.join("missing").join("leaf")
        )?);
        assert!(!crate::staging::has_non_directory_ancestor(
            &target_dir.join("missing").join("leaf")
        )?);

        assert!(matches!(
            LocalStagingStore::open(&root_junction),
            Err(LocalStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            LocalFloorStore::open(&root_junction),
            Err(LocalStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            DurableReceiptJournal::open(&root_junction),
            Err(LocalStoreError::InvalidInput(_))
        ));

        let floor_root = dir.join("floor-root-with-junction");
        fs::create_dir_all(&floor_root)?;
        let floors_junction = floor_root.join("floors");
        guard.junctions.push(floors_junction.clone());
        create_ntfs_junction(&floors_junction, &target_dir)?;
        assert!(matches!(
            LocalFloorStore::open(&floor_root),
            Err(LocalStoreError::InvalidInput(_))
        ));

        // Ensure no store files leaked into the junction target directory.
        assert_eq!(fs::read(&sentinel)?, b"untouched");
        let target_entries: Vec<_> = fs::read_dir(&target_dir)?.collect::<Result<Vec<_>, _>>()?;
        assert_eq!(target_entries.len(), 1);
        assert_eq!(target_entries[0].file_name(), "sentinel.txt");

        drop(guard);
        Ok(())
    }
}
