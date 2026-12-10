use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use super::policy::TextHygienePolicy;

mod git;
mod matching;
mod normalize;
mod policy;
mod ratios;

pub(super) struct TempDirGuard(std::path::PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub(super) fn create_private_temp_dir(prefix: &str) -> Result<TempDirGuard, String> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let root = std::env::temp_dir();
    let pid = std::process::id();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    for _ in 0..16 {
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let candidate = root.join(format!("{prefix}-{pid}-{nanos}-{seq}"));
        #[cfg(unix)]
        let builder = {
            use std::os::unix::fs::DirBuilderExt as _;
            let mut b = fs::DirBuilder::new();
            b.mode(0o700);
            b
        };
        #[cfg(not(unix))]
        let builder = fs::DirBuilder::new();
        match builder.create(&candidate) {
            Ok(()) => return Ok(TempDirGuard(candidate)),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(format!("create private temp dir: {err}")),
        }
    }
    Err("exhausted-private-temp-dir-attempts".to_owned())
}

pub(super) fn synthetic_policy() -> TextHygienePolicy {
    TextHygienePolicy {
        forbidden_terms: vec!["quux-agent".to_owned(), "bramble".to_owned()],
        forbidden_term_sha256: BTreeSet::new(),
        lettered_prefix_sha256: BTreeSet::new(),
        numbered_prefixes: vec![("lot".to_owned(), 1), ("batch".to_owned(), 1)],
        numbered_prefix_sha256: BTreeMap::new(),
        ratio_denominators: BTreeSet::from([50]),
        forbidden_domains: BTreeSet::new(),
        technical_compound_exemptions: BTreeSet::new(),
    }
}
