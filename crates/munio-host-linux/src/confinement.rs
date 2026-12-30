//! Pure platform-neutral Linux POSIX path confinement, `/proc/sys` sysctl mapping, and
//! permission/identity validation.

use munio_host::{
    FileTargetPolicy, HostFilePath, HostManagedRoot, HostPathKind, MAX_OWNER_GROUP_LEN,
    MAX_POLICY_SETTING_KEY_LEN, PolicyBackendKind, is_protected_policy_setting_key,
};

use crate::error::LinuxHostError;

/// Hard ceiling on the number of relative path components beneath an approved Linux managed root.
pub const MAX_LINUX_RELATIVE_COMPONENTS: usize = 64;

/// Hard ceiling on the number of dotted segments in a Linux `sysctl` key mapped beneath
/// `/proc/sys`.
pub const MAX_SYSCTL_KEY_SEGMENTS: usize = 32;

/// Validated, root-anchored Linux POSIX path split into its deepest matching managed root and
/// traversal-free relative components ready for dirfd-anchored `openat2`/`openat` resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedLinuxPath {
    managed_root: String,
    relative_components: Vec<String>,
    full_path: String,
}

impl ResolvedLinuxPath {
    /// Approved POSIX managed root directory under which this path is confined.
    #[must_use]
    pub fn managed_root(&self) -> &str {
        &self.managed_root
    }

    /// Non-empty, traversal-free relative path components beneath [`Self::managed_root`].
    #[must_use]
    pub fn relative_components(&self) -> &[String] {
        &self.relative_components
    }

    /// Normalized absolute POSIX path string reconstructed from the managed root and relative
    /// components.
    #[must_use]
    pub fn full_path(&self) -> &str {
        &self.full_path
    }

    /// Relative path joined with `/` for Linux `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)`.
    #[must_use]
    pub fn relative_posix_path(&self) -> String {
        self.relative_components.join("/")
    }
}

fn is_valid_linux_relative_component_bytes(segment: &[u8]) -> bool {
    if segment.is_empty()
        || (segment.len() == 1 && segment[0] == b'.')
        || (segment.len() == 2 && segment[0] == b'.' && segment[1] == b'.')
    {
        return false;
    }
    for &b in segment {
        if !b.is_ascii() || b.is_ascii_control() || b == b'/' || b == b'\\' {
            return false;
        }
    }
    true
}

fn validate_linux_relative_path_bytes(bytes: &[u8]) -> Result<usize, LinuxHostError> {
    let mut count = 0usize;
    let mut start = 0usize;
    for idx in 0..=bytes.len() {
        if idx == bytes.len() || bytes[idx] == b'/' {
            let segment = &bytes[start..idx];
            if !is_valid_linux_relative_component_bytes(segment) {
                return Err(LinuxHostError::PathConfinement(
                    "relative Linux path contains empty, traversal, control, or non-ASCII segment",
                ));
            }
            if count >= MAX_LINUX_RELATIVE_COMPONENTS {
                return Err(LinuxHostError::PathConfinement(
                    "relative Linux path exceeds maximum component depth",
                ));
            }
            count += 1;
            start = idx + 1;
        }
    }
    Ok(count)
}

fn split_validated_relative_components(rel: &str) -> Result<Vec<String>, LinuxHostError> {
    let count = validate_linux_relative_path_bytes(rel.as_bytes())?;
    let mut components = Vec::with_capacity(count);
    for segment in rel.split('/') {
        components.push(segment.to_owned());
    }
    Ok(components)
}

fn select_deepest_matching_posix_root<'a>(
    path: &HostFilePath,
    roots: &'a [HostManagedRoot],
) -> Option<&'a HostManagedRoot> {
    roots
        .iter()
        .filter(|root| root.kind() == HostPathKind::PosixAbsolute)
        .filter(|root| path.is_strict_descendant_of(root))
        .max_by_key(|root| root.as_str().len())
}

/// Resolve and confine a [`HostFilePath`] against a [`FileTargetPolicy`] for Linux execution.
///
/// Selects the deepest matching POSIX managed root from `policy.managed_mutation_roots` (and also
/// `policy.managed_read_roots` when `allow_read_only_roots` is `true`), rejects Windows paths and
/// protected system paths, and splits the remaining suffix into traversal-free relative
/// components suitable for dirfd-relative `openat2`/`openat` traversal.
///
/// # Errors
///
/// Returns [`LinuxHostError::PathConfinement`] if the path is non-POSIX, targets a protected
/// system path, falls outside all admitted roots, or violates relative component invariants.
pub fn resolve_managed_linux_path(
    path: &HostFilePath,
    policy: &FileTargetPolicy,
    allow_read_only_roots: bool,
) -> Result<ResolvedLinuxPath, LinuxHostError> {
    if path.kind() != HostPathKind::PosixAbsolute {
        return Err(LinuxHostError::PathConfinement(
            "linux host adapter requires an absolute POSIX path",
        ));
    }
    if path.is_protected_system_path() {
        return Err(LinuxHostError::PathConfinement(
            "target path falls inside a protected Linux system subtree",
        ));
    }

    let best_mut = select_deepest_matching_posix_root(path, &policy.managed_mutation_roots);
    let best_read = if allow_read_only_roots {
        select_deepest_matching_posix_root(path, &policy.managed_read_roots)
    } else {
        None
    };

    let selected_root = [best_mut, best_read]
        .into_iter()
        .flatten()
        .max_by_key(|root| root.as_str().len())
        .ok_or(LinuxHostError::PathConfinement(
            "target path is not a strict descendant of any admitted Linux managed root",
        ))?;

    let root_str = selected_root.as_str();
    let suffix = path
        .as_str()
        .strip_prefix(root_str)
        .and_then(|rest| rest.strip_prefix('/'))
        .ok_or(LinuxHostError::PathConfinement(
            "failed to extract root-relative Linux path suffix",
        ))?;
    let relative_components = split_validated_relative_components(suffix)?;

    let mut reconstructed = String::with_capacity(path.as_str().len());
    reconstructed.push_str(root_str);
    for comp in &relative_components {
        reconstructed.push('/');
        reconstructed.push_str(comp);
    }
    if reconstructed != path.as_str() {
        return Err(LinuxHostError::PathConfinement(
            "reconstructed Linux path does not match validated input path",
        ));
    }

    Ok(ResolvedLinuxPath {
        managed_root: root_str.to_owned(),
        relative_components,
        full_path: reconstructed,
    })
}

fn validate_sysctl_plain_segment(part: &[u8]) -> Result<(), LinuxHostError> {
    if part.is_empty() || part[0] == b'-' {
        return Err(LinuxHostError::PathConfinement(
            "sysctl key contains empty or leading-hyphen segment",
        ));
    }
    for &b in part {
        if !(b.is_ascii_alphanumeric() || b == b'_' || b == b'-') {
            return Err(LinuxHostError::PathConfinement(
                "sysctl key segment contains disallowed characters",
            ));
        }
    }
    Ok(())
}

fn validate_sysctl_intermediate_slash_segment(part: &[u8]) -> Result<(), LinuxHostError> {
    if part.is_empty() || part[0] == b'-' || part[0] == b'.' || part[part.len() - 1] == b'.' {
        return Err(LinuxHostError::PathConfinement(
            "sysctl slash segment is empty or has leading/trailing dot or leading hyphen",
        ));
    }
    let mut prev_dot = false;
    for &b in part {
        if b == b'.' {
            if prev_dot {
                return Err(LinuxHostError::PathConfinement(
                    "sysctl slash segment contains consecutive dots",
                ));
            }
            prev_dot = true;
        } else if b.is_ascii_alphanumeric() || b == b'_' || b == b'-' {
            prev_dot = false;
        } else {
            return Err(LinuxHostError::PathConfinement(
                "sysctl slash segment contains disallowed characters",
            ));
        }
    }
    Ok(())
}

fn validate_sysctl_key_syntax_bytes(bytes: &[u8]) -> Result<(u8, usize), LinuxHostError> {
    if bytes.is_empty() || bytes.len() > MAX_POLICY_SETTING_KEY_LEN {
        return Err(LinuxHostError::PathConfinement(
            "sysctl key is empty or exceeds maximum length",
        ));
    }
    let sep = if bytes.contains(&b'/') { b'/' } else { b'.' };
    let mut count = 0usize;
    let mut start = 0usize;
    for idx in 0..=bytes.len() {
        if idx == bytes.len() || bytes[idx] == sep {
            let part = &bytes[start..idx];
            if count >= MAX_SYSCTL_KEY_SEGMENTS {
                return Err(LinuxHostError::PathConfinement(
                    "sysctl key exceeds maximum segment count",
                ));
            }
            let is_boundary = count == 0 || idx == bytes.len();
            if sep == b'.' || is_boundary {
                validate_sysctl_plain_segment(part)?;
            } else {
                validate_sysctl_intermediate_slash_segment(part)?;
            }
            count += 1;
            start = idx + 1;
        }
    }
    if count < 2 {
        return Err(LinuxHostError::PathConfinement(
            "sysctl key must contain a namespace and parameter segment",
        ));
    }
    Ok((sep, count))
}

fn validate_sysctl_key_segments(setting_key: &str) -> Result<(char, usize), LinuxHostError> {
    let (sep_byte, count) = validate_sysctl_key_syntax_bytes(setting_key.as_bytes())?;
    let sep = char::from(sep_byte);
    let normalized = if sep == '/' {
        setting_key.replace('/', ".")
    } else {
        setting_key.to_owned()
    };
    if is_protected_policy_setting_key(PolicyBackendKind::Sysctl, &normalized) {
        return Err(LinuxHostError::PathConfinement(
            "sysctl key targets a protected kernel security parameter",
        ));
    }
    Ok((sep, count))
}

/// Convert a Linux `sysctl(8)` key into traversal-free relative path components beneath
/// `/proc/sys`.
///
/// Accepts both standard dot-separated keys (for example `"net.ipv4.ip_forward"`) and
/// slash-separated keys used when an intermediate interface/VLAN segment contains literal dots
/// (for example `"net/ipv4/conf/eth0.100/rp_filter"`). In slash-separated form, literal `.` is
/// permitted only inside strictly intermediate segments (never leading, trailing, or `..`, and
/// never in the top-level namespace or leaf parameter), rejecting ambiguous mixed forms such as
/// `"net.ipv4/bad"`.
///
/// Rejects protected policy setting keys (normalized to dotted form before checking), empty or
/// oversized keys, non-ASCII or control bytes, backslashes, empty segments, `.` / `..`, and
/// segments starting with `.` or `-`.
///
/// # Errors
///
/// Returns [`LinuxHostError::PathConfinement`] if the key is malformed or targets a protected
/// sysctl namespace.
pub fn sysctl_key_to_proc_sys_components(setting_key: &str) -> Result<Vec<String>, LinuxHostError> {
    let (sep, count) = validate_sysctl_key_segments(setting_key)?;
    let mut segments = Vec::with_capacity(count);
    for part in setting_key.split(sep) {
        segments.push(part.to_owned());
    }
    Ok(segments)
}

/// Validate raw POSIX permission bits for Linux file creation/mode enforcement.
///
/// Always forbids SUID (`0o4000`), SGID (`0o2000`), sticky (`0o1000`), and any bit outside
/// `0o000..=0o777`. Group-writable (`0o020`) and world-writable (`0o002`) bits are denied unless
/// explicitly authorized by the caller's [`FileTargetPolicy`] exception roots.
///
/// # Errors
///
/// Returns [`LinuxHostError::PathConfinement`] if any forbidden or unauthorized permission bit is
/// set.
pub const fn validate_linux_file_mode_bits(
    bits: u32,
    allow_group_writable: bool,
    allow_world_writable: bool,
) -> Result<u32, LinuxHostError> {
    if (bits & !0o777) != 0 {
        return Err(LinuxHostError::PathConfinement(
            "file mode must not set SUID, SGID, sticky, or out-of-range bits",
        ));
    }
    if (bits & 0o002) != 0 && !allow_world_writable {
        return Err(LinuxHostError::PathConfinement(
            "world-writable file mode is forbidden outside exception roots",
        ));
    }
    if (bits & 0o020) != 0 && !allow_group_writable && !allow_world_writable {
        return Err(LinuxHostError::PathConfinement(
            "group-writable file mode is forbidden outside exception roots",
        ));
    }
    Ok(bits)
}

/// Validate a Linux POSIX user/group name or numeric UID/GID identifier.
///
/// # Errors
///
/// Returns [`LinuxHostError::PathConfinement`] if `id` is empty, exceeds
/// [`MAX_OWNER_GROUP_LEN`], begins with `-`, or contains characters outside `[A-Za-z0-9._-]`.
pub fn validate_linux_posix_identifier(id: &str) -> Result<(), LinuxHostError> {
    if id.is_empty() || id.len() > MAX_OWNER_GROUP_LEN || id.starts_with('-') {
        return Err(LinuxHostError::PathConfinement(
            "invalid Linux owner or group identifier",
        ));
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(LinuxHostError::PathConfinement(
            "Linux owner or group identifier contains disallowed characters",
        ));
    }
    Ok(())
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    fn has_dot_or_sep(bytes: &[u8]) -> bool {
        if bytes.is_empty() {
            return true;
        }
        if bytes.len() == 1 && bytes[0] == b'.' {
            return true;
        }
        if bytes.len() == 2 && bytes[0] == b'.' && bytes[1] == b'.' {
            return true;
        }
        let mut idx = 0usize;
        while idx < bytes.len() {
            let b = bytes[idx];
            if b == b'/' || b == b'\\' || b == 0 || b < 0x20 || b >= 0x7f {
                return true;
            }
            idx += 1;
        }
        false
    }

    fn has_byte(bytes: &[u8], needle: u8) -> bool {
        let mut idx = 0usize;
        while idx < bytes.len() {
            if bytes[idx] == needle {
                return true;
            }
            idx += 1;
        }
        false
    }

    fn has_dotdot(bytes: &[u8]) -> bool {
        if bytes.len() < 2 {
            return false;
        }
        let mut idx = 0usize;
        while idx + 1 < bytes.len() {
            if bytes[idx] == b'.' && bytes[idx + 1] == b'.' {
                return true;
            }
            idx += 1;
        }
        false
    }

    #[kani::proof]
    #[kani::unwind(8)]
    fn kani_linux_relative_path_confinement() {
        let len: usize = kani::any();
        kani::assume(len <= 6);
        let mut buf = [0u8; 6];
        let mut i = 0usize;
        while i < len {
            buf[i] = kani::any();
            i += 1;
        }
        let slice = &buf[..len];
        match validate_linux_relative_path_bytes(slice) {
            Ok(count) => {
                assert!(count >= 1);
                assert!(count <= MAX_LINUX_RELATIVE_COMPONENTS);
                assert!(slice[0] != b'/' && slice[slice.len() - 1] != b'/');
                let mut seg_start = 0usize;
                let mut idx = 0usize;
                let mut seen = 0usize;
                while idx <= slice.len() {
                    if idx == slice.len() || slice[idx] == b'/' {
                        assert!(!has_dot_or_sep(&slice[seg_start..idx]));
                        seen += 1;
                        seg_start = idx + 1;
                    }
                    idx += 1;
                }
                assert_eq!(seen, count);
                kani::cover!(count == 2);
            }
            Err(_) => {
                kani::cover!(has_dotdot(slice));
                kani::cover!(!slice.is_empty() && slice[0] == b'/');
            }
        }
    }

    #[kani::proof]
    #[kani::unwind(9)]
    fn kani_sysctl_key_to_proc_sys_path_confined() {
        let len: usize = kani::any();
        kani::assume(len <= 7);
        let mut buf = [0u8; 7];
        let mut i = 0usize;
        while i < len {
            buf[i] = kani::any();
            i += 1;
        }
        let slice = &buf[..len];
        match validate_sysctl_key_syntax_bytes(slice) {
            Ok((sep, count)) => {
                assert!(sep == b'.' || sep == b'/');
                assert!(count >= 2);
                assert!(count <= MAX_SYSCTL_KEY_SEGMENTS);
                let mut seg_start = 0usize;
                let mut idx = 0usize;
                let mut seen = 0usize;
                let mut saw_intermediate_dot = false;
                while idx <= slice.len() {
                    if idx == slice.len() || slice[idx] == sep {
                        let seg = &slice[seg_start..idx];
                        assert!(!seg.is_empty());
                        assert!(seg[0] != b'-');
                        assert!(seg[0] != b'.');
                        assert!(seg[seg.len() - 1] != b'.');
                        assert!(!has_dotdot(seg));
                        let is_boundary = seen == 0 || idx == slice.len();
                        let mut j = 0usize;
                        while j < seg.len() {
                            let b = seg[j];
                            if sep == b'.' || is_boundary {
                                assert!(b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
                                assert!(b != b'.');
                            } else {
                                assert!(
                                    b.is_ascii_alphanumeric()
                                        || b == b'_'
                                        || b == b'-'
                                        || b == b'.'
                                );
                                if b == b'.' {
                                    saw_intermediate_dot = true;
                                }
                            }
                            assert!(b != b'/' && b != b'\\' && b != 0);
                            j += 1;
                        }
                        seen += 1;
                        seg_start = idx + 1;
                    }
                    idx += 1;
                }
                assert_eq!(seen, count);
                kani::cover!(sep == b'.' && count == 2);
                kani::cover!(sep == b'/' && saw_intermediate_dot);
            }
            Err(_) => {
                kani::cover!(has_byte(slice, b'\\'));
                kani::cover!(has_dotdot(slice));
            }
        }
    }

    #[kani::proof]
    fn kani_linux_file_mode_blocks_special_and_disallowed_bits() {
        let bits: u32 = kani::any();
        let allow_group: bool = kani::any();
        let allow_world: bool = kani::any();

        match validate_linux_file_mode_bits(bits, allow_group, allow_world) {
            Ok(valid) => {
                assert_eq!(valid, bits);
                assert_eq!(valid & !0o777, 0);
                if !allow_world {
                    assert_eq!(valid & 0o002, 0);
                }
                if !allow_group && !allow_world {
                    assert_eq!(valid & 0o020, 0);
                }
                kani::cover!(valid == 0o640);
                kani::cover!((valid & 0o002) != 0 && allow_world);
                kani::cover!((valid & 0o020) != 0 && allow_group && !allow_world);
            }
            Err(_) => {
                let forbidden_high = (bits & !0o777) != 0;
                let forbidden_world = (bits & 0o002) != 0 && !allow_world;
                let forbidden_group = (bits & 0o020) != 0 && !allow_group && !allow_world;
                assert!(forbidden_high || forbidden_world || forbidden_group);
                kani::cover!(forbidden_high);
                kani::cover!(forbidden_world);
                kani::cover!(forbidden_group);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_managed_linux_path_selects_deepest_root_and_splits_components() {
        let root_a = HostManagedRoot::parse("/etc/munio-app").ok();
        let root_b = HostManagedRoot::parse("/etc/munio-app/sub").ok();
        let root_win = HostManagedRoot::parse(r"C:\ProgramData\Munio").ok();
        assert!(root_a.is_some() && root_b.is_some() && root_win.is_some());
        let (Some(root_a), Some(root_b), Some(root_win)) = (root_a, root_b, root_win) else {
            return;
        };

        let policy = FileTargetPolicy::new(vec![root_a, root_b, root_win]);
        let path = HostFilePath::parse("/etc/munio-app/sub/conf.d/app.toml").ok();
        assert!(path.is_some());
        let Some(path) = path else { return };

        let resolved = resolve_managed_linux_path(&path, &policy, false);
        assert!(resolved.is_ok());
        if let Ok(res) = resolved {
            assert_eq!(res.managed_root(), "/etc/munio-app/sub");
            assert_eq!(res.relative_components(), &["conf.d", "app.toml"]);
            assert_eq!(res.full_path(), "/etc/munio-app/sub/conf.d/app.toml");
            assert_eq!(res.relative_posix_path(), "conf.d/app.toml");
        }
    }

    #[test]
    fn resolve_managed_linux_path_honors_read_only_roots_only_when_allowed() {
        let mut_root = HostManagedRoot::parse("/etc/munio-mut").ok();
        let read_root = HostManagedRoot::parse("/etc/munio-mut/readonly").ok();
        let read_only_other = HostManagedRoot::parse("/var/opt/munio-ro").ok();
        assert!(mut_root.is_some() && read_root.is_some() && read_only_other.is_some());
        let (Some(mut_root), Some(read_root), Some(read_only_other)) =
            (mut_root, read_root, read_only_other)
        else {
            return;
        };

        let policy = FileTargetPolicy::new(vec![mut_root])
            .with_managed_read_roots(vec![read_root, read_only_other]);

        let ro_path = HostFilePath::parse("/var/opt/munio-ro/status.json").ok();
        let nested_ro = HostFilePath::parse("/etc/munio-mut/readonly/data.json").ok();
        assert!(ro_path.is_some() && nested_ro.is_some());
        let (Some(ro_path), Some(nested_ro)) = (ro_path, nested_ro) else {
            return;
        };

        assert!(matches!(
            resolve_managed_linux_path(&ro_path, &policy, false),
            Err(LinuxHostError::PathConfinement(_))
        ));
        let ok_ro = resolve_managed_linux_path(&ro_path, &policy, true);
        assert!(ok_ro.is_ok());
        if let Ok(res) = ok_ro {
            assert_eq!(res.managed_root(), "/var/opt/munio-ro");
            assert_eq!(res.relative_components(), &["status.json"]);
        }

        // Deepest root wins when both mutation and read roots match (read_root is deeper).
        let ok_nested = resolve_managed_linux_path(&nested_ro, &policy, true);
        assert!(ok_nested.is_ok());
        if let Ok(res) = ok_nested {
            assert_eq!(res.managed_root(), "/etc/munio-mut/readonly");
            assert_eq!(res.relative_components(), &["data.json"]);
        }

        // When mutation root is deeper than read root, mutation root wins.
        let shallow_ro = HostManagedRoot::parse("/etc/munio-app").ok();
        let deep_mut = HostManagedRoot::parse("/etc/munio-app/deep").ok();
        let deep_file = HostFilePath::parse("/etc/munio-app/deep/cfg.toml").ok();
        if let (Some(shallow_ro), Some(deep_mut), Some(deep_file)) =
            (shallow_ro, deep_mut, deep_file)
        {
            let policy2 =
                FileTargetPolicy::new(vec![deep_mut]).with_managed_read_roots(vec![shallow_ro]);
            let res2 = resolve_managed_linux_path(&deep_file, &policy2, true);
            assert!(res2.is_ok());
            if let Ok(r) = res2 {
                assert_eq!(r.managed_root(), "/etc/munio-app/deep");
            }
        }
    }

    #[test]
    fn resolve_managed_linux_path_rejects_windows_protected_and_unconfined_paths() {
        let root = HostManagedRoot::parse("/etc/munio-app").ok();
        assert!(root.is_some());
        let Some(root) = root else { return };
        let policy = FileTargetPolicy::new(vec![root]);

        if let Ok(win_path) = HostFilePath::parse(r"C:\ProgramData\Munio\app.toml") {
            assert!(matches!(
                resolve_managed_linux_path(&win_path, &policy, true),
                Err(LinuxHostError::PathConfinement(_))
            ));
        }
        if let Ok(protected) = HostFilePath::parse("/etc/shadow") {
            assert!(matches!(
                resolve_managed_linux_path(&protected, &policy, true),
                Err(LinuxHostError::PathConfinement(_))
            ));
        }
        if let Ok(outside) = HostFilePath::parse("/etc/munio-other/app.toml") {
            assert!(matches!(
                resolve_managed_linux_path(&outside, &policy, true),
                Err(LinuxHostError::PathConfinement(_))
            ));
        }
        // Equal to root itself is not a strict descendant.
        if let Ok(same_as_root) = HostFilePath::parse("/etc/munio-app") {
            assert!(matches!(
                resolve_managed_linux_path(&same_as_root, &policy, true),
                Err(LinuxHostError::PathConfinement(_))
            ));
        }
    }

    #[test]
    fn split_relative_components_rejects_traversal_depth_and_malformed_inputs() {
        assert!(split_validated_relative_components("").is_err());
        assert!(split_validated_relative_components("/abs").is_err());
        assert!(split_validated_relative_components("trailing/").is_err());
        assert!(split_validated_relative_components("a//b").is_err());
        assert!(split_validated_relative_components("a/./b").is_err());
        assert!(split_validated_relative_components("a/../b").is_err());
        assert!(split_validated_relative_components("a\\b").is_err());
        assert!(split_validated_relative_components("a/\x01b").is_err());
        assert!(split_validated_relative_components("a/café").is_err());
        assert_eq!(
            split_validated_relative_components("ab/.a/a."),
            Ok(vec!["ab".to_owned(), ".a".to_owned(), "a.".to_owned()])
        );

        let exact_depth = vec!["a"; MAX_LINUX_RELATIVE_COMPONENTS].join("/");
        let ok = split_validated_relative_components(&exact_depth);
        assert!(ok.is_ok());
        assert_eq!(ok.map(|v| v.len()), Ok(MAX_LINUX_RELATIVE_COMPONENTS));

        let too_deep = vec!["a"; MAX_LINUX_RELATIVE_COMPONENTS + 1].join("/");
        assert!(split_validated_relative_components(&too_deep).is_err());
    }

    #[test]
    fn sysctl_key_mapping_accepts_valid_and_rejects_invalid_or_protected_keys() {
        let ok = sysctl_key_to_proc_sys_components("net.ipv4.conf.all.rp_filter");
        assert_eq!(
            ok,
            Ok(vec![
                "net".to_owned(),
                "ipv4".to_owned(),
                "conf".to_owned(),
                "all".to_owned(),
                "rp_filter".to_owned()
            ])
        );
        assert_eq!(
            sysctl_key_to_proc_sys_components("vm.swappiness"),
            Ok(vec!["vm".to_owned(), "swappiness".to_owned()])
        );
        // Slash-separated sysctl syntax preserves literal dots in intermediate VLAN interface segments.
        assert_eq!(
            sysctl_key_to_proc_sys_components("net/ipv4/conf/eth0.100/rp_filter"),
            Ok(vec![
                "net".to_owned(),
                "ipv4".to_owned(),
                "conf".to_owned(),
                "eth0.100".to_owned(),
                "rp_filter".to_owned()
            ])
        );
        assert_eq!(
            sysctl_key_to_proc_sys_components("net/ipv4/conf/bond0.20.30/rp_filter"),
            Ok(vec![
                "net".to_owned(),
                "ipv4".to_owned(),
                "conf".to_owned(),
                "bond0.20.30".to_owned(),
                "rp_filter".to_owned()
            ])
        );
        assert_eq!(
            sysctl_key_to_proc_sys_components("net/ipv4/conf/br-eth_0.100/rp_filter"),
            Ok(vec![
                "net".to_owned(),
                "ipv4".to_owned(),
                "conf".to_owned(),
                "br-eth_0.100".to_owned(),
                "rp_filter".to_owned()
            ])
        );

        assert!(sysctl_key_to_proc_sys_components("").is_err());
        assert!(sysctl_key_to_proc_sys_components("single").is_err());
        assert!(sysctl_key_to_proc_sys_components(".leading.dot").is_err());
        assert!(sysctl_key_to_proc_sys_components("trailing.dot.").is_err());
        assert!(sysctl_key_to_proc_sys_components("net..ipv4").is_err());
        assert!(sysctl_key_to_proc_sys_components("net.-bad").is_err());
        assert!(sysctl_key_to_proc_sys_components("net.ipv4/bad").is_err());
        assert!(sysctl_key_to_proc_sys_components("net/ipv4/rp.filter").is_err());
        assert!(sysctl_key_to_proc_sys_components("/net/ipv4").is_err());
        assert!(sysctl_key_to_proc_sys_components("net/ipv4/").is_err());
        assert!(sysctl_key_to_proc_sys_components("net//ipv4").is_err());
        assert!(sysctl_key_to_proc_sys_components("net/./ipv4").is_err());
        assert!(sysctl_key_to_proc_sys_components("net/../ipv4").is_err());
        assert!(sysctl_key_to_proc_sys_components("net/.eth0/rp_filter").is_err());
        assert!(sysctl_key_to_proc_sys_components("net/eth0./rp_filter").is_err());
        assert!(sysctl_key_to_proc_sys_components("net/eth0..100/rp_filter").is_err());
        assert!(sysctl_key_to_proc_sys_components("net/-eth0/rp_filter").is_err());
        assert!(sysctl_key_to_proc_sys_components("net/eth0\\1/rp_filter").is_err());
        assert!(sysctl_key_to_proc_sys_components("kernel.core_pattern").is_err());
        assert!(sysctl_key_to_proc_sys_components("kernel/core_pattern").is_err());

        let exact_max_segments = vec!["a"; MAX_SYSCTL_KEY_SEGMENTS].join(".");
        assert_eq!(
            sysctl_key_to_proc_sys_components(&exact_max_segments).map(|v| v.len()),
            Ok(MAX_SYSCTL_KEY_SEGMENTS)
        );
        let too_many_segments = vec!["a"; MAX_SYSCTL_KEY_SEGMENTS + 1].join(".");
        assert!(sysctl_key_to_proc_sys_components(&too_many_segments).is_err());

        let exact_len = format!("net.{}", "a".repeat(MAX_POLICY_SETTING_KEY_LEN - 4));
        assert_eq!(exact_len.len(), MAX_POLICY_SETTING_KEY_LEN);
        assert!(sysctl_key_to_proc_sys_components(&exact_len).is_ok());

        let oversized = format!("net.{}", "a".repeat(MAX_POLICY_SETTING_KEY_LEN));
        assert!(sysctl_key_to_proc_sys_components(&oversized).is_err());
    }

    #[test]
    fn file_mode_and_posix_identifier_validation_enforce_bounds() {
        assert_eq!(
            validate_linux_file_mode_bits(0o644, false, false),
            Ok(0o644)
        );
        assert_eq!(
            validate_linux_file_mode_bits(0o600, false, false),
            Ok(0o600)
        );
        assert!(validate_linux_file_mode_bits(0o4755, true, true).is_err());
        assert!(validate_linux_file_mode_bits(0o2755, true, true).is_err());
        assert!(validate_linux_file_mode_bits(0o1755, true, true).is_err());
        assert!(validate_linux_file_mode_bits(0o10000, true, true).is_err());
        assert!(validate_linux_file_mode_bits(0o664, false, false).is_err());
        assert_eq!(validate_linux_file_mode_bits(0o664, true, false), Ok(0o664));
        assert_eq!(validate_linux_file_mode_bits(0o664, false, true), Ok(0o664));
        assert!(validate_linux_file_mode_bits(0o666, true, false).is_err());
        assert_eq!(validate_linux_file_mode_bits(0o666, false, true), Ok(0o666));

        assert_eq!(validate_linux_posix_identifier("munio-svc"), Ok(()));
        assert_eq!(validate_linux_posix_identifier("1000"), Ok(()));
        assert_eq!(validate_linux_posix_identifier("svc_app.1"), Ok(()));
        assert!(validate_linux_posix_identifier("").is_err());
        assert!(validate_linux_posix_identifier("-root").is_err());
        assert!(validate_linux_posix_identifier("root:wheel").is_err());
        assert!(validate_linux_posix_identifier("a/b").is_err());
        let exact_owner = "a".repeat(MAX_OWNER_GROUP_LEN);
        assert_eq!(validate_linux_posix_identifier(&exact_owner), Ok(()));
        let too_long = "a".repeat(MAX_OWNER_GROUP_LEN + 1);
        assert!(validate_linux_posix_identifier(&too_long).is_err());
    }

    #[test]
    fn root_tie_break_is_deterministic_independent_of_order() {
        let root_a = HostManagedRoot::parse("/etc/munio-app").ok();
        let root_a_dup = HostManagedRoot::parse("/etc/munio-app").ok();
        let path = HostFilePath::parse("/etc/munio-app/file.toml").ok();
        if let (Some(root_a), Some(root_a_dup), Some(path)) = (root_a, root_a_dup, path) {
            let policy =
                FileTargetPolicy::new(vec![root_a]).with_managed_read_roots(vec![root_a_dup]);
            let res = resolve_managed_linux_path(&path, &policy, true);
            assert!(res.is_ok());
            if let Ok(r) = res {
                assert_eq!(r.managed_root(), "/etc/munio-app");
            }
        }
    }
}
