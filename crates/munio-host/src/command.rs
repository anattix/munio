//! Closed-schema, shell-free typed host command parsing and validation.
//!
//! Every [`TypedHostAction`] arriving over the local privileged IPC channel is parsed into a
//! strongly typed [`TypedHostCommand`] before independent work-item re-verification and before
//! any OS backend invocation. Unknown parameter keys, arbitrary shell strings, path traversals,
//! UNC network paths, protected system paths, out-of-policy file mutation targets, unpinned
//! mutating artifacts, CLI flag-injection prefixes, setuid/setgid/sticky modes, and unauthorized
//! world-writable file modes are rejected fail-closed.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use munio_contracts::digest::Sha512Digest;
use munio_contracts::ids::is_canonical_identifier;
use munio_contracts::mcj1::JsonValue;
use munio_execution::host_ipc::TypedHostAction;

use crate::error::HostError;

/// Maximum number of explicit fact keys admitted in `InspectFacts`.
pub const MAX_FACT_INCLUDE_KEYS: usize = 32;

/// Maximum byte length of a package name or version token.
pub const MAX_PACKAGE_TOKEN_LEN: usize = 128;

/// Maximum byte length of a service unit name.
pub const MAX_SERVICE_NAME_LEN: usize = 128;

/// Maximum byte length of a validated absolute host file path.
pub const MAX_HOST_FILE_PATH_LEN: usize = 512;

/// Maximum number of configured root directories in a [`FileTargetPolicy`] allowlist.
pub const MAX_FILE_TARGET_POLICY_ROOTS: usize = 64;

/// Maximum number of configured owner or group identifiers in a [`FileTargetPolicy`] allowlist.
pub const MAX_FILE_TARGET_POLICY_IDENTITIES: usize = 64;

/// Maximum number of configured policy-key prefixes in a [`PolicySettingPolicy`] allowlist.
pub const MAX_POLICY_SETTING_POLICY_PREFIXES: usize = 64;

/// Maximum number of configured service names in a [`ServiceTargetPolicy`] allowlist.
pub const MAX_SERVICE_TARGET_POLICY_ENTRIES: usize = 128;

/// Maximum number of configured package names in a [`PackageTargetPolicy`] allowlist.
pub const MAX_PACKAGE_TARGET_POLICY_ENTRIES: usize = 128;

/// Maximum byte length of a managed file owner or group identifier.
pub const MAX_OWNER_GROUP_LEN: usize = 64;

/// Maximum byte length of a policy setting key.
pub const MAX_POLICY_SETTING_KEY_LEN: usize = 256;

/// Maximum JSON nesting depth for a policy setting `desired_value`.
pub const MAX_POLICY_VALUE_DEPTH: usize = 8;

/// Maximum total JSON nodes admitted inside a policy setting `desired_value`.
pub const MAX_POLICY_VALUE_NODES: usize = 64;

/// Maximum byte length of any single string inside a policy setting `desired_value`.
pub const MAX_POLICY_STRING_LEN: usize = 512;

/// Maximum scheduled reboot delay in seconds (`1` hour).
pub const MAX_REBOOT_DELAY_SECS: u64 = 3_600;

/// Maximum byte length of a non-path postcondition `subject_id`.
pub const MAX_POSTCONDITION_SUBJECT_LEN: usize = 256;

/// Maximum byte length of a postcondition `expected_value`.
pub const MAX_POSTCONDITION_VALUE_LEN: usize = 256;

/// Closed enumeration of read-only host fact scopes for [`TypedHostAction::InspectFacts`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FactScope {
    /// Core host summary (hostname, architecture, boot generation).
    SystemSummary,
    /// Hardware inventory (CPU, memory, storage, TPM/firmware summary).
    Hardware,
    /// Operating system release, kernel version, and patch level.
    OperatingSystem,
    /// Installed OS packages inventory.
    InstalledPackages,
    /// Configured OS services and active runtime states.
    Services,
    /// Local network interface configuration summary.
    NetworkInterfaces,
    /// Host security posture summary (firewall, disk encryption, MAC/LSM state).
    SecurityPosture,
    /// All supported read-only host fact scopes.
    All,
}

impl FactScope {
    /// Canonical lowercase wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SystemSummary => "system-summary",
            Self::Hardware => "hardware",
            Self::OperatingSystem => "operating-system",
            Self::InstalledPackages => "installed-packages",
            Self::Services => "services",
            Self::NetworkInterfaces => "network-interfaces",
            Self::SecurityPosture => "security-posture",
            Self::All => "all",
        }
    }

    /// Parse canonical lowercase wire string.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "system-summary" => Some(Self::SystemSummary),
            "hardware" => Some(Self::Hardware),
            "operating-system" => Some(Self::OperatingSystem),
            "installed-packages" => Some(Self::InstalledPackages),
            "services" => Some(Self::Services),
            "network-interfaces" => Some(Self::NetworkInterfaces),
            "security-posture" => Some(Self::SecurityPosture),
            "all" => Some(Self::All),
            _ => None,
        }
    }
}

/// Validated parameters for [`TypedHostAction::InspectFacts`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InspectFactsCommand {
    /// Read-only fact family to collect.
    pub scope: FactScope,
    /// Optional deduplicated list of specific canonical fact keys to include.
    pub include_keys: Vec<String>,
}

/// Closed enumeration of mutating declarative package operations.
///
/// Read-only installed-package verification uses [`TypedHostAction::VerifyPostcondition`] with
/// [`PostconditionCheckKind::PackageVersion`] so all [`TypedHostAction::ManagePackage`] requests
/// are strictly mutating and align 1-to-1 with `ActionKind::Converge` and mutation replay keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PackageOperation {
    /// Install a pinned package artifact.
    Install,
    /// Upgrade a package to a pinned artifact.
    Upgrade,
    /// Remove an installed package.
    Remove,
}

impl PackageOperation {
    /// Canonical lowercase wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Install => "install",
            Self::Upgrade => "upgrade",
            Self::Remove => "remove",
        }
    }

    /// Parse canonical lowercase wire string.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "install" => Some(Self::Install),
            "upgrade" => Some(Self::Upgrade),
            "remove" => Some(Self::Remove),
            _ => None,
        }
    }
}

/// Closed enumeration of supported host package manager backends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PackageManagerKind {
    /// Platform default native package manager.
    Default,
    /// Debian/Ubuntu APT.
    Apt,
    /// Fedora/RHEL DNF.
    Dnf,
    /// Direct RPM database/package transaction.
    Rpm,
    /// Alpine APK.
    Apk,
    /// Windows Package Manager (`winget`).
    Winget,
    /// Windows Installer (`msi`).
    Msi,
    /// macOS Installer (`pkg`).
    Pkg,
    /// macOS Homebrew.
    Homebrew,
}

impl PackageManagerKind {
    /// Canonical lowercase wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Apt => "apt",
            Self::Dnf => "dnf",
            Self::Rpm => "rpm",
            Self::Apk => "apk",
            Self::Winget => "winget",
            Self::Msi => "msi",
            Self::Pkg => "pkg",
            Self::Homebrew => "homebrew",
        }
    }

    /// Parse canonical lowercase wire string.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "default" => Some(Self::Default),
            "apt" => Some(Self::Apt),
            "dnf" => Some(Self::Dnf),
            "rpm" => Some(Self::Rpm),
            "apk" => Some(Self::Apk),
            "winget" => Some(Self::Winget),
            "msi" => Some(Self::Msi),
            "pkg" => Some(Self::Pkg),
            "homebrew" => Some(Self::Homebrew),
            _ => None,
        }
    }

    /// Return `true` only for Windows package-manager backends with documented ASCII
    /// case-insensitive package identifier semantics (`winget`, `msi`).
    ///
    /// All POSIX/Linux/macOS package managers and [`Self::Default`] use byte-exact identity
    /// matching and deduplication.
    #[must_use]
    pub const fn uses_case_insensitive_identity(self) -> bool {
        matches!(self, Self::Winget | Self::Msi)
    }
}

/// Validated parameters for [`TypedHostAction::ManagePackage`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagePackageCommand {
    /// Validated package name (non-empty, safe ASCII, no leading hyphen).
    pub package_name: String,
    /// Validated package version string (non-empty, safe ASCII, no leading hyphen).
    pub version: String,
    /// Declarative package operation.
    pub operation: PackageOperation,
    /// Pinned SHA-512 artifact digest (mandatory for `Install` and `Upgrade`, forbidden for `Remove`).
    pub artifact_sha512: Option<Sha512Digest>,
    /// Target package manager backend.
    pub manager: PackageManagerKind,
}

/// Closed enumeration of declarative OS service states.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ServiceDesiredState {
    /// Ensure the service is running.
    Started,
    /// Ensure the service is stopped.
    Stopped,
    /// Restart the service.
    Restarted,
    /// Reload the service configuration in place.
    Reloaded,
    /// Enable the service for automatic boot startup.
    Enabled,
    /// Disable automatic boot startup.
    Disabled,
}

impl ServiceDesiredState {
    /// Canonical lowercase wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Started => "started",
            Self::Stopped => "stopped",
            Self::Restarted => "restarted",
            Self::Reloaded => "reloaded",
            Self::Enabled => "enabled",
            Self::Disabled => "disabled",
        }
    }

    /// Parse canonical lowercase wire string.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "started" => Some(Self::Started),
            "stopped" => Some(Self::Stopped),
            "restarted" => Some(Self::Restarted),
            "reloaded" => Some(Self::Reloaded),
            "enabled" => Some(Self::Enabled),
            "disabled" => Some(Self::Disabled),
            _ => None,
        }
    }
}

/// Closed enumeration of supported OS service manager backends.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ServiceManagerKind {
    /// Platform default service manager (byte-exact identity matching).
    #[default]
    Default,
    /// Linux `systemd` service manager (byte-exact unit identity).
    Systemd,
    /// macOS `launchd` service manager (byte-exact label identity).
    Launchd,
    /// Windows Service Control Manager (documented ASCII case-insensitive service names).
    WindowsScm,
    /// Alpine/Gentoo OpenRC service manager (byte-exact service identity).
    OpenRc,
}

impl ServiceManagerKind {
    /// Canonical lowercase wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Systemd => "systemd",
            Self::Launchd => "launchd",
            Self::WindowsScm => "windows-scm",
            Self::OpenRc => "openrc",
        }
    }

    /// Parse canonical lowercase wire string.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "default" => Some(Self::Default),
            "systemd" => Some(Self::Systemd),
            "launchd" => Some(Self::Launchd),
            "windows-scm" => Some(Self::WindowsScm),
            "openrc" => Some(Self::OpenRc),
            _ => None,
        }
    }

    /// Return `true` only for service manager backends with documented ASCII case-insensitive
    /// service identity semantics ([`Self::WindowsScm`]).
    #[must_use]
    pub const fn uses_case_insensitive_identity(self) -> bool {
        matches!(self, Self::WindowsScm)
    }
}

/// Validated parameters for [`TypedHostAction::ManageService`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManageServiceCommand {
    /// Validated OS service name (no leading hyphen, path separators, or shell metacharacters).
    pub service_name: String,
    /// Target service state.
    pub desired_state: ServiceDesiredState,
    /// Target service manager backend (defaults to [`ServiceManagerKind::Default`]).
    pub manager: ServiceManagerKind,
}

/// Path syntax classification for a validated [`HostFilePath`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HostPathKind {
    /// POSIX absolute path beginning with `/` (for example `/etc/munio/config.toml`).
    PosixAbsolute,
    /// Windows drive-absolute path beginning with `<Drive>:\` (for example `C:\ProgramData\Munio\config.toml`).
    WindowsDriveAbsolute,
}

/// Syntactically validated, normalized, traversal-free absolute local host file path.
///
/// Rejects relative paths, UNC/network paths (`\\server\share` or `//server/share`), mixed
/// separators, empty segments, `.` or `..` traversal segments, root-only paths, trailing
/// separators, ASCII control characters, Windows reserved device names, Windows trailing
/// spaces/dots, and Windows 8.3 short-name alias tokens (`~`).
///
/// # Confinement Boundary
///
/// `HostFilePath` performs **syntactic validation only** and does not inspect the live host
/// filesystem. To enforce directory allowlists and protected system-path exclusions, combine this
/// type with [`FileTargetPolicy`]. Concrete OS execution backends MUST additionally enforce
/// live filesystem confinement at open time:
/// - **POSIX:** walk components relative to an opened root directory descriptor using
///   `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` (or component-wise `openat` with
///   `O_NOFOLLOW | O_CLOEXEC`), verify `fstat` indicates a regular file (`S_ISREG`, refusing
///   FIFOs, sockets, device nodes, and directories) with link count `st_nlink == 1` before reading,
///   hashing, or mutating existing files, perform updates via temporary file creation plus atomic
///   directory-relative rename inside the opened root (`renameat`/`renameat2`), verify that the
///   managed root and ancestor directories are not writable by unprivileged principals so
///   link-count checks cannot be raced, and honor
///   [`crate::server::HostStepExecutionContext`] deadlines on every syscall.
/// - **Windows:** open handles with `FILE_FLAG_OPEN_REPARSE_POINT`, reject reparse points,
///   junctions, symlinks, and non-regular files (directories/devices/named pipes), verify the
///   canonical resolved path returned by `GetFinalPathNameByHandleW` against both the approved
///   managed root and protected system-path exclusions, verify `GetFileInformationByHandle` /
///   `FileStandardInfo` reports `NumberOfLinks == 1` before reading, hashing, or mutating existing
///   files, perform replacements via temporary file creation plus handle-based atomic rename
///   (`SetFileInformationByHandle` / `FileRenameInfoEx`) inside the opened root, and enforce
///   ACLs preventing unprivileged modification of the managed root and ancestor directories.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HostFilePath {
    raw: String,
    kind: HostPathKind,
}

impl HostFilePath {
    /// Parse and syntactically validate an absolute local host file path.
    ///
    /// # Errors
    ///
    /// Returns [`HostError::InvalidCommandParams`] if any syntactic or normalization invariant
    /// is violated.
    pub fn parse(raw: &str) -> Result<Self, HostError> {
        let kind = validate_host_file_path_str(raw).map_err(HostError::InvalidCommandParams)?;
        Ok(Self {
            raw: raw.to_owned(),
            kind,
        })
    }

    /// Underlying validated path string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// Classified platform path syntax.
    #[must_use]
    pub const fn kind(&self) -> HostPathKind {
        self.kind
    }

    /// Return `true` if this path targets a protected OS kernel, device, boot, system binary/lib,
    /// persistence/system-configuration, or credential-store path (`/proc`, `/sys`, `/dev`,
    /// `/boot`, `/System`, `/bin`, `/sbin`, `/lib`, `/lib32`, `/lib64`, `/usr/bin`, `/usr/sbin`,
    /// `/usr/lib`, `/usr/lib32`, `/usr/lib64`, `/usr/libexec`, `/usr/share/{polkit-1,dbus-1}`,
    /// `/usr/local/share/{polkit-1,dbus-1}`, sensitive `/etc/*` and `/private/etc/*` subtrees
    /// such as `shadow*`, `gshadow*`, `master.passwd`, `sudoers*`, `sudo.conf`, `doas.conf`,
    /// `doas.d`, `pam.*`, `ssh`, `cron.*`, `systemd`, `logrotate.*`, `update-motd.d`,
    /// `NetworkManager`, `xdg`, `X11`, `kernel`, `initramfs-tools`, `dracut.conf*`, `default`,
    /// `bash_completion.d`, `docker`, `containers`, `containerd`, `kubernetes`, `cni`, `crio`,
    /// `exports`, `fail2ban`, `/var/lib/{...,docker,containerd,kubelet}`,
    /// `/run/{systemd,dbus,docker.sock,containerd}`,
    /// `/var/run/{systemd,dbus,docker.sock,containerd}`, POSIX user-home shell startup /
    /// autostart / macOS user `Library` persistence and keychain paths under `/home/<user>` and
    /// `/Users/<user>` on POSIX; `<Drive>:\Windows`, `<Drive>:\System Volume Information`,
    /// `<Drive>:\$Recycle.Bin`, `<Drive>:\Recovery`, `<Drive>:\Boot`, and
    /// `<Drive>:\ProgramData\{Microsoft,ssh,Package Cache,chocolatey}` on Windows).
    #[must_use]
    pub fn is_protected_system_path(&self) -> bool {
        is_protected_system_path_str(&self.raw, self.kind)
    }

    /// Return `true` if this path is a strict descendant of `root` on exact segment boundaries
    /// (case-sensitive on POSIX, ASCII case-insensitive on Windows). Equal paths return `false`
    /// so managed file operations cannot replace or remove the configured root directory itself.
    #[must_use]
    pub fn is_strict_descendant_of(&self, root: &HostManagedRoot) -> bool {
        if self.kind != root.kind() {
            return false;
        }
        let path_bytes = self.raw.as_bytes();
        let root_bytes = root.as_str().as_bytes();
        if path_bytes.len() <= root_bytes.len() {
            return false;
        }
        let sep = match self.kind {
            HostPathKind::PosixAbsolute => b'/',
            HostPathKind::WindowsDriveAbsolute => b'\\',
        };
        if path_bytes[root_bytes.len()] != sep {
            return false;
        }
        match self.kind {
            HostPathKind::PosixAbsolute => &path_bytes[..root_bytes.len()] == root_bytes,
            HostPathKind::WindowsDriveAbsolute => {
                path_bytes[..root_bytes.len()].eq_ignore_ascii_case(root_bytes)
            }
        }
    }

    /// Return `true` if this path equals `root` or is a strict descendant of `root`.
    #[must_use]
    pub fn is_same_or_descendant_of(&self, root: &HostManagedRoot) -> bool {
        if self.kind != root.kind() {
            return false;
        }
        let same = match self.kind {
            HostPathKind::PosixAbsolute => self.raw == root.as_str(),
            HostPathKind::WindowsDriveAbsolute => self.raw.eq_ignore_ascii_case(root.as_str()),
        };
        same || self.is_strict_descendant_of(root)
    }
}

impl fmt::Display for HostFilePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.raw)
    }
}

/// Validated non-root, non-protected absolute local directory prefix admitted in a
/// [`FileTargetPolicy`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HostManagedRoot(HostFilePath);

impl HostManagedRoot {
    /// Parse and validate a managed root directory prefix.
    ///
    /// Acts as a static configuration backstop rejecting root-only paths (`/` or `<Drive>:\`),
    /// relative/UNC/traversal/reserved-device paths, broad top-level OS directories (`/etc`,
    /// `/usr`, `/var`, `/opt`, `/home`, `/tmp`, `/run`, `/srv`, `/mnt`, `/media`, `/private`,
    /// `/Library`, `/Users`, `/Volumes`, `/private/{etc,var,tmp}`,
    /// `/var/{lib,log,tmp,run,cache,spool}`, `/private/var/{lib,log,tmp,run,cache,spool}`,
    /// `/usr/{local,share}`, `/usr/local/{etc,var,share}`, `/Library/Application Support`,
    /// `<Drive>:\ProgramData`, `<Drive>:\Users`, `<Drive>:\PerfLogs`), and a documented set of
    /// protected OS executable, persistence, credential, trust-store, and system-configuration
    /// subtrees and platform aliases (including `/proc`, `/sys`, `/dev`, `/boot`, `/System`,
    /// `/Applications`, `/root`, `/bin`, `/sbin`, `/lib*`, `/usr/{bin,sbin,lib*,libexec,include}`,
    /// `/usr/local/{bin,sbin,lib*,libexec,include}`, `/usr/share/{polkit-1,dbus-1}`,
    /// `/usr/local/share/{polkit-1,dbus-1}`, sensitive `/etc/*` and `/private/etc/*` subtrees
    /// such as `ssh`, `cron.*`, `systemd`, `init.d`, `ld.so.*`, `sudoers*`, `sudo.conf`,
    /// `doas.conf`, `doas.d`, `pam.*`, `shadow*`, `ssl`, `pki`, `logrotate.*`, `update-motd.d`,
    /// `NetworkManager`, `xdg`, `X11`, `kernel`, `initramfs-tools`, `dracut.conf*`, `default`,
    /// `bash_completion.d`, `docker`, `containers`, `containerd`, `kubernetes`, `cni`, `crio`,
    /// `exports`, `fail2ban`, POSIX user-home shell rc/profile files,
    /// `.config/{autostart,systemd,environment.d,fish}`, and
    /// `Library/{LaunchAgents,LaunchDaemons,Keychains,StartupItems}` under `/home/<user>` and
    /// `/Users/<user>`, `/var/spool/{cron,at,anacron,cups}`, `/var/db`, `/var/root`,
    /// `/var/lib/{...,docker,containerd,kubelet}`, `/run/{systemd,dbus,docker.sock,containerd}`,
    /// `/var/run/{systemd,dbus,docker.sock,containerd}`, `/private/var/{db,root,spool/...,lib/...,run/...}`,
    /// `/Library/{LaunchDaemons,LaunchAgents,Security,...}`, `<Drive>:\Windows`,
    /// `<Drive>:\Program Files`, `<Drive>:\Program Files (x86)`,
    /// `<Drive>:\Documents and Settings`,
    /// `<Drive>:\ProgramData\{Microsoft,ssh,Package Cache,chocolatey}`,
    /// `<Drive>:\Users\{Administrator,Default,Default User,All Users,Public}`,
    /// `<Drive>:\Users\*\AppData`, and any `.ssh` or `.gnupg` path segment).
    ///
    /// Static path exclusion is a defense-in-depth configuration backstop rather than an
    /// exhaustive catalog of every distribution-specific or custom-mounted sensitive path.
    /// Operators MUST configure least-privilege application-owned roots whose permissions and
    /// ancestor directories prevent unprivileged modification, and concrete OS execution backends
    /// MUST additionally enforce kernel/filesystem confinement (symlink/reparse-point resolution,
    /// `O_NOFOLLOW`/`openat2(RESOLVE_BENEATH)`, handle-based hard-link checks `st_nlink == 1` /
    /// `NumberOfLinks == 1`, and atomic temporary-file + directory-relative rename replacement)
    /// when accessing targets.
    ///
    /// # Errors
    ///
    /// Returns [`HostError::InvalidServerConfig`] if the path fails validation, targets a
    /// protected system path, or names a broad OS system directory without a scoped subdirectory.
    pub fn parse(raw: &str) -> Result<Self, HostError> {
        let kind = validate_host_file_path_str(raw).map_err(HostError::InvalidServerConfig)?;
        if is_protected_system_path_str(raw, kind) {
            return Err(HostError::InvalidServerConfig(
                "managed file root must not target a protected system path",
            ));
        }
        if is_overly_broad_system_root_str(raw, kind) {
            return Err(HostError::InvalidServerConfig(
                "managed file root must target a scoped subdirectory rather than a broad OS system directory",
            ));
        }
        Ok(Self(HostFilePath {
            raw: raw.to_owned(),
            kind,
        }))
    }

    /// Underlying validated root path string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    /// Classified platform path syntax.
    #[must_use]
    pub const fn kind(&self) -> HostPathKind {
        self.0.kind()
    }

    /// Borrow the underlying [`HostFilePath`].
    #[must_use]
    pub const fn as_path(&self) -> &HostFilePath {
        &self.0
    }
}

impl fmt::Display for HostManagedRoot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Server-configured managed file target allowlist, ownership allowlists, and writable-mode
/// exception policy.
///
/// Defaults to fail-closed:
/// - an empty [`Self::managed_mutation_roots`] rejects every [`TypedHostAction::ManageFile`]
///   request (`EnsurePresent` and `EnsureAbsent`);
/// - when both [`Self::managed_mutation_roots`] and [`Self::managed_read_roots`] are empty, every
///   `VerifyPostcondition(FileDigest)` request is rejected so a compromised worker cannot probe
///   arbitrary host files outside configured roots;
/// - an empty [`Self::world_writable_exception_roots`] rejects every world-writable file mode
///   (`bits & 0o002 != 0`);
/// - an empty [`Self::group_writable_exception_roots`] (and no matching world-writable exception
///   root) rejects every group-writable file mode (`bits & 0o020 != 0`); and
/// - empty [`Self::allowed_owners`] / [`Self::allowed_groups`] reject any `ManageFile` command
///   requesting `owner_id` / `group_id` ownership changes.
///
/// # Confinement Boundary
///
/// This policy enforces deterministic syntactic path-prefix allowlisting and protected-path
/// exclusions at the OS-neutral host-adapter boundary (including rejecting non-ASCII spellings
/// and Windows 8.3 short-name `~` aliases). Concrete OS execution backends MUST still enforce
/// handle-based live filesystem confinement relative to the approved root (`openat2`/`O_NOFOLLOW`,
/// regular-file `fstat` and `st_nlink == 1` hard-link checks, and atomic temp-file `renameat`/
/// `renameat2` on POSIX; `FILE_FLAG_OPEN_REPARSE_POINT`, `GetFinalPathNameByHandleW`,
/// `NumberOfLinks == 1` hard-link checks, and handle-based `FileRenameInfoEx` atomic replacement
/// on Windows) under managed roots and ancestor directories protected against unprivileged writes.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct FileTargetPolicy {
    /// Non-root managed directory prefixes under which mutating `ManageFile` operations
    /// (`EnsurePresent`, `EnsureAbsent`) and read-only `VerifyPostcondition(FileDigest)` checks
    /// are permitted on strict descendants.
    pub managed_mutation_roots: Vec<HostManagedRoot>,
    /// Additional non-root managed directory prefixes under which read-only
    /// `VerifyPostcondition(FileDigest)` checks are permitted on strict descendants without
    /// authorizing `ManageFile` mutations.
    pub managed_read_roots: Vec<HostManagedRoot>,
    /// Optional subset of [`Self::managed_mutation_roots`] (equal to or strict descendants of at
    /// least one managed mutation root) under which world-writable file modes (`bits & 0o002 != 0`)
    /// may be explicitly authorized for `EnsurePresent`.
    pub world_writable_exception_roots: Vec<HostManagedRoot>,
    /// Optional subset of [`Self::managed_mutation_roots`] (equal to or strict descendants of at
    /// least one managed mutation root) under which group-writable file modes (`bits & 0o020 != 0`)
    /// may be explicitly authorized for `EnsurePresent`.
    pub group_writable_exception_roots: Vec<HostManagedRoot>,
    /// Fail-closed allowlist of permitted `owner_id` values for `ManageFile::EnsurePresent`.
    /// Empty by default (forbidding all ownership changes).
    pub allowed_owners: Vec<String>,
    /// Fail-closed allowlist of permitted `group_id` values for `ManageFile::EnsurePresent`.
    /// Empty by default (forbidding all group changes).
    pub allowed_groups: Vec<String>,
}

impl FileTargetPolicy {
    /// Construct a policy permitting mutating `ManageFile` operations (and `FileDigest` reads)
    /// only under strict descendants of `managed_mutation_roots`, with zero read-only roots, zero
    /// writable-mode exceptions, and zero permitted owner/group reassignment targets.
    #[must_use]
    pub const fn new(managed_mutation_roots: Vec<HostManagedRoot>) -> Self {
        Self {
            managed_mutation_roots,
            managed_read_roots: Vec::new(),
            world_writable_exception_roots: Vec::new(),
            group_writable_exception_roots: Vec::new(),
            allowed_owners: Vec::new(),
            allowed_groups: Vec::new(),
        }
    }

    /// Attach additional read-only managed root prefixes permitted for
    /// `VerifyPostcondition(FileDigest)` checks without authorizing `ManageFile` mutations.
    #[must_use]
    pub fn with_managed_read_roots(mut self, managed_read_roots: Vec<HostManagedRoot>) -> Self {
        self.managed_read_roots = managed_read_roots;
        self
    }

    /// Attach managed sub-roots under which world-writable file modes (`bits & 0o002 != 0`) are
    /// explicitly authorized for `ManageFile::EnsurePresent`.
    #[must_use]
    pub fn with_world_writable_exception_roots(
        mut self,
        world_writable_exception_roots: Vec<HostManagedRoot>,
    ) -> Self {
        self.world_writable_exception_roots = world_writable_exception_roots;
        self
    }

    /// Attach managed sub-roots under which group-writable file modes (`bits & 0o020 != 0`) are
    /// explicitly authorized for `ManageFile::EnsurePresent`.
    #[must_use]
    pub fn with_group_writable_exception_roots(
        mut self,
        group_writable_exception_roots: Vec<HostManagedRoot>,
    ) -> Self {
        self.group_writable_exception_roots = group_writable_exception_roots;
        self
    }

    /// Attach the allowlist of `owner_id` identifiers permitted for `ManageFile::EnsurePresent`.
    #[must_use]
    pub fn with_allowed_owners(mut self, allowed_owners: Vec<String>) -> Self {
        self.allowed_owners = allowed_owners;
        self
    }

    /// Attach the allowlist of `group_id` identifiers permitted for `ManageFile::EnsurePresent`.
    #[must_use]
    pub fn with_allowed_groups(mut self, allowed_groups: Vec<String>) -> Self {
        self.allowed_groups = allowed_groups;
        self
    }

    /// Validate policy bounds, deduplication, identity syntax, and containment invariants at
    /// server startup.
    ///
    /// # Errors
    ///
    /// Returns [`HostError::InvalidServerConfig`] if any root list exceeds
    /// [`MAX_FILE_TARGET_POLICY_ROOTS`], any identity list exceeds
    /// [`MAX_FILE_TARGET_POLICY_IDENTITIES`], any list contains duplicates or malformed
    /// identifiers, or a writable-mode exception root falls outside
    /// [`Self::managed_mutation_roots`].
    pub fn validate(&self) -> Result<(), HostError> {
        if self.managed_mutation_roots.len() > MAX_FILE_TARGET_POLICY_ROOTS {
            return Err(HostError::InvalidServerConfig(
                "file_target_policy managed_mutation_roots exceeds maximum root count",
            ));
        }
        if self.managed_read_roots.len() > MAX_FILE_TARGET_POLICY_ROOTS {
            return Err(HostError::InvalidServerConfig(
                "file_target_policy managed_read_roots exceeds maximum root count",
            ));
        }
        if self.world_writable_exception_roots.len() > MAX_FILE_TARGET_POLICY_ROOTS {
            return Err(HostError::InvalidServerConfig(
                "file_target_policy world_writable_exception_roots exceeds maximum root count",
            ));
        }
        if self.group_writable_exception_roots.len() > MAX_FILE_TARGET_POLICY_ROOTS {
            return Err(HostError::InvalidServerConfig(
                "file_target_policy group_writable_exception_roots exceeds maximum root count",
            ));
        }
        if self.allowed_owners.len() > MAX_FILE_TARGET_POLICY_IDENTITIES {
            return Err(HostError::InvalidServerConfig(
                "file_target_policy allowed_owners exceeds maximum identity count",
            ));
        }
        if self.allowed_groups.len() > MAX_FILE_TARGET_POLICY_IDENTITIES {
            return Err(HostError::InvalidServerConfig(
                "file_target_policy allowed_groups exceeds maximum identity count",
            ));
        }
        let mut seen_managed = BTreeSet::new();
        for root in &self.managed_mutation_roots {
            if !seen_managed.insert(normalized_root_dedup_key(root)) {
                return Err(HostError::InvalidServerConfig(
                    "file_target_policy managed_mutation_roots contains duplicate roots",
                ));
            }
        }
        let mut seen_read = BTreeSet::new();
        for root in &self.managed_read_roots {
            if !seen_read.insert(normalized_root_dedup_key(root)) {
                return Err(HostError::InvalidServerConfig(
                    "file_target_policy managed_read_roots contains duplicate roots",
                ));
            }
        }
        let mut seen_world_exceptions = BTreeSet::new();
        for exc_root in &self.world_writable_exception_roots {
            if !seen_world_exceptions.insert(normalized_root_dedup_key(exc_root)) {
                return Err(HostError::InvalidServerConfig(
                    "file_target_policy world_writable_exception_roots contains duplicate roots",
                ));
            }
            let covered = self
                .managed_mutation_roots
                .iter()
                .any(|managed| exc_root.as_path().is_same_or_descendant_of(managed));
            if !covered {
                return Err(HostError::InvalidServerConfig(
                    "world_writable_exception_roots entries must fall within managed_mutation_roots",
                ));
            }
        }
        let mut seen_group_exceptions = BTreeSet::new();
        for exc_root in &self.group_writable_exception_roots {
            if !seen_group_exceptions.insert(normalized_root_dedup_key(exc_root)) {
                return Err(HostError::InvalidServerConfig(
                    "file_target_policy group_writable_exception_roots contains duplicate roots",
                ));
            }
            let covered = self
                .managed_mutation_roots
                .iter()
                .any(|managed| exc_root.as_path().is_same_or_descendant_of(managed));
            if !covered {
                return Err(HostError::InvalidServerConfig(
                    "group_writable_exception_roots entries must fall within managed_mutation_roots",
                ));
            }
        }
        let mut seen_owners = BTreeSet::new();
        for owner in &self.allowed_owners {
            if !is_safe_owner_or_group(owner) {
                return Err(HostError::InvalidServerConfig(
                    "file_target_policy allowed_owners contains an invalid owner identifier",
                ));
            }
            if !seen_owners.insert(owner.as_str()) {
                return Err(HostError::InvalidServerConfig(
                    "file_target_policy allowed_owners contains duplicate entries",
                ));
            }
        }
        let mut seen_groups = BTreeSet::new();
        for group in &self.allowed_groups {
            if !is_safe_owner_or_group(group) {
                return Err(HostError::InvalidServerConfig(
                    "file_target_policy allowed_groups contains an invalid group identifier",
                ));
            }
            if !seen_groups.insert(group.as_str()) {
                return Err(HostError::InvalidServerConfig(
                    "file_target_policy allowed_groups contains duplicate entries",
                ));
            }
        }
        Ok(())
    }

    /// Enforce protected-path exclusions, managed-root mutation allowlisting, world/group-writable
    /// mode restrictions, and owner/group allowlists against a parsed [`ManageFileCommand`].
    ///
    /// # Errors
    ///
    /// Returns [`HostError::InvalidCommandParams`] on any policy violation.
    pub fn validate_manage_file(&self, cmd: &ManageFileCommand) -> Result<(), HostError> {
        if cmd.path.is_protected_system_path() {
            return Err(HostError::InvalidCommandParams(
                "manage-file path targets a protected system location",
            ));
        }
        let allowed = self
            .managed_mutation_roots
            .iter()
            .any(|root| cmd.path.is_strict_descendant_of(root));
        if !allowed {
            return Err(HostError::InvalidCommandParams(
                "manage-file mutating path is outside configured managed_mutation_roots",
            ));
        }
        if let Some(mode) = cmd.mode_octal {
            if mode.is_world_writable() {
                let allowed_exception = self
                    .world_writable_exception_roots
                    .iter()
                    .any(|root| cmd.path.is_strict_descendant_of(root));
                if !allowed_exception {
                    return Err(HostError::InvalidCommandParams(
                        "manage-file world-writable mode_octal is forbidden outside configured world_writable_exception_roots",
                    ));
                }
            }
            if mode.is_group_writable() {
                let allowed_exception = self
                    .group_writable_exception_roots
                    .iter()
                    .chain(self.world_writable_exception_roots.iter())
                    .any(|root| cmd.path.is_strict_descendant_of(root));
                if !allowed_exception {
                    return Err(HostError::InvalidCommandParams(
                        "manage-file group-writable mode_octal is forbidden outside configured group_writable_exception_roots",
                    ));
                }
            }
        }
        if let Some(ref owner) = cmd.owner_id
            && !self.allowed_owners.iter().any(|allowed| allowed == owner)
        {
            return Err(HostError::InvalidCommandParams(
                "manage-file owner_id is outside configured allowed_owners",
            ));
        }
        if let Some(ref group) = cmd.group_id
            && !self.allowed_groups.iter().any(|allowed| allowed == group)
        {
            return Err(HostError::InvalidCommandParams(
                "manage-file group_id is outside configured allowed_groups",
            ));
        }
        Ok(())
    }

    /// Enforce protected-path exclusions and readable-root allowlisting against a parsed
    /// [`VerifyPostconditionCommand`].
    ///
    /// A `FileDigest` postcondition is permitted ONLY when its target path is non-protected AND is
    /// a strict descendant of at least one root in [`Self::managed_mutation_roots`] or
    /// [`Self::managed_read_roots`].
    ///
    /// # Errors
    ///
    /// Returns [`HostError::InvalidCommandParams`] if a `FileDigest` postcondition targets a
    /// protected system path or falls outside configured managed mutation and read roots.
    pub fn validate_verify_postcondition(
        &self,
        cmd: &VerifyPostconditionCommand,
    ) -> Result<(), HostError> {
        if cmd.check_kind == PostconditionCheckKind::FileDigest {
            let path = HostFilePath::parse(&cmd.subject_id)?;
            if path.is_protected_system_path() {
                return Err(HostError::InvalidCommandParams(
                    "verify-postcondition file-digest path targets a protected system location",
                ));
            }
            let allowed = self
                .managed_mutation_roots
                .iter()
                .chain(self.managed_read_roots.iter())
                .any(|root| path.is_strict_descendant_of(root));
            if !allowed {
                return Err(HostError::InvalidCommandParams(
                    "verify-postcondition file-digest path is outside configured managed_mutation_roots and managed_read_roots",
                ));
            }
        }
        Ok(())
    }
}

/// Validated POSIX file mode restricted to `0000..=0777` (explicitly forbidding SUID, SGID, and
/// sticky privilege-escalation bits, and rejecting world-writable modes by default via
/// [`Self::parse`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FileModeOctal(u16);

impl FileModeOctal {
    /// Parse a canonical 4-digit octal POSIX file mode string (`"0000"`..=`"0775"`), forbidding
    /// SUID, SGID, sticky, and world-writable (`bits & 0o002 != 0`) permission bits by default.
    ///
    /// # Errors
    ///
    /// Returns [`HostError::InvalidCommandParams`] if the input is not exactly 4 octal digits,
    /// attempts to set SUID/SGID/sticky bits, or sets the world-writable bit (`0o002`).
    pub fn parse(raw: &str) -> Result<Self, HostError> {
        let mode = Self::parse_allowing_world_writable(raw)?;
        if mode.is_world_writable() {
            return Err(HostError::InvalidCommandParams(
                "mode_octal must not set world-writable permission bit by default",
            ));
        }
        Ok(mode)
    }

    /// Parse a canonical 4-digit octal POSIX file mode string (`"0000"`..=`"0777"`), forbidding
    /// SUID, SGID, and sticky bits while permitting world-writable bits ONLY for callers that
    /// immediately enforce an explicit [`FileTargetPolicy::world_writable_exception_roots`] check.
    ///
    /// # Errors
    ///
    /// Returns [`HostError::InvalidCommandParams`] if the input is not exactly 4 octal digits or
    /// attempts to set SUID/SGID/sticky bits (leading digit other than `'0'`).
    pub fn parse_allowing_world_writable(raw: &str) -> Result<Self, HostError> {
        let bytes = raw.as_bytes();
        if bytes.len() != 4 {
            return Err(HostError::InvalidCommandParams(
                "mode_octal must be an exact 4-digit octal string",
            ));
        }
        if bytes[0] != b'0' {
            return Err(HostError::InvalidCommandParams(
                "mode_octal must not set SUID, SGID, or sticky bits",
            ));
        }
        let mut bits: u16 = 0;
        for &b in &bytes[1..4] {
            if !(b'0'..=b'7').contains(&b) {
                return Err(HostError::InvalidCommandParams(
                    "mode_octal contains a non-octal digit",
                ));
            }
            bits = (bits << 3) + u16::from(b - b'0');
        }
        Ok(Self(bits))
    }

    /// Underlying POSIX permission bits (`0o000..=0o777`).
    #[must_use]
    pub const fn bits(self) -> u16 {
        self.0
    }

    /// Return `true` if the POSIX world-writable permission bit (`0o002`) is set.
    #[must_use]
    pub const fn is_world_writable(self) -> bool {
        (self.0 & 0o002) != 0
    }

    /// Return `true` if the POSIX group-writable permission bit (`0o020`) is set.
    #[must_use]
    pub const fn is_group_writable(self) -> bool {
        (self.0 & 0o020) != 0
    }

    /// Format as a canonical 4-digit octal string (for example `"0644"`).
    #[must_use]
    pub fn to_octal_string(self) -> String {
        format!("{:04o}", self.0)
    }
}

/// Closed enumeration of mutating managed file operations.
///
/// Read-only file digest verification uses [`TypedHostAction::VerifyPostcondition`] with
/// [`PostconditionCheckKind::FileDigest`] so all [`TypedHostAction::ManageFile`] requests are
/// strictly mutating and align 1-to-1 with `ActionKind::Converge` and mutation replay keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FileOperation {
    /// Ensure the managed file exists with pinned content SHA-512 digest and optional metadata.
    EnsurePresent,
    /// Ensure the managed file is absent.
    EnsureAbsent,
}

impl FileOperation {
    /// Canonical lowercase wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EnsurePresent => "ensure-present",
            Self::EnsureAbsent => "ensure-absent",
        }
    }

    /// Parse canonical lowercase wire string.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "ensure-present" => Some(Self::EnsurePresent),
            "ensure-absent" => Some(Self::EnsureAbsent),
            _ => None,
        }
    }
}

/// Validated parameters for [`TypedHostAction::ManageFile`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManageFileCommand {
    /// Syntactically validated absolute host file path (further constrained by [`FileTargetPolicy`]
    /// at server dispatch and by OS-level symlink/reparse confinement in concrete backends).
    pub path: HostFilePath,
    /// Declarative mutating file operation.
    pub operation: FileOperation,
    /// Pinned SHA-512 content digest (mandatory for `EnsurePresent`, forbidden for `EnsureAbsent`).
    pub content_sha512: Option<Sha512Digest>,
    /// Optional non-SUID/SGID/sticky POSIX file mode (permitted only for `EnsurePresent`;
    /// world-writable modes require an explicit [`FileTargetPolicy::world_writable_exception_roots`]
    /// match).
    pub mode_octal: Option<FileModeOctal>,
    /// Optional owner account or numeric UID identifier (permitted only for `EnsurePresent`).
    pub owner_id: Option<String>,
    /// Optional group account or numeric GID identifier (permitted only for `EnsurePresent`).
    pub group_id: Option<String>,
}

/// Closed enumeration of OS policy setting backends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PolicyBackendKind {
    /// Linux/BSD kernel `sysctl` parameter.
    Sysctl,
    /// Windows Registry typed value.
    Registry,
    /// macOS `defaults`/managed preferences domain.
    Defaults,
    /// Pluggable Authentication Modules (PAM) declarative setting.
    Pam,
    /// Declarative systemd unit drop-in setting.
    SystemdUnit,
    /// Declarative host firewall rule.
    FirewallRule,
    /// Declarative host audit subsystem rule.
    AuditRule,
}

impl PolicyBackendKind {
    /// Canonical lowercase wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sysctl => "sysctl",
            Self::Registry => "registry",
            Self::Defaults => "defaults",
            Self::Pam => "pam",
            Self::SystemdUnit => "systemd-unit",
            Self::FirewallRule => "firewall-rule",
            Self::AuditRule => "audit-rule",
        }
    }

    /// Parse canonical lowercase wire string.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        Self::parse_bytes(raw.as_bytes())
    }

    fn parse_bytes(raw: &[u8]) -> Option<Self> {
        match raw {
            b"sysctl" => Some(Self::Sysctl),
            b"registry" => Some(Self::Registry),
            b"defaults" => Some(Self::Defaults),
            b"pam" => Some(Self::Pam),
            b"systemd-unit" => Some(Self::SystemdUnit),
            b"firewall-rule" => Some(Self::FirewallRule),
            b"audit-rule" => Some(Self::AuditRule),
            _ => None,
        }
    }

    /// Return `true` only for policy backends with documented ASCII case-insensitive key
    /// semantics ([`Self::Registry`]).
    #[must_use]
    pub const fn uses_case_insensitive_identity(self) -> bool {
        matches!(self, Self::Registry)
    }
}

/// Validated, non-protected policy setting key or namespace prefix admitted into a
/// [`PolicySettingPolicy`] allowlist.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PolicySettingPrefix {
    backend_kind: PolicyBackendKind,
    raw: String,
}

impl PolicySettingPrefix {
    /// Parse and validate a non-protected policy-setting key or scoped namespace prefix for
    /// `backend_kind`.
    ///
    /// Rejects malformed syntax, overly broad OS root namespaces (such as bare registry root
    /// subtrees), and any protected privileged execution hook, persistence location, security
    /// control, or sensitive authentication service.
    ///
    /// # Errors
    ///
    /// Returns [`HostError::InvalidServerConfig`] if `raw` fails backend syntax checks, names an
    /// overly broad namespace, or targets a protected policy key/namespace.
    pub fn parse(backend_kind: PolicyBackendKind, raw: &str) -> Result<Self, HostError> {
        let bytes = raw.as_bytes();
        if !is_safe_policy_setting_prefix_bytes(backend_kind, bytes) {
            return Err(HostError::InvalidServerConfig(
                "policy setting prefix violates backend prefix grammar",
            ));
        }
        if is_overly_broad_policy_prefix_bytes(backend_kind, bytes) {
            return Err(HostError::InvalidServerConfig(
                "policy setting prefix must target a scoped namespace rather than a broad OS root",
            ));
        }
        if is_protected_policy_setting_prefix_bytes(backend_kind, bytes) {
            return Err(HostError::InvalidServerConfig(
                "policy setting prefix must not target a protected policy key or namespace",
            ));
        }
        Ok(Self {
            backend_kind,
            raw: raw.to_owned(),
        })
    }

    /// Target policy backend for this allowlist prefix.
    #[must_use]
    pub const fn backend_kind(&self) -> PolicyBackendKind {
        self.backend_kind
    }

    /// Underlying validated prefix string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// Return `true` if `key` for `backend_kind` equals or falls under this prefix on a clean
    /// backend segment boundary.
    ///
    /// Matching is byte-exact for all non-Windows backends (`sysctl`, `defaults`, `pam`,
    /// `systemd-unit`, `firewall-rule`, `audit-rule`) and ASCII case-insensitive only for
    /// [`PolicyBackendKind::Registry`].
    #[must_use]
    pub fn matches_key(&self, backend_kind: PolicyBackendKind, key: &str) -> bool {
        if self.backend_kind != backend_kind {
            return false;
        }
        policy_prefix_matches_key_bytes(backend_kind, self.raw.as_bytes(), key.as_bytes())
    }
}

impl fmt::Display for PolicySettingPrefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.backend_kind.as_str(), self.raw)
    }
}

/// Server-configured policy-setting key allowlist enforced consistently for both
/// [`TypedHostAction::ApplyPolicySetting`] mutations and
/// `VerifyPostcondition(PolicySetting)` read checks.
///
/// Defaults to fail-closed:
/// - an empty [`Self::allowed_mutation_prefixes`] rejects every `ApplyPolicySetting` request;
/// - when both [`Self::allowed_mutation_prefixes`] and [`Self::allowed_read_prefixes`] are empty,
///   every `VerifyPostcondition(PolicySetting)` check is rejected; and
/// - backend-specific protected keys (privileged execution hooks, persistence locations, security
///   controls, and sensitive authentication services) are ALWAYS rejected even if covered by an
///   allowlist prefix.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct PolicySettingPolicy {
    /// Scoped policy-setting prefixes under which `ApplyPolicySetting` mutations and
    /// `VerifyPostcondition(PolicySetting)` reads are permitted (excluding protected keys).
    pub allowed_mutation_prefixes: Vec<PolicySettingPrefix>,
    /// Additional scoped policy-setting prefixes under which read-only
    /// `VerifyPostcondition(PolicySetting)` checks are permitted without authorizing mutations
    /// (excluding protected keys).
    pub allowed_read_prefixes: Vec<PolicySettingPrefix>,
}

impl PolicySettingPolicy {
    /// Construct a policy permitting `ApplyPolicySetting` mutations (and matching postcondition
    /// reads) only under `allowed_mutation_prefixes`, with zero additional read-only prefixes.
    #[must_use]
    pub const fn new(allowed_mutation_prefixes: Vec<PolicySettingPrefix>) -> Self {
        Self {
            allowed_mutation_prefixes,
            allowed_read_prefixes: Vec::new(),
        }
    }

    /// Attach additional read-only prefixes permitted for `VerifyPostcondition(PolicySetting)`
    /// without authorizing `ApplyPolicySetting` mutations.
    #[must_use]
    pub fn with_allowed_read_prefixes(
        mut self,
        allowed_read_prefixes: Vec<PolicySettingPrefix>,
    ) -> Self {
        self.allowed_read_prefixes = allowed_read_prefixes;
        self
    }

    /// Validate policy bounds and backend-aware prefix deduplication at server startup.
    ///
    /// Deduplication is byte-exact for all non-Windows backends and ASCII case-insensitive (with
    /// canonical hive normalization) only for [`PolicyBackendKind::Registry`].
    ///
    /// # Errors
    ///
    /// Returns [`HostError::InvalidServerConfig`] if either prefix list exceeds
    /// [`MAX_POLICY_SETTING_POLICY_PREFIXES`] or contains duplicate prefixes.
    pub fn validate(&self) -> Result<(), HostError> {
        if self.allowed_mutation_prefixes.len() > MAX_POLICY_SETTING_POLICY_PREFIXES {
            return Err(HostError::InvalidServerConfig(
                "policy_setting_policy allowed_mutation_prefixes exceeds maximum prefix count",
            ));
        }
        if self.allowed_read_prefixes.len() > MAX_POLICY_SETTING_POLICY_PREFIXES {
            return Err(HostError::InvalidServerConfig(
                "policy_setting_policy allowed_read_prefixes exceeds maximum prefix count",
            ));
        }
        let mut seen_mutation = BTreeSet::new();
        for prefix in &self.allowed_mutation_prefixes {
            if !seen_mutation.insert(normalized_policy_prefix_dedup_key(prefix)) {
                return Err(HostError::InvalidServerConfig(
                    "policy_setting_policy allowed_mutation_prefixes contains duplicate prefixes",
                ));
            }
        }
        let mut seen_read = BTreeSet::new();
        for prefix in &self.allowed_read_prefixes {
            if !seen_read.insert(normalized_policy_prefix_dedup_key(prefix)) {
                return Err(HostError::InvalidServerConfig(
                    "policy_setting_policy allowed_read_prefixes contains duplicate prefixes",
                ));
            }
        }
        Ok(())
    }

    /// Enforce protected-key exclusions and mutation-prefix allowlisting against a parsed
    /// [`ApplyPolicySettingCommand`].
    ///
    /// # Errors
    ///
    /// Returns [`HostError::InvalidCommandParams`] if the key is protected or falls outside
    /// [`Self::allowed_mutation_prefixes`].
    pub fn validate_apply_policy_setting(
        &self,
        cmd: &ApplyPolicySettingCommand,
    ) -> Result<(), HostError> {
        if is_protected_policy_setting_key(cmd.backend_kind, &cmd.setting_key) {
            return Err(HostError::InvalidCommandParams(
                "apply-policy-setting setting_key targets a protected policy setting",
            ));
        }
        let allowed = self
            .allowed_mutation_prefixes
            .iter()
            .any(|prefix| prefix.matches_key(cmd.backend_kind, &cmd.setting_key));
        if !allowed {
            return Err(HostError::InvalidCommandParams(
                "apply-policy-setting setting_key is outside configured allowed_mutation_prefixes",
            ));
        }
        Ok(())
    }

    /// Enforce protected-key exclusions and readable-prefix allowlisting against a parsed
    /// [`VerifyPostconditionCommand`].
    ///
    /// A `PolicySetting` postcondition is permitted ONLY when its target key is non-protected AND
    /// matches at least one prefix in [`Self::allowed_mutation_prefixes`] or
    /// [`Self::allowed_read_prefixes`].
    ///
    /// # Errors
    ///
    /// Returns [`HostError::InvalidCommandParams`] if a `PolicySetting` postcondition targets a
    /// protected key or falls outside configured mutation and read prefixes.
    pub fn validate_verify_postcondition(
        &self,
        cmd: &VerifyPostconditionCommand,
    ) -> Result<(), HostError> {
        if cmd.check_kind == PostconditionCheckKind::PolicySetting {
            let Some((backend, setting_key)) =
                parse_policy_postcondition_subject_str(&cmd.subject_id)
            else {
                return Err(HostError::InvalidCommandParams(
                    "verify-postcondition policy-setting subject_id violates backend key grammar",
                ));
            };
            if is_protected_policy_setting_key(backend, setting_key) {
                return Err(HostError::InvalidCommandParams(
                    "verify-postcondition policy-setting key targets a protected policy setting",
                ));
            }
            let allowed = self
                .allowed_mutation_prefixes
                .iter()
                .chain(self.allowed_read_prefixes.iter())
                .any(|prefix| prefix.matches_key(backend, setting_key));
            if !allowed {
                return Err(HostError::InvalidCommandParams(
                    "verify-postcondition policy-setting key is outside configured allowed_mutation_prefixes and allowed_read_prefixes",
                ));
            }
        }
        Ok(())
    }
}

/// Validated non-protected OS service name admitted into a [`ServiceTargetPolicy`] allowlist.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ServiceTargetName(String);

impl ServiceTargetName {
    /// Parse and validate a non-protected service target name.
    ///
    /// # Errors
    ///
    /// Returns [`HostError::InvalidServerConfig`] if `raw` violates service-name syntax or names a
    /// protected OS/security/agent service.
    pub fn parse(raw: &str) -> Result<Self, HostError> {
        if !is_safe_service_name(raw) {
            return Err(HostError::InvalidServerConfig(
                "service target name violates safe service identifier constraints",
            ));
        }
        if is_protected_service_name(raw) {
            return Err(HostError::InvalidServerConfig(
                "service target name must not target a protected system or security service",
            ));
        }
        Ok(Self(raw.to_owned()))
    }

    /// Underlying validated service name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Return `true` if `candidate` matches this allowlist entry byte-for-byte.
    #[must_use]
    pub fn matches(&self, candidate: &str) -> bool {
        self.0 == candidate
    }

    /// Return `true` if `candidate` matches this allowlist entry under `manager`'s identity
    /// semantics (ASCII case-insensitive only for [`ServiceManagerKind::WindowsScm`]; byte-exact
    /// for all other service managers and [`ServiceManagerKind::Default`]).
    #[must_use]
    pub fn matches_for_manager(&self, manager: ServiceManagerKind, candidate: &str) -> bool {
        if manager.uses_case_insensitive_identity() {
            self.0.eq_ignore_ascii_case(candidate)
        } else {
            self.0 == candidate
        }
    }
}

impl fmt::Display for ServiceTargetName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Server-configured OS service allowlist enforced consistently for both
/// [`TypedHostAction::ManageService`] mutations and `VerifyPostcondition(ServiceState)` read
/// checks.
///
/// Defaults to fail-closed with byte-exact identity matching:
/// - an empty [`Self::allowed_mutation_services`] rejects every `ManageService` request;
/// - when both [`Self::allowed_mutation_services`] and [`Self::allowed_read_services`] are empty,
///   every `VerifyPostcondition(ServiceState)` check is rejected;
/// - identity matching and deduplication are byte-exact unless [`Self::manager`] is explicitly
///   configured to a case-insensitive backend ([`ServiceManagerKind::WindowsScm`]); and
/// - protected security, auth, firewall, audit, init, and agent services are ALWAYS rejected.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ServiceTargetPolicy {
    /// Explicit service manager backend governing identity matching and deduplication semantics.
    pub manager: ServiceManagerKind,
    /// Non-protected service names permitted for `ManageService` mutations and
    /// `VerifyPostcondition(ServiceState)` reads.
    pub allowed_mutation_services: Vec<ServiceTargetName>,
    /// Additional non-protected service names permitted strictly for read-only
    /// `VerifyPostcondition(ServiceState)` checks without authorizing mutations.
    pub allowed_read_services: Vec<ServiceTargetName>,
}

impl ServiceTargetPolicy {
    /// Construct a policy permitting `ManageService` mutations (and matching `ServiceState`
    /// postcondition reads) only for `allowed_mutation_services`, with zero additional read-only
    /// services and byte-exact [`ServiceManagerKind::Default`] identity matching.
    #[must_use]
    pub const fn new(allowed_mutation_services: Vec<ServiceTargetName>) -> Self {
        Self {
            manager: ServiceManagerKind::Default,
            allowed_mutation_services,
            allowed_read_services: Vec::new(),
        }
    }

    /// Select the explicit [`ServiceManagerKind`] governing this policy's backend compatibility,
    /// identity matching, and deduplication semantics.
    #[must_use]
    pub const fn with_manager(mut self, manager: ServiceManagerKind) -> Self {
        self.manager = manager;
        self
    }

    /// Attach additional read-only service names permitted for
    /// `VerifyPostcondition(ServiceState)` without authorizing `ManageService` mutations.
    #[must_use]
    pub fn with_allowed_read_services(
        mut self,
        allowed_read_services: Vec<ServiceTargetName>,
    ) -> Self {
        self.allowed_read_services = allowed_read_services;
        self
    }

    /// Validate policy bounds and backend-aware deduplication at server startup.
    ///
    /// Deduplication is byte-exact by default and ASCII case-insensitive only when
    /// [`Self::manager`] is [`ServiceManagerKind::WindowsScm`].
    ///
    /// # Errors
    ///
    /// Returns [`HostError::InvalidServerConfig`] if either list exceeds
    /// [`MAX_SERVICE_TARGET_POLICY_ENTRIES`] or contains duplicate service names.
    pub fn validate(&self) -> Result<(), HostError> {
        if self.allowed_mutation_services.len() > MAX_SERVICE_TARGET_POLICY_ENTRIES {
            return Err(HostError::InvalidServerConfig(
                "service_target_policy allowed_mutation_services exceeds maximum entry count",
            ));
        }
        if self.allowed_read_services.len() > MAX_SERVICE_TARGET_POLICY_ENTRIES {
            return Err(HostError::InvalidServerConfig(
                "service_target_policy allowed_read_services exceeds maximum entry count",
            ));
        }
        let fold_case = self.manager.uses_case_insensitive_identity();
        let mut seen_mutation = BTreeSet::new();
        for svc in &self.allowed_mutation_services {
            let key = if fold_case {
                svc.as_str().to_ascii_lowercase()
            } else {
                svc.as_str().to_owned()
            };
            if !seen_mutation.insert(key) {
                return Err(HostError::InvalidServerConfig(
                    "service_target_policy allowed_mutation_services contains duplicate entries",
                ));
            }
        }
        let mut seen_read = BTreeSet::new();
        for svc in &self.allowed_read_services {
            let key = if fold_case {
                svc.as_str().to_ascii_lowercase()
            } else {
                svc.as_str().to_owned()
            };
            if !seen_read.insert(key) {
                return Err(HostError::InvalidServerConfig(
                    "service_target_policy allowed_read_services contains duplicate entries",
                ));
            }
        }
        Ok(())
    }

    /// Enforce protected-service exclusions, backend compatibility, and mutation allowlisting
    /// against a parsed [`ManageServiceCommand`].
    ///
    /// # Errors
    ///
    /// Returns [`HostError::InvalidCommandParams`] if the service is protected, targets an
    /// incompatible service manager backend, or falls outside [`Self::allowed_mutation_services`].
    pub fn validate_manage_service(&self, cmd: &ManageServiceCommand) -> Result<(), HostError> {
        if is_protected_service_name(&cmd.service_name) {
            return Err(HostError::InvalidCommandParams(
                "manage-service service_name targets a protected system or security service",
            ));
        }
        if self.manager != ServiceManagerKind::Default
            && cmd.manager != ServiceManagerKind::Default
            && cmd.manager != self.manager
        {
            return Err(HostError::InvalidCommandParams(
                "manage-service manager does not match configured service_target_policy manager",
            ));
        }
        let allowed = self
            .allowed_mutation_services
            .iter()
            .any(|svc| svc.matches_for_manager(self.manager, &cmd.service_name));
        if !allowed {
            return Err(HostError::InvalidCommandParams(
                "manage-service service_name is outside configured allowed_mutation_services",
            ));
        }
        Ok(())
    }

    /// Enforce protected-service exclusions and readable allowlisting against a parsed
    /// [`VerifyPostconditionCommand`].
    ///
    /// # Errors
    ///
    /// Returns [`HostError::InvalidCommandParams`] if a `ServiceState` postcondition targets a
    /// protected service or falls outside configured mutation and read allowlists.
    pub fn validate_verify_postcondition(
        &self,
        cmd: &VerifyPostconditionCommand,
    ) -> Result<(), HostError> {
        if cmd.check_kind == PostconditionCheckKind::ServiceState {
            if is_protected_service_name(&cmd.subject_id) {
                return Err(HostError::InvalidCommandParams(
                    "verify-postcondition service-state subject_id targets a protected system or security service",
                ));
            }
            let allowed = self
                .allowed_mutation_services
                .iter()
                .chain(self.allowed_read_services.iter())
                .any(|svc| svc.matches_for_manager(self.manager, &cmd.subject_id));
            if !allowed {
                return Err(HostError::InvalidCommandParams(
                    "verify-postcondition service-state subject_id is outside configured allowed_mutation_services and allowed_read_services",
                ));
            }
        }
        Ok(())
    }
}

/// Validated non-protected package name admitted into a [`PackageTargetPolicy`] allowlist.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PackageTargetName(String);

impl PackageTargetName {
    /// Parse and validate a non-protected package target name.
    ///
    /// # Errors
    ///
    /// Returns [`HostError::InvalidServerConfig`] if `raw` violates package-name syntax or names a
    /// protected core OS, security, package-manager, or agent package.
    pub fn parse(raw: &str) -> Result<Self, HostError> {
        if !is_safe_package_token(raw) {
            return Err(HostError::InvalidServerConfig(
                "package target name violates safe package identifier constraints",
            ));
        }
        if is_protected_package_name(raw) {
            return Err(HostError::InvalidServerConfig(
                "package target name must not target a protected core OS or security package",
            ));
        }
        Ok(Self(raw.to_owned()))
    }

    /// Underlying validated package name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Return `true` if `candidate` matches this allowlist entry byte-for-byte.
    #[must_use]
    pub fn matches(&self, candidate: &str) -> bool {
        self.0 == candidate
    }

    /// Return `true` if `candidate` matches this allowlist entry under `manager`'s identity
    /// semantics (ASCII case-insensitive only for Windows package managers
    /// [`PackageManagerKind::Winget`] and [`PackageManagerKind::Msi`]; byte-exact for all other
    /// package managers and [`PackageManagerKind::Default`]).
    #[must_use]
    pub fn matches_for_manager(&self, manager: PackageManagerKind, candidate: &str) -> bool {
        if manager.uses_case_insensitive_identity() {
            self.0.eq_ignore_ascii_case(candidate)
        } else {
            self.0 == candidate
        }
    }
}

impl fmt::Display for PackageTargetName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Server-configured OS package allowlist enforced consistently for both
/// [`TypedHostAction::ManagePackage`] mutations and `VerifyPostcondition(PackageVersion)` read
/// checks.
///
/// Defaults to fail-closed with byte-exact identity matching:
/// - an empty [`Self::allowed_mutation_packages`] rejects every `ManagePackage` request;
/// - when both [`Self::allowed_mutation_packages`] and [`Self::allowed_read_packages`] are empty,
///   every `VerifyPostcondition(PackageVersion)` check is rejected;
/// - identity matching and deduplication are byte-exact unless [`Self::manager`] is explicitly
///   configured to a case-insensitive Windows package manager ([`PackageManagerKind::Winget`] or
///   [`PackageManagerKind::Msi`]); and
/// - protected core OS, kernel, auth, package-manager, and agent packages are ALWAYS rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageTargetPolicy {
    /// Explicit package manager backend governing identity matching and deduplication semantics.
    pub manager: PackageManagerKind,
    /// Non-protected package names permitted for `ManagePackage` mutations and
    /// `VerifyPostcondition(PackageVersion)` reads.
    pub allowed_mutation_packages: Vec<PackageTargetName>,
    /// Additional non-protected package names permitted strictly for read-only
    /// `VerifyPostcondition(PackageVersion)` checks without authorizing mutations.
    pub allowed_read_packages: Vec<PackageTargetName>,
}

impl Default for PackageTargetPolicy {
    fn default() -> Self {
        Self {
            manager: PackageManagerKind::Default,
            allowed_mutation_packages: Vec::new(),
            allowed_read_packages: Vec::new(),
        }
    }
}

impl PackageTargetPolicy {
    /// Construct a policy permitting `ManagePackage` mutations (and matching `PackageVersion`
    /// postcondition reads) only for `allowed_mutation_packages`, with zero additional read-only
    /// packages and byte-exact [`PackageManagerKind::Default`] identity matching.
    #[must_use]
    pub const fn new(allowed_mutation_packages: Vec<PackageTargetName>) -> Self {
        Self {
            manager: PackageManagerKind::Default,
            allowed_mutation_packages,
            allowed_read_packages: Vec::new(),
        }
    }

    /// Select the explicit [`PackageManagerKind`] governing this policy's backend compatibility,
    /// identity matching, and deduplication semantics.
    #[must_use]
    pub const fn with_manager(mut self, manager: PackageManagerKind) -> Self {
        self.manager = manager;
        self
    }

    /// Attach additional read-only package names permitted for
    /// `VerifyPostcondition(PackageVersion)` without authorizing `ManagePackage` mutations.
    #[must_use]
    pub fn with_allowed_read_packages(
        mut self,
        allowed_read_packages: Vec<PackageTargetName>,
    ) -> Self {
        self.allowed_read_packages = allowed_read_packages;
        self
    }

    /// Validate policy bounds and backend-aware deduplication at server startup.
    ///
    /// Deduplication is byte-exact by default and ASCII case-insensitive only when
    /// [`Self::manager`] is a case-insensitive Windows package manager
    /// ([`PackageManagerKind::Winget`] or [`PackageManagerKind::Msi`]).
    ///
    /// # Errors
    ///
    /// Returns [`HostError::InvalidServerConfig`] if either list exceeds
    /// [`MAX_PACKAGE_TARGET_POLICY_ENTRIES`] or contains duplicate package names.
    pub fn validate(&self) -> Result<(), HostError> {
        if self.allowed_mutation_packages.len() > MAX_PACKAGE_TARGET_POLICY_ENTRIES {
            return Err(HostError::InvalidServerConfig(
                "package_target_policy allowed_mutation_packages exceeds maximum entry count",
            ));
        }
        if self.allowed_read_packages.len() > MAX_PACKAGE_TARGET_POLICY_ENTRIES {
            return Err(HostError::InvalidServerConfig(
                "package_target_policy allowed_read_packages exceeds maximum entry count",
            ));
        }
        let fold_case = self.manager.uses_case_insensitive_identity();
        let mut seen_mutation = BTreeSet::new();
        for pkg in &self.allowed_mutation_packages {
            let key = if fold_case {
                pkg.as_str().to_ascii_lowercase()
            } else {
                pkg.as_str().to_owned()
            };
            if !seen_mutation.insert(key) {
                return Err(HostError::InvalidServerConfig(
                    "package_target_policy allowed_mutation_packages contains duplicate entries",
                ));
            }
        }
        let mut seen_read = BTreeSet::new();
        for pkg in &self.allowed_read_packages {
            let key = if fold_case {
                pkg.as_str().to_ascii_lowercase()
            } else {
                pkg.as_str().to_owned()
            };
            if !seen_read.insert(key) {
                return Err(HostError::InvalidServerConfig(
                    "package_target_policy allowed_read_packages contains duplicate entries",
                ));
            }
        }
        Ok(())
    }

    /// Enforce protected-package exclusions, backend compatibility, and mutation allowlisting
    /// against a parsed [`ManagePackageCommand`].
    ///
    /// # Errors
    ///
    /// Returns [`HostError::InvalidCommandParams`] if the package is protected, targets an
    /// incompatible package manager backend, or falls outside [`Self::allowed_mutation_packages`].
    pub fn validate_manage_package(&self, cmd: &ManagePackageCommand) -> Result<(), HostError> {
        if is_protected_package_name(&cmd.package_name) {
            return Err(HostError::InvalidCommandParams(
                "manage-package package_name targets a protected core OS or security package",
            ));
        }
        if self.manager != PackageManagerKind::Default
            && cmd.manager != PackageManagerKind::Default
            && cmd.manager != self.manager
        {
            return Err(HostError::InvalidCommandParams(
                "manage-package manager does not match configured package_target_policy manager",
            ));
        }
        let allowed = self
            .allowed_mutation_packages
            .iter()
            .any(|pkg| pkg.matches_for_manager(self.manager, &cmd.package_name));
        if !allowed {
            return Err(HostError::InvalidCommandParams(
                "manage-package package_name is outside configured allowed_mutation_packages",
            ));
        }
        Ok(())
    }

    /// Enforce protected-package exclusions and readable allowlisting against a parsed
    /// [`VerifyPostconditionCommand`].
    ///
    /// # Errors
    ///
    /// Returns [`HostError::InvalidCommandParams`] if a `PackageVersion` postcondition targets a
    /// protected package or falls outside configured mutation and read allowlists.
    pub fn validate_verify_postcondition(
        &self,
        cmd: &VerifyPostconditionCommand,
    ) -> Result<(), HostError> {
        if cmd.check_kind == PostconditionCheckKind::PackageVersion {
            if is_protected_package_name(&cmd.subject_id) {
                return Err(HostError::InvalidCommandParams(
                    "verify-postcondition package-version subject_id targets a protected core OS or security package",
                ));
            }
            let allowed = self
                .allowed_mutation_packages
                .iter()
                .chain(self.allowed_read_packages.iter())
                .any(|pkg| pkg.matches_for_manager(self.manager, &cmd.subject_id));
            if !allowed {
                return Err(HostError::InvalidCommandParams(
                    "verify-postcondition package-version subject_id is outside configured allowed_mutation_packages and allowed_read_packages",
                ));
            }
        }
        Ok(())
    }
}

/// Server-configured local policy governing [`TypedHostAction::ScheduleReboot`].
///
/// Defaults to fail-closed (`allow_schedule_reboot: false`, `max_delay_secs: 0`) so a host
/// adapter never admits reboot scheduling unless explicitly enabled by local server policy.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RebootPolicy {
    /// Whether [`TypedHostAction::ScheduleReboot`] is permitted on this host adapter.
    pub allow_schedule_reboot: bool,
    /// Maximum permitted reboot delay in seconds when scheduling is enabled
    /// (must not exceed [`MAX_REBOOT_DELAY_SECS`]).
    pub max_delay_secs: u64,
}

impl RebootPolicy {
    /// Construct a policy permitting [`TypedHostAction::ScheduleReboot`] up to `max_delay_secs`.
    ///
    /// # Errors
    ///
    /// Returns [`HostError::InvalidServerConfig`] if `max_delay_secs` exceeds
    /// [`MAX_REBOOT_DELAY_SECS`].
    pub fn allow_up_to(max_delay_secs: u64) -> Result<Self, HostError> {
        let policy = Self {
            allow_schedule_reboot: true,
            max_delay_secs,
        };
        policy.validate()?;
        Ok(policy)
    }

    /// Validate reboot policy bounds at server startup.
    ///
    /// # Errors
    ///
    /// Returns [`HostError::InvalidServerConfig`] if [`Self::max_delay_secs`] exceeds
    /// [`MAX_REBOOT_DELAY_SECS`] or is non-zero while [`Self::allow_schedule_reboot`] is `false`.
    pub fn validate(&self) -> Result<(), HostError> {
        if !self.allow_schedule_reboot && self.max_delay_secs > 0 {
            return Err(HostError::InvalidServerConfig(
                "reboot_policy max_delay_secs must be 0 when allow_schedule_reboot is false",
            ));
        }
        if self.max_delay_secs > MAX_REBOOT_DELAY_SECS {
            return Err(HostError::InvalidServerConfig(
                "reboot_policy max_delay_secs exceeds MAX_REBOOT_DELAY_SECS",
            ));
        }
        Ok(())
    }

    /// Enforce local reboot authorization and delay ceiling against a parsed
    /// [`ScheduleRebootCommand`].
    ///
    /// # Errors
    ///
    /// Returns [`HostError::InvalidCommandParams`] if reboot scheduling is disabled or if
    /// `cmd.delay_secs` exceeds the configured policy ceiling.
    pub fn validate_schedule_reboot(&self, cmd: &ScheduleRebootCommand) -> Result<(), HostError> {
        if !self.allow_schedule_reboot {
            return Err(HostError::InvalidCommandParams(
                "schedule-reboot is disabled by configured reboot_policy",
            ));
        }
        let effective_max = self.max_delay_secs.min(MAX_REBOOT_DELAY_SECS);
        if cmd.delay_secs > effective_max {
            return Err(HostError::InvalidCommandParams(
                "schedule-reboot delay_secs exceeds configured reboot_policy max_delay_secs",
            ));
        }
        Ok(())
    }
}

/// Aggregated fail-closed target policies enforced by [`TypedHostCommand::parse`] and
/// [`crate::server::HostAdapterServer`].
///
/// Defaults to fail-closed across every managed target category (`file`, `policy_setting`,
/// `service`, `package`, and `reboot`).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct HostCommandPolicy {
    /// Managed file roots, ownership allowlists, and writable-mode exceptions.
    pub file: FileTargetPolicy,
    /// Policy-setting backend namespace allowlists.
    pub policy_setting: PolicySettingPolicy,
    /// Managed OS service allowlists.
    pub service: ServiceTargetPolicy,
    /// Managed OS package allowlists.
    pub package: PackageTargetPolicy,
    /// Local reboot scheduling policy.
    pub reboot: RebootPolicy,
}

impl HostCommandPolicy {
    /// Attach a [`FileTargetPolicy`].
    #[must_use]
    pub fn with_file(mut self, file: FileTargetPolicy) -> Self {
        self.file = file;
        self
    }

    /// Attach a [`PolicySettingPolicy`].
    #[must_use]
    pub fn with_policy_setting(mut self, policy_setting: PolicySettingPolicy) -> Self {
        self.policy_setting = policy_setting;
        self
    }

    /// Attach a [`ServiceTargetPolicy`].
    #[must_use]
    pub fn with_service(mut self, service: ServiceTargetPolicy) -> Self {
        self.service = service;
        self
    }

    /// Attach a [`PackageTargetPolicy`].
    #[must_use]
    pub fn with_package(mut self, package: PackageTargetPolicy) -> Self {
        self.package = package;
        self
    }

    /// Attach a [`RebootPolicy`].
    #[must_use]
    pub fn with_reboot(mut self, reboot: RebootPolicy) -> Self {
        self.reboot = reboot;
        self
    }

    /// Validate every sub-policy at server startup.
    ///
    /// # Errors
    ///
    /// Returns [`HostError::InvalidServerConfig`] if any sub-policy violates its bounds,
    /// deduplication, identity syntax, or containment invariants.
    pub fn validate(&self) -> Result<(), HostError> {
        self.file.validate()?;
        self.policy_setting.validate()?;
        self.service.validate()?;
        self.package.validate()?;
        self.reboot.validate()?;
        Ok(())
    }
}

/// Closed enumeration of mutating policy setting operations.
///
/// Read-only policy setting verification uses [`TypedHostAction::VerifyPostcondition`] with
/// [`PostconditionCheckKind::PolicySetting`] so all [`TypedHostAction::ApplyPolicySetting`]
/// requests are strictly mutating and align 1-to-1 with `ActionKind::Converge` and mutation replay
/// keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PolicySettingOperation {
    /// Apply a desired policy setting value.
    Set,
    /// Remove/unset a managed policy setting.
    Delete,
}

impl PolicySettingOperation {
    /// Canonical lowercase wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Set => "set",
            Self::Delete => "delete",
        }
    }

    /// Parse canonical lowercase wire string.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "set" => Some(Self::Set),
            "delete" => Some(Self::Delete),
            _ => None,
        }
    }
}

/// Validated parameters for [`TypedHostAction::ApplyPolicySetting`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyPolicySettingCommand {
    /// Bounded, safe policy setting key.
    pub setting_key: String,
    /// Target OS policy backend.
    pub backend_kind: PolicyBackendKind,
    /// Declarative mutating setting operation.
    pub operation: PolicySettingOperation,
    /// SHA-512 digest committing to the canonical desired value (mandatory for `Set`, forbidden for `Delete`).
    pub value_digest: Option<Sha512Digest>,
    /// Bounded desired value payload (mandatory for `Set`, forbidden for `Delete`).
    pub desired_value: Option<JsonValue>,
}

/// Validated parameters for [`TypedHostAction::ScheduleReboot`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduleRebootCommand {
    /// Canonical checkpoint identifier tying into execution reboot recovery.
    pub checkpoint_id: String,
    /// Bounded reboot delay in seconds (`0..=MAX_REBOOT_DELAY_SECS`).
    pub delay_secs: u64,
    /// Canonical reason code describing why the reboot is requested.
    pub reason_code: String,
}

/// Closed enumeration of read-only postcondition checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PostconditionCheckKind {
    /// Verify installed package version.
    PackageVersion,
    /// Verify OS service runtime/startup state.
    ServiceState,
    /// Verify SHA-512 digest of a validated local file path.
    FileDigest,
    /// Verify an OS policy setting value.
    PolicySetting,
    /// Verify host boot generation after reboot resumption.
    BootGeneration,
    /// Verify a read-only host fact assertion.
    FactAssertion,
}

impl PostconditionCheckKind {
    /// Canonical lowercase wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PackageVersion => "package-version",
            Self::ServiceState => "service-state",
            Self::FileDigest => "file-digest",
            Self::PolicySetting => "policy-setting",
            Self::BootGeneration => "boot-generation",
            Self::FactAssertion => "fact-assertion",
        }
    }

    /// Parse canonical lowercase wire string.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "package-version" => Some(Self::PackageVersion),
            "service-state" => Some(Self::ServiceState),
            "file-digest" => Some(Self::FileDigest),
            "policy-setting" => Some(Self::PolicySetting),
            "boot-generation" => Some(Self::BootGeneration),
            "fact-assertion" => Some(Self::FactAssertion),
            _ => None,
        }
    }
}

/// Validated parameters for [`TypedHostAction::VerifyPostcondition`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyPostconditionCommand {
    /// Kind of postcondition assertion to evaluate.
    pub check_kind: PostconditionCheckKind,
    /// Target subject (validated [`HostFilePath`] when `check_kind == FileDigest`, safe bounded token otherwise).
    pub subject_id: String,
    /// Optional expected SHA-512 digest (mandatory for `FileDigest`).
    pub expected_digest: Option<Sha512Digest>,
    /// Optional expected scalar string value (bounded, no control bytes).
    pub expected_value: Option<String>,
}

/// Strongly typed, shell-free host command parsed from a validated
/// `(TypedHostAction, BTreeMap<String, JsonValue>)` pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TypedHostCommand {
    /// Read-only host fact inspection.
    InspectFacts(InspectFactsCommand),
    /// Declarative package management.
    ManagePackage(ManagePackageCommand),
    /// Declarative service management.
    ManageService(ManageServiceCommand),
    /// Declarative managed file operation.
    ManageFile(ManageFileCommand),
    /// Declarative OS policy setting operation.
    ApplyPolicySetting(ApplyPolicySettingCommand),
    /// Coordinated OS reboot checkpoint.
    ScheduleReboot(ScheduleRebootCommand),
    /// Read-only postcondition verification.
    VerifyPostcondition(VerifyPostconditionCommand),
}

impl TypedHostCommand {
    /// Return the closed [`TypedHostAction`] variant corresponding to this parsed command.
    #[must_use]
    pub const fn action(&self) -> TypedHostAction {
        match self {
            Self::InspectFacts(_) => TypedHostAction::InspectFacts,
            Self::ManagePackage(_) => TypedHostAction::ManagePackage,
            Self::ManageService(_) => TypedHostAction::ManageService,
            Self::ManageFile(_) => TypedHostAction::ManageFile,
            Self::ApplyPolicySetting(_) => TypedHostAction::ApplyPolicySetting,
            Self::ScheduleReboot(_) => TypedHostAction::ScheduleReboot,
            Self::VerifyPostcondition(_) => TypedHostAction::VerifyPostcondition,
        }
    }

    /// Parse and strictly validate `params` against the closed schema of `action`, enforcing
    /// `policy` fail-closed across files (`ManageFile`, `VerifyPostcondition::FileDigest`),
    /// policy settings (`ApplyPolicySetting`, `VerifyPostcondition::PolicySetting`), services
    /// (`ManageService`, `VerifyPostcondition::ServiceState`), packages (`ManagePackage`,
    /// `VerifyPostcondition::PackageVersion`), and reboots (`ScheduleReboot`).
    ///
    /// `HostCommandPolicy::default()` is fail-closed across all five target categories, ensuring
    /// no public caller can parse an unconfined mutating or target-probing host command.
    ///
    /// # Errors
    ///
    /// Returns [`HostError::InvalidCommandParams`] on any missing required field, unknown field,
    /// wrong JSON type, unsafe identifier/path/mode/key, protected system path/policy/service/
    /// package target, allowlist violation, disabled or over-bound reboot scheduling,
    /// writable-mode or ownership violation, or missing pinned digest.
    pub fn parse(
        action: TypedHostAction,
        params: &BTreeMap<String, JsonValue>,
        policy: &HostCommandPolicy,
    ) -> Result<Self, HostError> {
        match action {
            TypedHostAction::InspectFacts => parse_inspect_facts(params).map(Self::InspectFacts),
            TypedHostAction::ManagePackage => {
                let cmd = parse_manage_package(params)?;
                policy.package.validate_manage_package(&cmd)?;
                Ok(Self::ManagePackage(cmd))
            }
            TypedHostAction::ManageService => {
                let cmd = parse_manage_service(params)?;
                policy.service.validate_manage_service(&cmd)?;
                Ok(Self::ManageService(cmd))
            }
            TypedHostAction::ManageFile => {
                let cmd = parse_manage_file(params)?;
                policy.file.validate_manage_file(&cmd)?;
                Ok(Self::ManageFile(cmd))
            }
            TypedHostAction::ApplyPolicySetting => {
                let cmd = parse_apply_policy_setting(params)?;
                policy.policy_setting.validate_apply_policy_setting(&cmd)?;
                Ok(Self::ApplyPolicySetting(cmd))
            }
            TypedHostAction::ScheduleReboot => {
                let cmd = parse_schedule_reboot(params)?;
                policy.reboot.validate_schedule_reboot(&cmd)?;
                Ok(Self::ScheduleReboot(cmd))
            }
            TypedHostAction::VerifyPostcondition => {
                let cmd = parse_verify_postcondition(params)?;
                policy.file.validate_verify_postcondition(&cmd)?;
                policy.policy_setting.validate_verify_postcondition(&cmd)?;
                policy.service.validate_verify_postcondition(&cmd)?;
                policy.package.validate_verify_postcondition(&cmd)?;
                Ok(Self::VerifyPostcondition(cmd))
            }
        }
    }
}

fn ensure_allowed_keys(
    params: &BTreeMap<String, JsonValue>,
    allowed: &[&str],
) -> Result<(), HostError> {
    for key in params.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(HostError::InvalidCommandParams(
                "host command contains an unrecognized parameter key",
            ));
        }
    }
    Ok(())
}

fn require_string<'a>(
    params: &'a BTreeMap<String, JsonValue>,
    key: &str,
    err_msg: &'static str,
) -> Result<&'a str, HostError> {
    match params.get(key) {
        Some(JsonValue::String(s)) => Ok(s.as_str()),
        _ => Err(HostError::InvalidCommandParams(err_msg)),
    }
}

fn optional_string<'a>(
    params: &'a BTreeMap<String, JsonValue>,
    key: &str,
    err_msg: &'static str,
) -> Result<Option<&'a str>, HostError> {
    match params.get(key) {
        None => Ok(None),
        Some(JsonValue::String(s)) => Ok(Some(s.as_str())),
        Some(_) => Err(HostError::InvalidCommandParams(err_msg)),
    }
}

fn optional_sha512(
    params: &BTreeMap<String, JsonValue>,
    key: &str,
    err_msg: &'static str,
) -> Result<Option<Sha512Digest>, HostError> {
    match optional_string(params, key, err_msg)? {
        None => Ok(None),
        Some(raw) => Sha512Digest::from_hex(raw)
            .map(Some)
            .map_err(|_| HostError::InvalidCommandParams(err_msg)),
    }
}

fn find_byte(bytes: &[u8], needle: u8) -> Option<usize> {
    for (idx, &b) in bytes.iter().enumerate() {
        if b == needle {
            return Some(idx);
        }
    }
    None
}

fn has_byte(bytes: &[u8], needle: u8) -> bool {
    find_byte(bytes, needle).is_some()
}

fn has_byte_pair(bytes: &[u8], first: u8, second: u8) -> bool {
    let mut prev_matched = false;
    for &b in bytes {
        if prev_matched && b == second {
            return true;
        }
        prev_matched = b == first;
    }
    false
}

fn is_safe_package_token_bytes(bytes: &[u8]) -> bool {
    if bytes.is_empty() || bytes.len() > MAX_PACKAGE_TOKEN_LEN {
        return false;
    }
    if !bytes[0].is_ascii_alphanumeric() || has_byte_pair(bytes, b'.', b'.') {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b':' | b'~' | b'-'))
}

fn is_safe_package_token(raw: &str) -> bool {
    is_safe_package_token_bytes(raw.as_bytes())
}

fn is_safe_service_name_bytes(bytes: &[u8]) -> bool {
    if bytes.is_empty() || bytes.len() > MAX_SERVICE_NAME_LEN {
        return false;
    }
    if !bytes[0].is_ascii_alphanumeric() || has_byte_pair(bytes, b'.', b'.') {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'@' | b':' | b'-'))
}

fn is_safe_service_name(raw: &str) -> bool {
    is_safe_service_name_bytes(raw.as_bytes())
}

fn is_safe_owner_or_group(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_OWNER_GROUP_LEN {
        return false;
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn is_dot_separated_ident_segments(bytes: &[u8], min_segments: usize) -> bool {
    if bytes.is_empty() {
        return false;
    }
    let mut segments = 0usize;
    let mut in_segment = false;
    for &b in bytes {
        if b == b'.' {
            if !in_segment {
                return false;
            }
            segments += 1;
            in_segment = false;
        } else if !in_segment {
            if !b.is_ascii_alphanumeric() {
                return false;
            }
            in_segment = true;
        } else if !(b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')) {
            return false;
        }
    }
    if !in_segment {
        return false;
    }
    segments + 1 >= min_segments
}

fn is_valid_registry_hive(hive: &[u8]) -> bool {
    matches!(
        hive,
        b"HKLM"
            | b"HKCU"
            | b"HKCR"
            | b"HKU"
            | b"HKCC"
            | b"HKEY_LOCAL_MACHINE"
            | b"HKEY_CURRENT_USER"
            | b"HKEY_CLASSES_ROOT"
            | b"HKEY_USERS"
            | b"HKEY_CURRENT_CONFIG"
    )
}

fn is_safe_registry_key(bytes: &[u8]) -> bool {
    let Some(first_sep) = find_byte(bytes, b'\\') else {
        return false;
    };
    if !is_valid_registry_hive(&bytes[..first_sep]) {
        return false;
    }
    let mut sub_count = 0usize;
    let mut in_segment = false;
    let mut prev_byte = 0u8;
    for &b in &bytes[first_sep + 1..] {
        if b == b'\\' {
            if !in_segment || prev_byte == b'.' {
                return false;
            }
            sub_count += 1;
            in_segment = false;
            prev_byte = 0;
        } else {
            if !(b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')) {
                return false;
            }
            if !in_segment && b == b'.' {
                return false;
            }
            if b == b'.' && prev_byte == b'.' {
                return false;
            }
            in_segment = true;
            prev_byte = b;
        }
    }
    if !in_segment || prev_byte == b'.' {
        return false;
    }
    sub_count + 1 >= 2
}

fn is_safe_systemd_unit_token(bytes: &[u8]) -> bool {
    if bytes.is_empty() || bytes.len() > MAX_SERVICE_NAME_LEN || !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    if bytes[bytes.len() - 1] == b'.' || has_byte_pair(bytes, b'.', b'.') {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'@' | b'-'))
}

fn split_exact_single_colon(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let pos = find_byte(bytes, b':')?;
    let rest = &bytes[pos + 1..];
    if has_byte(rest, b':') {
        return None;
    }
    Some((&bytes[..pos], rest))
}

fn is_safe_policy_setting_key_bytes(backend: PolicyBackendKind, bytes: &[u8]) -> bool {
    if bytes.is_empty() || bytes.len() > MAX_POLICY_SETTING_KEY_LEN {
        return false;
    }
    match backend {
        PolicyBackendKind::Sysctl => is_dot_separated_ident_segments(bytes, 2),
        PolicyBackendKind::Registry => is_safe_registry_key(bytes),
        PolicyBackendKind::Defaults => {
            let Some((domain, key)) = split_exact_single_colon(bytes) else {
                return false;
            };
            is_dot_separated_ident_segments(domain, 2) && is_dot_separated_ident_segments(key, 1)
        }
        PolicyBackendKind::Pam => {
            let Some((service, setting)) = split_exact_single_colon(bytes) else {
                return false;
            };
            is_dot_separated_ident_segments(service, 1)
                && is_dot_separated_ident_segments(setting, 1)
        }
        PolicyBackendKind::SystemdUnit => {
            let Some((unit, setting)) = split_exact_single_colon(bytes) else {
                return false;
            };
            is_safe_systemd_unit_token(unit) && is_dot_separated_ident_segments(setting, 1)
        }
        PolicyBackendKind::FirewallRule | PolicyBackendKind::AuditRule => {
            if has_byte(bytes, b':') {
                let Some((scope, rule)) = split_exact_single_colon(bytes) else {
                    return false;
                };
                is_dot_separated_ident_segments(scope, 1)
                    && is_dot_separated_ident_segments(rule, 1)
            } else {
                is_dot_separated_ident_segments(bytes, 1)
            }
        }
    }
}

fn is_safe_policy_setting_key_for_backend(backend: PolicyBackendKind, raw: &str) -> bool {
    is_safe_policy_setting_key_bytes(backend, raw.as_bytes())
}

fn eq_ignore_ascii_case_bytes(a: &[u8], b: &[u8]) -> bool {
    a.eq_ignore_ascii_case(b)
}

fn starts_with_ignore_ascii_case_bytes(haystack: &[u8], prefix: &[u8]) -> bool {
    haystack.len() >= prefix.len() && eq_ignore_ascii_case_bytes(&haystack[..prefix.len()], prefix)
}

fn ends_with_ignore_ascii_case_bytes(haystack: &[u8], suffix: &[u8]) -> bool {
    haystack.len() >= suffix.len()
        && eq_ignore_ascii_case_bytes(&haystack[haystack.len() - suffix.len()..], suffix)
}

fn starts_with_delimited_ci(haystack: &[u8], prefix: &[u8], sep: u8) -> bool {
    if !starts_with_ignore_ascii_case_bytes(haystack, prefix) {
        return false;
    }
    haystack.len() == prefix.len() || haystack[prefix.len()] == sep
}

fn starts_with_delimited_exact(haystack: &[u8], prefix: &[u8], sep: u8) -> bool {
    if !haystack.starts_with(prefix) {
        return false;
    }
    haystack.len() == prefix.len() || haystack[prefix.len()] == sep
}

fn starts_with_package_stem_ci(pkg: &[u8], stem: &[u8]) -> bool {
    if !starts_with_ignore_ascii_case_bytes(pkg, stem) {
        return false;
    }
    pkg.len() == stem.len()
        || pkg[stem.len()].is_ascii_digit()
        || matches!(pkg[stem.len()], b'-' | b'.' | b'_' | b':' | b'+' | b'~')
}

const PROTECTED_SERVICE_STEMS: &[&[u8]] = &[
    // Linux / POSIX authentication, privilege, firewall, audit, LSM, init, container, and agent daemons.
    b"sshd",
    b"ssh",
    b"sudo",
    b"polkit",
    b"auditd",
    b"firewalld",
    b"ufw",
    b"nftables",
    b"iptables",
    b"apparmor",
    b"selinux",
    b"dbus",
    b"muniod",
    b"munio-host-adapter",
    b"munio-agent",
    b"cron",
    b"crond",
    b"getty",
    b"emergency",
    b"rescue",
    b"rsyslog",
    b"syslog",
    b"syslog-ng",
    b"syslogd",
    b"sssd",
    b"winbind",
    b"nscd",
    b"docker",
    b"containerd",
    b"crio",
    b"podman",
    b"kubelet",
    b"fail2ban",
    b"clamav",
    b"osqueryd",
    b"falco",
    // Windows core security, identity, firewall, RPC, update, and remote-management services.
    b"windefend",
    b"wdnissvc",
    b"sense",
    b"securityhealthservice",
    b"mpssvc",
    b"bfe",
    b"eventlog",
    b"samss",
    b"netlogon",
    b"lsm",
    b"lsass",
    b"rpcss",
    b"dcomlaunch",
    b"plugplay",
    b"schedule",
    b"termservice",
    b"winrm",
    b"trustedinstaller",
    b"wuauserv",
    b"cryptsvc",
    b"keyiso",
    b"vaultsvc",
    b"dnscache",
    b"lanmanserver",
    b"lanmanworkstation",
    b"bits",
    b"wsearch",
    b"w32time",
    b"appidsvc",
    b"appinfo",
    b"profsvc",
    b"usermanager",
    b"gpsvc",
    b"iphlpsvc",
    b"ikeext",
    b"policyagent",
    b"remoteregistry",
    b"sessionenv",
    b"umrdpservice",
    b"wscsvc",
    b"msdtc",
    b"vss",
    b"ntds",
    b"kdc",
    // macOS core security, trust, directory, and launch daemons.
    b"launchd",
    b"opendirectoryd",
    b"securityd",
    b"trustd",
    b"socketfilterfw",
    b"endpointsecurityd",
    b"syspolicyd",
    b"tccd",
    b"configd",
    b"mdnsresponder",
    b"sshd-keygen-wrapper",
];

const PROTECTED_PACKAGE_STEMS: &[&[u8]] = &[
    // Kernel, boot, init, and system bus.
    b"linux-image",
    b"linux-headers",
    b"linux-modules",
    b"linux-firmware",
    b"kernel",
    b"systemd",
    b"initramfs",
    b"dracut",
    b"grub",
    b"shim",
    b"efibootmgr",
    b"dbus",
    // Core libc, TLS/cryptography, and trust anchors.
    b"glibc",
    b"libc6",
    b"libc",
    b"musl",
    b"openssl",
    b"libssl",
    b"libcrypto",
    b"gnutls",
    b"nss",
    b"ca-certificates",
    b"gpg",
    b"gnupg",
    // Authentication, privilege escalation, LSM, firewall, and audit.
    b"openssh",
    b"sudo",
    b"doas",
    b"pam",
    b"libpam",
    b"polkit",
    b"policykit",
    b"audit",
    b"auditd",
    b"apparmor",
    b"selinux",
    b"libselinux",
    b"firewalld",
    b"nftables",
    b"iptables",
    b"ufw",
    b"shadow",
    b"passwd",
    // Core shells, utilities, and OS package managers.
    b"bash",
    b"dash",
    b"zsh",
    b"coreutils",
    b"util-linux",
    b"dpkg",
    b"apt",
    b"rpm",
    b"dnf",
    b"yum",
    b"apk-tools",
    b"pacman",
    b"zypper",
    b"winget",
    b"chocolatey",
    b"homebrew",
    // Agent self-protection and OS security suites.
    b"munio",
    b"muniod",
    b"microsoft.windows",
    b"microsoft.defender",
    b"windows-defender",
    b"windows.defender",
];

fn is_protected_service_name_bytes(bytes: &[u8]) -> bool {
    if starts_with_ignore_ascii_case_bytes(bytes, b"systemd-")
        || starts_with_ignore_ascii_case_bytes(bytes, b"com.apple.")
        || starts_with_ignore_ascii_case_bytes(bytes, b"org.freedesktop.")
    {
        return true;
    }
    let stem_end = bytes
        .iter()
        .position(|&b| matches!(b, b'.' | b'@' | b':'))
        .unwrap_or(bytes.len());
    let stem = &bytes[..stem_end];
    PROTECTED_SERVICE_STEMS
        .iter()
        .any(|target| eq_ignore_ascii_case_bytes(stem, target))
}

/// Return `true` when `service_name` targets a protected OS, authentication, firewall, audit,
/// security, or agent service that may never be mutated or probed via host-adapter commands.
#[must_use]
pub fn is_protected_service_name(service_name: &str) -> bool {
    is_protected_service_name_bytes(service_name.as_bytes())
}

fn is_protected_package_name_bytes(bytes: &[u8]) -> bool {
    PROTECTED_PACKAGE_STEMS
        .iter()
        .any(|stem| starts_with_package_stem_ci(bytes, stem))
}

/// Return `true` when `package_name` targets a protected core OS, kernel, cryptography,
/// authentication, package-manager, or agent package.
#[must_use]
pub fn is_protected_package_name(package_name: &str) -> bool {
    is_protected_package_name_bytes(package_name.as_bytes())
}

/// Return the canonical hive tag for non-protected Windows Registry hives.
///
/// `HKCR`/`HKEY_CLASSES_ROOT` and unknown hives intentionally return `None` so every caller
/// (protection checks, prefix matching, and deduplication) fails closed without dead branches.
fn canonical_registry_hive_tag(hive: &[u8]) -> Option<&'static [u8]> {
    if eq_ignore_ascii_case_bytes(hive, b"HKLM")
        || eq_ignore_ascii_case_bytes(hive, b"HKEY_LOCAL_MACHINE")
    {
        Some(b"hklm")
    } else if eq_ignore_ascii_case_bytes(hive, b"HKCU")
        || eq_ignore_ascii_case_bytes(hive, b"HKEY_CURRENT_USER")
    {
        Some(b"hkcu")
    } else if eq_ignore_ascii_case_bytes(hive, b"HKU")
        || eq_ignore_ascii_case_bytes(hive, b"HKEY_USERS")
    {
        Some(b"hku")
    } else if eq_ignore_ascii_case_bytes(hive, b"HKCC")
        || eq_ignore_ascii_case_bytes(hive, b"HKEY_CURRENT_CONFIG")
    {
        Some(b"hkcc")
    } else {
        None
    }
}

const PROTECTED_SYSCTL_PREFIXES: &[&[u8]] = &[
    b"kernel.core_pattern",
    b"kernel.modprobe",
    b"kernel.hotplug",
    b"kernel.poweroff_cmd",
    b"kernel.usermodehelper",
    b"kernel.kexec_load_disabled",
    b"kernel.modules_disabled",
    b"kernel.sysrq",
    b"kernel.unprivileged_bpf_disabled",
    b"kernel.yama",
    b"kernel.kptr_restrict",
    b"kernel.dmesg_restrict",
    b"kernel.lsm",
    b"fs.suid_dumpable",
    b"vm.mmap_min_addr",
    b"user.max_user_namespaces",
];

const PROTECTED_REGISTRY_SUBKEY_PREFIXES: &[&[u8]] = &[
    b"SAM",
    b"SECURITY",
    b"BCD00000000",
    b"Environment",
    b"SYSTEM\\Select",
    b"SYSTEM\\Setup",
    b"SYSTEM\\WPA",
    b"SYSTEM\\CurrentControlSet\\Services",
    b"SYSTEM\\CurrentControlSet\\Control\\Lsa",
    b"SYSTEM\\CurrentControlSet\\Control\\SecurityProviders",
    b"SYSTEM\\CurrentControlSet\\Control\\Session_Manager",
    b"SYSTEM\\CurrentControlSet\\Control\\SafeBoot",
    b"SYSTEM\\CurrentControlSet\\Control\\Print",
    b"SYSTEM\\CurrentControlSet\\Control\\NetworkProvider",
    b"SOFTWARE\\Classes",
    b"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System",
    b"SOFTWARE\\Policies\\Microsoft\\WindowsDefender",
    b"SOFTWARE\\Policies\\Microsoft\\Windows Defender",
];

const PROTECTED_REGISTRY_SEGMENTS: &[&[u8]] = &[
    b"Run",
    b"RunOnce",
    b"RunServices",
    b"RunServicesOnce",
    b"RunOnceEx",
    b"Winlogon",
    b"AppInit_DLLs",
    b"ImageFileExecutionOptions",
    b"Lsa",
    b"SecurityProviders",
    b"WDigest",
    b"WindowsDefender",
    b"DisableAntiSpyware",
    b"DisableRealtimeMonitoring",
    b"EnableLUA",
    b"ShellExecuteHooks",
];

const OVERLY_BROAD_REGISTRY_SUBKEYS: &[&[u8]] = &[
    b"SOFTWARE\\Microsoft",
    b"SOFTWARE\\Policies",
    b"SOFTWARE\\WOW6432Node",
    b"SYSTEM\\CurrentControlSet",
    b"SYSTEM\\CurrentControlSet\\Control",
];

const PROTECTED_DEFAULTS_DOMAINS: &[&[u8]] = &[
    b"com.apple.loginwindow",
    b"com.apple.security",
    b"com.apple.alf",
    b"com.apple.LaunchServices",
    b"com.apple.authorization",
    b"com.apple.RemoteManagement",
    b"com.apple.RemoteDesktop",
    b"com.apple.sshd",
];

const PROTECTED_DEFAULTS_KEYS: &[&[u8]] = &[
    b"LoginHook",
    b"LogoutHook",
    b"StartupItems",
    b"AutoLoginUser",
    b"AssessmentEnabled",
    b"DisableGatekeeper",
    b"AllowIdentifiedDevelopers",
];

const PROTECTED_PAM_SERVICES: &[&[u8]] = &[
    b"system-auth",
    b"system-auth-ac",
    b"password-auth",
    b"password-auth-ac",
    b"common-auth",
    b"common-account",
    b"common-session",
    b"common-session-noninteractive",
    b"common-password",
    b"system-login",
    b"system-local-login",
    b"system-remote-login",
    b"system-services",
    b"postlogin",
    b"postlogin-ac",
    b"fingerprint-auth",
    b"fingerprint-auth-ac",
    b"smartcard-auth",
    b"smartcard-auth-ac",
    b"sudo",
    b"sudo-i",
    b"sudo_local",
    b"su",
    b"su-l",
    b"su-local",
    b"doas",
    b"sshd",
    b"login",
    b"polkit-1",
    b"authorization",
    b"passwd",
    b"runuser",
    b"runuser-l",
    b"systemd-user",
    b"gdm-password",
    b"gdm-autologin",
    b"lightdm",
    b"sddm",
    b"cron",
    b"crond",
    b"atd",
    b"chfn",
    b"chsh",
    b"chpasswd",
    b"chgpasswd",
    b"newusers",
    b"cockpit",
    b"vlock",
    b"screensaver",
    b"ppp",
    b"vsftpd",
    b"proftpd",
    b"rsh",
    b"rlogin",
    b"rexec",
    b"other",
];

const PROTECTED_PAM_SETTINGS: &[&[u8]] = &[
    b"pam_exec",
    b"pam_permit",
    b"pam_rootok",
    b"pam_env",
    b"pam_script",
    b"pam_python",
    b"pam_succeed_if",
    b"pam_debug",
    b"pam_echo",
    b"pam_listfile",
    b"pam_localuser",
    b"pam_shells",
    b"pam_wheel",
    b"pam_unix",
    b"pam_sss",
    b"pam_krb5",
    b"pam_ldap",
    b"pam_winbind",
    b"nullok",
    b"nullok_secure",
    b"use_first_pass",
    b"trust",
    b"sufficient",
    b"optional",
    b"include",
    b"substack",
    b"nopasswd",
    b"bypass",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SystemdUnitKind {
    Service,
    Socket,
    Timer,
    Scope,
    Slice,
}

const ALLOWED_SYSTEMD_RESOURCE_DIRECTIVES: &[&[u8]] = &[
    b"CPUQuota",
    b"CPUWeight",
    b"StartupCPUWeight",
    b"MemoryAccounting",
    b"MemoryMin",
    b"MemoryLow",
    b"MemoryHigh",
    b"MemoryMax",
    b"MemorySwapMax",
    b"TasksAccounting",
    b"TasksMax",
    b"IOAccounting",
    b"IOWeight",
    b"StartupIOWeight",
    b"IPAccounting",
];

const ALLOWED_SYSTEMD_SERVICE_DIRECTIVES: &[&[u8]] = &[
    b"Restart",
    b"RestartSec",
    b"RestartSteps",
    b"RestartMaxDelaySec",
    b"StartLimitIntervalSec",
    b"StartLimitBurst",
    b"TimeoutStartSec",
    b"TimeoutStopSec",
    b"TimeoutAbortSec",
    b"RuntimeMaxSec",
    b"WatchdogSec",
    b"LimitNOFILE",
    b"LimitNPROC",
    b"LimitCORE",
    b"LimitAS",
    b"LimitMEMLOCK",
    b"OOMScoreAdjust",
    b"Nice",
    b"LogLevelMax",
    b"LogRateLimitIntervalSec",
    b"LogRateLimitBurst",
    b"SyslogLevel",
    b"SyslogLevelPrefix",
];

const ALLOWED_SYSTEMD_SOCKET_DIRECTIVES: &[&[u8]] = &[
    b"Backlog",
    b"KeepAlive",
    b"KeepAliveTimeSec",
    b"KeepAliveIntervalSec",
    b"KeepAliveProbes",
    b"NoDelay",
    b"ReceiveBuffer",
    b"SendBuffer",
    b"MaxConnections",
    b"MaxConnectionsPerSource",
    b"TimeoutSec",
    b"TriggerLimitIntervalSec",
    b"TriggerLimitBurst",
    b"DeferAcceptSec",
];

const ALLOWED_SYSTEMD_TIMER_DIRECTIVES: &[&[u8]] = &[
    b"OnActiveSec",
    b"OnBootSec",
    b"OnStartupSec",
    b"OnUnitActiveSec",
    b"OnUnitInactiveSec",
    b"OnCalendar",
    b"AccuracySec",
    b"RandomizedDelaySec",
    b"FixedRandomDelay",
    b"Persistent",
    b"WakeSystem",
    b"RemainAfterElapse",
];

const PROTECTED_FIREWALL_TOKENS: &[&[u8]] = &[
    b"disable",
    b"flush",
    b"flush-all",
    b"reset",
    b"allow-all",
    b"accept-all",
    b"permit-all",
    b"bypass",
    b"default-accept",
    b"unrestricted",
];

const PROTECTED_AUDIT_TOKENS: &[&[u8]] = &[
    b"disable",
    b"delete-all",
    b"flush",
    b"flush-all",
    b"clear",
    b"reset",
    b"immutable-off",
    b"unlock",
    b"ignore-all",
    b"never-audit",
    b"bypass",
];

fn has_delimited_segment_in(bytes: &[u8], sep: u8, targets: &[&[u8]]) -> bool {
    let mut start = 0usize;
    for idx in 0..=bytes.len() {
        if idx == bytes.len() || bytes[idx] == sep {
            let seg = &bytes[start..idx];
            if targets
                .iter()
                .any(|target| eq_ignore_ascii_case_bytes(seg, target))
            {
                return true;
            }
            start = idx + 1;
        }
    }
    false
}

fn has_backslash_segment_in(bytes: &[u8], targets: &[&[u8]]) -> bool {
    has_delimited_segment_in(bytes, b'\\', targets)
}

fn has_dot_segment_in(bytes: &[u8], targets: &[&[u8]]) -> bool {
    has_delimited_segment_in(bytes, b'.', targets)
}

fn is_numbered_control_set_segment(seg: &[u8]) -> bool {
    const PREFIX: &[u8] = b"ControlSet";
    seg.len() > PREFIX.len()
        && starts_with_ignore_ascii_case_bytes(seg, PREFIX)
        && seg[PREFIX.len()..].iter().all(u8::is_ascii_digit)
}

fn strip_software_wow64_prefix(subkey: &[u8]) -> Option<&[u8]> {
    const WOW64_PREFIX: &[u8] = b"SOFTWARE\\WOW6432Node\\";
    if starts_with_ignore_ascii_case_bytes(subkey, WOW64_PREFIX) {
        Some(&subkey[WOW64_PREFIX.len()..])
    } else {
        None
    }
}

fn is_protected_registry_subkey(subkey: &[u8]) -> bool {
    if let Some(first_sep) = find_byte(subkey, b'\\')
        && eq_ignore_ascii_case_bytes(&subkey[..first_sep], b"SYSTEM")
    {
        let rest = &subkey[first_sep + 1..];
        let second_seg = match find_byte(rest, b'\\') {
            Some(pos) => &rest[..pos],
            None => rest,
        };
        if is_numbered_control_set_segment(second_seg) {
            return true;
        }
    }
    if let Some(wow_rest) = strip_software_wow64_prefix(subkey)
        && PROTECTED_REGISTRY_SUBKEY_PREFIXES.iter().any(|prefix| {
            starts_with_ignore_ascii_case_bytes(prefix, b"SOFTWARE\\")
                && starts_with_delimited_ci(wow_rest, &prefix[b"SOFTWARE\\".len()..], b'\\')
        })
    {
        return true;
    }
    PROTECTED_REGISTRY_SUBKEY_PREFIXES
        .iter()
        .any(|prefix| starts_with_delimited_ci(subkey, prefix, b'\\'))
        || has_backslash_segment_in(subkey, PROTECTED_REGISTRY_SEGMENTS)
}

fn is_overly_broad_registry_subkey(subkey: &[u8]) -> bool {
    if let Some(wow_rest) = strip_software_wow64_prefix(subkey)
        && OVERLY_BROAD_REGISTRY_SUBKEYS.iter().any(|broad| {
            starts_with_ignore_ascii_case_bytes(broad, b"SOFTWARE\\")
                && eq_ignore_ascii_case_bytes(wow_rest, &broad[b"SOFTWARE\\".len()..])
        })
    {
        return true;
    }
    OVERLY_BROAD_REGISTRY_SUBKEYS
        .iter()
        .any(|broad| eq_ignore_ascii_case_bytes(subkey, broad))
}

fn parse_systemd_unit_kind(unit: &[u8]) -> Option<SystemdUnitKind> {
    if unit.len() > b".service".len() && ends_with_ignore_ascii_case_bytes(unit, b".service") {
        Some(SystemdUnitKind::Service)
    } else if unit.len() > b".socket".len() && ends_with_ignore_ascii_case_bytes(unit, b".socket") {
        Some(SystemdUnitKind::Socket)
    } else if unit.len() > b".timer".len() && ends_with_ignore_ascii_case_bytes(unit, b".timer") {
        Some(SystemdUnitKind::Timer)
    } else if unit.len() > b".scope".len() && ends_with_ignore_ascii_case_bytes(unit, b".scope") {
        Some(SystemdUnitKind::Scope)
    } else if unit.len() > b".slice".len() && ends_with_ignore_ascii_case_bytes(unit, b".slice") {
        Some(SystemdUnitKind::Slice)
    } else {
        None
    }
}

fn is_allowed_systemd_directive_for_unit(kind: SystemdUnitKind, setting: &[u8]) -> bool {
    let matches_any = |list: &[&[u8]]| {
        list.iter()
            .any(|allowed| eq_ignore_ascii_case_bytes(setting, allowed))
    };
    match kind {
        SystemdUnitKind::Service => {
            matches_any(ALLOWED_SYSTEMD_SERVICE_DIRECTIVES)
                || matches_any(ALLOWED_SYSTEMD_RESOURCE_DIRECTIVES)
        }
        SystemdUnitKind::Socket => matches_any(ALLOWED_SYSTEMD_SOCKET_DIRECTIVES),
        SystemdUnitKind::Timer => matches_any(ALLOWED_SYSTEMD_TIMER_DIRECTIVES),
        SystemdUnitKind::Scope | SystemdUnitKind::Slice => {
            matches_any(ALLOWED_SYSTEMD_RESOURCE_DIRECTIVES)
        }
    }
}

fn is_protected_systemd_unit_bytes(unit: &[u8]) -> bool {
    is_protected_service_name_bytes(unit)
}

fn is_protected_token_pair(bytes: &[u8], protected: &[&[u8]]) -> bool {
    if let Some((scope, rule)) = split_exact_single_colon(bytes) {
        has_dot_segment_in(scope, protected) || has_dot_segment_in(rule, protected)
    } else {
        has_dot_segment_in(bytes, protected)
    }
}

fn is_protected_policy_setting_key_bytes(backend: PolicyBackendKind, bytes: &[u8]) -> bool {
    match backend {
        PolicyBackendKind::Sysctl => PROTECTED_SYSCTL_PREFIXES
            .iter()
            .any(|prefix| starts_with_delimited_ci(bytes, prefix, b'.')),
        PolicyBackendKind::Registry => {
            let Some(first_sep) = find_byte(bytes, b'\\') else {
                return true;
            };
            let hive = &bytes[..first_sep];
            let subkey = &bytes[first_sep + 1..];
            let Some(hive_tag) = canonical_registry_hive_tag(hive) else {
                return true;
            };
            if hive_tag == b"hku" {
                let (sid_seg, rest_opt) = match find_byte(subkey, b'\\') {
                    Some(pos) => (&subkey[..pos], Some(&subkey[pos + 1..])),
                    None => (subkey, None),
                };
                if ends_with_ignore_ascii_case_bytes(sid_seg, b"_Classes") {
                    return true;
                }
                if let Some(rest) = rest_opt
                    && is_protected_registry_subkey(rest)
                {
                    return true;
                }
            }
            is_protected_registry_subkey(subkey)
        }
        PolicyBackendKind::Defaults => {
            let Some((domain, key)) = split_exact_single_colon(bytes) else {
                return true;
            };
            PROTECTED_DEFAULTS_DOMAINS
                .iter()
                .any(|prefix| starts_with_delimited_ci(domain, prefix, b'.'))
                || PROTECTED_DEFAULTS_KEYS
                    .iter()
                    .any(|target| eq_ignore_ascii_case_bytes(key, target))
        }
        PolicyBackendKind::Pam => {
            let Some((service, setting)) = split_exact_single_colon(bytes) else {
                return true;
            };
            PROTECTED_PAM_SERVICES
                .iter()
                .any(|target| eq_ignore_ascii_case_bytes(service, target))
                || has_dot_segment_in(setting, PROTECTED_PAM_SETTINGS)
        }
        PolicyBackendKind::SystemdUnit => {
            let Some((unit, setting)) = split_exact_single_colon(bytes) else {
                return true;
            };
            let Some(unit_kind) = parse_systemd_unit_kind(unit) else {
                return true;
            };
            is_protected_systemd_unit_bytes(unit)
                || !is_allowed_systemd_directive_for_unit(unit_kind, setting)
        }
        PolicyBackendKind::FirewallRule => {
            is_protected_token_pair(bytes, PROTECTED_FIREWALL_TOKENS)
        }
        PolicyBackendKind::AuditRule => is_protected_token_pair(bytes, PROTECTED_AUDIT_TOKENS),
    }
}

/// Return `true` when `setting_key` targets a backend-specific protected execution hook,
/// persistence location, security control, or sensitive authentication service.
#[must_use]
pub fn is_protected_policy_setting_key(backend: PolicyBackendKind, setting_key: &str) -> bool {
    is_protected_policy_setting_key_bytes(backend, setting_key.as_bytes())
}

fn is_safe_policy_setting_prefix_bytes(backend: PolicyBackendKind, bytes: &[u8]) -> bool {
    if bytes.is_empty() || bytes.len() > MAX_POLICY_SETTING_KEY_LEN {
        return false;
    }
    match backend {
        PolicyBackendKind::Sysctl | PolicyBackendKind::Registry => {
            is_safe_policy_setting_key_bytes(backend, bytes)
        }
        PolicyBackendKind::Defaults => {
            if has_byte(bytes, b':') {
                is_safe_policy_setting_key_bytes(backend, bytes)
            } else {
                is_dot_separated_ident_segments(bytes, 2)
            }
        }
        PolicyBackendKind::Pam => {
            if has_byte(bytes, b':') {
                is_safe_policy_setting_key_bytes(backend, bytes)
            } else {
                is_dot_separated_ident_segments(bytes, 1)
            }
        }
        PolicyBackendKind::SystemdUnit => {
            if has_byte(bytes, b':') {
                is_safe_policy_setting_key_bytes(backend, bytes)
            } else {
                is_safe_systemd_unit_token(bytes)
            }
        }
        PolicyBackendKind::FirewallRule | PolicyBackendKind::AuditRule => {
            is_safe_policy_setting_key_bytes(backend, bytes)
        }
    }
}

fn is_overly_broad_policy_prefix_bytes(backend: PolicyBackendKind, bytes: &[u8]) -> bool {
    if backend != PolicyBackendKind::Registry {
        return false;
    }
    let Some(first_sep) = find_byte(bytes, b'\\') else {
        return true;
    };
    let hive = &bytes[..first_sep];
    let subkey = &bytes[first_sep + 1..];
    if canonical_registry_hive_tag(hive) == Some(b"hku")
        && let Some(sid_sep) = find_byte(subkey, b'\\')
    {
        let rest = &subkey[sid_sep + 1..];
        if eq_ignore_ascii_case_bytes(rest, b"SOFTWARE")
            || eq_ignore_ascii_case_bytes(rest, b"SYSTEM")
            || is_overly_broad_registry_subkey(rest)
        {
            return true;
        }
    }
    is_overly_broad_registry_subkey(subkey)
}

fn is_protected_policy_setting_prefix_bytes(backend: PolicyBackendKind, bytes: &[u8]) -> bool {
    match backend {
        PolicyBackendKind::Defaults if !has_byte(bytes, b':') => PROTECTED_DEFAULTS_DOMAINS
            .iter()
            .any(|prefix| starts_with_delimited_ci(bytes, prefix, b'.')),
        PolicyBackendKind::Pam if !has_byte(bytes, b':') => PROTECTED_PAM_SERVICES
            .iter()
            .any(|target| eq_ignore_ascii_case_bytes(bytes, target)),
        PolicyBackendKind::SystemdUnit if !has_byte(bytes, b':') => {
            parse_systemd_unit_kind(bytes).is_none() || is_protected_systemd_unit_bytes(bytes)
        }
        _ => is_protected_policy_setting_key_bytes(backend, bytes),
    }
}

fn policy_prefix_matches_key_bytes(backend: PolicyBackendKind, prefix: &[u8], key: &[u8]) -> bool {
    match backend {
        PolicyBackendKind::Sysctl => starts_with_delimited_exact(key, prefix, b'.'),
        PolicyBackendKind::Registry => {
            let (Some(p_sep), Some(k_sep)) = (find_byte(prefix, b'\\'), find_byte(key, b'\\'))
            else {
                return false;
            };
            let Some(p_hive) = canonical_registry_hive_tag(&prefix[..p_sep]) else {
                return false;
            };
            let Some(k_hive) = canonical_registry_hive_tag(&key[..k_sep]) else {
                return false;
            };
            p_hive == k_hive
                && starts_with_delimited_ci(&key[k_sep + 1..], &prefix[p_sep + 1..], b'\\')
        }
        PolicyBackendKind::Defaults
        | PolicyBackendKind::Pam
        | PolicyBackendKind::SystemdUnit
        | PolicyBackendKind::FirewallRule
        | PolicyBackendKind::AuditRule => {
            if has_byte(prefix, b':') {
                starts_with_delimited_exact(key, prefix, b'.')
            } else {
                starts_with_delimited_exact(key, prefix, b':')
            }
        }
    }
}

fn normalized_policy_prefix_dedup_key(prefix: &PolicySettingPrefix) -> (PolicyBackendKind, String) {
    let normalized = if prefix.backend_kind == PolicyBackendKind::Registry
        && let Some(sep) = prefix.raw.find('\\')
        && let Some(hive) = canonical_registry_hive_tag(&prefix.raw.as_bytes()[..sep])
    {
        let mut out = String::from_utf8_lossy(hive).into_owned();
        out.push_str(&prefix.raw[sep..].to_ascii_lowercase());
        out
    } else {
        prefix.raw.clone()
    };
    (prefix.backend_kind, normalized)
}

fn parse_policy_postcondition_subject_str(raw: &str) -> Option<(PolicyBackendKind, &str)> {
    let pos = find_byte(raw.as_bytes(), b':')?;
    let backend = PolicyBackendKind::parse(&raw[..pos])?;
    let setting_key = &raw[pos + 1..];
    if !is_safe_policy_setting_key_for_backend(backend, setting_key) {
        return None;
    }
    Some((backend, setting_key))
}

fn is_safe_non_file_postcondition_subject_bytes(
    kind: PostconditionCheckKind,
    bytes: &[u8],
) -> bool {
    if bytes.is_empty() || bytes.len() > MAX_POSTCONDITION_SUBJECT_LEN {
        return false;
    }
    match kind {
        PostconditionCheckKind::FileDigest => false,
        PostconditionCheckKind::PackageVersion => is_safe_package_token_bytes(bytes),
        PostconditionCheckKind::ServiceState => is_safe_service_name_bytes(bytes),
        PostconditionCheckKind::PolicySetting => {
            let Some(pos) = find_byte(bytes, b':') else {
                return false;
            };
            let backend_raw = &bytes[..pos];
            let setting_key = &bytes[pos + 1..];
            let Some(backend) = PolicyBackendKind::parse_bytes(backend_raw) else {
                return false;
            };
            is_safe_policy_setting_key_bytes(backend, setting_key)
        }
        PostconditionCheckKind::BootGeneration | PostconditionCheckKind::FactAssertion => {
            is_dot_separated_ident_segments(bytes, 1)
        }
    }
}

fn is_safe_postcondition_subject_for_kind(kind: PostconditionCheckKind, raw: &str) -> bool {
    match kind {
        PostconditionCheckKind::FileDigest => validate_host_file_path_str(raw).is_ok(),
        other => is_safe_non_file_postcondition_subject_bytes(other, raw.as_bytes()),
    }
}

fn has_ascii_control_bytes(raw: &str) -> bool {
    raw.bytes().any(|b| b < 0x20 || b == 0x7F)
}

fn validate_policy_json_value(
    value: &JsonValue,
    depth: usize,
    node_count: &mut usize,
) -> Result<(), HostError> {
    if depth > MAX_POLICY_VALUE_DEPTH {
        return Err(HostError::InvalidCommandParams(
            "policy desired_value exceeds maximum nesting depth",
        ));
    }
    *node_count = node_count.saturating_add(1);
    if *node_count > MAX_POLICY_VALUE_NODES {
        return Err(HostError::InvalidCommandParams(
            "policy desired_value exceeds maximum node count",
        ));
    }
    match value {
        JsonValue::Null | JsonValue::Bool(_) | JsonValue::Int(_) => Ok(()),
        JsonValue::String(s) => {
            if s.len() > MAX_POLICY_STRING_LEN || has_ascii_control_bytes(s) {
                return Err(HostError::InvalidCommandParams(
                    "policy desired_value string exceeds bounds or contains control bytes",
                ));
            }
            Ok(())
        }
        JsonValue::Array(items) => {
            for item in items {
                validate_policy_json_value(item, depth + 1, node_count)?;
            }
            Ok(())
        }
        JsonValue::Object(map) => {
            for (k, v) in map {
                if k.is_empty() || k.len() > MAX_POLICY_STRING_LEN || has_ascii_control_bytes(k) {
                    return Err(HostError::InvalidCommandParams(
                        "policy desired_value object key is empty, oversized, or contains control bytes",
                    ));
                }
                validate_policy_json_value(v, depth + 1, node_count)?;
            }
            Ok(())
        }
    }
}

fn is_windows_reserved_device_name(segment: &[u8]) -> bool {
    let raw_stem = match segment.iter().position(|&c| c == b'.') {
        Some(pos) => &segment[..pos],
        None => segment,
    };
    // Win32 strips trailing ASCII spaces from the stem before an extension (for example `CON .txt`).
    let mut b = raw_stem;
    while let Some((&b' ', rest)) = b.split_last() {
        b = rest;
    }
    match b.len() {
        3 => matches!(
            [
                b[0].to_ascii_uppercase(),
                b[1].to_ascii_uppercase(),
                b[2].to_ascii_uppercase(),
            ],
            [b'C', b'O', b'N'] | [b'P', b'R', b'N'] | [b'A', b'U', b'X'] | [b'N', b'U', b'L']
        ),
        4 => {
            matches!(
                [
                    b[0].to_ascii_uppercase(),
                    b[1].to_ascii_uppercase(),
                    b[2].to_ascii_uppercase(),
                ],
                [b'C', b'O', b'M'] | [b'L', b'P', b'T']
            ) && (b'1'..=b'9').contains(&b[3])
        }
        // UTF-8 superscript variants documented as reserved in every Windows directory:
        // COM¹/COM²/COM³ and LPT¹/LPT²/LPT³ (U+00B9 = C2 B9, U+00B2 = C2 B2, U+00B3 = C2 B3).
        5 => {
            matches!(
                [
                    b[0].to_ascii_uppercase(),
                    b[1].to_ascii_uppercase(),
                    b[2].to_ascii_uppercase(),
                ],
                [b'C', b'O', b'M'] | [b'L', b'P', b'T']
            ) && matches!([b[3], b[4]], [0xC2, 0xB9] | [0xC2, 0xB2] | [0xC2, 0xB3])
        }
        // Win32 console device aliases documented by CreateFile (`CONIN$`, `CONOUT$`).
        6 => matches!(
            [
                b[0].to_ascii_uppercase(),
                b[1].to_ascii_uppercase(),
                b[2].to_ascii_uppercase(),
                b[3].to_ascii_uppercase(),
                b[4].to_ascii_uppercase(),
                b[5],
            ],
            [b'C', b'O', b'N', b'I', b'N', b'$']
        ),
        7 => matches!(
            [
                b[0].to_ascii_uppercase(),
                b[1].to_ascii_uppercase(),
                b[2].to_ascii_uppercase(),
                b[3].to_ascii_uppercase(),
                b[4].to_ascii_uppercase(),
                b[5].to_ascii_uppercase(),
                b[6],
            ],
            [b'C', b'O', b'N', b'O', b'U', b'T', b'$']
        ),
        _ => false,
    }
}

fn normalized_root_dedup_key(root: &HostManagedRoot) -> (HostPathKind, String) {
    match root.kind() {
        HostPathKind::PosixAbsolute => (root.kind(), root.as_str().to_owned()),
        HostPathKind::WindowsDriveAbsolute => (root.kind(), root.as_str().to_ascii_lowercase()),
    }
}

const PROTECTED_UNIVERSAL_SEGMENTS: &[&str] = &[".ssh", ".gnupg"];

const PROTECTED_POSIX_TOP_LEVEL: &[&str] = &[
    "proc",
    "sys",
    "dev",
    "boot",
    "system",
    "bin",
    "sbin",
    "lib",
    "lib32",
    "lib64",
    "libx32",
    "root",
    "applications",
];

const PROTECTED_USR_SUBTREES: &[&str] = &[
    "bin", "sbin", "lib", "lib32", "lib64", "libx32", "libexec", "include",
];

const PROTECTED_USR_SHARE_SUBTREES: &[&str] = &["polkit-1", "dbus-1"];

const PROTECTED_ETC_SUBTREES: &[&str] = &[
    // Credentials, authentication, and privilege escalation.
    "shadow",
    "shadow-",
    "gshadow",
    "gshadow-",
    "passwd",
    "passwd-",
    "group",
    "group-",
    "master.passwd",
    "pwd.db",
    "spwd.db",
    "opasswd",
    "pam.d",
    "pam.conf",
    "security",
    "polkit-1",
    "krb5.keytab",
    "krb5.conf",
    "krb5.conf.d",
    "login.defs",
    "shells",
    "nsswitch.conf",
    "subuid",
    "subgid",
    "sudo.conf",
    "doas.conf",
    "doas.d",
    // Remote access, SSH, TLS trust stores, and cryptographic material.
    "ssh",
    "ssl",
    "pki",
    "ca-certificates",
    "ca-certificates.conf",
    "tls",
    "gnupg",
    "ipsec.d",
    "wireguard",
    // Init, service managers, scheduled jobs, shell startup, linker, and kernel policy.
    "crontab",
    "anacrontab",
    "at.allow",
    "at.deny",
    "systemd",
    "init.d",
    "init",
    "rc.local",
    "rc.d",
    "rc0.d",
    "rc1.d",
    "rc2.d",
    "rc3.d",
    "rc4.d",
    "rc5.d",
    "rc6.d",
    "rcs.d",
    "profile",
    "profile.d",
    "bash.bashrc",
    "bashrc",
    "zshrc",
    "zprofile",
    "zshenv",
    "environment",
    "modprobe.d",
    "modules",
    "modules-load.d",
    "sysctl.conf",
    "sysctl.d",
    "udev",
    "dbus-1",
    "fstab",
    "crypttab",
    "hosts",
    "hosts.allow",
    "hosts.deny",
    "resolv.conf",
    "audit",
    "selinux",
    "apparmor",
    "apparmor.d",
    "logrotate.d",
    "logrotate.conf",
    "update-motd.d",
    "NetworkManager",
    "xdg",
    "X11",
    "kernel",
    "initramfs-tools",
    "dracut.conf",
    "dracut.conf.d",
    "default",
    "bash_completion.d",
    "docker",
    "containers",
    "containerd",
    "kubernetes",
    "cni",
    "crio",
    "exports",
    "fail2ban",
    // OS package manager configuration and repository trust.
    "dpkg",
    "apt",
    "yum",
    "yum.repos.d",
    "dnf",
    "rpm",
    "pacman.d",
    "pacman.conf",
    "apk",
    "zypp",
];

const PROTECTED_VAR_TOP_SUBTREES: &[&str] = &["db", "root"];

const PROTECTED_VAR_SPOOL_SUBTREES: &[&str] = &["cron", "at", "anacron", "cups"];

const PROTECTED_VAR_LIB_SUBTREES: &[&str] = &[
    "dpkg",
    "rpm",
    "apt",
    "dnf",
    "yum",
    "pacman",
    "systemd",
    "polkit-1",
    "sudo",
    "dbus",
    "pam",
    "selinux",
    "apparmor",
    "ssh",
    "audit",
    "docker",
    "containerd",
    "kubelet",
];

const PROTECTED_RUNTIME_DAEMON_SUBTREES: &[&str] =
    &["systemd", "dbus", "docker.sock", "containerd"];

const PROTECTED_POSIX_USER_FILES: &[&str] = &[
    ".profile",
    ".bash_profile",
    ".bash_login",
    ".bash_logout",
    ".bash_aliases",
    ".bashrc",
    ".zshrc",
    ".zprofile",
    ".zshenv",
    ".zlogin",
    ".zlogout",
    ".cshrc",
    ".tcshrc",
    ".kshrc",
    ".shinit",
    ".xinitrc",
    ".xprofile",
    ".xsession",
    ".xsessionrc",
    ".pam_environment",
    ".login",
    ".logout",
    ".env",
    ".inputrc",
    ".gdbinit",
    ".pythonrc",
    ".pythonrc.py",
    ".netrc",
    "_netrc",
    ".npmrc",
    ".pypirc",
    ".yarnrc",
    ".yarnrc.yml",
    ".gitconfig",
    ".git-credentials",
    ".rhosts",
    ".shosts",
    ".forward",
    ".procmailrc",
    ".mailrc",
    ".curlrc",
    ".wgetrc",
    ".psqlrc",
    ".my.cnf",
    ".pgpass",
    ".hgrc",
    ".vimrc",
    ".exrc",
    ".tmux.conf",
    ".screenrc",
    ".vault-token",
    ".Xauthority",
    ".ICEauthority",
    ".dmrc",
    ".gtkrc-2.0",
];

const PROTECTED_POSIX_USER_DIRS: &[&str] = &[
    ".local",
    "bin",
    ".aws",
    ".kube",
    ".docker",
    ".cargo",
    ".rustup",
    ".azure",
    ".gcloud",
    ".terraform.d",
    ".pki",
    ".mozilla",
    ".chrome",
    ".password-store",
    ".nvm",
    ".pyenv",
    ".rbenv",
    ".asdf",
    ".mise",
    ".volta",
    ".sdkman",
    ".gradle",
    ".m2",
    ".composer",
    ".gem",
    ".bundle",
];

const PROTECTED_POSIX_USER_CONFIG_SUBTREES: &[&str] = &[
    "autostart",
    "systemd",
    "environment.d",
    "fish",
    "git",
    "gh",
    "gcloud",
    "helm",
    "op",
    "1Password",
    "Code",
    "nvim",
    "powershell",
    "nushell",
    "xonsh",
    "plasma-workspace",
    "lxsession",
    "openbox",
    "i3",
    "sway",
    "hypr",
    "xdg-desktop-portal",
    "fontconfig",
    "pip",
    "uv",
    "npm",
    "yarn",
    "cargo",
    "direnv",
    "mise",
    "atuin",
    "starship.toml",
    "tmux",
    "kitty",
    "alacritty",
    "wezterm",
];

const PROTECTED_POSIX_USER_LIBRARY_SUBTREES: &[&str] = &[
    "LaunchAgents",
    "LaunchDaemons",
    "Keychains",
    "StartupItems",
    "Preferences",
    "Scripts",
    "Services",
    "Workflows",
    "Automator",
    "ScriptingAdditions",
    "Internet Plug-Ins",
    "Mail",
    "Safari",
    "Cookies",
    "Group Containers",
    "Containers",
    "Security",
    "Accounts",
    "IdentityServices",
    "Input Methods",
];

const PROTECTED_WINDOWS_USER_SUBTREES: &[&str] = &[
    "AppData",
    "Application Data",
    "Local Settings",
    "Start Menu",
    "SendTo",
    "NetHood",
    "PrintHood",
    "Templates",
    "Cookies",
    "Recent",
    "Searches",
    "PowerShell",
    "WindowsPowerShell",
    ".aws",
    ".kube",
    ".docker",
    ".cargo",
    ".rustup",
    ".azure",
    ".gcloud",
    ".terraform.d",
    ".gitconfig",
    ".git-credentials",
    ".netrc",
    "_netrc",
    ".npmrc",
    ".pypirc",
    ".vault-token",
    "ntuser.ini",
    ".bashrc",
    ".bash_profile",
    ".profile",
    ".zshrc",
];

const PROTECTED_WINDOWS_USER_DOCUMENTS_SUBTREES: &[&str] = &["WindowsPowerShell", "PowerShell"];

const PROTECTED_MACOS_LIBRARY_SUBTREES: &[&str] = &[
    "LaunchDaemons",
    "LaunchAgents",
    "StartupItems",
    "PrivilegedHelperTools",
    "Extensions",
    "SystemExtensions",
    "Security",
    "Keychains",
    "DirectoryServices",
    "Managed Preferences",
    "Preferences",
    "Scripts",
    "Automator",
    "ScriptingAdditions",
];

const PROTECTED_WINDOWS_TOP_LEVEL: &[&str] = &[
    "Windows",
    "System Volume Information",
    "$Recycle.Bin",
    "Recovery",
    "Boot",
    "EFI",
    "MSOCache",
    "Config.Msi",
    "Program Files",
    "Program Files (x86)",
    "Documents and Settings",
];

const PROTECTED_WINDOWS_PROGRAMDATA_SUBTREES: &[&str] =
    &["Microsoft", "ssh", "Package Cache", "chocolatey"];

const PROTECTED_WINDOWS_BUILTIN_USERS: &[&str] = &[
    "Administrator",
    "Default",
    "Default User",
    "All Users",
    "Public",
];

const BROAD_POSIX_TOP_LEVEL: &[&str] = &[
    "etc", "usr", "var", "opt", "home", "tmp", "run", "srv", "mnt", "media", "private", "library",
    "users", "volumes",
];

const BROAD_POSIX_VAR_SUBTREES: &[&str] = &["lib", "log", "tmp", "run", "cache", "spool"];

const BROAD_POSIX_USR_SUBTREES: &[&str] = &["local", "share"];

const BROAD_POSIX_USR_LOCAL_SUBTREES: &[&str] = &["etc", "var", "share"];

const BROAD_WINDOWS_TOP_LEVEL: &[&str] = &["ProgramData", "Users", "PerfLogs"];

fn matches_any_ascii_ci(segment: &str, candidates: &[&str]) -> bool {
    candidates
        .iter()
        .any(|candidate| segment.eq_ignore_ascii_case(candidate))
}

fn has_prefix_ascii_ci(segment: &str, prefix: &str) -> bool {
    segment
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
}

fn is_protected_etc_entry(segment: &str) -> bool {
    matches_any_ascii_ci(segment, PROTECTED_ETC_SUBTREES)
        || has_prefix_ascii_ci(segment, "sudoers")
        || has_prefix_ascii_ci(segment, "cron.")
        || has_prefix_ascii_ci(segment, "ld.so.")
}

/// Normalize macOS `/private/{etc,var,tmp}` aliases to their canonical POSIX roots so protected
/// subtree and broad-root checks never drift between Linux and macOS aliases.
fn normalize_posix_private_alias(remainder: &str) -> &str {
    let mut parts = remainder.splitn(3, '/');
    let Some(first) = parts.next() else {
        return remainder;
    };
    let Some(second) = parts.next() else {
        return remainder;
    };
    if first.eq_ignore_ascii_case("private")
        && (second.eq_ignore_ascii_case("etc")
            || second.eq_ignore_ascii_case("var")
            || second.eq_ignore_ascii_case("tmp"))
        && let Some(stripped) = remainder.get(first.len() + 1..)
    {
        return stripped;
    }
    remainder
}

fn is_protected_system_path_str(raw: &str, kind: HostPathKind) -> bool {
    match kind {
        HostPathKind::PosixAbsolute => {
            let Some(remainder) = raw.strip_prefix('/') else {
                return false;
            };
            if remainder
                .split('/')
                .any(|seg| matches_any_ascii_ci(seg, PROTECTED_UNIVERSAL_SEGMENTS))
            {
                return true;
            }
            let effective = normalize_posix_private_alias(remainder);
            let mut segments = effective.split('/');
            let Some(seg0) = segments.next() else {
                return false;
            };
            if matches_any_ascii_ci(seg0, PROTECTED_POSIX_TOP_LEVEL) {
                return true;
            }
            let Some(seg1) = segments.next() else {
                return false;
            };
            let seg2 = segments.next();
            if seg0.eq_ignore_ascii_case("usr") {
                let seg3 = segments.next();
                return matches_any_ascii_ci(seg1, PROTECTED_USR_SUBTREES)
                    || (seg1.eq_ignore_ascii_case("share")
                        && seg2.is_some_and(|s| {
                            matches_any_ascii_ci(s, PROTECTED_USR_SHARE_SUBTREES)
                        }))
                    || (seg1.eq_ignore_ascii_case("local")
                        && seg2.is_some_and(|s| {
                            matches_any_ascii_ci(s, PROTECTED_USR_SUBTREES)
                                || (s.eq_ignore_ascii_case("share")
                                    && seg3.is_some_and(|t| {
                                        matches_any_ascii_ci(t, PROTECTED_USR_SHARE_SUBTREES)
                                    }))
                        }));
            }
            if seg0.eq_ignore_ascii_case("etc") {
                return is_protected_etc_entry(seg1);
            }
            if seg0.eq_ignore_ascii_case("var") {
                return matches_any_ascii_ci(seg1, PROTECTED_VAR_TOP_SUBTREES)
                    || (seg1.eq_ignore_ascii_case("spool")
                        && seg2.is_some_and(|s| {
                            matches_any_ascii_ci(s, PROTECTED_VAR_SPOOL_SUBTREES)
                        }))
                    || (seg1.eq_ignore_ascii_case("lib")
                        && seg2
                            .is_some_and(|s| matches_any_ascii_ci(s, PROTECTED_VAR_LIB_SUBTREES)))
                    || (seg1.eq_ignore_ascii_case("run")
                        && seg2.is_some_and(|s| {
                            matches_any_ascii_ci(s, PROTECTED_RUNTIME_DAEMON_SUBTREES)
                        }));
            }
            if seg0.eq_ignore_ascii_case("run") {
                return matches_any_ascii_ci(seg1, PROTECTED_RUNTIME_DAEMON_SUBTREES);
            }
            if seg0.eq_ignore_ascii_case("library") {
                return matches_any_ascii_ci(seg1, PROTECTED_MACOS_LIBRARY_SUBTREES)
                    || (seg1.eq_ignore_ascii_case("Application Support")
                        && seg2.is_some_and(|s| s.eq_ignore_ascii_case("com.apple.TCC")));
            }
            if seg0.eq_ignore_ascii_case("home") || seg0.eq_ignore_ascii_case("users") {
                let Some(user_child) = seg2 else {
                    return false;
                };
                let seg3 = segments.next();
                let seg4 = segments.next();
                return matches_any_ascii_ci(user_child, PROTECTED_POSIX_USER_FILES)
                    || matches_any_ascii_ci(user_child, PROTECTED_POSIX_USER_DIRS)
                    || (user_child.eq_ignore_ascii_case(".config")
                        && seg3.is_some_and(|s| {
                            matches_any_ascii_ci(s, PROTECTED_POSIX_USER_CONFIG_SUBTREES)
                        }))
                    || (user_child.eq_ignore_ascii_case("Library")
                        && seg3.is_some_and(|s| {
                            matches_any_ascii_ci(s, PROTECTED_POSIX_USER_LIBRARY_SUBTREES)
                                || (s.eq_ignore_ascii_case("Application Support")
                                    && seg4
                                        .is_some_and(|t| t.eq_ignore_ascii_case("com.apple.TCC")))
                        }));
            }
            false
        }
        HostPathKind::WindowsDriveAbsolute => {
            let Some(remainder) = raw.get(3..) else {
                return false;
            };
            if remainder
                .split('\\')
                .any(|seg| matches_any_ascii_ci(seg, PROTECTED_UNIVERSAL_SEGMENTS))
            {
                return true;
            }
            let mut segments = remainder.split('\\');
            let Some(seg0) = segments.next() else {
                return false;
            };
            if matches_any_ascii_ci(seg0, PROTECTED_WINDOWS_TOP_LEVEL) {
                return true;
            }
            let Some(seg1) = segments.next() else {
                return false;
            };
            if seg0.eq_ignore_ascii_case("ProgramData") {
                return matches_any_ascii_ci(seg1, PROTECTED_WINDOWS_PROGRAMDATA_SUBTREES);
            }
            if seg0.eq_ignore_ascii_case("Users") {
                if matches_any_ascii_ci(seg1, PROTECTED_WINDOWS_BUILTIN_USERS) {
                    return true;
                }
                let Some(seg2) = segments.next() else {
                    return false;
                };
                let seg3 = segments.next();
                return matches_any_ascii_ci(seg2, PROTECTED_WINDOWS_USER_SUBTREES)
                    || has_prefix_ascii_ci(seg2, "ntuser.dat")
                    || has_prefix_ascii_ci(seg2, "usrclass.dat")
                    || (seg2.eq_ignore_ascii_case("Documents")
                        && seg3.is_some_and(|s| {
                            matches_any_ascii_ci(s, PROTECTED_WINDOWS_USER_DOCUMENTS_SUBTREES)
                        }));
            }
            false
        }
    }
}

fn is_overly_broad_system_root_str(raw: &str, kind: HostPathKind) -> bool {
    match kind {
        HostPathKind::PosixAbsolute => {
            let Some(remainder) = raw.strip_prefix('/') else {
                return false;
            };
            let effective = normalize_posix_private_alias(remainder);
            let mut segments = effective.split('/');
            let Some(seg0) = segments.next() else {
                return false;
            };
            let Some(seg1) = segments.next() else {
                return matches_any_ascii_ci(seg0, BROAD_POSIX_TOP_LEVEL);
            };
            let Some(seg2) = segments.next() else {
                return (seg0.eq_ignore_ascii_case("var")
                    && matches_any_ascii_ci(seg1, BROAD_POSIX_VAR_SUBTREES))
                    || (seg0.eq_ignore_ascii_case("usr")
                        && matches_any_ascii_ci(seg1, BROAD_POSIX_USR_SUBTREES))
                    || (seg0.eq_ignore_ascii_case("library")
                        && seg1.eq_ignore_ascii_case("Application Support"));
            };
            if segments.next().is_some() {
                return false;
            }
            seg0.eq_ignore_ascii_case("usr")
                && seg1.eq_ignore_ascii_case("local")
                && matches_any_ascii_ci(seg2, BROAD_POSIX_USR_LOCAL_SUBTREES)
        }
        HostPathKind::WindowsDriveAbsolute => {
            let Some(remainder) = raw.get(3..) else {
                return false;
            };
            let mut segments = remainder.split('\\');
            let Some(seg0) = segments.next() else {
                return false;
            };
            if segments.next().is_some() {
                return false;
            }
            matches_any_ascii_ci(seg0, BROAD_WINDOWS_TOP_LEVEL)
        }
    }
}

fn validate_host_file_path_str(raw: &str) -> Result<HostPathKind, &'static str> {
    validate_host_file_path_bytes(raw.as_bytes())
}

fn validate_host_file_path_bytes(bytes: &[u8]) -> Result<HostPathKind, &'static str> {
    if bytes.is_empty() || bytes.len() > MAX_HOST_FILE_PATH_LEN {
        return Err("host file path is empty or exceeds maximum length");
    }
    if bytes.iter().any(|&b| !(0x20..0x7F).contains(&b)) {
        return Err("host file path must contain printable ASCII bytes only");
    }
    if bytes[0] == b'/' {
        if bytes.len() == 1 || bytes[1] == b'/' {
            return Err("POSIX host file path must be an absolute non-root local file path");
        }
        if has_byte(bytes, b'\\') {
            return Err("POSIX host file path must not contain backslashes");
        }
        let remainder = &bytes[1..];
        if remainder.last() == Some(&b'/') {
            return Err("host file path must not end with a directory separator");
        }
        let mut seg_start = 0usize;
        for idx in 0..=remainder.len() {
            if idx == remainder.len() || remainder[idx] == b'/' {
                let segment = &remainder[seg_start..idx];
                if segment.is_empty() || segment == b"." || segment == b".." {
                    return Err("host file path contains empty or traversal segments");
                }
                seg_start = idx + 1;
            }
        }
        return Ok(HostPathKind::PosixAbsolute);
    }

    if bytes.len() >= 4 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\' {
        if has_byte(bytes, b'/') {
            return Err("Windows host file path must not contain forward slashes");
        }
        let remainder = &bytes[3..];
        if remainder.last() == Some(&b'\\') {
            return Err("host file path must not end with a directory separator");
        }
        let mut seg_start = 0usize;
        let mut seg_has_forbidden = false;
        for idx in 0..=remainder.len() {
            if idx == remainder.len() || remainder[idx] == b'\\' {
                let segment = &remainder[seg_start..idx];
                if segment.is_empty() || segment == b"." || segment == b".." {
                    return Err("host file path contains empty or traversal segments");
                }
                if matches!(segment.last(), Some(b'.' | b' ')) {
                    return Err("Windows host file path segment must not end with a dot or space");
                }
                if seg_has_forbidden {
                    return Err(
                        "Windows host file path contains forbidden characters or 8.3 short-name tilde",
                    );
                }
                if segment.len() >= 3 && is_windows_reserved_device_name(segment) {
                    return Err("Windows host file path contains a reserved device name");
                }
                seg_start = idx + 1;
                seg_has_forbidden = false;
            } else if matches!(
                remainder[idx],
                b'<' | b'>' | b':' | b'"' | b'|' | b'?' | b'*' | b'~'
            ) {
                seg_has_forbidden = true;
            }
        }
        return Ok(HostPathKind::WindowsDriveAbsolute);
    }

    Err("host file path must be a non-UNC POSIX or Windows drive-absolute local path")
}

fn parse_inspect_facts(
    params: &BTreeMap<String, JsonValue>,
) -> Result<InspectFactsCommand, HostError> {
    ensure_allowed_keys(params, &["scope", "include_keys"])?;
    let scope_raw = require_string(params, "scope", "inspect-facts requires a string scope")?;
    let scope = FactScope::parse(scope_raw).ok_or(HostError::InvalidCommandParams(
        "inspect-facts scope is unrecognized",
    ))?;
    let mut include_keys = Vec::new();
    if let Some(raw_keys) = params.get("include_keys") {
        let JsonValue::Array(items) = raw_keys else {
            return Err(HostError::InvalidCommandParams(
                "inspect-facts include_keys must be an array of canonical identifiers",
            ));
        };
        if items.len() > MAX_FACT_INCLUDE_KEYS {
            return Err(HostError::InvalidCommandParams(
                "inspect-facts include_keys exceeds maximum length",
            ));
        }
        let mut seen = BTreeSet::new();
        for item in items {
            let JsonValue::String(key) = item else {
                return Err(HostError::InvalidCommandParams(
                    "inspect-facts include_keys entry must be a string",
                ));
            };
            if !is_canonical_identifier(key) {
                return Err(HostError::InvalidCommandParams(
                    "inspect-facts include_keys entry must be a canonical identifier",
                ));
            }
            if !seen.insert(key.as_str()) {
                return Err(HostError::InvalidCommandParams(
                    "inspect-facts include_keys contains duplicate entries",
                ));
            }
            include_keys.push(key.clone());
        }
    }
    Ok(InspectFactsCommand {
        scope,
        include_keys,
    })
}

fn parse_manage_package(
    params: &BTreeMap<String, JsonValue>,
) -> Result<ManagePackageCommand, HostError> {
    ensure_allowed_keys(
        params,
        &[
            "package_name",
            "version",
            "operation",
            "artifact_sha512",
            "manager",
        ],
    )?;
    let package_name = require_string(
        params,
        "package_name",
        "manage-package requires a string package_name",
    )?;
    if !is_safe_package_token(package_name) {
        return Err(HostError::InvalidCommandParams(
            "manage-package package_name violates safe identifier constraints",
        ));
    }
    if is_protected_package_name(package_name) {
        return Err(HostError::InvalidCommandParams(
            "manage-package package_name targets a protected core OS or security package",
        ));
    }
    let version = require_string(
        params,
        "version",
        "manage-package requires a string version",
    )?;
    if !is_safe_package_token(version) {
        return Err(HostError::InvalidCommandParams(
            "manage-package version violates safe token constraints",
        ));
    }
    let op_raw = require_string(
        params,
        "operation",
        "manage-package requires a string operation",
    )?;
    let operation = PackageOperation::parse(op_raw).ok_or(HostError::InvalidCommandParams(
        "manage-package operation is unrecognized",
    ))?;
    let artifact_sha512 = optional_sha512(
        params,
        "artifact_sha512",
        "manage-package artifact_sha512 must be a canonical lowercase SHA-512 hex digest",
    )?;
    match operation {
        PackageOperation::Install | PackageOperation::Upgrade => {
            if artifact_sha512.is_none() {
                return Err(HostError::InvalidCommandParams(
                    "manage-package install and upgrade require a pinned artifact_sha512",
                ));
            }
        }
        PackageOperation::Remove => {
            if artifact_sha512.is_some() {
                return Err(HostError::InvalidCommandParams(
                    "manage-package remove must not include artifact_sha512",
                ));
            }
        }
    }
    let manager =
        match optional_string(params, "manager", "manage-package manager must be a string")? {
            None => PackageManagerKind::Default,
            Some(raw) => PackageManagerKind::parse(raw).ok_or(HostError::InvalidCommandParams(
                "manage-package manager is unrecognized",
            ))?,
        };
    Ok(ManagePackageCommand {
        package_name: package_name.to_owned(),
        version: version.to_owned(),
        operation,
        artifact_sha512,
        manager,
    })
}

fn parse_manage_service(
    params: &BTreeMap<String, JsonValue>,
) -> Result<ManageServiceCommand, HostError> {
    ensure_allowed_keys(params, &["service_name", "desired_state", "manager"])?;
    let service_name = require_string(
        params,
        "service_name",
        "manage-service requires a string service_name",
    )?;
    if !is_safe_service_name(service_name) {
        return Err(HostError::InvalidCommandParams(
            "manage-service service_name violates safe identifier constraints",
        ));
    }
    if is_protected_service_name(service_name) {
        return Err(HostError::InvalidCommandParams(
            "manage-service service_name targets a protected system or security service",
        ));
    }
    let state_raw = require_string(
        params,
        "desired_state",
        "manage-service requires a string desired_state",
    )?;
    let desired_state = ServiceDesiredState::parse(state_raw).ok_or(
        HostError::InvalidCommandParams("manage-service desired_state is unrecognized"),
    )?;
    let manager =
        match optional_string(params, "manager", "manage-service manager must be a string")? {
            None => ServiceManagerKind::Default,
            Some(raw) => ServiceManagerKind::parse(raw).ok_or(HostError::InvalidCommandParams(
                "manage-service manager is unrecognized",
            ))?,
        };
    Ok(ManageServiceCommand {
        service_name: service_name.to_owned(),
        desired_state,
        manager,
    })
}

fn parse_manage_file(params: &BTreeMap<String, JsonValue>) -> Result<ManageFileCommand, HostError> {
    ensure_allowed_keys(
        params,
        &[
            "path",
            "operation",
            "content_sha512",
            "mode_octal",
            "owner_id",
            "group_id",
        ],
    )?;
    let path_raw = require_string(params, "path", "manage-file requires a string path")?;
    let path = HostFilePath::parse(path_raw)?;
    if path.is_protected_system_path() {
        return Err(HostError::InvalidCommandParams(
            "manage-file path targets a protected system location",
        ));
    }
    let op_raw = require_string(
        params,
        "operation",
        "manage-file requires a string operation",
    )?;
    let operation = FileOperation::parse(op_raw).ok_or(HostError::InvalidCommandParams(
        "manage-file operation is unrecognized",
    ))?;
    let content_sha512 = optional_sha512(
        params,
        "content_sha512",
        "manage-file content_sha512 must be a canonical lowercase SHA-512 hex digest",
    )?;
    let mode_octal = match optional_string(
        params,
        "mode_octal",
        "manage-file mode_octal must be a 4-digit octal string",
    )? {
        None => None,
        Some(raw) => Some(FileModeOctal::parse_allowing_world_writable(raw)?),
    };
    let owner_id =
        match optional_string(params, "owner_id", "manage-file owner_id must be a string")? {
            None => None,
            Some(raw) => {
                if !is_safe_owner_or_group(raw) {
                    return Err(HostError::InvalidCommandParams(
                        "manage-file owner_id violates safe identifier constraints",
                    ));
                }
                Some(raw.to_owned())
            }
        };
    let group_id =
        match optional_string(params, "group_id", "manage-file group_id must be a string")? {
            None => None,
            Some(raw) => {
                if !is_safe_owner_or_group(raw) {
                    return Err(HostError::InvalidCommandParams(
                        "manage-file group_id violates safe identifier constraints",
                    ));
                }
                Some(raw.to_owned())
            }
        };

    match operation {
        FileOperation::EnsurePresent => {
            if content_sha512.is_none() {
                return Err(HostError::InvalidCommandParams(
                    "manage-file ensure-present requires a pinned content_sha512",
                ));
            }
        }
        FileOperation::EnsureAbsent => {
            if content_sha512.is_some()
                || mode_octal.is_some()
                || owner_id.is_some()
                || group_id.is_some()
            {
                return Err(HostError::InvalidCommandParams(
                    "manage-file ensure-absent must not specify content_sha512 or file metadata",
                ));
            }
        }
    }

    Ok(ManageFileCommand {
        path,
        operation,
        content_sha512,
        mode_octal,
        owner_id,
        group_id,
    })
}

fn parse_apply_policy_setting(
    params: &BTreeMap<String, JsonValue>,
) -> Result<ApplyPolicySettingCommand, HostError> {
    ensure_allowed_keys(
        params,
        &[
            "setting_key",
            "backend_kind",
            "operation",
            "value_digest",
            "desired_value",
        ],
    )?;
    let backend_raw = require_string(
        params,
        "backend_kind",
        "apply-policy-setting requires a string backend_kind",
    )?;
    let backend_kind = PolicyBackendKind::parse(backend_raw).ok_or(
        HostError::InvalidCommandParams("apply-policy-setting backend_kind is unrecognized"),
    )?;
    let setting_key = require_string(
        params,
        "setting_key",
        "apply-policy-setting requires a string setting_key",
    )?;
    if !is_safe_policy_setting_key_for_backend(backend_kind, setting_key) {
        return Err(HostError::InvalidCommandParams(
            "apply-policy-setting setting_key violates backend key grammar",
        ));
    }
    if is_protected_policy_setting_key(backend_kind, setting_key) {
        return Err(HostError::InvalidCommandParams(
            "apply-policy-setting setting_key targets a protected policy setting",
        ));
    }
    let op_raw = require_string(
        params,
        "operation",
        "apply-policy-setting requires a string operation",
    )?;
    let operation = PolicySettingOperation::parse(op_raw).ok_or(
        HostError::InvalidCommandParams("apply-policy-setting operation is unrecognized"),
    )?;
    let value_digest = optional_sha512(
        params,
        "value_digest",
        "apply-policy-setting value_digest must be a canonical lowercase SHA-512 hex digest",
    )?;
    let desired_value = params.get("desired_value").cloned();
    if let Some(ref val) = desired_value {
        let mut nodes = 0;
        validate_policy_json_value(val, 1, &mut nodes)?;
    }

    match operation {
        PolicySettingOperation::Set => {
            if value_digest.is_none() || desired_value.is_none() {
                return Err(HostError::InvalidCommandParams(
                    "apply-policy-setting set requires both value_digest and desired_value",
                ));
            }
            if backend_kind == PolicyBackendKind::SystemdUnit {
                match desired_value.as_ref() {
                    Some(JsonValue::Bool(_) | JsonValue::Int(_)) => {}
                    Some(JsonValue::String(s)) if !s.trim().is_empty() => {}
                    _ => {
                        return Err(HostError::InvalidCommandParams(
                            "apply-policy-setting systemd-unit set requires a non-empty scalar desired_value",
                        ));
                    }
                }
            }
        }
        PolicySettingOperation::Delete => {
            if value_digest.is_some() || desired_value.is_some() {
                return Err(HostError::InvalidCommandParams(
                    "apply-policy-setting delete must not specify value_digest or desired_value",
                ));
            }
        }
    }

    Ok(ApplyPolicySettingCommand {
        setting_key: setting_key.to_owned(),
        backend_kind,
        operation,
        value_digest,
        desired_value,
    })
}

fn parse_schedule_reboot(
    params: &BTreeMap<String, JsonValue>,
) -> Result<ScheduleRebootCommand, HostError> {
    ensure_allowed_keys(params, &["checkpoint_id", "delay_secs", "reason_code"])?;
    let checkpoint_id = require_string(
        params,
        "checkpoint_id",
        "schedule-reboot requires a string checkpoint_id",
    )?;
    if !is_canonical_identifier(checkpoint_id) {
        return Err(HostError::InvalidCommandParams(
            "schedule-reboot checkpoint_id must be a canonical identifier",
        ));
    }
    let delay_secs = match params.get("delay_secs") {
        Some(JsonValue::Int(val)) => u64::try_from(*val).map_err(|_| {
            HostError::InvalidCommandParams("schedule-reboot delay_secs must be non-negative")
        })?,
        _ => {
            return Err(HostError::InvalidCommandParams(
                "schedule-reboot requires an integer delay_secs",
            ));
        }
    };
    if delay_secs > MAX_REBOOT_DELAY_SECS {
        return Err(HostError::InvalidCommandParams(
            "schedule-reboot delay_secs exceeds maximum permitted delay",
        ));
    }
    let reason_code = require_string(
        params,
        "reason_code",
        "schedule-reboot requires a string reason_code",
    )?;
    if !is_canonical_identifier(reason_code) {
        return Err(HostError::InvalidCommandParams(
            "schedule-reboot reason_code must be a canonical identifier",
        ));
    }
    Ok(ScheduleRebootCommand {
        checkpoint_id: checkpoint_id.to_owned(),
        delay_secs,
        reason_code: reason_code.to_owned(),
    })
}

fn parse_verify_postcondition(
    params: &BTreeMap<String, JsonValue>,
) -> Result<VerifyPostconditionCommand, HostError> {
    ensure_allowed_keys(
        params,
        &[
            "check_kind",
            "subject_id",
            "expected_digest",
            "expected_value",
        ],
    )?;
    let kind_raw = require_string(
        params,
        "check_kind",
        "verify-postcondition requires a string check_kind",
    )?;
    let check_kind = PostconditionCheckKind::parse(kind_raw).ok_or(
        HostError::InvalidCommandParams("verify-postcondition check_kind is unrecognized"),
    )?;
    let subject_id = require_string(
        params,
        "subject_id",
        "verify-postcondition requires a string subject_id",
    )?;
    let expected_digest = optional_sha512(
        params,
        "expected_digest",
        "verify-postcondition expected_digest must be a canonical lowercase SHA-512 hex digest",
    )?;
    let expected_value = match optional_string(
        params,
        "expected_value",
        "verify-postcondition expected_value must be a string",
    )? {
        None => None,
        Some(raw) => {
            if raw.is_empty()
                || raw.len() > MAX_POSTCONDITION_VALUE_LEN
                || has_ascii_control_bytes(raw)
            {
                return Err(HostError::InvalidCommandParams(
                    "verify-postcondition expected_value is empty, oversized, or contains control bytes",
                ));
            }
            Some(raw.to_owned())
        }
    };

    if check_kind == PostconditionCheckKind::FileDigest {
        let path = HostFilePath::parse(subject_id)?;
        if path.is_protected_system_path() {
            return Err(HostError::InvalidCommandParams(
                "verify-postcondition file-digest path targets a protected system location",
            ));
        }
        if expected_digest.is_none() {
            return Err(HostError::InvalidCommandParams(
                "verify-postcondition file-digest requires expected_digest",
            ));
        }
    } else {
        if !is_safe_postcondition_subject_for_kind(check_kind, subject_id) {
            return Err(HostError::InvalidCommandParams(
                "verify-postcondition subject_id violates check-kind grammar",
            ));
        }
        if check_kind == PostconditionCheckKind::PolicySetting
            && let Some((backend, setting_key)) = parse_policy_postcondition_subject_str(subject_id)
            && is_protected_policy_setting_key(backend, setting_key)
        {
            return Err(HostError::InvalidCommandParams(
                "verify-postcondition policy-setting key targets a protected policy setting",
            ));
        }
        if check_kind == PostconditionCheckKind::ServiceState
            && is_protected_service_name(subject_id)
        {
            return Err(HostError::InvalidCommandParams(
                "verify-postcondition service-state subject_id targets a protected system or security service",
            ));
        }
        if check_kind == PostconditionCheckKind::PackageVersion
            && is_protected_package_name(subject_id)
        {
            return Err(HostError::InvalidCommandParams(
                "verify-postcondition package-version subject_id targets a protected core OS or security package",
            ));
        }
        if expected_digest.is_none() && expected_value.is_none() {
            return Err(HostError::InvalidCommandParams(
                "verify-postcondition requires expected_digest or expected_value",
            ));
        }
    }

    Ok(VerifyPostconditionCommand {
        check_kind,
        subject_id: subject_id.to_owned(),
        expected_digest,
        expected_value,
    })
}

#[cfg(test)]
mod path_boundary_tests {
    use super::*;

    #[test]
    fn benign_var_spool_run_and_library_subtrees_remain_allowed() {
        assert!(!is_protected_system_path_str(
            "/var/spool/mail/inbox",
            HostPathKind::PosixAbsolute
        ));
        assert!(!is_protected_system_path_str(
            "/var/log/cron",
            HostPathKind::PosixAbsolute
        ));
        assert!(!is_protected_system_path_str(
            "/var/run/myapp/socket",
            HostPathKind::PosixAbsolute
        ));
        assert!(!is_protected_system_path_str(
            "/var/log/systemd",
            HostPathKind::PosixAbsolute
        ));
        assert!(is_protected_system_path_str(
            "/var/spool/cron/root",
            HostPathKind::PosixAbsolute
        ));
        assert!(is_protected_system_path_str(
            "/var/run/systemd/notify",
            HostPathKind::PosixAbsolute
        ));
        assert!(!is_overly_broad_system_root_str(
            "/Library/Caches",
            HostPathKind::PosixAbsolute
        ));
        assert!(!is_overly_broad_system_root_str(
            "/opt/Application Support",
            HostPathKind::PosixAbsolute
        ));
        assert!(is_overly_broad_system_root_str(
            "/Library/Application Support",
            HostPathKind::PosixAbsolute
        ));
    }

    #[test]
    fn policy_prefix_length_boundaries_and_protected_verify_postcondition_rejected() {
        let exact_max = [b'a'; MAX_POLICY_SETTING_KEY_LEN];
        let over_one = [b'a'; MAX_POLICY_SETTING_KEY_LEN + 1];
        let over_two = [b'a'; MAX_POLICY_SETTING_KEY_LEN + 2];
        assert!(!is_safe_policy_setting_prefix_bytes(
            PolicyBackendKind::Pam,
            b""
        ));
        assert!(is_safe_policy_setting_prefix_bytes(
            PolicyBackendKind::Pam,
            &exact_max
        ));
        assert!(!is_safe_policy_setting_prefix_bytes(
            PolicyBackendKind::Pam,
            &over_one
        ));
        assert!(!is_safe_policy_setting_prefix_bytes(
            PolicyBackendKind::Pam,
            &over_two
        ));

        let mut protected_params = BTreeMap::new();
        protected_params.insert(
            "check_kind".to_owned(),
            JsonValue::String(PostconditionCheckKind::PolicySetting.as_str().to_owned()),
        );
        protected_params.insert(
            "subject_id".to_owned(),
            JsonValue::String("sysctl:kernel.core_pattern".to_owned()),
        );
        protected_params.insert(
            "expected_value".to_owned(),
            JsonValue::String("0".to_owned()),
        );
        assert_eq!(
            parse_verify_postcondition(&protected_params),
            Err(HostError::InvalidCommandParams(
                "verify-postcondition policy-setting key targets a protected policy setting",
            ))
        );

        let mut allowed_params = BTreeMap::new();
        allowed_params.insert(
            "check_kind".to_owned(),
            JsonValue::String(PostconditionCheckKind::PolicySetting.as_str().to_owned()),
        );
        allowed_params.insert(
            "subject_id".to_owned(),
            JsonValue::String("sysctl:net.ipv4.ip_forward".to_owned()),
        );
        allowed_params.insert(
            "expected_value".to_owned(),
            JsonValue::String("0".to_owned()),
        );
        assert!(parse_verify_postcondition(&allowed_params).is_ok());
    }

    #[test]
    fn windows_reserved_device_name_handles_superscript_com_lpt_variants() {
        for reserved in [
            "COM\u{00B9}",
            "com\u{00B2}",
            "Com\u{00B3}",
            "LPT\u{00B9}",
            "lpt\u{00B2}",
            "Lpt\u{00B3}",
            "COM\u{00B9}.txt",
            "LPT\u{00B2} .log",
        ] {
            assert!(
                is_windows_reserved_device_name(reserved.as_bytes()),
                "expected reserved superscript Windows device name for {reserved:?}"
            );
        }
        for safe in ["FOO\u{00B9}", "COM\u{00B4}", "LPT10", "COM0x"] {
            assert!(
                !is_windows_reserved_device_name(safe.as_bytes()),
                "expected non-reserved 5-byte token for {safe:?}"
            );
        }
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(6)]
    fn kani_file_mode_octal_forbids_special_bits_and_roundtrips() {
        let bytes: [u8; 4] = kani::any();
        for b in bytes {
            kani::assume(b.is_ascii());
        }
        if let Ok(raw) = core::str::from_utf8(&bytes) {
            let expected_no_special = bytes[0] == b'0'
                && (b'0'..=b'7').contains(&bytes[1])
                && (b'0'..=b'7').contains(&bytes[2])
                && (b'0'..=b'7').contains(&bytes[3]);
            let expected_group_writable = expected_no_special && ((bytes[2] - b'0') & 0b010) != 0;
            let expected_world_writable = expected_no_special && ((bytes[3] - b'0') & 0b010) != 0;
            let expected_default_valid = expected_no_special && !expected_world_writable;
            match FileModeOctal::parse_allowing_world_writable(raw) {
                Ok(mode) => {
                    assert!(expected_no_special);
                    assert!(mode.bits() <= 0o0777);
                    assert_eq!(mode.is_group_writable(), expected_group_writable);
                    assert_eq!(mode.is_world_writable(), expected_world_writable);
                    assert_eq!((mode.bits() >> 6) & 0o7, u16::from(bytes[1] - b'0'));
                    assert_eq!((mode.bits() >> 3) & 0o7, u16::from(bytes[2] - b'0'));
                    assert_eq!(mode.bits() & 0o7, u16::from(bytes[3] - b'0'));
                    kani::cover!(mode.bits() == 0o0644);
                    kani::cover!(mode.bits() == 0o0664 && mode.is_group_writable());
                    kani::cover!(mode.bits() == 0o0666 && mode.is_world_writable());
                }
                Err(err) => {
                    assert!(matches!(err, HostError::InvalidCommandParams(_)));
                    core::mem::forget(err);
                    assert!(!expected_no_special);
                    kani::cover!(bytes[0] == b'4');
                }
            }
            match FileModeOctal::parse(raw) {
                Ok(mode) => {
                    assert!(expected_default_valid);
                    assert!(!mode.is_world_writable());
                    kani::cover!(mode.bits() == 0o0644);
                }
                Err(err) => {
                    assert!(matches!(err, HostError::InvalidCommandParams(_)));
                    core::mem::forget(err);
                    assert!(!expected_default_valid);
                    kani::cover!(expected_world_writable);
                }
            }
        }
    }

    fn has_no_empty_or_dot_segments(bytes: &[u8], sep: u8) -> bool {
        let mut start = 0usize;
        let mut idx = 0usize;
        while idx <= bytes.len() {
            if idx == bytes.len() || bytes[idx] == sep {
                let seg = &bytes[start..idx];
                if seg.is_empty() || seg == b"." || seg == b".." {
                    return false;
                }
                start = idx + 1;
            }
            idx += 1;
        }
        true
    }

    #[kani::proof]
    #[kani::unwind(7)]
    fn kani_host_file_path_rejects_traversal_unc_and_control_bytes() {
        let buf: [u8; 5] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= buf.len());
        let bytes = &buf[..len];
        match validate_host_file_path_bytes(bytes) {
            Ok(kind) => {
                assert!(!bytes.is_empty());
                assert!(!bytes.iter().any(|&b| b < 0x20 || b >= 0x7F));
                assert!(!bytes.starts_with(b"//"));
                assert!(!bytes.starts_with(b"\\\\"));
                match kind {
                    HostPathKind::PosixAbsolute => {
                        assert_eq!(bytes[0], b'/');
                        assert_ne!(bytes[bytes.len() - 1], b'/');
                        assert!(!has_byte(bytes, b'\\'));
                        assert!(has_no_empty_or_dot_segments(&bytes[1..], b'/'));
                        kani::cover!(kind == HostPathKind::PosixAbsolute);
                    }
                    HostPathKind::WindowsDriveAbsolute => {
                        assert!(bytes.len() >= 4);
                        assert!(bytes[0].is_ascii_alphabetic());
                        assert_eq!(bytes[1], b':');
                        assert_eq!(bytes[2], b'\\');
                        assert_ne!(bytes[bytes.len() - 1], b'\\');
                        assert!(!has_byte(bytes, b'/'));
                        assert!(!has_byte(bytes, b'~'));
                        assert!(has_no_empty_or_dot_segments(&bytes[3..], b'\\'));
                        kani::cover!(kind == HostPathKind::WindowsDriveAbsolute);
                    }
                }
            }
            Err(msg) => {
                assert!(!msg.is_empty());
                kani::cover!(bytes.len() >= 2 && bytes[0] == b'/' && bytes[1] == b'/');
                kani::cover!(
                    bytes.len() >= 3 && bytes[0] == b'/' && bytes[1] == b'.' && bytes[2] == b'.'
                );
                kani::cover!(bytes.len() >= 2 && bytes[0] == b'/' && bytes[1] >= 0x80);
            }
        }
    }

    #[kani::proof]
    #[kani::unwind(9)]
    fn kani_windows_short_name_tilde_rejected() {
        let mut buf: [u8; 7] = kani::any();
        let len: usize = kani::any();
        kani::assume((4..=7).contains(&len));
        buf[0] = b'C';
        buf[1] = b':';
        buf[2] = b'\\';
        let tilde_pos: usize = kani::any();
        kani::assume(tilde_pos >= 3 && tilde_pos < len);
        buf[tilde_pos] = b'~';
        let slice = &buf[..len];
        assert!(validate_host_file_path_bytes(slice).is_err());
        kani::cover!(tilde_pos == 3);
        kani::cover!(tilde_pos + 1 == len);
    }

    #[kani::proof]
    #[kani::unwind(9)]
    fn kani_windows_reserved_device_names_rejected() {
        let buf: [u8; 7] = kani::any();
        let len: usize = kani::any();
        kani::assume((3..=7).contains(&len));
        let slice = &buf[..len];
        for &b in slice {
            kani::assume(b != b'.' && b != b' ');
        }
        let u0 = slice[0].to_ascii_uppercase();
        let u1 = slice[1].to_ascii_uppercase();
        let u2 = slice[2].to_ascii_uppercase();
        let expected = match len {
            3 => matches!(
                [u0, u1, u2],
                [b'C', b'O', b'N'] | [b'P', b'R', b'N'] | [b'A', b'U', b'X'] | [b'N', b'U', b'L']
            ),
            4 => {
                matches!([u0, u1, u2], [b'C', b'O', b'M'] | [b'L', b'P', b'T'])
                    && (b'1'..=b'9').contains(&slice[3])
            }
            5 => {
                matches!([u0, u1, u2], [b'C', b'O', b'M'] | [b'L', b'P', b'T'])
                    && matches!(
                        [slice[3], slice[4]],
                        [0xC2, 0xB9] | [0xC2, 0xB2] | [0xC2, 0xB3]
                    )
            }
            6 => matches!(
                [
                    u0,
                    u1,
                    u2,
                    slice[3].to_ascii_uppercase(),
                    slice[4].to_ascii_uppercase(),
                    slice[5],
                ],
                [b'C', b'O', b'N', b'I', b'N', b'$']
            ),
            7 => matches!(
                [
                    u0,
                    u1,
                    u2,
                    slice[3].to_ascii_uppercase(),
                    slice[4].to_ascii_uppercase(),
                    slice[5].to_ascii_uppercase(),
                    slice[6],
                ],
                [b'C', b'O', b'N', b'O', b'U', b'T', b'$']
            ),
            _ => false,
        };
        assert_eq!(is_windows_reserved_device_name(slice), expected);
        kani::cover!(expected && len == 3);
        kani::cover!(expected && len == 4);
        kani::cover!(expected && len == 5);
        kani::cover!(expected && len == 6);
        kani::cover!(expected && len == 7);
        kani::cover!(!expected);
    }

    #[kani::proof]
    #[kani::unwind(10)]
    fn kani_windows_reserved_space_padded_stem_rejected() {
        let mut buf = [0u8; 8];
        let tag: u8 = kani::any();
        kani::assume(tag < 4);
        let stem: &[u8] = match tag {
            0 => b"con",
            1 => b"NUL",
            2 => b"COM1",
            _ => b"LPT9",
        };
        let mut i = 0;
        while i < stem.len() {
            buf[i] = stem[i];
            i += 1;
        }
        buf[i] = b' ';
        buf[i + 1] = b'.';
        buf[i + 2] = b't';
        assert!(is_windows_reserved_device_name(&buf[..i + 3]));
        kani::cover!(tag == 0);
        kani::cover!(tag == 3);
    }

    #[kani::proof]
    #[kani::unwind(8)]
    fn kani_policy_setting_key_rejects_traversal_and_bad_separators() {
        let backend_idx: u8 = kani::any();
        kani::assume(backend_idx < 6);
        let backend = match backend_idx {
            0 => PolicyBackendKind::Sysctl,
            1 => PolicyBackendKind::Defaults,
            2 => PolicyBackendKind::Pam,
            3 => PolicyBackendKind::SystemdUnit,
            4 => PolicyBackendKind::FirewallRule,
            _ => PolicyBackendKind::AuditRule,
        };
        let buf: [u8; 6] = kani::any();
        let len: usize = kani::any();
        kani::assume((1..=6).contains(&len));
        let slice = &buf[..len];
        let accepted = is_safe_policy_setting_key_bytes(backend, slice);
        if accepted {
            assert!(!has_byte(slice, b'/'));
            assert!(!has_byte(slice, b'\\'));
            assert!(!has_byte_pair(slice, b'.', b'.'));
            assert!(slice[0] != b'.' && slice[0] != b':');
            assert!(slice[len - 1] != b'.' && slice[len - 1] != b':');
        }
        kani::cover!(accepted);
        kani::cover!(!accepted && has_byte_pair(slice, b'.', b'.'));
    }

    #[kani::proof]
    #[kani::unwind(10)]
    fn kani_registry_policy_key_rejects_traversal_and_bad_separators() {
        let buf: [u8; 8] = kani::any();
        let len: usize = kani::any();
        kani::assume((1..=8).contains(&len));
        let slice = &buf[..len];
        let accepted = is_safe_policy_setting_key_bytes(PolicyBackendKind::Registry, slice);
        if accepted {
            assert!(!has_byte(slice, b'/'));
            assert!(!has_byte_pair(slice, b'.', b'.'));
            assert!(!has_byte_pair(slice, b'\\', b'\\'));
            assert!(slice[0] != b'.' && slice[0] != b'\\' && slice[0] != b':');
            assert!(slice[len - 1] != b'.' && slice[len - 1] != b'\\' && slice[len - 1] != b':');
        }
        kani::cover!(accepted);
        kani::cover!(!accepted && has_byte_pair(slice, b'.', b'.'));
    }

    #[kani::proof]
    #[kani::unwind(8)]
    fn kani_postcondition_subject_rejects_traversal_and_bad_separators() {
        let kind_idx: u8 = kani::any();
        kani::assume(kind_idx < 4);
        let kind = match kind_idx {
            0 => PostconditionCheckKind::PackageVersion,
            1 => PostconditionCheckKind::ServiceState,
            2 => PostconditionCheckKind::BootGeneration,
            _ => PostconditionCheckKind::FactAssertion,
        };
        let buf: [u8; 6] = kani::any();
        let len: usize = kani::any();
        kani::assume((1..=6).contains(&len));
        let slice = &buf[..len];
        let subj_ok = is_safe_non_file_postcondition_subject_bytes(kind, slice);
        if subj_ok {
            assert!(!has_byte(slice, b'/'));
            assert!(!has_byte(slice, b'\\'));
            assert!(!has_byte_pair(slice, b'.', b'.'));
            assert!(slice[0] != b'.' && slice[0] != b':');
        }
        kani::cover!(subj_ok);
        kani::cover!(!subj_ok);
    }

    #[kani::proof]
    #[kani::unwind(9)]
    fn kani_policy_setting_postcondition_subject_rejects_bad_separators() {
        let buf: [u8; 7] = kani::any();
        let len: usize = kani::any();
        kani::assume((1..=7).contains(&len));
        let slice = &buf[..len];
        let subj_ok = is_safe_non_file_postcondition_subject_bytes(
            PostconditionCheckKind::PolicySetting,
            slice,
        );
        if subj_ok {
            assert!(!has_byte(slice, b'/'));
            assert!(!has_byte_pair(slice, b'.', b'.'));
            assert!(!has_byte_pair(slice, b'\\', b'\\'));
            assert!(slice[0] != b'.' && slice[0] != b'\\' && slice[0] != b':');
            assert!(slice[len - 1] != b'.' && slice[len - 1] != b'\\' && slice[len - 1] != b':');
        }
        kani::cover!(subj_ok);
        kani::cover!(!subj_ok);
    }

    #[kani::proof]
    #[kani::unwind(24)]
    fn kani_policy_prefix_boundary_and_protected_key_invariants() {
        // 1. Symbolic boundary isolation for sysctl prefix matching: extending a valid prefix with
        //    any non-'.' identifier byte must NEVER match the prefix (no partial-segment collision).
        let p0: u8 = kani::any();
        let p1: u8 = kani::any();
        let next_b: u8 = kani::any();
        kani::assume(p0.is_ascii_lowercase());
        kani::assume(p1.is_ascii_lowercase());
        kani::assume(next_b.is_ascii_alphanumeric() || next_b == b'.' || next_b == b'_');
        let prefix = [p0, p1];
        let extended = [p0, p1, next_b];
        if next_b == b'.' {
            assert!(policy_prefix_matches_key_bytes(
                PolicyBackendKind::Sysctl,
                &prefix,
                &extended
            ));
        } else {
            assert!(!policy_prefix_matches_key_bytes(
                PolicyBackendKind::Sysctl,
                &prefix,
                &extended
            ));
        }

        // 2. Symbolic protected-key fail-closed invariants across backends:
        //    - Sysctl `kernel.yama.<x>` is always protected for any symbolic lowercase char `x`,
        //      while benign `vm.<x>` (when `x != 'm'`) is never falsely protected.
        //    - Registry `HKCR\<x>` is always protected for any symbolic lowercase char `x`.
        //    - PAM `sudo:<x>` is always protected for any symbolic lowercase char `x`.
        //    - SystemdUnit `systemd-<x>:a` is always protected.
        let s0: u8 = kani::any();
        kani::assume(s0.is_ascii_lowercase());
        let sysctl_key = [
            b'k', b'e', b'r', b'n', b'e', b'l', b'.', b'y', b'a', b'm', b'a', b'.', s0,
        ];
        let benign_sysctl = [b'v', b'm', b'.', s0];
        let reg_key = [b'H', b'K', b'C', b'R', b'\\', s0];
        let pam_key = [b's', b'u', b'd', b'o', b':', s0];
        let unit_key = [
            b's', b'y', b's', b't', b'e', b'm', b'd', b'-', s0, b':', b'a',
        ];
        assert!(is_protected_policy_setting_key_bytes(
            PolicyBackendKind::Sysctl,
            &sysctl_key
        ));
        assert!(!is_protected_policy_setting_key_bytes(
            PolicyBackendKind::Sysctl,
            &benign_sysctl
        ));
        assert!(is_protected_policy_setting_key_bytes(
            PolicyBackendKind::Registry,
            &reg_key
        ));
        assert!(is_protected_policy_setting_key_bytes(
            PolicyBackendKind::Pam,
            &pam_key
        ));
        assert!(is_protected_policy_setting_key_bytes(
            PolicyBackendKind::SystemdUnit,
            &unit_key
        ));
        kani::cover!(next_b == b'.');
        kani::cover!(next_b != b'.');
    }
}
