//! Linux privileged host-adapter backend and local Unix socket IPC transport for [`munio_host`].
//!
//! This crate sits in the platform OS adapter layer, forbids `unsafe` code, and implements:
//! - Deterministic Linux POSIX path confinement (`resolve_managed_linux_path`), `/proc/sys` sysctl
//!   path mapping (`sysctl_key_to_proc_sys_components`), and strict mode/ownership checks in
//!   [`confinement`].
//! - Bounded pure-Rust parsers for Linux host fact sources (`/etc/os-release`, `/proc/meminfo`,
//!   `/proc/cpuinfo`, `/proc/uptime`, `/proc/sys/kernel/random/boot_id`) and canonical MCJ-1 fact
//!   projection in [`facts`].
//! - Platform-neutral socket timeout clamping, `SO_PEERCRED` peer-identity mapping, and I/O error
//!   classification in [`ipc`].
//! - [`LinuxHostBackend`], implementing [`munio_host::HostStepBackend`] over an injectable
//!   [`LinuxSystemOps`] port with fail-closed rejection of non-Linux policy/service/package
//!   backends, cooperative cancellation and monotonic deadline checks, and domain-separated
//!   canonical MCJ-1 evidence digests in [`backend`].
//! - On Linux targets (`cfg(target_os = "linux")`), live `SO_PEERCRED` `UnixStream` IPC server
//!   connections with monotonic total-deadline enforcement, dirfd-pinned `openat2` / `O_PATH`
//!   confinement, live atomic `EnsurePresent` file writes (via a `LinuxContentSource` seam) and
//!   confined `EnsureAbsent` removals, live `os-release`/`procfs`/`sysfs` fact collection, and
//!   explicit fail-closed refusal for unattached privileged service/package/policy/reboot runners
//!   via `rustix` (`default-features = false`, `use-libc`).
//!
//! # Examples
//!
//! Resolve a managed Linux file path against an explicit [`munio_host::FileTargetPolicy`] and map
//! a Linux `sysctl` key to confined `/proc/sys` path segments:
//!
//! ```
//! use munio_host::{FileTargetPolicy, HostFilePath, HostManagedRoot};
//! use munio_host_linux::{resolve_managed_linux_path, sysctl_key_to_proc_sys_components};
//!
//! let root = HostManagedRoot::parse("/etc/munio-managed")?;
//! let policy = FileTargetPolicy::new(vec![root]);
//! let path = HostFilePath::parse("/etc/munio-managed/conf.d/app.toml")?;
//!
//! let resolved = resolve_managed_linux_path(&path, &policy, false)?;
//! assert_eq!(resolved.managed_root(), "/etc/munio-managed");
//! assert_eq!(resolved.relative_components(), &["conf.d", "app.toml"]);
//!
//! let sysctl_parts = sysctl_key_to_proc_sys_components("net.ipv4.ip_forward")?;
//! assert_eq!(sysctl_parts, vec!["net", "ipv4", "ip_forward"]);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![forbid(unsafe_code)]

pub mod backend;
pub mod confinement;
pub mod error;
pub mod facts;
pub mod ipc;
#[cfg(target_os = "linux")]
pub mod linux_os;
pub mod os_policy;

pub use backend::{
    DOMAIN_HOST_LINUX_EVIDENCE_SHA512, LinuxFileModePolicy, LinuxFileOpResult, LinuxHostBackend,
    LinuxPackageManager, LinuxPackageOpResult, LinuxPolicyBackend, LinuxPolicyOpResult,
    LinuxPostconditionObservation, LinuxRebootOpResult, LinuxServiceManager, LinuxServiceOpResult,
    LinuxSystemOps, domain_host_linux_evidence_sha512,
};
pub use confinement::{
    MAX_LINUX_RELATIVE_COMPONENTS, MAX_SYSCTL_KEY_SEGMENTS, ResolvedLinuxPath,
    resolve_managed_linux_path, sysctl_key_to_proc_sys_components, validate_linux_file_mode_bits,
    validate_linux_posix_identifier,
};
pub use error::{
    DETAIL_CODE_LINUX_CONFINEMENT_DENIED, DETAIL_CODE_LINUX_DIGEST_MISMATCH,
    DETAIL_CODE_LINUX_FACT_PAYLOAD_INVALID, DETAIL_CODE_LINUX_IPC_TRANSPORT_ERROR,
    DETAIL_CODE_LINUX_MANAGED_FILE_TOO_LARGE, DETAIL_CODE_LINUX_PACKAGE_MANAGER_UNSUPPORTED,
    DETAIL_CODE_LINUX_POLICY_BACKEND_UNSUPPORTED, DETAIL_CODE_LINUX_POSTCONDITION_MISMATCH,
    DETAIL_CODE_LINUX_SERVICE_MANAGER_UNSUPPORTED, DETAIL_CODE_LINUX_SYSTEM_OP_FAILED,
    DETAIL_CODE_LINUX_UNSUPPORTED_PLATFORM, LinuxHostError,
};
pub use facts::{
    LinuxCpuFacts, LinuxHostFactsInput, LinuxMemoryFacts, LinuxNetworkInterfaceFact,
    LinuxOsRelease, LinuxSecurityPostureFacts, MAX_LINUX_CPUINFO_BYTES,
    MAX_LINUX_CPUINFO_LINE_BYTES, MAX_LINUX_CPUINFO_LINES, MAX_LINUX_FACT_ENTRIES,
    MAX_LINUX_FACT_FILE_BYTES, MAX_LINUX_FACT_LINES, build_facts_evidence_json, parse_boot_id,
    parse_cpuinfo, parse_cpuinfo_reader, parse_meminfo, parse_os_release, parse_uptime_secs,
};
pub use ipc::{
    MAX_LINUX_SOCKET_TIMEOUT_MICROS, MIN_LINUX_SOCKET_TIMEOUT_MICROS, ReadIoDisposition,
    WriteIoDisposition, clamp_linux_socket_timeout, classify_read_io_error_kind,
    classify_write_io_error_kind, peer_identity_from_linux_ucred, read_chunk_with_deadline,
    remaining_socket_deadline_timeout, write_frame_with_deadline,
};
#[cfg(target_os = "linux")]
pub use linux_os::{
    InMemoryLinuxContentSource, LinuxContentSource, LinuxOsSystemOps, LinuxUnixSocketConnection,
    NoContentSource,
};
pub use os_policy::DEFAULT_MAX_MANAGED_FILE_BYTES;
