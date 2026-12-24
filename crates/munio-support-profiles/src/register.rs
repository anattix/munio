//! Named support profiles, operating modes, OS cells, and target discovery
//! (see `docs/decisions/0008-support-profiles.md`).

use alloc::string::{String, ToString};
use core::fmt;

use munio_contracts::ids::format_escaped_bounded;

/// Maximum displayed characters for untrusted dynamic strings in diagnostics.
const MAX_DIAG_CHARS: usize = 64;

/// Operating mode of a Munio command or capability query.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OperatingMode {
    /// Central server authority mode (`server`).
    Server,
    /// Agentless one-shot client mode (`remote`).
    Remote,
    /// Single-host local authority mode (`self`).
    SelfMode,
}

impl OperatingMode {
    /// All three operating modes in canonical order.
    pub const ALL: [Self; 3] = [Self::Server, Self::Remote, Self::SelfMode];

    /// Wire name of the operating mode.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Server => "server",
            Self::Remote => "remote",
            Self::SelfMode => "self",
        }
    }

    /// Parse a wire operating mode name (`server`, `remote`, `self`).
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "server" => Some(Self::Server),
            "remote" => Some(Self::Remote),
            "self" => Some(Self::SelfMode),
            _ => None,
        }
    }
}

/// Broad OS matrix cell that refines to named support profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OsCell {
    /// Windows client (`W-CL`).
    WCl = 0,
    /// Windows Server Desktop Experience (`W-SV`).
    WSv = 1,
    /// Windows Server Core (`W-SC`).
    WSc = 2,
    /// Multi-session / non-persistent VDI (`VDI`).
    Vdi = 3,
    /// Package-based Linux (`L-PKG`).
    LPkg = 4,
    /// Image-mode Linux (`L-IMG`).
    LImg = 5,
    /// macOS (`MAC`).
    Mac = 6,
    /// Kubernetes API target (`K8S`).
    K8s = 7,
    /// Pre-OS UEFI/BMC provisioning target (`PRE`).
    Pre = 8,
}

impl OsCell {
    /// Wire cell code.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WCl => "W-CL",
            Self::WSv => "W-SV",
            Self::WSc => "W-SC",
            Self::Vdi => "VDI",
            Self::LPkg => "L-PKG",
            Self::LImg => "L-IMG",
            Self::Mac => "MAC",
            Self::K8s => "K8S",
            Self::Pre => "PRE",
        }
    }
}

/// Platform support tier for a named support profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SupportTier {
    /// Tier 1 target with full host tooling.
    Tier1WithHostTools,
    /// Tier 1 target without host tools (agent-only).
    Tier1WithoutHostTools,
    /// Tier 2 target with host tools (runtime support unclaimed).
    Tier2WithHostTools,
    /// API-only remote target.
    ApiTarget,
    /// External pre-OS provisioning system.
    ExternalSystem,
}

impl SupportTier {
    /// Human-readable tier label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tier1WithHostTools => "tier-1-with-host-tools",
            Self::Tier1WithoutHostTools => "tier-1-without-host-tools",
            Self::Tier2WithHostTools => "tier-2-with-host-tools",
            Self::ApiTarget => "api-target",
            Self::ExternalSystem => "external-system",
        }
    }
}

/// The 13 named support profiles defined in `docs/decisions/0008-support-profiles.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SupportProfileId {
    /// `SP-WIN-CL-X64` — Windows 11 x86_64.
    SpWinClX64,
    /// `SP-WIN-CL-ARM64` — Windows 11 aarch64.
    SpWinClArm64,
    /// `SP-WIN-AGENT-I686` — 32-bit Windows agent-only.
    SpWinAgentI686,
    /// `SP-WIN-SV-X64` — Windows Server Desktop Experience x86_64.
    SpWinSvX64,
    /// `SP-WIN-SC-X64` — Windows Server Core x86_64.
    SpWinScX64,
    /// `SP-VDI-MS` — Multi-session / non-persistent VDI x86_64.
    SpVdiMs,
    /// `SP-LNX-PKG-X64` — Package-based Linux x86_64.
    SpLnxPkgX64,
    /// `SP-LNX-PKG-ARM64` — Package-based Linux aarch64.
    SpLnxPkgArm64,
    /// `SP-LNX-IMG` — Image-mode Linux (`bootc` / `rpm-ostree`) x86_64 & aarch64.
    SpLnxImg,
    /// `SP-MAC-ARM64` — Apple Silicon macOS aarch64.
    SpMacArm64,
    /// `SP-MAC-X64` — Intel macOS x86_64 (Tier 2, runtime support unclaimed).
    SpMacX64,
    /// `SP-K8S` — Kubernetes API target.
    SpK8s,
    /// `SP-PRE-UEFI` — Pre-OS UEFI/BMC provisioning target x86_64.
    SpPreUefi,
}

/// Static metadata for a named support profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SupportProfileInfo {
    /// Profile enum identifier.
    pub id: SupportProfileId,
    /// Canonical wire identifier (e.g. `"SP-WIN-CL-X64"`).
    pub code: &'static str,
    /// Associated OS matrix cell.
    pub os_cell: OsCell,
    /// Supported CPU architectures.
    pub architectures: &'static [&'static str],
    /// Rust target triples (empty for API/external targets).
    pub rust_targets: &'static [&'static str],
    /// Platform support tier.
    pub tier: SupportTier,
    /// Whether the profile supports acting as a `self` host.
    pub supports_self_host: bool,
    /// Whether the profile supports acting as a `remote` target.
    pub supports_remote_target: bool,
    /// Optional profile-wide limit ID when capabilities are partial/unclaimed on this profile.
    pub profile_limit_id: Option<&'static str>,
}

impl SupportProfileId {
    /// All 13 named support profiles in canonical order.
    pub const ALL: [Self; 13] = [
        Self::SpWinClX64,
        Self::SpWinClArm64,
        Self::SpWinAgentI686,
        Self::SpWinSvX64,
        Self::SpWinScX64,
        Self::SpVdiMs,
        Self::SpLnxPkgX64,
        Self::SpLnxPkgArm64,
        Self::SpLnxImg,
        Self::SpMacArm64,
        Self::SpMacX64,
        Self::SpK8s,
        Self::SpPreUefi,
    ];

    /// Canonical wire identifier (e.g. `"SP-LNX-PKG-X64"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        self.info().code
    }

    /// Parse a canonical support profile identifier.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "SP-WIN-CL-X64" => Some(Self::SpWinClX64),
            "SP-WIN-CL-ARM64" => Some(Self::SpWinClArm64),
            "SP-WIN-AGENT-I686" => Some(Self::SpWinAgentI686),
            "SP-WIN-SV-X64" => Some(Self::SpWinSvX64),
            "SP-WIN-SC-X64" => Some(Self::SpWinScX64),
            "SP-VDI-MS" => Some(Self::SpVdiMs),
            "SP-LNX-PKG-X64" => Some(Self::SpLnxPkgX64),
            "SP-LNX-PKG-ARM64" => Some(Self::SpLnxPkgArm64),
            "SP-LNX-IMG" => Some(Self::SpLnxImg),
            "SP-MAC-ARM64" => Some(Self::SpMacArm64),
            "SP-MAC-X64" => Some(Self::SpMacX64),
            "SP-K8S" => Some(Self::SpK8s),
            "SP-PRE-UEFI" => Some(Self::SpPreUefi),
            _ => None,
        }
    }

    /// Return the static [`SupportProfileInfo`] metadata for this profile.
    #[must_use]
    pub const fn info(self) -> SupportProfileInfo {
        match self {
            Self::SpWinClX64 => SupportProfileInfo {
                id: self,
                code: "SP-WIN-CL-X64",
                os_cell: OsCell::WCl,
                architectures: &["x86_64"],
                rust_targets: &["x86_64-pc-windows-msvc"],
                tier: SupportTier::Tier1WithHostTools,
                supports_self_host: true,
                supports_remote_target: true,
                profile_limit_id: None,
            },
            Self::SpWinClArm64 => SupportProfileInfo {
                id: self,
                code: "SP-WIN-CL-ARM64",
                os_cell: OsCell::WCl,
                architectures: &["aarch64"],
                rust_targets: &["aarch64-pc-windows-msvc"],
                tier: SupportTier::Tier1WithHostTools,
                supports_self_host: true,
                supports_remote_target: true,
                profile_limit_id: None,
            },
            Self::SpWinAgentI686 => SupportProfileInfo {
                id: self,
                code: "SP-WIN-AGENT-I686",
                os_cell: OsCell::WCl,
                architectures: &["i686"],
                rust_targets: &["i686-pc-windows-msvc"],
                tier: SupportTier::Tier1WithoutHostTools,
                supports_self_host: false,
                supports_remote_target: false,
                profile_limit_id: Some("LIM-SP-AGENT-ONLY"),
            },
            Self::SpWinSvX64 => SupportProfileInfo {
                id: self,
                code: "SP-WIN-SV-X64",
                os_cell: OsCell::WSv,
                architectures: &["x86_64"],
                rust_targets: &["x86_64-pc-windows-msvc"],
                tier: SupportTier::Tier1WithHostTools,
                supports_self_host: true,
                supports_remote_target: true,
                profile_limit_id: None,
            },
            Self::SpWinScX64 => SupportProfileInfo {
                id: self,
                code: "SP-WIN-SC-X64",
                os_cell: OsCell::WSc,
                architectures: &["x86_64"],
                rust_targets: &["x86_64-pc-windows-msvc"],
                tier: SupportTier::Tier1WithHostTools,
                supports_self_host: false,
                supports_remote_target: true,
                profile_limit_id: None,
            },
            Self::SpVdiMs => SupportProfileInfo {
                id: self,
                code: "SP-VDI-MS",
                os_cell: OsCell::Vdi,
                architectures: &["x86_64"],
                rust_targets: &["x86_64-pc-windows-msvc"],
                tier: SupportTier::Tier1WithHostTools,
                supports_self_host: false,
                supports_remote_target: true,
                profile_limit_id: None,
            },
            Self::SpLnxPkgX64 => SupportProfileInfo {
                id: self,
                code: "SP-LNX-PKG-X64",
                os_cell: OsCell::LPkg,
                architectures: &["x86_64"],
                rust_targets: &["x86_64-unknown-linux-gnu"],
                tier: SupportTier::Tier1WithHostTools,
                supports_self_host: true,
                supports_remote_target: true,
                profile_limit_id: None,
            },
            Self::SpLnxPkgArm64 => SupportProfileInfo {
                id: self,
                code: "SP-LNX-PKG-ARM64",
                os_cell: OsCell::LPkg,
                architectures: &["aarch64"],
                rust_targets: &["aarch64-unknown-linux-gnu"],
                tier: SupportTier::Tier1WithHostTools,
                supports_self_host: true,
                supports_remote_target: true,
                profile_limit_id: None,
            },
            Self::SpLnxImg => SupportProfileInfo {
                id: self,
                code: "SP-LNX-IMG",
                os_cell: OsCell::LImg,
                architectures: &["x86_64", "aarch64"],
                rust_targets: &["x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu"],
                tier: SupportTier::Tier1WithHostTools,
                supports_self_host: false,
                supports_remote_target: true,
                profile_limit_id: None,
            },
            Self::SpMacArm64 => SupportProfileInfo {
                id: self,
                code: "SP-MAC-ARM64",
                os_cell: OsCell::Mac,
                architectures: &["aarch64"],
                rust_targets: &["aarch64-apple-darwin"],
                tier: SupportTier::Tier1WithHostTools,
                supports_self_host: true,
                supports_remote_target: true,
                profile_limit_id: None,
            },
            Self::SpMacX64 => SupportProfileInfo {
                id: self,
                code: "SP-MAC-X64",
                os_cell: OsCell::Mac,
                architectures: &["x86_64"],
                rust_targets: &["x86_64-apple-darwin"],
                tier: SupportTier::Tier2WithHostTools,
                supports_self_host: false,
                supports_remote_target: false,
                profile_limit_id: Some("LIM-SP-MAC-X64-UNCLAIMED"),
            },
            Self::SpK8s => SupportProfileInfo {
                id: self,
                code: "SP-K8S",
                os_cell: OsCell::K8s,
                architectures: &["x86_64", "aarch64"],
                rust_targets: &[],
                tier: SupportTier::ApiTarget,
                supports_self_host: false,
                supports_remote_target: true,
                profile_limit_id: None,
            },
            Self::SpPreUefi => SupportProfileInfo {
                id: self,
                code: "SP-PRE-UEFI",
                os_cell: OsCell::Pre,
                architectures: &["x86_64"],
                rust_targets: &[],
                tier: SupportTier::ExternalSystem,
                supports_self_host: false,
                supports_remote_target: false,
                profile_limit_id: None,
            },
        }
    }
}

/// External MDM (`INT-007`) prerequisite state table (see `docs/decisions/0008-support-profiles.md`).
///
/// Defaults to [`MdmPrerequisiteState::Unknown`] so callers cannot implicitly claim MDM
/// availability without observing or supplying an explicit prerequisite state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MdmPrerequisiteState {
    /// Prerequisite state has not been observed or supplied (fail-closed default).
    Unknown,
    /// Connector reachable, target enrolled, push certificate valid.
    Available,
    /// Connector unreachable or host offline.
    ConnectorUnreachableOrOffline,
    /// Target is not enrolled in MDM.
    TargetUnenrolled,
    /// Push certificate has expired.
    PushCertificateExpired,
}

impl MdmPrerequisiteState {
    /// Parse a wire MDM prerequisite state label.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "unknown" => Some(Self::Unknown),
            "available" => Some(Self::Available),
            "connector-unreachable" => Some(Self::ConnectorUnreachableOrOffline),
            "target-unenrolled" => Some(Self::TargetUnenrolled),
            "push-certificate-expired" => Some(Self::PushCertificateExpired),
            _ => None,
        }
    }
}

/// Runtime integration prerequisite context supplied during capability resolution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IntegrationContext {
    /// INT-007 MDM prerequisite state.
    pub mdm: MdmPrerequisiteState,
}

impl Default for IntegrationContext {
    fn default() -> Self {
        Self {
            mdm: MdmPrerequisiteState::Unknown,
        }
    }
}

/// Raw target platform descriptor used for support-profile discovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetDescriptor {
    /// Operating system family (e.g. `windows`, `linux`, `macos`, `kubernetes`, `pre-uefi`).
    pub os_family: String,
    /// OS release identifier (e.g. `windows-11`, `debian-12`, `ubuntu-24.04`, `rhel-9`, `macos-15`).
    pub release: String,
    /// OS edition or variant (e.g. `client`, `server-desktop`, `server-core`, `vdi`, `pkg`, `image`).
    pub edition: String,
    /// Target CPU architecture (e.g. `x86_64`, `aarch64`, `i686`).
    pub arch: String,
}

/// Typed error for unknown targets or missing integration prerequisites.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum TargetError {
    /// Capability identifier is not in the catalog.
    UnknownCapability {
        /// Unrecognized capability ID.
        capability: String,
    },
    /// Support profile identifier is not one of the 13 named profiles.
    UnknownProfile {
        /// Unrecognized profile ID.
        profile: String,
    },
    /// Target OS family is outside the supported profiles.
    UnknownOsFamily {
        /// Observed OS family.
        os_family: String,
    },
    /// Target OS release is outside the supported profiles for a recognized OS family.
    UnknownOsRelease {
        /// Observed OS family.
        os_family: String,
        /// Observed release.
        release: String,
    },
    /// Target OS edition is outside the supported profiles.
    UnknownEdition {
        /// Observed OS family.
        os_family: String,
        /// Observed edition.
        edition: String,
    },
    /// Target CPU architecture is outside the supported profiles for that OS.
    UnknownArchitecture {
        /// Observed OS family.
        os_family: String,
        /// Observed architecture.
        arch: String,
    },
    /// Required integration prerequisite (e.g. INT-007 MDM channel) is not satisfied.
    MissingIntegrationPrerequisite {
        /// Integration capability ID (e.g. `"INT-007"`).
        integration: &'static str,
        /// Stable typed prerequisite error code.
        code: &'static str,
    },
}

impl TargetError {
    /// Stable machine-readable error code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::UnknownCapability { .. } => "unknown-capability",
            Self::UnknownProfile { .. } => "unknown-profile",
            Self::UnknownOsFamily { .. } => "unknown-os-family",
            Self::UnknownOsRelease { .. } => "unknown-os-release",
            Self::UnknownEdition { .. } => "unknown-edition",
            Self::UnknownArchitecture { .. } => "unknown-architecture",
            Self::MissingIntegrationPrerequisite { code, .. } => code,
        }
    }
}

impl fmt::Display for TargetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownCapability { capability } => {
                let safe = format_escaped_bounded(capability, MAX_DIAG_CHARS);
                write!(f, "unknown capability `{safe}`")
            }
            Self::UnknownProfile { profile } => {
                let safe = format_escaped_bounded(profile, MAX_DIAG_CHARS);
                write!(f, "unknown support profile `{safe}`")
            }
            Self::UnknownOsFamily { os_family } => {
                let safe = format_escaped_bounded(os_family, MAX_DIAG_CHARS);
                write!(f, "unknown OS family `{safe}`")
            }
            Self::UnknownOsRelease { os_family, release } => {
                let safe_release = format_escaped_bounded(release, MAX_DIAG_CHARS);
                let safe_family = format_escaped_bounded(os_family, MAX_DIAG_CHARS);
                write!(
                    f,
                    "unknown OS release `{safe_release}` for family `{safe_family}`"
                )
            }
            Self::UnknownEdition { os_family, edition } => {
                let safe_edition = format_escaped_bounded(edition, MAX_DIAG_CHARS);
                let safe_family = format_escaped_bounded(os_family, MAX_DIAG_CHARS);
                write!(
                    f,
                    "unknown edition `{safe_edition}` for family `{safe_family}`"
                )
            }
            Self::UnknownArchitecture { os_family, arch } => {
                let safe_arch = format_escaped_bounded(arch, MAX_DIAG_CHARS);
                let safe_family = format_escaped_bounded(os_family, MAX_DIAG_CHARS);
                write!(
                    f,
                    "unknown architecture `{safe_arch}` for family `{safe_family}`"
                )
            }
            Self::MissingIntegrationPrerequisite { integration, code } => {
                write!(f, "missing prerequisite for {integration}: {code}")
            }
        }
    }
}

impl core::error::Error for TargetError {}

/// Resolve a raw [`TargetDescriptor`] into one of the 13 named [`SupportProfileId`]s.
///
/// # Errors
///
/// Returns a typed [`TargetError`] (`UnknownOsFamily`, `UnknownOsRelease`, `UnknownEdition`, or
/// `UnknownArchitecture`) for any unrecognized or out-of-scope platform (including mobile OSes,
/// BSD, Arm64 bare metal, or unprofiled Linux distributions such as SUSE).
pub fn discover_profile(target: &TargetDescriptor) -> Result<SupportProfileId, TargetError> {
    let family = target.os_family.as_str();
    let release = target.release.as_str();
    let edition = target.edition.as_str();
    let arch = target.arch.as_str();

    match family {
        "windows" => match edition {
            "client" => {
                if release != "windows-11" && release != "windows-10-32bit" {
                    return Err(TargetError::UnknownOsRelease {
                        os_family: family.to_string(),
                        release: release.to_string(),
                    });
                }
                match arch {
                    "x86_64" if release == "windows-11" => Ok(SupportProfileId::SpWinClX64),
                    "aarch64" if release == "windows-11" => Ok(SupportProfileId::SpWinClArm64),
                    "i686" if release == "windows-10-32bit" => Ok(SupportProfileId::SpWinAgentI686),
                    _ => Err(TargetError::UnknownArchitecture {
                        os_family: family.to_string(),
                        arch: arch.to_string(),
                    }),
                }
            }
            "server-desktop" => {
                if !matches!(
                    release,
                    "windows-server-2019" | "windows-server-2022" | "windows-server-2025"
                ) {
                    return Err(TargetError::UnknownOsRelease {
                        os_family: family.to_string(),
                        release: release.to_string(),
                    });
                }
                if arch == "x86_64" {
                    Ok(SupportProfileId::SpWinSvX64)
                } else {
                    Err(TargetError::UnknownArchitecture {
                        os_family: family.to_string(),
                        arch: arch.to_string(),
                    })
                }
            }
            "server-core" => {
                if !matches!(
                    release,
                    "windows-server-2019" | "windows-server-2022" | "windows-server-2025"
                ) {
                    return Err(TargetError::UnknownOsRelease {
                        os_family: family.to_string(),
                        release: release.to_string(),
                    });
                }
                if arch == "x86_64" {
                    Ok(SupportProfileId::SpWinScX64)
                } else {
                    Err(TargetError::UnknownArchitecture {
                        os_family: family.to_string(),
                        arch: arch.to_string(),
                    })
                }
            }
            "vdi" => {
                if !matches!(
                    release,
                    "windows-11-multisession"
                        | "windows-server-2022-vdi"
                        | "windows-server-2025-vdi"
                ) {
                    return Err(TargetError::UnknownOsRelease {
                        os_family: family.to_string(),
                        release: release.to_string(),
                    });
                }
                if arch == "x86_64" {
                    Ok(SupportProfileId::SpVdiMs)
                } else {
                    Err(TargetError::UnknownArchitecture {
                        os_family: family.to_string(),
                        arch: arch.to_string(),
                    })
                }
            }
            _ => Err(TargetError::UnknownEdition {
                os_family: family.to_string(),
                edition: edition.to_string(),
            }),
        },
        "linux" => match edition {
            "pkg" => {
                if !matches!(
                    release,
                    "debian-12"
                        | "debian-13"
                        | "ubuntu-22.04"
                        | "ubuntu-24.04"
                        | "ubuntu-26.04"
                        | "rhel-9"
                        | "rhel-10"
                ) {
                    return Err(TargetError::UnknownOsRelease {
                        os_family: family.to_string(),
                        release: release.to_string(),
                    });
                }
                match arch {
                    "x86_64" => Ok(SupportProfileId::SpLnxPkgX64),
                    "aarch64" => Ok(SupportProfileId::SpLnxPkgArm64),
                    _ => Err(TargetError::UnknownArchitecture {
                        os_family: family.to_string(),
                        arch: arch.to_string(),
                    }),
                }
            }
            "image" => {
                if !matches!(release, "bootc" | "rpm-ostree") {
                    return Err(TargetError::UnknownOsRelease {
                        os_family: family.to_string(),
                        release: release.to_string(),
                    });
                }
                match arch {
                    "x86_64" | "aarch64" => Ok(SupportProfileId::SpLnxImg),
                    _ => Err(TargetError::UnknownArchitecture {
                        os_family: family.to_string(),
                        arch: arch.to_string(),
                    }),
                }
            }
            _ => Err(TargetError::UnknownEdition {
                os_family: family.to_string(),
                edition: edition.to_string(),
            }),
        },
        "macos" => {
            if !matches!(release, "macos-14" | "macos-15" | "macos-26") {
                return Err(TargetError::UnknownOsRelease {
                    os_family: family.to_string(),
                    release: release.to_string(),
                });
            }
            if edition != "desktop" {
                return Err(TargetError::UnknownEdition {
                    os_family: family.to_string(),
                    edition: edition.to_string(),
                });
            }
            match arch {
                "aarch64" => Ok(SupportProfileId::SpMacArm64),
                "x86_64" => Ok(SupportProfileId::SpMacX64),
                _ => Err(TargetError::UnknownArchitecture {
                    os_family: family.to_string(),
                    arch: arch.to_string(),
                }),
            }
        }
        "kubernetes" => {
            if !matches!(
                release,
                "k8s-1.31" | "k8s-1.32" | "k8s-1.33" | "k8s-1.34" | "k8s-1.35" | "k8s-1.36"
            ) {
                return Err(TargetError::UnknownOsRelease {
                    os_family: family.to_string(),
                    release: release.to_string(),
                });
            }
            if edition != "cluster-api" {
                return Err(TargetError::UnknownEdition {
                    os_family: family.to_string(),
                    edition: edition.to_string(),
                });
            }
            match arch {
                "x86_64" | "aarch64" => Ok(SupportProfileId::SpK8s),
                _ => Err(TargetError::UnknownArchitecture {
                    os_family: family.to_string(),
                    arch: arch.to_string(),
                }),
            }
        }
        "pre-uefi" => {
            if release != "uefi-secure-boot" {
                return Err(TargetError::UnknownOsRelease {
                    os_family: family.to_string(),
                    release: release.to_string(),
                });
            }
            if edition != "bare-metal" {
                return Err(TargetError::UnknownEdition {
                    os_family: family.to_string(),
                    edition: edition.to_string(),
                });
            }
            if arch == "x86_64" {
                Ok(SupportProfileId::SpPreUefi)
            } else {
                Err(TargetError::UnknownArchitecture {
                    os_family: family.to_string(),
                    arch: arch.to_string(),
                })
            }
        }
        _ => Err(TargetError::UnknownOsFamily {
            os_family: family.to_string(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use alloc::format;

    use super::*;

    fn td(f: &str, r: &str, e: &str, a: &str) -> TargetDescriptor {
        TargetDescriptor {
            os_family: f.to_string(),
            release: r.to_string(),
            edition: e.to_string(),
            arch: a.to_string(),
        }
    }

    #[test]
    fn enum_round_trips_and_metadata_are_complete() {
        for mode in OperatingMode::ALL {
            assert_eq!(OperatingMode::parse(mode.as_str()), Some(mode));
        }
        assert_eq!(OperatingMode::parse("invalid"), None);

        let cells = [
            (OsCell::WCl, "W-CL"),
            (OsCell::WSv, "W-SV"),
            (OsCell::WSc, "W-SC"),
            (OsCell::Vdi, "VDI"),
            (OsCell::LPkg, "L-PKG"),
            (OsCell::LImg, "L-IMG"),
            (OsCell::Mac, "MAC"),
            (OsCell::K8s, "K8S"),
            (OsCell::Pre, "PRE"),
        ];
        for (cell, expected) in cells {
            assert_eq!(cell.as_str(), expected);
        }

        let tiers = [
            (SupportTier::Tier1WithHostTools, "tier-1-with-host-tools"),
            (
                SupportTier::Tier1WithoutHostTools,
                "tier-1-without-host-tools",
            ),
            (SupportTier::Tier2WithHostTools, "tier-2-with-host-tools"),
            (SupportTier::ApiTarget, "api-target"),
            (SupportTier::ExternalSystem, "external-system"),
        ];
        for (tier, expected) in tiers {
            assert_eq!(tier.as_str(), expected);
        }

        for profile in SupportProfileId::ALL {
            let code = profile.as_str();
            assert_eq!(SupportProfileId::parse(code), Some(profile));
            let info = profile.info();
            assert_eq!(info.id, profile);
            assert_eq!(info.code, code);
        }
        assert_eq!(SupportProfileId::parse("SP-UNKNOWN"), None);

        let mdm_states = [
            (MdmPrerequisiteState::Unknown, "unknown"),
            (MdmPrerequisiteState::Available, "available"),
            (
                MdmPrerequisiteState::ConnectorUnreachableOrOffline,
                "connector-unreachable",
            ),
            (MdmPrerequisiteState::TargetUnenrolled, "target-unenrolled"),
            (
                MdmPrerequisiteState::PushCertificateExpired,
                "push-certificate-expired",
            ),
        ];
        for (state, expected) in mdm_states {
            assert_eq!(MdmPrerequisiteState::parse(expected), Some(state));
        }
        assert_eq!(MdmPrerequisiteState::parse("other"), None);
        assert_eq!(
            IntegrationContext::default().mdm,
            MdmPrerequisiteState::Unknown
        );
    }

    #[test]
    fn target_error_codes_and_display_cover_all_variants() {
        let cases = [
            (
                TargetError::UnknownCapability {
                    capability: "CAP-X".to_string(),
                },
                "unknown-capability",
                "CAP-X",
            ),
            (
                TargetError::UnknownProfile {
                    profile: "SP-X".to_string(),
                },
                "unknown-profile",
                "SP-X",
            ),
            (
                TargetError::UnknownOsFamily {
                    os_family: "freebsd".to_string(),
                },
                "unknown-os-family",
                "freebsd",
            ),
            (
                TargetError::UnknownOsRelease {
                    os_family: "linux".to_string(),
                    release: "suse".to_string(),
                },
                "unknown-os-release",
                "suse",
            ),
            (
                TargetError::UnknownEdition {
                    os_family: "windows".to_string(),
                    edition: "home".to_string(),
                },
                "unknown-edition",
                "home",
            ),
            (
                TargetError::UnknownArchitecture {
                    os_family: "macos".to_string(),
                    arch: "riscv64".to_string(),
                },
                "unknown-architecture",
                "riscv64",
            ),
            (
                TargetError::MissingIntegrationPrerequisite {
                    integration: "INT-007",
                    code: "missing-mdm-channel",
                },
                "missing-mdm-channel",
                "INT-007",
            ),
        ];
        for (err, expected_code, expected_substr) in cases {
            assert_eq!(err.code(), expected_code);
            let msg = format!("{err}");
            assert!(
                msg.contains(expected_substr),
                "display `{msg}` missing `{expected_substr}`"
            );
        }

        // Control characters and oversized inputs are escaped and bounded in Display.
        let hostile = format!("evil\x1b[31m\n{}", "a".repeat(200));
        for err in [
            TargetError::UnknownCapability {
                capability: hostile.clone(),
            },
            TargetError::UnknownProfile {
                profile: hostile.clone(),
            },
            TargetError::UnknownOsFamily {
                os_family: hostile.clone(),
            },
            TargetError::UnknownOsRelease {
                os_family: hostile.clone(),
                release: hostile.clone(),
            },
            TargetError::UnknownEdition {
                os_family: hostile.clone(),
                edition: hostile.clone(),
            },
            TargetError::UnknownArchitecture {
                os_family: hostile.clone(),
                arch: hostile,
            },
        ] {
            let rendered = format!("{err}");
            assert!(!rendered.contains('\x1b'));
            assert!(!rendered.contains('\n'));
            assert!(rendered.contains("[truncated]"));
        }
    }

    #[test]
    fn discover_profile_maps_all_13_profiles_and_rejects_unknown_targets() {
        let valid = [
            (
                td("windows", "windows-11", "client", "x86_64"),
                SupportProfileId::SpWinClX64,
            ),
            (
                td("windows", "windows-11", "client", "aarch64"),
                SupportProfileId::SpWinClArm64,
            ),
            (
                td("windows", "windows-10-32bit", "client", "i686"),
                SupportProfileId::SpWinAgentI686,
            ),
            (
                td("windows", "windows-server-2022", "server-desktop", "x86_64"),
                SupportProfileId::SpWinSvX64,
            ),
            (
                td("windows", "windows-server-2025", "server-core", "x86_64"),
                SupportProfileId::SpWinScX64,
            ),
            (
                td("windows", "windows-11-multisession", "vdi", "x86_64"),
                SupportProfileId::SpVdiMs,
            ),
            (
                td("windows", "windows-server-2022-vdi", "vdi", "x86_64"),
                SupportProfileId::SpVdiMs,
            ),
            (
                td("windows", "windows-server-2025-vdi", "vdi", "x86_64"),
                SupportProfileId::SpVdiMs,
            ),
            (
                td("linux", "debian-12", "pkg", "x86_64"),
                SupportProfileId::SpLnxPkgX64,
            ),
            (
                td("linux", "ubuntu-24.04", "pkg", "aarch64"),
                SupportProfileId::SpLnxPkgArm64,
            ),
            (
                td("linux", "ubuntu-26.04", "pkg", "x86_64"),
                SupportProfileId::SpLnxPkgX64,
            ),
            (
                td("linux", "ubuntu-26.04", "pkg", "aarch64"),
                SupportProfileId::SpLnxPkgArm64,
            ),
            (
                td("linux", "bootc", "image", "x86_64"),
                SupportProfileId::SpLnxImg,
            ),
            (
                td("linux", "rpm-ostree", "image", "aarch64"),
                SupportProfileId::SpLnxImg,
            ),
            (
                td("macos", "macos-15", "desktop", "aarch64"),
                SupportProfileId::SpMacArm64,
            ),
            (
                td("macos", "macos-14", "desktop", "x86_64"),
                SupportProfileId::SpMacX64,
            ),
            (
                td("kubernetes", "k8s-1.32", "cluster-api", "x86_64"),
                SupportProfileId::SpK8s,
            ),
            (
                td("kubernetes", "k8s-1.33", "cluster-api", "aarch64"),
                SupportProfileId::SpK8s,
            ),
            (
                td("kubernetes", "k8s-1.34", "cluster-api", "x86_64"),
                SupportProfileId::SpK8s,
            ),
            (
                td("kubernetes", "k8s-1.35", "cluster-api", "aarch64"),
                SupportProfileId::SpK8s,
            ),
            (
                td("kubernetes", "k8s-1.36", "cluster-api", "x86_64"),
                SupportProfileId::SpK8s,
            ),
            (
                td("pre-uefi", "uefi-secure-boot", "bare-metal", "x86_64"),
                SupportProfileId::SpPreUefi,
            ),
        ];
        for (target, expected) in valid {
            assert_eq!(discover_profile(&target), Ok(expected));
        }

        let invalid = [
            (
                td("windows", "windows-xp", "client", "x86_64"),
                "unknown-os-release",
            ),
            (
                td("windows", "windows-10-32bit", "client", "x86_64"),
                "unknown-architecture",
            ),
            (
                td("windows", "windows-10-32bit", "client", "aarch64"),
                "unknown-architecture",
            ),
            (
                td("windows", "windows-11", "client", "i686"),
                "unknown-architecture",
            ),
            (
                td("windows", "windows-11", "client", "riscv64"),
                "unknown-architecture",
            ),
            (
                td("windows", "windows-server-2016", "server-desktop", "x86_64"),
                "unknown-os-release",
            ),
            (
                td(
                    "windows",
                    "windows-server-2022",
                    "server-desktop",
                    "aarch64",
                ),
                "unknown-architecture",
            ),
            (
                td("windows", "windows-server-2016", "server-core", "x86_64"),
                "unknown-os-release",
            ),
            (
                td("windows", "windows-server-2022", "server-core", "aarch64"),
                "unknown-architecture",
            ),
            (
                td("windows", "windows-10-vdi", "vdi", "x86_64"),
                "unknown-os-release",
            ),
            (
                td("windows", "windows-11-multisession", "vdi", "aarch64"),
                "unknown-architecture",
            ),
            (
                td("windows", "windows-server-2025-vdi", "vdi", "aarch64"),
                "unknown-architecture",
            ),
            (
                td("windows", "windows-11", "iot", "x86_64"),
                "unknown-edition",
            ),
            (
                td("linux", "suse-15", "pkg", "x86_64"),
                "unknown-os-release",
            ),
            (
                td("linux", "debian-12", "pkg", "riscv64"),
                "unknown-architecture",
            ),
            (
                td("linux", "ubuntu-26.04", "pkg", "riscv64"),
                "unknown-architecture",
            ),
            (
                td("linux", "fedora-silverblue", "image", "x86_64"),
                "unknown-os-release",
            ),
            (
                td("linux", "bootc", "image", "riscv64"),
                "unknown-architecture",
            ),
            (
                td("linux", "debian-12", "snap", "x86_64"),
                "unknown-edition",
            ),
            (
                td("macos", "macos-13", "desktop", "aarch64"),
                "unknown-os-release",
            ),
            (
                td("macos", "macos-15", "server", "aarch64"),
                "unknown-edition",
            ),
            (
                td("macos", "macos-15", "desktop", "riscv64"),
                "unknown-architecture",
            ),
            (
                td("kubernetes", "k8s-1.28", "cluster-api", "x86_64"),
                "unknown-os-release",
            ),
            (
                td("kubernetes", "k8s-1.37", "cluster-api", "x86_64"),
                "unknown-os-release",
            ),
            (
                td("kubernetes", "k8s-1.36", "cluster-api", "s390x"),
                "unknown-architecture",
            ),
            (
                td("kubernetes", "k8s-1.32", "managed", "x86_64"),
                "unknown-edition",
            ),
            (
                td("kubernetes", "k8s-1.32", "cluster-api", "s390x"),
                "unknown-architecture",
            ),
            (
                td("pre-uefi", "bios-legacy", "bare-metal", "x86_64"),
                "unknown-os-release",
            ),
            (
                td("pre-uefi", "uefi-secure-boot", "vm", "x86_64"),
                "unknown-edition",
            ),
            (
                td("pre-uefi", "uefi-secure-boot", "bare-metal", "aarch64"),
                "unknown-architecture",
            ),
            (
                td("freebsd", "freebsd-14", "base", "x86_64"),
                "unknown-os-family",
            ),
        ];
        for (target, expected_code) in invalid {
            let err = discover_profile(&target);
            assert!(err.is_err(), "target {target:?} must fail");
            if let Err(e) = err {
                assert_eq!(e.code(), expected_code, "target {target:?}");
            }
        }
    }
}
