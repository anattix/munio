//! Bounded inventory snapshots (hardware, OS, boot chain, virtualization/VDI lineage,
//! normalized software inventory), freshness evaluation, and pinned OCSF 1.10.0 class 5001
//! projection via `munio-evidence`.

use std::collections::BTreeMap;
use std::fmt;

use munio_contracts::digest::{DomainTag, Sha256Digest};
use munio_contracts::ids::{PrincipalId, TenantId};
use munio_contracts::mcj1::{JsonValue, MCJ1_MAX_SAFE_INT};
use munio_crypto::digest::{Sha256DomainHasher, try_sha256};
use munio_evidence::EVIDENCE_SCHEMA_VERSION;
use munio_evidence::base64::decode_standard;
use munio_evidence::ocsf::{OcsfProjection, project_authenticated_to_ocsf};
use munio_evidence::verifier::{
    AuthoritySource, EvidenceSignatureVerifier, verify_evidence_authenticated,
};

use crate::error::InventoryError;
use crate::identity::{
    AssetId, AssetLifecycleState, StoredAssetView, validate_canonical_token, validate_entity_id,
    validate_printable_bounded,
};
use crate::safety::ManagementPath;
use crate::verifier::{InventoryVerifierContext, VerifierContextId};

/// Maximum software items permitted in a single [`InventorySnapshot`].
pub const MAX_SOFTWARE_ITEMS: usize = 4096;

/// Maximum historical snapshots retained per asset in memory.
pub const MAX_SNAPSHOT_HISTORY_PER_ASSET: usize = 64;

/// Maximum Base64 signature payload bytes forwarded to Evidence 0.2 schema validation.
pub const MAX_EVIDENCE_SIGNATURE_B64_BYTES: usize = 8192;

/// Maximum tolerated forward clock skew for ingested snapshot timestamps (5 minutes).
pub const MAX_SNAPSHOT_CLOCK_SKEW_SECS: u64 = 300;

/// Domain-separation prefix for canonical MCJ-1 inventory snapshot SHA-256 digests.
pub const DOMAIN_INVENTORY_SNAPSHOT_SHA256: &[u8] = b"munio:inventory:snapshot:mcj1:sha256:v1\0";

/// Domain-separation prefix for derived Evidence 0.2 `record_id` digests binding
/// `(tenant_id, asset_id, snapshot_id, snapshot_digest)`.
pub const DOMAIN_INVENTORY_EVIDENCE_RECORD_ID_SHA256: &[u8] =
    b"munio:inventory:evidence-record-id:sha256:v2\0";

/// UEFI, Secure Boot, CA trust state, SBAT, and TPM boot-chain facts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootChainFacts {
    /// Whether UEFI firmware mode is active.
    pub uefi_enabled: bool,
    /// Whether UEFI Secure Boot enforcement is enabled.
    pub secure_boot_enabled: bool,
    /// Whether the 2011 UEFI CA certificate is present in `db`.
    pub db_2011_ca_present: bool,
    /// Whether the 2023 UEFI CA certificate is present in `db`.
    pub db_2023_ca_present: bool,
    /// Optional SBAT revocation generation string.
    pub sbat_level: Option<String>,
    /// Optional TPM specification version string (for example `"2.0"`).
    pub tpm_version: Option<String>,
    /// Whether measured boot attestation succeeded on the most recent boot.
    pub measured_boot_verified: bool,
}

impl BootChainFacts {
    /// Validate optional bounded string fields.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError::InvalidField`] if `sbat_level` or `tpm_version` is empty or
    /// contains control characters.
    pub fn validate(&self) -> Result<(), InventoryError> {
        if let Some(sbat) = &self.sbat_level {
            validate_printable_bounded(sbat, "boot_chain.sbat_level")?;
        }
        if let Some(tpm) = &self.tpm_version {
            validate_printable_bounded(tpm, "boot_chain.tpm_version")?;
        }
        Ok(())
    }
}

/// Virtualization or VDI execution host category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum VirtualizationKind {
    /// Bare-metal physical machine.
    Physical,
    /// Standard persistent virtual machine.
    VirtualMachine,
    /// Non-persistent pooled VDI instance reset on logoff/reboot.
    VdiNonPersistent,
    /// Dedicated persistent VDI instance.
    VdiPersistent,
    /// Container or microVM guest.
    Container,
}

impl VirtualizationKind {
    /// Canonical lowercase wire representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Physical => "physical",
            Self::VirtualMachine => "virtual-machine",
            Self::VdiNonPersistent => "vdi-non-persistent",
            Self::VdiPersistent => "vdi-persistent",
            Self::Container => "container",
        }
    }
}

impl fmt::Display for VirtualizationKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Virtualization and VDI lineage facts distinguishing physical hosts from pooled clones.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VirtualizationLineage {
    /// Host virtualization category.
    pub kind: VirtualizationKind,
    /// Optional hypervisor or cloud platform name.
    pub hypervisor: Option<String>,
    /// Optional VDI delivery pool identifier.
    pub pool_id: Option<String>,
    /// Optional golden image or template identifier.
    pub template_id: Option<String>,
}

impl VirtualizationLineage {
    /// Validate optional bounded string fields.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError::InvalidField`] if any optional field is blank or malformed.
    pub fn validate(&self) -> Result<(), InventoryError> {
        if let Some(hv) = &self.hypervisor {
            validate_printable_bounded(hv, "virtualization.hypervisor")?;
        }
        if let Some(pool) = &self.pool_id {
            validate_canonical_token(pool, "virtualization.pool_id")?;
        }
        if let Some(tmpl) = &self.template_id {
            validate_canonical_token(tmpl, "virtualization.template_id")?;
        }
        Ok(())
    }
}

/// Normalized hardware, operating system, boot-chain, and virtualization facts for an asset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HardwareOsFacts {
    /// Canonical lowercase OS family (for example `"linux"`, `"windows"`, `"macos"`).
    pub os_family: String,
    /// OS product name.
    pub os_name: String,
    /// OS release version string.
    pub os_version: String,
    /// Kernel version string.
    pub kernel_version: String,
    /// CPU architecture (for example `"x86_64"`, `"aarch64"`).
    pub architecture: String,
    /// Logical CPU core count (`>= 1`).
    pub cpu_cores: u32,
    /// Installed physical memory in MiB (`>= 1`).
    pub memory_mib: u64,
    /// Firmware, Secure Boot, SBAT, and TPM facts.
    pub boot_chain: BootChainFacts,
    /// Virtualization / VDI lineage facts.
    pub virtualization: VirtualizationLineage,
}

impl HardwareOsFacts {
    /// Validate all hardware, OS, boot-chain, and virtualization invariants.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError::InvalidField`] if any required field is invalid or zero.
    pub fn validate(&self) -> Result<(), InventoryError> {
        validate_canonical_token(&self.os_family, "hardware_os.os_family")?;
        validate_printable_bounded(&self.os_name, "hardware_os.os_name")?;
        validate_printable_bounded(&self.os_version, "hardware_os.os_version")?;
        validate_printable_bounded(&self.kernel_version, "hardware_os.kernel_version")?;
        validate_canonical_token(&self.architecture, "hardware_os.architecture")?;
        if self.cpu_cores == 0 {
            return Err(InventoryError::InvalidField {
                field: "hardware_os.cpu_cores",
                detail: "must be >= 1",
            });
        }
        if self.memory_mib == 0 {
            return Err(InventoryError::InvalidField {
                field: "hardware_os.memory_mib",
                detail: "must be >= 1 MiB",
            });
        }
        if !i64::try_from(self.memory_mib).is_ok_and(|v| v <= MCJ1_MAX_SAFE_INT) {
            return Err(InventoryError::InvalidField {
                field: "hardware_os.memory_mib",
                detail: "memory_mib exceeds canonical MCJ-1 safe integer range (<= 2^53 - 1)",
            });
        }
        self.boot_chain.validate()?;
        self.virtualization.validate()?;
        Ok(())
    }
}

/// Installation scope of a normalized software inventory entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SoftwareScope {
    /// Machine-wide installation affecting all users.
    Machine,
    /// Per-user installation scoped to a user profile.
    User,
}

impl SoftwareScope {
    /// Canonical lowercase wire representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Machine => "machine",
            Self::User => "user",
        }
    }
}

/// Normalized software installation record with optional catalog correlation beyond display name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SoftwareItem {
    /// Software publisher or vendor.
    pub publisher: String,
    /// Normalized product name.
    pub product: String,
    /// Installed version string.
    pub version: String,
    /// Target architecture (canonical lowercase token).
    pub architecture: String,
    /// Machine-wide versus per-user installation scope.
    pub scope: SoftwareScope,
    /// Package manager or installation source (canonical lowercase token, e.g. `dpkg`, `msi`, `winget`).
    pub install_source: String,
    /// Optional normalized catalog identifier (for example PURL-style or canonical catalog ID).
    pub catalog_id: Option<String>,
    /// Optional content digest of the installed package or binary.
    pub package_digest: Option<Sha256Digest>,
}

impl SoftwareItem {
    /// Validate bounded fields of this software record.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError::InvalidField`] if any field is empty, malformed, or out of bounds.
    pub fn validate(&self) -> Result<(), InventoryError> {
        validate_printable_bounded(&self.publisher, "software.publisher")?;
        validate_printable_bounded(&self.product, "software.product")?;
        validate_printable_bounded(&self.version, "software.version")?;
        validate_canonical_token(&self.architecture, "software.architecture")?;
        validate_canonical_token(&self.install_source, "software.install_source")?;
        if let Some(catalog_id) = &self.catalog_id {
            validate_printable_bounded(catalog_id, "software.catalog_id")?;
        }
        Ok(())
    }
}

/// Freshness and liveness classification of an asset's inventory state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FreshnessState {
    /// Asset liveness and full inventory snapshot are within the freshness window.
    Fresh,
    /// Asset has been observed previously, but liveness or full inventory is stale or clock-skewed.
    Stale,
    /// Asset has never completed an inventory observation.
    NeverObserved,
}

impl FreshnessState {
    /// Canonical lowercase wire representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Fresh => "fresh",
            Self::Stale => "stale",
            Self::NeverObserved => "never-observed",
        }
    }
}

/// Evaluate asset freshness from `last_seen_unix` and `last_full_inventory_unix`.
///
/// An asset is [`FreshnessState::Fresh`] only when both `last_seen_unix` and
/// `last_full_inventory_unix` are present, neither is in the future relative to `now_unix`,
/// and both are within `max_stale_secs`.
#[must_use]
pub const fn evaluate_freshness(
    last_seen_unix: Option<u64>,
    last_full_inventory_unix: Option<u64>,
    now_unix: u64,
    max_stale_secs: u64,
) -> FreshnessState {
    match (last_seen_unix, last_full_inventory_unix) {
        (None, None) => FreshnessState::NeverObserved,
        (Some(_), None) | (None, Some(_)) => FreshnessState::Stale,
        (Some(seen), Some(full)) => {
            if seen > now_unix || full > now_unix {
                FreshnessState::Stale
            } else if now_unix - seen <= max_stale_secs && now_unix - full <= max_stale_secs {
                FreshnessState::Fresh
            } else {
                FreshnessState::Stale
            }
        }
    }
}

/// Bounded point-in-time inventory snapshot for a tenant-scoped asset.
///
/// Snapshots must be wrapped in [`AuthenticatedSnapshot`] via
/// [`AuthenticatedSnapshot::authenticate_at`] before ingestion or OCSF evidence projection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InventorySnapshot {
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Target asset identifier.
    pub asset_id: AssetId,
    /// Canonical snapshot record identifier.
    pub snapshot_id: String,
    /// Inventory snapshot schema version token (for example `"1.0"`).
    pub schema_version: String,
    /// RFC 3339 collection timestamp string.
    pub collected_at_rfc3339: String,
    /// Collection timestamp in Unix seconds (must agree with `collected_at_rfc3339`).
    pub collected_at_unix: u64,
    /// Authenticated collector principal (agent or agentless collector).
    pub collector: PrincipalId,
    /// Transport or observation path used to collect this snapshot.
    pub collection_path: ManagementPath,
    /// Cryptographic SHA-256 digest of the canonical domain-separated snapshot payload.
    pub snapshot_digest: Sha256Digest,
    /// Hardware, OS, boot-chain, and virtualization facts.
    pub hardware_os: HardwareOsFacts,
    /// Bounded normalized software inventory items.
    pub software: Vec<SoftwareItem>,
}

impl InventorySnapshot {
    /// Compute the deterministic domain-separated SHA-256 digest over the canonical MCJ-1
    /// representation of all snapshot payload fields (excluding `snapshot_digest`).
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError::InvalidField`] if an integer field exceeds the MCJ-1 safe
    /// integer range or canonical serialization exceeds MCJ-1 bounds.
    pub fn canonical_digest(&self) -> Result<Sha256Digest, InventoryError> {
        const fn digest_err(detail: &'static str) -> InventoryError {
            InventoryError::InvalidField {
                field: "snapshot.snapshot_digest",
                detail,
            }
        }
        let collected_at_i64 = i64::try_from(self.collected_at_unix)
            .ok()
            .filter(|&v| v <= MCJ1_MAX_SAFE_INT)
            .ok_or(InventoryError::InvalidField {
                field: "snapshot.collected_at_unix",
                detail: "timestamp exceeds canonical MCJ-1 safe integer range (<= 2^53 - 1)",
            })?;
        let memory_mib_i64 = i64::try_from(self.hardware_os.memory_mib)
            .ok()
            .filter(|&v| v <= MCJ1_MAX_SAFE_INT)
            .ok_or(InventoryError::InvalidField {
                field: "hardware_os.memory_mib",
                detail: "memory_mib exceeds canonical MCJ-1 safe integer range (<= 2^53 - 1)",
            })?;

        let mut boot_chain = BTreeMap::new();
        boot_chain.insert(
            "uefi_enabled".to_owned(),
            JsonValue::Bool(self.hardware_os.boot_chain.uefi_enabled),
        );
        boot_chain.insert(
            "secure_boot_enabled".to_owned(),
            JsonValue::Bool(self.hardware_os.boot_chain.secure_boot_enabled),
        );
        boot_chain.insert(
            "db_2011_ca_present".to_owned(),
            JsonValue::Bool(self.hardware_os.boot_chain.db_2011_ca_present),
        );
        boot_chain.insert(
            "db_2023_ca_present".to_owned(),
            JsonValue::Bool(self.hardware_os.boot_chain.db_2023_ca_present),
        );
        boot_chain.insert(
            "sbat_level".to_owned(),
            self.hardware_os
                .boot_chain
                .sbat_level
                .as_ref()
                .map_or(JsonValue::Null, |v| JsonValue::String(v.clone())),
        );
        boot_chain.insert(
            "tpm_version".to_owned(),
            self.hardware_os
                .boot_chain
                .tpm_version
                .as_ref()
                .map_or(JsonValue::Null, |v| JsonValue::String(v.clone())),
        );
        boot_chain.insert(
            "measured_boot_verified".to_owned(),
            JsonValue::Bool(self.hardware_os.boot_chain.measured_boot_verified),
        );

        let mut virtualization = BTreeMap::new();
        virtualization.insert(
            "kind".to_owned(),
            JsonValue::String(self.hardware_os.virtualization.kind.as_str().to_owned()),
        );
        virtualization.insert(
            "hypervisor".to_owned(),
            self.hardware_os
                .virtualization
                .hypervisor
                .as_ref()
                .map_or(JsonValue::Null, |v| JsonValue::String(v.clone())),
        );
        virtualization.insert(
            "pool_id".to_owned(),
            self.hardware_os
                .virtualization
                .pool_id
                .as_ref()
                .map_or(JsonValue::Null, |v| JsonValue::String(v.clone())),
        );
        virtualization.insert(
            "template_id".to_owned(),
            self.hardware_os
                .virtualization
                .template_id
                .as_ref()
                .map_or(JsonValue::Null, |v| JsonValue::String(v.clone())),
        );

        let mut hardware_os = BTreeMap::new();
        hardware_os.insert(
            "os_family".to_owned(),
            JsonValue::String(self.hardware_os.os_family.clone()),
        );
        hardware_os.insert(
            "os_name".to_owned(),
            JsonValue::String(self.hardware_os.os_name.clone()),
        );
        hardware_os.insert(
            "os_version".to_owned(),
            JsonValue::String(self.hardware_os.os_version.clone()),
        );
        hardware_os.insert(
            "kernel_version".to_owned(),
            JsonValue::String(self.hardware_os.kernel_version.clone()),
        );
        hardware_os.insert(
            "architecture".to_owned(),
            JsonValue::String(self.hardware_os.architecture.clone()),
        );
        hardware_os.insert(
            "cpu_cores".to_owned(),
            JsonValue::Int(i64::from(self.hardware_os.cpu_cores)),
        );
        hardware_os.insert("memory_mib".to_owned(), JsonValue::Int(memory_mib_i64));
        hardware_os.insert("boot_chain".to_owned(), JsonValue::Object(boot_chain));
        hardware_os.insert(
            "virtualization".to_owned(),
            JsonValue::Object(virtualization),
        );

        let mut payload = BTreeMap::new();
        payload.insert(
            "tenant_id".to_owned(),
            JsonValue::String(self.tenant_id.as_str().to_owned()),
        );
        payload.insert(
            "asset_id".to_owned(),
            JsonValue::String(self.asset_id.as_str().to_owned()),
        );
        payload.insert(
            "snapshot_id".to_owned(),
            JsonValue::String(self.snapshot_id.clone()),
        );
        payload.insert(
            "schema_version".to_owned(),
            JsonValue::String(self.schema_version.clone()),
        );
        payload.insert(
            "collected_at_rfc3339".to_owned(),
            JsonValue::String(self.collected_at_rfc3339.clone()),
        );
        payload.insert(
            "collected_at_unix".to_owned(),
            JsonValue::Int(collected_at_i64),
        );
        payload.insert(
            "collector".to_owned(),
            JsonValue::String(self.collector.as_str().to_owned()),
        );
        payload.insert(
            "collection_path".to_owned(),
            JsonValue::String(self.collection_path.as_str().to_owned()),
        );
        payload.insert("hardware_os".to_owned(), JsonValue::Object(hardware_os));

        let canonical_software = canonical_software_entries(&self.software)?;
        let header_canonical = JsonValue::Object(payload)
            .to_canonical_string()
            .map_err(|_| digest_err("snapshot header exceeds canonical MCJ-1 limits"))?;
        let domain = DomainTag::new(DOMAIN_INVENTORY_SNAPSHOT_SHA256)
            .map_err(|_| digest_err("invalid snapshot digest domain tag"))?;
        let mut hasher = Sha256DomainHasher::try_new(domain)
            .map_err(|_| digest_err("snapshot digest initialization failed"))?;
        let header_len = u64::try_from(header_canonical.len())
            .map_err(|_| digest_err("snapshot header length exceeds u64"))?;
        let sw_count = u64::try_from(canonical_software.len())
            .map_err(|_| digest_err("snapshot software count exceeds u64"))?;
        hasher
            .try_update(&header_len.to_be_bytes())
            .and_then(|()| hasher.try_update(header_canonical.as_bytes()))
            .and_then(|()| hasher.try_update(&sw_count.to_be_bytes()))
            .map_err(|_| digest_err("snapshot header exceeds SHA-256 input limit"))?;

        for item_canonical in &canonical_software {
            let item_len = u64::try_from(item_canonical.len())
                .map_err(|_| digest_err("software item length exceeds u64"))?;
            hasher
                .try_update(&item_len.to_be_bytes())
                .and_then(|()| hasher.try_update(item_canonical.as_bytes()))
                .map_err(|_| digest_err("snapshot software payload exceeds SHA-256 input limit"))?;
        }

        hasher
            .try_finalize()
            .map_err(|_| digest_err("snapshot digest finalization failed"))
    }

    /// Validate tenant binding, RFC 3339 consistency, bounded limits, and canonical payload digest.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError::NilTenant`], [`InventoryError::LimitExceeded`], or
    /// [`InventoryError::InvalidField`] on violation.
    pub fn validate(&self) -> Result<(), InventoryError> {
        if self.tenant_id.is_nil() {
            return Err(InventoryError::NilTenant);
        }
        validate_canonical_token(&self.snapshot_id, "snapshot.snapshot_id")?;
        validate_canonical_token(&self.schema_version, "snapshot.schema_version")?;
        let parsed_secs = parse_rfc3339_utc_seconds(&self.collected_at_rfc3339).ok_or(
            InventoryError::InvalidField {
                field: "snapshot.collected_at_rfc3339",
                detail: "must be a valid UTC RFC 3339 timestamp (YYYY-MM-DDTHH:MM:SSZ, >= 1970)",
            },
        )?;
        if parsed_secs != self.collected_at_unix {
            return Err(InventoryError::InvalidField {
                field: "snapshot.collected_at_unix",
                detail: "must match collected_at_rfc3339 epoch seconds",
            });
        }
        if self.software.len() > MAX_SOFTWARE_ITEMS {
            return Err(InventoryError::LimitExceeded {
                limit: "snapshot.software",
                max: MAX_SOFTWARE_ITEMS,
                found: self.software.len(),
            });
        }
        self.hardware_os.validate()?;
        for item in &self.software {
            item.validate()?;
        }
        let expected_digest = self.canonical_digest()?;
        if self.snapshot_digest != expected_digest {
            return Err(InventoryError::InvalidField {
                field: "snapshot.snapshot_digest",
                detail: "snapshot digest does not match canonical snapshot payload",
            });
        }
        Ok(())
    }

    /// Validate structural invariants, canonical digest, and forward clock-skew bound against
    /// `now_unix`.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError`] if [`Self::validate`] fails or if `collected_at_unix` is more
    /// than [`MAX_SNAPSHOT_CLOCK_SKEW_SECS`] in the future relative to `now_unix`.
    pub fn validate_at(&self, now_unix: u64) -> Result<(), InventoryError> {
        self.validate()?;
        if self.collected_at_unix > now_unix.saturating_add(MAX_SNAPSHOT_CLOCK_SKEW_SECS) {
            return Err(InventoryError::InvalidField {
                field: "snapshot.collected_at_unix",
                detail: "snapshot timestamp exceeds maximum forward clock skew (300s)",
            });
        }
        Ok(())
    }
}

/// Cryptographic or mTLS transport authentication port enforced at snapshot admission.
///
/// # Composition Contract
///
/// Implementations are trusted composition-root ports selected once during application
/// construction and MUST NOT be caller-selectable across untrusted boundaries.
pub trait SnapshotAuthenticator: Send + Sync {
    /// Verify transport identity or cryptographic signature binding `snapshot` to
    /// `auth_evidence_ref`.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError::UnauthenticatedIngest`] (or a more specific [`InventoryError`])
    /// if the snapshot cannot be authenticated.
    fn authenticate_snapshot(
        &self,
        snapshot: &InventorySnapshot,
        auth_evidence_ref: &str,
    ) -> Result<(), InventoryError>;
}

/// Transport or signature authentication status asserted at the snapshot admission boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnapshotAuthStatus {
    /// Snapshot transport or cryptographic signature claim carrying an audit reference to be
    /// verified by [`SnapshotAuthenticator`].
    Verified {
        /// Canonical authentication evidence or mTLS session reference token.
        auth_evidence_ref: String,
    },
    /// Snapshot arrived without authentication (always rejected fail-closed).
    Unauthenticated,
}

/// Type-state wrapper proving an [`InventorySnapshot`] passed [`SnapshotAuthenticator`]
/// verification, structural validation, forward clock-skew enforcement against
/// `authenticated_at_unix`, and canonical SHA-256 digest verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedSnapshot {
    snapshot: InventorySnapshot,
    auth_evidence_ref: String,
    authenticated_at_unix: u64,
    verifier_context_id: VerifierContextId,
}

impl AuthenticatedSnapshot {
    /// Authenticate and validate `snapshot` against a trusted `now_unix` clock reading using
    /// `verifiers`, returning an [`AuthenticatedSnapshot`] proof only when `auth` is
    /// [`SnapshotAuthStatus::Verified`], `snapshot.validate_at(now_unix)` succeeds (including
    /// forward clock-skew checks), and `verifiers`'s [`SnapshotAuthenticator`] accepts the
    /// snapshot.
    ///
    /// # Clock Trust Contract
    ///
    /// `now_unix` MUST be read from a trusted server clock, never from untrusted caller input.
    /// Repository admission (`InventoryRepository::ingest_snapshot`) and live projection
    /// (`InventoryRepository::project_live_snapshot_to_ocsf`) independently revalidate
    /// `collected_at_unix` against the repository's configured `InventoryClock`.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError::UnauthenticatedIngest`] if `auth` is
    /// [`SnapshotAuthStatus::Unauthenticated`] or `verifiers`'s authenticator rejects the
    /// snapshot, or [`InventoryError`] if `auth_evidence_ref` or `snapshot` fails validation or
    /// clock-skew checks.
    pub fn authenticate_at(
        snapshot: InventorySnapshot,
        auth: SnapshotAuthStatus,
        verifiers: &InventoryVerifierContext,
        now_unix: u64,
    ) -> Result<Self, InventoryError> {
        let auth_evidence_ref = match auth {
            SnapshotAuthStatus::Verified { auth_evidence_ref } => auth_evidence_ref,
            SnapshotAuthStatus::Unauthenticated => {
                return Err(InventoryError::UnauthenticatedIngest);
            }
        };
        validate_canonical_token(&auth_evidence_ref, "snapshot.auth_evidence_ref")?;
        snapshot.validate_at(now_unix)?;
        verifiers
            .snapshot_authenticator()
            .authenticate_snapshot(&snapshot, &auth_evidence_ref)?;
        Ok(Self {
            snapshot,
            auth_evidence_ref,
            authenticated_at_unix: now_unix,
            verifier_context_id: verifiers.id(),
        })
    }

    #[must_use]
    pub(crate) const fn verifier_context_id(&self) -> VerifierContextId {
        self.verifier_context_id
    }

    /// Borrow the authenticated [`InventorySnapshot`].
    #[must_use]
    pub const fn snapshot(&self) -> &InventorySnapshot {
        &self.snapshot
    }

    /// Borrow the canonical authentication evidence reference token.
    #[must_use]
    pub fn auth_evidence_ref(&self) -> &str {
        &self.auth_evidence_ref
    }

    /// Unix timestamp (seconds) against which forward clock skew was validated at authentication.
    #[must_use]
    pub const fn authenticated_at_unix(&self) -> u64 {
        self.authenticated_at_unix
    }

    /// Consume this wrapper and return the validated [`InventorySnapshot`].
    #[must_use]
    pub fn into_snapshot(self) -> InventorySnapshot {
        self.snapshot
    }
}

/// Signature envelope metadata supplied by the caller when rendering an Evidence 0.2
/// `inventory-observation` record for pinned OCSF 1.10.0 class 5001 projection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InventoryEvidenceSignature {
    /// Signer principal or key identifier.
    pub signer: String,
    /// Canonical signature algorithm label (for example `"ml-dsa-65"`).
    pub algorithm: String,
    /// Canonical SHA-256 digest of the decoded inline signature bytes (`sha256:<hex>`).
    pub digest: Sha256Digest,
    /// Standard Base64-encoded signature bytes.
    pub value_b64: String,
}

impl InventoryEvidenceSignature {
    /// Validate signature metadata fields, canonical Base64 encoding, and SHA-256 digest binding
    /// prior to Evidence 0.2 construction.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError::InvalidField`] if any field is invalid, Base64 decoding fails,
    /// decoded signature bytes are empty, or `digest` does not equal SHA-256 of decoded bytes.
    pub fn validate(&self) -> Result<(), InventoryError> {
        validate_entity_id(&self.signer, "evidence_signature.signer")?;
        validate_canonical_token(&self.algorithm, "evidence_signature.algorithm")?;
        if self.value_b64.is_empty() || self.value_b64.len() > MAX_EVIDENCE_SIGNATURE_B64_BYTES {
            return Err(InventoryError::InvalidField {
                field: "evidence_signature.value_b64",
                detail: "must be 1..=8192 Base64 bytes",
            });
        }
        let decoded =
            decode_standard(&self.value_b64).map_err(|_| InventoryError::InvalidField {
                field: "evidence_signature.value_b64",
                detail: "must be valid canonical standard Base64",
            })?;
        if decoded.is_empty() {
            return Err(InventoryError::InvalidField {
                field: "evidence_signature.value_b64",
                detail: "decoded signature bytes must be non-empty",
            });
        }
        let actual_digest = try_sha256(&decoded).map_err(|_| InventoryError::InvalidField {
            field: "evidence_signature.digest",
            detail: "decoded signature value exceeds SHA-256 length limit",
        })?;
        if actual_digest != self.digest {
            return Err(InventoryError::InvalidField {
                field: "evidence_signature.digest",
                detail: "signature digest does not match SHA-256 of decoded value_b64",
            });
        }
        Ok(())
    }
}

/// Derive a deterministic, tenant-, asset-, label-, and content-bound Evidence 0.2 `record_id`
/// bounded to `<= 256` ASCII graphic bytes.
///
/// Every record identifier is derived by hashing length-framed
/// `(tenant_id, asset_id, snapshot_id, snapshot_digest)` under
/// [`DOMAIN_INVENTORY_EVIDENCE_RECORD_ID_SHA256`]. As a result:
/// - distinct tenants or assets sharing a `snapshot_id` never collide,
/// - reusing a `snapshot_id` label after retention rollover with distinct snapshot content
///   produces a distinct `record_id` and distinct OCSF `metadata.uid`, and
/// - re-projecting identical authenticated snapshot content is deterministic.
///
/// # Downstream Envelope Deduplication Contract
///
/// `record_id` identifies the logical inventory **observation** `(tenant_id, asset_id,
/// snapshot_id, snapshot_digest)` rather than a specific signing envelope. Downstream sinks
/// ingesting multiple authenticated envelopes for the same observation (for example both a
/// server-signed and a self-mode-signed envelope, or re-signing under key rotation) MUST NOT
/// overwrite an existing envelope solely by `record_id`; instead they MUST retain multiple
/// verified envelopes per observation or key stored envelope rows by
/// `(record_id, authority.source, signature.signer, signature.digest)`.
///
/// # Errors
///
/// Returns [`InventoryError::NilTenant`] if `tenant_id` is nil, [`InventoryError::InvalidField`]
/// if `snapshot_id` is not a valid entity identifier, or [`InventoryError::EvidenceProjection`] if
/// domain-separated hashing fails.
pub fn derive_inventory_evidence_record_id(
    tenant_id: &TenantId,
    asset_id: &AssetId,
    snapshot_id: &str,
    snapshot_digest: &Sha256Digest,
) -> Result<String, InventoryError> {
    let hash_err =
        || InventoryError::EvidenceProjection("evidence record id hashing failed".to_owned());
    if tenant_id.is_nil() {
        return Err(InventoryError::NilTenant);
    }
    validate_entity_id(snapshot_id, "snapshot.snapshot_id")?;
    let domain =
        DomainTag::new(DOMAIN_INVENTORY_EVIDENCE_RECORD_ID_SHA256).map_err(|_| hash_err())?;
    let mut hasher = Sha256DomainHasher::try_new(domain).map_err(|_| hash_err())?;
    for part in [
        tenant_id.as_str().as_bytes(),
        asset_id.as_str().as_bytes(),
        snapshot_id.as_bytes(),
        snapshot_digest.as_bytes().as_slice(),
    ] {
        let len = u64::try_from(part.len()).map_err(|_| hash_err())?;
        hasher
            .try_update(&len.to_be_bytes())
            .and_then(|()| hasher.try_update(part))
            .map_err(|_| hash_err())?;
    }
    let digest = hasher.try_finalize().map_err(|_| hash_err())?;
    Ok(format!("h2:{asset_id}:{}", digest.to_hex()))
}

/// Build a historical point-in-time Evidence 0.2 `inventory-observation` JSON object for `asset`
/// and `snapshot`.
///
/// # Historical Snapshot & Clock Semantics
///
/// This helper checks the lifecycle state recorded in `asset` at the moment `StoredAssetView` was
/// queried and does not re-read live repository state or recheck `snapshot.collected_at_unix`
/// against a repository clock. Callers enforcing **current live** quarantine/retirement
/// eligibility and trusted repository clock skew MUST use
/// `InventoryRepository::build_live_inventory_evidence_record`.
///
/// # Errors
///
/// Returns [`InventoryError`] if `asset` is quarantined or inactive, tenant/asset bindings
/// mismatch, or signature fields fail validation.
pub fn build_inventory_evidence_record(
    asset: &StoredAssetView,
    snapshot: &AuthenticatedSnapshot,
    authority_source: AuthoritySource,
    signature: &InventoryEvidenceSignature,
) -> Result<JsonValue, InventoryError> {
    let asset = asset.asset();
    let snap = snapshot.snapshot();
    signature.validate()?;
    if asset.tenant_id != snap.tenant_id {
        return Err(InventoryError::TenantMismatch);
    }
    if asset.asset_id != snap.asset_id {
        return Err(InventoryError::InvalidField {
            field: "snapshot.asset_id",
            detail: "snapshot asset_id does not match asset",
        });
    }
    match asset.lifecycle_state {
        AssetLifecycleState::Active => {}
        AssetLifecycleState::Quarantined => {
            return Err(InventoryError::AssetQuarantined(asset.asset_id.to_string()));
        }
        AssetLifecycleState::Retired
        | AssetLifecycleState::Cloned
        | AssetLifecycleState::Reimaged => {
            return Err(InventoryError::AssetInactive(asset.asset_id.to_string()));
        }
    }

    let mut subject = BTreeMap::new();
    subject.insert("kind".to_owned(), JsonValue::String("asset".to_owned()));
    subject.insert(
        "id".to_owned(),
        JsonValue::String(asset.asset_id.as_str().to_owned()),
    );
    subject.insert(
        "name".to_owned(),
        JsonValue::String(asset.display_name.clone()),
    );
    if let Some(hostname) = &asset.hostname {
        subject.insert("hostname".to_owned(), JsonValue::String(hostname.clone()));
    }

    let executed_via = match authority_source {
        AuthoritySource::Server => "server-inventory",
        AuthoritySource::SelfMode => "self-inventory",
    };

    let mut authority = BTreeMap::new();
    authority.insert("origin".to_owned(), JsonValue::String("native".to_owned()));
    authority.insert(
        "source".to_owned(),
        JsonValue::String(authority_source.as_str().to_owned()),
    );
    authority.insert(
        "executed_via".to_owned(),
        JsonValue::String(executed_via.to_owned()),
    );
    authority.insert("import_ref".to_owned(), JsonValue::Null);

    let mut observation = BTreeMap::new();
    observation.insert(
        "method".to_owned(),
        JsonValue::String(snap.collection_path.as_str().to_owned()),
    );
    observation.insert(
        "collected_at".to_owned(),
        JsonValue::String(snap.collected_at_rfc3339.clone()),
    );
    observation.insert(
        "collector".to_owned(),
        JsonValue::String(snap.collector.as_str().to_owned()),
    );

    let mut result = BTreeMap::new();
    result.insert(
        "status".to_owned(),
        JsonValue::String("observed".to_owned()),
    );

    let mut sig = BTreeMap::new();
    sig.insert(
        "signer".to_owned(),
        JsonValue::String(signature.signer.clone()),
    );
    sig.insert(
        "algorithm".to_owned(),
        JsonValue::String(signature.algorithm.clone()),
    );
    sig.insert(
        "digest".to_owned(),
        JsonValue::String(format!("sha256:{}", signature.digest.to_hex())),
    );
    sig.insert(
        "value".to_owned(),
        JsonValue::String(signature.value_b64.clone()),
    );

    let mut root = BTreeMap::new();
    root.insert(
        "schema_version".to_owned(),
        JsonValue::String(EVIDENCE_SCHEMA_VERSION.to_owned()),
    );
    root.insert(
        "profile".to_owned(),
        JsonValue::String("inventory-observation".to_owned()),
    );
    let record_id = derive_inventory_evidence_record_id(
        &snap.tenant_id,
        &snap.asset_id,
        &snap.snapshot_id,
        &snap.snapshot_digest,
    )?;
    root.insert("record_id".to_owned(), JsonValue::String(record_id));
    root.insert(
        "tenant_id".to_owned(),
        JsonValue::String(snap.tenant_id.as_str().to_owned()),
    );
    root.insert("authority".to_owned(), JsonValue::Object(authority));
    root.insert(
        "critical_extensions".to_owned(),
        JsonValue::Array(Vec::new()),
    );
    root.insert("subject".to_owned(), JsonValue::Object(subject));
    root.insert("observation".to_owned(), JsonValue::Object(observation));
    root.insert("result".to_owned(), JsonValue::Object(result));
    root.insert(
        "inventory_schema_version".to_owned(),
        JsonValue::String(snap.schema_version.clone()),
    );
    root.insert(
        "snapshot_digest".to_owned(),
        JsonValue::String(format!("sha256:{}", snap.snapshot_digest.to_hex())),
    );
    root.insert("signature".to_owned(), JsonValue::Object(sig));

    Ok(JsonValue::Object(root))
}

/// Project an [`AuthenticatedSnapshot`] into a pinned OCSF 1.10.0 Device Inventory Info
/// (class `5001`) projection via `munio-evidence` after authenticating the Evidence 0.2 record
/// signature with `verifier`.
///
/// # Historical Snapshot & Clock Semantics
///
/// This helper evaluates the point-in-time `StoredAssetView` lifecycle state and assumes the
/// caller supplied a trusted clock when constructing `snapshot`. Callers enforcing **current
/// live** quarantine/retirement eligibility and repository clock validation MUST use
/// `InventoryRepository::project_live_snapshot_to_ocsf`.
///
/// # Errors
///
/// Returns [`InventoryError::AssetQuarantined`] or [`InventoryError::AssetInactive`] if `asset`
/// is not active, [`InventoryError::TenantMismatch`] or [`InventoryError::InvalidField`] if
/// bindings or signature metadata fail validation, or [`InventoryError::EvidenceProjection`] if
/// Evidence 0.2 schema validation, cryptographic signature verification, or canonical
/// serialization fails.
pub fn project_snapshot_to_ocsf(
    asset: &StoredAssetView,
    snapshot: &AuthenticatedSnapshot,
    authority_source: AuthoritySource,
    signature: &InventoryEvidenceSignature,
    verifier: &dyn EvidenceSignatureVerifier,
) -> Result<OcsfProjection, InventoryError> {
    let record = build_inventory_evidence_record(asset, snapshot, authority_source, signature)?;
    let canonical = record
        .to_canonical_string()
        .map_err(|err| InventoryError::EvidenceProjection(err.to_string()))?;
    let authenticated = verify_evidence_authenticated(canonical.as_bytes(), verifier)
        .map_err(|err| InventoryError::EvidenceProjection(err.to_string()))?;
    Ok(project_authenticated_to_ocsf(&authenticated))
}

fn canonical_software_entries(software: &[SoftwareItem]) -> Result<Vec<String>, InventoryError> {
    let mut entries = Vec::with_capacity(software.len());
    for item in software {
        let mut obj = BTreeMap::new();
        obj.insert(
            "publisher".to_owned(),
            JsonValue::String(item.publisher.clone()),
        );
        obj.insert(
            "product".to_owned(),
            JsonValue::String(item.product.clone()),
        );
        obj.insert(
            "version".to_owned(),
            JsonValue::String(item.version.clone()),
        );
        obj.insert(
            "architecture".to_owned(),
            JsonValue::String(item.architecture.clone()),
        );
        obj.insert(
            "scope".to_owned(),
            JsonValue::String(item.scope.as_str().to_owned()),
        );
        obj.insert(
            "install_source".to_owned(),
            JsonValue::String(item.install_source.clone()),
        );
        obj.insert(
            "catalog_id".to_owned(),
            item.catalog_id
                .as_ref()
                .map_or(JsonValue::Null, |v| JsonValue::String(v.clone())),
        );
        obj.insert(
            "package_digest".to_owned(),
            item.package_digest.as_ref().map_or(JsonValue::Null, |d| {
                JsonValue::String(format!("sha256:{}", d.to_hex()))
            }),
        );
        let item_canonical = JsonValue::Object(obj).to_canonical_string().map_err(|_| {
            InventoryError::InvalidField {
                field: "snapshot.snapshot_digest",
                detail: "software item exceeds canonical MCJ-1 limits",
            }
        })?;
        entries.push(item_canonical);
    }
    entries.sort();
    for pair in entries.windows(2) {
        if pair[0] == pair[1] {
            let hex = try_sha256(pair[0].as_bytes())
                .map_err(|_| InventoryError::InvalidField {
                    field: "snapshot.snapshot_digest",
                    detail: "duplicate software item exceeds SHA-256 length limit",
                })?
                .to_hex();
            let short = hex.get(..16).unwrap_or(hex.as_str());
            return Err(InventoryError::DuplicateEntity {
                kind: "software",
                id: format!("sha256:{short}"),
            });
        }
    }
    Ok(entries)
}

fn parse_rfc3339_utc_seconds(raw: &str) -> Option<u64> {
    let b = raw.as_bytes();
    if b.len() != 20 {
        return None;
    }
    if b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
        || b[19] != b'Z'
    {
        return None;
    }
    let year: i64 = parse_ascii_digits(&b[0..4])?;
    let month: u32 = u32::try_from(parse_ascii_digits(&b[5..7])?).ok()?;
    let day: u32 = u32::try_from(parse_ascii_digits(&b[8..10])?).ok()?;
    let hour: u64 = u64::try_from(parse_ascii_digits(&b[11..13])?).ok()?;
    let minute: u64 = u64::try_from(parse_ascii_digits(&b[14..16])?).ok()?;
    let second: u64 = u64::try_from(parse_ascii_digits(&b[17..19])?).ok()?;

    if !(1..=12).contains(&month) || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let max_day = days_in_month(year, month);
    if day == 0 || day > max_day {
        return None;
    }
    let days = days_from_unix_epoch(year, month, day)?;
    days.checked_mul(86_400)?
        .checked_add(hour * 3_600)?
        .checked_add(minute * 60)?
        .checked_add(second)
}

fn parse_ascii_digits(slice: &[u8]) -> Option<i64> {
    let mut acc: i64 = 0;
    for &byte in slice {
        if !byte.is_ascii_digit() {
            return None;
        }
        acc = acc * 10 + i64::from(byte - b'0');
    }
    Some(acc)
}

const fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

const fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

fn days_from_unix_epoch(year: i64, month: u32, day: u32) -> Option<u64> {
    let m = i64::from(month);
    let y = if m <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let adj_m = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * adj_m + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days_since_epoch = era * 146_097 + doe - 719_468;
    u64::try_from(days_since_epoch).ok()
}
