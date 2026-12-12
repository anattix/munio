//! Canonical tenant-scoped asset identity, issuer-qualified aliases, collision quarantine,
//! explicit merge/split adjudication, and clone/reimage lifecycle reconciliation.

use std::collections::BTreeSet;
use std::fmt;

use munio_contracts::ids::{PrincipalId, TenantId, is_canonical_identifier};

use crate::error::InventoryError;

/// Maximum aliases permitted on a single asset.
pub const MAX_ALIASES_PER_ASSET: usize = 64;

/// Maximum UTF-8 byte length for alias issuer, realm, namespace, value, or display name fields.
pub const MAX_IDENTITY_FIELD_BYTES: usize = 256;

/// Maximum confidence rating in basis points (`10_000` represents full certainty).
pub const MAX_CONFIDENCE_BPS: u16 = 10_000;

/// Canonical non-nil lowercase UUID asset identifier (`8-4-4-4-12`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AssetId(String);

impl AssetId {
    /// Parse a canonical non-nil lowercase UUID asset identifier.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError::InvalidAssetId`] if `raw` is not a 36-byte lowercase hex UUID
    /// or equals the nil sentinel `00000000-0000-0000-0000-000000000000`.
    pub fn parse(raw: &str) -> Result<Self, InventoryError> {
        let parsed = TenantId::parse(raw).map_err(|_| InventoryError::InvalidAssetId)?;
        if parsed.is_nil() {
            return Err(InventoryError::InvalidAssetId);
        }
        Ok(Self(raw.to_owned()))
    }

    /// Return the canonical string representation.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for AssetId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Lifecycle state of an inventory asset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AssetLifecycleState {
    /// Normal active asset eligible for inventory observation and policy targeting.
    Active,
    /// Quarantined due to ambiguous identity correlation; excluded from targeting and attribution.
    Quarantined,
    /// Decommissioned or superseded asset retained for historical audit only.
    Retired,
    /// Superseded source asset recorded as cloned into a distinct successor.
    Cloned,
    /// Superseded OS instance recorded as reimaged into a distinct successor.
    Reimaged,
}

impl AssetLifecycleState {
    /// Return `true` only when the asset is active and eligible for targeting / attribution.
    #[must_use]
    pub const fn is_targetable(self) -> bool {
        matches!(self, Self::Active)
    }

    /// Canonical lowercase wire representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Quarantined => "quarantined",
            Self::Retired => "retired",
            Self::Cloned => "cloned",
            Self::Reimaged => "reimaged",
        }
    }

    /// Parse a canonical lowercase wire lifecycle label.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "active" => Some(Self::Active),
            "quarantined" => Some(Self::Quarantined),
            "retired" => Some(Self::Retired),
            "cloned" => Some(Self::Cloned),
            "reimaged" => Some(Self::Reimaged),
            _ => None,
        }
    }
}

impl fmt::Display for AssetLifecycleState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Trust authority class of an [`ExternalIdAlias`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AliasAuthority {
    /// Cryptographically enrolled device identity verified by a trusted issuer.
    AuthoritativeEnrolled,
    /// Non-cryptographic or reusable identifier (serial, hostname, MAC, display name, SMBIOS UUID).
    ///
    /// Weak identifiers must never force an automatic merge or displace an enrolled identity.
    WeakIdentifier,
}

impl AliasAuthority {
    /// Canonical lowercase wire representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AuthoritativeEnrolled => "authoritative-enrolled",
            Self::WeakIdentifier => "weak-identifier",
        }
    }
}

/// Uniqueness scope governing alias collision detection within a tenant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AliasUniquenessScope {
    /// Alias value must be unique across the entire tenant for its namespace.
    TenantWide,
    /// Alias value must be unique within `(issuer, realm, namespace)` inside the tenant.
    IssuerRealm,
}

impl AliasUniquenessScope {
    /// Canonical lowercase wire representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TenantWide => "tenant-wide",
            Self::IssuerRealm => "issuer-realm",
        }
    }
}

/// Canonical typed uniqueness-scope key used for collision detection within a tenant.
///
/// Using a structured key eliminates delimiter-collision ambiguities when alias values contain
/// punctuation such as colons.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AliasCollisionKey {
    /// Tenant-wide collision scope: unique by `(namespace, value)`.
    TenantWide {
        /// Identifier namespace.
        namespace: String,
        /// Identifier value.
        value: String,
    },
    /// Issuer-and-realm collision scope: unique by `(issuer, realm, namespace, value)`.
    IssuerRealm {
        /// Issuing authority.
        issuer: String,
        /// Administrative realm.
        realm: String,
        /// Identifier namespace.
        namespace: String,
        /// Identifier value.
        value: String,
    },
}

impl fmt::Display for AliasCollisionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TenantWide { namespace, value } => write!(
                f,
                "tenant:{}:{}:{}:{}",
                namespace.len(),
                namespace,
                value.len(),
                value
            ),
            Self::IssuerRealm {
                issuer,
                realm,
                namespace,
                value,
            } => write!(
                f,
                "issuer:{}:{}:{}:{}:{}:{}:{}:{}",
                issuer.len(),
                issuer,
                realm.len(),
                realm,
                namespace.len(),
                namespace,
                value.len(),
                value
            ),
        }
    }
}

/// Issuer-qualified identity assertion attached to an [`Asset`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ExternalIdAlias {
    /// Issuing authority or directory system (canonical lowercase identifier).
    pub issuer: String,
    /// Administrative realm or domain within the issuer (canonical lowercase identifier).
    pub realm: String,
    /// Identifier namespace (for example `device-cert-thumbprint`, `serial`, `hostname`, `mac`).
    pub namespace: String,
    /// Identifier value as asserted by the issuer (non-empty bounded printable UTF-8).
    pub value: String,
    /// Uniqueness scope for collision detection.
    pub uniqueness_scope: AliasUniquenessScope,
    /// Authoritative enrolled cryptographic identity versus weak identifier.
    pub authority: AliasAuthority,
    /// Confidence score in basis points (`0..=10_000`).
    pub confidence_bps: u16,
    /// Inclusive validity start timestamp (Unix seconds).
    pub valid_from_unix: u64,
    /// Optional exclusive validity end timestamp (Unix seconds).
    pub valid_until_unix: Option<u64>,
    /// Whether the trusted ingestion boundary attested cryptographic verification of this alias.
    ///
    /// This flag does not perform signature verification itself; callers must only set it to
    /// `true` after verifying the enrolment proof at the ingestion boundary.
    pub caller_attested_verified: bool,
}

impl ExternalIdAlias {
    /// Validate structural, temporal, and attestation invariants of this alias.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError::InvalidField`] if any field is malformed, out of range, or if
    /// an [`AliasAuthority::AuthoritativeEnrolled`] alias is not attested as verified by the
    /// ingestion boundary.
    pub fn validate(&self) -> Result<(), InventoryError> {
        validate_canonical_token(&self.issuer, "alias.issuer")?;
        validate_canonical_token(&self.realm, "alias.realm")?;
        validate_canonical_token(&self.namespace, "alias.namespace")?;
        validate_printable_bounded(&self.value, "alias.value")?;
        if self.confidence_bps > MAX_CONFIDENCE_BPS {
            return Err(InventoryError::InvalidField {
                field: "alias.confidence_bps",
                detail: "must be <= 10000 basis points",
            });
        }
        if let Some(until) = self.valid_until_unix
            && until < self.valid_from_unix
        {
            return Err(InventoryError::InvalidField {
                field: "alias.valid_until_unix",
                detail: "must be >= valid_from_unix",
            });
        }
        if self.authority == AliasAuthority::AuthoritativeEnrolled && !self.caller_attested_verified
        {
            return Err(InventoryError::InvalidField {
                field: "alias.caller_attested_verified",
                detail: "authoritative enrolled alias must carry boundary verification attestation",
            });
        }
        Ok(())
    }

    /// Return `true` when this alias is within its validity interval at `now_unix`.
    #[must_use]
    pub const fn is_active_at(&self, now_unix: u64) -> bool {
        if now_unix < self.valid_from_unix {
            return false;
        }
        match self.valid_until_unix {
            Some(until) => now_unix < until,
            None => true,
        }
    }

    /// Deterministic uniqueness-scope key used for collision detection within a tenant.
    #[must_use]
    pub fn collision_key(&self) -> AliasCollisionKey {
        match self.uniqueness_scope {
            AliasUniquenessScope::TenantWide => AliasCollisionKey::TenantWide {
                namespace: self.namespace.clone(),
                value: self.value.clone(),
            },
            AliasUniquenessScope::IssuerRealm => AliasCollisionKey::IssuerRealm {
                issuer: self.issuer.clone(),
                realm: self.realm.clone(),
                namespace: self.namespace.clone(),
                value: self.value.clone(),
            },
        }
    }
}

/// Structural invariant marker confirming lifecycle successors never inherit predecessor grants,
/// approvals, or execution receipts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuthorityInheritancePolicy {
    /// Successor assets always start with zero inherited grants, approvals, or execution receipts.
    NeverInherit,
}

/// Explicit lifecycle reconciliation event preserving separation between hardware asset,
/// OS instance, disposable clone, and hostname reuse.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LifecycleReconciliationKind {
    /// Operating system reimage on existing hardware.
    Reimage,
    /// Fresh cryptographic re-enrolment replacing a prior enrolled identity.
    ReEnrolment,
    /// Virtual machine cloned from an existing VM or template.
    VmClone,
    /// Disposable or pooled VDI session/instance provisioned from a pool template.
    VdiPoolMember,
    /// Hostname reassigned from a prior asset to a distinct asset.
    HostnameReuse,
}

impl LifecycleReconciliationKind {
    /// Canonical lowercase wire representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Reimage => "reimage",
            Self::ReEnrolment => "re-enrolment",
            Self::VmClone => "vm-clone",
            Self::VdiPoolMember => "vdi-pool-member",
            Self::HostnameReuse => "hostname-reuse",
        }
    }

    /// Predecessor lifecycle transition applied when reconciling this event.
    #[must_use]
    pub const fn predecessor_next_state(self) -> AssetLifecycleState {
        match self {
            Self::Reimage => AssetLifecycleState::Reimaged,
            Self::ReEnrolment => AssetLifecycleState::Retired,
            Self::VmClone => AssetLifecycleState::Cloned,
            Self::VdiPoolMember | Self::HostnameReuse => AssetLifecycleState::Active,
        }
    }
}

/// Deterministic cause of an ambiguous identity correlation resulting in quarantine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AmbiguityReason {
    /// Two or more assets presented the same alias within its uniqueness scope.
    AliasCollisionAcrossAssets,
    /// One observation presented conflicting authoritative aliases pointing to distinct assets.
    ConflictingAuthoritativeAliases,
}

impl AmbiguityReason {
    /// Canonical lowercase wire representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AliasCollisionAcrossAssets => "alias-collision-across-assets",
            Self::ConflictingAuthoritativeAliases => "conflicting-authoritative-aliases",
        }
    }
}

/// Outcome of correlating an observed asset identity against tenant inventory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CorrelationOutcome {
    /// Authoritative identity matched a single active existing asset.
    MatchedExisting {
        /// Canonical identifier of the matched asset.
        asset_id: AssetId,
    },
    /// Authoritative identity registered as a new active asset.
    CreatedNew {
        /// Canonical identifier of the newly created asset.
        asset_id: AssetId,
    },
    /// Observation carried only weak identifiers and was registered as a separate unmerged asset
    /// without displacing or mutating any enrolled asset.
    WeakIdentifierOnlyNew {
        /// Canonical identifier of the unmerged asset.
        asset_id: AssetId,
    },
    /// Ambiguous identity correlation detected; all affected assets have been quarantined from
    /// targeting and evidence attribution until explicitly adjudicated.
    QuarantinedAmbiguous {
        /// All quarantined asset identifiers involved in the ambiguity.
        asset_ids: BTreeSet<AssetId>,
        /// Colliding uniqueness-scope alias key.
        collision_key: AliasCollisionKey,
        /// Deterministic ambiguity classification.
        reason: AmbiguityReason,
    },
}

/// Recorded identity lifecycle or adjudication action in [`IdentityHistoryEntry`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IdentityHistoryAction {
    /// Asset identity created.
    Created,
    /// Asset quarantined due to correlation ambiguity.
    Quarantined,
    /// Explicit operator merge adjudicated.
    Merged,
    /// Explicit operator split adjudicated.
    Split,
    /// Explicit operator quarantine clearance adjudicated.
    QuarantineCleared,
    /// Explicit clone, reimage, re-enrolment, VDI pool, or hostname-reuse reconciliation.
    LifecycleReconciled,
}

impl IdentityHistoryAction {
    /// Canonical lowercase wire representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Quarantined => "quarantined",
            Self::Merged => "merged",
            Self::Split => "split",
            Self::QuarantineCleared => "quarantine-cleared",
            Self::LifecycleReconciled => "lifecycle-reconciled",
        }
    }
}

/// Immutable audit history entry recording identity creation, quarantine, merge, split, or
/// lifecycle reconciliation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityHistoryEntry {
    /// Monotonic per-tenant sequence number.
    pub event_seq: u64,
    /// Primary asset identifier affected by this entry.
    pub asset_id: AssetId,
    /// Recorded identity action.
    pub action: IdentityHistoryAction,
    /// Actor or system principal responsible for the change.
    pub actor: PrincipalId,
    /// Event timestamp (Unix seconds).
    pub occurred_at_unix: u64,
    /// Human-readable bounded audit detail.
    pub detail: String,
    /// Additional related asset identifiers (for example merged predecessors or split targets).
    pub related_assets: BTreeSet<AssetId>,
}

/// Canonical tenant-scoped inventory asset aggregate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asset {
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Canonical non-nil UUID asset identifier.
    pub asset_id: AssetId,
    /// Human-readable bounded asset display name.
    pub display_name: String,
    /// Optional observed hostname.
    pub hostname: Option<String>,
    /// Current lifecycle state.
    pub lifecycle_state: AssetLifecycleState,
    /// Issuer-qualified identity aliases bound to this asset.
    pub aliases: Vec<ExternalIdAlias>,
    /// Optional lineage link to a predecessor asset (never implies grant/approval inheritance).
    pub predecessor_asset_id: Option<AssetId>,
    /// Explicit authority inheritance policy (always [`AuthorityInheritancePolicy::NeverInherit`]).
    pub authority_inheritance: AuthorityInheritancePolicy,
    /// Optional quarantine reason populated while `lifecycle_state == Quarantined`.
    pub quarantine_reason: Option<String>,
    /// Creation timestamp (Unix seconds).
    pub created_at_unix: u64,
    /// Last modification timestamp (Unix seconds).
    pub updated_at_unix: u64,
    /// Last liveness observation timestamp (Unix seconds).
    pub last_seen_unix: Option<u64>,
    /// Last full inventory snapshot timestamp (Unix seconds).
    pub last_full_inventory_unix: Option<u64>,
}

impl Asset {
    /// Return `true` when this asset holds at least one active boundary-attested
    /// authoritative enrolled alias at `now_unix`.
    #[must_use]
    pub fn has_active_authoritative_alias(&self, now_unix: u64) -> bool {
        self.aliases.iter().any(|alias| {
            alias.authority == AliasAuthority::AuthoritativeEnrolled
                && alias.caller_attested_verified
                && alias.is_active_at(now_unix)
        })
    }

    /// Return `true` only when this asset is active and eligible for targeting and evidence
    /// attribution.
    #[must_use]
    pub const fn is_targetable(&self) -> bool {
        self.lifecycle_state.is_targetable()
    }
}

/// Validate a canonical lowercase ASCII identifier within [`MAX_IDENTITY_FIELD_BYTES`].
///
/// # Errors
///
/// Returns [`InventoryError::InvalidField`] if `raw` is empty, exceeds the length cap, or
/// contains disallowed characters.
pub(crate) fn validate_canonical_token(
    raw: &str,
    field: &'static str,
) -> Result<(), InventoryError> {
    if raw.len() > MAX_IDENTITY_FIELD_BYTES || !is_canonical_identifier(raw) {
        return Err(InventoryError::InvalidField {
            field,
            detail: "must be a canonical lowercase ASCII identifier (1..=256 bytes)",
        });
    }
    Ok(())
}

/// Validate a canonical lowercase entity or principal identifier (`[a-z0-9._:@/-]`, `1..=256` bytes).
///
/// Accepts asset UUIDs, canonical service identifiers, and [`PrincipalId`] values containing `@`.
///
/// # Errors
///
/// Returns [`InventoryError::InvalidField`] if `raw` is empty, exceeds [`MAX_IDENTITY_FIELD_BYTES`],
/// or contains disallowed characters.
pub(crate) fn validate_entity_id(raw: &str, field: &'static str) -> Result<(), InventoryError> {
    let bytes = raw.as_bytes();
    if bytes.is_empty()
        || bytes.len() > MAX_IDENTITY_FIELD_BYTES
        || !bytes.iter().all(|&b| {
            b.is_ascii_lowercase()
                || b.is_ascii_digit()
                || matches!(b, b'.' | b'_' | b'-' | b'@' | b':' | b'/')
        })
    {
        return Err(InventoryError::InvalidField {
            field,
            detail: "must be a canonical lowercase entity identifier ([a-z0-9._:@/-], 1..=256 bytes)",
        });
    }
    Ok(())
}

/// Return `true` when `ch` is a control, line/paragraph separator, bidi override/isolate,
/// or zero-width invisible spoofing character forbidden in inventory display/alias fields.
pub(crate) fn is_forbidden_display_char(ch: char) -> bool {
    ch.is_control()
        || matches!(
            u32::from(ch),
            0x00AD
                | 0x061C
                | 0x180E
                | 0x200B..=0x200F
                | 0x2028..=0x202E
                | 0x2060..=0x206F
                | 0xFEFF
                | 0xFFF9..=0xFFFB
        )
}

/// Validate a non-empty bounded printable UTF-8 field without control, bidi, or zero-width
/// spoofing characters.
///
/// # Errors
///
/// Returns [`InventoryError::InvalidField`] if `raw` is blank, exceeds
/// [`MAX_IDENTITY_FIELD_BYTES`], or contains forbidden control/format characters.
pub(crate) fn validate_printable_bounded(
    raw: &str,
    field: &'static str,
) -> Result<(), InventoryError> {
    if raw.trim().is_empty() || raw.len() > MAX_IDENTITY_FIELD_BYTES {
        return Err(InventoryError::InvalidField {
            field,
            detail: "must be non-empty and <= 256 UTF-8 bytes",
        });
    }
    if raw.chars().any(is_forbidden_display_char) {
        return Err(InventoryError::InvalidField {
            field,
            detail: "must not contain control, bidi, or zero-width spoofing characters",
        });
    }
    Ok(())
}
