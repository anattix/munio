//! Canonical tenant-scoped asset identity, issuer-qualified aliases, collision quarantine,
//! explicit merge/split adjudication, and clone/reimage lifecycle reconciliation.

use std::collections::BTreeSet;
use std::fmt;

use munio_contracts::ids::{PrincipalId, TenantId, is_canonical_identifier};

use crate::error::InventoryError;
use crate::verifier::{InventoryVerifierContext, VerifierContextId};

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

impl std::borrow::Borrow<str> for AssetId {
    fn borrow(&self) -> &str {
        &self.0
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

/// Issuer-qualified identity assertion prior to boundary attestation wrapping into
/// [`VerifiedExternalIdAlias`].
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
}

impl ExternalIdAlias {
    /// Canonicalize a raw alias `value` according to the equivalence rules of `namespace`.
    ///
    /// Supported equivalence namespaces:
    /// - `"hostname"`, `"fqdn"`, `"dns-name"`: trimmed, single trailing `.` stripped, lowercase
    ///   ASCII DNS labels (`1..=63` bytes of `[a-z0-9-]`, total `<= 253` bytes, no leading/trailing
    ///   hyphen per label).
    /// - `"mac"`, `"mac-address"`: trimmed, parsed from `aa:bb:cc:dd:ee:ff`, `aa-bb-cc-dd-ee-ff`,
    ///   `aabb.ccdd.eeff`, or 12 contiguous hex digits into canonical lowercase colon-separated
    ///   `aa:bb:cc:dd:ee:ff`.
    /// - `"ip"`, `"ip-address"`: trimmed, parsed as [`std::net::IpAddr`] and normalized via
    ///   [`std::net::IpAddr::to_canonical`] (RFC 5952 lowercase compressed IPv6 and canonical IPv4,
    ///   folding IPv4-mapped IPv6 addresses onto their IPv4 representation).
    /// - `"uuid"`, `"smbios-uuid"`: trimmed, validated as canonical 36-byte hyphenated hex UUID
    ///   (`8-4-4-4-12`) in lowercase.
    /// - `"device-cert-thumbprint"`, `"tpm-ek-sha256"`: trimmed, normalized to one canonical
    ///   SHA-256 representation (`sha256:<64-lowercase-hex>`). Inputs with or without a
    ///   case-insensitive `sha256:` prefix and uppercase hex canonicalize to `sha256:<64-lower-hex>`;
    ///   wrong-length or non-hex digests are rejected fail-closed.
    /// - All other namespaces (including `"serial"` and custom issuer-defined namespaces):
    ///   surrounding whitespace trimmed while preserving exact case so case-sensitive serial
    ///   numbers or opaque identifiers are never blanket-lowercased.
    ///
    /// Callers MUST canonicalize values before signing/attesting so that the issuer-attested
    /// value verified by [`AliasAttestationVerifier`] and the stored [`AliasCollisionKey`] always
    /// agree byte-for-byte.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError::InvalidField`] if `namespace` is not a canonical token, `raw` is
    /// empty/oversized/contains forbidden characters, or `raw` is malformed for a supported
    /// equivalence namespace.
    pub fn canonicalize_value(namespace: &str, raw: &str) -> Result<String, InventoryError> {
        validate_canonical_token(namespace, "alias.namespace")?;
        validate_printable_bounded(raw, "alias.value")?;
        let trimmed = raw.trim();
        match namespace {
            "hostname" | "fqdn" | "dns-name" => canonicalize_dns_hostname(trimmed),
            "mac" | "mac-address" => canonicalize_mac_address(trimmed),
            "ip" | "ip-address" => canonicalize_ip_address(trimmed),
            "uuid" | "smbios-uuid" => canonicalize_uuid_value(trimmed),
            "device-cert-thumbprint" | "tpm-ek-sha256" => canonicalize_thumbprint(trimmed),
            _ => Ok(trimmed.to_owned()),
        }
    }

    /// Validate structural, canonical-namespace, and temporal invariants of this alias.
    ///
    /// Surrounding whitespace and non-canonical spellings in supported equivalence namespaces
    /// (`hostname`, `fqdn`, `dns-name`, `mac`, `mac-address`, `ip`, `ip-address`, `uuid`,
    /// `smbios-uuid`, `device-cert-thumbprint`, `tpm-ek-sha256`) are rejected fail-closed so the
    /// issuer-attested value and stored [`AliasCollisionKey`] always agree byte-for-byte.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError::InvalidField`] if any field is malformed, non-canonical for its
    /// namespace, or out of range.
    pub fn validate(&self) -> Result<(), InventoryError> {
        validate_canonical_token(&self.issuer, "alias.issuer")?;
        validate_canonical_token(&self.realm, "alias.realm")?;
        validate_canonical_token(&self.namespace, "alias.namespace")?;
        validate_printable_bounded(&self.value, "alias.value")?;
        if self.value != self.value.trim() {
            return Err(InventoryError::InvalidField {
                field: "alias.value",
                detail: "must not contain leading or trailing whitespace",
            });
        }
        let canonical = Self::canonicalize_value(&self.namespace, &self.value)?;
        if self.value != canonical {
            return Err(InventoryError::InvalidField {
                field: "alias.value",
                detail: "must use canonical representation for its namespace",
            });
        }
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

    /// Return `true` when the half-open validity intervals `[valid_from_unix, valid_until_unix)`
    /// of `self` and `other` share at least one timestamp.
    ///
    /// Empty intervals (`valid_until_unix == Some(valid_from_unix)`) never overlap any interval.
    #[must_use]
    pub const fn intervals_overlap(&self, other: &Self) -> bool {
        if let Some(a_end) = self.valid_until_unix
            && a_end <= self.valid_from_unix
        {
            return false;
        }
        if let Some(b_end) = other.valid_until_unix
            && b_end <= other.valid_from_unix
        {
            return false;
        }
        let a_before_b = match self.valid_until_unix {
            Some(a_end) => a_end <= other.valid_from_unix,
            None => false,
        };
        let b_before_a = match other.valid_until_unix {
            Some(b_end) => b_end <= self.valid_from_unix,
            None => false,
        };
        !a_before_b && !b_before_a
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

/// Cryptographic verification port enforced when admitting an
/// [`AliasAuthority::AuthoritativeEnrolled`] [`ExternalIdAlias`] into a
/// [`VerifiedExternalIdAlias`] witness.
///
/// # Composition Contract
///
/// Implementations are trusted composition-root ports wired once during application construction.
/// Untrusted callers MUST NOT be able to supply or select verifier implementations dynamically.
pub trait AliasAttestationVerifier: Send + Sync {
    /// Verify the cryptographic enrolment proof or authenticated directory binding for `alias`
    /// within `tenant_id` referenced by `auth_evidence_ref`.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError::UnauthenticatedIngest`] (or a more specific [`InventoryError`])
    /// if the alias enrolment proof cannot be cryptographically authenticated.
    fn verify_external_id_alias(
        &self,
        tenant_id: &TenantId,
        alias: &ExternalIdAlias,
        auth_evidence_ref: &str,
    ) -> Result<(), InventoryError>;
}

/// Boundary-validated witness wrapping an [`ExternalIdAlias`] for tenant-scoped correlation and
/// storage.
///
/// Authoritative enrolled aliases can ONLY be constructed via
/// [`VerifiedExternalIdAlias::verify_authoritative`] after passing an
/// [`AliasAttestationVerifier`]; weak identifiers use [`VerifiedExternalIdAlias::weak`] and can
/// never acquire authoritative correlation privileges. Cryptographic authenticity of authoritative
/// aliases depends on the composition root wiring a trusted [`AliasAttestationVerifier`] at
/// startup rather than accepting caller-selected verifiers across untrusted boundaries.
///
/// Direct struct construction is forbidden outside this module:
///
/// ```compile_fail
/// use munio_inventory::{
///     AliasAuthority, AliasUniquenessScope, ExternalIdAlias, VerifiedExternalIdAlias,
/// };
/// use munio_contracts::ids::TenantId;
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let tenant = TenantId::parse("11111111-1111-4111-8111-111111111111")?;
/// let alias = ExternalIdAlias {
///     issuer: "munio-ca".to_owned(),
///     realm: "prod".to_owned(),
///     namespace: "device-cert-thumbprint".to_owned(),
///     value: "sha256:forged".to_owned(),
///     uniqueness_scope: AliasUniquenessScope::TenantWide,
///     authority: AliasAuthority::AuthoritativeEnrolled,
///     confidence_bps: 10_000,
///     valid_from_unix: 1_700_000_000,
///     valid_until_unix: None,
/// };
/// let _forged = VerifiedExternalIdAlias {
///     tenant_id: tenant,
///     alias,
///     auth_evidence_ref: Some("forged".to_owned()),
/// };
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct VerifiedExternalIdAlias {
    tenant_id: TenantId,
    alias: ExternalIdAlias,
    auth_evidence_ref: Option<String>,
    verifier_context_id: Option<VerifierContextId>,
}

impl VerifiedExternalIdAlias {
    /// Cryptographically verify an [`AliasAuthority::AuthoritativeEnrolled`] alias through
    /// `verifiers` and bind it to `tenant_id` and `verifiers`'s context identity.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError::NilTenant`], [`InventoryError::InvalidField`], or any
    /// verification error returned by `verifiers`'s alias verifier.
    pub fn verify_authoritative(
        tenant_id: &TenantId,
        alias: ExternalIdAlias,
        auth_evidence_ref: impl Into<String>,
        verifiers: &InventoryVerifierContext,
    ) -> Result<Self, InventoryError> {
        if tenant_id.is_nil() {
            return Err(InventoryError::NilTenant);
        }
        alias.validate()?;
        if alias.authority != AliasAuthority::AuthoritativeEnrolled {
            return Err(InventoryError::InvalidField {
                field: "alias.authority",
                detail: "only authoritative enrolled aliases may be verified as authoritative",
            });
        }
        let auth_evidence_ref = auth_evidence_ref.into();
        validate_printable_bounded(&auth_evidence_ref, "alias.auth_evidence_ref")?;
        verifiers.alias_verifier().verify_external_id_alias(
            tenant_id,
            &alias,
            &auth_evidence_ref,
        )?;
        Ok(Self {
            tenant_id: tenant_id.clone(),
            alias,
            auth_evidence_ref: Some(auth_evidence_ref),
            verifier_context_id: Some(verifiers.id()),
        })
    }

    /// Wrap a validated [`AliasAuthority::WeakIdentifier`] alias bound to `tenant_id` without
    /// granting authoritative correlation privileges.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError::NilTenant`] or [`InventoryError::InvalidField`] if `alias` is
    /// malformed or declares [`AliasAuthority::AuthoritativeEnrolled`].
    pub fn weak(tenant_id: &TenantId, alias: ExternalIdAlias) -> Result<Self, InventoryError> {
        if tenant_id.is_nil() {
            return Err(InventoryError::NilTenant);
        }
        alias.validate()?;
        if alias.authority != AliasAuthority::WeakIdentifier {
            return Err(InventoryError::InvalidField {
                field: "alias.authority",
                detail: "authoritative enrolled alias requires cryptographic verifier attestation",
            });
        }
        Ok(Self {
            tenant_id: tenant_id.clone(),
            alias,
            auth_evidence_ref: None,
            verifier_context_id: None,
        })
    }

    /// Borrow the verifier context identity bound to an authoritative alias witness.
    #[must_use]
    pub(crate) const fn verifier_context_id(&self) -> Option<VerifierContextId> {
        self.verifier_context_id
    }

    /// Borrow the owning tenant identifier bound to this witness.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Borrow the underlying validated [`ExternalIdAlias`].
    #[must_use]
    pub const fn alias(&self) -> &ExternalIdAlias {
        &self.alias
    }

    /// Return `true` only when this alias is an [`AliasAuthority::AuthoritativeEnrolled`] alias
    /// minted by [`Self::verify_authoritative`].
    #[must_use]
    pub const fn is_verified_authoritative(&self) -> bool {
        self.auth_evidence_ref.is_some()
    }

    /// Borrow the verification evidence reference recorded when this authoritative alias was
    /// verified, or `None` for weak identifiers.
    #[must_use]
    pub fn auth_evidence_ref(&self) -> Option<&str> {
        self.auth_evidence_ref.as_deref()
    }

    /// Return `true` when the underlying alias is within its validity interval at `now_unix`.
    #[must_use]
    pub const fn is_active_at(&self, now_unix: u64) -> bool {
        self.alias.is_active_at(now_unix)
    }

    /// Return `true` when the underlying half-open validity intervals of `self` and `other`
    /// overlap.
    #[must_use]
    pub const fn intervals_overlap(&self, other: &Self) -> bool {
        self.alias.intervals_overlap(&other.alias)
    }

    /// Deterministic uniqueness-scope key used for collision detection within a tenant.
    #[must_use]
    pub fn collision_key(&self) -> AliasCollisionKey {
        self.alias.collision_key()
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
    /// Verified aliases were attached to or updated on an existing active asset.
    AliasesUpdated,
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
    /// Asset clinical/OT device safety profile was created or updated.
    SafetyProfileUpdated,
    /// Retained safety veto assertion was cleared via independent governance adjudication.
    SafetyAssertionCleared,
}

impl IdentityHistoryAction {
    /// Canonical lowercase wire representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::AliasesUpdated => "aliases-updated",
            Self::Quarantined => "quarantined",
            Self::Merged => "merged",
            Self::Split => "split",
            Self::QuarantineCleared => "quarantine-cleared",
            Self::LifecycleReconciled => "lifecycle-reconciled",
            Self::SafetyProfileUpdated => "safety-profile-updated",
            Self::SafetyAssertionCleared => "safety-assertion-cleared",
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
    /// Boundary-validated issuer-qualified identity aliases bound to this asset.
    pub aliases: Vec<VerifiedExternalIdAlias>,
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
    /// Return `true` when this asset holds at least one active verifier-attested
    /// authoritative enrolled alias at `now_unix`.
    #[must_use]
    pub fn has_active_authoritative_alias(&self, now_unix: u64) -> bool {
        self.aliases
            .iter()
            .any(|alias| alias.is_verified_authoritative() && alias.is_active_at(now_unix))
    }

    /// Return `true` only when this asset is active and eligible for targeting and evidence
    /// attribution.
    #[must_use]
    pub const fn is_targetable(&self) -> bool {
        self.lifecycle_state.is_targetable()
    }
}

/// Repository-issued read-only point-in-time witness wrapping a persisted [`Asset`] snapshot.
///
/// Private fields prevent external callers from fabricating or modifying an asset's
/// `lifecycle_state` (for example marking a quarantined asset as [`AssetLifecycleState::Active`]).
/// Because `StoredAssetView` captures the asset state at query time, standalone projection
/// helpers (`build_inventory_evidence_record`, `project_snapshot_to_ocsf`) evaluate that
/// historical snapshot only. Callers enforcing current live quarantine or retirement eligibility
/// MUST use `InventoryRepository::build_live_inventory_evidence_record` or
/// `InventoryRepository::project_live_snapshot_to_ocsf`.
///
/// Direct struct construction is forbidden outside this crate:
///
/// ```compile_fail
/// use munio_contracts::ids::TenantId;
/// use munio_inventory::{
///     Asset, AssetId, AssetLifecycleState, AuthorityInheritancePolicy, StoredAssetView,
/// };
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let asset = Asset {
///     tenant_id: TenantId::parse("11111111-1111-4111-8111-111111111111")?,
///     asset_id: AssetId::parse("22222222-2222-4222-8222-222222222222")?,
///     display_name: "spoofed".to_owned(),
///     hostname: None,
///     lifecycle_state: AssetLifecycleState::Active,
///     aliases: Vec::new(),
///     predecessor_asset_id: None,
///     authority_inheritance: AuthorityInheritancePolicy::NeverInherit,
///     quarantine_reason: None,
///     created_at_unix: 1_700_000_000,
///     updated_at_unix: 1_700_000_000,
///     last_seen_unix: None,
///     last_full_inventory_unix: None,
/// };
/// let _forged = StoredAssetView { asset };
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredAssetView {
    asset: Asset,
}

impl StoredAssetView {
    #[must_use]
    pub(crate) const fn from_stored(asset: Asset) -> Self {
        Self { asset }
    }

    #[must_use]
    pub(crate) fn asset_mut(&mut self) -> &mut Asset {
        &mut self.asset
    }

    /// Borrow the underlying persisted [`Asset`] snapshot.
    #[must_use]
    pub const fn asset(&self) -> &Asset {
        &self.asset
    }

    /// Return the owning tenant identifier.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.asset.tenant_id
    }

    /// Return the canonical asset identifier.
    #[must_use]
    pub const fn asset_id(&self) -> &AssetId {
        &self.asset.asset_id
    }

    /// Return the persisted lifecycle state of this asset.
    #[must_use]
    pub const fn lifecycle_state(&self) -> AssetLifecycleState {
        self.asset.lifecycle_state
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

fn canonicalize_dns_hostname(trimmed: &str) -> Result<String, InventoryError> {
    let stripped = trimmed.strip_suffix('.').unwrap_or(trimmed);
    if stripped.is_empty() || stripped.len() > 253 {
        return Err(InventoryError::InvalidField {
            field: "alias.value",
            detail: "hostname must be 1..=253 ASCII DNS bytes",
        });
    }
    let lowered = stripped.to_ascii_lowercase();
    for label in lowered.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(InventoryError::InvalidField {
                field: "alias.value",
                detail: "hostname labels must be 1..=63 ASCII [a-z0-9-] bytes without leading or trailing hyphens",
            });
        }
    }
    Ok(lowered)
}

fn canonicalize_mac_address(trimmed: &str) -> Result<String, InventoryError> {
    let bytes = trimmed.as_bytes();
    let hex_digits: String = if bytes.len() == 17
        && (bytes[2] == b':' || bytes[2] == b'-')
        && [2, 5, 8, 11, 14]
            .into_iter()
            .all(|idx| bytes[idx] == bytes[2])
    {
        trimmed
            .bytes()
            .enumerate()
            .filter_map(|(idx, b)| {
                if matches!(idx, 2 | 5 | 8 | 11 | 14) {
                    None
                } else {
                    Some(char::from(b))
                }
            })
            .collect()
    } else if bytes.len() == 14 && bytes[4] == b'.' && bytes[9] == b'.' {
        trimmed
            .bytes()
            .enumerate()
            .filter_map(|(idx, b)| {
                if matches!(idx, 4 | 9) {
                    None
                } else {
                    Some(char::from(b))
                }
            })
            .collect()
    } else if bytes.len() == 12 {
        trimmed.to_owned()
    } else {
        return Err(InventoryError::InvalidField {
            field: "alias.value",
            detail: "MAC address must use aa:bb:cc:dd:ee:ff, aa-bb-cc-dd-ee-ff, aabb.ccdd.eeff, or 12 hex digits",
        });
    };

    if hex_digits.len() != 12 || !hex_digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(InventoryError::InvalidField {
            field: "alias.value",
            detail: "MAC address must contain exactly 12 hexadecimal digits",
        });
    }
    let lower = hex_digits.to_ascii_lowercase();
    let mut out = String::with_capacity(17);
    for (idx, chunk) in lower.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        if idx > 0 {
            out.push(':');
        }
        out.push(char::from(chunk[0]));
        out.push(char::from(chunk[1]));
    }
    Ok(out)
}

fn canonicalize_ip_address(trimmed: &str) -> Result<String, InventoryError> {
    let parsed: std::net::IpAddr = trimmed.parse().map_err(|_| InventoryError::InvalidField {
        field: "alias.value",
        detail: "must be a valid IPv4 or IPv6 address",
    })?;
    Ok(parsed.to_canonical().to_string())
}

fn canonicalize_uuid_value(trimmed: &str) -> Result<String, InventoryError> {
    let bytes = trimmed.as_bytes();
    if bytes.len() != 36 {
        return Err(InventoryError::InvalidField {
            field: "alias.value",
            detail: "UUID alias must use hyphenated 8-4-4-4-12 hexadecimal format",
        });
    }
    if !bytes.iter().enumerate().all(|(idx, b)| {
        if matches!(idx, 8 | 13 | 18 | 23) {
            *b == b'-'
        } else {
            b.is_ascii_hexdigit()
        }
    }) {
        return Err(InventoryError::InvalidField {
            field: "alias.value",
            detail: "UUID alias must contain only hexadecimal digits and canonical hyphens",
        });
    }
    Ok(trimmed.to_ascii_lowercase())
}

fn canonicalize_thumbprint(trimmed: &str) -> Result<String, InventoryError> {
    let lower = trimmed.to_ascii_lowercase();
    let hex_part = lower.strip_prefix("sha256:").unwrap_or(lower.as_str());
    if hex_part.len() != 64 || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(InventoryError::InvalidField {
            field: "alias.value",
            detail: "thumbprint alias must be a 64-digit SHA-256 hexadecimal digest (canonical form sha256:<64-lower-hex>)",
        });
    }
    Ok(format!("sha256:{hex_part}"))
}
