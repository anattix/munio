//! Metadata-only secret references, four-domain custody boundaries, redacted secret material,
//! and non-secret surface leak rejection.

use core::fmt;

use munio_contracts::ids::TenantId;
use munio_custody::secret::SecretVec;

use crate::error::SecretsError;

/// Maximum admitted byte length of a normalized relative secret path.
pub const MAX_SECRET_PATH_LEN: usize = 256;

/// Maximum number of slash-separated path segments inside a [`SecretRef`].
pub const MAX_SECRET_PATH_SEGMENTS: usize = 16;

/// External or offline custody provider backing a [`SecretRef`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SecretProviderKind {
    /// Primary OpenBao secrets and KMS/PKI provider.
    OpenBao,
    /// Separately qualified Vault-compatible adapter (never assumed identical to OpenBao).
    VaultCompat,
    /// Preprovisioned offline local custody with zero online calls.
    OfflineLocal,
}

impl SecretProviderKind {
    /// Canonical lowercase wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OpenBao => "openbao",
            Self::VaultCompat => "vault-compat",
            Self::OfflineLocal => "offline-local",
        }
    }

    /// Parse a canonical wire provider name.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::InvalidSecretRef`] for unrecognized provider names.
    pub fn parse(raw: &str) -> Result<Self, SecretsError> {
        match raw {
            "openbao" => Ok(Self::OpenBao),
            "vault-compat" => Ok(Self::VaultCompat),
            "offline-local" => Ok(Self::OfflineLocal),
            _ => Err(SecretsError::InvalidSecretRef(
                "unsupported secret provider",
            )),
        }
    }
}

impl fmt::Display for SecretProviderKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Four strictly separated custody domains enforced by `munio-secrets`.
///
/// Management-plane workloads may reach only [`Self::WorkloadAuthentication`] and
/// [`Self::TransportPkiAndStorage`]; [`Self::SealAdministration`] and [`Self::TenantApproval`]
/// remain unreachable from management-plane secret references and delivery APIs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CustodyDomain {
    /// Seal and unseal administration (outside workload delivery paths).
    SealAdministration,
    /// Runtime workload identity and short-lived authentication bootstrap.
    WorkloadAuthentication,
    /// Delivery-scoped transport PKI issuance and per-object storage encryption.
    TransportPkiAndStorage,
    /// Independent tenant approval keys (strictly outside OpenBao, in tenant approver custody).
    TenantApproval,
}

impl CustodyDomain {
    /// Canonical lowercase wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SealAdministration => "seal-administration",
            Self::WorkloadAuthentication => "workload-authentication",
            Self::TransportPkiAndStorage => "transport-pki-and-storage",
            Self::TenantApproval => "tenant-approval",
        }
    }

    /// Returns `true` iff management-plane workloads are permitted to reach this domain.
    #[must_use]
    pub const fn is_management_plane_reachable(self) -> bool {
        matches!(
            self,
            Self::WorkloadAuthentication | Self::TransportPkiAndStorage
        )
    }

    /// Fail closed unless this custody domain is reachable by management-plane workloads.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::ForbiddenCustodyDomain`] for [`Self::TenantApproval`] and
    /// [`Self::SealAdministration`].
    pub const fn require_management_plane_reachable(self) -> Result<(), SecretsError> {
        match self {
            Self::WorkloadAuthentication | Self::TransportPkiAndStorage => Ok(()),
            Self::TenantApproval => Err(SecretsError::ForbiddenCustodyDomain {
                domain: self,
                reason: "tenant-approval keys live strictly outside OpenBao in independent approver custody",
            }),
            Self::SealAdministration => Err(SecretsError::ForbiddenCustodyDomain {
                domain: self,
                reason: "seal administration is isolated from management-plane workloads",
            }),
        }
    }
}

/// Closed registry of authorized secret purposes for metadata-only [`SecretRef`] routing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SecretPurpose {
    /// Runtime database role credential.
    DatabaseCredential,
    /// Storage key-encryption key used to wrap per-object data keys.
    StorageKek,
    /// Transport leaf PKI issuance role.
    TransportPki,
    /// Escrow secret reference (actual payload sealing goes through `munio-custody::protection`).
    EscrowSecret,
    /// Agentless or external connector credential.
    ConnectorCredential,
    /// Short-lived workload authentication bootstrap material.
    WorkloadBootstrap,
}

impl SecretPurpose {
    /// Canonical lowercase wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DatabaseCredential => "database-credential",
            Self::StorageKek => "storage-kek",
            Self::TransportPki => "transport-pki",
            Self::EscrowSecret => "escrow-secret",
            Self::ConnectorCredential => "connector-credential",
            Self::WorkloadBootstrap => "workload-bootstrap",
        }
    }

    /// Parse a canonical wire purpose string.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::InvalidSecretRef`] for unrecognized purpose values.
    pub fn parse(raw: &str) -> Result<Self, SecretsError> {
        match raw {
            "database-credential" => Ok(Self::DatabaseCredential),
            "storage-kek" => Ok(Self::StorageKek),
            "transport-pki" => Ok(Self::TransportPki),
            "escrow-secret" => Ok(Self::EscrowSecret),
            "connector-credential" => Ok(Self::ConnectorCredential),
            "workload-bootstrap" => Ok(Self::WorkloadBootstrap),
            _ => Err(SecretsError::InvalidSecretRef("unsupported secret purpose")),
        }
    }

    /// Custody domain owning this secret purpose.
    #[must_use]
    pub const fn custody_domain(self) -> CustodyDomain {
        match self {
            Self::WorkloadBootstrap => CustodyDomain::WorkloadAuthentication,
            Self::DatabaseCredential
            | Self::StorageKek
            | Self::TransportPki
            | Self::EscrowSecret
            | Self::ConnectorCredential => CustodyDomain::TransportPkiAndStorage,
        }
    }
}

impl fmt::Display for SecretPurpose {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Reserved top-level path segments that management-plane [`SecretRef`] paths may never target.
const RESERVED_PATH_ROOTS: &[&str] = &[
    "sys",
    "auth",
    "seal",
    "unseal",
    "approver",
    "tenant-approval",
    "tenant_approval",
];

/// Validate a canonical relative secret path.
///
/// Rejects empty or oversized paths, traversal segments, leading/trailing/empty slashes, non-ASCII
/// or disallowed punctuation, and reserved administrative or tenant-approval prefixes.
pub(crate) fn validate_secret_path(path: &str) -> Result<(), SecretsError> {
    if path.is_empty() || path.len() > MAX_SECRET_PATH_LEN {
        return Err(SecretsError::InvalidSecretRef(
            "secret path must be 1..=256 bytes",
        ));
    }
    let mut segment_count = 0usize;
    for (idx, segment) in path.split('/').enumerate() {
        segment_count += 1;
        if segment_count > MAX_SECRET_PATH_SEGMENTS {
            return Err(SecretsError::InvalidSecretRef(
                "secret path exceeds maximum segment depth",
            ));
        }
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(SecretsError::InvalidSecretRef(
                "secret path contains empty or traversal segment",
            ));
        }
        if !segment.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.')
        }) {
            return Err(SecretsError::InvalidSecretRef(
                "secret path segment contains disallowed characters",
            ));
        }
        if idx == 0 && RESERVED_PATH_ROOTS.contains(&segment) {
            return Err(SecretsError::ForbiddenCustodyDomain {
                domain: if matches!(segment, "approver" | "tenant-approval" | "tenant_approval") {
                    CustodyDomain::TenantApproval
                } else {
                    CustodyDomain::SealAdministration
                },
                reason: "secret path targets a reserved administrative or tenant-approval prefix",
            });
        }
    }
    Ok(())
}

/// Metadata-only reference to a secret or key managed by an external or offline custody provider.
///
/// `SecretRef` carries provider, tenant, domain, purpose, path, and optional version metadata
/// only; it never carries or logs secret material.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SecretRef {
    provider: SecretProviderKind,
    tenant_id: TenantId,
    domain: CustodyDomain,
    purpose: SecretPurpose,
    path: String,
    version: Option<u64>,
}

impl SecretRef {
    /// Construct and validate a metadata-only [`SecretRef`].
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::InvalidSecretRef`] if the tenant is nil, the path is non-canonical,
    /// or `version == Some(0)`, and [`SecretsError::ForbiddenCustodyDomain`] if the path targets a
    /// reserved seal/admin/tenant-approval root.
    pub fn new(
        provider: SecretProviderKind,
        tenant_id: TenantId,
        purpose: SecretPurpose,
        path: impl Into<String>,
        version: Option<u64>,
    ) -> Result<Self, SecretsError> {
        if tenant_id.is_nil() {
            return Err(SecretsError::InvalidSecretRef(
                "secret reference tenant_id must not be nil",
            ));
        }
        let path = path.into();
        validate_secret_path(&path)?;
        if version == Some(0) {
            return Err(SecretsError::InvalidSecretRef(
                "secret reference version must be >= 1 when specified",
            ));
        }
        let domain = purpose.custody_domain();
        Ok(Self {
            provider,
            tenant_id,
            domain,
            purpose,
            path,
            version,
        })
    }

    /// Parse a canonical `secretref://<provider>/<tenant_id>/<purpose>/<path>[?v=<n>]` URI.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::InvalidSecretRef`] or [`SecretsError::ForbiddenCustodyDomain`] on
    /// any malformed URI component.
    pub fn parse(raw: &str) -> Result<Self, SecretsError> {
        let Some(rest) = raw.strip_prefix("secretref://") else {
            return Err(SecretsError::InvalidSecretRef(
                "secret reference must start with secretref://",
            ));
        };
        let (path_part, version) = match rest.split_once('?') {
            Some((prefix, query)) => {
                let Some(ver_raw) = query.strip_prefix("v=") else {
                    return Err(SecretsError::InvalidSecretRef(
                        "secret reference query supports only ?v=<positive-integer>",
                    ));
                };
                if ver_raw.starts_with('0') || !ver_raw.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(SecretsError::InvalidSecretRef(
                        "secret reference version must be a canonical positive integer",
                    ));
                }
                let parsed = ver_raw.parse::<u64>().map_err(|_| {
                    SecretsError::InvalidSecretRef("secret reference version overflow")
                })?;
                (prefix, Some(parsed))
            }
            None => (rest, None),
        };

        let mut parts = path_part.splitn(4, '/');
        let Some(provider_raw) = parts.next() else {
            return Err(SecretsError::InvalidSecretRef("missing provider"));
        };
        let Some(tenant_raw) = parts.next() else {
            return Err(SecretsError::InvalidSecretRef("missing tenant_id"));
        };
        let Some(purpose_raw) = parts.next() else {
            return Err(SecretsError::InvalidSecretRef("missing purpose"));
        };
        let Some(secret_path) = parts.next() else {
            return Err(SecretsError::InvalidSecretRef("missing secret path"));
        };

        let provider = SecretProviderKind::parse(provider_raw)?;
        let tenant_id = TenantId::parse(tenant_raw)
            .map_err(|_| SecretsError::InvalidSecretRef("invalid canonical tenant_id"))?;
        let purpose = SecretPurpose::parse(purpose_raw)?;
        Self::new(provider, tenant_id, purpose, secret_path, version)
    }

    /// Provider kind backing this reference.
    #[must_use]
    pub const fn provider(&self) -> SecretProviderKind {
        self.provider
    }

    /// Non-nil tenant owning this reference.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Custody domain owning this reference.
    #[must_use]
    pub const fn domain(&self) -> CustodyDomain {
        self.domain
    }

    /// Authorized secret purpose.
    #[must_use]
    pub const fn purpose(&self) -> SecretPurpose {
        self.purpose
    }

    /// Normalized relative secret path.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Optional pinned secret version (`>= 1`).
    #[must_use]
    pub const fn version(&self) -> Option<u64> {
        self.version
    }
}

impl fmt::Display for SecretRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "secretref://{}/{}/{}/{}",
            self.provider, self.tenant_id, self.purpose, self.path
        )?;
        if let Some(version) = self.version {
            write!(f, "?v={version}")?;
        }
        Ok(())
    }
}

/// Redacted, non-`Clone`, scrub-on-drop container for resolved secret bytes.
///
/// Wraps [`SecretVec`] so plaintext secret material is scrubbed when dropped and never appears in
/// `Debug` output.
pub struct SecretMaterial {
    inner: SecretVec,
}

impl SecretMaterial {
    /// Wrap resolved secret bytes in a drop-scrubbed container.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::StorageCryptoFailure`] if `bytes` is empty.
    pub fn new(bytes: Vec<u8>) -> Result<Self, SecretsError> {
        if bytes.is_empty() {
            return Err(SecretsError::StorageCryptoFailure(
                "secret material must not be empty",
            ));
        }
        Ok(Self {
            inner: SecretVec::new(bytes),
        })
    }

    /// Byte length of the contained secret (always `>= 1`).
    #[expect(
        clippy::len_without_is_empty,
        reason = "SecretMaterial is guaranteed non-empty by construction"
    )]
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.as_slice().len()
    }

    /// Borrow the raw secret bytes strictly inside the authorized in-memory boundary.
    #[must_use]
    pub fn expose_bytes(&self) -> &[u8] {
        self.inner.as_slice()
    }
}

impl fmt::Debug for SecretMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretMaterial([REDACTED])")
    }
}

/// Known secret-bearing prefixes and markers forbidden on CLI arguments, plans, or evidence.
const FORBIDDEN_SURFACE_MARKERS: &[(&str, &str)] = &[
    ("-----BEGIN PRIVATE KEY-----", "PEM private key block"),
    ("-----BEGIN EC PRIVATE KEY-----", "PEM EC private key block"),
    (
        "-----BEGIN RSA PRIVATE KEY-----",
        "PEM RSA private key block",
    ),
    (
        "-----BEGIN OPENSSH PRIVATE KEY-----",
        "OpenSSH private key block",
    ),
    (
        "-----BEGIN ENCRYPTED PRIVATE KEY-----",
        "encrypted PEM private key block",
    ),
    ("hvs.", "OpenBao/Vault service token"),
    ("hvb.", "OpenBao/Vault batch token"),
    ("hvr.", "OpenBao/Vault recovery token"),
    ("s.", "legacy service token prefix"),
    ("secret_id=", "AppRole SecretID assignment"),
    ("x-vault-token", "Vault/OpenBao token header"),
    ("x-openbao-token", "OpenBao token header"),
    ("bao_token=", "OpenBao token environment assignment"),
    ("vault_token=", "Vault token environment assignment"),
];

/// Reject raw root tokens, SecretIDs, private keys, or inline secret assignments before text
/// enters a CLI argument, plan document, or evidence payload.
///
/// # Errors
///
/// Returns [`SecretsError::SecretExposureDetected`] if any forbidden secret marker is present.
pub fn reject_secret_in_surface(text: &str) -> Result<(), SecretsError> {
    let lower = text.to_ascii_lowercase();
    for &(marker, label) in FORBIDDEN_SURFACE_MARKERS {
        let matched = if marker.starts_with("-----BEGIN") {
            text.contains(marker)
        } else if matches!(marker, "hvs." | "hvb." | "hvr." | "s.") {
            has_token_prefix(&lower, marker)
        } else {
            lower.contains(marker)
        };
        if matched {
            return Err(SecretsError::SecretExposureDetected(label));
        }
    }
    Ok(())
}

/// Match token prefixes only at token boundaries followed by at least 12 token characters so
/// ordinary English words like `"keys."` or `"docs."` never trigger false positives.
fn has_token_prefix(lower: &str, prefix: &str) -> bool {
    let bytes = lower.as_bytes();
    let plen = prefix.len();
    for (abs, _) in lower.match_indices(prefix) {
        let boundary_ok = abs.checked_sub(1).is_none_or(|prev_idx| {
            let prev = bytes[prev_idx];
            !prev.is_ascii_alphanumeric() && prev != b'_' && prev != b'-'
        });
        let after = &bytes[abs + plen..];
        let token_chars = after
            .iter()
            .take_while(|&&b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
            .count();
        if boundary_ok && token_chars >= 12 {
            return true;
        }
    }
    false
}
