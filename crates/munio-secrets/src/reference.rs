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

/// Maximum admitted byte length of a non-secret text surface inspected by
/// [`reject_secret_in_surface`] (`64` KiB). Oversized surfaces fail closed to bound CPU work.
pub const MAX_SURFACE_SCAN_BYTES: usize = 65_536;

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
                if ver_raw.is_empty()
                    || ver_raw.starts_with('0')
                    || !ver_raw.bytes().all(|b| b.is_ascii_digit())
                {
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

/// Redacted, non-`Clone` container for resolved secret bytes with best-effort safe-Rust drop
/// scrubbing.
///
/// Wraps [`SecretVec`] so plaintext secret material never appears in `Debug` output and is
/// overwritten on drop on a best-effort basis within the workspace's `#![forbid(unsafe_code)]`
/// posture (without volatile-write assembly guarantees, and callers remain responsible for any
/// raw transport buffers outside this container).
pub struct SecretMaterial {
    inner: SecretVec,
}

impl SecretMaterial {
    /// Wrap resolved secret bytes in a drop-scrubbed container.
    ///
    /// Always wraps `bytes` in [`SecretVec`] before checking emptiness so a cleared vector with
    /// non-zero spare capacity still has its full backing allocation scrubbed on error return.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::StorageConfigurationError`] if `bytes` is empty.
    pub fn new(bytes: Vec<u8>) -> Result<Self, SecretsError> {
        let inner = SecretVec::new(bytes);
        if inner.is_empty() {
            return Err(SecretsError::StorageConfigurationError(
                "secret material must not be empty",
            ));
        }
        Ok(Self { inner })
    }

    /// Wrap an already drop-scrubbed [`SecretVec`] without cloning or exposing plaintext bytes.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::StorageConfigurationError`] if `inner` is empty.
    pub(crate) fn from_secret_vec(inner: SecretVec) -> Result<Self, SecretsError> {
        if inner.as_slice().is_empty() {
            return Err(SecretsError::StorageConfigurationError(
                "secret material must not be empty",
            ));
        }
        Ok(Self { inner })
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

const PEM_BEGIN_KEYWORD: &str = concat!("---", "--begin");
#[cfg(test)]
const PEM_BEGIN_LOWER_PREFIX: &str = concat!("---", "--begin ");
const PEM_DASHES_DELIM: &str = concat!("---", "--");
const MAX_PEM_LABEL_LEN: usize = 128;
const MAX_SURFACE_PERCENT_DECODE_PASSES: usize = 8;
const MIN_JWT_HEADER_LEN: usize = 10;
const MIN_JWT_PAYLOAD_LEN: usize = 10;
const MAX_JWT_HEADER_B64_LEN: usize = 16_384;
const HVS_TOKEN_PREFIX: &str = concat!("hvs", ".");
const HVB_TOKEN_PREFIX: &str = concat!("hvb", ".");
const HVR_TOKEN_PREFIX: &str = concat!("hvr", ".");

#[derive(Clone, Copy)]
enum SurfaceMarkerMode {
    Substring,
    UnambiguousTokenPrefix,
    BoundaryTokenPrefix,
}

/// Known secret-bearing prefixes and headers forbidden on CLI arguments, plans, or evidence.
const FORBIDDEN_SURFACE_MARKERS: &[(&str, &str, SurfaceMarkerMode)] = &[
    (
        HVS_TOKEN_PREFIX,
        "OpenBao/Vault service token",
        SurfaceMarkerMode::UnambiguousTokenPrefix,
    ),
    (
        HVB_TOKEN_PREFIX,
        "OpenBao/Vault batch token",
        SurfaceMarkerMode::UnambiguousTokenPrefix,
    ),
    (
        HVR_TOKEN_PREFIX,
        "OpenBao/Vault recovery token",
        SurfaceMarkerMode::UnambiguousTokenPrefix,
    ),
    (
        "s.",
        "legacy service token prefix",
        SurfaceMarkerMode::BoundaryTokenPrefix,
    ),
    (
        concat!("x-vault-", "token"),
        "Vault/OpenBao token header",
        SurfaceMarkerMode::Substring,
    ),
    (
        concat!("x-openbao-", "token"),
        "OpenBao token header",
        SurfaceMarkerMode::Substring,
    ),
];

/// Case-insensitive secret assignment keys recognized with optional closing quote, optional ASCII
/// whitespace, and a `=` or `:` assignment separator.
const FORBIDDEN_ASSIGNMENT_KEYS: &[(&str, &str, &str)] = &[
    (
        concat!("secret", "_id"),
        "AppRole SecretID assignment",
        "AppRole SecretID mapping",
    ),
    (
        concat!("secret", "-id"),
        "AppRole SecretID assignment",
        "AppRole SecretID mapping",
    ),
    (
        concat!("bao", "_token"),
        "OpenBao token environment assignment",
        "OpenBao token environment assignment",
    ),
    (
        concat!("vault", "_token"),
        "Vault token environment assignment",
        "Vault token environment assignment",
    ),
];

/// Reject raw root tokens, SecretIDs, JWT bearer tokens, private keys, or inline secret
/// assignments before text enters a CLI argument, plan document, or evidence payload.
///
/// # Defense-in-Depth Scope
///
/// This function is a deterministic denylist covering structured secret formats (case-insensitive
/// PEM/OpenSSH/PGP private key headers, OpenBao/Vault tokens, compact 3-segment JWTs including
/// whitespace-formatted headers and short/empty signatures, and common token/SecretID assignment
/// headers including quoted and spaced forms), inspecting raw, form-decoded (`+` -> space), and
/// iteratively percent-decoded views (up to a bounded fixed point, failing closed on excessively
/// nested percent-encoding) so URL/query-encoded or punctuation-wrapped credentials cannot slip
/// past delimiter checks. It is a secondary guardrail and does **not** attempt statistical entropy
/// classification of arbitrary unstructured passwords; callers must still keep secret values
/// strictly inside [`SecretMaterial`] and emit only metadata-only [`SecretRef`] identifiers on
/// logs, CLI surfaces, plans, and evidence records.
///
/// # Errors
///
/// Returns [`SecretsError::SecretExposureDetected`] if the input exceeds
/// [`MAX_SURFACE_SCAN_BYTES`], contains any forbidden secret marker or compact JWT token, or
/// contains excessively nested percent-encoded text.
pub fn reject_secret_in_surface(text: &str) -> Result<(), SecretsError> {
    if text.len() > MAX_SURFACE_SCAN_BYTES {
        return Err(SecretsError::SecretExposureDetected(
            "surface text exceeds maximum inspection length",
        ));
    }
    scan_surface_with_form_view(text)?;
    let mut current = percent_decode_ascii_once(text);
    let mut passes = 0usize;
    while let Some(decoded) = current {
        passes += 1;
        scan_surface_with_form_view(&decoded)?;
        let next = percent_decode_ascii_once(&decoded);
        if next.is_some() && passes >= MAX_SURFACE_PERCENT_DECODE_PASSES {
            return Err(SecretsError::SecretExposureDetected(
                "excessively nested percent-encoded surface text",
            ));
        }
        current = next;
    }
    Ok(())
}

fn scan_surface_with_form_view(text: &str) -> Result<(), SecretsError> {
    scan_surface_text(text)?;
    if text.as_bytes().contains(&b'+') {
        let form_decoded = text.replace('+', " ");
        scan_surface_text(&form_decoded)?;
    }
    Ok(())
}

fn scan_surface_text(text: &str) -> Result<(), SecretsError> {
    let lower = text.to_ascii_lowercase();
    if has_pem_private_key_marker(&lower) {
        return Err(SecretsError::SecretExposureDetected(
            "PEM private key block",
        ));
    }
    for &(marker, label, mode) in FORBIDDEN_SURFACE_MARKERS {
        let matched = match mode {
            SurfaceMarkerMode::Substring => lower.contains(marker),
            SurfaceMarkerMode::UnambiguousTokenPrefix => has_token_prefix(&lower, marker, false),
            SurfaceMarkerMode::BoundaryTokenPrefix => has_token_prefix(&lower, marker, true),
        };
        if matched {
            return Err(SecretsError::SecretExposureDetected(label));
        }
    }
    for &(key, eq_label, colon_label) in FORBIDDEN_ASSIGNMENT_KEYS {
        if let Some(sep) = has_secret_assignment(&lower, key) {
            let label = if sep == b':' { colon_label } else { eq_label };
            return Err(SecretsError::SecretExposureDetected(label));
        }
    }
    if has_compact_jwt(text) {
        return Err(SecretsError::SecretExposureDetected(
            "compact JWT bearer token",
        ));
    }
    Ok(())
}

/// Match a case-insensitive secret assignment key followed by one optional closing quote (`"` or
/// `'`, optionally backslash-escaped as `\"` or `\'`), optional ASCII whitespace, and an
/// assignment separator (`=` or `:`).
///
/// Because `key` contains no quotes, backslashes, or ASCII whitespace, each `match_indices(key)`
/// occurrence inspects a strictly disjoint suffix slice, guaranteeing `O(lower.len())` work.
fn has_secret_assignment(lower: &str, key: &str) -> Option<u8> {
    let mut inspections = 0usize;
    has_secret_assignment_counted(lower, key, &mut inspections)
}

fn has_secret_assignment_counted(lower: &str, key: &str, inspections: &mut usize) -> Option<u8> {
    let bytes = lower.as_bytes();
    let klen = key.len();
    for (abs, _) in lower.match_indices(key) {
        let mut pos = abs + klen;
        if let Some(&b) = bytes.get(pos) {
            *inspections = inspections.saturating_add(1);
            if b == b'\\' {
                if matches!(bytes.get(pos + 1), Some(b'"' | b'\'')) {
                    *inspections = inspections.saturating_add(1);
                    pos += 2;
                } else {
                    continue;
                }
            } else if matches!(b, b'"' | b'\'') {
                pos += 1;
            }
        }
        let rest = &bytes[pos..];
        let ws = rest.iter().take_while(|b| b.is_ascii_whitespace()).count();
        *inspections = inspections.saturating_add(ws);
        if let Some(&sep) = rest.get(ws)
            && matches!(sep, b'=' | b':')
        {
            return Some(sep);
        }
    }
    None
}

/// Detect any case-insensitive PEM/OpenSSH/PGP private-key header of the form
/// `-----BEGIN<sep><...PRIVATE KEY...>-----` on a single line regardless of algorithm name,
/// casing, or opening/label separator (` `, `\t`, `+`, `-`, `_`), without falsely rejecting
/// `CERTIFICATE` or `PUBLIC KEY` blocks.
///
/// Inspects only a bounded window (`MAX_PEM_LABEL_LEN + PEM_DASHES_DELIM.len()`) after each
/// `-----begin<sep>` occurrence so worst-case work remains strictly linear in `lower.len()`.
fn has_pem_private_key_marker(lower: &str) -> bool {
    let mut inspections = 0usize;
    has_pem_private_key_marker_counted(lower, &mut inspections)
}

fn has_pem_private_key_marker_counted(lower: &str, inspections: &mut usize) -> bool {
    let keyword_len = PEM_BEGIN_KEYWORD.len();
    let max_window = MAX_PEM_LABEL_LEN.saturating_add(PEM_DASHES_DELIM.len());
    let delim = PEM_DASHES_DELIM.as_bytes();
    let bytes = lower.as_bytes();
    for (abs, _) in lower.match_indices(PEM_BEGIN_KEYWORD) {
        let sep_idx = abs + keyword_len;
        if !matches!(bytes.get(sep_idx), Some(b' ' | b'\t' | b'+')) {
            continue;
        }
        let start = sep_idx + 1;
        let bound = bytes.len().min(start.saturating_add(max_window));
        let window = &bytes[start..bound];
        let line_len = window
            .iter()
            .take_while(|&&b| {
                *inspections = inspections.saturating_add(1);
                !matches!(b, b'\n' | b'\r')
            })
            .count();
        let line = &window[..line_len];
        let Some(end_idx) = line.windows(delim.len()).position(|w| {
            *inspections = inspections.saturating_add(1);
            w == delim
        }) else {
            continue;
        };
        if end_idx > MAX_PEM_LABEL_LEN {
            continue;
        }
        let Ok(label) = core::str::from_utf8(&line[..end_idx]) else {
            continue;
        };
        let mut prev_private = false;
        for word in label.split(|c: char| c.is_ascii_whitespace() || matches!(c, '-' | '_' | '+')) {
            if word.is_empty() {
                continue;
            }
            if prev_private && word == "key" {
                return true;
            }
            prev_private = word == "private";
        }
    }
    false
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Single-pass bounded ASCII percent-decoding normalization. Returns `Some(decoded)` iff at least
/// one valid `%XX` escape encoding printable or separator ASCII (`0x09..=0x7E`) was expanded;
/// leaves invalid `%` sequences and non-ASCII bytes untouched.
fn percent_decode_ascii_once(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    if !bytes.contains(&b'%') {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len());
    let mut rest = bytes;
    let mut changed = false;
    while !rest.is_empty() {
        match rest {
            [b'%', hi_b, lo_b, tail @ ..] => {
                if let (Some(hi), Some(lo)) = (hex_nibble(*hi_b), hex_nibble(*lo_b)) {
                    let decoded = (hi << 4) + lo;
                    if (0x09..=0x7E).contains(&decoded) {
                        out.push(decoded);
                        rest = tail;
                        changed = true;
                        continue;
                    }
                }
                out.push(b'%');
                rest = &rest[1..];
            }
            [first, tail @ ..] => {
                out.push(*first);
                rest = tail;
            }
            [] => break,
        }
    }
    if !changed {
        return None;
    }
    String::from_utf8(out).ok()
}

/// Detect compact three-segment JWS/JWT strings (`<header>.<payload>.<signature>`) anywhere in
/// `text`, including headers formatted with arbitrary JSON whitespace, empty or short signature
/// segments (`<header>.<payload>.` or `<header>.<payload>.x`), and tokens immediately preceded by
/// an adjacent word/identifier prefix or wrapped in arbitrary delimiters (`jwt_<hdr>...`,
/// `bearer<hdr>...`, `(<hdr>...).`, `?t=<hdr>...&x=1`).
///
/// Runs in bounded linear `O(text.len())` worst-case time by computing maximal Base64url runs
/// once and validating at most the four Base64url phase alignments of each disjoint candidate
/// header window via bounded Base64url decoding and RFC 8259 non-empty JSON object recognition.
fn has_compact_jwt(text: &str) -> bool {
    let mut inspections = 0usize;
    has_compact_jwt_counted(text, &mut inspections)
}

fn has_compact_jwt_counted(text: &str, inspections: &mut usize) -> bool {
    let bytes = text.as_bytes();
    let mut prev_run: Option<(usize, usize)> = None;
    let mut cur_start: Option<usize> = None;

    for idx in 0..=bytes.len() {
        let in_run = if let Some(&b) = bytes.get(idx) {
            *inspections = inspections.saturating_add(1);
            is_base64url_byte(b)
        } else {
            false
        };
        if in_run {
            if cur_start.is_none() {
                cur_start = Some(idx);
            }
            continue;
        }
        let Some(start) = cur_start.take() else {
            continue;
        };
        let end = idx;

        if let Some((s0, e0)) = prev_run
            && e0 + 1 == start
            && bytes[e0] == b'.'
            && bytes.get(end) == Some(&b'.')
            && (end - start) >= MIN_JWT_PAYLOAD_LEN
            && has_jose_header_suffix(&bytes[s0..e0], inspections)
        {
            return true;
        }
        prev_run = Some((start, end));
    }
    false
}

/// Check whether any bounded Base64url suffix of `run0` decodes to a complete, non-empty UTF-8
/// JSON object (the JOSE protected header format accepted by [`crate::codec`]).
///
/// Testing the four Base64url start alignments `0..4` covers both standalone headers and headers
/// embedded immediately after an arbitrary Base64url identifier prefix (`bearer<hdr>`, `jwt_<hdr>`)
/// while decoding each alignment at most once after an `O(1)` tail-byte precheck.
fn has_jose_header_suffix(run0: &[u8], inspections: &mut usize) -> bool {
    let window_start = run0.len().saturating_sub(MAX_JWT_HEADER_B64_LEN);
    let slice = &run0[window_start..];
    for offset in 0..4 {
        let Some(sub) = slice.get(offset..) else {
            break;
        };
        if sub.len() < MIN_JWT_HEADER_LEN {
            continue;
        }
        let rem = sub.len() % 4;
        let tail_len = if rem == 0 { 4 } else { rem };
        *inspections = inspections.saturating_add(tail_len);
        let Ok(tail_decoded) = crate::codec::decode_base64url_nopad(&sub[sub.len() - tail_len..])
        else {
            continue;
        };
        let tail_ok = tail_decoded
            .as_slice()
            .last()
            .is_some_and(|&b| matches!(b, b'}' | b' ' | b'\t' | b'\r' | b'\n'));
        if !tail_ok {
            continue;
        }
        *inspections = inspections.saturating_add(sub.len());
        let Ok(decoded) = crate::codec::decode_base64url_nopad(sub) else {
            continue;
        };
        if has_aligned_json_object_suffix(decoded.as_slice(), inspections) {
            return true;
        }
    }
    false
}

fn has_aligned_json_object_suffix(decoded: &[u8], inspections: &mut usize) -> bool {
    let trailing_ws = decoded
        .iter()
        .rev()
        .take_while(|&&b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
        .count();
    *inspections = inspections.saturating_add(trailing_ws);
    let trimmed = &decoded[..decoded.len() - trailing_ws];
    if trimmed.last() != Some(&b'}') {
        return false;
    }

    let mut next_block_min = 0usize;
    for block_pos in (0..trimmed.len()).step_by(3) {
        if block_pos < next_block_min {
            continue;
        }
        let leading_ws = trimmed[block_pos..]
            .iter()
            .take_while(|&&b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
            .count();
        *inspections = inspections.saturating_add(leading_ws);
        let scan = block_pos + leading_ws;
        next_block_min = scan;
        if trimmed.get(scan) == Some(&b'{') {
            let (valid, used) = crate::codec::is_non_empty_json_object_bytes(&trimmed[scan..]);
            *inspections = inspections.saturating_add(used);
            if valid {
                return true;
            }
        }
    }
    false
}

const fn is_base64url_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')
}

/// Match token prefixes followed by at least 12 token characters. When `require_boundary` is
/// `true` (used for the ambiguous legacy `"s."` prefix), matches preceded by an ASCII word
/// character (`[A-Za-z0-9_-]`) are ignored so ordinary English words like `"keys."` or `"docs."`
/// never trigger false positives. Unambiguous prefixes (`hvs.`, `hvb.`, `hvr.`) inspect embedded
/// occurrences regardless of preceding characters.
///
/// Rejects invalid boundaries before inspecting suffix bytes and inspects at most the fixed
/// minimum suffix length (`12`) per match, guaranteeing strict linear worst-case work.
fn has_token_prefix(lower: &str, prefix: &str, require_boundary: bool) -> bool {
    let mut inspections = 0usize;
    has_token_prefix_counted(lower, prefix, require_boundary, &mut inspections)
}

fn has_token_prefix_counted(
    lower: &str,
    prefix: &str,
    require_boundary: bool,
    inspections: &mut usize,
) -> bool {
    const MIN_TOKEN_SUFFIX_LEN: usize = 12;

    let bytes = lower.as_bytes();
    let plen = prefix.len();
    for (abs, _) in lower.match_indices(prefix) {
        let boundary_ok = !require_boundary
            || abs.checked_sub(1).is_none_or(|prev_idx| {
                let prev = bytes[prev_idx];
                !prev.is_ascii_alphanumeric() && prev != b'_' && prev != b'-'
            });
        if !boundary_ok {
            continue;
        }
        let after = &bytes[abs + plen..];
        if after.len() < MIN_TOKEN_SUFFIX_LEN {
            continue;
        }
        let mut ok = true;
        for &b in &after[..MIN_TOKEN_SUFFIX_LEN] {
            *inspections = inspections.saturating_add(1);
            if !(b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')) {
                ok = false;
                break;
            }
        }
        if ok {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reject_secret_in_surface_catches_case_insensitive_and_arbitrary_algorithm_pem_private_keys()
    {
        let lowercase_pem = concat!("---", "--begin private key---", "--\nbody");
        let mixed_case_ed25519 = concat!("---", "--Begin Ed25519 Private Key---", "--\nbody");
        let pq_mldsa = concat!("---", "--BEGIN ML-DSA-65 PRIVATE KEY---", "--\nbody");
        let pgp_private = concat!("---", "--BEGIN PGP PRIVATE KEY BLOCK---", "--\nbody");
        let dashed_words = concat!("---", "--BEGIN CUSTOM_PRIVATE_KEY---", "--\nbody");

        for sample in [
            lowercase_pem,
            mixed_case_ed25519,
            pq_mldsa,
            pgp_private,
            dashed_words,
        ] {
            assert_eq!(
                reject_secret_in_surface(sample),
                Err(SecretsError::SecretExposureDetected(
                    "PEM private key block"
                ))
            );
        }

        // Public certificates, CSRs, and public keys remain allowed.
        let cert_pem = concat!("---", "--BEGIN CERTIFICATE---", "--\nbody");
        let pub_pem = concat!("---", "--BEGIN PUBLIC KEY---", "--\nbody");
        let csr_pem = concat!("---", "--BEGIN CERTIFICATE REQUEST---", "--\nbody");
        for allowed in [cert_pem, pub_pem, csr_pem] {
            assert_eq!(reject_secret_in_surface(allowed), Ok(()));
        }

        // Exact MAX_PEM_LABEL_LEN boundary is still rejected; strictly longer labels are ignored.
        let suffix = " private key";
        let exact_bound = format!(
            "{}{}{suffix}{}",
            PEM_BEGIN_LOWER_PREFIX,
            "a".repeat(MAX_PEM_LABEL_LEN - suffix.len()),
            PEM_DASHES_DELIM
        );
        assert_eq!(
            reject_secret_in_surface(&exact_bound),
            Err(SecretsError::SecretExposureDetected(
                "PEM private key block"
            ))
        );
        let over_bound_one = format!(
            "{}{}{suffix}{}",
            PEM_BEGIN_LOWER_PREFIX,
            "a".repeat(MAX_PEM_LABEL_LEN + 1 - suffix.len()),
            PEM_DASHES_DELIM
        );
        let over_bound_two = format!(
            "{}{}{suffix}{}",
            PEM_BEGIN_LOWER_PREFIX,
            "a".repeat(MAX_PEM_LABEL_LEN + 2 - suffix.len()),
            PEM_DASHES_DELIM
        );
        assert_eq!(reject_secret_in_surface(&over_bound_one), Ok(()));
        assert_eq!(reject_secret_in_surface(&over_bound_two), Ok(()));
    }

    #[test]
    fn reject_secret_in_surface_iterates_percent_decoding_to_fixed_point_and_fails_closed_above_bound()
     {
        // 3x percent-encoded `=` in `secret_id=abc`: `=` -> `%3D` -> `%253D` -> `%25253D`.
        let triple_encoded = concat!("secret_id", "%25253D", "supersecret");
        assert_eq!(
            reject_secret_in_surface(triple_encoded),
            Err(SecretsError::SecretExposureDetected(
                "AppRole SecretID assignment"
            ))
        );

        // 8x percent-encoded `=` in `secret_id=abc` (at exact bound MAX_SURFACE_PERCENT_DECODE_PASSES = 8).
        let mut eight_encoded = String::from("=");
        for _ in 0..8 {
            eight_encoded = eight_encoded.replace('%', "%25").replace('=', "%3D");
        }
        let at_bound = format!("{}{eight_encoded}value", concat!("secret", "_id"));
        assert_eq!(
            reject_secret_in_surface(&at_bound),
            Err(SecretsError::SecretExposureDetected(
                "AppRole SecretID assignment"
            ))
        );

        // 9x nested percent encoding fails closed even on benign text.
        let mut nine_encoded = String::from("A");
        nine_encoded = nine_encoded.replace('A', "%41");
        for _ in 0..8 {
            nine_encoded = nine_encoded.replace('%', "%25");
        }
        assert_eq!(
            reject_secret_in_surface(&nine_encoded),
            Err(SecretsError::SecretExposureDetected(
                "excessively nested percent-encoded surface text"
            ))
        );

        // Ordinary benign percent signs and shallow benign escapes remain allowed.
        assert_eq!(reject_secret_in_surface("100% healthy %ZZ"), Ok(()));
        assert_eq!(reject_secret_in_surface("hello%20world"), Ok(()));
    }

    #[test]
    fn reject_secret_in_surface_catches_embedded_tokens_and_jwts_while_preserving_benign_words() {
        let hvs_embedded = format!("prefix{}123456789012", HVS_TOKEN_PREFIX);
        let hvb_embedded = format!("tok_{}123456789012", HVB_TOKEN_PREFIX);
        let hvr_embedded = format!("auth-{}123456789012", HVR_TOKEN_PREFIX);
        assert_eq!(
            reject_secret_in_surface(&hvs_embedded),
            Err(SecretsError::SecretExposureDetected(
                "OpenBao/Vault service token"
            ))
        );
        assert_eq!(
            reject_secret_in_surface(&hvb_embedded),
            Err(SecretsError::SecretExposureDetected(
                "OpenBao/Vault batch token"
            ))
        );
        assert_eq!(
            reject_secret_in_surface(&hvr_embedded),
            Err(SecretsError::SecretExposureDetected(
                "OpenBao/Vault recovery token"
            ))
        );

        // Short suffixes (< 12 token chars) after hvs./hvb./hvr. remain allowed.
        for short in [
            format!("{}12345678901", HVS_TOKEN_PREFIX),
            format!("{}12345678901", HVB_TOKEN_PREFIX),
            format!("{}12345678901", HVR_TOKEN_PREFIX),
        ] {
            assert_eq!(reject_secret_in_surface(&short), Ok(()));
        }

        // Legacy `s.` requires a word boundary so ordinary English words like `keys.` are allowed.
        assert_eq!(reject_secret_in_surface("keys.0123456789abcdef"), Ok(()));
        assert_eq!(reject_secret_in_surface("docs_s.0123456789abcdef"), Ok(()));
        assert_eq!(reject_secret_in_surface("docs-s.0123456789abcdef"), Ok(()));
        assert_eq!(
            reject_secret_in_surface("token=s.0123456789abcdef"),
            Err(SecretsError::SecretExposureDetected(
                "legacy service token prefix"
            ))
        );

        // Compact JWTs embedded behind word prefixes, underscores, hyphens, or dots are caught.
        let jwt = "eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJ0ZXN0In0.0123456789abcdef";
        for wrapped in [
            format!("bearer{jwt}"),
            format!("jwt_{jwt}"),
            format!("auth-{jwt}"),
            format!("ns.{jwt}."),
            format!("({jwt})"),
        ] {
            assert_eq!(
                reject_secret_in_surface(&wrapped),
                Err(SecretsError::SecretExposureDetected(
                    "compact JWT bearer token"
                ))
            );
        }

        // Exact minimum header/payload length bounds (10 chars `{"a":1}` = `eyJhIjoxfQ`, 10-char
        // payload) are caught with full, short, or empty signature segments.
        let min_hdr = crate::codec::encode_base64url_nopad(br#"{"a":1}"#);
        assert_eq!(min_hdr.len(), MIN_JWT_HEADER_LEN);
        for sig in ["0123456789abcdef", "short", "x", ""] {
            assert_eq!(
                reject_secret_in_surface(&format!("{min_hdr}.0123456789.{sig}")),
                Err(SecretsError::SecretExposureDetected(
                    "compact JWT bearer token"
                ))
            );
        }

        // Whitespace-formatted JOSE headers (spaces, tabs, newlines before `{` or between tokens),
        // both standalone and embedded behind Base64url prefixes, are caught with full, short, and
        // empty signatures.
        let ws_headers = [
            crate::codec::encode_base64url_nopad(br#"{ "alg": "EdDSA" }"#),
            crate::codec::encode_base64url_nopad(b"  { \"alg\": \"EdDSA\" }  "),
            crate::codec::encode_base64url_nopad(
                b"{\n\t\"alg\": \"EdDSA\",\n\t\"typ\": \"JWT\"\n}",
            ),
            crate::codec::encode_base64url_nopad(b"\r\n\t{ \"alg\" : \"none\" }\r\n"),
        ];
        for hdr in &ws_headers {
            for sample in [
                format!("{hdr}.eyJzdWIiOiJ0ZXN0In0.0123456789abcdef"),
                format!("{hdr}.eyJzdWIiOiJ0ZXN0In0.a"),
                format!("{hdr}.eyJzdWIiOiJ0ZXN0In0."),
                format!("bearer{hdr}.eyJzdWIiOiJ0ZXN0In0."),
                format!("jwt_{hdr}.eyJzdWIiOiJ0ZXN0In0.short"),
                format!("auth-{hdr}.eyJzdWIiOiJ0ZXN0In0.0123456789abcdef"),
                format!("x{hdr}.eyJzdWIiOiJ0ZXN0In0."),
                format!("xy{hdr}.eyJzdWIiOiJ0ZXN0In0."),
                format!("xyz{hdr}.eyJzdWIiOiJ0ZXN0In0."),
            ] {
                assert_eq!(
                    reject_secret_in_surface(&sample),
                    Err(SecretsError::SecretExposureDetected(
                        "compact JWT bearer token"
                    )),
                    "expected whitespace-header JWT to be rejected: {sample}"
                );
            }
        }

        // Short/malformed/non-JSON/two-segment shapes remain allowed as benign controls.
        let empty_obj_hdr = crate::codec::encode_base64url_nopad(b"   {}   ");
        let array_hdr = crate::codec::encode_base64url_nopad(br#"["alg","EdDSA"]"#);
        let invalid_json_hdr = crate::codec::encode_base64url_nopad(b"{not_json_at_all}");
        let deep_nested_hdr = crate::codec::encode_base64url_nopad(
            b"{\"a\":{\"b\":{\"c\":{\"d\":{\"e\":{\"f\":{\"g\":{\"h\":{\"i\":1}}}}}}}}}",
        );
        for non_jwt in [
            format!("{min_hdr}.eyJzdWIiOiJ0ZXN0In0"),
            format!("{min_hdr}.012345678.0123456789abcdef"),
            format!("{empty_obj_hdr}.eyJzdWIiOiJ0ZXN0In0.0123456789abcdef"),
            format!("{array_hdr}.eyJzdWIiOiJ0ZXN0In0.0123456789abcdef"),
            format!("{invalid_json_hdr}.eyJzdWIiOiJ0ZXN0In0.0123456789abcdef"),
            format!("{deep_nested_hdr}.eyJzdWIiOiJ0ZXN0In0.0123456789abcdef"),
            String::from("eyJ123456.eyJ1234567.0123456789abcdef"),
            String::from("eyJ1234567.eyJ1234567.0123456789abcdef"),
            String::from("eyJ1234567-not-a-dot.eyJ1234567"),
            String::from("0123456789eyJ123456.eyJ1234567.0123456789abcdef"),
            format!("{min_hdr}..eyJzdWIiOiJ0ZXN0In0.0123456789abcdef"),
        ] {
            assert_eq!(
                reject_secret_in_surface(&non_jwt),
                Ok(()),
                "expected benign non-JWT control to pass: {non_jwt}"
            );
        }

        // Exact boundary where a 10-char JOSE header starts inside a prefixed run0 MUST match.
        assert_eq!(
            reject_secret_in_surface(&format!("prefix_{min_hdr}.0123456789.")),
            Err(SecretsError::SecretExposureDetected(
                "compact JWT bearer token"
            ))
        );

        // Direct JSON object recognizer checks (non-object, empty object, trailing garbage).
        assert!(!crate::codec::is_non_empty_json_object_bytes(b"[]").0);
        assert!(!crate::codec::is_non_empty_json_object_bytes(b"{}").0);
        assert!(!crate::codec::is_non_empty_json_object_bytes(br#"{"a":1} trailing"#).0);
        assert!(crate::codec::is_non_empty_json_object_bytes(br#" { "a" : 1 } "#).0);
    }

    #[test]
    fn reject_secret_in_surface_catches_quoted_spaced_assignments_and_form_or_tab_pem_markers() {
        // Quoted, single-quoted, spaced, case-insensitive, and JSON-escaped secret assignments.
        let secret_id_key = concat!("secret", "_id");
        let secret_dash_key = concat!("secret", "-id");
        let bao_key = concat!("bao", "_token");
        let vault_key = concat!("vault", "_token");
        for sample in [
            format!("{{\"{secret_id_key}\": \"unprefixed-opaque-value\"}}"),
            format!("{{\"{secret_id_key}\" : \"unprefixed-opaque-value\"}}"),
            format!("'{secret_id_key}' : 'unprefixed-opaque-value'"),
            format!("'{secret_id_key}'\t=\t'unprefixed-opaque-value'"),
            format!("{secret_id_key}   =   unprefixed-opaque-value"),
            format!("{secret_id_key}\n:\nunprefixed-opaque-value"),
            format!("\\\"{secret_id_key}\\\": \\\"escaped-json-value\\\""),
            format!("\\'{secret_id_key}\\' = \\'escaped-single-value\\'"),
            concat!("SECRET", "_ID = upper-case-value").to_owned(),
            format!("\"{secret_dash_key}\" : \"dash-value\""),
            format!("'{secret_dash_key}' = 'dash-value'"),
            format!("{secret_id_key}+=+form-spaced-value"),
            format!("{secret_id_key}%2B%3Dpercent-form-value"),
            format!("\"{bao_key}\": \"opaque-bao-value\""),
            format!("'{bao_key}' = 'opaque-bao-value'"),
            format!("{bao_key}   :   opaque-bao-value"),
            format!("\"{vault_key}\": \"opaque-vault-value\""),
            format!("'{vault_key}' = 'opaque-vault-value'"),
            format!("{vault_key}   =   opaque-vault-value"),
        ] {
            assert!(
                matches!(
                    reject_secret_in_surface(&sample),
                    Err(SecretsError::SecretExposureDetected(_))
                ),
                "expected assignment to be rejected: {sample}"
            );
        }

        // Benign assignment controls without an assignment separator or with malformed double
        // quotes / non-quote escapes remain allowed.
        for benign in [
            format!("never emit {secret_id_key} in plan evidence"),
            format!("\"{secret_id_key}\" is redacted by policy"),
            format!("'{secret_id_key}' must stay inside SecretMaterial"),
            format!("{secret_id_key}\"\"=not-a-single-quote"),
            format!("{secret_id_key}\\x=not-a-quote-escape"),
            format!("{secret_id_key}+description+only"),
            format!("{bao_key} and {vault_key} are unset"),
            String::from("1+2=3"),
        ] {
            assert_eq!(
                reject_secret_in_surface(&benign),
                Ok(()),
                "expected benign control to pass: {benign}"
            );
        }

        // Form-encoded (`+`, `%2B`) and tab-separated PEM private-key markers are caught, while
        // public keys/certificates and non-separator prefixes remain allowed.
        for pem_bad in [
            concat!("---", "--BEGIN+PRIVATE+KEY---", "--"),
            concat!("---", "--BEGIN+RSA+PRIVATE+KEY---", "--"),
            concat!("---", "--BEGIN+ML-DSA-65+PRIVATE+KEY---", "--"),
            concat!("---", "--BEGIN%2BPRIVATE%2BKEY---", "--"),
            concat!("---", "--BEGIN\tPRIVATE\tKEY---", "--"),
            concat!("---", "--BEGIN\tEC\tPRIVATE\tKEY---", "--"),
        ] {
            assert_eq!(
                reject_secret_in_surface(pem_bad),
                Err(SecretsError::SecretExposureDetected(
                    "PEM private key block"
                )),
                "expected PEM marker to be rejected: {pem_bad}"
            );
        }
        for pem_ok in [
            concat!("---", "--BEGIN+PUBLIC+KEY---", "--"),
            concat!("---", "--BEGIN+CERTIFICATE---", "--"),
            concat!("---", "--BEGIN\tPUBLIC\tKEY---", "--"),
            concat!("---", "--BEGIN\tCERTIFICATE---", "--"),
            concat!("---", "--BEGINXPRIVATE KEY---", "--"),
        ] {
            assert_eq!(
                reject_secret_in_surface(pem_ok),
                Ok(()),
                "expected benign PEM control to pass: {pem_ok}"
            );
        }
    }

    #[test]
    fn surface_detectors_enforce_length_bound_and_strict_linear_work() {
        // Oversize surfaces fail closed at MAX_SURFACE_SCAN_BYTES + 1.
        let exact_ok = "a".repeat(MAX_SURFACE_SCAN_BYTES);
        assert_eq!(reject_secret_in_surface(&exact_ok), Ok(()));
        let oversize = "a".repeat(MAX_SURFACE_SCAN_BYTES + 1);
        assert_eq!(
            reject_secret_in_surface(&oversize),
            Err(SecretsError::SecretExposureDetected(
                "surface text exceeds maximum inspection length"
            ))
        );

        // Adversarial repeated `eyJ` run with valid payload/sig suffix scales strictly linearly.
        let jwt_small = format!("{}.eyJ1234567.short", "eyJ".repeat(200));
        let jwt_large = format!("{}.eyJ1234567.short", "eyJ".repeat(2_000));
        let mut jwt_work_small = 0usize;
        let mut jwt_work_large = 0usize;
        assert!(!has_compact_jwt_counted(&jwt_small, &mut jwt_work_small));
        assert!(!has_compact_jwt_counted(&jwt_large, &mut jwt_work_large));
        assert!(jwt_work_small <= jwt_small.len().saturating_mul(2));
        assert!(jwt_work_large <= jwt_large.len().saturating_mul(2));
        assert!(jwt_work_large <= jwt_work_small.saturating_mul(12));

        // Adversarial whitespace-padded invalid JSON header ending in `}` scales strictly linearly
        // (zero quadratic whitespace re-scanning across 3-byte blocks).
        let ws_pad_small = format!(
            "{}.0123456789.",
            crate::codec::encode_base64url_nopad(
                format!("{}{{invalid}}", "   ".repeat(100)).as_bytes()
            )
        );
        let ws_pad_large = format!(
            "{}.0123456789.",
            crate::codec::encode_base64url_nopad(
                format!("{}{{invalid}}", "   ".repeat(1_000)).as_bytes()
            )
        );
        let mut ws_work_small = 0usize;
        let mut ws_work_large = 0usize;
        assert!(!has_compact_jwt_counted(&ws_pad_small, &mut ws_work_small));
        assert!(!has_compact_jwt_counted(&ws_pad_large, &mut ws_work_large));
        assert!(ws_work_large <= ws_work_small.saturating_mul(12));
        assert!(ws_work_large <= ws_pad_large.len().saturating_mul(8));

        // Adversarial repeated `eyJ` prefix ending with a real JOSE header still matches linearly.
        let real_hdr = crate::codec::encode_base64url_nopad(br#"{ "alg": "EdDSA" }"#);
        let jwt_hit = format!(
            "{}{real_hdr}.0123456789.0123456789abcdef",
            "eyJ".repeat(2_000)
        );
        let mut jwt_hit_work = 0usize;
        assert!(has_compact_jwt_counted(&jwt_hit, &mut jwt_hit_work));
        assert!(jwt_hit_work <= jwt_hit.len().saturating_mul(8));

        // Repeated non-matching secret assignment keys with trailing whitespace scale linearly.
        let assign_small = format!("{} x ", concat!("secret", "_id   ").repeat(200));
        let assign_large = format!("{} x ", concat!("secret", "_id   ").repeat(2_000));
        let mut assign_work_small = 0usize;
        let mut assign_work_large = 0usize;
        assert_eq!(
            has_secret_assignment_counted(
                &assign_small,
                concat!("secret", "_id"),
                &mut assign_work_small
            ),
            None
        );
        assert_eq!(
            has_secret_assignment_counted(
                &assign_large,
                concat!("secret", "_id"),
                &mut assign_work_large
            ),
            None
        );
        assert!(assign_work_large <= assign_work_small.saturating_mul(12));
        assert!(assign_work_large <= assign_large.len().saturating_mul(2));

        // Short headers (< 10 bytes, including < 7 bytes) at non-zero offsets are rejected cleanly,
        // while exact minimum-length (10-char) and whitespace-padded prefixed headers are detected.
        let mut short_hdr_work = 0usize;
        assert!(!has_compact_jwt_counted(
            "prefix eyJ123456.0123456789.0123456789abcdef",
            &mut short_hdr_work
        ));
        assert!(!has_compact_jwt_counted(
            "prefix eyJ123.0123456789.0123456789abcdef",
            &mut short_hdr_work
        ));
        let exact_min_hdr = crate::codec::encode_base64url_nopad(br#"{"a":1}"#);
        assert_eq!(exact_min_hdr.len(), MIN_JWT_HEADER_LEN);
        assert!(has_compact_jwt_counted(
            &format!("{exact_min_hdr}.0123456789."),
            &mut short_hdr_work
        ));
        let padded_hdr = crate::codec::encode_base64url_nopad(br#"  {"alg":"EdDSA"}  "#);
        assert!(has_compact_jwt_counted(
            &format!("abcd{padded_hdr}.0123456789.sig"),
            &mut short_hdr_work
        ));

        // Boundary-rejected `s.` candidates do ZERO suffix inspections even when every `s.` is
        // immediately followed by 12 valid token bytes.
        let bad_boundary_s = "words.1234567890ab ".repeat(2_000);
        let mut s_bad_work = 0usize;
        assert!(!has_token_prefix_counted(
            &bad_boundary_s,
            "s.",
            true,
            &mut s_bad_work
        ));
        assert_eq!(s_bad_work, 0);

        // Non-matching token prefixes inspect at most 12 bytes per match (strictly linear).
        let hvs_small = format!("{}!", "hvs.1234567890!".repeat(200));
        let hvs_large = format!("{}!", "hvs.1234567890!".repeat(2_000));
        let mut hvs_work_small = 0usize;
        let mut hvs_work_large = 0usize;
        assert!(!has_token_prefix_counted(
            &hvs_small,
            "hvs.",
            false,
            &mut hvs_work_small
        ));
        assert!(!has_token_prefix_counted(
            &hvs_large,
            "hvs.",
            false,
            &mut hvs_work_large
        ));
        assert!(hvs_work_large <= hvs_work_small.saturating_mul(11));

        // Repeated PEM begin markers without newlines scale strictly linearly.
        let pem_small = "-----begin ".repeat(200);
        let pem_large = "-----begin ".repeat(2_000);
        let mut pem_work_small = 0usize;
        let mut pem_work_large = 0usize;
        assert!(!has_pem_private_key_marker_counted(
            &pem_small,
            &mut pem_work_small
        ));
        assert!(!has_pem_private_key_marker_counted(
            &pem_large,
            &mut pem_work_large
        ));
        assert!(pem_work_large <= pem_work_small.saturating_mul(12));
    }
}
