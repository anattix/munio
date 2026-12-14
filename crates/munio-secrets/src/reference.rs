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

const PEM_BEGIN_LOWER_PREFIX: &str = concat!("---", "--begin ");
const PEM_DASHES_DELIM: &str = concat!("---", "--");
const MAX_PEM_LABEL_LEN: usize = 128;
const MAX_SURFACE_PERCENT_DECODE_PASSES: usize = 8;
const HVS_TOKEN_PREFIX: &str = concat!("hvs", ".");
const HVB_TOKEN_PREFIX: &str = concat!("hvb", ".");
const HVR_TOKEN_PREFIX: &str = concat!("hvr", ".");

/// Known secret-bearing prefixes and markers forbidden on CLI arguments, plans, or evidence.
const FORBIDDEN_SURFACE_MARKERS: &[(&str, &str)] = &[
    (HVS_TOKEN_PREFIX, "OpenBao/Vault service token"),
    (HVB_TOKEN_PREFIX, "OpenBao/Vault batch token"),
    (HVR_TOKEN_PREFIX, "OpenBao/Vault recovery token"),
    ("s.", "legacy service token prefix"),
    (concat!("secret_id", "="), "AppRole SecretID assignment"),
    (concat!("secret-id", "="), "AppRole SecretID assignment"),
    (concat!("secret_id", ":"), "AppRole SecretID mapping"),
    (concat!("secret-id", ":"), "AppRole SecretID mapping"),
    (concat!("x-vault-", "token"), "Vault/OpenBao token header"),
    (concat!("x-openbao-", "token"), "OpenBao token header"),
    (
        concat!("bao_token", "="),
        "OpenBao token environment assignment",
    ),
    (
        concat!("vault_token", "="),
        "Vault token environment assignment",
    ),
];

/// Reject raw root tokens, SecretIDs, JWT bearer tokens, private keys, or inline secret
/// assignments before text enters a CLI argument, plan document, or evidence payload.
///
/// # Defense-in-Depth Scope
///
/// This function is a deterministic denylist covering structured secret formats (case-insensitive
/// PEM/OpenSSH/PGP private key headers, OpenBao/Vault tokens, compact 3-segment JWTs, and common
/// token/SecretID assignment headers), inspecting both raw text and iteratively percent-decoded
/// views (up to a bounded fixed point, failing closed on excessively nested percent-encoding) so
/// URL/query-encoded or punctuation-wrapped credentials cannot slip past delimiter checks. It is
/// a secondary guardrail and does **not** attempt statistical entropy classification of arbitrary
/// unstructured passwords; callers must still keep secret values strictly inside
/// [`SecretMaterial`] and emit only metadata-only [`SecretRef`] identifiers on logs, CLI surfaces,
/// plans, and evidence records.
///
/// # Errors
///
/// Returns [`SecretsError::SecretExposureDetected`] if any forbidden secret marker, compact JWT
/// token, or excessively nested percent-encoded text is present.
pub fn reject_secret_in_surface(text: &str) -> Result<(), SecretsError> {
    scan_surface_text(text)?;
    let mut current = percent_decode_ascii_once(text);
    let mut passes = 0usize;
    while let Some(decoded) = current {
        passes += 1;
        scan_surface_text(&decoded)?;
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

fn scan_surface_text(text: &str) -> Result<(), SecretsError> {
    let lower = text.to_ascii_lowercase();
    if has_pem_private_key_marker(&lower) {
        return Err(SecretsError::SecretExposureDetected(
            "PEM private key block",
        ));
    }
    for &(marker, label) in FORBIDDEN_SURFACE_MARKERS {
        let matched = if marker == HVS_TOKEN_PREFIX
            || marker == HVB_TOKEN_PREFIX
            || marker == HVR_TOKEN_PREFIX
            || marker == "s."
        {
            has_token_prefix(&lower, marker)
        } else {
            lower.contains(marker)
        };
        if matched {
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

/// Detect any case-insensitive PEM/OpenSSH/PGP private-key header of the form
/// `-----BEGIN <...PRIVATE KEY...>-----` on a single line regardless of algorithm name or casing,
/// without falsely rejecting `CERTIFICATE` or `PUBLIC KEY` blocks.
fn has_pem_private_key_marker(lower: &str) -> bool {
    let prefix_len = PEM_BEGIN_LOWER_PREFIX.len();
    for (abs, _) in lower.match_indices(PEM_BEGIN_LOWER_PREFIX) {
        let rest = &lower[abs + prefix_len..];
        let line = rest.split(['\n', '\r']).next().unwrap_or(rest);
        let Some(end_idx) = line.find(PEM_DASHES_DELIM) else {
            continue;
        };
        if end_idx > MAX_PEM_LABEL_LEN {
            continue;
        }
        let label = &line[..end_idx];
        let mut prev_private = false;
        for word in label.split(|c: char| c.is_ascii_whitespace() || c == '-' || c == '_') {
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

/// Detect compact three-segment JWS/JWT strings (`eyJ<header>.<payload>.<signature>`) by scanning
/// maximal runs of `[A-Za-z0-9_.-]` and trimming leading/trailing punctuation dots so arbitrary
/// surrounding delimiters (`<...>`, `(...).`, `?t=...&x=1`, backticks) cannot hide a token.
fn has_compact_jwt(text: &str) -> bool {
    for slice in text.as_bytes().split(|&b| !is_jwt_run_byte(b)) {
        if slice.is_empty() {
            continue;
        }
        let Ok(raw_run) = core::str::from_utf8(slice) else {
            continue;
        };
        let candidate = raw_run.trim_matches('.');
        let mut parts = candidate.split('.');
        let (Some(header), Some(payload), Some(sig), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        if header.starts_with("eyJ")
            && header.len() >= 10
            && payload.len() >= 10
            && sig.len() >= 16
            && [header, payload, sig].into_iter().all(is_base64url_segment)
        {
            return true;
        }
    }
    false
}

const fn is_jwt_run_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.')
}

fn is_base64url_segment(segment: &str) -> bool {
    segment
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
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
}
