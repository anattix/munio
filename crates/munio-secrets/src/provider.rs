//! Provider-agnostic [`SecretsProvider`] trait, native OpenBao 2.7.x `OpenBaoProvider`,
//! separately qualified `VaultCompatProvider`, and strictly offline `OfflineLocalProvider`.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};

use munio_contracts::digest::Sha256Digest;
use munio_contracts::mcj1::JsonValue;
use munio_crypto::roles::SignatureVerifier;
use munio_crypto::scrub::ct_eq_slices;
use munio_custody::secret::SecretVec;

use crate::auth::{TrustedClock, WorkloadCallerContext, validate_https_url};
use crate::codec::{decode_pem, extract_kv_v2_secret_from_bytes};
use crate::error::SecretsError;
use crate::health::{CustodyHealthReport, CustodyHealthState};
use crate::pki::{
    IssuanceTimingWindow, IssuedLeafCertificate, PinnedCaTrustAnchor, PkiCsrRequest,
    PkiIssuancePolicy, extract_csr_spiffe_id_structural,
};
use crate::reference::{SecretMaterial, SecretProviderKind, SecretPurpose, SecretRef};

const MAX_MOUNT_SEGMENT_LEN: usize = 64;
const MAX_ENDPOINT_URI_LEN: usize = 2_048;

/// Configured TLS 1.3 pinned endpoint metadata advertised by an [`OpenBaoTransport`]
/// implementation and checked for configuration consistency by [`OpenBaoProvider`] and
/// [`VaultCompatProvider`].
///
/// Actual TLS 1.3 handshake enforcement and server CA/SPKI pin verification on the wire are
/// performed by the concrete qualified [`OpenBaoTransport`] implementation rather than by
/// [`PinnedTransportEndpoint`] itself or by `/v1/sys/health` JSON fields (which serve only as an
/// advisory operational guard against cluster/version misconfiguration).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedTransportEndpoint {
    endpoint_uri: String,
    pinned_server_spki_sha256: Sha256Digest,
}

impl PinnedTransportEndpoint {
    /// Construct a TLS 1.3 pinned HTTPS endpoint binding.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::ProviderNotQualified`] if `endpoint_uri` is not a valid `https://`
    /// URI without embedded userinfo/query/fragment or if `pinned_server_spki_sha256` is all-zero.
    pub fn new_tls13(
        endpoint_uri: impl Into<String>,
        pinned_server_spki_sha256: Sha256Digest,
    ) -> Result<Self, SecretsError> {
        let endpoint = Self {
            endpoint_uri: endpoint_uri.into(),
            pinned_server_spki_sha256,
        };
        endpoint.validate()?;
        Ok(endpoint)
    }

    /// Deterministic valid test fixture matching `test_pinned_endpoint()`.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn fixture_openbao_tls13() -> Self {
        Self {
            endpoint_uri: String::from("https://openbao.munio.example:8200"),
            pinned_server_spki_sha256: Sha256Digest::from_bytes([0x5Au8; 32]),
        }
    }

    /// Validate that this pinned transport endpoint metadata specifies a canonical `https://` URI
    /// with a non-zero pinned SPKI SHA-256 digest (wire-level TLS 1.3 and SPKI pinning enforcement
    /// is delegated to the qualified [`OpenBaoTransport`] adapter).
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::ProviderNotQualified`] if any invariant fails.
    pub fn validate(&self) -> Result<(), SecretsError> {
        validate_https_url(
            &self.endpoint_uri,
            MAX_ENDPOINT_URI_LEN,
            "custody transport endpoint URI must be a canonical https:// URL without userinfo, query, or fragment",
            "custody transport endpoint URI port is invalid",
            SecretsError::ProviderNotQualified,
        )?;
        if self.pinned_server_spki_sha256 == Sha256Digest::from_bytes([0u8; 32]) {
            return Err(SecretsError::ProviderNotQualified(
                "custody transport pinned_server_spki_sha256 must not be all-zero",
            ));
        }
        Ok(())
    }

    /// Canonical `https://` endpoint URI bound to this transport.
    #[must_use]
    pub fn endpoint_uri(&self) -> &str {
        &self.endpoint_uri
    }

    /// Pinned SHA-256 digest of the expected server `SubjectPublicKeyInfo`.
    #[must_use]
    pub const fn pinned_server_spki_sha256(&self) -> &Sha256Digest {
        &self.pinned_server_spki_sha256
    }

    /// Whether TLS 1.3 enforcement is required (enforced by construction for every instance).
    #[must_use]
    pub const fn tls13_required(&self) -> bool {
        true
    }

    /// Compare two pinned endpoints, using constant-time equality on the pinned SPKI digest.
    #[must_use]
    pub fn ct_matches(&self, other: &Self) -> bool {
        self.endpoint_uri == other.endpoint_uri
            && ct_eq_slices(
                self.pinned_server_spki_sha256.as_bytes(),
                other.pinned_server_spki_sha256.as_bytes(),
            )
    }
}

/// Provider-agnostic boundary for custody health, secret resolution, and short-lived transport
/// PKI issuance.
pub trait SecretsProvider {
    /// Concrete custody provider kind implemented by this adapter.
    fn provider_kind(&self) -> SecretProviderKind;

    /// Query the explicit operational health report of the backing custody provider.
    ///
    /// Note: `/v1/sys/health` version and cluster metadata checks are an advisory misconfiguration
    /// guard over the transport's authenticated channel; cryptographic endpoint authentication and
    /// TLS/SPKI pinning are enforced by the concrete [`OpenBaoTransport`] implementation.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::TransportFailure`] or [`SecretsError::ProviderNotQualified`] if
    /// health cannot be queried, decoded, or matched against expected cluster metadata.
    fn health(&self) -> Result<CustodyHealthReport, SecretsError>;

    /// Resolve a metadata-only [`SecretRef`] into drop-scrubbed [`SecretMaterial`] after enforcing
    /// provider binding, caller lease validity, tenant isolation, purpose, path prefix
    /// authorization, and provider health.
    ///
    /// Authorization runs before any backend health or secret transport call so unauthorized or
    /// expired callers never trigger outbound requests or observe backend health telemetry.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError`] fail-closed on any auth, tenant, path, provider, health, or
    /// transport error.
    fn resolve_secret(
        &self,
        caller: &WorkloadCallerContext,
        secret_ref: &SecretRef,
        clock: &dyn TrustedClock,
    ) -> Result<SecretMaterial, SecretsError>;

    /// Issue a short-lived transport leaf certificate from a workload-generated PKCS#10 CSR after
    /// enforcing caller lease/tenant/SPIFFE identity authorization, cryptographic CSR
    /// proof-of-possession, provider health, [`PkiIssuancePolicy`], bounded issuance timing, and
    /// post-issuance X.509 v3 leaf verification.
    ///
    /// Caller authorization and structural SPIFFE identity enforcement run before CSR
    /// proof-of-possession signature verification and before any backend health or signing
    /// transport call.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError`] fail-closed on any auth, PKI policy, health, offline refusal, or
    /// transport error.
    fn issue_leaf_certificate(
        &self,
        caller: &WorkloadCallerContext,
        policy: &PkiIssuancePolicy,
        request: &PkiCsrRequest,
        verifier: &dyn SignatureVerifier,
        clock: &dyn TrustedClock,
    ) -> Result<IssuedLeafCertificate, SecretsError>;
}

/// Maximum accepted raw secret-bearing HTTP response body size (4 MiB).
pub const MAX_SECRET_TRANSPORT_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;

/// Fixed staging chunk size used by [`SecretTransportPayload::from_bounded_reader`] so small
/// responses never retain a 4 MiB allocation while zero plaintext buffers ever reallocate.
const TRANSPORT_READ_CHUNK_BYTES: usize = 16_384;

/// Redacted, non-`Clone`, drop-scrubbed raw response buffer returned by secret-bearing transport
/// reads so plaintext secret payloads never enter an unscrubbed `JsonValue` or `String`.
pub struct SecretTransportPayload {
    raw: SecretVec,
}

impl SecretTransportPayload {
    /// Wrap raw secret-bearing HTTP response bytes in a drop-scrubbed transport buffer.
    ///
    /// Takes ownership and immediately binds `bytes` inside [`SecretVec`] before validating bounds
    /// so even rejected (oversized) buffers are drop-scrubbed on error return.
    ///
    /// Callers reading from network or untrusted I/O streams MUST prefer
    /// [`Self::from_bounded_reader`] so oversized responses fail closed before buffering unbounded
    /// memory; reserve [`Self::new`] for already-bounded in-memory buffers.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::TransportFailure`] if `bytes` is empty or exceeds
    /// [`MAX_SECRET_TRANSPORT_PAYLOAD_BYTES`].
    pub fn new(bytes: Vec<u8>) -> Result<Self, SecretsError> {
        let raw = SecretVec::new(bytes);
        if raw.as_slice().is_empty() {
            return Err(SecretsError::TransportFailure(
                "secret transport payload must not be empty",
            ));
        }
        if raw.as_slice().len() > MAX_SECRET_TRANSPORT_PAYLOAD_BYTES {
            return Err(SecretsError::TransportFailure(
                "secret transport payload exceeds maximum allowed size",
            ));
        }
        Ok(Self { raw })
    }

    /// Read a secret-bearing HTTP response stream bounded strictly to
    /// [`MAX_SECRET_TRANSPORT_PAYLOAD_BYTES`] + 1 bytes through fixed-size, non-reallocating,
    /// drop-scrubbed [`SecretVec`] staging chunks, then copy the observed payload into one
    /// exact-sized [`SecretVec`] and drop/scrub all staging chunks before returning.
    ///
    /// This guarantees that small secret responses never retain a 4 MiB allocation, oversized
    /// responses fail closed before buffering unbounded memory, no plaintext buffer ever
    /// reallocates, and partial I/O-error, empty, or oversized staging buffers are scrubbed on
    /// drop.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::TransportFailure`] on stream I/O failure, empty response body, or
    /// any response body exceeding [`MAX_SECRET_TRANSPORT_PAYLOAD_BYTES`].
    pub fn from_bounded_reader<R: std::io::Read>(mut reader: R) -> Result<Self, SecretsError> {
        let limit_plus_one = MAX_SECRET_TRANSPORT_PAYLOAD_BYTES.checked_add(1).ok_or(
            SecretsError::TransportFailure("secret transport payload size bound overflow"),
        )?;
        let mut chunks: Vec<SecretVec> = Vec::new();
        let mut total_len = 0usize;

        loop {
            let remaining = limit_plus_one.saturating_sub(total_len);
            if remaining == 0 {
                break;
            }
            let chunk_cap = remaining.min(TRANSPORT_READ_CHUNK_BYTES);
            let mut chunk = SecretVec::with_exact_capacity(chunk_cap);
            let mut hit_eof = false;
            loop {
                let step = chunk.try_append_with(|dst| reader.read(dst));
                match step {
                    Ok(Ok(0)) => {
                        hit_eof = true;
                        break;
                    }
                    Ok(Ok(n)) => {
                        total_len += n;
                        if chunk.len() == chunk_cap {
                            break;
                        }
                    }
                    Ok(Err(_)) => {
                        return Err(SecretsError::TransportFailure(
                            "secret transport payload exceeds maximum allowed size",
                        ));
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => {
                        return Err(SecretsError::TransportFailure(
                            "failed to read secret transport payload stream",
                        ));
                    }
                }
            }
            if !chunk.is_empty() {
                chunks.push(chunk);
            }
            if hit_eof {
                break;
            }
        }

        if total_len == 0 {
            return Err(SecretsError::TransportFailure(
                "secret transport payload must not be empty",
            ));
        }
        if total_len > MAX_SECRET_TRANSPORT_PAYLOAD_BYTES {
            return Err(SecretsError::TransportFailure(
                "secret transport payload exceeds maximum allowed size",
            ));
        }

        let raw = SecretVec::try_from_filled(total_len, |dst| {
            let mut offset = 0usize;
            for chunk in &chunks {
                let slice = chunk.as_slice();
                let end = offset + slice.len();
                dst[offset..end].copy_from_slice(slice);
                offset = end;
            }
            Ok::<(), SecretsError>(())
        })?;
        drop(chunks);
        Ok(Self { raw })
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        self.raw.as_slice()
    }

    #[cfg(test)]
    pub(crate) fn backing_capacity(&self) -> usize {
        self.raw.capacity()
    }
}

impl fmt::Debug for SecretTransportPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretTransportPayload([REDACTED])")
    }
}

/// Transport-agnostic API channel used by [`OpenBaoProvider`] and [`VaultCompatProvider`].
///
/// # Endpoint Authentication Contract
///
/// Production implementations MUST terminate requests over TLS 1.3 with pinned CA / SPKI
/// verification (and mTLS or scoped short-lived workload credentials) bound to the target cluster
/// endpoint. The provider's endpoint check validates metadata reported by
/// [`OpenBaoTransport::pinned_endpoint`] against the provider's configured expected endpoint; it
/// is a contract-consistency guard rather than an independent TLS verification layer. Concrete
/// production implementations of this trait MUST be independently qualified to enforce TLS 1.3 and
/// CA/SPKI pinning on the wire. The `/v1/sys/health` version and cluster metadata check performed
/// by [`SecretsProvider::health`] is strictly an advisory operational guard against pointing at an
/// unexpected cluster or seal state — it is NOT a substitute for transport-level TLS/SPKI
/// authentication and occurs in a separate request from secret reads.
///
/// Non-secret endpoints (`/v1/sys/health`, `/v1/<pki>/sign/<role>`) exchange structured
/// [`JsonValue`] messages, while secret-bearing KV v2 reads return best-effort drop-scrubbed
/// [`SecretTransportPayload`] buffers parsed directly into [`SecretMaterial`] without allocating
/// unscrubbed `JsonValue` trees.
pub trait OpenBaoTransport {
    /// Return the TLS 1.3 pinned endpoint metadata enforced by this transport implementation.
    fn pinned_endpoint(&self) -> &PinnedTransportEndpoint;

    /// Perform an authenticated GET request against a non-secret canonical API path.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::TransportFailure`] or [`SecretsError::NotFound`] on transport or
    /// backend failure.
    fn get_json(&self, path: &str) -> Result<JsonValue, SecretsError>;

    /// Perform an authenticated GET request against a secret-bearing KV v2 API path, returning a
    /// drop-scrubbed raw response buffer.
    ///
    /// Concrete implementations MUST bound stream reads at
    /// [`MAX_SECRET_TRANSPORT_PAYLOAD_BYTES`] + 1 bytes (for example via
    /// [`SecretTransportPayload::from_bounded_reader`]) so an oversized backend response fails
    /// closed without buffering unbounded secret-bearing memory.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::TransportFailure`] or [`SecretsError::NotFound`] on transport or
    /// backend failure.
    fn get_secret_payload(&self, path: &str) -> Result<SecretTransportPayload, SecretsError>;

    /// Perform an authenticated POST request against a non-secret canonical API path (such as PKI
    /// CSR signing).
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::TransportFailure`] or [`SecretsError::NotFound`] on transport or
    /// backend failure.
    fn post_json(&self, path: &str, body: &JsonValue) -> Result<JsonValue, SecretsError>;
}

fn validate_mount_segment(segment: &str, label: &'static str) -> Result<(), SecretsError> {
    if segment.is_empty()
        || segment.len() > MAX_MOUNT_SEGMENT_LEN
        || matches!(segment, "sys" | "auth" | "." | "..")
        || !segment
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
    {
        return Err(SecretsError::ProviderNotQualified(label));
    }
    Ok(())
}

/// Canonical OpenBao / Vault-compat mount, trust-bundle epoch, and pinned CA certificate trust
/// anchor configuration for KV v2 and PKI paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenBaoMountConfig {
    kv_mount: String,
    pki_mount: String,
    pki_role: String,
    trust_bundle_epoch: u64,
    pinned_ca_anchor: PinnedCaTrustAnchor,
}

impl OpenBaoMountConfig {
    /// Construct and validate canonical mount names, trust-bundle epoch, and pinned CA certificate
    /// trust anchor.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::ProviderNotQualified`] if any mount or role name is malformed,
    /// `trust_bundle_epoch == 0`, or `pinned_ca_anchor` carries an all-zero digest.
    pub fn new(
        kv_mount: impl Into<String>,
        pki_mount: impl Into<String>,
        pki_role: impl Into<String>,
        trust_bundle_epoch: u64,
        pinned_ca_anchor: PinnedCaTrustAnchor,
    ) -> Result<Self, SecretsError> {
        let kv_mount = kv_mount.into();
        let pki_mount = pki_mount.into();
        let pki_role = pki_role.into();
        validate_mount_segment(&kv_mount, "invalid OpenBao KV v2 mount segment")?;
        validate_mount_segment(&pki_mount, "invalid OpenBao PKI mount segment")?;
        validate_mount_segment(&pki_role, "invalid OpenBao PKI signing role segment")?;
        if trust_bundle_epoch == 0 {
            return Err(SecretsError::ProviderNotQualified(
                "trust_bundle_epoch must be >= 1",
            ));
        }
        if pinned_ca_anchor.is_all_zero() {
            return Err(SecretsError::ProviderNotQualified(
                "pinned_ca_anchor digest must not be all-zero",
            ));
        }
        Ok(Self {
            kv_mount,
            pki_mount,
            pki_role,
            trust_bundle_epoch,
            pinned_ca_anchor,
        })
    }

    /// Standard mount configuration (`secret`, `pki`, `munio-workload-leaf`).
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::ProviderNotQualified`] if `trust_bundle_epoch == 0` or
    /// `pinned_ca_anchor` carries an all-zero digest.
    pub fn standard(
        trust_bundle_epoch: u64,
        pinned_ca_anchor: PinnedCaTrustAnchor,
    ) -> Result<Self, SecretsError> {
        Self::new(
            "secret",
            "pki",
            "munio-workload-leaf",
            trust_bundle_epoch,
            pinned_ca_anchor,
        )
    }

    /// Configured KV v2 mount name (for `/v1/<kv_mount>/data/...`).
    #[must_use]
    pub fn kv_mount(&self) -> &str {
        &self.kv_mount
    }

    /// Configured PKI mount name (for `/v1/<pki_mount>/sign/<pki_role>`).
    #[must_use]
    pub fn pki_mount(&self) -> &str {
        &self.pki_mount
    }

    /// Configured PKI signing role name.
    #[must_use]
    pub fn pki_role(&self) -> &str {
        &self.pki_role
    }

    /// Authoritative trust bundle epoch bound to certificates issued from this mount.
    #[must_use]
    pub const fn trust_bundle_epoch(&self) -> u64 {
        self.trust_bundle_epoch
    }

    /// Pinned full-certificate DER SHA-256 trust anchor for issued leaf verification.
    #[must_use]
    pub const fn pinned_ca_anchor(&self) -> &PinnedCaTrustAnchor {
        &self.pinned_ca_anchor
    }
}

/// Qualification record for the primary OpenBao provider adapter.
///
/// Cryptographic endpoint identity is enforced via TLS 1.3 + [`PinnedTransportEndpoint`]
/// verification on the underlying [`OpenBaoTransport`]. The `/v1/sys/health` version, cluster ID,
/// and cluster name comparison serves as an advisory operational misconfiguration guard over that
/// authenticated channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenBaoQualification {
    /// Expected TLS 1.3 pinned endpoint URI and server SPKI SHA-256 digest.
    pub expected_endpoint: PinnedTransportEndpoint,
    /// Expected OpenBao server version string (for example `"2.7.4"`).
    pub expected_openbao_version: String,
    /// Expected OpenBao cluster UUID reported by `/v1/sys/health`.
    pub expected_cluster_id: String,
    /// Expected OpenBao cluster name reported by `/v1/sys/health`.
    pub expected_cluster_name: String,
    /// Configured KV v2 and PKI mounts and active trust bundle epoch.
    pub mounts: OpenBaoMountConfig,
}

impl OpenBaoQualification {
    /// Validate OpenBao qualification metadata fail-closed.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::ProviderNotQualified`] if the pinned TLS 1.3 endpoint is invalid
    /// or expected version, cluster ID, or cluster name is empty.
    pub fn validate(&self) -> Result<(), SecretsError> {
        self.expected_endpoint.validate()?;
        if self.expected_openbao_version.is_empty()
            || self.expected_cluster_id.is_empty()
            || self.expected_cluster_name.is_empty()
        {
            return Err(SecretsError::ProviderNotQualified(
                "OpenBao qualification requires non-empty version, cluster_id, and cluster_name",
            ));
        }
        Ok(())
    }
}

/// Primary OpenBao custody provider adapter operating over [`OpenBaoTransport`].
pub struct OpenBaoProvider<T> {
    transport: T,
    qualification: OpenBaoQualification,
}

impl<T: OpenBaoTransport> OpenBaoProvider<T> {
    /// Construct a qualified OpenBao provider adapter.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::ProviderNotQualified`] if `qualification` is invalid or `transport`
    /// does not match `qualification.expected_endpoint`.
    pub fn new(transport: T, qualification: OpenBaoQualification) -> Result<Self, SecretsError> {
        qualification.validate()?;
        verify_pinned_transport(&transport, &qualification.expected_endpoint)?;
        Ok(Self {
            transport,
            qualification,
        })
    }

    /// Qualification record backing this adapter.
    #[must_use]
    pub const fn qualification(&self) -> &OpenBaoQualification {
        &self.qualification
    }
}

impl<T: OpenBaoTransport> SecretsProvider for OpenBaoProvider<T> {
    fn provider_kind(&self) -> SecretProviderKind {
        SecretProviderKind::OpenBao
    }

    fn health(&self) -> Result<CustodyHealthReport, SecretsError> {
        fetch_transport_health(
            &self.transport,
            &self.qualification.expected_endpoint,
            SecretProviderKind::OpenBao,
            &self.qualification.expected_openbao_version,
            &self.qualification.expected_cluster_id,
            &self.qualification.expected_cluster_name,
        )
    }

    fn resolve_secret(
        &self,
        caller: &WorkloadCallerContext,
        secret_ref: &SecretRef,
        clock: &dyn TrustedClock,
    ) -> Result<SecretMaterial, SecretsError> {
        resolve_via_transport(
            &self.transport,
            &self.qualification.expected_endpoint,
            SecretProviderKind::OpenBao,
            &self.qualification.expected_openbao_version,
            &self.qualification.expected_cluster_id,
            &self.qualification.expected_cluster_name,
            &self.qualification.mounts,
            caller,
            secret_ref,
            clock,
        )
    }

    fn issue_leaf_certificate(
        &self,
        caller: &WorkloadCallerContext,
        policy: &PkiIssuancePolicy,
        request: &PkiCsrRequest,
        verifier: &dyn SignatureVerifier,
        clock: &dyn TrustedClock,
    ) -> Result<IssuedLeafCertificate, SecretsError> {
        issue_leaf_via_transport(
            &self.transport,
            &self.qualification.expected_endpoint,
            SecretProviderKind::OpenBao,
            &self.qualification.expected_openbao_version,
            &self.qualification.expected_cluster_id,
            &self.qualification.expected_cluster_name,
            &self.qualification.mounts,
            caller,
            policy,
            request,
            verifier,
            clock,
        )
    }
}

/// Separate qualification record for Vault-compatible providers.
///
/// Compatibility with OpenBao is never assumed; cryptographic server authentication relies on
/// TLS 1.3 + [`PinnedTransportEndpoint`] verification on the underlying [`OpenBaoTransport`],
/// while `/v1/sys/health` serves as an advisory operational check and each capability must be
/// explicitly qualified against the target server. Storage encryption runs exclusively via
/// [`crate::storage::StorageKekRing`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultCompatQualification {
    /// Expected TLS 1.3 pinned endpoint URI and server SPKI SHA-256 digest.
    pub expected_endpoint: PinnedTransportEndpoint,
    /// Expected Vault-compatible server version string.
    pub expected_vendor_version: String,
    /// Expected cluster ID reported by `/v1/sys/health`.
    pub expected_cluster_id: String,
    /// Expected cluster name reported by `/v1/sys/health`.
    pub expected_cluster_name: String,
    /// Configured KV v2 and PKI mounts and active trust bundle epoch.
    pub mounts: OpenBaoMountConfig,
    /// Whether KV v2 secret resolution compatibility was independently qualified.
    pub secret_api_qualified: bool,
    /// Whether PKI CSR signing compatibility was independently qualified.
    pub pki_api_qualified: bool,
}

impl VaultCompatQualification {
    /// Validate baseline Vault-compat qualification metadata.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::ProviderNotQualified`] if the pinned TLS 1.3 endpoint, version,
    /// cluster identity, or secret API qualification is missing or invalid.
    pub fn validate(&self) -> Result<(), SecretsError> {
        self.expected_endpoint.validate()?;
        if self.expected_vendor_version.is_empty()
            || self.expected_cluster_id.is_empty()
            || self.expected_cluster_name.is_empty()
        {
            return Err(SecretsError::ProviderNotQualified(
                "Vault-compat qualification requires non-empty version, cluster_id, and cluster_name",
            ));
        }
        if !self.secret_api_qualified {
            return Err(SecretsError::ProviderNotQualified(
                "Vault-compat secret API has not been separately qualified",
            ));
        }
        Ok(())
    }
}

/// Separately qualified Vault-compatible custody adapter.
pub struct VaultCompatProvider<T> {
    transport: T,
    qualification: VaultCompatQualification,
}

impl<T: OpenBaoTransport> VaultCompatProvider<T> {
    /// Construct a separately qualified Vault-compatible adapter.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::ProviderNotQualified`] if baseline qualification fails or
    /// `transport` does not match `qualification.expected_endpoint`.
    pub fn new(
        transport: T,
        qualification: VaultCompatQualification,
    ) -> Result<Self, SecretsError> {
        qualification.validate()?;
        verify_pinned_transport(&transport, &qualification.expected_endpoint)?;
        Ok(Self {
            transport,
            qualification,
        })
    }

    /// Separate qualification record for this Vault-compatible adapter.
    #[must_use]
    pub const fn qualification(&self) -> &VaultCompatQualification {
        &self.qualification
    }
}

impl<T: OpenBaoTransport> SecretsProvider for VaultCompatProvider<T> {
    fn provider_kind(&self) -> SecretProviderKind {
        SecretProviderKind::VaultCompat
    }

    fn health(&self) -> Result<CustodyHealthReport, SecretsError> {
        fetch_transport_health(
            &self.transport,
            &self.qualification.expected_endpoint,
            SecretProviderKind::VaultCompat,
            &self.qualification.expected_vendor_version,
            &self.qualification.expected_cluster_id,
            &self.qualification.expected_cluster_name,
        )
    }

    fn resolve_secret(
        &self,
        caller: &WorkloadCallerContext,
        secret_ref: &SecretRef,
        clock: &dyn TrustedClock,
    ) -> Result<SecretMaterial, SecretsError> {
        resolve_via_transport(
            &self.transport,
            &self.qualification.expected_endpoint,
            SecretProviderKind::VaultCompat,
            &self.qualification.expected_vendor_version,
            &self.qualification.expected_cluster_id,
            &self.qualification.expected_cluster_name,
            &self.qualification.mounts,
            caller,
            secret_ref,
            clock,
        )
    }

    fn issue_leaf_certificate(
        &self,
        caller: &WorkloadCallerContext,
        policy: &PkiIssuancePolicy,
        request: &PkiCsrRequest,
        verifier: &dyn SignatureVerifier,
        clock: &dyn TrustedClock,
    ) -> Result<IssuedLeafCertificate, SecretsError> {
        if !self.qualification.pki_api_qualified {
            return Err(SecretsError::ProviderNotQualified(
                "Vault-compat PKI CSR issuance has not been separately qualified",
            ));
        }
        issue_leaf_via_transport(
            &self.transport,
            &self.qualification.expected_endpoint,
            SecretProviderKind::VaultCompat,
            &self.qualification.expected_vendor_version,
            &self.qualification.expected_cluster_id,
            &self.qualification.expected_cluster_name,
            &self.qualification.mounts,
            caller,
            policy,
            request,
            verifier,
            clock,
        )
    }
}

/// Strictly offline preprovisioned custody adapter for self-mode and air-gapped workflows.
///
/// Never performs network calls, rejects references targeting online providers, and refuses online
/// PKI issuance with [`SecretsError::OfflineCallForbidden`].
pub struct OfflineLocalProvider {
    seal_cluster_id: String,
    health_state: CustodyHealthState,
    secrets: BTreeMap<SecretRef, SecretMaterial>,
}

impl OfflineLocalProvider {
    /// Construct an offline custody provider with preprovisioned local secrets.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::InvalidSecretRef`] if `seal_cluster_id` is empty.
    pub fn new(
        seal_cluster_id: impl Into<String>,
        health_state: CustodyHealthState,
    ) -> Result<Self, SecretsError> {
        let seal_cluster_id = seal_cluster_id.into();
        if seal_cluster_id.is_empty() {
            return Err(SecretsError::InvalidSecretRef(
                "offline seal_cluster_id must not be empty",
            ));
        }
        Ok(Self {
            seal_cluster_id,
            health_state,
            secrets: BTreeMap::new(),
        })
    }

    /// Preprovision a local offline secret reference.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::OfflineCallForbidden`] if `secret_ref` targets an online provider.
    pub fn insert_preprovisioned(
        &mut self,
        secret_ref: SecretRef,
        material: SecretMaterial,
    ) -> Result<(), SecretsError> {
        if secret_ref.provider() != SecretProviderKind::OfflineLocal {
            return Err(SecretsError::OfflineCallForbidden(
                "offline custody accepts only offline-local secret references",
            ));
        }
        self.secrets.insert(secret_ref, material);
        Ok(())
    }

    /// Update the reported offline custody health state.
    pub const fn set_health_state(&mut self, state: CustodyHealthState) {
        self.health_state = state;
    }
}

impl SecretsProvider for OfflineLocalProvider {
    fn provider_kind(&self) -> SecretProviderKind {
        SecretProviderKind::OfflineLocal
    }

    fn health(&self) -> Result<CustodyHealthReport, SecretsError> {
        let mut affected = BTreeSet::new();
        if !self.health_state.allows_new_secret_work() {
            affected.insert(String::from("offline-secret-resolution"));
        }
        CustodyHealthReport::new(
            SecretProviderKind::OfflineLocal,
            self.health_state,
            affected,
            self.seal_cluster_id.clone(),
            "offline local preprovisioned custody",
        )
    }

    fn resolve_secret(
        &self,
        caller: &WorkloadCallerContext,
        secret_ref: &SecretRef,
        clock: &dyn TrustedClock,
    ) -> Result<SecretMaterial, SecretsError> {
        if secret_ref.provider() != SecretProviderKind::OfflineLocal {
            return Err(SecretsError::OfflineCallForbidden(
                "offline custody refuses online provider secret references",
            ));
        }
        caller.enforce_access(secret_ref, clock)?;
        self.health_state.require_operational()?;
        let stored = self.secrets.get(secret_ref).ok_or(SecretsError::NotFound)?;
        let bytes = stored.expose_bytes();
        let copy = SecretVec::try_from_filled(bytes.len(), |dst| {
            dst.copy_from_slice(bytes);
            Ok::<(), SecretsError>(())
        })?;
        SecretMaterial::from_secret_vec(copy)
    }

    fn issue_leaf_certificate(
        &self,
        _caller: &WorkloadCallerContext,
        _policy: &PkiIssuancePolicy,
        _request: &PkiCsrRequest,
        _verifier: &dyn SignatureVerifier,
        _clock: &dyn TrustedClock,
    ) -> Result<IssuedLeafCertificate, SecretsError> {
        Err(SecretsError::OfflineCallForbidden(
            "offline custody cannot perform online PKI leaf issuance",
        ))
    }
}

/// Verify that the metadata reported by `transport.pinned_endpoint()` matches `expected_endpoint`.
///
/// This check enforces configuration consistency against the [`OpenBaoTransport`] trust contract;
/// actual TLS 1.3 handshake and CA/SPKI pin verification are delegated to the concrete transport
/// implementation, which must be independently qualified.
fn verify_pinned_transport<T: OpenBaoTransport>(
    transport: &T,
    expected_endpoint: &PinnedTransportEndpoint,
) -> Result<(), SecretsError> {
    expected_endpoint.validate()?;
    let observed = transport.pinned_endpoint();
    observed.validate()?;
    if !observed.ct_matches(expected_endpoint) {
        return Err(SecretsError::ProviderNotQualified(
            "custody transport TLS 1.3 pinned endpoint does not match qualified endpoint",
        ));
    }
    Ok(())
}

fn fetch_transport_health<T: OpenBaoTransport>(
    transport: &T,
    expected_endpoint: &PinnedTransportEndpoint,
    provider: SecretProviderKind,
    expected_version: &str,
    expected_cluster_id: &str,
    expected_cluster_name: &str,
) -> Result<CustodyHealthReport, SecretsError> {
    verify_pinned_transport(transport, expected_endpoint)?;
    let payload = transport.get_json("/v1/sys/health")?;
    let JsonValue::Object(map) = payload else {
        return Err(SecretsError::TransportFailure(
            "OpenBao /v1/sys/health response must be a JSON object",
        ));
    };

    let Some(JsonValue::Bool(initialized)) = map.get("initialized") else {
        return Err(SecretsError::TransportFailure(
            "OpenBao /v1/sys/health missing boolean field `initialized`",
        ));
    };
    let Some(JsonValue::Bool(sealed)) = map.get("sealed") else {
        return Err(SecretsError::TransportFailure(
            "OpenBao /v1/sys/health missing boolean field `sealed`",
        ));
    };
    let Some(JsonValue::Bool(standby)) = map.get("standby") else {
        return Err(SecretsError::TransportFailure(
            "OpenBao /v1/sys/health missing boolean field `standby`",
        ));
    };
    let Some(JsonValue::String(version)) = map.get("version") else {
        return Err(SecretsError::TransportFailure(
            "OpenBao /v1/sys/health missing string field `version`",
        ));
    };
    let Some(JsonValue::String(cluster_id)) = map.get("cluster_id") else {
        return Err(SecretsError::TransportFailure(
            "OpenBao /v1/sys/health missing string field `cluster_id`",
        ));
    };
    let Some(JsonValue::String(cluster_name)) = map.get("cluster_name") else {
        return Err(SecretsError::TransportFailure(
            "OpenBao /v1/sys/health missing string field `cluster_name`",
        ));
    };

    if version != expected_version {
        return Err(SecretsError::ProviderNotQualified(
            "observed /v1/sys/health server version does not match qualified version",
        ));
    }
    if cluster_id != expected_cluster_id || cluster_name != expected_cluster_name {
        return Err(SecretsError::ProviderNotQualified(
            "observed /v1/sys/health cluster identity does not match expected cluster",
        ));
    }

    let mut affected = BTreeSet::new();
    let (state, detail) = if !initialized {
        affected.insert(String::from("kv-v2"));
        affected.insert(String::from("pki"));
        (
            CustodyHealthState::RecoveryRequired,
            "custody cluster is uninitialized",
        )
    } else if *sealed {
        affected.insert(String::from("kv-v2"));
        affected.insert(String::from("pki"));
        (CustodyHealthState::Sealed, "custody cluster is sealed")
    } else if *standby {
        affected.insert(String::from("kv-v2"));
        affected.insert(String::from("pki"));
        (
            CustodyHealthState::Degraded,
            "custody node is in standby mode",
        )
    } else {
        (
            CustodyHealthState::Unsealed,
            "custody cluster initialized, unsealed, and active",
        )
    };

    CustodyHealthReport::new(provider, state, affected, cluster_id.clone(), detail)
}

#[expect(
    clippy::too_many_arguments,
    reason = "Explicit health, mount, caller, and clock bindings keep transport resolution fail-closed"
)]
fn resolve_via_transport<T: OpenBaoTransport>(
    transport: &T,
    expected_endpoint: &PinnedTransportEndpoint,
    expected_provider: SecretProviderKind,
    expected_version: &str,
    expected_cluster_id: &str,
    expected_cluster_name: &str,
    mounts: &OpenBaoMountConfig,
    caller: &WorkloadCallerContext,
    secret_ref: &SecretRef,
    clock: &dyn TrustedClock,
) -> Result<SecretMaterial, SecretsError> {
    if secret_ref.provider() != expected_provider {
        return Err(SecretsError::InvalidSecretRef(
            "secret reference provider does not match target adapter",
        ));
    }
    // Enforce caller authorization BEFORE any outbound backend health or secret transport call.
    caller.enforce_access(secret_ref, clock)?;

    let health = fetch_transport_health(
        transport,
        expected_endpoint,
        expected_provider,
        expected_version,
        expected_cluster_id,
        expected_cluster_name,
    )?;
    health.state().require_operational()?;

    let mut api_path = format!(
        "/v1/{}/data/tenants/{}/{}/{}",
        mounts.kv_mount(),
        secret_ref.tenant_id(),
        secret_ref.purpose(),
        secret_ref.path()
    );
    if let Some(version) = secret_ref.version() {
        api_path.push_str(&format!("?version={version}"));
    }
    verify_pinned_transport(transport, expected_endpoint)?;
    // Re-enforce caller lease, revocation, and trust-policy generation immediately before
    // fetching secret material in case authorization changed during backend health I/O.
    caller.enforce_access(secret_ref, clock)?;
    let payload = transport.get_secret_payload(&api_path)?;
    // Re-enforce caller authorization immediately before exposing secret material so any
    // expiry, revocation, or trust-policy invalidation during transport I/O drops and scrubs
    // `payload` without returning plaintext.
    caller.enforce_access(secret_ref, clock)?;
    let (authority_raw_now_secs, authority_high_water_now_secs) =
        caller.observe_authoritative_time()?;
    if authority_raw_now_secs < authority_high_water_now_secs {
        return Err(SecretsError::AuthPolicyViolation(
            "verifier authoritative clock regressed below observed high-water mark",
        ));
    }
    let effective_now_secs = authority_high_water_now_secs.max(clock.now_secs());
    extract_kv_v2_secret_from_bytes(payload.as_bytes(), secret_ref.version(), effective_now_secs)
}

#[expect(
    clippy::too_many_arguments,
    reason = "Explicit health, mount, caller, policy, verifier, and clock bindings keep PKI signing fail-closed"
)]
fn issue_leaf_via_transport<T: OpenBaoTransport>(
    transport: &T,
    expected_endpoint: &PinnedTransportEndpoint,
    expected_provider: SecretProviderKind,
    expected_version: &str,
    expected_cluster_id: &str,
    expected_cluster_name: &str,
    mounts: &OpenBaoMountConfig,
    caller: &WorkloadCallerContext,
    policy: &PkiIssuancePolicy,
    request: &PkiCsrRequest,
    verifier: &dyn SignatureVerifier,
    clock: &dyn TrustedClock,
) -> Result<IssuedLeafCertificate, SecretsError> {
    // 1. Enforce caller lease, tenant, purpose, and path authorization BEFORE CSR cryptographic
    // verification and BEFORE any outbound backend health or signing call.
    let pki_ref = SecretRef::new(
        expected_provider,
        request.tenant_id.clone(),
        SecretPurpose::TransportPki,
        "pki/leaf-sign",
        None,
    )?;
    caller.enforce_access(&pki_ref, clock)?;

    // 2. Enforce structural SPIFFE identity authorization BEFORE expensive proof-of-possession
    // verification and BEFORE backend health queries.
    let requested_spiffe_id = extract_csr_spiffe_id_structural(&request.csr_der_bytes)?;
    caller.enforce_svid_issuance(&request.tenant_id, &requested_spiffe_id, clock)?;

    // 3. Perform full CSR policy and cryptographic proof-of-possession validation.
    let validated_csr = policy.validate_csr(request, verifier)?;

    // 4. Verify backend health and cluster qualification only for authorized, valid CSRs.
    let health = fetch_transport_health(
        transport,
        expected_endpoint,
        expected_provider,
        expected_version,
        expected_cluster_id,
        expected_cluster_name,
    )?;
    health.state().require_operational()?;

    let mut body = BTreeMap::new();
    body.insert(
        String::from("csr"),
        JsonValue::String(String::from(validated_csr.csr_pem())),
    );
    body.insert(
        String::from("ttl"),
        JsonValue::String(format!("{}s", request.requested_ttl_secs)),
    );
    body.insert(
        String::from("uri_sans"),
        JsonValue::String(validated_csr.spiffe_id().to_string()),
    );
    body.insert(String::from("exclude_cn_from_sans"), JsonValue::Bool(true));

    let api_path = format!("/v1/{}/sign/{}", mounts.pki_mount(), mounts.pki_role());
    verify_pinned_transport(transport, expected_endpoint)?;
    // Re-enforce caller authorization and SPIFFE identity scope immediately before dispatching
    // the signing request in case lease state, revocation, or trust-policy generation changed
    // during CSR validation or backend health I/O.
    caller.enforce_access(&pki_ref, clock)?;
    caller.enforce_svid_issuance(&request.tenant_id, validated_csr.spiffe_id(), clock)?;
    let (auth_sent_raw_secs, auth_sent_high_water_secs) = caller.observe_authoritative_time()?;
    if auth_sent_raw_secs < auth_sent_high_water_secs {
        return Err(SecretsError::AuthPolicyViolation(
            "verifier authoritative clock regressed below observed high-water mark",
        ));
    }
    let caller_sent_at_secs = clock.now_secs();
    let response = transport.post_json(&api_path, &JsonValue::Object(body))?;
    let (auth_recv_raw_secs, auth_recv_high_water_secs) = caller.observe_authoritative_time()?;
    if auth_recv_raw_secs < auth_recv_high_water_secs {
        return Err(SecretsError::AuthPolicyViolation(
            "verifier authoritative clock regressed during PKI issuance",
        ));
    }
    let caller_recv_at_secs = clock.now_secs();
    // Re-enforce caller authorization and SPIFFE identity scope immediately after signing I/O
    // returns so expiry, revocation, or trust-policy invalidation during the backend call fails
    // closed before accepting or returning the issued certificate.
    caller.enforce_access(&pki_ref, clock)?;
    caller.enforce_svid_issuance(&request.tenant_id, validated_csr.spiffe_id(), clock)?;
    let authority_timing = IssuanceTimingWindow::new(auth_sent_raw_secs, auth_recv_raw_secs)?;
    let caller_timing = IssuanceTimingWindow::new(caller_sent_at_secs, caller_recv_at_secs)?;

    let JsonValue::Object(root) = response else {
        return Err(SecretsError::TransportFailure(
            "OpenBao PKI sign response must be a JSON object",
        ));
    };
    let Some(JsonValue::Object(data)) = root.get("data") else {
        return Err(SecretsError::TransportFailure(
            "OpenBao PKI sign response missing object field `data`",
        ));
    };
    let Some(JsonValue::String(cert_pem)) = data.get("certificate") else {
        return Err(SecretsError::TransportFailure(
            "OpenBao PKI sign response missing string field `data.certificate`",
        ));
    };
    let Some(JsonValue::String(issuing_ca_pem)) = data.get("issuing_ca") else {
        return Err(SecretsError::TransportFailure(
            "OpenBao PKI sign response missing string field `data.issuing_ca`",
        ));
    };
    let _ = decode_pem(issuing_ca_pem, "CERTIFICATE").map_err(|_| {
        SecretsError::TransportFailure("OpenBao PKI sign response `data.issuing_ca` is malformed")
    })?;
    let ca_chain_pem = match data.get("ca_chain") {
        None => vec![issuing_ca_pem.clone()],
        Some(JsonValue::Array(items)) => {
            if items.is_empty() {
                return Err(SecretsError::TransportFailure(
                    "OpenBao PKI sign response `data.ca_chain` must not be empty",
                ));
            }
            if items.len() > crate::pki::MAX_CA_CHAIN_LEN {
                return Err(SecretsError::PkiConstraintViolation(
                    "OpenBao PKI sign response `data.ca_chain` exceeds maximum chain length",
                ));
            }
            let mut chain = Vec::with_capacity(items.len());
            for item in items {
                let JsonValue::String(pem) = item else {
                    return Err(SecretsError::TransportFailure(
                        "OpenBao PKI sign response `data.ca_chain` entries must be PEM strings",
                    ));
                };
                let _ = decode_pem(pem, "CERTIFICATE").map_err(|_| {
                    SecretsError::TransportFailure(
                        "OpenBao PKI sign response `data.ca_chain` entry is malformed",
                    )
                })?;
                chain.push(pem.clone());
            }
            chain
        }
        Some(_) => {
            return Err(SecretsError::TransportFailure(
                "OpenBao PKI sign response `data.ca_chain` must be a JSON array",
            ));
        }
    };
    let Some(JsonValue::String(serial)) = data.get("serial_number") else {
        return Err(SecretsError::TransportFailure(
            "OpenBao PKI sign response missing string field `data.serial_number`",
        ));
    };
    let Some(JsonValue::Int(exp_raw)) = data.get("expiration") else {
        return Err(SecretsError::TransportFailure(
            "OpenBao PKI sign response missing integer field `data.expiration`",
        ));
    };
    let reported_expiration = u64::try_from(*exp_raw).map_err(|_| {
        SecretsError::TransportFailure("OpenBao PKI sign response `data.expiration` must be >= 0")
    })?;

    let issued = policy.verify_issued_leaf_certificate_with_validated_csr(
        request,
        &validated_csr,
        cert_pem,
        issuing_ca_pem,
        ca_chain_pem.clone(),
        mounts.pinned_ca_anchor(),
        serial,
        Some(reported_expiration),
        mounts.trust_bundle_epoch(),
        verifier,
        authority_timing,
    )?;
    if caller_timing != authority_timing {
        let _ = policy.verify_issued_leaf_certificate_with_validated_csr(
            request,
            &validated_csr,
            cert_pem,
            issuing_ca_pem,
            ca_chain_pem,
            mounts.pinned_ca_anchor(),
            serial,
            Some(reported_expiration),
            mounts.trust_bundle_epoch(),
            verifier,
            caller_timing,
        )?;
    }
    Ok(issued)
}

#[cfg(test)]
mod unit_tests {
    use std::io;

    use super::*;

    struct CountingReader {
        total_len: usize,
        read_bytes: usize,
        empty_buf_reads: usize,
        fail_after: Option<usize>,
        interrupt_once: bool,
        max_chunk: usize,
    }

    impl io::Read for CountingReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if buf.is_empty() {
                self.empty_buf_reads += 1;
            }
            if self.interrupt_once && self.read_bytes > 0 {
                self.interrupt_once = false;
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "simulated EINTR",
                ));
            }
            if let Some(limit) = self.fail_after
                && self.read_bytes >= limit
            {
                self.fail_after = None;
                self.total_len = self.read_bytes;
                return Err(io::Error::other("simulated transport stream error"));
            }
            let remaining = self.total_len.saturating_sub(self.read_bytes);
            if remaining == 0 {
                return Ok(0);
            }
            let to_write = remaining.min(buf.len()).min(self.max_chunk);
            let capped = self.fail_after.map_or(to_write, |limit| {
                to_write.min(limit.saturating_sub(self.read_bytes))
            });
            buf[..capped].fill(0x5A);
            self.read_bytes += capped;
            Ok(capped)
        }
    }

    #[test]
    fn secret_transport_payload_bounds_and_bounded_reader_enforced()
    -> Result<(), Box<dyn std::error::Error>> {
        assert_eq!(MAX_SECRET_TRANSPORT_PAYLOAD_BYTES, 4_194_304);

        assert!(matches!(
            SecretTransportPayload::new(Vec::new()),
            Err(SecretsError::TransportFailure(_))
        ));
        assert!(matches!(
            SecretTransportPayload::new(vec![0xA5; MAX_SECRET_TRANSPORT_PAYLOAD_BYTES + 1]),
            Err(SecretsError::TransportFailure(_))
        ));
        let exact = SecretTransportPayload::new(vec![0x42; MAX_SECRET_TRANSPORT_PAYLOAD_BYTES])?;
        assert_eq!(exact.as_bytes().len(), MAX_SECRET_TRANSPORT_PAYLOAD_BYTES);

        // Empty reader rejected.
        assert!(matches!(
            SecretTransportPayload::from_bounded_reader(io::Cursor::new(Vec::<u8>::new())),
            Err(SecretsError::TransportFailure(_))
        ));

        // Small response never retains a 4 MiB backing buffer and scrubs its staging chunk on drop.
        munio_custody::secret::reset_scrub_observer();
        let small_payload = SecretTransportPayload::from_bounded_reader(io::Cursor::new(
            b"{\"data\":{\"data\":{\"value\":\"tiny-secret\"}}}".as_slice(),
        ))?;
        let (staging_scrub_calls, staging_scrub_bytes) =
            munio_custody::secret::scrub_observer_stats();
        assert!(staging_scrub_calls >= 1);
        assert!(staging_scrub_bytes >= TRANSPORT_READ_CHUNK_BYTES);
        assert_eq!(small_payload.as_bytes().len(), 41);
        assert_eq!(small_payload.backing_capacity(), 41);
        munio_custody::secret::reset_scrub_observer();
        drop(small_payload);
        assert_eq!(munio_custody::secret::scrub_observer_stats(), (1, 41));

        // Short reads fill a single staging chunk in place rather than allocating one chunk per read.
        munio_custody::secret::reset_scrub_observer();
        let mut short_reader = CountingReader {
            total_len: 20,
            read_bytes: 0,
            empty_buf_reads: 0,
            fail_after: None,
            interrupt_once: false,
            max_chunk: 2,
        };
        let short_payload = SecretTransportPayload::from_bounded_reader(&mut short_reader)?;
        assert_eq!(short_payload.as_bytes().len(), 20);
        assert_eq!(
            munio_custody::secret::scrub_observer_stats(),
            (1, TRANSPORT_READ_CHUNK_BYTES)
        );
        drop(short_payload);

        // Exact-limit multi-chunk reader with an EINTR retry uses bounded scrubbed staging chunks,
        // compacts into an exact-sized SecretVec without reallocating, and preserves all payload bytes.
        let mut exact_reader = CountingReader {
            total_len: MAX_SECRET_TRANSPORT_PAYLOAD_BYTES,
            read_bytes: 0,
            empty_buf_reads: 0,
            fail_after: None,
            interrupt_once: true,
            max_chunk: 1_500,
        };
        let exact_stream = SecretTransportPayload::from_bounded_reader(&mut exact_reader)?;
        assert_eq!(
            exact_stream.as_bytes().len(),
            MAX_SECRET_TRANSPORT_PAYLOAD_BYTES
        );
        assert_eq!(
            exact_stream.backing_capacity(),
            MAX_SECRET_TRANSPORT_PAYLOAD_BYTES
        );
        assert!(exact_stream.as_bytes().iter().all(|&b| b == 0x5A));
        assert_eq!(exact_reader.read_bytes, MAX_SECRET_TRANSPORT_PAYLOAD_BYTES);
        assert_eq!(exact_reader.empty_buf_reads, 0);
        assert!(!exact_reader.interrupt_once);

        // Oversized reader stops reading at MAX + 1 without buffering the rest of the stream
        // or issuing an extra zero-length read after the overshoot byte is captured.
        let mut oversized_reader = CountingReader {
            total_len: MAX_SECRET_TRANSPORT_PAYLOAD_BYTES + 1024 * 1024,
            read_bytes: 0,
            empty_buf_reads: 0,
            fail_after: None,
            interrupt_once: false,
            max_chunk: usize::MAX,
        };
        assert!(matches!(
            SecretTransportPayload::from_bounded_reader(&mut oversized_reader),
            Err(SecretsError::TransportFailure(_))
        ));
        assert_eq!(
            oversized_reader.read_bytes,
            MAX_SECRET_TRANSPORT_PAYLOAD_BYTES + 1
        );
        assert_eq!(oversized_reader.empty_buf_reads, 0);

        // I/O failure after partial read fails closed and scrubs partial bytes on drop.
        let mut failing_reader = CountingReader {
            total_len: 1024,
            read_bytes: 0,
            empty_buf_reads: 0,
            fail_after: Some(64),
            interrupt_once: false,
            max_chunk: usize::MAX,
        };
        assert!(matches!(
            SecretTransportPayload::from_bounded_reader(&mut failing_reader),
            Err(SecretsError::TransportFailure(_))
        ));
        assert_eq!(failing_reader.read_bytes, 64);

        // Misbehaving reader reporting more bytes written than the destination slice is rejected.
        struct LyingReader;
        impl io::Read for LyingReader {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                Ok(buf.len().saturating_add(1))
            }
        }
        assert!(matches!(
            SecretTransportPayload::from_bounded_reader(LyingReader),
            Err(SecretsError::TransportFailure(_))
        ));

        Ok(())
    }
}
