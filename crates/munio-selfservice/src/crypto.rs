//! Tenant-scoped cryptographic verification context and purpose-separated signer roster for
//! `munio-selfservice`.
//!
//! Every security-sensitive provenance boundary in `munio-selfservice` — independent tenant
//! approver attestations, authenticated IPC dispatch permits, offline catalog cache snapshots,
//! and execution/post-restart completion evidence — verifies a composite co-signature envelope
//! via [`verify_cosignature_envelope_with_policy`] against an explicit tenant signer roster
//! segmented by [`SelfServiceSignerPurpose`].

use munio_contracts::ids::{PrincipalId, TenantId};
use munio_crypto::registry::{
    AssuranceLabel, CryptoProfile, GovernanceTrustRootBinding, PolicyDecision, SignatureDomain,
    SignatureSuite, VerifiedProfileException, VerifiedProfileSelection,
};
use munio_crypto::roles::SignatureVerifier;
use munio_crypto::verify::{
    CoSignatureEnvelope, TrustedComponentKey, VerifyError, verify_cosignature_envelope_with_policy,
};

use crate::error::SelfServiceError;
use crate::model::is_valid_selfservice_id;

/// Purpose separation tag partitioning authorized signers across distinct self-service record
/// boundaries so a key provisioned for one record type cannot verify another.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum SelfServiceSignerPurpose {
    /// Independent tenant approver signing portal request approval and denial attestations.
    IndependentTenantApprover,
    /// Control-plane authority signing IPC execution dispatch permits.
    ExecutionDispatchAuthority,
    /// Control-plane publisher signing session-bound offline catalog cache snapshots.
    ///
    /// Keys enrolled for this purpose MUST remain in the control plane and must never be deployed
    /// to endpoints.
    CatalogCachePublisher,
    /// Control-plane checkpoint authority signing tenant-scoped anti-rollback cache floor
    /// checkpoints.
    ///
    /// Separated from [`Self::CatalogCachePublisher`] so checkpoint-signing authority cannot sign
    /// offline catalog snapshots and catalog publishers cannot sign floor checkpoints. Keys
    /// enrolled for this purpose MUST remain in the control plane; endpoints submit observed
    /// floors to the trusted control-plane service rather than self-signing tenant checkpoints.
    CacheCheckpointAuthority,
    /// Endpoint/agent reporter signing post-install and post-restart completion evidence.
    ExecutionCompletionReporter,
}

impl SelfServiceSignerPurpose {
    /// Canonical lowercase wire representation for this signer purpose.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::IndependentTenantApprover => "independent-tenant-approver",
            Self::ExecutionDispatchAuthority => "execution-dispatch-authority",
            Self::CatalogCachePublisher => "catalog-cache-publisher",
            Self::CacheCheckpointAuthority => "cache-checkpoint-authority",
            SelfServiceSignerPurpose::ExecutionCompletionReporter => {
                "execution-completion-reporter"
            }
        }
    }

    /// Expected [`SignatureDomain`] enforced when verifying records for this purpose.
    #[must_use]
    pub const fn signature_domain(self) -> SignatureDomain {
        match self {
            Self::IndependentTenantApprover => SignatureDomain::TenantAuthorization,
            Self::ExecutionDispatchAuthority => SignatureDomain::HostIpcAuthorization,
            Self::CatalogCachePublisher | Self::CacheCheckpointAuthority => {
                SignatureDomain::Delivery
            }
            Self::ExecutionCompletionReporter => SignatureDomain::Evidence,
        }
    }
}

/// Adapter-implemented transport authentication boundary used to mint an
/// [`AuthenticatedCaller`] token.
///
/// Because `munio-selfservice` is a `#![no_std]` domain crate without direct socket, TLS, or OS
/// peer-credential access, trusted service and IPC adapters implement this trait to verify a
/// transport-level authentication proof (such as an mTLS/SPIFFE workload certificate, signed
/// session credential, or kernel peer credential) and extract the verified [`PrincipalId`].
///
/// # Trust assumption and composition posture
///
/// `munio-selfservice` intentionally omits a direct public constructor for [`AuthenticatedCaller`]
/// so call sites pass through an explicit [`TransportAuthenticator::authenticate`] boundary that
/// fails closed on verification failure. However, Rust visibility rules alone cannot prevent a
/// permissive or untrusted in-process [`TransportAuthenticator`] implementation from asserting an
/// arbitrary [`PrincipalId`]. Production compositions MUST restrict [`TransportAuthenticator`]
/// implementations exclusively to audited transport/IPC adapters (never generic passthrough shims)
/// and enforce roster membership via [`AuthorizedSelfServiceSigner`].
pub trait TransportAuthenticator {
    /// Adapter-specific authentication proof carrying the claimed peer identity.
    type Proof: ?Sized;

    /// Verify `proof` at the transport boundary and return the authenticated [`PrincipalId`].
    ///
    /// # Errors
    ///
    /// Implementations must fail closed and return an error (typically
    /// [`SelfServiceError::UnauthorizedSigner`]) whenever `proof` is missing, malformed, expired,
    /// revoked, or fails cryptographic verification.
    fn authenticate<'a>(&self, proof: &'a Self::Proof)
    -> Result<&'a PrincipalId, SelfServiceError>;
}

/// Opaque boundary marker carrying the [`PrincipalId`] asserted by a trusted adapter-implemented
/// [`TransportAuthenticator`] (for example, verified mTLS/SPIFFE workload identity or signed
/// session credential) before entering this `#![no_std]` domain crate.
///
/// Constructing [`AuthenticatedCaller`] via [`Self::authenticate`] delegates transport proof
/// verification to the supplied [`TransportAuthenticator`] adapter and propagates any
/// authentication failure without minting a token. `munio-selfservice` trusts the supplied
/// [`TransportAuthenticator`] adapter for peer identity assertion and then enforces tenant/device
/// roster authorization against [`AuthorizedSelfServiceSigner`] — it does not independently verify
/// transport credentials or defend against untrusted in-process [`TransportAuthenticator`]
/// implementations.
///
/// The private field prevents callers from assembling an [`AuthenticatedCaller`] via struct
/// literal syntax; opacity is verified by diagnostic-checked compile-fail tests in
/// `tests/privacy_compile_fail.rs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthenticatedCaller<'a> {
    principal: &'a PrincipalId,
}

impl<'a> AuthenticatedCaller<'a> {
    /// Authenticate `proof` using the trusted `authenticator` adapter and mint an
    /// [`AuthenticatedCaller`] boundary marker carrying the asserted [`PrincipalId`].
    ///
    /// # Errors
    ///
    /// Propagates any error returned by [`TransportAuthenticator::authenticate`] without minting
    /// a token.
    pub fn authenticate<A: TransportAuthenticator + ?Sized>(
        authenticator: &A,
        proof: &'a A::Proof,
    ) -> Result<Self, SelfServiceError> {
        let principal = authenticator.authenticate(proof)?;
        Ok(Self { principal })
    }

    /// Return the authenticated principal identifier.
    #[must_use]
    pub const fn principal(self) -> &'a PrincipalId {
        self.principal
    }
}

/// Adapter-implemented trusted wall-clock boundary used to mint a [`TrustedNow`] sample for
/// repository pruning and tombstone expiry reclamation.
///
/// Because `munio-selfservice` is a `#![no_std]` domain crate without direct OS clock access,
/// trusted control-plane adapters implement this trait to supply verified UTC wall-clock
/// timestamps rather than exposing raw caller-controlled clock arguments. Production compositions
/// MUST restrict [`TrustedTimeSource`] implementations exclusively to audited host/service clock
/// adapters backed by authenticated monotonic time sources.
pub trait TrustedTimeSource {
    /// Return the current trusted UTC timestamp in seconds.
    ///
    /// # Errors
    ///
    /// Implementations must fail closed if the clock source is unavailable, uninitialized, or
    /// untrusted.
    fn now_secs(&self) -> Result<i64, SelfServiceError>;
}

/// Opaque trusted wall-clock sample minted through a [`TrustedTimeSource`] adapter.
///
/// Separates trusted current time from caller-controlled pruning cutoffs so callers cannot pass
/// far-future timestamps to prematurely reclaim unexpired request-identifier tombstones. The
/// private field prevents struct-literal forgery; opacity is verified by diagnostic-checked
/// compile-fail tests in `tests/privacy_compile_fail.rs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct TrustedNow {
    secs: i64,
}

impl TrustedNow {
    /// Sample the current trusted UTC timestamp from `source`.
    ///
    /// # Errors
    ///
    /// Propagates any error returned by [`TrustedTimeSource::now_secs`], or returns
    /// [`SelfServiceError::InvalidField`] (`trusted_now.secs`) if the sampled timestamp is
    /// negative.
    pub fn sample<T: TrustedTimeSource + ?Sized>(source: &T) -> Result<Self, SelfServiceError> {
        let secs = source.now_secs()?;
        if secs < 0 {
            return Err(SelfServiceError::InvalidField {
                field: "trusted_now.secs",
            });
        }
        Ok(Self { secs })
    }

    /// Return the sampled trusted UTC timestamp in seconds.
    #[must_use]
    pub const fn secs(self) -> i64 {
        self.secs
    }
}

/// Adapter-implemented repository-wide maintenance authentication boundary used to mint an
/// [`AuthenticatedMaintenanceCaller`] token for cross-tenant expired tombstone reclamation.
///
/// Intentionally distinct from [`TransportAuthenticator`] so a tenant-scoped
/// [`AuthenticatedCaller`] cannot be passed where repository-wide maintenance authority is
/// required. Production compositions MUST restrict [`RepositoryMaintenanceAuthenticator`]
/// implementations exclusively to audited control-plane maintenance service identities.
pub trait RepositoryMaintenanceAuthenticator {
    /// Adapter-specific maintenance authentication proof carrying the verified service identity.
    type Proof: ?Sized;

    /// Verify `proof` at the control-plane maintenance boundary and return the authenticated
    /// repository maintenance [`PrincipalId`].
    ///
    /// # Errors
    ///
    /// Implementations must fail closed and return [`SelfServiceError::UnauthorizedSigner`]
    /// whenever `proof` does not establish repository-wide maintenance authority.
    fn authenticate_maintenance<'a>(
        &self,
        proof: &'a Self::Proof,
    ) -> Result<&'a PrincipalId, SelfServiceError>;
}

/// Opaque boundary marker carrying a repository-wide maintenance [`PrincipalId`] minted by an
/// audited [`RepositoryMaintenanceAuthenticator`].
///
/// Grants authority exclusively to reclaim already-expired request-identifier tombstones across
/// tenants (never to read or mutate active requests and never to remove unexpired tombstones). The
/// private field prevents struct-literal forgery; opacity is verified by diagnostic-checked
/// compile-fail tests in `tests/privacy_compile_fail.rs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthenticatedMaintenanceCaller<'a> {
    principal: &'a PrincipalId,
}

impl<'a> AuthenticatedMaintenanceCaller<'a> {
    /// Authenticate `proof` using the trusted `authenticator` adapter and mint an
    /// [`AuthenticatedMaintenanceCaller`] boundary marker.
    ///
    /// # Errors
    ///
    /// Propagates any error returned by
    /// [`RepositoryMaintenanceAuthenticator::authenticate_maintenance`] without minting a token.
    pub fn authenticate<A: RepositoryMaintenanceAuthenticator + ?Sized>(
        authenticator: &A,
        proof: &'a A::Proof,
    ) -> Result<Self, SelfServiceError> {
        let principal = authenticator.authenticate_maintenance(proof)?;
        Ok(Self { principal })
    }

    /// Return the authenticated repository maintenance principal identifier.
    #[must_use]
    pub const fn principal(self) -> &'a PrincipalId {
        self.principal
    }
}

/// Authorized cryptographic signer entry binding a `(TenantId, PrincipalId, SelfServiceSignerPurpose)`
/// triple (and, for endpoint completion reporters, an exact managed `device_id`) to its pinned
/// composite component public keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthorizedSelfServiceSigner<'a> {
    /// Owning tenant identifier within which `principal_id` is authorized.
    pub tenant_id: &'a TenantId,
    /// Principal authorized to sign records for `tenant_id`.
    pub principal_id: &'a PrincipalId,
    /// Exact self-service record purpose for which `principal_id` is authorized.
    pub purpose: SelfServiceSignerPurpose,
    /// Bound managed device identifier.
    ///
    /// Must be `Some(device_id)` when `purpose` is
    /// [`SelfServiceSignerPurpose::ExecutionCompletionReporter`], and must be `None` for all
    /// tenant-wide control-plane and approver purposes.
    pub device_id: Option<&'a str>,
    /// Ordered trusted component keys belonging exclusively to this signer binding.
    pub trusted_keys: &'a [TrustedComponentKey],
}

/// Cryptographic policy context used to verify signed self-service approvals, dispatch permits,
/// offline catalog cache snapshots, and completion evidence.
pub struct SelfServiceCryptoContext<'a> {
    /// Active cryptographic profile enforced for verification.
    pub profile: CryptoProfile,
    /// Expected composite signature suite.
    pub expected_suite: SignatureSuite,
    /// Active cryptographic profile epoch.
    pub profile_epoch: u64,
    /// Optional signed profile-selection governance witness.
    pub selection: Option<&'a VerifiedProfileSelection>,
    /// Optional signed reduced-suite profile-exception governance witness.
    pub exception: Option<&'a VerifiedProfileException>,
    /// Optional expected governance trust-root binding.
    pub expected_trust_root: Option<&'a GovernanceTrustRootBinding>,
    /// Optional observed assurance label.
    pub observed_assurance_label: Option<AssuranceLabel>,
    /// Cryptographic component signature verifier.
    pub verifier: &'a dyn SignatureVerifier,
}

impl core::fmt::Debug for SelfServiceCryptoContext<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SelfServiceCryptoContext")
            .field("profile", &self.profile)
            .field("expected_suite", &self.expected_suite)
            .field("profile_epoch", &self.profile_epoch)
            .finish_non_exhaustive()
    }
}

fn lookup_authorized_signer_scoped<'a>(
    expected_tenant: &TenantId,
    signer_id: &PrincipalId,
    expected_purpose: SelfServiceSignerPurpose,
    expected_device_id: Option<&str>,
    authorized_signers: &'a [AuthorizedSelfServiceSigner<'a>],
) -> Result<&'a [TrustedComponentKey], SelfServiceError> {
    let mut found: Option<&'a [TrustedComponentKey]> = None;
    for entry in authorized_signers {
        if entry.tenant_id == expected_tenant
            && entry.principal_id == signer_id
            && entry.purpose == expected_purpose
        {
            if entry.device_id != expected_device_id
                || found.is_some()
                || entry.trusted_keys.is_empty()
            {
                return Err(SelfServiceError::UnauthorizedSigner);
            }
            found = Some(entry.trusted_keys);
        }
    }
    found.ok_or(SelfServiceError::UnauthorizedSigner)
}

/// Look up the unique non-empty trusted component key slice for a tenant-wide
/// `(expected_tenant, signer_id, expected_purpose)` binding inside `authorized_signers`.
///
/// Fails closed with [`SelfServiceError::UnauthorizedSigner`] if `expected_purpose` is
/// [`SelfServiceSignerPurpose::ExecutionCompletionReporter`] (which requires device-scoped lookup
/// via [`lookup_authorized_device_signer`]), if the triple is absent or duplicated, if the roster
/// entry carries a device scope, or if its key slice is empty.
///
/// # Errors
///
/// Returns [`SelfServiceError::UnauthorizedSigner`] when authorization cannot be uniquely proven.
pub fn lookup_authorized_signer<'a>(
    expected_tenant: &TenantId,
    signer_id: &PrincipalId,
    expected_purpose: SelfServiceSignerPurpose,
    authorized_signers: &'a [AuthorizedSelfServiceSigner<'a>],
) -> Result<&'a [TrustedComponentKey], SelfServiceError> {
    if expected_purpose == SelfServiceSignerPurpose::ExecutionCompletionReporter {
        return Err(SelfServiceError::UnauthorizedSigner);
    }
    lookup_authorized_signer_scoped(
        expected_tenant,
        signer_id,
        expected_purpose,
        None,
        authorized_signers,
    )
}

/// Look up the unique non-empty trusted component key slice for a device-scoped
/// [`SelfServiceSignerPurpose::ExecutionCompletionReporter`] bound to
/// `(expected_tenant, signer_id, expected_device_id)`.
///
/// Fails closed with [`SelfServiceError::InvalidField`] (`signer.device_id`) if
/// `expected_device_id` is invalid, or [`SelfServiceError::UnauthorizedSigner`] if the reporter is
/// absent or duplicated, bound to a different device or lacking a device binding, or configured
/// with an empty key slice.
///
/// # Errors
///
/// Returns [`SelfServiceError::InvalidField`] when `expected_device_id` fails identifier
/// validation, or [`SelfServiceError::UnauthorizedSigner`] when device-scoped reporter
/// authorization cannot be uniquely proven.
pub fn lookup_authorized_device_signer<'a>(
    expected_tenant: &TenantId,
    signer_id: &PrincipalId,
    expected_device_id: &str,
    authorized_signers: &'a [AuthorizedSelfServiceSigner<'a>],
) -> Result<&'a [TrustedComponentKey], SelfServiceError> {
    if !is_valid_selfservice_id(expected_device_id) {
        return Err(SelfServiceError::InvalidField {
            field: "signer.device_id",
        });
    }
    lookup_authorized_signer_scoped(
        expected_tenant,
        signer_id,
        SelfServiceSignerPurpose::ExecutionCompletionReporter,
        Some(expected_device_id),
        authorized_signers,
    )
}

/// Return `true` iff `principal_id` is uniquely enrolled as an independent tenant approver for
/// `tenant_id` with a non-empty trusted key slice.
#[must_use]
pub fn is_authorized_tenant_approver(
    tenant_id: &TenantId,
    principal_id: &PrincipalId,
    authorized_signers: &[AuthorizedSelfServiceSigner<'_>],
) -> bool {
    lookup_authorized_signer(
        tenant_id,
        principal_id,
        SelfServiceSignerPurpose::IndependentTenantApprover,
        authorized_signers,
    )
    .is_ok()
}

/// Verify `envelope` against the exact canonical payload bytes `expected_subject`, the signer
/// roster for `(tenant_id, signer_id, purpose, expected_device_id)`, and the active cryptographic
/// policy in `crypto`.
#[expect(
    clippy::too_many_arguments,
    reason = "verification requires explicit tenant, signer, purpose, optional device binding, subject, envelope, crypto policy, and roster"
)]
pub(crate) fn verify_selfservice_envelope(
    tenant_id: &TenantId,
    signer_id: &PrincipalId,
    purpose: SelfServiceSignerPurpose,
    expected_device_id: Option<&str>,
    expected_subject: &[u8],
    envelope: &CoSignatureEnvelope,
    crypto: &SelfServiceCryptoContext<'_>,
    authorized_signers: &[AuthorizedSelfServiceSigner<'_>],
) -> Result<PolicyDecision, SelfServiceError> {
    let trusted_keys = match (purpose, expected_device_id) {
        (SelfServiceSignerPurpose::ExecutionCompletionReporter, Some(device_id)) => {
            lookup_authorized_device_signer(tenant_id, signer_id, device_id, authorized_signers)?
        }
        (SelfServiceSignerPurpose::ExecutionCompletionReporter, None) | (_, Some(_)) => {
            return Err(SelfServiceError::UnauthorizedSigner);
        }
        (tenant_purpose, None) => {
            lookup_authorized_signer(tenant_id, signer_id, tenant_purpose, authorized_signers)?
        }
    };
    if envelope.canonical_subject.as_slice() != expected_subject {
        return Err(SelfServiceError::SignatureVerify(VerifyError::Integrity));
    }
    verify_cosignature_envelope_with_policy(
        envelope,
        crypto.profile,
        purpose.signature_domain(),
        crypto.expected_suite,
        crypto.profile_epoch,
        crypto.selection,
        crypto.exception,
        crypto.expected_trust_root,
        crypto.observed_assurance_label,
        trusted_keys,
        crypto.verifier,
    )
    .map_err(SelfServiceError::from)
}

#[cfg(test)]
mod tests {
    use alloc::borrow::ToOwned;
    use alloc::boxed::Box;
    use alloc::vec;
    use alloc::vec::Vec;

    use munio_contracts::digest::{Sha256Digest, Sha512Digest};
    use munio_crypto::registry::{CryptoProfile, SignatureDomain, SignatureSuite};
    use munio_crypto::roles::SignatureVerifier;

    use super::*;

    struct RejectingVerifier;

    impl SignatureVerifier for RejectingVerifier {
        fn verify_component(
            &self,
            _algorithm: &str,
            _public_key: &[u8],
            _message: &[u8],
            _context: Option<&[u8]>,
            _signature: &[u8],
        ) -> bool {
            false
        }
    }

    #[test]
    fn verify_selfservice_envelope_rejects_mismatched_purpose_and_device_scope()
    -> Result<(), Box<dyn std::error::Error>> {
        let tenant = TenantId::parse("01960000-0000-7000-8000-000000000001")?;
        let reporter = PrincipalId::parse("agent:host-1")?;
        let approver = PrincipalId::parse("user:approver-1")?;
        let keys = [TrustedComponentKey {
            algorithm: "ed25519".to_owned(),
            key_id: "kid-1".to_owned(),
            public_key: vec![1u8; 32],
        }];
        let roster = [
            AuthorizedSelfServiceSigner {
                tenant_id: &tenant,
                principal_id: &reporter,
                purpose: SelfServiceSignerPurpose::ExecutionCompletionReporter,
                device_id: Some("dev-1"),
                trusted_keys: &keys,
            },
            AuthorizedSelfServiceSigner {
                tenant_id: &tenant,
                principal_id: &approver,
                purpose: SelfServiceSignerPurpose::IndependentTenantApprover,
                device_id: None,
                trusted_keys: &keys,
            },
        ];
        let verifier = RejectingVerifier;
        let crypto = SelfServiceCryptoContext {
            profile: CryptoProfile::HybridDefenseInDepth,
            expected_suite: SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            profile_epoch: 1,
            selection: None,
            exception: None,
            expected_trust_root: None,
            observed_assurance_label: None,
            verifier: &verifier,
        };
        let envelope = CoSignatureEnvelope {
            domain: SignatureDomain::TenantAuthorization,
            suite: SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            subject_sha256: Sha256Digest::from_bytes([0u8; 32]),
            subject_sha512: Sha512Digest::from_bytes([0u8; 64]),
            canonical_subject: b"subject".to_vec(),
            components: Vec::new(),
        };

        // Non-reporter purpose combined with a device binding must fail closed as UnauthorizedSigner
        // even when the principal is enrolled as a device-scoped ExecutionCompletionReporter.
        assert_eq!(
            verify_selfservice_envelope(
                &tenant,
                &reporter,
                SelfServiceSignerPurpose::IndependentTenantApprover,
                Some("dev-1"),
                b"subject",
                &envelope,
                &crypto,
                &roster,
            ),
            Err(SelfServiceError::UnauthorizedSigner)
        );
        assert_eq!(
            verify_selfservice_envelope(
                &tenant,
                &reporter,
                SelfServiceSignerPurpose::ExecutionDispatchAuthority,
                Some("dev-1"),
                b"subject",
                &envelope,
                &crypto,
                &roster,
            ),
            Err(SelfServiceError::UnauthorizedSigner)
        );
        assert_eq!(
            verify_selfservice_envelope(
                &tenant,
                &reporter,
                SelfServiceSignerPurpose::CatalogCachePublisher,
                Some("dev-1"),
                b"subject",
                &envelope,
                &crypto,
                &roster,
            ),
            Err(SelfServiceError::UnauthorizedSigner)
        );
        assert_eq!(
            verify_selfservice_envelope(
                &tenant,
                &reporter,
                SelfServiceSignerPurpose::CacheCheckpointAuthority,
                Some("dev-1"),
                b"subject",
                &envelope,
                &crypto,
                &roster,
            ),
            Err(SelfServiceError::UnauthorizedSigner)
        );

        // ExecutionCompletionReporter without a device binding must also fail closed.
        assert_eq!(
            verify_selfservice_envelope(
                &tenant,
                &reporter,
                SelfServiceSignerPurpose::ExecutionCompletionReporter,
                None,
                b"subject",
                &envelope,
                &crypto,
                &roster,
            ),
            Err(SelfServiceError::UnauthorizedSigner)
        );
        Ok(())
    }

    #[test]
    fn authenticated_caller_delegates_to_transport_authenticator_and_fails_closed()
    -> Result<(), Box<dyn std::error::Error>> {
        struct TokenProof {
            principal: PrincipalId,
            valid: bool,
        }

        struct CheckedAuthenticator;

        impl TransportAuthenticator for CheckedAuthenticator {
            type Proof = TokenProof;

            fn authenticate<'a>(
                &self,
                proof: &'a Self::Proof,
            ) -> Result<&'a PrincipalId, SelfServiceError> {
                if proof.valid {
                    Ok(&proof.principal)
                } else {
                    Err(SelfServiceError::UnauthorizedSigner)
                }
            }
        }

        let alice = PrincipalId::parse("user:alice")?;
        let auth = CheckedAuthenticator;
        let valid_proof = TokenProof {
            principal: alice.clone(),
            valid: true,
        };
        let invalid_proof = TokenProof {
            principal: alice.clone(),
            valid: false,
        };

        let caller = AuthenticatedCaller::authenticate(&auth, &valid_proof)?;
        assert_eq!(caller.principal(), &alice);

        assert_eq!(
            AuthenticatedCaller::authenticate(&auth, &invalid_proof),
            Err(SelfServiceError::UnauthorizedSigner)
        );
        Ok(())
    }

    #[test]
    fn trusted_now_and_maintenance_caller_fail_closed_at_adapter_boundaries()
    -> Result<(), Box<dyn std::error::Error>> {
        struct FixedClock(Result<i64, SelfServiceError>);
        impl TrustedTimeSource for FixedClock {
            fn now_secs(&self) -> Result<i64, SelfServiceError> {
                self.0.clone()
            }
        }

        assert_eq!(TrustedNow::sample(&FixedClock(Ok(0)))?.secs(), 0);
        assert_eq!(
            TrustedNow::sample(&FixedClock(Ok(1_700_000_000)))?.secs(),
            1_700_000_000
        );
        assert_eq!(
            TrustedNow::sample(&FixedClock(Ok(-1))),
            Err(SelfServiceError::InvalidField {
                field: "trusted_now.secs",
            })
        );
        assert_eq!(
            TrustedNow::sample(&FixedClock(Err(SelfServiceError::UnauthorizedSigner))),
            Err(SelfServiceError::UnauthorizedSigner)
        );

        struct MaintProof {
            principal: PrincipalId,
            valid: bool,
        }
        struct CheckedMaintAuth;
        impl RepositoryMaintenanceAuthenticator for CheckedMaintAuth {
            type Proof = MaintProof;

            fn authenticate_maintenance<'a>(
                &self,
                proof: &'a Self::Proof,
            ) -> Result<&'a PrincipalId, SelfServiceError> {
                if proof.valid {
                    Ok(&proof.principal)
                } else {
                    Err(SelfServiceError::UnauthorizedSigner)
                }
            }
        }

        let svc = PrincipalId::parse("service:selfservice-janitor")?;
        let ok_proof = MaintProof {
            principal: svc.clone(),
            valid: true,
        };
        let bad_proof = MaintProof {
            principal: svc.clone(),
            valid: false,
        };
        let caller = AuthenticatedMaintenanceCaller::authenticate(&CheckedMaintAuth, &ok_proof)?;
        assert_eq!(caller.principal(), &svc);
        assert_eq!(
            AuthenticatedMaintenanceCaller::authenticate(&CheckedMaintAuth, &bad_proof),
            Err(SelfServiceError::UnauthorizedSigner)
        );
        Ok(())
    }
}
