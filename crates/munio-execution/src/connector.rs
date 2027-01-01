//! Centralized agentless transport PQ floor enforcement, independent verifier gating, step-bound
//! credentials, connector trait, and support-profile-aware connector registry.
//!
//! Concrete WinRM (`munio-connector-winrm`) and SSH (`munio-connector-ssh`) implementations plug
//! into [`AgentlessConnector`], while [`appraise_transport_floor`] and
//! [`enforce_independent_verifier`] run unconditionally **before** `acquire` inside
//! `munio-execution`, and live dispatch state (clock, signed authorization bounds, lease/offline
//! horizon, safety verdict, credential window, and transport exceptions) is sampled fresh again
//! after `acquire` and before [`ExecutionEvent::Start`] / [`AgentlessConnector::execute_step`].

use alloc::borrow::ToOwned;
use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use munio_approver_verify::subject::ImpactClass;
use munio_approver_verify::subject::checked_mcj1_u64;
use munio_approver_verify::verifier::{ReplayKey, ReplayStore, TrustedEpochFloors, VerifiedQuorum};
use munio_contracts::digest::Sha512Digest;
use munio_contracts::envelope_frame::write_lp;
use munio_contracts::ids::{TenantId, is_canonical_identifier};
use munio_contracts::mcj1::JsonValue;
use munio_contracts::protection::EncryptedEnvelopeRef;
use munio_crypto::digest::try_sha512;
use munio_crypto::registry::{
    AssuranceLabel, CryptoProfile, GovernanceTrustRootBinding, PolicyDecision, SignatureDomain,
    SignatureSuite, VerifiedProfileException, VerifiedProfileSelection,
};
use munio_crypto::roles::SignatureVerifier;
use munio_crypto::verify::{
    CoSignatureEnvelope, TrustedComponentKey, verify_cosignature_envelope_with_policy,
};
use munio_kernel::exec_state::{
    DestructiveEffectStatus, ExecutionEvent, ExecutionState, OperationStepKind,
};
use munio_kernel::lease::LeaseError;
use munio_support_profiles::register::{IntegrationContext, OperatingMode, SupportProfileId};
use munio_support_profiles::resolver::{ResolutionOutcome, resolve_triple};
use munio_support_profiles::table::find_capability;

use crate::aggregates::{
    AuthorizedTargetSet, ConnectorProfile, ConnectorTransport, ExecutionLease, LegacyMechanismKind,
    MAX_EXECUTION_LEASE_DURATION_SECS, VerifiedAgentlessTransportException,
    VerifiedLegacyMechanismException,
};
use crate::error::{ExecutionError, LIMIT_AUTH_AGENTLESS, LIMIT_SSH_PQ, LIMIT_WINRM_PQ};
use crate::runtime::{
    ExecutionReceipt, ExecutionRuntime, RebootCheckpoint, VerifiedReconciliationWitness,
};
use crate::work_item::{
    SafetyGateVerdict, SignedAuthorizationBounds, VerifiedConnectorTargetBinding,
    VerifiedPlanAction, VerifiedSealedEnvelopeRefs, VerifiedWorkItem, zeroize_string,
};

/// Maximum permitted validity duration for a step-bound [`BoundCredential`] (`1` hour).
pub const MAX_BOUND_CREDENTIAL_LIFETIME_SECS: u64 = 3_600;

/// Admitted TLS 1.3 hybrid post-quantum named groups for `hybrid-defense-in-depth`.
pub const ADMITTED_TLS13_HYBRID_PQ_GROUPS: [&str; 3] =
    ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"];

/// Admitted classical ECDHE named groups (canonical IANA TLS Supported Groups names) permitted
/// strictly under a verified WinRM-HTTPS transport downgrade exception (TLS 1.2 or newer).
pub const ADMITTED_TLS_EXCEPTION_CLASSICAL_GROUPS: [&str; 3] = ["x25519", "secp256r1", "secp384r1"];

/// Admitted TLS 1.3 hybrid post-quantum named group for `cnsa-2.0`.
pub const ADMITTED_CNSA2_TLS13_GROUP: &str = "SecP384r1MLKEM1024";

/// Preferred SSH hybrid post-quantum key exchange algorithm.
pub const SSH_PQ_KEX_PREFERRED: &str = "mlkem768x25519-sha256";

/// Secondary lattice-only SSH hybrid post-quantum key exchange algorithm.
pub const SSH_PQ_KEX_LATTICE_ONLY: &str = "sntrup761x25519-sha512";

/// Admitted modern classical SSH key-exchange algorithms permitted strictly under a verified
/// SSH transport downgrade exception.
///
/// Rejects absent KEX observations and obsolete/weak algorithms such as SHA-1 Diffie-Hellman
/// groups (`diffie-hellman-group1-sha1`, `diffie-hellman-group14-sha1`).
pub const ADMITTED_SSH_EXCEPTION_CLASSICAL_KEX: [&str; 3] = [
    "curve25519-sha256",
    "curve25519-sha256@libssh.org",
    "ecdh-sha2-nistp384",
];

/// Canonical MCJ-1 subject type for cryptographically signed independent verifier attestations
/// authorizing high-impact agentless steps outside the management server trust domain.
pub const INDEPENDENT_VERIFIER_SUBJECT_TYPE: &str = "munio.execution.independent-verifier.v1";

/// Schema version bound into every canonical independent verifier MCJ-1 subject.
pub const INDEPENDENT_VERIFIER_SCHEMA_VERSION: &str = "01";

/// Maximum permitted validity lifetime for an independent verifier attestation (`24` hours).
pub const MAX_INDEPENDENT_VERIFIER_LIFETIME_SECS: u64 = 86_400;

/// Negotiated TLS protocol version observed during target transport probe/handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TlsVersion {
    /// TLS 1.1 or older (unconditionally prohibited even under a transport downgrade exception).
    Tls11OrOlder,
    /// TLS 1.2 (never satisfies the TLS 1.3 hybrid-PQ floor; permitted only under a verified
    /// WinRM-HTTPS transport downgrade exception with an admitted ECDHE named group).
    Tls12,
    /// TLS 1.3.
    Tls13,
}

/// Observed target transport capabilities appraised prior to acquiring an agentless session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransportAppraisalInput {
    /// Negotiated TLS version (applicable to `WinRmHttps` and `Api`).
    pub tls_version: Option<TlsVersion>,
    /// Negotiated TLS key-exchange named group (for example `"X25519MLKEM768"`).
    pub tls_named_group: Option<String>,
    /// Negotiated SSH key-exchange algorithm (for example `"mlkem768x25519-sha256"`).
    pub ssh_kex_algorithm: Option<String>,
    /// SHA-512 digest of the host public key presented by an SSH peer.
    pub presented_host_identity: Option<Sha512Digest>,
}

/// Opaque witness proving that target transport floor, host-key pinning, and any exception checks
/// succeeded prior to calling [`AgentlessConnector::acquire`], carrying the concrete negotiated
/// policy parameters that the connector must enforce on the wire.
///
/// ```compile_fail
/// use munio_execution::connector::VerifiedTransportAppraisal;
///
/// fn cannot_forge(v: VerifiedTransportAppraisal) {
///     let _ = VerifiedTransportAppraisal { ..v };
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedTransportAppraisal {
    transport: ConnectorTransport,
    profile_id: String,
    host_endpoint: String,
    pinned_host_identity: Option<Sha512Digest>,
    admitted_tls_groups: Vec<&'static str>,
    admitted_ssh_kex: Vec<&'static str>,
    legacy_algorithm_allowlist: Vec<String>,
    exception_applied: bool,
    lattice_only_pq: bool,
}

impl VerifiedTransportAppraisal {
    /// Appraised transport kind.
    #[must_use]
    pub const fn transport(&self) -> ConnectorTransport {
        self.transport
    }

    /// Profile identifier appraised.
    #[must_use]
    pub fn profile_id(&self) -> &str {
        &self.profile_id
    }

    /// Target host endpoint pinned from the verified [`ConnectorProfile`].
    #[must_use]
    pub fn host_endpoint(&self) -> &str {
        &self.host_endpoint
    }

    /// Pinned SSH host public-key SHA-512 digest (`Some` for SSH profiles; TOFU is prohibited).
    #[must_use]
    pub const fn pinned_host_identity(&self) -> Option<Sha512Digest> {
        self.pinned_host_identity
    }

    /// Concrete TLS 1.3 hybrid-PQ named groups admitted for this session when no downgrade
    /// exception applies.
    #[must_use]
    pub fn admitted_tls_groups(&self) -> &[&'static str] {
        &self.admitted_tls_groups
    }

    /// Concrete SSH hybrid-PQ KEX algorithms admitted for this session when no downgrade
    /// exception applies.
    #[must_use]
    pub fn admitted_ssh_kex(&self) -> &[&'static str] {
        &self.admitted_ssh_kex
    }

    /// Bounded non-KEX legacy peer algorithms explicitly authorized by a verified
    /// [`VerifiedLegacyMechanismException`].
    #[must_use]
    pub fn legacy_algorithm_allowlist(&self) -> &[String] {
        &self.legacy_algorithm_allowlist
    }

    /// Returns `true` if a quorum-verified [`VerifiedAgentlessTransportException`] authorized a
    /// downgrade.
    #[must_use]
    pub const fn exception_applied(&self) -> bool {
        self.exception_applied
    }

    /// Returns `true` when SSH negotiated `sntrup761x25519-sha512` (explicitly labelled
    /// lattice-only PQ).
    #[must_use]
    pub const fn lattice_only_pq(&self) -> bool {
        self.lattice_only_pq
    }
}

/// Concrete transport parameters actually negotiated by a live [`AgentlessConnector::Session`],
/// verified post-acquire before [`ExecutionEvent::Start`] to close probe-vs-session drift.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NegotiatedTransportProperties {
    /// Concrete host endpoint connected by the acquired session.
    pub host_endpoint: String,
    /// Observed negotiated TLS/SSH handshake properties and presented host identity.
    pub observed: TransportAppraisalInput,
    /// Any legacy non-KEX SSH peer algorithms negotiated on the session (must be empty unless
    /// every algorithm is listed in [`VerifiedTransportAppraisal::legacy_algorithm_allowlist`]).
    pub negotiated_ssh_algorithms: Vec<String>,
}

fn admitted_tls_groups_for_profile(profile: CryptoProfile) -> Vec<&'static str> {
    match profile {
        CryptoProfile::HybridDefenseInDepth => ADMITTED_TLS13_HYBRID_PQ_GROUPS.to_vec(),
        CryptoProfile::Cnsa2_0 => vec![ADMITTED_CNSA2_TLS13_GROUP],
    }
}

fn admitted_tls_groups_for_exception(profile: CryptoProfile) -> Vec<&'static str> {
    match profile {
        CryptoProfile::HybridDefenseInDepth => {
            let mut groups = Vec::with_capacity(
                ADMITTED_TLS13_HYBRID_PQ_GROUPS.len()
                    + ADMITTED_TLS_EXCEPTION_CLASSICAL_GROUPS.len(),
            );
            groups.extend_from_slice(&ADMITTED_TLS13_HYBRID_PQ_GROUPS);
            groups.extend_from_slice(&ADMITTED_TLS_EXCEPTION_CLASSICAL_GROUPS);
            groups
        }
        CryptoProfile::Cnsa2_0 => vec![ADMITTED_CNSA2_TLS13_GROUP, "secp384r1"],
    }
}

fn admitted_ssh_kex_for_profile(profile: CryptoProfile) -> Vec<&'static str> {
    match profile {
        CryptoProfile::HybridDefenseInDepth => {
            vec![SSH_PQ_KEX_PREFERRED, SSH_PQ_KEX_LATTICE_ONLY]
        }
        CryptoProfile::Cnsa2_0 => Vec::new(),
    }
}

/// Returns `true` if `kex` meets the minimum SSH key-exchange floor permitted under a verified
/// SSH transport downgrade exception for `crypto_profile`.
///
/// Under [`CryptoProfile::HybridDefenseInDepth`], admits approved hybrid-PQ KEX or modern
/// classical KEX in [`ADMITTED_SSH_EXCEPTION_CLASSICAL_KEX`]. Under [`CryptoProfile::Cnsa2_0`],
/// admits only CNSA-aligned P-384 ECDH (`"ecdh-sha2-nistp384"`), rejecting Curve25519 and
/// non-CNSA hybrid algorithms.
#[must_use]
pub fn is_admitted_ssh_exception_kex(crypto_profile: CryptoProfile, kex: Option<&str>) -> bool {
    let Some(alg) = kex else {
        return false;
    };
    match crypto_profile {
        CryptoProfile::HybridDefenseInDepth => {
            alg == SSH_PQ_KEX_PREFERRED
                || alg == SSH_PQ_KEX_LATTICE_ONLY
                || ADMITTED_SSH_EXCEPTION_CLASSICAL_KEX.contains(&alg)
        }
        CryptoProfile::Cnsa2_0 => alg == "ecdh-sha2-nistp384",
    }
}

fn admitted_ssh_kex_for_exception(profile: CryptoProfile) -> Vec<&'static str> {
    match profile {
        CryptoProfile::HybridDefenseInDepth => {
            let mut kex = Vec::with_capacity(2 + ADMITTED_SSH_EXCEPTION_CLASSICAL_KEX.len());
            kex.push(SSH_PQ_KEX_PREFERRED);
            kex.push(SSH_PQ_KEX_LATTICE_ONLY);
            kex.extend_from_slice(&ADMITTED_SSH_EXCEPTION_CLASSICAL_KEX);
            kex
        }
        CryptoProfile::Cnsa2_0 => vec!["ecdh-sha2-nistp384"],
    }
}

fn legacy_allowlist_from_ctx(ctx: &TransportAppraisalContext<'_>) -> Vec<String> {
    match ctx
        .legacy_mechanism_exception
        .map(|exc| exc.record().mechanism())
    {
        Some(LegacyMechanismKind::SshLegacyPeer { legacy_algorithms }) => legacy_algorithms.clone(),
        _ => Vec::new(),
    }
}

/// Returns `true` if `(tls_version, tls_named_group)` meets the TLS 1.3 hybrid-PQ floor for
/// `crypto_profile`.
#[must_use]
pub fn is_admitted_tls_hybrid_pq(
    crypto_profile: CryptoProfile,
    tls_version: Option<TlsVersion>,
    tls_named_group: Option<&str>,
) -> bool {
    if tls_version != Some(TlsVersion::Tls13) {
        return false;
    }
    let Some(group) = tls_named_group else {
        return false;
    };
    match crypto_profile {
        CryptoProfile::HybridDefenseInDepth => ADMITTED_TLS13_HYBRID_PQ_GROUPS.contains(&group),
        CryptoProfile::Cnsa2_0 => group == ADMITTED_CNSA2_TLS13_GROUP,
    }
}

/// Returns `true` if `(tls_version, tls_named_group)` meets the minimum cryptographic floor
/// permitted under a verified WinRM-HTTPS transport downgrade exception (`TLS >= 1.2`) for
/// `crypto_profile`.
///
/// Under [`CryptoProfile::HybridDefenseInDepth`], admits classical ECDHE groups in
/// [`ADMITTED_TLS_EXCEPTION_CLASSICAL_GROUPS`] and hybrid-PQ groups in
/// [`ADMITTED_TLS13_HYBRID_PQ_GROUPS`]. Under [`CryptoProfile::Cnsa2_0`], admits only
/// `"secp384r1"` and [`ADMITTED_CNSA2_TLS13_GROUP`], rejecting `x25519`, `secp256r1`, and
/// non-CNSA hybrid groups.
#[must_use]
pub fn is_admitted_tls_exception_floor(
    crypto_profile: CryptoProfile,
    tls_version: Option<TlsVersion>,
    tls_named_group: Option<&str>,
) -> bool {
    if !matches!(tls_version, Some(TlsVersion::Tls12 | TlsVersion::Tls13)) {
        return false;
    }
    let Some(group) = tls_named_group else {
        return false;
    };
    match crypto_profile {
        CryptoProfile::HybridDefenseInDepth => {
            ADMITTED_TLS_EXCEPTION_CLASSICAL_GROUPS.contains(&group)
                || ADMITTED_TLS13_HYBRID_PQ_GROUPS.contains(&group)
        }
        CryptoProfile::Cnsa2_0 => group == "secp384r1" || group == ADMITTED_CNSA2_TLS13_GROUP,
    }
}

/// Context for centralized transport PQ floor and host-key pinning appraisal.
#[derive(Clone, Copy)]
pub struct TransportAppraisalContext<'a> {
    /// Owning tenant identifier.
    pub tenant_id: &'a TenantId,
    /// Active cryptographic profile.
    pub crypto_profile: CryptoProfile,
    /// Canonical target identifier being reached by this transport session.
    pub target_id: &'a str,
    /// Impact class of the step about to execute.
    pub impact_class: ImpactClass,
    /// Canonical plan SHA-512 digest (mandatory for plan-bound dispatch).
    pub plan_digest: Option<Sha512Digest>,
    /// Verified authorized target set (mandatory for observe-only target-set exceptions so
    /// membership of `target_id` is proven rather than trusting an unverified digest).
    pub authorized_target_set: Option<&'a AuthorizedTargetSet>,
    /// Current Unix timestamp (seconds).
    pub now_unix: u64,
    /// Independently trusted monotonic epoch floors enforced on bound transport and
    /// legacy-mechanism exceptions.
    pub min_epochs: TrustedEpochFloors,
    /// Optional quorum-verified transport downgrade exception witness matching
    /// `profile.transport_exception_id()`.
    pub transport_exception: Option<&'a VerifiedAgentlessTransportException>,
    /// Optional quorum-verified legacy-mechanism exception witness matching
    /// `profile.legacy_mechanism_exception_id()` (never waives PQ KEX or host-key pinning).
    pub legacy_mechanism_exception: Option<&'a VerifiedLegacyMechanismException>,
}

/// Evaluate the centralized transport cryptographic floor, SSH host-key pinning, and exception
/// bindings **before** acquiring an agentless connector session.
///
/// # Errors
///
/// Returns:
/// - [`ExecutionError::Validation`] if `ctx.target_id` is not canonical;
/// - [`ExecutionError::AuthDenied`] if `profile.tenant_id() != ctx.tenant_id` or
///   `profile.target_id() != ctx.target_id`;
/// - [`ExecutionError::UnknownHostIdentity`] or [`ExecutionError::HostKeyMismatch`] if SSH
///   host-key pinning fails (TOFU is unconditionally prohibited);
/// - [`ExecutionError::CryptoProfileUnavailable`] (exit 8) with [`LIMIT_WINRM_PQ`] /
///   [`LIMIT_SSH_PQ`] when the transport fails its PQ floor without a valid bound exception.
pub fn appraise_transport_floor(
    profile: &ConnectorProfile,
    observed: &TransportAppraisalInput,
    ctx: &TransportAppraisalContext<'_>,
) -> Result<VerifiedTransportAppraisal, ExecutionError> {
    if !is_canonical_identifier(ctx.target_id) {
        return Err(ExecutionError::Validation(
            "transport appraisal target_id must be a canonical identifier",
        ));
    }
    if profile.tenant_id() != ctx.tenant_id {
        return Err(ExecutionError::AuthDenied(
            "connector profile belongs to a different tenant",
        ));
    }
    if profile.target_id() != ctx.target_id {
        return Err(ExecutionError::AuthDenied(
            "connector profile target_id does not match appraisal target_id",
        ));
    }

    // Whenever a profile pins a host/server identity digest (mandatory for SSH; optional for
    // WinRM/API), verify the presented peer identity unconditionally prior to session acquisition.
    if let Some(pinned) = profile.pinned_host_identity() {
        let Some(presented) = observed.presented_host_identity else {
            return Err(ExecutionError::UnknownHostIdentity);
        };
        if presented != pinned {
            return Err(ExecutionError::HostKeyMismatch);
        }
    }

    // If a legacy-mechanism exception is configured on the profile or passed in, validate its
    // exact binding and activity. It NEVER waives PQ KEX or host-key pinning.
    if let Some(legacy_exc) = ctx.legacy_mechanism_exception {
        if profile.legacy_mechanism_exception_id() != Some(legacy_exc.exception_id()) {
            return Err(ExecutionError::CryptoProfileUnavailable {
                limit_id: None,
                reason: "legacy mechanism exception does not match connector profile reference",
            });
        }
        legacy_exc.validate_active(
            ctx.tenant_id,
            profile.transport(),
            ctx.target_id,
            profile.host_endpoint(),
            ctx.impact_class,
            ctx.min_epochs,
            ctx.now_unix,
        )?;
    } else if profile.legacy_mechanism_exception_id().is_some() {
        return Err(ExecutionError::CryptoProfileUnavailable {
            limit_id: None,
            reason: "connector profile references a legacy mechanism exception that was not supplied",
        });
    }

    let validate_bound_transport_exception =
        |limit_id: &'static str, reason: &'static str| -> Result<bool, ExecutionError> {
            let Some(exc) = ctx.transport_exception else {
                return Err(ExecutionError::CryptoProfileUnavailable {
                    limit_id: Some(limit_id),
                    reason,
                });
            };
            if profile.transport_exception_id() != Some(exc.exception_id()) {
                return Err(ExecutionError::CryptoProfileUnavailable {
                    limit_id: Some(limit_id),
                    reason: "transport exception does not match connector profile reference",
                });
            }
            exc.validate_for_step(
                ctx.tenant_id,
                profile.transport(),
                ctx.target_id,
                ctx.impact_class,
                ctx.plan_digest,
                ctx.authorized_target_set,
                ctx.min_epochs,
                ctx.now_unix,
            )
            .map_err(|_| ExecutionError::CryptoProfileUnavailable {
                limit_id: Some(limit_id),
                reason,
            })?;
            Ok(true)
        };

    let legacy_algorithm_allowlist = legacy_allowlist_from_ctx(ctx);

    match profile.transport() {
        ConnectorTransport::Api => {
            if ctx.transport_exception.is_some() {
                return Err(ExecutionError::CryptoProfileUnavailable {
                    limit_id: None,
                    reason: "api transport never admits transport downgrade exceptions",
                });
            }
            if !is_admitted_tls_hybrid_pq(
                ctx.crypto_profile,
                observed.tls_version,
                observed.tls_named_group.as_deref(),
            ) {
                return Err(ExecutionError::CryptoProfileUnavailable {
                    limit_id: None,
                    reason: "api transport requires TLS 1.3 with an admitted hybrid-PQ group",
                });
            }
            Ok(VerifiedTransportAppraisal {
                transport: ConnectorTransport::Api,
                profile_id: profile.profile_id().to_owned(),
                host_endpoint: profile.host_endpoint().to_owned(),
                pinned_host_identity: profile.pinned_host_identity(),
                admitted_tls_groups: admitted_tls_groups_for_profile(ctx.crypto_profile),
                admitted_ssh_kex: Vec::new(),
                legacy_algorithm_allowlist,
                exception_applied: false,
                lattice_only_pq: false,
            })
        }
        ConnectorTransport::WinRmHttps => {
            if is_admitted_tls_hybrid_pq(
                ctx.crypto_profile,
                observed.tls_version,
                observed.tls_named_group.as_deref(),
            ) {
                Ok(VerifiedTransportAppraisal {
                    transport: ConnectorTransport::WinRmHttps,
                    profile_id: profile.profile_id().to_owned(),
                    host_endpoint: profile.host_endpoint().to_owned(),
                    pinned_host_identity: profile.pinned_host_identity(),
                    admitted_tls_groups: admitted_tls_groups_for_profile(ctx.crypto_profile),
                    admitted_ssh_kex: Vec::new(),
                    legacy_algorithm_allowlist,
                    exception_applied: false,
                    lattice_only_pq: false,
                })
            } else {
                let exception_applied = validate_bound_transport_exception(
                    LIMIT_WINRM_PQ,
                    "winrm-https target lacks TLS 1.3 hybrid-PQ floor and has no valid transport exception",
                )?;
                if !is_admitted_tls_exception_floor(
                    ctx.crypto_profile,
                    observed.tls_version,
                    observed.tls_named_group.as_deref(),
                ) {
                    return Err(ExecutionError::CryptoProfileUnavailable {
                        limit_id: Some(LIMIT_WINRM_PQ),
                        reason: "winrm-https transport downgrade exception requires TLS 1.2 or newer with an admitted named group for the active crypto profile",
                    });
                }
                Ok(VerifiedTransportAppraisal {
                    transport: ConnectorTransport::WinRmHttps,
                    profile_id: profile.profile_id().to_owned(),
                    host_endpoint: profile.host_endpoint().to_owned(),
                    pinned_host_identity: profile.pinned_host_identity(),
                    admitted_tls_groups: admitted_tls_groups_for_exception(ctx.crypto_profile),
                    admitted_ssh_kex: Vec::new(),
                    legacy_algorithm_allowlist,
                    exception_applied,
                    lattice_only_pq: false,
                })
            }
        }
        ConnectorTransport::WinRmKerberosHttp => {
            let exception_applied = validate_bound_transport_exception(
                LIMIT_WINRM_PQ,
                "winrm-kerberos-http always requires a valid quorum-signed transport exception",
            )?;
            Ok(VerifiedTransportAppraisal {
                transport: ConnectorTransport::WinRmKerberosHttp,
                profile_id: profile.profile_id().to_owned(),
                host_endpoint: profile.host_endpoint().to_owned(),
                pinned_host_identity: profile.pinned_host_identity(),
                admitted_tls_groups: Vec::new(),
                admitted_ssh_kex: Vec::new(),
                legacy_algorithm_allowlist,
                exception_applied,
                lattice_only_pq: false,
            })
        }
        ConnectorTransport::Ssh => {
            // Host-key pinning is mandatory for SSH — TOFU is never permitted, and no transport or
            // legacy-mechanism exception may waive it. Presented-identity equality was enforced
            // unconditionally above whenever `pinned_host_identity()` is `Some`.
            let Some(pinned) = profile.pinned_host_identity() else {
                return Err(ExecutionError::UnknownHostIdentity);
            };

            let kex = observed.ssh_kex_algorithm.as_deref();
            match (ctx.crypto_profile, kex) {
                (CryptoProfile::HybridDefenseInDepth, Some(SSH_PQ_KEX_PREFERRED)) => {
                    Ok(VerifiedTransportAppraisal {
                        transport: ConnectorTransport::Ssh,
                        profile_id: profile.profile_id().to_owned(),
                        host_endpoint: profile.host_endpoint().to_owned(),
                        pinned_host_identity: Some(pinned),
                        admitted_tls_groups: Vec::new(),
                        admitted_ssh_kex: admitted_ssh_kex_for_profile(ctx.crypto_profile),
                        legacy_algorithm_allowlist,
                        exception_applied: false,
                        lattice_only_pq: false,
                    })
                }
                (CryptoProfile::HybridDefenseInDepth, Some(SSH_PQ_KEX_LATTICE_ONLY)) => {
                    Ok(VerifiedTransportAppraisal {
                        transport: ConnectorTransport::Ssh,
                        profile_id: profile.profile_id().to_owned(),
                        host_endpoint: profile.host_endpoint().to_owned(),
                        pinned_host_identity: Some(pinned),
                        admitted_tls_groups: Vec::new(),
                        admitted_ssh_kex: admitted_ssh_kex_for_profile(ctx.crypto_profile),
                        legacy_algorithm_allowlist,
                        exception_applied: false,
                        lattice_only_pq: true,
                    })
                }
                _ => {
                    let exception_applied = validate_bound_transport_exception(
                        LIMIT_SSH_PQ,
                        "ssh target lacks an admitted hybrid-PQ KEX for active profile and has no valid transport exception",
                    )?;
                    if !is_admitted_ssh_exception_kex(ctx.crypto_profile, kex) {
                        return Err(ExecutionError::CryptoProfileUnavailable {
                            limit_id: Some(LIMIT_SSH_PQ),
                            reason: "ssh transport exception requires a key-exchange algorithm admitted by the active crypto profile",
                        });
                    }
                    Ok(VerifiedTransportAppraisal {
                        transport: ConnectorTransport::Ssh,
                        profile_id: profile.profile_id().to_owned(),
                        host_endpoint: profile.host_endpoint().to_owned(),
                        pinned_host_identity: Some(pinned),
                        admitted_tls_groups: Vec::new(),
                        admitted_ssh_kex: admitted_ssh_kex_for_exception(ctx.crypto_profile),
                        legacy_algorithm_allowlist,
                        exception_applied,
                        lattice_only_pq: kex == Some(SSH_PQ_KEX_LATTICE_ONLY),
                    })
                }
            }
        }
    }
}

fn appraise_transport_with_uncertainty(
    profile: &ConnectorProfile,
    observed: &TransportAppraisalInput,
    base_ctx: &TransportAppraisalContext<'_>,
    now_unix: u64,
    clock_uncertainty_secs: u64,
    snap_min_epochs: TrustedEpochFloors,
    min_recovery_generation: u64,
) -> Result<VerifiedTransportAppraisal, ExecutionError> {
    let earliest = now_unix
        .checked_sub(clock_uncertainty_secs)
        .ok_or(ExecutionError::Lease(LeaseError::ClockUncertaintyOverflow))?;
    let latest = now_unix
        .checked_add(clock_uncertainty_secs)
        .ok_or(ExecutionError::Lease(LeaseError::ClockUncertaintyOverflow))?;

    let effective_epochs = TrustedEpochFloors {
        min_trust_epoch: base_ctx
            .min_epochs
            .min_trust_epoch
            .max(snap_min_epochs.min_trust_epoch),
        min_revocation_epoch: base_ctx
            .min_epochs
            .min_revocation_epoch
            .max(snap_min_epochs.min_revocation_epoch),
        min_profile_epoch: base_ctx
            .min_epochs
            .min_profile_epoch
            .max(snap_min_epochs.min_profile_epoch),
        min_key_set_epoch: base_ctx
            .min_epochs
            .min_key_set_epoch
            .max(snap_min_epochs.min_key_set_epoch),
        min_recovery_generation: base_ctx
            .min_epochs
            .min_recovery_generation
            .max(snap_min_epochs.min_recovery_generation)
            .max(min_recovery_generation),
    };

    let mut ctx_earliest = *base_ctx;
    ctx_earliest.now_unix = earliest;
    ctx_earliest.min_epochs = effective_epochs;
    let appraisal = appraise_transport_floor(profile, observed, &ctx_earliest)?;

    if latest != earliest {
        let mut ctx_latest = *base_ctx;
        ctx_latest.now_unix = latest;
        ctx_latest.min_epochs = effective_epochs;
        let _ = appraise_transport_floor(profile, observed, &ctx_latest)?;
    }

    Ok(appraisal)
}

/// Independent verifier trust-boundary placement for high-impact agentless steps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IndependentVerifierPlacement {
    /// No independent verifier configured.
    None,
    /// Verifier resides inside the management server trust domain (insufficient for high-impact
    /// steps because it does not separate server compromise from authorization enforcement).
    InsideManagementTrustDomain,
    /// Verifier runs on the target side under tenant control.
    TargetSideTenantControlled {
        /// Canonical verifier identifier.
        verifier_id: String,
    },
    /// Verifier runs as an operator-hosted independent verification service outside the management
    /// server trust domain.
    OperatorHostedIndependent {
        /// Canonical verifier identifier.
        verifier_id: String,
    },
}

impl IndependentVerifierPlacement {
    /// Returns `true` when this placement resides outside the management server trust domain and
    /// carries a canonical `verifier_id`.
    #[must_use]
    pub fn is_outside_management_domain(&self) -> bool {
        matches!(
            self,
            Self::TargetSideTenantControlled { verifier_id }
                | Self::OperatorHostedIndependent { verifier_id }
                if is_canonical_identifier(verifier_id)
        )
    }
}

/// Build the canonical MCJ-1 byte subject signed in
/// [`SignatureDomain::IndependentVerifierAuthorization`] by an independent verifier outside the
/// management server trust domain, binding `(tenant_id, operation_id, action_id, lease_id,
/// plan_digest, target_id, placement, issued_at_unix, expires_at_unix)`.
///
/// # Errors
///
/// Returns [`ExecutionError::Validation`] if identifiers or validity bounds are invalid, or
/// [`ExecutionError::IndependentAuthorizationUnavailable`] if `placement` is not an independent
/// verifier outside the management server trust domain.
#[expect(
    clippy::too_many_arguments,
    reason = "Independent verifier subject canonically binds tenant, operation, action, optional lease, plan digest, target, placement, and validity window"
)]
pub fn encode_independent_verifier_subject(
    tenant_id: &TenantId,
    operation_id: &str,
    action_id: &str,
    lease_id: Option<&str>,
    plan_digest: Sha512Digest,
    target_id: &str,
    placement: &IndependentVerifierPlacement,
    issued_at_unix: u64,
    expires_at_unix: u64,
) -> Result<Vec<u8>, ExecutionError> {
    if tenant_id.is_nil() {
        return Err(ExecutionError::Validation(
            "tenant_id must not be the nil UUID",
        ));
    }
    if !is_canonical_identifier(operation_id) {
        return Err(ExecutionError::Validation(
            "independent verifier operation_id must be a canonical identifier",
        ));
    }
    if !is_canonical_identifier(action_id) {
        return Err(ExecutionError::Validation(
            "independent verifier action_id must be a canonical identifier",
        ));
    }
    if let Some(lid) = lease_id
        && !is_canonical_identifier(lid)
    {
        return Err(ExecutionError::Validation(
            "independent verifier lease_id must be a canonical identifier",
        ));
    }
    if !is_canonical_identifier(target_id) {
        return Err(ExecutionError::Validation(
            "independent verifier target_id must be a canonical identifier",
        ));
    }
    let (placement_kind, verifier_id) = match placement {
        IndependentVerifierPlacement::TargetSideTenantControlled { verifier_id }
            if is_canonical_identifier(verifier_id) =>
        {
            ("target_side_tenant_controlled", verifier_id.as_str())
        }
        IndependentVerifierPlacement::OperatorHostedIndependent { verifier_id }
            if is_canonical_identifier(verifier_id) =>
        {
            ("operator_hosted_independent", verifier_id.as_str())
        }
        _ => {
            return Err(ExecutionError::IndependentAuthorizationUnavailable {
                limit_id: LIMIT_AUTH_AGENTLESS,
                reason: "high-impact agentless step requires an independent verifier outside the management trust domain",
            });
        }
    };
    if expires_at_unix <= issued_at_unix {
        return Err(ExecutionError::Validation(
            "independent verifier validity window must satisfy expires_at_unix > issued_at_unix",
        ));
    }
    if expires_at_unix.saturating_sub(issued_at_unix) > MAX_INDEPENDENT_VERIFIER_LIFETIME_SECS {
        return Err(ExecutionError::Validation(
            "independent verifier validity window exceeds maximum permitted lifetime",
        ));
    }
    let issued_i64 = checked_mcj1_u64(issued_at_unix).map_err(|_| {
        ExecutionError::Validation("independent verifier issued_at_unix exceeds MCJ-1 range")
    })?;
    let expires_i64 = checked_mcj1_u64(expires_at_unix).map_err(|_| {
        ExecutionError::Validation("independent verifier expires_at_unix exceeds MCJ-1 range")
    })?;
    let mut obj = BTreeMap::new();
    obj.insert(
        String::from("type"),
        JsonValue::String(String::from(INDEPENDENT_VERIFIER_SUBJECT_TYPE)),
    );
    obj.insert(
        String::from("schema_version"),
        JsonValue::String(String::from(INDEPENDENT_VERIFIER_SCHEMA_VERSION)),
    );
    obj.insert(
        String::from("tenant_id"),
        JsonValue::String(tenant_id.to_string()),
    );
    obj.insert(
        String::from("operation_id"),
        JsonValue::String(String::from(operation_id)),
    );
    obj.insert(
        String::from("action_id"),
        JsonValue::String(String::from(action_id)),
    );
    if let Some(lid) = lease_id {
        obj.insert(
            String::from("lease_id"),
            JsonValue::String(String::from(lid)),
        );
    }
    obj.insert(
        String::from("plan_digest"),
        JsonValue::String(format!("sha512:{}", plan_digest.to_hex())),
    );
    obj.insert(
        String::from("target_id"),
        JsonValue::String(String::from(target_id)),
    );
    obj.insert(
        String::from("placement_kind"),
        JsonValue::String(String::from(placement_kind)),
    );
    obj.insert(
        String::from("verifier_id"),
        JsonValue::String(String::from(verifier_id)),
    );
    obj.insert(String::from("issued_at_unix"), JsonValue::Int(issued_i64));
    obj.insert(String::from("expires_at_unix"), JsonValue::Int(expires_i64));
    JsonValue::Object(obj)
        .to_canonical_string()
        .map(String::into_bytes)
        .map_err(|_| ExecutionError::Validation("failed to encode independent verifier subject"))
}

/// Registered independent verifier binding an authoritative placement outside the management
/// server trust domain to its dedicated trusted component signing keys.
#[derive(Clone, Copy)]
pub struct RegisteredIndependentVerifier<'a> {
    /// Authoritative trust-boundary placement for this registered verifier (must be outside the
    /// management server trust domain).
    pub placement: &'a IndependentVerifierPlacement,
    /// Dedicated trusted component public keys permitted to sign attestations for `placement`.
    pub trusted_keys: &'a [TrustedComponentKey],
}

/// Verification context for [`VerifiedIndependentVerifier::verify`].
#[derive(Clone, Copy)]
pub struct IndependentVerifierAuthContext<'a> {
    /// Active cryptographic profile.
    pub crypto_profile: CryptoProfile,
    /// Expected co-signature suite.
    pub expected_suite: SignatureSuite,
    /// Active profile epoch.
    pub profile_epoch: u64,
    /// Optional verified cryptographic profile selection witness.
    pub profile_selection: Option<&'a VerifiedProfileSelection>,
    /// Optional verified reduced-diversity profile exception witness.
    pub profile_exception: Option<&'a VerifiedProfileException>,
    /// Optional expected governance trust-root binding.
    pub expected_trust_root: Option<&'a GovernanceTrustRootBinding>,
    /// Optional observed assurance label.
    pub observed_assurance_label: Option<AssuranceLabel>,
    /// Authoritative registry binding each permitted independent-verifier placement to its own
    /// dedicated trusted public keys so no verifier key can forge attestations for another
    /// placement.
    pub registered_verifiers: &'a [RegisteredIndependentVerifier<'a>],
    /// Management-server component keys prohibited from acting as an independent verifier
    /// (every registered verifier's keys must be strictly disjoint by both `key_id` and
    /// `public_key`).
    pub disallowed_management_keys: &'a [TrustedComponentKey],
    /// Tenant-approver keys prohibited from acting as an independent verifier (every registered
    /// verifier's keys must be strictly disjoint by both `key_id` and `public_key` so tenant
    /// approver keys cannot self-attest independent-verifier authorization).
    pub disallowed_approver_keys: &'a [TrustedComponentKey],
    /// Pure-Rust signature verifier.
    pub signature_verifier: &'a dyn SignatureVerifier,
}

/// Opaque, cryptographically verified witness proving that an independent verifier outside the
/// management server trust domain attested authorization for
/// `(tenant_id, operation_id, action_id, lease_id, plan_digest, target_id)` within
/// `[issued_at_unix, expires_at_unix)`.
///
/// Constructible exclusively via [`VerifiedIndependentVerifier::verify`]:
///
/// ```compile_fail
/// use munio_execution::connector::VerifiedIndependentVerifier;
///
/// fn cannot_forge(v: VerifiedIndependentVerifier) {
///     let _ = VerifiedIndependentVerifier { ..v };
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedIndependentVerifier {
    tenant_id: TenantId,
    operation_id: String,
    action_id: String,
    lease_id: Option<String>,
    plan_digest: Sha512Digest,
    target_id: String,
    placement: IndependentVerifierPlacement,
    issued_at_unix: u64,
    expires_at_unix: u64,
    policy_decision: PolicyDecision,
}

impl VerifiedIndependentVerifier {
    /// Verify a co-signed [`SignatureDomain::IndependentVerifierAuthorization`] attestation issued
    /// by an independent verifier outside the management server trust domain under non-empty
    /// verifier keys strictly disjoint from non-empty `ctx.disallowed_management_keys` and
    /// `ctx.disallowed_approver_keys`.
    ///
    /// Dedicated domain separation (`IndependentVerifierAuthorization`) combined with exact
    /// canonical-subject equality (`INDEPENDENT_VERIFIER_SUBJECT_TYPE`) and mandatory non-empty
    /// management-key and approver-key exclusion sets prevents cross-role signature reuse.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::IndependentAuthorizationUnavailable`] if `placement` is not
    /// outside the management trust domain, any of `ctx.trusted_keys`,
    /// `ctx.disallowed_management_keys`, or `ctx.disallowed_approver_keys` is empty, or
    /// `ctx.trusted_keys` overlaps `ctx.disallowed_management_keys` or
    /// `ctx.disallowed_approver_keys`;
    /// [`ExecutionError::Validation`] if identifiers or lifetime bounds are invalid;
    /// [`ExecutionError::IntegrityMismatch`] if `envelope.canonical_subject` does not match the
    /// bound parameters; or [`ExecutionError::DeliverySignature`] if co-signature verification
    /// fails.
    #[expect(
        clippy::too_many_arguments,
        reason = "Independent verifier attestation binds tenant, operation, action, optional lease, plan digest, target, placement, validity window, envelope, and verification context"
    )]
    pub fn verify(
        tenant_id: TenantId,
        operation_id: String,
        action_id: String,
        lease_id: Option<String>,
        plan_digest: Sha512Digest,
        target_id: String,
        placement: IndependentVerifierPlacement,
        issued_at_unix: u64,
        expires_at_unix: u64,
        envelope: &CoSignatureEnvelope,
        ctx: &IndependentVerifierAuthContext<'_>,
    ) -> Result<Self, ExecutionError> {
        if ctx.registered_verifiers.is_empty() {
            return Err(ExecutionError::IndependentAuthorizationUnavailable {
                limit_id: LIMIT_AUTH_AGENTLESS,
                reason: "independent verifier requires at least one registered verifier entry",
            });
        }
        if ctx.disallowed_management_keys.is_empty() {
            return Err(ExecutionError::IndependentAuthorizationUnavailable {
                limit_id: LIMIT_AUTH_AGENTLESS,
                reason: "independent verifier requires a non-empty management-server key exclusion set",
            });
        }
        if ctx.disallowed_approver_keys.is_empty() {
            return Err(ExecutionError::IndependentAuthorizationUnavailable {
                limit_id: LIMIT_AUTH_AGENTLESS,
                reason: "independent verifier requires a non-empty tenant-approver key exclusion set",
            });
        }
        let mut matched_keys: Option<&[TrustedComponentKey]> = None;
        for (idx, reg) in ctx.registered_verifiers.iter().enumerate() {
            if !reg.placement.is_outside_management_domain() {
                return Err(ExecutionError::IndependentAuthorizationUnavailable {
                    limit_id: LIMIT_AUTH_AGENTLESS,
                    reason: "registered independent verifier placement must reside outside the management trust domain",
                });
            }
            if reg.trusted_keys.is_empty() {
                return Err(ExecutionError::IndependentAuthorizationUnavailable {
                    limit_id: LIMIT_AUTH_AGENTLESS,
                    reason: "registered independent verifier requires at least one trusted verifier key",
                });
            }
            for earlier in &ctx.registered_verifiers[..idx] {
                if earlier.placement == reg.placement {
                    return Err(ExecutionError::IndependentAuthorizationUnavailable {
                        limit_id: LIMIT_AUTH_AGENTLESS,
                        reason: "duplicate placement entry in registered independent verifiers",
                    });
                }
            }
            for vk in reg.trusted_keys {
                for mk in ctx.disallowed_management_keys {
                    if vk.key_id == mk.key_id || vk.public_key == mk.public_key {
                        return Err(ExecutionError::IndependentAuthorizationUnavailable {
                            limit_id: LIMIT_AUTH_AGENTLESS,
                            reason: "independent verifier key set must be disjoint from management server keys",
                        });
                    }
                }
                for ak in ctx.disallowed_approver_keys {
                    if vk.key_id == ak.key_id || vk.public_key == ak.public_key {
                        return Err(ExecutionError::IndependentAuthorizationUnavailable {
                            limit_id: LIMIT_AUTH_AGENTLESS,
                            reason: "independent verifier key set must be disjoint from tenant approver keys",
                        });
                    }
                }
            }
            if reg.placement == &placement {
                matched_keys = Some(reg.trusted_keys);
            }
        }
        let Some(bound_trusted_keys) = matched_keys else {
            return Err(ExecutionError::IndependentAuthorizationUnavailable {
                limit_id: LIMIT_AUTH_AGENTLESS,
                reason: "claimed independent verifier placement is not registered",
            });
        };
        let expected_subject = encode_independent_verifier_subject(
            &tenant_id,
            &operation_id,
            &action_id,
            lease_id.as_deref(),
            plan_digest,
            &target_id,
            &placement,
            issued_at_unix,
            expires_at_unix,
        )?;
        if envelope.canonical_subject != expected_subject {
            return Err(ExecutionError::IntegrityMismatch(
                "independent verifier canonical subject does not match bound step parameters",
            ));
        }
        let policy_decision = verify_cosignature_envelope_with_policy(
            envelope,
            ctx.crypto_profile,
            SignatureDomain::IndependentVerifierAuthorization,
            ctx.expected_suite,
            ctx.profile_epoch,
            ctx.profile_selection,
            ctx.profile_exception,
            ctx.expected_trust_root,
            ctx.observed_assurance_label,
            bound_trusted_keys,
            ctx.signature_verifier,
        )?;
        Ok(Self {
            tenant_id,
            operation_id,
            action_id,
            lease_id,
            plan_digest,
            target_id,
            placement,
            issued_at_unix,
            expires_at_unix,
            policy_decision,
        })
    }

    /// Owning tenant identifier.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Bound operation identifier.
    #[must_use]
    pub fn operation_id(&self) -> &str {
        &self.operation_id
    }

    /// Bound plan action/step identifier.
    #[must_use]
    pub fn action_id(&self) -> &str {
        &self.action_id
    }

    /// Optional bound execution lease identifier.
    #[must_use]
    pub fn lease_id(&self) -> Option<&str> {
        self.lease_id.as_deref()
    }

    /// Bound canonical plan SHA-512 digest.
    #[must_use]
    pub const fn plan_digest(&self) -> Sha512Digest {
        self.plan_digest
    }

    /// Bound target identifier.
    #[must_use]
    pub fn target_id(&self) -> &str {
        &self.target_id
    }

    /// Verified independent verifier trust-boundary placement.
    #[must_use]
    pub const fn placement(&self) -> &IndependentVerifierPlacement {
        &self.placement
    }

    /// Attestation validity start (Unix seconds).
    #[must_use]
    pub const fn issued_at_unix(&self) -> u64 {
        self.issued_at_unix
    }

    /// Attestation validity end (Unix seconds, exclusive).
    #[must_use]
    pub const fn expires_at_unix(&self) -> u64 {
        self.expires_at_unix
    }

    /// Retained cryptographic policy decision from co-signature verification.
    #[must_use]
    pub const fn policy_decision(&self) -> PolicyDecision {
        self.policy_decision
    }

    /// Validate that this verified attestation matches
    /// `(tenant_id, operation_id, action_id, lease_id, plan_digest, target_id)` and remains active
    /// conservatively across `[now_unix - clock_uncertainty_secs, now_unix +
    /// clock_uncertainty_secs]`.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Lease`] (`ClockUncertaintyOverflow`) on timestamp underflow or
    /// overflow, or [`ExecutionError::IndependentAuthorizationUnavailable`] if bindings or time
    /// bounds fail.
    #[expect(
        clippy::too_many_arguments,
        reason = "Step validation checks tenant, operation, action, optional lease, plan digest, target, clock, and uncertainty"
    )]
    pub fn validate_for_step(
        &self,
        tenant_id: &TenantId,
        operation_id: &str,
        action_id: &str,
        lease_id: Option<&str>,
        plan_digest: Sha512Digest,
        target_id: &str,
        now_unix: u64,
        clock_uncertainty_secs: u64,
    ) -> Result<(), ExecutionError> {
        if self.tenant_id != *tenant_id
            || self.operation_id != operation_id
            || self.action_id != action_id
            || self.lease_id.as_deref() != lease_id
            || self.plan_digest != plan_digest
            || self.target_id != target_id
        {
            return Err(ExecutionError::IndependentAuthorizationUnavailable {
                limit_id: LIMIT_AUTH_AGENTLESS,
                reason: "independent verifier attestation does not match step tenant, operation, action, lease, plan, or target",
            });
        }
        let earliest = now_unix
            .checked_sub(clock_uncertainty_secs)
            .ok_or(ExecutionError::Lease(LeaseError::ClockUncertaintyOverflow))?;
        let latest = now_unix
            .checked_add(clock_uncertainty_secs)
            .ok_or(ExecutionError::Lease(LeaseError::ClockUncertaintyOverflow))?;
        if earliest < self.issued_at_unix || latest >= self.expires_at_unix {
            return Err(ExecutionError::IndependentAuthorizationUnavailable {
                limit_id: LIMIT_AUTH_AGENTLESS,
                reason: "independent verifier attestation is expired or not yet active",
            });
        }
        Ok(())
    }
}

/// Enforce the `LIM-AUTH-AGENTLESS` trust-boundary gate for agentless steps.
///
/// Steps with `impact_class.requires_tenant_quorum()` must supply a cryptographically verified
/// [`VerifiedIndependentVerifier`] located outside the management server trust domain and bound to
/// `(tenant_id, operation_id, action_id, lease_id, plan_digest, target_id)` within its active
/// validity window; otherwise execution fails closed with
/// [`ExecutionError::IndependentAuthorizationUnavailable`] (exit 7). Whenever a verifier witness
/// is supplied, its binding and validity window are verified unconditionally.
///
/// # Errors
///
/// Returns [`ExecutionError::IndependentAuthorizationUnavailable`] if a high-impact step lacks a
/// valid verified independent verifier or if a supplied witness fails binding/window checks, or
/// [`ExecutionError::Lease`] on clock uncertainty overflow.
#[expect(
    clippy::too_many_arguments,
    reason = "Independent verifier gate validates impact class, optional witness, full step binding tuple, clock, and uncertainty"
)]
pub fn enforce_independent_verifier(
    impact_class: ImpactClass,
    verifier: Option<&VerifiedIndependentVerifier>,
    tenant_id: &TenantId,
    operation_id: &str,
    action_id: &str,
    lease_id: Option<&str>,
    plan_digest: Sha512Digest,
    target_id: &str,
    now_unix: u64,
    clock_uncertainty_secs: u64,
) -> Result<(), ExecutionError> {
    if let Some(v) = verifier {
        return v.validate_for_step(
            tenant_id,
            operation_id,
            action_id,
            lease_id,
            plan_digest,
            target_id,
            now_unix,
            clock_uncertainty_secs,
        );
    }
    if !impact_class.requires_tenant_quorum() {
        return Ok(());
    }
    Err(ExecutionError::IndependentAuthorizationUnavailable {
        limit_id: LIMIT_AUTH_AGENTLESS,
        reason: "high-impact agentless step requires a verified independent verifier outside the management trust domain",
    })
}

/// Short-lived credential handle bound strictly to one
/// `(tenant, operation, lease, plan, step, target)` tuple.
///
/// Custom [`fmt::Debug`] always redacts credential material so secret bytes never leak into logs.
#[derive(Clone, PartialEq, Eq)]
pub struct BoundCredential {
    tenant_id: TenantId,
    operation_id: String,
    lease_id: String,
    plan_digest: Sha512Digest,
    step_id: String,
    target_id: String,
    issued_at_unix: u64,
    expires_at_unix: u64,
    material_digest: Sha512Digest,
}

impl fmt::Debug for BoundCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BoundCredential")
            .field("tenant_id", &self.tenant_id)
            .field("operation_id", &self.operation_id)
            .field("lease_id", &self.lease_id)
            .field("step_id", &self.step_id)
            .field("target_id", &self.target_id)
            .field("issued_at_unix", &self.issued_at_unix)
            .field("expires_at_unix", &self.expires_at_unix)
            .field("material_digest", &"[REDACTED]")
            .finish()
    }
}

impl BoundCredential {
    /// Construct a validated step-bound credential handle.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Validation`] if identifiers are malformed or the validity window
    /// is empty/inverted/overlong.
    #[expect(
        clippy::too_many_arguments,
        reason = "Step-bound credential explicitly binds tenant, operation, lease, plan digest, step, target, validity window, and material digest"
    )]
    pub fn new(
        tenant_id: TenantId,
        operation_id: String,
        lease_id: String,
        plan_digest: Sha512Digest,
        step_id: String,
        target_id: String,
        issued_at_unix: u64,
        expires_at_unix: u64,
        material_digest: Sha512Digest,
    ) -> Result<Self, ExecutionError> {
        if tenant_id.is_nil() {
            return Err(ExecutionError::Validation(
                "credential tenant_id must not be the nil UUID",
            ));
        }
        if !is_canonical_identifier(&operation_id) {
            return Err(ExecutionError::Validation(
                "credential operation_id must be a canonical identifier",
            ));
        }
        if !is_canonical_identifier(&lease_id) {
            return Err(ExecutionError::Validation(
                "credential lease_id must be a canonical identifier",
            ));
        }
        if !is_canonical_identifier(&step_id) {
            return Err(ExecutionError::Validation(
                "credential step_id must be a canonical identifier",
            ));
        }
        if !is_canonical_identifier(&target_id) {
            return Err(ExecutionError::Validation(
                "credential target_id must be a canonical identifier",
            ));
        }
        if expires_at_unix <= issued_at_unix {
            return Err(ExecutionError::Validation(
                "credential validity window must satisfy expires_at_unix > issued_at_unix",
            ));
        }
        if expires_at_unix.saturating_sub(issued_at_unix) > MAX_BOUND_CREDENTIAL_LIFETIME_SECS {
            return Err(ExecutionError::Validation(
                "credential validity window exceeds maximum permitted lifetime",
            ));
        }
        Ok(Self {
            tenant_id,
            operation_id,
            lease_id,
            plan_digest,
            step_id,
            target_id,
            issued_at_unix,
            expires_at_unix,
            material_digest,
        })
    }

    /// Bound tenant identifier.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Bound logical operation identifier.
    #[must_use]
    pub fn operation_id(&self) -> &str {
        &self.operation_id
    }

    /// Bound execution lease identifier.
    #[must_use]
    pub fn lease_id(&self) -> &str {
        &self.lease_id
    }

    /// Bound canonical execution plan SHA-512 digest.
    #[must_use]
    pub const fn plan_digest(&self) -> Sha512Digest {
        self.plan_digest
    }

    /// Bound plan step identifier.
    #[must_use]
    pub fn step_id(&self) -> &str {
        &self.step_id
    }

    /// Bound target canonical identifier.
    #[must_use]
    pub fn target_id(&self) -> &str {
        &self.target_id
    }

    /// Verify that this credential is bound to the exact
    /// `(tenant, operation, lease, plan, step, target)` and active at `now_unix`.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::AuthDenied`] if any binding or time-window check fails.
    #[expect(
        clippy::too_many_arguments,
        reason = "Credential verification checks exact tenant, operation, lease, plan digest, step, target, and timestamp bindings"
    )]
    pub fn verify_binding(
        &self,
        tenant_id: &TenantId,
        operation_id: &str,
        lease_id: &str,
        plan_digest: Sha512Digest,
        step_id: &str,
        target_id: &str,
        now_unix: u64,
    ) -> Result<(), ExecutionError> {
        self.verify_binding_with_uncertainty(
            tenant_id,
            operation_id,
            lease_id,
            plan_digest,
            step_id,
            target_id,
            now_unix,
            0,
        )
    }

    /// Verify credential lifetime conservatively across
    /// `[now_unix - clock_uncertainty_secs, now_unix + clock_uncertainty_secs]`.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Lease`] (`ClockUncertaintyOverflow`) on timestamp underflow or
    /// overflow, or [`ExecutionError::AuthDenied`] if the conservative time window falls outside
    /// `[issued_at_unix, expires_at_unix)`.
    pub fn verify_validity_window_with_uncertainty(
        &self,
        now_unix: u64,
        clock_uncertainty_secs: u64,
    ) -> Result<(), ExecutionError> {
        let earliest = now_unix
            .checked_sub(clock_uncertainty_secs)
            .ok_or(ExecutionError::Lease(LeaseError::ClockUncertaintyOverflow))?;
        let latest = now_unix
            .checked_add(clock_uncertainty_secs)
            .ok_or(ExecutionError::Lease(LeaseError::ClockUncertaintyOverflow))?;
        if earliest < self.issued_at_unix || latest >= self.expires_at_unix {
            return Err(ExecutionError::AuthDenied(
                "step-bound credential is expired or not yet active",
            ));
        }
        Ok(())
    }

    /// Verify credential binding and validity conservatively across
    /// `[now_unix - clock_uncertainty_secs, now_unix + clock_uncertainty_secs]`.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Lease`] (`ClockUncertaintyOverflow`) on timestamp underflow or
    /// overflow, or [`ExecutionError::AuthDenied`] if any binding or conservative time-window
    /// check fails.
    #[expect(
        clippy::too_many_arguments,
        reason = "Conservative credential verification checks exact tenant, operation, lease, plan digest, step, target, timestamp, and clock uncertainty"
    )]
    pub fn verify_binding_with_uncertainty(
        &self,
        tenant_id: &TenantId,
        operation_id: &str,
        lease_id: &str,
        plan_digest: Sha512Digest,
        step_id: &str,
        target_id: &str,
        now_unix: u64,
        clock_uncertainty_secs: u64,
    ) -> Result<(), ExecutionError> {
        if self.tenant_id != *tenant_id
            || self.operation_id != operation_id
            || self.lease_id != lease_id
            || self.plan_digest != plan_digest
            || self.step_id != step_id
            || self.target_id != target_id
        {
            return Err(ExecutionError::AuthDenied(
                "credential is not bound to this tenant, operation, lease, plan, step, and target",
            ));
        }
        self.verify_validity_window_with_uncertainty(now_unix, clock_uncertainty_secs)
    }

    /// Unix timestamp (seconds) when this bound credential becomes active.
    #[must_use]
    pub const fn issued_at_unix(&self) -> u64 {
        self.issued_at_unix
    }

    /// Unix timestamp (seconds) when this bound credential expires.
    #[must_use]
    pub const fn expires_at_unix(&self) -> u64 {
        self.expires_at_unix
    }

    /// Digest identifying the bound credential material without exposing raw secret bytes.
    #[must_use]
    pub const fn material_digest(&self) -> Sha512Digest {
        self.material_digest
    }
}

/// Typed step input delivered to an [`AgentlessConnector`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentlessStepInput {
    /// Target canonical identifier (must equal the verified plan action target).
    pub target_id: String,
    /// Step identifier within the plan (must equal the verified plan action identifier).
    pub step_id: String,
    /// Step impact classification.
    pub impact_class: ImpactClass,
    /// Canonical plan SHA-512 digest.
    pub plan_digest: Sha512Digest,
    /// Delivery-authenticated sealed-envelope references required iff the consumed permit
    /// originated from a sealed work item.
    pub sealed_refs: Option<VerifiedSealedEnvelopeRefs>,
}

/// Deterministic outcome returned by [`AgentlessConnector::execute_step`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ConnectorStepResult {
    /// Remote action finished and is ready for independent postcondition verification.
    Applied {
        /// SHA-512 digest of the remote step output evidence.
        evidence_digest: Sha512Digest,
    },
    /// Remote action initiated a planned host reboot before completion; the orchestrator
    /// durably persists a [`RebootCheckpoint`] and transitions to
    /// [`ExecutionState::AwaitingReboot`] until [`resume_agentless_reboot`] observes a changed
    /// host boot identity on a newly verified connector session.
    RebootRequired {
        /// Authenticated pre-reboot host boot identity digest observed on the active session.
        pre_reboot_boot_digest: Sha512Digest,
    },
    /// Remote action failed deterministically prior to postcondition verification.
    Failed,
    /// Transport connection was interrupted mid-flight; executor must record `Unknown`.
    ConnectionLost,
}

/// Authenticated post-reboot host observation returned by
/// [`AgentlessConnector::probe_boot_identity`] on a newly acquired and verified connector session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RebootBootObservation {
    /// Authenticated host boot identity digest observed on the live session.
    pub boot_digest: Sha512Digest,
    /// `true` iff the target host state proves the step's remote action already took effect
    /// before or during the reboot (resuming straight into [`ExecutionState::Verifying`] and
    /// latching [`DestructiveEffectStatus::Applied`] for destructive steps); `false` iff the
    /// reboot was a prerequisite and the step action must still be executed
    /// ([`ExecutionState::Running`]).
    pub effect_already_applied: bool,
}

/// Deterministic postcondition verification outcome returned by
/// [`AgentlessConnector::verify_postcondition`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PostconditionResult {
    /// Independent postconditions verified.
    Verified {
        /// SHA-512 digest of the postcondition verification evidence.
        evidence_digest: Sha512Digest,
    },
    /// Independent postconditions failed.
    Failed,
    /// Connection lost while verifying postconditions; executor must record `Unknown`.
    ConnectionLost,
}

/// Pluggable trait implemented by concrete WinRM and SSH agentless connectors.
pub trait AgentlessConnector {
    /// Opaque active session handle created by [`Self::acquire`] and released by [`Self::release`].
    type Session;

    /// Transport handled by this connector implementation.
    fn transport(&self) -> ConnectorTransport;

    /// Acquire a remote session after [`VerifiedTransportAppraisal`] and [`BoundCredential`]
    /// checks have passed.
    ///
    /// # Security Contract
    ///
    /// Concrete implementations MUST verify the remote peer's pinned host/server identity
    /// (`appraisal.pinned_host_identity()`) and enforce `appraisal.admitted_tls_groups()`,
    /// `appraisal.admitted_ssh_kex()`, and `appraisal.legacy_algorithm_allowlist()` **during** the
    /// transport handshake before transmitting any `credential` material over the wire.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Connector`] on session establishment failure.
    fn acquire(
        &mut self,
        appraisal: &VerifiedTransportAppraisal,
        credential: &BoundCredential,
    ) -> Result<Self::Session, ExecutionError>;

    /// Inspect the concrete transport properties actually negotiated on `session` so
    /// [`execute_agentless_step`] can re-verify endpoint, host-key pinning, PQ floor, and legacy
    /// algorithm bounds immediately after [`Self::acquire`] and before [`ExecutionEvent::Start`].
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Connector`] if negotiated session parameters cannot be read.
    fn negotiated_properties(
        &self,
        session: &Self::Session,
    ) -> Result<NegotiatedTransportProperties, ExecutionError>;

    /// Execute a single typed step on the acquired session.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Connector`] on unrecoverable local connector error.
    fn execute_step(
        &mut self,
        session: &mut Self::Session,
        input: &AgentlessStepInput,
    ) -> Result<ConnectorStepResult, ExecutionError>;

    /// Verify step postconditions independently on the acquired session.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Connector`] on unrecoverable local connector error.
    fn verify_postcondition(
        &mut self,
        session: &mut Self::Session,
        input: &AgentlessStepInput,
    ) -> Result<PostconditionResult, ExecutionError>;

    /// Probe an authenticated post-reboot session for the host's current boot identity and
    /// whether the step's remote action already took effect before or during the reboot.
    ///
    /// Connectors that do not support reboot-spanning steps inherit this fail-closed default.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Connector`] if post-reboot boot-identity probing is unsupported
    /// or fails on the live session.
    fn probe_boot_identity(
        &mut self,
        _session: &mut Self::Session,
        _input: &AgentlessStepInput,
    ) -> Result<RebootBootObservation, ExecutionError> {
        Err(ExecutionError::Connector(
            "connector does not support post-reboot boot-identity probing",
        ))
    }

    /// Release the remote session and zeroize session-scoped credentials.
    fn release(&mut self, session: Self::Session);
}

/// Runtime horizon, executor identity, monotonic epoch floors, and safety-gate context evaluated
/// at permit consumption and re-checked immediately prior to connector acquisition and step
/// execution.
#[derive(Clone, Copy)]
pub struct DispatchHorizonContext<'a> {
    /// Canonical identifier of the local executor executing the step.
    pub local_executor_id: &'a str,
    /// Current local clock timestamp (Unix seconds).
    pub now_unix: u64,
    /// Conservative symmetric clock uncertainty in whole seconds.
    pub clock_uncertainty_secs: u64,
    /// Whether the executor is currently offline relative to the authority.
    pub offline: bool,
    /// Elapsed offline duration in seconds.
    pub offline_elapsed_secs: u64,
    /// Optional external horizon (`min(plan_expiry, window_end, safety_expiry)`).
    pub external_horizon_unix: Option<u64>,
    /// Independently trusted minimum campaign epoch maintained by the local executor.
    pub min_campaign_epoch: u64,
    /// Independently trusted minimum recovery generation maintained by the local executor.
    pub min_recovery_generation: u64,
    /// Independently trusted maximum lease validity duration enforced locally (clamped to
    /// [`crate::aggregates::MAX_EXECUTION_LEASE_DURATION_SECS`]).
    pub max_lease_duration_secs: u64,
    /// Live safety-gate verdict evaluated at dispatch time.
    pub safety_verdict: SafetyGateVerdict,
}

impl DispatchHorizonContext<'_> {
    /// Return the effective maximum lease duration ceiling clamped to
    /// [`MAX_EXECUTION_LEASE_DURATION_SECS`].
    #[must_use]
    pub fn effective_max_lease_duration_secs(&self) -> u64 {
        self.max_lease_duration_secs
            .min(MAX_EXECUTION_LEASE_DURATION_SECS)
    }
}

/// Owned runtime horizon, executor identity, monotonic epoch floors, and safety-gate snapshot
/// sampled from a trusted [`DispatchContextProvider`].
///
/// Intentionally does **not** implement [`DispatchContextProvider`] so production callers cannot
/// pass a static snapshot to satisfy live pre- and post-acquire re-sampling:
///
/// ```compile_fail
/// use munio_execution::connector::{DispatchContextProvider, DispatchHorizonSnapshot};
///
/// fn requires_live_provider<P: DispatchContextProvider>(_p: &mut P) {}
///
/// fn cannot_use_static_snapshot(mut snap: DispatchHorizonSnapshot) {
///     requires_live_provider(&mut snap);
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DispatchHorizonSnapshot {
    /// Canonical identifier of the local executor executing the step.
    pub local_executor_id: String,
    /// Current local clock timestamp (Unix seconds).
    pub now_unix: u64,
    /// Conservative symmetric clock uncertainty in whole seconds.
    pub clock_uncertainty_secs: u64,
    /// Whether the executor is currently offline relative to the authority.
    pub offline: bool,
    /// Elapsed offline duration in seconds.
    pub offline_elapsed_secs: u64,
    /// Optional external horizon (`min(plan_expiry, window_end, safety_expiry)`).
    pub external_horizon_unix: Option<u64>,
    /// Independently trusted minimum campaign epoch maintained by the local executor.
    pub min_campaign_epoch: u64,
    /// Independently trusted minimum recovery generation maintained by the local executor.
    pub min_recovery_generation: u64,
    /// Independently trusted governance epoch floors (trust, revocation, profile, keyset, and
    /// recovery generation) sampled live for transport exception re-validation.
    pub min_epochs: TrustedEpochFloors,
    /// Independently trusted maximum lease validity duration enforced locally.
    pub max_lease_duration_secs: u64,
    /// Live safety-gate verdict evaluated at sample time.
    pub safety_verdict: SafetyGateVerdict,
}

impl DispatchHorizonSnapshot {
    /// Borrow this owned snapshot as a [`DispatchHorizonContext`].
    #[must_use]
    pub fn as_context(&self) -> DispatchHorizonContext<'_> {
        DispatchHorizonContext {
            local_executor_id: &self.local_executor_id,
            now_unix: self.now_unix,
            clock_uncertainty_secs: self.clock_uncertainty_secs,
            offline: self.offline,
            offline_elapsed_secs: self.offline_elapsed_secs,
            external_horizon_unix: self.external_horizon_unix,
            min_campaign_epoch: self.min_campaign_epoch,
            min_recovery_generation: self.min_recovery_generation,
            max_lease_duration_secs: self.max_lease_duration_secs,
            safety_verdict: self.safety_verdict,
        }
    }
}

/// Trusted live clock, offline-budget, epoch-floor, and safety-gate provider sampled immediately
/// before session acquisition and again immediately before remote step execution.
pub trait DispatchContextProvider {
    /// Sample a fresh live [`DispatchHorizonSnapshot`] from the executor's trusted clock and
    /// safety-gate subsystem.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError`] (typically [`ExecutionError::SafetyUnknown`]) if live clock or
    /// safety state cannot be read reliably.
    fn sample_dispatch_context(&mut self) -> Result<DispatchHorizonSnapshot, ExecutionError>;
}

/// Operation-level key binding a single verified plan authorization (and its optional consumed
/// hardware quorum) to every approved action within `(tenant_id, operation_id, plan_digest)`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OperationAuthorizationKey {
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Logical operation identifier.
    pub operation_id: String,
    /// Canonical compiled plan SHA-512 digest.
    pub plan_digest: Sha512Digest,
}

/// Durability phase of an [`OperationAuthorizationRecord`] across quorum replay consumption.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OperationAuthorizationStatus {
    /// Staged durably prior to consuming the tenant hardware quorum replay key; execution remains
    /// forbidden until finalized after quorum consumption succeeds.
    Pending,
    /// Quorum consumption (when required) succeeded and this operation authorization is committed
    /// for execution across all approved plan actions.
    Committed,
}

/// Default crash-recovery TTL (`5` minutes) for uncommitted step-permit reservations in
/// [`ExecutionPermitLedger`].
pub const DEFAULT_STEP_PERMIT_RESERVATION_TTL_SECS: u64 = 300;

/// Representation-opaque, strictly monotonic fencing identity returned when reserving a step
/// permit or destructive-effect guard, fencing subsequent commit and release operations against
/// stale attempts after expiration, sweep, and replacement.
///
/// **Trust contract:** `PermitReservationToken` is a monotonic fencing identity, **not** a secret
/// or unforgeable cryptographic capability. [`Self::new`] and [`Self::generation`] are
/// intentionally public so durable [`ExecutionPermitLedger`] implementations can persist and
/// rehydrate reservation tokens across restarts. Fencing correctness relies on exact equality
/// against the active stored token for a reservation key, not on token secrecy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PermitReservationToken(u64);

impl PermitReservationToken {
    /// Construct a reservation token from a strictly positive monotonic generation (`>= 1`).
    ///
    /// Intended for ledger implementations rehydrating persisted reservation tokens or allocating
    /// monotonic fencing generations.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Validation`] if `generation == 0`.
    pub const fn new(generation: u64) -> Result<Self, ExecutionError> {
        if generation == 0 {
            return Err(ExecutionError::Validation(
                "permit reservation token generation must be positive",
            ));
        }
        Ok(Self(generation))
    }

    /// Return the underlying positive monotonic generation.
    #[must_use]
    pub const fn generation(self) -> u64 {
        self.0
    }
}

/// Durable lease-like ownership metadata recorded alongside an uncommitted step-permit
/// reservation so crashed executors do not strand permits permanently.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepPermitReservation {
    /// Canonical identifier of the executor that owns this uncommitted reservation.
    pub owner_executor_id: String,
    /// Authoritative timestamp (Unix seconds) when the reservation was acquired.
    pub reserved_at_unix: u64,
    /// Authoritative expiration timestamp (Unix seconds) after which an uncommitted reservation
    /// may be reclaimed by [`ExecutionPermitLedger::sweep_expired_reservations`].
    pub expires_at_unix: u64,
}

/// Durable operation-level authorization record persisted via a two-phase durable staging protocol
/// (`Pending` -> quorum consumption -> `Committed`), authorizing subsequent distinct actions in
/// the same `(tenant_id, operation_id, plan_digest)` and enabling idempotent recovery after
/// transient persistence faults without deleting or rolling back [`ReplayStore`] entries.
///
/// **Retention-horizon invariant:** durable [`ReplayStore`] implementations MUST retain every
/// consumed `quorum_replay_key` for at least the full active lifetime of any committed
/// [`OperationAuthorizationRecord`] referencing it (from `quorum_consumed_at_unix` until the
/// operation's `auth_bounds` expire and no further steps can execute).
#[derive(Clone, PartialEq, Eq)]
pub struct OperationAuthorizationRecord {
    /// Operation-level binding key.
    pub key: OperationAuthorizationKey,
    /// Verified effective impact class of the plan.
    pub impact_class: ImpactClass,
    /// Retained signed authorization validity bounds.
    pub auth_bounds: SignedAuthorizationBounds,
    /// Complete authenticated map of approved plan actions (`action_id -> VerifiedPlanAction`).
    pub approved_actions: BTreeMap<String, VerifiedPlanAction>,
    /// Replay key of the consumed hardware quorum (present iff quorum was required or supplied).
    pub quorum_replay_key: Option<ReplayKey>,
    /// Authoritative timestamp (Unix seconds) when `quorum_replay_key` was durably consumed and
    /// committed (`Some` iff `status == Committed && quorum_replay_key.is_some()`).
    pub quorum_consumed_at_unix: Option<u64>,
    /// Durability phase (`Pending` until quorum consumption and finalization both succeed).
    pub status: OperationAuthorizationStatus,
}

impl Drop for OperationAuthorizationRecord {
    fn drop(&mut self) {
        while let Some((mut action_id, _action)) = self.approved_actions.pop_first() {
            zeroize_string(&mut action_id);
        }
    }
}

impl fmt::Debug for OperationAuthorizationRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OperationAuthorizationRecord")
            .field("key", &self.key)
            .field("impact_class", &self.impact_class)
            .field("auth_bounds", &self.auth_bounds)
            .field("approved_action_count", &self.approved_actions.len())
            .field("approved_actions", &"<redacted>")
            .field("quorum_replay_key", &self.quorum_replay_key)
            .field("quorum_consumed_at_unix", &self.quorum_consumed_at_unix)
            .field("status", &self.status)
            .finish()
    }
}

/// Replay key uniquely identifying a single consumed execution step permit.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StepPermitReplayKey {
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Logical operation identifier.
    pub operation_id: String,
    /// Step identifier within the plan.
    pub step_id: String,
    /// Approved target identifier bound into the plan action and delivery envelope.
    pub target_id: String,
    /// Canonical compiled plan SHA-512 digest.
    pub plan_digest: Sha512Digest,
    /// Execution lease identifier bound into the delivery envelope.
    pub lease_id: String,
}

/// Lease-independent durable key identifying a single logical action's destructive-effect guard
/// and reconciliation history across leases, executor restarts, and recovery attempts.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ActionEffectKey {
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Logical operation identifier.
    pub operation_id: String,
    /// Action/step identifier within the plan.
    pub action_id: String,
    /// Approved target identifier bound into the plan action.
    pub target_id: String,
    /// Canonical compiled plan SHA-512 digest.
    pub plan_digest: Sha512Digest,
}

/// Returns `true` when an execution step requires the lease-independent durable effect guard
/// (`ActionEffectKey` + reconciliation witness before any retry): all
/// [`OperationStepKind::Destructive`] steps and all quorum-gated high-impact classes
/// ([`ImpactClass::requires_tenant_quorum`]).
#[must_use]
pub(crate) const fn requires_action_effect_guard(
    step_kind: OperationStepKind,
    impact_class: ImpactClass,
) -> bool {
    matches!(step_kind, OperationStepKind::Destructive) || impact_class.requires_tenant_quorum()
}

/// Durable reconciliation decision persisted in [`ExecutionPermitLedger`] after verifying a
/// [`VerifiedReconciliationWitness`] proving an uncertain attempt did not mutate the target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconciliationDecisionRecord {
    /// Positive attempt number reconciled as not applied.
    pub attempt: u32,
    /// Lease identifier of the reconciled attempt (empty for non-destructive attempts without a
    /// destructive-effect lease binding).
    pub lease_id: String,
    /// SHA-512 digest of the cryptographically verified reconciliation evidence payload.
    pub evidence_digest: Sha512Digest,
    /// Timestamp (Unix seconds) when the reconciliation decision was recorded.
    pub recorded_at_unix: u64,
}

/// Monotonic durable progress watermark persisted in [`ExecutionPermitLedger`] alongside
/// permit-backed [`ExecutionRuntime`] transitions so stale, rolled-back, or rewritten snapshots
/// are rejected fail-closed on rehydration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeProgressWatermark {
    /// Highest recorded execution attempt number.
    pub attempt: u32,
    /// Highest recorded transition history length for `attempt`.
    pub history_len: usize,
    /// Lifecycle state recorded at `(attempt, history_len)`.
    pub last_state: ExecutionState,
    /// Domain-separated SHA-512 digest over `(initial_state, initial_attempt, history)` computed
    /// via [`crate::runtime::compute_runtime_history_digest`].
    pub history_digest: Sha512Digest,
}

/// Lease-independent durable destructive-effect guard record maintained by
/// [`ExecutionPermitLedger`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DestructiveEffectRecord {
    /// Lease-independent action identity.
    pub key: ActionEffectKey,
    /// Current durable destructive-effect status (`PotentiallyApplied`, `Applied`, `Completed`, or
    /// `NotStarted` exclusively after a verified reconciliation or pre-start abort clears an
    /// attempt).
    pub status: DestructiveEffectStatus,
    /// Monotonic count of committed destructive attempts (starts at 1).
    pub committed_attempts: u32,
    /// Lease identifier of the latest committed destructive permit.
    pub active_lease_id: String,
    /// Whether an [`ExecutionRuntime`] has already been bound for `active_lease_id`.
    pub runtime_bound: bool,
    /// Durable monotonic marker set immediately prior to [`ExecutionEvent::Start`] so stale
    /// pre-`Start` runtime snapshots are rejected after execution starts.
    pub execution_started: bool,
    /// Attempt numbers aborted strictly prior to [`ExecutionEvent::Start`] (before any target
    /// mutation could occur), permitting recovery under a fresh lease without requiring an
    /// uncertain-outcome reconciliation witness.
    pub prestart_aborted_attempts: BTreeSet<u32>,
    /// Ordered durable log of cryptographically verified reconciliation decisions.
    pub reconciliations: Vec<ReconciliationDecisionRecord>,
}

const fn destructive_status_rank(status: DestructiveEffectStatus) -> u8 {
    match status {
        DestructiveEffectStatus::NotStarted => 0,
        DestructiveEffectStatus::PotentiallyApplied => 1,
        DestructiveEffectStatus::Applied => 2,
        DestructiveEffectStatus::Completed => 3,
    }
}

/// Durable or in-memory atomic ledger coordinating operation-scoped quorum authorizations,
/// per-step single-use permit reservations/commits, lease-independent destructive-effect guards,
/// and verified reconciliation decisions across multi-action plans and crash recovery.
///
/// **Crash-recovery & retention obligations for durable implementations:**
/// - Uncommitted step-permit and destructive-effect reservations MUST be bounded by an explicit
///   expiration TTL ([`StepPermitReservation`]) and reclaimed via [`Self::sweep_expired_reservations`]
///   without ever modifying committed step permits or committed destructive-effect guards.
/// - Any paired [`ReplayStore`] MUST retain consumed quorum replay entries across the full
///   lifetime of committed [`OperationAuthorizationRecord`]s referencing them.
pub trait ExecutionPermitLedger {
    /// Look up an existing durable operation-level authorization record.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError`] if the durable ledger cannot be queried.
    fn get_operation_authorization(
        &self,
        key: &OperationAuthorizationKey,
    ) -> Result<Option<OperationAuthorizationRecord>, ExecutionError>;

    /// Stage a durable [`OperationAuthorizationStatus::Pending`] record for `record.key` BEFORE
    /// consuming any replay key in [`ReplayStore`].
    ///
    /// Must be idempotent when an identical `Pending` record is already stored, and fail closed
    /// with [`ExecutionError::Validation`] if `record.status != Pending` or
    /// [`ExecutionError::Conflict`] if a conflicting or already-committed record exists.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Validation`], [`ExecutionError::Conflict`], or a persistence
    /// [`ExecutionError`].
    fn stage_pending_operation_authorization(
        &mut self,
        record: OperationAuthorizationRecord,
    ) -> Result<(), ExecutionError>;

    /// Atomically promote a staged [`OperationAuthorizationStatus::Pending`] record for `key` to
    /// [`OperationAuthorizationStatus::Committed`] once quorum replay consumption succeeds,
    /// recording `quorum_consumed_at_unix` (`Some` iff the staged record carries a
    /// `quorum_replay_key`).
    ///
    /// Must be idempotent if `key` is already `Committed` with the same `quorum_consumed_at_unix`,
    /// and fail closed with [`ExecutionError::Conflict`] if no record exists or conflicts, or
    /// [`ExecutionError::Validation`] if `quorum_consumed_at_unix` presence disagrees with
    /// `quorum_replay_key`.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Validation`] or [`ExecutionError::Conflict`] if `key` was not
    /// staged, conflicts, or persistence fails.
    fn finalize_operation_authorization(
        &mut self,
        key: &OperationAuthorizationKey,
        quorum_consumed_at_unix: Option<u64>,
    ) -> Result<(), ExecutionError>;

    /// Atomically check-and-reserve `key` with explicit executor ownership and expiration TTL
    /// (`reservation.expires_at_unix > reservation.reserved_at_unix`), returning a unique monotonic
    /// [`PermitReservationToken`] that fences subsequent commit and release calls against stale
    /// attempts after expiration, sweep, and replacement.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Validation`] if `reservation.owner_executor_id` is non-canonical
    /// or `reservation.expires_at_unix <= reservation.reserved_at_unix`, or
    /// [`ExecutionError::Conflict`] if `key` is already reserved or committed.
    fn reserve_step_permit_owned(
        &mut self,
        key: &StepPermitReplayKey,
        reservation: StepPermitReservation,
    ) -> Result<PermitReservationToken, ExecutionError>;

    /// Inspect the active uncommitted [`StepPermitReservation`] for `key`, if any.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError`] if the durable ledger cannot be queried.
    fn get_step_permit_reservation(
        &self,
        key: &StepPermitReplayKey,
    ) -> Result<Option<StepPermitReservation>, ExecutionError>;

    /// Reclaim uncommitted step-permit and destructive-effect reservations whose
    /// `expires_at_unix <= now_unix`, returning the total number of expired uncommitted
    /// reservations removed (step-permit reservations plus destructive-effect reservations).
    ///
    /// Implementations MUST NEVER alter or delete committed step permits, committed
    /// destructive-effect guards, or durable operation authorization records.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError`] if durable sweep persistence fails.
    fn sweep_expired_reservations(&mut self, now_unix: u64) -> Result<usize, ExecutionError>;

    /// Atomically verify `token` and `expires_at_unix > now_unix`, then transition the active
    /// reservation for `key` into a permanently committed step permit.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Conflict`] if `key` is not reserved, `token` does not match the
    /// active reservation, the reservation has expired (`expires_at_unix <= now_unix`), or
    /// persistence fails.
    fn commit_step_permit(
        &mut self,
        key: &StepPermitReplayKey,
        token: PermitReservationToken,
        now_unix: u64,
    ) -> Result<(), ExecutionError>;

    /// Release an uncommitted reservation for `key` ONLY if its active reservation identity matches
    /// `token` (permitting a caller to clean up its own expired reservation while never disturbing
    /// a replacement reservation).
    ///
    /// Implementations MUST NEVER uncommit an already committed step permit or delete a durable
    /// [`OperationAuthorizationRecord`].
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError`] if releasing the durable reservation fails.
    fn release_step_permit_reservation(
        &mut self,
        key: &StepPermitReplayKey,
        token: PermitReservationToken,
    ) -> Result<(), ExecutionError>;

    /// Return `true` iff `key` has been permanently committed in this ledger.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError`] if the durable ledger cannot be queried.
    fn is_step_permit_committed(&self, key: &StepPermitReplayKey) -> Result<bool, ExecutionError>;

    /// Look up the lease-independent durable destructive-effect guard for `key`.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError`] if the durable ledger cannot be queried.
    fn get_destructive_effect(
        &self,
        key: &ActionEffectKey,
    ) -> Result<Option<DestructiveEffectRecord>, ExecutionError>;

    /// Atomically reserve the lease-independent destructive-effect guard for `key` under
    /// `lease_id` with explicit TTL bounds (`expires_at_unix > reserved_at_unix`), returning a
    /// unique monotonic [`PermitReservationToken`] that fences subsequent commit and release calls.
    ///
    /// Must fail closed with [`ExecutionError::Conflict`] if `key` is already reserved, has an
    /// active/uncertain/applied/completed effect (`status.blocks_reexecution()`), or lacks a
    /// verified durable reconciliation decision for the prior committed attempt.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Validation`] if identifiers are non-canonical or
    /// `expires_at_unix <= reserved_at_unix`, or [`ExecutionError::Conflict`] if re-execution is
    /// forbidden or already reserved.
    fn reserve_destructive_effect(
        &mut self,
        key: &ActionEffectKey,
        lease_id: &str,
        reserved_at_unix: u64,
        expires_at_unix: u64,
    ) -> Result<PermitReservationToken, ExecutionError>;

    /// Atomically verify `(lease_id, token)` and `expires_at_unix > now_unix`, then commit a
    /// reserved destructive-effect guard for `key`, latching
    /// [`DestructiveEffectStatus::PotentiallyApplied`] independently of the lease.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Conflict`] if `(key, lease_id, token)` was not reserved, has
    /// expired (`expires_at_unix <= now_unix`), or invariant checks fail.
    fn commit_destructive_effect(
        &mut self,
        key: &ActionEffectKey,
        lease_id: &str,
        token: PermitReservationToken,
        now_unix: u64,
    ) -> Result<DestructiveEffectRecord, ExecutionError>;

    /// Atomically verify both reservation tokens and expiration bounds against `now_unix`, then
    /// commit both a reserved step permit (`permit_key`) and its reserved lease-independent
    /// destructive-effect guard (`effect_key`, `lease_id`) in a single durable transaction so a
    /// crash or persistence fault cannot commit one without the other.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Conflict`] if either reservation is missing, token-mismatched,
    /// expired (`expires_at_unix <= now_unix`), or invariant checks fail, or another
    /// [`ExecutionError`] if durable persistence fails.
    fn commit_step_permit_and_destructive_effect(
        &mut self,
        permit_key: &StepPermitReplayKey,
        permit_token: PermitReservationToken,
        effect_key: &ActionEffectKey,
        lease_id: &str,
        effect_token: PermitReservationToken,
        now_unix: u64,
    ) -> Result<DestructiveEffectRecord, ExecutionError>;

    /// Release an uncommitted destructive-effect reservation ONLY if its active reservation matches
    /// `(key, lease_id, token)` (permitting cleanup of an attempt's own expired reservation while
    /// never disturbing a replacement reservation).
    ///
    /// Implementations MUST NEVER clear or downgrade an already committed destructive-effect
    /// record.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError`] if releasing the durable reservation fails.
    fn release_destructive_effect_reservation(
        &mut self,
        key: &ActionEffectKey,
        lease_id: &str,
        token: PermitReservationToken,
    ) -> Result<(), ExecutionError>;

    /// Consult and bind the durable destructive-effect guard for `(key, lease_id)` during
    /// [`ExecutionRuntime::from_permit`], failing closed if no guard exists, the lease is stale,
    /// the effect is already irreversible (`Applied`/`Completed`), a runtime was already bound for
    /// `lease_id`, or any prior attempt lacks a verified durable reconciliation record.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Conflict`] or [`ExecutionError::AuthDenied`] if the durable
    /// guard rejects runtime construction.
    fn bind_destructive_runtime(
        &mut self,
        key: &ActionEffectKey,
        lease_id: &str,
    ) -> Result<DestructiveEffectRecord, ExecutionError>;

    /// Durably verify and latch `execution_started = true` immediately prior to
    /// [`ExecutionEvent::Start`] on a destructive runtime.
    ///
    /// Must require guard status [`DestructiveEffectStatus::PotentiallyApplied`],
    /// `runtime_bound`, matching `active_lease_id == lease_id`, `committed_attempts == attempt`,
    /// and `!execution_started`.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Validation`] if identifiers are malformed or
    /// [`ExecutionError::Conflict`] if the durable guard blocks starting execution.
    fn mark_destructive_started(
        &mut self,
        key: &ActionEffectKey,
        lease_id: &str,
        attempt: u32,
    ) -> Result<(), ExecutionError>;

    /// Clear a [`DestructiveEffectStatus::PotentiallyApplied`] guard back to
    /// [`DestructiveEffectStatus::NotStarted`] and record `committed_attempts` in
    /// `prestart_aborted_attempts` when an attempt aborts strictly BEFORE
    /// [`ExecutionEvent::Start`] (`!execution_started`).
    ///
    /// Must strictly refuse once `execution_started` is `true` or the status is irreversible.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Validation`] if identifiers are malformed or
    /// [`ExecutionError::Conflict`] if the attempt already started or the lease mismatches.
    fn abort_destructive_prestart(
        &mut self,
        key: &ActionEffectKey,
        lease_id: &str,
    ) -> Result<(), ExecutionError>;

    /// Monotonically advance the durable destructive-effect guard for `(key, lease_id)` to
    /// [`DestructiveEffectStatus::Applied`] or [`DestructiveEffectStatus::Completed`].
    ///
    /// Must reject downgrades, `NotStarted`, mismatched `lease_id`, or unknown keys.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Conflict`] if the transition is not a valid monotonic advance.
    fn advance_destructive_effect(
        &mut self,
        key: &ActionEffectKey,
        lease_id: &str,
        status: DestructiveEffectStatus,
    ) -> Result<(), ExecutionError>;

    /// Durably record a cryptographically verified [`VerifiedReconciliationWitness`] for `key`.
    ///
    /// For destructive actions, transitions an uncertain
    /// [`DestructiveEffectStatus::PotentiallyApplied`] record matching `witness.attempt()` back
    /// to [`DestructiveEffectStatus::NotStarted`] so a fresh lease may be authorized; strictly
    /// rejects irreversible (`Applied`/`Completed`) records.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::AuthDenied`] if the witness does not match `key`, the durable
    /// operation authorization, or the latest committed attempt, or [`ExecutionError::Conflict`]
    /// if the effect is irreversible, not uncertain, or already reconciled.
    fn record_reconciliation_decision(
        &mut self,
        key: &ActionEffectKey,
        witness: &VerifiedReconciliationWitness,
        recorded_at_unix: u64,
    ) -> Result<ReconciliationDecisionRecord, ExecutionError>;

    /// Look up a durable verified reconciliation decision for a destructive `(key, attempt)`.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError`] if the durable ledger cannot be queried.
    fn get_reconciliation_decision(
        &self,
        key: &ActionEffectKey,
        attempt: u32,
    ) -> Result<Option<ReconciliationDecisionRecord>, ExecutionError>;

    /// Look up a durable verified reconciliation decision for a non-destructive lease-scoped
    /// `(step_key, attempt)`.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError`] if the durable ledger cannot be queried.
    fn get_step_reconciliation_decision(
        &self,
        key: &StepPermitReplayKey,
        attempt: u32,
    ) -> Result<Option<ReconciliationDecisionRecord>, ExecutionError>;

    /// Monotonically record the latest durable [`RuntimeProgressWatermark`] for a committed step
    /// permit so rolled-back or stale [`crate::runtime::ExecutionRuntimeSnapshot`] payloads are
    /// rejected on rehydration.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Conflict`] if `key` is not a committed step permit or if
    /// `watermark` regresses relative to the stored watermark.
    fn record_runtime_progress(
        &mut self,
        key: &StepPermitReplayKey,
        watermark: RuntimeProgressWatermark,
    ) -> Result<(), ExecutionError>;

    /// Look up the durable [`RuntimeProgressWatermark`] for `key`.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError`] if the durable ledger cannot be queried.
    fn get_runtime_progress(
        &self,
        key: &StepPermitReplayKey,
    ) -> Result<Option<RuntimeProgressWatermark>, ExecutionError>;

    /// Durably record an active [`RebootCheckpoint`] for `key` prior to entering
    /// [`ExecutionState::AwaitingReboot`].
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Validation`] if `checkpoint` fields are invalid or
    /// [`ExecutionError::Conflict`] if `key` is uncommitted or already has an active checkpoint.
    fn record_reboot_checkpoint(
        &mut self,
        key: &StepPermitReplayKey,
        checkpoint: RebootCheckpoint,
    ) -> Result<(), ExecutionError>;

    /// Look up the active durable [`RebootCheckpoint`] for `key`.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError`] if the durable ledger cannot be queried.
    fn get_reboot_checkpoint(
        &self,
        key: &StepPermitReplayKey,
    ) -> Result<Option<RebootCheckpoint>, ExecutionError>;

    /// Durably clear the active [`RebootCheckpoint`] matching `(key, checkpoint_id)` upon
    /// post-reboot resume or exit from [`ExecutionState::AwaitingReboot`].
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Conflict`] if no active checkpoint exists or `checkpoint_id`
    /// mismatches.
    fn clear_reboot_checkpoint(
        &mut self,
        key: &StepPermitReplayKey,
        checkpoint_id: &str,
    ) -> Result<(), ExecutionError>;

    /// Atomically validate and commit all durable side effects associated with a permit-backed
    /// [`ExecutionRuntime`] state transition: optional destructive-effect mutation (start,
    /// irreversible advance, or verified reconciliation), optional reboot-checkpoint record or
    /// clear, and monotonic [`RuntimeProgressWatermark`] advancement.
    ///
    /// Implementations MUST validate every precondition before mutating durable state so a
    /// persistence fault or invariant failure leaves zero partial durable mutations behind.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::AuthDenied`], [`ExecutionError::Validation`], or
    /// [`ExecutionError::Conflict`] if any component of `commit` fails validation or durable
    /// persistence fails.
    fn commit_runtime_transition(
        &mut self,
        commit: RuntimeTransitionCommit<'_>,
    ) -> Result<Option<ReconciliationDecisionRecord>, ExecutionError>;

    /// Durably persist the finalized [`ExecutionReceipt`] for `key` before latching it in memory.
    ///
    /// Must fail closed with [`ExecutionError::Conflict`] if `key` is not committed, already has
    /// a finalized receipt recorded in the durable ledger, or lacks a durable
    /// [`RuntimeProgressWatermark`] whose `(attempt, last_state)` matches `receipt`.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Validation`] if `receipt` does not match `key` or is not in a
    /// terminal state, or [`ExecutionError::Conflict`] if `key` is uncommitted, already
    /// finalized, or does not match the durable runtime progress watermark.
    fn record_finalized_receipt(
        &mut self,
        key: &StepPermitReplayKey,
        receipt: ExecutionReceipt,
    ) -> Result<(), ExecutionError>;

    /// Look up the durable finalized [`ExecutionReceipt`] for `key`, if receipt finalization has
    /// occurred.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError`] if the durable ledger cannot be queried.
    fn get_finalized_receipt(
        &self,
        key: &StepPermitReplayKey,
    ) -> Result<Option<ExecutionReceipt>, ExecutionError>;
}

/// Durable destructive-effect guard mutation applied atomically inside
/// [`ExecutionPermitLedger::commit_runtime_transition`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DurableDestructiveUpdate<'a> {
    /// Latch `execution_started = true` for `attempt` immediately prior to
    /// [`ExecutionEvent::Start`].
    MarkStarted {
        /// Lease-independent action effect key.
        effect_key: ActionEffectKey,
        /// Active lease identifier.
        lease_id: &'a str,
        /// Attempt number being started.
        attempt: u32,
    },
    /// Monotonically advance the durable destructive-effect status (`Applied` or `Completed`).
    Advance {
        /// Lease-independent action effect key.
        effect_key: ActionEffectKey,
        /// Active lease identifier.
        lease_id: &'a str,
        /// Target irreversible status.
        status: DestructiveEffectStatus,
    },
    /// Record a verified not-applied reconciliation witness (clearing an uncertain destructive
    /// `PotentiallyApplied` guard back to `NotStarted`, or recording a non-destructive witness).
    RecordReconciliation {
        /// Lease-independent action effect key.
        effect_key: ActionEffectKey,
        /// Cryptographically verified not-applied witness.
        witness: &'a VerifiedReconciliationWitness,
        /// Authoritative timestamp for the reconciliation record.
        recorded_at_unix: u64,
    },
}

/// Durable reboot-checkpoint mutation applied atomically inside
/// [`ExecutionPermitLedger::commit_runtime_transition`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RebootCheckpointUpdate<'a> {
    /// Do not modify any reboot checkpoint.
    None,
    /// Record a new active reboot checkpoint upon entering [`ExecutionState::AwaitingReboot`].
    Record(RebootCheckpoint),
    /// Clear the active durable reboot checkpoint matching `checkpoint_id` upon leaving
    /// [`ExecutionState::AwaitingReboot`] (via post-reboot resume or ordinary exit such as
    /// cancellation, failure, lease expiry, safety rejection, or connection loss).
    Clear {
        /// Expected active checkpoint identifier.
        checkpoint_id: &'a str,
    },
}

/// Atomic durable mutation committed alongside a permit-backed [`ExecutionRuntime`] transition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeTransitionCommit<'a> {
    /// Committed step permit key whose progress watermark and optional reboot checkpoint are updated.
    pub step_key: StepPermitReplayKey,
    /// Expected durable `history_digest` immediately prior to this transition (`None` iff no
    /// durable watermark exists yet for `step_key`). Enforces compare-and-swap chaining against
    /// concurrent or forked transition histories.
    pub previous_history_digest: Option<Sha512Digest>,
    /// Optional destructive-effect guard update to validate and apply atomically.
    pub destructive_update: Option<DurableDestructiveUpdate<'a>>,
    /// Reboot-checkpoint mutation to validate and apply atomically.
    pub reboot_checkpoint: RebootCheckpointUpdate<'a>,
    /// New monotonic progress watermark for `step_key`.
    pub watermark: RuntimeProgressWatermark,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct StoredStepPermitReservation {
    token: PermitReservationToken,
    reservation: StepPermitReservation,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct StoredDestructiveEffectReservation {
    lease_id: String,
    token: PermitReservationToken,
    expires_at_unix: u64,
}

/// In-memory [`ExecutionPermitLedger`] intended for single-process tests and ephemeral harnesses.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct InMemoryExecutionPermitLedger {
    operations: BTreeMap<OperationAuthorizationKey, OperationAuthorizationRecord>,
    next_reservation_generation: u64,
    reserved_steps: BTreeMap<StepPermitReplayKey, StoredStepPermitReservation>,
    committed_steps: BTreeSet<StepPermitReplayKey>,
    reserved_destructive_effects: BTreeMap<ActionEffectKey, StoredDestructiveEffectReservation>,
    destructive_effects: BTreeMap<ActionEffectKey, DestructiveEffectRecord>,
    reconciliations: BTreeMap<(ActionEffectKey, u32), ReconciliationDecisionRecord>,
    non_destructive_reconciliations:
        BTreeMap<(StepPermitReplayKey, u32), ReconciliationDecisionRecord>,
    runtime_progress: BTreeMap<StepPermitReplayKey, RuntimeProgressWatermark>,
    reboot_checkpoints: BTreeMap<StepPermitReplayKey, RebootCheckpoint>,
    finalized_receipts: BTreeMap<StepPermitReplayKey, ExecutionReceipt>,
}

impl InMemoryExecutionPermitLedger {
    /// Create an empty [`InMemoryExecutionPermitLedger`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            operations: BTreeMap::new(),
            next_reservation_generation: 0,
            reserved_steps: BTreeMap::new(),
            committed_steps: BTreeSet::new(),
            reserved_destructive_effects: BTreeMap::new(),
            destructive_effects: BTreeMap::new(),
            reconciliations: BTreeMap::new(),
            non_destructive_reconciliations: BTreeMap::new(),
            runtime_progress: BTreeMap::new(),
            reboot_checkpoints: BTreeMap::new(),
            finalized_receipts: BTreeMap::new(),
        }
    }

    fn allocate_reservation_token(&mut self) -> Result<PermitReservationToken, ExecutionError> {
        let next =
            self.next_reservation_generation
                .checked_add(1)
                .ok_or(ExecutionError::Conflict(
                    "permit reservation generation counter exhausted",
                ))?;
        self.next_reservation_generation = next;
        Ok(PermitReservationToken(next))
    }

    fn validate_step_permit_commit(
        &self,
        key: &StepPermitReplayKey,
        token: PermitReservationToken,
        now_unix: u64,
    ) -> Result<(), ExecutionError> {
        let Some(stored) = self.reserved_steps.get(key) else {
            return Err(ExecutionError::Conflict(
                "execution step permit reservation is missing",
            ));
        };
        if stored.token != token {
            return Err(ExecutionError::Conflict(
                "execution step permit reservation token mismatch",
            ));
        }
        if stored.reservation.expires_at_unix <= now_unix {
            return Err(ExecutionError::Conflict(
                "execution step permit reservation has expired",
            ));
        }
        Ok(())
    }

    /// Number of durable operation authorizations recorded in this ledger.
    #[must_use]
    pub fn operation_count(&self) -> usize {
        self.operations.len()
    }

    /// Number of currently reserved (in-flight) step permits.
    #[must_use]
    pub fn reserved_step_count(&self) -> usize {
        self.reserved_steps.len()
    }

    /// Number of permanently committed step permits.
    #[must_use]
    pub fn committed_step_count(&self) -> usize {
        self.committed_steps.len()
    }

    /// Number of lease-independent durable destructive-effect records tracked by this ledger.
    #[must_use]
    pub fn destructive_effect_count(&self) -> usize {
        self.destructive_effects.len()
    }

    /// Returns `true` if no operations, reservations, committed steps, destructive-effect
    /// records, reconciliations, progress watermarks, reboot checkpoints, or finalized receipts
    /// are recorded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.operations.is_empty()
            && self.reserved_steps.is_empty()
            && self.committed_steps.is_empty()
            && self.reserved_destructive_effects.is_empty()
            && self.destructive_effects.is_empty()
            && self.reconciliations.is_empty()
            && self.non_destructive_reconciliations.is_empty()
            && self.runtime_progress.is_empty()
            && self.reboot_checkpoints.is_empty()
            && self.finalized_receipts.is_empty()
    }

    fn validate_mark_destructive_started(
        &self,
        key: &ActionEffectKey,
        lease_id: &str,
        attempt: u32,
    ) -> Result<(), ExecutionError> {
        validate_action_effect_key(key, lease_id)?;
        let Some(rec) = self.destructive_effects.get(key) else {
            return Err(ExecutionError::Conflict(
                "no durable destructive-effect guard exists for action",
            ));
        };
        if rec.active_lease_id != lease_id {
            return Err(ExecutionError::Conflict(
                "destructive-effect guard belongs to a different lease",
            ));
        }
        if rec.status != DestructiveEffectStatus::PotentiallyApplied {
            return Err(ExecutionError::Conflict(
                "destructive-effect guard is not ready to start execution",
            ));
        }
        if !rec.runtime_bound {
            return Err(ExecutionError::Conflict(
                "destructive-effect guard is not bound to an execution runtime",
            ));
        }
        if rec.committed_attempts != attempt {
            return Err(ExecutionError::Conflict(
                "destructive runtime attempt does not match committed durable attempt",
            ));
        }
        if rec.execution_started {
            return Err(ExecutionError::Conflict(
                "destructive execution attempt has already been started",
            ));
        }
        Ok(())
    }

    fn validate_advance_destructive_effect(
        &self,
        key: &ActionEffectKey,
        lease_id: &str,
        status: DestructiveEffectStatus,
    ) -> Result<(), ExecutionError> {
        validate_action_effect_key(key, lease_id)?;
        if !status.blocks_reexecution() {
            return Err(ExecutionError::Conflict(
                "destructive-effect guard cannot be cleared via advance_destructive_effect",
            ));
        }
        let Some(rec) = self.destructive_effects.get(key) else {
            return Err(ExecutionError::Conflict(
                "no durable destructive-effect guard exists for action",
            ));
        };
        if rec.active_lease_id != lease_id {
            return Err(ExecutionError::Conflict(
                "destructive-effect guard belongs to a different lease",
            ));
        }
        if !rec.runtime_bound || !rec.execution_started {
            return Err(ExecutionError::Conflict(
                "cannot advance destructive-effect guard before execution has started",
            ));
        }
        if !rec.status.blocks_reexecution() {
            return Err(ExecutionError::Conflict(
                "cannot advance a reconciled destructive-effect guard without committing a new lease",
            ));
        }
        if destructive_status_rank(status) < destructive_status_rank(rec.status) {
            return Err(ExecutionError::Conflict(
                "destructive-effect guard status cannot be downgraded",
            ));
        }
        Ok(())
    }

    fn prepare_reconciliation_decision(
        &self,
        key: &ActionEffectKey,
        witness: &VerifiedReconciliationWitness,
        recorded_at_unix: u64,
    ) -> Result<(ReconciliationDecisionRecord, Option<StepPermitReplayKey>), ExecutionError> {
        if witness.tenant_id() != &key.tenant_id
            || witness.operation_id() != key.operation_id
            || witness.step_id() != key.action_id
            || witness.target_id() != key.target_id
            || witness.plan_digest() != key.plan_digest
        {
            return Err(ExecutionError::AuthDenied(
                "reconciliation witness does not match action effect key",
            ));
        }
        let op_key = OperationAuthorizationKey {
            tenant_id: key.tenant_id.clone(),
            operation_id: key.operation_id.clone(),
            plan_digest: key.plan_digest,
        };
        let Some(op_auth) = self.operations.get(&op_key) else {
            return Err(ExecutionError::AuthDenied(
                "action lacks a durable operation authorization record",
            ));
        };
        if op_auth.status != OperationAuthorizationStatus::Committed {
            return Err(ExecutionError::AuthDenied(
                "action operation authorization is still pending quorum commit",
            ));
        }
        let Some(approved_action) = op_auth.approved_actions.get(&key.action_id) else {
            return Err(ExecutionError::AuthDenied(
                "action is not authorized in durable operation authorization record",
            ));
        };
        if approved_action.target() != key.target_id {
            return Err(ExecutionError::AuthDenied(
                "action target_id does not match durable operation authorization record",
            ));
        }
        if requires_action_effect_guard(approved_action.step_kind(), op_auth.impact_class) {
            if self
                .reconciliations
                .contains_key(&(key.clone(), witness.attempt()))
            {
                return Err(ExecutionError::Conflict(
                    "reconciliation decision already recorded for this attempt",
                ));
            }
            let Some(rec) = self.destructive_effects.get(key) else {
                return Err(ExecutionError::Conflict(
                    "no durable destructive-effect guard exists for action",
                ));
            };
            if rec.status.is_irreversible() {
                return Err(ExecutionError::Conflict(
                    "irreversible destructive effect cannot be reconciled",
                ));
            }
            if rec.status != DestructiveEffectStatus::PotentiallyApplied {
                return Err(ExecutionError::Conflict(
                    "destructive effect is not in an uncertain state",
                ));
            }
            if !rec.runtime_bound || !rec.execution_started {
                return Err(ExecutionError::Conflict(
                    "unstarted destructive attempt cannot be reconciled; abort pre-start instead",
                ));
            }
            if witness.attempt() != rec.committed_attempts
                || witness.lease_id() != rec.active_lease_id
            {
                return Err(ExecutionError::AuthDenied(
                    "reconciliation witness attempt or lease does not match latest committed destructive attempt",
                ));
            }
            Ok((
                ReconciliationDecisionRecord {
                    attempt: witness.attempt(),
                    lease_id: rec.active_lease_id.clone(),
                    evidence_digest: witness.evidence_digest(),
                    recorded_at_unix,
                },
                None,
            ))
        } else {
            let witness_step_key = StepPermitReplayKey {
                tenant_id: key.tenant_id.clone(),
                operation_id: key.operation_id.clone(),
                step_id: key.action_id.clone(),
                target_id: key.target_id.clone(),
                plan_digest: key.plan_digest,
                lease_id: witness.lease_id().to_owned(),
            };
            if self
                .non_destructive_reconciliations
                .contains_key(&(witness_step_key.clone(), witness.attempt()))
            {
                return Err(ExecutionError::Conflict(
                    "reconciliation decision already recorded for this step permit and attempt",
                ));
            }
            if !self.committed_steps.contains(&witness_step_key) {
                return Err(ExecutionError::AuthDenied(
                    "non-destructive reconciliation witness lease_id is not a committed step permit",
                ));
            }
            let Some(wm) = self.runtime_progress.get(&witness_step_key) else {
                return Err(ExecutionError::AuthDenied(
                    "non-destructive reconciliation witness lacks durable runtime progress for lease",
                ));
            };
            if witness.attempt() > wm.attempt {
                return Err(ExecutionError::AuthDenied(
                    "non-destructive reconciliation witness attempt exceeds durable runtime progress for lease",
                ));
            }
            Ok((
                ReconciliationDecisionRecord {
                    attempt: witness.attempt(),
                    lease_id: witness.lease_id().to_owned(),
                    evidence_digest: witness.evidence_digest(),
                    recorded_at_unix,
                },
                Some(witness_step_key),
            ))
        }
    }

    fn validate_runtime_progress(
        &self,
        key: &StepPermitReplayKey,
        watermark: RuntimeProgressWatermark,
    ) -> Result<(), ExecutionError> {
        if !self.committed_steps.contains(key) {
            return Err(ExecutionError::Conflict(
                "cannot record runtime progress for uncommitted step permit",
            ));
        }
        if self.finalized_receipts.contains_key(key) {
            return Err(ExecutionError::Conflict(
                "cannot advance runtime progress after execution receipt has been finalized",
            ));
        }
        if let Some(prev) = self.runtime_progress.get(key)
            && (watermark.attempt < prev.attempt
                || (watermark.attempt == prev.attempt && watermark.history_len < prev.history_len)
                || (watermark.attempt == prev.attempt
                    && watermark.history_len == prev.history_len
                    && (watermark.last_state != prev.last_state
                        || watermark.history_digest != prev.history_digest)))
        {
            return Err(ExecutionError::Conflict(
                "runtime progress watermark cannot regress or diverge at equal length",
            ));
        }
        Ok(())
    }

    fn validate_record_reboot_checkpoint(
        &self,
        key: &StepPermitReplayKey,
        checkpoint: &RebootCheckpoint,
    ) -> Result<(), ExecutionError> {
        if !self.committed_steps.contains(key) {
            return Err(ExecutionError::Conflict(
                "cannot record reboot checkpoint for uncommitted step permit",
            ));
        }
        if !is_canonical_identifier(&checkpoint.checkpoint_id) {
            return Err(ExecutionError::Validation(
                "reboot checkpoint_id must be a canonical identifier",
            ));
        }
        if checkpoint.attempt == 0 {
            return Err(ExecutionError::Validation(
                "reboot checkpoint attempt must be positive",
            ));
        }
        if self.reboot_checkpoints.contains_key(key) {
            return Err(ExecutionError::Conflict(
                "active durable reboot checkpoint already exists for step permit",
            ));
        }
        Ok(())
    }

    fn validate_clear_reboot_checkpoint(
        &self,
        key: &StepPermitReplayKey,
        checkpoint_id: &str,
    ) -> Result<(), ExecutionError> {
        let Some(existing) = self.reboot_checkpoints.get(key) else {
            return Err(ExecutionError::Conflict(
                "no active durable reboot checkpoint exists for step permit",
            ));
        };
        if existing.checkpoint_id != checkpoint_id {
            return Err(ExecutionError::Conflict(
                "durable reboot checkpoint_id does not match expected checkpoint",
            ));
        }
        Ok(())
    }

    fn prepare_destructive_effect_commit(
        &self,
        key: &ActionEffectKey,
        lease_id: &str,
        token: PermitReservationToken,
        now_unix: u64,
    ) -> Result<DestructiveEffectRecord, ExecutionError> {
        validate_action_effect_key(key, lease_id)?;
        let Some(reserved) = self.reserved_destructive_effects.get(key) else {
            return Err(ExecutionError::Conflict(
                "destructive action effect guard reservation is missing",
            ));
        };
        if reserved.lease_id != lease_id {
            return Err(ExecutionError::Conflict(
                "destructive action effect guard is reserved for a different lease",
            ));
        }
        if reserved.token != token {
            return Err(ExecutionError::Conflict(
                "destructive action effect guard reservation token mismatch",
            ));
        }
        if reserved.expires_at_unix <= now_unix {
            return Err(ExecutionError::Conflict(
                "destructive action effect guard reservation has expired",
            ));
        }
        match self.destructive_effects.get(key) {
            None => Ok(DestructiveEffectRecord {
                key: key.clone(),
                status: DestructiveEffectStatus::PotentiallyApplied,
                committed_attempts: 1,
                active_lease_id: lease_id.to_owned(),
                runtime_bound: false,
                execution_started: false,
                prestart_aborted_attempts: BTreeSet::new(),
                reconciliations: Vec::new(),
            }),
            Some(existing) => {
                if existing.status.blocks_reexecution() {
                    return Err(ExecutionError::Conflict(
                        "destructive action already has an active or irreversible effect guard",
                    ));
                }
                let Some(next_attempt) = existing.committed_attempts.checked_add(1) else {
                    return Err(ExecutionError::Conflict(
                        "destructive action attempt counter overflow",
                    ));
                };
                Ok(DestructiveEffectRecord {
                    key: key.clone(),
                    status: DestructiveEffectStatus::PotentiallyApplied,
                    committed_attempts: next_attempt,
                    active_lease_id: lease_id.to_owned(),
                    runtime_bound: false,
                    execution_started: false,
                    prestart_aborted_attempts: existing.prestart_aborted_attempts.clone(),
                    reconciliations: existing.reconciliations.clone(),
                })
            }
        }
    }
}

fn validate_action_effect_key(key: &ActionEffectKey, lease_id: &str) -> Result<(), ExecutionError> {
    if key.tenant_id.is_nil() {
        return Err(ExecutionError::Validation(
            "action effect tenant_id must not be the nil UUID",
        ));
    }
    if !is_canonical_identifier(&key.operation_id) {
        return Err(ExecutionError::Validation(
            "action effect operation_id must be a canonical identifier",
        ));
    }
    if !is_canonical_identifier(&key.action_id) {
        return Err(ExecutionError::Validation(
            "action effect action_id must be a canonical identifier",
        ));
    }
    if !is_canonical_identifier(&key.target_id) {
        return Err(ExecutionError::Validation(
            "action effect target_id must be a canonical identifier",
        ));
    }
    if !is_canonical_identifier(lease_id) {
        return Err(ExecutionError::Validation(
            "action effect lease_id must be a canonical identifier",
        ));
    }
    Ok(())
}

impl ExecutionPermitLedger for InMemoryExecutionPermitLedger {
    fn get_operation_authorization(
        &self,
        key: &OperationAuthorizationKey,
    ) -> Result<Option<OperationAuthorizationRecord>, ExecutionError> {
        Ok(self.operations.get(key).cloned())
    }

    fn stage_pending_operation_authorization(
        &mut self,
        record: OperationAuthorizationRecord,
    ) -> Result<(), ExecutionError> {
        if record.status != OperationAuthorizationStatus::Pending {
            return Err(ExecutionError::Validation(
                "stage_pending_operation_authorization requires Pending status",
            ));
        }
        if record.quorum_consumed_at_unix.is_some() {
            return Err(ExecutionError::Validation(
                "pending operation authorization must not carry quorum_consumed_at_unix",
            ));
        }
        if let Some(existing) = self.operations.get(&record.key) {
            if *existing == record {
                return Ok(());
            }
            return Err(ExecutionError::Conflict(
                "conflicting or already-committed operation authorization record exists",
            ));
        }
        self.operations.insert(record.key.clone(), record);
        Ok(())
    }

    fn finalize_operation_authorization(
        &mut self,
        key: &OperationAuthorizationKey,
        quorum_consumed_at_unix: Option<u64>,
    ) -> Result<(), ExecutionError> {
        let Some(existing) = self.operations.get_mut(key) else {
            return Err(ExecutionError::Conflict(
                "cannot finalize missing operation authorization record",
            ));
        };
        if existing.quorum_replay_key.is_some() != quorum_consumed_at_unix.is_some() {
            return Err(ExecutionError::Validation(
                "quorum_consumed_at_unix presence must match quorum_replay_key",
            ));
        }
        if existing.status == OperationAuthorizationStatus::Committed {
            if existing.quorum_consumed_at_unix != quorum_consumed_at_unix {
                return Err(ExecutionError::Conflict(
                    "already-committed operation authorization has a different quorum_consumed_at_unix",
                ));
            }
            return Ok(());
        }
        existing.quorum_consumed_at_unix = quorum_consumed_at_unix;
        existing.status = OperationAuthorizationStatus::Committed;
        Ok(())
    }

    fn reserve_step_permit_owned(
        &mut self,
        key: &StepPermitReplayKey,
        reservation: StepPermitReservation,
    ) -> Result<PermitReservationToken, ExecutionError> {
        if !is_canonical_identifier(&reservation.owner_executor_id) {
            return Err(ExecutionError::Validation(
                "step permit reservation owner_executor_id must be a canonical identifier",
            ));
        }
        if reservation.expires_at_unix <= reservation.reserved_at_unix {
            return Err(ExecutionError::Validation(
                "step permit reservation expires_at_unix must exceed reserved_at_unix",
            ));
        }
        if self.committed_steps.contains(key) {
            return Err(ExecutionError::Conflict(
                "execution step permit has already been consumed",
            ));
        }
        if self.reserved_steps.contains_key(key) {
            return Err(ExecutionError::Conflict(
                "execution step permit is already reserved",
            ));
        }
        let token = self.allocate_reservation_token()?;
        self.reserved_steps.insert(
            key.clone(),
            StoredStepPermitReservation { token, reservation },
        );
        Ok(token)
    }

    fn get_step_permit_reservation(
        &self,
        key: &StepPermitReplayKey,
    ) -> Result<Option<StepPermitReservation>, ExecutionError> {
        Ok(self
            .reserved_steps
            .get(key)
            .map(|stored| stored.reservation.clone()))
    }

    fn sweep_expired_reservations(&mut self, now_unix: u64) -> Result<usize, ExecutionError> {
        let expired_steps: Vec<StepPermitReplayKey> = self
            .reserved_steps
            .iter()
            .filter_map(|(key, stored)| {
                (stored.reservation.expires_at_unix <= now_unix).then_some(key.clone())
            })
            .collect();
        let mut count = expired_steps.len();
        for key in expired_steps {
            self.reserved_steps.remove(&key);
        }
        let expired_effects: Vec<ActionEffectKey> = self
            .reserved_destructive_effects
            .iter()
            .filter_map(|(key, reserved)| {
                (reserved.expires_at_unix <= now_unix).then_some(key.clone())
            })
            .collect();
        count = count.saturating_add(expired_effects.len());
        for effect_key in expired_effects {
            self.reserved_destructive_effects.remove(&effect_key);
        }
        Ok(count)
    }

    fn commit_step_permit(
        &mut self,
        key: &StepPermitReplayKey,
        token: PermitReservationToken,
        now_unix: u64,
    ) -> Result<(), ExecutionError> {
        self.validate_step_permit_commit(key, token, now_unix)?;
        self.reserved_steps.remove(key);
        self.committed_steps.insert(key.clone());
        Ok(())
    }

    fn release_step_permit_reservation(
        &mut self,
        key: &StepPermitReplayKey,
        token: PermitReservationToken,
    ) -> Result<(), ExecutionError> {
        if self
            .reserved_steps
            .get(key)
            .is_some_and(|stored| stored.token == token)
        {
            self.reserved_steps.remove(key);
        }
        Ok(())
    }

    fn is_step_permit_committed(&self, key: &StepPermitReplayKey) -> Result<bool, ExecutionError> {
        Ok(self.committed_steps.contains(key))
    }

    fn get_destructive_effect(
        &self,
        key: &ActionEffectKey,
    ) -> Result<Option<DestructiveEffectRecord>, ExecutionError> {
        Ok(self.destructive_effects.get(key).cloned())
    }

    fn reserve_destructive_effect(
        &mut self,
        key: &ActionEffectKey,
        lease_id: &str,
        reserved_at_unix: u64,
        expires_at_unix: u64,
    ) -> Result<PermitReservationToken, ExecutionError> {
        validate_action_effect_key(key, lease_id)?;
        if expires_at_unix <= reserved_at_unix {
            return Err(ExecutionError::Validation(
                "destructive effect reservation expires_at_unix must exceed reserved_at_unix",
            ));
        }
        if self.reserved_destructive_effects.contains_key(key) {
            return Err(ExecutionError::Conflict(
                "destructive action effect guard is already reserved",
            ));
        }
        if let Some(existing) = self.destructive_effects.get(key) {
            if existing.status.blocks_reexecution() {
                return Err(ExecutionError::Conflict(
                    "destructive action already has an active or irreversible effect guard",
                ));
            }
            if existing.committed_attempts == 0
                || existing.active_lease_id == lease_id
                || existing.committed_attempts.checked_add(1).is_none()
            {
                return Err(ExecutionError::Conflict(
                    "destructive action effect guard cannot advance to a new lease",
                ));
            }
            let has_durable_reconciliation = self
                .reconciliations
                .get(&(key.clone(), existing.committed_attempts))
                .is_some_and(|r| r.lease_id == existing.active_lease_id);
            let was_prestart_aborted = existing
                .prestart_aborted_attempts
                .contains(&existing.committed_attempts);
            if !has_durable_reconciliation && !was_prestart_aborted {
                return Err(ExecutionError::Conflict(
                    "destructive action cannot be re-issued without a verified durable reconciliation decision or pre-start abort",
                ));
            }
        }
        let token = self.allocate_reservation_token()?;
        self.reserved_destructive_effects.insert(
            key.clone(),
            StoredDestructiveEffectReservation {
                lease_id: lease_id.to_owned(),
                token,
                expires_at_unix,
            },
        );
        Ok(token)
    }

    fn commit_destructive_effect(
        &mut self,
        key: &ActionEffectKey,
        lease_id: &str,
        token: PermitReservationToken,
        now_unix: u64,
    ) -> Result<DestructiveEffectRecord, ExecutionError> {
        let next = self.prepare_destructive_effect_commit(key, lease_id, token, now_unix)?;
        self.reserved_destructive_effects.remove(key);
        self.destructive_effects.insert(key.clone(), next.clone());
        Ok(next)
    }

    fn commit_step_permit_and_destructive_effect(
        &mut self,
        permit_key: &StepPermitReplayKey,
        permit_token: PermitReservationToken,
        effect_key: &ActionEffectKey,
        lease_id: &str,
        effect_token: PermitReservationToken,
        now_unix: u64,
    ) -> Result<DestructiveEffectRecord, ExecutionError> {
        self.validate_step_permit_commit(permit_key, permit_token, now_unix)?;
        let next =
            self.prepare_destructive_effect_commit(effect_key, lease_id, effect_token, now_unix)?;
        self.reserved_steps.remove(permit_key);
        self.committed_steps.insert(permit_key.clone());
        self.reserved_destructive_effects.remove(effect_key);
        self.destructive_effects
            .insert(effect_key.clone(), next.clone());
        Ok(next)
    }

    fn release_destructive_effect_reservation(
        &mut self,
        key: &ActionEffectKey,
        lease_id: &str,
        token: PermitReservationToken,
    ) -> Result<(), ExecutionError> {
        if self
            .reserved_destructive_effects
            .get(key)
            .is_some_and(|reserved| reserved.lease_id == lease_id && reserved.token == token)
        {
            self.reserved_destructive_effects.remove(key);
        }
        Ok(())
    }

    fn bind_destructive_runtime(
        &mut self,
        key: &ActionEffectKey,
        lease_id: &str,
    ) -> Result<DestructiveEffectRecord, ExecutionError> {
        validate_action_effect_key(key, lease_id)?;
        let Some(rec) = self.destructive_effects.get_mut(key) else {
            return Err(ExecutionError::Conflict(
                "no durable destructive-effect guard exists for action",
            ));
        };
        if rec.active_lease_id != lease_id {
            return Err(ExecutionError::Conflict(
                "destructive-effect guard is bound to a different lease",
            ));
        }
        if rec.status != DestructiveEffectStatus::PotentiallyApplied {
            return Err(ExecutionError::Conflict(
                "destructive-effect guard does not permit binding a fresh runtime",
            ));
        }
        if rec.runtime_bound || rec.execution_started {
            return Err(ExecutionError::Conflict(
                "destructive permit has already been bound to an execution runtime",
            ));
        }
        for prior_attempt in 1..rec.committed_attempts {
            let prior_cleared = rec.prestart_aborted_attempts.contains(&prior_attempt)
                || self
                    .reconciliations
                    .contains_key(&(key.clone(), prior_attempt));
            if !prior_cleared {
                return Err(ExecutionError::Conflict(
                    "prior destructive attempt lacks a durable reconciliation decision or pre-start abort",
                ));
            }
        }
        rec.runtime_bound = true;
        Ok(rec.clone())
    }

    fn mark_destructive_started(
        &mut self,
        key: &ActionEffectKey,
        lease_id: &str,
        attempt: u32,
    ) -> Result<(), ExecutionError> {
        self.validate_mark_destructive_started(key, lease_id, attempt)?;
        if let Some(rec) = self.destructive_effects.get_mut(key) {
            rec.execution_started = true;
        }
        Ok(())
    }

    fn abort_destructive_prestart(
        &mut self,
        key: &ActionEffectKey,
        lease_id: &str,
    ) -> Result<(), ExecutionError> {
        validate_action_effect_key(key, lease_id)?;
        let Some(rec) = self.destructive_effects.get_mut(key) else {
            return Err(ExecutionError::Conflict(
                "no durable destructive-effect guard exists for action",
            ));
        };
        if rec.active_lease_id != lease_id {
            return Err(ExecutionError::Conflict(
                "destructive-effect guard belongs to a different lease",
            ));
        }
        if rec.status != DestructiveEffectStatus::PotentiallyApplied || rec.execution_started {
            return Err(ExecutionError::Conflict(
                "cannot pre-start abort a destructive attempt that already started or is not pending",
            ));
        }
        rec.status = DestructiveEffectStatus::NotStarted;
        rec.prestart_aborted_attempts.insert(rec.committed_attempts);
        Ok(())
    }

    fn advance_destructive_effect(
        &mut self,
        key: &ActionEffectKey,
        lease_id: &str,
        status: DestructiveEffectStatus,
    ) -> Result<(), ExecutionError> {
        self.validate_advance_destructive_effect(key, lease_id, status)?;
        if let Some(rec) = self.destructive_effects.get_mut(key) {
            rec.status = status;
        }
        Ok(())
    }

    fn record_reconciliation_decision(
        &mut self,
        key: &ActionEffectKey,
        witness: &VerifiedReconciliationWitness,
        recorded_at_unix: u64,
    ) -> Result<ReconciliationDecisionRecord, ExecutionError> {
        let (decision, non_destructive_step_key) =
            self.prepare_reconciliation_decision(key, witness, recorded_at_unix)?;
        match non_destructive_step_key {
            None => {
                if let Some(rec) = self.destructive_effects.get_mut(key) {
                    rec.reconciliations.push(decision.clone());
                    rec.status = DestructiveEffectStatus::NotStarted;
                }
                self.reconciliations
                    .insert((key.clone(), witness.attempt()), decision.clone());
            }
            Some(step_key) => {
                self.non_destructive_reconciliations
                    .insert((step_key, witness.attempt()), decision.clone());
            }
        }
        Ok(decision)
    }

    fn get_reconciliation_decision(
        &self,
        key: &ActionEffectKey,
        attempt: u32,
    ) -> Result<Option<ReconciliationDecisionRecord>, ExecutionError> {
        Ok(self.reconciliations.get(&(key.clone(), attempt)).cloned())
    }

    fn get_step_reconciliation_decision(
        &self,
        key: &StepPermitReplayKey,
        attempt: u32,
    ) -> Result<Option<ReconciliationDecisionRecord>, ExecutionError> {
        Ok(self
            .non_destructive_reconciliations
            .get(&(key.clone(), attempt))
            .cloned())
    }

    fn record_runtime_progress(
        &mut self,
        key: &StepPermitReplayKey,
        watermark: RuntimeProgressWatermark,
    ) -> Result<(), ExecutionError> {
        self.validate_runtime_progress(key, watermark)?;
        self.runtime_progress.insert(key.clone(), watermark);
        Ok(())
    }

    fn get_runtime_progress(
        &self,
        key: &StepPermitReplayKey,
    ) -> Result<Option<RuntimeProgressWatermark>, ExecutionError> {
        Ok(self.runtime_progress.get(key).copied())
    }

    fn record_reboot_checkpoint(
        &mut self,
        key: &StepPermitReplayKey,
        checkpoint: RebootCheckpoint,
    ) -> Result<(), ExecutionError> {
        self.validate_record_reboot_checkpoint(key, &checkpoint)?;
        self.reboot_checkpoints.insert(key.clone(), checkpoint);
        Ok(())
    }

    fn get_reboot_checkpoint(
        &self,
        key: &StepPermitReplayKey,
    ) -> Result<Option<RebootCheckpoint>, ExecutionError> {
        Ok(self.reboot_checkpoints.get(key).cloned())
    }

    fn clear_reboot_checkpoint(
        &mut self,
        key: &StepPermitReplayKey,
        checkpoint_id: &str,
    ) -> Result<(), ExecutionError> {
        self.validate_clear_reboot_checkpoint(key, checkpoint_id)?;
        self.reboot_checkpoints.remove(key);
        Ok(())
    }

    fn commit_runtime_transition(
        &mut self,
        commit: RuntimeTransitionCommit<'_>,
    ) -> Result<Option<ReconciliationDecisionRecord>, ExecutionError> {
        // Validate every precondition read-only before applying any mutation so a rejection
        // leaves zero partial durable state behind.
        let expected_prev_digest = self
            .runtime_progress
            .get(&commit.step_key)
            .map(|wm| wm.history_digest);
        if commit.previous_history_digest != expected_prev_digest {
            return Err(ExecutionError::Conflict(
                "runtime transition commit previous_history_digest does not match durable watermark",
            ));
        }
        self.validate_runtime_progress(&commit.step_key, commit.watermark)?;
        match &commit.reboot_checkpoint {
            RebootCheckpointUpdate::None => {}
            RebootCheckpointUpdate::Record(cp) => {
                self.validate_record_reboot_checkpoint(&commit.step_key, cp)?;
            }
            RebootCheckpointUpdate::Clear { checkpoint_id } => {
                self.validate_clear_reboot_checkpoint(&commit.step_key, checkpoint_id)?;
            }
        }
        let prepared_reconciliation = match &commit.destructive_update {
            None => None,
            Some(DurableDestructiveUpdate::MarkStarted {
                effect_key,
                lease_id,
                attempt,
            }) => {
                self.validate_mark_destructive_started(effect_key, lease_id, *attempt)?;
                None
            }
            Some(DurableDestructiveUpdate::Advance {
                effect_key,
                lease_id,
                status,
            }) => {
                self.validate_advance_destructive_effect(effect_key, lease_id, *status)?;
                None
            }
            Some(DurableDestructiveUpdate::RecordReconciliation {
                effect_key,
                witness,
                recorded_at_unix,
            }) => Some(self.prepare_reconciliation_decision(
                effect_key,
                witness,
                *recorded_at_unix,
            )?),
        };

        // All preconditions passed: commit every mutation atomically.
        let returned_decision = match (commit.destructive_update, prepared_reconciliation) {
            (Some(DurableDestructiveUpdate::MarkStarted { effect_key, .. }), None) => {
                if let Some(rec) = self.destructive_effects.get_mut(&effect_key) {
                    rec.execution_started = true;
                }
                None
            }
            (
                Some(DurableDestructiveUpdate::Advance {
                    effect_key, status, ..
                }),
                None,
            ) => {
                if let Some(rec) = self.destructive_effects.get_mut(&effect_key) {
                    rec.status = status;
                }
                None
            }
            (
                Some(DurableDestructiveUpdate::RecordReconciliation {
                    effect_key,
                    witness,
                    ..
                }),
                Some((decision, non_destructive_step_key)),
            ) => {
                match non_destructive_step_key {
                    None => {
                        if let Some(rec) = self.destructive_effects.get_mut(&effect_key) {
                            rec.reconciliations.push(decision.clone());
                            rec.status = DestructiveEffectStatus::NotStarted;
                        }
                        self.reconciliations
                            .insert((effect_key, witness.attempt()), decision.clone());
                    }
                    Some(step_key) => {
                        self.non_destructive_reconciliations
                            .insert((step_key, witness.attempt()), decision.clone());
                    }
                }
                Some(decision)
            }
            _ => None,
        };

        match commit.reboot_checkpoint {
            RebootCheckpointUpdate::None => {}
            RebootCheckpointUpdate::Record(cp) => {
                self.reboot_checkpoints.insert(commit.step_key.clone(), cp);
            }
            RebootCheckpointUpdate::Clear { .. } => {
                self.reboot_checkpoints.remove(&commit.step_key);
            }
        }
        self.runtime_progress
            .insert(commit.step_key, commit.watermark);
        Ok(returned_decision)
    }

    fn record_finalized_receipt(
        &mut self,
        key: &StepPermitReplayKey,
        receipt: ExecutionReceipt,
    ) -> Result<(), ExecutionError> {
        if !self.committed_steps.contains(key) {
            return Err(ExecutionError::Conflict(
                "cannot record finalized receipt for uncommitted step permit",
            ));
        }
        if self.finalized_receipts.contains_key(key) {
            return Err(ExecutionError::Conflict(
                "execution receipt has already been finalized in durable ledger",
            ));
        }
        if !receipt.terminal_state().is_terminal()
            || receipt.tenant_id() != &key.tenant_id
            || receipt.operation_id() != key.operation_id
            || receipt.step_id() != key.step_id
            || receipt.plan_digest() != key.plan_digest
        {
            return Err(ExecutionError::Validation(
                "finalized receipt does not match committed step permit or terminal state",
            ));
        }
        let Some(wm) = self.runtime_progress.get(key) else {
            return Err(ExecutionError::Conflict(
                "cannot record finalized receipt without matching durable runtime progress watermark",
            ));
        };
        if wm.attempt != receipt.attempt() || wm.last_state != receipt.terminal_state() {
            return Err(ExecutionError::Conflict(
                "finalized receipt attempt or terminal state does not match durable runtime progress watermark",
            ));
        }
        self.finalized_receipts.insert(key.clone(), receipt);
        Ok(())
    }

    fn get_finalized_receipt(
        &self,
        key: &StepPermitReplayKey,
    ) -> Result<Option<ExecutionReceipt>, ExecutionError> {
        Ok(self.finalized_receipts.get(key).cloned())
    }
}

/// Opaque, non-cloneable, single-use execution permit consumed from a [`VerifiedWorkItem`] after
/// matching the approved plan action/target/classification, validating retained signed
/// authorization bounds and live executor-bound lease/horizon/safety gates, and atomically
/// consuming replay entries for both the tenant hardware quorum (when required/present) and the
/// step permit key.
///
/// ```compile_fail
/// use munio_execution::connector::ConsumedExecutionPermit;
///
/// fn cannot_clone(p: ConsumedExecutionPermit) {
///     let _ = p.clone();
/// }
/// ```
///
/// ```compile_fail
/// use munio_execution::connector::ConsumedExecutionPermit;
///
/// fn cannot_forge(p: ConsumedExecutionPermit) {
///     let _ = ConsumedExecutionPermit { ..p };
/// }
/// ```
#[derive(PartialEq, Eq)]
pub struct ConsumedExecutionPermit {
    tenant_id: TenantId,
    operation_id: String,
    step_id: String,
    target_id: String,
    plan_digest: Sha512Digest,
    crypto_profile: CryptoProfile,
    impact_class: ImpactClass,
    step_kind: OperationStepKind,
    verified_action: VerifiedPlanAction,
    connector_target_binding: Option<VerifiedConnectorTargetBinding>,
    auth_bounds: SignedAuthorizationBounds,
    verified_sealed_refs: Option<VerifiedSealedEnvelopeRefs>,
    lease: ExecutionLease,
}

impl fmt::Debug for ConsumedExecutionPermit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConsumedExecutionPermit")
            .field("tenant_id", &self.tenant_id)
            .field("operation_id", &self.operation_id)
            .field("step_id", &self.step_id)
            .field("target_id", &self.target_id)
            .field("plan_digest", &self.plan_digest)
            .field("crypto_profile", &self.crypto_profile)
            .field("impact_class", &self.impact_class)
            .field("step_kind", &self.step_kind)
            .field("verified_action", &"<redacted>")
            .field(
                "has_connector_target_binding",
                &self.connector_target_binding.is_some(),
            )
            .field("auth_bounds", &self.auth_bounds)
            .field("has_sealed_refs", &self.verified_sealed_refs.is_some())
            .field("lease_id", &self.lease.lease_id())
            .finish()
    }
}

impl ConsumedExecutionPermit {
    /// Consume a [`VerifiedWorkItem`] into a single-use [`ConsumedExecutionPermit`] bound strictly
    /// to its authenticated plan action (`action_id`, `target`, and derived `step_kind`).
    ///
    /// Samples `context_provider` twice: once before reserving the permit (validating preconditions
    /// and anchoring reservation TTL bounds) and again immediately after operation-authorization
    /// and quorum operations so the commit checks live executor/safety/horizon validity and
    /// enforces reservation expiry (`expires_at_unix > commit_now_unix`) against fresh trusted
    /// time rather than the earlier reservation timestamp.
    ///
    /// Enforces fail-closed **before** mutating either store:
    /// 1. canonical `expected_target_id` and `local_executor_id`;
    /// 2. live `safety_verdict == SafetyGateVerdict::Allow`;
    /// 3. exact equality of `expected_target_id` and `expected_step_kind` with
    ///    `verified_work_item.verified_action()`;
    /// 4. `verified_work_item.lease().executor_id() == local_executor_id`, monotonic
    ///    campaign/recovery epoch floors, retained [`SignedAuthorizationBounds`] under conservative
    ///    `clock_uncertainty_secs`, and active bounded lease/horizon window via
    ///    [`ExecutionLease::validate_at_with_max_duration`] with clamped external horizon;
    /// 5. destructive steps (`OperationStepKind::Destructive`) must carry a quorum-gated
    ///    [`ImpactClass`];
    /// 6. atomic step-permit reservation in `permit_ledger` (closing TOCTOU races);
    /// 7. operation-scoped quorum authorization: on the initial action of `(tenant_id, operation_id,
    ///    plan_digest)`, atomically consumes the verified tenant hardware quorum in
    ///    `quorum_replay_store` and persists an [`OperationAuthorizationRecord`] covering all
    ///    approved actions in the compiled plan; subsequent distinct steps of the same operation
    ///    (or crash-recovered retries after a transient step-commit fault) verify against the
    ///    durable record without re-consuming `quorum_replay_store`; and
    /// 8. fresh post-quorum live context re-sampling (rejecting clock regression and horizon/safety
    ///    violations) followed by durable token-fenced commit of [`StepPermitReplayKey`] (and
    ///    destructive-effect guard when applicable) in `permit_ledger` at the fresh commit time.
    ///
    /// # Errors
    ///
    /// Returns the typed [`ExecutionError`] describing the first failed check.
    pub fn consume_for_step(
        verified_work_item: VerifiedWorkItem,
        expected_target_id: &str,
        expected_step_kind: OperationStepKind,
        context_provider: &mut dyn DispatchContextProvider,
        quorum_replay_store: &mut dyn ReplayStore,
        permit_ledger: &mut dyn ExecutionPermitLedger,
    ) -> Result<Self, ExecutionError> {
        if !is_canonical_identifier(expected_target_id) {
            return Err(ExecutionError::Validation(
                "permit target_id must be a canonical identifier",
            ));
        }
        let pre_snap = context_provider.sample_dispatch_context()?;
        let pre_ctx = pre_snap.as_context();
        let parts = verified_work_item.into_permit_parts();

        if parts.target_id != expected_target_id {
            return Err(ExecutionError::AuthDenied(
                "requested target_id does not match authenticated compiled plan action",
            ));
        }
        if parts.verified_action.step_kind() != expected_step_kind {
            return Err(ExecutionError::AuthDenied(
                "requested execution step_kind does not match authenticated plan action classification",
            ));
        }
        validate_dispatch_horizon_parts(&parts.auth_bounds, &parts.lease, &pre_ctx)?;

        let derived_step_kind = parts.verified_action.step_kind();
        if derived_step_kind == OperationStepKind::Destructive
            && !parts.impact_class.requires_tenant_quorum()
        {
            return Err(ExecutionError::AuthDenied(
                "destructive execution step requires a quorum-gated impact class",
            ));
        }

        let replay_key = StepPermitReplayKey {
            tenant_id: parts.tenant_id.clone(),
            operation_id: parts.operation_id.clone(),
            step_id: parts.step_id.clone(),
            target_id: parts.target_id.clone(),
            plan_digest: parts.plan_digest,
            lease_id: parts.lease.lease_id().to_owned(),
        };
        let effect_key = ActionEffectKey {
            tenant_id: parts.tenant_id.clone(),
            operation_id: parts.operation_id.clone(),
            action_id: parts.step_id.clone(),
            target_id: parts.target_id.clone(),
            plan_digest: parts.plan_digest,
        };

        // Atomically reserve the step permit (and, for destructive actions, the lease-independent
        // destructive-effect guard) BEFORE touching quorum_replay_store so duplicate, concurrent,
        // or un-reconciled destructive attempts fail immediately without burning an unrelated
        // quorum token.
        let reservation_expires_at = pre_ctx
            .now_unix
            .checked_add(DEFAULT_STEP_PERMIT_RESERVATION_TTL_SECS)
            .ok_or(ExecutionError::Lease(LeaseError::ClockUncertaintyOverflow))?;
        let reservation = StepPermitReservation {
            owner_executor_id: pre_ctx.local_executor_id.to_owned(),
            reserved_at_unix: pre_ctx.now_unix,
            expires_at_unix: reservation_expires_at,
        };
        let effect_guarded = requires_action_effect_guard(derived_step_kind, parts.impact_class);
        let permit_token = permit_ledger.reserve_step_permit_owned(&replay_key, reservation)?;
        let effect_token = if effect_guarded {
            match permit_ledger.reserve_destructive_effect(
                &effect_key,
                parts.lease.lease_id(),
                pre_ctx.now_unix,
                reservation_expires_at,
            ) {
                Ok(token) => Some(token),
                Err(err) => {
                    let release_res =
                        permit_ledger.release_step_permit_reservation(&replay_key, permit_token);
                    return Err(combine_secondary_error(err, release_res));
                }
            }
        } else {
            None
        };

        let op_key = OperationAuthorizationKey {
            tenant_id: parts.tenant_id.clone(),
            operation_id: parts.operation_id.clone(),
            plan_digest: parts.plan_digest,
        };
        let incoming_quorum_key = parts
            .verified_quorum
            .as_ref()
            .map(VerifiedQuorum::replay_key);

        let mut verified_quorum = parts.verified_quorum;
        let mut commit_attempted = false;
        let commit_result = (|| -> Result<(), ExecutionError> {
            match permit_ledger.get_operation_authorization(&op_key)? {
                Some(existing) => {
                    if existing.impact_class != parts.impact_class
                        || existing.auth_bounds != parts.auth_bounds
                        || existing.approved_actions.get(&parts.step_id)
                            != Some(&parts.verified_action)
                        || existing.quorum_replay_key != incoming_quorum_key
                        || (parts.impact_class.requires_tenant_quorum()
                            && existing.quorum_replay_key.is_none())
                    {
                        return Err(ExecutionError::AuthDenied(
                            "step permit does not match durable operation authorization record",
                        ));
                    }
                    if existing.status == OperationAuthorizationStatus::Pending {
                        if existing.approved_actions != *parts.approved_actions.as_map() {
                            return Err(ExecutionError::AuthDenied(
                                "pending operation authorization approved_actions mismatch",
                            ));
                        }
                        let consumed_at = if let Some(ref rk) = existing.quorum_replay_key {
                            if !quorum_replay_store.is_exact_pair_consumed(rk)? {
                                let Some(mut quorum) = verified_quorum.take() else {
                                    return Err(ExecutionError::AuthDenied(
                                        "high-impact step permit requires verified tenant hardware quorum",
                                    ));
                                };
                                let _ = quorum.consume(quorum_replay_store, pre_ctx.now_unix)?;
                            }
                            Some(pre_ctx.now_unix)
                        } else {
                            None
                        };
                        permit_ledger.finalize_operation_authorization(&op_key, consumed_at)?;
                    } else {
                        if existing.quorum_replay_key.is_some()
                            != existing.quorum_consumed_at_unix.is_some()
                        {
                            return Err(ExecutionError::AuthDenied(
                                "committed operation authorization has inconsistent quorum consumption timestamp",
                            ));
                        }
                        if let Some(ref rk) = existing.quorum_replay_key
                            && !quorum_replay_store.is_exact_pair_consumed(rk)?
                        {
                            return Err(ExecutionError::AuthDenied(
                                "committed operation authorization references an unconsumed quorum replay key",
                            ));
                        }
                    }
                }
                None => {
                    let quorum_replay_key = if parts.impact_class.requires_tenant_quorum()
                        || verified_quorum.is_some()
                    {
                        let Some(ref quorum) = verified_quorum else {
                            return Err(ExecutionError::AuthDenied(
                                "high-impact step permit requires verified tenant hardware quorum",
                            ));
                        };
                        let key = quorum.replay_key();
                        if quorum_replay_store.is_consumed(&key)? {
                            return Err(ExecutionError::Quorum(
                                munio_approver_verify::error::ApproverError::ReplayDetected,
                            ));
                        }
                        Some(key)
                    } else {
                        None
                    };
                    let has_quorum = quorum_replay_key.is_some();
                    let pending_record = OperationAuthorizationRecord {
                        key: op_key.clone(),
                        impact_class: parts.impact_class,
                        auth_bounds: parts.auth_bounds,
                        approved_actions: parts.approved_actions.into_map(),
                        quorum_replay_key,
                        quorum_consumed_at_unix: None,
                        status: OperationAuthorizationStatus::Pending,
                    };
                    permit_ledger.stage_pending_operation_authorization(pending_record)?;
                    if let Some(mut quorum) = verified_quorum.take() {
                        let _ = quorum.consume(quorum_replay_store, pre_ctx.now_unix)?;
                    }
                    let consumed_at = has_quorum.then_some(pre_ctx.now_unix);
                    permit_ledger.finalize_operation_authorization(&op_key, consumed_at)?;
                }
            }
            let commit_snap = context_provider.sample_dispatch_context()?;
            let commit_ctx = commit_snap.as_context();
            if commit_ctx.now_unix < pre_ctx.now_unix {
                return Err(ExecutionError::SafetyUnknown(
                    "dispatch clock regressed between reservation and permit commit",
                ));
            }
            validate_dispatch_horizon_parts(&parts.auth_bounds, &parts.lease, &commit_ctx)?;
            commit_attempted = true;
            if let Some(eff_token) = effect_token {
                let _ = permit_ledger.commit_step_permit_and_destructive_effect(
                    &replay_key,
                    permit_token,
                    &effect_key,
                    parts.lease.lease_id(),
                    eff_token,
                    commit_ctx.now_unix,
                )?;
            } else {
                permit_ledger.commit_step_permit(&replay_key, permit_token, commit_ctx.now_unix)?;
            }
            Ok(())
        })();

        if let Err(err) = commit_result {
            return Err(cleanup_after_permit_commit_failure(
                permit_ledger,
                PermitCommitCleanup {
                    replay_key: &replay_key,
                    permit_token,
                    effect_key: &effect_key,
                    lease_id: parts.lease.lease_id(),
                    effect_token,
                    commit_attempted,
                },
                err,
            ));
        }

        let connector_target_binding = parts.verified_action.connector_target_binding().cloned();
        Ok(Self {
            tenant_id: parts.tenant_id,
            operation_id: parts.operation_id,
            step_id: parts.step_id,
            target_id: parts.target_id,
            plan_digest: parts.plan_digest,
            crypto_profile: parts.crypto_profile,
            impact_class: parts.impact_class,
            step_kind: derived_step_kind,
            verified_action: parts.verified_action,
            connector_target_binding,
            auth_bounds: parts.auth_bounds,
            verified_sealed_refs: parts.verified_sealed_refs,
            lease: parts.lease,
        })
    }

    /// Owning tenant identifier.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Logical operation identifier.
    #[must_use]
    pub fn operation_id(&self) -> &str {
        &self.operation_id
    }

    /// Step identifier (equals [`Self::verified_action`]'s `action_id`).
    #[must_use]
    pub fn step_id(&self) -> &str {
        &self.step_id
    }

    /// Bound target identifier (equals [`Self::verified_action`]'s `target`).
    #[must_use]
    pub fn target_id(&self) -> &str {
        &self.target_id
    }

    /// Canonical plan SHA-512 digest.
    #[must_use]
    pub const fn plan_digest(&self) -> Sha512Digest {
        self.plan_digest
    }

    /// Cryptographic profile verified on the originating [`VerifiedWorkItem`].
    #[must_use]
    pub const fn crypto_profile(&self) -> CryptoProfile {
        self.crypto_profile
    }

    /// Optional plan-authenticated connector target binding carried by the compiled plan action.
    #[must_use]
    pub const fn connector_target_binding(&self) -> Option<&VerifiedConnectorTargetBinding> {
        self.connector_target_binding.as_ref()
    }

    /// Effective step impact class.
    #[must_use]
    pub const fn impact_class(&self) -> ImpactClass {
        self.impact_class
    }

    /// Step retry/destructiveness classification derived from [`Self::verified_action`].
    #[must_use]
    pub const fn step_kind(&self) -> OperationStepKind {
        self.step_kind
    }

    /// Returns `true` when this permit requires the lease-independent durable action-effect guard
    /// (all destructive steps and all quorum-gated high-impact steps).
    #[must_use]
    pub const fn requires_effect_guard(&self) -> bool {
        requires_action_effect_guard(self.step_kind, self.impact_class)
    }

    /// Authenticated plan action projection bound to this permit.
    #[must_use]
    pub const fn verified_action(&self) -> &VerifiedPlanAction {
        &self.verified_action
    }

    /// Retained signed authorization bounds enforced conservatively during dispatch.
    #[must_use]
    pub const fn auth_bounds(&self) -> SignedAuthorizationBounds {
        self.auth_bounds
    }

    /// Delivery-authenticated sealed-envelope references (`Some` iff the work item was sealed).
    #[must_use]
    pub const fn verified_sealed_refs(&self) -> Option<&VerifiedSealedEnvelopeRefs> {
        self.verified_sealed_refs.as_ref()
    }

    /// Delivery-authenticated execution lease bound to this permit.
    #[must_use]
    pub const fn lease(&self) -> &ExecutionLease {
        &self.lease
    }
}

/// Opaque crate-internal postcondition verification witness constructed exclusively by
/// [`execute_agentless_step`] after [`AgentlessConnector::verify_postcondition`] returns
/// [`PostconditionResult::Verified`] and fresh post-verification horizon checks succeed.
///
/// External callers cannot construct or forge this type:
///
/// ```compile_fail
/// use munio_execution::connector::VerifiedPostconditionWitness;
///
/// fn cannot_forge(w: VerifiedPostconditionWitness) {
///     let _ = VerifiedPostconditionWitness { ..w };
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedPostconditionWitness {
    tenant_id: TenantId,
    operation_id: String,
    step_id: String,
    target_id: String,
    lease_id: String,
    plan_digest: Sha512Digest,
    attempt: u32,
    evidence_digest: Sha512Digest,
}

impl VerifiedPostconditionWitness {
    #[expect(
        clippy::too_many_arguments,
        reason = "Postcondition witness binds tenant, operation, step, target, lease, plan digest, attempt, and evidence digest"
    )]
    pub(crate) const fn new(
        tenant_id: TenantId,
        operation_id: String,
        step_id: String,
        target_id: String,
        lease_id: String,
        plan_digest: Sha512Digest,
        attempt: u32,
        evidence_digest: Sha512Digest,
    ) -> Self {
        Self {
            tenant_id,
            operation_id,
            step_id,
            target_id,
            lease_id,
            plan_digest,
            attempt,
            evidence_digest,
        }
    }

    /// Owning tenant identifier.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Logical operation identifier.
    #[must_use]
    pub fn operation_id(&self) -> &str {
        &self.operation_id
    }

    /// Step identifier within the plan.
    #[must_use]
    pub fn step_id(&self) -> &str {
        &self.step_id
    }

    /// Target identifier bound to the verified step.
    #[must_use]
    pub fn target_id(&self) -> &str {
        &self.target_id
    }

    /// Execution lease identifier bound to the verified step.
    #[must_use]
    pub fn lease_id(&self) -> &str {
        &self.lease_id
    }

    /// Canonical plan SHA-512 digest.
    #[must_use]
    pub const fn plan_digest(&self) -> Sha512Digest {
        self.plan_digest
    }

    /// Attempt number whose postconditions were verified.
    #[must_use]
    pub const fn attempt(&self) -> u32 {
        self.attempt
    }

    /// SHA-512 digest of the postcondition verification evidence returned by the connector.
    #[must_use]
    pub const fn evidence_digest(&self) -> Sha512Digest {
        self.evidence_digest
    }
}

const REBOOT_RESUME_BINDING_PREFIX: &[u8] = b"munio/reboot-resume-binding/01";

fn encode_encrypted_envelope_ref(
    buf: &mut Vec<u8>,
    env_ref: &EncryptedEnvelopeRef,
) -> Result<(), ExecutionError> {
    write_lp(buf, env_ref.suite_id().as_bytes())
        .map_err(|_| ExecutionError::Validation("failed to encode sealed ref suite_id"))?;
    write_lp(buf, env_ref.payload_class().as_str().as_bytes())
        .map_err(|_| ExecutionError::Validation("failed to encode sealed ref payload_class"))?;
    write_lp(buf, env_ref.tenant_id().as_str().as_bytes())
        .map_err(|_| ExecutionError::Validation("failed to encode sealed ref tenant_id"))?;
    write_lp(buf, env_ref.recipient_keyset_id().as_bytes())
        .map_err(|_| ExecutionError::Validation("failed to encode sealed ref keyset_id"))?;
    buf.extend_from_slice(&env_ref.recipient_keyset_epoch().to_be_bytes());
    buf.extend_from_slice(env_ref.envelope_digest().as_bytes());
    Ok(())
}

fn compute_reboot_resume_binding_digest(
    lease: &ExecutionLease,
    crypto_profile: CryptoProfile,
    sealed_refs: Option<&VerifiedSealedEnvelopeRefs>,
) -> Result<Sha512Digest, ExecutionError> {
    let mut buf = Vec::with_capacity(256);
    write_lp(&mut buf, REBOOT_RESUME_BINDING_PREFIX)
        .map_err(|_| ExecutionError::Validation("failed to encode reboot binding prefix"))?;
    write_lp(&mut buf, lease.lease_id().as_bytes())
        .map_err(|_| ExecutionError::Validation("failed to encode reboot binding lease_id"))?;
    write_lp(&mut buf, lease.tenant_id().as_str().as_bytes())
        .map_err(|_| ExecutionError::Validation("failed to encode reboot binding tenant_id"))?;
    write_lp(&mut buf, lease.operation_id().as_bytes())
        .map_err(|_| ExecutionError::Validation("failed to encode reboot binding operation_id"))?;
    write_lp(&mut buf, lease.step_id().as_bytes())
        .map_err(|_| ExecutionError::Validation("failed to encode reboot binding step_id"))?;
    write_lp(&mut buf, lease.executor_id().as_bytes())
        .map_err(|_| ExecutionError::Validation("failed to encode reboot binding executor_id"))?;
    let epoch = lease.epoch_state();
    buf.extend_from_slice(&epoch.campaign_epoch.to_be_bytes());
    buf.extend_from_slice(&epoch.recovery_generation.to_be_bytes());
    buf.extend_from_slice(&epoch.window.issued_at_unix.to_be_bytes());
    buf.extend_from_slice(&epoch.window.expires_at_unix.to_be_bytes());
    buf.extend_from_slice(&epoch.window.max_duration_secs.to_be_bytes());
    buf.extend_from_slice(&lease.max_offline_secs().to_be_bytes());
    buf.push(u8::from(lease.is_strict_stop()));
    buf.extend_from_slice(&lease.revision().to_be_bytes());
    write_lp(&mut buf, crypto_profile.as_str().as_bytes()).map_err(|_| {
        ExecutionError::Validation("failed to encode reboot binding crypto_profile")
    })?;
    match sealed_refs {
        None => buf.push(0),
        Some(refs) => {
            buf.push(1);
            encode_encrypted_envelope_ref(&mut buf, refs.sealed_plan_ref())?;
            let payload_count = u64::try_from(refs.sealed_payloads().len()).map_err(|_| {
                ExecutionError::Validation("sealed payload count overflow in reboot binding")
            })?;
            buf.extend_from_slice(&payload_count.to_be_bytes());
            for env_ref in refs.sealed_payloads() {
                encode_encrypted_envelope_ref(&mut buf, env_ref)?;
            }
        }
    }
    try_sha512(&buf).map_err(|_| ExecutionError::Validation("failed to hash reboot resume binding"))
}

struct VerifiedDispatchBinding<'a> {
    tenant_id: &'a TenantId,
    operation_id: &'a str,
    step_id: &'a str,
    target_id: &'a str,
    plan_digest: Sha512Digest,
    crypto_profile: CryptoProfile,
    impact_class: ImpactClass,
    auth_bounds: SignedAuthorizationBounds,
    lease: &'a ExecutionLease,
    verified_sealed_refs: Option<&'a VerifiedSealedEnvelopeRefs>,
}

impl<'a> VerifiedDispatchBinding<'a> {
    fn from_permit(permit: &'a ConsumedExecutionPermit) -> Self {
        Self {
            tenant_id: permit.tenant_id(),
            operation_id: permit.operation_id(),
            step_id: permit.step_id(),
            target_id: permit.target_id(),
            plan_digest: permit.plan_digest(),
            crypto_profile: permit.crypto_profile(),
            impact_class: permit.impact_class(),
            auth_bounds: permit.auth_bounds(),
            lease: permit.lease(),
            verified_sealed_refs: permit.verified_sealed_refs(),
        }
    }
}

fn validate_dispatch_horizon_parts(
    auth_bounds: &SignedAuthorizationBounds,
    lease: &ExecutionLease,
    dispatch_ctx: &DispatchHorizonContext<'_>,
) -> Result<(), ExecutionError> {
    if !is_canonical_identifier(dispatch_ctx.local_executor_id) {
        return Err(ExecutionError::Validation(
            "local_executor_id must be a canonical identifier",
        ));
    }
    if lease.executor_id() != dispatch_ctx.local_executor_id {
        return Err(ExecutionError::AuthDenied(
            "execution lease executor_id does not match local executor",
        ));
    }
    match dispatch_ctx.safety_verdict {
        SafetyGateVerdict::Allow => {}
        SafetyGateVerdict::Blocked(reason) => return Err(ExecutionError::SafetyBlocked(reason)),
        SafetyGateVerdict::SafetyUnknown(reason) => {
            return Err(ExecutionError::SafetyUnknown(reason));
        }
    }
    let epoch_state = lease.epoch_state();
    if epoch_state.campaign_epoch < dispatch_ctx.min_campaign_epoch {
        return Err(ExecutionError::Lease(LeaseError::CampaignEpochRegression {
            current: dispatch_ctx.min_campaign_epoch,
            candidate: epoch_state.campaign_epoch,
        }));
    }
    if epoch_state.recovery_generation < dispatch_ctx.min_recovery_generation {
        return Err(ExecutionError::Lease(
            LeaseError::RecoveryGenerationRegression {
                current: dispatch_ctx.min_recovery_generation,
                candidate: epoch_state.recovery_generation,
            },
        ));
    }
    auth_bounds.validate_at(dispatch_ctx.now_unix, dispatch_ctx.clock_uncertainty_secs)?;
    let clamped_horizon = auth_bounds.clamp_external_horizon(dispatch_ctx.external_horizon_unix);
    lease.validate_at_with_max_duration(
        dispatch_ctx.now_unix,
        dispatch_ctx.clock_uncertainty_secs,
        dispatch_ctx.offline,
        dispatch_ctx.offline_elapsed_secs,
        clamped_horizon,
        dispatch_ctx.effective_max_lease_duration_secs(),
    )
}

fn check_dispatch_horizon_binding(
    binding: &VerifiedDispatchBinding<'_>,
    dispatch_ctx: &DispatchHorizonContext<'_>,
) -> Result<(), ExecutionError> {
    validate_dispatch_horizon_parts(&binding.auth_bounds, binding.lease, dispatch_ctx)
}

fn check_dispatch_horizon(
    permit: &ConsumedExecutionPermit,
    dispatch_ctx: &DispatchHorizonContext<'_>,
) -> Result<(), ExecutionError> {
    check_dispatch_horizon_binding(&VerifiedDispatchBinding::from_permit(permit), dispatch_ctx)
}

const fn prestart_rejection_event(err: &ExecutionError) -> ExecutionEvent {
    match err {
        ExecutionError::SafetyBlocked(_) => ExecutionEvent::SafetyBlocked,
        ExecutionError::SafetyUnknown(_) => ExecutionEvent::SafetyIndeterminate,
        ExecutionError::Lease(_) => ExecutionEvent::ExpireLease,
        _ => ExecutionEvent::ExecutionFailed,
    }
}

const fn poststart_horizon_event(err: &ExecutionError) -> ExecutionEvent {
    match err {
        ExecutionError::Lease(_) => ExecutionEvent::ExpireLease,
        _ => ExecutionEvent::ConnectionLost,
    }
}

const fn awaiting_reboot_termination_event(err: &ExecutionError) -> Option<ExecutionEvent> {
    match err {
        ExecutionError::Lease(_) => Some(ExecutionEvent::ExpireLease),
        ExecutionError::SafetyBlocked(_) => Some(ExecutionEvent::SafetyBlocked),
        ExecutionError::SafetyUnknown(_) => Some(ExecutionEvent::SafetyIndeterminate),
        _ => None,
    }
}

fn monotonic_runtime_ts(runtime: &ExecutionRuntime, candidate: u64) -> u64 {
    runtime
        .history()
        .last()
        .map_or(candidate, |last| last.recorded_at_unix.max(candidate))
}

fn verify_live_post_step_gates(
    binding: &VerifiedDispatchBinding<'_>,
    profile: &ConnectorProfile,
    observed: &TransportAppraisalInput,
    appraisal_ctx: &TransportAppraisalContext<'_>,
    independent_verifier: Option<&VerifiedIndependentVerifier>,
    credential: &BoundCredential,
    snap: &DispatchHorizonSnapshot,
) -> Result<(), ExecutionError> {
    check_dispatch_horizon_binding(binding, &snap.as_context())?;
    let _ = appraise_transport_with_uncertainty(
        profile,
        observed,
        appraisal_ctx,
        snap.now_unix,
        snap.clock_uncertainty_secs,
        snap.min_epochs,
        snap.min_recovery_generation,
    )?;
    enforce_independent_verifier(
        binding.impact_class,
        independent_verifier,
        binding.tenant_id,
        binding.operation_id,
        binding.step_id,
        Some(binding.lease.lease_id()),
        binding.plan_digest,
        binding.target_id,
        snap.now_unix,
        snap.clock_uncertainty_secs,
    )?;
    credential.verify_binding_with_uncertainty(
        binding.tenant_id,
        binding.operation_id,
        binding.lease.lease_id(),
        binding.plan_digest,
        binding.step_id,
        binding.target_id,
        snap.now_unix,
        snap.clock_uncertainty_secs,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "Explicit post-acquire session validation binds connector session, target binding, live snapshot, transport floor, independent verifier, and credential"
)]
fn verify_negotiated_session_post_acquire<C: AgentlessConnector>(
    connector: &C,
    session: &C::Session,
    profile: &ConnectorProfile,
    target_binding: &VerifiedConnectorTargetBinding,
    binding: &VerifiedDispatchBinding<'_>,
    appraisal_ctx: &TransportAppraisalContext<'_>,
    independent_verifier: Option<&VerifiedIndependentVerifier>,
    credential: &BoundCredential,
    post_snap: &DispatchHorizonSnapshot,
) -> Result<NegotiatedTransportProperties, ExecutionError> {
    check_dispatch_horizon_binding(binding, &post_snap.as_context())?;
    enforce_independent_verifier(
        binding.impact_class,
        independent_verifier,
        binding.tenant_id,
        binding.operation_id,
        binding.step_id,
        Some(binding.lease.lease_id()),
        binding.plan_digest,
        binding.target_id,
        post_snap.now_unix,
        post_snap.clock_uncertainty_secs,
    )?;
    credential.verify_binding_with_uncertainty(
        binding.tenant_id,
        binding.operation_id,
        binding.lease.lease_id(),
        binding.plan_digest,
        binding.step_id,
        binding.target_id,
        post_snap.now_unix,
        post_snap.clock_uncertainty_secs,
    )?;
    let negotiated = connector.negotiated_properties(session)?;
    if negotiated.host_endpoint != target_binding.host_endpoint() {
        return Err(ExecutionError::AuthDenied(
            "negotiated session endpoint does not match plan-bound connector target binding",
        ));
    }
    if let Some(bound_host_identity) = target_binding.pinned_host_identity() {
        match negotiated.observed.presented_host_identity {
            None => return Err(ExecutionError::UnknownHostIdentity),
            Some(presented) if presented != bound_host_identity => {
                return Err(ExecutionError::HostKeyMismatch);
            }
            Some(_) => {}
        }
    }
    let post_appraisal = appraise_transport_with_uncertainty(
        profile,
        &negotiated.observed,
        appraisal_ctx,
        post_snap.now_unix,
        post_snap.clock_uncertainty_secs,
        post_snap.min_epochs,
        post_snap.min_recovery_generation,
    )?;
    if !negotiated.negotiated_ssh_algorithms.is_empty() {
        if profile.transport() != ConnectorTransport::Ssh {
            return Err(ExecutionError::CryptoProfileUnavailable {
                limit_id: None,
                reason: "negotiated SSH legacy algorithms reported for non-SSH transport",
            });
        }
        let allowlist = post_appraisal.legacy_algorithm_allowlist();
        if !negotiated
            .negotiated_ssh_algorithms
            .iter()
            .all(|alg| allowlist.contains(alg))
        {
            return Err(ExecutionError::CryptoProfileUnavailable {
                limit_id: Some(LIMIT_SSH_PQ),
                reason: "negotiated legacy SSH algorithm is not authorized by bound exception",
            });
        }
    }
    Ok(negotiated)
}

#[expect(
    clippy::too_many_arguments,
    reason = "Postcondition verification enforces fresh live horizon/transport/verifier/credential checks and durable completion"
)]
fn verify_postcondition_and_finalize<C: AgentlessConnector, P: DispatchContextProvider>(
    connector: &mut C,
    session: &mut C::Session,
    profile: &ConnectorProfile,
    negotiated: &NegotiatedTransportProperties,
    appraisal_ctx: &TransportAppraisalContext<'_>,
    independent_verifier: Option<&VerifiedIndependentVerifier>,
    credential: &BoundCredential,
    binding: &VerifiedDispatchBinding<'_>,
    context_provider: &mut P,
    step_input: &AgentlessStepInput,
    runtime: &mut ExecutionRuntime,
    permit_ledger: &mut dyn ExecutionPermitLedger,
    start_now_unix: u64,
    post_exec_sample: Result<DispatchHorizonSnapshot, ExecutionError>,
    verify_ts: u64,
) -> Result<(ExecutionState, Option<Sha512Digest>), ExecutionError> {
    let post_exec_snap = match post_exec_sample {
        Ok(snap) => {
            let check_res = (|| -> Result<(), ExecutionError> {
                if snap.now_unix < start_now_unix {
                    return Err(ExecutionError::Validation(
                        "post-execution clock regressed below start timestamp",
                    ));
                }
                verify_live_post_step_gates(
                    binding,
                    profile,
                    &negotiated.observed,
                    appraisal_ctx,
                    independent_verifier,
                    credential,
                    &snap,
                )
            })();
            match check_res {
                Ok(()) => snap,
                Err(err) => {
                    return Err(record_poststart_failure(
                        runtime,
                        permit_ledger,
                        poststart_horizon_event(&err),
                        verify_ts,
                        err,
                    ));
                }
            }
        }
        Err(err) => {
            return Err(record_poststart_failure(
                runtime,
                permit_ledger,
                poststart_horizon_event(&err),
                verify_ts,
                err,
            ));
        }
    };
    match connector.verify_postcondition(session, step_input) {
        Ok(PostconditionResult::Verified { evidence_digest }) => {
            let post_verify_sample = context_provider.sample_dispatch_context();
            let finish_ts = match &post_verify_sample {
                Ok(snap) => monotonic_runtime_ts(runtime, snap.now_unix),
                Err(_) => monotonic_runtime_ts(runtime, post_exec_snap.now_unix),
            };
            let post_verify_res = match post_verify_sample {
                Ok(snap) => {
                    if snap.now_unix < post_exec_snap.now_unix {
                        Err(ExecutionError::Validation(
                            "post-verification clock regressed below verification start timestamp",
                        ))
                    } else {
                        verify_live_post_step_gates(
                            binding,
                            profile,
                            &negotiated.observed,
                            appraisal_ctx,
                            independent_verifier,
                            credential,
                            &snap,
                        )
                    }
                }
                Err(err) => Err(err),
            };
            if let Err(err) = post_verify_res {
                return Err(record_poststart_failure(
                    runtime,
                    permit_ledger,
                    poststart_horizon_event(&err),
                    finish_ts,
                    err,
                ));
            }
            let witness = VerifiedPostconditionWitness::new(
                binding.tenant_id.clone(),
                binding.operation_id.to_owned(),
                binding.step_id.to_owned(),
                binding.target_id.to_owned(),
                binding.lease.lease_id().to_owned(),
                binding.plan_digest,
                runtime.attempt(),
                evidence_digest,
            );
            match runtime.complete_postconditions_verified(&witness, permit_ledger, finish_ts) {
                Ok(st) => Ok((st, Some(evidence_digest))),
                Err(err) => Err(record_poststart_failure(
                    runtime,
                    permit_ledger,
                    ExecutionEvent::ConnectionLost,
                    finish_ts,
                    err,
                )),
            }
        }
        Ok(PostconditionResult::Failed) => {
            let st = runtime.apply_with_durable_progress(
                ExecutionEvent::PostconditionsFailed,
                permit_ledger,
                monotonic_runtime_ts(runtime, post_exec_snap.now_unix),
            )?;
            Ok((st, None))
        }
        Ok(PostconditionResult::ConnectionLost) => {
            let st = runtime.apply_with_durable_progress(
                ExecutionEvent::ConnectionLost,
                permit_ledger,
                monotonic_runtime_ts(runtime, post_exec_snap.now_unix),
            )?;
            Ok((st, None))
        }
        Err(err) => Err(record_poststart_failure(
            runtime,
            permit_ledger,
            ExecutionEvent::ConnectionLost,
            monotonic_runtime_ts(runtime, post_exec_snap.now_unix),
            err,
        )),
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "Running-step orchestration explicitly carries verified binding, connector session, live context provider, and durable permit ledger"
)]
fn run_connector_step_and_finalize<C: AgentlessConnector, P: DispatchContextProvider>(
    connector: &mut C,
    session: &mut C::Session,
    profile: &ConnectorProfile,
    negotiated: &NegotiatedTransportProperties,
    appraisal_ctx: &TransportAppraisalContext<'_>,
    independent_verifier: Option<&VerifiedIndependentVerifier>,
    credential: &BoundCredential,
    binding: &VerifiedDispatchBinding<'_>,
    context_provider: &mut P,
    step_input: &AgentlessStepInput,
    runtime: &mut ExecutionRuntime,
    permit_ledger: &mut dyn ExecutionPermitLedger,
    start_now_unix: u64,
) -> Result<(ExecutionState, Option<Sha512Digest>), ExecutionError> {
    match connector.execute_step(session, step_input) {
        Ok(ConnectorStepResult::Applied { .. }) => {
            let post_exec_sample = context_provider.sample_dispatch_context();
            let verify_ts = match &post_exec_sample {
                Ok(snap) => monotonic_runtime_ts(runtime, snap.now_unix),
                Err(_) => monotonic_runtime_ts(runtime, start_now_unix),
            };
            // Durably latch `Applied` (for destructive steps) and record the progress watermark
            // BEFORE mutating in-memory state or evaluating post-execution horizon expiry so an
            // already-applied remote action can never be re-run. If durable persistence fails,
            // transition the runtime fail-closed via `record_poststart_failure` instead of leaving
            // it stranded in `Running`.
            if let Err(err) = runtime.begin_verify_durable(permit_ledger, verify_ts) {
                return Err(record_poststart_failure(
                    runtime,
                    permit_ledger,
                    ExecutionEvent::ConnectionLost,
                    verify_ts,
                    err,
                ));
            }
            verify_postcondition_and_finalize(
                connector,
                session,
                profile,
                negotiated,
                appraisal_ctx,
                independent_verifier,
                credential,
                binding,
                context_provider,
                step_input,
                runtime,
                permit_ledger,
                start_now_unix,
                post_exec_sample,
                verify_ts,
            )
        }
        Ok(ConnectorStepResult::RebootRequired {
            pre_reboot_boot_digest,
        }) => {
            let post_exec_sample = context_provider.sample_dispatch_context();
            let cp_ts = match &post_exec_sample {
                Ok(snap) => monotonic_runtime_ts(runtime, snap.now_unix),
                Err(_) => monotonic_runtime_ts(runtime, start_now_unix),
            };
            let resume_binding_digest = match compute_reboot_resume_binding_digest(
                binding.lease,
                binding.crypto_profile,
                binding.verified_sealed_refs,
            ) {
                Ok(digest) => digest,
                Err(err) => {
                    return Err(record_poststart_failure(
                        runtime,
                        permit_ledger,
                        ExecutionEvent::ConnectionLost,
                        cp_ts,
                        err,
                    ));
                }
            };
            let boot_hex = pre_reboot_boot_digest.to_hex();
            let short_hex = &boot_hex[..16];
            let checkpoint_id = format!(
                "reboot-a{}-h{}-{short_hex}",
                runtime.attempt(),
                runtime.history().len(),
            );
            if let Err(err) = runtime.checkpoint_reboot_durable(
                checkpoint_id,
                pre_reboot_boot_digest,
                Some(resume_binding_digest),
                permit_ledger,
                cp_ts,
            ) {
                return Err(record_poststart_failure(
                    runtime,
                    permit_ledger,
                    ExecutionEvent::ConnectionLost,
                    cp_ts,
                    err,
                ));
            }
            Ok((ExecutionState::AwaitingReboot, None))
        }
        Ok(ConnectorStepResult::Failed) => {
            let st = runtime.apply_with_durable_progress(
                ExecutionEvent::ExecutionFailed,
                permit_ledger,
                monotonic_runtime_ts(runtime, start_now_unix),
            )?;
            Ok((st, None))
        }
        Ok(ConnectorStepResult::ConnectionLost) => {
            let st = runtime.apply_with_durable_progress(
                ExecutionEvent::ConnectionLost,
                permit_ledger,
                monotonic_runtime_ts(runtime, start_now_unix),
            )?;
            Ok((st, None))
        }
        Err(err) => Err(record_poststart_failure(
            runtime,
            permit_ledger,
            ExecutionEvent::ConnectionLost,
            monotonic_runtime_ts(runtime, start_now_unix),
            err,
        )),
    }
}

/// Orchestrate one agentless step with mandatory single-use [`ConsumedExecutionPermit`],
/// live clock/safety/horizon/epoch/signed-bound/credential/exception checks sampled **before
/// `acquire`, freshly after `acquire`, after remote step execution, and before postcondition
/// finalization** via `context_provider`, centralized transport floor, post-acquire verification
/// of actual negotiated session parameters, cryptographically verified independent verifier, and
/// step-bound credential enforcement, driving [`ExecutionRuntime`] strictly through
/// `Leased -> Staged -> Running -> AwaitingReboot|Verifying -> Succeeded|Failed|Unknown|Expired`.
///
/// Any pre-acquire or post-acquire gate rejection on a matched runtime transitions it
/// deterministically (leaving `execution_started = false` and `DestructiveEffectStatus::NotStarted`).
/// [`ExecutionEvent::Start`] is applied **only after** `connector.acquire` succeeds AND fresh
/// post-acquire revalidation (including [`AgentlessConnector::negotiated_properties`]) passes.
/// Irreversible destructive-effect advancements (`Applied` / `Completed`), reboot checkpoints, and
/// monotonic progress watermarks are persisted in `permit_ledger` **before** mutating the in-memory
/// runtime. Once `connector.acquire` succeeds, `connector.release` is invoked unconditionally
/// across every success or error path, and connector/validation errors are never masked by
/// follow-up runtime state transitions.
///
/// # Errors
///
/// Returns [`ExecutionError`] if permit bindings, live horizon/signed-bound/safety checks,
/// pre-acquire or post-acquire gates, post-execution horizon checks, state transitions, or
/// connector operations fail.
#[expect(
    clippy::too_many_arguments,
    reason = "Explicit orchestration arguments enforce all security gates without ambient state"
)]
pub fn execute_agentless_step<C: AgentlessConnector, P: DispatchContextProvider>(
    connector: &mut C,
    profile: &ConnectorProfile,
    observed_transport: &TransportAppraisalInput,
    appraisal_ctx: &TransportAppraisalContext<'_>,
    independent_verifier: Option<&VerifiedIndependentVerifier>,
    credential: &BoundCredential,
    permit: ConsumedExecutionPermit,
    context_provider: &mut P,
    step_input: &AgentlessStepInput,
    runtime: &mut ExecutionRuntime,
    permit_ledger: &mut dyn ExecutionPermitLedger,
) -> Result<(ExecutionState, Option<Sha512Digest>), ExecutionError> {
    let effect_key = ActionEffectKey {
        tenant_id: permit.tenant_id().clone(),
        operation_id: permit.operation_id().to_owned(),
        action_id: permit.step_id().to_owned(),
        target_id: permit.target_id().to_owned(),
        plan_digest: permit.plan_digest(),
    };
    if runtime.tenant_id() != permit.tenant_id()
        || runtime.operation_id() != permit.operation_id()
        || runtime.step_id() != permit.step_id()
        || runtime.target_id() != permit.target_id()
        || runtime.plan_digest() != permit.plan_digest()
        || runtime.machine().step_kind() != permit.step_kind()
        || runtime.lease_id() != Some(permit.lease().lease_id())
    {
        return Err(abort_unstarted_destructive_on_mismatch(
            &permit,
            permit_ledger,
            &effect_key,
            ExecutionError::AuthDenied(
                "execution runtime does not match consumed execution permit",
            ),
        ));
    }
    if step_input.target_id != permit.target_id()
        || step_input.step_id != permit.step_id()
        || step_input.impact_class != permit.impact_class()
        || step_input.plan_digest != permit.plan_digest()
        || step_input.sealed_refs.as_ref() != permit.verified_sealed_refs()
    {
        return Err(abort_unstarted_destructive_on_mismatch(
            &permit,
            permit_ledger,
            &effect_key,
            ExecutionError::AuthDenied(
                "agentless step input does not match consumed execution permit",
            ),
        ));
    }
    if permit.requires_effect_guard() {
        let Some(rec) = permit_ledger.get_destructive_effect(&effect_key)? else {
            return Err(ExecutionError::Conflict(
                "destructive execution step lacks a durable effect guard",
            ));
        };
        if rec.active_lease_id != permit.lease().lease_id()
            || !rec.runtime_bound
            || rec.execution_started
            || rec.status != DestructiveEffectStatus::PotentiallyApplied
        {
            return Err(ExecutionError::Conflict(
                "durable destructive-effect guard blocks executing this permit",
            ));
        }
    }

    let pre_snap = match context_provider.sample_dispatch_context() {
        Ok(snap) => snap,
        Err(err) => {
            // When authoritative time cannot be sampled, record the pre-start rejection at the
            // monotonic floor `max(last_recorded_at, lease.issued_at_unix)` so audit history never
            // moves backward.
            let fallback_ts = monotonic_runtime_ts(runtime, permit.lease().window().issued_at_unix);
            return Err(record_prestart_failure(
                runtime,
                &permit,
                permit_ledger,
                &effect_key,
                prestart_rejection_event(&err),
                fallback_ts,
                err,
            ));
        }
    };
    let pre_ctx = pre_snap.as_context();

    // Enforce all pre-acquire gates BEFORE opening any remote session; any rejection records a
    // clean pre-start terminal state on `runtime` and clears the unstarted durable guard without
    // setting `execution_started`.
    let (appraisal, target_binding) = match (|| -> Result<
        (VerifiedTransportAppraisal, VerifiedConnectorTargetBinding),
        ExecutionError,
    > {
        if connector.transport() != profile.transport() {
            return Err(ExecutionError::Validation(
                "connector transport does not match connector profile",
            ));
        }
        check_dispatch_horizon(&permit, &pre_ctx)?;
        if profile.target_id() != permit.target_id() {
            return Err(ExecutionError::AuthDenied(
                "connector profile target_id does not match consumed execution permit",
            ));
        }
        let Some(target_binding) = permit.connector_target_binding().cloned() else {
            return Err(ExecutionError::AuthDenied(
                "agentless execution requires a signed connector_target_binding in the compiled plan",
            ));
        };
        if profile.transport() != target_binding.transport()
            || profile.host_endpoint() != target_binding.host_endpoint()
            || profile.pinned_host_identity() != target_binding.pinned_host_identity()
            || profile.transport_exception_id() != target_binding.transport_exception_id()
            || profile.legacy_mechanism_exception_id()
                != target_binding.legacy_mechanism_exception_id()
        {
            return Err(ExecutionError::AuthDenied(
                "connector profile does not match plan-bound connector_target_binding",
            ));
        }
        if appraisal_ctx.tenant_id != permit.tenant_id()
            || appraisal_ctx.target_id != permit.target_id()
            || appraisal_ctx.crypto_profile != permit.crypto_profile()
            || appraisal_ctx.impact_class != permit.impact_class()
            || appraisal_ctx.plan_digest != Some(permit.plan_digest())
        {
            return Err(ExecutionError::AuthDenied(
                "transport appraisal context does not match permit tenant, target, crypto profile, impact class, or plan",
            ));
        }
        let appraisal = appraise_transport_with_uncertainty(
            profile,
            observed_transport,
            appraisal_ctx,
            pre_snap.now_unix,
            pre_snap.clock_uncertainty_secs,
            pre_snap.min_epochs,
            pre_snap.min_recovery_generation,
        )?;
        enforce_independent_verifier(
            step_input.impact_class,
            independent_verifier,
            permit.tenant_id(),
            permit.operation_id(),
            permit.step_id(),
            Some(permit.lease().lease_id()),
            permit.plan_digest(),
            permit.target_id(),
            pre_snap.now_unix,
            pre_snap.clock_uncertainty_secs,
        )?;
        credential.verify_binding_with_uncertainty(
            permit.tenant_id(),
            permit.operation_id(),
            permit.lease().lease_id(),
            permit.plan_digest(),
            permit.step_id(),
            permit.target_id(),
            pre_snap.now_unix,
            pre_snap.clock_uncertainty_secs,
        )?;
        Ok((appraisal, target_binding))
    })() {
        Ok(pair) => pair,
        Err(err) => {
            return Err(record_prestart_failure(
                runtime,
                &permit,
                permit_ledger,
                &effect_key,
                prestart_rejection_event(&err),
                monotonic_runtime_ts(runtime, pre_snap.now_unix),
                err,
            ));
        }
    };

    // Stage inputs prior to acquisition, but defer `Start` until after session acquisition AND
    // fresh post-acquire revalidation both succeed.
    if let Err(err) = runtime.apply_with_durable_progress(
        ExecutionEvent::StageInputs,
        permit_ledger,
        pre_snap.now_unix,
    ) {
        let fallback_ts = monotonic_runtime_ts(runtime, pre_snap.now_unix);
        return Err(record_prestart_failure(
            runtime,
            &permit,
            permit_ledger,
            &effect_key,
            prestart_rejection_event(&err),
            fallback_ts,
            err,
        ));
    }

    let mut session = match connector.acquire(&appraisal, credential) {
        Ok(s) => s,
        Err(err) => {
            // `Staged` + `ConnectionLost` records a clean non-uncertain `Failed` state without
            // setting `execution_started` or the destructive applied latch.
            return Err(record_prestart_failure(
                runtime,
                &permit,
                permit_ledger,
                &effect_key,
                ExecutionEvent::ConnectionLost,
                monotonic_runtime_ts(runtime, pre_snap.now_unix),
                err,
            ));
        }
    };

    let binding = VerifiedDispatchBinding::from_permit(&permit);

    // No early returns are permitted between `acquire` and `release`: wrap the entire in-session
    // execution inside a closure so `connector.release(session)` always runs unconditionally.
    let outcome = (|| -> Result<(ExecutionState, Option<Sha512Digest>), ExecutionError> {
        let post_snap = match context_provider.sample_dispatch_context() {
            Ok(snap) => snap,
            Err(err) => {
                let fallback_ts = monotonic_runtime_ts(runtime, pre_snap.now_unix);
                return Err(record_prestart_failure(
                    runtime,
                    &permit,
                    permit_ledger,
                    &effect_key,
                    prestart_rejection_event(&err),
                    fallback_ts,
                    err,
                ));
            }
        };

        let negotiated = match verify_negotiated_session_post_acquire(
            connector,
            &session,
            profile,
            &target_binding,
            &binding,
            appraisal_ctx,
            independent_verifier,
            credential,
            &post_snap,
        ) {
            Ok(negotiated) => negotiated,
            Err(err) => {
                return Err(record_prestart_failure(
                    runtime,
                    &permit,
                    permit_ledger,
                    &effect_key,
                    prestart_rejection_event(&err),
                    monotonic_runtime_ts(runtime, post_snap.now_unix),
                    err,
                ));
            }
        };

        if permit.requires_effect_guard() {
            if let Err(err) = runtime.start_destructive(permit_ledger, post_snap.now_unix) {
                return Err(reconcile_destructive_start_failure(
                    runtime,
                    &permit,
                    permit_ledger,
                    &effect_key,
                    post_snap.now_unix,
                    err,
                ));
            }
        } else if let Err(err) = runtime.apply_with_durable_progress(
            ExecutionEvent::Start,
            permit_ledger,
            post_snap.now_unix,
        ) {
            let fallback_ts = monotonic_runtime_ts(runtime, post_snap.now_unix);
            return Err(record_prestart_failure(
                runtime,
                &permit,
                permit_ledger,
                &effect_key,
                prestart_rejection_event(&err),
                fallback_ts,
                err,
            ));
        }

        run_connector_step_and_finalize(
            connector,
            &mut session,
            profile,
            &negotiated,
            appraisal_ctx,
            independent_verifier,
            credential,
            &binding,
            context_provider,
            step_input,
            runtime,
            permit_ledger,
            post_snap.now_unix,
        )
    })();

    connector.release(session);
    outcome
}

fn fail_awaiting_reboot_if_terminal(
    runtime: &mut ExecutionRuntime,
    permit_ledger: &mut dyn ExecutionPermitLedger,
    fallback_ts: u64,
    err: ExecutionError,
) -> ExecutionError {
    if let Some(ev) = awaiting_reboot_termination_event(&err) {
        return record_poststart_failure(runtime, permit_ledger, ev, fallback_ts, err);
    }
    err
}

/// Resume an agentless step currently paused in [`ExecutionState::AwaitingReboot`] after
/// [`execute_agentless_step`] recorded a durable [`RebootCheckpoint`], including after executor
/// process restart and [`ExecutionRuntime::rehydrate`] rehydration.
///
/// Re-verifies every durable binding (`OperationAuthorizationRecord`, committed step permit,
/// active destructive-effect guard, and the checkpoint's cryptographic `resume_binding_digest`
/// over `(lease, crypto_profile, sealed_refs)`), acquires and re-appraises a fresh connector
/// session, probes authenticated host boot state via [`AgentlessConnector::probe_boot_identity`],
/// and transitions atomically:
/// - If `boot_digest` matches `pre_reboot_boot_digest`, returns [`ExecutionError::Conflict`] while
///   leaving `runtime` intact in [`ExecutionState::AwaitingReboot`].
/// - If `effect_already_applied == true`, atomically clears the checkpoint, latches
///   [`DestructiveEffectStatus::Applied`] (for destructive steps), enters
///   [`ExecutionState::Verifying`], and runs independent postcondition verification.
/// - If `effect_already_applied == false`, atomically clears the checkpoint, enters
///   [`ExecutionState::Running`], and executes the step on the authenticated post-reboot session.
///
/// Once `connector.acquire` succeeds, `connector.release` runs unconditionally across every
/// success or error path.
///
/// # Errors
///
/// Returns [`ExecutionError`] if durable bindings or `resume_binding_digest` fail verification,
/// live horizon/safety/transport/verifier/credential checks fail, the host has not rebooted, or
/// connector/ledger operations fail.
#[expect(
    clippy::too_many_arguments,
    reason = "Explicit post-reboot resumption arguments enforce durable binding, transport floor, independent verifier, credential, and live horizon gates without ambient state"
)]
pub fn resume_agentless_reboot<C: AgentlessConnector, P: DispatchContextProvider>(
    connector: &mut C,
    profile: &ConnectorProfile,
    observed_transport: &TransportAppraisalInput,
    appraisal_ctx: &TransportAppraisalContext<'_>,
    independent_verifier: Option<&VerifiedIndependentVerifier>,
    credential: &BoundCredential,
    lease: &ExecutionLease,
    context_provider: &mut P,
    step_input: &AgentlessStepInput,
    runtime: &mut ExecutionRuntime,
    permit_ledger: &mut dyn ExecutionPermitLedger,
) -> Result<(ExecutionState, Option<Sha512Digest>), ExecutionError> {
    if runtime.state() != ExecutionState::AwaitingReboot {
        return Err(ExecutionError::Conflict(
            "resume_agentless_reboot requires runtime in AwaitingReboot state",
        ));
    }
    let Some(mem_cp) = runtime.active_reboot_checkpoint().cloned() else {
        return Err(ExecutionError::Conflict(
            "awaiting-reboot runtime lacks an active reboot checkpoint",
        ));
    };
    if runtime.lease_id() != Some(lease.lease_id())
        || lease.tenant_id() != runtime.tenant_id()
        || lease.operation_id() != runtime.operation_id()
        || lease.step_id() != runtime.step_id()
    {
        return Err(ExecutionError::AuthDenied(
            "execution lease does not match awaiting-reboot runtime",
        ));
    }
    let step_key = StepPermitReplayKey {
        tenant_id: runtime.tenant_id().clone(),
        operation_id: runtime.operation_id().to_owned(),
        step_id: runtime.step_id().to_owned(),
        target_id: runtime.target_id().to_owned(),
        plan_digest: runtime.plan_digest(),
        lease_id: lease.lease_id().to_owned(),
    };
    if !permit_ledger.is_step_permit_committed(&step_key)? {
        return Err(ExecutionError::Conflict(
            "awaiting-reboot step permit is not durably committed",
        ));
    }
    let durable_cp = permit_ledger.get_reboot_checkpoint(&step_key)?;
    if durable_cp.as_ref() != Some(&mem_cp) {
        return Err(ExecutionError::Conflict(
            "active reboot checkpoint does not match durable ledger record",
        ));
    }
    let Some(expected_binding_digest) = mem_cp.resume_binding_digest else {
        return Err(ExecutionError::AuthDenied(
            "reboot checkpoint lacks connector resume_binding_digest",
        ));
    };
    let candidate_binding_digest = compute_reboot_resume_binding_digest(
        lease,
        appraisal_ctx.crypto_profile,
        step_input.sealed_refs.as_ref(),
    )?;
    if candidate_binding_digest != expected_binding_digest {
        return Err(ExecutionError::AuthDenied(
            "lease, crypto_profile, or sealed_refs do not match durable reboot checkpoint binding",
        ));
    }

    let op_key = OperationAuthorizationKey {
        tenant_id: runtime.tenant_id().clone(),
        operation_id: runtime.operation_id().to_owned(),
        plan_digest: runtime.plan_digest(),
    };
    let Some(op_auth) = permit_ledger.get_operation_authorization(&op_key)? else {
        return Err(ExecutionError::AuthDenied(
            "awaiting-reboot runtime lacks a durable operation authorization record",
        ));
    };
    if op_auth.status != OperationAuthorizationStatus::Committed {
        return Err(ExecutionError::AuthDenied(
            "awaiting-reboot operation authorization is not committed",
        ));
    }
    let Some(approved_action) = op_auth.approved_actions.get(runtime.step_id()) else {
        return Err(ExecutionError::AuthDenied(
            "awaiting-reboot step is not present in durable operation authorization",
        ));
    };
    if approved_action.target() != runtime.target_id()
        || approved_action.step_kind() != runtime.machine().step_kind()
    {
        return Err(ExecutionError::AuthDenied(
            "awaiting-reboot runtime target or step kind does not match durable authorization",
        ));
    }
    let Some(target_binding) = approved_action.connector_target_binding().cloned() else {
        return Err(ExecutionError::AuthDenied(
            "agentless reboot resume requires a signed connector_target_binding in durable authorization",
        ));
    };
    if step_input.target_id != runtime.target_id()
        || step_input.step_id != runtime.step_id()
        || step_input.impact_class != op_auth.impact_class
        || step_input.plan_digest != runtime.plan_digest()
    {
        return Err(ExecutionError::AuthDenied(
            "agentless step input does not match awaiting-reboot runtime or durable authorization",
        ));
    }
    if runtime.is_effect_guarded() {
        let effect_key = ActionEffectKey {
            tenant_id: runtime.tenant_id().clone(),
            operation_id: runtime.operation_id().to_owned(),
            action_id: runtime.step_id().to_owned(),
            target_id: runtime.target_id().to_owned(),
            plan_digest: runtime.plan_digest(),
        };
        let Some(rec) = permit_ledger.get_destructive_effect(&effect_key)? else {
            return Err(ExecutionError::Conflict(
                "destructive awaiting-reboot step lacks a durable effect guard",
            ));
        };
        if rec.active_lease_id != lease.lease_id()
            || !rec.runtime_bound
            || !rec.execution_started
            || rec.status != DestructiveEffectStatus::PotentiallyApplied
        {
            return Err(ExecutionError::Conflict(
                "durable destructive-effect guard blocks resuming this reboot checkpoint",
            ));
        }
    }
    if connector.transport() != profile.transport() {
        return Err(ExecutionError::Validation(
            "connector transport does not match connector profile",
        ));
    }
    if profile.target_id() != runtime.target_id() {
        return Err(ExecutionError::AuthDenied(
            "connector profile target_id does not match awaiting-reboot runtime",
        ));
    }
    if profile.transport() != target_binding.transport()
        || profile.host_endpoint() != target_binding.host_endpoint()
        || profile.pinned_host_identity() != target_binding.pinned_host_identity()
        || profile.transport_exception_id() != target_binding.transport_exception_id()
        || profile.legacy_mechanism_exception_id() != target_binding.legacy_mechanism_exception_id()
    {
        return Err(ExecutionError::AuthDenied(
            "connector profile does not match plan-bound connector_target_binding",
        ));
    }
    if appraisal_ctx.tenant_id != runtime.tenant_id()
        || appraisal_ctx.target_id != runtime.target_id()
        || appraisal_ctx.impact_class != op_auth.impact_class
        || appraisal_ctx.plan_digest != Some(runtime.plan_digest())
    {
        return Err(ExecutionError::AuthDenied(
            "transport appraisal context does not match awaiting-reboot runtime or durable authorization",
        ));
    }

    let tenant_id = runtime.tenant_id().clone();
    let operation_id = runtime.operation_id().to_owned();
    let step_id = runtime.step_id().to_owned();
    let target_id = runtime.target_id().to_owned();
    let plan_digest = runtime.plan_digest();
    let binding = VerifiedDispatchBinding {
        tenant_id: &tenant_id,
        operation_id: &operation_id,
        step_id: &step_id,
        target_id: &target_id,
        plan_digest,
        crypto_profile: appraisal_ctx.crypto_profile,
        impact_class: op_auth.impact_class,
        auth_bounds: op_auth.auth_bounds,
        lease,
        verified_sealed_refs: step_input.sealed_refs.as_ref(),
    };

    let pre_snap = match context_provider.sample_dispatch_context() {
        Ok(snap) => snap,
        Err(err) => {
            let fallback_ts = monotonic_runtime_ts(runtime, lease.window().issued_at_unix);
            return Err(fail_awaiting_reboot_if_terminal(
                runtime,
                permit_ledger,
                fallback_ts,
                err,
            ));
        }
    };

    let appraisal = match (|| -> Result<VerifiedTransportAppraisal, ExecutionError> {
        check_dispatch_horizon_binding(&binding, &pre_snap.as_context())?;
        let appraisal = appraise_transport_with_uncertainty(
            profile,
            observed_transport,
            appraisal_ctx,
            pre_snap.now_unix,
            pre_snap.clock_uncertainty_secs,
            pre_snap.min_epochs,
            pre_snap.min_recovery_generation,
        )?;
        enforce_independent_verifier(
            binding.impact_class,
            independent_verifier,
            binding.tenant_id,
            binding.operation_id,
            binding.step_id,
            Some(binding.lease.lease_id()),
            binding.plan_digest,
            binding.target_id,
            pre_snap.now_unix,
            pre_snap.clock_uncertainty_secs,
        )?;
        credential.verify_binding_with_uncertainty(
            binding.tenant_id,
            binding.operation_id,
            binding.lease.lease_id(),
            binding.plan_digest,
            binding.step_id,
            binding.target_id,
            pre_snap.now_unix,
            pre_snap.clock_uncertainty_secs,
        )?;
        Ok(appraisal)
    })() {
        Ok(a) => a,
        Err(err) => {
            let fallback_ts = monotonic_runtime_ts(runtime, pre_snap.now_unix);
            return Err(fail_awaiting_reboot_if_terminal(
                runtime,
                permit_ledger,
                fallback_ts,
                err,
            ));
        }
    };

    let mut session = connector.acquire(&appraisal, credential)?;

    let outcome = (|| -> Result<(ExecutionState, Option<Sha512Digest>), ExecutionError> {
        let post_snap = match context_provider.sample_dispatch_context() {
            Ok(snap) => snap,
            Err(err) => {
                let fallback_ts = monotonic_runtime_ts(runtime, pre_snap.now_unix);
                return Err(fail_awaiting_reboot_if_terminal(
                    runtime,
                    permit_ledger,
                    fallback_ts,
                    err,
                ));
            }
        };

        let negotiated = match verify_negotiated_session_post_acquire(
            connector,
            &session,
            profile,
            &target_binding,
            &binding,
            appraisal_ctx,
            independent_verifier,
            credential,
            &post_snap,
        ) {
            Ok(negotiated) => negotiated,
            Err(err) => {
                let fallback_ts = monotonic_runtime_ts(runtime, post_snap.now_unix);
                return Err(fail_awaiting_reboot_if_terminal(
                    runtime,
                    permit_ledger,
                    fallback_ts,
                    err,
                ));
            }
        };

        let obs = connector.probe_boot_identity(&mut session, step_input)?;
        let resume_ts = monotonic_runtime_ts(runtime, post_snap.now_unix);
        let resumed_state = runtime.resume_from_reboot_durable(
            &mem_cp.checkpoint_id,
            obs.boot_digest,
            obs.effect_already_applied,
            permit_ledger,
            resume_ts,
        )?;

        if obs.effect_already_applied {
            let post_probe_sample = context_provider.sample_dispatch_context();
            let verify_ts = match &post_probe_sample {
                Ok(snap) => monotonic_runtime_ts(runtime, snap.now_unix),
                Err(_) => monotonic_runtime_ts(runtime, post_snap.now_unix),
            };
            verify_postcondition_and_finalize(
                connector,
                &mut session,
                profile,
                &negotiated,
                appraisal_ctx,
                independent_verifier,
                credential,
                &binding,
                context_provider,
                step_input,
                runtime,
                permit_ledger,
                post_snap.now_unix,
                post_probe_sample,
                verify_ts,
            )
        } else {
            let _ = resumed_state;
            run_connector_step_and_finalize(
                connector,
                &mut session,
                profile,
                &negotiated,
                appraisal_ctx,
                independent_verifier,
                credential,
                &binding,
                context_provider,
                step_input,
                runtime,
                permit_ledger,
                post_snap.now_unix,
            )
        }
    })();

    connector.release(session);
    outcome
}

fn abort_unstarted_destructive_on_mismatch(
    permit: &ConsumedExecutionPermit,
    permit_ledger: &mut dyn ExecutionPermitLedger,
    effect_key: &ActionEffectKey,
    primary_err: ExecutionError,
) -> ExecutionError {
    if !permit.requires_effect_guard() {
        return primary_err;
    }
    let abort_res = match permit_ledger.get_destructive_effect(effect_key) {
        Ok(Some(rec))
            if rec.active_lease_id == permit.lease().lease_id()
                && !rec.execution_started
                && rec.status == DestructiveEffectStatus::PotentiallyApplied =>
        {
            permit_ledger.abort_destructive_prestart(effect_key, permit.lease().lease_id())
        }
        Ok(_) => Ok(()),
        Err(query_err) => Err(query_err),
    };
    combine_secondary_error(primary_err, abort_res)
}

fn combine_secondary_error(
    primary_err: ExecutionError,
    secondary: Result<(), ExecutionError>,
) -> ExecutionError {
    match secondary {
        Ok(()) => primary_err,
        Err(secondary_err) => ExecutionError::StateRecordingFailed {
            primary: Box::new(primary_err),
            secondary: Box::new(secondary_err),
        },
    }
}

fn combine_two_secondary_errors(
    primary_err: ExecutionError,
    first: Result<(), ExecutionError>,
    second: Result<(), ExecutionError>,
) -> ExecutionError {
    match (first, second) {
        (Ok(()), Ok(())) => primary_err,
        (Err(first_err), Ok(())) => ExecutionError::StateRecordingFailed {
            primary: Box::new(primary_err),
            secondary: Box::new(first_err),
        },
        (Ok(()), Err(second_err)) => ExecutionError::StateRecordingFailed {
            primary: Box::new(primary_err),
            secondary: Box::new(second_err),
        },
        (Err(first_err), Err(second_err)) => ExecutionError::StateRecordingFailed {
            primary: Box::new(primary_err),
            secondary: Box::new(ExecutionError::StateRecordingFailed {
                primary: Box::new(first_err),
                secondary: Box::new(second_err),
            }),
        },
    }
}

struct PermitCommitCleanup<'a> {
    replay_key: &'a StepPermitReplayKey,
    permit_token: PermitReservationToken,
    effect_key: &'a ActionEffectKey,
    lease_id: &'a str,
    effect_token: Option<PermitReservationToken>,
    commit_attempted: bool,
}

fn cleanup_after_permit_commit_failure(
    permit_ledger: &mut dyn ExecutionPermitLedger,
    ctx: PermitCommitCleanup<'_>,
    primary_err: ExecutionError,
) -> ExecutionError {
    let step_cleanup = if ctx.commit_attempted {
        match permit_ledger.is_step_permit_committed(ctx.replay_key) {
            Ok(false) => {
                permit_ledger.release_step_permit_reservation(ctx.replay_key, ctx.permit_token)
            }
            Ok(true) => Err(ExecutionError::Conflict(
                "step permit was durably committed despite commit error",
            )),
            Err(query_err) => Err(query_err),
        }
    } else {
        permit_ledger.release_step_permit_reservation(ctx.replay_key, ctx.permit_token)
    };
    let destructive_cleanup = if let Some(effect_token) = ctx.effect_token {
        if ctx.commit_attempted {
            match permit_ledger.get_destructive_effect(ctx.effect_key) {
                Ok(Some(rec)) if rec.active_lease_id == ctx.lease_id => {
                    Err(ExecutionError::Conflict(
                        "destructive-effect guard was durably committed despite commit error",
                    ))
                }
                Ok(_) => permit_ledger.release_destructive_effect_reservation(
                    ctx.effect_key,
                    ctx.lease_id,
                    effect_token,
                ),
                Err(query_err) => Err(query_err),
            }
        } else {
            permit_ledger.release_destructive_effect_reservation(
                ctx.effect_key,
                ctx.lease_id,
                effect_token,
            )
        }
    } else {
        Ok(())
    };
    combine_two_secondary_errors(primary_err, step_cleanup, destructive_cleanup)
}

fn reconcile_destructive_start_failure(
    runtime: &mut ExecutionRuntime,
    permit: &ConsumedExecutionPermit,
    permit_ledger: &mut dyn ExecutionPermitLedger,
    effect_key: &ActionEffectKey,
    now_unix: u64,
    primary_err: ExecutionError,
) -> ExecutionError {
    let failure_ts = runtime
        .history()
        .last()
        .map_or(now_unix, |last| last.recorded_at_unix.max(now_unix));
    match permit_ledger.get_destructive_effect(effect_key) {
        Ok(Some(rec))
            if rec.active_lease_id == permit.lease().lease_id()
                && !rec.execution_started
                && rec.status == DestructiveEffectStatus::PotentiallyApplied =>
        {
            record_prestart_failure(
                runtime,
                permit,
                permit_ledger,
                effect_key,
                ExecutionEvent::ExecutionFailed,
                failure_ts,
                primary_err,
            )
        }
        Ok(Some(rec))
            if rec.active_lease_id == permit.lease().lease_id() && rec.execution_started =>
        {
            let rt_res = runtime
                .record_uncertain_destructive_start(permit_ledger, now_unix, failure_ts)
                .map(|_| ());
            combine_secondary_error(primary_err, rt_res)
        }
        Ok(_) => ExecutionError::StateRecordingFailed {
            primary: Box::new(primary_err),
            secondary: Box::new(ExecutionError::Conflict(
                "durable destructive-effect guard is in an unexpected state after start failure",
            )),
        },
        Err(query_err) => ExecutionError::StateRecordingFailed {
            primary: Box::new(primary_err),
            secondary: Box::new(query_err),
        },
    }
}

fn record_prestart_failure(
    runtime: &mut ExecutionRuntime,
    permit: &ConsumedExecutionPermit,
    permit_ledger: &mut dyn ExecutionPermitLedger,
    effect_key: &ActionEffectKey,
    event: ExecutionEvent,
    now_unix: u64,
    primary_err: ExecutionError,
) -> ExecutionError {
    let runtime_res = runtime
        .apply_with_durable_progress(event, permit_ledger, now_unix)
        .map(|_| ());
    let abort_res = if permit.requires_effect_guard() {
        permit_ledger.abort_destructive_prestart(effect_key, permit.lease().lease_id())
    } else {
        Ok(())
    };
    combine_two_secondary_errors(primary_err, abort_res, runtime_res)
}

fn record_poststart_failure(
    runtime: &mut ExecutionRuntime,
    permit_ledger: &mut dyn ExecutionPermitLedger,
    event: ExecutionEvent,
    now_unix: u64,
    primary_err: ExecutionError,
) -> ExecutionError {
    match runtime.apply_with_durable_progress(event, permit_ledger, now_unix) {
        Ok(_) => primary_err,
        Err(rt_err) => ExecutionError::StateRecordingFailed {
            primary: Box::new(primary_err),
            secondary: Box::new(rt_err),
        },
    }
}

/// Key indexing a registered connector in [`ConnectorRegistry`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConnectorRegistryKey {
    /// Capability identifier from `munio-support-profiles`.
    pub capability_id: String,
    /// Operating mode (`Server`, `Remote`, `SelfMode`).
    pub mode: OperatingMode,
    /// Target support profile identifier.
    pub support_profile: SupportProfileId,
}

/// Resolved connector binding paired with its authoritative support-profile [`ResolutionOutcome`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedConnector {
    /// Registered canonical connector identifier.
    pub connector_id: String,
    /// Transport used by the registered connector.
    pub transport: ConnectorTransport,
    /// Authoritative capability resolution outcome (`Supported` or `Partial`).
    pub support_outcome: ResolutionOutcome,
}

/// Support-profile-aware registry mapping `(capability_id, OperatingMode, SupportProfileId)` to
/// concrete connector bindings.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ConnectorRegistry {
    entries: BTreeMap<ConnectorRegistryKey, (String, ConnectorTransport)>,
}

impl ConnectorRegistry {
    /// Create an empty [`ConnectorRegistry`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    /// Register a connector for `(capability_id, mode, support_profile)` after verifying that
    /// `capability_id` is registered in `munio-support-profiles` and `connector_id` is canonical.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Validation`] if `capability_id` is unknown or `connector_id` is
    /// non-canonical, or [`ExecutionError::Conflict`] if the key is already registered.
    pub fn register(
        &mut self,
        capability_id: &str,
        mode: OperatingMode,
        support_profile: SupportProfileId,
        connector_id: String,
        transport: ConnectorTransport,
    ) -> Result<(), ExecutionError> {
        if find_capability(capability_id).is_none() {
            return Err(ExecutionError::Validation(
                "capability_id is not registered in munio-support-profiles",
            ));
        }
        if !is_canonical_identifier(&connector_id) {
            return Err(ExecutionError::Validation(
                "connector_id must be a canonical identifier",
            ));
        }
        let key = ConnectorRegistryKey {
            capability_id: capability_id.to_owned(),
            mode,
            support_profile,
        };
        if self.entries.contains_key(&key) {
            return Err(ExecutionError::Conflict(
                "connector already registered for (capability, mode, support_profile)",
            ));
        }
        self.entries.insert(key, (connector_id, transport));
        Ok(())
    }

    /// Resolve a connector for `(capability_id, mode, support_profile, integration_ctx)`.
    ///
    /// Evaluates [`resolve_triple`] first and refuses with
    /// [`ExecutionError::CapabilityUnavailable`] (exit 7) if the capability is unknown,
    /// `NotSupported`, missing an integration prerequisite, or has no registered connector.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::CapabilityUnavailable`] whenever support-profile resolution or
    /// registry lookup cannot satisfy the requested triple.
    pub fn resolve(
        &self,
        capability_id: &str,
        mode: OperatingMode,
        support_profile: SupportProfileId,
        integration_ctx: IntegrationContext,
    ) -> Result<ResolvedConnector, ExecutionError> {
        let Some(cap) = find_capability(capability_id) else {
            return Err(ExecutionError::CapabilityUnavailable {
                limit_id: None,
                reason: "requested capability is not registered in support profiles",
            });
        };
        let outcome =
            resolve_triple(cap, mode, support_profile, integration_ctx).map_err(|_| {
                ExecutionError::CapabilityUnavailable {
                    limit_id: None,
                    reason: "integration prerequisite missing for requested capability and profile",
                }
            })?;
        if let ResolutionOutcome::NotSupported { limit_id } = outcome {
            return Err(ExecutionError::CapabilityUnavailable {
                limit_id,
                reason: "capability is not supported for this mode and support profile",
            });
        }
        let key = ConnectorRegistryKey {
            capability_id: capability_id.to_owned(),
            mode,
            support_profile,
        };
        let Some((connector_id, transport)) = self.entries.get(&key) else {
            return Err(ExecutionError::CapabilityUnavailable {
                limit_id: None,
                reason: "no connector registered for (capability, mode, support_profile)",
            });
        };
        Ok(ResolvedConnector {
            connector_id: connector_id.clone(),
            transport: *transport,
            support_outcome: outcome,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssh_exception_kex_admits_all_approved_algorithms_and_rejects_unapproved() {
        assert!(is_admitted_ssh_exception_kex(
            CryptoProfile::HybridDefenseInDepth,
            Some(SSH_PQ_KEX_PREFERRED),
        ));
        assert!(is_admitted_ssh_exception_kex(
            CryptoProfile::HybridDefenseInDepth,
            Some(SSH_PQ_KEX_LATTICE_ONLY),
        ));
        assert!(is_admitted_ssh_exception_kex(
            CryptoProfile::HybridDefenseInDepth,
            Some("curve25519-sha256"),
        ));
        assert!(!is_admitted_ssh_exception_kex(
            CryptoProfile::HybridDefenseInDepth,
            Some("diffie-hellman-group14-sha256"),
        ));
        assert!(!is_admitted_ssh_exception_kex(
            CryptoProfile::HybridDefenseInDepth,
            None,
        ));
        assert!(is_admitted_ssh_exception_kex(
            CryptoProfile::Cnsa2_0,
            Some("ecdh-sha2-nistp384"),
        ));
        assert!(!is_admitted_ssh_exception_kex(
            CryptoProfile::Cnsa2_0,
            Some(SSH_PQ_KEX_PREFERRED),
        ));
    }

    #[test]
    fn independent_verifier_placement_rejects_management_server_and_non_canonical_ids() {
        assert!(!IndependentVerifierPlacement::None.is_outside_management_domain());
        assert!(
            !IndependentVerifierPlacement::InsideManagementTrustDomain
                .is_outside_management_domain()
        );
        assert!(
            !IndependentVerifierPlacement::TargetSideTenantControlled {
                verifier_id: String::new(),
            }
            .is_outside_management_domain()
        );
        assert!(
            !IndependentVerifierPlacement::OperatorHostedIndependent {
                verifier_id: String::from("bad verifier id!"),
            }
            .is_outside_management_domain()
        );
        assert!(
            IndependentVerifierPlacement::TargetSideTenantControlled {
                verifier_id: String::from("verifier-tenant-01"),
            }
            .is_outside_management_domain()
        );
        assert!(
            IndependentVerifierPlacement::OperatorHostedIndependent {
                verifier_id: String::from("verifier-op-01"),
            }
            .is_outside_management_domain()
        );
    }

    #[test]
    fn permit_reservation_token_rejects_zero_and_ledger_exhaustion_fails_closed()
    -> Result<(), ExecutionError> {
        assert!(matches!(
            PermitReservationToken::new(0),
            Err(ExecutionError::Validation(
                "permit reservation token generation must be positive"
            ))
        ));
        let tok = PermitReservationToken::new(42)?;
        assert_eq!(tok.generation(), 42);

        let tenant = TenantId::from_bytes([0x11; 16]);
        let plan_digest = Sha512Digest::from_bytes([0x22; 64]);
        let step_key = StepPermitReplayKey {
            tenant_id: tenant.clone(),
            operation_id: String::from("op-exhaust"),
            step_id: String::from("s-1"),
            target_id: String::from("host-01"),
            plan_digest,
            lease_id: String::from("lease-1"),
        };
        let effect_key = ActionEffectKey {
            tenant_id: tenant,
            operation_id: String::from("op-exhaust"),
            action_id: String::from("s-1"),
            target_id: String::from("host-01"),
            plan_digest,
        };
        let mut ledger = InMemoryExecutionPermitLedger::new();
        ledger.next_reservation_generation = u64::MAX;
        assert!(matches!(
            ledger.reserve_step_permit_owned(
                &step_key,
                StepPermitReservation {
                    owner_executor_id: String::from("exec-1"),
                    reserved_at_unix: 100,
                    expires_at_unix: 200,
                }
            ),
            Err(ExecutionError::Conflict(
                "permit reservation generation counter exhausted"
            ))
        ));
        assert!(matches!(
            ledger.reserve_destructive_effect(&effect_key, "lease-1", 100, 200),
            Err(ExecutionError::Conflict(
                "permit reservation generation counter exhausted"
            ))
        ));
        Ok(())
    }

    #[test]
    fn cleanup_after_permit_commit_failure_fences_destructive_record_by_lease_id()
    -> Result<(), ExecutionError> {
        let tenant = TenantId::from_bytes([0x33; 16]);
        let plan_digest = Sha512Digest::from_bytes([0x44; 64]);
        let effect_key = ActionEffectKey {
            tenant_id: tenant.clone(),
            operation_id: String::from("op-cleanup-fence"),
            action_id: String::from("s-1"),
            target_id: String::from("host-01"),
            plan_digest,
        };
        let prev_step_key = StepPermitReplayKey {
            tenant_id: tenant.clone(),
            operation_id: String::from("op-cleanup-fence"),
            step_id: String::from("s-1"),
            target_id: String::from("host-01"),
            plan_digest,
            lease_id: String::from("lease-prev"),
        };
        let curr_step_key = StepPermitReplayKey {
            tenant_id: tenant,
            operation_id: String::from("op-cleanup-fence"),
            step_id: String::from("s-1"),
            target_id: String::from("host-01"),
            plan_digest,
            lease_id: String::from("lease-curr"),
        };
        let mut ledger = InMemoryExecutionPermitLedger::new();
        let prev_permit_tok = ledger.reserve_step_permit_owned(
            &prev_step_key,
            StepPermitReservation {
                owner_executor_id: String::from("exec-1"),
                reserved_at_unix: 100,
                expires_at_unix: 200,
            },
        )?;
        let prev_effect_tok =
            ledger.reserve_destructive_effect(&effect_key, "lease-prev", 100, 200)?;
        ledger.commit_step_permit_and_destructive_effect(
            &prev_step_key,
            prev_permit_tok,
            &effect_key,
            "lease-prev",
            prev_effect_tok,
            105,
        )?;
        // Clear the prior lease's destructive attempt so a replacement lease may reserve it,
        // leaving a durable record whose `active_lease_id` is still `"lease-prev"`.
        ledger.abort_destructive_prestart(&effect_key, "lease-prev")?;

        // Reserve both for `"lease-curr"` and simulate a commit failure before durable commit.
        let curr_permit_tok = ledger.reserve_step_permit_owned(
            &curr_step_key,
            StepPermitReservation {
                owner_executor_id: String::from("exec-1"),
                reserved_at_unix: 110,
                expires_at_unix: 210,
            },
        )?;
        let curr_effect_tok =
            ledger.reserve_destructive_effect(&effect_key, "lease-curr", 110, 210)?;
        let err = cleanup_after_permit_commit_failure(
            &mut ledger,
            PermitCommitCleanup {
                replay_key: &curr_step_key,
                permit_token: curr_permit_tok,
                effect_key: &effect_key,
                lease_id: "lease-curr",
                effect_token: Some(curr_effect_tok),
                commit_attempted: true,
            },
            ExecutionError::Conflict("simulated commit error"),
        );
        assert!(matches!(
            err,
            ExecutionError::Conflict("simulated commit error")
        ));

        // Both `"lease-curr"` reservations were cleanly released (re-reserving succeeds).
        let retry_permit_tok = ledger.reserve_step_permit_owned(
            &curr_step_key,
            StepPermitReservation {
                owner_executor_id: String::from("exec-1"),
                reserved_at_unix: 115,
                expires_at_unix: 215,
            },
        )?;
        let retry_effect_tok =
            ledger.reserve_destructive_effect(&effect_key, "lease-curr", 115, 215)?;

        // When the durable destructive record DOES belong to `"lease-curr"`, cleanup must report
        // the ambiguous durable commit rather than releasing silently.
        ledger.commit_step_permit_and_destructive_effect(
            &curr_step_key,
            retry_permit_tok,
            &effect_key,
            "lease-curr",
            retry_effect_tok,
            120,
        )?;
        let err_committed = cleanup_after_permit_commit_failure(
            &mut ledger,
            PermitCommitCleanup {
                replay_key: &curr_step_key,
                permit_token: retry_permit_tok,
                effect_key: &effect_key,
                lease_id: "lease-curr",
                effect_token: Some(retry_effect_tok),
                commit_attempted: true,
            },
            ExecutionError::Conflict("simulated post-commit transport error"),
        );
        assert!(matches!(
            err_committed,
            ExecutionError::StateRecordingFailed { .. }
        ));
        assert!(
            err_committed
                .to_string()
                .contains("destructive-effect guard was durably committed despite commit error")
        );
        Ok(())
    }

    #[test]
    fn bound_credential_exposes_validated_validity_bounds() -> Result<(), ExecutionError> {
        let tenant = TenantId::parse("11111111-2222-4333-8444-555555555555")
            .map_err(|_| ExecutionError::Validation("bad test tenant"))?;
        let cred = BoundCredential::new(
            tenant,
            "op-window".to_owned(),
            "lease-window".to_owned(),
            Sha512Digest::from_bytes([0x11; 64]),
            "step-window".to_owned(),
            "target-window".to_owned(),
            1_700_000_000,
            1_700_003_600,
            Sha512Digest::from_bytes([0x22; 64]),
        )?;
        assert_eq!(cred.issued_at_unix(), 1_700_000_000);
        assert_eq!(cred.expires_at_unix(), 1_700_003_600);
        Ok(())
    }
}
