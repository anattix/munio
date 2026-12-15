//! Tenant-scoped execution aggregates and IO-free repository port traits.
//!
//! Defines:
//! - [`AgentRegistration`]: enrolled endpoint agent identity, capability set, protocol version,
//!   and clone-detection quarantine state.
//! - [`ConnectorProfile`]: agentless transport profile enforcing strict `(transport, crypto_floor)`
//!   pairing, explicit structured exception references (forbidding free-string `exception_ref`),
//!   and host-identity pin storage.
//! - [`AgentlessTransportException`] & [`VerifiedAgentlessTransportException`]: quorum-signed,
//!   `<= 30`-day exception scoped to either a specific plan digest or an observe-only target set.
//! - [`LegacyMechanismException`] & [`VerifiedLegacyMechanismException`]: bounded SSH legacy-peer
//!   exception that never waives PQ KEX or host-key pinning, while failing closed with
//!   `LIM-WINRM-LEGACY-MECH` (exit 7) for NTLM/CredSSP.
//! - [`ExecutionLease`]: tenant-scoped execution lease backed by [`munio_kernel::lease`].

use alloc::borrow::ToOwned;
use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

use munio_approver_verify::activation::verify_device_activation_assertion;
use munio_approver_verify::enrollment::{ApprovalPolicy, ApproverSetSnapshot};
use munio_approver_verify::error::ApproverError;
use munio_approver_verify::subject::{
    ApproverAttestation, AttestationSubjectType, ImpactClass, checked_mcj1_u64,
};
use munio_approver_verify::verifier::{SignedApproval, TrustedEpochFloors};
use munio_contracts::digest::Sha512Digest;
use munio_contracts::envelope_frame::{check_component_order, write_lp};
use munio_contracts::ids::{PrincipalId, TenantId, is_canonical_identifier};
use munio_contracts::mcj1::JsonValue;
use munio_crypto::digest::try_sha512;
use munio_crypto::registry::{
    AssuranceLabel, CryptoProfile, GovernanceTrustRootBinding, PolicyDecision, SignatureDomain,
    SignatureSuite, VerifiedProfileException, VerifiedProfileSelection,
};
use munio_crypto::roles::SignatureVerifier;
use munio_crypto::verify::{
    CoSignatureEnvelope, PolicyVerifyError, TrustedComponentKey,
    verify_cosignature_envelope_with_policy,
};
use munio_kernel::KernelError;
use munio_kernel::lease::{
    DEFAULT_MAX_LEASE_DURATION_SECS, LeaseEpochState, LeaseError, LeaseHorizonContext, LeaseWindow,
    renew_with_max_duration, validate_horizon_with_max_duration,
};
use munio_kernel::quorum::{MAX_QUORUM_APPROVERS, QuorumDecision, evaluate_quorum};

use crate::error::{ExecutionError, LIMIT_WINRM_LEGACY_MECH};

/// Normative schema version bound into canonical exception subjects.
pub const EXCEPTION_SUBJECT_SCHEMA_VERSION: &str = "0.1";

/// Minimum admitted agent wire protocol version.
pub const MIN_AGENT_PROTOCOL_VERSION: u16 = 1;

/// Maximum permitted lifetime for any agentless transport or legacy-mechanism exception (30 days).
pub const MAX_EXCEPTION_LIFETIME_SECS: u64 = 30 * 24 * 60 * 60;

/// Maximum trusted lifetime for a single execution lease (`24` hours).
pub const MAX_EXECUTION_LEASE_DURATION_SECS: u64 = DEFAULT_MAX_LEASE_DURATION_SECS;

/// Maximum byte length for a connector host endpoint authority string.
pub const MAX_HOST_ENDPOINT_LEN: usize = 256;

/// Maximum number of legacy SSH peer algorithm identifiers in a single exception record.
pub const MAX_LEGACY_ALGORITHMS: usize = 32;

/// Maximum number of canonical targets bound into one [`AuthorizedTargetSet`].
pub const MAX_AUTHORIZED_TARGET_SET_SIZE: usize = 4096;

/// Domain-separation prefix for canonical enrolled agent public key-set digests.
pub const AGENT_IDENTITY_DIGEST_PREFIX: &[u8] = b"munio/agent-identity/01";

/// Canonical MCJ-1 subject type for authenticated agent hello handshakes.
pub const AGENT_HELLO_SUBJECT_TYPE: &str = "munio.execution.agent-hello.v1";

/// Canonical MCJ-1 subject type for authorized agent re-enrollment approvals.
pub const AGENT_RE_ENROLLMENT_SUBJECT_TYPE: &str = "munio.execution.agent-re-enrollment.v1";

/// Canonical MCJ-1 subject type for [`AuthorizedTargetSet`] digest binding.
pub const AUTHORIZED_TARGET_SET_SUBJECT_TYPE: &str = "munio.execution.authorized-target-set.v1";

/// Validate a non-empty tenant identifier (rejecting the all-zero nil sentinel).
fn validate_non_nil_tenant(tenant_id: &TenantId) -> Result<(), ExecutionError> {
    if tenant_id.is_nil() {
        return Err(ExecutionError::Validation(
            "tenant_id must not be the nil UUID",
        ));
    }
    Ok(())
}

/// Validate a bounded host/authority endpoint string with no whitespace, control characters, or
/// embedded credential material (`@`).
pub(crate) fn validate_host_endpoint(raw: &str) -> Result<(), ExecutionError> {
    let bytes = raw.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_HOST_ENDPOINT_LEN {
        return Err(ExecutionError::Validation(
            "host_endpoint must be 1..=256 ASCII bytes",
        ));
    }
    if !bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'))
    {
        return Err(ExecutionError::Validation(
            "host_endpoint contains disallowed characters or embedded credentials",
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AcceptedAgentHello {
    challenge_nonce: [u8; 32],
    presented_epoch: u64,
    presented_counter: u64,
    presented_protocol: u16,
}

/// Enrolled agent registration tracked per tenant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentRegistration {
    tenant_id: TenantId,
    agent_id: String,
    device_id: String,
    protocol_version: u16,
    capabilities: BTreeSet<String>,
    enrolled_identity_digest: Sha512Digest,
    identity_epoch: u64,
    last_observed_counter: u64,
    quarantined: bool,
    quarantine_reason: Option<String>,
    pending_challenge: Option<[u8; 32]>,
    last_accepted_hello: Option<AcceptedAgentHello>,
    revision: u64,
}

/// Compute the canonical SHA-512 enrolled identity digest for an agent's ordered public key-set
/// under `suite`.
///
/// The preimage is strictly length-prefixed:
/// `LP("munio/agent-identity/01") || LP(suite) || u32_be(len) || (LP(alg) || LP(key_id) || LP(pk))*`.
///
/// # Errors
///
/// Returns [`ExecutionError::Validation`] if `trusted_keys` do not match
/// `suite.component_algorithms()` in exact order or contain empty/duplicate key identifiers or
/// empty public keys.
pub fn compute_agent_identity_digest(
    suite: SignatureSuite,
    trusted_keys: &[TrustedComponentKey],
) -> Result<Sha512Digest, ExecutionError> {
    let observed_algs: Vec<&str> = trusted_keys.iter().map(|k| k.algorithm.as_str()).collect();
    check_component_order(suite.component_algorithms(), &observed_algs).map_err(|_| {
        ExecutionError::Validation("agent trusted_keys do not match suite component ordering")
    })?;
    let mut preimage = Vec::new();
    write_lp(&mut preimage, AGENT_IDENTITY_DIGEST_PREFIX)
        .map_err(|_| ExecutionError::Validation("failed to encode agent identity digest prefix"))?;
    write_lp(&mut preimage, suite.as_str().as_bytes())
        .map_err(|_| ExecutionError::Validation("failed to encode agent identity suite"))?;
    let key_count = u32::try_from(trusted_keys.len())
        .map_err(|_| ExecutionError::Validation("agent trusted_keys count exceeds u32"))?;
    preimage.extend_from_slice(&key_count.to_be_bytes());
    let mut seen_key_ids = BTreeSet::new();
    for key in trusted_keys {
        if key.key_id.is_empty() || key.public_key.is_empty() || !seen_key_ids.insert(&key.key_id) {
            return Err(ExecutionError::Validation(
                "agent trusted_keys must have unique non-empty key_ids and non-empty public keys",
            ));
        }
        write_lp(&mut preimage, key.algorithm.as_bytes())
            .map_err(|_| ExecutionError::Validation("failed to encode key algorithm"))?;
        write_lp(&mut preimage, key.key_id.as_bytes())
            .map_err(|_| ExecutionError::Validation("failed to encode key_id"))?;
        write_lp(&mut preimage, &key.public_key)
            .map_err(|_| ExecutionError::Validation("failed to encode public_key"))?;
    }
    try_sha512(&preimage)
        .map_err(|_| ExecutionError::Validation("failed to hash agent identity preimage"))
}

fn encode_hex_32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

/// Encode the canonical MCJ-1 subject signed by an enrolled agent in
/// [`SignatureDomain::HandshakeAuthentication`] to prove live possession of its enrolled keys
/// over a server-issued freshness challenge nonce.
///
/// # Errors
///
/// Returns [`ExecutionError::Validation`] if identifiers are invalid, `presented_protocol` is
/// below [`MIN_AGENT_PROTOCOL_VERSION`], `challenge_nonce` is all zeros, or counters exceed the
/// MCJ-1 safe integer range.
#[expect(
    clippy::too_many_arguments,
    reason = "Canonical hello subject binds all identity, counter, protocol, and freshness fields explicitly"
)]
pub fn encode_agent_hello_subject(
    tenant_id: &TenantId,
    agent_id: &str,
    device_id: &str,
    enrolled_identity_digest: Sha512Digest,
    presented_epoch: u64,
    presented_counter: u64,
    presented_protocol: u16,
    challenge_nonce: [u8; 32],
) -> Result<Vec<u8>, ExecutionError> {
    validate_non_nil_tenant(tenant_id)?;
    if !is_canonical_identifier(agent_id) {
        return Err(ExecutionError::Validation(
            "agent_id must be a canonical identifier",
        ));
    }
    if !is_canonical_identifier(device_id) {
        return Err(ExecutionError::Validation(
            "device_id must be a canonical identifier",
        ));
    }
    if presented_protocol < MIN_AGENT_PROTOCOL_VERSION {
        return Err(ExecutionError::Validation(
            "presented_protocol is below minimum supported protocol version",
        ));
    }
    if challenge_nonce == [0u8; 32] {
        return Err(ExecutionError::Validation(
            "agent hello challenge_nonce must not be all zeros",
        ));
    }
    let epoch_i64 = checked_mcj1_u64(presented_epoch)?;
    let counter_i64 = checked_mcj1_u64(presented_counter)?;
    let mut obj = BTreeMap::new();
    obj.insert(
        String::from("schema_version"),
        JsonValue::String(String::from(EXCEPTION_SUBJECT_SCHEMA_VERSION)),
    );
    obj.insert(
        String::from("subject_type"),
        JsonValue::String(String::from(AGENT_HELLO_SUBJECT_TYPE)),
    );
    obj.insert(
        String::from("tenant_id"),
        JsonValue::String(tenant_id.to_string()),
    );
    obj.insert(
        String::from("agent_id"),
        JsonValue::String(String::from(agent_id)),
    );
    obj.insert(
        String::from("device_id"),
        JsonValue::String(String::from(device_id)),
    );
    obj.insert(
        String::from("enrolled_identity_digest"),
        JsonValue::String(enrolled_identity_digest.to_hex()),
    );
    obj.insert(String::from("presented_epoch"), JsonValue::Int(epoch_i64));
    obj.insert(
        String::from("presented_counter"),
        JsonValue::Int(counter_i64),
    );
    obj.insert(
        String::from("presented_protocol"),
        JsonValue::Int(i64::from(presented_protocol)),
    );
    obj.insert(
        String::from("challenge_nonce"),
        JsonValue::String(encode_hex_32(&challenge_nonce)),
    );
    let canonical = JsonValue::Object(obj)
        .to_canonical_string()
        .map_err(|_| ExecutionError::Validation("failed to encode agent hello subject"))?;
    Ok(canonical.into_bytes())
}

/// Cryptographic policy and enrolled public key-set context used to authenticate an agent hello
/// handshake before [`AgentRegistration::negotiate_hello`] evaluates monotonic counters.
#[derive(Clone, Copy)]
pub struct AgentHelloAuthContext<'a> {
    /// Active cryptographic profile.
    pub crypto_profile: CryptoProfile,
    /// Expected co-signature suite for the agent handshake.
    pub expected_suite: SignatureSuite,
    /// Active cryptographic profile epoch.
    pub profile_epoch: u64,
    /// Optional verified cryptographic profile selection witness.
    pub profile_selection: Option<&'a VerifiedProfileSelection>,
    /// Optional verified reduced-diversity cryptographic profile exception witness.
    pub profile_exception: Option<&'a VerifiedProfileException>,
    /// Optional expected governance trust-root binding.
    pub expected_trust_root: Option<&'a GovernanceTrustRootBinding>,
    /// Optional observed assurance label.
    pub observed_assurance_label: Option<AssuranceLabel>,
    /// Ordered enrolled component public keys whose canonical digest must equal the agent's
    /// `enrolled_identity_digest`.
    pub trusted_keys: &'a [TrustedComponentKey],
    /// Pure-Rust signature verifier.
    pub signature_verifier: &'a dyn SignatureVerifier,
}

/// Opaque witness proving that an enrolled agent cryptographically signed its hello handshake
/// parameters and freshness challenge nonce in [`SignatureDomain::HandshakeAuthentication`].
///
/// Constructible exclusively via [`VerifiedAgentHelloProof::verify`]:
///
/// ```compile_fail
/// use munio_execution::aggregates::VerifiedAgentHelloProof;
///
/// fn cannot_forge(p: VerifiedAgentHelloProof) {
///     let _ = VerifiedAgentHelloProof { ..p };
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedAgentHelloProof {
    tenant_id: TenantId,
    agent_id: String,
    device_id: String,
    enrolled_identity_digest: Sha512Digest,
    presented_epoch: u64,
    presented_counter: u64,
    presented_protocol: u16,
    challenge_nonce: [u8; 32],
    policy_decision: PolicyDecision,
}

impl VerifiedAgentHelloProof {
    /// Verify a co-signed agent hello envelope in [`SignatureDomain::HandshakeAuthentication`],
    /// proving that `ctx.trusted_keys` hashes to `enrolled_identity_digest` and signed the exact
    /// canonical hello subject over `challenge_nonce`.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Validation`] if identifiers or key-set metadata are malformed, or
    /// [`ExecutionError::AuthDenied`] if the trusted key-set digest does not match
    /// `enrolled_identity_digest`, the canonical subject mismatches, or co-signature verification
    /// fails.
    #[expect(
        clippy::too_many_arguments,
        reason = "Hello proof verification binds every identity, counter, protocol, and challenge parameter"
    )]
    pub fn verify(
        tenant_id: TenantId,
        agent_id: String,
        device_id: String,
        enrolled_identity_digest: Sha512Digest,
        presented_epoch: u64,
        presented_counter: u64,
        presented_protocol: u16,
        challenge_nonce: [u8; 32],
        envelope: &CoSignatureEnvelope,
        ctx: &AgentHelloAuthContext<'_>,
    ) -> Result<Self, ExecutionError> {
        let computed_identity =
            compute_agent_identity_digest(ctx.expected_suite, ctx.trusted_keys)?;
        if computed_identity != enrolled_identity_digest {
            return Err(ExecutionError::AuthDenied(
                "agent hello trusted key-set digest does not match enrolled_identity_digest",
            ));
        }
        let expected_subject = encode_agent_hello_subject(
            &tenant_id,
            &agent_id,
            &device_id,
            enrolled_identity_digest,
            presented_epoch,
            presented_counter,
            presented_protocol,
            challenge_nonce,
        )?;
        if envelope.canonical_subject != expected_subject {
            return Err(ExecutionError::AuthDenied(
                "agent hello co-signature subject does not match presented handshake parameters",
            ));
        }
        let policy_decision = verify_cosignature_envelope_with_policy(
            envelope,
            ctx.crypto_profile,
            SignatureDomain::HandshakeAuthentication,
            ctx.expected_suite,
            ctx.profile_epoch,
            ctx.profile_selection,
            ctx.profile_exception,
            ctx.expected_trust_root,
            ctx.observed_assurance_label,
            ctx.trusted_keys,
            ctx.signature_verifier,
        )
        .map_err(|_| {
            ExecutionError::AuthDenied(
                "agent hello HandshakeAuthentication co-signature verification failed",
            )
        })?;
        Ok(Self {
            tenant_id,
            agent_id,
            device_id,
            enrolled_identity_digest,
            presented_epoch,
            presented_counter,
            presented_protocol,
            challenge_nonce,
            policy_decision,
        })
    }

    /// Cryptographic policy decision recorded while verifying this agent hello proof.
    #[must_use]
    pub const fn policy_decision(&self) -> PolicyDecision {
        self.policy_decision
    }

    /// Owning tenant identifier.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Authenticated agent identifier.
    #[must_use]
    pub fn agent_id(&self) -> &str {
        &self.agent_id
    }

    /// Authenticated device identifier.
    #[must_use]
    pub fn device_id(&self) -> &str {
        &self.device_id
    }

    /// Authenticated enrolled identity digest.
    #[must_use]
    pub const fn enrolled_identity_digest(&self) -> Sha512Digest {
        self.enrolled_identity_digest
    }

    /// Authenticated presented identity epoch.
    #[must_use]
    pub const fn presented_epoch(&self) -> u64 {
        self.presented_epoch
    }

    /// Authenticated presented session/heartbeat counter.
    #[must_use]
    pub const fn presented_counter(&self) -> u64 {
        self.presented_counter
    }

    /// Authenticated wire protocol version.
    #[must_use]
    pub const fn presented_protocol(&self) -> u16 {
        self.presented_protocol
    }

    /// Authenticated freshness challenge nonce.
    #[must_use]
    pub const fn challenge_nonce(&self) -> [u8; 32] {
        self.challenge_nonce
    }
}

/// Compute the deterministic canonical SHA-512 digest over a non-empty sorted set of canonical
/// agent capability identifiers encoded as a canonical MCJ-1 JSON array.
///
/// # Errors
///
/// Returns [`ExecutionError::Validation`] if `capabilities` is empty, contains any non-canonical
/// identifier, or cannot be canonically encoded or hashed.
pub fn compute_capabilities_digest(
    capabilities: &BTreeSet<String>,
) -> Result<Sha512Digest, ExecutionError> {
    if capabilities.is_empty() || !capabilities.iter().all(|c| is_canonical_identifier(c)) {
        return Err(ExecutionError::Validation(
            "capabilities must be a non-empty set of canonical identifiers",
        ));
    }
    let array = capabilities
        .iter()
        .cloned()
        .map(JsonValue::String)
        .collect::<Vec<_>>();
    let canonical = JsonValue::Array(array)
        .to_canonical_string()
        .map_err(|_| ExecutionError::Validation("failed to canonicalize agent capabilities"))?;
    try_sha512(canonical.as_bytes())
        .map_err(|_| ExecutionError::Validation("failed to hash canonical agent capabilities"))
}

/// Encode the canonical MCJ-1 subject bytes signed in [`SignatureDomain::TenantAuthorization`] to
/// authorize re-enrolling an agent (including clearing sticky clone quarantine) under a strictly
/// higher `new_identity_epoch`, fresh `new_enrolled_identity_digest`, exact `protocol_version`,
/// and exact `capabilities_digest`.
///
/// # Errors
///
/// Returns [`ExecutionError::Validation`] if `tenant_id` is nil, identifiers are non-canonical,
/// `protocol_version < MIN_AGENT_PROTOCOL_VERSION`, timestamps or epoch exceed MCJ-1 safe integer
/// bounds, or the approval window is empty/inverted or exceeds [`MAX_EXCEPTION_LIFETIME_SECS`].
#[expect(
    clippy::too_many_arguments,
    reason = "Canonical re-enrollment subject binds tenant, agent, device, superseded epoch/digest/revision/quarantine state, new epoch/digest, exact protocol version, capabilities digest, and validity window"
)]
pub fn encode_agent_re_enrollment_subject(
    tenant_id: &TenantId,
    agent_id: &str,
    device_id: &str,
    previous_identity_epoch: u64,
    previous_enrolled_identity_digest: Sha512Digest,
    expected_revision: u64,
    expected_quarantined: bool,
    new_identity_epoch: u64,
    new_enrolled_identity_digest: Sha512Digest,
    protocol_version: u16,
    capabilities_digest: Sha512Digest,
    issued_at_unix: u64,
    expires_at_unix: u64,
) -> Result<Vec<u8>, ExecutionError> {
    validate_non_nil_tenant(tenant_id)?;
    if !is_canonical_identifier(agent_id) {
        return Err(ExecutionError::Validation(
            "agent_id must be a canonical identifier",
        ));
    }
    if !is_canonical_identifier(device_id) {
        return Err(ExecutionError::Validation(
            "device_id must be a canonical identifier",
        ));
    }
    if expected_revision == 0 {
        return Err(ExecutionError::Validation(
            "expected_revision must be positive",
        ));
    }
    if new_identity_epoch <= previous_identity_epoch {
        return Err(ExecutionError::Validation(
            "new_identity_epoch must strictly exceed previous_identity_epoch",
        ));
    }
    if new_enrolled_identity_digest == previous_enrolled_identity_digest {
        return Err(ExecutionError::Validation(
            "new_enrolled_identity_digest must differ from previous_enrolled_identity_digest",
        ));
    }
    if protocol_version < MIN_AGENT_PROTOCOL_VERSION {
        return Err(ExecutionError::Validation(
            "protocol_version must be at least 1",
        ));
    }
    if expires_at_unix <= issued_at_unix {
        return Err(ExecutionError::Validation(
            "agent re-enrollment approval window is empty or inverted",
        ));
    }
    if expires_at_unix - issued_at_unix > MAX_EXCEPTION_LIFETIME_SECS {
        return Err(ExecutionError::Validation(
            "agent re-enrollment approval lifetime exceeds 30-day maximum",
        ));
    }
    let prev_epoch_i64 = checked_mcj1_u64(previous_identity_epoch).map_err(|_| {
        ExecutionError::Validation("previous_identity_epoch exceeds MCJ-1 safe integer range")
    })?;
    let expected_rev_i64 = checked_mcj1_u64(expected_revision).map_err(|_| {
        ExecutionError::Validation("expected_revision exceeds MCJ-1 safe integer range")
    })?;
    let epoch_i64 = checked_mcj1_u64(new_identity_epoch).map_err(|_| {
        ExecutionError::Validation("new_identity_epoch exceeds MCJ-1 safe integer range")
    })?;
    let issued_i64 = checked_mcj1_u64(issued_at_unix)?;
    let expires_i64 = checked_mcj1_u64(expires_at_unix)?;
    let mut obj = BTreeMap::new();
    obj.insert(
        String::from("schema_version"),
        JsonValue::String(String::from(EXCEPTION_SUBJECT_SCHEMA_VERSION)),
    );
    obj.insert(
        String::from("subject_type"),
        JsonValue::String(String::from(AGENT_RE_ENROLLMENT_SUBJECT_TYPE)),
    );
    obj.insert(
        String::from("tenant_id"),
        JsonValue::String(tenant_id.to_string()),
    );
    obj.insert(
        String::from("agent_id"),
        JsonValue::String(String::from(agent_id)),
    );
    obj.insert(
        String::from("device_id"),
        JsonValue::String(String::from(device_id)),
    );
    obj.insert(
        String::from("previous_identity_epoch"),
        JsonValue::Int(prev_epoch_i64),
    );
    obj.insert(
        String::from("previous_enrolled_identity_digest"),
        JsonValue::String(previous_enrolled_identity_digest.to_hex()),
    );
    obj.insert(
        String::from("expected_revision"),
        JsonValue::Int(expected_rev_i64),
    );
    obj.insert(
        String::from("expected_quarantined"),
        JsonValue::Bool(expected_quarantined),
    );
    obj.insert(
        String::from("new_identity_epoch"),
        JsonValue::Int(epoch_i64),
    );
    obj.insert(
        String::from("new_enrolled_identity_digest"),
        JsonValue::String(new_enrolled_identity_digest.to_hex()),
    );
    obj.insert(
        String::from("protocol_version"),
        JsonValue::Int(i64::from(protocol_version)),
    );
    obj.insert(
        String::from("capabilities_digest"),
        JsonValue::String(format!("sha512:{}", capabilities_digest.to_hex())),
    );
    obj.insert(String::from("issued_at_unix"), JsonValue::Int(issued_i64));
    obj.insert(String::from("expires_at_unix"), JsonValue::Int(expires_i64));
    let canonical = JsonValue::Object(obj)
        .to_canonical_string()
        .map_err(|_| ExecutionError::Validation("failed to encode agent re-enrollment subject"))?;
    Ok(canonical.into_bytes())
}

/// Cryptographic policy and trusted authorization key context for verifying a
/// [`VerifiedAgentReEnrollmentApproval`] in [`SignatureDomain::TenantAuthorization`].
#[derive(Clone, Copy)]
pub struct AgentReEnrollmentAuthContext<'a> {
    /// Active cryptographic profile.
    pub crypto_profile: CryptoProfile,
    /// Expected co-signature suite for the tenant authorization approval.
    pub expected_suite: SignatureSuite,
    /// Active cryptographic profile epoch.
    pub profile_epoch: u64,
    /// Current trusted Unix timestamp (seconds).
    pub now_unix: u64,
    /// Optional verified cryptographic profile selection witness.
    pub profile_selection: Option<&'a VerifiedProfileSelection>,
    /// Optional verified reduced-diversity cryptographic profile exception witness.
    pub profile_exception: Option<&'a VerifiedProfileException>,
    /// Optional expected governance trust-root binding.
    pub expected_trust_root: Option<&'a GovernanceTrustRootBinding>,
    /// Optional observed assurance label.
    pub observed_assurance_label: Option<AssuranceLabel>,
    /// Trusted tenant authorization signing keys.
    pub trusted_keys: &'a [TrustedComponentKey],
    /// Pure-Rust signature verifier.
    pub signature_verifier: &'a dyn SignatureVerifier,
}

/// Opaque witness proving that tenant authorization cryptographically approved re-enrolling a
/// specific `(tenant_id, agent_id, device_id)` from its exact superseded state
/// `(previous_identity_epoch, previous_enrolled_identity_digest, expected_revision,
/// expected_quarantined)` to `(new_identity_epoch, new_enrolled_identity_digest)` with exact
/// `protocol_version`, exact `capabilities_digest`, and a bounded validity window.
///
/// Trust model: agent identity rotation and sticky-quarantine recovery intentionally authenticate
/// a single policy-bound co-signed [`SignatureDomain::TenantAuthorization`] envelope minted by
/// the tenant's trusted authorization authority. Binding the superseded `(previous_identity_epoch,
/// previous_enrolled_identity_digest, expected_revision, expected_quarantined)` state into the
/// signed subject ensures:
/// - a pre-issued approval minted prior to a subsequent quarantine or revision advance cannot
///   silently clear quarantine without a fresh authorization decision; and
/// - every verified approval is inherently single-use against the registration aggregate because
///   both `revision` and `identity_epoch` advance strictly monotonically on every applied
///   re-enrollment.
///
/// Deployments that require multi-human approval before issuing a re-enrollment authorization
/// enforce that gate upstream of the tenant authorization signing key.
///
/// Constructible exclusively via [`VerifiedAgentReEnrollmentApproval::verify`]:
///
/// ```compile_fail
/// use munio_execution::aggregates::VerifiedAgentReEnrollmentApproval;
///
/// fn cannot_forge(a: VerifiedAgentReEnrollmentApproval) {
///     let _ = VerifiedAgentReEnrollmentApproval { ..a };
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedAgentReEnrollmentApproval {
    tenant_id: TenantId,
    agent_id: String,
    device_id: String,
    previous_identity_epoch: u64,
    previous_enrolled_identity_digest: Sha512Digest,
    expected_revision: u64,
    expected_quarantined: bool,
    new_identity_epoch: u64,
    new_enrolled_identity_digest: Sha512Digest,
    protocol_version: u16,
    capabilities_digest: Sha512Digest,
    issued_at_unix: u64,
    expires_at_unix: u64,
    policy_decision: PolicyDecision,
}

impl VerifiedAgentReEnrollmentApproval {
    /// Verify a co-signed re-enrollment approval envelope in
    /// [`SignatureDomain::TenantAuthorization`].
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Validation`] if identifiers, superseded-state bindings, protocol
    /// version, or validity bounds are malformed, or [`ExecutionError::AuthDenied`] if the
    /// approval is inactive at `ctx.now_unix`, the canonical subject mismatches, or co-signature
    /// verification fails.
    #[expect(
        clippy::too_many_arguments,
        reason = "Re-enrollment verification binds tenant, agent, device, superseded epoch/digest/revision/quarantine state, new epoch/digest, exact protocol version, capabilities digest, window, and signature context"
    )]
    pub fn verify(
        tenant_id: TenantId,
        agent_id: String,
        device_id: String,
        previous_identity_epoch: u64,
        previous_enrolled_identity_digest: Sha512Digest,
        expected_revision: u64,
        expected_quarantined: bool,
        new_identity_epoch: u64,
        new_enrolled_identity_digest: Sha512Digest,
        protocol_version: u16,
        capabilities_digest: Sha512Digest,
        issued_at_unix: u64,
        expires_at_unix: u64,
        envelope: &CoSignatureEnvelope,
        ctx: &AgentReEnrollmentAuthContext<'_>,
    ) -> Result<Self, ExecutionError> {
        let expected_subject = encode_agent_re_enrollment_subject(
            &tenant_id,
            &agent_id,
            &device_id,
            previous_identity_epoch,
            previous_enrolled_identity_digest,
            expected_revision,
            expected_quarantined,
            new_identity_epoch,
            new_enrolled_identity_digest,
            protocol_version,
            capabilities_digest,
            issued_at_unix,
            expires_at_unix,
        )?;
        if ctx.now_unix < issued_at_unix || ctx.now_unix >= expires_at_unix {
            return Err(ExecutionError::AuthDenied(
                "agent re-enrollment approval is not active at current time",
            ));
        }
        if envelope.canonical_subject != expected_subject {
            return Err(ExecutionError::AuthDenied(
                "agent re-enrollment approval subject does not match target parameters",
            ));
        }
        let policy_decision = verify_cosignature_envelope_with_policy(
            envelope,
            ctx.crypto_profile,
            SignatureDomain::TenantAuthorization,
            ctx.expected_suite,
            ctx.profile_epoch,
            ctx.profile_selection,
            ctx.profile_exception,
            ctx.expected_trust_root,
            ctx.observed_assurance_label,
            ctx.trusted_keys,
            ctx.signature_verifier,
        )
        .map_err(|_| {
            ExecutionError::AuthDenied(
                "agent re-enrollment TenantAuthorization co-signature verification failed",
            )
        })?;
        Ok(Self {
            tenant_id,
            agent_id,
            device_id,
            previous_identity_epoch,
            previous_enrolled_identity_digest,
            expected_revision,
            expected_quarantined,
            new_identity_epoch,
            new_enrolled_identity_digest,
            protocol_version,
            capabilities_digest,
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

    /// Approved agent identifier.
    #[must_use]
    pub fn agent_id(&self) -> &str {
        &self.agent_id
    }

    /// Approved device identifier.
    #[must_use]
    pub fn device_id(&self) -> &str {
        &self.device_id
    }

    /// Superseded identity epoch bound into the signed approval.
    #[must_use]
    pub const fn previous_identity_epoch(&self) -> u64 {
        self.previous_identity_epoch
    }

    /// Superseded enrolled identity digest bound into the signed approval.
    #[must_use]
    pub const fn previous_enrolled_identity_digest(&self) -> Sha512Digest {
        self.previous_enrolled_identity_digest
    }

    /// Exact registration revision superseded by this signed approval.
    #[must_use]
    pub const fn expected_revision(&self) -> u64 {
        self.expected_revision
    }

    /// Exact quarantine state superseded by this signed approval.
    #[must_use]
    pub const fn expected_quarantined(&self) -> bool {
        self.expected_quarantined
    }

    /// Approved target identity epoch.
    #[must_use]
    pub const fn new_identity_epoch(&self) -> u64 {
        self.new_identity_epoch
    }

    /// Approved fresh enrolled identity digest.
    #[must_use]
    pub const fn new_enrolled_identity_digest(&self) -> Sha512Digest {
        self.new_enrolled_identity_digest
    }

    /// Exact wire protocol version approved for this re-enrollment.
    #[must_use]
    pub const fn protocol_version(&self) -> u16 {
        self.protocol_version
    }

    /// Exact SHA-512 digest of the canonical capability set approved for this re-enrollment.
    #[must_use]
    pub const fn capabilities_digest(&self) -> Sha512Digest {
        self.capabilities_digest
    }

    /// Inclusive issuance timestamp (Unix seconds).
    #[must_use]
    pub const fn issued_at_unix(&self) -> u64 {
        self.issued_at_unix
    }

    /// Exclusive expiration timestamp (Unix seconds).
    #[must_use]
    pub const fn expires_at_unix(&self) -> u64 {
        self.expires_at_unix
    }

    /// Cryptographic policy decision recorded during verification.
    #[must_use]
    pub const fn policy_decision(&self) -> PolicyDecision {
        self.policy_decision
    }
}

/// Mandatory outcome returned by [`AgentRegistration::negotiate_hello`] so callers cannot drop
/// challenge-consumption or sticky clone-quarantine state mutations on rejected handshakes.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HelloNegotiationOutcome {
    /// Hello handshake passed all identity, counter, protocol, and capability checks; persist
    /// `updated_registration` with CAS against the prior revision.
    Accepted {
        /// Updated registration with consumed challenge, incremented revision, and new counter.
        updated_registration: AgentRegistration,
    },
    /// The single-use challenge was consumed (bumping `revision`), then protocol, epoch-advance,
    /// or capability validation failed; persist `updated_registration` before surfacing `error`.
    RejectedChallengeConsumed {
        /// Updated registration with consumed challenge and incremented revision.
        updated_registration: AgentRegistration,
        /// Rejection error to return after persisting `updated_registration`.
        error: ExecutionError,
    },
    /// Clone or monotonic epoch/counter regression was detected, consuming the pending challenge
    /// and setting sticky quarantine; persist `updated_registration` before denying the handshake.
    Quarantined {
        /// Updated registration marked quarantined with incremented revision.
        updated_registration: AgentRegistration,
        /// Static canonical quarantine reason recorded on `updated_registration`.
        reason: &'static str,
    },
}

impl AgentRegistration {
    /// Construct a validated active [`AgentRegistration`].
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Validation`] if the tenant is nil, any identifier or capability
    /// is non-canonical, capabilities are empty, `protocol_version < MIN_AGENT_PROTOCOL_VERSION`,
    /// or `identity_epoch` / `last_observed_counter` exceed the MCJ-1 safe integer range.
    #[expect(
        clippy::too_many_arguments,
        reason = "Explicit constructor fields enforce full enrollment invariants at construction time"
    )]
    pub fn new(
        tenant_id: TenantId,
        agent_id: String,
        device_id: String,
        protocol_version: u16,
        capabilities: BTreeSet<String>,
        enrolled_identity_digest: Sha512Digest,
        identity_epoch: u64,
        last_observed_counter: u64,
    ) -> Result<Self, ExecutionError> {
        validate_non_nil_tenant(&tenant_id)?;
        if !is_canonical_identifier(&agent_id) {
            return Err(ExecutionError::Validation(
                "agent_id must be a canonical identifier",
            ));
        }
        if !is_canonical_identifier(&device_id) {
            return Err(ExecutionError::Validation(
                "device_id must be a canonical identifier",
            ));
        }
        if protocol_version < MIN_AGENT_PROTOCOL_VERSION {
            return Err(ExecutionError::Validation(
                "protocol_version must be at least 1",
            ));
        }
        if capabilities.is_empty() || !capabilities.iter().all(|c| is_canonical_identifier(c)) {
            return Err(ExecutionError::Validation(
                "capabilities must be a non-empty set of canonical identifiers",
            ));
        }
        let _ = checked_mcj1_u64(identity_epoch).map_err(|_| {
            ExecutionError::Validation("identity_epoch exceeds MCJ-1 safe integer range")
        })?;
        let _ = checked_mcj1_u64(last_observed_counter).map_err(|_| {
            ExecutionError::Validation("last_observed_counter exceeds MCJ-1 safe integer range")
        })?;
        Ok(Self {
            tenant_id,
            agent_id,
            device_id,
            protocol_version,
            capabilities,
            enrolled_identity_digest,
            identity_epoch,
            last_observed_counter,
            quarantined: false,
            quarantine_reason: None,
            pending_challenge: None,
            last_accepted_hello: None,
            revision: 1,
        })
    }

    /// Owning tenant identifier.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Canonical agent identifier.
    #[must_use]
    pub fn agent_id(&self) -> &str {
        &self.agent_id
    }

    /// Canonical device identifier bound to this agent.
    #[must_use]
    pub fn device_id(&self) -> &str {
        &self.device_id
    }

    /// Negotiated wire protocol version.
    #[must_use]
    pub const fn protocol_version(&self) -> u16 {
        self.protocol_version
    }

    /// Advertised canonical capabilities.
    #[must_use]
    pub const fn capabilities(&self) -> &BTreeSet<String> {
        &self.capabilities
    }

    /// Enrolled agent identity digest.
    #[must_use]
    pub const fn enrolled_identity_digest(&self) -> Sha512Digest {
        self.enrolled_identity_digest
    }

    /// Monotonic enrolled identity epoch.
    #[must_use]
    pub const fn identity_epoch(&self) -> u64 {
        self.identity_epoch
    }

    /// Monotonic heartbeat/session counter observed for clone detection.
    #[must_use]
    pub const fn last_observed_counter(&self) -> u64 {
        self.last_observed_counter
    }

    /// Returns `true` if the registration is quarantined (for example after clone detection).
    #[must_use]
    pub const fn is_quarantined(&self) -> bool {
        self.quarantined
    }

    /// Static quarantine reason, if quarantined.
    #[must_use]
    pub fn quarantine_reason(&self) -> Option<&str> {
        self.quarantine_reason.as_deref()
    }

    /// Currently active single-use hello challenge nonce, if one has been issued.
    #[must_use]
    pub const fn pending_challenge(&self) -> Option<[u8; 32]> {
        self.pending_challenge
    }

    /// Monotonic optimistic-concurrency revision bumped on every state mutation.
    #[must_use]
    pub const fn revision(&self) -> u64 {
        self.revision
    }

    fn next_revision(&self) -> Result<u64, ExecutionError> {
        self.revision.checked_add(1).ok_or(ExecutionError::Conflict(
            "agent registration revision overflow",
        ))
    }

    /// Issue a fresh server-generated single-use challenge nonce for the next agent hello
    /// handshake.
    ///
    /// Callers MUST generate `challenge_nonce` from a cryptographically secure random number
    /// generator (256-bit uniform entropy) and enforce a short server-side challenge TTL (expiring
    /// unredeemed challenges by rotating or clearing them), because `munio-execution` is IO-free
    /// and holds no wall clock.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::AuthDenied`] if the registration is quarantined,
    /// [`ExecutionError::Validation`] if `challenge_nonce` is all-zero, or
    /// [`ExecutionError::Conflict`] if `challenge_nonce` matches the currently pending or
    /// previously accepted challenge nonce.
    pub fn issue_hello_challenge(
        &mut self,
        challenge_nonce: [u8; 32],
    ) -> Result<(), ExecutionError> {
        if self.quarantined {
            return Err(ExecutionError::AuthDenied(
                "agent registration is quarantined",
            ));
        }
        if challenge_nonce == [0u8; 32] {
            return Err(ExecutionError::Validation(
                "agent hello challenge nonce must not be all-zero",
            ));
        }
        if self.pending_challenge == Some(challenge_nonce) {
            return Err(ExecutionError::Conflict(
                "agent hello challenge nonce is already pending",
            ));
        }
        if self
            .last_accepted_hello
            .as_ref()
            .is_some_and(|last| last.challenge_nonce == challenge_nonce)
        {
            return Err(ExecutionError::Conflict(
                "agent hello challenge nonce was already consumed",
            ));
        }
        let next_rev = self.next_revision()?;
        self.pending_challenge = Some(challenge_nonce);
        self.revision = next_rev;
        Ok(())
    }

    /// Negotiate a cryptographically authenticated agent hello message against the registration's
    /// server-issued single-use challenge nonce, distinguishing benign duplicate redelivery from
    /// genuine cloned-agent counter regression.
    ///
    /// Callers must first issue a fresh nonce via [`Self::issue_hello_challenge`] and authenticate
    /// the peer's signed handshake via [`VerifiedAgentHelloProof::verify`] in
    /// [`SignatureDomain::HandshakeAuthentication`]:
    /// - Identity mismatches are rejected with [`ExecutionError::AuthDenied`] without mutating
    ///   state.
    /// - Exact duplicate redelivery of the previously accepted `(challenge_nonce, presented_epoch,
    ///   presented_counter, presented_protocol)` is rejected with [`ExecutionError::Conflict`]
    ///   **without** quarantining the agent or consuming a newly issued pending challenge.
    /// - Absent or mismatched challenge nonces are rejected with [`ExecutionError::AuthDenied`]
    ///   without quarantining.
    /// - Matching a fresh pending challenge atomically consumes it; if `presented_epoch` is less
    ///   than the enrolled `identity_epoch`, or `presented_epoch == identity_epoch` and
    ///   `presented_counter` regresses or replays, the registration is immediately marked
    ///   quarantined and returned inside [`HelloNegotiationOutcome::Quarantined`].
    /// - Presenting a `presented_epoch` greater than the enrolled `identity_epoch`, an
    ///   incompatible protocol version, or missing capabilities consumes the challenge and returns
    ///   [`HelloNegotiationOutcome::RejectedChallengeConsumed`] so callers persist challenge
    ///   consumption before surfacing the error.
    ///
    /// Prefer [`Self::negotiate_hello_persisted`] when operating directly against an
    /// [`AgentRegistrationStore`] so CAS persistence is guaranteed before any error is returned.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Conflict`] for duplicate redelivery of the previously accepted
    /// hello or revision overflow, or [`ExecutionError::AuthDenied`] for already-quarantined
    /// registrations, identity mismatches, or missing/mismatched challenge nonces (none of which
    /// mutate registration state).
    pub fn negotiate_hello(
        &self,
        proof: &VerifiedAgentHelloProof,
        required_capabilities: &BTreeSet<String>,
    ) -> Result<HelloNegotiationOutcome, ExecutionError> {
        if self.quarantined {
            return Err(ExecutionError::AuthDenied(
                "agent registration is quarantined",
            ));
        }
        if proof.tenant_id != self.tenant_id
            || proof.agent_id != self.agent_id
            || proof.device_id != self.device_id
            || proof.enrolled_identity_digest != self.enrolled_identity_digest
        {
            return Err(ExecutionError::AuthDenied(
                "agent hello proof identity does not match enrolled registration",
            ));
        }
        if let Some(last) = &self.last_accepted_hello
            && last.challenge_nonce == proof.challenge_nonce
            && last.presented_epoch == proof.presented_epoch
            && last.presented_counter == proof.presented_counter
            && last.presented_protocol == proof.presented_protocol
        {
            return Err(ExecutionError::Conflict(
                "duplicate redelivery of already accepted agent hello proof",
            ));
        }
        if proof.challenge_nonce == [0u8; 32]
            || self.pending_challenge != Some(proof.challenge_nonce)
        {
            return Err(ExecutionError::AuthDenied(
                "agent hello challenge nonce mismatch or no active challenge",
            ));
        }
        // Atomically consume the single-use challenge before evaluating clone indicators,
        // protocol compatibility, or capabilities.
        let next_rev = self.next_revision()?;
        let mut updated = self.clone();
        updated.pending_challenge = None;
        updated.revision = next_rev;
        // Evaluate clone/regression indicators BEFORE protocol compatibility so a cloned agent
        // cannot evade sticky quarantine by deliberately presenting a mismatched protocol version.
        if proof.presented_epoch < self.identity_epoch
            || (proof.presented_epoch == self.identity_epoch
                && proof.presented_counter <= self.last_observed_counter)
        {
            let reason = "clone_or_epoch_regression_detected";
            updated.quarantined = true;
            updated.quarantine_reason = Some(String::from(reason));
            return Ok(HelloNegotiationOutcome::Quarantined {
                updated_registration: updated,
                reason,
            });
        }
        // `self.protocol_version >= MIN_AGENT_PROTOCOL_VERSION` holds by construction.
        if proof.presented_protocol != self.protocol_version {
            return Ok(HelloNegotiationOutcome::RejectedChallengeConsumed {
                updated_registration: updated,
                error: ExecutionError::AuthDenied("agent hello rejected: protocol_incompatible"),
            });
        }
        if proof.presented_epoch > self.identity_epoch {
            return Ok(HelloNegotiationOutcome::RejectedChallengeConsumed {
                updated_registration: updated,
                error: ExecutionError::AuthDenied(
                    "agent hello epoch does not match enrolled identity_epoch; explicit re-enrollment required",
                ),
            });
        }
        if !required_capabilities
            .iter()
            .all(|cap| self.capabilities.contains(cap))
        {
            return Ok(HelloNegotiationOutcome::RejectedChallengeConsumed {
                updated_registration: updated,
                error: ExecutionError::CapabilityUnavailable {
                    limit_id: None,
                    reason: "agent lacks one or more required capabilities",
                },
            });
        }
        updated.last_observed_counter = proof.presented_counter;
        updated.last_accepted_hello = Some(AcceptedAgentHello {
            challenge_nonce: proof.challenge_nonce,
            presented_epoch: proof.presented_epoch,
            presented_counter: proof.presented_counter,
            presented_protocol: proof.presented_protocol,
        });
        Ok(HelloNegotiationOutcome::Accepted {
            updated_registration: updated,
        })
    }

    /// Evaluate [`Self::negotiate_hello`] and durably CAS-persist any state mutation (including
    /// consumed single-use challenges and sticky clone quarantine) into `store` BEFORE returning
    /// any rejection error.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Conflict`] if CAS persistence fails or on duplicate hello
    /// redelivery, [`ExecutionError::AuthDenied`] if the hello is rejected or triggers clone
    /// quarantine (after persisting quarantine), or [`ExecutionError::CapabilityUnavailable`] if
    /// required capabilities are missing (after persisting challenge consumption).
    pub fn negotiate_hello_persisted<S: AgentRegistrationStore>(
        &self,
        store: &mut S,
        proof: &VerifiedAgentHelloProof,
        required_capabilities: &BTreeSet<String>,
    ) -> Result<Self, ExecutionError> {
        let expected_rev = self.revision;
        match self.negotiate_hello(proof, required_capabilities)? {
            HelloNegotiationOutcome::Accepted {
                updated_registration,
            } => {
                store.put(updated_registration.clone(), Some(expected_rev))?;
                Ok(updated_registration)
            }
            HelloNegotiationOutcome::RejectedChallengeConsumed {
                updated_registration,
                error,
            } => {
                if let Err(put_err) = store.put(updated_registration, Some(expected_rev)) {
                    return Err(ExecutionError::StateRecordingFailed {
                        primary: Box::new(error),
                        secondary: Box::new(put_err),
                    });
                }
                Err(error)
            }
            HelloNegotiationOutcome::Quarantined {
                updated_registration,
                reason,
            } => {
                const QUARANTINE_MSG: &str =
                    "agent clone or monotonic counter regression detected; quarantined";
                const MAX_QUARANTINE_CAS_RETRIES: usize = 3;
                let expected_identity_epoch = self.identity_epoch;
                let expected_identity_digest = self.enrolled_identity_digest;
                if let Err(first_err) = store.put(updated_registration, Some(expected_rev)) {
                    if matches!(first_err, ExecutionError::Conflict(_)) {
                        let mut last_err = first_err;
                        for _ in 0..MAX_QUARANTINE_CAS_RETRIES {
                            match store.get(&self.tenant_id, &self.agent_id) {
                                Ok(Some(mut current)) => {
                                    if current.identity_epoch() != expected_identity_epoch
                                        || current.enrolled_identity_digest()
                                            != expected_identity_digest
                                    {
                                        return Err(ExecutionError::AuthDenied(
                                            "agent identity changed via re-enrollment during quarantine retry",
                                        ));
                                    }
                                    if current.is_quarantined() {
                                        return Err(ExecutionError::AuthDenied(QUARANTINE_MSG));
                                    }
                                    let current_rev = current.revision();
                                    if let Err(q_err) = current.quarantine(reason) {
                                        return Err(ExecutionError::StateRecordingFailed {
                                            primary: Box::new(ExecutionError::AuthDenied(
                                                QUARANTINE_MSG,
                                            )),
                                            secondary: Box::new(q_err),
                                        });
                                    }
                                    match store.put(current, Some(current_rev)) {
                                        Ok(()) => {
                                            return Err(ExecutionError::AuthDenied(QUARANTINE_MSG));
                                        }
                                        Err(ExecutionError::Conflict(msg)) => {
                                            last_err = ExecutionError::Conflict(msg);
                                        }
                                        Err(other) => {
                                            return Err(ExecutionError::StateRecordingFailed {
                                                primary: Box::new(ExecutionError::AuthDenied(
                                                    QUARANTINE_MSG,
                                                )),
                                                secondary: Box::new(other),
                                            });
                                        }
                                    }
                                }
                                Ok(None) => {
                                    return Err(ExecutionError::StateRecordingFailed {
                                        primary: Box::new(ExecutionError::AuthDenied(
                                            QUARANTINE_MSG,
                                        )),
                                        secondary: Box::new(ExecutionError::NotFound(
                                            "agent registration disappeared during quarantine persistence",
                                        )),
                                    });
                                }
                                Err(get_err) => {
                                    return Err(ExecutionError::StateRecordingFailed {
                                        primary: Box::new(ExecutionError::AuthDenied(
                                            QUARANTINE_MSG,
                                        )),
                                        secondary: Box::new(get_err),
                                    });
                                }
                            }
                        }
                        return Err(ExecutionError::StateRecordingFailed {
                            primary: Box::new(ExecutionError::AuthDenied(QUARANTINE_MSG)),
                            secondary: Box::new(last_err),
                        });
                    }
                    return Err(ExecutionError::StateRecordingFailed {
                        primary: Box::new(ExecutionError::AuthDenied(QUARANTINE_MSG)),
                        secondary: Box::new(first_err),
                    });
                }
                Err(ExecutionError::AuthDenied(QUARANTINE_MSG))
            }
        }
    }

    /// Explicitly quarantine this agent registration with a bounded canonical reason.
    ///
    /// Quarantine is sticky: once quarantined, a registration cannot be unquarantined in place;
    /// recovery requires explicit re-enrollment with a [`VerifiedAgentReEnrollmentApproval`] at a
    /// strictly higher `identity_epoch`.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Validation`] if `reason` is not a canonical identifier, or
    /// [`ExecutionError::Conflict`] if the registration is already quarantined (preserving the
    /// original forensic quarantine reason) or on revision overflow.
    pub fn quarantine(&mut self, reason: &str) -> Result<(), ExecutionError> {
        if !is_canonical_identifier(reason) {
            return Err(ExecutionError::Validation(
                "quarantine reason must be a canonical identifier",
            ));
        }
        if self.quarantined {
            return Err(ExecutionError::Conflict(
                "agent registration is already quarantined",
            ));
        }
        let next_rev = self.next_revision()?;
        self.quarantined = true;
        self.quarantine_reason = Some(String::from(reason));
        self.revision = next_rev;
        Ok(())
    }

    /// Re-enroll this agent registration under a cryptographically verified
    /// [`VerifiedAgentReEnrollmentApproval`] bound to the exact superseded registration state
    /// (`previous_identity_epoch`, `previous_enrolled_identity_digest`, `expected_revision`,
    /// `expected_quarantined`) and carrying a strictly higher `new_identity_epoch`, fresh
    /// `new_enrolled_identity_digest`, exact `protocol_version`, and exact `capabilities_digest`,
    /// clearing any quarantine state, rejecting protocol downgrades, and bumping `revision` for
    /// compare-and-swap persistence via [`AgentRegistrationStore::put_re_enrolled`].
    ///
    /// # Errors
    ///
    /// Returns:
    /// - [`ExecutionError::AuthDenied`] if `approval` does not match `(tenant_id, agent_id,
    ///   device_id)` or the superseded registration state `(identity_epoch,
    ///   enrolled_identity_digest, revision, quarantined)`, is not active at `now_unix`,
    ///   `protocol_version` downgrades below `self.protocol_version`,
    ///   `protocol_version != approval.protocol_version()`, or `capabilities` digest does not
    ///   match `approval.capabilities_digest()`;
    /// - [`ExecutionError::Conflict`] if `approval.new_identity_epoch() <= self.identity_epoch` or
    ///   revision overflows;
    /// - [`ExecutionError::Validation`] if `approval.new_enrolled_identity_digest()` matches the
    ///   current enrolled digest, `protocol_version < MIN_AGENT_PROTOCOL_VERSION`, or
    ///   `capabilities` are empty or non-canonical.
    pub fn re_enroll(
        &self,
        approval: &VerifiedAgentReEnrollmentApproval,
        protocol_version: u16,
        capabilities: BTreeSet<String>,
        now_unix: u64,
    ) -> Result<Self, ExecutionError> {
        if approval.tenant_id != self.tenant_id
            || approval.agent_id != self.agent_id
            || approval.device_id != self.device_id
        {
            return Err(ExecutionError::AuthDenied(
                "agent re-enrollment approval does not match registration identity",
            ));
        }
        if approval.previous_identity_epoch != self.identity_epoch
            || approval.previous_enrolled_identity_digest != self.enrolled_identity_digest
            || approval.expected_revision != self.revision
            || approval.expected_quarantined != self.quarantined
        {
            return Err(ExecutionError::AuthDenied(
                "agent re-enrollment approval does not match superseded registration state",
            ));
        }
        if now_unix < approval.issued_at_unix || now_unix >= approval.expires_at_unix {
            return Err(ExecutionError::AuthDenied(
                "agent re-enrollment approval is not active at current time",
            ));
        }
        if approval.new_identity_epoch <= self.identity_epoch {
            return Err(ExecutionError::Conflict(
                "re-enrollment requires a strictly higher identity_epoch",
            ));
        }
        if approval.new_enrolled_identity_digest == self.enrolled_identity_digest {
            return Err(ExecutionError::Validation(
                "re-enrollment requires a fresh enrolled identity digest",
            ));
        }
        if protocol_version < MIN_AGENT_PROTOCOL_VERSION {
            return Err(ExecutionError::Validation(
                "protocol_version must be at least 1",
            ));
        }
        if protocol_version < self.protocol_version {
            return Err(ExecutionError::AuthDenied(
                "agent re-enrollment protocol_version downgrade is forbidden",
            ));
        }
        if protocol_version != approval.protocol_version {
            return Err(ExecutionError::AuthDenied(
                "agent re-enrollment protocol_version does not match signed approval",
            ));
        }
        let caps_digest = compute_capabilities_digest(&capabilities)?;
        if caps_digest != approval.capabilities_digest {
            return Err(ExecutionError::AuthDenied(
                "agent re-enrollment capabilities do not match signed approval",
            ));
        }
        let next_rev = self.next_revision()?;
        Ok(Self {
            tenant_id: self.tenant_id.clone(),
            agent_id: self.agent_id.clone(),
            device_id: self.device_id.clone(),
            protocol_version,
            capabilities,
            enrolled_identity_digest: approval.new_enrolled_identity_digest,
            identity_epoch: approval.new_identity_epoch,
            last_observed_counter: 0,
            quarantined: false,
            quarantine_reason: None,
            pending_challenge: None,
            last_accepted_hello: None,
            revision: next_rev,
        })
    }
}

/// Closed transport register for agentless [`ConnectorProfile`] instances.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ConnectorTransport {
    /// WinRM over HTTPS (TLS 1.3 hybrid-PQ required unless valid exception).
    WinRmHttps,
    /// WinRM over HTTP with Kerberos message encryption (authorized exception mandatory).
    WinRmKerberosHttp,
    /// SSH v2 (hybrid-PQ KEX and pinned host identity required unless valid exception).
    Ssh,
    /// Native HTTPS API connector (TLS 1.3 hybrid-PQ mandatory, zero exception path).
    Api,
}

impl ConnectorTransport {
    /// Canonical lowercase wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WinRmHttps => "winrm-https",
            Self::WinRmKerberosHttp => "winrm-kerberos-http",
            Self::Ssh => "ssh",
            Self::Api => "api",
        }
    }

    /// Parse a canonical wire transport identifier.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "winrm-https" => Some(Self::WinRmHttps),
            "winrm-kerberos-http" => Some(Self::WinRmKerberosHttp),
            "ssh" => Some(Self::Ssh),
            "api" => Some(Self::Api),
            _ => None,
        }
    }

    /// Return the exact mandatory [`ConnectorCryptoFloor`] required for this transport.
    #[must_use]
    pub const fn required_crypto_floor(self) -> ConnectorCryptoFloor {
        match self {
            Self::WinRmHttps => ConnectorCryptoFloor::Tls13HybridPqOrAuthorizedException,
            Self::WinRmKerberosHttp => {
                ConnectorCryptoFloor::LegacyBindingAuthorizedExceptionRequired
            }
            Self::Ssh => ConnectorCryptoFloor::SshHybridPqKexOrAuthorizedException,
            Self::Api => ConnectorCryptoFloor::Tls13HybridPq,
        }
    }
}

impl fmt::Display for ConnectorTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Closed cryptographic transport floor register paired strictly with [`ConnectorTransport`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ConnectorCryptoFloor {
    /// TLS 1.3 with admitted hybrid-PQ key exchange or an active quorum-signed transport exception.
    Tls13HybridPqOrAuthorizedException,
    /// Legacy Kerberos-HTTP binding that always requires an active quorum-signed transport exception.
    LegacyBindingAuthorizedExceptionRequired,
    /// SSH with admitted hybrid-PQ KEX or an active quorum-signed transport exception.
    SshHybridPqKexOrAuthorizedException,
    /// TLS 1.3 with admitted hybrid-PQ key exchange with no exception bypass.
    Tls13HybridPq,
}

impl ConnectorCryptoFloor {
    /// Canonical lowercase wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tls13HybridPqOrAuthorizedException => "tls13-hybrid-pq-or-authorized-exception",
            Self::LegacyBindingAuthorizedExceptionRequired => {
                "legacy-binding-authorized-exception-required"
            }
            Self::SshHybridPqKexOrAuthorizedException => {
                "ssh-hybrid-pq-kex-or-authorized-exception"
            }
            Self::Tls13HybridPq => "tls13-hybrid-pq",
        }
    }

    /// Parse a canonical wire cryptographic floor identifier.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "tls13-hybrid-pq-or-authorized-exception" => {
                Some(Self::Tls13HybridPqOrAuthorizedException)
            }
            "legacy-binding-authorized-exception-required" => {
                Some(Self::LegacyBindingAuthorizedExceptionRequired)
            }
            "ssh-hybrid-pq-kex-or-authorized-exception" => {
                Some(Self::SshHybridPqKexOrAuthorizedException)
            }
            "tls13-hybrid-pq" => Some(Self::Tls13HybridPq),
            _ => None,
        }
    }
}

impl fmt::Display for ConnectorCryptoFloor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Reject legacy free-string `exception_ref` keys on incoming connector profile JSON objects.
///
/// # Errors
///
/// Returns [`ExecutionError::Validation`] if the forbidden free-string `exception_ref` key is
/// present.
pub fn reject_free_string_exception_ref(
    raw_fields: &BTreeMap<String, JsonValue>,
) -> Result<(), ExecutionError> {
    if raw_fields.contains_key("exception_ref") {
        return Err(ExecutionError::Validation(
            "free-string exception_ref is forbidden; use structured transport_exception_id / legacy_mechanism_exception_id",
        ));
    }
    Ok(())
}

/// Validated agentless connector profile bound to a single tenant and canonical target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectorProfile {
    tenant_id: TenantId,
    profile_id: String,
    target_id: String,
    transport: ConnectorTransport,
    crypto_floor: ConnectorCryptoFloor,
    host_endpoint: String,
    pinned_host_identity: Option<Sha512Digest>,
    transport_exception_id: Option<String>,
    legacy_mechanism_exception_id: Option<String>,
    max_concurrency: u32,
    revision: u64,
}

impl ConnectorProfile {
    /// Construct a validated [`ConnectorProfile`].
    ///
    /// Enforces exact `(transport, crypto_floor)` matching, canonical `target_id` binding, forbids
    /// exception references on [`ConnectorTransport::Api`], validates host endpoint safety, and
    /// enforces `max_concurrency >= 1`.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Validation`] or [`ExecutionError::CryptoProfileUnavailable`] when
    /// any invariant is violated.
    #[expect(
        clippy::too_many_arguments,
        reason = "Explicit constructor parameters enforce full profile invariants without partial builders"
    )]
    pub fn new(
        tenant_id: TenantId,
        profile_id: String,
        target_id: String,
        transport: ConnectorTransport,
        crypto_floor: ConnectorCryptoFloor,
        host_endpoint: String,
        pinned_host_identity: Option<Sha512Digest>,
        transport_exception_id: Option<String>,
        legacy_mechanism_exception_id: Option<String>,
        max_concurrency: u32,
        revision: u64,
    ) -> Result<Self, ExecutionError> {
        validate_non_nil_tenant(&tenant_id)?;
        if !is_canonical_identifier(&profile_id) {
            return Err(ExecutionError::Validation(
                "profile_id must be a canonical identifier",
            ));
        }
        if !is_canonical_identifier(&target_id) {
            return Err(ExecutionError::Validation(
                "target_id must be a canonical identifier",
            ));
        }
        if crypto_floor != transport.required_crypto_floor() {
            return Err(ExecutionError::CryptoProfileUnavailable {
                limit_id: None,
                reason: "connector crypto_floor does not match transport requirement",
            });
        }
        validate_host_endpoint(&host_endpoint)?;
        if max_concurrency == 0 {
            return Err(ExecutionError::Validation(
                "max_concurrency must be at least 1",
            ));
        }
        if revision == 0 {
            return Err(ExecutionError::Validation("revision must be at least 1"));
        }
        if let Some(ref exc_id) = transport_exception_id
            && !is_canonical_identifier(exc_id)
        {
            return Err(ExecutionError::Validation(
                "transport_exception_id must be a canonical identifier",
            ));
        }
        if let Some(ref exc_id) = legacy_mechanism_exception_id
            && !is_canonical_identifier(exc_id)
        {
            return Err(ExecutionError::Validation(
                "legacy_mechanism_exception_id must be a canonical identifier",
            ));
        }
        if matches!(transport, ConnectorTransport::Ssh) && pinned_host_identity.is_none() {
            return Err(ExecutionError::UnknownHostIdentity);
        }
        if matches!(transport, ConnectorTransport::Api)
            && (transport_exception_id.is_some() || legacy_mechanism_exception_id.is_some())
        {
            return Err(ExecutionError::CryptoProfileUnavailable {
                limit_id: None,
                reason: "api transport prohibits transport and legacy-mechanism exceptions",
            });
        }
        Ok(Self {
            tenant_id,
            profile_id,
            target_id,
            transport,
            crypto_floor,
            host_endpoint,
            pinned_host_identity,
            transport_exception_id,
            legacy_mechanism_exception_id,
            max_concurrency,
            revision,
        })
    }

    /// Owning tenant identifier.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Canonical connector profile identifier.
    #[must_use]
    pub fn profile_id(&self) -> &str {
        &self.profile_id
    }

    /// Canonical target identifier bound to this connector profile.
    #[must_use]
    pub fn target_id(&self) -> &str {
        &self.target_id
    }

    /// Transport mechanism.
    #[must_use]
    pub const fn transport(&self) -> ConnectorTransport {
        self.transport
    }

    /// Enforced cryptographic floor.
    #[must_use]
    pub const fn crypto_floor(&self) -> ConnectorCryptoFloor {
        self.crypto_floor
    }

    /// Target host endpoint authority.
    #[must_use]
    pub fn host_endpoint(&self) -> &str {
        &self.host_endpoint
    }

    /// Pre-enrolled host-identity SHA-512 pin (mandatory for SSH; TOFU is prohibited).
    #[must_use]
    pub const fn pinned_host_identity(&self) -> Option<Sha512Digest> {
        self.pinned_host_identity
    }

    /// Optional structured transport exception identifier.
    #[must_use]
    pub fn transport_exception_id(&self) -> Option<&str> {
        self.transport_exception_id.as_deref()
    }

    /// Optional structured legacy-mechanism exception identifier.
    #[must_use]
    pub fn legacy_mechanism_exception_id(&self) -> Option<&str> {
        self.legacy_mechanism_exception_id.as_deref()
    }

    /// Maximum concurrent remote operations for this profile.
    #[must_use]
    pub const fn max_concurrency(&self) -> u32 {
        self.max_concurrency
    }

    /// Optimistic concurrency revision.
    #[must_use]
    pub const fn revision(&self) -> u64 {
        self.revision
    }
}

/// Canonical tenant-scoped set of authorized target identifiers whose deterministic SHA-512
/// digest is committed inside [`AgentlessExceptionScope::TargetSetObserve`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizedTargetSet {
    tenant_id: TenantId,
    targets: BTreeSet<String>,
    digest: Sha512Digest,
}

impl AuthorizedTargetSet {
    /// Construct a validated [`AuthorizedTargetSet`] and compute its canonical MCJ-1 SHA-512
    /// digest.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Validation`] if `tenant_id` is nil, `targets` is empty, exceeds
    /// [`MAX_AUTHORIZED_TARGET_SET_SIZE`], or contains any non-canonical target identifier.
    pub fn new(tenant_id: TenantId, targets: BTreeSet<String>) -> Result<Self, ExecutionError> {
        validate_non_nil_tenant(&tenant_id)?;
        if targets.is_empty() || targets.len() > MAX_AUTHORIZED_TARGET_SET_SIZE {
            return Err(ExecutionError::Validation(
                "authorized target set must contain 1..=4096 canonical target identifiers",
            ));
        }
        let mut encoded_targets = Vec::with_capacity(targets.len());
        for target in &targets {
            if !is_canonical_identifier(target) {
                return Err(ExecutionError::Validation(
                    "authorized target set contains a non-canonical target identifier",
                ));
            }
            encoded_targets.push(JsonValue::String(target.clone()));
        }
        let mut obj = BTreeMap::new();
        obj.insert(
            String::from("schema_version"),
            JsonValue::String(String::from(EXCEPTION_SUBJECT_SCHEMA_VERSION)),
        );
        obj.insert(
            String::from("subject_type"),
            JsonValue::String(String::from(AUTHORIZED_TARGET_SET_SUBJECT_TYPE)),
        );
        obj.insert(
            String::from("tenant_id"),
            JsonValue::String(tenant_id.to_string()),
        );
        obj.insert(String::from("targets"), JsonValue::Array(encoded_targets));
        let canonical = JsonValue::Object(obj)
            .to_canonical_string()
            .map_err(|_| ExecutionError::Validation("failed to encode authorized target set"))?;
        let digest = try_sha512(canonical.as_bytes())
            .map_err(|_| ExecutionError::Validation("failed to hash authorized target set"))?;
        Ok(Self {
            tenant_id,
            targets,
            digest,
        })
    }

    /// Owning tenant identifier.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Canonical sorted target identifiers in this set.
    #[must_use]
    pub const fn targets(&self) -> &BTreeSet<String> {
        &self.targets
    }

    /// Deterministic SHA-512 digest binding `(tenant_id, sorted targets)`.
    #[must_use]
    pub const fn digest(&self) -> Sha512Digest {
        self.digest
    }

    /// Return `true` iff `target_id` is an exact member of this authorized target set.
    #[must_use]
    pub fn contains(&self, target_id: &str) -> bool {
        self.targets.contains(target_id)
    }
}

/// Scope kind carried by an [`AgentlessTransportException`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AgentlessExceptionScope {
    /// Bound to a single canonical compiled plan SHA-512 digest (required for any impact class
    /// above [`ImpactClass::Observe`]).
    ///
    /// A plan-scoped exception is a plan-wide transport downgrade grant for steps executing under
    /// `plan_digest`; concrete per-target eligibility is additionally narrowed at dispatch time by
    /// requiring the verified plan target binding and connector profile to agree on the exact
    /// `transport_exception_id`.
    Plan {
        /// SHA-512 digest of the authorized plan.
        plan_digest: Sha512Digest,
    },
    /// Bound to a target-set digest strictly for [`ImpactClass::Observe`] operations.
    TargetSetObserve {
        /// SHA-512 digest of the canonical target set.
        target_set_digest: Sha512Digest,
    },
}

/// Time-bounded exception payload permitting an explicit agentless transport downgrade
/// (never permitted on [`ConnectorTransport::Api`], never exceeding 30 days).
///
/// Constructing an [`AgentlessTransportException`] validates structural, scope, and lifetime
/// invariants and deterministically computes its canonical MCJ-1 subject digest, but does **not**
/// authenticate quorum signatures. Pass it through [`VerifiedAgentlessTransportException::verify`]
/// before supplying it to transport appraisal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentlessTransportException {
    exception_id: String,
    tenant_id: TenantId,
    requester: PrincipalId,
    transport: ConnectorTransport,
    scope: AgentlessExceptionScope,
    operation_class_ceiling: ImpactClass,
    issued_at_unix: u64,
    expires_at_unix: u64,
    approval_policy_digest: Sha512Digest,
    approver_set_digest: Sha512Digest,
    min_epochs: TrustedEpochFloors,
    profile_selection_ref: Option<Sha512Digest>,
    profile_exception_ref: Option<Sha512Digest>,
    signing_domain: SignatureDomain,
    canonical_bytes: Vec<u8>,
    subject_digest: Sha512Digest,
}

impl AgentlessTransportException {
    /// Construct a validated [`AgentlessTransportException`] and compute its deterministic
    /// canonical MCJ-1 subject bytes and SHA-512 subject digest.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Validation`] or [`ExecutionError::CryptoProfileUnavailable`] if:
    /// - `tenant_id` is nil or `exception_id` is non-canonical;
    /// - `transport == ConnectorTransport::Api`;
    /// - `signing_domain != SignatureDomain::ExecutionException`;
    /// - lifetime is zero or exceeds [`MAX_EXCEPTION_LIFETIME_SECS`] (30 days);
    /// - timestamps or epoch floors exceed the MCJ-1 safe integer range; or
    /// - `scope` is [`AgentlessExceptionScope::TargetSetObserve`] with a ceiling above
    ///   [`ImpactClass::Observe`].
    #[expect(
        clippy::too_many_arguments,
        reason = "Explicit constructor parameters bind requester, scope, governance digests/epochs, profile refs, signing-domain, and lifetime invariants"
    )]
    pub fn new(
        exception_id: String,
        tenant_id: TenantId,
        requester: PrincipalId,
        transport: ConnectorTransport,
        scope: AgentlessExceptionScope,
        operation_class_ceiling: ImpactClass,
        issued_at_unix: u64,
        expires_at_unix: u64,
        approval_policy_digest: Sha512Digest,
        approver_set_digest: Sha512Digest,
        min_epochs: TrustedEpochFloors,
        profile_selection_ref: Option<Sha512Digest>,
        profile_exception_ref: Option<Sha512Digest>,
        signing_domain: SignatureDomain,
    ) -> Result<Self, ExecutionError> {
        validate_non_nil_tenant(&tenant_id)?;
        if !is_canonical_identifier(&exception_id) {
            return Err(ExecutionError::Validation(
                "exception_id must be a canonical identifier",
            ));
        }
        if matches!(transport, ConnectorTransport::Api) {
            return Err(ExecutionError::CryptoProfileUnavailable {
                limit_id: None,
                reason: "api transport cannot hold a transport downgrade exception",
            });
        }
        if signing_domain != SignatureDomain::ExecutionException {
            return Err(ExecutionError::CryptoProfileUnavailable {
                limit_id: None,
                reason: "transport exception must be signed in ExecutionException domain",
            });
        }
        if expires_at_unix <= issued_at_unix {
            return Err(ExecutionError::CryptoProfileUnavailable {
                limit_id: None,
                reason: "transport exception window is empty or inverted",
            });
        }
        if expires_at_unix - issued_at_unix > MAX_EXCEPTION_LIFETIME_SECS {
            return Err(ExecutionError::CryptoProfileUnavailable {
                limit_id: None,
                reason: "transport exception lifetime exceeds 30-day maximum",
            });
        }
        if matches!(scope, AgentlessExceptionScope::TargetSetObserve { .. })
            && operation_class_ceiling != ImpactClass::Observe
        {
            return Err(ExecutionError::CryptoProfileUnavailable {
                limit_id: None,
                reason: "target_set_observe exception is restricted to observe impact class",
            });
        }
        let issued_i64 = checked_mcj1_u64(issued_at_unix)?;
        let expires_i64 = checked_mcj1_u64(expires_at_unix)?;
        let min_recovery_i64 = checked_mcj1_u64(min_epochs.min_recovery_generation)?;
        let min_trust_i64 = checked_mcj1_u64(min_epochs.min_trust_epoch)?;
        let min_revocation_i64 = checked_mcj1_u64(min_epochs.min_revocation_epoch)?;
        let min_profile_i64 = checked_mcj1_u64(min_epochs.min_profile_epoch)?;
        let min_key_set_i64 = checked_mcj1_u64(min_epochs.min_key_set_epoch)?;
        let mut obj = BTreeMap::new();
        obj.insert(
            String::from("schema_version"),
            JsonValue::String(String::from(EXCEPTION_SUBJECT_SCHEMA_VERSION)),
        );
        obj.insert(
            String::from("subject_type"),
            JsonValue::String(String::from(
                AttestationSubjectType::AgentlessTransportException.as_str(),
            )),
        );
        obj.insert(
            String::from("signing_domain"),
            JsonValue::String(String::from(signing_domain.as_str())),
        );
        obj.insert(
            String::from("exception_id"),
            JsonValue::String(exception_id.clone()),
        );
        obj.insert(
            String::from("tenant_id"),
            JsonValue::String(tenant_id.as_str().to_owned()),
        );
        obj.insert(
            String::from("requester"),
            JsonValue::String(requester.as_str().to_owned()),
        );
        obj.insert(
            String::from("transport"),
            JsonValue::String(String::from(transport.as_str())),
        );
        match scope {
            AgentlessExceptionScope::Plan { plan_digest } => {
                obj.insert(
                    String::from("scope_kind"),
                    JsonValue::String(String::from("plan")),
                );
                obj.insert(
                    String::from("scope_digest"),
                    JsonValue::String(format!("sha512:{}", plan_digest.to_hex())),
                );
            }
            AgentlessExceptionScope::TargetSetObserve { target_set_digest } => {
                obj.insert(
                    String::from("scope_kind"),
                    JsonValue::String(String::from("target-set-observe")),
                );
                obj.insert(
                    String::from("scope_digest"),
                    JsonValue::String(format!("sha512:{}", target_set_digest.to_hex())),
                );
            }
        }
        obj.insert(
            String::from("operation_class_ceiling"),
            JsonValue::String(String::from(operation_class_ceiling.as_str())),
        );
        obj.insert(String::from("issued_at_unix"), JsonValue::Int(issued_i64));
        obj.insert(String::from("expires_at_unix"), JsonValue::Int(expires_i64));
        obj.insert(
            String::from("approval_policy_digest"),
            JsonValue::String(format!("sha512:{}", approval_policy_digest.to_hex())),
        );
        obj.insert(
            String::from("approver_set_digest"),
            JsonValue::String(format!("sha512:{}", approver_set_digest.to_hex())),
        );
        obj.insert(
            String::from("min_recovery_generation"),
            JsonValue::Int(min_recovery_i64),
        );
        obj.insert(
            String::from("min_trust_epoch"),
            JsonValue::Int(min_trust_i64),
        );
        obj.insert(
            String::from("min_revocation_epoch"),
            JsonValue::Int(min_revocation_i64),
        );
        obj.insert(
            String::from("min_profile_epoch"),
            JsonValue::Int(min_profile_i64),
        );
        obj.insert(
            String::from("min_key_set_epoch"),
            JsonValue::Int(min_key_set_i64),
        );
        obj.insert(
            String::from("profile_selection_ref"),
            profile_selection_ref.map_or(JsonValue::Null, |d| {
                JsonValue::String(format!("sha512:{}", d.to_hex()))
            }),
        );
        obj.insert(
            String::from("profile_exception_ref"),
            profile_exception_ref.map_or(JsonValue::Null, |d| {
                JsonValue::String(format!("sha512:{}", d.to_hex()))
            }),
        );
        let canonical_bytes = JsonValue::Object(obj)
            .to_canonical_string()
            .map_err(|_| ExecutionError::CryptoProfileUnavailable {
                limit_id: None,
                reason: "failed to canonicalize transport exception subject",
            })?
            .into_bytes();
        let subject_digest =
            try_sha512(&canonical_bytes).map_err(|_| ExecutionError::CryptoProfileUnavailable {
                limit_id: None,
                reason: "failed to hash canonical transport exception subject",
            })?;
        Ok(Self {
            exception_id,
            tenant_id,
            requester,
            transport,
            scope,
            operation_class_ceiling,
            issued_at_unix,
            expires_at_unix,
            approval_policy_digest,
            approver_set_digest,
            min_epochs,
            profile_selection_ref,
            profile_exception_ref,
            signing_domain,
            canonical_bytes,
            subject_digest,
        })
    }

    /// Optional cryptographic profile selection witness digest bound into the signed subject.
    #[must_use]
    pub const fn profile_selection_ref(&self) -> Option<Sha512Digest> {
        self.profile_selection_ref
    }

    /// Optional reduced-diversity cryptographic profile exception witness digest bound into the
    /// signed subject.
    #[must_use]
    pub const fn profile_exception_ref(&self) -> Option<Sha512Digest> {
        self.profile_exception_ref
    }

    /// Approval policy digest bound into the signed canonical exception subject.
    #[must_use]
    pub const fn approval_policy_digest(&self) -> Sha512Digest {
        self.approval_policy_digest
    }

    /// Approver-set snapshot digest bound into the signed canonical exception subject.
    #[must_use]
    pub const fn approver_set_digest(&self) -> Sha512Digest {
        self.approver_set_digest
    }

    /// Monotonic governance epoch floors bound into the signed canonical exception subject.
    #[must_use]
    pub const fn min_epochs(&self) -> TrustedEpochFloors {
        self.min_epochs
    }

    /// Canonical exception identifier.
    #[must_use]
    pub fn exception_id(&self) -> &str {
        &self.exception_id
    }

    /// Owning tenant identifier.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Principal who requested this exception (excluded from approving it).
    #[must_use]
    pub const fn requester(&self) -> &PrincipalId {
        &self.requester
    }

    /// Covered transport.
    #[must_use]
    pub const fn transport(&self) -> ConnectorTransport {
        self.transport
    }

    /// Bound exception scope.
    #[must_use]
    pub const fn scope(&self) -> AgentlessExceptionScope {
        self.scope
    }

    /// Maximum permitted operation impact class.
    #[must_use]
    pub const fn operation_class_ceiling(&self) -> ImpactClass {
        self.operation_class_ceiling
    }

    /// Inclusive issuance timestamp (Unix seconds).
    #[must_use]
    pub const fn issued_at_unix(&self) -> u64 {
        self.issued_at_unix
    }

    /// Exclusive expiration timestamp (Unix seconds).
    #[must_use]
    pub const fn expires_at_unix(&self) -> u64 {
        self.expires_at_unix
    }

    /// Canonical MCJ-1 UTF-8 subject bytes signed by the tenant hardware quorum.
    #[must_use]
    pub fn canonical_bytes(&self) -> &[u8] {
        &self.canonical_bytes
    }

    /// Deterministic SHA-512 digest of [`Self::canonical_bytes`] committed inside each
    /// [`ApproverAttestation`].
    #[must_use]
    pub const fn subject_digest(&self) -> Sha512Digest {
        self.subject_digest
    }

    /// Signing domain verified for this exception (`SignatureDomain::ExecutionException`).
    #[must_use]
    pub const fn signing_domain(&self) -> SignatureDomain {
        self.signing_domain
    }

    /// Validate that this exception's tenant, transport, window, impact ceiling, monotonic
    /// governance epoch floors, scope digest, and (for observe-only target-set exceptions)
    /// concrete target membership match a step at `now_unix`.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Quorum`] (`ApproverError::EpochRegression`) if any bound minimum
    /// governance epoch floor regressed below `current_epoch_floors`, or
    /// [`ExecutionError::CryptoProfileUnavailable`] on any tenant, transport, time,
    /// impact-ceiling, scope digest, or target membership mismatch.
    #[expect(
        clippy::too_many_arguments,
        reason = "Step validation binds tenant, transport, target, impact class, plan digest, authorized target set, epoch floors, and timestamp"
    )]
    pub fn validate_for_step(
        &self,
        tenant_id: &TenantId,
        transport: ConnectorTransport,
        target_id: &str,
        impact_class: ImpactClass,
        plan_digest: Option<Sha512Digest>,
        authorized_target_set: Option<&AuthorizedTargetSet>,
        current_epoch_floors: TrustedEpochFloors,
        now_unix: u64,
    ) -> Result<(), ExecutionError> {
        if self.tenant_id != *tenant_id {
            return Err(ExecutionError::CryptoProfileUnavailable {
                limit_id: None,
                reason: "transport exception belongs to a different tenant",
            });
        }
        if self.transport != transport {
            return Err(ExecutionError::CryptoProfileUnavailable {
                limit_id: None,
                reason: "transport exception does not match connector transport",
            });
        }
        validate_exception_min_epochs(self.min_epochs, current_epoch_floors)?;
        if now_unix < self.issued_at_unix || now_unix >= self.expires_at_unix {
            return Err(ExecutionError::CryptoProfileUnavailable {
                limit_id: None,
                reason: "transport exception is not active at current time",
            });
        }
        if impact_class > self.operation_class_ceiling {
            return Err(ExecutionError::CryptoProfileUnavailable {
                limit_id: None,
                reason: "step impact class exceeds transport exception ceiling",
            });
        }
        match self.scope {
            AgentlessExceptionScope::Plan {
                plan_digest: expected,
            } => {
                if plan_digest != Some(expected) {
                    return Err(ExecutionError::CryptoProfileUnavailable {
                        limit_id: None,
                        reason: "step plan digest does not match plan-scoped transport exception",
                    });
                }
            }
            AgentlessExceptionScope::TargetSetObserve {
                target_set_digest: expected,
            } => {
                // `operation_class_ceiling` is fixed to `ImpactClass::Observe` by construction
                // and already checked above (`impact_class > self.operation_class_ceiling`).
                let Some(target_set) = authorized_target_set else {
                    return Err(ExecutionError::CryptoProfileUnavailable {
                        limit_id: None,
                        reason: "observe transport exception requires verified authorized_target_set",
                    });
                };
                if target_set.tenant_id() != tenant_id {
                    return Err(ExecutionError::CryptoProfileUnavailable {
                        limit_id: None,
                        reason: "authorized_target_set belongs to a different tenant",
                    });
                }
                if target_set.digest() != expected {
                    return Err(ExecutionError::CryptoProfileUnavailable {
                        limit_id: None,
                        reason: "target set digest does not match observe transport exception",
                    });
                }
                if !target_set.contains(target_id) {
                    return Err(ExecutionError::CryptoProfileUnavailable {
                        limit_id: None,
                        reason: "step target_id is not a member of the authorized observe target set",
                    });
                }
            }
        }
        Ok(())
    }
}

/// Legacy authentication or peer algorithm mechanism category.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LegacyMechanismKind {
    /// WinRM NTLM authentication (refused with `LIM-WINRM-LEGACY-MECH`, exit 7).
    Ntlm,
    /// WinRM CredSSP authentication (refused with `LIM-WINRM-LEGACY-MECH`, exit 7).
    CredSsp,
    /// Bounded SSH legacy peer algorithm compatibility exception (never waives PQ KEX or host-key
    /// pinning).
    SshLegacyPeer {
        /// Explicitly enumerated unique legacy non-KEX peer algorithms (host-key / cipher / MAC).
        legacy_algorithms: Vec<String>,
    },
}

/// Time-bounded legacy-mechanism exception payload.
///
/// Legacy WinRM mechanisms (`Ntlm`, `CredSsp`) always fail closed with `LIM-WINRM-LEGACY-MECH`
/// (exit 7). SSH legacy-peer exceptions remain strictly bounded in lifetime (`<= 30` days), require
/// `SignatureDomain::ExecutionException`, and never waive the SSH PQ KEX floor or host-key pinning.
///
/// Pass this payload through [`VerifiedLegacyMechanismException::verify`] before supplying it to
/// transport appraisal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyMechanismException {
    exception_id: String,
    tenant_id: TenantId,
    requester: PrincipalId,
    transport: ConnectorTransport,
    target_id: String,
    host_endpoint: String,
    operation_class_ceiling: ImpactClass,
    mechanism: LegacyMechanismKind,
    issued_at_unix: u64,
    expires_at_unix: u64,
    approval_policy_digest: Sha512Digest,
    approver_set_digest: Sha512Digest,
    min_epochs: TrustedEpochFloors,
    profile_selection_ref: Option<Sha512Digest>,
    profile_exception_ref: Option<Sha512Digest>,
    signing_domain: SignatureDomain,
    canonical_bytes: Vec<u8>,
    subject_digest: Sha512Digest,
}

impl LegacyMechanismException {
    /// Construct a validated [`LegacyMechanismException`] and compute its deterministic canonical
    /// MCJ-1 subject bytes and SHA-512 subject digest.
    ///
    /// # Errors
    ///
    /// Returns:
    /// - [`ExecutionError::CapabilityUnavailable`] with [`LIMIT_WINRM_LEGACY_MECH`] for
    ///   [`LegacyMechanismKind::Ntlm`] or [`LegacyMechanismKind::CredSsp`];
    /// - [`ExecutionError::Validation`] or [`ExecutionError::CryptoProfileUnavailable`] for invalid
    ///   identifiers, invalid host endpoint, non-SSH transport, empty/duplicate/unbounded algorithm
    ///   lists, wrong signing domain, timestamps or epoch floors outside MCJ-1 safe integer bounds,
    ///   or lifetime exceeding 30 days.
    #[expect(
        clippy::too_many_arguments,
        reason = "Explicit constructor parameters bind requester, target/host scope, impact ceiling, mechanism, governance digests/epochs, profile refs, signing-domain, and lifetime invariants"
    )]
    pub fn new(
        exception_id: String,
        tenant_id: TenantId,
        requester: PrincipalId,
        transport: ConnectorTransport,
        target_id: String,
        host_endpoint: String,
        operation_class_ceiling: ImpactClass,
        mechanism: LegacyMechanismKind,
        issued_at_unix: u64,
        expires_at_unix: u64,
        approval_policy_digest: Sha512Digest,
        approver_set_digest: Sha512Digest,
        min_epochs: TrustedEpochFloors,
        profile_selection_ref: Option<Sha512Digest>,
        profile_exception_ref: Option<Sha512Digest>,
        signing_domain: SignatureDomain,
    ) -> Result<Self, ExecutionError> {
        validate_non_nil_tenant(&tenant_id)?;
        if !is_canonical_identifier(&exception_id) {
            return Err(ExecutionError::Validation(
                "exception_id must be a canonical identifier",
            ));
        }
        if !is_canonical_identifier(&target_id) {
            return Err(ExecutionError::Validation(
                "target_id must be a canonical identifier",
            ));
        }
        validate_host_endpoint(&host_endpoint)?;
        let encoded_algorithms = match &mechanism {
            LegacyMechanismKind::Ntlm | LegacyMechanismKind::CredSsp => {
                return Err(ExecutionError::CapabilityUnavailable {
                    limit_id: Some(LIMIT_WINRM_LEGACY_MECH),
                    reason: "legacy WinRM NTLM and CredSSP mechanisms are not admitted",
                });
            }
            LegacyMechanismKind::SshLegacyPeer { legacy_algorithms } => {
                if transport != ConnectorTransport::Ssh {
                    return Err(ExecutionError::Validation(
                        "ssh legacy_peer exception requires ssh transport",
                    ));
                }
                if legacy_algorithms.is_empty() || legacy_algorithms.len() > MAX_LEGACY_ALGORITHMS {
                    return Err(ExecutionError::Validation(
                        "legacy_algorithms must contain 1..=32 canonical algorithm identifiers",
                    ));
                }
                let mut seen = BTreeSet::new();
                for alg in legacy_algorithms {
                    if !is_canonical_identifier(alg) || !seen.insert(alg.as_str()) {
                        return Err(ExecutionError::Validation(
                            "legacy_algorithms must contain unique canonical algorithm identifiers",
                        ));
                    }
                }
                legacy_algorithms
                    .iter()
                    .map(|alg| JsonValue::String(alg.clone()))
                    .collect::<Vec<_>>()
            }
        };
        if signing_domain != SignatureDomain::ExecutionException {
            return Err(ExecutionError::CryptoProfileUnavailable {
                limit_id: None,
                reason: "legacy mechanism exception must be signed in ExecutionException domain",
            });
        }
        if expires_at_unix <= issued_at_unix {
            return Err(ExecutionError::CryptoProfileUnavailable {
                limit_id: None,
                reason: "legacy mechanism exception window is empty or inverted",
            });
        }
        if expires_at_unix - issued_at_unix > MAX_EXCEPTION_LIFETIME_SECS {
            return Err(ExecutionError::CryptoProfileUnavailable {
                limit_id: None,
                reason: "legacy mechanism exception lifetime exceeds 30-day maximum",
            });
        }
        let issued_i64 = checked_mcj1_u64(issued_at_unix)?;
        let expires_i64 = checked_mcj1_u64(expires_at_unix)?;
        let min_recovery_i64 = checked_mcj1_u64(min_epochs.min_recovery_generation)?;
        let min_trust_i64 = checked_mcj1_u64(min_epochs.min_trust_epoch)?;
        let min_revocation_i64 = checked_mcj1_u64(min_epochs.min_revocation_epoch)?;
        let min_profile_i64 = checked_mcj1_u64(min_epochs.min_profile_epoch)?;
        let min_key_set_i64 = checked_mcj1_u64(min_epochs.min_key_set_epoch)?;
        let mut obj = BTreeMap::new();
        obj.insert(
            String::from("schema_version"),
            JsonValue::String(String::from(EXCEPTION_SUBJECT_SCHEMA_VERSION)),
        );
        obj.insert(
            String::from("subject_type"),
            JsonValue::String(String::from(
                AttestationSubjectType::LegacyMechanismException.as_str(),
            )),
        );
        obj.insert(
            String::from("signing_domain"),
            JsonValue::String(String::from(signing_domain.as_str())),
        );
        obj.insert(
            String::from("exception_id"),
            JsonValue::String(exception_id.clone()),
        );
        obj.insert(
            String::from("tenant_id"),
            JsonValue::String(tenant_id.as_str().to_owned()),
        );
        obj.insert(
            String::from("requester"),
            JsonValue::String(requester.as_str().to_owned()),
        );
        obj.insert(
            String::from("transport"),
            JsonValue::String(String::from(transport.as_str())),
        );
        obj.insert(
            String::from("target_id"),
            JsonValue::String(target_id.clone()),
        );
        obj.insert(
            String::from("host_endpoint"),
            JsonValue::String(host_endpoint.clone()),
        );
        obj.insert(
            String::from("operation_class_ceiling"),
            JsonValue::String(String::from(operation_class_ceiling.as_str())),
        );
        obj.insert(
            String::from("mechanism"),
            JsonValue::String(String::from("ssh-legacy-peer")),
        );
        obj.insert(
            String::from("legacy_algorithms"),
            JsonValue::Array(encoded_algorithms),
        );
        obj.insert(String::from("issued_at_unix"), JsonValue::Int(issued_i64));
        obj.insert(String::from("expires_at_unix"), JsonValue::Int(expires_i64));
        obj.insert(
            String::from("approval_policy_digest"),
            JsonValue::String(format!("sha512:{}", approval_policy_digest.to_hex())),
        );
        obj.insert(
            String::from("approver_set_digest"),
            JsonValue::String(format!("sha512:{}", approver_set_digest.to_hex())),
        );
        obj.insert(
            String::from("min_recovery_generation"),
            JsonValue::Int(min_recovery_i64),
        );
        obj.insert(
            String::from("min_trust_epoch"),
            JsonValue::Int(min_trust_i64),
        );
        obj.insert(
            String::from("min_revocation_epoch"),
            JsonValue::Int(min_revocation_i64),
        );
        obj.insert(
            String::from("min_profile_epoch"),
            JsonValue::Int(min_profile_i64),
        );
        obj.insert(
            String::from("min_key_set_epoch"),
            JsonValue::Int(min_key_set_i64),
        );
        obj.insert(
            String::from("profile_selection_ref"),
            profile_selection_ref.map_or(JsonValue::Null, |d| {
                JsonValue::String(format!("sha512:{}", d.to_hex()))
            }),
        );
        obj.insert(
            String::from("profile_exception_ref"),
            profile_exception_ref.map_or(JsonValue::Null, |d| {
                JsonValue::String(format!("sha512:{}", d.to_hex()))
            }),
        );
        let canonical_bytes = JsonValue::Object(obj)
            .to_canonical_string()
            .map_err(|_| ExecutionError::CryptoProfileUnavailable {
                limit_id: None,
                reason: "failed to canonicalize legacy mechanism exception subject",
            })?
            .into_bytes();
        let subject_digest =
            try_sha512(&canonical_bytes).map_err(|_| ExecutionError::CryptoProfileUnavailable {
                limit_id: None,
                reason: "failed to hash canonical legacy mechanism exception subject",
            })?;
        Ok(Self {
            exception_id,
            tenant_id,
            requester,
            transport,
            target_id,
            host_endpoint,
            operation_class_ceiling,
            mechanism,
            issued_at_unix,
            expires_at_unix,
            approval_policy_digest,
            approver_set_digest,
            min_epochs,
            profile_selection_ref,
            profile_exception_ref,
            signing_domain,
            canonical_bytes,
            subject_digest,
        })
    }

    /// Optional cryptographic profile selection witness digest bound into the signed subject.
    #[must_use]
    pub const fn profile_selection_ref(&self) -> Option<Sha512Digest> {
        self.profile_selection_ref
    }

    /// Optional reduced-diversity cryptographic profile exception witness digest bound into the
    /// signed subject.
    #[must_use]
    pub const fn profile_exception_ref(&self) -> Option<Sha512Digest> {
        self.profile_exception_ref
    }

    /// Approval policy digest bound into the signed canonical exception subject.
    #[must_use]
    pub const fn approval_policy_digest(&self) -> Sha512Digest {
        self.approval_policy_digest
    }

    /// Approver-set snapshot digest bound into the signed canonical exception subject.
    #[must_use]
    pub const fn approver_set_digest(&self) -> Sha512Digest {
        self.approver_set_digest
    }

    /// Monotonic governance epoch floors bound into the signed canonical exception subject.
    #[must_use]
    pub const fn min_epochs(&self) -> TrustedEpochFloors {
        self.min_epochs
    }

    /// Canonical exception identifier.
    #[must_use]
    pub fn exception_id(&self) -> &str {
        &self.exception_id
    }

    /// Owning tenant identifier.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Principal who requested this exception (excluded from approving it).
    #[must_use]
    pub const fn requester(&self) -> &PrincipalId {
        &self.requester
    }

    /// Covered transport (`ConnectorTransport::Ssh`).
    #[must_use]
    pub const fn transport(&self) -> ConnectorTransport {
        self.transport
    }

    /// Canonical target identifier bound into this legacy-mechanism exception.
    #[must_use]
    pub fn target_id(&self) -> &str {
        &self.target_id
    }

    /// Host endpoint authority bound into this legacy-mechanism exception.
    #[must_use]
    pub fn host_endpoint(&self) -> &str {
        &self.host_endpoint
    }

    /// Maximum step impact class permitted under this legacy-mechanism exception.
    #[must_use]
    pub const fn operation_class_ceiling(&self) -> ImpactClass {
        self.operation_class_ceiling
    }

    /// Mechanism descriptor.
    #[must_use]
    pub const fn mechanism(&self) -> &LegacyMechanismKind {
        &self.mechanism
    }

    /// Inclusive issuance timestamp (Unix seconds).
    #[must_use]
    pub const fn issued_at_unix(&self) -> u64 {
        self.issued_at_unix
    }

    /// Exclusive expiration timestamp (Unix seconds).
    #[must_use]
    pub const fn expires_at_unix(&self) -> u64 {
        self.expires_at_unix
    }

    /// Canonical MCJ-1 UTF-8 subject bytes signed by the tenant hardware quorum.
    #[must_use]
    pub fn canonical_bytes(&self) -> &[u8] {
        &self.canonical_bytes
    }

    /// Deterministic SHA-512 digest of [`Self::canonical_bytes`] committed inside each
    /// [`ApproverAttestation`].
    #[must_use]
    pub const fn subject_digest(&self) -> Sha512Digest {
        self.subject_digest
    }

    /// Signing domain verified for this exception (`SignatureDomain::ExecutionException`).
    #[must_use]
    pub const fn signing_domain(&self) -> SignatureDomain {
        self.signing_domain
    }

    /// A legacy-mechanism exception NEVER waives the PQ KEX transport floor.
    #[must_use]
    pub const fn waives_pq_kex(&self) -> bool {
        false
    }

    /// A legacy-mechanism exception NEVER disables SSH host-key pinning.
    #[must_use]
    pub const fn waives_host_key_pinning(&self) -> bool {
        false
    }

    /// Validate that this legacy-mechanism exception is active, meets current monotonic
    /// governance epoch floors, and is scoped for
    /// `(tenant_id, transport, target_id, host_endpoint, impact_class, current_epoch_floors, now_unix)`.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Quorum`] (`ApproverError::EpochRegression`) if any bound minimum
    /// governance epoch floor regressed below `current_epoch_floors`, or
    /// [`ExecutionError::CryptoProfileUnavailable`] if tenant, transport, target, host endpoint,
    /// impact ceiling, or active window does not match.
    #[expect(
        clippy::too_many_arguments,
        reason = "Legacy exception validation binds tenant, transport, target, endpoint, impact class, epoch floors, and timestamp"
    )]
    pub fn validate_active(
        &self,
        tenant_id: &TenantId,
        transport: ConnectorTransport,
        target_id: &str,
        host_endpoint: &str,
        impact_class: ImpactClass,
        current_epoch_floors: TrustedEpochFloors,
        now_unix: u64,
    ) -> Result<(), ExecutionError> {
        if self.tenant_id != *tenant_id {
            return Err(ExecutionError::CryptoProfileUnavailable {
                limit_id: None,
                reason: "legacy mechanism exception belongs to a different tenant",
            });
        }
        if self.transport != transport {
            return Err(ExecutionError::CryptoProfileUnavailable {
                limit_id: None,
                reason: "legacy mechanism exception transport mismatch",
            });
        }
        if self.target_id != target_id {
            return Err(ExecutionError::CryptoProfileUnavailable {
                limit_id: None,
                reason: "legacy mechanism exception target_id mismatch",
            });
        }
        if self.host_endpoint != host_endpoint {
            return Err(ExecutionError::CryptoProfileUnavailable {
                limit_id: None,
                reason: "legacy mechanism exception host_endpoint mismatch",
            });
        }
        if impact_class > self.operation_class_ceiling {
            return Err(ExecutionError::CryptoProfileUnavailable {
                limit_id: None,
                reason: "step impact class exceeds legacy mechanism exception ceiling",
            });
        }
        validate_exception_min_epochs(self.min_epochs, current_epoch_floors)?;
        if now_unix < self.issued_at_unix || now_unix >= self.expires_at_unix {
            return Err(ExecutionError::CryptoProfileUnavailable {
                limit_id: None,
                reason: "legacy mechanism exception is not active at current time",
            });
        }
        Ok(())
    }
}

fn validate_exception_min_epochs(
    bound: TrustedEpochFloors,
    current_floors: TrustedEpochFloors,
) -> Result<(), ExecutionError> {
    let checks = [
        (
            "recovery_generation",
            bound.min_recovery_generation,
            current_floors.min_recovery_generation,
        ),
        (
            "trust_epoch",
            bound.min_trust_epoch,
            current_floors.min_trust_epoch,
        ),
        (
            "revocation_epoch",
            bound.min_revocation_epoch,
            current_floors.min_revocation_epoch,
        ),
        (
            "profile_epoch",
            bound.min_profile_epoch,
            current_floors.min_profile_epoch,
        ),
        (
            "key_set_epoch",
            bound.min_key_set_epoch,
            current_floors.min_key_set_epoch,
        ),
    ];
    for (field, bound_min, required_min) in checks {
        if bound_min < required_min {
            return Err(ApproverError::EpochRegression {
                field,
                required_min,
                found: bound_min,
            }
            .into());
        }
    }
    Ok(())
}

/// Executor-side cryptographic verification context for authenticating hardware-quorum-signed
/// [`AgentlessTransportException`] and [`LegacyMechanismException`] records in
/// [`SignatureDomain::ExecutionException`].
#[derive(Clone, Copy)]
pub struct ExceptionQuorumContext<'a> {
    /// Executor-pinned SHA-512 digest of the authoritative [`ApproverSetSnapshot`].
    pub expected_approver_set_digest: Sha512Digest,
    /// Executor-pinned SHA-512 digest of the authoritative [`ApprovalPolicy`].
    pub expected_approval_policy_digest: Sha512Digest,
    /// Independently trusted monotonic epoch floors enforced before signature verification.
    pub min_epochs: TrustedEpochFloors,
    /// Active cryptographic profile epoch.
    pub profile_epoch: u64,
    /// Current trusted clock timestamp (seconds since Unix epoch).
    pub now_unix: u64,
    /// Optional verified cryptographic profile selection witness.
    pub profile_selection: Option<&'a VerifiedProfileSelection>,
    /// Optional verified reduced-diversity profile exception witness.
    pub profile_exception: Option<&'a VerifiedProfileException>,
    /// Optional expected governance trust-root binding enforced against `snapshot` and profile
    /// witnesses.
    pub expected_trust_root: Option<&'a GovernanceTrustRootBinding>,
    /// Pure-Rust signature verification provider.
    pub verifier: &'a dyn SignatureVerifier,
}

struct VerifiedExceptionProof {
    verified_humans: Vec<PrincipalId>,
    distinct_approvers: usize,
    policy_decision: PolicyDecision,
}

#[expect(
    clippy::too_many_arguments,
    reason = "Internal shared quorum verifier binds exact tenant, requester, governance digests/epochs, profile refs, window, subject type, and digest"
)]
fn verify_exception_quorum(
    tenant_id: &TenantId,
    requester: &PrincipalId,
    expected_subject_type: AttestationSubjectType,
    expected_subject_digest: Sha512Digest,
    issued_at_unix: u64,
    expires_at_unix: u64,
    bound_policy_digest: Sha512Digest,
    bound_approver_set_digest: Sha512Digest,
    bound_min_epochs: TrustedEpochFloors,
    bound_profile_selection_ref: Option<Sha512Digest>,
    bound_profile_exception_ref: Option<Sha512Digest>,
    snapshot: &ApproverSetSnapshot,
    policy: &ApprovalPolicy,
    approvals: &[SignedApproval],
    ctx: &ExceptionQuorumContext<'_>,
) -> Result<VerifiedExceptionProof, ExecutionError> {
    let p = policy.fields();
    if p.tenant_id != *tenant_id {
        return Err(ApproverError::InvalidPolicy(
            "approval policy tenant_id does not match exception tenant_id",
        )
        .into());
    }
    if snapshot.tenant_id() != tenant_id {
        return Err(ApproverError::InvalidEnrollment(
            "approver set snapshot tenant_id does not match exception tenant_id",
        )
        .into());
    }
    if let Some(expected_root) = ctx.expected_trust_root
        && snapshot.governance_root_binding() != expected_root
    {
        return Err(ApproverError::EnrollmentAuthenticationFailed(
            "approver set snapshot trust root does not match expected governance trust root",
        )
        .into());
    }
    if policy.policy_digest() != ctx.expected_approval_policy_digest
        || bound_policy_digest != ctx.expected_approval_policy_digest
    {
        return Err(ApproverError::PolicyDigestMismatch.into());
    }
    if snapshot.snapshot_digest() != ctx.expected_approver_set_digest
        || bound_approver_set_digest != ctx.expected_approver_set_digest
    {
        return Err(ApproverError::ApproverSetDigestMismatch.into());
    }
    if ctx
        .profile_selection
        .map(VerifiedProfileSelection::digest)
        .copied()
        != bound_profile_selection_ref
    {
        return Err(ApproverError::InvalidPolicy(
            "exception profile_selection_ref must match verified profile selection witness",
        )
        .into());
    }
    if ctx
        .profile_exception
        .map(VerifiedProfileException::digest)
        .copied()
        != bound_profile_exception_ref
    {
        return Err(ApproverError::InvalidPolicy(
            "exception profile_exception_ref must match verified profile exception witness",
        )
        .into());
    }
    policy.validate_against_snapshot(snapshot, requester)?;

    let bound_epoch_checks = [
        (
            "recovery_generation",
            bound_min_epochs.min_recovery_generation,
            ctx.min_epochs.min_recovery_generation,
            p.min_recovery_generation,
        ),
        (
            "trust_epoch",
            bound_min_epochs.min_trust_epoch,
            ctx.min_epochs.min_trust_epoch,
            p.min_trust_epoch,
        ),
        (
            "revocation_epoch",
            bound_min_epochs.min_revocation_epoch,
            ctx.min_epochs.min_revocation_epoch,
            p.min_revocation_epoch,
        ),
        (
            "profile_epoch",
            bound_min_epochs.min_profile_epoch,
            ctx.min_epochs.min_profile_epoch,
            p.min_profile_epoch,
        ),
        (
            "key_set_epoch",
            bound_min_epochs.min_key_set_epoch,
            ctx.min_epochs.min_key_set_epoch,
            p.min_key_set_epoch,
        ),
    ];
    for (field, subject_min, executor_min, policy_min) in bound_epoch_checks {
        if subject_min < executor_min {
            return Err(ApproverError::EpochRegression {
                field,
                required_min: executor_min,
                found: subject_min,
            }
            .into());
        }
        if subject_min < policy_min {
            return Err(ApproverError::EpochRegression {
                field,
                required_min: policy_min,
                found: subject_min,
            }
            .into());
        }
    }

    let epoch_checks = [
        (
            "recovery_generation",
            p.min_recovery_generation,
            ctx.min_epochs.min_recovery_generation,
        ),
        (
            "trust_epoch",
            p.min_trust_epoch,
            ctx.min_epochs.min_trust_epoch,
        ),
        (
            "revocation_epoch",
            p.min_revocation_epoch,
            ctx.min_epochs.min_revocation_epoch,
        ),
        (
            "profile_epoch",
            p.min_profile_epoch,
            ctx.min_epochs.min_profile_epoch,
        ),
        (
            "key_set_epoch",
            p.min_key_set_epoch,
            ctx.min_epochs.min_key_set_epoch,
        ),
    ];
    for (field, policy_min, executor_min) in epoch_checks {
        if policy_min < executor_min {
            return Err(ApproverError::EpochRegression {
                field,
                required_min: executor_min,
                found: policy_min,
            }
            .into());
        }
    }
    if ctx.profile_epoch < p.min_profile_epoch {
        return Err(ApproverError::EpochRegression {
            field: "profile_epoch",
            required_min: p.min_profile_epoch,
            found: ctx.profile_epoch,
        }
        .into());
    }

    if expires_at_unix.saturating_sub(issued_at_unix) > p.max_validity_secs {
        return Err(ApproverError::Expired {
            issued_at: issued_at_unix,
            expires_at: expires_at_unix,
            now: ctx.now_unix,
        }
        .into());
    }
    if ctx.now_unix < issued_at_unix || ctx.now_unix >= expires_at_unix {
        return Err(ApproverError::Expired {
            issued_at: issued_at_unix,
            expires_at: expires_at_unix,
            now: ctx.now_unix,
        }
        .into());
    }
    if approvals.len() > MAX_QUORUM_APPROVERS {
        return Err(ApproverError::Kernel(KernelError::TooManyQuorumApprovers {
            max: MAX_QUORUM_APPROVERS,
            found: approvals.len(),
        })
        .into());
    }

    let mut verified_principals = Vec::new();
    let mut verified_unique = BTreeSet::new();
    let mut seen_activation_nonces = BTreeSet::new();
    let mut last_decision: Option<PolicyDecision> = None;

    for approval in approvals {
        let envelope = &approval.envelope;
        let activation = &approval.activation_assertion;
        let attestation = ApproverAttestation::from_canonical_bytes(&envelope.canonical_subject)?;
        if attestation.subject_type != expected_subject_type
            || attestation.subject_digest != expected_subject_digest
        {
            return Err(ApproverError::MixedSubject.into());
        }
        if attestation.signer_principal_id == *requester {
            return Err(ApproverError::RequesterSelfApproval.into());
        }

        let enrollment =
            snapshot.resolve_active(&attestation.key_id, &attestation.signer_principal_id)?;
        if enrollment.binding_digest() != attestation.enrollment_binding_digest {
            return Err(
                ApproverError::AttestationMalformed("enrollment_binding_digest mismatch").into(),
            );
        }
        if enrollment.suite() != p.suite {
            return Err(ApproverError::HardwareProfileUnavailable(
                "enrolled key suite does not match pinned approval policy suite",
            )
            .into());
        }

        let verified_activation_digest = verify_device_activation_assertion(
            activation,
            expected_subject_digest,
            SignatureDomain::ExecutionException,
            p.suite,
            enrollment,
            &p.activation_policy,
            ctx.verifier,
        )?;
        if verified_activation_digest != attestation.activation_assertion_digest {
            return Err(ApproverError::ActivationRequired(
                "attestation activation_assertion_digest does not match device activation assertion",
            )
            .into());
        }
        if !seen_activation_nonces.insert(activation.challenge_nonce) {
            return Err(ApproverError::ActivationRequired(
                "duplicate hardware activation challenge nonce within quorum submission",
            )
            .into());
        }
        if activation.issued_at_unix_secs < issued_at_unix
            || activation.issued_at_unix_secs >= expires_at_unix
        {
            return Err(ApproverError::ActivationRequired(
                "hardware activation timestamp falls outside exception validity window",
            )
            .into());
        }
        if attestation.signed_at_unix_secs < issued_at_unix
            || attestation.signed_at_unix_secs >= expires_at_unix
        {
            return Err(ApproverError::ActivationRequired(
                "attestation signing timestamp falls outside exception validity window",
            )
            .into());
        }
        if attestation.signed_at_unix_secs < activation.issued_at_unix_secs {
            return Err(ApproverError::ActivationRequired(
                "attestation signing timestamp regressed before hardware activation timestamp",
            )
            .into());
        }
        if attestation.signed_at_unix_secs - activation.issued_at_unix_secs
            > p.activation_policy.max_activation_age_secs
        {
            return Err(ApproverError::ActivationRequired(
                "hardware activation permit exceeded policy max_activation_age_secs before signing",
            )
            .into());
        }
        if attestation.signed_at_unix_secs > ctx.now_unix {
            return Err(ApproverError::ActivationRequired(
                "attestation signing timestamp is in the future relative to executor clock",
            )
            .into());
        }

        let trusted_keys = enrollment.trusted_component_keys();
        let decision = verify_cosignature_envelope_with_policy(
            envelope,
            p.profile,
            SignatureDomain::ExecutionException,
            p.suite,
            ctx.profile_epoch,
            ctx.profile_selection,
            ctx.profile_exception,
            ctx.expected_trust_root,
            Some(p.assurance_label),
            &trusted_keys,
            ctx.verifier,
        )
        .map_err(|err| match err {
            PolicyVerifyError::Policy(policy_err) => ApproverError::CryptoPolicy(policy_err),
            _ => ApproverError::SignatureVerify(munio_crypto::verify::VerifyError::Integrity),
        })?;

        last_decision = Some(decision);
        verified_principals.push(attestation.signer_principal_id.clone());
        verified_unique.insert(attestation.signer_principal_id);
    }

    let quorum_decision =
        evaluate_quorum(p.quorum.required(), &verified_principals).map_err(|err| match err {
            KernelError::QuorumNotMet { required, distinct } => {
                ApproverError::QuorumNotMet { required, distinct }
            }
            other => ApproverError::Kernel(other),
        })?;

    let (QuorumDecision::Met { distinct_approvers }, Some(policy_decision)) =
        (quorum_decision, last_decision)
    else {
        return Err(ApproverError::QuorumNotMet {
            required: p.quorum.required(),
            distinct: verified_unique.len(),
        }
        .into());
    };

    Ok(VerifiedExceptionProof {
        verified_humans: verified_unique.into_iter().collect(),
        distinct_approvers,
        policy_decision,
    })
}

/// Opaque witness proving that an [`AgentlessTransportException`] passed independent
/// distinct-human hardware-quorum verification in [`SignatureDomain::ExecutionException`].
///
/// Constructible exclusively via [`VerifiedAgentlessTransportException::verify`]:
///
/// ```compile_fail
/// use munio_execution::aggregates::VerifiedAgentlessTransportException;
///
/// fn cannot_forge(v: VerifiedAgentlessTransportException) {
///     let _ = VerifiedAgentlessTransportException { ..v };
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedAgentlessTransportException {
    record: AgentlessTransportException,
    verified_humans: Vec<PrincipalId>,
    distinct_approvers: usize,
    policy_decision: PolicyDecision,
}

impl VerifiedAgentlessTransportException {
    /// Independently verify distinct-human hardware-quorum approvals for `record` in
    /// [`SignatureDomain::ExecutionException`] under `AttestationSubjectType::AgentlessTransportException`.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Quorum`] on any policy, snapshot, trust-root, activation,
    /// signature, domain, subject-type, or quorum failure.
    pub fn verify(
        record: AgentlessTransportException,
        snapshot: &ApproverSetSnapshot,
        policy: &ApprovalPolicy,
        approvals: &[SignedApproval],
        ctx: &ExceptionQuorumContext<'_>,
    ) -> Result<Self, ExecutionError> {
        let proof = verify_exception_quorum(
            record.tenant_id(),
            record.requester(),
            AttestationSubjectType::AgentlessTransportException,
            record.subject_digest(),
            record.issued_at_unix(),
            record.expires_at_unix(),
            record.approval_policy_digest(),
            record.approver_set_digest(),
            record.min_epochs(),
            record.profile_selection_ref(),
            record.profile_exception_ref(),
            snapshot,
            policy,
            approvals,
            ctx,
        )?;
        Ok(Self {
            record,
            verified_humans: proof.verified_humans,
            distinct_approvers: proof.distinct_approvers,
            policy_decision: proof.policy_decision,
        })
    }

    /// Borrow the verified underlying [`AgentlessTransportException`].
    #[must_use]
    pub const fn record(&self) -> &AgentlessTransportException {
        &self.record
    }

    /// Canonical exception identifier.
    #[must_use]
    pub fn exception_id(&self) -> &str {
        self.record.exception_id()
    }

    /// Sorted unique verified human principals who approved this transport exception.
    #[must_use]
    pub fn verified_humans(&self) -> &[PrincipalId] {
        &self.verified_humans
    }

    /// Distinct verified human approver count.
    #[must_use]
    pub const fn distinct_approvers(&self) -> usize {
        self.distinct_approvers
    }

    /// Cryptographic policy decision recorded from the verified envelopes.
    #[must_use]
    pub const fn policy_decision(&self) -> PolicyDecision {
        self.policy_decision
    }

    /// Validate that this verified exception authorizes a concrete step at `now_unix` under
    /// `current_epoch_floors`.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Quorum`] (`ApproverError::EpochRegression`) if any bound
    /// governance epoch floor regressed below `current_epoch_floors`, or
    /// [`ExecutionError::CryptoProfileUnavailable`] on any tenant, transport, time,
    /// impact-ceiling, scope digest, or target membership mismatch.
    #[expect(
        clippy::too_many_arguments,
        reason = "Step validation binds tenant, transport, target, impact class, plan digest, authorized target set, epoch floors, and timestamp"
    )]
    pub fn validate_for_step(
        &self,
        tenant_id: &TenantId,
        transport: ConnectorTransport,
        target_id: &str,
        impact_class: ImpactClass,
        plan_digest: Option<Sha512Digest>,
        authorized_target_set: Option<&AuthorizedTargetSet>,
        current_epoch_floors: TrustedEpochFloors,
        now_unix: u64,
    ) -> Result<(), ExecutionError> {
        self.record.validate_for_step(
            tenant_id,
            transport,
            target_id,
            impact_class,
            plan_digest,
            authorized_target_set,
            current_epoch_floors,
            now_unix,
        )
    }
}

/// Opaque witness proving that a [`LegacyMechanismException`] passed independent distinct-human
/// hardware-quorum verification in [`SignatureDomain::ExecutionException`].
///
/// Constructible exclusively via [`VerifiedLegacyMechanismException::verify`]:
///
/// ```compile_fail
/// use munio_execution::aggregates::VerifiedLegacyMechanismException;
///
/// fn cannot_forge(v: VerifiedLegacyMechanismException) {
///     let _ = VerifiedLegacyMechanismException { ..v };
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedLegacyMechanismException {
    record: LegacyMechanismException,
    verified_humans: Vec<PrincipalId>,
    distinct_approvers: usize,
    policy_decision: PolicyDecision,
}

impl VerifiedLegacyMechanismException {
    /// Independently verify distinct-human hardware-quorum approvals for `record` in
    /// [`SignatureDomain::ExecutionException`] under `AttestationSubjectType::LegacyMechanismException`.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Quorum`] on any policy, snapshot, trust-root, activation,
    /// signature, domain, subject-type, or quorum failure.
    pub fn verify(
        record: LegacyMechanismException,
        snapshot: &ApproverSetSnapshot,
        policy: &ApprovalPolicy,
        approvals: &[SignedApproval],
        ctx: &ExceptionQuorumContext<'_>,
    ) -> Result<Self, ExecutionError> {
        let proof = verify_exception_quorum(
            record.tenant_id(),
            record.requester(),
            AttestationSubjectType::LegacyMechanismException,
            record.subject_digest(),
            record.issued_at_unix(),
            record.expires_at_unix(),
            record.approval_policy_digest(),
            record.approver_set_digest(),
            record.min_epochs(),
            record.profile_selection_ref(),
            record.profile_exception_ref(),
            snapshot,
            policy,
            approvals,
            ctx,
        )?;
        Ok(Self {
            record,
            verified_humans: proof.verified_humans,
            distinct_approvers: proof.distinct_approvers,
            policy_decision: proof.policy_decision,
        })
    }

    /// Borrow the verified underlying [`LegacyMechanismException`].
    #[must_use]
    pub const fn record(&self) -> &LegacyMechanismException {
        &self.record
    }

    /// Canonical exception identifier.
    #[must_use]
    pub fn exception_id(&self) -> &str {
        self.record.exception_id()
    }

    /// Sorted unique verified human principals who approved this legacy-mechanism exception.
    #[must_use]
    pub fn verified_humans(&self) -> &[PrincipalId] {
        &self.verified_humans
    }

    /// Distinct verified human approver count.
    #[must_use]
    pub const fn distinct_approvers(&self) -> usize {
        self.distinct_approvers
    }

    /// Cryptographic policy decision recorded from the verified envelopes.
    #[must_use]
    pub const fn policy_decision(&self) -> PolicyDecision {
        self.policy_decision
    }

    /// Validate that this verified legacy-mechanism exception is active for
    /// `(tenant_id, transport, target_id, host_endpoint, impact_class, current_epoch_floors, now_unix)`.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Quorum`] (`ApproverError::EpochRegression`) if any bound
    /// governance epoch floor regressed below `current_epoch_floors`, or
    /// [`ExecutionError::CryptoProfileUnavailable`] if tenant, transport, target, endpoint,
    /// impact-class ceiling, or active window does not match.
    #[expect(
        clippy::too_many_arguments,
        reason = "Legacy exception validation binds tenant, transport, target, endpoint, impact class, epoch floors, and timestamp"
    )]
    pub fn validate_active(
        &self,
        tenant_id: &TenantId,
        transport: ConnectorTransport,
        target_id: &str,
        host_endpoint: &str,
        impact_class: ImpactClass,
        current_epoch_floors: TrustedEpochFloors,
        now_unix: u64,
    ) -> Result<(), ExecutionError> {
        self.record.validate_active(
            tenant_id,
            transport,
            target_id,
            host_endpoint,
            impact_class,
            current_epoch_floors,
            now_unix,
        )
    }
}

/// Tenant-scoped execution lease wrapping [`munio_kernel::lease`] state and bounds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionLease {
    lease_id: String,
    tenant_id: TenantId,
    operation_id: String,
    step_id: String,
    executor_id: String,
    epoch_state: LeaseEpochState,
    max_offline_secs: u64,
    strict_stop: bool,
    revision: u64,
}

impl ExecutionLease {
    /// Construct a validated [`ExecutionLease`].
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Validation`] or [`ExecutionError::Lease`] if identifiers are
    /// malformed or the lease window violates [`munio_kernel::lease`] bounds.
    #[expect(
        clippy::too_many_arguments,
        reason = "Explicit lease parameters enforce full identity, epoch, and horizon invariants"
    )]
    pub fn new(
        lease_id: String,
        tenant_id: TenantId,
        operation_id: String,
        step_id: String,
        executor_id: String,
        epoch_state: LeaseEpochState,
        max_offline_secs: u64,
        strict_stop: bool,
    ) -> Result<Self, ExecutionError> {
        validate_non_nil_tenant(&tenant_id)?;
        if !is_canonical_identifier(&lease_id) {
            return Err(ExecutionError::Validation(
                "lease_id must be a canonical identifier",
            ));
        }
        if !is_canonical_identifier(&operation_id) {
            return Err(ExecutionError::Validation(
                "operation_id must be a canonical identifier",
            ));
        }
        if !is_canonical_identifier(&step_id) {
            return Err(ExecutionError::Validation(
                "step_id must be a canonical identifier",
            ));
        }
        if !is_canonical_identifier(&executor_id) {
            return Err(ExecutionError::Validation(
                "executor_id must be a canonical identifier",
            ));
        }
        let w = epoch_state.window;
        if w.expires_at_unix <= w.issued_at_unix
            || w.max_duration_secs == 0
            || w.max_duration_secs > MAX_EXECUTION_LEASE_DURATION_SECS
            || w.expires_at_unix - w.issued_at_unix > w.max_duration_secs
            || w.expires_at_unix - w.issued_at_unix > MAX_EXECUTION_LEASE_DURATION_SECS
        {
            return Err(ExecutionError::Lease(
                munio_kernel::lease::LeaseError::InvalidLeaseWindow,
            ));
        }
        Ok(Self {
            lease_id,
            tenant_id,
            operation_id,
            step_id,
            executor_id,
            epoch_state,
            max_offline_secs,
            strict_stop,
            revision: 1,
        })
    }

    /// Canonical lease identifier.
    #[must_use]
    pub fn lease_id(&self) -> &str {
        &self.lease_id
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

    /// Bound executor identifier (agent or connector worker).
    #[must_use]
    pub fn executor_id(&self) -> &str {
        &self.executor_id
    }

    /// Authoritative epoch and window state.
    #[must_use]
    pub const fn epoch_state(&self) -> LeaseEpochState {
        self.epoch_state
    }

    /// Current validity window.
    #[must_use]
    pub const fn window(&self) -> LeaseWindow {
        self.epoch_state.window
    }

    /// Maximum offline budget in seconds.
    #[must_use]
    pub const fn max_offline_secs(&self) -> u64 {
        self.max_offline_secs
    }

    /// Whether strict-stop forbids execution while disconnected.
    #[must_use]
    pub const fn is_strict_stop(&self) -> bool {
        self.strict_stop
    }

    /// Monotonic optimistic-concurrency revision bumped on every monotonic renewal.
    #[must_use]
    pub const fn revision(&self) -> u64 {
        self.revision
    }

    /// Validate lease activity, clock uncertainty, offline budget, strict-stop, and external
    /// horizon via [`munio_kernel::lease::validate_horizon_with_max_duration`] using
    /// [`MAX_EXECUTION_LEASE_DURATION_SECS`] as the default trusted duration ceiling.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Lease`] if any horizon, duration, or offline constraint fails.
    pub fn validate_at(
        &self,
        now_unix: u64,
        clock_uncertainty_secs: u64,
        offline: bool,
        offline_elapsed_secs: u64,
        external_horizon_unix: Option<u64>,
    ) -> Result<(), ExecutionError> {
        self.validate_at_with_max_duration(
            now_unix,
            clock_uncertainty_secs,
            offline,
            offline_elapsed_secs,
            external_horizon_unix,
            MAX_EXECUTION_LEASE_DURATION_SECS,
        )
    }

    /// Validate lease activity, clock uncertainty, offline budget, strict-stop, external horizon,
    /// and a verifier-supplied trusted `max_lease_duration_secs` ceiling via
    /// [`munio_kernel::lease::validate_horizon_with_max_duration`].
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Lease`] if any horizon, duration, or offline constraint fails.
    pub fn validate_at_with_max_duration(
        &self,
        now_unix: u64,
        clock_uncertainty_secs: u64,
        offline: bool,
        offline_elapsed_secs: u64,
        external_horizon_unix: Option<u64>,
        max_lease_duration_secs: u64,
    ) -> Result<(), ExecutionError> {
        let ctx = LeaseHorizonContext {
            now_unix,
            clock_uncertainty_secs,
            offline,
            offline_elapsed_secs,
            max_offline_secs: self.max_offline_secs,
            strict_stop: self.strict_stop,
            external_horizon_unix,
        };
        validate_horizon_with_max_duration(self.epoch_state.window, ctx, max_lease_duration_secs)?;
        Ok(())
    }

    /// Renew this lease monotonically at `now_unix` with zero clock uncertainty via
    /// [`munio_kernel::lease::renew_with_max_duration`], enforcing
    /// [`MAX_EXECUTION_LEASE_DURATION_SECS`].
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Lease`] on epoch or window regression, excessive duration, or
    /// inactive candidate.
    pub fn renew_monotonic(
        &mut self,
        candidate: LeaseEpochState,
        now_unix: u64,
    ) -> Result<LeaseEpochState, ExecutionError> {
        self.renew_monotonic_with_uncertainty(candidate, now_unix, 0)
    }

    /// Renew this lease monotonically at `now_unix` under conservative `clock_uncertainty_secs`
    /// via [`munio_kernel::lease::renew_with_max_duration`], enforcing
    /// [`MAX_EXECUTION_LEASE_DURATION_SECS`].
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Lease`] on epoch or window regression, excessive duration,
    /// clock-uncertainty overflow, or inactive candidate.
    pub fn renew_monotonic_with_uncertainty(
        &mut self,
        candidate: LeaseEpochState,
        now_unix: u64,
        clock_uncertainty_secs: u64,
    ) -> Result<LeaseEpochState, ExecutionError> {
        if candidate.window.max_duration_secs == 0
            || candidate.window.max_duration_secs > MAX_EXECUTION_LEASE_DURATION_SECS
        {
            return Err(ExecutionError::Lease(LeaseError::InvalidLeaseWindow));
        }
        let next_rev = self
            .revision
            .checked_add(1)
            .ok_or(ExecutionError::Conflict(
                "execution lease revision overflow",
            ))?;
        let next = renew_with_max_duration(
            self.epoch_state,
            candidate,
            now_unix,
            clock_uncertainty_secs,
            MAX_EXECUTION_LEASE_DURATION_SECS,
        )?;
        self.epoch_state = next;
        self.revision = next_rev;
        Ok(next)
    }
}

/// IO-free tenant-scoped repository port for [`AgentRegistration`].
pub trait AgentRegistrationStore {
    /// Look up an agent registration within `tenant_id`.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::NotFound`] or a storage error.
    fn get(
        &self,
        tenant_id: &TenantId,
        agent_id: &str,
    ) -> Result<Option<AgentRegistration>, ExecutionError>;

    /// Persist an agent registration within its owning tenant using compare-and-swap on
    /// `(tenant_id, agent_id, expected_revision)`.
    ///
    /// Implementations MUST enforce:
    /// - `expected_revision == None` inserts only when no registration exists and
    ///   `registration.revision() == 1`;
    /// - `expected_revision == Some(rev)` updates only when the stored revision equals `rev` and
    ///   `registration.revision() == rev + 1` (checked, rejecting jumps or overflow);
    /// - immutable `device_id`, `protocol_version`, `capabilities`, and monotonic
    ///   `last_observed_counter`;
    /// - non-clearing `last_accepted_hello` (once recorded, it cannot be cleared outside
    ///   [`Self::put_re_enrolled`]);
    /// - sticky quarantine and immutable `(identity_epoch, enrolled_identity_digest)`: clearing
    ///   quarantine, upgrading `protocol_version`, modifying `capabilities`, or rotating identity
    ///   is forbidden through `put` and MUST go through [`Self::put_re_enrolled`] with a
    ///   [`VerifiedAgentReEnrollmentApproval`].
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Conflict`] on revision mismatch, quarantine downgrade, identity
    /// rotation or capability/protocol mutation without approval, silent `last_accepted_hello`
    /// clearing, counter regression, or storage conflict.
    fn put(
        &mut self,
        registration: AgentRegistration,
        expected_revision: Option<u64>,
    ) -> Result<(), ExecutionError>;

    /// Persist a re-enrolled agent registration (optionally clearing sticky quarantine) using
    /// compare-and-swap on `(tenant_id, agent_id, expected_revision)` authorized by a verified
    /// [`VerifiedAgentReEnrollmentApproval`] active at `now_unix`.
    ///
    /// Implementations MUST enforce:
    /// - an existing registration at `expected_revision` with
    ///   `registration.revision() == expected_revision + 1` (checked);
    /// - immutable `device_id`;
    /// - `approval` active at `now_unix` and matching `(tenant_id, agent_id, device_id,
    ///   identity_epoch, enrolled_identity_digest)`;
    /// - strictly higher `identity_epoch`, fresh `enrolled_identity_digest`, non-downgrading
    ///   `protocol_version >= max(existing.protocol_version(), approval.min_protocol_version())`,
    ///   unquarantined state, and reset counter (`0`).
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::AuthDenied`] if `approval` is inactive, mismatched, or violated
    /// by a protocol downgrade, or [`ExecutionError::Conflict`] on CAS revision, identity, or
    /// epoch violation.
    fn put_re_enrolled(
        &mut self,
        registration: AgentRegistration,
        expected_revision: u64,
        approval: &VerifiedAgentReEnrollmentApproval,
        now_unix: u64,
    ) -> Result<(), ExecutionError>;
}

/// Reference in-memory [`AgentRegistrationStore`] enforcing tenant-scoped CAS revision checks,
/// sticky quarantine, witness-gated re-enrollment, non-downgrading protocol versions, and
/// monotonic counters.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct InMemoryAgentRegistrationStore {
    records: BTreeMap<(TenantId, String), AgentRegistration>,
}

impl InMemoryAgentRegistrationStore {
    /// Create an empty [`InMemoryAgentRegistrationStore`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            records: BTreeMap::new(),
        }
    }
}

impl AgentRegistrationStore for InMemoryAgentRegistrationStore {
    fn get(
        &self,
        tenant_id: &TenantId,
        agent_id: &str,
    ) -> Result<Option<AgentRegistration>, ExecutionError> {
        Ok(self
            .records
            .get(&(tenant_id.clone(), agent_id.to_owned()))
            .cloned())
    }

    fn put(
        &mut self,
        registration: AgentRegistration,
        expected_revision: Option<u64>,
    ) -> Result<(), ExecutionError> {
        let key = (
            registration.tenant_id().clone(),
            registration.agent_id().to_owned(),
        );
        match (self.records.get(&key), expected_revision) {
            (None, None) => {
                if registration.revision() != 1 {
                    return Err(ExecutionError::Conflict(
                        "initial agent registration must have revision 1",
                    ));
                }
                self.records.insert(key, registration);
                Ok(())
            }
            (Some(existing), Some(expected)) => {
                if existing.revision() != expected
                    || expected.checked_add(1) != Some(registration.revision())
                {
                    return Err(ExecutionError::Conflict(
                        "agent registration CAS revision mismatch",
                    ));
                }
                if existing.device_id() != registration.device_id() {
                    return Err(ExecutionError::Conflict(
                        "agent registration device_id cannot change across updates",
                    ));
                }
                if registration.protocol_version() != existing.protocol_version() {
                    return Err(ExecutionError::Conflict(
                        "agent registration protocol_version changes require put_re_enrolled with a verified approval witness",
                    ));
                }
                if registration.capabilities() != existing.capabilities() {
                    return Err(ExecutionError::Conflict(
                        "agent registration capabilities changes require put_re_enrolled with a verified approval witness",
                    ));
                }
                if existing.last_accepted_hello.is_some()
                    && registration.last_accepted_hello.is_none()
                {
                    return Err(ExecutionError::Conflict(
                        "agent registration last_accepted_hello cannot be cleared outside put_re_enrolled",
                    ));
                }
                if existing.is_quarantined() && !registration.is_quarantined() {
                    return Err(ExecutionError::Conflict(
                        "quarantined agent registration cannot be cleared without verified re-enrollment approval",
                    ));
                }
                if existing.is_quarantined()
                    && registration.quarantine_reason() != existing.quarantine_reason()
                {
                    return Err(ExecutionError::Conflict(
                        "quarantined agent registration reason cannot be overwritten",
                    ));
                }
                if registration.identity_epoch() != existing.identity_epoch()
                    || registration.enrolled_identity_digest()
                        != existing.enrolled_identity_digest()
                {
                    return Err(ExecutionError::Conflict(
                        "agent registration identity rotation requires put_re_enrolled with a verified approval witness",
                    ));
                }
                if registration.last_observed_counter() < existing.last_observed_counter() {
                    return Err(ExecutionError::Conflict(
                        "agent registration counter regressed",
                    ));
                }
                self.records.insert(key, registration);
                Ok(())
            }
            _ => Err(ExecutionError::Conflict(
                "agent registration CAS precondition failed",
            )),
        }
    }

    fn put_re_enrolled(
        &mut self,
        registration: AgentRegistration,
        expected_revision: u64,
        approval: &VerifiedAgentReEnrollmentApproval,
        now_unix: u64,
    ) -> Result<(), ExecutionError> {
        let key = (
            registration.tenant_id().clone(),
            registration.agent_id().to_owned(),
        );
        let Some(existing) = self.records.get(&key) else {
            return Err(ExecutionError::Conflict(
                "cannot re-enroll nonexistent agent registration",
            ));
        };
        if existing.revision() != expected_revision
            || expected_revision.checked_add(1) != Some(registration.revision())
        {
            return Err(ExecutionError::Conflict(
                "agent registration CAS revision mismatch",
            ));
        }
        if existing.device_id() != registration.device_id() {
            return Err(ExecutionError::Conflict(
                "agent registration device_id cannot change across re-enrollment",
            ));
        }
        if now_unix < approval.issued_at_unix() || now_unix >= approval.expires_at_unix() {
            return Err(ExecutionError::AuthDenied(
                "agent re-enrollment approval is not active at current time",
            ));
        }
        if approval.tenant_id() != registration.tenant_id()
            || approval.agent_id() != registration.agent_id()
            || approval.device_id() != registration.device_id()
            || approval.new_identity_epoch() != registration.identity_epoch()
            || approval.new_enrolled_identity_digest() != registration.enrolled_identity_digest()
        {
            return Err(ExecutionError::AuthDenied(
                "agent re-enrollment approval does not match registration update",
            ));
        }
        if approval.previous_identity_epoch() != existing.identity_epoch()
            || approval.previous_enrolled_identity_digest() != existing.enrolled_identity_digest()
            || approval.expected_revision() != existing.revision()
            || approval.expected_quarantined() != existing.is_quarantined()
        {
            return Err(ExecutionError::AuthDenied(
                "agent re-enrollment approval does not match superseded registration state",
            ));
        }
        if registration.identity_epoch() <= existing.identity_epoch() {
            return Err(ExecutionError::Conflict(
                "re-enrollment requires a strictly higher identity_epoch",
            ));
        }
        if registration.enrolled_identity_digest() == existing.enrolled_identity_digest() {
            return Err(ExecutionError::Conflict(
                "re-enrollment requires a fresh enrolled identity digest",
            ));
        }
        if registration.protocol_version() < existing.protocol_version() {
            return Err(ExecutionError::AuthDenied(
                "agent re-enrollment protocol_version downgrade is forbidden",
            ));
        }
        if registration.protocol_version() != approval.protocol_version() {
            return Err(ExecutionError::AuthDenied(
                "agent re-enrollment protocol_version does not match signed approval",
            ));
        }
        let caps_digest = compute_capabilities_digest(registration.capabilities())?;
        if caps_digest != approval.capabilities_digest() {
            return Err(ExecutionError::AuthDenied(
                "agent re-enrollment capabilities do not match signed approval",
            ));
        }
        if registration.is_quarantined() || registration.last_observed_counter() != 0 {
            return Err(ExecutionError::Conflict(
                "re-enrolled agent registration must clear quarantine and reset observed counter",
            ));
        }
        self.records.insert(key, registration);
        Ok(())
    }
}

/// IO-free tenant-scoped repository port for [`ConnectorProfile`].
pub trait ConnectorProfileStore {
    /// Look up a connector profile within `tenant_id`.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::NotFound`] or a storage error.
    fn get(
        &self,
        tenant_id: &TenantId,
        profile_id: &str,
    ) -> Result<Option<ConnectorProfile>, ExecutionError>;

    /// Persist a connector profile within its owning tenant using compare-and-swap on
    /// `(tenant_id, profile_id, expected_revision)`.
    ///
    /// Implementations MUST enforce:
    /// - `expected_revision == None` inserts only when no profile exists and
    ///   `profile.revision() == 1`;
    /// - `expected_revision == Some(rev)` updates only when the stored revision equals `rev` and
    ///   `profile.revision() == rev + 1` (checked);
    /// - immutable `target_id` and `transport` across updates for an existing `profile_id`.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Conflict`] on stale revision, immutable field change, or storage
    /// conflict.
    fn put(
        &mut self,
        profile: ConnectorProfile,
        expected_revision: Option<u64>,
    ) -> Result<(), ExecutionError>;
}

/// Reference in-memory [`ConnectorProfileStore`] enforcing tenant-scoped CAS revision checks and
/// immutable `(target_id, transport)` bindings across updates.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct InMemoryConnectorProfileStore {
    records: BTreeMap<(TenantId, String), ConnectorProfile>,
}

impl InMemoryConnectorProfileStore {
    /// Create an empty [`InMemoryConnectorProfileStore`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            records: BTreeMap::new(),
        }
    }
}

impl ConnectorProfileStore for InMemoryConnectorProfileStore {
    fn get(
        &self,
        tenant_id: &TenantId,
        profile_id: &str,
    ) -> Result<Option<ConnectorProfile>, ExecutionError> {
        Ok(self
            .records
            .get(&(tenant_id.clone(), profile_id.to_owned()))
            .cloned())
    }

    fn put(
        &mut self,
        profile: ConnectorProfile,
        expected_revision: Option<u64>,
    ) -> Result<(), ExecutionError> {
        let key = (profile.tenant_id().clone(), profile.profile_id().to_owned());
        match (self.records.get(&key), expected_revision) {
            (None, None) => {
                if profile.revision() != 1 {
                    return Err(ExecutionError::Conflict(
                        "initial connector profile must have revision 1",
                    ));
                }
                self.records.insert(key, profile);
                Ok(())
            }
            (Some(existing), Some(expected)) => {
                if existing.revision() != expected
                    || expected.checked_add(1) != Some(profile.revision())
                {
                    return Err(ExecutionError::Conflict(
                        "connector profile CAS revision mismatch",
                    ));
                }
                if existing.target_id() != profile.target_id()
                    || existing.transport() != profile.transport()
                {
                    return Err(ExecutionError::Conflict(
                        "connector profile target_id and transport are immutable across updates",
                    ));
                }
                self.records.insert(key, profile);
                Ok(())
            }
            _ => Err(ExecutionError::Conflict(
                "connector profile CAS precondition failed",
            )),
        }
    }
}

/// IO-free tenant-scoped repository port for [`ExecutionLease`].
pub trait ExecutionLeaseStore {
    /// Look up an execution lease within `tenant_id`.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::NotFound`] or a storage error.
    fn get(
        &self,
        tenant_id: &TenantId,
        lease_id: &str,
    ) -> Result<Option<ExecutionLease>, ExecutionError>;

    /// Persist or renew an execution lease within its owning tenant using compare-and-swap on
    /// `(tenant_id, lease_id, expected_revision)`, trusted wall-clock/uncertainty bounds, and
    /// kernel-verified monotonic renewal continuity.
    ///
    /// Callers MUST supply authoritative `(now_unix, clock_uncertainty_secs, max_lease_duration_secs)`
    /// (never caller-forged self-reported limits); implementations clamp `max_lease_duration_secs`
    /// to [`MAX_EXECUTION_LEASE_DURATION_SECS`] and MUST enforce:
    /// - `max_lease_duration_secs > 0`;
    /// - `expected_revision == None` inserts only when no lease exists, `lease.revision() == 1`,
    ///   and the initial window duration is non-zero and does not exceed the clamped duration
    ///   ceiling or the lease's own `max_duration_secs`;
    /// - `expected_revision == Some(rev)` updates only when the stored revision equals `rev`,
    ///   `lease.revision() == rev + 1` (checked), immutable `(operation_id, step_id, executor_id)`
    ///   match, `strict_stop` does not relax (`true -> false`), `max_offline_secs` does not
    ///   increase, and [`munio_kernel::lease::renew_with_max_duration`] accepts
    ///   `(stored.epoch_state(), lease.epoch_state(), now_unix, clock_uncertainty_secs, ceiling)`
    ///   (rejecting same-epoch validity gaps while preserving contiguous same-epoch renewals and
    ///   strictly higher `campaign_epoch` revivals).
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Validation`] if `max_lease_duration_secs == 0`,
    /// [`ExecutionError::Conflict`] on stale revision, identity mismatch, or policy relaxation,
    /// or [`ExecutionError::Lease`] on epoch/window regression, duration violation, clock
    /// uncertainty overflow, or same-epoch validity gap.
    fn put(
        &mut self,
        lease: ExecutionLease,
        expected_revision: Option<u64>,
        now_unix: u64,
        clock_uncertainty_secs: u64,
        max_lease_duration_secs: u64,
    ) -> Result<(), ExecutionError>;
}

/// Reference in-memory [`ExecutionLeaseStore`] enforcing tenant-scoped CAS revision checks,
/// immutable lease identity, and kernel-verified monotonic epoch/window renewal continuity.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct InMemoryExecutionLeaseStore {
    records: BTreeMap<(TenantId, String), ExecutionLease>,
}

impl InMemoryExecutionLeaseStore {
    /// Create an empty [`InMemoryExecutionLeaseStore`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            records: BTreeMap::new(),
        }
    }
}

impl ExecutionLeaseStore for InMemoryExecutionLeaseStore {
    fn get(
        &self,
        tenant_id: &TenantId,
        lease_id: &str,
    ) -> Result<Option<ExecutionLease>, ExecutionError> {
        Ok(self
            .records
            .get(&(tenant_id.clone(), lease_id.to_owned()))
            .cloned())
    }

    fn put(
        &mut self,
        lease: ExecutionLease,
        expected_revision: Option<u64>,
        now_unix: u64,
        clock_uncertainty_secs: u64,
        max_lease_duration_secs: u64,
    ) -> Result<(), ExecutionError> {
        if max_lease_duration_secs == 0 {
            return Err(ExecutionError::Validation(
                "execution lease store max_lease_duration_secs must be positive",
            ));
        }
        let trusted_ceiling = max_lease_duration_secs.min(MAX_EXECUTION_LEASE_DURATION_SECS);
        let key = (lease.tenant_id().clone(), lease.lease_id().to_owned());
        match (self.records.get(&key), expected_revision) {
            (None, None) => {
                if lease.revision() != 1 {
                    return Err(ExecutionError::Conflict(
                        "initial execution lease must have revision 1",
                    ));
                }
                let Some(duration) = lease
                    .window()
                    .expires_at_unix
                    .checked_sub(lease.window().issued_at_unix)
                else {
                    return Err(ExecutionError::Lease(LeaseError::InvalidLeaseWindow));
                };
                if duration == 0
                    || duration > trusted_ceiling
                    || duration > lease.window().max_duration_secs
                {
                    return Err(ExecutionError::Lease(LeaseError::InvalidLeaseWindow));
                }
                self.records.insert(key, lease);
                Ok(())
            }
            (Some(existing), Some(expected)) => {
                if existing.revision() != expected
                    || expected.checked_add(1) != Some(lease.revision())
                {
                    return Err(ExecutionError::Conflict(
                        "execution lease CAS revision mismatch",
                    ));
                }
                if existing.operation_id() != lease.operation_id()
                    || existing.step_id() != lease.step_id()
                    || existing.executor_id() != lease.executor_id()
                {
                    return Err(ExecutionError::Conflict(
                        "execution lease identity fields are immutable across renewals",
                    ));
                }
                if existing.is_strict_stop() && !lease.is_strict_stop() {
                    return Err(ExecutionError::Conflict(
                        "execution lease strict_stop cannot relax across updates",
                    ));
                }
                if lease.max_offline_secs() > existing.max_offline_secs() {
                    return Err(ExecutionError::Conflict(
                        "execution lease max_offline_secs cannot increase across updates",
                    ));
                }
                let _ = renew_with_max_duration(
                    existing.epoch_state(),
                    lease.epoch_state(),
                    now_unix,
                    clock_uncertainty_secs,
                    trusted_ceiling,
                )?;
                self.records.insert(key, lease);
                Ok(())
            }
            _ => Err(ExecutionError::Conflict(
                "execution lease CAS precondition failed",
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn store_cas_rejects_private_field_escalation_and_hello_clearing() -> Result<(), ExecutionError>
    {
        let tenant = TenantId::parse("11111111-1111-4111-8111-111111111111")
            .map_err(|_| ExecutionError::Validation("invalid test tenant"))?;
        let digest = try_sha512(b"unit-agent-identity")
            .map_err(|_| ExecutionError::Validation("digest failed"))?;
        let mut caps = BTreeSet::new();
        caps.insert(String::from("exec.obs"));

        let mut reg_store = InMemoryAgentRegistrationStore::new();
        let mut reg = AgentRegistration::new(
            tenant.clone(),
            String::from("agent-u1"),
            String::from("dev-u1"),
            MIN_AGENT_PROTOCOL_VERSION,
            caps,
            digest,
            1,
            0,
        )?;
        reg.last_accepted_hello = Some(AcceptedAgentHello {
            challenge_nonce: [0x22; 32],
            presented_epoch: 1,
            presented_counter: 1,
            presented_protocol: MIN_AGENT_PROTOCOL_VERSION,
        });
        reg_store.put(reg.clone(), None)?;

        // Capability widening via put() -> Conflict.
        let mut reg_caps = reg.clone();
        reg_caps.revision = 2;
        reg_caps.capabilities.insert(String::from("exec.root"));
        assert!(matches!(
            reg_store.put(reg_caps, Some(1)),
            Err(ExecutionError::Conflict(
                "agent registration capabilities changes require put_re_enrolled with a verified approval witness"
            ))
        ));

        // Protocol upgrade via put() -> Conflict.
        let mut reg_proto = reg.clone();
        reg_proto.revision = 2;
        reg_proto.protocol_version = MIN_AGENT_PROTOCOL_VERSION + 1;
        assert!(matches!(
            reg_store.put(reg_proto, Some(1)),
            Err(ExecutionError::Conflict(
                "agent registration protocol_version changes require put_re_enrolled with a verified approval witness"
            ))
        ));

        // Silent clearing of last_accepted_hello via put() -> Conflict.
        let mut reg_clear = reg.clone();
        reg_clear.revision = 2;
        reg_clear.last_accepted_hello = None;
        assert!(matches!(
            reg_store.put(reg_clear, Some(1)),
            Err(ExecutionError::Conflict(
                "agent registration last_accepted_hello cannot be cleared outside put_re_enrolled"
            ))
        ));

        // Skipped revision (1 -> 3) -> Conflict.
        let mut reg_jump = reg;
        reg_jump.revision = 3;
        assert!(matches!(
            reg_store.put(reg_jump, Some(1)),
            Err(ExecutionError::Conflict(
                "agent registration CAS revision mismatch"
            ))
        ));

        // ExecutionLeaseStore::put rejects strict_stop relaxation and max_offline_secs widening.
        let mut lease_store = InMemoryExecutionLeaseStore::new();
        let lease = ExecutionLease::new(
            String::from("lease-u1"),
            tenant.clone(),
            String::from("op-u1"),
            String::from("s-u1"),
            String::from("exec-u1"),
            LeaseEpochState {
                campaign_epoch: 1,
                recovery_generation: 1,
                window: LeaseWindow {
                    issued_at_unix: 100,
                    expires_at_unix: 400,
                    max_duration_secs: 600,
                },
            },
            60,
            true,
        )?;
        lease_store.put(
            lease.clone(),
            None,
            200,
            0,
            MAX_EXECUTION_LEASE_DURATION_SECS,
        )?;

        let mut lease_relax = lease.clone();
        lease_relax.revision = 2;
        lease_relax.strict_stop = false;
        assert!(matches!(
            lease_store.put(
                lease_relax,
                Some(1),
                200,
                0,
                MAX_EXECUTION_LEASE_DURATION_SECS
            ),
            Err(ExecutionError::Conflict(
                "execution lease strict_stop cannot relax across updates"
            ))
        ));

        let mut lease_widen = lease;
        lease_widen.revision = 2;
        lease_widen.max_offline_secs = 120;
        assert!(matches!(
            lease_store.put(
                lease_widen,
                Some(1),
                200,
                0,
                MAX_EXECUTION_LEASE_DURATION_SECS
            ),
            Err(ExecutionError::Conflict(
                "execution lease max_offline_secs cannot increase across updates"
            ))
        ));

        // Initial lease duration boundary checks:
        // - duration == trusted_ceiling (<= max_duration_secs) succeeds
        // - duration == max_duration_secs (< trusted_ceiling) succeeds
        // - duration > max_duration_secs (<= trusted_ceiling) fails closed
        let mut bound_store = InMemoryExecutionLeaseStore::new();
        let exact_ceiling = ExecutionLease::new(
            String::from("lease-exact-ceiling"),
            tenant.clone(),
            String::from("op-u1"),
            String::from("s-u1"),
            String::from("exec-u1"),
            LeaseEpochState {
                campaign_epoch: 1,
                recovery_generation: 1,
                window: LeaseWindow {
                    issued_at_unix: 100,
                    expires_at_unix: 400,
                    max_duration_secs: 600,
                },
            },
            60,
            true,
        )?;
        bound_store.put(exact_ceiling, None, 200, 0, 300)?;

        let exact_window_max = ExecutionLease::new(
            String::from("lease-exact-window-max"),
            tenant.clone(),
            String::from("op-u1"),
            String::from("s-u1"),
            String::from("exec-u1"),
            LeaseEpochState {
                campaign_epoch: 1,
                recovery_generation: 1,
                window: LeaseWindow {
                    issued_at_unix: 100,
                    expires_at_unix: 350,
                    max_duration_secs: 250,
                },
            },
            60,
            true,
        )?;
        bound_store.put(exact_window_max, None, 200, 0, 600)?;

        let mut over_window_max = ExecutionLease::new(
            String::from("lease-over-window-max"),
            tenant,
            String::from("op-u1"),
            String::from("s-u1"),
            String::from("exec-u1"),
            LeaseEpochState {
                campaign_epoch: 1,
                recovery_generation: 1,
                window: LeaseWindow {
                    issued_at_unix: 100,
                    expires_at_unix: 350,
                    max_duration_secs: 250,
                },
            },
            60,
            true,
        )?;
        over_window_max.epoch_state.window.expires_at_unix = 351;
        assert_eq!(
            bound_store.put(over_window_max, None, 200, 0, 600),
            Err(ExecutionError::Lease(LeaseError::InvalidLeaseWindow))
        );

        // Quarantined registration update via put() succeeds when quarantine_reason is preserved
        // and fails closed if quarantine_reason is overwritten.
        let tenant_q = TenantId::parse("22222222-2222-4222-8222-222222222222")
            .map_err(|_| ExecutionError::Validation("invalid test tenant"))?;
        let old_d = try_sha512(b"unit-agent-old-id")
            .map_err(|_| ExecutionError::Validation("digest failed"))?;
        let new_d = try_sha512(b"unit-agent-new-id")
            .map_err(|_| ExecutionError::Validation("digest failed"))?;
        let mut caps_q = BTreeSet::new();
        caps_q.insert(String::from("exec.obs"));
        let caps_d = compute_capabilities_digest(&caps_q)?;

        let mut q_store = InMemoryAgentRegistrationStore::new();
        let mut reg_q = AgentRegistration::new(
            tenant_q.clone(),
            String::from("agent-q1"),
            String::from("dev-q1"),
            MIN_AGENT_PROTOCOL_VERSION,
            caps_q.clone(),
            old_d,
            1,
            0,
        )?;
        reg_q.quarantined = true;
        reg_q.quarantine_reason = Some(String::from("compromised-key"));
        q_store.put(reg_q.clone(), None)?;

        let mut reg_q_same_reason = reg_q.clone();
        reg_q_same_reason.revision = 2;
        reg_q_same_reason.last_observed_counter = 5;
        q_store.put(reg_q_same_reason.clone(), Some(1))?;

        let mut reg_q_diff_reason = reg_q_same_reason.clone();
        reg_q_diff_reason.revision = 3;
        reg_q_diff_reason.quarantine_reason = Some(String::from("other-reason"));
        assert!(matches!(
            q_store.put(reg_q_diff_reason, Some(2)),
            Err(ExecutionError::Conflict(
                "quarantined agent registration reason cannot be overwritten"
            ))
        ));

        // Single-field superseded-state mismatches in put_re_enrolled + expected_quarantined() == false.
        let base_approval = VerifiedAgentReEnrollmentApproval {
            tenant_id: tenant_q.clone(),
            agent_id: String::from("agent-q1"),
            device_id: String::from("dev-q1"),
            previous_identity_epoch: 1,
            previous_enrolled_identity_digest: old_d,
            expected_revision: 2,
            expected_quarantined: true,
            new_identity_epoch: 2,
            new_enrolled_identity_digest: new_d,
            protocol_version: MIN_AGENT_PROTOCOL_VERSION,
            capabilities_digest: caps_d,
            issued_at_unix: 100,
            expires_at_unix: 500,
            policy_decision: munio_crypto::registry::PolicyDecision {
                profile: munio_crypto::registry::CryptoProfile::HybridDefenseInDepth,
                suite: munio_crypto::registry::SuiteId::Mns3Ed25519MlDsa65Slh192s,
                assurance_label: munio_crypto::registry::AssuranceLabel::FullDiversity,
                crypto_reduced_family_diversity: false,
            },
        };
        let mut rotated = AgentRegistration::new(
            tenant_q,
            String::from("agent-q1"),
            String::from("dev-q1"),
            MIN_AGENT_PROTOCOL_VERSION,
            caps_q,
            new_d,
            2,
            0,
        )?;
        rotated.revision = 3;

        let mut bad_prev_epoch = base_approval.clone();
        bad_prev_epoch.previous_identity_epoch = 9;
        assert!(matches!(
            q_store.put_re_enrolled(rotated.clone(), 2, &bad_prev_epoch, 200),
            Err(ExecutionError::AuthDenied(
                "agent re-enrollment approval does not match superseded registration state"
            ))
        ));

        let mut bad_prev_digest = base_approval.clone();
        bad_prev_digest.previous_enrolled_identity_digest = new_d;
        assert!(matches!(
            q_store.put_re_enrolled(rotated.clone(), 2, &bad_prev_digest, 200),
            Err(ExecutionError::AuthDenied(
                "agent re-enrollment approval does not match superseded registration state"
            ))
        ));

        let mut bad_expected_rev = base_approval.clone();
        bad_expected_rev.expected_revision = 99;
        assert!(matches!(
            q_store.put_re_enrolled(rotated.clone(), 2, &bad_expected_rev, 200),
            Err(ExecutionError::AuthDenied(
                "agent re-enrollment approval does not match superseded registration state"
            ))
        ));

        let mut bad_expected_q = base_approval.clone();
        bad_expected_q.expected_quarantined = false;
        assert!(!bad_expected_q.expected_quarantined());
        assert!(matches!(
            q_store.put_re_enrolled(rotated.clone(), 2, &bad_expected_q, 200),
            Err(ExecutionError::AuthDenied(
                "agent re-enrollment approval does not match superseded registration state"
            ))
        ));

        // Exact matching approval succeeds.
        assert!(base_approval.expected_quarantined());
        q_store.put_re_enrolled(rotated, 2, &base_approval, 200)?;

        Ok(())
    }
}
