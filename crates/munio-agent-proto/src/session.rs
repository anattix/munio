//! Wire counter validation, session negotiation (`AgentHello` -> `AgentNegotiation`),
//! concurrent work-stream tracking, bounded receipt windows, and relay hop/loop guards.

use alloc::collections::BTreeSet;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::cmp::Ordering;
use core::fmt;

use munio_contracts::digest::Sha512Digest;
use munio_crypto::registry::{AssuranceLabel, CryptoProfile, EnvelopeSuite, SignatureSuite};

use crate::error::ProtoError;
use crate::framing::{TransportBinding, select_transport_binding};
use crate::limits::{
    AgentWireLimits, MAX_CRITICAL_EXTENSIONS, MAX_FIELD_STRING_BYTES, MAX_HELLO_CAPABILITIES,
    MAX_HELLO_CRYPTO_PROFILES, MAX_HELLO_ENVELOPE_SUITES, MAX_HELLO_SCHEMA_VERSIONS,
    MAX_HELLO_SIGNATURE_SUITES, MAX_HELLO_TRANSPORT_BINDINGS,
};
use crate::wire::{DigestAlgorithm, ct_eq_bytes};

/// Strict unsigned 64-bit wire counter serialized as a canonical decimal string matching
/// `^(0|[1-9][0-9]*)$`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct WireCounter(u64);

impl WireCounter {
    /// Zero counter value (`"0"`).
    pub const ZERO: Self = Self(0);

    /// Construct from a `u64`.
    #[must_use]
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    /// Return the underlying `u64` value.
    #[must_use]
    pub const fn value(self) -> u64 {
        self.0
    }

    /// Parse a strict decimal wire counter matching `^(0|[1-9][0-9]*)$` within `u64` range.
    ///
    /// Rejects empty strings, leading zeros (`"00"`, `"01"`), signs (`"+1"`, `"-1"`),
    /// whitespace, non-ASCII digits, and values overflowing `u64::MAX`.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::InvalidCounter`] for any non-canonical or overflowing input.
    pub fn parse(raw: &str) -> Result<Self, ProtoError> {
        Self::parse_bytes(raw.as_bytes())
    }

    /// Parse a strict ASCII decimal wire counter from raw bytes.
    fn parse_bytes(bytes: &[u8]) -> Result<Self, ProtoError> {
        if bytes.is_empty() {
            return Err(ProtoError::InvalidCounter);
        }
        if bytes.len() > 1 && bytes[0] == b'0' {
            return Err(ProtoError::InvalidCounter);
        }
        let mut acc = 0u64;
        for &b in bytes {
            if !b.is_ascii_digit() {
                return Err(ProtoError::InvalidCounter);
            }
            let digit = u64::from(b - b'0');
            acc = acc
                .checked_mul(10)
                .and_then(|v| v.checked_add(digit))
                .ok_or(ProtoError::InvalidCounter)?;
        }
        Ok(Self(acc))
    }

    /// Format this counter as canonical ASCII decimal bytes in the tail `&buf[start..]`.
    fn format_decimal_bytes(self, buf: &mut [u8; 20]) -> usize {
        let mut n = self.0;
        let mut pos = buf.len();
        loop {
            pos -= 1;
            let q = n / 10;
            let r = (n - q * 10) as u8;
            buf[pos] = b'0' + r;
            n = q;
            if n == 0 {
                break;
            }
        }
        pos
    }

    /// Format this counter as a canonical decimal wire string matching `^(0|[1-9][0-9]*)$`.
    #[must_use]
    pub fn to_decimal_string(self) -> String {
        let mut buf = [0u8; 20];
        let start = self.format_decimal_bytes(&mut buf);
        let mut out = String::with_capacity(buf.len() - start);
        for &digit in &buf[start..] {
            out.push(char::from(digit));
        }
        out
    }

    /// Return the next strictly monotonic counter (`self + 1`), failing closed on overflow.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::InvalidCounter`] on `u64` overflow.
    pub const fn checked_next(self) -> Result<Self, ProtoError> {
        match self.0.checked_add(1) {
            Some(next) => Ok(Self(next)),
            None => Err(ProtoError::InvalidCounter),
        }
    }

    /// Add `delta` to this counter, failing closed on overflow.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::InvalidCounter`] on `u64` overflow.
    pub const fn checked_add(self, delta: u64) -> Result<Self, ProtoError> {
        match self.0.checked_add(delta) {
            Some(next) => Ok(Self(next)),
            None => Err(ProtoError::InvalidCounter),
        }
    }
}

impl fmt::Display for WireCounter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_decimal_string())
    }
}

/// Transport-authenticated peer identity derived from verified mTLS / SPIFFE credentials outside
/// the untrusted `AgentHello` payload.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct AuthenticatedPeerIdentity {
    /// Authenticated tenant identifier bound to the peer's transport identity.
    pub tenant_id: String,
    /// Authenticated agent identifier bound to the peer's transport identity.
    pub agent_id: String,
}

impl AuthenticatedPeerIdentity {
    /// Validate that both authenticated identifiers are non-empty and within wire string bounds.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::MissingRequiredField`] or [`ProtoError::LimitExceeded`].
    pub fn validate(&self) -> Result<(), ProtoError> {
        validate_non_empty_id(&self.tenant_id, "tenant_id")?;
        validate_non_empty_id(&self.agent_id, "agent_id")?;
        Ok(())
    }
}

/// Agent session hello advertisement submitted on `/munio.agent.v1.AgentService/Hello`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentHello {
    /// Stable agent identity string.
    pub agent_id: String,
    /// Owning tenant identity string.
    pub tenant_id: String,
    /// Offered protocol train number.
    pub protocol_train: u32,
    /// Offered transport bindings (`h3-munio-grpc-v1`, `h2-grpc-v1`).
    pub transport_bindings: Vec<TransportBinding>,
    /// Supported carrier schema versions.
    pub schema_versions: Vec<String>,
    /// Advertised agent capabilities.
    pub capabilities: Vec<String>,
    /// Critical protocol extensions required by the agent.
    pub critical_extensions: Vec<String>,
    /// Offered cryptographic profiles.
    pub offered_crypto_profiles: Vec<CryptoProfile>,
    /// Offered application envelope suites.
    pub offered_envelope_suites: Vec<EnvelopeSuite>,
    /// Offered co-signature suites.
    pub offered_signature_suites: Vec<SignatureSuite>,
    /// Agent's monotonic signing-key-set epoch.
    pub key_set_epoch: u64,
    /// Agent's requested admission limits.
    pub requested_limits: AgentWireLimits,
}

impl AgentHello {
    /// Validate syntactic and admission bounds on an incoming [`AgentHello`].
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError`] when required identifiers are missing, collections are empty or
    /// oversized, or requested limits violate protocol bounds.
    pub fn validate(&self) -> Result<(), ProtoError> {
        validate_non_empty_id(&self.agent_id, "agent_id")?;
        validate_non_empty_id(&self.tenant_id, "tenant_id")?;
        if self.transport_bindings.is_empty() {
            return Err(ProtoError::MissingRequiredField {
                field: "transport_bindings",
            });
        }
        validate_unique_bounded(
            &self.transport_bindings,
            MAX_HELLO_TRANSPORT_BINDINGS,
            "transport_bindings",
            "duplicate_transport_binding",
        )?;
        if self.schema_versions.is_empty() {
            return Err(ProtoError::MissingRequiredField {
                field: "schema_versions",
            });
        }
        validate_unique_strings(
            &self.schema_versions,
            MAX_HELLO_SCHEMA_VERSIONS,
            "schema_versions",
            "duplicate_schema_version",
        )?;
        validate_unique_strings(
            &self.capabilities,
            MAX_HELLO_CAPABILITIES,
            "capabilities",
            "duplicate_capability",
        )?;
        validate_unique_strings(
            &self.critical_extensions,
            MAX_CRITICAL_EXTENSIONS,
            "critical_extensions",
            "duplicate_critical_extension",
        )?;
        if self.offered_crypto_profiles.is_empty() {
            return Err(ProtoError::MissingRequiredField {
                field: "offered_crypto_profiles",
            });
        }
        validate_unique_bounded(
            &self.offered_crypto_profiles,
            MAX_HELLO_CRYPTO_PROFILES,
            "offered_crypto_profiles",
            "duplicate_crypto_profile",
        )?;
        if self.offered_envelope_suites.is_empty() {
            return Err(ProtoError::MissingRequiredField {
                field: "offered_envelope_suites",
            });
        }
        validate_unique_bounded(
            &self.offered_envelope_suites,
            MAX_HELLO_ENVELOPE_SUITES,
            "offered_envelope_suites",
            "duplicate_envelope_suite",
        )?;
        if self.offered_signature_suites.is_empty() {
            return Err(ProtoError::MissingRequiredField {
                field: "offered_signature_suites",
            });
        }
        validate_unique_bounded(
            &self.offered_signature_suites,
            MAX_HELLO_SIGNATURE_SUITES,
            "offered_signature_suites",
            "duplicate_signature_suite",
        )?;
        self.requested_limits.validate()
    }
}

/// Authority-side negotiation policy governing protocol train, key-set epoch floor, transport
/// binding preference, cryptographic profile/suite selection, and tenant quota ceilings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NegotiationPolicy {
    /// Session identifier minted for the negotiated session.
    pub session_id: String,
    /// Minimum admitted protocol train (inclusive).
    pub min_protocol_train: u32,
    /// Maximum admitted protocol train (inclusive).
    pub max_protocol_train: u32,
    /// Monotonic signing-key-set epoch floor enforced by policy (inclusive).
    pub min_key_set_epoch: u64,
    /// Current authority signing-key-set epoch ceiling enforced by policy (inclusive; must satisfy
    /// `min_key_set_epoch <= current_key_set_epoch`).
    pub current_key_set_epoch: u64,
    /// Admitted transport bindings in policy preference order.
    pub admitted_bindings: Vec<TransportBinding>,
    /// Schema versions supported by the authority.
    pub supported_schema_versions: Vec<String>,
    /// Capabilities supported by the authority.
    pub supported_capabilities: Vec<String>,
    /// Critical extensions recognized and supported by the authority.
    pub supported_critical_extensions: Vec<String>,
    /// Active tenant cryptographic profile.
    pub active_profile: CryptoProfile,
    /// Selected application envelope suite.
    pub selected_envelope_suite: EnvelopeSuite,
    /// Selected co-signature suite.
    pub selected_signature_suite: SignatureSuite,
    /// Caller-verified SHA-512 digest referencing a signed exception document (mandatory iff
    /// `hybrid-defense-in-depth` selects a reduced 2-family suite; forbidden otherwise).
    ///
    /// `munio-agent-proto` verifies structural presence/absence and policy consistency only; the
    /// caller MUST cryptographically verify the exception document's signature and governance
    /// authorization at its trust-anchor boundary before populating this field.
    pub profile_exception_ref: Option<Sha512Digest>,
    /// Caller-verified SHA-512 digest referencing a signed profile-selection document (mandatory
    /// under `cnsa-2.0`).
    ///
    /// `munio-agent-proto` verifies structural presence/absence and policy consistency only; the
    /// caller MUST cryptographically verify the profile-selection document's signature and
    /// governance authorization at its trust-anchor boundary before populating this field.
    pub profile_selection_ref: Option<Sha512Digest>,
    /// Tenant admission quota ceiling.
    pub tenant_quota: AgentWireLimits,
}

impl NegotiationPolicy {
    /// Validate policy consistency and derive the required [`AssuranceLabel`].
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError`] when ranges, bindings, quotas, or cryptographic profile/suite/
    /// exception/selection invariants fail.
    pub fn validate_and_derive_assurance(&self) -> Result<AssuranceLabel, ProtoError> {
        validate_non_empty_id(&self.session_id, "session_id")?;
        if self.min_protocol_train > self.max_protocol_train {
            return Err(ProtoError::ProtocolIncompatible {
                reason: "inverted_protocol_train_range",
            });
        }
        if self.min_key_set_epoch > self.current_key_set_epoch {
            return Err(ProtoError::ProtocolIncompatible {
                reason: "inverted_key_set_epoch_range",
            });
        }
        if self.admitted_bindings.is_empty() {
            return Err(ProtoError::ProtocolIncompatible {
                reason: "no_admitted_transport_bindings",
            });
        }
        validate_unique_bounded(
            &self.admitted_bindings,
            MAX_HELLO_TRANSPORT_BINDINGS,
            "admitted_bindings",
            "duplicate_transport_binding",
        )?;
        if self.supported_schema_versions.is_empty() {
            return Err(ProtoError::ProtocolIncompatible {
                reason: "no_supported_schema_versions",
            });
        }
        validate_unique_strings(
            &self.supported_schema_versions,
            MAX_HELLO_SCHEMA_VERSIONS,
            "supported_schema_versions",
            "duplicate_schema_version",
        )?;
        validate_unique_strings(
            &self.supported_capabilities,
            MAX_HELLO_CAPABILITIES,
            "supported_capabilities",
            "duplicate_capability",
        )?;
        validate_unique_strings(
            &self.supported_critical_extensions,
            MAX_CRITICAL_EXTENSIONS,
            "supported_critical_extensions",
            "duplicate_critical_extension",
        )?;
        self.tenant_quota.validate()?;
        derive_and_validate_crypto_assurance(
            self.active_profile,
            self.selected_envelope_suite,
            self.selected_signature_suite,
            self.profile_exception_ref.as_ref(),
            self.profile_selection_ref.as_ref(),
        )
    }
}

/// Verified outcome of `AgentHello` session negotiation returned on
/// `/munio.agent.v1.AgentService/Hello`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentNegotiation {
    /// Negotiated session identifier.
    pub session_id: String,
    /// Verified transport-authenticated tenant identifier bound to this session.
    pub tenant_id: String,
    /// Verified transport-authenticated agent identifier bound to this session.
    pub agent_id: String,
    /// Negotiated protocol train number.
    pub protocol_train: u32,
    /// Selected transport binding.
    pub transport_binding: TransportBinding,
    /// Intersected schema versions in authority policy preference order (guaranteed non-empty;
    /// index `0` is the highest-priority schema version when multiple versions are mutually
    /// supported).
    pub negotiated_schema_versions: Vec<String>,
    /// Intersected capabilities.
    pub negotiated_capabilities: Vec<String>,
    /// Canonically sorted (strict ascending byte-lexicographic order), unique critical extensions
    /// acknowledged by the authority from the originating [`AgentHello`].
    ///
    /// Acknowledgment establishes response consistency against `hello.critical_extensions` during
    /// [`Self::verify_against_hello`]; it cannot by itself prove that a remote implementation
    /// correctly executes every extension's runtime semantics.
    pub negotiated_critical_extensions: Vec<String>,
    /// Negotiated cryptographic profile.
    pub crypto_profile: CryptoProfile,
    /// Negotiated application envelope suite.
    pub envelope_suite: EnvelopeSuite,
    /// Negotiated co-signature suite.
    pub signature_suite: SignatureSuite,
    /// Normative assurance label bound to the negotiated cryptographic posture.
    pub assurance_label: AssuranceLabel,
    /// Caller-verified SHA-512 digest referencing a signed exception document (present iff
    /// `ReducedDiversity`).
    ///
    /// Consumers receiving an [`AgentNegotiation`] over the wire MUST verify the referenced
    /// exception artifact's signature and governance authorization at their trust-anchor boundary
    /// rather than relying solely on digest presence.
    pub profile_exception_ref: Option<Sha512Digest>,
    /// Caller-verified SHA-512 digest referencing a signed profile-selection document (mandatory
    /// under `cnsa-2.0`).
    ///
    /// Consumers receiving an [`AgentNegotiation`] over the wire MUST verify the referenced
    /// profile-selection artifact's signature and governance authorization at their trust-anchor
    /// boundary rather than relying solely on digest presence.
    pub profile_selection_ref: Option<Sha512Digest>,
    /// Verified signing-key-set epoch.
    pub key_set_epoch: u64,
    /// Effective session admission limits clamped to tenant quota.
    pub effective_limits: AgentWireLimits,
}

impl AgentNegotiation {
    /// Re-verify self-contained syntactic, cryptographic profile, suite, assurance-label,
    /// exception/selection reference, signing-key-set epoch range
    /// (`min_key_set_epoch..=current_key_set_epoch`), and limit invariants on an
    /// [`AgentNegotiation`] received over the wire.
    ///
    /// This method validates the negotiation payload in isolation and does **not** verify that a
    /// peer's reply matches an agent's prior [`AgentHello`] offer. Agents validating a server
    /// negotiation response against their own [`AgentHello`] MUST call
    /// [`Self::verify_against_hello`].
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError`] on any invariant violation.
    pub fn validate(
        &self,
        min_key_set_epoch: u64,
        current_key_set_epoch: u64,
    ) -> Result<(), ProtoError> {
        validate_non_empty_id(&self.session_id, "session_id")?;
        validate_non_empty_id(&self.tenant_id, "tenant_id")?;
        validate_non_empty_id(&self.agent_id, "agent_id")?;
        if min_key_set_epoch > current_key_set_epoch {
            return Err(ProtoError::ProtocolIncompatible {
                reason: "inverted_key_set_epoch_range",
            });
        }
        if self.key_set_epoch < min_key_set_epoch {
            return Err(ProtoError::ProtocolIncompatible {
                reason: "key_set_epoch_below_floor",
            });
        }
        if self.key_set_epoch > current_key_set_epoch {
            return Err(ProtoError::ProtocolIncompatible {
                reason: "key_set_epoch_above_current",
            });
        }
        if self.negotiated_schema_versions.is_empty() {
            return Err(ProtoError::ProtocolIncompatible {
                reason: "empty_negotiated_schemas",
            });
        }
        validate_unique_strings(
            &self.negotiated_schema_versions,
            MAX_HELLO_SCHEMA_VERSIONS,
            "negotiated_schema_versions",
            "duplicate_negotiated_schema_version",
        )?;
        validate_unique_strings(
            &self.negotiated_capabilities,
            MAX_HELLO_CAPABILITIES,
            "negotiated_capabilities",
            "duplicate_negotiated_capability",
        )?;
        validate_sorted_unique_strings(
            &self.negotiated_critical_extensions,
            MAX_CRITICAL_EXTENSIONS,
            "negotiated_critical_extensions",
            "duplicate_negotiated_critical_extension",
            "unsorted_negotiated_critical_extensions",
        )?;
        self.effective_limits.validate()?;
        let expected_label = derive_and_validate_crypto_assurance(
            self.crypto_profile,
            self.envelope_suite,
            self.signature_suite,
            self.profile_exception_ref.as_ref(),
            self.profile_selection_ref.as_ref(),
        )?;
        if self.assurance_label != expected_label {
            return Err(ProtoError::CryptoPolicyViolation {
                reason: "assurance_label_mismatch",
            });
        }
        Ok(())
    }

    /// Return the digest algorithms admitted under this negotiated [`CryptoProfile`].
    #[must_use]
    pub const fn admitted_digest_algorithms(&self) -> &'static [DigestAlgorithm] {
        DigestAlgorithm::admitted_for(self.crypto_profile)
    }

    /// Return whether `algorithm` is admitted under this negotiated [`CryptoProfile`].
    #[must_use]
    pub const fn admits_digest_algorithm(&self, algorithm: DigestAlgorithm) -> bool {
        algorithm.is_admitted_for(self.crypto_profile)
    }

    /// Return the preferred default digest algorithm for this negotiated [`CryptoProfile`].
    #[must_use]
    pub const fn default_digest_algorithm(&self) -> DigestAlgorithm {
        DigestAlgorithm::default_for(self.crypto_profile)
    }

    /// Verify that an [`AgentNegotiation`] received over the wire is both internally valid
    /// ([`Self::validate`]) and strictly bound to the originating [`AgentHello`] offer:
    ///
    /// - `hello` passes [`AgentHello::validate`] and `self` passes [`Self::validate`],
    /// - `tenant_id` and `agent_id` match `hello` in constant time,
    /// - `protocol_train` and `key_set_epoch` match `hello`,
    /// - `transport_binding`, `crypto_profile`, `envelope_suite`, and `signature_suite` were all
    ///   offered by `hello`,
    /// - `negotiated_schema_versions` and `negotiated_capabilities` are subsets of `hello`,
    /// - `negotiated_critical_extensions` equals the canonical sorted set of
    ///   `hello.critical_extensions`, and
    /// - `effective_limits` do not exceed `hello.requested_limits`.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError`] when `hello` or `self` fails validation or when any negotiated
    /// field deviates from `hello`.
    pub fn verify_against_hello(
        &self,
        hello: &AgentHello,
        min_key_set_epoch: u64,
        current_key_set_epoch: u64,
    ) -> Result<(), ProtoError> {
        hello.validate()?;
        self.validate(min_key_set_epoch, current_key_set_epoch)?;

        let tenant_matches = ct_eq_bytes(self.tenant_id.as_bytes(), hello.tenant_id.as_bytes());
        let agent_matches = ct_eq_bytes(self.agent_id.as_bytes(), hello.agent_id.as_bytes());
        if !(tenant_matches && agent_matches) {
            return Err(ProtoError::ProtocolIncompatible {
                reason: "authenticated_identity_mismatch",
            });
        }
        if self.protocol_train != hello.protocol_train {
            return Err(ProtoError::ProtocolIncompatible {
                reason: "protocol_train_mismatch",
            });
        }
        if self.key_set_epoch != hello.key_set_epoch {
            return Err(ProtoError::ProtocolIncompatible {
                reason: "key_set_epoch_mismatch",
            });
        }
        if !hello.transport_bindings.contains(&self.transport_binding) {
            return Err(ProtoError::ProtocolIncompatible {
                reason: "transport_binding_not_offered",
            });
        }
        if !hello.offered_crypto_profiles.contains(&self.crypto_profile) {
            return Err(ProtoError::CryptoPolicyViolation {
                reason: "profile_not_offered",
            });
        }
        if !hello.offered_envelope_suites.contains(&self.envelope_suite) {
            return Err(ProtoError::CryptoPolicyViolation {
                reason: "envelope_suite_not_offered",
            });
        }
        if !hello
            .offered_signature_suites
            .contains(&self.signature_suite)
        {
            return Err(ProtoError::CryptoPolicyViolation {
                reason: "signature_suite_not_offered",
            });
        }
        for schema in &self.negotiated_schema_versions {
            if !hello.schema_versions.contains(schema) {
                return Err(ProtoError::ProtocolIncompatible {
                    reason: "negotiated_schema_not_offered",
                });
            }
        }
        for cap in &self.negotiated_capabilities {
            if !hello.capabilities.contains(cap) {
                return Err(ProtoError::ProtocolIncompatible {
                    reason: "negotiated_capability_not_offered",
                });
            }
        }
        let mut expected_critical_extensions = hello.critical_extensions.clone();
        expected_critical_extensions.sort_unstable();
        if self.negotiated_critical_extensions != expected_critical_extensions {
            return Err(ProtoError::ProtocolIncompatible {
                reason: "negotiated_critical_extensions_mismatch",
            });
        }
        self.effective_limits
            .enforce_within_quota(&hello.requested_limits)?;
        Ok(())
    }
}

/// Derive and validate the exact cryptographic assurance label and reference constraints for a
/// `(profile, envelope_suite, signature_suite, profile_exception_ref, profile_selection_ref)`
/// tuple.
///
/// # Trust Boundary
///
/// This function is keystore-neutral and checks only structural presence/absence and profile-suite
/// consistency of `profile_exception_ref` and `profile_selection_ref`. Cryptographic signature
/// verification and governance authorization of the referenced exception or profile-selection
/// documents MUST be performed by the caller's trust-anchor/governance layer before constructing
/// [`NegotiationPolicy`] or accepting an [`AgentNegotiation`].
///
/// Enforces:
/// - `hybrid-defense-in-depth`: both suites belong to `hybrid-defense-in-depth` and
///   `profile_selection_ref == None`; `mns3 + mne3` yields `full-diversity` with
///   `profile_exception_ref == None`; `mns2` or `mne2` yields `reduced-diversity` with
///   `profile_exception_ref == Some(_)`.
/// - `cnsa-2.0`: `cnsa2-mlkem1024-aes256gcm-01` paired with `cnsa2-mldsa87-01`
///   (`cnsa-single-family`) or `cnsa2-mldsa87-slh256s-01` (`cnsa-hash-hedged`),
///   `profile_exception_ref == None`, and `profile_selection_ref == Some(_)`.
///
/// # Errors
///
/// Returns [`ProtoError::CryptoPolicyViolation`] for any cross-profile mixing, missing exception
/// or profile-selection reference, or unexpected exception/profile-selection reference.
pub fn derive_and_validate_crypto_assurance(
    profile: CryptoProfile,
    envelope_suite: EnvelopeSuite,
    signature_suite: SignatureSuite,
    profile_exception_ref: Option<&Sha512Digest>,
    profile_selection_ref: Option<&Sha512Digest>,
) -> Result<AssuranceLabel, ProtoError> {
    if envelope_suite.profile() != profile || signature_suite.profile() != profile {
        return Err(ProtoError::CryptoPolicyViolation {
            reason: "cross_profile_suite_mixing",
        });
    }

    match profile {
        CryptoProfile::HybridDefenseInDepth => {
            if profile_selection_ref.is_some() {
                return Err(ProtoError::CryptoPolicyViolation {
                    reason: "unexpected_profile_selection_ref",
                });
            }
            let reduced = matches!(envelope_suite, EnvelopeSuite::Mne2X25519MlKem768)
                || matches!(signature_suite, SignatureSuite::Mns2Ed25519MlDsa65);
            if reduced {
                if profile_exception_ref.is_none() {
                    return Err(ProtoError::CryptoPolicyViolation {
                        reason: "missing_profile_exception_ref",
                    });
                }
                Ok(AssuranceLabel::ReducedDiversity)
            } else {
                if profile_exception_ref.is_some() {
                    return Err(ProtoError::CryptoPolicyViolation {
                        reason: "unexpected_profile_exception_ref",
                    });
                }
                Ok(AssuranceLabel::FullDiversity)
            }
        }
        CryptoProfile::Cnsa2_0 => {
            if profile_exception_ref.is_some() {
                return Err(ProtoError::CryptoPolicyViolation {
                    reason: "unexpected_profile_exception_ref",
                });
            }
            if profile_selection_ref.is_none() {
                return Err(ProtoError::CryptoPolicyViolation {
                    reason: "missing_profile_selection_ref",
                });
            }
            match signature_suite {
                SignatureSuite::Cnsa2MlDsa87 => Ok(AssuranceLabel::CnsaSingleFamily),
                SignatureSuite::Cnsa2MlDsa87Slh256s => Ok(AssuranceLabel::CnsaHashHedged),
                SignatureSuite::Mns3Ed25519MlDsa65Slh192s | SignatureSuite::Mns2Ed25519MlDsa65 => {
                    Err(ProtoError::CryptoPolicyViolation {
                        reason: "cross_profile_suite_mixing",
                    })
                }
            }
        }
    }
}

/// Evaluate an [`AgentHello`] against a transport-authenticated [`AuthenticatedPeerIdentity`] and
/// a caller-verified [`NegotiationPolicy`] fail-closed.
///
/// The caller MUST construct `policy` only after verifying any referenced signed exception or
/// profile-selection governance documents at its trust-anchor boundary; this function enforces
/// structural presence, suite/profile consistency, identity binding, and quota clamping.
///
/// # Errors
///
/// Returns [`ProtoError`] when `hello.tenant_id` or `hello.agent_id` does not match
/// `authenticated_peer`, critical extensions are unsupported, protocol train or key-set epoch
/// falls below policy floors, transport binding / schema / cryptographic profile-suite
/// intersection is empty, or limits violate policy.
pub fn negotiate_agent_session(
    hello: &AgentHello,
    authenticated_peer: &AuthenticatedPeerIdentity,
    policy: &NegotiationPolicy,
) -> Result<AgentNegotiation, ProtoError> {
    let assurance_label = policy.validate_and_derive_assurance()?;
    authenticated_peer.validate()?;
    hello.validate()?;

    let tenant_matches = ct_eq_bytes(
        hello.tenant_id.as_bytes(),
        authenticated_peer.tenant_id.as_bytes(),
    );
    let agent_matches = ct_eq_bytes(
        hello.agent_id.as_bytes(),
        authenticated_peer.agent_id.as_bytes(),
    );
    if !(tenant_matches && agent_matches) {
        return Err(ProtoError::ProtocolIncompatible {
            reason: "authenticated_identity_mismatch",
        });
    }

    for ext in &hello.critical_extensions {
        if !policy
            .supported_critical_extensions
            .iter()
            .any(|s| s == ext)
        {
            return Err(ProtoError::UnknownCriticalExtension(
                crate::error::bound_diagnostic_string(ext),
            ));
        }
    }

    if hello.protocol_train < policy.min_protocol_train
        || hello.protocol_train > policy.max_protocol_train
    {
        return Err(ProtoError::ProtocolIncompatible {
            reason: "protocol_train_out_of_range",
        });
    }

    if hello.key_set_epoch < policy.min_key_set_epoch {
        return Err(ProtoError::ProtocolIncompatible {
            reason: "key_set_epoch_below_floor",
        });
    }
    if hello.key_set_epoch > policy.current_key_set_epoch {
        return Err(ProtoError::ProtocolIncompatible {
            reason: "key_set_epoch_above_current",
        });
    }

    let transport_binding =
        select_transport_binding(&hello.transport_bindings, &policy.admitted_bindings)?;

    let negotiated_schema_versions =
        intersect_ordered(&policy.supported_schema_versions, &hello.schema_versions);
    if negotiated_schema_versions.is_empty() {
        return Err(ProtoError::ProtocolIncompatible {
            reason: "no_compatible_schema_version",
        });
    }

    let negotiated_capabilities =
        intersect_ordered(&policy.supported_capabilities, &hello.capabilities);

    if !hello
        .offered_crypto_profiles
        .contains(&policy.active_profile)
    {
        return Err(ProtoError::CryptoPolicyViolation {
            reason: "profile_not_offered",
        });
    }
    if !hello
        .offered_envelope_suites
        .contains(&policy.selected_envelope_suite)
    {
        return Err(ProtoError::CryptoPolicyViolation {
            reason: "envelope_suite_not_offered",
        });
    }
    if !hello
        .offered_signature_suites
        .contains(&policy.selected_signature_suite)
    {
        return Err(ProtoError::CryptoPolicyViolation {
            reason: "signature_suite_not_offered",
        });
    }

    let effective_limits = AgentWireLimits {
        max_message_bytes: hello
            .requested_limits
            .max_message_bytes
            .min(policy.tenant_quota.max_message_bytes),
        max_control_bytes: hello
            .requested_limits
            .max_control_bytes
            .min(policy.tenant_quota.max_control_bytes),
        max_concurrent_work_streams: hello
            .requested_limits
            .max_concurrent_work_streams
            .min(policy.tenant_quota.max_concurrent_work_streams),
        max_outstanding_receipts: hello
            .requested_limits
            .max_outstanding_receipts
            .min(policy.tenant_quota.max_outstanding_receipts),
        max_relay_hops: hello
            .requested_limits
            .max_relay_hops
            .min(policy.tenant_quota.max_relay_hops),
    };
    effective_limits.enforce_within_quota(&policy.tenant_quota)?;

    let mut negotiated_critical_extensions = hello.critical_extensions.clone();
    negotiated_critical_extensions.sort_unstable();

    let negotiation = AgentNegotiation {
        session_id: policy.session_id.clone(),
        tenant_id: authenticated_peer.tenant_id.clone(),
        agent_id: authenticated_peer.agent_id.clone(),
        protocol_train: hello.protocol_train,
        transport_binding,
        negotiated_schema_versions,
        negotiated_capabilities,
        negotiated_critical_extensions,
        crypto_profile: policy.active_profile,
        envelope_suite: policy.selected_envelope_suite,
        signature_suite: policy.selected_signature_suite,
        assurance_label,
        profile_exception_ref: policy.profile_exception_ref,
        profile_selection_ref: policy.profile_selection_ref,
        key_set_epoch: hello.key_set_epoch,
        effective_limits,
    };
    negotiation.validate(policy.min_key_set_epoch, policy.current_key_set_epoch)?;
    Ok(negotiation)
}

fn intersect_ordered(policy_order: &[String], offered: &[String]) -> Vec<String> {
    let offered_set: BTreeSet<&str> = offered.iter().map(String::as_str).collect();
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for item in policy_order {
        if offered_set.contains(item.as_str()) && seen.insert(item.as_str()) {
            out.push(item.clone());
        }
    }
    out
}

fn validate_unique_bounded<T: PartialEq>(
    items: &[T],
    max_len: usize,
    limit: &'static str,
    dup_reason: &'static str,
) -> Result<(), ProtoError> {
    if items.len() > max_len {
        return Err(ProtoError::LimitExceeded { limit });
    }
    for (idx, item) in items.iter().enumerate() {
        if items[..idx].contains(item) {
            return Err(ProtoError::ProtocolIncompatible { reason: dup_reason });
        }
    }
    Ok(())
}

fn validate_unique_strings(
    items: &[String],
    max_len: usize,
    field: &'static str,
    dup_reason: &'static str,
) -> Result<(), ProtoError> {
    if items.len() > max_len {
        return Err(ProtoError::LimitExceeded { limit: field });
    }
    let mut seen = BTreeSet::new();
    for item in items {
        validate_non_empty_id(item, field)?;
        if !seen.insert(item.as_str()) {
            return Err(ProtoError::ProtocolIncompatible { reason: dup_reason });
        }
    }
    Ok(())
}

fn validate_sorted_unique_strings(
    items: &[String],
    max_len: usize,
    field: &'static str,
    dup_reason: &'static str,
    unsorted_reason: &'static str,
) -> Result<(), ProtoError> {
    if items.len() > max_len {
        return Err(ProtoError::LimitExceeded { limit: field });
    }
    let mut prev: Option<&[u8]> = None;
    for item in items {
        validate_non_empty_id(item, field)?;
        let bytes = item.as_bytes();
        if let Some(prev_bytes) = prev {
            match prev_bytes.cmp(bytes) {
                Ordering::Equal => {
                    return Err(ProtoError::ProtocolIncompatible { reason: dup_reason });
                }
                Ordering::Greater => {
                    return Err(ProtoError::ProtocolIncompatible {
                        reason: unsorted_reason,
                    });
                }
                Ordering::Less => {}
            }
        }
        prev = Some(bytes);
    }
    Ok(())
}

fn validate_non_empty_id(value: &str, field: &'static str) -> Result<(), ProtoError> {
    if value.is_empty() {
        return Err(ProtoError::MissingRequiredField { field });
    }
    if value.len() > MAX_FIELD_STRING_BYTES {
        return Err(ProtoError::LimitExceeded { limit: field });
    }
    Ok(())
}

/// Per-agent concurrent work-stream admission tracker enforcing `max_concurrent_work_streams`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkStreamTracker {
    max_streams: u16,
    active: BTreeSet<String>,
}

impl WorkStreamTracker {
    /// Construct a new tracker enforcing `max_streams` (must be strictly positive and within
    /// [`crate::limits::HARD_MAX_CONCURRENT_WORK_STREAMS`]).
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::LimitExceeded`] when `max_streams` is zero or exceeds the hard
    /// ceiling.
    pub fn new(max_streams: u16) -> Result<Self, ProtoError> {
        if max_streams == 0 || max_streams > crate::limits::HARD_MAX_CONCURRENT_WORK_STREAMS {
            return Err(ProtoError::LimitExceeded {
                limit: "max_concurrent_work_streams",
            });
        }
        Ok(Self {
            max_streams,
            active: BTreeSet::new(),
        })
    }

    /// Admit a new active work stream `stream_id`.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::MissingRequiredField`] for an empty ID,
    /// [`ProtoError::ProtocolIncompatible`] for a duplicate active ID, or
    /// [`ProtoError::LimitExceeded`] when the concurrency ceiling is reached.
    pub fn open_stream(&mut self, stream_id: &str) -> Result<(), ProtoError> {
        validate_non_empty_id(stream_id, "stream_id")?;
        if self.active.contains(stream_id) {
            return Err(ProtoError::ProtocolIncompatible {
                reason: "duplicate_work_stream",
            });
        }
        if self.active.len() >= usize::from(self.max_streams) {
            return Err(ProtoError::LimitExceeded {
                limit: "max_concurrent_work_streams",
            });
        }
        self.active.insert(stream_id.to_string());
        Ok(())
    }

    /// Release an active work stream `stream_id`, returning `true` if it was active.
    pub fn close_stream(&mut self, stream_id: &str) -> bool {
        self.active.remove(stream_id)
    }

    /// Number of currently open work streams.
    #[must_use]
    pub fn active_count(&self) -> usize {
        self.active.len()
    }

    /// Configured maximum concurrent work streams.
    #[must_use]
    pub const fn max_streams(&self) -> u16 {
        self.max_streams
    }
}

/// Strictly monotonic, bounded outstanding-receipt window tracker enforcing
/// `max_outstanding_receipts`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReceiptWindowTracker {
    max_outstanding: u16,
    highest_submitted: u64,
    acked_through: u64,
}

impl ReceiptWindowTracker {
    /// Construct a fresh tracker starting at sequence `0` with capacity `max_outstanding`.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::LimitExceeded`] when `max_outstanding` is zero or exceeds
    /// [`crate::limits::HARD_MAX_OUTSTANDING_RECEIPTS`].
    pub const fn new(max_outstanding: u16) -> Result<Self, ProtoError> {
        if max_outstanding == 0 || max_outstanding > crate::limits::HARD_MAX_OUTSTANDING_RECEIPTS {
            return Err(ProtoError::LimitExceeded {
                limit: "max_outstanding_receipts",
            });
        }
        Ok(Self {
            max_outstanding,
            highest_submitted: 0,
            acked_through: 0,
        })
    }

    /// Record submission of the next strictly contiguous receipt sequence (`highest_submitted + 1`).
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::InvalidCounter`] if `sequence != highest_submitted + 1`, or
    /// [`ProtoError::LimitExceeded`] if the unacknowledged window is already full.
    pub const fn submit(&mut self, sequence: WireCounter) -> Result<(), ProtoError> {
        let Some(expected) = self.highest_submitted.checked_add(1) else {
            return Err(ProtoError::InvalidCounter);
        };
        if sequence.value() != expected {
            return Err(ProtoError::InvalidCounter);
        }
        let outstanding = self.highest_submitted - self.acked_through;
        if outstanding >= self.max_outstanding as u64 {
            return Err(ProtoError::LimitExceeded {
                limit: "max_outstanding_receipts",
            });
        }
        self.highest_submitted = expected;
        Ok(())
    }

    /// Advance the durable acknowledgement watermark to `ack_sequence`.
    ///
    /// Monotonic idempotent acknowledgements (`acked_through <= ack_sequence <= highest_submitted`)
    /// are accepted; regressive acknowledgements (`< acked_through`) and acknowledgements ahead of
    /// `highest_submitted` fail closed.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::InvalidCounter`] if `ack_sequence` regresses or exceeds
    /// `highest_submitted`.
    pub const fn acknowledge(&mut self, ack_sequence: WireCounter) -> Result<(), ProtoError> {
        let seq = ack_sequence.value();
        if seq < self.acked_through || seq > self.highest_submitted {
            return Err(ProtoError::InvalidCounter);
        }
        self.acked_through = seq;
        Ok(())
    }

    /// Current number of unacknowledged submitted receipts (`<= max_outstanding`).
    #[must_use]
    pub const fn outstanding_count(&self) -> u64 {
        self.highest_submitted - self.acked_through
    }

    /// Highest submitted receipt sequence number.
    #[must_use]
    pub const fn highest_submitted(&self) -> WireCounter {
        WireCounter::new(self.highest_submitted)
    }

    /// Highest durably acknowledged receipt sequence number.
    #[must_use]
    pub const fn acked_through(&self) -> WireCounter {
        WireCounter::new(self.acked_through)
    }
}

/// Relay forwarding hop envelope enforcing bounded hop depth and strict loop rejection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayHopEnvelope {
    max_hops: u8,
    visited_relays: Vec<String>,
}

impl RelayHopEnvelope {
    /// Construct a fresh relay envelope with hop ceiling `max_hops` (`1..=HARD_MAX_RELAY_HOPS`).
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::LimitExceeded`] when `max_hops` is zero or exceeds
    /// [`crate::limits::HARD_MAX_RELAY_HOPS`].
    pub const fn new(max_hops: u8) -> Result<Self, ProtoError> {
        if max_hops == 0 || max_hops > crate::limits::HARD_MAX_RELAY_HOPS {
            return Err(ProtoError::LimitExceeded {
                limit: "max_relay_hops",
            });
        }
        Ok(Self {
            max_hops,
            visited_relays: Vec::new(),
        })
    }

    /// Record forwarding through `relay_id`, rejecting empty IDs, duplicate relay loops, and
    /// hops exceeding `max_hops`.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::MissingRequiredField`], [`ProtoError::RelayLoopDetected`], or
    /// [`ProtoError::RelayHopLimitExceeded`].
    pub fn record_hop(&mut self, relay_id: &str) -> Result<(), ProtoError> {
        validate_non_empty_id(relay_id, "relay_id")?;
        if self.visited_relays.iter().any(|seen| seen == relay_id) {
            return Err(ProtoError::RelayLoopDetected(
                crate::error::bound_diagnostic_string(relay_id),
            ));
        }
        let next_hops = self.visited_relays.len() + 1;
        if next_hops > usize::from(self.max_hops) {
            return Err(ProtoError::RelayHopLimitExceeded {
                hops: next_hops.min(usize::from(u8::MAX)) as u8,
                limit: self.max_hops,
            });
        }
        self.visited_relays.push(relay_id.to_string());
        Ok(())
    }

    /// Ordered relay identifiers traversed so far.
    #[must_use]
    pub fn visited_relays(&self) -> &[String] {
        &self.visited_relays
    }

    /// Current hop count.
    #[must_use]
    pub fn hop_count(&self) -> usize {
        self.visited_relays.len()
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(8)]
    fn kani_wire_counter_low_decimal_roundtrip() {
        // 1. Inductive division/accumulation inverse holds across the entire u64 domain (0..=u64::MAX).
        let any_u64: u64 = kani::any();
        let q = any_u64 / 10;
        let r = any_u64 - q * 10;
        assert!(r < 10);
        assert_eq!(
            q.checked_mul(10).and_then(|v| v.checked_add(r)),
            Some(any_u64)
        );

        // 2. End-to-end decimal format/parse roundtrip over all 1..=5 digit values (0..=65_535).
        let low_val = u64::from(kani::any::<u16>());
        let low_counter = WireCounter::new(low_val);
        let mut low_buf = [0u8; 20];
        let low_start = low_counter.format_decimal_bytes(&mut low_buf);
        let low_bytes = &low_buf[low_start..];
        assert_eq!(WireCounter::parse_bytes(low_bytes), Ok(low_counter));
        assert!(!low_bytes.is_empty() && low_bytes.len() <= 5);
        if low_bytes.len() > 1 {
            assert_ne!(low_bytes[0], b'0');
        }

        // 3. Public `to_decimal_string` / `parse` String surface on low boundaries.
        assert_eq!(
            WireCounter::parse(&WireCounter::new(0).to_decimal_string()),
            Ok(WireCounter::new(0))
        );
        assert_eq!(
            WireCounter::parse(&WireCounter::new(99).to_decimal_string()),
            Ok(WireCounter::new(99))
        );

        // 4. Any two-byte sequence starting with '0' must be rejected.
        let second: u8 = kani::any();
        assert_eq!(
            WireCounter::parse_bytes(&[b'0', second]),
            Err(ProtoError::InvalidCounter)
        );
        kani::cover!(low_val == 0, "zero counter roundtrip");
    }

    #[kani::proof]
    #[kani::unwind(24)]
    fn kani_wire_counter_high_decimal_roundtrip() {
        // End-to-end 20-digit ceiling neighborhood roundtrip (u64::MAX - 65_535..=u64::MAX).
        let high_delta = u64::from(kani::any::<u16>());
        let high_counter = WireCounter::new(u64::MAX - high_delta);
        let mut high_buf = [0u8; 20];
        let high_start = high_counter.format_decimal_bytes(&mut high_buf);
        let high_bytes = &high_buf[high_start..];
        assert_eq!(WireCounter::parse_bytes(high_bytes), Ok(high_counter));
        assert_eq!(high_bytes.len(), 20);
        assert_ne!(high_bytes[0], b'0');
        kani::cover!(high_delta == 0, "u64::MAX counter roundtrip");
    }

    #[kani::proof]
    #[kani::unwind(24)]
    fn kani_wire_counter_overflow_rejection() {
        // Exact u64::MAX ("18446744073709551615") and immediate successor ("18446744073709551616")
        // plus symbolic 20-digit boundary tail.
        let last_digit: u8 = kani::any();
        kani::assume(last_digit.is_ascii_digit());
        let mut boundary = *b"18446744073709551610";
        boundary[19] = last_digit;
        if last_digit <= b'5' {
            let expected = 18_446_744_073_709_551_610u64 + u64::from(last_digit - b'0');
            assert_eq!(
                WireCounter::parse_bytes(&boundary),
                Ok(WireCounter::new(expected))
            );
        } else {
            assert_eq!(
                WireCounter::parse_bytes(&boundary),
                Err(ProtoError::InvalidCounter)
            );
        }
        kani::cover!(last_digit == b'5', "exact u64::MAX accepted");
        kani::cover!(last_digit == b'6', "exact u64::MAX + 1 rejected");

        // Any 21-digit canonical decimal integer (leading digit '1'..='9') strictly overflows u64.
        let mut buf21 = [b'0'; 21];
        let mut idx = 0usize;
        while idx < 21 {
            let d: u8 = kani::any();
            if idx == 0 {
                kani::assume((b'1'..=b'9').contains(&d));
            } else {
                kani::assume(d.is_ascii_digit());
            }
            buf21[idx] = d;
            idx += 1;
        }
        assert_eq!(
            WireCounter::parse_bytes(&buf21),
            Err(ProtoError::InvalidCounter)
        );
    }

    #[kani::proof]
    #[kani::unwind(8)]
    fn kani_receipt_window_monotonic_and_bounded() {
        let cap: u16 = kani::any();
        kani::assume(cap >= 1 && cap <= 4);
        let Ok(mut tracker) = ReceiptWindowTracker::new(cap) else {
            return;
        };

        let mut idx = 0u8;
        while idx < 6 {
            let do_submit: bool = kani::any();
            let seq: u64 = kani::any();
            kani::assume(seq <= 8);
            if do_submit {
                let _ = tracker.submit(WireCounter::new(seq));
            } else {
                let _ = tracker.acknowledge(WireCounter::new(seq));
            }
            assert!(tracker.acked_through().value() <= tracker.highest_submitted().value());
            assert!(tracker.outstanding_count() <= u64::from(cap));
            idx += 1;
        }
        kani::cover!(
            tracker.outstanding_count() == u64::from(cap),
            "window reached exact ceiling"
        );
        kani::cover!(
            tracker.acked_through().value() > 0 && tracker.outstanding_count() == 0,
            "window drained cleanly"
        );
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;

    fn sample_digest(byte: u8) -> Sha512Digest {
        Sha512Digest::from_bytes([byte; 64])
    }

    fn base_hello() -> AgentHello {
        AgentHello {
            agent_id: "agent-01".to_string(),
            tenant_id: "tenant-a".to_string(),
            protocol_train: 1,
            transport_bindings: vec![TransportBinding::H2GrpcV1, TransportBinding::H3MunioGrpcV1],
            schema_versions: vec!["1.0".to_string(), "1.1".to_string()],
            capabilities: vec!["cas.read".to_string(), "work.watch".to_string()],
            critical_extensions: vec!["ext.core".to_string()],
            offered_crypto_profiles: vec![
                CryptoProfile::HybridDefenseInDepth,
                CryptoProfile::Cnsa2_0,
            ],
            offered_envelope_suites: vec![
                EnvelopeSuite::Mne3X25519MlKem768Hqc3,
                EnvelopeSuite::Mne2X25519MlKem768,
                EnvelopeSuite::Cnsa2MlKem1024Aes256Gcm,
            ],
            offered_signature_suites: vec![
                SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
                SignatureSuite::Mns2Ed25519MlDsa65,
                SignatureSuite::Cnsa2MlDsa87,
                SignatureSuite::Cnsa2MlDsa87Slh256s,
            ],
            key_set_epoch: 5,
            requested_limits: AgentWireLimits::normative_defaults(),
        }
    }

    fn base_peer() -> AuthenticatedPeerIdentity {
        AuthenticatedPeerIdentity {
            tenant_id: "tenant-a".to_string(),
            agent_id: "agent-01".to_string(),
        }
    }

    fn base_policy() -> NegotiationPolicy {
        NegotiationPolicy {
            session_id: "sess-01".to_string(),
            min_protocol_train: 1,
            max_protocol_train: 2,
            min_key_set_epoch: 3,
            current_key_set_epoch: 10,
            admitted_bindings: vec![TransportBinding::H3MunioGrpcV1, TransportBinding::H2GrpcV1],
            supported_schema_versions: vec!["1.1".to_string(), "1.0".to_string()],
            supported_capabilities: vec!["work.watch".to_string(), "attest.tpm".to_string()],
            supported_critical_extensions: vec!["ext.core".to_string()],
            active_profile: CryptoProfile::HybridDefenseInDepth,
            selected_envelope_suite: EnvelopeSuite::Mne3X25519MlKem768Hqc3,
            selected_signature_suite: SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            profile_exception_ref: None,
            profile_selection_ref: None,
            tenant_quota: AgentWireLimits::normative_defaults(),
        }
    }

    #[test]
    fn wire_counter_strict_decimal_and_checked_arithmetic() {
        assert_eq!(WireCounter::ZERO.value(), 0);
        assert_eq!(WireCounter::parse("0"), Ok(WireCounter::new(0)));
        assert_eq!(WireCounter::new(0).to_decimal_string(), "0");
        assert_eq!(
            WireCounter::parse("18446744073709551615"),
            Ok(WireCounter::new(u64::MAX))
        );
        assert_eq!(alloc::format!("{}", WireCounter::new(42)), "42");
        assert_eq!(WireCounter::new(5).checked_next(), Ok(WireCounter::new(6)));
        assert_eq!(
            WireCounter::new(u64::MAX).checked_next(),
            Err(ProtoError::InvalidCounter)
        );
        assert_eq!(
            WireCounter::new(10).checked_add(5),
            Ok(WireCounter::new(15))
        );
        assert_eq!(
            WireCounter::new(u64::MAX).checked_add(1),
            Err(ProtoError::InvalidCounter)
        );

        for invalid in [
            "",
            "00",
            "01",
            "+1",
            "-1",
            " 1",
            "1 ",
            "1a",
            "18446744073709551616",
        ] {
            assert_eq!(WireCounter::parse(invalid), Err(ProtoError::InvalidCounter));
        }
    }

    #[test]
    fn session_negotiation_covers_all_crypto_profiles_and_policy_gates() {
        let hello = base_hello();
        let peer = base_peer();
        let policy = base_policy();

        // 0. Authenticated identity binding rejects tenant or agent spoofing.
        let mut wrong_tenant_peer = peer.clone();
        wrong_tenant_peer.tenant_id = "tenant-b".to_string();
        assert_eq!(
            negotiate_agent_session(&hello, &wrong_tenant_peer, &policy),
            Err(ProtoError::ProtocolIncompatible {
                reason: "authenticated_identity_mismatch"
            })
        );
        let mut wrong_agent_peer = peer.clone();
        wrong_agent_peer.agent_id = "agent-99".to_string();
        assert_eq!(
            negotiate_agent_session(&hello, &wrong_agent_peer, &policy),
            Err(ProtoError::ProtocolIncompatible {
                reason: "authenticated_identity_mismatch"
            })
        );

        // 1. Hybrid full-diversity (mns3 + mne3, no exception ref).
        let neg = negotiate_agent_session(&hello, &peer, &policy);
        assert!(neg.is_ok());
        if let Ok(n) = neg {
            assert_eq!(n.tenant_id, "tenant-a");
            assert_eq!(n.agent_id, "agent-01");
            assert_eq!(n.transport_binding, TransportBinding::H3MunioGrpcV1);
            assert_eq!(n.assurance_label, AssuranceLabel::FullDiversity);
            assert_eq!(n.negotiated_schema_versions, vec!["1.1", "1.0"]);
            assert_eq!(n.negotiated_capabilities, vec!["work.watch"]);
            assert_eq!(n.negotiated_critical_extensions, vec!["ext.core"]);
            assert_eq!(n.profile_exception_ref, None);
            assert_eq!(
                n.validate(policy.min_key_set_epoch, policy.current_key_set_epoch),
                Ok(())
            );
        }

        // 2. Hybrid full-diversity with unexpected exception ref -> rejected.
        let mut bad_unexpected = policy.clone();
        bad_unexpected.profile_exception_ref = Some(sample_digest(1));
        assert_eq!(
            negotiate_agent_session(&hello, &peer, &bad_unexpected),
            Err(ProtoError::CryptoPolicyViolation {
                reason: "unexpected_profile_exception_ref"
            })
        );

        // 3. Hybrid reduced-diversity requires signed profile_exception_ref.
        let mut reduced = policy.clone();
        reduced.selected_envelope_suite = EnvelopeSuite::Mne2X25519MlKem768;
        assert_eq!(
            negotiate_agent_session(&hello, &peer, &reduced),
            Err(ProtoError::CryptoPolicyViolation {
                reason: "missing_profile_exception_ref"
            })
        );
        reduced.profile_exception_ref = Some(sample_digest(2));
        let neg_reduced = negotiate_agent_session(&hello, &peer, &reduced);
        assert!(neg_reduced.is_ok());
        if let Ok(n) = neg_reduced {
            assert_eq!(n.assurance_label, AssuranceLabel::ReducedDiversity);
            assert_eq!(n.profile_exception_ref, Some(sample_digest(2)));
        }

        // 4. CNSA 2.0 single-family & hash-hedged require profile_selection_ref and forbid exception_ref.
        let mut cnsa = policy.clone();
        cnsa.active_profile = CryptoProfile::Cnsa2_0;
        cnsa.selected_envelope_suite = EnvelopeSuite::Cnsa2MlKem1024Aes256Gcm;
        cnsa.selected_signature_suite = SignatureSuite::Cnsa2MlDsa87;
        assert_eq!(
            negotiate_agent_session(&hello, &peer, &cnsa),
            Err(ProtoError::CryptoPolicyViolation {
                reason: "missing_profile_selection_ref"
            })
        );
        cnsa.profile_selection_ref = Some(sample_digest(3));
        if let Ok(n) = negotiate_agent_session(&hello, &peer, &cnsa) {
            assert_eq!(n.assurance_label, AssuranceLabel::CnsaSingleFamily);
        }
        cnsa.selected_signature_suite = SignatureSuite::Cnsa2MlDsa87Slh256s;
        if let Ok(n) = negotiate_agent_session(&hello, &peer, &cnsa) {
            assert_eq!(n.assurance_label, AssuranceLabel::CnsaHashHedged);
        }
        cnsa.profile_exception_ref = Some(sample_digest(4));
        assert_eq!(
            negotiate_agent_session(&hello, &peer, &cnsa),
            Err(ProtoError::CryptoPolicyViolation {
                reason: "unexpected_profile_exception_ref"
            })
        );

        // 5. Cross-profile mixing rejected.
        let mut mixed = policy.clone();
        mixed.selected_signature_suite = SignatureSuite::Cnsa2MlDsa87;
        assert_eq!(
            negotiate_agent_session(&hello, &peer, &mixed),
            Err(ProtoError::CryptoPolicyViolation {
                reason: "cross_profile_suite_mixing"
            })
        );

        // 6. Unknown critical extension, train floor, epoch floor, unoffered suite, schema mismatch.
        let mut bad_ext = hello.clone();
        bad_ext.critical_extensions.push("ext.future".to_string());
        assert_eq!(
            negotiate_agent_session(&bad_ext, &peer, &policy),
            Err(ProtoError::UnknownCriticalExtension(
                "ext.future".to_string()
            ))
        );

        let mut bad_train = hello.clone();
        bad_train.protocol_train = 0;
        assert_eq!(
            negotiate_agent_session(&bad_train, &peer, &policy),
            Err(ProtoError::ProtocolIncompatible {
                reason: "protocol_train_out_of_range"
            })
        );

        let mut bad_epoch = hello.clone();
        bad_epoch.key_set_epoch = 2;
        assert_eq!(
            negotiate_agent_session(&bad_epoch, &peer, &policy),
            Err(ProtoError::ProtocolIncompatible {
                reason: "key_set_epoch_below_floor"
            })
        );

        let mut future_epoch = hello.clone();
        future_epoch.key_set_epoch = policy.current_key_set_epoch + 1;
        assert_eq!(
            negotiate_agent_session(&future_epoch, &peer, &policy),
            Err(ProtoError::ProtocolIncompatible {
                reason: "key_set_epoch_above_current"
            })
        );
        let mut max_epoch = hello.clone();
        max_epoch.key_set_epoch = u64::MAX;
        assert_eq!(
            negotiate_agent_session(&max_epoch, &peer, &policy),
            Err(ProtoError::ProtocolIncompatible {
                reason: "key_set_epoch_above_current"
            })
        );
        let mut floor_epoch = hello.clone();
        floor_epoch.key_set_epoch = policy.min_key_set_epoch;
        assert!(negotiate_agent_session(&floor_epoch, &peer, &policy).is_ok());
        let mut current_epoch = hello.clone();
        current_epoch.key_set_epoch = policy.current_key_set_epoch;
        assert!(negotiate_agent_session(&current_epoch, &peer, &policy).is_ok());

        let mut bad_schema = hello.clone();
        bad_schema.schema_versions = vec!["9.0".to_string()];
        assert_eq!(
            negotiate_agent_session(&bad_schema, &peer, &policy),
            Err(ProtoError::ProtocolIncompatible {
                reason: "no_compatible_schema_version"
            })
        );

        let mut no_suite = hello.clone();
        no_suite.offered_signature_suites = vec![SignatureSuite::Mns2Ed25519MlDsa65];
        assert_eq!(
            negotiate_agent_session(&no_suite, &peer, &policy),
            Err(ProtoError::CryptoPolicyViolation {
                reason: "signature_suite_not_offered"
            })
        );

        // 7. Clamping agent requested_limits to tenant quota (including control <= message).
        let mut tight_quota = policy;
        tight_quota.tenant_quota.max_message_bytes = 512 * 1024;
        tight_quota.tenant_quota.max_control_bytes = 256 * 1024;
        tight_quota.tenant_quota.max_concurrent_work_streams = 2;
        let clamped = negotiate_agent_session(&hello, &peer, &tight_quota);
        assert!(clamped.is_ok());
        if let Ok(n) = clamped {
            assert_eq!(n.effective_limits.max_message_bytes, 512 * 1024);
            assert_eq!(n.effective_limits.max_control_bytes, 256 * 1024);
            assert_eq!(n.effective_limits.max_concurrent_work_streams, 2);
        }
    }

    #[test]
    fn work_streams_receipt_window_and_relay_hop_guards() {
        // WorkStreamTracker.
        assert_eq!(
            WorkStreamTracker::new(0),
            Err(ProtoError::LimitExceeded {
                limit: "max_concurrent_work_streams"
            })
        );
        if let Ok(mut ws) = WorkStreamTracker::new(2) {
            assert_eq!(ws.max_streams(), 2);
            assert_eq!(ws.open_stream("s1"), Ok(()));
            assert_eq!(
                ws.open_stream("s1"),
                Err(ProtoError::ProtocolIncompatible {
                    reason: "duplicate_work_stream"
                })
            );
            assert_eq!(ws.open_stream("s2"), Ok(()));
            assert_eq!(ws.active_count(), 2);
            assert_eq!(
                ws.open_stream("s3"),
                Err(ProtoError::LimitExceeded {
                    limit: "max_concurrent_work_streams"
                })
            );
            assert!(ws.close_stream("s1"));
            assert!(!ws.close_stream("s1"));
            assert_eq!(ws.open_stream("s3"), Ok(()));
        }

        // ReceiptWindowTracker.
        assert_eq!(
            ReceiptWindowTracker::new(0),
            Err(ProtoError::LimitExceeded {
                limit: "max_outstanding_receipts"
            })
        );
        if let Ok(mut rw) = ReceiptWindowTracker::new(2) {
            assert_eq!(
                rw.submit(WireCounter::new(2)),
                Err(ProtoError::InvalidCounter)
            );
            assert_eq!(rw.submit(WireCounter::new(1)), Ok(()));
            assert_eq!(rw.submit(WireCounter::new(2)), Ok(()));
            assert_eq!(rw.outstanding_count(), 2);
            assert_eq!(
                rw.submit(WireCounter::new(3)),
                Err(ProtoError::LimitExceeded {
                    limit: "max_outstanding_receipts"
                })
            );
            assert_eq!(
                rw.acknowledge(WireCounter::new(3)),
                Err(ProtoError::InvalidCounter)
            );
            assert_eq!(rw.acknowledge(WireCounter::new(1)), Ok(()));
            assert_eq!(
                rw.acknowledge(WireCounter::new(0)),
                Err(ProtoError::InvalidCounter)
            );
            assert_eq!(rw.outstanding_count(), 1);
            assert_eq!(rw.submit(WireCounter::new(3)), Ok(()));
            assert_eq!(rw.highest_submitted(), WireCounter::new(3));
            assert_eq!(rw.acked_through(), WireCounter::new(1));
        }

        // RelayHopEnvelope.
        assert_eq!(
            RelayHopEnvelope::new(0),
            Err(ProtoError::LimitExceeded {
                limit: "max_relay_hops"
            })
        );
        if let Ok(mut env) = RelayHopEnvelope::new(2) {
            assert_eq!(env.record_hop("relay-a"), Ok(()));
            assert_eq!(
                env.record_hop("relay-a"),
                Err(ProtoError::RelayLoopDetected("relay-a".to_string()))
            );
            assert_eq!(env.record_hop("relay-b"), Ok(()));
            assert_eq!(env.hop_count(), 2);
            assert_eq!(env.visited_relays(), &["relay-a", "relay-b"]);
            assert_eq!(
                env.record_hop("relay-c"),
                Err(ProtoError::RelayHopLimitExceeded { hops: 3, limit: 2 })
            );
        }
    }

    #[test]
    fn session_validation_and_boundary_error_paths() {
        let hello = base_hello();
        let peer = base_peer();
        let policy = base_policy();
        let oversized = "k".repeat(MAX_FIELD_STRING_BYTES + 1);

        // AuthenticatedPeerIdentity::validate error paths.
        let mut bad_peer = peer.clone();
        bad_peer.tenant_id.clear();
        assert_eq!(
            bad_peer.validate(),
            Err(ProtoError::MissingRequiredField { field: "tenant_id" })
        );
        bad_peer = peer.clone();
        bad_peer.agent_id = oversized.clone();
        assert_eq!(
            bad_peer.validate(),
            Err(ProtoError::LimitExceeded { limit: "agent_id" })
        );

        // AgentHello::validate error paths (including collection ceilings and duplicates).
        let mut h = hello.clone();
        h.agent_id.clear();
        assert_eq!(
            h.validate(),
            Err(ProtoError::MissingRequiredField { field: "agent_id" })
        );
        h.agent_id = oversized.clone();
        assert_eq!(
            h.validate(),
            Err(ProtoError::LimitExceeded { limit: "agent_id" })
        );
        h = hello.clone();
        h.transport_bindings.clear();
        assert_eq!(
            h.validate(),
            Err(ProtoError::MissingRequiredField {
                field: "transport_bindings"
            })
        );
        h = hello.clone();
        h.transport_bindings = vec![TransportBinding::H2GrpcV1; MAX_HELLO_TRANSPORT_BINDINGS + 1];
        assert_eq!(
            h.validate(),
            Err(ProtoError::LimitExceeded {
                limit: "transport_bindings"
            })
        );
        h = hello.clone();
        h.transport_bindings = vec![TransportBinding::H2GrpcV1, TransportBinding::H2GrpcV1];
        assert_eq!(
            h.validate(),
            Err(ProtoError::ProtocolIncompatible {
                reason: "duplicate_transport_binding"
            })
        );
        h = hello.clone();
        h.schema_versions.clear();
        assert_eq!(
            h.validate(),
            Err(ProtoError::MissingRequiredField {
                field: "schema_versions"
            })
        );
        h = hello.clone();
        h.schema_versions = (0..=MAX_HELLO_SCHEMA_VERSIONS)
            .map(|i| alloc::format!("s{i}"))
            .collect();
        assert_eq!(
            h.validate(),
            Err(ProtoError::LimitExceeded {
                limit: "schema_versions"
            })
        );
        h = hello.clone();
        h.schema_versions = vec!["1.0".to_string(), "1.0".to_string()];
        assert_eq!(
            h.validate(),
            Err(ProtoError::ProtocolIncompatible {
                reason: "duplicate_schema_version"
            })
        );
        h = hello.clone();
        h.capabilities = (0..=MAX_HELLO_CAPABILITIES)
            .map(|i| alloc::format!("c{i}"))
            .collect();
        assert_eq!(
            h.validate(),
            Err(ProtoError::LimitExceeded {
                limit: "capabilities"
            })
        );
        h = hello.clone();
        h.capabilities = vec!["cap.a".to_string(), "cap.a".to_string()];
        assert_eq!(
            h.validate(),
            Err(ProtoError::ProtocolIncompatible {
                reason: "duplicate_capability"
            })
        );
        h = hello.clone();
        h.offered_crypto_profiles.clear();
        assert_eq!(
            h.validate(),
            Err(ProtoError::MissingRequiredField {
                field: "offered_crypto_profiles"
            })
        );
        h = hello.clone();
        h.offered_crypto_profiles =
            vec![CryptoProfile::HybridDefenseInDepth; MAX_HELLO_CRYPTO_PROFILES + 1];
        assert_eq!(
            h.validate(),
            Err(ProtoError::LimitExceeded {
                limit: "offered_crypto_profiles"
            })
        );
        h = hello.clone();
        h.offered_crypto_profiles = vec![
            CryptoProfile::HybridDefenseInDepth,
            CryptoProfile::HybridDefenseInDepth,
        ];
        assert_eq!(
            h.validate(),
            Err(ProtoError::ProtocolIncompatible {
                reason: "duplicate_crypto_profile"
            })
        );
        h = hello.clone();
        h.offered_envelope_suites.clear();
        assert_eq!(
            h.validate(),
            Err(ProtoError::MissingRequiredField {
                field: "offered_envelope_suites"
            })
        );
        h = hello.clone();
        h.offered_envelope_suites =
            vec![EnvelopeSuite::Mne3X25519MlKem768Hqc3; MAX_HELLO_ENVELOPE_SUITES + 1];
        assert_eq!(
            h.validate(),
            Err(ProtoError::LimitExceeded {
                limit: "offered_envelope_suites"
            })
        );
        h = hello.clone();
        h.offered_envelope_suites = vec![
            EnvelopeSuite::Mne3X25519MlKem768Hqc3,
            EnvelopeSuite::Mne3X25519MlKem768Hqc3,
        ];
        assert_eq!(
            h.validate(),
            Err(ProtoError::ProtocolIncompatible {
                reason: "duplicate_envelope_suite"
            })
        );
        h = hello.clone();
        h.offered_signature_suites.clear();
        assert_eq!(
            h.validate(),
            Err(ProtoError::MissingRequiredField {
                field: "offered_signature_suites"
            })
        );
        h = hello.clone();
        h.offered_signature_suites =
            vec![SignatureSuite::Mns3Ed25519MlDsa65Slh192s; MAX_HELLO_SIGNATURE_SUITES + 1];
        assert_eq!(
            h.validate(),
            Err(ProtoError::LimitExceeded {
                limit: "offered_signature_suites"
            })
        );
        h = hello.clone();
        h.offered_signature_suites = vec![
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
        ];
        assert_eq!(
            h.validate(),
            Err(ProtoError::ProtocolIncompatible {
                reason: "duplicate_signature_suite"
            })
        );
        h = hello.clone();
        h.critical_extensions = (0..=MAX_CRITICAL_EXTENSIONS)
            .map(|i| alloc::format!("e{i}"))
            .collect();
        assert_eq!(
            h.validate(),
            Err(ProtoError::LimitExceeded {
                limit: "critical_extensions"
            })
        );
        h = hello.clone();
        h.critical_extensions = vec!["e1".to_string(), "e1".to_string()];
        assert_eq!(
            h.validate(),
            Err(ProtoError::ProtocolIncompatible {
                reason: "duplicate_critical_extension"
            })
        );
        h = hello.clone();
        h.capabilities = vec![String::new()];
        assert_eq!(
            h.validate(),
            Err(ProtoError::MissingRequiredField {
                field: "capabilities"
            })
        );

        // NegotiationPolicy::validate_and_derive_assurance error paths (including ceilings & duplicates).
        let mut p = policy.clone();
        p.min_protocol_train = 5;
        p.max_protocol_train = 2;
        assert_eq!(
            p.validate_and_derive_assurance(),
            Err(ProtoError::ProtocolIncompatible {
                reason: "inverted_protocol_train_range"
            })
        );
        p = policy.clone();
        p.min_key_set_epoch = 11;
        p.current_key_set_epoch = 10;
        assert_eq!(
            p.validate_and_derive_assurance(),
            Err(ProtoError::ProtocolIncompatible {
                reason: "inverted_key_set_epoch_range"
            })
        );
        p = policy.clone();
        p.admitted_bindings.clear();
        assert_eq!(
            p.validate_and_derive_assurance(),
            Err(ProtoError::ProtocolIncompatible {
                reason: "no_admitted_transport_bindings"
            })
        );
        p = policy.clone();
        p.admitted_bindings = vec![TransportBinding::H2GrpcV1, TransportBinding::H2GrpcV1];
        assert_eq!(
            p.validate_and_derive_assurance(),
            Err(ProtoError::ProtocolIncompatible {
                reason: "duplicate_transport_binding"
            })
        );
        p = policy.clone();
        p.supported_schema_versions.clear();
        assert_eq!(
            p.validate_and_derive_assurance(),
            Err(ProtoError::ProtocolIncompatible {
                reason: "no_supported_schema_versions"
            })
        );
        p = policy.clone();
        p.supported_capabilities = (0..=MAX_HELLO_CAPABILITIES)
            .map(|i| alloc::format!("sc{i}"))
            .collect();
        assert_eq!(
            p.validate_and_derive_assurance(),
            Err(ProtoError::LimitExceeded {
                limit: "supported_capabilities"
            })
        );

        // AgentNegotiation::validate error paths.
        if let Ok(base_neg) = negotiate_agent_session(&hello, &peer, &policy) {
            let floor = policy.min_key_set_epoch;
            let current = policy.current_key_set_epoch;
            let mut n = base_neg.clone();
            n.tenant_id.clear();
            assert_eq!(
                n.validate(floor, current),
                Err(ProtoError::MissingRequiredField { field: "tenant_id" })
            );
            let mut n2 = base_neg.clone();
            n2.agent_id.clear();
            assert_eq!(
                n2.validate(floor, current),
                Err(ProtoError::MissingRequiredField { field: "agent_id" })
            );
            assert_eq!(
                base_neg.validate(current + 1, current),
                Err(ProtoError::ProtocolIncompatible {
                    reason: "inverted_key_set_epoch_range"
                })
            );
            let mut n_low_epoch = base_neg.clone();
            n_low_epoch.key_set_epoch = floor - 1;
            assert_eq!(
                n_low_epoch.validate(floor, current),
                Err(ProtoError::ProtocolIncompatible {
                    reason: "key_set_epoch_below_floor"
                })
            );
            let mut n_hi_epoch = base_neg.clone();
            n_hi_epoch.key_set_epoch = current + 1;
            assert_eq!(
                n_hi_epoch.validate(floor, current),
                Err(ProtoError::ProtocolIncompatible {
                    reason: "key_set_epoch_above_current"
                })
            );
            let mut n_max_epoch = base_neg.clone();
            n_max_epoch.key_set_epoch = u64::MAX;
            assert_eq!(
                n_max_epoch.validate(floor, current),
                Err(ProtoError::ProtocolIncompatible {
                    reason: "key_set_epoch_above_current"
                })
            );
            let mut n_exact_floor = base_neg.clone();
            n_exact_floor.key_set_epoch = floor;
            assert_eq!(n_exact_floor.validate(floor, floor), Ok(()));
            let mut n_exact_current = base_neg.clone();
            n_exact_current.key_set_epoch = current;
            assert_eq!(n_exact_current.validate(floor, current), Ok(()));
            let mut n3 = base_neg.clone();
            n3.negotiated_schema_versions.clear();
            assert_eq!(
                n3.validate(floor, current),
                Err(ProtoError::ProtocolIncompatible {
                    reason: "empty_negotiated_schemas"
                })
            );
            let mut bad_label = base_neg;
            bad_label.assurance_label = AssuranceLabel::ReducedDiversity;
            assert_eq!(
                bad_label.validate(floor, current),
                Err(ProtoError::CryptoPolicyViolation {
                    reason: "assurance_label_mismatch"
                })
            );
        }

        // Reduced diversity via signature suite (mns2 + mne3), inapplicable profile_selection_ref
        // on hybrid-defense-in-depth, and CNSA cross-profile mixing.
        assert_eq!(
            derive_and_validate_crypto_assurance(
                CryptoProfile::HybridDefenseInDepth,
                EnvelopeSuite::Mne3X25519MlKem768Hqc3,
                SignatureSuite::Mns2Ed25519MlDsa65,
                Some(&sample_digest(9)),
                None,
            ),
            Ok(AssuranceLabel::ReducedDiversity)
        );
        assert_eq!(
            derive_and_validate_crypto_assurance(
                CryptoProfile::HybridDefenseInDepth,
                EnvelopeSuite::Mne3X25519MlKem768Hqc3,
                SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
                None,
                Some(&sample_digest(10)),
            ),
            Err(ProtoError::CryptoPolicyViolation {
                reason: "unexpected_profile_selection_ref"
            })
        );
        assert_eq!(
            derive_and_validate_crypto_assurance(
                CryptoProfile::HybridDefenseInDepth,
                EnvelopeSuite::Mne2X25519MlKem768,
                SignatureSuite::Mns2Ed25519MlDsa65,
                Some(&sample_digest(9)),
                Some(&sample_digest(10)),
            ),
            Err(ProtoError::CryptoPolicyViolation {
                reason: "unexpected_profile_selection_ref"
            })
        );
        let mut p_with_sel = policy.clone();
        p_with_sel.profile_selection_ref = Some(sample_digest(10));
        assert_eq!(
            p_with_sel.validate_and_derive_assurance(),
            Err(ProtoError::CryptoPolicyViolation {
                reason: "unexpected_profile_selection_ref"
            })
        );
        if let Ok(mut neg_with_sel) = negotiate_agent_session(&hello, &peer, &policy) {
            neg_with_sel.profile_selection_ref = Some(sample_digest(10));
            assert_eq!(
                neg_with_sel.validate(policy.min_key_set_epoch, policy.current_key_set_epoch),
                Err(ProtoError::CryptoPolicyViolation {
                    reason: "unexpected_profile_selection_ref"
                })
            );
        }
        assert_eq!(
            derive_and_validate_crypto_assurance(
                CryptoProfile::Cnsa2_0,
                EnvelopeSuite::Mne3X25519MlKem768Hqc3,
                SignatureSuite::Cnsa2MlDsa87,
                None,
                Some(&sample_digest(9)),
            ),
            Err(ProtoError::CryptoPolicyViolation {
                reason: "cross_profile_suite_mixing"
            })
        );

        // negotiate_agent_session: train above max, profile_not_offered, envelope_suite_not_offered.
        let mut h_hi = hello.clone();
        h_hi.protocol_train = 99;
        assert_eq!(
            negotiate_agent_session(&h_hi, &peer, &policy),
            Err(ProtoError::ProtocolIncompatible {
                reason: "protocol_train_out_of_range"
            })
        );
        let mut h_no_prof = hello.clone();
        h_no_prof.offered_crypto_profiles = vec![CryptoProfile::Cnsa2_0];
        assert_eq!(
            negotiate_agent_session(&h_no_prof, &peer, &policy),
            Err(ProtoError::CryptoPolicyViolation {
                reason: "profile_not_offered"
            })
        );
        let mut h_no_env = hello.clone();
        h_no_env.offered_envelope_suites = vec![EnvelopeSuite::Mne2X25519MlKem768];
        assert_eq!(
            negotiate_agent_session(&h_no_env, &peer, &policy),
            Err(ProtoError::CryptoPolicyViolation {
                reason: "envelope_suite_not_offered"
            })
        );

        // Tracker upper bounds & idempotent acknowledge.
        assert_eq!(
            WorkStreamTracker::new(crate::limits::HARD_MAX_CONCURRENT_WORK_STREAMS + 1),
            Err(ProtoError::LimitExceeded {
                limit: "max_concurrent_work_streams"
            })
        );
        assert_eq!(
            ReceiptWindowTracker::new(crate::limits::HARD_MAX_OUTSTANDING_RECEIPTS + 1),
            Err(ProtoError::LimitExceeded {
                limit: "max_outstanding_receipts"
            })
        );
        if let Ok(mut rw) = ReceiptWindowTracker::new(2) {
            assert_eq!(rw.submit(WireCounter::new(1)), Ok(()));
            assert_eq!(rw.acknowledge(WireCounter::new(1)), Ok(()));
            // Idempotent re-acknowledge accepted.
            assert_eq!(rw.acknowledge(WireCounter::new(1)), Ok(()));
        }
        assert_eq!(
            RelayHopEnvelope::new(crate::limits::HARD_MAX_RELAY_HOPS + 1),
            Err(ProtoError::LimitExceeded {
                limit: "max_relay_hops"
            })
        );
        if let Ok(mut env) = RelayHopEnvelope::new(2) {
            assert_eq!(
                env.record_hop(""),
                Err(ProtoError::MissingRequiredField { field: "relay_id" })
            );
            assert_eq!(
                env.record_hop(&oversized),
                Err(ProtoError::LimitExceeded { limit: "relay_id" })
            );
        }
    }

    #[test]
    fn negotiation_exact_boundaries_succeed() {
        let mut hello = base_hello();
        let peer = base_peer();
        let mut policy = base_policy();
        let exts: Vec<String> = (0..MAX_CRITICAL_EXTENSIONS)
            .map(|i| alloc::format!("ext-{i}"))
            .collect();
        hello.critical_extensions = exts.clone();
        policy.supported_critical_extensions = exts;
        let schemas: Vec<String> = (0..MAX_HELLO_SCHEMA_VERSIONS)
            .map(|i| alloc::format!("1.{i}"))
            .collect();
        hello.schema_versions = schemas.clone();
        policy.supported_schema_versions = schemas;
        let caps: Vec<String> = (0..MAX_HELLO_CAPABILITIES)
            .map(|i| alloc::format!("cap.{i}"))
            .collect();
        hello.capabilities = caps.clone();
        policy.supported_capabilities = caps;
        policy.min_protocol_train = 1;
        policy.max_protocol_train = 1;
        hello.protocol_train = 1;
        policy.min_key_set_epoch = 42;
        policy.current_key_set_epoch = 42;
        hello.key_set_epoch = 42;
        policy.session_id = "s".repeat(MAX_FIELD_STRING_BYTES);

        let neg = negotiate_agent_session(&hello, &peer, &policy);
        assert!(neg.is_ok());
        if let Ok(n) = neg {
            assert_eq!(n.protocol_train, 1);
            assert_eq!(n.key_set_epoch, 42);
            assert_eq!(n.session_id.len(), MAX_FIELD_STRING_BYTES);
            assert_eq!(
                n.negotiated_schema_versions.len(),
                MAX_HELLO_SCHEMA_VERSIONS
            );
            assert_eq!(n.negotiated_capabilities.len(), MAX_HELLO_CAPABILITIES);
            assert_eq!(
                n.negotiated_critical_extensions.len(),
                MAX_CRITICAL_EXTENSIONS
            );
            assert_eq!(
                n.verify_against_hello(
                    &hello,
                    policy.min_key_set_epoch,
                    policy.current_key_set_epoch
                ),
                Ok(())
            );
        }

        // Exact max_len succeeds in validate_unique_bounded; max_len + 1 fails with LimitExceeded.
        assert_eq!(
            validate_unique_bounded(&[1u8, 2, 3], 3, "items", "dup"),
            Ok(())
        );
        assert_eq!(
            validate_unique_bounded(&[1u8, 2, 3, 4], 3, "items", "dup"),
            Err(ProtoError::LimitExceeded { limit: "items" })
        );
    }

    #[test]
    fn agent_negotiation_validate_enforces_schema_and_capability_collections() {
        let hello = base_hello();
        let peer = base_peer();
        let policy = base_policy();
        let floor = policy.min_key_set_epoch;
        let current = policy.current_key_set_epoch;
        let base_neg = match negotiate_agent_session(&hello, &peer, &policy) {
            Ok(n) => n,
            Err(_) => return,
        };
        assert_eq!(base_neg.validate(floor, current), Ok(()));

        // Empty negotiated_capabilities remains valid.
        let mut empty_caps = base_neg.clone();
        empty_caps.negotiated_capabilities.clear();
        assert_eq!(empty_caps.validate(floor, current), Ok(()));

        let overlong = "x".repeat(MAX_FIELD_STRING_BYTES + 1);

        // Schema collection: empty item, duplicate, overlong, and > MAX_HELLO_SCHEMA_VERSIONS.
        let mut empty_schema_entry = base_neg.clone();
        empty_schema_entry.negotiated_schema_versions = vec![String::new()];
        assert_eq!(
            empty_schema_entry.validate(floor, current),
            Err(ProtoError::MissingRequiredField {
                field: "negotiated_schema_versions"
            })
        );

        let mut dup_schema = base_neg.clone();
        dup_schema.negotiated_schema_versions = vec!["1.0".to_string(), "1.0".to_string()];
        assert_eq!(
            dup_schema.validate(floor, current),
            Err(ProtoError::ProtocolIncompatible {
                reason: "duplicate_negotiated_schema_version"
            })
        );

        let mut long_schema = base_neg.clone();
        long_schema.negotiated_schema_versions = vec![overlong.clone()];
        assert_eq!(
            long_schema.validate(floor, current),
            Err(ProtoError::LimitExceeded {
                limit: "negotiated_schema_versions"
            })
        );

        let mut too_many_schemas = base_neg.clone();
        too_many_schemas.negotiated_schema_versions = (0..=MAX_HELLO_SCHEMA_VERSIONS)
            .map(|i| alloc::format!("1.{i}"))
            .collect();
        assert_eq!(
            too_many_schemas.validate(floor, current),
            Err(ProtoError::LimitExceeded {
                limit: "negotiated_schema_versions"
            })
        );

        // Capability collection: empty item, duplicate, overlong, and > MAX_HELLO_CAPABILITIES.
        let mut empty_cap_entry = base_neg.clone();
        empty_cap_entry.negotiated_capabilities = vec![String::new()];
        assert_eq!(
            empty_cap_entry.validate(floor, current),
            Err(ProtoError::MissingRequiredField {
                field: "negotiated_capabilities"
            })
        );

        let mut dup_cap = base_neg.clone();
        dup_cap.negotiated_capabilities = vec!["cap.a".to_string(), "cap.a".to_string()];
        assert_eq!(
            dup_cap.validate(floor, current),
            Err(ProtoError::ProtocolIncompatible {
                reason: "duplicate_negotiated_capability"
            })
        );

        let mut long_cap = base_neg.clone();
        long_cap.negotiated_capabilities = vec![overlong];
        assert_eq!(
            long_cap.validate(floor, current),
            Err(ProtoError::LimitExceeded {
                limit: "negotiated_capabilities"
            })
        );

        let mut too_many_caps = base_neg.clone();
        too_many_caps.negotiated_capabilities = (0..=MAX_HELLO_CAPABILITIES)
            .map(|i| alloc::format!("cap.{i}"))
            .collect();
        assert_eq!(
            too_many_caps.validate(floor, current),
            Err(ProtoError::LimitExceeded {
                limit: "negotiated_capabilities"
            })
        );

        // Critical extensions collection: empty vec valid; empty entry, duplicate, unsorted,
        // overlong, and > MAX_CRITICAL_EXTENSIONS rejected.
        let mut empty_exts = base_neg.clone();
        empty_exts.negotiated_critical_extensions.clear();
        assert_eq!(empty_exts.validate(floor, current), Ok(()));

        let mut empty_ext_entry = base_neg.clone();
        empty_ext_entry.negotiated_critical_extensions = vec![String::new()];
        assert_eq!(
            empty_ext_entry.validate(floor, current),
            Err(ProtoError::MissingRequiredField {
                field: "negotiated_critical_extensions"
            })
        );

        let mut dup_ext = base_neg.clone();
        dup_ext.negotiated_critical_extensions = vec!["ext.a".to_string(), "ext.a".to_string()];
        assert_eq!(
            dup_ext.validate(floor, current),
            Err(ProtoError::ProtocolIncompatible {
                reason: "duplicate_negotiated_critical_extension"
            })
        );

        let mut unsorted_ext = base_neg.clone();
        unsorted_ext.negotiated_critical_extensions =
            vec!["ext.b".to_string(), "ext.a".to_string()];
        assert_eq!(
            unsorted_ext.validate(floor, current),
            Err(ProtoError::ProtocolIncompatible {
                reason: "unsorted_negotiated_critical_extensions"
            })
        );

        let mut long_ext = base_neg.clone();
        long_ext.negotiated_critical_extensions = vec!["z".repeat(MAX_FIELD_STRING_BYTES + 1)];
        assert_eq!(
            long_ext.validate(floor, current),
            Err(ProtoError::LimitExceeded {
                limit: "negotiated_critical_extensions"
            })
        );

        let mut too_many_exts = base_neg;
        too_many_exts.negotiated_critical_extensions = (0..=MAX_CRITICAL_EXTENSIONS)
            .map(|i| alloc::format!("ext.{i:02}"))
            .collect();
        assert_eq!(
            too_many_exts.validate(floor, current),
            Err(ProtoError::LimitExceeded {
                limit: "negotiated_critical_extensions"
            })
        );
    }

    #[test]
    fn agent_negotiation_verify_against_hello_enforces_all_offer_bindings() {
        let hello = base_hello();
        let peer = base_peer();
        let policy = base_policy();
        let floor = policy.min_key_set_epoch;
        let current = policy.current_key_set_epoch;
        let base_neg = match negotiate_agent_session(&hello, &peer, &policy) {
            Ok(n) => n,
            Err(_) => return,
        };
        assert_eq!(
            base_neg.verify_against_hello(&hello, floor, current),
            Ok(())
        );

        // Invalid hello fails first.
        let mut invalid_hello = hello.clone();
        invalid_hello.agent_id.clear();
        assert_eq!(
            base_neg.verify_against_hello(&invalid_hello, floor, current),
            Err(ProtoError::MissingRequiredField { field: "agent_id" })
        );

        // Invalid negotiation (e.g., epoch below floor) fails before offer checks.
        let mut below_floor = base_neg.clone();
        below_floor.key_set_epoch = floor - 1;
        assert_eq!(
            below_floor.verify_against_hello(&hello, floor, current),
            Err(ProtoError::ProtocolIncompatible {
                reason: "key_set_epoch_below_floor"
            })
        );

        // Mismatched tenant_id.
        let mut wrong_tenant = base_neg.clone();
        wrong_tenant.tenant_id = "tenant-other".to_string();
        assert_eq!(
            wrong_tenant.verify_against_hello(&hello, floor, current),
            Err(ProtoError::ProtocolIncompatible {
                reason: "authenticated_identity_mismatch"
            })
        );

        // Mismatched agent_id.
        let mut wrong_agent = base_neg.clone();
        wrong_agent.agent_id = "agent-other".to_string();
        assert_eq!(
            wrong_agent.verify_against_hello(&hello, floor, current),
            Err(ProtoError::ProtocolIncompatible {
                reason: "authenticated_identity_mismatch"
            })
        );

        // Mismatched protocol_train.
        let mut wrong_train = base_neg.clone();
        wrong_train.protocol_train = hello.protocol_train + 1;
        assert_eq!(
            wrong_train.verify_against_hello(&hello, floor, current),
            Err(ProtoError::ProtocolIncompatible {
                reason: "protocol_train_mismatch"
            })
        );

        // Mismatched key_set_epoch (still within floor..=current so self.validate() passes).
        let mut wrong_epoch = base_neg.clone();
        wrong_epoch.key_set_epoch = floor;
        assert_ne!(wrong_epoch.key_set_epoch, hello.key_set_epoch);
        assert_eq!(
            wrong_epoch.verify_against_hello(&hello, floor, current),
            Err(ProtoError::ProtocolIncompatible {
                reason: "key_set_epoch_mismatch"
            })
        );

        // Unoffered transport_binding.
        let mut h2_only_hello = hello.clone();
        h2_only_hello.transport_bindings = vec![TransportBinding::H2GrpcV1];
        assert_eq!(base_neg.transport_binding, TransportBinding::H3MunioGrpcV1);
        assert_eq!(
            base_neg.verify_against_hello(&h2_only_hello, floor, current),
            Err(ProtoError::ProtocolIncompatible {
                reason: "transport_binding_not_offered"
            })
        );

        // Unoffered crypto_profile (internally consistent CNSA 2.0 negotiation vs hybrid-only hello).
        let mut hybrid_only_hello = hello.clone();
        hybrid_only_hello.offered_crypto_profiles = vec![CryptoProfile::HybridDefenseInDepth];
        let mut cnsa_neg = base_neg.clone();
        cnsa_neg.crypto_profile = CryptoProfile::Cnsa2_0;
        cnsa_neg.envelope_suite = EnvelopeSuite::Cnsa2MlKem1024Aes256Gcm;
        cnsa_neg.signature_suite = SignatureSuite::Cnsa2MlDsa87;
        cnsa_neg.assurance_label = AssuranceLabel::CnsaSingleFamily;
        cnsa_neg.profile_exception_ref = None;
        cnsa_neg.profile_selection_ref = Some(Sha512Digest::from_bytes([0x44u8; 64]));
        assert_eq!(cnsa_neg.validate(floor, current), Ok(()));
        assert_eq!(
            cnsa_neg.verify_against_hello(&hybrid_only_hello, floor, current),
            Err(ProtoError::CryptoPolicyViolation {
                reason: "profile_not_offered"
            })
        );

        // Unoffered envelope_suite (internally consistent ReducedDiversity with Mne2 vs Mne3-only hello).
        let mut mne3_only_hello = hello.clone();
        mne3_only_hello.offered_envelope_suites = vec![EnvelopeSuite::Mne3X25519MlKem768Hqc3];
        let mut unoffered_env = base_neg.clone();
        unoffered_env.envelope_suite = EnvelopeSuite::Mne2X25519MlKem768;
        unoffered_env.assurance_label = AssuranceLabel::ReducedDiversity;
        unoffered_env.profile_exception_ref = Some(Sha512Digest::from_bytes([0x55u8; 64]));
        assert_eq!(unoffered_env.validate(floor, current), Ok(()));
        assert_eq!(
            unoffered_env.verify_against_hello(&mne3_only_hello, floor, current),
            Err(ProtoError::CryptoPolicyViolation {
                reason: "envelope_suite_not_offered"
            })
        );

        // Unoffered signature_suite (internally consistent ReducedDiversity with Mns2 vs Mns3-only hello).
        let mut mns3_only_hello = hello.clone();
        mns3_only_hello.offered_signature_suites = vec![SignatureSuite::Mns3Ed25519MlDsa65Slh192s];
        let mut unoffered_sig = base_neg.clone();
        unoffered_sig.signature_suite = SignatureSuite::Mns2Ed25519MlDsa65;
        unoffered_sig.assurance_label = AssuranceLabel::ReducedDiversity;
        unoffered_sig.profile_exception_ref = Some(Sha512Digest::from_bytes([0x66u8; 64]));
        assert_eq!(unoffered_sig.validate(floor, current), Ok(()));
        assert_eq!(
            unoffered_sig.verify_against_hello(&mns3_only_hello, floor, current),
            Err(ProtoError::CryptoPolicyViolation {
                reason: "signature_suite_not_offered"
            })
        );

        // Unoffered negotiated schema version.
        let mut extra_schema = base_neg.clone();
        extra_schema
            .negotiated_schema_versions
            .push("9.9".to_string());
        assert_eq!(
            extra_schema.verify_against_hello(&hello, floor, current),
            Err(ProtoError::ProtocolIncompatible {
                reason: "negotiated_schema_not_offered"
            })
        );

        // Unoffered negotiated capability.
        let mut extra_cap = base_neg.clone();
        extra_cap
            .negotiated_capabilities
            .push("cap.unoffered".to_string());
        assert_eq!(
            extra_cap.verify_against_hello(&hello, floor, current),
            Err(ProtoError::ProtocolIncompatible {
                reason: "negotiated_capability_not_offered"
            })
        );

        // Critical extensions acknowledgment: omitted, subset, extra, substituted, and
        // multi-extension unsorted hello canonicalized to sorted acknowledgment.
        let mut omitted_ext = base_neg.clone();
        omitted_ext.negotiated_critical_extensions.clear();
        assert_eq!(
            omitted_ext.verify_against_hello(&hello, floor, current),
            Err(ProtoError::ProtocolIncompatible {
                reason: "negotiated_critical_extensions_mismatch"
            })
        );

        let mut extra_ext = base_neg.clone();
        extra_ext.negotiated_critical_extensions =
            vec!["ext.core".to_string(), "ext.extra".to_string()];
        assert_eq!(
            extra_ext.verify_against_hello(&hello, floor, current),
            Err(ProtoError::ProtocolIncompatible {
                reason: "negotiated_critical_extensions_mismatch"
            })
        );

        let mut wrong_ext = base_neg.clone();
        wrong_ext.negotiated_critical_extensions = vec!["ext.other".to_string()];
        assert_eq!(
            wrong_ext.verify_against_hello(&hello, floor, current),
            Err(ProtoError::ProtocolIncompatible {
                reason: "negotiated_critical_extensions_mismatch"
            })
        );

        let mut multi_hello = hello.clone();
        multi_hello.critical_extensions = vec!["ext.zeta".to_string(), "ext.alpha".to_string()];
        let mut multi_policy = policy.clone();
        multi_policy.supported_critical_extensions =
            vec!["ext.alpha".to_string(), "ext.zeta".to_string()];
        let multi_neg = negotiate_agent_session(&multi_hello, &peer, &multi_policy);
        assert!(multi_neg.is_ok());
        if let Ok(mut mn) = multi_neg {
            assert_eq!(
                mn.negotiated_critical_extensions,
                vec!["ext.alpha", "ext.zeta"]
            );
            assert_eq!(
                mn.verify_against_hello(&multi_hello, floor, current),
                Ok(())
            );
            // Dropping one required extension fails verification.
            mn.negotiated_critical_extensions = vec!["ext.alpha".to_string()];
            assert_eq!(
                mn.verify_against_hello(&multi_hello, floor, current),
                Err(ProtoError::ProtocolIncompatible {
                    reason: "negotiated_critical_extensions_mismatch"
                })
            );
        }

        // effective_limits exceeding hello.requested_limits.
        let mut widened_limits = base_neg;
        let mut tighter_hello = hello;
        tighter_hello.requested_limits.max_message_bytes =
            widened_limits.effective_limits.max_message_bytes - 1;
        assert_eq!(
            widened_limits.verify_against_hello(&tighter_hello, floor, current),
            Err(ProtoError::LimitExceeded {
                limit: "quota_max_message_bytes"
            })
        );
        widened_limits.effective_limits.max_message_bytes =
            tighter_hello.requested_limits.max_message_bytes;
        assert_eq!(
            widened_limits.verify_against_hello(&tighter_hello, floor, current),
            Ok(())
        );
    }

    #[test]
    fn negotiation_exposes_profile_bound_digest_admission_policy() {
        let hello = base_hello();
        let peer = base_peer();
        let mut hybrid_policy = base_policy();
        hybrid_policy.active_profile = CryptoProfile::HybridDefenseInDepth;
        let hybrid = negotiate_agent_session(&hello, &peer, &hybrid_policy);
        assert!(hybrid.is_ok());
        if let Ok(neg) = hybrid {
            assert_eq!(
                neg.admitted_digest_algorithms(),
                &[DigestAlgorithm::Sha256, DigestAlgorithm::Sha512]
            );
            assert!(neg.admits_digest_algorithm(DigestAlgorithm::Sha256));
            assert!(neg.admits_digest_algorithm(DigestAlgorithm::Sha512));
            assert_eq!(neg.default_digest_algorithm(), DigestAlgorithm::Sha256);
        }

        let mut cnsa_policy = base_policy();
        cnsa_policy.active_profile = CryptoProfile::Cnsa2_0;
        cnsa_policy.selected_envelope_suite = EnvelopeSuite::Cnsa2MlKem1024Aes256Gcm;
        cnsa_policy.selected_signature_suite = SignatureSuite::Cnsa2MlDsa87;
        cnsa_policy.profile_selection_ref = Some(sample_digest(7));
        let cnsa = negotiate_agent_session(&hello, &peer, &cnsa_policy);
        assert!(cnsa.is_ok());
        if let Ok(neg) = cnsa {
            assert_eq!(neg.admitted_digest_algorithms(), &[DigestAlgorithm::Sha512]);
            assert!(!neg.admits_digest_algorithm(DigestAlgorithm::Sha256));
            assert!(neg.admits_digest_algorithm(DigestAlgorithm::Sha512));
            assert_eq!(neg.default_digest_algorithm(), DigestAlgorithm::Sha512);
        }
    }

    #[test]
    fn session_and_relay_errors_bound_stored_and_debug_diagnostics() {
        let mut hello = base_hello();
        let peer = base_peer();
        let policy = base_policy();
        let long_multibyte = "€".repeat(80); // 240 UTF-8 bytes > MAX_DIAGNOSTIC_VALUE_BYTES (128).
        assert!(long_multibyte.len() <= MAX_FIELD_STRING_BYTES);

        hello.critical_extensions = vec![long_multibyte.clone()];
        let ext_err = negotiate_agent_session(&hello, &peer, &policy);
        assert!(
            matches!(ext_err, Err(ProtoError::UnknownCriticalExtension(_))),
            "expected bounded UnknownCriticalExtension, got {ext_err:?}"
        );
        if let Err(ProtoError::UnknownCriticalExtension(ref stored)) = ext_err {
            assert!(stored.len() <= crate::error::MAX_DIAGNOSTIC_VALUE_BYTES);
            assert!(stored.ends_with("..."));
            let dbg = alloc::format!("{ext_err:?}");
            assert!(dbg.len() < long_multibyte.len());
        }

        let env_res = RelayHopEnvelope::new(2);
        assert!(env_res.is_ok());
        if let Ok(mut env) = env_res {
            assert_eq!(env.record_hop(&long_multibyte), Ok(()));
            let loop_err = env.record_hop(&long_multibyte);
            assert!(
                matches!(loop_err, Err(ProtoError::RelayLoopDetected(_))),
                "expected bounded RelayLoopDetected, got {loop_err:?}"
            );
            if let Err(ProtoError::RelayLoopDetected(ref stored)) = loop_err {
                assert!(stored.len() <= crate::error::MAX_DIAGNOSTIC_VALUE_BYTES);
                assert!(stored.ends_with("..."));
                let dbg = alloc::format!("{loop_err:?}");
                assert!(dbg.len() < long_multibyte.len());
            }
        }
    }
}
