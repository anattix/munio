//! Signer-independent canonical `AuthorizationSubject`, typed `ExecutionWindow`, and per-human
//! `ApproverAttestation`.
//!
//! Every approver commits to the exact same SHA-512 digest `H = sha512(MCJ-1(AuthorizationSubject))`.
//! The subject cryptographically binds the concrete [`SignatureDomain`] (`TenantAuthorization` or
//! `TrustRootUpdate`) so distinct authorization domains never share a subject digest. Signer
//! identity is never a member of [`AuthorizationSubject`]; instead each human signs an
//! [`ApproverAttestation`] carrying `subject_digest = H`, their enrolled composite `key_id`,
//! `signer_principal_id`, and `enrollment_binding_digest`.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use munio_contracts::digest::{Sha256Digest, Sha512Digest};
use munio_contracts::ids::{PrincipalId, TenantId, is_canonical_identifier};
use munio_contracts::mcj1::{JsonValue, MCJ1_MAX_SAFE_INT, parse as parse_mcj1};
use munio_crypto::digest::try_sha512;
use munio_crypto::registry::{AssuranceLabel, SignatureDomain};
use munio_kernel::quorum::MAX_QUORUM_APPROVERS;

use crate::error::ApproverError;

/// Normative schema version for [`AuthorizationSubject`].
pub const AUTHORIZATION_SUBJECT_SCHEMA_VERSION: &str = "0.1";

/// Normative default signature domain wire string for standard tenant authorizations.
pub const AUTHORIZATION_SUBJECT_DOMAIN: &str = "tenant-authorization";

/// Normative attestation domain bound inside every [`ApproverAttestation`].
pub const APPROVER_ATTESTATION_DOMAIN: &str = "munio/auth01/approver/01";

/// Maximum bounded length for ceremony nonces and approval reference identifiers.
pub const MAX_CEREMONY_TOKEN_LEN: usize = 256;

/// Maximum bounded count of content digests or approval references inside a subject.
pub const MAX_SUBJECT_LIST_ITEMS: usize = 256;

/// Impact classification governing whether independent hardware quorum authorization is required.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ImpactClass {
    /// Read-only observation with no state mutation.
    Observe,
    /// Routine bounded change below high-impact quorum threshold.
    StandardChange,
    /// Disruptive state transition (reboots, service restarts, ring rollouts).
    DisruptiveChange,
    /// Destructive state transition (pruning, data erasure, provisioning wipe).
    Destructive,
    /// Privileged access elevation or credential grant.
    PrivilegedAccess,
    /// Trust root, profile, revocation, or custody policy mutation.
    TrustChange,
}

impl ImpactClass {
    /// Canonical lowercase wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Observe => "observe",
            Self::StandardChange => "standard-change",
            Self::DisruptiveChange => "disruptive-change",
            Self::Destructive => "destructive",
            Self::PrivilegedAccess => "privileged-access",
            Self::TrustChange => "trust-change",
        }
    }

    /// Parse from canonical wire representation.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "observe" => Some(Self::Observe),
            "standard-change" => Some(Self::StandardChange),
            "disruptive-change" => Some(Self::DisruptiveChange),
            "destructive" => Some(Self::Destructive),
            "privileged-access" => Some(Self::PrivilegedAccess),
            "trust-change" => Some(Self::TrustChange),
            _ => None,
        }
    }

    /// Return `true` if this impact class mandates independent tenant hardware quorum approval.
    #[must_use]
    pub const fn requires_tenant_quorum(self) -> bool {
        matches!(
            self,
            Self::DisruptiveChange | Self::Destructive | Self::PrivilegedAccess | Self::TrustChange
        )
    }
}

impl fmt::Display for ImpactClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Authority scope bound inside an [`AuthorizationSubject`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AuthorityScope {
    /// Multi-tenant server authority scope.
    Tenant,
    /// Site-scoped tenant authority.
    Site,
    /// Offline self-mode local tenant authority.
    OfflineSelf,
}

impl AuthorityScope {
    /// Canonical wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tenant => "tenant",
            Self::Site => "site",
            Self::OfflineSelf => "offline-self",
        }
    }

    /// Parse from canonical wire string.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "tenant" => Some(Self::Tenant),
            "site" => Some(Self::Site),
            "offline-self" => Some(Self::OfflineSelf),
            _ => None,
        }
    }
}

impl fmt::Display for AuthorityScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// M-of-N distinct-human quorum specification enforcing `1 <= m <= n <= MAX_QUORUM_APPROVERS`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct QuorumSpec {
    m: usize,
    n: usize,
}

impl QuorumSpec {
    /// Construct a validated `m`-of-`n` quorum specification.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::InvalidPolicy`] if `m == 0`, `m > n`, or `n > MAX_QUORUM_APPROVERS`.
    pub const fn new(m: usize, n: usize) -> Result<Self, ApproverError> {
        if m == 0 {
            return Err(ApproverError::InvalidPolicy("quorum m must be at least 1"));
        }
        if m > n {
            return Err(ApproverError::InvalidPolicy(
                "impossible quorum: m exceeds eligible human count n",
            ));
        }
        if n > MAX_QUORUM_APPROVERS {
            return Err(ApproverError::InvalidPolicy(
                "quorum n exceeds maximum approver bound",
            ));
        }
        Ok(Self { m, n })
    }

    /// Required distinct verified human approvers (`M`).
    #[must_use]
    pub const fn required(self) -> usize {
        self.m
    }

    /// Total distinct eligible enrolled human approvers (`N`).
    #[must_use]
    pub const fn eligible(self) -> usize {
        self.n
    }
}

/// Typed half-open scheduled execution window `[start_unix_secs, end_unix_secs)` parsed from a
/// compiled plan's `execution_window` field and enforced by executors during quorum verification
/// and consumption (distinct from the subject's `issued_at`/`expires_at` approval validity).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ExecutionWindow {
    start_unix_secs: u64,
    end_unix_secs: u64,
    window_id: Option<String>,
}

impl ExecutionWindow {
    /// Construct a validated half-open execution window `[start_unix_secs, end_unix_secs)`.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::InvalidSubject`] if `start_unix_secs >= end_unix_secs`, if either
    /// bound exceeds the MCJ-1 safe integer range, or if `window_id` is `Some` and not a canonical
    /// identifier.
    pub fn new(
        start_unix_secs: u64,
        end_unix_secs: u64,
        window_id: Option<String>,
    ) -> Result<Self, ApproverError> {
        if start_unix_secs >= end_unix_secs {
            return Err(ApproverError::InvalidSubject(
                "execution_window end_unix_secs must be strictly greater than start_unix_secs",
            ));
        }
        let _ = checked_mcj1_u64(start_unix_secs)?;
        let _ = checked_mcj1_u64(end_unix_secs)?;
        if let Some(ref id) = window_id
            && !is_canonical_identifier(id)
        {
            return Err(ApproverError::InvalidSubject(
                "execution_window window_id must be a canonical identifier",
            ));
        }
        Ok(Self {
            start_unix_secs,
            end_unix_secs,
            window_id,
        })
    }

    /// Inclusive start timestamp (seconds since Unix epoch).
    #[must_use]
    pub const fn start_unix_secs(&self) -> u64 {
        self.start_unix_secs
    }

    /// Exclusive end timestamp (seconds since Unix epoch).
    #[must_use]
    pub const fn end_unix_secs(&self) -> u64 {
        self.end_unix_secs
    }

    /// Optional canonical window identifier.
    #[must_use]
    pub fn window_id(&self) -> Option<&str> {
        self.window_id.as_deref()
    }

    /// Return `true` iff `now` falls inside the half-open window
    /// `[start_unix_secs, end_unix_secs)`.
    #[must_use]
    pub const fn contains(&self, now: u64) -> bool {
        self.start_unix_secs <= now && now < self.end_unix_secs
    }

    /// Parse a closed-schema [`ExecutionWindow`] from a plan's `execution_window` JSON value.
    ///
    /// Accepts `JsonValue::Null` (meaning no scheduled window restriction) or an object containing
    /// `start_unix_secs` (non-negative safe integer), `end_unix_secs` (non-negative safe integer),
    /// and optional `window_id` (canonical identifier string). Rejects unknown fields and invalid
    /// bounds fail-closed.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::InvalidSubject`] on any malformed type, unknown field, negative
    /// bound, or non-increasing interval.
    pub fn parse_from_json(value: &JsonValue) -> Result<Option<Self>, ApproverError> {
        match value {
            JsonValue::Null => Ok(None),
            JsonValue::Object(map) => {
                for key in map.keys() {
                    if !matches!(
                        key.as_str(),
                        "start_unix_secs" | "end_unix_secs" | "window_id"
                    ) {
                        return Err(ApproverError::InvalidSubject(
                            "execution_window contains an unrecognized field",
                        ));
                    }
                }
                let start_unix_secs = required_non_negative_u64(
                    map,
                    "start_unix_secs",
                    "execution_window missing valid non-negative start_unix_secs",
                )?;
                let end_unix_secs = required_non_negative_u64(
                    map,
                    "end_unix_secs",
                    "execution_window missing valid non-negative end_unix_secs",
                )?;
                let window_id = match map.get("window_id") {
                    None => None,
                    Some(JsonValue::String(raw)) => Some(raw.clone()),
                    Some(_) => {
                        return Err(ApproverError::InvalidSubject(
                            "execution_window window_id must be a string",
                        ));
                    }
                };
                Ok(Some(Self::new(start_unix_secs, end_unix_secs, window_id)?))
            }
            _ => Err(ApproverError::InvalidSubject(
                "execution_window must be a typed window object or null",
            )),
        }
    }

    /// Encode this execution window into its canonical [`JsonValue`] object representation.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::CanonicalEncode`] if bounds exceed MCJ-1 safe integer range.
    pub fn to_json_value(&self) -> Result<JsonValue, ApproverError> {
        let mut map = BTreeMap::new();
        map.insert(
            String::from("start_unix_secs"),
            JsonValue::Int(checked_mcj1_u64(self.start_unix_secs)?),
        );
        map.insert(
            String::from("end_unix_secs"),
            JsonValue::Int(checked_mcj1_u64(self.end_unix_secs)?),
        );
        if let Some(ref id) = self.window_id {
            map.insert(String::from("window_id"), JsonValue::String(id.clone()));
        }
        Ok(JsonValue::Object(map))
    }
}

fn required_non_negative_u64(
    map: &BTreeMap<String, JsonValue>,
    key: &'static str,
    err: &'static str,
) -> Result<u64, ApproverError> {
    let Some(JsonValue::Int(raw)) = map.get(key) else {
        return Err(ApproverError::InvalidSubject(err));
    };
    u64::try_from(*raw).map_err(|_| ApproverError::InvalidSubject(err))
}

/// Closed set of subject types that may be attested by an [`ApproverAttestation`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AttestationSubjectType {
    /// Standard high-impact plan authorization subject.
    AuthorizationSubject,
    /// Scoped reduced-diversity profile exception payload.
    ProfileException,
    /// Scoped agentless transport exception payload.
    AgentlessTransportException,
    /// Monotonic cryptographic profile selection payload.
    CryptoProfileSelection,
    /// Scoped legacy mechanism exception payload.
    LegacyMechanismException,
}

impl AttestationSubjectType {
    /// Canonical wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AuthorizationSubject => "AuthorizationSubject",
            Self::ProfileException => "ProfileException",
            Self::AgentlessTransportException => "AgentlessTransportException",
            Self::CryptoProfileSelection => "CryptoProfileSelection",
            Self::LegacyMechanismException => "LegacyMechanismException",
        }
    }

    /// Parse from canonical wire string.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "AuthorizationSubject" => Some(Self::AuthorizationSubject),
            "ProfileException" => Some(Self::ProfileException),
            "AgentlessTransportException" => Some(Self::AgentlessTransportException),
            "CryptoProfileSelection" => Some(Self::CryptoProfileSelection),
            "LegacyMechanismException" => Some(Self::LegacyMechanismException),
            _ => None,
        }
    }
}

impl fmt::Display for AttestationSubjectType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Raw construction parameters for [`AuthorizationSubject`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizationSubjectInput {
    /// Concrete signature domain bound inside the canonical subject (`TenantAuthorization` or
    /// `TrustRootUpdate`).
    pub signature_domain: SignatureDomain,
    /// Unique ceremony identifier.
    pub ceremony_id: String,
    /// Canonical logical operation identifier bound cryptographically into the subject.
    pub logical_operation: String,
    /// Fresh base64url/base64 ceremony nonce (non-empty printable ASCII without whitespace).
    pub nonce_b64: String,
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Authority scope (`tenant`, `site`, or `offline-self`).
    pub authority: AuthorityScope,
    /// SHA-256 compatibility digest of the canonical compiled plan.
    pub plan_digest: Sha256Digest,
    /// SHA-512 secure digest of the canonical compiled plan.
    pub secure_plan_digest: Sha512Digest,
    /// SHA-256 compatibility digest of the target scope.
    pub target_scope_digest: Sha256Digest,
    /// SHA-512 secure digest of the target scope.
    pub secure_scope_digest: Sha512Digest,
    /// Maximum compiler impact class of the plan.
    pub impact_class: ImpactClass,
    /// Bounded list of referenced content SHA-256 digests.
    pub content_digests: Vec<Sha256Digest>,
    /// Execution window SHA-256 digest.
    pub window_digest: Sha256Digest,
    /// Bounded list of external ticket or approval reference identifiers.
    pub approval_refs: Vec<String>,
    /// Compatibility SHA-256 revision digest of the approval policy.
    pub approval_policy_revision: Sha256Digest,
    /// Canonical principal who requested execution (never permitted to vote as approver).
    pub requester: PrincipalId,
    /// Issuance timestamp (seconds since Unix epoch, within MCJ-1 safe integer bounds).
    pub issued_at: u64,
    /// Exclusive expiry timestamp (seconds since Unix epoch, strictly greater than `issued_at`).
    pub expires_at: u64,
    /// Monotonic recovery generation counter.
    pub recovery_generation: u64,
    /// Monotonic trust epoch counter.
    pub trust_epoch: u64,
    /// Monotonic revocation epoch counter.
    pub revocation_epoch: u64,
    /// Monotonic cryptographic profile epoch counter.
    pub profile_epoch: u64,
    /// Monotonic approver key-set epoch counter.
    pub key_set_epoch: u64,
    /// Ordered required signature component algorithms for this ceremony.
    pub required_components: Vec<String>,
    /// Immutable SHA-512 digest of the pinned `ApproverSetSnapshot`.
    pub approver_set_digest: Sha512Digest,
    /// Immutable SHA-512 digest of the pinned `ApprovalPolicy`.
    pub approval_policy_digest: Sha512Digest,
    /// Required M-of-N distinct human quorum.
    pub quorum: QuorumSpec,
    /// Optional SHA-512 digest of a verified `ProfileException` (required iff `ReducedDiversity`).
    pub profile_exception_ref: Option<Sha512Digest>,
    /// Optional SHA-512 digest of a verified `CryptoProfileSelection`.
    pub profile_selection_ref: Option<Sha512Digest>,
    /// Cryptographic assurance label bound to the subject.
    pub assurance_label: AssuranceLabel,
}

/// Validated, immutable, signer-independent authorization subject.
///
/// Any change to any field (including `signature_domain`) produces a distinct canonical MCJ-1
/// encoding and SHA-512 digest, forcing a fresh hardware approval ceremony.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizationSubject {
    input: AuthorizationSubjectInput,
    canonical_bytes: Vec<u8>,
    subject_digest: Sha512Digest,
}

/// Convert `value` into a validated MCJ-1 safe integer (`0..=MCJ1_MAX_SAFE_INT`).
///
/// # Errors
///
/// Returns [`ApproverError::CanonicalEncode`] if `value` exceeds `MCJ1_MAX_SAFE_INT`.
pub fn checked_mcj1_u64(value: u64) -> Result<i64, ApproverError> {
    let as_i64 = i64::try_from(value)
        .map_err(|_| ApproverError::CanonicalEncode("counter exceeds MCJ-1 safe integer range"))?;
    if as_i64 > MCJ1_MAX_SAFE_INT {
        return Err(ApproverError::CanonicalEncode(
            "counter exceeds MCJ-1 safe integer range",
        ));
    }
    Ok(as_i64)
}

fn is_valid_token(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= MAX_CEREMONY_TOKEN_LEN
        && raw
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'\\' | b'"'))
}

impl AuthorizationSubject {
    /// Validate `input`, encode canonical MCJ-1 bytes, and compute the immutable SHA-512 subject
    /// digest `H = sha512(MCJ-1(AuthorizationSubject))`.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::InvalidSubject`] if `signature_domain` is not an authorization
    /// domain (`TenantAuthorization` or `TrustRootUpdate`), if `TrustRootUpdate` is paired with a
    /// non-`TrustChange` impact class, if any field is empty, non-canonical, exceeds bounds, has
    /// `expires_at <= issued_at`, has duplicate or empty required components, or violates
    /// assurance-label / exception-ref / profile-selection-ref coupling rules, or
    /// [`ApproverError::CanonicalEncode`] if counters exceed the MCJ-1 safe integer range.
    pub fn new(input: AuthorizationSubjectInput) -> Result<Self, ApproverError> {
        match input.signature_domain {
            SignatureDomain::TenantAuthorization => {}
            SignatureDomain::TrustRootUpdate => {
                if input.impact_class != ImpactClass::TrustChange {
                    return Err(ApproverError::InvalidSubject(
                        "trust-root-update domain requires trust-change impact_class",
                    ));
                }
            }
            _ => {
                return Err(ApproverError::InvalidSubject(
                    "signature_domain must be tenant-authorization or trust-root-update",
                ));
            }
        }
        if !is_canonical_identifier(&input.ceremony_id) {
            return Err(ApproverError::InvalidSubject(
                "ceremony_id must be a canonical identifier",
            ));
        }
        if !is_canonical_identifier(&input.logical_operation) {
            return Err(ApproverError::InvalidSubject(
                "logical_operation must be a canonical identifier",
            ));
        }
        if !is_valid_token(&input.nonce_b64) {
            return Err(ApproverError::InvalidSubject(
                "nonce_b64 must be non-empty bounded printable ASCII",
            ));
        }
        if input.tenant_id.is_nil() {
            return Err(ApproverError::InvalidSubject(
                "tenant_id cannot be the nil UUID",
            ));
        }
        if input.expires_at <= input.issued_at {
            return Err(ApproverError::InvalidSubject(
                "expires_at must be strictly greater than issued_at",
            ));
        }
        if input.content_digests.len() > MAX_SUBJECT_LIST_ITEMS {
            return Err(ApproverError::InvalidSubject(
                "content_digests exceeds bounded limit",
            ));
        }
        if input.approval_refs.len() > MAX_SUBJECT_LIST_ITEMS {
            return Err(ApproverError::InvalidSubject(
                "approval_refs exceeds bounded limit",
            ));
        }
        if input.approval_refs.iter().any(|item| !is_valid_token(item)) {
            return Err(ApproverError::InvalidSubject(
                "approval_refs contains an empty or invalid token",
            ));
        }
        if input.required_components.is_empty() {
            return Err(ApproverError::InvalidSubject(
                "required_components must be non-empty",
            ));
        }
        let mut seen_components = BTreeSet::new();
        for comp in &input.required_components {
            if !is_canonical_identifier(comp) || !seen_components.insert(comp.as_str()) {
                return Err(ApproverError::InvalidSubject(
                    "required_components must contain unique canonical algorithm identifiers",
                ));
            }
        }
        match input.assurance_label {
            AssuranceLabel::FullDiversity => {
                if input.profile_exception_ref.is_some() {
                    return Err(ApproverError::InvalidSubject(
                        "full-diversity subject cannot carry profile_exception_ref",
                    ));
                }
            }
            AssuranceLabel::ReducedDiversity => {
                if input.profile_exception_ref.is_none() {
                    return Err(ApproverError::InvalidSubject(
                        "reduced-diversity subject requires profile_exception_ref",
                    ));
                }
            }
            AssuranceLabel::CnsaSingleFamily | AssuranceLabel::CnsaHashHedged => {
                if input.profile_exception_ref.is_some() {
                    return Err(ApproverError::InvalidSubject(
                        "CNSA subject cannot carry a hybrid profile_exception_ref",
                    ));
                }
                if input.profile_selection_ref.is_none() {
                    return Err(ApproverError::InvalidSubject(
                        "CNSA subject requires profile_selection_ref",
                    ));
                }
            }
        }

        let canonical_bytes = encode_subject_mcj1(&input)?;
        let subject_digest = try_sha512(&canonical_bytes)
            .map_err(|_| ApproverError::CanonicalEncode("failed to hash authorization subject"))?;

        Ok(Self {
            input,
            canonical_bytes,
            subject_digest,
        })
    }

    /// Borrow the immutable canonical MCJ-1 UTF-8 bytes (`S = MCJ-1(AuthorizationSubject)`).
    #[must_use]
    pub fn canonical_bytes(&self) -> &[u8] {
        &self.canonical_bytes
    }

    /// Return the immutable SHA-512 subject digest (`H = sha512(S)`).
    #[must_use]
    pub const fn subject_digest(&self) -> Sha512Digest {
        self.subject_digest
    }

    /// Borrow the validated subject fields.
    #[must_use]
    pub const fn fields(&self) -> &AuthorizationSubjectInput {
        &self.input
    }
}

fn encode_subject_mcj1(input: &AuthorizationSubjectInput) -> Result<Vec<u8>, ApproverError> {
    let mut map = BTreeMap::new();
    map.insert(
        String::from("schema_version"),
        JsonValue::String(String::from(AUTHORIZATION_SUBJECT_SCHEMA_VERSION)),
    );
    map.insert(
        String::from("domain"),
        JsonValue::String(String::from(input.signature_domain.as_str())),
    );
    map.insert(
        String::from("ceremony_id"),
        JsonValue::String(input.ceremony_id.clone()),
    );
    map.insert(
        String::from("logical_operation"),
        JsonValue::String(input.logical_operation.clone()),
    );
    map.insert(
        String::from("nonce_b64"),
        JsonValue::String(input.nonce_b64.clone()),
    );
    map.insert(
        String::from("tenant_id"),
        JsonValue::String(String::from(input.tenant_id.as_str())),
    );
    map.insert(
        String::from("authority"),
        JsonValue::String(String::from(input.authority.as_str())),
    );
    map.insert(
        String::from("plan_digest"),
        JsonValue::String(format!("sha256:{}", input.plan_digest.to_hex())),
    );
    map.insert(
        String::from("secure_plan_digest"),
        JsonValue::String(format!("sha512:{}", input.secure_plan_digest.to_hex())),
    );
    map.insert(
        String::from("target_scope_digest"),
        JsonValue::String(format!("sha256:{}", input.target_scope_digest.to_hex())),
    );
    map.insert(
        String::from("secure_scope_digest"),
        JsonValue::String(format!("sha512:{}", input.secure_scope_digest.to_hex())),
    );
    map.insert(
        String::from("impact_class"),
        JsonValue::String(String::from(input.impact_class.as_str())),
    );
    map.insert(
        String::from("content_digests"),
        JsonValue::Array(
            input
                .content_digests
                .iter()
                .map(|d| JsonValue::String(format!("sha256:{}", d.to_hex())))
                .collect(),
        ),
    );
    map.insert(
        String::from("window_digest"),
        JsonValue::String(format!("sha256:{}", input.window_digest.to_hex())),
    );
    map.insert(
        String::from("approval_refs"),
        JsonValue::Array(
            input
                .approval_refs
                .iter()
                .map(|r| JsonValue::String(r.clone()))
                .collect(),
        ),
    );
    map.insert(
        String::from("approval_policy_revision"),
        JsonValue::String(format!(
            "sha256:{}",
            input.approval_policy_revision.to_hex()
        )),
    );
    map.insert(
        String::from("requester"),
        JsonValue::String(String::from(input.requester.as_str())),
    );
    map.insert(
        String::from("issued_at"),
        JsonValue::Int(checked_mcj1_u64(input.issued_at)?),
    );
    map.insert(
        String::from("expires_at"),
        JsonValue::Int(checked_mcj1_u64(input.expires_at)?),
    );
    map.insert(
        String::from("recovery_generation"),
        JsonValue::Int(checked_mcj1_u64(input.recovery_generation)?),
    );
    map.insert(
        String::from("trust_epoch"),
        JsonValue::Int(checked_mcj1_u64(input.trust_epoch)?),
    );
    map.insert(
        String::from("revocation_epoch"),
        JsonValue::Int(checked_mcj1_u64(input.revocation_epoch)?),
    );
    map.insert(
        String::from("profile_epoch"),
        JsonValue::Int(checked_mcj1_u64(input.profile_epoch)?),
    );
    map.insert(
        String::from("key_set_epoch"),
        JsonValue::Int(checked_mcj1_u64(input.key_set_epoch)?),
    );
    map.insert(
        String::from("required_components"),
        JsonValue::Array(
            input
                .required_components
                .iter()
                .map(|c| JsonValue::String(c.clone()))
                .collect(),
        ),
    );
    map.insert(
        String::from("approver_set_digest"),
        JsonValue::String(format!("sha512:{}", input.approver_set_digest.to_hex())),
    );
    map.insert(
        String::from("approval_policy_digest"),
        JsonValue::String(format!("sha512:{}", input.approval_policy_digest.to_hex())),
    );
    let mut quorum_obj = BTreeMap::new();
    quorum_obj.insert(
        String::from("m"),
        JsonValue::Int(checked_mcj1_u64(input.quorum.required() as u64)?),
    );
    quorum_obj.insert(
        String::from("n"),
        JsonValue::Int(checked_mcj1_u64(input.quorum.eligible() as u64)?),
    );
    map.insert(String::from("quorum"), JsonValue::Object(quorum_obj));
    map.insert(
        String::from("profile_exception_ref"),
        match input.profile_exception_ref {
            Some(digest) => JsonValue::String(format!("sha512:{}", digest.to_hex())),
            None => JsonValue::Null,
        },
    );
    map.insert(
        String::from("profile_selection_ref"),
        match input.profile_selection_ref {
            Some(digest) => JsonValue::String(format!("sha512:{}", digest.to_hex())),
            None => JsonValue::Null,
        },
    );
    map.insert(
        String::from("assurance_label"),
        JsonValue::String(String::from(input.assurance_label.as_str())),
    );

    let canonical = JsonValue::Object(map)
        .to_canonical_string()
        .map_err(|_| ApproverError::CanonicalEncode("failed to serialize authorization subject"))?;
    Ok(canonical.into_bytes())
}

/// Per-human attestation payload signed inside a [`munio_crypto::verify::CoSignatureEnvelope`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApproverAttestation {
    /// Subject payload type being attested.
    pub subject_type: AttestationSubjectType,
    /// Common SHA-512 digest of the canonical subject (`H`).
    pub subject_digest: Sha512Digest,
    /// Enrolled composite key-set identifier for this approver.
    pub key_id: String,
    /// Enrolled canonical human principal identifier.
    pub signer_principal_id: PrincipalId,
    /// SHA-512 digest binding the enrolled composite key-set to `signer_principal_id`.
    pub enrollment_binding_digest: Sha512Digest,
    /// SHA-512 commitment digest of the device-signed [`crate::activation::DeviceActivationAssertion`]
    /// verified alongside this attestation.
    pub activation_assertion_digest: Sha512Digest,
    /// Ceremony signing timestamp (seconds since Unix epoch, `1..=MCJ1_MAX_SAFE_INT`).
    pub signed_at_unix_secs: u64,
}

impl ApproverAttestation {
    /// Validate fields and encode canonical MCJ-1 bytes (`A = MCJ-1(ApproverAttestation)`).
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::AttestationMalformed`] if `key_id` is not a canonical identifier
    /// or `signed_at_unix_secs` is not a positive safe integer, or [`ApproverError::CanonicalEncode`]
    /// if serialization fails.
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, ApproverError> {
        if !is_canonical_identifier(&self.key_id) {
            return Err(ApproverError::AttestationMalformed(
                "key_id must be a canonical identifier",
            ));
        }
        if self.signed_at_unix_secs == 0
            || i128::from(self.signed_at_unix_secs) > i128::from(MCJ1_MAX_SAFE_INT)
        {
            return Err(ApproverError::AttestationMalformed(
                "signed_at_unix_secs must be a positive safe integer",
            ));
        }
        let signed_at_i64 = checked_mcj1_u64(self.signed_at_unix_secs)?;
        let mut map = BTreeMap::new();
        map.insert(
            String::from("attestation_domain"),
            JsonValue::String(String::from(APPROVER_ATTESTATION_DOMAIN)),
        );
        map.insert(
            String::from("subject_type"),
            JsonValue::String(String::from(self.subject_type.as_str())),
        );
        map.insert(
            String::from("subject_digest"),
            JsonValue::String(format!("sha512:{}", self.subject_digest.to_hex())),
        );
        map.insert(
            String::from("key_id"),
            JsonValue::String(self.key_id.clone()),
        );
        map.insert(
            String::from("signer_principal_id"),
            JsonValue::String(String::from(self.signer_principal_id.as_str())),
        );
        map.insert(
            String::from("enrollment_binding_digest"),
            JsonValue::String(format!(
                "sha512:{}",
                self.enrollment_binding_digest.to_hex()
            )),
        );
        map.insert(
            String::from("activation_assertion_digest"),
            JsonValue::String(format!(
                "sha512:{}",
                self.activation_assertion_digest.to_hex()
            )),
        );
        map.insert(
            String::from("signed_at_unix_secs"),
            JsonValue::Int(signed_at_i64),
        );
        let canonical = JsonValue::Object(map)
            .to_canonical_string()
            .map_err(|_| ApproverError::CanonicalEncode("failed to serialize attestation"))?;
        Ok(canonical.into_bytes())
    }

    /// Decode and strictly validate an [`ApproverAttestation`] from exact canonical MCJ-1 bytes.
    ///
    /// Rejects non-UTF-8 bytes, non-canonical JSON formatting, unknown or missing keys, wrong
    /// `attestation_domain`, unknown `subject_type`, non-canonical `key_id` or principal ID,
    /// malformed SHA-512 digests, and non-positive or out-of-range `signed_at_unix_secs`.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::AttestationMalformed`] on any structural or domain defect.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, ApproverError> {
        let text = core::str::from_utf8(bytes)
            .map_err(|_| ApproverError::AttestationMalformed("attestation is not valid UTF-8"))?;
        let parsed = parse_mcj1(text)
            .map_err(|_| ApproverError::AttestationMalformed("attestation is not valid MCJ-1"))?;
        let reencoded = parsed
            .to_canonical_string()
            .map_err(|_| ApproverError::AttestationMalformed("attestation cannot canonicalize"))?;
        if reencoded.as_bytes() != bytes {
            return Err(ApproverError::AttestationMalformed(
                "attestation bytes are not canonical MCJ-1",
            ));
        }
        let JsonValue::Object(map) = parsed else {
            return Err(ApproverError::AttestationMalformed(
                "attestation must be a JSON object",
            ));
        };
        if map.len() != 8 {
            return Err(ApproverError::AttestationMalformed(
                "attestation must contain exactly eight closed fields",
            ));
        }
        let domain = required_str(&map, "attestation_domain")?;
        if domain != APPROVER_ATTESTATION_DOMAIN {
            return Err(ApproverError::AttestationMalformed(
                "attestation_domain mismatch",
            ));
        }
        let subject_type_raw = required_str(&map, "subject_type")?;
        let subject_type = AttestationSubjectType::parse(subject_type_raw)
            .ok_or(ApproverError::AttestationMalformed("unknown subject_type"))?;
        let subject_digest = parse_prefixed_sha512(
            required_str(&map, "subject_digest")?,
            "invalid subject_digest",
        )?;
        let key_id = required_str(&map, "key_id")?;
        if !is_canonical_identifier(key_id) {
            return Err(ApproverError::AttestationMalformed(
                "key_id is not a canonical identifier",
            ));
        }
        let signer_principal_id = PrincipalId::parse(required_str(&map, "signer_principal_id")?)
            .map_err(|_| ApproverError::AttestationMalformed("invalid signer_principal_id"))?;
        let enrollment_binding_digest = parse_prefixed_sha512(
            required_str(&map, "enrollment_binding_digest")?,
            "invalid enrollment_binding_digest",
        )?;
        let activation_assertion_digest = parse_prefixed_sha512(
            required_str(&map, "activation_assertion_digest")?,
            "invalid activation_assertion_digest",
        )?;
        let signed_at_raw = match map.get("signed_at_unix_secs") {
            Some(JsonValue::Int(value)) => *value,
            _ => {
                return Err(ApproverError::AttestationMalformed(
                    "missing or non-integer signed_at_unix_secs",
                ));
            }
        };
        if signed_at_raw <= 0 {
            return Err(ApproverError::AttestationMalformed(
                "signed_at_unix_secs must be a positive safe integer",
            ));
        }
        let signed_at_unix_secs = u64::try_from(signed_at_raw)
            .map_err(|_| ApproverError::AttestationMalformed("signed_at_unix_secs out of range"))?;

        Ok(Self {
            subject_type,
            subject_digest,
            key_id: String::from(key_id),
            signer_principal_id,
            enrollment_binding_digest,
            activation_assertion_digest,
            signed_at_unix_secs,
        })
    }
}

fn parse_prefixed_sha512(raw: &str, msg: &'static str) -> Result<Sha512Digest, ApproverError> {
    let hex = raw
        .strip_prefix("sha512:")
        .ok_or(ApproverError::AttestationMalformed(msg))?;
    Sha512Digest::from_hex(hex).map_err(|_| ApproverError::AttestationMalformed(msg))
}

fn required_str<'a>(
    map: &'a BTreeMap<String, JsonValue>,
    key: &'static str,
) -> Result<&'a str, ApproverError> {
    match map.get(key) {
        Some(JsonValue::String(value)) => Ok(value.as_str()),
        _ => Err(ApproverError::AttestationMalformed(
            "missing or non-string attestation field",
        )),
    }
}
