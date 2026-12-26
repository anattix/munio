//! Length-prefixed canonical MCJ-1 IPC codec, cryptographic request authorization, replay guard,
//! and client for the privileged local host adapter.
//!
//! Designed for `munio-cli` (`self` mode) and the planned future `muniod worker` daemon entry
//! point to dispatch strictly typed, non-shell host actions to the planned future
//! `muniod host-adapter` daemon entry point (served by `munio-host`; neither `muniod` entry point
//! is shipped in this workspace yet, which currently ships the `munio` CLI binary and `xtask`):
//! - framing: `u32be` payload length + canonical MCJ-1 JSON payload, capped at
//!   [`MAX_HOST_IPC_FRAME_BYTES`] (`1 MiB`);
//! - peer ACL: enforces explicit OS peer identity (Unix UID / Windows SID) before decoding;
//! - cryptographic authorization & single-use replay protection: every request carries a
//!   [`HostIpcAuthorization`] composite co-signature envelope bound to the exact
//!   `(request_id, tenant_id, operation_id, step_id, plan_digest, action, params, validity_window)`
//!   verified via [`authorize_and_decode_request`] and consumed once in [`HostIpcReplayStore`];
//! - zero free-form shell execution: every action belongs to the closed [`TypedHostAction`] enum;
//! - missing local host adapter surfaces [`ExecutionError::CapabilityUnavailable`] (exit 7).

use alloc::borrow::ToOwned;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};
use core::time::Duration;

use munio_approver_verify::subject::checked_mcj1_u64;
use munio_contracts::digest::{DOMAIN_HOST_STEP_COMMITMENT_SHA512_TAG, Sha256Digest, Sha512Digest};
use munio_contracts::ids::{TenantId, is_canonical_identifier};
use munio_contracts::mcj1::{JsonValue, parse as parse_mcj1};
use munio_crypto::digest::{try_sha256, try_sha512, try_sha512_domain};
use munio_crypto::registry::{
    AssuranceLabel, CryptoProfile, GovernanceTrustRootBinding, PolicyDecision, SignatureDomain,
    SignatureSuite, VerifiedProfileException, VerifiedProfileSelection,
};
use munio_crypto::roles::SignatureVerifier;
use munio_crypto::verify::{
    CoSignatureEnvelope, ComponentSignature, TrustedComponentKey,
    verify_cosignature_envelope_with_policy,
};
use munio_kernel::lease::{
    DEFAULT_MAX_LEASE_DURATION_SECS, LeaseError, LeaseHorizonContext, LeaseWindow,
    validate_horizon_with_max_duration,
};

use crate::error::ExecutionError;

/// Normative wire protocol version for privileged host-adapter IPC frames.
pub const HOST_IPC_PROTOCOL_VERSION: i64 = 1;

/// Normative subject-type identifier bound into canonical host IPC authorization subjects.
pub const HOST_IPC_AUTH_SUBJECT_TYPE: &str = "munio/exec01/host-ipc-authorization/01";

/// Maximum admitted canonical MCJ-1 payload length for a single host IPC frame (`1 MiB`).
pub const MAX_HOST_IPC_FRAME_BYTES: usize = 1_048_576;

/// Incremental chunk size used when reading host IPC frame payloads from a stream (`8 KiB`).
///
/// Prevents upfront `1 MiB` heap allocations before payload bytes actually arrive.
pub const HOST_IPC_READ_CHUNK_BYTES: usize = 8_192;

/// Maximum number of sub-authorities allowed in a canonical Windows SID (`S-1-<id>(-<sub>){0,15}`).
pub const MAX_WINDOWS_SID_SUB_AUTHORITIES: usize = 15;

/// Maximum 48-bit identifier authority value in a canonical Windows SID (`2^48 - 1`).
const MAX_WINDOWS_SID_IDENTIFIER_AUTHORITY: u64 = (1_u64 << 48) - 1;

/// Maximum number of typed parameter entries in a [`TypedHostAction`].
pub const MAX_HOST_ACTION_PARAMS: usize = 64;

/// Maximum number of component signatures admitted in one [`HostIpcAuthorization`] envelope.
pub const MAX_HOST_IPC_AUTH_COMPONENTS: usize = 4;

/// Maximum byte length of a peer identity descriptor (UID string or Windows SID).
pub const MAX_PEER_ID_LEN: usize = 128;

/// Maximum permitted validity lifetime for a [`HostIpcAuthorization`] (`15` minutes).
pub const MAX_HOST_IPC_AUTH_LIFETIME_SECS: u64 = 900;

/// Closed enumeration of typed privileged host actions accepted across the host IPC boundary.
///
/// Arbitrary shell commands are intentionally absent from this enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TypedHostAction {
    /// Inspect host inventory facts and hardware/OS attributes (read-only).
    InspectFacts,
    /// Manage a declarative OS package unit (install/upgrade/remove by pinned digest).
    ManagePackage,
    /// Manage a declarative OS service state (start/stop/restart/enable/disable).
    ManageService,
    /// Write or remove a managed configuration file with pinned content digest.
    ManageFile,
    /// Apply or remove a declarative OS policy setting (registry / sysctl / defaults / PAM).
    ApplyPolicySetting,
    /// Initiate a coordinated OS reboot checkpoint.
    ScheduleReboot,
    /// Verify postconditions after an applied change or reboot.
    VerifyPostcondition,
}

impl TypedHostAction {
    /// Returns `true` for mutating host actions that alter endpoint state and therefore admit at
    /// most one execution per `(tenant_id, operation_id, step_id, lease_id, action, params_sha512)`
    /// across distinct `request_id`s within a lease lifetime.
    ///
    /// Read-only inspection and postcondition verification actions (`InspectFacts`,
    /// `VerifyPostcondition`) return `false` so legitimate multi-probe workflows may issue
    /// distinct correlated requests under the same lease.
    #[must_use]
    pub const fn is_mutating(self) -> bool {
        matches!(
            self,
            Self::ManagePackage
                | Self::ManageService
                | Self::ManageFile
                | Self::ApplyPolicySetting
                | Self::ScheduleReboot
        )
    }

    /// Canonical lowercase wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InspectFacts => "inspect-facts",
            Self::ManagePackage => "manage-package",
            Self::ManageService => "manage-service",
            Self::ManageFile => "manage-file",
            Self::ApplyPolicySetting => "apply-policy-setting",
            Self::ScheduleReboot => "schedule-reboot",
            Self::VerifyPostcondition => "verify-postcondition",
        }
    }

    /// Parse a canonical wire action string.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "inspect-facts" => Some(Self::InspectFacts),
            "manage-package" => Some(Self::ManagePackage),
            "manage-service" => Some(Self::ManageService),
            "manage-file" => Some(Self::ManageFile),
            "apply-policy-setting" => Some(Self::ApplyPolicySetting),
            "schedule-reboot" => Some(Self::ScheduleReboot),
            "verify-postcondition" => Some(Self::VerifyPostcondition),
            _ => None,
        }
    }
}

/// Encode the canonical MCJ-1 payload committed into a signed compiled plan action's
/// `host_step_commitment` metadata for a specific `(action, params)` pair.
///
/// # Errors
///
/// Returns [`ExecutionError::Validation`] if `params` exceeds [`MAX_HOST_ACTION_PARAMS`] or
/// contains a non-canonicalizable value.
pub fn encode_host_step_commitment_payload(
    action: TypedHostAction,
    params: &BTreeMap<String, JsonValue>,
) -> Result<String, ExecutionError> {
    if params.len() > MAX_HOST_ACTION_PARAMS {
        return Err(ExecutionError::Validation(
            "host step commitment params exceeds MAX_HOST_ACTION_PARAMS",
        ));
    }
    let mut root = BTreeMap::new();
    root.insert(
        String::from("version"),
        JsonValue::Int(HOST_IPC_PROTOCOL_VERSION),
    );
    root.insert(
        String::from("action"),
        JsonValue::String(action.as_str().to_owned()),
    );
    root.insert(String::from("params"), JsonValue::Object(params.clone()));
    JsonValue::Object(root)
        .to_canonical_string()
        .map_err(|_| ExecutionError::Validation("failed to canonicalize host step commitment"))
}

/// Compute the domain-separated SHA-512 commitment binding a specific [`TypedHostAction`] and its
/// canonical MCJ-1 `params` map into an authenticated [`munio_contracts::plan::PlanAction`].
///
/// # Producer Boundary
///
/// `munio-kernel` is pure `#![no_std]`, IO-free, and hash-free, so it intentionally does not
/// compute cryptographic digests. The control-plane plan producer / compiler composition layer
/// (planned for subsequent `munio-app` / `munio-server` crates, not yet wired in this workspace)
/// that assembles host-targeted [`munio_contracts::plan::CompiledPlan`] actions MUST invoke
/// [`attach_host_step_commitment_metadata`] (which calls this helper and
/// [`format_host_step_commitment_metadata`]) outside `munio-kernel`, and validate every
/// host-targeted action with [`require_host_step_commitment_metadata`] before plan hashing and
/// approver signing. Privileged host-adapter re-verification (`munio-host`) refuses any host
/// action lacking a matching signed commitment fail-closed.
///
/// # Errors
///
/// Returns [`ExecutionError::Validation`] if `params` cannot be canonicalized or
/// [`ExecutionError::CryptoProfileUnavailable`] if domain hashing fails.
pub fn compute_host_step_commitment(
    action: TypedHostAction,
    params: &BTreeMap<String, JsonValue>,
) -> Result<Sha512Digest, ExecutionError> {
    let payload = encode_host_step_commitment_payload(action, params)?;
    try_sha512_domain(DOMAIN_HOST_STEP_COMMITMENT_SHA512_TAG, payload.as_bytes()).map_err(|_| {
        ExecutionError::CryptoProfileUnavailable {
            limit_id: None,
            reason: "host step commitment SHA-512 hashing failed",
        }
    })
}

/// Format a [`Sha512Digest`] host step commitment as the canonical `PlanAction.extra_fields`
/// metadata value (`"sha512:<128-char lowercase hex>"`) stored under
/// [`crate::work_item::HOST_STEP_COMMITMENT_KEY`] by the control-plane plan producer before plan
/// hashing and approver signing.
#[must_use]
pub fn format_host_step_commitment_metadata(digest: Sha512Digest) -> JsonValue {
    JsonValue::String(format!("sha512:{}", digest.to_hex()))
}

/// Compute and attach the canonical `host_step_commitment` metadata entry
/// (`"sha512:<128-char lowercase hex>"`) into a `PlanAction.extra_fields` map for a host-targeted
/// `(action, params)` pair.
///
/// Intended for control-plane plan-composition producers (planned for `munio-app` / `munio-server`
/// outside `#![no_std]` `munio-kernel`) to populate `PlanAction.extra_fields` before plan hashing
/// and approver signing.
///
/// # Errors
///
/// Returns [`ExecutionError::Validation`] if `params` cannot be canonicalized or
/// [`ExecutionError::CryptoProfileUnavailable`] if domain hashing fails.
pub fn attach_host_step_commitment_metadata(
    extra_fields: &mut BTreeMap<String, JsonValue>,
    action: TypedHostAction,
    params: &BTreeMap<String, JsonValue>,
) -> Result<Sha512Digest, ExecutionError> {
    let digest = compute_host_step_commitment(action, params)?;
    extra_fields.insert(
        crate::work_item::HOST_STEP_COMMITMENT_KEY.to_owned(),
        format_host_step_commitment_metadata(digest),
    );
    Ok(digest)
}

/// Pre-signing validation gate requiring a syntactically valid `host_step_commitment` metadata
/// entry (`"sha512:<128-char lowercase hex>"`) inside `PlanAction.extra_fields`.
///
/// Control-plane plan-composition producers (`munio-app` / `munio-server`) MUST invoke this gate
/// on every host-targeted plan action prior to plan hashing and approver signing so missing or
/// malformed commitments are rejected before signature minting rather than failing only at
/// host-adapter re-verification time.
///
/// # Errors
///
/// Returns [`ExecutionError::Validation`] if [`crate::work_item::HOST_STEP_COMMITMENT_KEY`] is
/// missing, non-string, lacks the `"sha512:"` prefix, or does not contain 128 lowercase hex
/// characters.
pub fn require_host_step_commitment_metadata(
    extra_fields: &BTreeMap<String, JsonValue>,
) -> Result<Sha512Digest, ExecutionError> {
    let Some(raw) = extra_fields.get(crate::work_item::HOST_STEP_COMMITMENT_KEY) else {
        return Err(ExecutionError::Validation(
            "host_step_commitment metadata is required on host-targeted plan actions",
        ));
    };
    let JsonValue::String(s) = raw else {
        return Err(ExecutionError::Validation(
            "host_step_commitment must be a string",
        ));
    };
    let hex = s.strip_prefix("sha512:").ok_or(ExecutionError::Validation(
        "host_step_commitment must be prefixed with sha512:",
    ))?;
    Sha512Digest::from_hex(hex)
        .map_err(|_| ExecutionError::Validation("host_step_commitment has invalid SHA-512 hex"))
}

/// Validated canonical Windows Security Identifier (`S-1-...`).
///
/// Constructible exclusively via [`WindowsSid::parse`] so untrusted callers cannot bypass SID
/// grammar validation:
///
/// ```compile_fail
/// use munio_execution::host_ipc::WindowsSid;
///
/// fn cannot_forge() {
///     let _ = WindowsSid(String::from("not-a-sid"));
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WindowsSid(String);

fn is_canonical_decimal(part: &str) -> bool {
    let bytes = part.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    if bytes.len() > 1 && bytes[0] == b'0' {
        return false;
    }
    bytes.iter().all(u8::is_ascii_digit)
}

impl WindowsSid {
    /// Parse and validate a canonical Windows security identifier (`S-1-<id_auth>(-<sub_auth>){0,15}`).
    ///
    /// Enforces canonical decimal components (no leading zeros except `"0"`), a 48-bit identifier
    /// authority (`<= 2^48 - 1`), and at most [`MAX_WINDOWS_SID_SUB_AUTHORITIES`] (`15`) `u32`
    /// sub-authorities.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Validation`] if `sid` is empty, exceeds [`MAX_PEER_ID_LEN`], or
    /// does not match the canonical Windows SID grammar.
    pub fn parse(sid: String) -> Result<Self, ExecutionError> {
        let Some(rest) = sid.strip_prefix("S-1-") else {
            return Err(ExecutionError::Validation(
                "windows_sid must be a canonical S-1-... security identifier",
            ));
        };
        if sid.len() > MAX_PEER_ID_LEN || rest.is_empty() {
            return Err(ExecutionError::Validation(
                "windows_sid must be a canonical S-1-... security identifier",
            ));
        }
        let mut parts = rest.split('-');
        let id_auth_raw = parts.next().unwrap_or("");
        if !is_canonical_decimal(id_auth_raw) {
            return Err(ExecutionError::Validation(
                "windows_sid identifier authority must be canonical decimal",
            ));
        }
        let id_auth = id_auth_raw.parse::<u64>().map_err(|_| {
            ExecutionError::Validation("windows_sid identifier authority exceeds 48-bit range")
        })?;
        if id_auth > MAX_WINDOWS_SID_IDENTIFIER_AUTHORITY {
            return Err(ExecutionError::Validation(
                "windows_sid identifier authority exceeds 48-bit range",
            ));
        }
        let mut sub_count = 0usize;
        for sub_raw in parts {
            sub_count += 1;
            if sub_count > MAX_WINDOWS_SID_SUB_AUTHORITIES {
                return Err(ExecutionError::Validation(
                    "windows_sid exceeds maximum 15 sub-authorities",
                ));
            }
            if !is_canonical_decimal(sub_raw) || sub_raw.parse::<u32>().is_err() {
                return Err(ExecutionError::Validation(
                    "windows_sid sub-authorities must be canonical u32 decimals",
                ));
            }
        }
        Ok(Self(sid))
    }

    /// Borrow the canonical SID string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Operating-system peer credential presented on the local Unix domain socket or Windows named pipe.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PeerIdentity {
    /// POSIX numeric UID and GID obtained via `SO_PEERCRED` / `LOCAL_PEERCRED`.
    Unix {
        /// Effective peer UID.
        uid: u32,
        /// Effective peer GID.
        gid: u32,
    },
    /// Validated Windows security identifier (SID) obtained from the named-pipe client token.
    WindowsSid(WindowsSid),
}

impl PeerIdentity {
    /// Construct a validated [`PeerIdentity::WindowsSid`].
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Validation`] if `sid` is not a canonical `S-1-...` identifier.
    pub fn windows_sid(sid: String) -> Result<Self, ExecutionError> {
        Ok(Self::WindowsSid(WindowsSid::parse(sid)?))
    }
}

/// Explicit per-executor allowlist ACL governing which local OS peer identities may invoke the
/// host adapter on behalf of each canonical `executor_id`.
///
/// Membership is evaluated by exact [`PeerIdentity`] equality: for Unix domain sockets, both the
/// effective `uid` and effective `gid` pair must match an allowlisted entry; for Windows named
/// pipes, the canonical SID must match an allowlisted entry.
///
/// Admission is enforced in two fail-closed checks:
/// - [`Self::authorize_peer`] checks whether the OS peer is admitted for at least one executor
///   BEFORE acquiring a concurrency permit or reading any frame bytes.
/// - [`Self::authorize_executor_peer`] binds the decoded request's `executor_id` to its
///   explicitly allowed OS peer set BEFORE lease lookup, signature verification, or replay
///   consumption so an ACL-admitted peer for one executor can never submit requests for another.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostIpcAclPolicy {
    allowed_peers_by_executor: BTreeMap<String, BTreeSet<PeerIdentity>>,
    allowed_peers: BTreeSet<PeerIdentity>,
}

impl HostIpcAclPolicy {
    /// Construct an ACL policy binding each canonical `executor_id` to a non-empty set of
    /// explicitly admitted OS peer identities.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Validation`] if `allowed_peers_by_executor` is empty, if any
    /// executor identifier is non-canonical, or if any executor maps to an empty peer set.
    pub fn new(
        allowed_peers_by_executor: BTreeMap<String, BTreeSet<PeerIdentity>>,
    ) -> Result<Self, ExecutionError> {
        if allowed_peers_by_executor.is_empty() {
            return Err(ExecutionError::Validation(
                "host IPC ACL must bind at least one executor to allowed peers",
            ));
        }
        let mut allowed_peers = BTreeSet::new();
        for (executor_id, peers) in &allowed_peers_by_executor {
            if !is_canonical_identifier(executor_id) {
                return Err(ExecutionError::Validation(
                    "host IPC ACL executor_id must be canonical",
                ));
            }
            if peers.is_empty() {
                return Err(ExecutionError::Validation(
                    "host IPC ACL must specify at least one allowed peer per executor",
                ));
            }
            allowed_peers.extend(peers.iter().cloned());
        }
        Ok(Self {
            allowed_peers_by_executor,
            allowed_peers,
        })
    }

    /// Construct a single-executor ACL policy binding `executor_id` to `allowed_peers`.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Validation`] if `executor_id` is non-canonical or
    /// `allowed_peers` is empty.
    pub fn for_executor(
        executor_id: String,
        allowed_peers: BTreeSet<PeerIdentity>,
    ) -> Result<Self, ExecutionError> {
        Self::new(BTreeMap::from([(executor_id, allowed_peers)]))
    }

    /// Enforce pre-read peer identity admission (fail-closed on any peer not bound to at least one
    /// executor).
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::AuthDenied`] if `peer` is not in the allowlist.
    pub fn authorize_peer(&self, peer: &PeerIdentity) -> Result<(), ExecutionError> {
        if !self.allowed_peers.contains(peer) {
            return Err(ExecutionError::AuthDenied(
                "host IPC peer identity is not authorized by ACL",
            ));
        }
        Ok(())
    }

    /// Enforce per-executor peer identity binding (fail-closed if `executor_id` is not registered
    /// or `peer` is not explicitly bound to `executor_id`).
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::AuthDenied`] if `peer` is not authorized to act as `executor_id`.
    pub fn authorize_executor_peer(
        &self,
        executor_id: &str,
        peer: &PeerIdentity,
    ) -> Result<(), ExecutionError> {
        let admitted = self
            .allowed_peers_by_executor
            .get(executor_id)
            .is_some_and(|peers| peers.contains(peer));
        if !admitted {
            return Err(ExecutionError::AuthDenied(
                "host IPC peer identity is not authorized for requested executor",
            ));
        }
        Ok(())
    }
}

/// Explicit per-adapter-host allowlist ACL governing which local OS server peer identities a
/// [`HostIpcClient`] trusts for each canonical `adapter_host_id`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostIpcServerAclPolicy {
    allowed_peers_by_adapter_host: BTreeMap<String, BTreeSet<PeerIdentity>>,
}

impl HostIpcServerAclPolicy {
    /// Construct a client-side server ACL policy binding each canonical `adapter_host_id` to a
    /// non-empty set of explicitly admitted local OS server peer identities.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Validation`] if `allowed_peers_by_adapter_host` is empty, if any
    /// adapter host identifier is non-canonical, or if any adapter host maps to an empty peer set.
    pub fn new(
        allowed_peers_by_adapter_host: BTreeMap<String, BTreeSet<PeerIdentity>>,
    ) -> Result<Self, ExecutionError> {
        if allowed_peers_by_adapter_host.is_empty() {
            return Err(ExecutionError::Validation(
                "host IPC server ACL must bind at least one adapter host to allowed peers",
            ));
        }
        for (adapter_host_id, peers) in &allowed_peers_by_adapter_host {
            if !is_canonical_identifier(adapter_host_id) {
                return Err(ExecutionError::Validation(
                    "host IPC server ACL adapter_host_id must be canonical",
                ));
            }
            if peers.is_empty() {
                return Err(ExecutionError::Validation(
                    "host IPC server ACL must specify at least one allowed peer per adapter host",
                ));
            }
        }
        Ok(Self {
            allowed_peers_by_adapter_host,
        })
    }

    /// Construct a single-adapter-host server ACL policy binding `adapter_host_id` to
    /// `allowed_peers`.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Validation`] if `adapter_host_id` is non-canonical or
    /// `allowed_peers` is empty.
    pub fn for_adapter_host(
        adapter_host_id: String,
        allowed_peers: BTreeSet<PeerIdentity>,
    ) -> Result<Self, ExecutionError> {
        Self::new(BTreeMap::from([(adapter_host_id, allowed_peers)]))
    }

    /// Enforce server OS peer identity admission for `adapter_host_id` (fail-closed on any
    /// unknown adapter host or unlisted server peer).
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::AuthDenied`] if `peer` is not authorized to serve
    /// `adapter_host_id`.
    pub fn authorize_adapter_host_peer(
        &self,
        adapter_host_id: &str,
        peer: &PeerIdentity,
    ) -> Result<(), ExecutionError> {
        let admitted = self
            .allowed_peers_by_adapter_host
            .get(adapter_host_id)
            .is_some_and(|peers| peers.contains(peer));
        if !admitted {
            return Err(ExecutionError::AuthDenied(
                "host IPC server peer identity is not authorized for requested adapter host",
            ));
        }
        Ok(())
    }
}

/// Encode the canonical MCJ-1 subject signed in [`SignatureDomain::HostIpcAuthorization`] to
/// authorize one privileged [`HostStepRequest`].
///
/// Cryptographically binds the complete requested operation, tenant, step, target, adapter host,
/// executor, execution lease, plan digest, typed action, typed parameters, correlation identifier,
/// and bounded validity window (`<= MAX_HOST_IPC_AUTH_LIFETIME_SECS`).
///
/// # Errors
///
/// Returns [`ExecutionError::Validation`] if any identifier is non-canonical, `tenant_id` is nil,
/// `params` exceeds [`MAX_HOST_ACTION_PARAMS`] or contains non-canonical keys, or the validity
/// window is inverted, exceeds [`MAX_HOST_IPC_AUTH_LIFETIME_SECS`], or exceeds the MCJ-1 safe
/// integer range.
#[expect(
    clippy::too_many_arguments,
    reason = "Canonical host IPC authorization subject binds every request destination, lease, and validity field"
)]
pub fn encode_host_ipc_authorization_subject(
    request_id: &str,
    tenant_id: &TenantId,
    operation_id: &str,
    step_id: &str,
    target_id: &str,
    adapter_host_id: &str,
    executor_id: &str,
    lease_id: &str,
    plan_digest: Sha512Digest,
    action: TypedHostAction,
    params: &BTreeMap<String, JsonValue>,
    issued_at_unix: u64,
    expires_at_unix: u64,
) -> Result<Vec<u8>, ExecutionError> {
    if tenant_id.is_nil() {
        return Err(ExecutionError::Validation(
            "tenant_id must not be the nil UUID",
        ));
    }
    if !is_canonical_identifier(request_id) {
        return Err(ExecutionError::Validation(
            "request_id must be a canonical identifier",
        ));
    }
    if !is_canonical_identifier(operation_id) {
        return Err(ExecutionError::Validation(
            "operation_id must be a canonical identifier",
        ));
    }
    if !is_canonical_identifier(step_id) {
        return Err(ExecutionError::Validation(
            "step_id must be a canonical identifier",
        ));
    }
    if !is_canonical_identifier(target_id) {
        return Err(ExecutionError::Validation(
            "target_id must be a canonical identifier",
        ));
    }
    if !is_canonical_identifier(adapter_host_id) {
        return Err(ExecutionError::Validation(
            "adapter_host_id must be a canonical identifier",
        ));
    }
    if !is_canonical_identifier(executor_id) {
        return Err(ExecutionError::Validation(
            "executor_id must be a canonical identifier",
        ));
    }
    if !is_canonical_identifier(lease_id) {
        return Err(ExecutionError::Validation(
            "lease_id must be a canonical identifier",
        ));
    }
    if params.len() > MAX_HOST_ACTION_PARAMS {
        return Err(ExecutionError::Validation(
            "host action params exceed maximum bound",
        ));
    }
    if !params.keys().all(|k| is_canonical_identifier(k)) {
        return Err(ExecutionError::Validation(
            "host action param keys must be canonical identifiers",
        ));
    }
    if expires_at_unix <= issued_at_unix {
        return Err(ExecutionError::Validation(
            "host IPC authorization validity window must satisfy expires_at_unix > issued_at_unix",
        ));
    }
    if expires_at_unix.saturating_sub(issued_at_unix) > MAX_HOST_IPC_AUTH_LIFETIME_SECS {
        return Err(ExecutionError::Validation(
            "host IPC authorization validity window exceeds maximum permitted lifetime",
        ));
    }
    let issued_i64 = checked_mcj1_u64(issued_at_unix).map_err(|_| {
        ExecutionError::Validation("host IPC authorization issued_at_unix exceeds MCJ-1 safe range")
    })?;
    let expires_i64 = checked_mcj1_u64(expires_at_unix).map_err(|_| {
        ExecutionError::Validation(
            "host IPC authorization expires_at_unix exceeds MCJ-1 safe range",
        )
    })?;

    let mut obj = BTreeMap::new();
    obj.insert(
        String::from("version"),
        JsonValue::Int(HOST_IPC_PROTOCOL_VERSION),
    );
    obj.insert(
        String::from("subject_type"),
        JsonValue::String(String::from(HOST_IPC_AUTH_SUBJECT_TYPE)),
    );
    obj.insert(
        String::from("request_id"),
        JsonValue::String(request_id.to_owned()),
    );
    obj.insert(
        String::from("tenant_id"),
        JsonValue::String(tenant_id.as_str().to_owned()),
    );
    obj.insert(
        String::from("operation_id"),
        JsonValue::String(operation_id.to_owned()),
    );
    obj.insert(
        String::from("step_id"),
        JsonValue::String(step_id.to_owned()),
    );
    obj.insert(
        String::from("target_id"),
        JsonValue::String(target_id.to_owned()),
    );
    obj.insert(
        String::from("adapter_host_id"),
        JsonValue::String(adapter_host_id.to_owned()),
    );
    obj.insert(
        String::from("executor_id"),
        JsonValue::String(executor_id.to_owned()),
    );
    obj.insert(
        String::from("lease_id"),
        JsonValue::String(lease_id.to_owned()),
    );
    obj.insert(
        String::from("plan_digest"),
        JsonValue::String(format!("sha512:{}", plan_digest.to_hex())),
    );
    obj.insert(
        String::from("action"),
        JsonValue::String(action.as_str().to_owned()),
    );
    obj.insert(String::from("params"), JsonValue::Object(params.clone()));
    obj.insert(String::from("issued_at_unix"), JsonValue::Int(issued_i64));
    obj.insert(String::from("expires_at_unix"), JsonValue::Int(expires_i64));

    let canonical = JsonValue::Object(obj).to_canonical_string().map_err(|_| {
        ExecutionError::Validation("failed to canonicalize host IPC authorization subject")
    })?;
    Ok(canonical.into_bytes())
}

fn hash_host_ipc_subject(
    canonical_subject: &[u8],
) -> Result<(Sha256Digest, Sha512Digest), ExecutionError> {
    let sha256 =
        try_sha256(canonical_subject).map_err(|_| ExecutionError::CryptoProfileUnavailable {
            limit_id: None,
            reason: "failed to hash canonical host IPC authorization subject (sha256)",
        })?;
    let sha512 =
        try_sha512(canonical_subject).map_err(|_| ExecutionError::CryptoProfileUnavailable {
            limit_id: None,
            reason: "failed to hash canonical host IPC authorization subject (sha512)",
        })?;
    Ok((sha256, sha512))
}

fn mcj1_timestamp_i64(value: u64, msg: &'static str) -> Result<i64, ExecutionError> {
    checked_mcj1_u64(value).map_err(|_| ExecutionError::Validation(msg))
}

/// Cryptographic execution authorization carried across the privileged host IPC boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostIpcAuthorization {
    /// Inclusive issuance timestamp (Unix seconds).
    pub issued_at_unix: u64,
    /// Exclusive expiration timestamp (Unix seconds).
    pub expires_at_unix: u64,
    /// Dedicated host-IPC-authorization composite co-signature envelope over
    /// [`encode_host_ipc_authorization_subject`].
    pub envelope: CoSignatureEnvelope,
}

/// Window-independent logical replay key preventing re-signed window-shifted retries of the same
/// privileged host IPC request within a lease lifetime.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HostIpcLogicalReplayKey {
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Logical operation identifier.
    pub operation_id: String,
    /// Step identifier within the plan.
    pub step_id: String,
    /// Bound execution lease identifier.
    pub lease_id: String,
    /// Request correlation identifier.
    pub request_id: String,
}

/// Request-ID-independent mutating-action replay key preventing re-signed retries of the same
/// mutating `(action, params)` under a fresh `request_id` within the same
/// `(tenant_id, operation_id, step_id, lease_id)`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HostIpcMutatingActionReplayKey {
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Logical operation identifier.
    pub operation_id: String,
    /// Step identifier within the plan.
    pub step_id: String,
    /// Bound execution lease identifier.
    pub lease_id: String,
    /// Mutating typed host action.
    pub action: TypedHostAction,
    /// SHA-512 digest of the canonical MCJ-1 encoding of `params`.
    pub params_sha512: Sha512Digest,
}

/// Replay key uniquely identifying a single consumed privileged host IPC authorization.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HostIpcReplayKey {
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Request correlation identifier.
    pub request_id: String,
    /// Logical operation identifier.
    pub operation_id: String,
    /// Step identifier within the plan.
    pub step_id: String,
    /// Bound target identifier.
    pub target_id: String,
    /// Bound local host-adapter instance identifier.
    pub adapter_host_id: String,
    /// Bound invoking executor identifier.
    pub executor_id: String,
    /// Bound execution lease identifier.
    pub lease_id: String,
    /// Canonical plan SHA-512 digest.
    pub plan_digest: Sha512Digest,
    /// Typed host action authorized by this request.
    pub action: TypedHostAction,
    /// SHA-512 digest of the canonical MCJ-1 encoding of `params`.
    pub params_sha512: Sha512Digest,
    /// SHA-512 digest of the canonical signed authorization subject.
    pub subject_sha512: Sha512Digest,
}

impl HostIpcReplayKey {
    /// Derive the window-independent logical replay key for this authorization.
    #[must_use]
    pub fn logical_key(&self) -> HostIpcLogicalReplayKey {
        HostIpcLogicalReplayKey {
            tenant_id: self.tenant_id.clone(),
            operation_id: self.operation_id.clone(),
            step_id: self.step_id.clone(),
            lease_id: self.lease_id.clone(),
            request_id: self.request_id.clone(),
        }
    }

    /// Derive the request-ID-independent mutating-action replay key when `self.action` mutates
    /// host state, or `None` for read-only actions (`InspectFacts`, `VerifyPostcondition`).
    #[must_use]
    pub fn mutating_action_key(&self) -> Option<HostIpcMutatingActionReplayKey> {
        self.action
            .is_mutating()
            .then(|| HostIpcMutatingActionReplayKey {
                tenant_id: self.tenant_id.clone(),
                operation_id: self.operation_id.clone(),
                step_id: self.step_id.clone(),
                lease_id: self.lease_id.clone(),
                action: self.action,
                params_sha512: self.params_sha512,
            })
    }
}

/// Hard default global upper bound on retained entries in [`HostIpcReplayGuard`] so ACL-permitted
/// peers cannot cause unbounded memory growth; when the cap is reached new authorizations are
/// rejected fail-closed rather than evicting protective replay tombstones.
pub const MAX_HOST_IPC_REPLAY_ENTRIES: usize = 65_536;

/// Hard default per-tenant upper bound on retained entries in [`HostIpcReplayGuard`] so one
/// tenant's valid traffic cannot starve other tenants sharing a guard instance.
pub const MAX_HOST_IPC_REPLAY_ENTRIES_PER_TENANT: usize = 4_096;

/// Hard default per-lease upper bound on retained entries in [`HostIpcReplayGuard`] so one
/// active execution lease cannot exhaust a tenant's replay quota.
pub const MAX_HOST_IPC_REPLAY_ENTRIES_PER_LEASE: usize = 512;

/// Durable or in-memory single-use replay store enforced at the privileged host IPC boundary.
///
/// Entries MUST enforce uniqueness on both the exact [`HostIpcReplayKey`] and its
/// window-independent [`HostIpcReplayKey::logical_key`] and retain both until at least
/// `retain_until_unix` (`max(expires_at_unix, lease_expires_at_unix) + clock_uncertainty`) across
/// restarts and lease renewals, and until permanent lease retirement so neither exact nor
/// re-signed window-shifted replays can succeed while the lease remains active or reinstatable.
pub trait HostIpcReplayStore {
    /// Read-only replay precheck invoked before expensive co-signature verification so duplicate
    /// or re-signed logical retries are rejected immediately without burning verification CPU,
    /// while preserving atomic single-use consumption via [`Self::consume_host_ipc_authorization`]
    /// after cryptographic verification succeeds.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError`] if durable storage cannot be queried.
    fn is_host_ipc_authorization_consumed(
        &self,
        key: &HostIpcReplayKey,
    ) -> Result<bool, ExecutionError>;

    /// Atomically record `key` (and its logical key) as consumed with minimum retention horizon
    /// `retain_until_unix`, failing closed if either was already consumed or if the store's entry
    /// cap has been reached (never evicting existing protective tombstones).
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Conflict`] if `key` or its logical key has already been consumed
    /// or if the replay store entry cap has been reached.
    fn consume_host_ipc_authorization(
        &mut self,
        key: &HostIpcReplayKey,
        retain_until_unix: u64,
    ) -> Result<(), ExecutionError>;

    /// Monotonically raise the retention horizon for every consumed authorization bound to
    /// `(tenant_id, lease_id)` to at least `retain_until_unix` (for example, when an active
    /// execution lease is renewed to a later expiry).
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError`] if durable storage cannot persist the extended horizon.
    fn extend_lease_retention(
        &mut self,
        tenant_id: &TenantId,
        lease_id: &str,
        retain_until_unix: u64,
    ) -> Result<(), ExecutionError>;

    /// Evict replay entries whose retention horizon has strictly elapsed
    /// (`retain_until_unix <= now_unix`) **only** for leases confirmed permanently retired via
    /// [`HostIpcLeaseLookup::is_host_ipc_lease_permanently_retired`], after consulting
    /// `lease_lookup` so any entry bound to a still-active or renewed lease has its retention
    /// monotonically extended to at least `lease.window.expires_at_unix + clock_uncertainty_secs`
    /// and entries for non-permanently-retired leases are NEVER evicted early.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError`] if `lease_lookup` fails, `clock_uncertainty_secs` overflows the
    /// active lease horizon, or pruning fails against durable storage.
    fn prune_expired(
        &mut self,
        now_unix: u64,
        lease_lookup: &dyn HostIpcLeaseLookup,
        clock_uncertainty_secs: u64,
    ) -> Result<usize, ExecutionError>;
}

/// In-memory [`HostIpcReplayStore`] backed by capacity-capped, tenant/lease-indexed [`BTreeMap`]
/// tables for exact, window-independent logical, and request-ID-independent mutating-action replay
/// keys, with per-tenant and per-lease isolation quotas, bounded per-lease retention floors
/// (populated exclusively for tracked leases), and snapshot / restore helpers for persistence
/// across adapter restarts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostIpcReplayGuard {
    consumed: BTreeMap<HostIpcReplayKey, u64>,
    consumed_logical: BTreeMap<HostIpcLogicalReplayKey, u64>,
    consumed_mutating_actions: BTreeMap<HostIpcMutatingActionReplayKey, u64>,
    entries_by_tenant: BTreeMap<TenantId, usize>,
    entries_by_lease: BTreeMap<(TenantId, String), BTreeSet<HostIpcReplayKey>>,
    logical_by_lease: BTreeMap<(TenantId, String), BTreeSet<HostIpcLogicalReplayKey>>,
    mutating_actions_by_lease:
        BTreeMap<(TenantId, String), BTreeSet<HostIpcMutatingActionReplayKey>>,
    lease_retention_floors: BTreeMap<(TenantId, String), u64>,
    max_entries: usize,
    max_entries_per_tenant: usize,
    max_entries_per_lease: usize,
}

impl Default for HostIpcReplayGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl HostIpcReplayGuard {
    /// Create an empty [`HostIpcReplayGuard`] with the default global
    /// ([`MAX_HOST_IPC_REPLAY_ENTRIES`]), per-tenant
    /// ([`MAX_HOST_IPC_REPLAY_ENTRIES_PER_TENANT`]), and per-lease
    /// ([`MAX_HOST_IPC_REPLAY_ENTRIES_PER_LEASE`]) quotas.
    #[must_use]
    pub const fn new() -> Self {
        Self::with_quotas(
            MAX_HOST_IPC_REPLAY_ENTRIES,
            MAX_HOST_IPC_REPLAY_ENTRIES_PER_TENANT,
            MAX_HOST_IPC_REPLAY_ENTRIES_PER_LEASE,
        )
    }

    /// Create an empty [`HostIpcReplayGuard`] with an explicit global hard entry cap `max_entries`
    /// (also setting the per-tenant and per-lease ceilings to `max_entries`).
    ///
    /// When any configured ceiling is reached, new authorizations are refused fail-closed with
    /// [`ExecutionError::Conflict`] without evicting existing protective tombstones or inserting
    /// auxiliary map entries.
    #[must_use]
    pub const fn with_max_entries(max_entries: usize) -> Self {
        Self::with_quotas(max_entries, max_entries, max_entries)
    }

    /// Create an empty [`HostIpcReplayGuard`] with explicit global, per-tenant, and per-lease hard
    /// entry ceilings.
    ///
    /// Every ceiling is enforced fail-closed before mutating any internal map; protective
    /// tombstones are never evicted to make room for new requests.
    #[must_use]
    pub const fn with_quotas(
        max_entries: usize,
        max_entries_per_tenant: usize,
        max_entries_per_lease: usize,
    ) -> Self {
        Self {
            consumed: BTreeMap::new(),
            consumed_logical: BTreeMap::new(),
            consumed_mutating_actions: BTreeMap::new(),
            entries_by_tenant: BTreeMap::new(),
            entries_by_lease: BTreeMap::new(),
            logical_by_lease: BTreeMap::new(),
            mutating_actions_by_lease: BTreeMap::new(),
            lease_retention_floors: BTreeMap::new(),
            max_entries,
            max_entries_per_tenant,
            max_entries_per_lease,
        }
    }

    /// Hard global entry cap configured on this guard.
    #[must_use]
    pub const fn max_entries(&self) -> usize {
        self.max_entries
    }

    /// Hard per-tenant entry cap configured on this guard.
    #[must_use]
    pub const fn max_entries_per_tenant(&self) -> usize {
        self.max_entries_per_tenant
    }

    /// Hard per-lease entry cap configured on this guard.
    #[must_use]
    pub const fn max_entries_per_lease(&self) -> usize {
        self.max_entries_per_lease
    }

    /// Number of tracked leases currently holding retention-floor metadata.
    #[must_use]
    pub fn lease_retention_floor_count(&self) -> usize {
        self.lease_retention_floors.len()
    }

    /// Number of tenants with at least one retained replay tombstone.
    #[must_use]
    pub fn tracked_tenant_count(&self) -> usize {
        self.entries_by_tenant.len()
    }

    /// Reconstruct a [`HostIpcReplayGuard`] from durable snapshot entries using default global,
    /// per-tenant, and per-lease quotas (clamped up to at least the restored counts so restored
    /// protective tombstones are never dropped).
    #[must_use]
    pub fn restore(entries: impl IntoIterator<Item = (HostIpcReplayKey, u64)>) -> Self {
        Self::restore_with_quotas(
            entries,
            MAX_HOST_IPC_REPLAY_ENTRIES,
            MAX_HOST_IPC_REPLAY_ENTRIES_PER_TENANT,
            MAX_HOST_IPC_REPLAY_ENTRIES_PER_LEASE,
        )
    }

    /// Reconstruct a [`HostIpcReplayGuard`] from durable snapshot entries while preserving an
    /// explicit global hard entry cap `max_entries` (clamped up to at least the restored entry
    /// count so no protective tombstone is dropped on restore).
    #[must_use]
    pub fn restore_with_max_entries(
        entries: impl IntoIterator<Item = (HostIpcReplayKey, u64)>,
        max_entries: usize,
    ) -> Self {
        Self::restore_with_quotas(entries, max_entries, max_entries, max_entries)
    }

    /// Reconstruct a [`HostIpcReplayGuard`] from durable snapshot entries while preserving
    /// explicit global, per-tenant, and per-lease ceilings (each clamped up to at least the
    /// corresponding restored count so no protective tombstone is ever discarded).
    #[must_use]
    pub fn restore_with_quotas(
        entries: impl IntoIterator<Item = (HostIpcReplayKey, u64)>,
        max_entries: usize,
        max_entries_per_tenant: usize,
        max_entries_per_lease: usize,
    ) -> Self {
        let mut consumed = BTreeMap::new();
        let mut consumed_logical = BTreeMap::new();
        let mut consumed_mutating_actions = BTreeMap::new();
        let mut entries_by_tenant: BTreeMap<TenantId, usize> = BTreeMap::new();
        let mut entries_by_lease: BTreeMap<(TenantId, String), BTreeSet<HostIpcReplayKey>> =
            BTreeMap::new();
        let mut logical_by_lease: BTreeMap<(TenantId, String), BTreeSet<HostIpcLogicalReplayKey>> =
            BTreeMap::new();
        let mut mutating_actions_by_lease: BTreeMap<
            (TenantId, String),
            BTreeSet<HostIpcMutatingActionReplayKey>,
        > = BTreeMap::new();
        let mut lease_retention_floors = BTreeMap::new();
        for (key, retain_until) in entries {
            let logical = key.logical_key();
            let mutating = key.mutating_action_key();
            let lease_key = (key.tenant_id.clone(), key.lease_id.clone());
            lease_retention_floors
                .entry(lease_key.clone())
                .and_modify(|existing: &mut u64| {
                    *existing = (*existing).max(retain_until);
                })
                .or_insert(retain_until);
            let inserted_exact = entries_by_lease
                .entry(lease_key.clone())
                .or_default()
                .insert(key.clone());
            if inserted_exact {
                *entries_by_tenant.entry(key.tenant_id.clone()).or_insert(0) += 1;
            }
            logical_by_lease
                .entry(lease_key.clone())
                .or_default()
                .insert(logical.clone());
            if let Some(mutating_key) = mutating {
                mutating_actions_by_lease
                    .entry(lease_key)
                    .or_default()
                    .insert(mutating_key.clone());
                consumed_mutating_actions
                    .entry(mutating_key)
                    .and_modify(|existing: &mut u64| {
                        *existing = (*existing).max(retain_until);
                    })
                    .or_insert(retain_until);
            }
            consumed
                .entry(key)
                .and_modify(|existing: &mut u64| {
                    *existing = (*existing).max(retain_until);
                })
                .or_insert(retain_until);
            consumed_logical
                .entry(logical)
                .and_modify(|existing: &mut u64| {
                    *existing = (*existing).max(retain_until);
                })
                .or_insert(retain_until);
        }
        let max_restored_tenant = entries_by_tenant.values().copied().max().unwrap_or(0);
        let max_restored_lease = entries_by_lease
            .values()
            .map(BTreeSet::len)
            .max()
            .unwrap_or(0);
        Self {
            max_entries: max_entries.max(consumed.len()),
            max_entries_per_tenant: max_entries_per_tenant.max(max_restored_tenant),
            max_entries_per_lease: max_entries_per_lease.max(max_restored_lease),
            consumed,
            consumed_logical,
            consumed_mutating_actions,
            entries_by_tenant,
            entries_by_lease,
            logical_by_lease,
            mutating_actions_by_lease,
            lease_retention_floors,
        }
    }

    /// Export all retained replay entries for durable persistence across restarts.
    #[must_use]
    pub fn snapshot(&self) -> Vec<(HostIpcReplayKey, u64)> {
        self.consumed.iter().map(|(k, v)| (k.clone(), *v)).collect()
    }

    /// Number of consumed host IPC authorizations currently retained in this guard.
    #[must_use]
    pub fn len(&self) -> usize {
        self.consumed.len()
    }

    /// Returns `true` if no host IPC authorizations are currently retained.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.consumed.is_empty()
    }
}

impl HostIpcReplayStore for HostIpcReplayGuard {
    fn is_host_ipc_authorization_consumed(
        &self,
        key: &HostIpcReplayKey,
    ) -> Result<bool, ExecutionError> {
        let logical = key.logical_key();
        let mutating_consumed = key
            .mutating_action_key()
            .is_some_and(|mk| self.consumed_mutating_actions.contains_key(&mk));
        Ok(self.consumed.contains_key(key)
            || self.consumed_logical.contains_key(&logical)
            || mutating_consumed)
    }

    fn consume_host_ipc_authorization(
        &mut self,
        key: &HostIpcReplayKey,
        retain_until_unix: u64,
    ) -> Result<(), ExecutionError> {
        let logical = key.logical_key();
        let mutating = key.mutating_action_key();
        if self.consumed.contains_key(key)
            || self.consumed_logical.contains_key(&logical)
            || mutating
                .as_ref()
                .is_some_and(|mk| self.consumed_mutating_actions.contains_key(mk))
        {
            return Err(ExecutionError::Conflict(
                "host IPC authorization has already been consumed",
            ));
        }
        if self.consumed.len() >= self.max_entries {
            return Err(ExecutionError::Conflict(
                "host IPC replay store entry capacity reached",
            ));
        }
        let tenant_count = self
            .entries_by_tenant
            .get(&key.tenant_id)
            .copied()
            .unwrap_or(0);
        if tenant_count >= self.max_entries_per_tenant {
            return Err(ExecutionError::Conflict(
                "host IPC replay store per-tenant quota reached",
            ));
        }
        let lease_key = (key.tenant_id.clone(), key.lease_id.clone());
        let lease_count = self
            .entries_by_lease
            .get(&lease_key)
            .map_or(0, BTreeSet::len);
        if lease_count >= self.max_entries_per_lease {
            return Err(ExecutionError::Conflict(
                "host IPC replay store per-lease quota reached",
            ));
        }
        let effective_retain = self
            .lease_retention_floors
            .get(&lease_key)
            .copied()
            .unwrap_or(0)
            .max(retain_until_unix);
        self.lease_retention_floors
            .insert(lease_key.clone(), effective_retain);
        *self
            .entries_by_tenant
            .entry(key.tenant_id.clone())
            .or_insert(0) += 1;
        self.entries_by_lease
            .entry(lease_key.clone())
            .or_default()
            .insert(key.clone());
        self.logical_by_lease
            .entry(lease_key.clone())
            .or_default()
            .insert(logical.clone());
        if let Some(mutating_key) = mutating {
            self.mutating_actions_by_lease
                .entry(lease_key)
                .or_default()
                .insert(mutating_key.clone());
            self.consumed_mutating_actions
                .insert(mutating_key, effective_retain);
        }
        self.consumed.insert(key.clone(), effective_retain);
        self.consumed_logical.insert(logical, effective_retain);
        Ok(())
    }

    fn extend_lease_retention(
        &mut self,
        tenant_id: &TenantId,
        lease_id: &str,
        retain_until_unix: u64,
    ) -> Result<(), ExecutionError> {
        let lease_key = (tenant_id.clone(), lease_id.to_owned());
        // Only extend leases that already hold tracked protective tombstones so unseen leases
        // cannot allocate unbounded auxiliary entries in `lease_retention_floors` when the guard
        // is at capacity or before admission succeeds.
        if !self.entries_by_lease.contains_key(&lease_key) {
            return Ok(());
        }
        self.lease_retention_floors
            .entry(lease_key.clone())
            .and_modify(|existing| {
                *existing = (*existing).max(retain_until_unix);
            })
            .or_insert(retain_until_unix);
        if let Some(exact_keys) = self.entries_by_lease.get(&lease_key) {
            for key in exact_keys {
                if let Some(retain_until) = self.consumed.get_mut(key) {
                    *retain_until = (*retain_until).max(retain_until_unix);
                }
            }
        }
        if let Some(logical_keys) = self.logical_by_lease.get(&lease_key) {
            for logical in logical_keys {
                if let Some(retain_until) = self.consumed_logical.get_mut(logical) {
                    *retain_until = (*retain_until).max(retain_until_unix);
                }
            }
        }
        if let Some(mutating_keys) = self.mutating_actions_by_lease.get(&lease_key) {
            for mutating_key in mutating_keys {
                if let Some(retain_until) = self.consumed_mutating_actions.get_mut(mutating_key) {
                    *retain_until = (*retain_until).max(retain_until_unix);
                }
            }
        }
        Ok(())
    }

    fn prune_expired(
        &mut self,
        now_unix: u64,
        lease_lookup: &dyn HostIpcLeaseLookup,
        clock_uncertainty_secs: u64,
    ) -> Result<usize, ExecutionError> {
        // Query authoritative lease state and permanent retirement status for every indexed lease
        // BEFORE mutating any map so lookup/overflow errors fail closed cleanly.
        let mut referenced_leases: BTreeSet<(TenantId, String)> = BTreeSet::new();
        for lease_key in self.entries_by_lease.keys() {
            referenced_leases.insert(lease_key.clone());
        }
        for lease_key in self.logical_by_lease.keys() {
            referenced_leases.insert(lease_key.clone());
        }
        for lease_key in self.mutating_actions_by_lease.keys() {
            referenced_leases.insert(lease_key.clone());
        }
        for lease_key in self.lease_retention_floors.keys() {
            referenced_leases.insert(lease_key.clone());
        }
        let mut extended_horizons: Vec<(TenantId, String, u64)> = Vec::new();
        let mut permanently_retired_leases: Vec<(TenantId, String)> = Vec::new();
        for (tenant_id, lease_id) in referenced_leases {
            if let Some(active_lease) = lease_lookup.lookup_host_ipc_lease(&tenant_id, &lease_id)? {
                let horizon = active_lease
                    .window
                    .expires_at_unix
                    .checked_add(clock_uncertainty_secs)
                    .ok_or(ExecutionError::Lease(LeaseError::ClockUncertaintyOverflow))?;
                extended_horizons.push((tenant_id, lease_id, horizon));
            } else if lease_lookup.is_host_ipc_lease_permanently_retired(&tenant_id, &lease_id)? {
                permanently_retired_leases.push((tenant_id, lease_id));
            }
        }
        for (tenant_id, lease_id, horizon) in extended_horizons {
            self.extend_lease_retention(&tenant_id, &lease_id, horizon)?;
        }
        let mut evicted = 0usize;
        for lease_key in permanently_retired_leases {
            let mut lease_evicted = 0usize;
            if let Some(mut exact_keys) = self.entries_by_lease.remove(&lease_key) {
                exact_keys.retain(|key| {
                    let keep = self
                        .consumed
                        .get(key)
                        .is_some_and(|retain_until| *retain_until > now_unix);
                    if !keep && self.consumed.remove(key).is_some() {
                        lease_evicted += 1;
                    }
                    keep
                });
                if !exact_keys.is_empty() {
                    self.entries_by_lease.insert(lease_key.clone(), exact_keys);
                }
            }
            evicted += lease_evicted;
            if let Some(count) = self.entries_by_tenant.get_mut(&lease_key.0) {
                *count = count.saturating_sub(lease_evicted);
                if *count == 0 {
                    self.entries_by_tenant.remove(&lease_key.0);
                }
            }
            if let Some(mut logical_keys) = self.logical_by_lease.remove(&lease_key) {
                logical_keys.retain(|logical| {
                    let keep = self
                        .consumed_logical
                        .get(logical)
                        .is_some_and(|retain_until| *retain_until > now_unix);
                    if !keep {
                        let _ = self.consumed_logical.remove(logical);
                    }
                    keep
                });
                if !logical_keys.is_empty() {
                    self.logical_by_lease
                        .insert(lease_key.clone(), logical_keys);
                }
            }
            if let Some(mut mutating_keys) = self.mutating_actions_by_lease.remove(&lease_key) {
                mutating_keys.retain(|mutating_key| {
                    let keep = self
                        .consumed_mutating_actions
                        .get(mutating_key)
                        .is_some_and(|retain_until| *retain_until > now_unix);
                    if !keep {
                        let _ = self.consumed_mutating_actions.remove(mutating_key);
                    }
                    keep
                });
                if !mutating_keys.is_empty() {
                    self.mutating_actions_by_lease
                        .insert(lease_key.clone(), mutating_keys);
                }
            }
            if !self.entries_by_lease.contains_key(&lease_key)
                && !self.logical_by_lease.contains_key(&lease_key)
                && !self.mutating_actions_by_lease.contains_key(&lease_key)
                && let Some(&floor) = self.lease_retention_floors.get(&lease_key)
                && floor <= now_unix
            {
                self.lease_retention_floors.remove(&lease_key);
            }
        }
        Ok(evicted)
    }
}

/// Authoritative wall-clock sample and conservative symmetric uncertainty used to validate host
/// IPC authorizations and execution lease horizons.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostIpcClockSample {
    /// Current authoritative local clock timestamp (Unix seconds).
    pub now_unix: u64,
    /// Conservative symmetric clock uncertainty in whole seconds.
    pub clock_uncertainty_secs: u64,
}

/// Authoritative clock provider queried by [`authorize_and_decode_request`] and
/// [`accept_and_authorize_request`] after frame receipt and again immediately before single-use
/// replay consumption so validity windows and lease horizons are never evaluated against a stale
/// pre-read timestamp.
pub trait HostIpcClockProvider {
    /// Sample the current authoritative timestamp and symmetric clock uncertainty.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError`] if the authoritative clock cannot be sampled.
    fn sample_host_ipc_clock(&self) -> Result<HostIpcClockSample, ExecutionError>;
}

/// Static [`HostIpcClockProvider`] returning a fixed [`HostIpcClockSample`] for deterministic
/// tests and offline verification harnesses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FixedHostIpcClock {
    /// Fixed timestamp (Unix seconds).
    pub now_unix: u64,
    /// Fixed symmetric clock uncertainty (whole seconds).
    pub clock_uncertainty_secs: u64,
}

impl FixedHostIpcClock {
    /// Construct a [`FixedHostIpcClock`] with the given timestamp and uncertainty.
    #[must_use]
    pub const fn new(now_unix: u64, clock_uncertainty_secs: u64) -> Self {
        Self {
            now_unix,
            clock_uncertainty_secs,
        }
    }
}

impl HostIpcClockProvider for FixedHostIpcClock {
    fn sample_host_ipc_clock(&self) -> Result<HostIpcClockSample, ExecutionError> {
        Ok(HostIpcClockSample {
            now_unix: self.now_unix,
            clock_uncertainty_secs: self.clock_uncertainty_secs,
        })
    }
}

/// Authoritative execution-lease binding resolved by the host adapter for an incoming
/// [`HostStepRequest`].
///
/// Every identity attribute (`lease_id`, `tenant_id`, `operation_id`, `step_id`, `target_id`, and
/// `executor_id`) is compared against the decoded request BEFORE cryptographic signature
/// acceptance and single-use replay consumption, and `window` is validated both at construction
/// and at runtime under conservative clock uncertainty with
/// `munio_kernel::lease::validate_horizon_with_max_duration`.
///
/// Fields are private so callers cannot forge non-canonical identifiers or malformed windows
/// outside [`Self::new`] / [`Self::with_trusted_max_duration`]:
///
/// ```compile_fail
/// use munio_contracts::TenantId;
/// use munio_execution::HostIpcLeaseBinding;
/// use munio_kernel::LeaseWindow;
///
/// let _ = HostIpcLeaseBinding {
///     lease_id: String::from("lease-1"),
///     tenant_id: TenantId::from_bytes([1; 16]),
///     operation_id: String::from("op-1"),
///     step_id: String::from("s-bind"),
///     target_id: String::from("target-1"),
///     executor_id: String::from("exec-1"),
///     window: LeaseWindow::new(100, 200, 600),
///     trusted_max_duration_secs: 600,
/// };
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostIpcLeaseBinding {
    lease_id: String,
    tenant_id: TenantId,
    operation_id: String,
    step_id: String,
    target_id: String,
    executor_id: String,
    window: LeaseWindow,
    trusted_max_duration_secs: u64,
}

impl HostIpcLeaseBinding {
    /// Construct a validated [`HostIpcLeaseBinding`] using [`DEFAULT_MAX_LEASE_DURATION_SECS`] as
    /// the trusted verifier ceiling.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Validation`] if any canonical identifier is invalid, `tenant_id`
    /// is nil, or `window` is malformed or exceeds `window.max_duration_secs` or
    /// [`DEFAULT_MAX_LEASE_DURATION_SECS`].
    pub fn new(
        lease_id: String,
        tenant_id: TenantId,
        operation_id: String,
        step_id: String,
        target_id: String,
        executor_id: String,
        window: LeaseWindow,
    ) -> Result<Self, ExecutionError> {
        Self::with_trusted_max_duration(
            lease_id,
            tenant_id,
            operation_id,
            step_id,
            target_id,
            executor_id,
            window,
            DEFAULT_MAX_LEASE_DURATION_SECS,
        )
    }

    /// Construct a validated [`HostIpcLeaseBinding`] with an explicit verifier-owned maximum lease
    /// duration ceiling.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Validation`] if `tenant_id` is nil, any identifier is
    /// non-canonical, `trusted_max_duration_secs == 0`, `window.expires_at_unix <=
    /// window.issued_at_unix`, or the lease duration exceeds `window.max_duration_secs` or
    /// `trusted_max_duration_secs`.
    #[expect(
        clippy::too_many_arguments,
        reason = "Authoritative lease binding explicitly captures all six bound identity dimensions plus window and trusted ceiling"
    )]
    pub fn with_trusted_max_duration(
        lease_id: String,
        tenant_id: TenantId,
        operation_id: String,
        step_id: String,
        target_id: String,
        executor_id: String,
        window: LeaseWindow,
        trusted_max_duration_secs: u64,
    ) -> Result<Self, ExecutionError> {
        if tenant_id.is_nil() {
            return Err(ExecutionError::Validation(
                "host IPC lease binding tenant_id must not be nil",
            ));
        }
        if !is_canonical_identifier(&lease_id)
            || !is_canonical_identifier(&operation_id)
            || !is_canonical_identifier(&step_id)
            || !is_canonical_identifier(&target_id)
            || !is_canonical_identifier(&executor_id)
        {
            return Err(ExecutionError::Validation(
                "host IPC lease binding identifiers must be canonical",
            ));
        }
        if trusted_max_duration_secs == 0 {
            return Err(ExecutionError::Validation(
                "host IPC lease binding trusted_max_duration_secs must be non-zero",
            ));
        }
        if window.expires_at_unix <= window.issued_at_unix {
            return Err(ExecutionError::Validation(
                "host IPC lease binding window must satisfy issued_at_unix < expires_at_unix",
            ));
        }
        let duration_secs = window.expires_at_unix - window.issued_at_unix;
        if duration_secs > window.max_duration_secs {
            return Err(ExecutionError::Validation(
                "host IPC lease binding window duration exceeds window max_duration_secs",
            ));
        }
        if duration_secs > trusted_max_duration_secs {
            return Err(ExecutionError::Validation(
                "host IPC lease binding window duration exceeds trusted_max_duration_secs",
            ));
        }
        Ok(Self {
            lease_id,
            tenant_id,
            operation_id,
            step_id,
            target_id,
            executor_id,
            window,
            trusted_max_duration_secs,
        })
    }

    /// Canonical execution lease identifier.
    #[must_use]
    pub fn lease_id(&self) -> &str {
        &self.lease_id
    }

    /// Bound tenant identifier.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Bound operation identifier.
    #[must_use]
    pub fn operation_id(&self) -> &str {
        &self.operation_id
    }

    /// Bound step identifier.
    #[must_use]
    pub fn step_id(&self) -> &str {
        &self.step_id
    }

    /// Bound target identifier.
    #[must_use]
    pub fn target_id(&self) -> &str {
        &self.target_id
    }

    /// Bound executor identifier.
    #[must_use]
    pub fn executor_id(&self) -> &str {
        &self.executor_id
    }

    /// Authoritative half-open validity window `[issued_at_unix, expires_at_unix)` and duration
    /// ceiling for this execution lease.
    #[must_use]
    pub const fn window(&self) -> LeaseWindow {
        self.window
    }

    /// Verifier-owned trusted maximum lease duration ceiling (seconds).
    #[must_use]
    pub const fn trusted_max_duration_secs(&self) -> u64 {
        self.trusted_max_duration_secs
    }
}

/// IO-free port used by [`authorize_and_decode_request`] to resolve the authoritative execution
/// lease bound to a decoded [`HostStepRequest`] after peer ACL enforcement and frame decoding.
pub trait HostIpcLeaseLookup {
    /// Resolve the authoritative [`HostIpcLeaseBinding`] for `(tenant_id, lease_id)`.
    ///
    /// Implementations MUST return `Ok(None)` when the requested lease is unknown or revoked.
    ///
    /// # Errors
    ///
    /// Returns an [`ExecutionError`] if the authoritative lease store cannot be queried.
    fn lookup_host_ipc_lease(
        &self,
        tenant_id: &TenantId,
        lease_id: &str,
    ) -> Result<Option<HostIpcLeaseBinding>, ExecutionError>;

    /// Report whether `(tenant_id, lease_id)` has been permanently retired and can NEVER be
    /// reinstated or reused.
    ///
    /// Implementations MUST default to fail-closed (`Ok(false)`) whenever permanent retirement is
    /// not guaranteed (including unknown or temporarily revoked leases), so replay tombstones
    /// remain retained and block re-signed replays if the lease identifier is later reinstated.
    ///
    /// # Errors
    ///
    /// Returns an [`ExecutionError`] if authoritative retirement state cannot be queried.
    fn is_host_ipc_lease_permanently_retired(
        &self,
        _tenant_id: &TenantId,
        _lease_id: &str,
    ) -> Result<bool, ExecutionError> {
        Ok(false)
    }
}

/// In-memory [`HostIpcLeaseLookup`] keyed by `(TenantId, lease_id)` with permanent lease
/// retirement tracking so retired lease identifiers can never be reinstated.
#[derive(Debug, Clone, Default)]
pub struct InMemoryHostIpcLeaseLookup {
    leases: BTreeMap<(TenantId, String), HostIpcLeaseBinding>,
    permanently_retired: BTreeSet<(TenantId, String)>,
}

impl InMemoryHostIpcLeaseLookup {
    /// Construct an empty lease lookup registry.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            leases: BTreeMap::new(),
            permanently_retired: BTreeSet::new(),
        }
    }

    /// Construct a lease lookup registry containing a single authoritative binding.
    #[must_use]
    pub fn single(binding: HostIpcLeaseBinding) -> Self {
        let mut out = Self::new();
        out.insert(binding);
        out
    }

    /// Insert or replace an authoritative lease binding keyed by
    /// `(binding.tenant_id, binding.lease_id)`.
    ///
    /// Permanently retired lease identifiers are never reinstated; use [`Self::try_insert`] when
    /// callers want an explicit error on attempted reuse of a retired lease identifier.
    pub fn insert(&mut self, binding: HostIpcLeaseBinding) {
        let key = (binding.tenant_id.clone(), binding.lease_id.clone());
        if self.permanently_retired.contains(&key) {
            return;
        }
        self.leases.insert(key, binding);
    }

    /// Insert or replace an authoritative lease binding, failing closed with
    /// [`ExecutionError::Conflict`] if `(binding.tenant_id, binding.lease_id)` was permanently
    /// retired.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Conflict`] if the lease identifier has been permanently retired.
    pub fn try_insert(&mut self, binding: HostIpcLeaseBinding) -> Result<(), ExecutionError> {
        let key = (binding.tenant_id.clone(), binding.lease_id.clone());
        if self.permanently_retired.contains(&key) {
            return Err(ExecutionError::Conflict(
                "permanently retired host IPC lease identifier cannot be reinstated",
            ));
        }
        self.leases.insert(key, binding);
        Ok(())
    }

    /// Temporarily remove (revoke) a lease binding by `(tenant_id, lease_id)` without marking it
    /// permanently retired; replay tombstones for this lease remain retained until
    /// [`Self::retire_lease_permanently`] is recorded.
    pub fn remove(&mut self, tenant_id: &TenantId, lease_id: &str) -> Option<HostIpcLeaseBinding> {
        self.leases
            .remove(&(tenant_id.clone(), lease_id.to_owned()))
    }

    /// Permanently retire `(tenant_id, lease_id)`, removing any active binding and preventing
    /// future reinstatement so expired replay tombstones for this lease may safely be pruned.
    pub fn retire_lease_permanently(
        &mut self,
        tenant_id: &TenantId,
        lease_id: &str,
    ) -> Option<HostIpcLeaseBinding> {
        let key = (tenant_id.clone(), lease_id.to_owned());
        self.permanently_retired.insert(key.clone());
        self.leases.remove(&key)
    }
}

impl HostIpcLeaseLookup for InMemoryHostIpcLeaseLookup {
    fn lookup_host_ipc_lease(
        &self,
        tenant_id: &TenantId,
        lease_id: &str,
    ) -> Result<Option<HostIpcLeaseBinding>, ExecutionError> {
        let key = (tenant_id.clone(), lease_id.to_owned());
        if self.permanently_retired.contains(&key) {
            return Ok(None);
        }
        Ok(self.leases.get(&key).cloned())
    }

    fn is_host_ipc_lease_permanently_retired(
        &self,
        tenant_id: &TenantId,
        lease_id: &str,
    ) -> Result<bool, ExecutionError> {
        Ok(self
            .permanently_retired
            .contains(&(tenant_id.clone(), lease_id.to_owned())))
    }
}

/// Adapter-side cryptographic verification context for authenticating [`HostStepRequest`]
/// authorizations in [`SignatureDomain::HostIpcAuthorization`].
#[derive(Clone, Copy)]
pub struct HostIpcAuthContext<'a> {
    /// Canonical target identifier of the local host serving this adapter.
    pub local_target_id: &'a str,
    /// Canonical identifier of this local host-adapter instance.
    pub local_adapter_host_id: &'a str,
    /// Authoritative IO-free lease lookup port queried after peer ACL enforcement and request
    /// decoding to bind `(lease_id, tenant_id, operation_id, step_id, target_id, executor_id)` and
    /// validate the full lease validity window `[issued_at_unix, expires_at_unix)` under clock
    /// uncertainty.
    pub lease_lookup: &'a dyn HostIpcLeaseLookup,
    /// Authoritative clock provider sampled after frame receipt and again immediately before
    /// single-use replay consumption.
    pub clock_provider: &'a dyn HostIpcClockProvider,
    /// Verifier-owned maximum execution lease duration ceiling (seconds) applied independently of
    /// any ceiling carried inside [`HostIpcLeaseBinding`] so a compromised or misconfigured lease
    /// lookup cannot extend accepted lease lifetimes beyond local adapter policy.
    pub trusted_max_lease_duration_secs: u64,
    /// Active cryptographic profile.
    pub crypto_profile: CryptoProfile,
    /// Expected host IPC authorization co-signature suite.
    pub expected_suite: SignatureSuite,
    /// Active cryptographic profile epoch.
    pub profile_epoch: u64,
    /// Optional verified cryptographic profile selection witness.
    pub profile_selection: Option<&'a VerifiedProfileSelection>,
    /// Optional verified reduced-diversity profile exception witness.
    pub profile_exception: Option<&'a VerifiedProfileException>,
    /// Optional expected governance trust-root binding.
    pub expected_trust_root: Option<&'a GovernanceTrustRootBinding>,
    /// Optional observed assurance label.
    pub observed_assurance_label: Option<AssuranceLabel>,
    /// Dedicated trusted component public keys authorized exclusively to sign host IPC
    /// authorizations under [`SignatureDomain::HostIpcAuthorization`].
    pub trusted_keys: &'a [TrustedComponentKey],
    /// Pure-Rust signature verification provider.
    pub signature_verifier: &'a dyn SignatureVerifier,
}

fn encode_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

fn decode_lower_hex(raw: &str) -> Result<Vec<u8>, ExecutionError> {
    let bytes = raw.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(2) {
        return Err(ExecutionError::HostIpc(
            "invalid hex signature encoding in host IPC authorization",
        ));
    }
    let decode_nibble = |b: u8| -> Result<u8, ExecutionError> {
        match b {
            b'0'..=b'9' => Ok(b - b'0'),
            b'a'..=b'f' => Ok(b - b'a' + 10),
            _ => Err(ExecutionError::HostIpc(
                "host IPC signature hex must be lowercase ASCII hexadecimal",
            )),
        }
    };
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for &[hi_b, lo_b] in bytes.as_chunks::<2>().0 {
        let hi = decode_nibble(hi_b)?;
        let lo = decode_nibble(lo_b)?;
        out.push((hi << 4) + lo);
    }
    Ok(out)
}

/// Typed request sent over privileged host IPC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostStepRequest {
    /// Monotonic correlation identifier echoed verbatim in [`HostStepResponse`].
    pub request_id: String,
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Logical operation identifier echoed verbatim in [`HostStepResponse`].
    pub operation_id: String,
    /// Step identifier within the plan echoed verbatim in [`HostStepResponse`].
    pub step_id: String,
    /// Bound destination target identifier echoed verbatim in [`HostStepResponse`].
    pub target_id: String,
    /// Bound destination local host-adapter identifier echoed verbatim in [`HostStepResponse`].
    pub adapter_host_id: String,
    /// Bound invoking executor identifier echoed verbatim in [`HostStepResponse`].
    pub executor_id: String,
    /// Bound execution lease identifier echoed verbatim in [`HostStepResponse`].
    pub lease_id: String,
    /// Bound plan SHA-512 digest echoed verbatim in [`HostStepResponse`].
    pub plan_digest: Sha512Digest,
    /// Closed typed host action echoed verbatim in [`HostStepResponse`].
    pub action: TypedHostAction,
    /// Typed scalar/structured parameters (canonical identifier keys, bounded count).
    pub params: BTreeMap<String, JsonValue>,
    /// Single-use cryptographic authorization bound to every field of this request.
    pub authorization: HostIpcAuthorization,
}

impl HostStepRequest {
    /// Validate all structural and subject-binding invariants of this request before framing or
    /// dispatch.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Validation`] if any identifier, parameter bound, authorization
    /// window, or component signature list is malformed, [`ExecutionError::IntegrityMismatch`] if
    /// the authorization subject digests do not match the canonical request subject, or
    /// [`ExecutionError::CryptoProfileUnavailable`] if the signature domain is invalid.
    pub fn validate(&self) -> Result<(), ExecutionError> {
        let expected_subject = encode_host_ipc_authorization_subject(
            &self.request_id,
            &self.tenant_id,
            &self.operation_id,
            &self.step_id,
            &self.target_id,
            &self.adapter_host_id,
            &self.executor_id,
            &self.lease_id,
            self.plan_digest,
            self.action,
            &self.params,
            self.authorization.issued_at_unix,
            self.authorization.expires_at_unix,
        )?;
        let (expected_sha256, expected_sha512) = hash_host_ipc_subject(&expected_subject)?;
        if self.authorization.envelope.domain != SignatureDomain::HostIpcAuthorization {
            return Err(ExecutionError::CryptoProfileUnavailable {
                limit_id: None,
                reason: "host IPC authorization must use SignatureDomain::HostIpcAuthorization",
            });
        }
        if self.authorization.envelope.canonical_subject != expected_subject
            || self.authorization.envelope.subject_sha256 != expected_sha256
            || self.authorization.envelope.subject_sha512 != expected_sha512
        {
            return Err(ExecutionError::IntegrityMismatch(
                "host IPC authorization envelope does not match canonical request subject",
            ));
        }
        if self.authorization.envelope.components.is_empty()
            || self.authorization.envelope.components.len() > MAX_HOST_IPC_AUTH_COMPONENTS
        {
            return Err(ExecutionError::Validation(
                "host IPC authorization component count is empty or exceeds bound",
            ));
        }
        for comp in &self.authorization.envelope.components {
            if !is_canonical_identifier(&comp.algorithm)
                || !is_canonical_identifier(&comp.key_id)
                || comp.signature.is_empty()
            {
                return Err(ExecutionError::Validation(
                    "host IPC authorization component contains invalid metadata or empty signature",
                ));
            }
        }
        Ok(())
    }

    /// Encode this request into a canonical MCJ-1 [`JsonValue`].
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Validation`], [`ExecutionError::IntegrityMismatch`], or
    /// [`ExecutionError::CryptoProfileUnavailable`] if [`Self::validate`] fails.
    pub fn to_json(&self) -> Result<JsonValue, ExecutionError> {
        self.validate()?;
        let issued_i64 = mcj1_timestamp_i64(
            self.authorization.issued_at_unix,
            "host IPC authorization issued_at_unix exceeds MCJ-1 safe range",
        )?;
        let expires_i64 = mcj1_timestamp_i64(
            self.authorization.expires_at_unix,
            "host IPC authorization expires_at_unix exceeds MCJ-1 safe range",
        )?;
        let mut encoded_components =
            Vec::with_capacity(self.authorization.envelope.components.len());
        for comp in &self.authorization.envelope.components {
            let mut comp_obj = BTreeMap::new();
            comp_obj.insert(
                String::from("algorithm"),
                JsonValue::String(comp.algorithm.clone()),
            );
            comp_obj.insert(
                String::from("key_id"),
                JsonValue::String(comp.key_id.clone()),
            );
            comp_obj.insert(
                String::from("signature_hex"),
                JsonValue::String(encode_lower_hex(&comp.signature)),
            );
            encoded_components.push(JsonValue::Object(comp_obj));
        }
        let mut auth_obj = BTreeMap::new();
        auth_obj.insert(String::from("issued_at_unix"), JsonValue::Int(issued_i64));
        auth_obj.insert(String::from("expires_at_unix"), JsonValue::Int(expires_i64));
        auth_obj.insert(
            String::from("suite"),
            JsonValue::String(self.authorization.envelope.suite.as_str().to_owned()),
        );
        auth_obj.insert(
            String::from("components"),
            JsonValue::Array(encoded_components),
        );

        let mut obj = BTreeMap::new();
        obj.insert(
            String::from("version"),
            JsonValue::Int(HOST_IPC_PROTOCOL_VERSION),
        );
        obj.insert(
            String::from("request_id"),
            JsonValue::String(self.request_id.clone()),
        );
        obj.insert(
            String::from("tenant_id"),
            JsonValue::String(self.tenant_id.as_str().to_owned()),
        );
        obj.insert(
            String::from("operation_id"),
            JsonValue::String(self.operation_id.clone()),
        );
        obj.insert(
            String::from("step_id"),
            JsonValue::String(self.step_id.clone()),
        );
        obj.insert(
            String::from("target_id"),
            JsonValue::String(self.target_id.clone()),
        );
        obj.insert(
            String::from("adapter_host_id"),
            JsonValue::String(self.adapter_host_id.clone()),
        );
        obj.insert(
            String::from("executor_id"),
            JsonValue::String(self.executor_id.clone()),
        );
        obj.insert(
            String::from("lease_id"),
            JsonValue::String(self.lease_id.clone()),
        );
        obj.insert(
            String::from("plan_digest"),
            JsonValue::String(self.plan_digest.to_hex()),
        );
        obj.insert(
            String::from("action"),
            JsonValue::String(self.action.as_str().to_owned()),
        );
        obj.insert(
            String::from("params"),
            JsonValue::Object(self.params.clone()),
        );
        obj.insert(String::from("authorization"), JsonValue::Object(auth_obj));
        Ok(JsonValue::Object(obj))
    }

    /// Parse a closed-schema [`HostStepRequest`] from a canonical MCJ-1 [`JsonValue`].
    ///
    /// Rejects unknown fields, wrong versions, unknown actions/suites, and malformed identifiers
    /// or authorization envelopes.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::HostIpc`], [`ExecutionError::Validation`],
    /// [`ExecutionError::IntegrityMismatch`], or [`ExecutionError::CryptoProfileUnavailable`] on
    /// any schema defect.
    pub fn from_json(value: &JsonValue) -> Result<Self, ExecutionError> {
        let JsonValue::Object(obj) = value else {
            return Err(ExecutionError::HostIpc(
                "request frame must be a JSON object",
            ));
        };
        if obj.len() != 13 {
            return Err(ExecutionError::HostIpc(
                "request frame has unexpected or missing fields",
            ));
        }
        let Some(JsonValue::Int(version)) = obj.get("version") else {
            return Err(ExecutionError::HostIpc("missing or invalid version"));
        };
        if *version != HOST_IPC_PROTOCOL_VERSION {
            return Err(ExecutionError::HostIpc("unsupported host IPC version"));
        }
        let request_id = extract_string(obj, "request_id")?;
        let tenant_raw = extract_string(obj, "tenant_id")?;
        let tenant_id = TenantId::parse(&tenant_raw)
            .map_err(|_| ExecutionError::HostIpc("invalid tenant_id in request"))?;
        let operation_id = extract_string(obj, "operation_id")?;
        let step_id = extract_string(obj, "step_id")?;
        let target_id = extract_string(obj, "target_id")?;
        let adapter_host_id = extract_string(obj, "adapter_host_id")?;
        let executor_id = extract_string(obj, "executor_id")?;
        let lease_id = extract_string(obj, "lease_id")?;
        let digest_raw = extract_string(obj, "plan_digest")?;
        let plan_digest = Sha512Digest::from_hex(&digest_raw)
            .map_err(|_| ExecutionError::HostIpc("invalid plan_digest in request"))?;
        let action_raw = extract_string(obj, "action")?;
        let Some(action) = TypedHostAction::parse(&action_raw) else {
            return Err(ExecutionError::HostIpc("unknown typed host action"));
        };
        let Some(JsonValue::Object(params)) = obj.get("params") else {
            return Err(ExecutionError::HostIpc("missing or invalid params object"));
        };
        let Some(JsonValue::Object(auth_obj)) = obj.get("authorization") else {
            return Err(ExecutionError::HostIpc(
                "missing or invalid authorization object",
            ));
        };
        if auth_obj.len() != 4 {
            return Err(ExecutionError::HostIpc(
                "authorization object has unexpected or missing fields",
            ));
        }
        let issued_at_unix = extract_u64(auth_obj, "issued_at_unix")?;
        let expires_at_unix = extract_u64(auth_obj, "expires_at_unix")?;
        let suite_raw = extract_string(auth_obj, "suite")?;
        let Some(suite) = SignatureSuite::parse(&suite_raw) else {
            return Err(ExecutionError::HostIpc(
                "unknown signature suite in host IPC authorization",
            ));
        };
        let Some(JsonValue::Array(raw_components)) = auth_obj.get("components") else {
            return Err(ExecutionError::HostIpc(
                "missing or invalid components array in host IPC authorization",
            ));
        };
        if raw_components.is_empty() || raw_components.len() > MAX_HOST_IPC_AUTH_COMPONENTS {
            return Err(ExecutionError::HostIpc(
                "host IPC authorization components array is empty or exceeds bound",
            ));
        }
        let mut components = Vec::with_capacity(raw_components.len());
        for entry in raw_components {
            let JsonValue::Object(comp_obj) = entry else {
                return Err(ExecutionError::HostIpc(
                    "host IPC authorization component must be a JSON object",
                ));
            };
            if comp_obj.len() != 3 {
                return Err(ExecutionError::HostIpc(
                    "host IPC authorization component has unexpected or missing fields",
                ));
            }
            let algorithm = extract_string(comp_obj, "algorithm")?;
            let key_id = extract_string(comp_obj, "key_id")?;
            let sig_hex = extract_string(comp_obj, "signature_hex")?;
            let signature = decode_lower_hex(&sig_hex)?;
            components.push(ComponentSignature {
                algorithm,
                key_id,
                signature,
            });
        }

        let canonical_subject = encode_host_ipc_authorization_subject(
            &request_id,
            &tenant_id,
            &operation_id,
            &step_id,
            &target_id,
            &adapter_host_id,
            &executor_id,
            &lease_id,
            plan_digest,
            action,
            params,
            issued_at_unix,
            expires_at_unix,
        )?;
        let (subject_sha256, subject_sha512) = hash_host_ipc_subject(&canonical_subject)?;

        let req = Self {
            request_id,
            tenant_id,
            operation_id,
            step_id,
            target_id,
            adapter_host_id,
            executor_id,
            lease_id,
            plan_digest,
            action,
            params: params.clone(),
            authorization: HostIpcAuthorization {
                issued_at_unix,
                expires_at_unix,
                envelope: CoSignatureEnvelope {
                    domain: SignatureDomain::HostIpcAuthorization,
                    suite,
                    subject_sha256,
                    subject_sha512,
                    canonical_subject,
                    components,
                },
            },
        };
        req.validate()?;
        Ok(req)
    }
}

/// Outcome reported by the privileged local host adapter (planned for the future
/// `muniod host-adapter` daemon entry point) in a [`HostStepResponse`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HostStepOutcome {
    /// Action executed and awaits or passed verification.
    Applied,
    /// Action initiated a planned reboot checkpoint.
    RebootRequired,
    /// Action refused due to policy, safety, or capability constraints.
    Refused,
    /// Action failed with a deterministic error.
    Failed,
}

impl HostStepOutcome {
    /// Canonical wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Applied => "applied",
            Self::RebootRequired => "reboot-required",
            Self::Refused => "refused",
            Self::Failed => "failed",
        }
    }

    /// Parse canonical wire string.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "applied" => Some(Self::Applied),
            "reboot-required" => Some(Self::RebootRequired),
            "refused" => Some(Self::Refused),
            "failed" => Some(Self::Failed),
            _ => None,
        }
    }
}

/// Typed response returned over privileged host IPC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostStepResponse {
    /// Echoed correlation identifier matching [`HostStepRequest::request_id`].
    pub request_id: String,
    /// Echoed owning tenant identifier matching [`HostStepRequest::tenant_id`].
    pub tenant_id: TenantId,
    /// Echoed logical operation identifier matching [`HostStepRequest::operation_id`].
    pub operation_id: String,
    /// Echoed step identifier matching [`HostStepRequest::step_id`].
    pub step_id: String,
    /// Echoed target identifier matching [`HostStepRequest::target_id`].
    pub target_id: String,
    /// Echoed adapter host identifier matching [`HostStepRequest::adapter_host_id`].
    pub adapter_host_id: String,
    /// Echoed executor identifier matching [`HostStepRequest::executor_id`].
    pub executor_id: String,
    /// Echoed lease identifier matching [`HostStepRequest::lease_id`].
    pub lease_id: String,
    /// Echoed bound plan SHA-512 digest matching [`HostStepRequest::plan_digest`].
    pub plan_digest: Sha512Digest,
    /// Echoed closed typed host action matching [`HostStepRequest::action`].
    pub action: TypedHostAction,
    /// Deterministic step outcome.
    pub outcome: HostStepOutcome,
    /// SHA-512 digest of the canonical evidence produced by the host adapter.
    pub evidence_digest: Sha512Digest,
    /// Optional bounded canonical detail code.
    pub detail_code: Option<String>,
}

impl HostStepResponse {
    /// Validate response fields.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Validation`] if `tenant_id` is nil or identifiers are
    /// non-canonical.
    pub fn validate(&self) -> Result<(), ExecutionError> {
        if !is_canonical_identifier(&self.request_id) {
            return Err(ExecutionError::Validation(
                "response request_id must be a canonical identifier",
            ));
        }
        if self.tenant_id.is_nil() {
            return Err(ExecutionError::Validation(
                "response tenant_id must not be the nil UUID",
            ));
        }
        if !is_canonical_identifier(&self.operation_id) {
            return Err(ExecutionError::Validation(
                "response operation_id must be a canonical identifier",
            ));
        }
        if !is_canonical_identifier(&self.step_id) {
            return Err(ExecutionError::Validation(
                "response step_id must be a canonical identifier",
            ));
        }
        if !is_canonical_identifier(&self.target_id) {
            return Err(ExecutionError::Validation(
                "response target_id must be a canonical identifier",
            ));
        }
        if !is_canonical_identifier(&self.adapter_host_id) {
            return Err(ExecutionError::Validation(
                "response adapter_host_id must be a canonical identifier",
            ));
        }
        if !is_canonical_identifier(&self.executor_id) {
            return Err(ExecutionError::Validation(
                "response executor_id must be a canonical identifier",
            ));
        }
        if !is_canonical_identifier(&self.lease_id) {
            return Err(ExecutionError::Validation(
                "response lease_id must be a canonical identifier",
            ));
        }
        if let Some(ref code) = self.detail_code
            && !is_canonical_identifier(code)
        {
            return Err(ExecutionError::Validation(
                "response detail_code must be a canonical identifier",
            ));
        }
        Ok(())
    }

    /// Encode this response as a canonical MCJ-1 [`JsonValue`].
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Validation`] if validation fails.
    pub fn to_json(&self) -> Result<JsonValue, ExecutionError> {
        self.validate()?;
        let mut obj = BTreeMap::new();
        obj.insert(
            String::from("version"),
            JsonValue::Int(HOST_IPC_PROTOCOL_VERSION),
        );
        obj.insert(
            String::from("request_id"),
            JsonValue::String(self.request_id.clone()),
        );
        obj.insert(
            String::from("tenant_id"),
            JsonValue::String(self.tenant_id.as_str().to_owned()),
        );
        obj.insert(
            String::from("operation_id"),
            JsonValue::String(self.operation_id.clone()),
        );
        obj.insert(
            String::from("step_id"),
            JsonValue::String(self.step_id.clone()),
        );
        obj.insert(
            String::from("target_id"),
            JsonValue::String(self.target_id.clone()),
        );
        obj.insert(
            String::from("adapter_host_id"),
            JsonValue::String(self.adapter_host_id.clone()),
        );
        obj.insert(
            String::from("executor_id"),
            JsonValue::String(self.executor_id.clone()),
        );
        obj.insert(
            String::from("lease_id"),
            JsonValue::String(self.lease_id.clone()),
        );
        obj.insert(
            String::from("plan_digest"),
            JsonValue::String(self.plan_digest.to_hex()),
        );
        obj.insert(
            String::from("action"),
            JsonValue::String(self.action.as_str().to_owned()),
        );
        obj.insert(
            String::from("outcome"),
            JsonValue::String(self.outcome.as_str().to_owned()),
        );
        obj.insert(
            String::from("evidence_digest"),
            JsonValue::String(self.evidence_digest.to_hex()),
        );
        if let Some(ref code) = self.detail_code {
            obj.insert(String::from("detail_code"), JsonValue::String(code.clone()));
        }
        Ok(JsonValue::Object(obj))
    }

    /// Parse a closed-schema [`HostStepResponse`] from a canonical MCJ-1 [`JsonValue`].
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::HostIpc`] or [`ExecutionError::Validation`] on any schema defect.
    pub fn from_json(value: &JsonValue) -> Result<Self, ExecutionError> {
        let JsonValue::Object(obj) = value else {
            return Err(ExecutionError::HostIpc(
                "response frame must be a JSON object",
            ));
        };
        let expected_len = if obj.contains_key("detail_code") {
            14
        } else {
            13
        };
        if obj.len() != expected_len {
            return Err(ExecutionError::HostIpc(
                "response frame has unexpected or missing fields",
            ));
        }
        let Some(JsonValue::Int(version)) = obj.get("version") else {
            return Err(ExecutionError::HostIpc("missing or invalid version"));
        };
        if *version != HOST_IPC_PROTOCOL_VERSION {
            return Err(ExecutionError::HostIpc("unsupported host IPC version"));
        }
        let request_id = extract_string(obj, "request_id")?;
        let tenant_raw = extract_string(obj, "tenant_id")?;
        let tenant_id = TenantId::parse(&tenant_raw)
            .map_err(|_| ExecutionError::HostIpc("invalid tenant_id in response"))?;
        let operation_id = extract_string(obj, "operation_id")?;
        let step_id = extract_string(obj, "step_id")?;
        let target_id = extract_string(obj, "target_id")?;
        let adapter_host_id = extract_string(obj, "adapter_host_id")?;
        let executor_id = extract_string(obj, "executor_id")?;
        let lease_id = extract_string(obj, "lease_id")?;
        let plan_digest_raw = extract_string(obj, "plan_digest")?;
        let plan_digest = Sha512Digest::from_hex(&plan_digest_raw)
            .map_err(|_| ExecutionError::HostIpc("invalid plan_digest in response"))?;
        let action_raw = extract_string(obj, "action")?;
        let Some(action) = TypedHostAction::parse(&action_raw) else {
            return Err(ExecutionError::HostIpc(
                "unknown typed host action in response",
            ));
        };
        let outcome_raw = extract_string(obj, "outcome")?;
        let Some(outcome) = HostStepOutcome::parse(&outcome_raw) else {
            return Err(ExecutionError::HostIpc("unknown host step outcome"));
        };
        let digest_raw = extract_string(obj, "evidence_digest")?;
        let evidence_digest = Sha512Digest::from_hex(&digest_raw)
            .map_err(|_| ExecutionError::HostIpc("invalid evidence_digest in response"))?;
        let detail_code = if obj.contains_key("detail_code") {
            Some(extract_string(obj, "detail_code")?)
        } else {
            None
        };
        let resp = Self {
            request_id,
            tenant_id,
            operation_id,
            step_id,
            target_id,
            adapter_host_id,
            executor_id,
            lease_id,
            plan_digest,
            action,
            outcome,
            evidence_digest,
            detail_code,
        };
        resp.validate()?;
        Ok(resp)
    }
}

fn extract_string(
    obj: &BTreeMap<String, JsonValue>,
    key: &'static str,
) -> Result<String, ExecutionError> {
    match obj.get(key) {
        Some(JsonValue::String(s)) => Ok(s.clone()),
        _ => Err(ExecutionError::HostIpc(
            "missing or non-string required field",
        )),
    }
}

fn extract_u64(
    obj: &BTreeMap<String, JsonValue>,
    key: &'static str,
) -> Result<u64, ExecutionError> {
    match obj.get(key) {
        Some(JsonValue::Int(v)) => u64::try_from(*v)
            .map_err(|_| ExecutionError::HostIpc("out-of-range integer required field")),
        _ => Err(ExecutionError::HostIpc(
            "missing or non-integer required field",
        )),
    }
}

/// Encode a canonical MCJ-1 [`JsonValue`] into a `u32be` length-prefixed host IPC frame bounded by
/// [`MAX_HOST_IPC_FRAME_BYTES`].
///
/// # Errors
///
/// Returns [`ExecutionError::HostIpc`] if serialization fails or exceeds
/// [`MAX_HOST_IPC_FRAME_BYTES`].
pub fn encode_frame(payload: &JsonValue) -> Result<Vec<u8>, ExecutionError> {
    let body_text = payload
        .to_canonical_string()
        .map_err(|_| ExecutionError::HostIpc("failed to canonicalize host IPC payload"))?;
    let body = body_text.as_bytes();
    if body.len() > MAX_HOST_IPC_FRAME_BYTES {
        return Err(ExecutionError::HostIpc(
            "host IPC payload exceeds 1 MiB frame bound",
        ));
    }
    let len_u32 = u32::try_from(body.len())
        .map_err(|_| ExecutionError::HostIpc("host IPC payload length overflow"))?;
    let mut frame = Vec::with_capacity(4 + body.len());
    frame.extend_from_slice(&len_u32.to_be_bytes());
    frame.extend_from_slice(body);
    Ok(frame)
}

/// Bounded concurrency limiter for accepted host IPC connections.
///
/// Acquired only after OS peer credential authorization succeeds inside
/// [`accept_and_authorize_request`], and released deterministically via RAII when
/// [`HostIpcConnectionPermit`] is dropped.
#[derive(Debug)]
pub struct HostIpcConnectionLimiter {
    max_concurrent: usize,
    active: AtomicUsize,
}

/// RAII permit representing one active in-flight host IPC connection slot.
#[derive(Debug)]
pub struct HostIpcConnectionPermit<'a> {
    limiter: &'a HostIpcConnectionLimiter,
}

impl Drop for HostIpcConnectionPermit<'_> {
    fn drop(&mut self) {
        self.limiter.active.fetch_sub(1, Ordering::AcqRel);
    }
}

impl HostIpcConnectionLimiter {
    /// Construct a concurrency limiter allowing at most `max_concurrent` simultaneous connections.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Validation`] if `max_concurrent` is `0`.
    pub const fn new(max_concurrent: usize) -> Result<Self, ExecutionError> {
        if max_concurrent == 0 {
            return Err(ExecutionError::Validation(
                "host IPC max_concurrent connections must be at least 1",
            ));
        }
        Ok(Self {
            max_concurrent,
            active: AtomicUsize::new(0),
        })
    }

    /// Maximum concurrent connections admitted by this limiter.
    #[must_use]
    pub const fn max_concurrent(&self) -> usize {
        self.max_concurrent
    }

    /// Current number of active in-flight connections holding permits.
    #[must_use]
    pub fn active(&self) -> usize {
        self.active.load(Ordering::Acquire)
    }

    /// Attempt to acquire one concurrency permit without blocking.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Conflict`] if `max_concurrent` permits are already held.
    pub fn try_acquire(&self) -> Result<HostIpcConnectionPermit<'_>, ExecutionError> {
        let mut current = self.active.load(Ordering::Acquire);
        loop {
            if current >= self.max_concurrent {
                return Err(ExecutionError::Conflict(
                    "host IPC concurrent connection limit exceeded",
                ));
            }
            match self.active.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(HostIpcConnectionPermit { limiter: self }),
                Err(observed) => current = observed,
            }
        }
    }
}

/// Transport-level error classification reported by an IO-free [`HostIpcInboundFramePort`]
/// implemented in the concrete host-adapter crate (`munio-host`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HostIpcFrameReadError {
    /// Underlying read timed out or would block past the configured per-read timeout.
    TimedOut,
    /// Underlying adapter failed to apply the per-read timeout (`SO_RCVTIMEO` or pipe deadline).
    TimeoutConfigurationFailed,
    /// Peer closed the connection before the declared frame header or payload completed.
    Truncated,
    /// Non-timeout transport read failure.
    Transport,
}

/// Pure monotonic microsecond clock port used by [`read_bounded_frame_port`] and
/// [`accept_and_authorize_request`] to enforce strict per-frame deadlines without direct OS time
/// syscalls inside `munio-execution`.
pub trait HostIpcMonotonicClock {
    /// Return a non-decreasing monotonic timestamp in microseconds.
    fn now_monotonic_micros(&self) -> u64;
}

/// IO-free inbound frame port implemented by concrete platform host-adapter sockets/pipes in
/// `munio-host` so `munio-execution` performs zero direct OS/socket/filesystem IO.
pub trait HostIpcInboundFramePort {
    /// Configure the maximum blocking duration for the next [`Self::read_chunk`] call.
    ///
    /// Concrete OS socket/pipe adapters MUST apply this timeout (`SO_RCVTIMEO` or equivalent) so a
    /// stalled peer cannot hold a [`HostIpcConnectionPermit`] beyond the active deadline.
    ///
    /// # Errors
    ///
    /// Returns [`HostIpcFrameReadError::TimeoutConfigurationFailed`] if configuring the underlying
    /// transport timeout fails.
    fn set_read_timeout(&mut self, timeout: Option<Duration>) -> Result<(), HostIpcFrameReadError>;

    /// Read up to `dst.len()` bytes into `dst`, returning the number of bytes read (`0` indicates
    /// premature EOF/truncation).
    ///
    /// Concrete OS adapters MUST retry `EINTR` internally and map `WouldBlock`/`TimedOut` to
    /// [`HostIpcFrameReadError::TimedOut`].
    ///
    /// # Errors
    ///
    /// Returns [`HostIpcFrameReadError`] on timeout, truncation, or transport failure.
    fn read_chunk(&mut self, dst: &mut [u8]) -> Result<usize, HostIpcFrameReadError>;
}

fn remaining_deadline_duration<C: HostIpcMonotonicClock>(
    clock: &C,
    deadline_monotonic_micros: u64,
) -> Result<Duration, ExecutionError> {
    let now = clock.now_monotonic_micros();
    if now >= deadline_monotonic_micros {
        return Err(ExecutionError::HostIpc(
            "host IPC frame read deadline exceeded",
        ));
    }
    Ok(Duration::from_micros(deadline_monotonic_micros - now))
}

fn read_exact_bounded_port<P: HostIpcInboundFramePort, C: HostIpcMonotonicClock>(
    port: &mut P,
    clock: &C,
    deadline_monotonic_micros: u64,
    dst: &mut [u8],
    err_msg: &'static str,
) -> Result<(), ExecutionError> {
    let mut filled = 0usize;
    while filled < dst.len() {
        let remaining = remaining_deadline_duration(clock, deadline_monotonic_micros)?;
        port.set_read_timeout(Some(remaining)).map_err(|_| {
            ExecutionError::HostIpc("failed to configure host IPC frame read timeout")
        })?;
        let slice = &mut dst[filled..];
        match port.read_chunk(slice) {
            Ok(0) | Err(HostIpcFrameReadError::Truncated | HostIpcFrameReadError::Transport) => {
                return Err(ExecutionError::HostIpc(err_msg));
            }
            Ok(n) if n > slice.len() => {
                return Err(ExecutionError::HostIpc(
                    "host IPC inbound frame port returned out-of-bounds read length",
                ));
            }
            Ok(n) => {
                filled += n;
                if clock.now_monotonic_micros() >= deadline_monotonic_micros {
                    return Err(ExecutionError::HostIpc(
                        "host IPC frame read deadline exceeded",
                    ));
                }
            }
            Err(HostIpcFrameReadError::TimedOut) => {
                return Err(ExecutionError::HostIpc(
                    "host IPC frame read deadline exceeded",
                ));
            }
            Err(HostIpcFrameReadError::TimeoutConfigurationFailed) => {
                return Err(ExecutionError::HostIpc(
                    "failed to configure host IPC frame read timeout",
                ));
            }
        }
    }
    Ok(())
}

/// Read one length-prefixed host IPC frame incrementally from an IO-free
/// [`HostIpcInboundFramePort`] under a strict monotonic microsecond deadline, configuring
/// [`HostIpcInboundFramePort::set_read_timeout`] before every header and payload read and
/// allocating only as bytes arrive in [`HOST_IPC_READ_CHUNK_BYTES`] chunks.
///
/// Server adapters accepting untrusted peer connections MUST prefer
/// [`accept_and_authorize_request`], which authorizes OS peer credentials and acquires a
/// [`HostIpcConnectionLimiter`] permit **before** reading a single byte.
///
/// # Errors
///
/// Returns [`ExecutionError::HostIpc`] if the monotonic deadline is reached or a read times out,
/// configuring the read timeout fails, header/body is truncated, transport reading fails, or the
/// declared length is outside `1..=MAX_HOST_IPC_FRAME_BYTES`.
pub fn read_bounded_frame_port<P: HostIpcInboundFramePort, C: HostIpcMonotonicClock>(
    port: &mut P,
    clock: &C,
    deadline_monotonic_micros: u64,
) -> Result<Vec<u8>, ExecutionError> {
    let mut header = [0u8; 4];
    read_exact_bounded_port(
        port,
        clock,
        deadline_monotonic_micros,
        &mut header,
        "failed to read host IPC frame header",
    )?;
    let declared_len = u32::from_be_bytes(header) as usize;
    if declared_len == 0 || declared_len > MAX_HOST_IPC_FRAME_BYTES {
        return Err(ExecutionError::HostIpc(
            "host IPC frame length is zero or exceeds 1 MiB bound",
        ));
    }
    let mut frame = Vec::from(header);
    frame.reserve(declared_len.min(HOST_IPC_READ_CHUNK_BYTES));
    let mut chunk = [0u8; HOST_IPC_READ_CHUNK_BYTES];
    let mut remaining = declared_len;
    while remaining > 0 {
        let timeout = remaining_deadline_duration(clock, deadline_monotonic_micros)?;
        port.set_read_timeout(Some(timeout)).map_err(|_| {
            ExecutionError::HostIpc("failed to configure host IPC frame read timeout")
        })?;
        let want = remaining.min(HOST_IPC_READ_CHUNK_BYTES);
        match port.read_chunk(&mut chunk[..want]) {
            Ok(0) | Err(HostIpcFrameReadError::Truncated | HostIpcFrameReadError::Transport) => {
                return Err(ExecutionError::HostIpc(
                    "failed to read host IPC frame payload",
                ));
            }
            Ok(n) if n > want => {
                return Err(ExecutionError::HostIpc(
                    "host IPC inbound frame port returned out-of-bounds read length",
                ));
            }
            Ok(n) => {
                frame.extend_from_slice(&chunk[..n]);
                remaining -= n;
                if clock.now_monotonic_micros() >= deadline_monotonic_micros {
                    return Err(ExecutionError::HostIpc(
                        "host IPC frame read deadline exceeded",
                    ));
                }
            }
            Err(HostIpcFrameReadError::TimedOut) => {
                return Err(ExecutionError::HostIpc(
                    "host IPC frame read deadline exceeded",
                ));
            }
            Err(HostIpcFrameReadError::TimeoutConfigurationFailed) => {
                return Err(ExecutionError::HostIpc(
                    "failed to configure host IPC frame read timeout",
                ));
            }
        }
    }
    Ok(frame)
}

/// Decode a single `u32be` length-prefixed canonical MCJ-1 host IPC frame.
///
/// Rejects truncated frames, trailing bytes, zero-length payloads, frames exceeding
/// [`MAX_HOST_IPC_FRAME_BYTES`], non-UTF-8 bodies, and non-canonical JSON.
///
/// # Errors
///
/// Returns [`ExecutionError::HostIpc`] on any framing or canonicalization defect.
pub fn decode_frame(frame: &[u8]) -> Result<JsonValue, ExecutionError> {
    if frame.len() < 4 {
        return Err(ExecutionError::HostIpc("truncated host IPC frame header"));
    }
    let declared_len = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]) as usize;
    if declared_len == 0 || declared_len > MAX_HOST_IPC_FRAME_BYTES {
        return Err(ExecutionError::HostIpc(
            "host IPC frame length is zero or exceeds 1 MiB bound",
        ));
    }
    let payload_bytes = &frame[4..];
    if payload_bytes.len() != declared_len {
        return Err(ExecutionError::HostIpc(
            "host IPC frame length prefix does not match payload byte length",
        ));
    }
    let text = core::str::from_utf8(payload_bytes)
        .map_err(|_| ExecutionError::HostIpc("host IPC frame payload is not valid UTF-8"))?;
    let parsed = parse_mcj1(text)
        .map_err(|_| ExecutionError::HostIpc("host IPC frame payload is not valid MCJ-1 JSON"))?;
    let canonical = parsed
        .to_canonical_string()
        .map_err(|_| ExecutionError::HostIpc("host IPC canonical re-encoding failed"))?;
    if canonical.as_bytes() != payload_bytes {
        return Err(ExecutionError::HostIpc(
            "host IPC frame payload is not canonical MCJ-1",
        ));
    }
    Ok(parsed)
}

/// IO-free transport port implemented by platform Unix socket / Windows named-pipe adapters.
///
/// Inherits [`HostIpcInboundFramePort`] so [`HostIpcClient::dispatch`] reads responses
/// incrementally through [`read_bounded_frame_port`] under an explicit monotonic deadline and the
/// [`MAX_HOST_IPC_FRAME_BYTES`] (1 MiB) cap without buffering unbounded response bytes inside the
/// transport adapter.
pub trait HostIpcTransport: HostIpcInboundFramePort {
    /// Returns `true` when the local privileged host adapter endpoint is installed and reachable.
    fn is_available(&self) -> bool;

    /// Return the OS-derived peer identity (`SO_PEERCRED`/`LOCAL_PEERCRED` or Windows named-pipe
    /// server SID) of the connected privileged host adapter server.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::AuthDenied`] or [`ExecutionError::HostIpc`] if the OS server peer
    /// identity cannot be obtained.
    fn server_peer_identity(&self) -> Result<PeerIdentity, ExecutionError>;

    /// Return the OS-derived peer identity of the connected local client (enforced by the
    /// privileged host adapter via [`authorize_and_decode_request`]).
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::AuthDenied`] or [`ExecutionError::HostIpc`] if the OS client peer
    /// identity cannot be obtained.
    fn client_peer_identity(&self) -> Result<PeerIdentity, ExecutionError>;

    /// Send an encoded length-prefixed request frame under an explicit remaining `write_timeout`
    /// (`SO_SNDTIMEO` or named-pipe write deadline).
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::CapabilityUnavailable`] when the adapter is absent, or
    /// [`ExecutionError::HostIpc`] / [`ExecutionError::AuthDenied`] on timeout, transport, or ACL
    /// failure.
    fn send_request_frame(
        &mut self,
        request_frame: &[u8],
        write_timeout: Duration,
    ) -> Result<(), ExecutionError>;
}

/// Authenticated [`HostStepRequest`] paired with the retained cryptographic [`PolicyDecision`]
/// (assurance label and reduced-diversity telemetry) from
/// [`SignatureDomain::HostIpcAuthorization`] verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizedHostStepRequest {
    request: HostStepRequest,
    policy_decision: PolicyDecision,
}

impl AuthorizedHostStepRequest {
    /// Authenticated host step request.
    #[must_use]
    pub const fn request(&self) -> &HostStepRequest {
        &self.request
    }

    /// Retained cryptographic policy decision from co-signature verification.
    #[must_use]
    pub const fn policy_decision(&self) -> PolicyDecision {
        self.policy_decision
    }

    /// Consume this authorization wrapper and return `(request, policy_decision)`.
    #[must_use]
    pub fn into_parts(self) -> (HostStepRequest, PolicyDecision) {
        (self.request, self.policy_decision)
    }
}

/// Peer-first server/adapter entrypoint that enforces the full host IPC acceptance ordering over
/// IO-free domain ports:
/// 1. authorizes `os_client_peer` against `client_acl` **before** acquiring a concurrency slot or
///    reading a single byte from `port`;
/// 2. acquires a bounded [`HostIpcConnectionPermit`] from `connection_limiter` (released via RAII
///    on every exit path);
/// 3. reads one length-prefixed frame incrementally under `deadline_monotonic_micros` via
///    [`read_bounded_frame_port`]; and
/// 4. runs [`authorize_and_decode_request`] for schema, destination, lease/window,
///    [`SignatureDomain::HostIpcAuthorization`] co-signature, and exact + logical replay checks.
///
/// # Errors
///
/// Returns [`ExecutionError::AuthDenied`] on unauthorized peer or expired lease/window,
/// [`ExecutionError::Conflict`] on concurrency exhaustion or replay,
/// [`ExecutionError::HostIpc`] / [`ExecutionError::Validation`] on deadline/framing/schema
/// defects, or [`ExecutionError::DeliverySignature`] /
/// [`ExecutionError::CryptoProfileUnavailable`] on cryptographic verification failure.
#[expect(
    clippy::too_many_arguments,
    reason = "Explicit IO-free host IPC server gate receives ACL, limiter, clock, deadline, auth context, replay store, and inbound port without ambient state"
)]
pub fn accept_and_authorize_request<P: HostIpcInboundFramePort, C: HostIpcMonotonicClock>(
    os_client_peer: &PeerIdentity,
    client_acl: &HostIpcAclPolicy,
    connection_limiter: &HostIpcConnectionLimiter,
    clock: &C,
    deadline_monotonic_micros: u64,
    auth_ctx: &HostIpcAuthContext<'_>,
    replay_store: &mut dyn HostIpcReplayStore,
    port: &mut P,
) -> Result<AuthorizedHostStepRequest, ExecutionError> {
    client_acl.authorize_peer(os_client_peer)?;
    let _permit = connection_limiter.try_acquire()?;
    let frame = read_bounded_frame_port(port, clock, deadline_monotonic_micros)?;
    authorize_and_decode_request(os_client_peer, client_acl, auth_ctx, replay_store, &frame)
}

fn validate_host_ipc_lease_binding(
    req: &HostStepRequest,
    lease: &HostIpcLeaseBinding,
) -> Result<(), ExecutionError> {
    if lease.lease_id != req.lease_id
        || lease.tenant_id != req.tenant_id
        || lease.operation_id != req.operation_id
        || lease.step_id != req.step_id
        || lease.target_id != req.target_id
        || lease.executor_id != req.executor_id
    {
        return Err(ExecutionError::AuthDenied(
            "host IPC execution lease binding does not match request identity",
        ));
    }
    Ok(())
}

fn validate_host_ipc_time_window(
    sample: HostIpcClockSample,
    auth: &HostIpcAuthorization,
    lease: &HostIpcLeaseBinding,
    verifier_max_lease_duration_secs: u64,
) -> Result<(), ExecutionError> {
    let effective_max_duration_secs = lease
        .trusted_max_duration_secs
        .min(verifier_max_lease_duration_secs);
    let earliest = sample
        .now_unix
        .checked_sub(sample.clock_uncertainty_secs)
        .ok_or(ExecutionError::Lease(LeaseError::ClockUncertaintyOverflow))?;
    let latest = sample
        .now_unix
        .checked_add(sample.clock_uncertainty_secs)
        .ok_or(ExecutionError::Lease(LeaseError::ClockUncertaintyOverflow))?;
    if earliest < auth.issued_at_unix || latest >= auth.expires_at_unix {
        return Err(ExecutionError::AuthDenied(
            "host IPC authorization is expired or not yet active",
        ));
    }
    let lease_ctx = LeaseHorizonContext {
        now_unix: sample.now_unix,
        clock_uncertainty_secs: sample.clock_uncertainty_secs,
        offline: false,
        offline_elapsed_secs: 0,
        max_offline_secs: 0,
        external_horizon_unix: None,
        strict_stop: false,
    };
    validate_horizon_with_max_duration(lease.window, lease_ctx, effective_max_duration_secs)
        .map_err(|err| match err {
            LeaseError::ClockUncertaintyOverflow => ExecutionError::Lease(err),
            LeaseError::LeaseNotActive | LeaseError::HorizonExceeded => {
                ExecutionError::AuthDenied("host IPC execution lease is expired or not yet active")
            }
            LeaseError::InvalidLeaseWindow => ExecutionError::AuthDenied(
                "host IPC execution lease window is invalid or exceeds trusted duration ceiling",
            ),
            other => ExecutionError::Lease(other),
        })?;
    Ok(())
}

/// Normalize any [`ExecutionError`] returned by [`authorize_and_decode_request`] or
/// [`accept_and_authorize_request`] into a uniform wire-safe denial reason string before sending
/// an error response over the local IPC socket/pipe.
///
/// Pre-verification checks in [`authorize_and_decode_request`] return distinct typed
/// [`ExecutionError`] values for protected local operator audit logs (distinguishing destination
/// mismatch, unknown lease, binding mismatch, expired window, signature failure, and replay).
/// Concrete IPC adapters MUST map authorization, lease, replay, signature, and cryptographic
/// failures through this helper on the wire so an ACL-admitted peer cannot probe whether candidate
/// leases, bindings, or request identifiers exist.
#[must_use]
pub const fn sanitize_host_ipc_wire_error(err: &ExecutionError) -> &'static str {
    match err {
        ExecutionError::HostIpc(_) | ExecutionError::Validation(_) => "malformed host IPC frame",
        _ => "host IPC request denied",
    }
}

/// Server/adapter-side gate that enforces:
/// 1. OS-derived client peer credential against `client_acl` **before** decoding untrusted bytes;
/// 2. canonical MCJ-1 framing and closed-schema decoding of [`HostStepRequest`];
/// 3. local target / adapter-host binding and per-executor OS peer binding via
///    [`HostIpcAclPolicy::authorize_executor_peer`] **before** lease lookup, signature
///    verification, and replay consumption;
/// 4. authoritative lease resolution via `auth_ctx.lease_lookup` and exact identity comparison of
///    `(lease_id, tenant_id, operation_id, step_id, target_id, executor_id)` before signature
///    verification and replay consumption;
/// 5. fresh authoritative clock sampling via `auth_ctx.clock_provider` after frame receipt and
///    conservative validity window `[issued_at_unix, expires_at_unix)` validation for both the
///    request authorization and the authoritative lease window via
///    [`validate_horizon_with_max_duration`];
/// 6. policy-bound composite co-signature verification in
///    [`SignatureDomain::HostIpcAuthorization`] over the complete canonical request subject; and
/// 7. a second authoritative clock sample immediately before replay consumption (rejecting clock
///    regression or expiry crossed during verification) followed by atomic single-use exact +
///    window-independent logical replay consumption in `replay_store` retained for at least the
///    checked lease lifetime.
///
/// # Wire Error Normalization Obligation
///
/// Detailed [`ExecutionError`] variants returned by this function are intended strictly for
/// protected local diagnostics and audit logging. Concrete host IPC adapters MUST collapse wire
/// responses through [`sanitize_host_ipc_wire_error`] so peers cannot distinguish unknown leases,
/// binding mismatches, expired windows, or replayed requests over the IPC transport.
///
/// # Errors
///
/// Returns [`ExecutionError::AuthDenied`] on peer ACL, per-executor peer mismatch, lease
/// lookup/binding mismatch, clock regression, or validity-window/lease failure,
/// [`ExecutionError::HostIpc`] / [`ExecutionError::Validation`] on framing/schema defects,
/// [`ExecutionError::DeliverySignature`] / [`ExecutionError::CryptoProfileUnavailable`] on
/// cryptographic failure, or [`ExecutionError::Conflict`] on replay.
pub fn authorize_and_decode_request(
    os_client_peer: &PeerIdentity,
    client_acl: &HostIpcAclPolicy,
    auth_ctx: &HostIpcAuthContext<'_>,
    replay_store: &mut dyn HostIpcReplayStore,
    frame: &[u8],
) -> Result<AuthorizedHostStepRequest, ExecutionError> {
    if !is_canonical_identifier(auth_ctx.local_target_id)
        || !is_canonical_identifier(auth_ctx.local_adapter_host_id)
    {
        return Err(ExecutionError::Validation(
            "host IPC auth context destination identifiers must be canonical",
        ));
    }
    if auth_ctx.trusted_max_lease_duration_secs == 0 {
        return Err(ExecutionError::Validation(
            "host IPC auth context trusted_max_lease_duration_secs must be positive",
        ));
    }
    client_acl.authorize_peer(os_client_peer)?;
    let req_json = decode_frame(frame)?;
    let req = HostStepRequest::from_json(&req_json)?;

    // Enforce destination target, adapter host, and per-executor OS peer bindings BEFORE lease
    // lookup, signature verification, and replay consumption.
    if req.target_id != auth_ctx.local_target_id
        || req.adapter_host_id != auth_ctx.local_adapter_host_id
    {
        return Err(ExecutionError::AuthDenied(
            "host IPC request target or adapter host does not match local adapter",
        ));
    }
    client_acl.authorize_executor_peer(&req.executor_id, os_client_peer)?;

    // Resolve the authoritative lease binding and verify every identity field BEFORE signature
    // acceptance and replay consumption.
    let lease = auth_ctx
        .lease_lookup
        .lookup_host_ipc_lease(&req.tenant_id, &req.lease_id)?
        .ok_or(ExecutionError::AuthDenied(
            "host IPC execution lease is unknown or not active on this adapter",
        ))?;
    validate_host_ipc_lease_binding(&req, &lease)?;

    let pre_verify_clock = auth_ctx.clock_provider.sample_host_ipc_clock()?;
    validate_host_ipc_time_window(
        pre_verify_clock,
        &req.authorization,
        &lease,
        auth_ctx.trusted_max_lease_duration_secs,
    )?;

    let params_canonical = JsonValue::Object(req.params.clone())
        .to_canonical_string()
        .map_err(|_| ExecutionError::Validation("failed to canonicalize host IPC action params"))?;
    let params_sha512 = try_sha512(params_canonical.as_bytes()).map_err(|_| {
        ExecutionError::CryptoProfileUnavailable {
            limit_id: None,
            reason: "failed to hash canonical host IPC action params (sha512)",
        }
    })?;
    let replay_key = HostIpcReplayKey {
        tenant_id: req.tenant_id.clone(),
        request_id: req.request_id.clone(),
        operation_id: req.operation_id.clone(),
        step_id: req.step_id.clone(),
        target_id: req.target_id.clone(),
        adapter_host_id: req.adapter_host_id.clone(),
        executor_id: req.executor_id.clone(),
        lease_id: req.lease_id.clone(),
        plan_digest: req.plan_digest,
        action: req.action,
        params_sha512,
        subject_sha512: req.authorization.envelope.subject_sha512,
    };
    // Read-only replay precheck BEFORE expensive co-signature verification; atomic single-use
    // consumption still runs below after verification and post-verify lease/clock re-validation.
    if replay_store.is_host_ipc_authorization_consumed(&replay_key)? {
        return Err(ExecutionError::Conflict(
            "host IPC authorization has already been consumed",
        ));
    }

    let policy_decision = verify_cosignature_envelope_with_policy(
        &req.authorization.envelope,
        auth_ctx.crypto_profile,
        SignatureDomain::HostIpcAuthorization,
        auth_ctx.expected_suite,
        auth_ctx.profile_epoch,
        auth_ctx.profile_selection,
        auth_ctx.profile_exception,
        auth_ctx.expected_trust_root,
        auth_ctx.observed_assurance_label,
        auth_ctx.trusted_keys,
        auth_ctx.signature_verifier,
    )?;

    // Re-sample the authoritative clock AND re-lookup the authoritative lease binding immediately
    // before replay consumption so lease revocation or mutation during signature verification
    // cannot bypass admission.
    let post_verify_clock = auth_ctx.clock_provider.sample_host_ipc_clock()?;
    if post_verify_clock.now_unix < pre_verify_clock.now_unix {
        return Err(ExecutionError::AuthDenied(
            "host IPC authoritative clock regressed during verification",
        ));
    }
    let post_lease = auth_ctx
        .lease_lookup
        .lookup_host_ipc_lease(&req.tenant_id, &req.lease_id)?
        .ok_or(ExecutionError::AuthDenied(
            "host IPC execution lease was revoked during verification",
        ))?;
    validate_host_ipc_lease_binding(&req, &post_lease)?;
    if post_lease.window.issued_at_unix < lease.window.issued_at_unix
        || post_lease.window.expires_at_unix < lease.window.expires_at_unix
    {
        return Err(ExecutionError::AuthDenied(
            "host IPC execution lease window regressed during verification",
        ));
    }
    validate_host_ipc_time_window(
        post_verify_clock,
        &req.authorization,
        &post_lease,
        auth_ctx.trusted_max_lease_duration_secs,
    )?;

    let retain_uncertainty = pre_verify_clock
        .clock_uncertainty_secs
        .max(post_verify_clock.clock_uncertainty_secs);
    let retain_base = req
        .authorization
        .expires_at_unix
        .max(lease.window.expires_at_unix)
        .max(post_lease.window.expires_at_unix);
    let retain_until_unix = retain_base
        .checked_add(retain_uncertainty)
        .ok_or(ExecutionError::Lease(LeaseError::ClockUncertaintyOverflow))?;
    replay_store.extend_lease_retention(&req.tenant_id, &req.lease_id, retain_until_unix)?;
    replay_store.consume_host_ipc_authorization(&replay_key, retain_until_unix)?;

    Ok(AuthorizedHostStepRequest {
        request: req,
        policy_decision,
    })
}

/// Framed client that authenticates the privileged adapter server via OS-derived peer credentials
/// bound to `request.adapter_host_id`, enforces closed typed actions and canonical MCJ-1 framing,
/// and correlates `request_id`, `tenant_id`, `operation_id`, `step_id`, `plan_digest`, and
/// `action` on every response.
pub struct HostIpcClient<T> {
    transport: T,
    expected_server_acl: HostIpcServerAclPolicy,
}

impl<T: HostIpcTransport> HostIpcClient<T> {
    /// Construct a new [`HostIpcClient`] bound to a transport and expected per-adapter-host server
    /// peer ACL policy.
    #[must_use]
    pub const fn new(transport: T, expected_server_acl: HostIpcServerAclPolicy) -> Self {
        Self {
            transport,
            expected_server_acl,
        }
    }

    /// Dispatch a validated [`HostStepRequest`] to the authenticated local privileged host adapter
    /// under an explicit monotonic microsecond deadline, writing the request frame with the
    /// remaining write timeout and reading the response frame incrementally via
    /// [`read_bounded_frame_port`] bounded by [`MAX_HOST_IPC_FRAME_BYTES`] (1 MiB).
    ///
    /// Fails closed with:
    /// - [`ExecutionError::CapabilityUnavailable`] (exit 7) when the local host adapter is absent;
    /// - [`ExecutionError::AuthDenied`] when the transport's OS-derived server peer identity fails
    ///   `expected_server_acl` for `request.adapter_host_id`; or
    /// - [`ExecutionError::HostIpc`] if the monotonic deadline expires, framing fails, or
    ///   `(request_id, tenant_id, operation_id, step_id, plan_digest, action)` response
    ///   correlation fails.
    ///
    /// # Errors
    ///
    /// Returns the typed [`ExecutionError`] describing the first failed check.
    pub fn dispatch<C: HostIpcMonotonicClock>(
        &mut self,
        request: &HostStepRequest,
        clock: &C,
        deadline_monotonic_micros: u64,
    ) -> Result<HostStepResponse, ExecutionError> {
        if !self.transport.is_available() {
            return Err(ExecutionError::CapabilityUnavailable {
                limit_id: None,
                reason: "local privileged host adapter is not installed or unavailable",
            });
        }
        let server_peer = self.transport.server_peer_identity()?;
        self.expected_server_acl
            .authorize_adapter_host_peer(&request.adapter_host_id, &server_peer)?;
        let req_json = request.to_json()?;
        let req_frame = encode_frame(&req_json)?;
        let write_timeout = remaining_deadline_duration(clock, deadline_monotonic_micros)?;
        self.transport
            .send_request_frame(&req_frame, write_timeout)?;
        if clock.now_monotonic_micros() >= deadline_monotonic_micros {
            return Err(ExecutionError::HostIpc(
                "host IPC request write deadline exceeded",
            ));
        }
        let resp_frame =
            read_bounded_frame_port(&mut self.transport, clock, deadline_monotonic_micros)?;
        let resp_json = decode_frame(&resp_frame)?;
        let response = HostStepResponse::from_json(&resp_json)?;
        if response.request_id != request.request_id
            || response.tenant_id != request.tenant_id
            || response.operation_id != request.operation_id
            || response.step_id != request.step_id
            || response.target_id != request.target_id
            || response.adapter_host_id != request.adapter_host_id
            || response.executor_id != request.executor_id
            || response.lease_id != request.lease_id
            || response.plan_digest != request.plan_digest
            || response.action != request.action
        {
            return Err(ExecutionError::HostIpc(
                "host IPC response correlation does not match request",
            ));
        }
        Ok(response)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct RetireOnlyLookup {
        retired_lease_id: String,
    }

    impl HostIpcLeaseLookup for RetireOnlyLookup {
        fn lookup_host_ipc_lease(
            &self,
            _tenant_id: &TenantId,
            _lease_id: &str,
        ) -> Result<Option<HostIpcLeaseBinding>, ExecutionError> {
            Ok(None)
        }

        fn is_host_ipc_lease_permanently_retired(
            &self,
            _tenant_id: &TenantId,
            lease_id: &str,
        ) -> Result<bool, ExecutionError> {
            Ok(lease_id == self.retired_lease_id)
        }
    }

    #[test]
    fn replay_guard_accessor_and_partial_tenant_prune_preserve_remaining_tenant()
    -> Result<(), ExecutionError> {
        let mut guard = HostIpcReplayGuard::with_quotas(10, 5, 2);
        assert_eq!(guard.max_entries_per_lease(), 2);

        let tenant = TenantId::parse("33333333-3333-4333-8333-333333333333")
            .map_err(|_| ExecutionError::Validation("invalid test tenant"))?;
        let d1 = try_sha512(b"ipc-k1").map_err(|_| ExecutionError::Validation("digest failed"))?;
        let d2 = try_sha512(b"ipc-k2").map_err(|_| ExecutionError::Validation("digest failed"))?;

        guard.consume_host_ipc_authorization(
            &HostIpcReplayKey {
                tenant_id: tenant.clone(),
                request_id: String::from("req-1"),
                operation_id: String::from("op-1"),
                step_id: String::from("s-1"),
                target_id: String::from("host-1"),
                adapter_host_id: String::from("adapter-1"),
                executor_id: String::from("exec-1"),
                lease_id: String::from("lease-retire"),
                plan_digest: d1,
                action: TypedHostAction::ApplyPolicySetting,
                params_sha512: d1,
                subject_sha512: d1,
            },
            100,
        )?;
        guard.consume_host_ipc_authorization(
            &HostIpcReplayKey {
                tenant_id: tenant,
                request_id: String::from("req-2"),
                operation_id: String::from("op-2"),
                step_id: String::from("s-2"),
                target_id: String::from("host-2"),
                adapter_host_id: String::from("adapter-1"),
                executor_id: String::from("exec-1"),
                lease_id: String::from("lease-keep"),
                plan_digest: d2,
                action: TypedHostAction::ApplyPolicySetting,
                params_sha512: d2,
                subject_sha512: d2,
            },
            100,
        )?;
        assert_eq!(guard.tracked_tenant_count(), 1);

        let lookup = RetireOnlyLookup {
            retired_lease_id: String::from("lease-retire"),
        };
        let evicted = guard.prune_expired(200, &lookup, 0)?;
        assert_eq!(evicted, 1);
        assert_eq!(guard.tracked_tenant_count(), 1);
        assert_eq!(guard.len(), 1);
        Ok(())
    }

    #[test]
    fn prune_expired_retains_unexpired_retired_mutating_actions_and_evicts_at_boundary()
    -> Result<(), ExecutionError> {
        let mut guard = HostIpcReplayGuard::with_quotas(10, 5, 2);
        let tenant = TenantId::parse("44444444-4444-4444-8444-444444444444")
            .map_err(|_| ExecutionError::Validation("invalid test tenant"))?;
        let d1 =
            try_sha512(b"ipc-mut-1").map_err(|_| ExecutionError::Validation("digest failed"))?;
        let lease_key = (tenant.clone(), String::from("lease-retire-mut"));

        guard.consume_host_ipc_authorization(
            &HostIpcReplayKey {
                tenant_id: tenant.clone(),
                request_id: String::from("req-mut-1"),
                operation_id: String::from("op-mut-1"),
                step_id: String::from("s-1"),
                target_id: String::from("host-1"),
                adapter_host_id: String::from("adapter-1"),
                executor_id: String::from("exec-1"),
                lease_id: String::from("lease-retire-mut"),
                plan_digest: d1,
                action: TypedHostAction::ApplyPolicySetting,
                params_sha512: d1,
                subject_sha512: d1,
            },
            500,
        )?;
        assert_eq!(guard.consumed_mutating_actions.len(), 1);
        assert!(guard.mutating_actions_by_lease.contains_key(&lease_key));

        let lookup = RetireOnlyLookup {
            retired_lease_id: String::from("lease-retire-mut"),
        };

        // Before retention deadline (500 > 200): mutating action tombstone and lease index stay live.
        let evicted_early = guard.prune_expired(200, &lookup, 0)?;
        assert_eq!(evicted_early, 0);
        assert_eq!(guard.consumed_mutating_actions.len(), 1);
        assert!(guard.mutating_actions_by_lease.contains_key(&lease_key));
        assert!(guard.lease_retention_floors.contains_key(&lease_key));

        // At exact retention deadline (500 > 500 is false): mutating action evicted and lease floor cleaned.
        let evicted_boundary = guard.prune_expired(500, &lookup, 0)?;
        assert_eq!(evicted_boundary, 1);
        assert!(guard.consumed_mutating_actions.is_empty());
        assert!(!guard.mutating_actions_by_lease.contains_key(&lease_key));
        assert!(!guard.lease_retention_floors.contains_key(&lease_key));
        Ok(())
    }

    #[test]
    fn host_step_commitment_metadata_attach_and_require_gate_roundtrip_and_rejects_invalid()
    -> Result<(), ExecutionError> {
        let mut params = BTreeMap::new();
        params.insert(
            String::from("scope"),
            JsonValue::String(String::from("system-summary")),
        );
        let mut extra = BTreeMap::new();
        assert!(matches!(
            require_host_step_commitment_metadata(&extra),
            Err(ExecutionError::Validation(_))
        ));

        let attached = attach_host_step_commitment_metadata(
            &mut extra,
            TypedHostAction::InspectFacts,
            &params,
        )?;
        let expected = compute_host_step_commitment(TypedHostAction::InspectFacts, &params)?;
        assert_eq!(attached, expected);
        assert_eq!(
            extra.get(crate::work_item::HOST_STEP_COMMITMENT_KEY),
            Some(&format_host_step_commitment_metadata(expected))
        );
        assert_eq!(require_host_step_commitment_metadata(&extra)?, expected);

        // Non-string metadata is rejected.
        let mut bad_type = BTreeMap::new();
        bad_type.insert(
            crate::work_item::HOST_STEP_COMMITMENT_KEY.to_owned(),
            JsonValue::Int(42),
        );
        assert!(matches!(
            require_host_step_commitment_metadata(&bad_type),
            Err(ExecutionError::Validation(_))
        ));

        // Missing sha512: prefix is rejected.
        let mut bad_prefix = BTreeMap::new();
        bad_prefix.insert(
            crate::work_item::HOST_STEP_COMMITMENT_KEY.to_owned(),
            JsonValue::String(expected.to_hex()),
        );
        assert!(matches!(
            require_host_step_commitment_metadata(&bad_prefix),
            Err(ExecutionError::Validation(_))
        ));

        // Uppercase hex is rejected (canonical lowercase sha512 hex only).
        let mut bad_case = BTreeMap::new();
        bad_case.insert(
            crate::work_item::HOST_STEP_COMMITMENT_KEY.to_owned(),
            JsonValue::String(format!("sha512:{}", expected.to_hex().to_ascii_uppercase())),
        );
        assert!(matches!(
            require_host_step_commitment_metadata(&bad_case),
            Err(ExecutionError::Validation(_))
        ));

        // Truncated hex is rejected.
        let mut bad_len = BTreeMap::new();
        bad_len.insert(
            crate::work_item::HOST_STEP_COMMITMENT_KEY.to_owned(),
            JsonValue::String(String::from("sha512:abcd")),
        );
        assert!(matches!(
            require_host_step_commitment_metadata(&bad_len),
            Err(ExecutionError::Validation(_))
        ));

        Ok(())
    }
}
