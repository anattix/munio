//! Isolated approver and independent freshness-anchor authority host for Munio.
//!
//! This crate is intentionally firewalled from management-plane crates (`munio-cli`, `munio-app`
//! (planned), `munio-api` (planned), `munio-store-local`, `munio-store-pg` (planned),
//! `munio-authz`, `munio-bundle`) so the independent freshness-anchor authority operates
//! under a strictly separated principal and storage directory outside backup-rollback domains.
//!
//! The persisted `.munio-approver-principal` policy file enforces application-level principal
//! separation and complements — rather than replaces — OS/host-level process, account, and
//! filesystem isolation.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fmt;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use munio_contracts::digest::Sha512Digest;
use munio_contracts::ids::{MunioExitCode, PrincipalId, TenantId, format_escaped_bounded};
use munio_contracts::mcj1::{JsonValue, MCJ1_MAX_SAFE_INT, parse as parse_mcj1};
use munio_crypto::digest::try_sha512_parts;
use munio_crypto::registry::{
    AssuranceLabel, CryptoProfile, GovernanceTrustRootBinding, SignatureSuite,
    VerifiedProfileException, VerifiedProfileSelection,
};
use munio_crypto::roles::SignatureVerifier;
use munio_crypto::verify::{
    GovernanceTrustRootEntry, GovernanceTrustRootRegister, TrustedComponentKey,
};
use munio_custody::sign::SignatureSigner;
use munio_trust_anchor::fs_guard::{
    ChildStat, FORBIDDEN_FILE_GROUP_OTHER_MASK, TrustedDirHandle, current_effective_uid,
    ensure_supported_platform, open_existing_file_at_path, read_file_bounded,
    same_unix_file_identity,
};
use munio_trust_anchor::{
    AnchorAuthorityConfig, AnchorCryptoPolicy, CheckpointTrustPolicy, DEFAULT_MAX_LOG_BYTES,
    FileAnchorAuthority, FileTenantHighWaterStore, KeySetEpochPolicy, TenantHighWaterStore,
    TrustAnchorError, initialize_anchor_dir_locked, inspect_tenant_log_with_limit,
    lock_anchor_dir_shared, verify_tenant_log_authenticated_with_high_water,
};

/// File name recording the distinct authority principal policy bound to an isolated anchor
/// directory.
pub const APPROVER_PRINCIPAL_FILE: &str = ".munio-approver-principal";

/// Machine-readable refusal reason returned by `anchor serve` when no external signing provider is
/// configured.
pub const REASON_SIGNING_PROVIDER_UNAVAILABLE: &str = "anchor_signing_provider_unavailable";

/// Machine-readable refusal reason returned by `anchor verify-log` when no cryptographic signature
/// verifier backend is configured in the binary.
pub const REASON_SIGNATURE_VERIFIER_UNAVAILABLE: &str = "anchor_signature_verifier_unavailable";

/// Domain separation prefix hashed into [`BoundAnchorKey::public_key_sha512`].
///
/// The canonical fingerprint hashes this NUL-terminated domain tag followed by big-endian `u64`
/// length-prefixed `(algorithm, key_id)` and the raw `public_key` bytes so distinct field
/// boundaries and distinct domains can never collide.
pub const DOMAIN_BOUND_ANCHOR_KEY_SHA512: &[u8] = b"munio:approver:bound-anchor-key:sha512:v1\0";

const PRINCIPAL_SCHEMA: &str = "munio-approver-principal-v1";
const APPROVER_PRINCIPAL_TEMP_PREFIX: &str = ".approver-principal-tmp-";
const PRINCIPAL_FILE_MAX_BYTES: u64 = 16_384;
const TRUST_CONFIG_MAX_BYTES: u64 = 65_536;
const MAX_DISPLAY_BYTES: usize = 160;
static STAGE_SEQ: AtomicU64 = AtomicU64::new(0);

#[cfg(all(test, unix))]
mod principal_fault_injection {
    use std::cell::Cell;

    thread_local! {
        static FAIL_NEXT_UNLINK: Cell<bool> = const { Cell::new(false) };
    }

    pub(super) struct Guard;

    impl Drop for Guard {
        fn drop(&mut self) {
            FAIL_NEXT_UNLINK.with(|flag| flag.set(false));
        }
    }

    pub(super) fn fail_next_unlink() -> Guard {
        FAIL_NEXT_UNLINK.with(|flag| flag.set(true));
        Guard
    }

    pub(super) fn take_fail_next_unlink() -> bool {
        FAIL_NEXT_UNLINK.with(|flag| flag.replace(false))
    }
}

/// Output encoding supported by `munio-approve` subcommands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    /// Human-readable single-line or key-value text output.
    Text,
    /// Canonical MCJ-1 JSON output.
    Json,
}

/// Errors returned by the isolated approver host and principal binding checks.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ApproverError {
    /// Principal identifier failed canonical syntax validation.
    InvalidPrincipal(String),
    /// Authority principal overlaps with an excluded management-plane or repository principal.
    PrincipalOverlap {
        /// Conflicting principal identifier.
        principal: PrincipalId,
    },
    /// Existing anchor directory is already bound to a different authority principal.
    PrincipalMismatch {
        /// Principal already bound on disk.
        bound: PrincipalId,
        /// Conflicting principal requested by caller.
        requested: PrincipalId,
    },
    /// Existing anchor directory is bound with a different set of excluded principals.
    PrincipalExclusionMismatch {
        /// Excluded principals persisted on disk.
        bound_excluded: BTreeSet<PrincipalId>,
        /// Conflicting excluded principals requested by caller.
        requested_excluded: BTreeSet<PrincipalId>,
    },
    /// Excluded principal set was empty without explicit opt-in.
    EmptyExcludedPrincipals,
    /// Existing anchor directory is bound with a different `allow_empty_excluded_principals`
    /// posture.
    AllowEmptyExcludedMismatch {
        /// Posture persisted on disk.
        bound: bool,
        /// Conflicting posture requested by caller.
        requested: bool,
    },
    /// Existing anchor directory is bound with a different `governance_separation_enforced`
    /// posture.
    GovernanceSeparationMismatch {
        /// Posture persisted on disk.
        bound: bool,
        /// Conflicting posture requested by caller.
        requested: bool,
    },
    /// Existing anchor directory is bound with a different set of trusted anchor keys.
    BoundAnchorKeysMismatch {
        /// Number of anchor keys bound on disk.
        bound_count: usize,
        /// Number of anchor keys requested by caller.
        requested_count: usize,
    },
    /// Anchor directory has no bound anchor keys recorded in its principal policy.
    UnboundAnchorKeys,
    /// Anchor directory has no bound cryptographic profile and signature suite recorded in its
    /// principal policy.
    UnboundCryptoPolicy,
    /// Existing anchor directory is bound with a different cryptographic profile or signature
    /// suite.
    BoundCryptoPolicyMismatch {
        /// Cryptographic profile bound on disk.
        bound_profile: CryptoProfile,
        /// Signature suite bound on disk.
        bound_suite: SignatureSuite,
        /// Cryptographic profile requested by caller.
        requested_profile: CryptoProfile,
        /// Signature suite requested by caller.
        requested_suite: SignatureSuite,
    },
    /// Supplied trust configuration's `trusted_keys` do not match the anchor keys bound to the
    /// directory's authority principal.
    TrustConfigKeyMismatch,
    /// Supplied trust configuration or host authority cryptographic profile/suite does not match
    /// the policy bound to the directory's authority principal.
    TrustConfigPolicyMismatch {
        /// Cryptographic profile bound on disk.
        bound_profile: CryptoProfile,
        /// Signature suite bound on disk.
        bound_suite: SignatureSuite,
        /// Cryptographic profile supplied by caller or trust configuration.
        supplied_profile: CryptoProfile,
        /// Signature suite supplied by caller or trust configuration.
        supplied_suite: SignatureSuite,
    },
    /// Trust configuration file is missing, symlinked, oversized, world-writable, or
    /// syntactically invalid.
    InvalidTrustConfig(&'static str),
    /// Principal binding file is missing, symlinked, oversized, world-writable, or syntactically
    /// invalid.
    CorruptPrincipalBinding(&'static str),
    /// Underlying freshness-anchor authority operation failed.
    TrustAnchor(TrustAnchorError),
    /// Filesystem I/O operation failed.
    Io(String),
}

impl fmt::Display for ApproverError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPrincipal(msg) => write!(f, "invalid approver principal: {msg}"),
            Self::PrincipalOverlap { principal } => write!(
                f,
                "anchor authority principal `{}` must be distinct from management and repository principals",
                principal.as_str()
            ),
            Self::PrincipalMismatch { bound, requested } => write!(
                f,
                "anchor directory is bound to principal `{}`, refusing rebind to `{}`",
                bound.as_str(),
                requested.as_str()
            ),
            Self::PrincipalExclusionMismatch {
                bound_excluded,
                requested_excluded,
            } => write!(
                f,
                "anchor directory excluded principals mismatch (bound {} principal(s), requested {} principal(s))",
                bound_excluded.len(),
                requested_excluded.len()
            ),
            Self::EmptyExcludedPrincipals => f.write_str(
                "excluded principals must not be empty unless explicitly opted in",
            ),
            Self::AllowEmptyExcludedMismatch { bound, requested } => write!(
                f,
                "anchor directory allow_empty_excluded_principals posture mismatch (bound {bound}, requested {requested})"
            ),
            Self::GovernanceSeparationMismatch { bound, requested } => write!(
                f,
                "anchor directory governance_separation_enforced posture mismatch (bound {bound}, requested {requested})"
            ),
            Self::BoundAnchorKeysMismatch {
                bound_count,
                requested_count,
            } => write!(
                f,
                "anchor directory bound anchor keys mismatch (bound {bound_count} key(s), requested {requested_count} key(s))"
            ),
            Self::UnboundAnchorKeys => f.write_str(
                "anchor principal binding has no bound anchor keys; initialize with --trust-config to bind trusted keys",
            ),
            Self::UnboundCryptoPolicy => f.write_str(
                "anchor principal binding has no bound cryptographic profile and suite; initialize with --trust-config to bind cryptographic policy",
            ),
            Self::BoundCryptoPolicyMismatch {
                bound_profile,
                bound_suite,
                requested_profile,
                requested_suite,
            } => write!(
                f,
                "anchor directory cryptographic policy mismatch (bound {}/{}, requested {}/{})",
                bound_profile.as_str(),
                bound_suite.as_str(),
                requested_profile.as_str(),
                requested_suite.as_str(),
            ),
            Self::TrustConfigKeyMismatch => f.write_str(
                "trust config trusted_keys do not match keys bound to anchor principal",
            ),
            Self::TrustConfigPolicyMismatch {
                bound_profile,
                bound_suite,
                supplied_profile,
                supplied_suite,
            } => write!(
                f,
                "trust config cryptographic policy {}/{} does not match bound anchor policy {}/{}",
                supplied_profile.as_str(),
                supplied_suite.as_str(),
                bound_profile.as_str(),
                bound_suite.as_str(),
            ),
            Self::InvalidTrustConfig(msg) => {
                write!(f, "invalid trust config: {msg}")
            }
            Self::CorruptPrincipalBinding(msg) => {
                write!(f, "corrupt approver principal binding: {msg}")
            }
            Self::TrustAnchor(err) => write!(f, "trust anchor error: {err}"),
            Self::Io(msg) => write!(f, "approver I/O error: {msg}"),
        }
    }
}

impl std::error::Error for ApproverError {}

impl From<TrustAnchorError> for ApproverError {
    fn from(value: TrustAnchorError) -> Self {
        Self::TrustAnchor(value)
    }
}

/// Cryptographic fingerprint of a trusted freshness-anchor component key bound to an authority
/// principal.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct BoundAnchorKey {
    /// Component signature algorithm identifier (for example `ed25519`, `ml-dsa-65`).
    pub algorithm: String,
    /// Component key identifier.
    pub key_id: String,
    /// Lowercase hexadecimal domain-tagged SHA-512 fingerprint binding `(algorithm, key_id,
    /// public_key)` under [`DOMAIN_BOUND_ANCHOR_KEY_SHA512`].
    pub public_key_sha512: String,
}

impl BoundAnchorKey {
    /// Derive a canonical [`BoundAnchorKey`] fingerprint from a [`TrustedComponentKey`].
    ///
    /// Computes SHA-512 over
    /// `(DOMAIN_BOUND_ANCHOR_KEY_SHA512 || u64_be(algorithm.len()) || algorithm || u64_be(key_id.len()) || key_id || public_key)`.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::CorruptPrincipalBinding`] if `algorithm`, `key_id`, or `public_key`
    /// is empty or digest calculation fails.
    pub fn from_trusted_key(key: &TrustedComponentKey) -> Result<Self, ApproverError> {
        if key.algorithm.is_empty() || key.key_id.is_empty() || key.public_key.is_empty() {
            return Err(ApproverError::CorruptPrincipalBinding(
                "bound anchor key algorithm, key_id, and public_key must not be empty",
            ));
        }
        let alg_len = (key.algorithm.len() as u64).to_be_bytes();
        let kid_len = (key.key_id.len() as u64).to_be_bytes();
        let digest = try_sha512_parts(&[
            DOMAIN_BOUND_ANCHOR_KEY_SHA512,
            &alg_len,
            key.algorithm.as_bytes(),
            &kid_len,
            key.key_id.as_bytes(),
            &key.public_key,
        ])
        .map_err(|_| {
            ApproverError::CorruptPrincipalBinding("failed to hash bound anchor public key")
        })?;
        Ok(Self {
            algorithm: key.algorithm.clone(),
            key_id: key.key_id.clone(),
            public_key_sha512: digest.to_hex(),
        })
    }

    fn validate(&self) -> Result<(), ApproverError> {
        if self.algorithm.is_empty() || self.key_id.is_empty() {
            return Err(ApproverError::CorruptPrincipalBinding(
                "bound anchor key algorithm and key_id must not be empty",
            ));
        }
        if Sha512Digest::from_hex(&self.public_key_sha512).is_err() {
            return Err(ApproverError::CorruptPrincipalBinding(
                "bound anchor key public_key_sha512 must be canonical 128-char lowercase hex",
            ));
        }
        Ok(())
    }

    fn to_json_value(&self) -> JsonValue {
        let mut obj = BTreeMap::new();
        obj.insert(
            String::from("algorithm"),
            JsonValue::String(self.algorithm.clone()),
        );
        obj.insert(
            String::from("key_id"),
            JsonValue::String(self.key_id.clone()),
        );
        obj.insert(
            String::from("public_key_sha512"),
            JsonValue::String(self.public_key_sha512.clone()),
        );
        JsonValue::Object(obj)
    }
}

/// Principal separation and key-attribution configuration for an independent freshness-anchor
/// authority host.
///
/// # Trust boundary
///
/// Principal separation methods on this type compare declared [`PrincipalId`] labels and pin
/// expected anchor keys and cryptographic policy on disk. They do **not** authenticate OS process
/// identity (such as UID, service account, or process credentials). Production deployments MUST
/// enforce OS-level identity separation via dedicated service accounts and `0o700` directory
/// custody.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApproverPrincipalConfig {
    authority_principal: PrincipalId,
    excluded_principals: BTreeSet<PrincipalId>,
    allow_empty_excluded_principals: bool,
    governance_separation_enforced: bool,
    bound_anchor_keys: BTreeSet<BoundAnchorKey>,
    bound_profile: Option<CryptoProfile>,
    bound_suite: Option<SignatureSuite>,
}

impl ApproverPrincipalConfig {
    /// Construct a principal configuration verifying that `excluded_principals` is non-empty and
    /// that `authority_principal` does not overlap with any principal in `excluded_principals`.
    ///
    /// This constructor checks declared [`PrincipalId`] labels only and does not authenticate OS
    /// process identity; enforce OS-level separation using dedicated service accounts and `0o700`
    /// filesystem custody.
    ///
    /// To explicitly acknowledge a deployment with zero excluded principals (for example an
    /// isolated test fixture), call [`Self::new_allowing_empty_exclusions`].
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::EmptyExcludedPrincipals`] if `excluded_principals` is empty, or
    /// [`ApproverError::PrincipalOverlap`] if `authority_principal` appears in
    /// `excluded_principals`.
    pub fn new(
        authority_principal: PrincipalId,
        excluded_principals: impl IntoIterator<Item = PrincipalId>,
    ) -> Result<Self, ApproverError> {
        let excluded: BTreeSet<PrincipalId> = excluded_principals.into_iter().collect();
        if excluded.is_empty() {
            return Err(ApproverError::EmptyExcludedPrincipals);
        }
        if excluded.contains(&authority_principal) {
            return Err(ApproverError::PrincipalOverlap {
                principal: authority_principal,
            });
        }
        Ok(Self {
            authority_principal,
            excluded_principals: excluded,
            allow_empty_excluded_principals: false,
            governance_separation_enforced: true,
            bound_anchor_keys: BTreeSet::new(),
            bound_profile: None,
            bound_suite: None,
        })
    }

    /// Construct a principal configuration that explicitly acknowledges having zero excluded
    /// management/repository principals.
    ///
    /// Like [`Self::new`], this configures declared [`PrincipalId`] metadata only and does not
    /// authenticate OS process identity.
    ///
    /// This opt-in posture is persisted in `.munio-approver-principal` and surfaced in `anchor
    /// status` so audits can distinguish an acknowledged zero-exclusion deployment from an
    /// accidental omission.
    #[must_use]
    pub const fn new_allowing_empty_exclusions(authority_principal: PrincipalId) -> Self {
        Self {
            authority_principal,
            excluded_principals: BTreeSet::new(),
            allow_empty_excluded_principals: true,
            governance_separation_enforced: true,
            bound_anchor_keys: BTreeSet::new(),
            bound_profile: None,
            bound_suite: None,
        }
    }

    /// Record an explicit bootstrap posture allowing empty governance keys during initialization
    /// and subsequent verification against this anchor directory.
    ///
    /// Once persisted in `.munio-approver-principal`, this posture is immutable and cannot be
    /// flipped on re-initialization.
    #[must_use]
    pub const fn with_bootstrap_allow_empty_governance_keys(mut self) -> Self {
        self.governance_separation_enforced = false;
        self
    }

    /// Bind an explicit non-empty set of [`BoundAnchorKey`] fingerprints to this authority
    /// principal.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::CorruptPrincipalBinding`] if `keys` is empty, if any key is
    /// invalid, or if duplicate `(algorithm, key_id)` pairs are supplied.
    pub fn with_bound_anchor_keys(
        mut self,
        keys: impl IntoIterator<Item = BoundAnchorKey>,
    ) -> Result<Self, ApproverError> {
        let mut bound = BTreeSet::new();
        let mut seen_ids = BTreeSet::new();
        for key in keys {
            key.validate()?;
            if !seen_ids.insert((key.algorithm.clone(), key.key_id.clone())) {
                return Err(ApproverError::CorruptPrincipalBinding(
                    "bound_anchor_keys contains duplicate (algorithm, key_id) entry",
                ));
            }
            bound.insert(key);
        }
        if bound.is_empty() {
            return Err(ApproverError::CorruptPrincipalBinding(
                "bound_anchor_keys must not be empty",
            ));
        }
        self.bound_anchor_keys = bound;
        Ok(self)
    }

    /// Derive and bind [`BoundAnchorKey`] fingerprints from trusted component public keys.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::CorruptPrincipalBinding`] if any key is invalid or duplicated.
    pub fn with_bound_trusted_keys(
        self,
        keys: &[TrustedComponentKey],
    ) -> Result<Self, ApproverError> {
        let mut bound = Vec::with_capacity(keys.len());
        for key in keys {
            bound.push(BoundAnchorKey::from_trusted_key(key)?);
        }
        self.with_bound_anchor_keys(bound)
    }

    /// Bind an explicit cryptographic profile and signature suite to this authority principal.
    #[must_use]
    pub const fn with_bound_crypto_policy(
        mut self,
        profile: CryptoProfile,
        suite: SignatureSuite,
    ) -> Self {
        self.bound_profile = Some(profile);
        self.bound_suite = Some(suite);
        self
    }

    /// Return the configured independent anchor authority principal.
    #[must_use]
    pub const fn authority_principal(&self) -> &PrincipalId {
        &self.authority_principal
    }

    /// Return the set of excluded management-plane / repository principals.
    #[must_use]
    pub const fn excluded_principals(&self) -> &BTreeSet<PrincipalId> {
        &self.excluded_principals
    }

    /// Return `true` iff this policy explicitly acknowledged having zero excluded principals.
    #[must_use]
    pub const fn allow_empty_excluded_principals(&self) -> bool {
        self.allow_empty_excluded_principals
    }

    /// Return `true` iff governance key separation is enforced for this anchor directory (the
    /// default unless initialized in bootstrap empty-governance-keys mode).
    #[must_use]
    pub const fn governance_separation_enforced(&self) -> bool {
        self.governance_separation_enforced
    }

    /// Return the canonical set of anchor key fingerprints bound to this authority principal.
    #[must_use]
    pub const fn bound_anchor_keys(&self) -> &BTreeSet<BoundAnchorKey> {
        &self.bound_anchor_keys
    }

    /// Return the cryptographic profile bound to this authority principal, if configured.
    #[must_use]
    pub const fn bound_profile(&self) -> Option<CryptoProfile> {
        self.bound_profile
    }

    /// Return the signature suite bound to this authority principal, if configured.
    #[must_use]
    pub const fn bound_suite(&self) -> Option<SignatureSuite> {
        self.bound_suite
    }

    /// Verify that `(profile, suite)` exactly match the cryptographic policy bound to this
    /// authority principal.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::UnboundCryptoPolicy`] if this policy has no bound cryptographic
    /// profile/suite, or [`ApproverError::TrustConfigPolicyMismatch`] if `profile` or `suite`
    /// differs from the bound values.
    pub fn verify_crypto_policy(
        &self,
        profile: CryptoProfile,
        suite: SignatureSuite,
    ) -> Result<(), ApproverError> {
        let (Some(bound_profile), Some(bound_suite)) = (self.bound_profile, self.bound_suite)
        else {
            return Err(ApproverError::UnboundCryptoPolicy);
        };
        if bound_profile != profile || bound_suite != suite {
            return Err(ApproverError::TrustConfigPolicyMismatch {
                bound_profile,
                bound_suite,
                supplied_profile: profile,
                supplied_suite: suite,
            });
        }
        Ok(())
    }

    /// Verify that `trusted_keys` exactly match the anchor keys bound to this authority principal.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::UnboundAnchorKeys`] if this policy has no bound anchor keys,
    /// [`ApproverError::CorruptPrincipalBinding`] if any supplied key is malformed, or
    /// [`ApproverError::TrustConfigKeyMismatch`] if the derived fingerprint set differs from
    /// [`Self::bound_anchor_keys`].
    pub fn verify_trusted_keys(
        &self,
        trusted_keys: &[TrustedComponentKey],
    ) -> Result<(), ApproverError> {
        if self.bound_anchor_keys.is_empty() {
            return Err(ApproverError::UnboundAnchorKeys);
        }
        let mut supplied = BTreeSet::new();
        let mut seen_ids = BTreeSet::new();
        for key in trusted_keys {
            let bound = BoundAnchorKey::from_trusted_key(key)?;
            if !seen_ids.insert((bound.algorithm.clone(), bound.key_id.clone())) {
                return Err(ApproverError::CorruptPrincipalBinding(
                    "trusted_keys contains duplicate (algorithm, key_id) entry",
                ));
            }
            supplied.insert(bound);
        }
        if supplied != self.bound_anchor_keys {
            return Err(ApproverError::TrustConfigKeyMismatch);
        }
        Ok(())
    }

    /// Verify that `other` is strictly distinct from the anchor authority principal.
    ///
    /// This compares declared [`PrincipalId`] labels only and does not authenticate OS process
    /// identity; enforce OS-level separation using dedicated user/service accounts and `0o700`
    /// filesystem custody.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::PrincipalOverlap`] when `other == self.authority_principal`.
    pub fn ensure_distinct_from(&self, other: &PrincipalId) -> Result<(), ApproverError> {
        if other == &self.authority_principal {
            return Err(ApproverError::PrincipalOverlap {
                principal: other.clone(),
            });
        }
        Ok(())
    }
}

fn map_guard_error(err: TrustAnchorError) -> ApproverError {
    match err {
        TrustAnchorError::CorruptLog(msg) => ApproverError::CorruptPrincipalBinding(msg),
        TrustAnchorError::Io(msg) => ApproverError::Io(msg),
        other => ApproverError::TrustAnchor(other),
    }
}

fn map_trust_config_guard_error(err: TrustAnchorError) -> ApproverError {
    match err {
        TrustAnchorError::CorruptLog(msg) => ApproverError::InvalidTrustConfig(msg),
        TrustAnchorError::Io(msg) => ApproverError::Io(msg),
        other => ApproverError::TrustAnchor(other),
    }
}

fn is_approver_principal_temp_filename(name: &str) -> bool {
    let Some(rest) = name.strip_prefix(APPROVER_PRINCIPAL_TEMP_PREFIX) else {
        return false;
    };
    let mut parts = rest.split('-');
    let (Some(pid), Some(seq), None) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    !pid.is_empty()
        && !seq.is_empty()
        && pid.bytes().all(|b| b.is_ascii_digit())
        && seq.bytes().all(|b| b.is_ascii_digit())
}

fn is_valid_owned_principal_staging_stat(st: &ChildStat, euid: u32) -> bool {
    st.is_file
        && !st.is_symlink
        && st.uid == euid
        && (st.mode & FORBIDDEN_FILE_GROUP_OTHER_MASK) == 0
}

fn count_matching_principal_staging_aliases(
    root_dir: &TrustedDirHandle,
    principal_stat: &ChildStat,
    euid: u32,
) -> Result<u64, ApproverError> {
    let mut matched = 0u64;
    for name in root_dir.read_dir_names().map_err(map_guard_error)? {
        if !is_approver_principal_temp_filename(&name) {
            continue;
        }
        let Some(st) = root_dir.stat_child(&name).map_err(map_guard_error)? else {
            continue;
        };
        if is_valid_owned_principal_staging_stat(&st, euid)
            && same_unix_file_identity(st.dev, principal_stat.dev, st.ino, principal_stat.ino)
        {
            matched = matched.saturating_add(1);
        }
    }
    Ok(matched)
}

fn validate_prelock_principal_state(existing_dir: &TrustedDirHandle) -> Result<(), ApproverError> {
    let Some(st) = existing_dir
        .stat_child(APPROVER_PRINCIPAL_FILE)
        .map_err(map_guard_error)?
    else {
        return Ok(());
    };
    if st.is_symlink {
        return Err(ApproverError::CorruptPrincipalBinding(
            "symlink refused inside anchor directory",
        ));
    }
    if !st.is_file {
        return Err(ApproverError::CorruptPrincipalBinding(
            "expected regular file inside anchor store",
        ));
    }
    if st.nlink <= 1 {
        let _ = existing_dir
            .open_file_readonly(APPROVER_PRINCIPAL_FILE)
            .map_err(map_guard_error)?;
        return Ok(());
    }
    let euid = current_effective_uid().map_err(map_guard_error)?;
    if !is_valid_owned_principal_staging_stat(&st, euid) {
        let _ = existing_dir
            .open_file_readonly(APPROVER_PRINCIPAL_FILE)
            .map_err(map_guard_error)?;
        return Ok(());
    }
    let recoverable_aliases = count_matching_principal_staging_aliases(existing_dir, &st, euid)?;
    if recoverable_aliases == st.nlink - 1 {
        return Ok(());
    }
    Err(ApproverError::CorruptPrincipalBinding(
        "hard-linked file refused inside anchor directory",
    ))
}

fn recover_interrupted_principal_staging(root_dir: &TrustedDirHandle) -> Result<(), ApproverError> {
    root_dir.verify_self().map_err(map_guard_error)?;
    let euid = current_effective_uid().map_err(map_guard_error)?;
    let principal_stat = root_dir
        .stat_child(APPROVER_PRINCIPAL_FILE)
        .map_err(map_guard_error)?;
    if let Some(st) = principal_stat
        && !is_valid_owned_principal_staging_stat(&st, euid)
    {
        return Ok(());
    }
    let mut removed_any = false;
    for name in root_dir.read_dir_names().map_err(map_guard_error)? {
        if !is_approver_principal_temp_filename(&name) {
            continue;
        }
        let Some(st) = root_dir.stat_child(&name).map_err(map_guard_error)? else {
            continue;
        };
        if !is_valid_owned_principal_staging_stat(&st, euid) {
            continue;
        }
        let aliases_principal =
            principal_stat.is_some_and(|p| same_unix_file_identity(st.dev, p.dev, st.ino, p.ino));
        let abandoned_orphan = st.nlink == 1;
        if (aliases_principal || abandoned_orphan)
            && root_dir.unlink_child(&name).map_err(map_guard_error)?
        {
            removed_any = true;
        }
    }
    if removed_any {
        root_dir.sync().map_err(map_guard_error)?;
    }
    Ok(())
}

/// Atomically install a new principal binding file inside `root_dir` without replacing an existing
/// file.
///
/// Uses descriptor-pinned `create_new_file_rw` (`0o600` on Unix) followed by `sync_all`,
/// `verify_opened_file_matches_child`, `link_child_no_replace`, `sync`, `unlink_child` (with
/// error propagation and directory `sync`), and post-unlink `nlink == 1` verification so
/// concurrent writers can never silently overwrite an already-installed principal binding,
/// permissions never follow permissive process umasks, and post-link cleanup failures are never
/// silently ignored.
///
/// Returns `Ok(true)` if the new file was installed, or `Ok(false)` if
/// [`APPROVER_PRINCIPAL_FILE`] already existed.
fn install_principal_file_no_replace(
    root_dir: &TrustedDirHandle,
    bytes: &[u8],
) -> Result<bool, ApproverError> {
    root_dir.verify_self().map_err(map_guard_error)?;
    if let Some(existing) = root_dir
        .stat_child(APPROVER_PRINCIPAL_FILE)
        .map_err(map_guard_error)?
    {
        if existing.is_symlink {
            return Err(ApproverError::CorruptPrincipalBinding(
                "symlink refused inside anchor directory",
            ));
        }
        if !existing.is_file {
            return Err(ApproverError::CorruptPrincipalBinding(
                "expected regular file inside anchor store",
            ));
        }
    }
    let pid = std::process::id();
    let mut created: Option<(String, std::fs::File)> = None;
    for _ in 0..64 {
        let seq = STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!("{APPROVER_PRINCIPAL_TEMP_PREFIX}{pid}-{seq}");
        match root_dir.create_new_file_rw(&tmp_name) {
            Ok(file) => {
                created = Some((tmp_name, file));
                break;
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(ApproverError::Io(err.to_string())),
        }
    }
    let Some((tmp_name, mut tmp_file)) = created else {
        return Err(ApproverError::Io(String::from(
            "unable to allocate unique approver staging file",
        )));
    };
    let install_res = (|| -> Result<bool, ApproverError> {
        tmp_file
            .write_all(bytes)
            .map_err(|err| ApproverError::Io(err.to_string()))?;
        tmp_file
            .sync_all()
            .map_err(|err| ApproverError::Io(err.to_string()))?;
        let _ = root_dir
            .verify_opened_file_matches_child(&tmp_name, &tmp_file)
            .map_err(map_guard_error)?;
        drop(tmp_file);
        let installed = root_dir
            .link_child_no_replace(&tmp_name, APPROVER_PRINCIPAL_FILE)
            .map_err(map_guard_error)?;
        if installed {
            root_dir.sync().map_err(map_guard_error)?;
        }
        Ok(installed)
    })();
    let installed = match install_res {
        Ok(installed) => installed,
        Err(err) => {
            let _ = root_dir.unlink_child(&tmp_name);
            return Err(err);
        }
    };
    #[cfg(all(test, unix))]
    if principal_fault_injection::take_fail_next_unlink() {
        return Err(ApproverError::Io(String::from(
            "injected principal staging unlink failure",
        )));
    }
    if root_dir.unlink_child(&tmp_name).map_err(map_guard_error)? {
        root_dir.sync().map_err(map_guard_error)?;
    }
    if installed {
        let Some(st) = root_dir
            .stat_child(APPROVER_PRINCIPAL_FILE)
            .map_err(map_guard_error)?
        else {
            return Err(ApproverError::CorruptPrincipalBinding(
                "approver principal binding disappeared after installation",
            ));
        };
        if st.nlink != 1 {
            return Err(ApproverError::CorruptPrincipalBinding(
                "hard-linked file refused inside anchor directory",
            ));
        }
    }
    Ok(installed)
}

fn serialize_principal_policy(config: &ApproverPrincipalConfig) -> Result<Vec<u8>, ApproverError> {
    if config.bound_anchor_keys.is_empty() {
        return Err(ApproverError::UnboundAnchorKeys);
    }
    let (Some(profile), Some(suite)) = (config.bound_profile, config.bound_suite) else {
        return Err(ApproverError::UnboundCryptoPolicy);
    };
    let mut map = BTreeMap::new();
    map.insert(
        String::from("allow_empty_excluded_principals"),
        JsonValue::Bool(config.allow_empty_excluded_principals),
    );
    map.insert(
        String::from("authority_principal"),
        JsonValue::String(config.authority_principal.as_str().to_owned()),
    );
    let bound_keys = config
        .bound_anchor_keys
        .iter()
        .map(BoundAnchorKey::to_json_value)
        .collect();
    map.insert(
        String::from("bound_anchor_keys"),
        JsonValue::Array(bound_keys),
    );
    let excluded = config
        .excluded_principals
        .iter()
        .map(|p| JsonValue::String(p.as_str().to_owned()))
        .collect();
    map.insert(
        String::from("excluded_principals"),
        JsonValue::Array(excluded),
    );
    map.insert(
        String::from("governance_separation_enforced"),
        JsonValue::Bool(config.governance_separation_enforced),
    );
    map.insert(
        String::from("profile"),
        JsonValue::String(String::from(profile.as_str())),
    );
    map.insert(
        String::from("schema"),
        JsonValue::String(String::from(PRINCIPAL_SCHEMA)),
    );
    map.insert(
        String::from("suite"),
        JsonValue::String(String::from(suite.as_str())),
    );
    let mut encoded = JsonValue::Object(map)
        .to_canonical_string()
        .map_err(|_| ApproverError::CorruptPrincipalBinding("failed to encode principal policy"))?;
    encoded.push('\n');
    if u64::try_from(encoded.len()).unwrap_or(u64::MAX) > PRINCIPAL_FILE_MAX_BYTES {
        return Err(ApproverError::CorruptPrincipalBinding(
            "approver principal binding exceeds maximum byte size",
        ));
    }
    Ok(encoded.into_bytes())
}

fn parse_bound_anchor_keys(entries: &[JsonValue]) -> Result<Vec<BoundAnchorKey>, ApproverError> {
    let mut out = Vec::with_capacity(entries.len());
    let mut seen_ids = BTreeSet::new();
    let mut prev: Option<BoundAnchorKey> = None;
    for entry in entries {
        let JsonValue::Object(obj) = entry else {
            return Err(ApproverError::CorruptPrincipalBinding(
                "bound_anchor_keys entries must be JSON objects",
            ));
        };
        if obj.len() != 3 {
            return Err(ApproverError::CorruptPrincipalBinding(
                "bound_anchor_keys entry must have exactly algorithm, key_id, and public_key_sha512",
            ));
        }
        let Some(JsonValue::String(algorithm)) = obj.get("algorithm") else {
            return Err(ApproverError::CorruptPrincipalBinding(
                "bound_anchor_keys entry missing string algorithm",
            ));
        };
        let Some(JsonValue::String(key_id)) = obj.get("key_id") else {
            return Err(ApproverError::CorruptPrincipalBinding(
                "bound_anchor_keys entry missing string key_id",
            ));
        };
        let Some(JsonValue::String(public_key_sha512)) = obj.get("public_key_sha512") else {
            return Err(ApproverError::CorruptPrincipalBinding(
                "bound_anchor_keys entry missing string public_key_sha512",
            ));
        };
        let key = BoundAnchorKey {
            algorithm: algorithm.clone(),
            key_id: key_id.clone(),
            public_key_sha512: public_key_sha512.clone(),
        };
        key.validate()?;
        if !seen_ids.insert((key.algorithm.clone(), key.key_id.clone())) {
            return Err(ApproverError::CorruptPrincipalBinding(
                "approver principal binding contains duplicate bound anchor key",
            ));
        }
        if let Some(previous) = &prev
            && &key <= previous
        {
            return Err(ApproverError::CorruptPrincipalBinding(
                "bound_anchor_keys must be strictly sorted in canonical order",
            ));
        }
        prev = Some(key.clone());
        out.push(key);
    }
    Ok(out)
}

fn parse_principal_policy(raw: &str) -> Result<ApproverPrincipalConfig, ApproverError> {
    let Some(stripped) = raw.strip_suffix('\n') else {
        return Err(ApproverError::CorruptPrincipalBinding(
            "approver principal binding must end with LF",
        ));
    };
    if stripped.contains('\n') || stripped.contains('\r') {
        return Err(ApproverError::CorruptPrincipalBinding(
            "approver principal binding must be a single LF-terminated line",
        ));
    }
    let parsed = parse_mcj1(stripped).map_err(|_| {
        ApproverError::CorruptPrincipalBinding(
            "approver principal binding must be a canonical MCJ-1 JSON object",
        )
    })?;
    let canonical = parsed.to_canonical_string().map_err(|_| {
        ApproverError::CorruptPrincipalBinding(
            "approver principal binding must be a canonical MCJ-1 JSON object",
        )
    })?;
    if canonical != stripped {
        return Err(ApproverError::CorruptPrincipalBinding(
            "approver principal binding must be strictly canonical MCJ-1 JSON",
        ));
    }
    let JsonValue::Object(map) = parsed else {
        return Err(ApproverError::CorruptPrincipalBinding(
            "approver principal binding must be a JSON object",
        ));
    };
    if map.len() != 8 {
        return Err(ApproverError::CorruptPrincipalBinding(
            "approver principal binding has unexpected field count",
        ));
    }
    match map.get("schema") {
        Some(JsonValue::String(schema)) if schema == PRINCIPAL_SCHEMA => {}
        _ => {
            return Err(ApproverError::CorruptPrincipalBinding(
                "unsupported approver principal binding schema",
            ));
        }
    }
    let Some(JsonValue::Bool(governance_separation_enforced)) =
        map.get("governance_separation_enforced")
    else {
        return Err(ApproverError::CorruptPrincipalBinding(
            "missing boolean governance_separation_enforced in binding",
        ));
    };
    let Some(JsonValue::String(profile_str)) = map.get("profile") else {
        return Err(ApproverError::CorruptPrincipalBinding(
            "missing profile string in binding",
        ));
    };
    let Some(profile) = CryptoProfile::parse(profile_str) else {
        return Err(ApproverError::CorruptPrincipalBinding(
            "unsupported cryptographic profile in binding",
        ));
    };
    let Some(JsonValue::String(suite_str)) = map.get("suite") else {
        return Err(ApproverError::CorruptPrincipalBinding(
            "missing suite string in binding",
        ));
    };
    let Some(suite) = SignatureSuite::parse(suite_str) else {
        return Err(ApproverError::CorruptPrincipalBinding(
            "unsupported signature suite in binding",
        ));
    };
    let Some(JsonValue::Bool(allow_empty_excluded)) = map.get("allow_empty_excluded_principals")
    else {
        return Err(ApproverError::CorruptPrincipalBinding(
            "missing boolean allow_empty_excluded_principals in binding",
        ));
    };
    let Some(JsonValue::String(authority_raw)) = map.get("authority_principal") else {
        return Err(ApproverError::CorruptPrincipalBinding(
            "missing authority_principal in binding",
        ));
    };
    let authority = PrincipalId::parse(authority_raw).map_err(|_| {
        ApproverError::CorruptPrincipalBinding("invalid canonical principal identifier in binding")
    })?;
    let Some(JsonValue::Array(bound_key_vals)) = map.get("bound_anchor_keys") else {
        return Err(ApproverError::CorruptPrincipalBinding(
            "missing bound_anchor_keys array in binding",
        ));
    };
    let bound_keys = parse_bound_anchor_keys(bound_key_vals)?;
    if bound_keys.is_empty() {
        return Err(ApproverError::CorruptPrincipalBinding(
            "bound_anchor_keys must not be empty",
        ));
    }
    let Some(JsonValue::Array(excluded_vals)) = map.get("excluded_principals") else {
        return Err(ApproverError::CorruptPrincipalBinding(
            "missing excluded_principals array in binding",
        ));
    };
    let mut excluded = Vec::with_capacity(excluded_vals.len());
    let mut prev_excluded: Option<PrincipalId> = None;
    for entry in excluded_vals {
        let JsonValue::String(raw_id) = entry else {
            return Err(ApproverError::CorruptPrincipalBinding(
                "excluded_principals entries must be strings",
            ));
        };
        let parsed_id = PrincipalId::parse(raw_id).map_err(|_| {
            ApproverError::CorruptPrincipalBinding(
                "invalid canonical excluded principal identifier in binding",
            )
        })?;
        if let Some(previous) = &prev_excluded {
            match previous.cmp(&parsed_id) {
                std::cmp::Ordering::Equal => {
                    return Err(ApproverError::CorruptPrincipalBinding(
                        "approver principal binding contains duplicate excluded principal",
                    ));
                }
                std::cmp::Ordering::Greater => {
                    return Err(ApproverError::CorruptPrincipalBinding(
                        "excluded_principals must be strictly sorted in canonical order",
                    ));
                }
                std::cmp::Ordering::Less => {}
            }
        }
        prev_excluded = Some(parsed_id.clone());
        excluded.push(parsed_id);
    }
    let config = if *allow_empty_excluded {
        if !excluded.is_empty() {
            return Err(ApproverError::CorruptPrincipalBinding(
                "allow_empty_excluded_principals cannot be true when excluded_principals is non-empty",
            ));
        }
        ApproverPrincipalConfig::new_allowing_empty_exclusions(authority)
    } else {
        if excluded.is_empty() {
            return Err(ApproverError::CorruptPrincipalBinding(
                "excluded_principals must not be empty unless allow_empty_excluded_principals is true",
            ));
        }
        ApproverPrincipalConfig::new(authority, excluded)?
    };
    let config = if *governance_separation_enforced {
        config
    } else {
        config.with_bootstrap_allow_empty_governance_keys()
    };
    config
        .with_bound_anchor_keys(bound_keys)
        .map(|cfg| cfg.with_bound_crypto_policy(profile, suite))
}

fn is_recoverable_principal_hard_link(root_dir: &TrustedDirHandle) -> bool {
    if let Ok(Some(st)) = root_dir.stat_child(APPROVER_PRINCIPAL_FILE)
        && st.nlink > 1
        && let Ok(euid) = current_effective_uid()
        && is_valid_owned_principal_staging_stat(&st, euid)
        && let Ok(recoverable_aliases) =
            count_matching_principal_staging_aliases(root_dir, &st, euid)
        && recoverable_aliases == st.nlink - 1
    {
        return true;
    }
    false
}

fn read_bound_principal_policy_unlocked(
    root_dir: &TrustedDirHandle,
) -> Result<ApproverPrincipalConfig, ApproverError> {
    root_dir.verify_self().map_err(map_guard_error)?;
    let opened = match root_dir.open_file_readonly(APPROVER_PRINCIPAL_FILE) {
        Ok(file) => file,
        Err(TrustAnchorError::CorruptLog("hard-linked file refused inside anchor directory")) => {
            if is_recoverable_principal_hard_link(root_dir) {
                return Err(ApproverError::CorruptPrincipalBinding(
                    "interrupted approver principal installation left a temporary .approver-principal-tmp-* hard-link alias; re-run `munio-approve anchor init` with the original binding arguments to recover",
                ));
            }
            return Err(ApproverError::CorruptPrincipalBinding(
                "hard-linked file refused inside anchor directory",
            ));
        }
        Err(err) => return Err(map_guard_error(err)),
    };
    let Some(mut file) = opened else {
        return Err(ApproverError::CorruptPrincipalBinding(
            "missing approver principal binding file",
        ));
    };
    let meta = file
        .metadata()
        .map_err(|err| ApproverError::Io(err.to_string()))?;
    if meta.len() > PRINCIPAL_FILE_MAX_BYTES {
        return Err(ApproverError::CorruptPrincipalBinding(
            "approver principal binding exceeds maximum byte size",
        ));
    }
    let bytes = read_file_bounded(
        &mut file,
        PRINCIPAL_FILE_MAX_BYTES,
        TrustAnchorError::CorruptLog("approver principal binding exceeds maximum byte size"),
    )
    .map_err(map_guard_error)?;
    let raw = String::from_utf8(bytes).map_err(|_| {
        ApproverError::CorruptPrincipalBinding("approver principal binding is not valid UTF-8")
    })?;
    parse_principal_policy(&raw)
}

/// Read the full bound authority principal policy (authority principal, excluded management /
/// repository principals, empty-exclusion posture, and bound anchor key fingerprints) from an
/// initialized anchor directory under a shared anchor directory lock.
///
/// # Snapshot semantics
///
/// [`APPROVER_PRINCIPAL_FILE`] is installed immutably without replacement via
/// `link_child_no_replace`, so CLI operations that read the principal policy and then read a
/// tenant log under separate shared anchor directory locks observe a consistent principal-to-log
/// view under this immutable-binding contract. If mutable principal bindings are ever introduced,
/// callers MUST read both the binding and the tenant log under a single shared lock.
///
/// # Errors
///
/// Returns [`ApproverError::CorruptPrincipalBinding`], [`ApproverError::PrincipalOverlap`], or
/// [`ApproverError::TrustAnchor`] if the platform is unsupported or the directory or binding file
/// is missing, symlinked, world-writable, locked exclusively, oversized, or malformed.
pub fn read_bound_principal_policy(root: &Path) -> Result<ApproverPrincipalConfig, ApproverError> {
    ensure_supported_platform().map_err(map_guard_error)?;
    let lock = lock_anchor_dir_shared(root).map_err(|err| match err {
        TrustAnchorError::CorruptLog(
            "anchor directory does not exist" | "missing anchor lock file",
        ) => ApproverError::CorruptPrincipalBinding("missing approver principal binding file"),
        other => map_guard_error(other),
    })?;
    read_bound_principal_policy_unlocked(lock.root_dir())
}

/// Read the bound authority principal from an initialized anchor directory.
///
/// # Errors
///
/// Returns [`ApproverError::CorruptPrincipalBinding`] or [`ApproverError::TrustAnchor`] if the
/// platform is unsupported or the binding file is missing, symlinked, world-writable, oversized,
/// or malformed.
pub fn read_bound_principal(root: &Path) -> Result<PrincipalId, ApproverError> {
    Ok(read_bound_principal_policy(root)?.authority_principal)
}

/// Initialize an isolated anchor directory and bind it to `config` under the exclusive anchor
/// directory lock using descriptor-pinned atomic no-replace file installation.
///
/// If the directory already has a principal binding, both `authority_principal` and
/// `excluded_principals` must match `config` exactly; attempting to rebind to a different
/// principal or different excluded principal set fails closed with
/// [`ApproverError::PrincipalMismatch`] or [`ApproverError::PrincipalExclusionMismatch`].
///
/// # Errors
///
/// Returns [`ApproverError`] if the platform is unsupported, directory initialization fails, lock
/// contention occurs, symlinks or local-store overlap are detected, or the principal binding
/// conflicts with an existing binding.
pub fn bind_anchor_principal(
    root: &Path,
    config: &ApproverPrincipalConfig,
) -> Result<PrincipalId, ApproverError> {
    bind_anchor_principal_detailed(root, config).map(|(principal, _)| principal)
}

fn bind_anchor_principal_detailed(
    root: &Path,
    config: &ApproverPrincipalConfig,
) -> Result<(PrincipalId, bool), ApproverError> {
    ensure_supported_platform().map_err(map_guard_error)?;
    if config.bound_anchor_keys.is_empty() {
        return Err(ApproverError::UnboundAnchorKeys);
    }
    if config.bound_profile.zip(config.bound_suite).is_none() {
        return Err(ApproverError::UnboundCryptoPolicy);
    }
    // Validate pre-existing root and principal binding before creating or mutating any files.
    // Permit proceeding to exclusive-lock recovery only when every extra hard link on
    // `.munio-approver-principal` is accounted for by a valid `.approver-principal-tmp-<pid>-<seq>`
    // staging alias.
    if let Some(existing_dir) = TrustedDirHandle::open_existing_optional(root)? {
        validate_prelock_principal_state(&existing_dir)?;
    }
    let lock = initialize_anchor_dir_locked(root)?;
    let root_dir = lock.root_dir();
    recover_interrupted_principal_staging(root_dir)?;
    if root_dir
        .open_file_readonly(APPROVER_PRINCIPAL_FILE)
        .map_err(map_guard_error)?
        .is_some()
    {
        let bound = verify_existing_principal_binding(root_dir, config)?;
        return Ok((bound, false));
    }
    let serialized = serialize_principal_policy(config)?;
    let installed = install_principal_file_no_replace(root_dir, &serialized)?;
    let bound = verify_existing_principal_binding(root_dir, config)?;
    Ok((bound, installed))
}

fn verify_existing_principal_binding(
    root_dir: &TrustedDirHandle,
    requested: &ApproverPrincipalConfig,
) -> Result<PrincipalId, ApproverError> {
    let existing = read_bound_principal_policy_unlocked(root_dir)?;
    if existing.authority_principal != requested.authority_principal {
        return Err(ApproverError::PrincipalMismatch {
            bound: existing.authority_principal,
            requested: requested.authority_principal.clone(),
        });
    }
    if existing.allow_empty_excluded_principals != requested.allow_empty_excluded_principals {
        return Err(ApproverError::AllowEmptyExcludedMismatch {
            bound: existing.allow_empty_excluded_principals,
            requested: requested.allow_empty_excluded_principals,
        });
    }
    if existing.governance_separation_enforced != requested.governance_separation_enforced {
        return Err(ApproverError::GovernanceSeparationMismatch {
            bound: existing.governance_separation_enforced,
            requested: requested.governance_separation_enforced,
        });
    }
    if existing.excluded_principals != requested.excluded_principals {
        return Err(ApproverError::PrincipalExclusionMismatch {
            bound_excluded: existing.excluded_principals,
            requested_excluded: requested.excluded_principals.clone(),
        });
    }
    if existing.bound_anchor_keys != requested.bound_anchor_keys {
        return Err(ApproverError::BoundAnchorKeysMismatch {
            bound_count: existing.bound_anchor_keys.len(),
            requested_count: requested.bound_anchor_keys.len(),
        });
    }
    let (Some(bound_profile), Some(bound_suite)) = (existing.bound_profile, existing.bound_suite)
    else {
        return Err(ApproverError::UnboundCryptoPolicy);
    };
    let (Some(requested_profile), Some(requested_suite)) =
        (requested.bound_profile, requested.bound_suite)
    else {
        return Err(ApproverError::UnboundCryptoPolicy);
    };
    if bound_profile != requested_profile || bound_suite != requested_suite {
        return Err(ApproverError::BoundCryptoPolicyMismatch {
            bound_profile,
            bound_suite,
            requested_profile,
            requested_suite,
        });
    }
    Ok(existing.authority_principal)
}

/// Isolated approver host pairing a distinct [`ApproverPrincipalConfig`] with a
/// [`FileAnchorAuthority`].
pub struct ApproverAnchorHost<S: SignatureSigner> {
    principal_config: ApproverPrincipalConfig,
    authority: FileAnchorAuthority<S>,
}

impl<S: SignatureSigner> ApproverAnchorHost<S> {
    /// Open or initialize an isolated approver-hosted freshness-anchor authority.
    ///
    /// Fails closed before touching `root` if `authority_config.tail_authenticator` is absent or if
    /// `principal_config` does not cryptographically bind the exact `trusted_keys` carried by
    /// `tail_authenticator`.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError`] if `tail_authenticator` is missing, bound-key attribution fails,
    /// principal isolation checks fail, directory isolation fails, or authority initialization
    /// fails.
    pub fn open(
        root: impl Into<PathBuf>,
        principal_config: ApproverPrincipalConfig,
        authority_config: AnchorAuthorityConfig,
        signer: S,
    ) -> Result<Self, ApproverError> {
        let Some(tail) = authority_config.tail_authenticator.as_ref() else {
            return Err(ApproverError::TrustAnchor(TrustAnchorError::InvalidInput(
                "anchor authority requires a tail_authenticator for cold-load verification",
            )));
        };
        principal_config.verify_trusted_keys(&tail.trusted_keys)?;
        principal_config.verify_crypto_policy(tail.profile, authority_config.suite)?;
        let root_path = root.into();
        let _ = bind_anchor_principal(&root_path, &principal_config)?;
        let persisted = read_bound_principal_policy(&root_path)?;
        let authority = FileAnchorAuthority::open(root_path, authority_config, signer)?;
        Ok(Self {
            principal_config: persisted,
            authority,
        })
    }

    /// Return the bound independent authority principal.
    #[must_use]
    pub const fn principal(&self) -> &PrincipalId {
        self.principal_config.authority_principal()
    }

    /// Return the effective principal policy (authority principal + merged excluded principals).
    #[must_use]
    pub const fn principal_policy(&self) -> &ApproverPrincipalConfig {
        &self.principal_config
    }

    /// Verify that `management_principal` is distinct from this authority host's principal.
    ///
    /// This compares declared [`PrincipalId`] labels only and does not authenticate OS process
    /// identity; enforce OS-level separation using dedicated user/service accounts and `0o700`
    /// filesystem custody.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::PrincipalOverlap`] if `management_principal` matches this host's
    /// bound authority principal.
    pub fn assert_principal_isolated(
        &self,
        management_principal: &PrincipalId,
    ) -> Result<(), ApproverError> {
        self.principal_config
            .ensure_distinct_from(management_principal)
    }

    /// Borrow the underlying [`FileAnchorAuthority`].
    #[must_use]
    pub const fn authority(&self) -> &FileAnchorAuthority<S> {
        &self.authority
    }

    /// Mutably borrow the underlying [`FileAnchorAuthority`].
    #[must_use]
    pub const fn authority_mut(&mut self) -> &mut FileAnchorAuthority<S> {
        &mut self.authority
    }
}

/// Cryptographic verification context injected by host binaries embedding `munio-approver-app`
/// for `anchor verify-log`.
///
/// Keeps [`munio_crypto::verify::GovernanceSignatureVerifier`] sealed while allowing callers to
/// supply cryptographically verified non-genesis profile selection witnesses, reduced-suite
/// exception witnesses, and expected governance trust-root bindings alongside the signature
/// verifier backend.
#[derive(Clone, Copy)]
pub struct AnchorVerificationContext<'a> {
    /// Cryptographic signature verifier backend for freshness-anchor co-signatures.
    pub verifier: &'a dyn SignatureVerifier,
    /// Cryptographic verified profile selection witness (required whenever
    /// `profile_epoch > 0` or `cnsa-2.0` is active).
    pub selection: Option<&'a VerifiedProfileSelection>,
    /// Cryptographically verified reduced-suite exception witness (required for reduced suites
    /// such as `mns2`).
    pub exception: Option<&'a VerifiedProfileException>,
    /// Expected governance trust-root binding for non-genesis selections or exceptions.
    pub expected_trust_root: Option<&'a GovernanceTrustRootBinding>,
    /// Policy governing `(trust_root_id, role_id)` checkpoint trust-coordinate verification.
    pub checkpoint_trust_policy: CheckpointTrustPolicy,
    /// Policy governing `key_set_epoch` verification across verified checkpoints.
    pub key_set_epoch_policy: KeySetEpochPolicy,
}

impl<'a> AnchorVerificationContext<'a> {
    /// Construct a minimal verification context carrying only `verifier`, enforcing consistent
    /// chain-wide `(trust_root_id, role_id)` and monotonic `key_set_epoch` verification.
    #[must_use]
    pub const fn new(verifier: &'a dyn SignatureVerifier) -> Self {
        Self {
            verifier,
            selection: None,
            exception: None,
            expected_trust_root: None,
            checkpoint_trust_policy: CheckpointTrustPolicy::ConsistentChainOnly,
            key_set_epoch_policy: KeySetEpochPolicy::Range {
                min_epoch: 0,
                max_epoch: u64::MAX,
            },
        }
    }

    /// Attach a verified profile selection witness.
    #[must_use]
    pub const fn with_selection(mut self, selection: &'a VerifiedProfileSelection) -> Self {
        self.selection = Some(selection);
        self
    }

    /// Attach a verified reduced-suite exception witness.
    #[must_use]
    pub const fn with_exception(mut self, exception: &'a VerifiedProfileException) -> Self {
        self.exception = Some(exception);
        self
    }

    /// Attach an expected governance trust-root binding.
    #[must_use]
    pub const fn with_expected_trust_root(
        mut self,
        expected_trust_root: &'a GovernanceTrustRootBinding,
    ) -> Self {
        self.expected_trust_root = Some(expected_trust_root);
        self
    }

    /// Configure the checkpoint trust-coordinate policy enforced during log verification.
    #[must_use]
    pub const fn with_checkpoint_trust_policy(mut self, policy: CheckpointTrustPolicy) -> Self {
        self.checkpoint_trust_policy = policy;
        self
    }

    /// Configure the key-set epoch policy enforced during log verification.
    #[must_use]
    pub const fn with_key_set_epoch_policy(mut self, policy: KeySetEpochPolicy) -> Self {
        self.key_set_epoch_policy = policy;
        self
    }
}

struct ParsedTrustConfig {
    profile: CryptoProfile,
    suite: SignatureSuite,
    profile_epoch: u64,
    observed_assurance_label: Option<AssuranceLabel>,
    trusted_keys: Vec<TrustedComponentKey>,
    governance_keys: Vec<TrustedComponentKey>,
    governance_trust_root_binding: Option<GovernanceTrustRootBinding>,
    governance_trust_root_keys: Vec<TrustedComponentKey>,
}

impl ParsedTrustConfig {
    fn all_governance_keys(&self) -> Vec<TrustedComponentKey> {
        let mut keys =
            Vec::with_capacity(self.governance_keys.len() + self.governance_trust_root_keys.len());
        keys.extend(self.governance_keys.iter().cloned());
        keys.extend(self.governance_trust_root_keys.iter().cloned());
        keys
    }
}

fn decode_hex_bytes(raw: &str) -> Result<Vec<u8>, ApproverError> {
    if raw.is_empty() || !raw.len().is_multiple_of(2) {
        return Err(ApproverError::InvalidTrustConfig(
            "trust config public_key_hex must be non-empty even-length lowercase hex",
        ));
    }
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let (pairs, _) = bytes.as_chunks::<2>();
    for &[hi_byte, lo_byte] in pairs {
        let hi = decode_hex_nibble(hi_byte)?;
        let lo = decode_hex_nibble(lo_byte)?;
        out.push((hi << 4) + lo);
    }
    Ok(out)
}

const fn decode_hex_nibble(b: u8) -> Result<u8, ApproverError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        _ => Err(ApproverError::InvalidTrustConfig(
            "trust config public_key_hex contains non-lowercase-hex character",
        )),
    }
}

const fn expected_public_key_len(algorithm: &str) -> Option<usize> {
    match algorithm.as_bytes() {
        b"ed25519" => Some(32),
        b"ml-dsa-65" => Some(1952),
        b"ml-dsa-87" => Some(2592),
        b"slh-dsa-sha2-192s" => Some(48),
        b"slh-dsa-sha2-256s" => Some(64),
        _ => None,
    }
}

fn parse_key_list(
    entries: &[JsonValue],
    require_non_empty: bool,
) -> Result<Vec<TrustedComponentKey>, ApproverError> {
    if require_non_empty && entries.is_empty() {
        return Err(ApproverError::InvalidTrustConfig(
            "trust config trusted_keys must not be empty",
        ));
    }
    let mut keys = Vec::with_capacity(entries.len());
    let mut seen = BTreeSet::new();
    for entry in entries {
        let JsonValue::Object(obj) = entry else {
            return Err(ApproverError::InvalidTrustConfig(
                "trust config key entry must be a JSON object",
            ));
        };
        if obj.len() != 3 {
            return Err(ApproverError::InvalidTrustConfig(
                "trust config key entry must have exactly algorithm, key_id, and public_key_hex",
            ));
        }
        let Some(JsonValue::String(algorithm)) = obj.get("algorithm") else {
            return Err(ApproverError::InvalidTrustConfig(
                "trust config key entry missing string algorithm",
            ));
        };
        let Some(JsonValue::String(key_id)) = obj.get("key_id") else {
            return Err(ApproverError::InvalidTrustConfig(
                "trust config key entry missing string key_id",
            ));
        };
        let Some(JsonValue::String(public_key_hex)) = obj.get("public_key_hex") else {
            return Err(ApproverError::InvalidTrustConfig(
                "trust config key entry missing string public_key_hex",
            ));
        };
        if algorithm.is_empty() || key_id.is_empty() {
            return Err(ApproverError::InvalidTrustConfig(
                "trust config key algorithm and key_id must not be empty",
            ));
        }
        let Some(expected_len) = expected_public_key_len(algorithm) else {
            return Err(ApproverError::InvalidTrustConfig(
                "trust config key specifies unsupported algorithm",
            ));
        };
        if !seen.insert((algorithm.clone(), key_id.clone())) {
            return Err(ApproverError::InvalidTrustConfig(
                "trust config contains duplicate key entry",
            ));
        }
        let public_key = decode_hex_bytes(public_key_hex)?;
        if public_key.len() != expected_len {
            return Err(ApproverError::InvalidTrustConfig(
                "trust config public_key_hex length does not match algorithm",
            ));
        }
        keys.push(TrustedComponentKey {
            algorithm: algorithm.clone(),
            key_id: key_id.clone(),
            public_key,
        });
    }
    Ok(keys)
}

/// Load and structurally validate a canonical MCJ-1 trust configuration file.
///
/// Required fields: `profile`, `suite`, `trusted_keys`, and `governance_keys`.
///
/// Optional fields and default semantics:
/// - `profile_epoch`: defaults to `0` (genesis epoch) when omitted; must be a non-negative MCJ-1
///   safe integer when present.
/// - `observed_assurance_label`: defaults to `None` when omitted.
/// - `governance_trust_root`: defaults to `None` when omitted.
///
/// Governance key separation cannot be disabled from inside the trust configuration file; empty
/// `governance_keys` are only accepted when the anchor directory itself was explicitly initialized
/// in bootstrap mode (`anchor init --bootstrap-allow-empty-governance-keys`).
fn load_trust_config(path: &Path) -> Result<ParsedTrustConfig, ApproverError> {
    ensure_supported_platform().map_err(map_trust_config_guard_error)?;
    let Some(mut file) = open_existing_file_at_path(path).map_err(map_trust_config_guard_error)?
    else {
        return Err(ApproverError::InvalidTrustConfig(
            "trust config file does not exist",
        ));
    };
    let bytes = read_file_bounded(
        &mut file,
        TRUST_CONFIG_MAX_BYTES,
        TrustAnchorError::CorruptLog("trust config file exceeds maximum byte size"),
    )
    .map_err(map_trust_config_guard_error)?;
    let raw = String::from_utf8(bytes)
        .map_err(|_| ApproverError::InvalidTrustConfig("trust config is not valid UTF-8"))?;
    let Some(stripped) = raw.strip_suffix('\n') else {
        return Err(ApproverError::InvalidTrustConfig(
            "trust config must end with a single LF",
        ));
    };
    if stripped.contains('\n') || stripped.contains('\r') {
        return Err(ApproverError::InvalidTrustConfig(
            "trust config must be a single LF-terminated line",
        ));
    }
    let parsed = parse_mcj1(stripped)
        .map_err(|_| ApproverError::InvalidTrustConfig("trust config must be valid MCJ-1 JSON"))?;
    let canonical = parsed
        .to_canonical_string()
        .map_err(|_| ApproverError::InvalidTrustConfig("trust config must be valid MCJ-1 JSON"))?;
    if canonical != stripped {
        return Err(ApproverError::InvalidTrustConfig(
            "trust config must be strictly canonical MCJ-1 JSON",
        ));
    }
    let JsonValue::Object(map) = parsed else {
        return Err(ApproverError::InvalidTrustConfig(
            "trust config root must be a JSON object",
        ));
    };
    const ALLOWED_TRUST_CONFIG_KEYS: [&str; 7] = [
        "governance_keys",
        "governance_trust_root",
        "observed_assurance_label",
        "profile",
        "profile_epoch",
        "suite",
        "trusted_keys",
    ];
    for key in map.keys() {
        if !ALLOWED_TRUST_CONFIG_KEYS.contains(&key.as_str()) {
            return Err(ApproverError::InvalidTrustConfig(
                "trust config contains unexpected field",
            ));
        }
    }
    let Some(JsonValue::String(profile_str)) = map.get("profile") else {
        return Err(ApproverError::InvalidTrustConfig(
            "trust config missing profile string",
        ));
    };
    let Some(profile) = CryptoProfile::parse(profile_str) else {
        return Err(ApproverError::InvalidTrustConfig(
            "trust config specifies unsupported cryptographic profile",
        ));
    };
    let Some(JsonValue::String(suite_str)) = map.get("suite") else {
        return Err(ApproverError::InvalidTrustConfig(
            "trust config missing suite string",
        ));
    };
    let Some(suite) = SignatureSuite::parse(suite_str) else {
        return Err(ApproverError::InvalidTrustConfig(
            "trust config specifies unsupported signature suite",
        ));
    };
    let profile_epoch = match map.get("profile_epoch") {
        None => 0u64,
        Some(JsonValue::Int(raw_epoch)) => u64::try_from(*raw_epoch).map_err(|_| {
            ApproverError::InvalidTrustConfig(
                "trust config profile_epoch must be a non-negative MCJ-1 safe integer",
            )
        })?,
        Some(_) => {
            return Err(ApproverError::InvalidTrustConfig(
                "trust config profile_epoch must be a non-negative integer",
            ));
        }
    };
    let observed_assurance_label = match map.get("observed_assurance_label") {
        None => None,
        Some(JsonValue::String(raw_label)) => {
            let Some(label) = AssuranceLabel::parse(raw_label) else {
                return Err(ApproverError::InvalidTrustConfig(
                    "trust config specifies unsupported observed_assurance_label",
                ));
            };
            Some(label)
        }
        Some(_) => {
            return Err(ApproverError::InvalidTrustConfig(
                "trust config observed_assurance_label must be a string",
            ));
        }
    };
    let Some(JsonValue::Array(trusted_arr)) = map.get("trusted_keys") else {
        return Err(ApproverError::InvalidTrustConfig(
            "trust config missing trusted_keys array",
        ));
    };
    let trusted_keys = parse_key_list(trusted_arr, true)?;
    let Some(JsonValue::Array(gov_arr)) = map.get("governance_keys") else {
        return Err(ApproverError::InvalidTrustConfig(
            "trust config missing governance_keys array",
        ));
    };
    let governance_keys = parse_key_list(gov_arr, false)?;
    let (governance_trust_root_binding, governance_trust_root_keys) = match map
        .get("governance_trust_root")
    {
        None => (None, Vec::new()),
        Some(JsonValue::Object(root_obj)) => {
            if root_obj.len() != 3 {
                return Err(ApproverError::InvalidTrustConfig(
                    "trust config governance_trust_root must have exactly governance_suite, root_epoch, and trusted_keys",
                ));
            }
            let Some(JsonValue::String(gov_suite_str)) = root_obj.get("governance_suite") else {
                return Err(ApproverError::InvalidTrustConfig(
                    "trust config governance_trust_root missing governance_suite string",
                ));
            };
            let Some(governance_suite) = SignatureSuite::parse(gov_suite_str) else {
                return Err(ApproverError::InvalidTrustConfig(
                    "trust config governance_trust_root specifies unsupported governance_suite",
                ));
            };
            let Some(JsonValue::Int(raw_root_epoch)) = root_obj.get("root_epoch") else {
                return Err(ApproverError::InvalidTrustConfig(
                    "trust config governance_trust_root missing integer root_epoch",
                ));
            };
            let root_epoch = u64::try_from(*raw_root_epoch).map_err(|_| {
                ApproverError::InvalidTrustConfig(
                    "trust config governance_trust_root root_epoch must be a non-negative MCJ-1 safe integer",
                )
            })?;
            let Some(JsonValue::Array(root_keys_arr)) = root_obj.get("trusted_keys") else {
                return Err(ApproverError::InvalidTrustConfig(
                    "trust config governance_trust_root missing trusted_keys array",
                ));
            };
            let root_keys = parse_key_list(root_keys_arr, true)?;
            let register = GovernanceTrustRootRegister::from_configured_entries(vec![
                GovernanceTrustRootEntry {
                    root_epoch,
                    governance_suite,
                    trusted_keys: root_keys.clone(),
                },
            ])
            .map_err(|_| {
                ApproverError::InvalidTrustConfig(
                    "trust config governance_trust_root failed governance trust-root validation",
                )
            })?;
            (Some(register.active_root().binding()), root_keys)
        }
        Some(_) => {
            return Err(ApproverError::InvalidTrustConfig(
                "trust config governance_trust_root must be a JSON object",
            ));
        }
    };
    Ok(ParsedTrustConfig {
        profile,
        suite,
        profile_epoch,
        observed_assurance_label,
        trusted_keys,
        governance_keys,
        governance_trust_root_binding,
        governance_trust_root_keys,
    })
}

/// Execute the `munio-approve` CLI using OS-native process arguments and standard streams.
#[must_use]
pub fn run() -> MunioExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    run_os_with_verifier(&args, None, &mut stdout, &mut stderr)
}

/// Execute the `munio-approve` CLI with explicit UTF-8 arguments and output writers.
#[must_use]
pub fn run_with_io<Out: Write, ErrOut: Write>(
    args: &[String],
    stdout: &mut Out,
    stderr: &mut ErrOut,
) -> MunioExitCode {
    let os_args: Vec<OsString> = args.iter().map(OsString::from).collect();
    run_os_with_verifier(&os_args, None, stdout, stderr)
}

/// Execute the `munio-approve` CLI with OS-native arguments and an optional cryptographic
/// [`SignatureVerifier`] backend for `anchor verify-log`.
///
/// Path arguments (`--anchor-dir`, `--trust-config`) preserve OS-native non-UTF-8 paths cleanly,
/// while non-UTF-8 flags or identifiers fail closed with [`MunioExitCode::UsageError`] without
/// panicking.
///
/// # JSON error output contract
///
/// Whenever `-o json` or `--output json` is requested, every non-zero exit (usage, parsing,
/// validation, principal-binding, conflict, or policy refusal) emits a single canonical MCJ-1
/// JSON object to `stdout` with exact fields `{"exit_code":<u8>,"message":<string>,"reason":<string>,"status":"error"}`.
/// In default text mode, errors are written to `stderr` as `error: <message>`.
#[must_use]
pub fn run_os_with_verifier<Out: Write, ErrOut: Write>(
    args: &[OsString],
    verifier: Option<&dyn SignatureVerifier>,
    stdout: &mut Out,
    stderr: &mut ErrOut,
) -> MunioExitCode {
    run_os_with_context(
        args,
        verifier.map(AnchorVerificationContext::new),
        stdout,
        stderr,
    )
}

/// Execute the `munio-approve` CLI with OS-native arguments and an optional
/// [`AnchorVerificationContext`] for `anchor verify-log` (carrying the cryptographic
/// [`SignatureVerifier`] plus optional verified non-genesis profile selection, reduced-suite
/// exception, and governance trust-root binding witnesses).
///
/// Path arguments (`--anchor-dir`, `--trust-config`, `--high-water`) preserve OS-native non-UTF-8
/// paths cleanly, while non-UTF-8 flags or identifiers fail closed with
/// [`MunioExitCode::UsageError`] without panicking.
#[must_use]
pub fn run_os_with_context<Out: Write, ErrOut: Write>(
    args: &[OsString],
    context: Option<AnchorVerificationContext<'_>>,
    stdout: &mut Out,
    stderr: &mut ErrOut,
) -> MunioExitCode {
    if args.is_empty() {
        let _ = writeln!(stderr, "{USAGE}");
        return MunioExitCode::UsageError;
    }
    let error_format = requested_output_format(args);
    let cmd = match os_arg_to_str(&args[0], "command", error_format, stdout, stderr) {
        Ok(s) => s,
        Err(code) => return code,
    };
    match cmd {
        "help" | "--help" | "-h" => {
            if args.len() > 1 {
                return emit_cli_error(
                    error_format,
                    stdout,
                    stderr,
                    MunioExitCode::UsageError,
                    "usage_error",
                    "unexpected argument after help",
                );
            }
            write_usage(stdout, stderr)
        }
        "version" | "--version" | "-V" => handle_version(&args[1..], stdout, stderr),
        "anchor" => handle_anchor(&args[1..], context, stdout, stderr),
        unknown => {
            let escaped = format_escaped_bounded(unknown, MAX_DISPLAY_BYTES);
            emit_cli_error(
                error_format,
                stdout,
                stderr,
                MunioExitCode::UsageError,
                "usage_error",
                &format!("unknown command {escaped}"),
            )
        }
    }
}

fn requested_output_format(args: &[OsString]) -> OutputFormat {
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if let Some(flag) = arg.to_str() {
            if flag == "-o" || flag == "--output" {
                return match iter.next().and_then(|v| v.to_str()) {
                    Some("json") => OutputFormat::Json,
                    _ => OutputFormat::Text,
                };
            }
            if let Some(val) = flag
                .strip_prefix("--output=")
                .or_else(|| flag.strip_prefix("-o="))
            {
                return if val == "json" {
                    OutputFormat::Json
                } else {
                    OutputFormat::Text
                };
            }
        }
    }
    OutputFormat::Text
}

fn split_flag_arg<'a, Out: Write, ErrOut: Write>(
    raw_arg: &'a OsString,
    error_format: OutputFormat,
    stdout: &mut Out,
    stderr: &mut ErrOut,
) -> Result<(&'a str, Option<OsString>), MunioExitCode> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
        let bytes = raw_arg.as_bytes();
        if bytes.starts_with(b"-")
            && let Some(eq_idx) = bytes.iter().position(|&b| b == b'=')
        {
            let flag = std::str::from_utf8(&bytes[..eq_idx]).map_err(|_| {
                let lossy = raw_arg.to_string_lossy();
                let escaped = format_escaped_bounded(&lossy, MAX_DISPLAY_BYTES);
                emit_cli_error(
                    error_format,
                    stdout,
                    stderr,
                    MunioExitCode::UsageError,
                    "usage_error",
                    &format!("non-UTF-8 argument {escaped}"),
                )
            })?;
            let val = OsString::from_vec(bytes[eq_idx + 1..].to_vec());
            return Ok((flag, Some(val)));
        }
    }
    let s = os_arg_to_str(raw_arg, "argument", error_format, stdout, stderr)?;
    #[cfg(not(unix))]
    if s.starts_with('-')
        && let Some((flag, val)) = s.split_once('=')
    {
        return Ok((flag, Some(OsString::from(val))));
    }
    Ok((s, None))
}

fn reject_inline_flag_value<Out: Write, ErrOut: Write>(
    inline: Option<OsString>,
    flag: &str,
    error_format: OutputFormat,
    stdout: &mut Out,
    stderr: &mut ErrOut,
) -> Result<(), MunioExitCode> {
    if inline.is_some() {
        return Err(emit_cli_error(
            error_format,
            stdout,
            stderr,
            MunioExitCode::UsageError,
            "usage_error",
            &format!("{flag} does not accept a value"),
        ));
    }
    Ok(())
}

fn take_flag_str<Out: Write, ErrOut: Write>(
    inline: Option<OsString>,
    iter: &mut std::slice::Iter<'_, OsString>,
    flag: &str,
    label: &str,
    error_format: OutputFormat,
    stdout: &mut Out,
    stderr: &mut ErrOut,
) -> Result<String, MunioExitCode> {
    if let Some(val_os) = inline {
        let val = os_arg_to_str(&val_os, label, error_format, stdout, stderr)?;
        if val.is_empty() {
            return Err(emit_cli_error(
                error_format,
                stdout,
                stderr,
                MunioExitCode::UsageError,
                "usage_error",
                &format!("missing value for {flag}"),
            ));
        }
        return Ok(val.to_owned());
    }
    next_flag_str(iter, flag, label, error_format, stdout, stderr).map(ToOwned::to_owned)
}

fn take_flag_path<Out: Write, ErrOut: Write>(
    inline: Option<OsString>,
    iter: &mut std::slice::Iter<'_, OsString>,
    flag: &str,
    error_format: OutputFormat,
    stdout: &mut Out,
    stderr: &mut ErrOut,
) -> Result<PathBuf, MunioExitCode> {
    if let Some(val_os) = inline {
        if val_os.is_empty() {
            return Err(emit_cli_error(
                error_format,
                stdout,
                stderr,
                MunioExitCode::UsageError,
                "usage_error",
                &format!("missing value for {flag}"),
            ));
        }
        return Ok(PathBuf::from(val_os));
    }
    next_flag_path(iter, flag, error_format, stdout, stderr)
}

fn is_standalone_help(args: &[OsString]) -> bool {
    args.len() == 1 && matches!(args[0].to_str(), Some("help" | "--help" | "-h"))
}

fn emit_cli_error<Out: Write, ErrOut: Write>(
    format: OutputFormat,
    stdout: &mut Out,
    stderr: &mut ErrOut,
    exit_code: MunioExitCode,
    reason: &str,
    message: &str,
) -> MunioExitCode {
    match format {
        OutputFormat::Text => {
            let _ = writeln!(stderr, "error: {message}");
            exit_code
        }
        OutputFormat::Json => {
            let mut map = BTreeMap::new();
            map.insert(
                String::from("exit_code"),
                JsonValue::Int(i64::from(exit_code.code())),
            );
            map.insert(
                String::from("message"),
                JsonValue::String(message.to_owned()),
            );
            map.insert(String::from("reason"), JsonValue::String(reason.to_owned()));
            map.insert(
                String::from("status"),
                JsonValue::String(String::from("error")),
            );
            if emit_json_raw(stdout, stderr, &JsonValue::Object(map)) != MunioExitCode::Ok {
                return MunioExitCode::GeneralError;
            }
            exit_code
        }
    }
}

fn next_flag_str<'a, Out: Write, ErrOut: Write>(
    iter: &mut std::slice::Iter<'a, OsString>,
    flag: &str,
    label: &str,
    error_format: OutputFormat,
    stdout: &mut Out,
    stderr: &mut ErrOut,
) -> Result<&'a str, MunioExitCode> {
    let Some(val_os) = iter.next() else {
        return Err(emit_cli_error(
            error_format,
            stdout,
            stderr,
            MunioExitCode::UsageError,
            "usage_error",
            &format!("missing value for {flag}"),
        ));
    };
    let val = os_arg_to_str(val_os, label, error_format, stdout, stderr)?;
    if val.starts_with('-') {
        return Err(emit_cli_error(
            error_format,
            stdout,
            stderr,
            MunioExitCode::UsageError,
            "usage_error",
            &format!("missing value for {flag}"),
        ));
    }
    Ok(val)
}

fn next_flag_path<Out: Write, ErrOut: Write>(
    iter: &mut std::slice::Iter<'_, OsString>,
    flag: &str,
    error_format: OutputFormat,
    stdout: &mut Out,
    stderr: &mut ErrOut,
) -> Result<PathBuf, MunioExitCode> {
    let Some(val) = iter.next() else {
        return Err(emit_cli_error(
            error_format,
            stdout,
            stderr,
            MunioExitCode::UsageError,
            "usage_error",
            &format!("missing value for {flag}"),
        ));
    };
    if val.as_encoded_bytes().starts_with(b"-") {
        return Err(emit_cli_error(
            error_format,
            stdout,
            stderr,
            MunioExitCode::UsageError,
            "usage_error",
            &format!("missing value for {flag}"),
        ));
    }
    Ok(PathBuf::from(val))
}

fn ensure_flag_unset<T, Out: Write, ErrOut: Write>(
    slot: &Option<T>,
    flag: &str,
    error_format: OutputFormat,
    stdout: &mut Out,
    stderr: &mut ErrOut,
) -> Result<(), MunioExitCode> {
    if slot.is_some() {
        return Err(emit_cli_error(
            error_format,
            stdout,
            stderr,
            MunioExitCode::UsageError,
            "usage_error",
            &format!("duplicate {flag} flag"),
        ));
    }
    Ok(())
}

fn json_non_negative_int<T, Out: Write, ErrOut: Write>(
    value: T,
    field: &str,
    format: OutputFormat,
    stdout: &mut Out,
    stderr: &mut ErrOut,
) -> Result<JsonValue, MunioExitCode>
where
    i64: TryFrom<T>,
{
    match i64::try_from(value) {
        Ok(n) if (0..=MCJ1_MAX_SAFE_INT).contains(&n) => Ok(JsonValue::Int(n)),
        _ => Err(emit_cli_error(
            format,
            stdout,
            stderr,
            MunioExitCode::GeneralError,
            "json_encode_error",
            &format!("{field} exceeds canonical JSON safe integer range"),
        )),
    }
}

fn write_stdout_line<Out: Write, ErrOut: Write>(
    stdout: &mut Out,
    stderr: &mut ErrOut,
    line: &str,
) -> Result<(), MunioExitCode> {
    if let Err(err) = writeln!(stdout, "{line}").and_then(|()| stdout.flush()) {
        let _ = writeln!(stderr, "error: failed to write output: {err}");
        return Err(MunioExitCode::GeneralError);
    }
    Ok(())
}

fn os_arg_to_str<'a, Out: Write, ErrOut: Write>(
    arg: &'a OsString,
    label: &str,
    error_format: OutputFormat,
    stdout: &mut Out,
    stderr: &mut ErrOut,
) -> Result<&'a str, MunioExitCode> {
    match arg.to_str() {
        Some(s) => Ok(s),
        None => {
            let lossy = arg.to_string_lossy();
            let escaped = format_escaped_bounded(&lossy, MAX_DISPLAY_BYTES);
            Err(emit_cli_error(
                error_format,
                stdout,
                stderr,
                MunioExitCode::UsageError,
                "usage_error",
                &format!("non-UTF-8 {label} {escaped}"),
            ))
        }
    }
}

fn parse_max_log_bytes<Out: Write, ErrOut: Write>(
    raw: &str,
    error_format: OutputFormat,
    stdout: &mut Out,
    stderr: &mut ErrOut,
) -> Result<u64, MunioExitCode> {
    let valid_digits = !raw.is_empty() && raw.bytes().all(|b| b.is_ascii_digit());
    if valid_digits
        && let Ok(n) = raw.parse::<u64>()
        && n > 0
        && n < u64::MAX
    {
        return Ok(n);
    }
    let escaped = format_escaped_bounded(raw, MAX_DISPLAY_BYTES);
    Err(emit_cli_error(
        error_format,
        stdout,
        stderr,
        MunioExitCode::UsageError,
        "usage_error",
        &format!("invalid --max-log-bytes value {escaped} (expected positive integer < u64::MAX)"),
    ))
}

const USAGE: &str = "munio-approve — isolated approver and independent freshness-anchor host\n\
     \n\
     USAGE:\n\
       munio-approve help\n\
       munio-approve version [-o text|json]\n\
       munio-approve anchor init --anchor-dir <dir> --principal <id> (--exclude-principal <id>... | --allow-no-excluded-principals) --trust-config <path> [--bootstrap-allow-empty-governance-keys] [-o text|json]\n\
       munio-approve anchor status --anchor-dir <dir> [--tenant <uuid>] [--max-log-bytes <n>] [-o text|json]\n\
       munio-approve anchor inspect-log --anchor-dir <dir> --tenant <uuid> [--max-log-bytes <n>] [-o text|json]\n\
       munio-approve anchor verify-log --anchor-dir <dir> --tenant <uuid> --trust-config <path> (--high-water <dir> | --no-rollback-check) [--max-log-bytes <n>] [-o text|json]\n\
       munio-approve anchor serve --anchor-dir <dir> [-o text|json]\n\
     \n\
     NOTES:\n\
       `anchor verify-log` requires a cryptographic SignatureVerifier injected via library integration;\n\
       the standalone executable fails closed without one (use `anchor inspect-log` for structural checks).\n\
       Values beginning with `-` must be passed inline with `=` (for example `--anchor-dir=-name`);\n\
       separate `--flag -value` form is rejected to prevent mistaking a missing value for another flag.";

fn write_usage<Out: Write, ErrOut: Write>(stdout: &mut Out, stderr: &mut ErrOut) -> MunioExitCode {
    match write_stdout_line(stdout, stderr, USAGE) {
        Ok(()) => MunioExitCode::Ok,
        Err(code) => code,
    }
}

fn parse_output_format(raw: &str) -> Result<OutputFormat, String> {
    match raw {
        "text" => Ok(OutputFormat::Text),
        "json" => Ok(OutputFormat::Json),
        other => Err(format!(
            "unsupported output format {}",
            format_escaped_bounded(other, MAX_DISPLAY_BYTES)
        )),
    }
}

fn emit_json_raw<Out: Write, ErrOut: Write>(
    out: &mut Out,
    stderr: &mut ErrOut,
    value: &JsonValue,
) -> MunioExitCode {
    match value.to_canonical_string() {
        Ok(encoded) => match write_stdout_line(out, stderr, &encoded) {
            Ok(()) => MunioExitCode::Ok,
            Err(code) => code,
        },
        Err(_) => {
            let _ = writeln!(stderr, "error: failed to encode canonical JSON output");
            MunioExitCode::GeneralError
        }
    }
}

fn emit_json<Out: Write, ErrOut: Write>(
    out: &mut Out,
    stderr: &mut ErrOut,
    value: &JsonValue,
) -> MunioExitCode {
    match value.to_canonical_string() {
        Ok(encoded) => match write_stdout_line(out, stderr, &encoded) {
            Ok(()) => MunioExitCode::Ok,
            Err(code) => code,
        },
        Err(_) => emit_cli_error(
            OutputFormat::Json,
            out,
            stderr,
            MunioExitCode::GeneralError,
            "json_encode_error",
            "failed to encode canonical JSON output",
        ),
    }
}

fn validate_trust_config_keys(
    trust_cfg: &ParsedTrustConfig,
    governance_separation_enforced: bool,
) -> Result<(), ApproverError> {
    let expected_algs = trust_cfg.suite.component_algorithms();
    let suite_order_matches = trust_cfg.trusted_keys.len() == expected_algs.len()
        && trust_cfg
            .trusted_keys
            .iter()
            .zip(expected_algs.iter())
            .all(|(key, &alg)| key.algorithm == alg);
    if !suite_order_matches {
        return Err(ApproverError::InvalidTrustConfig(
            "trust config trusted_keys must match suite component algorithms in exact order",
        ));
    }
    let effective_gov_keys = trust_cfg.all_governance_keys();
    let mut policy = AnchorCryptoPolicy::genesis(trust_cfg.profile, trust_cfg.suite)
        .with_governance_keys(&effective_gov_keys);
    if !governance_separation_enforced {
        policy = policy.with_bootstrap_empty_governance_keys();
    }
    policy
        .ensure_key_separation(&trust_cfg.trusted_keys)
        .map_err(ApproverError::TrustAnchor)
}

fn handle_version<Out: Write, ErrOut: Write>(
    args: &[OsString],
    stdout: &mut Out,
    stderr: &mut ErrOut,
) -> MunioExitCode {
    if is_standalone_help(args) {
        return write_usage(stdout, stderr);
    }
    let error_format = requested_output_format(args);
    let mut format: Option<OutputFormat> = None;
    let mut iter = args.iter();
    while let Some(raw_arg) = iter.next() {
        let (arg, inline) = match split_flag_arg(raw_arg, error_format, stdout, stderr) {
            Ok(parts) => parts,
            Err(code) => return code,
        };
        match arg {
            "--help" | "-h" => {
                if let Err(code) =
                    reject_inline_flag_value(inline, arg, error_format, stdout, stderr)
                {
                    return code;
                }
                return write_usage(stdout, stderr);
            }
            "-o" | "--output" => {
                if let Err(code) =
                    ensure_flag_unset(&format, "--output", error_format, stdout, stderr)
                {
                    return code;
                }
                let val = match take_flag_str(
                    inline,
                    &mut iter,
                    "--output",
                    "--output value",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    Ok(v) => v,
                    Err(code) => return code,
                };
                match parse_output_format(&val) {
                    Ok(fmt) => format = Some(fmt),
                    Err(msg) => {
                        return emit_cli_error(
                            error_format,
                            stdout,
                            stderr,
                            MunioExitCode::UsageError,
                            "usage_error",
                            &msg,
                        );
                    }
                }
            }
            flag => {
                let escaped = format_escaped_bounded(flag, MAX_DISPLAY_BYTES);
                return emit_cli_error(
                    error_format,
                    stdout,
                    stderr,
                    MunioExitCode::UsageError,
                    "usage_error",
                    &format!("unexpected argument {escaped}"),
                );
            }
        }
    }
    let version = env!("CARGO_PKG_VERSION");
    match format.unwrap_or(OutputFormat::Text) {
        OutputFormat::Text => {
            match write_stdout_line(stdout, stderr, &format!("munio-approve {version}")) {
                Ok(()) => MunioExitCode::Ok,
                Err(code) => code,
            }
        }
        OutputFormat::Json => {
            let mut map = BTreeMap::new();
            map.insert(
                String::from("binary"),
                JsonValue::String(String::from("munio-approve")),
            );
            map.insert(
                String::from("version"),
                JsonValue::String(String::from(version)),
            );
            emit_json(stdout, stderr, &JsonValue::Object(map))
        }
    }
}

fn handle_anchor<Out: Write, ErrOut: Write>(
    args: &[OsString],
    context: Option<AnchorVerificationContext<'_>>,
    stdout: &mut Out,
    stderr: &mut ErrOut,
) -> MunioExitCode {
    let error_format = requested_output_format(args);
    let Some(sub_os) = args.first() else {
        return emit_cli_error(
            error_format,
            stdout,
            stderr,
            MunioExitCode::UsageError,
            "usage_error",
            "missing anchor subcommand (expected init, status, inspect-log, verify-log, or serve)",
        );
    };
    let sub = match os_arg_to_str(sub_os, "anchor subcommand", error_format, stdout, stderr) {
        Ok(s) => s,
        Err(code) => return code,
    };
    match sub {
        "help" | "--help" | "-h" => {
            if args.len() > 1 {
                return emit_cli_error(
                    error_format,
                    stdout,
                    stderr,
                    MunioExitCode::UsageError,
                    "usage_error",
                    "unexpected argument after help",
                );
            }
            write_usage(stdout, stderr)
        }
        "init" => handle_anchor_init(&args[1..], stdout, stderr),
        "status" => handle_anchor_status(&args[1..], stdout, stderr),
        "inspect-log" => handle_anchor_inspect_log(&args[1..], stdout, stderr),
        "verify-log" => handle_anchor_verify_log(&args[1..], context, stdout, stderr),
        "serve" => handle_anchor_serve(&args[1..], stdout, stderr),
        other => {
            let escaped = format_escaped_bounded(other, MAX_DISPLAY_BYTES);
            emit_cli_error(
                error_format,
                stdout,
                stderr,
                MunioExitCode::UsageError,
                "usage_error",
                &format!("unknown anchor subcommand {escaped}"),
            )
        }
    }
}

fn map_approver_error_exit(err: &ApproverError) -> MunioExitCode {
    match err {
        ApproverError::InvalidPrincipal(_) | ApproverError::EmptyExcludedPrincipals => {
            MunioExitCode::ValidationError
        }
        ApproverError::PrincipalOverlap { .. }
        | ApproverError::UnboundAnchorKeys
        | ApproverError::UnboundCryptoPolicy
        | ApproverError::TrustConfigKeyMismatch
        | ApproverError::TrustConfigPolicyMismatch { .. } => MunioExitCode::PolicyRefused,
        ApproverError::PrincipalMismatch { .. }
        | ApproverError::PrincipalExclusionMismatch { .. }
        | ApproverError::AllowEmptyExcludedMismatch { .. }
        | ApproverError::GovernanceSeparationMismatch { .. }
        | ApproverError::BoundAnchorKeysMismatch { .. }
        | ApproverError::BoundCryptoPolicyMismatch { .. } => MunioExitCode::Conflict,
        ApproverError::InvalidTrustConfig(_) | ApproverError::CorruptPrincipalBinding(_) => {
            MunioExitCode::ValidationError
        }
        ApproverError::TrustAnchor(TrustAnchorError::Conflict { .. }) => MunioExitCode::Conflict,
        ApproverError::TrustAnchor(TrustAnchorError::LockContention) => MunioExitCode::Conflict,
        ApproverError::TrustAnchor(
            TrustAnchorError::Io(_)
            | TrustAnchorError::OutcomeUncertain(_)
            | TrustAnchorError::PostCommitSyncFailed(_)
            | TrustAnchorError::RollbackFailed { .. }
            | TrustAnchorError::UnsupportedPlatform(_),
        ) => MunioExitCode::GeneralError,
        ApproverError::TrustAnchor(_) => MunioExitCode::ValidationError,
        ApproverError::Io(_) => MunioExitCode::GeneralError,
    }
}

fn map_approver_error_reason(err: &ApproverError) -> &'static str {
    match err {
        ApproverError::InvalidPrincipal(_) => "invalid_principal",
        ApproverError::PrincipalOverlap { .. } => "principal_overlap",
        ApproverError::PrincipalMismatch { .. } => "principal_mismatch",
        ApproverError::PrincipalExclusionMismatch { .. } => "principal_exclusion_mismatch",
        ApproverError::EmptyExcludedPrincipals => "empty_excluded_principals",
        ApproverError::AllowEmptyExcludedMismatch { .. } => "allow_empty_excluded_mismatch",
        ApproverError::GovernanceSeparationMismatch { .. } => "governance_separation_mismatch",
        ApproverError::BoundAnchorKeysMismatch { .. } => "bound_anchor_keys_mismatch",
        ApproverError::UnboundAnchorKeys => "unbound_anchor_keys",
        ApproverError::UnboundCryptoPolicy => "unbound_crypto_policy",
        ApproverError::BoundCryptoPolicyMismatch { .. } => "bound_crypto_policy_mismatch",
        ApproverError::TrustConfigKeyMismatch => "trust_config_key_mismatch",
        ApproverError::TrustConfigPolicyMismatch { .. } => "trust_config_policy_mismatch",
        ApproverError::InvalidTrustConfig(_) => "invalid_trust_config",
        ApproverError::CorruptPrincipalBinding(_) => "corrupt_principal_binding",
        ApproverError::TrustAnchor(TrustAnchorError::Conflict { .. }) => "anchor_conflict",
        ApproverError::TrustAnchor(TrustAnchorError::LockContention) => "anchor_lock_contention",
        ApproverError::TrustAnchor(TrustAnchorError::Io(_)) => "io_error",
        ApproverError::TrustAnchor(TrustAnchorError::OutcomeUncertain(_)) => {
            "anchor_outcome_uncertain"
        }
        ApproverError::TrustAnchor(TrustAnchorError::PostCommitSyncFailed(_)) => {
            "post_commit_sync_failed"
        }
        ApproverError::TrustAnchor(TrustAnchorError::RollbackFailed { .. }) => "rollback_failed",
        ApproverError::TrustAnchor(TrustAnchorError::UnsupportedPlatform(_)) => {
            "unsupported_platform"
        }
        ApproverError::TrustAnchor(_) => "trust_anchor_error",
        ApproverError::Io(_) => "io_error",
    }
}

fn emit_approver_error<Out: Write, ErrOut: Write>(
    format: OutputFormat,
    stdout: &mut Out,
    stderr: &mut ErrOut,
    err: &ApproverError,
) -> MunioExitCode {
    emit_cli_error(
        format,
        stdout,
        stderr,
        map_approver_error_exit(err),
        map_approver_error_reason(err),
        &err.to_string(),
    )
}

fn handle_anchor_init<Out: Write, ErrOut: Write>(
    args: &[OsString],
    stdout: &mut Out,
    stderr: &mut ErrOut,
) -> MunioExitCode {
    if is_standalone_help(args) {
        return write_usage(stdout, stderr);
    }
    let error_format = requested_output_format(args);
    let mut anchor_dir: Option<PathBuf> = None;
    let mut principal_raw: Option<String> = None;
    let mut excluded_raw: Vec<String> = Vec::new();
    let mut allow_no_excluded: Option<bool> = None;
    let mut bootstrap_allow_empty_gov: Option<bool> = None;
    let mut trust_config_path: Option<PathBuf> = None;
    let mut format: Option<OutputFormat> = None;
    let mut iter = args.iter();

    while let Some(raw_arg) = iter.next() {
        let (arg, inline) = match split_flag_arg(raw_arg, error_format, stdout, stderr) {
            Ok(parts) => parts,
            Err(code) => return code,
        };
        match arg {
            "--help" | "-h" => {
                if let Err(code) =
                    reject_inline_flag_value(inline, arg, error_format, stdout, stderr)
                {
                    return code;
                }
                return write_usage(stdout, stderr);
            }
            "--anchor-dir" => {
                if let Err(code) =
                    ensure_flag_unset(&anchor_dir, "--anchor-dir", error_format, stdout, stderr)
                {
                    return code;
                }
                let val = match take_flag_path(
                    inline,
                    &mut iter,
                    "--anchor-dir",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    Ok(v) => v,
                    Err(code) => return code,
                };
                anchor_dir = Some(val);
            }
            "--principal" => {
                if let Err(code) =
                    ensure_flag_unset(&principal_raw, "--principal", error_format, stdout, stderr)
                {
                    return code;
                }
                let val = match take_flag_str(
                    inline,
                    &mut iter,
                    "--principal",
                    "--principal value",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    Ok(v) => v,
                    Err(code) => return code,
                };
                principal_raw = Some(val);
            }
            "--exclude-principal" => {
                let val = match take_flag_str(
                    inline,
                    &mut iter,
                    "--exclude-principal",
                    "--exclude-principal value",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    Ok(v) => v,
                    Err(code) => return code,
                };
                excluded_raw.push(val);
            }
            "--allow-no-excluded-principals" => {
                if let Err(code) =
                    reject_inline_flag_value(inline, arg, error_format, stdout, stderr)
                {
                    return code;
                }
                if let Err(code) = ensure_flag_unset(
                    &allow_no_excluded,
                    "--allow-no-excluded-principals",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    return code;
                }
                allow_no_excluded = Some(true);
            }
            "--bootstrap-allow-empty-governance-keys" => {
                if let Err(code) =
                    reject_inline_flag_value(inline, arg, error_format, stdout, stderr)
                {
                    return code;
                }
                if let Err(code) = ensure_flag_unset(
                    &bootstrap_allow_empty_gov,
                    "--bootstrap-allow-empty-governance-keys",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    return code;
                }
                bootstrap_allow_empty_gov = Some(true);
            }
            "--trust-config" => {
                if let Err(code) = ensure_flag_unset(
                    &trust_config_path,
                    "--trust-config",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    return code;
                }
                let val = match take_flag_path(
                    inline,
                    &mut iter,
                    "--trust-config",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    Ok(v) => v,
                    Err(code) => return code,
                };
                trust_config_path = Some(val);
            }
            "-o" | "--output" => {
                if let Err(code) =
                    ensure_flag_unset(&format, "--output", error_format, stdout, stderr)
                {
                    return code;
                }
                let val = match take_flag_str(
                    inline,
                    &mut iter,
                    "--output",
                    "--output value",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    Ok(v) => v,
                    Err(code) => return code,
                };
                match parse_output_format(&val) {
                    Ok(fmt) => format = Some(fmt),
                    Err(msg) => {
                        return emit_cli_error(
                            error_format,
                            stdout,
                            stderr,
                            MunioExitCode::UsageError,
                            "usage_error",
                            &msg,
                        );
                    }
                }
            }
            other => {
                let escaped = format_escaped_bounded(other, MAX_DISPLAY_BYTES);
                return emit_cli_error(
                    error_format,
                    stdout,
                    stderr,
                    MunioExitCode::UsageError,
                    "usage_error",
                    &format!("unexpected argument {escaped}"),
                );
            }
        }
    }

    let output_format = format.unwrap_or(OutputFormat::Text);
    let Some(dir) = anchor_dir else {
        return emit_cli_error(
            output_format,
            stdout,
            stderr,
            MunioExitCode::UsageError,
            "usage_error",
            "--anchor-dir is required",
        );
    };
    let Some(principal_str) = principal_raw else {
        return emit_cli_error(
            output_format,
            stdout,
            stderr,
            MunioExitCode::UsageError,
            "usage_error",
            "--principal is required",
        );
    };
    let allow_empty_flag = allow_no_excluded.unwrap_or(false);
    if allow_empty_flag && !excluded_raw.is_empty() {
        return emit_cli_error(
            output_format,
            stdout,
            stderr,
            MunioExitCode::UsageError,
            "usage_error",
            "--allow-no-excluded-principals cannot be combined with --exclude-principal",
        );
    }
    let Some(cfg_path) = trust_config_path else {
        return emit_cli_error(
            output_format,
            stdout,
            stderr,
            MunioExitCode::UsageError,
            "usage_error",
            "--trust-config is required",
        );
    };
    let principal = match PrincipalId::parse(&principal_str) {
        Ok(id) => id,
        Err(err) => {
            return emit_cli_error(
                output_format,
                stdout,
                stderr,
                MunioExitCode::ValidationError,
                "invalid_principal",
                &format!("invalid --principal: {err}"),
            );
        }
    };
    let mut excluded = Vec::with_capacity(excluded_raw.len());
    let mut seen_excluded = BTreeSet::new();
    for raw in excluded_raw {
        match PrincipalId::parse(&raw) {
            Ok(id) => {
                if !seen_excluded.insert(id.clone()) {
                    return emit_cli_error(
                        output_format,
                        stdout,
                        stderr,
                        MunioExitCode::UsageError,
                        "usage_error",
                        &format!("duplicate --exclude-principal `{}`", id.as_str()),
                    );
                }
                excluded.push(id);
            }
            Err(err) => {
                return emit_cli_error(
                    output_format,
                    stdout,
                    stderr,
                    MunioExitCode::ValidationError,
                    "invalid_principal",
                    &format!("invalid --exclude-principal: {err}"),
                );
            }
        }
    }
    let governance_separation_enforced = !bootstrap_allow_empty_gov.unwrap_or(false);
    let mut config = if allow_empty_flag {
        ApproverPrincipalConfig::new_allowing_empty_exclusions(principal)
    } else {
        match ApproverPrincipalConfig::new(principal, excluded) {
            Ok(cfg) => cfg,
            Err(err) => return emit_approver_error(output_format, stdout, stderr, &err),
        }
    };
    if !governance_separation_enforced {
        config = config.with_bootstrap_allow_empty_governance_keys();
    }
    let trust_cfg = match load_trust_config(&cfg_path) {
        Ok(cfg) => cfg,
        Err(err) => return emit_approver_error(output_format, stdout, stderr, &err),
    };
    if let Err(err) = validate_trust_config_keys(&trust_cfg, governance_separation_enforced) {
        return emit_approver_error(output_format, stdout, stderr, &err);
    }
    let config = match config.with_bound_trusted_keys(&trust_cfg.trusted_keys) {
        Ok(cfg) => cfg.with_bound_crypto_policy(trust_cfg.profile, trust_cfg.suite),
        Err(err) => return emit_approver_error(output_format, stdout, stderr, &err),
    };
    match bind_anchor_principal_detailed(&dir, &config) {
        Ok((bound, newly_initialized)) => {
            let status_label = if newly_initialized {
                "initialized"
            } else {
                "already_bound"
            };
            match output_format {
                OutputFormat::Text => {
                    let msg = if newly_initialized {
                        format!(
                            "initialized anchor directory for principal {} allow_empty_excluded_principals={} governance_separation_enforced={} bound_anchor_keys={}",
                            bound.as_str(),
                            config.allow_empty_excluded_principals(),
                            config.governance_separation_enforced(),
                            config.bound_anchor_keys().len()
                        )
                    } else {
                        format!(
                            "anchor directory already bound for principal {} allow_empty_excluded_principals={} governance_separation_enforced={} bound_anchor_keys={}",
                            bound.as_str(),
                            config.allow_empty_excluded_principals(),
                            config.governance_separation_enforced(),
                            config.bound_anchor_keys().len()
                        )
                    };
                    match write_stdout_line(stdout, stderr, &msg) {
                        Ok(()) => MunioExitCode::Ok,
                        Err(code) => code,
                    }
                }
                OutputFormat::Json => {
                    let mut map = BTreeMap::new();
                    map.insert(
                        String::from("status"),
                        JsonValue::String(String::from(status_label)),
                    );
                    map.insert(
                        String::from("principal"),
                        JsonValue::String(bound.as_str().to_owned()),
                    );
                    map.insert(
                        String::from("allow_empty_excluded_principals"),
                        JsonValue::Bool(config.allow_empty_excluded_principals()),
                    );
                    map.insert(
                        String::from("governance_separation_enforced"),
                        JsonValue::Bool(config.governance_separation_enforced()),
                    );
                    let excluded_json = config
                        .excluded_principals()
                        .iter()
                        .map(|p| JsonValue::String(p.as_str().to_owned()))
                        .collect();
                    map.insert(
                        String::from("excluded_principals"),
                        JsonValue::Array(excluded_json),
                    );
                    let bound_keys_json = config
                        .bound_anchor_keys()
                        .iter()
                        .map(BoundAnchorKey::to_json_value)
                        .collect();
                    map.insert(
                        String::from("bound_anchor_keys"),
                        JsonValue::Array(bound_keys_json),
                    );
                    emit_json(stdout, stderr, &JsonValue::Object(map))
                }
            }
        }
        Err(err) => emit_approver_error(output_format, stdout, stderr, &err),
    }
}

fn handle_anchor_status<Out: Write, ErrOut: Write>(
    args: &[OsString],
    stdout: &mut Out,
    stderr: &mut ErrOut,
) -> MunioExitCode {
    if is_standalone_help(args) {
        return write_usage(stdout, stderr);
    }
    let error_format = requested_output_format(args);
    let mut anchor_dir: Option<PathBuf> = None;
    let mut tenant_raw: Option<String> = None;
    let mut max_log_bytes: Option<u64> = None;
    let mut format: Option<OutputFormat> = None;
    let mut iter = args.iter();

    while let Some(raw_arg) = iter.next() {
        let (arg, inline) = match split_flag_arg(raw_arg, error_format, stdout, stderr) {
            Ok(parts) => parts,
            Err(code) => return code,
        };
        match arg {
            "--help" | "-h" => {
                if let Err(code) =
                    reject_inline_flag_value(inline, arg, error_format, stdout, stderr)
                {
                    return code;
                }
                return write_usage(stdout, stderr);
            }
            "--anchor-dir" => {
                if let Err(code) =
                    ensure_flag_unset(&anchor_dir, "--anchor-dir", error_format, stdout, stderr)
                {
                    return code;
                }
                let val = match take_flag_path(
                    inline,
                    &mut iter,
                    "--anchor-dir",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    Ok(v) => v,
                    Err(code) => return code,
                };
                anchor_dir = Some(val);
            }
            "--tenant" => {
                if let Err(code) =
                    ensure_flag_unset(&tenant_raw, "--tenant", error_format, stdout, stderr)
                {
                    return code;
                }
                let val = match take_flag_str(
                    inline,
                    &mut iter,
                    "--tenant",
                    "--tenant value",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    Ok(v) => v,
                    Err(code) => return code,
                };
                tenant_raw = Some(val);
            }
            "--max-log-bytes" => {
                if let Err(code) = ensure_flag_unset(
                    &max_log_bytes,
                    "--max-log-bytes",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    return code;
                }
                let val = match take_flag_str(
                    inline,
                    &mut iter,
                    "--max-log-bytes",
                    "--max-log-bytes value",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    Ok(v) => v,
                    Err(code) => return code,
                };
                let limit = match parse_max_log_bytes(&val, error_format, stdout, stderr) {
                    Ok(v) => v,
                    Err(code) => return code,
                };
                max_log_bytes = Some(limit);
            }
            "-o" | "--output" => {
                if let Err(code) =
                    ensure_flag_unset(&format, "--output", error_format, stdout, stderr)
                {
                    return code;
                }
                let val = match take_flag_str(
                    inline,
                    &mut iter,
                    "--output",
                    "--output value",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    Ok(v) => v,
                    Err(code) => return code,
                };
                match parse_output_format(&val) {
                    Ok(fmt) => format = Some(fmt),
                    Err(msg) => {
                        return emit_cli_error(
                            error_format,
                            stdout,
                            stderr,
                            MunioExitCode::UsageError,
                            "usage_error",
                            &msg,
                        );
                    }
                }
            }
            other => {
                let escaped = format_escaped_bounded(other, MAX_DISPLAY_BYTES);
                return emit_cli_error(
                    error_format,
                    stdout,
                    stderr,
                    MunioExitCode::UsageError,
                    "usage_error",
                    &format!("unexpected argument {escaped}"),
                );
            }
        }
    }

    let output_format = format.unwrap_or(OutputFormat::Text);
    let Some(dir) = anchor_dir else {
        return emit_cli_error(
            output_format,
            stdout,
            stderr,
            MunioExitCode::UsageError,
            "usage_error",
            "--anchor-dir is required",
        );
    };
    if max_log_bytes.is_some() && tenant_raw.is_none() {
        return emit_cli_error(
            output_format,
            stdout,
            stderr,
            MunioExitCode::UsageError,
            "usage_error",
            "--max-log-bytes requires --tenant",
        );
    }
    // Immutable principal binding (`link_child_no_replace`) guarantees reading the binding policy
    // and then inspecting the tenant log under separate shared locks yields a consistent view.
    let bound_policy = match read_bound_principal_policy(&dir) {
        Ok(policy) => policy,
        Err(err) => return emit_approver_error(output_format, stdout, stderr, &err),
    };
    let summary = if let Some(raw_t) = tenant_raw {
        let tenant = match TenantId::parse(&raw_t) {
            Ok(t) => t,
            Err(err) => {
                return emit_cli_error(
                    output_format,
                    stdout,
                    stderr,
                    MunioExitCode::ValidationError,
                    "invalid_tenant",
                    &format!("invalid --tenant: {err}"),
                );
            }
        };
        match inspect_tenant_log_with_limit(
            &dir,
            &tenant,
            max_log_bytes.unwrap_or(DEFAULT_MAX_LOG_BYTES),
        ) {
            Ok(s) => Some(s),
            Err(err) => {
                let wrapped = ApproverError::TrustAnchor(err);
                return emit_approver_error(output_format, stdout, stderr, &wrapped);
            }
        }
    } else {
        None
    };

    match output_format {
        OutputFormat::Text => {
            if let Err(code) = write_stdout_line(
                stdout,
                stderr,
                &format!(
                    "principal={} allow_empty_excluded_principals={} governance_separation_enforced={} bound_anchor_keys={}",
                    bound_policy.authority_principal().as_str(),
                    bound_policy.allow_empty_excluded_principals(),
                    bound_policy.governance_separation_enforced(),
                    bound_policy.bound_anchor_keys().len()
                ),
            ) {
                return code;
            }
            if let Some(s) = summary {
                let line = if s.log_present {
                    if let Some(latest) = &s.latest {
                        format!(
                            "tenant={} log_present=true entries={} latest_sequence={} authenticated=false verification_mode=structural_only",
                            s.tenant_id.as_str(),
                            s.entry_count,
                            latest.record.sequence
                        )
                    } else {
                        format!(
                            "tenant={} log_present=true entries={} authenticated=false verification_mode=structural_only",
                            s.tenant_id.as_str(),
                            s.entry_count
                        )
                    }
                } else {
                    format!(
                        "tenant={} log_present=false entries=0 authenticated=false verification_mode=structural_only",
                        s.tenant_id.as_str()
                    )
                };
                if let Err(code) = write_stdout_line(stdout, stderr, &line) {
                    return code;
                }
            }
            MunioExitCode::Ok
        }
        OutputFormat::Json => {
            let mut map = BTreeMap::new();
            map.insert(
                String::from("principal"),
                JsonValue::String(bound_policy.authority_principal().as_str().to_owned()),
            );
            map.insert(
                String::from("allow_empty_excluded_principals"),
                JsonValue::Bool(bound_policy.allow_empty_excluded_principals()),
            );
            map.insert(
                String::from("governance_separation_enforced"),
                JsonValue::Bool(bound_policy.governance_separation_enforced()),
            );
            let excluded_json = bound_policy
                .excluded_principals()
                .iter()
                .map(|p| JsonValue::String(p.as_str().to_owned()))
                .collect();
            map.insert(
                String::from("excluded_principals"),
                JsonValue::Array(excluded_json),
            );
            let bound_keys_json = bound_policy
                .bound_anchor_keys()
                .iter()
                .map(BoundAnchorKey::to_json_value)
                .collect();
            map.insert(
                String::from("bound_anchor_keys"),
                JsonValue::Array(bound_keys_json),
            );
            if let Some(s) = summary {
                map.insert(
                    String::from("tenant"),
                    JsonValue::String(s.tenant_id.as_str().to_owned()),
                );
                map.insert(String::from("log_present"), JsonValue::Bool(s.log_present));
                map.insert(String::from("authenticated"), JsonValue::Bool(false));
                map.insert(
                    String::from("verification_mode"),
                    JsonValue::String(String::from("structural_only")),
                );
                let count = match json_non_negative_int(
                    s.entry_count,
                    "entries",
                    output_format,
                    stdout,
                    stderr,
                ) {
                    Ok(v) => v,
                    Err(code) => return code,
                };
                map.insert(String::from("entries"), count);
                if s.log_present
                    && let Some(latest) = s.latest
                {
                    let seq = match json_non_negative_int(
                        latest.record.sequence,
                        "latest_sequence",
                        output_format,
                        stdout,
                        stderr,
                    ) {
                        Ok(v) => v,
                        Err(code) => return code,
                    };
                    map.insert(String::from("latest_sequence"), seq);
                    map.insert(
                        String::from("latest_checkpoint_digest"),
                        JsonValue::String(latest.checkpoint_digest.to_hex()),
                    );
                }
            }
            emit_json(stdout, stderr, &JsonValue::Object(map))
        }
    }
}

fn handle_anchor_inspect_log<Out: Write, ErrOut: Write>(
    args: &[OsString],
    stdout: &mut Out,
    stderr: &mut ErrOut,
) -> MunioExitCode {
    if is_standalone_help(args) {
        return write_usage(stdout, stderr);
    }
    let error_format = requested_output_format(args);
    let mut anchor_dir: Option<PathBuf> = None;
    let mut tenant_raw: Option<String> = None;
    let mut max_log_bytes: Option<u64> = None;
    let mut format: Option<OutputFormat> = None;
    let mut iter = args.iter();

    while let Some(raw_arg) = iter.next() {
        let (arg, inline) = match split_flag_arg(raw_arg, error_format, stdout, stderr) {
            Ok(parts) => parts,
            Err(code) => return code,
        };
        match arg {
            "--help" | "-h" => {
                if let Err(code) =
                    reject_inline_flag_value(inline, arg, error_format, stdout, stderr)
                {
                    return code;
                }
                return write_usage(stdout, stderr);
            }
            "--anchor-dir" => {
                if let Err(code) =
                    ensure_flag_unset(&anchor_dir, "--anchor-dir", error_format, stdout, stderr)
                {
                    return code;
                }
                let val = match take_flag_path(
                    inline,
                    &mut iter,
                    "--anchor-dir",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    Ok(v) => v,
                    Err(code) => return code,
                };
                anchor_dir = Some(val);
            }
            "--tenant" => {
                if let Err(code) =
                    ensure_flag_unset(&tenant_raw, "--tenant", error_format, stdout, stderr)
                {
                    return code;
                }
                let val = match take_flag_str(
                    inline,
                    &mut iter,
                    "--tenant",
                    "--tenant value",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    Ok(v) => v,
                    Err(code) => return code,
                };
                tenant_raw = Some(val);
            }
            "--max-log-bytes" => {
                if let Err(code) = ensure_flag_unset(
                    &max_log_bytes,
                    "--max-log-bytes",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    return code;
                }
                let val = match take_flag_str(
                    inline,
                    &mut iter,
                    "--max-log-bytes",
                    "--max-log-bytes value",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    Ok(v) => v,
                    Err(code) => return code,
                };
                let limit = match parse_max_log_bytes(&val, error_format, stdout, stderr) {
                    Ok(v) => v,
                    Err(code) => return code,
                };
                max_log_bytes = Some(limit);
            }
            "-o" | "--output" => {
                if let Err(code) =
                    ensure_flag_unset(&format, "--output", error_format, stdout, stderr)
                {
                    return code;
                }
                let val = match take_flag_str(
                    inline,
                    &mut iter,
                    "--output",
                    "--output value",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    Ok(v) => v,
                    Err(code) => return code,
                };
                match parse_output_format(&val) {
                    Ok(fmt) => format = Some(fmt),
                    Err(msg) => {
                        return emit_cli_error(
                            error_format,
                            stdout,
                            stderr,
                            MunioExitCode::UsageError,
                            "usage_error",
                            &msg,
                        );
                    }
                }
            }
            other => {
                let escaped = format_escaped_bounded(other, MAX_DISPLAY_BYTES);
                return emit_cli_error(
                    error_format,
                    stdout,
                    stderr,
                    MunioExitCode::UsageError,
                    "usage_error",
                    &format!("unexpected argument {escaped}"),
                );
            }
        }
    }

    let output_format = format.unwrap_or(OutputFormat::Text);
    let Some(dir) = anchor_dir else {
        return emit_cli_error(
            output_format,
            stdout,
            stderr,
            MunioExitCode::UsageError,
            "usage_error",
            "--anchor-dir is required",
        );
    };
    let Some(raw_t) = tenant_raw else {
        return emit_cli_error(
            output_format,
            stdout,
            stderr,
            MunioExitCode::UsageError,
            "usage_error",
            "--tenant is required",
        );
    };
    let tenant = match TenantId::parse(&raw_t) {
        Ok(t) => t,
        Err(err) => {
            return emit_cli_error(
                output_format,
                stdout,
                stderr,
                MunioExitCode::ValidationError,
                "invalid_tenant",
                &format!("invalid --tenant: {err}"),
            );
        }
    };
    // Immutable principal binding (`link_child_no_replace`) guarantees a consistent binding-to-log
    // view across separate shared locks.
    let bound = match read_bound_principal(&dir) {
        Ok(id) => id,
        Err(err) => return emit_approver_error(output_format, stdout, stderr, &err),
    };
    match inspect_tenant_log_with_limit(
        &dir,
        &tenant,
        max_log_bytes.unwrap_or(DEFAULT_MAX_LOG_BYTES),
    ) {
        Ok(summary) => {
            if !summary.log_present {
                return emit_cli_error(
                    output_format,
                    stdout,
                    stderr,
                    MunioExitCode::ValidationError,
                    "tenant_log_missing",
                    &format!(
                        "tenant anchor log does not exist for {}",
                        summary.tenant_id.as_str()
                    ),
                );
            }
            match output_format {
                OutputFormat::Text => match write_stdout_line(
                    stdout,
                    stderr,
                    &format!(
                        "structurally_consistent principal={} tenant={} entries={}",
                        bound.as_str(),
                        summary.tenant_id.as_str(),
                        summary.entry_count
                    ),
                ) {
                    Ok(()) => MunioExitCode::Ok,
                    Err(code) => code,
                },
                OutputFormat::Json => {
                    let mut map = BTreeMap::new();
                    map.insert(
                        String::from("structurally_consistent"),
                        JsonValue::Bool(true),
                    );
                    map.insert(
                        String::from("principal"),
                        JsonValue::String(bound.as_str().to_owned()),
                    );
                    map.insert(
                        String::from("tenant"),
                        JsonValue::String(summary.tenant_id.as_str().to_owned()),
                    );
                    let count = match json_non_negative_int(
                        summary.entry_count,
                        "entries",
                        output_format,
                        stdout,
                        stderr,
                    ) {
                        Ok(v) => v,
                        Err(code) => return code,
                    };
                    map.insert(String::from("entries"), count);
                    emit_json(stdout, stderr, &JsonValue::Object(map))
                }
            }
        }
        Err(err) => {
            let wrapped = ApproverError::TrustAnchor(err);
            emit_approver_error(output_format, stdout, stderr, &wrapped)
        }
    }
}

fn handle_anchor_verify_log<Out: Write, ErrOut: Write>(
    args: &[OsString],
    context: Option<AnchorVerificationContext<'_>>,
    stdout: &mut Out,
    stderr: &mut ErrOut,
) -> MunioExitCode {
    if is_standalone_help(args) {
        return write_usage(stdout, stderr);
    }
    let error_format = requested_output_format(args);
    let mut anchor_dir: Option<PathBuf> = None;
    let mut tenant_raw: Option<String> = None;
    let mut trust_config_path: Option<PathBuf> = None;
    let mut high_water_dir: Option<PathBuf> = None;
    let mut no_rollback_check: Option<bool> = None;
    let mut max_log_bytes: Option<u64> = None;
    let mut format: Option<OutputFormat> = None;
    let mut iter = args.iter();

    while let Some(raw_arg) = iter.next() {
        let (arg, inline) = match split_flag_arg(raw_arg, error_format, stdout, stderr) {
            Ok(parts) => parts,
            Err(code) => return code,
        };
        match arg {
            "--help" | "-h" => {
                if let Err(code) =
                    reject_inline_flag_value(inline, arg, error_format, stdout, stderr)
                {
                    return code;
                }
                return write_usage(stdout, stderr);
            }
            "--anchor-dir" => {
                if let Err(code) =
                    ensure_flag_unset(&anchor_dir, "--anchor-dir", error_format, stdout, stderr)
                {
                    return code;
                }
                let val = match take_flag_path(
                    inline,
                    &mut iter,
                    "--anchor-dir",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    Ok(v) => v,
                    Err(code) => return code,
                };
                anchor_dir = Some(val);
            }
            "--tenant" => {
                if let Err(code) =
                    ensure_flag_unset(&tenant_raw, "--tenant", error_format, stdout, stderr)
                {
                    return code;
                }
                let val = match take_flag_str(
                    inline,
                    &mut iter,
                    "--tenant",
                    "--tenant value",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    Ok(v) => v,
                    Err(code) => return code,
                };
                tenant_raw = Some(val);
            }
            "--trust-config" => {
                if let Err(code) = ensure_flag_unset(
                    &trust_config_path,
                    "--trust-config",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    return code;
                }
                let val = match take_flag_path(
                    inline,
                    &mut iter,
                    "--trust-config",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    Ok(v) => v,
                    Err(code) => return code,
                };
                trust_config_path = Some(val);
            }
            "--high-water" => {
                if let Err(code) = ensure_flag_unset(
                    &high_water_dir,
                    "--high-water",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    return code;
                }
                let val = match take_flag_path(
                    inline,
                    &mut iter,
                    "--high-water",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    Ok(v) => v,
                    Err(code) => return code,
                };
                high_water_dir = Some(val);
            }
            "--no-rollback-check" => {
                if let Err(code) =
                    reject_inline_flag_value(inline, arg, error_format, stdout, stderr)
                {
                    return code;
                }
                if let Err(code) = ensure_flag_unset(
                    &no_rollback_check,
                    "--no-rollback-check",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    return code;
                }
                no_rollback_check = Some(true);
            }
            "--max-log-bytes" => {
                if let Err(code) = ensure_flag_unset(
                    &max_log_bytes,
                    "--max-log-bytes",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    return code;
                }
                let val = match take_flag_str(
                    inline,
                    &mut iter,
                    "--max-log-bytes",
                    "--max-log-bytes value",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    Ok(v) => v,
                    Err(code) => return code,
                };
                let limit = match parse_max_log_bytes(&val, error_format, stdout, stderr) {
                    Ok(v) => v,
                    Err(code) => return code,
                };
                max_log_bytes = Some(limit);
            }
            "-o" | "--output" => {
                if let Err(code) =
                    ensure_flag_unset(&format, "--output", error_format, stdout, stderr)
                {
                    return code;
                }
                let val = match take_flag_str(
                    inline,
                    &mut iter,
                    "--output",
                    "--output value",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    Ok(v) => v,
                    Err(code) => return code,
                };
                match parse_output_format(&val) {
                    Ok(fmt) => format = Some(fmt),
                    Err(msg) => {
                        return emit_cli_error(
                            error_format,
                            stdout,
                            stderr,
                            MunioExitCode::UsageError,
                            "usage_error",
                            &msg,
                        );
                    }
                }
            }
            other => {
                let escaped = format_escaped_bounded(other, MAX_DISPLAY_BYTES);
                return emit_cli_error(
                    error_format,
                    stdout,
                    stderr,
                    MunioExitCode::UsageError,
                    "usage_error",
                    &format!("unexpected argument {escaped}"),
                );
            }
        }
    }

    let output_format = format.unwrap_or(OutputFormat::Text);
    let Some(dir) = anchor_dir else {
        return emit_cli_error(
            output_format,
            stdout,
            stderr,
            MunioExitCode::UsageError,
            "usage_error",
            "--anchor-dir is required",
        );
    };
    let Some(raw_t) = tenant_raw else {
        return emit_cli_error(
            output_format,
            stdout,
            stderr,
            MunioExitCode::UsageError,
            "usage_error",
            "--tenant is required",
        );
    };
    let Some(cfg_path) = trust_config_path else {
        return emit_cli_error(
            output_format,
            stdout,
            stderr,
            MunioExitCode::UsageError,
            "usage_error",
            "--trust-config is required",
        );
    };
    let allow_no_rollback = no_rollback_check.unwrap_or(false);
    if high_water_dir.is_some() && allow_no_rollback {
        return emit_cli_error(
            output_format,
            stdout,
            stderr,
            MunioExitCode::UsageError,
            "usage_error",
            "--high-water cannot be combined with --no-rollback-check",
        );
    }
    if high_water_dir.is_none() && !allow_no_rollback {
        return emit_cli_error(
            output_format,
            stdout,
            stderr,
            MunioExitCode::UsageError,
            "usage_error",
            "either --high-water or --no-rollback-check is required",
        );
    }
    let tenant = match TenantId::parse(&raw_t) {
        Ok(t) => t,
        Err(err) => {
            return emit_cli_error(
                output_format,
                stdout,
                stderr,
                MunioExitCode::ValidationError,
                "invalid_tenant",
                &format!("invalid --tenant: {err}"),
            );
        }
    };
    let Some(verify_ctx) = context else {
        // Fail closed before reading filesystem state: never report or probe cryptographic
        // verification without a configured signature verifier backend.
        return emit_cli_error(
            output_format,
            stdout,
            stderr,
            MunioExitCode::CryptoProfileUnavailable,
            REASON_SIGNATURE_VERIFIER_UNAVAILABLE,
            &format!(
                "refused ({REASON_SIGNATURE_VERIFIER_UNAVAILABLE}): configure a cryptographic signature verifier before running verify-log (use inspect-log for structural checks)"
            ),
        );
    };
    // Immutable principal binding (`link_child_no_replace`) guarantees a consistent binding-to-log
    // view across separate shared locks.
    let bound_policy = match read_bound_principal_policy(&dir) {
        Ok(policy) => policy,
        Err(err) => return emit_approver_error(output_format, stdout, stderr, &err),
    };
    let trust_cfg = match load_trust_config(&cfg_path) {
        Ok(cfg) => cfg,
        Err(err) => return emit_approver_error(output_format, stdout, stderr, &err),
    };
    if let Err(err) =
        validate_trust_config_keys(&trust_cfg, bound_policy.governance_separation_enforced())
    {
        return emit_approver_error(output_format, stdout, stderr, &err);
    }
    if let Err(err) = bound_policy.verify_crypto_policy(trust_cfg.profile, trust_cfg.suite) {
        return emit_approver_error(output_format, stdout, stderr, &err);
    }
    if let Err(err) = bound_policy.verify_trusted_keys(&trust_cfg.trusted_keys) {
        return emit_approver_error(output_format, stdout, stderr, &err);
    }

    match (
        trust_cfg.governance_trust_root_binding,
        verify_ctx.expected_trust_root,
    ) {
        (Some(_), None) => {
            let err = ApproverError::InvalidTrustConfig(
                "trust config specifies governance_trust_root without host verification context expected_trust_root",
            );
            return emit_approver_error(output_format, stdout, stderr, &err);
        }
        (Some(cfg_root), Some(ctx_root)) if cfg_root != *ctx_root => {
            let err = ApproverError::InvalidTrustConfig(
                "trust config governance_trust_root disagrees with verification context",
            );
            return emit_approver_error(output_format, stdout, stderr, &err);
        }
        _ => {}
    }

    let hwm_store = match &high_water_dir {
        Some(hw_path) => match FileTenantHighWaterStore::open_readonly(hw_path) {
            Ok(store) => Some(store),
            Err(err) => {
                let wrapped = ApproverError::TrustAnchor(err);
                return emit_approver_error(output_format, stdout, stderr, &wrapped);
            }
        },
        None => None,
    };

    let effective_gov_keys = trust_cfg.all_governance_keys();
    let mut policy = AnchorCryptoPolicy::genesis(trust_cfg.profile, trust_cfg.suite)
        .with_governance_keys(&effective_gov_keys)
        .with_checkpoint_trust_policy(verify_ctx.checkpoint_trust_policy)
        .with_key_set_epoch_policy(verify_ctx.key_set_epoch_policy);
    if !bound_policy.governance_separation_enforced() {
        policy = policy.with_bootstrap_empty_governance_keys();
    }
    policy.profile_epoch = trust_cfg.profile_epoch;
    policy.selection = verify_ctx.selection;
    policy.exception = verify_ctx.exception;
    policy.expected_trust_root = verify_ctx.expected_trust_root;
    policy.observed_assurance_label = trust_cfg.observed_assurance_label;
    match verify_tenant_log_authenticated_with_high_water(
        &dir,
        &tenant,
        &policy,
        &trust_cfg.trusted_keys,
        verify_ctx.verifier,
        max_log_bytes.unwrap_or(DEFAULT_MAX_LOG_BYTES),
        hwm_store
            .as_ref()
            .map(|store| store as &dyn TenantHighWaterStore),
    ) {
        Ok(summary) => {
            if !summary.log_present {
                return emit_cli_error(
                    output_format,
                    stdout,
                    stderr,
                    MunioExitCode::ValidationError,
                    "tenant_log_missing",
                    &format!(
                        "tenant anchor log does not exist for {}",
                        summary.tenant_id.as_str()
                    ),
                );
            }
            if summary.entry_count == 0 {
                return emit_cli_error(
                    output_format,
                    stdout,
                    stderr,
                    MunioExitCode::ValidationError,
                    "tenant_log_empty",
                    &format!(
                        "tenant anchor log is empty for {}",
                        summary.tenant_id.as_str()
                    ),
                );
            }
            if high_water_dir.is_some() && !summary.rollback_checked {
                return emit_cli_error(
                    output_format,
                    stdout,
                    stderr,
                    MunioExitCode::ValidationError,
                    "missing_high_water_evidence",
                    &format!(
                        "high-water store contains no persisted rollback coordinate for tenant {}",
                        summary.tenant_id.as_str()
                    ),
                );
            }
            let rollback_checked = summary.rollback_checked;
            let bound = bound_policy.authority_principal();
            match output_format {
                OutputFormat::Text => {
                    let line = if rollback_checked {
                        format!(
                            "verified principal={} tenant={} entries={}",
                            bound.as_str(),
                            summary.tenant_id.as_str(),
                            summary.entry_count
                        )
                    } else {
                        format!(
                            "verified (no rollback check) principal={} tenant={} entries={}",
                            bound.as_str(),
                            summary.tenant_id.as_str(),
                            summary.entry_count
                        )
                    };
                    match write_stdout_line(stdout, stderr, &line) {
                        Ok(()) => MunioExitCode::Ok,
                        Err(code) => code,
                    }
                }
                OutputFormat::Json => {
                    let mut map = BTreeMap::new();
                    map.insert(String::from("verified"), JsonValue::Bool(true));
                    map.insert(
                        String::from("rollback_checked"),
                        JsonValue::Bool(rollback_checked),
                    );
                    map.insert(
                        String::from("principal"),
                        JsonValue::String(bound.as_str().to_owned()),
                    );
                    map.insert(
                        String::from("tenant"),
                        JsonValue::String(summary.tenant_id.as_str().to_owned()),
                    );
                    let count = match json_non_negative_int(
                        summary.entry_count,
                        "entries",
                        output_format,
                        stdout,
                        stderr,
                    ) {
                        Ok(v) => v,
                        Err(code) => return code,
                    };
                    map.insert(String::from("entries"), count);
                    emit_json(stdout, stderr, &JsonValue::Object(map))
                }
            }
        }
        Err(err) => {
            let wrapped = ApproverError::TrustAnchor(err);
            emit_approver_error(output_format, stdout, stderr, &wrapped)
        }
    }
}

fn handle_anchor_serve<Out: Write, ErrOut: Write>(
    args: &[OsString],
    stdout: &mut Out,
    stderr: &mut ErrOut,
) -> MunioExitCode {
    if is_standalone_help(args) {
        return write_usage(stdout, stderr);
    }
    let error_format = requested_output_format(args);
    let mut anchor_dir: Option<PathBuf> = None;
    let mut format: Option<OutputFormat> = None;
    let mut iter = args.iter();

    while let Some(raw_arg) = iter.next() {
        let (arg, inline) = match split_flag_arg(raw_arg, error_format, stdout, stderr) {
            Ok(parts) => parts,
            Err(code) => return code,
        };
        match arg {
            "--help" | "-h" => {
                if let Err(code) =
                    reject_inline_flag_value(inline, arg, error_format, stdout, stderr)
                {
                    return code;
                }
                return write_usage(stdout, stderr);
            }
            "--anchor-dir" => {
                if let Err(code) =
                    ensure_flag_unset(&anchor_dir, "--anchor-dir", error_format, stdout, stderr)
                {
                    return code;
                }
                let val = match take_flag_path(
                    inline,
                    &mut iter,
                    "--anchor-dir",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    Ok(v) => v,
                    Err(code) => return code,
                };
                anchor_dir = Some(val);
            }
            "-o" | "--output" => {
                if let Err(code) =
                    ensure_flag_unset(&format, "--output", error_format, stdout, stderr)
                {
                    return code;
                }
                let val = match take_flag_str(
                    inline,
                    &mut iter,
                    "--output",
                    "--output value",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    Ok(v) => v,
                    Err(code) => return code,
                };
                match parse_output_format(&val) {
                    Ok(fmt) => format = Some(fmt),
                    Err(msg) => {
                        return emit_cli_error(
                            error_format,
                            stdout,
                            stderr,
                            MunioExitCode::UsageError,
                            "usage_error",
                            &msg,
                        );
                    }
                }
            }
            other => {
                let escaped = format_escaped_bounded(other, MAX_DISPLAY_BYTES);
                return emit_cli_error(
                    error_format,
                    stdout,
                    stderr,
                    MunioExitCode::UsageError,
                    "usage_error",
                    &format!("unexpected argument {escaped}"),
                );
            }
        }
    }

    let output_format = format.unwrap_or(OutputFormat::Text);
    let Some(dir) = anchor_dir else {
        return emit_cli_error(
            output_format,
            stdout,
            stderr,
            MunioExitCode::UsageError,
            "usage_error",
            "--anchor-dir is required",
        );
    };
    if let Err(err) = read_bound_principal(&dir) {
        return emit_approver_error(output_format, stdout, stderr, &err);
    }

    // Fail closed: no hardware/external signing custody provider or durable out-of-domain
    // high-water store is configured in this build.
    emit_cli_error(
        output_format,
        stdout,
        stderr,
        MunioExitCode::PolicyRefused,
        REASON_SIGNING_PROVIDER_UNAVAILABLE,
        &format!(
            "refused ({REASON_SIGNING_PROVIDER_UNAVAILABLE}): configure an isolated signing provider and durable out-of-domain high-water store before serving anchor RPCs"
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use munio_trust_anchor::fs_guard;
    #[cfg(unix)]
    use std::fs;
    #[cfg(unix)]
    use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[cfg(unix)]
    fn create_test_restricted_dir(path: &Path) -> Result<(), io::Error> {
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        builder.create(path)
    }

    fn hex_repeat(byte: u8, len: usize) -> String {
        format!("{byte:02x}").repeat(len)
    }

    fn test_pk_len(algorithm: &str) -> usize {
        expected_public_key_len(algorithm).unwrap_or(32)
    }

    fn test_pk_bytes(algorithm: &str, fill: u8) -> Vec<u8> {
        vec![fill; test_pk_len(algorithm)]
    }

    #[cfg(unix)]
    fn test_pk_hex(algorithm: &str, fill: u8) -> String {
        hex_repeat(fill, test_pk_len(algorithm))
    }

    fn sample_single_bound_key() -> TrustedComponentKey {
        TrustedComponentKey {
            algorithm: String::from("ed25519"),
            key_id: String::from("anc-0"),
            public_key: test_pk_bytes("ed25519", 0xaa),
        }
    }

    #[cfg(unix)]
    fn sample_full_suite_bound_keys() -> Vec<TrustedComponentKey> {
        vec![
            TrustedComponentKey {
                algorithm: String::from("ed25519"),
                key_id: String::from("anc-0"),
                public_key: test_pk_bytes("ed25519", 0xaa),
            },
            TrustedComponentKey {
                algorithm: String::from("ml-dsa-65"),
                key_id: String::from("anc-1"),
                public_key: test_pk_bytes("ml-dsa-65", 0x11),
            },
            TrustedComponentKey {
                algorithm: String::from("slh-dsa-sha2-192s"),
                key_id: String::from("anc-2"),
                public_key: test_pk_bytes("slh-dsa-sha2-192s", 0x55),
            },
        ]
    }

    fn pid(raw: &str) -> Result<PrincipalId, Box<dyn std::error::Error>> {
        Ok(PrincipalId::parse(raw)?)
    }

    #[cfg(unix)]
    fn sample_trust_config_json() -> String {
        format!(
            "{{\"governance_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"gov-0\",\"public_key_hex\":\"{}\"}}],\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\",\"trusted_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"anc-0\",\"public_key_hex\":\"{}\"}},{{\"algorithm\":\"ml-dsa-65\",\"key_id\":\"anc-1\",\"public_key_hex\":\"{}\"}},{{\"algorithm\":\"slh-dsa-sha2-192s\",\"key_id\":\"anc-2\",\"public_key_hex\":\"{}\"}}]}}\n",
            test_pk_hex("ed25519", 0x00),
            test_pk_hex("ed25519", 0xaa),
            test_pk_hex("ml-dsa-65", 0x11),
            test_pk_hex("slh-dsa-sha2-192s", 0x55),
        )
    }

    #[test]
    fn principal_config_enforces_strict_separation() -> TestResult {
        let anchor = pid("anchor:approver-01")?;
        let mgmt = pid("mgmt:repository-01")?;
        let cfg = ApproverPrincipalConfig::new(anchor.clone(), [mgmt.clone()])?;
        assert_eq!(cfg.authority_principal(), &anchor);
        assert!(!cfg.allow_empty_excluded_principals());
        assert!(cfg.excluded_principals().contains(&mgmt));
        assert!(cfg.bound_anchor_keys().is_empty());
        assert!(cfg.ensure_distinct_from(&mgmt).is_ok());
        assert_eq!(
            cfg.ensure_distinct_from(&anchor),
            Err(ApproverError::PrincipalOverlap {
                principal: anchor.clone()
            })
        );

        // Empty excluded principals fail closed unless explicitly opted in.
        assert_eq!(
            ApproverPrincipalConfig::new(anchor.clone(), []),
            Err(ApproverError::EmptyExcludedPrincipals)
        );
        let opt_in = ApproverPrincipalConfig::new_allowing_empty_exclusions(anchor.clone());
        assert!(opt_in.allow_empty_excluded_principals());
        assert!(opt_in.excluded_principals().is_empty());

        // Bound anchor key pinning & verification.
        let key_a = TrustedComponentKey {
            algorithm: String::from("ed25519"),
            key_id: String::from("anc-0"),
            public_key: vec![0xaa, 0xbb, 0xcc, 0xdd],
        };
        let key_b = TrustedComponentKey {
            algorithm: String::from("ed25519"),
            key_id: String::from("anc-0"),
            public_key: vec![0x11, 0x22, 0x33, 0x44],
        };
        assert_eq!(
            cfg.verify_trusted_keys(std::slice::from_ref(&key_a)),
            Err(ApproverError::UnboundAnchorKeys)
        );
        let pinned = cfg
            .clone()
            .with_bound_trusted_keys(std::slice::from_ref(&key_a))?;
        assert_eq!(pinned.bound_anchor_keys().len(), 1);
        assert!(
            pinned
                .verify_trusted_keys(std::slice::from_ref(&key_a))
                .is_ok()
        );
        assert_eq!(
            pinned.verify_trusted_keys(&[key_b]),
            Err(ApproverError::TrustConfigKeyMismatch)
        );
        assert!(matches!(
            cfg.clone().with_bound_trusted_keys(&[]),
            Err(ApproverError::CorruptPrincipalBinding(_))
        ));
        assert!(matches!(
            cfg.clone().with_bound_trusted_keys(&[key_a.clone(), key_a]),
            Err(ApproverError::CorruptPrincipalBinding(_))
        ));

        // Bound crypto policy pinning & verification.
        assert_eq!(cfg.bound_profile(), None);
        assert_eq!(cfg.bound_suite(), None);
        assert_eq!(
            cfg.verify_crypto_policy(
                CryptoProfile::HybridDefenseInDepth,
                SignatureSuite::Mns3Ed25519MlDsa65Slh192s
            ),
            Err(ApproverError::UnboundCryptoPolicy)
        );
        let policy_bound = cfg.with_bound_crypto_policy(
            CryptoProfile::HybridDefenseInDepth,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
        );
        assert_eq!(
            policy_bound.bound_profile(),
            Some(CryptoProfile::HybridDefenseInDepth)
        );
        assert_eq!(
            policy_bound.bound_suite(),
            Some(SignatureSuite::Mns3Ed25519MlDsa65Slh192s)
        );
        assert!(
            policy_bound
                .verify_crypto_policy(
                    CryptoProfile::HybridDefenseInDepth,
                    SignatureSuite::Mns3Ed25519MlDsa65Slh192s
                )
                .is_ok()
        );
        assert_eq!(
            policy_bound.verify_crypto_policy(
                CryptoProfile::Cnsa2_0,
                SignatureSuite::Mns3Ed25519MlDsa65Slh192s
            ),
            Err(ApproverError::TrustConfigPolicyMismatch {
                bound_profile: CryptoProfile::HybridDefenseInDepth,
                bound_suite: SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
                supplied_profile: CryptoProfile::Cnsa2_0,
                supplied_suite: SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            })
        );
        assert_eq!(
            policy_bound.verify_crypto_policy(
                CryptoProfile::HybridDefenseInDepth,
                SignatureSuite::Mns2Ed25519MlDsa65
            ),
            Err(ApproverError::TrustConfigPolicyMismatch {
                bound_profile: CryptoProfile::HybridDefenseInDepth,
                bound_suite: SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
                supplied_profile: CryptoProfile::HybridDefenseInDepth,
                supplied_suite: SignatureSuite::Mns2Ed25519MlDsa65,
            })
        );

        let err = ApproverPrincipalConfig::new(mgmt.clone(), [mgmt.clone()]);
        assert_eq!(
            err,
            Err(ApproverError::PrincipalOverlap { principal: mgmt })
        );
        Ok(())
    }

    #[test]
    fn error_display_and_exit_code_mapping_cover_variants() -> TestResult {
        let principal_one = pid("anchor:one")?;
        let principal_two = pid("anchor:two")?;
        let cases = [
            (
                ApproverError::InvalidPrincipal(String::from("bad")),
                MunioExitCode::ValidationError,
                "invalid_principal",
            ),
            (
                ApproverError::EmptyExcludedPrincipals,
                MunioExitCode::ValidationError,
                "empty_excluded_principals",
            ),
            (
                ApproverError::PrincipalOverlap {
                    principal: principal_one.clone(),
                },
                MunioExitCode::PolicyRefused,
                "principal_overlap",
            ),
            (
                ApproverError::PrincipalMismatch {
                    bound: principal_one.clone(),
                    requested: principal_two.clone(),
                },
                MunioExitCode::Conflict,
                "principal_mismatch",
            ),
            (
                ApproverError::PrincipalExclusionMismatch {
                    bound_excluded: BTreeSet::from([principal_one]),
                    requested_excluded: BTreeSet::from([principal_two]),
                },
                MunioExitCode::Conflict,
                "principal_exclusion_mismatch",
            ),
            (
                ApproverError::AllowEmptyExcludedMismatch {
                    bound: false,
                    requested: true,
                },
                MunioExitCode::Conflict,
                "allow_empty_excluded_mismatch",
            ),
            (
                ApproverError::GovernanceSeparationMismatch {
                    bound: true,
                    requested: false,
                },
                MunioExitCode::Conflict,
                "governance_separation_mismatch",
            ),
            (
                ApproverError::BoundAnchorKeysMismatch {
                    bound_count: 1,
                    requested_count: 0,
                },
                MunioExitCode::Conflict,
                "bound_anchor_keys_mismatch",
            ),
            (
                ApproverError::UnboundAnchorKeys,
                MunioExitCode::PolicyRefused,
                "unbound_anchor_keys",
            ),
            (
                ApproverError::UnboundCryptoPolicy,
                MunioExitCode::PolicyRefused,
                "unbound_crypto_policy",
            ),
            (
                ApproverError::BoundCryptoPolicyMismatch {
                    bound_profile: CryptoProfile::HybridDefenseInDepth,
                    requested_profile: CryptoProfile::Cnsa2_0,
                    bound_suite: SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
                    requested_suite: SignatureSuite::Mns2Ed25519MlDsa65,
                },
                MunioExitCode::Conflict,
                "bound_crypto_policy_mismatch",
            ),
            (
                ApproverError::TrustConfigKeyMismatch,
                MunioExitCode::PolicyRefused,
                "trust_config_key_mismatch",
            ),
            (
                ApproverError::TrustConfigPolicyMismatch {
                    bound_profile: CryptoProfile::HybridDefenseInDepth,
                    bound_suite: SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
                    supplied_profile: CryptoProfile::Cnsa2_0,
                    supplied_suite: SignatureSuite::Mns2Ed25519MlDsa65,
                },
                MunioExitCode::PolicyRefused,
                "trust_config_policy_mismatch",
            ),
            (
                ApproverError::CorruptPrincipalBinding("broken"),
                MunioExitCode::ValidationError,
                "corrupt_principal_binding",
            ),
            (
                ApproverError::TrustAnchor(TrustAnchorError::LockContention),
                MunioExitCode::Conflict,
                "anchor_lock_contention",
            ),
            (
                ApproverError::TrustAnchor(TrustAnchorError::Conflict { sequence: 1 }),
                MunioExitCode::Conflict,
                "anchor_conflict",
            ),
            (
                ApproverError::TrustAnchor(TrustAnchorError::StaleNonce),
                MunioExitCode::ValidationError,
                "trust_anchor_error",
            ),
            (
                ApproverError::TrustAnchor(TrustAnchorError::UnsupportedPlatform("non-unix")),
                MunioExitCode::GeneralError,
                "unsupported_platform",
            ),
            (
                ApproverError::TrustAnchor(TrustAnchorError::Io(String::from("fs io"))),
                MunioExitCode::GeneralError,
                "io_error",
            ),
            (
                ApproverError::TrustAnchor(TrustAnchorError::OutcomeUncertain(String::from(
                    "ack timeout",
                ))),
                MunioExitCode::GeneralError,
                "anchor_outcome_uncertain",
            ),
            (
                ApproverError::TrustAnchor(TrustAnchorError::PostCommitSyncFailed(String::from(
                    "fsync",
                ))),
                MunioExitCode::GeneralError,
                "post_commit_sync_failed",
            ),
            (
                ApproverError::TrustAnchor(TrustAnchorError::RollbackFailed {
                    primary: String::from("write"),
                    rollback: String::from("truncate"),
                }),
                MunioExitCode::GeneralError,
                "rollback_failed",
            ),
            (
                ApproverError::Io(String::from("disk")),
                MunioExitCode::GeneralError,
                "io_error",
            ),
        ];
        for (err, expected_exit, expected_reason) in cases {
            assert!(!err.to_string().is_empty());
            assert_eq!(map_approver_error_exit(&err), expected_exit);
            assert_eq!(map_approver_error_reason(&err), expected_reason);
        }
        Ok(())
    }

    #[cfg(unix)]
    struct TempDir(PathBuf);

    #[cfg(unix)]
    impl TempDir {
        fn new(prefix: &str) -> Result<Self, io::Error> {
            let mut candidates: Vec<PathBuf> = Vec::new();
            for var in ["MUNIO_TEST_TMPDIR", "CARGO_TARGET_TMPDIR"] {
                if let Some(val) = std::env::var_os(var).filter(|v| !v.is_empty()) {
                    candidates.push(PathBuf::from(val));
                }
            }
            if let Some(target_dir) = std::env::var_os("CARGO_TARGET_DIR").filter(|v| !v.is_empty())
            {
                candidates.push(PathBuf::from(target_dir).join("munio-test-tmp"));
            }
            if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
                candidates.push(PathBuf::from(home).join(".cache").join("munio-test-tmp"));
            }
            candidates.push(std::env::temp_dir());

            let pid = std::process::id();
            let mut last_err = io::Error::other("no safe temporary directory root available");
            for base in candidates {
                if let Err(err) = TrustedDirHandle::open_or_create_dir_all(&base) {
                    last_err = io::Error::other(err.to_string());
                    continue;
                }
                for _ in 0..64 {
                    let seq = STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
                    let dir = base.join(format!("{prefix}-{pid}-{seq}"));
                    match create_test_restricted_dir(&dir) {
                        Ok(()) => return Ok(Self(dir)),
                        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                        Err(err) => {
                            last_err = err;
                            break;
                        }
                    }
                }
            }
            Err(last_err)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    #[cfg(unix)]
    fn write_restricted_file(path: &Path, bytes: &[u8]) -> Result<(), io::Error> {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true).mode(0o600);
        let mut file = opts.open(path)?;
        file.write_all(bytes)?;
        file.sync_all()
    }

    #[cfg(unix)]
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[cfg(not(unix))]
    #[test]
    fn non_unix_platform_fails_closed_for_anchor_operations() -> TestResult {
        let dir = std::env::temp_dir().join("munio-approver-non-unix");
        let cfg = ApproverPrincipalConfig::new_allowing_empty_exclusions(pid("anchor:host-01")?);
        assert!(matches!(
            bind_anchor_principal(&dir, &cfg),
            Err(ApproverError::TrustAnchor(
                TrustAnchorError::UnsupportedPlatform(_)
            ))
        ));
        assert!(matches!(
            read_bound_principal(&dir),
            Err(ApproverError::TrustAnchor(
                TrustAnchorError::UnsupportedPlatform(_)
            ))
        ));
        let trust_cfg_path = dir.join("trust.json");
        let trust_cfg_str = trust_cfg_path.to_string_lossy().into_owned();
        let dir_str = dir.to_string_lossy().into_owned();
        let (code, _, _) = run_cli(&[
            "anchor",
            "init",
            "--anchor-dir",
            &dir_str,
            "--principal",
            "anchor:host-01",
            "--allow-no-excluded-principals",
            "--trust-config",
            &trust_cfg_str,
        ]);
        assert_eq!(code, MunioExitCode::GeneralError);
        Ok(())
    }

    fn run_cli(args: &[&str]) -> (MunioExitCode, String, String) {
        let owned: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_with_io(&owned, &mut out, &mut err);
        (
            code,
            String::from_utf8_lossy(&out).into_owned(),
            String::from_utf8_lossy(&err).into_owned(),
        )
    }

    #[cfg(unix)]
    #[test]
    fn principal_binding_and_cli_cover_all_flag_and_error_paths() -> TestResult {
        let dir = TempDir::new("munio-approver-cli")?;
        let anchor_dir = dir.path().join("anchor");
        let anchor_str = anchor_dir.to_string_lossy().into_owned();
        let trust_cfg_path = dir.path().join("trust.json");
        write_restricted_file(&trust_cfg_path, sample_trust_config_json().as_bytes())?;
        let trust_cfg_str = trust_cfg_path.to_string_lossy().into_owned();
        let tenant = "0193a8b2-7c4d-7e01-8a9b-0123456789ab";

        // File where directory expected & directory where principal file expected.
        let file_as_dir = dir.path().join("not-a-dir");
        write_restricted_file(&file_as_dir, b"x")?;
        assert!(matches!(
            read_bound_principal(&file_as_dir),
            Err(ApproverError::CorruptPrincipalBinding(_))
        ));

        let dir_as_principal = dir.path().join("dir-as-principal");
        munio_trust_anchor::initialize_anchor_dir(&dir_as_principal)?;
        create_test_restricted_dir(&dir_as_principal.join(APPROVER_PRINCIPAL_FILE))?;
        assert!(matches!(
            read_bound_principal(&dir_as_principal),
            Err(ApproverError::CorruptPrincipalBinding(_))
        ));

        #[cfg(unix)]
        {
            let real_dir = dir.path().join("real-dir");
            create_test_restricted_dir(&real_dir)?;
            let sym_dir = dir.path().join("sym-dir");
            std::os::unix::fs::symlink(&real_dir, &sym_dir)?;
            assert!(matches!(
                read_bound_principal(&sym_dir),
                Err(ApproverError::CorruptPrincipalBinding(_))
            ));
        }

        // CLI help / init argument error paths.
        for bad_args in [
            vec!["help", "extra"],
            vec!["--help", "extra"],
            vec!["-h", "extra"],
            vec!["anchor", "init", "--anchor-dir"],
            vec!["anchor", "init", "--anchor-dir", "--principal"],
            vec!["anchor", "init", "--principal"],
            vec!["anchor", "init", "--principal", "--output"],
            vec!["anchor", "init", "--exclude-principal"],
            vec!["anchor", "init", "--trust-config"],
            vec![
                "anchor",
                "init",
                "--anchor-dir",
                &anchor_str,
                "--principal",
                "anchor:a",
                "--exclude-principal",
                "mgmt:dup",
                "--exclude-principal",
                "mgmt:dup",
            ],
            vec![
                "anchor",
                "init",
                "--anchor-dir",
                &anchor_str,
                "--principal",
                "anchor:a",
                "--exclude-principal",
                "mgmt:a",
                "--allow-no-excluded-principals",
            ],
            vec![
                "anchor",
                "init",
                "--anchor-dir",
                &anchor_str,
                "--principal",
                "anchor:a",
                "--allow-no-excluded-principals",
                "--allow-no-excluded-principals",
            ],
            vec![
                "anchor",
                "init",
                "--anchor-dir",
                &anchor_str,
                "--principal",
                "anchor:a",
                "--allow-no-excluded-principals",
                "--trust-config",
                &trust_cfg_str,
                "--trust-config",
                &trust_cfg_str,
            ],
            vec![
                "anchor",
                "init",
                "--anchor-dir",
                &anchor_str,
                "--principal",
                "anchor:a",
                "--allow-no-excluded-principals",
                "--allow-unbound-anchor-keys",
            ],
            vec![
                "anchor",
                "init",
                "--anchor-dir",
                &anchor_str,
                "--principal",
                "anchor:a",
                "--allow-no-excluded-principals",
            ],
            vec![
                "anchor",
                "status",
                "--anchor-dir",
                &anchor_str,
                "--max-log-bytes",
                "4096",
            ],
            vec!["anchor", "init", "-o"],
            vec!["anchor", "init", "-o", "yaml"],
            vec!["anchor", "init", "--bogus"],
            vec!["anchor", "init", "--principal", "anchor:a"],
            vec!["anchor", "init", "--anchor-dir", &anchor_str],
        ] {
            assert_eq!(run_cli(&bad_args).0, MunioExitCode::UsageError);
        }

        // Init without excluded principals and without explicit opt-in fails closed.
        let (code, out, _) = run_cli(&[
            "anchor",
            "init",
            "--anchor-dir",
            &anchor_str,
            "--principal",
            "anchor:host-01",
            "--trust-config",
            &trust_cfg_str,
            "-o",
            "json",
        ]);
        assert_eq!(code, MunioExitCode::ValidationError);
        assert!(out.contains("\"status\":\"error\""));
        assert!(out.contains("\"reason\":\"empty_excluded_principals\""));

        // Init with valid principal, excluded principal, and bound trust config persists cleanly.
        let (code, out, _) = run_cli(&[
            "anchor",
            "init",
            "--anchor-dir",
            &anchor_str,
            "--principal",
            "anchor:host-01",
            "--exclude-principal",
            "mgmt:host-01",
            "--trust-config",
            &trust_cfg_str,
            "-o",
            "json",
        ]);
        assert_eq!(code, MunioExitCode::Ok);
        assert!(out.contains("anchor:host-01"));
        assert!(out.contains("\"status\":\"initialized\""));
        assert!(out.contains("\"allow_empty_excluded_principals\":false"));
        assert!(out.contains("\"excluded_principals\":[\"mgmt:host-01\"]"));
        assert!(
            out.contains("\"bound_anchor_keys\":[{\"algorithm\":\"ed25519\",\"key_id\":\"anc-0\"")
        );
        let persisted = read_bound_principal_policy(&anchor_dir)?;
        assert_eq!(persisted.authority_principal().as_str(), "anchor:host-01");
        assert!(!persisted.allow_empty_excluded_principals());
        assert_eq!(persisted.bound_anchor_keys().len(), 3);
        assert!(
            persisted
                .excluded_principals()
                .contains(&pid("mgmt:host-01")?)
        );

        // Re-bind idempotently with matching policy returns Ok and reports already_bound.
        let (code, out, _) = run_cli(&[
            "anchor",
            "init",
            "--anchor-dir",
            &anchor_str,
            "--principal",
            "anchor:host-01",
            "--exclude-principal",
            "mgmt:host-01",
            "--trust-config",
            &trust_cfg_str,
        ]);
        assert_eq!(code, MunioExitCode::Ok);
        assert!(out.contains("already bound"));

        // Re-bind via library API requesting unbound keys or unbound crypto policy fails closed
        // before touching disk; re-bind with mismatched bound keys or crypto policy fails closed
        // with Conflict.
        let unbound_rebind_cfg =
            ApproverPrincipalConfig::new(pid("anchor:host-01")?, [pid("mgmt:host-01")?])?;
        assert_eq!(
            bind_anchor_principal(&anchor_dir, &unbound_rebind_cfg),
            Err(ApproverError::UnboundAnchorKeys)
        );
        let keys_only_rebind_cfg = unbound_rebind_cfg
            .clone()
            .with_bound_trusted_keys(&sample_full_suite_bound_keys())?;
        assert_eq!(
            bind_anchor_principal(&anchor_dir, &keys_only_rebind_cfg),
            Err(ApproverError::UnboundCryptoPolicy)
        );
        let wrong_keys_rebind_cfg = unbound_rebind_cfg
            .clone()
            .with_bound_trusted_keys(&[sample_single_bound_key()])?
            .with_bound_crypto_policy(
                CryptoProfile::HybridDefenseInDepth,
                SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            );
        assert!(matches!(
            bind_anchor_principal(&anchor_dir, &wrong_keys_rebind_cfg),
            Err(ApproverError::BoundAnchorKeysMismatch {
                bound_count: 3,
                requested_count: 1
            })
        ));
        let wrong_policy_rebind_cfg = keys_only_rebind_cfg.with_bound_crypto_policy(
            CryptoProfile::HybridDefenseInDepth,
            SignatureSuite::Mns2Ed25519MlDsa65,
        );
        assert!(matches!(
            bind_anchor_principal(&anchor_dir, &wrong_policy_rebind_cfg),
            Err(ApproverError::BoundCryptoPolicyMismatch { .. })
        ));

        // Re-bind switching to --allow-no-excluded-principals fails closed with Conflict.
        let (code, out, _) = run_cli(&[
            "anchor",
            "init",
            "--anchor-dir",
            &anchor_str,
            "--principal",
            "anchor:host-01",
            "--allow-no-excluded-principals",
            "--trust-config",
            &trust_cfg_str,
            "-o",
            "json",
        ]);
        assert_eq!(code, MunioExitCode::Conflict);
        assert!(out.contains("\"reason\":\"allow_empty_excluded_mismatch\""));

        // Re-bind with a different excluded principal fails closed with Conflict.
        let (code, out, _) = run_cli(&[
            "anchor",
            "init",
            "--anchor-dir",
            &anchor_str,
            "--principal",
            "anchor:host-01",
            "--exclude-principal",
            "mgmt:host-02",
            "--trust-config",
            &trust_cfg_str,
            "-o",
            "json",
        ]);
        assert_eq!(code, MunioExitCode::Conflict);
        assert!(out.contains("\"reason\":\"principal_exclusion_mismatch\""));

        // Re-bind with a different principal fails with Conflict.
        assert_eq!(
            run_cli(&[
                "anchor",
                "init",
                "--anchor-dir",
                &anchor_str,
                "--principal",
                "anchor:host-02",
                "--exclude-principal",
                "mgmt:host-01",
                "--trust-config",
                &trust_cfg_str,
            ])
            .0,
            MunioExitCode::Conflict
        );

        // Init rejects trust-config with wrong suite algorithm count/order or overlapping governance key.
        let bad_order_tc = dir.path().join("bad-order-trust.json");
        let bad_order_json = format!(
            "{{\"governance_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"gov-0\",\"public_key_hex\":\"{}\"}}],\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\",\"trusted_keys\":[{{\"algorithm\":\"ml-dsa-65\",\"key_id\":\"anc-1\",\"public_key_hex\":\"{}\"}},{{\"algorithm\":\"ed25519\",\"key_id\":\"anc-0\",\"public_key_hex\":\"{}\"}},{{\"algorithm\":\"slh-dsa-sha2-192s\",\"key_id\":\"anc-2\",\"public_key_hex\":\"{}\"}}]}}\n",
            test_pk_hex("ed25519", 0x00),
            test_pk_hex("ml-dsa-65", 0x11),
            test_pk_hex("ed25519", 0xaa),
            test_pk_hex("slh-dsa-sha2-192s", 0x55),
        );
        write_restricted_file(&bad_order_tc, bad_order_json.as_bytes())?;
        let bad_order_str = bad_order_tc.to_string_lossy().into_owned();
        let reject_dir = dir.path().join("rejected-trust-anchor");
        let reject_str = reject_dir.to_string_lossy().into_owned();
        let (code, out, _) = run_cli(&[
            "anchor",
            "init",
            "--anchor-dir",
            &reject_str,
            "--principal",
            "anchor:reject-01",
            "--allow-no-excluded-principals",
            "--trust-config",
            &bad_order_str,
            "-o",
            "json",
        ]);
        assert_eq!(code, MunioExitCode::ValidationError);
        assert!(out.contains("\"reason\":\"invalid_trust_config\""));
        assert!(!reject_dir.exists());

        let overlap_gov_tc = dir.path().join("overlap-gov-trust.json");
        let overlap_gov_json = format!(
            "{{\"governance_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"anc-0\",\"public_key_hex\":\"{}\"}}],\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\",\"trusted_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"anc-0\",\"public_key_hex\":\"{}\"}},{{\"algorithm\":\"ml-dsa-65\",\"key_id\":\"anc-1\",\"public_key_hex\":\"{}\"}},{{\"algorithm\":\"slh-dsa-sha2-192s\",\"key_id\":\"anc-2\",\"public_key_hex\":\"{}\"}}]}}\n",
            test_pk_hex("ed25519", 0x00),
            test_pk_hex("ed25519", 0xaa),
            test_pk_hex("ml-dsa-65", 0x11),
            test_pk_hex("slh-dsa-sha2-192s", 0x55),
        );
        write_restricted_file(&overlap_gov_tc, overlap_gov_json.as_bytes())?;
        let overlap_gov_str = overlap_gov_tc.to_string_lossy().into_owned();
        let (code, out, _) = run_cli(&[
            "anchor",
            "init",
            "--anchor-dir",
            &reject_str,
            "--principal",
            "anchor:reject-01",
            "--allow-no-excluded-principals",
            "--trust-config",
            &overlap_gov_str,
            "-o",
            "json",
        ]);
        assert_eq!(code, MunioExitCode::ValidationError);
        assert!(out.contains("\"reason\":\"trust_anchor_error\""));
        assert!(!reject_dir.exists());

        // Binding via library API without bound keys or without bound crypto policy fails closed
        // before creating the directory; a tampered persisted binding with empty bound_anchor_keys
        // fails closed on read and verify-log.
        let unbound_dir = dir.path().join("unbound-anchor");
        let unbound_str = unbound_dir.to_string_lossy().into_owned();
        let unbound_cfg =
            ApproverPrincipalConfig::new_allowing_empty_exclusions(pid("anchor:unbound-01")?);
        assert_eq!(
            bind_anchor_principal(&unbound_dir, &unbound_cfg),
            Err(ApproverError::UnboundAnchorKeys)
        );
        assert!(!unbound_dir.exists());
        let no_policy_cfg = unbound_cfg.with_bound_trusted_keys(&[sample_single_bound_key()])?;
        assert_eq!(
            bind_anchor_principal(&unbound_dir, &no_policy_cfg),
            Err(ApproverError::UnboundCryptoPolicy)
        );
        assert!(!unbound_dir.exists());

        munio_trust_anchor::initialize_anchor_dir(&unbound_dir)?;
        write_restricted_file(
            &unbound_dir.join(APPROVER_PRINCIPAL_FILE),
            b"{\"allow_empty_excluded_principals\":true,\"authority_principal\":\"anchor:unbound-01\",\"bound_anchor_keys\":[],\"excluded_principals\":[],\"governance_separation_enforced\":true,\"profile\":\"hybrid-defense-in-depth\",\"schema\":\"munio-approver-principal-v1\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}\n",
        )?;
        assert!(matches!(
            read_bound_principal_policy(&unbound_dir),
            Err(ApproverError::CorruptPrincipalBinding(_))
        ));
        let mut out_buf = Vec::new();
        let mut err_buf = Vec::new();
        let unbound_verify_args = vec![
            OsString::from("anchor"),
            OsString::from("verify-log"),
            OsString::from("--anchor-dir"),
            OsString::from(&unbound_str),
            OsString::from("--tenant"),
            OsString::from(tenant),
            OsString::from("--trust-config"),
            OsString::from(&trust_cfg_str),
            OsString::from("--no-rollback-check"),
            OsString::from("-o"),
            OsString::from("json"),
        ];
        assert_eq!(
            run_os_with_verifier(
                &unbound_verify_args,
                Some(&AlwaysAcceptVerifier),
                &mut out_buf,
                &mut err_buf,
            ),
            MunioExitCode::ValidationError
        );
        assert!(
            String::from_utf8_lossy(&out_buf).contains("\"reason\":\"corrupt_principal_binding\"")
        );

        // Mismatched trust-config key or crypto policy fails closed on verify-log once a verifier
        // is configured (without a verifier, verify-log refuses before touching disk).
        let wrong_trust_cfg_path = dir.path().join("wrong-trust.json");
        let wrong_trust_json = format!(
            "{{\"governance_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"gov-0\",\"public_key_hex\":\"{}\"}}],\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\",\"trusted_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"anc-0\",\"public_key_hex\":\"{}\"}},{{\"algorithm\":\"ml-dsa-65\",\"key_id\":\"anc-1\",\"public_key_hex\":\"{}\"}},{{\"algorithm\":\"slh-dsa-sha2-192s\",\"key_id\":\"anc-2\",\"public_key_hex\":\"{}\"}}]}}\n",
            test_pk_hex("ed25519", 0x00),
            test_pk_hex("ed25519", 0xde),
            test_pk_hex("ml-dsa-65", 0x11),
            test_pk_hex("slh-dsa-sha2-192s", 0x55),
        );
        write_restricted_file(&wrong_trust_cfg_path, wrong_trust_json.as_bytes())?;
        let wrong_trust_cfg_str = wrong_trust_cfg_path.to_string_lossy().into_owned();
        let (code, out, _) = run_cli(&[
            "anchor",
            "verify-log",
            "--anchor-dir",
            &anchor_str,
            "--tenant",
            tenant,
            "--trust-config",
            &wrong_trust_cfg_str,
            "--no-rollback-check",
            "-o",
            "json",
        ]);
        assert_eq!(code, MunioExitCode::CryptoProfileUnavailable);
        assert!(out.contains(REASON_SIGNATURE_VERIFIER_UNAVAILABLE));

        out_buf.clear();
        err_buf.clear();
        let wrong_key_args = vec![
            OsString::from("anchor"),
            OsString::from("verify-log"),
            OsString::from("--anchor-dir"),
            OsString::from(&anchor_str),
            OsString::from("--tenant"),
            OsString::from(tenant),
            OsString::from("--trust-config"),
            OsString::from(&wrong_trust_cfg_str),
            OsString::from("--no-rollback-check"),
            OsString::from("-o"),
            OsString::from("json"),
        ];
        assert_eq!(
            run_os_with_verifier(
                &wrong_key_args,
                Some(&AlwaysAcceptVerifier),
                &mut out_buf,
                &mut err_buf,
            ),
            MunioExitCode::PolicyRefused
        );
        assert!(
            String::from_utf8_lossy(&out_buf).contains("\"reason\":\"trust_config_key_mismatch\"")
        );

        let wrong_policy_tc_path = dir.path().join("wrong-policy-trust.json");
        let wrong_policy_json = format!(
            "{{\"governance_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"gov-0\",\"public_key_hex\":\"{}\"}}],\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns2-ed25519-mldsa65-01\",\"trusted_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"anc-0\",\"public_key_hex\":\"{}\"}},{{\"algorithm\":\"ml-dsa-65\",\"key_id\":\"anc-1\",\"public_key_hex\":\"{}\"}}]}}\n",
            test_pk_hex("ed25519", 0x00),
            test_pk_hex("ed25519", 0xaa),
            test_pk_hex("ml-dsa-65", 0x11),
        );
        write_restricted_file(&wrong_policy_tc_path, wrong_policy_json.as_bytes())?;
        let wrong_policy_tc_str = wrong_policy_tc_path.to_string_lossy().into_owned();
        out_buf.clear();
        err_buf.clear();
        let wrong_policy_args = vec![
            OsString::from("anchor"),
            OsString::from("verify-log"),
            OsString::from("--anchor-dir"),
            OsString::from(&anchor_str),
            OsString::from("--tenant"),
            OsString::from(tenant),
            OsString::from("--trust-config"),
            OsString::from(&wrong_policy_tc_str),
            OsString::from("--no-rollback-check"),
            OsString::from("-o"),
            OsString::from("json"),
        ];
        assert_eq!(
            run_os_with_verifier(
                &wrong_policy_args,
                Some(&AlwaysAcceptVerifier),
                &mut out_buf,
                &mut err_buf,
            ),
            MunioExitCode::PolicyRefused
        );
        assert!(
            String::from_utf8_lossy(&out_buf)
                .contains("\"reason\":\"trust_config_policy_mismatch\"")
        );

        // CLI status argument error paths & text/json outputs (with & without tenant).
        for bad_args in [
            vec!["anchor", "status", "--anchor-dir"],
            vec!["anchor", "status", "--tenant"],
            vec!["anchor", "status", "--max-log-bytes"],
            vec!["anchor", "status", "--max-log-bytes", "0"],
            vec!["anchor", "status", "--max-log-bytes", "+5"],
            vec![
                "anchor",
                "status",
                "--max-log-bytes",
                "18446744073709551615",
            ],
            vec!["anchor", "status", "--max-log-bytes", "abc"],
            vec!["anchor", "status", "-o"],
            vec!["anchor", "status", "-o", "xml"],
            vec!["anchor", "status", "--bogus"],
            vec!["anchor", "status"],
        ] {
            assert_eq!(run_cli(&bad_args).0, MunioExitCode::UsageError);
        }
        let missing_str = dir.path().join("missing").to_string_lossy().into_owned();
        assert_eq!(
            run_cli(&["anchor", "status", "--anchor-dir", &missing_str]).0,
            MunioExitCode::ValidationError
        );
        let (code, out, _) = run_cli(&[
            "anchor",
            "status",
            "--anchor-dir",
            &anchor_str,
            "--tenant",
            tenant,
            "--max-log-bytes",
            "65536",
        ]);
        assert_eq!(code, MunioExitCode::Ok);
        assert!(out.contains(
            "log_present=false entries=0 authenticated=false verification_mode=structural_only"
        ));
        assert!(!out.contains("latest_sequence"));
        let (code, out, _) = run_cli(&[
            "anchor",
            "status",
            "--anchor-dir",
            &anchor_str,
            "--tenant",
            tenant,
            "-o",
            "json",
        ]);
        assert_eq!(code, MunioExitCode::Ok);
        assert!(out.contains("\"log_present\":false"));
        assert!(out.contains("\"authenticated\":false"));
        assert!(out.contains("\"verification_mode\":\"structural_only\""));
        assert!(!out.contains("\"latest_sequence\""));

        // CLI inspect-log argument error paths & fail-closed behavior on absent log.
        for bad_args in [
            vec!["anchor", "inspect-log", "--anchor-dir"],
            vec!["anchor", "inspect-log", "--tenant"],
            vec!["anchor", "inspect-log", "--max-log-bytes"],
            vec!["anchor", "inspect-log", "--max-log-bytes", "0"],
            vec!["anchor", "inspect-log", "-o"],
            vec!["anchor", "inspect-log", "-o", "toml"],
            vec!["anchor", "inspect-log", "--bogus"],
            vec!["anchor", "inspect-log", "--tenant", tenant],
            vec!["anchor", "inspect-log", "--anchor-dir", &anchor_str],
        ] {
            assert_eq!(run_cli(&bad_args).0, MunioExitCode::UsageError);
        }
        assert_eq!(
            run_cli(&[
                "anchor",
                "inspect-log",
                "--anchor-dir",
                &missing_str,
                "--tenant",
                tenant,
            ])
            .0,
            MunioExitCode::ValidationError
        );
        let (code, out, _) = run_cli(&[
            "anchor",
            "inspect-log",
            "--anchor-dir",
            &anchor_str,
            "--tenant",
            tenant,
            "-o",
            "json",
        ]);
        assert_eq!(code, MunioExitCode::ValidationError);
        assert!(out.contains("\"status\":\"error\""));
        assert!(out.contains("\"reason\":\"tenant_log_missing\""));
        assert!(!out.contains("\"verified\""));

        // CLI verify-log argument error paths & fail-closed CryptoProfileUnavailable when bound
        // keys match trust config but no verifier backend is configured.
        for bad_args in [
            vec!["anchor", "verify-log", "--anchor-dir"],
            vec!["anchor", "verify-log", "--tenant"],
            vec!["anchor", "verify-log", "--trust-config"],
            vec!["anchor", "verify-log", "--max-log-bytes"],
            vec!["anchor", "verify-log", "--max-log-bytes", "0"],
            vec!["anchor", "verify-log", "-o"],
            vec!["anchor", "verify-log", "-o", "toml"],
            vec!["anchor", "verify-log", "--bogus"],
            vec![
                "anchor",
                "verify-log",
                "--tenant",
                tenant,
                "--trust-config",
                &trust_cfg_str,
            ],
            vec![
                "anchor",
                "verify-log",
                "--anchor-dir",
                &anchor_str,
                "--trust-config",
                &trust_cfg_str,
            ],
            vec![
                "anchor",
                "verify-log",
                "--anchor-dir",
                &anchor_str,
                "--tenant",
                tenant,
            ],
        ] {
            assert_eq!(run_cli(&bad_args).0, MunioExitCode::UsageError);
        }
        // Without a verifier backend, verify-log fails closed before touching disk (even when
        // --anchor-dir is missing); with a verifier configured, a missing directory returns
        // ValidationError.
        assert_eq!(
            run_cli(&[
                "anchor",
                "verify-log",
                "--anchor-dir",
                &missing_str,
                "--tenant",
                tenant,
                "--trust-config",
                &trust_cfg_str,
                "--no-rollback-check",
            ])
            .0,
            MunioExitCode::CryptoProfileUnavailable
        );
        out_buf.clear();
        err_buf.clear();
        assert_eq!(
            run_os_with_verifier(
                &[
                    OsString::from("anchor"),
                    OsString::from("verify-log"),
                    OsString::from("--anchor-dir"),
                    OsString::from(&missing_str),
                    OsString::from("--tenant"),
                    OsString::from(tenant),
                    OsString::from("--trust-config"),
                    OsString::from(&trust_cfg_str),
                    OsString::from("--no-rollback-check"),
                ],
                Some(&AlwaysAcceptVerifier),
                &mut out_buf,
                &mut err_buf,
            ),
            MunioExitCode::ValidationError
        );
        let (code, _, err) = run_cli(&[
            "anchor",
            "verify-log",
            "--anchor-dir",
            &anchor_str,
            "--tenant",
            tenant,
            "--trust-config",
            &trust_cfg_str,
            "--no-rollback-check",
        ]);
        assert_eq!(code, MunioExitCode::CryptoProfileUnavailable);
        assert!(err.contains(REASON_SIGNATURE_VERIFIER_UNAVAILABLE));

        let (code, out, err) = run_cli(&[
            "anchor",
            "verify-log",
            "--anchor-dir",
            &anchor_str,
            "--tenant",
            tenant,
            "--trust-config",
            &trust_cfg_str,
            "--no-rollback-check",
            "-o",
            "json",
        ]);
        assert_eq!(code, MunioExitCode::CryptoProfileUnavailable);
        assert!(out.contains("\"status\":\"error\""));
        assert!(out.contains(REASON_SIGNATURE_VERIFIER_UNAVAILABLE));
        assert!(err.is_empty());

        // Corrupt tenant log triggers ValidationError in status & inspect-log.
        let tenant_log = anchor_dir
            .join("tenants")
            .join(format!("{tenant}.anchor.log"));
        write_restricted_file(&tenant_log, b"corrupt-no-newline")?;
        assert_eq!(
            run_cli(&[
                "anchor",
                "status",
                "--anchor-dir",
                &anchor_str,
                "--tenant",
                tenant,
            ])
            .0,
            MunioExitCode::ValidationError
        );
        assert_eq!(
            run_cli(&[
                "anchor",
                "inspect-log",
                "--anchor-dir",
                &anchor_str,
                "--tenant",
                tenant,
            ])
            .0,
            MunioExitCode::ValidationError
        );

        // CLI serve argument error paths + text/json PolicyRefused.
        for bad_args in [
            vec!["anchor", "serve", "--anchor-dir"],
            vec!["anchor", "serve", "-o"],
            vec!["anchor", "serve", "-o", "bad"],
            vec!["anchor", "serve", "--bogus"],
            vec!["anchor", "serve"],
        ] {
            assert_eq!(run_cli(&bad_args).0, MunioExitCode::UsageError);
        }
        assert_eq!(
            run_cli(&["anchor", "serve", "--anchor-dir", &missing_str]).0,
            MunioExitCode::ValidationError
        );
        let (code, _, err) = run_cli(&["anchor", "serve", "--anchor-dir", &anchor_str]);
        assert_eq!(code, MunioExitCode::PolicyRefused);
        assert!(err.contains(REASON_SIGNING_PROVIDER_UNAVAILABLE));
        let (code, out, _) =
            run_cli(&["anchor", "serve", "--anchor-dir", &anchor_str, "-o", "json"]);
        assert_eq!(code, MunioExitCode::PolicyRefused);
        assert!(out.contains(REASON_SIGNING_PROVIDER_UNAVAILABLE));

        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn principal_file_boundaries_no_replace_and_trust_config_validation() -> TestResult {
        let dir = TempDir::new("principal-bounds")?;
        let binding_path = dir.path().join(APPROVER_PRINCIPAL_FILE);

        #[cfg(unix)]
        {
            // Owner + group/other custody bitmask checks (0o077) via shared fs_guard without chmod.
            let mode_err = Err(TrustAnchorError::CorruptLog(
                "anchor directory must have owner-only permissions (no group or other access)",
            ));
            let owner_err = Err(TrustAnchorError::CorruptLog(
                "anchor directory must be owned by effective uid",
            ));
            assert!(fs_guard::validate_unix_custody_dir_mode_and_owner(0o700, 1000, 1000).is_ok());
            assert!(fs_guard::validate_unix_custody_dir_mode_and_owner(0o600, 1000, 1000).is_ok());
            assert_eq!(
                fs_guard::validate_unix_custody_dir_mode_and_owner(0o750, 1000, 1000),
                mode_err
            );
            assert_eq!(
                fs_guard::validate_unix_custody_dir_mode_and_owner(0o640, 1000, 1000),
                mode_err
            );
            assert_eq!(
                fs_guard::validate_unix_custody_dir_mode_and_owner(0o775, 1000, 1000),
                mode_err
            );
            assert_eq!(
                fs_guard::validate_unix_custody_dir_mode_and_owner(0o664, 1000, 1000),
                mode_err
            );
            assert_eq!(
                fs_guard::validate_unix_custody_dir_mode_and_owner(0o777, 1000, 1000),
                mode_err
            );
            assert_eq!(
                fs_guard::validate_unix_custody_dir_mode_and_owner(0o602, 1000, 1000),
                mode_err
            );
            assert_eq!(
                fs_guard::validate_unix_custody_dir_mode_and_owner(0o600, 1001, 1000),
                owner_err
            );
        }

        // Size limit boundaries for principal policy file.
        munio_trust_anchor::initialize_anchor_dir(dir.path())?;
        let mut exact_max = "a".repeat(usize::try_from(PRINCIPAL_FILE_MAX_BYTES)? - 1);
        exact_max.push('\n');
        write_restricted_file(&binding_path, exact_max.as_bytes())?;
        assert_eq!(
            read_bound_principal(dir.path()),
            Err(ApproverError::CorruptPrincipalBinding(
                "approver principal binding must be a canonical MCJ-1 JSON object"
            ))
        );

        let mut over_one = "a".repeat(usize::try_from(PRINCIPAL_FILE_MAX_BYTES)?);
        over_one.push('\n');
        write_restricted_file(&binding_path, over_one.as_bytes())?;
        assert_eq!(
            read_bound_principal(dir.path()),
            Err(ApproverError::CorruptPrincipalBinding(
                "approver principal binding exceeds maximum byte size"
            ))
        );

        let sample_bound_key_json = {
            let b = BoundAnchorKey::from_trusted_key(&sample_single_bound_key())?;
            format!(
                "[{{\"algorithm\":\"{}\",\"key_id\":\"{}\",\"public_key_sha512\":\"{}\"}}]",
                b.algorithm, b.key_id, b.public_key_sha512
            )
        };

        // Unknown schema identifier fails closed.
        write_restricted_file(
            &binding_path,
            format!(
                "{{\"allow_empty_excluded_principals\":true,\"authority_principal\":\"anchor:a\",\"bound_anchor_keys\":{sample_bound_key_json},\"excluded_principals\":[],\"governance_separation_enforced\":true,\"profile\":\"hybrid-defense-in-depth\",\"schema\":\"munio-approver-principal-unknown\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\n"
            )
            .as_bytes(),
        )?;
        assert_eq!(
            read_bound_principal(dir.path()),
            Err(ApproverError::CorruptPrincipalBinding(
                "unsupported approver principal binding schema"
            ))
        );

        // Out-of-order excluded_principals fails closed while sorted order succeeds.
        write_restricted_file(
            &binding_path,
            format!(
                "{{\"allow_empty_excluded_principals\":false,\"authority_principal\":\"anchor:a\",\"bound_anchor_keys\":{sample_bound_key_json},\"excluded_principals\":[\"mgmt:b\",\"mgmt:a\"],\"governance_separation_enforced\":true,\"profile\":\"hybrid-defense-in-depth\",\"schema\":\"munio-approver-principal-v1\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\n"
            )
            .as_bytes(),
        )?;
        assert_eq!(
            read_bound_principal(dir.path()),
            Err(ApproverError::CorruptPrincipalBinding(
                "excluded_principals must be strictly sorted in canonical order"
            ))
        );
        write_restricted_file(
            &binding_path,
            format!(
                "{{\"allow_empty_excluded_principals\":false,\"authority_principal\":\"anchor:a\",\"bound_anchor_keys\":{sample_bound_key_json},\"excluded_principals\":[\"mgmt:a\",\"mgmt:b\"],\"governance_separation_enforced\":true,\"profile\":\"hybrid-defense-in-depth\",\"schema\":\"munio-approver-principal-v1\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\n"
            )
            .as_bytes(),
        )?;
        let sorted_loaded = read_bound_principal_policy(dir.path())?;
        assert_eq!(sorted_loaded.excluded_principals().len(), 2);

        // Reject embedded LF/CR, non-object JSON, wrong schema, missing fields, empty bound keys,
        // bad profile/suite, and bad excluded/bound lists.
        for bad in [
            String::from("{\"a\":1}\n{\"b\":2}\n"),
            String::from("{\"a\":1}\r\n"),
            String::from("[]\n"),
            format!(
                "{{\"allow_empty_excluded_principals\":true,\"authority_principal\":\"anchor:a\",\"bound_anchor_keys\":{sample_bound_key_json},\"excluded_principals\":[],\"governance_separation_enforced\":true,\"profile\":\"hybrid-defense-in-depth\",\"schema\":\"wrong\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\n"
            ),
            format!(
                "{{\"allow_empty_excluded_principals\":true,\"authority_principal\":123,\"bound_anchor_keys\":{sample_bound_key_json},\"excluded_principals\":[],\"governance_separation_enforced\":true,\"profile\":\"hybrid-defense-in-depth\",\"schema\":\"munio-approver-principal-v1\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\n"
            ),
            format!(
                "{{\"allow_empty_excluded_principals\":\"yes\",\"authority_principal\":\"anchor:a\",\"bound_anchor_keys\":{sample_bound_key_json},\"excluded_principals\":[],\"governance_separation_enforced\":true,\"profile\":\"hybrid-defense-in-depth\",\"schema\":\"munio-approver-principal-v1\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\n"
            ),
            format!(
                "{{\"allow_empty_excluded_principals\":false,\"authority_principal\":\"anchor:a\",\"bound_anchor_keys\":{sample_bound_key_json},\"excluded_principals\":[],\"governance_separation_enforced\":true,\"profile\":\"hybrid-defense-in-depth\",\"schema\":\"munio-approver-principal-v1\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\n"
            ),
            format!(
                "{{\"allow_empty_excluded_principals\":true,\"authority_principal\":\"anchor:a\",\"bound_anchor_keys\":{sample_bound_key_json},\"excluded_principals\":[\"mgmt:a\"],\"governance_separation_enforced\":true,\"profile\":\"hybrid-defense-in-depth\",\"schema\":\"munio-approver-principal-v1\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\n"
            ),
            format!(
                "{{\"allow_empty_excluded_principals\":true,\"authority_principal\":\"anchor:a\",\"bound_anchor_keys\":{sample_bound_key_json},\"excluded_principals\":[],\"governance_separation_enforced\":\"yes\",\"profile\":\"hybrid-defense-in-depth\",\"schema\":\"munio-approver-principal-v1\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\n"
            ),
            // Empty bound_anchor_keys fails closed.
            String::from(
                "{\"allow_empty_excluded_principals\":true,\"authority_principal\":\"anchor:a\",\"bound_anchor_keys\":[],\"excluded_principals\":[],\"governance_separation_enforced\":true,\"profile\":\"hybrid-defense-in-depth\",\"schema\":\"munio-approver-principal-v1\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}\n",
            ),
            String::from(
                "{\"allow_empty_excluded_principals\":false,\"authority_principal\":\"anchor:a\",\"bound_anchor_keys\":123,\"excluded_principals\":[\"mgmt:a\"],\"governance_separation_enforced\":true,\"profile\":\"hybrid-defense-in-depth\",\"schema\":\"munio-approver-principal-v1\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}\n",
            ),
            String::from(
                "{\"allow_empty_excluded_principals\":false,\"authority_principal\":\"anchor:a\",\"bound_anchor_keys\":[1],\"excluded_principals\":[\"mgmt:a\"],\"governance_separation_enforced\":true,\"profile\":\"hybrid-defense-in-depth\",\"schema\":\"munio-approver-principal-v1\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}\n",
            ),
            String::from(
                "{\"allow_empty_excluded_principals\":false,\"authority_principal\":\"anchor:a\",\"bound_anchor_keys\":[{\"algorithm\":\"ed25519\",\"key_id\":\"k\",\"public_key_sha512\":\"bad\"}],\"excluded_principals\":[\"mgmt:a\"],\"governance_separation_enforced\":true,\"profile\":\"hybrid-defense-in-depth\",\"schema\":\"munio-approver-principal-v1\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}\n",
            ),
            format!(
                "{{\"allow_empty_excluded_principals\":false,\"authority_principal\":\"anchor:a\",\"bound_anchor_keys\":{sample_bound_key_json},\"excluded_principals\":123,\"governance_separation_enforced\":true,\"profile\":\"hybrid-defense-in-depth\",\"schema\":\"munio-approver-principal-v1\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\n"
            ),
            format!(
                "{{\"allow_empty_excluded_principals\":false,\"authority_principal\":\"anchor:a\",\"bound_anchor_keys\":{sample_bound_key_json},\"excluded_principals\":[1],\"governance_separation_enforced\":true,\"profile\":\"hybrid-defense-in-depth\",\"schema\":\"munio-approver-principal-v1\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\n"
            ),
            format!(
                "{{\"allow_empty_excluded_principals\":true,\"authority_principal\":\"BAD!\",\"bound_anchor_keys\":{sample_bound_key_json},\"excluded_principals\":[],\"governance_separation_enforced\":true,\"profile\":\"hybrid-defense-in-depth\",\"schema\":\"munio-approver-principal-v1\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\n"
            ),
            format!(
                "{{\"allow_empty_excluded_principals\":false,\"authority_principal\":\"anchor:a\",\"bound_anchor_keys\":{sample_bound_key_json},\"excluded_principals\":[\"BAD!\"],\"governance_separation_enforced\":true,\"profile\":\"hybrid-defense-in-depth\",\"schema\":\"munio-approver-principal-v1\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\n"
            ),
            format!(
                "{{\"allow_empty_excluded_principals\":true,\"authority_principal\":\"anchor:a\",\"bound_anchor_keys\":{sample_bound_key_json},\"excluded_principals\":[],\"extra\":1,\"governance_separation_enforced\":true,\"profile\":\"hybrid-defense-in-depth\",\"schema\":\"munio-approver-principal-v1\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\n"
            ),
            // Invalid or missing profile/suite fail closed.
            format!(
                "{{\"allow_empty_excluded_principals\":true,\"authority_principal\":\"anchor:a\",\"bound_anchor_keys\":{sample_bound_key_json},\"excluded_principals\":[],\"governance_separation_enforced\":true,\"profile\":\"bad-profile\",\"schema\":\"munio-approver-principal-v1\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\n"
            ),
            format!(
                "{{\"allow_empty_excluded_principals\":true,\"authority_principal\":\"anchor:a\",\"bound_anchor_keys\":{sample_bound_key_json},\"excluded_principals\":[],\"governance_separation_enforced\":true,\"profile\":\"hybrid-defense-in-depth\",\"schema\":\"munio-approver-principal-v1\",\"suite\":\"bad-suite\"}}\n"
            ),
            format!(
                "{{\"allow_empty_excluded_principals\":true,\"authority_principal\":\"anchor:a\",\"bound_anchor_keys\":{sample_bound_key_json},\"excluded_principals\":[],\"governance_separation_enforced\":true,\"schema\":\"munio-approver-principal-v1\"}}\n"
            ),
            // Non-canonical MCJ-1 formatting (whitespace and unsorted keys) fails closed.
            format!(
                "{{ \"allow_empty_excluded_principals\":true,\"authority_principal\":\"anchor:a\",\"bound_anchor_keys\":{sample_bound_key_json},\"excluded_principals\":[],\"governance_separation_enforced\":true,\"profile\":\"hybrid-defense-in-depth\",\"schema\":\"munio-approver-principal-v1\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\" }}\n"
            ),
            format!(
                "{{\"schema\":\"munio-approver-principal-v1\",\"allow_empty_excluded_principals\":true,\"authority_principal\":\"anchor:a\",\"bound_anchor_keys\":{sample_bound_key_json},\"excluded_principals\":[],\"governance_separation_enforced\":true,\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\n"
            ),
            // Duplicate excluded_principals fail closed.
            format!(
                "{{\"allow_empty_excluded_principals\":false,\"authority_principal\":\"anchor:a\",\"bound_anchor_keys\":{sample_bound_key_json},\"excluded_principals\":[\"mgmt:a\",\"mgmt:a\"],\"governance_separation_enforced\":true,\"profile\":\"hybrid-defense-in-depth\",\"schema\":\"munio-approver-principal-v1\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\n"
            ),
            // Missing required fields fails closed.
            String::from(
                "{\"authority_principal\":\"anchor:a\",\"excluded_principals\":[\"mgmt:a\"],\"schema\":\"munio-approver-principal-v1\"}\n",
            ),
        ] {
            write_restricted_file(&binding_path, bad.as_bytes())?;
            assert!(
                matches!(
                    read_bound_principal(dir.path()),
                    Err(ApproverError::CorruptPrincipalBinding(_))
                ),
                "expected CorruptPrincipalBinding for payload: {bad:?}"
            );
        }
        // Authority overlapping with excluded_principals in persisted policy fails with PrincipalOverlap.
        write_restricted_file(
            &binding_path,
            format!(
                "{{\"allow_empty_excluded_principals\":false,\"authority_principal\":\"anchor:a\",\"bound_anchor_keys\":{sample_bound_key_json},\"excluded_principals\":[\"anchor:a\"],\"governance_separation_enforced\":true,\"profile\":\"hybrid-defense-in-depth\",\"schema\":\"munio-approver-principal-v1\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\n"
            )
            .as_bytes(),
        )?;
        assert!(matches!(
            read_bound_principal(dir.path()),
            Err(ApproverError::PrincipalOverlap { .. })
        ));
        // Invalid UTF-8 in principal policy file fails closed with CorruptPrincipalBinding.
        write_restricted_file(&binding_path, &[0xffu8, 0xfe, b'\n'])?;
        assert!(matches!(
            read_bound_principal(dir.path()),
            Err(ApproverError::CorruptPrincipalBinding(_))
        ));

        // Remove corrupt file and test no-replace hard-link installation + staging collisions.
        fs::remove_file(&binding_path)?;
        let proc_id = std::process::id();
        let next_seq = STAGE_SEQ.load(Ordering::Relaxed);
        for offset in 0..4 {
            let blocker = dir.path().join(format!(
                ".approver-principal-tmp-{proc_id}-{}",
                next_seq + offset
            ));
            write_restricted_file(&blocker, b"blocker")?;
        }
        let cfg = ApproverPrincipalConfig::new(pid("anchor:retry-01")?, [pid("mgmt:01")?])?
            .with_bound_trusted_keys(&[sample_single_bound_key()])?
            .with_bound_crypto_policy(
                CryptoProfile::HybridDefenseInDepth,
                SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            );
        let serialized = serialize_principal_policy(&cfg)?;
        let dir_handle = TrustedDirHandle::open_existing(dir.path())?;
        assert!(install_principal_file_no_replace(&dir_handle, &serialized)?);
        // Second no-replace install MUST NOT overwrite existing file and returns Ok(false).
        let cfg2 = ApproverPrincipalConfig::new_allowing_empty_exclusions(pid("anchor:retry-02")?)
            .with_bound_trusted_keys(&[sample_single_bound_key()])?
            .with_bound_crypto_policy(
                CryptoProfile::HybridDefenseInDepth,
                SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            );
        let serialized2 = serialize_principal_policy(&cfg2)?;
        assert!(!install_principal_file_no_replace(
            &dir_handle,
            &serialized2
        )?);
        assert_eq!(
            read_bound_principal(dir.path())?.as_str(),
            "anchor:retry-01"
        );

        // Missing parent fails closed when opening directory handle.
        let missing_root = dir.path().join("missing-parent");
        assert!(TrustedDirHandle::open_existing(&missing_root).is_err());

        // Trust config parser edge cases + hex decoder.
        assert_eq!(decode_hex_bytes("00a1ff")?, vec![0x00, 0xa1, 0xff]);
        assert!(decode_hex_bytes("").is_err());
        assert!(decode_hex_bytes("abc").is_err());
        assert!(decode_hex_bytes("AABB").is_err());
        assert!(decode_hex_bytes("zz").is_err());

        let cfg_file = dir.path().join("tc.json");
        let ed_aa = test_pk_hex("ed25519", 0xaa);
        let ed_bb = test_pk_hex("ed25519", 0xbb);
        let ed_cc = test_pk_hex("ed25519", 0xcc);
        let ed_dd = test_pk_hex("ed25519", 0xdd);
        // Empty governance_keys parses at load_trust_config (enforcement is bound to the
        // principal's persisted governance_separation_enforced flag in validate_trust_config_keys).
        write_restricted_file(
            &cfg_file,
            format!(
                "{{\"governance_keys\":[],\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\",\"trusted_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"k\",\"public_key_hex\":\"{ed_aa}\"}}]}}\n"
            )
            .as_bytes(),
        )?;
        let parsed_empty_gov = load_trust_config(&cfg_file)?;
        assert!(parsed_empty_gov.governance_keys.is_empty());
        assert_eq!(parsed_empty_gov.profile_epoch, 0);
        assert_eq!(parsed_empty_gov.observed_assurance_label, None);
        assert_eq!(parsed_empty_gov.governance_trust_root_binding, None);
        assert_eq!(parsed_empty_gov.trusted_keys.len(), 1);
        // Untrusted JSON `allow_empty_governance_keys` field is rejected (unknown field).
        for raw_opt in ["true", "false"] {
            write_restricted_file(
                &cfg_file,
                format!(
                    "{{\"allow_empty_governance_keys\":{raw_opt},\"governance_keys\":[],\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\",\"trusted_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"k\",\"public_key_hex\":\"{ed_aa}\"}}]}}\n"
                )
                .as_bytes(),
            )?;
            assert!(matches!(
                load_trust_config(&cfg_file),
                Err(ApproverError::InvalidTrustConfig(_))
            ));
        }

        for bad_tc in [
            String::from("not-json\n"),
            String::from("[]\n"),
            // Missing trailing LF, CRLF, embedded LF, multiple trailing LFs.
            format!(
                "{{\"governance_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"g\",\"public_key_hex\":\"{ed_bb}\"}}],\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\",\"trusted_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"k\",\"public_key_hex\":\"{ed_aa}\"}}]}}"
            ),
            format!(
                "{{\"governance_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"g\",\"public_key_hex\":\"{ed_bb}\"}}],\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\",\"trusted_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"k\",\"public_key_hex\":\"{ed_aa}\"}}]}}\r\n"
            ),
            format!(
                "{{\"governance_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"g\",\"public_key_hex\":\"{ed_bb}\"}}],\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\",\"trusted_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"k\",\"public_key_hex\":\"{ed_aa}\"}}]}}\n\n"
            ),
            format!(
                "{{\"governance_keys\":[],\"profile\":\"hybrid-defense-in-depth\",\n\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\",\"trusted_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"k\",\"public_key_hex\":\"{ed_aa}\"}}]}}\n"
            ),
            // Missing governance_keys fails closed.
            format!(
                "{{\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\",\"trusted_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"k\",\"public_key_hex\":\"{ed_aa}\"}}]}}\n"
            ),
            // Unexpected allow_empty_governance_keys fails closed.
            format!(
                "{{\"allow_empty_governance_keys\":\"yes\",\"governance_keys\":[],\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\",\"trusted_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"k\",\"public_key_hex\":\"{ed_aa}\"}}]}}\n"
            ),
            String::from(
                "{\"governance_keys\":[],\"profile\":123,\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\",\"trusted_keys\":[]}\n",
            ),
            String::from(
                "{\"governance_keys\":[],\"profile\":\"bad\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\",\"trusted_keys\":[]}\n",
            ),
            String::from(
                "{\"governance_keys\":[],\"profile\":\"hybrid-defense-in-depth\",\"suite\":123,\"trusted_keys\":[]}\n",
            ),
            String::from(
                "{\"governance_keys\":[],\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"bad\",\"trusted_keys\":[]}\n",
            ),
            String::from(
                "{\"governance_keys\":[],\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\",\"trusted_keys\":123}\n",
            ),
            String::from(
                "{\"governance_keys\":[],\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\",\"trusted_keys\":[]}\n",
            ),
            String::from(
                "{\"governance_keys\":[],\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\",\"trusted_keys\":[1]}\n",
            ),
            String::from(
                "{\"governance_keys\":[],\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\",\"trusted_keys\":[{\"algorithm\":\"ed25519\",\"key_id\":\"k\"}]}\n",
            ),
            format!(
                "{{\"governance_keys\":[],\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\",\"trusted_keys\":[{{\"algorithm\":1,\"key_id\":\"k\",\"public_key_hex\":\"{ed_aa}\"}}]}}\n"
            ),
            format!(
                "{{\"governance_keys\":[],\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\",\"trusted_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":1,\"public_key_hex\":\"{ed_aa}\"}}]}}\n"
            ),
            String::from(
                "{\"governance_keys\":[],\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\",\"trusted_keys\":[{\"algorithm\":\"ed25519\",\"key_id\":\"k\",\"public_key_hex\":1}]}\n",
            ),
            format!(
                "{{\"governance_keys\":[],\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\",\"trusted_keys\":[{{\"algorithm\":\"\",\"key_id\":\"k\",\"public_key_hex\":\"{ed_aa}\"}}]}}\n"
            ),
            format!(
                "{{\"governance_keys\":[],\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\",\"trusted_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"\",\"public_key_hex\":\"{ed_aa}\"}}]}}\n"
            ),
            format!(
                "{{\"governance_keys\":123,\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\",\"trusted_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"k\",\"public_key_hex\":\"{ed_aa}\"}}]}}\n"
            ),
            format!(
                "{{\"extra\":1,\"governance_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"g\",\"public_key_hex\":\"{ed_bb}\"}}],\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\",\"trusted_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"k\",\"public_key_hex\":\"{ed_aa}\"}}]}}\n"
            ),
            // Non-canonical MCJ-1 formatting (spaces / unsorted keys) fails closed.
            format!(
                "{{ \"governance_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"g\",\"public_key_hex\":\"{ed_bb}\"}}],\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\",\"trusted_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"k\",\"public_key_hex\":\"{ed_aa}\"}}] }}\n"
            ),
            format!(
                "{{\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\",\"governance_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"g\",\"public_key_hex\":\"{ed_bb}\"}}],\"profile\":\"hybrid-defense-in-depth\",\"trusted_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"k\",\"public_key_hex\":\"{ed_aa}\"}}]}}\n"
            ),
            // Duplicate trusted_keys and duplicate governance_keys fail closed.
            format!(
                "{{\"governance_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"g\",\"public_key_hex\":\"{ed_bb}\"}}],\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\",\"trusted_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"k\",\"public_key_hex\":\"{ed_aa}\"}},{{\"algorithm\":\"ed25519\",\"key_id\":\"k\",\"public_key_hex\":\"{ed_cc}\"}}]}}\n"
            ),
            format!(
                "{{\"governance_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"g\",\"public_key_hex\":\"{ed_bb}\"}},{{\"algorithm\":\"ed25519\",\"key_id\":\"g\",\"public_key_hex\":\"{ed_dd}\"}}],\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\",\"trusted_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"k\",\"public_key_hex\":\"{ed_aa}\"}}]}}\n"
            ),
            // Wrong public key length for ed25519 fails closed.
            String::from(
                "{\"governance_keys\":[{\"algorithm\":\"ed25519\",\"key_id\":\"g\",\"public_key_hex\":\"bb\"}],\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\",\"trusted_keys\":[{\"algorithm\":\"ed25519\",\"key_id\":\"k\",\"public_key_hex\":\"aa\"}]}\n",
            ),
        ] {
            write_restricted_file(&cfg_file, bad_tc.as_bytes())?;
            assert!(
                matches!(
                    load_trust_config(&cfg_file),
                    Err(ApproverError::InvalidTrustConfig(_))
                ),
                "expected InvalidTrustConfig for trust config: {bad_tc:?}"
            );
        }
        // Oversized and non-UTF-8 trust config files fail closed.
        write_restricted_file(
            &cfg_file,
            &vec![b'a'; usize::try_from(TRUST_CONFIG_MAX_BYTES)? + 1],
        )?;
        assert!(matches!(
            load_trust_config(&cfg_file),
            Err(ApproverError::InvalidTrustConfig(_))
        ));
        write_restricted_file(&cfg_file, &[0xffu8, 0xfe])?;
        assert!(matches!(
            load_trust_config(&cfg_file),
            Err(ApproverError::InvalidTrustConfig(_))
        ));
        assert!(matches!(
            load_trust_config(&dir.path().join("missing-tc.json")),
            Err(ApproverError::InvalidTrustConfig(_))
        ));

        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn cli_handles_non_utf8_os_args_without_panicking() -> TestResult {
        use std::os::unix::ffi::OsStringExt as _;

        let dir = TempDir::new("non-utf8-cli")?;
        let trust_cfg_path = dir.path().join("trust.json");
        write_restricted_file(&trust_cfg_path, sample_trust_config_json().as_bytes())?;
        // Non-UTF-8 path for --anchor-dir is accepted cleanly!
        let mut raw_name = b"anchor-".to_vec();
        raw_name.push(0xff);
        let non_utf8_dir = dir.path().join(OsString::from_vec(raw_name));
        let args = vec![
            OsString::from("anchor"),
            OsString::from("init"),
            OsString::from("--anchor-dir"),
            non_utf8_dir.as_os_str().to_os_string(),
            OsString::from("--principal"),
            OsString::from("anchor:non-utf8-path"),
            OsString::from("--allow-no-excluded-principals"),
            OsString::from("--trust-config"),
            trust_cfg_path.as_os_str().to_os_string(),
        ];
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_os_with_verifier(&args, None, &mut out, &mut err);
        let err_text = String::from_utf8_lossy(&err);
        // Parser MUST accept OS-native non-UTF-8 paths without UTF-8 rejection or panic.
        assert!(
            !err_text.contains("non-UTF-8"),
            "CLI parser unexpectedly rejected OS-native path: {err_text}"
        );
        #[cfg(target_os = "linux")]
        {
            assert_eq!(code, MunioExitCode::Ok, "stderr: {err_text}");
            assert_eq!(
                read_bound_principal(&non_utf8_dir)?.as_str(),
                "anchor:non-utf8-path"
            );
        }
        #[cfg(not(target_os = "linux"))]
        {
            // Some filesystems (e.g., macOS APFS) reject non-UTF-8 directory creation with EILSEQ;
            // either Ok or an OS-level IO failure is valid, but never UsageError.
            assert_ne!(code, MunioExitCode::UsageError, "stderr: {err_text}");
        }

        // Non-UTF-8 commands, flags, and text-valued options fail cleanly with UsageError.
        let bad = OsString::from_vec(vec![b'b', b'a', b'd', 0xfe]);
        for bad_args in [
            vec![bad.clone()],
            vec![OsString::from("version"), bad.clone()],
            vec![OsString::from("version"), OsString::from("-o"), bad.clone()],
            vec![OsString::from("anchor"), bad.clone()],
            vec![
                OsString::from("anchor"),
                OsString::from("init"),
                bad.clone(),
            ],
            vec![
                OsString::from("anchor"),
                OsString::from("init"),
                OsString::from("--principal"),
                bad.clone(),
            ],
            vec![
                OsString::from("anchor"),
                OsString::from("init"),
                OsString::from("--exclude-principal"),
                bad.clone(),
            ],
            vec![
                OsString::from("anchor"),
                OsString::from("init"),
                OsString::from("-o"),
                bad.clone(),
            ],
            vec![
                OsString::from("anchor"),
                OsString::from("status"),
                bad.clone(),
            ],
            vec![
                OsString::from("anchor"),
                OsString::from("status"),
                OsString::from("--tenant"),
                bad.clone(),
            ],
            vec![
                OsString::from("anchor"),
                OsString::from("status"),
                OsString::from("--max-log-bytes"),
                bad.clone(),
            ],
            vec![
                OsString::from("anchor"),
                OsString::from("status"),
                OsString::from("-o"),
                bad.clone(),
            ],
            vec![
                OsString::from("anchor"),
                OsString::from("inspect-log"),
                bad.clone(),
            ],
            vec![
                OsString::from("anchor"),
                OsString::from("inspect-log"),
                OsString::from("--tenant"),
                bad.clone(),
            ],
            vec![
                OsString::from("anchor"),
                OsString::from("inspect-log"),
                OsString::from("--max-log-bytes"),
                bad.clone(),
            ],
            vec![
                OsString::from("anchor"),
                OsString::from("inspect-log"),
                OsString::from("-o"),
                bad.clone(),
            ],
            vec![
                OsString::from("anchor"),
                OsString::from("verify-log"),
                bad.clone(),
            ],
            vec![
                OsString::from("anchor"),
                OsString::from("verify-log"),
                OsString::from("--tenant"),
                bad.clone(),
            ],
            vec![
                OsString::from("anchor"),
                OsString::from("verify-log"),
                OsString::from("--max-log-bytes"),
                bad.clone(),
            ],
            vec![
                OsString::from("anchor"),
                OsString::from("verify-log"),
                OsString::from("-o"),
                bad.clone(),
            ],
            vec![
                OsString::from("anchor"),
                OsString::from("serve"),
                bad.clone(),
            ],
            vec![
                OsString::from("anchor"),
                OsString::from("serve"),
                OsString::from("-o"),
                bad,
            ],
        ] {
            out.clear();
            err.clear();
            assert_eq!(
                run_os_with_verifier(&bad_args, None, &mut out, &mut err),
                MunioExitCode::UsageError
            );
            assert!(String::from_utf8_lossy(&err).contains("non-UTF-8"));
        }
        // Non-UTF-8 path value starting with '-' must still be rejected as a missing flag value.
        let dash_non_utf8 = OsString::from_vec(vec![b'-', b'f', 0xff]);
        out.clear();
        err.clear();
        assert_eq!(
            run_os_with_verifier(
                &[
                    OsString::from("anchor"),
                    OsString::from("status"),
                    OsString::from("--anchor-dir"),
                    dash_non_utf8,
                ],
                None,
                &mut out,
                &mut err,
            ),
            MunioExitCode::UsageError
        );
        assert!(String::from_utf8_lossy(&err).contains("missing value for --anchor-dir"));

        // Invalid --max-log-bytes (0) fails cleanly with UsageError across all three subcommands.
        for sub in ["status", "inspect-log", "verify-log"] {
            out.clear();
            err.clear();
            let args = vec![
                OsString::from("anchor"),
                OsString::from(sub),
                OsString::from("--max-log-bytes"),
                OsString::from("0"),
            ];
            assert_eq!(
                run_os_with_verifier(&args, None, &mut out, &mut err),
                MunioExitCode::UsageError
            );
            assert!(String::from_utf8_lossy(&err).contains("invalid --max-log-bytes"));
        }
        Ok(())
    }

    #[test]
    fn principal_and_trust_config_exact_size_and_parsing_boundaries() -> TestResult {
        // Exact parse_max_log_bytes boundaries: 0, +1, and u64::MAX fail closed; 1 and u64::MAX - 1 succeed.
        let mut out = Vec::new();
        let mut err = Vec::new();
        for bad_max in ["0", "+1", "18446744073709551615"] {
            out.clear();
            err.clear();
            assert_eq!(
                parse_max_log_bytes(bad_max, OutputFormat::Text, &mut out, &mut err),
                Err(MunioExitCode::UsageError)
            );
            assert!(String::from_utf8_lossy(&err).contains("invalid --max-log-bytes"));
            assert!(out.is_empty());

            out.clear();
            err.clear();
            assert_eq!(
                parse_max_log_bytes(bad_max, OutputFormat::Json, &mut out, &mut err),
                Err(MunioExitCode::UsageError)
            );
            let json_out = String::from_utf8_lossy(&out);
            assert!(json_out.contains("\"status\":\"error\""));
            assert!(json_out.contains("invalid --max-log-bytes"));
            assert!(err.is_empty());
        }
        out.clear();
        err.clear();
        assert_eq!(
            parse_max_log_bytes("1", OutputFormat::Text, &mut out, &mut err),
            Ok(1)
        );
        assert_eq!(
            parse_max_log_bytes(
                "18446744073709551614",
                OutputFormat::Text,
                &mut out,
                &mut err
            ),
            Ok(u64::MAX - 1)
        );

        // parse_principal_policy single-line checks: embedded LF-only and CR-only must both return
        // the exact single-line error.
        assert_eq!(
            parse_principal_policy("{\"a\":1}\n{\"b\":2}\n"),
            Err(ApproverError::CorruptPrincipalBinding(
                "approver principal binding must be a single LF-terminated line"
            ))
        );
        assert_eq!(
            parse_principal_policy("{\"a\":1}\r\n"),
            Err(ApproverError::CorruptPrincipalBinding(
                "approver principal binding must be a single LF-terminated line"
            ))
        );

        // serialize_principal_policy exact 16_384-byte limit (+0 succeeds, +1 fails).
        let base_auth = PrincipalId::parse("anchor:exact-limit")?;
        let bound_key = [sample_single_bound_key()];
        let mut excluded = Vec::new();
        let mut idx = 0usize;
        loop {
            let raw_p = format!("repo:pad-{idx:04}-xxxxxxxxxxxxxxxxxxxx");
            let p = PrincipalId::parse(&raw_p)?;
            let mut next = excluded.clone();
            next.push(p.clone());
            let candidate = ApproverPrincipalConfig::new(base_auth.clone(), next)?
                .with_bound_trusted_keys(&bound_key)?
                .with_bound_crypto_policy(
                    CryptoProfile::HybridDefenseInDepth,
                    SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
                );
            let len = serialize_principal_policy(&candidate)?.len();
            if len + 45 > usize::try_from(PRINCIPAL_FILE_MAX_BYTES).unwrap_or(0) {
                break;
            }
            excluded.push(p);
            idx += 1;
        }
        let mut current = ApproverPrincipalConfig::new(base_auth.clone(), excluded.clone())?
            .with_bound_trusted_keys(&bound_key)?
            .with_bound_crypto_policy(
                CryptoProfile::HybridDefenseInDepth,
                SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            );
        let current_len = serialize_principal_policy(&current)?.len();
        let target_len = usize::try_from(PRINCIPAL_FILE_MAX_BYTES).unwrap_or(0);
        // Each additional entry in `"excluded_principals":[...]` adds `,"<str>"` = 3 + str.len().
        let remaining = target_len - current_len;
        let last_len = remaining - 3;
        let last_prefix = "repo:z-";
        let last_str = format!("{last_prefix}{}", "a".repeat(last_len - last_prefix.len()));
        excluded.push(PrincipalId::parse(&last_str)?);
        current = ApproverPrincipalConfig::new(base_auth.clone(), excluded.clone())?
            .with_bound_trusted_keys(&bound_key)?
            .with_bound_crypto_policy(
                CryptoProfile::HybridDefenseInDepth,
                SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            );
        let exact_bytes = serialize_principal_policy(&current)?;
        assert_eq!(exact_bytes.len(), target_len);

        // One extra byte exceeds PRINCIPAL_FILE_MAX_BYTES.
        let mut over_excluded = excluded;
        if let Some(last) = over_excluded.pop() {
            let longer = format!("{}b", last.as_str());
            over_excluded.push(PrincipalId::parse(&longer)?);
        }
        let over_cfg = ApproverPrincipalConfig::new(base_auth, over_excluded)?
            .with_bound_trusted_keys(&bound_key)?
            .with_bound_crypto_policy(
                CryptoProfile::HybridDefenseInDepth,
                SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            );
        assert_eq!(
            serialize_principal_policy(&over_cfg),
            Err(ApproverError::CorruptPrincipalBinding(
                "approver principal binding exceeds maximum byte size"
            ))
        );

        // load_trust_config exact 65_536-byte limit (+0 succeeds, +1 fails).
        #[cfg(unix)]
        {
            let dir = TempDir::new("trust-cfg-exact")?;
            let ed_01 = test_pk_hex("ed25519", 0x01);
            let prefix = format!(
                "{{\"governance_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"gov-0\",\"public_key_hex\":\"{ed_01}\"}}],\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\",\"trusted_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\""
            );
            let suffix = format!("\",\"public_key_hex\":\"{ed_01}\"}}]}}\n");
            let tc_target = usize::try_from(TRUST_CONFIG_MAX_BYTES).unwrap_or(0);
            let key_id_len = tc_target - prefix.len() - suffix.len();
            let exact_tc = format!("{prefix}{}{suffix}", "k".repeat(key_id_len));
            assert_eq!(exact_tc.len(), tc_target);
            let exact_path = dir.path().join("exact-tc.json");
            write_restricted_file(&exact_path, exact_tc.as_bytes())?;
            assert!(load_trust_config(&exact_path).is_ok());

            let over_tc = format!("{prefix}{}{suffix}", "k".repeat(key_id_len + 1));
            assert_eq!(over_tc.len(), tc_target + 1);
            let over_path = dir.path().join("over-tc.json");
            write_restricted_file(&over_path, over_tc.as_bytes())?;
            assert_eq!(
                load_trust_config(&over_path).err(),
                Some(ApproverError::InvalidTrustConfig(
                    "trust config file exceeds maximum byte size"
                ))
            );
        }
        Ok(())
    }

    #[cfg(unix)]
    struct FailingWriter {
        fail_after_bytes: usize,
        written: usize,
        fail_on_flush: bool,
    }

    #[cfg(unix)]
    impl FailingWriter {
        const fn always_fail_write() -> Self {
            Self {
                fail_after_bytes: 0,
                written: 0,
                fail_on_flush: false,
            }
        }

        const fn fail_after(limit: usize) -> Self {
            Self {
                fail_after_bytes: limit,
                written: 0,
                fail_on_flush: false,
            }
        }

        const fn fail_on_flush() -> Self {
            Self {
                fail_after_bytes: usize::MAX,
                written: 0,
                fail_on_flush: true,
            }
        }
    }

    #[cfg(unix)]
    impl Write for FailingWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if self.written >= self.fail_after_bytes {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "broken pipe"));
            }
            let remaining = self.fail_after_bytes - self.written;
            let n = buf.len().min(remaining);
            self.written += n;
            Ok(n)
        }

        fn flush(&mut self) -> io::Result<()> {
            if self.fail_on_flush {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "flush failed"));
            }
            Ok(())
        }
    }

    #[cfg(unix)]
    struct AlwaysAcceptVerifier;

    #[cfg(unix)]
    impl SignatureVerifier for AlwaysAcceptVerifier {
        fn verify_component(
            &self,
            _algorithm: &str,
            _public_key: &[u8],
            _message: &[u8],
            _context: Option<&[u8]>,
            _signature: &[u8],
        ) -> bool {
            true
        }
    }

    #[cfg(unix)]
    struct AlwaysAcceptSigner;

    #[cfg(unix)]
    impl SignatureSigner for AlwaysAcceptSigner {
        fn sign_component(
            &self,
            _algorithm: &str,
            _secret_key: &[u8],
            _message: &[u8],
            _context: Option<&[u8]>,
        ) -> Result<Vec<u8>, munio_custody::sign::CustodySignError> {
            Ok(vec![0xabu8; 64])
        }
    }

    #[cfg(unix)]
    #[test]
    fn cli_propagates_stdout_write_and_flush_failures_and_rejects_duplicate_flags() -> TestResult {
        let dir = TempDir::new("approver-stdout-dup")?;
        let anchor_dir = dir.path().join("anchor");
        let anchor_str = anchor_dir.to_string_lossy().into_owned();
        let full_suite_tc = dir.path().join("trust-full.json");
        let full_suite_json = format!(
            "{{\"governance_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"gov-0\",\"public_key_hex\":\"{}\"}}],\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\",\"trusted_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"anc-0\",\"public_key_hex\":\"{}\"}},{{\"algorithm\":\"ml-dsa-65\",\"key_id\":\"anc-1\",\"public_key_hex\":\"{}\"}},{{\"algorithm\":\"slh-dsa-sha2-192s\",\"key_id\":\"anc-2\",\"public_key_hex\":\"{}\"}}]}}\n",
            test_pk_hex("ed25519", 0x00),
            test_pk_hex("ed25519", 0x01),
            test_pk_hex("ml-dsa-65", 0x02),
            test_pk_hex("slh-dsa-sha2-192s", 0x03),
        );
        write_restricted_file(&full_suite_tc, full_suite_json.as_bytes())?;
        let trust_str = full_suite_tc.to_string_lossy().into_owned();
        let tenant = "0193a8b2-7c4d-7e01-8a9b-0123456789ab";

        // Empty invocation prints usage to stderr and exits with UsageError (exit code 2).
        let (code, out, err) = run_cli(&[]);
        assert_eq!(code, MunioExitCode::UsageError);
        assert!(out.is_empty());
        assert!(err.contains("munio-approve"));
        assert!(err.contains("library integration"));

        // Failing stdout write, partial write, and flush failure must return GeneralError.
        for args in [
            vec!["help"],
            vec!["version"],
            vec!["version", "-o", "json"],
            vec!["unknown-cmd", "-o", "json"],
        ] {
            let owned: Vec<String> = args.into_iter().map(String::from).collect();
            for mut writer in [
                FailingWriter::always_fail_write(),
                FailingWriter::fail_after(4),
                FailingWriter::fail_on_flush(),
            ] {
                let mut err = Vec::new();
                assert_eq!(
                    run_with_io(&owned, &mut writer, &mut err),
                    MunioExitCode::GeneralError
                );
                assert!(String::from_utf8_lossy(&err).contains("failed to write output"));
            }
        }

        // `anchor init` with failing stdout returns GeneralError WITHOUT rolling back persisted binding.
        let init_args: Vec<String> = vec![
            "anchor",
            "init",
            "--anchor-dir",
            &anchor_str,
            "--principal",
            "anchor:stdout-fail",
            "--exclude-principal",
            "mgmt:one",
            "--exclude-principal",
            "mgmt:two",
            "--trust-config",
            &trust_str,
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let mut fail_out = FailingWriter::fail_on_flush();
        let mut err = Vec::new();
        assert_eq!(
            run_with_io(&init_args, &mut fail_out, &mut err),
            MunioExitCode::GeneralError
        );
        // Persisted state remains intact despite stdout failure!
        let persisted = read_bound_principal_policy(&anchor_dir)?;
        assert_eq!(
            persisted.authority_principal().as_str(),
            "anchor:stdout-fail"
        );
        assert_eq!(persisted.excluded_principals().len(), 2);
        assert_eq!(persisted.bound_anchor_keys().len(), 3);

        // Test failing stdout across status, inspect-log (missing JSON error), verify-log, and serve.
        for args in [
            vec![
                "anchor",
                "init",
                "--anchor-dir",
                &anchor_str,
                "--principal",
                "anchor:stdout-fail",
                "--exclude-principal",
                "mgmt:one",
                "--exclude-principal",
                "mgmt:two",
                "--trust-config",
                &trust_str,
                "-o",
                "json",
            ],
            vec!["anchor", "status", "--anchor-dir", &anchor_str],
            vec![
                "anchor",
                "status",
                "--anchor-dir",
                &anchor_str,
                "--tenant",
                tenant,
            ],
            vec![
                "anchor",
                "status",
                "--anchor-dir",
                &anchor_str,
                "--tenant",
                tenant,
                "-o",
                "json",
            ],
            vec![
                "anchor",
                "inspect-log",
                "--anchor-dir",
                &anchor_str,
                "--tenant",
                tenant,
                "-o",
                "json",
            ],
            vec![
                "anchor",
                "verify-log",
                "--anchor-dir",
                &anchor_str,
                "--tenant",
                tenant,
                "--trust-config",
                &trust_str,
                "--no-rollback-check",
                "-o",
                "json",
            ],
            vec!["anchor", "serve", "--anchor-dir", &anchor_str, "-o", "json"],
        ] {
            let owned: Vec<String> = args.into_iter().map(String::from).collect();
            let mut fail_write = FailingWriter::always_fail_write();
            let mut err_buf = Vec::new();
            assert_eq!(
                run_with_io(&owned, &mut fail_write, &mut err_buf),
                MunioExitCode::GeneralError,
                "expected GeneralError for args {owned:?}"
            );
            let mut fail_flush = FailingWriter::fail_on_flush();
            err_buf.clear();
            assert_eq!(
                run_with_io(&owned, &mut fail_flush, &mut err_buf),
                MunioExitCode::GeneralError,
                "expected flush GeneralError for args {owned:?}"
            );
        }

        // `status --tenant` fails on second stdout line when first line fits.
        let status_args: Vec<String> = vec![
            "anchor",
            "status",
            "--anchor-dir",
            &anchor_str,
            "--tenant",
            tenant,
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let first_line_len =
            "principal=anchor:stdout-fail allow_empty_excluded_principals=false governance_separation_enforced=true bound_anchor_keys=3\n"
                .len();
        let mut partial = FailingWriter::fail_after(first_line_len);
        let mut err_buf = Vec::new();
        assert_eq!(
            run_with_io(&status_args, &mut partial, &mut err_buf),
            MunioExitCode::GeneralError
        );

        // `verify-log` with verifier active fails closed on an absent or empty tenant log, and
        // propagates stdout failures on both text & json once a signed checkpoint exists.
        let full_suite_str = trust_str.clone();
        let verify_absent_args = vec![
            OsString::from("anchor"),
            OsString::from("verify-log"),
            OsString::from("--anchor-dir"),
            OsString::from(&anchor_str),
            OsString::from("--tenant"),
            OsString::from(tenant),
            OsString::from("--trust-config"),
            OsString::from(&full_suite_str),
            OsString::from("--no-rollback-check"),
        ];
        let mut ok_out = Vec::new();
        let mut absent_err = Vec::new();
        assert_eq!(
            run_os_with_verifier(
                &verify_absent_args,
                Some(&AlwaysAcceptVerifier),
                &mut ok_out,
                &mut absent_err,
            ),
            MunioExitCode::ValidationError
        );
        // Empty (0-byte) tenant log file also fails closed with ValidationError.
        let empty_log_path = anchor_dir
            .join("tenants")
            .join(format!("{tenant}.anchor.log"));
        write_restricted_file(&empty_log_path, b"")?;
        ok_out.clear();
        absent_err.clear();
        assert_eq!(
            run_os_with_verifier(
                &verify_absent_args,
                Some(&AlwaysAcceptVerifier),
                &mut ok_out,
                &mut absent_err,
            ),
            MunioExitCode::ValidationError
        );
        fs::remove_file(&empty_log_path)?;

        // Append 1 signed checkpoint so inspect-log & verify-log reach the output emission path.
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let signing_keys: Vec<munio_custody::sign::SigningComponentKey> = suite
            .component_algorithms()
            .iter()
            .enumerate()
            .map(|(idx, &alg)| munio_custody::sign::SigningComponentKey {
                algorithm: String::from(alg),
                key_id: format!("anc-{idx}"),
                secret_key: munio_custody::secret::SecretVec::new(vec![0x11u8; 32]),
            })
            .collect();
        let trusted_keys: Vec<TrustedComponentKey> = suite
            .component_algorithms()
            .iter()
            .enumerate()
            .map(|(idx, &alg)| TrustedComponentKey {
                algorithm: String::from(alg),
                key_id: format!("anc-{idx}"),
                public_key: test_pk_bytes(alg, u8::try_from(idx + 1).unwrap_or(1)),
            })
            .collect();
        let auth_hw_dir = dir.path().join("authority-hw");
        let hw_store = std::sync::Arc::new(FileTenantHighWaterStore::create(&auth_hw_dir)?);
        let authority_cfg = AnchorAuthorityConfig::new(suite, signing_keys)
            .with_high_water_store(hw_store)
            .with_excluded_governance_keys(vec![TrustedComponentKey {
                algorithm: String::from("ed25519"),
                key_id: String::from("gov-0"),
                public_key: test_pk_bytes("ed25519", 0x00),
            }])
            .with_tail_authenticator(munio_trust_anchor::AnchorTailAuthenticator::hybrid_genesis(
                trusted_keys,
                std::sync::Arc::new(AlwaysAcceptVerifier),
            ));
        let mut authority =
            FileAnchorAuthority::open(&anchor_dir, authority_cfg, AlwaysAcceptSigner)?;
        let tenant_id = TenantId::parse(tenant)?;
        let record = munio_trust_anchor::AnchoredFloorRecord {
            tenant_id,
            trust_root_id: 1,
            role_id: 1,
            sequence: 1,
            floors: munio_kernel::trust::FloorVector {
                trust_floor: 1,
                revocation_epoch: 1,
                profile_epoch: 1,
                recovery_generation: 0,
            },
            key_set_epoch: 1,
            state_digest: munio_contracts::digest::Sha512Digest::from_bytes([0x22; 64]),
            prev_checkpoint_digest: munio_trust_anchor::GENESIS_PREV_DIGEST,
        };
        let _ = authority.append_checkpoint(record)?;

        // Present log: inspect-log succeeds and propagates stdout failures in both text & json.
        for fmt_flag in ["text", "json"] {
            let inspect_args: Vec<String> = vec![
                "anchor",
                "inspect-log",
                "--anchor-dir",
                &anchor_str,
                "--tenant",
                tenant,
                "-o",
                fmt_flag,
            ]
            .into_iter()
            .map(String::from)
            .collect();
            let mut fail_out = FailingWriter::always_fail_write();
            let mut err_buf = Vec::new();
            assert_eq!(
                run_with_io(&inspect_args, &mut fail_out, &mut err_buf),
                MunioExitCode::GeneralError
            );
        }

        for fmt_flag in ["text", "json"] {
            let os_args = vec![
                OsString::from("anchor"),
                OsString::from("verify-log"),
                OsString::from("--anchor-dir"),
                OsString::from(&anchor_str),
                OsString::from("--tenant"),
                OsString::from(tenant),
                OsString::from("--trust-config"),
                OsString::from(&full_suite_str),
                OsString::from("--no-rollback-check"),
                OsString::from("-o"),
                OsString::from(fmt_flag),
            ];
            let mut fail_out = FailingWriter::always_fail_write();
            let mut err_buf = Vec::new();
            assert_eq!(
                run_os_with_verifier(
                    &os_args,
                    Some(&AlwaysAcceptVerifier),
                    &mut fail_out,
                    &mut err_buf
                ),
                MunioExitCode::GeneralError
            );
        }

        // Duplicate single-value flags must fail with UsageError across every subcommand.
        for dup_args in [
            vec!["version", "-o", "text", "--output", "json"],
            vec![
                "anchor",
                "init",
                "--anchor-dir",
                &anchor_str,
                "--anchor-dir",
                &anchor_str,
                "--principal",
                "anchor:a",
            ],
            vec![
                "anchor",
                "init",
                "--anchor-dir",
                &anchor_str,
                "--principal",
                "anchor:a",
                "--principal",
                "anchor:b",
            ],
            vec![
                "anchor",
                "init",
                "--anchor-dir",
                &anchor_str,
                "--principal",
                "anchor:a",
                "-o",
                "text",
                "-o",
                "json",
            ],
            vec![
                "anchor",
                "status",
                "--anchor-dir",
                &anchor_str,
                "--anchor-dir",
                &anchor_str,
            ],
            vec![
                "anchor",
                "status",
                "--anchor-dir",
                &anchor_str,
                "--tenant",
                tenant,
                "--tenant",
                tenant,
            ],
            vec![
                "anchor",
                "status",
                "--anchor-dir",
                &anchor_str,
                "--max-log-bytes",
                "64",
                "--max-log-bytes",
                "128",
            ],
            vec![
                "anchor",
                "status",
                "--anchor-dir",
                &anchor_str,
                "-o",
                "text",
                "--output",
                "json",
            ],
            vec![
                "anchor",
                "inspect-log",
                "--anchor-dir",
                &anchor_str,
                "--anchor-dir",
                &anchor_str,
                "--tenant",
                tenant,
            ],
            vec![
                "anchor",
                "inspect-log",
                "--anchor-dir",
                &anchor_str,
                "--tenant",
                tenant,
                "--tenant",
                tenant,
            ],
            vec![
                "anchor",
                "inspect-log",
                "--anchor-dir",
                &anchor_str,
                "--tenant",
                tenant,
                "--max-log-bytes",
                "64",
                "--max-log-bytes",
                "128",
            ],
            vec![
                "anchor",
                "inspect-log",
                "--anchor-dir",
                &anchor_str,
                "--tenant",
                tenant,
                "-o",
                "text",
                "-o",
                "json",
            ],
            vec![
                "anchor",
                "verify-log",
                "--anchor-dir",
                &anchor_str,
                "--anchor-dir",
                &anchor_str,
                "--tenant",
                tenant,
                "--trust-config",
                &trust_str,
            ],
            vec![
                "anchor",
                "verify-log",
                "--anchor-dir",
                &anchor_str,
                "--tenant",
                tenant,
                "--tenant",
                tenant,
                "--trust-config",
                &trust_str,
            ],
            vec![
                "anchor",
                "verify-log",
                "--anchor-dir",
                &anchor_str,
                "--tenant",
                tenant,
                "--trust-config",
                &trust_str,
                "--trust-config",
                &trust_str,
            ],
            vec![
                "anchor",
                "verify-log",
                "--anchor-dir",
                &anchor_str,
                "--tenant",
                tenant,
                "--trust-config",
                &trust_str,
                "--max-log-bytes",
                "64",
                "--max-log-bytes",
                "128",
            ],
            vec![
                "anchor",
                "verify-log",
                "--anchor-dir",
                &anchor_str,
                "--tenant",
                tenant,
                "--trust-config",
                &trust_str,
                "-o",
                "text",
                "-o",
                "json",
            ],
            vec![
                "anchor",
                "serve",
                "--anchor-dir",
                &anchor_str,
                "--anchor-dir",
                &anchor_str,
            ],
            vec![
                "anchor",
                "serve",
                "--anchor-dir",
                &anchor_str,
                "-o",
                "text",
                "--output",
                "json",
            ],
        ] {
            let (code, _, err_str) = run_cli(&dup_args);
            assert_eq!(
                code,
                MunioExitCode::UsageError,
                "expected UsageError for duplicate flag in {dup_args:?}"
            );
            assert!(
                err_str.contains("duplicate"),
                "expected duplicate flag message in {err_str:?}"
            );
        }

        // Fallible integer conversion enforces MCJ-1 safe integer bounds and honors JSON error mode.
        let mut int_out = Vec::new();
        let mut int_err = Vec::new();
        assert_eq!(
            json_non_negative_int(
                42u64,
                "entries",
                OutputFormat::Text,
                &mut int_out,
                &mut int_err
            ),
            Ok(JsonValue::Int(42))
        );
        assert_eq!(
            json_non_negative_int(
                MCJ1_MAX_SAFE_INT,
                "entries",
                OutputFormat::Json,
                &mut int_out,
                &mut int_err
            ),
            Ok(JsonValue::Int(MCJ1_MAX_SAFE_INT))
        );
        let over_safe = u64::try_from(MCJ1_MAX_SAFE_INT).unwrap_or(0) + 1;
        assert_eq!(
            json_non_negative_int(
                over_safe,
                "entries",
                OutputFormat::Json,
                &mut int_out,
                &mut int_err
            ),
            Err(MunioExitCode::GeneralError)
        );
        let json_int_err = String::from_utf8_lossy(&int_out);
        assert!(json_int_err.contains("\"status\":\"error\""));
        assert!(json_int_err.contains("\"reason\":\"json_encode_error\""));
        assert!(json_int_err.contains("exceeds canonical JSON safe integer range"));
        assert!(int_err.is_empty());

        int_out.clear();
        assert_eq!(
            json_non_negative_int(
                u64::MAX,
                "entries",
                OutputFormat::Text,
                &mut int_out,
                &mut int_err
            ),
            Err(MunioExitCode::GeneralError)
        );
        assert!(
            String::from_utf8_lossy(&int_err).contains("exceeds canonical JSON safe integer range")
        );

        // `emit_json` routes canonical encoding failures through structured JSON error output.
        int_out.clear();
        int_err.clear();
        assert_eq!(
            emit_json(&mut int_out, &mut int_err, &JsonValue::Int(i64::MAX)),
            MunioExitCode::GeneralError
        );
        let encode_err_json = String::from_utf8_lossy(&int_out);
        assert!(encode_err_json.contains("\"status\":\"error\""));
        assert!(encode_err_json.contains("\"reason\":\"json_encode_error\""));
        assert!(int_err.is_empty());

        // BoundAnchorKey rejects each individual empty field independently.
        let valid_trusted = TrustedComponentKey {
            algorithm: String::from("ed25519"),
            key_id: String::from("anchor-k1"),
            public_key: vec![0xab; 32],
        };
        let valid_bound = BoundAnchorKey::from_trusted_key(&valid_trusted)?;
        assert!(valid_bound.validate().is_ok());

        for bad_trusted in [
            TrustedComponentKey {
                algorithm: String::new(),
                ..valid_trusted.clone()
            },
            TrustedComponentKey {
                key_id: String::new(),
                ..valid_trusted.clone()
            },
            TrustedComponentKey {
                public_key: Vec::new(),
                ..valid_trusted
            },
        ] {
            assert!(matches!(
                BoundAnchorKey::from_trusted_key(&bad_trusted),
                Err(ApproverError::CorruptPrincipalBinding(_))
            ));
        }

        for bad_bound in [
            BoundAnchorKey {
                algorithm: String::new(),
                ..valid_bound.clone()
            },
            BoundAnchorKey {
                key_id: String::new(),
                ..valid_bound
            },
        ] {
            assert!(matches!(
                bad_bound.validate(),
                Err(ApproverError::CorruptPrincipalBinding(_))
            ));
        }

        // `parse_key_list` rejects empty algorithm or empty key_id independently.
        let expected_empty_key_err = Err(ApproverError::InvalidTrustConfig(
            "trust config key algorithm and key_id must not be empty",
        ));
        let JsonValue::Array(empty_alg_entries) =
            parse_mcj1(r#"[{"algorithm":"","key_id":"k1","public_key_hex":"aa"}]"#)
                .map_err(|_| ApproverError::InvalidTrustConfig("test json"))?
        else {
            return Err(ApproverError::InvalidTrustConfig("expected array").into());
        };
        assert_eq!(
            parse_key_list(&empty_alg_entries, true),
            expected_empty_key_err
        );
        let JsonValue::Array(empty_kid_entries) =
            parse_mcj1(r#"[{"algorithm":"ed25519","key_id":"","public_key_hex":"aa"}]"#)
                .map_err(|_| ApproverError::InvalidTrustConfig("test json"))?
        else {
            return Err(ApproverError::InvalidTrustConfig("expected array").into());
        };
        assert_eq!(
            parse_key_list(&empty_kid_entries, true),
            expected_empty_key_err
        );

        // `load_trust_config` rejects CRLF (only `\r`) and multi-line LF (only `\n`) independently
        // with the exact single-line diagnostic before JSON parsing.
        let expected_single_line_err = Some(ApproverError::InvalidTrustConfig(
            "trust config must be a single LF-terminated line",
        ));
        let crlf_path = dir.path().join("trust-crlf.json");
        write_restricted_file(&crlf_path, b"{\"a\":1}\r\n")
            .map_err(|err| ApproverError::Io(err.to_string()))?;
        assert_eq!(
            load_trust_config(&crlf_path).err(),
            expected_single_line_err
        );

        let multi_lf_path = dir.path().join("trust-multi-lf.json");
        write_restricted_file(&multi_lf_path, b"{\"a\":1}\n{}\n")
            .map_err(|err| ApproverError::Io(err.to_string()))?;
        assert_eq!(
            load_trust_config(&multi_lf_path).err(),
            expected_single_line_err
        );

        Ok(())
    }

    #[test]
    fn bound_anchor_key_fingerprint_is_domain_tagged_and_length_prefixed() -> TestResult {
        let key_a = TrustedComponentKey {
            algorithm: String::from("ed25519"),
            key_id: String::from("anc-0"),
            public_key: vec![0xaa, 0xbb, 0xcc, 0xdd],
        };
        let bound_a = BoundAnchorKey::from_trusted_key(&key_a)?;
        let expected_digest = try_sha512_parts(&[
            DOMAIN_BOUND_ANCHOR_KEY_SHA512,
            &(key_a.algorithm.len() as u64).to_be_bytes(),
            key_a.algorithm.as_bytes(),
            &(key_a.key_id.len() as u64).to_be_bytes(),
            key_a.key_id.as_bytes(),
            &key_a.public_key,
        ])
        .map_err(|_| ApproverError::CorruptPrincipalBinding("digest"))?;
        assert_eq!(bound_a.public_key_sha512, expected_digest.to_hex());

        // Must differ from untagged raw public-key SHA-512.
        let raw_digest = try_sha512_parts(&[&key_a.public_key])
            .map_err(|_| ApproverError::CorruptPrincipalBinding("digest"))?;
        assert_ne!(bound_a.public_key_sha512, raw_digest.to_hex());

        // Length prefixing prevents algorithm/key_id boundary ambiguity.
        let split_left = BoundAnchorKey::from_trusted_key(&TrustedComponentKey {
            algorithm: String::from("ed25519a"),
            key_id: String::from("bc"),
            public_key: vec![0x01],
        })?;
        let split_right = BoundAnchorKey::from_trusted_key(&TrustedComponentKey {
            algorithm: String::from("ed25519"),
            key_id: String::from("abc"),
            public_key: vec![0x01],
        })?;
        assert_ne!(split_left.public_key_sha512, split_right.public_key_sha512);

        // verify_trusted_keys rejects duplicate (algorithm, key_id) entries in supplied list.
        let cfg = ApproverPrincipalConfig::new(pid("anchor:dup-check")?, [pid("mgmt:01")?])?
            .with_bound_trusted_keys(std::slice::from_ref(&key_a))?;
        assert_eq!(
            cfg.verify_trusted_keys(&[key_a.clone(), key_a]),
            Err(ApproverError::CorruptPrincipalBinding(
                "trusted_keys contains duplicate (algorithm, key_id) entry"
            ))
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn approver_anchor_host_open_enforces_bound_keys_before_touching_disk() -> TestResult {
        let dir = TempDir::new("host-open-bind")?;
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let make_signing_keys = || -> Vec<munio_custody::sign::SigningComponentKey> {
            suite
                .component_algorithms()
                .iter()
                .enumerate()
                .map(|(idx, &alg)| munio_custody::sign::SigningComponentKey {
                    algorithm: String::from(alg),
                    key_id: format!("anc-{idx}"),
                    secret_key: munio_custody::secret::SecretVec::new(vec![0x11u8; 32]),
                })
                .collect()
        };
        let trusted_keys: Vec<TrustedComponentKey> = suite
            .component_algorithms()
            .iter()
            .enumerate()
            .map(|(idx, &alg)| TrustedComponentKey {
                algorithm: String::from(alg),
                key_id: format!("anc-{idx}"),
                public_key: vec![u8::try_from(idx + 1).unwrap_or(1)],
            })
            .collect();

        // 1. Missing tail_authenticator fails closed without creating the anchor directory.
        let no_tail_root = dir.path().join("no-tail");
        let hw_store: std::sync::Arc<dyn munio_trust_anchor::TenantHighWaterStore> =
            std::sync::Arc::new(FileTenantHighWaterStore::create(dir.path().join("hw"))?);
        let excluded_gov = vec![TrustedComponentKey {
            algorithm: String::from("ed25519"),
            key_id: String::from("gov-0"),
            public_key: vec![0x99u8; 32],
        }];
        let bound_cfg = ApproverPrincipalConfig::new(pid("anchor:host-01")?, [pid("mgmt:01")?])?
            .with_bound_trusted_keys(&trusted_keys)?
            .with_bound_crypto_policy(CryptoProfile::HybridDefenseInDepth, suite);
        let cfg_no_tail = AnchorAuthorityConfig::new(suite, make_signing_keys())
            .with_high_water_store(std::sync::Arc::clone(&hw_store))
            .with_excluded_governance_keys(excluded_gov.clone());
        assert!(matches!(
            ApproverAnchorHost::open(
                &no_tail_root,
                bound_cfg.clone(),
                cfg_no_tail,
                AlwaysAcceptSigner
            ),
            Err(ApproverError::TrustAnchor(TrustAnchorError::InvalidInput(
                _
            )))
        ));
        assert!(!no_tail_root.exists());

        // 2. Principal config without bound_anchor_keys fails closed without creating disk state.
        let unbound_root = dir.path().join("unbound");
        let unbound_cfg = ApproverPrincipalConfig::new(pid("anchor:host-01")?, [pid("mgmt:01")?])?;
        let cfg_with_tail = AnchorAuthorityConfig::new(suite, make_signing_keys())
            .with_high_water_store(std::sync::Arc::clone(&hw_store))
            .with_excluded_governance_keys(excluded_gov.clone())
            .with_tail_authenticator(munio_trust_anchor::AnchorTailAuthenticator::hybrid_genesis(
                trusted_keys.clone(),
                std::sync::Arc::new(AlwaysAcceptVerifier),
            ));
        assert!(matches!(
            ApproverAnchorHost::open(
                &unbound_root,
                unbound_cfg,
                cfg_with_tail,
                AlwaysAcceptSigner
            ),
            Err(ApproverError::UnboundAnchorKeys)
        ));
        assert!(!unbound_root.exists());

        // 2b. Principal config with bound keys but without bound crypto policy fails closed
        //     without creating disk state.
        let unbound_policy_root = dir.path().join("unbound-policy");
        let unbound_policy_cfg =
            ApproverPrincipalConfig::new(pid("anchor:host-01")?, [pid("mgmt:01")?])?
                .with_bound_trusted_keys(&trusted_keys)?;
        let cfg_for_unbound_policy = AnchorAuthorityConfig::new(suite, make_signing_keys())
            .with_high_water_store(std::sync::Arc::clone(&hw_store))
            .with_excluded_governance_keys(excluded_gov.clone())
            .with_tail_authenticator(munio_trust_anchor::AnchorTailAuthenticator::hybrid_genesis(
                trusted_keys.clone(),
                std::sync::Arc::new(AlwaysAcceptVerifier),
            ));
        assert_eq!(
            ApproverAnchorHost::open(
                &unbound_policy_root,
                unbound_policy_cfg,
                cfg_for_unbound_policy,
                AlwaysAcceptSigner
            )
            .err(),
            Some(ApproverError::UnboundCryptoPolicy)
        );
        assert!(!unbound_policy_root.exists());

        // 3. Mismatched key_id in tail_authenticator fails closed without creating disk state.
        let bad_id_root = dir.path().join("bad-id");
        let mut wrong_id_keys = trusted_keys.clone();
        wrong_id_keys[0].key_id = String::from("attacker-0");
        let cfg_bad_id = AnchorAuthorityConfig::new(suite, make_signing_keys())
            .with_high_water_store(std::sync::Arc::clone(&hw_store))
            .with_excluded_governance_keys(excluded_gov.clone())
            .with_tail_authenticator(munio_trust_anchor::AnchorTailAuthenticator::hybrid_genesis(
                wrong_id_keys,
                std::sync::Arc::new(AlwaysAcceptVerifier),
            ));
        assert!(matches!(
            ApproverAnchorHost::open(
                &bad_id_root,
                bound_cfg.clone(),
                cfg_bad_id,
                AlwaysAcceptSigner
            ),
            Err(ApproverError::TrustConfigKeyMismatch)
        ));
        assert!(!bad_id_root.exists());

        // 4. Same key_id with different public-key bytes fails closed without creating disk state.
        let bad_pk_root = dir.path().join("bad-pk");
        let mut wrong_pk_keys = trusted_keys.clone();
        wrong_pk_keys[0].public_key = vec![0xfe, 0xed];
        let cfg_bad_pk = AnchorAuthorityConfig::new(suite, make_signing_keys())
            .with_high_water_store(std::sync::Arc::clone(&hw_store))
            .with_excluded_governance_keys(excluded_gov.clone())
            .with_tail_authenticator(munio_trust_anchor::AnchorTailAuthenticator::hybrid_genesis(
                wrong_pk_keys,
                std::sync::Arc::new(AlwaysAcceptVerifier),
            ));
        assert!(matches!(
            ApproverAnchorHost::open(&bad_pk_root, bound_cfg, cfg_bad_pk, AlwaysAcceptSigner),
            Err(ApproverError::TrustConfigKeyMismatch)
        ));
        assert!(!bad_pk_root.exists());

        // 5. Mismatched bound profile/suite against authority tail policy fails closed without
        //    creating disk state.
        let bad_policy_root = dir.path().join("bad-policy");
        let wrong_policy_cfg =
            ApproverPrincipalConfig::new(pid("anchor:host-01")?, [pid("mgmt:01")?])?
                .with_bound_trusted_keys(&trusted_keys)?
                .with_bound_crypto_policy(
                    CryptoProfile::HybridDefenseInDepth,
                    SignatureSuite::Mns2Ed25519MlDsa65,
                );
        let cfg_for_bad_policy = AnchorAuthorityConfig::new(suite, make_signing_keys())
            .with_high_water_store(hw_store)
            .with_excluded_governance_keys(excluded_gov)
            .with_tail_authenticator(munio_trust_anchor::AnchorTailAuthenticator::hybrid_genesis(
                trusted_keys,
                std::sync::Arc::new(AlwaysAcceptVerifier),
            ));
        assert_eq!(
            ApproverAnchorHost::open(
                &bad_policy_root,
                wrong_policy_cfg,
                cfg_for_bad_policy,
                AlwaysAcceptSigner
            )
            .err(),
            Some(ApproverError::TrustConfigPolicyMismatch {
                bound_profile: CryptoProfile::HybridDefenseInDepth,
                bound_suite: SignatureSuite::Mns2Ed25519MlDsa65,
                supplied_profile: CryptoProfile::HybridDefenseInDepth,
                supplied_suite: suite,
            })
        );
        assert!(!bad_policy_root.exists());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn cli_verify_log_high_water_flags_and_durable_rollback_detection() -> TestResult {
        let dir = TempDir::new("verify-log-hwm")?;
        let anchor_dir = dir.path().join("anchor");
        let anchor_str = anchor_dir.to_string_lossy().into_owned();
        let hw_dir = dir.path().join("highwater");
        let hw_str = hw_dir.to_string_lossy().into_owned();
        let trust_cfg_path = dir.path().join("trust.json");
        let hwm_trust_json = format!(
            "{{\"governance_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"gov-0\",\"public_key_hex\":\"{}\"}}],\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\",\"trusted_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"anc-0\",\"public_key_hex\":\"{}\"}},{{\"algorithm\":\"ml-dsa-65\",\"key_id\":\"anc-1\",\"public_key_hex\":\"{}\"}},{{\"algorithm\":\"slh-dsa-sha2-192s\",\"key_id\":\"anc-2\",\"public_key_hex\":\"{}\"}}]}}\n",
            test_pk_hex("ed25519", 0x00),
            test_pk_hex("ed25519", 0x01),
            test_pk_hex("ml-dsa-65", 0x02),
            test_pk_hex("slh-dsa-sha2-192s", 0x03),
        );
        write_restricted_file(&trust_cfg_path, hwm_trust_json.as_bytes())?;
        let trust_str = trust_cfg_path.to_string_lossy().into_owned();
        let tenant = "0193a8b2-7c4d-7e01-8a9b-0123456789cd";

        // Usage errors for missing/duplicate --high-water.
        assert_eq!(
            run_cli(&["anchor", "verify-log", "--high-water"]).0,
            MunioExitCode::UsageError
        );
        assert_eq!(
            run_cli(&[
                "anchor",
                "verify-log",
                "--anchor-dir",
                &anchor_str,
                "--tenant",
                tenant,
                "--trust-config",
                &trust_str,
                "--high-water",
                &hw_str,
                "--high-water",
                &hw_str,
            ])
            .0,
            MunioExitCode::UsageError
        );

        let (code, _, _) = run_cli(&[
            "anchor",
            "init",
            "--anchor-dir",
            &anchor_str,
            "--principal",
            "anchor:hwm-cli",
            "--exclude-principal",
            "mgmt:01",
            "--trust-config",
            &trust_str,
        ]);
        assert_eq!(code, MunioExitCode::Ok);

        // When verifier is unavailable, --high-water MUST NOT create the high-water directory.
        let (code, _, _) = run_cli(&[
            "anchor",
            "verify-log",
            "--anchor-dir",
            &anchor_str,
            "--tenant",
            tenant,
            "--trust-config",
            &trust_str,
            "--high-water",
            &hw_str,
        ]);
        assert_eq!(code, MunioExitCode::CryptoProfileUnavailable);
        assert!(!hw_dir.exists());

        // Append two checkpoints via FileAnchorAuthority.
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let signing_keys: Vec<munio_custody::sign::SigningComponentKey> = suite
            .component_algorithms()
            .iter()
            .enumerate()
            .map(|(idx, &alg)| munio_custody::sign::SigningComponentKey {
                algorithm: String::from(alg),
                key_id: format!("anc-{idx}"),
                secret_key: munio_custody::secret::SecretVec::new(vec![0x11u8; 32]),
            })
            .collect();
        let trusted_keys: Vec<TrustedComponentKey> = suite
            .component_algorithms()
            .iter()
            .enumerate()
            .map(|(idx, &alg)| TrustedComponentKey {
                algorithm: String::from(alg),
                key_id: format!("anc-{idx}"),
                public_key: test_pk_bytes(alg, u8::try_from(idx + 1).unwrap_or(1)),
            })
            .collect();
        let hw_store = std::sync::Arc::new(FileTenantHighWaterStore::create(&hw_dir)?);
        let authority_cfg = AnchorAuthorityConfig::new(suite, signing_keys)
            .with_high_water_store(hw_store)
            .with_excluded_governance_keys(vec![TrustedComponentKey {
                algorithm: String::from("ed25519"),
                key_id: String::from("gov-0"),
                public_key: test_pk_bytes("ed25519", 0x00),
            }])
            .with_tail_authenticator(munio_trust_anchor::AnchorTailAuthenticator::hybrid_genesis(
                trusted_keys,
                std::sync::Arc::new(AlwaysAcceptVerifier),
            ));
        let mut authority =
            FileAnchorAuthority::open(&anchor_dir, authority_cfg, AlwaysAcceptSigner)?;
        let tenant_id = TenantId::parse(tenant)?;
        let ack1 = authority.append_checkpoint(munio_trust_anchor::AnchoredFloorRecord {
            tenant_id: tenant_id.clone(),
            trust_root_id: 1,
            role_id: 1,
            sequence: 1,
            floors: munio_kernel::trust::FloorVector {
                trust_floor: 1,
                revocation_epoch: 1,
                profile_epoch: 1,
                recovery_generation: 0,
            },
            key_set_epoch: 1,
            state_digest: Sha512Digest::from_bytes([0x21; 64]),
            prev_checkpoint_digest: munio_trust_anchor::GENESIS_PREV_DIGEST,
        })?;
        let log_path = anchor_dir
            .join("tenants")
            .join(format!("{tenant}.anchor.log"));
        let snapshot_seq1 = fs::read(&log_path)?;
        let _ack2 = authority.append_checkpoint(munio_trust_anchor::AnchoredFloorRecord {
            tenant_id,
            trust_root_id: 1,
            role_id: 1,
            sequence: 2,
            floors: munio_kernel::trust::FloorVector {
                trust_floor: 2,
                revocation_epoch: 1,
                profile_epoch: 1,
                recovery_generation: 0,
            },
            key_set_epoch: 1,
            state_digest: Sha512Digest::from_bytes([0x22; 64]),
            prev_checkpoint_digest: ack1.checkpoint_digest,
        })?;

        // Regression: missing --high-water directory MUST fail closed without creating the
        // directory on disk, even when a cryptographic verifier is active.
        let missing_hw_dir = dir.path().join("missing-highwater");
        let missing_hw_str = missing_hw_dir.to_string_lossy().into_owned();
        let missing_hw_args = vec![
            OsString::from("anchor"),
            OsString::from("verify-log"),
            OsString::from("--anchor-dir"),
            OsString::from(&anchor_str),
            OsString::from("--tenant"),
            OsString::from(tenant),
            OsString::from("--trust-config"),
            OsString::from(&trust_str),
            OsString::from("--high-water"),
            OsString::from(&missing_hw_str),
            OsString::from("-o"),
            OsString::from("json"),
        ];
        let mut out = Vec::new();
        let mut err = Vec::new();
        let missing_code = run_os_with_verifier(
            &missing_hw_args,
            Some(&AlwaysAcceptVerifier),
            &mut out,
            &mut err,
        );
        assert_ne!(missing_code, MunioExitCode::Ok);
        assert!(
            !missing_hw_dir.exists(),
            "verify-log --high-water must never create a missing high-water directory"
        );
        assert!(!String::from_utf8_lossy(&out).contains("\"rollback_checked\":true"));

        // Regression: an unpaired foreign high-water store MUST fail closed on store-ID pairing
        // mismatch before consulting any rollback coordinates.
        let empty_hw_dir = dir.path().join("empty-highwater");
        let empty_store = FileTenantHighWaterStore::create(&empty_hw_dir)?;
        let empty_hw_str = empty_hw_dir.to_string_lossy().into_owned();
        let empty_hw_args = vec![
            OsString::from("anchor"),
            OsString::from("verify-log"),
            OsString::from("--anchor-dir"),
            OsString::from(&anchor_str),
            OsString::from("--tenant"),
            OsString::from(tenant),
            OsString::from("--trust-config"),
            OsString::from(&trust_str),
            OsString::from("--high-water"),
            OsString::from(&empty_hw_str),
            OsString::from("-o"),
            OsString::from("json"),
        ];
        out.clear();
        err.clear();
        assert_eq!(
            run_os_with_verifier(
                &empty_hw_args,
                Some(&AlwaysAcceptVerifier),
                &mut out,
                &mut err
            ),
            MunioExitCode::ValidationError
        );
        assert!(
            String::from_utf8_lossy(&out)
                .contains("anchor directory is paired with a different high-water store")
        );
        assert!(!String::from_utf8_lossy(&out).contains("\"rollback_checked\":true"));

        // Regression: a PAIRED but empty high-water store MUST fail closed with
        // `missing_high_water_evidence` rather than reporting `rollback_checked=true`.
        let paired_empty_anchor = dir.path().join("anchor-paired-empty");
        let paired_empty_anchor_str = paired_empty_anchor.to_string_lossy().into_owned();
        let (code, _, _) = run_cli(&[
            "anchor",
            "init",
            "--anchor-dir",
            &paired_empty_anchor_str,
            "--principal",
            "anchor:hw-01",
            "--exclude-principal",
            "mgmt:01",
            "--trust-config",
            &trust_str,
        ]);
        assert_eq!(code, MunioExitCode::Ok);
        {
            let lock = munio_trust_anchor::initialize_anchor_dir_locked(&paired_empty_anchor)?;
            munio_trust_anchor::pin_anchor_high_water_store_id(&lock, empty_store.store_id())?;
        }
        write_restricted_file(
            &paired_empty_anchor
                .join("tenants")
                .join(format!("{tenant}.anchor.log")),
            &snapshot_seq1,
        )?;
        let paired_empty_hw_args = vec![
            OsString::from("anchor"),
            OsString::from("verify-log"),
            OsString::from("--anchor-dir"),
            OsString::from(&paired_empty_anchor_str),
            OsString::from("--tenant"),
            OsString::from(tenant),
            OsString::from("--trust-config"),
            OsString::from(&trust_str),
            OsString::from("--high-water"),
            OsString::from(&empty_hw_str),
            OsString::from("-o"),
            OsString::from("json"),
        ];
        out.clear();
        err.clear();
        assert_eq!(
            run_os_with_verifier(
                &paired_empty_hw_args,
                Some(&AlwaysAcceptVerifier),
                &mut out,
                &mut err
            ),
            MunioExitCode::ValidationError
        );
        assert!(
            String::from_utf8_lossy(&out).contains("\"reason\":\"missing_high_water_evidence\"")
        );
        assert!(!String::from_utf8_lossy(&out).contains("\"rollback_checked\":true"));

        // Regression: a PAIRED high-water store that holds only another tenant MUST ALSO fail
        // closed with `missing_high_water_evidence`.
        let other_hw_dir = dir.path().join("other-tenant-highwater");
        let other_hw_store = FileTenantHighWaterStore::create(&other_hw_dir)?;
        let other_tenant = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ee")?;
        munio_trust_anchor::TenantHighWaterStore::record(
            &other_hw_store,
            &other_tenant,
            munio_trust_anchor::TenantHighWater {
                sequence: 9,
                checkpoint_digest: Sha512Digest::from_bytes([0x99; 64]),
            },
        )?;
        let paired_other_anchor = dir.path().join("anchor-paired-other");
        let paired_other_anchor_str = paired_other_anchor.to_string_lossy().into_owned();
        let (code, _, _) = run_cli(&[
            "anchor",
            "init",
            "--anchor-dir",
            &paired_other_anchor_str,
            "--principal",
            "anchor:hw-01",
            "--exclude-principal",
            "mgmt:01",
            "--trust-config",
            &trust_str,
        ]);
        assert_eq!(code, MunioExitCode::Ok);
        {
            let lock = munio_trust_anchor::initialize_anchor_dir_locked(&paired_other_anchor)?;
            munio_trust_anchor::pin_anchor_high_water_store_id(&lock, other_hw_store.store_id())?;
        }
        write_restricted_file(
            &paired_other_anchor
                .join("tenants")
                .join(format!("{tenant}.anchor.log")),
            &snapshot_seq1,
        )?;
        let other_hw_str = other_hw_dir.to_string_lossy().into_owned();
        let other_hw_args = vec![
            OsString::from("anchor"),
            OsString::from("verify-log"),
            OsString::from("--anchor-dir"),
            OsString::from(&paired_other_anchor_str),
            OsString::from("--tenant"),
            OsString::from(tenant),
            OsString::from("--trust-config"),
            OsString::from(&trust_str),
            OsString::from("--high-water"),
            OsString::from(&other_hw_str),
        ];
        out.clear();
        err.clear();
        assert_eq!(
            run_os_with_verifier(
                &other_hw_args,
                Some(&AlwaysAcceptVerifier),
                &mut out,
                &mut err
            ),
            MunioExitCode::ValidationError
        );
        assert!(String::from_utf8_lossy(&err).contains("no persisted rollback coordinate"));

        // Pointing --high-water at the anchor directory itself fails closed (marker separation).
        let overlap_args = vec![
            OsString::from("anchor"),
            OsString::from("verify-log"),
            OsString::from("--anchor-dir"),
            OsString::from(&anchor_str),
            OsString::from("--tenant"),
            OsString::from(tenant),
            OsString::from("--trust-config"),
            OsString::from(&trust_str),
            OsString::from("--high-water"),
            OsString::from(&anchor_str),
        ];
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run_os_with_verifier(
                &overlap_args,
                Some(&AlwaysAcceptVerifier),
                &mut out,
                &mut err
            ),
            MunioExitCode::ValidationError
        );

        // Omitting both --high-water and --no-rollback-check fails closed with UsageError,
        // and combining both flags also fails closed with UsageError.
        let missing_mode_args = vec![
            OsString::from("anchor"),
            OsString::from("verify-log"),
            OsString::from("--anchor-dir"),
            OsString::from(&anchor_str),
            OsString::from("--tenant"),
            OsString::from(tenant),
            OsString::from("--trust-config"),
            OsString::from(&trust_str),
        ];
        out.clear();
        err.clear();
        assert_eq!(
            run_os_with_verifier(
                &missing_mode_args,
                Some(&AlwaysAcceptVerifier),
                &mut out,
                &mut err
            ),
            MunioExitCode::UsageError
        );
        let both_mode_args = vec![
            OsString::from("anchor"),
            OsString::from("verify-log"),
            OsString::from("--anchor-dir"),
            OsString::from(&anchor_str),
            OsString::from("--tenant"),
            OsString::from(tenant),
            OsString::from("--trust-config"),
            OsString::from(&trust_str),
            OsString::from("--high-water"),
            OsString::from(&hw_str),
            OsString::from("--no-rollback-check"),
        ];
        out.clear();
        err.clear();
        assert_eq!(
            run_os_with_verifier(
                &both_mode_args,
                Some(&AlwaysAcceptVerifier),
                &mut out,
                &mut err
            ),
            MunioExitCode::UsageError
        );

        // With explicit --no-rollback-check: reports explicit no-rollback-check notice in text and JSON.
        let no_hw_text = vec![
            OsString::from("anchor"),
            OsString::from("verify-log"),
            OsString::from("--anchor-dir"),
            OsString::from(&anchor_str),
            OsString::from("--tenant"),
            OsString::from(tenant),
            OsString::from("--trust-config"),
            OsString::from(&trust_str),
            OsString::from("--no-rollback-check"),
        ];
        out.clear();
        err.clear();
        assert_eq!(
            run_os_with_verifier(&no_hw_text, Some(&AlwaysAcceptVerifier), &mut out, &mut err),
            MunioExitCode::Ok
        );
        assert!(String::from_utf8_lossy(&out).contains("verified (no rollback check) principal="));

        let no_hw_json = [
            no_hw_text,
            vec![OsString::from("-o"), OsString::from("json")],
        ]
        .concat();
        out.clear();
        err.clear();
        assert_eq!(
            run_os_with_verifier(&no_hw_json, Some(&AlwaysAcceptVerifier), &mut out, &mut err),
            MunioExitCode::Ok
        );
        assert!(String::from_utf8_lossy(&out).contains("\"rollback_checked\":false"));

        // With --high-water: compares read-only against authority's persisted seq=2 high-water mark
        // and reports rollback_checked=true.
        let hw_text = vec![
            OsString::from("anchor"),
            OsString::from("verify-log"),
            OsString::from("--anchor-dir"),
            OsString::from(&anchor_str),
            OsString::from("--tenant"),
            OsString::from(tenant),
            OsString::from("--trust-config"),
            OsString::from(&trust_str),
            OsString::from("--high-water"),
            OsString::from(&hw_str),
        ];
        out.clear();
        err.clear();
        assert_eq!(
            run_os_with_verifier(&hw_text, Some(&AlwaysAcceptVerifier), &mut out, &mut err),
            MunioExitCode::Ok
        );
        let text_out = String::from_utf8_lossy(&out);
        assert!(text_out.contains("verified principal="));
        assert!(!text_out.contains("no rollback check"));

        let hw_json = [
            hw_text.clone(),
            vec![OsString::from("-o"), OsString::from("json")],
        ]
        .concat();
        out.clear();
        err.clear();
        assert_eq!(
            run_os_with_verifier(&hw_json, Some(&AlwaysAcceptVerifier), &mut out, &mut err),
            MunioExitCode::Ok
        );
        assert!(String::from_utf8_lossy(&out).contains("\"rollback_checked\":true"));

        // Whole-file snapshot rollback to seq=1 MUST fail closed under --high-water.
        write_restricted_file(&log_path, &snapshot_seq1)?;
        out.clear();
        err.clear();
        assert_eq!(
            run_os_with_verifier(&hw_text, Some(&AlwaysAcceptVerifier), &mut out, &mut err),
            MunioExitCode::ValidationError
        );
        assert!(
            String::from_utf8_lossy(&err)
                .contains("trust-anchor sequence regression: candidate 1 behind current 2")
        );

        // Deleting the tenant log completely MUST ALSO fail closed under --high-water.
        fs::remove_file(&log_path)?;
        out.clear();
        err.clear();
        assert_eq!(
            run_os_with_verifier(&hw_text, Some(&AlwaysAcceptVerifier), &mut out, &mut err),
            MunioExitCode::ValidationError
        );
        assert!(
            String::from_utf8_lossy(&err)
                .contains("trust-anchor sequence regression: candidate 0 behind current 2")
        );
        Ok(())
    }

    #[test]
    fn principal_temp_filename_grammar_is_strict() {
        assert!(is_approver_principal_temp_filename(
            ".approver-principal-tmp-1234-0"
        ));
        assert!(is_approver_principal_temp_filename(
            ".approver-principal-tmp-99-42"
        ));
        for bad in [
            "",
            ".approver-principal-tmp-",
            ".approver-principal-tmp-1234",
            ".approver-principal-tmp-1234-",
            ".approver-principal-tmp--1",
            ".approver-principal-tmp-1234-1-extra",
            ".approver-principal-tmp-abc-1",
            ".approver-principal-tmp-1234-xyz",
            ".anchor-tmp-1234-0",
            "unrelated-alias",
        ] {
            assert!(
                !is_approver_principal_temp_filename(bad),
                "expected invalid staging filename: {bad:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn interrupted_principal_staging_recovers_while_unrelated_hard_links_fail_closed()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::MetadataExt as _;

        let dir = TempDir::new("munio-approver-staging-recovery")?;
        let anchor_dir = dir.path().join("anchor");
        let cfg = ApproverPrincipalConfig::new(pid("anchor:recover")?, [pid("mgmt:recover")?])?
            .with_bound_trusted_keys(&[sample_single_bound_key()])?
            .with_bound_crypto_policy(
                CryptoProfile::HybridDefenseInDepth,
                SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            );

        // 0. Guard drop resets fault injection if unconsumed, and staging stat predicate enforces
        //    every ownership/mode/type clause independently.
        {
            let _unused = principal_fault_injection::fail_next_unlink();
        }
        assert!(!principal_fault_injection::take_fail_next_unlink());
        let valid_stat = ChildStat {
            dev: 1,
            ino: 42,
            mode: 0o600,
            uid: 1000,
            nlink: 1,
            size: 16,
            mtime_sec: 0,
            mtime_nsec: 0,
            ctime_sec: 0,
            ctime_nsec: 0,
            is_file: true,
            is_dir: false,
            is_symlink: false,
        };
        assert!(is_valid_owned_principal_staging_stat(&valid_stat, 1000));
        assert!(!is_valid_owned_principal_staging_stat(
            &ChildStat {
                is_file: false,
                ..valid_stat
            },
            1000
        ));
        assert!(!is_valid_owned_principal_staging_stat(
            &ChildStat {
                is_symlink: true,
                ..valid_stat
            },
            1000
        ));
        assert!(!is_valid_owned_principal_staging_stat(
            &ChildStat {
                uid: 1001,
                ..valid_stat
            },
            1000
        ));
        assert!(!is_valid_owned_principal_staging_stat(
            &ChildStat {
                mode: 0o640,
                ..valid_stat
            },
            1000
        ));
        assert!(!is_valid_owned_principal_staging_stat(
            &ChildStat {
                mode: 0o604,
                ..valid_stat
            },
            1000
        ));

        // 1. Inject post-link unlink failure: install MUST propagate Io error instead of
        //    silently succeeding with nlink == 2.
        {
            let _fault = principal_fault_injection::fail_next_unlink();
            let err = bind_anchor_principal(&anchor_dir, &cfg);
            assert!(
                matches!(err, Err(ApproverError::Io(_))),
                "expected Io error when post-link staging unlink fails, got {err:?}"
            );
        }
        let principal_path = anchor_dir.join(APPROVER_PRINCIPAL_FILE);
        assert_eq!(fs::symlink_metadata(&principal_path)?.nlink(), 2);

        // Read-only readers still fail closed on nlink > 1 until exclusive recovery runs,
        // surfacing a dedicated remediation message for interrupted staging aliases.
        assert_eq!(
            read_bound_principal(&anchor_dir),
            Err(ApproverError::CorruptPrincipalBinding(
                "interrupted approver principal installation left a temporary .approver-principal-tmp-* hard-link alias; re-run `munio-approve anchor init` with the original binding arguments to recover"
            ))
        );

        // 2. Subsequent bind_anchor_principal recovers the interrupted staging alias under
        //    exclusive lock, restores nlink == 1, and succeeds idempotently.
        assert_eq!(
            bind_anchor_principal(&anchor_dir, &cfg)?.as_str(),
            "anchor:recover"
        );
        assert_eq!(fs::symlink_metadata(&principal_path)?.nlink(), 1);
        assert_eq!(
            read_bound_principal(&anchor_dir)?.as_str(),
            "anchor:recover"
        );

        // Also sweep an abandoned nlink == 1 staging file during subsequent exclusive bind.
        let orphan_tmp = anchor_dir.join(".approver-principal-tmp-99999-7");
        write_restricted_file(&orphan_tmp, b"abandoned")?;
        assert!(orphan_tmp.exists());
        assert_eq!(
            bind_anchor_principal(&anchor_dir, &cfg)?.as_str(),
            "anchor:recover"
        );
        assert!(!orphan_tmp.exists());

        // Also verify an unrelated hard-linked staging file (nlink == 2, different inode from
        // principal) is NOT unlinked by recovery.
        let linked_tmp = anchor_dir.join(".approver-principal-tmp-77777-2");
        let linked_tmp_peer = anchor_dir.join("external-peer");
        write_restricted_file(&linked_tmp, b"not-an-orphan")?;
        fs::hard_link(&linked_tmp, &linked_tmp_peer)?;
        assert_eq!(
            bind_anchor_principal(&anchor_dir, &cfg)?.as_str(),
            "anchor:recover"
        );
        assert!(linked_tmp.exists());
        assert!(linked_tmp_peer.exists());
        fs::remove_file(&linked_tmp)?;
        fs::remove_file(&linked_tmp_peer)?;

        // 3. Simulated crash leaving a valid staging hard-link alias recovers cleanly.
        let staging_alias = anchor_dir.join(".approver-principal-tmp-4242-9");
        fs::hard_link(&principal_path, &staging_alias)?;
        assert_eq!(fs::symlink_metadata(&principal_path)?.nlink(), 2);
        assert_eq!(
            bind_anchor_principal(&anchor_dir, &cfg)?.as_str(),
            "anchor:recover"
        );
        assert!(!staging_alias.exists());
        assert_eq!(fs::symlink_metadata(&principal_path)?.nlink(), 1);

        // 4. Unrelated hard link MUST fail closed and NEVER be unlinked, even when a separate
        //    non-aliasing staging file exists in the same directory.
        let unrelated_alias = anchor_dir.join("attacker-alias");
        let non_aliasing_tmp = anchor_dir.join(".approver-principal-tmp-88888-1");
        write_restricted_file(&non_aliasing_tmp, b"separate-inode")?;
        fs::hard_link(&principal_path, &unrelated_alias)?;
        assert_eq!(
            bind_anchor_principal(&anchor_dir, &cfg),
            Err(ApproverError::CorruptPrincipalBinding(
                "hard-linked file refused inside anchor directory"
            ))
        );
        assert!(unrelated_alias.exists());
        assert!(non_aliasing_tmp.exists());
        fs::remove_file(&non_aliasing_tmp)?;

        // 5. Mixed hard links (1 valid staging alias + 1 unrelated alias -> nlink == 3) MUST fail
        //    closed pre-lock without touching either link.
        let mixed_staging = anchor_dir.join(".approver-principal-tmp-5555-3");
        fs::hard_link(&principal_path, &mixed_staging)?;
        assert_eq!(fs::symlink_metadata(&principal_path)?.nlink(), 3);
        assert_eq!(
            bind_anchor_principal(&anchor_dir, &cfg),
            Err(ApproverError::CorruptPrincipalBinding(
                "hard-linked file refused inside anchor directory"
            ))
        );
        assert!(unrelated_alias.exists());
        assert!(mixed_staging.exists());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn verify_log_supports_extended_trust_config_and_context_policy_inputs()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new("munio-approver-extended-policy")?;
        let anchor_dir = dir.path().join("anchor");
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let anchor_keys: Vec<TrustedComponentKey> = suite
            .component_algorithms()
            .iter()
            .enumerate()
            .map(|(idx, &alg)| TrustedComponentKey {
                algorithm: String::from(alg),
                key_id: format!("anc-ext-{idx}"),
                public_key: test_pk_bytes(alg, u8::try_from(idx + 1).unwrap_or(1)),
            })
            .collect();
        let signing_keys: Vec<munio_custody::sign::SigningComponentKey> = suite
            .component_algorithms()
            .iter()
            .enumerate()
            .map(|(idx, &alg)| munio_custody::sign::SigningComponentKey {
                algorithm: String::from(alg),
                key_id: format!("anc-ext-{idx}"),
                secret_key: munio_custody::secret::SecretVec::new(vec![0x11u8; 32]),
            })
            .collect();
        let gov_keys = vec![
            TrustedComponentKey {
                algorithm: String::from("ed25519"),
                key_id: String::from("gov-root-ed"),
                public_key: test_pk_bytes("ed25519", 0x91),
            },
            TrustedComponentKey {
                algorithm: String::from("ml-dsa-65"),
                key_id: String::from("gov-root-mldsa"),
                public_key: test_pk_bytes("ml-dsa-65", 0x92),
            },
            TrustedComponentKey {
                algorithm: String::from("slh-dsa-sha2-192s"),
                key_id: String::from("gov-root-slh"),
                public_key: test_pk_bytes("slh-dsa-sha2-192s", 0x93),
            },
        ];
        let alt_gov_keys = vec![
            TrustedComponentKey {
                algorithm: String::from("ed25519"),
                key_id: String::from("gov-alt-ed"),
                public_key: test_pk_bytes("ed25519", 0xa1),
            },
            TrustedComponentKey {
                algorithm: String::from("ml-dsa-65"),
                key_id: String::from("gov-alt-mldsa"),
                public_key: test_pk_bytes("ml-dsa-65", 0xa2),
            },
            TrustedComponentKey {
                algorithm: String::from("slh-dsa-sha2-192s"),
                key_id: String::from("gov-alt-slh"),
                public_key: test_pk_bytes("slh-dsa-sha2-192s", 0xa3),
            },
        ];
        let reg_primary =
            GovernanceTrustRootRegister::from_configured_entries(vec![GovernanceTrustRootEntry {
                root_epoch: 1,
                governance_suite: suite,
                trusted_keys: gov_keys.clone(),
            }])?;
        let reg_alt =
            GovernanceTrustRootRegister::from_configured_entries(vec![GovernanceTrustRootEntry {
                root_epoch: 2,
                governance_suite: suite,
                trusted_keys: alt_gov_keys,
            }])?;
        let primary_binding = reg_primary.active_root().binding();
        let alt_binding = reg_alt.active_root().binding();

        let hw_store: std::sync::Arc<dyn munio_trust_anchor::TenantHighWaterStore> =
            std::sync::Arc::new(FileTenantHighWaterStore::create(dir.path().join("hw"))?);
        let pcfg = ApproverPrincipalConfig::new(pid("anchor:ext-pol")?, [pid("mgmt:ext-pol")?])?
            .with_bound_trusted_keys(&anchor_keys)?
            .with_bound_crypto_policy(CryptoProfile::HybridDefenseInDepth, suite);
        let mut host = ApproverAnchorHost::open(
            &anchor_dir,
            pcfg,
            AnchorAuthorityConfig::new(suite, signing_keys)
                .with_high_water_store(hw_store)
                .with_excluded_governance_keys(gov_keys.clone())
                .with_tail_authenticator(
                    munio_trust_anchor::AnchorTailAuthenticator::hybrid_genesis(
                        anchor_keys.clone(),
                        std::sync::Arc::new(AlwaysAcceptVerifier),
                    ),
                ),
            AlwaysAcceptSigner,
        )?;
        let tenant = "11111111-1111-4111-8111-111111111111";
        let _ =
            host.authority_mut()
                .append_checkpoint(munio_trust_anchor::AnchoredFloorRecord {
                    tenant_id: TenantId::parse(tenant)?,
                    trust_root_id: 1,
                    role_id: 1,
                    sequence: 1,
                    floors: munio_kernel::trust::FloorVector {
                        trust_floor: 1,
                        revocation_epoch: 1,
                        profile_epoch: 0,
                        recovery_generation: 0,
                    },
                    key_set_epoch: 1,
                    state_digest: Sha512Digest::from_bytes([0x41; 64]),
                    prev_checkpoint_digest: munio_trust_anchor::GENESIS_PREV_DIGEST,
                })?;
        drop(host);

        let keys_to_json = |keys: &[TrustedComponentKey]| -> JsonValue {
            JsonValue::Array(
                keys.iter()
                    .map(|k| {
                        let mut m = BTreeMap::new();
                        m.insert(
                            String::from("algorithm"),
                            JsonValue::String(k.algorithm.clone()),
                        );
                        m.insert(String::from("key_id"), JsonValue::String(k.key_id.clone()));
                        let hex: String = k.public_key.iter().map(|b| format!("{b:02x}")).collect();
                        m.insert(String::from("public_key_hex"), JsonValue::String(hex));
                        JsonValue::Object(m)
                    })
                    .collect(),
            )
        };
        let build_tc = |profile: &str,
                        suite_str: &str,
                        profile_epoch: Option<i64>,
                        label: Option<&str>,
                        include_root: bool,
                        root_keys: &[TrustedComponentKey]|
         -> Result<String, Box<dyn std::error::Error>> {
            let mut m = BTreeMap::new();
            m.insert(String::from("governance_keys"), keys_to_json(&gov_keys));
            if include_root {
                let mut r = BTreeMap::new();
                r.insert(
                    String::from("governance_suite"),
                    JsonValue::String(String::from(suite.as_str())),
                );
                r.insert(String::from("root_epoch"), JsonValue::Int(1));
                r.insert(String::from("trusted_keys"), keys_to_json(root_keys));
                m.insert(String::from("governance_trust_root"), JsonValue::Object(r));
            }
            if let Some(lbl) = label {
                m.insert(
                    String::from("observed_assurance_label"),
                    JsonValue::String(String::from(lbl)),
                );
            }
            m.insert(
                String::from("profile"),
                JsonValue::String(String::from(profile)),
            );
            if let Some(ep) = profile_epoch {
                m.insert(String::from("profile_epoch"), JsonValue::Int(ep));
            }
            m.insert(
                String::from("suite"),
                JsonValue::String(String::from(suite_str)),
            );
            m.insert(String::from("trusted_keys"), keys_to_json(&anchor_keys));
            let mut s = JsonValue::Object(m).to_canonical_string()?;
            s.push('\n');
            Ok(s)
        };

        let tc_path = dir.path().join("tc.json");
        let anchor_str = anchor_dir.to_string_lossy().into_owned();
        let tc_str = tc_path.to_string_lossy().into_owned();
        let verify_args = vec![
            OsString::from("anchor"),
            OsString::from("verify-log"),
            OsString::from("--anchor-dir"),
            OsString::from(&anchor_str),
            OsString::from("--tenant"),
            OsString::from(tenant),
            OsString::from("--trust-config"),
            OsString::from(&tc_str),
            OsString::from("--no-rollback-check"),
        ];

        // 1. Valid genesis config with matching observed_assurance_label + governance_trust_root
        //    and matching verification context succeeds.
        write_restricted_file(
            &tc_path,
            build_tc(
                "hybrid-defense-in-depth",
                suite.as_str(),
                Some(0),
                Some("full-diversity"),
                true,
                &gov_keys,
            )?
            .as_bytes(),
        )?;
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run_os_with_context(
                &verify_args,
                Some(
                    AnchorVerificationContext::new(&AlwaysAcceptVerifier)
                        .with_expected_trust_root(&primary_binding)
                ),
                &mut out,
                &mut err,
            ),
            MunioExitCode::Ok
        );

        // 2. Disagreeing governance_trust_root between trust-config and context fails closed.
        out.clear();
        err.clear();
        assert_eq!(
            run_os_with_context(
                &verify_args,
                Some(
                    AnchorVerificationContext::new(&AlwaysAcceptVerifier)
                        .with_expected_trust_root(&alt_binding)
                ),
                &mut out,
                &mut err,
            ),
            MunioExitCode::ValidationError
        );
        assert!(
            String::from_utf8_lossy(&err)
                .contains("trust config governance_trust_root disagrees with verification context")
        );

        // 3. Mismatched observed_assurance_label fails closed through AnchorCryptoPolicy.
        write_restricted_file(
            &tc_path,
            build_tc(
                "hybrid-defense-in-depth",
                suite.as_str(),
                Some(0),
                Some("reduced-diversity"),
                false,
                &gov_keys,
            )?
            .as_bytes(),
        )?;
        out.clear();
        err.clear();
        assert_eq!(
            run_os_with_context(
                &verify_args,
                Some(AnchorVerificationContext::new(&AlwaysAcceptVerifier)),
                &mut out,
                &mut err,
            ),
            MunioExitCode::ValidationError
        );

        // 4a. Config-only governance_trust_root without host verification context
        //     expected_trust_root fails closed.
        write_restricted_file(
            &tc_path,
            build_tc(
                "hybrid-defense-in-depth",
                suite.as_str(),
                Some(0),
                None,
                true,
                &gov_keys,
            )?
            .as_bytes(),
        )?;
        out.clear();
        err.clear();
        assert_eq!(
            run_os_with_context(
                &verify_args,
                Some(AnchorVerificationContext::new(&AlwaysAcceptVerifier)),
                &mut out,
                &mut err,
            ),
            MunioExitCode::ValidationError
        );
        assert!(
            String::from_utf8_lossy(&err).contains(
                "trust config specifies governance_trust_root without host verification context expected_trust_root"
            )
        );

        // 4b. Non-genesis profile_epoch > 0 fails closed when no verified selection witness is supplied.
        write_restricted_file(
            &tc_path,
            build_tc(
                "hybrid-defense-in-depth",
                suite.as_str(),
                Some(2),
                None,
                true,
                &gov_keys,
            )?
            .as_bytes(),
        )?;
        out.clear();
        err.clear();
        assert_eq!(
            run_os_with_context(
                &verify_args,
                Some(
                    AnchorVerificationContext::new(&AlwaysAcceptVerifier)
                        .with_expected_trust_root(&primary_binding)
                ),
                &mut out,
                &mut err,
            ),
            MunioExitCode::ValidationError
        );

        // 5. Key overlap between governance_trust_root.trusted_keys and anchor trusted_keys fails closed.
        write_restricted_file(
            &tc_path,
            build_tc(
                "hybrid-defense-in-depth",
                suite.as_str(),
                Some(0),
                None,
                true,
                &anchor_keys,
            )?
            .as_bytes(),
        )?;
        let overlap_cfg = load_trust_config(&tc_path)?;
        assert!(matches!(
            validate_trust_config_keys(&overlap_cfg, true),
            Err(ApproverError::TrustAnchor(
                TrustAnchorError::VerificationFailed(_)
            ))
        ));

        // 6. Malformed extended trust-config fields fail closed.
        for bad_ext in [
            format!(
                "{{\"governance_keys\":{},\"profile\":\"hybrid-defense-in-depth\",\"profile_epoch\":-1,\"suite\":\"{}\",\"trusted_keys\":{}}}\n",
                keys_to_json(&gov_keys).to_canonical_string()?,
                suite.as_str(),
                keys_to_json(&anchor_keys).to_canonical_string()?,
            ),
            format!(
                "{{\"governance_keys\":{},\"profile\":\"hybrid-defense-in-depth\",\"profile_epoch\":\"1\",\"suite\":\"{}\",\"trusted_keys\":{}}}\n",
                keys_to_json(&gov_keys).to_canonical_string()?,
                suite.as_str(),
                keys_to_json(&anchor_keys).to_canonical_string()?,
            ),
            format!(
                "{{\"governance_keys\":{},\"observed_assurance_label\":\"bogus\",\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"{}\",\"trusted_keys\":{}}}\n",
                keys_to_json(&gov_keys).to_canonical_string()?,
                suite.as_str(),
                keys_to_json(&anchor_keys).to_canonical_string()?,
            ),
            format!(
                "{{\"governance_keys\":{},\"observed_assurance_label\":123,\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"{}\",\"trusted_keys\":{}}}\n",
                keys_to_json(&gov_keys).to_canonical_string()?,
                suite.as_str(),
                keys_to_json(&anchor_keys).to_canonical_string()?,
            ),
            format!(
                "{{\"governance_keys\":{},\"governance_trust_root\":123,\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"{}\",\"trusted_keys\":{}}}\n",
                keys_to_json(&gov_keys).to_canonical_string()?,
                suite.as_str(),
                keys_to_json(&anchor_keys).to_canonical_string()?,
            ),
            format!(
                "{{\"governance_keys\":{},\"governance_trust_root\":{{\"governance_suite\":\"mns2-ed25519-mldsa65-01\",\"root_epoch\":1,\"trusted_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"g1\",\"public_key_hex\":\"aa\"}},{{\"algorithm\":\"ml-dsa-65\",\"key_id\":\"g2\",\"public_key_hex\":\"bb\"}}]}},\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"{}\",\"trusted_keys\":{}}}\n",
                keys_to_json(&gov_keys).to_canonical_string()?,
                suite.as_str(),
                keys_to_json(&anchor_keys).to_canonical_string()?,
            ),
            format!(
                "{{\"governance_keys\":{},\"governance_trust_root\":{{}},\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"{}\",\"trusted_keys\":{}}}\n",
                keys_to_json(&gov_keys).to_canonical_string()?,
                suite.as_str(),
                keys_to_json(&anchor_keys).to_canonical_string()?,
            ),
            format!(
                "{{\"governance_keys\":{},\"governance_trust_root\":{{\"governance_suite\":1,\"root_epoch\":1,\"trusted_keys\":[]}},\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"{}\",\"trusted_keys\":{}}}\n",
                keys_to_json(&gov_keys).to_canonical_string()?,
                suite.as_str(),
                keys_to_json(&anchor_keys).to_canonical_string()?,
            ),
            format!(
                "{{\"governance_keys\":{},\"governance_trust_root\":{{\"governance_suite\":\"unknown-suite\",\"root_epoch\":1,\"trusted_keys\":[]}},\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"{}\",\"trusted_keys\":{}}}\n",
                keys_to_json(&gov_keys).to_canonical_string()?,
                suite.as_str(),
                keys_to_json(&anchor_keys).to_canonical_string()?,
            ),
            format!(
                "{{\"governance_keys\":{},\"governance_trust_root\":{{\"governance_suite\":\"{}\",\"root_epoch\":\"1\",\"trusted_keys\":[]}},\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"{}\",\"trusted_keys\":{}}}\n",
                keys_to_json(&gov_keys).to_canonical_string()?,
                suite.as_str(),
                suite.as_str(),
                keys_to_json(&anchor_keys).to_canonical_string()?,
            ),
            format!(
                "{{\"governance_keys\":{},\"governance_trust_root\":{{\"governance_suite\":\"{}\",\"root_epoch\":-1,\"trusted_keys\":[]}},\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"{}\",\"trusted_keys\":{}}}\n",
                keys_to_json(&gov_keys).to_canonical_string()?,
                suite.as_str(),
                suite.as_str(),
                keys_to_json(&anchor_keys).to_canonical_string()?,
            ),
            format!(
                "{{\"governance_keys\":{},\"governance_trust_root\":{{\"governance_suite\":\"{}\",\"root_epoch\":1,\"trusted_keys\":123}},\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"{}\",\"trusted_keys\":{}}}\n",
                keys_to_json(&gov_keys).to_canonical_string()?,
                suite.as_str(),
                suite.as_str(),
                keys_to_json(&anchor_keys).to_canonical_string()?,
            ),
            format!(
                "{{\"extra\":true,\"governance_keys\":{},\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"{}\",\"trusted_keys\":{}}}\n",
                keys_to_json(&gov_keys).to_canonical_string()?,
                suite.as_str(),
                keys_to_json(&anchor_keys).to_canonical_string()?,
            ),
        ] {
            write_restricted_file(&tc_path, bad_ext.as_bytes())?;
            assert!(
                matches!(
                    load_trust_config(&tc_path),
                    Err(ApproverError::InvalidTrustConfig(_))
                ),
                "expected InvalidTrustConfig for {bad_ext:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn public_key_length_validation_covers_all_supported_algorithms() -> TestResult {
        for (alg, expected_len) in [
            ("ed25519", 32usize),
            ("ml-dsa-65", 1952usize),
            ("ml-dsa-87", 2592usize),
            ("slh-dsa-sha2-192s", 48usize),
            ("slh-dsa-sha2-256s", 64usize),
        ] {
            assert_eq!(expected_public_key_len(alg), Some(expected_len));
            let valid_hex = hex_repeat(0xab, expected_len);
            let JsonValue::Array(ok_entries) = parse_mcj1(&format!(
                "[{{\"algorithm\":\"{alg}\",\"key_id\":\"k-ok\",\"public_key_hex\":\"{valid_hex}\"}}]"
            ))
            .map_err(|_| ApproverError::CorruptPrincipalBinding("test json"))?
            else {
                return Err(ApproverError::CorruptPrincipalBinding("expected array").into());
            };
            let parsed = parse_key_list(&ok_entries, true)?;
            assert_eq!(parsed.len(), 1);
            assert_eq!(parsed[0].public_key.len(), expected_len);

            for bad_len in [expected_len - 1, expected_len + 1] {
                let bad_hex = hex_repeat(0xcd, bad_len);
                let JsonValue::Array(bad_entries) = parse_mcj1(&format!(
                    "[{{\"algorithm\":\"{alg}\",\"key_id\":\"k-bad\",\"public_key_hex\":\"{bad_hex}\"}}]"
                ))
                .map_err(|_| ApproverError::CorruptPrincipalBinding("test json"))?
                else {
                    return Err(ApproverError::CorruptPrincipalBinding("expected array").into());
                };
                assert_eq!(
                    parse_key_list(&bad_entries, true),
                    Err(ApproverError::InvalidTrustConfig(
                        "trust config public_key_hex length does not match algorithm"
                    ))
                );
            }
        }
        assert_eq!(expected_public_key_len("unknown-alg"), None);
        let JsonValue::Array(unknown_entries) = parse_mcj1(&format!(
            "[{{\"algorithm\":\"unknown-alg\",\"key_id\":\"k-u\",\"public_key_hex\":\"{}\"}}]",
            hex_repeat(0xee, 32)
        ))
        .map_err(|_| ApproverError::InvalidTrustConfig("test json"))?
        else {
            return Err(ApproverError::InvalidTrustConfig("expected array").into());
        };
        assert_eq!(
            parse_key_list(&unknown_entries, true),
            Err(ApproverError::InvalidTrustConfig(
                "trust config key specifies unsupported algorithm"
            ))
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn bootstrap_empty_governance_keys_and_equals_flag_syntax_and_subcommand_help() -> TestResult {
        let dir = TempDir::new("munio-approver-bootstrap-flags")?;
        let anchor_dir = dir.path().join("anchor-bootstrap");
        let anchor_str = anchor_dir.to_string_lossy().into_owned();
        let empty_gov_tc = dir.path().join("empty-gov-trust.json");
        let empty_gov_json = format!(
            "{{\"governance_keys\":[],\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\",\"trusted_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"anc-0\",\"public_key_hex\":\"{}\"}},{{\"algorithm\":\"ml-dsa-65\",\"key_id\":\"anc-1\",\"public_key_hex\":\"{}\"}},{{\"algorithm\":\"slh-dsa-sha2-192s\",\"key_id\":\"anc-2\",\"public_key_hex\":\"{}\"}}]}}\n",
            test_pk_hex("ed25519", 0xaa),
            test_pk_hex("ml-dsa-65", 0x11),
            test_pk_hex("slh-dsa-sha2-192s", 0x55),
        );
        write_restricted_file(&empty_gov_tc, empty_gov_json.as_bytes())?;
        let empty_gov_str = empty_gov_tc.to_string_lossy().into_owned();

        // 1. Default `anchor init` rejects empty governance_keys (fail closed).
        let (code, out, _) = run_cli(&[
            "anchor",
            "init",
            &format!("--anchor-dir={anchor_str}"),
            "--principal=anchor:boot-01",
            "--exclude-principal=mgmt:01",
            &format!("--trust-config={empty_gov_str}"),
            "--output=json",
        ]);
        assert_eq!(code, MunioExitCode::ValidationError);
        assert!(out.contains("\"reason\":\"trust_anchor_error\""));
        assert!(out.contains("governance keys"));
        assert!(!anchor_dir.exists());

        // 2. Explicit `--bootstrap-allow-empty-governance-keys` succeeds using `--flag=value` syntax
        //    and persists `governance_separation_enforced: false`.
        let (code, out, _) = run_cli(&[
            "anchor",
            "init",
            &format!("--anchor-dir={anchor_str}"),
            "--principal=anchor:boot-01",
            "--exclude-principal=mgmt:01",
            &format!("--trust-config={empty_gov_str}"),
            "--bootstrap-allow-empty-governance-keys",
            "-o=json",
        ]);
        assert_eq!(code, MunioExitCode::Ok);
        assert!(out.contains("\"governance_separation_enforced\":false"));
        let persisted = read_bound_principal_policy(&anchor_dir)?;
        assert!(!persisted.governance_separation_enforced());

        // 3. Re-init with identical bootstrap flag succeeds idempotently; re-init WITHOUT it fails
        //    with Conflict (`governance_separation_mismatch`).
        let (code, _, _) = run_cli(&[
            "anchor",
            "init",
            &format!("--anchor-dir={anchor_str}"),
            "--principal=anchor:boot-01",
            "--exclude-principal=mgmt:01",
            &format!("--trust-config={empty_gov_str}"),
            "--bootstrap-allow-empty-governance-keys",
        ]);
        assert_eq!(code, MunioExitCode::Ok);

        let full_tc = dir.path().join("full-trust.json");
        write_restricted_file(&full_tc, sample_trust_config_json().as_bytes())?;
        let full_tc_str = full_tc.to_string_lossy().into_owned();
        let (code, out, _) = run_cli(&[
            "anchor",
            "init",
            &format!("--anchor-dir={anchor_str}"),
            "--principal=anchor:boot-01",
            "--exclude-principal=mgmt:01",
            &format!("--trust-config={full_tc_str}"),
            "-o=json",
        ]);
        assert_eq!(code, MunioExitCode::Conflict);
        assert!(out.contains("\"reason\":\"governance_separation_mismatch\""));

        // 4. `anchor status` with `--flag=value` reflects `governance_separation_enforced=false`.
        let (code, out, _) = run_cli(&[
            "anchor",
            "status",
            &format!("--anchor-dir={anchor_str}"),
            "--output=text",
        ]);
        assert_eq!(code, MunioExitCode::Ok);
        assert!(out.contains("governance_separation_enforced=false"));

        // 5. `verify-log` against a strict (default) anchor rejects empty governance_keys,
        //    while `verify-log` against the bootstrap anchor allows empty governance_keys (and
        //    proceeds past key validation to check the tenant log).
        let strict_dir = dir.path().join("anchor-strict");
        let strict_str = strict_dir.to_string_lossy().into_owned();
        assert_eq!(
            run_cli(&[
                "anchor",
                "init",
                &format!("--anchor-dir={strict_str}"),
                "--principal=anchor:strict-01",
                "--exclude-principal=mgmt:01",
                &format!("--trust-config={full_tc_str}"),
            ])
            .0,
            MunioExitCode::Ok
        );
        let tenant = "0193a8b2-7c4d-7e01-8a9b-0123456789ab";
        let mut out_buf = Vec::new();
        let mut err_buf = Vec::new();
        assert_eq!(
            run_os_with_verifier(
                &[
                    OsString::from("anchor"),
                    OsString::from("verify-log"),
                    OsString::from(format!("--anchor-dir={strict_str}")),
                    OsString::from(format!("--tenant={tenant}")),
                    OsString::from(format!("--trust-config={empty_gov_str}")),
                    OsString::from("--no-rollback-check"),
                    OsString::from("-o=json"),
                ],
                Some(&AlwaysAcceptVerifier),
                &mut out_buf,
                &mut err_buf,
            ),
            MunioExitCode::ValidationError
        );
        let strict_verify_out = String::from_utf8_lossy(&out_buf);
        assert!(strict_verify_out.contains("\"reason\":\"trust_anchor_error\""));
        assert!(strict_verify_out.contains("governance keys"));

        out_buf.clear();
        err_buf.clear();
        assert_eq!(
            run_os_with_verifier(
                &[
                    OsString::from("anchor"),
                    OsString::from("verify-log"),
                    OsString::from(format!("--anchor-dir={anchor_str}")),
                    OsString::from(format!("--tenant={tenant}")),
                    OsString::from(format!("--trust-config={empty_gov_str}")),
                    OsString::from("--no-rollback-check"),
                    OsString::from("-o=json"),
                ],
                Some(&AlwaysAcceptVerifier),
                &mut out_buf,
                &mut err_buf,
            ),
            MunioExitCode::ValidationError
        );
        assert!(String::from_utf8_lossy(&out_buf).contains("\"reason\":\"tenant_log_missing\""));

        // 6. Standalone help flags succeed with exit 0 across every subcommand, while
        //    boolean flags with inline `=...` values and empty `--flag=` values fail closed.
        for help_args in [
            vec!["version", "--help"],
            vec!["version", "-h"],
            vec!["anchor", "--help"],
            vec!["anchor", "-h"],
            vec!["anchor", "help"],
            vec!["anchor", "init", "--help"],
            vec!["anchor", "status", "-h"],
            vec!["anchor", "inspect-log", "--help"],
            vec!["anchor", "verify-log", "-h"],
            vec!["anchor", "serve", "--help"],
        ] {
            let (code, out, err) = run_cli(&help_args);
            assert_eq!(code, MunioExitCode::Ok, "help failed for {help_args:?}");
            assert!(!out.is_empty());
            assert!(err.is_empty());
        }
        for bad_inline in [
            vec!["version", "--help=1"],
            vec!["version", "--output="],
            vec!["anchor", "init", "--anchor-dir="],
            vec!["anchor", "init", "--allow-no-excluded-principals=true"],
            vec![
                "anchor",
                "init",
                "--bootstrap-allow-empty-governance-keys=true",
            ],
            vec!["anchor", "verify-log", "--no-rollback-check=true"],
            vec![
                "anchor",
                "verify-log",
                "--anchor-dir",
                &anchor_str,
                "--tenant",
                tenant,
                "--trust-config",
                &empty_gov_str,
                "--no-rollback-check",
                "--no-rollback-check",
            ],
            vec!["anchor", "status", "--anchor-dir="],
            vec!["anchor", "inspect-log", "--anchor-dir="],
            vec!["anchor", "serve", "--anchor-dir="],
        ] {
            assert_eq!(
                run_cli(&bad_inline).0,
                MunioExitCode::UsageError,
                "expected UsageError for {bad_inline:?}"
            );
        }

        // 7. Leading-dash path via `--anchor-dir=-weird` is parsed as a value (fails as missing dir,
        //    NOT missing flag value).
        let weird_path = dir.path().join("-weird-missing");
        let weird_name = weird_path.to_string_lossy().into_owned();
        let (code, _, err) = run_cli(&["anchor", "status", &format!("--anchor-dir={weird_name}")]);
        assert_eq!(code, MunioExitCode::ValidationError);
        assert!(!err.contains("missing value"));
        let (code, _, err) = run_cli(&["anchor", "status", "--anchor-dir=-weird"]);
        assert_eq!(code, MunioExitCode::ValidationError);
        assert!(!err.contains("missing value"));

        Ok(())
    }

    #[test]
    fn parse_bound_anchor_keys_and_principal_policy_reject_malformed_fields() -> TestResult {
        let valid_hash = hex_repeat(0xab, 64);
        let mk_entry = |alg: &str, kid: &str, hash: &str| {
            let mut m = BTreeMap::new();
            m.insert(
                String::from("algorithm"),
                JsonValue::String(String::from(alg)),
            );
            m.insert(String::from("key_id"), JsonValue::String(String::from(kid)));
            m.insert(
                String::from("public_key_sha512"),
                JsonValue::String(String::from(hash)),
            );
            JsonValue::Object(m)
        };

        // Non-object entry.
        assert!(matches!(
            parse_bound_anchor_keys(&[JsonValue::Int(1)]),
            Err(ApproverError::CorruptPrincipalBinding(_))
        ));

        // Wrong field count.
        let mut short_obj = BTreeMap::new();
        short_obj.insert(
            String::from("algorithm"),
            JsonValue::String(String::from("ed25519")),
        );
        short_obj.insert(
            String::from("key_id"),
            JsonValue::String(String::from("k0")),
        );
        assert!(matches!(
            parse_bound_anchor_keys(&[JsonValue::Object(short_obj)]),
            Err(ApproverError::CorruptPrincipalBinding(_))
        ));

        // Non-string algorithm, key_id, public_key_sha512.
        for bad_field in ["algorithm", "key_id", "public_key_sha512"] {
            let mut m = BTreeMap::new();
            m.insert(
                String::from("algorithm"),
                JsonValue::String(String::from("ed25519")),
            );
            m.insert(
                String::from("key_id"),
                JsonValue::String(String::from("k0")),
            );
            m.insert(
                String::from("public_key_sha512"),
                JsonValue::String(valid_hash.clone()),
            );
            m.insert(String::from(bad_field), JsonValue::Int(7));
            assert!(matches!(
                parse_bound_anchor_keys(&[JsonValue::Object(m)]),
                Err(ApproverError::CorruptPrincipalBinding(_))
            ));
        }

        // Duplicate (algorithm, key_id).
        let entry_a = mk_entry("ed25519", "k0", &valid_hash);
        let entry_a_dup = mk_entry("ed25519", "k0", &hex_repeat(0xcd, 64));
        assert!(matches!(
            parse_bound_anchor_keys(&[entry_a.clone(), entry_a_dup]),
            Err(ApproverError::CorruptPrincipalBinding(_))
        ));

        // Unsorted canonical order.
        let entry_b = mk_entry("ml-dsa-65", "k1", &valid_hash);
        assert!(matches!(
            parse_bound_anchor_keys(&[entry_b, entry_a]),
            Err(ApproverError::CorruptPrincipalBinding(_))
        ));

        // parse_principal_policy missing/non-string/invalid profile & suite.
        let base_policy_map = || {
            let mut m = BTreeMap::new();
            m.insert(
                String::from("allow_empty_excluded_principals"),
                JsonValue::Bool(true),
            );
            m.insert(
                String::from("authority_principal"),
                JsonValue::String(String::from("anchor:approver-01")),
            );
            m.insert(
                String::from("bound_anchor_keys"),
                JsonValue::Array(Vec::new()),
            );
            m.insert(
                String::from("excluded_principals"),
                JsonValue::Array(Vec::new()),
            );
            m.insert(
                String::from("governance_separation_enforced"),
                JsonValue::Bool(true),
            );
            m.insert(
                String::from("profile"),
                JsonValue::String(String::from("hybrid-defense-in-depth")),
            );
            m.insert(
                String::from("schema"),
                JsonValue::String(String::from(PRINCIPAL_SCHEMA)),
            );
            m.insert(
                String::from("suite"),
                JsonValue::String(String::from("mns3-ed25519-mldsa65-slh192s-01")),
            );
            m
        };
        for (field, bad_val) in [
            ("profile", JsonValue::Int(1)),
            (
                "profile",
                JsonValue::String(String::from("no-such-profile")),
            ),
            ("suite", JsonValue::Int(2)),
            ("suite", JsonValue::String(String::from("no-such-suite"))),
        ] {
            let mut m = base_policy_map();
            m.insert(String::from(field), bad_val);
            let mut raw = JsonValue::Object(m).to_canonical_string()?;
            raw.push('\n');
            assert!(matches!(
                parse_principal_policy(&raw),
                Err(ApproverError::CorruptPrincipalBinding(_))
            ));
        }

        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn cli_help_flag_rejections_status_text_and_invalid_trust_root() -> TestResult {
        use munio_trust_anchor::{
            AnchorAuthorityConfig, AnchorTailAuthenticator, AnchoredFloorRecord,
            FileAnchorAuthority, FileTenantHighWaterStore, GENESIS_PREV_DIGEST,
        };
        use std::os::unix::ffi::OsStringExt as _;

        let dir = TempDir::new("approver-cli-edge-cov")?;
        let anchor_dir = dir.path().join("anchor");
        let tc_path = dir.path().join("trust.json");
        write_restricted_file(&tc_path, sample_trust_config_json().as_bytes())?;
        let anchor_str = anchor_dir.to_string_lossy().into_owned();
        let tc_str = tc_path.to_string_lossy().into_owned();

        // Extra arg after `anchor help` and inline `--help=1` on each subcommand.
        for bad_help in [
            vec!["anchor", "help", "extra"],
            vec!["anchor", "init", "--help=1"],
            vec!["anchor", "status", "--help=1"],
            vec!["anchor", "inspect-log", "--help=1"],
            vec!["anchor", "verify-log", "--help=1"],
            vec!["anchor", "serve", "--help=1"],
        ] {
            assert_eq!(
                run_cli(&bad_help).0,
                MunioExitCode::UsageError,
                "expected UsageError for {bad_help:?}"
            );
        }

        // Non-UTF-8 flag name before `=` triggers usage_error cleanly.
        let mut out_buf = Vec::new();
        let mut err_buf = Vec::new();
        let non_utf8_flag = OsString::from_vec(vec![b'-', b'-', 0xff, b'=', b'1']);
        assert_eq!(
            run_os_with_verifier(
                &[
                    OsString::from("anchor"),
                    OsString::from("status"),
                    non_utf8_flag
                ],
                None,
                &mut out_buf,
                &mut err_buf,
            ),
            MunioExitCode::UsageError
        );
        assert!(String::from_utf8_lossy(&err_buf).contains("non-UTF-8 argument"));

        // Duplicate --exclude-principal fails closed with UsageError.
        assert_eq!(
            run_cli(&[
                "anchor",
                "init",
                "--anchor-dir",
                &anchor_str,
                "--principal",
                "anchor:approver-01",
                "--exclude-principal",
                "mgmt:repository-01",
                "--exclude-principal",
                "mgmt:repository-01",
                "--trust-config",
                &tc_str,
            ])
            .0,
            MunioExitCode::UsageError
        );

        // Initialize anchor directory cleanly.
        assert_eq!(
            run_cli(&[
                "anchor",
                "init",
                "--anchor-dir",
                &anchor_str,
                "--principal",
                "anchor:approver-01",
                "--exclude-principal",
                "mgmt:repository-01",
                "--trust-config",
                &tc_str,
            ])
            .0,
            MunioExitCode::Ok
        );

        // inspect-log with invalid --tenant fails with ValidationError.
        let (code, _, err) = run_cli(&[
            "anchor",
            "inspect-log",
            "--anchor-dir",
            &anchor_str,
            "--tenant",
            "INVALID TENANT!!",
        ]);
        assert_eq!(code, MunioExitCode::ValidationError);
        assert!(err.contains("invalid --tenant"));

        // status in text mode with an empty tenant log (log_present=true, latest=None).
        let tenant_empty = "01950000-0000-7000-8000-000000000088";
        let empty_log = anchor_dir
            .join("tenants")
            .join(format!("{tenant_empty}.anchor.log"));
        write_restricted_file(&empty_log, b"")?;
        let (code, out, err) = run_cli(&[
            "anchor",
            "status",
            "--anchor-dir",
            &anchor_str,
            "--tenant",
            tenant_empty,
        ]);
        assert_eq!(code, MunioExitCode::Ok);
        assert!(err.is_empty());
        assert!(out.contains("log_present=true entries=0 authenticated=false"));
        fs::remove_file(&empty_log)?;

        // status in text mode with a non-empty tenant log (log_present=true, latest=Some).
        let tenant_pop = "01950000-0000-7000-8000-000000000089";
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let trusted = sample_full_suite_bound_keys();
        let signing: Vec<munio_custody::sign::SigningComponentKey> = trusted
            .iter()
            .map(|k| munio_custody::sign::SigningComponentKey {
                algorithm: k.algorithm.clone(),
                key_id: k.key_id.clone(),
                secret_key: munio_custody::secret::SecretVec::new(vec![0x11u8; 32]),
            })
            .collect();
        let auth_hw_dir = dir.path().join("authority-hw");
        let hw_store = std::sync::Arc::new(FileTenantHighWaterStore::create(&auth_hw_dir)?);
        let auth_cfg = AnchorAuthorityConfig::new(suite, signing)
            .with_high_water_store(hw_store)
            .with_excluded_governance_keys(vec![TrustedComponentKey {
                algorithm: String::from("ed25519"),
                key_id: String::from("gov-0"),
                public_key: test_pk_bytes("ed25519", 0x00),
            }])
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                trusted,
                std::sync::Arc::new(AlwaysAcceptVerifier),
            ));
        let mut authority = FileAnchorAuthority::open(&anchor_dir, auth_cfg, AlwaysAcceptSigner)?;
        let _ = authority.append_checkpoint(AnchoredFloorRecord {
            tenant_id: TenantId::parse(tenant_pop)?,
            trust_root_id: 1,
            role_id: 1,
            sequence: 1,
            floors: munio_kernel::trust::FloorVector {
                trust_floor: 1,
                revocation_epoch: 1,
                profile_epoch: 1,
                recovery_generation: 0,
            },
            key_set_epoch: 1,
            state_digest: Sha512Digest::from_bytes([0x42; 64]),
            prev_checkpoint_digest: GENESIS_PREV_DIGEST,
        })?;
        let (code, out, err) = run_cli(&[
            "anchor",
            "status",
            "--anchor-dir",
            &anchor_str,
            "--tenant",
            tenant_pop,
        ]);
        assert_eq!(code, MunioExitCode::Ok);
        assert!(err.is_empty());
        assert!(out.contains("log_present=true entries=1 latest_sequence=1"));

        // load_trust_config rejects a governance_trust_root whose keys do not satisfy its suite.
        let bad_root_tc = dir.path().join("bad-root-trust.json");
        let bad_root_json = format!(
            "{{\"governance_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"gov-0\",\"public_key_hex\":\"{}\"}}],\"governance_trust_root\":{{\"governance_suite\":\"mns3-ed25519-mldsa65-slh192s-01\",\"root_epoch\":0,\"trusted_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"root-0\",\"public_key_hex\":\"{}\"}}]}},\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\",\"trusted_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"anc-0\",\"public_key_hex\":\"{}\"}},{{\"algorithm\":\"ml-dsa-65\",\"key_id\":\"anc-1\",\"public_key_hex\":\"{}\"}},{{\"algorithm\":\"slh-dsa-sha2-192s\",\"key_id\":\"anc-2\",\"public_key_hex\":\"{}\"}}]}}\n",
            test_pk_hex("ed25519", 0x00),
            test_pk_hex("ed25519", 0x99),
            test_pk_hex("ed25519", 0xaa),
            test_pk_hex("ml-dsa-65", 0x11),
            test_pk_hex("slh-dsa-sha2-192s", 0x55),
        );
        write_restricted_file(&bad_root_tc, bad_root_json.as_bytes())?;
        assert!(matches!(
            load_trust_config(&bad_root_tc),
            Err(ApproverError::InvalidTrustConfig(msg))
                if msg.contains("failed governance trust-root validation")
        ));

        // Inline `--output=json` and `--output=text` error formatting.
        let (code_json_eq, out_json_eq, err_json_eq) = run_cli(&[
            "anchor",
            "inspect-log",
            "--output=json",
            "--anchor-dir",
            &anchor_str,
            "--tenant",
            "INVALID TENANT!!",
        ]);
        assert_eq!(code_json_eq, MunioExitCode::ValidationError);
        assert!(err_json_eq.is_empty());
        assert!(out_json_eq.trim_start().starts_with('{'));
        assert!(out_json_eq.contains("\"error\""));

        let (code_text_eq, out_text_eq, err_text_eq) = run_cli(&[
            "anchor",
            "inspect-log",
            "--output=text",
            "--anchor-dir",
            &anchor_str,
            "--tenant",
            "INVALID TENANT!!",
        ]);
        assert_eq!(code_text_eq, MunioExitCode::ValidationError);
        assert!(out_text_eq.is_empty());
        assert!(!err_text_eq.trim_start().starts_with('{'));
        assert!(err_text_eq.contains("invalid --tenant"));

        // Early-parse CLI errors (unknown command) route through `requested_output_format`.
        let (code_early_json, out_early_json, err_early_json) =
            run_cli(&["bogus-command", "--output=json"]);
        assert_eq!(code_early_json, MunioExitCode::UsageError);
        assert!(err_early_json.is_empty());
        assert!(out_early_json.trim_start().starts_with('{'));
        assert!(out_early_json.contains("unknown command"));

        let (code_early_short_json, out_early_short_json, err_early_short_json) =
            run_cli(&["bogus-command", "-o=json"]);
        assert_eq!(code_early_short_json, MunioExitCode::UsageError);
        assert!(err_early_short_json.is_empty());
        assert!(out_early_short_json.trim_start().starts_with('{'));
        assert!(out_early_short_json.contains("unknown command"));

        let (code_early_text, out_early_text, err_early_text) =
            run_cli(&["bogus-command", "--output=text"]);
        assert_eq!(code_early_text, MunioExitCode::UsageError);
        assert!(out_early_text.is_empty());
        assert!(!err_early_text.trim_start().starts_with('{'));
        assert!(err_early_text.contains("unknown command"));

        assert_eq!(
            requested_output_format(&[OsString::from("--output=json")]),
            OutputFormat::Json
        );
        assert_eq!(
            requested_output_format(&[OsString::from("-o=json")]),
            OutputFormat::Json
        );
        assert_eq!(
            requested_output_format(&[OsString::from("--output=text")]),
            OutputFormat::Text
        );
        assert_eq!(
            requested_output_format(&[OsString::from("-o=text")]),
            OutputFormat::Text
        );

        // Single-link (`nlink == 1`) principal file must not be classified as a recoverable
        // hard-link alias even though zero staging aliases equals `nlink - 1`.
        let pinned_anchor = TrustedDirHandle::open_existing(&anchor_dir)
            .map_err(|err| ApproverError::Io(err.to_string()))?;
        assert!(!is_recoverable_principal_hard_link(&pinned_anchor));

        Ok(())
    }
}
