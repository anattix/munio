//! Principal binding, trust-config parsing, staging recovery, and anchor host wrappers.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use munio_contracts::digest::{
    DOMAIN_BOUND_ANCHOR_KEY_SHA512_TAG, DOMAIN_BOUND_GOVERNANCE_KEY_SHA512_TAG, Sha512Digest,
};
use munio_contracts::ids::PrincipalId;
use munio_contracts::mcj1::{JsonValue, MCJ1_MAX_SAFE_INT, parse as parse_mcj1};
use munio_crypto::digest::try_sha512_domain_parts;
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
    ChildStat, FORBIDDEN_FILE_GROUP_OTHER_MASK, TrustedDirHandle, TrustedDirReadHandle,
    current_effective_uid, ensure_supported_platform, open_existing_file_at_path,
    read_file_bounded, same_unix_file_identity,
};
use munio_trust_anchor::{
    AnchorAuthorityConfig, AnchorDirLock, AnchorId, CheckpointTrustBinding, CheckpointTrustPolicy,
    EpochTrustedKeys, FileAnchorAuthority, HighWaterResetAuditSink, KeySetEpochPolicy,
    TrustAnchorError, initialize_anchor_dir_locked, lock_anchor_dir_exclusive,
    lock_anchor_dir_shared,
};

use super::ApproverError;

/// File name recording the distinct authority principal policy bound to an isolated anchor
/// directory.
pub const APPROVER_PRINCIPAL_FILE: &str = ".munio-approver-principal";

pub(super) const PRINCIPAL_SCHEMA: &str = "munio-approver-principal-v1";
pub(super) const APPROVER_PRINCIPAL_TEMP_PREFIX: &str = ".approver-principal-tmp-";
pub(super) const PRINCIPAL_FILE_MAX_BYTES: u64 = 16_384;
pub(super) const TRUST_CONFIG_MAX_BYTES: u64 = 65_536;
pub(super) const MAX_DISPLAY_BYTES: usize = 160;
static STAGE_SEQ: AtomicU64 = AtomicU64::new(0);

#[cfg(all(test, unix))]
pub(super) mod principal_fault_injection {
    use std::cell::{Cell, RefCell};

    type Hook = Box<dyn FnOnce()>;

    thread_local! {
        static FAIL_NEXT_UNLINK: Cell<bool> = const { Cell::new(false) };
        static BEFORE_PRELOCK_ALIAS_SCAN: RefCell<Option<Hook>> = const { RefCell::new(None) };
        static BEFORE_LINK_INSTALL: RefCell<Option<Hook>> = const { RefCell::new(None) };
        static BEFORE_POST_INSTALL_STAT: RefCell<Option<Hook>> = const { RefCell::new(None) };
        static BEFORE_POST_INSTALL_VERIFY: RefCell<Option<Hook>> = const { RefCell::new(None) };
    }

    pub(crate) struct Guard;

    impl Drop for Guard {
        fn drop(&mut self) {
            FAIL_NEXT_UNLINK.with(|flag| flag.set(false));
        }
    }

    pub(crate) struct PrelockHookGuard;

    impl Drop for PrelockHookGuard {
        fn drop(&mut self) {
            BEFORE_PRELOCK_ALIAS_SCAN.with(|slot| {
                let _ = slot.borrow_mut().take();
            });
        }
    }

    pub(crate) struct LinkInstallHookGuard;

    impl Drop for LinkInstallHookGuard {
        fn drop(&mut self) {
            BEFORE_LINK_INSTALL.with(|slot| {
                let _ = slot.borrow_mut().take();
            });
        }
    }

    pub(crate) struct PostInstallStatHookGuard;

    impl Drop for PostInstallStatHookGuard {
        fn drop(&mut self) {
            BEFORE_POST_INSTALL_STAT.with(|slot| {
                let _ = slot.borrow_mut().take();
            });
        }
    }

    pub(crate) struct PostInstallVerifyHookGuard;

    impl Drop for PostInstallVerifyHookGuard {
        fn drop(&mut self) {
            BEFORE_POST_INSTALL_VERIFY.with(|slot| {
                let _ = slot.borrow_mut().take();
            });
        }
    }

    pub(crate) fn fail_next_unlink() -> Guard {
        FAIL_NEXT_UNLINK.with(|flag| flag.set(true));
        Guard
    }

    pub(crate) fn take_fail_next_unlink() -> bool {
        FAIL_NEXT_UNLINK.with(|flag| flag.replace(false))
    }

    pub(crate) fn on_next_prelock_alias_scan(hook: impl FnOnce() + 'static) -> PrelockHookGuard {
        BEFORE_PRELOCK_ALIAS_SCAN.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(hook));
        });
        PrelockHookGuard
    }

    pub(crate) fn run_before_prelock_alias_scan() {
        let hook = BEFORE_PRELOCK_ALIAS_SCAN.with(|slot| slot.borrow_mut().take());
        if let Some(run) = hook {
            run();
        }
    }

    pub(crate) fn on_next_link_install(hook: impl FnOnce() + 'static) -> LinkInstallHookGuard {
        BEFORE_LINK_INSTALL.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(hook));
        });
        LinkInstallHookGuard
    }

    pub(crate) fn run_before_link_install() {
        let hook = BEFORE_LINK_INSTALL.with(|slot| slot.borrow_mut().take());
        if let Some(run) = hook {
            run();
        }
    }

    pub(crate) fn on_next_post_install_stat(
        hook: impl FnOnce() + 'static,
    ) -> PostInstallStatHookGuard {
        BEFORE_POST_INSTALL_STAT.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(hook));
        });
        PostInstallStatHookGuard
    }

    pub(crate) fn run_before_post_install_stat() {
        let hook = BEFORE_POST_INSTALL_STAT.with(|slot| slot.borrow_mut().take());
        if let Some(run) = hook {
            run();
        }
    }

    pub(crate) fn on_next_post_install_verify(
        hook: impl FnOnce() + 'static,
    ) -> PostInstallVerifyHookGuard {
        BEFORE_POST_INSTALL_VERIFY.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(hook));
        });
        PostInstallVerifyHookGuard
    }

    pub(crate) fn run_before_post_install_verify() {
        let hook = BEFORE_POST_INSTALL_VERIFY.with(|slot| slot.borrow_mut().take());
        if let Some(run) = hook {
            run();
        }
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
    /// public_key)` under [`DOMAIN_BOUND_ANCHOR_KEY_SHA512_TAG`].
    pub public_key_sha512: String,
}

impl BoundAnchorKey {
    /// Derive a canonical [`BoundAnchorKey`] fingerprint from a [`TrustedComponentKey`].
    ///
    /// Computes SHA-512 over
    /// `(DOMAIN_BOUND_ANCHOR_KEY_SHA512_TAG || u64_be(algorithm.len()) || algorithm || u64_be(key_id.len()) || key_id || public_key)`.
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
        let digest = try_sha512_domain_parts(
            DOMAIN_BOUND_ANCHOR_KEY_SHA512_TAG,
            &[
                &alg_len,
                key.algorithm.as_bytes(),
                &kid_len,
                key.key_id.as_bytes(),
                &key.public_key,
            ],
        )
        .map_err(|_| {
            ApproverError::CorruptPrincipalBinding("failed to hash bound anchor public key")
        })?;
        Ok(Self {
            algorithm: key.algorithm.clone(),
            key_id: key.key_id.clone(),
            public_key_sha512: digest.to_hex(),
        })
    }

    pub(super) fn validate(&self) -> Result<(), ApproverError> {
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

    pub(super) fn to_json_value(&self) -> JsonValue {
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

/// Cryptographic fingerprint of a governance component key bound to an authority principal for
/// persistent governance-key separation enforcement.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct BoundGovernanceKey {
    /// Component signature algorithm identifier (for example `ed25519`, `ml-dsa-65`).
    pub algorithm: String,
    /// Component key identifier.
    pub key_id: String,
    /// Lowercase hexadecimal domain-tagged SHA-512 fingerprint binding `(algorithm, key_id,
    /// public_key)` under [`DOMAIN_BOUND_GOVERNANCE_KEY_SHA512_TAG`].
    pub public_key_sha512: String,
}

impl BoundGovernanceKey {
    /// Derive a canonical [`BoundGovernanceKey`] fingerprint from a [`TrustedComponentKey`].
    ///
    /// Computes SHA-512 over
    /// `(DOMAIN_BOUND_GOVERNANCE_KEY_SHA512_TAG || u64_be(algorithm.len()) || algorithm || u64_be(key_id.len()) || key_id || public_key)`.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::CorruptPrincipalBinding`] if `algorithm`, `key_id`, or `public_key`
    /// is empty or digest calculation fails.
    pub fn from_trusted_key(key: &TrustedComponentKey) -> Result<Self, ApproverError> {
        if key.algorithm.is_empty() || key.key_id.is_empty() || key.public_key.is_empty() {
            return Err(ApproverError::CorruptPrincipalBinding(
                "bound governance key algorithm, key_id, and public_key must not be empty",
            ));
        }
        let alg_len = (key.algorithm.len() as u64).to_be_bytes();
        let kid_len = (key.key_id.len() as u64).to_be_bytes();
        let digest = try_sha512_domain_parts(
            DOMAIN_BOUND_GOVERNANCE_KEY_SHA512_TAG,
            &[
                &alg_len,
                key.algorithm.as_bytes(),
                &kid_len,
                key.key_id.as_bytes(),
                &key.public_key,
            ],
        )
        .map_err(|_| {
            ApproverError::CorruptPrincipalBinding("failed to hash bound governance public key")
        })?;
        Ok(Self {
            algorithm: key.algorithm.clone(),
            key_id: key.key_id.clone(),
            public_key_sha512: digest.to_hex(),
        })
    }

    pub(super) fn validate(&self) -> Result<(), ApproverError> {
        if self.algorithm.is_empty() || self.key_id.is_empty() {
            return Err(ApproverError::CorruptPrincipalBinding(
                "bound governance key algorithm and key_id must not be empty",
            ));
        }
        if Sha512Digest::from_hex(&self.public_key_sha512).is_err() {
            return Err(ApproverError::CorruptPrincipalBinding(
                "bound governance key public_key_sha512 must be canonical 128-char lowercase hex",
            ));
        }
        Ok(())
    }

    pub(super) fn to_json_value(&self) -> JsonValue {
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

/// Persisted governance trust-root coordinate bound to an authority principal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoundGovernanceTrustRoot {
    /// Canonical SHA-512 digest over the governance trust-root keyset.
    pub keyset_digest: Sha512Digest,
    /// Monotonic governance trust-root epoch.
    pub root_epoch: u64,
}

impl BoundGovernanceTrustRoot {
    /// Construct a [`BoundGovernanceTrustRoot`] from a validated [`GovernanceTrustRootBinding`].
    #[must_use]
    pub const fn from_binding(binding: &GovernanceTrustRootBinding) -> Self {
        Self {
            keyset_digest: *binding.keyset_digest(),
            root_epoch: binding.root_epoch(),
        }
    }

    /// Return `true` iff `binding` matches this persisted governance trust root exactly.
    #[must_use]
    pub fn matches_binding(&self, binding: &GovernanceTrustRootBinding) -> bool {
        binding.keyset_digest() == &self.keyset_digest && binding.root_epoch() == self.root_epoch
    }

    pub(super) fn to_json_value(self) -> Result<JsonValue, ApproverError> {
        let root_epoch_i64 = i64::try_from(self.root_epoch).map_err(|_| {
            ApproverError::CorruptPrincipalBinding(
                "bound_governance_trust_root root_epoch exceeds MCJ-1 safe integer range",
            )
        })?;
        if root_epoch_i64 > MCJ1_MAX_SAFE_INT {
            return Err(ApproverError::CorruptPrincipalBinding(
                "bound_governance_trust_root root_epoch exceeds MCJ-1 safe integer range",
            ));
        }
        let mut obj = BTreeMap::new();
        obj.insert(
            String::from("keyset_digest"),
            JsonValue::String(self.keyset_digest.to_hex()),
        );
        obj.insert(String::from("root_epoch"), JsonValue::Int(root_epoch_i64));
        Ok(JsonValue::Object(obj))
    }

    pub(super) fn from_json_value(value: &JsonValue) -> Result<Option<Self>, ApproverError> {
        match value {
            JsonValue::Null => Ok(None),
            JsonValue::Object(obj) => {
                if obj.len() != 2 {
                    return Err(ApproverError::CorruptPrincipalBinding(
                        "bound_governance_trust_root must have exactly keyset_digest and root_epoch",
                    ));
                }
                let Some(JsonValue::String(digest_hex)) = obj.get("keyset_digest") else {
                    return Err(ApproverError::CorruptPrincipalBinding(
                        "bound_governance_trust_root missing keyset_digest string",
                    ));
                };
                let keyset_digest = Sha512Digest::from_hex(digest_hex).map_err(|_| {
                    ApproverError::CorruptPrincipalBinding(
                        "bound_governance_trust_root keyset_digest must be canonical 128-char lowercase hex",
                    )
                })?;
                let Some(JsonValue::Int(epoch_i64)) = obj.get("root_epoch") else {
                    return Err(ApproverError::CorruptPrincipalBinding(
                        "bound_governance_trust_root missing integer root_epoch",
                    ));
                };
                if *epoch_i64 < 0 || *epoch_i64 > MCJ1_MAX_SAFE_INT {
                    return Err(ApproverError::CorruptPrincipalBinding(
                        "bound_governance_trust_root root_epoch must be a non-negative MCJ-1 safe integer",
                    ));
                }
                let root_epoch = u64::try_from(*epoch_i64).map_err(|_| {
                    ApproverError::CorruptPrincipalBinding(
                        "bound_governance_trust_root root_epoch must be a non-negative integer",
                    )
                })?;
                Ok(Some(Self {
                    keyset_digest,
                    root_epoch,
                }))
            }
            _ => Err(ApproverError::CorruptPrincipalBinding(
                "bound_governance_trust_root must be null or a JSON object",
            )),
        }
    }
}

/// Persisted checkpoint trust-coordinate and key-set epoch bounds bound to an authority
/// principal.
///
/// Enforces strict pinning of `(trust_root_id, role_id)` (both non-zero and within canonical
/// MCJ-1 safe integers) and a finite, non-inverted inclusive `key_set_epoch` interval
/// `key_set_epoch_min..=key_set_epoch_max` (also within canonical MCJ-1 safe integers, strictly
/// rejecting unbounded `u64::MAX` ceilings).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoundCheckpointPolicy {
    /// Expected non-zero `trust_root_id` in every verified checkpoint record.
    pub trust_root_id: u64,
    /// Expected non-zero `role_id` in every verified checkpoint record.
    pub role_id: u64,
    /// Inclusive lower bound on `key_set_epoch` in every verified checkpoint record.
    pub key_set_epoch_min: u64,
    /// Inclusive upper bound on `key_set_epoch` in every verified checkpoint record.
    pub key_set_epoch_max: u64,
}

impl BoundCheckpointPolicy {
    pub(super) const MAX_SAFE_U64: u64 = MCJ1_MAX_SAFE_INT.cast_unsigned();

    /// Construct and validate a [`BoundCheckpointPolicy`].
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::InvalidCheckpointPolicy`] if `trust_root_id == 0`, `role_id == 0`,
    /// `key_set_epoch_min > key_set_epoch_max`, or any coordinate exceeds the canonical MCJ-1 safe
    /// integer ceiling (`2^53 - 1`).
    pub fn new(
        trust_root_id: u64,
        role_id: u64,
        key_set_epoch_min: u64,
        key_set_epoch_max: u64,
    ) -> Result<Self, ApproverError> {
        let policy = Self {
            trust_root_id,
            role_id,
            key_set_epoch_min,
            key_set_epoch_max,
        };
        policy.validate()?;
        Ok(policy)
    }

    /// Construct a [`BoundCheckpointPolicy`] from runtime [`CheckpointTrustPolicy`] and
    /// [`KeySetEpochPolicy`] values, failing closed on `ConsistentChainOnly`, zero coordinates,
    /// inverted ranges, or unbounded (`> 2^53 - 1`, including `u64::MAX`) epoch ceilings.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::InvalidCheckpointPolicy`] when either policy is unpinned,
    /// inverted, zero, or unbounded.
    pub fn from_policies(
        checkpoint_trust_policy: CheckpointTrustPolicy,
        key_set_epoch_policy: KeySetEpochPolicy,
    ) -> Result<Self, ApproverError> {
        let binding = match checkpoint_trust_policy {
            CheckpointTrustPolicy::Pinned(binding) => binding,
            CheckpointTrustPolicy::ConsistentChainOnly => {
                return Err(ApproverError::InvalidCheckpointPolicy(
                    "checkpoint trust policy must be Pinned(trust_root_id, role_id); ConsistentChainOnly is refused",
                ));
            }
        };
        let (key_set_epoch_min, key_set_epoch_max) = match key_set_epoch_policy {
            KeySetEpochPolicy::Exact(epoch) => (epoch, epoch),
            KeySetEpochPolicy::Range {
                min_epoch,
                max_epoch,
            } => (min_epoch, max_epoch),
        };
        Self::new(
            binding.trust_root_id,
            binding.role_id,
            key_set_epoch_min,
            key_set_epoch_max,
        )
    }

    /// Validate that coordinates are non-zero, epoch bounds are non-inverted, and all fields fit
    /// within canonical MCJ-1 safe integers.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::InvalidCheckpointPolicy`] if any invariant is violated.
    pub const fn validate(self) -> Result<(), ApproverError> {
        if self.trust_root_id == 0 || self.role_id == 0 {
            return Err(ApproverError::InvalidCheckpointPolicy(
                "pinned checkpoint trust_root_id and role_id must be non-zero",
            ));
        }
        if self.trust_root_id > Self::MAX_SAFE_U64 || self.role_id > Self::MAX_SAFE_U64 {
            return Err(ApproverError::InvalidCheckpointPolicy(
                "checkpoint trust_root_id and role_id must fit within MCJ-1 safe integers",
            ));
        }
        if self.key_set_epoch_min > self.key_set_epoch_max {
            return Err(ApproverError::InvalidCheckpointPolicy(
                "key_set_epoch_min must not exceed key_set_epoch_max",
            ));
        }
        if self.key_set_epoch_max > Self::MAX_SAFE_U64 {
            return Err(ApproverError::InvalidCheckpointPolicy(
                "key_set_epoch_max must be finite and within MCJ-1 safe integers",
            ));
        }
        Ok(())
    }

    /// Return the pinned [`CheckpointTrustPolicy`] enforced by this binding.
    #[must_use]
    pub const fn checkpoint_trust_policy(self) -> CheckpointTrustPolicy {
        CheckpointTrustPolicy::Pinned(CheckpointTrustBinding {
            trust_root_id: self.trust_root_id,
            role_id: self.role_id,
        })
    }

    /// Return the bounded [`KeySetEpochPolicy`] enforced by this binding (`Exact` when
    /// `key_set_epoch_min == key_set_epoch_max`, otherwise bounded `Range`).
    #[must_use]
    pub const fn key_set_epoch_policy(self) -> KeySetEpochPolicy {
        if self.key_set_epoch_min == self.key_set_epoch_max {
            KeySetEpochPolicy::Exact(self.key_set_epoch_min)
        } else {
            KeySetEpochPolicy::Range {
                min_epoch: self.key_set_epoch_min,
                max_epoch: self.key_set_epoch_max,
            }
        }
    }

    pub(super) fn to_json_value(self) -> Result<JsonValue, ApproverError> {
        self.validate()?;
        let to_i64 = |v: u64| {
            i64::try_from(v).map_err(|_| {
                ApproverError::CorruptPrincipalBinding(
                    "bound_checkpoint_policy field exceeds MCJ-1 safe integer range",
                )
            })
        };
        let mut obj = BTreeMap::new();
        obj.insert(
            String::from("key_set_epoch_max"),
            JsonValue::Int(to_i64(self.key_set_epoch_max)?),
        );
        obj.insert(
            String::from("key_set_epoch_min"),
            JsonValue::Int(to_i64(self.key_set_epoch_min)?),
        );
        obj.insert(
            String::from("role_id"),
            JsonValue::Int(to_i64(self.role_id)?),
        );
        obj.insert(
            String::from("trust_root_id"),
            JsonValue::Int(to_i64(self.trust_root_id)?),
        );
        Ok(JsonValue::Object(obj))
    }

    pub(super) fn from_json_value(value: &JsonValue) -> Result<Self, ApproverError> {
        let JsonValue::Object(obj) = value else {
            return Err(ApproverError::CorruptPrincipalBinding(
                "bound_checkpoint_policy must be a JSON object",
            ));
        };
        if obj.len() != 4 {
            return Err(ApproverError::CorruptPrincipalBinding(
                "bound_checkpoint_policy must have exactly trust_root_id, role_id, key_set_epoch_min, and key_set_epoch_max",
            ));
        }
        let read_u64 = |key: &str| -> Result<u64, ApproverError> {
            let Some(JsonValue::Int(raw)) = obj.get(key) else {
                return Err(ApproverError::CorruptPrincipalBinding(
                    "bound_checkpoint_policy missing integer field",
                ));
            };
            let value = u64::try_from(*raw).map_err(|_| {
                ApproverError::CorruptPrincipalBinding(
                    "bound_checkpoint_policy integer field out of MCJ-1 safe range",
                )
            })?;
            if value > Self::MAX_SAFE_U64 {
                return Err(ApproverError::CorruptPrincipalBinding(
                    "bound_checkpoint_policy integer field out of MCJ-1 safe range",
                ));
            }
            Ok(value)
        };
        let policy = Self {
            trust_root_id: read_u64("trust_root_id")?,
            role_id: read_u64("role_id")?,
            key_set_epoch_min: read_u64("key_set_epoch_min")?,
            key_set_epoch_max: read_u64("key_set_epoch_max")?,
        };
        policy.validate().map_err(|_| {
            ApproverError::CorruptPrincipalBinding(
                "bound_checkpoint_policy contains zero trust coordinate or inverted epoch range",
            )
        })?;
        Ok(policy)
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
    pub(super) governance_separation_enforced: bool,
    bound_epoch_anchor_keys: BTreeMap<u64, BTreeSet<BoundAnchorKey>>,
    bound_governance_keys: BTreeSet<BoundGovernanceKey>,
    bound_governance_trust_root: Option<BoundGovernanceTrustRoot>,
    bound_profile: Option<CryptoProfile>,
    bound_suite: Option<SignatureSuite>,
    bound_profile_epoch: u64,
    bound_observed_assurance_label: Option<AssuranceLabel>,
    bound_checkpoint_policy: Option<BoundCheckpointPolicy>,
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
            bound_epoch_anchor_keys: BTreeMap::new(),
            bound_governance_keys: BTreeSet::new(),
            bound_governance_trust_root: None,
            bound_profile: None,
            bound_suite: None,
            bound_profile_epoch: 0,
            bound_observed_assurance_label: None,
            bound_checkpoint_policy: None,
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
            bound_epoch_anchor_keys: BTreeMap::new(),
            bound_governance_keys: BTreeSet::new(),
            bound_governance_trust_root: None,
            bound_profile: None,
            bound_suite: None,
            bound_profile_epoch: 0,
            bound_observed_assurance_label: None,
            bound_checkpoint_policy: None,
        }
    }

    /// Record an explicit bootstrap posture allowing empty governance keys during initialization
    /// and subsequent verification against this anchor directory.
    ///
    /// Gated behind the non-default `bootstrap-empty-governance` feature (and `cfg(test)`) so
    /// default production builds cannot disable governance key separation. Once persisted in
    /// `.munio-approver-principal`, this posture is immutable and cannot be flipped on
    /// re-initialization.
    #[cfg(any(test, feature = "bootstrap-empty-governance"))]
    #[must_use]
    pub const fn with_bootstrap_allow_empty_governance_keys(mut self) -> Self {
        self.governance_separation_enforced = false;
        self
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

    /// Bind an explicit cryptographic profile epoch to this authority principal.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::CorruptPrincipalBinding`] if `profile_epoch` exceeds the
    /// canonical MCJ-1 safe integer ceiling (`2^53 - 1`).
    pub fn with_bound_profile_epoch(mut self, profile_epoch: u64) -> Result<Self, ApproverError> {
        if profile_epoch > BoundCheckpointPolicy::MAX_SAFE_U64 {
            return Err(ApproverError::CorruptPrincipalBinding(
                "bound_profile_epoch exceeds MCJ-1 safe integer range",
            ));
        }
        self.bound_profile_epoch = profile_epoch;
        Ok(self)
    }

    /// Bind an explicit optional observed assurance label to this authority principal.
    #[must_use]
    pub const fn with_bound_observed_assurance_label(
        mut self,
        label: Option<AssuranceLabel>,
    ) -> Self {
        self.bound_observed_assurance_label = label;
        self
    }

    /// Bind explicit non-empty per-epoch [`BoundAnchorKey`] fingerprint sets to this authority
    /// principal (single-epoch configurations pass one epoch entry).
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::CorruptPrincipalBinding`] if `epoch_keys` is empty, if any epoch
    /// exceeds MCJ-1 safe integer range, duplicate epochs are supplied, or any epoch key set is
    /// empty, malformed, or contains duplicate `(algorithm, key_id)` pairs.
    pub fn with_bound_epoch_anchor_keys(
        mut self,
        epoch_keys: impl IntoIterator<Item = (u64, Vec<BoundAnchorKey>)>,
    ) -> Result<Self, ApproverError> {
        let mut bound_map = BTreeMap::new();
        for (epoch, keys) in epoch_keys {
            if epoch > BoundCheckpointPolicy::MAX_SAFE_U64 {
                return Err(ApproverError::CorruptPrincipalBinding(
                    "bound_epoch_anchor_keys epoch exceeds MCJ-1 safe integer range",
                ));
            }
            let key_set = validate_bound_anchor_key_set(keys)?;
            if bound_map.insert(epoch, key_set).is_some() {
                return Err(ApproverError::CorruptPrincipalBinding(
                    "bound_epoch_anchor_keys contains duplicate key_set_epoch",
                ));
            }
        }
        if bound_map.is_empty() {
            return Err(ApproverError::CorruptPrincipalBinding(
                "bound_epoch_anchor_keys must not be empty",
            ));
        }
        self.bound_epoch_anchor_keys = bound_map;
        Ok(self)
    }

    /// Derive and bind per-epoch [`BoundAnchorKey`] fingerprint sets from [`EpochTrustedKeys`].
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::CorruptPrincipalBinding`] if any epoch or key entry is invalid or
    /// duplicated.
    pub fn with_bound_epoch_trusted_keys(
        self,
        epoch_keys: &[EpochTrustedKeys],
    ) -> Result<Self, ApproverError> {
        let mut derived = Vec::with_capacity(epoch_keys.len());
        for entry in epoch_keys {
            let mut bound = Vec::with_capacity(entry.trusted_keys.len());
            for key in &entry.trusted_keys {
                bound.push(BoundAnchorKey::from_trusted_key(key)?);
            }
            derived.push((entry.key_set_epoch, bound));
        }
        self.with_bound_epoch_anchor_keys(derived)
    }

    /// Bind an explicit set of [`BoundGovernanceKey`] fingerprints to this authority principal.
    ///
    /// Identical `(algorithm, key_id, public_key_sha512)` entries are deduplicated; conflicting
    /// fingerprints for the same `(algorithm, key_id)` fail closed. When
    /// `governance_separation_enforced` is `true`, `keys` must be non-empty.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::CorruptPrincipalBinding`] if any key is invalid, conflicting
    /// duplicate `(algorithm, key_id)` pairs are supplied, or `keys` is empty while governance
    /// separation is enforced.
    pub fn with_bound_governance_keys(
        mut self,
        keys: impl IntoIterator<Item = BoundGovernanceKey>,
    ) -> Result<Self, ApproverError> {
        let mut bound = BTreeSet::new();
        let mut seen_ids: BTreeMap<(String, String), String> = BTreeMap::new();
        for key in keys {
            key.validate()?;
            let id = (key.algorithm.clone(), key.key_id.clone());
            if let Some(prev_hash) = seen_ids.get(&id) {
                if prev_hash != &key.public_key_sha512 {
                    return Err(ApproverError::CorruptPrincipalBinding(
                        "bound_governance_keys contains conflicting fingerprints for duplicate (algorithm, key_id)",
                    ));
                }
                continue;
            }
            seen_ids.insert(id, key.public_key_sha512.clone());
            bound.insert(key);
        }
        if self.governance_separation_enforced && bound.is_empty() {
            return Err(ApproverError::CorruptPrincipalBinding(
                "bound_governance_keys must not be empty when governance separation is enforced",
            ));
        }
        self.bound_governance_keys = bound;
        Ok(self)
    }

    /// Derive and bind [`BoundGovernanceKey`] fingerprints from trusted governance component keys.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::CorruptPrincipalBinding`] if any key is invalid, conflicting
    /// duplicates are supplied, or `keys` is empty while governance separation is enforced.
    pub fn with_bound_trusted_governance_keys(
        self,
        keys: &[TrustedComponentKey],
    ) -> Result<Self, ApproverError> {
        let mut bound = Vec::with_capacity(keys.len());
        for key in keys {
            bound.push(BoundGovernanceKey::from_trusted_key(key)?);
        }
        self.with_bound_governance_keys(bound)
    }

    /// Bind an explicit [`BoundGovernanceTrustRoot`] coordinate to this authority principal.
    #[must_use]
    pub const fn with_bound_governance_trust_root(
        mut self,
        trust_root: BoundGovernanceTrustRoot,
    ) -> Self {
        self.bound_governance_trust_root = Some(trust_root);
        self
    }

    /// Bind an explicit pinned [`BoundCheckpointPolicy`] (`trust_root_id`, `role_id`, and finite
    /// `key_set_epoch` bounds) to this authority principal.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::InvalidCheckpointPolicy`] if `policy` fails validation.
    pub fn with_bound_checkpoint_policy(
        mut self,
        policy: BoundCheckpointPolicy,
    ) -> Result<Self, ApproverError> {
        policy.validate()?;
        self.bound_checkpoint_policy = Some(policy);
        Ok(self)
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

    /// Return the canonical per-epoch anchor key fingerprints bound to this authority principal.
    #[must_use]
    pub const fn bound_epoch_anchor_keys(&self) -> &BTreeMap<u64, BTreeSet<BoundAnchorKey>> {
        &self.bound_epoch_anchor_keys
    }

    /// Return the canonical set of governance key fingerprints bound to this authority principal.
    #[must_use]
    pub const fn bound_governance_keys(&self) -> &BTreeSet<BoundGovernanceKey> {
        &self.bound_governance_keys
    }

    /// Return the governance trust root bound to this authority principal, if configured.
    #[must_use]
    pub const fn bound_governance_trust_root(&self) -> Option<&BoundGovernanceTrustRoot> {
        self.bound_governance_trust_root.as_ref()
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

    /// Return the cryptographic profile epoch bound to this authority principal.
    #[must_use]
    pub const fn bound_profile_epoch(&self) -> u64 {
        self.bound_profile_epoch
    }

    /// Return the optional observed assurance label bound to this authority principal.
    #[must_use]
    pub const fn bound_observed_assurance_label(&self) -> Option<AssuranceLabel> {
        self.bound_observed_assurance_label
    }

    /// Return the checkpoint trust-coordinate and key-set epoch policy bound to this authority
    /// principal, if configured.
    #[must_use]
    pub const fn bound_checkpoint_policy(&self) -> Option<BoundCheckpointPolicy> {
        self.bound_checkpoint_policy
    }

    /// Verify that `policy` exactly matches the checkpoint policy bound to this authority
    /// principal.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::UnboundCheckpointPolicy`] if this principal has no bound
    /// checkpoint policy, [`ApproverError::InvalidCheckpointPolicy`] if `policy` is invalid, or
    /// [`ApproverError::TrustConfigCheckpointPolicyMismatch`] if `policy` differs from the bound
    /// policy.
    pub fn verify_checkpoint_policy(
        &self,
        policy: BoundCheckpointPolicy,
    ) -> Result<(), ApproverError> {
        let Some(bound) = self.bound_checkpoint_policy else {
            return Err(ApproverError::UnboundCheckpointPolicy);
        };
        policy.validate()?;
        if bound != policy {
            return Err(ApproverError::TrustConfigCheckpointPolicyMismatch {
                bound,
                supplied: policy,
            });
        }
        Ok(())
    }

    /// Verify that runtime `(checkpoint_trust_policy, key_set_epoch_policy)` are strictly pinned
    /// and bounded and match the checkpoint policy bound to this authority principal.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::InvalidCheckpointPolicy`],
    /// [`ApproverError::UnboundCheckpointPolicy`], or
    /// [`ApproverError::TrustConfigCheckpointPolicyMismatch`].
    pub fn verify_checkpoint_policies(
        &self,
        checkpoint_trust_policy: CheckpointTrustPolicy,
        key_set_epoch_policy: KeySetEpochPolicy,
    ) -> Result<(), ApproverError> {
        let supplied =
            BoundCheckpointPolicy::from_policies(checkpoint_trust_policy, key_set_epoch_policy)?;
        self.verify_checkpoint_policy(supplied)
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

    /// Verify that `(profile_epoch, observed_assurance_label)` exactly match the values bound to
    /// this authority principal.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::TrustConfigProfileEpochMismatch`] or
    /// [`ApproverError::TrustConfigAssuranceLabelMismatch`] on any discrepancy.
    pub const fn verify_profile_epoch_and_assurance_label(
        &self,
        profile_epoch: u64,
        observed_assurance_label: Option<AssuranceLabel>,
    ) -> Result<(), ApproverError> {
        if self.bound_profile_epoch != profile_epoch {
            return Err(ApproverError::TrustConfigProfileEpochMismatch {
                bound: self.bound_profile_epoch,
                supplied: profile_epoch,
            });
        }
        match (
            self.bound_observed_assurance_label,
            observed_assurance_label,
        ) {
            (None, None) => Ok(()),
            (Some(a), Some(b)) if a as u8 == b as u8 => Ok(()),
            _ => Err(ApproverError::TrustConfigAssuranceLabelMismatch {
                bound: self.bound_observed_assurance_label,
                supplied: observed_assurance_label,
            }),
        }
    }

    /// Verify that `epoch_keys` exactly match the per-epoch anchor key bindings on this authority
    /// principal.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::UnboundAnchorKeys`] if this policy has no bound per-epoch anchor
    /// keys, [`ApproverError::CorruptPrincipalBinding`] if any epoch or key entry is malformed or
    /// duplicated, or [`ApproverError::TrustConfigKeyMismatch`] if the derived per-epoch
    /// fingerprint map differs from [`Self::bound_epoch_anchor_keys`].
    pub fn verify_epoch_trusted_keys(
        &self,
        epoch_keys: &[EpochTrustedKeys],
    ) -> Result<(), ApproverError> {
        if self.bound_epoch_anchor_keys.is_empty() {
            return Err(ApproverError::UnboundAnchorKeys);
        }
        let mut supplied = BTreeMap::new();
        for entry in epoch_keys {
            if entry.key_set_epoch > BoundCheckpointPolicy::MAX_SAFE_U64 {
                return Err(ApproverError::CorruptPrincipalBinding(
                    "bound_epoch_anchor_keys epoch exceeds MCJ-1 safe integer range",
                ));
            }
            let mut keys = Vec::with_capacity(entry.trusted_keys.len());
            for key in &entry.trusted_keys {
                keys.push(BoundAnchorKey::from_trusted_key(key)?);
            }
            let key_set = validate_bound_anchor_key_set(keys)?;
            if supplied.insert(entry.key_set_epoch, key_set).is_some() {
                return Err(ApproverError::CorruptPrincipalBinding(
                    "bound_epoch_anchor_keys contains duplicate key_set_epoch",
                ));
            }
        }
        if supplied != self.bound_epoch_anchor_keys {
            return Err(ApproverError::TrustConfigKeyMismatch);
        }
        Ok(())
    }

    /// Verify that `governance_keys` exactly match the governance keys bound to this authority
    /// principal.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::UnboundGovernanceKeys`] if governance separation is enforced and
    /// no governance keys are bound, [`ApproverError::CorruptPrincipalBinding`] if any supplied
    /// key is malformed or conflicting, or [`ApproverError::TrustConfigGovernanceKeyMismatch`] if
    /// the derived fingerprint set differs from [`Self::bound_governance_keys`].
    pub fn verify_governance_keys(
        &self,
        governance_keys: &[TrustedComponentKey],
    ) -> Result<(), ApproverError> {
        if self.governance_separation_enforced && self.bound_governance_keys.is_empty() {
            return Err(ApproverError::UnboundGovernanceKeys);
        }
        let mut supplied = BTreeSet::new();
        let mut seen_ids: BTreeMap<(String, String), String> = BTreeMap::new();
        for key in governance_keys {
            let bound = BoundGovernanceKey::from_trusted_key(key)?;
            let id = (bound.algorithm.clone(), bound.key_id.clone());
            if let Some(prev_hash) = seen_ids.get(&id) {
                if prev_hash != &bound.public_key_sha512 {
                    return Err(ApproverError::CorruptPrincipalBinding(
                        "governance_keys contains conflicting fingerprints for duplicate (algorithm, key_id)",
                    ));
                }
                continue;
            }
            seen_ids.insert(id, bound.public_key_sha512.clone());
            supplied.insert(bound);
        }
        if supplied != self.bound_governance_keys {
            return Err(ApproverError::TrustConfigGovernanceKeyMismatch);
        }
        Ok(())
    }

    /// Verify that `trust_root` matches the governance trust root bound to this authority
    /// principal.
    ///
    /// When `governance_separation_enforced` is `true`, both the bound and supplied governance
    /// trust roots must be `Some` and have identical `keyset_digest` and `root_epoch`. Omitting
    /// both roots (`None`, `None`) is permitted only in an explicitly authorized bootstrap
    /// posture (`governance_separation_enforced == false`).
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::UnboundGovernanceTrustRoot`] when governance separation is
    /// enforced and both bound and supplied roots are absent, or
    /// [`ApproverError::TrustConfigGovernanceTrustRootMismatch`] on any other discrepancy.
    pub fn verify_governance_trust_root(
        &self,
        trust_root: Option<&GovernanceTrustRootBinding>,
    ) -> Result<(), ApproverError> {
        match (&self.bound_governance_trust_root, trust_root) {
            (None, None) if !self.governance_separation_enforced => Ok(()),
            (None, None) => Err(ApproverError::UnboundGovernanceTrustRoot),
            (Some(bound), Some(supplied)) if bound.matches_binding(supplied) => Ok(()),
            _ => Err(ApproverError::TrustConfigGovernanceTrustRootMismatch),
        }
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

pub(super) fn map_guard_error(err: TrustAnchorError) -> ApproverError {
    match err {
        TrustAnchorError::CorruptLog(msg) | TrustAnchorError::HardLinkedEntry(msg) => {
            ApproverError::CorruptPrincipalBinding(msg)
        }
        TrustAnchorError::Io(msg) => ApproverError::Io(msg),
        other => ApproverError::TrustAnchor(other),
    }
}

pub(super) fn map_dir_custody_error(err: TrustAnchorError) -> ApproverError {
    match err {
        TrustAnchorError::Io(msg) => ApproverError::Io(msg),
        other => ApproverError::TrustAnchor(other),
    }
}

pub(super) fn map_trust_config_guard_error(err: TrustAnchorError) -> ApproverError {
    match err {
        TrustAnchorError::CorruptLog(msg) | TrustAnchorError::HardLinkedEntry(msg) => {
            ApproverError::InvalidTrustConfig(msg)
        }
        TrustAnchorError::Io(msg) => ApproverError::Io(msg),
        other => ApproverError::TrustAnchor(other),
    }
}

pub(super) fn is_approver_principal_temp_filename(name: &str) -> bool {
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

pub(super) fn is_valid_owned_principal_staging_stat(st: &ChildStat, euid: u32) -> bool {
    st.is_file
        && !st.is_symlink
        && st.uid == euid
        && (st.mode & FORBIDDEN_FILE_GROUP_OTHER_MASK) == 0
}

pub(super) fn validate_bound_anchor_key_set(
    keys: impl IntoIterator<Item = BoundAnchorKey>,
) -> Result<BTreeSet<BoundAnchorKey>, ApproverError> {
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
    Ok(bound)
}

pub(super) fn validate_epoch_anchor_keys_against_checkpoint_policy(
    epoch_keys: &BTreeMap<u64, BTreeSet<BoundAnchorKey>>,
    checkpoint_policy: BoundCheckpointPolicy,
) -> Result<(), ApproverError> {
    if epoch_keys.is_empty() {
        return Err(ApproverError::CorruptPrincipalBinding(
            "bound_epoch_anchor_keys must not be empty",
        ));
    }
    for (&epoch, keys) in epoch_keys {
        if epoch < checkpoint_policy.key_set_epoch_min
            || epoch > checkpoint_policy.key_set_epoch_max
        {
            return Err(ApproverError::CorruptPrincipalBinding(
                "bound_epoch_anchor_keys epoch falls outside bound_checkpoint_policy range",
            ));
        }
        if keys.is_empty() {
            return Err(ApproverError::CorruptPrincipalBinding(
                "bound_epoch_anchor_keys entry must contain at least one key",
            ));
        }
    }
    Ok(())
}

pub(super) fn bound_epoch_anchor_keys_to_json(
    epoch_keys: &BTreeMap<u64, BTreeSet<BoundAnchorKey>>,
) -> Result<JsonValue, ApproverError> {
    let mut out = Vec::with_capacity(epoch_keys.len());
    for (&epoch, keys) in epoch_keys {
        let epoch_i64 = i64::try_from(epoch).map_err(|_| {
            ApproverError::CorruptPrincipalBinding(
                "bound_epoch_anchor_keys epoch exceeds MCJ-1 safe integer range",
            )
        })?;
        if epoch > BoundCheckpointPolicy::MAX_SAFE_U64 {
            return Err(ApproverError::CorruptPrincipalBinding(
                "bound_epoch_anchor_keys epoch exceeds MCJ-1 safe integer range",
            ));
        }
        let mut obj = BTreeMap::new();
        obj.insert(String::from("key_set_epoch"), JsonValue::Int(epoch_i64));
        obj.insert(
            String::from("trusted_keys"),
            JsonValue::Array(keys.iter().map(BoundAnchorKey::to_json_value).collect()),
        );
        out.push(JsonValue::Object(obj));
    }
    Ok(JsonValue::Array(out))
}

pub(super) fn count_matching_principal_staging_aliases(
    root_dir: TrustedDirReadHandle<'_>,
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

enum PrelockValidation {
    Valid,
    RevalidateOnce,
}

fn validate_prelock_principal_entry(
    existing_dir: &TrustedDirHandle,
    st: &ChildStat,
) -> Result<PrelockValidation, ApproverError> {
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
        return Ok(PrelockValidation::Valid);
    }
    let euid = current_effective_uid().map_err(map_guard_error)?;
    if !is_valid_owned_principal_staging_stat(st, euid) {
        return Err(ApproverError::CorruptPrincipalBinding(
            "hard-linked file refused inside anchor directory",
        ));
    }
    #[cfg(all(test, unix))]
    principal_fault_injection::run_before_prelock_alias_scan();
    let recoverable_aliases =
        count_matching_principal_staging_aliases(existing_dir.as_read_handle(), st, euid)?;
    if recoverable_aliases == st.nlink - 1 {
        return Ok(PrelockValidation::Valid);
    }
    Ok(PrelockValidation::RevalidateOnce)
}

pub(super) fn validate_prelock_principal_state(
    existing_dir: &TrustedDirHandle,
) -> Result<(), ApproverError> {
    let Some(first) = existing_dir
        .stat_child(APPROVER_PRINCIPAL_FILE)
        .map_err(map_guard_error)?
    else {
        return Ok(());
    };
    match validate_prelock_principal_entry(existing_dir, &first)? {
        PrelockValidation::Valid => Ok(()),
        // A concurrent writer may unlink its staging alias between our `stat_child` and the
        // directory scan. Re-stat once before failing closed so a transient `nlink == 2 -> 1`
        // (or removal) transition is not misclassified as an external hard link.
        PrelockValidation::RevalidateOnce => {
            let Some(refreshed) = existing_dir
                .stat_child(APPROVER_PRINCIPAL_FILE)
                .map_err(map_guard_error)?
            else {
                return Ok(());
            };
            if matches!(
                validate_prelock_principal_entry(existing_dir, &refreshed)?,
                PrelockValidation::Valid
            ) {
                Ok(())
            } else {
                Err(ApproverError::CorruptPrincipalBinding(
                    "hard-linked file refused inside anchor directory",
                ))
            }
        }
    }
}

pub(super) fn recover_interrupted_principal_staging(
    root_dir: &TrustedDirHandle,
) -> Result<(), ApproverError> {
    root_dir.verify_self().map_err(map_dir_custody_error)?;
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

pub(super) fn attach_approver_cleanup_error(
    primary: ApproverError,
    cleanup_err: &TrustAnchorError,
) -> ApproverError {
    ApproverError::Io(format!("{primary} (staging cleanup failed: {cleanup_err})"))
}

pub(super) fn outcome_uncertain_after_link(detail: impl fmt::Display) -> ApproverError {
    ApproverError::OutcomeUncertain(format!(
        "principal binding may already be committed on disk ({detail}); retry `munio-approve anchor init` with identical arguments to verify and complete initialization"
    ))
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
/// Once `link_child_no_replace` commits the new binding (`installed == true`), any subsequent
/// directory sync, staging unlink, or post-install stat I/O error fails closed with
/// [`ApproverError::OutcomeUncertain`] so operators retry `munio-approve anchor init` idempotently
/// rather than assuming the binding was not written.
///
/// Returns `Ok(true)` if the new file was installed, or `Ok(false)` if
/// [`APPROVER_PRINCIPAL_FILE`] already existed.
pub(super) fn install_principal_file_no_replace(
    root_dir: &TrustedDirHandle,
    bytes: &[u8],
) -> Result<bool, ApproverError> {
    install_principal_file_no_replace_inner(root_dir, bytes, &STAGE_SEQ)
}

#[cfg(all(test, unix))]
pub(super) fn install_principal_file_no_replace_with_seq(
    root_dir: &TrustedDirHandle,
    bytes: &[u8],
    seq_counter: &AtomicU64,
) -> Result<bool, ApproverError> {
    install_principal_file_no_replace_inner(root_dir, bytes, seq_counter)
}

fn install_principal_file_no_replace_inner(
    root_dir: &TrustedDirHandle,
    bytes: &[u8],
    seq_counter: &AtomicU64,
) -> Result<bool, ApproverError> {
    root_dir.verify_self().map_err(map_dir_custody_error)?;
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
        let seq = seq_counter.fetch_add(1, Ordering::Relaxed);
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
        #[cfg(all(test, unix))]
        principal_fault_injection::run_before_link_install();
        root_dir
            .link_child_no_replace(&tmp_name, APPROVER_PRINCIPAL_FILE)
            .map_err(map_guard_error)
    })();
    let installed = match install_res {
        Ok(installed) => installed,
        Err(err) => {
            if let Err(cleanup_err) = root_dir.unlink_child(&tmp_name) {
                return Err(attach_approver_cleanup_error(err, &cleanup_err));
            }
            return Err(err);
        }
    };
    if installed && let Err(err) = root_dir.sync() {
        let mut detail = err.to_string();
        if let Err(cleanup_err) = root_dir.unlink_child(&tmp_name) {
            detail.push_str(&format!("; staging cleanup failed: {cleanup_err}"));
        }
        return Err(outcome_uncertain_after_link(detail));
    }
    #[cfg(all(test, unix))]
    if principal_fault_injection::take_fail_next_unlink() {
        return Err(if installed {
            outcome_uncertain_after_link("injected principal staging unlink failure")
        } else {
            ApproverError::Io(String::from("injected principal staging unlink failure"))
        });
    }
    let unlinked = match root_dir.unlink_child(&tmp_name) {
        Ok(unlinked) => unlinked,
        Err(err) => {
            return Err(if installed {
                outcome_uncertain_after_link(err)
            } else {
                map_guard_error(err)
            });
        }
    };
    if unlinked && let Err(err) = root_dir.sync() {
        return Err(if installed {
            outcome_uncertain_after_link(err)
        } else {
            map_guard_error(err)
        });
    }
    if installed {
        #[cfg(all(test, unix))]
        principal_fault_injection::run_before_post_install_stat();
        let st = match root_dir.stat_child(APPROVER_PRINCIPAL_FILE) {
            Ok(Some(st)) => st,
            Ok(None) => {
                return Err(outcome_uncertain_after_link(
                    "approver principal binding disappeared after installation",
                ));
            }
            Err(err) => return Err(outcome_uncertain_after_link(err)),
        };
        if st.nlink != 1 {
            return Err(outcome_uncertain_after_link(
                "hard-linked file refused inside anchor directory",
            ));
        }
    }
    Ok(installed)
}

pub(super) fn serialize_principal_policy(
    config: &ApproverPrincipalConfig,
) -> Result<Vec<u8>, ApproverError> {
    if config.bound_epoch_anchor_keys.is_empty() {
        return Err(ApproverError::UnboundAnchorKeys);
    }
    if config.governance_separation_enforced && config.bound_governance_keys.is_empty() {
        return Err(ApproverError::UnboundGovernanceKeys);
    }
    if config.governance_separation_enforced && config.bound_governance_trust_root.is_none() {
        return Err(ApproverError::UnboundGovernanceTrustRoot);
    }
    let (Some(profile), Some(suite)) = (config.bound_profile, config.bound_suite) else {
        return Err(ApproverError::UnboundCryptoPolicy);
    };
    let Some(checkpoint_policy) = config.bound_checkpoint_policy else {
        return Err(ApproverError::UnboundCheckpointPolicy);
    };
    checkpoint_policy.validate()?;
    validate_epoch_anchor_keys_against_checkpoint_policy(
        &config.bound_epoch_anchor_keys,
        checkpoint_policy,
    )?;
    if config.bound_profile_epoch > BoundCheckpointPolicy::MAX_SAFE_U64 {
        return Err(ApproverError::CorruptPrincipalBinding(
            "bound_profile_epoch exceeds MCJ-1 safe integer range",
        ));
    }
    let profile_epoch_i64 = i64::try_from(config.bound_profile_epoch).map_err(|_| {
        ApproverError::CorruptPrincipalBinding(
            "bound_profile_epoch exceeds MCJ-1 safe integer range",
        )
    })?;
    let mut map = BTreeMap::new();
    map.insert(
        String::from("allow_empty_excluded_principals"),
        JsonValue::Bool(config.allow_empty_excluded_principals),
    );
    map.insert(
        String::from("authority_principal"),
        JsonValue::String(config.authority_principal.as_str().to_owned()),
    );
    map.insert(
        String::from("bound_checkpoint_policy"),
        checkpoint_policy.to_json_value()?,
    );
    map.insert(
        String::from("bound_epoch_anchor_keys"),
        bound_epoch_anchor_keys_to_json(&config.bound_epoch_anchor_keys)?,
    );
    let bound_gov_keys = config
        .bound_governance_keys
        .iter()
        .map(BoundGovernanceKey::to_json_value)
        .collect();
    map.insert(
        String::from("bound_governance_keys"),
        JsonValue::Array(bound_gov_keys),
    );
    let bound_gov_root = match &config.bound_governance_trust_root {
        Some(root) => root.to_json_value()?,
        None => JsonValue::Null,
    };
    map.insert(String::from("bound_governance_trust_root"), bound_gov_root);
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
    let assurance_json = match config.bound_observed_assurance_label {
        Some(label) => JsonValue::String(String::from(label.as_str())),
        None => JsonValue::Null,
    };
    map.insert(String::from("observed_assurance_label"), assurance_json);
    map.insert(
        String::from("profile"),
        JsonValue::String(String::from(profile.as_str())),
    );
    map.insert(
        String::from("profile_epoch"),
        JsonValue::Int(profile_epoch_i64),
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
        return Err(ApproverError::InvalidTrustConfig(
            "approver principal binding exceeds maximum byte size",
        ));
    }
    Ok(encoded.into_bytes())
}

pub(super) fn parse_bound_governance_keys(
    entries: &[JsonValue],
) -> Result<Vec<BoundGovernanceKey>, ApproverError> {
    let mut out = Vec::with_capacity(entries.len());
    let mut seen_ids = BTreeSet::new();
    let mut prev: Option<BoundGovernanceKey> = None;
    for entry in entries {
        let JsonValue::Object(obj) = entry else {
            return Err(ApproverError::CorruptPrincipalBinding(
                "bound_governance_keys entries must be JSON objects",
            ));
        };
        if obj.len() != 3 {
            return Err(ApproverError::CorruptPrincipalBinding(
                "bound_governance_keys entry must have exactly algorithm, key_id, and public_key_sha512",
            ));
        }
        let Some(JsonValue::String(algorithm)) = obj.get("algorithm") else {
            return Err(ApproverError::CorruptPrincipalBinding(
                "bound_governance_keys entry missing string algorithm",
            ));
        };
        let Some(JsonValue::String(key_id)) = obj.get("key_id") else {
            return Err(ApproverError::CorruptPrincipalBinding(
                "bound_governance_keys entry missing string key_id",
            ));
        };
        let Some(JsonValue::String(public_key_sha512)) = obj.get("public_key_sha512") else {
            return Err(ApproverError::CorruptPrincipalBinding(
                "bound_governance_keys entry missing string public_key_sha512",
            ));
        };
        let key = BoundGovernanceKey {
            algorithm: algorithm.clone(),
            key_id: key_id.clone(),
            public_key_sha512: public_key_sha512.clone(),
        };
        key.validate()?;
        if !seen_ids.insert((key.algorithm.clone(), key.key_id.clone())) {
            return Err(ApproverError::CorruptPrincipalBinding(
                "approver principal binding contains duplicate bound governance key",
            ));
        }
        if let Some(previous) = &prev
            && &key <= previous
        {
            return Err(ApproverError::CorruptPrincipalBinding(
                "bound_governance_keys must be strictly sorted in canonical order",
            ));
        }
        prev = Some(key.clone());
        out.push(key);
    }
    Ok(out)
}

pub(super) fn parse_bound_anchor_keys(
    entries: &[JsonValue],
) -> Result<Vec<BoundAnchorKey>, ApproverError> {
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

pub(super) fn parse_bound_epoch_anchor_keys(
    entries: &[JsonValue],
) -> Result<Vec<(u64, Vec<BoundAnchorKey>)>, ApproverError> {
    let mut out = Vec::with_capacity(entries.len());
    let mut prev_epoch: Option<u64> = None;
    for entry in entries {
        let JsonValue::Object(obj) = entry else {
            return Err(ApproverError::CorruptPrincipalBinding(
                "bound_epoch_anchor_keys entries must be JSON objects",
            ));
        };
        if obj.len() != 2 {
            return Err(ApproverError::CorruptPrincipalBinding(
                "bound_epoch_anchor_keys entry must have exactly key_set_epoch and trusted_keys",
            ));
        }
        let Some(JsonValue::Int(raw_epoch)) = obj.get("key_set_epoch") else {
            return Err(ApproverError::CorruptPrincipalBinding(
                "bound_epoch_anchor_keys entry missing integer key_set_epoch",
            ));
        };
        let epoch = u64::try_from(*raw_epoch).map_err(|_| {
            ApproverError::CorruptPrincipalBinding(
                "bound_epoch_anchor_keys key_set_epoch out of MCJ-1 safe range",
            )
        })?;
        if epoch > BoundCheckpointPolicy::MAX_SAFE_U64 {
            return Err(ApproverError::CorruptPrincipalBinding(
                "bound_epoch_anchor_keys key_set_epoch out of MCJ-1 safe range",
            ));
        }
        if let Some(prev) = prev_epoch
            && epoch <= prev
        {
            return Err(ApproverError::CorruptPrincipalBinding(
                "bound_epoch_anchor_keys must be strictly increasing by key_set_epoch",
            ));
        }
        prev_epoch = Some(epoch);
        let Some(JsonValue::Array(key_vals)) = obj.get("trusted_keys") else {
            return Err(ApproverError::CorruptPrincipalBinding(
                "bound_epoch_anchor_keys entry missing trusted_keys array",
            ));
        };
        let keys = parse_bound_anchor_keys(key_vals)?;
        if keys.is_empty() {
            return Err(ApproverError::CorruptPrincipalBinding(
                "bound_epoch_anchor_keys entry must contain at least one key",
            ));
        }
        out.push((epoch, keys));
    }
    Ok(out)
}

pub(super) fn parse_principal_policy(raw: &str) -> Result<ApproverPrincipalConfig, ApproverError> {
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
    if map.len() != 13 {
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
    let Some(JsonValue::Int(raw_profile_epoch)) = map.get("profile_epoch") else {
        return Err(ApproverError::CorruptPrincipalBinding(
            "missing integer profile_epoch in binding",
        ));
    };
    let profile_epoch = u64::try_from(*raw_profile_epoch).map_err(|_| {
        ApproverError::CorruptPrincipalBinding("profile_epoch out of MCJ-1 safe integer range")
    })?;
    if profile_epoch > BoundCheckpointPolicy::MAX_SAFE_U64 {
        return Err(ApproverError::CorruptPrincipalBinding(
            "profile_epoch out of MCJ-1 safe integer range",
        ));
    }
    let observed_assurance_label = match map.get("observed_assurance_label") {
        Some(JsonValue::Null) => None,
        Some(JsonValue::String(raw_label)) => {
            let Some(label) = AssuranceLabel::parse(raw_label) else {
                return Err(ApproverError::CorruptPrincipalBinding(
                    "unsupported observed_assurance_label in binding",
                ));
            };
            Some(label)
        }
        _ => {
            return Err(ApproverError::CorruptPrincipalBinding(
                "missing or invalid observed_assurance_label in binding",
            ));
        }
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
    let Some(bound_cp_val) = map.get("bound_checkpoint_policy") else {
        return Err(ApproverError::CorruptPrincipalBinding(
            "missing bound_checkpoint_policy object in binding",
        ));
    };
    let bound_checkpoint_policy = BoundCheckpointPolicy::from_json_value(bound_cp_val)?;
    let Some(JsonValue::Array(bound_epoch_vals)) = map.get("bound_epoch_anchor_keys") else {
        return Err(ApproverError::CorruptPrincipalBinding(
            "missing bound_epoch_anchor_keys array in binding",
        ));
    };
    let bound_epoch_keys = parse_bound_epoch_anchor_keys(bound_epoch_vals)?;
    if bound_epoch_keys.is_empty() {
        return Err(ApproverError::CorruptPrincipalBinding(
            "bound_epoch_anchor_keys must not be empty",
        ));
    }
    let Some(JsonValue::Array(bound_gov_key_vals)) = map.get("bound_governance_keys") else {
        return Err(ApproverError::CorruptPrincipalBinding(
            "missing bound_governance_keys array in binding",
        ));
    };
    let bound_gov_keys = parse_bound_governance_keys(bound_gov_key_vals)?;
    if *governance_separation_enforced && bound_gov_keys.is_empty() {
        return Err(ApproverError::CorruptPrincipalBinding(
            "bound_governance_keys must not be empty when governance separation is enforced",
        ));
    }
    let Some(bound_gov_root_val) = map.get("bound_governance_trust_root") else {
        return Err(ApproverError::CorruptPrincipalBinding(
            "missing bound_governance_trust_root field in binding",
        ));
    };
    let bound_gov_root = BoundGovernanceTrustRoot::from_json_value(bound_gov_root_val)?;
    if *governance_separation_enforced && bound_gov_root.is_none() {
        return Err(ApproverError::CorruptPrincipalBinding(
            "bound_governance_trust_root must not be null when governance separation is enforced",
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
        #[cfg(feature = "bootstrap-empty-governance")]
        {
            config.with_bootstrap_allow_empty_governance_keys()
        }
        #[cfg(not(feature = "bootstrap-empty-governance"))]
        {
            return Err(ApproverError::BootstrapEmptyGovernanceDisabled(
                "anchor directory uses bootstrap empty-governance posture, which requires the non-default bootstrap-empty-governance feature",
            ));
        }
    };
    let config = config
        .with_bound_epoch_anchor_keys(bound_epoch_keys)?
        .with_bound_governance_keys(bound_gov_keys)?
        .with_bound_crypto_policy(profile, suite)
        .with_bound_profile_epoch(profile_epoch)?
        .with_bound_observed_assurance_label(observed_assurance_label)
        .with_bound_checkpoint_policy(bound_checkpoint_policy)?;
    validate_epoch_anchor_keys_against_checkpoint_policy(
        config.bound_epoch_anchor_keys(),
        bound_checkpoint_policy,
    )?;
    Ok(match bound_gov_root {
        Some(root) => config.with_bound_governance_trust_root(root),
        None => config,
    })
}

pub(super) fn is_recoverable_principal_hard_link(root_dir: TrustedDirReadHandle<'_>) -> bool {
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

pub(super) fn read_bound_principal_policy_unlocked(
    root_dir: TrustedDirReadHandle<'_>,
) -> Result<ApproverPrincipalConfig, ApproverError> {
    root_dir.verify_self().map_err(map_dir_custody_error)?;
    let opened = match root_dir.open_file_readonly(APPROVER_PRINCIPAL_FILE) {
        Ok(file) => file,
        Err(TrustAnchorError::HardLinkedEntry(_)) => {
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

pub(super) fn lock_anchor_dir_shared_for_approver(
    root: &Path,
) -> Result<AnchorDirLock, ApproverError> {
    ensure_supported_platform().map_err(map_dir_custody_error)?;
    lock_anchor_dir_shared(root).map_err(|err| match err {
        TrustAnchorError::CorruptLog(
            msg @ ("anchor directory does not exist" | "missing anchor lock file"),
        ) => ApproverError::AnchorNotFound(msg),
        other => map_dir_custody_error(other),
    })
}

pub(super) fn lock_anchor_dir_exclusive_for_approver(
    root: &Path,
) -> Result<AnchorDirLock, ApproverError> {
    ensure_supported_platform().map_err(map_dir_custody_error)?;
    lock_anchor_dir_exclusive(root).map_err(|err| match err {
        TrustAnchorError::CorruptLog(
            msg @ ("anchor directory does not exist" | "missing anchor lock file"),
        ) => ApproverError::AnchorNotFound(msg),
        other => map_dir_custody_error(other),
    })
}

/// Read the full bound authority principal policy (authority principal, excluded management /
/// repository principals, empty-exclusion posture, and bound anchor key fingerprints) from an
/// initialized anchor directory under a shared anchor directory lock.
///
/// # Snapshot semantics
///
/// CLI operations that inspect or verify tenant logs (`anchor status`, `anchor inspect-log`,
/// `anchor verify-log`) acquire a single shared [`AnchorDirLock`] and read both
/// [`APPROVER_PRINCIPAL_FILE`] and the tenant log under that pinned directory descriptor,
/// preventing TOCTOU directory replacement between policy evaluation and log inspection.
///
/// # Errors
///
/// Returns [`ApproverError::CorruptPrincipalBinding`], [`ApproverError::PrincipalOverlap`], or
/// [`ApproverError::TrustAnchor`] if the platform is unsupported or the directory or binding file
/// is missing, symlinked, world-writable, locked exclusively, oversized, or malformed.
pub fn read_bound_principal_policy(root: &Path) -> Result<ApproverPrincipalConfig, ApproverError> {
    let lock = lock_anchor_dir_shared_for_approver(root)?;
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

pub(super) fn bind_anchor_principal_detailed(
    root: &Path,
    config: &ApproverPrincipalConfig,
) -> Result<(PrincipalId, bool), ApproverError> {
    ensure_supported_platform().map_err(map_dir_custody_error)?;
    if config.bound_epoch_anchor_keys.is_empty() {
        return Err(ApproverError::UnboundAnchorKeys);
    }
    if config.bound_profile.zip(config.bound_suite).is_none() {
        return Err(ApproverError::UnboundCryptoPolicy);
    }
    if config.governance_separation_enforced && config.bound_governance_keys.is_empty() {
        return Err(ApproverError::UnboundGovernanceKeys);
    }
    if config.governance_separation_enforced && config.bound_governance_trust_root.is_none() {
        return Err(ApproverError::UnboundGovernanceTrustRoot);
    }
    let Some(requested_cp) = config.bound_checkpoint_policy else {
        return Err(ApproverError::UnboundCheckpointPolicy);
    };
    requested_cp.validate()?;
    validate_epoch_anchor_keys_against_checkpoint_policy(
        &config.bound_epoch_anchor_keys,
        requested_cp,
    )?;
    if config.bound_profile_epoch > BoundCheckpointPolicy::MAX_SAFE_U64 {
        return Err(ApproverError::CorruptPrincipalBinding(
            "bound_profile_epoch exceeds MCJ-1 safe integer range",
        ));
    }
    // Validate pre-existing root and principal binding before creating or mutating any files.
    // Permit proceeding to exclusive-lock recovery only when every extra hard link on
    // `.munio-approver-principal` is accounted for by a valid `.approver-principal-tmp-<pid>-<seq>`
    // staging alias.
    if let Some(existing_dir) = TrustedDirHandle::open_existing_optional(root)? {
        validate_prelock_principal_state(&existing_dir)?;
    }
    let serialized = serialize_principal_policy(config)?;
    let lock = initialize_anchor_dir_locked(root)?;
    let root_dir = lock.exclusive_root_dir()?;
    recover_interrupted_principal_staging(root_dir)?;
    if root_dir
        .open_file_readonly(APPROVER_PRINCIPAL_FILE)
        .map_err(map_guard_error)?
        .is_some()
    {
        let bound = verify_existing_principal_binding(root_dir.as_read_handle(), config)?;
        return Ok((bound, false));
    }
    let Some(tenants_dir) = root_dir
        .open_subdir("tenants")
        .map_err(map_dir_custody_error)?
    else {
        return Err(ApproverError::TrustAnchor(TrustAnchorError::CorruptLog(
            "missing anchor tenants directory",
        )));
    };
    if tenants_dir
        .has_entries_outside_allowlist(&[])
        .map_err(map_dir_custody_error)?
    {
        return Err(ApproverError::CorruptPrincipalBinding(
            "cannot bind principal to anchor directory that already contains tenant logs",
        ));
    }
    let installed = install_principal_file_no_replace(root_dir, &serialized)?;
    #[cfg(all(test, unix))]
    if installed {
        principal_fault_injection::run_before_post_install_verify();
    }
    let bound = match verify_existing_principal_binding(root_dir.as_read_handle(), config) {
        Ok(bound) => bound,
        Err(err) if installed => return Err(outcome_uncertain_after_link(err)),
        Err(err) => return Err(err),
    };
    Ok((bound, installed))
}

pub(super) fn verify_existing_principal_binding(
    root_dir: TrustedDirReadHandle<'_>,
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
    if existing.bound_epoch_anchor_keys != requested.bound_epoch_anchor_keys {
        return Err(ApproverError::BoundEpochAnchorKeysMismatch {
            bound_epoch_count: existing.bound_epoch_anchor_keys.len(),
            requested_epoch_count: requested.bound_epoch_anchor_keys.len(),
        });
    }
    if existing.bound_governance_keys != requested.bound_governance_keys {
        return Err(ApproverError::BoundGovernanceKeysMismatch {
            bound_count: existing.bound_governance_keys.len(),
            requested_count: requested.bound_governance_keys.len(),
        });
    }
    if existing.bound_governance_trust_root != requested.bound_governance_trust_root {
        return Err(ApproverError::BoundGovernanceTrustRootMismatch);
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
    if existing.bound_profile_epoch != requested.bound_profile_epoch {
        return Err(ApproverError::BoundProfileEpochMismatch {
            bound: existing.bound_profile_epoch,
            requested: requested.bound_profile_epoch,
        });
    }
    if existing.bound_observed_assurance_label != requested.bound_observed_assurance_label {
        return Err(ApproverError::BoundAssuranceLabelMismatch {
            bound: existing.bound_observed_assurance_label,
            requested: requested.bound_observed_assurance_label,
        });
    }
    let Some(bound_cp) = existing.bound_checkpoint_policy else {
        return Err(ApproverError::UnboundCheckpointPolicy);
    };
    let Some(requested_cp) = requested.bound_checkpoint_policy else {
        return Err(ApproverError::UnboundCheckpointPolicy);
    };
    if bound_cp != requested_cp {
        return Err(ApproverError::BoundCheckpointPolicyMismatch {
            bound: bound_cp,
            requested: requested_cp,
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
    /// `principal_config` does not cryptographically bind the exact `epoch_trusted_keys` carried
    /// by `tail_authenticator`.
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
        principal_config.verify_epoch_trusted_keys(&tail.epoch_trusted_keys)?;
        principal_config.verify_crypto_policy(tail.profile, authority_config.suite)?;
        principal_config.verify_profile_epoch_and_assurance_label(
            tail.profile_epoch,
            tail.observed_assurance_label,
        )?;
        principal_config.verify_governance_keys(&authority_config.excluded_governance_keys)?;
        principal_config.verify_governance_trust_root(tail.expected_trust_root.as_ref())?;
        principal_config
            .verify_checkpoint_policies(tail.checkpoint_trust_policy, tail.key_set_epoch_policy)?;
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

/// Cryptographic verification context injected out-of-band by host binaries embedding
/// `munio-approver-app` for `anchor verify-log`.
///
/// Pins the expected freshness-anchor identity (`expected_anchor_id`), cryptographic policy
/// (`profile`, `suite`, `profile_epoch`, `observed_assurance_label`), per-epoch expected anchor
/// signing-key fingerprints, checkpoint trust coordinates, and bounded key-set epoch window
/// out-of-band so compromising on-disk `--trust-config`, `.munio-anchor-id`, and
/// `.munio-approver-principal` files together cannot redirect verification to rogue anchor keys,
/// another anchor directory, or weaker cryptographic profiles.
///
/// Keeps [`munio_crypto::verify::GovernanceSignatureVerifier`] sealed while allowing callers to
/// supply cryptographically verified non-genesis profile selection witnesses, reduced-suite
/// exception witnesses, and expected governance trust-root bindings alongside the signature
/// verifier backend.
#[derive(Clone)]
pub struct AnchorVerificationContext<'a> {
    pub(super) verifier: &'a dyn SignatureVerifier,
    expected_anchor_id: AnchorId,
    pub(super) expected_profile: CryptoProfile,
    pub(super) expected_suite: SignatureSuite,
    pub(super) expected_profile_epoch: u64,
    pub(super) expected_observed_assurance_label: Option<AssuranceLabel>,
    pub(super) expected_epoch_anchor_keys: BTreeMap<u64, BTreeSet<BoundAnchorKey>>,
    pub(super) selection: Option<&'a VerifiedProfileSelection>,
    pub(super) exception: Option<&'a VerifiedProfileException>,
    pub(super) expected_trust_root: Option<&'a GovernanceTrustRootBinding>,
    pub(super) checkpoint_trust_policy: CheckpointTrustPolicy,
    pub(super) key_set_epoch_policy: KeySetEpochPolicy,
    pub(super) reset_audit_sink: Option<Arc<dyn HighWaterResetAuditSink>>,
}

impl<'a> AnchorVerificationContext<'a> {
    /// Construct a verification context carrying `verifier`, out-of-band pinned freshness-anchor
    /// identity (`expected_anchor_id`), out-of-band pinned cryptographic policy
    /// (`expected_profile`, `expected_suite`), out-of-band pinned per-epoch anchor key
    /// fingerprints (`expected_epoch_anchor_keys`), explicit pinned checkpoint trust-coordinate
    /// and finite key-set epoch policies, and an out-of-band pinned governance trust-root binding
    /// (`expected_trust_root`).
    ///
    /// Single-epoch verifiers pass a single `(epoch, keys)` entry. Fails closed on empty,
    /// out-of-range, or duplicate `expected_epoch_anchor_keys`,
    /// [`CheckpointTrustPolicy::ConsistentChainOnly`], zero trust coordinates, inverted epoch
    /// ranges, or unbounded (`> 2^53 - 1`, including `u64::MAX`) epoch ceilings.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::InvalidCheckpointPolicy`] when either checkpoint policy is
    /// unpinned, inverted, zero, or unbounded, or [`ApproverError::InvalidVerificationContext`]
    /// when `expected_epoch_anchor_keys` is empty, out of range, malformed, or contains duplicate
    /// epochs or `(algorithm, key_id)` entries.
    #[expect(
        clippy::too_many_arguments,
        reason = "verification context pins verifier, anchor identity, crypto policy, per-epoch keys, checkpoint policies, and governance trust root explicitly"
    )]
    pub fn new(
        verifier: &'a dyn SignatureVerifier,
        expected_anchor_id: AnchorId,
        expected_profile: CryptoProfile,
        expected_suite: SignatureSuite,
        expected_epoch_anchor_keys: impl IntoIterator<Item = (u64, Vec<BoundAnchorKey>)>,
        checkpoint_trust_policy: CheckpointTrustPolicy,
        key_set_epoch_policy: KeySetEpochPolicy,
        expected_trust_root: &'a GovernanceTrustRootBinding,
    ) -> Result<Self, ApproverError> {
        Self::new_internal(
            verifier,
            expected_anchor_id,
            expected_profile,
            expected_suite,
            expected_epoch_anchor_keys,
            checkpoint_trust_policy,
            key_set_epoch_policy,
            Some(expected_trust_root),
        )
    }

    /// Construct a bootstrap-only verification context omitting `expected_trust_root`.
    ///
    /// Only valid against an anchor directory explicitly initialized in the
    /// `bootstrap-empty-governance` posture; attempting to use this context against an anchor
    /// directory with enforced governance separation fails closed with
    /// [`ApproverError::InvalidVerificationContext`].
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::InvalidCheckpointPolicy`] or
    /// [`ApproverError::InvalidVerificationContext`] when the policy or per-epoch keys fail
    /// validation.
    #[cfg(any(test, feature = "bootstrap-empty-governance"))]
    pub fn new_bootstrap_without_trust_root(
        verifier: &'a dyn SignatureVerifier,
        expected_anchor_id: AnchorId,
        expected_profile: CryptoProfile,
        expected_suite: SignatureSuite,
        expected_epoch_anchor_keys: impl IntoIterator<Item = (u64, Vec<BoundAnchorKey>)>,
        checkpoint_trust_policy: CheckpointTrustPolicy,
        key_set_epoch_policy: KeySetEpochPolicy,
    ) -> Result<Self, ApproverError> {
        Self::new_internal(
            verifier,
            expected_anchor_id,
            expected_profile,
            expected_suite,
            expected_epoch_anchor_keys,
            checkpoint_trust_policy,
            key_set_epoch_policy,
            None,
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "internal constructor consolidates validation across required-root and bootstrap-only entry points"
    )]
    fn new_internal(
        verifier: &'a dyn SignatureVerifier,
        expected_anchor_id: AnchorId,
        expected_profile: CryptoProfile,
        expected_suite: SignatureSuite,
        expected_epoch_anchor_keys: impl IntoIterator<Item = (u64, Vec<BoundAnchorKey>)>,
        checkpoint_trust_policy: CheckpointTrustPolicy,
        key_set_epoch_policy: KeySetEpochPolicy,
        expected_trust_root: Option<&'a GovernanceTrustRootBinding>,
    ) -> Result<Self, ApproverError> {
        let bound =
            BoundCheckpointPolicy::from_policies(checkpoint_trust_policy, key_set_epoch_policy)?;
        let mut bound_map = BTreeMap::new();
        for (epoch, keys) in expected_epoch_anchor_keys {
            if epoch < bound.key_set_epoch_min || epoch > bound.key_set_epoch_max {
                return Err(ApproverError::InvalidVerificationContext(
                    "expected_epoch_anchor_keys epoch falls outside key_set_epoch_policy",
                ));
            }
            let key_set = validate_bound_anchor_key_set(keys).map_err(|_| {
                ApproverError::InvalidVerificationContext(
                    "expected_epoch_anchor_keys entry must contain non-empty valid keys without duplicates",
                )
            })?;
            if bound_map.insert(epoch, key_set).is_some() {
                return Err(ApproverError::InvalidVerificationContext(
                    "expected_epoch_anchor_keys contains duplicate key_set_epoch",
                ));
            }
        }
        if bound_map.is_empty() {
            return Err(ApproverError::InvalidVerificationContext(
                "expected_epoch_anchor_keys must not be empty",
            ));
        }
        Ok(Self {
            verifier,
            expected_anchor_id,
            expected_profile,
            expected_suite,
            expected_profile_epoch: 0,
            expected_observed_assurance_label: None,
            expected_epoch_anchor_keys: bound_map,
            selection: None,
            exception: None,
            expected_trust_root,
            checkpoint_trust_policy: bound.checkpoint_trust_policy(),
            key_set_epoch_policy: bound.key_set_epoch_policy(),
            reset_audit_sink: None,
        })
    }

    fn derive_epoch_anchor_keys(
        expected_epoch_trusted_keys: &[EpochTrustedKeys],
    ) -> Result<Vec<(u64, Vec<BoundAnchorKey>)>, ApproverError> {
        let mut derived = Vec::with_capacity(expected_epoch_trusted_keys.len());
        for entry in expected_epoch_trusted_keys {
            let mut bound_keys = Vec::with_capacity(entry.trusted_keys.len());
            for key in &entry.trusted_keys {
                bound_keys.push(BoundAnchorKey::from_trusted_key(key).map_err(|_| {
                    ApproverError::InvalidVerificationContext(
                        "expected_epoch_trusted_keys contains an invalid component key",
                    )
                })?);
            }
            derived.push((entry.key_set_epoch, bound_keys));
        }
        Ok(derived)
    }

    /// Construct a verification context deriving pinned per-epoch [`BoundAnchorKey`] fingerprints
    /// from out-of-band `expected_epoch_trusted_keys` alongside the out-of-band pinned
    /// `expected_trust_root`.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::InvalidCheckpointPolicy`] or
    /// [`ApproverError::InvalidVerificationContext`] when the policy or per-epoch keys fail
    /// validation.
    #[expect(
        clippy::too_many_arguments,
        reason = "verification context pins verifier, anchor identity, crypto policy, per-epoch trusted keys, checkpoint policies, and governance trust root explicitly"
    )]
    pub fn new_with_epoch_trusted_keys(
        verifier: &'a dyn SignatureVerifier,
        expected_anchor_id: AnchorId,
        expected_profile: CryptoProfile,
        expected_suite: SignatureSuite,
        expected_epoch_trusted_keys: &[EpochTrustedKeys],
        checkpoint_trust_policy: CheckpointTrustPolicy,
        key_set_epoch_policy: KeySetEpochPolicy,
        expected_trust_root: &'a GovernanceTrustRootBinding,
    ) -> Result<Self, ApproverError> {
        let derived = Self::derive_epoch_anchor_keys(expected_epoch_trusted_keys)?;
        Self::new(
            verifier,
            expected_anchor_id,
            expected_profile,
            expected_suite,
            derived,
            checkpoint_trust_policy,
            key_set_epoch_policy,
            expected_trust_root,
        )
    }

    /// Construct a bootstrap-only verification context deriving pinned per-epoch
    /// [`BoundAnchorKey`] fingerprints from `expected_epoch_trusted_keys` without an
    /// `expected_trust_root`.
    ///
    /// Only valid against an anchor directory explicitly initialized in the
    /// `bootstrap-empty-governance` posture; attempting to use this context against an anchor
    /// directory with enforced governance separation fails closed with
    /// [`ApproverError::InvalidVerificationContext`].
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::InvalidCheckpointPolicy`] or
    /// [`ApproverError::InvalidVerificationContext`] when the policy or per-epoch keys fail
    /// validation.
    #[cfg(any(test, feature = "bootstrap-empty-governance"))]
    pub fn new_with_epoch_trusted_keys_bootstrap_without_trust_root(
        verifier: &'a dyn SignatureVerifier,
        expected_anchor_id: AnchorId,
        expected_profile: CryptoProfile,
        expected_suite: SignatureSuite,
        expected_epoch_trusted_keys: &[EpochTrustedKeys],
        checkpoint_trust_policy: CheckpointTrustPolicy,
        key_set_epoch_policy: KeySetEpochPolicy,
    ) -> Result<Self, ApproverError> {
        let derived = Self::derive_epoch_anchor_keys(expected_epoch_trusted_keys)?;
        Self::new_bootstrap_without_trust_root(
            verifier,
            expected_anchor_id,
            expected_profile,
            expected_suite,
            derived,
            checkpoint_trust_policy,
            key_set_epoch_policy,
        )
    }

    /// Pin the expected cryptographic profile epoch (defaults to `0`).
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::InvalidVerificationContext`] if `profile_epoch` exceeds the
    /// canonical MCJ-1 safe integer ceiling (`2^53 - 1`).
    pub fn with_expected_profile_epoch(
        mut self,
        profile_epoch: u64,
    ) -> Result<Self, ApproverError> {
        if profile_epoch > BoundCheckpointPolicy::MAX_SAFE_U64 {
            return Err(ApproverError::InvalidVerificationContext(
                "expected_profile_epoch exceeds MCJ-1 safe integer range",
            ));
        }
        self.expected_profile_epoch = profile_epoch;
        Ok(self)
    }

    /// Pin the expected optional observed assurance label (defaults to `None`).
    #[must_use]
    pub const fn with_expected_observed_assurance_label(
        mut self,
        label: Option<AssuranceLabel>,
    ) -> Self {
        self.expected_observed_assurance_label = label;
        self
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

    /// Attach an independently protected external [`HighWaterResetAuditSink`] witness.
    ///
    /// When configured, `anchor verify-log --high-water` verifies `.munio-highwater-reset-audit`
    /// against this external witness in addition to validating its local hash chain, and
    /// `anchor reconcile-pending-highwater --abandon-uncommitted-manual-reset` durably binds every
    /// manual trust reset record to this witness before clearing `.munio-highwater-pending`.
    /// Manual trust resets fail closed unless a witness sink is attached.
    #[must_use]
    pub fn with_reset_audit_sink(mut self, sink: Arc<dyn HighWaterResetAuditSink>) -> Self {
        self.reset_audit_sink = Some(sink);
        self
    }

    /// Replace the checkpoint trust-coordinate policy enforced during log verification.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::InvalidCheckpointPolicy`] if `policy` is unpinned or uses a zero
    /// or out-of-range coordinate.
    pub fn with_checkpoint_trust_policy(
        mut self,
        policy: CheckpointTrustPolicy,
    ) -> Result<Self, ApproverError> {
        let bound = BoundCheckpointPolicy::from_policies(policy, self.key_set_epoch_policy)?;
        self.checkpoint_trust_policy = bound.checkpoint_trust_policy();
        Ok(self)
    }

    /// Replace the key-set epoch policy enforced during log verification.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::InvalidCheckpointPolicy`] if `policy` is inverted or unbounded, or
    /// [`ApproverError::InvalidVerificationContext`] if previously pinned
    /// `expected_epoch_anchor_keys` contain an epoch outside the new policy.
    pub fn with_key_set_epoch_policy(
        mut self,
        policy: KeySetEpochPolicy,
    ) -> Result<Self, ApproverError> {
        let bound = BoundCheckpointPolicy::from_policies(self.checkpoint_trust_policy, policy)?;
        for &epoch in self.expected_epoch_anchor_keys.keys() {
            if epoch < bound.key_set_epoch_min || epoch > bound.key_set_epoch_max {
                return Err(ApproverError::InvalidVerificationContext(
                    "existing expected_epoch_anchor_keys contain an epoch outside updated key_set_epoch_policy",
                ));
            }
        }
        self.key_set_epoch_policy = bound.key_set_epoch_policy();
        Ok(self)
    }

    /// Return the out-of-band pinned freshness-anchor identity.
    #[must_use]
    pub const fn expected_anchor_id(&self) -> AnchorId {
        self.expected_anchor_id
    }

    /// Return the out-of-band pinned cryptographic profile.
    #[must_use]
    pub const fn expected_profile(&self) -> CryptoProfile {
        self.expected_profile
    }

    /// Return the out-of-band pinned signature suite.
    #[must_use]
    pub const fn expected_suite(&self) -> SignatureSuite {
        self.expected_suite
    }

    /// Return the out-of-band pinned cryptographic profile epoch.
    #[must_use]
    pub const fn expected_profile_epoch(&self) -> u64 {
        self.expected_profile_epoch
    }

    /// Return the out-of-band pinned observed assurance label.
    #[must_use]
    pub const fn expected_observed_assurance_label(&self) -> Option<AssuranceLabel> {
        self.expected_observed_assurance_label
    }

    /// Return the out-of-band pinned per-epoch anchor key fingerprints.
    #[must_use]
    pub const fn expected_epoch_anchor_keys(&self) -> &BTreeMap<u64, BTreeSet<BoundAnchorKey>> {
        &self.expected_epoch_anchor_keys
    }

    /// Return the pinned checkpoint trust-coordinate policy.
    #[must_use]
    pub const fn checkpoint_trust_policy(&self) -> CheckpointTrustPolicy {
        self.checkpoint_trust_policy
    }

    /// Return the bounded key-set epoch policy.
    #[must_use]
    pub const fn key_set_epoch_policy(&self) -> KeySetEpochPolicy {
        self.key_set_epoch_policy
    }
}

pub(super) struct ParsedTrustConfig {
    pub(super) profile: CryptoProfile,
    pub(super) suite: SignatureSuite,
    pub(super) profile_epoch: u64,
    pub(super) observed_assurance_label: Option<AssuranceLabel>,
    pub(super) checkpoint_policy: BoundCheckpointPolicy,
    pub(super) epoch_trusted_keys: Vec<EpochTrustedKeys>,
    pub(super) governance_keys: Vec<TrustedComponentKey>,
    pub(super) governance_trust_root_binding: Option<GovernanceTrustRootBinding>,
    pub(super) governance_trust_root_keys: Vec<TrustedComponentKey>,
}

impl ParsedTrustConfig {
    pub(super) fn all_governance_keys(&self) -> Vec<TrustedComponentKey> {
        let mut keys =
            Vec::with_capacity(self.governance_keys.len() + self.governance_trust_root_keys.len());
        keys.extend(self.governance_keys.iter().cloned());
        keys.extend(self.governance_trust_root_keys.iter().cloned());
        keys
    }
}

pub(super) fn decode_hex_bytes(raw: &str) -> Result<Vec<u8>, ApproverError> {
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

pub(super) const fn decode_hex_nibble(b: u8) -> Result<u8, ApproverError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        _ => Err(ApproverError::InvalidTrustConfig(
            "trust config public_key_hex contains non-lowercase-hex character",
        )),
    }
}

pub(super) const fn expected_public_key_len(algorithm: &str) -> Option<usize> {
    match algorithm.as_bytes() {
        b"ed25519" => Some(32),
        b"ml-dsa-65" => Some(1952),
        b"ml-dsa-87" => Some(2592),
        b"slh-dsa-sha2-192s" => Some(48),
        b"slh-dsa-sha2-256s" => Some(64),
        _ => None,
    }
}

pub(super) fn parse_key_list(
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
/// Required fields: `profile`, `suite`, `checkpoint_trust_root_id`, `checkpoint_role_id`,
/// `key_set_epoch_min`, `key_set_epoch_max`, `epoch_trusted_keys`, `governance_keys`, and
/// `governance_trust_root` (under enforced governance separation).
///
/// Optional fields and default semantics:
/// - `profile_epoch`: defaults to `0` (genesis epoch) when omitted; must be a non-negative MCJ-1
///   safe integer when present.
/// - `observed_assurance_label`: defaults to `None` when omitted.
/// - `governance_trust_root`: required whenever governance separation is enforced; optional only
///   in the explicit `bootstrap-empty-governance` posture (defaults to `None` when omitted there).
///
/// Governance key separation cannot be disabled from inside the trust configuration file.
/// The effective excluded governance key set is the union of explicit `governance_keys` and
/// `governance_trust_root.trusted_keys`; an empty explicit `governance_keys` array is therefore
/// accepted under enforced separation when `governance_trust_root` provides valid disjoint
/// `trusted_keys`, whereas an empty *effective* governance key set is only accepted when the
/// anchor directory itself was explicitly initialized in bootstrap mode
/// (`anchor init --bootstrap-allow-empty-governance-keys`, which requires the non-default
/// `bootstrap-empty-governance` feature in production binaries).
pub(super) fn load_trust_config(path: &Path) -> Result<ParsedTrustConfig, ApproverError> {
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
    const ALLOWED_TRUST_CONFIG_KEYS: [&str; 11] = [
        "checkpoint_role_id",
        "checkpoint_trust_root_id",
        "epoch_trusted_keys",
        "governance_keys",
        "governance_trust_root",
        "key_set_epoch_max",
        "key_set_epoch_min",
        "observed_assurance_label",
        "profile",
        "profile_epoch",
        "suite",
    ];
    for key in map.keys() {
        if !ALLOWED_TRUST_CONFIG_KEYS.contains(&key.as_str()) {
            return Err(ApproverError::InvalidTrustConfig(
                "trust config contains unexpected field",
            ));
        }
    }
    let read_required_safe_u64 = |key: &str,
                                  missing_msg: &'static str,
                                  range_msg: &'static str|
     -> Result<u64, ApproverError> {
        let Some(JsonValue::Int(raw)) = map.get(key) else {
            return Err(ApproverError::InvalidTrustConfig(missing_msg));
        };
        let value =
            u64::try_from(*raw).map_err(|_| ApproverError::InvalidTrustConfig(range_msg))?;
        if value > BoundCheckpointPolicy::MAX_SAFE_U64 {
            return Err(ApproverError::InvalidTrustConfig(range_msg));
        }
        Ok(value)
    };
    let checkpoint_trust_root_id = read_required_safe_u64(
        "checkpoint_trust_root_id",
        "trust config missing integer checkpoint_trust_root_id",
        "trust config checkpoint_trust_root_id must be a positive MCJ-1 safe integer",
    )?;
    let checkpoint_role_id = read_required_safe_u64(
        "checkpoint_role_id",
        "trust config missing integer checkpoint_role_id",
        "trust config checkpoint_role_id must be a positive MCJ-1 safe integer",
    )?;
    let key_set_epoch_min = read_required_safe_u64(
        "key_set_epoch_min",
        "trust config missing integer key_set_epoch_min",
        "trust config key_set_epoch_min must be a non-negative MCJ-1 safe integer",
    )?;
    let key_set_epoch_max = read_required_safe_u64(
        "key_set_epoch_max",
        "trust config missing integer key_set_epoch_max",
        "trust config key_set_epoch_max must be a non-negative MCJ-1 safe integer",
    )?;
    let checkpoint_policy = BoundCheckpointPolicy::new(
        checkpoint_trust_root_id,
        checkpoint_role_id,
        key_set_epoch_min,
        key_set_epoch_max,
    )
    .map_err(|_| {
        ApproverError::InvalidTrustConfig(
            "trust config checkpoint coordinates must be non-zero and key_set_epoch_min <= key_set_epoch_max",
        )
    })?;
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
        Some(JsonValue::Int(raw_epoch)) => {
            let value = u64::try_from(*raw_epoch).map_err(|_| {
                ApproverError::InvalidTrustConfig(
                    "trust config profile_epoch must be a non-negative MCJ-1 safe integer",
                )
            })?;
            if value > BoundCheckpointPolicy::MAX_SAFE_U64 {
                return Err(ApproverError::InvalidTrustConfig(
                    "trust config profile_epoch must be a non-negative MCJ-1 safe integer",
                ));
            }
            value
        }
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
    let Some(JsonValue::Array(entries)) = map.get("epoch_trusted_keys") else {
        return Err(ApproverError::InvalidTrustConfig(
            "trust config missing epoch_trusted_keys array",
        ));
    };
    if entries.is_empty() {
        return Err(ApproverError::InvalidTrustConfig(
            "trust config epoch_trusted_keys must not be empty",
        ));
    }
    let mut epoch_trusted_keys = Vec::with_capacity(entries.len());
    let mut prev_epoch: Option<u64> = None;
    for entry in entries {
        let JsonValue::Object(obj) = entry else {
            return Err(ApproverError::InvalidTrustConfig(
                "trust config epoch_trusted_keys entry must be a JSON object",
            ));
        };
        if obj.len() != 2 {
            return Err(ApproverError::InvalidTrustConfig(
                "trust config epoch_trusted_keys entry must have exactly key_set_epoch and trusted_keys",
            ));
        }
        let Some(JsonValue::Int(raw_epoch)) = obj.get("key_set_epoch") else {
            return Err(ApproverError::InvalidTrustConfig(
                "trust config epoch_trusted_keys entry missing integer key_set_epoch",
            ));
        };
        let epoch = u64::try_from(*raw_epoch).map_err(|_| {
            ApproverError::InvalidTrustConfig(
                "trust config epoch_trusted_keys key_set_epoch must be a non-negative MCJ-1 safe integer",
            )
        })?;
        if epoch > BoundCheckpointPolicy::MAX_SAFE_U64 {
            return Err(ApproverError::InvalidTrustConfig(
                "trust config epoch_trusted_keys key_set_epoch must be a non-negative MCJ-1 safe integer",
            ));
        }
        if epoch < checkpoint_policy.key_set_epoch_min
            || epoch > checkpoint_policy.key_set_epoch_max
        {
            return Err(ApproverError::InvalidTrustConfig(
                "trust config epoch_trusted_keys key_set_epoch falls outside key_set_epoch_min..=key_set_epoch_max",
            ));
        }
        if let Some(prev) = prev_epoch
            && epoch <= prev
        {
            return Err(ApproverError::InvalidTrustConfig(
                "trust config epoch_trusted_keys must be strictly increasing by key_set_epoch",
            ));
        }
        prev_epoch = Some(epoch);
        let Some(JsonValue::Array(keys_arr)) = obj.get("trusted_keys") else {
            return Err(ApproverError::InvalidTrustConfig(
                "trust config epoch_trusted_keys entry missing trusted_keys array",
            ));
        };
        let keys = parse_key_list(keys_arr, true)?;
        epoch_trusted_keys.push(EpochTrustedKeys::new(epoch, keys));
    }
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
        checkpoint_policy,
        epoch_trusted_keys,
        governance_keys,
        governance_trust_root_binding,
        governance_trust_root_keys,
    })
}
