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
use munio_contracts::mcj1::{JsonValue, parse as parse_mcj1};
use munio_crypto::digest::try_sha512_parts;
use munio_crypto::registry::{CryptoProfile, SignatureSuite};
use munio_crypto::roles::SignatureVerifier;
use munio_crypto::verify::TrustedComponentKey;
use munio_custody::sign::SignatureSigner;
use munio_trust_anchor::fs_guard::{
    TrustedDirHandle, ensure_supported_platform, open_existing_file_at_path, read_file_bounded,
};
use munio_trust_anchor::{
    AnchorAuthorityConfig, AnchorCryptoPolicy, DEFAULT_MAX_LOG_BYTES, FileAnchorAuthority,
    TrustAnchorError, initialize_anchor_dir_locked, inspect_tenant_log_with_limit,
    lock_anchor_dir_shared, verify_tenant_log_authenticated,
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

const PRINCIPAL_SCHEMA: &str = "munio-approver-principal-v1";
const PRINCIPAL_FILE_MAX_BYTES: u64 = 16_384;
const TRUST_CONFIG_MAX_BYTES: u64 = 65_536;
const MAX_DISPLAY_BYTES: usize = 160;
static STAGE_SEQ: AtomicU64 = AtomicU64::new(0);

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
    /// Existing anchor directory is bound with a different set of trusted anchor keys.
    BoundAnchorKeysMismatch {
        /// Number of anchor keys bound on disk.
        bound_count: usize,
        /// Number of anchor keys requested by caller.
        requested_count: usize,
    },
    /// Anchor directory has no bound anchor keys recorded in its principal policy.
    UnboundAnchorKeys,
    /// Supplied trust configuration's `trusted_keys` do not match the anchor keys bound to the
    /// directory's authority principal.
    TrustConfigKeyMismatch,
    /// Principal binding or trust-config file is missing, symlinked, oversized, world-writable, or
    /// syntactically invalid.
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
            Self::TrustConfigKeyMismatch => f.write_str(
                "trust config trusted_keys do not match keys bound to anchor principal",
            ),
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
    /// Lowercase hexadecimal SHA-512 digest of the component public key bytes.
    pub public_key_sha512: String,
}

impl BoundAnchorKey {
    /// Derive a canonical [`BoundAnchorKey`] fingerprint from a [`TrustedComponentKey`].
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
        let digest = try_sha512_parts(&[&key.public_key]).map_err(|_| {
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
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApproverPrincipalConfig {
    authority_principal: PrincipalId,
    excluded_principals: BTreeSet<PrincipalId>,
    allow_empty_excluded_principals: bool,
    bound_anchor_keys: BTreeSet<BoundAnchorKey>,
}

impl ApproverPrincipalConfig {
    /// Construct a principal configuration verifying that `excluded_principals` is non-empty and
    /// that `authority_principal` does not overlap with any principal in `excluded_principals`.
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
            bound_anchor_keys: BTreeSet::new(),
        })
    }

    /// Construct a principal configuration that explicitly acknowledges having zero excluded
    /// management/repository principals.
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
            bound_anchor_keys: BTreeSet::new(),
        }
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

    /// Return the canonical set of anchor key fingerprints bound to this authority principal.
    #[must_use]
    pub const fn bound_anchor_keys(&self) -> &BTreeSet<BoundAnchorKey> {
        &self.bound_anchor_keys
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
        for key in trusted_keys {
            supplied.insert(BoundAnchorKey::from_trusted_key(key)?);
        }
        if supplied != self.bound_anchor_keys {
            return Err(ApproverError::TrustConfigKeyMismatch);
        }
        Ok(())
    }

    /// Verify that `other` is strictly distinct from the anchor authority principal.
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

/// Atomically install a new principal binding file inside `root_dir` without replacing an existing
/// file.
///
/// Uses descriptor-pinned `create_new_file_rw` (`0o600` on Unix) followed by `sync_all`,
/// `verify_opened_file_matches_child`, `link_child_no_replace`, `sync`, and `unlink_child` so
/// concurrent writers can never silently overwrite an already-installed principal binding and
/// permissions never follow permissive process umasks.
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
        let tmp_name = format!(".approver-principal-tmp-{pid}-{seq}");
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
    let _ = root_dir.unlink_child(&tmp_name);
    install_res
}

fn serialize_principal_policy(config: &ApproverPrincipalConfig) -> Result<Vec<u8>, ApproverError> {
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
        String::from("schema"),
        JsonValue::String(String::from(PRINCIPAL_SCHEMA)),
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
    if map.len() != 5 {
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
    let Some(JsonValue::Array(excluded_vals)) = map.get("excluded_principals") else {
        return Err(ApproverError::CorruptPrincipalBinding(
            "missing excluded_principals array in binding",
        ));
    };
    let mut excluded = Vec::with_capacity(excluded_vals.len());
    let mut seen_excluded = BTreeSet::new();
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
        if !seen_excluded.insert(parsed_id.clone()) {
            return Err(ApproverError::CorruptPrincipalBinding(
                "approver principal binding contains duplicate excluded principal",
            ));
        }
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
    if bound_keys.is_empty() {
        Ok(config)
    } else {
        config.with_bound_anchor_keys(bound_keys)
    }
}

fn read_bound_principal_policy_unlocked(
    root_dir: &TrustedDirHandle,
) -> Result<ApproverPrincipalConfig, ApproverError> {
    root_dir.verify_self().map_err(map_guard_error)?;
    let Some(mut file) = root_dir
        .open_file_readonly(APPROVER_PRINCIPAL_FILE)
        .map_err(map_guard_error)?
    else {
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
    let raw = String::from_utf8(bytes).map_err(|err| ApproverError::Io(err.to_string()))?;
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
    let Some(root_dir) = TrustedDirHandle::open_existing_optional(root).map_err(map_guard_error)?
    else {
        return Err(ApproverError::CorruptPrincipalBinding(
            "missing approver principal binding file",
        ));
    };
    let _lock = lock_anchor_dir_shared(root)?;
    read_bound_principal_policy_unlocked(&root_dir)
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
    // Validate pre-existing root and principal binding before creating or mutating any files.
    if let Some(existing_dir) =
        TrustedDirHandle::open_existing_optional(root).map_err(map_guard_error)?
    {
        let _ = existing_dir
            .open_file_readonly(APPROVER_PRINCIPAL_FILE)
            .map_err(map_guard_error)?;
    }
    let _lock = initialize_anchor_dir_locked(root)?;
    let root_dir = TrustedDirHandle::open_existing(root).map_err(map_guard_error)?;
    if root_dir
        .open_file_readonly(APPROVER_PRINCIPAL_FILE)
        .map_err(map_guard_error)?
        .is_some()
    {
        let bound = verify_existing_principal_binding(&root_dir, config)?;
        return Ok((bound, false));
    }
    let serialized = serialize_principal_policy(config)?;
    let installed = install_principal_file_no_replace(&root_dir, &serialized)?;
    let bound = verify_existing_principal_binding(&root_dir, config)?;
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
    /// # Errors
    ///
    /// Returns [`ApproverError`] if principal isolation checks fail, directory isolation fails, or
    /// authority initialization fails.
    pub fn open(
        root: impl Into<PathBuf>,
        principal_config: ApproverPrincipalConfig,
        authority_config: AnchorAuthorityConfig,
        signer: S,
    ) -> Result<Self, ApproverError> {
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

struct ParsedTrustConfig {
    profile: CryptoProfile,
    suite: SignatureSuite,
    trusted_keys: Vec<TrustedComponentKey>,
    governance_keys: Vec<TrustedComponentKey>,
    allow_empty_governance_keys: bool,
}

fn decode_hex_bytes(raw: &str) -> Result<Vec<u8>, ApproverError> {
    if raw.is_empty() || !raw.len().is_multiple_of(2) {
        return Err(ApproverError::CorruptPrincipalBinding(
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
        _ => Err(ApproverError::CorruptPrincipalBinding(
            "trust config public_key_hex contains non-lowercase-hex character",
        )),
    }
}

fn parse_key_list(
    entries: &[JsonValue],
    require_non_empty: bool,
) -> Result<Vec<TrustedComponentKey>, ApproverError> {
    if require_non_empty && entries.is_empty() {
        return Err(ApproverError::CorruptPrincipalBinding(
            "trust config trusted_keys must not be empty",
        ));
    }
    let mut keys = Vec::with_capacity(entries.len());
    let mut seen = BTreeSet::new();
    for entry in entries {
        let JsonValue::Object(obj) = entry else {
            return Err(ApproverError::CorruptPrincipalBinding(
                "trust config key entry must be a JSON object",
            ));
        };
        if obj.len() != 3 {
            return Err(ApproverError::CorruptPrincipalBinding(
                "trust config key entry must have exactly algorithm, key_id, and public_key_hex",
            ));
        }
        let Some(JsonValue::String(algorithm)) = obj.get("algorithm") else {
            return Err(ApproverError::CorruptPrincipalBinding(
                "trust config key entry missing string algorithm",
            ));
        };
        let Some(JsonValue::String(key_id)) = obj.get("key_id") else {
            return Err(ApproverError::CorruptPrincipalBinding(
                "trust config key entry missing string key_id",
            ));
        };
        let Some(JsonValue::String(public_key_hex)) = obj.get("public_key_hex") else {
            return Err(ApproverError::CorruptPrincipalBinding(
                "trust config key entry missing string public_key_hex",
            ));
        };
        if algorithm.is_empty() || key_id.is_empty() {
            return Err(ApproverError::CorruptPrincipalBinding(
                "trust config key algorithm and key_id must not be empty",
            ));
        }
        if !seen.insert((algorithm.clone(), key_id.clone())) {
            return Err(ApproverError::CorruptPrincipalBinding(
                "trust config contains duplicate key entry",
            ));
        }
        let public_key = decode_hex_bytes(public_key_hex)?;
        keys.push(TrustedComponentKey {
            algorithm: algorithm.clone(),
            key_id: key_id.clone(),
            public_key,
        });
    }
    Ok(keys)
}

fn load_trust_config(path: &Path) -> Result<ParsedTrustConfig, ApproverError> {
    ensure_supported_platform().map_err(map_guard_error)?;
    let Some(mut file) = open_existing_file_at_path(path).map_err(map_guard_error)? else {
        return Err(ApproverError::CorruptPrincipalBinding(
            "trust config file does not exist",
        ));
    };
    let bytes = read_file_bounded(
        &mut file,
        TRUST_CONFIG_MAX_BYTES,
        TrustAnchorError::CorruptLog("trust config file exceeds maximum byte size"),
    )
    .map_err(map_guard_error)?;
    let raw = String::from_utf8(bytes).map_err(|err| ApproverError::Io(err.to_string()))?;
    let Some(stripped) = raw.strip_suffix('\n') else {
        return Err(ApproverError::CorruptPrincipalBinding(
            "trust config must end with a single LF",
        ));
    };
    if stripped.contains('\n') || stripped.contains('\r') {
        return Err(ApproverError::CorruptPrincipalBinding(
            "trust config must be a single LF-terminated line",
        ));
    }
    let parsed = parse_mcj1(stripped).map_err(|_| {
        ApproverError::CorruptPrincipalBinding("trust config must be valid MCJ-1 JSON")
    })?;
    let canonical = parsed.to_canonical_string().map_err(|_| {
        ApproverError::CorruptPrincipalBinding("trust config must be valid MCJ-1 JSON")
    })?;
    if canonical != stripped {
        return Err(ApproverError::CorruptPrincipalBinding(
            "trust config must be strictly canonical MCJ-1 JSON",
        ));
    }
    let JsonValue::Object(map) = parsed else {
        return Err(ApproverError::CorruptPrincipalBinding(
            "trust config root must be a JSON object",
        ));
    };
    let has_allow_empty = map.contains_key("allow_empty_governance_keys");
    let expected_len = if has_allow_empty { 5 } else { 4 };
    if map.len() != expected_len {
        return Err(ApproverError::CorruptPrincipalBinding(
            "trust config contains missing or unexpected fields",
        ));
    }
    let Some(JsonValue::String(profile_str)) = map.get("profile") else {
        return Err(ApproverError::CorruptPrincipalBinding(
            "trust config missing profile string",
        ));
    };
    let Some(profile) = CryptoProfile::parse(profile_str) else {
        return Err(ApproverError::CorruptPrincipalBinding(
            "trust config specifies unsupported cryptographic profile",
        ));
    };
    let Some(JsonValue::String(suite_str)) = map.get("suite") else {
        return Err(ApproverError::CorruptPrincipalBinding(
            "trust config missing suite string",
        ));
    };
    let Some(suite) = SignatureSuite::parse(suite_str) else {
        return Err(ApproverError::CorruptPrincipalBinding(
            "trust config specifies unsupported signature suite",
        ));
    };
    let Some(JsonValue::Array(trusted_arr)) = map.get("trusted_keys") else {
        return Err(ApproverError::CorruptPrincipalBinding(
            "trust config missing trusted_keys array",
        ));
    };
    let trusted_keys = parse_key_list(trusted_arr, true)?;
    let Some(JsonValue::Array(gov_arr)) = map.get("governance_keys") else {
        return Err(ApproverError::CorruptPrincipalBinding(
            "trust config missing governance_keys array",
        ));
    };
    let governance_keys = parse_key_list(gov_arr, false)?;
    let allow_empty_governance_keys = match map.get("allow_empty_governance_keys") {
        None => false,
        Some(JsonValue::Bool(flag)) => *flag,
        Some(_) => {
            return Err(ApproverError::CorruptPrincipalBinding(
                "trust config allow_empty_governance_keys must be a boolean",
            ));
        }
    };
    if governance_keys.is_empty() && !allow_empty_governance_keys {
        return Err(ApproverError::CorruptPrincipalBinding(
            "trust config governance_keys must not be empty unless allow_empty_governance_keys is true",
        ));
    }
    Ok(ParsedTrustConfig {
        profile,
        suite,
        trusted_keys,
        governance_keys,
        allow_empty_governance_keys,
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
    if args.is_empty() {
        return write_usage(stdout, stderr);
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
        "anchor" => handle_anchor(&args[1..], verifier, stdout, stderr),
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
        if let Some(flag) = arg.to_str()
            && (flag == "-o" || flag == "--output")
        {
            return match iter.next().and_then(|v| v.to_str()) {
                Some("json") => OutputFormat::Json,
                _ => OutputFormat::Text,
            };
        }
    }
    OutputFormat::Text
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
            if emit_json(stdout, stderr, &JsonValue::Object(map)) != MunioExitCode::Ok {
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
    if val.to_str().is_some_and(|s| s.starts_with('-')) {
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

fn json_non_negative_int<T, ErrOut: Write>(
    value: T,
    field: &str,
    stderr: &mut ErrOut,
) -> Result<JsonValue, MunioExitCode>
where
    i64: TryFrom<T>,
{
    match i64::try_from(value) {
        Ok(n) => Ok(JsonValue::Int(n)),
        Err(_) => {
            let _ = writeln!(stderr, "error: {field} exceeds JSON integer range");
            Err(MunioExitCode::GeneralError)
        }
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

fn write_usage<Out: Write, ErrOut: Write>(stdout: &mut Out, stderr: &mut ErrOut) -> MunioExitCode {
    const USAGE: &str = "munio-approve — isolated approver and independent freshness-anchor host\n\
         \n\
         USAGE:\n\
           munio-approve help\n\
           munio-approve version [-o text|json]\n\
           munio-approve anchor init --anchor-dir <dir> --principal <id> (--exclude-principal <id>... | --allow-no-excluded-principals) [--trust-config <path>] [-o text|json]\n\
           munio-approve anchor status --anchor-dir <dir> [--tenant <uuid>] [--max-log-bytes <n>] [-o text|json]\n\
           munio-approve anchor inspect-log --anchor-dir <dir> --tenant <uuid> [--max-log-bytes <n>] [-o text|json]\n\
           munio-approve anchor verify-log --anchor-dir <dir> --tenant <uuid> --trust-config <path> [--max-log-bytes <n>] [-o text|json]\n\
           munio-approve anchor serve --anchor-dir <dir> [-o text|json]";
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
        Err(_) => {
            let _ = writeln!(stderr, "error: failed to encode canonical JSON output");
            MunioExitCode::GeneralError
        }
    }
}

fn handle_version<Out: Write, ErrOut: Write>(
    args: &[OsString],
    stdout: &mut Out,
    stderr: &mut ErrOut,
) -> MunioExitCode {
    let error_format = requested_output_format(args);
    let mut format: Option<OutputFormat> = None;
    let mut iter = args.iter();
    while let Some(raw_arg) = iter.next() {
        let arg = match os_arg_to_str(raw_arg, "argument", error_format, stdout, stderr) {
            Ok(s) => s,
            Err(code) => return code,
        };
        match arg {
            "-o" | "--output" => {
                if let Err(code) =
                    ensure_flag_unset(&format, "--output", error_format, stdout, stderr)
                {
                    return code;
                }
                let val = match next_flag_str(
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
                match parse_output_format(val) {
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
    verifier: Option<&dyn SignatureVerifier>,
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
        "init" => handle_anchor_init(&args[1..], stdout, stderr),
        "status" => handle_anchor_status(&args[1..], stdout, stderr),
        "inspect-log" => handle_anchor_inspect_log(&args[1..], stdout, stderr),
        "verify-log" => handle_anchor_verify_log(&args[1..], verifier, stdout, stderr),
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
        | ApproverError::TrustConfigKeyMismatch => MunioExitCode::PolicyRefused,
        ApproverError::PrincipalMismatch { .. }
        | ApproverError::PrincipalExclusionMismatch { .. }
        | ApproverError::AllowEmptyExcludedMismatch { .. }
        | ApproverError::BoundAnchorKeysMismatch { .. } => MunioExitCode::Conflict,
        ApproverError::CorruptPrincipalBinding(_) => MunioExitCode::ValidationError,
        ApproverError::TrustAnchor(TrustAnchorError::Conflict { .. }) => MunioExitCode::Conflict,
        ApproverError::TrustAnchor(TrustAnchorError::LockContention) => MunioExitCode::Conflict,
        ApproverError::TrustAnchor(TrustAnchorError::UnsupportedPlatform(_)) => {
            MunioExitCode::GeneralError
        }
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
        ApproverError::BoundAnchorKeysMismatch { .. } => "bound_anchor_keys_mismatch",
        ApproverError::UnboundAnchorKeys => "unbound_anchor_keys",
        ApproverError::TrustConfigKeyMismatch => "trust_config_key_mismatch",
        ApproverError::CorruptPrincipalBinding(_) => "corrupt_principal_binding",
        ApproverError::TrustAnchor(TrustAnchorError::Conflict { .. }) => "anchor_conflict",
        ApproverError::TrustAnchor(TrustAnchorError::LockContention) => "anchor_lock_contention",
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
    let error_format = requested_output_format(args);
    let mut anchor_dir: Option<PathBuf> = None;
    let mut principal_raw: Option<String> = None;
    let mut excluded_raw: Vec<String> = Vec::new();
    let mut allow_no_excluded: Option<bool> = None;
    let mut trust_config_path: Option<PathBuf> = None;
    let mut format: Option<OutputFormat> = None;
    let mut iter = args.iter();

    while let Some(raw_arg) = iter.next() {
        let arg = match os_arg_to_str(raw_arg, "argument", error_format, stdout, stderr) {
            Ok(s) => s,
            Err(code) => return code,
        };
        match arg {
            "--anchor-dir" => {
                if let Err(code) =
                    ensure_flag_unset(&anchor_dir, "--anchor-dir", error_format, stdout, stderr)
                {
                    return code;
                }
                let val =
                    match next_flag_path(&mut iter, "--anchor-dir", error_format, stdout, stderr) {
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
                let val = match next_flag_str(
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
                principal_raw = Some(val.to_owned());
            }
            "--exclude-principal" => {
                let val = match next_flag_str(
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
                excluded_raw.push(val.to_owned());
            }
            "--allow-no-excluded-principals" => {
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
                let val =
                    match next_flag_path(&mut iter, "--trust-config", error_format, stdout, stderr)
                    {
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
                let val = match next_flag_str(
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
                match parse_output_format(val) {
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
    let mut config = if allow_empty_flag {
        ApproverPrincipalConfig::new_allowing_empty_exclusions(principal)
    } else {
        match ApproverPrincipalConfig::new(principal, excluded) {
            Ok(cfg) => cfg,
            Err(err) => return emit_approver_error(output_format, stdout, stderr, &err),
        }
    };
    if let Some(cfg_path) = trust_config_path {
        let trust_cfg = match load_trust_config(&cfg_path) {
            Ok(cfg) => cfg,
            Err(err) => return emit_approver_error(output_format, stdout, stderr, &err),
        };
        config = match config.with_bound_trusted_keys(&trust_cfg.trusted_keys) {
            Ok(cfg) => cfg,
            Err(err) => return emit_approver_error(output_format, stdout, stderr, &err),
        };
    }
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
                            "initialized anchor directory for principal {} allow_empty_excluded_principals={} bound_anchor_keys={}",
                            bound.as_str(),
                            config.allow_empty_excluded_principals(),
                            config.bound_anchor_keys().len()
                        )
                    } else {
                        format!(
                            "anchor directory already bound for principal {} allow_empty_excluded_principals={} bound_anchor_keys={}",
                            bound.as_str(),
                            config.allow_empty_excluded_principals(),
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
    let error_format = requested_output_format(args);
    let mut anchor_dir: Option<PathBuf> = None;
    let mut tenant_raw: Option<String> = None;
    let mut max_log_bytes: Option<u64> = None;
    let mut format: Option<OutputFormat> = None;
    let mut iter = args.iter();

    while let Some(raw_arg) = iter.next() {
        let arg = match os_arg_to_str(raw_arg, "argument", error_format, stdout, stderr) {
            Ok(s) => s,
            Err(code) => return code,
        };
        match arg {
            "--anchor-dir" => {
                if let Err(code) =
                    ensure_flag_unset(&anchor_dir, "--anchor-dir", error_format, stdout, stderr)
                {
                    return code;
                }
                let val =
                    match next_flag_path(&mut iter, "--anchor-dir", error_format, stdout, stderr) {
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
                let val = match next_flag_str(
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
                tenant_raw = Some(val.to_owned());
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
                let val = match next_flag_str(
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
                let limit = match parse_max_log_bytes(val, error_format, stdout, stderr) {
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
                let val = match next_flag_str(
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
                match parse_output_format(val) {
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
                    "principal={} allow_empty_excluded_principals={} bound_anchor_keys={}",
                    bound_policy.authority_principal().as_str(),
                    bound_policy.allow_empty_excluded_principals(),
                    bound_policy.bound_anchor_keys().len()
                ),
            ) {
                return code;
            }
            if let Some(s) = summary {
                let line = if s.log_present {
                    if let Some(latest) = &s.latest {
                        format!(
                            "tenant={} log_present=true entries={} latest_sequence={}",
                            s.tenant_id.as_str(),
                            s.entry_count,
                            latest.record.sequence
                        )
                    } else {
                        format!(
                            "tenant={} log_present=true entries={}",
                            s.tenant_id.as_str(),
                            s.entry_count
                        )
                    }
                } else {
                    format!(
                        "tenant={} log_present=false entries=0",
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
                let Ok(count) = json_non_negative_int(s.entry_count, "entries", stderr) else {
                    return MunioExitCode::GeneralError;
                };
                map.insert(String::from("entries"), count);
                if s.log_present
                    && let Some(latest) = s.latest
                {
                    let Ok(seq) =
                        json_non_negative_int(latest.record.sequence, "latest_sequence", stderr)
                    else {
                        return MunioExitCode::GeneralError;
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
    let error_format = requested_output_format(args);
    let mut anchor_dir: Option<PathBuf> = None;
    let mut tenant_raw: Option<String> = None;
    let mut max_log_bytes: Option<u64> = None;
    let mut format: Option<OutputFormat> = None;
    let mut iter = args.iter();

    while let Some(raw_arg) = iter.next() {
        let arg = match os_arg_to_str(raw_arg, "argument", error_format, stdout, stderr) {
            Ok(s) => s,
            Err(code) => return code,
        };
        match arg {
            "--anchor-dir" => {
                if let Err(code) =
                    ensure_flag_unset(&anchor_dir, "--anchor-dir", error_format, stdout, stderr)
                {
                    return code;
                }
                let val =
                    match next_flag_path(&mut iter, "--anchor-dir", error_format, stdout, stderr) {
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
                let val = match next_flag_str(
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
                tenant_raw = Some(val.to_owned());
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
                let val = match next_flag_str(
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
                let limit = match parse_max_log_bytes(val, error_format, stdout, stderr) {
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
                let val = match next_flag_str(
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
                match parse_output_format(val) {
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
                    let Ok(count) = json_non_negative_int(summary.entry_count, "entries", stderr)
                    else {
                        return MunioExitCode::GeneralError;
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
    verifier: Option<&dyn SignatureVerifier>,
    stdout: &mut Out,
    stderr: &mut ErrOut,
) -> MunioExitCode {
    let error_format = requested_output_format(args);
    let mut anchor_dir: Option<PathBuf> = None;
    let mut tenant_raw: Option<String> = None;
    let mut trust_config_path: Option<PathBuf> = None;
    let mut max_log_bytes: Option<u64> = None;
    let mut format: Option<OutputFormat> = None;
    let mut iter = args.iter();

    while let Some(raw_arg) = iter.next() {
        let arg = match os_arg_to_str(raw_arg, "argument", error_format, stdout, stderr) {
            Ok(s) => s,
            Err(code) => return code,
        };
        match arg {
            "--anchor-dir" => {
                if let Err(code) =
                    ensure_flag_unset(&anchor_dir, "--anchor-dir", error_format, stdout, stderr)
                {
                    return code;
                }
                let val =
                    match next_flag_path(&mut iter, "--anchor-dir", error_format, stdout, stderr) {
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
                let val = match next_flag_str(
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
                tenant_raw = Some(val.to_owned());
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
                let val =
                    match next_flag_path(&mut iter, "--trust-config", error_format, stdout, stderr)
                    {
                        Ok(v) => v,
                        Err(code) => return code,
                    };
                trust_config_path = Some(val);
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
                let val = match next_flag_str(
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
                let limit = match parse_max_log_bytes(val, error_format, stdout, stderr) {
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
                let val = match next_flag_str(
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
                match parse_output_format(val) {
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
    let bound_policy = match read_bound_principal_policy(&dir) {
        Ok(policy) => policy,
        Err(err) => return emit_approver_error(output_format, stdout, stderr, &err),
    };
    let trust_cfg = match load_trust_config(&cfg_path) {
        Ok(cfg) => cfg,
        Err(err) => return emit_approver_error(output_format, stdout, stderr, &err),
    };
    if let Err(err) = bound_policy.verify_trusted_keys(&trust_cfg.trusted_keys) {
        return emit_approver_error(output_format, stdout, stderr, &err);
    }

    let Some(sig_verifier) = verifier else {
        // Fail closed: never report cryptographic verification without a signature verifier.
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

    let policy = AnchorCryptoPolicy::genesis(trust_cfg.profile, trust_cfg.suite)
        .with_governance_keys(&trust_cfg.governance_keys)
        .with_allow_empty_governance_keys(trust_cfg.allow_empty_governance_keys);
    match verify_tenant_log_authenticated(
        &dir,
        &tenant,
        &policy,
        &trust_cfg.trusted_keys,
        sig_verifier,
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
            let bound = bound_policy.authority_principal();
            match output_format {
                OutputFormat::Text => match write_stdout_line(
                    stdout,
                    stderr,
                    &format!(
                        "verified principal={} tenant={} entries={}",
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
                    map.insert(String::from("verified"), JsonValue::Bool(true));
                    map.insert(
                        String::from("principal"),
                        JsonValue::String(bound.as_str().to_owned()),
                    );
                    map.insert(
                        String::from("tenant"),
                        JsonValue::String(summary.tenant_id.as_str().to_owned()),
                    );
                    let Ok(count) = json_non_negative_int(summary.entry_count, "entries", stderr)
                    else {
                        return MunioExitCode::GeneralError;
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
    let error_format = requested_output_format(args);
    let mut anchor_dir: Option<PathBuf> = None;
    let mut format: Option<OutputFormat> = None;
    let mut iter = args.iter();

    while let Some(raw_arg) = iter.next() {
        let arg = match os_arg_to_str(raw_arg, "argument", error_format, stdout, stderr) {
            Ok(s) => s,
            Err(code) => return code,
        };
        match arg {
            "--anchor-dir" => {
                if let Err(code) =
                    ensure_flag_unset(&anchor_dir, "--anchor-dir", error_format, stdout, stderr)
                {
                    return code;
                }
                let val =
                    match next_flag_path(&mut iter, "--anchor-dir", error_format, stdout, stderr) {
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
                let val = match next_flag_str(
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
                match parse_output_format(val) {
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

    // Fail closed: no hardware/external signing custody provider is configured in this build.
    emit_cli_error(
        output_format,
        stdout,
        stderr,
        MunioExitCode::PolicyRefused,
        REASON_SIGNING_PROVIDER_UNAVAILABLE,
        &format!(
            "refused ({REASON_SIGNING_PROVIDER_UNAVAILABLE}): configure an isolated signing provider before serving anchor RPCs"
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

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn pid(raw: &str) -> Result<PrincipalId, Box<dyn std::error::Error>> {
        Ok(PrincipalId::parse(raw)?)
    }

    #[cfg(unix)]
    fn sample_trust_config_json() -> String {
        String::from(
            "{\"governance_keys\":[{\"algorithm\":\"ed25519\",\"key_id\":\"gov-0\",\"public_key_hex\":\"00112233\"}],\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\",\"trusted_keys\":[{\"algorithm\":\"ed25519\",\"key_id\":\"anc-0\",\"public_key_hex\":\"aabbccdd\"}]}\n",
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
            cfg.with_bound_trusted_keys(&[key_a.clone(), key_a]),
            Err(ApproverError::CorruptPrincipalBinding(_))
        ));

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
                ApproverError::TrustConfigKeyMismatch,
                MunioExitCode::PolicyRefused,
                "trust_config_key_mismatch",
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
            let base = std::env::var_os("MUNIO_TEST_TMPDIR")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(std::env::temp_dir);
            let pid = std::process::id();
            for _ in 0..64 {
                let seq = STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
                let dir = base.join(format!("{prefix}-{pid}-{seq}"));
                match fs_guard::create_restricted_dir(&dir) {
                    Ok(()) => return Ok(Self(dir)),
                    Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                    Err(err) => return Err(err),
                }
            }
            Err(io::Error::other("temp dir exhausted"))
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    #[cfg(unix)]
    fn write_restricted_file(path: &Path, bytes: &[u8]) -> Result<(), io::Error> {
        let mut opts = fs::OpenOptions::new();
        fs_guard::configure_restricted_rw_create(&mut opts)?;
        opts.truncate(true);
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
        let dir_str = dir.to_string_lossy().into_owned();
        let (code, _, _) = run_cli(&[
            "anchor",
            "init",
            "--anchor-dir",
            &dir_str,
            "--principal",
            "anchor:host-01",
            "--allow-no-excluded-principals",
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
        fs_guard::create_restricted_dir(&dir_as_principal.join(APPROVER_PRINCIPAL_FILE))?;
        assert!(matches!(
            read_bound_principal(&dir_as_principal),
            Err(ApproverError::CorruptPrincipalBinding(_))
        ));

        #[cfg(unix)]
        {
            let real_dir = dir.path().join("real-dir");
            fs_guard::create_restricted_dir(&real_dir)?;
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
        assert_eq!(persisted.bound_anchor_keys().len(), 1);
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

        // Re-bind omitting bound trust config keys fails closed with Conflict.
        let (code, out, _) = run_cli(&[
            "anchor",
            "init",
            "--anchor-dir",
            &anchor_str,
            "--principal",
            "anchor:host-01",
            "--exclude-principal",
            "mgmt:host-01",
            "-o",
            "json",
        ]);
        assert_eq!(code, MunioExitCode::Conflict);
        assert!(out.contains("\"reason\":\"bound_anchor_keys_mismatch\""));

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

        // Unbound anchor directory (initialized without --trust-config) fails closed on verify-log.
        let unbound_dir = dir.path().join("unbound-anchor");
        let unbound_str = unbound_dir.to_string_lossy().into_owned();
        let (code, _, _) = run_cli(&[
            "anchor",
            "init",
            "--anchor-dir",
            &unbound_str,
            "--principal",
            "anchor:unbound-01",
            "--allow-no-excluded-principals",
        ]);
        assert_eq!(code, MunioExitCode::Ok);
        let (code, out, _) = run_cli(&[
            "anchor",
            "verify-log",
            "--anchor-dir",
            &unbound_str,
            "--tenant",
            tenant,
            "--trust-config",
            &trust_cfg_str,
            "-o",
            "json",
        ]);
        assert_eq!(code, MunioExitCode::PolicyRefused);
        assert!(out.contains("\"reason\":\"unbound_anchor_keys\""));

        // Mismatched trust-config key fails closed on verify-log before verifier check.
        let wrong_trust_cfg_path = dir.path().join("wrong-trust.json");
        write_restricted_file(
            &wrong_trust_cfg_path,
            b"{\"governance_keys\":[{\"algorithm\":\"ed25519\",\"key_id\":\"gov-0\",\"public_key_hex\":\"00112233\"}],\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\",\"trusted_keys\":[{\"algorithm\":\"ed25519\",\"key_id\":\"anc-0\",\"public_key_hex\":\"deadbeef\"}]}\n",
        )?;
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
            "-o",
            "json",
        ]);
        assert_eq!(code, MunioExitCode::PolicyRefused);
        assert!(out.contains("\"reason\":\"trust_config_key_mismatch\""));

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
        assert!(out.contains("log_present=false entries=0"));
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
            ])
            .0,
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
            // Owner + group/world-writable bitmask checks (0o022) via shared fs_guard without chmod.
            assert!(
                fs_guard::validate_unix_mode_and_owner(0o700, 1000, 1000, "dir", "owner").is_ok()
            );
            assert!(
                fs_guard::validate_unix_mode_and_owner(0o600, 1000, 1000, "file", "owner").is_ok()
            );
            assert!(
                fs_guard::validate_unix_mode_and_owner(0o750, 1000, 1000, "dir", "owner").is_ok()
            );
            assert!(
                fs_guard::validate_unix_mode_and_owner(0o640, 1000, 1000, "file", "owner").is_ok()
            );
            assert_eq!(
                fs_guard::validate_unix_mode_and_owner(0o775, 1000, 1000, "group-write", "owner"),
                Err(TrustAnchorError::CorruptLog("group-write"))
            );
            assert_eq!(
                fs_guard::validate_unix_mode_and_owner(0o664, 1000, 1000, "group-write", "owner"),
                Err(TrustAnchorError::CorruptLog("group-write"))
            );
            assert_eq!(
                fs_guard::validate_unix_mode_and_owner(0o777, 1000, 1000, "world", "owner"),
                Err(TrustAnchorError::CorruptLog("world"))
            );
            assert_eq!(
                fs_guard::validate_unix_mode_and_owner(0o602, 1000, 1000, "world", "owner"),
                Err(TrustAnchorError::CorruptLog("world"))
            );
            assert_eq!(
                fs_guard::validate_unix_mode_and_owner(0o600, 1001, 1000, "mode", "owner"),
                Err(TrustAnchorError::CorruptLog("owner"))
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

        // Reject embedded LF/CR, non-object JSON, wrong schema, missing fields, bad excluded/bound lists.
        for bad in [
            "{\"a\":1}\n{\"b\":2}\n",
            "{\"a\":1}\r\n",
            "[]\n",
            "{\"allow_empty_excluded_principals\":true,\"authority_principal\":\"anchor:a\",\"bound_anchor_keys\":[],\"excluded_principals\":[],\"schema\":\"wrong\"}\n",
            "{\"allow_empty_excluded_principals\":true,\"authority_principal\":123,\"bound_anchor_keys\":[],\"excluded_principals\":[],\"schema\":\"munio-approver-principal-v1\"}\n",
            "{\"allow_empty_excluded_principals\":\"yes\",\"authority_principal\":\"anchor:a\",\"bound_anchor_keys\":[],\"excluded_principals\":[],\"schema\":\"munio-approver-principal-v1\"}\n",
            "{\"allow_empty_excluded_principals\":false,\"authority_principal\":\"anchor:a\",\"bound_anchor_keys\":[],\"excluded_principals\":[],\"schema\":\"munio-approver-principal-v1\"}\n",
            "{\"allow_empty_excluded_principals\":true,\"authority_principal\":\"anchor:a\",\"bound_anchor_keys\":[],\"excluded_principals\":[\"mgmt:a\"],\"schema\":\"munio-approver-principal-v1\"}\n",
            "{\"allow_empty_excluded_principals\":false,\"authority_principal\":\"anchor:a\",\"bound_anchor_keys\":123,\"excluded_principals\":[\"mgmt:a\"],\"schema\":\"munio-approver-principal-v1\"}\n",
            "{\"allow_empty_excluded_principals\":false,\"authority_principal\":\"anchor:a\",\"bound_anchor_keys\":[1],\"excluded_principals\":[\"mgmt:a\"],\"schema\":\"munio-approver-principal-v1\"}\n",
            "{\"allow_empty_excluded_principals\":false,\"authority_principal\":\"anchor:a\",\"bound_anchor_keys\":[{\"algorithm\":\"ed25519\",\"key_id\":\"k\",\"public_key_sha512\":\"bad\"}],\"excluded_principals\":[\"mgmt:a\"],\"schema\":\"munio-approver-principal-v1\"}\n",
            "{\"allow_empty_excluded_principals\":false,\"authority_principal\":\"anchor:a\",\"bound_anchor_keys\":[],\"excluded_principals\":123,\"schema\":\"munio-approver-principal-v1\"}\n",
            "{\"allow_empty_excluded_principals\":false,\"authority_principal\":\"anchor:a\",\"bound_anchor_keys\":[],\"excluded_principals\":[1],\"schema\":\"munio-approver-principal-v1\"}\n",
            "{\"allow_empty_excluded_principals\":true,\"authority_principal\":\"BAD!\",\"bound_anchor_keys\":[],\"excluded_principals\":[],\"schema\":\"munio-approver-principal-v1\"}\n",
            "{\"allow_empty_excluded_principals\":false,\"authority_principal\":\"anchor:a\",\"bound_anchor_keys\":[],\"excluded_principals\":[\"BAD!\"],\"schema\":\"munio-approver-principal-v1\"}\n",
            "{\"allow_empty_excluded_principals\":true,\"authority_principal\":\"anchor:a\",\"bound_anchor_keys\":[],\"excluded_principals\":[],\"extra\":1,\"schema\":\"munio-approver-principal-v1\"}\n",
            // Non-canonical MCJ-1 formatting (whitespace and unsorted keys) fails closed.
            "{ \"allow_empty_excluded_principals\":true,\"authority_principal\":\"anchor:a\",\"bound_anchor_keys\":[],\"excluded_principals\":[],\"schema\":\"munio-approver-principal-v1\" }\n",
            "{\"schema\":\"munio-approver-principal-v1\",\"allow_empty_excluded_principals\":true,\"authority_principal\":\"anchor:a\",\"bound_anchor_keys\":[],\"excluded_principals\":[]}\n",
            // Duplicate excluded_principals fail closed.
            "{\"allow_empty_excluded_principals\":false,\"authority_principal\":\"anchor:a\",\"bound_anchor_keys\":[],\"excluded_principals\":[\"mgmt:a\",\"mgmt:a\"],\"schema\":\"munio-approver-principal-v1\"}\n",
            // Missing required fields (legacy 3-field payload) fails closed.
            "{\"authority_principal\":\"anchor:a\",\"excluded_principals\":[\"mgmt:a\"],\"schema\":\"munio-approver-principal-v1\"}\n",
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
            b"{\"allow_empty_excluded_principals\":false,\"authority_principal\":\"anchor:a\",\"bound_anchor_keys\":[],\"excluded_principals\":[\"anchor:a\"],\"schema\":\"munio-approver-principal-v1\"}\n",
        )?;
        assert!(matches!(
            read_bound_principal(dir.path()),
            Err(ApproverError::PrincipalOverlap { .. })
        ));
        // Invalid UTF-8 in principal policy file fails closed with Io.
        write_restricted_file(&binding_path, &[0xffu8, 0xfe, b'\n'])?;
        assert!(matches!(
            read_bound_principal(dir.path()),
            Err(ApproverError::Io(_))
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
        let cfg = ApproverPrincipalConfig::new(pid("anchor:retry-01")?, [pid("mgmt:01")?])?;
        let serialized = serialize_principal_policy(&cfg)?;
        let dir_handle = TrustedDirHandle::open_existing(dir.path())?;
        assert!(install_principal_file_no_replace(&dir_handle, &serialized)?);
        // Second no-replace install MUST NOT overwrite existing file and returns Ok(false).
        let cfg2 = ApproverPrincipalConfig::new_allowing_empty_exclusions(pid("anchor:retry-02")?);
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
        // Empty governance_keys fails closed unless explicitly opted in.
        write_restricted_file(
            &cfg_file,
            b"{\"governance_keys\":[],\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\",\"trusted_keys\":[{\"algorithm\":\"ed25519\",\"key_id\":\"k\",\"public_key_hex\":\"aa\"}]}\n",
        )?;
        assert_eq!(
            load_trust_config(&cfg_file).err(),
            Some(ApproverError::CorruptPrincipalBinding(
                "trust config governance_keys must not be empty unless allow_empty_governance_keys is true"
            ))
        );
        // Explicit opt-in with allow_empty_governance_keys=true succeeds.
        write_restricted_file(
            &cfg_file,
            b"{\"allow_empty_governance_keys\":true,\"governance_keys\":[],\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\",\"trusted_keys\":[{\"algorithm\":\"ed25519\",\"key_id\":\"k\",\"public_key_hex\":\"aa\"}]}\n",
        )?;
        let parsed_opt_in = load_trust_config(&cfg_file)?;
        assert!(parsed_opt_in.governance_keys.is_empty());
        assert!(parsed_opt_in.allow_empty_governance_keys);
        assert_eq!(parsed_opt_in.trusted_keys.len(), 1);
        // Explicit allow_empty_governance_keys=false with empty governance_keys still fails closed.
        write_restricted_file(
            &cfg_file,
            b"{\"allow_empty_governance_keys\":false,\"governance_keys\":[],\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\",\"trusted_keys\":[{\"algorithm\":\"ed25519\",\"key_id\":\"k\",\"public_key_hex\":\"aa\"}]}\n",
        )?;
        assert!(matches!(
            load_trust_config(&cfg_file),
            Err(ApproverError::CorruptPrincipalBinding(_))
        ));

        for bad_tc in [
            "not-json\n",
            "[]\n",
            // Missing trailing LF, CRLF, embedded LF, multiple trailing LFs.
            "{\"governance_keys\":[{\"algorithm\":\"ed25519\",\"key_id\":\"g\",\"public_key_hex\":\"bb\"}],\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\",\"trusted_keys\":[{\"algorithm\":\"ed25519\",\"key_id\":\"k\",\"public_key_hex\":\"aa\"}]}",
            "{\"governance_keys\":[{\"algorithm\":\"ed25519\",\"key_id\":\"g\",\"public_key_hex\":\"bb\"}],\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\",\"trusted_keys\":[{\"algorithm\":\"ed25519\",\"key_id\":\"k\",\"public_key_hex\":\"aa\"}]}\r\n",
            "{\"governance_keys\":[{\"algorithm\":\"ed25519\",\"key_id\":\"g\",\"public_key_hex\":\"bb\"}],\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\",\"trusted_keys\":[{\"algorithm\":\"ed25519\",\"key_id\":\"k\",\"public_key_hex\":\"aa\"}]}\n\n",
            "{\"governance_keys\":[],\"profile\":\"hybrid-defense-in-depth\",\n\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\",\"trusted_keys\":[{\"algorithm\":\"ed25519\",\"key_id\":\"k\",\"public_key_hex\":\"aa\"}]}\n",
            // Missing governance_keys fails closed.
            "{\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\",\"trusted_keys\":[{\"algorithm\":\"ed25519\",\"key_id\":\"k\",\"public_key_hex\":\"aa\"}]}\n",
            // Non-boolean allow_empty_governance_keys fails closed.
            "{\"allow_empty_governance_keys\":\"yes\",\"governance_keys\":[],\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\",\"trusted_keys\":[{\"algorithm\":\"ed25519\",\"key_id\":\"k\",\"public_key_hex\":\"aa\"}]}\n",
            "{\"governance_keys\":[],\"profile\":123,\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\",\"trusted_keys\":[]}\n",
            "{\"governance_keys\":[],\"profile\":\"bad\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\",\"trusted_keys\":[]}\n",
            "{\"governance_keys\":[],\"profile\":\"hybrid-defense-in-depth\",\"suite\":123,\"trusted_keys\":[]}\n",
            "{\"governance_keys\":[],\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"bad\",\"trusted_keys\":[]}\n",
            "{\"governance_keys\":[],\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\",\"trusted_keys\":123}\n",
            "{\"governance_keys\":[],\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\",\"trusted_keys\":[]}\n",
            "{\"governance_keys\":[],\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\",\"trusted_keys\":[1]}\n",
            "{\"governance_keys\":[],\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\",\"trusted_keys\":[{\"algorithm\":\"ed25519\",\"key_id\":\"k\"}]}\n",
            "{\"governance_keys\":[],\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\",\"trusted_keys\":[{\"algorithm\":1,\"key_id\":\"k\",\"public_key_hex\":\"aa\"}]}\n",
            "{\"governance_keys\":[],\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\",\"trusted_keys\":[{\"algorithm\":\"ed25519\",\"key_id\":1,\"public_key_hex\":\"aa\"}]}\n",
            "{\"governance_keys\":[],\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\",\"trusted_keys\":[{\"algorithm\":\"ed25519\",\"key_id\":\"k\",\"public_key_hex\":1}]}\n",
            "{\"governance_keys\":[],\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\",\"trusted_keys\":[{\"algorithm\":\"\",\"key_id\":\"k\",\"public_key_hex\":\"aa\"}]}\n",
            "{\"governance_keys\":[],\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\",\"trusted_keys\":[{\"algorithm\":\"ed25519\",\"key_id\":\"\",\"public_key_hex\":\"aa\"}]}\n",
            "{\"governance_keys\":123,\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\",\"trusted_keys\":[{\"algorithm\":\"ed25519\",\"key_id\":\"k\",\"public_key_hex\":\"aa\"}]}\n",
            "{\"extra\":1,\"governance_keys\":[{\"algorithm\":\"ed25519\",\"key_id\":\"g\",\"public_key_hex\":\"bb\"}],\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\",\"trusted_keys\":[{\"algorithm\":\"ed25519\",\"key_id\":\"k\",\"public_key_hex\":\"aa\"}]}\n",
            // Non-canonical MCJ-1 formatting (spaces / unsorted keys) fails closed.
            "{ \"governance_keys\":[{\"algorithm\":\"ed25519\",\"key_id\":\"g\",\"public_key_hex\":\"bb\"}],\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\",\"trusted_keys\":[{\"algorithm\":\"ed25519\",\"key_id\":\"k\",\"public_key_hex\":\"aa\"}] }\n",
            "{\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\",\"governance_keys\":[{\"algorithm\":\"ed25519\",\"key_id\":\"g\",\"public_key_hex\":\"bb\"}],\"profile\":\"hybrid-defense-in-depth\",\"trusted_keys\":[{\"algorithm\":\"ed25519\",\"key_id\":\"k\",\"public_key_hex\":\"aa\"}]}\n",
            // Duplicate trusted_keys and duplicate governance_keys fail closed.
            "{\"governance_keys\":[{\"algorithm\":\"ed25519\",\"key_id\":\"g\",\"public_key_hex\":\"bb\"}],\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\",\"trusted_keys\":[{\"algorithm\":\"ed25519\",\"key_id\":\"k\",\"public_key_hex\":\"aa\"},{\"algorithm\":\"ed25519\",\"key_id\":\"k\",\"public_key_hex\":\"cc\"}]}\n",
            "{\"governance_keys\":[{\"algorithm\":\"ed25519\",\"key_id\":\"g\",\"public_key_hex\":\"bb\"},{\"algorithm\":\"ed25519\",\"key_id\":\"g\",\"public_key_hex\":\"dd\"}],\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\",\"trusted_keys\":[{\"algorithm\":\"ed25519\",\"key_id\":\"k\",\"public_key_hex\":\"aa\"}]}\n",
        ] {
            write_restricted_file(&cfg_file, bad_tc.as_bytes())?;
            assert!(
                matches!(
                    load_trust_config(&cfg_file),
                    Err(ApproverError::CorruptPrincipalBinding(_))
                ),
                "expected CorruptPrincipalBinding for trust config: {bad_tc:?}"
            );
        }
        // Oversized and non-UTF-8 trust config files fail closed.
        write_restricted_file(
            &cfg_file,
            &vec![b'a'; usize::try_from(TRUST_CONFIG_MAX_BYTES)? + 1],
        )?;
        assert!(matches!(
            load_trust_config(&cfg_file),
            Err(ApproverError::CorruptPrincipalBinding(_))
        ));
        write_restricted_file(&cfg_file, &[0xffu8, 0xfe])?;
        assert!(matches!(
            load_trust_config(&cfg_file),
            Err(ApproverError::Io(_))
        ));
        assert!(matches!(
            load_trust_config(&dir.path().join("missing-tc.json")),
            Err(ApproverError::CorruptPrincipalBinding(_))
        ));

        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn cli_handles_non_utf8_os_args_without_panicking() -> TestResult {
        use std::os::unix::ffi::OsStringExt as _;

        let dir = TempDir::new("non-utf8-cli")?;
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
        let mut excluded = Vec::new();
        let mut idx = 0usize;
        loop {
            let raw_p = format!("repo:pad-{idx:04}-xxxxxxxxxxxxxxxxxxxx");
            let p = PrincipalId::parse(&raw_p)?;
            let mut next = excluded.clone();
            next.push(p.clone());
            let candidate = ApproverPrincipalConfig::new(base_auth.clone(), next)?;
            let len = serialize_principal_policy(&candidate)?.len();
            if len + 45 > usize::try_from(PRINCIPAL_FILE_MAX_BYTES).unwrap_or(0) {
                break;
            }
            excluded.push(p);
            idx += 1;
        }
        let mut current = ApproverPrincipalConfig::new(base_auth.clone(), excluded.clone())?;
        let current_len = serialize_principal_policy(&current)?.len();
        let target_len = usize::try_from(PRINCIPAL_FILE_MAX_BYTES).unwrap_or(0);
        // Each additional entry in `"excluded_principals":[...]` adds `,"<str>"` = 3 + str.len().
        let remaining = target_len - current_len;
        let last_len = remaining - 3;
        let last_prefix = "repo:z-";
        let last_str = format!("{last_prefix}{}", "a".repeat(last_len - last_prefix.len()));
        excluded.push(PrincipalId::parse(&last_str)?);
        current = ApproverPrincipalConfig::new(base_auth.clone(), excluded.clone())?;
        let exact_bytes = serialize_principal_policy(&current)?;
        assert_eq!(exact_bytes.len(), target_len);

        // One extra byte exceeds PRINCIPAL_FILE_MAX_BYTES.
        let mut over_excluded = excluded;
        if let Some(last) = over_excluded.pop() {
            let longer = format!("{}b", last.as_str());
            over_excluded.push(PrincipalId::parse(&longer)?);
        }
        let over_cfg = ApproverPrincipalConfig::new(base_auth, over_excluded)?;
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
            let prefix = r#"{"governance_keys":[{"algorithm":"ed25519","key_id":"gov-0","public_key_hex":"0102"}],"profile":"hybrid-defense-in-depth","suite":"mns3-ed25519-mldsa65-slh192s-01","trusted_keys":[{"algorithm":"ed25519","key_id":""#;
            let suffix = "\",\"public_key_hex\":\"0102\"}]}\n";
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
                Some(ApproverError::CorruptPrincipalBinding(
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
        write_restricted_file(
            &full_suite_tc,
            b"{\"governance_keys\":[{\"algorithm\":\"ed25519\",\"key_id\":\"gov-0\",\"public_key_hex\":\"00112233\"}],\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\",\"trusted_keys\":[{\"algorithm\":\"ed25519\",\"key_id\":\"anc-0\",\"public_key_hex\":\"01\"},{\"algorithm\":\"ml-dsa-65\",\"key_id\":\"anc-1\",\"public_key_hex\":\"02\"},{\"algorithm\":\"slh-dsa-sha2-192s\",\"key_id\":\"anc-2\",\"public_key_hex\":\"03\"}]}\n",
        )?;
        let trust_str = full_suite_tc.to_string_lossy().into_owned();
        let tenant = "0193a8b2-7c4d-7e01-8a9b-0123456789ab";

        // Failing stdout write, partial write, and flush failure must return GeneralError.
        for args in [
            vec![],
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
            "principal=anchor:stdout-fail allow_empty_excluded_principals=false bound_anchor_keys=3\n"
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
                public_key: vec![u8::try_from(idx + 1).unwrap_or(1)],
            })
            .collect();
        let authority_cfg = AnchorAuthorityConfig::new(suite, signing_keys)
            .with_ephemeral_in_memory_high_water_store()
            .with_excluded_governance_key_ids(vec![String::from("gov-0")])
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

        // Fallible integer conversion rejects values above i64::MAX instead of clamping.
        let mut int_err = Vec::new();
        assert_eq!(
            json_non_negative_int(42u64, "entries", &mut int_err),
            Ok(JsonValue::Int(42))
        );
        assert_eq!(
            json_non_negative_int(u64::MAX, "entries", &mut int_err),
            Err(MunioExitCode::GeneralError)
        );
        assert!(String::from_utf8_lossy(&int_err).contains("exceeds JSON integer range"));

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
        let expected_empty_key_err = Err(ApproverError::CorruptPrincipalBinding(
            "trust config key algorithm and key_id must not be empty",
        ));
        let JsonValue::Array(empty_alg_entries) =
            parse_mcj1(r#"[{"algorithm":"","key_id":"k1","public_key_hex":"aa"}]"#)
                .map_err(|_| ApproverError::CorruptPrincipalBinding("test json"))?
        else {
            return Err(ApproverError::CorruptPrincipalBinding("expected array").into());
        };
        assert_eq!(
            parse_key_list(&empty_alg_entries, true),
            expected_empty_key_err
        );
        let JsonValue::Array(empty_kid_entries) =
            parse_mcj1(r#"[{"algorithm":"ed25519","key_id":"","public_key_hex":"aa"}]"#)
                .map_err(|_| ApproverError::CorruptPrincipalBinding("test json"))?
        else {
            return Err(ApproverError::CorruptPrincipalBinding("expected array").into());
        };
        assert_eq!(
            parse_key_list(&empty_kid_entries, true),
            expected_empty_key_err
        );

        // `load_trust_config` rejects CRLF (only `\r`) and multi-line LF (only `\n`) independently
        // with the exact single-line diagnostic before JSON parsing.
        let expected_single_line_err = Some(ApproverError::CorruptPrincipalBinding(
            "trust config must be a single LF-terminated line",
        ));
        let crlf_path = dir.path().join("trust-crlf.json");
        std::fs::write(&crlf_path, b"{\"a\":1}\r\n")
            .map_err(|err| ApproverError::Io(err.to_string()))?;
        assert_eq!(
            load_trust_config(&crlf_path).err(),
            expected_single_line_err
        );

        let multi_lf_path = dir.path().join("trust-multi-lf.json");
        std::fs::write(&multi_lf_path, b"{\"a\":1}\n{}\n")
            .map_err(|err| ApproverError::Io(err.to_string()))?;
        assert_eq!(
            load_trust_config(&multi_lf_path).err(),
            expected_single_line_err
        );

        Ok(())
    }
}
