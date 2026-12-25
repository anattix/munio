//! `MNB-1` bundle manifest, TUF metadata models, detached signature files, allowed path
//! grammar, and lossless MCJ-1 canonical serialization/parsing.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use munio_contracts::digest::{Sha256Digest, Sha512Digest};
use munio_contracts::ids::TenantId;
use munio_contracts::mcj1::{self, JsonValue, MCJ1_MAX_SAFE_INT};
use munio_contracts::protection::{EncryptedEnvelopeRef, PayloadClass};
use munio_crypto::registry::{AssuranceLabel, CryptoProfile, SignatureDomain, SignatureSuite};
use munio_crypto::verify::{ComponentSignature, TrustedComponentKey};
use munio_evidence::base64::{decode_standard, encode_standard};

use crate::error::BundleError;

/// Exact supported `MNB-1` manifest and metadata schema version.
pub const MNB1_SCHEMA_VERSION: &str = "0.1";

/// Exact supported portable bundle container format identifier.
pub const MNB1_BUNDLE_FORMAT: &str = "MNB-1";

/// Maximum admitted byte length of a logical bundle identifier.
pub const MAX_IDENTIFIER_LEN: usize = 96;

/// Maximum admitted byte length of a logical signer key identifier.
///
/// Bounded to `95` ASCII bytes so `<key-id>.json` (`<= 100` bytes) always fits within the fixed
/// 100-byte POSIX ustar `name` field without PAX or GNU extensions.
pub const MAX_KEY_ID_LEN: usize = 95;

/// Maximum admitted entries in a `critical_extensions` array.
pub const MAX_CRITICAL_EXTENSIONS: usize = 32;

/// Content-addressed digest algorithm used in `objects/<algorithm>/<hex>` archive paths.
///
/// Uncompressed POSIX ustar without PAX/GNU extensions caps the final filename component at 100
/// bytes, so `MNB-1` uses SHA-256 (`objects/sha256/<64 lowercase hex>`) for content-addressed
/// archive paths while every manifest entry and TUF target record binds both SHA-256 and SHA-512
/// payload digests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum ObjectDigestAlgorithm {
    /// FIPS 180-4 SHA-256 (64 lowercase hex characters).
    Sha256,
}

impl ObjectDigestAlgorithm {
    /// Canonical path segment name for this digest algorithm.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sha256 => "sha256",
        }
    }

    /// Parse a canonical path segment name.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "sha256" => Some(Self::Sha256),
            _ => None,
        }
    }
}

/// Functional artifact class of an `MNB-1` portable bundle.
///
/// Each artifact class requires its own out-of-band pinned trust root before import.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ArtifactClass {
    /// Desired-state policy or configuration bundle (`policy-bundle`).
    PolicyBundle,
    /// Software or patch catalog bundle (`package-catalog`).
    PackageCatalog,
    /// Compliance pack definition bundle (`compliance-pack`).
    CompliancePack,
    /// Portable compliance or audit evidence export (`evidence-export`).
    EvidenceExport,
    /// Self-mode or control-plane state export (`state-snapshot`).
    StateSnapshot,
    /// Trust-root or cryptographic profile governance update (`trust-update`).
    TrustUpdate,
}

impl ArtifactClass {
    /// Canonical wire string for this artifact class.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PolicyBundle => "policy-bundle",
            Self::PackageCatalog => "package-catalog",
            Self::CompliancePack => "compliance-pack",
            Self::EvidenceExport => "evidence-export",
            Self::StateSnapshot => "state-snapshot",
            Self::TrustUpdate => "trust-update",
        }
    }

    /// Parse a canonical wire artifact class string.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "policy-bundle" => Some(Self::PolicyBundle),
            "package-catalog" => Some(Self::PackageCatalog),
            "compliance-pack" => Some(Self::CompliancePack),
            "evidence-export" => Some(Self::EvidenceExport),
            "state-snapshot" => Some(Self::StateSnapshot),
            "trust-update" => Some(Self::TrustUpdate),
            _ => None,
        }
    }
}

impl fmt::Display for ArtifactClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// TUF and bundle signing roles permitted in `signatures/<role>/<key-id>.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BundleRole {
    /// Offline root-of-trust role (`root`).
    Root,
    /// Online freshness timestamp role (`timestamp`).
    Timestamp,
    /// Consistent snapshot role (`snapshot`).
    Snapshot,
    /// Artifact targets authorization role (`targets`).
    Targets,
    /// Bundle manifest exporter role (`manifest`).
    Manifest,
}

impl BundleRole {
    /// All five TUF/bundle roles in canonical order.
    pub const ALL: [Self; 5] = [
        Self::Root,
        Self::Timestamp,
        Self::Snapshot,
        Self::Targets,
        Self::Manifest,
    ];

    /// Canonical wire and path segment name for this role.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Root => "root",
            Self::Timestamp => "timestamp",
            Self::Snapshot => "snapshot",
            Self::Targets => "targets",
            Self::Manifest => "manifest",
        }
    }

    /// Parse a canonical wire/path role name.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "root" => Some(Self::Root),
            "timestamp" => Some(Self::Timestamp),
            "snapshot" => Some(Self::Snapshot),
            "targets" => Some(Self::Targets),
            "manifest" => Some(Self::Manifest),
            _ => None,
        }
    }

    /// Expected [`SignatureDomain`] for detached signatures produced by this role.
    #[must_use]
    pub const fn expected_domain(self) -> SignatureDomain {
        match self {
            Self::Root => SignatureDomain::TrustRootUpdate,
            Self::Timestamp | Self::Snapshot | Self::Targets | Self::Manifest => {
                SignatureDomain::ContentManifest
            }
        }
    }
}

impl fmt::Display for BundleRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Semantic kind of an entry declared in `manifest.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EntryContentKind {
    /// TUF root metadata file (`trust/root/<version>.json`).
    TrustRoot,
    /// Content-addressed opaque or MCJ-1 payload object (`objects/<alg>/<hex>`).
    Object,
    /// Embedded Munio evidence record (`objects/<alg>/<hex>`) validated via `munio-evidence`.
    EvidenceRecord,
    /// Sealed protected-class envelope payload (`objects/<alg>/<hex>`).
    SealedEnvelope,
}

impl EntryContentKind {
    /// Canonical wire string for this content kind.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TrustRoot => "trust-root",
            Self::Object => "object",
            Self::EvidenceRecord => "evidence-record",
            Self::SealedEnvelope => "sealed-envelope",
        }
    }

    /// Parse a canonical wire content kind string.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "trust-root" => Some(Self::TrustRoot),
            "object" => Some(Self::Object),
            "evidence-record" => Some(Self::EvidenceRecord),
            "sealed-envelope" => Some(Self::SealedEnvelope),
            _ => None,
        }
    }
}

/// Classified archive entry path conforming to the `MNB-1` allowed path grammar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntryPathClass {
    /// Top-level `manifest.json`.
    Manifest,
    /// Versioned TUF root metadata `trust/root/<version>.json`.
    TrustRoot {
        /// Positive monotonic root version (`>= 1`).
        version: u64,
    },
    /// TUF timestamp metadata `trust/timestamp.json`.
    TrustTimestamp,
    /// TUF snapshot metadata `trust/snapshot.json`.
    TrustSnapshot,
    /// TUF targets metadata `trust/targets.json`.
    TrustTargets,
    /// Content-addressed object `objects/<algorithm>/<hex>`.
    Object {
        /// Digest algorithm naming the directory segment.
        algorithm: ObjectDigestAlgorithm,
        /// Lowercase canonical hex digest matching `algorithm`.
        digest_hex: String,
    },
    /// Detached signature file:
    /// - `signatures/root/<version>/<key-id>.json` for [`BundleRole::Root`]
    ///   (`root_version: Some(version)`)
    /// - `signatures/<role>/<key-id>.json` for all other roles (`root_version: None`)
    Signature {
        /// Signing role directory.
        role: BundleRole,
        /// Target root version for `signatures/root/<version>/<key-id>.json`, or `None` for
        /// non-root roles.
        root_version: Option<u64>,
        /// Logical signer key identifier (without `.json` suffix).
        key_id: String,
    },
}

/// Validate a bounded lowercase/alphanumeric logical signer key identifier (`1..=95` ASCII bytes).
///
/// Rejects empty strings, lengths above [`MAX_KEY_ID_LEN`] (preserving the 100-byte POSIX ustar
/// `name` field for `<key-id>.json`), leading/trailing dots, `".."`, slashes, whitespace, control
/// characters, and Windows reserved device stems (`con`, `prn`, `aux`, `nul`, `com1`..=`com9`,
/// `lpt1`..=`lpt9`).
pub(crate) fn is_valid_key_id(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_KEY_ID_LEN {
        return false;
    }
    if bytes[0] == b'.' || bytes[bytes.len() - 1] == b'.' || raw.contains("..") {
        return false;
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
    {
        return false;
    }
    let stem = raw.split('.').next().unwrap_or(raw);
    !matches!(
        stem,
        "con"
            | "prn"
            | "aux"
            | "nul"
            | "com1"
            | "com2"
            | "com3"
            | "com4"
            | "com5"
            | "com6"
            | "com7"
            | "com8"
            | "com9"
            | "lpt1"
            | "lpt2"
            | "lpt3"
            | "lpt4"
            | "lpt5"
            | "lpt6"
            | "lpt7"
            | "lpt8"
            | "lpt9"
    )
}

/// Validate a bounded bundle identifier (`1..=96` ASCII bytes, `[a-zA-Z0-9._:-]`).
pub(crate) fn is_valid_bundle_id(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_IDENTIFIER_LEN {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'))
}

/// Verify that a parsed MCJ-1 [`JsonValue`] tree does not exceed `max_nesting_depth`.
///
/// Counts container (`Array` / `Object`) nesting depth iteratively to match `munio_contracts::mcj1`.
///
/// # Errors
///
/// Returns [`BundleError::SizeLimit`] with `dimension = "nesting_depth"` if container depth
/// exceeds `max_nesting_depth`.
pub(crate) fn check_json_value_depth(
    root: &JsonValue,
    max_nesting_depth: usize,
) -> Result<(), BundleError> {
    let mut stack: Vec<(&JsonValue, usize)> = vec![(root, 0)];
    while let Some((val, depth)) = stack.pop() {
        match val {
            JsonValue::Array(items) => {
                let next_depth = depth.saturating_add(1);
                if next_depth > max_nesting_depth {
                    return Err(BundleError::SizeLimit {
                        dimension: "nesting_depth",
                    });
                }
                for item in items {
                    stack.push((item, next_depth));
                }
            }
            JsonValue::Object(map) => {
                let next_depth = depth.saturating_add(1);
                if next_depth > max_nesting_depth {
                    return Err(BundleError::SizeLimit {
                        dimension: "nesting_depth",
                    });
                }
                for child in map.values() {
                    stack.push((child, next_depth));
                }
            }
            JsonValue::Null | JsonValue::Bool(_) | JsonValue::Int(_) | JsonValue::String(_) => {}
        }
    }
    Ok(())
}

/// Verify that raw UTF-8 MCJ-1 metadata bytes do not exceed `max_nesting_depth`.
#[cfg(test)]
pub(crate) fn check_mcj1_depth(bytes: &[u8], max_nesting_depth: usize) -> Result<(), BundleError> {
    let text = std::str::from_utf8(bytes).map_err(|_| BundleError::SchemaViolation {
        detail: "MCJ-1 payload is not valid UTF-8",
    })?;
    let root = mcj1::parse(text)?;
    check_json_value_depth(&root, max_nesting_depth)
}

/// Parse a strictly canonical decimal unsigned integer `>= 1` (no leading zeros, digits only).
fn parse_canonical_positive_u64(raw: &str) -> Option<u64> {
    let bytes = raw.as_bytes();
    if bytes.is_empty() || bytes[0] == b'0' || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let val = raw.parse::<u64>().ok()?;
    if val == 0 || val > (MCJ1_MAX_SAFE_INT as u64) {
        return None;
    }
    Some(val)
}

/// Classify and validate an archive entry path against the closed `MNB-1` path grammar.
///
/// # Errors
///
/// Returns [`BundleError::InvalidEntryPath`] for any path outside `manifest.json`,
/// `trust/root/<version>.json`, `trust/{timestamp,snapshot,targets}.json`,
/// `objects/<alg>/<hex>`, `signatures/root/<version>/<key-id>.json`, or
/// `signatures/<non-root-role>/<key-id>.json`.
pub fn classify_entry_path(path: &str) -> Result<EntryPathClass, BundleError> {
    let invalid = || BundleError::InvalidEntryPath {
        path: BundleError::sanitize(path),
    };
    if path == "manifest.json" {
        return Ok(EntryPathClass::Manifest);
    }
    if path == "trust/timestamp.json" {
        return Ok(EntryPathClass::TrustTimestamp);
    }
    if path == "trust/snapshot.json" {
        return Ok(EntryPathClass::TrustSnapshot);
    }
    if path == "trust/targets.json" {
        return Ok(EntryPathClass::TrustTargets);
    }
    if let Some(rest) = path.strip_prefix("trust/root/") {
        let Some(ver_str) = rest.strip_suffix(".json") else {
            return Err(invalid());
        };
        if ver_str.contains('/') {
            return Err(invalid());
        }
        let version = parse_canonical_positive_u64(ver_str).ok_or_else(invalid)?;
        return Ok(EntryPathClass::TrustRoot { version });
    }
    if let Some(rest) = path.strip_prefix("objects/") {
        let mut parts = rest.split('/');
        let alg_str = parts.next().ok_or_else(invalid)?;
        let hex = parts.next().ok_or_else(invalid)?;
        if parts.next().is_some() {
            return Err(invalid());
        }
        let algorithm = ObjectDigestAlgorithm::parse(alg_str).ok_or_else(invalid)?;
        match algorithm {
            ObjectDigestAlgorithm::Sha256 => {
                Sha256Digest::from_hex(hex).map_err(|_| invalid())?;
            }
        }
        return Ok(EntryPathClass::Object {
            algorithm,
            digest_hex: hex.to_owned(),
        });
    }
    if let Some(rest) = path.strip_prefix("signatures/") {
        let mut parts = rest.split('/');
        let role_str = parts.next().ok_or_else(invalid)?;
        let role = BundleRole::parse(role_str).ok_or_else(invalid)?;
        let (root_version, file) = if role == BundleRole::Root {
            let ver_str = parts.next().ok_or_else(invalid)?;
            let file = parts.next().ok_or_else(invalid)?;
            if parts.next().is_some() {
                return Err(invalid());
            }
            let version = parse_canonical_positive_u64(ver_str).ok_or_else(invalid)?;
            (Some(version), file)
        } else {
            let file = parts.next().ok_or_else(invalid)?;
            if parts.next().is_some() {
                return Err(invalid());
            }
            (None, file)
        };
        let key_id = file.strip_suffix(".json").ok_or_else(invalid)?;
        if !is_valid_key_id(key_id) {
            return Err(invalid());
        }
        return Ok(EntryPathClass::Signature {
            role,
            root_version,
            key_id: key_id.to_owned(),
        });
    }
    Err(invalid())
}

/// Sealed protected-payload projection metadata recorded in `manifest.json` when
/// `payload_class.is_protected()` holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedBundleProjection {
    /// Required three-family envelope suite identifier (must equal
    /// [`munio_contracts::protection::MNE3_SUITE_ID`]).
    pub suite: String,
    /// Recipient custody key-set identifier.
    pub recipient_keyset_id: String,
    /// Immutable recipient custody key-set epoch bound to this sealed projection.
    pub recipient_keyset_epoch: u64,
    /// SHA-512 digest of the custody-sealed envelope payload.
    pub envelope_sha512: Sha512Digest,
    /// SHA-256 digest of the sealed plaintext payload (for binding without exposure).
    pub plaintext_sha256: Sha256Digest,
    /// Archive path (`objects/<alg>/<hex>`) containing the sealed envelope bytes.
    pub object_path: String,
}

/// Single content or trust entry recorded inside `manifest.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestEntry {
    /// Canonical relative archive path (`trust/*` or `objects/<alg>/<hex>`).
    pub path: String,
    /// Exact byte length of the archive entry payload.
    pub size: u64,
    /// FIPS 180-4 SHA-256 digest of the entry payload bytes.
    pub sha256: Sha256Digest,
    /// FIPS 180-4 SHA-512 digest of the entry payload bytes.
    pub sha512: Sha512Digest,
    /// Semantic content kind of this entry.
    pub content_kind: EntryContentKind,
    /// Forward-compatible optional non-critical entry fields preserved losslessly.
    pub extra_fields: BTreeMap<String, JsonValue>,
}

/// Top-level `MNB-1` bundle manifest (`manifest.json`).
///
/// The manifest never hashes itself (`manifest.json`) and never lists detached signature files
/// (`signatures/<role>/<key-id>.json`). Unknown non-critical top-level fields are retained in
/// `extra_fields` for lossless MCJ-1 round-trip fidelity, while any unknown entry in
/// `critical_extensions` fails closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleManifest {
    /// Exact schema version (`"0.1"`).
    pub schema_version: String,
    /// Exact container format (`"MNB-1"`).
    pub bundle_format: String,
    /// Logical bundle identifier.
    pub bundle_id: String,
    /// Functional artifact class.
    pub artifact_class: ArtifactClass,
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Bundle creation Unix epoch seconds (`>= 1`).
    pub created_at_epoch_secs: u64,
    /// Cryptographic profile governing signature and protection checks.
    pub crypto_profile: CryptoProfile,
    /// Cryptographic profile epoch (`0` at implicit hybrid genesis; non-genesis or non-default
    /// profiles require `crypto_selection_ref`).
    pub crypto_profile_epoch: u64,
    /// Optional profile-selection SHA-512 reference (forbidden for implicit hybrid genesis,
    /// required for non-genesis epochs or non-default profiles such as CNSA 2.0).
    pub crypto_selection_ref: Option<Sha512Digest>,
    /// Payload protection class.
    pub payload_class: PayloadClass,
    /// Required sealed envelope projection when `payload_class.is_protected()`.
    pub sealed_projection: Option<SealedBundleProjection>,
    /// Declared entries (`trust/*` and `objects/*`) in strict lexical UTF-8 order.
    pub entries: Vec<ManifestEntry>,
    /// Declared critical extensions (any unknown entry fails closed).
    pub critical_extensions: Vec<String>,
    /// Forward-compatible optional non-critical top-level fields preserved losslessly.
    pub extra_fields: BTreeMap<String, JsonValue>,
}

/// Canonical cryptographic identity of a composite TUF key-set, independent of logical
/// `key_id` aliases or component labels.
///
/// Two [`TufKeySpec`] entries share the same `CryptoKeyIdentity` whenever they declare the same
/// [`SignatureSuite`] and identical ordered `(algorithm, public_key)` tuples.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CryptoKeyIdentity {
    /// Registered composite signature suite.
    pub suite: SignatureSuite,
    /// Ordered `(algorithm, public_key)` verification key material.
    pub components: Vec<(String, Vec<u8>)>,
}

impl Ord for CryptoKeyIdentity {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.suite
            .as_str()
            .cmp(other.suite.as_str())
            .then_with(|| self.components.cmp(&other.components))
    }
}

impl PartialOrd for CryptoKeyIdentity {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// Public verification key-set entry inside TUF root metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TufKeySpec {
    /// Registered composite signature suite for this signer key-set.
    pub suite: SignatureSuite,
    /// Ordered component verification keys matching `suite.component_algorithms()`.
    pub components: Vec<TrustedComponentKey>,
}

impl TufKeySpec {
    /// Compute the canonical cryptographic identity for this composite key-set, ignoring logical
    /// `key_id` strings and component labels so key aliases cannot bypass role separation or
    /// threshold accounting.
    #[must_use]
    pub fn crypto_identity(&self) -> CryptoKeyIdentity {
        CryptoKeyIdentity {
            suite: self.suite,
            components: self
                .components
                .iter()
                .map(|c| (c.algorithm.clone(), c.public_key.clone()))
                .collect(),
        }
    }
}

/// Role threshold and authorized key identifiers inside TUF root metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TufRoleSpec {
    /// Minimum distinct authorized keys required to sign for this role (`>= 1`).
    pub threshold: usize,
    /// Authorized key identifiers (each present in `TufRootMetadata::keys`, strictly sorted/unique).
    pub key_ids: Vec<String>,
}

/// TUF root metadata (`trust/root/<version>.json`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TufRootMetadata {
    /// Exact schema version (`"0.1"`).
    pub schema_version: String,
    /// Artifact class bound to this trust root.
    pub artifact_class: ArtifactClass,
    /// Monotonic root metadata version (`>= 1`).
    pub version: u64,
    /// Expiry instant (Unix epoch seconds).
    pub expires_at_epoch_secs: u64,
    /// Monotonic trust-floor epoch (`>= 1`).
    pub trust_floor_epoch: u64,
    /// Monotonic revocation epoch (`>= 0`).
    pub revocation_epoch: u64,
    /// Trusted key-sets indexed by logical `key_id`.
    pub keys: BTreeMap<String, TufKeySpec>,
    /// Role threshold and key bindings (all 5 roles required, keys strictly disjoint across roles).
    pub roles: BTreeMap<BundleRole, TufRoleSpec>,
    /// Critical extensions (any unknown entry fails closed).
    pub critical_extensions: Vec<String>,
}

/// TUF timestamp metadata (`trust/timestamp.json`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TufTimestampMetadata {
    /// Exact schema version (`"0.1"`).
    pub schema_version: String,
    /// Monotonic timestamp version (`>= 1`).
    pub version: u64,
    /// Expiry instant (Unix epoch seconds).
    pub expires_at_epoch_secs: u64,
    /// Expected `trust/snapshot.json` version (`>= 1`).
    pub snapshot_version: u64,
    /// Exact byte length of `trust/snapshot.json`.
    pub snapshot_size: u64,
    /// Exact SHA-256 digest of `trust/snapshot.json`.
    pub snapshot_sha256: Sha256Digest,
    /// Exact SHA-512 digest of `trust/snapshot.json`.
    pub snapshot_sha512: Sha512Digest,
    /// Critical extensions (any unknown entry fails closed).
    pub critical_extensions: Vec<String>,
}

/// TUF snapshot metadata (`trust/snapshot.json`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TufSnapshotMetadata {
    /// Exact schema version (`"0.1"`).
    pub schema_version: String,
    /// Monotonic snapshot version (`>= 1`).
    pub version: u64,
    /// Expiry instant (Unix epoch seconds).
    pub expires_at_epoch_secs: u64,
    /// Expected `trust/targets.json` version (`>= 1`).
    pub targets_version: u64,
    /// Exact byte length of `trust/targets.json`.
    pub targets_size: u64,
    /// Exact SHA-256 digest of `trust/targets.json`.
    pub targets_sha256: Sha256Digest,
    /// Exact SHA-512 digest of `trust/targets.json`.
    pub targets_sha512: Sha512Digest,
    /// Exact byte length of `manifest.json`.
    pub manifest_size: u64,
    /// Exact SHA-256 digest of `manifest.json`.
    pub manifest_sha256: Sha256Digest,
    /// Exact SHA-512 digest of `manifest.json`.
    pub manifest_sha512: Sha512Digest,
    /// Critical extensions (any unknown entry fails closed).
    pub critical_extensions: Vec<String>,
}

/// Exact size and dual-hash digest commitment for one target file in `trust/targets.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetFileDigest {
    /// Exact byte length.
    pub size: u64,
    /// Exact SHA-256 digest.
    pub sha256: Sha256Digest,
    /// Exact SHA-512 digest.
    pub sha512: Sha512Digest,
}

/// TUF targets metadata (`trust/targets.json`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TufTargetsMetadata {
    /// Exact schema version (`"0.1"`).
    pub schema_version: String,
    /// Monotonic targets version (`>= 1`).
    pub version: u64,
    /// Expiry instant (Unix epoch seconds).
    pub expires_at_epoch_secs: u64,
    /// Authenticated target entries covering `manifest.json` and every `objects/<alg>/<hex>` entry.
    pub targets: BTreeMap<String, TargetFileDigest>,
    /// Critical extensions (any unknown entry fails closed).
    pub critical_extensions: Vec<String>,
}

/// Detached co-signature record stored at `signatures/<role>/<key-id>.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetachedSignatureFile {
    /// Exact schema version (`"0.1"`).
    pub schema_version: String,
    /// Signing role matching the directory segment of the signature path.
    pub role: BundleRole,
    /// Logical key identifier matching the filename stem of the signature path.
    pub key_id: String,
    /// Exact archive entry path covered by this detached signature.
    pub target_path: String,
    /// Cryptographic signature domain.
    pub domain: SignatureDomain,
    /// Registered composite signature suite.
    pub suite: SignatureSuite,
    /// SHA-256 digest of the canonical signed subject bytes.
    pub subject_sha256: Sha256Digest,
    /// SHA-512 digest of the canonical signed subject bytes.
    pub subject_sha512: Sha512Digest,
    /// Ordered component signatures matching `suite.component_algorithms()`.
    pub components: Vec<ComponentSignature>,
    /// Optional signed exception reference for reduced-diversity suites.
    pub exception_ref: Option<Sha512Digest>,
    /// Optional explicit assurance label bound to verification policy.
    pub assurance_label: Option<AssuranceLabel>,
    /// Critical extensions (any unknown entry fails closed).
    pub critical_extensions: Vec<String>,
}

fn u64_to_mcj1_int(value: u64, detail: &'static str) -> Result<JsonValue, BundleError> {
    if value > (MCJ1_MAX_SAFE_INT as u64) {
        return Err(BundleError::SchemaViolation { detail });
    }
    let signed = i64::try_from(value).map_err(|_| BundleError::SchemaViolation { detail })?;
    Ok(JsonValue::Int(signed))
}

fn parse_json_object_with_max_depth(
    bytes: &[u8],
    max_nesting_depth: Option<usize>,
) -> Result<BTreeMap<String, JsonValue>, BundleError> {
    let text = std::str::from_utf8(bytes).map_err(|_| BundleError::SchemaViolation {
        detail: "metadata is not valid UTF-8",
    })?;
    let val = mcj1::parse(text)?;
    if let Some(max_depth) = max_nesting_depth {
        check_json_value_depth(&val, max_depth)?;
    }
    match val {
        JsonValue::Object(map) => Ok(map),
        _ => Err(BundleError::SchemaViolation {
            detail: "JSON root must be an object",
        }),
    }
}

fn req_str<'a>(
    map: &'a BTreeMap<String, JsonValue>,
    key: &str,
    detail: &'static str,
) -> Result<&'a str, BundleError> {
    match map.get(key) {
        Some(JsonValue::String(s)) => Ok(s.as_str()),
        _ => Err(BundleError::SchemaViolation { detail }),
    }
}

fn req_u64(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
    detail: &'static str,
) -> Result<u64, BundleError> {
    match map.get(key) {
        Some(JsonValue::Int(v)) => {
            u64::try_from(*v).map_err(|_| BundleError::SchemaViolation { detail })
        }
        _ => Err(BundleError::SchemaViolation { detail }),
    }
}

fn req_positive_u64(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
    detail: &'static str,
) -> Result<u64, BundleError> {
    let val = req_u64(map, key, detail)?;
    if val == 0 {
        return Err(BundleError::SchemaViolation { detail });
    }
    Ok(val)
}

fn req_sha256(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
    detail: &'static str,
) -> Result<Sha256Digest, BundleError> {
    let raw = req_str(map, key, detail)?;
    Sha256Digest::from_hex(raw).map_err(|_| BundleError::SchemaViolation { detail })
}

fn req_sha512(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
    detail: &'static str,
) -> Result<Sha512Digest, BundleError> {
    let raw = req_str(map, key, detail)?;
    Sha512Digest::from_hex(raw).map_err(|_| BundleError::SchemaViolation { detail })
}

fn opt_sha512(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
    detail: &'static str,
) -> Result<Option<Sha512Digest>, BundleError> {
    match map.get(key) {
        None => Ok(None),
        Some(JsonValue::String(raw)) => Sha512Digest::from_hex(raw)
            .map(Some)
            .map_err(|_| BundleError::SchemaViolation { detail }),
        Some(_) => Err(BundleError::SchemaViolation { detail }),
    }
}

fn check_schema_version(map: &BTreeMap<String, JsonValue>) -> Result<String, BundleError> {
    let observed = req_str(map, "schema_version", "missing schema_version")?;
    if observed != MNB1_SCHEMA_VERSION {
        return Err(BundleError::UnsupportedSchemaVersion {
            observed: BundleError::sanitize(observed),
        });
    }
    Ok(observed.to_owned())
}

fn check_critical_extensions(
    map: &BTreeMap<String, JsonValue>,
) -> Result<Vec<String>, BundleError> {
    let Some(raw) = map.get("critical_extensions") else {
        return Ok(Vec::new());
    };
    let JsonValue::Array(items) = raw else {
        return Err(BundleError::SchemaViolation {
            detail: "critical_extensions must be an array",
        });
    };
    if items.len() > MAX_CRITICAL_EXTENSIONS {
        return Err(BundleError::SchemaViolation {
            detail: "critical_extensions exceeds maximum length",
        });
    }
    if let Some(item) = items.first() {
        let JsonValue::String(ext) = item else {
            return Err(BundleError::SchemaViolation {
                detail: "critical_extensions elements must be strings",
            });
        };
        if ext.is_empty() {
            return Err(BundleError::SchemaViolation {
                detail: "critical_extensions cannot contain empty string",
            });
        }
        return Err(BundleError::UnknownCriticalExtension {
            extension: BundleError::sanitize(ext),
        });
    }
    Err(BundleError::SchemaViolation {
        detail: "metadata bytes are not canonical MCJ-1",
    })
}

fn ensure_canonical_mcj1_bytes(observed: &[u8], canonical: &[u8]) -> Result<(), BundleError> {
    if observed != canonical {
        return Err(BundleError::SchemaViolation {
            detail: "metadata bytes are not canonical MCJ-1",
        });
    }
    Ok(())
}

fn reject_unknown_keys(
    map: &BTreeMap<String, JsonValue>,
    allowed: &[&str],
    detail: &'static str,
) -> Result<(), BundleError> {
    for key in map.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(BundleError::SchemaViolation { detail });
        }
    }
    Ok(())
}

fn check_entry_path_matches_kind(path: &str, kind: EntryContentKind) -> Result<(), BundleError> {
    let class = classify_entry_path(path)?;
    let ok = matches!(
        (class, kind),
        (
            EntryPathClass::TrustRoot { .. },
            EntryContentKind::TrustRoot
        ) | (
            EntryPathClass::Object { .. },
            EntryContentKind::Object
                | EntryContentKind::EvidenceRecord
                | EntryContentKind::SealedEnvelope,
        )
    );
    if !ok {
        return Err(BundleError::SchemaViolation {
            detail: "manifest entry path does not match content_kind or is forbidden in manifest",
        });
    }
    Ok(())
}

const MANIFEST_KNOWN_TOP_KEYS: &[&str] = &[
    "schema_version",
    "bundle_format",
    "bundle_id",
    "artifact_class",
    "tenant_id",
    "created_at_epoch_secs",
    "crypto_profile",
    "crypto_profile_epoch",
    "crypto_selection_ref",
    "payload_class",
    "sealed_projection",
    "entries",
    "critical_extensions",
];

const MANIFEST_ENTRY_KNOWN_KEYS: &[&str] = &[
    "path",
    "size",
    "sha256",
    "sha512",
    "content_kind",
    "critical_extensions",
];

impl BundleManifest {
    /// Validate all structural invariants on an in-memory manifest before serialization or use.
    ///
    /// # Errors
    ///
    /// Returns [`BundleError`] on unsupported version/format, unknown critical extensions,
    /// unsorted or duplicate entries, forbidden manifest/signature self-references, or missing
    /// sealed projection for protected payload classes.
    pub fn validate(&self) -> Result<(), BundleError> {
        if self.schema_version != MNB1_SCHEMA_VERSION {
            return Err(BundleError::UnsupportedSchemaVersion {
                observed: BundleError::sanitize(&self.schema_version),
            });
        }
        if self.bundle_format != MNB1_BUNDLE_FORMAT {
            return Err(BundleError::UnsupportedBundleFormat {
                observed: BundleError::sanitize(&self.bundle_format),
            });
        }
        if let Some(ext) = self.critical_extensions.first() {
            return Err(BundleError::UnknownCriticalExtension {
                extension: BundleError::sanitize(ext),
            });
        }
        if !is_valid_bundle_id(&self.bundle_id) {
            return Err(BundleError::SchemaViolation {
                detail: "invalid bundle_id",
            });
        }
        if self.created_at_epoch_secs == 0
            || self.created_at_epoch_secs > (MCJ1_MAX_SAFE_INT as u64)
        {
            return Err(BundleError::SchemaViolation {
                detail: "invalid created_at_epoch_secs",
            });
        }
        if self.crypto_profile_epoch > (MCJ1_MAX_SAFE_INT as u64) {
            return Err(BundleError::SchemaViolation {
                detail: "crypto_profile_epoch exceeds MCJ-1 safe integer range",
            });
        }
        let is_implicit_genesis = self.crypto_profile == CryptoProfile::HybridDefenseInDepth
            && self.crypto_profile_epoch == 0;
        if is_implicit_genesis && self.crypto_selection_ref.is_some() {
            return Err(BundleError::SchemaViolation {
                detail: "implicit hybrid genesis epoch must not carry crypto_selection_ref",
            });
        }
        if !is_implicit_genesis && self.crypto_selection_ref.is_none() {
            return Err(BundleError::SchemaViolation {
                detail: "non-genesis or non-default crypto profile requires crypto_selection_ref",
            });
        }
        if self.payload_class.is_protected() {
            let Some(proj) = &self.sealed_projection else {
                return Err(BundleError::ProtectedPayloadRequired);
            };
            if proj.recipient_keyset_epoch > (MCJ1_MAX_SAFE_INT as u64) {
                return Err(BundleError::SchemaViolation {
                    detail: "sealed_projection.recipient_keyset_epoch exceeds MCJ-1 safe integer range",
                });
            }
            EncryptedEnvelopeRef::new(
                &proj.suite,
                self.payload_class,
                self.tenant_id.clone(),
                proj.recipient_keyset_id.clone(),
                proj.recipient_keyset_epoch,
                proj.envelope_sha512,
            )
            .map_err(|_| BundleError::SchemaViolation {
                detail: "invalid sealed_projection suite or recipient_keyset_id",
            })?;
            if !matches!(
                classify_entry_path(&proj.object_path)?,
                EntryPathClass::Object { .. }
            ) {
                return Err(BundleError::SchemaViolation {
                    detail: "sealed_projection.object_path must reference objects/<alg>/<hex>",
                });
            }
        } else if self.sealed_projection.is_some() {
            return Err(BundleError::SchemaViolation {
                detail: "unprotected payload_class must not declare sealed_projection",
            });
        }

        for extra_key in self.extra_fields.keys() {
            if MANIFEST_KNOWN_TOP_KEYS.contains(&extra_key.as_str()) {
                return Err(BundleError::SchemaViolation {
                    detail: "manifest extra_fields must not shadow reserved manifest keys",
                });
            }
        }

        let mut prev_path: Option<&str> = None;
        let mut has_sealed_object = false;
        for entry in &self.entries {
            if let Some(prev) = prev_path
                && entry.path.as_str() <= prev
            {
                return Err(BundleError::NonLexicalOrder);
            }
            prev_path = Some(&entry.path);
            check_entry_path_matches_kind(&entry.path, entry.content_kind)?;
            if entry.size > (MCJ1_MAX_SAFE_INT as u64) {
                return Err(BundleError::SchemaViolation {
                    detail: "manifest entry size exceeds MCJ-1 safe integer range",
                });
            }
            for extra_key in entry.extra_fields.keys() {
                if MANIFEST_ENTRY_KNOWN_KEYS.contains(&extra_key.as_str()) {
                    return Err(BundleError::SchemaViolation {
                        detail: "manifest entry extra_fields must not shadow reserved entry keys",
                    });
                }
            }
            if let Some(proj) = &self.sealed_projection
                && entry.path == proj.object_path
                && entry.content_kind == EntryContentKind::SealedEnvelope
            {
                if entry.sha512 != proj.envelope_sha512 {
                    return Err(BundleError::DigestMismatch {
                        path: BundleError::sanitize(&entry.path),
                    });
                }
                has_sealed_object = true;
            }
            if !self.payload_class.is_protected()
                && entry.content_kind == EntryContentKind::SealedEnvelope
            {
                return Err(BundleError::SchemaViolation {
                    detail: "unprotected payload_class cannot declare sealed-envelope entries",
                });
            }
        }
        if self.payload_class.is_protected() && !has_sealed_object {
            return Err(BundleError::SchemaViolation {
                detail: "sealed_projection.object_path missing matching sealed-envelope entry",
            });
        }
        Ok(())
    }

    /// Encode this manifest to canonical MCJ-1 JSON bytes, preserving `extra_fields`.
    ///
    /// # Errors
    ///
    /// Returns [`BundleError`] if manifest validation or MCJ-1 encoding fails.
    pub fn to_mcj1_bytes(&self) -> Result<Vec<u8>, BundleError> {
        self.to_mcj1_bytes_inner(None)
    }

    pub(crate) fn to_mcj1_bytes_with_max_depth(
        &self,
        max_nesting_depth: usize,
    ) -> Result<Vec<u8>, BundleError> {
        self.to_mcj1_bytes_inner(Some(max_nesting_depth))
    }

    fn to_mcj1_bytes_inner(
        &self,
        max_nesting_depth: Option<usize>,
    ) -> Result<Vec<u8>, BundleError> {
        self.validate()?;
        let mut root = self.extra_fields.clone();
        root.insert(
            "schema_version".to_owned(),
            JsonValue::String(self.schema_version.clone()),
        );
        root.insert(
            "bundle_format".to_owned(),
            JsonValue::String(self.bundle_format.clone()),
        );
        root.insert(
            "bundle_id".to_owned(),
            JsonValue::String(self.bundle_id.clone()),
        );
        root.insert(
            "artifact_class".to_owned(),
            JsonValue::String(self.artifact_class.as_str().to_owned()),
        );
        root.insert(
            "tenant_id".to_owned(),
            JsonValue::String(self.tenant_id.as_str().to_owned()),
        );
        root.insert(
            "created_at_epoch_secs".to_owned(),
            u64_to_mcj1_int(self.created_at_epoch_secs, "created_at_epoch_secs overflow")?,
        );
        root.insert(
            "crypto_profile".to_owned(),
            JsonValue::String(self.crypto_profile.as_str().to_owned()),
        );
        root.insert(
            "crypto_profile_epoch".to_owned(),
            u64_to_mcj1_int(self.crypto_profile_epoch, "crypto_profile_epoch overflow")?,
        );
        if let Some(sel) = &self.crypto_selection_ref {
            root.insert(
                "crypto_selection_ref".to_owned(),
                JsonValue::String(sel.to_hex()),
            );
        }
        root.insert(
            "payload_class".to_owned(),
            JsonValue::String(self.payload_class.as_str().to_owned()),
        );
        if let Some(proj) = &self.sealed_projection {
            let mut pmap = BTreeMap::new();
            pmap.insert("suite".to_owned(), JsonValue::String(proj.suite.clone()));
            pmap.insert(
                "recipient_keyset_id".to_owned(),
                JsonValue::String(proj.recipient_keyset_id.clone()),
            );
            pmap.insert(
                "recipient_keyset_epoch".to_owned(),
                u64_to_mcj1_int(
                    proj.recipient_keyset_epoch,
                    "sealed_projection.recipient_keyset_epoch overflow",
                )?,
            );
            pmap.insert(
                "envelope_sha512".to_owned(),
                JsonValue::String(proj.envelope_sha512.to_hex()),
            );
            pmap.insert(
                "plaintext_sha256".to_owned(),
                JsonValue::String(proj.plaintext_sha256.to_hex()),
            );
            pmap.insert(
                "object_path".to_owned(),
                JsonValue::String(proj.object_path.clone()),
            );
            root.insert("sealed_projection".to_owned(), JsonValue::Object(pmap));
        }

        let mut entries_json = Vec::with_capacity(self.entries.len());
        for entry in &self.entries {
            let mut emap = entry.extra_fields.clone();
            emap.insert("path".to_owned(), JsonValue::String(entry.path.clone()));
            emap.insert(
                "size".to_owned(),
                u64_to_mcj1_int(entry.size, "entry size overflow")?,
            );
            emap.insert(
                "sha256".to_owned(),
                JsonValue::String(entry.sha256.to_hex()),
            );
            emap.insert(
                "sha512".to_owned(),
                JsonValue::String(entry.sha512.to_hex()),
            );
            emap.insert(
                "content_kind".to_owned(),
                JsonValue::String(entry.content_kind.as_str().to_owned()),
            );
            entries_json.push(JsonValue::Object(emap));
        }
        root.insert("entries".to_owned(), JsonValue::Array(entries_json));
        let root_val = JsonValue::Object(root);
        if let Some(max_depth) = max_nesting_depth {
            check_json_value_depth(&root_val, max_depth)?;
        }
        let encoded = root_val.to_canonical_string()?;
        Ok(encoded.into_bytes())
    }

    /// Parse and validate a `manifest.json` payload, preserving unknown optional non-critical
    /// fields for lossless round-trip comparison.
    ///
    /// # Errors
    ///
    /// Returns [`BundleError`] on malformed MCJ-1, unsupported `schema_version` or
    /// `bundle_format`, unknown `critical_extensions`, or invalid entry/projection invariants.
    pub fn from_mcj1_bytes(bytes: &[u8]) -> Result<Self, BundleError> {
        Self::from_mcj1_bytes_inner(bytes, None)
    }

    pub(crate) fn from_mcj1_bytes_with_max_depth(
        bytes: &[u8],
        max_nesting_depth: usize,
    ) -> Result<Self, BundleError> {
        Self::from_mcj1_bytes_inner(bytes, Some(max_nesting_depth))
    }

    fn from_mcj1_bytes_inner(
        bytes: &[u8],
        max_nesting_depth: Option<usize>,
    ) -> Result<Self, BundleError> {
        let map = parse_json_object_with_max_depth(bytes, max_nesting_depth)?;
        let schema_version = check_schema_version(&map)?;
        let observed_format = req_str(&map, "bundle_format", "missing bundle_format")?;
        if observed_format != MNB1_BUNDLE_FORMAT {
            return Err(BundleError::UnsupportedBundleFormat {
                observed: BundleError::sanitize(observed_format),
            });
        }
        let critical_extensions = check_critical_extensions(&map)?;

        let bundle_id = req_str(&map, "bundle_id", "missing bundle_id")?.to_owned();
        let artifact_class =
            ArtifactClass::parse(req_str(&map, "artifact_class", "missing artifact_class")?)
                .ok_or(BundleError::SchemaViolation {
                    detail: "unknown artifact_class",
                })?;
        let tenant_id =
            TenantId::parse(req_str(&map, "tenant_id", "missing tenant_id")?).map_err(|_| {
                BundleError::SchemaViolation {
                    detail: "invalid tenant_id",
                }
            })?;
        let created_at_epoch_secs = req_positive_u64(
            &map,
            "created_at_epoch_secs",
            "invalid created_at_epoch_secs",
        )?;
        let crypto_profile =
            CryptoProfile::parse(req_str(&map, "crypto_profile", "missing crypto_profile")?)
                .ok_or(BundleError::SchemaViolation {
                    detail: "unknown crypto_profile",
                })?;
        let crypto_profile_epoch =
            req_u64(&map, "crypto_profile_epoch", "invalid crypto_profile_epoch")?;
        let crypto_selection_ref =
            opt_sha512(&map, "crypto_selection_ref", "invalid crypto_selection_ref")?;
        let payload_class =
            PayloadClass::parse(req_str(&map, "payload_class", "missing payload_class")?).ok_or(
                BundleError::SchemaViolation {
                    detail: "unknown payload_class",
                },
            )?;

        let sealed_projection = match map.get("sealed_projection") {
            None => None,
            Some(JsonValue::Object(pmap)) => {
                reject_unknown_keys(
                    pmap,
                    &[
                        "suite",
                        "recipient_keyset_id",
                        "recipient_keyset_epoch",
                        "envelope_sha512",
                        "plaintext_sha256",
                        "object_path",
                    ],
                    "unknown field in sealed_projection",
                )?;
                Some(SealedBundleProjection {
                    suite: req_str(pmap, "suite", "missing sealed_projection.suite")?.to_owned(),
                    recipient_keyset_id: req_str(
                        pmap,
                        "recipient_keyset_id",
                        "missing sealed_projection.recipient_keyset_id",
                    )?
                    .to_owned(),
                    recipient_keyset_epoch: req_u64(
                        pmap,
                        "recipient_keyset_epoch",
                        "invalid sealed_projection.recipient_keyset_epoch",
                    )?,
                    envelope_sha512: req_sha512(
                        pmap,
                        "envelope_sha512",
                        "invalid sealed_projection.envelope_sha512",
                    )?,
                    plaintext_sha256: req_sha256(
                        pmap,
                        "plaintext_sha256",
                        "invalid sealed_projection.plaintext_sha256",
                    )?,
                    object_path: req_str(
                        pmap,
                        "object_path",
                        "missing sealed_projection.object_path",
                    )?
                    .to_owned(),
                })
            }
            _ => {
                return Err(BundleError::SchemaViolation {
                    detail: "sealed_projection must be an object",
                });
            }
        };

        let Some(JsonValue::Array(raw_entries)) = map.get("entries") else {
            return Err(BundleError::SchemaViolation {
                detail: "manifest entries must be an array",
            });
        };
        let mut entries = Vec::with_capacity(raw_entries.len());
        for raw_entry in raw_entries {
            let JsonValue::Object(emap) = raw_entry else {
                return Err(BundleError::SchemaViolation {
                    detail: "manifest entry must be an object",
                });
            };
            let _ = check_critical_extensions(emap)?;
            let path = req_str(emap, "path", "missing entry.path")?.to_owned();
            let size = req_u64(emap, "size", "invalid entry.size")?;
            let sha256 = req_sha256(emap, "sha256", "invalid entry.sha256")?;
            let sha512 = req_sha512(emap, "sha512", "invalid entry.sha512")?;
            let content_kind = EntryContentKind::parse(req_str(
                emap,
                "content_kind",
                "missing entry.content_kind",
            )?)
            .ok_or(BundleError::SchemaViolation {
                detail: "unknown entry.content_kind",
            })?;
            let mut extra_fields = BTreeMap::new();
            for (k, v) in emap {
                if !MANIFEST_ENTRY_KNOWN_KEYS.contains(&k.as_str()) {
                    extra_fields.insert(k.clone(), v.clone());
                }
            }
            entries.push(ManifestEntry {
                path,
                size,
                sha256,
                sha512,
                content_kind,
                extra_fields,
            });
        }

        let mut extra_fields = BTreeMap::new();
        for (k, v) in &map {
            if !MANIFEST_KNOWN_TOP_KEYS.contains(&k.as_str()) {
                extra_fields.insert(k.clone(), v.clone());
            }
        }

        let manifest = Self {
            schema_version,
            bundle_format: observed_format.to_owned(),
            bundle_id,
            artifact_class,
            tenant_id,
            created_at_epoch_secs,
            crypto_profile,
            crypto_profile_epoch,
            crypto_selection_ref,
            payload_class,
            sealed_projection,
            entries,
            critical_extensions,
            extra_fields,
        };
        manifest.validate()?;
        ensure_canonical_mcj1_bytes(
            bytes,
            JsonValue::Object(map).to_canonical_string()?.as_bytes(),
        )?;
        Ok(manifest)
    }
}

impl TufRootMetadata {
    /// Validate role completeness, threshold bounds, key presence, and strict key separation across
    /// all five TUF/bundle roles.
    ///
    /// # Errors
    ///
    /// Returns [`BundleError`] if schema version, critical extensions, key definitions, role
    /// thresholds, or cross-role key disjointness fail.
    pub fn validate(&self) -> Result<(), BundleError> {
        if self.schema_version != MNB1_SCHEMA_VERSION {
            return Err(BundleError::UnsupportedSchemaVersion {
                observed: BundleError::sanitize(&self.schema_version),
            });
        }
        if let Some(ext) = self.critical_extensions.first() {
            return Err(BundleError::UnknownCriticalExtension {
                extension: BundleError::sanitize(ext),
            });
        }
        if self.version == 0
            || self.version > (MCJ1_MAX_SAFE_INT as u64)
            || self.expires_at_epoch_secs == 0
            || self.expires_at_epoch_secs > (MCJ1_MAX_SAFE_INT as u64)
            || self.trust_floor_epoch == 0
            || self.trust_floor_epoch > (MCJ1_MAX_SAFE_INT as u64)
            || self.revocation_epoch > (MCJ1_MAX_SAFE_INT as u64)
        {
            return Err(BundleError::SchemaViolation {
                detail: "invalid numeric bounds in TUF root metadata",
            });
        }
        let mut seen_key_identities: BTreeSet<CryptoKeyIdentity> = BTreeSet::new();
        let mut seen_components: BTreeSet<(&str, &[u8])> = BTreeSet::new();
        for (key_id, spec) in &self.keys {
            if !is_valid_key_id(key_id) {
                return Err(BundleError::SchemaViolation {
                    detail: "invalid key_id in TUF root metadata",
                });
            }
            let expected_algs = spec.suite.component_algorithms();
            if spec.components.len() != expected_algs.len() {
                return Err(BundleError::SchemaViolation {
                    detail: "TUF key component count mismatch for suite",
                });
            }
            for (comp, &expected_alg) in spec.components.iter().zip(expected_algs.iter()) {
                if comp.algorithm != expected_alg
                    || comp.key_id.is_empty()
                    || comp.public_key.is_empty()
                {
                    return Err(BundleError::SchemaViolation {
                        detail: "TUF key component algorithm or material invalid",
                    });
                }
            }
            if !seen_key_identities.insert(spec.crypto_identity()) {
                return Err(BundleError::TrustChainInvalid {
                    detail: "TUF root contains duplicate cryptographic key material under distinct key_ids",
                });
            }
            for comp in &spec.components {
                if !seen_components.insert((comp.algorithm.as_str(), comp.public_key.as_slice())) {
                    return Err(BundleError::TrustChainInvalid {
                        detail: "TUF root reuses component public key material across distinct keys",
                    });
                }
            }
        }

        let mut assigned_keys: BTreeSet<&str> = BTreeSet::new();
        let mut assigned_identities: BTreeSet<CryptoKeyIdentity> = BTreeSet::new();
        let mut assigned_components: BTreeSet<(&str, &[u8])> = BTreeSet::new();
        for role in BundleRole::ALL {
            let Some(spec) = self.roles.get(&role) else {
                return Err(BundleError::TrustChainInvalid {
                    detail: "TUF root missing required role definition",
                });
            };
            if spec.threshold == 0 || spec.threshold > spec.key_ids.len() {
                return Err(BundleError::TrustChainInvalid {
                    detail: "TUF role threshold out of bounds",
                });
            }
            let mut prev: Option<&str> = None;
            for kid in &spec.key_ids {
                if let Some(p) = prev
                    && kid.as_str() <= p
                {
                    return Err(BundleError::SchemaViolation {
                        detail: "TUF role key_ids must be strictly sorted and unique",
                    });
                }
                prev = Some(kid.as_str());
                let Some(key_spec) = self.keys.get(kid) else {
                    return Err(BundleError::TrustChainInvalid {
                        detail: "TUF role references undefined key_id",
                    });
                };
                if !assigned_keys.insert(kid.as_str()) {
                    return Err(BundleError::TrustChainInvalid {
                        detail: "TUF role separation violated: key reused across roles",
                    });
                }
                if !assigned_identities.insert(key_spec.crypto_identity()) {
                    return Err(BundleError::TrustChainInvalid {
                        detail: "TUF role separation violated: cryptographic key reused across roles",
                    });
                }
                for comp in &key_spec.components {
                    if !assigned_components
                        .insert((comp.algorithm.as_str(), comp.public_key.as_slice()))
                    {
                        return Err(BundleError::TrustChainInvalid {
                            detail: "TUF role separation violated: component public key reused across roles",
                        });
                    }
                }
            }
        }
        if self.roles.len() != BundleRole::ALL.len() {
            return Err(BundleError::TrustChainInvalid {
                detail: "TUF root contains unexpected role set",
            });
        }
        Ok(())
    }

    /// Encode this TUF root metadata document to canonical MCJ-1 bytes.
    ///
    /// # Errors
    ///
    /// Returns [`BundleError`] on validation or MCJ-1 encoding failure.
    pub fn to_mcj1_bytes(&self) -> Result<Vec<u8>, BundleError> {
        self.to_mcj1_bytes_inner(None)
    }

    pub(crate) fn to_mcj1_bytes_with_max_depth(
        &self,
        max_nesting_depth: usize,
    ) -> Result<Vec<u8>, BundleError> {
        self.to_mcj1_bytes_inner(Some(max_nesting_depth))
    }

    fn to_mcj1_bytes_inner(
        &self,
        max_nesting_depth: Option<usize>,
    ) -> Result<Vec<u8>, BundleError> {
        self.validate()?;
        let mut root = BTreeMap::new();
        root.insert(
            "schema_version".to_owned(),
            JsonValue::String(self.schema_version.clone()),
        );
        root.insert(
            "artifact_class".to_owned(),
            JsonValue::String(self.artifact_class.as_str().to_owned()),
        );
        root.insert(
            "version".to_owned(),
            u64_to_mcj1_int(self.version, "root version overflow")?,
        );
        root.insert(
            "expires_at_epoch_secs".to_owned(),
            u64_to_mcj1_int(self.expires_at_epoch_secs, "root expiry overflow")?,
        );
        root.insert(
            "trust_floor_epoch".to_owned(),
            u64_to_mcj1_int(self.trust_floor_epoch, "trust_floor_epoch overflow")?,
        );
        root.insert(
            "revocation_epoch".to_owned(),
            u64_to_mcj1_int(self.revocation_epoch, "revocation_epoch overflow")?,
        );

        let mut keys_obj = BTreeMap::new();
        for (kid, spec) in &self.keys {
            let mut kmap = BTreeMap::new();
            kmap.insert(
                "suite".to_owned(),
                JsonValue::String(spec.suite.as_str().to_owned()),
            );
            let comps = spec
                .components
                .iter()
                .map(|c| {
                    let mut cmap = BTreeMap::new();
                    cmap.insert(
                        "algorithm".to_owned(),
                        JsonValue::String(c.algorithm.clone()),
                    );
                    cmap.insert("key_id".to_owned(), JsonValue::String(c.key_id.clone()));
                    cmap.insert(
                        "public_key_b64".to_owned(),
                        JsonValue::String(encode_standard(&c.public_key)),
                    );
                    JsonValue::Object(cmap)
                })
                .collect();
            kmap.insert("components".to_owned(), JsonValue::Array(comps));
            keys_obj.insert(kid.clone(), JsonValue::Object(kmap));
        }
        root.insert("keys".to_owned(), JsonValue::Object(keys_obj));

        let mut roles_obj = BTreeMap::new();
        for (role, spec) in &self.roles {
            let mut rmap = BTreeMap::new();
            let threshold_u64 =
                u64::try_from(spec.threshold).map_err(|_| BundleError::SchemaViolation {
                    detail: "role threshold overflow",
                })?;
            rmap.insert(
                "threshold".to_owned(),
                u64_to_mcj1_int(threshold_u64, "role threshold overflow")?,
            );
            let kids = spec
                .key_ids
                .iter()
                .cloned()
                .map(JsonValue::String)
                .collect();
            rmap.insert("key_ids".to_owned(), JsonValue::Array(kids));
            roles_obj.insert(role.as_str().to_owned(), JsonValue::Object(rmap));
        }
        root.insert("roles".to_owned(), JsonValue::Object(roles_obj));

        let root_val = JsonValue::Object(root);
        if let Some(max_depth) = max_nesting_depth {
            check_json_value_depth(&root_val, max_depth)?;
        }
        Ok(root_val.to_canonical_string()?.into_bytes())
    }

    /// Parse and validate TUF root metadata from canonical JSON bytes.
    ///
    /// # Errors
    ///
    /// Returns [`BundleError`] on malformed JSON, unknown fields, unsupported version, unknown
    /// critical extensions, or role separation violations.
    pub fn from_mcj1_bytes(bytes: &[u8]) -> Result<Self, BundleError> {
        Self::from_mcj1_bytes_inner(bytes, None)
    }

    pub(crate) fn from_mcj1_bytes_with_max_depth(
        bytes: &[u8],
        max_nesting_depth: usize,
    ) -> Result<Self, BundleError> {
        Self::from_mcj1_bytes_inner(bytes, Some(max_nesting_depth))
    }

    fn from_mcj1_bytes_inner(
        bytes: &[u8],
        max_nesting_depth: Option<usize>,
    ) -> Result<Self, BundleError> {
        let map = parse_json_object_with_max_depth(bytes, max_nesting_depth)?;
        let schema_version = check_schema_version(&map)?;
        let critical_extensions = check_critical_extensions(&map)?;
        reject_unknown_keys(
            &map,
            &[
                "schema_version",
                "artifact_class",
                "version",
                "expires_at_epoch_secs",
                "trust_floor_epoch",
                "revocation_epoch",
                "keys",
                "roles",
                "critical_extensions",
            ],
            "unknown field in TUF root metadata",
        )?;

        let artifact_class = ArtifactClass::parse(req_str(
            &map,
            "artifact_class",
            "missing root artifact_class",
        )?)
        .ok_or(BundleError::SchemaViolation {
            detail: "unknown root artifact_class",
        })?;
        let version = req_positive_u64(&map, "version", "invalid root version")?;
        let expires_at_epoch_secs =
            req_positive_u64(&map, "expires_at_epoch_secs", "invalid root expiry")?;
        let trust_floor_epoch =
            req_positive_u64(&map, "trust_floor_epoch", "invalid trust_floor_epoch")?;
        let revocation_epoch = req_u64(&map, "revocation_epoch", "invalid revocation_epoch")?;

        let Some(JsonValue::Object(raw_keys)) = map.get("keys") else {
            return Err(BundleError::SchemaViolation {
                detail: "TUF root keys must be an object",
            });
        };
        let mut keys = BTreeMap::new();
        for (kid, raw_spec) in raw_keys {
            let JsonValue::Object(kmap) = raw_spec else {
                return Err(BundleError::SchemaViolation {
                    detail: "TUF key spec must be an object",
                });
            };
            reject_unknown_keys(kmap, &["suite", "components"], "unknown field in TUF key")?;
            let suite = SignatureSuite::parse(req_str(kmap, "suite", "missing TUF key suite")?)
                .ok_or(BundleError::SchemaViolation {
                    detail: "unknown TUF key suite",
                })?;
            let Some(JsonValue::Array(raw_comps)) = kmap.get("components") else {
                return Err(BundleError::SchemaViolation {
                    detail: "TUF key components must be an array",
                });
            };
            let mut components = Vec::with_capacity(raw_comps.len());
            for raw_comp in raw_comps {
                let JsonValue::Object(cmap) = raw_comp else {
                    return Err(BundleError::SchemaViolation {
                        detail: "TUF key component must be an object",
                    });
                };
                reject_unknown_keys(
                    cmap,
                    &["algorithm", "key_id", "public_key_b64"],
                    "unknown field in TUF key component",
                )?;
                let algorithm =
                    req_str(cmap, "algorithm", "missing component algorithm")?.to_owned();
                let key_id = req_str(cmap, "key_id", "missing component key_id")?.to_owned();
                let pk_b64 = req_str(cmap, "public_key_b64", "missing component public_key_b64")?;
                let public_key =
                    decode_standard(pk_b64).map_err(|_| BundleError::SchemaViolation {
                        detail: "invalid base64 in TUF key public_key_b64",
                    })?;
                components.push(TrustedComponentKey {
                    algorithm,
                    key_id,
                    public_key,
                });
            }
            keys.insert(kid.clone(), TufKeySpec { suite, components });
        }

        let Some(JsonValue::Object(raw_roles)) = map.get("roles") else {
            return Err(BundleError::SchemaViolation {
                detail: "TUF root roles must be an object",
            });
        };
        let mut roles = BTreeMap::new();
        for (role_str, raw_spec) in raw_roles {
            let role = BundleRole::parse(role_str).ok_or(BundleError::SchemaViolation {
                detail: "unknown TUF role name",
            })?;
            let JsonValue::Object(rmap) = raw_spec else {
                return Err(BundleError::SchemaViolation {
                    detail: "TUF role spec must be an object",
                });
            };
            reject_unknown_keys(rmap, &["threshold", "key_ids"], "unknown field in TUF role")?;
            let threshold_u64 = req_positive_u64(rmap, "threshold", "invalid role threshold")?;
            let threshold =
                usize::try_from(threshold_u64).map_err(|_| BundleError::SchemaViolation {
                    detail: "role threshold exceeds usize",
                })?;
            let Some(JsonValue::Array(raw_kids)) = rmap.get("key_ids") else {
                return Err(BundleError::SchemaViolation {
                    detail: "TUF role key_ids must be an array",
                });
            };
            let mut key_ids = Vec::with_capacity(raw_kids.len());
            for item in raw_kids {
                let JsonValue::String(s) = item else {
                    return Err(BundleError::SchemaViolation {
                        detail: "TUF role key_ids elements must be strings",
                    });
                };
                key_ids.push(s.clone());
            }
            roles.insert(role, TufRoleSpec { threshold, key_ids });
        }

        let parsed = Self {
            schema_version,
            artifact_class,
            version,
            expires_at_epoch_secs,
            trust_floor_epoch,
            revocation_epoch,
            keys,
            roles,
            critical_extensions,
        };
        parsed.validate()?;
        ensure_canonical_mcj1_bytes(
            bytes,
            JsonValue::Object(map).to_canonical_string()?.as_bytes(),
        )?;
        Ok(parsed)
    }
}

impl TufTimestampMetadata {
    /// Encode TUF timestamp metadata to canonical MCJ-1 bytes.
    ///
    /// # Errors
    ///
    /// Returns [`BundleError`] on schema violation or MCJ-1 encoding failure.
    pub fn to_mcj1_bytes(&self) -> Result<Vec<u8>, BundleError> {
        if self.schema_version != MNB1_SCHEMA_VERSION {
            return Err(BundleError::UnsupportedSchemaVersion {
                observed: BundleError::sanitize(&self.schema_version),
            });
        }
        if let Some(ext) = self.critical_extensions.first() {
            return Err(BundleError::UnknownCriticalExtension {
                extension: BundleError::sanitize(ext),
            });
        }
        if self.version == 0 || self.expires_at_epoch_secs == 0 || self.snapshot_version == 0 {
            return Err(BundleError::SchemaViolation {
                detail: "invalid timestamp metadata numeric fields",
            });
        }
        let mut map = BTreeMap::new();
        map.insert(
            "schema_version".to_owned(),
            JsonValue::String(self.schema_version.clone()),
        );
        map.insert(
            "version".to_owned(),
            u64_to_mcj1_int(self.version, "timestamp version overflow")?,
        );
        map.insert(
            "expires_at_epoch_secs".to_owned(),
            u64_to_mcj1_int(self.expires_at_epoch_secs, "timestamp expiry overflow")?,
        );
        map.insert(
            "snapshot_version".to_owned(),
            u64_to_mcj1_int(self.snapshot_version, "snapshot_version overflow")?,
        );
        map.insert(
            "snapshot_size".to_owned(),
            u64_to_mcj1_int(self.snapshot_size, "snapshot_size overflow")?,
        );
        map.insert(
            "snapshot_sha256".to_owned(),
            JsonValue::String(self.snapshot_sha256.to_hex()),
        );
        map.insert(
            "snapshot_sha512".to_owned(),
            JsonValue::String(self.snapshot_sha512.to_hex()),
        );
        Ok(JsonValue::Object(map).to_canonical_string()?.into_bytes())
    }

    /// Parse and validate TUF timestamp metadata from canonical JSON bytes.
    ///
    /// # Errors
    ///
    /// Returns [`BundleError`] on malformed JSON, unknown fields, unsupported version, or unknown
    /// critical extensions.
    pub fn from_mcj1_bytes(bytes: &[u8]) -> Result<Self, BundleError> {
        Self::from_mcj1_bytes_inner(bytes, None)
    }

    pub(crate) fn from_mcj1_bytes_with_max_depth(
        bytes: &[u8],
        max_nesting_depth: usize,
    ) -> Result<Self, BundleError> {
        Self::from_mcj1_bytes_inner(bytes, Some(max_nesting_depth))
    }

    fn from_mcj1_bytes_inner(
        bytes: &[u8],
        max_nesting_depth: Option<usize>,
    ) -> Result<Self, BundleError> {
        let map = parse_json_object_with_max_depth(bytes, max_nesting_depth)?;
        let schema_version = check_schema_version(&map)?;
        let critical_extensions = check_critical_extensions(&map)?;
        reject_unknown_keys(
            &map,
            &[
                "schema_version",
                "version",
                "expires_at_epoch_secs",
                "snapshot_version",
                "snapshot_size",
                "snapshot_sha256",
                "snapshot_sha512",
                "critical_extensions",
            ],
            "unknown field in TUF timestamp metadata",
        )?;
        let parsed = Self {
            schema_version,
            version: req_positive_u64(&map, "version", "invalid timestamp version")?,
            expires_at_epoch_secs: req_positive_u64(
                &map,
                "expires_at_epoch_secs",
                "invalid timestamp expiry",
            )?,
            snapshot_version: req_positive_u64(
                &map,
                "snapshot_version",
                "invalid snapshot_version",
            )?,
            snapshot_size: req_u64(&map, "snapshot_size", "invalid snapshot_size")?,
            snapshot_sha256: req_sha256(&map, "snapshot_sha256", "invalid snapshot_sha256")?,
            snapshot_sha512: req_sha512(&map, "snapshot_sha512", "invalid snapshot_sha512")?,
            critical_extensions,
        };
        ensure_canonical_mcj1_bytes(
            bytes,
            JsonValue::Object(map).to_canonical_string()?.as_bytes(),
        )?;
        Ok(parsed)
    }
}

impl TufSnapshotMetadata {
    /// Encode TUF snapshot metadata to canonical MCJ-1 bytes.
    ///
    /// # Errors
    ///
    /// Returns [`BundleError`] on schema violation or MCJ-1 encoding failure.
    pub fn to_mcj1_bytes(&self) -> Result<Vec<u8>, BundleError> {
        if self.schema_version != MNB1_SCHEMA_VERSION {
            return Err(BundleError::UnsupportedSchemaVersion {
                observed: BundleError::sanitize(&self.schema_version),
            });
        }
        if let Some(ext) = self.critical_extensions.first() {
            return Err(BundleError::UnknownCriticalExtension {
                extension: BundleError::sanitize(ext),
            });
        }
        if self.version == 0 || self.expires_at_epoch_secs == 0 || self.targets_version == 0 {
            return Err(BundleError::SchemaViolation {
                detail: "invalid snapshot metadata numeric fields",
            });
        }
        let mut map = BTreeMap::new();
        map.insert(
            "schema_version".to_owned(),
            JsonValue::String(self.schema_version.clone()),
        );
        map.insert(
            "version".to_owned(),
            u64_to_mcj1_int(self.version, "snapshot version overflow")?,
        );
        map.insert(
            "expires_at_epoch_secs".to_owned(),
            u64_to_mcj1_int(self.expires_at_epoch_secs, "snapshot expiry overflow")?,
        );
        map.insert(
            "targets_version".to_owned(),
            u64_to_mcj1_int(self.targets_version, "targets_version overflow")?,
        );
        map.insert(
            "targets_size".to_owned(),
            u64_to_mcj1_int(self.targets_size, "targets_size overflow")?,
        );
        map.insert(
            "targets_sha256".to_owned(),
            JsonValue::String(self.targets_sha256.to_hex()),
        );
        map.insert(
            "targets_sha512".to_owned(),
            JsonValue::String(self.targets_sha512.to_hex()),
        );
        map.insert(
            "manifest_size".to_owned(),
            u64_to_mcj1_int(self.manifest_size, "manifest_size overflow")?,
        );
        map.insert(
            "manifest_sha256".to_owned(),
            JsonValue::String(self.manifest_sha256.to_hex()),
        );
        map.insert(
            "manifest_sha512".to_owned(),
            JsonValue::String(self.manifest_sha512.to_hex()),
        );
        Ok(JsonValue::Object(map).to_canonical_string()?.into_bytes())
    }

    /// Parse and validate TUF snapshot metadata from canonical JSON bytes.
    ///
    /// # Errors
    ///
    /// Returns [`BundleError`] on malformed JSON, unknown fields, unsupported version, or unknown
    /// critical extensions.
    pub fn from_mcj1_bytes(bytes: &[u8]) -> Result<Self, BundleError> {
        Self::from_mcj1_bytes_inner(bytes, None)
    }

    pub(crate) fn from_mcj1_bytes_with_max_depth(
        bytes: &[u8],
        max_nesting_depth: usize,
    ) -> Result<Self, BundleError> {
        Self::from_mcj1_bytes_inner(bytes, Some(max_nesting_depth))
    }

    fn from_mcj1_bytes_inner(
        bytes: &[u8],
        max_nesting_depth: Option<usize>,
    ) -> Result<Self, BundleError> {
        let map = parse_json_object_with_max_depth(bytes, max_nesting_depth)?;
        let schema_version = check_schema_version(&map)?;
        let critical_extensions = check_critical_extensions(&map)?;
        reject_unknown_keys(
            &map,
            &[
                "schema_version",
                "version",
                "expires_at_epoch_secs",
                "targets_version",
                "targets_size",
                "targets_sha256",
                "targets_sha512",
                "manifest_size",
                "manifest_sha256",
                "manifest_sha512",
                "critical_extensions",
            ],
            "unknown field in TUF snapshot metadata",
        )?;
        let parsed = Self {
            schema_version,
            version: req_positive_u64(&map, "version", "invalid snapshot version")?,
            expires_at_epoch_secs: req_positive_u64(
                &map,
                "expires_at_epoch_secs",
                "invalid snapshot expiry",
            )?,
            targets_version: req_positive_u64(&map, "targets_version", "invalid targets_version")?,
            targets_size: req_u64(&map, "targets_size", "invalid targets_size")?,
            targets_sha256: req_sha256(&map, "targets_sha256", "invalid targets_sha256")?,
            targets_sha512: req_sha512(&map, "targets_sha512", "invalid targets_sha512")?,
            manifest_size: req_u64(&map, "manifest_size", "invalid manifest_size")?,
            manifest_sha256: req_sha256(&map, "manifest_sha256", "invalid manifest_sha256")?,
            manifest_sha512: req_sha512(&map, "manifest_sha512", "invalid manifest_sha512")?,
            critical_extensions,
        };
        ensure_canonical_mcj1_bytes(
            bytes,
            JsonValue::Object(map).to_canonical_string()?.as_bytes(),
        )?;
        Ok(parsed)
    }
}

impl TufTargetsMetadata {
    /// Encode TUF targets metadata to canonical MCJ-1 bytes.
    ///
    /// # Errors
    ///
    /// Returns [`BundleError`] on schema violation or MCJ-1 encoding failure.
    pub fn to_mcj1_bytes(&self) -> Result<Vec<u8>, BundleError> {
        if self.schema_version != MNB1_SCHEMA_VERSION {
            return Err(BundleError::UnsupportedSchemaVersion {
                observed: BundleError::sanitize(&self.schema_version),
            });
        }
        if let Some(ext) = self.critical_extensions.first() {
            return Err(BundleError::UnknownCriticalExtension {
                extension: BundleError::sanitize(ext),
            });
        }
        if self.version == 0 || self.expires_at_epoch_secs == 0 {
            return Err(BundleError::SchemaViolation {
                detail: "invalid targets metadata numeric fields",
            });
        }
        let mut map = BTreeMap::new();
        map.insert(
            "schema_version".to_owned(),
            JsonValue::String(self.schema_version.clone()),
        );
        map.insert(
            "version".to_owned(),
            u64_to_mcj1_int(self.version, "targets version overflow")?,
        );
        map.insert(
            "expires_at_epoch_secs".to_owned(),
            u64_to_mcj1_int(self.expires_at_epoch_secs, "targets expiry overflow")?,
        );
        let mut targets_obj = BTreeMap::new();
        for (path, digest) in &self.targets {
            match classify_entry_path(path)? {
                EntryPathClass::Manifest | EntryPathClass::Object { .. } => {}
                _ => {
                    return Err(BundleError::SchemaViolation {
                        detail: "TUF targets may reference only manifest.json or objects/*",
                    });
                }
            }
            let mut tmap = BTreeMap::new();
            tmap.insert(
                "size".to_owned(),
                u64_to_mcj1_int(digest.size, "target size overflow")?,
            );
            tmap.insert(
                "sha256".to_owned(),
                JsonValue::String(digest.sha256.to_hex()),
            );
            tmap.insert(
                "sha512".to_owned(),
                JsonValue::String(digest.sha512.to_hex()),
            );
            targets_obj.insert(path.clone(), JsonValue::Object(tmap));
        }
        map.insert("targets".to_owned(), JsonValue::Object(targets_obj));
        Ok(JsonValue::Object(map).to_canonical_string()?.into_bytes())
    }

    /// Parse and validate TUF targets metadata from canonical JSON bytes.
    ///
    /// # Errors
    ///
    /// Returns [`BundleError`] on malformed JSON, unknown fields, unsupported version, or unknown
    /// critical extensions.
    pub fn from_mcj1_bytes(bytes: &[u8]) -> Result<Self, BundleError> {
        Self::from_mcj1_bytes_inner(bytes, None)
    }

    pub(crate) fn from_mcj1_bytes_with_max_depth(
        bytes: &[u8],
        max_nesting_depth: usize,
    ) -> Result<Self, BundleError> {
        Self::from_mcj1_bytes_inner(bytes, Some(max_nesting_depth))
    }

    fn from_mcj1_bytes_inner(
        bytes: &[u8],
        max_nesting_depth: Option<usize>,
    ) -> Result<Self, BundleError> {
        let map = parse_json_object_with_max_depth(bytes, max_nesting_depth)?;
        let schema_version = check_schema_version(&map)?;
        let critical_extensions = check_critical_extensions(&map)?;
        reject_unknown_keys(
            &map,
            &[
                "schema_version",
                "version",
                "expires_at_epoch_secs",
                "targets",
                "critical_extensions",
            ],
            "unknown field in TUF targets metadata",
        )?;
        let version = req_positive_u64(&map, "version", "invalid targets version")?;
        let expires_at_epoch_secs =
            req_positive_u64(&map, "expires_at_epoch_secs", "invalid targets expiry")?;
        let Some(JsonValue::Object(raw_targets)) = map.get("targets") else {
            return Err(BundleError::SchemaViolation {
                detail: "TUF targets field must be an object",
            });
        };
        let mut targets = BTreeMap::new();
        for (path, raw_digest) in raw_targets {
            match classify_entry_path(path)? {
                EntryPathClass::Manifest | EntryPathClass::Object { .. } => {}
                _ => {
                    return Err(BundleError::SchemaViolation {
                        detail: "TUF target path outside manifest.json or objects/*",
                    });
                }
            }
            let JsonValue::Object(tmap) = raw_digest else {
                return Err(BundleError::SchemaViolation {
                    detail: "TUF target entry must be an object",
                });
            };
            reject_unknown_keys(
                tmap,
                &["size", "sha256", "sha512"],
                "unknown field in TUF target digest",
            )?;
            targets.insert(
                path.clone(),
                TargetFileDigest {
                    size: req_u64(tmap, "size", "invalid target size")?,
                    sha256: req_sha256(tmap, "sha256", "invalid target sha256")?,
                    sha512: req_sha512(tmap, "sha512", "invalid target sha512")?,
                },
            );
        }
        let parsed = Self {
            schema_version,
            version,
            expires_at_epoch_secs,
            targets,
            critical_extensions,
        };
        ensure_canonical_mcj1_bytes(
            bytes,
            JsonValue::Object(map).to_canonical_string()?.as_bytes(),
        )?;
        Ok(parsed)
    }
}

impl DetachedSignatureFile {
    /// Encode a detached signature record to canonical MCJ-1 bytes.
    ///
    /// # Errors
    ///
    /// Returns [`BundleError`] on schema violation or MCJ-1 encoding failure.
    pub fn to_mcj1_bytes(&self) -> Result<Vec<u8>, BundleError> {
        self.to_mcj1_bytes_inner(None)
    }

    pub(crate) fn to_mcj1_bytes_with_max_depth(
        &self,
        max_nesting_depth: usize,
    ) -> Result<Vec<u8>, BundleError> {
        self.to_mcj1_bytes_inner(Some(max_nesting_depth))
    }

    fn to_mcj1_bytes_inner(
        &self,
        max_nesting_depth: Option<usize>,
    ) -> Result<Vec<u8>, BundleError> {
        if self.schema_version != MNB1_SCHEMA_VERSION {
            return Err(BundleError::UnsupportedSchemaVersion {
                observed: BundleError::sanitize(&self.schema_version),
            });
        }
        if let Some(ext) = self.critical_extensions.first() {
            return Err(BundleError::UnknownCriticalExtension {
                extension: BundleError::sanitize(ext),
            });
        }
        if !is_valid_key_id(&self.key_id) {
            return Err(BundleError::SchemaViolation {
                detail: "invalid signature key_id",
            });
        }
        let _ = classify_entry_path(&self.target_path)?;
        let mut map = BTreeMap::new();
        map.insert(
            "schema_version".to_owned(),
            JsonValue::String(self.schema_version.clone()),
        );
        map.insert(
            "role".to_owned(),
            JsonValue::String(self.role.as_str().to_owned()),
        );
        map.insert("key_id".to_owned(), JsonValue::String(self.key_id.clone()));
        map.insert(
            "target_path".to_owned(),
            JsonValue::String(self.target_path.clone()),
        );
        map.insert(
            "domain".to_owned(),
            JsonValue::String(self.domain.as_str().to_owned()),
        );
        map.insert(
            "suite".to_owned(),
            JsonValue::String(self.suite.as_str().to_owned()),
        );
        map.insert(
            "subject_sha256".to_owned(),
            JsonValue::String(self.subject_sha256.to_hex()),
        );
        map.insert(
            "subject_sha512".to_owned(),
            JsonValue::String(self.subject_sha512.to_hex()),
        );
        let comps = self
            .components
            .iter()
            .map(|c| {
                let mut cmap = BTreeMap::new();
                cmap.insert(
                    "algorithm".to_owned(),
                    JsonValue::String(c.algorithm.clone()),
                );
                cmap.insert("key_id".to_owned(), JsonValue::String(c.key_id.clone()));
                cmap.insert(
                    "signature_b64".to_owned(),
                    JsonValue::String(encode_standard(&c.signature)),
                );
                JsonValue::Object(cmap)
            })
            .collect();
        map.insert("components".to_owned(), JsonValue::Array(comps));
        if let Some(exc) = &self.exception_ref {
            map.insert("exception_ref".to_owned(), JsonValue::String(exc.to_hex()));
        }
        if let Some(label) = self.assurance_label {
            map.insert(
                "assurance_label".to_owned(),
                JsonValue::String(label.as_str().to_owned()),
            );
        }
        let root_val = JsonValue::Object(map);
        if let Some(max_depth) = max_nesting_depth {
            check_json_value_depth(&root_val, max_depth)?;
        }
        Ok(root_val.to_canonical_string()?.into_bytes())
    }

    /// Parse and validate a detached signature file from canonical JSON bytes.
    ///
    /// # Errors
    ///
    /// Returns [`BundleError`] on malformed JSON, unknown fields, unsupported version, or unknown
    /// critical extensions.
    pub fn from_mcj1_bytes(bytes: &[u8]) -> Result<Self, BundleError> {
        Self::from_mcj1_bytes_inner(bytes, None)
    }

    pub(crate) fn from_mcj1_bytes_with_max_depth(
        bytes: &[u8],
        max_nesting_depth: usize,
    ) -> Result<Self, BundleError> {
        Self::from_mcj1_bytes_inner(bytes, Some(max_nesting_depth))
    }

    fn from_mcj1_bytes_inner(
        bytes: &[u8],
        max_nesting_depth: Option<usize>,
    ) -> Result<Self, BundleError> {
        let map = parse_json_object_with_max_depth(bytes, max_nesting_depth)?;
        let schema_version = check_schema_version(&map)?;
        let critical_extensions = check_critical_extensions(&map)?;
        reject_unknown_keys(
            &map,
            &[
                "schema_version",
                "role",
                "key_id",
                "target_path",
                "domain",
                "suite",
                "subject_sha256",
                "subject_sha512",
                "components",
                "exception_ref",
                "assurance_label",
                "critical_extensions",
            ],
            "unknown field in detached signature file",
        )?;
        let role = BundleRole::parse(req_str(&map, "role", "missing signature role")?).ok_or(
            BundleError::SchemaViolation {
                detail: "unknown signature role",
            },
        )?;
        let key_id = req_str(&map, "key_id", "missing signature key_id")?.to_owned();
        if !is_valid_key_id(&key_id) {
            return Err(BundleError::SchemaViolation {
                detail: "invalid signature key_id",
            });
        }
        let target_path = req_str(&map, "target_path", "missing signature target_path")?.to_owned();
        let _ = classify_entry_path(&target_path)?;
        let domain = SignatureDomain::parse(req_str(&map, "domain", "missing signature domain")?)
            .ok_or(BundleError::SchemaViolation {
            detail: "unknown signature domain",
        })?;
        let suite = SignatureSuite::parse(req_str(&map, "suite", "missing signature suite")?)
            .ok_or(BundleError::SchemaViolation {
                detail: "unknown signature suite",
            })?;
        let subject_sha256 = req_sha256(&map, "subject_sha256", "invalid subject_sha256")?;
        let subject_sha512 = req_sha512(&map, "subject_sha512", "invalid subject_sha512")?;
        let Some(JsonValue::Array(raw_comps)) = map.get("components") else {
            return Err(BundleError::SchemaViolation {
                detail: "signature components must be an array",
            });
        };
        let mut components = Vec::with_capacity(raw_comps.len());
        for raw_comp in raw_comps {
            let JsonValue::Object(cmap) = raw_comp else {
                return Err(BundleError::SchemaViolation {
                    detail: "signature component must be an object",
                });
            };
            reject_unknown_keys(
                cmap,
                &["algorithm", "key_id", "signature_b64"],
                "unknown field in signature component",
            )?;
            let algorithm = req_str(cmap, "algorithm", "missing component algorithm")?.to_owned();
            let comp_key_id = req_str(cmap, "key_id", "missing component key_id")?.to_owned();
            let sig_b64 = req_str(cmap, "signature_b64", "missing component signature_b64")?;
            let signature = decode_standard(sig_b64).map_err(|_| BundleError::SchemaViolation {
                detail: "invalid base64 in signature_b64",
            })?;
            components.push(ComponentSignature {
                algorithm,
                key_id: comp_key_id,
                signature,
            });
        }
        let exception_ref = opt_sha512(&map, "exception_ref", "invalid exception_ref")?;
        let assurance_label = match map.get("assurance_label") {
            None => None,
            Some(JsonValue::String(raw)) => Some(AssuranceLabel::parse(raw).ok_or(
                BundleError::SchemaViolation {
                    detail: "unknown assurance_label",
                },
            )?),
            Some(_) => {
                return Err(BundleError::SchemaViolation {
                    detail: "assurance_label must be a string",
                });
            }
        };
        let parsed = Self {
            schema_version,
            role,
            key_id,
            target_path,
            domain,
            suite,
            subject_sha256,
            subject_sha512,
            components,
            exception_ref,
            assurance_label,
            critical_extensions,
        };
        ensure_canonical_mcj1_bytes(
            bytes,
            JsonValue::Object(map).to_canonical_string()?.as_bytes(),
        )?;
        Ok(parsed)
    }
}

#[cfg(test)]
mod tests {
    use munio_crypto::digest::{DigestError, try_sha256, try_sha512};

    use super::*;

    fn sample_tenant() -> Result<TenantId, Box<dyn std::error::Error>> {
        Ok(TenantId::parse("11111111-2222-4333-8444-555555555555")?)
    }

    #[test]
    fn path_grammar_admits_canonical_paths_and_rejects_outside_paths() -> Result<(), DigestError> {
        assert_eq!(
            classify_entry_path("manifest.json"),
            Ok(EntryPathClass::Manifest)
        );
        assert_eq!(
            classify_entry_path("trust/root/1.json"),
            Ok(EntryPathClass::TrustRoot { version: 1 })
        );
        assert_eq!(
            classify_entry_path("trust/timestamp.json"),
            Ok(EntryPathClass::TrustTimestamp)
        );
        assert_eq!(
            classify_entry_path("trust/snapshot.json"),
            Ok(EntryPathClass::TrustSnapshot)
        );
        assert_eq!(
            classify_entry_path("trust/targets.json"),
            Ok(EntryPathClass::TrustTargets)
        );
        let h256 = try_sha256(b"abc")?.to_hex();
        let obj256 = format!("objects/sha256/{h256}");
        assert_eq!(
            classify_entry_path(&obj256),
            Ok(EntryPathClass::Object {
                algorithm: ObjectDigestAlgorithm::Sha256,
                digest_hex: h256,
            })
        );
        let h512 = try_sha512(b"abc")?.to_hex();
        let obj512 = format!("objects/sha512/{h512}");
        assert!(matches!(
            classify_entry_path(&obj512),
            Err(BundleError::InvalidEntryPath { .. })
        ));
        let max_key = "k".repeat(MAX_KEY_ID_LEN);
        let max_sig_path = format!("signatures/timestamp/{max_key}.json");
        assert_eq!(
            classify_entry_path(&max_sig_path),
            Ok(EntryPathClass::Signature {
                role: BundleRole::Timestamp,
                root_version: None,
                key_id: max_key,
            })
        );
        let too_long_sig_path = format!(
            "signatures/timestamp/{}.json",
            "k".repeat(MAX_KEY_ID_LEN + 1)
        );
        assert!(matches!(
            classify_entry_path(&too_long_sig_path),
            Err(BundleError::InvalidEntryPath { .. })
        ));
        assert_eq!(
            classify_entry_path("signatures/root/1/root-k1.json"),
            Ok(EntryPathClass::Signature {
                role: BundleRole::Root,
                root_version: Some(1),
                key_id: "root-k1".to_owned(),
            })
        );

        for bad in [
            "README.md",
            "trust/root/0.json",
            "trust/root/01.json",
            "trust/root/a.json",
            "trust/root/1/2.json",
            "trust/other.json",
            "objects/md5/deadbeef",
            "objects/sha256/SHORT",
            "objects/sha256/0000000000000000000000000000000000000000000000000000000000000000/extra",
            "signatures/unknown/k1.json",
            "signatures/root/root-k1.json",
            "signatures/root/0/root-k1.json",
            "signatures/root/01/root-k1.json",
            "signatures/root/1/UPPER.json",
            "signatures/root/1/.hidden.json",
            "signatures/root/1/a..b.json",
            "signatures/root/1/con.json",
            "signatures/root/1/nul.1.json",
            "signatures/root/1/com1.json",
            "signatures/root/1/k1.sig",
            "signatures/root/1/k1/extra.json",
            "signatures/timestamp/1/ts-k1.json",
        ] {
            assert!(
                matches!(
                    classify_entry_path(bad),
                    Err(BundleError::InvalidEntryPath { .. })
                ),
                "expected InvalidEntryPath for {bad}"
            );
        }
        Ok(())
    }

    #[test]
    fn manifest_round_trip_preserves_unknown_optional_fields_and_rejects_critical_ext()
    -> Result<(), Box<dyn std::error::Error>> {
        let obj_bytes = b"policy payload";
        let obj_h256 = try_sha256(obj_bytes)?;
        let obj_h512 = try_sha512(obj_bytes)?;
        let mut extra = BTreeMap::new();
        extra.insert(
            "x_vendor_note".to_owned(),
            JsonValue::String("kept-losslessly".to_owned()),
        );
        let mut entry_extra = BTreeMap::new();
        entry_extra.insert("x_hint".to_owned(), JsonValue::Int(42));

        let manifest = BundleManifest {
            schema_version: MNB1_SCHEMA_VERSION.to_owned(),
            bundle_format: MNB1_BUNDLE_FORMAT.to_owned(),
            bundle_id: "bundle-001".to_owned(),
            artifact_class: ArtifactClass::PolicyBundle,
            tenant_id: sample_tenant()?,
            created_at_epoch_secs: 1_700_000_000,
            crypto_profile: CryptoProfile::HybridDefenseInDepth,
            crypto_profile_epoch: 0,
            crypto_selection_ref: None,
            payload_class: PayloadClass::Unprotected,
            sealed_projection: None,
            entries: vec![ManifestEntry {
                path: format!("objects/sha256/{}", obj_h256.to_hex()),
                size: obj_bytes.len() as u64,
                sha256: obj_h256,
                sha512: obj_h512,
                content_kind: EntryContentKind::Object,
                extra_fields: entry_extra,
            }],
            critical_extensions: Vec::new(),
            extra_fields: extra,
        };
        let encoded = manifest.to_mcj1_bytes()?;
        let decoded = BundleManifest::from_mcj1_bytes(&encoded)?;
        assert_eq!(decoded, manifest);

        // Unknown critical extension fails closed.
        let mut bad_manifest = manifest.clone();
        bad_manifest
            .critical_extensions
            .push("x-required-future".to_owned());
        assert!(matches!(
            bad_manifest.validate(),
            Err(BundleError::UnknownCriticalExtension { .. })
        ));

        // Unsupported schema_version fails closed.
        let mut raw_val = mcj1::parse(std::str::from_utf8(&encoded)?)?;
        if let JsonValue::Object(ref mut m) = raw_val {
            m.insert(
                "schema_version".to_owned(),
                JsonValue::String("9.9".to_owned()),
            );
        }
        let bad_bytes = raw_val.to_canonical_string()?.into_bytes();
        assert!(matches!(
            BundleManifest::from_mcj1_bytes(&bad_bytes),
            Err(BundleError::UnsupportedSchemaVersion { .. })
        ));

        // Protected class without sealed_projection fails closed.
        let mut prot = manifest;
        prot.payload_class = PayloadClass::BundleAtRest;
        assert_eq!(prot.validate(), Err(BundleError::ProtectedPayloadRequired));
        Ok(())
    }

    fn valid_test_root() -> TufRootMetadata {
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let mut keys = BTreeMap::new();
        let mut roles = BTreeMap::new();
        for (role_idx, role) in BundleRole::ALL.into_iter().enumerate() {
            let comps: Vec<TrustedComponentKey> = suite
                .component_algorithms()
                .iter()
                .enumerate()
                .map(|(i, alg)| TrustedComponentKey {
                    algorithm: (*alg).to_owned(),
                    key_id: format!("c-{role_idx}-{i}"),
                    public_key: vec![0x11u8.wrapping_add((role_idx as u8) * 16 + (i as u8)); 32],
                })
                .collect();
            let kid = format!("{}-k1", role.as_str());
            keys.insert(
                kid.clone(),
                TufKeySpec {
                    suite,
                    components: comps,
                },
            );
            roles.insert(
                role,
                TufRoleSpec {
                    threshold: 1,
                    key_ids: vec![kid],
                },
            );
        }
        TufRootMetadata {
            schema_version: MNB1_SCHEMA_VERSION.to_owned(),
            artifact_class: ArtifactClass::PolicyBundle,
            version: 1,
            expires_at_epoch_secs: 2_000_000_000,
            revocation_epoch: 1,
            trust_floor_epoch: 1,
            keys,
            roles,
            critical_extensions: Vec::new(),
        }
    }

    #[test]
    fn enum_round_trips_and_depth_and_json_helpers_cover_error_boundaries() {
        for class in [
            ArtifactClass::PolicyBundle,
            ArtifactClass::PackageCatalog,
            ArtifactClass::CompliancePack,
            ArtifactClass::EvidenceExport,
            ArtifactClass::StateSnapshot,
            ArtifactClass::TrustUpdate,
        ] {
            assert_eq!(ArtifactClass::parse(class.as_str()), Some(class));
            assert_eq!(class.to_string(), class.as_str());
        }
        assert_eq!(ArtifactClass::parse("unknown"), None);
        assert_eq!(
            ObjectDigestAlgorithm::parse("sha256"),
            Some(ObjectDigestAlgorithm::Sha256)
        );
        assert_eq!(ObjectDigestAlgorithm::parse("sha512"), None);
        assert_eq!(ObjectDigestAlgorithm::Sha256.as_str(), "sha256");

        for role in BundleRole::ALL {
            assert_eq!(BundleRole::parse(role.as_str()), Some(role));
            assert_eq!(role.to_string(), role.as_str());
        }
        assert_eq!(BundleRole::parse("unknown"), None);

        for kind in [
            EntryContentKind::TrustRoot,
            EntryContentKind::Object,
            EntryContentKind::EvidenceRecord,
            EntryContentKind::SealedEnvelope,
        ] {
            assert_eq!(EntryContentKind::parse(kind.as_str()), Some(kind));
        }
        assert_eq!(EntryContentKind::parse("unknown"), None);

        assert!(matches!(
            check_mcj1_depth(&[0xff, 0xfe], 4),
            Err(BundleError::SchemaViolation { .. })
        ));
        assert!(matches!(
            check_mcj1_depth(b"[[[]]]", 2),
            Err(BundleError::SizeLimit {
                dimension: "nesting_depth"
            })
        ));
        assert!(matches!(
            classify_entry_path("trust/root/9007199254740992.json"),
            Err(BundleError::InvalidEntryPath { .. })
        ));
        assert!(matches!(
            parse_json_object_with_max_depth(&[0xff], None),
            Err(BundleError::SchemaViolation { .. })
        ));
        assert!(matches!(
            parse_json_object_with_max_depth(b"[1,2,3]", None),
            Err(BundleError::SchemaViolation { .. })
        ));
    }

    #[test]
    fn manifest_validation_and_parser_reject_all_schema_violations()
    -> Result<(), Box<dyn std::error::Error>> {
        let obj_bytes = b"payload";
        let obj_h256 = try_sha256(obj_bytes)?;
        let obj_h512 = try_sha512(obj_bytes)?;
        let obj_path = format!("objects/sha256/{}", obj_h256.to_hex());
        let base = BundleManifest {
            schema_version: MNB1_SCHEMA_VERSION.to_owned(),
            bundle_format: MNB1_BUNDLE_FORMAT.to_owned(),
            bundle_id: "bundle-001".to_owned(),
            artifact_class: ArtifactClass::PolicyBundle,
            tenant_id: sample_tenant()?,
            created_at_epoch_secs: 1_700_000_000,
            crypto_profile: CryptoProfile::HybridDefenseInDepth,
            crypto_profile_epoch: 0,
            crypto_selection_ref: None,
            payload_class: PayloadClass::Unprotected,
            sealed_projection: None,
            entries: vec![ManifestEntry {
                path: obj_path.clone(),
                size: obj_bytes.len() as u64,
                sha256: obj_h256,
                sha512: obj_h512,
                content_kind: EntryContentKind::Object,
                extra_fields: BTreeMap::new(),
            }],
            critical_extensions: Vec::new(),
            extra_fields: BTreeMap::new(),
        };

        // Bad schema_version, bundle_format, bundle_id, created_at, crypto_profile_epoch, selection_ref.
        let mut m = base.clone();
        m.schema_version = "0.2".to_owned();
        assert!(matches!(
            m.validate(),
            Err(BundleError::UnsupportedSchemaVersion { .. })
        ));

        let mut m = base.clone();
        m.bundle_format = "MNB-2".to_owned();
        assert!(matches!(
            m.validate(),
            Err(BundleError::UnsupportedBundleFormat { .. })
        ));

        let mut m = base.clone();
        m.bundle_id = "bad id!".to_owned();
        assert!(matches!(
            m.validate(),
            Err(BundleError::SchemaViolation { .. })
        ));

        let mut m = base.clone();
        m.created_at_epoch_secs = 0;
        assert!(matches!(
            m.validate(),
            Err(BundleError::SchemaViolation { .. })
        ));

        let mut m = base.clone();
        m.crypto_profile_epoch = (MCJ1_MAX_SAFE_INT as u64) + 1;
        assert!(matches!(
            m.validate(),
            Err(BundleError::SchemaViolation { .. })
        ));

        let mut m = base.clone();
        m.crypto_selection_ref = Some(obj_h512);
        assert!(matches!(
            m.validate(),
            Err(BundleError::SchemaViolation { .. })
        ));

        let mut m = base.clone();
        m.crypto_profile_epoch = 1;
        assert!(matches!(
            m.validate(),
            Err(BundleError::SchemaViolation { .. })
        ));
        m.crypto_selection_ref = Some(obj_h512);
        let encoded_e1 = m.to_mcj1_bytes()?;
        assert_eq!(BundleManifest::from_mcj1_bytes(&encoded_e1)?, m);

        // Non-default profile (CNSA 2.0) requires crypto_selection_ref even at epoch 0.
        let mut cnsa = base.clone();
        cnsa.crypto_profile = CryptoProfile::Cnsa2_0;
        cnsa.crypto_profile_epoch = 0;
        cnsa.crypto_selection_ref = None;
        assert!(matches!(
            cnsa.validate(),
            Err(BundleError::SchemaViolation { .. })
        ));
        cnsa.crypto_selection_ref = Some(obj_h512);
        let encoded_cnsa = cnsa.to_mcj1_bytes()?;
        assert_eq!(BundleManifest::from_mcj1_bytes(&encoded_cnsa)?, cnsa);

        // Shadowed reserved keys in manifest or entry extra_fields.
        let mut m = base.clone();
        m.extra_fields
            .insert("tenant_id".to_owned(), JsonValue::String("x".to_owned()));
        assert!(matches!(
            m.validate(),
            Err(BundleError::SchemaViolation { .. })
        ));

        let mut m = base.clone();
        m.entries[0]
            .extra_fields
            .insert("sha256".to_owned(), JsonValue::String("x".to_owned()));
        assert!(matches!(
            m.validate(),
            Err(BundleError::SchemaViolation { .. })
        ));

        // Non-lexical entry order, entry size overflow, entry path/kind mismatch, unprotected sealed entry.
        let mut m = base.clone();
        m.entries.push(m.entries[0].clone());
        assert_eq!(m.validate(), Err(BundleError::NonLexicalOrder));

        let mut m = base.clone();
        m.entries[0].size = (MCJ1_MAX_SAFE_INT as u64) + 1;
        assert!(matches!(
            m.validate(),
            Err(BundleError::SchemaViolation { .. })
        ));

        let mut m = base.clone();
        m.entries[0].path = "manifest.json".to_owned();
        assert!(matches!(
            m.validate(),
            Err(BundleError::SchemaViolation { .. })
        ));

        let mut m = base.clone();
        m.entries[0].content_kind = EntryContentKind::SealedEnvelope;
        assert!(matches!(
            m.validate(),
            Err(BundleError::SchemaViolation { .. })
        ));

        // Unprotected with sealed_projection, protected with invalid suite / non-object path / digest mismatch / missing sealed entry.
        let good_proj = SealedBundleProjection {
            suite: munio_contracts::protection::MNE3_SUITE_ID.to_owned(),
            recipient_keyset_id: "ks-01".to_owned(),
            recipient_keyset_epoch: 1,
            envelope_sha512: obj_h512,
            plaintext_sha256: obj_h256,
            object_path: obj_path.clone(),
        };
        let mut m = base.clone();
        m.payload_class = PayloadClass::BundleAtRest;
        m.entries[0].content_kind = EntryContentKind::SealedEnvelope;
        m.sealed_projection = Some(good_proj.clone());
        let encoded_prot = m.to_mcj1_bytes()?;
        assert_eq!(BundleManifest::from_mcj1_bytes(&encoded_prot)?, m);

        let mut max_epoch = m.clone();
        max_epoch.sealed_projection = Some(SealedBundleProjection {
            recipient_keyset_epoch: MCJ1_MAX_SAFE_INT as u64,
            ..good_proj.clone()
        });
        assert!(max_epoch.validate().is_ok());

        let mut bad_epoch = m.clone();
        bad_epoch.sealed_projection = Some(SealedBundleProjection {
            recipient_keyset_epoch: (MCJ1_MAX_SAFE_INT as u64) + 1,
            ..good_proj.clone()
        });
        assert!(matches!(
            bad_epoch.validate(),
            Err(BundleError::SchemaViolation { .. })
        ));
        let mut m = base.clone();
        m.sealed_projection = Some(good_proj.clone());
        assert!(matches!(
            m.validate(),
            Err(BundleError::SchemaViolation { .. })
        ));

        let mut m = base.clone();
        m.payload_class = PayloadClass::BundleAtRest;
        m.sealed_projection = Some(SealedBundleProjection {
            suite: "invalid-suite".to_owned(),
            ..good_proj.clone()
        });
        assert!(matches!(
            m.validate(),
            Err(BundleError::SchemaViolation { .. })
        ));

        let mut m = base.clone();
        m.payload_class = PayloadClass::BundleAtRest;
        m.sealed_projection = Some(SealedBundleProjection {
            object_path: "trust/root/1.json".to_owned(),
            ..good_proj.clone()
        });
        assert!(matches!(
            m.validate(),
            Err(BundleError::SchemaViolation { .. })
        ));

        let mut m = base.clone();
        m.payload_class = PayloadClass::BundleAtRest;
        m.sealed_projection = Some(good_proj.clone());
        assert!(matches!(
            m.validate(),
            Err(BundleError::SchemaViolation { .. })
        ));

        let mut m = base.clone();
        m.payload_class = PayloadClass::BundleAtRest;
        m.entries[0].content_kind = EntryContentKind::SealedEnvelope;
        m.sealed_projection = Some(SealedBundleProjection {
            envelope_sha512: try_sha512(b"other")?,
            ..good_proj
        });
        assert!(matches!(
            m.validate(),
            Err(BundleError::DigestMismatch { .. })
        ));

        // JSON parser edge cases: bad bundle_format, bad tenant_id, unknown payload_class, explicit null optional fields,
        // bad critical_extensions shapes, non-array entries, non-object entry.
        let encoded = base.to_mcj1_bytes()?;
        let mutate = |f: &dyn Fn(&mut BTreeMap<String, JsonValue>)| -> Vec<u8> {
            let mut val =
                mcj1::parse(std::str::from_utf8(&encoded).unwrap_or("")).unwrap_or(JsonValue::Null);
            if let JsonValue::Object(ref mut map) = val {
                f(map);
            }
            val.to_canonical_string().unwrap_or_default().into_bytes()
        };

        assert!(matches!(
            BundleManifest::from_mcj1_bytes(&mutate(&|m| {
                m.insert(
                    "bundle_format".to_owned(),
                    JsonValue::String("X".to_owned()),
                );
            })),
            Err(BundleError::UnsupportedBundleFormat { .. })
        ));
        for bad_mut in [
            Box::new(|m: &mut BTreeMap<String, JsonValue>| {
                m.insert(
                    "tenant_id".to_owned(),
                    JsonValue::String("not-a-uuid".to_owned()),
                );
            }) as Box<dyn Fn(&mut BTreeMap<String, JsonValue>)>,
            Box::new(|m| {
                m.insert(
                    "payload_class".to_owned(),
                    JsonValue::String("unknown".to_owned()),
                );
            }),
            Box::new(|m| {
                m.insert("created_at_epoch_secs".to_owned(), JsonValue::Int(0));
            }),
            Box::new(|m| {
                m.insert("created_at_epoch_secs".to_owned(), JsonValue::Int(-1));
            }),
            Box::new(|m| {
                m.insert("crypto_selection_ref".to_owned(), JsonValue::Null);
            }),
            Box::new(|m| {
                m.insert(
                    "crypto_selection_ref".to_owned(),
                    JsonValue::String("not-hex".to_owned()),
                );
            }),
            Box::new(|m| {
                m.insert("sealed_projection".to_owned(), JsonValue::Null);
            }),
            Box::new(|m| {
                m.insert("sealed_projection".to_owned(), JsonValue::Bool(true));
            }),
            Box::new(|m| {
                m.insert("entries".to_owned(), JsonValue::Bool(false));
            }),
            Box::new(|m| {
                m.insert(
                    "entries".to_owned(),
                    JsonValue::Array(vec![JsonValue::Int(1)]),
                );
            }),
            Box::new(|m| {
                m.insert(
                    "critical_extensions".to_owned(),
                    JsonValue::String("bad".to_owned()),
                );
            }),
            Box::new(|m| {
                m.insert(
                    "critical_extensions".to_owned(),
                    JsonValue::Array(
                        (0..=MAX_CRITICAL_EXTENSIONS)
                            .map(|i| JsonValue::String(format!("e{i}")))
                            .collect(),
                    ),
                );
            }),
            Box::new(|m| {
                m.insert(
                    "critical_extensions".to_owned(),
                    JsonValue::Array(vec![JsonValue::Int(1)]),
                );
            }),
            Box::new(|m| {
                m.insert(
                    "critical_extensions".to_owned(),
                    JsonValue::Array(vec![JsonValue::String(String::new())]),
                );
            }),
        ] {
            assert!(matches!(
                BundleManifest::from_mcj1_bytes(&mutate(&*bad_mut)),
                Err(BundleError::SchemaViolation { .. })
            ));
        }
        assert!(matches!(
            BundleManifest::from_mcj1_bytes(&mutate(&|m| {
                m.insert(
                    "critical_extensions".to_owned(),
                    JsonValue::Array(vec![JsonValue::String("x-future".to_owned())]),
                );
            })),
            Err(BundleError::UnknownCriticalExtension { .. })
        ));
        Ok(())
    }

    #[test]
    fn tuf_root_timestamp_snapshot_targets_and_signature_validation_paths()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = valid_test_root();
        let encoded = root.to_mcj1_bytes()?;
        assert_eq!(TufRootMetadata::from_mcj1_bytes(&encoded)?, root);

        // Root validation error branches.
        let mut r = root.clone();
        r.schema_version = "0.2".to_owned();
        assert!(matches!(
            r.validate(),
            Err(BundleError::UnsupportedSchemaVersion { .. })
        ));

        let mut r = root.clone();
        r.critical_extensions.push("x-ext".to_owned());
        assert!(matches!(
            r.validate(),
            Err(BundleError::UnknownCriticalExtension { .. })
        ));

        let mut r = root.clone();
        r.version = 0;
        assert!(matches!(
            r.validate(),
            Err(BundleError::SchemaViolation { .. })
        ));

        let mut r = root.clone();
        r.expires_at_epoch_secs = 0;
        assert!(matches!(
            r.validate(),
            Err(BundleError::SchemaViolation { .. })
        ));

        let mut r = root.clone();
        r.revocation_epoch = (MCJ1_MAX_SAFE_INT as u64) + 1;
        assert!(matches!(
            r.validate(),
            Err(BundleError::SchemaViolation { .. })
        ));

        let mut r = root.clone();
        r.trust_floor_epoch = 0;
        assert!(matches!(
            r.validate(),
            Err(BundleError::SchemaViolation { .. })
        ));

        let mut r = root.clone();
        r.keys.insert(
            "BAD".to_owned(),
            TufKeySpec {
                suite: SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
                components: Vec::new(),
            },
        );
        assert!(matches!(
            r.validate(),
            Err(BundleError::SchemaViolation { .. })
        ));

        let mut r = root.clone();
        if let Some(k) = r.keys.get_mut("root-k1") {
            k.components.pop();
        }
        assert!(matches!(
            r.validate(),
            Err(BundleError::SchemaViolation { .. })
        ));

        let mut r = root.clone();
        if let Some(k) = r.keys.get_mut("root-k1") {
            k.components[0].algorithm = "wrong-alg".to_owned();
        }
        assert!(matches!(
            r.validate(),
            Err(BundleError::SchemaViolation { .. })
        ));

        let mut r = root.clone();
        r.roles.remove(&BundleRole::Manifest);
        assert!(matches!(
            r.validate(),
            Err(BundleError::TrustChainInvalid { .. })
        ));

        let mut r = root.clone();
        if let Some(role) = r.roles.get_mut(&BundleRole::Root) {
            role.threshold = 0;
        }
        assert!(matches!(
            r.validate(),
            Err(BundleError::TrustChainInvalid { .. })
        ));

        let mut r = root.clone();
        if let Some(role) = r.roles.get_mut(&BundleRole::Root) {
            role.key_ids.push("root-k1".to_owned());
        }
        assert!(matches!(
            r.validate(),
            Err(BundleError::SchemaViolation { .. })
        ));

        let mut r = root.clone();
        if let Some(role) = r.roles.get_mut(&BundleRole::Root) {
            role.key_ids = vec!["nonexistent".to_owned()];
        }
        assert!(matches!(
            r.validate(),
            Err(BundleError::TrustChainInvalid { .. })
        ));

        let mut r = root.clone();
        if let Some(role) = r.roles.get_mut(&BundleRole::Manifest) {
            role.key_ids = vec!["root-k1".to_owned()];
        }
        assert!(matches!(
            r.validate(),
            Err(BundleError::TrustChainInvalid { .. })
        ));

        // Duplicate cryptographic key identity under distinct key_id aliases rejected.
        let mut r_alias = root.clone();
        if let Some(root_spec) = root.keys.get("root-k1").cloned() {
            let mut aliased = root_spec;
            aliased.components[0].key_id = "renamed-label".to_owned();
            r_alias.keys.insert("root-alias".to_owned(), aliased);
            if let Some(role) = r_alias.roles.get_mut(&BundleRole::Root) {
                role.key_ids = vec!["root-alias".to_owned(), "root-k1".to_owned()];
                role.threshold = 2;
            }
        }
        assert_eq!(
            r_alias.validate(),
            Err(BundleError::TrustChainInvalid {
                detail: "TUF root contains duplicate cryptographic key material under distinct key_ids",
            })
        );

        // Component public key reuse across distinct keys/roles rejected.
        let mut r_comp_reuse = root.clone();
        if let Some(root_comp_pk) = root
            .keys
            .get("root-k1")
            .map(|k| k.components[0].public_key.clone())
            && let Some(ts_spec) = r_comp_reuse.keys.get_mut("timestamp-k1")
        {
            ts_spec.components[0].public_key = root_comp_pk;
        }
        assert_eq!(
            r_comp_reuse.validate(),
            Err(BundleError::TrustChainInvalid {
                detail: "TUF root reuses component public key material across distinct keys",
            })
        );

        // Root JSON parser error branches (unknown keys, wrong types, invalid base64).
        let mutate_root = |f: &dyn Fn(&mut BTreeMap<String, JsonValue>)| -> Vec<u8> {
            let mut val =
                mcj1::parse(std::str::from_utf8(&encoded).unwrap_or("")).unwrap_or(JsonValue::Null);
            if let JsonValue::Object(ref mut map) = val {
                f(map);
            }
            val.to_canonical_string().unwrap_or_default().into_bytes()
        };
        for bad_mut in [
            Box::new(|m: &mut BTreeMap<String, JsonValue>| {
                m.insert("extra".to_owned(), JsonValue::Bool(true));
            }) as Box<dyn Fn(&mut BTreeMap<String, JsonValue>)>,
            Box::new(|m| {
                m.insert("keys".to_owned(), JsonValue::Bool(true));
            }),
            Box::new(|m| {
                m.insert("roles".to_owned(), JsonValue::Bool(true));
            }),
            Box::new(|m| {
                let mut ks = BTreeMap::new();
                ks.insert("root-k1".to_owned(), JsonValue::Int(1));
                m.insert("keys".to_owned(), JsonValue::Object(ks));
            }),
            Box::new(|m| {
                if let Some(JsonValue::Object(ks)) = m.get_mut("keys")
                    && let Some(JsonValue::Object(k)) = ks.get_mut("root-k1")
                {
                    k.insert("components".to_owned(), JsonValue::Int(1));
                }
            }),
            Box::new(|m| {
                if let Some(JsonValue::Object(ks)) = m.get_mut("keys")
                    && let Some(JsonValue::Object(k)) = ks.get_mut("root-k1")
                {
                    k.insert(
                        "components".to_owned(),
                        JsonValue::Array(vec![JsonValue::Int(1)]),
                    );
                }
            }),
            Box::new(|m| {
                if let Some(JsonValue::Object(ks)) = m.get_mut("keys")
                    && let Some(JsonValue::Object(k)) = ks.get_mut("root-k1")
                    && let Some(JsonValue::Array(comps)) = k.get_mut("components")
                    && let Some(JsonValue::Object(c0)) = comps.get_mut(0)
                {
                    c0.insert(
                        "public_key_b64".to_owned(),
                        JsonValue::String("!!!bad-b64!!!".to_owned()),
                    );
                }
            }),
            Box::new(|m| {
                let mut rs = BTreeMap::new();
                rs.insert(
                    "unknown-role".to_owned(),
                    JsonValue::Object(BTreeMap::new()),
                );
                m.insert("roles".to_owned(), JsonValue::Object(rs));
            }),
            Box::new(|m| {
                if let Some(JsonValue::Object(rs)) = m.get_mut("roles") {
                    rs.insert("root".to_owned(), JsonValue::Int(1));
                }
            }),
            Box::new(|m| {
                if let Some(JsonValue::Object(rs)) = m.get_mut("roles")
                    && let Some(JsonValue::Object(rr)) = rs.get_mut("root")
                {
                    rr.insert("key_ids".to_owned(), JsonValue::Int(1));
                }
            }),
            Box::new(|m| {
                if let Some(JsonValue::Object(rs)) = m.get_mut("roles")
                    && let Some(JsonValue::Object(rr)) = rs.get_mut("root")
                {
                    rr.insert(
                        "key_ids".to_owned(),
                        JsonValue::Array(vec![JsonValue::Int(1)]),
                    );
                }
            }),
        ] {
            assert!(matches!(
                TufRootMetadata::from_mcj1_bytes(&mutate_root(&*bad_mut)),
                Err(BundleError::SchemaViolation { .. })
            ));
        }

        // Timestamp, Snapshot, Targets, and DetachedSignatureFile validation error branches.
        let h256 = try_sha256(b"x")?;
        let h512 = try_sha512(b"x")?;
        let mut ts = TufTimestampMetadata {
            schema_version: MNB1_SCHEMA_VERSION.to_owned(),
            version: 1,
            expires_at_epoch_secs: 2_000_000_000,
            snapshot_version: 1,
            snapshot_size: 10,
            snapshot_sha256: h256,
            snapshot_sha512: h512,
            critical_extensions: Vec::new(),
        };
        ts.schema_version = "9.9".to_owned();
        assert!(matches!(
            ts.to_mcj1_bytes(),
            Err(BundleError::UnsupportedSchemaVersion { .. })
        ));
        ts.schema_version = MNB1_SCHEMA_VERSION.to_owned();
        ts.critical_extensions.push("x".to_owned());
        assert!(matches!(
            ts.to_mcj1_bytes(),
            Err(BundleError::UnknownCriticalExtension { .. })
        ));
        ts.critical_extensions.clear();
        ts.version = 0;
        assert!(matches!(
            ts.to_mcj1_bytes(),
            Err(BundleError::SchemaViolation { .. })
        ));

        let mut sn = TufSnapshotMetadata {
            schema_version: MNB1_SCHEMA_VERSION.to_owned(),
            version: 1,
            expires_at_epoch_secs: 2_000_000_000,
            targets_version: 1,
            targets_size: 10,
            targets_sha256: h256,
            targets_sha512: h512,
            manifest_size: 10,
            manifest_sha256: h256,
            manifest_sha512: h512,
            critical_extensions: Vec::new(),
        };
        sn.schema_version = "9.9".to_owned();
        assert!(matches!(
            sn.to_mcj1_bytes(),
            Err(BundleError::UnsupportedSchemaVersion { .. })
        ));
        sn.schema_version = MNB1_SCHEMA_VERSION.to_owned();
        sn.critical_extensions.push("x".to_owned());
        assert!(matches!(
            sn.to_mcj1_bytes(),
            Err(BundleError::UnknownCriticalExtension { .. })
        ));
        sn.critical_extensions.clear();
        sn.version = 0;
        assert!(matches!(
            sn.to_mcj1_bytes(),
            Err(BundleError::SchemaViolation { .. })
        ));

        let mut tg_map = BTreeMap::new();
        tg_map.insert(
            "trust/root/1.json".to_owned(),
            TargetFileDigest {
                size: 1,
                sha256: h256,
                sha512: h512,
            },
        );
        let mut tg = TufTargetsMetadata {
            schema_version: MNB1_SCHEMA_VERSION.to_owned(),
            version: 1,
            expires_at_epoch_secs: 2_000_000_000,
            targets: tg_map,
            critical_extensions: Vec::new(),
        };
        assert!(matches!(
            tg.to_mcj1_bytes(),
            Err(BundleError::SchemaViolation { .. })
        ));
        tg.schema_version = "9.9".to_owned();
        assert!(matches!(
            tg.to_mcj1_bytes(),
            Err(BundleError::UnsupportedSchemaVersion { .. })
        ));
        tg.schema_version = MNB1_SCHEMA_VERSION.to_owned();
        tg.critical_extensions.push("x".to_owned());
        assert!(matches!(
            tg.to_mcj1_bytes(),
            Err(BundleError::UnknownCriticalExtension { .. })
        ));
        tg.critical_extensions.clear();
        tg.version = 0;
        assert!(matches!(
            tg.to_mcj1_bytes(),
            Err(BundleError::SchemaViolation { .. })
        ));

        assert!(matches!(
            TufTargetsMetadata::from_mcj1_bytes(
                br#"{"expires_at_epoch_secs":2,"schema_version":"0.1","targets":1,"version":1}"#
            ),
            Err(BundleError::SchemaViolation { .. })
        ));
        assert!(matches!(
            TufTargetsMetadata::from_mcj1_bytes(
                br#"{"expires_at_epoch_secs":2,"schema_version":"0.1","targets":{"trust/root/1.json":{}},"version":1}"#
            ),
            Err(BundleError::SchemaViolation { .. })
        ));
        assert!(matches!(
            TufTargetsMetadata::from_mcj1_bytes(
                br#"{"expires_at_epoch_secs":2,"schema_version":"0.1","targets":{"manifest.json":1},"version":1}"#
            ),
            Err(BundleError::SchemaViolation { .. })
        ));

        // DetachedSignatureFile with exception_ref & assurance_label round-trip + invalid paths.
        let mut sig = DetachedSignatureFile {
            schema_version: MNB1_SCHEMA_VERSION.to_owned(),
            role: BundleRole::Manifest,
            key_id: "mf-k1".to_owned(),
            target_path: "manifest.json".to_owned(),
            domain: SignatureDomain::ContentManifest,
            suite: SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            subject_sha256: h256,
            subject_sha512: h512,
            components: vec![ComponentSignature {
                algorithm: "ed25519".to_owned(),
                key_id: "c0".to_owned(),
                signature: vec![1, 2, 3, 4],
            }],
            exception_ref: Some(h512),
            assurance_label: Some(AssuranceLabel::ReducedDiversity),
            critical_extensions: Vec::new(),
        };
        let sig_bytes = sig.to_mcj1_bytes()?;
        assert_eq!(DetachedSignatureFile::from_mcj1_bytes(&sig_bytes)?, sig);

        sig.schema_version = "9.9".to_owned();
        assert!(matches!(
            sig.to_mcj1_bytes(),
            Err(BundleError::UnsupportedSchemaVersion { .. })
        ));
        sig.schema_version = MNB1_SCHEMA_VERSION.to_owned();
        sig.critical_extensions.push("x".to_owned());
        assert!(matches!(
            sig.to_mcj1_bytes(),
            Err(BundleError::UnknownCriticalExtension { .. })
        ));
        sig.critical_extensions.clear();
        sig.key_id = "BAD".to_owned();
        assert!(matches!(
            sig.to_mcj1_bytes(),
            Err(BundleError::SchemaViolation { .. })
        ));

        let mutate_sig = |f: &dyn Fn(&mut BTreeMap<String, JsonValue>)| -> Vec<u8> {
            let mut val = mcj1::parse(std::str::from_utf8(&sig_bytes).unwrap_or(""))
                .unwrap_or(JsonValue::Null);
            if let JsonValue::Object(ref mut map) = val {
                f(map);
            }
            val.to_canonical_string().unwrap_or_default().into_bytes()
        };
        for bad_mut in [
            Box::new(|m: &mut BTreeMap<String, JsonValue>| {
                m.insert("role".to_owned(), JsonValue::String("bad".to_owned()));
            }) as Box<dyn Fn(&mut BTreeMap<String, JsonValue>)>,
            Box::new(|m| {
                m.insert("key_id".to_owned(), JsonValue::String("BAD".to_owned()));
            }),
            Box::new(|m| {
                m.insert("components".to_owned(), JsonValue::Int(1));
            }),
            Box::new(|m| {
                m.insert(
                    "components".to_owned(),
                    JsonValue::Array(vec![JsonValue::Int(1)]),
                );
            }),
            Box::new(|m| {
                if let Some(JsonValue::Array(comps)) = m.get_mut("components")
                    && let Some(JsonValue::Object(c0)) = comps.get_mut(0)
                {
                    c0.insert(
                        "signature_b64".to_owned(),
                        JsonValue::String("!!!bad!!!".to_owned()),
                    );
                }
            }),
            Box::new(|m| {
                m.insert("assurance_label".to_owned(), JsonValue::Null);
            }),
            Box::new(|m| {
                m.insert(
                    "assurance_label".to_owned(),
                    JsonValue::String("unknown".to_owned()),
                );
            }),
            Box::new(|m| {
                m.insert("assurance_label".to_owned(), JsonValue::Int(1));
            }),
        ] {
            assert!(matches!(
                DetachedSignatureFile::from_mcj1_bytes(&mutate_sig(&*bad_mut)),
                Err(BundleError::SchemaViolation { .. })
            ));
        }
        Ok(())
    }

    #[test]
    fn manifest_exact_bounds_and_single_field_checks() -> Result<(), Box<dyn std::error::Error>> {
        let max_safe = MCJ1_MAX_SAFE_INT as u64;

        // is_valid_bundle_id: empty, exact MAX_IDENTIFIER_LEN, +1, +2.
        assert!(!is_valid_bundle_id(""));
        assert!(is_valid_bundle_id(&"a".repeat(MAX_IDENTIFIER_LEN)));
        assert!(!is_valid_bundle_id(&"a".repeat(MAX_IDENTIFIER_LEN + 1)));
        assert!(!is_valid_bundle_id(&"a".repeat(MAX_IDENTIFIER_LEN + 2)));

        // check_mcj1_depth: exact boundary vs +1 for both arrays and objects.
        assert!(check_mcj1_depth(b"[[1]]", 2).is_ok());
        assert_eq!(
            check_mcj1_depth(b"[[[1]]]", 2),
            Err(BundleError::SizeLimit {
                dimension: "nesting_depth",
            })
        );
        assert!(check_mcj1_depth(br#"{"a":{"b":1}}"#, 2).is_ok());
        assert_eq!(
            check_mcj1_depth(br#"{"a":{"b":{"c":1}}}"#, 2),
            Err(BundleError::SizeLimit {
                dimension: "nesting_depth",
            })
        );

        // parse_canonical_positive_u64 and u64_to_mcj1_int exact MCJ1_MAX_SAFE_INT boundary.
        assert_eq!(
            parse_canonical_positive_u64(&max_safe.to_string()),
            Some(max_safe)
        );
        assert_eq!(
            parse_canonical_positive_u64(&(max_safe + 1).to_string()),
            None
        );
        assert_eq!(
            u64_to_mcj1_int(max_safe, "overflow")?,
            JsonValue::Int(MCJ1_MAX_SAFE_INT)
        );
        assert!(matches!(
            u64_to_mcj1_int(max_safe + 1, "overflow"),
            Err(BundleError::SchemaViolation { .. })
        ));
        assert!(matches!(
            u64_to_mcj1_int(max_safe + 2, "overflow"),
            Err(BundleError::SchemaViolation { .. })
        ));

        // req_u64 rejects negative integers.
        let mut neg_map = BTreeMap::new();
        neg_map.insert("n".to_owned(), JsonValue::Int(-1));
        assert!(matches!(
            req_u64(&neg_map, "n", "negative"),
            Err(BundleError::SchemaViolation { .. })
        ));

        // check_critical_extensions exact MAX_CRITICAL_EXTENSIONS vs +1.
        let mut crit_exact = BTreeMap::new();
        crit_exact.insert(
            "critical_extensions".to_owned(),
            JsonValue::Array(
                (0..MAX_CRITICAL_EXTENSIONS)
                    .map(|i| JsonValue::String(format!("ext-{i}")))
                    .collect(),
            ),
        );
        assert!(matches!(
            check_critical_extensions(&crit_exact),
            Err(BundleError::UnknownCriticalExtension { .. })
        ));
        let mut crit_over = BTreeMap::new();
        crit_over.insert(
            "critical_extensions".to_owned(),
            JsonValue::Array(
                (0..=MAX_CRITICAL_EXTENSIONS)
                    .map(|i| JsonValue::String(format!("ext-{i}")))
                    .collect(),
            ),
        );
        assert!(matches!(
            check_critical_extensions(&crit_over),
            Err(BundleError::SchemaViolation {
                detail: "critical_extensions exceeds maximum length"
            })
        ));

        // BundleManifest::validate exact MCJ1_MAX_SAFE_INT vs +1/+2 bounds.
        let obj_h256 = try_sha256(b"obj")?;
        let obj_h512 = try_sha512(b"obj")?;
        let base_manifest = BundleManifest {
            schema_version: MNB1_SCHEMA_VERSION.to_owned(),
            bundle_format: MNB1_BUNDLE_FORMAT.to_owned(),
            bundle_id: "bundle-bound-01".to_owned(),
            artifact_class: ArtifactClass::PolicyBundle,
            tenant_id: sample_tenant()?,
            created_at_epoch_secs: max_safe,
            crypto_profile: CryptoProfile::HybridDefenseInDepth,
            crypto_profile_epoch: max_safe,
            crypto_selection_ref: Some(obj_h512),
            payload_class: PayloadClass::Unprotected,
            sealed_projection: None,
            entries: vec![ManifestEntry {
                path: format!("objects/sha256/{}", obj_h256.to_hex()),
                size: max_safe,
                sha256: obj_h256,
                sha512: obj_h512,
                content_kind: EntryContentKind::Object,
                extra_fields: BTreeMap::new(),
            }],
            critical_extensions: Vec::new(),
            extra_fields: BTreeMap::new(),
        };
        assert!(base_manifest.validate().is_ok());

        for delta in [1u64, 2u64] {
            let mut m = base_manifest.clone();
            m.created_at_epoch_secs = max_safe + delta;
            assert!(matches!(
                m.validate(),
                Err(BundleError::SchemaViolation { .. })
            ));
            let mut m = base_manifest.clone();
            m.crypto_profile_epoch = max_safe + delta;
            assert!(matches!(
                m.validate(),
                Err(BundleError::SchemaViolation { .. })
            ));
        }
        let mut m = base_manifest;
        m.entries[0].size = max_safe + 1;
        assert!(matches!(
            m.validate(),
            Err(BundleError::SchemaViolation { .. })
        ));

        // TufRootMetadata::validate exact MCJ1_MAX_SAFE_INT bounds and single-component defects.
        let mut root_max = valid_test_root();
        root_max.version = max_safe;
        root_max.expires_at_epoch_secs = max_safe;
        root_max.trust_floor_epoch = max_safe;
        root_max.revocation_epoch = max_safe;
        assert!(root_max.validate().is_ok());

        for delta in [1u64, 2u64] {
            let mut r = root_max.clone();
            r.version = max_safe + delta;
            assert!(matches!(
                r.validate(),
                Err(BundleError::SchemaViolation { .. })
            ));

            let mut r = root_max.clone();
            r.expires_at_epoch_secs = max_safe + delta;
            assert!(matches!(
                r.validate(),
                Err(BundleError::SchemaViolation { .. })
            ));

            let mut r = root_max.clone();
            r.trust_floor_epoch = max_safe + delta;
            assert!(matches!(
                r.validate(),
                Err(BundleError::SchemaViolation { .. })
            ));

            let mut r = root_max.clone();
            r.revocation_epoch = max_safe + delta;
            assert!(matches!(
                r.validate(),
                Err(BundleError::SchemaViolation { .. })
            ));
        }

        let mut r_empty_kid = valid_test_root();
        if let Some(spec) = r_empty_kid.keys.values_mut().next() {
            spec.components[0].key_id.clear();
        }
        assert!(matches!(
            r_empty_kid.validate(),
            Err(BundleError::SchemaViolation { .. })
        ));

        let mut r_empty_pk = valid_test_root();
        if let Some(spec) = r_empty_pk.keys.values_mut().next() {
            spec.components[0].public_key.clear();
        }
        assert!(matches!(
            r_empty_pk.validate(),
            Err(BundleError::SchemaViolation { .. })
        ));

        // TufTimestampMetadata / TufSnapshotMetadata / TufTargetsMetadata single-field zero checks.
        let base_ts = TufTimestampMetadata {
            schema_version: MNB1_SCHEMA_VERSION.to_owned(),
            version: 1,
            expires_at_epoch_secs: 2_000_000_000,
            snapshot_version: 1,
            snapshot_size: 10,
            snapshot_sha256: obj_h256,
            snapshot_sha512: obj_h512,
            critical_extensions: Vec::new(),
        };
        assert!(base_ts.to_mcj1_bytes().is_ok());
        for mutate in [
            |t: &mut TufTimestampMetadata| t.version = 0,
            |t: &mut TufTimestampMetadata| t.expires_at_epoch_secs = 0,
            |t: &mut TufTimestampMetadata| t.snapshot_version = 0,
        ] {
            let mut t = base_ts.clone();
            mutate(&mut t);
            assert!(matches!(
                t.to_mcj1_bytes(),
                Err(BundleError::SchemaViolation { .. })
            ));
        }

        let base_sn = TufSnapshotMetadata {
            schema_version: MNB1_SCHEMA_VERSION.to_owned(),
            version: 1,
            expires_at_epoch_secs: 2_000_000_000,
            targets_version: 1,
            targets_size: 10,
            targets_sha256: obj_h256,
            targets_sha512: obj_h512,
            manifest_size: 10,
            manifest_sha256: obj_h256,
            manifest_sha512: obj_h512,
            critical_extensions: Vec::new(),
        };
        assert!(base_sn.to_mcj1_bytes().is_ok());
        for mutate in [
            |s: &mut TufSnapshotMetadata| s.version = 0,
            |s: &mut TufSnapshotMetadata| s.expires_at_epoch_secs = 0,
            |s: &mut TufSnapshotMetadata| s.targets_version = 0,
        ] {
            let mut s = base_sn.clone();
            mutate(&mut s);
            assert!(matches!(
                s.to_mcj1_bytes(),
                Err(BundleError::SchemaViolation { .. })
            ));
        }

        let base_tg = TufTargetsMetadata {
            schema_version: MNB1_SCHEMA_VERSION.to_owned(),
            version: 1,
            expires_at_epoch_secs: 2_000_000_000,
            targets: BTreeMap::new(),
            critical_extensions: Vec::new(),
        };
        assert!(base_tg.to_mcj1_bytes().is_ok());
        for mutate in [
            |g: &mut TufTargetsMetadata| g.version = 0,
            |g: &mut TufTargetsMetadata| g.expires_at_epoch_secs = 0,
        ] {
            let mut g = base_tg.clone();
            mutate(&mut g);
            assert!(matches!(
                g.to_mcj1_bytes(),
                Err(BundleError::SchemaViolation { .. })
            ));
        }

        Ok(())
    }

    #[test]
    fn from_mcj1_bytes_rejects_non_canonical_json_across_all_metadata_types()
    -> Result<(), Box<dyn std::error::Error>> {
        let h256 = try_sha256(b"canon")?;
        let h512 = try_sha512(b"canon")?;
        let obj_path = format!("objects/sha256/{}", h256.to_hex());

        let manifest = BundleManifest {
            schema_version: MNB1_SCHEMA_VERSION.to_owned(),
            bundle_format: MNB1_BUNDLE_FORMAT.to_owned(),
            bundle_id: "bundle-canon-01".to_owned(),
            artifact_class: ArtifactClass::PolicyBundle,
            tenant_id: sample_tenant()?,
            created_at_epoch_secs: 1_700_000_000,
            crypto_profile: CryptoProfile::HybridDefenseInDepth,
            crypto_profile_epoch: 0,
            crypto_selection_ref: None,
            payload_class: PayloadClass::Unprotected,
            sealed_projection: None,
            entries: vec![ManifestEntry {
                path: obj_path,
                size: 5,
                sha256: h256,
                sha512: h512,
                content_kind: EntryContentKind::Object,
                extra_fields: BTreeMap::new(),
            }],
            critical_extensions: Vec::new(),
            extra_fields: BTreeMap::new(),
        };
        let manifest_canon = String::from_utf8(manifest.to_mcj1_bytes()?)?;
        let manifest_ws = format!(" {manifest_canon}");
        let manifest_escape = manifest_canon.replace("\"0.1\"", "\"\\u0030.1\"");
        let manifest_empty_crit = manifest_canon.replacen('{', "{\"critical_extensions\":[],", 1);
        for non_canon in [&manifest_ws, &manifest_escape, &manifest_empty_crit] {
            assert_eq!(
                BundleManifest::from_mcj1_bytes(non_canon.as_bytes()),
                Err(BundleError::SchemaViolation {
                    detail: "metadata bytes are not canonical MCJ-1",
                })
            );
        }

        let root_canon = String::from_utf8(valid_test_root().to_mcj1_bytes()?)?;
        let root_ws = format!("{root_canon}\n");
        let root_empty_crit = root_canon.replacen('{', "{\"critical_extensions\":[],", 1);
        for non_canon in [&root_ws, &root_empty_crit] {
            assert_eq!(
                TufRootMetadata::from_mcj1_bytes(non_canon.as_bytes()),
                Err(BundleError::SchemaViolation {
                    detail: "metadata bytes are not canonical MCJ-1",
                })
            );
        }

        let ts_canon = String::from_utf8(
            TufTimestampMetadata {
                schema_version: MNB1_SCHEMA_VERSION.to_owned(),
                version: 1,
                expires_at_epoch_secs: 2_000_000_000,
                snapshot_version: 1,
                snapshot_size: 10,
                snapshot_sha256: h256,
                snapshot_sha512: h512,
                critical_extensions: Vec::new(),
            }
            .to_mcj1_bytes()?,
        )?;
        assert_eq!(
            TufTimestampMetadata::from_mcj1_bytes(format!(" {ts_canon}").as_bytes()),
            Err(BundleError::SchemaViolation {
                detail: "metadata bytes are not canonical MCJ-1",
            })
        );
        // Unsorted keys: move closing/opening field order.
        let ts_unsorted = format!(
            "{{\"version\":1,\"expires_at_epoch_secs\":2000000000,\"schema_version\":\"0.1\",\"snapshot_sha256\":\"{}\",\"snapshot_sha512\":\"{}\",\"snapshot_size\":10,\"snapshot_version\":1}}",
            h256.to_hex(),
            h512.to_hex()
        );
        assert_eq!(
            TufTimestampMetadata::from_mcj1_bytes(ts_unsorted.as_bytes()),
            Err(BundleError::SchemaViolation {
                detail: "metadata bytes are not canonical MCJ-1",
            })
        );

        let sn_canon = String::from_utf8(
            TufSnapshotMetadata {
                schema_version: MNB1_SCHEMA_VERSION.to_owned(),
                version: 1,
                expires_at_epoch_secs: 2_000_000_000,
                targets_version: 1,
                targets_size: 10,
                targets_sha256: h256,
                targets_sha512: h512,
                manifest_size: 10,
                manifest_sha256: h256,
                manifest_sha512: h512,
                critical_extensions: Vec::new(),
            }
            .to_mcj1_bytes()?,
        )?;
        assert_eq!(
            TufSnapshotMetadata::from_mcj1_bytes(format!("{sn_canon} ").as_bytes()),
            Err(BundleError::SchemaViolation {
                detail: "metadata bytes are not canonical MCJ-1",
            })
        );

        let tg_canon = String::from_utf8(
            TufTargetsMetadata {
                schema_version: MNB1_SCHEMA_VERSION.to_owned(),
                version: 1,
                expires_at_epoch_secs: 2_000_000_000,
                targets: BTreeMap::new(),
                critical_extensions: Vec::new(),
            }
            .to_mcj1_bytes()?,
        )?;
        assert_eq!(
            TufTargetsMetadata::from_mcj1_bytes(format!("{tg_canon} ").as_bytes()),
            Err(BundleError::SchemaViolation {
                detail: "metadata bytes are not canonical MCJ-1",
            })
        );

        let sig_canon = String::from_utf8(
            DetachedSignatureFile {
                schema_version: MNB1_SCHEMA_VERSION.to_owned(),
                role: BundleRole::Manifest,
                key_id: "mf-k1".to_owned(),
                target_path: "manifest.json".to_owned(),
                domain: SignatureDomain::ContentManifest,
                suite: SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
                subject_sha256: h256,
                subject_sha512: h512,
                components: vec![ComponentSignature {
                    algorithm: "ed25519".to_owned(),
                    key_id: "c0".to_owned(),
                    signature: vec![1, 2, 3, 4],
                }],
                exception_ref: None,
                assurance_label: None,
                critical_extensions: Vec::new(),
            }
            .to_mcj1_bytes()?,
        )?;
        assert_eq!(
            DetachedSignatureFile::from_mcj1_bytes(format!("{sig_canon} ").as_bytes()),
            Err(BundleError::SchemaViolation {
                detail: "metadata bytes are not canonical MCJ-1",
            })
        );
        Ok(())
    }

    #[test]
    fn non_root_roles_enforce_pairwise_decoder_rejection_and_disjoint_keys()
    -> Result<(), Box<dyn std::error::Error>> {
        // Pin the shared signature domain across the four non-root roles versus root.
        assert_eq!(
            BundleRole::Root.expected_domain(),
            SignatureDomain::TrustRootUpdate
        );
        let non_root_roles = [
            BundleRole::Timestamp,
            BundleRole::Snapshot,
            BundleRole::Targets,
            BundleRole::Manifest,
        ];
        for role in non_root_roles {
            assert_eq!(role.expected_domain(), SignatureDomain::ContentManifest);
        }

        let h256 = try_sha256(b"role-separation")?;
        let h512 = try_sha512(b"role-separation")?;
        let obj_path = format!("objects/sha256/{}", h256.to_hex());

        let timestamp_bytes = TufTimestampMetadata {
            schema_version: MNB1_SCHEMA_VERSION.to_owned(),
            version: 1,
            expires_at_epoch_secs: 2_000_000_000,
            snapshot_version: 1,
            snapshot_size: 42,
            snapshot_sha256: h256,
            snapshot_sha512: h512,
            critical_extensions: Vec::new(),
        }
        .to_mcj1_bytes()?;

        let snapshot_bytes = TufSnapshotMetadata {
            schema_version: MNB1_SCHEMA_VERSION.to_owned(),
            version: 1,
            expires_at_epoch_secs: 2_000_000_000,
            targets_version: 1,
            targets_size: 42,
            targets_sha256: h256,
            targets_sha512: h512,
            manifest_size: 42,
            manifest_sha256: h256,
            manifest_sha512: h512,
            critical_extensions: Vec::new(),
        }
        .to_mcj1_bytes()?;

        let mut targets_map = BTreeMap::new();
        targets_map.insert(
            "manifest.json".to_owned(),
            TargetFileDigest {
                size: 42,
                sha256: h256,
                sha512: h512,
            },
        );
        let targets_bytes = TufTargetsMetadata {
            schema_version: MNB1_SCHEMA_VERSION.to_owned(),
            version: 1,
            expires_at_epoch_secs: 2_000_000_000,
            targets: targets_map,
            critical_extensions: Vec::new(),
        }
        .to_mcj1_bytes()?;

        let mut manifest_extra = BTreeMap::new();
        manifest_extra.insert("version".to_owned(), JsonValue::Int(1));
        manifest_extra.insert(
            "expires_at_epoch_secs".to_owned(),
            JsonValue::Int(2_000_000_000),
        );
        let manifest_bytes = BundleManifest {
            schema_version: MNB1_SCHEMA_VERSION.to_owned(),
            bundle_format: MNB1_BUNDLE_FORMAT.to_owned(),
            bundle_id: "bundle-role-sep-01".to_owned(),
            artifact_class: ArtifactClass::PolicyBundle,
            tenant_id: sample_tenant()?,
            created_at_epoch_secs: 1_750_000_000,
            crypto_profile: CryptoProfile::HybridDefenseInDepth,
            crypto_profile_epoch: 0,
            crypto_selection_ref: None,
            payload_class: PayloadClass::Unprotected,
            sealed_projection: None,
            entries: vec![ManifestEntry {
                path: obj_path,
                size: 15,
                sha256: h256,
                sha512: h512,
                content_kind: EntryContentKind::Object,
                extra_fields: BTreeMap::new(),
            }],
            critical_extensions: Vec::new(),
            extra_fields: manifest_extra,
        }
        .to_mcj1_bytes()?;

        let payloads: [(BundleRole, &[u8]); 4] = [
            (BundleRole::Timestamp, &timestamp_bytes),
            (BundleRole::Snapshot, &snapshot_bytes),
            (BundleRole::Targets, &targets_bytes),
            (BundleRole::Manifest, &manifest_bytes),
        ];

        type RoleDecoder = fn(&[u8]) -> Result<(), BundleError>;
        let decoders: [(BundleRole, RoleDecoder); 4] = [
            (BundleRole::Timestamp, |b| {
                TufTimestampMetadata::from_mcj1_bytes(b).map(|_| ())
            }),
            (BundleRole::Snapshot, |b| {
                TufSnapshotMetadata::from_mcj1_bytes(b).map(|_| ())
            }),
            (BundleRole::Targets, |b| {
                TufTargetsMetadata::from_mcj1_bytes(b).map(|_| ())
            }),
            (BundleRole::Manifest, |b| {
                BundleManifest::from_mcj1_bytes(b).map(|_| ())
            }),
        ];

        // All 4 self-pairs must decode; all 12 cross-role pairs must fail closed with SchemaViolation.
        for (src_role, bytes) in payloads {
            for (dst_role, decode) in decoders {
                let outcome = decode(bytes);
                if src_role == dst_role {
                    assert!(
                        outcome.is_ok(),
                        "expected {src_role} document to decode with its own decoder: {outcome:?}"
                    );
                } else {
                    assert!(
                        matches!(outcome, Err(BundleError::SchemaViolation { .. })),
                        "expected {src_role} document to be rejected by {dst_role} decoder, got {outcome:?}"
                    );
                }
            }
        }

        // Pin key separation across every unordered pair of the 4 non-root roles, both by logical
        // key_id reuse and by identical public key material under distinct key_ids.
        let base_root = valid_test_root();
        assert!(base_root.validate().is_ok());
        for i in 0..non_root_roles.len() {
            for j in (i + 1)..non_root_roles.len() {
                let role_a = non_root_roles[i];
                let role_b = non_root_roles[j];

                // Logical key_id reuse across role_a and role_b.
                let mut shared_id = base_root.clone();
                let key_a = shared_id
                    .roles
                    .get(&role_a)
                    .and_then(|spec| spec.key_ids.first())
                    .cloned()
                    .ok_or("missing role_a key")?;
                let spec_b = shared_id
                    .roles
                    .get_mut(&role_b)
                    .ok_or("missing role_b specification")?;
                spec_b.key_ids = vec![key_a];
                assert!(
                    matches!(
                        shared_id.validate(),
                        Err(BundleError::TrustChainInvalid { .. })
                    ),
                    "expected key_id reuse between {role_a} and {role_b} to fail validation"
                );

                // Cryptographic key material reuse under distinct logical key_ids across role_a and role_b.
                let mut shared_pk = base_root.clone();
                let key_a_id = shared_pk
                    .roles
                    .get(&role_a)
                    .and_then(|spec| spec.key_ids.first())
                    .cloned()
                    .ok_or("missing role_a key")?;
                let key_b_id = shared_pk
                    .roles
                    .get(&role_b)
                    .and_then(|spec| spec.key_ids.first())
                    .cloned()
                    .ok_or("missing role_b key")?;
                let spec_a = shared_pk
                    .keys
                    .get(&key_a_id)
                    .cloned()
                    .ok_or("missing key_a specification")?;
                let spec_b = shared_pk
                    .keys
                    .get_mut(&key_b_id)
                    .ok_or("missing key_b specification")?;
                for (comp_b, comp_a) in spec_b.components.iter_mut().zip(spec_a.components.iter()) {
                    comp_b.public_key.clone_from(&comp_a.public_key);
                }
                assert!(
                    matches!(
                        shared_pk.validate(),
                        Err(BundleError::TrustChainInvalid { .. })
                    ),
                    "expected public-key material reuse between {role_a} and {role_b} to fail validation"
                );
            }
        }
        Ok(())
    }
}
