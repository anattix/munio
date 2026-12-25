//! Constrained typed policy document model (`munio.policy/0.1`) and bounded three-valued
//! Kleene target predicate evaluator.
//!
//! No loops, network/time/random builtins, arbitrary host reads, unbounded regular expressions,
//! or shell interpolation expressions exist in the policy document language.

use std::collections::{BTreeMap, BTreeSet};

use munio_contracts::digest::{
    DOMAIN_POLICY_PARTIAL_ORDER_SHA256_TAG, DOMAIN_POLICY_REVISION_CONTENT_SHA256_TAG, Sha256Digest,
};
use munio_contracts::ids::{PrincipalId, TenantId, is_canonical_identifier};
use munio_contracts::mcj1::{self, JsonValue};
use munio_crypto::digest::try_sha256_domain;
use munio_kernel::merge::{
    EffectDecision, MAX_SET_ELEMENTS, MergeOperator, PartialOrder, SettingContext,
};

use crate::error::PolicyError;

/// Canonical contract version for the Munio policy document language.
pub const POLICY_CONTRACT_VERSION: &str = "munio.policy/0.1";

/// Maximum settings permitted in a single [`PolicyRevision`].
pub const MAX_SETTINGS_PER_REVISION: usize = 256;

/// Maximum pinned resource schemas permitted in a single [`PolicyRevision`].
pub const MAX_RESOURCE_PINS_PER_REVISION: usize = 128;

/// Maximum critical extensions declared on a single [`PolicyRevision`].
pub const MAX_CRITICAL_EXTENSIONS: usize = 16;

/// Maximum compliance control mappings attached to a single [`PolicySetting`].
pub const MAX_COMPLIANCE_MAPPINGS_PER_SETTING: usize = 64;

/// Maximum absolute integer value admitted by MCJ-1 (`2^53 - 1`).
const MAX_MCJ1_SAFE_INT: i64 = 9_007_199_254_740_991;

/// Maximum nesting depth permitted in a [`TargetPredicate`].
pub const MAX_PREDICATE_DEPTH: usize = 8;

/// Maximum AST nodes permitted in a [`TargetPredicate`].
pub const MAX_PREDICATE_NODES: usize = 64;

/// Maximum values permitted in a [`TargetPredicate::In`] membership list.
pub const MAX_PREDICATE_IN_LIST: usize = 64;

/// Supported critical extensions understood and enforced by this compiler revision.
///
/// Empty until a critical extension has concrete compiler enforcement semantics; any declared
/// critical extension therefore fails closed with [`PolicyError::UnsupportedCriticalExtension`].
pub const SUPPORTED_CRITICAL_EXTENSIONS: [&str; 0] = [];

/// Policy application layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum PolicyLayer {
    /// Applied during template/image build time.
    BuildTime,
    /// Applied at endpoint runtime.
    Runtime,
}

impl PolicyLayer {
    /// Canonical wire representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BuildTime => "build-time",
            Self::Runtime => "runtime",
        }
    }

    /// Parse from canonical wire string.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "build-time" => Some(Self::BuildTime),
            "runtime" => Some(Self::Runtime),
            _ => None,
        }
    }
}

/// Lifecycle enforcement mode declared by a policy revision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum PolicyLifecycleMode {
    /// Record compliance/drift findings only; emit observe/verify actions without mutation.
    MonitorOnly,
    /// Compute and record proposed convergence effects without applying mutations.
    AuditStage,
    /// Converge desired state automatically when explicit pre-existing authorization is present.
    AutoCorrect,
}

impl PolicyLifecycleMode {
    /// Canonical wire representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MonitorOnly => "monitor-only",
            Self::AuditStage => "audit-stage",
            Self::AutoCorrect => "auto-correct",
        }
    }

    /// Parse from canonical wire string.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "monitor-only" => Some(Self::MonitorOnly),
            "audit-stage" => Some(Self::AuditStage),
            "auto-correct" => Some(Self::AutoCorrect),
            _ => None,
        }
    }

    /// Explicit risk rank used for authorization ceiling checks without depending on derived enum
    /// variant declaration order.
    #[must_use]
    pub const fn risk_rank(self) -> u8 {
        match self {
            Self::MonitorOnly => 0,
            Self::AuditStage => 1,
            Self::AutoCorrect => 2,
        }
    }

    /// Return `true` iff `self` does not exceed the authorized `ceiling` lifecycle mode under the
    /// explicit [`Self::risk_rank`] hierarchy (`MonitorOnly < AuditStage < AutoCorrect`).
    #[must_use]
    pub const fn within_ceiling(self, ceiling: Self) -> bool {
        self.risk_rank() <= ceiling.risk_rank()
    }

    /// Return the more restrictive (less mutating) of `self` and `other` under the total order
    /// `MonitorOnly < AuditStage < AutoCorrect`.
    #[must_use]
    pub const fn most_restrictive(self, other: Self) -> Self {
        match (self, other) {
            (Self::MonitorOnly, _) | (_, Self::MonitorOnly) => Self::MonitorOnly,
            (Self::AuditStage, _) | (_, Self::AuditStage) => Self::AuditStage,
            (Self::AutoCorrect, Self::AutoCorrect) => Self::AutoCorrect,
        }
    }
}

/// Behavior when a previously assigned policy setting is unassigned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum UnassignBehavior {
    /// Emit an explicit revert step for objects owned in the ledger (never unowned objects).
    RemoveOnUnassign,
    /// Retain current state and record retained residue explicitly in plan diagnostics.
    Persist,
}

impl UnassignBehavior {
    /// Canonical wire representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RemoveOnUnassign => "remove-on-unassign",
            Self::Persist => "persist",
        }
    }

    /// Parse from canonical wire string.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "remove-on-unassign" => Some(Self::RemoveOnUnassign),
            "persist" => Some(Self::Persist),
            _ => None,
        }
    }
}

/// OS configuration mechanism owning a policy setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum ResourceMechanism {
    /// Windows registry policy / ADMX template.
    WindowsRegistryAdmx,
    /// Windows local security policy.
    WindowsSecurityPolicy,
    /// Windows Policy CSP / MDM channel.
    WindowsPolicyCsp,
    /// Windows typed direct OS API.
    WindowsDirectApi,
    /// Linux owned high-sorting drop-in file.
    LinuxDropIn,
    /// Linux complete ordered PAM stack.
    LinuxPamStack,
    /// Linux atomic kernel firewall transaction.
    LinuxFirewallAtomic,
    /// macOS declarative device management / external MDM profile payload.
    MacOsProfileDdm,
    /// Attested image digest plus runtime overlay.
    ImageRuntimeOverlay,
}

impl ResourceMechanism {
    /// Canonical wire representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WindowsRegistryAdmx => "windows-registry-admx",
            Self::WindowsSecurityPolicy => "windows-security-policy",
            Self::WindowsPolicyCsp => "windows-policy-csp",
            Self::WindowsDirectApi => "windows-direct-api",
            Self::LinuxDropIn => "linux-drop-in",
            Self::LinuxPamStack => "linux-pam-stack",
            Self::LinuxFirewallAtomic => "linux-firewall-atomic",
            Self::MacOsProfileDdm => "macos-profile-ddm",
            Self::ImageRuntimeOverlay => "image-runtime-overlay",
        }
    }

    /// Parse from canonical wire string.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "windows-registry-admx" => Some(Self::WindowsRegistryAdmx),
            "windows-security-policy" => Some(Self::WindowsSecurityPolicy),
            "windows-policy-csp" => Some(Self::WindowsPolicyCsp),
            "windows-direct-api" => Some(Self::WindowsDirectApi),
            "linux-drop-in" => Some(Self::LinuxDropIn),
            "linux-pam-stack" => Some(Self::LinuxPamStack),
            "linux-firewall-atomic" => Some(Self::LinuxFirewallAtomic),
            "macos-profile-ddm" => Some(Self::MacOsProfileDdm),
            "image-runtime-overlay" => Some(Self::ImageRuntimeOverlay),
            _ => None,
        }
    }
}

/// Prediction fidelity declared by a resource capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum PredictionFidelity {
    /// Native dry-run/what-if supported by the mechanism.
    Native,
    /// Synthesized from non-mutating test probe; cannot establish reversibility or safety.
    SynthesizedFromTest,
    /// Prediction unavailable; plans stay visibly unknown.
    None,
}

impl PredictionFidelity {
    /// Canonical wire representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::SynthesizedFromTest => "synthesized-from-test",
            Self::None => "none",
        }
    }

    /// Parse from canonical wire string.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "native" => Some(Self::Native),
            "synthesized-from-test" => Some(Self::SynthesizedFromTest),
            "none" => Some(Self::None),
            _ => None,
        }
    }
}

/// Pinned resource schema metadata admitted by a [`PolicyRevision`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceSchemaPin {
    /// Canonical resource identifier (e.g. `munio.res.linux.sysctl`).
    pub resource_id: String,
    /// Exact semantic version string.
    pub schema_version: String,
    /// SHA-256 digest of the canonical resource schema.
    pub schema_digest: Sha256Digest,
    /// Target OS configuration mechanism bound to this pinned resource schema.
    pub mechanism: ResourceMechanism,
    /// Whether this resource exposes mutation (`set`/`delete`) or is assertion-only.
    pub assertion_only: bool,
    /// Whether `delete` is supported by this resource.
    pub supports_delete: bool,
    /// Declared prediction fidelity.
    pub prediction_fidelity: PredictionFidelity,
}

/// Metadata-only reference to a secret stored in the tenant custody backend.
///
/// Never carries raw secret material.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PolicySecretRef {
    /// Logical secret reference identifier.
    pub ref_id: String,
    /// Immutable secret version pin.
    pub version: u64,
    /// Custody domain name (e.g. `tenant-escrow` or `workload-delivery`).
    pub custody_domain: String,
}

/// Compute the domain-separated canonical MCJ-1 SHA-256 digest of a validated [`PartialOrder`]
/// bound to `partial_order_id`.
///
/// Commits to `partial_order_id`, `domain_size`, and the complete sorted relation matrix
/// `(a, b)` where `order.is_le(a, b)` holds under [`DOMAIN_POLICY_PARTIAL_ORDER_SHA256_TAG`].
/// Embedding this digest into [`PolicyValue::OrderedRank`] binds authenticated policy revisions
/// and `AutoCorrect` authorizations to exact `most-restrictive` ordering semantics so substituting
/// a different partial-order matrix under the same identifier fails closed at compile time.
///
/// # Errors
///
/// Returns [`PolicyError::InvalidIdentifier`] if `partial_order_id` is not canonical,
/// [`PolicyError::Mcj1`] if canonicalization fails, or [`PolicyError::Digest`] if hashing fails.
pub fn compute_partial_order_digest(
    partial_order_id: &str,
    order: &PartialOrder,
) -> Result<Sha256Digest, PolicyError> {
    if !is_canonical_identifier(partial_order_id) {
        return Err(PolicyError::InvalidIdentifier {
            field: "partial_order_id",
            value: partial_order_id.to_owned(),
        });
    }
    let domain_size = order.domain_size();
    let domain_size_u8 = u8::try_from(domain_size).map_err(|_| {
        PolicyError::InvalidDocument(format!(
            "partial order `{partial_order_id}` domain_size {domain_size} exceeds u8 range"
        ))
    })?;
    let mut relations = Vec::new();
    for a in 0..domain_size_u8 {
        for b in 0..domain_size_u8 {
            if order.is_le(a, b) {
                relations.push(JsonValue::Array(vec![
                    JsonValue::Int(i64::from(a)),
                    JsonValue::Int(i64::from(b)),
                ]));
            }
        }
    }
    let mut root = BTreeMap::new();
    root.insert(
        "partial_order_id".to_owned(),
        JsonValue::String(partial_order_id.to_owned()),
    );
    root.insert(
        "domain_size".to_owned(),
        JsonValue::Int(i64::from(domain_size_u8)),
    );
    root.insert("relations".to_owned(), JsonValue::Array(relations));
    let canonical = JsonValue::Object(root)
        .to_canonical_string()
        .map_err(PolicyError::Mcj1)?;
    try_sha256_domain(DOMAIN_POLICY_PARTIAL_ORDER_SHA256_TAG, canonical.as_bytes())
        .map_err(PolicyError::Digest)
}

/// Typed constrained data value carried by a [`PolicySetting`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PolicyValue {
    /// Explicit null (cannot be lossily omitted).
    Null,
    /// Boolean configuration value.
    Bool(bool),
    /// Safe integer value within MCJ-1 bounds (`+/- (2^53 - 1)`).
    Int(i64),
    /// Constrained static text (screened by [`reject_executable_expression`] for common
    /// interpolation markers; execution safety is enforced downstream by resource-schema-specific
    /// typed validation and argv/data-only execution boundaries).
    Text(String),
    /// Deduplicated, sorted set of static strings (for `intersection` / `union`).
    StringSet(BTreeSet<String>),
    /// Allow/deny effect decision (for `deny-overrides`).
    Effect(EffectDecision),
    /// Discrete element index into a declared partial order (for `most-restrictive`).
    OrderedRank {
        /// Identifier of the declared partial order catalog entry.
        partial_order_id: String,
        /// Domain-separated SHA-256 digest of the exact partial-order relation matrix computed
        /// via [`compute_partial_order_digest`], binding authenticated revisions to exact ordering
        /// semantics.
        partial_order_digest: Sha256Digest,
        /// Zero-based rank index within `0..domain_size`.
        rank: u8,
    },
    /// Metadata-only reference to a custody secret (never plaintext).
    SecretRef(PolicySecretRef),
}

impl PolicyValue {
    /// Encode this value as canonical [`JsonValue`].
    #[must_use]
    pub fn to_json_value(&self) -> JsonValue {
        let mut obj = BTreeMap::new();
        match self {
            Self::Null => {
                obj.insert("kind".to_owned(), JsonValue::String("null".to_owned()));
                obj.insert("value".to_owned(), JsonValue::Null);
            }
            Self::Bool(b) => {
                obj.insert("kind".to_owned(), JsonValue::String("bool".to_owned()));
                obj.insert("value".to_owned(), JsonValue::Bool(*b));
            }
            Self::Int(n) => {
                obj.insert("kind".to_owned(), JsonValue::String("int".to_owned()));
                obj.insert("value".to_owned(), JsonValue::Int(*n));
            }
            Self::Text(s) => {
                obj.insert("kind".to_owned(), JsonValue::String("text".to_owned()));
                obj.insert("value".to_owned(), JsonValue::String(s.clone()));
            }
            Self::StringSet(set) => {
                obj.insert(
                    "kind".to_owned(),
                    JsonValue::String("string-set".to_owned()),
                );
                let items = set.iter().cloned().map(JsonValue::String).collect();
                obj.insert("value".to_owned(), JsonValue::Array(items));
            }
            Self::Effect(eff) => {
                obj.insert("kind".to_owned(), JsonValue::String("effect".to_owned()));
                obj.insert(
                    "value".to_owned(),
                    JsonValue::String(eff.as_str().to_owned()),
                );
            }
            Self::OrderedRank {
                partial_order_id,
                partial_order_digest,
                rank,
            } => {
                obj.insert(
                    "kind".to_owned(),
                    JsonValue::String("ordered-rank".to_owned()),
                );
                obj.insert(
                    "partial_order_id".to_owned(),
                    JsonValue::String(partial_order_id.clone()),
                );
                obj.insert(
                    "partial_order_digest".to_owned(),
                    JsonValue::String(partial_order_digest.to_hex()),
                );
                obj.insert("rank".to_owned(), JsonValue::Int(i64::from(*rank)));
            }
            Self::SecretRef(secret_ref) => {
                obj.insert(
                    "kind".to_owned(),
                    JsonValue::String("secret-ref".to_owned()),
                );
                obj.insert(
                    "ref_id".to_owned(),
                    JsonValue::String(secret_ref.ref_id.clone()),
                );
                obj.insert(
                    "version".to_owned(),
                    JsonValue::String(secret_ref.version.to_string()),
                );
                obj.insert(
                    "custody_domain".to_owned(),
                    JsonValue::String(secret_ref.custody_domain.clone()),
                );
            }
        }
        JsonValue::Object(obj)
    }

    /// Parse a typed [`PolicyValue`] from canonical [`JsonValue`].
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::InvalidDocument`] or [`PolicyError::ForbiddenExecutableExpression`]
    /// if the representation is malformed or contains shell/template interpolation syntax.
    pub fn from_json_value(key: &str, value: &JsonValue) -> Result<Self, PolicyError> {
        let JsonValue::Object(map) = value else {
            return Err(PolicyError::InvalidDocument(format!(
                "setting `{key}` value must be a JSON object"
            )));
        };
        let kind = require_string(map, "kind", key)?;
        match kind {
            "null" => {
                reject_extra_keys(map, &["kind", "value"], key)?;
                if !matches!(map.get("value"), Some(JsonValue::Null)) {
                    return Err(PolicyError::InvalidDocument(format!(
                        "setting `{key}` null kind requires JSON null value"
                    )));
                }
                Ok(Self::Null)
            }
            "bool" => {
                reject_extra_keys(map, &["kind", "value"], key)?;
                match map.get("value") {
                    Some(JsonValue::Bool(b)) => Ok(Self::Bool(*b)),
                    _ => Err(PolicyError::InvalidDocument(format!(
                        "setting `{key}` bool kind requires boolean value"
                    ))),
                }
            }
            "int" => {
                reject_extra_keys(map, &["kind", "value"], key)?;
                match map.get("value") {
                    Some(JsonValue::Int(n)) => {
                        if !(-MAX_MCJ1_SAFE_INT..=MAX_MCJ1_SAFE_INT).contains(n) {
                            return Err(PolicyError::InvalidDocument(format!(
                                "setting `{key}` int value `{n}` outside MCJ-1 safe range"
                            )));
                        }
                        Ok(Self::Int(*n))
                    }
                    _ => Err(PolicyError::InvalidDocument(format!(
                        "setting `{key}` int kind requires integer value"
                    ))),
                }
            }
            "text" => {
                reject_extra_keys(map, &["kind", "value"], key)?;
                let text = require_string(map, "value", key)?;
                reject_executable_expression(key, text)?;
                Ok(Self::Text(text.to_owned()))
            }
            "string-set" => {
                reject_extra_keys(map, &["kind", "value"], key)?;
                let Some(JsonValue::Array(items)) = map.get("value") else {
                    return Err(PolicyError::InvalidDocument(format!(
                        "setting `{key}` string-set kind requires string array"
                    )));
                };
                if items.len() > MAX_SET_ELEMENTS {
                    return Err(PolicyError::BoundExceeded {
                        collection: "string_set",
                        max: MAX_SET_ELEMENTS,
                        found: items.len(),
                    });
                }
                let mut set = BTreeSet::new();
                for item in items {
                    let JsonValue::String(s) = item else {
                        return Err(PolicyError::InvalidDocument(format!(
                            "setting `{key}` string-set elements must be strings"
                        )));
                    };
                    reject_executable_expression(key, s)?;
                    if !set.insert(s.clone()) {
                        return Err(PolicyError::InvalidDocument(format!(
                            "setting `{key}` contains duplicate string-set element `{s}`"
                        )));
                    }
                }
                Ok(Self::StringSet(set))
            }
            "effect" => {
                reject_extra_keys(map, &["kind", "value"], key)?;
                let raw = require_string(map, "value", key)?;
                let eff = EffectDecision::parse(raw).ok_or_else(|| {
                    PolicyError::InvalidDocument(format!("setting `{key}` invalid effect `{raw}`"))
                })?;
                Ok(Self::Effect(eff))
            }
            "ordered-rank" => {
                reject_extra_keys(
                    map,
                    &["kind", "partial_order_id", "partial_order_digest", "rank"],
                    key,
                )?;
                let po_id = require_string(map, "partial_order_id", key)?;
                if !is_canonical_identifier(po_id) {
                    return Err(PolicyError::InvalidIdentifier {
                        field: "partial_order_id",
                        value: po_id.to_owned(),
                    });
                }
                let raw_digest = require_string(map, "partial_order_digest", key)?;
                let partial_order_digest = Sha256Digest::from_hex(raw_digest).map_err(|_| {
                    PolicyError::InvalidDocument(format!(
                        "setting `{key}` ordered-rank requires valid 64-hex partial_order_digest"
                    ))
                })?;
                let Some(JsonValue::Int(raw_rank)) = map.get("rank") else {
                    return Err(PolicyError::InvalidDocument(format!(
                        "setting `{key}` ordered-rank requires integer rank"
                    )));
                };
                let rank = u8::try_from(*raw_rank).map_err(|_| {
                    PolicyError::InvalidDocument(format!(
                        "setting `{key}` ordered-rank `{raw_rank}` out of u8 range"
                    ))
                })?;
                Ok(Self::OrderedRank {
                    partial_order_id: po_id.to_owned(),
                    partial_order_digest,
                    rank,
                })
            }
            "secret-ref" => {
                reject_extra_keys(map, &["kind", "ref_id", "version", "custody_domain"], key)?;
                let ref_id = require_string(map, "ref_id", key)?;
                if !is_canonical_identifier(ref_id) {
                    return Err(PolicyError::InvalidIdentifier {
                        field: "secret_ref.ref_id",
                        value: ref_id.to_owned(),
                    });
                }
                let raw_ver = require_string(map, "version", key)?;
                let version = raw_ver.parse::<u64>().map_err(|_| {
                    PolicyError::InvalidDocument(format!(
                        "setting `{key}` invalid secret-ref version"
                    ))
                })?;
                if version == 0 || version.to_string() != raw_ver {
                    return Err(PolicyError::InvalidDocument(format!(
                        "setting `{key}` secret-ref version must be canonical >= 1"
                    )));
                }
                let domain = require_string(map, "custody_domain", key)?;
                if !is_canonical_identifier(domain) {
                    return Err(PolicyError::InvalidIdentifier {
                        field: "secret_ref.custody_domain",
                        value: domain.to_owned(),
                    });
                }
                Ok(Self::SecretRef(PolicySecretRef {
                    ref_id: ref_id.to_owned(),
                    version,
                    custody_domain: domain.to_owned(),
                }))
            }
            other => Err(PolicyError::InvalidDocument(format!(
                "setting `{key}` unknown value kind `{other}`"
            ))),
        }
    }
}

/// Validate a strict semantic/opaque resource `schema_version` token.
///
/// Admits non-empty tokens up to 64 bytes starting with an ASCII alphanumeric character and
/// containing only ASCII alphanumerics plus `.`, `-`, `_`, and `+` (rejecting whitespace, control
/// bytes, quotes, backticks, `%`, and interpolation markers).
pub(crate) fn is_valid_schema_version(version: &str) -> bool {
    let bytes = version.as_bytes();
    let Some(&first) = bytes.first() else {
        return false;
    };
    bytes.len() <= 64
        && first.is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'.' | b'-' | b'_' | b'+'))
}

/// Sorted, non-overlapping inclusive ranges covering all Unicode C1 control characters,
/// line/paragraph separators (`U+2028..=U+2029`), Unicode General Category `Cf` (Format) code
/// points, and the full Unicode `Default_Ignorable_Code_Point` property set (Unicode 17.0).
const DISALLOWED_FORMAT_AND_IGNORABLE_RANGES: &[(u32, u32)] = &[
    (0x0080, 0x009F),
    (0x00AD, 0x00AD),
    (0x034F, 0x034F),
    (0x0600, 0x0605),
    (0x061C, 0x061C),
    (0x06DD, 0x06DD),
    (0x070F, 0x070F),
    (0x0890, 0x0891),
    (0x08E2, 0x08E2),
    (0x115F, 0x1160),
    (0x17B4, 0x17B5),
    (0x180B, 0x180F),
    (0x200B, 0x200F),
    (0x2028, 0x202E),
    (0x2060, 0x206F),
    (0x3164, 0x3164),
    (0xFE00, 0xFE0F),
    (0xFEFF, 0xFEFF),
    (0xFFA0, 0xFFA0),
    (0xFFF0, 0xFFFB),
    (0x110BD, 0x110BD),
    (0x110CD, 0x110CD),
    (0x13430, 0x1343F),
    (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A),
    (0xE0000, 0xE0FFF),
];

fn is_disallowed_format_or_ignorable(cp: u32) -> bool {
    DISALLOWED_FORMAT_AND_IGNORABLE_RANGES
        .iter()
        .any(|&(lo, hi)| (lo..=hi).contains(&cp))
}

/// Reject common template/shell-interpolation marker tokens (`$(`, `${`, `{{`, `}}`, `` ` ``),
/// disallowed control characters (all C0 controls other than `\n` and `\t`, DEL, and C1 controls),
/// line/paragraph separators (`U+2028..=U+2029`), all Unicode General Category `Cf` (Format) code
/// points (including bidirectional override/isolate controls), and the complete Unicode
/// `Default_Ignorable_Code_Point` property set in static policy strings as a data-DSL hygiene
/// guard.
///
/// # Security Boundary
///
/// This helper enforces an explicit Unicode control/format/default-ignorable blocklist rather than
/// a resource-specific grammar. Legitimate multiline text may contain `\n` and `\t`; single-line
/// or structured-text resource schemas MUST enforce their own stricter resource-boundary grammar
/// (for example rejecting `\n`, `\t`, or `%VAR%` expansion syntax where the target resource treats
/// them specially) and pass values strictly as typed data rather than invoking a shell or template
/// expander.
///
/// # Errors
///
/// Returns [`PolicyError::ForbiddenExecutableExpression`] if any interpolation marker, disallowed
/// control character, Unicode General Category `Cf` format character, or Unicode
/// `Default_Ignorable_Code_Point` is detected.
pub fn reject_executable_expression(setting_key: &str, text: &str) -> Result<(), PolicyError> {
    if text.contains("$(")
        || text.contains("${")
        || text.contains("{{")
        || text.contains("}}")
        || text.contains('`')
    {
        return Err(PolicyError::ForbiddenExecutableExpression(
            setting_key.to_owned(),
        ));
    }
    for ch in text.chars() {
        let cp = u32::from(ch);
        let disallowed_control = (cp < 0x20 && ch != '\n' && ch != '\t')
            || cp == 0x7F
            || is_disallowed_format_or_ignorable(cp);
        if disallowed_control {
            return Err(PolicyError::ForbiddenExecutableExpression(
                setting_key.to_owned(),
            ));
        }
    }
    Ok(())
}

/// Single declared policy setting inside a [`PolicyRevision`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicySetting {
    /// Stable canonical setting key (unique within a revision).
    pub key: String,
    /// Typed setting value or secret reference.
    pub value: PolicyValue,
    /// Explicit device or user context bound to this setting.
    pub context: SettingContext,
    /// Target OS configuration mechanism.
    pub mechanism: ResourceMechanism,
    /// Declared merge operator (exactly one per setting).
    pub merge_operator: MergeOperator,
    /// Explicit setting owner / root identifier (used for ownership and `first-root-exclusive`).
    pub owner: String,
    /// Behavior when this setting is unassigned.
    pub unassign_behavior: UnassignBehavior,
    /// Pinned resource identifier declared in [`PolicyRevision::resource_pins`].
    pub resource_id: String,
    /// Optional canonical target-resource identity for cross-key atomic ownership and
    /// cross-channel (Windows GP vs Policy CSP) overlap detection.
    ///
    /// When `None`, the compiler treats [`PolicySetting::resource_id`] as the ownership target
    /// scope. When `Some(target)`, independent sub-targets (for example separate PAM stacks or
    /// DDM payloads under one schema) can be owned distinctly while colliding targets across
    /// distinct setting keys or across Windows GP and MDM/CSP channels fail closed.
    pub ownership_target: Option<String>,
    /// Optional compliance control mapping identifiers linked to this setting.
    ///
    /// Treated as a set: duplicate entries are rejected by [`PolicyRevision::validate`] and
    /// canonical serialization sorts entries lexicographically so order does not alter
    /// [`PolicyRevision::content_digest`].
    pub compliance_mappings: Vec<String>,
}

/// Immutable versioned policy revision (`munio.policy/0.1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyRevision {
    /// Contract version (must equal [`POLICY_CONTRACT_VERSION`]).
    pub contract_version: String,
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Authenticated author / authority principal.
    pub authority_principal: PrincipalId,
    /// Stable canonical policy identifier.
    pub policy_id: String,
    /// Monotonic revision number (`>= 1`).
    pub revision: u64,
    /// Application layer (`build-time` or `runtime`).
    pub layer: PolicyLayer,
    /// Lifecycle mode (`monitor-only`, `audit-stage`, or `auto-correct`).
    pub lifecycle_mode: PolicyLifecycleMode,
    /// Pinned resource schemas referenced by settings in this revision.
    pub resource_pins: BTreeMap<String, ResourceSchemaPin>,
    /// Settings keyed by canonical setting key.
    pub settings: BTreeMap<String, PolicySetting>,
    /// Critical extensions that must all be supported by the compiler.
    pub critical_extensions: BTreeSet<String>,
}

impl PolicyRevision {
    /// Validate all structural, schema-pin, operator-type, executable-expression, and critical
    /// extension invariants.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError`] if any invariant fails.
    pub fn validate(&self) -> Result<(), PolicyError> {
        if self.contract_version != POLICY_CONTRACT_VERSION {
            return Err(PolicyError::UnsupportedContractVersion {
                found: self.contract_version.clone(),
            });
        }
        if self.tenant_id.is_nil() {
            return Err(PolicyError::InvalidIdentifier {
                field: "tenant_id",
                value: self.tenant_id.as_str().to_owned(),
            });
        }
        if !is_canonical_identifier(&self.policy_id) {
            return Err(PolicyError::InvalidIdentifier {
                field: "policy_id",
                value: self.policy_id.clone(),
            });
        }
        if self.revision == 0 {
            return Err(PolicyError::InvalidDocument(
                "policy revision must be >= 1".to_owned(),
            ));
        }
        if self.critical_extensions.len() > MAX_CRITICAL_EXTENSIONS {
            return Err(PolicyError::BoundExceeded {
                collection: "critical_extensions",
                max: MAX_CRITICAL_EXTENSIONS,
                found: self.critical_extensions.len(),
            });
        }
        for ext in &self.critical_extensions {
            if !SUPPORTED_CRITICAL_EXTENSIONS.contains(&ext.as_str()) {
                return Err(PolicyError::UnsupportedCriticalExtension(ext.clone()));
            }
        }
        if self.resource_pins.len() > MAX_RESOURCE_PINS_PER_REVISION {
            return Err(PolicyError::BoundExceeded {
                collection: "resource_pins",
                max: MAX_RESOURCE_PINS_PER_REVISION,
                found: self.resource_pins.len(),
            });
        }
        for (pin_key, pin) in &self.resource_pins {
            if pin_key != &pin.resource_id || !is_canonical_identifier(&pin.resource_id) {
                return Err(PolicyError::InvalidIdentifier {
                    field: "resource_id",
                    value: pin.resource_id.clone(),
                });
            }
            if !is_valid_schema_version(&pin.schema_version) {
                return Err(PolicyError::InvalidDocument(format!(
                    "resource `{pin_key}` has invalid schema_version"
                )));
            }
            if pin.assertion_only && pin.supports_delete {
                return Err(PolicyError::InvalidDocument(format!(
                    "assertion-only resource `{pin_key}` cannot declare supports_delete"
                )));
            }
        }
        if self.settings.is_empty() {
            return Err(PolicyError::InvalidDocument(
                "policy revision must declare at least one setting".to_owned(),
            ));
        }
        if self.settings.len() > MAX_SETTINGS_PER_REVISION {
            return Err(PolicyError::BoundExceeded {
                collection: "settings",
                max: MAX_SETTINGS_PER_REVISION,
                found: self.settings.len(),
            });
        }

        for (map_key, setting) in &self.settings {
            if map_key != &setting.key || !is_canonical_identifier(&setting.key) {
                return Err(PolicyError::InvalidIdentifier {
                    field: "setting.key",
                    value: setting.key.clone(),
                });
            }
            if !is_canonical_identifier(&setting.owner) {
                return Err(PolicyError::InvalidIdentifier {
                    field: "setting.owner",
                    value: setting.owner.clone(),
                });
            }
            if let Some(ref target) = setting.ownership_target
                && !is_canonical_identifier(target)
            {
                return Err(PolicyError::InvalidIdentifier {
                    field: "setting.ownership_target",
                    value: target.clone(),
                });
            }
            let pin = self
                .resource_pins
                .get(&setting.resource_id)
                .ok_or_else(|| PolicyError::UnpinnedResourceSchema(setting.resource_id.clone()))?;
            if setting.mechanism != pin.mechanism {
                return Err(PolicyError::ResourceSchemaPinMismatch {
                    resource_id: setting.resource_id.clone(),
                    reason: format!(
                        "mechanism mismatch: pin declares `{}`, setting declares `{}`",
                        pin.mechanism.as_str(),
                        setting.mechanism.as_str()
                    ),
                });
            }
            if pin.assertion_only && self.lifecycle_mode == PolicyLifecycleMode::AutoCorrect {
                return Err(PolicyError::InvalidDocument(format!(
                    "assertion-only resource `{}` cannot be mutated in auto-correct mode",
                    setting.resource_id
                )));
            }
            // Assertion-only pins already forbid `supports_delete` above, so `!pin.supports_delete`
            // rejects both assertion-only and non-deletable resources.
            if setting.unassign_behavior == UnassignBehavior::RemoveOnUnassign
                && !pin.supports_delete
            {
                return Err(PolicyError::InvalidDocument(format!(
                    "setting `{}` requests remove-on-unassign on non-deletable resource `{}`",
                    setting.key, setting.resource_id
                )));
            }
            validate_setting_value_and_operator(setting)?;
            if setting.compliance_mappings.len() > MAX_COMPLIANCE_MAPPINGS_PER_SETTING {
                return Err(PolicyError::BoundExceeded {
                    collection: "compliance_mappings",
                    max: MAX_COMPLIANCE_MAPPINGS_PER_SETTING,
                    found: setting.compliance_mappings.len(),
                });
            }
            let mut seen_mappings: BTreeSet<&str> = BTreeSet::new();
            for mapping in &setting.compliance_mappings {
                if !is_canonical_identifier(mapping) {
                    return Err(PolicyError::InvalidIdentifier {
                        field: "compliance_mappings",
                        value: mapping.clone(),
                    });
                }
                if !seen_mappings.insert(mapping.as_str()) {
                    return Err(PolicyError::InvalidDocument(format!(
                        "setting `{}` contains duplicate compliance mapping `{mapping}`",
                        setting.key
                    )));
                }
            }
        }
        Ok(())
    }

    /// Serialize this revision into canonical MCJ-1 JSON bytes after validating all invariants.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError`] if validation or MCJ-1 serialization fails.
    pub fn to_canonical_json(&self) -> Result<String, PolicyError> {
        self.validate()?;
        let mut root = BTreeMap::new();
        root.insert(
            "contract_version".to_owned(),
            JsonValue::String(self.contract_version.clone()),
        );
        root.insert(
            "tenant_id".to_owned(),
            JsonValue::String(self.tenant_id.as_str().to_owned()),
        );
        root.insert(
            "authority_principal".to_owned(),
            JsonValue::String(self.authority_principal.as_str().to_owned()),
        );
        root.insert(
            "policy_id".to_owned(),
            JsonValue::String(self.policy_id.clone()),
        );
        root.insert(
            "revision".to_owned(),
            JsonValue::String(self.revision.to_string()),
        );
        root.insert(
            "layer".to_owned(),
            JsonValue::String(self.layer.as_str().to_owned()),
        );
        root.insert(
            "lifecycle_mode".to_owned(),
            JsonValue::String(self.lifecycle_mode.as_str().to_owned()),
        );

        let exts: Vec<JsonValue> = self
            .critical_extensions
            .iter()
            .cloned()
            .map(JsonValue::String)
            .collect();
        root.insert("critical_extensions".to_owned(), JsonValue::Array(exts));

        let mut pins_obj = BTreeMap::new();
        for (pin_key, pin) in &self.resource_pins {
            let mut p = BTreeMap::new();
            p.insert(
                "resource_id".to_owned(),
                JsonValue::String(pin.resource_id.clone()),
            );
            p.insert(
                "schema_version".to_owned(),
                JsonValue::String(pin.schema_version.clone()),
            );
            p.insert(
                "schema_digest".to_owned(),
                JsonValue::String(pin.schema_digest.to_hex()),
            );
            p.insert(
                "mechanism".to_owned(),
                JsonValue::String(pin.mechanism.as_str().to_owned()),
            );
            p.insert(
                "assertion_only".to_owned(),
                JsonValue::Bool(pin.assertion_only),
            );
            p.insert(
                "supports_delete".to_owned(),
                JsonValue::Bool(pin.supports_delete),
            );
            p.insert(
                "prediction_fidelity".to_owned(),
                JsonValue::String(pin.prediction_fidelity.as_str().to_owned()),
            );
            pins_obj.insert(pin_key.clone(), JsonValue::Object(p));
        }
        root.insert("resource_pins".to_owned(), JsonValue::Object(pins_obj));

        let mut settings_obj = BTreeMap::new();
        for (setting_key, s) in &self.settings {
            let mut so = BTreeMap::new();
            so.insert("key".to_owned(), JsonValue::String(s.key.clone()));
            so.insert("value".to_owned(), s.value.to_json_value());
            so.insert(
                "context".to_owned(),
                JsonValue::String(s.context.as_str().to_owned()),
            );
            so.insert(
                "mechanism".to_owned(),
                JsonValue::String(s.mechanism.as_str().to_owned()),
            );
            so.insert(
                "merge_operator".to_owned(),
                JsonValue::String(s.merge_operator.as_str().to_owned()),
            );
            so.insert("owner".to_owned(), JsonValue::String(s.owner.clone()));
            so.insert(
                "unassign_behavior".to_owned(),
                JsonValue::String(s.unassign_behavior.as_str().to_owned()),
            );
            so.insert(
                "resource_id".to_owned(),
                JsonValue::String(s.resource_id.clone()),
            );
            so.insert(
                "ownership_target".to_owned(),
                match &s.ownership_target {
                    Some(target) => JsonValue::String(target.clone()),
                    None => JsonValue::Null,
                },
            );
            let sorted_mappings: BTreeSet<&str> =
                s.compliance_mappings.iter().map(String::as_str).collect();
            let mappings: Vec<JsonValue> = sorted_mappings
                .into_iter()
                .map(|m| JsonValue::String(m.to_owned()))
                .collect();
            so.insert("compliance_mappings".to_owned(), JsonValue::Array(mappings));
            settings_obj.insert(setting_key.clone(), JsonValue::Object(so));
        }
        root.insert("settings".to_owned(), JsonValue::Object(settings_obj));

        JsonValue::Object(root)
            .to_canonical_string()
            .map_err(PolicyError::Mcj1)
    }

    /// Compute the domain-separated SHA-256 content digest of this revision's canonical MCJ-1
    /// encoding using [`DOMAIN_POLICY_REVISION_CONTENT_SHA256_TAG`].
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError`] if validation, canonicalization, or checked hashing fails.
    pub fn content_digest(&self) -> Result<Sha256Digest, PolicyError> {
        let canonical = self.to_canonical_json()?;
        try_sha256_domain(
            DOMAIN_POLICY_REVISION_CONTENT_SHA256_TAG,
            canonical.as_bytes(),
        )
        .map_err(PolicyError::Digest)
    }

    /// Parse and validate a [`PolicyRevision`] from strict JSON (rejecting duplicate keys and
    /// non-finite values via MCJ-1).
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError`] if parsing or validation fails.
    pub fn from_json(raw: &str) -> Result<Self, PolicyError> {
        let parsed = mcj1::parse(raw).map_err(PolicyError::Mcj1)?;
        let JsonValue::Object(map) = parsed else {
            return Err(PolicyError::InvalidDocument(
                "policy document root must be a JSON object".to_owned(),
            ));
        };
        reject_extra_keys(
            &map,
            &[
                "contract_version",
                "tenant_id",
                "authority_principal",
                "policy_id",
                "revision",
                "layer",
                "lifecycle_mode",
                "critical_extensions",
                "resource_pins",
                "settings",
            ],
            "root",
        )?;

        let contract_version = require_string(&map, "contract_version", "root")?.to_owned();
        if contract_version != POLICY_CONTRACT_VERSION {
            return Err(PolicyError::UnsupportedContractVersion {
                found: contract_version,
            });
        }

        let raw_tenant = require_string(&map, "tenant_id", "root")?;
        let tenant_id =
            TenantId::parse(raw_tenant).map_err(|_| PolicyError::InvalidIdentifier {
                field: "tenant_id",
                value: raw_tenant.to_owned(),
            })?;

        let raw_principal = require_string(&map, "authority_principal", "root")?;
        let authority_principal =
            PrincipalId::parse(raw_principal).map_err(|_| PolicyError::InvalidIdentifier {
                field: "authority_principal",
                value: raw_principal.to_owned(),
            })?;

        let policy_id = require_string(&map, "policy_id", "root")?.to_owned();
        let raw_rev = require_string(&map, "revision", "root")?;
        let revision = raw_rev.parse::<u64>().map_err(|_| {
            PolicyError::InvalidDocument("revision must be a canonical u64 string".to_owned())
        })?;
        if revision == 0 || revision.to_string() != raw_rev {
            return Err(PolicyError::InvalidDocument(
                "revision must be a canonical u64 string >= 1".to_owned(),
            ));
        }

        let raw_layer = require_string(&map, "layer", "root")?;
        let layer = PolicyLayer::parse(raw_layer)
            .ok_or_else(|| PolicyError::InvalidDocument(format!("invalid layer `{raw_layer}`")))?;

        let raw_mode = require_string(&map, "lifecycle_mode", "root")?;
        let lifecycle_mode = PolicyLifecycleMode::parse(raw_mode).ok_or_else(|| {
            PolicyError::InvalidDocument(format!("invalid lifecycle_mode `{raw_mode}`"))
        })?;

        let mut critical_extensions = BTreeSet::new();
        if let Some(ext_val) = map.get("critical_extensions") {
            let JsonValue::Array(items) = ext_val else {
                return Err(PolicyError::InvalidDocument(
                    "critical_extensions must be a string array".to_owned(),
                ));
            };
            if items.len() > MAX_CRITICAL_EXTENSIONS {
                return Err(PolicyError::BoundExceeded {
                    collection: "critical_extensions",
                    max: MAX_CRITICAL_EXTENSIONS,
                    found: items.len(),
                });
            }
            for item in items {
                let JsonValue::String(s) = item else {
                    return Err(PolicyError::InvalidDocument(
                        "critical_extensions elements must be strings".to_owned(),
                    ));
                };
                if !critical_extensions.insert(s.clone()) {
                    return Err(PolicyError::InvalidDocument(format!(
                        "duplicate critical extension `{s}`"
                    )));
                }
            }
        }

        let Some(JsonValue::Object(pins_map)) = map.get("resource_pins") else {
            return Err(PolicyError::InvalidDocument(
                "resource_pins must be a JSON object".to_owned(),
            ));
        };
        if pins_map.len() > MAX_RESOURCE_PINS_PER_REVISION {
            return Err(PolicyError::BoundExceeded {
                collection: "resource_pins",
                max: MAX_RESOURCE_PINS_PER_REVISION,
                found: pins_map.len(),
            });
        }
        let mut resource_pins = BTreeMap::new();
        for (pin_key, pin_val) in pins_map {
            let JsonValue::Object(pm) = pin_val else {
                return Err(PolicyError::InvalidDocument(format!(
                    "resource_pin `{pin_key}` must be a JSON object"
                )));
            };
            reject_extra_keys(
                pm,
                &[
                    "resource_id",
                    "schema_version",
                    "schema_digest",
                    "mechanism",
                    "assertion_only",
                    "supports_delete",
                    "prediction_fidelity",
                ],
                pin_key,
            )?;
            let resource_id = require_string(pm, "resource_id", pin_key)?.to_owned();
            let schema_version = require_string(pm, "schema_version", pin_key)?.to_owned();
            let raw_digest = require_string(pm, "schema_digest", pin_key)?;
            let schema_digest = Sha256Digest::from_hex(raw_digest).map_err(|_| {
                PolicyError::InvalidDocument(format!(
                    "resource_pin `{pin_key}` invalid schema_digest"
                ))
            })?;
            let raw_pin_mech = require_string(pm, "mechanism", pin_key)?;
            let pin_mechanism = ResourceMechanism::parse(raw_pin_mech).ok_or_else(|| {
                PolicyError::InvalidDocument(format!("resource_pin `{pin_key}` invalid mechanism"))
            })?;
            let assertion_only = require_bool(pm, "assertion_only", pin_key)?;
            let supports_delete = require_bool(pm, "supports_delete", pin_key)?;
            let raw_fidelity = require_string(pm, "prediction_fidelity", pin_key)?;
            let prediction_fidelity = PredictionFidelity::parse(raw_fidelity).ok_or_else(|| {
                PolicyError::InvalidDocument(format!(
                    "resource_pin `{pin_key}` invalid prediction_fidelity"
                ))
            })?;
            resource_pins.insert(
                pin_key.clone(),
                ResourceSchemaPin {
                    resource_id,
                    schema_version,
                    schema_digest,
                    mechanism: pin_mechanism,
                    assertion_only,
                    supports_delete,
                    prediction_fidelity,
                },
            );
        }

        let Some(JsonValue::Object(settings_map)) = map.get("settings") else {
            return Err(PolicyError::InvalidDocument(
                "settings must be a JSON object".to_owned(),
            ));
        };
        if settings_map.len() > MAX_SETTINGS_PER_REVISION {
            return Err(PolicyError::BoundExceeded {
                collection: "settings",
                max: MAX_SETTINGS_PER_REVISION,
                found: settings_map.len(),
            });
        }
        let mut settings = BTreeMap::new();
        for (setting_key, setting_val) in settings_map {
            let JsonValue::Object(sm) = setting_val else {
                return Err(PolicyError::InvalidDocument(format!(
                    "setting `{setting_key}` must be a JSON object"
                )));
            };
            reject_extra_keys(
                sm,
                &[
                    "key",
                    "value",
                    "context",
                    "mechanism",
                    "merge_operator",
                    "owner",
                    "unassign_behavior",
                    "resource_id",
                    "ownership_target",
                    "compliance_mappings",
                ],
                setting_key,
            )?;
            let key = require_string(sm, "key", setting_key)?.to_owned();
            let raw_val = sm.get("value").ok_or_else(|| {
                PolicyError::InvalidDocument(format!("setting `{setting_key}` missing value"))
            })?;
            let value = PolicyValue::from_json_value(setting_key, raw_val)?;
            let raw_ctx = require_string(sm, "context", setting_key)?;
            let context = SettingContext::parse(raw_ctx).ok_or_else(|| {
                PolicyError::InvalidDocument(format!("setting `{setting_key}` invalid context"))
            })?;
            let raw_mech = require_string(sm, "mechanism", setting_key)?;
            let mechanism = ResourceMechanism::parse(raw_mech).ok_or_else(|| {
                PolicyError::InvalidDocument(format!("setting `{setting_key}` invalid mechanism"))
            })?;
            let raw_op = require_string(sm, "merge_operator", setting_key)?;
            let merge_operator = MergeOperator::parse(raw_op).ok_or_else(|| {
                PolicyError::InvalidDocument(format!(
                    "setting `{setting_key}` invalid merge_operator"
                ))
            })?;
            let owner = require_string(sm, "owner", setting_key)?.to_owned();
            let raw_unassign = require_string(sm, "unassign_behavior", setting_key)?;
            let unassign_behavior = UnassignBehavior::parse(raw_unassign).ok_or_else(|| {
                PolicyError::InvalidDocument(format!(
                    "setting `{setting_key}` invalid unassign_behavior"
                ))
            })?;
            let resource_id = require_string(sm, "resource_id", setting_key)?.to_owned();
            let ownership_target = match sm.get("ownership_target") {
                None | Some(JsonValue::Null) => None,
                Some(JsonValue::String(target)) => Some(target.clone()),
                Some(_) => {
                    return Err(PolicyError::InvalidDocument(format!(
                        "setting `{setting_key}` ownership_target must be a string or null"
                    )));
                }
            };

            let mut compliance_mappings = Vec::new();
            if let Some(m_val) = sm.get("compliance_mappings") {
                let JsonValue::Array(items) = m_val else {
                    return Err(PolicyError::InvalidDocument(format!(
                        "setting `{setting_key}` compliance_mappings must be an array"
                    )));
                };
                if items.len() > MAX_COMPLIANCE_MAPPINGS_PER_SETTING {
                    return Err(PolicyError::BoundExceeded {
                        collection: "compliance_mappings",
                        max: MAX_COMPLIANCE_MAPPINGS_PER_SETTING,
                        found: items.len(),
                    });
                }
                for item in items {
                    let JsonValue::String(s) = item else {
                        return Err(PolicyError::InvalidDocument(format!(
                            "setting `{setting_key}` compliance_mappings elements must be strings"
                        )));
                    };
                    compliance_mappings.push(s.clone());
                }
            }

            settings.insert(
                setting_key.clone(),
                PolicySetting {
                    key,
                    value,
                    context,
                    mechanism,
                    merge_operator,
                    owner,
                    unassign_behavior,
                    resource_id,
                    ownership_target,
                    compliance_mappings,
                },
            );
        }

        let revision_doc = Self {
            contract_version,
            tenant_id,
            authority_principal,
            policy_id,
            revision,
            layer,
            lifecycle_mode,
            resource_pins,
            settings,
            critical_extensions,
        };
        revision_doc.validate()?;
        Ok(revision_doc)
    }
}

fn validate_setting_value_and_operator(setting: &PolicySetting) -> Result<(), PolicyError> {
    match &setting.value {
        PolicyValue::Int(n) => {
            if !(-MAX_MCJ1_SAFE_INT..=MAX_MCJ1_SAFE_INT).contains(n) {
                return Err(PolicyError::InvalidDocument(format!(
                    "setting `{}` int value `{n}` outside MCJ-1 safe range",
                    setting.key
                )));
            }
        }
        PolicyValue::Text(s) => reject_executable_expression(&setting.key, s)?,
        PolicyValue::StringSet(set) => {
            if set.len() > MAX_SET_ELEMENTS {
                return Err(PolicyError::BoundExceeded {
                    collection: "string_set",
                    max: MAX_SET_ELEMENTS,
                    found: set.len(),
                });
            }
            for item in set {
                reject_executable_expression(&setting.key, item)?;
            }
        }
        PolicyValue::SecretRef(sr) => {
            if !is_canonical_identifier(&sr.ref_id) {
                return Err(PolicyError::InvalidIdentifier {
                    field: "secret_ref.ref_id",
                    value: sr.ref_id.clone(),
                });
            }
            if sr.version == 0 {
                return Err(PolicyError::InvalidDocument(format!(
                    "setting `{}` secret_ref version must be >= 1",
                    setting.key
                )));
            }
            if !is_canonical_identifier(&sr.custody_domain) {
                return Err(PolicyError::InvalidIdentifier {
                    field: "secret_ref.custody_domain",
                    value: sr.custody_domain.clone(),
                });
            }
        }
        PolicyValue::OrderedRank {
            partial_order_id, ..
        } => {
            if !is_canonical_identifier(partial_order_id) {
                return Err(PolicyError::InvalidIdentifier {
                    field: "partial_order_id",
                    value: partial_order_id.clone(),
                });
            }
        }
        PolicyValue::Null | PolicyValue::Bool(_) | PolicyValue::Effect(_) => {}
    }

    // Verify merge_operator compatibility with the setting's value type.
    let compatible = match setting.merge_operator {
        MergeOperator::DenyOverrides => matches!(setting.value, PolicyValue::Effect(_)),
        MergeOperator::Intersection | MergeOperator::Union => {
            matches!(setting.value, PolicyValue::StringSet(_))
        }
        MergeOperator::MostRestrictive => matches!(setting.value, PolicyValue::OrderedRank { .. }),
        MergeOperator::OrderedLastWriter | MergeOperator::FirstRootExclusive => !matches!(
            setting.value,
            PolicyValue::Effect(_) | PolicyValue::OrderedRank { .. }
        ),
        _ => false,
    };
    if !compatible {
        return Err(PolicyError::InvalidDocument(format!(
            "setting `{}` value type is incompatible with merge operator `{}`",
            setting.key,
            setting.merge_operator.as_str()
        )));
    }
    Ok(())
}

fn reject_extra_keys(
    map: &BTreeMap<String, JsonValue>,
    allowed: &[&str],
    context: &str,
) -> Result<(), PolicyError> {
    for key in map.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(PolicyError::InvalidDocument(format!(
                "`{context}` contains unexpected field `{key}`"
            )));
        }
    }
    Ok(())
}

fn require_string<'a>(
    map: &'a BTreeMap<String, JsonValue>,
    field: &str,
    context: &str,
) -> Result<&'a str, PolicyError> {
    match map.get(field) {
        Some(JsonValue::String(s)) => Ok(s.as_str()),
        _ => Err(PolicyError::InvalidDocument(format!(
            "`{context}` missing string field `{field}`"
        ))),
    }
}

fn require_bool(
    map: &BTreeMap<String, JsonValue>,
    field: &str,
    context: &str,
) -> Result<bool, PolicyError> {
    match map.get(field) {
        Some(JsonValue::Bool(b)) => Ok(*b),
        _ => Err(PolicyError::InvalidDocument(format!(
            "`{context}` missing boolean field `{field}`"
        ))),
    }
}

/// Three-valued Kleene logic truth value for target predicate evaluation.
///
/// [`TriBool::Unknown`] propagates conservatively and NEVER authorizes targeting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TriBool {
    /// Predicate definitively holds.
    True,
    /// Predicate definitively does not hold.
    False,
    /// Required inventory fact is null, missing, or unknown; fails closed to non-matching.
    Unknown,
}

impl TriBool {
    /// Kleene strong negation.
    #[must_use]
    pub const fn not(self) -> Self {
        match self {
            Self::True => Self::False,
            Self::False => Self::True,
            Self::Unknown => Self::Unknown,
        }
    }

    /// Kleene strong conjunction (`False` dominates `Unknown`).
    #[must_use]
    pub const fn and(self, rhs: Self) -> Self {
        match (self, rhs) {
            (Self::False, _) | (_, Self::False) => Self::False,
            (Self::True, Self::True) => Self::True,
            _ => Self::Unknown,
        }
    }

    /// Kleene strong disjunction (`True` dominates `Unknown`).
    #[must_use]
    pub const fn or(self, rhs: Self) -> Self {
        match (self, rhs) {
            (Self::True, _) | (_, Self::True) => Self::True,
            (Self::False, Self::False) => Self::False,
            _ => Self::Unknown,
        }
    }

    /// Return `true` ONLY when the predicate evaluated definitively to [`TriBool::True`].
    #[must_use]
    pub const fn authorizes_targeting(self) -> bool {
        matches!(self, Self::True)
    }
}

/// Typed scalar inventory attribute admitted in [`TargetPredicate`] comparisons.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum AttributeValue {
    /// Explicit null / unknown inventory value.
    Null,
    /// Boolean inventory attribute.
    Bool(bool),
    /// Signed integer inventory attribute.
    Int(i64),
    /// Static text inventory attribute.
    Text(String),
}

impl AttributeValue {
    /// Serialize this typed attribute value into a canonical, type-tagged MCJ-1 [`JsonValue`] so
    /// distinct variants (for example `Int(1)` vs `Text("1")`) never collide.
    #[must_use]
    pub fn to_json_value(&self) -> JsonValue {
        let mut obj = BTreeMap::new();
        match self {
            Self::Null => {
                obj.insert("type".to_owned(), JsonValue::String("null".to_owned()));
                obj.insert("value".to_owned(), JsonValue::Null);
            }
            Self::Bool(v) => {
                obj.insert("type".to_owned(), JsonValue::String("bool".to_owned()));
                obj.insert("value".to_owned(), JsonValue::Bool(*v));
            }
            Self::Int(v) => {
                obj.insert("type".to_owned(), JsonValue::String("int".to_owned()));
                obj.insert("value".to_owned(), JsonValue::String(v.to_string()));
            }
            Self::Text(v) => {
                obj.insert("type".to_owned(), JsonValue::String("text".to_owned()));
                obj.insert("value".to_owned(), JsonValue::String(v.clone()));
            }
        }
        JsonValue::Object(obj)
    }
}

/// Bounded typed Boolean predicate over a pinned inventory schema.
///
/// Admits only equality, inequality, bounded membership, conjunction, disjunction, and negation.
/// Unbounded regex, loops, and executable builtins are unrepresentable by construction.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum TargetPredicate {
    /// Attribute equals literal (`Null` on either side yields [`TriBool::Unknown`]).
    Eq {
        /// Pinned inventory schema attribute name.
        attribute: String,
        /// Typed literal value.
        expected: AttributeValue,
    },
    /// Attribute does not equal literal (`Null` on either side yields [`TriBool::Unknown`]).
    Ne {
        /// Pinned inventory schema attribute name.
        attribute: String,
        /// Typed literal value.
        expected: AttributeValue,
    },
    /// Attribute is a member of a bounded set of candidate literals (null or mismatched-type
    /// candidates propagate [`TriBool::Unknown`]).
    In {
        /// Pinned inventory schema attribute name.
        attribute: String,
        /// Bounded candidate literal values.
        candidates: Vec<AttributeValue>,
    },
    /// Logical conjunction of child predicates.
    And(Vec<TargetPredicate>),
    /// Logical disjunction of child predicates.
    Or(Vec<TargetPredicate>),
    /// Logical negation of a child predicate.
    Not(Box<TargetPredicate>),
}

impl TargetPredicate {
    /// Validate predicate depth, total AST node count, non-empty combinators, membership bounds,
    /// and that every referenced attribute exists in `pinned_schema_attributes`.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::InvalidPredicate`] on any violation.
    pub fn validate(&self, pinned_schema_attributes: &BTreeSet<String>) -> Result<(), PolicyError> {
        let mut nodes = 0_usize;
        self.validate_inner(1, &mut nodes, pinned_schema_attributes)
    }

    /// Serialize this predicate AST into a canonical MCJ-1 [`JsonValue`], enforcing the same
    /// depth, AST node-count, and `In` membership bounds as [`Self::validate`].
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::InvalidPredicate`] if depth, total AST nodes, or `In` candidate
    /// count exceeds its compile-time bound.
    pub fn to_json_value(&self) -> Result<JsonValue, PolicyError> {
        let mut nodes = 0_usize;
        self.to_json_value_inner(1, &mut nodes)
    }

    fn to_json_value_inner(
        &self,
        depth: usize,
        nodes: &mut usize,
    ) -> Result<JsonValue, PolicyError> {
        if depth > MAX_PREDICATE_DEPTH {
            return Err(PolicyError::InvalidPredicate(format!(
                "predicate depth exceeds maximum {MAX_PREDICATE_DEPTH}"
            )));
        }
        *nodes = nodes.saturating_add(1);
        if *nodes > MAX_PREDICATE_NODES {
            return Err(PolicyError::InvalidPredicate(format!(
                "predicate node count exceeds maximum {MAX_PREDICATE_NODES}"
            )));
        }
        let mut obj = BTreeMap::new();
        match self {
            Self::Eq {
                attribute,
                expected,
            } => {
                obj.insert("op".to_owned(), JsonValue::String("eq".to_owned()));
                obj.insert("attribute".to_owned(), JsonValue::String(attribute.clone()));
                obj.insert("expected".to_owned(), expected.to_json_value());
            }
            Self::Ne {
                attribute,
                expected,
            } => {
                obj.insert("op".to_owned(), JsonValue::String("ne".to_owned()));
                obj.insert("attribute".to_owned(), JsonValue::String(attribute.clone()));
                obj.insert("expected".to_owned(), expected.to_json_value());
            }
            Self::In {
                attribute,
                candidates,
            } => {
                if candidates.len() > MAX_PREDICATE_IN_LIST {
                    return Err(PolicyError::InvalidPredicate(format!(
                        "predicate `in` candidate count exceeds maximum {MAX_PREDICATE_IN_LIST}"
                    )));
                }
                obj.insert("op".to_owned(), JsonValue::String("in".to_owned()));
                obj.insert("attribute".to_owned(), JsonValue::String(attribute.clone()));
                obj.insert(
                    "candidates".to_owned(),
                    JsonValue::Array(
                        candidates
                            .iter()
                            .map(AttributeValue::to_json_value)
                            .collect(),
                    ),
                );
            }
            Self::And(children) => {
                obj.insert("op".to_owned(), JsonValue::String("and".to_owned()));
                let mut encoded = Vec::with_capacity(children.len());
                for child in children {
                    encoded.push(child.to_json_value_inner(depth + 1, nodes)?);
                }
                obj.insert("children".to_owned(), JsonValue::Array(encoded));
            }
            Self::Or(children) => {
                obj.insert("op".to_owned(), JsonValue::String("or".to_owned()));
                let mut encoded = Vec::with_capacity(children.len());
                for child in children {
                    encoded.push(child.to_json_value_inner(depth + 1, nodes)?);
                }
                obj.insert("children".to_owned(), JsonValue::Array(encoded));
            }
            Self::Not(child) => {
                obj.insert("op".to_owned(), JsonValue::String("not".to_owned()));
                obj.insert(
                    "child".to_owned(),
                    child.to_json_value_inner(depth + 1, nodes)?,
                );
            }
        }
        Ok(JsonValue::Object(obj))
    }

    fn validate_inner(
        &self,
        depth: usize,
        nodes: &mut usize,
        pinned_schema_attributes: &BTreeSet<String>,
    ) -> Result<(), PolicyError> {
        if depth > MAX_PREDICATE_DEPTH {
            return Err(PolicyError::InvalidPredicate(format!(
                "predicate depth exceeds maximum {MAX_PREDICATE_DEPTH}"
            )));
        }
        *nodes = nodes.saturating_add(1);
        if *nodes > MAX_PREDICATE_NODES {
            return Err(PolicyError::InvalidPredicate(format!(
                "predicate node count exceeds maximum {MAX_PREDICATE_NODES}"
            )));
        }

        match self {
            Self::Eq {
                attribute,
                expected,
            }
            | Self::Ne {
                attribute,
                expected,
            } => {
                validate_pinned_attribute(attribute, pinned_schema_attributes)?;
                validate_predicate_attribute_value(attribute, expected)?;
            }
            Self::In {
                attribute,
                candidates,
            } => {
                validate_pinned_attribute(attribute, pinned_schema_attributes)?;
                if candidates.is_empty() || candidates.len() > MAX_PREDICATE_IN_LIST {
                    return Err(PolicyError::InvalidPredicate(format!(
                        "`in` list size {} outside 1..={MAX_PREDICATE_IN_LIST}",
                        candidates.len()
                    )));
                }
                for candidate in candidates {
                    validate_predicate_attribute_value(attribute, candidate)?;
                }
            }
            Self::And(children) | Self::Or(children) => {
                if children.is_empty() {
                    return Err(PolicyError::InvalidPredicate(
                        "boolean combinator must have at least one child".to_owned(),
                    ));
                }
                for child in children {
                    child.validate_inner(depth + 1, nodes, pinned_schema_attributes)?;
                }
            }
            Self::Not(child) => {
                child.validate_inner(depth + 1, nodes, pinned_schema_attributes)?;
            }
        }
        Ok(())
    }

    /// Evaluate this predicate against an inventory snapshot under three-valued Kleene logic.
    ///
    /// Validates the predicate against `pinned_schema_attributes` before evaluation. Any missing
    /// or `Null` attribute propagates as [`TriBool::Unknown`] and cannot authorize targeting.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::InvalidPredicate`] if predicate validation fails.
    pub fn evaluate(
        &self,
        pinned_schema_attributes: &BTreeSet<String>,
        facts: &BTreeMap<String, AttributeValue>,
    ) -> Result<TriBool, PolicyError> {
        self.validate(pinned_schema_attributes)?;
        Ok(self.eval_validated(facts))
    }

    fn eval_validated(&self, facts: &BTreeMap<String, AttributeValue>) -> TriBool {
        match self {
            Self::Eq {
                attribute,
                expected,
            } => eval_eq(facts.get(attribute), expected),
            Self::Ne {
                attribute,
                expected,
            } => eval_eq(facts.get(attribute), expected).not(),
            Self::In {
                attribute,
                candidates,
            } => {
                let Some(observed) = facts.get(attribute) else {
                    return TriBool::Unknown;
                };
                if matches!(observed, AttributeValue::Null) {
                    return TriBool::Unknown;
                }
                let mut saw_unknown = false;
                for cand in candidates {
                    match eval_eq(Some(observed), cand) {
                        TriBool::True => return TriBool::True,
                        TriBool::Unknown => saw_unknown = true,
                        TriBool::False => {}
                    }
                }
                if saw_unknown {
                    TriBool::Unknown
                } else {
                    TriBool::False
                }
            }
            Self::And(children) => {
                let mut acc = TriBool::True;
                for child in children {
                    acc = acc.and(child.eval_validated(facts));
                }
                acc
            }
            Self::Or(children) => {
                let mut acc = TriBool::False;
                for child in children {
                    acc = acc.or(child.eval_validated(facts));
                }
                acc
            }
            Self::Not(child) => child.eval_validated(facts).not(),
        }
    }
}

fn validate_pinned_attribute(
    attribute: &str,
    pinned_schema_attributes: &BTreeSet<String>,
) -> Result<(), PolicyError> {
    if !is_canonical_identifier(attribute) || !pinned_schema_attributes.contains(attribute) {
        return Err(PolicyError::InvalidPredicate(format!(
            "attribute `{attribute}` is not in the pinned inventory schema"
        )));
    }
    Ok(())
}

/// Sorted, non-overlapping conservative Unicode 17.0.0 exclusion table covering every non-ASCII
/// scalar with `Canonical_Combining_Class != 0`, every Mark general category (`Mn`, `Mc`, `Me`,
/// including combining marks that carry `Other_Alphabetic` such as `U+0345`, `U+09BE`, `U+0B3E`,
/// and `U+0DCF`), every Hangul Jamo decomposition block (`U+1100..=U+11FF`, `U+A960..=U+A97F`,
/// `U+D7B0..=U+D7FF`), every scalar whose Unicode NFC form differs from itself (canonical
/// singletons and decomposing code points), and every non-mark letter participating in a
/// multi-scalar canonical decomposition/composition (Kirat Rai vowel signs `U+16D63` and
/// `U+16D67..=U+16D6A`, where `U+16D68`/`U+16D69`/`U+16D6A` canonically decompose to sequences
/// of `U+16D63`/`U+16D67`).
const NON_CANONICAL_TEXT_RANGES: &[(u32, u32)] = &[
    (0x0300, 0x036F),
    (0x0374, 0x0374),
    (0x037E, 0x037E),
    (0x0387, 0x0387),
    (0x0483, 0x0489),
    (0x0591, 0x05BD),
    (0x05BF, 0x05BF),
    (0x05C1, 0x05C2),
    (0x05C4, 0x05C5),
    (0x05C7, 0x05C7),
    (0x0610, 0x061A),
    (0x064B, 0x065F),
    (0x0670, 0x0670),
    (0x06D6, 0x06DC),
    (0x06DF, 0x06E4),
    (0x06E7, 0x06E8),
    (0x06EA, 0x06ED),
    (0x0711, 0x0711),
    (0x0730, 0x074A),
    (0x07A6, 0x07B0),
    (0x07EB, 0x07F3),
    (0x07FD, 0x07FD),
    (0x0816, 0x0819),
    (0x081B, 0x0823),
    (0x0825, 0x0827),
    (0x0829, 0x082D),
    (0x0859, 0x085B),
    (0x0897, 0x089F),
    (0x08CA, 0x08E1),
    (0x08E3, 0x0903),
    (0x093A, 0x093C),
    (0x093E, 0x094F),
    (0x0951, 0x095F),
    (0x0962, 0x0963),
    (0x0981, 0x0983),
    (0x09BC, 0x09BC),
    (0x09BE, 0x09C4),
    (0x09C7, 0x09C8),
    (0x09CB, 0x09CD),
    (0x09D7, 0x09D7),
    (0x09DC, 0x09DD),
    (0x09DF, 0x09DF),
    (0x09E2, 0x09E3),
    (0x09FE, 0x09FE),
    (0x0A01, 0x0A03),
    (0x0A33, 0x0A33),
    (0x0A36, 0x0A36),
    (0x0A3C, 0x0A3C),
    (0x0A3E, 0x0A42),
    (0x0A47, 0x0A48),
    (0x0A4B, 0x0A4D),
    (0x0A51, 0x0A51),
    (0x0A59, 0x0A5B),
    (0x0A5E, 0x0A5E),
    (0x0A70, 0x0A71),
    (0x0A75, 0x0A75),
    (0x0A81, 0x0A83),
    (0x0ABC, 0x0ABC),
    (0x0ABE, 0x0AC5),
    (0x0AC7, 0x0AC9),
    (0x0ACB, 0x0ACD),
    (0x0AE2, 0x0AE3),
    (0x0AFA, 0x0AFF),
    (0x0B01, 0x0B03),
    (0x0B3C, 0x0B3C),
    (0x0B3E, 0x0B44),
    (0x0B47, 0x0B48),
    (0x0B4B, 0x0B4D),
    (0x0B55, 0x0B57),
    (0x0B5C, 0x0B5D),
    (0x0B62, 0x0B63),
    (0x0B82, 0x0B82),
    (0x0BBE, 0x0BC2),
    (0x0BC6, 0x0BC8),
    (0x0BCA, 0x0BCD),
    (0x0BD7, 0x0BD7),
    (0x0C00, 0x0C04),
    (0x0C3C, 0x0C3C),
    (0x0C3E, 0x0C44),
    (0x0C46, 0x0C48),
    (0x0C4A, 0x0C4D),
    (0x0C55, 0x0C56),
    (0x0C62, 0x0C63),
    (0x0C81, 0x0C83),
    (0x0CBC, 0x0CBC),
    (0x0CBE, 0x0CC4),
    (0x0CC6, 0x0CC8),
    (0x0CCA, 0x0CCD),
    (0x0CD5, 0x0CD6),
    (0x0CE2, 0x0CE3),
    (0x0CF3, 0x0CF3),
    (0x0D00, 0x0D03),
    (0x0D3B, 0x0D3C),
    (0x0D3E, 0x0D44),
    (0x0D46, 0x0D48),
    (0x0D4A, 0x0D4D),
    (0x0D57, 0x0D57),
    (0x0D62, 0x0D63),
    (0x0D81, 0x0D83),
    (0x0DCA, 0x0DCA),
    (0x0DCF, 0x0DD4),
    (0x0DD6, 0x0DD6),
    (0x0DD8, 0x0DDF),
    (0x0DF2, 0x0DF3),
    (0x0E31, 0x0E31),
    (0x0E34, 0x0E3A),
    (0x0E47, 0x0E4E),
    (0x0EB1, 0x0EB1),
    (0x0EB4, 0x0EBC),
    (0x0EC8, 0x0ECE),
    (0x0F18, 0x0F19),
    (0x0F35, 0x0F35),
    (0x0F37, 0x0F37),
    (0x0F39, 0x0F39),
    (0x0F3E, 0x0F3F),
    (0x0F43, 0x0F43),
    (0x0F4D, 0x0F4D),
    (0x0F52, 0x0F52),
    (0x0F57, 0x0F57),
    (0x0F5C, 0x0F5C),
    (0x0F69, 0x0F69),
    (0x0F71, 0x0F84),
    (0x0F86, 0x0F87),
    (0x0F8D, 0x0F97),
    (0x0F99, 0x0FBC),
    (0x0FC6, 0x0FC6),
    (0x102B, 0x103E),
    (0x1056, 0x1059),
    (0x105E, 0x1060),
    (0x1062, 0x1064),
    (0x1067, 0x106D),
    (0x1071, 0x1074),
    (0x1082, 0x108D),
    (0x108F, 0x108F),
    (0x109A, 0x109D),
    (0x1100, 0x11FF),
    (0x135D, 0x135F),
    (0x1712, 0x1715),
    (0x1732, 0x1734),
    (0x1752, 0x1753),
    (0x1772, 0x1773),
    (0x17B4, 0x17D3),
    (0x17DD, 0x17DD),
    (0x180B, 0x180D),
    (0x180F, 0x180F),
    (0x1885, 0x1886),
    (0x18A9, 0x18A9),
    (0x1920, 0x192B),
    (0x1930, 0x193B),
    (0x1A17, 0x1A1B),
    (0x1A55, 0x1A5E),
    (0x1A60, 0x1A7C),
    (0x1A7F, 0x1A7F),
    (0x1AB0, 0x1ADD),
    (0x1AE0, 0x1AEB),
    (0x1B00, 0x1B04),
    (0x1B34, 0x1B44),
    (0x1B6B, 0x1B73),
    (0x1B80, 0x1B82),
    (0x1BA1, 0x1BAD),
    (0x1BE6, 0x1BF3),
    (0x1C24, 0x1C37),
    (0x1CD0, 0x1CD2),
    (0x1CD4, 0x1CE8),
    (0x1CED, 0x1CED),
    (0x1CF4, 0x1CF4),
    (0x1CF7, 0x1CF9),
    (0x1DC0, 0x1DFF),
    (0x1F71, 0x1F71),
    (0x1F73, 0x1F73),
    (0x1F75, 0x1F75),
    (0x1F77, 0x1F77),
    (0x1F79, 0x1F79),
    (0x1F7B, 0x1F7B),
    (0x1F7D, 0x1F7D),
    (0x1FBB, 0x1FBB),
    (0x1FBE, 0x1FBE),
    (0x1FC9, 0x1FC9),
    (0x1FCB, 0x1FCB),
    (0x1FD3, 0x1FD3),
    (0x1FDB, 0x1FDB),
    (0x1FE3, 0x1FE3),
    (0x1FEB, 0x1FEB),
    (0x1FEE, 0x1FEF),
    (0x1FF9, 0x1FF9),
    (0x1FFB, 0x1FFB),
    (0x1FFD, 0x1FFD),
    (0x2000, 0x2001),
    (0x20D0, 0x20F0),
    (0x2126, 0x2126),
    (0x212A, 0x212B),
    (0x2329, 0x232A),
    (0x2ADC, 0x2ADC),
    (0x2CEF, 0x2CF1),
    (0x2D7F, 0x2D7F),
    (0x2DE0, 0x2DFF),
    (0x302A, 0x302F),
    (0x3099, 0x309A),
    (0xA66F, 0xA672),
    (0xA674, 0xA67D),
    (0xA69E, 0xA69F),
    (0xA6F0, 0xA6F1),
    (0xA802, 0xA802),
    (0xA806, 0xA806),
    (0xA80B, 0xA80B),
    (0xA823, 0xA827),
    (0xA82C, 0xA82C),
    (0xA880, 0xA881),
    (0xA8B4, 0xA8C5),
    (0xA8E0, 0xA8F1),
    (0xA8FF, 0xA8FF),
    (0xA926, 0xA92D),
    (0xA947, 0xA953),
    (0xA960, 0xA983),
    (0xA9B3, 0xA9C0),
    (0xA9E5, 0xA9E5),
    (0xAA29, 0xAA36),
    (0xAA43, 0xAA43),
    (0xAA4C, 0xAA4D),
    (0xAA7B, 0xAA7D),
    (0xAAB0, 0xAAB0),
    (0xAAB2, 0xAAB4),
    (0xAAB7, 0xAAB8),
    (0xAABE, 0xAABF),
    (0xAAC1, 0xAAC1),
    (0xAAEB, 0xAAEF),
    (0xAAF5, 0xAAF6),
    (0xABE3, 0xABEA),
    (0xABEC, 0xABED),
    (0xD7B0, 0xD7FF),
    (0xF900, 0xFA0D),
    (0xFA10, 0xFA10),
    (0xFA12, 0xFA12),
    (0xFA15, 0xFA1E),
    (0xFA20, 0xFA20),
    (0xFA22, 0xFA22),
    (0xFA25, 0xFA26),
    (0xFA2A, 0xFA6D),
    (0xFA70, 0xFAD9),
    (0xFB1D, 0xFB1F),
    (0xFB2A, 0xFB36),
    (0xFB38, 0xFB3C),
    (0xFB3E, 0xFB3E),
    (0xFB40, 0xFB41),
    (0xFB43, 0xFB44),
    (0xFB46, 0xFB4E),
    (0xFE00, 0xFE0F),
    (0xFE20, 0xFE2F),
    (0x101FD, 0x101FD),
    (0x102E0, 0x102E0),
    (0x10376, 0x1037A),
    (0x10A01, 0x10A03),
    (0x10A05, 0x10A06),
    (0x10A0C, 0x10A0F),
    (0x10A38, 0x10A3A),
    (0x10A3F, 0x10A3F),
    (0x10AE5, 0x10AE6),
    (0x10D24, 0x10D27),
    (0x10D69, 0x10D6D),
    (0x10EAB, 0x10EAC),
    (0x10EFA, 0x10EFF),
    (0x10F46, 0x10F50),
    (0x10F82, 0x10F85),
    (0x11000, 0x11002),
    (0x11038, 0x11046),
    (0x11070, 0x11070),
    (0x11073, 0x11074),
    (0x1107F, 0x11082),
    (0x110B0, 0x110BA),
    (0x110C2, 0x110C2),
    (0x11100, 0x11102),
    (0x11127, 0x11134),
    (0x11145, 0x11146),
    (0x11173, 0x11173),
    (0x11180, 0x11182),
    (0x111B3, 0x111C0),
    (0x111C9, 0x111CC),
    (0x111CE, 0x111CF),
    (0x1122C, 0x11237),
    (0x1123E, 0x1123E),
    (0x11241, 0x11241),
    (0x112DF, 0x112EA),
    (0x11300, 0x11303),
    (0x1133B, 0x1133C),
    (0x1133E, 0x11344),
    (0x11347, 0x11348),
    (0x1134B, 0x1134D),
    (0x11357, 0x11357),
    (0x11362, 0x11363),
    (0x11366, 0x1136C),
    (0x11370, 0x11374),
    (0x113B8, 0x113C0),
    (0x113C2, 0x113C2),
    (0x113C5, 0x113C5),
    (0x113C7, 0x113CA),
    (0x113CC, 0x113D0),
    (0x113D2, 0x113D2),
    (0x113E1, 0x113E2),
    (0x11435, 0x11446),
    (0x1145E, 0x1145E),
    (0x114B0, 0x114C3),
    (0x115AF, 0x115B5),
    (0x115B8, 0x115C0),
    (0x115DC, 0x115DD),
    (0x11630, 0x11640),
    (0x116AB, 0x116B7),
    (0x1171D, 0x1172B),
    (0x1182C, 0x1183A),
    (0x11930, 0x11935),
    (0x11937, 0x11938),
    (0x1193B, 0x1193E),
    (0x11940, 0x11940),
    (0x11942, 0x11943),
    (0x119D1, 0x119D7),
    (0x119DA, 0x119E0),
    (0x119E4, 0x119E4),
    (0x11A01, 0x11A0A),
    (0x11A33, 0x11A39),
    (0x11A3B, 0x11A3E),
    (0x11A47, 0x11A47),
    (0x11A51, 0x11A5B),
    (0x11A8A, 0x11A99),
    (0x11B60, 0x11B67),
    (0x11C2F, 0x11C36),
    (0x11C38, 0x11C3F),
    (0x11C92, 0x11CA7),
    (0x11CA9, 0x11CB6),
    (0x11D31, 0x11D36),
    (0x11D3A, 0x11D3A),
    (0x11D3C, 0x11D3D),
    (0x11D3F, 0x11D45),
    (0x11D47, 0x11D47),
    (0x11D8A, 0x11D8E),
    (0x11D90, 0x11D91),
    (0x11D93, 0x11D97),
    (0x11EF3, 0x11EF6),
    (0x11F00, 0x11F01),
    (0x11F03, 0x11F03),
    (0x11F34, 0x11F3A),
    (0x11F3E, 0x11F42),
    (0x11F5A, 0x11F5A),
    (0x13440, 0x13440),
    (0x13447, 0x13455),
    (0x1611E, 0x1612F),
    (0x16AF0, 0x16AF4),
    (0x16B30, 0x16B36),
    (0x16D63, 0x16D63),
    (0x16D67, 0x16D6A),
    (0x16F4F, 0x16F4F),
    (0x16F51, 0x16F87),
    (0x16F8F, 0x16F92),
    (0x16FE4, 0x16FE4),
    (0x16FF0, 0x16FF1),
    (0x1BC9D, 0x1BC9E),
    (0x1CF00, 0x1CF2D),
    (0x1CF30, 0x1CF46),
    (0x1D15E, 0x1D169),
    (0x1D16D, 0x1D172),
    (0x1D17B, 0x1D182),
    (0x1D185, 0x1D18B),
    (0x1D1AA, 0x1D1AD),
    (0x1D1BB, 0x1D1C0),
    (0x1D242, 0x1D244),
    (0x1DA00, 0x1DA36),
    (0x1DA3B, 0x1DA6C),
    (0x1DA75, 0x1DA75),
    (0x1DA84, 0x1DA84),
    (0x1DA9B, 0x1DA9F),
    (0x1DAA1, 0x1DAAF),
    (0x1E000, 0x1E006),
    (0x1E008, 0x1E018),
    (0x1E01B, 0x1E021),
    (0x1E023, 0x1E024),
    (0x1E026, 0x1E02A),
    (0x1E08F, 0x1E08F),
    (0x1E130, 0x1E136),
    (0x1E2AE, 0x1E2AE),
    (0x1E2EC, 0x1E2EF),
    (0x1E4EC, 0x1E4EF),
    (0x1E5EE, 0x1E5EF),
    (0x1E6E3, 0x1E6E3),
    (0x1E6E6, 0x1E6E6),
    (0x1E6EE, 0x1E6EF),
    (0x1E6F5, 0x1E6F5),
    (0x1E8D0, 0x1E8D6),
    (0x1E944, 0x1E94A),
    (0x2F800, 0x2FA1D),
    (0xE0100, 0xE01EF),
];

fn is_non_canonical_unicode_scalar(ch: char) -> bool {
    let cp = u32::from(ch);
    NON_CANONICAL_TEXT_RANGES
        .binary_search_by(|&(lo, hi)| {
            if cp < lo {
                std::cmp::Ordering::Greater
            } else if cp > hi {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Equal
            }
        })
        .is_ok()
}

/// Return `true` iff `raw` satisfies Munio's strict canonical target-text contract.
///
/// Target predicates compare text attributes by exact UTF-8 scalar equality without performing
/// implicit Unicode normalization at evaluation time. To prevent composed vs. decomposed text
/// (such as `"é"` vs. `"e"` + `U+0301`) or Unicode canonical singletons (such as `U+212B` vs.
/// `U+00C5`) from silently disagreeing under `Eq`, `Ne`, or `In` predicates:
/// - Printable ASCII (`0x20..=0x7E`) is always canonical.
/// - Non-ASCII code points must be precomposed alphanumeric scalars (`char::is_alphanumeric`),
///   excluding control/default-ignorable/format scalars, all combining marks, Hangul Jamo
///   decomposition sequences, and NFC canonical singleton exclusions.
///
/// Predicate literals failing this contract are rejected by [`TargetPredicate::validate`], and
/// observed inventory text facts failing this contract evaluate to [`TriBool::Unknown`] so
/// negative exclusions (`Ne`) never silently authorize targeting on non-canonical text.
#[must_use]
pub fn is_canonical_target_text(raw: &str) -> bool {
    raw.chars().all(|ch| {
        if ch.is_ascii() {
            matches!(ch, ' '..='~')
        } else {
            !ch.is_control()
                && !is_disallowed_format_or_ignorable(ch as u32)
                && ch.is_alphanumeric()
                && !is_non_canonical_unicode_scalar(ch)
        }
    })
}

fn validate_predicate_attribute_value(
    attribute: &str,
    value: &AttributeValue,
) -> Result<(), PolicyError> {
    if let AttributeValue::Text(text) = value
        && !is_canonical_target_text(text)
    {
        return Err(PolicyError::InvalidPredicate(format!(
            "attribute `{attribute}` predicate text literal violates canonical NFC-safe text contract"
        )));
    }
    Ok(())
}

fn eval_eq(observed: Option<&AttributeValue>, expected: &AttributeValue) -> TriBool {
    let Some(obs) = observed else {
        return TriBool::Unknown;
    };
    // Any `AttributeValue::Null` operand, mismatched scalar kind, or non-canonical Unicode text
    // evaluates to `TriBool::Unknown` so `Ne` exclusions never silently authorize targeting.
    match (obs, expected) {
        (AttributeValue::Bool(a), AttributeValue::Bool(b)) => {
            if a == b {
                TriBool::True
            } else {
                TriBool::False
            }
        }
        (AttributeValue::Int(a), AttributeValue::Int(b)) => {
            if a == b {
                TriBool::True
            } else {
                TriBool::False
            }
        }
        (AttributeValue::Text(a), AttributeValue::Text(b)) => {
            if !is_canonical_target_text(a) || !is_canonical_target_text(b) {
                return TriBool::Unknown;
            }
            if a == b {
                TriBool::True
            } else {
                TriBool::False
            }
        }
        _ => TriBool::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use munio_crypto::digest::{DigestError, try_sha256};

    fn sample_revision() -> Result<PolicyRevision, Box<dyn std::error::Error>> {
        let tenant_id = TenantId::parse("11111111-1111-4111-8111-111111111111")?;
        let authority_principal = PrincipalId::parse("policy-admin@hospital.example")?;
        let mut pins = BTreeMap::new();
        pins.insert(
            "munio.res.linux.sysctl".to_owned(),
            ResourceSchemaPin {
                resource_id: "munio.res.linux.sysctl".to_owned(),
                schema_version: "1.0.0".to_owned(),
                schema_digest: try_sha256(b"sysctl-schema-v1")?,
                mechanism: ResourceMechanism::LinuxDropIn,
                assertion_only: false,
                supports_delete: true,
                prediction_fidelity: PredictionFidelity::Native,
            },
        );
        let mut settings = BTreeMap::new();
        settings.insert(
            "kernel.kptr_restrict".to_owned(),
            PolicySetting {
                key: "kernel.kptr_restrict".to_owned(),
                value: PolicyValue::Int(2),
                context: SettingContext::Device,
                mechanism: ResourceMechanism::LinuxDropIn,
                merge_operator: MergeOperator::OrderedLastWriter,
                owner: "org-sec-baseline".to_owned(),
                unassign_behavior: UnassignBehavior::RemoveOnUnassign,
                resource_id: "munio.res.linux.sysctl".to_owned(),
                ownership_target: None,
                compliance_mappings: vec!["anssi-bp028.r12".to_owned()],
            },
        );
        Ok(PolicyRevision {
            contract_version: POLICY_CONTRACT_VERSION.to_owned(),
            tenant_id,
            authority_principal,
            policy_id: "linux-hardening".to_owned(),
            revision: 1,
            layer: PolicyLayer::Runtime,
            lifecycle_mode: PolicyLifecycleMode::AuditStage,
            resource_pins: pins,
            settings,
            critical_extensions: BTreeSet::new(),
        })
    }

    #[test]
    fn enum_wire_roundtrips_and_rejections() {
        for (v, s) in [
            (PolicyLayer::BuildTime, "build-time"),
            (PolicyLayer::Runtime, "runtime"),
        ] {
            assert_eq!(v.as_str(), s);
            assert_eq!(PolicyLayer::parse(s), Some(v));
        }
        assert_eq!(PolicyLayer::parse("other"), None);

        for (v, s) in [
            (PolicyLifecycleMode::MonitorOnly, "monitor-only"),
            (PolicyLifecycleMode::AuditStage, "audit-stage"),
            (PolicyLifecycleMode::AutoCorrect, "auto-correct"),
        ] {
            assert_eq!(v.as_str(), s);
            assert_eq!(PolicyLifecycleMode::parse(s), Some(v));
        }
        assert_eq!(PolicyLifecycleMode::parse("enforce"), None);

        for (v, s) in [
            (UnassignBehavior::RemoveOnUnassign, "remove-on-unassign"),
            (UnassignBehavior::Persist, "persist"),
        ] {
            assert_eq!(v.as_str(), s);
            assert_eq!(UnassignBehavior::parse(s), Some(v));
        }
        assert_eq!(UnassignBehavior::parse("wipe"), None);

        for (v, s) in [
            (
                ResourceMechanism::WindowsRegistryAdmx,
                "windows-registry-admx",
            ),
            (
                ResourceMechanism::WindowsSecurityPolicy,
                "windows-security-policy",
            ),
            (ResourceMechanism::WindowsPolicyCsp, "windows-policy-csp"),
            (ResourceMechanism::WindowsDirectApi, "windows-direct-api"),
            (ResourceMechanism::LinuxDropIn, "linux-drop-in"),
            (ResourceMechanism::LinuxPamStack, "linux-pam-stack"),
            (
                ResourceMechanism::LinuxFirewallAtomic,
                "linux-firewall-atomic",
            ),
            (ResourceMechanism::MacOsProfileDdm, "macos-profile-ddm"),
            (
                ResourceMechanism::ImageRuntimeOverlay,
                "image-runtime-overlay",
            ),
        ] {
            assert_eq!(v.as_str(), s);
            assert_eq!(ResourceMechanism::parse(s), Some(v));
        }
        assert_eq!(ResourceMechanism::parse("shell"), None);

        for (v, s) in [
            (PredictionFidelity::Native, "native"),
            (
                PredictionFidelity::SynthesizedFromTest,
                "synthesized-from-test",
            ),
            (PredictionFidelity::None, "none"),
        ] {
            assert_eq!(v.as_str(), s);
            assert_eq!(PredictionFidelity::parse(s), Some(v));
        }
        assert_eq!(PredictionFidelity::parse("guess"), None);
    }

    #[test]
    fn policy_revision_canonical_json_roundtrip_and_digest_determinism()
    -> Result<(), Box<dyn std::error::Error>> {
        let rev = sample_revision()?;
        let json = rev.to_canonical_json()?;
        let parsed = PolicyRevision::from_json(&json);
        assert_eq!(parsed, Ok(rev.clone()));
        let expected_domain =
            try_sha256_domain(DOMAIN_POLICY_REVISION_CONTENT_SHA256_TAG, json.as_bytes())?;
        assert_eq!(rev.content_digest(), Ok(expected_domain));
        assert_ne!(rev.content_digest()?, try_sha256(json.as_bytes())?);

        // Duplicate keys rejected by strict MCJ-1 parser.
        let dup_json =
            "{\"contract_version\":\"munio.policy/0.1\",\"contract_version\":\"munio.policy/0.1\"}";
        assert!(matches!(
            PolicyRevision::from_json(dup_json),
            Err(PolicyError::Mcj1(_))
        ));
        Ok(())
    }

    #[test]
    fn policy_revision_rejects_unknown_critical_extension_unpinned_resource_and_interpolation()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut bad_ext = sample_revision()?;
        bad_ext
            .critical_extensions
            .insert("munio.policy.ext/future-unknown@9".to_owned());
        assert!(matches!(
            bad_ext.validate(),
            Err(PolicyError::UnsupportedCriticalExtension(_))
        ));

        let mut bad_res = sample_revision()?;
        bad_res.resource_pins.clear();
        assert!(matches!(
            bad_res.validate(),
            Err(PolicyError::UnpinnedResourceSchema(_))
        ));

        let mut bad_expr = sample_revision()?;
        if let Some(s) = bad_expr.settings.get_mut("kernel.kptr_restrict") {
            s.value = PolicyValue::Text("$(whoami)".to_owned());
        }
        assert!(matches!(
            bad_expr.validate(),
            Err(PolicyError::ForbiddenExecutableExpression(_))
        ));

        // Assertion-only resource cannot be auto-corrected or declare remove-on-unassign.
        let mut assertion_rev = sample_revision()?;
        if let Some(pin) = assertion_rev
            .resource_pins
            .get_mut("munio.res.linux.sysctl")
        {
            pin.assertion_only = true;
            pin.supports_delete = false;
        }
        assert!(matches!(
            assertion_rev.validate(),
            Err(PolicyError::InvalidDocument(_))
        ));
        if let Some(s) = assertion_rev.settings.get_mut("kernel.kptr_restrict") {
            s.unassign_behavior = UnassignBehavior::Persist;
        }
        assert!(assertion_rev.validate().is_ok());
        assertion_rev.lifecycle_mode = PolicyLifecycleMode::AutoCorrect;
        assert!(matches!(
            assertion_rev.validate(),
            Err(PolicyError::InvalidDocument(_))
        ));
        Ok(())
    }

    #[test]
    fn policy_value_json_roundtrips_all_variants() -> Result<(), DigestError> {
        let values = [
            PolicyValue::Null,
            PolicyValue::Bool(true),
            PolicyValue::Int(-42),
            PolicyValue::Text("strict".to_owned()),
            PolicyValue::StringSet(BTreeSet::from(["a".to_owned(), "b".to_owned()])),
            PolicyValue::Effect(EffectDecision::Deny),
            PolicyValue::OrderedRank {
                partial_order_id: "tls-profile".to_owned(),
                partial_order_digest: try_sha256(b"tls-profile-order-v1")?,
                rank: 1,
            },
            PolicyValue::SecretRef(PolicySecretRef {
                ref_id: "bitlocker-key".to_owned(),
                version: 3,
                custody_domain: "tenant-escrow".to_owned(),
            }),
        ];
        for v in values {
            let encoded = v.to_json_value();
            assert_eq!(PolicyValue::from_json_value("k", &encoded), Ok(v));
        }

        // Interpolation rejected on text and string-set parsing.
        assert!(reject_executable_expression("k", "${env.SECRET}").is_err());
        assert!(reject_executable_expression("k", "{{template}}").is_err());
        assert!(reject_executable_expression("k", "`id`").is_err());
        assert!(reject_executable_expression("k", "safe-value").is_ok());
        Ok(())
    }

    #[test]
    fn target_predicate_kleene_three_valued_logic_and_bounds() {
        let schema = BTreeSet::from([
            "os.family".to_owned(),
            "device.criticality".to_owned(),
            "os.major".to_owned(),
            "fips.enabled".to_owned(),
        ]);
        let mut facts = BTreeMap::new();
        facts.insert(
            "os.family".to_owned(),
            AttributeValue::Text("linux".to_owned()),
        );
        facts.insert("device.criticality".to_owned(), AttributeValue::Null);
        facts.insert("os.major".to_owned(), AttributeValue::Int(24));
        facts.insert("fips.enabled".to_owned(), AttributeValue::Bool(true));

        let pred_true = TargetPredicate::And(vec![
            TargetPredicate::Eq {
                attribute: "os.family".to_owned(),
                expected: AttributeValue::Text("linux".to_owned()),
            },
            TargetPredicate::In {
                attribute: "os.major".to_owned(),
                candidates: vec![AttributeValue::Int(22), AttributeValue::Int(24)],
            },
            TargetPredicate::Ne {
                attribute: "fips.enabled".to_owned(),
                expected: AttributeValue::Bool(false),
            },
        ]);
        assert_eq!(pred_true.evaluate(&schema, &facts), Ok(TriBool::True));
        assert!(TriBool::True.authorizes_targeting());

        // Null attribute propagates Unknown and CANNOT authorize targeting.
        let pred_unknown = TargetPredicate::Eq {
            attribute: "device.criticality".to_owned(),
            expected: AttributeValue::Text("standard".to_owned()),
        };
        assert_eq!(pred_unknown.evaluate(&schema, &facts), Ok(TriBool::Unknown));
        assert!(!TriBool::Unknown.authorizes_targeting());
        assert!(!TriBool::False.authorizes_targeting());

        // Not(Unknown) stays Unknown; True AND Unknown = Unknown; False AND Unknown = False;
        // True OR Unknown = True; False OR Unknown = Unknown.
        assert_eq!(TriBool::Unknown.not(), TriBool::Unknown);
        assert_eq!(TriBool::True.and(TriBool::Unknown), TriBool::Unknown);
        assert_eq!(TriBool::False.and(TriBool::Unknown), TriBool::False);
        assert_eq!(TriBool::True.or(TriBool::Unknown), TriBool::True);
        assert_eq!(TriBool::False.or(TriBool::Unknown), TriBool::Unknown);

        // Unpinned attribute rejected before evaluation.
        let unpinned = TargetPredicate::Eq {
            attribute: "secret.token".to_owned(),
            expected: AttributeValue::Text("x".to_owned()),
        };
        assert!(matches!(
            unpinned.evaluate(&schema, &facts),
            Err(PolicyError::InvalidPredicate(_))
        ));

        // Excessive nesting depth rejected.
        let mut deep = TargetPredicate::Eq {
            attribute: "os.family".to_owned(),
            expected: AttributeValue::Text("linux".to_owned()),
        };
        for _ in 0..MAX_PREDICATE_DEPTH {
            deep = TargetPredicate::Not(Box::new(deep));
        }
        assert!(matches!(
            deep.validate(&schema),
            Err(PolicyError::InvalidPredicate(_))
        ));
    }

    #[test]
    fn document_hardening_rejects_extra_keys_unsafe_ints_noncanonical_u64_and_bounds()
    -> Result<(), Box<dyn std::error::Error>> {
        // Extra root key rejected.
        let base_json = sample_revision()?.to_canonical_json()?;
        let with_extra_root = format!(
            "{},\"unexpected\":true}}",
            &base_json[..base_json.len() - 1]
        );
        assert!(matches!(
            PolicyRevision::from_json(&with_extra_root),
            Err(PolicyError::InvalidDocument(_))
        ));

        // Non-canonical u64 revision string (leading zero) rejected.
        let leading_zero_rev = base_json.replace("\"revision\":\"1\"", "\"revision\":\"01\"");
        assert!(matches!(
            PolicyRevision::from_json(&leading_zero_rev),
            Err(PolicyError::InvalidDocument(_))
        ));

        // Extra key inside PolicyValue object rejected.
        let mut extra_val_map = BTreeMap::new();
        extra_val_map.insert("kind".to_owned(), JsonValue::String("bool".to_owned()));
        extra_val_map.insert("value".to_owned(), JsonValue::Bool(true));
        extra_val_map.insert("extra".to_owned(), JsonValue::Bool(false));
        assert!(matches!(
            PolicyValue::from_json_value("k", &JsonValue::Object(extra_val_map)),
            Err(PolicyError::InvalidDocument(_))
        ));

        // Non-canonical SecretRef version string rejected.
        let mut bad_sr = BTreeMap::new();
        bad_sr.insert(
            "kind".to_owned(),
            JsonValue::String("secret-ref".to_owned()),
        );
        bad_sr.insert("ref_id".to_owned(), JsonValue::String("k1".to_owned()));
        bad_sr.insert("version".to_owned(), JsonValue::String("007".to_owned()));
        bad_sr.insert(
            "custody_domain".to_owned(),
            JsonValue::String("dom".to_owned()),
        );
        assert!(matches!(
            PolicyValue::from_json_value("k", &JsonValue::Object(bad_sr)),
            Err(PolicyError::InvalidDocument(_))
        ));

        // Out-of-range MCJ-1 integer rejected in both from_json_value and validate().
        let mut bad_int_map = BTreeMap::new();
        bad_int_map.insert("kind".to_owned(), JsonValue::String("int".to_owned()));
        bad_int_map.insert("value".to_owned(), JsonValue::Int(MAX_MCJ1_SAFE_INT + 1));
        assert!(matches!(
            PolicyValue::from_json_value("k", &JsonValue::Object(bad_int_map)),
            Err(PolicyError::InvalidDocument(_))
        ));

        let mut bad_int_rev = sample_revision()?;
        if let Some(s) = bad_int_rev.settings.get_mut("kernel.kptr_restrict") {
            s.value = PolicyValue::Int(-(MAX_MCJ1_SAFE_INT + 1));
        }
        assert!(matches!(
            bad_int_rev.validate(),
            Err(PolicyError::InvalidDocument(_))
        ));

        // StringSet exceeding MAX_SET_ELEMENTS rejected in validate() and from_json_value.
        let big_set: BTreeSet<String> = (0..=MAX_SET_ELEMENTS).map(|i| format!("el-{i}")).collect();
        let mut bad_set_rev = sample_revision()?;
        if let Some(s) = bad_set_rev.settings.get_mut("kernel.kptr_restrict") {
            s.merge_operator = MergeOperator::Union;
            s.value = PolicyValue::StringSet(big_set);
        }
        assert!(matches!(
            bad_set_rev.validate(),
            Err(PolicyError::BoundExceeded {
                collection: "string_set",
                ..
            })
        ));

        // Excess compliance_mappings rejected in validate().
        let mut bad_map_rev = sample_revision()?;
        if let Some(s) = bad_map_rev.settings.get_mut("kernel.kptr_restrict") {
            s.compliance_mappings = (0..=MAX_COMPLIANCE_MAPPINGS_PER_SETTING)
                .map(|i| format!("ctrl-{i}"))
                .collect();
        }
        assert!(matches!(
            bad_map_rev.validate(),
            Err(PolicyError::BoundExceeded {
                collection: "compliance_mappings",
                ..
            })
        ));

        // Whitespace in pin.schema_version rejected.
        let mut bad_ver_rev = sample_revision()?;
        if let Some(pin) = bad_ver_rev.resource_pins.get_mut("munio.res.linux.sysctl") {
            pin.schema_version = "1.0.0 beta".to_owned();
        }
        assert!(matches!(
            bad_ver_rev.validate(),
            Err(PolicyError::InvalidDocument(_))
        ));

        Ok(())
    }

    #[test]
    fn policy_value_from_json_rejects_all_malformed_shapes() -> Result<(), DigestError> {
        let obj = |pairs: &[(&str, JsonValue)]| -> JsonValue {
            let mut m = BTreeMap::new();
            for (k, v) in pairs {
                m.insert((*k).to_owned(), v.clone());
            }
            JsonValue::Object(m)
        };

        // Non-object root
        assert!(matches!(
            PolicyValue::from_json_value("k", &JsonValue::Null),
            Err(PolicyError::InvalidDocument(_))
        ));
        // Null kind with non-null value
        assert!(matches!(
            PolicyValue::from_json_value(
                "k",
                &obj(&[
                    ("kind", JsonValue::String("null".to_owned())),
                    ("value", JsonValue::Int(0)),
                ])
            ),
            Err(PolicyError::InvalidDocument(_))
        ));
        // Bool kind with non-bool value
        assert!(matches!(
            PolicyValue::from_json_value(
                "k",
                &obj(&[
                    ("kind", JsonValue::String("bool".to_owned())),
                    ("value", JsonValue::Int(1)),
                ])
            ),
            Err(PolicyError::InvalidDocument(_))
        ));
        // Int kind with non-int value
        assert!(matches!(
            PolicyValue::from_json_value(
                "k",
                &obj(&[
                    ("kind", JsonValue::String("int".to_owned())),
                    ("value", JsonValue::Bool(true)),
                ])
            ),
            Err(PolicyError::InvalidDocument(_))
        ));
        // Text kind missing value & forbidden expression
        assert!(matches!(
            PolicyValue::from_json_value(
                "k",
                &obj(&[("kind", JsonValue::String("text".to_owned()))])
            ),
            Err(PolicyError::InvalidDocument(_))
        ));
        assert!(matches!(
            PolicyValue::from_json_value(
                "k",
                &obj(&[
                    ("kind", JsonValue::String("text".to_owned())),
                    ("value", JsonValue::String("$(id)".to_owned())),
                ])
            ),
            Err(PolicyError::ForbiddenExecutableExpression(_))
        ));
        // StringSet non-array, too large, non-string element, forbidden expression
        assert!(matches!(
            PolicyValue::from_json_value(
                "k",
                &obj(&[
                    ("kind", JsonValue::String("string-set".to_owned())),
                    ("value", JsonValue::String("nope".to_owned())),
                ])
            ),
            Err(PolicyError::InvalidDocument(_))
        ));
        let too_many_items: Vec<JsonValue> = (0..=MAX_SET_ELEMENTS)
            .map(|i| JsonValue::String(format!("s-{i}")))
            .collect();
        assert!(matches!(
            PolicyValue::from_json_value(
                "k",
                &obj(&[
                    ("kind", JsonValue::String("string-set".to_owned())),
                    ("value", JsonValue::Array(too_many_items)),
                ])
            ),
            Err(PolicyError::BoundExceeded {
                collection: "string_set",
                ..
            })
        ));
        assert!(matches!(
            PolicyValue::from_json_value(
                "k",
                &obj(&[
                    ("kind", JsonValue::String("string-set".to_owned())),
                    ("value", JsonValue::Array(vec![JsonValue::Int(1)])),
                ])
            ),
            Err(PolicyError::InvalidDocument(_))
        ));
        assert!(matches!(
            PolicyValue::from_json_value(
                "k",
                &obj(&[
                    ("kind", JsonValue::String("string-set".to_owned())),
                    (
                        "value",
                        JsonValue::Array(vec![JsonValue::String("`uname`".to_owned())])
                    ),
                ])
            ),
            Err(PolicyError::ForbiddenExecutableExpression(_))
        ));
        // Effect invalid value
        assert!(matches!(
            PolicyValue::from_json_value(
                "k",
                &obj(&[
                    ("kind", JsonValue::String("effect".to_owned())),
                    ("value", JsonValue::String("maybe".to_owned())),
                ])
            ),
            Err(PolicyError::InvalidDocument(_))
        ));
        // OrderedRank invalid partial_order_id, missing/bad digest, non-int rank, out-of-u8 rank
        let valid_po_digest = try_sha256(b"po-1-digest")?.to_hex();
        assert!(matches!(
            PolicyValue::from_json_value(
                "k",
                &obj(&[
                    ("kind", JsonValue::String("ordered-rank".to_owned())),
                    ("partial_order_id", JsonValue::String("BAD PO".to_owned())),
                    (
                        "partial_order_digest",
                        JsonValue::String(valid_po_digest.clone()),
                    ),
                    ("rank", JsonValue::Int(0)),
                ])
            ),
            Err(PolicyError::InvalidIdentifier {
                field: "partial_order_id",
                ..
            })
        ));
        assert!(matches!(
            PolicyValue::from_json_value(
                "k",
                &obj(&[
                    ("kind", JsonValue::String("ordered-rank".to_owned())),
                    ("partial_order_id", JsonValue::String("po.1".to_owned())),
                    (
                        "partial_order_digest",
                        JsonValue::String("not-hex".to_owned()),
                    ),
                    ("rank", JsonValue::Int(0)),
                ])
            ),
            Err(PolicyError::InvalidDocument(_))
        ));
        assert!(matches!(
            PolicyValue::from_json_value(
                "k",
                &obj(&[
                    ("kind", JsonValue::String("ordered-rank".to_owned())),
                    ("partial_order_id", JsonValue::String("po.1".to_owned())),
                    (
                        "partial_order_digest",
                        JsonValue::String(valid_po_digest.clone()),
                    ),
                    ("rank", JsonValue::String("0".to_owned())),
                ])
            ),
            Err(PolicyError::InvalidDocument(_))
        ));
        assert!(matches!(
            PolicyValue::from_json_value(
                "k",
                &obj(&[
                    ("kind", JsonValue::String("ordered-rank".to_owned())),
                    ("partial_order_id", JsonValue::String("po.1".to_owned())),
                    ("partial_order_digest", JsonValue::String(valid_po_digest)),
                    ("rank", JsonValue::Int(300)),
                ])
            ),
            Err(PolicyError::InvalidDocument(_))
        ));
        // SecretRef invalid ref_id, non-numeric version, version 0, invalid custody_domain
        assert!(matches!(
            PolicyValue::from_json_value(
                "k",
                &obj(&[
                    ("kind", JsonValue::String("secret-ref".to_owned())),
                    ("ref_id", JsonValue::String("BAD REF".to_owned())),
                    ("version", JsonValue::String("1".to_owned())),
                    ("custody_domain", JsonValue::String("dom".to_owned())),
                ])
            ),
            Err(PolicyError::InvalidIdentifier {
                field: "secret_ref.ref_id",
                ..
            })
        ));
        assert!(matches!(
            PolicyValue::from_json_value(
                "k",
                &obj(&[
                    ("kind", JsonValue::String("secret-ref".to_owned())),
                    ("ref_id", JsonValue::String("r1".to_owned())),
                    ("version", JsonValue::String("abc".to_owned())),
                    ("custody_domain", JsonValue::String("dom".to_owned())),
                ])
            ),
            Err(PolicyError::InvalidDocument(_))
        ));
        assert!(matches!(
            PolicyValue::from_json_value(
                "k",
                &obj(&[
                    ("kind", JsonValue::String("secret-ref".to_owned())),
                    ("ref_id", JsonValue::String("r1".to_owned())),
                    ("version", JsonValue::String("0".to_owned())),
                    ("custody_domain", JsonValue::String("dom".to_owned())),
                ])
            ),
            Err(PolicyError::InvalidDocument(_))
        ));
        assert!(matches!(
            PolicyValue::from_json_value(
                "k",
                &obj(&[
                    ("kind", JsonValue::String("secret-ref".to_owned())),
                    ("ref_id", JsonValue::String("r1".to_owned())),
                    ("version", JsonValue::String("1".to_owned())),
                    ("custody_domain", JsonValue::String("BAD DOM".to_owned())),
                ])
            ),
            Err(PolicyError::InvalidIdentifier {
                field: "secret_ref.custody_domain",
                ..
            })
        ));
        // Unknown kind
        assert!(matches!(
            PolicyValue::from_json_value(
                "k",
                &obj(&[("kind", JsonValue::String("unknown-kind".to_owned()))])
            ),
            Err(PolicyError::InvalidDocument(_))
        ));
        Ok(())
    }

    #[test]
    fn policy_revision_validate_and_from_json_cover_all_error_branches()
    -> Result<(), Box<dyn std::error::Error>> {
        // validate() error branches
        let mut r = sample_revision()?;
        r.contract_version = "munio.policy/9.9".to_owned();
        assert!(matches!(
            r.validate(),
            Err(PolicyError::UnsupportedContractVersion { .. })
        ));

        let mut r = sample_revision()?;
        r.tenant_id = TenantId::nil();
        assert!(matches!(
            r.validate(),
            Err(PolicyError::InvalidIdentifier {
                field: "tenant_id",
                ..
            })
        ));

        let mut r = sample_revision()?;
        r.policy_id = "BAD POL".to_owned();
        assert!(matches!(
            r.validate(),
            Err(PolicyError::InvalidIdentifier {
                field: "policy_id",
                ..
            })
        ));

        let mut r = sample_revision()?;
        r.revision = 0;
        assert!(matches!(r.validate(), Err(PolicyError::InvalidDocument(_))));

        let mut r = sample_revision()?;
        r.critical_extensions = (0..=MAX_CRITICAL_EXTENSIONS)
            .map(|i| format!("ext-{i}"))
            .collect();
        assert!(matches!(
            r.validate(),
            Err(PolicyError::BoundExceeded {
                collection: "critical_extensions",
                ..
            })
        ));

        let mut r = sample_revision()?;
        for i in 0..=MAX_RESOURCE_PINS_PER_REVISION {
            let id = format!("res-{i}");
            r.resource_pins.insert(
                id.clone(),
                ResourceSchemaPin {
                    resource_id: id,
                    schema_version: "1.0.0".to_owned(),
                    schema_digest: try_sha256(b"s")?,
                    mechanism: ResourceMechanism::LinuxDropIn,
                    assertion_only: false,
                    supports_delete: true,
                    prediction_fidelity: PredictionFidelity::Native,
                },
            );
        }
        assert!(matches!(
            r.validate(),
            Err(PolicyError::BoundExceeded {
                collection: "resource_pins",
                ..
            })
        ));

        let mut r = sample_revision()?;
        if let Some(pin) = r.resource_pins.get_mut("munio.res.linux.sysctl") {
            pin.resource_id = "different-id".to_owned();
        }
        assert!(matches!(
            r.validate(),
            Err(PolicyError::InvalidIdentifier {
                field: "resource_id",
                ..
            })
        ));

        let mut r = sample_revision()?;
        if let Some(pin) = r.resource_pins.get_mut("munio.res.linux.sysctl") {
            pin.assertion_only = true;
            pin.supports_delete = true;
        }
        assert!(matches!(r.validate(), Err(PolicyError::InvalidDocument(_))));

        let mut r = sample_revision()?;
        r.settings.clear();
        assert!(matches!(r.validate(), Err(PolicyError::InvalidDocument(_))));

        let mut r = sample_revision()?;
        for i in 0..=MAX_SETTINGS_PER_REVISION {
            let k = format!("set-{i}");
            r.settings.insert(
                k.clone(),
                PolicySetting {
                    key: k,
                    value: PolicyValue::Bool(true),
                    context: SettingContext::Device,
                    mechanism: ResourceMechanism::LinuxDropIn,
                    merge_operator: MergeOperator::OrderedLastWriter,
                    owner: "owner-1".to_owned(),
                    unassign_behavior: UnassignBehavior::Persist,
                    resource_id: "munio.res.linux.sysctl".to_owned(),
                    ownership_target: None,
                    compliance_mappings: vec![],
                },
            );
        }
        assert!(matches!(
            r.validate(),
            Err(PolicyError::BoundExceeded {
                collection: "settings",
                ..
            })
        ));

        let mut r = sample_revision()?;
        if let Some(s) = r.settings.get_mut("kernel.kptr_restrict") {
            s.key = "wrong-key".to_owned();
        }
        assert!(matches!(
            r.validate(),
            Err(PolicyError::InvalidIdentifier {
                field: "setting.key",
                ..
            })
        ));

        let mut r = sample_revision()?;
        if let Some(s) = r.settings.get_mut("kernel.kptr_restrict") {
            s.owner = "BAD OWNER".to_owned();
        }
        assert!(matches!(
            r.validate(),
            Err(PolicyError::InvalidIdentifier {
                field: "setting.owner",
                ..
            })
        ));

        let mut r = sample_revision()?;
        if let Some(s) = r.settings.get_mut("kernel.kptr_restrict") {
            s.compliance_mappings = vec!["BAD MAP".to_owned()];
        }
        assert!(matches!(
            r.validate(),
            Err(PolicyError::InvalidIdentifier {
                field: "compliance_mappings",
                ..
            })
        ));

        // validate_setting_value_and_operator edge branches
        let mut r = sample_revision()?;
        if let Some(s) = r.settings.get_mut("kernel.kptr_restrict") {
            s.merge_operator = MergeOperator::Union;
            s.value = PolicyValue::StringSet(BTreeSet::from(["$(bad)".to_owned()]));
        }
        assert!(matches!(
            r.validate(),
            Err(PolicyError::ForbiddenExecutableExpression(_))
        ));

        for bad_sr in [
            PolicySecretRef {
                ref_id: "BAD REF".to_owned(),
                version: 1,
                custody_domain: "dom".to_owned(),
            },
            PolicySecretRef {
                ref_id: "r1".to_owned(),
                version: 0,
                custody_domain: "dom".to_owned(),
            },
            PolicySecretRef {
                ref_id: "r1".to_owned(),
                version: 1,
                custody_domain: "BAD DOM".to_owned(),
            },
        ] {
            let mut r = sample_revision()?;
            if let Some(s) = r.settings.get_mut("kernel.kptr_restrict") {
                s.value = PolicyValue::SecretRef(bad_sr);
            }
            assert!(r.validate().is_err());
        }

        let mut r = sample_revision()?;
        if let Some(s) = r.settings.get_mut("kernel.kptr_restrict") {
            s.merge_operator = MergeOperator::MostRestrictive;
            s.value = PolicyValue::OrderedRank {
                partial_order_id: "BAD PO".to_owned(),
                partial_order_digest: try_sha256(b"bad-po")?,
                rank: 0,
            };
        }
        assert!(matches!(
            r.validate(),
            Err(PolicyError::InvalidIdentifier {
                field: "partial_order_id",
                ..
            })
        ));

        // Incompatible merge_operator/value combinations
        for (op, val) in [
            (MergeOperator::DenyOverrides, PolicyValue::Bool(true)),
            (MergeOperator::Intersection, PolicyValue::Int(1)),
            (MergeOperator::MostRestrictive, PolicyValue::Null),
            (
                MergeOperator::OrderedLastWriter,
                PolicyValue::Effect(EffectDecision::Allow),
            ),
            (
                MergeOperator::FirstRootExclusive,
                PolicyValue::OrderedRank {
                    partial_order_id: "po.1".to_owned(),
                    partial_order_digest: try_sha256(b"po-1")?,
                    rank: 0,
                },
            ),
        ] {
            let mut r = sample_revision()?;
            if let Some(s) = r.settings.get_mut("kernel.kptr_restrict") {
                s.merge_operator = op;
                s.value = val;
            }
            assert!(matches!(r.validate(), Err(PolicyError::InvalidDocument(_))));
        }

        // from_json malformed document variants (mutating parsed JSON cleanly)
        assert!(matches!(
            PolicyRevision::from_json("[]"),
            Err(PolicyError::InvalidDocument(_))
        ));

        let base_json = sample_revision()?.to_canonical_json()?;
        let mutate_root = |mutator: &dyn Fn(&mut BTreeMap<String, JsonValue>)| -> Result<PolicyRevision, PolicyError> {
            let parsed = mcj1::parse(&base_json).map_err(PolicyError::Mcj1)?;
            let JsonValue::Object(mut map) = parsed else {
                return Err(PolicyError::InvalidDocument("expected object".to_owned()));
            };
            mutator(&mut map);
            let encoded = JsonValue::Object(map)
                .to_canonical_string()
                .map_err(PolicyError::Mcj1)?;
            PolicyRevision::from_json(&encoded)
        };

        assert!(matches!(
            mutate_root(&|m| {
                m.insert(
                    "contract_version".to_owned(),
                    JsonValue::String("munio.policy/9.9".to_owned()),
                );
            }),
            Err(PolicyError::UnsupportedContractVersion { .. })
        ));
        assert!(matches!(
            mutate_root(&|m| {
                m.insert(
                    "tenant_id".to_owned(),
                    JsonValue::String("not-a-uuid".to_owned()),
                );
            }),
            Err(PolicyError::InvalidIdentifier {
                field: "tenant_id",
                ..
            })
        ));
        assert!(matches!(
            mutate_root(&|m| {
                m.insert(
                    "authority_principal".to_owned(),
                    JsonValue::String("".to_owned()),
                );
            }),
            Err(PolicyError::InvalidIdentifier {
                field: "authority_principal",
                ..
            })
        ));
        assert!(matches!(
            mutate_root(&|m| {
                m.insert(
                    "revision".to_owned(),
                    JsonValue::String("not-u64".to_owned()),
                );
            }),
            Err(PolicyError::InvalidDocument(_))
        ));
        assert!(matches!(
            mutate_root(&|m| {
                m.insert("layer".to_owned(), JsonValue::String("unknown".to_owned()));
            }),
            Err(PolicyError::InvalidDocument(_))
        ));
        assert!(matches!(
            mutate_root(&|m| {
                m.insert(
                    "lifecycle_mode".to_owned(),
                    JsonValue::String("unknown".to_owned()),
                );
            }),
            Err(PolicyError::InvalidDocument(_))
        ));
        assert!(matches!(
            mutate_root(&|m| {
                m.insert("critical_extensions".to_owned(), JsonValue::Bool(false));
            }),
            Err(PolicyError::InvalidDocument(_))
        ));
        assert!(matches!(
            mutate_root(&|m| {
                let many: Vec<JsonValue> = (0..=MAX_CRITICAL_EXTENSIONS)
                    .map(|i| JsonValue::String(format!("e-{i}")))
                    .collect();
                m.insert("critical_extensions".to_owned(), JsonValue::Array(many));
            }),
            Err(PolicyError::BoundExceeded {
                collection: "critical_extensions",
                ..
            })
        ));
        assert!(matches!(
            mutate_root(&|m| {
                m.insert(
                    "critical_extensions".to_owned(),
                    JsonValue::Array(vec![JsonValue::Int(1)]),
                );
            }),
            Err(PolicyError::InvalidDocument(_))
        ));
        assert!(matches!(
            mutate_root(&|m| {
                m.insert("resource_pins".to_owned(), JsonValue::Null);
            }),
            Err(PolicyError::InvalidDocument(_))
        ));
        assert!(matches!(
            mutate_root(&|m| {
                let mut many = BTreeMap::new();
                for i in 0..=MAX_RESOURCE_PINS_PER_REVISION {
                    many.insert(format!("r-{i}"), JsonValue::Null);
                }
                m.insert("resource_pins".to_owned(), JsonValue::Object(many));
            }),
            Err(PolicyError::BoundExceeded {
                collection: "resource_pins",
                ..
            })
        ));
        assert!(matches!(
            mutate_root(&|m| {
                let mut bad = BTreeMap::new();
                bad.insert("r1".to_owned(), JsonValue::Null);
                m.insert("resource_pins".to_owned(), JsonValue::Object(bad));
            }),
            Err(PolicyError::InvalidDocument(_))
        ));
        assert!(matches!(
            mutate_root(&|m| {
                if let Some(JsonValue::Object(pins)) = m.get_mut("resource_pins")
                    && let Some(JsonValue::Object(pin)) = pins.get_mut("munio.res.linux.sysctl")
                {
                    pin.insert(
                        "schema_digest".to_owned(),
                        JsonValue::String("zz".to_owned()),
                    );
                }
            }),
            Err(PolicyError::InvalidDocument(_))
        ));
        assert!(matches!(
            mutate_root(&|m| {
                if let Some(JsonValue::Object(pins)) = m.get_mut("resource_pins")
                    && let Some(JsonValue::Object(pin)) = pins.get_mut("munio.res.linux.sysctl")
                {
                    pin.insert(
                        "assertion_only".to_owned(),
                        JsonValue::String("no".to_owned()),
                    );
                }
            }),
            Err(PolicyError::InvalidDocument(_))
        ));
        assert!(matches!(
            mutate_root(&|m| {
                if let Some(JsonValue::Object(pins)) = m.get_mut("resource_pins")
                    && let Some(JsonValue::Object(pin)) = pins.get_mut("munio.res.linux.sysctl")
                {
                    pin.insert(
                        "prediction_fidelity".to_owned(),
                        JsonValue::String("guess".to_owned()),
                    );
                }
            }),
            Err(PolicyError::InvalidDocument(_))
        ));
        assert!(matches!(
            mutate_root(&|m| {
                m.insert("settings".to_owned(), JsonValue::Null);
            }),
            Err(PolicyError::InvalidDocument(_))
        ));
        assert!(matches!(
            mutate_root(&|m| {
                let mut many = BTreeMap::new();
                for i in 0..=MAX_SETTINGS_PER_REVISION {
                    many.insert(format!("s-{i}"), JsonValue::Null);
                }
                m.insert("settings".to_owned(), JsonValue::Object(many));
            }),
            Err(PolicyError::BoundExceeded {
                collection: "settings",
                ..
            })
        ));
        assert!(matches!(
            mutate_root(&|m| {
                let mut bad = BTreeMap::new();
                bad.insert("s1".to_owned(), JsonValue::Null);
                m.insert("settings".to_owned(), JsonValue::Object(bad));
            }),
            Err(PolicyError::InvalidDocument(_))
        ));
        for (field, bad_val) in [
            ("context", JsonValue::String("bad".to_owned())),
            ("mechanism", JsonValue::String("bad".to_owned())),
            ("merge_operator", JsonValue::String("bad".to_owned())),
            ("unassign_behavior", JsonValue::String("bad".to_owned())),
            ("compliance_mappings", JsonValue::Bool(true)),
            (
                "compliance_mappings",
                JsonValue::Array(vec![JsonValue::Int(1)]),
            ),
        ] {
            assert!(matches!(
                mutate_root(&|m| {
                    if let Some(JsonValue::Object(sets)) = m.get_mut("settings")
                        && let Some(JsonValue::Object(s)) = sets.get_mut("kernel.kptr_restrict")
                    {
                        s.insert(field.to_owned(), bad_val.clone());
                    }
                }),
                Err(PolicyError::InvalidDocument(_))
            ));
        }
        assert!(matches!(
            mutate_root(&|m| {
                if let Some(JsonValue::Object(sets)) = m.get_mut("settings")
                    && let Some(JsonValue::Object(s)) = sets.get_mut("kernel.kptr_restrict")
                {
                    s.remove("value");
                }
            }),
            Err(PolicyError::InvalidDocument(_))
        ));
        assert!(matches!(
            mutate_root(&|m| {
                if let Some(JsonValue::Object(sets)) = m.get_mut("settings")
                    && let Some(JsonValue::Object(s)) = sets.get_mut("kernel.kptr_restrict")
                {
                    let many: Vec<JsonValue> = (0..=MAX_COMPLIANCE_MAPPINGS_PER_SETTING)
                        .map(|i| JsonValue::String(format!("c-{i}")))
                        .collect();
                    s.insert("compliance_mappings".to_owned(), JsonValue::Array(many));
                }
            }),
            Err(PolicyError::BoundExceeded {
                collection: "compliance_mappings",
                ..
            })
        ));
        Ok(())
    }

    #[test]
    fn target_predicate_covers_or_not_in_type_mismatch_and_node_bounds() {
        // Full TriBool truth tables
        assert_eq!(TriBool::True.not(), TriBool::False);
        assert_eq!(TriBool::False.not(), TriBool::True);
        assert_eq!(TriBool::False.or(TriBool::False), TriBool::False);

        let schema = BTreeSet::from([
            "os.family".to_owned(),
            "os.major".to_owned(),
            "fips.enabled".to_owned(),
            "missing.attr".to_owned(),
            "null.attr".to_owned(),
        ]);
        let mut facts = BTreeMap::new();
        facts.insert(
            "os.family".to_owned(),
            AttributeValue::Text("linux".to_owned()),
        );
        facts.insert("os.major".to_owned(), AttributeValue::Int(24));
        facts.insert("fips.enabled".to_owned(), AttributeValue::Bool(true));
        facts.insert("null.attr".to_owned(), AttributeValue::Null);

        // Node count > MAX_PREDICATE_NODES rejected
        let too_many_children: Vec<TargetPredicate> = (0..MAX_PREDICATE_NODES)
            .map(|_| TargetPredicate::Eq {
                attribute: "os.family".to_owned(),
                expected: AttributeValue::Text("linux".to_owned()),
            })
            .collect();
        assert!(matches!(
            TargetPredicate::And(too_many_children).validate(&schema),
            Err(PolicyError::InvalidPredicate(_))
        ));

        // Empty In, oversized In, empty And, empty Or
        assert!(matches!(
            TargetPredicate::In {
                attribute: "os.family".to_owned(),
                candidates: Vec::new(),
            }
            .validate(&schema),
            Err(PolicyError::InvalidPredicate(_))
        ));
        assert!(matches!(
            TargetPredicate::In {
                attribute: "os.family".to_owned(),
                candidates: vec![AttributeValue::Int(1); MAX_PREDICATE_IN_LIST + 1],
            }
            .validate(&schema),
            Err(PolicyError::InvalidPredicate(_))
        ));
        assert!(matches!(
            TargetPredicate::And(Vec::new()).validate(&schema),
            Err(PolicyError::InvalidPredicate(_))
        ));
        assert!(matches!(
            TargetPredicate::Or(Vec::new()).validate(&schema),
            Err(PolicyError::InvalidPredicate(_))
        ));

        // In with missing attr, null attr, null candidate (saw_unknown), definite false, type mismatch
        assert_eq!(
            TargetPredicate::In {
                attribute: "missing.attr".to_owned(),
                candidates: vec![AttributeValue::Int(1)],
            }
            .evaluate(&schema, &facts),
            Ok(TriBool::Unknown)
        );
        assert_eq!(
            TargetPredicate::In {
                attribute: "null.attr".to_owned(),
                candidates: vec![AttributeValue::Int(1)],
            }
            .evaluate(&schema, &facts),
            Ok(TriBool::Unknown)
        );
        assert_eq!(
            TargetPredicate::In {
                attribute: "os.major".to_owned(),
                candidates: vec![AttributeValue::Int(10), AttributeValue::Null],
            }
            .evaluate(&schema, &facts),
            Ok(TriBool::Unknown)
        );
        assert_eq!(
            TargetPredicate::In {
                attribute: "os.major".to_owned(),
                candidates: vec![AttributeValue::Int(10), AttributeValue::Int(12)],
            }
            .evaluate(&schema, &facts),
            Ok(TriBool::False)
        );
        // Type mismatch (Int vs Text) yields Unknown
        assert_eq!(
            TargetPredicate::Eq {
                attribute: "os.major".to_owned(),
                expected: AttributeValue::Text("24".to_owned()),
            }
            .evaluate(&schema, &facts),
            Ok(TriBool::Unknown)
        );
        // Bool equal true, Text not equal false, Or and Not evaluation
        let or_and_not = TargetPredicate::Or(vec![
            TargetPredicate::Not(Box::new(TargetPredicate::Eq {
                attribute: "fips.enabled".to_owned(),
                expected: AttributeValue::Bool(true),
            })),
            TargetPredicate::Eq {
                attribute: "os.family".to_owned(),
                expected: AttributeValue::Text("windows".to_owned()),
            },
        ]);
        assert_eq!(or_and_not.evaluate(&schema, &facts), Ok(TriBool::False));
    }

    #[test]
    fn document_and_predicate_exact_boundaries() -> Result<(), Box<dyn std::error::Error>> {
        // Standalone `}}` must be rejected by executable-expression guard.
        assert!(matches!(
            reject_executable_expression("k", "plain-value}}"),
            Err(PolicyError::ForbiddenExecutableExpression(_))
        ));

        // Exact MCJ-1 safe integer boundary (2^53 - 1) accepted; 2^53 rejected.
        let mut int_rev = sample_revision()?;
        let Some(s) = int_rev.settings.get_mut("kernel.kptr_restrict") else {
            return Err("missing sample setting".into());
        };
        s.value = PolicyValue::Int(9_007_199_254_740_991);
        int_rev.validate()?;
        let Some(s) = int_rev.settings.get_mut("kernel.kptr_restrict") else {
            return Err("missing sample setting".into());
        };
        s.value = PolicyValue::Int(9_007_199_254_740_992);
        assert!(matches!(
            int_rev.validate(),
            Err(PolicyError::InvalidDocument(_))
        ));

        // schema_version exact length 64 accepted; empty and 65/66 rejected.
        let mut sv_rev = sample_revision()?;
        if let Some(pin) = sv_rev.resource_pins.get_mut("munio.res.linux.sysctl") {
            pin.schema_version = "v".repeat(64);
        }
        sv_rev.validate()?;
        if let Some(pin) = sv_rev.resource_pins.get_mut("munio.res.linux.sysctl") {
            pin.schema_version = String::new();
        }
        assert!(matches!(
            sv_rev.validate(),
            Err(PolicyError::InvalidDocument(_))
        ));
        if let Some(pin) = sv_rev.resource_pins.get_mut("munio.res.linux.sysctl") {
            pin.schema_version = "v".repeat(65);
        }
        assert!(matches!(
            sv_rev.validate(),
            Err(PolicyError::InvalidDocument(_))
        ));
        if let Some(pin) = sv_rev.resource_pins.get_mut("munio.res.linux.sysctl") {
            pin.schema_version = "v".repeat(66);
        }
        assert!(matches!(
            sv_rev.validate(),
            Err(PolicyError::InvalidDocument(_))
        ));

        // Every critical extension fails closed while SUPPORTED_CRITICAL_EXTENSIONS is empty,
        // including historical placeholder URIs; exact MAX_CRITICAL_EXTENSIONS (16) yields
        // UnsupportedCriticalExtension (not BoundExceeded), while 17/18 entries hit BoundExceeded.
        assert!(SUPPORTED_CRITICAL_EXTENSIONS.is_empty());
        for ext_uri in [
            "munio.policy.ext/three-way-prune@1",
            "munio.policy.ext/clinical-scope-fence@1",
        ] {
            let mut single_ext = sample_revision()?;
            single_ext.critical_extensions.insert(ext_uri.to_owned());
            assert!(matches!(
                single_ext.validate(),
                Err(PolicyError::UnsupportedCriticalExtension(ref found)) if found == ext_uri
            ));
        }
        let mut ext_rev = sample_revision()?;
        ext_rev.critical_extensions.clear();
        for idx in 0..MAX_CRITICAL_EXTENSIONS {
            ext_rev
                .critical_extensions
                .insert(format!("munio.policy.ext/custom-{idx:02}@1"));
        }
        assert!(matches!(
            ext_rev.validate(),
            Err(PolicyError::UnsupportedCriticalExtension(_))
        ));
        let base_json_str = sample_revision()?.to_canonical_json()?;
        let base_json = mcj1::parse(&base_json_str)?;
        let JsonValue::Object(mut obj_16) = base_json.clone() else {
            return Err("expected object".into());
        };
        obj_16.insert(
            "critical_extensions".to_owned(),
            JsonValue::Array(
                (0..MAX_CRITICAL_EXTENSIONS)
                    .map(|idx| JsonValue::String(format!("munio.policy.ext/unknown-{idx:02}@1")))
                    .collect(),
            ),
        );
        let json_16 = JsonValue::Object(obj_16).to_canonical_string()?;
        assert!(matches!(
            PolicyRevision::from_json(&json_16),
            Err(PolicyError::UnsupportedCriticalExtension(_))
        ));
        for count in [MAX_CRITICAL_EXTENSIONS + 1, MAX_CRITICAL_EXTENSIONS + 2] {
            let JsonValue::Object(mut obj_over) = base_json.clone() else {
                return Err("expected object".into());
            };
            obj_over.insert(
                "critical_extensions".to_owned(),
                JsonValue::Array(vec![
                    JsonValue::String(
                        "munio.policy.ext/unknown@1".to_owned()
                    );
                    count
                ]),
            );
            let raw_over = JsonValue::Object(obj_over).to_canonical_string()?;
            assert!(matches!(
                PolicyRevision::from_json(&raw_over),
                Err(PolicyError::BoundExceeded {
                    collection: "critical_extensions",
                    ..
                })
            ));
        }

        // C1 control characters, Unicode line/paragraph separators, and zero-width / BOM invisibles
        // are rejected alongside C0 controls and bidi controls.
        for cp in [
            0x0080_u32, 0x0085, 0x009F, 0x200B, 0x200C, 0x200D, 0x2028, 0x2029, 0x2060, 0xFEFF,
        ] {
            let Some(ch) = char::from_u32(cp) else {
                return Err("expected valid Unicode scalar".into());
            };
            let s = format!("safe{ch}value");
            assert!(matches!(
                reject_executable_expression("test.key", &s),
                Err(PolicyError::ForbiddenExecutableExpression(_))
            ));
        }
        // Adjacent non-control scalar values (e.g. U+00A0 NBSP or ordinary BMP letters) stay valid.
        let Some(nbsp) = char::from_u32(0x00A0) else {
            return Err("expected valid Unicode scalar".into());
        };
        reject_executable_expression("test.key", &format!("ok{nbsp}text\n\tline"))?;

        // Exact MAX_RESOURCE_PINS_PER_REVISION (128), MAX_SETTINGS_PER_REVISION (256),
        // MAX_COMPLIANCE_MAPPINGS_PER_SETTING (64), and MAX_SET_ELEMENTS (256) all round-trip.
        let mut full_rev = sample_revision()?;
        full_rev.resource_pins.clear();
        for idx in 0..MAX_RESOURCE_PINS_PER_REVISION {
            let rid = format!("munio.res.pin.{idx:03}");
            full_rev.resource_pins.insert(
                rid.clone(),
                ResourceSchemaPin {
                    resource_id: rid.clone(),
                    schema_version: "1.0.0".to_owned(),
                    schema_digest: try_sha256(rid.as_bytes())?,
                    mechanism: ResourceMechanism::LinuxDropIn,
                    assertion_only: false,
                    supports_delete: true,
                    prediction_fidelity: PredictionFidelity::Native,
                },
            );
        }
        let max_set: BTreeSet<String> = (0..MAX_SET_ELEMENTS)
            .map(|i| format!("el-{i:03}"))
            .collect();
        let max_mappings: Vec<String> = (0..MAX_COMPLIANCE_MAPPINGS_PER_SETTING)
            .map(|i| format!("ctrl.{i:02}"))
            .collect();
        full_rev.settings.clear();
        for idx in 0..MAX_SETTINGS_PER_REVISION {
            let skey = format!("setting.exact.{idx:03}");
            let (value, op) = if idx == 0 {
                (
                    PolicyValue::StringSet(max_set.clone()),
                    MergeOperator::Union,
                )
            } else {
                (
                    PolicyValue::Int(i64::try_from(idx).unwrap_or(0)),
                    MergeOperator::OrderedLastWriter,
                )
            };
            full_rev.settings.insert(
                skey.clone(),
                PolicySetting {
                    key: skey,
                    value,
                    context: SettingContext::Device,
                    mechanism: ResourceMechanism::LinuxDropIn,
                    merge_operator: op,
                    owner: "sec-root".to_owned(),
                    unassign_behavior: UnassignBehavior::Persist,
                    resource_id: "munio.res.pin.000".to_owned(),
                    ownership_target: None,
                    compliance_mappings: if idx == 0 {
                        max_mappings.clone()
                    } else {
                        vec![]
                    },
                },
            );
        }
        full_rev.validate()?;
        let full_json_str = full_rev.to_canonical_json()?;
        let roundtripped = PolicyRevision::from_json(&full_json_str)?;
        assert_eq!(
            roundtripped.resource_pins.len(),
            MAX_RESOURCE_PINS_PER_REVISION
        );
        assert_eq!(roundtripped.settings.len(), MAX_SETTINGS_PER_REVISION);

        // Compliance mappings > MAX_COMPLIANCE_MAPPINGS_PER_SETTING in JSON (both +1 and +2).
        for count in [
            MAX_COMPLIANCE_MAPPINGS_PER_SETTING + 1,
            MAX_COMPLIANCE_MAPPINGS_PER_SETTING + 2,
        ] {
            let JsonValue::Object(mut obj_over) = base_json.clone() else {
                return Err("expected object".into());
            };
            if let Some(JsonValue::Object(settings_map)) = obj_over.get_mut("settings")
                && let Some(JsonValue::Object(sm)) = settings_map.get_mut("kernel.kptr_restrict")
            {
                sm.insert(
                    "compliance_mappings".to_owned(),
                    JsonValue::Array(
                        (0..count)
                            .map(|i| JsonValue::String(format!("ctrl.{i:02}")))
                            .collect(),
                    ),
                );
            }
            let raw_over = JsonValue::Object(obj_over).to_canonical_string()?;
            assert!(matches!(
                PolicyRevision::from_json(&raw_over),
                Err(PolicyError::BoundExceeded {
                    collection: "compliance_mappings",
                    ..
                })
            ));
        }

        // TargetPredicate exact depth (8 via And), depth 9 & 10 rejected, exact nodes (64)
        // accepted, 65 & 66 rejected, exact In list (64) accepted.
        let mut schema = BTreeSet::new();
        schema.insert("os.family".to_owned());
        let leaf = TargetPredicate::Eq {
            attribute: "os.family".to_owned(),
            expected: AttributeValue::Text("linux".to_owned()),
        };
        let mut depth8 = leaf.clone();
        for _ in 1..MAX_PREDICATE_DEPTH {
            depth8 = TargetPredicate::And(vec![depth8]);
        }
        depth8.validate(&schema)?;
        let depth9 = TargetPredicate::And(vec![depth8]);
        assert!(matches!(
            depth9.validate(&schema),
            Err(PolicyError::InvalidPredicate(_))
        ));
        let depth10 = TargetPredicate::And(vec![depth9]);
        assert!(matches!(
            depth10.validate(&schema),
            Err(PolicyError::InvalidPredicate(_))
        ));

        let exact_nodes = TargetPredicate::And(vec![leaf.clone(); MAX_PREDICATE_NODES - 1]);
        exact_nodes.validate(&schema)?;
        let over_nodes_65 = TargetPredicate::And(vec![leaf.clone(); MAX_PREDICATE_NODES]);
        assert!(matches!(
            over_nodes_65.validate(&schema),
            Err(PolicyError::InvalidPredicate(_))
        ));
        let over_nodes_66 = TargetPredicate::And(vec![leaf; MAX_PREDICATE_NODES + 1]);
        assert!(matches!(
            over_nodes_66.validate(&schema),
            Err(PolicyError::InvalidPredicate(_))
        ));

        let exact_in = TargetPredicate::In {
            attribute: "os.family".to_owned(),
            candidates: (0..MAX_PREDICATE_IN_LIST)
                .map(|i| AttributeValue::Int(i64::try_from(i).unwrap_or(0)))
                .collect(),
        };
        exact_in.validate(&schema)?;
        Ok(())
    }

    #[test]
    fn schema_version_grammar_mapping_set_semantics_and_control_bidi_guards()
    -> Result<(), Box<dyn std::error::Error>> {
        // Schema version strict token grammar.
        assert!(is_valid_schema_version("1.0.0"));
        assert!(is_valid_schema_version("2026.12-rc_1+build2"));
        assert!(is_valid_schema_version(&"a".repeat(64)));
        for bad in [
            "",
            &"a".repeat(65),
            ".1.0",
            "-1.0",
            "${ver}",
            "1.0%PATH%",
            "1.0 2.0",
            "1.0;rm",
            "1.0`id`",
        ] {
            assert!(
                !is_valid_schema_version(bad),
                "expected invalid schema_version `{bad}` to be rejected"
            );
        }

        // Control, bidi, and invisible format/tag character guards permit legitimate multiline
        // text (\n, \t) while rejecting CR, bell, DEL, Unicode bidi overrides/isolates, soft
        // hyphen, Mongolian vowel separator, invisible math operators, interlinear annotations,
        // and Unicode tag characters.
        reject_executable_expression("banner", "line one\n\tline two")?;
        for bad_text in [
            "line\rone",
            "bell\x07text",
            "del\x7ftext",
            &format!("safe{}spoof", char::from_u32(0x202E).unwrap_or('\0')),
            &format!("safe{}isolate", char::from_u32(0x2066).unwrap_or('\0')),
            &format!("safe{}rtl", char::from_u32(0x200F).unwrap_or('\0')),
            &format!("safe{}alm", char::from_u32(0x061C).unwrap_or('\0')),
            &format!("safe{}shy", char::from_u32(0x00AD).unwrap_or('\0')),
            &format!("safe{}mvs", char::from_u32(0x180E).unwrap_or('\0')),
            &format!("safe{}math", char::from_u32(0x2061).unwrap_or('\0')),
            &format!("safe{}math4", char::from_u32(0x2064).unwrap_or('\0')),
            &format!("safe{}annot", char::from_u32(0xFFF9).unwrap_or('\0')),
            &format!("safe{}annotend", char::from_u32(0xFFFB).unwrap_or('\0')),
            &format!("safe{}tag0", char::from_u32(0xE0000).unwrap_or('\0')),
            &format!("safe{}taga", char::from_u32(0xE0061).unwrap_or('\0')),
            &format!("safe{}tagend", char::from_u32(0xE007F).unwrap_or('\0')),
        ] {
            assert!(matches!(
                reject_executable_expression("banner", bad_text),
                Err(PolicyError::ForbiddenExecutableExpression(ref k)) if k == "banner"
            ));
        }

        // ResourceSchemaPin mechanism must match setting.mechanism and ownership_target must
        // obey canonical identifier grammar and round-trip cleanly.
        let mut rev_mech_mismatch = sample_revision()?;
        if let Some(pin) = rev_mech_mismatch
            .resource_pins
            .get_mut("munio.res.linux.sysctl")
        {
            pin.mechanism = ResourceMechanism::LinuxPamStack;
        }
        assert!(matches!(
            rev_mech_mismatch.validate(),
            Err(PolicyError::ResourceSchemaPinMismatch { ref reason, .. })
                if reason.contains("mechanism mismatch")
        ));

        let mut rev_target = sample_revision()?;
        if let Some(s) = rev_target.settings.get_mut("kernel.kptr_restrict") {
            s.ownership_target = Some("target.sysctl.kptr".to_owned());
        }
        let target_json = rev_target.to_canonical_json()?;
        let target_rt = PolicyRevision::from_json(&target_json)?;
        assert_eq!(
            target_rt
                .settings
                .get("kernel.kptr_restrict")
                .and_then(|s| s.ownership_target.as_deref()),
            Some("target.sysctl.kptr")
        );

        let mut rev_bad_target = sample_revision()?;
        if let Some(s) = rev_bad_target.settings.get_mut("kernel.kptr_restrict") {
            s.ownership_target = Some("bad target!".to_owned());
        }
        assert!(matches!(
            rev_bad_target.validate(),
            Err(PolicyError::InvalidIdentifier {
                field: "setting.ownership_target",
                ..
            })
        ));

        // Compliance mappings obey canonical set semantics: [a, b] and [b, a] produce identical
        // canonical JSON and content digests, while duplicates [a, b, a] fail closed.
        let mut rev_ab = sample_revision()?;
        let mut rev_ba = sample_revision()?;
        let mut rev_dup = sample_revision()?;
        if let Some(s) = rev_ab.settings.get_mut("kernel.kptr_restrict") {
            s.compliance_mappings = vec!["ctrl.a".to_owned(), "ctrl.b".to_owned()];
        }
        if let Some(s) = rev_ba.settings.get_mut("kernel.kptr_restrict") {
            s.compliance_mappings = vec!["ctrl.b".to_owned(), "ctrl.a".to_owned()];
        }
        if let Some(s) = rev_dup.settings.get_mut("kernel.kptr_restrict") {
            s.compliance_mappings = vec![
                "ctrl.a".to_owned(),
                "ctrl.b".to_owned(),
                "ctrl.a".to_owned(),
            ];
        }
        assert_eq!(rev_ab.to_canonical_json()?, rev_ba.to_canonical_json()?);
        assert_eq!(rev_ab.content_digest()?, rev_ba.content_digest()?);
        assert!(matches!(
            rev_dup.validate(),
            Err(PolicyError::InvalidDocument(_))
        ));
        Ok(())
    }

    #[test]
    fn reject_executable_expression_blocks_full_default_ignorable_and_cf_sets()
    -> Result<(), Box<dyn std::error::Error>> {
        // Every range boundary in DISALLOWED_FORMAT_AND_IGNORABLE_RANGES must be rejected, and
        // table invariants (strictly sorted, non-overlapping) must hold.
        for pair in DISALLOWED_FORMAT_AND_IGNORABLE_RANGES.windows(2) {
            assert!(pair[0].0 <= pair[0].1);
            assert!(pair[0].1 < pair[1].0);
        }
        for &(lo, hi) in DISALLOWED_FORMAT_AND_IGNORABLE_RANGES {
            for cp in [lo, hi] {
                let ch = char::from_u32(cp).ok_or("valid unicode scalar")?;
                let payload = format!("allow{ch}list");
                assert_eq!(
                    reject_executable_expression("net.banner", &payload),
                    Err(PolicyError::ForbiddenExecutableExpression(
                        "net.banner".to_owned()
                    ))
                );
            }
        }
        // Explicitly verify format/deprecated/ignorable points including U+206B, U+17B4..U+17B5,
        // U+FFF0..U+FFF8, U+0600..U+0605, U+06DD, U+070F, U+0890..U+0891, U+08E2, U+110BD, U+110CD.
        for cp in [
            0x0600_u32, 0x0605, 0x06DD, 0x070F, 0x0890, 0x0891, 0x08E2, 0x17B4, 0x17B5, 0x206A,
            0x206B, 0x206F, 0xFFF0, 0xFFF8, 0x110BD, 0x110CD, 0xE0FFF,
        ] {
            let ch = char::from_u32(cp).ok_or("valid unicode scalar")?;
            let payload = format!("allow{ch}list");
            assert_eq!(
                reject_executable_expression("net.banner", &payload),
                Err(PolicyError::ForbiddenExecutableExpression(
                    "net.banner".to_owned()
                ))
            );
        }
        assert!(reject_executable_expression("net.banner", "line1\n\tline2").is_ok());

        // Duplicate entries in string-set must be rejected rather than silently collapsed.
        let mut dup_map = BTreeMap::new();
        dup_map.insert(
            "kind".to_owned(),
            JsonValue::String("string-set".to_owned()),
        );
        dup_map.insert(
            "value".to_owned(),
            JsonValue::Array(vec![
                JsonValue::String("alpha".to_owned()),
                JsonValue::String("beta".to_owned()),
                JsonValue::String("alpha".to_owned()),
            ]),
        );
        assert!(matches!(
            PolicyValue::from_json_value("pkg.allowed", &JsonValue::Object(dup_map)),
            Err(PolicyError::InvalidDocument(ref msg)) if msg.contains("duplicate string-set")
        ));
        Ok(())
    }

    #[test]
    fn compute_partial_order_digest_commits_to_id_and_relation_matrix()
    -> Result<(), Box<dyn std::error::Error>> {
        let chain_a = PartialOrder::new(&[0b111, 0b110, 0b100])?;
        let chain_b = PartialOrder::new(&[0b001, 0b011, 0b111])?;
        let d_a1 = compute_partial_order_digest("tls.profile", &chain_a)?;
        let d_a2 = compute_partial_order_digest("tls.profile", &chain_a)?;
        let d_b = compute_partial_order_digest("tls.profile", &chain_b)?;
        let d_other_id = compute_partial_order_digest("tls.profile.alt", &chain_a)?;
        assert_eq!(d_a1, d_a2);
        assert_ne!(d_a1, d_b);
        assert_ne!(d_a1, d_other_id);
        assert!(matches!(
            compute_partial_order_digest("BAD PO", &chain_a),
            Err(PolicyError::InvalidIdentifier {
                field: "partial_order_id",
                ..
            })
        ));
        Ok(())
    }

    #[test]
    fn target_predicate_enforces_canonical_text_contract_and_prevents_ne_bypass()
    -> Result<(), Box<dyn std::error::Error>> {
        // Verify table invariants and boundary rejection.
        for pair in NON_CANONICAL_TEXT_RANGES.windows(2) {
            assert!(pair[0].0 <= pair[0].1);
            assert!(pair[0].1 < pair[1].0);
        }
        for &(lo, hi) in NON_CANONICAL_TEXT_RANGES {
            for cp in [lo, hi] {
                let ch = char::from_u32(cp).ok_or("valid unicode scalar")?;
                assert!(!is_canonical_target_text(&ch.to_string()));
            }
        }

        // Precomposed NFC letters and printable ASCII are canonical.
        assert!(is_canonical_target_text("host-01.prod"));
        assert!(is_canonical_target_text("Montréal"));
        assert!(is_canonical_target_text("München"));
        assert!(is_canonical_target_text("Ångström"));
        assert!(!is_canonical_target_text("bad\nline"));

        // Decomposed "e" + COMBINING ACUTE ACCENT (U+0301) and Angstrom singleton (U+212B) are
        // rejected as non-canonical.
        let decomposed = format!("Montre{}al", char::from_u32(0x0301).ok_or("U+0301")?);
        let angstrom_singleton = format!("{}ng", char::from_u32(0x212B).ok_or("U+212B")?);
        assert!(!is_canonical_target_text(&decomposed));
        assert!(!is_canonical_target_text(&angstrom_singleton));

        let schema = BTreeSet::from(["site.city".to_owned()]);
        // Non-canonical predicate literals fail validation in Eq, Ne, and In.
        for bad_pred in [
            TargetPredicate::Eq {
                attribute: "site.city".to_owned(),
                expected: AttributeValue::Text(decomposed.clone()),
            },
            TargetPredicate::Ne {
                attribute: "site.city".to_owned(),
                expected: AttributeValue::Text(angstrom_singleton.clone()),
            },
            TargetPredicate::In {
                attribute: "site.city".to_owned(),
                candidates: vec![
                    AttributeValue::Text("Montréal".to_owned()),
                    AttributeValue::Text(decomposed.clone()),
                ],
            },
        ] {
            assert!(matches!(
                bad_pred.validate(&schema),
                Err(PolicyError::InvalidPredicate(_))
            ));
        }

        // Observed non-canonical fact ("Montre\u{0301}al") against canonical predicate ("Montréal")
        // evaluates to TriBool::Unknown for Eq, Ne, and In so Ne exclusion NEVER authorizes
        // targeting on a canonically equivalent decomposed string.
        let mut decomposed_facts = BTreeMap::new();
        decomposed_facts.insert("site.city".to_owned(), AttributeValue::Text(decomposed));
        let eq_pred = TargetPredicate::Eq {
            attribute: "site.city".to_owned(),
            expected: AttributeValue::Text("Montréal".to_owned()),
        };
        let ne_pred = TargetPredicate::Ne {
            attribute: "site.city".to_owned(),
            expected: AttributeValue::Text("Montréal".to_owned()),
        };
        let in_pred = TargetPredicate::In {
            attribute: "site.city".to_owned(),
            candidates: vec![AttributeValue::Text("Montréal".to_owned())],
        };
        assert_eq!(
            eq_pred.evaluate(&schema, &decomposed_facts)?,
            TriBool::Unknown
        );
        let ne_outcome = ne_pred.evaluate(&schema, &decomposed_facts)?;
        assert_eq!(ne_outcome, TriBool::Unknown);
        assert!(!ne_outcome.authorizes_targeting());
        assert_eq!(
            in_pred.evaluate(&schema, &decomposed_facts)?,
            TriBool::Unknown
        );

        // Matching canonical fact works normally.
        let mut canonical_facts = BTreeMap::new();
        canonical_facts.insert(
            "site.city".to_owned(),
            AttributeValue::Text("Montréal".to_owned()),
        );
        assert_eq!(eq_pred.evaluate(&schema, &canonical_facts)?, TriBool::True);
        assert_eq!(ne_pred.evaluate(&schema, &canonical_facts)?, TriBool::False);
        assert_eq!(in_pred.evaluate(&schema, &canonical_facts)?, TriBool::True);

        // Regression coverage for ccc != 0 combining marks and Mc spacing marks that participate
        // in canonical composition (Greek ypogegrammeni U+0345, Oriya U+0B3E, Bengali U+09BE,
        // Sinhala U+0DCF): every one must be rejected as non-canonical so Ne cannot bypass.
        let greek_decomposed = format!(
            "{}{}",
            char::from_u32(0x03B1).ok_or("U+03B1")?,
            char::from_u32(0x0345).ok_or("U+0345")?
        );
        let greek_precomposed = char::from_u32(0x1FB3).ok_or("U+1FB3")?.to_string();
        assert!(is_canonical_target_text(&greek_precomposed));
        let oriya_split = format!(
            "{}{}",
            char::from_u32(0x0B47).ok_or("U+0B47")?,
            char::from_u32(0x0B3E).ok_or("U+0B3E")?
        );
        let bengali_split = format!(
            "{}{}",
            char::from_u32(0x09C7).ok_or("U+09C7")?,
            char::from_u32(0x09BE).ok_or("U+09BE")?
        );
        let sinhala_split = format!(
            "{}{}",
            char::from_u32(0x0DD9).ok_or("U+0DD9")?,
            char::from_u32(0x0DCF).ok_or("U+0DCF")?
        );
        for non_nfc in [
            &greek_decomposed,
            &oriya_split,
            &bengali_split,
            &sinhala_split,
        ] {
            assert!(!is_canonical_target_text(non_nfc));
            assert!(matches!(
                TargetPredicate::Eq {
                    attribute: "site.city".to_owned(),
                    expected: AttributeValue::Text(non_nfc.clone()),
                }
                .validate(&schema),
                Err(PolicyError::InvalidPredicate(_))
            ));
        }

        let mut greek_facts = BTreeMap::new();
        greek_facts.insert(
            "site.city".to_owned(),
            AttributeValue::Text(greek_decomposed),
        );
        let greek_eq = TargetPredicate::Eq {
            attribute: "site.city".to_owned(),
            expected: AttributeValue::Text(greek_precomposed.clone()),
        };
        let greek_ne = TargetPredicate::Ne {
            attribute: "site.city".to_owned(),
            expected: AttributeValue::Text(greek_precomposed.clone()),
        };
        let greek_in = TargetPredicate::In {
            attribute: "site.city".to_owned(),
            candidates: vec![AttributeValue::Text(greek_precomposed)],
        };
        assert_eq!(greek_eq.evaluate(&schema, &greek_facts)?, TriBool::Unknown);
        let greek_ne_out = greek_ne.evaluate(&schema, &greek_facts)?;
        assert_eq!(greek_ne_out, TriBool::Unknown);
        assert!(!greek_ne_out.authorizes_targeting());
        assert_eq!(greek_in.evaluate(&schema, &greek_facts)?, TriBool::Unknown);

        // Regression coverage for Unicode 17.0.0 Kirat Rai vowel signs (Lo, CCC=0, NFC-stable
        // individually, yet U+16D68 -> U+16D67 U+16D67, U+16D69 -> U+16D63 U+16D67, and
        // U+16D6A -> U+16D63 U+16D67 U+16D67 canonically decompose to sequences of other letters).
        let kr_e = char::from_u32(0x16D63).ok_or("U+16D63")?;
        let kr_ai_part = char::from_u32(0x16D67).ok_or("U+16D67")?;
        let kr_ai_composed = char::from_u32(0x16D68).ok_or("U+16D68")?.to_string();
        let kr_ai_decomposed = format!("{kr_ai_part}{kr_ai_part}");
        let kr_o_composed = char::from_u32(0x16D69).ok_or("U+16D69")?.to_string();
        let kr_o_decomposed = format!("{kr_e}{kr_ai_part}");
        let kr_au_composed = char::from_u32(0x16D6A).ok_or("U+16D6A")?.to_string();
        let kr_au_decomposed = format!("{kr_e}{kr_ai_part}{kr_ai_part}");
        for ambiguous in [
            &kr_ai_composed,
            &kr_ai_decomposed,
            &kr_o_composed,
            &kr_o_decomposed,
            &kr_au_composed,
            &kr_au_decomposed,
        ] {
            assert!(!is_canonical_target_text(ambiguous));
            assert!(matches!(
                TargetPredicate::Eq {
                    attribute: "site.city".to_owned(),
                    expected: AttributeValue::Text(ambiguous.clone()),
                }
                .validate(&schema),
                Err(PolicyError::InvalidPredicate(_))
            ));
            let mut kr_facts = BTreeMap::new();
            kr_facts.insert(
                "site.city".to_owned(),
                AttributeValue::Text(ambiguous.clone()),
            );
            assert_eq!(eq_pred.evaluate(&schema, &kr_facts)?, TriBool::Unknown);
            let kr_ne = ne_pred.evaluate(&schema, &kr_facts)?;
            assert_eq!(kr_ne, TriBool::Unknown);
            assert!(!kr_ne.authorizes_targeting());
            assert_eq!(in_pred.evaluate(&schema, &kr_facts)?, TriBool::Unknown);
        }

        // Duplicate critical_extensions entries in JSON must fail closed rather than collapsing.
        let base_rev = sample_revision()?;
        let base_json = mcj1::parse(&base_rev.to_canonical_json()?)?;
        let JsonValue::Object(mut dup_ext_obj) = base_json else {
            return Err("expected revision JSON object".into());
        };
        dup_ext_obj.insert(
            "critical_extensions".to_owned(),
            JsonValue::Array(vec![
                JsonValue::String("munio.policy.ext/x@1".to_owned()),
                JsonValue::String("munio.policy.ext/x@1".to_owned()),
            ]),
        );
        let dup_ext_raw = JsonValue::Object(dup_ext_obj).to_canonical_string()?;
        assert!(matches!(
            PolicyRevision::from_json(&dup_ext_raw),
            Err(PolicyError::InvalidDocument(ref msg))
                if msg.contains("duplicate critical extension")
        ));

        // Explicit lifecycle risk rank hierarchy (`MonitorOnly < AuditStage < AutoCorrect`).
        assert_eq!(PolicyLifecycleMode::MonitorOnly.risk_rank(), 0);
        assert_eq!(PolicyLifecycleMode::AuditStage.risk_rank(), 1);
        assert_eq!(PolicyLifecycleMode::AutoCorrect.risk_rank(), 2);
        assert!(PolicyLifecycleMode::MonitorOnly.within_ceiling(PolicyLifecycleMode::MonitorOnly));
        assert!(PolicyLifecycleMode::MonitorOnly.within_ceiling(PolicyLifecycleMode::AuditStage));
        assert!(PolicyLifecycleMode::MonitorOnly.within_ceiling(PolicyLifecycleMode::AutoCorrect));
        assert!(!PolicyLifecycleMode::AuditStage.within_ceiling(PolicyLifecycleMode::MonitorOnly));
        assert!(PolicyLifecycleMode::AuditStage.within_ceiling(PolicyLifecycleMode::AuditStage));
        assert!(PolicyLifecycleMode::AuditStage.within_ceiling(PolicyLifecycleMode::AutoCorrect));
        assert!(!PolicyLifecycleMode::AutoCorrect.within_ceiling(PolicyLifecycleMode::MonitorOnly));
        assert!(!PolicyLifecycleMode::AutoCorrect.within_ceiling(PolicyLifecycleMode::AuditStage));
        assert!(PolicyLifecycleMode::AutoCorrect.within_ceiling(PolicyLifecycleMode::AutoCorrect));
        Ok(())
    }

    #[test]
    fn target_predicate_to_json_value_enforces_exact_depth_node_and_in_list_bounds()
    -> Result<(), Box<dyn std::error::Error>> {
        let leaf = || TargetPredicate::Eq {
            attribute: "host.os".to_owned(),
            expected: AttributeValue::Text("linux".to_owned()),
        };

        // Depth boundary across And, Or, and Not: exact MAX_PREDICATE_DEPTH succeeds; +1 fails.
        for kind in ["and", "or", "not"] {
            let mut at_limit = leaf();
            for _ in 1..MAX_PREDICATE_DEPTH {
                at_limit = match kind {
                    "and" => TargetPredicate::And(vec![at_limit]),
                    "or" => TargetPredicate::Or(vec![at_limit]),
                    _ => TargetPredicate::Not(Box::new(at_limit)),
                };
            }
            assert!(at_limit.to_json_value().is_ok());

            let over_limit = match kind {
                "and" => TargetPredicate::And(vec![at_limit]),
                "or" => TargetPredicate::Or(vec![at_limit]),
                _ => TargetPredicate::Not(Box::new(at_limit)),
            };
            assert!(matches!(
                over_limit.to_json_value(),
                Err(PolicyError::InvalidPredicate(ref msg)) if msg.contains("depth")
            ));
        }

        // Total node count boundary: root And + (MAX_PREDICATE_NODES - 1) leaves == MAX_PREDICATE_NODES.
        let at_node_limit = TargetPredicate::And(vec![leaf(); MAX_PREDICATE_NODES - 1]);
        assert!(at_node_limit.to_json_value().is_ok());
        let over_node_limit = TargetPredicate::And(vec![leaf(); MAX_PREDICATE_NODES]);
        assert!(matches!(
            over_node_limit.to_json_value(),
            Err(PolicyError::InvalidPredicate(ref msg)) if msg.contains("node count")
        ));

        // `In` candidate list boundary: below limit, exact MAX_PREDICATE_IN_LIST, and +1.
        let below_in_limit = TargetPredicate::In {
            attribute: "host.os".to_owned(),
            candidates: vec![AttributeValue::Text("linux".to_owned())],
        };
        assert!(below_in_limit.to_json_value().is_ok());
        let at_in_limit = TargetPredicate::In {
            attribute: "host.os".to_owned(),
            candidates: (0..MAX_PREDICATE_IN_LIST)
                .map(|idx| AttributeValue::Int(idx as i64))
                .collect(),
        };
        assert!(at_in_limit.to_json_value().is_ok());
        let over_in_limit = TargetPredicate::In {
            attribute: "host.os".to_owned(),
            candidates: (0..=MAX_PREDICATE_IN_LIST)
                .map(|idx| AttributeValue::Int(idx as i64))
                .collect(),
        };
        assert!(matches!(
            over_in_limit.to_json_value(),
            Err(PolicyError::InvalidPredicate(ref msg)) if msg.contains("candidate count")
        ));
        Ok(())
    }
}
