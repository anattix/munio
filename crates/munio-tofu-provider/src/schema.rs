//! Provider configuration, resource/data-source schemas, and state secret-leakage guards.

use std::collections::{BTreeMap, BTreeSet};

use munio_contracts::digest::Sha256Digest;
use munio_contracts::ids::TenantId;
use munio_crypto::registry::CryptoProfile;

use crate::error::{AttributePath, DiagnosticCode, ProviderError};
use crate::protocol::DynamicValue;

/// Minimum allowed provider request timeout in seconds.
pub const MIN_TIMEOUT_SECONDS: u64 = 1;

/// Default provider request timeout in seconds.
pub const DEFAULT_TIMEOUT_SECONDS: u64 = 30;

/// Maximum allowed provider request timeout in seconds.
pub const MAX_TIMEOUT_SECONDS: u64 = 300;

/// Current schema version for all provider resources.
pub const CURRENT_RESOURCE_SCHEMA_VERSION: u64 = 1;

/// Allowed opaque URI schemes for `credential_source_ref`.
pub const ALLOWED_CREDENTIAL_REF_SCHEMES: [&str; 5] = [
    "env://",
    "file://",
    "openbao://",
    "os-keyring://",
    "spiffe://",
];

/// Attribute scalar or collection type in provider schemas.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AttributeType {
    /// UTF-8 string.
    String,
    /// Signed 64-bit integer.
    Int,
    /// Boolean.
    Bool,
    /// Ordered list of UTF-8 strings.
    ListOfString,
    /// String-keyed map of UTF-8 strings.
    MapOfString,
}

/// Schema definition of a single provider, resource, or data-source attribute.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttributeSchema {
    /// Attribute identifier.
    pub name: &'static str,
    /// Expected dynamic value type.
    pub attr_type: AttributeType,
    /// Whether the attribute must be supplied by the user.
    pub required: bool,
    /// Whether the attribute is optional in user configuration.
    pub optional: bool,
    /// Whether the provider computes this attribute when unset.
    pub computed: bool,
    /// Whether the attribute is marked sensitive in UI/logs.
    pub sensitive: bool,
    /// Whether changing this attribute forces resource replacement (new immutable revision).
    pub immutable: bool,
    /// Short human description.
    pub description: &'static str,
}

/// Update semantics of a managed resource family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ResourceMutability {
    /// Changes to immutable content create a new revision (replacement); in-place mutation is forbidden.
    ImmutableRevision,
    /// Pointer updates enforce optimistic compare-and-swap via `cas_version`.
    CompareAndSwapPointer,
    /// Mutable entity with compare-and-swap and approval-gated destructive prune.
    MutableCompareAndSwap,
}

/// All 8 normative OpenTofu resource families exposed by the Munio provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ResourceKind {
    /// Immutable desired-state policy revision (`munio_policy_revision`).
    PolicyRevision,
    /// Compare-and-swap assignment pointer (`munio_assignment`).
    Assignment,
    /// Patch or rollout campaign (`munio_campaign`).
    Campaign,
    /// Ring progression template (`munio_ring_template`).
    RingTemplate,
    /// Scheduled maintenance window (`munio_maintenance_window`).
    MaintenanceWindow,
    /// Self-service or principal entitlement (`munio_entitlement`).
    Entitlement,
    /// External connector binding storing only an opaque credential reference (`munio_connector_binding`).
    ConnectorBinding,
    /// Immutable OS/golden-image template revision (`munio_template_revision`).
    TemplateRevision,
}

impl ResourceKind {
    /// All supported resource kinds in canonical order.
    pub const ALL: [Self; 8] = [
        Self::PolicyRevision,
        Self::Assignment,
        Self::Campaign,
        Self::RingTemplate,
        Self::MaintenanceWindow,
        Self::Entitlement,
        Self::ConnectorBinding,
        Self::TemplateRevision,
    ];

    /// Canonical OpenTofu resource type name.
    #[must_use]
    pub const fn type_name(self) -> &'static str {
        match self {
            Self::PolicyRevision => "munio_policy_revision",
            Self::Assignment => "munio_assignment",
            Self::Campaign => "munio_campaign",
            Self::RingTemplate => "munio_ring_template",
            Self::MaintenanceWindow => "munio_maintenance_window",
            Self::Entitlement => "munio_entitlement",
            Self::ConnectorBinding => "munio_connector_binding",
            Self::TemplateRevision => "munio_template_revision",
        }
    }

    /// Parse a canonical OpenTofu resource type name.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "munio_policy_revision" => Some(Self::PolicyRevision),
            "munio_assignment" => Some(Self::Assignment),
            "munio_campaign" => Some(Self::Campaign),
            "munio_ring_template" => Some(Self::RingTemplate),
            "munio_maintenance_window" => Some(Self::MaintenanceWindow),
            "munio_entitlement" => Some(Self::Entitlement),
            "munio_connector_binding" => Some(Self::ConnectorBinding),
            "munio_template_revision" => Some(Self::TemplateRevision),
            _ => None,
        }
    }

    /// Mutability semantics for this resource kind.
    #[must_use]
    pub const fn mutability(self) -> ResourceMutability {
        match self {
            Self::PolicyRevision | Self::TemplateRevision => ResourceMutability::ImmutableRevision,
            Self::Assignment => ResourceMutability::CompareAndSwapPointer,
            Self::Campaign
            | Self::RingTemplate
            | Self::MaintenanceWindow
            | Self::Entitlement
            | Self::ConnectorBinding => ResourceMutability::MutableCompareAndSwap,
        }
    }

    /// Primary identifier attribute name in state.
    #[must_use]
    pub const fn id_attribute(self) -> &'static str {
        match self {
            Self::PolicyRevision | Self::TemplateRevision => "revision_id",
            Self::Assignment => "assignment_id",
            Self::Campaign => "campaign_id",
            Self::RingTemplate => "ring_template_id",
            Self::MaintenanceWindow => "window_id",
            Self::Entitlement => "entitlement_id",
            Self::ConnectorBinding => "binding_id",
        }
    }

    /// Whether destructive deletion requires an explicit pre-approved hardware quorum reference.
    #[must_use]
    pub const fn requires_approval_on_destroy(self) -> bool {
        matches!(
            self,
            Self::Assignment
                | Self::Campaign
                | Self::Entitlement
                | Self::ConnectorBinding
                | Self::PolicyRevision
                | Self::TemplateRevision
        )
    }
}

/// All 4 normative OpenTofu data sources exposed by the Munio provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DataSourceKind {
    /// Server capabilities and supported cryptographic profiles (`munio_capabilities`).
    Capabilities,
    /// Scoped fleet assets inventory query (`munio_assets`).
    Assets,
    /// Read-only plan inspection and fidelity summary (`munio_plan`).
    Plan,
    /// Signed evidence record query (`munio_evidence`).
    Evidence,
}

impl DataSourceKind {
    /// All supported data source kinds in canonical order.
    pub const ALL: [Self; 4] = [Self::Capabilities, Self::Assets, Self::Plan, Self::Evidence];

    /// Canonical OpenTofu data source type name.
    #[must_use]
    pub const fn type_name(self) -> &'static str {
        match self {
            Self::Capabilities => "munio_capabilities",
            Self::Assets => "munio_assets",
            Self::Plan => "munio_plan",
            Self::Evidence => "munio_evidence",
        }
    }

    /// Parse a canonical OpenTofu data source type name.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "munio_capabilities" => Some(Self::Capabilities),
            "munio_assets" => Some(Self::Assets),
            "munio_plan" => Some(Self::Plan),
            "munio_evidence" => Some(Self::Evidence),
            _ => None,
        }
    }
}

/// Resource schema specification returned by `GetProviderSchema`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceSchema {
    /// Canonical resource type name.
    pub type_name: &'static str,
    /// Current schema version.
    pub version: u64,
    /// Mutability model.
    pub mutability: ResourceMutability,
    /// Ordered attribute definitions.
    pub attributes: Vec<AttributeSchema>,
}

/// Data source schema specification returned by `GetProviderSchema`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataSourceSchema {
    /// Canonical data source type name.
    pub type_name: &'static str,
    /// Current schema version.
    pub version: u64,
    /// Ordered attribute definitions.
    pub attributes: Vec<AttributeSchema>,
}

/// Full provider schema returned by `GetProviderSchema`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderSchemaBundle {
    /// Provider block attributes.
    pub provider_attributes: Vec<AttributeSchema>,
    /// Managed resource schemas keyed by canonical type name.
    pub resource_schemas: BTreeMap<String, ResourceSchema>,
    /// Data source schemas keyed by canonical type name.
    pub data_source_schemas: BTreeMap<String, DataSourceSchema>,
}

const fn req_str(
    name: &'static str,
    immutable: bool,
    description: &'static str,
) -> AttributeSchema {
    AttributeSchema {
        name,
        attr_type: AttributeType::String,
        required: true,
        optional: false,
        computed: false,
        sensitive: false,
        immutable,
        description,
    }
}

const fn opt_str(
    name: &'static str,
    sensitive: bool,
    description: &'static str,
) -> AttributeSchema {
    AttributeSchema {
        name,
        attr_type: AttributeType::String,
        required: false,
        optional: true,
        computed: false,
        sensitive,
        immutable: false,
        description,
    }
}

const fn comp_str(name: &'static str, description: &'static str) -> AttributeSchema {
    AttributeSchema {
        name,
        attr_type: AttributeType::String,
        required: false,
        optional: false,
        computed: true,
        sensitive: false,
        immutable: false,
        description,
    }
}

const fn comp_int(name: &'static str, description: &'static str) -> AttributeSchema {
    AttributeSchema {
        name,
        attr_type: AttributeType::Int,
        required: false,
        optional: false,
        computed: true,
        sensitive: false,
        immutable: false,
        description,
    }
}

/// Build the provider block attribute schema.
#[must_use]
pub fn provider_config_schema() -> Vec<AttributeSchema> {
    vec![
        req_str("endpoint", false, "HTTPS URL of the Munio public API"),
        req_str(
            "credential_source_ref",
            false,
            "Opaque reference to an external credential source (never a raw secret)",
        ),
        req_str(
            "tenant_selector",
            false,
            "Canonical lowercase UUID selecting the target Munio tenant",
        ),
        AttributeSchema {
            name: "timeout_seconds",
            attr_type: AttributeType::Int,
            required: false,
            optional: true,
            computed: true,
            sensitive: false,
            immutable: false,
            description: "Bounded per-request timeout in seconds (1..=300)",
        },
        req_str(
            "server_identity_pin",
            false,
            "SHA-256 hex digest pinning the Munio server TLS identity",
        ),
        opt_str(
            "crypto_floor",
            false,
            "Minimum admitted cryptographic profile (hybrid-defense-in-depth or cnsa-2.0)",
        ),
    ]
}

/// Build the schema for a specific [`ResourceKind`].
#[must_use]
pub fn resource_schema(kind: ResourceKind) -> ResourceSchema {
    let attributes = match kind {
        ResourceKind::PolicyRevision => vec![
            req_str("name", true, "Logical policy name"),
            req_str(
                "policy_document_json",
                true,
                "Canonical desired-state policy JSON document",
            ),
            req_str("scope_id", true, "Target fleet scope identifier"),
            opt_str(
                "approval_ref",
                false,
                "Pre-approved hardware quorum reference for destructive prune",
            ),
            opt_str(
                "clinical_safety_clearance_ref",
                false,
                "Clinical safety clearance reference when targeting protected assets",
            ),
            comp_str("revision_id", "Server-assigned immutable revision ID"),
            comp_str(
                "content_digest",
                "SHA-256 digest of canonical policy content",
            ),
            comp_int("cas_version", "Monotonic revision sequence number"),
        ],
        ResourceKind::Assignment => vec![
            req_str(
                "scope_id",
                false,
                "Target scope receiving the policy assignment",
            ),
            req_str("policy_revision_id", false, "Assigned policy revision ID"),
            opt_str(
                "approval_ref",
                false,
                "Pre-approved hardware quorum reference for governed updates or destroy",
            ),
            opt_str(
                "clinical_safety_clearance_ref",
                false,
                "Clinical safety clearance reference when scope includes protected devices",
            ),
            comp_str("assignment_id", "Server-assigned assignment pointer ID"),
            comp_int("cas_version", "Compare-and-swap concurrency version"),
        ],
        ResourceKind::Campaign => vec![
            req_str("name", false, "Campaign name"),
            req_str("ring_template_id", false, "Ring progression template ID"),
            req_str("policy_revision_id", false, "Target policy revision ID"),
            opt_str(
                "approval_ref",
                false,
                "Pre-approved hardware quorum reference",
            ),
            opt_str(
                "clinical_safety_clearance_ref",
                false,
                "Clinical safety clearance reference",
            ),
            comp_str("campaign_id", "Server-assigned campaign ID"),
            comp_str("state", "Current campaign execution state"),
            comp_int("cas_version", "Compare-and-swap concurrency version"),
        ],
        ResourceKind::RingTemplate => vec![
            req_str("name", false, "Ring template name"),
            req_str(
                "rings_json",
                false,
                "Ordered ring topology JSON specification",
            ),
            AttributeSchema {
                name: "soak_seconds",
                attr_type: AttributeType::Int,
                required: true,
                optional: false,
                computed: false,
                sensitive: false,
                immutable: false,
                description: "Minimum soak duration between ring promotions in seconds",
            },
            comp_str("ring_template_id", "Server-assigned ring template ID"),
            comp_int("cas_version", "Compare-and-swap concurrency version"),
        ],
        ResourceKind::MaintenanceWindow => vec![
            req_str("name", false, "Maintenance window name"),
            req_str(
                "start_rfc3339",
                false,
                "Window start timestamp in RFC 3339 format",
            ),
            AttributeSchema {
                name: "duration_seconds",
                attr_type: AttributeType::Int,
                required: true,
                optional: false,
                computed: false,
                sensitive: false,
                immutable: false,
                description: "Positive maintenance window duration in seconds",
            },
            req_str("timezone", false, "IANA timezone identifier"),
            comp_str("window_id", "Server-assigned maintenance window ID"),
            comp_int("cas_version", "Compare-and-swap concurrency version"),
        ],
        ResourceKind::Entitlement => vec![
            req_str("principal_id", false, "Entitled principal identifier"),
            req_str("scope_id", false, "Target scope identifier"),
            req_str("package_id", false, "Entitled software package identifier"),
            opt_str(
                "approval_ref",
                false,
                "Pre-approved hardware quorum reference for governed entitlement actions",
            ),
            comp_str("entitlement_id", "Server-assigned entitlement ID"),
            comp_int("cas_version", "Compare-and-swap concurrency version"),
        ],
        ResourceKind::ConnectorBinding => vec![
            req_str("name", false, "Connector binding name"),
            req_str(
                "connector_kind",
                false,
                "Connector family (ssh, winrm, or agent)",
            ),
            req_str(
                "target_endpoint",
                false,
                "Target host or management endpoint",
            ),
            AttributeSchema {
                name: "credential_source_ref",
                attr_type: AttributeType::String,
                required: true,
                optional: false,
                computed: false,
                sensitive: true,
                immutable: false,
                description: "Opaque credential reference URI (never a raw secret value)",
            },
            opt_str(
                "approval_ref",
                false,
                "Pre-approved hardware quorum reference for binding lifecycle changes",
            ),
            comp_str("binding_id", "Server-assigned connector binding ID"),
            comp_int("cas_version", "Compare-and-swap concurrency version"),
        ],
        ResourceKind::TemplateRevision => vec![
            req_str("name", true, "Logical machine template name"),
            req_str(
                "template_manifest_json",
                true,
                "Canonical template manifest JSON document",
            ),
            req_str("target_os", true, "Target operating system family"),
            opt_str(
                "approval_ref",
                false,
                "Pre-approved hardware quorum reference for destructive prune",
            ),
            comp_str(
                "revision_id",
                "Server-assigned immutable template revision ID",
            ),
            comp_str(
                "content_digest",
                "SHA-256 digest of canonical template manifest",
            ),
            comp_int("cas_version", "Monotonic revision sequence number"),
        ],
    };

    ResourceSchema {
        type_name: kind.type_name(),
        version: CURRENT_RESOURCE_SCHEMA_VERSION,
        mutability: kind.mutability(),
        attributes,
    }
}

/// Build the schema for a specific [`DataSourceKind`].
#[must_use]
pub fn data_source_schema(kind: DataSourceKind) -> DataSourceSchema {
    let attributes = match kind {
        DataSourceKind::Capabilities => vec![
            comp_str("api_version", "Advertised Munio public API version"),
            comp_str(
                "active_crypto_profile",
                "Active negotiated cryptographic profile",
            ),
            AttributeSchema {
                name: "supported_features",
                attr_type: AttributeType::ListOfString,
                required: false,
                optional: false,
                computed: true,
                sensitive: false,
                immutable: false,
                description: "Advertised server capability tokens",
            },
        ],
        DataSourceKind::Assets => vec![
            opt_str("scope_id", false, "Optional scope filter"),
            opt_str(
                "os_family",
                false,
                "Optional operating system family filter",
            ),
            AttributeSchema {
                name: "asset_ids",
                attr_type: AttributeType::ListOfString,
                required: false,
                optional: false,
                computed: true,
                sensitive: false,
                immutable: false,
                description: "Matched asset identifiers within the configured tenant",
            },
            comp_int("total_count", "Total matched assets"),
        ],
        DataSourceKind::Plan => vec![
            req_str("plan_id", false, "Plan identifier to inspect"),
            comp_str("status", "Plan approval and readiness status"),
            comp_str("fidelity", "Declared simulation fidelity tier"),
            comp_str("plan_digest", "Canonical SHA-512 or SHA-256 plan digest"),
        ],
        DataSourceKind::Evidence => vec![
            req_str("record_id", false, "Signed evidence record identifier"),
            comp_str("schema_version", "Munio evidence schema version"),
            comp_str("profile", "Evidence profile discriminator"),
            comp_str("content_digest", "Digest of the signed evidence envelope"),
        ],
    };

    DataSourceSchema {
        type_name: kind.type_name(),
        version: CURRENT_RESOURCE_SCHEMA_VERSION,
        attributes,
    }
}

/// Build the complete [`ProviderSchemaBundle`] advertised by `GetProviderSchema`.
#[must_use]
pub fn build_provider_schema_bundle() -> ProviderSchemaBundle {
    let mut resource_schemas = BTreeMap::new();
    for kind in ResourceKind::ALL {
        resource_schemas.insert(kind.type_name().to_owned(), resource_schema(kind));
    }
    let mut data_source_schemas = BTreeMap::new();
    for kind in DataSourceKind::ALL {
        data_source_schemas.insert(kind.type_name().to_owned(), data_source_schema(kind));
    }
    ProviderSchemaBundle {
        provider_attributes: provider_config_schema(),
        resource_schemas,
        data_source_schemas,
    }
}

/// Validated provider runtime configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderConfig {
    /// HTTPS public API endpoint URL.
    pub endpoint: String,
    /// Opaque credential source reference URI (never a raw secret).
    pub credential_source_ref: String,
    /// Selected tenant UUID.
    pub tenant_selector: TenantId,
    /// Bounded request timeout in seconds (`1..=300`).
    pub timeout_seconds: u64,
    /// Pinned server TLS identity SHA-256 digest.
    pub server_identity_pin: Sha256Digest,
    /// Enforced cryptographic profile floor.
    pub crypto_floor: CryptoProfile,
}

impl ProviderConfig {
    /// Parse and strictly validate provider configuration from a `DynamicValue::Map`.
    ///
    /// # Errors
    ///
    /// Returns [`ProviderError`] if any required attribute is missing, the endpoint is not HTTPS,
    /// the credential reference is not an admitted opaque URI scheme, the tenant UUID or server
    /// identity pin is invalid, timeout is out of bounds, the cryptographic floor is unknown, or
    /// any raw secret material is present.
    pub fn from_dynamic_value(value: &DynamicValue) -> Result<Self, ProviderError> {
        validate_state_free_of_raw_secrets(value, &AttributePath::root())?;
        let map = value.as_map().ok_or_else(|| ProviderError::Validation {
            code: DiagnosticCode::InvalidConfig,
            message: "provider configuration must be an object map".to_owned(),
            attribute: AttributePath::root(),
        })?;

        let allowed_keys: BTreeSet<&str> = provider_config_schema()
            .into_iter()
            .map(|a| a.name)
            .collect();
        for key in map.keys() {
            if !allowed_keys.contains(key.as_str()) {
                return Err(ProviderError::Validation {
                    code: DiagnosticCode::InvalidConfig,
                    message: format!("unknown provider configuration attribute '{key}'"),
                    attribute: AttributePath::attribute(key),
                });
            }
        }

        let endpoint_raw = required_string(map, "endpoint", DiagnosticCode::InvalidConfig)?;
        validate_https_endpoint(endpoint_raw)?;

        let cred_ref =
            required_string(map, "credential_source_ref", DiagnosticCode::InvalidConfig)?;
        validate_credential_source_ref(
            cred_ref,
            &AttributePath::attribute("credential_source_ref"),
        )?;

        let tenant_raw = required_string(map, "tenant_selector", DiagnosticCode::InvalidConfig)?;
        let tenant_selector =
            TenantId::parse(tenant_raw).map_err(|_| ProviderError::Validation {
                code: DiagnosticCode::InvalidConfig,
                message: "tenant_selector must be a canonical lowercase UUID".to_owned(),
                attribute: AttributePath::attribute("tenant_selector"),
            })?;

        let timeout_seconds = match map.get("timeout_seconds") {
            None | Some(DynamicValue::Null) => DEFAULT_TIMEOUT_SECONDS,
            Some(DynamicValue::Int(raw)) => {
                let parsed = u64::try_from(*raw).map_err(|_| ProviderError::Validation {
                    code: DiagnosticCode::InvalidConfig,
                    message: "timeout_seconds must be between 1 and 300".to_owned(),
                    attribute: AttributePath::attribute("timeout_seconds"),
                })?;
                if !(MIN_TIMEOUT_SECONDS..=MAX_TIMEOUT_SECONDS).contains(&parsed) {
                    return Err(ProviderError::Validation {
                        code: DiagnosticCode::InvalidConfig,
                        message: "timeout_seconds must be between 1 and 300".to_owned(),
                        attribute: AttributePath::attribute("timeout_seconds"),
                    });
                }
                parsed
            }
            Some(_) => {
                return Err(ProviderError::Validation {
                    code: DiagnosticCode::InvalidConfig,
                    message: "timeout_seconds must be an integer".to_owned(),
                    attribute: AttributePath::attribute("timeout_seconds"),
                });
            }
        };

        let pin_raw = required_string(map, "server_identity_pin", DiagnosticCode::TlsRequired)?;
        let server_identity_pin =
            Sha256Digest::from_hex(pin_raw).map_err(|_| ProviderError::Validation {
                code: DiagnosticCode::TlsRequired,
                message: "server_identity_pin must be a 64-character lowercase SHA-256 hex digest"
                    .to_owned(),
                attribute: AttributePath::attribute("server_identity_pin"),
            })?;

        let crypto_floor = match map.get("crypto_floor") {
            None | Some(DynamicValue::Null) => CryptoProfile::HybridDefenseInDepth,
            Some(DynamicValue::String(raw)) => {
                CryptoProfile::parse(raw).ok_or_else(|| ProviderError::Validation {
                    code: DiagnosticCode::CryptoFloorRefused,
                    message: "crypto_floor must be 'hybrid-defense-in-depth' or 'cnsa-2.0'"
                        .to_owned(),
                    attribute: AttributePath::attribute("crypto_floor"),
                })?
            }
            Some(_) => {
                return Err(ProviderError::Validation {
                    code: DiagnosticCode::CryptoFloorRefused,
                    message: "crypto_floor must be a string".to_owned(),
                    attribute: AttributePath::attribute("crypto_floor"),
                });
            }
        };

        Ok(Self {
            endpoint: endpoint_raw.to_owned(),
            credential_source_ref: cred_ref.to_owned(),
            tenant_selector,
            timeout_seconds,
            server_identity_pin,
            crypto_floor,
        })
    }
}

fn required_string<'a>(
    map: &'a BTreeMap<String, DynamicValue>,
    key: &str,
    code: DiagnosticCode,
) -> Result<&'a str, ProviderError> {
    match map.get(key) {
        Some(DynamicValue::String(s)) if !s.trim().is_empty() => Ok(s.as_str()),
        _ => Err(ProviderError::Validation {
            code,
            message: format!("attribute '{key}' is required and must be a non-empty string"),
            attribute: AttributePath::attribute(key),
        }),
    }
}

/// Validate that an API endpoint uses HTTPS with a non-empty host and no embedded credentials.
///
/// # Errors
///
/// Returns [`ProviderError::Validation`] with [`DiagnosticCode::TlsRequired`] or
/// [`DiagnosticCode::InvalidConfig`] when the URL violates endpoint invariants.
pub fn validate_https_endpoint(raw: &str) -> Result<(), ProviderError> {
    let Some(rest) = raw.strip_prefix("https://") else {
        return Err(ProviderError::Validation {
            code: DiagnosticCode::TlsRequired,
            message: "endpoint must use https:// (plaintext http is forbidden)".to_owned(),
            attribute: AttributePath::attribute("endpoint"),
        });
    };
    if rest.is_empty()
        || raw
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(ProviderError::Validation {
            code: DiagnosticCode::InvalidConfig,
            message: "endpoint must contain a valid host without whitespace or control bytes"
                .to_owned(),
            attribute: AttributePath::attribute("endpoint"),
        });
    }
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(ProviderError::Validation {
            code: DiagnosticCode::InvalidConfig,
            message: "endpoint authority must be non-empty and must not embed userinfo credentials"
                .to_owned(),
            attribute: AttributePath::attribute("endpoint"),
        });
    }
    Ok(())
}

/// Validate that `credential_source_ref` uses an admitted opaque reference scheme and never carries
/// raw secret material.
///
/// # Errors
///
/// Returns [`ProviderError::SecretInState`] if the reference omits an admitted URI scheme, has an
/// empty target, contains whitespace/control bytes, or looks like a raw credential/PEM key.
pub fn validate_credential_source_ref(
    raw: &str,
    attribute: &AttributePath,
) -> Result<(), ProviderError> {
    validate_credential_source_ref_bytes(raw.as_bytes()).map_err(|reason| {
        ProviderError::SecretInState {
            attribute: attribute.clone(),
            reason,
        }
    })
}

fn validate_credential_source_ref_bytes(raw: &[u8]) -> Result<(), &'static str> {
    let mut matched_rest: Option<&[u8]> = None;
    for scheme in ALLOWED_CREDENTIAL_REF_SCHEMES {
        if let Some(rest) = raw.strip_prefix(scheme.as_bytes()) {
            matched_rest = Some(rest);
            break;
        }
    }
    let Some(rest) = matched_rest else {
        return Err(
            "credential_source_ref must use an opaque reference URI (env://, file://, openbao://, os-keyring://, or spiffe://), never a raw secret",
        );
    };
    if rest.is_empty()
        || raw
            .iter()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        || looks_like_raw_secret_bytes(raw)
    {
        return Err(
            "credential_source_ref target must be a clean non-empty reference without embedded secret material",
        );
    }
    Ok(())
}

/// Forbidden attribute key names or suffixes that indicate raw secret/key material in state.
const FORBIDDEN_SECRET_KEY_TOKENS: [&str; 13] = [
    "raw_secret",
    "recovery_key",
    "private_key",
    "signing_key",
    "decrypted_secret",
    "password",
    "client_secret",
    "access_token",
    "refresh_token",
    "bearer_token",
    "api_token",
    "api_key",
    "secret_value",
];

fn eq_ascii_lower(candidate: &[u8], expected_lower: &[u8]) -> bool {
    if candidate.len() != expected_lower.len() {
        return false;
    }
    for i in 0..expected_lower.len() {
        if candidate[i].to_ascii_lowercase() != expected_lower[i] {
            return false;
        }
    }
    true
}

fn contains_ascii_lower(haystack: &[u8], needle_lower: &[u8]) -> bool {
    if needle_lower.is_empty() || needle_lower.len() > haystack.len() {
        return false;
    }
    let last_start = haystack.len() - needle_lower.len();
    for i in 0..=last_start {
        if eq_ascii_lower(&haystack[i..i + needle_lower.len()], needle_lower) {
            return true;
        }
    }
    false
}

/// Return `true` when an attribute key name denotes forbidden raw secret or key material.
#[must_use]
pub fn is_forbidden_secret_key_name(key: &str) -> bool {
    is_forbidden_secret_key_bytes(key.as_bytes())
}

fn is_forbidden_secret_key_bytes(key_bytes: &[u8]) -> bool {
    for forbidden in FORBIDDEN_SECRET_KEY_TOKENS {
        let fb = forbidden.as_bytes();
        if eq_ascii_lower(key_bytes, fb) {
            return true;
        }
        if let Some(prefix_len) = key_bytes.len().checked_sub(fb.len())
            && prefix_len > 0
            && key_bytes[prefix_len - 1] == b'_'
            && eq_ascii_lower(&key_bytes[prefix_len..], fb)
        {
            return true;
        }
    }
    false
}

/// Return `true` when a string value carries recognizable raw private-key, recovery-key, or bearer
/// secret material.
#[must_use]
pub fn looks_like_raw_secret_value(value: &str) -> bool {
    looks_like_raw_secret_bytes(value.as_bytes())
}

fn looks_like_raw_secret_bytes(bytes: &[u8]) -> bool {
    (bytes.len() >= 7 && eq_ascii_lower(&bytes[..7], b"bearer "))
        || contains_ascii_lower(bytes, b"-----begin")
        || contains_ascii_lower(bytes, b"munio-rec-")
        || contains_ascii_lower(bytes, b"munio-sk-")
        || contains_ascii_lower(bytes, b"age-secret-key-")
        || contains_ascii_lower(bytes, b"ed25519-priv-")
        || contains_ascii_lower(bytes, b"ml-dsa-priv-")
}

/// Recursively inspect a `DynamicValue` and fail closed if any attribute name or string value
/// contains raw recovery keys, private keys, signing credentials, or decrypted secrets.
///
/// # Errors
///
/// Returns [`ProviderError::SecretInState`] on the first offending path.
pub fn validate_state_free_of_raw_secrets(
    value: &DynamicValue,
    path: &AttributePath,
) -> Result<(), ProviderError> {
    match value {
        DynamicValue::Null
        | DynamicValue::Unknown
        | DynamicValue::Bool(_)
        | DynamicValue::Int(_) => Ok(()),
        DynamicValue::String(s) => {
            if looks_like_raw_secret_value(s) {
                return Err(ProviderError::SecretInState {
                    attribute: path.clone(),
                    reason: "raw private key, recovery key, or bearer secret material cannot be stored in OpenTofu state",
                });
            }
            Ok(())
        }
        DynamicValue::List(items) => {
            for (idx, item) in items.iter().enumerate() {
                let step_idx = i64::try_from(idx).unwrap_or(i64::MAX);
                validate_state_free_of_raw_secrets(item, &path.clone().with_key_int(step_idx))?;
            }
            Ok(())
        }
        DynamicValue::Map(entries) => {
            for (k, v) in entries {
                let child_path = path.clone().with_attribute(k);
                if is_forbidden_secret_key_name(k) {
                    return Err(ProviderError::SecretInState {
                        attribute: child_path,
                        reason: "attribute name indicates raw secret or key material forbidden in OpenTofu state",
                    });
                }
                if k == "credential_source_ref"
                    && let DynamicValue::String(ref_str) = v
                {
                    validate_credential_source_ref(ref_str, &child_path)?;
                }
                validate_state_free_of_raw_secrets(v, &child_path)?;
            }
            Ok(())
        }
    }
}

/// Validate a resource or data-source configuration map against its declared attribute schema.
///
/// # Errors
///
/// Returns [`ProviderError`] if unknown attributes are supplied, required non-computed attributes
/// are missing, attribute types mismatch, or raw secrets are detected.
pub fn validate_attributes_against_schema(
    attributes: &[AttributeSchema],
    value: &DynamicValue,
    allow_unknown: bool,
) -> Result<(), ProviderError> {
    validate_state_free_of_raw_secrets(value, &AttributePath::root())?;
    let map = value.as_map().ok_or_else(|| ProviderError::Validation {
        code: DiagnosticCode::InvalidAttribute,
        message: "configuration must be an object map".to_owned(),
        attribute: AttributePath::root(),
    })?;

    let mut by_name = BTreeMap::new();
    for attr in attributes {
        by_name.insert(attr.name, attr);
    }

    for (key, val) in map {
        let Some(schema) = by_name.get(key.as_str()) else {
            return Err(ProviderError::Validation {
                code: DiagnosticCode::InvalidAttribute,
                message: format!("unknown attribute '{key}'"),
                attribute: AttributePath::attribute(key),
            });
        };
        if val.is_unknown() {
            if allow_unknown {
                continue;
            }
            return Err(ProviderError::Validation {
                code: DiagnosticCode::InvalidAttribute,
                message: format!("attribute '{key}' cannot be unknown during apply"),
                attribute: AttributePath::attribute(key),
            });
        }
        if val.is_null() {
            if schema.required {
                return Err(ProviderError::Validation {
                    code: DiagnosticCode::InvalidAttribute,
                    message: format!("required attribute '{key}' cannot be null"),
                    attribute: AttributePath::attribute(key),
                });
            }
            continue;
        }
        validate_attribute_type(schema, val)?;
    }

    for attr in attributes {
        if attr.required {
            match map.get(attr.name) {
                None | Some(DynamicValue::Null) => {
                    return Err(ProviderError::Validation {
                        code: DiagnosticCode::InvalidAttribute,
                        message: format!("missing required attribute '{}'", attr.name),
                        attribute: AttributePath::attribute(attr.name),
                    });
                }
                Some(_) => {}
            }
        }
    }

    Ok(())
}

fn validate_attribute_type(
    schema: &AttributeSchema,
    val: &DynamicValue,
) -> Result<(), ProviderError> {
    let ok = match schema.attr_type {
        AttributeType::String => matches!(val, DynamicValue::String(s) if !s.is_empty()),
        AttributeType::Int => matches!(val, DynamicValue::Int(v) if *v >= 0),
        AttributeType::Bool => matches!(val, DynamicValue::Bool(_)),
        AttributeType::ListOfString => matches!(
            val,
            DynamicValue::List(items)
                if items
                    .iter()
                    .all(|item| matches!(item, DynamicValue::String(_)))
        ),
        AttributeType::MapOfString => matches!(
            val,
            DynamicValue::Map(entries)
                if entries
                    .values()
                    .all(|v| matches!(v, DynamicValue::String(_)))
        ),
    };
    if !ok {
        return Err(ProviderError::Validation {
            code: DiagnosticCode::InvalidAttribute,
            message: format!(
                "attribute '{}' does not satisfy required type or non-empty constraint",
                schema.name
            ),
            attribute: AttributePath::attribute(schema.name),
        });
    }
    Ok(())
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    fn check_credential_ref_case<const N: usize, const M: usize>(
        prefix: &[u8; N],
        tail_byte: u8,
        scheme_admitted: bool,
        clean_tail: bool,
    ) {
        assert!(validate_credential_source_ref_bytes(prefix).is_err());
        let mut with_tail = [0u8; M];
        with_tail[..N].copy_from_slice(prefix);
        with_tail[N] = tail_byte;
        let res = validate_credential_source_ref_bytes(&with_tail);
        if scheme_admitted && clean_tail {
            assert!(res.is_ok());
        } else {
            assert!(res.is_err());
        }
    }

    #[kani::proof]
    #[kani::unwind(18)]
    #[kani::solver(cadical)]
    fn kani_credential_ref_requires_admitted_scheme_and_clean_target() {
        let case_idx: u8 = kani::any();
        kani::assume(case_idx < 7);
        let tail_byte: u8 = kani::any();
        kani::assume(tail_byte.is_ascii());
        let clean_tail = !tail_byte.is_ascii_control() && !tail_byte.is_ascii_whitespace();
        let scheme_admitted = case_idx < 5;

        kani::cover!(scheme_admitted && clean_tail);
        kani::cover!(scheme_admitted && !clean_tail);
        kani::cover!(!scheme_admitted && clean_tail);

        match case_idx {
            0 => check_credential_ref_case::<6, 7>(b"env://", tail_byte, true, clean_tail),
            1 => check_credential_ref_case::<7, 8>(b"file://", tail_byte, true, clean_tail),
            2 => check_credential_ref_case::<10, 11>(b"openbao://", tail_byte, true, clean_tail),
            3 => check_credential_ref_case::<13, 14>(b"os-keyring://", tail_byte, true, clean_tail),
            4 => check_credential_ref_case::<9, 10>(b"spiffe://", tail_byte, true, clean_tail),
            5 => check_credential_ref_case::<6, 7>(b"raw://", tail_byte, false, clean_tail),
            _ => check_credential_ref_case::<7, 8>(b"Bearer ", tail_byte, false, clean_tail),
        }
    }

    #[kani::proof]
    #[kani::unwind(24)]
    #[kani::solver(cadical)]
    fn kani_forbidden_secret_key_classifier_is_case_insensitive() {
        let idx: u8 = kani::any();
        kani::assume(idx < 13);
        let upper: bool = kani::any();
        kani::cover!(upper);
        kani::cover!(!upper);

        let mut raw = [0u8; 16];
        let len: usize = match idx {
            0 => {
                raw[..10].copy_from_slice(b"raw_secret");
                10
            }
            1 => {
                raw[..12].copy_from_slice(b"recovery_key");
                12
            }
            2 => {
                raw[..11].copy_from_slice(b"private_key");
                11
            }
            3 => {
                raw[..11].copy_from_slice(b"signing_key");
                11
            }
            4 => {
                raw[..16].copy_from_slice(b"decrypted_secret");
                16
            }
            5 => {
                raw[..8].copy_from_slice(b"password");
                8
            }
            6 => {
                raw[..13].copy_from_slice(b"client_secret");
                13
            }
            7 => {
                raw[..12].copy_from_slice(b"access_token");
                12
            }
            8 => {
                raw[..13].copy_from_slice(b"refresh_token");
                13
            }
            9 => {
                raw[..12].copy_from_slice(b"bearer_token");
                12
            }
            10 => {
                raw[..9].copy_from_slice(b"api_token");
                9
            }
            11 => {
                raw[..7].copy_from_slice(b"api_key");
                7
            }
            _ => {
                raw[..12].copy_from_slice(b"secret_value");
                12
            }
        };
        let mut prefixed = [0u8; 24];
        prefixed[..2].copy_from_slice(b"x_");
        if upper {
            prefixed[0] = b'X';
        }
        let mut j = 0usize;
        while j < len {
            let b = if upper {
                raw[j].to_ascii_uppercase()
            } else {
                raw[j]
            };
            raw[j] = b;
            prefixed[2 + j] = b;
            j += 1;
        }
        assert!(is_forbidden_secret_key_bytes(&raw[..len]));
        assert!(is_forbidden_secret_key_bytes(&prefixed[..2 + len]));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_provider_config_map() -> BTreeMap<String, DynamicValue> {
        let mut m = BTreeMap::new();
        m.insert(
            "endpoint".to_owned(),
            DynamicValue::String("https://api.munio.example".to_owned()),
        );
        m.insert(
            "credential_source_ref".to_owned(),
            DynamicValue::String("openbao://kv/munio/provider".to_owned()),
        );
        m.insert(
            "tenant_selector".to_owned(),
            DynamicValue::String("11111111-2222-4333-8444-555555555555".to_owned()),
        );
        m.insert(
            "server_identity_pin".to_owned(),
            DynamicValue::String(
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_owned(),
            ),
        );
        m
    }

    #[test]
    fn schema_bundle_exposes_all_resources_and_data_sources() {
        let bundle = build_provider_schema_bundle();
        assert_eq!(bundle.provider_attributes.len(), 6);
        assert_eq!(bundle.resource_schemas.len(), 8);
        assert_eq!(bundle.data_source_schemas.len(), 4);

        for kind in ResourceKind::ALL {
            assert_eq!(ResourceKind::parse(kind.type_name()), Some(kind));
            assert!(bundle.resource_schemas.contains_key(kind.type_name()));
            assert!(!kind.id_attribute().is_empty());
        }
        assert_eq!(ResourceKind::parse("munio_unknown"), None);
        assert_eq!(
            ResourceKind::PolicyRevision.mutability(),
            ResourceMutability::ImmutableRevision
        );
        assert_eq!(
            ResourceKind::TemplateRevision.mutability(),
            ResourceMutability::ImmutableRevision
        );
        assert_eq!(
            ResourceKind::Assignment.mutability(),
            ResourceMutability::CompareAndSwapPointer
        );
        assert_eq!(
            ResourceKind::Campaign.mutability(),
            ResourceMutability::MutableCompareAndSwap
        );
        assert!(ResourceKind::Assignment.requires_approval_on_destroy());
        assert!(!ResourceKind::MaintenanceWindow.requires_approval_on_destroy());

        for ds in DataSourceKind::ALL {
            assert_eq!(DataSourceKind::parse(ds.type_name()), Some(ds));
            assert!(bundle.data_source_schemas.contains_key(ds.type_name()));
        }
        assert_eq!(DataSourceKind::parse("munio_unknown"), None);
    }

    #[test]
    fn provider_config_validates_all_fields_and_fails_closed() -> Result<(), ProviderError> {
        let map = valid_provider_config_map();
        let cfg = ProviderConfig::from_dynamic_value(&DynamicValue::Map(map.clone()))?;
        assert_eq!(cfg.timeout_seconds, DEFAULT_TIMEOUT_SECONDS);
        assert_eq!(cfg.crypto_floor, CryptoProfile::HybridDefenseInDepth);

        let mut cnsa = map.clone();
        cnsa.insert("timeout_seconds".to_owned(), DynamicValue::Int(120));
        cnsa.insert(
            "crypto_floor".to_owned(),
            DynamicValue::String("cnsa-2.0".to_owned()),
        );
        let cfg2 = ProviderConfig::from_dynamic_value(&DynamicValue::Map(cnsa))?;
        assert_eq!(cfg2.timeout_seconds, 120);
        assert_eq!(cfg2.crypto_floor, CryptoProfile::Cnsa2_0);

        // Non-map rejected.
        assert!(ProviderConfig::from_dynamic_value(&DynamicValue::Null).is_err());

        // Unknown attribute rejected.
        let mut unknown = map.clone();
        unknown.insert("extra".to_owned(), DynamicValue::Bool(true));
        assert!(ProviderConfig::from_dynamic_value(&DynamicValue::Map(unknown)).is_err());

        // HTTP, empty authority, userinfo, and whitespace endpoints rejected.
        for bad_ep in [
            "http://api.munio.example",
            "https://",
            "https:///path",
            "https://user:pass@api.munio.example",
            "https://api.munio.example/a b",
        ] {
            let mut m = map.clone();
            m.insert(
                "endpoint".to_owned(),
                DynamicValue::String(bad_ep.to_owned()),
            );
            assert!(ProviderConfig::from_dynamic_value(&DynamicValue::Map(m)).is_err());
        }

        // Raw secret in credential_source_ref rejected; all 5 admitted schemes accepted.
        for good_ref in [
            "env://MUNIO_TOKEN",
            "file:///run/secrets/munio",
            "openbao://kv/munio",
            "os-keyring://munio/default",
            "spiffe://munio.example/ns/prod/sa/tofu",
        ] {
            let mut m = map.clone();
            m.insert(
                "credential_source_ref".to_owned(),
                DynamicValue::String(good_ref.to_owned()),
            );
            assert!(ProviderConfig::from_dynamic_value(&DynamicValue::Map(m)).is_ok());
        }
        for bad_ref in [
            "raw-secret-token",
            "env://",
            "env://bad space",
            "openbao://munio-sk-leaked",
        ] {
            let mut m = map.clone();
            m.insert(
                "credential_source_ref".to_owned(),
                DynamicValue::String(bad_ref.to_owned()),
            );
            assert!(matches!(
                ProviderConfig::from_dynamic_value(&DynamicValue::Map(m)),
                Err(ProviderError::SecretInState { .. })
            ));
        }

        // Invalid tenant, timeout bounds/type, pin, and crypto_floor rejected.
        let mut bad_tenant = map.clone();
        bad_tenant.insert(
            "tenant_selector".to_owned(),
            DynamicValue::String("not-a-uuid".to_owned()),
        );
        assert!(ProviderConfig::from_dynamic_value(&DynamicValue::Map(bad_tenant)).is_err());

        for bad_timeout in [
            DynamicValue::Int(-1),
            DynamicValue::Int(0),
            DynamicValue::Int(301),
            DynamicValue::String("30".to_owned()),
        ] {
            let mut m = map.clone();
            m.insert("timeout_seconds".to_owned(), bad_timeout);
            assert!(ProviderConfig::from_dynamic_value(&DynamicValue::Map(m)).is_err());
        }

        let mut bad_pin = map.clone();
        bad_pin.insert(
            "server_identity_pin".to_owned(),
            DynamicValue::String("deadbeef".to_owned()),
        );
        assert!(ProviderConfig::from_dynamic_value(&DynamicValue::Map(bad_pin)).is_err());

        for bad_floor in [
            DynamicValue::String("legacy-sha1".to_owned()),
            DynamicValue::Int(1),
        ] {
            let mut m = map.clone();
            m.insert("crypto_floor".to_owned(), bad_floor);
            assert!(ProviderConfig::from_dynamic_value(&DynamicValue::Map(m)).is_err());
        }

        Ok(())
    }

    #[test]
    fn secret_guard_rejects_raw_keys_and_secret_attribute_names() {
        for key in FORBIDDEN_SECRET_KEY_TOKENS {
            let mut m = BTreeMap::new();
            m.insert(
                key.to_owned(),
                DynamicValue::String("placeholder".to_owned()),
            );
            assert!(matches!(
                validate_state_free_of_raw_secrets(&DynamicValue::Map(m), &AttributePath::root()),
                Err(ProviderError::SecretInState { .. })
            ));
        }
        assert!(!is_forbidden_secret_key_name("credential_source_ref"));

        for secret_val in [
            "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----",
            "Bearer eyJhbGciOi",
            "munio-rec-0001",
            "munio-sk-0001",
            "age-secret-key-1xyz",
            "ed25519-priv-abc",
            "ml-dsa-priv-xyz",
        ] {
            let list = DynamicValue::List(vec![DynamicValue::String(secret_val.to_owned())]);
            assert!(matches!(
                validate_state_free_of_raw_secrets(&list, &AttributePath::root()),
                Err(ProviderError::SecretInState { .. })
            ));
        }
    }

    #[test]
    fn attribute_schema_validation_enforces_required_types_and_unknown_policy()
    -> Result<(), ProviderError> {
        let schema = resource_schema(ResourceKind::RingTemplate);
        let mut cfg = BTreeMap::new();
        cfg.insert(
            "name".to_owned(),
            DynamicValue::String("prod-rings".to_owned()),
        );
        cfg.insert(
            "rings_json".to_owned(),
            DynamicValue::String("{\"rings\":[{\"name\":\"canary\"}]}".to_owned()),
        );
        cfg.insert("soak_seconds".to_owned(), DynamicValue::Int(600));
        validate_attributes_against_schema(
            &schema.attributes,
            &DynamicValue::Map(cfg.clone()),
            false,
        )?;

        // Unknown value permitted in plan, rejected in apply.
        let mut with_unknown = cfg.clone();
        with_unknown.insert("ring_template_id".to_owned(), DynamicValue::Unknown);
        validate_attributes_against_schema(
            &schema.attributes,
            &DynamicValue::Map(with_unknown.clone()),
            true,
        )?;
        assert!(
            validate_attributes_against_schema(
                &schema.attributes,
                &DynamicValue::Map(with_unknown),
                false
            )
            .is_err()
        );

        // Missing required, null required, wrong type, negative int, unknown attribute rejected.
        let mut missing = cfg.clone();
        missing.remove("name");
        assert!(
            validate_attributes_against_schema(
                &schema.attributes,
                &DynamicValue::Map(missing),
                true
            )
            .is_err()
        );

        let mut null_req = cfg.clone();
        null_req.insert("name".to_owned(), DynamicValue::Null);
        assert!(
            validate_attributes_against_schema(
                &schema.attributes,
                &DynamicValue::Map(null_req),
                true
            )
            .is_err()
        );

        let mut neg_int = cfg.clone();
        neg_int.insert("soak_seconds".to_owned(), DynamicValue::Int(-5));
        assert!(
            validate_attributes_against_schema(
                &schema.attributes,
                &DynamicValue::Map(neg_int),
                true
            )
            .is_err()
        );

        let mut extra = cfg;
        extra.insert("bogus".to_owned(), DynamicValue::String("x".to_owned()));
        assert!(
            validate_attributes_against_schema(&schema.attributes, &DynamicValue::Map(extra), true)
                .is_err()
        );

        // Cover Bool, ListOfString, MapOfString type checks directly.
        let synthetic = vec![
            AttributeSchema {
                name: "flag",
                attr_type: AttributeType::Bool,
                required: false,
                optional: true,
                computed: false,
                sensitive: false,
                immutable: false,
                description: "bool",
            },
            AttributeSchema {
                name: "tags",
                attr_type: AttributeType::ListOfString,
                required: false,
                optional: true,
                computed: false,
                sensitive: false,
                immutable: false,
                description: "list",
            },
            AttributeSchema {
                name: "labels",
                attr_type: AttributeType::MapOfString,
                required: false,
                optional: true,
                computed: false,
                sensitive: false,
                immutable: false,
                description: "map",
            },
        ];
        let mut ok_map = BTreeMap::new();
        ok_map.insert("flag".to_owned(), DynamicValue::Bool(true));
        ok_map.insert(
            "tags".to_owned(),
            DynamicValue::List(vec![DynamicValue::String("a".to_owned())]),
        );
        let mut labels = BTreeMap::new();
        labels.insert("env".to_owned(), DynamicValue::String("prod".to_owned()));
        ok_map.insert("labels".to_owned(), DynamicValue::Map(labels));
        validate_attributes_against_schema(&synthetic, &DynamicValue::Map(ok_map), false)?;

        let mut bad_list = BTreeMap::new();
        bad_list.insert(
            "tags".to_owned(),
            DynamicValue::List(vec![DynamicValue::Int(1)]),
        );
        assert!(
            validate_attributes_against_schema(&synthetic, &DynamicValue::Map(bad_list), false)
                .is_err()
        );

        let mut bad_map = BTreeMap::new();
        let mut bad_labels = BTreeMap::new();
        bad_labels.insert("k".to_owned(), DynamicValue::Int(1));
        bad_map.insert("labels".to_owned(), DynamicValue::Map(bad_labels));
        assert!(
            validate_attributes_against_schema(&synthetic, &DynamicValue::Map(bad_map), false)
                .is_err()
        );

        // Whitespace-only required string, exact-length secret value, and prefix-underscore rules.
        let mut ws_cfg = BTreeMap::new();
        ws_cfg.insert(
            "api_endpoint".to_owned(),
            DynamicValue::String("   ".to_owned()),
        );
        assert!(required_string(&ws_cfg, "api_endpoint", DiagnosticCode::InvalidConfig).is_err());

        assert!(looks_like_raw_secret_value("-----BEGIN"));
        assert!(is_forbidden_secret_key_name("_api_token"));
        assert!(is_forbidden_secret_key_name("x_api_token"));
        assert!(is_forbidden_secret_key_name("ab_api_token"));
        assert!(is_forbidden_secret_key_name("my_api_key"));
        assert!(!is_forbidden_secret_key_name("xapi_token"));
        assert!(!is_forbidden_secret_key_name("myapikey"));
        assert!(!is_forbidden_secret_key_name("api_token_x"));

        Ok(())
    }
}
