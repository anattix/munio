//! Tenant-scoped asset relationship graph, deterministic OpenGraph JSON import/export,
//! governor-bounded read-only saved queries, and incremental dynamic group evaluation.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::time::Duration;
#[cfg(test)]
use std::time::Instant;

use munio_contracts::ids::{PrincipalId, TenantId};
use munio_contracts::mcj1::{
    JsonValue, MCJ1_MAX_NODES, MCJ1_MAX_SAFE_INT, MCJ1_MAX_STRING_BYTES, parse as parse_json,
};
use munio_kernel::device_safety::DeviceCriticality;

use crate::error::InventoryError;
use crate::identity::{
    Asset, AssetId, AssetLifecycleState, StoredAssetView, validate_canonical_token,
    validate_entity_id, validate_printable_bounded,
};
use crate::safety::DeviceSafetyProfile;
use crate::snapshot::{
    AuthenticatedSnapshot, FreshnessState, InventorySnapshot, evaluate_freshness,
};

/// Maximum nodes permitted in an OpenGraph document.
pub const MAX_GRAPH_NODES: usize = 2048;

/// Maximum directed edges permitted in a single OpenGraph document.
///
/// Export pagination additionally enforces MCJ-1's cumulative node-count (`MCJ1_MAX_NODES`) and
/// decoded UTF-8 string-byte (`MCJ1_MAX_STRING_BYTES`) budgets so pages with dense node
/// properties or edge evidence references never fail canonical serialization.
pub const MAX_GRAPH_EDGES: usize = 4096;

/// Maximum raw UTF-8 byte length permitted for an imported OpenGraph JSON payload prior to
/// MCJ-1 parsing (guards against linear scanning of oversized or whitespace-padded inputs).
pub const MAX_OPENGRAPH_JSON_BYTES: usize = 4 * 1024 * 1024;

/// Maximum evidence references attached to a single relationship edge.
pub const MAX_EVIDENCE_REFS_PER_EDGE: usize = 32;

/// Maximum properties attached to a single OpenGraph node.
pub const MAX_NODE_PROPERTIES: usize = 64;

/// Maximum kinds attached to a single OpenGraph node.
pub const MAX_NODE_KINDS: usize = 16;

/// Absolute ceiling for `QueryGovernorLimits::max_nodes_scanned`.
pub const MAX_QUERY_SCAN_CEILING: usize = 100_000;

/// Absolute ceiling for `QueryGovernorLimits::max_results`.
pub const MAX_QUERY_RESULTS_CEILING: usize = 10_000;

/// Absolute ceiling for `QueryGovernorLimits::max_predicate_depth`.
pub const MAX_QUERY_PREDICATE_DEPTH_CEILING: usize = 16;

/// Absolute ceiling for `QueryGovernorLimits::max_predicate_nodes`.
pub const MAX_QUERY_PREDICATE_NODES_CEILING: usize = 256;

/// Absolute ceiling for `QueryGovernorLimits::max_wall_clock_ms`.
pub const MAX_QUERY_WALL_CLOCK_MS_CEILING: u64 = 30_000;

/// Typed directed relationship edge class between inventory entities.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RelationshipKind {
    /// Source entity is a member of target group/collection/domain.
    MemberOf,
    /// Source principal has administrative rights on target asset/service.
    AdminTo,
    /// Source asset hosts an active session for target principal.
    HasSession,
    /// Source asset runs target service/workload.
    Runs,
    /// Source service/asset depends on target service/asset.
    DependsOn,
    /// Source principal/team owns target asset/service.
    Owns,
}

impl RelationshipKind {
    /// Canonical lowercase wire representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MemberOf => "member_of",
            Self::AdminTo => "admin_to",
            Self::HasSession => "has_session",
            Self::Runs => "runs",
            Self::DependsOn => "depends_on",
            Self::Owns => "owns",
        }
    }

    /// Parse a canonical lowercase wire relationship kind.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "member_of" => Some(Self::MemberOf),
            "admin_to" => Some(Self::AdminTo),
            "has_session" => Some(Self::HasSession),
            "runs" => Some(Self::Runs),
            "depends_on" => Some(Self::DependsOn),
            "owns" => Some(Self::Owns),
            _ => None,
        }
    }
}

impl fmt::Display for RelationshipKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Typed endpoint of a directed inventory [`Relationship`].
///
/// Canonical OpenGraph wire representation uses a deterministic type prefix:
/// - `asset:<uuid>`
/// - `principal:<principal-id>`
/// - `service:<canonical-token>`
/// - `group:<canonical-token>`
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RelationshipEndpoint {
    /// Tenant-scoped inventory asset identified by canonical non-nil [`AssetId`].
    Asset(AssetId),
    /// Identity principal (user, workload, or clinical owner).
    Principal(PrincipalId),
    /// Named service or workload entity.
    Service(String),
    /// Named logical group, domain, or collection entity.
    Group(String),
}

impl RelationshipEndpoint {
    /// Canonical lowercase OpenGraph node kind label corresponding to this endpoint variant.
    #[must_use]
    pub const fn node_kind(&self) -> &'static str {
        match self {
            Self::Asset(_) => "asset",
            Self::Principal(_) => "principal",
            Self::Service(_) => "service",
            Self::Group(_) => "group",
        }
    }

    /// Borrow the inner [`AssetId`] if this endpoint is [`Self::Asset`].
    #[must_use]
    pub const fn as_asset_id(&self) -> Option<&AssetId> {
        match self {
            Self::Asset(id) => Some(id),
            Self::Principal(_) | Self::Service(_) | Self::Group(_) => None,
        }
    }

    /// Canonical wire node identifier used in OpenGraph export and import.
    #[must_use]
    pub fn to_wire_id(&self) -> String {
        match self {
            Self::Asset(id) => format!("asset:{id}"),
            Self::Principal(principal) => format!("principal:{principal}"),
            Self::Service(service) => format!("service:{service}"),
            Self::Group(group) => format!("group:{group}"),
        }
    }

    /// Parse a canonical wire node identifier (`asset:`, `principal:`, `service:`, or `group:`).
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError::GraphFormat`] or [`InventoryError::InvalidField`] if the prefix
    /// is missing/unknown or the inner identifier is malformed.
    pub fn parse(raw: &str) -> Result<Self, InventoryError> {
        let endpoint =
            if let Some(rest) = raw.strip_prefix("asset:") {
                Self::Asset(AssetId::parse(rest).map_err(|_| {
                    InventoryError::GraphFormat("invalid asset relationship endpoint")
                })?)
            } else if let Some(rest) = raw.strip_prefix("principal:") {
                Self::Principal(PrincipalId::parse(rest).map_err(|_| {
                    InventoryError::GraphFormat("invalid principal relationship endpoint")
                })?)
            } else if let Some(rest) = raw.strip_prefix("service:") {
                Self::Service(rest.to_owned())
            } else if let Some(rest) = raw.strip_prefix("group:") {
                Self::Group(rest.to_owned())
            } else {
                return Err(InventoryError::GraphFormat(
                    "relationship endpoint must use asset:, principal:, service:, or group: prefix",
                ));
            };
        endpoint.validate("relationship.endpoint")?;
        Ok(endpoint)
    }

    /// Validate endpoint token syntax and OpenGraph wire identifier length bounds.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError::InvalidField`] if the inner identifier is malformed or the
    /// prefixed wire identifier exceeds [`crate::identity::MAX_IDENTITY_FIELD_BYTES`].
    pub fn validate(&self, field: &'static str) -> Result<(), InventoryError> {
        match self {
            Self::Asset(_) | Self::Principal(_) => {}
            Self::Service(name) | Self::Group(name) => {
                validate_canonical_token(name, field)?;
            }
        }
        let wire = self.to_wire_id();
        validate_entity_id(&wire, field)
    }
}

impl fmt::Display for RelationshipEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_wire_id())
    }
}

/// Directed tenant-scoped relationship edge backed by evidence references.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Relationship {
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Canonical edge identifier unique within the tenant.
    pub edge_id: String,
    /// Relationship semantic kind.
    pub kind: RelationshipKind,
    /// Typed source endpoint.
    pub source: RelationshipEndpoint,
    /// Typed target endpoint.
    pub target: RelationshipEndpoint,
    /// Non-empty bounded set of evidence record identifiers supporting this edge.
    pub evidence_refs: BTreeSet<String>,
    /// Observation timestamp (Unix seconds).
    pub observed_at_unix: u64,
}

impl Relationship {
    /// Validate structural invariants of this relationship edge.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError::NilTenant`], [`InventoryError::InvalidField`], or
    /// [`InventoryError::LimitExceeded`] on violation.
    pub fn validate(&self) -> Result<(), InventoryError> {
        if self.tenant_id.is_nil() {
            return Err(InventoryError::NilTenant);
        }
        validate_canonical_token(&self.edge_id, "relationship.edge_id")?;
        self.source.validate("relationship.source")?;
        self.target.validate("relationship.target")?;
        if self.source == self.target {
            return Err(InventoryError::InvalidField {
                field: "relationship.target",
                detail: "self-referential relationship edge is forbidden",
            });
        }
        if self.evidence_refs.is_empty() {
            return Err(InventoryError::InvalidField {
                field: "relationship.evidence_refs",
                detail: "at least one evidence reference is required",
            });
        }
        if self.evidence_refs.len() > MAX_EVIDENCE_REFS_PER_EDGE {
            return Err(InventoryError::LimitExceeded {
                limit: "relationship.evidence_refs",
                max: MAX_EVIDENCE_REFS_PER_EDGE,
                found: self.evidence_refs.len(),
            });
        }
        for ev in &self.evidence_refs {
            validate_canonical_token(ev, "relationship.evidence_refs")?;
        }
        if !i64::try_from(self.observed_at_unix).is_ok_and(|v| v <= MCJ1_MAX_SAFE_INT) {
            return Err(InventoryError::InvalidField {
                field: "relationship.observed_at_unix",
                detail: "observed_at_unix exceeds canonical MCJ-1 safe integer range (<= 2^53 - 1)",
            });
        }
        Ok(())
    }
}

/// Deterministic OpenGraph node representation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenGraphNode {
    /// Canonical node identifier.
    pub id: String,
    /// Non-empty set of node kind labels (for example `"asset"`, `"principal"`, `"service"`).
    pub kinds: BTreeSet<String>,
    /// Bounded key-value node properties.
    pub properties: BTreeMap<String, String>,
}

/// Reserved bare safety and authority property keys rejected on OpenGraph import/validation so
/// untrusted graph documents cannot spoof authoritative safety metadata.
///
/// Repository export uses the explicit `export.*` display namespace (`export.criticality`,
/// `export.lifecycle_state`, `export.display_name`, `export.hostname`) for informational fields.
const RESERVED_OPENGRAPH_SAFETY_KEYS: &[&str] = &[
    "criticality",
    "lifecycle_state",
    "quarantine_reason",
    "authority_inheritance",
    "safety_profile",
    "safety_decision",
    "safety_assertion",
    "authorized_issuers",
    "authorized_approvers",
    "tenant_safety_authorities",
];

impl OpenGraphNode {
    /// Validate node identifier, prefix-bound kinds, and bounded non-reserved properties.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError::InvalidField`], [`InventoryError::GraphFormat`], or
    /// [`InventoryError::LimitExceeded`].
    pub fn validate(&self) -> Result<(), InventoryError> {
        validate_entity_id(&self.id, "opengraph.node.id")?;
        let endpoint = RelationshipEndpoint::parse(&self.id)?;
        if self.kinds.is_empty() {
            return Err(InventoryError::InvalidField {
                field: "opengraph.node.kinds",
                detail: "at least one node kind is required",
            });
        }
        if self.kinds.len() > MAX_NODE_KINDS {
            return Err(InventoryError::LimitExceeded {
                limit: "opengraph.node.kinds",
                max: MAX_NODE_KINDS,
                found: self.kinds.len(),
            });
        }
        for kind in &self.kinds {
            validate_canonical_token(kind, "opengraph.node.kinds")?;
        }
        if !self.kinds.contains(endpoint.node_kind()) {
            return Err(InventoryError::GraphFormat(
                "opengraph node kinds must include the canonical kind matching its id prefix",
            ));
        }
        if self.properties.len() > MAX_NODE_PROPERTIES {
            return Err(InventoryError::LimitExceeded {
                limit: "opengraph.node.properties",
                max: MAX_NODE_PROPERTIES,
                found: self.properties.len(),
            });
        }
        for (key, value) in &self.properties {
            validate_canonical_token(key, "opengraph.node.properties.key")?;
            if RESERVED_OPENGRAPH_SAFETY_KEYS.contains(&key.as_str())
                || key.starts_with("safety.")
                || key.starts_with("authority.")
            {
                return Err(InventoryError::InvalidField {
                    field: "opengraph.node.properties.key",
                    detail: "reserved safety or authority property key is forbidden in OpenGraph",
                });
            }
            validate_printable_bounded(value, "opengraph.node.properties.value")?;
        }
        Ok(())
    }
}

/// Cursor position for deterministic paginated OpenGraph export.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpenGraphPageCursor {
    /// Start exporting from the first lexicographical entry.
    Start,
    /// Resume strictly after the given canonical node or edge identifier.
    After(String),
    /// This stream (nodes or edges) has no remaining entries.
    Exhausted,
}

/// Bounded pagination request for
/// [`crate::repository::InventoryRepository::export_tenant_opengraph_page`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenGraphPageRequest {
    /// Node stream cursor (`Start` for the first page; carried forward from `next_node_cursor`).
    pub node_cursor: OpenGraphPageCursor,
    /// Edge stream cursor (`Start` until nodes are exhausted; carried forward from `next_edge_cursor`).
    pub edge_cursor: OpenGraphPageCursor,
    /// Maximum OpenGraph nodes emitted on this page (`2..=MAX_GRAPH_NODES`).
    pub max_nodes: usize,
    /// Maximum OpenGraph edges emitted on this page (`1..=MAX_GRAPH_EDGES`).
    pub max_edges: usize,
}

impl OpenGraphPageRequest {
    /// Validate page bounds and cursor ordering invariants.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError::InvalidField`] if bounds or cursors are invalid.
    pub fn validate(&self) -> Result<(), InventoryError> {
        if self.max_nodes < 2 || self.max_nodes > MAX_GRAPH_NODES {
            return Err(InventoryError::InvalidField {
                field: "opengraph_page.max_nodes",
                detail: "must be within 2..=2048 so every edge page can include both endpoints",
            });
        }
        if self.max_edges == 0 || self.max_edges > MAX_GRAPH_EDGES {
            return Err(InventoryError::InvalidField {
                field: "opengraph_page.max_edges",
                detail: "must be within 1..=4096",
            });
        }
        if let OpenGraphPageCursor::After(ref node_id) = self.node_cursor {
            validate_entity_id(node_id, "opengraph_page.node_cursor")?;
        }
        if let OpenGraphPageCursor::After(ref edge_id) = self.edge_cursor {
            validate_canonical_token(edge_id, "opengraph_page.edge_cursor")?;
        }
        if self.node_cursor != OpenGraphPageCursor::Exhausted
            && matches!(self.edge_cursor, OpenGraphPageCursor::After(_))
        {
            return Err(InventoryError::InvalidField {
                field: "opengraph_page.edge_cursor",
                detail: "edge cursor cannot advance before node cursor is exhausted",
            });
        }
        Ok(())
    }
}

/// One self-contained, valid `opengraph/1.0` page emitted by paginated tenant export.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenGraphExportPage {
    /// Canonical deterministic MCJ-1 `opengraph/1.0` JSON payload for this page.
    pub json: String,
    /// Number of OpenGraph nodes included in `json`.
    pub node_count: usize,
    /// Number of OpenGraph edges included in `json`.
    pub edge_count: usize,
    /// Next cursor for the node stream (`Exhausted` once all tenant nodes have been exported).
    pub next_node_cursor: OpenGraphPageCursor,
    /// Next cursor for the edge stream (`Exhausted` once all tenant edges have been exported).
    pub next_edge_cursor: OpenGraphPageCursor,
    /// `true` when additional pages remain to export.
    pub has_more: bool,
}

/// Tenant-scoped OpenGraph document for deterministic import and export.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenGraphDocument {
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Nodes sorted deterministically by `id` on export.
    pub nodes: Vec<OpenGraphNode>,
    /// Directed edges sorted deterministically by `edge_id` on export.
    pub edges: Vec<Relationship>,
}

/// Exact MCJ-1 canonical serialization budget contribution (JSON value nodes and cumulative
/// decoded UTF-8 string bytes across keys and string values).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Mcj1BudgetCost {
    pub(crate) nodes: usize,
    pub(crate) string_bytes: usize,
}

impl Mcj1BudgetCost {
    #[must_use]
    pub(crate) const fn add(self, other: Self) -> Self {
        Self {
            nodes: self.nodes.saturating_add(other.nodes),
            string_bytes: self.string_bytes.saturating_add(other.string_bytes),
        }
    }

    #[must_use]
    pub(crate) const fn fits_mcj1(self) -> bool {
        self.nodes <= MCJ1_MAX_NODES && self.string_bytes <= MCJ1_MAX_STRING_BYTES
    }
}

/// Exact MCJ-1 budget overhead of the outer OpenGraph JSON envelope
/// (`{"graph":{"edges":[],"nodes":[]},"schema_version":"opengraph/1.0","tenant_id":"<uuid>"}`).
#[must_use]
pub(crate) fn opengraph_envelope_mcj1_cost(tenant_id: &TenantId) -> Mcj1BudgetCost {
    // 6 nodes: root Object, schema_version String, tenant_id String, graph Object, nodes Array,
    // edges Array.
    // Static keys/values: "schema_version"(14) + "opengraph/1.0"(13) + "tenant_id"(9)
    // + "graph"(5) + "nodes"(5) + "edges"(5) = 51 bytes + tenant_id.len().
    Mcj1BudgetCost {
        nodes: 6,
        string_bytes: 51usize.saturating_add(tenant_id.as_str().len()),
    }
}

/// Exact MCJ-1 budget cost of serializing a single [`OpenGraphNode`].
#[must_use]
pub(crate) fn opengraph_node_mcj1_cost(node: &OpenGraphNode) -> Mcj1BudgetCost {
    // 4 base nodes: node Object, id String, kinds Array, properties Object.
    // Plus 1 String node per kind and 1 String node per property value.
    let nodes = 4usize
        .saturating_add(node.kinds.len())
        .saturating_add(node.properties.len());
    // Keys: "id"(2) + "kinds"(5) + "properties"(10) = 17 bytes.
    let mut string_bytes = 17usize.saturating_add(node.id.len());
    for kind in &node.kinds {
        string_bytes = string_bytes.saturating_add(kind.len());
    }
    for (k, v) in &node.properties {
        string_bytes = string_bytes.saturating_add(k.len()).saturating_add(v.len());
    }
    Mcj1BudgetCost {
        nodes,
        string_bytes,
    }
}

/// Exact MCJ-1 budget cost of serializing a single [`Relationship`] edge.
#[must_use]
pub(crate) fn opengraph_edge_mcj1_cost(edge: &Relationship) -> Mcj1BudgetCost {
    // 7 base nodes: edge Object, id String, kind String, source String, target String,
    // evidence_refs Array, observed_at_unix Int. Plus 1 String node per evidence_ref.
    let nodes = 7usize.saturating_add(edge.evidence_refs.len());
    // Keys: "id"(2) + "kind"(4) + "source"(6) + "target"(6) + "evidence_refs"(13)
    // + "observed_at_unix"(16) = 47 bytes.
    let mut string_bytes = 47usize
        .saturating_add(edge.edge_id.len())
        .saturating_add(edge.kind.as_str().len())
        .saturating_add(edge.source.to_wire_id().len())
        .saturating_add(edge.target.to_wire_id().len());
    for ev_ref in &edge.evidence_refs {
        string_bytes = string_bytes.saturating_add(ev_ref.len());
    }
    Mcj1BudgetCost {
        nodes,
        string_bytes,
    }
}

/// Export a tenant-scoped [`OpenGraphDocument`] to canonical deterministic MCJ-1 JSON.
///
/// # Errors
///
/// Returns [`InventoryError`] if tenant, node, edge, or bound validation fails.
pub fn export_opengraph_json(doc: &OpenGraphDocument) -> Result<String, InventoryError> {
    if doc.tenant_id.is_nil() {
        return Err(InventoryError::NilTenant);
    }
    if doc.nodes.len() > MAX_GRAPH_NODES {
        return Err(InventoryError::LimitExceeded {
            limit: "opengraph.nodes",
            max: MAX_GRAPH_NODES,
            found: doc.nodes.len(),
        });
    }
    if doc.edges.len() > MAX_GRAPH_EDGES {
        return Err(InventoryError::LimitExceeded {
            limit: "opengraph.edges",
            max: MAX_GRAPH_EDGES,
            found: doc.edges.len(),
        });
    }

    let mut nodes_by_id: BTreeMap<&str, &OpenGraphNode> = BTreeMap::new();
    for node in &doc.nodes {
        node.validate()?;
        if nodes_by_id.insert(node.id.as_str(), node).is_some() {
            return Err(InventoryError::DuplicateEntity {
                kind: "opengraph-node",
                id: node.id.clone(),
            });
        }
    }

    let mut edges_by_id: BTreeMap<&str, &Relationship> = BTreeMap::new();
    for edge in &doc.edges {
        edge.validate()?;
        if edge.tenant_id != doc.tenant_id {
            return Err(InventoryError::TenantMismatch);
        }
        let source_wire = edge.source.to_wire_id();
        let target_wire = edge.target.to_wire_id();
        if !nodes_by_id.contains_key(source_wire.as_str())
            || !nodes_by_id.contains_key(target_wire.as_str())
        {
            return Err(InventoryError::GraphFormat(
                "edge endpoint references undeclared node",
            ));
        }
        if edges_by_id.insert(edge.edge_id.as_str(), edge).is_some() {
            return Err(InventoryError::DuplicateEntity {
                kind: "relationship",
                id: edge.edge_id.clone(),
            });
        }
    }

    let nodes_json: Vec<JsonValue> = nodes_by_id
        .values()
        .map(|node| {
            let mut obj = BTreeMap::new();
            obj.insert("id".to_owned(), JsonValue::String(node.id.clone()));
            obj.insert(
                "kinds".to_owned(),
                JsonValue::Array(node.kinds.iter().cloned().map(JsonValue::String).collect()),
            );
            let props: BTreeMap<String, JsonValue> = node
                .properties
                .iter()
                .map(|(k, v)| (k.clone(), JsonValue::String(v.clone())))
                .collect();
            obj.insert("properties".to_owned(), JsonValue::Object(props));
            JsonValue::Object(obj)
        })
        .collect();

    let edges_json: Vec<JsonValue> = edges_by_id
        .values()
        .map(|edge| {
            let mut obj = BTreeMap::new();
            obj.insert("id".to_owned(), JsonValue::String(edge.edge_id.clone()));
            obj.insert(
                "kind".to_owned(),
                JsonValue::String(edge.kind.as_str().to_owned()),
            );
            obj.insert(
                "source".to_owned(),
                JsonValue::String(edge.source.to_wire_id()),
            );
            obj.insert(
                "target".to_owned(),
                JsonValue::String(edge.target.to_wire_id()),
            );
            obj.insert(
                "evidence_refs".to_owned(),
                JsonValue::Array(
                    edge.evidence_refs
                        .iter()
                        .cloned()
                        .map(JsonValue::String)
                        .collect(),
                ),
            );
            let observed = i64::try_from(edge.observed_at_unix)
                .ok()
                .filter(|&v| v <= MCJ1_MAX_SAFE_INT)
                .ok_or(InventoryError::GraphFormat(
                    "edge observed_at_unix exceeds MCJ-1 safe integer range",
                ))?;
            obj.insert("observed_at_unix".to_owned(), JsonValue::Int(observed));
            Ok(JsonValue::Object(obj))
        })
        .collect::<Result<Vec<_>, InventoryError>>()?;

    let mut graph = BTreeMap::new();
    graph.insert("nodes".to_owned(), JsonValue::Array(nodes_json));
    graph.insert("edges".to_owned(), JsonValue::Array(edges_json));

    let mut root = BTreeMap::new();
    root.insert(
        "schema_version".to_owned(),
        JsonValue::String("opengraph/1.0".to_owned()),
    );
    root.insert(
        "tenant_id".to_owned(),
        JsonValue::String(doc.tenant_id.as_str().to_owned()),
    );
    root.insert("graph".to_owned(), JsonValue::Object(graph));

    JsonValue::Object(root)
        .to_canonical_string()
        .map_err(|_| InventoryError::GraphFormat("failed to serialize canonical OpenGraph JSON"))
}

/// Parse and strictly validate a canonical OpenGraph JSON payload scoped to `expected_tenant`.
///
/// # Errors
///
/// Returns [`InventoryError`] if the JSON is malformed, schema version mismatches, tenant does
/// not match `expected_tenant`, or any node/edge violates structural limits.
pub fn import_opengraph_json(
    expected_tenant: &TenantId,
    raw_json: &str,
) -> Result<OpenGraphDocument, InventoryError> {
    if expected_tenant.is_nil() {
        return Err(InventoryError::NilTenant);
    }
    if raw_json.len() > MAX_OPENGRAPH_JSON_BYTES {
        return Err(InventoryError::LimitExceeded {
            limit: "opengraph.raw_json_bytes",
            max: MAX_OPENGRAPH_JSON_BYTES,
            found: raw_json.len(),
        });
    }
    let parsed = parse_json(raw_json)
        .map_err(|_| InventoryError::GraphFormat("invalid JSON syntax or MCJ-1 limits exceeded"))?;
    let JsonValue::Object(root) = parsed else {
        return Err(InventoryError::GraphFormat("root must be a JSON object"));
    };
    require_allowed_keys(&root, &["schema_version", "tenant_id", "graph"])?;
    let schema = expect_str_field(&root, "schema_version")?;
    if schema != "opengraph/1.0" {
        return Err(InventoryError::GraphFormat(
            "unsupported OpenGraph schema_version",
        ));
    }
    let tenant_raw = expect_str_field(&root, "tenant_id")?;
    let tenant_id = TenantId::parse(tenant_raw)
        .map_err(|_| InventoryError::GraphFormat("invalid tenant_id UUID"))?;
    if tenant_id != *expected_tenant {
        return Err(InventoryError::TenantMismatch);
    }

    let Some(JsonValue::Object(graph)) = root.get("graph") else {
        return Err(InventoryError::GraphFormat("missing graph object"));
    };
    require_allowed_keys(graph, &["nodes", "edges"])?;
    let Some(JsonValue::Array(raw_nodes)) = graph.get("nodes") else {
        return Err(InventoryError::GraphFormat("missing graph.nodes array"));
    };
    let Some(JsonValue::Array(raw_edges)) = graph.get("edges") else {
        return Err(InventoryError::GraphFormat("missing graph.edges array"));
    };
    if raw_nodes.len() > MAX_GRAPH_NODES {
        return Err(InventoryError::LimitExceeded {
            limit: "opengraph.nodes",
            max: MAX_GRAPH_NODES,
            found: raw_nodes.len(),
        });
    }
    if raw_edges.len() > MAX_GRAPH_EDGES {
        return Err(InventoryError::LimitExceeded {
            limit: "opengraph.edges",
            max: MAX_GRAPH_EDGES,
            found: raw_edges.len(),
        });
    }

    let mut nodes = Vec::with_capacity(raw_nodes.len());
    let mut seen_nodes = BTreeSet::new();
    for item in raw_nodes {
        let JsonValue::Object(obj) = item else {
            return Err(InventoryError::GraphFormat("node entry must be an object"));
        };
        require_allowed_keys(obj, &["id", "kinds", "properties"])?;
        let id = expect_str_field(obj, "id")?.to_owned();
        let Some(JsonValue::Array(raw_kinds)) = obj.get("kinds") else {
            return Err(InventoryError::GraphFormat("node.kinds must be an array"));
        };
        let mut kinds = BTreeSet::new();
        for kind_val in raw_kinds {
            let JsonValue::String(k) = kind_val else {
                return Err(InventoryError::GraphFormat("node kind must be a string"));
            };
            if !kinds.insert(k.clone()) {
                return Err(InventoryError::GraphFormat("duplicate entry in node.kinds"));
            }
        }
        let Some(JsonValue::Object(raw_props)) = obj.get("properties") else {
            return Err(InventoryError::GraphFormat(
                "node.properties must be an object",
            ));
        };
        let mut properties = BTreeMap::new();
        for (k, v) in raw_props {
            let JsonValue::String(s) = v else {
                return Err(InventoryError::GraphFormat(
                    "node property value must be a string",
                ));
            };
            properties.insert(k.clone(), s.clone());
        }
        let node = OpenGraphNode {
            id,
            kinds,
            properties,
        };
        node.validate()?;
        if !seen_nodes.insert(node.id.clone()) {
            return Err(InventoryError::DuplicateEntity {
                kind: "opengraph-node",
                id: node.id,
            });
        }
        nodes.push(node);
    }

    let mut edges = Vec::with_capacity(raw_edges.len());
    let mut seen_edges = BTreeSet::new();
    for item in raw_edges {
        let JsonValue::Object(obj) = item else {
            return Err(InventoryError::GraphFormat("edge entry must be an object"));
        };
        require_allowed_keys(
            obj,
            &[
                "id",
                "kind",
                "source",
                "target",
                "evidence_refs",
                "observed_at_unix",
            ],
        )?;
        let edge_id = expect_str_field(obj, "id")?.to_owned();
        let kind_str = expect_str_field(obj, "kind")?;
        let kind = RelationshipKind::parse(kind_str)
            .ok_or(InventoryError::GraphFormat("unknown relationship kind"))?;
        let source = RelationshipEndpoint::parse(expect_str_field(obj, "source")?)?;
        let target = RelationshipEndpoint::parse(expect_str_field(obj, "target")?)?;
        let Some(JsonValue::Array(raw_refs)) = obj.get("evidence_refs") else {
            return Err(InventoryError::GraphFormat(
                "edge.evidence_refs must be an array",
            ));
        };
        let mut evidence_refs = BTreeSet::new();
        for ev_val in raw_refs {
            let JsonValue::String(s) = ev_val else {
                return Err(InventoryError::GraphFormat(
                    "edge evidence reference must be a string",
                ));
            };
            if !evidence_refs.insert(s.clone()) {
                return Err(InventoryError::GraphFormat(
                    "duplicate entry in edge.evidence_refs",
                ));
            }
        }
        let Some(JsonValue::Int(obs_i64)) = obj.get("observed_at_unix") else {
            return Err(InventoryError::GraphFormat(
                "edge.observed_at_unix must be an integer",
            ));
        };
        let observed_at_unix = u64::try_from(*obs_i64).map_err(|_| {
            InventoryError::GraphFormat("edge.observed_at_unix must be non-negative")
        })?;
        let source_wire = source.to_wire_id();
        let target_wire = target.to_wire_id();
        let edge = Relationship {
            tenant_id: tenant_id.clone(),
            edge_id,
            kind,
            source,
            target,
            evidence_refs,
            observed_at_unix,
        };
        edge.validate()?;
        if !seen_nodes.contains(&source_wire) || !seen_nodes.contains(&target_wire) {
            return Err(InventoryError::GraphFormat(
                "edge endpoint references undeclared node",
            ));
        }
        if !seen_edges.insert(edge.edge_id.clone()) {
            return Err(InventoryError::DuplicateEntity {
                kind: "relationship",
                id: edge.edge_id,
            });
        }
        edges.push(edge);
    }

    Ok(OpenGraphDocument {
        tenant_id,
        nodes,
        edges,
    })
}

fn require_allowed_keys(
    obj: &BTreeMap<String, JsonValue>,
    allowed: &[&str],
) -> Result<(), InventoryError> {
    if obj.keys().any(|k| !allowed.contains(&k.as_str())) {
        return Err(InventoryError::GraphFormat(
            "unknown field in OpenGraph object",
        ));
    }
    Ok(())
}

fn expect_str_field<'a>(
    obj: &'a BTreeMap<String, JsonValue>,
    key: &str,
) -> Result<&'a str, InventoryError> {
    match obj.get(key) {
        Some(JsonValue::String(val)) => Ok(val.as_str()),
        _ => Err(InventoryError::GraphFormat("missing or non-string field")),
    }
}

/// Read-only query safety governor bounds preventing unbounded scans or resource exhaustion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueryGovernorLimits {
    /// Maximum asset records scanned before failing closed.
    pub max_nodes_scanned: usize,
    /// Maximum matching asset identifiers returned before marking results truncated.
    pub max_results: usize,
    /// Maximum boolean predicate tree nesting depth.
    pub max_predicate_depth: usize,
    /// Maximum total AST nodes permitted in a boolean predicate tree.
    pub max_predicate_nodes: usize,
    /// Advisory wall-clock query watchdog budget in milliseconds enforced during evaluation.
    ///
    /// Deterministic structural resource ceilings are enforced by `max_nodes_scanned`,
    /// `max_results`, `max_predicate_depth`, and `max_predicate_nodes`. This watchdog acts as a
    /// fail-closed host-scheduling backstop; callers should treat `wall_clock_ms` exhaustion as a
    /// retryable transient refusal or narrow the query scope.
    pub max_wall_clock_ms: u64,
}

impl QueryGovernorLimits {
    /// Validate governor limits against non-zero minimums and absolute ceilings.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError::InvalidField`] if any bound is zero or exceeds its ceiling.
    pub fn validate(&self) -> Result<(), InventoryError> {
        if self.max_nodes_scanned == 0 || self.max_nodes_scanned > MAX_QUERY_SCAN_CEILING {
            return Err(InventoryError::InvalidField {
                field: "query_limits.max_nodes_scanned",
                detail: "must be within 1..=100000",
            });
        }
        if self.max_results == 0 || self.max_results > MAX_QUERY_RESULTS_CEILING {
            return Err(InventoryError::InvalidField {
                field: "query_limits.max_results",
                detail: "must be within 1..=10000",
            });
        }
        if self.max_predicate_depth == 0
            || self.max_predicate_depth > MAX_QUERY_PREDICATE_DEPTH_CEILING
        {
            return Err(InventoryError::InvalidField {
                field: "query_limits.max_predicate_depth",
                detail: "must be within 1..=16",
            });
        }
        if self.max_predicate_nodes == 0
            || self.max_predicate_nodes > MAX_QUERY_PREDICATE_NODES_CEILING
        {
            return Err(InventoryError::InvalidField {
                field: "query_limits.max_predicate_nodes",
                detail: "must be within 1..=256",
            });
        }
        if self.max_wall_clock_ms == 0 || self.max_wall_clock_ms > MAX_QUERY_WALL_CLOCK_MS_CEILING {
            return Err(InventoryError::InvalidField {
                field: "query_limits.max_wall_clock_ms",
                detail: "must be within 1..=30000 ms",
            });
        }
        Ok(())
    }
}

/// Strictly read-only parameterized inventory filter predicate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QueryPredicate {
    /// Match assets whose device safety profile has the exact criticality class (unprofiled = `Unknown`).
    CriticalityEquals(DeviceCriticality),
    /// Match assets in the exact lifecycle state.
    LifecycleEquals(AssetLifecycleState),
    /// Match assets whose latest snapshot reports the exact lowercase OS family.
    OsFamilyEquals(String),
    /// Match assets whose latest snapshot includes a software item with the exact product name.
    SoftwareProductPresent(String),
    /// Match assets participating as source or target in at least one edge of this kind.
    HasRelationshipKind(RelationshipKind),
    /// Match assets whose evaluated freshness state matches.
    FreshnessEquals(FreshnessState),
    /// Conjunction of child predicates (empty conjunction fails closed as `false`).
    And(Vec<QueryPredicate>),
    /// Disjunction of child predicates (empty disjunction evaluates to `false`).
    Or(Vec<QueryPredicate>),
    /// Logical negation of a child predicate.
    Not(Box<QueryPredicate>),
}

impl QueryPredicate {
    /// Compute the maximum nesting depth of this predicate tree iteratively (leaves have depth `1`).
    #[must_use]
    pub fn depth(&self) -> usize {
        let mut max_depth = 0usize;
        let mut stack: Vec<(&Self, usize)> = vec![(self, 1)];
        while let Some((node, current_depth)) = stack.pop() {
            max_depth = max_depth.max(current_depth);
            let next_depth = current_depth.saturating_add(1);
            match node {
                Self::CriticalityEquals(_)
                | Self::LifecycleEquals(_)
                | Self::OsFamilyEquals(_)
                | Self::SoftwareProductPresent(_)
                | Self::HasRelationshipKind(_)
                | Self::FreshnessEquals(_) => {}
                Self::And(children) | Self::Or(children) => {
                    for child in children {
                        stack.push((child, next_depth));
                    }
                }
                Self::Not(inner) => stack.push((inner, next_depth)),
            }
        }
        max_depth
    }

    /// Compute the total AST node count of this predicate tree iteratively.
    #[must_use]
    pub fn node_count(&self) -> usize {
        let mut total = 0usize;
        let mut stack: Vec<&Self> = vec![self];
        while let Some(node) = stack.pop() {
            total = total.saturating_add(1);
            match node {
                Self::CriticalityEquals(_)
                | Self::LifecycleEquals(_)
                | Self::OsFamilyEquals(_)
                | Self::SoftwareProductPresent(_)
                | Self::HasRelationshipKind(_)
                | Self::FreshnessEquals(_) => {}
                Self::And(children) | Self::Or(children) => {
                    for child in children {
                        stack.push(child);
                    }
                }
                Self::Not(inner) => stack.push(inner),
            }
        }
        total
    }

    /// Iteratively validate that this predicate satisfies `limits.max_predicate_depth`,
    /// `limits.max_predicate_nodes`, and non-empty boolean combinators with early exit (zero
    /// recursion).
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError::InvalidField`] if an `And` or `Or` combinator has zero child
    /// predicates, or [`InventoryError::QueryGovernorExceeded`] if depth or total node count
    /// exceeds the configured governor ceilings.
    pub fn validate_bounds(&self, limits: &QueryGovernorLimits) -> Result<(), InventoryError> {
        if limits.max_predicate_depth == 0 {
            return Err(InventoryError::QueryGovernorExceeded {
                metric: "predicate_depth",
                limit: 0,
                observed: 1,
            });
        }
        if limits.max_predicate_nodes == 0 {
            return Err(InventoryError::QueryGovernorExceeded {
                metric: "predicate_nodes",
                limit: 0,
                observed: 1,
            });
        }
        let mut visited_nodes = 0usize;
        let mut stack: Vec<(&Self, usize)> = vec![(self, 1)];
        while let Some((node, current_depth)) = stack.pop() {
            visited_nodes = visited_nodes.saturating_add(1);
            let next_depth = current_depth.saturating_add(1);
            match node {
                Self::CriticalityEquals(_)
                | Self::LifecycleEquals(_)
                | Self::OsFamilyEquals(_)
                | Self::SoftwareProductPresent(_)
                | Self::HasRelationshipKind(_)
                | Self::FreshnessEquals(_) => {}
                Self::And(children) | Self::Or(children) => {
                    if children.is_empty() {
                        let field = if matches!(node, Self::And(_)) {
                            "query_predicate.and"
                        } else {
                            "query_predicate.or"
                        };
                        return Err(InventoryError::InvalidField {
                            field,
                            detail: "boolean combinator must contain at least one child predicate",
                        });
                    }
                    if next_depth > limits.max_predicate_depth {
                        return Err(InventoryError::QueryGovernorExceeded {
                            metric: "predicate_depth",
                            limit: limits.max_predicate_depth,
                            observed: next_depth,
                        });
                    }
                    let projected = visited_nodes
                        .checked_add(stack.len())
                        .and_then(|total| total.checked_add(children.len()));
                    let total_nodes = projected.unwrap_or(usize::MAX);
                    if total_nodes > limits.max_predicate_nodes {
                        return Err(InventoryError::QueryGovernorExceeded {
                            metric: "predicate_nodes",
                            limit: limits.max_predicate_nodes,
                            observed: total_nodes,
                        });
                    }
                    for child in children {
                        stack.push((child, next_depth));
                    }
                }
                Self::Not(inner) => {
                    if next_depth > limits.max_predicate_depth {
                        return Err(InventoryError::QueryGovernorExceeded {
                            metric: "predicate_depth",
                            limit: limits.max_predicate_depth,
                            observed: next_depth,
                        });
                    }
                    let projected = visited_nodes
                        .checked_add(stack.len())
                        .and_then(|total| total.checked_add(1));
                    let total_nodes = projected.unwrap_or(usize::MAX);
                    if total_nodes > limits.max_predicate_nodes {
                        return Err(InventoryError::QueryGovernorExceeded {
                            metric: "predicate_nodes",
                            limit: limits.max_predicate_nodes,
                            observed: total_nodes,
                        });
                    }
                    stack.push((inner, next_depth));
                }
            }
        }
        Ok(())
    }
}

/// Parameterized read-only saved query governed by [`QueryGovernorLimits`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SavedQuery {
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Canonical query identifier.
    pub query_id: String,
    /// Human-readable query name.
    pub name: String,
    /// Read-only filter predicate.
    pub predicate: QueryPredicate,
    /// Safety governor bounds.
    pub limits: QueryGovernorLimits,
}

impl SavedQuery {
    /// Validate query metadata, limits, and predicate depth/node bounds.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError`] if tenant, identifiers, limits, or predicate bounds fail.
    pub fn validate(&self) -> Result<(), InventoryError> {
        if self.tenant_id.is_nil() {
            return Err(InventoryError::NilTenant);
        }
        validate_canonical_token(&self.query_id, "saved_query.query_id")?;
        validate_printable_bounded(&self.name, "saved_query.name")?;
        self.limits.validate()?;
        self.predicate.validate_bounds(&self.limits)
    }
}

/// Bounded read-only result produced by evaluating a [`SavedQuery`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueryResult {
    /// Canonical query identifier.
    pub query_id: String,
    /// Deterministic sorted list of matching asset identifiers.
    pub asset_ids: Vec<AssetId>,
    /// Number of tenant assets scanned.
    pub scanned_count: usize,
    /// `true` when additional matching assets existed past `limits.max_results`.
    pub truncated: bool,
    /// `true` when an outbox [`crate::repository::InventoryDomainEventKind::QueryResultAvailable`]
    /// event was appended for an existing tenant with available outbox capacity.
    pub outbox_event_emitted: bool,
}

/// Validated read-only view of a store-persisted asset evaluated against a [`QueryPredicate`].
///
/// Construction via [`AssetQueryView::new`] requires a repository-issued [`StoredAssetView`] and
/// optional [`AuthenticatedSnapshot`], enforcing that any supplied safety profile or latest
/// snapshot belongs to the exact same `(tenant_id, asset_id)` as `asset`.
#[derive(Debug, Clone, Copy)]
pub struct AssetQueryView<'a> {
    asset: &'a StoredAssetView,
    safety_profile: Option<&'a DeviceSafetyProfile>,
    latest_snapshot: Option<&'a AuthenticatedSnapshot>,
    relationship_kinds: &'a BTreeSet<RelationshipKind>,
}

impl<'a> AssetQueryView<'a> {
    /// Construct a validated [`AssetQueryView`], verifying `(tenant_id, asset_id)` consistency
    /// across `asset`, `safety_profile`, and `latest_snapshot`.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError::NilTenant`], [`InventoryError::TenantMismatch`], or
    /// [`InventoryError::InvalidField`] if bindings are inconsistent.
    pub fn new(
        asset: &'a StoredAssetView,
        safety_profile: Option<&'a DeviceSafetyProfile>,
        latest_snapshot: Option<&'a AuthenticatedSnapshot>,
        relationship_kinds: &'a BTreeSet<RelationshipKind>,
    ) -> Result<Self, InventoryError> {
        let inner_asset = asset.asset();
        if inner_asset.tenant_id.is_nil() {
            return Err(InventoryError::NilTenant);
        }
        if let Some(profile) = safety_profile {
            if profile.tenant_id != inner_asset.tenant_id {
                return Err(InventoryError::TenantMismatch);
            }
            if profile.asset_id != inner_asset.asset_id {
                return Err(InventoryError::InvalidField {
                    field: "query_view.safety_profile",
                    detail: "safety profile asset_id does not match asset",
                });
            }
        }
        if let Some(auth_snap) = latest_snapshot {
            let snap = auth_snap.snapshot();
            if snap.tenant_id != inner_asset.tenant_id {
                return Err(InventoryError::TenantMismatch);
            }
            if snap.asset_id != inner_asset.asset_id {
                return Err(InventoryError::InvalidField {
                    field: "query_view.latest_snapshot",
                    detail: "latest snapshot asset_id does not match asset",
                });
            }
        }
        Ok(Self {
            asset,
            safety_profile,
            latest_snapshot,
            relationship_kinds,
        })
    }

    /// Borrow the store-issued read-only asset view.
    #[must_use]
    pub const fn stored_asset(&self) -> &'a StoredAssetView {
        self.asset
    }

    /// Borrow the underlying asset aggregate.
    #[must_use]
    pub const fn asset(&self) -> &'a Asset {
        self.asset.asset()
    }

    /// Borrow the optional validated device safety profile.
    #[must_use]
    pub const fn safety_profile(&self) -> Option<&'a DeviceSafetyProfile> {
        self.safety_profile
    }

    /// Borrow the optional validated latest authenticated inventory snapshot.
    #[must_use]
    pub const fn latest_authenticated_snapshot(&self) -> Option<&'a AuthenticatedSnapshot> {
        self.latest_snapshot
    }

    /// Borrow the optional validated latest inventory snapshot payload.
    #[must_use]
    pub const fn latest_snapshot(&self) -> Option<&'a InventorySnapshot> {
        match self.latest_snapshot {
            Some(auth_snap) => Some(auth_snap.snapshot()),
            None => None,
        }
    }

    /// Borrow the set of incident relationship kinds for this asset.
    #[must_use]
    pub const fn relationship_kinds(&self) -> &'a BTreeSet<RelationshipKind> {
        self.relationship_kinds
    }
}

/// Evaluate a [`SavedQuery`] across tenant-scoped [`AssetQueryView`] records under safety governor
/// bounds using the live wall-clock watchdog (`Instant::now()`).
///
/// Results are permutation-invariant: when more than `limits.max_results` assets match, the
/// lexicographically smallest `max_results` [`AssetId`]s are retained and `truncated` is `true`.
///
/// If host scheduling stalls cause the wall-clock watchdog to trip, this function fails closed
/// with [`InventoryError::QueryGovernorExceeded`] (`metric: "wall_clock_ms"`) without mutating
/// state; callers should treat wall-clock budget exhaustion as a retryable transient refusal or
/// narrow the query scope. The monotonic timer is owned internally so callers cannot bypass the
/// wall-clock governor.
///
/// # Errors
///
/// Returns [`InventoryError::TenantMismatch`] if any supplied view belongs to a different tenant,
/// [`InventoryError::DuplicateEntity`] if duplicate asset views are supplied, or
/// [`InventoryError::QueryGovernorExceeded`] if scan or wall-clock limits are exceeded.
#[cfg(test)]
pub(crate) fn evaluate_saved_query(
    query: &SavedQuery,
    views: &[AssetQueryView<'_>],
    now_unix: u64,
    max_stale_secs: u64,
) -> Result<QueryResult, InventoryError> {
    let started_at = Instant::now();
    evaluate_saved_query_with_clock(query, views, now_unix, max_stale_secs, || {
        started_at.elapsed()
    })
}

/// Evaluate a [`SavedQuery`] using a crate-internal elapsed-time meter for deterministic budget
/// testing.
#[cfg(test)]
pub(crate) fn evaluate_saved_query_with_clock(
    query: &SavedQuery,
    views: &[AssetQueryView<'_>],
    now_unix: u64,
    max_stale_secs: u64,
    elapsed: impl FnMut() -> Duration,
) -> Result<QueryResult, InventoryError> {
    evaluate_saved_query_iter_with_clock(
        query,
        views.iter().copied().map(Ok),
        now_unix,
        max_stale_secs,
        elapsed,
    )
}

/// Evaluate a [`SavedQuery`] lazily over a streaming iterator of validated [`AssetQueryView`]
/// items using a crate-internal elapsed-time meter.
///
/// Streaming avoids upfront tenant-wide materialization and enforces scan, duplicate-asset, and
/// wall-clock governor bounds before every scanned view and after completion (covering empty
/// inputs and deadline overruns on the final view).
pub(crate) fn evaluate_saved_query_iter_with_clock<'a>(
    query: &SavedQuery,
    views: impl IntoIterator<Item = Result<AssetQueryView<'a>, InventoryError>>,
    now_unix: u64,
    max_stale_secs: u64,
    mut elapsed: impl FnMut() -> Duration,
) -> Result<QueryResult, InventoryError> {
    query.validate()?;
    let mut matched = BTreeSet::new();
    let mut seen_assets = BTreeSet::new();
    let mut scanned = 0usize;
    let mut truncated = false;

    for view_res in views {
        check_wall_clock_budget(elapsed(), query.limits.max_wall_clock_ms)?;
        let view = view_res?;
        let asset = view.asset();
        if asset.tenant_id != query.tenant_id {
            return Err(InventoryError::TenantMismatch);
        }
        if !seen_assets.insert(&asset.asset_id) {
            return Err(InventoryError::DuplicateEntity {
                kind: "asset",
                id: asset.asset_id.to_string(),
            });
        }
        scanned += 1;
        if scanned > query.limits.max_nodes_scanned {
            return Err(InventoryError::QueryGovernorExceeded {
                metric: "nodes_scanned",
                limit: query.limits.max_nodes_scanned,
                observed: scanned,
            });
        }
        if eval_predicate(&query.predicate, &view, now_unix, max_stale_secs) {
            matched.insert(asset.asset_id.clone());
            if matched.len() > query.limits.max_results {
                let _ = matched.pop_last();
                truncated = true;
            }
        }
    }

    check_wall_clock_budget(elapsed(), query.limits.max_wall_clock_ms)?;

    Ok(QueryResult {
        query_id: query.query_id.clone(),
        asset_ids: matched.into_iter().collect(),
        scanned_count: scanned,
        truncated,
        outbox_event_emitted: false,
    })
}

/// Operational purpose of a [`DynamicGroup`], defaulting fail-closed to [`Self::Campaign`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum GroupPurpose {
    /// Action or campaign targeting group: excludes non-targetable assets and passive-only
    /// criticality classes (`Unknown`, `ClinicalLifeCritical`, `OtControl`, `VendorManaged`)
    /// into `excluded_passive_only`.
    #[default]
    Campaign,
    /// Passive observation or reporting group: includes matching passive-only assets without
    /// authorizing intrusive actions.
    PassiveObservation,
}

impl GroupPurpose {
    /// Canonical lowercase wire representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Campaign => "campaign",
            Self::PassiveObservation => "passive-observation",
        }
    }
}

/// Dynamic asset group backed by a bounded predicate with fail-closed campaign safety exclusion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DynamicGroup {
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Canonical group identifier.
    pub group_id: String,
    /// Human-readable group name.
    pub name: String,
    /// Membership filter predicate.
    pub predicate: QueryPredicate,
    /// Safety governor bounds.
    pub limits: QueryGovernorLimits,
    /// Group purpose controlling passive-only exclusion (defaults to [`GroupPurpose::Campaign`]).
    pub purpose: GroupPurpose,
}

/// Incremental membership diff returned by
/// [`crate::repository::InventoryRepository::evaluate_group`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DynamicGroupDiff {
    /// Current eligible group members.
    pub members: BTreeSet<AssetId>,
    /// Newly added members compared against `previous_members`.
    pub added: BTreeSet<AssetId>,
    /// Removed members compared against `previous_members`.
    pub removed: BTreeSet<AssetId>,
    /// Assets matching the raw predicate that were excluded because they default to passive-only
    /// observation or are non-targetable (e.g. quarantined/retired).
    pub excluded_passive_only: BTreeSet<AssetId>,
    /// Whether eligible members were truncated by `limits.max_results`.
    pub truncated: bool,
}

/// Evaluate incremental membership for a [`DynamicGroup`] against `previous_members` using the
/// live wall-clock watchdog (`Instant::now()`).
///
/// Membership truncation is permutation-invariant: when more than `limits.max_results` eligible
/// assets match, the lexicographically smallest `max_results` [`AssetId`]s are retained.
///
/// Wall-clock watchdog exhaustion fails closed with [`InventoryError::QueryGovernorExceeded`]
/// (`metric: "wall_clock_ms"`) without mutating state and should be treated by callers as a
/// retryable transient refusal or narrowed via smaller scan bounds. The monotonic timer is owned
/// internally so callers cannot bypass the wall-clock governor, and `previous_members` is bounded
/// to [`MAX_QUERY_RESULTS_CEILING`].
///
/// # Errors
///
/// Returns [`InventoryError`] if tenant, group limits, `previous_members` size, duplicate views,
/// predicate bounds, scan limits, or wall-clock limits fail.
#[cfg(test)]
pub(crate) fn evaluate_dynamic_group(
    group: &DynamicGroup,
    views: &[AssetQueryView<'_>],
    previous_members: &BTreeSet<AssetId>,
    now_unix: u64,
    max_stale_secs: u64,
) -> Result<DynamicGroupDiff, InventoryError> {
    let started_at = Instant::now();
    evaluate_dynamic_group_with_clock(
        group,
        views,
        previous_members,
        now_unix,
        max_stale_secs,
        || started_at.elapsed(),
    )
}

/// Evaluate incremental membership for a [`DynamicGroup`] using a crate-internal elapsed-time
/// meter for deterministic budget testing.
#[cfg(test)]
pub(crate) fn evaluate_dynamic_group_with_clock(
    group: &DynamicGroup,
    views: &[AssetQueryView<'_>],
    previous_members: &BTreeSet<AssetId>,
    now_unix: u64,
    max_stale_secs: u64,
    elapsed: impl FnMut() -> Duration,
) -> Result<DynamicGroupDiff, InventoryError> {
    evaluate_dynamic_group_iter_with_clock(
        group,
        views.iter().copied().map(Ok),
        previous_members,
        now_unix,
        max_stale_secs,
        elapsed,
    )
}

/// Evaluate incremental membership for a [`DynamicGroup`] lazily over a streaming iterator of
/// validated [`AssetQueryView`] items using a crate-internal elapsed-time meter.
pub(crate) fn evaluate_dynamic_group_iter_with_clock<'a>(
    group: &DynamicGroup,
    views: impl IntoIterator<Item = Result<AssetQueryView<'a>, InventoryError>>,
    previous_members: &BTreeSet<AssetId>,
    now_unix: u64,
    max_stale_secs: u64,
    mut elapsed: impl FnMut() -> Duration,
) -> Result<DynamicGroupDiff, InventoryError> {
    if group.tenant_id.is_nil() {
        return Err(InventoryError::NilTenant);
    }
    validate_canonical_token(&group.group_id, "dynamic_group.group_id")?;
    validate_printable_bounded(&group.name, "dynamic_group.name")?;
    group.limits.validate()?;
    group.predicate.validate_bounds(&group.limits)?;
    if previous_members.len() > MAX_QUERY_RESULTS_CEILING {
        return Err(InventoryError::QueryGovernorExceeded {
            metric: "previous_members",
            limit: MAX_QUERY_RESULTS_CEILING,
            observed: previous_members.len(),
        });
    }

    let mut members = BTreeSet::new();
    let mut excluded_passive_only = BTreeSet::new();
    let mut seen_assets = BTreeSet::new();
    let mut scanned = 0usize;
    let mut truncated = false;

    for view_res in views {
        check_wall_clock_budget(elapsed(), group.limits.max_wall_clock_ms)?;
        let view = view_res?;
        let asset = view.asset();
        if asset.tenant_id != group.tenant_id {
            return Err(InventoryError::TenantMismatch);
        }
        if !seen_assets.insert(&asset.asset_id) {
            return Err(InventoryError::DuplicateEntity {
                kind: "asset",
                id: asset.asset_id.to_string(),
            });
        }
        scanned += 1;
        if scanned > group.limits.max_nodes_scanned {
            return Err(InventoryError::QueryGovernorExceeded {
                metric: "nodes_scanned",
                limit: group.limits.max_nodes_scanned,
                observed: scanned,
            });
        }
        if !eval_predicate(&group.predicate, &view, now_unix, max_stale_secs) {
            continue;
        }
        let campaign_eligible = asset.is_targetable()
            && view
                .safety_profile
                .is_some_and(DeviceSafetyProfile::is_eligible_for_broad_campaign);
        if group.purpose == GroupPurpose::Campaign && !campaign_eligible {
            excluded_passive_only.insert(asset.asset_id.clone());
            continue;
        }
        members.insert(asset.asset_id.clone());
        if members.len() > group.limits.max_results {
            let _ = members.pop_last();
            truncated = true;
        }
    }

    let mut added = BTreeSet::new();
    for asset_id in &members {
        check_wall_clock_budget(elapsed(), group.limits.max_wall_clock_ms)?;
        if !previous_members.contains(asset_id) {
            added.insert(asset_id.clone());
        }
    }

    let mut removed = BTreeSet::new();
    for asset_id in previous_members {
        check_wall_clock_budget(elapsed(), group.limits.max_wall_clock_ms)?;
        if !members.contains(asset_id) {
            removed.insert(asset_id.clone());
        }
    }

    check_wall_clock_budget(elapsed(), group.limits.max_wall_clock_ms)?;

    Ok(DynamicGroupDiff {
        members,
        added,
        removed,
        excluded_passive_only,
        truncated,
    })
}

fn check_wall_clock_budget(
    elapsed: Duration,
    max_wall_clock_ms: u64,
) -> Result<(), InventoryError> {
    if elapsed > Duration::from_millis(max_wall_clock_ms) {
        let observed = usize::try_from(elapsed.as_millis()).unwrap_or(usize::MAX);
        let limit = usize::try_from(max_wall_clock_ms).unwrap_or(usize::MAX);
        return Err(InventoryError::QueryGovernorExceeded {
            metric: "wall_clock_ms",
            limit,
            observed,
        });
    }
    Ok(())
}

fn eval_predicate(
    predicate: &QueryPredicate,
    view: &AssetQueryView<'_>,
    now_unix: u64,
    max_stale_secs: u64,
) -> bool {
    match predicate {
        QueryPredicate::CriticalityEquals(expected) => {
            let actual = view
                .safety_profile
                .map_or(DeviceCriticality::Unknown, |p| p.criticality);
            actual == *expected
        }
        QueryPredicate::LifecycleEquals(expected) => view.asset().lifecycle_state == *expected,
        QueryPredicate::OsFamilyEquals(expected) => view
            .latest_snapshot()
            .is_some_and(|snap| snap.hardware_os.os_family == *expected),
        QueryPredicate::SoftwareProductPresent(product) => view
            .latest_snapshot()
            .is_some_and(|snap| snap.software.iter().any(|item| item.product == *product)),
        QueryPredicate::HasRelationshipKind(kind) => view.relationship_kinds.contains(kind),
        QueryPredicate::FreshnessEquals(expected) => {
            let asset = view.asset();
            let actual = evaluate_freshness(
                asset.last_seen_unix,
                asset.last_full_inventory_unix,
                now_unix,
                max_stale_secs,
            );
            actual == *expected
        }
        QueryPredicate::And(children) => {
            !children.is_empty()
                && children
                    .iter()
                    .all(|child| eval_predicate(child, view, now_unix, max_stale_secs))
        }
        QueryPredicate::Or(children) => children
            .iter()
            .any(|child| eval_predicate(child, view, now_unix, max_stale_secs)),
        QueryPredicate::Not(inner) => !eval_predicate(inner, view, now_unix, max_stale_secs),
    }
}
