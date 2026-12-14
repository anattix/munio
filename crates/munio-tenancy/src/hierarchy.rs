//! Tenant organisation hierarchy (OU tree) and site network-boundary location hints.
//!
//! Network boundaries (`Site` and [`IpPrefix`]) select non-authoritative location hints (such as
//! closest relay or site grouping) within an already-resolved tenant. Network origin never grants
//! or alters tenant authority.

use alloc::borrow::ToOwned;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;
use core::cmp::Ordering;
use core::fmt;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use munio_contracts::ids::is_canonical_identifier;
use munio_contracts::tenancy::TenantId;

use crate::error::TenancyError;
use crate::tenant::{MAX_DISPLAY_NAME_LEN, validate_display_text};

/// Maximum permitted depth of a tenant organisational unit hierarchy.
pub const MAX_ORG_HIERARCHY_DEPTH: usize = 32;

/// Maximum total number of organisational units permitted in a single tenant [`OrgHierarchy`].
pub const MAX_ORG_UNITS: usize = 4_096;

/// Maximum length for a relay URI entry attached to a site.
pub const MAX_RELAY_URI_LEN: usize = 256;

/// Maximum number of CIDR prefixes accepted by [`Site::new`].
pub const MAX_SITE_PREFIXES: usize = 256;

/// Maximum number of relay URIs accepted by [`Site::new`].
pub const MAX_RELAY_URIS: usize = 32;

const MAX_DNS_LABEL_LEN: usize = 63;

/// Canonical organisational unit identifier.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OrgUnitId(String);

impl OrgUnitId {
    /// Parse a canonical organisational unit identifier.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::InvalidIdentifier`] if `raw` is not a canonical lowercase ASCII
    /// identifier.
    pub fn parse(raw: &str) -> Result<Self, TenancyError> {
        if !is_canonical_identifier(raw) {
            return Err(TenancyError::InvalidIdentifier {
                field: "org_unit_id",
            });
        }
        Ok(Self(raw.to_owned()))
    }

    /// Return the canonical string representation.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for OrgUnitId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Structural kind of an organisational unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum OrgUnitKind {
    /// Top-level legal or operational organisation.
    Organisation,
    /// Physical or logical site.
    Site,
    /// Building or wing within a site.
    Building,
    /// Department or clinical division.
    Department,
    /// Operational unit or team.
    Unit,
}

/// Policy inheritance behavior for an organisational unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum InheritanceMode {
    /// Inherit policies from ancestors normally.
    Inherit,
    /// Block non-enforced policies inherited from ancestors above this unit.
    BlockInheritance,
    /// Mark policies attached to this unit as enforced across all descendants, even past blocks.
    Enforced,
}

/// Persisted snapshot record for rehydrating an [`OrgUnit`] through [`OrgUnit::restore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrgUnitRecord {
    /// Canonical organisational unit identifier.
    pub id: OrgUnitId,
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Optional parent organisational unit identifier.
    pub parent_id: Option<OrgUnitId>,
    /// Structural kind of this organisational unit.
    pub kind: OrgUnitKind,
    /// Display name of this organisational unit.
    pub display_name: String,
    /// Policy inheritance behavior.
    pub inheritance_mode: InheritanceMode,
    /// Monotonically increasing optimistic-concurrency revision (`>= 1`).
    pub revision: u64,
}

/// Single node in a tenant's organisational hierarchy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrgUnit {
    id: OrgUnitId,
    tenant_id: TenantId,
    parent_id: Option<OrgUnitId>,
    kind: OrgUnitKind,
    display_name: String,
    inheritance_mode: InheritanceMode,
    revision: u64,
}

impl OrgUnit {
    /// Construct a validated organisational unit at initial revision `1`.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::NilTenantForbidden`] if `tenant_id` is nil,
    /// [`TenancyError::HierarchyCycleDetected`] if `parent_id == Some(id)`, or
    /// [`TenancyError::InvalidIdentifier`] if `display_name` is invalid.
    pub fn new(
        id: OrgUnitId,
        tenant_id: TenantId,
        parent_id: Option<OrgUnitId>,
        kind: OrgUnitKind,
        display_name: &str,
        inheritance_mode: InheritanceMode,
    ) -> Result<Self, TenancyError> {
        Self::restore(OrgUnitRecord {
            id,
            tenant_id,
            parent_id,
            kind,
            display_name: display_name.to_owned(),
            inheritance_mode,
            revision: 1,
        })
    }

    /// Rehydrate a persisted [`OrgUnit`] from an [`OrgUnitRecord`], validating every domain
    /// invariant including monotonic revision (`>= 1`).
    ///
    /// Storage adapters implementing [`crate::ports::OrgHierarchyRepository`] MUST reconstruct
    /// persisted units through this boundary.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::NilTenantForbidden`] if `record.tenant_id` is nil,
    /// [`TenancyError::HierarchyCycleDetected`] if `record.parent_id == Some(record.id)`, or
    /// [`TenancyError::InvalidIdentifier`] if `record.display_name` is invalid or
    /// `record.revision == 0`.
    pub fn restore(record: OrgUnitRecord) -> Result<Self, TenancyError> {
        if record.tenant_id.is_nil() {
            return Err(TenancyError::NilTenantForbidden);
        }
        if record.parent_id.as_ref() == Some(&record.id) {
            return Err(TenancyError::HierarchyCycleDetected);
        }
        if record.revision == 0 {
            return Err(TenancyError::InvalidIdentifier { field: "revision" });
        }
        let display_name =
            validate_display_text(&record.display_name, MAX_DISPLAY_NAME_LEN, "display_name")?;
        Ok(Self {
            id: record.id,
            tenant_id: record.tenant_id,
            parent_id: record.parent_id,
            kind: record.kind,
            display_name,
            inheritance_mode: record.inheritance_mode,
            revision: record.revision,
        })
    }

    /// Export this organisational unit as a persistence-ready [`OrgUnitRecord`] snapshot.
    #[must_use]
    pub fn to_record(&self) -> OrgUnitRecord {
        OrgUnitRecord {
            id: self.id.clone(),
            tenant_id: self.tenant_id.clone(),
            parent_id: self.parent_id.clone(),
            kind: self.kind,
            display_name: self.display_name.clone(),
            inheritance_mode: self.inheritance_mode,
            revision: self.revision,
        }
    }

    fn bump_revision(&mut self) -> Result<(), TenancyError> {
        let next = self.revision.checked_add(1).ok_or(TenancyError::Conflict {
            expected_revision: self.revision,
            actual_revision: u64::MAX,
        })?;
        self.revision = next;
        Ok(())
    }

    /// Return the organisational unit identifier.
    #[must_use]
    pub const fn id(&self) -> &OrgUnitId {
        &self.id
    }

    /// Return the owning tenant identifier.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Return the optional parent organisational unit identifier.
    #[must_use]
    pub const fn parent_id(&self) -> Option<&OrgUnitId> {
        self.parent_id.as_ref()
    }

    /// Return the structural kind.
    #[must_use]
    pub const fn kind(&self) -> OrgUnitKind {
        self.kind
    }

    /// Return the display name.
    #[must_use]
    pub fn display_name(&self) -> &str {
        &self.display_name
    }

    /// Return the inheritance mode.
    #[must_use]
    pub const fn inheritance_mode(&self) -> InheritanceMode {
        self.inheritance_mode
    }

    /// Return the monotonically increasing optimistic-concurrency revision (`>= 1`).
    #[must_use]
    pub const fn revision(&self) -> u64 {
        self.revision
    }

    /// Re-parent this organisational unit under `parent_id`, advancing its revision monotonically.
    ///
    /// Rejects direct self-parenting immediately; multi-unit acyclicity, parent existence, and
    /// depth bounds MUST be validated atomically across the tenant's full [`OrgHierarchy`] via
    /// [`OrgHierarchy::apply_unit_validated`] or [`OrgHierarchy::from_units`] before persisting.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::HierarchyCycleDetected`] if `parent_id == Some(self.id())`, or
    /// [`TenancyError::Conflict`] if the revision counter overflows.
    pub fn reparent(&mut self, parent_id: Option<OrgUnitId>) -> Result<(), TenancyError> {
        if parent_id.as_ref() == Some(&self.id) {
            return Err(TenancyError::HierarchyCycleDetected);
        }
        self.bump_revision()?;
        self.parent_id = parent_id;
        Ok(())
    }

    /// Update the display name of this organisational unit, advancing its revision monotonically.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::InvalidIdentifier`] if `display_name` fails display validation, or
    /// [`TenancyError::Conflict`] if the revision counter overflows.
    pub fn rename(&mut self, display_name: &str) -> Result<(), TenancyError> {
        let validated = validate_display_text(display_name, MAX_DISPLAY_NAME_LEN, "display_name")?;
        self.bump_revision()?;
        self.display_name = validated;
        Ok(())
    }

    /// Update the policy inheritance mode of this organisational unit, advancing its revision
    /// monotonically.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::Conflict`] if the revision counter overflows.
    pub fn set_inheritance_mode(&mut self, mode: InheritanceMode) -> Result<(), TenancyError> {
        self.bump_revision()?;
        self.inheritance_mode = mode;
        Ok(())
    }

    /// Update the structural kind of this organisational unit, advancing its revision
    /// monotonically.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::Conflict`] if the revision counter overflows.
    pub fn set_kind(&mut self, kind: OrgUnitKind) -> Result<(), TenancyError> {
        self.bump_revision()?;
        self.kind = kind;
        Ok(())
    }
}

/// Validated, acyclic, depth-bounded organisational hierarchy owned by a single tenant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrgHierarchy {
    tenant_id: TenantId,
    units: BTreeMap<OrgUnitId, OrgUnit>,
}

impl OrgHierarchy {
    /// Construct an empty hierarchy for `tenant_id`.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::NilTenantForbidden`] if `tenant_id` is nil.
    pub fn new(tenant_id: TenantId) -> Result<Self, TenancyError> {
        if tenant_id.is_nil() {
            return Err(TenancyError::NilTenantForbidden);
        }
        Ok(Self {
            tenant_id,
            units: BTreeMap::new(),
        })
    }

    /// Construct a validated hierarchy from an arbitrary-order list of organisational units.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::NilTenantForbidden`] if `tenant_id` is nil,
    /// [`TenancyError::CollectionLimitExceeded`] if `units` exceeds [`MAX_ORG_UNITS`],
    /// [`TenancyError::CrossTenantAccessDenied`] if any unit belongs to a different tenant,
    /// [`TenancyError::DuplicateOrgUnit`] on duplicate identifiers,
    /// [`TenancyError::InvalidHierarchyParent`] if a referenced parent does not exist,
    /// [`TenancyError::HierarchyCycleDetected`] if any cycle exists, or
    /// [`TenancyError::HierarchyDepthExceeded`] if any chain exceeds [`MAX_ORG_HIERARCHY_DEPTH`].
    pub fn from_units(tenant_id: TenantId, units: Vec<OrgUnit>) -> Result<Self, TenancyError> {
        let mut hierarchy = Self::new(tenant_id)?;
        if units.len() > MAX_ORG_UNITS {
            return Err(TenancyError::CollectionLimitExceeded {
                field: "org_units",
                max: MAX_ORG_UNITS,
            });
        }
        for unit in units {
            if unit.tenant_id != hierarchy.tenant_id {
                return Err(TenancyError::CrossTenantAccessDenied);
            }
            if hierarchy.units.contains_key(&unit.id) {
                return Err(TenancyError::DuplicateOrgUnit);
            }
            hierarchy.units.insert(unit.id.clone(), unit);
        }
        for unit in hierarchy.units.values() {
            if let Some(parent_id) = &unit.parent_id
                && !hierarchy.units.contains_key(parent_id)
            {
                return Err(TenancyError::InvalidHierarchyParent);
            }
        }
        for id in hierarchy.units.keys() {
            let _ = hierarchy.walk_to_root(id)?;
        }
        Ok(hierarchy)
    }

    /// Return the owning tenant identifier.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Return the number of organisational units in the hierarchy.
    #[must_use]
    pub fn len(&self) -> usize {
        self.units.len()
    }

    /// Return `true` when the hierarchy contains no units.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.units.is_empty()
    }

    /// Look up an organisational unit by identifier.
    #[must_use]
    pub fn get(&self, id: &OrgUnitId) -> Option<&OrgUnit> {
        self.units.get(id)
    }

    /// Insert a new organisational unit whose parent (if any) is already present.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::CrossTenantAccessDenied`], [`TenancyError::DuplicateOrgUnit`],
    /// [`TenancyError::CollectionLimitExceeded`] if the hierarchy already holds [`MAX_ORG_UNITS`],
    /// [`TenancyError::InvalidHierarchyParent`], or [`TenancyError::HierarchyDepthExceeded`].
    pub fn insert(&mut self, unit: OrgUnit) -> Result<(), TenancyError> {
        if unit.tenant_id != self.tenant_id {
            return Err(TenancyError::CrossTenantAccessDenied);
        }
        if self.units.contains_key(&unit.id) {
            return Err(TenancyError::DuplicateOrgUnit);
        }
        if self.units.len() >= MAX_ORG_UNITS {
            return Err(TenancyError::CollectionLimitExceeded {
                field: "org_units",
                max: MAX_ORG_UNITS,
            });
        }
        if let Some(parent_id) = &unit.parent_id {
            let parent_chain = self.walk_to_root(parent_id).map_err(|err| match err {
                TenancyError::OrgUnitNotFound => TenancyError::InvalidHierarchyParent,
                other => other,
            })?;
            if parent_chain.len() >= MAX_ORG_HIERARCHY_DEPTH {
                return Err(TenancyError::HierarchyDepthExceeded);
            }
        }
        self.units.insert(unit.id.clone(), unit);
        Ok(())
    }

    fn walk_to_root<'a>(&'a self, start: &OrgUnitId) -> Result<Vec<&'a OrgUnit>, TenancyError> {
        let mut chain = Vec::new();
        let mut visited = BTreeSet::new();
        let mut cursor = Some(start);
        while let Some(id) = cursor {
            if !visited.insert(id) {
                return Err(TenancyError::HierarchyCycleDetected);
            }
            let unit = self.units.get(id).ok_or(TenancyError::OrgUnitNotFound)?;
            chain.push(unit);
            if chain.len() > MAX_ORG_HIERARCHY_DEPTH {
                return Err(TenancyError::HierarchyDepthExceeded);
            }
            cursor = unit.parent_id.as_ref();
        }
        chain.reverse();
        Ok(chain)
    }

    /// Return the full ancestry chain from root to `unit_id` (inclusive).
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::OrgUnitNotFound`] if `unit_id` is absent.
    pub fn ancestry_chain<'a>(
        &'a self,
        unit_id: &OrgUnitId,
    ) -> Result<Vec<&'a OrgUnit>, TenancyError> {
        self.walk_to_root(unit_id)
    }

    /// Compute the effective policy inheritance chain from root to `unit_id`.
    ///
    /// When a descendant unit specifies [`InheritanceMode::BlockInheritance`], non-enforced
    /// ancestors above it are excluded while [`InheritanceMode::Enforced`] ancestors remain active
    /// in root-to-target order.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::OrgUnitNotFound`] if `unit_id` is absent.
    pub fn effective_policy_chain<'a>(
        &'a self,
        unit_id: &OrgUnitId,
    ) -> Result<Vec<&'a OrgUnit>, TenancyError> {
        let chain = self.walk_to_root(unit_id)?;
        let last_block_idx = chain
            .iter()
            .rposition(|unit| unit.inheritance_mode == InheritanceMode::BlockInheritance);

        match last_block_idx {
            None => Ok(chain),
            Some(block_idx) => {
                let mut effective = Vec::with_capacity(chain.len());
                for (idx, unit) in chain.into_iter().enumerate() {
                    if idx < block_idx {
                        if unit.inheritance_mode == InheritanceMode::Enforced {
                            effective.push(unit);
                        }
                    } else {
                        effective.push(unit);
                    }
                }
                Ok(effective)
            }
        }
    }

    /// Return `true` iff `candidate_id` is equal to `ancestor_id` or descends from it.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::OrgUnitNotFound`] if either unit is absent from this hierarchy.
    pub fn is_descendant_or_self(
        &self,
        candidate_id: &OrgUnitId,
        ancestor_id: &OrgUnitId,
    ) -> Result<bool, TenancyError> {
        if !self.units.contains_key(ancestor_id) {
            return Err(TenancyError::OrgUnitNotFound);
        }
        let chain = self.walk_to_root(candidate_id)?;
        Ok(chain.iter().any(|unit| &unit.id == ancestor_id))
    }

    /// Atomically validate inserting or replacing `unit` against this entire tenant hierarchy,
    /// returning the validated post-mutation [`OrgHierarchy`] without mutating `self` on failure.
    ///
    /// Storage adapters implementing [`crate::ports::OrgHierarchyRepository::save_unit`] MUST run
    /// this full-aggregate validation (or an equivalent [`Self::from_units`] check) inside a
    /// serialized tenant transaction so concurrent unit mutations can never commit cycles, dangling
    /// parent references, or trees exceeding [`MAX_ORG_HIERARCHY_DEPTH`] or [`MAX_ORG_UNITS`].
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::CrossTenantAccessDenied`], [`TenancyError::CollectionLimitExceeded`],
    /// [`TenancyError::InvalidHierarchyParent`], [`TenancyError::HierarchyCycleDetected`], or
    /// [`TenancyError::HierarchyDepthExceeded`].
    pub fn apply_unit_validated(&self, unit: OrgUnit) -> Result<Self, TenancyError> {
        if unit.tenant_id != self.tenant_id {
            return Err(TenancyError::CrossTenantAccessDenied);
        }
        let mut next_units: Vec<OrgUnit> = self
            .units
            .values()
            .filter(|existing| existing.id != unit.id)
            .cloned()
            .collect();
        next_units.push(unit);
        Self::from_units(self.tenant_id.clone(), next_units)
    }
}

/// Canonical site identifier.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SiteId(String);

impl SiteId {
    /// Parse a canonical site identifier.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::InvalidIdentifier`] if `raw` is not a canonical lowercase ASCII
    /// identifier.
    pub fn parse(raw: &str) -> Result<Self, TenancyError> {
        if !is_canonical_identifier(raw) {
            return Err(TenancyError::InvalidIdentifier { field: "site_id" });
        }
        Ok(Self(raw.to_owned()))
    }

    /// Return the canonical string representation.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SiteId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum IpPrefixRepr {
    V4 { network: u32, prefix_len: u8 },
    V6 { network: u128, prefix_len: u8 },
}

/// Canonical IPv4 or IPv6 CIDR prefix.
///
/// The internal representation is private so callers must construct validated prefixes through
/// [`Self::parse`], [`Self::new_v4`], or [`Self::new_v6`] and cannot construct prefixes with
/// out-of-range lengths, non-zero host bits, or IPv4-mapped IPv6 prefixes (`::ffff:0:0/96` and
/// narrower):
///
/// ```
/// use munio_tenancy::hierarchy::IpPrefix;
/// let prefix = IpPrefix::parse("10.20.0.0/16")?;
/// assert_eq!(prefix.prefix_len(), 16);
/// # Ok::<(), munio_tenancy::error::TenancyError>(())
/// ```
///
/// Direct tuple construction (`E0423`) and private field access (`E0616`) are rejected at compile
/// time and verified with exact rustc diagnostic-code assertions in the crate's integration test
/// suite (`tests/privacy_compile_fail.rs`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IpPrefix(IpPrefixRepr);

const IPV4_MAPPED_V6_PREFIX_HIGH: u128 = 0xffff;

const fn is_ipv4_mapped_v6_prefix(network: u128, prefix_len: u8) -> bool {
    prefix_len >= 96 && (network >> 32) == IPV4_MAPPED_V6_PREFIX_HIGH
}

const fn canonicalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    }
}

const fn ipv4_mask(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else {
        !0u32 << (32 - prefix_len)
    }
}

const fn ipv6_mask(prefix_len: u8) -> u128 {
    if prefix_len == 0 {
        0
    } else {
        !0u128 << (128 - prefix_len)
    }
}

fn parse_prefix_len_strict(raw: &str, max_len: u8) -> Result<u8, TenancyError> {
    let bytes = raw.as_bytes();
    if !bytes.iter().all(u8::is_ascii_digit) {
        return Err(TenancyError::InvalidNetworkPrefix);
    }
    if bytes.len() > 1 && bytes[0] == b'0' {
        return Err(TenancyError::InvalidNetworkPrefix);
    }
    let val = raw
        .parse::<u8>()
        .map_err(|_| TenancyError::InvalidNetworkPrefix)?;
    if val > max_len {
        return Err(TenancyError::InvalidNetworkPrefix);
    }
    Ok(val)
}

impl IpPrefix {
    /// Construct a validated canonical IPv4 CIDR prefix (`prefix_len <= 32`, zero host bits).
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::InvalidNetworkPrefix`] if `prefix_len > 32` or host bits are set.
    pub fn new_v4(network: Ipv4Addr, prefix_len: u8) -> Result<Self, TenancyError> {
        if prefix_len > 32 {
            return Err(TenancyError::InvalidNetworkPrefix);
        }
        let raw = u32::from(network);
        let mask = ipv4_mask(prefix_len);
        if raw & !mask != 0 {
            return Err(TenancyError::InvalidNetworkPrefix);
        }
        Ok(Self(IpPrefixRepr::V4 {
            network: raw,
            prefix_len,
        }))
    }

    /// Construct a validated canonical IPv6 CIDR prefix (`prefix_len <= 128`, zero host bits).
    ///
    /// Rejects IPv4-mapped IPv6 prefixes (`::ffff:0:0/96` and narrower) so IPv4 networks are
    /// always represented canonically as IPv4 prefixes via [`Self::new_v4`].
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::InvalidNetworkPrefix`] if `prefix_len > 128`, host bits are set,
    /// or the prefix lies inside `::ffff:0:0/96`.
    pub fn new_v6(network: Ipv6Addr, prefix_len: u8) -> Result<Self, TenancyError> {
        if prefix_len > 128 {
            return Err(TenancyError::InvalidNetworkPrefix);
        }
        let raw = u128::from(network);
        let mask = ipv6_mask(prefix_len);
        if raw & !mask != 0 || is_ipv4_mapped_v6_prefix(raw, prefix_len) {
            return Err(TenancyError::InvalidNetworkPrefix);
        }
        Ok(Self(IpPrefixRepr::V6 {
            network: raw,
            prefix_len,
        }))
    }

    /// Parse a strict canonical CIDR notation string (e.g. `10.20.0.0/16` or `2001:db8::/32`).
    ///
    /// Rejects whitespace, leading zeros in prefix length, out-of-range prefix lengths, and
    /// non-zero host bits outside the prefix mask.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::InvalidNetworkPrefix`] if `cidr` is malformed or non-canonical.
    pub fn parse(cidr: &str) -> Result<Self, TenancyError> {
        let Some((addr_str, len_str)) = cidr.split_once('/') else {
            return Err(TenancyError::InvalidNetworkPrefix);
        };
        if len_str.contains('/') {
            return Err(TenancyError::InvalidNetworkPrefix);
        }
        let addr = addr_str
            .parse::<IpAddr>()
            .map_err(|_| TenancyError::InvalidNetworkPrefix)?;
        match addr {
            IpAddr::V4(v4) => {
                let prefix_len = parse_prefix_len_strict(len_str, 32)?;
                Self::new_v4(v4, prefix_len)
            }
            IpAddr::V6(v6) => {
                let prefix_len = parse_prefix_len_strict(len_str, 128)?;
                Self::new_v6(v6, prefix_len)
            }
        }
    }

    /// Return the canonical network address with host bits zeroed.
    #[must_use]
    pub const fn network(&self) -> IpAddr {
        match self.0 {
            IpPrefixRepr::V4 { network, .. } => IpAddr::V4(Ipv4Addr::from_bits(network)),
            IpPrefixRepr::V6 { network, .. } => IpAddr::V6(Ipv6Addr::from_bits(network)),
        }
    }

    /// Return the CIDR prefix length.
    #[must_use]
    pub const fn prefix_len(&self) -> u8 {
        match self.0 {
            IpPrefixRepr::V4 { prefix_len, .. } | IpPrefixRepr::V6 { prefix_len, .. } => prefix_len,
        }
    }

    /// Return `true` iff this is an IPv4 CIDR prefix.
    #[must_use]
    pub const fn is_v4(&self) -> bool {
        matches!(self.0, IpPrefixRepr::V4 { .. })
    }

    /// Return `true` iff this is an IPv6 CIDR prefix.
    #[must_use]
    pub const fn is_v6(&self) -> bool {
        matches!(self.0, IpPrefixRepr::V6 { .. })
    }

    /// Return `true` iff `ip` falls within this CIDR prefix.
    ///
    /// IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) are canonicalized to their underlying IPv4
    /// address (`a.b.c.d`) before matching, so `::ffff:a.b.c.d` and `a.b.c.d` always produce
    /// identical match results across every IPv4 and IPv6 prefix (including `::/0`).
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.0, canonicalize_ip(ip)) {
            (
                IpPrefixRepr::V4 {
                    network,
                    prefix_len,
                },
                IpAddr::V4(v4),
            ) => (u32::from(v4) & ipv4_mask(prefix_len)) == network,
            (
                IpPrefixRepr::V6 {
                    network,
                    prefix_len,
                },
                IpAddr::V6(v6),
            ) => (u128::from(v6) & ipv6_mask(prefix_len)) == network,
            (IpPrefixRepr::V4 { .. }, IpAddr::V6(_)) | (IpPrefixRepr::V6 { .. }, IpAddr::V4(_)) => {
                false
            }
        }
    }
}

impl fmt::Display for IpPrefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            IpPrefixRepr::V4 {
                network,
                prefix_len,
            } => write!(f, "{}/{prefix_len}", Ipv4Addr::from(network)),
            IpPrefixRepr::V6 {
                network,
                prefix_len,
            } => write!(f, "{}/{prefix_len}", Ipv6Addr::from(network)),
        }
    }
}

fn is_disallowed_relay_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    a == 0
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_documentation()
        || (a == 100 && (64..=127).contains(&b))
        || (a == 192 && b == 0 && c == 0)
        || (a == 192 && b == 88 && c == 99)
        || (a == 198 && (b == 18 || b == 19))
        || a >= 240
}

fn is_allowed_relay_ipv6(ip: Ipv6Addr) -> bool {
    let segs = ip.segments();
    // Explicit allowlist-first policy: admit only IANA Global Unicast (`2000::/3`), then exclude
    // special-purpose, transition, benchmarking, and documentation ranges inside `2000::/3`.
    // Everything outside `2000::/3` (unspecified, loopback, IPv4-mapped/compatible, NAT64
    // `64:ff9b::/96` and local-use translation `64:ff9b:1::/48`, discard `100::/64` and dummy
    // `100:0:0:1::/64`, SRv6 SIDs `5f00::/16`, ULA `fc00::/7`, link-local `fe80::/10`, site-local
    // `fec0::/10`, multicast `ff00::/8`, and unallocated space) is rejected by default.
    if (segs[0] & 0xe000) != 0x2000 {
        return false;
    }
    let is_ietf_protocol_assignments = segs[0] == 0x2001 && segs[1] < 0x0200;
    let is_rfc3849_documentation = segs[0] == 0x2001 && segs[1] == 0x0db8;
    let is_6to4 = segs[0] == 0x2002;
    let is_rfc9637_documentation = segs[0] == 0x3fff && segs[1] < 0x1000;
    !(is_ietf_protocol_assignments
        || is_rfc3849_documentation
        || is_6to4
        || is_rfc9637_documentation)
}

fn is_whatwg_numeric_ipv4_label(label: &str) -> bool {
    !label.is_empty()
        && (label.bytes().all(|b| b.is_ascii_digit())
            || label
                .strip_prefix("0x")
                .is_some_and(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit())))
}

fn validate_relay_uri(raw: &str) -> Result<String, TenancyError> {
    let text = validate_display_text(raw, MAX_RELAY_URI_LEN, "relay_uri")?;
    if text.chars().any(char::is_whitespace) {
        return Err(TenancyError::InvalidIdentifier { field: "relay_uri" });
    }
    let rest = text
        .strip_prefix("https://")
        .or_else(|| text.strip_prefix("tls://"))
        .ok_or(TenancyError::InvalidIdentifier { field: "relay_uri" })?;
    let authority = match rest.find(['/', '?', '#']) {
        Some(idx) => &rest[..idx],
        None => rest,
    };
    // Empty authority and embedded userinfo (`@`) are rejected below by the strict IPv6/DNS-host
    // and numeric-port parsers.
    let port_opt = if let Some(after_open) = authority.strip_prefix('[') {
        let Some((v6_host, suffix)) = after_open.split_once(']') else {
            return Err(TenancyError::InvalidIdentifier { field: "relay_uri" });
        };
        if !v6_host.bytes().all(|b| !b.is_ascii_uppercase()) {
            return Err(TenancyError::InvalidIdentifier { field: "relay_uri" });
        }
        let Ok(v6_addr) = v6_host.parse::<Ipv6Addr>() else {
            return Err(TenancyError::InvalidIdentifier { field: "relay_uri" });
        };
        if !is_allowed_relay_ipv6(v6_addr) {
            return Err(TenancyError::InvalidIdentifier { field: "relay_uri" });
        }
        if suffix.is_empty() {
            None
        } else if let Some(port_str) = suffix.strip_prefix(':') {
            Some(port_str)
        } else {
            return Err(TenancyError::InvalidIdentifier { field: "relay_uri" });
        }
    } else {
        let (host, port_opt) = match authority.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        };
        let bytes = host.as_bytes();
        let valid_labels = !bytes.is_empty()
            && host.split('.').all(|label| {
                let lb = label.as_bytes();
                !lb.is_empty()
                    && lb.len() <= MAX_DNS_LABEL_LEN
                    && lb[0] != b'-'
                    && lb[lb.len() - 1] != b'-'
                    && lb
                        .iter()
                        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            });
        if !valid_labels {
            return Err(TenancyError::InvalidIdentifier { field: "relay_uri" });
        }
        if host == "localhost" || host.ends_with(".localhost") {
            return Err(TenancyError::InvalidIdentifier { field: "relay_uri" });
        }
        if let Some(last_label) = host.rsplit('.').next()
            && is_whatwg_numeric_ipv4_label(last_label)
        {
            let Ok(v4_addr) = host.parse::<Ipv4Addr>() else {
                return Err(TenancyError::InvalidIdentifier { field: "relay_uri" });
            };
            if is_disallowed_relay_ipv4(v4_addr) {
                return Err(TenancyError::InvalidIdentifier { field: "relay_uri" });
            }
        }
        port_opt
    };
    if let Some(port_str) = port_opt {
        if port_str.starts_with('0') || !port_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err(TenancyError::InvalidIdentifier { field: "relay_uri" });
        }
        port_str
            .parse::<u16>()
            .map_err(|_| TenancyError::InvalidIdentifier { field: "relay_uri" })?;
    }
    Ok(text)
}

/// Fallback behavior when no tenant site CIDR matches an endpoint's observed IP address.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum BoundaryFallback {
    /// Assign the endpoint to a specific default site owned by the same tenant.
    DefaultSite(SiteId),
    /// Leave site location hint unassigned.
    Unassigned,
}

/// Persisted snapshot record for rehydrating a [`Site`] through [`Site::restore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiteRecord {
    /// Canonical site identifier.
    pub id: SiteId,
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Optional associated organisational unit identifier.
    pub org_unit_id: Option<OrgUnitId>,
    /// Site display name.
    pub name: String,
    /// Validated CIDR prefixes associated with this site.
    pub prefixes: Vec<IpPrefix>,
    /// Relay endpoint hint URIs configured for this site.
    pub relay_uris: Vec<String>,
    /// Monotonically increasing optimistic-concurrency revision (`>= 1`).
    pub revision: u64,
}

/// Physical or logical site within a tenant used for non-authoritative location hints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Site {
    id: SiteId,
    tenant_id: TenantId,
    org_unit_id: Option<OrgUnitId>,
    name: String,
    prefixes: Vec<IpPrefix>,
    relay_uris: Vec<String>,
    revision: u64,
}

impl Site {
    /// Construct a validated tenant site at initial revision `1`.
    ///
    /// Relay URI validation checks literal destination syntax and IP classification only
    /// (`https://`/`tls://`, canonical non-zero decimal ports without leading zeros, rejection of
    /// `localhost`/`*.localhost`, rejection of non-global IANA IPv4 special-purpose ranges
    /// including `192.88.99.0/24`, and allowlist-first IPv6 admission limited to `2000::/3`
    /// excluding `2001::/23`, `2001:db8::/32`, `2002::/16`, and `3fff::/20`). Network adapters
    /// dialing a DNS-named relay URI MUST also enforce destination-IP policy after DNS resolution
    /// and disable cross-origin automatic redirects (see [`Self::relay_uris`]).
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::NilTenantForbidden`] if `tenant_id` is nil,
    /// [`TenancyError::CollectionLimitExceeded`] if `prefixes` exceeds [`MAX_SITE_PREFIXES`] or
    /// `relay_uris` exceeds [`MAX_RELAY_URIS`], or [`TenancyError::InvalidIdentifier`] if `name`
    /// or any `relay_uris` entry is invalid.
    pub fn new(
        id: SiteId,
        tenant_id: TenantId,
        org_unit_id: Option<OrgUnitId>,
        name: &str,
        prefixes: Vec<IpPrefix>,
        relay_uris: Vec<String>,
    ) -> Result<Self, TenancyError> {
        Self::restore(SiteRecord {
            id,
            tenant_id,
            org_unit_id,
            name: name.to_owned(),
            prefixes,
            relay_uris,
            revision: 1,
        })
    }

    /// Rehydrate a persisted [`Site`] from a [`SiteRecord`], validating every domain invariant
    /// including relay destination policy and monotonic revision (`>= 1`).
    ///
    /// Storage adapters implementing [`crate::ports::SiteRepository`] MUST reconstruct persisted
    /// sites through this boundary.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::NilTenantForbidden`] if `record.tenant_id` is nil,
    /// [`TenancyError::CollectionLimitExceeded`] if `record.prefixes` or `record.relay_uris`
    /// exceeds its bound, or [`TenancyError::InvalidIdentifier`] if `record.revision == 0`,
    /// `record.name` is invalid, or any relay URI fails validation.
    pub fn restore(record: SiteRecord) -> Result<Self, TenancyError> {
        if record.tenant_id.is_nil() {
            return Err(TenancyError::NilTenantForbidden);
        }
        if record.revision == 0 {
            return Err(TenancyError::InvalidIdentifier { field: "revision" });
        }
        if record.prefixes.len() > MAX_SITE_PREFIXES {
            return Err(TenancyError::CollectionLimitExceeded {
                field: "prefixes",
                max: MAX_SITE_PREFIXES,
            });
        }
        if record.relay_uris.len() > MAX_RELAY_URIS {
            return Err(TenancyError::CollectionLimitExceeded {
                field: "relay_uris",
                max: MAX_RELAY_URIS,
            });
        }
        let name = validate_display_text(&record.name, MAX_DISPLAY_NAME_LEN, "site_name")?;
        let mut validated_relays = Vec::with_capacity(record.relay_uris.len());
        for uri in record.relay_uris {
            validated_relays.push(validate_relay_uri(&uri)?);
        }
        Ok(Self {
            id: record.id,
            tenant_id: record.tenant_id,
            org_unit_id: record.org_unit_id,
            name,
            prefixes: record.prefixes,
            relay_uris: validated_relays,
            revision: record.revision,
        })
    }

    /// Export this site as a persistence-ready [`SiteRecord`] snapshot.
    #[must_use]
    pub fn to_record(&self) -> SiteRecord {
        SiteRecord {
            id: self.id.clone(),
            tenant_id: self.tenant_id.clone(),
            org_unit_id: self.org_unit_id.clone(),
            name: self.name.clone(),
            prefixes: self.prefixes.clone(),
            relay_uris: self.relay_uris.clone(),
            revision: self.revision,
        }
    }

    fn bump_revision(&mut self) -> Result<(), TenancyError> {
        let next = self.revision.checked_add(1).ok_or(TenancyError::Conflict {
            expected_revision: self.revision,
            actual_revision: u64::MAX,
        })?;
        self.revision = next;
        Ok(())
    }

    /// Return the site identifier.
    #[must_use]
    pub const fn id(&self) -> &SiteId {
        &self.id
    }

    /// Return the owning tenant identifier.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Return the optional associated organisational unit identifier.
    #[must_use]
    pub const fn org_unit_id(&self) -> Option<&OrgUnitId> {
        self.org_unit_id.as_ref()
    }

    /// Return the site name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Return the site network prefixes.
    #[must_use]
    pub fn prefixes(&self) -> &[IpPrefix] {
        &self.prefixes
    }

    /// Return the monotonically increasing optimistic-concurrency revision (`>= 1`).
    #[must_use]
    pub const fn revision(&self) -> u64 {
        self.revision
    }

    /// Update the display name of this site, advancing its revision monotonically.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::InvalidIdentifier`] if `name` fails display validation, or
    /// [`TenancyError::Conflict`] if the revision counter overflows.
    pub fn rename(&mut self, name: &str) -> Result<(), TenancyError> {
        let validated = validate_display_text(name, MAX_DISPLAY_NAME_LEN, "site_name")?;
        self.bump_revision()?;
        self.name = validated;
        Ok(())
    }

    /// Associate or disassociate this site with an organisational unit, advancing its revision
    /// monotonically.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::Conflict`] if the revision counter overflows.
    pub fn set_org_unit(&mut self, org_unit_id: Option<OrgUnitId>) -> Result<(), TenancyError> {
        self.bump_revision()?;
        self.org_unit_id = org_unit_id;
        Ok(())
    }

    /// Replace this site's CIDR prefixes, enforcing [`MAX_SITE_PREFIXES`] and advancing its
    /// revision monotonically.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::CollectionLimitExceeded`] if `prefixes` exceeds
    /// [`MAX_SITE_PREFIXES`], or [`TenancyError::Conflict`] if the revision counter overflows.
    pub fn replace_prefixes(&mut self, prefixes: Vec<IpPrefix>) -> Result<(), TenancyError> {
        if prefixes.len() > MAX_SITE_PREFIXES {
            return Err(TenancyError::CollectionLimitExceeded {
                field: "prefixes",
                max: MAX_SITE_PREFIXES,
            });
        }
        self.bump_revision()?;
        self.prefixes = prefixes;
        Ok(())
    }

    /// Replace this site's relay hint URIs, enforcing [`MAX_RELAY_URIS`] and destination URI
    /// validation, and advancing its revision monotonically.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::CollectionLimitExceeded`] if `relay_uris` exceeds
    /// [`MAX_RELAY_URIS`], [`TenancyError::InvalidIdentifier`] if any URI fails validation, or
    /// [`TenancyError::Conflict`] if the revision counter overflows.
    pub fn replace_relay_uris(&mut self, relay_uris: Vec<String>) -> Result<(), TenancyError> {
        if relay_uris.len() > MAX_RELAY_URIS {
            return Err(TenancyError::CollectionLimitExceeded {
                field: "relay_uris",
                max: MAX_RELAY_URIS,
            });
        }
        let mut validated_relays = Vec::with_capacity(relay_uris.len());
        for uri in relay_uris {
            validated_relays.push(validate_relay_uri(&uri)?);
        }
        self.bump_revision()?;
        self.relay_uris = validated_relays;
        Ok(())
    }

    /// Return the configured site relay URIs.
    ///
    /// # Destination Trust Contract
    ///
    /// Tenant-configured site relay URIs are endpoint-dialed connection hints only: control-plane
    /// server components MUST NEVER perform server-initiated outbound connections to these URIs.
    /// Construction rejects `localhost`, `*.localhost`, non-canonical leading-zero ports, non-global
    /// literal IPv4 addresses (loopback, unspecified, private, CGNAT, link-local, protocol
    /// assignments, deprecated 6to4 relay anycast `192.88.99.0/24`, benchmarking, documentation,
    /// multicast, and reserved), and every literal IPv6 address outside IANA Global Unicast
    /// (`2000::/3`) or within reviewed special-purpose exclusions (`2001::/23`, `2001:db8::/32`,
    /// `2002::/16`, and `3fff::/20`). Any component that dials a DNS-named relay URI MUST
    /// additionally enforce destination-IP policy after DNS resolution and disable cross-origin
    /// automatic HTTP redirects, because static URI checks cannot prevent DNS rebinding.
    #[must_use]
    pub fn relay_uris(&self) -> &[String] {
        &self.relay_uris
    }
}

/// Non-authoritative location hint derived from site network boundaries.
///
/// This hint may inform relay selection or operational grouping inside an already-authenticated
/// tenant context; it must never be used to assign or override tenant authority.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SiteLocationHint {
    /// Matched a configured site prefix via longest-prefix match.
    Matched {
        /// Matched site identifier.
        site_id: SiteId,
        /// Longest matching CIDR prefix length.
        matched_prefix_len: u8,
    },
    /// Fell back to the tenant's configured default site.
    FallbackDefault {
        /// Default site identifier.
        site_id: SiteId,
    },
    /// No site matched and no fallback site was configured.
    Unassigned,
}

/// Select a deterministic, non-authoritative [`SiteLocationHint`] for `client_ip` within `tenant_id`.
///
/// IPv4-mapped IPv6 client addresses (`::ffff:a.b.c.d`) are canonicalized to `a.b.c.d` before
/// matching so dual-stack socket endpoints yield identical hints and matched prefix lengths
/// regardless of whether the address is represented as IPv4 or IPv4-mapped IPv6. Longest-prefix
/// match wins, breaking equal-length ties deterministically by lexical [`SiteId`] order.
/// Any site belonging to a different tenant causes immediate fail-closed denial.
///
/// # Errors
///
/// Returns [`TenancyError::NilTenantForbidden`] if `tenant_id` is nil,
/// [`TenancyError::CrossTenantAccessDenied`] if any site in `sites` belongs to another tenant, or
/// [`TenancyError::InvalidIdentifier`] if a `DefaultSite` fallback references a site not present
/// in `sites`.
pub fn select_location_hint(
    tenant_id: &TenantId,
    client_ip: IpAddr,
    sites: &[Site],
    fallback: &BoundaryFallback,
) -> Result<SiteLocationHint, TenancyError> {
    if tenant_id.is_nil() {
        return Err(TenancyError::NilTenantForbidden);
    }
    let canonical_ip = canonicalize_ip(client_ip);
    let mut best: Option<(&SiteId, u8)> = None;
    for site in sites {
        if &site.tenant_id != tenant_id {
            return Err(TenancyError::CrossTenantAccessDenied);
        }
        for prefix in &site.prefixes {
            if prefix.contains(canonical_ip) {
                let prefix_len = prefix.prefix_len();
                let should_replace = match best {
                    None => true,
                    Some((best_id, best_len)) => matches!(
                        prefix_len
                            .cmp(&best_len)
                            .then_with(|| best_id.cmp(&site.id)),
                        Ordering::Greater
                    ),
                };
                if should_replace {
                    best = Some((&site.id, prefix_len));
                }
            }
        }
    }
    if let Some((site_id, matched_prefix_len)) = best {
        return Ok(SiteLocationHint::Matched {
            site_id: site_id.clone(),
            matched_prefix_len,
        });
    }
    match fallback {
        BoundaryFallback::Unassigned => Ok(SiteLocationHint::Unassigned),
        BoundaryFallback::DefaultSite(default_id) => {
            if sites.iter().any(|site| &site.id == default_id) {
                Ok(SiteLocationHint::FallbackDefault {
                    site_id: default_id.clone(),
                })
            } else {
                Err(TenancyError::InvalidIdentifier {
                    field: "default_site_id",
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::{format, vec};

    use super::*;

    fn tenant_a() -> TenantId {
        TenantId::from_bytes([0x11; 16])
    }

    fn tenant_b() -> TenantId {
        TenantId::from_bytes([0x22; 16])
    }

    #[test]
    fn org_hierarchy_validates_cycles_depth_inheritance_and_ancestry() -> Result<(), TenancyError> {
        assert_eq!(
            OrgHierarchy::new(TenantId::nil()),
            Err(TenancyError::NilTenantForbidden)
        );
        assert_eq!(
            OrgUnitId::parse("Bad Upper"),
            Err(TenancyError::InvalidIdentifier {
                field: "org_unit_id"
            })
        );

        let root_id = OrgUnitId::parse("org-root")?;
        let site_id = OrgUnitId::parse("site-lyon")?;
        let dept_id = OrgUnitId::parse("dept-icu")?;
        let team_id = OrgUnitId::parse("unit-beds")?;

        assert_eq!(format!("{root_id}"), "org-root");
        assert_eq!(root_id.as_str(), "org-root");

        // Self-parent is rejected immediately.
        assert_eq!(
            OrgUnit::new(
                root_id.clone(),
                tenant_a(),
                Some(root_id.clone()),
                OrgUnitKind::Organisation,
                "Root",
                InheritanceMode::Inherit
            ),
            Err(TenancyError::HierarchyCycleDetected)
        );
        assert_eq!(
            OrgUnit::new(
                root_id.clone(),
                TenantId::nil(),
                None,
                OrgUnitKind::Organisation,
                "Root",
                InheritanceMode::Inherit
            ),
            Err(TenancyError::NilTenantForbidden)
        );

        let root = OrgUnit::new(
            root_id.clone(),
            tenant_a(),
            None,
            OrgUnitKind::Organisation,
            "Hospital Group",
            InheritanceMode::Enforced,
        )?;
        let site = OrgUnit::new(
            site_id.clone(),
            tenant_a(),
            Some(root_id.clone()),
            OrgUnitKind::Site,
            "Lyon Campus",
            InheritanceMode::Inherit,
        )?;
        let dept = OrgUnit::new(
            dept_id.clone(),
            tenant_a(),
            Some(site_id.clone()),
            OrgUnitKind::Department,
            "Intensive Care",
            InheritanceMode::BlockInheritance,
        )?;
        let team = OrgUnit::new(
            team_id.clone(),
            tenant_a(),
            Some(dept_id.clone()),
            OrgUnitKind::Unit,
            "Bedside Monitors",
            InheritanceMode::Inherit,
        )?;
        assert_eq!(root.id(), &root_id);
        assert_eq!(root.tenant_id(), &tenant_a());
        assert_eq!(root.parent_id(), None);
        assert_eq!(site.parent_id(), Some(&root_id));
        assert_eq!(root.kind(), OrgUnitKind::Organisation);
        assert_eq!(root.display_name(), "Hospital Group");
        assert_eq!(root.inheritance_mode(), InheritanceMode::Enforced);

        // Out-of-order construction works via from_units.
        let hierarchy = OrgHierarchy::from_units(
            tenant_a(),
            vec![team.clone(), dept.clone(), site.clone(), root.clone()],
        )?;
        assert_eq!(hierarchy.tenant_id(), &tenant_a());
        assert_eq!(hierarchy.len(), 4);
        assert!(!hierarchy.is_empty());
        assert_eq!(hierarchy.get(&site_id), Some(&site));

        let full_ids: Vec<&str> = hierarchy
            .ancestry_chain(&team_id)?
            .into_iter()
            .map(|u| u.id().as_str())
            .collect();
        assert_eq!(
            full_ids,
            vec!["org-root", "site-lyon", "dept-icu", "unit-beds"]
        );

        // BlockInheritance at dept-icu prunes non-enforced site-lyon, preserves enforced org-root.
        let eff_ids: Vec<&str> = hierarchy
            .effective_policy_chain(&team_id)?
            .into_iter()
            .map(|u| u.id().as_str())
            .collect();
        assert_eq!(eff_ids, vec!["org-root", "dept-icu", "unit-beds"]);

        // Above block, normal chain applies.
        let site_eff: Vec<&str> = hierarchy
            .effective_policy_chain(&site_id)?
            .into_iter()
            .map(|u| u.id().as_str())
            .collect();
        assert_eq!(site_eff, vec!["org-root", "site-lyon"]);

        assert!(hierarchy.is_descendant_or_self(&team_id, &root_id)?);
        assert!(hierarchy.is_descendant_or_self(&team_id, &team_id)?);
        assert!(!hierarchy.is_descendant_or_self(&site_id, &team_id)?);

        let missing = OrgUnitId::parse("missing")?;
        assert_eq!(
            hierarchy.is_descendant_or_self(&team_id, &missing),
            Err(TenancyError::OrgUnitNotFound)
        );
        assert_eq!(
            hierarchy.ancestry_chain(&missing),
            Err(TenancyError::OrgUnitNotFound)
        );

        // Two-node cycle rejected.
        let a_id = OrgUnitId::parse("a")?;
        let b_id = OrgUnitId::parse("b")?;
        let cyc_a = OrgUnit::new(
            a_id.clone(),
            tenant_a(),
            Some(b_id.clone()),
            OrgUnitKind::Unit,
            "A",
            InheritanceMode::Inherit,
        )?;
        let cyc_b = OrgUnit::new(
            b_id,
            tenant_a(),
            Some(a_id),
            OrgUnitKind::Unit,
            "B",
            InheritanceMode::Inherit,
        )?;
        assert_eq!(
            OrgHierarchy::from_units(tenant_a(), vec![cyc_a, cyc_b]),
            Err(TenancyError::HierarchyCycleDetected)
        );

        // Cross-tenant, duplicate, and missing parent checks.
        let foreign = OrgUnit::new(
            OrgUnitId::parse("foreign")?,
            tenant_b(),
            None,
            OrgUnitKind::Unit,
            "Foreign",
            InheritanceMode::Inherit,
        )?;
        assert_eq!(
            OrgHierarchy::from_units(tenant_a(), vec![foreign.clone()]),
            Err(TenancyError::CrossTenantAccessDenied)
        );
        assert_eq!(
            OrgHierarchy::from_units(tenant_a(), vec![root.clone(), root.clone()]),
            Err(TenancyError::DuplicateOrgUnit)
        );
        assert_eq!(
            OrgHierarchy::from_units(tenant_a(), vec![site.clone()]),
            Err(TenancyError::InvalidHierarchyParent)
        );

        // Incremental insert checks including depth limit.
        let mut h = OrgHierarchy::new(tenant_a())?;
        assert!(h.is_empty());
        assert_eq!(
            h.insert(foreign),
            Err(TenancyError::CrossTenantAccessDenied)
        );
        assert_eq!(h.insert(site), Err(TenancyError::InvalidHierarchyParent));
        let mut prev: Option<OrgUnitId> = None;
        let mut depth_units = Vec::with_capacity(MAX_ORG_HIERARCHY_DEPTH + 1);
        for depth in 0..MAX_ORG_HIERARCHY_DEPTH {
            let id = OrgUnitId::parse(&format!("node-{depth}"))?;
            let u = OrgUnit::new(
                id.clone(),
                tenant_a(),
                prev.clone(),
                OrgUnitKind::Building,
                "Node",
                InheritanceMode::Inherit,
            )?;
            depth_units.push(u.clone());
            h.insert(u)?;
            prev = Some(id);
        }
        let deepest_id = OrgUnitId::parse(&format!("node-{}", MAX_ORG_HIERARCHY_DEPTH - 1))?;
        assert_eq!(
            h.ancestry_chain(&deepest_id)?.len(),
            MAX_ORG_HIERARCHY_DEPTH
        );
        let exact_depth = OrgHierarchy::from_units(tenant_a(), depth_units.clone())?;
        assert_eq!(
            exact_depth.ancestry_chain(&deepest_id)?.len(),
            MAX_ORG_HIERARCHY_DEPTH
        );
        assert_eq!(
            h.insert(OrgUnit::new(
                OrgUnitId::parse("node-0")?,
                tenant_a(),
                None,
                OrgUnitKind::Building,
                "Dup",
                InheritanceMode::Inherit,
            )?),
            Err(TenancyError::DuplicateOrgUnit)
        );
        let too_deep = OrgUnit::new(
            OrgUnitId::parse("node-too-deep")?,
            tenant_a(),
            prev,
            OrgUnitKind::Building,
            "Too Deep",
            InheritanceMode::Inherit,
        )?;
        depth_units.push(too_deep.clone());
        assert_eq!(
            OrgHierarchy::from_units(tenant_a(), depth_units),
            Err(TenancyError::HierarchyDepthExceeded)
        );
        assert_eq!(
            h.insert(too_deep),
            Err(TenancyError::HierarchyDepthExceeded)
        );
        Ok(())
    }

    #[test]
    fn ip_prefix_and_location_hints_are_canonical_and_tenant_isolated() -> Result<(), TenancyError>
    {
        let v4_broad = IpPrefix::parse("10.0.0.0/8")?;
        let v4_narrow = IpPrefix::parse("10.20.30.0/24")?;
        let v4_zero = IpPrefix::parse("0.0.0.0/0")?;
        let v6 = IpPrefix::parse("2001:db8:abcd::/48")?;
        let v6_zero = IpPrefix::parse("::/0")?;

        assert_eq!(format!("{v4_narrow}"), "10.20.30.0/24");
        assert_eq!(format!("{v6}"), "2001:db8:abcd::/48");
        assert!(v4_zero.contains(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))));
        assert!(!v4_zero.contains(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert!(v6_zero.contains(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert!(v6.contains(IpAddr::V6(Ipv6Addr::new(
            0x2001, 0x0db8, 0xabcd, 1, 0, 0, 0, 1
        ))));
        assert!(!v6.contains(IpAddr::V6(Ipv6Addr::new(
            0x2001, 0x0db8, 0xabce, 0, 0, 0, 0, 1
        ))));

        let v4_host = IpPrefix::parse("10.20.30.5/32")?;
        let v6_host = IpPrefix::parse("2001:db8::1/128")?;
        assert_eq!(v4_host.prefix_len(), 32);
        assert_eq!(v6_host.prefix_len(), 128);
        assert_eq!(v4_host.network(), IpAddr::V4(Ipv4Addr::new(10, 20, 30, 5)));
        assert_eq!(
            v6_host.network(),
            IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1))
        );
        assert!(v4_host.is_v4());
        assert!(!v4_host.is_v6());
        assert!(v6_host.is_v6());
        assert!(!v6_host.is_v4());
        assert!(v4_host.contains(IpAddr::V4(Ipv4Addr::new(10, 20, 30, 5))));
        assert!(v6_host.contains(IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1))));
        assert!(!v6_host.contains(IpAddr::V4(Ipv4Addr::new(10, 20, 30, 5))));

        // Checked constructors enforce 0/32/33, 0/128/129, and zero host bits.
        assert_eq!(IpPrefix::new_v4(Ipv4Addr::UNSPECIFIED, 0)?, v4_zero);
        assert_eq!(IpPrefix::new_v4(Ipv4Addr::new(10, 20, 30, 5), 32)?, v4_host);
        assert_eq!(
            IpPrefix::new_v4(Ipv4Addr::new(10, 20, 30, 0), 33),
            Err(TenancyError::InvalidNetworkPrefix)
        );
        assert_eq!(
            IpPrefix::new_v4(Ipv4Addr::new(10, 20, 30, 1), 24),
            Err(TenancyError::InvalidNetworkPrefix)
        );
        assert_eq!(IpPrefix::new_v6(Ipv6Addr::UNSPECIFIED, 0)?, v6_zero);
        assert_eq!(
            IpPrefix::new_v6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1), 128)?,
            v6_host
        );
        assert_eq!(
            IpPrefix::new_v6(Ipv6Addr::UNSPECIFIED, 129),
            Err(TenancyError::InvalidNetworkPrefix)
        );
        assert_eq!(
            IpPrefix::new_v6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1), 64),
            Err(TenancyError::InvalidNetworkPrefix)
        );

        // IPv4-mapped IPv6 addresses match IPv4 prefixes transparently.
        let mapped_v4 = IpAddr::V6(Ipv4Addr::new(10, 20, 30, 5).to_ipv6_mapped());
        assert!(v4_narrow.contains(mapped_v4));
        assert!(v4_host.contains(mapped_v4));
        assert!(!v4_host.contains(IpAddr::V6(Ipv4Addr::new(10, 20, 30, 6).to_ipv6_mapped())));
        assert!(!v4_narrow.contains(IpAddr::V6(Ipv6Addr::LOCALHOST)));

        for invalid in [
            "10.0.0.0",
            "10.0.0.0/8/8",
            "10.0.0.1/24",
            "10.0.0.0/33",
            "10.0.0.0/08",
            "10.0.0.0/+16",
            "10.0.0.0/1000",
            "10.0.0.0/",
            "10.0.0.0/abc",
            "2001:db8::1/64",
            "2001:db8::/129",
            "not-an-ip/16",
        ] {
            assert_eq!(
                IpPrefix::parse(invalid),
                Err(TenancyError::InvalidNetworkPrefix)
            );
        }

        assert_eq!(
            SiteId::parse("BAD"),
            Err(TenancyError::InvalidIdentifier { field: "site_id" })
        );
        let site_broad_id = SiteId::parse("site-b")?;
        let site_narrow_id = SiteId::parse("site-a")?;
        assert_eq!(format!("{site_broad_id}"), "site-b");
        assert_eq!(site_broad_id.as_str(), "site-b");

        assert_eq!(
            Site::new(
                site_broad_id.clone(),
                TenantId::nil(),
                None,
                "Broad",
                vec![v4_broad],
                vec![]
            ),
            Err(TenancyError::NilTenantForbidden)
        );
        // Display-text bidi / zero-width spoofing rejected for OrgUnit and Site names.
        let Some(rlo) = char::from_u32(0x202E) else {
            return Err(TenancyError::InvalidIdentifier {
                field: "display_name",
            });
        };
        let spoofed_ward = format!("Ward {rlo}A");
        assert_eq!(
            OrgUnit::new(
                OrgUnitId::parse("ou-spoof")?,
                tenant_a(),
                None,
                OrgUnitKind::Unit,
                &spoofed_ward,
                InheritanceMode::Inherit,
            ),
            Err(TenancyError::InvalidIdentifier {
                field: "display_name"
            })
        );
        assert_eq!(
            Site::new(
                site_broad_id.clone(),
                tenant_a(),
                None,
                "Site \u{200B}Spoof",
                vec![v4_broad],
                vec![]
            ),
            Err(TenancyError::InvalidIdentifier { field: "site_name" })
        );

        // Strict relay URI policy: allow https:// and tls:// with valid hosts/ports; reject
        // non-network schemes, userinfo, whitespace, invalid IPv6 literals, and bad ports.
        let spoofed_relay = format!("https://relay{rlo}.example.invalid");
        let userinfo_relay = format!(
            "https://{}@relay.example.invalid",
            ["acct", "cred"].join(":")
        );
        for bad_relay in [
            "bad\nuri",
            "https://relay.example.invalid/path with space",
            "http://relay.example.invalid",
            "javascript:alert(1)",
            "file:///etc/hosts",
            userinfo_relay.as_str(),
            "https://",
            "https:///only-path",
            "https://-bad.example.invalid",
            "https://bad-.example.invalid",
            "https://.bad.example.invalid",
            "https://bad..example.invalid/",
            "https://bad.example.invalid.",
            "https://bad_host.example.invalid",
            "https://relay.example.invalid:0",
            "https://relay.example.invalid:00",
            "https://relay.example.invalid:0443",
            "https://relay.example.invalid:08443",
            "https://[2606:2800:220:1:248:1893:25c8:1946]:0443",
            "https://relay.example.invalid:65536",
            "https://relay.example.invalid:99999",
            "https://relay.example.invalid:+443",
            "https://relay.example.invalid:",
            "https://[2001:db8::1",
            "https://[not-v6]",
            "https://[2001:db8::1]extra",
            "https://localhost",
            "https://relay.localhost:8443",
            "https://0.0.0.0:8443",
            "https://0.1.2.3:8443",
            "https://127.0.0.1:8443",
            "https://10.0.0.1:8443",
            "https://172.16.0.1:8443",
            "https://192.168.1.1:8443",
            "https://169.254.169.254:8443",
            "https://100.64.0.1:8443",
            "https://100.127.255.254:8443",
            "https://192.0.0.1:8443",
            "https://192.0.2.1:8443",
            "https://192.88.99.0:8443",
            "https://192.88.99.1:8443",
            "https://192.88.99.255:8443",
            "https://198.18.0.1:8443",
            "https://198.19.255.254:8443",
            "https://198.51.100.1:8443",
            "https://203.0.113.1:8443",
            "https://224.0.0.1:8443",
            "https://240.0.0.1:8443",
            "https://255.255.255.255:8443",
            "https://[::]",
            "https://[::1]",
            "https://[::127.0.0.1]",
            "https://[::ffff:127.0.0.1]",
            "https://[::ffff:10.0.0.1]",
            "https://[::ffff:169.254.169.254]",
            "https://[::ffff:1.1.1.1]",
            "https://[fc00::1]",
            "https://[fd12:3456:789a::1]",
            "https://[fe80::1]",
            "https://[fec0::1]",
            "https://[ff02::1]",
            "https://[1fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff]",
            "https://[4000::1]",
            "https://[5f00::1]",
            "https://[6000::1]",
            "https://[a000::1]",
            "https://[2001::1]",
            "https://[2001:2::1]",
            "https://[2001:10::1]",
            "https://[2001:20::1]",
            "https://[2001:01ff:ffff:ffff:ffff:ffff:ffff:ffff]",
            "https://[2001:db8::1]",
            "https://[2002::1]",
            "https://[2002:c000:0201::1]",
            "https://[3fff::1]",
            "https://[3fff:0fff:ffff:ffff:ffff:ffff:ffff:ffff]",
            "https://[64:ff9b::1.1.1.1]",
            "https://[64:ff9b:1::1]",
            "https://[100::1]",
            "https://[100:0:0:1::1]",
            spoofed_relay.as_str(),
        ] {
            assert_eq!(
                Site::new(
                    site_broad_id.clone(),
                    tenant_a(),
                    None,
                    "Broad",
                    vec![v4_broad],
                    vec![bad_relay.to_owned()]
                ),
                Err(TenancyError::InvalidIdentifier { field: "relay_uri" }),
                "expected relay URI `{bad_relay}` to be rejected"
            );
        }
        let valid_relays = [
            "https://relay-1.example.invalid:8443/v1",
            "tls://relay-2.example.invalid",
            "https://relay-min-port.example.invalid:1",
            "https://relay-max-port.example.invalid:65535",
            "https://[2000::1]:443",
            "https://[2000:0001::1]:443",
            "https://[2001:0200::1]:443",
            "https://[2001:0db7::1]:443",
            "https://[2001:0db9::1]:443",
            "https://[2003::1]:443",
            "https://[2606:2800:220:1:248:1893:25c8:1946]",
            "tls://[2606:2800:220:1:248:1893:25c8:1946]:8443?mode=strict",
            "https://[3ffe:0fff::1]:443",
            "https://[3fff:1000::1]:443",
            "https://93.184.216.34:8443",
            "https://100.63.255.255:8443",
            "https://100.128.0.0:8443",
            "https://192.0.1.1:8443",
            "https://192.87.99.1:8443",
            "https://192.88.98.255:8443",
            "https://192.88.100.0:8443",
            "https://193.88.99.1:8443",
            "https://198.17.255.255:8443",
            "https://198.20.0.0:8443",
        ];
        for valid_relay in valid_relays {
            let site = Site::new(
                site_broad_id.clone(),
                tenant_a(),
                None,
                "Valid Relay",
                vec![v4_broad],
                vec![valid_relay.to_owned()],
            )?;
            assert_eq!(site.relay_uris(), &[valid_relay]);
        }

        let site_b = Site::new(
            site_broad_id.clone(),
            tenant_a(),
            Some(OrgUnitId::parse("site-lyon")?),
            "Broad Site",
            vec![v4_broad],
            vec!["https://relay-b.example.invalid".to_owned()],
        )?;
        let site_a = Site::new(
            site_narrow_id.clone(),
            tenant_a(),
            None,
            "Narrow Site",
            vec![v4_narrow, v6],
            vec!["https://relay-a.example.invalid".to_owned()],
        )?;
        assert_eq!(site_b.id(), &site_broad_id);
        assert_eq!(site_b.tenant_id(), &tenant_a());
        assert_eq!(
            site_b.org_unit_id().map(OrgUnitId::as_str),
            Some("site-lyon")
        );
        assert_eq!(site_b.name(), "Broad Site");
        assert_eq!(site_b.prefixes(), &[v4_broad]);
        assert_eq!(site_b.relay_uris(), &["https://relay-b.example.invalid"]);

        // Longest prefix wins regardless of slice order (including IPv4-mapped IPv6).
        let hint = select_location_hint(
            &tenant_a(),
            IpAddr::V4(Ipv4Addr::new(10, 20, 30, 5)),
            &[site_b.clone(), site_a.clone()],
            &BoundaryFallback::Unassigned,
        )?;
        assert_eq!(
            hint,
            SiteLocationHint::Matched {
                site_id: site_narrow_id.clone(),
                matched_prefix_len: 24,
            }
        );
        let mapped_hint = select_location_hint(
            &tenant_a(),
            IpAddr::V6(Ipv4Addr::new(10, 20, 30, 5).to_ipv6_mapped()),
            &[site_b.clone(), site_a.clone()],
            &BoundaryFallback::Unassigned,
        )?;
        assert_eq!(mapped_hint, hint);

        // Equal prefix length breaks ties deterministically by lexical SiteId in both slice orders.
        let site_tie = Site::new(
            SiteId::parse("site-0")?,
            tenant_a(),
            None,
            "Tie Winner",
            vec![v4_narrow],
            vec![],
        )?;
        let tie_hint = select_location_hint(
            &tenant_a(),
            IpAddr::V4(Ipv4Addr::new(10, 20, 30, 5)),
            &[site_a.clone(), site_tie.clone()],
            &BoundaryFallback::Unassigned,
        )?;
        assert_eq!(
            tie_hint,
            SiteLocationHint::Matched {
                site_id: SiteId::parse("site-0")?,
                matched_prefix_len: 24,
            }
        );
        let tie_hint_rev = select_location_hint(
            &tenant_a(),
            IpAddr::V4(Ipv4Addr::new(10, 20, 30, 5)),
            &[site_tie, site_a.clone()],
            &BoundaryFallback::Unassigned,
        )?;
        assert_eq!(
            tie_hint_rev,
            SiteLocationHint::Matched {
                site_id: SiteId::parse("site-0")?,
                matched_prefix_len: 24,
            }
        );
        // Shorter prefix with lexicographically smaller SiteId must not beat longer prefix.
        let site_0_broad = Site::new(
            SiteId::parse("site-0")?,
            tenant_a(),
            None,
            "Broad Small ID",
            vec![v4_broad],
            vec![],
        )?;
        let narrow_wins = select_location_hint(
            &tenant_a(),
            IpAddr::V4(Ipv4Addr::new(10, 20, 30, 5)),
            &[site_a.clone(), site_0_broad],
            &BoundaryFallback::Unassigned,
        )?;
        assert_eq!(
            narrow_wins,
            SiteLocationHint::Matched {
                site_id: site_narrow_id,
                matched_prefix_len: 24,
            }
        );

        // Unmatched IP uses fallback or Unassigned.
        let unmatched_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
        assert_eq!(
            select_location_hint(
                &tenant_a(),
                unmatched_ip,
                &[site_a.clone(), site_b.clone()],
                &BoundaryFallback::Unassigned
            )?,
            SiteLocationHint::Unassigned
        );
        assert_eq!(
            select_location_hint(
                &tenant_a(),
                unmatched_ip,
                &[site_a.clone(), site_b.clone()],
                &BoundaryFallback::DefaultSite(site_broad_id.clone())
            )?,
            SiteLocationHint::FallbackDefault {
                site_id: site_broad_id
            }
        );
        assert_eq!(
            select_location_hint(
                &tenant_a(),
                unmatched_ip,
                core::slice::from_ref(&site_a),
                &BoundaryFallback::DefaultSite(SiteId::parse("missing-site")?)
            ),
            Err(TenancyError::InvalidIdentifier {
                field: "default_site_id"
            })
        );

        // Nil tenant and cross-tenant site fail closed.
        assert_eq!(
            select_location_hint(
                &TenantId::nil(),
                unmatched_ip,
                &[],
                &BoundaryFallback::Unassigned
            ),
            Err(TenancyError::NilTenantForbidden)
        );
        let foreign_site = Site::new(
            SiteId::parse("site-foreign")?,
            tenant_b(),
            None,
            "Foreign",
            vec![v4_narrow],
            vec![],
        )?;
        assert_eq!(
            select_location_hint(
                &tenant_a(),
                IpAddr::V4(Ipv4Addr::new(10, 20, 30, 5)),
                &[site_a, foreign_site],
                &BoundaryFallback::Unassigned
            ),
            Err(TenancyError::CrossTenantAccessDenied)
        );
        Ok(())
    }

    #[test]
    fn ipv4_mapped_ipv6_prefixes_are_rejected_and_client_ips_canonicalize_symmetrically()
    -> Result<(), TenancyError> {
        // IPv4-mapped IPv6 CIDR prefixes (::ffff:0:0/96 and narrower) are rejected at construction.
        for mapped_cidr in [
            "::ffff:0:0/96",
            "::ffff:192.0.2.0/119",
            "::ffff:192.0.2.0/120",
            "::ffff:192.0.2.1/128",
        ] {
            assert_eq!(
                IpPrefix::parse(mapped_cidr),
                Err(TenancyError::InvalidNetworkPrefix),
                "expected `{mapped_cidr}` to be rejected"
            );
        }
        assert_eq!(
            IpPrefix::new_v6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0, 0), 96),
            Err(TenancyError::InvalidNetworkPrefix)
        );
        assert_eq!(
            IpPrefix::new_v6(Ipv4Addr::new(192, 0, 2, 1).to_ipv6_mapped(), 128),
            Err(TenancyError::InvalidNetworkPrefix)
        );
        // Non-mapped IPv6 prefixes with prefix_len < 96 (such as ::/0 or ::/64) remain valid,
        // and native IPv6 addresses outside ::ffff:0:0/96 match them normally.
        let v6_default = IpPrefix::parse("::/0")?;
        let v6_64 = IpPrefix::new_v6(Ipv6Addr::UNSPECIFIED, 64)?;
        let v4_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let mapped_ip = IpAddr::V6(Ipv4Addr::new(192, 0, 2, 1).to_ipv6_mapped());
        assert!(!v6_default.contains(v4_ip));
        assert!(!v6_default.contains(mapped_ip));
        assert!(!v6_64.contains(mapped_ip));
        assert!(v6_default.contains(IpAddr::V6(Ipv6Addr::LOCALHOST)));

        // Both v4 and ::ffff:v4 match IPv4 site prefixes identically and never match IPv6 ::/0.
        let site_v6_default = Site::new(
            SiteId::parse("site-a-v6")?,
            tenant_a(),
            None,
            "Default V6",
            vec![v6_default],
            vec![],
        )?;
        let site_v4_16 = Site::new(
            SiteId::parse("site-b-v4-16")?,
            tenant_a(),
            None,
            "Broad V4",
            vec![IpPrefix::parse("192.0.0.0/16")?],
            vec![],
        )?;
        let site_v4_24 = Site::new(
            SiteId::parse("site-c-v4-24")?,
            tenant_a(),
            None,
            "Specific V4",
            vec![IpPrefix::parse("192.0.2.0/24")?],
            vec![],
        )?;
        let site_v4_24_tie = Site::new(
            SiteId::parse("site-a-v4-24")?,
            tenant_a(),
            None,
            "Tie V4",
            vec![IpPrefix::parse("192.0.2.0/24")?],
            vec![],
        )?;

        let only_v6 = core::slice::from_ref(&site_v6_default);
        assert_eq!(
            select_location_hint(&tenant_a(), v4_ip, only_v6, &BoundaryFallback::Unassigned)?,
            SiteLocationHint::Unassigned
        );
        assert_eq!(
            select_location_hint(
                &tenant_a(),
                mapped_ip,
                only_v6,
                &BoundaryFallback::Unassigned
            )?,
            SiteLocationHint::Unassigned
        );

        let expected = SiteLocationHint::Matched {
            site_id: SiteId::parse("site-a-v4-24")?,
            matched_prefix_len: 24,
        };
        let sites_fwd = [
            site_v6_default.clone(),
            site_v4_16.clone(),
            site_v4_24.clone(),
            site_v4_24_tie.clone(),
        ];
        let sites_rev = [site_v4_24_tie, site_v4_24, site_v4_16, site_v6_default];
        for ip in [v4_ip, mapped_ip] {
            assert_eq!(
                select_location_hint(&tenant_a(), ip, &sites_fwd, &BoundaryFallback::Unassigned)?,
                expected
            );
            assert_eq!(
                select_location_hint(&tenant_a(), ip, &sites_rev, &BoundaryFallback::Unassigned)?,
                expected
            );
        }
        Ok(())
    }

    #[test]
    fn relay_uri_and_site_collections_enforce_strict_host_and_size_bounds()
    -> Result<(), TenancyError> {
        let sid = SiteId::parse("site-bounds")?;
        let pfx = IpPrefix::parse("10.0.0.0/24")?;

        // DNS label length boundary (63 accepted, 64 rejected), lowercase host enforcement,
        // valid IPv4 host accepted, invalid numeric dotted hosts rejected.
        let label_63 = "a".repeat(63);
        let label_64 = "a".repeat(64);
        let ok_uri_63 = format!("https://{label_63}.example.invalid");
        let bad_uri_64 = format!("https://{label_64}.example.invalid");

        let ok_site = Site::new(
            sid.clone(),
            tenant_a(),
            None,
            "Strict Hosts",
            vec![pfx],
            vec![
                ok_uri_63,
                "https://relay.example:8443".to_owned(),
                "https://0x7f.relay.example:8443/v1".to_owned(),
                "https://1.1.1.1:8443".to_owned(),
                "https://93.184.216.34:8443/v1".to_owned(),
                "tls://[2606:4700:4700::1111]:8443".to_owned(),
                "tls://[2606:2800:220:1:248:1893:25c8:1946]:8443".to_owned(),
                "https://[2001:4860:4860::8888]:443".to_owned(),
                "https://[2606:0db8::1]:443".to_owned(),
                "https://[2606:ff9b::1]:443".to_owned(),
                "https://[2606::1]:443".to_owned(),
            ],
        )?;
        assert_eq!(ok_site.relay_uris().len(), 11);

        for bad_uri in [
            bad_uri_64.as_str(),
            "https://Relay.example.invalid",
            "https://relay.EXAMPLE.invalid",
            "https://[2001:DB8::1]",
            "https://999.1.1.1",
            "https://1.2.3",
            "https://12345",
            "https://01.2.3.4",
            "https://1.2.3.4.5",
            // Noncanonical WHATWG §3.5.3 numeric/hex/octal/shorthand IPv4 forms across
            // loopback, private, link-local/IMDS, CGNAT, unspecified, broadcast, and public.
            "https://0x7f000001",
            "https://0x7f000001:8443/v1",
            "https://127.0.0.0x1",
            "https://127.0x1",
            "https://0x7f.0.0.1",
            "https://0177.0.0.1",
            "https://127.1",
            "https://2130706433",
            "https://0x0a000001",
            "https://10.0.0.0x1",
            "https://0xa9fea9fe",
            "https://169.254.0xa9fe",
            "https://0x64400001",
            "https://0x0",
            "https://0x",
            "https://127.0.0.0x",
            "https://0xffffffff",
            "https://0x01010101",
            "https://relay.0x1",
            "https://relay.0x",
        ] {
            assert_eq!(
                Site::new(
                    sid.clone(),
                    tenant_a(),
                    None,
                    "Bad Host",
                    vec![pfx],
                    vec![bad_uri.to_owned()],
                ),
                Err(TenancyError::InvalidIdentifier { field: "relay_uri" }),
                "expected `{bad_uri}` to be rejected"
            );
        }

        // Site::new enforces MAX_SITE_PREFIXES and MAX_RELAY_URIS on raw inputs.
        let max_prefixes = vec![pfx; MAX_SITE_PREFIXES];
        let max_relays = vec!["https://relay.example.invalid".to_owned(); MAX_RELAY_URIS];
        let full_site = Site::new(
            sid.clone(),
            tenant_a(),
            None,
            "At Limits",
            max_prefixes.clone(),
            max_relays.clone(),
        )?;
        assert_eq!(full_site.prefixes().len(), MAX_SITE_PREFIXES);
        assert_eq!(full_site.relay_uris().len(), MAX_RELAY_URIS);

        let mut too_many_prefixes = max_prefixes;
        too_many_prefixes.push(pfx);
        assert_eq!(
            Site::new(
                sid.clone(),
                tenant_a(),
                None,
                "Too Many Prefixes",
                too_many_prefixes,
                vec![],
            ),
            Err(TenancyError::CollectionLimitExceeded {
                field: "prefixes",
                max: MAX_SITE_PREFIXES,
            })
        );

        let mut too_many_relays = max_relays;
        too_many_relays.push("https://relay.example.invalid".to_owned());
        assert_eq!(
            Site::new(
                sid,
                tenant_a(),
                None,
                "Too Many Relays",
                vec![pfx],
                too_many_relays,
            ),
            Err(TenancyError::CollectionLimitExceeded {
                field: "relay_uris",
                max: MAX_RELAY_URIS,
            })
        );
        Ok(())
    }

    #[test]
    fn org_hierarchy_enforces_max_org_units_bound() -> Result<(), TenancyError> {
        let mut units = Vec::with_capacity(MAX_ORG_UNITS);
        for idx in 0..MAX_ORG_UNITS {
            units.push(OrgUnit::new(
                OrgUnitId::parse(&alloc::format!("ou-{idx}"))?,
                tenant_a(),
                None,
                OrgUnitKind::Department,
                &alloc::format!("OU {idx}"),
                InheritanceMode::Inherit,
            )?);
        }
        let mut at_limit = OrgHierarchy::from_units(tenant_a(), units.clone())?;
        assert_eq!(at_limit.len(), MAX_ORG_UNITS);

        let extra = OrgUnit::new(
            OrgUnitId::parse("ou-overflow")?,
            tenant_a(),
            None,
            OrgUnitKind::Department,
            "OU Overflow",
            InheritanceMode::Inherit,
        )?;
        assert_eq!(
            at_limit.insert(extra.clone()),
            Err(TenancyError::CollectionLimitExceeded {
                field: "org_units",
                max: MAX_ORG_UNITS,
            })
        );

        units.push(extra);
        assert_eq!(
            OrgHierarchy::from_units(tenant_a(), units),
            Err(TenancyError::CollectionLimitExceeded {
                field: "org_units",
                max: MAX_ORG_UNITS,
            })
        );
        Ok(())
    }

    #[test]
    fn org_unit_and_site_revisions_restore_mutations_and_atomic_hierarchy_upsert()
    -> Result<(), TenancyError> {
        let root_id = OrgUnitId::parse("ou-root")?;
        let child_id = OrgUnitId::parse("ou-child")?;
        let mut root = OrgUnit::new(
            root_id.clone(),
            tenant_a(),
            None,
            OrgUnitKind::Organisation,
            "Root Org",
            InheritanceMode::Inherit,
        )?;
        assert_eq!(root.revision(), 1);
        root.rename("Root Hospital")?;
        assert_eq!(root.display_name(), "Root Hospital");
        assert_eq!(root.revision(), 2);
        root.set_inheritance_mode(InheritanceMode::Enforced)?;
        assert_eq!(root.inheritance_mode(), InheritanceMode::Enforced);
        assert_eq!(root.revision(), 3);
        root.set_kind(OrgUnitKind::Site)?;
        assert_eq!(root.kind(), OrgUnitKind::Site);
        assert_eq!(root.revision(), 4);
        assert_eq!(
            root.reparent(Some(root_id.clone())),
            Err(TenancyError::HierarchyCycleDetected)
        );
        assert_eq!(root.revision(), 4);

        let restored_root = OrgUnit::restore(root.to_record())?;
        assert_eq!(restored_root, root);

        let mut bad_rev = root.to_record();
        bad_rev.revision = 0;
        assert_eq!(
            OrgUnit::restore(bad_rev),
            Err(TenancyError::InvalidIdentifier { field: "revision" })
        );

        let mut maxed_unit = OrgUnit::restore(OrgUnitRecord {
            revision: u64::MAX,
            ..root.to_record()
        })?;
        assert_eq!(
            maxed_unit.set_kind(OrgUnitKind::Building),
            Err(TenancyError::Conflict {
                expected_revision: u64::MAX,
                actual_revision: u64::MAX,
            })
        );

        let mut child = OrgUnit::new(
            child_id.clone(),
            tenant_a(),
            Some(root_id.clone()),
            OrgUnitKind::Department,
            "Radiology",
            InheritanceMode::Inherit,
        )?;
        let hierarchy = OrgHierarchy::from_units(tenant_a(), vec![root.clone(), child.clone()])?;

        // Valid atomic upsert (updating existing unit in place).
        child.rename("Radiology Wing")?;
        let updated_hierarchy = hierarchy.apply_unit_validated(child.clone())?;
        assert_eq!(
            updated_hierarchy.get(&child_id).map(OrgUnit::display_name),
            Some("Radiology Wing")
        );

        // Reparenting root under child creates a 2-node cycle and is rejected atomically.
        let mut cyclic_root = root.clone();
        cyclic_root.reparent(Some(child_id.clone()))?;
        assert_eq!(
            updated_hierarchy.apply_unit_validated(cyclic_root),
            Err(TenancyError::HierarchyCycleDetected)
        );

        // Cross-tenant unit rejected by apply_unit_validated.
        let foreign_unit = OrgUnit::new(
            OrgUnitId::parse("ou-foreign")?,
            tenant_b(),
            None,
            OrgUnitKind::Unit,
            "Foreign",
            InheritanceMode::Inherit,
        )?;
        assert_eq!(
            updated_hierarchy.apply_unit_validated(foreign_unit),
            Err(TenancyError::CrossTenantAccessDenied)
        );

        // Site revisions, mutations, restore, and overflow checks.
        let mut site = Site::new(
            SiteId::parse("site-lyon")?,
            tenant_a(),
            Some(root_id),
            "Lyon Campus",
            vec![IpPrefix::parse("10.10.0.0/16")?],
            vec!["https://relay.hospital.invalid:443".to_owned()],
        )?;
        assert_eq!(site.revision(), 1);
        site.rename("Lyon Main Campus")?;
        assert_eq!(site.name(), "Lyon Main Campus");
        assert_eq!(site.revision(), 2);
        site.set_org_unit(Some(child_id))?;
        assert_eq!(site.revision(), 3);
        site.replace_prefixes(vec![IpPrefix::parse("10.0.0.0/8")?; MAX_SITE_PREFIXES])?;
        assert_eq!(site.prefixes().len(), MAX_SITE_PREFIXES);
        assert_eq!(site.revision(), 4);
        site.replace_prefixes(vec![IpPrefix::parse("10.20.0.0/16")?])?;
        assert_eq!(site.prefixes().len(), 1);
        assert_eq!(site.revision(), 5);
        assert_eq!(
            site.replace_prefixes(vec![IpPrefix::parse("10.0.0.0/8")?; MAX_SITE_PREFIXES + 1]),
            Err(TenancyError::CollectionLimitExceeded {
                field: "prefixes",
                max: MAX_SITE_PREFIXES,
            })
        );
        assert_eq!(site.revision(), 5);

        site.replace_relay_uris(vec![
            "https://relay.hospital.invalid".to_owned();
            MAX_RELAY_URIS
        ])?;
        assert_eq!(site.relay_uris().len(), MAX_RELAY_URIS);
        assert_eq!(site.revision(), 6);
        site.replace_relay_uris(vec!["tls://relay2.hospital.invalid:8443".to_owned()])?;
        assert_eq!(site.revision(), 7);
        assert_eq!(
            site.replace_relay_uris(vec!["http://insecure.invalid".to_owned()]),
            Err(TenancyError::InvalidIdentifier { field: "relay_uri" })
        );
        assert_eq!(
            site.replace_relay_uris(vec![
                "https://relay.hospital.invalid".to_owned();
                MAX_RELAY_URIS + 1
            ]),
            Err(TenancyError::CollectionLimitExceeded {
                field: "relay_uris",
                max: MAX_RELAY_URIS,
            })
        );
        assert_eq!(site.revision(), 7);

        let restored_site = Site::restore(site.to_record())?;
        assert_eq!(restored_site, site);

        let mut bad_site_rev = site.to_record();
        bad_site_rev.revision = 0;
        assert_eq!(
            Site::restore(bad_site_rev),
            Err(TenancyError::InvalidIdentifier { field: "revision" })
        );

        let mut maxed_site = Site::restore(SiteRecord {
            revision: u64::MAX,
            ..site.to_record()
        })?;
        assert_eq!(
            maxed_site.set_org_unit(None),
            Err(TenancyError::Conflict {
                expected_revision: u64::MAX,
                actual_revision: u64::MAX,
            })
        );
        Ok(())
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(4)]
    #[kani::solver(cadical)]
    fn kani_ip_prefix_mapped_v4_equivalence() {
        let v4_net_bits: u32 = kani::any();
        let v4_len: u8 = kani::any();
        let v4_addr_bits: u32 = kani::any();

        let v4_addr = Ipv4Addr::from_bits(v4_addr_bits);
        let mapped_v6 = v4_addr.to_ipv6_mapped();

        if let Ok(prefix_v4) = IpPrefix::new_v4(Ipv4Addr::from_bits(v4_net_bits), v4_len) {
            assert!(v4_len <= 32);
            let mask = ipv4_mask(v4_len);
            assert_eq!(v4_net_bits & !mask, 0);
            let matched_v4 = prefix_v4.contains(IpAddr::V4(v4_addr));
            let matched_mapped = prefix_v4.contains(IpAddr::V6(mapped_v6));
            assert_eq!(matched_v4, matched_mapped);
            assert_eq!(matched_v4, (v4_addr_bits & mask) == v4_net_bits);
            kani::cover!(matched_v4);
            kani::cover!(!matched_v4);
        }

        // Any valid IPv6 prefix (including ::/0) never accepts IPv4-mapped IPv6 prefixes during
        // construction and never matches canonicalized IPv4-mapped client addresses.
        let v6_net_bits: u128 = kani::any();
        let v6_len: u8 = kani::any();
        let v6_res = IpPrefix::new_v6(Ipv6Addr::from_bits(v6_net_bits), v6_len);
        if let Ok(prefix_v6) = v6_res {
            assert!(v6_len <= 128);
            assert!(!is_ipv4_mapped_v6_prefix(v6_net_bits, v6_len));
            assert!(!prefix_v6.contains(IpAddr::V4(v4_addr)));
            assert!(!prefix_v6.contains(IpAddr::V6(mapped_v6)));
            kani::cover!(v6_len == 0);
        } else {
            let mapped_rejected = v6_len <= 128
                && (v6_net_bits & !ipv6_mask(v6_len) == 0)
                && is_ipv4_mapped_v6_prefix(v6_net_bits, v6_len);
            kani::cover!(mapped_rejected);
        }
    }
}
