//! Workspace Cargo dependency firewall enforcement.
//!
//! Enforces strict architectural dependency isolation across workspace crates on both default and
//! `--all-features` resolved Cargo metadata graphs:
//! - `munio-trust-anchor` and management-plane stores (`munio-store-local`, `munio-store-pg`) are
//!   mutually isolated (neither may reach the other directly or transitively).
//! - `munio-approver-app` is firewalled to foundation, approver, and anchor crates only (with
//!   `munio-test-support` allowed solely as a dev-dependency).
//! - Management-plane crates (`munio`, `munio-cli`, `munio-app`, `munio-api`) may never reach
//!   `munio-approver` or `munio-approver-app`, and only `munio-approver-app` may depend on
//!   `munio-approver`.
//! - `munio-app` is mode-neutral application orchestration isolated from management stores
//!   (`munio-store-*`), `munio-trust-anchor`, delivery surfaces (`munio`, `munio-cli`,
//!   `munio-api`), and non-dev external third-party crates.
//! - `xtask` and workspace product crates are mutually isolated.

mod source_scan;

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use super::custody_seal::{CargoMetadataGraph, MetadataPackage, parse_cargo_metadata_graph};

pub(crate) use source_scan::{
    validate_anchor_witness_gate_source_usage, validate_contracts_anchor_type_ownership,
};

const CONTRACTS_CRATE: &str = "munio-contracts";
const KERNEL_CRATE: &str = "munio-kernel";

const STORE_LOCAL_CRATE: &str = "munio-store-local";
const STORE_PG_CRATE: &str = "munio-store-pg";
const TRUST_ANCHOR_CRATE: &str = "munio-trust-anchor";
const HOST_LINUX_CRATE: &str = "munio-host-linux";
const AGENT_PROTO_CRATE: &str = "munio-agent-proto";
const MANAGEMENT_STORE_CRATES: [&str; 2] = [STORE_LOCAL_CRATE, STORE_PG_CRATE];
const APPROVER_APP_CRATE: &str = "munio-approver-app";
const APPROVER_LIB_CRATE: &str = "munio-approver";
const APP_CRATE: &str = "munio-app";
const APP_FORBIDDEN_SURFACE_CRATES: [&str; 3] = ["munio", "munio-cli", "munio-api"];
const MANAGEMENT_SURFACE_CRATES: [&str; 4] = ["munio", "munio-cli", APP_CRATE, "munio-api"];
const XTASK_CRATE: &str = "xtask";
const TEST_SUPPORT_CRATE: &str = "munio-test-support";

/// Allowed workspace crates in the non-dev transitive dependency closure of `munio-agent-proto`
/// (pure `#![no_std]` + `alloc` wire contract with zero external runtime crates).
const AGENT_PROTO_ALLOWED_RUNTIME_CRATES: [&str; 3] =
    [AGENT_PROTO_CRATE, "munio-contracts", "munio-crypto"];

/// Planned workspace crates not yet landed on `main` whose dependency firewall rules are
/// pre-registered so isolation holds from the first commit that introduces each crate.
///
/// Once a planned crate lands in the workspace, it MUST be removed from this list so stale
/// reservations fail closed under [`validate_firewall_crate_names`]:
/// - `munio-api`: management-plane HTTP/gRPC API surface crate (must never reach approver crates).
const RESERVED_PLANNED_CRATES: [&str; 1] = ["munio-api"];

/// Pure foundation crates permitted in `xtask`'s resolved workspace closure for offline hashing
/// and contract validation (no custody, store, anchor, approver, or runtime surfaces).
const XTASK_ALLOWED_WORKSPACE_DEPS: [&str; 2] = ["munio-crypto", "munio-contracts"];

/// Allowed workspace crates in the non-dev transitive dependency closure of `munio-approver-app`.
const APPROVER_APP_ALLOWED_RUNTIME_CRATES: [&str; 8] = [
    "munio-approver-app",
    "munio-approver",
    "munio-approver-verify",
    "munio-trust-anchor",
    "munio-custody",
    "munio-crypto",
    "munio-kernel",
    "munio-contracts",
];

/// Allowed third-party (non-workspace) crates in the non-dev transitive dependency closure of
/// `munio-trust-anchor` (tightly scoped to the audited OS filesystem and CSPRNG syscall
/// primitives).
const TRUST_ANCHOR_ALLOWED_EXTERNAL_CRATES: [&str; 10] = [
    "bitflags",
    "cfg-if",
    "errno",
    "getrandom",
    "libc",
    "linux-raw-sys",
    "r-efi",
    "rustix",
    "windows-link",
    "windows-sys",
];

/// Allowed third-party (non-workspace) crates in the non-dev transitive dependency closure of
/// `munio-approver-app` (governed independently of [`TRUST_ANCHOR_ALLOWED_EXTERNAL_CRATES`],
/// currently restricted to the audited OS filesystem and CSPRNG syscall primitives pulled via
/// `munio-trust-anchor`).
const APPROVER_APP_ALLOWED_EXTERNAL_CRATES: [&str; 10] = [
    "bitflags",
    "cfg-if",
    "errno",
    "getrandom",
    "libc",
    "linux-raw-sys",
    "r-efi",
    "rustix",
    "windows-link",
    "windows-sys",
];

/// Allowed third-party (non-workspace) crates in the non-dev transitive dependency closure of
/// `munio-store-local` (tightly scoped to the audited Unix dirfd primitives used for
/// cross-domain custody-marker separation).
const STORE_LOCAL_ALLOWED_EXTERNAL_CRATES: [&str; 7] = [
    "bitflags",
    "errno",
    "libc",
    "linux-raw-sys",
    "rustix",
    "windows-link",
    "windows-sys",
];

/// Allowed third-party (non-workspace) crates in the non-dev transitive dependency closure of
/// `munio-host-linux` (tightly scoped to target-gated Linux `rustix` safe wrappers).
const HOST_LINUX_ALLOWED_EXTERNAL_CRATES: [&str; 7] = [
    "bitflags",
    "errno",
    "libc",
    "linux-raw-sys",
    "rustix",
    "windows-link",
    "windows-sys",
];

/// Allowed third-party (non-workspace) crates in the non-dev transitive dependency closure of
/// `munio-store-pg` (tightly scoped to the audited OS CSPRNG primitives used for SCRAM-SHA-256
/// client nonces and target-gated Linux `rustix` `SO_PEERCRED` verification for Unix sockets).
const STORE_PG_ALLOWED_EXTERNAL_CRATES: [&str; 10] = [
    "bitflags",
    "cfg-if",
    "errno",
    "getrandom",
    "libc",
    "linux-raw-sys",
    "r-efi",
    "rustix",
    "windows-link",
    "windows-sys",
];
/// Exact admitted feature allowlist for direct non-dev dependencies on `rustix` (with
/// `default-features = false` required) across non-host-adapter crates.
const ADMITTED_RUSTIX_FEATURES: [&str; 4] = ["fs", "process", "std", "use-libc"];

/// Exact admitted feature allowlist for direct non-dev dependencies on `rustix` from
/// `munio-store-pg` (`net` for Linux `SO_PEERCRED` Unix domain socket server UID verification,
/// with `default-features = false` required).
const STORE_PG_ADMITTED_RUSTIX_FEATURES: [&str; 3] = ["net", "std", "use-libc"];

/// Exact admitted feature allowlist for direct non-dev dependencies on `rustix` from
/// `munio-host-linux` (`net` for `SO_PEERCRED` Unix domain socket peer identity and `system` for
/// `uname` host fact collection, with `default-features = false` required).
const HOST_LINUX_ADMITTED_RUSTIX_FEATURES: [&str; 6] =
    ["fs", "net", "process", "std", "system", "use-libc"];

/// Exact admitted resolved feature closure for `rustix` in `cargo metadata` `resolve.nodes[]`
/// for non-host-adapter crates (`std` implies `alloc`; `use-libc` implies `libc` and
/// `libc_errno`). Additional `net`/`system` features are admitted in the workspace-unified
/// resolve node ONLY when `munio-host-linux` or `munio-store-pg` explicitly requests them.
const ADMITTED_RUSTIX_RESOLVED_FEATURES: [&str; 7] = [
    "alloc",
    "fs",
    "libc",
    "libc_errno",
    "process",
    "std",
    "use-libc",
];

/// Test-only feature on `munio-trust-anchor` that exposes non-CSPRNG nonce providers and MUST
/// never be enabled on any non-dev dependency edge or forwarded by any manifest feature.
const TRUST_ANCHOR_TEST_SUPPORT_FEATURE: &str = "test-support";

/// Opt-in bootstrap capability feature that permits an empty governance key set during initial
/// isolated bootstrap and MUST never be enabled by `default` features, unconditional non-dev
/// dependency edges, or unintended feature forwarding in production graphs.
const BOOTSTRAP_EMPTY_GOVERNANCE_FEATURE: &str = "bootstrap-empty-governance";

/// Opt-in bootstrap capability feature on `munio-trust-anchor` that exposes trust-on-first-use
/// `*_allow_first_use_discovery` constructors and MUST never be enabled by `default` features,
/// non-dev dependency edges, or forwarded by any manifest feature (including `munio-approver-app`).
const BOOTSTRAP_FIRST_USE_DISCOVERY_FEATURE: &str = "bootstrap-first-use-discovery";

/// Restricted gate feature on `munio-contracts` that unlocks raw witness constructors for
/// `AnchorAckRecord`, `AnchorAckState`, and `PendingAdvance`. Only workspace member
/// `munio-trust-anchor` may enable this feature on a non-dev dependency edge, and no manifest
/// feature may forward or implicitly activate it.
pub(super) const ANCHOR_WITNESS_GATE_FEATURE: &str = "anchor-witness-gate";

/// Required registry source for every allowed third-party crate in firewalled non-dev dependency
/// closures so same-named git, path, or alternate-registry crates fail closed.
const CRATES_IO_REGISTRY_SOURCE: &str = "registry+https://github.com/rust-lang/crates.io-index";

fn resolve_feature_target<'a>(
    pkg: &'a MetadataPackage<'a>,
    target: &'a str,
) -> Option<(&'a str, &'a str)> {
    let (dep_prefix, target_feat) = target.split_once('/')?;
    let dep_alias = dep_prefix.strip_suffix('?').unwrap_or(dep_prefix);
    let dep_alias = dep_alias.strip_prefix("dep:").unwrap_or(dep_alias);
    for dep in &pkg.dependencies {
        let key_in_manifest = dep.rename.unwrap_or(dep.name);
        if key_in_manifest == dep_alias {
            return Some((dep.name, target_feat));
        }
    }
    Some((dep_alias, target_feat))
}

fn validate_restricted_anchor_features(graph: &CargoMetadataGraph<'_>) -> Result<(), String> {
    for pkg in &graph.packages {
        let is_workspace_member = graph.workspace_members.contains(pkg.id);
        // 1. Inspect every non-dev dependency edge (workspace AND external packages) for
        //    forbidden test-only or bootstrap features.
        for dep in &pkg.dependencies {
            if dep.kind == Some("dev") {
                continue;
            }
            if dep.name == TRUST_ANCHOR_CRATE
                && dep.features.contains(&TRUST_ANCHOR_TEST_SUPPORT_FEATURE)
            {
                return Err("firewall-trust-anchor-test-support-in-non-dev-dep".to_owned());
            }
            if dep.name == TRUST_ANCHOR_CRATE
                && dep
                    .features
                    .contains(&BOOTSTRAP_FIRST_USE_DISCOVERY_FEATURE)
            {
                return Err("firewall-bootstrap-first-use-discovery-in-non-dev-dep".to_owned());
            }
            if (dep.name == TRUST_ANCHOR_CRATE || dep.name == APPROVER_APP_CRATE)
                && dep.features.contains(&BOOTSTRAP_EMPTY_GOVERNANCE_FEATURE)
            {
                return Err("firewall-bootstrap-empty-governance-in-non-dev-dep".to_owned());
            }
            if dep.name == CONTRACTS_CRATE
                && dep.features.contains(&ANCHOR_WITNESS_GATE_FEATURE)
                && !(is_workspace_member && pkg.name == TRUST_ANCHOR_CRATE)
            {
                return Err("firewall-anchor-witness-gate-in-non-dev-dep".to_owned());
            }
        }
        // 2. Inspect every `[features]` entry (workspace AND external packages) for forbidden
        //    activation or forwarding.
        for (&feat_key, targets) in &pkg.features {
            for &target in targets {
                if let Some((target_crate, target_feat)) = resolve_feature_target(pkg, target) {
                    if target_crate == TRUST_ANCHOR_CRATE
                        && target_feat == TRUST_ANCHOR_TEST_SUPPORT_FEATURE
                    {
                        return Err("firewall-trust-anchor-test-support-forwarded".to_owned());
                    }
                    if target_crate == TRUST_ANCHOR_CRATE
                        && target_feat == BOOTSTRAP_FIRST_USE_DISCOVERY_FEATURE
                    {
                        return Err("firewall-bootstrap-first-use-discovery-forwarded".to_owned());
                    }
                    if target_crate == CONTRACTS_CRATE && target_feat == ANCHOR_WITNESS_GATE_FEATURE
                    {
                        return Err("firewall-anchor-witness-gate-forwarded".to_owned());
                    }
                    if (target_crate == TRUST_ANCHOR_CRATE || target_crate == APPROVER_APP_CRATE)
                        && target_feat == BOOTSTRAP_EMPTY_GOVERNANCE_FEATURE
                    {
                        let allowed_explicit_forward = is_workspace_member
                            && pkg.name == APPROVER_APP_CRATE
                            && feat_key == BOOTSTRAP_EMPTY_GOVERNANCE_FEATURE
                            && target_crate == TRUST_ANCHOR_CRATE;
                        if !allowed_explicit_forward {
                            return Err(
                                "firewall-bootstrap-empty-governance-disallowed-forward".to_owned()
                            );
                        }
                    }
                } else {
                    if pkg.name == TRUST_ANCHOR_CRATE
                        && target == TRUST_ANCHOR_TEST_SUPPORT_FEATURE
                        && feat_key != TRUST_ANCHOR_TEST_SUPPORT_FEATURE
                    {
                        return Err(
                            "firewall-trust-anchor-test-support-enabled-by-feature".to_owned()
                        );
                    }
                    if pkg.name == TRUST_ANCHOR_CRATE
                        && target == BOOTSTRAP_FIRST_USE_DISCOVERY_FEATURE
                        && feat_key != BOOTSTRAP_FIRST_USE_DISCOVERY_FEATURE
                    {
                        return Err(
                            "firewall-bootstrap-first-use-discovery-enabled-by-feature".to_owned()
                        );
                    }
                    if pkg.name == CONTRACTS_CRATE
                        && target == ANCHOR_WITNESS_GATE_FEATURE
                        && feat_key != ANCHOR_WITNESS_GATE_FEATURE
                    {
                        return Err("firewall-anchor-witness-gate-enabled-by-feature".to_owned());
                    }
                    if (pkg.name == TRUST_ANCHOR_CRATE || pkg.name == APPROVER_APP_CRATE)
                        && target == BOOTSTRAP_EMPTY_GOVERNANCE_FEATURE
                        && feat_key != BOOTSTRAP_EMPTY_GOVERNANCE_FEATURE
                    {
                        return Err(
                            "firewall-bootstrap-empty-governance-enabled-by-feature".to_owned()
                        );
                    }
                }
            }
        }
    }
    Ok(())
}

fn validate_default_production_resolved_features(
    graph: &CargoMetadataGraph<'_>,
) -> Result<(), String> {
    let id_to_name: BTreeMap<&str, &str> = graph
        .packages
        .iter()
        .map(|pkg| (pkg.id, pkg.name))
        .collect();
    for (&node_id, node) in &graph.resolve_nodes {
        let Some(&pkg_name) = id_to_name.get(node_id) else {
            return Err("firewall-missing-package-entry".to_owned());
        };
        if pkg_name == TRUST_ANCHOR_CRATE
            && node
                .features
                .contains(&BOOTSTRAP_FIRST_USE_DISCOVERY_FEATURE)
        {
            return Err(
                "firewall-bootstrap-first-use-discovery-active-in-default-graph".to_owned(),
            );
        }
        if (pkg_name == TRUST_ANCHOR_CRATE || pkg_name == APPROVER_APP_CRATE)
            && node.features.contains(&BOOTSTRAP_EMPTY_GOVERNANCE_FEATURE)
        {
            return Err("firewall-bootstrap-empty-governance-active-in-default-graph".to_owned());
        }
    }
    Ok(())
}

fn validate_admitted_os_ffi_package_edges(
    pkg: &MetadataPackage<'_>,
    admitted_direct_rustix: &[&str],
) -> Result<(), String> {
    for dep in &pkg.dependencies {
        if dep.kind == Some("dev") {
            continue;
        }
        if dep.name == "rustix" {
            if dep.uses_default_features
                || dep
                    .features
                    .iter()
                    .any(|feat| !admitted_direct_rustix.contains(feat))
            {
                return Err("firewall-disallowed-rustix-features".to_owned());
            }
        } else if dep.name == "getrandom" && (dep.uses_default_features || !dep.features.is_empty())
        {
            return Err("firewall-disallowed-getrandom-features".to_owned());
        }
    }
    for targets in pkg.features.values() {
        for &target in targets {
            if let Some((target_crate, target_feat)) = resolve_feature_target(pkg, target) {
                if target_crate == "rustix" && !admitted_direct_rustix.contains(&target_feat) {
                    return Err("firewall-disallowed-rustix-features".to_owned());
                }
                if target_crate == "getrandom" {
                    return Err("firewall-disallowed-getrandom-features".to_owned());
                }
            }
        }
    }
    Ok(())
}

fn extra_admitted_rustix_features<'a>(
    name_to_id: &BTreeMap<&'a str, &'a str>,
    workspace_id_to_pkg: &BTreeMap<&'a str, &'a MetadataPackage<'a>>,
) -> BTreeSet<&'static str> {
    let mut extras = BTreeSet::new();
    for &(crate_name, allowed_features) in &[
        (HOST_LINUX_CRATE, &["net", "system"][..]),
        (STORE_PG_CRATE, &["net"][..]),
    ] {
        if let Some(&crate_id) = name_to_id.get(crate_name)
            && let Some(&pkg) = workspace_id_to_pkg.get(crate_id)
        {
            for dep in &pkg.dependencies {
                if dep.kind == Some("dev") || dep.name != "rustix" {
                    continue;
                }
                for &feat in &dep.features {
                    if let Some(&admitted) = allowed_features.iter().find(|&&f| f == feat) {
                        extras.insert(admitted);
                    }
                }
            }
        }
    }
    extras
}

fn validate_admitted_os_ffi_closure_features<'a>(
    start_id: &'a str,
    graph: &'a CargoMetadataGraph<'a>,
    all_id_to_name: &BTreeMap<&'a str, &'a str>,
    all_id_to_pkg: &BTreeMap<&'a str, &'a MetadataPackage<'a>>,
    admitted_direct_rustix: &[&str],
    admitted_resolved_rustix: &BTreeSet<&str>,
) -> Result<(), String> {
    let mut visited_ids = BTreeSet::new();
    let mut queue = VecDeque::new();
    visited_ids.insert(start_id);
    queue.push_back(start_id);

    while let Some(curr) = queue.pop_front() {
        let curr_pkg = all_id_to_pkg.get(curr).copied();
        let Some(node) = graph.resolve_nodes.get(curr) else {
            return Err("firewall-missing-resolve-node".to_owned());
        };
        if let Some(pkg) = curr_pkg {
            let pkg_allowed_rustix = if curr == start_id {
                admitted_direct_rustix
            } else {
                &ADMITTED_RUSTIX_FEATURES
            };
            validate_admitted_os_ffi_package_edges(pkg, pkg_allowed_rustix)?;
        }
        for &dep_id in &node.dependencies {
            let Some(&dep_name) = all_id_to_name.get(dep_id) else {
                return Err("firewall-missing-package-entry".to_owned());
            };
            if !has_non_dev_edge(curr_pkg, dep_name)? {
                continue;
            }
            if !graph.workspace_members.contains(dep_id) {
                let Some(dep_node) = graph.resolve_nodes.get(dep_id) else {
                    return Err("firewall-missing-resolve-node".to_owned());
                };
                if dep_name == "rustix"
                    && dep_node
                        .features
                        .iter()
                        .any(|feat| !admitted_resolved_rustix.contains(feat))
                {
                    return Err("firewall-disallowed-rustix-features".to_owned());
                }
                if dep_name == "getrandom" && !dep_node.features.is_empty() {
                    return Err("firewall-disallowed-getrandom-features".to_owned());
                }
            }
            if visited_ids.insert(dep_id) {
                queue.push_back(dep_id);
            }
        }
    }
    Ok(())
}

fn is_management_store_crate(name: &str) -> bool {
    MANAGEMENT_STORE_CRATES.contains(&name) || name.starts_with("munio-store-")
}

fn all_referenced_firewall_crates() -> Vec<&'static str> {
    let mut out = vec![
        TRUST_ANCHOR_CRATE,
        HOST_LINUX_CRATE,
        APPROVER_APP_CRATE,
        APPROVER_LIB_CRATE,
        XTASK_CRATE,
        TEST_SUPPORT_CRATE,
    ];
    out.extend_from_slice(&MANAGEMENT_STORE_CRATES);
    out.extend_from_slice(&MANAGEMENT_SURFACE_CRATES);
    out.extend_from_slice(&XTASK_ALLOWED_WORKSPACE_DEPS);
    out.extend_from_slice(&AGENT_PROTO_ALLOWED_RUNTIME_CRATES);
    out.extend_from_slice(&APPROVER_APP_ALLOWED_RUNTIME_CRATES);
    out
}

fn is_full_product_workspace(workspace_names: &BTreeSet<&str>) -> bool {
    [
        TRUST_ANCHOR_CRATE,
        HOST_LINUX_CRATE,
        APPROVER_APP_CRATE,
        APPROVER_LIB_CRATE,
    ]
    .iter()
    .chain(MANAGEMENT_STORE_CRATES.iter())
    .chain(MANAGEMENT_SURFACE_CRATES.iter())
    .any(|name| workspace_names.contains(name))
}

fn validate_firewall_crate_names(
    workspace_names: &BTreeSet<&str>,
    referenced: &[&str],
    reserved_planned: &[&str],
    require_all_referenced: bool,
) -> Result<(), String> {
    let referenced_set: BTreeSet<&str> = referenced.iter().copied().collect();
    let mut seen_reserved = BTreeSet::new();
    for &planned in reserved_planned {
        if !seen_reserved.insert(planned) {
            return Err("firewall-duplicate-reserved-planned-crate".to_owned());
        }
        if !referenced_set.contains(planned) {
            return Err("firewall-unused-reserved-planned-crate".to_owned());
        }
        if workspace_names.contains(planned) {
            return Err("firewall-stale-reserved-planned-crate".to_owned());
        }
    }
    if require_all_referenced {
        for &crate_name in referenced {
            if !workspace_names.contains(crate_name) && !seen_reserved.contains(crate_name) {
                return Err("firewall-unknown-crate-name".to_owned());
            }
        }
    }
    Ok(())
}

fn is_dev_only_edge(
    curr_pkg: Option<&MetadataPackage<'_>>,
    dep_name: &str,
) -> Result<bool, String> {
    let Some(pkg) = curr_pkg else {
        return Err("firewall-missing-package-entry".to_owned());
    };
    let mut saw_edge = false;
    for dep in &pkg.dependencies {
        if dep.name == dep_name {
            saw_edge = true;
            if dep.kind != Some("dev") {
                return Ok(false);
            }
        }
    }
    if !saw_edge {
        return Err("firewall-undeclared-edge".to_owned());
    }
    Ok(true)
}

fn has_non_dev_edge(
    curr_pkg: Option<&MetadataPackage<'_>>,
    dep_name: &str,
) -> Result<bool, String> {
    let Some(pkg) = curr_pkg else {
        return Err("firewall-missing-package-entry".to_owned());
    };
    let mut saw_edge = false;
    let mut saw_non_dev = false;
    for dep in &pkg.dependencies {
        if dep.name == dep_name {
            saw_edge = true;
            if dep.kind != Some("dev") {
                saw_non_dev = true;
            }
        }
    }
    if !saw_edge {
        return Err("firewall-undeclared-edge".to_owned());
    }
    Ok(saw_non_dev)
}

fn resolved_workspace_closure<'a>(
    start_id: &'a str,
    graph: &'a CargoMetadataGraph<'a>,
    all_id_to_name: &BTreeMap<&'a str, &'a str>,
    all_id_to_pkg: &BTreeMap<&'a str, &'a MetadataPackage<'a>>,
) -> Result<BTreeSet<&'a str>, String> {
    let mut visited_ids = BTreeSet::new();
    let mut visited_names = BTreeSet::new();
    let mut queue = VecDeque::new();
    visited_ids.insert(start_id);
    queue.push_back(start_id);

    while let Some(curr) = queue.pop_front() {
        let curr_pkg = all_id_to_pkg.get(curr).copied();
        let Some(node) = graph.resolve_nodes.get(curr) else {
            return Err("firewall-missing-resolve-node".to_owned());
        };
        for &dep_id in &node.dependencies {
            let Some(&dep_name) = all_id_to_name.get(dep_id) else {
                return Err("firewall-missing-package-entry".to_owned());
            };
            let dev_only = is_dev_only_edge(curr_pkg, dep_name)?;
            if curr != start_id && dev_only {
                continue;
            }
            if visited_ids.insert(dep_id) {
                if graph.workspace_members.contains(dep_id) {
                    visited_names.insert(dep_name);
                }
                queue.push_back(dep_id);
            }
        }
    }
    Ok(visited_names)
}

fn non_dev_workspace_closure<'a>(
    start_id: &'a str,
    graph: &'a CargoMetadataGraph<'a>,
    all_id_to_name: &BTreeMap<&'a str, &'a str>,
    all_id_to_pkg: &BTreeMap<&'a str, &'a MetadataPackage<'a>>,
) -> Result<BTreeSet<&'a str>, String> {
    let mut visited_ids = BTreeSet::new();
    let mut visited_names = BTreeSet::new();
    let mut queue = VecDeque::new();
    visited_ids.insert(start_id);
    queue.push_back(start_id);

    while let Some(curr) = queue.pop_front() {
        let curr_pkg = all_id_to_pkg.get(curr).copied();
        let Some(node) = graph.resolve_nodes.get(curr) else {
            return Err("firewall-missing-resolve-node".to_owned());
        };
        for &dep_id in &node.dependencies {
            let Some(&dep_name) = all_id_to_name.get(dep_id) else {
                return Err("firewall-missing-package-entry".to_owned());
            };
            if !has_non_dev_edge(curr_pkg, dep_name)? {
                continue;
            }
            if visited_ids.insert(dep_id) {
                if graph.workspace_members.contains(dep_id) {
                    visited_names.insert(dep_name);
                }
                queue.push_back(dep_id);
            }
        }
    }
    Ok(visited_names)
}

fn non_dev_external_closure<'a>(
    start_id: &'a str,
    graph: &'a CargoMetadataGraph<'a>,
    all_id_to_name: &BTreeMap<&'a str, &'a str>,
    all_id_to_pkg: &BTreeMap<&'a str, &'a MetadataPackage<'a>>,
) -> Result<BTreeSet<(&'a str, Option<&'a str>)>, String> {
    let mut visited_ids = BTreeSet::new();
    let mut visited_external = BTreeSet::new();
    let mut queue = VecDeque::new();
    visited_ids.insert(start_id);
    queue.push_back(start_id);

    while let Some(curr) = queue.pop_front() {
        let curr_pkg = all_id_to_pkg.get(curr).copied();
        let Some(node) = graph.resolve_nodes.get(curr) else {
            return Err("firewall-missing-resolve-node".to_owned());
        };
        for &dep_id in &node.dependencies {
            let Some(&dep_name) = all_id_to_name.get(dep_id) else {
                return Err("firewall-missing-package-entry".to_owned());
            };
            if !has_non_dev_edge(curr_pkg, dep_name)? {
                continue;
            }
            if visited_ids.insert(dep_id) {
                if !graph.workspace_members.contains(dep_id) {
                    let dep_source = all_id_to_pkg.get(dep_id).and_then(|pkg| pkg.source);
                    visited_external.insert((dep_name, dep_source));
                }
                queue.push_back(dep_id);
            }
        }
    }
    Ok(visited_external)
}

fn validate_dependency_firewalls_graph(
    graph: &CargoMetadataGraph<'_>,
    enforce_crate_registry: bool,
) -> Result<(), String> {
    let referenced = all_referenced_firewall_crates();
    let referenced_set: BTreeSet<&str> = referenced.iter().copied().collect();
    let mut all_id_to_name: BTreeMap<&str, &str> = BTreeMap::new();
    let mut all_id_to_pkg: BTreeMap<&str, &MetadataPackage<'_>> = BTreeMap::new();
    let mut name_to_id: BTreeMap<&str, &str> = BTreeMap::new();
    let mut workspace_id_to_pkg: BTreeMap<&str, &MetadataPackage<'_>> = BTreeMap::new();

    for pkg in &graph.packages {
        all_id_to_name.insert(pkg.id, pkg.name);
        all_id_to_pkg.insert(pkg.id, pkg);
        if !graph.workspace_members.contains(pkg.id) {
            if referenced_set.contains(pkg.name) || pkg.name.starts_with("munio-") {
                return Err("firewall-external-munio-package-disallowed".to_owned());
            }
            continue;
        }
        if name_to_id.insert(pkg.name, pkg.id).is_some() {
            return Err("duplicate-workspace-package-name".to_owned());
        }
        workspace_id_to_pkg.insert(pkg.id, pkg);
    }

    for &member_id in &graph.workspace_members {
        if !workspace_id_to_pkg.contains_key(member_id) {
            return Err("firewall-missing-workspace-package".to_owned());
        }
        if !graph.resolve_nodes.contains_key(member_id) {
            return Err("firewall-missing-resolve-node".to_owned());
        }
    }

    if enforce_crate_registry {
        let workspace_names: BTreeSet<&str> = name_to_id.keys().copied().collect();
        validate_firewall_crate_names(
            &workspace_names,
            &referenced,
            &RESERVED_PLANNED_CRATES,
            is_full_product_workspace(&workspace_names),
        )?;
    }

    let mut admitted_resolved_rustix: BTreeSet<&str> =
        ADMITTED_RUSTIX_RESOLVED_FEATURES.iter().copied().collect();
    for extra in extra_admitted_rustix_features(&name_to_id, &workspace_id_to_pkg) {
        admitted_resolved_rustix.insert(extra);
    }

    // 1. Freshness-anchor <-> management-store mutual isolation (covers both explicit store crates
    //    and any future `munio-store-*` workspace crate), plus explicit external dependency and
    //    OS-FFI feature allowlists for `munio-trust-anchor`, `munio-store-local`, and
    //    `munio-host-linux`.
    if let Some(&anchor_id) = name_to_id.get(TRUST_ANCHOR_CRATE) {
        let closure =
            resolved_workspace_closure(anchor_id, graph, &all_id_to_name, &all_id_to_pkg)?;
        if closure.iter().any(|&dep| is_management_store_crate(dep)) {
            return Err("firewall-trust-anchor-depends-on-store".to_owned());
        }
        let external_closure =
            non_dev_external_closure(anchor_id, graph, &all_id_to_name, &all_id_to_pkg)?;
        for (dep_name, dep_source) in &external_closure {
            if !TRUST_ANCHOR_ALLOWED_EXTERNAL_CRATES.contains(dep_name)
                || *dep_source != Some(CRATES_IO_REGISTRY_SOURCE)
            {
                return Err("firewall-trust-anchor-disallowed-external-dep".to_owned());
            }
        }
        validate_admitted_os_ffi_closure_features(
            anchor_id,
            graph,
            &all_id_to_name,
            &all_id_to_pkg,
            &ADMITTED_RUSTIX_FEATURES,
            &admitted_resolved_rustix,
        )?;
    }
    for (&pkg_name, &pkg_id) in &name_to_id {
        if is_management_store_crate(pkg_name) {
            let closure =
                resolved_workspace_closure(pkg_id, graph, &all_id_to_name, &all_id_to_pkg)?;
            if closure.contains(TRUST_ANCHOR_CRATE) {
                return Err("firewall-store-depends-on-trust-anchor".to_owned());
            }
        }
    }
    if let Some(&store_local_id) = name_to_id.get(STORE_LOCAL_CRATE) {
        let external_closure =
            non_dev_external_closure(store_local_id, graph, &all_id_to_name, &all_id_to_pkg)?;
        for (dep_name, dep_source) in &external_closure {
            if !STORE_LOCAL_ALLOWED_EXTERNAL_CRATES.contains(dep_name)
                || *dep_source != Some(CRATES_IO_REGISTRY_SOURCE)
            {
                return Err("firewall-store-local-disallowed-external-dep".to_owned());
            }
        }
        validate_admitted_os_ffi_closure_features(
            store_local_id,
            graph,
            &all_id_to_name,
            &all_id_to_pkg,
            &ADMITTED_RUSTIX_FEATURES,
            &admitted_resolved_rustix,
        )?;
    }
    if let Some(&host_linux_id) = name_to_id.get(HOST_LINUX_CRATE) {
        let closure =
            resolved_workspace_closure(host_linux_id, graph, &all_id_to_name, &all_id_to_pkg)?;
        if closure.contains(TRUST_ANCHOR_CRATE)
            || closure.iter().any(|&dep| is_management_store_crate(dep))
        {
            return Err("firewall-host-linux-disallowed-workspace-dep".to_owned());
        }
        let external_closure =
            non_dev_external_closure(host_linux_id, graph, &all_id_to_name, &all_id_to_pkg)?;
        for (dep_name, dep_source) in &external_closure {
            if !HOST_LINUX_ALLOWED_EXTERNAL_CRATES.contains(dep_name)
                || *dep_source != Some(CRATES_IO_REGISTRY_SOURCE)
            {
                return Err("firewall-host-linux-disallowed-external-dep".to_owned());
            }
        }
        validate_admitted_os_ffi_closure_features(
            host_linux_id,
            graph,
            &all_id_to_name,
            &all_id_to_pkg,
            &HOST_LINUX_ADMITTED_RUSTIX_FEATURES,
            &admitted_resolved_rustix,
        )?;
    }
    if let Some(&store_pg_id) = name_to_id.get(STORE_PG_CRATE) {
        let external_closure =
            non_dev_external_closure(store_pg_id, graph, &all_id_to_name, &all_id_to_pkg)?;
        for (dep_name, dep_source) in &external_closure {
            if !STORE_PG_ALLOWED_EXTERNAL_CRATES.contains(dep_name)
                || *dep_source != Some(CRATES_IO_REGISTRY_SOURCE)
            {
                return Err("firewall-store-pg-disallowed-external-dep".to_owned());
            }
        }
        validate_admitted_os_ffi_closure_features(
            store_pg_id,
            graph,
            &all_id_to_name,
            &all_id_to_pkg,
            &STORE_PG_ADMITTED_RUSTIX_FEATURES,
            &admitted_resolved_rustix,
        )?;
    }

    // 1b. Pure `#![no_std]` wire contract firewall for `munio-agent-proto`: only `munio-contracts`
    //     and `munio-crypto` are permitted in its non-dev workspace closure, and zero external
    //     (registry/third-party) runtime crates are permitted.
    if let Some(&agent_proto_id) = name_to_id.get(AGENT_PROTO_CRATE) {
        let runtime_closure =
            non_dev_workspace_closure(agent_proto_id, graph, &all_id_to_name, &all_id_to_pkg)?;
        for dep in &runtime_closure {
            if !AGENT_PROTO_ALLOWED_RUNTIME_CRATES.contains(dep) {
                return Err("firewall-agent-proto-disallowed-runtime-dep".to_owned());
            }
        }
        let external_closure =
            non_dev_external_closure(agent_proto_id, graph, &all_id_to_name, &all_id_to_pkg)?;
        if !external_closure.is_empty() {
            return Err("firewall-agent-proto-disallowed-external-dep".to_owned());
        }
    }

    // 2. Approver host strict allowlist (both non-dev workspace/external and full resolved closures).
    if let Some(&approver_app_id) = name_to_id.get(APPROVER_APP_CRATE) {
        let runtime_closure =
            non_dev_workspace_closure(approver_app_id, graph, &all_id_to_name, &all_id_to_pkg)?;
        for dep in &runtime_closure {
            if !APPROVER_APP_ALLOWED_RUNTIME_CRATES.contains(dep) {
                return Err("firewall-approver-app-disallowed-runtime-dep".to_owned());
            }
        }
        let external_closure =
            non_dev_external_closure(approver_app_id, graph, &all_id_to_name, &all_id_to_pkg)?;
        for (dep_name, dep_source) in &external_closure {
            if !APPROVER_APP_ALLOWED_EXTERNAL_CRATES.contains(dep_name)
                || *dep_source != Some(CRATES_IO_REGISTRY_SOURCE)
            {
                return Err("firewall-approver-app-disallowed-external-dep".to_owned());
            }
        }
        validate_admitted_os_ffi_closure_features(
            approver_app_id,
            graph,
            &all_id_to_name,
            &all_id_to_pkg,
            &ADMITTED_RUSTIX_FEATURES,
            &admitted_resolved_rustix,
        )?;
        let full_closure =
            resolved_workspace_closure(approver_app_id, graph, &all_id_to_name, &all_id_to_pkg)?;
        for dep in &full_closure {
            if !APPROVER_APP_ALLOWED_RUNTIME_CRATES.contains(dep) && *dep != TEST_SUPPORT_CRATE {
                return Err("firewall-approver-app-disallowed-dep".to_owned());
            }
        }
    }

    // 3. Cross-workspace invariants:
    //    - Management surfaces must never reach approver crates or privileged Linux host adapters.
    //    - Only `munio-approver-app` may depend on `munio-approver`, and no peer may depend on
    //      `munio-approver-app`.
    //    - No workspace crate may co-link both `munio-trust-anchor` and a management store
    //      (`munio-store-*`), preventing a third binary/orchestrator from collapsing failure
    //      domains.
    for (&pkg_name, &pkg_id) in &name_to_id {
        let closure = resolved_workspace_closure(pkg_id, graph, &all_id_to_name, &all_id_to_pkg)?;
        if MANAGEMENT_SURFACE_CRATES.contains(&pkg_name)
            && (closure.contains(APPROVER_LIB_CRATE) || closure.contains(APPROVER_APP_CRATE))
        {
            return Err("firewall-management-depends-on-approver".to_owned());
        }
        if MANAGEMENT_SURFACE_CRATES.contains(&pkg_name) && closure.contains(HOST_LINUX_CRATE) {
            return Err("firewall-management-depends-on-host-linux".to_owned());
        }
        if pkg_name != APPROVER_APP_CRATE && closure.contains(APPROVER_APP_CRATE) {
            return Err("firewall-approver-app-depended-on-by-peer".to_owned());
        }
        if pkg_name != APPROVER_APP_CRATE
            && pkg_name != APPROVER_LIB_CRATE
            && closure.contains(APPROVER_LIB_CRATE)
        {
            return Err("firewall-approver-lib-only-for-approver-app".to_owned());
        }
        if closure.contains(TRUST_ANCHOR_CRATE)
            && closure.iter().any(|&dep| is_management_store_crate(dep))
        {
            return Err("firewall-workspace-crate-links-trust-anchor-and-store".to_owned());
        }
        // Prevent any co-linked binary/library from combining `munio-host-linux` with
        // `munio-trust-anchor` or a management store (`munio-store-*`), which would unify
        // `rustix/net` and `rustix/system` into protected authority or store crates.
        let runtime_closure =
            non_dev_workspace_closure(pkg_id, graph, &all_id_to_name, &all_id_to_pkg)?;
        if runtime_closure.contains(HOST_LINUX_CRATE)
            && (runtime_closure.contains(TRUST_ANCHOR_CRATE)
                || runtime_closure
                    .iter()
                    .any(|&dep| is_management_store_crate(dep)))
        {
            return Err("firewall-workspace-crate-links-host-linux-and-protected-crate".to_owned());
        }
    }

    // 4. xtask <-> product crates isolation (only pure foundation crates allowed for xtask in
    //    non-dev closure, plus `munio-test-support` in dev/test resolved closure; zero workspace
    //    crates may depend on xtask).
    if let Some(&xtask_id) = name_to_id.get(XTASK_CRATE) {
        let runtime_closure =
            non_dev_workspace_closure(xtask_id, graph, &all_id_to_name, &all_id_to_pkg)?;
        for dep in &runtime_closure {
            if !XTASK_ALLOWED_WORKSPACE_DEPS.contains(dep) {
                return Err("firewall-xtask-depends-on-workspace-crate".to_owned());
            }
        }
        let full_closure =
            resolved_workspace_closure(xtask_id, graph, &all_id_to_name, &all_id_to_pkg)?;
        for dep in &full_closure {
            if !XTASK_ALLOWED_WORKSPACE_DEPS.contains(dep) && *dep != TEST_SUPPORT_CRATE {
                return Err("firewall-xtask-depends-on-workspace-crate".to_owned());
            }
        }
    }
    for (&pkg_name, &pkg_id) in &name_to_id {
        if pkg_name == XTASK_CRATE {
            continue;
        }
        let closure = resolved_workspace_closure(pkg_id, graph, &all_id_to_name, &all_id_to_pkg)?;
        if closure.contains(XTASK_CRATE) {
            return Err("firewall-workspace-crate-depends-on-xtask".to_owned());
        }
    }

    for pkg in workspace_id_to_pkg.values() {
        let allowed_rustix: &[&str] = if pkg.name == HOST_LINUX_CRATE {
            &HOST_LINUX_ADMITTED_RUSTIX_FEATURES
        } else if pkg.name == STORE_PG_CRATE {
            &STORE_PG_ADMITTED_RUSTIX_FEATURES
        } else {
            &ADMITTED_RUSTIX_FEATURES
        };
        validate_admitted_os_ffi_package_edges(pkg, allowed_rustix)?;
    }

    // 5. Mode-neutral application orchestration isolation (`munio-app`):
    //    - Must never depend on management stores (`munio-store-*`), `munio-trust-anchor`, or
    //      delivery surfaces (`munio`, `munio-cli`, `munio-api`), directly or transitively.
    //    - Must carry zero non-dev third-party crates so orchestration remains pure workspace Rust
    //      wired strictly through port traits.
    if let Some(&app_id) = name_to_id.get(APP_CRATE) {
        let closure = resolved_workspace_closure(app_id, graph, &all_id_to_name, &all_id_to_pkg)?;
        if closure.iter().any(|&dep| is_management_store_crate(dep)) {
            return Err("firewall-app-depends-on-store".to_owned());
        }
        if closure.contains(TRUST_ANCHOR_CRATE) {
            return Err("firewall-app-depends-on-trust-anchor".to_owned());
        }
        if closure
            .iter()
            .any(|&dep| APP_FORBIDDEN_SURFACE_CRATES.contains(&dep))
        {
            return Err("firewall-app-depends-on-surface".to_owned());
        }
        let external_closure =
            non_dev_external_closure(app_id, graph, &all_id_to_name, &all_id_to_pkg)?;
        if !external_closure.is_empty() {
            return Err("firewall-app-disallowed-external-dep".to_owned());
        }
    }
    validate_restricted_anchor_features(graph)?;

    Ok(())
}

/// Validate workspace dependency firewalls and firewall crate-name registration on a
/// `cargo metadata --format-version 1` JSON document.
pub(crate) fn validate_workspace_dependency_firewalls(
    cargo_metadata_json: &str,
) -> Result<(), String> {
    validate_workspace_dependency_firewalls_with_registry(cargo_metadata_json, true)
}

/// Validate that default (non-`--all-features`) production Cargo metadata graphs do not activate
/// opt-in bootstrap capabilities (`bootstrap-empty-governance` or
/// `bootstrap-first-use-discovery`) on `munio-trust-anchor` or `munio-approver-app`, in addition
/// to enforcing non-dev feature boundaries for `munio-trust-anchor/test-support`.
pub(crate) fn validate_production_feature_firewalls(
    default_cargo_metadata_json: &str,
) -> Result<(), String> {
    let parsed = crate::evidence::parse_json_strict(default_cargo_metadata_json)
        .map_err(|_| "invalid-cargo-metadata-json".to_owned())?;
    let graph = parse_cargo_metadata_graph(&parsed)?;
    validate_restricted_anchor_features(&graph)?;
    validate_default_production_resolved_features(&graph)?;
    Ok(())
}

fn validate_workspace_dependency_firewalls_with_registry(
    cargo_metadata_json: &str,
    enforce_crate_registry: bool,
) -> Result<(), String> {
    let parsed = crate::evidence::parse_json_strict(cargo_metadata_json)
        .map_err(|_| "invalid-cargo-metadata-json".to_owned())?;
    let graph = parse_cargo_metadata_graph(&parsed)?;
    validate_dependency_firewalls_graph(&graph, enforce_crate_registry)
}

#[cfg(test)]
mod tests {
    use super::*;

    type PkgDepSpec<'a> = (&'a str, Option<&'a str>);
    type PkgSpec<'a> = (&'a str, &'a [PkgDepSpec<'a>]);

    fn make_metadata(pkgs: &[PkgSpec<'_>], nodes: &[(&str, &[&str])]) -> String {
        let members: Vec<String> = pkgs
            .iter()
            .map(|(name, _)| format!("\"{name}#0.1.0\""))
            .collect();
        let pkg_json: Vec<String> = pkgs
            .iter()
            .map(|(name, deps)| {
                let dep_entries: Vec<String> = deps
                    .iter()
                    .map(|(dname, kind)| {
                        let kind_val = match kind {
                            Some(k) => format!("\"{k}\""),
                            None => String::from("null"),
                        };
                        format!(
                            "{{\"name\":\"{dname}\",\"kind\":{kind_val},\"features\":[],\"uses_default_features\":true,\"optional\":false}}"
                        )
                    })
                    .collect();
                format!(
                    "{{\"id\":\"{name}#0.1.0\",\"name\":\"{name}\",\"source\":null,\"features\":{{}},\"dependencies\":[{}]}}",
                    dep_entries.join(",")
                )
            })
            .collect();
        let node_json: Vec<String> = nodes
            .iter()
            .map(|(name, deps)| {
                let dep_ids: Vec<String> = deps.iter().map(|d| format!("\"{d}#0.1.0\"")).collect();
                format!(
                    "{{\"id\":\"{name}#0.1.0\",\"dependencies\":[{}],\"features\":[]}}",
                    dep_ids.join(",")
                )
            })
            .collect();
        format!(
            "{{\"workspace_root\":\"/repo\",\"workspace_members\":[{}],\"packages\":[{}],\"resolve\":{{\"nodes\":[{}]}}}}",
            members.join(","),
            pkg_json.join(","),
            node_json.join(",")
        )
    }

    pub(super) fn clean_workspace_metadata() -> String {
        make_metadata(
            &[
                ("munio-contracts", &[]),
                ("munio-kernel", &[("munio-contracts", None)]),
                ("munio-crypto", &[("munio-contracts", None)]),
                (
                    "munio-custody",
                    &[("munio-contracts", None), ("munio-crypto", None)],
                ),
                ("munio-test-support", &[]),
                (
                    "munio-store-local",
                    &[
                        ("munio-contracts", None),
                        ("munio-kernel", None),
                        ("munio-test-support", Some("dev")),
                    ],
                ),
                (
                    "munio-store-pg",
                    &[
                        ("munio-contracts", None),
                        ("munio-crypto", None),
                        ("munio-kernel", None),
                    ],
                ),
                (
                    "munio-trust-anchor",
                    &[
                        ("munio-contracts", None),
                        ("munio-kernel", None),
                        ("munio-crypto", None),
                        ("munio-custody", None),
                        ("munio-test-support", Some("dev")),
                    ],
                ),
                (
                    "munio-approver-verify",
                    &[
                        ("munio-contracts", None),
                        ("munio-kernel", None),
                        ("munio-crypto", None),
                    ],
                ),
                (
                    "munio-approver",
                    &[
                        ("munio-approver-verify", None),
                        ("munio-contracts", None),
                        ("munio-crypto", None),
                        ("munio-custody", None),
                    ],
                ),
                (
                    "munio-approver-app",
                    &[
                        ("munio-contracts", None),
                        ("munio-kernel", None),
                        ("munio-crypto", None),
                        ("munio-custody", None),
                        ("munio-trust-anchor", None),
                        ("munio-test-support", Some("dev")),
                    ],
                ),
                (
                    "munio-app",
                    &[("munio-contracts", None), ("munio-kernel", None)],
                ),
                (
                    "munio-cli",
                    &[("munio-contracts", None), ("munio-app", None)],
                ),
                ("munio", &[("munio-cli", None)]),
                ("munio-host-linux", &[("munio-contracts", None)]),
                (
                    "munio-agent-proto",
                    &[
                        ("munio-contracts", None),
                        ("munio-crypto", None),
                        ("munio-test-support", Some("dev")),
                    ],
                ),
                ("xtask", &[]),
            ],
            &[
                ("munio-contracts", &[]),
                ("munio-kernel", &["munio-contracts"]),
                ("munio-crypto", &["munio-contracts"]),
                ("munio-custody", &["munio-contracts", "munio-crypto"]),
                ("munio-test-support", &[]),
                (
                    "munio-store-local",
                    &["munio-contracts", "munio-kernel", "munio-test-support"],
                ),
                (
                    "munio-store-pg",
                    &["munio-contracts", "munio-crypto", "munio-kernel"],
                ),
                (
                    "munio-trust-anchor",
                    &[
                        "munio-contracts",
                        "munio-kernel",
                        "munio-crypto",
                        "munio-custody",
                        "munio-test-support",
                    ],
                ),
                (
                    "munio-approver-verify",
                    &["munio-contracts", "munio-kernel", "munio-crypto"],
                ),
                (
                    "munio-approver",
                    &[
                        "munio-approver-verify",
                        "munio-contracts",
                        "munio-crypto",
                        "munio-custody",
                    ],
                ),
                (
                    "munio-approver-app",
                    &[
                        "munio-contracts",
                        "munio-kernel",
                        "munio-crypto",
                        "munio-custody",
                        "munio-trust-anchor",
                        "munio-test-support",
                    ],
                ),
                ("munio-app", &["munio-contracts", "munio-kernel"]),
                ("munio-cli", &["munio-contracts", "munio-app"]),
                ("munio", &["munio-cli"]),
                ("munio-host-linux", &["munio-contracts"]),
                (
                    "munio-agent-proto",
                    &["munio-contracts", "munio-crypto", "munio-test-support"],
                ),
                ("xtask", &[]),
            ],
        )
    }

    #[test]
    fn clean_workspace_passes_all_firewalls() {
        assert_eq!(
            validate_workspace_dependency_firewalls(&clean_workspace_metadata()),
            Ok(())
        );
    }

    #[test]
    fn firewall_crate_name_registry_rejects_unknown_stale_and_duplicate_entries() {
        let workspace: BTreeSet<&str> = [
            "munio-contracts",
            "munio-kernel",
            "munio-crypto",
            "munio-custody",
            "munio-test-support",
            "munio-store-local",
            "munio-store-pg",
            "munio-trust-anchor",
            "munio-approver-verify",
            "munio-approver",
            "munio-approver-app",
            "munio-app",
            "munio-cli",
            "munio",
            "munio-host-linux",
            "munio-agent-proto",
            "xtask",
        ]
        .into_iter()
        .collect();
        let referenced = all_referenced_firewall_crates();
        assert_eq!(
            validate_firewall_crate_names(&workspace, &referenced, &RESERVED_PLANNED_CRATES, true),
            Ok(())
        );
        // Misspelled / unknown crate name fails closed.
        let mut with_typo = referenced.clone();
        with_typo.push("munio-storr-local");
        assert_eq!(
            validate_firewall_crate_names(&workspace, &with_typo, &RESERVED_PLANNED_CRATES, true),
            Err("firewall-unknown-crate-name".to_owned())
        );
        // Stale reservation once a planned crate lands in the workspace fails closed.
        let mut workspace_with_api = workspace.clone();
        workspace_with_api.insert("munio-api");
        assert_eq!(
            validate_firewall_crate_names(
                &workspace_with_api,
                &referenced,
                &RESERVED_PLANNED_CRATES,
                true,
            ),
            Err("firewall-stale-reserved-planned-crate".to_owned())
        );
        // Duplicate reserved planned entry fails closed.
        assert_eq!(
            validate_firewall_crate_names(
                &workspace,
                &referenced,
                &["munio-api", "munio-api"],
                true,
            ),
            Err("firewall-duplicate-reserved-planned-crate".to_owned())
        );
        // Unused reserved planned entry fails closed.
        assert_eq!(
            validate_firewall_crate_names(
                &workspace,
                &referenced,
                &["munio-nonexistent-reserved"],
                true,
            ),
            Err("firewall-unused-reserved-planned-crate".to_owned())
        );
        // End-to-end strict check rejects a product workspace missing registered crates.
        let partial_product = make_metadata(&[("munio", &[])], &[("munio", &[])]);
        assert_eq!(
            validate_workspace_dependency_firewalls(&partial_product),
            Err("firewall-unknown-crate-name".to_owned())
        );
        // Synthetic non-product fixtures still pass while catching stale planned reservations.
        let minimal_synthetic =
            make_metadata(&[("munio-contracts", &[])], &[("munio-contracts", &[])]);
        assert_eq!(
            validate_workspace_dependency_firewalls(&minimal_synthetic),
            Ok(())
        );
        let stale_synthetic = make_metadata(
            &[("munio-contracts", &[]), ("munio-api", &[])],
            &[("munio-contracts", &[]), ("munio-api", &[])],
        );
        assert_eq!(
            validate_workspace_dependency_firewalls(&stale_synthetic),
            Err("firewall-stale-reserved-planned-crate".to_owned())
        );
    }

    fn validate_graph_only(cargo_metadata_json: &str) -> Result<(), String> {
        validate_workspace_dependency_firewalls_with_registry(cargo_metadata_json, false)
    }

    #[test]
    fn invalid_json_fails_closed() {
        assert_eq!(
            validate_workspace_dependency_firewalls("{not-json"),
            Err("invalid-cargo-metadata-json".to_owned())
        );
    }

    #[test]
    fn trust_anchor_reaching_store_local_or_pg_fails() {
        let direct = make_metadata(
            &[
                ("munio-store-local", &[]),
                ("munio-trust-anchor", &[("munio-store-local", None)]),
            ],
            &[
                ("munio-store-local", &[]),
                ("munio-trust-anchor", &["munio-store-local"]),
            ],
        );
        assert_eq!(
            validate_graph_only(&direct),
            Err("firewall-trust-anchor-depends-on-store".to_owned())
        );

        let transitive_pg = make_metadata(
            &[
                ("munio-store-pg", &[]),
                ("munio-helper", &[("munio-store-pg", None)]),
                ("munio-trust-anchor", &[("munio-helper", None)]),
            ],
            &[
                ("munio-store-pg", &[]),
                ("munio-helper", &["munio-store-pg"]),
                ("munio-trust-anchor", &["munio-helper"]),
            ],
        );
        assert_eq!(
            validate_graph_only(&transitive_pg),
            Err("firewall-trust-anchor-depends-on-store".to_owned())
        );
    }

    #[test]
    fn store_reaching_trust_anchor_fails() {
        let meta = make_metadata(
            &[
                ("munio-trust-anchor", &[]),
                ("munio-store-local", &[("munio-trust-anchor", None)]),
            ],
            &[
                ("munio-trust-anchor", &[]),
                ("munio-store-local", &["munio-trust-anchor"]),
            ],
        );
        assert_eq!(
            validate_graph_only(&meta),
            Err("firewall-store-depends-on-trust-anchor".to_owned())
        );
    }

    #[test]
    fn approver_app_disallowed_runtime_and_dev_deps_fail() {
        let runtime_test_support = make_metadata(
            &[
                ("munio-test-support", &[]),
                ("munio-approver-app", &[("munio-test-support", None)]),
            ],
            &[
                ("munio-test-support", &[]),
                ("munio-approver-app", &["munio-test-support"]),
            ],
        );
        assert_eq!(
            validate_graph_only(&runtime_test_support),
            Err("firewall-approver-app-disallowed-runtime-dep".to_owned())
        );

        let dev_cli = make_metadata(
            &[
                ("munio-cli", &[]),
                ("munio-approver-app", &[("munio-cli", Some("dev"))]),
            ],
            &[("munio-cli", &[]), ("munio-approver-app", &["munio-cli"])],
        );
        assert_eq!(
            validate_graph_only(&dev_cli),
            Err("firewall-approver-app-disallowed-dep".to_owned())
        );

        // Transitive dev-only dependencies on a runtime dependency (such as munio-kernel's
        // differential test dev-dependencies) are not linked by Cargo into munio-approver-app.
        let transitive_dev_only = make_metadata(
            &[
                ("munio-authz", &[]),
                ("munio-kernel", &[("munio-authz", Some("dev"))]),
                ("munio-approver-app", &[("munio-kernel", None)]),
            ],
            &[
                ("munio-authz", &[]),
                ("munio-kernel", &["munio-authz"]),
                ("munio-approver-app", &["munio-kernel"]),
            ],
        );
        assert_eq!(validate_graph_only(&transitive_dev_only), Ok(()));

        // If a transitive dependency has both dev and non-dev (normal or build) edges to a
        // disallowed crate, fail closed.
        let transitive_mixed_dev_and_build = make_metadata(
            &[
                ("munio-authz", &[]),
                (
                    "munio-kernel",
                    &[("munio-authz", Some("dev")), ("munio-authz", Some("build"))],
                ),
                ("munio-approver-app", &[("munio-kernel", None)]),
            ],
            &[
                ("munio-authz", &[]),
                ("munio-kernel", &["munio-authz"]),
                ("munio-approver-app", &["munio-kernel"]),
            ],
        );
        assert_eq!(
            validate_graph_only(&transitive_mixed_dev_and_build),
            Err("firewall-approver-app-disallowed-runtime-dep".to_owned())
        );

        // If a transitive dependency reached through an allowed dev-dependency has both dev and
        // non-dev (normal or build) edges to a disallowed crate, `resolved_workspace_closure`
        // must still fail closed.
        let dev_dep_mixed_build = make_metadata(
            &[
                ("munio-authz", &[]),
                (
                    "munio-test-support",
                    &[("munio-authz", Some("dev")), ("munio-authz", Some("build"))],
                ),
                ("munio-approver-app", &[("munio-test-support", Some("dev"))]),
            ],
            &[
                ("munio-authz", &[]),
                ("munio-test-support", &["munio-authz"]),
                ("munio-approver-app", &["munio-test-support"]),
            ],
        );
        assert_eq!(
            validate_graph_only(&dev_dep_mixed_build),
            Err("firewall-approver-app-disallowed-dep".to_owned())
        );

        // An unlisted resolved transitive edge (present in resolve.nodes without a matching
        // declaration in packages[].dependencies) must fail closed as an undeclared edge.
        let transitive_unlisted_edge = make_metadata(
            &[
                ("munio-authz", &[]),
                ("munio-kernel", &[]),
                ("munio-approver-app", &[("munio-kernel", None)]),
            ],
            &[
                ("munio-authz", &[]),
                ("munio-kernel", &["munio-authz"]),
                ("munio-approver-app", &["munio-kernel"]),
            ],
        );
        assert_eq!(
            validate_graph_only(&transitive_unlisted_edge),
            Err("firewall-undeclared-edge".to_owned())
        );
    }

    #[test]
    fn management_or_peer_reaching_approver_crates_fails() {
        let mgmt = make_metadata(
            &[
                ("munio-approver", &[]),
                ("munio-cli", &[("munio-approver", None)]),
            ],
            &[("munio-approver", &[]), ("munio-cli", &["munio-approver"])],
        );
        assert_eq!(
            validate_graph_only(&mgmt),
            Err("firewall-management-depends-on-approver".to_owned())
        );

        let mgmt_app = make_metadata(
            &[
                ("munio-approver-app", &[]),
                ("munio-cli", &[("munio-approver-app", None)]),
            ],
            &[
                ("munio-approver-app", &[]),
                ("munio-cli", &["munio-approver-app"]),
            ],
        );
        assert_eq!(
            validate_graph_only(&mgmt_app),
            Err("firewall-management-depends-on-approver".to_owned())
        );

        let peer_app = make_metadata(
            &[
                ("munio-approver-app", &[]),
                ("munio-other", &[("munio-approver-app", None)]),
            ],
            &[
                ("munio-approver-app", &[]),
                ("munio-other", &["munio-approver-app"]),
            ],
        );
        assert_eq!(
            validate_graph_only(&peer_app),
            Err("firewall-approver-app-depended-on-by-peer".to_owned())
        );

        let peer_lib = make_metadata(
            &[
                ("munio-approver", &[]),
                ("munio-other", &[("munio-approver", None)]),
            ],
            &[
                ("munio-approver", &[]),
                ("munio-other", &["munio-approver"]),
            ],
        );
        assert_eq!(
            validate_graph_only(&peer_lib),
            Err("firewall-approver-lib-only-for-approver-app".to_owned())
        );

        let valid_approver_pair = make_metadata(
            &[
                ("munio-approver", &[]),
                ("munio-approver-app", &[("munio-approver", None)]),
            ],
            &[
                ("munio-approver", &[]),
                ("munio-approver-app", &["munio-approver"]),
            ],
        );
        assert_eq!(validate_graph_only(&valid_approver_pair), Ok(()));
    }

    #[test]
    fn xtask_mutual_isolation_enforced() {
        let xtask_allowed = make_metadata(
            &[
                ("munio-test-support", &[]),
                ("munio-contracts", &[("munio-test-support", Some("dev"))]),
                ("munio-crypto", &[("munio-contracts", None)]),
                ("xtask", &[("munio-crypto", None)]),
            ],
            &[
                ("munio-test-support", &[]),
                ("munio-contracts", &["munio-test-support"]),
                ("munio-crypto", &["munio-contracts"]),
                ("xtask", &["munio-crypto"]),
            ],
        );
        assert_eq!(validate_graph_only(&xtask_allowed), Ok(()));

        let xtask_runtime_test_support = make_metadata(
            &[
                ("munio-test-support", &[]),
                ("xtask", &[("munio-test-support", None)]),
            ],
            &[
                ("munio-test-support", &[]),
                ("xtask", &["munio-test-support"]),
            ],
        );
        assert_eq!(
            validate_graph_only(&xtask_runtime_test_support),
            Err("firewall-xtask-depends-on-workspace-crate".to_owned())
        );

        let xtask_disallowed = make_metadata(
            &[
                ("munio-store-local", &[]),
                ("xtask", &[("munio-store-local", None)]),
            ],
            &[
                ("munio-store-local", &[]),
                ("xtask", &["munio-store-local"]),
            ],
        );
        assert_eq!(
            validate_graph_only(&xtask_disallowed),
            Err("firewall-xtask-depends-on-workspace-crate".to_owned())
        );

        let xtask_dev_disallowed = make_metadata(
            &[
                ("munio-store-local", &[]),
                ("xtask", &[("munio-store-local", Some("dev"))]),
            ],
            &[
                ("munio-store-local", &[]),
                ("xtask", &["munio-store-local"]),
            ],
        );
        assert_eq!(
            validate_graph_only(&xtask_dev_disallowed),
            Err("firewall-xtask-depends-on-workspace-crate".to_owned())
        );

        let crate_dep_xtask = make_metadata(
            &[("xtask", &[]), ("munio-contracts", &[("xtask", None)])],
            &[("xtask", &[]), ("munio-contracts", &["xtask"])],
        );
        assert_eq!(
            validate_graph_only(&crate_dep_xtask),
            Err("firewall-workspace-crate-depends-on-xtask".to_owned())
        );
    }

    #[test]
    fn non_workspace_external_packages_duplicate_names_and_invalid_dep_kind_handled() {
        // External third-party package on a non-firewalled crate in packages & resolve.nodes is
        // ignored cleanly.
        let with_external = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-contracts#0.1.0\",\"munio-trust-anchor#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-contracts#0.1.0\",\"name\":\"munio-contracts\",\"source\":null,\"features\":{},\"dependencies\":[{\"name\":\"ext-dep\",\"kind\":null,\"features\":[],\"uses_default_features\":true,\"optional\":false}]},",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"name\":\"munio-trust-anchor\",\"source\":null,\"features\":{},\"dependencies\":[]},",
            "{\"id\":\"ext-dep#1.0.0\",\"name\":\"ext-dep\",\"source\":\"registry+https://example.invalid\",\"features\":{},\"dependencies\":[]}",
            "],",
            "\"resolve\":{\"nodes\":[",
            "{\"id\":\"munio-contracts#0.1.0\",\"dependencies\":[\"ext-dep#1.0.0\"],\"features\":[]},",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"dependencies\":[],\"features\":[]},",
            "{\"id\":\"ext-dep#1.0.0\",\"dependencies\":[],\"features\":[]}",
            "]}}"
        );
        assert_eq!(validate_graph_only(with_external), Ok(()));

        // Duplicate workspace package name fails closed.
        let duplicate_names = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"dup#0.1.0\",\"dup#0.2.0\"],",
            "\"packages\":[",
            "{\"id\":\"dup#0.1.0\",\"name\":\"dup\",\"source\":null,\"features\":{},\"dependencies\":[]},",
            "{\"id\":\"dup#0.2.0\",\"name\":\"dup\",\"source\":null,\"features\":{},\"dependencies\":[]}",
            "],",
            "\"resolve\":{\"nodes\":[",
            "{\"id\":\"dup#0.1.0\",\"dependencies\":[],\"features\":[]},",
            "{\"id\":\"dup#0.2.0\",\"dependencies\":[],\"features\":[]}",
            "]}}"
        );
        assert_eq!(
            validate_workspace_dependency_firewalls(duplicate_names),
            Err("duplicate-workspace-package-name".to_owned())
        );

        // Empty or non-string dependency kind fails closed in metadata parser.
        let empty_kind = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-contracts#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-contracts#0.1.0\",\"name\":\"munio-contracts\",\"source\":null,\"features\":{},\"dependencies\":[{\"name\":\"x\",\"kind\":\"\",\"features\":[],\"uses_default_features\":true,\"optional\":false}]}",
            "],",
            "\"resolve\":{\"nodes\":[{\"id\":\"munio-contracts#0.1.0\",\"dependencies\":[],\"features\":[]}]}}"
        );
        assert_eq!(
            validate_workspace_dependency_firewalls(empty_kind),
            Err("invalid-cargo-metadata-json".to_owned())
        );

        let numeric_kind = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-contracts#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-contracts#0.1.0\",\"name\":\"munio-contracts\",\"source\":null,\"features\":{},\"dependencies\":[{\"name\":\"x\",\"kind\":123,\"features\":[],\"uses_default_features\":true,\"optional\":false}]}",
            "],",
            "\"resolve\":{\"nodes\":[{\"id\":\"munio-contracts#0.1.0\",\"dependencies\":[],\"features\":[]}]}}"
        );
        assert_eq!(
            validate_workspace_dependency_firewalls(numeric_kind),
            Err("invalid-cargo-metadata-json".to_owned())
        );

        assert!(!is_full_product_workspace(&BTreeSet::from([
            "munio-contracts",
            "munio-custody"
        ])));
        for marker in [
            TRUST_ANCHOR_CRATE,
            HOST_LINUX_CRATE,
            APPROVER_APP_CRATE,
            APPROVER_LIB_CRATE,
            "munio-store-local",
            "munio-cli",
        ] {
            assert!(is_full_product_workspace(&BTreeSet::from([marker])));
        }
    }

    #[test]
    fn external_munio_packages_missing_graph_entries_and_external_bridges_fail_closed() {
        // Non-workspace package carrying a firewalled or `munio-*` name fails closed.
        for external_name in ["munio-store-local", "munio-shadow", "xtask", "munio"] {
            let meta = format!(
                "{{\"workspace_root\":\"/repo\",\"workspace_members\":[\"munio-contracts#0.1.0\"],\"packages\":[{{\"id\":\"munio-contracts#0.1.0\",\"name\":\"munio-contracts\",\"source\":null,\"features\":{{}},\"dependencies\":[]}},{{\"id\":\"{external_name}#9.9.9\",\"name\":\"{external_name}\",\"source\":\"registry+https://example.invalid\",\"features\":{{}},\"dependencies\":[]}}],\"resolve\":{{\"nodes\":[{{\"id\":\"munio-contracts#0.1.0\",\"dependencies\":[],\"features\":[]}},{{\"id\":\"{external_name}#9.9.9\",\"dependencies\":[],\"features\":[]}}]}}}}"
            );
            assert_eq!(
                validate_graph_only(&meta),
                Err("firewall-external-munio-package-disallowed".to_owned())
            );
        }

        // Workspace member missing from `packages[]` fails closed both in parser and graph check.
        let missing_pkg = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-contracts#0.1.0\",\"munio-ghost#0.1.0\"],",
            "\"packages\":[{\"id\":\"munio-contracts#0.1.0\",\"name\":\"munio-contracts\",\"source\":null,\"features\":{},\"dependencies\":[]}],",
            "\"resolve\":{\"nodes\":[{\"id\":\"munio-contracts#0.1.0\",\"dependencies\":[],\"features\":[]}]}}"
        );
        assert_eq!(
            validate_graph_only(missing_pkg),
            Err("invalid-cargo-metadata-json".to_owned())
        );
        let synthetic_missing_pkg = CargoMetadataGraph {
            workspace_root: "/repo",
            target_directory: None,
            workspace_members: BTreeSet::from(["munio-ghost#0.1.0"]),
            packages: Vec::new(),
            resolve_nodes: BTreeMap::new(),
        };
        assert_eq!(
            validate_dependency_firewalls_graph(&synthetic_missing_pkg, false),
            Err("firewall-missing-workspace-package".to_owned())
        );

        // Workspace member missing from `resolve.nodes[]` fails closed.
        let missing_node = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-contracts#0.1.0\",\"munio-trust-anchor#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-contracts#0.1.0\",\"name\":\"munio-contracts\",\"source\":null,\"features\":{},\"dependencies\":[]},",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"name\":\"munio-trust-anchor\",\"source\":null,\"features\":{},\"dependencies\":[]}",
            "],",
            "\"resolve\":{\"nodes\":[{\"id\":\"munio-contracts#0.1.0\",\"dependencies\":[],\"features\":[]}]}}"
        );
        assert_eq!(
            validate_graph_only(missing_node),
            Err("firewall-missing-resolve-node".to_owned())
        );

        // Non-workspace bridge package cannot tunnel `munio-trust-anchor` -> `munio-store-local`.
        let external_bridge_anchor_to_store = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-store-local#0.1.0\",\"munio-trust-anchor#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-store-local#0.1.0\",\"name\":\"munio-store-local\",\"source\":null,\"features\":{},\"dependencies\":[]},",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"name\":\"munio-trust-anchor\",\"source\":null,\"features\":{},\"dependencies\":[{\"name\":\"ext-bridge\",\"kind\":null,\"features\":[],\"uses_default_features\":true,\"optional\":false}]},",
            "{\"id\":\"ext-bridge#1.0.0\",\"name\":\"ext-bridge\",\"source\":\"registry+https://example.invalid\",\"features\":{},\"dependencies\":[{\"name\":\"munio-store-local\",\"kind\":null,\"features\":[],\"uses_default_features\":true,\"optional\":false}]}",
            "],",
            "\"resolve\":{\"nodes\":[",
            "{\"id\":\"munio-store-local#0.1.0\",\"dependencies\":[],\"features\":[]},",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"dependencies\":[\"ext-bridge#1.0.0\"],\"features\":[]},",
            "{\"id\":\"ext-bridge#1.0.0\",\"dependencies\":[\"munio-store-local#0.1.0\"],\"features\":[]}",
            "]}}"
        );
        assert_eq!(
            validate_graph_only(external_bridge_anchor_to_store),
            Err("firewall-trust-anchor-depends-on-store".to_owned())
        );

        // Non-workspace bridge cannot tunnel `munio-approver-app` -> `munio-test-support` at runtime.
        let external_bridge_approver_runtime = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-test-support#0.1.0\",\"munio-approver-app#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-test-support#0.1.0\",\"name\":\"munio-test-support\",\"source\":null,\"features\":{},\"dependencies\":[]},",
            "{\"id\":\"munio-approver-app#0.1.0\",\"name\":\"munio-approver-app\",\"source\":null,\"features\":{},\"dependencies\":[{\"name\":\"ext-bridge\",\"kind\":null,\"features\":[],\"uses_default_features\":true,\"optional\":false}]},",
            "{\"id\":\"ext-bridge#1.0.0\",\"name\":\"ext-bridge\",\"source\":\"registry+https://example.invalid\",\"features\":{},\"dependencies\":[{\"name\":\"munio-test-support\",\"kind\":null,\"features\":[],\"uses_default_features\":true,\"optional\":false}]}",
            "],",
            "\"resolve\":{\"nodes\":[",
            "{\"id\":\"munio-test-support#0.1.0\",\"dependencies\":[],\"features\":[]},",
            "{\"id\":\"munio-approver-app#0.1.0\",\"dependencies\":[\"ext-bridge#1.0.0\"],\"features\":[]},",
            "{\"id\":\"ext-bridge#1.0.0\",\"dependencies\":[\"munio-test-support#0.1.0\"],\"features\":[]}",
            "]}}"
        );
        assert_eq!(
            validate_graph_only(external_bridge_approver_runtime),
            Err("firewall-approver-app-disallowed-runtime-dep".to_owned())
        );

        // Allowed external bridge with dev-only edge is ignored on transitive traversal.
        let external_bridge_dev_only = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-store-local#0.1.0\",\"munio-trust-anchor#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-store-local#0.1.0\",\"name\":\"munio-store-local\",\"source\":null,\"features\":{},\"dependencies\":[]},",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"name\":\"munio-trust-anchor\",\"source\":null,\"features\":{},\"dependencies\":[{\"name\":\"rustix\",\"kind\":null,\"features\":[\"fs\"],\"uses_default_features\":false,\"optional\":false}]},",
            "{\"id\":\"rustix#1.0.0\",\"name\":\"rustix\",\"source\":\"registry+https://github.com/rust-lang/crates.io-index\",\"features\":{},\"dependencies\":[{\"name\":\"munio-store-local\",\"kind\":\"dev\",\"features\":[],\"uses_default_features\":true,\"optional\":false}]}",
            "],",
            "\"resolve\":{\"nodes\":[",
            "{\"id\":\"munio-store-local#0.1.0\",\"dependencies\":[],\"features\":[]},",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"dependencies\":[\"rustix#1.0.0\"],\"features\":[]},",
            "{\"id\":\"rustix#1.0.0\",\"dependencies\":[\"munio-store-local#0.1.0\"],\"features\":[]}",
            "]}}"
        );
        assert_eq!(validate_graph_only(external_bridge_dev_only), Ok(()));

        // Missing resolve node on a reached transitive external dependency fails closed.
        let missing_external_resolve_node = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-trust-anchor#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"name\":\"munio-trust-anchor\",\"source\":null,\"features\":{},\"dependencies\":[{\"name\":\"ext-dep\",\"kind\":null,\"features\":[],\"uses_default_features\":true,\"optional\":false}]},",
            "{\"id\":\"ext-dep#1.0.0\",\"name\":\"ext-dep\",\"source\":\"registry+https://example.invalid\",\"features\":{},\"dependencies\":[]}",
            "],",
            "\"resolve\":{\"nodes\":[",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"dependencies\":[\"ext-dep#1.0.0\"],\"features\":[]}",
            "]}}"
        );
        assert_eq!(
            validate_graph_only(missing_external_resolve_node),
            Err("firewall-missing-resolve-node".to_owned())
        );

        // Unknown package id referenced inside resolve.nodes fails closed at parse time, and the
        // closure helpers also fail closed directly if invoked with an incomplete package table.
        let missing_dep_package = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-trust-anchor#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"name\":\"munio-trust-anchor\",\"source\":null,\"features\":{},\"dependencies\":[]}",
            "],",
            "\"resolve\":{\"nodes\":[",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"dependencies\":[\"ghost#1.0.0\"],\"features\":[]}",
            "]}}"
        );
        assert_eq!(
            validate_graph_only(missing_dep_package),
            Err("invalid-cargo-metadata-json".to_owned())
        );
        let parsed_json = crate::evidence::parse_json_strict(external_bridge_dev_only);
        assert!(parsed_json.is_ok(), "valid metadata json");
        let Ok(parsed_json) = parsed_json else {
            return;
        };
        let parsed_valid = parse_cargo_metadata_graph(&parsed_json);
        assert!(parsed_valid.is_ok(), "valid parsed graph");
        let Ok(parsed_valid) = parsed_valid else {
            return;
        };
        let empty_names = BTreeMap::new();
        let empty_pkgs = BTreeMap::new();
        assert_eq!(
            resolved_workspace_closure(
                "munio-trust-anchor#0.1.0",
                &parsed_valid,
                &empty_names,
                &empty_pkgs,
            ),
            Err("firewall-missing-package-entry".to_owned())
        );
        assert_eq!(
            non_dev_workspace_closure(
                "munio-trust-anchor#0.1.0",
                &parsed_valid,
                &empty_names,
                &empty_pkgs,
            ),
            Err("firewall-missing-package-entry".to_owned())
        );
        assert_eq!(
            non_dev_external_closure(
                "munio-trust-anchor#0.1.0",
                &parsed_valid,
                &empty_names,
                &empty_pkgs,
            ),
            Err("firewall-missing-package-entry".to_owned())
        );

        // Future `munio-store-*` workspace crates are automatically covered by mutual isolation.
        let future_store_from_anchor = make_metadata(
            &[
                ("munio-store-sqlite", &[]),
                ("munio-trust-anchor", &[("munio-store-sqlite", None)]),
            ],
            &[
                ("munio-store-sqlite", &[]),
                ("munio-trust-anchor", &["munio-store-sqlite"]),
            ],
        );
        assert_eq!(
            validate_graph_only(&future_store_from_anchor),
            Err("firewall-trust-anchor-depends-on-store".to_owned())
        );
        let future_store_to_anchor = make_metadata(
            &[
                ("munio-trust-anchor", &[]),
                ("munio-store-sqlite", &[("munio-trust-anchor", None)]),
            ],
            &[
                ("munio-trust-anchor", &[]),
                ("munio-store-sqlite", &["munio-trust-anchor"]),
            ],
        );
        assert_eq!(
            validate_graph_only(&future_store_to_anchor),
            Err("firewall-store-depends-on-trust-anchor".to_owned())
        );

        // `munio-approver-app` allows only the audited OS filesystem external crate set from
        // crates.io at runtime and rejects any unapproved crate name, feature, or non-crates.io source.
        let approver_allowed_external = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-approver-app#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-approver-app#0.1.0\",\"name\":\"munio-approver-app\",\"source\":null,\"features\":{},\"dependencies\":[{\"name\":\"rustix\",\"kind\":null,\"features\":[\"fs\",\"process\",\"std\",\"use-libc\"],\"uses_default_features\":false,\"optional\":false}]},",
            "{\"id\":\"rustix#1.1.6\",\"name\":\"rustix\",\"source\":\"registry+https://github.com/rust-lang/crates.io-index\",\"features\":{},\"dependencies\":[]}",
            "],",
            "\"resolve\":{\"nodes\":[",
            "{\"id\":\"munio-approver-app#0.1.0\",\"dependencies\":[\"rustix#1.1.6\"],\"features\":[]},",
            "{\"id\":\"rustix#1.1.6\",\"dependencies\":[],\"features\":[]}",
            "]}}"
        );
        assert_eq!(validate_graph_only(approver_allowed_external), Ok(()));

        // `munio-store-local` and `munio-trust-anchor` enforce strict external crate, source,
        // and admitted feature allowlists (`rustix` minimal features and `getrandom` no defaults).
        let store_local_allowed = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-store-local#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-store-local#0.1.0\",\"name\":\"munio-store-local\",\"source\":null,\"features\":{},\"dependencies\":[{\"name\":\"rustix\",\"kind\":null,\"features\":[\"fs\",\"process\",\"std\",\"use-libc\"],\"uses_default_features\":false,\"optional\":false}]},",
            "{\"id\":\"rustix#1.1.6\",\"name\":\"rustix\",\"source\":\"registry+https://github.com/rust-lang/crates.io-index\",\"features\":{},\"dependencies\":[]}",
            "],",
            "\"resolve\":{\"nodes\":[",
            "{\"id\":\"munio-store-local#0.1.0\",\"dependencies\":[\"rustix#1.1.6\"],\"features\":[]},",
            "{\"id\":\"rustix#1.1.6\",\"dependencies\":[],\"features\":[]}",
            "]}}"
        );
        assert_eq!(validate_graph_only(store_local_allowed), Ok(()));

        let store_local_disallowed_crate = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-store-local#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-store-local#0.1.0\",\"name\":\"munio-store-local\",\"source\":null,\"features\":{},\"dependencies\":[{\"name\":\"getrandom\",\"kind\":null,\"features\":[],\"uses_default_features\":false,\"optional\":false}]},",
            "{\"id\":\"getrandom#0.4.4\",\"name\":\"getrandom\",\"source\":\"registry+https://github.com/rust-lang/crates.io-index\",\"features\":{},\"dependencies\":[]}",
            "],",
            "\"resolve\":{\"nodes\":[",
            "{\"id\":\"munio-store-local#0.1.0\",\"dependencies\":[\"getrandom#0.4.4\"],\"features\":[]},",
            "{\"id\":\"getrandom#0.4.4\",\"dependencies\":[],\"features\":[]}",
            "]}}"
        );
        assert_eq!(
            validate_graph_only(store_local_disallowed_crate),
            Err("firewall-store-local-disallowed-external-dep".to_owned())
        );

        let store_local_bad_source = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-store-local#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-store-local#0.1.0\",\"name\":\"munio-store-local\",\"source\":null,\"features\":{},\"dependencies\":[{\"name\":\"rustix\",\"kind\":null,\"features\":[\"fs\"],\"uses_default_features\":false,\"optional\":false}]},",
            "{\"id\":\"rustix#1.1.6\",\"name\":\"rustix\",\"source\":\"git+https://example.invalid/rustix.git#abcdef\",\"features\":{},\"dependencies\":[]}",
            "],",
            "\"resolve\":{\"nodes\":[",
            "{\"id\":\"munio-store-local#0.1.0\",\"dependencies\":[\"rustix#1.1.6\"],\"features\":[]},",
            "{\"id\":\"rustix#1.1.6\",\"dependencies\":[],\"features\":[]}",
            "]}}"
        );
        assert_eq!(
            validate_graph_only(store_local_bad_source),
            Err("firewall-store-local-disallowed-external-dep".to_owned())
        );

        let store_local_bad_rustix_feature = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-store-local#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-store-local#0.1.0\",\"name\":\"munio-store-local\",\"source\":null,\"features\":{},\"dependencies\":[{\"name\":\"rustix\",\"kind\":null,\"features\":[\"fs\",\"net\"],\"uses_default_features\":false,\"optional\":false}]},",
            "{\"id\":\"rustix#1.1.6\",\"name\":\"rustix\",\"source\":\"registry+https://github.com/rust-lang/crates.io-index\",\"features\":{},\"dependencies\":[]}",
            "],",
            "\"resolve\":{\"nodes\":[",
            "{\"id\":\"munio-store-local#0.1.0\",\"dependencies\":[\"rustix#1.1.6\"],\"features\":[]},",
            "{\"id\":\"rustix#1.1.6\",\"dependencies\":[],\"features\":[]}",
            "]}}"
        );
        assert_eq!(
            validate_graph_only(store_local_bad_rustix_feature),
            Err("firewall-disallowed-rustix-features".to_owned())
        );

        let store_local_rustix_defaults = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-store-local#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-store-local#0.1.0\",\"name\":\"munio-store-local\",\"source\":null,\"features\":{},\"dependencies\":[{\"name\":\"rustix\",\"kind\":null,\"features\":[\"fs\"],\"uses_default_features\":true,\"optional\":false}]},",
            "{\"id\":\"rustix#1.1.6\",\"name\":\"rustix\",\"source\":\"registry+https://github.com/rust-lang/crates.io-index\",\"features\":{},\"dependencies\":[]}",
            "],",
            "\"resolve\":{\"nodes\":[",
            "{\"id\":\"munio-store-local#0.1.0\",\"dependencies\":[\"rustix#1.1.6\"],\"features\":[]},",
            "{\"id\":\"rustix#1.1.6\",\"dependencies\":[],\"features\":[]}",
            "]}}"
        );
        assert_eq!(
            validate_graph_only(store_local_rustix_defaults),
            Err("firewall-disallowed-rustix-features".to_owned())
        );

        let anchor_disallowed_external = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-trust-anchor#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"name\":\"munio-trust-anchor\",\"source\":null,\"features\":{},\"dependencies\":[{\"name\":\"tokio\",\"kind\":null,\"features\":[],\"uses_default_features\":false,\"optional\":false}]},",
            "{\"id\":\"tokio#1.0.0\",\"name\":\"tokio\",\"source\":\"registry+https://github.com/rust-lang/crates.io-index\",\"features\":{},\"dependencies\":[]}",
            "],",
            "\"resolve\":{\"nodes\":[",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"dependencies\":[\"tokio#1.0.0\"],\"features\":[]},",
            "{\"id\":\"tokio#1.0.0\",\"dependencies\":[],\"features\":[]}",
            "]}}"
        );
        assert_eq!(
            validate_graph_only(anchor_disallowed_external),
            Err("firewall-trust-anchor-disallowed-external-dep".to_owned())
        );

        let anchor_bad_getrandom_feature = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-trust-anchor#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"name\":\"munio-trust-anchor\",\"source\":null,\"features\":{},\"dependencies\":[{\"name\":\"getrandom\",\"kind\":null,\"features\":[\"wasm_js\"],\"uses_default_features\":false,\"optional\":false}]},",
            "{\"id\":\"getrandom#0.4.4\",\"name\":\"getrandom\",\"source\":\"registry+https://github.com/rust-lang/crates.io-index\",\"features\":{},\"dependencies\":[]}",
            "],",
            "\"resolve\":{\"nodes\":[",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"dependencies\":[\"getrandom#0.4.4\"],\"features\":[]},",
            "{\"id\":\"getrandom#0.4.4\",\"dependencies\":[],\"features\":[]}",
            "]}}"
        );
        assert_eq!(
            validate_graph_only(anchor_bad_getrandom_feature),
            Err("firewall-disallowed-getrandom-features".to_owned())
        );

        let anchor_getrandom_defaults = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-trust-anchor#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"name\":\"munio-trust-anchor\",\"source\":null,\"features\":{},\"dependencies\":[{\"name\":\"getrandom\",\"kind\":null,\"features\":[],\"uses_default_features\":true,\"optional\":false}]},",
            "{\"id\":\"getrandom#0.4.4\",\"name\":\"getrandom\",\"source\":\"registry+https://github.com/rust-lang/crates.io-index\",\"features\":{},\"dependencies\":[]}",
            "],",
            "\"resolve\":{\"nodes\":[",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"dependencies\":[\"getrandom#0.4.4\"],\"features\":[]},",
            "{\"id\":\"getrandom#0.4.4\",\"dependencies\":[],\"features\":[]}",
            "]}}"
        );
        assert_eq!(
            validate_graph_only(anchor_getrandom_defaults),
            Err("firewall-disallowed-getrandom-features".to_owned())
        );

        // Dev-only rustix/getrandom dependencies do not trip non-dev OS-FFI feature checks.
        let store_local_dev_rustix_ignored = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-store-local#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-store-local#0.1.0\",\"name\":\"munio-store-local\",\"source\":null,\"features\":{},\"dependencies\":[{\"name\":\"rustix\",\"kind\":\"dev\",\"features\":[\"net\"],\"uses_default_features\":true,\"optional\":false}]},",
            "{\"id\":\"rustix#1.1.6\",\"name\":\"rustix\",\"source\":\"registry+https://github.com/rust-lang/crates.io-index\",\"features\":{},\"dependencies\":[]}",
            "],",
            "\"resolve\":{\"nodes\":[",
            "{\"id\":\"munio-store-local#0.1.0\",\"dependencies\":[\"rustix#1.1.6\"],\"features\":[]},",
            "{\"id\":\"rustix#1.1.6\",\"dependencies\":[],\"features\":[]}",
            "]}}"
        );
        assert_eq!(validate_graph_only(store_local_dev_rustix_ignored), Ok(()));

        for disallowed_source in [
            "\"registry+https://example.invalid\"",
            "\"git+https://example.invalid/rustix.git#abcdef\"",
            "null",
        ] {
            let approver_bad_source = format!(
                "{{\"workspace_root\":\"/repo\",\"workspace_members\":[\"munio-approver-app#0.1.0\"],\"packages\":[{{\"id\":\"munio-approver-app#0.1.0\",\"name\":\"munio-approver-app\",\"source\":null,\"features\":{{}},\"dependencies\":[{{\"name\":\"rustix\",\"kind\":null,\"features\":[],\"uses_default_features\":true,\"optional\":false}}]}},{{\"id\":\"rustix#1.1.6\",\"name\":\"rustix\",\"source\":{disallowed_source},\"features\":{{}},\"dependencies\":[]}}],\"resolve\":{{\"nodes\":[{{\"id\":\"munio-approver-app#0.1.0\",\"dependencies\":[\"rustix#1.1.6\"],\"features\":[]}},{{\"id\":\"rustix#1.1.6\",\"dependencies\":[],\"features\":[]}}]}}}}"
            );
            assert_eq!(
                validate_graph_only(&approver_bad_source),
                Err("firewall-approver-app-disallowed-external-dep".to_owned())
            );
        }

        let approver_disallowed_external = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-approver-app#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-approver-app#0.1.0\",\"name\":\"munio-approver-app\",\"source\":null,\"features\":{},\"dependencies\":[{\"name\":\"tokio\",\"kind\":null,\"features\":[],\"uses_default_features\":true,\"optional\":false}]},",
            "{\"id\":\"tokio#1.0.0\",\"name\":\"tokio\",\"source\":\"registry+https://github.com/rust-lang/crates.io-index\",\"features\":{},\"dependencies\":[]}",
            "],",
            "\"resolve\":{\"nodes\":[",
            "{\"id\":\"munio-approver-app#0.1.0\",\"dependencies\":[\"tokio#1.0.0\"],\"features\":[]},",
            "{\"id\":\"tokio#1.0.0\",\"dependencies\":[],\"features\":[]}",
            "]}}"
        );
        assert_eq!(
            validate_graph_only(approver_disallowed_external),
            Err("firewall-approver-app-disallowed-external-dep".to_owned())
        );

        // Resolved dependency edges lacking a matching declared dependency fail closed across
        // both workspace and external firewall closures.
        let approver_undeclared_external = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-approver-app#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-approver-app#0.1.0\",\"name\":\"munio-approver-app\",\"source\":null,\"features\":{},\"dependencies\":[]},",
            "{\"id\":\"tokio#1.0.0\",\"name\":\"tokio\",\"source\":\"registry+https://github.com/rust-lang/crates.io-index\",\"features\":{},\"dependencies\":[]}",
            "],",
            "\"resolve\":{\"nodes\":[",
            "{\"id\":\"munio-approver-app#0.1.0\",\"dependencies\":[\"tokio#1.0.0\"],\"features\":[]},",
            "{\"id\":\"tokio#1.0.0\",\"dependencies\":[],\"features\":[]}",
            "]}}"
        );
        assert_eq!(
            validate_graph_only(approver_undeclared_external),
            Err("firewall-undeclared-edge".to_owned())
        );

        let anchor_undeclared_workspace = make_metadata(
            &[("munio-store-local", &[]), ("munio-trust-anchor", &[])],
            &[
                ("munio-store-local", &[]),
                ("munio-trust-anchor", &["munio-store-local"]),
            ],
        );
        assert_eq!(
            validate_graph_only(&anchor_undeclared_workspace),
            Err("firewall-undeclared-edge".to_owned())
        );

        assert_eq!(
            is_dev_only_edge(None, "rustix"),
            Err("firewall-missing-package-entry".to_owned())
        );
        assert_eq!(
            has_non_dev_edge(None, "rustix"),
            Err("firewall-missing-package-entry".to_owned())
        );

        // Resolved feature unification on transitive `rustix` / `getrandom` nodes fails closed
        // even when the direct workspace dependency declaration stays minimal.
        let resolved_rustix_allowed = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-approver-app#0.1.0\",\"munio-trust-anchor#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-approver-app#0.1.0\",\"name\":\"munio-approver-app\",\"source\":null,\"features\":{},\"dependencies\":[{\"name\":\"munio-trust-anchor\",\"kind\":null,\"features\":[],\"uses_default_features\":false,\"optional\":false}]},",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"name\":\"munio-trust-anchor\",\"source\":null,\"features\":{},\"dependencies\":[{\"name\":\"rustix\",\"kind\":null,\"features\":[\"fs\",\"process\",\"std\",\"use-libc\"],\"uses_default_features\":false,\"optional\":false},{\"name\":\"getrandom\",\"kind\":null,\"features\":[],\"uses_default_features\":false,\"optional\":false}]},",
            "{\"id\":\"rustix#1.1.6\",\"name\":\"rustix\",\"source\":\"registry+https://github.com/rust-lang/crates.io-index\",\"features\":{},\"dependencies\":[]},",
            "{\"id\":\"getrandom#0.4.4\",\"name\":\"getrandom\",\"source\":\"registry+https://github.com/rust-lang/crates.io-index\",\"features\":{},\"dependencies\":[]}",
            "],",
            "\"resolve\":{\"nodes\":[",
            "{\"id\":\"munio-approver-app#0.1.0\",\"dependencies\":[\"munio-trust-anchor#0.1.0\"],\"features\":[]},",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"dependencies\":[\"rustix#1.1.6\",\"getrandom#0.4.4\"],\"features\":[]},",
            "{\"id\":\"rustix#1.1.6\",\"dependencies\":[],\"features\":[\"alloc\",\"fs\",\"libc\",\"libc_errno\",\"process\",\"std\",\"use-libc\"]},",
            "{\"id\":\"getrandom#0.4.4\",\"dependencies\":[],\"features\":[]}",
            "]}}"
        );
        assert_eq!(validate_graph_only(resolved_rustix_allowed), Ok(()));

        let resolved_rustix_unified_net = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-approver-app#0.1.0\",\"munio-trust-anchor#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-approver-app#0.1.0\",\"name\":\"munio-approver-app\",\"source\":null,\"features\":{},\"dependencies\":[{\"name\":\"munio-trust-anchor\",\"kind\":null,\"features\":[],\"uses_default_features\":false,\"optional\":false}]},",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"name\":\"munio-trust-anchor\",\"source\":null,\"features\":{},\"dependencies\":[{\"name\":\"rustix\",\"kind\":null,\"features\":[\"fs\"],\"uses_default_features\":false,\"optional\":false}]},",
            "{\"id\":\"rustix#1.1.6\",\"name\":\"rustix\",\"source\":\"registry+https://github.com/rust-lang/crates.io-index\",\"features\":{},\"dependencies\":[]}",
            "],",
            "\"resolve\":{\"nodes\":[",
            "{\"id\":\"munio-approver-app#0.1.0\",\"dependencies\":[\"munio-trust-anchor#0.1.0\"],\"features\":[]},",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"dependencies\":[\"rustix#1.1.6\"],\"features\":[]},",
            "{\"id\":\"rustix#1.1.6\",\"dependencies\":[],\"features\":[\"alloc\",\"fs\",\"net\",\"std\"]}",
            "]}}"
        );
        assert_eq!(
            validate_graph_only(resolved_rustix_unified_net),
            Err("firewall-disallowed-rustix-features".to_owned())
        );

        let resolved_getrandom_unified_std = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-approver-app#0.1.0\",\"munio-trust-anchor#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-approver-app#0.1.0\",\"name\":\"munio-approver-app\",\"source\":null,\"features\":{},\"dependencies\":[{\"name\":\"munio-trust-anchor\",\"kind\":null,\"features\":[],\"uses_default_features\":false,\"optional\":false}]},",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"name\":\"munio-trust-anchor\",\"source\":null,\"features\":{},\"dependencies\":[{\"name\":\"getrandom\",\"kind\":null,\"features\":[],\"uses_default_features\":false,\"optional\":false}]},",
            "{\"id\":\"getrandom#0.4.4\",\"name\":\"getrandom\",\"source\":\"registry+https://github.com/rust-lang/crates.io-index\",\"features\":{},\"dependencies\":[]}",
            "],",
            "\"resolve\":{\"nodes\":[",
            "{\"id\":\"munio-approver-app#0.1.0\",\"dependencies\":[\"munio-trust-anchor#0.1.0\"],\"features\":[]},",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"dependencies\":[\"getrandom#0.4.4\"],\"features\":[]},",
            "{\"id\":\"getrandom#0.4.4\",\"dependencies\":[],\"features\":[\"std\"]}",
            "]}}"
        );
        assert_eq!(
            validate_graph_only(resolved_getrandom_unified_std),
            Err("firewall-disallowed-getrandom-features".to_owned())
        );

        let transitive_workspace_bad_rustix_decl = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-approver-app#0.1.0\",\"munio-trust-anchor#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-approver-app#0.1.0\",\"name\":\"munio-approver-app\",\"source\":null,\"features\":{},\"dependencies\":[{\"name\":\"munio-trust-anchor\",\"kind\":null,\"features\":[],\"uses_default_features\":false,\"optional\":false}]},",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"name\":\"munio-trust-anchor\",\"source\":null,\"features\":{},\"dependencies\":[{\"name\":\"rustix\",\"kind\":null,\"features\":[\"net\"],\"uses_default_features\":false,\"optional\":false}]},",
            "{\"id\":\"rustix#1.1.6\",\"name\":\"rustix\",\"source\":\"registry+https://github.com/rust-lang/crates.io-index\",\"features\":{},\"dependencies\":[]}",
            "],",
            "\"resolve\":{\"nodes\":[",
            "{\"id\":\"munio-approver-app#0.1.0\",\"dependencies\":[\"munio-trust-anchor#0.1.0\"],\"features\":[]},",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"dependencies\":[\"rustix#1.1.6\"],\"features\":[]},",
            "{\"id\":\"rustix#1.1.6\",\"dependencies\":[],\"features\":[]}",
            "]}}"
        );
        assert_eq!(
            validate_graph_only(transitive_workspace_bad_rustix_decl),
            Err("firewall-disallowed-rustix-features".to_owned())
        );

        // No third workspace crate may co-link both `munio-trust-anchor` and a management store.
        let third_crate_colinks_both = make_metadata(
            &[
                ("munio-store-local", &[]),
                ("munio-trust-anchor", &[]),
                (
                    "munio-app",
                    &[("munio-store-local", None), ("munio-trust-anchor", None)],
                ),
            ],
            &[
                ("munio-store-local", &[]),
                ("munio-trust-anchor", &[]),
                ("munio-app", &["munio-store-local", "munio-trust-anchor"]),
            ],
        );
        assert_eq!(
            validate_graph_only(&third_crate_colinks_both),
            Err("firewall-workspace-crate-links-trust-anchor-and-store".to_owned())
        );

        let third_crate_colinks_transitively = make_metadata(
            &[
                ("munio-store-pg", &[]),
                ("munio-trust-anchor", &[]),
                ("munio-helper", &[("munio-store-pg", None)]),
                (
                    "munio-cli",
                    &[("munio-helper", None), ("munio-trust-anchor", None)],
                ),
            ],
            &[
                ("munio-store-pg", &[]),
                ("munio-trust-anchor", &[]),
                ("munio-helper", &["munio-store-pg"]),
                ("munio-cli", &["munio-helper", "munio-trust-anchor"]),
            ],
        );
        assert_eq!(
            validate_graph_only(&third_crate_colinks_transitively),
            Err("firewall-workspace-crate-links-trust-anchor-and-store".to_owned())
        );
    }

    #[test]
    fn firewall_rejects_trust_anchor_test_support_and_bootstrap_empty_governance_in_production_graphs()
     {
        // 1. Clean explicit opt-in forwarding on `munio-approver-app/bootstrap-empty-governance`
        //    plus harmless non-restricted local/forwarded features pass both checks.
        let clean_opt_in = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-approver-app#0.1.0\",\"munio-trust-anchor#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-approver-app#0.1.0\",\"name\":\"munio-approver-app\",\"source\":null,",
            "\"features\":{\"default\":[],\"extra\":[\"munio-trust-anchor/other-local\",\"other-local\"],\"other-local\":[],\"bootstrap-empty-governance\":[\"munio-trust-anchor/bootstrap-empty-governance\"]},",
            "\"dependencies\":[{\"name\":\"munio-trust-anchor\",\"kind\":null,\"features\":[],\"uses_default_features\":true,\"optional\":false}]},",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"name\":\"munio-trust-anchor\",\"source\":null,",
            "\"features\":{\"default\":[],\"extra\":[\"other-local\"],\"other-local\":[],\"bootstrap-empty-governance\":[],\"test-support\":[]},",
            "\"dependencies\":[{\"name\":\"munio-trust-anchor\",\"kind\":\"dev\",\"features\":[\"test-support\"],\"uses_default_features\":true,\"optional\":false}]}",
            "],",
            "\"resolve\":{\"nodes\":[",
            "{\"id\":\"munio-approver-app#0.1.0\",\"dependencies\":[\"munio-trust-anchor#0.1.0\"],\"features\":[]},",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"dependencies\":[],\"features\":[\"test-support\"]}",
            "]}}"
        );
        assert_eq!(validate_graph_only(clean_opt_in), Ok(()));
        assert_eq!(validate_production_feature_firewalls(clean_opt_in), Ok(()));

        // 2. Non-dev dependency enabling `munio-trust-anchor/test-support` fails closed.
        let non_dev_test_support = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-approver-app#0.1.0\",\"munio-trust-anchor#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-approver-app#0.1.0\",\"name\":\"munio-approver-app\",\"source\":null,\"features\":{},",
            "\"dependencies\":[{\"name\":\"munio-trust-anchor\",\"kind\":null,\"features\":[\"test-support\"],\"uses_default_features\":true,\"optional\":false}]},",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"name\":\"munio-trust-anchor\",\"source\":null,\"features\":{\"test-support\":[]},\"dependencies\":[]}",
            "],",
            "\"resolve\":{\"nodes\":[",
            "{\"id\":\"munio-approver-app#0.1.0\",\"dependencies\":[\"munio-trust-anchor#0.1.0\"],\"features\":[]},",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"dependencies\":[],\"features\":[\"test-support\"]}",
            "]}}"
        );
        assert_eq!(
            validate_graph_only(non_dev_test_support),
            Err("firewall-trust-anchor-test-support-in-non-dev-dep".to_owned())
        );

        // 3. Manifest feature forwarding `munio-trust-anchor/test-support` (including renamed alias)
        //    fails closed.
        let forwarded_test_support = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-approver-app#0.1.0\",\"munio-trust-anchor#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-approver-app#0.1.0\",\"name\":\"munio-approver-app\",\"source\":null,",
            "\"features\":{\"testing\":[\"anchor?/test-support\"]},",
            "\"dependencies\":[{\"name\":\"munio-trust-anchor\",\"rename\":\"anchor\",\"kind\":null,\"features\":[],\"uses_default_features\":true,\"optional\":false}]},",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"name\":\"munio-trust-anchor\",\"source\":null,\"features\":{\"test-support\":[]},\"dependencies\":[]}",
            "],",
            "\"resolve\":{\"nodes\":[",
            "{\"id\":\"munio-approver-app#0.1.0\",\"dependencies\":[\"munio-trust-anchor#0.1.0\"],\"features\":[]},",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"dependencies\":[],\"features\":[]}",
            "]}}"
        );
        assert_eq!(
            validate_graph_only(forwarded_test_support),
            Err("firewall-trust-anchor-test-support-forwarded".to_owned())
        );

        // 4. `munio-trust-anchor` enabling `test-support` from `default` fails closed.
        let default_test_support = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-trust-anchor#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"name\":\"munio-trust-anchor\",\"source\":null,",
            "\"features\":{\"default\":[\"test-support\"],\"test-support\":[]},\"dependencies\":[]}",
            "],",
            "\"resolve\":{\"nodes\":[",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"dependencies\":[],\"features\":[\"default\",\"test-support\"]}",
            "]}}"
        );
        assert_eq!(
            validate_graph_only(default_test_support),
            Err("firewall-trust-anchor-test-support-enabled-by-feature".to_owned())
        );

        // 5. Non-dev dependency enabling `bootstrap-empty-governance` on either
        //    `munio-trust-anchor` or `munio-approver-app` fails closed.
        let non_dev_bootstrap = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-approver-app#0.1.0\",\"munio-trust-anchor#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-approver-app#0.1.0\",\"name\":\"munio-approver-app\",\"source\":null,\"features\":{},",
            "\"dependencies\":[{\"name\":\"munio-trust-anchor\",\"kind\":null,\"features\":[\"bootstrap-empty-governance\"],\"uses_default_features\":true,\"optional\":false}]},",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"name\":\"munio-trust-anchor\",\"source\":null,\"features\":{\"bootstrap-empty-governance\":[]},\"dependencies\":[]}",
            "],",
            "\"resolve\":{\"nodes\":[",
            "{\"id\":\"munio-approver-app#0.1.0\",\"dependencies\":[\"munio-trust-anchor#0.1.0\"],\"features\":[]},",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"dependencies\":[],\"features\":[\"bootstrap-empty-governance\"]}",
            "]}}"
        );
        assert_eq!(
            validate_graph_only(non_dev_bootstrap),
            Err("firewall-bootstrap-empty-governance-in-non-dev-dep".to_owned())
        );

        let non_dev_approver_bootstrap = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-helper#0.1.0\",\"munio-approver-app#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-helper#0.1.0\",\"name\":\"munio-helper\",\"source\":null,\"features\":{},",
            "\"dependencies\":[{\"name\":\"munio-approver-app\",\"kind\":null,\"features\":[\"bootstrap-empty-governance\"],\"uses_default_features\":true,\"optional\":true}]},",
            "{\"id\":\"munio-approver-app#0.1.0\",\"name\":\"munio-approver-app\",\"source\":null,\"features\":{\"bootstrap-empty-governance\":[]},\"dependencies\":[]}",
            "],",
            "\"resolve\":{\"nodes\":[",
            "{\"id\":\"munio-helper#0.1.0\",\"dependencies\":[],\"features\":[]},",
            "{\"id\":\"munio-approver-app#0.1.0\",\"dependencies\":[],\"features\":[]}",
            "]}}"
        );
        assert_eq!(
            validate_graph_only(non_dev_approver_bootstrap),
            Err("firewall-bootstrap-empty-governance-in-non-dev-dep".to_owned())
        );

        // 6. Enabling `bootstrap-empty-governance` from `default` (on either crate) or forwarding
        //    from an unexpected feature (to either crate) fails closed.
        let default_bootstrap = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-approver-app#0.1.0\",\"munio-trust-anchor#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-approver-app#0.1.0\",\"name\":\"munio-approver-app\",\"source\":null,",
            "\"features\":{\"default\":[\"bootstrap-empty-governance\"],\"bootstrap-empty-governance\":[\"munio-trust-anchor/bootstrap-empty-governance\"]},",
            "\"dependencies\":[{\"name\":\"munio-trust-anchor\",\"kind\":null,\"features\":[],\"uses_default_features\":true,\"optional\":false}]},",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"name\":\"munio-trust-anchor\",\"source\":null,\"features\":{\"bootstrap-empty-governance\":[]},\"dependencies\":[]}",
            "],",
            "\"resolve\":{\"nodes\":[",
            "{\"id\":\"munio-approver-app#0.1.0\",\"dependencies\":[\"munio-trust-anchor#0.1.0\"],\"features\":[\"default\",\"bootstrap-empty-governance\"]},",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"dependencies\":[],\"features\":[\"bootstrap-empty-governance\"]}",
            "]}}"
        );
        assert_eq!(
            validate_graph_only(default_bootstrap),
            Err("firewall-bootstrap-empty-governance-enabled-by-feature".to_owned())
        );

        let default_bootstrap_on_trust_anchor = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-trust-anchor#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"name\":\"munio-trust-anchor\",\"source\":null,",
            "\"features\":{\"default\":[\"bootstrap-empty-governance\"],\"bootstrap-empty-governance\":[]},\"dependencies\":[]}",
            "],",
            "\"resolve\":{\"nodes\":[",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"dependencies\":[],\"features\":[\"default\",\"bootstrap-empty-governance\"]}",
            "]}}"
        );
        assert_eq!(
            validate_graph_only(default_bootstrap_on_trust_anchor),
            Err("firewall-bootstrap-empty-governance-enabled-by-feature".to_owned())
        );

        let unexpected_bootstrap_forward = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-approver-app#0.1.0\",\"munio-trust-anchor#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-approver-app#0.1.0\",\"name\":\"munio-approver-app\",\"source\":null,",
            "\"features\":{\"convenience\":[\"munio-trust-anchor/bootstrap-empty-governance\"]},",
            "\"dependencies\":[{\"name\":\"munio-trust-anchor\",\"kind\":null,\"features\":[],\"uses_default_features\":true,\"optional\":false}]},",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"name\":\"munio-trust-anchor\",\"source\":null,\"features\":{\"bootstrap-empty-governance\":[]},\"dependencies\":[]}",
            "],",
            "\"resolve\":{\"nodes\":[",
            "{\"id\":\"munio-approver-app#0.1.0\",\"dependencies\":[\"munio-trust-anchor#0.1.0\"],\"features\":[]},",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"dependencies\":[],\"features\":[]}",
            "]}}"
        );
        assert_eq!(
            validate_graph_only(unexpected_bootstrap_forward),
            Err("firewall-bootstrap-empty-governance-disallowed-forward".to_owned())
        );

        let unexpected_approver_bootstrap_forward = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-helper#0.1.0\",\"munio-approver-app#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-helper#0.1.0\",\"name\":\"munio-helper\",\"source\":null,",
            "\"features\":{\"bootstrap-empty-governance\":[\"munio-approver-app?/bootstrap-empty-governance\"]},",
            "\"dependencies\":[{\"name\":\"munio-approver-app\",\"kind\":null,\"features\":[],\"uses_default_features\":true,\"optional\":true}]},",
            "{\"id\":\"munio-approver-app#0.1.0\",\"name\":\"munio-approver-app\",\"source\":null,\"features\":{\"bootstrap-empty-governance\":[]},\"dependencies\":[]}",
            "],",
            "\"resolve\":{\"nodes\":[",
            "{\"id\":\"munio-helper#0.1.0\",\"dependencies\":[],\"features\":[]},",
            "{\"id\":\"munio-approver-app#0.1.0\",\"dependencies\":[],\"features\":[]}",
            "]}}"
        );
        assert_eq!(
            validate_graph_only(unexpected_approver_bootstrap_forward),
            Err("firewall-bootstrap-empty-governance-disallowed-forward".to_owned())
        );

        // 7. Default resolved graph containing active `bootstrap-empty-governance` on either crate
        //    fails closed.
        let resolved_bootstrap_in_default = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-trust-anchor#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"name\":\"munio-trust-anchor\",\"source\":null,",
            "\"features\":{\"default\":[],\"bootstrap-empty-governance\":[]},\"dependencies\":[]}",
            "],",
            "\"resolve\":{\"nodes\":[",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"dependencies\":[],\"features\":[\"bootstrap-empty-governance\"]}",
            "]}}"
        );
        assert_eq!(
            validate_production_feature_firewalls(resolved_bootstrap_in_default),
            Err("firewall-bootstrap-empty-governance-active-in-default-graph".to_owned())
        );

        let resolved_approver_bootstrap_in_default = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-approver-app#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-approver-app#0.1.0\",\"name\":\"munio-approver-app\",\"source\":null,",
            "\"features\":{\"default\":[],\"bootstrap-empty-governance\":[]},\"dependencies\":[]}",
            "],",
            "\"resolve\":{\"nodes\":[",
            "{\"id\":\"munio-approver-app#0.1.0\",\"dependencies\":[],\"features\":[\"bootstrap-empty-governance\"]}",
            "]}}"
        );
        assert_eq!(
            validate_production_feature_firewalls(resolved_approver_bootstrap_in_default),
            Err("firewall-bootstrap-empty-governance-active-in-default-graph".to_owned())
        );

        // 8. External (non-workspace) packages in an otherwise permitted closure cannot activate
        //    or forward `test-support` or `bootstrap-empty-governance` on non-dev edges.
        let external_dep_test_support = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-cli#0.1.0\",\"munio-trust-anchor#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-cli#0.1.0\",\"name\":\"munio-cli\",\"source\":null,\"features\":{},",
            "\"dependencies\":[{\"name\":\"external-bridge\",\"kind\":null,\"features\":[],\"uses_default_features\":true,\"optional\":false}]},",
            "{\"id\":\"external-bridge#0.1.0\",\"name\":\"external-bridge\",\"source\":\"registry+https://github.com/rust-lang/crates.io-index\",\"features\":{},",
            "\"dependencies\":[{\"name\":\"munio-trust-anchor\",\"kind\":null,\"features\":[\"test-support\"],\"uses_default_features\":true,\"optional\":false}]},",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"name\":\"munio-trust-anchor\",\"source\":null,\"features\":{\"test-support\":[]},\"dependencies\":[]}",
            "],",
            "\"resolve\":{\"nodes\":[",
            "{\"id\":\"munio-cli#0.1.0\",\"dependencies\":[\"external-bridge#0.1.0\"],\"features\":[]},",
            "{\"id\":\"external-bridge#0.1.0\",\"dependencies\":[\"munio-trust-anchor#0.1.0\"],\"features\":[]},",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"dependencies\":[],\"features\":[\"test-support\"]}",
            "]}}"
        );
        assert_eq!(
            validate_graph_only(external_dep_test_support),
            Err("firewall-trust-anchor-test-support-in-non-dev-dep".to_owned())
        );

        let external_forward_test_support = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-cli#0.1.0\",\"munio-trust-anchor#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-cli#0.1.0\",\"name\":\"munio-cli\",\"source\":null,\"features\":{},",
            "\"dependencies\":[{\"name\":\"external-bridge\",\"kind\":null,\"features\":[],\"uses_default_features\":true,\"optional\":false}]},",
            "{\"id\":\"external-bridge#0.1.0\",\"name\":\"external-bridge\",\"source\":\"registry+https://github.com/rust-lang/crates.io-index\",",
            "\"features\":{\"testing\":[\"munio-trust-anchor/test-support\"]},",
            "\"dependencies\":[{\"name\":\"munio-trust-anchor\",\"kind\":null,\"features\":[],\"uses_default_features\":true,\"optional\":false}]},",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"name\":\"munio-trust-anchor\",\"source\":null,\"features\":{\"test-support\":[]},\"dependencies\":[]}",
            "],",
            "\"resolve\":{\"nodes\":[",
            "{\"id\":\"munio-cli#0.1.0\",\"dependencies\":[\"external-bridge#0.1.0\"],\"features\":[]},",
            "{\"id\":\"external-bridge#0.1.0\",\"dependencies\":[\"munio-trust-anchor#0.1.0\"],\"features\":[]},",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"dependencies\":[],\"features\":[]}",
            "]}}"
        );
        assert_eq!(
            validate_graph_only(external_forward_test_support),
            Err("firewall-trust-anchor-test-support-forwarded".to_owned())
        );

        let external_dep_bootstrap = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-cli#0.1.0\",\"munio-trust-anchor#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-cli#0.1.0\",\"name\":\"munio-cli\",\"source\":null,\"features\":{},",
            "\"dependencies\":[{\"name\":\"external-bridge\",\"kind\":null,\"features\":[],\"uses_default_features\":true,\"optional\":false}]},",
            "{\"id\":\"external-bridge#0.1.0\",\"name\":\"external-bridge\",\"source\":\"registry+https://github.com/rust-lang/crates.io-index\",\"features\":{},",
            "\"dependencies\":[{\"name\":\"munio-trust-anchor\",\"kind\":null,\"features\":[\"bootstrap-empty-governance\"],\"uses_default_features\":true,\"optional\":false}]},",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"name\":\"munio-trust-anchor\",\"source\":null,\"features\":{\"bootstrap-empty-governance\":[]},\"dependencies\":[]}",
            "],",
            "\"resolve\":{\"nodes\":[",
            "{\"id\":\"munio-cli#0.1.0\",\"dependencies\":[\"external-bridge#0.1.0\"],\"features\":[]},",
            "{\"id\":\"external-bridge#0.1.0\",\"dependencies\":[\"munio-trust-anchor#0.1.0\"],\"features\":[]},",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"dependencies\":[],\"features\":[\"bootstrap-empty-governance\"]}",
            "]}}"
        );
        assert_eq!(
            validate_graph_only(external_dep_bootstrap),
            Err("firewall-bootstrap-empty-governance-in-non-dev-dep".to_owned())
        );

        let external_forward_bootstrap = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-cli#0.1.0\",\"munio-trust-anchor#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-cli#0.1.0\",\"name\":\"munio-cli\",\"source\":null,\"features\":{},",
            "\"dependencies\":[{\"name\":\"external-bridge\",\"kind\":null,\"features\":[],\"uses_default_features\":true,\"optional\":false}]},",
            "{\"id\":\"external-bridge#0.1.0\",\"name\":\"external-bridge\",\"source\":\"registry+https://github.com/rust-lang/crates.io-index\",",
            "\"features\":{\"bootstrap-empty-governance\":[\"munio-trust-anchor/bootstrap-empty-governance\"]},",
            "\"dependencies\":[{\"name\":\"munio-trust-anchor\",\"kind\":null,\"features\":[],\"uses_default_features\":true,\"optional\":false}]},",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"name\":\"munio-trust-anchor\",\"source\":null,\"features\":{\"bootstrap-empty-governance\":[]},\"dependencies\":[]}",
            "],",
            "\"resolve\":{\"nodes\":[",
            "{\"id\":\"munio-cli#0.1.0\",\"dependencies\":[\"external-bridge#0.1.0\"],\"features\":[]},",
            "{\"id\":\"external-bridge#0.1.0\",\"dependencies\":[\"munio-trust-anchor#0.1.0\"],\"features\":[]},",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"dependencies\":[],\"features\":[]}",
            "]}}"
        );
        assert_eq!(
            validate_graph_only(external_forward_bootstrap),
            Err("firewall-bootstrap-empty-governance-disallowed-forward".to_owned())
        );

        let external_impersonating_approver_forward = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-trust-anchor#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-approver-app#9.9.9\",\"name\":\"munio-approver-app\",\"source\":\"registry+https://github.com/rust-lang/crates.io-index\",",
            "\"features\":{\"bootstrap-empty-governance\":[\"munio-trust-anchor/bootstrap-empty-governance\"]},",
            "\"dependencies\":[{\"name\":\"munio-trust-anchor\",\"kind\":null,\"features\":[],\"uses_default_features\":true,\"optional\":false}]},",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"name\":\"munio-trust-anchor\",\"source\":null,\"features\":{\"bootstrap-empty-governance\":[]},\"dependencies\":[]}",
            "],",
            "\"resolve\":{\"nodes\":[",
            "{\"id\":\"munio-approver-app#9.9.9\",\"dependencies\":[\"munio-trust-anchor#0.1.0\"],\"features\":[]},",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"dependencies\":[],\"features\":[]}",
            "]}}"
        );
        let parsed_impersonating =
            crate::evidence::parse_json_strict(external_impersonating_approver_forward);
        assert!(parsed_impersonating.is_ok());
        if let Ok(parsed) = parsed_impersonating {
            let graph_res = parse_cargo_metadata_graph(&parsed);
            assert!(graph_res.is_ok());
            if let Ok(graph) = graph_res {
                assert_eq!(
                    validate_restricted_anchor_features(&graph),
                    Err("firewall-bootstrap-empty-governance-disallowed-forward".to_owned())
                );
            }
        }
    }

    #[test]
    fn firewall_rejects_bootstrap_first_use_discovery_in_production_graphs() {
        // 1. Declaring `bootstrap-first-use-discovery` as an inactive opt-in feature on
        //    `munio-trust-anchor` passes both checks (including dev-only use).
        let clean_opt_in = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-approver-app#0.1.0\",\"munio-trust-anchor#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-approver-app#0.1.0\",\"name\":\"munio-approver-app\",\"source\":null,",
            "\"features\":{\"default\":[],\"other\":[\"munio-trust-anchor/other-local\"]},",
            "\"dependencies\":[{\"name\":\"munio-trust-anchor\",\"kind\":null,\"features\":[],\"uses_default_features\":true,\"optional\":false}]},",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"name\":\"munio-trust-anchor\",\"source\":null,",
            "\"features\":{\"default\":[],\"other-local\":[],\"bootstrap-first-use-discovery\":[]},",
            "\"dependencies\":[{\"name\":\"munio-trust-anchor\",\"kind\":\"dev\",\"features\":[\"bootstrap-first-use-discovery\"],\"uses_default_features\":true,\"optional\":false}]}",
            "],",
            "\"resolve\":{\"nodes\":[",
            "{\"id\":\"munio-approver-app#0.1.0\",\"dependencies\":[\"munio-trust-anchor#0.1.0\"],\"features\":[]},",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"dependencies\":[],\"features\":[]}",
            "]}}"
        );
        assert_eq!(validate_graph_only(clean_opt_in), Ok(()));
        assert_eq!(validate_production_feature_firewalls(clean_opt_in), Ok(()));

        // 2. Non-dev dependency enabling `bootstrap-first-use-discovery` fails closed.
        let non_dev_discovery = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-approver-app#0.1.0\",\"munio-trust-anchor#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-approver-app#0.1.0\",\"name\":\"munio-approver-app\",\"source\":null,\"features\":{},",
            "\"dependencies\":[{\"name\":\"munio-trust-anchor\",\"kind\":null,\"features\":[\"bootstrap-first-use-discovery\"],\"uses_default_features\":true,\"optional\":false}]},",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"name\":\"munio-trust-anchor\",\"source\":null,\"features\":{\"bootstrap-first-use-discovery\":[]},\"dependencies\":[]}",
            "],",
            "\"resolve\":{\"nodes\":[",
            "{\"id\":\"munio-approver-app#0.1.0\",\"dependencies\":[\"munio-trust-anchor#0.1.0\"],\"features\":[]},",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"dependencies\":[],\"features\":[\"bootstrap-first-use-discovery\"]}",
            "]}}"
        );
        assert_eq!(
            validate_graph_only(non_dev_discovery),
            Err("firewall-bootstrap-first-use-discovery-in-non-dev-dep".to_owned())
        );

        // 3. Even `munio-approver-app` may not forward `bootstrap-first-use-discovery`.
        let forwarded_by_approver = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-approver-app#0.1.0\",\"munio-trust-anchor#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-approver-app#0.1.0\",\"name\":\"munio-approver-app\",\"source\":null,",
            "\"features\":{\"bootstrap-first-use-discovery\":[\"anchor?/bootstrap-first-use-discovery\"]},",
            "\"dependencies\":[{\"name\":\"munio-trust-anchor\",\"rename\":\"anchor\",\"kind\":null,\"features\":[],\"uses_default_features\":true,\"optional\":false}]},",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"name\":\"munio-trust-anchor\",\"source\":null,\"features\":{\"bootstrap-first-use-discovery\":[]},\"dependencies\":[]}",
            "],",
            "\"resolve\":{\"nodes\":[",
            "{\"id\":\"munio-approver-app#0.1.0\",\"dependencies\":[\"munio-trust-anchor#0.1.0\"],\"features\":[]},",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"dependencies\":[],\"features\":[]}",
            "]}}"
        );
        assert_eq!(
            validate_graph_only(forwarded_by_approver),
            Err("firewall-bootstrap-first-use-discovery-forwarded".to_owned())
        );

        // 4. `munio-trust-anchor` enabling `bootstrap-first-use-discovery` from another feature
        //    (such as `default`) fails closed.
        let enabled_by_default = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-trust-anchor#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"name\":\"munio-trust-anchor\",\"source\":null,",
            "\"features\":{\"default\":[\"bootstrap-first-use-discovery\"],\"bootstrap-first-use-discovery\":[]},\"dependencies\":[]}",
            "],",
            "\"resolve\":{\"nodes\":[",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"dependencies\":[],\"features\":[\"default\",\"bootstrap-first-use-discovery\"]}",
            "]}}"
        );
        assert_eq!(
            validate_graph_only(enabled_by_default),
            Err("firewall-bootstrap-first-use-discovery-enabled-by-feature".to_owned())
        );

        // 5. Default resolved graph containing active `bootstrap-first-use-discovery` on
        //    `munio-trust-anchor` fails closed.
        let resolved_in_default = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-trust-anchor#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"name\":\"munio-trust-anchor\",\"source\":null,",
            "\"features\":{\"default\":[],\"bootstrap-first-use-discovery\":[]},\"dependencies\":[]}",
            "],",
            "\"resolve\":{\"nodes\":[",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"dependencies\":[],\"features\":[\"bootstrap-first-use-discovery\"]}",
            "]}}"
        );
        assert_eq!(
            validate_production_feature_firewalls(resolved_in_default),
            Err("firewall-bootstrap-first-use-discovery-active-in-default-graph".to_owned())
        );

        // 6. External package activating or forwarding `bootstrap-first-use-discovery` fails
        //    closed.
        let external_forward = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-cli#0.1.0\",\"munio-trust-anchor#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-cli#0.1.0\",\"name\":\"munio-cli\",\"source\":null,\"features\":{},",
            "\"dependencies\":[{\"name\":\"external-bridge\",\"kind\":null,\"features\":[],\"uses_default_features\":true,\"optional\":false}]},",
            "{\"id\":\"external-bridge#0.1.0\",\"name\":\"external-bridge\",\"source\":\"registry+https://github.com/rust-lang/crates.io-index\",",
            "\"features\":{\"disc\":[\"munio-trust-anchor/bootstrap-first-use-discovery\"]},",
            "\"dependencies\":[{\"name\":\"munio-trust-anchor\",\"kind\":null,\"features\":[],\"uses_default_features\":true,\"optional\":false}]},",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"name\":\"munio-trust-anchor\",\"source\":null,\"features\":{\"bootstrap-first-use-discovery\":[]},\"dependencies\":[]}",
            "],",
            "\"resolve\":{\"nodes\":[",
            "{\"id\":\"munio-cli#0.1.0\",\"dependencies\":[\"external-bridge#0.1.0\"],\"features\":[]},",
            "{\"id\":\"external-bridge#0.1.0\",\"dependencies\":[\"munio-trust-anchor#0.1.0\"],\"features\":[]},",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"dependencies\":[],\"features\":[]}",
            "]}}"
        );
        assert_eq!(
            validate_graph_only(external_forward),
            Err("firewall-bootstrap-first-use-discovery-forwarded".to_owned())
        );

        let external_dep = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-cli#0.1.0\",\"munio-trust-anchor#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-cli#0.1.0\",\"name\":\"munio-cli\",\"source\":null,\"features\":{},",
            "\"dependencies\":[{\"name\":\"external-bridge\",\"kind\":null,\"features\":[],\"uses_default_features\":true,\"optional\":false}]},",
            "{\"id\":\"external-bridge#0.1.0\",\"name\":\"external-bridge\",\"source\":\"registry+https://github.com/rust-lang/crates.io-index\",\"features\":{},",
            "\"dependencies\":[{\"name\":\"munio-trust-anchor\",\"kind\":null,\"features\":[\"bootstrap-first-use-discovery\"],\"uses_default_features\":true,\"optional\":false}]},",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"name\":\"munio-trust-anchor\",\"source\":null,\"features\":{\"bootstrap-first-use-discovery\":[]},\"dependencies\":[]}",
            "],",
            "\"resolve\":{\"nodes\":[",
            "{\"id\":\"munio-cli#0.1.0\",\"dependencies\":[\"external-bridge#0.1.0\"],\"features\":[]},",
            "{\"id\":\"external-bridge#0.1.0\",\"dependencies\":[\"munio-trust-anchor#0.1.0\"],\"features\":[]},",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"dependencies\":[],\"features\":[\"bootstrap-first-use-discovery\"]}",
            "]}}"
        );
        assert_eq!(
            validate_graph_only(external_dep),
            Err("firewall-bootstrap-first-use-discovery-in-non-dev-dep".to_owned())
        );
    }

    #[test]
    fn trust_anchor_and_approver_app_enforce_independent_external_allowlists() {
        // 1. Every crate in TRUST_ANCHOR_ALLOWED_EXTERNAL_CRATES from crates.io is admitted for
        //    `munio-trust-anchor`, while a disallowed external crate or non-crates.io source fails
        //    closed with `firewall-trust-anchor-disallowed-external-dep`.
        for allowed in TRUST_ANCHOR_ALLOWED_EXTERNAL_CRATES {
            let dep_features = if allowed == "rustix" {
                "\"features\":[\"fs\"],\"uses_default_features\":false"
            } else {
                "\"features\":[],\"uses_default_features\":false"
            };
            let ok_meta = format!(
                "{{\"workspace_root\":\"/repo\",\"workspace_members\":[\"munio-trust-anchor#0.1.0\"],\"packages\":[{{\"id\":\"munio-trust-anchor#0.1.0\",\"name\":\"munio-trust-anchor\",\"source\":null,\"features\":{{}},\"dependencies\":[{{\"name\":\"{allowed}\",\"kind\":null,{dep_features},\"optional\":false}}]}},{{\"id\":\"{allowed}#1.0.0\",\"name\":\"{allowed}\",\"source\":\"{CRATES_IO_REGISTRY_SOURCE}\",\"features\":{{}},\"dependencies\":[]}}],\"resolve\":{{\"nodes\":[{{\"id\":\"munio-trust-anchor#0.1.0\",\"dependencies\":[\"{allowed}#1.0.0\"],\"features\":[]}},{{\"id\":\"{allowed}#1.0.0\",\"dependencies\":[],\"features\":[]}}]}}}}"
            );
            assert_eq!(validate_graph_only(&ok_meta), Ok(()));
        }

        let disallowed_anchor_ext = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-trust-anchor#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"name\":\"munio-trust-anchor\",\"source\":null,\"features\":{},",
            "\"dependencies\":[{\"name\":\"serde\",\"kind\":null,\"features\":[],\"uses_default_features\":true,\"optional\":false}]},",
            "{\"id\":\"serde#1.0.0\",\"name\":\"serde\",\"source\":\"registry+https://github.com/rust-lang/crates.io-index\",\"features\":{},\"dependencies\":[]}",
            "],",
            "\"resolve\":{\"nodes\":[",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"dependencies\":[\"serde#1.0.0\"],\"features\":[]},",
            "{\"id\":\"serde#1.0.0\",\"dependencies\":[],\"features\":[]}",
            "]}}"
        );
        assert_eq!(
            validate_graph_only(disallowed_anchor_ext),
            Err("firewall-trust-anchor-disallowed-external-dep".to_owned())
        );

        let non_crates_io_anchor_ext = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-trust-anchor#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"name\":\"munio-trust-anchor\",\"source\":null,\"features\":{},",
            "\"dependencies\":[{\"name\":\"getrandom\",\"kind\":null,\"features\":[],\"uses_default_features\":false,\"optional\":false}]},",
            "{\"id\":\"getrandom#0.4.4\",\"name\":\"getrandom\",\"source\":\"git+https://example.invalid/getrandom\",\"features\":{},\"dependencies\":[]}",
            "],",
            "\"resolve\":{\"nodes\":[",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"dependencies\":[\"getrandom#0.4.4\"],\"features\":[]},",
            "{\"id\":\"getrandom#0.4.4\",\"dependencies\":[],\"features\":[]}",
            "]}}"
        );
        assert_eq!(
            validate_graph_only(non_crates_io_anchor_ext),
            Err("firewall-trust-anchor-disallowed-external-dep".to_owned())
        );

        // 2. `munio-approver-app` enforces APPROVER_APP_ALLOWED_EXTERNAL_CRATES independently.
        let disallowed_approver_ext = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-approver-app#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-approver-app#0.1.0\",\"name\":\"munio-approver-app\",\"source\":null,\"features\":{},",
            "\"dependencies\":[{\"name\":\"serde\",\"kind\":null,\"features\":[],\"uses_default_features\":true,\"optional\":false}]},",
            "{\"id\":\"serde#1.0.0\",\"name\":\"serde\",\"source\":\"registry+https://github.com/rust-lang/crates.io-index\",\"features\":{},\"dependencies\":[]}",
            "],",
            "\"resolve\":{\"nodes\":[",
            "{\"id\":\"munio-approver-app#0.1.0\",\"dependencies\":[\"serde#1.0.0\"],\"features\":[]},",
            "{\"id\":\"serde#1.0.0\",\"dependencies\":[],\"features\":[]}",
            "]}}"
        );
        assert_eq!(
            validate_graph_only(disallowed_approver_ext),
            Err("firewall-approver-app-disallowed-external-dep".to_owned())
        );
    }

    #[test]
    fn host_linux_enforces_external_workspace_and_rustix_feature_firewalls() {
        // 1. Allowed crates.io external dependencies with exact admitted `rustix` features pass.
        for allowed in HOST_LINUX_ALLOWED_EXTERNAL_CRATES {
            let dep_features = if allowed == "rustix" {
                "\"features\":[\"fs\",\"net\",\"process\",\"std\",\"system\",\"use-libc\"],\"uses_default_features\":false"
            } else {
                "\"features\":[],\"uses_default_features\":false"
            };
            let resolved_features = if allowed == "rustix" {
                "\"alloc\",\"fs\",\"libc\",\"libc_errno\",\"net\",\"process\",\"std\",\"system\",\"use-libc\""
            } else {
                ""
            };
            let ok_meta = format!(
                "{{\"workspace_root\":\"/repo\",\"workspace_members\":[\"munio-host-linux#0.1.0\"],\"packages\":[{{\"id\":\"munio-host-linux#0.1.0\",\"name\":\"munio-host-linux\",\"source\":null,\"features\":{{}},\"dependencies\":[{{\"name\":\"{allowed}\",\"kind\":null,{dep_features},\"optional\":false}}]}},{{\"id\":\"{allowed}#1.0.0\",\"name\":\"{allowed}\",\"source\":\"{CRATES_IO_REGISTRY_SOURCE}\",\"features\":{{}},\"dependencies\":[]}}],\"resolve\":{{\"nodes\":[{{\"id\":\"munio-host-linux#0.1.0\",\"dependencies\":[\"{allowed}#1.0.0\"],\"features\":[]}},{{\"id\":\"{allowed}#1.0.0\",\"dependencies\":[],\"features\":[{resolved_features}]}}]}}}}"
            );
            assert_eq!(validate_graph_only(&ok_meta), Ok(()));
        }

        // 2. Disallowed external crate or non-crates.io source on `munio-host-linux` fails closed.
        let disallowed_ext = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-host-linux#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-host-linux#0.1.0\",\"name\":\"munio-host-linux\",\"source\":null,\"features\":{},",
            "\"dependencies\":[{\"name\":\"serde\",\"kind\":null,\"features\":[],\"uses_default_features\":false,\"optional\":false}]},",
            "{\"id\":\"serde#1.0.0\",\"name\":\"serde\",\"source\":\"registry+https://github.com/rust-lang/crates.io-index\",\"features\":{},\"dependencies\":[]}",
            "],",
            "\"resolve\":{\"nodes\":[",
            "{\"id\":\"munio-host-linux#0.1.0\",\"dependencies\":[\"serde#1.0.0\"],\"features\":[]},",
            "{\"id\":\"serde#1.0.0\",\"dependencies\":[],\"features\":[]}",
            "]}}"
        );
        assert_eq!(
            validate_graph_only(disallowed_ext),
            Err("firewall-host-linux-disallowed-external-dep".to_owned())
        );

        let non_crates_io_ext = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-host-linux#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-host-linux#0.1.0\",\"name\":\"munio-host-linux\",\"source\":null,\"features\":{},",
            "\"dependencies\":[{\"name\":\"rustix\",\"kind\":null,\"features\":[\"fs\"],\"uses_default_features\":false,\"optional\":false}]},",
            "{\"id\":\"rustix#1.1.6\",\"name\":\"rustix\",\"source\":\"git+https://example.invalid/rustix\",\"features\":{},\"dependencies\":[]}",
            "],",
            "\"resolve\":{\"nodes\":[",
            "{\"id\":\"munio-host-linux#0.1.0\",\"dependencies\":[\"rustix#1.1.6\"],\"features\":[]},",
            "{\"id\":\"rustix#1.1.6\",\"dependencies\":[],\"features\":[\"fs\"]}",
            "]}}"
        );
        assert_eq!(
            validate_graph_only(non_crates_io_ext),
            Err("firewall-host-linux-disallowed-external-dep".to_owned())
        );

        // 3. Disallowed direct or resolved `rustix` features on `munio-host-linux` fail closed.
        let bad_direct_feature = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-host-linux#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-host-linux#0.1.0\",\"name\":\"munio-host-linux\",\"source\":null,\"features\":{},",
            "\"dependencies\":[{\"name\":\"rustix\",\"kind\":null,\"features\":[\"fs\",\"io_uring\"],\"uses_default_features\":false,\"optional\":false}]},",
            "{\"id\":\"rustix#1.1.6\",\"name\":\"rustix\",\"source\":\"registry+https://github.com/rust-lang/crates.io-index\",\"features\":{},\"dependencies\":[]}",
            "],",
            "\"resolve\":{\"nodes\":[",
            "{\"id\":\"munio-host-linux#0.1.0\",\"dependencies\":[\"rustix#1.1.6\"],\"features\":[]},",
            "{\"id\":\"rustix#1.1.6\",\"dependencies\":[],\"features\":[\"fs\"]}",
            "]}}"
        );
        assert_eq!(
            validate_graph_only(bad_direct_feature),
            Err("firewall-disallowed-rustix-features".to_owned())
        );

        let bad_resolved_feature = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-host-linux#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-host-linux#0.1.0\",\"name\":\"munio-host-linux\",\"source\":null,\"features\":{},",
            "\"dependencies\":[{\"name\":\"rustix\",\"kind\":null,\"features\":[\"fs\",\"net\",\"system\"],\"uses_default_features\":false,\"optional\":false}]},",
            "{\"id\":\"rustix#1.1.6\",\"name\":\"rustix\",\"source\":\"registry+https://github.com/rust-lang/crates.io-index\",\"features\":{},\"dependencies\":[]}",
            "],",
            "\"resolve\":{\"nodes\":[",
            "{\"id\":\"munio-host-linux#0.1.0\",\"dependencies\":[\"rustix#1.1.6\"],\"features\":[]},",
            "{\"id\":\"rustix#1.1.6\",\"dependencies\":[],\"features\":[\"fs\",\"net\",\"system\",\"thread\"]}",
            "]}}"
        );
        assert_eq!(
            validate_graph_only(bad_resolved_feature),
            Err("firewall-disallowed-rustix-features".to_owned())
        );

        // 4. Coexisting workspace member `munio-trust-anchor` keeps its strict direct ceiling while
        //    workspace-unified `rustix` resolution admits `net` and `system` from `munio-host-linux`.
        let unified_workspace_ok = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-trust-anchor#0.1.0\",\"munio-host-linux#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"name\":\"munio-trust-anchor\",\"source\":null,\"features\":{},",
            "\"dependencies\":[{\"name\":\"rustix\",\"kind\":null,\"features\":[\"fs\",\"process\",\"std\",\"use-libc\"],\"uses_default_features\":false,\"optional\":false}]},",
            "{\"id\":\"munio-host-linux#0.1.0\",\"name\":\"munio-host-linux\",\"source\":null,\"features\":{},",
            "\"dependencies\":[{\"name\":\"rustix\",\"kind\":null,\"features\":[\"fs\",\"net\",\"process\",\"std\",\"system\",\"use-libc\"],\"uses_default_features\":false,\"optional\":false}]},",
            "{\"id\":\"rustix#1.1.6\",\"name\":\"rustix\",\"source\":\"registry+https://github.com/rust-lang/crates.io-index\",\"features\":{},\"dependencies\":[]}",
            "],",
            "\"resolve\":{\"nodes\":[",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"dependencies\":[\"rustix#1.1.6\"],\"features\":[]},",
            "{\"id\":\"munio-host-linux#0.1.0\",\"dependencies\":[\"rustix#1.1.6\"],\"features\":[]},",
            "{\"id\":\"rustix#1.1.6\",\"dependencies\":[],\"features\":[\"alloc\",\"fs\",\"libc\",\"libc_errno\",\"net\",\"process\",\"std\",\"system\",\"use-libc\"]}",
            "]}}"
        );
        assert_eq!(validate_graph_only(unified_workspace_ok), Ok(()));

        // Non-host-linux crate still cannot request `rustix/net` directly even when `munio-host-linux`
        // is present in the workspace.
        let other_crate_requests_net = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-contracts#0.1.0\",\"munio-host-linux#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-contracts#0.1.0\",\"name\":\"munio-contracts\",\"source\":null,\"features\":{},",
            "\"dependencies\":[{\"name\":\"rustix\",\"kind\":null,\"features\":[\"net\"],\"uses_default_features\":false,\"optional\":false}]},",
            "{\"id\":\"munio-host-linux#0.1.0\",\"name\":\"munio-host-linux\",\"source\":null,\"features\":{},\"dependencies\":[]},",
            "{\"id\":\"rustix#1.1.6\",\"name\":\"rustix\",\"source\":\"registry+https://github.com/rust-lang/crates.io-index\",\"features\":{},\"dependencies\":[]}",
            "],",
            "\"resolve\":{\"nodes\":[",
            "{\"id\":\"munio-contracts#0.1.0\",\"dependencies\":[\"rustix#1.1.6\"],\"features\":[]},",
            "{\"id\":\"munio-host-linux#0.1.0\",\"dependencies\":[],\"features\":[]},",
            "{\"id\":\"rustix#1.1.6\",\"dependencies\":[],\"features\":[\"net\"]}",
            "]}}"
        );
        assert_eq!(
            validate_graph_only(other_crate_requests_net),
            Err("firewall-disallowed-rustix-features".to_owned())
        );

        // A transitive dependency inside a non-host-linux closure cannot enable `rustix/net`
        // (via `[dependencies]` or `[features]`) even when `munio-host-linux` legitimately requests
        // `rustix/net` and `rustix/system` in the same workspace.
        let transitive_dep_requests_net = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-trust-anchor#0.1.0\",\"munio-host-linux#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"name\":\"munio-trust-anchor\",\"source\":null,\"features\":{},",
            "\"dependencies\":[{\"name\":\"errno\",\"kind\":null,\"features\":[],\"uses_default_features\":false,\"optional\":false}]},",
            "{\"id\":\"errno#0.3.14\",\"name\":\"errno\",\"source\":\"registry+https://github.com/rust-lang/crates.io-index\",\"features\":{},",
            "\"dependencies\":[{\"name\":\"rustix\",\"kind\":null,\"features\":[\"net\"],\"uses_default_features\":false,\"optional\":false}]},",
            "{\"id\":\"munio-host-linux#0.1.0\",\"name\":\"munio-host-linux\",\"source\":null,\"features\":{},",
            "\"dependencies\":[{\"name\":\"rustix\",\"kind\":null,\"features\":[\"fs\",\"net\",\"process\",\"std\",\"system\",\"use-libc\"],\"uses_default_features\":false,\"optional\":false}]},",
            "{\"id\":\"rustix#1.1.6\",\"name\":\"rustix\",\"source\":\"registry+https://github.com/rust-lang/crates.io-index\",\"features\":{},\"dependencies\":[]}",
            "],",
            "\"resolve\":{\"nodes\":[",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"dependencies\":[\"errno#0.3.14\"],\"features\":[]},",
            "{\"id\":\"errno#0.3.14\",\"dependencies\":[\"rustix#1.1.6\"],\"features\":[]},",
            "{\"id\":\"munio-host-linux#0.1.0\",\"dependencies\":[\"rustix#1.1.6\"],\"features\":[]},",
            "{\"id\":\"rustix#1.1.6\",\"dependencies\":[],\"features\":[\"fs\",\"net\",\"process\",\"std\",\"system\",\"use-libc\"]}",
            "]}}"
        );
        assert_eq!(
            validate_graph_only(transitive_dep_requests_net),
            Err("firewall-disallowed-rustix-features".to_owned())
        );

        let transitive_feature_enables_system = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-trust-anchor#0.1.0\",\"munio-host-linux#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"name\":\"munio-trust-anchor\",\"source\":null,\"features\":{},",
            "\"dependencies\":[{\"name\":\"errno\",\"kind\":null,\"features\":[\"extra\"],\"uses_default_features\":false,\"optional\":false}]},",
            "{\"id\":\"errno#0.3.14\",\"name\":\"errno\",\"source\":\"registry+https://github.com/rust-lang/crates.io-index\",\"features\":{\"extra\":[\"rustix/system\"]},",
            "\"dependencies\":[{\"name\":\"rustix\",\"kind\":null,\"features\":[\"fs\"],\"uses_default_features\":false,\"optional\":false}]},",
            "{\"id\":\"munio-host-linux#0.1.0\",\"name\":\"munio-host-linux\",\"source\":null,\"features\":{},",
            "\"dependencies\":[{\"name\":\"rustix\",\"kind\":null,\"features\":[\"fs\",\"net\",\"process\",\"std\",\"system\",\"use-libc\"],\"uses_default_features\":false,\"optional\":false}]},",
            "{\"id\":\"rustix#1.1.6\",\"name\":\"rustix\",\"source\":\"registry+https://github.com/rust-lang/crates.io-index\",\"features\":{},\"dependencies\":[]}",
            "],",
            "\"resolve\":{\"nodes\":[",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"dependencies\":[\"errno#0.3.14\"],\"features\":[]},",
            "{\"id\":\"errno#0.3.14\",\"dependencies\":[\"rustix#1.1.6\"],\"features\":[\"extra\"]},",
            "{\"id\":\"munio-host-linux#0.1.0\",\"dependencies\":[\"rustix#1.1.6\"],\"features\":[]},",
            "{\"id\":\"rustix#1.1.6\",\"dependencies\":[],\"features\":[\"fs\",\"net\",\"process\",\"std\",\"system\",\"use-libc\"]}",
            "]}}"
        );
        assert_eq!(
            validate_graph_only(transitive_feature_enables_system),
            Err("firewall-disallowed-rustix-features".to_owned())
        );

        // When `munio-host-linux` does NOT request `net`/`system`, resolved `rustix` cannot carry them.
        let unexpected_resolved_net_without_host_linux_request = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-trust-anchor#0.1.0\",\"munio-host-linux#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"name\":\"munio-trust-anchor\",\"source\":null,\"features\":{},",
            "\"dependencies\":[{\"name\":\"rustix\",\"kind\":null,\"features\":[\"fs\"],\"uses_default_features\":false,\"optional\":false}]},",
            "{\"id\":\"munio-host-linux#0.1.0\",\"name\":\"munio-host-linux\",\"source\":null,\"features\":{},",
            "\"dependencies\":[{\"name\":\"rustix\",\"kind\":null,\"features\":[\"fs\"],\"uses_default_features\":false,\"optional\":false}]},",
            "{\"id\":\"rustix#1.1.6\",\"name\":\"rustix\",\"source\":\"registry+https://github.com/rust-lang/crates.io-index\",\"features\":{},\"dependencies\":[]}",
            "],",
            "\"resolve\":{\"nodes\":[",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"dependencies\":[\"rustix#1.1.6\"],\"features\":[]},",
            "{\"id\":\"munio-host-linux#0.1.0\",\"dependencies\":[\"rustix#1.1.6\"],\"features\":[]},",
            "{\"id\":\"rustix#1.1.6\",\"dependencies\":[],\"features\":[\"fs\",\"net\"]}",
            "]}}"
        );
        assert_eq!(
            validate_graph_only(unexpected_resolved_net_without_host_linux_request),
            Err("firewall-disallowed-rustix-features".to_owned())
        );

        // Dev-dependency `rustix/net` and non-`rustix` deps with `net`/`system` features on
        // `munio-host-linux` must never authorize extra resolved `rustix` features.
        let dev_rustix_net_and_other_dep = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-trust-anchor#0.1.0\",\"munio-host-linux#0.1.0\",\"munio-host#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"name\":\"munio-trust-anchor\",\"source\":null,\"features\":{},",
            "\"dependencies\":[{\"name\":\"rustix\",\"kind\":null,\"features\":[\"fs\"],\"uses_default_features\":false,\"optional\":false}]},",
            "{\"id\":\"munio-host#0.1.0\",\"name\":\"munio-host\",\"source\":null,\"features\":{\"net\":[],\"system\":[]},\"dependencies\":[]},",
            "{\"id\":\"munio-host-linux#0.1.0\",\"name\":\"munio-host-linux\",\"source\":null,\"features\":{},",
            "\"dependencies\":[",
            "{\"name\":\"munio-host\",\"kind\":null,\"features\":[\"net\",\"system\"],\"uses_default_features\":false,\"optional\":false},",
            "{\"name\":\"rustix\",\"kind\":null,\"features\":[\"fs\"],\"uses_default_features\":false,\"optional\":false},",
            "{\"name\":\"rustix\",\"kind\":\"dev\",\"features\":[\"net\"],\"uses_default_features\":false,\"optional\":false}",
            "]},",
            "{\"id\":\"rustix#1.1.6\",\"name\":\"rustix\",\"source\":\"registry+https://github.com/rust-lang/crates.io-index\",\"features\":{},\"dependencies\":[]}",
            "],",
            "\"resolve\":{\"nodes\":[",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"dependencies\":[\"rustix#1.1.6\"],\"features\":[]},",
            "{\"id\":\"munio-host#0.1.0\",\"dependencies\":[],\"features\":[\"net\",\"system\"]},",
            "{\"id\":\"munio-host-linux#0.1.0\",\"dependencies\":[\"munio-host#0.1.0\",\"rustix#1.1.6\"],\"features\":[]},",
            "{\"id\":\"rustix#1.1.6\",\"dependencies\":[],\"features\":[\"fs\",\"net\"]}",
            "]}}"
        );
        assert_eq!(
            validate_graph_only(dev_rustix_net_and_other_dep),
            Err("firewall-disallowed-rustix-features".to_owned())
        );

        let unexpected_resolved_system_without_host_linux_request = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-trust-anchor#0.1.0\",\"munio-host-linux#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"name\":\"munio-trust-anchor\",\"source\":null,\"features\":{},",
            "\"dependencies\":[{\"name\":\"rustix\",\"kind\":null,\"features\":[\"fs\"],\"uses_default_features\":false,\"optional\":false}]},",
            "{\"id\":\"munio-host-linux#0.1.0\",\"name\":\"munio-host-linux\",\"source\":null,\"features\":{},",
            "\"dependencies\":[{\"name\":\"rustix\",\"kind\":null,\"features\":[\"fs\",\"net\"],\"uses_default_features\":false,\"optional\":false}]},",
            "{\"id\":\"rustix#1.1.6\",\"name\":\"rustix\",\"source\":\"registry+https://github.com/rust-lang/crates.io-index\",\"features\":{},\"dependencies\":[]}",
            "],",
            "\"resolve\":{\"nodes\":[",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"dependencies\":[\"rustix#1.1.6\"],\"features\":[]},",
            "{\"id\":\"munio-host-linux#0.1.0\",\"dependencies\":[\"rustix#1.1.6\"],\"features\":[]},",
            "{\"id\":\"rustix#1.1.6\",\"dependencies\":[],\"features\":[\"fs\",\"net\",\"system\"]}",
            "]}}"
        );
        assert_eq!(
            validate_graph_only(unexpected_resolved_system_without_host_linux_request),
            Err("firewall-disallowed-rustix-features".to_owned())
        );

        // Non-host-linux workspace members may never directly request `rustix/net` even when
        // `munio-host-linux` legitimately requests it in the same workspace.
        let sibling_workspace_member_requests_net = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-trust-anchor#0.1.0\",\"munio-host-linux#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"name\":\"munio-trust-anchor\",\"source\":null,\"features\":{},",
            "\"dependencies\":[{\"name\":\"rustix\",\"kind\":null,\"features\":[\"fs\",\"net\"],\"uses_default_features\":false,\"optional\":false}]},",
            "{\"id\":\"munio-host-linux#0.1.0\",\"name\":\"munio-host-linux\",\"source\":null,\"features\":{},",
            "\"dependencies\":[{\"name\":\"rustix\",\"kind\":null,\"features\":[\"fs\",\"net\",\"process\",\"std\",\"system\",\"use-libc\"],\"uses_default_features\":false,\"optional\":false}]},",
            "{\"id\":\"rustix#1.1.6\",\"name\":\"rustix\",\"source\":\"registry+https://github.com/rust-lang/crates.io-index\",\"features\":{},\"dependencies\":[]}",
            "],",
            "\"resolve\":{\"nodes\":[",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"dependencies\":[\"rustix#1.1.6\"],\"features\":[]},",
            "{\"id\":\"munio-host-linux#0.1.0\",\"dependencies\":[\"rustix#1.1.6\"],\"features\":[]},",
            "{\"id\":\"rustix#1.1.6\",\"dependencies\":[],\"features\":[\"fs\",\"net\",\"process\",\"std\",\"system\",\"use-libc\"]}",
            "]}}"
        );
        assert_eq!(
            validate_graph_only(sibling_workspace_member_requests_net),
            Err("firewall-disallowed-rustix-features".to_owned())
        );

        // Transitive workspace dependencies inside `munio-host-linux`'s closure may never directly
        // request `rustix/net` even when `munio-host-linux` legitimately requests it.
        let host_linux_workspace_dep_requests_net = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-host#0.1.0\",\"munio-host-linux#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-host#0.1.0\",\"name\":\"munio-host\",\"source\":null,\"features\":{},",
            "\"dependencies\":[{\"name\":\"rustix\",\"kind\":null,\"features\":[\"fs\",\"net\"],\"uses_default_features\":false,\"optional\":false}]},",
            "{\"id\":\"munio-host-linux#0.1.0\",\"name\":\"munio-host-linux\",\"source\":null,\"features\":{},",
            "\"dependencies\":[",
            "{\"name\":\"munio-host\",\"kind\":null,\"features\":[],\"uses_default_features\":false,\"optional\":false},",
            "{\"name\":\"rustix\",\"kind\":null,\"features\":[\"fs\",\"net\",\"process\",\"std\",\"system\",\"use-libc\"],\"uses_default_features\":false,\"optional\":false}",
            "]},",
            "{\"id\":\"rustix#1.1.6\",\"name\":\"rustix\",\"source\":\"registry+https://github.com/rust-lang/crates.io-index\",\"features\":{},\"dependencies\":[]}",
            "],",
            "\"resolve\":{\"nodes\":[",
            "{\"id\":\"munio-host#0.1.0\",\"dependencies\":[\"rustix#1.1.6\"],\"features\":[]},",
            "{\"id\":\"munio-host-linux#0.1.0\",\"dependencies\":[\"munio-host#0.1.0\",\"rustix#1.1.6\"],\"features\":[]},",
            "{\"id\":\"rustix#1.1.6\",\"dependencies\":[],\"features\":[\"fs\",\"net\",\"process\",\"std\",\"system\",\"use-libc\"]}",
            "]}}"
        );
        assert_eq!(
            validate_graph_only(host_linux_workspace_dep_requests_net),
            Err("firewall-disallowed-rustix-features".to_owned())
        );

        // 5. `munio-host-linux` must not reach `munio-trust-anchor` or management stores, and
        //    management surfaces must never reach `munio-host-linux`.
        let host_to_anchor = make_metadata(
            &[
                ("munio-trust-anchor", &[]),
                ("munio-host-linux", &[("munio-trust-anchor", None)]),
            ],
            &[
                ("munio-trust-anchor", &[]),
                ("munio-host-linux", &["munio-trust-anchor"]),
            ],
        );
        assert_eq!(
            validate_graph_only(&host_to_anchor),
            Err("firewall-host-linux-disallowed-workspace-dep".to_owned())
        );

        let host_to_store = make_metadata(
            &[
                ("munio-store-local", &[]),
                ("munio-host-linux", &[("munio-store-local", None)]),
            ],
            &[
                ("munio-store-local", &[]),
                ("munio-host-linux", &["munio-store-local"]),
            ],
        );
        assert_eq!(
            validate_graph_only(&host_to_store),
            Err("firewall-host-linux-disallowed-workspace-dep".to_owned())
        );

        let mgmt_to_host = make_metadata(
            &[
                ("munio-host-linux", &[]),
                ("munio-cli", &[("munio-host-linux", None)]),
            ],
            &[
                ("munio-host-linux", &[]),
                ("munio-cli", &["munio-host-linux"]),
            ],
        );
        assert_eq!(
            validate_graph_only(&mgmt_to_host),
            Err("firewall-management-depends-on-host-linux".to_owned())
        );

        // No third workspace binary/crate may co-link `munio-host-linux` with `munio-trust-anchor`
        // or a management store (`munio-store-local`) in its non-dev closure.
        let colink_host_and_anchor = make_metadata(
            &[
                ("munio-host-linux", &[]),
                ("munio-trust-anchor", &[]),
                (
                    "munio-orchestrator",
                    &[("munio-host-linux", None), ("munio-trust-anchor", None)],
                ),
            ],
            &[
                ("munio-host-linux", &[]),
                ("munio-trust-anchor", &[]),
                (
                    "munio-orchestrator",
                    &["munio-host-linux", "munio-trust-anchor"],
                ),
            ],
        );
        assert_eq!(
            validate_graph_only(&colink_host_and_anchor),
            Err("firewall-workspace-crate-links-host-linux-and-protected-crate".to_owned())
        );

        let colink_host_and_store = make_metadata(
            &[
                ("munio-host-linux", &[]),
                ("munio-store-local", &[]),
                (
                    "munio-orchestrator",
                    &[("munio-host-linux", None), ("munio-store-local", None)],
                ),
            ],
            &[
                ("munio-host-linux", &[]),
                ("munio-store-local", &[]),
                (
                    "munio-orchestrator",
                    &["munio-host-linux", "munio-store-local"],
                ),
            ],
        );
        assert_eq!(
            validate_graph_only(&colink_host_and_store),
            Err("firewall-workspace-crate-links-host-linux-and-protected-crate".to_owned())
        );

        // Dev-only co-dependency does not violate the non-dev co-link check.
        let dev_only_colink_ok = make_metadata(
            &[
                ("munio-host-linux", &[]),
                ("munio-trust-anchor", &[]),
                (
                    "munio-test-harness",
                    &[
                        ("munio-host-linux", Some("dev")),
                        ("munio-trust-anchor", None),
                    ],
                ),
            ],
            &[
                ("munio-host-linux", &[]),
                ("munio-trust-anchor", &[]),
                (
                    "munio-test-harness",
                    &["munio-host-linux", "munio-trust-anchor"],
                ),
            ],
        );
        assert_eq!(validate_graph_only(&dev_only_colink_ok), Ok(()));
    }

    #[test]
    fn store_pg_enforces_external_allowlist_and_getrandom_features() {
        for allowed in STORE_PG_ALLOWED_EXTERNAL_CRATES {
            let ok_meta = format!(
                "{{\"workspace_root\":\"/repo\",\"workspace_members\":[\"munio-store-pg#0.1.0\"],\"packages\":[{{\"id\":\"munio-store-pg#0.1.0\",\"name\":\"munio-store-pg\",\"source\":null,\"features\":{{}},\"dependencies\":[{{\"name\":\"{allowed}\",\"kind\":null,\"features\":[],\"uses_default_features\":false,\"optional\":false}}]}},{{\"id\":\"{allowed}#1.0.0\",\"name\":\"{allowed}\",\"source\":\"{CRATES_IO_REGISTRY_SOURCE}\",\"features\":{{}},\"dependencies\":[]}}],\"resolve\":{{\"nodes\":[{{\"id\":\"munio-store-pg#0.1.0\",\"dependencies\":[\"{allowed}#1.0.0\"],\"features\":[]}},{{\"id\":\"{allowed}#1.0.0\",\"dependencies\":[],\"features\":[]}}]}}}}"
            );
            assert_eq!(validate_graph_only(&ok_meta), Ok(()));
        }

        let disallowed_store_pg_ext = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-store-pg#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-store-pg#0.1.0\",\"name\":\"munio-store-pg\",\"source\":null,\"features\":{},",
            "\"dependencies\":[{\"name\":\"serde\",\"kind\":null,\"features\":[],\"uses_default_features\":true,\"optional\":false}]},",
            "{\"id\":\"serde#1.0.0\",\"name\":\"serde\",\"source\":\"registry+https://github.com/rust-lang/crates.io-index\",\"features\":{},\"dependencies\":[]}",
            "],",
            "\"resolve\":{\"nodes\":[",
            "{\"id\":\"munio-store-pg#0.1.0\",\"dependencies\":[\"serde#1.0.0\"],\"features\":[]},",
            "{\"id\":\"serde#1.0.0\",\"dependencies\":[],\"features\":[]}",
            "]}}"
        );
        assert_eq!(
            validate_graph_only(disallowed_store_pg_ext),
            Err("firewall-store-pg-disallowed-external-dep".to_owned())
        );

        let non_crates_io_store_pg_ext = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-store-pg#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-store-pg#0.1.0\",\"name\":\"munio-store-pg\",\"source\":null,\"features\":{},",
            "\"dependencies\":[{\"name\":\"getrandom\",\"kind\":null,\"features\":[],\"uses_default_features\":false,\"optional\":false}]},",
            "{\"id\":\"getrandom#0.4.4\",\"name\":\"getrandom\",\"source\":\"git+https://example.invalid/getrandom\",\"features\":{},\"dependencies\":[]}",
            "],",
            "\"resolve\":{\"nodes\":[",
            "{\"id\":\"munio-store-pg#0.1.0\",\"dependencies\":[\"getrandom#0.4.4\"],\"features\":[]},",
            "{\"id\":\"getrandom#0.4.4\",\"dependencies\":[],\"features\":[]}",
            "]}}"
        );
        assert_eq!(
            validate_graph_only(non_crates_io_store_pg_ext),
            Err("firewall-store-pg-disallowed-external-dep".to_owned())
        );

        let disallowed_getrandom_features = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-store-pg#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-store-pg#0.1.0\",\"name\":\"munio-store-pg\",\"source\":null,\"features\":{},",
            "\"dependencies\":[{\"name\":\"getrandom\",\"kind\":null,\"features\":[\"std\"],\"uses_default_features\":false,\"optional\":false}]},",
            "{\"id\":\"getrandom#0.4.4\",\"name\":\"getrandom\",\"source\":\"registry+https://github.com/rust-lang/crates.io-index\",\"features\":{\"std\":[]},\"dependencies\":[]}",
            "],",
            "\"resolve\":{\"nodes\":[",
            "{\"id\":\"munio-store-pg#0.1.0\",\"dependencies\":[\"getrandom#0.4.4\"],\"features\":[]},",
            "{\"id\":\"getrandom#0.4.4\",\"dependencies\":[],\"features\":[\"std\"]}",
            "]}}"
        );
        assert_eq!(
            validate_graph_only(disallowed_getrandom_features),
            Err("firewall-disallowed-getrandom-features".to_owned())
        );

        let allowed_rustix_net = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-store-pg#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-store-pg#0.1.0\",\"name\":\"munio-store-pg\",\"source\":null,\"features\":{},",
            "\"dependencies\":[{\"name\":\"rustix\",\"kind\":null,\"features\":[\"net\",\"std\",\"use-libc\"],\"uses_default_features\":false,\"optional\":false}]},",
            "{\"id\":\"rustix#1.1.6\",\"name\":\"rustix\",\"source\":\"registry+https://github.com/rust-lang/crates.io-index\",\"features\":{},\"dependencies\":[]}",
            "],",
            "\"resolve\":{\"nodes\":[",
            "{\"id\":\"munio-store-pg#0.1.0\",\"dependencies\":[\"rustix#1.1.6\"],\"features\":[]},",
            "{\"id\":\"rustix#1.1.6\",\"dependencies\":[],\"features\":[\"alloc\",\"libc\",\"libc_errno\",\"net\",\"std\",\"use-libc\"]}",
            "]}}"
        );
        assert_eq!(validate_graph_only(allowed_rustix_net), Ok(()));

        for forbidden_feat in ["fs", "process", "system"] {
            let bad_rustix = format!(
                "{{\"workspace_root\":\"/repo\",\"workspace_members\":[\"munio-store-pg#0.1.0\"],\"packages\":[{{\"id\":\"munio-store-pg#0.1.0\",\"name\":\"munio-store-pg\",\"source\":null,\"features\":{{}},\"dependencies\":[{{\"name\":\"rustix\",\"kind\":null,\"features\":[\"{forbidden_feat}\",\"use-libc\"],\"uses_default_features\":false,\"optional\":false}}]}},{{\"id\":\"rustix#1.1.6\",\"name\":\"rustix\",\"source\":\"{CRATES_IO_REGISTRY_SOURCE}\",\"features\":{{}},\"dependencies\":[]}}],\"resolve\":{{\"nodes\":[{{\"id\":\"munio-store-pg#0.1.0\",\"dependencies\":[\"rustix#1.1.6\"],\"features\":[]}},{{\"id\":\"rustix#1.1.6\",\"dependencies\":[],\"features\":[\"{forbidden_feat}\",\"use-libc\"]}}]}}}}"
            );
            assert_eq!(
                validate_graph_only(&bad_rustix),
                Err("firewall-disallowed-rustix-features".to_owned())
            );
        }
    }

    #[test]
    fn agent_proto_firewall_enforces_pure_no_std_runtime_dependency_boundary() {
        let valid_agent_proto = make_metadata(
            &[
                ("munio-contracts", &[]),
                ("munio-crypto", &[("munio-contracts", None)]),
                ("munio-test-support", &[]),
                (
                    "munio-agent-proto",
                    &[
                        ("munio-contracts", None),
                        ("munio-crypto", None),
                        ("munio-test-support", Some("dev")),
                    ],
                ),
            ],
            &[
                ("munio-contracts", &[]),
                ("munio-crypto", &["munio-contracts"]),
                ("munio-test-support", &[]),
                (
                    "munio-agent-proto",
                    &["munio-contracts", "munio-crypto", "munio-test-support"],
                ),
            ],
        );
        assert_eq!(validate_graph_only(&valid_agent_proto), Ok(()));

        let disallowed_workspace_dep = make_metadata(
            &[
                ("munio-contracts", &[]),
                ("munio-custody", &[("munio-contracts", None)]),
                (
                    "munio-agent-proto",
                    &[("munio-contracts", None), ("munio-custody", None)],
                ),
            ],
            &[
                ("munio-contracts", &[]),
                ("munio-custody", &["munio-contracts"]),
                ("munio-agent-proto", &["munio-contracts", "munio-custody"]),
            ],
        );
        assert_eq!(
            validate_graph_only(&disallowed_workspace_dep),
            Err("firewall-agent-proto-disallowed-runtime-dep".to_owned())
        );

        let disallowed_external_dep = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-agent-proto#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-agent-proto#0.1.0\",\"name\":\"munio-agent-proto\",\"source\":null,\"features\":{},",
            "\"dependencies\":[{\"name\":\"serde\",\"kind\":null,\"features\":[],\"uses_default_features\":false,\"optional\":false}]},",
            "{\"id\":\"serde#1.0.0\",\"name\":\"serde\",\"source\":\"registry+https://github.com/rust-lang/crates.io-index\",\"features\":{},\"dependencies\":[]}",
            "],",
            "\"resolve\":{\"nodes\":[",
            "{\"id\":\"munio-agent-proto#0.1.0\",\"dependencies\":[\"serde#1.0.0\"],\"features\":[]},",
            "{\"id\":\"serde#1.0.0\",\"dependencies\":[],\"features\":[]}",
            "]}}"
        );
        assert_eq!(
            validate_graph_only(disallowed_external_dep),
            Err("firewall-agent-proto-disallowed-external-dep".to_owned())
        );
    }

    #[test]
    fn munio_app_isolation_firewalls_reject_stores_anchor_surfaces_and_external_deps() {
        let app_clean = make_metadata(
            &[
                ("munio-contracts", &[]),
                ("munio-kernel", &[("munio-contracts", None)]),
                ("munio-test-support", &[]),
                (
                    "munio-app",
                    &[
                        ("munio-contracts", None),
                        ("munio-kernel", None),
                        ("munio-test-support", Some("dev")),
                    ],
                ),
            ],
            &[
                ("munio-contracts", &[]),
                ("munio-kernel", &["munio-contracts"]),
                ("munio-test-support", &[]),
                (
                    "munio-app",
                    &["munio-contracts", "munio-kernel", "munio-test-support"],
                ),
            ],
        );
        assert_eq!(validate_graph_only(&app_clean), Ok(()));

        let app_store_local = make_metadata(
            &[
                ("munio-store-local", &[]),
                ("munio-app", &[("munio-store-local", None)]),
            ],
            &[
                ("munio-store-local", &[]),
                ("munio-app", &["munio-store-local"]),
            ],
        );
        assert_eq!(
            validate_graph_only(&app_store_local),
            Err("firewall-app-depends-on-store".to_owned())
        );

        let app_store_pg_transitive = make_metadata(
            &[
                ("munio-store-pg", &[]),
                ("munio-helper", &[("munio-store-pg", None)]),
                ("munio-app", &[("munio-helper", None)]),
            ],
            &[
                ("munio-store-pg", &[]),
                ("munio-helper", &["munio-store-pg"]),
                ("munio-app", &["munio-helper"]),
            ],
        );
        assert_eq!(
            validate_graph_only(&app_store_pg_transitive),
            Err("firewall-app-depends-on-store".to_owned())
        );

        let app_trust_anchor = make_metadata(
            &[
                ("munio-trust-anchor", &[]),
                ("munio-app", &[("munio-trust-anchor", None)]),
            ],
            &[
                ("munio-trust-anchor", &[]),
                ("munio-app", &["munio-trust-anchor"]),
            ],
        );
        assert_eq!(
            validate_graph_only(&app_trust_anchor),
            Err("firewall-app-depends-on-trust-anchor".to_owned())
        );

        for surface in APP_FORBIDDEN_SURFACE_CRATES {
            let app_surface = make_metadata(
                &[(surface, &[]), ("munio-app", &[(surface, None)])],
                &[(surface, &[]), ("munio-app", &[surface])],
            );
            assert_eq!(
                validate_graph_only(&app_surface),
                Err("firewall-app-depends-on-surface".to_owned())
            );
        }

        let app_external = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-app#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-app#0.1.0\",\"name\":\"munio-app\",\"source\":null,\"features\":{},",
            "\"dependencies\":[{\"name\":\"serde\",\"kind\":null,\"features\":[],\"uses_default_features\":true,\"optional\":false}]},",
            "{\"id\":\"serde#1.0.0\",\"name\":\"serde\",\"source\":\"registry+https://github.com/rust-lang/crates.io-index\",\"features\":{},\"dependencies\":[]}",
            "],",
            "\"resolve\":{\"nodes\":[",
            "{\"id\":\"munio-app#0.1.0\",\"dependencies\":[\"serde#1.0.0\"],\"features\":[]},",
            "{\"id\":\"serde#1.0.0\",\"dependencies\":[],\"features\":[]}",
            "]}}"
        );
        assert_eq!(
            validate_graph_only(app_external),
            Err("firewall-app-disallowed-external-dep".to_owned())
        );
    }

    #[test]
    fn anchor_witness_gate_feature_firewall_enforces_exact_boundaries() -> Result<(), String> {
        // 1. Manifest feature firewall: workspace `munio-trust-anchor` may enable
        //    `munio-contracts/anchor-witness-gate`, and unrelated feature forwarding / local
        //    feature activation on `munio-contracts` or other crates stays permitted, while other
        //    crates enabling `anchor-witness-gate`, forwarding it, or implicitly activating it in
        //    `munio-contracts` all fail closed.
        let allowed_trust_anchor_meta = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-contracts#0.1.0\",\"munio-trust-anchor#0.1.0\",\"munio-helper#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-contracts#0.1.0\",\"name\":\"munio-contracts\",\"source\":null,\"features\":{\"anchor-witness-gate\":[],\"extra\":[\"helper\"],\"helper\":[]},\"dependencies\":[]},",
            "{\"id\":\"munio-helper#0.1.0\",\"name\":\"munio-helper\",\"source\":null,\"features\":{\"anchor-witness-gate\":[],\"alias\":[\"anchor-witness-gate\"]},\"dependencies\":[]},",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"name\":\"munio-trust-anchor\",\"source\":null,\"features\":{\"fwd_ok\":[\"munio-contracts/helper\",\"munio-helper/anchor-witness-gate\"]},\"dependencies\":[",
            "{\"name\":\"munio-contracts\",\"kind\":null,\"features\":[\"anchor-witness-gate\"],\"uses_default_features\":true,\"optional\":false},",
            "{\"name\":\"munio-helper\",\"kind\":null,\"features\":[],\"uses_default_features\":true,\"optional\":false}",
            "]}",
            "],\"resolve\":{\"nodes\":[",
            "{\"id\":\"munio-contracts#0.1.0\",\"dependencies\":[],\"features\":[\"anchor-witness-gate\"]},",
            "{\"id\":\"munio-helper#0.1.0\",\"dependencies\":[],\"features\":[]},",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"dependencies\":[\"munio-contracts#0.1.0\",\"munio-helper#0.1.0\"],\"features\":[]}",
            "]}}"
        );
        validate_workspace_dependency_firewalls_with_registry(allowed_trust_anchor_meta, false)?;

        let forbidden_app_dep_meta = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-contracts#0.1.0\",\"munio-app#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-contracts#0.1.0\",\"name\":\"munio-contracts\",\"source\":null,\"features\":{\"anchor-witness-gate\":[]},\"dependencies\":[]},",
            "{\"id\":\"munio-app#0.1.0\",\"name\":\"munio-app\",\"source\":null,\"features\":{},\"dependencies\":[",
            "{\"name\":\"munio-contracts\",\"kind\":null,\"features\":[\"anchor-witness-gate\"],\"uses_default_features\":true,\"optional\":false}",
            "]}",
            "],\"resolve\":{\"nodes\":[",
            "{\"id\":\"munio-contracts#0.1.0\",\"dependencies\":[],\"features\":[\"anchor-witness-gate\"]},",
            "{\"id\":\"munio-app#0.1.0\",\"dependencies\":[\"munio-contracts#0.1.0\"],\"features\":[]}",
            "]}}"
        );
        assert_eq!(
            validate_workspace_dependency_firewalls_with_registry(forbidden_app_dep_meta, false),
            Err("firewall-anchor-witness-gate-in-non-dev-dep".to_owned())
        );

        let forbidden_forward_meta = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-contracts#0.1.0\",\"munio-trust-anchor#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-contracts#0.1.0\",\"name\":\"munio-contracts\",\"source\":null,\"features\":{\"anchor-witness-gate\":[]},\"dependencies\":[]},",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"name\":\"munio-trust-anchor\",\"source\":null,\"features\":{\"leak\":[\"munio-contracts/anchor-witness-gate\"]},\"dependencies\":[",
            "{\"name\":\"munio-contracts\",\"kind\":null,\"features\":[],\"uses_default_features\":true,\"optional\":false}",
            "]}",
            "],\"resolve\":{\"nodes\":[",
            "{\"id\":\"munio-contracts#0.1.0\",\"dependencies\":[],\"features\":[]},",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"dependencies\":[\"munio-contracts#0.1.0\"],\"features\":[]}",
            "]}}"
        );
        assert_eq!(
            validate_workspace_dependency_firewalls_with_registry(forbidden_forward_meta, false),
            Err("firewall-anchor-witness-gate-forwarded".to_owned())
        );

        let forbidden_default_activation_meta = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-contracts#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-contracts#0.1.0\",\"name\":\"munio-contracts\",\"source\":null,\"features\":{\"default\":[\"anchor-witness-gate\"],\"anchor-witness-gate\":[]},\"dependencies\":[]}",
            "],\"resolve\":{\"nodes\":[",
            "{\"id\":\"munio-contracts#0.1.0\",\"dependencies\":[],\"features\":[\"default\",\"anchor-witness-gate\"]}",
            "]}}"
        );
        assert_eq!(
            validate_workspace_dependency_firewalls_with_registry(
                forbidden_default_activation_meta,
                false
            ),
            Err("firewall-anchor-witness-gate-enabled-by-feature".to_owned())
        );

        Ok(())
    }

    #[test]
    fn extra_admitted_rustix_features_respects_per_crate_allowlist_and_dep_kind()
    -> Result<(), String> {
        let disallowed_meta = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-store-pg#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-store-pg#0.1.0\",\"name\":\"munio-store-pg\",\"source\":null,\"features\":{},\"dependencies\":[",
            "{\"name\":\"rustix\",\"kind\":\"dev\",\"features\":[\"net\"],\"uses_default_features\":false,\"optional\":false},",
            "{\"name\":\"other-crate\",\"kind\":null,\"features\":[\"net\"],\"uses_default_features\":false,\"optional\":false},",
            "{\"name\":\"rustix\",\"kind\":null,\"features\":[\"system\"],\"uses_default_features\":false,\"optional\":false}",
            "]}",
            "],\"resolve\":{\"nodes\":[",
            "{\"id\":\"munio-store-pg#0.1.0\",\"dependencies\":[],\"features\":[]}",
            "]}}"
        );
        let disallowed_json = crate::evidence::parse_json_strict(disallowed_meta)?;
        let graph = parse_cargo_metadata_graph(&disallowed_json)?;
        let name_to_id: BTreeMap<&str, &str> =
            graph.packages.iter().map(|p| (p.name, p.id)).collect();
        let id_to_pkg: BTreeMap<&str, &MetadataPackage<'_>> =
            graph.packages.iter().map(|p| (p.id, p)).collect();
        assert!(extra_admitted_rustix_features(&name_to_id, &id_to_pkg).is_empty());

        let admitted_meta = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-store-pg#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-store-pg#0.1.0\",\"name\":\"munio-store-pg\",\"source\":null,\"features\":{},\"dependencies\":[",
            "{\"name\":\"rustix\",\"kind\":null,\"features\":[\"net\",\"system\"],\"uses_default_features\":false,\"optional\":false}",
            "]}",
            "],\"resolve\":{\"nodes\":[",
            "{\"id\":\"munio-store-pg#0.1.0\",\"dependencies\":[],\"features\":[]}",
            "]}}"
        );
        let admitted_json = crate::evidence::parse_json_strict(admitted_meta)?;
        let graph_ok = parse_cargo_metadata_graph(&admitted_json)?;
        let name_to_id_ok: BTreeMap<&str, &str> =
            graph_ok.packages.iter().map(|p| (p.name, p.id)).collect();
        let id_to_pkg_ok: BTreeMap<&str, &MetadataPackage<'_>> =
            graph_ok.packages.iter().map(|p| (p.id, p)).collect();
        assert_eq!(
            extra_admitted_rustix_features(&name_to_id_ok, &id_to_pkg_ok),
            BTreeSet::from(["net"])
        );
        Ok(())
    }
}
