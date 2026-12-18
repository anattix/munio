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
//! - `xtask` and workspace product crates are mutually isolated.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use super::custody_seal::{CargoMetadataGraph, MetadataPackage, parse_cargo_metadata_graph};

const TRUST_ANCHOR_CRATE: &str = "munio-trust-anchor";
const MANAGEMENT_STORE_CRATES: [&str; 2] = ["munio-store-local", "munio-store-pg"];
const APPROVER_APP_CRATE: &str = "munio-approver-app";
const APPROVER_LIB_CRATE: &str = "munio-approver";
const MANAGEMENT_SURFACE_CRATES: [&str; 4] = ["munio", "munio-cli", "munio-app", "munio-api"];
const XTASK_CRATE: &str = "xtask";
const TEST_SUPPORT_CRATE: &str = "munio-test-support";

/// Planned workspace crates not yet landed on `main` whose dependency firewall rules are
/// pre-registered so isolation holds from the first commit that introduces each crate.
///
/// Once a planned crate lands in the workspace, it MUST be removed from this list so stale
/// reservations fail closed under [`validate_firewall_crate_names`]:
/// - `munio-store-pg`: PostgreSQL management-plane store (must remain isolated from
///   `munio-trust-anchor`).
/// - `munio-app`: management-plane application orchestration crate (must never reach approver
///   crates).
/// - `munio-api`: management-plane HTTP/gRPC API surface crate (must never reach approver crates).
const RESERVED_PLANNED_CRATES: [&str; 3] = ["munio-store-pg", "munio-app", "munio-api"];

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
/// `munio-approver-app` (tightly scoped to the audited OS filesystem and CSPRNG syscall primitives
/// used by `munio-trust-anchor`).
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

/// Required registry source for every allowed third-party crate in `munio-approver-app`'s
/// non-dev dependency closure so same-named git, path, or alternate-registry crates fail closed.
const CRATES_IO_REGISTRY_SOURCE: &str = "registry+https://github.com/rust-lang/crates.io-index";

fn is_management_store_crate(name: &str) -> bool {
    MANAGEMENT_STORE_CRATES.contains(&name) || name.starts_with("munio-store-")
}

fn all_referenced_firewall_crates() -> Vec<&'static str> {
    let mut out = vec![
        TRUST_ANCHOR_CRATE,
        APPROVER_APP_CRATE,
        APPROVER_LIB_CRATE,
        XTASK_CRATE,
        TEST_SUPPORT_CRATE,
    ];
    out.extend_from_slice(&MANAGEMENT_STORE_CRATES);
    out.extend_from_slice(&MANAGEMENT_SURFACE_CRATES);
    out.extend_from_slice(&XTASK_ALLOWED_WORKSPACE_DEPS);
    out.extend_from_slice(&APPROVER_APP_ALLOWED_RUNTIME_CRATES);
    out
}

fn is_full_product_workspace(workspace_names: &BTreeSet<&str>) -> bool {
    [TRUST_ANCHOR_CRATE, APPROVER_APP_CRATE, APPROVER_LIB_CRATE]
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

fn is_dev_only_edge(curr_pkg: Option<&MetadataPackage<'_>>, dep_name: &str) -> bool {
    let Some(pkg) = curr_pkg else {
        return false;
    };
    let mut saw_edge = false;
    for dep in &pkg.dependencies {
        if dep.name == dep_name {
            saw_edge = true;
            if dep.kind != Some("dev") {
                return false;
            }
        }
    }
    saw_edge
}

fn has_non_dev_edge(curr_pkg: Option<&MetadataPackage<'_>>, dep_name: &str) -> bool {
    let Some(pkg) = curr_pkg else {
        return false;
    };
    pkg.dependencies
        .iter()
        .any(|dep| dep.name == dep_name && dep.kind != Some("dev"))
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
            if curr != start_id && is_dev_only_edge(curr_pkg, dep_name) {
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
            if !has_non_dev_edge(curr_pkg, dep_name) {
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
            if !has_non_dev_edge(curr_pkg, dep_name) {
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

    // 1. Freshness-anchor <-> management-store mutual isolation (covers both explicit store crates
    //    and any future `munio-store-*` workspace crate).
    if let Some(&anchor_id) = name_to_id.get(TRUST_ANCHOR_CRATE) {
        let closure =
            resolved_workspace_closure(anchor_id, graph, &all_id_to_name, &all_id_to_pkg)?;
        if closure.iter().any(|&dep| is_management_store_crate(dep)) {
            return Err("firewall-trust-anchor-depends-on-store".to_owned());
        }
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
        let full_closure =
            resolved_workspace_closure(approver_app_id, graph, &all_id_to_name, &all_id_to_pkg)?;
        for dep in &full_closure {
            if !APPROVER_APP_ALLOWED_RUNTIME_CRATES.contains(dep) && *dep != TEST_SUPPORT_CRATE {
                return Err("firewall-approver-app-disallowed-dep".to_owned());
            }
        }
    }

    // 3. Management surfaces must never reach approver crates, and only approver-app may depend on
    //    munio-approver (and nobody may depend on munio-approver-app).
    for mgmt in MANAGEMENT_SURFACE_CRATES {
        if let Some(&mgmt_id) = name_to_id.get(mgmt) {
            let closure =
                resolved_workspace_closure(mgmt_id, graph, &all_id_to_name, &all_id_to_pkg)?;
            if closure.contains(APPROVER_LIB_CRATE) || closure.contains(APPROVER_APP_CRATE) {
                return Err("firewall-management-depends-on-approver".to_owned());
            }
        }
    }
    for (&pkg_name, &pkg_id) in &name_to_id {
        let closure = resolved_workspace_closure(pkg_id, graph, &all_id_to_name, &all_id_to_pkg)?;
        if pkg_name != APPROVER_APP_CRATE && closure.contains(APPROVER_APP_CRATE) {
            return Err("firewall-approver-app-depended-on-by-peer".to_owned());
        }
        if pkg_name != APPROVER_APP_CRATE
            && pkg_name != APPROVER_LIB_CRATE
            && closure.contains(APPROVER_LIB_CRATE)
        {
            return Err("firewall-approver-lib-only-for-approver-app".to_owned());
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

    Ok(())
}

/// Validate workspace dependency firewalls and firewall crate-name registration on a
/// `cargo metadata --format-version 1` JSON document.
pub(crate) fn validate_workspace_dependency_firewalls(
    cargo_metadata_json: &str,
) -> Result<(), String> {
    validate_workspace_dependency_firewalls_with_registry(cargo_metadata_json, true)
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

    fn clean_workspace_metadata() -> String {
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
                ("munio-cli", &[("munio-contracts", None)]),
                ("munio", &[("munio-cli", None)]),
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
                ("munio-cli", &["munio-contracts"]),
                ("munio", &["munio-cli"]),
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
            "munio-trust-anchor",
            "munio-approver-verify",
            "munio-approver",
            "munio-approver-app",
            "munio-cli",
            "munio",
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
        let mut workspace_with_pg = workspace.clone();
        workspace_with_pg.insert("munio-store-pg");
        assert_eq!(
            validate_firewall_crate_names(
                &workspace_with_pg,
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
                &["munio-store-pg", "munio-store-pg"],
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
            &[("munio-contracts", &[]), ("munio-store-pg", &[])],
            &[("munio-contracts", &[]), ("munio-store-pg", &[])],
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
        // dev-only declaration in packages[].dependencies) must fail closed.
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
            Err("firewall-approver-app-disallowed-dep".to_owned())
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
        // External third-party package in packages & resolve.nodes is ignored cleanly.
        let with_external = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-contracts#0.1.0\",\"munio-trust-anchor#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-contracts#0.1.0\",\"name\":\"munio-contracts\",\"source\":null,\"features\":{},\"dependencies\":[]},",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"name\":\"munio-trust-anchor\",\"source\":null,\"features\":{},\"dependencies\":[{\"name\":\"ext-dep\",\"kind\":null,\"features\":[],\"uses_default_features\":true,\"optional\":false}]},",
            "{\"id\":\"ext-dep#1.0.0\",\"name\":\"ext-dep\",\"source\":\"registry+https://example.invalid\",\"features\":{},\"dependencies\":[]}",
            "],",
            "\"resolve\":{\"nodes\":[",
            "{\"id\":\"munio-contracts#0.1.0\",\"dependencies\":[],\"features\":[]},",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"dependencies\":[\"ext-dep#1.0.0\"],\"features\":[]},",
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

        // External bridge with dev-only edge is ignored on transitive traversal.
        let external_bridge_dev_only = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-store-local#0.1.0\",\"munio-trust-anchor#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-store-local#0.1.0\",\"name\":\"munio-store-local\",\"source\":null,\"features\":{},\"dependencies\":[]},",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"name\":\"munio-trust-anchor\",\"source\":null,\"features\":{},\"dependencies\":[{\"name\":\"ext-bridge\",\"kind\":null,\"features\":[],\"uses_default_features\":true,\"optional\":false}]},",
            "{\"id\":\"ext-bridge#1.0.0\",\"name\":\"ext-bridge\",\"source\":\"registry+https://example.invalid\",\"features\":{},\"dependencies\":[{\"name\":\"munio-store-local\",\"kind\":\"dev\",\"features\":[],\"uses_default_features\":true,\"optional\":false}]}",
            "],",
            "\"resolve\":{\"nodes\":[",
            "{\"id\":\"munio-store-local#0.1.0\",\"dependencies\":[],\"features\":[]},",
            "{\"id\":\"munio-trust-anchor#0.1.0\",\"dependencies\":[\"ext-bridge#1.0.0\"],\"features\":[]},",
            "{\"id\":\"ext-bridge#1.0.0\",\"dependencies\":[\"munio-store-local#0.1.0\"],\"features\":[]}",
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
        // crates.io at runtime and rejects any unapproved crate name or non-crates.io source.
        let approver_allowed_external = concat!(
            "{\"workspace_root\":\"/repo\",",
            "\"workspace_members\":[\"munio-approver-app#0.1.0\"],",
            "\"packages\":[",
            "{\"id\":\"munio-approver-app#0.1.0\",\"name\":\"munio-approver-app\",\"source\":null,\"features\":{},\"dependencies\":[{\"name\":\"rustix\",\"kind\":null,\"features\":[],\"uses_default_features\":true,\"optional\":false}]},",
            "{\"id\":\"rustix#1.1.6\",\"name\":\"rustix\",\"source\":\"registry+https://github.com/rust-lang/crates.io-index\",\"features\":{},\"dependencies\":[]}",
            "],",
            "\"resolve\":{\"nodes\":[",
            "{\"id\":\"munio-approver-app#0.1.0\",\"dependencies\":[\"rustix#1.1.6\"],\"features\":[]},",
            "{\"id\":\"rustix#1.1.6\",\"dependencies\":[],\"features\":[]}",
            "]}}"
        );
        assert_eq!(validate_graph_only(approver_allowed_external), Ok(()));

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
    }
}
