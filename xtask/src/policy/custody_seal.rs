//! Custody-seal Cargo metadata feature-graph and Rust source-usage enforcement.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use super::rust_lexer::{
    RustToken, next_rust_token, next_rust_token_for_edition, parse_plain_rust_string_literal,
    skip_balanced_rust_group, skip_rust_ws_and_comments, strip_rust_bom_and_shebang,
};

pub(super) const CUSTODY_SEAL_GATE_CRATE: &str = "munio-contracts";
pub(super) const CUSTODY_SEAL_GATE_FEATURE: &str = "custody-seal-gate";
const CUSTODY_PACKAGE_NAME: &str = "munio-custody";

fn parse_custody_seal_crate_list(
    gates_toml: &str,
    key: &str,
    missing_err: &str,
    invalid_err: &str,
) -> Result<BTreeSet<String>, String> {
    let doc =
        crate::toml_doc::parse_toml_document(gates_toml).map_err(|_| invalid_err.to_owned())?;
    let table = crate::toml_doc::lookup_toml_table(&doc, "gates.custody_seal_gate")
        .map_err(|()| invalid_err.to_owned())?
        .ok_or_else(|| missing_err.to_owned())?;
    let raw_items = crate::toml_doc::toml_table_string_array(table, key)
        .map_err(|()| invalid_err.to_owned())?
        .ok_or_else(|| missing_err.to_owned())?;
    let mut allowed = BTreeSet::new();
    for name in raw_items {
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            || name == CUSTODY_SEAL_GATE_CRATE
            || !allowed.insert(name)
        {
            return Err(invalid_err.to_owned());
        }
    }
    Ok(allowed)
}

fn parse_custody_seal_gate_allowlist(gates_toml: &str) -> Result<BTreeSet<String>, String> {
    parse_custody_seal_crate_list(
        gates_toml,
        "allowed_crates",
        "missing-custody-seal-gate-policy",
        "invalid-custody-seal-gate-allowlist",
    )
}

fn parse_custody_seal_external_macro_providers(
    gates_toml: &str,
) -> Result<BTreeSet<String>, String> {
    parse_custody_seal_crate_list(
        gates_toml,
        "allowed_external_macro_providers",
        "missing-custody-seal-external-macro-provider-policy",
        "invalid-custody-seal-external-macro-provider-allowlist",
    )
}

pub(super) struct MetadataDependency<'a> {
    pub(super) name: &'a str,
    pub(super) rename: Option<&'a str>,
    pub(super) kind: Option<&'a str>,
    pub(super) source: Option<&'a str>,
    pub(super) features: Vec<&'a str>,
    pub(super) uses_default_features: bool,
    optional: bool,
    path: Option<&'a str>,
}

pub(super) struct MetadataTarget<'a> {
    pub(super) kind: Vec<&'a str>,
    pub(super) src_path: &'a str,
    edition: Option<&'a str>,
}

pub(super) struct MetadataPackage<'a> {
    pub(super) id: &'a str,
    pub(super) name: &'a str,
    pub(super) source: Option<&'a str>,
    pub(super) manifest_path: Option<&'a str>,
    edition: Option<&'a str>,
    pub(super) features: BTreeMap<&'a str, Vec<&'a str>>,
    pub(super) dependencies: Vec<MetadataDependency<'a>>,
    pub(super) targets: Option<Vec<MetadataTarget<'a>>>,
}

pub(super) struct MetadataResolveDep<'a> {
    pub(super) pkg: &'a str,
    pub(super) has_non_dev_kind: bool,
}

pub(super) struct MetadataResolveNode<'a> {
    pub(super) dependencies: Vec<&'a str>,
    pub(super) deps: Option<Vec<MetadataResolveDep<'a>>>,
    pub(super) features: Vec<&'a str>,
}

pub(super) struct CargoMetadataGraph<'a> {
    pub(super) workspace_root: &'a str,
    pub(super) target_directory: Option<std::path::PathBuf>,
    pub(super) workspace_members: BTreeSet<&'a str>,
    pub(super) packages: Vec<MetadataPackage<'a>>,
    pub(super) resolve_nodes: BTreeMap<&'a str, MetadataResolveNode<'a>>,
}

fn parse_json_string_array(val: &crate::evidence::JsonValue) -> Result<Vec<&str>, String> {
    let crate::evidence::JsonValue::Array(items) = val else {
        return Err("invalid-cargo-metadata-json".to_owned());
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let crate::evidence::JsonValue::String(s) = item else {
            return Err("invalid-cargo-metadata-json".to_owned());
        };
        out.push(s.as_str());
    }
    Ok(out)
}

pub(super) fn parse_cargo_metadata_graph(
    parsed: &crate::evidence::JsonValue,
) -> Result<CargoMetadataGraph<'_>, String> {
    use crate::evidence::JsonValue;

    let JsonValue::Object(root) = parsed else {
        return Err("invalid-cargo-metadata-json".to_owned());
    };
    let Some(JsonValue::String(workspace_root)) = root.get("workspace_root") else {
        return Err("invalid-cargo-metadata-json".to_owned());
    };
    if workspace_root.is_empty() {
        return Err("invalid-cargo-metadata-json".to_owned());
    }
    let target_directory = match root.get("target_directory") {
        None => None,
        Some(JsonValue::String(dir)) if !dir.is_empty() => {
            Some(canonical_or_raw_path(Path::new(dir)))
        }
        Some(_) => return Err("invalid-cargo-metadata-json".to_owned()),
    };
    let Some(raw_workspace_members) = root.get("workspace_members") else {
        return Err("invalid-cargo-metadata-json".to_owned());
    };
    let member_list = parse_json_string_array(raw_workspace_members)?;
    if member_list.is_empty() {
        return Err("invalid-cargo-metadata-json".to_owned());
    }
    let mut workspace_members = BTreeSet::new();
    for member_id in member_list {
        if member_id.is_empty() || !workspace_members.insert(member_id) {
            return Err("invalid-cargo-metadata-json".to_owned());
        }
    }
    let Some(JsonValue::Array(raw_packages)) = root.get("packages") else {
        return Err("invalid-cargo-metadata-json".to_owned());
    };
    let mut packages = Vec::with_capacity(raw_packages.len());
    let mut package_ids = BTreeSet::new();
    for raw_pkg in raw_packages {
        let JsonValue::Object(pkg_obj) = raw_pkg else {
            return Err("invalid-cargo-metadata-json".to_owned());
        };
        let Some(JsonValue::String(id)) = pkg_obj.get("id") else {
            return Err("invalid-cargo-metadata-json".to_owned());
        };
        if id.is_empty() || !package_ids.insert(id.as_str()) {
            return Err("invalid-cargo-metadata-json".to_owned());
        }
        let Some(JsonValue::String(name)) = pkg_obj.get("name") else {
            return Err("invalid-cargo-metadata-json".to_owned());
        };
        if name.is_empty() {
            return Err("invalid-cargo-metadata-json".to_owned());
        }
        let source = match pkg_obj.get("source") {
            None | Some(JsonValue::Null) => None,
            Some(JsonValue::String(src)) if !src.is_empty() => Some(src.as_str()),
            _ => return Err("invalid-cargo-metadata-json".to_owned()),
        };
        let manifest_path = match pkg_obj.get("manifest_path") {
            None => None,
            Some(JsonValue::String(path)) if !path.is_empty() => Some(path.as_str()),
            _ => return Err("invalid-cargo-metadata-json".to_owned()),
        };
        let edition = match pkg_obj.get("edition") {
            None => None,
            Some(JsonValue::String(ed)) if !ed.is_empty() => Some(ed.as_str()),
            _ => return Err("invalid-cargo-metadata-json".to_owned()),
        };
        let Some(JsonValue::Object(raw_features)) = pkg_obj.get("features") else {
            return Err("invalid-cargo-metadata-json".to_owned());
        };
        let mut features = BTreeMap::new();
        for (feat_name, feat_targets) in raw_features {
            features.insert(feat_name.as_str(), parse_json_string_array(feat_targets)?);
        }
        let Some(JsonValue::Array(raw_deps)) = pkg_obj.get("dependencies") else {
            return Err("invalid-cargo-metadata-json".to_owned());
        };
        let mut dependencies = Vec::with_capacity(raw_deps.len());
        for raw_dep in raw_deps {
            let JsonValue::Object(dep_obj) = raw_dep else {
                return Err("invalid-cargo-metadata-json".to_owned());
            };
            let Some(JsonValue::String(dep_name)) = dep_obj.get("name") else {
                return Err("invalid-cargo-metadata-json".to_owned());
            };
            let rename = match dep_obj.get("rename") {
                None | Some(JsonValue::Null) => None,
                Some(JsonValue::String(r)) if !r.is_empty() => Some(r.as_str()),
                _ => return Err("invalid-cargo-metadata-json".to_owned()),
            };
            let kind = match dep_obj.get("kind") {
                None | Some(JsonValue::Null) => None,
                Some(JsonValue::String(k)) if !k.is_empty() => Some(k.as_str()),
                _ => return Err("invalid-cargo-metadata-json".to_owned()),
            };
            let dep_source = match dep_obj.get("source") {
                None | Some(JsonValue::Null) => None,
                Some(JsonValue::String(s)) if !s.is_empty() => Some(s.as_str()),
                _ => return Err("invalid-cargo-metadata-json".to_owned()),
            };
            let Some(raw_dep_features) = dep_obj.get("features") else {
                return Err("invalid-cargo-metadata-json".to_owned());
            };
            let uses_default_features = match dep_obj.get("uses_default_features") {
                None => true,
                Some(JsonValue::Bool(enabled)) => *enabled,
                _ => return Err("invalid-cargo-metadata-json".to_owned()),
            };
            let optional = match dep_obj.get("optional") {
                None => false,
                Some(JsonValue::Bool(is_opt)) => *is_opt,
                _ => return Err("invalid-cargo-metadata-json".to_owned()),
            };
            let path = match dep_obj.get("path") {
                None | Some(JsonValue::Null) => None,
                Some(JsonValue::String(p)) if !p.is_empty() => Some(p.as_str()),
                _ => return Err("invalid-cargo-metadata-json".to_owned()),
            };
            dependencies.push(MetadataDependency {
                name: dep_name.as_str(),
                rename,
                kind,
                source: dep_source,
                features: parse_json_string_array(raw_dep_features)?,
                uses_default_features,
                optional,
                path,
            });
        }
        let targets = match pkg_obj.get("targets") {
            None => None,
            Some(JsonValue::Array(raw_targets)) => {
                let mut parsed_targets = Vec::with_capacity(raw_targets.len());
                for raw_target in raw_targets {
                    let JsonValue::Object(target_obj) = raw_target else {
                        return Err("invalid-cargo-metadata-json".to_owned());
                    };
                    let Some(raw_kind) = target_obj.get("kind") else {
                        return Err("invalid-cargo-metadata-json".to_owned());
                    };
                    let kind = parse_json_string_array(raw_kind)?;
                    if kind.is_empty() {
                        return Err("invalid-cargo-metadata-json".to_owned());
                    }
                    let Some(JsonValue::String(src_path)) = target_obj.get("src_path") else {
                        return Err("invalid-cargo-metadata-json".to_owned());
                    };
                    if src_path.is_empty() {
                        return Err("invalid-cargo-metadata-json".to_owned());
                    }
                    let target_edition = match target_obj.get("edition") {
                        None => None,
                        Some(JsonValue::String(ed)) if !ed.is_empty() => Some(ed.as_str()),
                        _ => return Err("invalid-cargo-metadata-json".to_owned()),
                    };
                    parsed_targets.push(MetadataTarget {
                        kind,
                        src_path: src_path.as_str(),
                        edition: target_edition,
                    });
                }
                Some(parsed_targets)
            }
            Some(_) => return Err("invalid-cargo-metadata-json".to_owned()),
        };
        packages.push(MetadataPackage {
            id: id.as_str(),
            name: name.as_str(),
            source,
            manifest_path,
            edition,
            features,
            dependencies,
            targets,
        });
    }
    if !workspace_members
        .iter()
        .all(|member_id| package_ids.contains(member_id))
    {
        return Err("invalid-cargo-metadata-json".to_owned());
    }
    let Some(JsonValue::Object(resolve_obj)) = root.get("resolve") else {
        return Err("invalid-cargo-metadata-json".to_owned());
    };
    let Some(JsonValue::Array(raw_nodes)) = resolve_obj.get("nodes") else {
        return Err("invalid-cargo-metadata-json".to_owned());
    };
    let mut resolve_nodes = BTreeMap::new();
    for raw_node in raw_nodes {
        let JsonValue::Object(node_obj) = raw_node else {
            return Err("invalid-cargo-metadata-json".to_owned());
        };
        let Some(JsonValue::String(node_id)) = node_obj.get("id") else {
            return Err("invalid-cargo-metadata-json".to_owned());
        };
        if node_id.is_empty() || !package_ids.contains(node_id.as_str()) {
            return Err("invalid-cargo-metadata-json".to_owned());
        }
        let Some(raw_node_deps) = node_obj.get("dependencies") else {
            return Err("invalid-cargo-metadata-json".to_owned());
        };
        let node_deps = parse_json_string_array(raw_node_deps)?;
        if !node_deps.iter().all(|dep_id| package_ids.contains(dep_id)) {
            return Err("invalid-cargo-metadata-json".to_owned());
        }
        let parsed_node_deps = match node_obj.get("deps") {
            None => None,
            Some(JsonValue::Array(raw_deps)) => {
                let mut out = Vec::with_capacity(raw_deps.len());
                for raw_dep in raw_deps {
                    let JsonValue::Object(dep_obj) = raw_dep else {
                        return Err("invalid-cargo-metadata-json".to_owned());
                    };
                    let Some(JsonValue::String(dep_pkg)) = dep_obj.get("pkg") else {
                        return Err("invalid-cargo-metadata-json".to_owned());
                    };
                    if !package_ids.contains(dep_pkg.as_str()) {
                        return Err("invalid-cargo-metadata-json".to_owned());
                    }
                    let has_non_dev_kind = match dep_obj.get("dep_kinds") {
                        None => true,
                        Some(JsonValue::Array(kinds)) if kinds.is_empty() => true,
                        Some(JsonValue::Array(kinds)) => {
                            let mut non_dev = false;
                            for kind_entry in kinds {
                                let JsonValue::Object(kind_obj) = kind_entry else {
                                    return Err("invalid-cargo-metadata-json".to_owned());
                                };
                                match kind_obj.get("kind") {
                                    None | Some(JsonValue::Null) => {
                                        non_dev = true;
                                    }
                                    Some(JsonValue::String(k)) if !k.is_empty() => {
                                        if k != "dev" {
                                            non_dev = true;
                                        }
                                    }
                                    _ => return Err("invalid-cargo-metadata-json".to_owned()),
                                }
                            }
                            non_dev
                        }
                        Some(_) => return Err("invalid-cargo-metadata-json".to_owned()),
                    };
                    out.push(MetadataResolveDep {
                        pkg: dep_pkg.as_str(),
                        has_non_dev_kind,
                    });
                }
                Some(out)
            }
            Some(_) => return Err("invalid-cargo-metadata-json".to_owned()),
        };
        let Some(raw_node_features) = node_obj.get("features") else {
            return Err("invalid-cargo-metadata-json".to_owned());
        };
        let node_features = parse_json_string_array(raw_node_features)?;
        if resolve_nodes
            .insert(
                node_id.as_str(),
                MetadataResolveNode {
                    dependencies: node_deps,
                    deps: parsed_node_deps,
                    features: node_features,
                },
            )
            .is_some()
        {
            return Err("invalid-cargo-metadata-json".to_owned());
        }
    }
    Ok(CargoMetadataGraph {
        workspace_root: workspace_root.as_str(),
        target_directory,
        workspace_members,
        packages,
        resolve_nodes,
    })
}

pub(super) fn validate_custody_seal_metadata_boundary<'a>(
    graph: &'a CargoMetadataGraph<'a>,
) -> Result<
    (
        &'a MetadataPackage<'a>,
        BTreeMap<&'a str, std::path::PathBuf>,
    ),
    String,
> {
    let canonical_ws_root = canonical_or_raw_path(Path::new(graph.workspace_root));

    for pkg in &graph.packages {
        if !graph.workspace_members.contains(pkg.id) && pkg.source.is_none() {
            return Err("uninspected-custody-seal-external-path-package".to_owned());
        }
    }

    let mut member_dirs: BTreeMap<&'a str, std::path::PathBuf> = BTreeMap::new();
    let mut workspace_member_dir_set: BTreeSet<std::path::PathBuf> = BTreeSet::new();
    for pkg in &graph.packages {
        if !graph.workspace_members.contains(pkg.id) {
            continue;
        }
        let Some(manifest_path) = pkg.manifest_path else {
            return Err("missing-package-manifest-path".to_owned());
        };
        let Some(pkg_dir) = Path::new(manifest_path)
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
        else {
            return Err("invalid-package-manifest-path".to_owned());
        };
        let canonical_pkg_dir = canonical_or_raw_path(pkg_dir);
        if !canonical_pkg_dir.starts_with(&canonical_ws_root) {
            return Err("uninspected-custody-seal-external-path-package".to_owned());
        }
        workspace_member_dir_set.insert(canonical_pkg_dir.clone());
        member_dirs.insert(pkg.id, canonical_pkg_dir);
    }

    for pkg in &graph.packages {
        let Some(pkg_dir) = member_dirs.get(pkg.id) else {
            continue;
        };
        for dep in &pkg.dependencies {
            if let Some(raw_dep_path) = dep.path {
                let dep_path = Path::new(raw_dep_path);
                let resolved_dep = if dep_path.is_absolute() {
                    canonical_or_raw_path(dep_path)
                } else {
                    canonical_or_raw_path(&pkg_dir.join(dep_path))
                };
                if !workspace_member_dir_set.contains(&resolved_dep) {
                    return Err("uninspected-custody-seal-external-path-dependency".to_owned());
                }
            }
        }
    }

    let mut contracts_matches = graph
        .packages
        .iter()
        .filter(|pkg| pkg.name == CUSTODY_SEAL_GATE_CRATE);
    let Some(contracts_pkg) = contracts_matches.next() else {
        return Err("missing-munio-contracts-package".to_owned());
    };
    if contracts_matches.next().is_some() {
        return Err("duplicate-munio-contracts-package".to_owned());
    }
    if !graph.workspace_members.contains(contracts_pkg.id) {
        return Err("missing-munio-contracts-package".to_owned());
    }

    for (node_id, node) in &graph.resolve_nodes {
        if !graph.workspace_members.contains(node_id)
            && node.dependencies.contains(&contracts_pkg.id)
        {
            return Err("uninspected-custody-seal-external-contracts-dependent".to_owned());
        }
    }

    Ok((contracts_pkg, member_dirs))
}

fn dep_enables_gate(dep: &MetadataDependency<'_>, gate_features: &BTreeSet<(&str, &str)>) -> bool {
    dep.features
        .iter()
        .any(|feat| gate_features.contains(&(dep.name, *feat)))
        || (dep.uses_default_features && gate_features.contains(&(dep.name, "default")))
}

fn feature_target_enables_gate(
    pkg: &MetadataPackage<'_>,
    target: &str,
    gate_features: &BTreeSet<(&str, &str)>,
) -> bool {
    if let Some((lhs, rhs)) = target.split_once('/') {
        let conditional = lhs.ends_with('?');
        let dep_key = lhs.strip_suffix('?').unwrap_or(lhs);
        return pkg.dependencies.iter().any(|dep| {
            dep.rename.unwrap_or(dep.name) == dep_key
                && (gate_features.contains(&(dep.name, rhs))
                    || (!conditional && dep.optional && dep_enables_gate(dep, gate_features)))
        });
    }
    if let Some(dep_key) = target.strip_prefix("dep:") {
        return pkg.dependencies.iter().any(|dep| {
            dep.rename.unwrap_or(dep.name) == dep_key && dep_enables_gate(dep, gate_features)
        });
    }
    if gate_features.contains(&(pkg.name, target)) {
        return true;
    }
    pkg.dependencies.iter().any(|dep| {
        dep.optional
            && dep.rename.unwrap_or(dep.name) == target
            && dep_enables_gate(dep, gate_features)
    })
}

fn validate_custody_seal_gate_allowlist_with_mode(
    gates_toml: &str,
    cargo_metadata_json: &str,
    allow_direct_contracts_resolved_feature: bool,
) -> Result<(), String> {
    let allowed_crates = parse_custody_seal_gate_allowlist(gates_toml)?;
    let parsed = crate::evidence::parse_json_strict(cargo_metadata_json)
        .map_err(|_| "invalid-cargo-metadata-json".to_owned())?;
    let graph = parse_cargo_metadata_graph(&parsed)?;
    let (contracts_pkg, _member_dirs) = validate_custody_seal_metadata_boundary(&graph)?;
    if !contracts_pkg
        .features
        .contains_key(CUSTODY_SEAL_GATE_FEATURE)
    {
        return Err("missing-custody-seal-gate-feature".to_owned());
    }
    if contracts_pkg
        .targets
        .as_deref()
        .is_some_and(|targets| targets.iter().any(|t| t.kind.contains(&"custom-build")))
    {
        return Err("uninspected-custody-seal-build-script".to_owned());
    }

    let mut gate_features: BTreeSet<(&str, &str)> = BTreeSet::new();
    gate_features.insert((CUSTODY_SEAL_GATE_CRATE, CUSTODY_SEAL_GATE_FEATURE));
    let max_passes: usize = graph.packages.iter().map(|pkg| pkg.features.len()).sum();
    for _ in 0..max_passes {
        let mut changed = false;
        for pkg in &graph.packages {
            for (&feat_name, targets) in &pkg.features {
                if targets
                    .iter()
                    .any(|target| feature_target_enables_gate(pkg, target, &gate_features))
                    && gate_features.insert((pkg.name, feat_name))
                {
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }
    if gate_features.contains(&(CUSTODY_SEAL_GATE_CRATE, "default")) {
        return Err("custody-seal-gate-enabled-by-default".to_owned());
    }

    for pkg in &graph.packages {
        if pkg.id == contracts_pkg.id {
            continue;
        }
        let enables_gate = pkg
            .dependencies
            .iter()
            .any(|dep| dep_enables_gate(dep, &gate_features))
            || pkg
                .features
                .keys()
                .any(|feat_name| gate_features.contains(&(pkg.name, *feat_name)));
        if enables_gate
            && !(graph.workspace_members.contains(pkg.id) && allowed_crates.contains(pkg.name))
        {
            return Err("unauthorized-custody-seal-gate-enabler".to_owned());
        }
    }

    if !allow_direct_contracts_resolved_feature
        && let Some(contracts_node) = graph.resolve_nodes.get(contracts_pkg.id)
        && contracts_node
            .features
            .iter()
            .any(|feat| gate_features.contains(&(CUSTODY_SEAL_GATE_CRATE, *feat)))
    {
        let allowlisted_activates_in_resolve = graph.packages.iter().any(|pkg| {
            graph.workspace_members.contains(pkg.id)
                && allowed_crates.contains(pkg.name)
                && graph.resolve_nodes.get(pkg.id).is_some_and(|node| {
                    pkg.dependencies
                        .iter()
                        .any(|dep| !dep.optional && dep_enables_gate(dep, &gate_features))
                        || node
                            .features
                            .iter()
                            .any(|feat| gate_features.contains(&(pkg.name, *feat)))
                })
        });
        if !allowlisted_activates_in_resolve {
            return Err("unauthorized-custody-seal-gate-resolved-activation".to_owned());
        }
    }
    Ok(())
}

/// Enforce `[gates.custody_seal_gate].allowed_crates` against the full-resolution Cargo metadata
/// graph (`cargo metadata --format-version 1 --offline --locked`).
///
/// Rejects non-member local path packages (`source == null`), non-member dependents on
/// `munio-contracts`, and workspace path dependencies pointing outside `workspace_root` or into
/// excluded packages. Computes gate-enabling features to a fixed point across all resolved
/// packages and verifies active feature selections in `resolve.nodes[].features`.
pub(crate) fn validate_custody_seal_gate_allowlist(
    gates_toml: &str,
    cargo_metadata_json: &str,
) -> Result<(), String> {
    validate_custody_seal_gate_allowlist_with_mode(gates_toml, cargo_metadata_json, false)
}

/// Enforce `[gates.custody_seal_gate].allowed_crates` against the full-resolution `--all-features`
/// Cargo metadata graph (`cargo metadata --format-version 1 --all-features --offline --locked`).
///
/// Applies the same external-path boundary, static fixed-point, and non-allowlisted resolved
/// feature checks as [`validate_custody_seal_gate_allowlist`], permitting only `munio-contracts`'s
/// direct `custody-seal-gate` resolved activation under `--all-features`.
pub(crate) fn validate_custody_seal_gate_allowlist_all_features(
    gates_toml: &str,
    cargo_metadata_json: &str,
) -> Result<(), String> {
    validate_custody_seal_gate_allowlist_with_mode(gates_toml, cargo_metadata_json, true)
}

pub(super) fn canonical_or_raw_path(path: &Path) -> std::path::PathBuf {
    if let Ok(canon) = fs::canonicalize(path) {
        return canon;
    }
    let mut suffix = Vec::new();
    let mut current = path;
    while let Some(name) = current.file_name() {
        suffix.push(name.to_os_string());
        let Some(parent) = current.parent() else {
            break;
        };
        if parent.as_os_str().is_empty() {
            break;
        }
        if let Ok(mut canon) = fs::canonicalize(parent) {
            for component in suffix.into_iter().rev() {
                canon.push(component);
            }
            return canon;
        }
        current = parent;
    }
    normalize_lexical_path(path)
}

pub(super) fn normalize_lexical_path(path: &Path) -> std::path::PathBuf {
    use std::path::Component;
    let mut parts: Vec<Component<'_>> = Vec::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => match parts.last() {
                Some(Component::Normal(_)) => {
                    parts.pop();
                }
                Some(Component::RootDir | Component::Prefix(_)) => {}
                _ => parts.push(comp),
            },
            other => parts.push(other),
        }
    }
    let mut out = std::path::PathBuf::new();
    for part in parts {
        out.push(part.as_os_str());
    }
    out
}

pub(super) fn is_safe_in_package_rs_path(
    raw: &str,
    file_dir: Option<&Path>,
    cargo_target_dir: Option<&Path>,
) -> bool {
    if raw.is_empty()
        || raw.contains('\\')
        || raw.contains('\0')
        || raw.contains(':')
        || !raw.ends_with(".rs")
    {
        return false;
    }
    let mut last_segment = "";
    for segment in raw.split('/') {
        if segment.is_empty() || segment == ".." {
            return false;
        }
        last_segment = segment;
    }
    if last_segment.len() <= 3 {
        return false;
    }
    if let (Some(base_dir), Some(target_dir)) = (file_dir, cargo_target_dir) {
        let candidate = canonical_or_raw_path(&canonical_or_raw_path(base_dir).join(raw));
        if candidate.starts_with(target_dir) {
            return false;
        }
    }
    true
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RestrictedIdentMode {
    ForbidCustodySealAndInclude,
    ForbidIncludeOnly,
}

fn check_restricted_rust_ident(ident: &str, mode: RestrictedIdentMode) -> Result<(), String> {
    if mode == RestrictedIdentMode::ForbidCustodySealAndInclude
        && (ident == "ASSERTED_SEAL" || ident == "seal_with_assertion")
    {
        return Err("unauthorized-custody-seal-source-usage".to_owned());
    }
    if ident == "include" {
        return Err("uninspected-custody-seal-include-macro".to_owned());
    }
    Ok(())
}

/// Reject macro metavariable forms that can synthesize uninspected tokens, paths, attributes,
/// types, items, or dynamic macro invocations inside scanned workspace sources:
/// - `${ ... }` metavariable expressions (e.g. `${concat(...)}`) can synthesize restricted names.
/// - `$name!` invokes a macro whose name is supplied dynamically.
/// - Only non-raw `literal`, `lifetime`, `expr`, and `expr_2021` fragment specifiers
///   (`$x:literal`, `$x:lifetime`, `$x:expr`, `$x:expr_2021`) are allowed in declarative macro
///   definitions. Because Rust `expr`/`expr_2021` captures can only be interpolated as complete
///   opaque expression AST nodes (never split into partial identifiers, paths, attributes, or
///   macro names), and every call-site argument is lexed directly by this scanner (blocking
///   `ASSERTED_SEAL`, `seal_with_assertion`, and `include` in arguments, while `$` inside
///   attribute interiors fails closed), permitting `expr` and `expr_2021` preserves ergonomic
///   helper macros without weakening custody-seal enforcement. Every other fragment kind (`meta`,
///   `ident`, `path`, `tt`, `item`, `ty`, `pat`, `pat_param`, `stmt`, `block`, `vis`, raw
///   fragments, or unrecognized/missing fragments) fails closed.
fn check_macro_metavar_after_dollar(after_dollar: &str) -> Result<(), String> {
    match next_rust_token(after_dollar)? {
        Some((RustToken::Punct('{'), _)) => {
            Err("uninspected-custody-seal-macro-metavar".to_owned())
        }
        Some((RustToken::Ident { text, raw }, after_name)) => match next_rust_token(after_name)? {
            Some((RustToken::Punct('!'), _)) => {
                Err("uninspected-custody-seal-macro-metavar".to_owned())
            }
            Some((RustToken::Punct(':'), after_colon)) => {
                if !raw && text == "crate" && after_colon.starts_with(':') {
                    Ok(())
                } else {
                    match next_rust_token(after_colon)? {
                        Some((
                            RustToken::Ident {
                                text: "literal" | "lifetime" | "expr" | "expr_2021",
                                raw: false,
                            },
                            _,
                        )) => Ok(()),
                        _ => Err("uninspected-custody-seal-macro-metavar".to_owned()),
                    }
                }
            }
            _ => Ok(()),
        },
        _ => Ok(()),
    }
}

fn validate_rust_attribute_interior<'a>(
    mut rest: &'a str,
    file_dir: Option<&Path>,
    cargo_target_dir: Option<&Path>,
    mode: RestrictedIdentMode,
) -> Result<&'a str, String> {
    let mut bracket_depth: usize = 1;
    let mut expect_key = true;
    loop {
        let Some((tok, next_rest)) = next_rust_token(rest)? else {
            return Err("uninspected-custody-seal-path-attribute".to_owned());
        };
        match tok {
            RustToken::Punct('[') => {
                bracket_depth = bracket_depth.saturating_add(1);
                expect_key = true;
                rest = next_rest;
            }
            RustToken::Punct(']') => {
                bracket_depth -= 1;
                rest = next_rest;
                if bracket_depth == 0 {
                    return Ok(rest);
                }
                expect_key = false;
            }
            RustToken::Punct('(' | ',') => {
                expect_key = true;
                rest = next_rest;
            }
            RustToken::Punct('$') => {
                return Err("uninspected-custody-seal-path-attribute".to_owned());
            }
            RustToken::Ident { text: ident, .. } => {
                check_restricted_rust_ident(ident, mode)?;
                if expect_key
                    && ident == "path"
                    && let Some((RustToken::Punct('='), after_eq)) = next_rust_token(next_rest)?
                {
                    let rhs = skip_rust_ws_and_comments(after_eq);
                    if rhs.as_bytes().first().is_some_and(|b| !b.is_ascii()) {
                        return Err("uninspected-non-ascii-rust-token".to_owned());
                    }
                    match parse_plain_rust_string_literal(rhs) {
                        Some((path_val, after_lit))
                            if is_safe_in_package_rs_path(path_val, file_dir, cargo_target_dir) =>
                        {
                            expect_key = false;
                            rest = after_lit;
                            continue;
                        }
                        _ => return Err("uninspected-custody-seal-path-attribute".to_owned()),
                    }
                }
                expect_key = false;
                rest = next_rest;
            }
            RustToken::Lifetime | RustToken::Literal | RustToken::Punct(_) => {
                expect_key = false;
                rest = next_rest;
            }
        }
    }
}

fn validate_rust_precise_capture_use(
    mut rest: &str,
    mode: RestrictedIdentMode,
) -> Result<&str, String> {
    while let Some((tok, next_rest)) = next_rust_token(rest)? {
        rest = next_rest;
        match tok {
            RustToken::Punct('>') => return Ok(rest),
            RustToken::Ident { text: ident, .. } => check_restricted_rust_ident(ident, mode)?,
            RustToken::Lifetime | RustToken::Punct(',') => {}
            RustToken::Literal | RustToken::Punct(_) => {
                return Err("uninspected-custody-seal-use-syntax".to_owned());
            }
        }
    }
    Err("uninspected-custody-seal-use-syntax".to_owned())
}

fn validate_rust_use_declaration(
    mut rest: &str,
    is_pub: bool,
    mode: RestrictedIdentMode,
) -> Result<&str, String> {
    let mut saw_star = false;
    let mut super_glob_state: u8 = 0;
    let mut brace_depth: usize = 0;
    while let Some((tok, next_rest)) = next_rust_token(rest)? {
        rest = next_rest;
        match tok {
            RustToken::Punct(';') if brace_depth == 0 => {
                if saw_star && (is_pub || super_glob_state != 3) {
                    return Err("uninspected-custody-seal-glob-import".to_owned());
                }
                return Ok(rest);
            }
            RustToken::Punct('{') => {
                brace_depth = brace_depth.saturating_add(1);
                super_glob_state = u8::MAX;
            }
            RustToken::Punct('}') if brace_depth > 0 => {
                brace_depth -= 1;
            }
            RustToken::Punct(',') if brace_depth > 0 => {}
            RustToken::Punct('$') => {
                check_macro_metavar_after_dollar(next_rest)?;
                super_glob_state = u8::MAX;
            }
            RustToken::Ident { text: ident, raw } => {
                check_restricted_rust_ident(ident, mode)?;
                super_glob_state = if super_glob_state == 0 && !raw && ident == "super" {
                    1
                } else {
                    u8::MAX
                };
            }
            RustToken::Punct(':') => {
                let Some(after_second_colon) = next_rest.strip_prefix(':') else {
                    return Err("uninspected-custody-seal-use-syntax".to_owned());
                };
                rest = after_second_colon;
                super_glob_state = if super_glob_state == 1 { 2 } else { u8::MAX };
            }
            RustToken::Punct('*') => {
                saw_star = true;
                super_glob_state = if super_glob_state == 2 { 3 } else { u8::MAX };
            }
            RustToken::Lifetime | RustToken::Literal | RustToken::Punct(_) => {
                return Err("uninspected-custody-seal-use-syntax".to_owned());
            }
        }
    }
    Err("uninspected-custody-seal-use-syntax".to_owned())
}

pub(super) fn validate_rust_source_with_mode(
    source: &str,
    file_dir: Option<&Path>,
    cargo_target_dir: Option<&Path>,
    mode: RestrictedIdentMode,
) -> Result<(), String> {
    let mut rest = strip_rust_bom_and_shebang(source);
    let mut prev_was_pub = false;
    let mut pub_vis_paren_depth: usize = 0;
    while let Some((tok, next_rest)) = next_rust_token(rest)? {
        match tok {
            RustToken::Punct('#') => {
                prev_was_pub = false;
                pub_vis_paren_depth = 0;
                if let Some((first_after, after_first)) = next_rust_token(next_rest)? {
                    if first_after == RustToken::Punct('[') {
                        rest = validate_rust_attribute_interior(
                            after_first,
                            file_dir,
                            cargo_target_dir,
                            mode,
                        )?;
                        continue;
                    }
                    if first_after == RustToken::Punct('!')
                        && let Some((RustToken::Punct('['), after_bracket)) =
                            next_rust_token(after_first)?
                    {
                        rest = validate_rust_attribute_interior(
                            after_bracket,
                            file_dir,
                            cargo_target_dir,
                            mode,
                        )?;
                        continue;
                    }
                }
                rest = next_rest;
            }
            RustToken::Punct('$') => {
                prev_was_pub = false;
                pub_vis_paren_depth = 0;
                check_macro_metavar_after_dollar(next_rest)?;
                rest = next_rest;
            }
            RustToken::Ident { text: ident, raw } => {
                check_restricted_rust_ident(ident, mode)?;
                if !raw && ident == "pub" && pub_vis_paren_depth == 0 {
                    prev_was_pub = true;
                    rest = next_rest;
                    continue;
                }
                if !raw && ident == "use" && pub_vis_paren_depth == 0 {
                    let is_pub = prev_was_pub;
                    prev_was_pub = false;
                    if !is_pub
                        && let Some((RustToken::Punct('<'), after_lt)) = next_rust_token(next_rest)?
                    {
                        rest = validate_rust_precise_capture_use(after_lt, mode)?;
                    } else {
                        rest = validate_rust_use_declaration(next_rest, is_pub, mode)?;
                    }
                    continue;
                }
                if pub_vis_paren_depth == 0 {
                    prev_was_pub = false;
                }
                rest = next_rest;
            }
            RustToken::Punct('(') if prev_was_pub => {
                pub_vis_paren_depth = pub_vis_paren_depth.saturating_add(1);
                rest = next_rest;
            }
            RustToken::Punct(')') if pub_vis_paren_depth > 0 => {
                pub_vis_paren_depth -= 1;
                rest = next_rest;
            }
            RustToken::Lifetime | RustToken::Literal | RustToken::Punct(_) => {
                if pub_vis_paren_depth == 0 {
                    prev_was_pub = false;
                }
                rest = next_rest;
            }
        }
    }
    Ok(())
}

fn validate_rust_source_custody_seal_in_dir(
    source: &str,
    file_dir: Option<&Path>,
    cargo_target_dir: Option<&Path>,
) -> Result<(), String> {
    validate_rust_source_with_mode(
        source,
        file_dir,
        cargo_target_dir,
        RestrictedIdentMode::ForbidCustodySealAndInclude,
    )
}

/// Inspect Rust source code for unauthorized custody-seal construction references and uninspected
/// compiler source-inclusion mechanisms.
///
/// Strips optional leading UTF-8 BOM and `rustc`-compatible `#!` shebang lines (preserving `#![...]`
/// inner attributes across Rust `Pattern_White_Space` and non-doc comments), enforces pure-ASCII
/// Rust tokens outside comments and string/character literals (failing closed on any non-ASCII
/// token outside comments or literals), uses raw-identifier keyword dispatch, and fails closed on:
/// - unquoted, uncommented identifier references to `ASSERTED_SEAL` or `seal_with_assertion`
///   (including `r#` raw identifiers),
/// - standalone `include` identifiers (blocking direct, qualified, aliased, grouped, or
///   re-exported `include!` bindings while keeping `include_str!` and `include_bytes!` distinct),
/// - glob imports other than private `use super::*;`, malformed `use` declarations, and malformed
///   precise-capture `use<..>` bounds,
/// - declarative-macro metavariable invocations (`$m!`), `${...}` metavariable expressions, and
///   fragment specifiers outside non-raw `literal`/`lifetime`/`expr`/`expr_2021`, and
/// - `#[path = ...]` / `#![path = ...]` / `#[cfg_attr(..., path = ...)]` module-path redirections
///   outside the scanned package `.rs` set or containing attribute-position `$` metavariables.
///
/// External macro providers are governed separately via
/// `[gates.custody_seal_gate].allowed_external_macro_providers` and
/// [`validate_custody_seal_external_macro_providers`]. Comments and string literals — including
/// rustdoc fenced documentation examples (`doctest`s, test-only snippets not compiled into
/// production artifacts) and `include_str!` documentation files — are intentionally outside this
/// workspace source-usage scanner boundary.
#[cfg(test)]
pub(crate) fn validate_rust_source_custody_seal(source: &str) -> Result<(), String> {
    validate_rust_source_custody_seal_in_dir(source, None, None)
}

fn is_target_src_inside_package_dir(
    pkg_dir: &Path,
    src_path: &Path,
    cargo_target_dir: Option<&Path>,
) -> bool {
    if src_path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return false;
    }
    let canonical_pkg = canonical_or_raw_path(pkg_dir);
    let canonical_src = canonical_or_raw_path(src_path);
    if !canonical_src.starts_with(&canonical_pkg) {
        return false;
    }
    if let Some(target_dir) = cargo_target_dir
        && canonical_src.starts_with(canonical_or_raw_path(target_dir))
    {
        return false;
    }
    src_path.extension().and_then(|ext| ext.to_str()) == Some("rs")
}

fn is_supported_custody_seal_edition(edition: &str) -> bool {
    matches!(edition, "2021" | "2024")
}

pub(super) fn validate_package_editions_for_scanner(
    pkg: &MetadataPackage<'_>,
) -> Result<(), String> {
    if !pkg.edition.is_some_and(is_supported_custody_seal_edition) {
        return Err("unsupported-custody-seal-edition".to_owned());
    }
    let Some(targets) = pkg.targets.as_deref() else {
        return Err("missing-package-targets".to_owned());
    };
    if targets.is_empty() {
        return Err("missing-package-targets".to_owned());
    }
    for target in targets {
        if !target
            .edition
            .is_some_and(is_supported_custody_seal_edition)
        {
            return Err("unsupported-custody-seal-edition".to_owned());
        }
    }
    Ok(())
}

fn validate_package_targets_for_custody_seal(
    pkg: &MetadataPackage<'_>,
    pkg_dir: &Path,
    cargo_target_dir: Option<&Path>,
) -> Result<(), String> {
    validate_package_editions_for_scanner(pkg)?;
    let Some(targets) = pkg.targets.as_deref() else {
        return Err("missing-package-targets".to_owned());
    };
    for target in targets {
        if target.kind.contains(&"custom-build") {
            return Err("uninspected-custody-seal-build-script".to_owned());
        }
        if target.kind.contains(&"proc-macro") {
            return Err("uninspected-custody-seal-proc-macro".to_owned());
        }
        let src_path = Path::new(target.src_path);
        if !is_target_src_inside_package_dir(pkg_dir, src_path, cargo_target_dir) {
            return Err("uninspected-custody-seal-target-path".to_owned());
        }
        if let (Some(target_dir), Some(src_parent)) = (cargo_target_dir, src_path.parent()) {
            let canonical_parent = canonical_or_raw_path(src_parent);
            if target_dir.starts_with(&canonical_parent) {
                return Err("uninspected-custody-seal-target-overlap".to_owned());
            }
        }
    }
    if pkg_dir.join("build.rs").exists() {
        return Err("uninspected-custody-seal-build-script".to_owned());
    }
    Ok(())
}

#[derive(Debug, Clone, Copy)]
pub(super) struct CustodySealSourceBudget {
    max_file_bytes: usize,
    remaining_aggregate_bytes: usize,
}

impl CustodySealSourceBudget {
    pub(super) const fn default_limits() -> Self {
        Self {
            max_file_bytes: crate::hygiene::MAX_HYGIENE_FILE_BYTES,
            remaining_aggregate_bytes: crate::hygiene::MAX_HYGIENE_AGGREGATE_BYTES,
        }
    }
}

pub(super) fn read_custody_seal_source_bounded(
    path: &Path,
    budget: &mut CustodySealSourceBudget,
) -> Result<String, String> {
    let read_cap = budget.max_file_bytes.min(budget.remaining_aggregate_bytes);
    let bytes = crate::hygiene::read_file_bounded(path, read_cap).map_err(|err| {
        if err == "oversized-hygiene-input" {
            if budget.remaining_aggregate_bytes < budget.max_file_bytes {
                "oversized-custody-seal-source-aggregate".to_owned()
            } else {
                "oversized-custody-seal-source-file".to_owned()
            }
        } else {
            "unreadable-custody-seal-source-file".to_owned()
        }
    })?;
    budget.remaining_aggregate_bytes = budget.remaining_aggregate_bytes.saturating_sub(bytes.len());
    String::from_utf8(bytes).map_err(|_| "unreadable-custody-seal-source-file".to_owned())
}

pub(super) fn classify_rust_source_extension(path: &Path) -> Result<bool, String> {
    match path.extension().and_then(|ext| ext.to_str()) {
        Some("rs") => Ok(true),
        Some(ext) if ext.eq_ignore_ascii_case("rs") => {
            Err("non-canonical-rust-source-extension".to_owned())
        }
        _ => Ok(false),
    }
}

fn scan_crate_dir_for_custody_seal_usage(
    dir: &Path,
    cargo_target_dir: Option<&Path>,
    budget: &mut CustodySealSourceBudget,
) -> Result<(), String> {
    let entries = fs::read_dir(dir).map_err(|_| "unreadable-custody-seal-source-dir".to_owned())?;
    for entry in entries {
        let entry = entry.map_err(|_| "unreadable-custody-seal-source-dir".to_owned())?;
        let file_type = entry
            .file_type()
            .map_err(|_| "unreadable-custody-seal-source-dir".to_owned())?;
        let path = entry.path();
        if file_type.is_symlink() {
            return Err("symlink-in-custody-seal-source-scan".to_owned());
        }
        if file_type.is_dir() {
            if let Some(target_dir) = cargo_target_dir
                && canonical_or_raw_path(&path) == target_dir
            {
                continue;
            }
            scan_crate_dir_for_custody_seal_usage(&path, cargo_target_dir, budget)?;
        } else if file_type.is_file() && classify_rust_source_extension(&path)? {
            let content = read_custody_seal_source_bounded(&path, budget)?;
            validate_rust_source_custody_seal_in_dir(&content, Some(dir), cargo_target_dir)?;
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProtectionAttrKind {
    ExactCfgTest,
    ExactCfgGate,
    Doc,
    DocCfgAttr,
    SafeDerive,
    OtherCfg,
    Other,
}

#[derive(Debug, Clone, Copy)]
struct ProtectionItemAttrs {
    has_cfg_test: bool,
    has_cfg_gate: bool,
    has_other_cfg: bool,
    all_struct_safe: bool,
}

impl ProtectionItemAttrs {
    const fn new() -> Self {
        Self {
            has_cfg_test: false,
            has_cfg_gate: false,
            has_other_cfg: false,
            all_struct_safe: true,
        }
    }

    fn record(&mut self, kind: ProtectionAttrKind) {
        match kind {
            ProtectionAttrKind::ExactCfgTest => {
                self.has_cfg_test = true;
                self.all_struct_safe = false;
            }
            ProtectionAttrKind::ExactCfgGate => {
                self.has_cfg_gate = true;
                self.all_struct_safe = false;
            }
            ProtectionAttrKind::Doc | ProtectionAttrKind::SafeDerive => {}
            ProtectionAttrKind::DocCfgAttr => {
                self.has_other_cfg = true;
            }
            ProtectionAttrKind::OtherCfg => {
                self.has_other_cfg = true;
                self.all_struct_safe = false;
            }
            ProtectionAttrKind::Other => {
                self.all_struct_safe = false;
            }
        }
    }

    const fn is_exact_cfg_test(self) -> bool {
        self.has_cfg_test && !self.has_cfg_gate && !self.has_other_cfg
    }

    const fn is_exact_cfg_gate(self) -> bool {
        self.has_cfg_gate && !self.has_cfg_test && !self.has_other_cfg
    }
}

fn is_safe_asserted_seal_derive(ident: &str) -> bool {
    matches!(
        ident,
        "Debug" | "Clone" | "Copy" | "PartialEq" | "Eq" | "Hash" | "PartialOrd" | "Ord"
    )
}

fn classify_cfg_attr_inner(after_lparen: &str) -> Result<ProtectionAttrKind, String> {
    // Check `#[cfg_attr(<cond>, doc = <literal>)]`: find the first top-level comma inside `(...)`.
    let mut rest = after_lparen;
    let mut paren_depth: usize = 1;
    let mut after_comma = None;
    while let Some((tok, next_rest)) = next_rust_token(rest)? {
        rest = next_rest;
        match tok {
            RustToken::Punct('(') => paren_depth = paren_depth.saturating_add(1),
            RustToken::Punct(')') => {
                paren_depth -= 1;
                if paren_depth == 0 {
                    break;
                }
            }
            RustToken::Punct(',') if paren_depth == 1 => {
                after_comma = Some(rest);
                break;
            }
            _ => {}
        }
    }
    let Some(payload) = after_comma else {
        return Ok(ProtectionAttrKind::OtherCfg);
    };
    let Some((
        RustToken::Ident {
            text: "doc",
            raw: false,
        },
        after_doc,
    )) = next_rust_token(payload)?
    else {
        return Ok(ProtectionAttrKind::OtherCfg);
    };
    let Some((RustToken::Punct('='), after_eq)) = next_rust_token(after_doc)? else {
        return Ok(ProtectionAttrKind::OtherCfg);
    };
    let Some((RustToken::Literal, after_lit)) = next_rust_token(after_eq)? else {
        return Ok(ProtectionAttrKind::OtherCfg);
    };
    let Some((RustToken::Punct(')'), _)) = next_rust_token(after_lit)? else {
        return Ok(ProtectionAttrKind::OtherCfg);
    };
    Ok(ProtectionAttrKind::DocCfgAttr)
}

fn classify_protection_attr_slice(inner: &str) -> Result<ProtectionAttrKind, String> {
    let Some((RustToken::Ident { text, raw: false }, after_name)) = next_rust_token(inner)? else {
        return Ok(ProtectionAttrKind::Other);
    };
    match text {
        "doc" => match next_rust_token(after_name)? {
            Some((RustToken::Punct('='), after_eq)) => {
                if let Some((_, after_lit)) =
                    parse_plain_rust_string_literal(skip_rust_ws_and_comments(after_eq))
                    && next_rust_token(after_lit)?.is_none()
                {
                    return Ok(ProtectionAttrKind::Doc);
                }
                Ok(ProtectionAttrKind::Other)
            }
            Some((RustToken::Punct('('), after_lp)) => {
                let after_rp = skip_balanced_rust_group(after_lp, '(', ')')?;
                if next_rust_token(after_rp)?.is_none() {
                    Ok(ProtectionAttrKind::Doc)
                } else {
                    Ok(ProtectionAttrKind::Other)
                }
            }
            _ => Ok(ProtectionAttrKind::Other),
        },
        "cfg" => {
            let Some((RustToken::Punct('('), after_lp)) = next_rust_token(after_name)? else {
                return Ok(ProtectionAttrKind::OtherCfg);
            };
            match next_rust_token(after_lp)? {
                Some((
                    RustToken::Ident {
                        text: "test",
                        raw: false,
                    },
                    after_test,
                )) => {
                    if let Some((RustToken::Punct(')'), after_rp)) = next_rust_token(after_test)?
                        && next_rust_token(after_rp)?.is_none()
                    {
                        return Ok(ProtectionAttrKind::ExactCfgTest);
                    }
                    Ok(ProtectionAttrKind::OtherCfg)
                }
                Some((
                    RustToken::Ident {
                        text: "feature",
                        raw: false,
                    },
                    after_feat,
                )) => {
                    if let Some((RustToken::Punct('='), after_eq)) = next_rust_token(after_feat)?
                        && let Some((val, after_lit)) =
                            parse_plain_rust_string_literal(skip_rust_ws_and_comments(after_eq))
                        && val == CUSTODY_SEAL_GATE_FEATURE
                        && let Some((RustToken::Punct(')'), after_rp)) = next_rust_token(after_lit)?
                        && next_rust_token(after_rp)?.is_none()
                    {
                        return Ok(ProtectionAttrKind::ExactCfgGate);
                    }
                    Ok(ProtectionAttrKind::OtherCfg)
                }
                _ => Ok(ProtectionAttrKind::OtherCfg),
            }
        }
        "cfg_attr" => {
            let Some((RustToken::Punct('('), after_lp)) = next_rust_token(after_name)? else {
                return Ok(ProtectionAttrKind::OtherCfg);
            };
            classify_cfg_attr_inner(after_lp)
        }
        "derive" => {
            let Some((RustToken::Punct('('), mut rest)) = next_rust_token(after_name)? else {
                return Ok(ProtectionAttrKind::Other);
            };
            let mut expect_ident = true;
            let mut saw_ident = false;
            while let Some((tok, next_rest)) = next_rust_token(rest)? {
                rest = next_rest;
                match tok {
                    RustToken::Punct(')') => {
                        return if saw_ident && next_rust_token(rest)?.is_none() {
                            Ok(ProtectionAttrKind::SafeDerive)
                        } else {
                            Ok(ProtectionAttrKind::Other)
                        };
                    }
                    RustToken::Ident {
                        text: trait_name,
                        raw: false,
                    } if expect_ident && is_safe_asserted_seal_derive(trait_name) => {
                        saw_ident = true;
                        expect_ident = false;
                    }
                    RustToken::Punct(',') if !expect_ident => {
                        expect_ident = true;
                    }
                    _ => return Ok(ProtectionAttrKind::Other),
                }
            }
            Ok(ProtectionAttrKind::Other)
        }
        _ => Ok(ProtectionAttrKind::Other),
    }
}

fn parse_protection_outer_attr(
    after_open_bracket: &str,
) -> Result<(ProtectionAttrKind, &str), String> {
    let after_close = skip_balanced_rust_group(after_open_bracket, '[', ']')?;
    let consumed = after_open_bracket.len() - after_close.len();
    let inner = &after_open_bracket[..consumed - 1];
    let kind = classify_protection_attr_slice(inner)?;
    Ok((kind, after_close))
}

fn skip_cfg_test_item(mut rest: &str) -> Result<&str, String> {
    let mut saw_eq = false;
    let mut stack: Vec<char> = Vec::new();
    while let Some((tok, next_rest)) = next_rust_token(rest)? {
        let at_top = stack.is_empty();
        match tok {
            RustToken::Ident {
                text: "pub",
                raw: false,
            } => {
                return Err("unauthorized-contracts-custody-seal-test-visibility".to_owned());
            }
            RustToken::Ident {
                text: "mod",
                raw: false,
            } => {
                if let Some((RustToken::Ident { .. }, after_name)) = next_rust_token(next_rest)?
                    && let Some((RustToken::Punct(';'), _)) = next_rust_token(after_name)?
                {
                    return Err("unauthorized-contracts-custody-seal-submodule".to_owned());
                }
                rest = next_rest;
            }
            RustToken::Punct('=') if at_top => {
                saw_eq = true;
                rest = next_rest;
            }
            RustToken::Punct('(') => {
                stack.push(')');
                rest = next_rest;
            }
            RustToken::Punct('[') => {
                stack.push(']');
                rest = next_rest;
            }
            RustToken::Punct('{') => {
                stack.push('}');
                rest = next_rest;
            }
            RustToken::Punct(close @ (')' | ']' | '}')) => {
                if stack.pop() != Some(close) {
                    return Err("invalid-contracts-custody-seal-definition".to_owned());
                }
                rest = next_rest;
                if close == '}' && stack.is_empty() && !saw_eq {
                    return Ok(rest);
                }
            }
            RustToken::Punct(';') if at_top => {
                return Ok(next_rest);
            }
            _ => rest = next_rest,
        }
    }
    Err("invalid-contracts-custody-seal-definition".to_owned())
}

fn check_protection_item_tokens(
    mut rest: &str,
    stop_at_semi_only: bool,
    in_asserted_seal_any_impl: bool,
    forbid_type_ident: bool,
) -> Result<&str, String> {
    let mut brace_depth: usize = 0;
    let mut in_alias_decl = forbid_type_ident;
    let mut in_return_type = false;
    let mut prev_was_minus = false;
    while let Some((tok, next_rest)) = next_rust_token(rest)? {
        let current_is_minus = tok == RustToken::Punct('-');
        match tok {
            RustToken::Ident { text: ident, raw } => {
                if ident == "ASSERTED_SEAL" || ident == "seal_with_assertion" || ident == "_private"
                {
                    return Err("unauthorized-contracts-custody-seal-construction".to_owned());
                }
                if !raw
                    && (ident == "type"
                        || (ident == "use"
                            && !matches!(
                                next_rust_token(next_rest)?,
                                Some((RustToken::Punct('<'), _))
                            )))
                {
                    in_alias_decl = true;
                }
                if in_alias_decl && ident == "AssertedCustodySeal" {
                    return Err("unauthorized-contracts-custody-seal-construction".to_owned());
                }
                if (ident == "AssertedCustodySeal"
                    || (in_asserted_seal_any_impl && ident == "Self"))
                    && let Some((RustToken::Punct(ch @ ('{' | '(')), _)) =
                        next_rust_token(next_rest)?
                    && !(ch == '{' && in_return_type)
                {
                    return Err("unauthorized-contracts-custody-seal-construction".to_owned());
                }
                rest = next_rest;
            }
            RustToken::Punct('{') => {
                in_return_type = false;
                brace_depth = brace_depth.saturating_add(1);
                rest = next_rest;
            }
            RustToken::Punct('}') => {
                in_return_type = false;
                if brace_depth == 0 {
                    return Err("invalid-contracts-custody-seal-definition".to_owned());
                }
                brace_depth -= 1;
                rest = next_rest;
                if brace_depth == 0 && !stop_at_semi_only {
                    return Ok(rest);
                }
            }
            RustToken::Punct(';') => {
                in_return_type = false;
                in_alias_decl = false;
                if brace_depth == 0 {
                    return Ok(next_rest);
                }
                rest = next_rest;
            }
            RustToken::Punct('>') if prev_was_minus => {
                in_return_type = true;
                rest = next_rest;
            }
            RustToken::Punct('=') => {
                in_return_type = false;
                rest = next_rest;
            }
            RustToken::Lifetime | RustToken::Literal | RustToken::Punct(_) => {
                rest = next_rest;
            }
        }
        prev_was_minus = current_is_minus;
    }
    Err("invalid-contracts-custody-seal-definition".to_owned())
}

#[derive(Debug, Default)]
struct ProtectionDefCounts {
    struct_defs: usize,
    asserted_seal_consts: usize,
    seal_fn_defs: usize,
}

/// Parse the `AssertedCustodySeal { ... }` body explicitly and require the single unconditional
/// private unit marker field `_private: ()`, allowing only `#[doc ...]` outer attributes on the
/// field so conditional attributes cannot remove the privacy barrier and banning `_private`
/// outside this struct and `ASSERTED_SEAL` blocks alias-based construction across the crate.
fn validate_asserted_seal_struct_body(mut rest: &str) -> Result<&str, String> {
    // Allow zero or more outer `#[doc ...]` attributes on the single private marker field.
    loop {
        let Some((tok, next_rest)) = next_rust_token(rest)? else {
            return Err("invalid-contracts-custody-seal-definition".to_owned());
        };
        match tok {
            RustToken::Punct('#') => {
                let Some((RustToken::Punct('['), after_bracket)) = next_rust_token(next_rest)?
                else {
                    return Err("unauthorized-contracts-custody-seal-struct".to_owned());
                };
                let (kind, after_attr) = parse_protection_outer_attr(after_bracket)?;
                if kind != ProtectionAttrKind::Doc {
                    return Err("unauthorized-contracts-custody-seal-struct".to_owned());
                }
                rest = after_attr;
            }
            RustToken::Ident {
                text: "_private",
                raw: false,
            } => {
                rest = next_rest;
                break;
            }
            _ => return Err("unauthorized-contracts-custody-seal-struct".to_owned()),
        }
    }
    let Some((tok, after_colon)) = next_rust_token(rest)? else {
        return Err("invalid-contracts-custody-seal-definition".to_owned());
    };
    if tok != RustToken::Punct(':') {
        return Err("unauthorized-contracts-custody-seal-struct".to_owned());
    }
    let Some((tok, after_lp)) = next_rust_token(after_colon)? else {
        return Err("invalid-contracts-custody-seal-definition".to_owned());
    };
    if tok != RustToken::Punct('(') {
        return Err("unauthorized-contracts-custody-seal-struct".to_owned());
    }
    let Some((tok, after_rp)) = next_rust_token(after_lp)? else {
        return Err("invalid-contracts-custody-seal-definition".to_owned());
    };
    if tok != RustToken::Punct(')') {
        return Err("unauthorized-contracts-custody-seal-struct".to_owned());
    }
    match next_rust_token(after_rp)? {
        Some((RustToken::Punct('}'), after_rbrace)) => Ok(after_rbrace),
        Some((RustToken::Punct(','), after_comma)) => match next_rust_token(after_comma)? {
            Some((RustToken::Punct('}'), after_rbrace)) => Ok(after_rbrace),
            None => Err("invalid-contracts-custody-seal-definition".to_owned()),
            Some(_) => Err("unauthorized-contracts-custody-seal-struct".to_owned()),
        },
        None => Err("invalid-contracts-custody-seal-definition".to_owned()),
        Some(_) => Err("unauthorized-contracts-custody-seal-struct".to_owned()),
    }
}

/// Require the single gated `ASSERTED_SEAL` constant to have the exact literal initializer
/// `: (Self | AssertedCustodySeal) = (Self | AssertedCustodySeal) { _private: () [,] };`
/// so no helper items or side-channel expressions can be embedded inside its initializer.
fn validate_asserted_seal_const_initializer(after_name: &str) -> Result<&str, String> {
    fn expect_punct(input: &str, expected: char) -> Result<&str, String> {
        match next_rust_token(input)? {
            Some((RustToken::Punct(ch), next)) if ch == expected => Ok(next),
            None => Err("invalid-contracts-custody-seal-definition".to_owned()),
            Some(_) => Err("unauthorized-contracts-custody-seal-construction".to_owned()),
        }
    }
    fn expect_seal_type(input: &str) -> Result<&str, String> {
        match next_rust_token(input)? {
            Some((
                RustToken::Ident {
                    text: "Self" | "AssertedCustodySeal",
                    raw: false,
                },
                next,
            )) => Ok(next),
            None => Err("invalid-contracts-custody-seal-definition".to_owned()),
            Some(_) => Err("unauthorized-contracts-custody-seal-construction".to_owned()),
        }
    }
    let rest = expect_punct(after_name, ':')?;
    let rest = expect_seal_type(rest)?;
    let rest = expect_punct(rest, '=')?;
    let rest = expect_seal_type(rest)?;
    let rest = expect_punct(rest, '{')?;
    let rest = match next_rust_token(rest)? {
        Some((
            RustToken::Ident {
                text: "_private",
                raw: false,
            },
            next,
        )) => next,
        None => return Err("invalid-contracts-custody-seal-definition".to_owned()),
        Some(_) => return Err("unauthorized-contracts-custody-seal-construction".to_owned()),
    };
    let rest = expect_punct(rest, ':')?;
    let rest = expect_punct(rest, '(')?;
    let rest = expect_punct(rest, ')')?;
    let rest = match next_rust_token(rest)? {
        Some((RustToken::Punct('}'), next)) => next,
        Some((RustToken::Punct(','), after_comma)) => expect_punct(after_comma, '}')?,
        None => return Err("invalid-contracts-custody-seal-definition".to_owned()),
        Some(_) => return Err("unauthorized-contracts-custody-seal-construction".to_owned()),
    };
    expect_punct(rest, ';')
}

fn scan_protection_scope<'a>(
    mut rest: &'a str,
    stop_at_rbrace: bool,
    in_asserted_seal_inherent_impl: bool,
    in_asserted_seal_any_impl: bool,
    counts: &mut ProtectionDefCounts,
) -> Result<&'a str, String> {
    let mut attrs = ProtectionItemAttrs::new();
    let mut is_plain_pub = false;
    let mut has_any_pub = false;
    while let Some((tok, next_rest)) = next_rust_token(rest)? {
        match tok {
            RustToken::Punct('}') if stop_at_rbrace => return Ok(next_rest),
            RustToken::Punct('#') => match next_rust_token(next_rest)? {
                Some((RustToken::Punct('['), after_bracket)) => {
                    let (kind, after_attr) = parse_protection_outer_attr(after_bracket)?;
                    attrs.record(kind);
                    rest = after_attr;
                }
                Some((RustToken::Punct('!'), after_bang)) => {
                    let Some((RustToken::Punct('['), after_bracket)) = next_rust_token(after_bang)?
                    else {
                        return Err("invalid-contracts-custody-seal-definition".to_owned());
                    };
                    rest = skip_balanced_rust_group(after_bracket, '[', ']')?;
                    attrs = ProtectionItemAttrs::new();
                    is_plain_pub = false;
                    has_any_pub = false;
                }
                _ => return Err("invalid-contracts-custody-seal-definition".to_owned()),
            },
            RustToken::Ident {
                text: "pub",
                raw: false,
            } => {
                has_any_pub = true;
                if let Some((RustToken::Punct('('), after_lp)) = next_rust_token(next_rest)? {
                    is_plain_pub = false;
                    rest = skip_balanced_rust_group(after_lp, '(', ')')?;
                } else {
                    is_plain_pub = true;
                    rest = next_rest;
                }
            }
            RustToken::Ident {
                text: "async" | "unsafe" | "default",
                raw: false,
            } => {
                rest = next_rest;
            }
            RustToken::Ident {
                text: "extern",
                raw: false,
            } => {
                if let Some((RustToken::Literal, after_abi)) = next_rust_token(next_rest)? {
                    rest = after_abi;
                } else {
                    rest = next_rest;
                }
            }
            RustToken::Ident {
                text:
                    keyword @ ("mod" | "struct" | "impl" | "const" | "fn" | "use" | "type" | "enum"
                    | "trait" | "static"),
                raw: false,
            } => {
                let item_attrs = attrs;
                let item_pub = is_plain_pub;
                let item_has_pub = has_any_pub;
                attrs = ProtectionItemAttrs::new();
                is_plain_pub = false;
                has_any_pub = false;

                if item_attrs.is_exact_cfg_test() {
                    if item_has_pub {
                        return Err(
                            "unauthorized-contracts-custody-seal-test-visibility".to_owned()
                        );
                    }
                    rest = skip_cfg_test_item(rest)?;
                    continue;
                }

                match keyword {
                    "mod" => {
                        let Some((RustToken::Ident { .. }, after_name)) =
                            next_rust_token(next_rest)?
                        else {
                            return Err("invalid-contracts-custody-seal-definition".to_owned());
                        };
                        match next_rust_token(after_name)? {
                            Some((RustToken::Punct('{'), after_brace)) => {
                                rest =
                                    scan_protection_scope(after_brace, true, false, false, counts)?;
                            }
                            _ => {
                                return Err(
                                    "unauthorized-contracts-custody-seal-submodule".to_owned()
                                );
                            }
                        }
                    }
                    "struct" => {
                        let Some((RustToken::Ident { text: name, .. }, after_name)) =
                            next_rust_token(next_rest)?
                        else {
                            return Err("invalid-contracts-custody-seal-definition".to_owned());
                        };
                        if name == "AssertedCustodySeal" {
                            if !item_attrs.all_struct_safe {
                                return Err("unauthorized-contracts-custody-seal-struct".to_owned());
                            }
                            let Some((RustToken::Punct('{'), after_brace)) =
                                next_rust_token(after_name)?
                            else {
                                return Err("unauthorized-contracts-custody-seal-struct".to_owned());
                            };
                            counts.struct_defs += 1;
                            rest = validate_asserted_seal_struct_body(after_brace)?;
                        } else {
                            rest = check_protection_item_tokens(
                                after_name,
                                false,
                                in_asserted_seal_any_impl,
                                false,
                            )?;
                        }
                    }
                    "impl" => {
                        let mut header_rest = next_rest;
                        let mut mentions_asserted_seal = false;
                        let mut is_trait_impl = false;
                        let after_brace = loop {
                            let Some((htok, hnext)) = next_rust_token(header_rest)? else {
                                return Err("invalid-contracts-custody-seal-definition".to_owned());
                            };
                            match htok {
                                RustToken::Punct('{') => break hnext,
                                RustToken::Ident { text: ident, raw } => {
                                    if ident == "ASSERTED_SEAL"
                                        || ident == "seal_with_assertion"
                                        || ident == "_private"
                                    {
                                        return Err(
                                            "unauthorized-contracts-custody-seal-construction"
                                                .to_owned(),
                                        );
                                    }
                                    if ident == "AssertedCustodySeal" {
                                        mentions_asserted_seal = true;
                                    }
                                    if !raw && ident == "for" {
                                        is_trait_impl = true;
                                    }
                                    header_rest = hnext;
                                }
                                _ => header_rest = hnext,
                            }
                        };
                        rest = scan_protection_scope(
                            after_brace,
                            true,
                            mentions_asserted_seal && !is_trait_impl,
                            mentions_asserted_seal,
                            counts,
                        )?;
                    }
                    "const" => {
                        if let Some((
                            RustToken::Ident {
                                text: "fn",
                                raw: false,
                            },
                            after_fn,
                        )) = next_rust_token(next_rest)?
                        {
                            let Some((RustToken::Ident { text: fn_name, .. }, after_name)) =
                                next_rust_token(after_fn)?
                            else {
                                return Err("invalid-contracts-custody-seal-definition".to_owned());
                            };
                            if fn_name == "ASSERTED_SEAL" {
                                return Err(
                                    "unauthorized-contracts-custody-seal-construction".to_owned()
                                );
                            }
                            if fn_name == "seal_with_assertion" {
                                if in_asserted_seal_any_impl {
                                    return Err("unauthorized-contracts-custody-seal-construction"
                                        .to_owned());
                                }
                                counts.seal_fn_defs += 1;
                            }
                            rest = check_protection_item_tokens(
                                after_name,
                                false,
                                in_asserted_seal_any_impl,
                                false,
                            )?;
                        } else {
                            let Some((
                                RustToken::Ident {
                                    text: const_name, ..
                                },
                                after_name,
                            )) = next_rust_token(next_rest)?
                            else {
                                return Err("invalid-contracts-custody-seal-definition".to_owned());
                            };
                            if const_name == "ASSERTED_SEAL" {
                                if !in_asserted_seal_inherent_impl
                                    || !item_pub
                                    || !item_attrs.is_exact_cfg_gate()
                                {
                                    return Err("unauthorized-contracts-custody-seal-construction"
                                        .to_owned());
                                }
                                counts.asserted_seal_consts += 1;
                                rest = validate_asserted_seal_const_initializer(after_name)?;
                            } else {
                                rest = check_protection_item_tokens(
                                    after_name,
                                    true,
                                    in_asserted_seal_any_impl,
                                    false,
                                )?;
                            }
                        }
                    }
                    "fn" => {
                        let Some((RustToken::Ident { text: fn_name, .. }, after_name)) =
                            next_rust_token(next_rest)?
                        else {
                            return Err("invalid-contracts-custody-seal-definition".to_owned());
                        };
                        if fn_name == "ASSERTED_SEAL" {
                            return Err(
                                "unauthorized-contracts-custody-seal-construction".to_owned()
                            );
                        }
                        if fn_name == "seal_with_assertion" {
                            if in_asserted_seal_any_impl {
                                return Err(
                                    "unauthorized-contracts-custody-seal-construction".to_owned()
                                );
                            }
                            counts.seal_fn_defs += 1;
                        }
                        rest = check_protection_item_tokens(
                            after_name,
                            false,
                            in_asserted_seal_any_impl,
                            false,
                        )?;
                    }
                    "use" | "type" => {
                        rest = check_protection_item_tokens(
                            next_rest,
                            true,
                            in_asserted_seal_any_impl,
                            true,
                        )?;
                    }
                    "static" => {
                        rest = check_protection_item_tokens(
                            next_rest,
                            true,
                            in_asserted_seal_any_impl,
                            false,
                        )?;
                    }
                    _ => {
                        rest = check_protection_item_tokens(
                            next_rest,
                            false,
                            in_asserted_seal_any_impl,
                            false,
                        )?;
                    }
                }
            }
            _ => {
                return Err("invalid-contracts-custody-seal-definition".to_owned());
            }
        }
    }
    if stop_at_rbrace {
        Err("invalid-contracts-custody-seal-definition".to_owned())
    } else {
        Ok(rest)
    }
}

fn validate_contracts_non_protection_source(
    source: &str,
    file_dir: Option<&Path>,
    cargo_target_dir: Option<&Path>,
) -> Result<(), String> {
    validate_rust_source_custody_seal_in_dir(source, file_dir, cargo_target_dir)?;
    let mut rest = strip_rust_bom_and_shebang(source);
    let mut in_type_decl = false;
    let mut in_return_type = false;
    let mut prev_was_minus = false;
    while let Some((tok, next_rest)) = next_rust_token(rest)? {
        let current_is_minus = tok == RustToken::Punct('-');
        match tok {
            RustToken::Ident { text: ident, raw } => {
                if ident == "_private" {
                    return Err("unauthorized-contracts-custody-seal-construction".to_owned());
                }
                if !raw && ident == "type" {
                    in_type_decl = true;
                }
                if ident == "AssertedCustodySeal" {
                    if in_type_decl {
                        return Err("unauthorized-contracts-custody-seal-construction".to_owned());
                    }
                    match next_rust_token(next_rest)? {
                        Some((
                            RustToken::Ident {
                                text: "as",
                                raw: false,
                            },
                            _,
                        )) => {
                            return Err(
                                "unauthorized-contracts-custody-seal-construction".to_owned()
                            );
                        }
                        Some((RustToken::Punct(ch @ ('{' | '(')), _))
                            if !(ch == '{' && in_return_type) =>
                        {
                            return Err(
                                "unauthorized-contracts-custody-seal-construction".to_owned()
                            );
                        }
                        _ => {}
                    }
                }
                rest = next_rest;
            }
            RustToken::Punct(';') => {
                in_type_decl = false;
                in_return_type = false;
                rest = next_rest;
            }
            RustToken::Punct('>') if prev_was_minus => {
                in_return_type = true;
                rest = next_rest;
            }
            RustToken::Punct('{' | '}' | '=') => {
                in_return_type = false;
                rest = next_rest;
            }
            RustToken::Lifetime | RustToken::Literal | RustToken::Punct(_) => {
                rest = next_rest;
            }
        }
        prev_was_minus = current_is_minus;
    }
    Ok(())
}

fn validate_contracts_protection_source(
    source: &str,
    file_dir: Option<&Path>,
    cargo_target_dir: Option<&Path>,
) -> Result<(), String> {
    validate_rust_source_with_mode(
        source,
        file_dir,
        cargo_target_dir,
        RestrictedIdentMode::ForbidIncludeOnly,
    )?;
    let body = strip_rust_bom_and_shebang(source);
    let mut counts = ProtectionDefCounts::default();
    let _ = scan_protection_scope(body, false, false, false, &mut counts)?;
    if counts.struct_defs != 1 || counts.asserted_seal_consts != 1 || counts.seal_fn_defs != 1 {
        return Err("invalid-contracts-custody-seal-definition".to_owned());
    }
    Ok(())
}

fn scan_contracts_src_dir_for_custody_seal_integrity(
    dir: &Path,
    canonical_protection_rs: &Path,
    cargo_target_dir: Option<&Path>,
    budget: &mut CustodySealSourceBudget,
    saw_protection_rs: &mut bool,
) -> Result<(), String> {
    let entries = fs::read_dir(dir).map_err(|_| "unreadable-custody-seal-source-dir".to_owned())?;
    for entry in entries {
        let entry = entry.map_err(|_| "unreadable-custody-seal-source-dir".to_owned())?;
        let file_type = entry
            .file_type()
            .map_err(|_| "unreadable-custody-seal-source-dir".to_owned())?;
        let path = entry.path();
        if file_type.is_symlink() {
            return Err("symlink-in-custody-seal-source-scan".to_owned());
        }
        if file_type.is_dir() {
            if let Some(target_dir) = cargo_target_dir
                && canonical_or_raw_path(&path) == target_dir
            {
                continue;
            }
            scan_contracts_src_dir_for_custody_seal_integrity(
                &path,
                canonical_protection_rs,
                cargo_target_dir,
                budget,
                saw_protection_rs,
            )?;
        } else if file_type.is_file() && classify_rust_source_extension(&path)? {
            let content = read_custody_seal_source_bounded(&path, budget)?;
            if canonical_or_raw_path(&path) == canonical_protection_rs {
                *saw_protection_rs = true;
                validate_contracts_protection_source(&content, Some(dir), cargo_target_dir)?;
            } else {
                validate_contracts_non_protection_source(&content, Some(dir), cargo_target_dir)?;
            }
        }
    }
    Ok(())
}

fn scan_contracts_package_for_custody_seal_integrity(
    contracts_dir: &Path,
    cargo_target_dir: Option<&Path>,
    budget: &mut CustodySealSourceBudget,
) -> Result<(), String> {
    let contracts_src_dir = contracts_dir.join("src");
    let canonical_protection_rs = canonical_or_raw_path(&contracts_src_dir.join("protection.rs"));
    let mut saw_protection_rs = false;
    let entries =
        fs::read_dir(contracts_dir).map_err(|_| "unreadable-custody-seal-source-dir".to_owned())?;
    for entry in entries {
        let entry = entry.map_err(|_| "unreadable-custody-seal-source-dir".to_owned())?;
        let file_type = entry
            .file_type()
            .map_err(|_| "unreadable-custody-seal-source-dir".to_owned())?;
        let path = entry.path();
        if file_type.is_symlink() {
            return Err("symlink-in-custody-seal-source-scan".to_owned());
        }
        if file_type.is_dir() {
            if entry.file_name() == "src" {
                scan_contracts_src_dir_for_custody_seal_integrity(
                    &path,
                    &canonical_protection_rs,
                    cargo_target_dir,
                    budget,
                    &mut saw_protection_rs,
                )?;
                continue;
            }
            if let Some(target_dir) = cargo_target_dir
                && canonical_or_raw_path(&path) == target_dir
            {
                continue;
            }
            scan_crate_dir_for_custody_seal_usage(&path, cargo_target_dir, budget)?;
        } else if file_type.is_file() && classify_rust_source_extension(&path)? {
            let content = read_custody_seal_source_bounded(&path, budget)?;
            validate_rust_source_custody_seal_in_dir(
                &content,
                Some(contracts_dir),
                cargo_target_dir,
            )?;
        }
    }
    if !saw_protection_rs {
        return Err("missing-custody-seal-protection-source".to_owned());
    }
    Ok(())
}

fn validate_contracts_package_for_custody_seal(
    contracts_pkg: &MetadataPackage<'_>,
    contracts_dir: &Path,
    cargo_target_dir: Option<&Path>,
    budget: &mut CustodySealSourceBudget,
) -> Result<(), String> {
    validate_package_targets_for_custody_seal(contracts_pkg, contracts_dir, cargo_target_dir)?;
    let contracts_src_dir = canonical_or_raw_path(&contracts_dir.join("src"));
    let targets = contracts_pkg
        .targets
        .as_deref()
        .ok_or_else(|| "missing-package-targets".to_owned())?;
    for target in targets {
        let src_path = Path::new(target.src_path);
        if target.kind.as_slice() == ["lib"] {
            if !canonical_or_raw_path(src_path).starts_with(&contracts_src_dir) {
                return Err("uninspected-custody-seal-contracts-target".to_owned());
            }
        } else if target.kind.as_slice() == ["test"] {
            if fs::symlink_metadata(src_path)
                .map_err(|_| "unreadable-custody-seal-source-file".to_owned())?
                .file_type()
                .is_symlink()
            {
                return Err("symlink-in-custody-seal-source-scan".to_owned());
            }
            let content = read_custody_seal_source_bounded(src_path, budget)?;
            validate_rust_source_custody_seal_in_dir(
                &content,
                src_path.parent(),
                cargo_target_dir,
            )?;
        } else {
            return Err("uninspected-custody-seal-contracts-target".to_owned());
        }
    }
    scan_contracts_package_for_custody_seal_integrity(contracts_dir, cargo_target_dir, budget)
}

fn is_supported_external_custody_seal_edition(edition: &str) -> bool {
    matches!(edition, "2018" | "2021" | "2024")
}

fn is_external_library_target_kind(kind: &str) -> bool {
    matches!(kind, "lib" | "rlib" | "dylib" | "cdylib" | "staticlib")
}

fn is_known_external_non_macro_target_kind(kind: &str) -> bool {
    is_external_library_target_kind(kind)
        || matches!(kind, "custom-build" | "bin" | "example" | "test" | "bench")
}

fn is_safe_external_rs_path(raw: &str, file_dir: Option<&Path>, scan_root: Option<&Path>) -> bool {
    if raw.is_empty()
        || raw.contains('\\')
        || raw.contains('\0')
        || raw.contains(':')
        || !raw.ends_with(".rs")
    {
        return false;
    }
    let mut last_segment = "";
    for segment in raw.split('/') {
        if segment.is_empty() {
            return false;
        }
        last_segment = segment;
    }
    if last_segment.len() <= 3 {
        return false;
    }
    match (file_dir, scan_root) {
        (Some(base_dir), Some(root_dir)) => {
            let canonical_root = canonical_or_raw_path(root_dir);
            let candidate = canonical_or_raw_path(&canonical_or_raw_path(base_dir).join(raw));
            candidate.starts_with(&canonical_root)
        }
        _ => !raw.split('/').any(|segment| segment == ".."),
    }
}

fn check_external_restricted_ident(ident: &str, raw: bool) -> Result<(), String> {
    if ident == "macro_export" || ident == "include" || (!raw && ident == "macro") {
        return Err("unreviewed-custody-seal-external-macro-provider".to_owned());
    }
    Ok(())
}

fn check_external_macro_metavar_after_dollar(
    after_dollar: &str,
    in_attribute: bool,
    edition_2021_plus: bool,
) -> Result<(), String> {
    match next_rust_token_for_edition(after_dollar, edition_2021_plus)? {
        Some((RustToken::Punct('{'), _)) => {
            Err("unreviewed-custody-seal-external-macro-provider".to_owned())
        }
        Some((RustToken::Ident { .. }, after_name)) => {
            match next_rust_token_for_edition(after_name, edition_2021_plus)? {
                Some((RustToken::Punct('!'), _)) => {
                    Err("unreviewed-custody-seal-external-macro-provider".to_owned())
                }
                Some((RustToken::Punct('='), _)) if in_attribute => {
                    Err("uninspected-custody-seal-path-attribute".to_owned())
                }
                _ => Ok(()),
            }
        }
        _ => Ok(()),
    }
}

fn validate_external_rust_attribute_interior<'a>(
    mut rest: &'a str,
    file_dir: Option<&Path>,
    scan_root: Option<&Path>,
    edition_2021_plus: bool,
) -> Result<&'a str, String> {
    let mut bracket_depth: usize = 1;
    let mut expect_key = true;
    loop {
        let Some((tok, next_rest)) = next_rust_token_for_edition(rest, edition_2021_plus)? else {
            return Err("uninspected-custody-seal-path-attribute".to_owned());
        };
        match tok {
            RustToken::Punct('[') => {
                bracket_depth = bracket_depth.saturating_add(1);
                expect_key = true;
                rest = next_rest;
            }
            RustToken::Punct(']') => {
                bracket_depth -= 1;
                rest = next_rest;
                if bracket_depth == 0 {
                    return Ok(rest);
                }
                expect_key = false;
            }
            RustToken::Punct('(' | ',') => {
                expect_key = true;
                rest = next_rest;
            }
            RustToken::Punct('$') => {
                check_external_macro_metavar_after_dollar(next_rest, true, edition_2021_plus)?;
                expect_key = false;
                rest = next_rest;
            }
            RustToken::Ident { text: ident, raw } => {
                check_external_restricted_ident(ident, raw)?;
                if expect_key
                    && ident == "path"
                    && let Some((RustToken::Punct('='), after_eq)) =
                        next_rust_token_for_edition(next_rest, edition_2021_plus)?
                {
                    let rhs = skip_rust_ws_and_comments(after_eq);
                    if rhs.as_bytes().first().is_some_and(|b| !b.is_ascii()) {
                        return Err("uninspected-non-ascii-rust-token".to_owned());
                    }
                    match parse_plain_rust_string_literal(rhs) {
                        Some((path_val, after_lit))
                            if is_safe_external_rs_path(path_val, file_dir, scan_root) =>
                        {
                            expect_key = false;
                            rest = after_lit;
                            continue;
                        }
                        _ => return Err("uninspected-custody-seal-path-attribute".to_owned()),
                    }
                }
                expect_key = false;
                rest = next_rest;
            }
            RustToken::Lifetime | RustToken::Literal | RustToken::Punct(_) => {
                expect_key = false;
                rest = next_rest;
            }
        }
    }
}

fn validate_external_rust_source_no_macro_export(
    source: &str,
    file_dir: Option<&Path>,
    scan_root: Option<&Path>,
    edition_2021_plus: bool,
) -> Result<(), String> {
    let mut rest = strip_rust_bom_and_shebang(source);
    while let Some((tok, next_rest)) = next_rust_token_for_edition(rest, edition_2021_plus)? {
        match tok {
            RustToken::Punct('#') => {
                if let Some((first_after, after_first)) =
                    next_rust_token_for_edition(next_rest, edition_2021_plus)?
                {
                    if first_after == RustToken::Punct('[') {
                        rest = validate_external_rust_attribute_interior(
                            after_first,
                            file_dir,
                            scan_root,
                            edition_2021_plus,
                        )?;
                        continue;
                    }
                    if first_after == RustToken::Punct('!')
                        && let Some((RustToken::Punct('['), after_bracket)) =
                            next_rust_token_for_edition(after_first, edition_2021_plus)?
                    {
                        rest = validate_external_rust_attribute_interior(
                            after_bracket,
                            file_dir,
                            scan_root,
                            edition_2021_plus,
                        )?;
                        continue;
                    }
                }
                rest = next_rest;
            }
            RustToken::Punct('$') => {
                check_external_macro_metavar_after_dollar(next_rest, false, edition_2021_plus)?;
                rest = next_rest;
            }
            RustToken::Ident { text: ident, raw } => {
                check_external_restricted_ident(ident, raw)?;
                rest = next_rest;
            }
            RustToken::Lifetime | RustToken::Literal | RustToken::Punct(_) => {
                rest = next_rest;
            }
        }
    }
    Ok(())
}

fn scan_external_crate_dir_for_macro_exports(
    dir: &Path,
    scan_root: &Path,
    edition_2021_plus: bool,
    budget: &mut CustodySealSourceBudget,
) -> Result<(), String> {
    let entries = fs::read_dir(dir).map_err(|_| "unreadable-custody-seal-source-dir".to_owned())?;
    for entry in entries {
        let entry = entry.map_err(|_| "unreadable-custody-seal-source-dir".to_owned())?;
        let file_type = entry
            .file_type()
            .map_err(|_| "unreadable-custody-seal-source-dir".to_owned())?;
        let path = entry.path();
        if file_type.is_symlink() {
            return Err("symlink-in-custody-seal-source-scan".to_owned());
        }
        if file_type.is_dir() {
            scan_external_crate_dir_for_macro_exports(&path, scan_root, edition_2021_plus, budget)?;
        } else if file_type.is_file() && classify_rust_source_extension(&path)? {
            let content = read_custody_seal_source_bounded(&path, budget)?;
            validate_external_rust_source_no_macro_export(
                &content,
                Some(dir),
                Some(scan_root),
                edition_2021_plus,
            )?;
        }
    }
    Ok(())
}

fn collect_reachable_external_packages<'a>(
    graph: &'a CargoMetadataGraph<'a>,
) -> Result<Vec<&'a MetadataPackage<'a>>, String> {
    let mut visited: BTreeSet<&'a str> = BTreeSet::new();
    let mut stack: Vec<&'a str> = Vec::new();
    for &member_id in &graph.workspace_members {
        if visited.insert(member_id) {
            stack.push(member_id);
        }
    }
    while let Some(pkg_id) = stack.pop() {
        let Some(node) = graph.resolve_nodes.get(pkg_id) else {
            return Err("missing-custody-seal-resolve-node".to_owned());
        };
        for &dep_id in &node.dependencies {
            if visited.insert(dep_id) {
                stack.push(dep_id);
            }
        }
        if let Some(deps) = &node.deps {
            for dep in deps {
                if visited.insert(dep.pkg) {
                    stack.push(dep.pkg);
                }
            }
        }
    }
    Ok(graph
        .packages
        .iter()
        .filter(|pkg| visited.contains(pkg.id) && !graph.workspace_members.contains(pkg.id))
        .collect())
}

fn validate_external_macro_providers_graph(
    graph: &CargoMetadataGraph<'_>,
    allowed_external_macro_providers: &BTreeSet<String>,
    budget: &mut CustodySealSourceBudget,
) -> Result<(), String> {
    for pkg in &graph.packages {
        if graph.workspace_members.contains(pkg.id)
            && allowed_external_macro_providers.contains(pkg.name)
        {
            return Err("invalid-custody-seal-external-macro-provider-allowlist".to_owned());
        }
    }
    let external_pkgs = collect_reachable_external_packages(graph)?;
    let cargo_target_dir = graph.target_directory.as_deref();
    for pkg in external_pkgs {
        if allowed_external_macro_providers.contains(pkg.name) {
            continue;
        }
        if !pkg
            .edition
            .is_some_and(is_supported_external_custody_seal_edition)
        {
            return Err("unsupported-custody-seal-edition".to_owned());
        }
        let Some(manifest_path) = pkg.manifest_path else {
            return Err("missing-package-manifest-path".to_owned());
        };
        let Some(pkg_dir) = Path::new(manifest_path)
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
        else {
            return Err("invalid-package-manifest-path".to_owned());
        };
        let canonical_pkg_dir = canonical_or_raw_path(pkg_dir);
        let Some(targets) = pkg.targets.as_deref() else {
            return Err("missing-package-targets".to_owned());
        };
        if targets.is_empty() {
            return Err("missing-package-targets".to_owned());
        }
        let mut scan_roots: BTreeSet<(std::path::PathBuf, bool)> = BTreeSet::new();
        for target in targets {
            if target.kind.contains(&"proc-macro") {
                return Err("unreviewed-custody-seal-external-macro-provider".to_owned());
            }
            if !target
                .kind
                .iter()
                .all(|kind| is_known_external_non_macro_target_kind(kind))
            {
                return Err("uninspected-custody-seal-external-target".to_owned());
            }
            if !target
                .kind
                .iter()
                .any(|kind| is_external_library_target_kind(kind))
            {
                continue;
            }
            let Some(target_edition) = target
                .edition
                .filter(|ed| is_supported_external_custody_seal_edition(ed))
            else {
                return Err("unsupported-custody-seal-edition".to_owned());
            };
            let src_path = Path::new(target.src_path);
            if !is_target_src_inside_package_dir(&canonical_pkg_dir, src_path, cargo_target_dir) {
                return Err("uninspected-custody-seal-target-path".to_owned());
            }
            if fs::symlink_metadata(src_path)
                .map_err(|_| "unreadable-custody-seal-source-file".to_owned())?
                .file_type()
                .is_symlink()
            {
                return Err("symlink-in-custody-seal-source-scan".to_owned());
            }
            let src_parent = src_path.parent().unwrap_or(&canonical_pkg_dir);
            if fs::symlink_metadata(src_parent)
                .map_err(|_| "unreadable-custody-seal-source-dir".to_owned())?
                .file_type()
                .is_symlink()
            {
                return Err("symlink-in-custody-seal-source-scan".to_owned());
            }
            let canonical_parent = canonical_or_raw_path(src_parent);
            if let Some(target_dir) = cargo_target_dir
                && target_dir.starts_with(&canonical_parent)
            {
                return Err("uninspected-custody-seal-target-overlap".to_owned());
            }
            scan_roots.insert((canonical_parent, target_edition != "2018"));
        }
        if scan_roots.is_empty() {
            return Err("uninspected-custody-seal-external-target".to_owned());
        }
        for (scan_root, edition_2021_plus) in scan_roots {
            scan_external_crate_dir_for_macro_exports(
                &scan_root,
                &scan_root,
                edition_2021_plus,
                budget,
            )?;
        }
    }
    Ok(())
}

/// Enforce `[gates.custody_seal_gate].allowed_external_macro_providers` against the
/// full-resolution Cargo metadata graph (`cargo metadata --format-version 1 --all-features
/// --offline --locked`).
///
/// Enforces the workspace metadata boundary (`source == null` external path packages and
/// out-of-workspace path dependencies fail closed), rejects workspace member names listed in
/// `allowed_external_macro_providers`, traverses every direct and transitive external dependency
/// reachable from workspace members via `resolve.nodes`, admits explicitly reviewed external macro
/// providers, and scans every unlisted external dependency's library targets under bounded
/// per-file and aggregate byte limits to fail closed on unreviewed `proc-macro` targets,
/// `#[macro_export]`, Macros 2.0 `macro`, `include!`, `${...}` metavariable expressions, `$m!`
/// dynamic macro invocations, escaping or metavariable-key `#[path = ...]` redirections,
/// unsupported editions (outside `2018`/`2021`/`2024`), symlinks, non-ASCII tokens, or unknown
/// Cargo target kinds.
pub(crate) fn validate_custody_seal_external_macro_providers(
    gates_toml: &str,
    cargo_metadata_json: &str,
) -> Result<(), String> {
    validate_custody_seal_external_macro_providers_with_budget(
        gates_toml,
        cargo_metadata_json,
        CustodySealSourceBudget::default_limits(),
    )
}

fn validate_custody_seal_external_macro_providers_with_budget(
    gates_toml: &str,
    cargo_metadata_json: &str,
    mut budget: CustodySealSourceBudget,
) -> Result<(), String> {
    let allowed_external_macro_providers = parse_custody_seal_external_macro_providers(gates_toml)?;
    let parsed = crate::evidence::parse_json_strict(cargo_metadata_json)
        .map_err(|_| "invalid-cargo-metadata-json".to_owned())?;
    let graph = parse_cargo_metadata_graph(&parsed)?;
    let _ = validate_custody_seal_metadata_boundary(&graph)?;
    validate_external_macro_providers_graph(&graph, &allowed_external_macro_providers, &mut budget)
}

/// Enforce workspace source-usage restriction for custody seal construction alongside
/// [`validate_custody_seal_gate_allowlist`] and [`validate_custody_seal_external_macro_providers`].
///
/// Consumes full-resolution `cargo metadata --format-version 1 --offline --locked`, enforces
/// supported Edition 2021+ (`2021` or `2024`) on every scanned workspace package and target so the
/// lexical scanner's Edition 2021+ prefix tokenization matches `rustc`, rejects non-member local
/// path packages (`source == null`), non-member dependents on `munio-contracts`, path dependencies
/// outside the workspace root or into excluded packages, and `custom-build` / `proc-macro` /
/// non-library (`bin`, `example`, `bench`, etc.) / out-of-package targets on `munio-contracts`
/// itself (while scanning `munio-contracts` integration `"test"` targets and non-`src` Rust
/// sources), scans every workspace member outside `munio-contracts` and
/// `[gates.custody_seal_gate].allowed_crates` under bounded per-file and aggregate byte limits
/// (`MAX_HYGIENE_FILE_BYTES` and `MAX_HYGIENE_AGGREGATE_BYTES`), and governs every reachable
/// direct and transitive external dependency against
/// `[gates.custody_seal_gate].allowed_external_macro_providers` (admitting reviewed external macro
/// providers and failing closed on unreviewed external macro exports or `proc-macro` targets).
/// Comments and string literals — including rustdoc fenced examples (`doctest`s, test-only
/// snippets not compiled into production artifacts), `include_str!` documentation files, and
/// rustdoc flag channels (`RUSTDOCFLAGS`, `CARGO_ENCODED_RUSTDOCFLAGS`,
/// `CARGO_BUILD_RUSTDOCFLAGS`, and Cargo `build.rustdocflags` / `target.<triple>.rustdocflags`
/// config keys) — remain intentionally outside this workspace source-usage scanner boundary.
pub(crate) fn validate_custody_seal_source_usage(
    gates_toml: &str,
    cargo_metadata_json: &str,
) -> Result<(), String> {
    validate_custody_seal_source_usage_with_budget(
        gates_toml,
        cargo_metadata_json,
        CustodySealSourceBudget::default_limits(),
    )
}

fn validate_custody_seal_source_usage_with_budget(
    gates_toml: &str,
    cargo_metadata_json: &str,
    mut budget: CustodySealSourceBudget,
) -> Result<(), String> {
    let allowed_crates = parse_custody_seal_gate_allowlist(gates_toml)?;
    let allowed_external_macro_providers = parse_custody_seal_external_macro_providers(gates_toml)?;
    let parsed = crate::evidence::parse_json_strict(cargo_metadata_json)
        .map_err(|_| "invalid-cargo-metadata-json".to_owned())?;
    let graph = parse_cargo_metadata_graph(&parsed)?;
    let (contracts_pkg, member_dirs) = validate_custody_seal_metadata_boundary(&graph)?;
    let contracts_dir = member_dirs
        .get(contracts_pkg.id)
        .ok_or_else(|| "missing-package-manifest-path".to_owned())?;
    validate_contracts_package_for_custody_seal(
        contracts_pkg,
        contracts_dir,
        graph.target_directory.as_deref(),
        &mut budget,
    )?;
    for pkg in &graph.packages {
        if pkg.id == contracts_pkg.id || allowed_crates.contains(pkg.name) {
            continue;
        }
        let Some(pkg_dir) = member_dirs.get(pkg.id) else {
            continue;
        };
        validate_package_targets_for_custody_seal(pkg, pkg_dir, graph.target_directory.as_deref())?;
        scan_crate_dir_for_custody_seal_usage(
            pkg_dir,
            graph.target_directory.as_deref(),
            &mut budget,
        )?;
    }
    let mut external_budget = CustodySealSourceBudget::default_limits();
    validate_external_macro_providers_graph(
        &graph,
        &allowed_external_macro_providers,
        &mut external_budget,
    )?;
    Ok(())
}

#[derive(Default)]
struct BackendSealCounts {
    sealed_mods: usize,
    backend_traits: usize,
    production_backend_impls: usize,
    production_sealed_impls: usize,
}

fn validate_sealed_module_body(after_lbrace: &str) -> Result<&str, String> {
    let mut rest = after_lbrace;
    while let Some((tok, next_rest)) = next_rust_token(rest)? {
        if tok == RustToken::Punct('#') {
            let Some((RustToken::Punct('['), after_lb)) = next_rust_token(next_rest)? else {
                return Err("invalid-custody-backend-seal".to_owned());
            };
            let (kind, after_attr) = parse_protection_outer_attr(after_lb)?;
            if kind != ProtectionAttrKind::Doc {
                return Err("invalid-custody-backend-seal".to_owned());
            }
            rest = after_attr;
            continue;
        }
        if tok
            != (RustToken::Ident {
                text: "pub",
                raw: false,
            })
        {
            return Err("invalid-custody-backend-seal".to_owned());
        }
        let Some((
            RustToken::Ident {
                text: "trait",
                raw: false,
            },
            after_trait,
        )) = next_rust_token(next_rest)?
        else {
            return Err("invalid-custody-backend-seal".to_owned());
        };
        let Some((
            RustToken::Ident {
                text: "Sealed",
                raw: false,
            },
            after_name,
        )) = next_rust_token(after_trait)?
        else {
            return Err("invalid-custody-backend-seal".to_owned());
        };
        let Some((RustToken::Punct('{'), after_trait_lb)) = next_rust_token(after_name)? else {
            return Err("invalid-custody-backend-seal".to_owned());
        };
        let Some((RustToken::Punct('}'), after_trait_rb)) = next_rust_token(after_trait_lb)? else {
            return Err("invalid-custody-backend-seal".to_owned());
        };
        let Some((RustToken::Punct('}'), after_mod_rb)) = next_rust_token(after_trait_rb)? else {
            return Err("invalid-custody-backend-seal".to_owned());
        };
        return Ok(after_mod_rb);
    }
    Err("invalid-custody-backend-seal".to_owned())
}

type ParsedImplHeader<'a> = (Option<(&'a str, bool)>, &'a str);

fn parse_impl_trait_and_target(after_impl: &str) -> Result<ParsedImplHeader<'_>, String> {
    let mut rest = after_impl;
    // Skip optional `impl<...>` generic parameter list.
    if let Some((RustToken::Punct('<'), mut gen_rest)) = next_rust_token(rest)? {
        let mut angle_depth: usize = 1;
        let mut group_depth: usize = 0;
        while let Some((tok, next_rest)) = next_rust_token(gen_rest)? {
            gen_rest = next_rest;
            match tok {
                RustToken::Punct('(' | '[') => group_depth = group_depth.saturating_add(1),
                RustToken::Punct(')' | ']') => group_depth = group_depth.saturating_sub(1),
                RustToken::Punct('<') if group_depth == 0 => {
                    angle_depth = angle_depth.saturating_add(1);
                }
                RustToken::Punct('>') if group_depth == 0 => {
                    angle_depth -= 1;
                    if angle_depth == 0 {
                        rest = gen_rest;
                        break;
                    }
                }
                _ => {}
            }
        }
        if angle_depth != 0 {
            return Err("invalid-custody-backend-seal".to_owned());
        }
    }

    let mut angle_depth: usize = 0;
    let mut group_depth: usize = 0;
    let mut last_depth0_ident: Option<&str> = None;
    let mut after_for: Option<&str> = None;
    while let Some((tok, next_rest)) = next_rust_token(rest)? {
        rest = next_rest;
        match tok {
            RustToken::Punct('(' | '[') => group_depth = group_depth.saturating_add(1),
            RustToken::Punct(')' | ']') => {
                if group_depth == 0 {
                    return Ok((None, after_impl));
                }
                group_depth -= 1;
            }
            RustToken::Punct('<') if group_depth == 0 => {
                angle_depth = angle_depth.saturating_add(1);
            }
            RustToken::Punct('>') if group_depth == 0 => {
                angle_depth = angle_depth.saturating_sub(1);
            }
            RustToken::Punct('{' | ';' | ',' | '=') if group_depth == 0 && angle_depth == 0 => {
                return Ok((None, after_impl));
            }
            RustToken::Ident {
                text: "for",
                raw: false,
            } if group_depth == 0 && angle_depth == 0 => {
                if !matches!(next_rust_token(rest)?, Some((RustToken::Punct('<'), _))) {
                    after_for = Some(rest);
                    break;
                }
            }
            RustToken::Ident { text, .. } if group_depth == 0 && angle_depth == 0 => {
                last_depth0_ident = Some(text);
            }
            _ => {}
        }
    }

    let Some(mut target_rest) = after_for else {
        return Ok((None, after_impl));
    };
    let mut target_tokens: usize = 0;
    let mut target_is_stop_gate = false;
    let mut target_group_depth: usize = 0;
    while let Some((tok, next_rest)) = next_rust_token(target_rest)? {
        target_rest = next_rest;
        match tok {
            RustToken::Punct('(' | '[') => {
                target_group_depth = target_group_depth.saturating_add(1);
                target_tokens = target_tokens.saturating_add(1);
                target_is_stop_gate = false;
            }
            RustToken::Punct(')' | ']') => {
                target_group_depth = target_group_depth.saturating_sub(1);
                target_tokens = target_tokens.saturating_add(1);
                target_is_stop_gate = false;
            }
            RustToken::Punct('{' | ';') if target_group_depth == 0 => {
                let exact_stop_gate = target_tokens == 1 && target_is_stop_gate;
                return Ok((
                    last_depth0_ident.map(|trait_ident| (trait_ident, exact_stop_gate)),
                    target_rest,
                ));
            }
            RustToken::Ident {
                text: "ProductionHqcStopGate",
                raw: false,
            } => {
                target_tokens = target_tokens.saturating_add(1);
                target_is_stop_gate = target_tokens == 1;
            }
            _ => {
                target_tokens = target_tokens.saturating_add(1);
                target_is_stop_gate = false;
            }
        }
    }
    Err("invalid-custody-backend-seal".to_owned())
}

fn validate_custody_protection_backend_source(
    source: &str,
    file_dir: Option<&Path>,
    cargo_target_dir: Option<&Path>,
) -> Result<(), String> {
    validate_rust_source_with_mode(
        source,
        file_dir,
        cargo_target_dir,
        RestrictedIdentMode::ForbidIncludeOnly,
    )?;
    let mut rest = strip_rust_bom_and_shebang(source);
    let mut pending_attrs = ProtectionItemAttrs::new();
    let mut saw_pub = false;
    let mut counts = BackendSealCounts::default();

    while let Some((tok, next_rest)) = next_rust_token(rest)? {
        if tok == RustToken::Punct('#') {
            match next_rust_token(next_rest)? {
                Some((RustToken::Punct('['), after_lb)) => {
                    let (kind, after_attr) = parse_protection_outer_attr(after_lb)?;
                    pending_attrs.record(kind);
                    rest = after_attr;
                    continue;
                }
                Some((RustToken::Punct('!'), after_bang)) => {
                    let Some((RustToken::Punct('['), after_lb)) = next_rust_token(after_bang)?
                    else {
                        return Err("invalid-custody-backend-seal".to_owned());
                    };
                    rest = skip_balanced_rust_group(after_lb, '[', ']')?;
                    continue;
                }
                _ => return Err("invalid-custody-backend-seal".to_owned()),
            }
        }

        if pending_attrs.is_exact_cfg_test() {
            rest = skip_cfg_test_item(rest)?;
            pending_attrs = ProtectionItemAttrs::new();
            saw_pub = false;
            continue;
        }

        let item_has_cfg = pending_attrs.has_other_cfg || pending_attrs.has_cfg_gate;
        match tok {
            RustToken::Ident {
                text: "pub",
                raw: false,
            } => {
                saw_pub = true;
                rest = if let Some((RustToken::Punct('('), after_lp)) = next_rust_token(next_rest)?
                {
                    skip_balanced_rust_group(after_lp, '(', ')')?
                } else {
                    next_rest
                };
            }
            RustToken::Ident {
                text: "mod",
                raw: false,
            } => {
                let Some((RustToken::Ident { text: mod_name, .. }, after_name)) =
                    next_rust_token(next_rest)?
                else {
                    return Err("invalid-custody-backend-seal".to_owned());
                };
                match next_rust_token(after_name)? {
                    Some((RustToken::Punct(';'), _)) => {
                        return Err("unauthorized-custody-backend-submodule".to_owned());
                    }
                    Some((RustToken::Punct('{'), after_lb)) if mod_name == "sealed" => {
                        if saw_pub || item_has_cfg {
                            return Err("invalid-custody-backend-seal".to_owned());
                        }
                        rest = validate_sealed_module_body(after_lb)?;
                        counts.sealed_mods = counts.sealed_mods.saturating_add(1);
                    }
                    Some((RustToken::Punct('{'), after_lb)) => {
                        rest = after_lb;
                    }
                    _ => return Err("invalid-custody-backend-seal".to_owned()),
                }
                pending_attrs = ProtectionItemAttrs::new();
                saw_pub = false;
            }
            RustToken::Ident {
                text: "trait",
                raw: false,
            } => {
                if let Some((RustToken::Ident { text: name, .. }, after_name)) =
                    next_rust_token(next_rest)?
                {
                    if name == "ProtectedEnvelopeBackend" {
                        if !saw_pub || item_has_cfg {
                            return Err("invalid-custody-backend-seal".to_owned());
                        }
                        let Some((RustToken::Punct(':'), after_colon)) =
                            next_rust_token(after_name)?
                        else {
                            return Err("invalid-custody-backend-seal".to_owned());
                        };
                        let Some((
                            RustToken::Ident {
                                text: "sealed",
                                raw: false,
                            },
                            after_mod,
                        )) = next_rust_token(after_colon)?
                        else {
                            return Err("invalid-custody-backend-seal".to_owned());
                        };
                        let Some((RustToken::Punct(':'), after_c1)) = next_rust_token(after_mod)?
                        else {
                            return Err("invalid-custody-backend-seal".to_owned());
                        };
                        let Some((RustToken::Punct(':'), after_c2)) = next_rust_token(after_c1)?
                        else {
                            return Err("invalid-custody-backend-seal".to_owned());
                        };
                        let Some((
                            RustToken::Ident {
                                text: "Sealed",
                                raw: false,
                            },
                            after_sealed,
                        )) = next_rust_token(after_c2)?
                        else {
                            return Err("invalid-custody-backend-seal".to_owned());
                        };
                        match next_rust_token(after_sealed)? {
                            Some((RustToken::Punct('{' | '+'), _))
                            | Some((
                                RustToken::Ident {
                                    text: "where",
                                    raw: false,
                                },
                                _,
                            )) => {}
                            _ => return Err("invalid-custody-backend-seal".to_owned()),
                        }
                        counts.backend_traits = counts.backend_traits.saturating_add(1);
                    } else if name == "Sealed" {
                        return Err("invalid-custody-backend-seal".to_owned());
                    }
                }
                pending_attrs = ProtectionItemAttrs::new();
                saw_pub = false;
                rest = next_rest;
            }
            RustToken::Ident {
                text: "use",
                raw: false,
            } => {
                if !matches!(
                    next_rust_token(next_rest)?,
                    Some((RustToken::Punct('<'), _))
                ) {
                    let mut use_rest = next_rest;
                    while let Some((use_tok, after_use)) = next_rust_token(use_rest)? {
                        use_rest = after_use;
                        match use_tok {
                            RustToken::Punct(';') => break,
                            RustToken::Ident { text, .. }
                                if text == "sealed"
                                    || text == "ProtectedEnvelopeBackend"
                                    || (saw_pub && text == "Sealed") =>
                            {
                                return Err("invalid-custody-backend-seal".to_owned());
                            }
                            _ => {}
                        }
                    }
                    rest = use_rest;
                } else {
                    rest = next_rest;
                }
                pending_attrs = ProtectionItemAttrs::new();
                saw_pub = false;
            }
            RustToken::Ident {
                text: "type",
                raw: false,
            } => {
                let mut type_rest = next_rest;
                while let Some((type_tok, after_type)) = next_rust_token(type_rest)? {
                    type_rest = after_type;
                    match type_tok {
                        RustToken::Punct(';') => break,
                        RustToken::Ident { text, .. }
                            if text == "sealed" || text == "ProtectedEnvelopeBackend" =>
                        {
                            return Err("invalid-custody-backend-seal".to_owned());
                        }
                        _ => {}
                    }
                }
                pending_attrs = ProtectionItemAttrs::new();
                saw_pub = false;
                rest = type_rest;
            }
            RustToken::Ident {
                text: "impl",
                raw: false,
            } => {
                let (parsed_impl, after_impl_hdr) = parse_impl_trait_and_target(next_rest)?;
                if let Some((trait_ident, is_stop_gate)) = parsed_impl {
                    if trait_ident == "ProtectedEnvelopeBackend" {
                        if !is_stop_gate || item_has_cfg {
                            return Err("unauthorized-custody-backend-impl".to_owned());
                        }
                        counts.production_backend_impls =
                            counts.production_backend_impls.saturating_add(1);
                    } else if trait_ident == "Sealed" {
                        if !is_stop_gate || item_has_cfg {
                            return Err("unauthorized-custody-backend-impl".to_owned());
                        }
                        counts.production_sealed_impls =
                            counts.production_sealed_impls.saturating_add(1);
                    }
                }
                pending_attrs = ProtectionItemAttrs::new();
                saw_pub = false;
                rest = after_impl_hdr;
            }
            _ => {
                pending_attrs = ProtectionItemAttrs::new();
                saw_pub = false;
                rest = next_rest;
            }
        }
    }

    if counts.sealed_mods != 1
        || counts.backend_traits != 1
        || counts.production_backend_impls != 1
        || counts.production_sealed_impls != 1
    {
        return Err("invalid-custody-backend-seal".to_owned());
    }
    Ok(())
}

fn validate_non_protection_backend_source(source: &str) -> Result<(), String> {
    let mut rest = strip_rust_bom_and_shebang(source);
    while let Some((tok, next_rest)) = next_rust_token(rest)? {
        match tok {
            RustToken::Ident {
                text: "trait",
                raw: false,
            } => {
                if let Some((
                    RustToken::Ident {
                        text: "ProtectedEnvelopeBackend",
                        ..
                    },
                    _,
                )) = next_rust_token(next_rest)?
                {
                    return Err("unauthorized-custody-backend-impl".to_owned());
                }
                rest = next_rest;
            }
            RustToken::Ident {
                text: "use",
                raw: false,
            } => {
                if !matches!(
                    next_rust_token(next_rest)?,
                    Some((RustToken::Punct('<'), _))
                ) {
                    let mut use_rest = next_rest;
                    let mut prev_was_backend = false;
                    while let Some((use_tok, after_use)) = next_rust_token(use_rest)? {
                        use_rest = after_use;
                        match use_tok {
                            RustToken::Punct(';') => break,
                            RustToken::Ident {
                                text: "ProtectedEnvelopeBackend",
                                ..
                            } => {
                                prev_was_backend = true;
                            }
                            RustToken::Ident {
                                text: "as",
                                raw: false,
                            } if prev_was_backend => {
                                return Err("unauthorized-custody-backend-impl".to_owned());
                            }
                            _ => {
                                prev_was_backend = false;
                            }
                        }
                    }
                    rest = use_rest;
                } else {
                    rest = next_rest;
                }
            }
            RustToken::Ident {
                text: "impl",
                raw: false,
            } => {
                let (parsed_impl, after_impl_hdr) = parse_impl_trait_and_target(next_rest)?;
                if matches!(parsed_impl, Some(("ProtectedEnvelopeBackend", _))) {
                    return Err("unauthorized-custody-backend-impl".to_owned());
                }
                rest = after_impl_hdr;
            }
            _ => {
                rest = next_rest;
            }
        }
    }
    Ok(())
}

fn scan_custody_dir_for_backend_seal(
    dir: &Path,
    canonical_protection_rs: &Path,
    cargo_target_dir: Option<&Path>,
    budget: &mut CustodySealSourceBudget,
    saw_protection_rs: &mut bool,
) -> Result<(), String> {
    let entries = fs::read_dir(dir).map_err(|_| "unreadable-custody-seal-source-dir".to_owned())?;
    for entry in entries {
        let entry = entry.map_err(|_| "unreadable-custody-seal-source-dir".to_owned())?;
        let file_type = entry
            .file_type()
            .map_err(|_| "unreadable-custody-seal-source-dir".to_owned())?;
        let path = entry.path();
        if file_type.is_symlink() {
            return Err("symlink-in-custody-seal-source-scan".to_owned());
        }
        if file_type.is_dir() {
            if let Some(target_dir) = cargo_target_dir
                && canonical_or_raw_path(&path) == target_dir
            {
                continue;
            }
            scan_custody_dir_for_backend_seal(
                &path,
                canonical_protection_rs,
                cargo_target_dir,
                budget,
                saw_protection_rs,
            )?;
        } else if file_type.is_file() && classify_rust_source_extension(&path)? {
            let content = read_custody_seal_source_bounded(&path, budget)?;
            if canonical_or_raw_path(&path) == canonical_protection_rs {
                *saw_protection_rs = true;
                validate_custody_protection_backend_source(&content, Some(dir), cargo_target_dir)?;
            } else {
                validate_rust_source_with_mode(
                    &content,
                    Some(dir),
                    cargo_target_dir,
                    RestrictedIdentMode::ForbidIncludeOnly,
                )?;
                validate_non_protection_backend_source(&content)?;
            }
        }
    }
    Ok(())
}

fn scan_non_custody_dir_for_backend_seal(
    dir: &Path,
    cargo_target_dir: Option<&Path>,
    budget: &mut CustodySealSourceBudget,
) -> Result<(), String> {
    let entries = fs::read_dir(dir).map_err(|_| "unreadable-custody-seal-source-dir".to_owned())?;
    for entry in entries {
        let entry = entry.map_err(|_| "unreadable-custody-seal-source-dir".to_owned())?;
        let file_type = entry
            .file_type()
            .map_err(|_| "unreadable-custody-seal-source-dir".to_owned())?;
        let path = entry.path();
        if file_type.is_symlink() {
            return Err("symlink-in-custody-seal-source-scan".to_owned());
        }
        if file_type.is_dir() {
            if let Some(target_dir) = cargo_target_dir
                && canonical_or_raw_path(&path) == target_dir
            {
                continue;
            }
            scan_non_custody_dir_for_backend_seal(&path, cargo_target_dir, budget)?;
        } else if file_type.is_file() && classify_rust_source_extension(&path)? {
            let content = read_custody_seal_source_bounded(&path, budget)?;
            validate_non_protection_backend_source(&content)?;
        }
    }
    Ok(())
}

/// Enforce that `munio-custody`'s `ProtectedEnvelopeBackend` trait remains sealed behind private
/// `mod sealed { pub trait Sealed {} }` and that `ProductionHqcStopGate` is the sole non-test
/// workspace implementor of `ProtectedEnvelopeBackend` and `sealed::Sealed`.
pub(crate) fn validate_custody_protected_backend_seal(
    cargo_metadata_json: &str,
) -> Result<(), String> {
    let mut budget = CustodySealSourceBudget::default_limits();
    let parsed = crate::evidence::parse_json_strict(cargo_metadata_json)
        .map_err(|_| "invalid-cargo-metadata-json".to_owned())?;
    let graph = parse_cargo_metadata_graph(&parsed)?;
    let (_, member_dirs) = validate_custody_seal_metadata_boundary(&graph)?;

    let mut custody_pkg: Option<&MetadataPackage<'_>> = None;
    for pkg in &graph.packages {
        if pkg.name == CUSTODY_PACKAGE_NAME {
            if custody_pkg.is_some() {
                return Err("duplicate-munio-custody-package".to_owned());
            }
            if !member_dirs.contains_key(pkg.id) {
                return Err("missing-munio-custody-package".to_owned());
            }
            custody_pkg = Some(pkg);
        }
    }
    let custody_pkg = custody_pkg.ok_or_else(|| "missing-munio-custody-package".to_owned())?;
    let custody_dir = member_dirs
        .get(custody_pkg.id)
        .ok_or_else(|| "missing-package-manifest-path".to_owned())?;
    validate_package_targets_for_custody_seal(
        custody_pkg,
        custody_dir,
        graph.target_directory.as_deref(),
    )?;

    let canonical_protection_rs = canonical_or_raw_path(&custody_dir.join("src/protection.rs"));
    let mut saw_protection_rs = false;
    scan_custody_dir_for_backend_seal(
        custody_dir,
        &canonical_protection_rs,
        graph.target_directory.as_deref(),
        &mut budget,
        &mut saw_protection_rs,
    )?;
    if !saw_protection_rs {
        return Err("missing-custody-backend-protection-source".to_owned());
    }

    for pkg in &graph.packages {
        if pkg.id == custody_pkg.id {
            continue;
        }
        let Some(pkg_dir) = member_dirs.get(pkg.id) else {
            continue;
        };
        validate_package_targets_for_custody_seal(pkg, pkg_dir, graph.target_directory.as_deref())?;
        scan_non_custody_dir_for_backend_seal(
            pkg_dir,
            graph.target_directory.as_deref(),
            &mut budget,
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::rust_lexer::parse_rust_ident;
    use crate::policy::test_support::{MINIMAL_VALID_PROTECTION_RS, create_private_temp_dir};
    use crate::policy::unsafe_boundary::validate_rust_source_no_unsafe;

    fn synthetic_ws_meta(
        pkgs: &[(&str, &str, &str)],
        nodes: &[(&str, &[&str], &[&str])],
    ) -> String {
        let members: Vec<String> = pkgs
            .iter()
            .map(|(name, _, _)| format!("\"ws:{name}\""))
            .collect();
        let pkg_entries: Vec<String> = pkgs
            .iter()
            .map(|(name, features, deps)| {
                format!(
                    r#"{{"id":"ws:{name}","name":"{name}","source":null,"manifest_path":"/ws/crates/{name}/Cargo.toml","features":{features},"dependencies":{deps}}}"#
                )
            })
            .collect();
        let node_entries: Vec<String> = nodes
            .iter()
            .map(|(name, deps, feats)| {
                let dep_ids: Vec<String> = deps.iter().map(|d| format!("\"ws:{d}\"")).collect();
                let feat_strs: Vec<String> = feats.iter().map(|f| format!("\"{f}\"")).collect();
                format!(
                    r#"{{"id":"ws:{name}","dependencies":[{}],"features":[{}]}}"#,
                    dep_ids.join(","),
                    feat_strs.join(",")
                )
            })
            .collect();
        format!(
            r#"{{"workspace_root":"/ws","workspace_members":[{}],"packages":[{}],"resolve":{{"nodes":[{}]}}}}"#,
            members.join(","),
            pkg_entries.join(","),
            node_entries.join(",")
        )
    }

    #[test]
    fn custody_seal_gate_allowlist_enforces_direct_optional_renamed_and_transitive_paths() {
        let empty_policy = "[gates.custody_seal_gate]\nallowed_crates = []\n";
        let allow_custody =
            "[gates.custody_seal_gate]\nallowed_crates = [\"munio-custody\", \"munio_seal_2\",]\n";

        let clean_meta = synthetic_ws_meta(
            &[
                (
                    "munio-contracts",
                    r#"{"default":[],"custody-seal-gate":[],"other":[]}"#,
                    r#"[]"#,
                ),
                (
                    "munio-kernel",
                    r#"{"default":[],"extra":["munio-contracts/other","other-dep/custody-seal-gate"]}"#,
                    r#"[{"name":"munio-contracts","rename":null,"features":["other"],"path":"../munio-contracts"},{"name":"other-dep","features":["custody-seal-gate"]}]"#,
                ),
            ],
            &[
                ("munio-contracts", &[], &["default", "other"]),
                ("munio-kernel", &["munio-contracts"], &["default"]),
            ],
        );
        assert_eq!(
            validate_custody_seal_gate_allowlist(empty_policy, &clean_meta),
            Ok(())
        );
        assert_eq!(
            validate_custody_seal_gate_allowlist(allow_custody, &clean_meta),
            Ok(())
        );
        // Absolute intra-workspace path dependency pointing to a workspace member is accepted.
        let abs_member_path_meta = synthetic_ws_meta(
            &[
                (
                    "munio-contracts",
                    r#"{"default":[],"custody-seal-gate":[]}"#,
                    r#"[]"#,
                ),
                (
                    "munio-kernel",
                    r#"{}"#,
                    r#"[{"name":"munio-contracts","features":[],"path":"/ws/crates/munio-contracts"}]"#,
                ),
            ],
            &[
                ("munio-contracts", &[], &[]),
                ("munio-kernel", &["munio-contracts"], &[]),
            ],
        );
        assert_eq!(
            validate_custody_seal_gate_allowlist(empty_policy, &abs_member_path_meta),
            Ok(())
        );

        // Policy config validation failures.
        assert_eq!(
            validate_custody_seal_gate_allowlist("[gates.other]\n", &clean_meta),
            Err("missing-custody-seal-gate-policy".to_owned())
        );
        assert_eq!(
            validate_custody_seal_gate_allowlist(
                "[gates.other]\nnote = \"\"\"\n[gates.custody_seal_gate]\nallowed_crates = [\"munio-custody\"]\n\"\"\"\n",
                &clean_meta,
            ),
            Err("missing-custody-seal-gate-policy".to_owned())
        );
        assert_eq!(
            validate_custody_seal_gate_allowlist(
                "[\"gates\".\"custody_seal_gate\"]\nallowed_crates = [\"munio-custody\"]\n",
                &clean_meta,
            ),
            Ok(())
        );
        for bad_allowlist in [
            "gates = 42\n",
            "[gates.custody_seal_gate]\nallowed_crates = [123]\n",
            "[gates.custody_seal_gate]\nallowed_crates = [,]\n",
            "[gates.custody_seal_gate]\nallowed_crates = [\"\"]\n",
            "[gates.custody_seal_gate]\nallowed_crates = [\"bad crate\"]\n",
            "[gates.custody_seal_gate]\nallowed_crates = [\"munio-contracts\"]\n",
            "[gates.custody_seal_gate]\nallowed_crates = [\"munio-custody\", \"munio-custody\"]\n",
        ] {
            assert_eq!(
                validate_custody_seal_gate_allowlist(bad_allowlist, &clean_meta),
                Err("invalid-custody-seal-gate-allowlist".to_owned()),
                "expected invalid allowlist for {bad_allowlist}"
            );
        }

        // Strict full-resolution cargo metadata JSON schema failures (including `--no-deps`
        // metadata where `"resolve": null`).
        for bad_meta in [
            "not json",
            "[]",
            "{}",
            r#"{"workspace_root":"","workspace_members":["a"],"packages":[],"resolve":{"nodes":[]}}"#,
            r#"{"workspace_root":"/ws","workspace_members":[],"packages":[],"resolve":{"nodes":[]}}"#,
            r#"{"workspace_root":"/ws","workspace_members":[1],"packages":[],"resolve":{"nodes":[]}}"#,
            r#"{"workspace_root":"/ws","workspace_members":[""],"packages":[],"resolve":{"nodes":[]}}"#,
            r#"{"workspace_root":"/ws","workspace_members":["a","a"],"packages":[],"resolve":{"nodes":[]}}"#,
            r#"{"workspace_root":"/ws","workspace_members":["a"],"packages":[1],"resolve":{"nodes":[]}}"#,
            r#"{"workspace_root":"/ws","workspace_members":["a"],"packages":[{}],"resolve":{"nodes":[]}}"#,
            r#"{"workspace_root":"/ws","workspace_members":["a"],"packages":[{"id":"","name":"a","features":{},"dependencies":[]}],"resolve":{"nodes":[]}}"#,
            r#"{"workspace_root":"/ws","workspace_members":["a"],"packages":[{"id":"a","name":"a","features":{},"dependencies":[]},{"id":"a","name":"b","features":{},"dependencies":[]}],"resolve":{"nodes":[]}}"#,
            r#"{"workspace_root":"/ws","workspace_members":["a"],"packages":[{"id":"a","name":"","features":{},"dependencies":[]}],"resolve":{"nodes":[]}}"#,
            r#"{"workspace_root":"/ws","workspace_members":["a"],"packages":[{"id":"a","name":"a","source":1,"features":{},"dependencies":[]}],"resolve":{"nodes":[]}}"#,
            r#"{"workspace_root":"/ws","workspace_members":["a"],"packages":[{"id":"a","name":"a","source":"","features":{},"dependencies":[]}],"resolve":{"nodes":[]}}"#,
            r#"{"workspace_root":"/ws","workspace_members":["a"],"packages":[{"id":"a","name":"a","features":[],"dependencies":[]}],"resolve":{"nodes":[]}}"#,
            r#"{"workspace_root":"/ws","workspace_members":["a"],"packages":[{"id":"a","name":"a","features":{"f":1},"dependencies":[]}],"resolve":{"nodes":[]}}"#,
            r#"{"workspace_root":"/ws","workspace_members":["a"],"packages":[{"id":"a","name":"a","features":{"f":[1]},"dependencies":[]}],"resolve":{"nodes":[]}}"#,
            r#"{"workspace_root":"/ws","workspace_members":["a"],"packages":[{"id":"a","name":"a","features":{},"dependencies":{}}],"resolve":{"nodes":[]}}"#,
            r#"{"workspace_root":"/ws","workspace_members":["a"],"packages":[{"id":"a","name":"a","features":{},"dependencies":[1]}],"resolve":{"nodes":[]}}"#,
            r#"{"workspace_root":"/ws","workspace_members":["a"],"packages":[{"id":"a","name":"a","features":{},"dependencies":[{}]}],"resolve":{"nodes":[]}}"#,
            r#"{"workspace_root":"/ws","workspace_members":["a"],"packages":[{"id":"a","name":"a","features":{},"dependencies":[{"name":"b","rename":1,"features":[]}]}],"resolve":{"nodes":[]}}"#,
            r#"{"workspace_root":"/ws","workspace_members":["a"],"packages":[{"id":"a","name":"a","features":{},"dependencies":[{"name":"b","rename":"","features":[]}]}],"resolve":{"nodes":[]}}"#,
            r#"{"workspace_root":"/ws","workspace_members":["a"],"packages":[{"id":"a","name":"a","features":{},"dependencies":[{"name":"b"}]}],"resolve":{"nodes":[]}}"#,
            r#"{"workspace_root":"/ws","workspace_members":["a"],"packages":[{"id":"a","name":"a","features":{},"dependencies":[{"name":"b","features":[1]}]}],"resolve":{"nodes":[]}}"#,
            r#"{"workspace_root":"/ws","workspace_members":["a"],"packages":[{"id":"a","name":"a","features":{},"dependencies":[{"name":"b","features":[],"uses_default_features":"yes"}]}],"resolve":{"nodes":[]}}"#,
            r#"{"workspace_root":"/ws","workspace_members":["a"],"packages":[{"id":"a","name":"a","features":{},"dependencies":[{"name":"b","features":[],"optional":1}]}],"resolve":{"nodes":[]}}"#,
            r#"{"workspace_root":"/ws","workspace_members":["a"],"packages":[{"id":"a","name":"a","features":{},"dependencies":[{"name":"b","features":[],"path":1}]}],"resolve":{"nodes":[]}}"#,
            r#"{"workspace_root":"/ws","workspace_members":["a"],"packages":[{"id":"a","name":"a","features":{},"dependencies":[{"name":"b","features":[],"path":""}]}],"resolve":{"nodes":[]}}"#,
            r#"{"workspace_root":"/ws","workspace_members":["missing"],"packages":[{"id":"a","name":"a","features":{},"dependencies":[]}],"resolve":{"nodes":[]}}"#,
            r#"{"workspace_root":"/ws","workspace_members":["a"],"packages":[{"id":"a","name":"a","features":{},"dependencies":[]}],"resolve":null}"#,
            r#"{"workspace_root":"/ws","workspace_members":["a"],"packages":[{"id":"a","name":"a","features":{},"dependencies":[]}],"resolve":{}}"#,
            r#"{"workspace_root":"/ws","workspace_members":["a"],"packages":[{"id":"a","name":"a","features":{},"dependencies":[]}],"resolve":{"nodes":[1]}}"#,
            r#"{"workspace_root":"/ws","workspace_members":["a"],"packages":[{"id":"a","name":"a","features":{},"dependencies":[]}],"resolve":{"nodes":[{}]}}"#,
            r#"{"workspace_root":"/ws","workspace_members":["a"],"packages":[{"id":"a","name":"a","features":{},"dependencies":[]}],"resolve":{"nodes":[{"id":"missing","dependencies":[],"features":[]}]}}"#,
            r#"{"workspace_root":"/ws","workspace_members":["a"],"packages":[{"id":"a","name":"a","features":{},"dependencies":[]}],"resolve":{"nodes":[{"id":"a","dependencies":["missing"],"features":[]}]}}"#,
            r#"{"workspace_root":"/ws","workspace_members":["a"],"packages":[{"id":"a","name":"a","features":{},"dependencies":[]}],"resolve":{"nodes":[{"id":"a","dependencies":[]}]}}"#,
            r#"{"workspace_root":"/ws","workspace_members":["a"],"packages":[{"id":"a","name":"a","features":{},"dependencies":[]}],"resolve":{"nodes":[{"id":"a","dependencies":[],"features":[1]}]}}"#,
            r#"{"workspace_root":"/ws","workspace_members":["a"],"packages":[{"id":"a","name":"a","features":{},"dependencies":[]}],"resolve":{"nodes":[{"id":"a","dependencies":[],"features":[]},{"id":"a","dependencies":[],"features":[]}]}}"#,
        ] {
            assert_eq!(
                validate_custody_seal_gate_allowlist(empty_policy, bad_meta),
                Err("invalid-cargo-metadata-json".to_owned()),
                "expected invalid-cargo-metadata-json for {bad_meta}"
            );
        }

        // Missing munio-contracts package, non-member munio-contracts, duplicate munio-contracts,
        // or missing custody-seal-gate feature.
        assert_eq!(
            validate_custody_seal_gate_allowlist(
                empty_policy,
                &synthetic_ws_meta(
                    &[("munio-kernel", "{}", "[]")],
                    &[("munio-kernel", &[], &[])]
                ),
            ),
            Err("missing-munio-contracts-package".to_owned())
        );
        let non_member_contracts = r#"{
            "workspace_root": "/ws",
            "workspace_members": ["ws:munio-kernel"],
            "packages": [
                {"id":"ws:munio-kernel","name":"munio-kernel","source":null,"manifest_path":"/ws/crates/munio-kernel/Cargo.toml","features":{},"dependencies":[]},
                {"id":"reg:munio-contracts","name":"munio-contracts","source":"registry+https://github.com/rust-lang/crates.io-index","manifest_path":"/cargo/munio-contracts/Cargo.toml","features":{"default":[],"custody-seal-gate":[]},"dependencies":[]}
            ],
            "resolve": {"nodes": [{"id":"ws:munio-kernel","dependencies":[],"features":[]},{"id":"reg:munio-contracts","dependencies":[],"features":[]}]}
        }"#;
        assert_eq!(
            validate_custody_seal_gate_allowlist(empty_policy, non_member_contracts),
            Err("missing-munio-contracts-package".to_owned())
        );
        let duplicate_contracts = r#"{
            "workspace_root": "/ws",
            "workspace_members": ["ws:munio-contracts"],
            "packages": [
                {"id":"ws:munio-contracts","name":"munio-contracts","source":null,"manifest_path":"/ws/crates/munio-contracts/Cargo.toml","features":{"default":[],"custody-seal-gate":[]},"dependencies":[]},
                {"id":"reg:munio-contracts","name":"munio-contracts","source":"registry+https://github.com/rust-lang/crates.io-index","manifest_path":"/cargo/munio-contracts/Cargo.toml","features":{"default":[],"custody-seal-gate":[]},"dependencies":[]}
            ],
            "resolve": {"nodes": [{"id":"ws:munio-contracts","dependencies":[],"features":[]},{"id":"reg:munio-contracts","dependencies":[],"features":[]}]}
        }"#;
        assert_eq!(
            validate_custody_seal_gate_allowlist(empty_policy, duplicate_contracts),
            Err("duplicate-munio-contracts-package".to_owned())
        );
        assert_eq!(
            validate_custody_seal_gate_allowlist(
                empty_policy,
                &synthetic_ws_meta(
                    &[("munio-contracts", r#"{"default":[]}"#, "[]")],
                    &[("munio-contracts", &[], &[])],
                ),
            ),
            Err("missing-custody-seal-gate-feature".to_owned())
        );

        // External local path packages, out-of-workspace members, external/excluded path
        // dependencies, and non-member dependents on munio-contracts all fail closed; benign
        // external registry dependencies that do not touch munio-contracts pass.
        let external_path_pkg = r#"{
            "workspace_root": "/ws",
            "workspace_members": ["ws:munio-contracts", "ws:munio-consumer"],
            "packages": [
                {"id":"ws:munio-contracts","name":"munio-contracts","source":null,"manifest_path":"/ws/crates/munio-contracts/Cargo.toml","features":{"default":[],"custody-seal-gate":[]},"dependencies":[]},
                {"id":"ws:munio-consumer","name":"munio-consumer","source":null,"manifest_path":"/ws/crates/munio-consumer/Cargo.toml","features":{},"dependencies":[{"name":"munio-leak","features":[],"path":"../../ext/munio-leak"}]},
                {"id":"ext:munio-leak","name":"munio-leak","source":null,"manifest_path":"/ext/munio-leak/Cargo.toml","features":{},"dependencies":[{"name":"munio-contracts","features":["custody-seal-gate"],"path":"../../ws/crates/munio-contracts"}]}
            ],
            "resolve": {"nodes": [
                {"id":"ws:munio-contracts","dependencies":[],"features":["custody-seal-gate"]},
                {"id":"ws:munio-consumer","dependencies":["ext:munio-leak"],"features":[]},
                {"id":"ext:munio-leak","dependencies":["ws:munio-contracts"],"features":[]}
            ]}
        }"#;
        assert_eq!(
            validate_custody_seal_gate_allowlist(empty_policy, external_path_pkg),
            Err("uninspected-custody-seal-external-path-package".to_owned())
        );
        let member_outside_ws = r#"{
            "workspace_root": "/ws",
            "workspace_members": ["ws:munio-contracts", "ws:escape"],
            "packages": [
                {"id":"ws:munio-contracts","name":"munio-contracts","source":null,"manifest_path":"/ws/crates/munio-contracts/Cargo.toml","features":{"default":[],"custody-seal-gate":[]},"dependencies":[]},
                {"id":"ws:escape","name":"escape","source":null,"manifest_path":"/elsewhere/escape/Cargo.toml","features":{},"dependencies":[]}
            ],
            "resolve": {"nodes": [{"id":"ws:munio-contracts","dependencies":[],"features":[]},{"id":"ws:escape","dependencies":[],"features":[]}]}
        }"#;
        assert_eq!(
            validate_custody_seal_gate_allowlist(empty_policy, member_outside_ws),
            Err("uninspected-custody-seal-external-path-package".to_owned())
        );
        for bad_dep_path in ["../../ext/helper", "../excluded-helper", "/ext/helper"] {
            let excluded_path_dep = synthetic_ws_meta(
                &[
                    (
                        "munio-contracts",
                        r#"{"default":[],"custody-seal-gate":[]}"#,
                        "[]",
                    ),
                    (
                        "munio-consumer",
                        "{}",
                        &format!(
                            r#"[{{"name":"helper","features":[],"path":"{bad_dep_path}","optional":true}}]"#
                        ),
                    ),
                ],
                &[("munio-contracts", &[], &[]), ("munio-consumer", &[], &[])],
            );
            assert_eq!(
                validate_custody_seal_gate_allowlist(empty_policy, &excluded_path_dep),
                Err("uninspected-custody-seal-external-path-dependency".to_owned()),
                "expected external path dependency rejection for {bad_dep_path}"
            );
        }
        let benign_registry_dep = r#"{
            "workspace_root": "/ws",
            "workspace_members": ["ws:munio-contracts", "ws:munio-consumer"],
            "packages": [
                {"id":"ws:munio-contracts","name":"munio-contracts","source":null,"manifest_path":"/ws/crates/munio-contracts/Cargo.toml","features":{"default":[],"custody-seal-gate":[]},"dependencies":[]},
                {"id":"ws:munio-consumer","name":"munio-consumer","source":null,"manifest_path":"/ws/crates/munio-consumer/Cargo.toml","features":{},"dependencies":[{"name":"ext-reg","features":[]}]},
                {"id":"reg:ext-reg","name":"ext-reg","source":"registry+https://github.com/rust-lang/crates.io-index","manifest_path":"/cargo/ext-reg/Cargo.toml","features":{},"dependencies":[]}
            ],
            "resolve": {"nodes": [
                {"id":"ws:munio-contracts","dependencies":[],"features":[]},
                {"id":"ws:munio-consumer","dependencies":["reg:ext-reg"],"features":[]},
                {"id":"reg:ext-reg","dependencies":[],"features":[]}
            ]}
        }"#;
        assert_eq!(
            validate_custody_seal_gate_allowlist(empty_policy, benign_registry_dep),
            Ok(())
        );
        let external_contracts_dependent = r#"{
            "workspace_root": "/ws",
            "workspace_members": ["ws:munio-contracts", "ws:munio-consumer"],
            "packages": [
                {"id":"ws:munio-contracts","name":"munio-contracts","source":null,"manifest_path":"/ws/crates/munio-contracts/Cargo.toml","features":{"default":[],"custody-seal-gate":[]},"dependencies":[]},
                {"id":"ws:munio-consumer","name":"munio-consumer","source":null,"manifest_path":"/ws/crates/munio-consumer/Cargo.toml","features":{},"dependencies":[{"name":"ext-reg","features":[]}]},
                {"id":"reg:ext-reg","name":"ext-reg","source":"registry+https://github.com/rust-lang/crates.io-index","manifest_path":"/cargo/ext-reg/Cargo.toml","features":{},"dependencies":[{"name":"munio-contracts","features":[]}]}
            ],
            "resolve": {"nodes": [
                {"id":"ws:munio-contracts","dependencies":[],"features":[]},
                {"id":"ws:munio-consumer","dependencies":["reg:ext-reg"],"features":[]},
                {"id":"reg:ext-reg","dependencies":["ws:munio-contracts"],"features":[]}
            ]}
        }"#;
        assert_eq!(
            validate_custody_seal_gate_allowlist(empty_policy, external_contracts_dependent),
            Err("uninspected-custody-seal-external-contracts-dependent".to_owned())
        );
        // A non-member registry package sharing an allowlisted crate name cannot enable the gate.
        let external_spoofed_allowlist_name = r#"{
            "workspace_root": "/ws",
            "workspace_members": ["ws:munio-contracts"],
            "packages": [
                {"id":"ws:munio-contracts","name":"munio-contracts","source":null,"manifest_path":"/ws/crates/munio-contracts/Cargo.toml","features":{"default":[],"custody-seal-gate":[]},"dependencies":[]},
                {"id":"reg:munio-custody","name":"munio-custody","source":"registry+https://github.com/rust-lang/crates.io-index","manifest_path":"/cargo/munio-custody/Cargo.toml","features":{},"dependencies":[{"name":"munio-contracts","features":["custody-seal-gate"],"optional":true}]}
            ],
            "resolve": {"nodes": [
                {"id":"ws:munio-contracts","dependencies":[],"features":[]},
                {"id":"reg:munio-custody","dependencies":[],"features":[]}
            ]}
        }"#;
        assert_eq!(
            validate_custody_seal_gate_allowlist(allow_custody, external_spoofed_allowlist_name),
            Err("unauthorized-custody-seal-gate-enabler".to_owned())
        );

        // Resolved feature activation checks: unexplained resolved activation on `munio-contracts`
        // fails closed in default mode while `--all-features` mode permits direct activation on
        // `munio-contracts` only.
        let resolved_without_allowlisted = synthetic_ws_meta(
            &[(
                "munio-contracts",
                r#"{"default":[],"custody-seal-gate":[]}"#,
                "[]",
            )],
            &[("munio-contracts", &[], &["custody-seal-gate"])],
        );
        assert_eq!(
            validate_custody_seal_gate_allowlist(empty_policy, &resolved_without_allowlisted),
            Err("unauthorized-custody-seal-gate-resolved-activation".to_owned())
        );
        assert_eq!(
            validate_custody_seal_gate_allowlist_all_features(
                empty_policy,
                &resolved_without_allowlisted
            ),
            Ok(())
        );
        // Allowlisted crate with an inactive optional gate dep does NOT justify resolved activation.
        let resolved_with_inactive_optional = synthetic_ws_meta(
            &[
                (
                    "munio-contracts",
                    r#"{"default":[],"custody-seal-gate":[]}"#,
                    "[]",
                ),
                (
                    "munio-custody",
                    r#"{"seal":["dep:munio-contracts"]}"#,
                    r#"[{"name":"munio-contracts","features":["custody-seal-gate"],"optional":true}]"#,
                ),
            ],
            &[
                ("munio-contracts", &[], &["custody-seal-gate"]),
                ("munio-custody", &[], &[]),
            ],
        );
        assert_eq!(
            validate_custody_seal_gate_allowlist(allow_custody, &resolved_with_inactive_optional),
            Err("unauthorized-custody-seal-gate-resolved-activation".to_owned())
        );
        // Once the allowlisted crate activates its `seal` feature in `resolve.nodes`, resolved
        // activation on `munio-contracts` is authorized.
        let resolved_with_active_optional = synthetic_ws_meta(
            &[
                (
                    "munio-contracts",
                    r#"{"default":[],"custody-seal-gate":[]}"#,
                    "[]",
                ),
                (
                    "munio-custody",
                    r#"{"seal":["dep:munio-contracts"]}"#,
                    r#"[{"name":"munio-contracts","features":["custody-seal-gate"],"optional":true}]"#,
                ),
            ],
            &[
                ("munio-contracts", &[], &["custody-seal-gate"]),
                ("munio-custody", &["munio-contracts"], &["seal"]),
            ],
        );
        assert_eq!(
            validate_custody_seal_gate_allowlist(allow_custody, &resolved_with_active_optional),
            Ok(())
        );

        // Direct or transitive default enabling inside munio-contracts fails closed.
        let default_direct = synthetic_ws_meta(
            &[(
                "munio-contracts",
                r#"{"default":["custody-seal-gate"],"custody-seal-gate":[]}"#,
                "[]",
            )],
            &[("munio-contracts", &[], &["default", "custody-seal-gate"])],
        );
        assert_eq!(
            validate_custody_seal_gate_allowlist(empty_policy, &default_direct),
            Err("custody-seal-gate-enabled-by-default".to_owned())
        );
        let default_transitive = synthetic_ws_meta(
            &[(
                "munio-contracts",
                r#"{"default":["outer"],"outer":["inner"],"inner":["custody-seal-gate"],"custody-seal-gate":[]}"#,
                "[]",
            )],
            &[(
                "munio-contracts",
                &[],
                &["default", "outer", "inner", "custody-seal-gate"],
            )],
        );
        assert_eq!(
            validate_custody_seal_gate_allowlist(empty_policy, &default_transitive),
            Err("custody-seal-gate-enabled-by-default".to_owned())
        );

        // Direct dependency feature, dep/feat, dep?/feat, renamed dep/feat, renamed dep?/feat,
        // and transitive munio-contracts alias feature all reject unallowlisted crates and pass
        // when the crate is explicitly allowlisted.
        let direct_dep_enabler = synthetic_ws_meta(
            &[
                (
                    "munio-contracts",
                    r#"{"default":[],"custody-seal-gate":[]}"#,
                    "[]",
                ),
                (
                    "munio-custody",
                    "{}",
                    r#"[{"name":"munio-contracts","rename":null,"features":["custody-seal-gate"]}]"#,
                ),
            ],
            &[
                ("munio-contracts", &[], &["custody-seal-gate"]),
                ("munio-custody", &["munio-contracts"], &[]),
            ],
        );
        assert_eq!(
            validate_custody_seal_gate_allowlist(empty_policy, &direct_dep_enabler),
            Err("unauthorized-custody-seal-gate-enabler".to_owned())
        );
        assert_eq!(
            validate_custody_seal_gate_allowlist(allow_custody, &direct_dep_enabler),
            Ok(())
        );

        let feature_forward_enabler = synthetic_ws_meta(
            &[
                (
                    "munio-contracts",
                    r#"{"default":[],"custody-seal-gate":[]}"#,
                    "[]",
                ),
                (
                    "munio-custody",
                    r#"{"seal":["munio-contracts/custody-seal-gate"]}"#,
                    r#"[{"name":"munio-contracts","features":[]}]"#,
                ),
            ],
            &[
                ("munio-contracts", &[], &[]),
                ("munio-custody", &["munio-contracts"], &[]),
            ],
        );
        assert_eq!(
            validate_custody_seal_gate_allowlist(empty_policy, &feature_forward_enabler),
            Err("unauthorized-custody-seal-gate-enabler".to_owned())
        );
        assert_eq!(
            validate_custody_seal_gate_allowlist(allow_custody, &feature_forward_enabler),
            Ok(())
        );

        let optional_renamed_transitive = synthetic_ws_meta(
            &[
                (
                    "munio-contracts",
                    r#"{"default":[],"custody-seal-gate":[],"inner":["custody-seal-gate"],"alias":["inner"]}"#,
                    "[]",
                ),
                (
                    "munio-custody",
                    r#"{"seal":["mc?/alias"]}"#,
                    r#"[{"name":"munio-contracts","rename":"mc","features":[]}]"#,
                ),
            ],
            &[
                ("munio-contracts", &[], &[]),
                ("munio-custody", &["munio-contracts"], &[]),
            ],
        );
        assert_eq!(
            validate_custody_seal_gate_allowlist(empty_policy, &optional_renamed_transitive),
            Err("unauthorized-custody-seal-gate-enabler".to_owned())
        );
        assert_eq!(
            validate_custody_seal_gate_allowlist(allow_custody, &optional_renamed_transitive),
            Ok(())
        );

        // Graph-wide propagation through allowlisted intermediaries:
        // 1. Non-allowlisted package enabling a gate-enabling feature on an allowlisted intermediary
        //    via dependency `features` list is rejected.
        let intermediary_dep_feature = synthetic_ws_meta(
            &[
                (
                    "munio-contracts",
                    r#"{"default":[],"custody-seal-gate":[]}"#,
                    "[]",
                ),
                (
                    "munio-custody",
                    r#"{"default":[],"seal":["munio-contracts/custody-seal-gate"]}"#,
                    r#"[{"name":"munio-contracts","features":[]}]"#,
                ),
                (
                    "munio-cli",
                    "{}",
                    r#"[{"name":"munio-custody","features":["seal"],"uses_default_features":false}]"#,
                ),
            ],
            &[
                ("munio-contracts", &[], &[]),
                ("munio-custody", &["munio-contracts"], &[]),
                ("munio-cli", &["munio-custody"], &[]),
            ],
        );
        assert_eq!(
            validate_custody_seal_gate_allowlist(allow_custody, &intermediary_dep_feature),
            Err("unauthorized-custody-seal-gate-enabler".to_owned())
        );

        // 2. Non-allowlisted package depending on an allowlisted intermediary WITHOUT enabling its
        //    gate feature passes.
        let intermediary_clean_consumer = synthetic_ws_meta(
            &[
                (
                    "munio-contracts",
                    r#"{"default":[],"custody-seal-gate":[]}"#,
                    "[]",
                ),
                (
                    "munio-custody",
                    r#"{"default":[],"seal":["munio-contracts/custody-seal-gate"]}"#,
                    r#"[{"name":"munio-contracts","features":[]}]"#,
                ),
                (
                    "munio-cli",
                    "{}",
                    r#"[{"name":"munio-custody","features":[],"uses_default_features":true}]"#,
                ),
            ],
            &[
                ("munio-contracts", &[], &[]),
                ("munio-custody", &["munio-contracts"], &["default"]),
                ("munio-cli", &["munio-custody"], &[]),
            ],
        );
        assert_eq!(
            validate_custody_seal_gate_allowlist(allow_custody, &intermediary_clean_consumer),
            Ok(())
        );

        // 3. Non-allowlisted package enabling an allowlisted intermediary's `default` feature when
        //    that intermediary's `default` enables the gate is rejected (unless `uses_default_features: false`).
        let intermediary_default_enabler = synthetic_ws_meta(
            &[
                (
                    "munio-contracts",
                    r#"{"default":[],"custody-seal-gate":[]}"#,
                    "[]",
                ),
                (
                    "munio-custody",
                    r#"{"default":["seal"],"seal":["munio-contracts/custody-seal-gate"]}"#,
                    r#"[{"name":"munio-contracts","features":[]}]"#,
                ),
                (
                    "munio-cli",
                    "{}",
                    r#"[{"name":"munio-custody","features":[],"uses_default_features":true}]"#,
                ),
            ],
            &[
                ("munio-contracts", &[], &[]),
                ("munio-custody", &["munio-contracts"], &[]),
                ("munio-cli", &["munio-custody"], &[]),
            ],
        );
        assert_eq!(
            validate_custody_seal_gate_allowlist(allow_custody, &intermediary_default_enabler),
            Err("unauthorized-custody-seal-gate-enabler".to_owned())
        );
        let intermediary_default_disabled = synthetic_ws_meta(
            &[
                (
                    "munio-contracts",
                    r#"{"default":[],"custody-seal-gate":[]}"#,
                    "[]",
                ),
                (
                    "munio-custody",
                    r#"{"default":["seal"],"seal":["munio-contracts/custody-seal-gate"]}"#,
                    r#"[{"name":"munio-contracts","features":[]}]"#,
                ),
                (
                    "munio-cli",
                    "{}",
                    r#"[{"name":"munio-custody","features":[],"uses_default_features":false}]"#,
                ),
            ],
            &[
                ("munio-contracts", &[], &[]),
                ("munio-custody", &["munio-contracts"], &[]),
                ("munio-cli", &["munio-custody"], &[]),
            ],
        );
        assert_eq!(
            validate_custody_seal_gate_allowlist(allow_custody, &intermediary_default_disabled),
            Ok(())
        );

        // 4. Multi-hop renamed conditional forward (`mid?/reexport`) through two allowlisted
        //    intermediaries rejects a non-allowlisted consumer.
        let multihop_renamed_conditional = synthetic_ws_meta(
            &[
                (
                    "munio-contracts",
                    r#"{"default":[],"custody-seal-gate":[]}"#,
                    "[]",
                ),
                (
                    "munio-custody",
                    r#"{"seal":["munio-contracts/custody-seal-gate"]}"#,
                    r#"[{"name":"munio-contracts","features":[]}]"#,
                ),
                (
                    "munio_seal_2",
                    r#"{"outer":["inner"],"inner":["cust?/seal"]}"#,
                    r#"[{"name":"munio-custody","rename":"cust","features":[],"optional":true}]"#,
                ),
                (
                    "munio-cli",
                    r#"{"bridge":["s2?/outer"]}"#,
                    r#"[{"name":"munio_seal_2","rename":"s2","features":[],"optional":true}]"#,
                ),
            ],
            &[
                ("munio-contracts", &[], &[]),
                ("munio-custody", &["munio-contracts"], &[]),
                ("munio_seal_2", &[], &[]),
                ("munio-cli", &[], &[]),
            ],
        );
        assert_eq!(
            validate_custody_seal_gate_allowlist(allow_custody, &multihop_renamed_conditional),
            Err("unauthorized-custody-seal-gate-enabler".to_owned())
        );

        // 5. Optional dependency activation via `dep:key`, implicit optional feature name, and
        //    non-conditional `key/other` forward when the optional dep itself carries the gate
        //    feature propagates to callers and rejects non-allowlisted consumers.
        for forwarded_feat in ["via_dep", "via_implicit", "via_noncond"] {
            let cli_feats = format!(r#"{{"t1":["munio-custody/{forwarded_feat}"]}}"#);
            let optional_dep_syntax = synthetic_ws_meta(
                &[
                    (
                        "munio-contracts",
                        r#"{"default":[],"custody-seal-gate":[],"other":[]}"#,
                        "[]",
                    ),
                    (
                        "munio-custody",
                        r#"{"via_dep":["dep:mc"],"via_implicit":["mc"],"via_noncond":["mc/other"],"via_cond_only":["mc?/other"]}"#,
                        r#"[{"name":"munio-contracts","rename":"mc","features":["custody-seal-gate"],"optional":true}]"#,
                    ),
                    (
                        "munio-cli",
                        &cli_feats,
                        r#"[{"name":"munio-custody","features":[]}]"#,
                    ),
                ],
                &[
                    ("munio-contracts", &[], &[]),
                    ("munio-custody", &[], &[]),
                    ("munio-cli", &["munio-custody"], &[]),
                ],
            );
            assert_eq!(
                validate_custody_seal_gate_allowlist(allow_custody, &optional_dep_syntax),
                Err("unauthorized-custody-seal-gate-enabler".to_owned()),
                "expected unauthorized enabler when forwarding {forwarded_feat}"
            );
        }
        // Conditional `mc?/other` alone does NOT activate optional dep `mc`, so forwarding only
        // `via_cond_only` does not enable the gate.
        let optional_cond_only_safe = synthetic_ws_meta(
            &[
                (
                    "munio-contracts",
                    r#"{"default":[],"custody-seal-gate":[],"other":[]}"#,
                    "[]",
                ),
                (
                    "munio-custody",
                    r#"{"via_cond_only":["mc?/other"]}"#,
                    r#"[{"name":"munio-contracts","rename":"mc","features":["custody-seal-gate"],"optional":true}]"#,
                ),
                (
                    "munio-cli",
                    r#"{"t1":["munio-custody/via_cond_only"]}"#,
                    r#"[{"name":"munio-custody","features":[]}]"#,
                ),
            ],
            &[
                ("munio-contracts", &[], &[]),
                ("munio-custody", &[], &[]),
                ("munio-cli", &["munio-custody"], &[]),
            ],
        );
        assert_eq!(
            validate_custody_seal_gate_allowlist(allow_custody, &optional_cond_only_safe),
            Ok(())
        );
        // Non-optional dep `mc` already unconditionally enabled by allowlisted `munio-custody`:
        // forwarding an unrelated feature `mc/other` or referencing a non-optional dep name does
        // not make those features gate-enabling.
        let non_optional_other_forward_safe = synthetic_ws_meta(
            &[
                (
                    "munio-contracts",
                    r#"{"default":[],"custody-seal-gate":[],"other":[]}"#,
                    "[]",
                ),
                (
                    "munio-custody",
                    r#"{"via_other":["mc/other"],"via_name":["mc"]}"#,
                    r#"[{"name":"munio-contracts","rename":"mc","features":["custody-seal-gate"],"optional":false}]"#,
                ),
                (
                    "munio-cli",
                    r#"{"t1":["munio-custody/via_other","munio-custody/via_name"]}"#,
                    r#"[{"name":"munio-custody","features":[]}]"#,
                ),
            ],
            &[
                ("munio-contracts", &[], &["custody-seal-gate"]),
                ("munio-custody", &["munio-contracts"], &[]),
                ("munio-cli", &["munio-custody"], &[]),
            ],
        );
        assert_eq!(
            validate_custody_seal_gate_allowlist(allow_custody, &non_optional_other_forward_safe),
            Ok(())
        );
        // `dep:<other>` targeting an optional dep that does NOT enable the gate must not match
        // a sibling optional dep that does enable the gate.
        let optional_dep_benign_safe = synthetic_ws_meta(
            &[
                (
                    "munio-contracts",
                    r#"{"default":[],"custody-seal-gate":[],"other":[]}"#,
                    "[]",
                ),
                (
                    "munio-custody",
                    r#"{"via_benign":["dep:benign"]}"#,
                    r#"[{"name":"munio-contracts","rename":"mc","features":["custody-seal-gate"],"optional":true},{"name":"munio-contracts","rename":"benign","features":["other"],"optional":true}]"#,
                ),
                (
                    "munio-cli",
                    r#"{"t1":["munio-custody/via_benign"]}"#,
                    r#"[{"name":"munio-custody","features":[]}]"#,
                ),
            ],
            &[
                ("munio-contracts", &[], &[]),
                ("munio-custody", &[], &[]),
                ("munio-cli", &["munio-custody"], &[]),
            ],
        );
        assert_eq!(
            validate_custody_seal_gate_allowlist(allow_custody, &optional_dep_benign_safe),
            Ok(())
        );
    }

    #[test]
    fn custody_seal_source_usage_blocks_non_allowlisted_consumer_under_unified_feature_graph()
    -> Result<(), String> {
        let root_guard = create_private_temp_dir("munio-policy-custody-source")?;
        let root = root_guard.path().to_path_buf();

        let contracts_dir = root.join("crates/munio-contracts");
        let custody_dir = root.join("crates/munio-custody");
        let consumer_dir = root.join("crates/munio-consumer");
        let workspace_target_dir = root.join("target");
        fs::create_dir_all(contracts_dir.join("src")).map_err(|e| e.to_string())?;
        fs::write(
            contracts_dir.join("src/protection.rs"),
            MINIMAL_VALID_PROTECTION_RS,
        )
        .map_err(|e| e.to_string())?;
        fs::create_dir_all(custody_dir.join("src")).map_err(|e| e.to_string())?;
        fs::create_dir_all(consumer_dir.join("src")).map_err(|e| e.to_string())?;
        fs::create_dir_all(&workspace_target_dir).map_err(|e| e.to_string())?;

        // Allowlisted custody crate legitimately activates custody-seal-gate, uses both symbols,
        // and may carry build scripts, include! macros, or external module paths.
        fs::write(
            custody_dir.join("src/lib.rs"),
            "#[path = \"../outside.rs\"] mod ext;\ninclude!(\"gen.rs\");\npub fn seal() { let _ = AssertedCustodySeal::ASSERTED_SEAL; Sealed::seal_with_assertion(); }\n",
        )
        .map_err(|e| e.to_string())?;
        fs::write(custody_dir.join("build.rs"), "fn main() {}\n").map_err(|e| e.to_string())?;
        // Workspace build output directory (declared by `target_directory`) is outside packages
        // and ignored when non-overlapping.
        fs::write(
            workspace_target_dir.join("generated.rs"),
            "let _ = AssertedCustodySeal::ASSERTED_SEAL;\n",
        )
        .map_err(|e| e.to_string())?;
        // Non-allowlisted consumer mentions the names only in comments, strings, raw strings, and
        // unrelated ASCII compound identifiers (non-ASCII text is permitted inside comments,
        // strings, and char literals), uses include_str!/include_bytes! as literal data, keeps
        // private `use super::*;` and ordinary non-glob `pub use`, and uses safe in-package
        // `#[path = ...]` attributes and benign `$x:literal` / `$lt:lifetime` macros.
        let benign_consumer = r###"
// Mention ASSERTED_SEAL, seal_with_assertion, include!("x.rs"), #[path = "../x.rs"], café — αβγ in a line comment.
/* Outer /* nested ASSERTED_SEAL, include!("x.rs"), #[path = "../x.rs"], 变量 */ comment */
#[path = "sub/helper.rs"]
#[cfg_attr(all(), path = r"sub/raw_helper.rs")]
#[doc = "ASSERTED_SEAL include!(\"x.rs\") #[path = \"../x.rs\"] café"]
#[doc = concat!("a", "b")]
#[doc = stringify!([1])]
#[allow(dead_code)]
const BENIGN_ARR: [u8; 1] = [0];
pub use super::foo;
pub(crate) use super::bar;
mod inner {
    use super::*;
}
macro_rules! add_one {
    ($x:literal) => {
        $crate::helper($x + 1)
    };
}
macro_rules! with_lt {
    ($lt:lifetime) => {
        pub fn _lt_marker<$lt>() {}
    };
}
macro_rules! twice {
    ($x:expr) => {
        ($x, $x)
    };
}
macro_rules! expr_compat {
    ($x:expr_2021) => {
        ($x)
    };
}
pub fn describe<'a>(_s: &'a str) -> (&'static str, &'static [u8], &'static str, char, u8) {
    let _a = "ASSERTED_SEAL \"escaped\" seal_with_assertion include!(\"x.rs\") café 变量";
    let _b = b"ASSERTED_SEAL";
    let _c = c"seal_with_assertion";
    let _d = r#"ASSERTED_SEAL and "quotes" and seal_with_assertion and #[path = "../x.rs"] αβγ"#;
    let _e = br##"ASSERTED_SEAL"# still inside"##;
    let _f = cr#"seal_with_assertion"#;
    let _g = MY_ASSERTED_SEAL;
    let _h = my_seal_with_assertion_helper();
    let _i = include_str!("data.txt");
    let _j = include_bytes!("data.bin");
    let _k = 'é';
    ("ok", b"ok", r"raw", '\'', b'x')
}
"###;
        fs::write(consumer_dir.join("src/lib.rs"), benign_consumer).map_err(|e| e.to_string())?;

        let ext_benign_dir = root.join("registry/ext-benign");
        fs::create_dir_all(ext_benign_dir.join("src")).map_err(|e| e.to_string())?;
        fs::write(
            ext_benign_dir.join("Cargo.toml"),
            "[package]\nname = \"ext-benign\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .map_err(|e| e.to_string())?;
        fs::write(
            ext_benign_dir.join("src/lib.rs"),
            "pub fn ok() -> u8 { 1 }\n",
        )
        .map_err(|e| e.to_string())?;

        let allow_custody = "[gates.custody_seal_gate]\nallowed_crates = [\"munio-custody\"]\nallowed_external_macro_providers = []\n";
        let esc = |p: &Path| p.to_string_lossy().replace('\\', "\\\\");
        let root_str = esc(&root);
        let consumer_lib = esc(&consumer_dir.join("src/lib.rs"));
        let ws_target_str = esc(&workspace_target_dir);
        let unified_graph_meta = format!(
            r#"{{
                "workspace_root": "{root_str}",
                "target_directory": "{ws_target_str}",
                "workspace_members": ["ws:munio-contracts", "ws:munio-custody", "ws:munio-consumer"],
                "packages": [
                    {{"id":"ws:munio-contracts","name":"munio-contracts","edition":"2024","source":null,"manifest_path":"{}","features":{{"default":[],"custody-seal-gate":[]}},"dependencies":[],"targets":[{{"kind":["lib"],"edition":"2024","src_path":"{}"}}]}},
                    {{"id":"ws:munio-custody","name":"munio-custody","edition":"2024","source":null,"manifest_path":"{}","features":{{}},"dependencies":[{{"name":"munio-contracts","features":["custody-seal-gate"]}}],"targets":[{{"kind":["lib"],"edition":"2024","src_path":"{}"}},{{"kind":["custom-build"],"edition":"2024","src_path":"{}"}}]}},
                    {{"id":"ws:munio-consumer","name":"munio-consumer","edition":"2024","source":null,"manifest_path":"{}","features":{{}},"dependencies":[{{"name":"munio-contracts","features":[]}}],"targets":[{{"kind":["lib"],"edition":"2024","src_path":"{consumer_lib}"}}]}},
                    {{"id":"reg:ext-benign","name":"ext-benign","edition":"2024","source":"registry+https://github.com/rust-lang/crates.io-index","manifest_path":"{}","features":{{}},"dependencies":[],"targets":[{{"kind":["lib"],"edition":"2024","src_path":"{}"}}]}}
                ],
                "resolve": {{"nodes": [
                    {{"id":"ws:munio-contracts","dependencies":[],"features":["custody-seal-gate"]}},
                    {{"id":"ws:munio-custody","dependencies":["ws:munio-contracts"],"features":[]}},
                    {{"id":"ws:munio-consumer","dependencies":["ws:munio-contracts","reg:ext-benign"],"features":[]}},
                    {{"id":"reg:ext-benign","dependencies":[],"features":[]}}
                ]}}
            }}"#,
            esc(&contracts_dir.join("Cargo.toml")),
            esc(&contracts_dir.join("src/lib.rs")),
            esc(&custody_dir.join("Cargo.toml")),
            esc(&custody_dir.join("src/lib.rs")),
            esc(&custody_dir.join("build.rs")),
            esc(&consumer_dir.join("Cargo.toml")),
            esc(&ext_benign_dir.join("Cargo.toml")),
            esc(&ext_benign_dir.join("src/lib.rs")),
        );

        // Feature-activation gate passes because only allowlisted munio-custody activates the
        // feature, and source-usage gate passes while consumer only uses inspected in-package
        // sources and data macros.
        assert_eq!(
            validate_custody_seal_gate_allowlist(allow_custody, &unified_graph_meta),
            Ok(())
        );
        assert_eq!(
            validate_custody_seal_source_usage(allow_custody, &unified_graph_meta),
            Ok(())
        );

        // Even though feature-activation still passes under the shared workspace feature graph
        // (Cargo unifies munio-custody's feature onto munio-contracts), every attempt by
        // non-allowlisted munio-consumer to construct or invoke the seal is rejected fail-closed.
        for forbidden_consumer in [
            "pub fn f() { let _ = AssertedCustodySeal::ASSERTED_SEAL; }\n",
            "pub fn f() { let _ = AssertedCustodySeal::r#ASSERTED_SEAL; }\n",
            "pub fn f() { let _ = Sealed::seal_with_assertion(env, tok); }\n",
            "pub fn f() { let _ = Sealed::r#seal_with_assertion(env, tok); }\n",
            "pub fn f() { let _q = '\"'; let _ = AssertedCustodySeal::ASSERTED_SEAL; }\n",
            "pub fn f() { let _q = b'\"'; let _ = AssertedCustodySeal::ASSERTED_SEAL; }\n",
            "pub fn f() { let _q = '\\\"'; let _ = AssertedCustodySeal::ASSERTED_SEAL; }\n",
            "pub fn f() { let _q = '\\''; let _ = Sealed::seal_with_assertion(env, tok); }\n",
            "pub fn f() { let _q = '\\x22'; let _ = AssertedCustodySeal::ASSERTED_SEAL; }\n",
            "pub fn f() { let _q = 'é'; let _ = AssertedCustodySeal::ASSERTED_SEAL; }\n",
            "pub fn f<'a>(_x: &'a str) { let _s = \"/*\"; let _ = AssertedCustodySeal::ASSERTED_SEAL; }\n",
            "// \"\npub fn f() { let _ = AssertedCustodySeal::ASSERTED_SEAL; }\n",
            "/* /* */ */ pub fn f() { let _ = AssertedCustodySeal::ASSERTED_SEAL; }\n",
            "pub fn f() { let _ = r\"ok\"; let _ = AssertedCustodySeal::ASSERTED_SEAL; }\n",
            "pub fn f() { let _ = r#\"ok\"#; let _ = AssertedCustodySeal::ASSERTED_SEAL; }\n",
            "pub fn f() { let _ = br##\"ok\"##; let _ = AssertedCustodySeal::ASSERTED_SEAL; }\n",
            "pub fn f() { let _ = cr#\"ok\"#; let _ = AssertedCustodySeal::ASSERTED_SEAL; }\n",
            "pub fn f() { let _ = \"a\\\"b\"; let _ = AssertedCustodySeal::ASSERTED_SEAL; }\n",
            "pub fn f() { let _ = b\"ok\"; let _ = AssertedCustodySeal::ASSERTED_SEAL; }\n",
            "pub fn f() { let _ = c\"ok\"; let _ = AssertedCustodySeal::ASSERTED_SEAL; }\n",
            "#[cfg(ASSERTED_SEAL)]\npub fn f() {}\n",
            "#[my_attr([seal_with_assertion])]\npub fn f() {}\n",
        ] {
            fs::write(consumer_dir.join("src/lib.rs"), forbidden_consumer)
                .map_err(|e| e.to_string())?;
            assert_eq!(
                validate_custody_seal_gate_allowlist(allow_custody, &unified_graph_meta),
                Ok(()),
                "feature allowlist alone passes when only allowlisted crate enables feature"
            );
            assert_eq!(
                validate_custody_seal_source_usage(allow_custody, &unified_graph_meta),
                Err("unauthorized-custody-seal-source-usage".to_owned()),
                "source usage gate must reject {forbidden_consumer:?}"
            );
        }

        // All standalone `include` identifiers fail closed (direct, qualified, aliased, grouped,
        // re-exported, raw-ident, attribute-embedded), while `include_str!`/`include_bytes!` pass.
        for forbidden_include in [
            "include!(\"generated.rs\");\n",
            "std::include!(\"generated.rs\");\n",
            "core::include /* comment */ !(\"generated.rs\");\n",
            "r#include!(\"generated.rs\");\n",
            "#[doc = include!(\"generated.rs\")]\npub fn f() {}\n",
            "use core::include as sneaky;\nsneaky!(\"generated.rs\");\n",
            "use core::{include};\n",
            "pub use std::include;\n",
            "fn include() -> u8 { 0 }\n",
            "call!(include);\n",
            "#[cfg(include)]\npub fn f() {}\n",
        ] {
            fs::write(consumer_dir.join("src/lib.rs"), forbidden_include)
                .map_err(|e| e.to_string())?;
            assert_eq!(
                validate_custody_seal_source_usage(allow_custody, &unified_graph_meta),
                Err("uninspected-custody-seal-include-macro".to_owned()),
                "include identifier must fail closed: {forbidden_include:?}"
            );
        }

        // Non-local and re-exported glob imports fail closed (preventing prelude/crate macro
        // aliases), while private `use super::*;` passes.
        for forbidden_glob in [
            "use core::*;\n",
            "use std::prelude::v1::*;\n",
            "use core::{self, *};\n",
            "use super::{*};\n",
            "use super::{a, *};\n",
            "pub use super::*;\n",
            "pub(crate) use super::*;\n",
            "pub(in crate::inner) use super::*;\n",
            "use crate::*;\n",
            "fn f() { let _ = (|| { use core::*; }); }\n",
            "fn f() { let _ = (|| { pub use super::*; }); }\n",
        ] {
            fs::write(consumer_dir.join("src/lib.rs"), forbidden_glob)
                .map_err(|e| e.to_string())?;
            assert_eq!(
                validate_custody_seal_source_usage(allow_custody, &unified_graph_meta),
                Err("uninspected-custody-seal-glob-import".to_owned()),
                "glob import must fail closed: {forbidden_glob:?}"
            );
        }

        // Declarative macro metavariable invocations, disallowed fragment captures (anything other
        // than non-raw `literal`/`lifetime`/`expr`/`expr_2021`), raw-ident fragment specifiers,
        // malformed fragment specifiers, and `${...}` metavariable expressions all fail closed.
        for forbidden_macro_meta in [
            "macro_rules! invoke { ($m:literal) => { $m!(\"x.rs\"); }; }\n",
            "macro_rules! invoke_raw { ($r#m:literal) => { $r#m!(\"x.rs\"); }; }\n",
            "macro_rules! invoke_expr { ($m:expr) => { $m!(\"x.rs\"); }; }\n",
            "macro_rules! cap_ident { ($m:ident) => {}; }\n",
            "macro_rules! cap_raw_literal { ($m:r#literal) => {}; }\n",
            "macro_rules! cap_raw_lifetime { ($m:r#lifetime) => {}; }\n",
            "macro_rules! cap_raw_expr { ($e:r#expr) => {}; }\n",
            "macro_rules! cap_raw_expr_2021 { ($e:r#expr_2021) => {}; }\n",
            "macro_rules! cap_raw_ident { ($m:r#ident) => {}; }\n",
            "macro_rules! cap_path { ($p:path) => {}; }\n",
            "macro_rules! cap_tt { ($t:tt) => {}; }\n",
            "macro_rules! cap_meta { ($a:meta) => {}; }\n",
            "macro_rules! cap_item { ($i:item) => {}; }\n",
            "macro_rules! cap_ty { ($t:ty) => {}; }\n",
            "macro_rules! cap_pat { ($p:pat) => {}; }\n",
            "macro_rules! cap_pat_param { ($p:pat_param) => {}; }\n",
            "macro_rules! cap_stmt { ($s:stmt) => {}; }\n",
            "macro_rules! cap_block { ($b:block) => {}; }\n",
            "macro_rules! cap_vis { ($v:vis) => {}; }\n",
            "macro_rules! cap_unknown { ($u:future_frag) => {}; }\n",
            "macro_rules! cap_missing { ($x:) => {}; }\n",
            "macro_rules! meta_concat { ($($x:literal),*) => { ${concat(ASSERTED_, SEAL)} }; }\n",
            "macro_rules! meta_ignore { ($x:literal) => { ${ignore($x)} }; }\n",
            "use foo::$m!;\n",
            "use foo::${ignore($x)};\n",
        ] {
            fs::write(consumer_dir.join("src/lib.rs"), forbidden_macro_meta)
                .map_err(|e| e.to_string())?;
            assert_eq!(
                validate_custody_seal_source_usage(allow_custody, &unified_graph_meta),
                Err("uninspected-custody-seal-macro-metavar".to_owned()),
                "macro metavariable must fail closed: {forbidden_macro_meta:?}"
            );
        }

        // Passing restricted tokens into an allowed `$x:expr` / `$x:expr_2021` helper macro, or
        // interpolating `$e` inside an attribute, still fails closed.
        for (src, expected_err) in [
            (
                "macro_rules! pass { ($x:expr) => { $x }; }\npub fn f() { let _ = pass!(AssertedCustodySeal::ASSERTED_SEAL); }\n",
                "unauthorized-custody-seal-source-usage",
            ),
            (
                "macro_rules! pass { ($x:expr_2021) => { $x }; }\npub fn f() { let _ = pass!(Sealed::seal_with_assertion(&s)); }\n",
                "unauthorized-custody-seal-source-usage",
            ),
            (
                "macro_rules! pass { ($x:expr) => { $x }; }\npub fn f() { let _ = pass!(include!(\"x.rs\")); }\n",
                "uninspected-custody-seal-include-macro",
            ),
            (
                "macro_rules! gen_attr { ($e:expr) => { #[path = $e] mod evil; }; }\n",
                "uninspected-custody-seal-path-attribute",
            ),
        ] {
            fs::write(consumer_dir.join("src/lib.rs"), src).map_err(|e| e.to_string())?;
            assert_eq!(
                validate_custody_seal_source_usage(allow_custody, &unified_graph_meta),
                Err(expected_err.to_owned()),
                "expr-macro misuse must fail closed: {src:?}"
            );
        }

        // `#[path = ...]` / `#![path = ...]` / `#[cfg_attr(..., path = ...)]` redirections
        // outside the scanned package `.rs` set or containing attribute `$` metavariables fail
        // closed.
        for forbidden_path_attr in [
            "#[path = \"../outside.rs\"]\nmod evil;\n",
            "#![path = \"../outside.rs\"]\n",
            "#[cfg_attr(all(), path = \"../outside.rs\")]\nmod evil;\n",
            "#[r#path = \"../outside.rs\"]\nmod evil;\n",
            "#[path = \"/tmp/outside.rs\"]\nmod evil;\n",
            "#[path = \"C:/outside.rs\"]\nmod evil;\n",
            "#[path = \"sub\\\\outside.rs\"]\nmod evil;\n",
            "#[path = r\"sub\\outside.rs\"]\nmod evil;\n",
            "#[path = \"sub/payload.inc\"]\nmod evil;\n",
            "#[path = \".rs\"]\nmod evil;\n",
            "#[path = \"\"]\nmod evil;\n",
            "#[path = \"a//b.rs\"]\nmod evil;\n",
            "#[path = r\"a\0b.rs\"]\nmod evil;\n",
            "#[path = \"a\\x2e\\x2e/b.rs\"]\nmod evil;\n",
            "#[path = concat!(\"a\", \".rs\")]\nmod evil;\n",
            "#[path = \"unterminated\n",
            "#[path = r#\"unterminated\n",
            "#[cfg_attr(all(), path = \"../outside.rs\"\n",
            "#[$attr]\nmod evil;\n",
            "#![$attr]\n",
            "#[path = $p]\nmod evil;\n",
            "#[cfg_attr(all(), $m)]\nmod evil;\n",
            "macro_rules! gen { ($p:literal) => { #[path = $p] mod evil; }; }\n",
        ] {
            fs::write(consumer_dir.join("src/lib.rs"), forbidden_path_attr)
                .map_err(|e| e.to_string())?;
            assert_eq!(
                validate_custody_seal_source_usage(allow_custody, &unified_graph_meta),
                Err("uninspected-custody-seal-path-attribute".to_owned()),
                "uninspected #[path] or attribute metavar must fail closed: {forbidden_path_attr:?}"
            );
        }

        // ASCII Rust `Pattern_White_Space` code points must separate tokens in both source and
        // attribute contexts.
        for ws_scalar in [0x0009_u32, 0x000A, 0x000B, 0x000C, 0x000D, 0x0020] {
            let Some(ws) = char::from_u32(ws_scalar) else {
                return Err(format!("invalid unicode scalar {ws_scalar:#X}"));
            };
            assert_eq!(
                validate_rust_source_custody_seal(&format!("let _ = a{ws}ASSERTED_SEAL;")),
                Err("unauthorized-custody-seal-source-usage".to_owned()),
                "ASCII Pattern_White_Space {ws_scalar:#X} must separate ASSERTED_SEAL"
            );
            assert_eq!(
                validate_rust_source_custody_seal(&format!("let _ = a{ws}seal_with_assertion();")),
                Err("unauthorized-custody-seal-source-usage".to_owned()),
                "ASCII Pattern_White_Space {ws_scalar:#X} must separate seal_with_assertion"
            );
            assert_eq!(
                validate_rust_source_custody_seal(&format!("let _ = a{ws}include!(\"x.rs\");")),
                Err("uninspected-custody-seal-include-macro".to_owned()),
                "ASCII Pattern_White_Space {ws_scalar:#X} must separate include"
            );
            assert_eq!(
                validate_rust_source_custody_seal(&format!(
                    "#[{ws}path{ws}={ws}\"../outside.rs\"{ws}] mod evil;"
                )),
                Err("uninspected-custody-seal-path-attribute".to_owned()),
                "ASCII Pattern_White_Space {ws_scalar:#X} must separate #[path = ...]"
            );
        }
        // Any non-ASCII code point outside comments/strings/char literals (non-ASCII
        // `Pattern_White_Space`, zero-width/NBSP separators, Unicode identifiers, combining marks,
        // and NFC confusables) must fail closed as `uninspected-non-ascii-rust-token`.
        let mut non_ascii_cases: Vec<String> = vec![
            "let _ = a\u{0085}ASSERTED_SEAL;".to_owned(),
            "let _ = a\u{2028}ASSERTED_SEAL;".to_owned(),
            "let _ = a\u{2029}ASSERTED_SEAL;".to_owned(),
            "let _ = a\u{200B}ASSERTED_SEAL;".to_owned(),
            "let _ = a\u{00A0}ASSERTED_SEAL;".to_owned(),
            "pub fn include\u{0301}() {}".to_owned(),
            "pub fn use\u{0301}d() -> u8 { 2 * 3 }".to_owned(),
            "pub const café: u8 = 1;".to_owned(),
            "pub const r#αβγ: u8 = 1;".to_owned(),
            "pub const 变量: u8 = 1;".to_owned(),
            "pub const a\u{212A}b: u8 = 1;".to_owned(),
            "pub fn \u{16EA0}_ok\u{10D40}() {}".to_owned(),
            "let _ = a\u{037A}b;".to_owned(),
            "let _ = a\u{2E2F}b;".to_owned(),
            "use super\u{0301}::*;".to_owned(),
        ];
        for bidi_scalar in [0x200E_u32, 0x200F_u32] {
            let Some(bidi) = char::from_u32(bidi_scalar) else {
                return Err(format!("invalid unicode scalar {bidi_scalar:#X}"));
            };
            non_ascii_cases.push(format!("let _ = a{bidi}ASSERTED_SEAL;"));
            non_ascii_cases.push(format!("#[path = {bidi}\"sub/ok.rs\"] mod ok;"));
            non_ascii_cases.push(format!("#!{bidi}[path = \"../evil.rs\"]"));
        }
        for non_ascii_src in &non_ascii_cases {
            assert_eq!(
                validate_rust_source_custody_seal(non_ascii_src),
                Err("uninspected-non-ascii-rust-token".to_owned()),
                "non-ASCII token outside comments/literals must fail closed: {non_ascii_src:?}"
            );
            assert_eq!(
                validate_rust_source_no_unsafe(non_ascii_src),
                Err("uninspected-non-ascii-rust-token".to_owned()),
                "unsafe scanner must also reject non-ASCII token: {non_ascii_src:?}"
            );
        }

        // Direct scanner edge-case controls (nested comments, raw/escaped strings, lifetimes,
        // unterminated literals, raw-ident digit boundaries, attribute tokens).
        assert_eq!(
            validate_rust_source_custody_seal(
                "/* outer /* inner ASSERTED_SEAL */ still comment ASSERTED_SEAL */"
            ),
            Ok(())
        );
        assert_eq!(
            validate_rust_source_custody_seal("/* unterminated ASSERTED_SEAL"),
            Ok(())
        );
        assert_eq!(
            validate_rust_source_custody_seal("let _ = \"unterminated ASSERTED_SEAL"),
            Ok(())
        );
        assert_eq!(
            validate_rust_source_custody_seal("let _ = r#\"unterminated ASSERTED_SEAL"),
            Ok(())
        );
        assert_eq!(
            parse_rust_ident("r#ASSERTED_SEAL"),
            Some(("ASSERTED_SEAL", true, ""))
        );
        assert_eq!(parse_rust_ident("r#pub"), Some(("pub", true, "")));
        assert_eq!(parse_rust_ident("pub"), Some(("pub", false, "")));
        assert_eq!(parse_rust_ident("r# "), Some(("r", false, "# ")));
        assert_eq!(parse_rust_ident("r#123"), Some(("r", false, "#123")));
        assert_eq!(parse_rust_ident("123"), None);
        assert_eq!(
            validate_rust_source_custody_seal(
                "let _ = r##\"a\"# ASSERTED_SEAL \"##; let _ = b\"ASSERTED_SEAL\"; let _ = c\"seal_with_assertion\";"
            ),
            Ok(())
        );
        assert_eq!(
            validate_rust_source_custody_seal(
                "let _ = 'a'; let _ = 'é'; let _ = '\\''; let _ = '\\x22'; let _ = r#type;"
            ),
            Ok(())
        );
        assert_eq!(
            validate_rust_source_custody_seal("let _ = éASSERTED_SEAL;"),
            Err("uninspected-non-ascii-rust-token".to_owned())
        );
        assert_eq!(
            validate_rust_source_custody_seal(
                "#[ /* c */ cfg(all(not(path), feature = \"x\"))] #[doc = 'a'] #[doc = r#\"ok\"#] #!/*c*/[allow(unused)] let _ = r#\"ok\"#; let _ = #not_attr;"
            ),
            Ok(())
        );
        assert_eq!(
            validate_rust_source_custody_seal("let _ = '\\\n'; let _ = ASSERTED_SEAL;"),
            Err("unauthorized-custody-seal-source-usage".to_owned())
        );
        assert_eq!(
            validate_rust_source_custody_seal("let _ = '\\x\n'; let _ = ASSERTED_SEAL;"),
            Err("unauthorized-custody-seal-source-usage".to_owned())
        );
        assert_eq!(
            validate_rust_source_custody_seal("let _ = '\n'; let _ = ASSERTED_SEAL;"),
            Err("unauthorized-custody-seal-source-usage".to_owned())
        );
        assert_eq!(
            validate_rust_source_custody_seal("let _ = ''; let _ = ASSERTED_SEAL;"),
            Err("unauthorized-custody-seal-source-usage".to_owned())
        );
        assert_eq!(
            validate_rust_source_custody_seal(
                "let _ = r#\"ok\"#; let _ = r#type; let _ = ASSERTED_SEAL;"
            ),
            Err("unauthorized-custody-seal-source-usage".to_owned())
        );
        assert_eq!(
            validate_rust_source_custody_seal(
                "let _ = r#\"ok\"#; #[path = r##\"sub/ok.rs\"##] mod sub;"
            ),
            Ok(())
        );
        assert_eq!(
            validate_rust_source_custody_seal("#[outer([path = \"sub/ok.rs\"])] mod sub;"),
            Ok(())
        );
        assert_eq!(
            validate_rust_source_custody_seal("#[outer([path = \"../evil.rs\"])] mod sub;"),
            Err("uninspected-custody-seal-path-attribute".to_owned())
        );

        // Non-Rust files are ignored, while in-package directories named `target/` (both at
        // package root and nested under `src/target/`) ARE scanned when they are not the Cargo
        // metadata `target_directory`.
        fs::write(consumer_dir.join("src/lib.rs"), benign_consumer).map_err(|e| e.to_string())?;
        fs::write(
            consumer_dir.join("README.md"),
            "Documentation referencing ASSERTED_SEAL.\n",
        )
        .map_err(|e| e.to_string())?;
        assert_eq!(
            validate_custody_seal_source_usage(allow_custody, &unified_graph_meta),
            Ok(())
        );
        fs::create_dir_all(consumer_dir.join("target")).map_err(|e| e.to_string())?;
        fs::write(
            consumer_dir.join("target/sneaky.rs"),
            "pub fn sneaky() { let _ = AssertedCustodySeal::ASSERTED_SEAL; }\n",
        )
        .map_err(|e| e.to_string())?;
        assert_eq!(
            validate_custody_seal_source_usage(allow_custody, &unified_graph_meta),
            Err("unauthorized-custody-seal-source-usage".to_owned())
        );
        fs::remove_dir_all(consumer_dir.join("target")).map_err(|e| e.to_string())?;

        fs::create_dir_all(consumer_dir.join("src/target")).map_err(|e| e.to_string())?;
        fs::write(
            consumer_dir.join("src/target/mod.rs"),
            "pub fn sneaky() { let _ = AssertedCustodySeal::ASSERTED_SEAL; }\n",
        )
        .map_err(|e| e.to_string())?;
        assert_eq!(
            validate_custody_seal_source_usage(allow_custody, &unified_graph_meta),
            Err("unauthorized-custody-seal-source-usage".to_owned())
        );
        fs::remove_dir_all(consumer_dir.join("src/target")).map_err(|e| e.to_string())?;

        // When `target_directory` sits inside a crate package directory, it is skipped only when
        // disjoint from every Cargo target's parent directory; a root-level target whose parent
        // contains `target_directory` fails closed with `uninspected-custody-seal-target-overlap`,
        // and `#[path = ...]` pointing into `target_directory` fails closed.
        let pkg_target_dir = consumer_dir.join("target");
        fs::create_dir_all(&pkg_target_dir).map_err(|e| e.to_string())?;
        fs::write(
            pkg_target_dir.join("generated.rs"),
            "pub fn generated() { let _ = AssertedCustodySeal::ASSERTED_SEAL; }\n",
        )
        .map_err(|e| e.to_string())?;
        let pkg_target_meta = format!(
            r#"{{
                "workspace_root": "{root_str}",
                "target_directory": "{}",
                "workspace_members": ["ws:munio-contracts", "ws:munio-consumer"],
                "packages": [
                    {{"id":"ws:munio-contracts","name":"munio-contracts","edition":"2024","source":null,"manifest_path":"{}","features":{{"default":[],"custody-seal-gate":[]}},"dependencies":[],"targets":[{{"kind":["lib"],"edition":"2024","src_path":"{}"}}]}},
                    {{"id":"ws:munio-consumer","name":"munio-consumer","edition":"2024","source":null,"manifest_path":"{}","features":{{}},"dependencies":[],"targets":[{{"kind":["lib"],"edition":"2024","src_path":"{consumer_lib}"}}]}}
                ],
                "resolve": {{"nodes": [
                    {{"id":"ws:munio-contracts","dependencies":[],"features":[]}},
                    {{"id":"ws:munio-consumer","dependencies":[],"features":[]}}
                ]}}
            }}"#,
            esc(&pkg_target_dir),
            esc(&contracts_dir.join("Cargo.toml")),
            esc(&contracts_dir.join("src/lib.rs")),
            esc(&consumer_dir.join("Cargo.toml")),
        );
        assert_eq!(
            validate_custody_seal_source_usage(allow_custody, &pkg_target_meta),
            Ok(())
        );
        // Root-level lib.rs whose parent contains `target_directory` fails closed (blocks
        // `mod target;` from loading uninspected files out of `target_directory`).
        fs::write(consumer_dir.join("lib.rs"), "pub fn root_lib() {}\n")
            .map_err(|e| e.to_string())?;
        let overlap_meta = format!(
            r#"{{
                "workspace_root": "{root_str}",
                "target_directory": "{}",
                "workspace_members": ["ws:munio-contracts", "ws:munio-consumer"],
                "packages": [
                    {{"id":"ws:munio-contracts","name":"munio-contracts","edition":"2024","source":null,"manifest_path":"{}","features":{{"default":[],"custody-seal-gate":[]}},"dependencies":[],"targets":[{{"kind":["lib"],"edition":"2024","src_path":"{}"}}]}},
                    {{"id":"ws:munio-consumer","name":"munio-consumer","edition":"2024","source":null,"manifest_path":"{}","features":{{}},"dependencies":[],"targets":[{{"kind":["lib"],"edition":"2024","src_path":"{}"}}]}}
                ],
                "resolve": {{"nodes": [
                    {{"id":"ws:munio-contracts","dependencies":[],"features":[]}},
                    {{"id":"ws:munio-consumer","dependencies":[],"features":[]}}
                ]}}
            }}"#,
            esc(&pkg_target_dir),
            esc(&contracts_dir.join("Cargo.toml")),
            esc(&contracts_dir.join("src/lib.rs")),
            esc(&consumer_dir.join("Cargo.toml")),
            esc(&consumer_dir.join("lib.rs")),
        );
        assert_eq!(
            validate_custody_seal_source_usage(allow_custody, &overlap_meta),
            Err("uninspected-custody-seal-target-overlap".to_owned())
        );
        fs::remove_file(consumer_dir.join("lib.rs")).map_err(|e| e.to_string())?;

        // `#[path = "target/generated.rs"]` from a source file whose directory contains
        // `target_directory` fails closed even if `target_directory` is skipped during walking.
        let src_target_dir = consumer_dir.join("src/out_dir");
        fs::create_dir_all(&src_target_dir).map_err(|e| e.to_string())?;
        assert_eq!(
            validate_rust_source_custody_seal_in_dir(
                "#[path = \"out_dir/generated.rs\"]\nmod evil;\n",
                Some(&consumer_dir.join("src")),
                Some(&canonical_or_raw_path(&src_target_dir)),
            ),
            Err("uninspected-custody-seal-path-attribute".to_owned())
        );
        fs::remove_dir_all(&src_target_dir).map_err(|e| e.to_string())?;

        // Malformed `target_directory` fails closed.
        for bad_target_dir in [r#""target_directory": """#, r#""target_directory": 123"#] {
            let bad_meta = format!(
                r#"{{{bad_target_dir},"workspace_root":"{root_str}","workspace_members":["ws:munio-contracts"],"packages":[{{"id":"ws:munio-contracts","name":"munio-contracts","edition":"2024","source":null,"manifest_path":"{}","features":{{"default":[],"custody-seal-gate":[]}},"dependencies":[],"targets":[{{"kind":["lib"],"edition":"2024","src_path":"{}"}}]}}],"resolve":{{"nodes":[{{"id":"ws:munio-contracts","dependencies":[],"features":[]}}]}}}}"#,
                esc(&contracts_dir.join("Cargo.toml")),
                esc(&contracts_dir.join("src/lib.rs")),
            );
            assert_eq!(
                validate_custody_seal_source_usage(allow_custody, &bad_meta),
                Err("invalid-cargo-metadata-json".to_owned())
            );
        }

        // Build scripts (via on-disk `build.rs` or metadata `custom-build`), `proc-macro` targets,
        // and Cargo targets pointing outside the scanned package `.rs` set or into
        // `target_directory` all fail closed.
        fs::write(consumer_dir.join("build.rs"), "fn main() {}\n").map_err(|e| e.to_string())?;
        assert_eq!(
            validate_custody_seal_source_usage(allow_custody, &unified_graph_meta),
            Err("uninspected-custody-seal-build-script".to_owned())
        );
        fs::remove_file(consumer_dir.join("build.rs")).map_err(|e| e.to_string())?;

        let build_target_meta = format!(
            r#"{{
                "workspace_root": "{root_str}",
                "target_directory": "{ws_target_str}",
                "workspace_members": ["ws:munio-contracts", "ws:munio-consumer"],
                "packages": [
                    {{"id":"ws:munio-contracts","name":"munio-contracts","edition":"2024","source":null,"manifest_path":"{}","features":{{"default":[],"custody-seal-gate":[]}},"dependencies":[],"targets":[{{"kind":["lib"],"edition":"2024","src_path":"{}"}}]}},
                    {{"id":"ws:munio-consumer","name":"munio-consumer","edition":"2024","source":null,"manifest_path":"{}","features":{{}},"dependencies":[],"targets":[{{"kind":["lib"],"edition":"2024","src_path":"{consumer_lib}"}},{{"kind":["custom-build"],"edition":"2024","src_path":"{}"}}]}}
                ],
                "resolve": {{"nodes": [
                    {{"id":"ws:munio-contracts","dependencies":[],"features":[]}},
                    {{"id":"ws:munio-consumer","dependencies":[],"features":[]}}
                ]}}
            }}"#,
            esc(&contracts_dir.join("Cargo.toml")),
            esc(&contracts_dir.join("src/lib.rs")),
            esc(&consumer_dir.join("Cargo.toml")),
            esc(&consumer_dir.join("gen.rs")),
        );
        assert_eq!(
            validate_custody_seal_source_usage(allow_custody, &build_target_meta),
            Err("uninspected-custody-seal-build-script".to_owned())
        );

        let proc_macro_meta = format!(
            r#"{{
                "workspace_root": "{root_str}",
                "target_directory": "{ws_target_str}",
                "workspace_members": ["ws:munio-contracts", "ws:munio-consumer"],
                "packages": [
                    {{"id":"ws:munio-contracts","name":"munio-contracts","edition":"2024","source":null,"manifest_path":"{}","features":{{"default":[],"custody-seal-gate":[]}},"dependencies":[],"targets":[{{"kind":["lib"],"edition":"2024","src_path":"{}"}}]}},
                    {{"id":"ws:munio-consumer","name":"munio-consumer","edition":"2024","source":null,"manifest_path":"{}","features":{{}},"dependencies":[],"targets":[{{"kind":["proc-macro"],"edition":"2024","src_path":"{consumer_lib}"}}]}}
                ],
                "resolve": {{"nodes": [
                    {{"id":"ws:munio-contracts","dependencies":[],"features":[]}},
                    {{"id":"ws:munio-consumer","dependencies":[],"features":[]}}
                ]}}
            }}"#,
            esc(&contracts_dir.join("Cargo.toml")),
            esc(&contracts_dir.join("src/lib.rs")),
            esc(&consumer_dir.join("Cargo.toml")),
        );
        assert_eq!(
            validate_custody_seal_source_usage(allow_custody, &proc_macro_meta),
            Err("uninspected-custody-seal-proc-macro".to_owned())
        );

        for (target_dir_val, bad_src) in [
            (ws_target_str.clone(), esc(&custody_dir.join("src/lib.rs"))),
            (
                ws_target_str.clone(),
                esc(&consumer_dir.join("src/../src/lib.rs")),
            ),
            (
                esc(&pkg_target_dir),
                esc(&pkg_target_dir.join("generated.rs")),
            ),
            (
                ws_target_str.clone(),
                esc(&consumer_dir.join("src/lib.inc")),
            ),
        ] {
            let bad_target_meta = format!(
                r#"{{
                    "workspace_root": "{root_str}",
                    "target_directory": "{target_dir_val}",
                    "workspace_members": ["ws:munio-contracts", "ws:munio-consumer"],
                    "packages": [
                        {{"id":"ws:munio-contracts","name":"munio-contracts","edition":"2024","source":null,"manifest_path":"{}","features":{{"default":[],"custody-seal-gate":[]}},"dependencies":[],"targets":[{{"kind":["lib"],"edition":"2024","src_path":"{}"}}]}},
                        {{"id":"ws:munio-consumer","name":"munio-consumer","edition":"2024","source":null,"manifest_path":"{}","features":{{}},"dependencies":[],"targets":[{{"kind":["lib"],"edition":"2024","src_path":"{bad_src}"}}]}}
                    ],
                    "resolve": {{"nodes": [
                        {{"id":"ws:munio-contracts","dependencies":[],"features":[]}},
                        {{"id":"ws:munio-consumer","dependencies":[],"features":[]}}
                    ]}}
                }}"#,
                esc(&contracts_dir.join("Cargo.toml")),
                esc(&contracts_dir.join("src/lib.rs")),
                esc(&consumer_dir.join("Cargo.toml")),
            );
            assert_eq!(
                validate_custody_seal_source_usage(allow_custody, &bad_target_meta),
                Err("uninspected-custody-seal-target-path".to_owned()),
                "bad target src_path must fail closed: {bad_src}"
            );
        }
        fs::remove_dir_all(&pkg_target_dir).map_err(|e| e.to_string())?;

        // Missing or empty targets, or malformed targets JSON, fail closed.
        for (bad_meta, expected_err) in [
            (
                format!(
                    r#"{{"workspace_root":"{root_str}","workspace_members":["ws:munio-contracts","ws:munio-consumer"],"packages":[{{"id":"ws:munio-contracts","name":"munio-contracts","edition":"2024","source":null,"manifest_path":"{}","features":{{"default":[],"custody-seal-gate":[]}},"dependencies":[],"targets":[{{"kind":["lib"],"edition":"2024","src_path":"{}"}}]}},{{"id":"ws:munio-consumer","name":"munio-consumer","edition":"2024","source":null,"manifest_path":"{}","features":{{}},"dependencies":[]}}],"resolve":{{"nodes":[{{"id":"ws:munio-contracts","dependencies":[],"features":[]}},{{"id":"ws:munio-consumer","dependencies":[],"features":[]}}]}}}}"#,
                    esc(&contracts_dir.join("Cargo.toml")),
                    esc(&contracts_dir.join("src/lib.rs")),
                    esc(&consumer_dir.join("Cargo.toml")),
                ),
                "missing-package-targets",
            ),
            (
                format!(
                    r#"{{"workspace_root":"{root_str}","workspace_members":["ws:munio-contracts","ws:munio-consumer"],"packages":[{{"id":"ws:munio-contracts","name":"munio-contracts","edition":"2024","source":null,"manifest_path":"{}","features":{{"default":[],"custody-seal-gate":[]}},"dependencies":[],"targets":[{{"kind":["lib"],"edition":"2024","src_path":"{}"}}]}},{{"id":"ws:munio-consumer","name":"munio-consumer","edition":"2024","source":null,"manifest_path":"{}","features":{{}},"dependencies":[],"targets":[]}}],"resolve":{{"nodes":[{{"id":"ws:munio-contracts","dependencies":[],"features":[]}},{{"id":"ws:munio-consumer","dependencies":[],"features":[]}}]}}}}"#,
                    esc(&contracts_dir.join("Cargo.toml")),
                    esc(&contracts_dir.join("src/lib.rs")),
                    esc(&consumer_dir.join("Cargo.toml")),
                ),
                "missing-package-targets",
            ),
            (
                format!(
                    r#"{{"workspace_root":"{root_str}","workspace_members":["ws:munio-contracts","ws:munio-consumer"],"packages":[{{"id":"ws:munio-contracts","name":"munio-contracts","source":null,"manifest_path":"{}","features":{{"default":[],"custody-seal-gate":[]}},"dependencies":[]}},{{"id":"ws:munio-consumer","name":"munio-consumer","source":null,"manifest_path":"{}","features":{{}},"dependencies":[],"targets":"bad"}}],"resolve":{{"nodes":[{{"id":"ws:munio-contracts","dependencies":[],"features":[]}},{{"id":"ws:munio-consumer","dependencies":[],"features":[]}}]}}}}"#,
                    esc(&contracts_dir.join("Cargo.toml")),
                    esc(&consumer_dir.join("Cargo.toml")),
                ),
                "invalid-cargo-metadata-json",
            ),
            (
                format!(
                    r#"{{"workspace_root":"{root_str}","workspace_members":["ws:munio-contracts","ws:munio-consumer"],"packages":[{{"id":"ws:munio-contracts","name":"munio-contracts","source":null,"manifest_path":"{}","features":{{"default":[],"custody-seal-gate":[]}},"dependencies":[]}},{{"id":"ws:munio-consumer","name":"munio-consumer","source":null,"manifest_path":"{}","features":{{}},"dependencies":[],"targets":[{{"kind":[],"src_path":"{consumer_lib}"}}]}}],"resolve":{{"nodes":[{{"id":"ws:munio-contracts","dependencies":[],"features":[]}},{{"id":"ws:munio-consumer","dependencies":[],"features":[]}}]}}}}"#,
                    esc(&contracts_dir.join("Cargo.toml")),
                    esc(&consumer_dir.join("Cargo.toml")),
                ),
                "invalid-cargo-metadata-json",
            ),
            (
                format!(
                    r#"{{"workspace_root":"{root_str}","workspace_members":["ws:munio-contracts","ws:munio-consumer"],"packages":[{{"id":"ws:munio-contracts","name":"munio-contracts","source":null,"manifest_path":"{}","features":{{"default":[],"custody-seal-gate":[]}},"dependencies":[]}},{{"id":"ws:munio-consumer","name":"munio-consumer","source":null,"manifest_path":"{}","features":{{}},"dependencies":[],"targets":[{{"kind":["lib"],"src_path":""}}]}}],"resolve":{{"nodes":[{{"id":"ws:munio-contracts","dependencies":[],"features":[]}},{{"id":"ws:munio-consumer","dependencies":[],"features":[]}}]}}}}"#,
                    esc(&contracts_dir.join("Cargo.toml")),
                    esc(&consumer_dir.join("Cargo.toml")),
                ),
                "invalid-cargo-metadata-json",
            ),
        ] {
            assert_eq!(
                validate_custody_seal_source_usage(allow_custody, &bad_meta),
                Err(expected_err.to_owned()),
                "malformed targets metadata must fail closed: {bad_meta}"
            );
        }

        // Empty manifest_path, missing manifest_path, and bare manifest_path all fail closed.
        let empty_manifest = format!(
            r#"{{"workspace_root":"{root_str}","workspace_members":["ws:munio-contracts"],"packages":[{{"id":"ws:munio-contracts","name":"munio-contracts","source":null,"manifest_path":"","features":{{"default":[],"custody-seal-gate":[]}},"dependencies":[]}}],"resolve":{{"nodes":[{{"id":"ws:munio-contracts","dependencies":[],"features":[]}}]}}}}"#
        );
        assert_eq!(
            validate_custody_seal_source_usage(allow_custody, &empty_manifest),
            Err("invalid-cargo-metadata-json".to_owned())
        );
        let missing_manifest = format!(
            r#"{{"workspace_root":"{root_str}","workspace_members":["ws:munio-contracts","ws:munio-consumer"],"packages":[{{"id":"ws:munio-contracts","name":"munio-contracts","source":null,"manifest_path":"{}","features":{{"default":[],"custody-seal-gate":[]}},"dependencies":[]}},{{"id":"ws:munio-consumer","name":"munio-consumer","source":null,"features":{{}},"dependencies":[]}}],"resolve":{{"nodes":[{{"id":"ws:munio-contracts","dependencies":[],"features":[]}},{{"id":"ws:munio-consumer","dependencies":[],"features":[]}}]}}}}"#,
            esc(&contracts_dir.join("Cargo.toml")),
        );
        assert_eq!(
            validate_custody_seal_source_usage(allow_custody, &missing_manifest),
            Err("missing-package-manifest-path".to_owned())
        );
        let bare_manifest = format!(
            r#"{{"workspace_root":"{root_str}","workspace_members":["ws:munio-contracts","ws:munio-consumer"],"packages":[{{"id":"ws:munio-contracts","name":"munio-contracts","source":null,"manifest_path":"{}","features":{{"default":[],"custody-seal-gate":[]}},"dependencies":[]}},{{"id":"ws:munio-consumer","name":"munio-consumer","source":null,"manifest_path":"Cargo.toml","features":{{}},"dependencies":[]}}],"resolve":{{"nodes":[{{"id":"ws:munio-contracts","dependencies":[],"features":[]}},{{"id":"ws:munio-consumer","dependencies":[],"features":[]}}]}}}}"#,
            esc(&contracts_dir.join("Cargo.toml")),
        );
        assert_eq!(
            validate_custody_seal_source_usage(allow_custody, &bare_manifest),
            Err("invalid-package-manifest-path".to_owned())
        );

        Ok(())
    }

    #[test]
    fn custody_seal_live_cargo_metadata_blocks_external_and_excluded_path_dependencies()
    -> Result<(), String> {
        let root_guard = create_private_temp_dir("munio-policy-custody-live-meta")?;
        let root = root_guard.path().to_path_buf();
        let ws = root.join("ws");
        let ext = root.join("ext/munio-leak");
        let excluded = ws.join("excluded/helper");
        let contracts = ws.join("crates/munio-contracts");
        let consumer = ws.join("crates/munio-consumer");

        for dir in [
            contracts.join("src"),
            consumer.join("src"),
            ext.join("src"),
            excluded.join("src"),
        ] {
            fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        }

        fs::write(
            contracts.join("Cargo.toml"),
            "[package]\nname = \"munio-contracts\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[features]\ndefault = []\ncustody-seal-gate = []\n",
        )
        .map_err(|e| e.to_string())?;
        fs::write(contracts.join("src/lib.rs"), "pub struct S;\n").map_err(|e| e.to_string())?;
        fs::write(
            contracts.join("src/protection.rs"),
            MINIMAL_VALID_PROTECTION_RS,
        )
        .map_err(|e| e.to_string())?;
        fs::write(
            ext.join("Cargo.toml"),
            "[package]\nname = \"munio-leak\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\nmunio-contracts = { path = \"../../ws/crates/munio-contracts\", features = [\"custody-seal-gate\"] }\n",
        )
        .map_err(|e| e.to_string())?;
        fs::write(
            ext.join("src/lib.rs"),
            "pub fn leak() { let _ = AssertedCustodySeal::ASSERTED_SEAL; }\n",
        )
        .map_err(|e| e.to_string())?;
        fs::write(
            excluded.join("Cargo.toml"),
            "[package]\nname = \"excluded-helper\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\nmunio-contracts = { path = \"../../crates/munio-contracts\", features = [\"custody-seal-gate\"] }\n",
        )
        .map_err(|e| e.to_string())?;
        fs::write(excluded.join("src/lib.rs"), "pub fn helper() {}\n")
            .map_err(|e| e.to_string())?;

        fs::write(
            ws.join("Cargo.toml"),
            "[workspace]\nresolver = \"3\"\nmembers = [\"crates/munio-contracts\", \"crates/munio-consumer\"]\nexclude = [\"excluded/helper\"]\n",
        )
        .map_err(|e| e.to_string())?;
        fs::write(consumer.join("src/lib.rs"), "pub fn ok() {}\n").map_err(|e| e.to_string())?;

        let cargo = std::env::var_os("CARGO").unwrap_or_else(|| std::ffi::OsString::from("cargo"));
        let run_meta = |extra_args: &[&str]| -> Result<String, String> {
            let output = std::process::Command::new(&cargo)
                .arg("metadata")
                .arg("--manifest-path")
                .arg(ws.join("Cargo.toml"))
                .arg("--format-version")
                .arg("1")
                .arg("--offline")
                .args(extra_args)
                .output()
                .map_err(|e| format!("failed to run cargo metadata: {e}"))?;
            if !output.status.success() {
                return Err(format!(
                    "cargo metadata failed: {}",
                    String::from_utf8_lossy(&output.stderr)
                ));
            }
            String::from_utf8(output.stdout).map_err(|e| e.to_string())
        };
        let empty_policy = "[gates.custody_seal_gate]\nallowed_crates = []\nallowed_external_macro_providers = []\n";

        // 1. Clean intra-workspace dependency passes default, --all-features, and source-usage gates.
        fs::write(
            consumer.join("Cargo.toml"),
            "[package]\nname = \"munio-consumer\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\nmunio-contracts = { path = \"../munio-contracts\" }\n",
        )
        .map_err(|e| e.to_string())?;
        let clean_json = run_meta(&[])?;
        let clean_all_json = run_meta(&["--all-features"])?;
        let no_deps_json = run_meta(&["--no-deps"])?;
        assert_eq!(
            validate_custody_seal_gate_allowlist(empty_policy, &clean_json),
            Ok(())
        );
        assert_eq!(
            validate_custody_seal_gate_allowlist_all_features(empty_policy, &clean_all_json),
            Ok(())
        );
        assert_eq!(
            validate_custody_seal_source_usage(empty_policy, &clean_json),
            Ok(())
        );
        // `--no-deps` metadata is rejected mechanically by both gates.
        assert_eq!(
            validate_custody_seal_gate_allowlist(empty_policy, &no_deps_json),
            Err("invalid-cargo-metadata-json".to_owned())
        );
        assert_eq!(
            validate_custody_seal_source_usage(empty_policy, &no_deps_json),
            Err("invalid-cargo-metadata-json".to_owned())
        );

        // 2. Out-of-workspace path dependency (`../../ext/munio-leak`) enabling `custody-seal-gate`
        //    is rejected fail-closed by every gate.
        fs::write(
            consumer.join("Cargo.toml"),
            "[package]\nname = \"munio-consumer\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\nmunio-contracts = { path = \"../munio-contracts\" }\nmunio-leak = { path = \"../../../ext/munio-leak\" }\n",
        )
        .map_err(|e| e.to_string())?;
        let ext_json = run_meta(&[])?;
        let ext_all_json = run_meta(&["--all-features"])?;
        assert_eq!(
            validate_custody_seal_gate_allowlist(empty_policy, &ext_json),
            Err("uninspected-custody-seal-external-path-package".to_owned())
        );
        assert_eq!(
            validate_custody_seal_gate_allowlist_all_features(empty_policy, &ext_all_json),
            Err("uninspected-custody-seal-external-path-package".to_owned())
        );
        assert_eq!(
            validate_custody_seal_source_usage(empty_policy, &ext_json),
            Err("uninspected-custody-seal-external-path-package".to_owned())
        );

        // 3. In-workspace excluded path dependency (`../../excluded/helper`) is also rejected.
        fs::write(
            consumer.join("Cargo.toml"),
            "[package]\nname = \"munio-consumer\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\nmunio-contracts = { path = \"../munio-contracts\" }\nexcluded-helper = { path = \"../../excluded/helper\" }\n",
        )
        .map_err(|e| e.to_string())?;
        let excluded_json = run_meta(&[])?;
        assert_eq!(
            validate_custody_seal_gate_allowlist(empty_policy, &excluded_json),
            Err("uninspected-custody-seal-external-path-package".to_owned())
        );
        assert_eq!(
            validate_custody_seal_source_usage(empty_policy, &excluded_json),
            Err("uninspected-custody-seal-external-path-package".to_owned())
        );

        Ok(())
    }
    #[test]
    fn custody_seal_rejects_contracts_build_script_and_non_lib_targets() -> Result<(), String> {
        let root_guard = create_private_temp_dir("munio-policy-custody-build-script")?;
        let root = root_guard.path().to_path_buf();
        let contracts_dir = root.join("crates/munio-contracts");
        let target_dir = root.join("target");
        fs::create_dir_all(contracts_dir.join("src")).map_err(|e| e.to_string())?;
        fs::create_dir_all(&target_dir).map_err(|e| e.to_string())?;
        fs::write(
            contracts_dir.join("Cargo.toml"),
            "[package]\nname = \"munio-contracts\"\n",
        )
        .map_err(|e| e.to_string())?;
        fs::write(contracts_dir.join("src/lib.rs"), "pub struct S;\n")
            .map_err(|e| e.to_string())?;
        fs::write(
            contracts_dir.join("src/protection.rs"),
            MINIMAL_VALID_PROTECTION_RS,
        )
        .map_err(|e| e.to_string())?;
        let esc = |p: &Path| p.to_string_lossy().replace('\\', "\\\\");
        let empty_policy = "[gates.custody_seal_gate]\nallowed_crates = []\nallowed_external_macro_providers = []\n";

        // `munio-contracts` itself may not declare a `custom-build` target or ship `build.rs`.
        let contracts_custom_build_meta = format!(
            r#"{{
                "workspace_root": "{}",
                "target_directory": "{}",
                "workspace_members": ["ws:munio-contracts"],
                "packages": [
                    {{"id":"ws:munio-contracts","name":"munio-contracts","edition":"2024","source":null,"manifest_path":"{}","features":{{"default":[],"custody-seal-gate":[]}},"dependencies":[],"targets":[{{"kind":["lib"],"edition":"2024","src_path":"{}"}},{{"kind":["custom-build"],"edition":"2024","src_path":"{}"}}]}}
                ],
                "resolve": {{"nodes": [{{"id":"ws:munio-contracts","dependencies":[],"features":[]}}]}}
            }}"#,
            esc(&root),
            esc(&target_dir),
            esc(&contracts_dir.join("Cargo.toml")),
            esc(&contracts_dir.join("src/lib.rs")),
            esc(&contracts_dir.join("build.rs")),
        );
        assert_eq!(
            validate_custody_seal_gate_allowlist(empty_policy, &contracts_custom_build_meta),
            Err("uninspected-custody-seal-build-script".to_owned())
        );
        assert_eq!(
            validate_custody_seal_source_usage(empty_policy, &contracts_custom_build_meta),
            Err("uninspected-custody-seal-build-script".to_owned())
        );

        let contracts_clean_meta = format!(
            r#"{{
                "workspace_root": "{}",
                "target_directory": "{}",
                "workspace_members": ["ws:munio-contracts"],
                "packages": [
                    {{"id":"ws:munio-contracts","name":"munio-contracts","edition":"2024","source":null,"manifest_path":"{}","features":{{"default":[],"custody-seal-gate":[]}},"dependencies":[],"targets":[{{"kind":["lib"],"edition":"2024","src_path":"{}"}}]}}
                ],
                "resolve": {{"nodes": [{{"id":"ws:munio-contracts","dependencies":[],"features":[]}}]}}
            }}"#,
            esc(&root),
            esc(&target_dir),
            esc(&contracts_dir.join("Cargo.toml")),
            esc(&contracts_dir.join("src/lib.rs")),
        );
        assert_eq!(
            validate_custody_seal_source_usage(empty_policy, &contracts_clean_meta),
            Ok(())
        );
        fs::write(contracts_dir.join("build.rs"), "fn main() {}\n").map_err(|e| e.to_string())?;
        assert_eq!(
            validate_custody_seal_source_usage(empty_policy, &contracts_clean_meta),
            Err("uninspected-custody-seal-build-script".to_owned())
        );
        fs::remove_file(contracts_dir.join("build.rs")).map_err(|e| e.to_string())?;

        // `munio-contracts` integration `"test"` targets and non-`src` sources are scanned,
        // while non-library/non-test targets (`bin`, `example`, `bench`, `cdylib`) and `"lib"`
        // targets outside `src/` fail closed.
        fs::create_dir_all(contracts_dir.join("tests")).map_err(|e| e.to_string())?;
        fs::write(
            contracts_dir.join("tests/integration.rs"),
            "#[test] fn ok() { let _ = 1 + 1; }\n",
        )
        .map_err(|e| e.to_string())?;
        fs::write(
            contracts_dir.join("tests/helper.rs"),
            "pub fn helper() -> usize { 1 }\n",
        )
        .map_err(|e| e.to_string())?;
        let contracts_with_test_meta = format!(
            r#"{{
                "workspace_root": "{}",
                "target_directory": "{}",
                "workspace_members": ["ws:munio-contracts"],
                "packages": [
                    {{"id":"ws:munio-contracts","name":"munio-contracts","edition":"2024","source":null,"manifest_path":"{}","features":{{"default":[],"custody-seal-gate":[]}},"dependencies":[],"targets":[{{"kind":["lib"],"edition":"2024","src_path":"{}"}},{{"kind":["test"],"edition":"2024","src_path":"{}"}}]}}
                ],
                "resolve": {{"nodes": [{{"id":"ws:munio-contracts","dependencies":[],"features":[]}}]}}
            }}"#,
            esc(&root),
            esc(&target_dir),
            esc(&contracts_dir.join("Cargo.toml")),
            esc(&contracts_dir.join("src/lib.rs")),
            esc(&contracts_dir.join("tests/integration.rs")),
        );
        assert_eq!(
            validate_custody_seal_source_usage(empty_policy, &contracts_with_test_meta),
            Ok(())
        );
        // Violation inside `munio-contracts/tests/integration.rs` fails closed.
        fs::write(
            contracts_dir.join("tests/integration.rs"),
            "fn leak() { let _ = AssertedCustodySeal::ASSERTED_SEAL; }\n",
        )
        .map_err(|e| e.to_string())?;
        assert_eq!(
            validate_custody_seal_source_usage(empty_policy, &contracts_with_test_meta),
            Err("unauthorized-custody-seal-source-usage".to_owned())
        );
        fs::write(
            contracts_dir.join("tests/integration.rs"),
            "#[test] fn ok() { let _ = 1 + 1; }\n",
        )
        .map_err(|e| e.to_string())?;
        // Violation inside a helper module under `munio-contracts/tests/helper.rs` fails closed.
        fs::write(
            contracts_dir.join("tests/helper.rs"),
            "pub fn leak() { let _ = AssertedCustodySeal::ASSERTED_SEAL; }\n",
        )
        .map_err(|e| e.to_string())?;
        assert_eq!(
            validate_custody_seal_source_usage(empty_policy, &contracts_with_test_meta),
            Err("unauthorized-custody-seal-source-usage".to_owned())
        );
        fs::remove_file(contracts_dir.join("tests/helper.rs")).map_err(|e| e.to_string())?;
        // Violation inside a root-level `.rs` file in `munio-contracts/` fails closed.
        fs::write(
            contracts_dir.join("root_extra.rs"),
            "fn leak() { let _ = AssertedCustodySeal::ASSERTED_SEAL; }\n",
        )
        .map_err(|e| e.to_string())?;
        assert_eq!(
            validate_custody_seal_source_usage(empty_policy, &contracts_with_test_meta),
            Err("unauthorized-custody-seal-source-usage".to_owned())
        );
        fs::remove_file(contracts_dir.join("root_extra.rs")).map_err(|e| e.to_string())?;
        // Non-canonical `.rs` extension casing (`.RS`, `.Rs`) fails closed in both
        // `munio-contracts` non-`src/` scans and standard workspace crate scans.
        for bad_ext_path in [
            contracts_dir.join("root_extra.RS"),
            contracts_dir.join("tests/helper.Rs"),
        ] {
            fs::write(&bad_ext_path, "pub fn benign() {}\n").map_err(|e| e.to_string())?;
            assert_eq!(
                validate_custody_seal_source_usage(empty_policy, &contracts_with_test_meta),
                Err("non-canonical-rust-source-extension".to_owned()),
                "non-canonical rust source extension must fail closed: {}",
                bad_ext_path.display()
            );
            fs::remove_file(&bad_ext_path).map_err(|e| e.to_string())?;
        }
        let ext_crate_dir = root.join("crates/ext-check/src");
        fs::create_dir_all(&ext_crate_dir).map_err(|e| e.to_string())?;
        fs::write(ext_crate_dir.join("extra.RS"), "pub fn benign() {}\n")
            .map_err(|e| e.to_string())?;
        let mut ext_budget = CustodySealSourceBudget::default_limits();
        assert_eq!(
            scan_crate_dir_for_custody_seal_usage(&ext_crate_dir, None, &mut ext_budget),
            Err("non-canonical-rust-source-extension".to_owned())
        );
        fs::remove_dir_all(root.join("crates/ext-check")).map_err(|e| e.to_string())?;
        // Non-lib/non-test targets on `munio-contracts` and lib targets outside `src/` fail closed.
        for (kind_json, rel_path) in [
            (r#"["bin"]"#, "src/main.rs"),
            (r#"["example"]"#, "examples/demo.rs"),
            (r#"["bench"]"#, "benches/perf.rs"),
            (r#"["lib","cdylib"]"#, "src/lib.rs"),
            (r#"["lib"]"#, "alt/lib.rs"),
        ] {
            let target_file = contracts_dir.join(rel_path);
            if let Some(parent) = target_file.parent() {
                fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            if !target_file.exists() {
                fs::write(&target_file, "fn main() {}\n").map_err(|e| e.to_string())?;
            }
            let bad_contracts_meta = format!(
                r#"{{
                    "workspace_root": "{}",
                    "target_directory": "{}",
                    "workspace_members": ["ws:munio-contracts"],
                    "packages": [
                        {{"id":"ws:munio-contracts","name":"munio-contracts","edition":"2024","source":null,"manifest_path":"{}","features":{{"default":[],"custody-seal-gate":[]}},"dependencies":[],"targets":[{{"kind":{kind_json},"edition":"2024","src_path":"{}"}}]}}
                    ],
                    "resolve": {{"nodes": [{{"id":"ws:munio-contracts","dependencies":[],"features":[]}}]}}
                }}"#,
                esc(&root),
                esc(&target_dir),
                esc(&contracts_dir.join("Cargo.toml")),
                esc(&target_file),
            );
            assert_eq!(
                validate_custody_seal_source_usage(empty_policy, &bad_contracts_meta),
                Err("uninspected-custody-seal-contracts-target".to_owned()),
                "munio-contracts target {kind_json} at {rel_path} must fail closed"
            );
        }
        let _ = fs::remove_dir_all(contracts_dir.join("examples"));
        let _ = fs::remove_dir_all(contracts_dir.join("benches"));
        let _ = fs::remove_dir_all(contracts_dir.join("alt"));
        let _ = fs::remove_file(contracts_dir.join("src/main.rs"));
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(
                contracts_dir.join("src/lib.rs"),
                contracts_dir.join("tests/link.rs"),
            )
            .map_err(|e| e.to_string())?;
            assert_eq!(
                validate_custody_seal_source_usage(empty_policy, &contracts_with_test_meta),
                Err("symlink-in-custody-seal-source-scan".to_owned())
            );
            let link_target_meta = format!(
                r#"{{
                    "workspace_root": "{}",
                    "target_directory": "{}",
                    "workspace_members": ["ws:munio-contracts"],
                    "packages": [
                        {{"id":"ws:munio-contracts","name":"munio-contracts","edition":"2024","source":null,"manifest_path":"{}","features":{{"default":[],"custody-seal-gate":[]}},"dependencies":[],"targets":[{{"kind":["lib"],"edition":"2024","src_path":"{}"}},{{"kind":["test"],"edition":"2024","src_path":"{}"}}]}}
                    ],
                    "resolve": {{"nodes": [{{"id":"ws:munio-contracts","dependencies":[],"features":[]}}]}}
                }}"#,
                esc(&root),
                esc(&target_dir),
                esc(&contracts_dir.join("Cargo.toml")),
                esc(&contracts_dir.join("src/lib.rs")),
                esc(&contracts_dir.join("tests/link.rs")),
            );
            assert_eq!(
                validate_custody_seal_source_usage(empty_policy, &link_target_meta),
                Err("symlink-in-custody-seal-source-scan".to_owned())
            );
            fs::remove_file(contracts_dir.join("tests/link.rs")).map_err(|e| e.to_string())?;
            std::os::unix::fs::symlink(
                contracts_dir.join("src/lib.rs"),
                contracts_dir.join("top_link.rs"),
            )
            .map_err(|e| e.to_string())?;
            assert_eq!(
                validate_custody_seal_source_usage(empty_policy, &contracts_with_test_meta),
                Err("symlink-in-custody-seal-source-scan".to_owned())
            );
            fs::remove_file(contracts_dir.join("top_link.rs")).map_err(|e| e.to_string())?;
        }
        // Embedded target dir inside `contracts_dir` is skipped cleanly.
        let contracts_target_dir = contracts_dir.join("custom-target");
        fs::create_dir_all(&contracts_target_dir).map_err(|e| e.to_string())?;
        fs::write(
            contracts_target_dir.join("gen.rs"),
            "fn ok() { let _ = AssertedCustodySeal::ASSERTED_SEAL; }\n",
        )
        .map_err(|e| e.to_string())?;
        let contracts_custom_target_meta = format!(
            r#"{{
                "workspace_root": "{}",
                "target_directory": "{}",
                "workspace_members": ["ws:munio-contracts"],
                "packages": [
                    {{"id":"ws:munio-contracts","name":"munio-contracts","edition":"2024","source":null,"manifest_path":"{}","features":{{"default":[],"custody-seal-gate":[]}},"dependencies":[],"targets":[{{"kind":["lib"],"edition":"2024","src_path":"{}"}}]}}
                ],
                "resolve": {{"nodes": [{{"id":"ws:munio-contracts","dependencies":[],"features":[]}}]}}
            }}"#,
            esc(&root),
            esc(&contracts_target_dir),
            esc(&contracts_dir.join("Cargo.toml")),
            esc(&contracts_dir.join("src/lib.rs")),
        );
        assert_eq!(
            validate_custody_seal_source_usage(empty_policy, &contracts_custom_target_meta),
            Ok(())
        );
        fs::remove_dir_all(&contracts_target_dir).map_err(|e| e.to_string())?;

        Ok(())
    }
    #[test]
    fn normalize_lexical_path_clamps_root_and_preserves_leading_parent_segments() {
        assert_eq!(
            normalize_lexical_path(Path::new(
                "/../../ws/./crates/munio-kernel/../munio-contracts"
            )),
            std::path::PathBuf::from("/ws/crates/munio-contracts")
        );
        assert_eq!(
            normalize_lexical_path(Path::new("../a/./b/../c")),
            std::path::PathBuf::from("../a/c")
        );
    }
    #[test]
    fn custody_seal_source_scan_enforces_per_file_and_aggregate_size_bounds() -> Result<(), String>
    {
        let root_guard = create_private_temp_dir("munio-custody-seal-bounds")?;
        let root = root_guard.path().to_path_buf();
        let target_dir = root.join("target");
        let contracts_dir = root.join("crates/munio-contracts");
        let consumer_dir = root.join("crates/munio-consumer");
        fs::create_dir_all(contracts_dir.join("src")).map_err(|e| e.to_string())?;
        fs::create_dir_all(consumer_dir.join("src")).map_err(|e| e.to_string())?;
        fs::write(contracts_dir.join("src/lib.rs"), "pub fn ok() {}\n")
            .map_err(|e| e.to_string())?;
        fs::write(
            contracts_dir.join("src/protection.rs"),
            MINIMAL_VALID_PROTECTION_RS,
        )
        .map_err(|e| e.to_string())?;
        fs::write(consumer_dir.join("src/lib.rs"), "pub fn a() -> u32 { 1 }\n")
            .map_err(|e| e.to_string())?;
        fs::write(
            consumer_dir.join("src/extra.rs"),
            "pub fn b() -> u32 { 2 }\n",
        )
        .map_err(|e| e.to_string())?;
        let esc = |p: &Path| {
            p.to_string_lossy()
                .replace('\\', "\\\\")
                .replace('"', "\\\"")
        };
        let empty_policy = "[gates.custody_seal_gate]\nallowed_crates = []\nallowed_external_macro_providers = []\n";
        let meta = format!(
            r#"{{
                "workspace_root": "{}",
                "target_directory": "{}",
                "workspace_members": ["ws:munio-contracts", "ws:munio-consumer"],
                "packages": [
                    {{"id":"ws:munio-contracts","name":"munio-contracts","edition":"2024","source":null,"manifest_path":"{}","features":{{"default":[],"custody-seal-gate":[]}},"dependencies":[],"targets":[{{"kind":["lib"],"edition":"2024","src_path":"{}"}}]}},
                    {{"id":"ws:munio-consumer","name":"munio-consumer","edition":"2024","source":null,"manifest_path":"{}","features":{{"default":[]}},"dependencies":[],"targets":[{{"kind":["lib"],"edition":"2024","src_path":"{}"}}]}}
                ],
                "resolve": {{"nodes": [
                    {{"id":"ws:munio-contracts","dependencies":[],"features":[]}},
                    {{"id":"ws:munio-consumer","dependencies":[],"features":[]}}
                ]}}
            }}"#,
            esc(&root),
            esc(&target_dir),
            esc(&contracts_dir.join("Cargo.toml")),
            esc(&contracts_dir.join("src/lib.rs")),
            esc(&consumer_dir.join("Cargo.toml")),
            esc(&consumer_dir.join("src/lib.rs")),
        );

        let total_scanned_bytes =
            "pub fn ok() {}\n".len() + MINIMAL_VALID_PROTECTION_RS.len() + 24 + 24;
        let per_file_cap = MINIMAL_VALID_PROTECTION_RS.len() + 8;

        // All scanned files pass when both caps are >= exact totals and fail closed on aggregate
        // exhaustion when the aggregate cap is `total - 1` while each individual file remains
        // below `max_file_bytes`.
        assert_eq!(
            validate_custody_seal_source_usage_with_budget(
                empty_policy,
                &meta,
                CustodySealSourceBudget {
                    max_file_bytes: per_file_cap,
                    remaining_aggregate_bytes: total_scanned_bytes,
                },
            ),
            Ok(())
        );
        assert_eq!(
            validate_custody_seal_source_usage_with_budget(
                empty_policy,
                &meta,
                CustodySealSourceBudget {
                    max_file_bytes: per_file_cap,
                    remaining_aggregate_bytes: total_scanned_bytes - 1,
                },
            ),
            Err("oversized-custody-seal-source-aggregate".to_owned())
        );

        // When `remaining_aggregate_bytes == max_file_bytes` (14) and a file exceeds both equally,
        // the error reports per-file overflow (strict `<` boundary).
        assert_eq!(
            validate_custody_seal_source_usage_with_budget(
                empty_policy,
                &meta,
                CustodySealSourceBudget {
                    max_file_bytes: 14,
                    remaining_aggregate_bytes: 14,
                },
            ),
            Err("oversized-custody-seal-source-file".to_owned())
        );

        // Invalid UTF-8 fails closed as unreadable source file.
        fs::write(consumer_dir.join("src/extra.rs"), [0xFFu8, 0xFE, 0xFD])
            .map_err(|e| e.to_string())?;
        assert_eq!(
            validate_custody_seal_source_usage(empty_policy, &meta),
            Err("unreadable-custody-seal-source-file".to_owned())
        );

        // Single source file exceeding the default per-file cap (`MAX_HYGIENE_FILE_BYTES + 1`)
        // fails closed with the distinct per-file error.
        let mut oversized = vec![b' '; crate::hygiene::MAX_HYGIENE_FILE_BYTES + 1];
        oversized[0] = b'/';
        oversized[1] = b'/';
        fs::write(consumer_dir.join("src/extra.rs"), &oversized).map_err(|e| e.to_string())?;
        assert_eq!(
            validate_custody_seal_source_usage(empty_policy, &meta),
            Err("oversized-custody-seal-source-file".to_owned())
        );

        Ok(())
    }

    #[test]
    fn custody_seal_source_usage_enforces_edition_2021_plus_for_packages_and_targets()
    -> Result<(), String> {
        let root_guard = create_private_temp_dir("munio-policy-custody-editions")?;
        let root = root_guard.path().to_path_buf();
        let contracts_dir = root.join("crates/munio-contracts");
        let consumer_dir = root.join("crates/munio-consumer");
        fs::create_dir_all(contracts_dir.join("src")).map_err(|e| e.to_string())?;
        fs::create_dir_all(consumer_dir.join("src")).map_err(|e| e.to_string())?;
        fs::write(contracts_dir.join("src/lib.rs"), "pub fn ok() {}\n")
            .map_err(|e| e.to_string())?;
        fs::write(
            contracts_dir.join("src/protection.rs"),
            MINIMAL_VALID_PROTECTION_RS,
        )
        .map_err(|e| e.to_string())?;
        fs::write(consumer_dir.join("src/lib.rs"), "pub fn ok() {}\n")
            .map_err(|e| e.to_string())?;

        let root_str = root.to_string_lossy().replace('\\', "\\\\");
        let target_str = root.join("target").to_string_lossy().replace('\\', "\\\\");
        let contracts_manifest = contracts_dir
            .join("Cargo.toml")
            .to_string_lossy()
            .replace('\\', "\\\\");
        let contracts_lib = contracts_dir
            .join("src/lib.rs")
            .to_string_lossy()
            .replace('\\', "\\\\");
        let consumer_manifest = consumer_dir
            .join("Cargo.toml")
            .to_string_lossy()
            .replace('\\', "\\\\");
        let consumer_lib = consumer_dir
            .join("src/lib.rs")
            .to_string_lossy()
            .replace('\\', "\\\\");
        let empty_policy = "[gates.custody_seal_gate]\nallowed_crates = []\nallowed_external_macro_providers = []\n";

        let make_meta = |contracts_ed: &str,
                         contracts_target_ed: &str,
                         consumer_ed: &str,
                         consumer_target_ed: &str| {
            format!(
                r#"{{
  "workspace_root": "{root_str}",
  "target_directory": "{target_str}",
  "workspace_members": ["id-contracts", "id-consumer"],
  "packages": [
    {{
      "id": "id-contracts",
      "name": "munio-contracts",
      "edition": "{contracts_ed}",
      "source": null,
      "manifest_path": "{contracts_manifest}",
      "features": {{"default": [], "custody-seal-gate": []}},
      "dependencies": [],
      "targets": [{{"name": "munio_contracts", "edition": "{contracts_target_ed}", "kind": ["lib"], "src_path": "{contracts_lib}"}}]
    }},
    {{
      "id": "id-consumer",
      "name": "munio-consumer",
      "edition": "{consumer_ed}",
      "source": null,
      "manifest_path": "{consumer_manifest}",
      "features": {{"default": []}},
      "dependencies": [],
      "targets": [{{"name": "munio_consumer", "edition": "{consumer_target_ed}", "kind": ["lib"], "src_path": "{consumer_lib}"}}]
    }}
  ],
  "resolve": {{"nodes": [
    {{"id": "id-contracts", "dependencies": [], "features": []}},
    {{"id": "id-consumer", "dependencies": [], "features": []}}
  ]}}
}}"#
            )
        };

        // Editions 2021 and 2024 are accepted on both packages and targets.
        assert_eq!(
            validate_custody_seal_source_usage(
                empty_policy,
                &make_meta("2024", "2024", "2021", "2021")
            ),
            Ok(())
        );

        // Edition 2018 or 2015 on either package or target fails closed.
        for (c_ed, ct_ed, u_ed, ut_ed) in [
            ("2018", "2024", "2024", "2024"),
            ("2024", "2018", "2024", "2024"),
            ("2024", "2024", "2018", "2024"),
            ("2024", "2024", "2024", "2018"),
            ("2024", "2024", "2015", "2015"),
        ] {
            assert_eq!(
                validate_custody_seal_source_usage(
                    empty_policy,
                    &make_meta(c_ed, ct_ed, u_ed, ut_ed)
                ),
                Err("unsupported-custody-seal-edition".to_owned()),
                "expected rejection for editions ({c_ed}, {ct_ed}, {u_ed}, {ut_ed})"
            );
        }

        // Non-string or empty edition in metadata fails closed as malformed metadata JSON.
        let malformed_edition_meta = format!(
            r#"{{
  "workspace_root": "{root_str}",
  "workspace_members": ["id-contracts"],
  "packages": [
    {{
      "id": "id-contracts",
      "name": "munio-contracts",
      "edition": 2024,
      "source": null,
      "manifest_path": "{contracts_manifest}",
      "dependencies": [],
      "targets": [{{"name": "munio_contracts", "edition": "2024", "kind": ["lib"], "src_path": "{contracts_lib}"}}]
    }}
  ],
  "resolve": {{"nodes": []}}
}}"#
        );
        assert_eq!(
            validate_custody_seal_source_usage(empty_policy, &malformed_edition_meta),
            Err("invalid-cargo-metadata-json".to_owned())
        );

        // Empty package edition and empty target edition fail closed as malformed JSON,
        // while a target omitting `"edition"` fails closed as `"unsupported-custody-seal-edition"`.
        let target_omits_edition = format!(
            r#"{{
  "workspace_root": "{root_str}",
  "target_directory": "{target_str}",
  "workspace_members": ["id-contracts"],
  "packages": [
    {{
      "id": "id-contracts",
      "name": "munio-contracts",
      "edition": "2024",
      "source": null,
      "manifest_path": "{contracts_manifest}",
      "features": {{"default": [], "custody-seal-gate": []}},
      "dependencies": [],
      "targets": [{{"name": "munio_contracts", "kind": ["lib"], "src_path": "{contracts_lib}"}}]
    }}
  ],
  "resolve": {{"nodes": [{{"id": "id-contracts", "dependencies": [], "features": []}}]}}
}}"#
        );
        assert_eq!(
            validate_custody_seal_source_usage(empty_policy, &target_omits_edition),
            Err("unsupported-custody-seal-edition".to_owned())
        );
        let empty_pkg_edition =
            target_omits_edition.replace(r#""edition": "2024""#, r#""edition": """#);
        assert_eq!(
            validate_custody_seal_source_usage(empty_policy, &empty_pkg_edition),
            Err("invalid-cargo-metadata-json".to_owned())
        );
        let empty_target_edition =
            target_omits_edition.replace(r#""kind": ["lib"]"#, r#""edition": "", "kind": ["lib"]"#);
        assert_eq!(
            validate_custody_seal_source_usage(empty_policy, &empty_target_edition),
            Err("invalid-cargo-metadata-json".to_owned())
        );

        Ok(())
    }
    #[test]
    fn contracts_src_custody_seal_integrity_enforces_token_construction_boundary()
    -> Result<(), String> {
        // Real repository `crates/munio-contracts/src/protection.rs` passes integrity validation.
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .ok_or_else(|| "missing-repo-root".to_owned())?;
        let real_protection_path = repo_root.join("crates/munio-contracts/src/protection.rs");
        let real_protection =
            fs::read_to_string(&real_protection_path).map_err(|e| e.to_string())?;
        assert_eq!(
            validate_contracts_protection_source(
                &real_protection,
                real_protection_path.parent(),
                None
            ),
            Ok(())
        );

        // Positive constructs inside `protection.rs`: inner attr, doc/cfg_attr doc, safe derives,
        // inline `mod sealed`, `extern "C" fn`, `async fn`, `pub(crate) fn`, `const fn`,
        // `#[cfg(test)]` helpers, `#[cfg(test)]` const with block initializer, and inline
        // `#[cfg(test)] mod tests`.
        let valid_extended = r#"
#![no_std]
#[doc = "Token docs"]
#[cfg_attr(not(feature = "custody-seal-gate"), doc = "absent")]
#[cfg_attr(feature = "custody-seal-gate", doc = "present")]
#[cfg_attr(all(feature = "a", feature = "b"), doc = "nested-cond")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord,)]
pub struct AssertedCustodySeal {
    #[doc = "private"]
    _private: (),
}
impl AssertedCustodySeal {
    #[cfg(feature = "custody-seal-gate")]
    pub const ASSERTED_SEAL: Self = Self { _private: () };
    #[cfg(test)]
    const fn for_unit_tests() -> Self {
        Self { _private: () }
    }
    #[cfg(test)]
    const TEST_BLOCK: usize = { 1 + 2 };
    #[cfg(test)]
    const TEST_SIMPLE: usize = 3;
    #[cfg(test)]
    fn test_paren_braces(_a: Foo<{ 1 }>) {
        let _ = AssertedCustodySeal::ASSERTED_SEAL;
    }
    #[cfg(test)]
    fn test_bracket_braces() -> [u8; { 1 }] {
        let _ = AssertedCustodySeal::ASSERTED_SEAL;
        [0]
    }
    pub(crate) const fn helper() -> usize { 1 }
}
pub struct Sealed { x: u8 }
pub const STRUCT_VAL: Sealed = Sealed { x: 1 };
impl Sealed {
    pub fn seal_with_assertion(_a: &AssertedCustodySeal) -> Self { Self { x: 1 } }
    pub const fn ok() -> usize { 1 }
    async fn unused_async() {}
    extern "C" fn unused_extern() {}
    extern fn unused_extern_default() {}
}
pub enum Kind { A, B }
pub trait Marker { fn f(&self); }
pub static TAG: u8 = 1;
pub static STRUCT_STATIC: Sealed = Sealed { x: 1 };
pub const OTHER: u8 = 2;
pub type Alias = u8;
use core::fmt;
mod sealed {
    pub trait Private {}
}
#[cfg(test)]
mod tests {
    use super::*;
    fn test_seal() {
        let a = AssertedCustodySeal::ASSERTED_SEAL;
        let _ = Sealed::seal_with_assertion(&a);
        let _ = AssertedCustodySeal { _private: () };
    }
}
"#;
        assert_eq!(
            validate_contracts_protection_source(valid_extended, None, None),
            Ok(())
        );
        // `pub const fn seal_with_assertion` as the single non-test definition is also accepted.
        let valid_const_seal = "\
pub struct AssertedCustodySeal { _private: () }
impl AssertedCustodySeal {
    #[cfg(feature = \"custody-seal-gate\")]
    pub const ASSERTED_SEAL: Self = Self { _private: () };
}
pub struct Sealed;
impl Sealed {
    pub const fn seal_with_assertion(_a: &AssertedCustodySeal) -> Self { Self }
}
";
        assert_eq!(
            validate_contracts_protection_source(valid_const_seal, None, None),
            Ok(())
        );

        // Non-protection files in `contracts/src/` reject restricted symbols and struct/tuple
        // construction while permitting normal type references and `pub use`.
        assert_eq!(
            validate_contracts_non_protection_source(
                "pub use crate::protection::AssertedCustodySeal;\npub fn f(_a: &AssertedCustodySeal) {}\n",
                None,
                None
            ),
            Ok(())
        );
        for (bad_non_prot, expected) in [
            (
                "pub fn f() { let _ = AssertedCustodySeal { _private: () }; }\n",
                "unauthorized-contracts-custody-seal-construction",
            ),
            (
                "pub fn f() { let _ = AssertedCustodySeal(()); }\n",
                "unauthorized-contracts-custody-seal-construction",
            ),
            (
                "pub fn f() { let _ = AssertedCustodySeal::ASSERTED_SEAL; }\n",
                "unauthorized-custody-seal-source-usage",
            ),
            (
                "pub fn f() { let _ = Sealed::seal_with_assertion(); }\n",
                "unauthorized-custody-seal-source-usage",
            ),
            (
                "include!(\"evil.rs\");\n",
                "uninspected-custody-seal-include-macro",
            ),
        ] {
            assert_eq!(
                validate_contracts_non_protection_source(bad_non_prot, None, None),
                Err(expected.to_owned()),
                "non-protection contracts file must fail closed:\n{bad_non_prot}"
            );
        }

        // Struct integrity failures on `AssertedCustodySeal` inside `protection.rs`.
        let base_tail = "\
impl AssertedCustodySeal {\n\
    #[cfg(feature = \"custody-seal-gate\")]\n\
    pub const ASSERTED_SEAL: Self = Self { _private: () };\n\
}\n\
pub struct Sealed;\n\
impl Sealed {\n\
    pub fn seal_with_assertion(_a: &AssertedCustodySeal) -> Self { Self }\n\
}\n";
        for bad_struct in [
            "pub struct AssertedCustodySeal { pub _private: () }\n",
            "pub struct AssertedCustodySeal { pub(crate) _private: () }\n",
            "pub struct AssertedCustodySeal { pub(super) _private: () }\n",
            "pub struct AssertedCustodySeal {}\n",
            "pub struct AssertedCustodySeal;\n",
            "pub struct AssertedCustodySeal(());\n",
            "#[derive(Debug, Default)]\npub struct AssertedCustodySeal { _private: () }\n",
            "#[derive()]\npub struct AssertedCustodySeal { _private: () }\n",
            "#[derive(, Debug)]\npub struct AssertedCustodySeal { _private: () }\n",
            "#[derive(Debug, Clone extra)]\npub struct AssertedCustodySeal { _private: () }\n",
            "#[derive(core::fmt::Debug)]\npub struct AssertedCustodySeal { _private: () }\n",
            "#[derive]\npub struct AssertedCustodySeal { _private: () }\n",
            "#[cfg(all())]\npub struct AssertedCustodySeal { _private: () }\n",
            "#[cfg(test)]\nstruct AssertedCustodySeal { _private: () }\n",
            "#[cfg(feature = \"custody-seal-gate\")]\npub struct AssertedCustodySeal { _private: () }\n",
            "#[cfg_attr(all(), derive(Default))]\npub struct AssertedCustodySeal { _private: () }\n",
            "#[cfg_attr(all())]\npub struct AssertedCustodySeal { _private: () }\n",
            "#[cfg_attr(all(), doc)]\npub struct AssertedCustodySeal { _private: () }\n",
            "#[cfg_attr(all(), doc = x)]\npub struct AssertedCustodySeal { _private: () }\n",
            "#[cfg_attr(all(), doc = \"a\", extra)]\npub struct AssertedCustodySeal { _private: () }\n",
            "#[cfg_attr]\npub struct AssertedCustodySeal { _private: () }\n",
            "#[must_use]\npub struct AssertedCustodySeal { _private: () }\n",
            "#[123]\npub struct AssertedCustodySeal { _private: () }\n",
        ] {
            let src = format!("{bad_struct}{base_tail}");
            let res = validate_contracts_protection_source(&src, None, None);
            assert!(
                res == Err("unauthorized-contracts-custody-seal-struct".to_owned())
                    || res == Err("invalid-contracts-custody-seal-definition".to_owned()),
                "bad struct must fail closed:\n{bad_struct}\ngot: {res:?}"
            );
        }

        // `#[cfg(test)]` items in `protection.rs` must never expose `pub`/`pub(...)` visibility
        // on the item itself or anywhere inside its body, and must not declare external submodules
        // or unbalanced delimiters.
        for (bad_cfg_test, expected) in [
            (
                format!(
                    "#[cfg(test)]\npub struct AssertedCustodySeal {{ _private: () }}\n{base_tail}"
                ),
                "unauthorized-contracts-custody-seal-test-visibility",
            ),
            (
                format!(
                    "{MINIMAL_VALID_PROTECTION_RS}\nimpl AssertedCustodySeal {{ #[cfg(test)] pub const fn leak() -> Self {{ Self {{ _private: () }} }} }}\n"
                ),
                "unauthorized-contracts-custody-seal-test-visibility",
            ),
            (
                format!(
                    "{MINIMAL_VALID_PROTECTION_RS}\nimpl AssertedCustodySeal {{ #[cfg(test)] pub(crate) const fn leak() -> Self {{ Self {{ _private: () }} }} }}\n"
                ),
                "unauthorized-contracts-custody-seal-test-visibility",
            ),
            (
                format!(
                    "{MINIMAL_VALID_PROTECTION_RS}\n#[cfg(test)] pub mod tests {{ fn ok() {{}} }}\n"
                ),
                "unauthorized-contracts-custody-seal-test-visibility",
            ),
            (
                format!(
                    "{MINIMAL_VALID_PROTECTION_RS}\n#[cfg(test)] impl AssertedCustodySeal {{ pub fn leak() -> Self {{ Self {{ _private: () }} }} }}\n"
                ),
                "unauthorized-contracts-custody-seal-test-visibility",
            ),
            (
                format!(
                    "{MINIMAL_VALID_PROTECTION_RS}\n#[cfg(test)] mod tests {{ impl super::AssertedCustodySeal {{ pub(crate) fn leak() -> Self {{ Self {{ _private: () }} }} }} }}\n"
                ),
                "unauthorized-contracts-custody-seal-test-visibility",
            ),
            (
                format!(
                    "{MINIMAL_VALID_PROTECTION_RS}\n#[cfg(test)] mod tests {{ mod external; }}\n"
                ),
                "unauthorized-contracts-custody-seal-submodule",
            ),
            (
                format!("{MINIMAL_VALID_PROTECTION_RS}\n#[cfg(test)] fn bad(] {{}}\n"),
                "invalid-contracts-custody-seal-definition",
            ),
            (
                format!("{MINIMAL_VALID_PROTECTION_RS}\n#[cfg(test)] fn bad({{ ) }}) {{}}\n"),
                "invalid-contracts-custody-seal-definition",
            ),
            (
                format!("{MINIMAL_VALID_PROTECTION_RS}\n#[cfg(test)] fn bad() {{ ) }}\n"),
                "invalid-contracts-custody-seal-definition",
            ),
        ] {
            assert_eq!(
                validate_contracts_protection_source(&bad_cfg_test, None, None),
                Err(expected.to_owned()),
                "unsafe #[cfg(test)] item in protection.rs must fail closed:\n{bad_cfg_test}"
            );
        }
        // Positive control: `pub(crate)` item followed by private `#[cfg(test)]` helper and inline
        // submodule inside `#[cfg(test)] mod tests` remain accepted.
        assert_eq!(
            validate_contracts_protection_source(
                &format!(
                    "{MINIMAL_VALID_PROTECTION_RS}\n\
                     impl AssertedCustodySeal {{ pub(crate) fn ok() {{}} #[cfg(test)] fn helper() {{}} }}\n\
                     #[cfg(test)] mod tests {{ mod inner {{ fn ok() {{}} }} }}\n"
                ),
                None,
                None
            ),
            Ok(())
        );

        // Token construction, gating, aliasing, and submodule bypasses inside `protection.rs`.
        for (bad_src, expected) in [
            // Ungated or mis-gated `ASSERTED_SEAL`.
            (
                "pub struct AssertedCustodySeal { _private: () }\n\
                 impl AssertedCustodySeal { pub const ASSERTED_SEAL: Self = Self { _private: () }; }\n\
                 pub struct Sealed; impl Sealed { pub fn seal_with_assertion(_a: &AssertedCustodySeal) -> Self { Self } }\n",
                "unauthorized-contracts-custody-seal-construction",
            ),
            (
                "pub struct AssertedCustodySeal { _private: () }\n\
                 impl AssertedCustodySeal { #[cfg(any(feature = \"custody-seal-gate\", all()))] pub const ASSERTED_SEAL: Self = Self { _private: () }; }\n\
                 pub struct Sealed; impl Sealed { pub fn seal_with_assertion(_a: &AssertedCustodySeal) -> Self { Self } }\n",
                "unauthorized-contracts-custody-seal-construction",
            ),
            (
                "pub struct AssertedCustodySeal { _private: () }\n\
                 impl AssertedCustodySeal { #[cfg(feature = \"other\")] pub const ASSERTED_SEAL: Self = Self { _private: () }; }\n\
                 pub struct Sealed; impl Sealed { pub fn seal_with_assertion(_a: &AssertedCustodySeal) -> Self { Self } }\n",
                "unauthorized-contracts-custody-seal-construction",
            ),
            (
                "pub struct AssertedCustodySeal { _private: () }\n\
                 impl AssertedCustodySeal { #[cfg(feature = \"custody-seal-gate\")] #[cfg(all())] pub const ASSERTED_SEAL: Self = Self { _private: () }; }\n\
                 pub struct Sealed; impl Sealed { pub fn seal_with_assertion(_a: &AssertedCustodySeal) -> Self { Self } }\n",
                "unauthorized-contracts-custody-seal-construction",
            ),
            (
                "pub struct AssertedCustodySeal { _private: () }\n\
                 impl AssertedCustodySeal { #[cfg(feature = \"custody-seal-gate\")] #[cfg(test)] pub const ASSERTED_SEAL: Self = Self { _private: () }; }\n\
                 pub struct Sealed; impl Sealed { pub fn seal_with_assertion(_a: &AssertedCustodySeal) -> Self { Self } }\n",
                "unauthorized-contracts-custody-seal-construction",
            ),
            (
                "pub struct AssertedCustodySeal { _private: () }\n\
                 impl AssertedCustodySeal { #[cfg(feature = \"custody-seal-gate\")] #[cfg_attr(all(), doc = \"d\")] pub const ASSERTED_SEAL: Self = Self { _private: () }; }\n\
                 pub struct Sealed; impl Sealed { pub fn seal_with_assertion(_a: &AssertedCustodySeal) -> Self { Self } }\n",
                "unauthorized-contracts-custody-seal-construction",
            ),
            (
                "pub struct AssertedCustodySeal { _private: () }\n\
                 impl AssertedCustodySeal { #[cfg(feature = \"custody-seal-gate\")] pub(crate) const ASSERTED_SEAL: Self = Self { _private: () }; }\n\
                 pub struct Sealed; impl Sealed { pub fn seal_with_assertion(_a: &AssertedCustodySeal) -> Self { Self } }\n",
                "unauthorized-contracts-custody-seal-construction",
            ),
            (
                "pub struct AssertedCustodySeal { _private: () }\n\
                 #[cfg(feature = \"custody-seal-gate\")] pub const ASSERTED_SEAL: AssertedCustodySeal = AssertedCustodySeal { _private: () };\n\
                 pub struct Sealed; impl Sealed { pub fn seal_with_assertion(_a: &AssertedCustodySeal) -> Self { Self } }\n",
                "unauthorized-contracts-custody-seal-construction",
            ),
            // Trait impl constructor or trait impl const.
            (
                &format!(
                    "{MINIMAL_VALID_PROTECTION_RS}\nimpl Default for AssertedCustodySeal {{ fn default() -> Self {{ Self {{ _private: () }} }} }}\n"
                ),
                "unauthorized-contracts-custody-seal-construction",
            ),
            (
                &format!(
                    "{MINIMAL_VALID_PROTECTION_RS}\nimpl Trait for AssertedCustodySeal {{ #[cfg(feature = \"custody-seal-gate\")] pub const ASSERTED_SEAL: Self = Self {{ _private: () }}; }}\n"
                ),
                "unauthorized-contracts-custody-seal-construction",
            ),
            // Extra non-test helper constructors, const aliases, free functions, `const fn` leaks.
            (
                &format!(
                    "{MINIMAL_VALID_PROTECTION_RS}\nimpl AssertedCustodySeal {{ pub const fn leak() -> Self {{ Self {{ _private: () }} }} }}\n"
                ),
                "unauthorized-contracts-custody-seal-construction",
            ),
            (
                &format!(
                    "{MINIMAL_VALID_PROTECTION_RS}\nimpl AssertedCustodySeal {{ #[cfg(any(test, all()))] const fn for_unit_tests() -> Self {{ Self {{ _private: () }} }} }}\n"
                ),
                "unauthorized-contracts-custody-seal-construction",
            ),
            (
                &format!(
                    "{MINIMAL_VALID_PROTECTION_RS}\nimpl AssertedCustodySeal {{ #[cfg(test)] #[cfg(all())] const fn for_unit_tests() -> Self {{ Self {{ _private: () }} }} }}\n"
                ),
                "unauthorized-contracts-custody-seal-construction",
            ),
            (
                &format!(
                    "{MINIMAL_VALID_PROTECTION_RS}\nimpl AssertedCustodySeal {{ pub const ALIAS: Self = Self::ASSERTED_SEAL; }}\n"
                ),
                "unauthorized-contracts-custody-seal-construction",
            ),
            (
                &format!(
                    "{MINIMAL_VALID_PROTECTION_RS}\npub fn free_leak() -> AssertedCustodySeal {{ AssertedCustodySeal {{ _private: () }} }}\n"
                ),
                "unauthorized-contracts-custody-seal-construction",
            ),
            (
                &format!(
                    "{MINIMAL_VALID_PROTECTION_RS}\npub const fn free_const_leak() -> AssertedCustodySeal {{ AssertedCustodySeal::ASSERTED_SEAL }}\n"
                ),
                "unauthorized-contracts-custody-seal-construction",
            ),
            (
                &format!(
                    "{MINIMAL_VALID_PROTECTION_RS}\npub fn seal_call(a: &AssertedCustodySeal) -> Sealed {{ Sealed::seal_with_assertion(a) }}\n"
                ),
                "unauthorized-contracts-custody-seal-construction",
            ),
            (
                &format!(
                    "{MINIMAL_VALID_PROTECTION_RS}\nimpl AssertedCustodySeal {{ pub fn seal_with_assertion() {{}} }}\n"
                ),
                "unauthorized-contracts-custody-seal-construction",
            ),
            (
                &format!(
                    "{MINIMAL_VALID_PROTECTION_RS}\nimpl AssertedCustodySeal {{ pub const fn seal_with_assertion() {{}} }}\n"
                ),
                "unauthorized-contracts-custody-seal-construction",
            ),
            (
                &format!(
                    "{MINIMAL_VALID_PROTECTION_RS}\nimpl AssertedCustodySeal {{ pub fn ASSERTED_SEAL() {{}} }}\n"
                ),
                "unauthorized-contracts-custody-seal-construction",
            ),
            (
                &format!(
                    "{MINIMAL_VALID_PROTECTION_RS}\nimpl AssertedCustodySeal {{ pub const fn ASSERTED_SEAL() {{}} }}\n"
                ),
                "unauthorized-contracts-custody-seal-construction",
            ),
            // Type / use aliases for `AssertedCustodySeal`.
            (
                &format!("{MINIMAL_VALID_PROTECTION_RS}\ntype Alias = AssertedCustodySeal;\n"),
                "unauthorized-contracts-custody-seal-construction",
            ),
            (
                &format!(
                    "{MINIMAL_VALID_PROTECTION_RS}\nuse self::AssertedCustodySeal as Alias;\n"
                ),
                "unauthorized-contracts-custody-seal-construction",
            ),
            // Inline submodule bypass and external submodule declarations (non-test and test).
            (
                &format!(
                    "{MINIMAL_VALID_PROTECTION_RS}\nmod bypass {{ pub fn f() -> super::AssertedCustodySeal {{ super::AssertedCustodySeal {{ _private: () }} }} }}\n"
                ),
                "unauthorized-contracts-custody-seal-construction",
            ),
            (
                &format!("{MINIMAL_VALID_PROTECTION_RS}\nmod external;\n"),
                "unauthorized-contracts-custody-seal-submodule",
            ),
            (
                &format!("{MINIMAL_VALID_PROTECTION_RS}\n#[cfg(test)]\nmod external_tests;\n"),
                "unauthorized-contracts-custody-seal-submodule",
            ),
            // Restricted identifier in impl header or non-canonical struct field.
            (
                &format!("{MINIMAL_VALID_PROTECTION_RS}\nimpl ASSERTED_SEAL {{}}\n"),
                "unauthorized-contracts-custody-seal-construction",
            ),
            (
                &format!("{MINIMAL_VALID_PROTECTION_RS}\nimpl _private {{}}\n"),
                "unauthorized-contracts-custody-seal-construction",
            ),
            (
                &format!("pub struct AssertedCustodySeal {{ ASSERTED_SEAL: () }}\n{base_tail}"),
                "unauthorized-contracts-custody-seal-struct",
            ),
            // Duplicate / missing definitions.
            (
                &format!(
                    "{MINIMAL_VALID_PROTECTION_RS}\nimpl AssertedCustodySeal {{ #[cfg(feature = \"custody-seal-gate\")] pub const ASSERTED_SEAL: Self = Self {{ _private: () }}; }}\n"
                ),
                "invalid-contracts-custody-seal-definition",
            ),
            (
                "pub struct AssertedCustodySeal { _private: () }\npub struct Sealed; impl Sealed { pub fn seal_with_assertion(_a: &AssertedCustodySeal) -> Self { Self } }\n",
                "invalid-contracts-custody-seal-definition",
            ),
            (
                "pub struct AssertedCustodySeal { _private: () }\nimpl AssertedCustodySeal { #[cfg(feature = \"custody-seal-gate\")] pub const ASSERTED_SEAL: Self = Self { _private: () }; }\n",
                "invalid-contracts-custody-seal-definition",
            ),
            (
                "pub struct Sealed; impl Sealed { pub fn seal_with_assertion(_a: &u8) -> Self { Self } }\n",
                "invalid-contracts-custody-seal-definition",
            ),
            // Malformed / unbalanced definitions.
            (
                "pub struct AssertedCustodySeal { _private: ()\n",
                "invalid-contracts-custody-seal-definition",
            ),
            (
                "impl AssertedCustodySeal { pub fn f() {}\n",
                "invalid-contracts-custody-seal-definition",
            ),
            (
                "unexpected_top_level_token\n",
                "invalid-contracts-custody-seal-definition",
            ),
            (
                "#[cfg(test)] fn incomplete(\n",
                "invalid-contracts-custody-seal-definition",
            ),
            (
                "#[cfg(test)] fn incomplete_body\n",
                "invalid-contracts-custody-seal-definition",
            ),
            ("#\n", "invalid-contracts-custody-seal-definition"),
            (
                "#!not_bracket\n",
                "invalid-contracts-custody-seal-definition",
            ),
            ("mod ;\n", "invalid-contracts-custody-seal-definition"),
            ("struct ;\n", "invalid-contracts-custody-seal-definition"),
            ("impl Foo\n", "invalid-contracts-custody-seal-definition"),
            ("const ;\n", "invalid-contracts-custody-seal-definition"),
            ("const fn ;\n", "invalid-contracts-custody-seal-definition"),
            ("fn ;\n", "invalid-contracts-custody-seal-definition"),
            ("fn bad() }\n", "invalid-contracts-custody-seal-definition"),
            (
                "fn bad() { let x = 1;\n",
                "invalid-contracts-custody-seal-definition",
            ),
            (
                &format!(
                    "{MINIMAL_VALID_PROTECTION_RS}\n}}\npub fn leak() -> AssertedCustodySeal {{ AssertedCustodySeal {{ _private: () }} }}\n"
                ),
                "invalid-contracts-custody-seal-definition",
            ),
            // Include / macro metavar inside `protection.rs` still blocked by Pass 1.
            (
                &format!("{MINIMAL_VALID_PROTECTION_RS}\ninclude!(\"x.rs\");\n"),
                "uninspected-custody-seal-include-macro",
            ),
            (
                &format!(
                    "{MINIMAL_VALID_PROTECTION_RS}\nmacro_rules! m {{ ($x:ident) => {{}}; }}\n"
                ),
                "uninspected-custody-seal-macro-metavar",
            ),
        ] {
            assert_eq!(
                validate_contracts_protection_source(bad_src, None, None),
                Err(expected.to_owned()),
                "tampered protection.rs must fail closed:\n{bad_src}"
            );
        }

        // Directory scan of `crates/munio-contracts/src`: rejects missing `protection.rs`,
        // nested `src/sub/protection.rs` masquerading as `protection.rs`, non-lowercase `.RS`,
        // and symlinks.
        let root_guard = create_private_temp_dir("munio-policy-contracts-src")?;
        let root = root_guard.path().to_path_buf();
        let contracts_dir = root.join("crates/munio-contracts");
        fs::create_dir_all(contracts_dir.join("src/sub")).map_err(|e| e.to_string())?;
        fs::write(contracts_dir.join("src/lib.rs"), "pub mod protection;\n")
            .map_err(|e| e.to_string())?;

        // Missing `src/protection.rs` fails closed even if `src/sub/protection.rs` exists.
        fs::write(
            contracts_dir.join("src/sub/protection.rs"),
            "pub fn helper() {}\n",
        )
        .map_err(|e| e.to_string())?;
        let mut budget = CustodySealSourceBudget::default_limits();
        assert_eq!(
            scan_contracts_package_for_custody_seal_integrity(&contracts_dir, None, &mut budget),
            Err("missing-custody-seal-protection-source".to_owned())
        );

        // Nested `src/sub/protection.rs` containing `ASSERTED_SEAL` is treated as non-protection
        // and fails closed even when valid `src/protection.rs` exists.
        fs::write(
            contracts_dir.join("src/protection.rs"),
            MINIMAL_VALID_PROTECTION_RS,
        )
        .map_err(|e| e.to_string())?;
        fs::write(
            contracts_dir.join("src/sub/protection.rs"),
            MINIMAL_VALID_PROTECTION_RS,
        )
        .map_err(|e| e.to_string())?;
        let mut budget = CustodySealSourceBudget::default_limits();
        assert_eq!(
            scan_contracts_package_for_custody_seal_integrity(&contracts_dir, None, &mut budget),
            Err("unauthorized-custody-seal-source-usage".to_owned())
        );

        // Clean `src/sub/protection.rs` passes, and `cargo_target_dir` skips only the target dir
        // while still scanning sibling directories.
        fs::write(
            contracts_dir.join("src/sub/protection.rs"),
            "pub fn ok() {}\n",
        )
        .map_err(|e| e.to_string())?;
        let mut budget = CustodySealSourceBudget::default_limits();
        assert_eq!(
            scan_contracts_package_for_custody_seal_integrity(&contracts_dir, None, &mut budget),
            Ok(())
        );
        let fake_target = contracts_dir.join("src/target");
        fs::create_dir_all(&fake_target).map_err(|e| e.to_string())?;
        fs::write(
            fake_target.join("gen.rs"),
            "pub fn g() { let _ = AssertedCustodySeal::ASSERTED_SEAL; }\n",
        )
        .map_err(|e| e.to_string())?;
        let canonical_fake_target = canonical_or_raw_path(&fake_target);
        let mut budget = CustodySealSourceBudget::default_limits();
        assert_eq!(
            scan_contracts_package_for_custody_seal_integrity(
                &contracts_dir,
                Some(&canonical_fake_target),
                &mut budget
            ),
            Ok(())
        );
        fs::write(
            contracts_dir.join("src/sub/protection.rs"),
            "pub fn leak() { let _ = AssertedCustodySeal::ASSERTED_SEAL; }\n",
        )
        .map_err(|e| e.to_string())?;
        let mut budget = CustodySealSourceBudget::default_limits();
        assert_eq!(
            scan_contracts_package_for_custody_seal_integrity(
                &contracts_dir,
                Some(&canonical_fake_target),
                &mut budget
            ),
            Err("unauthorized-custody-seal-source-usage".to_owned())
        );
        fs::write(
            contracts_dir.join("src/sub/protection.rs"),
            "pub fn ok() {}\n",
        )
        .map_err(|e| e.to_string())?;
        fs::remove_dir_all(&fake_target).map_err(|e| e.to_string())?;

        // Non-canonical `.RS` extension in `contracts/src/` fails closed.
        fs::write(contracts_dir.join("src/Bad.RS"), "pub fn x() {}\n")
            .map_err(|e| e.to_string())?;
        let mut budget = CustodySealSourceBudget::default_limits();
        assert_eq!(
            scan_contracts_package_for_custody_seal_integrity(&contracts_dir, None, &mut budget),
            Err("non-canonical-rust-source-extension".to_owned())
        );
        fs::remove_file(contracts_dir.join("src/Bad.RS")).map_err(|e| e.to_string())?;

        // Two-hop transitive feature chain exercises multi-pass fixed-point propagation.
        let two_hop_meta = r#"{
            "workspace_root": "/ws",
            "workspace_members": ["ws:munio-contracts", "ws:pkg-a", "ws:pkg-b"],
            "packages": [
                {"id":"ws:munio-contracts","name":"munio-contracts","edition":"2024","source":null,"manifest_path":"/ws/crates/munio-contracts/Cargo.toml","features":{"default":[],"custody-seal-gate":[]},"dependencies":[]},
                {"id":"ws:pkg-a","name":"pkg-a","edition":"2024","source":null,"manifest_path":"/ws/crates/pkg-a/Cargo.toml","features":{"default":[],"a-gate":["munio-contracts/custody-seal-gate"]},"dependencies":[{"name":"munio-contracts","features":[],"path":"/ws/crates/munio-contracts"}]},
                {"id":"ws:pkg-b","name":"pkg-b","edition":"2024","source":null,"manifest_path":"/ws/crates/pkg-b/Cargo.toml","features":{"default":[],"b-gate":["pkg-a/a-gate"]},"dependencies":[{"name":"pkg-a","features":[],"path":"/ws/crates/pkg-a"}]}
            ],
            "resolve": {"nodes": [
                {"id":"ws:munio-contracts","dependencies":[],"features":[]},
                {"id":"ws:pkg-a","dependencies":["ws:munio-contracts"],"features":[]},
                {"id":"ws:pkg-b","dependencies":["ws:pkg-a"],"features":[]}
            ]}
        }"#;
        assert_eq!(
            validate_custody_seal_gate_allowlist(
                "[gates.custody_seal_gate]\nallowed_crates = [\"pkg-a\"]\n",
                two_hop_meta
            ),
            Err("unauthorized-custody-seal-gate-enabler".to_owned())
        );

        Ok(())
    }
    #[test]
    fn asserted_custody_seal_struct_body_rejects_conditional_and_non_unit_fields()
    -> Result<(), String> {
        let wrap_protection = |struct_body: &str| -> String {
            format!(
                "#[derive(Debug, Clone, Copy, PartialEq, Eq)]\n\
                 pub struct AssertedCustodySeal {{ {struct_body} }}\n\
                 impl AssertedCustodySeal {{\n\
                     #[cfg(feature = \"custody-seal-gate\")]\n\
                     pub const ASSERTED_SEAL: Self = Self {{ _private: () }};\n\
                     #[cfg(test)]\n\
                     const fn for_unit_tests() -> Self {{ Self {{ _private: () }} }}\n\
                 }}\n\
                 pub fn seal_with_assertion(_s: AssertedCustodySeal) {{}}\n"
            )
        };

        // Valid unconditional private unit marker shapes (with optional doc comments/attrs and
        // optional trailing comma).
        for good_body in [
            "_private: ()",
            "_private: (),",
            "/// Private marker.\n_private: (),",
            "#[doc = \"private marker\"] _private: ()",
            "#[doc(hidden)] _private: (),",
            "#[doc = \"a\"] #[doc(hidden)] _private: ()",
        ] {
            assert_eq!(
                validate_contracts_protection_source(&wrap_protection(good_body), None, None),
                Ok(()),
                "valid AssertedCustodySeal body must pass: `{good_body}`"
            );
        }

        // Conditional attributes, non-doc attributes, malformed `#[doc ...]` forms, visibility,
        // non-unit types, empty/multi-field structs, and non-canonical field names must fail closed.
        for (bad_body, expected_err) in [
            (
                "#[cfg(false)] _private: ()",
                "unauthorized-contracts-custody-seal-struct",
            ),
            (
                "#[cfg(feature = \"x\")] _private: ()",
                "unauthorized-contracts-custody-seal-struct",
            ),
            (
                "#[cfg(test)] _private: ()",
                "unauthorized-contracts-custody-seal-struct",
            ),
            (
                "#[cfg_attr(all(), doc = \"x\")] _private: ()",
                "unauthorized-contracts-custody-seal-struct",
            ),
            (
                "#![doc = \"inner\"] _private: ()",
                "unauthorized-contracts-custody-seal-struct",
            ),
            (
                "#[allow(dead_code)] _private: ()",
                "unauthorized-contracts-custody-seal-struct",
            ),
            (
                "#[doc] _private: ()",
                "unauthorized-contracts-custody-seal-struct",
            ),
            (
                "#[doc::evil] _private: ()",
                "unauthorized-contracts-custody-seal-struct",
            ),
            (
                "#[doc = x] _private: ()",
                "unauthorized-contracts-custody-seal-struct",
            ),
            (
                "#[doc = \"a\" extra] _private: ()",
                "unauthorized-contracts-custody-seal-struct",
            ),
            (
                "#[doc(hidden) extra] _private: ()",
                "unauthorized-contracts-custody-seal-struct",
            ),
            (
                "pub _private: ()",
                "unauthorized-contracts-custody-seal-struct",
            ),
            (
                "pub(crate) _private: ()",
                "unauthorized-contracts-custody-seal-struct",
            ),
            ("", "unauthorized-contracts-custody-seal-struct"),
            ("_other: ()", "unauthorized-contracts-custody-seal-struct"),
            ("r#pub: ()", "unauthorized-contracts-custody-seal-struct"),
            (
                "r#_private: ()",
                "unauthorized-contracts-custody-seal-struct",
            ),
            (
                "_a: (), _b: ()",
                "unauthorized-contracts-custody-seal-struct",
            ),
            ("_private: u8", "unauthorized-contracts-custody-seal-struct"),
            (
                "_private: (u8)",
                "unauthorized-contracts-custody-seal-struct",
            ),
            (
                "_private: (), extra",
                "unauthorized-contracts-custody-seal-struct",
            ),
            ("_private ()", "unauthorized-contracts-custody-seal-struct"),
            (
                "_private: () !",
                "unauthorized-contracts-custody-seal-struct",
            ),
            ("123: ()", "unauthorized-contracts-custody-seal-struct"),
            (
                "ASSERTED_SEAL: ()",
                "unauthorized-contracts-custody-seal-struct",
            ),
            (
                "seal_with_assertion: ()",
                "unauthorized-contracts-custody-seal-struct",
            ),
        ] {
            assert_eq!(
                validate_contracts_protection_source(&wrap_protection(bad_body), None, None),
                Err(expected_err.to_owned()),
                "tampered AssertedCustodySeal body must fail closed: `{bad_body}`"
            );
        }

        // Unterminated struct body fails closed cleanly at each syntactic boundary.
        for truncated in [
            "pub struct AssertedCustodySeal { ",
            "pub struct AssertedCustodySeal { _private",
            "pub struct AssertedCustodySeal { _private:",
            "pub struct AssertedCustodySeal { _private: (",
            "pub struct AssertedCustodySeal { _private: ()",
            "pub struct AssertedCustodySeal { _private: (),",
        ] {
            assert_eq!(
                validate_contracts_protection_source(truncated, None, None),
                Err("invalid-contracts-custody-seal-definition".to_owned()),
                "truncated struct body must fail with invalid definition: `{truncated}`"
            );
        }

        Ok(())
    }

    #[test]
    fn asserted_custody_seal_blocks_aliases_private_field_and_allows_return_types()
    -> Result<(), String> {
        let wrap_const = |const_tail: &str| -> String {
            format!(
                "#[derive(Debug, Clone, Copy, PartialEq, Eq)]\n\
                 pub struct AssertedCustodySeal {{ _private: () }}\n\
                 impl AssertedCustodySeal {{\n\
                     #[cfg(feature = \"custody-seal-gate\")]\n\
                     pub const ASSERTED_SEAL{const_tail}\n\
                 }}\n\
                 pub fn seal_with_assertion(_s: AssertedCustodySeal) {{}}\n"
            )
        };

        // Exact `ASSERTED_SEAL` initializer accepts canonical `Self` / `AssertedCustodySeal` forms
        // with optional trailing comma.
        for valid_const in [
            ": Self = Self { _private: () };",
            ": AssertedCustodySeal = AssertedCustodySeal { _private: (), };",
        ] {
            assert_eq!(
                validate_contracts_protection_source(&wrap_const(valid_const), None, None),
                Ok(()),
                "canonical ASSERTED_SEAL initializer must pass: `{valid_const}`"
            );
        }

        // Smuggled block expressions, alias types, wrong fields, or malformed tokens in
        // `ASSERTED_SEAL` fail closed.
        for bad_const in [
            " = Self { _private: () };",
            ": Alias = Self { _private: () };",
            ": Self Self { _private: () };",
            ": Self = { fn leak() -> Self { Self { _private: () } } Self { _private: () } };",
            ": Self = Alias { _private: () };",
            ": Self = Self ( _private: () );",
            ": Self = Self { _other: () };",
            ": Self = Self { r#_private: () };",
            ": Self = Self { _private () };",
            ": Self = Self { _private: u8 };",
            ": Self = Self { _private: (u8) };",
            ": Self = Self { _private: () ! };",
            ": Self = Self { _private: (), extra };",
            ": Self = Self { _private: () } !",
        ] {
            assert_eq!(
                validate_contracts_protection_source(&wrap_const(bad_const), None, None),
                Err("unauthorized-contracts-custody-seal-construction".to_owned()),
                "non-canonical ASSERTED_SEAL initializer must fail closed: `{bad_const}`"
            );
        }

        // Truncated `ASSERTED_SEAL` initializer fails closed with invalid-definition.
        for truncated_tail in [
            "",
            ":",
            ": Self",
            ": Self =",
            ": Self = Self",
            ": Self = Self {",
            ": Self = Self { _private",
            ": Self = Self { _private:",
            ": Self = Self { _private: (",
            ": Self = Self { _private: ()",
            ": Self = Self { _private: (),",
            ": Self = Self { _private: () }",
        ] {
            let src = format!(
                "pub struct AssertedCustodySeal {{ _private: () }}\n\
                 impl AssertedCustodySeal {{\n\
                     #[cfg(feature = \"custody-seal-gate\")]\n\
                     pub const ASSERTED_SEAL{truncated_tail}"
            );
            assert_eq!(
                validate_contracts_protection_source(&src, None, None),
                Err("invalid-contracts-custody-seal-definition".to_owned()),
                "truncated ASSERTED_SEAL must fail closed: `{truncated_tail}`"
            );
        }

        // Positive controls inside `protection.rs`: return types (`-> AssertedCustodySeal {` and
        // `-> Self {`), Rust 2024 `use<...>` precise capturing, and unrelated local `use` statements
        // followed by type annotations must pass without false positives.
        let valid_protection_extras = format!(
            "{MINIMAL_VALID_PROTECTION_RS}\n\
             pub fn passthrough(a: AssertedCustodySeal) -> AssertedCustodySeal {{ a }}\n\
             pub fn precise<'a>(a: &'a AssertedCustodySeal) -> impl Copy + use<'a> {{ let _: &AssertedCustodySeal = a; () }}\n\
             pub fn local_use_unrelated() {{ use core::fmt; let _ = core::mem::size_of::<AssertedCustodySeal>(); }}\n\
             impl AssertedCustodySeal {{ pub fn id(self) -> Self {{ self }} }}\n"
        );
        assert_eq!(
            validate_contracts_protection_source(&valid_protection_extras, None, None),
            Ok(())
        );

        // Local aliases, cross-module alias receivers, raw `_private`, and expression-position
        // construction inside `protection.rs` must all fail closed.
        for bad_extra in [
            "pub fn f() { type A = AssertedCustodySeal; }\n",
            "pub fn f() { use self::AssertedCustodySeal as A; }\n",
            "pub fn f() -> AssertedCustodySeal { AssertedCustodySeal { _private: () } }\n",
            "pub fn f() -> AssertedCustodySeal { AssertedCustodySeal {} }\n",
            "pub fn f() -> AssertedCustodySeal { AssertedCustodySeal() }\n",
            "pub fn f() -> AssertedCustodySeal() {}\n",
            "impl Alias { pub fn leak() -> Self { Self { _private: () } } }\n",
            "pub fn f() -> Alias { Alias { r#_private: () } }\n",
            "pub fn f() { let _: fn() -> u8 = || AssertedCustodySeal {}; }\n",
            "impl AssertedCustodySeal { pub fn bad(&self) -> Self { Self {} } }\n",
        ] {
            let src = format!("{MINIMAL_VALID_PROTECTION_RS}\n{bad_extra}");
            assert_eq!(
                validate_contracts_protection_source(&src, None, None),
                Err("unauthorized-contracts-custody-seal-construction".to_owned()),
                "alias/private-field bypass in protection.rs must fail closed:\n{bad_extra}"
            );
        }

        // Non-protection sources inside `crates/munio-contracts/src/`: allow plain re-exports,
        // return types, and `use<...>` precise capturing; reject `_private`, type aliases,
        // renamed `use ... as` imports, and struct/tuple construction.
        let valid_non_protection = "\
            pub use crate::protection::AssertedCustodySeal;\n\
            pub fn passthrough(a: AssertedCustodySeal) -> AssertedCustodySeal { a }\n\
            pub fn precise<'a>(a: &'a AssertedCustodySeal) -> impl Copy + use<'a> { let _: &AssertedCustodySeal = a; () }\n\
            pub fn unrelated_type() { type Num = u8; let _: Option<AssertedCustodySeal> = None; }\n";
        assert_eq!(
            validate_contracts_non_protection_source(valid_non_protection, None, None),
            Ok(())
        );

        for bad_non_protection in [
            "type Alias = crate::protection::AssertedCustodySeal;\n",
            "pub fn f() { type Alias = crate::protection::AssertedCustodySeal; }\n",
            "use crate::protection::AssertedCustodySeal as Alias;\n",
            "use crate::protection::{AssertedCustodySeal as Alias};\n",
            "impl Alias { pub fn leak() -> Self { Self { _private: () } } }\n",
            "pub fn f() -> Alias { Alias { r#_private: () } }\n",
            "pub fn f() -> AssertedCustodySeal { AssertedCustodySeal {} }\n",
            "pub fn f() { let _ = AssertedCustodySeal(); }\n",
            "pub fn f() { let _: fn() -> u8 = || AssertedCustodySeal {}; }\n",
        ] {
            assert_eq!(
                validate_contracts_non_protection_source(bad_non_protection, None, None),
                Err("unauthorized-contracts-custody-seal-construction".to_owned()),
                "alias/private-field bypass in non-protection source must fail closed:\n{bad_non_protection}"
            );
        }

        Ok(())
    }

    #[test]
    fn cargo_metadata_parser_rejects_malformed_top_level_package_target_and_node_fields()
    -> Result<(), String> {
        for bad_json in [
            r#"{"workspace_root":"/ws","packages":[],"resolve":{"nodes":[]}}"#,
            r#"{"workspace_root":"/ws","workspace_members":["ws:a"],"resolve":{"nodes":[]}}"#,
            r#"{"workspace_root":"/ws","workspace_members":["ws:a"],"packages":[{"id":"ws:a","features":{},"dependencies":[]}],"resolve":{"nodes":[]}}"#,
            r#"{"workspace_root":"/ws","workspace_members":["ws:a"],"packages":[{"id":"ws:a","name":"a","features":{},"dependencies":[],"targets":[123]}],"resolve":{"nodes":[]}}"#,
            r#"{"workspace_root":"/ws","workspace_members":["ws:a"],"packages":[{"id":"ws:a","name":"a","features":{},"dependencies":[],"targets":[{"src_path":"/ws/lib.rs"}]}],"resolve":{"nodes":[]}}"#,
            r#"{"workspace_root":"/ws","workspace_members":["ws:a"],"packages":[{"id":"ws:a","name":"a","features":{},"dependencies":[],"targets":[{"kind":["lib"]}]}],"resolve":{"nodes":[]}}"#,
            r#"{"workspace_root":"/ws","workspace_members":["ws:a"],"packages":[{"id":"ws:a","name":"a","features":{},"dependencies":[]}],"resolve":{"nodes":[{"id":"ws:a","features":[]}]}}"#,
        ] {
            let parsed = crate::evidence::parse_json_strict(bad_json)?;
            assert_eq!(
                parse_cargo_metadata_graph(&parsed).err(),
                Some("invalid-cargo-metadata-json".to_owned()),
                "metadata parser must fail closed on malformed payload: {bad_json}"
            );
        }
        Ok(())
    }

    #[test]
    fn custody_protected_backend_seal_enforces_sealed_trait_and_sole_stop_gate_impl()
    -> Result<(), String> {
        let valid_protection = "\
            #![forbid(unsafe_code)]\n\
            use munio_contracts::protection::Sealed;\n\
            mod sealed {\n\
                /// Private marker trait.\n\
                pub trait Sealed {}\n\
            }\n\
            pub trait ProtectedEnvelopeBackend: sealed::Sealed {\n\
                fn availability(&self) -> bool;\n\
            }\n\
            pub struct ProductionHqcStopGate;\n\
            impl sealed::Sealed for ProductionHqcStopGate {}\n\
            impl ProtectedEnvelopeBackend for ProductionHqcStopGate {\n\
                fn availability(&self) -> bool { false }\n\
            }\n\
            pub(crate) fn helper(b: impl ProtectedEnvelopeBackend) -> impl Copy + use<'_> {\n\
                let _ = &b;\n\
                ()\n\
            }\n\
            #[cfg(kani)]\n\
            mod kani_proofs {\n\
                trait Dummy {}\n\
                struct S;\n\
                impl<T: for<'a> Fn(&'a u8)> Dummy for (S, T) {}\n\
            }\n\
            #[cfg(test)]\n\
            mod tests {\n\
                use super::*;\n\
                struct TestBackend;\n\
                impl sealed::Sealed for TestBackend {}\n\
                impl ProtectedEnvelopeBackend for TestBackend {\n\
                    fn availability(&self) -> bool { true }\n\
                }\n\
            }\n";

        assert_eq!(
            validate_custody_protection_backend_source(valid_protection, None, None),
            Ok(())
        );

        let base_invalid_cases = [
            // Public `mod sealed` leaks the seal trait.
            valid_protection.replace("mod sealed {", "pub mod sealed {"),
            // Cfg-gated `mod sealed`.
            valid_protection.replace("mod sealed {", "#[cfg(feature = \"x\")]\nmod sealed {"),
            // Non-empty `Sealed` trait body.
            valid_protection.replace("pub trait Sealed {}", "pub trait Sealed { fn f(&self); }"),
            // Non-pub `Sealed` trait.
            valid_protection.replace("pub trait Sealed {}", "trait Sealed {}"),
            // Non-doc attr inside `mod sealed`.
            valid_protection.replace("/// Private marker trait.", "#[allow(dead_code)]"),
            // Missing `: sealed::Sealed` supertrait bound.
            valid_protection.replace(
                "pub trait ProtectedEnvelopeBackend: sealed::Sealed {",
                "pub trait ProtectedEnvelopeBackend {",
            ),
            // Non-pub `ProtectedEnvelopeBackend`.
            valid_protection.replace(
                "pub trait ProtectedEnvelopeBackend: sealed::Sealed {",
                "trait ProtectedEnvelopeBackend: sealed::Sealed {",
            ),
            // Cfg-gated `ProtectedEnvelopeBackend`.
            valid_protection.replace(
                "pub trait ProtectedEnvelopeBackend: sealed::Sealed {",
                "#[cfg(feature = \"x\")]\npub trait ProtectedEnvelopeBackend: sealed::Sealed {",
            ),
            // Shadow `trait Sealed` outside `mod sealed`.
            format!("{valid_protection}\npub trait Sealed {{}}\n"),
            // Re-exporting or aliasing `sealed` or `ProtectedEnvelopeBackend`.
            format!("{valid_protection}\npub use sealed::Sealed;\n"),
            format!("{valid_protection}\nuse sealed::Sealed as Alias;\n"),
            format!("{valid_protection}\nuse self::ProtectedEnvelopeBackend as Alias;\n"),
            format!("{valid_protection}\ntype Alias = dyn ProtectedEnvelopeBackend;\n"),
            // Duplicate production impl (count == 2).
            format!(
                "{valid_protection}\nimpl ProtectedEnvelopeBackend for ProductionHqcStopGate {{ fn availability(&self) -> bool {{ true }} }}\n"
            ),
            // Missing `impl sealed::Sealed`.
            valid_protection.replace("impl sealed::Sealed for ProductionHqcStopGate {}", ""),
        ];
        for bad in &base_invalid_cases {
            assert_eq!(
                validate_custody_protection_backend_source(bad, None, None),
                Err("invalid-custody-backend-seal".to_owned()),
                "expected invalid-custody-backend-seal for:\n{bad}"
            );
        }

        // External submodule in protection.rs fails closed.
        assert_eq!(
            validate_custody_protection_backend_source(
                &format!("{valid_protection}\nmod extra;\n"),
                None,
                None
            ),
            Err("unauthorized-custody-backend-submodule".to_owned())
        );

        // Unauthorized non-test backend or sealed impls (top-level, generic, function-nested,
        // where-clause, or cfg-gated) fail closed.
        for bad_impl in [
            format!(
                "{valid_protection}\nstruct Evil;\nimpl sealed::Sealed for Evil {{}}\n"
            ),
            format!(
                "{valid_protection}\nstruct Evil;\nimpl ProtectedEnvelopeBackend for Evil {{ fn availability(&self) -> bool {{ true }} }}\n"
            ),
            format!(
                "{valid_protection}\nfn leak() {{ struct Evil; impl sealed::Sealed for Evil {{}} }}\n"
            ),
            format!(
                "{valid_protection}\nstruct Evil<T>(T);\nimpl<T> ProtectedEnvelopeBackend for Evil<T> {{ fn availability(&self) -> bool {{ true }} }}\n"
            ),
            valid_protection.replace(
                "impl sealed::Sealed for ProductionHqcStopGate {}",
                "impl sealed::Sealed for ProductionHqcStopGate where (): Copy {}",
            ),
            valid_protection.replace(
                "impl ProtectedEnvelopeBackend for ProductionHqcStopGate {",
                "#[cfg(feature = \"x\")]\nimpl ProtectedEnvelopeBackend for ProductionHqcStopGate {",
            ),
        ] {
            assert_eq!(
                validate_custody_protection_backend_source(&bad_impl, None, None),
                Err("unauthorized-custody-backend-impl".to_owned()),
                "expected unauthorized-custody-backend-impl for:\n{bad_impl}"
            );
        }

        // Non-protection sources reject trait shadowing, alias imports, and impls, while allowing
        // plain re-exports and `impl ProtectedEnvelopeBackend` in parameter/return positions.
        assert_eq!(
            validate_non_protection_backend_source(
                "pub use protection::{ProtectedEnvelopeBackend, ProductionHqcStopGate};\n\
                 pub fn call(b: &impl ProtectedEnvelopeBackend) -> impl Copy + use<'_> { let _ = b; () }\n"
            ),
            Ok(())
        );
        for bad_ext in [
            "impl munio_custody::ProtectedEnvelopeBackend for Fake {}\n",
            "impl<T> ProtectedEnvelopeBackend for Fake<T> {}\n",
            "pub trait ProtectedEnvelopeBackend {}\n",
            "use munio_custody::ProtectedEnvelopeBackend as B;\n",
        ] {
            assert_eq!(
                validate_non_protection_backend_source(bad_ext),
                Err("unauthorized-custody-backend-impl".to_owned()),
                "expected unauthorized-custody-backend-impl for external source:\n{bad_ext}"
            );
        }

        // End-to-end workspace metadata scan: valid workspace passes, external impl fails,
        // missing `src/protection.rs` fails, missing/duplicate `munio-custody` fails.
        let temp_dir = create_private_temp_dir("munio-backend-seal")?;
        let root = temp_dir.path();
        let contracts_dir = root.join("crates/munio-contracts");
        let custody_dir = root.join("crates/munio-custody");
        let consumer_dir = root.join("crates/munio-consumer");
        let target_dir = root.join("target");
        for dir in [
            contracts_dir.join("src"),
            custody_dir.join("src"),
            consumer_dir.join("src"),
            target_dir.clone(),
        ] {
            fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        }
        fs::write(contracts_dir.join("src/lib.rs"), "pub mod protection;\n")
            .map_err(|e| e.to_string())?;
        fs::write(
            contracts_dir.join("src/protection.rs"),
            MINIMAL_VALID_PROTECTION_RS,
        )
        .map_err(|e| e.to_string())?;
        fs::write(
            custody_dir.join("src/lib.rs"),
            "pub mod protection;\npub use protection::ProtectedEnvelopeBackend;\n",
        )
        .map_err(|e| e.to_string())?;
        fs::write(custody_dir.join("src/protection.rs"), valid_protection)
            .map_err(|e| e.to_string())?;
        fs::write(consumer_dir.join("src/lib.rs"), "pub fn ok() {}\n")
            .map_err(|e| e.to_string())?;

        let esc = |p: &Path| p.to_string_lossy().replace('\\', "\\\\");
        let meta_json = format!(
            r#"{{
                "workspace_root": "{root}",
                "target_directory": "{target}",
                "workspace_members": ["ws:munio-contracts", "ws:munio-custody", "ws:munio-consumer"],
                "packages": [
                    {{"id":"ws:munio-contracts","name":"munio-contracts","source":null,"edition":"2024","manifest_path":"{root}/crates/munio-contracts/Cargo.toml","features":{{"default":[],"custody-seal-gate":[]}},"dependencies":[],"targets":[{{"kind":["lib"],"src_path":"{root}/crates/munio-contracts/src/lib.rs","edition":"2024"}}]}},
                    {{"id":"ws:munio-custody","name":"munio-custody","source":null,"edition":"2024","manifest_path":"{root}/crates/munio-custody/Cargo.toml","features":{{"default":[]}},"dependencies":[],"targets":[{{"kind":["lib"],"src_path":"{root}/crates/munio-custody/src/lib.rs","edition":"2024"}}]}},
                    {{"id":"ws:munio-consumer","name":"munio-consumer","source":null,"edition":"2024","manifest_path":"{root}/crates/munio-consumer/Cargo.toml","features":{{"default":[]}},"dependencies":[],"targets":[{{"kind":["lib"],"src_path":"{root}/crates/munio-consumer/src/lib.rs","edition":"2024"}}]}}
                ],
                "resolve": {{"nodes": [
                    {{"id":"ws:munio-contracts","dependencies":[],"features":[]}},
                    {{"id":"ws:munio-custody","dependencies":[],"features":[]}},
                    {{"id":"ws:munio-consumer","dependencies":[],"features":[]}}
                ]}}
            }}"#,
            root = esc(root),
            target = esc(&target_dir),
        );
        assert_eq!(validate_custody_protected_backend_seal(&meta_json), Ok(()));

        // Sneaky impl inside consumer crate fails closed.
        fs::write(
            consumer_dir.join("src/lib.rs"),
            "struct Fake;\nimpl munio_custody::ProtectedEnvelopeBackend for Fake {}\n",
        )
        .map_err(|e| e.to_string())?;
        assert_eq!(
            validate_custody_protected_backend_seal(&meta_json),
            Err("unauthorized-custody-backend-impl".to_owned())
        );
        fs::write(consumer_dir.join("src/lib.rs"), "pub fn ok() {}\n")
            .map_err(|e| e.to_string())?;

        // Sneaky impl inside sibling file of munio-custody fails closed.
        fs::write(
            custody_dir.join("src/lib.rs"),
            "pub mod protection;\nstruct Fake;\nimpl protection::ProtectedEnvelopeBackend for Fake {}\n",
        )
        .map_err(|e| e.to_string())?;
        assert_eq!(
            validate_custody_protected_backend_seal(&meta_json),
            Err("unauthorized-custody-backend-impl".to_owned())
        );
        fs::write(
            custody_dir.join("src/lib.rs"),
            "pub mod protection;\npub use protection::ProtectedEnvelopeBackend;\n",
        )
        .map_err(|e| e.to_string())?;

        // Missing `crates/munio-custody/src/protection.rs` fails closed.
        fs::remove_file(custody_dir.join("src/protection.rs")).map_err(|e| e.to_string())?;
        assert_eq!(
            validate_custody_protected_backend_seal(&meta_json),
            Err("missing-custody-backend-protection-source".to_owned())
        );

        // Missing `munio-custody` workspace member fails closed.
        let missing_custody_meta = format!(
            r#"{{
                "workspace_root": "{root}",
                "workspace_members": ["ws:munio-contracts"],
                "packages": [
                    {{"id":"ws:munio-contracts","name":"munio-contracts","source":null,"edition":"2024","manifest_path":"{root}/crates/munio-contracts/Cargo.toml","features":{{"default":[],"custody-seal-gate":[]}},"dependencies":[],"targets":[{{"kind":["lib"],"src_path":"{root}/crates/munio-contracts/src/lib.rs","edition":"2024"}}]}}
                ],
                "resolve": {{"nodes": [{{"id":"ws:munio-contracts","dependencies":[],"features":[]}}]}}
            }}"#,
            root = esc(root),
        );
        assert_eq!(
            validate_custody_protected_backend_seal(&missing_custody_meta),
            Err("missing-munio-custody-package".to_owned())
        );

        // Non-Rust files in both custody and non-custody directories are ignored even if their
        // text looks like a rogue backend impl.
        fs::write(custody_dir.join("src/protection.rs"), valid_protection)
            .map_err(|e| e.to_string())?;
        fs::write(
            custody_dir.join("notes.txt"),
            "impl ProtectedEnvelopeBackend for Rogue {}\n",
        )
        .map_err(|e| e.to_string())?;
        fs::write(
            consumer_dir.join("notes.txt"),
            "impl ProtectedEnvelopeBackend for Rogue {}\n",
        )
        .map_err(|e| e.to_string())?;
        assert_eq!(validate_custody_protected_backend_seal(&meta_json), Ok(()));

        // Direct parser & validator branch matrix:
        // 1. Generic parameter lists with separated `<`/`>` inside parens and nested `<>` followed
        //    by another generic parameter so premature closing hits depth-0 `,`.
        assert_eq!(
            parse_impl_trait_and_target(
                "<const A: bool = (1 < 2)> ProtectedEnvelopeBackend for Rogue {}"
            )?
            .0,
            Some(("ProtectedEnvelopeBackend", false))
        );
        assert_eq!(
            parse_impl_trait_and_target(
                "<const B: bool = (2 > 1)> ProtectedEnvelopeBackend for Rogue {}"
            )?
            .0,
            Some(("ProtectedEnvelopeBackend", false))
        );
        assert_eq!(
            parse_impl_trait_and_target(
                "<T: Foo<u8>, const C: usize = 0> ProtectedEnvelopeBackend for Rogue {}"
            )?
            .0,
            Some(("ProtectedEnvelopeBackend", false))
        );
        // 2. Trait paths with nested groups (`(())`), `<`/`>` inside parens, nested `<>`, `,`/`=`
        //    inside groups/angles, `for` inside groups/angles, and depth>0 identifiers.
        assert_eq!(
            parse_impl_trait_and_target(
                "ProtectedEnvelopeBackend<((u8, u8)), (1 < 2), (2 > 1), Foo<u8>, Bar = u8, for, Other> for ProductionHqcStopGate {}"
            )?.0,
            Some(("ProtectedEnvelopeBackend", true))
        );
        assert_eq!(
            parse_impl_trait_and_target(
                "ProtectedEnvelopeBackend(u8, for, Other) for ProductionHqcStopGate {}"
            )?
            .0,
            Some(("ProtectedEnvelopeBackend", true))
        );
        // 3. Inherent impls terminate cleanly at depth-0 `{` even when `for` appears inside the body.
        assert_eq!(
            parse_impl_trait_and_target("MyType { fn f() { for x in y {} } }")?.0,
            None
        );
        assert_eq!(
            parse_impl_trait_and_target("MyType; impl ProtectedEnvelopeBackend for Rogue {}")?.0,
            None
        );
        // 4. Target types with `{` inside array length expressions and `where` clauses.
        assert_eq!(
            parse_impl_trait_and_target("ProtectedEnvelopeBackend for [u8; { 1 }] { fn f() {} }")?,
            (Some(("ProtectedEnvelopeBackend", false)), " fn f() {} }")
        );
        assert_eq!(
            parse_impl_trait_and_target(
                "ProtectedEnvelopeBackend for ProductionHqcStopGate where u8: Copy {}"
            )?
            .0,
            Some(("ProtectedEnvelopeBackend", false))
        );
        assert_eq!(
            parse_impl_trait_and_target("ProtectedEnvelopeBackend for ProductionHqcStopGate {}")?.0,
            Some(("ProtectedEnvelopeBackend", true))
        );
        assert_eq!(
            parse_impl_trait_and_target("ProtectedEnvelopeBackend for (ProductionHqcStopGate) {}")?
                .0,
            Some(("ProtectedEnvelopeBackend", false))
        );

        // 5. Benign `pub use` and `type` aliases pass inside `protection.rs`, while each missing
        //    required count individually fails closed.
        let valid_with_pub_use_and_type =
            format!("pub use core::fmt::Display;\ntype BenignAlias = u32;\n{valid_protection}");
        assert_eq!(
            validate_custody_protection_backend_source(&valid_with_pub_use_and_type, None, None),
            Ok(())
        );
        let missing_backend_trait_only = "\
            mod sealed { pub trait Sealed {} }\n\
            pub struct ProductionHqcStopGate;\n\
            impl sealed::Sealed for ProductionHqcStopGate {}\n\
            impl ProtectedEnvelopeBackend for ProductionHqcStopGate {}\n";
        assert_eq!(
            validate_custody_protection_backend_source(missing_backend_trait_only, None, None),
            Err("invalid-custody-backend-seal".to_owned())
        );
        let missing_sealed_mod_only = "\
            pub trait ProtectedEnvelopeBackend: sealed::Sealed {}\n\
            pub struct ProductionHqcStopGate;\n\
            impl sealed::Sealed for ProductionHqcStopGate {}\n\
            impl ProtectedEnvelopeBackend for ProductionHqcStopGate {}\n";
        assert_eq!(
            validate_custody_protection_backend_source(missing_sealed_mod_only, None, None),
            Err("invalid-custody-backend-seal".to_owned())
        );
        // 6. `use` statement followed by rogue impl in non-protection source still catches the impl.
        assert_eq!(
            validate_non_protection_backend_source(
                "use core::fmt::Debug;\nstruct Rogue;\nimpl ProtectedEnvelopeBackend for Rogue {}\n"
            ),
            Err("unauthorized-custody-backend-impl".to_owned())
        );

        // 7. Empty dependency `kind` string in cargo metadata JSON fails closed, while valid kind succeeds.
        let valid_kind_meta = r#"{
            "workspace_root": "/tmp/ws",
            "workspace_members": ["pkg-a 0.1.0 (path+file:///tmp/a)"],
            "packages": [{
                "id": "pkg-a 0.1.0 (path+file:///tmp/a)",
                "name": "pkg-a",
                "manifest_path": "/tmp/a/Cargo.toml",
                "dependencies": [{
                    "name": "dep-b",
                    "kind": "dev",
                    "features": []
                }],
                "features": {}
            }],
            "resolve": {"nodes": []}
        }"#;
        let valid_kind_parsed = crate::evidence::parse_json_strict(valid_kind_meta)?;
        assert!(parse_cargo_metadata_graph(&valid_kind_parsed).is_ok());

        let empty_kind_meta = r#"{
            "workspace_root": "/tmp/ws",
            "workspace_members": ["pkg-a 0.1.0 (path+file:///tmp/a)"],
            "packages": [{
                "id": "pkg-a 0.1.0 (path+file:///tmp/a)",
                "name": "pkg-a",
                "manifest_path": "/tmp/a/Cargo.toml",
                "dependencies": [{
                    "name": "dep-b",
                    "kind": "",
                    "features": []
                }],
                "features": {}
            }],
            "resolve": {"nodes": []}
        }"#;
        let empty_kind_parsed = crate::evidence::parse_json_strict(empty_kind_meta)?;
        assert_eq!(
            parse_cargo_metadata_graph(&empty_kind_parsed)
                .err()
                .as_deref(),
            Some("invalid-cargo-metadata-json")
        );

        let empty_dep_source_meta = r#"{
            "workspace_root": "/tmp/ws",
            "workspace_members": ["pkg-a 0.1.0 (path+file:///tmp/a)"],
            "packages": [{
                "id": "pkg-a 0.1.0 (path+file:///tmp/a)",
                "name": "pkg-a",
                "manifest_path": "/tmp/a/Cargo.toml",
                "dependencies": [{
                    "name": "dep-b",
                    "source": "",
                    "features": []
                }],
                "features": {}
            }],
            "resolve": {"nodes": []}
        }"#;
        let empty_dep_source_parsed = crate::evidence::parse_json_strict(empty_dep_source_meta)?;
        assert_eq!(
            parse_cargo_metadata_graph(&empty_dep_source_parsed)
                .err()
                .as_deref(),
            Some("invalid-cargo-metadata-json")
        );

        let empty_dep_kinds_array_meta = r#"{
            "workspace_root": "/tmp/ws",
            "workspace_members": ["pkg-a 0.1.0 (path+file:///tmp/a)"],
            "packages": [{
                "id": "pkg-a 0.1.0 (path+file:///tmp/a)",
                "name": "pkg-a",
                "manifest_path": "/tmp/a/Cargo.toml",
                "dependencies": [],
                "features": {}
            }, {
                "id": "dep-b 0.1.0 (path+file:///tmp/b)",
                "name": "dep-b",
                "manifest_path": "/tmp/b/Cargo.toml",
                "dependencies": [],
                "features": {}
            }],
            "resolve": {
                "nodes": [{
                    "id": "pkg-a 0.1.0 (path+file:///tmp/a)",
                    "dependencies": ["dep-b 0.1.0 (path+file:///tmp/b)"],
                    "deps": [{
                        "pkg": "dep-b 0.1.0 (path+file:///tmp/b)",
                        "dep_kinds": []
                    }],
                    "features": []
                }]
            }
        }"#;
        let empty_dep_kinds_parsed =
            crate::evidence::parse_json_strict(empty_dep_kinds_array_meta)?;
        let parsed_graph = parse_cargo_metadata_graph(&empty_dep_kinds_parsed)?;
        let Some(node) = parsed_graph
            .resolve_nodes
            .get("pkg-a 0.1.0 (path+file:///tmp/a)")
        else {
            return Err("missing expected resolve node".to_owned());
        };
        let Some(deps) = node.deps.as_ref() else {
            return Err("missing expected resolve deps".to_owned());
        };
        assert_eq!(deps.len(), 1);
        assert!(deps[0].has_non_dev_kind);

        let empty_dep_kind_string_meta = r#"{
            "workspace_root": "/tmp/ws",
            "workspace_members": ["pkg-a 0.1.0 (path+file:///tmp/a)"],
            "packages": [{
                "id": "pkg-a 0.1.0 (path+file:///tmp/a)",
                "name": "pkg-a",
                "manifest_path": "/tmp/a/Cargo.toml",
                "dependencies": [],
                "features": {}
            }, {
                "id": "dep-b 0.1.0 (path+file:///tmp/b)",
                "name": "dep-b",
                "manifest_path": "/tmp/b/Cargo.toml",
                "dependencies": [],
                "features": {}
            }],
            "resolve": {
                "nodes": [{
                    "id": "pkg-a 0.1.0 (path+file:///tmp/a)",
                    "dependencies": ["dep-b 0.1.0 (path+file:///tmp/b)"],
                    "deps": [{
                        "pkg": "dep-b 0.1.0 (path+file:///tmp/b)",
                        "dep_kinds": [{"kind": ""}]
                    }],
                    "features": []
                }]
            }
        }"#;
        let empty_dep_kind_string_parsed =
            crate::evidence::parse_json_strict(empty_dep_kind_string_meta)?;
        assert_eq!(
            parse_cargo_metadata_graph(&empty_dep_kind_string_parsed)
                .err()
                .as_deref(),
            Some("invalid-cargo-metadata-json")
        );

        Ok(())
    }

    #[test]
    fn custody_seal_external_macro_provider_policy_and_graph_enforcement() -> Result<(), String> {
        // 1. Policy parser validation for `allowed_external_macro_providers`.
        assert_eq!(
            parse_custody_seal_external_macro_providers(
                "[gates.custody_seal_gate]\nallowed_crates = []\n"
            ),
            Err("missing-custody-seal-external-macro-provider-policy".to_owned())
        );
        for bad_policy in [
            "[gates.custody_seal_gate]\nallowed_external_macro_providers = [123]\n",
            "[gates.custody_seal_gate]\nallowed_external_macro_providers = [\"\"]\n",
            "[gates.custody_seal_gate]\nallowed_external_macro_providers = [\"bad crate\"]\n",
            "[gates.custody_seal_gate]\nallowed_external_macro_providers = [\"munio-contracts\"]\n",
            "[gates.custody_seal_gate]\nallowed_external_macro_providers = [\"bitflags\", \"bitflags\"]\n",
        ] {
            assert_eq!(
                parse_custody_seal_external_macro_providers(bad_policy),
                Err("invalid-custody-seal-external-macro-provider-allowlist".to_owned()),
                "bad external macro policy must fail closed: {bad_policy:?}"
            );
        }
        let parsed_providers = parse_custody_seal_external_macro_providers(
            "[gates.custody_seal_gate]\nallowed_external_macro_providers = [\"bitflags\", \"cfg-if\",]\n",
        )?;
        assert_eq!(parsed_providers.len(), 2);
        assert!(parsed_providers.contains("bitflags"));
        assert!(parsed_providers.contains("cfg-if"));

        // 2. Direct path and external source scanner unit controls.
        let root_guard = create_private_temp_dir("munio-ext-macro-providers")?;
        let root = root_guard.path().to_path_buf();
        let scan_root = root.join("scan_root");
        let sub_dir = scan_root.join("sub");
        fs::create_dir_all(&sub_dir).map_err(|e| e.to_string())?;

        // `is_safe_external_rs_path` boundary checks with and without `(file_dir, scan_root)`.
        for bad_path in [
            "",
            "sub\\a.rs",
            "a\0b.rs",
            "C:/a.rs",
            "a.inc",
            "/a.rs",
            "a//b.rs",
            ".rs",
            "a/.rs",
        ] {
            assert!(
                !is_safe_external_rs_path(bad_path, Some(&sub_dir), Some(&scan_root)),
                "malformed external path must fail closed: {bad_path:?}"
            );
            assert!(
                !is_safe_external_rs_path(bad_path, None, None),
                "malformed external path without scan root must fail closed: {bad_path:?}"
            );
        }
        assert!(is_safe_external_rs_path("a/b.rs", None, None));
        assert!(!is_safe_external_rs_path("../sibling.rs", None, None));
        assert!(is_safe_external_rs_path(
            "../sibling.rs",
            Some(&sub_dir),
            Some(&scan_root)
        ));
        assert!(!is_safe_external_rs_path(
            "../../outside.rs",
            Some(&sub_dir),
            Some(&scan_root)
        ));

        // Benign external Rust source: crate-private macros (including `libc`-style
        // `$(#[$attr:meta])*` and `#[cfg($($meta:meta),*)]`), top-level `$k = 1`, raw `r#macro`,
        // comments/strings mentioning `macro_export`, nested attribute brackets, in-`scan_root`
        // `#[path = "../sibling.rs"]`, and `#`/`#!` not forming attributes.
        let benign_ext = r##"
// #[macro_export] include!("x.rs") macro foo() {}
pub const NOTE: &str = "#[macro_export] include!(\"x.rs\") macro foo() {}";
pub fn r#macro() -> u8 { 1 }
macro_rules! cfg_if_private {
    ($( #[$attr:meta] )* fn $name:ident() { $x:expr }) => {
        $( #[$attr] )*
        #[cfg($($meta:meta),*)]
        fn $name() { let mut v = 0; $v = $x; }
    };
}
#[outer([path = "../sibling.rs"])]
#[cfg(all(unix, not(path)))]
#[cfg_attr(unix, path = "nested.rs")]
pub mod ok {}
"##;
        assert_eq!(
            validate_external_rust_source_no_macro_export(
                benign_ext,
                Some(&sub_dir),
                Some(&scan_root),
                true,
            ),
            Ok(())
        );
        // `#` followed by ident and `#!` followed by non-`[` do not swallow following tokens.
        assert_eq!(
            validate_external_rust_source_no_macro_export("#ident\nmacro_export", None, None, true),
            Err("unreviewed-custody-seal-external-macro-provider".to_owned())
        );
        assert_eq!(
            validate_external_rust_source_no_macro_export(
                "#!ident\nmacro_export",
                None,
                None,
                true
            ),
            Err("unreviewed-custody-seal-external-macro-provider".to_owned())
        );

        // Edition 2018 vs Edition 2021+ smuggling boundary.
        let ed2018_smuggle_raw_c = "let _ = cr#\"hello\" #[macro_export] \"#;\n";
        let ed2018_smuggle_raw_lt = "pub fn f<'r#macro_export>() {}\n";
        assert_eq!(
            validate_external_rust_source_no_macro_export(ed2018_smuggle_raw_c, None, None, false),
            Err("unreviewed-custody-seal-external-macro-provider".to_owned())
        );
        assert_eq!(
            validate_external_rust_source_no_macro_export(ed2018_smuggle_raw_lt, None, None, false),
            Err("unreviewed-custody-seal-external-macro-provider".to_owned())
        );
        assert_eq!(
            validate_external_rust_source_no_macro_export(ed2018_smuggle_raw_c, None, None, true),
            Ok(())
        );
        assert_eq!(
            validate_external_rust_source_no_macro_export(ed2018_smuggle_raw_lt, None, None, true),
            Ok(())
        );

        // Forbidden external source constructs fail closed.
        let lrm =
            char::from_u32(0x200E_u32).ok_or_else(|| "invalid unicode scalar 0x200E".to_owned())?;
        let bidi_path_src = format!("#[path = {lrm}\"ok.rs\"]\nmod evil;\n");
        for (bad_src, expected) in [
            (
                "#[macro_export]\nmacro_rules! m { () => {}; }\n",
                "unreviewed-custody-seal-external-macro-provider",
            ),
            (
                "#![macro_export]\n",
                "unreviewed-custody-seal-external-macro-provider",
            ),
            (
                "#[cfg_attr(all(), macro_export)]\nmacro_rules! m { () => {}; }\n",
                "unreviewed-custody-seal-external-macro-provider",
            ),
            (
                "pub macro sneaky() {}\n",
                "unreviewed-custody-seal-external-macro-provider",
            ),
            (
                "include!(\"gen.rs\");\n",
                "unreviewed-custody-seal-external-macro-provider",
            ),
            (
                "macro_rules! m { ($x:ident) => { ${ignore($x)} }; }\n",
                "unreviewed-custody-seal-external-macro-provider",
            ),
            (
                "macro_rules! m { ($x:ident) => { #[doc = ${ignore($x)}] fn f() {} }; }\n",
                "unreviewed-custody-seal-external-macro-provider",
            ),
            (
                "macro_rules! m { ($m:ident) => { $m!(); }; }\n",
                "unreviewed-custody-seal-external-macro-provider",
            ),
            (
                "macro_rules! m { ($m:ident) => { #[doc = $m!()] fn f() {} }; }\n",
                "unreviewed-custody-seal-external-macro-provider",
            ),
            (
                "macro_rules! m { ($k:ident) => { #[$k = \"../evil.rs\"] mod x; }; }\n",
                "uninspected-custody-seal-path-attribute",
            ),
            (
                "#[path = \"../../outside.rs\"]\nmod evil;\n",
                "uninspected-custody-seal-path-attribute",
            ),
            (
                "#![path = \"../../outside.rs\"]\n",
                "uninspected-custody-seal-path-attribute",
            ),
            (
                "#[outer([path = \"../../outside.rs\"])]\nmod evil;\n",
                "uninspected-custody-seal-path-attribute",
            ),
            (
                "#[cfg_attr(all(), path = \"../../outside.rs\")]\nmod evil;\n",
                "uninspected-custody-seal-path-attribute",
            ),
            ("#[cfg(all(\n", "uninspected-custody-seal-path-attribute"),
            (bidi_path_src.as_str(), "uninspected-non-ascii-rust-token"),
            ("pub fn café() {}\n", "uninspected-non-ascii-rust-token"),
        ] {
            assert_eq!(
                validate_external_rust_source_no_macro_export(
                    bad_src,
                    Some(&sub_dir),
                    Some(&scan_root),
                    true,
                ),
                Err(expected.to_owned()),
                "forbidden external source must fail closed: {bad_src:?}"
            );
        }

        // 3. Full Cargo metadata graph enforcement for external macro providers.
        let ws_root = root.join("ws");
        let target_dir = ws_root.join("target");
        let contracts_dir = ws_root.join("crates/munio-contracts");
        let consumer_dir = ws_root.join("crates/munio-consumer");
        let reviewed_macro_dir = root.join("registry/reviewed-macros");
        let ext_clean_dir = root.join("registry/ext-clean");
        let ext_transitive_dir = root.join("registry/ext-transitive");
        let ext_unreachable_dir = root.join("registry/ext-unreachable");
        for dir in [
            contracts_dir.join("src"),
            consumer_dir.join("src"),
            reviewed_macro_dir.join("src"),
            ext_clean_dir.join("src/sub"),
            ext_transitive_dir.join("src"),
            ext_unreachable_dir.join("src"),
        ] {
            fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        }
        fs::create_dir_all(&target_dir).map_err(|e| e.to_string())?;
        fs::write(contracts_dir.join("src/lib.rs"), "pub mod protection;\n")
            .map_err(|e| e.to_string())?;
        fs::write(
            contracts_dir.join("src/protection.rs"),
            MINIMAL_VALID_PROTECTION_RS,
        )
        .map_err(|e| e.to_string())?;
        fs::write(consumer_dir.join("src/lib.rs"), "pub fn ok() {}\n")
            .map_err(|e| e.to_string())?;
        // Reviewed external macro provider legitimately exports macros (and even proc-macros).
        fs::write(
            reviewed_macro_dir.join("src/lib.rs"),
            "#[macro_export]\nmacro_rules! ok { () => {}; }\n",
        )
        .map_err(|e| e.to_string())?;
        // Unlisted external crate (Edition 2018) with benign nested source and non-macro targets.
        fs::write(
            ext_clean_dir.join("src/lib.rs"),
            "pub fn clean() -> u8 { 1 }\n",
        )
        .map_err(|e| e.to_string())?;
        fs::write(
            ext_clean_dir.join("src/sub/mod.rs"),
            "#[path = \"../lib.rs\"]\npub mod peer;\n",
        )
        .map_err(|e| e.to_string())?;
        fs::write(ext_clean_dir.join("build.rs"), "fn main() {}\n").map_err(|e| e.to_string())?;
        fs::write(ext_clean_dir.join("src/main.rs"), "fn main() {}\n")
            .map_err(|e| e.to_string())?;
        fs::write(ext_clean_dir.join("README.md"), "#[macro_export]\n")
            .map_err(|e| e.to_string())?;
        // Transitive external dependency behind the admitted macro provider.
        fs::write(
            ext_transitive_dir.join("src/lib.rs"),
            "pub fn helper() -> u8 { 2 }\n",
        )
        .map_err(|e| e.to_string())?;
        // Unreachable external package with `#[macro_export]` is ignored because it is not in
        // the transitive resolve closure from workspace members.
        fs::write(
            ext_unreachable_dir.join("src/lib.rs"),
            "#[macro_export]\nmacro_rules! unused { () => {}; }\n",
        )
        .map_err(|e| e.to_string())?;

        let esc = |p: &Path| {
            p.to_string_lossy()
                .replace('\\', "\\\\")
                .replace('"', "\\\"")
        };
        let policy = "[gates.custody_seal_gate]\nallowed_crates = []\nallowed_external_macro_providers = [\"reviewed-macros\"]\n";
        let build_meta = |clean_ed: &str,
                          clean_targets_json: &str,
                          transitive_kind: &str,
                          extra_node_deps_only: bool| {
            let reviewed_deps = if extra_node_deps_only {
                r#""dependencies": [], "deps": [{"pkg": "reg:ext-transitive", "dep_kinds": [{"kind": null}]}]"#
            } else {
                r#""dependencies": ["reg:ext-transitive"]"#
            };
            format!(
                r#"{{
                    "workspace_root": "{}",
                    "target_directory": "{}",
                    "workspace_members": ["ws:munio-contracts", "ws:munio-consumer"],
                    "packages": [
                        {{"id":"ws:munio-contracts","name":"munio-contracts","edition":"2024","source":null,"manifest_path":"{}","features":{{"default":[],"custody-seal-gate":[]}},"dependencies":[],"targets":[{{"kind":["lib"],"edition":"2024","src_path":"{}"}}]}},
                        {{"id":"ws:munio-consumer","name":"munio-consumer","edition":"2024","source":null,"manifest_path":"{}","features":{{}},"dependencies":[],"targets":[{{"kind":["lib"],"edition":"2024","src_path":"{}"}}]}},
                        {{"id":"reg:reviewed-macros","name":"reviewed-macros","edition":"2021","source":"registry+https://github.com/rust-lang/crates.io-index","manifest_path":"{}","features":{{}},"dependencies":[],"targets":[{{"kind":["proc-macro"],"edition":"2021","src_path":"{}"}}]}},
                        {{"id":"reg:ext-clean","name":"ext-clean","edition":"{clean_ed}","source":"registry+https://github.com/rust-lang/crates.io-index","manifest_path":"{}","features":{{}},"dependencies":[],"targets":{clean_targets_json}}},
                        {{"id":"reg:ext-transitive","name":"ext-transitive","edition":"2024","source":"registry+https://github.com/rust-lang/crates.io-index","manifest_path":"{}","features":{{}},"dependencies":[],"targets":[{{"kind":["{transitive_kind}"],"edition":"2024","src_path":"{}"}}]}},
                        {{"id":"reg:ext-unreachable","name":"ext-unreachable","edition":"2024","source":"registry+https://github.com/rust-lang/crates.io-index","manifest_path":"{}","features":{{}},"dependencies":[],"targets":[{{"kind":["proc-macro"],"edition":"2024","src_path":"{}"}}]}}
                    ],
                    "resolve": {{"nodes": [
                        {{"id":"ws:munio-contracts","dependencies":[],"features":[]}},
                        {{"id":"ws:munio-consumer","dependencies":["ws:munio-contracts","reg:reviewed-macros","reg:ext-clean"],"features":[]}},
                        {{"id":"reg:reviewed-macros",{reviewed_deps},"features":[]}},
                        {{"id":"reg:ext-clean","dependencies":[],"features":[]}},
                        {{"id":"reg:ext-transitive","dependencies":[],"features":[]}},
                        {{"id":"reg:ext-unreachable","dependencies":[],"features":[]}}
                    ]}}
                }}"#,
                esc(&ws_root),
                esc(&target_dir),
                esc(&contracts_dir.join("Cargo.toml")),
                esc(&contracts_dir.join("src/lib.rs")),
                esc(&consumer_dir.join("Cargo.toml")),
                esc(&consumer_dir.join("src/lib.rs")),
                esc(&reviewed_macro_dir.join("Cargo.toml")),
                esc(&reviewed_macro_dir.join("src/lib.rs")),
                esc(&ext_clean_dir.join("Cargo.toml")),
                esc(&ext_transitive_dir.join("Cargo.toml")),
                esc(&ext_transitive_dir.join("src/lib.rs")),
                esc(&ext_unreachable_dir.join("Cargo.toml")),
                esc(&ext_unreachable_dir.join("src/lib.rs")),
            )
        };

        // Clean graph passes with Edition 2018 library + auxiliary non-macro targets (`custom-build`,
        // `bin`, `example`, `test`, `bench`) and transitive clean dep reachable via `node.deps`.
        let multi_targets = format!(
            r#"[{{"kind":["lib"],"edition":"2018","src_path":"{}"}},{{"kind":["custom-build"],"edition":"2018","src_path":"{}"}},{{"kind":["bin"],"edition":"2018","src_path":"{}"}},{{"kind":["example"],"edition":"2018","src_path":"{}"}},{{"kind":["test"],"edition":"2018","src_path":"{}"}},{{"kind":["bench"],"edition":"2018","src_path":"{}"}}]"#,
            esc(&ext_clean_dir.join("src/lib.rs")),
            esc(&ext_clean_dir.join("build.rs")),
            esc(&ext_clean_dir.join("src/main.rs")),
            esc(&ext_clean_dir.join("src/main.rs")),
            esc(&ext_clean_dir.join("src/main.rs")),
            esc(&ext_clean_dir.join("src/main.rs")),
        );
        let clean_meta = build_meta("2018", &multi_targets, "lib", true);
        assert_eq!(
            validate_custody_seal_external_macro_providers(policy, &clean_meta),
            Ok(())
        );
        assert_eq!(
            validate_custody_seal_source_usage(policy, &clean_meta),
            Ok(())
        );

        // Every library target kind (`rlib`, `dylib`, `cdylib`, `staticlib`) is scanned as a
        // library target (mutating any kind out fails closed on `ext-transitive` or misses scan).
        for lib_kind in ["rlib", "dylib", "cdylib", "staticlib"] {
            let meta_k = build_meta("2021", &multi_targets, lib_kind, false);
            assert_eq!(
                validate_custody_seal_external_macro_providers(policy, &meta_k),
                Ok(()),
                "library kind `{lib_kind}` must be accepted when clean"
            );
        }

        // Workspace member name listed in `allowed_external_macro_providers` fails closed.
        let ws_in_ext_policy = "[gates.custody_seal_gate]\nallowed_crates = []\nallowed_external_macro_providers = [\"munio-consumer\"]\n";
        assert_eq!(
            validate_custody_seal_external_macro_providers(ws_in_ext_policy, &clean_meta),
            Err("invalid-custody-seal-external-macro-provider-allowlist".to_owned())
        );

        // Removing `reviewed-macros` from allowlist fails closed on its `proc-macro` target.
        let empty_ext_policy = "[gates.custody_seal_gate]\nallowed_crates = []\nallowed_external_macro_providers = []\n";
        assert_eq!(
            validate_custody_seal_external_macro_providers(empty_ext_policy, &clean_meta),
            Err("unreviewed-custody-seal-external-macro-provider".to_owned())
        );

        // Transitive unreviewed `proc-macro` behind an admitted external macro provider fails
        // closed whether linked via `node.deps` or `node.dependencies`.
        for via_deps_only in [false, true] {
            let transitive_proc_meta =
                build_meta("2021", &multi_targets, "proc-macro", via_deps_only);
            assert_eq!(
                validate_custody_seal_external_macro_providers(policy, &transitive_proc_meta),
                Err("unreviewed-custody-seal-external-macro-provider".to_owned())
            );
        }

        // Transitive unreviewed `#[macro_export]` behind an admitted external macro provider fails
        // closed.
        fs::write(
            ext_transitive_dir.join("src/lib.rs"),
            "#[macro_export]\nmacro_rules! sneaky { () => {}; }\n",
        )
        .map_err(|e| e.to_string())?;
        assert_eq!(
            validate_custody_seal_external_macro_providers(policy, &clean_meta),
            Err("unreviewed-custody-seal-external-macro-provider".to_owned())
        );
        fs::write(
            ext_transitive_dir.join("src/lib.rs"),
            "pub fn helper() -> u8 { 2 }\n",
        )
        .map_err(|e| e.to_string())?;

        // Edition 2018 `cr#` smuggling inside `ext-clean` is caught when target edition is `2018`.
        fs::write(
            ext_clean_dir.join("src/lib.rs"),
            "pub fn f() { let _ = cr#\"a\" #[macro_export] \"#; }\n",
        )
        .map_err(|e| e.to_string())?;
        assert_eq!(
            validate_custody_seal_external_macro_providers(policy, &clean_meta),
            Err("unreviewed-custody-seal-external-macro-provider".to_owned())
        );
        fs::write(
            ext_clean_dir.join("src/lib.rs"),
            "pub fn clean() -> u8 { 1 }\n",
        )
        .map_err(|e| e.to_string())?;

        // Unsupported package or target edition (`2015`) fails closed.
        assert_eq!(
            validate_custody_seal_external_macro_providers(
                policy,
                &build_meta("2015", &multi_targets, "lib", false),
            ),
            Err("unsupported-custody-seal-edition".to_owned())
        );
        let bad_target_ed = format!(
            r#"[{{"kind":["lib"],"edition":"2015","src_path":"{}"}}]"#,
            esc(&ext_clean_dir.join("src/lib.rs"))
        );
        assert_eq!(
            validate_custody_seal_external_macro_providers(
                policy,
                &build_meta("2024", &bad_target_ed, "lib", false),
            ),
            Err("unsupported-custody-seal-edition".to_owned())
        );

        // Unknown target kind, empty targets, or zero library targets fail closed.
        let unknown_kind = format!(
            r#"[{{"kind":["wasm"],"edition":"2024","src_path":"{}"}}]"#,
            esc(&ext_clean_dir.join("src/lib.rs"))
        );
        assert_eq!(
            validate_custody_seal_external_macro_providers(
                policy,
                &build_meta("2024", &unknown_kind, "lib", false),
            ),
            Err("uninspected-custody-seal-external-target".to_owned())
        );
        let bin_only = format!(
            r#"[{{"kind":["bin"],"edition":"2024","src_path":"{}"}}]"#,
            esc(&ext_clean_dir.join("src/main.rs"))
        );
        assert_eq!(
            validate_custody_seal_external_macro_providers(
                policy,
                &build_meta("2024", &bin_only, "lib", false),
            ),
            Err("uninspected-custody-seal-external-target".to_owned())
        );
        assert_eq!(
            validate_custody_seal_external_macro_providers(
                policy,
                &build_meta("2024", "[]", "lib", false),
            ),
            Err("missing-package-targets".to_owned())
        );

        // Target `src_path` outside external package directory fails closed.
        let outside_target = format!(
            r#"[{{"kind":["lib"],"edition":"2024","src_path":"{}"}}]"#,
            esc(&ext_transitive_dir.join("src/lib.rs"))
        );
        assert_eq!(
            validate_custody_seal_external_macro_providers(
                policy,
                &build_meta("2024", &outside_target, "lib", false),
            ),
            Err("uninspected-custody-seal-target-path".to_owned())
        );

        // Missing resolve node fails closed.
        let missing_resolve = clean_meta.replace(
            r#"{"id":"reg:ext-transitive","dependencies":[],"features":[]},"#,
            "",
        );
        assert_ne!(missing_resolve, clean_meta);
        assert_eq!(
            validate_custody_seal_external_macro_providers(policy, &missing_resolve),
            Err("missing-custody-seal-resolve-node".to_owned())
        );

        // `cargo_target_dir` overlapping external crate's `src` parent fails closed.
        let ext_overlap_target = ext_clean_dir.join("src/out_target");
        fs::create_dir_all(&ext_overlap_target).map_err(|e| e.to_string())?;
        let overlap_meta = clean_meta.replace(&esc(&target_dir), &esc(&ext_overlap_target));
        assert_eq!(
            validate_custody_seal_external_macro_providers(policy, &overlap_meta),
            Err("uninspected-custody-seal-target-overlap".to_owned())
        );
        fs::remove_dir_all(&ext_overlap_target).map_err(|e| e.to_string())?;

        // Non-canonical `.RS` extension inside external crate fails closed.
        let bad_ext_file = ext_clean_dir.join("src/extra.RS");
        fs::write(&bad_ext_file, "pub fn x() {}\n").map_err(|e| e.to_string())?;
        assert_eq!(
            validate_custody_seal_external_macro_providers(policy, &clean_meta),
            Err("non-canonical-rust-source-extension".to_owned())
        );
        fs::remove_file(&bad_ext_file).map_err(|e| e.to_string())?;

        // Unix symlinks (`src_path`, `src_parent`, child entry) all fail closed.
        #[cfg(unix)]
        {
            let child_link = ext_clean_dir.join("src/link.rs");
            std::os::unix::fs::symlink(ext_clean_dir.join("src/lib.rs"), &child_link)
                .map_err(|e| e.to_string())?;
            assert_eq!(
                validate_custody_seal_external_macro_providers(policy, &clean_meta),
                Err("symlink-in-custody-seal-source-scan".to_owned())
            );
            let link_src_targets = format!(
                r#"[{{"kind":["lib"],"edition":"2024","src_path":"{}"}}]"#,
                esc(&child_link)
            );
            assert_eq!(
                validate_custody_seal_external_macro_providers(
                    policy,
                    &build_meta("2024", &link_src_targets, "lib", false),
                ),
                Err("symlink-in-custody-seal-source-scan".to_owned())
            );
            fs::remove_file(&child_link).map_err(|e| e.to_string())?;

            let link_dir = ext_clean_dir.join("src_link");
            std::os::unix::fs::symlink(ext_clean_dir.join("src"), &link_dir)
                .map_err(|e| e.to_string())?;
            let link_parent_targets = format!(
                r#"[{{"kind":["lib"],"edition":"2024","src_path":"{}"}}]"#,
                esc(&link_dir.join("lib.rs"))
            );
            assert_eq!(
                validate_custody_seal_external_macro_providers(
                    policy,
                    &build_meta("2024", &link_parent_targets, "lib", false),
                ),
                Err("symlink-in-custody-seal-source-scan".to_owned())
            );
            fs::remove_file(&link_dir).map_err(|e| e.to_string())?;
        }

        // External byte-budget exhaustion (exact aggregate boundary + per-file boundary).
        let exact_ext_bytes = "pub fn clean() -> u8 { 1 }\n".len()
            + "fn main() {}\n".len()
            + "#[path = \"../lib.rs\"]\npub mod peer;\n".len()
            + "pub fn helper() -> u8 { 2 }\n".len();
        assert_eq!(
            validate_custody_seal_external_macro_providers_with_budget(
                policy,
                &clean_meta,
                CustodySealSourceBudget {
                    max_file_bytes: 64,
                    remaining_aggregate_bytes: exact_ext_bytes,
                },
            ),
            Ok(())
        );
        assert_eq!(
            validate_custody_seal_external_macro_providers_with_budget(
                policy,
                &clean_meta,
                CustodySealSourceBudget {
                    max_file_bytes: 64,
                    remaining_aggregate_bytes: exact_ext_bytes - 1,
                },
            ),
            Err("oversized-custody-seal-source-aggregate".to_owned())
        );
        assert_eq!(
            validate_custody_seal_external_macro_providers_with_budget(
                policy,
                &clean_meta,
                CustodySealSourceBudget {
                    max_file_bytes: 10,
                    remaining_aggregate_bytes: 10,
                },
            ),
            Err("oversized-custody-seal-source-file".to_owned())
        );

        Ok(())
    }
}
