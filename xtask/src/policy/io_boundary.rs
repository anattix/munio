//! IO-free domain crate boundary checks enforced via `governance/ownership.toml`
//! `[io_free_domain_crates]` (`crates` + `allowed_dependencies`) and pure-ASCII Rust lexical
//! scanning.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};

use super::custody_seal::{
    CustodySealSourceBudget, canonical_or_raw_path, classify_rust_source_extension,
    parse_cargo_metadata_graph, read_custody_seal_source_bounded,
    validate_custody_seal_metadata_boundary, validate_package_editions_for_scanner,
};
use super::rust_lexer::{RustToken, next_rust_token, strip_rust_bom_and_shebang};
use super::{extract_toml_array, unquote_toml_string};

const ALLOWED_PURE_STD_MODULES: [&str; 50] = [
    "alloc",
    "any",
    "array",
    "ascii",
    "borrow",
    "boxed",
    "cell",
    "char",
    "clone",
    "cmp",
    "collections",
    "convert",
    "default",
    "error",
    "f32",
    "f64",
    "fmt",
    "future",
    "hash",
    "hint",
    "i8",
    "i16",
    "i32",
    "i64",
    "i128",
    "isize",
    "iter",
    "marker",
    "mem",
    "num",
    "ops",
    "option",
    "pin",
    "primitive",
    "ptr",
    "range",
    "rc",
    "result",
    "slice",
    "str",
    "string",
    "sync",
    "task",
    "u8",
    "u16",
    "u32",
    "u64",
    "u128",
    "usize",
    "vec",
];
const FORBIDDEN_IO_MACRO_IDENTS: [&str; 5] = ["print", "println", "eprint", "eprintln", "dbg"];
const FORBIDDEN_INCLUDE_MACRO_IDENTS: [&str; 3] = ["include", "include_str", "include_bytes"];
const FORBIDDEN_IO_TYPE_IDENTS: [&str; 16] = [
    "Command",
    "File",
    "Instant",
    "JoinHandle",
    "OpenOptions",
    "Path",
    "PathBuf",
    "Stdio",
    "SystemTime",
    "TcpListener",
    "TcpStream",
    "Thread",
    "UdpSocket",
    "UnixDatagram",
    "UnixListener",
    "UnixStream",
];

struct IoFreeDomainPolicy {
    crates: BTreeSet<String>,
    allowed_dependencies: BTreeSet<String>,
    allowed_registry_dependencies: BTreeSet<String>,
}

fn parse_crate_name_array(
    ownership_toml: &str,
    section: &str,
    key: &str,
    missing_err: &str,
    empty_err: Option<&str>,
    invalid_err: &str,
) -> Result<BTreeSet<String>, String> {
    let array_body = extract_toml_array(ownership_toml, section, key)
        .map_err(|_| invalid_err.to_owned())?
        .ok_or_else(|| missing_err.to_owned())?;
    let trimmed = array_body.trim();
    if trimmed.is_empty() {
        if let Some(err) = empty_err {
            return Err(err.to_owned());
        }
        return Ok(BTreeSet::new());
    }
    let mut raw_items: Vec<&str> = trimmed.split(',').collect();
    if raw_items.last().is_some_and(|tail| tail.trim().is_empty()) {
        raw_items.pop();
    }
    let mut names = BTreeSet::new();
    for item in raw_items {
        let name = unquote_toml_string(item.trim()).ok_or_else(|| invalid_err.to_owned())?;
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            || !names.insert(name.to_owned())
        {
            return Err(invalid_err.to_owned());
        }
    }
    Ok(names)
}

fn parse_io_free_domain_policy(ownership_toml: &str) -> Result<IoFreeDomainPolicy, String> {
    let crates = parse_crate_name_array(
        ownership_toml,
        "io_free_domain_crates",
        "crates",
        "missing-io-free-domain-crates-policy",
        Some("empty-io-free-domain-crates-policy"),
        "invalid-io-free-domain-crates",
    )?;
    let allowed_dependencies = parse_crate_name_array(
        ownership_toml,
        "io_free_domain_crates",
        "allowed_dependencies",
        "missing-io-free-allowed-dependencies-policy",
        None,
        "invalid-io-free-allowed-dependencies",
    )?;
    let allowed_registry_dependencies = if extract_toml_array(
        ownership_toml,
        "io_free_domain_crates",
        "allowed_registry_dependencies",
    )
    .map_err(|_| "invalid-io-free-allowed-registry-dependencies".to_owned())?
    .is_some()
    {
        parse_crate_name_array(
            ownership_toml,
            "io_free_domain_crates",
            "allowed_registry_dependencies",
            "missing-io-free-allowed-registry-dependencies-policy",
            None,
            "invalid-io-free-allowed-registry-dependencies",
        )?
    } else {
        BTreeSet::new()
    };
    Ok(IoFreeDomainPolicy {
        crates,
        allowed_dependencies,
        allowed_registry_dependencies,
    })
}

fn is_allowed_pure_std_module(name: &str) -> bool {
    ALLOWED_PURE_STD_MODULES.contains(&name)
}

fn is_forbidden_std_item(name: &str) -> bool {
    !is_allowed_pure_std_module(name)
}

fn is_forbidden_io_macro(name: &str) -> bool {
    FORBIDDEN_IO_MACRO_IDENTS.contains(&name)
}

fn is_forbidden_include_macro(name: &str) -> bool {
    FORBIDDEN_INCLUDE_MACRO_IDENTS.contains(&name)
}

fn is_forbidden_io_type(name: &str) -> bool {
    FORBIDDEN_IO_TYPE_IDENTS.contains(&name)
}

fn has_double_colon_at(tokens: &[RustToken<'_>], idx: usize) -> bool {
    matches!(
        (tokens.get(idx), tokens.get(idx + 1)),
        (Some(RustToken::Punct(':')), Some(RustToken::Punct(':')))
    )
}

fn consume_balanced_braces(rest: &mut &[RustToken<'_>]) -> Result<(), String> {
    let mut depth = 1usize;
    while let Some((first, tail)) = rest.split_first() {
        *rest = tail;
        match first {
            RustToken::Punct('{') => depth += 1,
            RustToken::Punct('}') => {
                depth -= 1;
                if depth == 0 {
                    return Ok(());
                }
            }
            _ => {}
        }
    }
    Err("unauthorized-io-in-domain-crate".to_owned())
}

/// Inspect a brace group directly rooted at `std::{...}` (including anonymous nested groups such
/// as `std::{{self as s}}` or `std::{{io::Read}}`), rejecting forbidden std items, `self`
/// root-crate aliases, glob imports, macro metavariables, and unclosed groups while skipping
/// nested sub-groups under allowed modules such as `std::{collections::{BTreeMap, fs}, fmt}`.
fn scan_std_brace_group(rest: &mut &[RustToken<'_>]) -> Result<(), String> {
    let mut expect_head = true;
    while let Some((first, tail)) = rest.split_first() {
        *rest = tail;
        match first {
            RustToken::Punct('}') => return Ok(()),
            RustToken::Punct(',') => expect_head = true,
            RustToken::Punct('{') if expect_head => {
                scan_std_brace_group(rest)?;
                expect_head = false;
            }
            RustToken::Punct('{') => consume_balanced_braces(rest)?,
            RustToken::Ident { text, .. } if expect_head => {
                if *text == "self" || is_forbidden_std_item(text) {
                    return Err("unauthorized-io-in-domain-crate".to_owned());
                }
                expect_head = false;
            }
            _ if expect_head => {
                return Err("unauthorized-io-in-domain-crate".to_owned());
            }
            _ => {}
        }
    }
    Err("unauthorized-io-in-domain-crate".to_owned())
}

/// Inspect an attribute bracket group `[...]` (including nested `cfg_attr(...)` arguments) and
/// reject any `path = ...` directive that could pull Rust source files from outside `src/`.
fn scan_attribute_bracket_for_path(
    tokens: &[RustToken<'_>],
    open_bracket_idx: usize,
) -> Result<(), String> {
    let mut depth = 1usize;
    for (idx, tok) in tokens.iter().enumerate().skip(open_bracket_idx + 1) {
        match tok {
            RustToken::Punct('[') => depth += 1,
            RustToken::Punct(']') => {
                depth -= 1;
                if depth == 0 {
                    return Ok(());
                }
            }
            RustToken::Ident { text: "path", .. }
                if matches!(tokens.get(idx + 1), Some(RustToken::Punct('='))) =>
            {
                return Err("unauthorized-source-inclusion-in-io-free-crate".to_owned());
            }
            _ => {}
        }
    }
    Err("unauthorized-source-inclusion-in-io-free-crate".to_owned())
}

/// Return `true` iff `tokens` contains a top-level unconditional `#![no_std]` crate attribute
/// (outside `cfg_attr`, functions, or macro bodies).
fn has_crate_root_no_std_attr(tokens: &[RustToken<'_>]) -> bool {
    let mut brace_depth = 0usize;
    let mut bracket_depth = 0usize;
    let mut paren_depth = 0usize;
    for (idx, tok) in tokens.iter().enumerate() {
        if brace_depth == 0
            && bracket_depth == 0
            && paren_depth == 0
            && matches!(
                tokens.get(idx..idx + 5),
                Some([
                    RustToken::Punct('#'),
                    RustToken::Punct('!'),
                    RustToken::Punct('['),
                    RustToken::Ident {
                        text: "no_std",
                        raw: false,
                    },
                    RustToken::Punct(']'),
                ])
            )
        {
            return true;
        }
        match tok {
            RustToken::Punct('{') => brace_depth += 1,
            RustToken::Punct('}') => brace_depth = brace_depth.saturating_sub(1),
            RustToken::Punct('[') => bracket_depth += 1,
            RustToken::Punct(']') => bracket_depth = bracket_depth.saturating_sub(1),
            RustToken::Punct('(') => paren_depth += 1,
            RustToken::Punct(')') => paren_depth = paren_depth.saturating_sub(1),
            _ => {}
        }
    }
    false
}

fn tokenize_rust_source(source: &str) -> Result<Vec<RustToken<'_>>, String> {
    let mut rest = strip_rust_bom_and_shebang(source);
    let mut tokens = Vec::new();
    while let Some((tok, next_rest)) = next_rust_token(rest)? {
        tokens.push(tok);
        rest = next_rest;
    }
    Ok(tokens)
}

fn validate_rust_tokens_io_free(tokens: &[RustToken<'_>]) -> Result<(), String> {
    for (idx, tok) in tokens.iter().enumerate() {
        if matches!(tok, RustToken::Punct('#')) {
            if matches!(tokens.get(idx + 1), Some(RustToken::Punct('['))) {
                scan_attribute_bracket_for_path(tokens, idx + 1)?;
            } else if matches!(
                (tokens.get(idx + 1), tokens.get(idx + 2)),
                (Some(RustToken::Punct('!')), Some(RustToken::Punct('[')))
            ) {
                scan_attribute_bracket_for_path(tokens, idx + 2)?;
            }
            continue;
        }
        let RustToken::Ident { text, raw } = tok else {
            continue;
        };
        if is_forbidden_include_macro(text)
            && matches!(tokens.get(idx + 1), Some(RustToken::Punct('!')))
        {
            return Err("unauthorized-source-inclusion-in-io-free-crate".to_owned());
        }
        if is_forbidden_io_type(text) {
            return Err("unauthorized-io-in-domain-crate".to_owned());
        }
        if is_forbidden_io_macro(text) && matches!(tokens.get(idx + 1), Some(RustToken::Punct('!')))
        {
            return Err("unauthorized-io-in-domain-crate".to_owned());
        }
        if !*raw
            && *text == "extern"
            && matches!(
                tokens.get(idx + 1),
                Some(RustToken::Ident {
                    text: "crate",
                    raw: false
                })
            )
        {
            if !matches!(
                tokens.get(idx + 2),
                Some(RustToken::Ident {
                    text: "alloc" | "core",
                    raw: false
                })
            ) {
                return Err("unauthorized-io-in-domain-crate".to_owned());
            }
            continue;
        }
        if *text != "std" {
            continue;
        }
        // Any `std` identifier (raw or non-raw, including macro arguments, bindings, or aliases)
        // is forbidden unless immediately followed by `::` and an explicitly allowed pure-std
        // module or pure-std brace group.
        if !has_double_colon_at(tokens, idx + 1) {
            return Err("unauthorized-io-in-domain-crate".to_owned());
        }
        match tokens.get(idx + 3) {
            Some(RustToken::Ident { text: next_mod, .. })
                if is_allowed_pure_std_module(next_mod) => {}
            Some(RustToken::Punct('{')) => {
                let mut cursor = &tokens[idx + 4..];
                scan_std_brace_group(&mut cursor)?;
            }
            _ => {
                return Err("unauthorized-io-in-domain-crate".to_owned());
            }
        }
    }
    Ok(())
}

/// Scan a Rust source file's lexical token stream (ignoring comments and string literals) and fail
/// closed if it references any `std` identifier outside explicit pure-`std` module path forms
/// (blocking indirect macro tokens, whole-crate imports/aliases, and all IO/OS/time modules),
/// `extern crate` imports other than `alloc` and `core`, stdout/stderr or debug macros (`print!`,
/// `println!`, `eprint!`, `eprintln!`, `dbg!`), source inclusion directives (`#[path = ...]`,
/// `#[cfg_attr(..., path = ...)]`, `include!`, `include_str!`, `include_bytes!`), or concrete
/// filesystem/process/thread/clock/socket types.
#[cfg(test)]
pub(super) fn validate_rust_source_io_free(source: &str) -> Result<(), String> {
    let tokens = tokenize_rust_source(source)?;
    validate_rust_tokens_io_free(&tokens)
}

/// Scan a transitive workspace `#![no_std]` dependency's lexical token stream and fail closed on
/// source-code inclusion escapes (`#[path = ...]`, `#[cfg_attr(..., path = ...)]`, `include!`) or
/// any `extern crate` import other than `alloc`, `core`, or a top-level
/// `#[cfg(test)] extern crate std;` (which `rustc` strips in all non-test library builds).
fn validate_transitive_no_std_tokens(tokens: &[RustToken<'_>]) -> Result<(), String> {
    let mut brace_depth = 0usize;
    let mut bracket_depth = 0usize;
    let mut paren_depth = 0usize;
    for (idx, tok) in tokens.iter().enumerate() {
        let top_level = brace_depth == 0 && bracket_depth == 0 && paren_depth == 0;
        if matches!(tok, RustToken::Punct('#')) {
            if matches!(tokens.get(idx + 1), Some(RustToken::Punct('['))) {
                scan_attribute_bracket_for_path(tokens, idx + 1)?;
            } else if matches!(
                (tokens.get(idx + 1), tokens.get(idx + 2)),
                (Some(RustToken::Punct('!')), Some(RustToken::Punct('[')))
            ) {
                scan_attribute_bracket_for_path(tokens, idx + 2)?;
            }
        }
        if let RustToken::Ident { text, raw } = tok {
            if *text == "include" && matches!(tokens.get(idx + 1), Some(RustToken::Punct('!'))) {
                return Err("unauthorized-source-inclusion-in-io-free-crate".to_owned());
            }
            if !*raw
                && *text == "extern"
                && matches!(
                    tokens.get(idx + 1),
                    Some(RustToken::Ident {
                        text: "crate",
                        raw: false
                    })
                )
            {
                let is_alloc_or_core = matches!(
                    tokens.get(idx + 2),
                    Some(RustToken::Ident {
                        text: "alloc" | "core",
                        raw: false
                    })
                );
                let is_top_level_cfg_test_std = top_level
                    && idx >= 7
                    && matches!(
                        tokens.get(idx - 7..idx),
                        Some([
                            RustToken::Punct('#'),
                            RustToken::Punct('['),
                            RustToken::Ident {
                                text: "cfg",
                                raw: false
                            },
                            RustToken::Punct('('),
                            RustToken::Ident {
                                text: "test",
                                raw: false
                            },
                            RustToken::Punct(')'),
                            RustToken::Punct(']'),
                        ])
                    )
                    && matches!(
                        tokens.get(idx + 2),
                        Some(RustToken::Ident {
                            text: "std",
                            raw: false
                        })
                    );
                if !is_alloc_or_core && !is_top_level_cfg_test_std {
                    return Err("unauthorized-io-in-domain-crate".to_owned());
                }
            }
        }
        match tok {
            RustToken::Punct('{') => brace_depth += 1,
            RustToken::Punct('}') => brace_depth = brace_depth.saturating_sub(1),
            RustToken::Punct('[') => bracket_depth += 1,
            RustToken::Punct(']') => bracket_depth = bracket_depth.saturating_sub(1),
            RustToken::Punct('(') => paren_depth += 1,
            RustToken::Punct(')') => paren_depth = paren_depth.saturating_sub(1),
            _ => {}
        }
    }
    Ok(())
}

fn scan_dir_for_io_free(
    dir: &Path,
    cargo_target_dir: Option<&Path>,
    is_primary_io_free: bool,
    prod_roots: &BTreeSet<PathBuf>,
    verified_roots: &mut BTreeSet<PathBuf>,
    budget: &mut CustodySealSourceBudget,
) -> Result<(), String> {
    let entries = fs::read_dir(dir).map_err(|_| "unreadable-io-free-source-dir".to_owned())?;
    for entry in entries {
        let entry = entry.map_err(|_| "unreadable-io-free-source-dir".to_owned())?;
        let file_type = entry
            .file_type()
            .map_err(|_| "unreadable-io-free-source-dir".to_owned())?;
        let path = entry.path();
        if file_type.is_symlink() {
            return Err("symlink-in-io-free-source-scan".to_owned());
        }
        if file_type.is_dir() {
            if let Some(target_dir) = cargo_target_dir
                && canonical_or_raw_path(&path) == target_dir
            {
                continue;
            }
            scan_dir_for_io_free(
                &path,
                cargo_target_dir,
                is_primary_io_free,
                prod_roots,
                verified_roots,
                budget,
            )?;
        } else if file_type.is_file() && classify_rust_source_extension(&path)? {
            let content = read_custody_seal_source_bounded(&path, budget)?;
            let tokens = tokenize_rust_source(&content)?;
            if is_primary_io_free {
                validate_rust_tokens_io_free(&tokens)?;
            } else {
                validate_transitive_no_std_tokens(&tokens)?;
            }
            let canonical_file = canonical_or_raw_path(&path);
            if prod_roots.contains(&canonical_file) {
                if !has_crate_root_no_std_attr(&tokens) {
                    return Err("missing-no-std-in-io-free-crate".to_owned());
                }
                verified_roots.insert(canonical_file);
            }
        }
    }
    Ok(())
}

/// Enforce `governance/ownership.toml` `[io_free_domain_crates]` across all listed workspace
/// members AND their full transitive non-dev dependency closure:
/// - every non-dev manifest dependency edge and every resolved non-dev edge across the transitive
///   closure must resolve either to a workspace path member (`source == None`) listed in
///   `crates` / `allowed_dependencies`, or to a `registry+` package explicitly allow-listed in
///   `allowed_registry_dependencies` (same-name registry/git swaps and transitive unauthorized
///   dependencies fail closed);
/// - every workspace member in the transitive closure must keep all production target roots inside
///   its `src/` tree, declare unconditional crate-root `#![no_std]`, and pass
///   [`validate_rust_source_io_free`] with zero source-inclusion escapes (`#[path = ...]`,
///   `include*!`).
pub(crate) fn validate_workspace_io_free_boundary(
    ownership_toml: &str,
    cargo_metadata_json: &str,
) -> Result<(), String> {
    let policy = parse_io_free_domain_policy(ownership_toml)?;
    let parsed = crate::evidence::parse_json_strict(cargo_metadata_json)
        .map_err(|_| "invalid-cargo-metadata-json".to_owned())?;
    let graph = parse_cargo_metadata_graph(&parsed)?;
    let (_contracts_pkg, member_dirs) = validate_custody_seal_metadata_boundary(&graph)?;

    let mut packages_by_id = BTreeMap::new();
    let mut member_ids_by_name: BTreeMap<&str, &str> = BTreeMap::new();
    for pkg in &graph.packages {
        packages_by_id.insert(pkg.id, pkg);
        if member_dirs.contains_key(pkg.id) {
            member_ids_by_name.insert(pkg.name, pkg.id);
        }
    }

    let mut workspace_queue = VecDeque::new();
    let mut visited_workspace = BTreeSet::new();
    for crate_name in &policy.crates {
        let Some(&pkg_id) = member_ids_by_name.get(crate_name.as_str()) else {
            return Err("unknown-io-free-domain-crate".to_owned());
        };
        if visited_workspace.insert(pkg_id) {
            workspace_queue.push_back(pkg_id);
        }
    }

    let mut registry_queue = VecDeque::new();
    let mut visited_registry = BTreeSet::new();
    let mut budget = CustodySealSourceBudget::default_limits();

    while let Some(pkg_id) = workspace_queue.pop_front() {
        let Some(&pkg) = packages_by_id.get(pkg_id) else {
            return Err("invalid-cargo-metadata-json".to_owned());
        };
        let Some(pkg_dir) = member_dirs.get(pkg.id) else {
            return Err("unauthorized-dependency-source-in-io-free-crate".to_owned());
        };
        if pkg.source.is_some() {
            return Err("unauthorized-dependency-source-in-io-free-crate".to_owned());
        }
        validate_package_editions_for_scanner(pkg)?;

        // Check direct manifest dependencies so disabled optional or build dependencies cannot
        // smuggle unauthorized names or non-workspace sources into the manifest.
        for dep in &pkg.dependencies {
            if dep.kind == Some("dev") {
                continue;
            }
            let is_ws_allowed =
                policy.crates.contains(dep.name) || policy.allowed_dependencies.contains(dep.name);
            let is_reg_allowed = policy.allowed_registry_dependencies.contains(dep.name);
            match dep.source {
                Some(src) => {
                    if !src.starts_with("registry+") || !is_reg_allowed {
                        if is_ws_allowed || is_reg_allowed {
                            return Err(
                                "unauthorized-dependency-source-in-io-free-crate".to_owned()
                            );
                        }
                        return Err("unauthorized-dependency-in-io-free-crate".to_owned());
                    }
                }
                None => {
                    if !is_ws_allowed {
                        return Err("unauthorized-dependency-in-io-free-crate".to_owned());
                    }
                }
            }
        }

        // Walk the resolved non-dev dependency graph to verify source origin and transitive closure.
        let Some(resolve_node) = graph.resolve_nodes.get(pkg.id) else {
            return Err("missing-resolve-node-in-io-free-crate".to_owned());
        };
        let Some(resolved_deps) = resolve_node.deps.as_deref() else {
            return Err("missing-resolve-node-in-io-free-crate".to_owned());
        };
        for rdep in resolved_deps {
            if !rdep.has_non_dev_kind {
                continue;
            }
            let Some(&dep_pkg) = packages_by_id.get(rdep.pkg) else {
                return Err("invalid-cargo-metadata-json".to_owned());
            };
            let is_ws_allowed = policy.crates.contains(dep_pkg.name)
                || policy.allowed_dependencies.contains(dep_pkg.name);
            let is_reg_allowed = policy.allowed_registry_dependencies.contains(dep_pkg.name);
            match dep_pkg.source {
                None => {
                    if !member_dirs.contains_key(dep_pkg.id) {
                        return Err("unauthorized-dependency-source-in-io-free-crate".to_owned());
                    }
                    if !is_ws_allowed {
                        return Err("unauthorized-dependency-in-io-free-crate".to_owned());
                    }
                    if visited_workspace.insert(dep_pkg.id) {
                        workspace_queue.push_back(dep_pkg.id);
                    }
                }
                Some(src) => {
                    if !src.starts_with("registry+") || !is_reg_allowed {
                        if is_ws_allowed || is_reg_allowed {
                            return Err(
                                "unauthorized-dependency-source-in-io-free-crate".to_owned()
                            );
                        }
                        return Err("unauthorized-dependency-in-io-free-crate".to_owned());
                    }
                    if visited_registry.insert(dep_pkg.id) {
                        registry_queue.push_back(dep_pkg.id);
                    }
                }
            }
        }

        let src_dir = pkg_dir.join("src");
        let meta = fs::symlink_metadata(&src_dir)
            .map_err(|_| "unreadable-io-free-source-dir".to_owned())?;
        if meta.file_type().is_symlink() {
            return Err("symlink-in-io-free-source-scan".to_owned());
        }
        let canonical_src_dir = canonical_or_raw_path(&src_dir);
        let Some(targets) = pkg.targets.as_deref() else {
            return Err("missing-targets-in-io-free-crate".to_owned());
        };
        let mut prod_roots = BTreeSet::new();
        for target in targets {
            let is_non_prod_target = target
                .kind
                .iter()
                .all(|kind| matches!(*kind, "test" | "bench" | "example"));
            if is_non_prod_target {
                continue;
            }
            let target_path = Path::new(target.src_path);
            let target_meta = fs::symlink_metadata(target_path)
                .map_err(|_| "unreadable-io-free-source-dir".to_owned())?;
            if target_meta.file_type().is_symlink() {
                return Err("symlink-in-io-free-source-scan".to_owned());
            }
            let canonical_target = canonical_or_raw_path(target_path);
            if !canonical_target.starts_with(&canonical_src_dir) {
                return Err("out-of-src-target-in-io-free-crate".to_owned());
            }
            prod_roots.insert(canonical_target);
        }
        if prod_roots.is_empty() {
            return Err("missing-targets-in-io-free-crate".to_owned());
        }
        let is_primary_io_free = policy.crates.contains(pkg.name);
        let mut verified_roots = BTreeSet::new();
        scan_dir_for_io_free(
            &src_dir,
            graph.target_directory.as_deref(),
            is_primary_io_free,
            &prod_roots,
            &mut verified_roots,
            &mut budget,
        )?;
        if verified_roots != prod_roots {
            return Err("unreadable-io-free-source-dir".to_owned());
        }
    }

    // Verify transitive non-dev dependencies of any explicitly allow-listed registry crates.
    while let Some(reg_id) = registry_queue.pop_front() {
        let Some(resolve_node) = graph.resolve_nodes.get(reg_id) else {
            return Err("missing-resolve-node-in-io-free-crate".to_owned());
        };
        let Some(resolved_deps) = resolve_node.deps.as_deref() else {
            return Err("missing-resolve-node-in-io-free-crate".to_owned());
        };
        for rdep in resolved_deps {
            if !rdep.has_non_dev_kind {
                continue;
            }
            let Some(&dep_pkg) = packages_by_id.get(rdep.pkg) else {
                return Err("invalid-cargo-metadata-json".to_owned());
            };
            let Some(src) = dep_pkg.source else {
                return Err("unauthorized-dependency-source-in-io-free-crate".to_owned());
            };
            let is_reg_allowed = policy.allowed_registry_dependencies.contains(dep_pkg.name);
            if !src.starts_with("registry+") || !is_reg_allowed {
                if is_reg_allowed {
                    return Err("unauthorized-dependency-source-in-io-free-crate".to_owned());
                }
                return Err("unauthorized-dependency-in-io-free-crate".to_owned());
            }
            if visited_registry.insert(dep_pkg.id) {
                registry_queue.push_back(dep_pkg.id);
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::test_support::create_private_temp_dir;

    #[test]
    fn io_free_source_scanner_accepts_pure_code_and_rejects_direct_io_and_os_clocks()
    -> Result<(), String> {
        let pure = r#"
            #![no_std]
            extern crate alloc;
            extern crate core;
            // Comments mentioning std::io, TcpStream, UnixStream, Instant are ignored.
            use core::time::Duration;
            use std::collections::{BTreeMap, BTreeSet};
            use std::sync::atomic::AtomicUsize;
            pub const DOC: &str = "std::fs::read std::net::TcpStream Instant::now() include!(\"x\")";
            pub fn ok() -> Duration { Duration::from_secs(1) }
        "#;
        validate_rust_source_io_free(pure)?;
        assert!(has_crate_root_no_std_attr(&tokenize_rust_source(pure)?));

        for bad in [
            "use std::io::Read;",
            "use ::std::fs::File;",
            "use std::net::SocketAddr;",
            "use std::r#io::Read;",
            "use r#std::fs::File;",
            "fn f(s: r#TcpStream) {}",
            "use std::os::unix::net::UnixStream;",
            "use std::process::Command;",
            "use std::env::var;",
            "use std::path::Path;",
            "use std::path::PathBuf;",
            "use std::thread::spawn;",
            "use std::thread;",
            "use std::ffi::OsStr;",
            "use std::time::Duration;",
            "use std::prelude::v1::*;",
            "use std::{collections::BTreeMap, io::Cursor};",
            "use std::{collections::{BTreeMap}, fs};",
            "use std::{fmt, path::Path};",
            "use std::{collections::BTreeMap, thread::Builder};",
            "use std::{{io::Read}};",
            "use std::{fmt, {fs::File}};",
            "use std::*;",
            "use ::std::*;",
            "use r#std::*;",
            "use std::{fmt, *};",
            "use std as s;",
            "use ::std as s;",
            "use r#std as s;",
            "use ::r#std as s;",
            "pub use std as s;",
            "use {std as s};",
            "use ::{std as s};",
            "use {core::fmt, std as s};",
            "use {core::{fmt, cmp}, ::r#std as s};",
            "use {{::std as s}};",
            "use std;",
            "use std::{fmt, self as s};",
            "use std::{self};",
            "use std::{{self as s}};",
            "extern crate std as s;",
            "extern crate r#std as s;",
            "extern crate std;",
            "extern crate serde;",
            "extern crate r#core;",
            "macro_rules! imp { ($c:ident) => { extern crate $c as x; }; }",
            "my_macro!(std);",
            "my_macro!(r#std);",
            "macro_rules! sneaky { ($m:ident) => { use std::$m; }; }",
            "macro_rules! sneaky2 { ($m:ident) => { use std::{$m}; }; }",
            "use std::{fmt",
            "use std::;",
            "fn f() { let std = 1; let _ = std; }",
            "use crate::inner::std as local_std;",
            "fn f() { println!(\"hi\"); }",
            "fn f() { eprintln!(\"hi\"); }",
            "fn f() { print!(\"hi\"); }",
            "fn f() { eprint!(\"hi\"); }",
            "fn f(x: u32) { let _ = dbg!(x); }",
            "fn f() { r#println!(\"hi\"); }",
            "use std::println as p;",
            "use std::{fmt, eprintln as ep};",
            "use std::time::Instant;",
            "use std::time::SystemTime;",
            "fn f(p: &Path) { let _ = p.exists(); }",
            "fn f(p: PathBuf) { let _ = p; }",
            "fn f(f: File) { let _ = f; }",
            "fn f(o: OpenOptions) { let _ = o; }",
            "fn f(c: Command) { let _ = c; }",
            "fn f(s: Stdio) { let _ = s; }",
            "fn f(j: JoinHandle<()>) { let _ = j; }",
            "fn f(t: Thread) { let _ = t; }",
            "fn f(s: TcpStream) {}",
            "fn f(s: TcpListener) {}",
            "fn f(s: UdpSocket) {}",
            "fn f(s: UnixStream) {}",
            "fn f(s: UnixListener) {}",
            "fn f(s: UnixDatagram) {}",
        ] {
            assert_eq!(
                validate_rust_source_io_free(bad).err().as_deref(),
                Some("unauthorized-io-in-domain-crate"),
                "expected rejection for: {bad}"
            );
        }

        // Source inclusion directives (`#[path = ...]`, nested `cfg_attr`, `include*!`) fail closed.
        for bad_inc in [
            "#[path = \"../outside.rs\"] mod outside;",
            "#![path = \"../outside.rs\"]",
            "#[cfg_attr(all(), path = \"../outside.rs\")] mod outside;",
            "#[cfg_attr(not(test), cfg_attr(all(), path = \"../outside.rs\"))] mod outside;",
            "#[r#path = \"../outside.rs\"] mod outside;",
            "include!(\"../outside.rs\");",
            "core::include!(\"../outside.rs\");",
            "const S: &str = include_str!(\"../secret.txt\");",
            "const B: &[u8] = include_bytes!(\"../secret.bin\");",
            "#[unclosed_attr",
        ] {
            assert_eq!(
                validate_rust_source_io_free(bad_inc).err().as_deref(),
                Some("unauthorized-source-inclusion-in-io-free-crate"),
                "expected source-inclusion rejection for: {bad_inc}"
            );
        }

        // Comments/strings, allowed module sub-groups, precise-capture `use<'a>`, and non-macro
        // `dbg`/`print`/`include` identifiers remain accepted.
        validate_rust_source_io_free(
            r#"
            // use std as s; extern crate std as s; println!("ok"); dbg!(1); #[path = "x"]
            pub const LITERAL: &str = "use std::{self as s}; eprintln!(\"x\"); include!(\"a\")";
            extern crate core;
            extern crate alloc;
            fn pure_vars<'a>(x: &'a u32) -> impl Sized + use<'a> {
                let val = *x;
                let dbg = val + 1;
                let include = dbg + 1;
                let _ = include;
                x
            }
            use std::{collections::{self, BTreeMap, nested::{Inner}, fs}, collections::io, fmt};
            use std::{fmt::*, collections::BTreeMap};
            use std::{fmt};
            fn keep_non_std_io_param(a: u8, io: u8) -> u8 { a + io }
            use core as my_core;
            use {core::cmp::Ordering, std::sync::atomic::AtomicU64,};
            #[cfg(all())]
            pub fn attr_without_path(path: u8) -> u8 { path }
            "#,
        )?;
        for forbidden_nested in [
            "use std::{{fmt}, io};\n",
            "use std::{collections::{a::BTreeMap}, io};\n",
            "use std::{collections::{a::{BTreeMap}, b}, io};\n",
        ] {
            assert_eq!(
                validate_rust_source_io_free(forbidden_nested)
                    .err()
                    .as_deref(),
                Some("unauthorized-io-in-domain-crate"),
                "expected rejection for: {forbidden_nested}"
            );
        }

        // `has_crate_root_no_std_attr` rejects `cfg_attr`-gated or nested `#![no_std]`.
        for missing_no_std in [
            "pub fn no_attr() {}",
            "#![cfg_attr(not(test), no_std)]\npub fn cond() {}",
            "fn inner() { #![no_std] }",
            "macro_rules! m { () => { #![no_std] }; }",
        ] {
            assert!(
                !has_crate_root_no_std_attr(&tokenize_rust_source(missing_no_std)?),
                "expected missing root no_std for: {missing_no_std}"
            );
        }
        Ok(())
    }

    #[test]
    fn parse_io_free_domain_policy_validates_syntax_and_rejects_invalid_entries()
    -> Result<(), String> {
        let parsed = parse_io_free_domain_policy(
            "[io_free_domain_crates]\ncrates = [\"munio-execution\", \"munio_kernel\",]\nallowed_dependencies = [\"munio-contracts\",]\n",
        )?;
        assert!(parsed.crates.contains("munio-execution"));
        assert!(parsed.crates.contains("munio_kernel"));
        assert!(parsed.allowed_dependencies.contains("munio-contracts"));

        let empty_deps = parse_io_free_domain_policy(
            "[io_free_domain_crates]\ncrates = [\"munio-kernel\"]\nallowed_dependencies = []\n",
        )?;
        assert!(empty_deps.allowed_dependencies.is_empty());

        assert_eq!(
            parse_io_free_domain_policy("[default]\nowner = \"lead\"\n")
                .err()
                .as_deref(),
            Some("missing-io-free-domain-crates-policy")
        );
        assert_eq!(
            parse_io_free_domain_policy(
                "[io_free_domain_crates]\ncrates = []\nallowed_dependencies = []\n"
            )
            .err()
            .as_deref(),
            Some("empty-io-free-domain-crates-policy")
        );
        assert_eq!(
            parse_io_free_domain_policy("[io_free_domain_crates]\ncrates = [\"munio-kernel\"]\n")
                .err()
                .as_deref(),
            Some("missing-io-free-allowed-dependencies-policy")
        );
        for bad in [
            "[io_free_domain_crates]\ncrates = [unquoted]\nallowed_dependencies = []\n",
            "[io_free_domain_crates]\ncrates = [\"\"]\nallowed_dependencies = []\n",
            "[io_free_domain_crates]\ncrates = [\"bad/name\"]\nallowed_dependencies = []\n",
            "[io_free_domain_crates]\ncrates = [\"dup\", \"dup\"]\nallowed_dependencies = []\n",
        ] {
            assert_eq!(
                parse_io_free_domain_policy(bad).err().as_deref(),
                Some("invalid-io-free-domain-crates"),
                "expected rejection for: {bad}"
            );
        }
        assert_eq!(
            parse_io_free_domain_policy(
                "[io_free_domain_crates]\ncrates = [\"munio-kernel\"]\nallowed_dependencies = [\"dup\", \"dup\"]\n"
            )
            .err()
            .as_deref(),
            Some("invalid-io-free-allowed-dependencies")
        );
        let with_reg = parse_io_free_domain_policy(
            "[io_free_domain_crates]\ncrates = [\"munio-kernel\"]\nallowed_dependencies = []\nallowed_registry_dependencies = [\"subtle\"]\n",
        )?;
        assert!(with_reg.allowed_registry_dependencies.contains("subtle"));
        assert_eq!(
            parse_io_free_domain_policy(
                "[io_free_domain_crates]\ncrates = [\"munio-kernel\"]\nallowed_dependencies = []\nallowed_registry_dependencies = [\"dup\", \"dup\"]\n"
            )
            .err()
            .as_deref(),
            Some("invalid-io-free-allowed-registry-dependencies")
        );
        Ok(())
    }

    #[test]
    fn workspace_io_free_boundary_enforces_listed_crates_and_rejects_violations()
    -> Result<(), String> {
        let tmp = create_private_temp_dir("io-boundary")?;
        let root = tmp.path();
        let contracts_dir = root.join("crates/munio-contracts");
        let exec_dir = root.join("crates/munio-execution");
        let nested_src = exec_dir.join("src/sub");
        let target_dir = exec_dir.join("src/target_skip");
        fs::create_dir_all(contracts_dir.join("src")).map_err(|e| e.to_string())?;
        fs::create_dir_all(&nested_src).map_err(|e| e.to_string())?;
        fs::create_dir_all(&target_dir).map_err(|e| e.to_string())?;
        fs::write(
            contracts_dir.join("Cargo.toml"),
            "[package]\nname = \"munio-contracts\"\n",
        )
        .map_err(|e| e.to_string())?;
        fs::write(
            contracts_dir.join("src/lib.rs"),
            "#![no_std]\npub fn pure() {}\n",
        )
        .map_err(|e| e.to_string())?;
        fs::write(
            exec_dir.join("Cargo.toml"),
            "[package]\nname = \"munio-execution\"\n",
        )
        .map_err(|e| e.to_string())?;
        fs::write(exec_dir.join("src/lib.rs"), "#![no_std]\npub mod sub;\n")
            .map_err(|e| e.to_string())?;
        fs::write(
            nested_src.join("mod.rs"),
            "pub fn pure_exec() -> u64 { 1 }\n",
        )
        .map_err(|e| e.to_string())?;
        // Non-Rust files inside `src/` are ignored rather than parsed as Rust source.
        fs::write(
            exec_dir.join("src/README.md"),
            "Documentation note mentioning std::fs and Instant.\n",
        )
        .map_err(|e| e.to_string())?;
        // Files inside the configured cargo target_directory are skipped cleanly.
        fs::write(target_dir.join("generated.rs"), "use std::io::Read;\n")
            .map_err(|e| e.to_string())?;

        let meta = format!(
            r#"{{
              "workspace_root": "{ws}",
              "target_directory": "{td}",
              "workspace_members": ["contracts-id", "exec-id"],
              "packages": [
                {{
                  "id": "contracts-id",
                  "name": "munio-contracts",
                  "edition": "2024",
                  "features": {{}},
                  "dependencies": [],
                  "manifest_path": "{cm}",
                  "targets": [{{ "kind": ["lib"], "edition": "2024", "src_path": "{cs}" }}]
                }},
                {{
                  "id": "exec-id",
                  "name": "munio-execution",
                  "edition": "2024",
                  "features": {{}},
                  "dependencies": [
                    {{ "name": "munio-contracts", "kind": null, "features": [] }},
                    {{ "name": "dev-only-io-crate", "kind": "dev", "features": [] }}
                  ],
                  "manifest_path": "{em}",
                  "targets": [{{ "kind": ["lib"], "edition": "2024", "src_path": "{es}" }}]
                }}
              ],
              "resolve": {{
                "nodes": [
                  {{
                    "id": "contracts-id",
                    "dependencies": [],
                    "features": [],
                    "deps": []
                  }},
                  {{
                    "id": "exec-id",
                    "dependencies": ["contracts-id"],
                    "features": [],
                    "deps": [
                      {{ "pkg": "contracts-id", "dep_kinds": [{{ "kind": null }}] }}
                    ]
                  }}
                ]
              }}
            }}"#,
            ws = root.display().to_string().replace('\\', "\\\\"),
            td = target_dir.display().to_string().replace('\\', "\\\\"),
            cm = contracts_dir
                .join("Cargo.toml")
                .display()
                .to_string()
                .replace('\\', "\\\\"),
            cs = contracts_dir
                .join("src/lib.rs")
                .display()
                .to_string()
                .replace('\\', "\\\\"),
            em = exec_dir
                .join("Cargo.toml")
                .display()
                .to_string()
                .replace('\\', "\\\\"),
            es = exec_dir
                .join("src/lib.rs")
                .display()
                .to_string()
                .replace('\\', "\\\\"),
        );

        let ownership = "[io_free_domain_crates]\ncrates = [\"munio-execution\"]\nallowed_dependencies = [\"munio-contracts\"]\n";
        validate_workspace_io_free_boundary(ownership, &meta)?;

        // Unauthorized non-dev dependency (normal or build or optional) fails closed.
        let meta_bad_dep = meta.replace(
            r#"{ "name": "dev-only-io-crate", "kind": "dev", "features": [] }"#,
            r#"{ "name": "tokio", "kind": null, "optional": true, "features": [] }"#,
        );
        assert_eq!(
            validate_workspace_io_free_boundary(ownership, &meta_bad_dep)
                .err()
                .as_deref(),
            Some("unauthorized-dependency-in-io-free-crate")
        );
        let meta_bad_build_dep = meta.replace(
            r#"{ "name": "dev-only-io-crate", "kind": "dev", "features": [] }"#,
            r#"{ "name": "cc", "kind": "build", "features": [] }"#,
        );
        assert_eq!(
            validate_workspace_io_free_boundary(ownership, &meta_bad_build_dep)
                .err()
                .as_deref(),
            Some("unauthorized-dependency-in-io-free-crate")
        );

        // Missing `#![no_std]` on production crate root fails closed.
        fs::write(exec_dir.join("src/lib.rs"), "pub mod sub;\n").map_err(|e| e.to_string())?;
        assert_eq!(
            validate_workspace_io_free_boundary(ownership, &meta)
                .err()
                .as_deref(),
            Some("missing-no-std-in-io-free-crate")
        );
        fs::write(exec_dir.join("src/lib.rs"), "#![no_std]\npub mod sub;\n")
            .map_err(|e| e.to_string())?;

        // Test targets outside src/ are allowed, whereas production targets outside src/ fail
        // closed so extra target roots cannot pull unscanned child modules.
        let alt_lib = exec_dir.join("alt_lib.rs");
        let integ_test = exec_dir.join("tests_integ.rs");
        fs::write(&alt_lib, "#![no_std]\npub mod unscanned_child;\n").map_err(|e| e.to_string())?;
        fs::write(&integ_test, "use std::fs::File;\n").map_err(|e| e.to_string())?;
        let meta_with_test_only = format!(
            r#"{{
              "workspace_root": "{ws}",
              "target_directory": "{td}",
              "workspace_members": ["contracts-id", "exec-id"],
              "packages": [
                {{
                  "id": "contracts-id",
                  "name": "munio-contracts",
                  "edition": "2024",
                  "features": {{}},
                  "dependencies": [],
                  "manifest_path": "{cm}",
                  "targets": [{{ "kind": ["lib"], "edition": "2024", "src_path": "{cs}" }}]
                }},
                {{
                  "id": "exec-id",
                  "name": "munio-execution",
                  "edition": "2024",
                  "features": {{}},
                  "dependencies": [
                    {{ "name": "munio-contracts", "kind": null, "features": [] }}
                  ],
                  "manifest_path": "{em}",
                  "targets": [
                    {{ "kind": ["lib"], "edition": "2024", "src_path": "{es}" }},
                    {{ "kind": ["test"], "edition": "2024", "src_path": "{it}" }}
                  ]
                }}
              ],
              "resolve": {{
                "nodes": [
                  {{
                    "id": "contracts-id",
                    "dependencies": [],
                    "features": [],
                    "deps": []
                  }},
                  {{
                    "id": "exec-id",
                    "dependencies": ["contracts-id"],
                    "features": [],
                    "deps": [
                      {{ "pkg": "contracts-id", "dep_kinds": [{{ "kind": null }}] }}
                    ]
                  }}
                ]
              }}
            }}"#,
            ws = root.display().to_string().replace('\\', "\\\\"),
            td = target_dir.display().to_string().replace('\\', "\\\\"),
            cm = contracts_dir
                .join("Cargo.toml")
                .display()
                .to_string()
                .replace('\\', "\\\\"),
            cs = contracts_dir
                .join("src/lib.rs")
                .display()
                .to_string()
                .replace('\\', "\\\\"),
            em = exec_dir
                .join("Cargo.toml")
                .display()
                .to_string()
                .replace('\\', "\\\\"),
            es = exec_dir
                .join("src/lib.rs")
                .display()
                .to_string()
                .replace('\\', "\\\\"),
            it = integ_test.display().to_string().replace('\\', "\\\\"),
        );
        validate_workspace_io_free_boundary(ownership, &meta_with_test_only)?;

        let meta_with_alt_bin = meta_with_test_only.replace(
            &format!(
                r#"{{ "kind": ["test"], "edition": "2024", "src_path": "{}" }}"#,
                integ_test.display().to_string().replace('\\', "\\\\")
            ),
            &format!(
                r#"{{ "kind": ["bin"], "edition": "2024", "src_path": "{}" }}"#,
                alt_lib.display().to_string().replace('\\', "\\\\")
            ),
        );
        assert_eq!(
            validate_workspace_io_free_boundary(ownership, &meta_with_alt_bin)
                .err()
                .as_deref(),
            Some("out-of-src-target-in-io-free-crate")
        );

        // Unknown crate fails closed.
        assert_eq!(
            validate_workspace_io_free_boundary(
                "[io_free_domain_crates]\ncrates = [\"missing-crate\"]\nallowed_dependencies = []\n",
                &meta
            )
            .err()
            .as_deref(),
            Some("unknown-io-free-domain-crate")
        );

        // Invalid cargo metadata JSON fails closed.
        assert_eq!(
            validate_workspace_io_free_boundary(ownership, "{bad")
                .err()
                .as_deref(),
            Some("invalid-cargo-metadata-json")
        );

        // Direct IO introduced into listed crate fails closed.
        fs::write(nested_src.join("mod.rs"), "use std::net::TcpStream;\n")
            .map_err(|e| e.to_string())?;
        assert_eq!(
            validate_workspace_io_free_boundary(ownership, &meta)
                .err()
                .as_deref(),
            Some("unauthorized-io-in-domain-crate")
        );

        // Source inclusion directive introduced into listed crate fails closed.
        fs::write(
            nested_src.join("mod.rs"),
            "#[cfg_attr(all(), path = \"../escaped.rs\")] mod escaped;\n",
        )
        .map_err(|e| e.to_string())?;
        assert_eq!(
            validate_workspace_io_free_boundary(ownership, &meta)
                .err()
                .as_deref(),
            Some("unauthorized-source-inclusion-in-io-free-crate")
        );

        // Symlink inside src/ fails closed on Unix.
        #[cfg(unix)]
        {
            fs::write(nested_src.join("mod.rs"), "pub fn ok() {}\n").map_err(|e| e.to_string())?;
            std::os::unix::fs::symlink(
                contracts_dir.join("src/lib.rs"),
                nested_src.join("link.rs"),
            )
            .map_err(|e| e.to_string())?;
            assert_eq!(
                validate_workspace_io_free_boundary(ownership, &meta)
                    .err()
                    .as_deref(),
                Some("symlink-in-io-free-source-scan")
            );
            fs::remove_file(nested_src.join("link.rs")).map_err(|e| e.to_string())?;

            // Symlinked `src` root directory fails closed.
            let real_src = exec_dir.join("real_src");
            fs::rename(exec_dir.join("src"), &real_src).map_err(|e| e.to_string())?;
            std::os::unix::fs::symlink(&real_src, exec_dir.join("src"))
                .map_err(|e| e.to_string())?;
            assert_eq!(
                validate_workspace_io_free_boundary(ownership, &meta)
                    .err()
                    .as_deref(),
                Some("symlink-in-io-free-source-scan")
            );
            fs::remove_file(exec_dir.join("src")).map_err(|e| e.to_string())?;
            fs::rename(&real_src, exec_dir.join("src")).map_err(|e| e.to_string())?;
        }
        fs::write(
            nested_src.join("mod.rs"),
            "pub fn pure_exec() -> u64 { 1 }\n",
        )
        .map_err(|e| e.to_string())?;

        // Transitive workspace dependency (`munio-contracts`) is also verified for `#![no_std]`,
        // zero non-test `extern crate std`, and zero source-inclusion escapes while permitting
        // top-level `#[cfg(test)] extern crate std;` (stripped by `rustc` in non-test builds).
        fs::write(
            contracts_dir.join("src/lib.rs"),
            "pub fn missing_no_std() {}\n",
        )
        .map_err(|e| e.to_string())?;
        assert_eq!(
            validate_workspace_io_free_boundary(ownership, &meta)
                .err()
                .as_deref(),
            Some("missing-no-std-in-io-free-crate")
        );
        fs::write(
            contracts_dir.join("src/lib.rs"),
            "#![no_std]\nextern crate std;\npub fn leak() {}\n",
        )
        .map_err(|e| e.to_string())?;
        assert_eq!(
            validate_workspace_io_free_boundary(ownership, &meta)
                .err()
                .as_deref(),
            Some("unauthorized-io-in-domain-crate")
        );
        fs::write(
            contracts_dir.join("src/lib.rs"),
            "#![no_std]\n#[cfg(any(test, unix))]\nextern crate std;\npub fn leak() {}\n",
        )
        .map_err(|e| e.to_string())?;
        assert_eq!(
            validate_workspace_io_free_boundary(ownership, &meta)
                .err()
                .as_deref(),
            Some("unauthorized-io-in-domain-crate")
        );
        fs::write(
            contracts_dir.join("src/lib.rs"),
            "#![no_std]\n#[path = \"../escaped.rs\"]\nmod escaped;\n",
        )
        .map_err(|e| e.to_string())?;
        assert_eq!(
            validate_workspace_io_free_boundary(ownership, &meta)
                .err()
                .as_deref(),
            Some("unauthorized-source-inclusion-in-io-free-crate")
        );
        fs::write(
            contracts_dir.join("src/lib.rs"),
            "#![no_std]\nextern crate alloc;\n#[cfg(test)]\nextern crate std;\npub fn pure() {}\n",
        )
        .map_err(|e| e.to_string())?;
        validate_workspace_io_free_boundary(ownership, &meta)?;
        fs::write(
            contracts_dir.join("src/lib.rs"),
            "#![no_std]\npub fn pure() {}\n",
        )
        .map_err(|e| e.to_string())?;

        // Same-name registry swap or git swap for an allow-listed workspace dependency fails
        // closed in both manifest dependencies and resolved graph.
        let meta_registry_swap = meta.replace(
            r#"{ "name": "munio-contracts", "kind": null, "features": [] }"#,
            r#"{ "name": "munio-contracts", "source": "registry+https://github.com/rust-lang/crates.io-index", "kind": null, "features": [] }"#,
        );
        assert_eq!(
            validate_workspace_io_free_boundary(ownership, &meta_registry_swap)
                .err()
                .as_deref(),
            Some("unauthorized-dependency-source-in-io-free-crate")
        );
        let meta_git_swap = meta.replace(
            r#"{ "name": "munio-contracts", "kind": null, "features": [] }"#,
            r#"{ "name": "munio-contracts", "source": "git+https://example.invalid/munio-contracts", "kind": null, "features": [] }"#,
        );
        assert_eq!(
            validate_workspace_io_free_boundary(ownership, &meta_git_swap)
                .err()
                .as_deref(),
            Some("unauthorized-dependency-source-in-io-free-crate")
        );

        // Missing resolve node and missing `deps` array on a resolve node both fail closed.
        let meta_missing_resolve = meta.replace(
            r#"{
                    "id": "contracts-id",
                    "dependencies": [],
                    "features": [],
                    "deps": []
                  },
                  "#,
            "",
        );
        assert_eq!(
            validate_workspace_io_free_boundary(ownership, &meta_missing_resolve)
                .err()
                .as_deref(),
            Some("missing-resolve-node-in-io-free-crate")
        );
        let meta_missing_deps = meta.replace(
            r#""id": "contracts-id",
                    "dependencies": [],
                    "features": [],
                    "deps": []"#,
            r#""id": "contracts-id",
                    "dependencies": [],
                    "features": []"#,
        );
        assert_eq!(
            validate_workspace_io_free_boundary(ownership, &meta_missing_deps)
                .err()
                .as_deref(),
            Some("missing-resolve-node-in-io-free-crate")
        );

        // Transitive unauthorized dependency pulled by `munio-contracts` in `resolve.nodes` fails
        // closed, while explicitly allow-listed registry dependencies and their transitive
        // allow-listed registry deps pass.
        let meta_transitive_reg = format!(
            r#"{{
              "workspace_root": "{ws}",
              "target_directory": "{td}",
              "workspace_members": ["contracts-id", "exec-id"],
              "packages": [
                {{
                  "id": "contracts-id",
                  "name": "munio-contracts",
                  "edition": "2024",
                  "features": {{}},
                  "dependencies": [
                    {{ "name": "subtle", "source": "registry+https://github.com/rust-lang/crates.io-index", "kind": null, "features": [] }}
                  ],
                  "manifest_path": "{cm}",
                  "targets": [{{ "kind": ["lib"], "edition": "2024", "src_path": "{cs}" }}]
                }},
                {{
                  "id": "exec-id",
                  "name": "munio-execution",
                  "edition": "2024",
                  "features": {{}},
                  "dependencies": [
                    {{ "name": "munio-contracts", "kind": null, "features": [] }}
                  ],
                  "manifest_path": "{em}",
                  "targets": [{{ "kind": ["lib"], "edition": "2024", "src_path": "{es}" }}]
                }},
                {{
                  "id": "subtle-id",
                  "name": "subtle",
                  "source": "registry+https://github.com/rust-lang/crates.io-index",
                  "edition": "2024",
                  "features": {{}},
                  "dependencies": [],
                  "manifest_path": "{cm}",
                  "targets": []
                }},
                {{
                  "id": "sneaky-id",
                  "name": "sneaky-io",
                  "source": "registry+https://github.com/rust-lang/crates.io-index",
                  "edition": "2024",
                  "features": {{}},
                  "dependencies": [],
                  "manifest_path": "{cm}",
                  "targets": []
                }}
              ],
              "resolve": {{
                "nodes": [
                  {{
                    "id": "contracts-id",
                    "dependencies": ["subtle-id"],
                    "features": [],
                    "deps": [
                      {{ "pkg": "subtle-id", "dep_kinds": [{{ "kind": null }}] }}
                    ]
                  }},
                  {{
                    "id": "exec-id",
                    "dependencies": ["contracts-id"],
                    "features": [],
                    "deps": [
                      {{ "pkg": "contracts-id", "dep_kinds": [{{ "kind": null }}] }}
                    ]
                  }},
                  {{
                    "id": "subtle-id",
                    "dependencies": ["sneaky-id"],
                    "features": [],
                    "deps": [
                      {{ "pkg": "sneaky-id", "dep_kinds": [{{ "kind": null }}] }}
                    ]
                  }},
                  {{
                    "id": "sneaky-id",
                    "dependencies": [],
                    "features": [],
                    "deps": []
                  }}
                ]
              }}
            }}"#,
            ws = root.display().to_string().replace('\\', "\\\\"),
            td = target_dir.display().to_string().replace('\\', "\\\\"),
            cm = contracts_dir
                .join("Cargo.toml")
                .display()
                .to_string()
                .replace('\\', "\\\\"),
            cs = contracts_dir
                .join("src/lib.rs")
                .display()
                .to_string()
                .replace('\\', "\\\\"),
            em = exec_dir
                .join("Cargo.toml")
                .display()
                .to_string()
                .replace('\\', "\\\\"),
            es = exec_dir
                .join("src/lib.rs")
                .display()
                .to_string()
                .replace('\\', "\\\\"),
        );
        // Without `subtle` allow-listed in registry deps -> rejected.
        assert_eq!(
            validate_workspace_io_free_boundary(ownership, &meta_transitive_reg)
                .err()
                .as_deref(),
            Some("unauthorized-dependency-in-io-free-crate")
        );
        // With `subtle` allow-listed, its transitive non-dev dep `sneaky-io` is still rejected.
        let ownership_subtle = "[io_free_domain_crates]\ncrates = [\"munio-execution\"]\nallowed_dependencies = [\"munio-contracts\"]\nallowed_registry_dependencies = [\"subtle\"]\n";
        assert_eq!(
            validate_workspace_io_free_boundary(ownership_subtle, &meta_transitive_reg)
                .err()
                .as_deref(),
            Some("unauthorized-dependency-in-io-free-crate")
        );
        // When both `subtle` and `sneaky-io` are explicitly allow-listed, transitive check passes.
        let ownership_both = "[io_free_domain_crates]\ncrates = [\"munio-execution\"]\nallowed_dependencies = [\"munio-contracts\"]\nallowed_registry_dependencies = [\"subtle\", \"sneaky-io\"]\n";
        validate_workspace_io_free_boundary(ownership_both, &meta_transitive_reg)?;
        Ok(())
    }

    #[test]
    fn attribute_bracket_and_no_std_scanners_handle_nested_delimiters_and_benign_path()
    -> Result<(), String> {
        // Benign `path` identifier without `=` inside an attribute must be allowed, while
        // `path = "..."` after nested `[...]` brackets inside the same attribute must fail closed.
        let benign_attr = tokenize_rust_source("#[doc(alias(path, [1, [2]]))]\npub fn ok() {}\n")?;
        validate_rust_tokens_io_free(&benign_attr)?;

        let nested_bracket_then_path = tokenize_rust_source(
            "#[cfg_attr(all(), foo([1, [2]]), path = \"../escape.rs\")]\nmod m;\n",
        )?;
        assert_eq!(
            validate_rust_tokens_io_free(&nested_bracket_then_path),
            Err("unauthorized-source-inclusion-in-io-free-crate".to_owned())
        );

        // Top-level unconditional `#![no_std]` succeeds even after balanced `{...}`, `[...]`,
        // `(...)` groups and unbalanced stray closing delimiters.
        assert!(has_crate_root_no_std_attr(&tokenize_rust_source(
            "#![no_std]\npub fn a() {}\n"
        )?));
        assert!(has_crate_root_no_std_attr(&tokenize_rust_source(
            "fn f(x: [u8; 1]) { let _ = x; }\n#![no_std]\n"
        )?));
        assert!(has_crate_root_no_std_attr(&tokenize_rust_source(
            "} ] ) #![no_std]\n"
        )?));

        // `#![no_std]` nested inside `{...}`, `[...]`, `(...)`, or `cfg_attr(...)` must NOT pass.
        // Each delimiter kind is also tested in isolation (other two depths == 0) so every depth
        // counter and conjunction guard is verified independently.
        for hidden in [
            "macro_rules! m { () => { #![no_std] }; }\n",
            "const A: () = [ #![no_std] ];\n",
            "const P: () = ( #![no_std] );\n",
            "fn f() { #![no_std] }\n",
            "#![cfg_attr(not(test), no_std)]\n",
            "fn a() { { #![no_std] } }\n",
            "const B: () = [ [ #![no_std] ] ];\n",
            "const C: () = ( ( #![no_std] ) );\n",
        ] {
            let tokens = tokenize_rust_source(hidden)?;
            assert!(
                !has_crate_root_no_std_attr(&tokens),
                "nested or conditional no_std must not satisfy crate-root check: {hidden}"
            );
        }

        // Top-level `#![no_std]` after DOUBLE-nested `{ { ... } }`, `[ [ ... ] ]`, `( ( ... ) )`
        // must still be recognized (kills `+=` -> `-=` / `*=` on each depth counter).
        assert!(has_crate_root_no_std_attr(&tokenize_rust_source(
            "fn f() { { let _ = 1; } }\nconst A: [[u8; 1]; 1] = [[0]];\nconst B: ((u8,),) = ((1,),);\n#![no_std]\n"
        )?));

        Ok(())
    }

    #[test]
    fn io_free_boundary_covers_edge_errors_and_transitive_guards() -> Result<(), String> {
        // Unclosed nested brace group under an allowed std module fails closed.
        assert_eq!(
            validate_rust_source_io_free("use std::{collections::{BTreeMap")
                .err()
                .as_deref(),
            Some("unauthorized-io-in-domain-crate")
        );

        // Transitive `#![no_std]` token scanner edge cases: inner `#![path = ...]`, `include!`,
        // nested `#[cfg(test)] extern crate std;` inside `{...}`, `[...]`, `(...)`, and valid
        // top-level `#[cfg(test)] extern crate std;` after balanced delimiters.
        for bad_inc in [
            "#![no_std]\n#![path = \"../escaped.rs\"]\n",
            "#![no_std]\ninclude!(\"../escaped.rs\");\n",
        ] {
            let tokens = tokenize_rust_source(bad_inc)?;
            assert_eq!(
                validate_transitive_no_std_tokens(&tokens).err().as_deref(),
                Some("unauthorized-source-inclusion-in-io-free-crate")
            );
        }
        for nested_std in [
            "#![no_std]\nfn f() { #[cfg(test)] extern crate std; }\n",
            "#![no_std]\nconst A: () = [ #[cfg(test)] extern crate std; ];\n",
            "#![no_std]\nconst B: () = ( #[cfg(test)] extern crate std; );\n",
        ] {
            let tokens = tokenize_rust_source(nested_std)?;
            assert_eq!(
                validate_transitive_no_std_tokens(&tokens).err().as_deref(),
                Some("unauthorized-io-in-domain-crate")
            );
        }
        let balanced_ok = tokenize_rust_source(
            "#![no_std]\nfn include() {}\nfn f(a: [u8; 1]) { let _ = (a,); }\npub(crate) fn helper() {}\nextern \"C\" { fn c_sym(); }\n#[cfg(test)]\nextern crate std;\n",
        )?;
        validate_transitive_no_std_tokens(&balanced_ok)?;

        // Edge cases in `validate_workspace_io_free_boundary` across workspace and registry queues.
        let tmp = create_private_temp_dir("io-boundary-edges")?;
        let root = tmp.path();
        let contracts_dir = root.join("crates/munio-contracts");
        let exec_dir = root.join("crates/munio-execution");
        let extra_dir = root.join("crates/munio-extra");
        for dir in [&contracts_dir, &exec_dir, &extra_dir] {
            fs::create_dir_all(dir.join("src")).map_err(|e| e.to_string())?;
            fs::write(dir.join("src/lib.rs"), "#![no_std]\npub fn ok() {}\n")
                .map_err(|e| e.to_string())?;
        }
        fs::write(
            contracts_dir.join("Cargo.toml"),
            "[package]\nname = \"munio-contracts\"\n",
        )
        .map_err(|e| e.to_string())?;
        fs::write(
            exec_dir.join("Cargo.toml"),
            "[package]\nname = \"munio-execution\"\n",
        )
        .map_err(|e| e.to_string())?;
        fs::write(
            extra_dir.join("Cargo.toml"),
            "[package]\nname = \"munio-extra\"\n",
        )
        .map_err(|e| e.to_string())?;
        let test_only_rs = exec_dir.join("tests_only.rs");
        fs::write(&test_only_rs, "fn t() {}\n").map_err(|e| e.to_string())?;

        let esc = |p: &Path| p.display().to_string().replace('\\', "\\\\");
        let ws = esc(root);
        let cm = esc(&contracts_dir.join("Cargo.toml"));
        let cs = esc(&contracts_dir.join("src/lib.rs"));
        let em = esc(&exec_dir.join("Cargo.toml"));
        let es = esc(&exec_dir.join("src/lib.rs"));
        let xm = esc(&extra_dir.join("Cargo.toml"));
        let xs = esc(&extra_dir.join("src/lib.rs"));
        let to = esc(&test_only_rs);

        let ownership = "[io_free_domain_crates]\ncrates = [\"munio-execution\"]\nallowed_dependencies = [\"munio-contracts\"]\nallowed_registry_dependencies = [\"subtle\", \"reg-dep\"]\n";

        // 1. Omitted `targets` and test-only `targets` both fail closed.
        let meta_no_targets = format!(
            r#"{{
              "workspace_root": "{ws}",
              "workspace_members": ["contracts-id", "exec-id"],
              "packages": [
                {{ "id": "contracts-id", "name": "munio-contracts", "edition": "2024", "features": {{}}, "dependencies": [], "manifest_path": "{cm}", "targets": [{{ "kind": ["lib"], "edition": "2024", "src_path": "{cs}" }}] }},
                {{ "id": "exec-id", "name": "munio-execution", "edition": "2024", "features": {{}}, "dependencies": [], "manifest_path": "{em}" }}
              ],
              "resolve": {{ "nodes": [
                {{ "id": "contracts-id", "dependencies": [], "features": [], "deps": [] }},
                {{ "id": "exec-id", "dependencies": [], "features": [], "deps": [] }}
              ] }}
            }}"#
        );
        assert_eq!(
            validate_workspace_io_free_boundary(ownership, &meta_no_targets)
                .err()
                .as_deref(),
            Some("missing-package-targets")
        );
        let meta_test_only_targets = format!(
            r#"{{
              "workspace_root": "{ws}",
              "workspace_members": ["contracts-id", "exec-id"],
              "packages": [
                {{ "id": "contracts-id", "name": "munio-contracts", "edition": "2024", "features": {{}}, "dependencies": [], "manifest_path": "{cm}", "targets": [{{ "kind": ["lib"], "edition": "2024", "src_path": "{cs}" }}] }},
                {{ "id": "exec-id", "name": "munio-execution", "edition": "2024", "features": {{}}, "dependencies": [], "manifest_path": "{em}", "targets": [{{ "kind": ["test"], "edition": "2024", "src_path": "{to}" }}] }}
              ],
              "resolve": {{ "nodes": [
                {{ "id": "contracts-id", "dependencies": [], "features": [], "deps": [] }},
                {{ "id": "exec-id", "dependencies": [], "features": [], "deps": [] }}
              ] }}
            }}"#
        );
        assert_eq!(
            validate_workspace_io_free_boundary(ownership, &meta_test_only_targets)
                .err()
                .as_deref(),
            Some("missing-targets-in-io-free-crate")
        );

        // 2. Resolved edge pointing to an unauthorized workspace member fails closed, while a
        // dev-only resolved edge is skipped.
        let meta_unallowed_ws_rdep = format!(
            r#"{{
              "workspace_root": "{ws}",
              "workspace_members": ["contracts-id", "exec-id", "extra-id"],
              "packages": [
                {{ "id": "contracts-id", "name": "munio-contracts", "edition": "2024", "features": {{}}, "dependencies": [], "manifest_path": "{cm}", "targets": [{{ "kind": ["lib"], "edition": "2024", "src_path": "{cs}" }}] }},
                {{ "id": "exec-id", "name": "munio-execution", "edition": "2024", "features": {{}}, "dependencies": [], "manifest_path": "{em}", "targets": [{{ "kind": ["lib"], "edition": "2024", "src_path": "{es}" }}] }},
                {{ "id": "extra-id", "name": "munio-extra", "edition": "2024", "features": {{}}, "dependencies": [], "manifest_path": "{xm}", "targets": [{{ "kind": ["lib"], "edition": "2024", "src_path": "{xs}" }}] }}
              ],
              "resolve": {{ "nodes": [
                {{ "id": "contracts-id", "dependencies": [], "features": [], "deps": [] }},
                {{ "id": "exec-id", "dependencies": ["extra-id"], "features": [], "deps": [{{ "pkg": "extra-id", "dep_kinds": [{{ "kind": null }}] }}] }},
                {{ "id": "extra-id", "dependencies": [], "features": [], "deps": [] }}
              ] }}
            }}"#
        );
        assert_eq!(
            validate_workspace_io_free_boundary(ownership, &meta_unallowed_ws_rdep)
                .err()
                .as_deref(),
            Some("unauthorized-dependency-in-io-free-crate")
        );
        let meta_dev_only_rdep = meta_unallowed_ws_rdep.replace(
            r#""dep_kinds": [{ "kind": null }]"#,
            r#""dep_kinds": [{ "kind": "dev" }]"#,
        );
        validate_workspace_io_free_boundary(ownership, &meta_dev_only_rdep)?;

        // 3. Resolved path dep outside workspace_members (`source: null` not in `member_dirs`)
        // and git-sourced resolved deps (allow-listed and non-allow-listed) fail closed.
        let meta_external_path_rdep = format!(
            r#"{{
              "workspace_root": "{ws}",
              "workspace_members": ["contracts-id", "exec-id"],
              "packages": [
                {{ "id": "contracts-id", "name": "munio-contracts", "edition": "2024", "features": {{}}, "dependencies": [], "manifest_path": "{cm}", "targets": [{{ "kind": ["lib"], "edition": "2024", "src_path": "{cs}" }}] }},
                {{ "id": "exec-id", "name": "munio-execution", "edition": "2024", "features": {{}}, "dependencies": [], "manifest_path": "{em}", "targets": [{{ "kind": ["lib"], "edition": "2024", "src_path": "{es}" }}] }},
                {{ "id": "ext-id", "name": "ext-path-dep", "edition": "2024", "features": {{}}, "dependencies": [], "manifest_path": "{xm}", "targets": [] }}
              ],
              "resolve": {{ "nodes": [
                {{ "id": "contracts-id", "dependencies": [], "features": [], "deps": [] }},
                {{ "id": "exec-id", "dependencies": ["ext-id"], "features": [], "deps": [{{ "pkg": "ext-id", "dep_kinds": [{{ "kind": null }}] }}] }},
                {{ "id": "ext-id", "dependencies": [], "features": [], "deps": [] }}
              ] }}
            }}"#
        );
        assert_eq!(
            validate_workspace_io_free_boundary(ownership, &meta_external_path_rdep)
                .err()
                .as_deref(),
            Some("uninspected-custody-seal-external-path-package")
        );
        let meta_git_rdep_allowed_name = meta_external_path_rdep.replace(
            r#""id": "ext-id", "name": "ext-path-dep""#,
            r#""id": "ext-id", "name": "subtle", "source": "git+https://example.invalid/subtle""#,
        );
        assert_eq!(
            validate_workspace_io_free_boundary(ownership, &meta_git_rdep_allowed_name)
                .err()
                .as_deref(),
            Some("unauthorized-dependency-source-in-io-free-crate")
        );
        let meta_git_rdep_unknown_name = meta_external_path_rdep.replace(
            r#""id": "ext-id", "name": "ext-path-dep""#,
            r#""id": "ext-id", "name": "rogue", "source": "git+https://example.invalid/rogue""#,
        );
        assert_eq!(
            validate_workspace_io_free_boundary(ownership, &meta_git_rdep_unknown_name)
                .err()
                .as_deref(),
            Some("unauthorized-dependency-in-io-free-crate")
        );

        // 4. Registry queue edge errors: missing resolve node, missing deps array, dev-only skip,
        // path-sourced transitive dep, and git-sourced allow-listed transitive dep.
        let make_reg_meta = |reg_nodes: &str, dep_pkg_json: &str| {
            format!(
                r#"{{
                  "workspace_root": "{ws}",
                  "workspace_members": ["contracts-id", "exec-id"],
                  "packages": [
                    {{ "id": "contracts-id", "name": "munio-contracts", "edition": "2024", "features": {{}}, "dependencies": [], "manifest_path": "{cm}", "targets": [{{ "kind": ["lib"], "edition": "2024", "src_path": "{cs}" }}] }},
                    {{ "id": "exec-id", "name": "munio-execution", "edition": "2024", "features": {{}}, "dependencies": [{{ "name": "subtle", "source": "registry+https://github.com/rust-lang/crates.io-index", "kind": null, "features": [] }}], "manifest_path": "{em}", "targets": [{{ "kind": ["lib"], "edition": "2024", "src_path": "{es}" }}] }},
                    {{ "id": "subtle-id", "name": "subtle", "source": "registry+https://github.com/rust-lang/crates.io-index", "edition": "2024", "features": {{}}, "dependencies": [], "manifest_path": "{cm}", "targets": [] }},
                    {dep_pkg_json}
                  ],
                  "resolve": {{ "nodes": [
                    {{ "id": "contracts-id", "dependencies": [], "features": [], "deps": [] }},
                    {{ "id": "exec-id", "dependencies": ["subtle-id"], "features": [], "deps": [{{ "pkg": "subtle-id", "dep_kinds": [{{ "kind": null }}] }}] }}
                    {reg_nodes}
                  ] }}
                }}"#
            )
        };
        let dummy_dep = format!(
            r#"{{ "id": "reg-dep-id", "name": "reg-dep", "source": "registry+https://github.com/rust-lang/crates.io-index", "edition": "2024", "features": {{}}, "dependencies": [], "manifest_path": "{cm}", "targets": [] }}"#
        );
        // Missing resolve node for subtle-id.
        assert_eq!(
            validate_workspace_io_free_boundary(ownership, &make_reg_meta("", &dummy_dep))
                .err()
                .as_deref(),
            Some("missing-resolve-node-in-io-free-crate")
        );
        // Missing `deps` array on subtle-id resolve node.
        assert_eq!(
            validate_workspace_io_free_boundary(
                ownership,
                &make_reg_meta(
                    r#", { "id": "subtle-id", "dependencies": [], "features": [] }"#,
                    &dummy_dep
                )
            )
            .err()
            .as_deref(),
            Some("missing-resolve-node-in-io-free-crate")
        );
        // Dev-only transitive dependency of a registry crate is skipped.
        validate_workspace_io_free_boundary(
            ownership,
            &make_reg_meta(
                r#", { "id": "subtle-id", "dependencies": ["reg-dep-id"], "features": [], "deps": [{ "pkg": "reg-dep-id", "dep_kinds": [{ "kind": "dev" }] }] }"#,
                &dummy_dep,
            ),
        )?;
        // Transitive dependency of a registry crate with `source: null` fails closed.
        let path_dep = format!(
            r#"{{ "id": "reg-dep-id", "name": "reg-dep", "edition": "2024", "features": {{}}, "dependencies": [], "manifest_path": "{cm}", "targets": [] }}"#
        );
        assert_eq!(
            validate_workspace_io_free_boundary(
                ownership,
                &make_reg_meta(
                    r#", { "id": "subtle-id", "dependencies": ["reg-dep-id"], "features": [], "deps": [{ "pkg": "reg-dep-id", "dep_kinds": [{ "kind": null }] }] }"#,
                    &path_dep
                )
            )
            .err()
            .as_deref(),
            Some("uninspected-custody-seal-external-path-package")
        );
        // Transitive allow-listed dependency with `git+` source fails closed.
        let git_dep = format!(
            r#"{{ "id": "reg-dep-id", "name": "reg-dep", "source": "git+https://example.invalid/reg-dep", "edition": "2024", "features": {{}}, "dependencies": [], "manifest_path": "{cm}", "targets": [] }}"#
        );
        assert_eq!(
            validate_workspace_io_free_boundary(
                ownership,
                &make_reg_meta(
                    r#", { "id": "subtle-id", "dependencies": ["reg-dep-id"], "features": [], "deps": [{ "pkg": "reg-dep-id", "dep_kinds": [{ "kind": null }] }] }"#,
                    &git_dep
                )
            )
            .err()
            .as_deref(),
            Some("unauthorized-dependency-source-in-io-free-crate")
        );

        // 5. Symlinked production target root inside `src/` fails closed on Unix.
        #[cfg(unix)]
        {
            let real_lib = exec_dir.join("src/real_lib.rs");
            fs::rename(exec_dir.join("src/lib.rs"), &real_lib).map_err(|e| e.to_string())?;
            std::os::unix::fs::symlink(&real_lib, exec_dir.join("src/lib.rs"))
                .map_err(|e| e.to_string())?;
            assert_eq!(
                validate_workspace_io_free_boundary(ownership, &meta_dev_only_rdep)
                    .err()
                    .as_deref(),
                Some("symlink-in-io-free-source-scan")
            );
            fs::remove_file(exec_dir.join("src/lib.rs")).map_err(|e| e.to_string())?;
            fs::rename(&real_lib, exec_dir.join("src/lib.rs")).map_err(|e| e.to_string())?;
        }

        Ok(())
    }
}
