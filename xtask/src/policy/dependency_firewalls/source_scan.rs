//! Source-token and module-reachability firewalls for `munio-contracts` anchor type ownership
//! and `anchor-witness-gate` constructor usage.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};

use super::super::custody_seal::{
    CustodySealSourceBudget, canonical_or_raw_path, classify_rust_source_extension,
    parse_cargo_metadata_graph, read_custody_seal_source_bounded,
};
use super::super::rust_lexer::{RustToken, next_rust_token, strip_rust_bom_and_shebang};
use super::{CONTRACTS_CRATE, KERNEL_CRATE, TRUST_ANCHOR_CRATE};

const CONTRACTS_OWNED_ANCHOR_TYPES: [&str; 3] =
    ["AnchorAckRecord", "AnchorAckState", "PendingAdvance"];
const ANCHOR_WITNESS_CONSTRUCTOR_IDENT: &str = "asserted_verified";

fn tokenize_firewall_rust_source(source: &str) -> Result<Vec<RustToken<'_>>, String> {
    let mut rest = strip_rust_bom_and_shebang(source);
    let mut tokens = Vec::new();
    while let Some((tok, next_rest)) = next_rust_token(rest)? {
        tokens.push(tok);
        rest = next_rest;
    }
    Ok(tokens)
}

fn is_contracts_owned_anchor_type(ident: &str) -> bool {
    CONTRACTS_OWNED_ANCHOR_TYPES.contains(&ident)
}

fn validate_contracts_anchor_type_ownership_source(
    source: &str,
    is_kernel_crate: bool,
) -> Result<(), String> {
    let tokens = tokenize_firewall_rust_source(source)?;

    let mut remaining = tokens.as_slice();
    while let Some((&tok, tail)) = remaining.split_first() {
        remaining = tail;
        if let (
            RustToken::Ident {
                text: "munio_kernel",
                ..
            },
            [RustToken::Punct(':'), RustToken::Punct(':'), path_tail @ ..],
        ) = (tok, tail)
        {
            let mut brace_depth: usize = 0;
            let mut after_as = false;
            for &cur in path_tail {
                match cur {
                    RustToken::Punct('{') => {
                        brace_depth = brace_depth.saturating_add(1);
                        after_as = false;
                    }
                    RustToken::Punct('}') => {
                        if brace_depth == 0 {
                            break;
                        }
                        brace_depth -= 1;
                        after_as = false;
                        if brace_depth == 0 {
                            break;
                        }
                    }
                    RustToken::Ident {
                        text: "as",
                        raw: false,
                    } => {
                        if brace_depth == 0 {
                            break;
                        }
                        after_as = true;
                    }
                    RustToken::Ident { text, .. } => {
                        if !after_as && is_contracts_owned_anchor_type(text) {
                            return Err("contracts-owned-anchor-type-import".to_owned());
                        }
                        after_as = false;
                    }
                    RustToken::Punct(':' | '*') => {
                        after_as = false;
                    }
                    _ => {
                        if brace_depth == 0 {
                            break;
                        }
                        after_as = false;
                    }
                }
            }
        }

        if is_kernel_crate
            && matches!(
                tok,
                RustToken::Ident {
                    text: "pub",
                    raw: false
                }
            )
        {
            let mut rest = tail;
            if let Some((RustToken::Punct('('), after_open)) = rest.split_first() {
                let mut paren_depth: usize = 1;
                let mut after_vis: &[RustToken<'_>] = &[];
                let mut iter = after_open.iter();
                while let Some(&cur) = iter.next() {
                    match cur {
                        RustToken::Punct('(') => paren_depth = paren_depth.saturating_add(1),
                        RustToken::Punct(')') => {
                            paren_depth -= 1;
                            if paren_depth == 0 {
                                after_vis = iter.as_slice();
                                break;
                            }
                        }
                        _ => {}
                    }
                }
                rest = after_vis;
            }
            if let Some((&keyword, after_kw)) = rest.split_first() {
                match keyword {
                    RustToken::Ident {
                        text: "use",
                        raw: false,
                    } => {
                        for &cur in after_kw {
                            if cur == RustToken::Punct(';') {
                                break;
                            }
                            if let RustToken::Ident { text, .. } = cur
                                && is_contracts_owned_anchor_type(text)
                            {
                                return Err("contracts-owned-anchor-type-reexport".to_owned());
                            }
                        }
                    }
                    RustToken::Ident {
                        text: "struct" | "enum" | "type",
                        raw: false,
                    } => {
                        if let Some(RustToken::Ident { text, .. }) = after_kw.first()
                            && is_contracts_owned_anchor_type(text)
                        {
                            return Err("contracts-owned-anchor-type-reexport".to_owned());
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    Ok(())
}

fn scan_dir_for_contracts_anchor_type_ownership(
    dir: &Path,
    cargo_target_dir: Option<&Path>,
    is_kernel_crate: bool,
    budget: &mut CustodySealSourceBudget,
    scanned_paths: &mut BTreeSet<PathBuf>,
) -> Result<(), String> {
    let entries = fs::read_dir(dir)
        .map_err(|_| "unreadable-contracts-anchor-ownership-source-dir".to_owned())?;
    for entry in entries {
        let entry =
            entry.map_err(|_| "unreadable-contracts-anchor-ownership-source-dir".to_owned())?;
        let file_type = entry
            .file_type()
            .map_err(|_| "unreadable-contracts-anchor-ownership-source-dir".to_owned())?;
        let path = entry.path();
        if file_type.is_symlink() {
            return Err("symlink-in-contracts-anchor-ownership-scan".to_owned());
        }
        if file_type.is_dir() {
            if entry.file_name() == ".git" {
                continue;
            }
            if let Some(target_dir) = cargo_target_dir
                && canonical_or_raw_path(&path) == target_dir
            {
                continue;
            }
            scan_dir_for_contracts_anchor_type_ownership(
                &path,
                cargo_target_dir,
                is_kernel_crate,
                budget,
                scanned_paths,
            )?;
        } else if file_type.is_file() && classify_rust_source_extension(&path)? {
            let content = read_custody_seal_source_bounded(&path, budget)?;
            validate_contracts_anchor_type_ownership_source(&content, is_kernel_crate)?;
            scanned_paths.insert(canonical_or_raw_path(&path));
        }
    }
    Ok(())
}

/// Enforce that canonical anchor-port DTOs (`AnchorAckRecord`, `AnchorAckState`, `PendingAdvance`)
/// are owned exclusively by `munio-contracts::ports` and never re-exported from `munio-kernel` or
/// imported/referenced via `munio_kernel::...` paths anywhere in the workspace.
pub(crate) fn validate_contracts_anchor_type_ownership(
    cargo_metadata_json: &str,
) -> Result<(), String> {
    let parsed = crate::evidence::parse_json_strict(cargo_metadata_json)
        .map_err(|_| "invalid-cargo-metadata-json".to_owned())?;
    let graph = parse_cargo_metadata_graph(&parsed)?;
    let cargo_target_dir = graph
        .target_directory
        .map(|target| canonical_or_raw_path(&target));
    let mut budget = CustodySealSourceBudget::default_limits();

    for pkg in &graph.packages {
        if !graph.workspace_members.contains(pkg.id) {
            continue;
        }
        let Some(manifest_path) = pkg.manifest_path else {
            return Err("invalid-cargo-metadata-json".to_owned());
        };
        let Some(pkg_dir) = Path::new(manifest_path).parent() else {
            return Err("invalid-cargo-metadata-json".to_owned());
        };
        let Some(targets) = pkg.targets.as_deref() else {
            return Err("missing-package-targets".to_owned());
        };
        if targets.is_empty() {
            return Err("missing-package-targets".to_owned());
        }
        let mut scanned_paths = BTreeSet::new();
        scan_dir_for_contracts_anchor_type_ownership(
            pkg_dir,
            cargo_target_dir.as_deref(),
            pkg.name == KERNEL_CRATE,
            &mut budget,
            &mut scanned_paths,
        )?;
        for target in targets {
            let src_path = Path::new(target.src_path);
            let meta = fs::symlink_metadata(src_path)
                .map_err(|_| "unreadable-contracts-anchor-ownership-source-dir".to_owned())?;
            if meta.file_type().is_symlink() {
                return Err("symlink-in-contracts-anchor-ownership-scan".to_owned());
            }
            if !meta.file_type().is_file() || !classify_rust_source_extension(src_path)? {
                return Err("unreadable-contracts-anchor-ownership-source-dir".to_owned());
            }
            if !scanned_paths.contains(&canonical_or_raw_path(src_path)) {
                return Err("firewall-target-outside-scanned-set".to_owned());
            }
        }
    }

    Ok(())
}

fn is_exact_cfg_test_or_kani_attr(inner: &[RustToken<'_>]) -> bool {
    matches!(
        inner,
        [
            RustToken::Ident {
                text: "cfg",
                raw: false,
            },
            RustToken::Punct('('),
            RustToken::Ident {
                text: "test" | "kani",
                raw: false,
            },
            RustToken::Punct(')'),
        ]
    )
}

fn is_path_attr(inner: &[RustToken<'_>]) -> bool {
    matches!(
        inner,
        [
            RustToken::Ident {
                text: "path",
                raw: false,
            },
            RustToken::Punct('='),
            ..,
        ]
    )
}

fn find_matching_bracket(tokens: &[RustToken<'_>], open_idx: usize) -> Option<usize> {
    let mut depth: usize = 0;
    for (offset, &tok) in tokens.get(open_idx..)?.iter().enumerate() {
        match tok {
            RustToken::Punct('[') => depth = depth.saturating_add(1),
            RustToken::Punct(']') => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(open_idx + offset);
                }
            }
            _ => {}
        }
    }
    None
}

fn skip_optional_visibility_and_unsafe(tokens: &[RustToken<'_>], mut idx: usize) -> usize {
    if matches!(
        tokens.get(idx),
        Some(RustToken::Ident {
            text: "pub",
            raw: false,
        })
    ) {
        idx += 1;
        if tokens.get(idx) == Some(&RustToken::Punct('(')) {
            let mut paren_depth: usize = 1;
            idx += 1;
            for tok in &tokens[idx..] {
                match tok {
                    RustToken::Punct('(') => paren_depth = paren_depth.saturating_add(1),
                    RustToken::Punct(')') => paren_depth -= 1,
                    _ => {}
                }
                idx += 1;
                if paren_depth == 0 {
                    break;
                }
            }
        }
    }
    if matches!(
        tokens.get(idx),
        Some(RustToken::Ident {
            text: "unsafe",
            raw: false,
        })
    ) {
        idx += 1;
    }
    idx
}

fn match_external_mod_decl<'a>(
    tokens: &'a [RustToken<'a>],
    idx: usize,
) -> Option<(&'a str, usize)> {
    let after_vis = skip_optional_visibility_and_unsafe(tokens, idx);
    if matches!(
        tokens.get(after_vis),
        Some(RustToken::Ident {
            text: "mod",
            raw: false,
        })
    ) && let Some(RustToken::Ident { text: mod_name, .. }) = tokens.get(after_vis + 1)
        && tokens.get(after_vis + 2) == Some(&RustToken::Punct(';'))
    {
        return Some((mod_name, after_vis + 3));
    }
    None
}

fn skip_annotated_rust_item(tokens: &[RustToken<'_>], start_idx: usize) -> Option<usize> {
    let mut paren_depth: usize = 0;
    let mut bracket_depth: usize = 0;
    let mut brace_depth: usize = 0;
    for (offset, tok) in tokens[start_idx..].iter().enumerate() {
        match tok {
            RustToken::Punct('(') => paren_depth = paren_depth.saturating_add(1),
            RustToken::Punct(')') => paren_depth = paren_depth.saturating_sub(1),
            RustToken::Punct('[') => bracket_depth = bracket_depth.saturating_add(1),
            RustToken::Punct(']') => bracket_depth = bracket_depth.saturating_sub(1),
            RustToken::Punct('{') => brace_depth = brace_depth.saturating_add(1),
            RustToken::Punct('}') => {
                if brace_depth == 0 {
                    return None;
                }
                brace_depth -= 1;
                if brace_depth == 0 && paren_depth == 0 && bracket_depth == 0 {
                    return Some(start_idx + offset + 1);
                }
            }
            RustToken::Punct(';') if brace_depth == 0 && paren_depth == 0 && bracket_depth == 0 => {
                return Some(start_idx + offset + 1);
            }
            _ => {}
        }
    }
    None
}

fn parse_leading_outer_attrs(
    tokens: &[RustToken<'_>],
    start_idx: usize,
) -> Option<(usize, bool, bool)> {
    let mut has_cfg_test_or_kani = false;
    let mut has_path_attr = false;
    let mut attr_cursor = start_idx;
    for _ in 0..tokens.len() {
        let open_bracket = attr_cursor + 1;
        if tokens.get(attr_cursor) != Some(&RustToken::Punct('#'))
            || tokens.get(open_bracket) != Some(&RustToken::Punct('['))
        {
            break;
        }
        let close_idx = find_matching_bracket(tokens, open_bracket)?;
        let inner = &tokens[open_bracket + 1..close_idx];
        if is_exact_cfg_test_or_kani_attr(inner) {
            has_cfg_test_or_kani = true;
        }
        if is_path_attr(inner) {
            has_path_attr = true;
        }
        attr_cursor = close_idx + 1;
    }
    (attr_cursor > start_idx).then_some((attr_cursor, has_cfg_test_or_kani, has_path_attr))
}

fn is_test_or_bench_only_target(kind: &[&str]) -> bool {
    !kind.is_empty() && kind.iter().all(|k| matches!(*k, "test" | "bench"))
}

fn external_module_candidate_paths(
    declaring_file: &Path,
    is_crate_root: bool,
    mod_name: &str,
) -> [PathBuf; 2] {
    let file_name = declaring_file
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("");
    let parent = declaring_file.parent().unwrap_or_else(|| Path::new(""));
    let child_dir = if is_crate_root || matches!(file_name, "lib.rs" | "main.rs" | "mod.rs") {
        parent.to_path_buf()
    } else if let Some(stem) = declaring_file.file_stem() {
        parent.join(stem)
    } else {
        parent.to_path_buf()
    };
    [
        canonical_or_raw_path(&child_dir.join(format!("{mod_name}.rs"))),
        canonical_or_raw_path(&child_dir.join(mod_name).join("mod.rs")),
    ]
}

fn collect_external_mod_declarations(
    declaring_file: &Path,
    is_crate_root: bool,
    tokens: &[RustToken<'_>],
    cfg_test_targets: &mut BTreeSet<PathBuf>,
    non_test_targets: &mut BTreeSet<PathBuf>,
    has_prod_path_attr: &mut bool,
) {
    let mut idx: usize = 0;
    for _ in 0..tokens.len() {
        if tokens.get(idx).is_none() {
            break;
        }
        if let Some((attr_cursor, has_cfg_test_or_kani, has_path_attr)) =
            parse_leading_outer_attrs(tokens, idx)
        {
            if has_cfg_test_or_kani {
                if let Some((mod_name, next_idx)) = match_external_mod_decl(tokens, attr_cursor) {
                    if !has_path_attr {
                        for candidate in
                            external_module_candidate_paths(declaring_file, is_crate_root, mod_name)
                        {
                            cfg_test_targets.insert(candidate);
                        }
                    }
                    idx = next_idx;
                    continue;
                }
                if let Some(next_idx) = skip_annotated_rust_item(tokens, attr_cursor) {
                    idx = next_idx;
                    continue;
                }
            } else {
                if has_path_attr {
                    *has_prod_path_attr = true;
                }
                if let Some((mod_name, next_idx)) = match_external_mod_decl(tokens, attr_cursor) {
                    for candidate in
                        external_module_candidate_paths(declaring_file, is_crate_root, mod_name)
                    {
                        non_test_targets.insert(candidate);
                    }
                    idx = next_idx;
                    continue;
                }
            }
            idx = attr_cursor;
            continue;
        }
        if let Some((mod_name, next_idx)) = match_external_mod_decl(tokens, idx) {
            for candidate in
                external_module_candidate_paths(declaring_file, is_crate_root, mod_name)
            {
                non_test_targets.insert(candidate);
            }
            idx = next_idx;
            continue;
        }
        idx += 1;
    }
}

fn collect_test_bench_reachable_files(
    pure_test_bench_roots: &BTreeSet<PathBuf>,
    prod_target_roots: &BTreeSet<PathBuf>,
    all_target_roots: &BTreeSet<PathBuf>,
    loaded_files: &BTreeMap<PathBuf, (PathBuf, String)>,
) -> Result<BTreeSet<PathBuf>, String> {
    let mut reachable = BTreeSet::new();
    let mut queue = VecDeque::new();
    for root in pure_test_bench_roots {
        if loaded_files.contains_key(root) && reachable.insert(root.clone()) {
            queue.push_back(root.clone());
        }
    }
    for _ in 0..loaded_files.len() {
        let Some(cur_canon) = queue.pop_front() else {
            break;
        };
        let Some((raw_path, content)) = loaded_files.get(&cur_canon) else {
            continue;
        };
        let tokens = tokenize_firewall_rust_source(content)?;
        let is_crate_root = all_target_roots.contains(&cur_canon);
        let mut idx: usize = 0;
        for _ in 0..tokens.len() {
            if tokens.get(idx).is_none() {
                break;
            }
            if let Some((attr_cursor, _, has_path_attr)) = parse_leading_outer_attrs(&tokens, idx) {
                if let Some((mod_name, next_idx)) = match_external_mod_decl(&tokens, attr_cursor) {
                    if !has_path_attr {
                        for candidate in
                            external_module_candidate_paths(raw_path, is_crate_root, mod_name)
                        {
                            if loaded_files.contains_key(&candidate)
                                && !prod_target_roots.contains(&candidate)
                                && reachable.insert(candidate.clone())
                            {
                                queue.push_back(candidate);
                            }
                        }
                    }
                    idx = next_idx;
                    continue;
                }
                idx = attr_cursor;
                continue;
            }
            if let Some((mod_name, next_idx)) = match_external_mod_decl(&tokens, idx) {
                for candidate in external_module_candidate_paths(raw_path, is_crate_root, mod_name)
                {
                    if loaded_files.contains_key(&candidate)
                        && !prod_target_roots.contains(&candidate)
                        && reachable.insert(candidate.clone())
                    {
                        queue.push_back(candidate);
                    }
                }
                idx = next_idx;
                continue;
            }
            idx += 1;
        }
    }
    Ok(reachable)
}

fn validate_anchor_witness_tokens_outside_test_items(
    tokens: &[RustToken<'_>],
) -> Result<(), String> {
    let mut idx: usize = 0;
    for _ in 0..tokens.len() {
        let Some(tok) = tokens.get(idx) else {
            break;
        };
        if let Some((attr_cursor, has_cfg_test_or_kani, _)) = parse_leading_outer_attrs(tokens, idx)
        {
            if has_cfg_test_or_kani
                && let Some(next_idx) = skip_annotated_rust_item(tokens, attr_cursor)
            {
                idx = next_idx;
                continue;
            }
            idx = attr_cursor;
            continue;
        }
        if let RustToken::Ident {
            text: ANCHOR_WITNESS_CONSTRUCTOR_IDENT,
            ..
        } = tok
        {
            return Err("firewall-unauthorized-anchor-witness-construction".to_owned());
        }
        idx += 1;
    }
    Ok(())
}

fn collect_rust_source_files_in_dir(
    dir: &Path,
    cargo_target_dir: Option<&Path>,
    out: &mut Vec<PathBuf>,
) -> Result<(), String> {
    let entries =
        fs::read_dir(dir).map_err(|_| "unreadable-anchor-witness-source-dir".to_owned())?;
    let mut paths = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|_| "unreadable-anchor-witness-source-dir".to_owned())?;
        let file_type = entry
            .file_type()
            .map_err(|_| "unreadable-anchor-witness-source-dir".to_owned())?;
        let path = entry.path();
        if file_type.is_symlink() {
            return Err("symlink-in-anchor-witness-source-scan".to_owned());
        }
        paths.push((path, file_type));
    }
    paths.sort_by(|(a, _), (b, _)| a.cmp(b));
    for (path, file_type) in paths {
        if file_type.is_dir() {
            if path.file_name().is_some_and(|name| name == ".git") {
                continue;
            }
            if let Some(target_dir) = cargo_target_dir
                && canonical_or_raw_path(&path) == target_dir
            {
                continue;
            }
            collect_rust_source_files_in_dir(&path, cargo_target_dir, out)?;
        } else if file_type.is_file() && classify_rust_source_extension(&path)? {
            out.push(path);
        }
    }
    Ok(())
}

/// Enforce that no workspace crate outside `munio-contracts` and `munio-trust-anchor` invokes
/// `asserted_verified` anchor-witness constructors in production source code across every
/// non-test/non-bench Cargo target (`lib`, `proc-macro`, `bin`, `example`, `custom-build`, and any
/// custom target paths, including targets placed under `tests/` or `benches/`), even when Cargo
/// workspace feature unification enables `munio-contracts/anchor-witness-gate` across the build
/// graph.
///
/// Fails closed if `targets` metadata is missing/empty or if any production target's `src_path`
/// falls outside the inspected package directory set. Exact `#[cfg(test)]` and `#[cfg(kani)]`
/// inline items, external `#[cfg(test)]`/`#[cfg(kani)]` `mod <name>;` files (unless also declared
/// unconditionally or paired with `#[path = ...]`), and pure Cargo `test`/`bench` target trees
/// remain permitted when no production `#[path = ...]` redirection is present in the package.
pub(crate) fn validate_anchor_witness_gate_source_usage(
    cargo_metadata_json: &str,
) -> Result<(), String> {
    let parsed = crate::evidence::parse_json_strict(cargo_metadata_json)
        .map_err(|_| "invalid-cargo-metadata-json".to_owned())?;
    let graph = parse_cargo_metadata_graph(&parsed)?;
    let cargo_target_dir = graph
        .target_directory
        .map(|target| canonical_or_raw_path(&target));
    let mut budget = CustodySealSourceBudget::default_limits();

    for pkg in &graph.packages {
        if !graph.workspace_members.contains(pkg.id)
            || pkg.name == CONTRACTS_CRATE
            || pkg.name == TRUST_ANCHOR_CRATE
        {
            continue;
        }
        let Some(manifest_path) = pkg.manifest_path else {
            return Err("invalid-cargo-metadata-json".to_owned());
        };
        let Some(pkg_dir) = Path::new(manifest_path).parent() else {
            return Err("invalid-cargo-metadata-json".to_owned());
        };
        let Some(targets) = pkg.targets.as_deref() else {
            return Err("missing-package-targets".to_owned());
        };
        if targets.is_empty() {
            return Err("missing-package-targets".to_owned());
        }

        let mut prod_target_roots = BTreeSet::new();
        let mut test_bench_target_roots = BTreeSet::new();
        for target in targets {
            let src_path = Path::new(target.src_path);
            let meta = fs::symlink_metadata(src_path)
                .map_err(|_| "unreadable-anchor-witness-source-dir".to_owned())?;
            if meta.file_type().is_symlink() {
                return Err("symlink-in-anchor-witness-source-scan".to_owned());
            }
            if !meta.file_type().is_file() || !classify_rust_source_extension(src_path)? {
                return Err("unreadable-anchor-witness-source-dir".to_owned());
            }
            let canon = canonical_or_raw_path(src_path);
            if is_test_or_bench_only_target(&target.kind) {
                test_bench_target_roots.insert(canon);
            } else {
                prod_target_roots.insert(canon);
            }
        }

        let mut files = Vec::new();
        collect_rust_source_files_in_dir(pkg_dir, cargo_target_dir.as_deref(), &mut files)?;

        let mut loaded_files: BTreeMap<PathBuf, (PathBuf, String)> = BTreeMap::new();
        for file in files {
            let content = read_custody_seal_source_bounded(&file, &mut budget)?;
            loaded_files.insert(canonical_or_raw_path(&file), (file, content));
        }

        for prod_root in &prod_target_roots {
            if !loaded_files.contains_key(prod_root) {
                return Err("firewall-production-target-outside-scanned-set".to_owned());
            }
        }

        let pure_test_bench_roots: BTreeSet<PathBuf> = test_bench_target_roots
            .difference(&prod_target_roots)
            .cloned()
            .collect();
        let all_target_roots: BTreeSet<PathBuf> = prod_target_roots
            .union(&test_bench_target_roots)
            .cloned()
            .collect();
        let test_bench_reachable = collect_test_bench_reachable_files(
            &pure_test_bench_roots,
            &prod_target_roots,
            &all_target_roots,
            &loaded_files,
        )?;

        let mut cfg_test_targets = BTreeSet::new();
        let mut non_test_targets = BTreeSet::new();
        let mut has_prod_path_attr = false;
        for (canon_path, (raw_path, content)) in &loaded_files {
            if test_bench_reachable.contains(canon_path) {
                continue;
            }
            let tokens = tokenize_firewall_rust_source(content)?;
            collect_external_mod_declarations(
                raw_path,
                all_target_roots.contains(canon_path),
                &tokens,
                &mut cfg_test_targets,
                &mut non_test_targets,
                &mut has_prod_path_attr,
            );
        }

        for (canon_path, (_, content)) in &loaded_files {
            let is_exempt_test_file = !has_prod_path_attr
                && !prod_target_roots.contains(canon_path)
                && !non_test_targets.contains(canon_path)
                && (test_bench_reachable.contains(canon_path)
                    || cfg_test_targets.contains(canon_path));
            if is_exempt_test_file {
                continue;
            }
            let tokens = tokenize_firewall_rust_source(content)?;
            validate_anchor_witness_tokens_outside_test_items(&tokens)?;
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::tests::clean_workspace_metadata;
    use super::*;

    #[test]
    fn contracts_anchor_type_ownership_source_enforces_canonical_contracts_ports_ownership()
    -> Result<(), String> {
        let allowed_consumer = r#"
            // munio_kernel::trust::AnchorAckRecord
            use munio_contracts::ports::{AnchorAckRecord, AnchorAckState, PendingAdvance};
            use munio_kernel::trust::{self, TrustFloor};
            use munio_kernel::trust::TrustFloor as AnchorAckRecordAlias;
            use munio_kernel::trust::Other as AnchorAckRecord;
            use munio_kernel::trust::{Other as PendingAdvance, TrustFloor as Floor};
            pub use munio_contracts::ports::AnchorAckRecord as ReexportedOutsideKernel;
            pub struct AnchorAckRecord;
            pub enum AnchorAckState {}
            pub type PendingAdvance = ();
            fn f(munio_kernel: u8) -> &'static str {
                let _ = munio_kernel;
                let _ = munio_kernel::trust::TrustFloor::new;
                "munio_kernel::trust::AnchorAckRecord"
            }
        "#;
        validate_contracts_anchor_type_ownership_source(allowed_consumer, false)?;

        let allowed_kernel = r#"
            use munio_contracts::ports::{AnchorAckRecord, AnchorAckState, PendingAdvance};
            pub use munio_contracts::ports::FloorCheckpoint;
            pub(crate) use crate::trust::TrustFloor;
            pub fn commit(_p: &PendingAdvance, _a: &AnchorAckState) -> Option<AnchorAckRecord> {
                None
            }
        "#;
        validate_contracts_anchor_type_ownership_source(allowed_kernel, true)?;

        for forbidden_import in [
            "use munio_kernel::trust::AnchorAckRecord;",
            "use munio_kernel::trust::AnchorAckState as Ack;",
            "use munio_kernel::trust::{self, PendingAdvance};",
            "use munio_kernel::{trust::{AnchorAckRecord, TrustFloor}};",
            "use munio_kernel::trust::{Other, PendingAdvance as PA};",
            "fn g() { let _ = munio_kernel::trust::AnchorAckState::Absent; }",
            "use munio_kernel::AnchorAckRecord;",
        ] {
            assert_eq!(
                validate_contracts_anchor_type_ownership_source(forbidden_import, false),
                Err("contracts-owned-anchor-type-import".to_owned()),
                "expected rejection for: {forbidden_import}"
            );
            assert_eq!(
                validate_contracts_anchor_type_ownership_source(forbidden_import, true),
                Err("contracts-owned-anchor-type-import".to_owned()),
                "expected kernel rejection for: {forbidden_import}"
            );
        }

        for forbidden_reexport in [
            "pub use munio_contracts::ports::AnchorAckRecord;",
            "pub(crate) use munio_contracts::ports::{AnchorAckState, PendingAdvance};",
            "pub(in crate::trust) use munio_contracts::ports::PendingAdvance;",
            "pub struct AnchorAckRecord;",
            "pub(super) enum AnchorAckState {}",
            "pub type PendingAdvance = ();",
        ] {
            assert_eq!(
                validate_contracts_anchor_type_ownership_source(forbidden_reexport, true),
                Err("contracts-owned-anchor-type-reexport".to_owned()),
                "expected kernel re-export rejection for: {forbidden_reexport}"
            );
            validate_contracts_anchor_type_ownership_source(forbidden_reexport, false)?;
        }

        // Unclosed paren in malformed `pub(` does not panic or loop infinitely.
        validate_contracts_anchor_type_ownership_source("pub(crate", true)?;
        // Nested parens inside visibility path still detect a following ownership violation.
        assert_eq!(
            validate_contracts_anchor_type_ownership_source(
                "pub(in (crate::trust)) use munio_contracts::ports::AnchorAckRecord;",
                true
            ),
            Err("contracts-owned-anchor-type-reexport".to_owned())
        );
        // Unbalanced closing brace at top-level after `munio_kernel::` terminates cleanly
        // and does not scan past the closing brace into unrelated symbols.
        validate_contracts_anchor_type_ownership_source(
            "fn f() { let _ = munio_kernel::trust } struct AnchorAckRecord;",
            false,
        )?;
        // Top-level comma terminates a non-braced `munio_kernel::` expression.
        validate_contracts_anchor_type_ownership_source(
            "fn f() { call(munio_kernel::trust::TrustFloor, AnchorAckRecord); }",
            false,
        )?;
        // Top-level `as` terminates a non-braced `munio_kernel::` path; alias targets inside
        // braces are ignored while subsequent sibling imports are still checked.
        validate_contracts_anchor_type_ownership_source(
            "use munio_kernel::trust::TrustFloor as AnchorAckRecord;",
            false,
        )?;
        validate_contracts_anchor_type_ownership_source(
            "use munio_kernel::trust::{TrustFloor as AnchorAckRecord, Other};",
            false,
        )?;
        assert_eq!(
            validate_contracts_anchor_type_ownership_source(
                "use munio_kernel::trust::{TrustFloor as LocalAlias, AnchorAckRecord};",
                false
            ),
            Err("contracts-owned-anchor-type-import".to_owned())
        );
        // Closing an inner brace continues scanning outer siblings, while closing the outer
        // brace terminates the braced `munio_kernel::` import cleanly.
        assert_eq!(
            validate_contracts_anchor_type_ownership_source(
                "use munio_kernel::{trust::{TrustFloor}, AnchorAckRecord};",
                false
            ),
            Err("contracts-owned-anchor-type-import".to_owned())
        );
        validate_contracts_anchor_type_ownership_source(
            "use munio_kernel::{TrustFloor} struct AnchorAckRecord;",
            false,
        )?;
        // Non-path punctuation inside nested braced tree still catches later owned symbol.
        assert_eq!(
            validate_contracts_anchor_type_ownership_source(
                "use munio_kernel::{trust::{self; PendingAdvance}};",
                false
            ),
            Err("contracts-owned-anchor-type-import".to_owned())
        );

        Ok(())
    }

    #[test]
    fn contracts_anchor_type_ownership_scans_workspace_and_rejects_violations() -> Result<(), String>
    {
        use crate::policy::test_support::create_private_temp_dir;

        let tmp = create_private_temp_dir("contracts-anchor-ownership")?;
        let root = tmp.path();
        let contracts_dir = root.join("crates/munio-contracts");
        let kernel_dir = root.join("crates/munio-kernel");
        let app_dir = root.join("crates/munio-app");
        let outside_dir = root.join("outside");
        let target_dir = app_dir.join("target_skip");
        let git_dir = app_dir.join(".git");
        fs::create_dir_all(contracts_dir.join("src")).map_err(|e| e.to_string())?;
        fs::create_dir_all(kernel_dir.join("src")).map_err(|e| e.to_string())?;
        fs::create_dir_all(app_dir.join("src")).map_err(|e| e.to_string())?;
        fs::create_dir_all(&outside_dir).map_err(|e| e.to_string())?;
        fs::create_dir_all(&target_dir).map_err(|e| e.to_string())?;
        fs::create_dir_all(&git_dir).map_err(|e| e.to_string())?;

        fs::write(
            contracts_dir.join("src/lib.rs"),
            "pub struct AnchorAckRecord;\npub enum AnchorAckState {}\npub struct PendingAdvance;\n",
        )
        .map_err(|e| e.to_string())?;
        fs::write(
            kernel_dir.join("src/lib.rs"),
            "use munio_contracts::ports::{AnchorAckRecord, AnchorAckState, PendingAdvance};\n",
        )
        .map_err(|e| e.to_string())?;
        fs::write(
            app_dir.join("src/lib.rs"),
            "use munio_contracts::ports::PendingAdvance;\n",
        )
        .map_err(|e| e.to_string())?;
        fs::write(outside_dir.join("ext_lib.rs"), "pub fn external() {}\n")
            .map_err(|e| e.to_string())?;
        fs::write(
            app_dir.join("README.md"),
            "use munio_kernel::trust::AnchorAckRecord;\n",
        )
        .map_err(|e| e.to_string())?;
        fs::write(
            target_dir.join("gen.rs"),
            "use munio_kernel::trust::AnchorAckRecord;\n",
        )
        .map_err(|e| e.to_string())?;
        fs::write(
            git_dir.join("hook.rs"),
            "use munio_kernel::trust::AnchorAckRecord;\n",
        )
        .map_err(|e| e.to_string())?;

        let esc = |p: &Path| p.to_string_lossy().replace('\\', "\\\\");
        let metadata = format!(
            concat!(
                "{{\"workspace_root\":\"{root}\",\"target_directory\":\"{target}\",",
                "\"workspace_members\":[\"munio-contracts#0.1.0\",\"munio-kernel#0.1.0\",\"munio-app#0.1.0\"],",
                "\"packages\":[",
                "{{\"id\":\"munio-contracts#0.1.0\",\"name\":\"munio-contracts\",\"source\":null,\"manifest_path\":\"{contracts}\",\"features\":{{}},\"dependencies\":[],\"targets\":[{{\"kind\":[\"lib\"],\"src_path\":\"{contracts_src}\"}}]}},",
                "{{\"id\":\"munio-kernel#0.1.0\",\"name\":\"munio-kernel\",\"source\":null,\"manifest_path\":\"{kernel}\",\"features\":{{}},\"dependencies\":[],\"targets\":[{{\"kind\":[\"lib\"],\"src_path\":\"{kernel_src}\"}}]}},",
                "{{\"id\":\"munio-app#0.1.0\",\"name\":\"munio-app\",\"source\":null,\"manifest_path\":\"{app}\",\"features\":{{}},\"dependencies\":[],\"targets\":[{{\"kind\":[\"lib\"],\"src_path\":\"{app_src}\"}}]}},",
                "{{\"id\":\"ext#1.0.0\",\"name\":\"ext\",\"source\":\"registry+https://github.com/rust-lang/crates.io-index\",\"features\":{{}},\"dependencies\":[]}}",
                "],\"resolve\":{{\"nodes\":[",
                "{{\"id\":\"munio-contracts#0.1.0\",\"dependencies\":[],\"features\":[]}},",
                "{{\"id\":\"munio-kernel#0.1.0\",\"dependencies\":[],\"features\":[]}},",
                "{{\"id\":\"munio-app#0.1.0\",\"dependencies\":[],\"features\":[]}},",
                "{{\"id\":\"ext#1.0.0\",\"dependencies\":[],\"features\":[]}}",
                "]}}}}"
            ),
            root = esc(root),
            target = esc(&target_dir),
            contracts = esc(&contracts_dir.join("Cargo.toml")),
            contracts_src = esc(&contracts_dir.join("src/lib.rs")),
            kernel = esc(&kernel_dir.join("Cargo.toml")),
            kernel_src = esc(&kernel_dir.join("src/lib.rs")),
            app = esc(&app_dir.join("Cargo.toml")),
            app_src = esc(&app_dir.join("src/lib.rs")),
        );

        validate_contracts_anchor_type_ownership(&metadata)?;

        // Consumer importing kernel path fails closed.
        fs::write(
            app_dir.join("src/lib.rs"),
            "use munio_kernel::trust::AnchorAckRecord;\n",
        )
        .map_err(|e| e.to_string())?;
        assert_eq!(
            validate_contracts_anchor_type_ownership(&metadata),
            Err("contracts-owned-anchor-type-import".to_owned())
        );
        fs::write(
            app_dir.join("src/lib.rs"),
            "use munio_contracts::ports::PendingAdvance;\n",
        )
        .map_err(|e| e.to_string())?;

        // `munio-kernel` re-exporting a canonical anchor type fails closed.
        fs::write(
            kernel_dir.join("src/lib.rs"),
            "pub use munio_contracts::ports::AnchorAckState;\n",
        )
        .map_err(|e| e.to_string())?;
        assert_eq!(
            validate_contracts_anchor_type_ownership(&metadata),
            Err("contracts-owned-anchor-type-reexport".to_owned())
        );
        fs::write(
            kernel_dir.join("src/lib.rs"),
            "use munio_contracts::ports::AnchorAckState;\n",
        )
        .map_err(|e| e.to_string())?;

        // Target root outside the scanned package directory fails closed.
        let outside_meta = metadata.replace(
            &esc(&app_dir.join("src/lib.rs")),
            &esc(&outside_dir.join("ext_lib.rs")),
        );
        assert_eq!(
            validate_contracts_anchor_type_ownership(&outside_meta),
            Err("firewall-target-outside-scanned-set".to_owned())
        );

        // Missing/empty `targets` and missing `manifest_path` or invalid JSON fail closed.
        let empty_targets_meta = metadata.replace(
            &format!(
                "\"targets\":[{{\"kind\":[\"lib\"],\"src_path\":\"{}\"}}]",
                esc(&app_dir.join("src/lib.rs"))
            ),
            "\"targets\":[]",
        );
        // Non-Rust file and directory target `src_path` values fail closed.
        let non_rs_file = app_dir.join("README.txt");
        fs::write(&non_rs_file, "not rust\n").map_err(|e| e.to_string())?;
        let non_rs_target_meta =
            metadata.replace(&esc(&app_dir.join("src/lib.rs")), &esc(&non_rs_file));
        assert_eq!(
            validate_contracts_anchor_type_ownership(&non_rs_target_meta),
            Err("unreadable-contracts-anchor-ownership-source-dir".to_owned())
        );
        let dir_target_meta = metadata.replace(
            &esc(&app_dir.join("src/lib.rs")),
            &esc(&app_dir.join("src")),
        );
        assert_eq!(
            validate_contracts_anchor_type_ownership(&dir_target_meta),
            Err("unreadable-contracts-anchor-ownership-source-dir".to_owned())
        );

        assert_eq!(
            validate_contracts_anchor_type_ownership(&empty_targets_meta),
            Err("missing-package-targets".to_owned())
        );
        assert_eq!(
            validate_contracts_anchor_type_ownership("{bad"),
            Err("invalid-cargo-metadata-json".to_owned())
        );
        assert_eq!(
            validate_contracts_anchor_type_ownership(&clean_workspace_metadata()),
            Err("invalid-cargo-metadata-json".to_owned())
        );

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(
                contracts_dir.join("src/lib.rs"),
                app_dir.join("src/link.rs"),
            )
            .map_err(|e| e.to_string())?;
            assert_eq!(
                validate_contracts_anchor_type_ownership(&metadata),
                Err("symlink-in-contracts-anchor-ownership-scan".to_owned())
            );
        }

        Ok(())
    }

    #[test]
    fn anchor_witness_gate_source_usage_enforces_exact_boundaries() -> Result<(), String> {
        use crate::policy::test_support::create_private_temp_dir;

        // 2. Source-usage scanner: exempts `munio-contracts`, `munio-trust-anchor`, exact
        //    `#[cfg(test)]`/`#[cfg(kani)]` inline items, external `#[cfg(test)] mod tests;`
        //    files, and pure Cargo `test`/`bench` target trees, while covering every production
        //    target `src_path` (including out-of-`src/` `[lib]`, custom `package.build`, and
        //    production targets placed under `tests/`), failing closed on missing targets,
        //    production targets outside the scanned package set, `#[path = ...]` bypasses, and
        //    symlinks.
        assert!(is_test_or_bench_only_target(&["test"]));
        assert!(is_test_or_bench_only_target(&["bench"]));
        assert!(is_test_or_bench_only_target(&["test", "bench"]));
        assert!(!is_test_or_bench_only_target(&[]));
        assert!(!is_test_or_bench_only_target(&["lib"]));
        assert!(!is_test_or_bench_only_target(&["proc-macro"]));
        assert!(!is_test_or_bench_only_target(&["bin"]));
        assert!(!is_test_or_bench_only_target(&["example"]));
        assert!(!is_test_or_bench_only_target(&["custom-build"]));
        assert!(!is_test_or_bench_only_target(&["lib", "test"]));

        let tmp = create_private_temp_dir("anchor-witness-source-usage")?;
        let root = tmp.path();
        let contracts_dir = root.join("crates/munio-contracts");
        let anchor_dir = root.join("crates/munio-trust-anchor");
        let store_dir = root.join("crates/munio-store-local");
        let app_dir = root.join("crates/munio-app");
        let custom_dir = root.join("crates/munio-custom");
        let outside_dir = root.join("outside");
        fs::create_dir_all(contracts_dir.join("src")).map_err(|e| e.to_string())?;
        fs::create_dir_all(anchor_dir.join("src")).map_err(|e| e.to_string())?;
        fs::create_dir_all(store_dir.join("src/floor_store")).map_err(|e| e.to_string())?;
        fs::create_dir_all(store_dir.join("tests")).map_err(|e| e.to_string())?;
        fs::create_dir_all(app_dir.join("src/sub")).map_err(|e| e.to_string())?;
        fs::create_dir_all(app_dir.join(".git")).map_err(|e| e.to_string())?;
        fs::create_dir_all(custom_dir.join("alt")).map_err(|e| e.to_string())?;
        fs::create_dir_all(custom_dir.join("scripts")).map_err(|e| e.to_string())?;
        fs::create_dir_all(custom_dir.join("tests")).map_err(|e| e.to_string())?;
        fs::create_dir_all(&outside_dir).map_err(|e| e.to_string())?;

        fs::write(
            contracts_dir.join("src/lib.rs"),
            "pub fn asserted_verified() {}\n",
        )
        .map_err(|e| e.to_string())?;
        fs::write(
            anchor_dir.join("src/lib.rs"),
            "pub fn mint() { munio_contracts::ports::AnchorAckRecord::asserted_verified(); }\n",
        )
        .map_err(|e| e.to_string())?;
        fs::write(store_dir.join("src/lib.rs"), "mod floor_store;\n").map_err(|e| e.to_string())?;
        fs::write(
            store_dir.join("src/floor_store/mod.rs"),
            "const BEFORE_MOD: usize = 0;\n#[cfg(test)]\nmod tests;\n",
        )
        .map_err(|e| e.to_string())?;
        fs::write(
            store_dir.join("src/floor_store/tests.rs"),
            "fn ok_in_external_test_mod() { AnchorAckRecord::asserted_verified(); }\n",
        )
        .map_err(|e| e.to_string())?;
        fs::write(
            store_dir.join("tests/app_integration.rs"),
            "#[allow(dead_code)]\nmod common;\nfn integ() { AnchorAckRecord::asserted_verified(); }\n",
        )
        .map_err(|e| e.to_string())?;
        fs::write(
            store_dir.join("tests/common.rs"),
            "pub fn helper() { AnchorAckState::asserted_verified(); }\n",
        )
        .map_err(|e| e.to_string())?;
        fs::write(
            app_dir.join("src/lib.rs"),
            concat!(
                "// asserted_verified in comment is ignored\n",
                "pub const DOC: &str = \"asserted_verified\";\n",
                "pub mod sub;\n",
                "#[cfg(test)]\n",
                "mod tests {\n",
                "    fn ok() { AnchorAckRecord::asserted_verified(); }\n",
                "}\n",
                "#[cfg(kani)]\n",
                "fn proof() { AnchorAckState::asserted_verified(); }\n",
                "#[cfg(test)]\n",
                "const TEST_CONST: usize = 1;\n",
            ),
        )
        .map_err(|e| e.to_string())?;
        fs::write(
            app_dir.join("src/sub/mod.rs"),
            "#[cfg(kani)]\npub(crate) mod kani_mod;\n",
        )
        .map_err(|e| e.to_string())?;
        fs::write(
            app_dir.join("src/sub/kani_mod.rs"),
            "fn proof_ext() { PendingAdvance::asserted_verified(); }\n",
        )
        .map_err(|e| e.to_string())?;
        fs::write(app_dir.join("build.rs"), "fn main() {}\n").map_err(|e| e.to_string())?;
        fs::write(
            app_dir.join(".git/ignored.rs"),
            "fn ignored() { AnchorAckRecord::asserted_verified(); }\n",
        )
        .map_err(|e| e.to_string())?;
        fs::write(
            custom_dir.join("alt/custom_lib.rs"),
            "mod helper;\npub fn ok() {}\n",
        )
        .map_err(|e| e.to_string())?;
        fs::write(custom_dir.join("alt/helper.rs"), "pub fn helper_ok() {}\n")
            .map_err(|e| e.to_string())?;
        fs::write(custom_dir.join("scripts/custom_build.rs"), "fn main() {}\n")
            .map_err(|e| e.to_string())?;
        fs::write(custom_dir.join("tests/prod_example.rs"), "fn main() {}\n")
            .map_err(|e| e.to_string())?;
        fs::write(outside_dir.join("escaped.rs"), "pub fn escaped() {}\n")
            .map_err(|e| e.to_string())?;

        let esc = |p: &Path| p.to_string_lossy().replace('\\', "\\\\");
        let metadata = format!(
            concat!(
                "{{\"workspace_root\":\"{root}\",",
                "\"workspace_members\":[\"munio-contracts#0.1.0\",\"munio-trust-anchor#0.1.0\",\"munio-store-local#0.1.0\",\"munio-app#0.1.0\",\"munio-custom#0.1.0\"],",
                "\"packages\":[",
                "{{\"id\":\"munio-contracts#0.1.0\",\"name\":\"munio-contracts\",\"source\":null,\"manifest_path\":\"{contracts}\",\"features\":{{}},\"dependencies\":[],\"targets\":[{{\"kind\":[\"lib\"],\"src_path\":\"{contracts_src}\"}}]}},",
                "{{\"id\":\"munio-trust-anchor#0.1.0\",\"name\":\"munio-trust-anchor\",\"source\":null,\"manifest_path\":\"{anchor}\",\"features\":{{}},\"dependencies\":[],\"targets\":[{{\"kind\":[\"lib\"],\"src_path\":\"{anchor_src}\"}}]}},",
                "{{\"id\":\"munio-store-local#0.1.0\",\"name\":\"munio-store-local\",\"source\":null,\"manifest_path\":\"{store}\",\"features\":{{}},\"dependencies\":[],\"targets\":[{{\"kind\":[\"lib\"],\"src_path\":\"{store_src}\"}},{{\"kind\":[\"test\"],\"src_path\":\"{store_test}\"}}]}},",
                "{{\"id\":\"munio-app#0.1.0\",\"name\":\"munio-app\",\"source\":null,\"manifest_path\":\"{app}\",\"features\":{{}},\"dependencies\":[],\"targets\":[{{\"kind\":[\"lib\"],\"src_path\":\"{app_src}\"}},{{\"kind\":[\"custom-build\"],\"src_path\":\"{app_build}\"}}]}},",
                "{{\"id\":\"munio-custom#0.1.0\",\"name\":\"munio-custom\",\"source\":null,\"manifest_path\":\"{custom}\",\"features\":{{}},\"dependencies\":[],\"targets\":[{{\"kind\":[\"lib\"],\"src_path\":\"{custom_lib}\"}},{{\"kind\":[\"custom-build\"],\"src_path\":\"{custom_build}\"}},{{\"kind\":[\"example\"],\"src_path\":\"{custom_example}\"}}]}}",
                "],\"resolve\":{{\"nodes\":[",
                "{{\"id\":\"munio-contracts#0.1.0\",\"dependencies\":[],\"features\":[]}},",
                "{{\"id\":\"munio-trust-anchor#0.1.0\",\"dependencies\":[],\"features\":[]}},",
                "{{\"id\":\"munio-store-local#0.1.0\",\"dependencies\":[],\"features\":[]}},",
                "{{\"id\":\"munio-app#0.1.0\",\"dependencies\":[],\"features\":[]}},",
                "{{\"id\":\"munio-custom#0.1.0\",\"dependencies\":[],\"features\":[]}}",
                "]}}}}"
            ),
            root = esc(root),
            contracts = esc(&contracts_dir.join("Cargo.toml")),
            contracts_src = esc(&contracts_dir.join("src/lib.rs")),
            anchor = esc(&anchor_dir.join("Cargo.toml")),
            anchor_src = esc(&anchor_dir.join("src/lib.rs")),
            store = esc(&store_dir.join("Cargo.toml")),
            store_src = esc(&store_dir.join("src/lib.rs")),
            store_test = esc(&store_dir.join("tests/app_integration.rs")),
            app = esc(&app_dir.join("Cargo.toml")),
            app_src = esc(&app_dir.join("src/lib.rs")),
            app_build = esc(&app_dir.join("build.rs")),
            custom = esc(&custom_dir.join("Cargo.toml")),
            custom_lib = esc(&custom_dir.join("alt/custom_lib.rs")),
            custom_build = esc(&custom_dir.join("scripts/custom_build.rs")),
            custom_example = esc(&custom_dir.join("tests/prod_example.rs")),
        );

        validate_anchor_witness_gate_source_usage(&metadata)?;

        // Production call in `munio-app` (`src/lib.rs` control) fails closed across all
        // witness-gated constructors (ack, restore-anchor, and reconcile-anchor reads).
        let clean_app_lib =
            fs::read_to_string(app_dir.join("src/lib.rs")).map_err(|e| e.to_string())?;
        for bad_snippet in [
            "pub fn forge() { AnchorAckRecord::asserted_verified(); }\n",
            "pub fn forge_restore() { AssertedRestoreAnchorRead::asserted_verified(); }\n",
            "pub fn forge_reconcile() { AssertedReconcileAnchorRead::asserted_verified(); }\n",
            "pub fn forge_raw() { AnchorAckRecord::r#asserted_verified(); }\n",
            "#[cfg(any(test, unix))]\nfn sneaky() { AnchorAckRecord::asserted_verified(); }\n",
        ] {
            fs::write(app_dir.join("src/lib.rs"), bad_snippet).map_err(|e| e.to_string())?;
            assert_eq!(
                validate_anchor_witness_gate_source_usage(&metadata),
                Err("firewall-unauthorized-anchor-witness-construction".to_owned()),
                "expected rejection for: {bad_snippet}"
            );
        }
        fs::write(app_dir.join("src/lib.rs"), &clean_app_lib).map_err(|e| e.to_string())?;

        // Out-of-`src/` library root (`alt/custom_lib.rs`) and its submodule (`alt/helper.rs`)
        // fail closed.
        fs::write(
            custom_dir.join("alt/custom_lib.rs"),
            "mod helper;\npub fn forge() { AnchorAckRecord::asserted_verified(); }\n",
        )
        .map_err(|e| e.to_string())?;
        assert_eq!(
            validate_anchor_witness_gate_source_usage(&metadata),
            Err("firewall-unauthorized-anchor-witness-construction".to_owned())
        );
        fs::write(
            custom_dir.join("alt/custom_lib.rs"),
            "mod helper;\npub fn ok() {}\n",
        )
        .map_err(|e| e.to_string())?;
        fs::write(
            custom_dir.join("alt/helper.rs"),
            "pub fn forge() { AnchorAckState::asserted_verified(); }\n",
        )
        .map_err(|e| e.to_string())?;
        assert_eq!(
            validate_anchor_witness_gate_source_usage(&metadata),
            Err("firewall-unauthorized-anchor-witness-construction".to_owned())
        );
        fs::write(custom_dir.join("alt/helper.rs"), "pub fn helper_ok() {}\n")
            .map_err(|e| e.to_string())?;

        // Custom `package.build` path (`scripts/custom_build.rs`) and `build.rs` fail closed.
        fs::write(
            custom_dir.join("scripts/custom_build.rs"),
            "fn main() { let _ = AnchorAckRecord::asserted_verified; }\n",
        )
        .map_err(|e| e.to_string())?;
        assert_eq!(
            validate_anchor_witness_gate_source_usage(&metadata),
            Err("firewall-unauthorized-anchor-witness-construction".to_owned())
        );
        fs::write(custom_dir.join("scripts/custom_build.rs"), "fn main() {}\n")
            .map_err(|e| e.to_string())?;

        fs::write(
            app_dir.join("build.rs"),
            "fn main() { let _ = asserted_verified; }\n",
        )
        .map_err(|e| e.to_string())?;
        assert_eq!(
            validate_anchor_witness_gate_source_usage(&metadata),
            Err("firewall-unauthorized-anchor-witness-construction".to_owned())
        );
        fs::write(app_dir.join("build.rs"), "fn main() {}\n").map_err(|e| e.to_string())?;

        // Production target placed beneath `tests/` (`tests/prod_example.rs`) remains covered.
        fs::write(
            custom_dir.join("tests/prod_example.rs"),
            "fn main() { AnchorAckRecord::asserted_verified(); }\n",
        )
        .map_err(|e| e.to_string())?;
        assert_eq!(
            validate_anchor_witness_gate_source_usage(&metadata),
            Err("firewall-unauthorized-anchor-witness-construction".to_owned())
        );
        fs::write(custom_dir.join("tests/prod_example.rs"), "fn main() {}\n")
            .map_err(|e| e.to_string())?;

        // Production `#[path = ...]` invalidates test-target exemptions in the package.
        fs::write(
            store_dir.join("src/lib.rs"),
            "mod floor_store;\n#[path = \"../tests/app_integration.rs\"]\nmod sneaky;\n",
        )
        .map_err(|e| e.to_string())?;
        assert_eq!(
            validate_anchor_witness_gate_source_usage(&metadata),
            Err("firewall-unauthorized-anchor-witness-construction".to_owned())
        );
        fs::write(store_dir.join("src/lib.rs"), "mod floor_store;\n").map_err(|e| e.to_string())?;

        // Dual declaration (`mod tests;` + `#[cfg(test)] mod tests;`) fails closed.
        fs::write(
            store_dir.join("src/floor_store/mod.rs"),
            "mod tests;\n#[cfg(test)]\nmod tests;\n",
        )
        .map_err(|e| e.to_string())?;
        assert_eq!(
            validate_anchor_witness_gate_source_usage(&metadata),
            Err("firewall-unauthorized-anchor-witness-construction".to_owned())
        );

        // `#[path = ...]` bypass on `#[cfg(test)] mod tests;` fails closed.
        fs::write(
            store_dir.join("src/floor_store/mod.rs"),
            "#[cfg(test)]\n#[path = \"tests.rs\"]\nmod tests;\n",
        )
        .map_err(|e| e.to_string())?;
        assert_eq!(
            validate_anchor_witness_gate_source_usage(&metadata),
            Err("firewall-unauthorized-anchor-witness-construction".to_owned())
        );
        fs::write(
            store_dir.join("src/floor_store/mod.rs"),
            "const BEFORE_MOD: usize = 0;\n#[cfg(test)]\nmod tests;\n",
        )
        .map_err(|e| e.to_string())?;

        // Production target falling outside the scanned package directory fails closed.
        let outside_prod_meta = metadata.replace(
            &esc(&custom_dir.join("alt/custom_lib.rs")),
            &esc(&outside_dir.join("escaped.rs")),
        );
        assert_eq!(
            validate_anchor_witness_gate_source_usage(&outside_prod_meta),
            Err("firewall-production-target-outside-scanned-set".to_owned())
        );

        // Non-Rust file and directory target `src_path` values fail closed.
        let non_rs_target = app_dir.join("README.txt");
        fs::write(&non_rs_target, "not rust\n").map_err(|e| e.to_string())?;
        let non_rs_target_meta =
            metadata.replace(&esc(&app_dir.join("src/lib.rs")), &esc(&non_rs_target));
        assert_eq!(
            validate_anchor_witness_gate_source_usage(&non_rs_target_meta),
            Err("unreadable-anchor-witness-source-dir".to_owned())
        );
        let dir_target_meta = metadata.replace(
            &esc(&app_dir.join("src/lib.rs")),
            &esc(&app_dir.join("src")),
        );
        assert_eq!(
            validate_anchor_witness_gate_source_usage(&dir_target_meta),
            Err("unreadable-anchor-witness-source-dir".to_owned())
        );

        // Direct unit coverage of `collect_test_bench_reachable_files`: skips leading tokens,
        // includes existing non-production external submodules, ignores missing files, and never
        // pulls production target roots into the test-only reachable set.
        let reach_tmp = create_private_temp_dir("anchor-witness-test-reach")?;
        let reach_root = reach_tmp.path().join("tests");
        fs::create_dir_all(&reach_root).map_err(|e| e.to_string())?;
        let suite_raw = reach_root.join("suite.rs");
        let helper_raw = reach_root.join("helper.rs");
        let prod_raw = reach_root.join("prod_root.rs");
        let suite_src = "const LEAD: usize = 1;\nmod helper;\nmod missing;\nmod prod_root;\n";
        let helper_src = "pub fn ok() {}\n";
        let prod_src = "pub fn prod() {}\n";
        fs::write(&suite_raw, suite_src).map_err(|e| e.to_string())?;
        fs::write(&helper_raw, helper_src).map_err(|e| e.to_string())?;
        fs::write(&prod_raw, prod_src).map_err(|e| e.to_string())?;
        let suite_canon = canonical_or_raw_path(&suite_raw);
        let helper_canon = canonical_or_raw_path(&helper_raw);
        let prod_canon = canonical_or_raw_path(&prod_raw);
        let pure_roots = BTreeSet::from([suite_canon.clone()]);
        let prod_roots = BTreeSet::from([prod_canon.clone()]);
        let all_roots = BTreeSet::from([suite_canon.clone(), prod_canon.clone()]);
        let loaded = BTreeMap::from([
            (suite_canon.clone(), (suite_raw, suite_src.to_owned())),
            (helper_canon.clone(), (helper_raw, helper_src.to_owned())),
            (prod_canon, (prod_raw, prod_src.to_owned())),
        ]);
        let reachable =
            collect_test_bench_reachable_files(&pure_roots, &prod_roots, &all_roots, &loaded)?;
        assert_eq!(reachable, BTreeSet::from([suite_canon, helper_canon]));

        // Missing or empty `targets`, invalid JSON, and missing `manifest_path` fail closed.
        let empty_targets_meta = metadata.replace(
            &format!(
                "\"targets\":[{{\"kind\":[\"lib\"],\"src_path\":\"{}\"}},{{\"kind\":[\"custom-build\"],\"src_path\":\"{}\"}}]",
                esc(&app_dir.join("src/lib.rs")),
                esc(&app_dir.join("build.rs"))
            ),
            "\"targets\":[]",
        );
        assert_eq!(
            validate_anchor_witness_gate_source_usage(&empty_targets_meta),
            Err("missing-package-targets".to_owned())
        );
        assert_eq!(
            validate_anchor_witness_gate_source_usage("{bad"),
            Err("invalid-cargo-metadata-json".to_owned())
        );
        assert_eq!(
            validate_anchor_witness_gate_source_usage(&clean_workspace_metadata()),
            Err("invalid-cargo-metadata-json".to_owned())
        );

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(
                contracts_dir.join("src/lib.rs"),
                app_dir.join("src/link.rs"),
            )
            .map_err(|e| e.to_string())?;
            assert_eq!(
                validate_anchor_witness_gate_source_usage(&metadata),
                Err("symlink-in-anchor-witness-source-scan".to_owned())
            );
        }

        // 3. Direct unit coverage of anchor-witness token scanner and source-file walker helpers.
        let vis_nested = tokenize_firewall_rust_source("pub(in (crate)) unsafe mod x;")?;
        assert_eq!(skip_optional_visibility_and_unsafe(&vis_nested, 0), 8);
        assert_eq!(match_external_mod_decl(&vis_nested, 0), Some(("x", 11)));
        let vis_unsafe_only = tokenize_firewall_rust_source("unsafe mod y;")?;
        assert_eq!(skip_optional_visibility_and_unsafe(&vis_unsafe_only, 0), 1);
        assert_eq!(match_external_mod_decl(&vis_unsafe_only, 0), Some(("y", 4)));
        let vis_unclosed = tokenize_firewall_rust_source("pub(crate")?;
        assert_eq!(skip_optional_visibility_and_unsafe(&vis_unclosed, 0), 3);

        // `parse_leading_outer_attrs` at offset > 2 distinguishes `+ 1`/`+ 2` from `*`/`-`,
        // rejects `#![inner]` and standalone `[...]`, and handles unclosed outer attributes.
        let attr_src =
            tokenize_firewall_rust_source("fn a() {} #[cfg(test)] #[path = \"p.rs\"] mod t;")?;
        assert_eq!(parse_leading_outer_attrs(&attr_src, 0), None);
        assert_eq!(
            parse_leading_outer_attrs(&attr_src, 6),
            Some((attr_src.len() - 3, true, true))
        );
        let inner_and_brackets =
            tokenize_firewall_rust_source("fn a() {} #![allow(dead_code)] [1, 2] #[unclosed")?;
        assert_eq!(inner_and_brackets.get(6), Some(&RustToken::Punct('#')));
        assert_eq!(inner_and_brackets.get(14), Some(&RustToken::Punct('[')));
        assert_eq!(inner_and_brackets.get(19), Some(&RustToken::Punct('#')));
        assert_eq!(parse_leading_outer_attrs(&inner_and_brackets, 6), None);
        assert_eq!(parse_leading_outer_attrs(&inner_and_brackets, 14), None);
        assert_eq!(parse_leading_outer_attrs(&inner_and_brackets, 19), None);

        // `skip_annotated_rust_item` exercises nested `()`, `[]`, `{}`, `;` inside delimiters,
        // `}` inside `()`/`[]`, depth-0 `;`, stray `}`, and unclosed items.
        let complex_fn = tokenize_firewall_rust_source(
            "let lead = 0; fn g(x: fn() { let a = [1; 2]; }) -> [u8; { 1 }] { let _ = { (1); }; } fn after() {}",
        )?;
        let fn_g_idx = complex_fn
            .iter()
            .position(|t| matches!(t, RustToken::Ident { text: "fn", .. }))
            .ok_or_else(|| "missing fn g".to_owned())?;
        let fn_after_idx = complex_fn
            .iter()
            .rposition(|t| matches!(t, RustToken::Ident { text: "fn", .. }))
            .ok_or_else(|| "missing fn after".to_owned())?;
        assert_eq!(
            skip_annotated_rust_item(&complex_fn, fn_g_idx),
            Some(fn_after_idx)
        );
        let paren_semi =
            tokenize_firewall_rust_source("let lead = 0; const X: (u8; 1) = (0); fn after() {}")?;
        let const_idx = paren_semi
            .iter()
            .position(|t| matches!(t, RustToken::Ident { text: "const", .. }))
            .ok_or_else(|| "missing const".to_owned())?;
        let after_const_idx = paren_semi
            .iter()
            .position(|t| matches!(t, RustToken::Ident { text: "fn", .. }))
            .ok_or_else(|| "missing fn after const".to_owned())?;
        assert_eq!(
            skip_annotated_rust_item(&paren_semi, const_idx),
            Some(after_const_idx)
        );
        let bracket_semi =
            tokenize_firewall_rust_source("const Y: [u8; 1] = [0; 1]; fn tail() {}")?;
        let tail_idx = bracket_semi
            .iter()
            .position(|t| matches!(t, RustToken::Ident { text: "fn", .. }))
            .ok_or_else(|| "missing fn tail".to_owned())?;
        assert_eq!(skip_annotated_rust_item(&bracket_semi, 0), Some(tail_idx));
        let stray_brace = tokenize_firewall_rust_source("} fn after() {}")?;
        assert_eq!(skip_annotated_rust_item(&stray_brace, 0), None);
        let unclosed_item = tokenize_firewall_rust_source("fn open() { let x = 1;")?;
        assert_eq!(skip_annotated_rust_item(&unclosed_item, 0), None);

        // `collect_rust_source_files_in_dir` skips `cargo_target_dir` and non-Rust regular files
        // while keeping sibling Rust source files.
        let scan_tmp = create_private_temp_dir("anchor-witness-dir-walk")?;
        let scan_root = scan_tmp.path();
        fs::create_dir_all(scan_root.join("target")).map_err(|e| e.to_string())?;
        fs::create_dir_all(scan_root.join("nested")).map_err(|e| e.to_string())?;
        fs::write(scan_root.join("target/ignored.rs"), "fn ignored() {}\n")
            .map_err(|e| e.to_string())?;
        fs::write(scan_root.join("nested/kept.rs"), "fn kept() {}\n").map_err(|e| e.to_string())?;
        fs::write(scan_root.join("README.md"), "# not rust\n").map_err(|e| e.to_string())?;
        let mut walked = Vec::new();
        let target_canon = canonical_or_raw_path(&scan_root.join("target"));
        collect_rust_source_files_in_dir(scan_root, Some(&target_canon), &mut walked)?;
        assert_eq!(walked, vec![scan_root.join("nested/kept.rs")]);

        Ok(())
    }
}
