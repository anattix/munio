//! Canonical license text and deterministic `NOTICE` governance enforcement.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use crate::evidence::{JsonValue, parse_json_strict, strip_toml_comment};
use crate::hygiene::{try_sha256_hex, unquote_toml_string};

use super::{extract_toml_array, find_unquoted_close_bracket, read_text};

/// Exact byte length of the canonical Apache-2.0 `LICENSE` text (201 LF-terminated lines,
/// verbatim appendix, without leading blank line).
pub(crate) const CANONICAL_APACHE_2_LICENSE_LEN: usize = 11_357;

/// Lowercase SHA-256 hex digest of the canonical 11,357-byte Apache-2.0 `LICENSE` text.
pub(crate) const CANONICAL_APACHE_2_LICENSE_SHA256: &str =
    "c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4";

const REQUIRED_WORKSPACE_LICENSE: &str = "Apache-2.0";

const NOTICE_HEADER: &str = "\
Munio\n\
Copyright 2026 Anattix (Romain Wager)\n\
\n\
This product includes software developed at Anattix (https://github.com/anattix/munio).\n\
Licensed under the Apache License, Version 2.0 (the \"License\").\n";

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct ExternalPackageKey {
    pub(crate) name: String,
    pub(crate) version: String,
    pub(crate) source: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MetadataLicenseSnapshot {
    pub(crate) workspace_member_licenses: BTreeMap<String, Option<String>>,
    pub(crate) workspace_member_license_files: BTreeMap<String, Option<String>>,
    pub(crate) external_licenses: BTreeMap<ExternalPackageKey, String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LegalRecord {
    pub(crate) id: String,
    pub(crate) subject: String,
    pub(crate) status: String,
    pub(crate) owner: String,
    pub(crate) scope: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BundledNotice {
    pub(crate) record_id: String,
    pub(crate) title: String,
    pub(crate) source: String,
    pub(crate) files: Vec<String>,
    pub(crate) license: String,
    pub(crate) upstream_notice_sha256: String,
    pub(crate) upstream_notice_lines: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LegalRegister {
    pub(crate) records: Vec<LegalRecord>,
    pub(crate) bundled_notices: Vec<BundledNotice>,
}

fn is_safe_relative_repo_path(raw: &str) -> bool {
    if raw.is_empty() || raw.contains('\\') || raw.bytes().any(|b| b.is_ascii_control()) {
        return false;
    }
    let mut saw_segment = false;
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return false;
        }
        saw_segment = true;
    }
    saw_segment
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TextAttrState {
    Unspecified,
    Set,
    Unset,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EolAttrState {
    Unspecified,
    Lf,
    Other,
}

fn match_char_class(pat: &[u8], ch: u8) -> Result<(bool, &[u8]), ()> {
    let rest = pat.strip_prefix(b"[").ok_or(())?;
    let (negated, mut rest) = match rest.split_first() {
        Some((b'!' | b'^', tail)) => (true, tail),
        _ => (false, rest),
    };
    let mut matched = false;
    let mut saw_item = false;
    while let Some((&cur, after_cur)) = rest.split_first() {
        if cur == b']' && saw_item {
            return Ok((matched != negated, after_cur));
        }
        let (start, after_start) = if cur == b'\\' {
            let (&esc, tail) = after_cur.split_first().ok_or(())?;
            (esc, tail)
        } else {
            (cur, after_cur)
        };
        saw_item = true;
        if let Some(after_dash) = after_start.strip_prefix(b"-")
            && let Some((&raw_end, after_end)) = after_dash.split_first()
            && raw_end != b']'
        {
            let (end, next_rest) = if raw_end == b'\\' {
                let (&esc, tail) = after_end.split_first().ok_or(())?;
                (esc, tail)
            } else {
                (raw_end, after_end)
            };
            if start <= ch && ch <= end {
                matched = true;
            }
            rest = next_rest;
        } else {
            if ch == start {
                matched = true;
            }
            rest = after_start;
        }
    }
    Err(())
}

fn glob_match_root_bytes(pat: &[u8], name: &[u8]) -> Result<bool, ()> {
    let Some((&first_pat, pat_tail)) = pat.split_first() else {
        return Ok(name.is_empty());
    };
    match first_pat {
        b'*' => {
            let mut rest = pat_tail;
            while let Some(after_star) = rest.strip_prefix(b"*") {
                rest = after_star;
            }
            for split in 0..=name.len() {
                if glob_match_root_bytes(rest, &name[split..])? {
                    return Ok(true);
                }
            }
            Ok(false)
        }
        b'?' => {
            let Some((_, tail)) = name.split_first() else {
                return Ok(false);
            };
            glob_match_root_bytes(&pat[1..], tail)
        }
        b'\\' => {
            let Some(&escaped) = pat.get(1) else {
                return Err(());
            };
            let Some((&first, tail)) = name.split_first() else {
                return Ok(false);
            };
            if first != escaped {
                return Ok(false);
            }
            glob_match_root_bytes(&pat[2..], tail)
        }
        b'[' => {
            let Some((&first, tail)) = name.split_first() else {
                // Validate bracket termination even when name is already exhausted.
                let _ = match_char_class(pat, 0)?;
                return Ok(false);
            };
            let (class_matched, rest_pat) = match_char_class(pat, first)?;
            if !class_matched {
                return Ok(false);
            }
            glob_match_root_bytes(rest_pat, tail)
        }
        literal => {
            let Some((&first, tail)) = name.split_first() else {
                return Ok(false);
            };
            if first != literal {
                return Ok(false);
            }
            glob_match_root_bytes(&pat[1..], tail)
        }
    }
}

fn gitattributes_pattern_matches_root_filename(pattern: &str, filename: &str) -> Result<bool, ()> {
    if pattern.starts_with("[attr]") || pattern.starts_with('!') || pattern.starts_with('"') {
        return Err(());
    }
    let mut pat = pattern.strip_prefix('/').unwrap_or(pattern);
    while let Some(rest) = pat.strip_prefix("**/") {
        pat = rest;
    }
    if pat.is_empty() || pat.contains('/') {
        return Ok(false);
    }
    glob_match_root_bytes(pat.as_bytes(), filename.as_bytes())
}

fn apply_gitattributes_tokens(
    tokens: std::str::SplitAsciiWhitespace<'_>,
    text_state: &mut TextAttrState,
    eol_state: &mut EolAttrState,
) {
    for tok in tokens {
        match tok {
            "text" => *text_state = TextAttrState::Set,
            "-text" | "binary" => *text_state = TextAttrState::Unset,
            "!text" => *text_state = TextAttrState::Unspecified,
            t if t.starts_with("text=") => *text_state = TextAttrState::Other,
            "eol=lf" => *eol_state = EolAttrState::Lf,
            "!eol" => *eol_state = EolAttrState::Unspecified,
            "-eol" | "eol" => *eol_state = EolAttrState::Other,
            t if t.starts_with("eol=") => *eol_state = EolAttrState::Other,
            _ => {}
        }
    }
}

fn validate_gitattributes_lf_rule(gitattributes: &str, filename: &str) -> bool {
    if gitattributes.contains('\r') {
        return false;
    }
    let mut text_state = TextAttrState::Unspecified;
    let mut eol_state = EolAttrState::Unspecified;
    for raw_line in gitattributes.split('\n') {
        let trimmed = raw_line.trim();
        let mut tokens = trimmed.split_ascii_whitespace();
        let Some(pattern) = tokens.next() else {
            continue;
        };
        if pattern.starts_with('#') {
            continue;
        }
        let Ok(matches) = gitattributes_pattern_matches_root_filename(pattern, filename) else {
            return false;
        };
        if matches {
            apply_gitattributes_tokens(tokens, &mut text_state, &mut eol_state);
        }
    }
    text_state == TextAttrState::Set && eol_state == EolAttrState::Lf
}

fn parse_toml_basic_string(raw: &str, err_code: &str) -> Result<String, String> {
    let inner = raw
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .ok_or_else(|| err_code.to_owned())?;
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some('t') => out.push('\t'),
                _ => return Err(err_code.to_owned()),
            }
        } else if ch == '"' || ch == '\r' || ch == '\n' {
            return Err(err_code.to_owned());
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

fn parse_strict_toml_string_array(array_body: &str, err_code: &str) -> Result<Vec<String>, String> {
    let mut items = Vec::new();
    let mut rest = array_body;
    let mut expect_item_or_end = true;

    loop {
        rest = rest.trim_start_matches([' ', '\t', '\n', '\r']);
        if rest.is_empty() {
            break;
        }
        if !expect_item_or_end {
            let Some(after_comma) = rest.strip_prefix(',') else {
                return Err(err_code.to_owned());
            };
            rest = after_comma;
            expect_item_or_end = true;
            continue;
        }
        if !rest.starts_with('"') {
            return Err(err_code.to_owned());
        }
        let mut escaped = false;
        let mut end_idx = None;
        for (offset, ch) in rest.char_indices().skip(1) {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                end_idx = Some(offset + 1);
                break;
            }
        }
        let Some(end) = end_idx else {
            return Err(err_code.to_owned());
        };
        let (raw_literal, tail) = rest.split_at(end);
        items.push(parse_toml_basic_string(raw_literal, err_code)?);
        rest = tail;
        expect_item_or_end = false;
    }

    Ok(items)
}

fn validate_root_cargo_license_declaration(root_cargo_toml: &str) -> Result<(), String> {
    let mut section = "";
    let mut saw_workspace_package = false;
    let mut saw_license = false;

    for raw_line in root_cargo_toml.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line.trim_matches(|c| c == '[' || c == ']').trim();
            if section == "workspace.package" {
                if saw_workspace_package {
                    return Err("license-text-drift".to_owned());
                }
                saw_workspace_package = true;
            }
            continue;
        }
        let Some((lhs, rhs)) = line.split_once('=') else {
            continue;
        };
        let key = lhs.trim();
        let value = rhs.trim();
        if section == "workspace" && matches!(key, "package.license" | "package.license-file") {
            return Err("license-text-drift".to_owned());
        }
        if section == "workspace.package" {
            if key == "license" {
                if saw_license {
                    return Err("license-text-drift".to_owned());
                }
                let parsed =
                    unquote_toml_string(value).ok_or_else(|| "license-text-drift".to_owned())?;
                if parsed != REQUIRED_WORKSPACE_LICENSE {
                    return Err("license-text-drift".to_owned());
                }
                saw_license = true;
            } else if key == "license-file" {
                return Err("license-text-drift".to_owned());
            }
        }
    }

    if saw_license {
        Ok(())
    } else {
        Err("license-text-drift".to_owned())
    }
}

fn parse_workspace_members(root_cargo_toml: &str) -> Result<Vec<String>, String> {
    let Some(array_body) = extract_toml_array(root_cargo_toml, "workspace", "members")
        .map_err(|_| "license-text-drift".to_owned())?
    else {
        return Err("license-text-drift".to_owned());
    };
    let members = parse_strict_toml_string_array(&array_body, "license-text-drift")?;
    if members.is_empty() {
        return Err("license-text-drift".to_owned());
    }
    let mut seen = BTreeSet::new();
    for member in &members {
        if !is_safe_relative_repo_path(member) || !seen.insert(member.as_str()) {
            return Err("license-text-drift".to_owned());
        }
    }
    Ok(members)
}

pub(crate) fn validate_member_cargo_license_inheritance(
    member_cargo_toml: &str,
) -> Result<(), String> {
    let mut section = "";
    let mut saw_package = false;
    let mut saw_license_workspace = false;

    for raw_line in member_cargo_toml.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line.trim_matches(|c| c == '[' || c == ']').trim();
            if section == "package" {
                if saw_package {
                    return Err("license-text-drift".to_owned());
                }
                saw_package = true;
            } else if section == "package.license" || section == "package.license-file" {
                return Err("license-text-drift".to_owned());
            }
            continue;
        }
        if section != "package" {
            continue;
        }
        let Some((lhs, rhs)) = line.split_once('=') else {
            continue;
        };
        let key = lhs.trim();
        let value = rhs.trim();
        if key == "license.workspace" {
            if saw_license_workspace || value != "true" {
                return Err("license-text-drift".to_owned());
            }
            saw_license_workspace = true;
        } else if matches!(key, "license" | "license-file" | "license-file.workspace") {
            return Err("license-text-drift".to_owned());
        }
    }

    if saw_license_workspace {
        Ok(())
    } else {
        Err("license-text-drift".to_owned())
    }
}

/// Parse workspace-member license fields and external-package SPDX license expressions from
/// `cargo metadata --format-version 1` JSON.
pub(crate) fn parse_metadata_license_snapshot(
    cargo_metadata_json: &str,
) -> Result<MetadataLicenseSnapshot, String> {
    let parsed = parse_json_strict(cargo_metadata_json)
        .map_err(|_| "invalid-cargo-metadata-json".to_owned())?;
    let JsonValue::Object(root) = parsed else {
        return Err("invalid-cargo-metadata-json".to_owned());
    };
    let Some(JsonValue::Array(packages)) = root.get("packages") else {
        return Err("invalid-cargo-metadata-json".to_owned());
    };
    let Some(JsonValue::Array(workspace_members)) = root.get("workspace_members") else {
        return Err("invalid-cargo-metadata-json".to_owned());
    };

    let mut workspace_member_ids = BTreeSet::new();
    for raw_id in workspace_members {
        let JsonValue::String(id) = raw_id else {
            return Err("invalid-cargo-metadata-json".to_owned());
        };
        if id.is_empty() || !workspace_member_ids.insert(id.as_str()) {
            return Err("invalid-cargo-metadata-json".to_owned());
        }
    }

    let mut workspace_member_licenses = BTreeMap::new();
    let mut workspace_member_license_files = BTreeMap::new();
    let mut external_licenses = BTreeMap::new();

    for raw_pkg in packages {
        let JsonValue::Object(pkg) = raw_pkg else {
            return Err("invalid-cargo-metadata-json".to_owned());
        };
        let Some(JsonValue::String(id)) = pkg.get("id") else {
            return Err("invalid-cargo-metadata-json".to_owned());
        };
        let Some(JsonValue::String(name)) = pkg.get("name") else {
            return Err("invalid-cargo-metadata-json".to_owned());
        };
        let Some(JsonValue::String(version)) = pkg.get("version") else {
            return Err("invalid-cargo-metadata-json".to_owned());
        };
        if id.is_empty() || name.is_empty() || version.is_empty() {
            return Err("invalid-cargo-metadata-json".to_owned());
        }
        let license = match pkg.get("license") {
            None | Some(JsonValue::Null) => None,
            Some(JsonValue::String(s)) => Some(s.clone()),
            _ => return Err("invalid-cargo-metadata-json".to_owned()),
        };
        let license_file = match pkg.get("license_file") {
            None | Some(JsonValue::Null) => None,
            Some(JsonValue::String(s)) => Some(s.clone()),
            _ => return Err("invalid-cargo-metadata-json".to_owned()),
        };
        let source = match pkg.get("source") {
            None | Some(JsonValue::Null) => None,
            Some(JsonValue::String(s)) => {
                if s.is_empty() {
                    return Err("invalid-cargo-metadata-json".to_owned());
                }
                Some(s.clone())
            }
            _ => return Err("invalid-cargo-metadata-json".to_owned()),
        };

        if workspace_member_ids.contains(id.as_str()) {
            if workspace_member_licenses
                .insert(name.clone(), license)
                .is_some()
            {
                return Err("invalid-cargo-metadata-json".to_owned());
            }
            workspace_member_license_files.insert(name.clone(), license_file);
        } else if let Some(src) = source {
            if license_file.is_some() {
                return Err("notice-external-license-file-unsupported".to_owned());
            }
            let Some(lic) = license else {
                return Err("notice-missing-external-license".to_owned());
            };
            let trimmed = lic.trim();
            if trimmed.is_empty() || trimmed != lic || lic.bytes().any(|b| b.is_ascii_control()) {
                return Err("notice-missing-external-license".to_owned());
            }
            let key = ExternalPackageKey {
                name: name.clone(),
                version: version.clone(),
                source: src,
            };
            if external_licenses.insert(key, lic).is_some() {
                return Err("invalid-cargo-metadata-json".to_owned());
            }
        }
    }

    if workspace_member_licenses.len() != workspace_member_ids.len() {
        return Err("invalid-cargo-metadata-json".to_owned());
    }

    Ok(MetadataLicenseSnapshot {
        workspace_member_licenses,
        workspace_member_license_files,
        external_licenses,
    })
}

/// Validate canonical Apache-2.0 `LICENSE` text, `.gitattributes` LF rule, root
/// `[workspace.package] license = "Apache-2.0"`, member `license.workspace = true`, and
/// resolved workspace member licenses in `cargo metadata`.
pub(crate) fn validate_license_text_inputs(
    license_bytes: &[u8],
    gitattributes: &str,
    root_cargo_toml: &str,
    member_manifests: &[(String, String)],
    cargo_metadata_json: &str,
) -> Result<(), String> {
    if license_bytes.len() != CANONICAL_APACHE_2_LICENSE_LEN {
        return Err("license-text-drift".to_owned());
    }
    let digest = try_sha256_hex(license_bytes).map_err(|_| "license-text-drift".to_owned())?;
    if digest != CANONICAL_APACHE_2_LICENSE_SHA256 {
        return Err("license-text-drift".to_owned());
    }
    if !validate_gitattributes_lf_rule(gitattributes, "LICENSE") {
        return Err("license-text-drift".to_owned());
    }
    validate_root_cargo_license_declaration(root_cargo_toml)?;
    let declared_members = parse_workspace_members(root_cargo_toml)?;
    if declared_members.len() != member_manifests.len() {
        return Err("license-text-drift".to_owned());
    }
    let manifest_map: BTreeMap<&str, &str> = member_manifests
        .iter()
        .map(|(path, body)| (path.as_str(), body.as_str()))
        .collect();
    for member in &declared_members {
        let Some(manifest_body) = manifest_map.get(member.as_str()) else {
            return Err("license-text-drift".to_owned());
        };
        validate_member_cargo_license_inheritance(manifest_body)?;
    }
    let snapshot = parse_metadata_license_snapshot(cargo_metadata_json)?;
    if snapshot.workspace_member_licenses.len() != declared_members.len() {
        return Err("license-text-drift".to_owned());
    }
    for (member_name, lic) in &snapshot.workspace_member_licenses {
        if lic.as_deref() != Some(REQUIRED_WORKSPACE_LICENSE) {
            return Err("license-text-drift".to_owned());
        }
        if snapshot
            .workspace_member_license_files
            .get(member_name)
            .is_some_and(Option::is_some)
        {
            return Err("license-text-drift".to_owned());
        }
    }
    Ok(())
}

/// Validate canonical Apache-2.0 `LICENSE` text and workspace license inheritance on `repo_root`.
pub(crate) fn validate_license_text(
    repo_root: &Path,
    root_cargo_toml: &str,
    cargo_metadata_json: &str,
) -> Result<(), String> {
    let license_bytes =
        fs::read(repo_root.join("LICENSE")).map_err(|_| "license-text-drift".to_owned())?;
    let gitattributes =
        read_text(repo_root, ".gitattributes").map_err(|_| "license-text-drift".to_owned())?;
    let members = parse_workspace_members(root_cargo_toml)?;
    let mut member_manifests = Vec::with_capacity(members.len());
    for member in members {
        let rel = format!("{member}/Cargo.toml");
        let body = read_text(repo_root, &rel).map_err(|_| "license-text-drift".to_owned())?;
        member_manifests.push((member, body));
    }
    validate_license_text_inputs(
        &license_bytes,
        &gitattributes,
        root_cargo_toml,
        &member_manifests,
        cargo_metadata_json,
    )
}

/// Extract the sorted set of external `(name, version, source)` packages from `Cargo.lock`.
pub(crate) fn parse_cargo_lock_external_packages(
    cargo_lock: &str,
) -> Result<BTreeSet<ExternalPackageKey>, String> {
    let mut lock_version_ok = false;
    let mut in_package = false;
    let mut in_multiline_array = false;
    let mut saw_any_package = false;
    let mut name: Option<String> = None;
    let mut version: Option<String> = None;
    let mut source: Option<String> = None;
    let mut external = BTreeSet::new();

    let flush_package = |name: &mut Option<String>,
                         version: &mut Option<String>,
                         source: &mut Option<String>,
                         external: &mut BTreeSet<ExternalPackageKey>|
     -> Result<(), String> {
        let pkg_name = name.take().ok_or_else(|| "invalid-cargo-lock".to_owned())?;
        let pkg_version = version
            .take()
            .ok_or_else(|| "invalid-cargo-lock".to_owned())?;
        if pkg_name.is_empty() || pkg_version.is_empty() {
            return Err("invalid-cargo-lock".to_owned());
        }
        if let Some(pkg_source) = source.take() {
            if pkg_source.is_empty() {
                return Err("invalid-cargo-lock".to_owned());
            }
            let key = ExternalPackageKey {
                name: pkg_name,
                version: pkg_version,
                source: pkg_source,
            };
            if !external.insert(key) {
                return Err("invalid-cargo-lock".to_owned());
            }
        }
        Ok(())
    };

    for raw_line in cargo_lock.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if in_multiline_array {
            if find_unquoted_close_bracket(line).is_some() {
                in_multiline_array = false;
            }
            continue;
        }
        if line == "[[package]]" {
            if in_package {
                flush_package(&mut name, &mut version, &mut source, &mut external)?;
            }
            in_package = true;
            saw_any_package = true;
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            if in_package {
                flush_package(&mut name, &mut version, &mut source, &mut external)?;
                in_package = false;
            }
            continue;
        }
        let Some((lhs, rhs)) = line.split_once('=') else {
            return Err("invalid-cargo-lock".to_owned());
        };
        let key = lhs.trim();
        let value = rhs.trim();
        if !in_package {
            if key == "version" {
                if !matches!(value, "3" | "4") {
                    return Err("invalid-cargo-lock".to_owned());
                }
                lock_version_ok = true;
            }
            continue;
        }
        if let Some(after_open) = value.strip_prefix('[') {
            if find_unquoted_close_bracket(after_open).is_none() {
                in_multiline_array = true;
            }
            continue;
        }
        match key {
            "name" => {
                if name.is_some() {
                    return Err("invalid-cargo-lock".to_owned());
                }
                name = Some(
                    unquote_toml_string(value)
                        .ok_or_else(|| "invalid-cargo-lock".to_owned())?
                        .to_owned(),
                );
            }
            "version" => {
                if version.is_some() {
                    return Err("invalid-cargo-lock".to_owned());
                }
                version = Some(
                    unquote_toml_string(value)
                        .ok_or_else(|| "invalid-cargo-lock".to_owned())?
                        .to_owned(),
                );
            }
            "source" => {
                if source.is_some() {
                    return Err("invalid-cargo-lock".to_owned());
                }
                source = Some(
                    unquote_toml_string(value)
                        .ok_or_else(|| "invalid-cargo-lock".to_owned())?
                        .to_owned(),
                );
            }
            _ => {}
        }
    }

    if in_multiline_array {
        return Err("invalid-cargo-lock".to_owned());
    }
    if in_package {
        flush_package(&mut name, &mut version, &mut source, &mut external)?;
    }
    if !lock_version_ok || !saw_any_package {
        return Err("invalid-cargo-lock".to_owned());
    }
    Ok(external)
}

#[derive(Default)]
struct PendingRecord {
    id: Option<String>,
    subject: Option<String>,
    status: Option<String>,
    owner: Option<String>,
    scope: Option<String>,
}

impl PendingRecord {
    fn finish(self) -> Result<LegalRecord, String> {
        let id = self
            .id
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "invalid-legal-register".to_owned())?;
        let subject = self
            .subject
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "invalid-legal-register".to_owned())?;
        let status = self
            .status
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "invalid-legal-register".to_owned())?;
        let owner = self
            .owner
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "invalid-legal-register".to_owned())?;
        let scope = self
            .scope
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "invalid-legal-register".to_owned())?;
        Ok(LegalRecord {
            id,
            subject,
            status,
            owner,
            scope,
        })
    }
}

#[derive(Default)]
struct PendingBundledNotice {
    record_id: Option<String>,
    title: Option<String>,
    source: Option<String>,
    files: Option<Vec<String>>,
    license: Option<String>,
    upstream_notice_sha256: Option<String>,
    upstream_notice_lines: Option<Vec<String>>,
}

impl PendingBundledNotice {
    fn finish(self) -> Result<BundledNotice, String> {
        let record_id = self
            .record_id
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "invalid-legal-register".to_owned())?;
        let title = self
            .title
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "invalid-legal-register".to_owned())?;
        let source = self
            .source
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "invalid-legal-register".to_owned())?;
        let files = self
            .files
            .filter(|f| !f.is_empty())
            .ok_or_else(|| "invalid-legal-register".to_owned())?;
        let mut seen_files = BTreeSet::new();
        for f in &files {
            if !is_safe_relative_repo_path(f) || !seen_files.insert(f.as_str()) {
                return Err("invalid-legal-register".to_owned());
            }
        }
        let license = self
            .license
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "invalid-legal-register".to_owned())?;
        let upstream_notice_sha256 = self
            .upstream_notice_sha256
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "invalid-legal-register".to_owned())?;
        let upstream_notice_lines = self
            .upstream_notice_lines
            .filter(|lines| lines.iter().any(|line| !line.trim().is_empty()))
            .ok_or_else(|| "invalid-legal-register".to_owned())?;
        let mut upstream_joined = upstream_notice_lines.join("\n");
        upstream_joined.push('\n');
        let computed_sha256 = try_sha256_hex(upstream_joined.as_bytes())
            .map_err(|_| "invalid-legal-register".to_owned())?;
        if computed_sha256 != upstream_notice_sha256 {
            return Err("invalid-legal-register".to_owned());
        }
        Ok(BundledNotice {
            record_id,
            title,
            source,
            files,
            license,
            upstream_notice_sha256,
            upstream_notice_lines,
        })
    }
}

fn assign_once(slot: &mut Option<String>, raw_value: &str) -> Result<(), String> {
    if slot.is_some() {
        return Err("invalid-legal-register".to_owned());
    }
    let val = parse_toml_basic_string(raw_value, "invalid-legal-register")?;
    *slot = Some(val);
    Ok(())
}

/// Parse and cross-validate `governance/legal-register.toml`.
pub(crate) fn parse_legal_register(legal_register_toml: &str) -> Result<LegalRegister, String> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Section {
        Root,
        Record,
        BundledNotice,
    }

    let mut section = Section::Root;
    let mut saw_schema_version = false;
    let mut saw_first_party_license = false;
    let mut records = Vec::new();
    let mut bundled_notices = Vec::new();
    let mut pending_record: Option<PendingRecord> = None;
    let mut pending_notice: Option<PendingBundledNotice> = None;
    let mut collecting_array_key: Option<String> = None;
    let mut collecting_array_buf = String::new();

    let commit_array = |section: Section,
                        key: &str,
                        body: &str,
                        pending_notice: &mut Option<PendingBundledNotice>|
     -> Result<(), String> {
        let parsed = parse_strict_toml_string_array(body, "invalid-legal-register")?;
        match section {
            Section::Root => {
                if !matches!(key, "approved_license_catalogue" | "active_used_licenses") {
                    return Err("invalid-legal-register".to_owned());
                }
            }
            Section::Record => {
                return Err("invalid-legal-register".to_owned());
            }
            Section::BundledNotice => {
                let notice = pending_notice
                    .as_mut()
                    .ok_or_else(|| "invalid-legal-register".to_owned())?;
                match key {
                    "files" => {
                        if notice.files.is_some() {
                            return Err("invalid-legal-register".to_owned());
                        }
                        notice.files = Some(parsed);
                    }
                    "upstream_notice_lines" => {
                        if notice.upstream_notice_lines.is_some() {
                            return Err("invalid-legal-register".to_owned());
                        }
                        notice.upstream_notice_lines = Some(parsed);
                    }
                    _ => return Err("invalid-legal-register".to_owned()),
                }
            }
        }
        Ok(())
    };

    for raw_line in legal_register_toml.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if let Some(array_key) = collecting_array_key.clone() {
            if let Some(close_idx) = find_unquoted_close_bracket(line) {
                collecting_array_buf.push_str(&line[..close_idx]);
                if !line[close_idx + 1..].trim().is_empty() {
                    return Err("invalid-legal-register".to_owned());
                }
                commit_array(
                    section,
                    &array_key,
                    &collecting_array_buf,
                    &mut pending_notice,
                )?;
                collecting_array_key = None;
                collecting_array_buf.clear();
            } else {
                collecting_array_buf.push_str(line);
                collecting_array_buf.push('\n');
            }
            continue;
        }
        if line == "[[records]]" {
            if let Some(rec) = pending_record.take() {
                records.push(rec.finish()?);
            }
            if let Some(notice) = pending_notice.take() {
                bundled_notices.push(notice.finish()?);
            }
            section = Section::Record;
            pending_record = Some(PendingRecord::default());
            continue;
        }
        if line == "[[bundled_notices]]" {
            if let Some(rec) = pending_record.take() {
                records.push(rec.finish()?);
            }
            if let Some(notice) = pending_notice.take() {
                bundled_notices.push(notice.finish()?);
            }
            section = Section::BundledNotice;
            pending_notice = Some(PendingBundledNotice::default());
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            return Err("invalid-legal-register".to_owned());
        }
        let Some((lhs, rhs)) = line.split_once('=') else {
            return Err("invalid-legal-register".to_owned());
        };
        let key = lhs.trim();
        let value = rhs.trim();
        if let Some(after_open) = value.strip_prefix('[') {
            if let Some(close_idx) = find_unquoted_close_bracket(after_open) {
                if !after_open[close_idx + 1..].trim().is_empty() {
                    return Err("invalid-legal-register".to_owned());
                }
                commit_array(section, key, &after_open[..close_idx], &mut pending_notice)?;
            } else {
                collecting_array_key = Some(key.to_owned());
                collecting_array_buf.clear();
                collecting_array_buf.push_str(after_open);
                collecting_array_buf.push('\n');
            }
            continue;
        }
        match section {
            Section::Root => match key {
                "schema_version" => {
                    if saw_schema_version || value != "1" {
                        return Err("invalid-legal-register".to_owned());
                    }
                    saw_schema_version = true;
                }
                "first_party_license" => {
                    if saw_first_party_license
                        || unquote_toml_string(value) != Some(REQUIRED_WORKSPACE_LICENSE)
                    {
                        return Err("invalid-legal-register".to_owned());
                    }
                    saw_first_party_license = true;
                }
                _ => return Err("invalid-legal-register".to_owned()),
            },
            Section::Record => {
                let rec = pending_record
                    .as_mut()
                    .ok_or_else(|| "invalid-legal-register".to_owned())?;
                match key {
                    "id" => assign_once(&mut rec.id, value)?,
                    "subject" => assign_once(&mut rec.subject, value)?,
                    "status" => assign_once(&mut rec.status, value)?,
                    "owner" => assign_once(&mut rec.owner, value)?,
                    "scope" => assign_once(&mut rec.scope, value)?,
                    _ => return Err("invalid-legal-register".to_owned()),
                }
            }
            Section::BundledNotice => {
                let notice = pending_notice
                    .as_mut()
                    .ok_or_else(|| "invalid-legal-register".to_owned())?;
                match key {
                    "record_id" => assign_once(&mut notice.record_id, value)?,
                    "title" => assign_once(&mut notice.title, value)?,
                    "source" => assign_once(&mut notice.source, value)?,
                    "license" => assign_once(&mut notice.license, value)?,
                    "upstream_notice_sha256" => {
                        assign_once(&mut notice.upstream_notice_sha256, value)?
                    }
                    _ => return Err("invalid-legal-register".to_owned()),
                }
            }
        }
    }

    if collecting_array_key.is_some() {
        return Err("invalid-legal-register".to_owned());
    }
    if let Some(rec) = pending_record.take() {
        records.push(rec.finish()?);
    }
    if let Some(notice) = pending_notice.take() {
        bundled_notices.push(notice.finish()?);
    }
    if !saw_schema_version || !saw_first_party_license {
        return Err("invalid-legal-register".to_owned());
    }

    let mut record_status_by_id = BTreeMap::new();
    for rec in &records {
        if record_status_by_id
            .insert(rec.id.as_str(), rec.status.as_str())
            .is_some()
        {
            return Err("invalid-legal-register".to_owned());
        }
    }

    let mut noticed_ids = BTreeSet::new();
    for notice in &bundled_notices {
        if !noticed_ids.insert(notice.record_id.as_str()) {
            return Err("invalid-legal-register".to_owned());
        }
        let Some(&status) = record_status_by_id.get(notice.record_id.as_str()) else {
            return Err("invalid-legal-register".to_owned());
        };
        if !matches!(status, "approved-test-fixture" | "approved-bundled-asset") {
            return Err("invalid-legal-register".to_owned());
        }
    }

    for (rec_id, status) in &record_status_by_id {
        if matches!(*status, "approved-test-fixture" | "approved-bundled-asset")
            && !noticed_ids.contains(*rec_id)
        {
            return Err("invalid-legal-register".to_owned());
        }
    }

    bundled_notices.sort_by(|a, b| a.record_id.cmp(&b.record_id));
    Ok(LegalRegister {
        records,
        bundled_notices,
    })
}

/// Deterministically render the repository `NOTICE` file from `Cargo.lock`,
/// `cargo metadata --all-features`, and `governance/legal-register.toml`.
pub(crate) fn render_notice_from_inputs(
    cargo_lock: &str,
    cargo_metadata_json: &str,
    legal_register_toml: &str,
) -> Result<(String, LegalRegister), String> {
    let lock_external = parse_cargo_lock_external_packages(cargo_lock)?;
    let snapshot = parse_metadata_license_snapshot(cargo_metadata_json)?;
    let register = parse_legal_register(legal_register_toml)?;

    if lock_external.len() != snapshot.external_licenses.len() {
        return Err("notice-lock-metadata-mismatch".to_owned());
    }

    let mut rendered = String::from(NOTICE_HEADER);
    rendered.push_str("\nThird-Party Dependency Notices\n------------------------------\n");
    if lock_external.is_empty() {
        rendered.push_str("Resolved third-party Cargo crates (0): none.\n");
    } else {
        rendered.push_str(&format!(
            "Resolved third-party Cargo crates ({}):\n",
            lock_external.len()
        ));
        for key in &lock_external {
            let Some(license) = snapshot.external_licenses.get(key) else {
                return Err("notice-lock-metadata-mismatch".to_owned());
            };
            rendered.push_str(&format!("- {} {} ({license})\n", key.name, key.version));
        }
    }

    if !register.bundled_notices.is_empty() {
        rendered.push_str(
            "\nThird-Party Schema and Test-Fixture Notices\n-------------------------------------------\n",
        );
        for (idx, notice) in register.bundled_notices.iter().enumerate() {
            if idx > 0 {
                rendered.push('\n');
            }
            rendered.push_str(&format!("{}\n", notice.title));
            rendered.push_str(&format!("Source: {}\n", notice.source));
            rendered.push_str(&format!("Files: {}\n", notice.files.join(", ")));
            rendered.push_str(&format!(
                "License: {}\n\nUpstream NOTICE:\n",
                notice.license
            ));
            for line in &notice.upstream_notice_lines {
                if line.is_empty() {
                    rendered.push('\n');
                } else {
                    rendered.push_str("  ");
                    rendered.push_str(line);
                    rendered.push('\n');
                }
            }
        }
    }

    Ok((rendered, register))
}

fn validate_bundled_notice_files_exist(
    repo_root: &Path,
    register: &LegalRegister,
) -> Result<(), String> {
    for notice in &register.bundled_notices {
        for rel in &notice.files {
            let full = repo_root.join(rel);
            let meta = fs::metadata(&full).map_err(|_| "notice-bundled-file-missing".to_owned())?;
            if !meta.is_file() {
                return Err("notice-bundled-file-missing".to_owned());
            }
        }
    }
    Ok(())
}

/// Validate `NOTICE` byte-exact parity against deterministic rendering and `.gitattributes` LF
/// enforcement on `repo_root`.
pub(crate) fn validate_notice(
    repo_root: &Path,
    cargo_metadata_all_features_json: &str,
) -> Result<(), String> {
    let gitattributes =
        read_text(repo_root, ".gitattributes").map_err(|_| "notice-drift".to_owned())?;
    if !validate_gitattributes_lf_rule(&gitattributes, "NOTICE") {
        return Err("notice-drift".to_owned());
    }
    let cargo_lock = read_text(repo_root, "Cargo.lock")?;
    let legal_register_toml = read_text(repo_root, "governance/legal-register.toml")?;
    let (expected, register) = render_notice_from_inputs(
        &cargo_lock,
        cargo_metadata_all_features_json,
        &legal_register_toml,
    )?;
    validate_bundled_notice_files_exist(repo_root, &register)?;
    let current = fs::read(repo_root.join("NOTICE")).map_err(|_| "notice-drift".to_owned())?;
    if current != expected.as_bytes() {
        return Err("notice-drift".to_owned());
    }
    Ok(())
}

fn run_notice_with_metadata(
    repo_root: &Path,
    write: bool,
    cargo_metadata_all_features_json: &str,
) -> Result<(), String> {
    if !write {
        return validate_notice(repo_root, cargo_metadata_all_features_json);
    }
    let cargo_lock = read_text(repo_root, "Cargo.lock")?;
    let legal_register_toml = read_text(repo_root, "governance/legal-register.toml")?;
    let (rendered, register) = render_notice_from_inputs(
        &cargo_lock,
        cargo_metadata_all_features_json,
        &legal_register_toml,
    )?;
    validate_bundled_notice_files_exist(repo_root, &register)?;
    fs::write(repo_root.join("NOTICE"), rendered.as_bytes())
        .map_err(|e| format!("write NOTICE: {e}"))?;
    Ok(())
}

/// Execute `cargo xtask notice --check` or `cargo xtask notice --write` against `repo_root`.
pub(crate) fn run_notice(repo_root: &Path, write: bool) -> Result<(), String> {
    let toolchain_channel = super::validate_rust_toolchain_configs(repo_root)?;
    let cargo_metadata_all_features_json =
        crate::quality::read_workspace_cargo_metadata_all_features(repo_root, &toolchain_channel)?;
    run_notice_with_metadata(repo_root, write, &cargo_metadata_all_features_json)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn canonical_license_bytes() -> Vec<u8> {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap_or_else(|| Path::new("."));
        fs::read(root.join("LICENSE")).unwrap_or_default()
    }

    fn sample_gitattributes() -> &'static str {
        "* text=auto eol=lf\nLICENSE text eol=lf\nNOTICE text eol=lf\n*.rs text eol=lf\n"
    }

    fn sample_root_cargo() -> &'static str {
        "[workspace]\nmembers = [\"crates/a\", \"crates/b\"]\n\n[workspace.package]\nlicense = \"Apache-2.0\"\n"
    }

    fn sample_member_cargo() -> &'static str {
        "[package]\nname = \"a\"\nversion = \"0.1.0\"\nlicense.workspace = true\n"
    }

    fn sample_metadata_two_members_one_external() -> &'static str {
        r#"{
            "workspace_members": ["a 0.1.0", "b 0.1.0"],
            "packages": [
                {"id": "a 0.1.0", "name": "a", "version": "0.1.0", "source": null, "license": "Apache-2.0", "license_file": null},
                {"id": "b 0.1.0", "name": "b", "version": "0.1.0", "source": null, "license": "Apache-2.0", "license_file": null},
                {"id": "ext 1.2.3", "name": "ext", "version": "1.2.3", "source": "registry+https://github.com/rust-lang/crates.io-index", "license": "MIT OR Apache-2.0", "license_file": null}
            ]
        }"#
    }

    fn sample_cargo_lock_one_external() -> &'static str {
        "version = 4\n\n[[package]]\nname = \"a\"\nversion = \"0.1.0\"\ndependencies = [\n \"ext\",\n]\n\n[[package]]\nname = \"ext\"\nversion = \"1.2.3\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n"
    }

    fn sample_legal_register() -> &'static str {
        r#"schema_version = 1
first_party_license = "Apache-2.0"
approved_license_catalogue = ["Apache-2.0", "MIT"]
active_used_licenses = ["Apache-2.0"]

[[records]]
id = "LIC-001"
subject = "Unicode-3.0"
status = "pending-legal-signoff"
owner = "legal"
scope = "Data tables"

[[records]]
id = "LIC-002"
subject = "OCSF Schema"
status = "approved-test-fixture"
owner = "legal"
scope = "Fixture"

[[bundled_notices]]
record_id = "LIC-002"
title = "Fixture Title"
source = "https://example.invalid/fixture"
files = ["fixtures/a.json", "fixtures/b.json"]
license = "Apache-2.0"
upstream_notice_sha256 = "788fce42eb86c109b6a4b0a1d6bc251e7146ccd65da284e13a5f11abf0dbce1a"
upstream_notice_lines = [
  "Line one",
  "",
  "Line two",
]
"#
    }

    #[test]
    fn safe_relative_repo_path_enforces_strict_segments() {
        assert!(is_safe_relative_repo_path("crates/munio-core"));
        assert!(is_safe_relative_repo_path("xtask"));
        for bad in [
            "",
            "/abs/path",
            "\\win\\path",
            "a\\b",
            "a/../b",
            "./a",
            "a//b",
            "a/",
            "a\nb",
            "a\rb",
            "a\0b",
            "a\x07b",
        ] {
            assert!(!is_safe_relative_repo_path(bad), "expected reject: {bad:?}");
        }
    }

    #[test]
    fn gitattributes_lf_rule_checks_last_matching_rule_and_rejects_crlf() {
        assert!(validate_gitattributes_lf_rule(
            sample_gitattributes(),
            "LICENSE"
        ));
        assert!(validate_gitattributes_lf_rule(
            sample_gitattributes(),
            "NOTICE"
        ));
        assert!(!validate_gitattributes_lf_rule(
            "* text=auto eol=lf\n",
            "LICENSE"
        ));
        assert!(!validate_gitattributes_lf_rule(
            "# LICENSE text eol=lf\n",
            "LICENSE"
        ));
        assert!(!validate_gitattributes_lf_rule(
            "LICENSE text eol=lf\r\n",
            "LICENSE"
        ));
        // Overridden by a later rule for the same filename.
        assert!(!validate_gitattributes_lf_rule(
            "LICENSE text eol=lf\nLICENSE text eol=crlf\n",
            "LICENSE"
        ));
        // Re-asserted by a later rule passes.
        assert!(validate_gitattributes_lf_rule(
            "LICENSE text eol=crlf\nLICENSE text eol=lf\n",
            "LICENSE"
        ));
        // Later wildcard, anchored, binary, and bracket patterns override earlier rules.
        let base = sample_gitattributes();
        assert!(!validate_gitattributes_lf_rule(
            &format!("{base}* text eol=crlf\n"),
            "LICENSE"
        ));
        assert!(!validate_gitattributes_lf_rule(
            &format!("{base}* text eol=crlf\n"),
            "NOTICE"
        ));
        assert!(!validate_gitattributes_lf_rule(
            &format!("{base}* -text\n"),
            "LICENSE"
        ));
        assert!(!validate_gitattributes_lf_rule(
            &format!("{base}* -text\n"),
            "NOTICE"
        ));
        assert!(!validate_gitattributes_lf_rule(
            &format!("{base}/LICENSE binary\n"),
            "LICENSE"
        ));
        assert!(validate_gitattributes_lf_rule(
            &format!("{base}/LICENSE binary\n"),
            "NOTICE"
        ));
        assert!(!validate_gitattributes_lf_rule(
            &format!("{base}LICENS[E] eol=crlf\n"),
            "LICENSE"
        ));
        assert!(validate_gitattributes_lf_rule(
            &format!("{base}LICENS[E] eol=crlf\n"),
            "NOTICE"
        ));
        // Additional glob, range, negation, double-star, escape, and fail-closed syntax cases.
        assert!(!validate_gitattributes_lf_rule(
            &format!("{base}**/LICENSE -eol\n"),
            "LICENSE"
        ));
        assert!(!validate_gitattributes_lf_rule(
            &format!("{base}LICENS[A-F] eol=crlf\n"),
            "LICENSE"
        ));
        assert!(validate_gitattributes_lf_rule(
            &format!("{base}LICENS[A-D] eol=crlf\n"),
            "LICENSE"
        ));
        assert!(!validate_gitattributes_lf_rule(
            &format!("{base}LICENS[!A] eol=crlf\n"),
            "LICENSE"
        ));
        assert!(!validate_gitattributes_lf_rule(
            &format!("{base}LIC?NSE !text\n"),
            "LICENSE"
        ));
        assert!(!validate_gitattributes_lf_rule(
            &format!("{base}LICENSE !eol\n"),
            "LICENSE"
        ));
        assert!(!validate_gitattributes_lf_rule(
            &format!("{base}LICENSE eol\n"),
            "LICENSE"
        ));
        assert!(!validate_gitattributes_lf_rule(
            &format!("{base}LIC\\ENSE text=auto\n"),
            "LICENSE"
        ));
        assert!(validate_gitattributes_lf_rule(
            &format!("{base}LIC\\XNSE eol=crlf\n"),
            "LICENSE"
        ));
        assert!(!validate_gitattributes_lf_rule(
            &format!("{base}LICENS[\\E-\\G] eol=crlf\n"),
            "LICENSE"
        ));
        // Subdirectory rules and non-matching patterns do not affect root LICENSE/NOTICE.
        assert!(validate_gitattributes_lf_rule(
            &format!("{base}sub/LICENSE eol=crlf\n/\n"),
            "LICENSE"
        ));
        assert!(validate_gitattributes_lf_rule(
            &format!(
                "{base}LICENSE? eol=crlf\nLICENSE\\X eol=crlf\nLICENSE[E] eol=crlf\nLICENSEX eol=crlf\n"
            ),
            "LICENSE"
        ));
        // Unsupported custom macros, negated/quoted patterns, and malformed globs fail closed.
        for bad in [
            format!("{base}[attr]custom -text\n"),
            format!("{base}!LICENSE text eol=lf\n"),
            format!("{base}\"LICENSE\" text eol=lf\n"),
            format!("{base}LICENS[E eol=crlf\n"),
            format!("{base}LICENSE[E eol=crlf\n"),
            format!("{base}LICENS[\\ eol=crlf\n"),
            format!("{base}LICENS[A-\\ eol=crlf\n"),
            format!("{base}LICENSE\\ eol=crlf\n"),
        ] {
            assert!(
                !validate_gitattributes_lf_rule(&bad, "LICENSE"),
                "expected reject: {bad:?}"
            );
        }
        // Double-star glob collapse and literal unrelated tokens preserve LF compliance.
        assert!(validate_gitattributes_lf_rule(
            "** text eol=lf diff\n",
            "LICENSE"
        ));
        assert!(!validate_gitattributes_lf_rule(
            "***X text eol=lf\n",
            "LICENSE"
        ));
    }

    #[test]
    fn strict_toml_string_array_rejects_malformed_items() {
        assert_eq!(
            parse_strict_toml_string_array("\"a\", \"b\",", "err"),
            Ok(vec!["a".to_owned(), "b".to_owned()])
        );
        assert_eq!(
            parse_strict_toml_string_array("\"a\\\"b\", \"c\\\\d\", \"e\\tf\"", "err"),
            Ok(vec![
                "a\"b".to_owned(),
                "c\\d".to_owned(),
                "e\tf".to_owned()
            ])
        );
        assert_eq!(parse_strict_toml_string_array("", "err"), Ok(Vec::new()));
        for bad in [
            "\"a\" \"b\"",
            "bare",
            "\"unterminated",
            "\"a\", 123",
            ",\"a\"",
            "\"bad\\x\"",
            "\"a\nb\"",
            "\"a\rb\"",
        ] {
            assert_eq!(
                parse_strict_toml_string_array(bad, "err"),
                Err("err".to_owned()),
                "bad={bad}"
            );
        }
    }

    #[test]
    fn license_text_validation_accepts_canonical_and_rejects_all_drift_vectors() {
        let license = canonical_license_bytes();
        assert_eq!(license.len(), CANONICAL_APACHE_2_LICENSE_LEN);
        let members = vec![
            ("crates/a".to_owned(), sample_member_cargo().to_owned()),
            ("crates/b".to_owned(), sample_member_cargo().to_owned()),
        ];
        assert_eq!(
            validate_license_text_inputs(
                &license,
                sample_gitattributes(),
                sample_root_cargo(),
                &members,
                sample_metadata_two_members_one_external(),
            ),
            Ok(())
        );

        // Wrong length
        let mut short = license.clone();
        short.pop();
        assert_eq!(
            validate_license_text_inputs(
                &short,
                sample_gitattributes(),
                sample_root_cargo(),
                &members,
                sample_metadata_two_members_one_external(),
            ),
            Err("license-text-drift".to_owned())
        );

        // Same length, 1 flipped byte -> digest mismatch
        let mut flipped = license.clone();
        flipped[0] ^= 0x01;
        assert_eq!(
            validate_license_text_inputs(
                &flipped,
                sample_gitattributes(),
                sample_root_cargo(),
                &members,
                sample_metadata_two_members_one_external(),
            ),
            Err("license-text-drift".to_owned())
        );

        // Missing .gitattributes rule
        assert_eq!(
            validate_license_text_inputs(
                &license,
                "* text=auto eol=lf\n",
                sample_root_cargo(),
                &members,
                sample_metadata_two_members_one_external(),
            ),
            Err("license-text-drift".to_owned())
        );

        // Root Cargo.toml drift variants
        for bad_root in [
            "[workspace]\nmembers = [\"crates/a\", \"crates/b\"]\n",
            "[workspace]\nmembers = [\"crates/a\", \"crates/b\"]\n[workspace.package]\nlicense = \"MIT\"\n",
            "[workspace]\nmembers = [\"crates/a\", \"crates/b\"]\n[workspace.package]\nlicense = \"Apache-2.0\"\nlicense-file = \"LICENSE\"\n",
            "[workspace]\nmembers = [\"crates/a\", \"crates/b\"]\n[workspace.package]\nlicense = \"Apache-2.0\"\nlicense = \"Apache-2.0\"\n",
            "[workspace]\nmembers = [\"crates/a\", \"crates/b\"]\n[workspace.package]\nlicense = \"Apache-2.0\"\n[workspace.package]\n",
            "[workspace]\nmembers = [\"crates/a\", \"crates/b\"]\npackage.license = \"Apache-2.0\"\n[workspace.package]\nlicense = \"Apache-2.0\"\n",
            "[workspace]\nmembers = [\"crates/a\", \"crates/b\"]\npackage.license-file = \"LICENSE\"\n[workspace.package]\nlicense = \"Apache-2.0\"\n",
            "[workspace]\nmembers = []\n[workspace.package]\nlicense = \"Apache-2.0\"\n",
            "[workspace]\nmembers = [\"crates/a\", \"crates/a\"]\n[workspace.package]\nlicense = \"Apache-2.0\"\n",
            "[workspace]\nmembers = [\"../escape\"]\n[workspace.package]\nlicense = \"Apache-2.0\"\n",
            "[workspace.package]\nlicense = \"Apache-2.0\"\n",
        ] {
            assert_eq!(
                validate_license_text_inputs(
                    &license,
                    sample_gitattributes(),
                    bad_root,
                    &members,
                    sample_metadata_two_members_one_external(),
                ),
                Err("license-text-drift".to_owned()),
                "bad_root={bad_root}"
            );
        }

        // Member manifest count / path mismatch
        assert_eq!(
            validate_license_text_inputs(
                &license,
                sample_gitattributes(),
                sample_root_cargo(),
                &members[..1],
                sample_metadata_two_members_one_external(),
            ),
            Err("license-text-drift".to_owned())
        );
        let wrong_path_members = vec![
            ("crates/a".to_owned(), sample_member_cargo().to_owned()),
            ("crates/other".to_owned(), sample_member_cargo().to_owned()),
        ];
        assert_eq!(
            validate_license_text_inputs(
                &license,
                sample_gitattributes(),
                sample_root_cargo(),
                &wrong_path_members,
                sample_metadata_two_members_one_external(),
            ),
            Err("license-text-drift".to_owned())
        );

        // Member manifest drift variants
        for bad_member in [
            "[package]\nname = \"b\"\nversion = \"0.1.0\"\n",
            "[package]\nname = \"b\"\nlicense.workspace = false\n",
            "[package]\nname = \"b\"\nlicense = \"Apache-2.0\"\n",
            "[package]\nname = \"b\"\nlicense.workspace = true\nlicense = \"Apache-2.0\"\n",
            "[package]\nname = \"b\"\nlicense.workspace = true\nlicense-file = \"LICENSE\"\n",
            "[package]\nname = \"b\"\nlicense.workspace = true\nlicense-file.workspace = true\n",
            "[package]\nname = \"b\"\nlicense.workspace = true\nlicense.workspace = true\n",
            "[package]\nname = \"b\"\nlicense.workspace = true\n[package]\n",
            "[package]\nname = \"b\"\nlicense.workspace = true\n[package.license]\nworkspace = true\n",
            "[package]\nname = \"b\"\nlicense.workspace = true\n[package.license-file]\nworkspace = true\n",
        ] {
            let bad_members = vec![
                ("crates/a".to_owned(), sample_member_cargo().to_owned()),
                ("crates/b".to_owned(), bad_member.to_owned()),
            ];
            assert_eq!(
                validate_license_text_inputs(
                    &license,
                    sample_gitattributes(),
                    sample_root_cargo(),
                    &bad_members,
                    sample_metadata_two_members_one_external(),
                ),
                Err("license-text-drift".to_owned()),
                "bad_member={bad_member}"
            );
        }

        // Metadata workspace member license mismatch or license_file present or count mismatch
        for bad_meta in [
            r#"{"workspace_members":["a 0.1.0","b 0.1.0"],"packages":[{"id":"a 0.1.0","name":"a","version":"0.1.0","source":null,"license":"MIT","license_file":null},{"id":"b 0.1.0","name":"b","version":"0.1.0","source":null,"license":"Apache-2.0","license_file":null}]}"#,
            r#"{"workspace_members":["a 0.1.0","b 0.1.0"],"packages":[{"id":"a 0.1.0","name":"a","version":"0.1.0","source":null,"license":"Apache-2.0","license_file":"LICENSE"},{"id":"b 0.1.0","name":"b","version":"0.1.0","source":null,"license":"Apache-2.0","license_file":null}]}"#,
            r#"{"workspace_members":["a 0.1.0"],"packages":[{"id":"a 0.1.0","name":"a","version":"0.1.0","source":null,"license":"Apache-2.0","license_file":null}]}"#,
        ] {
            assert_eq!(
                validate_license_text_inputs(
                    &license,
                    sample_gitattributes(),
                    sample_root_cargo(),
                    &members,
                    bad_meta,
                ),
                Err("license-text-drift".to_owned()),
                "bad_meta={bad_meta}"
            );
        }
    }

    #[test]
    fn cargo_lock_parser_extracts_external_packages_and_fails_closed() {
        let parsed = parse_cargo_lock_external_packages(sample_cargo_lock_one_external());
        assert_eq!(
            parsed,
            Ok(BTreeSet::from([ExternalPackageKey {
                name: "ext".to_owned(),
                version: "1.2.3".to_owned(),
                source: "registry+https://github.com/rust-lang/crates.io-index".to_owned(),
            }]))
        );
        // Lockfile v3 with inline array before source and trailing non-package table
        let v3 = "version = 3\n\n[[package]]\nname = \"a\"\nversion = \"0.1.0\"\ndependencies = [\"b\"]\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n\n[metadata]\n";
        assert_eq!(
            parse_cargo_lock_external_packages(v3),
            Ok(BTreeSet::from([ExternalPackageKey {
                name: "a".to_owned(),
                version: "0.1.0".to_owned(),
                source: "registry+https://github.com/rust-lang/crates.io-index".to_owned(),
            }]))
        );

        for bad in [
            "",
            "version = 2\n[[package]]\nname = \"a\"\nversion = \"0.1.0\"\n",
            "version = 4\n",
            "version = 4\n[[package]]\nname = \"a\"\n",
            "version = 4\n[[package]]\nversion = \"0.1.0\"\n",
            "version = 4\n[[package]]\nname = \"\"\nversion = \"0.1.0\"\n",
            "version = 4\n[[package]]\nname = \"a\"\nversion = \"\"\n",
            "version = 4\n[[package]]\nname = \"a\"\nversion = \"0.1.0\"\nsource = \"\"\n",
            "version = 4\n[[package]]\nname = \"a\"\nname = \"b\"\nversion = \"0.1.0\"\n",
            "version = 4\n[[package]]\nname = \"a\"\nversion = \"0.1.0\"\nversion = \"0.2.0\"\n",
            "version = 4\n[[package]]\nname = \"a\"\nversion = \"0.1.0\"\nsource = \"s\"\nsource = \"s2\"\n",
            "version = 4\n[[package]]\nname = \"a\"\nversion = \"0.1.0\"\nsource = \"s\"\n[[package]]\nname = \"a\"\nversion = \"0.1.0\"\nsource = \"s\"\n",
            "version = 4\n[[package]]\nname = \"a\"\nversion = \"0.1.0\"\ndependencies = [\n\"x\"\n",
            "version = 4\nnot_a_key_value_line\n",
        ] {
            assert_eq!(
                parse_cargo_lock_external_packages(bad),
                Err("invalid-cargo-lock".to_owned()),
                "bad={bad}"
            );
        }
    }

    #[test]
    fn metadata_license_snapshot_fails_closed_on_malformed_or_unlicensed_externals() {
        let snap = parse_metadata_license_snapshot(sample_metadata_two_members_one_external());
        assert!(snap.is_ok());

        for (bad, expected) in [
            ("not json", "invalid-cargo-metadata-json"),
            ("[]", "invalid-cargo-metadata-json"),
            (r#"{"workspace_members":[]}"#, "invalid-cargo-metadata-json"),
            (r#"{"packages":[]}"#, "invalid-cargo-metadata-json"),
            (
                r#"{"workspace_members":[1],"packages":[]}"#,
                "invalid-cargo-metadata-json",
            ),
            (
                r#"{"workspace_members":["a","a"],"packages":[]}"#,
                "invalid-cargo-metadata-json",
            ),
            (
                r#"{"workspace_members":["missing"],"packages":[]}"#,
                "invalid-cargo-metadata-json",
            ),
            (
                r#"{"workspace_members":[],"packages":[{"id":"","name":"e","version":"1.0.0","source":"reg","license":"MIT"}]}"#,
                "invalid-cargo-metadata-json",
            ),
            (
                r#"{"workspace_members":[],"packages":[{"id":"e 1","name":"","version":"1.0.0","source":"reg","license":"MIT"}]}"#,
                "invalid-cargo-metadata-json",
            ),
            (
                r#"{"workspace_members":[],"packages":[{"id":"e 1","name":"e","version":"","source":"reg","license":"MIT"}]}"#,
                "invalid-cargo-metadata-json",
            ),
            (
                r#"{"workspace_members":[],"packages":[{"id":"e 1","name":"e","version":"1.0.0","source":"","license":"MIT"}]}"#,
                "invalid-cargo-metadata-json",
            ),
            (
                r#"{"workspace_members":[],"packages":[{"id":"e 1","name":"e","version":"1.0.0","source":"reg","license":null}]}"#,
                "notice-missing-external-license",
            ),
            (
                r#"{"workspace_members":[],"packages":[{"id":"e 1","name":"e","version":"1.0.0","source":"reg","license":""}]}"#,
                "notice-missing-external-license",
            ),
            (
                r#"{"workspace_members":[],"packages":[{"id":"e 1","name":"e","version":"1.0.0","source":"reg","license":"  "}]}"#,
                "notice-missing-external-license",
            ),
            (
                r#"{"workspace_members":[],"packages":[{"id":"e 1","name":"e","version":"1.0.0","source":"reg","license":" MIT"}]}"#,
                "notice-missing-external-license",
            ),
            (
                r#"{"workspace_members":[],"packages":[{"id":"e 1","name":"e","version":"1.0.0","source":"reg","license":"MIT\n"}]}"#,
                "notice-missing-external-license",
            ),
            (
                r#"{"workspace_members":[],"packages":[{"id":"e 1","name":"e","version":"1.0.0","source":"reg","license":"MIT\u0007"}]}"#,
                "notice-missing-external-license",
            ),
            (
                r#"{"workspace_members":[],"packages":[{"id":"e 1","name":"e","version":"1.0.0","source":"reg","license":"MIT","license_file":"LIC"}]}"#,
                "notice-external-license-file-unsupported",
            ),
            (
                r#"{"workspace_members":[],"packages":[{"id":"e 1","name":"e","version":"1.0.0","source":"reg","license":"MIT"},{"id":"e 2","name":"e","version":"1.0.0","source":"reg","license":"MIT"}]}"#,
                "invalid-cargo-metadata-json",
            ),
        ] {
            assert_eq!(
                parse_metadata_license_snapshot(bad),
                Err(expected.to_owned()),
                "bad={bad}"
            );
        }
    }

    #[test]
    fn legal_register_parser_validates_referential_integrity() {
        let reg = parse_legal_register(sample_legal_register());
        assert!(reg.is_ok());

        // Second bundled notice tests sorting by record_id and multi-entry rendering.
        let two_notices = format!(
            "{}\n[[records]]\nid = \"LIC-000\"\nsubject = \"B\"\nstatus = \"approved-bundled-asset\"\nowner = \"legal\"\nscope = \"S\"\n\n[[bundled_notices]]\nrecord_id = \"LIC-000\"\ntitle = \"First Sorted\"\nsource = \"https://example.invalid/0\"\nfiles = [\"a.txt\"]\nlicense = \"Apache-2.0\"\nupstream_notice_sha256 = \"d415a8fa133fce3df3a2ae7937fcb5ce7df7b896c16dfc87d6b80916f20db228\"\nupstream_notice_lines = [\"Notice 0\"]\n",
            sample_legal_register()
        );
        let parsed_two = parse_legal_register(&two_notices);
        assert!(parsed_two.is_ok());
        if let Ok(parsed) = parsed_two {
            assert_eq!(parsed.bundled_notices.len(), 2);
            assert_eq!(parsed.bundled_notices[0].record_id, "LIC-000");
            assert_eq!(parsed.bundled_notices[1].record_id, "LIC-002");
        }

        for bad in [
            // Missing schema_version / wrong version / wrong license
            "first_party_license = \"Apache-2.0\"\n",
            "schema_version = 2\nfirst_party_license = \"Apache-2.0\"\n",
            "schema_version = 1\nfirst_party_license = \"MIT\"\n",
            // Unknown section or key
            "schema_version = 1\nfirst_party_license = \"Apache-2.0\"\nunknown = \"x\"\n",
            "schema_version = 1\nfirst_party_license = \"Apache-2.0\"\n[other]\n",
            // Unterminated array
            "schema_version = 1\nfirst_party_license = \"Apache-2.0\"\napproved_license_catalogue = [\n\"Apache-2.0\"\n",
            // Approved fixture missing bundled_notices entry
            "schema_version = 1\nfirst_party_license = \"Apache-2.0\"\n[[records]]\nid = \"LIC-2\"\nsubject = \"S\"\nstatus = \"approved-test-fixture\"\nowner = \"legal\"\nscope = \"X\"\n",
            // Bundled notice referencing unknown record
            "schema_version = 1\nfirst_party_license = \"Apache-2.0\"\n[[bundled_notices]]\nrecord_id = \"MISSING\"\ntitle = \"T\"\nsource = \"S\"\nfiles = [\"a\"]\nlicense = \"Apache-2.0\"\nupstream_notice_lines = [\"L\"]\n",
            // Bundled notice referencing non-approved status
            "schema_version = 1\nfirst_party_license = \"Apache-2.0\"\n[[records]]\nid = \"LIC-1\"\nsubject = \"S\"\nstatus = \"pending-legal-signoff\"\nowner = \"legal\"\nscope = \"X\"\n[[bundled_notices]]\nrecord_id = \"LIC-1\"\ntitle = \"T\"\nsource = \"S\"\nfiles = [\"a\"]\nlicense = \"Apache-2.0\"\nupstream_notice_lines = [\"L\"]\n",
            // Duplicate record_id in bundled_notices
            &format!(
                "{}\n[[bundled_notices]]\nrecord_id = \"LIC-002\"\ntitle = \"Dup\"\nsource = \"S\"\nfiles = [\"x\"]\nlicense = \"Apache-2.0\"\nupstream_notice_lines = [\"L\"]\n",
                sample_legal_register()
            ),
            // Unsafe file path
            "schema_version = 1\nfirst_party_license = \"Apache-2.0\"\n[[records]]\nid = \"LIC-2\"\nsubject = \"S\"\nstatus = \"approved-test-fixture\"\nowner = \"legal\"\nscope = \"X\"\n[[bundled_notices]]\nrecord_id = \"LIC-2\"\ntitle = \"T\"\nsource = \"S\"\nfiles = [\"../escape\"]\nlicense = \"Apache-2.0\"\nupstream_notice_lines = [\"L\"]\n",
            // All-blank upstream_notice_lines
            "schema_version = 1\nfirst_party_license = \"Apache-2.0\"\n[[records]]\nid = \"LIC-2\"\nsubject = \"S\"\nstatus = \"approved-test-fixture\"\nowner = \"legal\"\nscope = \"X\"\n[[bundled_notices]]\nrecord_id = \"LIC-2\"\ntitle = \"T\"\nsource = \"S\"\nfiles = [\"a.json\"]\nlicense = \"Apache-2.0\"\nupstream_notice_lines = [\"\", \"  \"]\n",
        ] {
            assert_eq!(
                parse_legal_register(bad),
                Err("invalid-legal-register".to_owned()),
                "bad={bad}"
            );
        }
    }

    #[test]
    fn render_notice_is_deterministic_for_zero_and_non_zero_externals() {
        let rendered = render_notice_from_inputs(
            sample_cargo_lock_one_external(),
            sample_metadata_two_members_one_external(),
            sample_legal_register(),
        );
        assert!(rendered.is_ok());
        if let Ok((text, _)) = rendered {
            assert!(text.starts_with(NOTICE_HEADER));
            assert!(text.contains(
                "Resolved third-party Cargo crates (1):\n- ext 1.2.3 (MIT OR Apache-2.0)\n"
            ));
            assert!(text.contains(
                "Third-Party Schema and Test-Fixture Notices\n-------------------------------------------\nFixture Title\n"
            ));
            assert!(text.contains("Files: fixtures/a.json, fixtures/b.json\n"));
            assert!(text.contains("Upstream NOTICE:\n  Line one\n\n  Line two\n"));
        }

        // Zero external crates path
        let zero_lock = "version = 4\n[[package]]\nname = \"a\"\nversion = \"0.1.0\"\n";
        let zero_meta = r#"{"workspace_members":["a 0.1.0"],"packages":[{"id":"a 0.1.0","name":"a","version":"0.1.0","source":null,"license":"Apache-2.0","license_file":null}]}"#;
        let zero_reg = "schema_version = 1\nfirst_party_license = \"Apache-2.0\"\n";
        let rendered_zero = render_notice_from_inputs(zero_lock, zero_meta, zero_reg);
        assert!(rendered_zero.is_ok());
        if let Ok((text, _)) = rendered_zero {
            assert!(text.contains("Resolved third-party Cargo crates (0): none.\n"));
            assert!(!text.contains("Third-Party Schema and Test-Fixture Notices"));
        }

        // Lockfile vs metadata mismatch fails closed (count mismatch and key mismatch)
        assert_eq!(
            render_notice_from_inputs(
                zero_lock,
                sample_metadata_two_members_one_external(),
                zero_reg
            ),
            Err("notice-lock-metadata-mismatch".to_owned())
        );
        let different_meta = r#"{"workspace_members":["a 0.1.0"],"packages":[{"id":"a 0.1.0","name":"a","version":"0.1.0","source":null,"license":"Apache-2.0","license_file":null},{"id":"other 1.2.3","name":"other","version":"1.2.3","source":"registry+https://github.com/rust-lang/crates.io-index","license":"MIT","license_file":null}]}"#;
        assert_eq!(
            render_notice_from_inputs(sample_cargo_lock_one_external(), different_meta, zero_reg),
            Err("notice-lock-metadata-mismatch".to_owned())
        );

        // Multi-notice rendering inserts blank separator line between consecutive notices.
        let two_notices_reg = format!(
            "{}\n[[records]]\nid = \"LIC-000\"\nsubject = \"B\"\nstatus = \"approved-bundled-asset\"\nowner = \"legal\"\nscope = \"S\"\n\n[[bundled_notices]]\nrecord_id = \"LIC-000\"\ntitle = \"First Sorted\"\nsource = \"https://example.invalid/0\"\nfiles = [\"a.txt\"]\nlicense = \"Apache-2.0\"\nupstream_notice_sha256 = \"d415a8fa133fce3df3a2ae7937fcb5ce7df7b896c16dfc87d6b80916f20db228\"\nupstream_notice_lines = [\"Notice 0\"]\n",
            sample_legal_register()
        );
        let rendered_two = render_notice_from_inputs(
            sample_cargo_lock_one_external(),
            sample_metadata_two_members_one_external(),
            &two_notices_reg,
        );
        assert!(rendered_two.is_ok());
        if let Ok((text, _)) = rendered_two {
            assert!(text.contains(
                "Third-Party Schema and Test-Fixture Notices\n-------------------------------------------\nFirst Sorted\n"
            ));
            assert!(text.contains("  Notice 0\n\nFixture Title\n"));
        }

        // Glob / character-class / gitattributes edge cases.
        assert_eq!(match_char_class(b"[!a]z", b'b'), Ok((true, &b"z"[..])));
        assert_eq!(match_char_class(b"[!a]", b'a'), Ok((false, &b""[..])));
        assert_eq!(match_char_class(b"[^a]", b'b'), Ok((true, &b""[..])));
        assert_eq!(match_char_class(b"[]a]", b']'), Ok((true, &b""[..])));
        assert_eq!(match_char_class(b"[]a]", b'a'), Ok((true, &b""[..])));
        assert_eq!(match_char_class(b"[]a]", b'z'), Ok((false, &b""[..])));
        assert_eq!(match_char_class(b"[\\]]", b']'), Ok((true, &b""[..])));
        assert_eq!(match_char_class(b"[\\a-z]", b'm'), Ok((true, &b""[..])));
        assert_eq!(match_char_class(b"[a-\\]]", b'Z'), Ok((false, &b""[..])));
        assert_eq!(match_char_class(b"[A-\\]]", b'\\'), Ok((true, &b""[..])));
        assert_eq!(match_char_class(b"[a-\\", b'a'), Err(()));
        assert_eq!(match_char_class(b"[\\", b'a'), Err(()));
        assert_eq!(glob_match_root_bytes(b"**ICE", b"NOTICE"), Ok(true));
        assert_eq!(
            gitattributes_pattern_matches_root_filename("/", ""),
            Ok(false)
        );
        assert_eq!(
            gitattributes_pattern_matches_root_filename("**/", ""),
            Ok(false)
        );
        assert!(!validate_gitattributes_lf_rule(
            "#LICENSE text eol=lf\n",
            "#LICENSE"
        ));
    }

    #[test]
    fn legal_parsers_cover_all_error_and_edge_branches() {
        // Non-key-value lines inside Cargo.toml root and member manifests are safely skipped.
        assert_eq!(
            validate_root_cargo_license_declaration(
                "[workspace]\n# comment\nmembers = [\"a\"]\n[workspace.package]\nlicense = \"Apache-2.0\"\n"
            ),
            Ok(())
        );
        assert_eq!(
            validate_root_cargo_license_declaration("[workspace.package]\nlicense = 123\n"),
            Err("license-text-drift".to_owned())
        );
        assert_eq!(
            validate_member_cargo_license_inheritance(
                "[package]\n# comment\nname = \"a\"\nkeywords = [\"security\"]\nlicense.workspace = true\n[dependencies]\nfoo = \"1\"\n"
            ),
            Ok(())
        );

        // Metadata parser edge/type errors
        for bad in [
            r#"{"workspace_members":[""],"packages":[]}"#,
            r#"{"workspace_members":[],"packages":[123]}"#,
            r#"{"workspace_members":[],"packages":[{"name":"a","version":"1"}]}"#,
            r#"{"workspace_members":[],"packages":[{"id":"a","version":"1"}]}"#,
            r#"{"workspace_members":[],"packages":[{"id":"a","name":"a"}]}"#,
            r#"{"workspace_members":[],"packages":[{"id":"a","name":"a","version":"1","license":123}]}"#,
            r#"{"workspace_members":[],"packages":[{"id":"a","name":"a","version":"1","license_file":123}]}"#,
            r#"{"workspace_members":[],"packages":[{"id":"a","name":"a","version":"1","source":123}]}"#,
            r#"{"workspace_members":["a1","a2"],"packages":[{"id":"a1","name":"dup","version":"1","license":"Apache-2.0"},{"id":"a2","name":"dup","version":"2","license":"Apache-2.0"}]}"#,
        ] {
            assert_eq!(
                parse_metadata_license_snapshot(bad),
                Err("invalid-cargo-metadata-json".to_owned()),
                "bad_meta={bad}"
            );
        }

        // Cargo.lock malformed field values and trailing table flush
        for bad in [
            "version = 4\n[[package]]\nname = 123\nversion = \"1\"\n",
            "version = 4\n[[package]]\nname = \"a\"\nversion = 123\n",
            "version = 4\n[[package]]\nname = \"a\"\nversion = \"1\"\nsource = 123\n",
            "version = 4\n[[package]]\nname = \"a\"\n[other]\n",
        ] {
            assert_eq!(
                parse_cargo_lock_external_packages(bad),
                Err("invalid-cargo-lock".to_owned()),
                "bad_lock={bad}"
            );
        }

        // Legal register exhaustive fail-closed checks
        for bad in [
            // Missing first_party_license / duplicate root keys
            "schema_version = 1\n",
            "schema_version = 1\nschema_version = 1\nfirst_party_license = \"Apache-2.0\"\n",
            "schema_version = 1\nfirst_party_license = \"Apache-2.0\"\nfirst_party_license = \"Apache-2.0\"\n",
            "schema_version = 1\nfirst_party_license = \"Apache-2.0\"\nunknown_arr = [\"x\"]\n",
            "schema_version = 1\nfirst_party_license = \"Apache-2.0\"\nnot_a_kv_line\n",
            // Trailing tokens after inline and multiline arrays
            "schema_version = 1\nfirst_party_license = \"Apache-2.0\"\nactive_used_licenses = [\"Apache-2.0\"] trailing\n",
            "schema_version = 1\nfirst_party_license = \"Apache-2.0\"\nactive_used_licenses = [\n\"Apache-2.0\"\n] trailing\n",
            // Record missing fields / unknown key / duplicate key / duplicate id / array in record
            "schema_version = 1\nfirst_party_license = \"Apache-2.0\"\n[[records]]\nsubject = \"S\"\nstatus = \"pending\"\nowner = \"o\"\nscope = \"sc\"\n",
            "schema_version = 1\nfirst_party_license = \"Apache-2.0\"\n[[records]]\nid = \"R1\"\nstatus = \"pending\"\nowner = \"o\"\nscope = \"sc\"\n",
            "schema_version = 1\nfirst_party_license = \"Apache-2.0\"\n[[records]]\nid = \"R1\"\nsubject = \"S\"\nowner = \"o\"\nscope = \"sc\"\n",
            "schema_version = 1\nfirst_party_license = \"Apache-2.0\"\n[[records]]\nid = \"R1\"\nsubject = \"S\"\nstatus = \"pending\"\nscope = \"sc\"\n",
            "schema_version = 1\nfirst_party_license = \"Apache-2.0\"\n[[records]]\nid = \"R1\"\nsubject = \"S\"\nstatus = \"pending\"\nowner = \"o\"\n",
            "schema_version = 1\nfirst_party_license = \"Apache-2.0\"\n[[records]]\nid = \"R1\"\nsubject = \"S\"\nstatus = \"pending\"\nowner = \"o\"\nscope = \"sc\"\nextra = \"bad\"\n",
            "schema_version = 1\nfirst_party_license = \"Apache-2.0\"\n[[records]]\nid = \"R1\"\nid = \"R2\"\nsubject = \"S\"\nstatus = \"pending\"\nowner = \"o\"\nscope = \"sc\"\n",
            "schema_version = 1\nfirst_party_license = \"Apache-2.0\"\n[[records]]\nid = \"R1\"\nsubject = \"S\"\nstatus = \"pending\"\nowner = \"o\"\nscope = \"sc\"\narr = [\"x\"]\n",
            "schema_version = 1\nfirst_party_license = \"Apache-2.0\"\n[[records]]\nid = \"R1\"\nsubject = \"S\"\nstatus = \"pending\"\nowner = \"o\"\nscope = \"sc\"\n[[records]]\nid = \"R1\"\nsubject = \"S2\"\nstatus = \"pending\"\nowner = \"o\"\nscope = \"sc\"\n",
            // Bundled notice missing fields / duplicate arrays / unknown keys / duplicate files / bad upstream digest / flushed before another notice
            "schema_version = 1\nfirst_party_license = \"Apache-2.0\"\n[[records]]\nid = \"L1\"\nsubject = \"S\"\nstatus = \"approved-test-fixture\"\nowner = \"o\"\nscope = \"sc\"\n[[bundled_notices]]\ntitle = \"T\"\nsource = \"S\"\nfiles = [\"a\"]\nlicense = \"Apache-2.0\"\nupstream_notice_sha256 = \"610fb9a67aa23c84d6c820f52dc2b6c3f8119e52e7dcb9dfc490127d38eb733c\"\nupstream_notice_lines = [\"L\"]\n",
            "schema_version = 1\nfirst_party_license = \"Apache-2.0\"\n[[records]]\nid = \"L1\"\nsubject = \"S\"\nstatus = \"approved-test-fixture\"\nowner = \"o\"\nscope = \"sc\"\n[[bundled_notices]]\nrecord_id = \"L1\"\nsource = \"S\"\nfiles = [\"a\"]\nlicense = \"Apache-2.0\"\nupstream_notice_sha256 = \"610fb9a67aa23c84d6c820f52dc2b6c3f8119e52e7dcb9dfc490127d38eb733c\"\nupstream_notice_lines = [\"L\"]\n",
            "schema_version = 1\nfirst_party_license = \"Apache-2.0\"\n[[records]]\nid = \"L1\"\nsubject = \"S\"\nstatus = \"approved-test-fixture\"\nowner = \"o\"\nscope = \"sc\"\n[[bundled_notices]]\nrecord_id = \"L1\"\ntitle = \"T\"\nfiles = [\"a\"]\nlicense = \"Apache-2.0\"\nupstream_notice_sha256 = \"610fb9a67aa23c84d6c820f52dc2b6c3f8119e52e7dcb9dfc490127d38eb733c\"\nupstream_notice_lines = [\"L\"]\n",
            "schema_version = 1\nfirst_party_license = \"Apache-2.0\"\n[[records]]\nid = \"L1\"\nsubject = \"S\"\nstatus = \"approved-test-fixture\"\nowner = \"o\"\nscope = \"sc\"\n[[bundled_notices]]\nrecord_id = \"L1\"\ntitle = \"T\"\nsource = \"S\"\nlicense = \"Apache-2.0\"\nupstream_notice_sha256 = \"610fb9a67aa23c84d6c820f52dc2b6c3f8119e52e7dcb9dfc490127d38eb733c\"\nupstream_notice_lines = [\"L\"]\n",
            "schema_version = 1\nfirst_party_license = \"Apache-2.0\"\n[[records]]\nid = \"L1\"\nsubject = \"S\"\nstatus = \"approved-test-fixture\"\nowner = \"o\"\nscope = \"sc\"\n[[bundled_notices]]\nrecord_id = \"L1\"\ntitle = \"T\"\nsource = \"S\"\nfiles = [\"a\"]\nupstream_notice_sha256 = \"610fb9a67aa23c84d6c820f52dc2b6c3f8119e52e7dcb9dfc490127d38eb733c\"\nupstream_notice_lines = [\"L\"]\n",
            "schema_version = 1\nfirst_party_license = \"Apache-2.0\"\n[[records]]\nid = \"L1\"\nsubject = \"S\"\nstatus = \"approved-test-fixture\"\nowner = \"o\"\nscope = \"sc\"\n[[bundled_notices]]\nrecord_id = \"L1\"\ntitle = \"T\"\nsource = \"S\"\nfiles = [\"a\"]\nlicense = \"Apache-2.0\"\nupstream_notice_lines = [\"L\"]\n",
            "schema_version = 1\nfirst_party_license = \"Apache-2.0\"\n[[records]]\nid = \"L1\"\nsubject = \"S\"\nstatus = \"approved-test-fixture\"\nowner = \"o\"\nscope = \"sc\"\n[[bundled_notices]]\nrecord_id = \"L1\"\ntitle = \"T\"\nsource = \"S\"\nfiles = [\"a\"]\nlicense = \"Apache-2.0\"\nupstream_notice_sha256 = \"0000000000000000000000000000000000000000000000000000000000000000\"\nupstream_notice_lines = [\"L\"]\n",
            "schema_version = 1\nfirst_party_license = \"Apache-2.0\"\n[[records]]\nid = \"L1\"\nsubject = \"S\"\nstatus = \"approved-test-fixture\"\nowner = \"o\"\nscope = \"sc\"\n[[bundled_notices]]\nrecord_id = \"L1\"\ntitle = \"T\"\nsource = \"S\"\nfiles = [\"a\"]\nlicense = \"Apache-2.0\"\nupstream_notice_sha256 = \"610fb9a67aa23c84d6c820f52dc2b6c3f8119e52e7dcb9dfc490127d38eb733c\"\n",
            "schema_version = 1\nfirst_party_license = \"Apache-2.0\"\n[[records]]\nid = \"L1\"\nsubject = \"S\"\nstatus = \"approved-test-fixture\"\nowner = \"o\"\nscope = \"sc\"\n[[bundled_notices]]\nrecord_id = \"L1\"\ntitle = \"T\"\nsource = \"S\"\nfiles = [\"a\", \"a\"]\nlicense = \"Apache-2.0\"\nupstream_notice_sha256 = \"610fb9a67aa23c84d6c820f52dc2b6c3f8119e52e7dcb9dfc490127d38eb733c\"\nupstream_notice_lines = [\"L\"]\n",
            "schema_version = 1\nfirst_party_license = \"Apache-2.0\"\n[[records]]\nid = \"L1\"\nsubject = \"S\"\nstatus = \"approved-test-fixture\"\nowner = \"o\"\nscope = \"sc\"\n[[bundled_notices]]\nrecord_id = \"L1\"\ntitle = \"T\"\nsource = \"S\"\nfiles = [\"a\"]\nfiles = [\"b\"]\nlicense = \"Apache-2.0\"\nupstream_notice_sha256 = \"610fb9a67aa23c84d6c820f52dc2b6c3f8119e52e7dcb9dfc490127d38eb733c\"\nupstream_notice_lines = [\"L\"]\n",
            "schema_version = 1\nfirst_party_license = \"Apache-2.0\"\n[[records]]\nid = \"L1\"\nsubject = \"S\"\nstatus = \"approved-test-fixture\"\nowner = \"o\"\nscope = \"sc\"\n[[bundled_notices]]\nrecord_id = \"L1\"\ntitle = \"T\"\nsource = \"S\"\nfiles = [\"a\"]\nlicense = \"Apache-2.0\"\nupstream_notice_sha256 = \"610fb9a67aa23c84d6c820f52dc2b6c3f8119e52e7dcb9dfc490127d38eb733c\"\nupstream_notice_lines = [\"L\"]\nupstream_notice_lines = [\"L2\"]\n",
            "schema_version = 1\nfirst_party_license = \"Apache-2.0\"\n[[records]]\nid = \"L1\"\nsubject = \"S\"\nstatus = \"approved-test-fixture\"\nowner = \"o\"\nscope = \"sc\"\n[[bundled_notices]]\nrecord_id = \"L1\"\ntitle = \"T\"\nsource = \"S\"\nfiles = [\"a\"]\nlicense = \"Apache-2.0\"\nupstream_notice_sha256 = \"610fb9a67aa23c84d6c820f52dc2b6c3f8119e52e7dcb9dfc490127d38eb733c\"\nupstream_notice_lines = [\"L\"]\nunknown_arr = [\"x\"]\n",
            "schema_version = 1\nfirst_party_license = \"Apache-2.0\"\n[[records]]\nid = \"L1\"\nsubject = \"S\"\nstatus = \"approved-test-fixture\"\nowner = \"o\"\nscope = \"sc\"\n[[bundled_notices]]\nrecord_id = \"L1\"\ntitle = \"T\"\nsource = \"S\"\nfiles = [\"a\"]\nlicense = \"Apache-2.0\"\nupstream_notice_sha256 = \"610fb9a67aa23c84d6c820f52dc2b6c3f8119e52e7dcb9dfc490127d38eb733c\"\nupstream_notice_lines = [\"L\"]\nextra = \"bad\"\n",
        ] {
            assert_eq!(
                parse_legal_register(bad),
                Err("invalid-legal-register".to_owned()),
                "bad_reg={bad}"
            );
        }

        // Bundled notice followed by another [[records]] flushes the pending notice.
        let interleaved = "schema_version = 1\nfirst_party_license = \"Apache-2.0\"\n[[records]]\nid = \"L1\"\nsubject = \"S\"\nstatus = \"approved-test-fixture\"\nowner = \"o\"\nscope = \"sc\"\n[[bundled_notices]]\nrecord_id = \"L1\"\ntitle = \"T\"\nsource = \"S\"\nfiles = [\"a\"]\nlicense = \"Apache-2.0\"\nupstream_notice_sha256 = \"610fb9a67aa23c84d6c820f52dc2b6c3f8119e52e7dcb9dfc490127d38eb733c\"\nupstream_notice_lines = [\"L\"]\n[[records]]\nid = \"L2\"\nsubject = \"S2\"\nstatus = \"pending-legal-signoff\"\nowner = \"o\"\nscope = \"sc\"\n";
        let parsed_interleaved = parse_legal_register(interleaved);
        assert!(parsed_interleaved.is_ok());
        if let Ok(reg) = parsed_interleaved {
            assert_eq!(reg.records.len(), 2);
            assert_eq!(reg.bundled_notices.len(), 1);
        }

        // Malformed `[workspace] members` array fails closed with `license-text-drift`.
        for bad_ws in [
            "[workspace]\nmembers = [\"xtask\"\n",
            "[workspace]\nmembers = \"xtask\"\n",
            "[workspace]\nmembers = [\"xtask\"]\nmembers = [\"crates/munio-contracts\"]\n",
        ] {
            assert_eq!(
                parse_workspace_members(bad_ws),
                Err("license-text-drift".to_owned()),
                "bad_ws={bad_ws}"
            );
        }
    }

    #[test]
    fn filesystem_license_and_notice_entry_points_enforce_all_guards() -> Result<(), String> {
        use std::sync::atomic::{AtomicU64, Ordering};

        struct TempGuard(std::path::PathBuf);
        impl Drop for TempGuard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let base = std::env::var_os("MUNIO_TEST_TMPDIR")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let root = base.join(format!("munio-legal-unit-{}-{seq}", std::process::id()));
        fs::create_dir_all(&root).map_err(|e| format!("mkdir root: {e}"))?;
        let _guard = TempGuard(root.clone());

        // `run_notice` fails closed immediately when toolchain config is absent.
        assert!(run_notice(&root, false).is_err());

        // Seed minimal valid repository layout for `validate_license_text`, `validate_notice`,
        // and `run_notice_with_metadata`.
        fs::create_dir_all(root.join("crates/a")).map_err(|e| format!("mkdir a: {e}"))?;
        fs::create_dir_all(root.join("crates/b")).map_err(|e| format!("mkdir b: {e}"))?;
        fs::create_dir_all(root.join("governance")).map_err(|e| format!("mkdir gov: {e}"))?;
        fs::create_dir_all(root.join("fixtures")).map_err(|e| format!("mkdir fix: {e}"))?;

        let license_bytes = canonical_license_bytes();
        let meta_json = sample_metadata_two_members_one_external();
        let root_cargo = sample_root_cargo();
        fs::write(root.join("LICENSE"), &license_bytes)
            .map_err(|e| format!("write LICENSE: {e}"))?;
        fs::write(root.join(".gitattributes"), sample_gitattributes())
            .map_err(|e| format!("write .gitattributes: {e}"))?;
        fs::write(root.join("crates/a/Cargo.toml"), sample_member_cargo())
            .map_err(|e| format!("write a/Cargo.toml: {e}"))?;
        fs::write(
            root.join("crates/b/Cargo.toml"),
            "[package]\nname = \"b\"\nversion = \"0.1.0\"\nlicense.workspace = true\n",
        )
        .map_err(|e| format!("write b/Cargo.toml: {e}"))?;
        fs::write(root.join("Cargo.lock"), sample_cargo_lock_one_external())
            .map_err(|e| format!("write Cargo.lock: {e}"))?;
        fs::write(
            root.join("governance/legal-register.toml"),
            sample_legal_register(),
        )
        .map_err(|e| format!("write legal-register: {e}"))?;
        fs::write(root.join("fixtures/a.json"), "{}\n")
            .map_err(|e| format!("write a.json: {e}"))?;
        fs::write(root.join("fixtures/b.json"), "{}\n")
            .map_err(|e| format!("write b.json: {e}"))?;

        // License text filesystem validation succeeds, and fails closed when files are missing.
        assert_eq!(validate_license_text(&root, root_cargo, meta_json), Ok(()));
        fs::remove_file(root.join("crates/b/Cargo.toml"))
            .map_err(|e| format!("rm b/Cargo.toml: {e}"))?;
        assert_eq!(
            validate_license_text(&root, root_cargo, meta_json),
            Err("license-text-drift".to_owned())
        );
        fs::write(
            root.join("crates/b/Cargo.toml"),
            "[package]\nname = \"b\"\nversion = \"0.1.0\"\nlicense.workspace = true\n",
        )
        .map_err(|e| format!("restore b/Cargo.toml: {e}"))?;

        // `run_notice_with_metadata(..., false, ...)` fails closed on missing/stale `NOTICE`
        // without mutating disk.
        assert_eq!(
            run_notice_with_metadata(&root, false, meta_json),
            Err("notice-drift".to_owned())
        );
        assert!(!root.join("NOTICE").exists());

        fs::write(root.join("NOTICE"), b"stale\n")
            .map_err(|e| format!("write stale NOTICE: {e}"))?;
        assert_eq!(
            run_notice_with_metadata(&root, false, meta_json),
            Err("notice-drift".to_owned())
        );
        assert_eq!(
            fs::read(root.join("NOTICE")).map_err(|e| format!("read stale NOTICE: {e}"))?,
            b"stale\n"
        );

        // `run_notice_with_metadata(..., true, ...)` writes canonical `NOTICE`, then check passes.
        assert_eq!(run_notice_with_metadata(&root, true, meta_json), Ok(()));
        assert_eq!(run_notice_with_metadata(&root, false, meta_json), Ok(()));
        assert_eq!(validate_notice(&root, meta_json), Ok(()));

        // `.gitattributes` LF rule drift fails `validate_notice`.
        fs::write(root.join(".gitattributes"), "* text=auto eol=lf\n")
            .map_err(|e| format!("write bad .gitattributes: {e}"))?;
        assert_eq!(
            validate_notice(&root, meta_json),
            Err("notice-drift".to_owned())
        );
        fs::write(root.join(".gitattributes"), sample_gitattributes())
            .map_err(|e| format!("restore .gitattributes: {e}"))?;

        // Non-regular bundled fixture path (directory) fails closed on both check and write.
        fs::remove_file(root.join("fixtures/b.json")).map_err(|e| format!("rm b.json: {e}"))?;
        fs::create_dir_all(root.join("fixtures/b.json"))
            .map_err(|e| format!("mkdir b.json: {e}"))?;
        assert_eq!(
            validate_notice(&root, meta_json),
            Err("notice-bundled-file-missing".to_owned())
        );
        assert_eq!(
            run_notice_with_metadata(&root, true, meta_json),
            Err("notice-bundled-file-missing".to_owned())
        );
        Ok(())
    }
}
