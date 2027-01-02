//! Relative path confinement, URI percent-decoding, and community-doc link validation.

use std::fs;
use std::path::{Component, Path, PathBuf};

use crate::policy::{read_confined_optional_bytes, read_text, resolve_confined_existing_path};

use super::RepoStateSnapshot;
use super::markdown::{extract_markdown_heading_slugs, parse_markdown_document};

const REQUIRED_COMMUNITY_DOCS: [&str; 4] = [
    "README.md",
    "SECURITY.md",
    "CONTRIBUTING.md",
    "GOVERNANCE.md",
];
const OPTIONAL_COMMUNITY_DOCS: [&str; 1] = ["SUPPORT.md"];

fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub(crate) fn percent_decode_utf8_once(input: &str) -> Option<String> {
    let mut rest = input.as_bytes();
    let mut decoded = Vec::with_capacity(rest.len());
    while let Some((&first, tail)) = rest.split_first() {
        if first == b'%' {
            let [hi_b, lo_b, remaining @ ..] = tail else {
                return None;
            };
            let hi = decode_hex_nibble(*hi_b)?;
            let lo = decode_hex_nibble(*lo_b)?;
            decoded.push(hi * 16 + lo);
            rest = remaining;
        } else {
            decoded.push(first);
            rest = tail;
        }
    }
    String::from_utf8(decoded).ok()
}

pub(crate) fn split_local_uri_components(target: &str) -> (&str, Option<&str>) {
    let (before_frag, frag) = match target.split_once('#') {
        Some((p, f)) => (p, Some(f)),
        None => (target, None),
    };
    let path = before_frag.split_once('?').map_or(before_frag, |(p, _)| p);
    (path, frag)
}

pub(crate) fn normalize_relative_repo_target(
    doc_rel_path: &str,
    link_path: &str,
) -> Option<PathBuf> {
    if link_path.is_empty()
        || link_path.starts_with('/')
        || link_path.contains('\\')
        || link_path.chars().any(char::is_control)
    {
        return None;
    }
    let parent = Path::new(doc_rel_path)
        .parent()
        .unwrap_or_else(|| Path::new(""));
    let joined = parent.join(link_path.trim_end_matches('/'));
    let mut normalized = PathBuf::new();
    for comp in joined.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(seg) => normalized.push(seg),
            Component::ParentDir => {
                if !normalized.pop() {
                    return None;
                }
            }
            Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    if normalized.as_os_str().is_empty() {
        return None;
    }
    Some(normalized)
}

pub(crate) fn strip_ascii_prefix_ignore_case<'a>(input: &'a str, prefix: &str) -> Option<&'a str> {
    let head = input.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| &input[prefix.len()..])
}

pub(crate) fn is_http_or_https_url(raw: &str) -> bool {
    strip_ascii_prefix_ignore_case(raw, "https://").is_some()
        || strip_ascii_prefix_ignore_case(raw, "http://").is_some()
}

pub(crate) fn extract_github_repo_subpath<'a>(url: &'a str, repo_slug: &str) -> Option<&'a str> {
    let after_scheme = strip_ascii_prefix_ignore_case(url, "https://")
        .or_else(|| strip_ascii_prefix_ignore_case(url, "http://"))?;
    let after_host = strip_ascii_prefix_ignore_case(after_scheme, "github.com/")
        .or_else(|| strip_ascii_prefix_ignore_case(after_scheme, "www.github.com/"))?;
    let after_slug = strip_ascii_prefix_ignore_case(after_host, repo_slug)?;
    after_slug.strip_prefix('/')
}

pub(crate) fn github_repo_route_path(subpath: &str) -> String {
    let path_only = subpath
        .split_once(['?', '#'])
        .map_or(subpath, |(path, _)| path);
    path_only.trim_matches('/').to_ascii_lowercase()
}

pub(crate) fn validate_single_doc_links(
    repo_root: &Path,
    doc_rel_path: &str,
    content: &str,
    repo_slug: &str,
    repo_state: RepoStateSnapshot,
) -> Result<(), String> {
    let parsed = parse_markdown_document(content)?;

    for target in parsed.links {
        if strip_ascii_prefix_ignore_case(&target, "mailto:").is_some() {
            continue;
        }
        if is_http_or_https_url(&target) {
            if let Some(subpath) = extract_github_repo_subpath(&target, repo_slug) {
                let route = github_repo_route_path(subpath);
                if route == "discussions" || route.starts_with("discussions/") {
                    if !repo_state.has_discussions {
                        return Err("doc-link-broken".to_owned());
                    }
                } else if (route == "security/advisories"
                    || route.starts_with("security/advisories/"))
                    && !repo_state.private_vulnerability_reporting
                {
                    return Err("doc-link-broken".to_owned());
                }
            }
            continue;
        }
        if let Some(raw_fragment) = target.strip_prefix('#') {
            if raw_fragment.is_empty() {
                return Err("doc-link-broken".to_owned());
            }
            let fragment = percent_decode_utf8_once(raw_fragment)
                .ok_or_else(|| "doc-link-broken".to_owned())?;
            if !parsed.heading_slugs.contains(&fragment) {
                return Err("doc-link-broken".to_owned());
            }
            continue;
        }

        let (raw_path, raw_fragment) = split_local_uri_components(&target);
        let decoded_path =
            percent_decode_utf8_once(raw_path).ok_or_else(|| "doc-link-broken".to_owned())?;
        let decoded_fragment = match raw_fragment {
            Some(raw_frag) => {
                if raw_frag.is_empty() {
                    return Err("doc-link-broken".to_owned());
                }
                Some(
                    percent_decode_utf8_once(raw_frag)
                        .ok_or_else(|| "doc-link-broken".to_owned())?,
                )
            }
            None => None,
        };
        let Some(rel_target) = normalize_relative_repo_target(doc_rel_path, &decoded_path) else {
            return Err("doc-link-broken".to_owned());
        };
        let full_target = resolve_confined_existing_path(
            repo_root,
            &rel_target,
            decoded_fragment.is_some(),
            false,
        )
        .map_err(|_| "doc-link-broken".to_owned())?;
        if let Some(frag) = decoded_fragment {
            let target_content =
                fs::read_to_string(&full_target).map_err(|_| "doc-link-broken".to_owned())?;
            let slugs = extract_markdown_heading_slugs(&target_content)?;
            if !slugs.contains(&frag) {
                return Err("doc-link-broken".to_owned());
            }
        }
    }
    Ok(())
}

/// Validate all relative links, fragments, and repository-feature links across community docs.
pub(crate) fn validate_community_doc_links(
    repo_root: &Path,
    repo_slug: &str,
    readme_override: Option<&str>,
    repo_state: RepoStateSnapshot,
) -> Result<(), String> {
    for rel in REQUIRED_COMMUNITY_DOCS {
        let owned: String;
        let content = if rel == "README.md"
            && let Some(override_text) = readme_override
        {
            override_text
        } else {
            owned = read_text(repo_root, rel).map_err(|_| "doc-link-broken".to_owned())?;
            &owned
        };
        validate_single_doc_links(repo_root, rel, content, repo_slug, repo_state)?;
    }
    for rel in OPTIONAL_COMMUNITY_DOCS {
        if let Some(bytes) = read_confined_optional_bytes(repo_root, Path::new(rel))
            .map_err(|_| "doc-link-broken".to_owned())?
        {
            let content = String::from_utf8(bytes).map_err(|_| "doc-link-broken".to_owned())?;
            validate_single_doc_links(repo_root, rel, &content, repo_slug, repo_state)?;
        }
    }
    Ok(())
}
