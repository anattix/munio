//! Cryptographic evidence and bootstrap tree-digest verification decisions.

/// Validate that a bootstrap tree digest is exactly 64 lowercase hexadecimal characters.
pub(crate) fn validate_bootstrap_tree_digest(digest: &str) -> Result<(), String> {
    if digest.len() == 64 && digest.bytes().all(is_lower_hex) {
        Ok(())
    } else {
        Err("invalid-bootstrap-tree-digest".to_owned())
    }
}

fn is_lower_hex(byte: u8) -> bool {
    byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
}

/// Extract a flat JSON string field value `"key": "value"`.
fn extract_json_string<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{key}\"");
    let pos = json.find(&needle)?;
    let rest = &json[pos + needle.len()..];
    let after_colon = rest.trim_start().strip_prefix(':')?.trim_start();
    let after_open = after_colon.strip_prefix('"')?;
    let end = after_open.find('"')?;
    Some(&after_open[..end])
}

/// Extract a flat JSON bare token value `"key": <token>` (integer or boolean).
fn extract_json_bare<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{key}\"");
    let pos = json.find(&needle)?;
    let rest = &json[pos + needle.len()..];
    let after_colon = rest.trim_start().strip_prefix(':')?.trim_start();
    let end = after_colon
        .find(|c: char| c == ',' || c == '}' || c.is_ascii_whitespace())
        .unwrap_or(after_colon.len());
    let token = &after_colon[..end];
    if token.is_empty() { None } else { Some(token) }
}

/// Validate a dual-lane maintainer evidence payload against Stage-0 ADR-0002 invariants.
pub(crate) fn validate_evidence_payload(json: &str) -> Result<(), String> {
    let lane =
        extract_json_string(json, "lane").ok_or_else(|| "untrusted-provider-lane".to_owned())?;
    if lane != "claudecode" && lane != "codex" {
        return Err("untrusted-provider-lane".to_owned());
    }

    let verdict = extract_json_string(json, "verdict")
        .ok_or_else(|| "evidence-verdict-not-pass".to_owned())?;
    if verdict != "PASS" {
        return Err("evidence-verdict-not-pass".to_owned());
    }

    let score_raw = extract_json_bare(json, "score")
        .ok_or_else(|| "evidence-score-below-threshold".to_owned())?;
    let score = score_raw
        .parse::<u8>()
        .map_err(|_| "evidence-score-below-threshold".to_owned())?;
    if !(95..=100).contains(&score) {
        return Err("evidence-score-below-threshold".to_owned());
    }

    let sha = extract_json_string(json, "commit_sha")
        .ok_or_else(|| "invalid-evidence-commit-sha".to_owned())?;
    if sha.len() != 40 || !sha.bytes().all(is_lower_hex) {
        return Err("invalid-evidence-commit-sha".to_owned());
    }

    let expired =
        extract_json_bare(json, "expired").ok_or_else(|| "evidence-expired".to_owned())?;
    if expired != "false" {
        return Err("evidence-expired".to_owned());
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bootstrap_tree_digest_requires_64_lowercase_hex_chars() {
        let valid = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        assert_eq!(validate_bootstrap_tree_digest(valid), Ok(()));
        assert_eq!(
            validate_bootstrap_tree_digest("0123456789abcdef"),
            Err("invalid-bootstrap-tree-digest".to_owned())
        );
        let uppercase = "0123456789ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef";
        assert_eq!(
            validate_bootstrap_tree_digest(uppercase),
            Err("invalid-bootstrap-tree-digest".to_owned())
        );
        let non_hex = "g123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        assert_eq!(
            validate_bootstrap_tree_digest(non_hex),
            Err("invalid-bootstrap-tree-digest".to_owned())
        );
    }

    #[test]
    fn evidence_payload_enforces_lane_verdict_score_sha_and_expiry() {
        let sha = "0123456789abcdef0123456789abcdef01234567";
        let claude_ok = format!(
            r#"{{"lane":"claudecode","verdict":"PASS","score":95,"commit_sha":"{sha}","expired":false}}"#
        );
        let codex_ok = format!(
            r#"{{"lane":"codex","verdict":"PASS","score":100,"commit_sha":"{sha}","expired":false}}"#
        );
        assert_eq!(validate_evidence_payload(&claude_ok), Ok(()));
        assert_eq!(validate_evidence_payload(&codex_ok), Ok(()));

        let bad_lane = format!(
            r#"{{"lane":"unknown","verdict":"PASS","score":96,"commit_sha":"{sha}","expired":false}}"#
        );
        assert_eq!(
            validate_evidence_payload(&bad_lane),
            Err("untrusted-provider-lane".to_owned())
        );

        let bad_verdict = format!(
            r#"{{"lane":"claudecode","verdict":"FAIL","score":96,"commit_sha":"{sha}","expired":false}}"#
        );
        assert_eq!(
            validate_evidence_payload(&bad_verdict),
            Err("evidence-verdict-not-pass".to_owned())
        );

        let low_score = format!(
            r#"{{"lane":"claudecode","verdict":"PASS","score":94,"commit_sha":"{sha}","expired":false}}"#
        );
        assert_eq!(
            validate_evidence_payload(&low_score),
            Err("evidence-score-below-threshold".to_owned())
        );

        let high_score = format!(
            r#"{{"lane":"claudecode","verdict":"PASS","score":101,"commit_sha":"{sha}","expired":false}}"#
        );
        assert_eq!(
            validate_evidence_payload(&high_score),
            Err("evidence-score-below-threshold".to_owned())
        );

        let bad_sha = r#"{"lane":"claudecode","verdict":"PASS","score":96,"commit_sha":"short","expired":false}"#;
        assert_eq!(
            validate_evidence_payload(bad_sha),
            Err("invalid-evidence-commit-sha".to_owned())
        );

        let bad_sha_chars = r#"{"lane":"claudecode","verdict":"PASS","score":96,"commit_sha":"g123456789abcdef0123456789abcdef01234567","expired":false}"#;
        assert_eq!(
            validate_evidence_payload(bad_sha_chars),
            Err("invalid-evidence-commit-sha".to_owned())
        );

        let expired = format!(
            r#"{{"lane":"claudecode","verdict":"PASS","score":96,"commit_sha":"{sha}","expired":true}}"#
        );
        assert_eq!(
            validate_evidence_payload(&expired),
            Err("evidence-expired".to_owned())
        );

        assert_eq!(
            validate_evidence_payload("{}"),
            Err("untrusted-provider-lane".to_owned())
        );
        assert_eq!(
            validate_evidence_payload(r#"{"lane":"claudecode"}"#),
            Err("evidence-verdict-not-pass".to_owned())
        );
        assert_eq!(
            validate_evidence_payload(r#"{"lane":"claudecode","verdict":"PASS","score":}"#),
            Err("evidence-score-below-threshold".to_owned())
        );
        assert_eq!(
            validate_evidence_payload(r#"{"lane":"claudecode","verdict":"PASS","score":"nan"}"#),
            Err("evidence-score-below-threshold".to_owned())
        );
        assert_eq!(
            validate_evidence_payload(r#"{"lane":"claudecode","verdict":"PASS","score":96}"#),
            Err("invalid-evidence-commit-sha".to_owned())
        );
        assert_eq!(
            validate_evidence_payload(&format!(
                r#"{{"lane":"claudecode","verdict":"PASS","score":96,"commit_sha":"{sha}"}}"#
            )),
            Err("evidence-expired".to_owned())
        );
    }
}
