//! Fixed signed SSH adapter path validation, canonical MCJ-1 structured stdin encoding, and
//! authenticated structured response parsing (zero shell interpolation, zero encoded script
//! wrappers).

use std::collections::BTreeMap;

use munio_contracts::digest::{DOMAIN_SSH_ADAPTER_EVIDENCE_SHA512_TAG, Sha512Digest};
use munio_contracts::ids::is_canonical_identifier;
use munio_contracts::mcj1::{self, JsonValue};
use munio_crypto::digest::try_sha512_domain;
use munio_execution::{
    AgentlessStepInput, ConnectorStepResult, PostconditionResult, RebootBootObservation,
};

use crate::error::SshError;

/// Maximum byte length of a validated fixed signed adapter path (`256` bytes).
pub const MAX_ADAPTER_PATH_BYTES: usize = 256;

/// Maximum structured MCJ-1 JSON stdin payload transmitted to the fixed adapter (`256 KiB`).
pub const MAX_SSH_STDIN_BYTES: usize = 256 * 1024;

/// Minimum admitted in-box Windows OpenSSH server banner version (`7.9`).
///
/// The banner floor is necessary but not sufficient for admission: live handshakes independently
/// enforce mandatory OpenSSH strict-KEX (`kex-strict-c-v00@openssh.com` /
/// `kex-strict-s-v00@openssh.com`) and the active KEX policy (`mlkem768x25519-sha256` by default,
/// or an explicitly authorized exception KEX floor), whose availability can vary with vendor
/// backports and active exceptions.
pub const MIN_WINDOWS_OPENSSH_VERSION: (u16, u16) = (7, 9);

/// Target platform semantics for the remote fixed signed SSH adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AdapterPlatform {
    /// POSIX / Unix target (Linux, macOS, BSD) using an absolute `/` adapter path.
    Unix,
    /// Windows in-box OpenSSH (`>= 7.9`) target using an absolute `<drive>:\...` adapter path.
    ///
    /// Windows SSH has **no** JEA-equivalence claim (`is_jea_equivalent() == false`).
    WindowsOpenSsh,
}

impl AdapterPlatform {
    /// Returns `false` unconditionally: SSH targets (including Windows OpenSSH) never claim
    /// PowerShell JEA equivalence.
    #[must_use]
    pub const fn is_jea_equivalent(self) -> bool {
        false
    }
}

/// Validate a Unix absolute fixed signed adapter path.
///
/// Rejects relative paths, empty or oversized paths, `..` traversal components, whitespace,
/// control bytes, and every POSIX shell metacharacter so the remote exec command line can never
/// perform shell interpolation or argument splitting.
///
/// # Errors
///
/// Returns [`SshError::Validation`] if the path violates any confinement or metacharacter rule.
pub fn validate_unix_adapter_path(path: &str) -> Result<(), SshError> {
    validate_unix_adapter_path_bytes(path.as_bytes())
}

fn validate_unix_adapter_path_bytes(bytes: &[u8]) -> Result<(), SshError> {
    if bytes.is_empty() || bytes.len() > MAX_ADAPTER_PATH_BYTES {
        return Err(SshError::Validation(
            "unix fixed adapter path must be 1..=256 bytes",
        ));
    }
    if bytes[0] != b'/' || bytes[bytes.len() - 1] == b'/' {
        return Err(SshError::Validation(
            "unix fixed adapter path must be an absolute file path",
        ));
    }
    if !bytes.iter().all(|&b| is_safe_unix_path_byte(b)) {
        return Err(SshError::Validation(
            "unix fixed adapter path contains disallowed or shell-metacharacter bytes",
        ));
    }
    let mut seg_start = 1usize;
    for i in 1..=bytes.len() {
        if i == bytes.len() || bytes[i] == b'/' {
            let segment = &bytes[seg_start..i];
            if segment.is_empty() || segment == b"." || segment == b".." {
                return Err(SshError::Validation(
                    "unix fixed adapter path must not contain empty, `.`, or `..` segments",
                ));
            }
            seg_start = i + 1;
        }
    }
    Ok(())
}

const fn is_safe_unix_path_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'-' | b'_')
}

/// Validate a Windows absolute fixed signed adapter path (`<drive>:\...\.exe`).
///
/// Rejects relative paths, UNC paths, whitespace/quotes/shell metacharacters, traversal
/// segments, trailing-dot or all-dot aliasing segments, Windows reserved device stems (`CON`,
/// `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`, case-insensitively and with or without
/// extensions), and non-`.exe` binaries.
///
/// # Errors
///
/// Returns [`SshError::Validation`] if the path violates confinement, aliasing, or character
/// rules.
pub fn validate_windows_adapter_path(path: &str) -> Result<(), SshError> {
    validate_windows_adapter_path_bytes(path.as_bytes())
}

fn validate_windows_adapter_path_bytes(bytes: &[u8]) -> Result<(), SshError> {
    if bytes.len() < 8 || bytes.len() > MAX_ADAPTER_PATH_BYTES {
        return Err(SshError::Validation(
            "windows fixed adapter path length out of bounds",
        ));
    }
    if !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || bytes[2] != b'\\' {
        return Err(SshError::Validation(
            "windows fixed adapter path must start with `<drive>:\\`",
        ));
    }
    if !bytes[3..].iter().all(|&b| is_safe_windows_path_byte(b)) {
        return Err(SshError::Validation(
            "windows fixed adapter path contains disallowed or shell-metacharacter bytes",
        ));
    }
    if !bytes[bytes.len() - 4..].eq_ignore_ascii_case(b".exe") {
        return Err(SshError::Validation(
            "windows fixed adapter path must point to a `.exe` binary",
        ));
    }
    let mut seg_start = 3usize;
    let mut stem_end = 3usize;
    let mut saw_dot = false;
    for i in 3..=bytes.len() {
        if i == bytes.len() || bytes[i] == b'\\' {
            let segment = &bytes[seg_start..i];
            if segment.is_empty() || segment[segment.len() - 1] == b'.' {
                return Err(SshError::Validation(
                    "windows fixed adapter path must not contain empty, traversal, trailing-dot, or all-dot segments",
                ));
            }
            let stem = &bytes[seg_start..stem_end];
            if is_windows_reserved_device_stem(stem) {
                return Err(SshError::Validation(
                    "windows fixed adapter path must not use a reserved Windows device name",
                ));
            }
            seg_start = i + 1;
            stem_end = seg_start;
            saw_dot = false;
        } else if !saw_dot {
            if bytes[i] == b'.' {
                saw_dot = true;
            } else {
                stem_end = i + 1;
            }
        }
    }
    Ok(())
}

fn is_windows_reserved_device_stem(stem: &[u8]) -> bool {
    match stem {
        [a, b, c] => matches!(
            &[
                a.to_ascii_uppercase(),
                b.to_ascii_uppercase(),
                c.to_ascii_uppercase(),
            ],
            b"CON" | b"PRN" | b"AUX" | b"NUL"
        ),
        [a, b, c, d] => {
            matches!(d, b'1'..=b'9')
                && matches!(
                    &[
                        a.to_ascii_uppercase(),
                        b.to_ascii_uppercase(),
                        c.to_ascii_uppercase(),
                    ],
                    b"COM" | b"LPT"
                )
        }
        _ => false,
    }
}

const fn is_safe_windows_path_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'\\' | b'.' | b'-' | b'_')
}

/// Validated fixed signed adapter specification for an SSH target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixedSignedAdapter {
    platform: AdapterPlatform,
    path: String,
    expected_binary_sha512: Sha512Digest,
}

impl FixedSignedAdapter {
    /// Construct and validate a [`FixedSignedAdapter`].
    ///
    /// # Errors
    ///
    /// Returns [`SshError::Validation`] if `path` fails platform confinement/metacharacter
    /// checks or `expected_binary_sha512` is all-zero.
    pub fn new(
        platform: AdapterPlatform,
        path: impl Into<String>,
        expected_binary_sha512: Sha512Digest,
    ) -> Result<Self, SshError> {
        let path = path.into();
        match platform {
            AdapterPlatform::Unix => validate_unix_adapter_path(&path)?,
            AdapterPlatform::WindowsOpenSsh => validate_windows_adapter_path(&path)?,
        }
        if expected_binary_sha512.as_bytes().iter().all(|&b| b == 0) {
            return Err(SshError::Validation(
                "fixed signed adapter binary digest must not be all-zero",
            ));
        }
        Ok(Self {
            platform,
            path,
            expected_binary_sha512,
        })
    }

    /// Target platform of this fixed adapter.
    #[must_use]
    pub const fn platform(&self) -> AdapterPlatform {
        self.platform
    }

    /// Validated absolute adapter path.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Expected SHA-512 digest of the enrolled remote adapter binary.
    ///
    /// Note: Under the trusted-host execution model, `adapter_binary_sha512` in stdout responses
    /// is self-reported by the adapter and compared against this enrolled digest; it is **not**
    /// independent cryptographic remote binary attestation.
    #[must_use]
    pub const fn expected_binary_sha512(&self) -> Sha512Digest {
        self.expected_binary_sha512
    }

    /// Build the exact fixed SSH exec command string (`"<adapter_path> <subcommand>"`) with
    /// zero caller-controlled arguments or shell interpolation.
    #[must_use]
    pub fn exec_command(&self, operation: TypedSshOperation) -> String {
        format!("{} {}", self.path, operation.subcommand())
    }
}

/// Typed, non-interpolated remote operation dispatched to [`FixedSignedAdapter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TypedSshOperation {
    /// Execute a verified agentless plan step (`invoke-step`).
    InvokeStep,
    /// Independently verify step postconditions (`verify-postcondition`).
    VerifyPostcondition,
    /// Probe post-reboot host boot identity and effect status (`probe-boot-identity`).
    ProbeBootIdentity,
}

impl TypedSshOperation {
    /// Fixed subcommand token appended after the validated adapter binary path.
    #[must_use]
    pub const fn subcommand(self) -> &'static str {
        match self {
            Self::InvokeStep => "invoke-step",
            Self::VerifyPostcondition => "verify-postcondition",
            Self::ProbeBootIdentity => "probe-boot-identity",
        }
    }

    /// Encode `input` as canonical MCJ-1 JSON bytes delivered to the fixed adapter over bounded
    /// structured stdin.
    ///
    /// # Errors
    ///
    /// Returns [`SshError::Validation`] if identifiers are non-canonical, serialization fails,
    /// or encoded bytes exceed [`MAX_SSH_STDIN_BYTES`].
    pub fn encode_structured_stdin(self, input: &AgentlessStepInput) -> Result<Vec<u8>, SshError> {
        if !is_canonical_identifier(&input.target_id) {
            return Err(SshError::Validation(
                "ssh step target_id must be a canonical identifier",
            ));
        }
        if !is_canonical_identifier(&input.step_id) {
            return Err(SshError::Validation(
                "ssh step step_id must be a canonical identifier",
            ));
        }
        let mut obj = BTreeMap::new();
        obj.insert(
            String::from("operation"),
            JsonValue::String(String::from(self.subcommand())),
        );
        obj.insert(
            String::from("target_id"),
            JsonValue::String(input.target_id.clone()),
        );
        obj.insert(
            String::from("step_id"),
            JsonValue::String(input.step_id.clone()),
        );
        obj.insert(
            String::from("impact_class"),
            JsonValue::String(String::from(input.impact_class.as_str())),
        );
        obj.insert(
            String::from("plan_digest"),
            JsonValue::String(input.plan_digest.to_hex()),
        );
        if let Some(sealed) = &input.sealed_refs {
            let payloads: Vec<Sha512Digest> = sealed
                .sealed_payloads()
                .iter()
                .map(|p| *p.envelope_digest())
                .collect();
            insert_sealed_refs_json(
                &mut obj,
                *sealed.sealed_plan_ref().envelope_digest(),
                &payloads,
            );
        }
        finalize_structured_stdin(obj, MAX_SSH_STDIN_BYTES)
    }
}

fn finalize_structured_stdin(
    obj: BTreeMap<String, JsonValue>,
    max_bytes: usize,
) -> Result<Vec<u8>, SshError> {
    let encoded = JsonValue::Object(obj)
        .to_canonical_string()
        .map(String::into_bytes)
        .map_err(|_| SshError::Validation("failed to encode canonical ssh adapter stdin"))?;
    if encoded.len() > max_bytes {
        return Err(SshError::Validation(
            "ssh structured stdin payload exceeds MAX_SSH_STDIN_BYTES",
        ));
    }
    Ok(encoded)
}

fn insert_sealed_refs_json(
    obj: &mut BTreeMap<String, JsonValue>,
    sealed_plan_digest: Sha512Digest,
    sealed_payload_digests: &[Sha512Digest],
) {
    obj.insert(
        String::from("sealed_plan_digest"),
        JsonValue::String(sealed_plan_digest.to_hex()),
    );
    let mut payloads = Vec::with_capacity(sealed_payload_digests.len());
    for d in sealed_payload_digests {
        payloads.push(JsonValue::String(d.to_hex()));
    }
    obj.insert(
        String::from("sealed_payload_digests"),
        JsonValue::Array(payloads),
    );
}

/// Verified structured response parsed from the fixed signed adapter's stdout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdapterResponse {
    /// Step execution outcome (`invoke-step`).
    Step(ConnectorStepResult),
    /// Independent postcondition outcome (`verify-postcondition`).
    Postcondition(PostconditionResult),
    /// Post-reboot boot identity probe (`probe-boot-identity`).
    BootProbe(RebootBootObservation),
}

fn require_string_field<'a>(
    map: &'a BTreeMap<String, JsonValue>,
    key: &str,
) -> Result<&'a str, SshError> {
    match map.get(key) {
        Some(JsonValue::String(s)) => Ok(s.as_str()),
        _ => Err(SshError::Adapter(
            "ssh adapter response missing required string field",
        )),
    }
}

fn require_digest_field(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
) -> Result<Sha512Digest, SshError> {
    let hex = require_string_field(map, key)?;
    Sha512Digest::from_hex(hex)
        .map_err(|_| SshError::Integrity("ssh adapter response contains malformed SHA-512 digest"))
}

const BASE_ADAPTER_RESPONSE_KEYS: [&str; 6] = [
    "adapter_binary_sha512",
    "operation",
    "plan_digest",
    "status",
    "step_id",
    "target_id",
];

const REBOOT_ADAPTER_RESPONSE_KEYS: [&str; 7] = [
    "adapter_binary_sha512",
    "operation",
    "plan_digest",
    "pre_reboot_boot_digest",
    "status",
    "step_id",
    "target_id",
];

const BOOT_PROBE_ADAPTER_RESPONSE_KEYS: [&str; 8] = [
    "adapter_binary_sha512",
    "boot_digest",
    "effect_already_applied",
    "operation",
    "plan_digest",
    "status",
    "step_id",
    "target_id",
];

fn reject_unknown_fields(
    map: &BTreeMap<String, JsonValue>,
    allowed: &[&str],
) -> Result<(), SshError> {
    if map.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err(SshError::Adapter(
            "ssh adapter response contains unexpected JSON object fields",
        ));
    }
    Ok(())
}

/// Authenticated session and request context bound into the domain-separated evidence digest
/// computed by [`parse_adapter_response`].
///
/// Binding `request_sha512`, `session_id_sha512`, `host_identity_kind`, and
/// `host_identity_sha512` into the canonical MCJ-1 evidence envelope establishes provenance to
/// the exact SSH session, pinned host identity, and structured request payload; protocol-level
/// freshness still relies on the trusted-host execution model unless independent remote
/// attestation is layered above SSH stdout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdapterEvidenceContext {
    /// SHA-512 digest of the exact canonical MCJ-1 stdin payload sent to the adapter.
    pub request_sha512: Sha512Digest,
    /// SHA-512 digest of the negotiated SSH exchange hash (`session_id`).
    pub session_id_sha512: Sha512Digest,
    /// Verified host identity policy kind (`"pinned_host_key"` or `"pinned_host_ca"`).
    pub host_identity_kind: &'static str,
    /// Verified host identity SHA-512 digest matching the active handshake.
    pub host_identity_sha512: Sha512Digest,
}

impl AdapterEvidenceContext {
    /// Validate that all bound digests are non-zero and `host_identity_kind` is canonical.
    ///
    /// # Errors
    ///
    /// Returns [`SshError::Validation`] if any digest is all-zero or `host_identity_kind` is
    /// unrecognized.
    pub fn validate(&self) -> Result<(), SshError> {
        if self.request_sha512.as_bytes().iter().all(|&b| b == 0) {
            return Err(SshError::Validation(
                "adapter evidence request_sha512 must not be all-zero",
            ));
        }
        if self.session_id_sha512.as_bytes().iter().all(|&b| b == 0) {
            return Err(SshError::Validation(
                "adapter evidence session_id_sha512 must not be all-zero",
            ));
        }
        if self.host_identity_sha512.as_bytes().iter().all(|&b| b == 0) {
            return Err(SshError::Validation(
                "adapter evidence host_identity_sha512 must not be all-zero",
            ));
        }
        if !matches!(
            self.host_identity_kind,
            "pinned_host_key" | "pinned_host_ca"
        ) {
            return Err(SshError::Validation(
                "adapter evidence host_identity_kind must be `pinned_host_key` or `pinned_host_ca`",
            ));
        }
        Ok(())
    }
}

/// Parse and verify structured JSON stdout emitted by `adapter` for `(operation, input)` and bind
/// the resulting evidence digest to `evidence_ctx`.
///
/// Enforces:
/// - Valid [`AdapterEvidenceContext`] (non-zero request, session, and host identity digests);
/// - Valid UTF-8 whose bytes (after stripping at most a single trailing `\n` or `\r\n` line
///   terminator) equal `val.to_canonical_string()` byte-for-byte (strict canonical MCJ-1 JSON);
/// - Exact per-`(operation, status)` object key set with fail-closed rejection of unknown keys;
/// - `adapter_binary_sha512 == adapter.expected_binary_sha512()` (self-reported binary digest
///   checked under the trusted-host execution model; not independent remote binary attestation);
/// - `operation == operation.subcommand()`, `target_id == input.target_id`,
///   `step_id == input.step_id`, `plan_digest == input.plan_digest`;
/// - Domain-separated evidence SHA-512 digest computed with
///   [`DOMAIN_SSH_ADAPTER_EVIDENCE_SHA512_TAG`] over a canonical MCJ-1 envelope containing
///   `host_identity_kind`, `host_identity_sha512`, `request_sha512`, `response`, and
///   `session_id_sha512`;
/// - Exact status variant for `operation` with non-zero digests.
///
/// # Errors
///
/// Returns [`SshError::Validation`] on invalid `evidence_ctx`, [`SshError::Adapter`] on
/// malformed, non-canonical, or unexpected-field JSON/schema, or [`SshError::Integrity`] on
/// mismatched adapter digest, target/step/plan binding, or invalid evidence/boot digests.
pub fn parse_adapter_response(
    adapter: &FixedSignedAdapter,
    operation: TypedSshOperation,
    input: &AgentlessStepInput,
    stdout: &[u8],
    evidence_ctx: &AdapterEvidenceContext,
) -> Result<AdapterResponse, SshError> {
    evidence_ctx.validate()?;
    let text = std::str::from_utf8(stdout)
        .map_err(|_| SshError::Adapter("ssh adapter stdout is not valid UTF-8"))?;
    let raw_json = text
        .strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(text);
    let val = mcj1::parse(raw_json)
        .map_err(|_| SshError::Adapter("ssh adapter stdout is not valid JSON"))?;
    let canonical = val
        .to_canonical_string()
        .map_err(|_| SshError::Adapter("failed to canonicalize ssh adapter response"))?;
    if raw_json != canonical {
        return Err(SshError::Adapter(
            "ssh adapter stdout must match canonical MCJ-1 JSON byte-for-byte",
        ));
    }
    let JsonValue::Object(map) = &val else {
        return Err(SshError::Adapter(
            "ssh adapter stdout must be a JSON object",
        ));
    };

    let reported_bin = require_digest_field(map, "adapter_binary_sha512")?;
    if reported_bin != adapter.expected_binary_sha512() {
        return Err(SshError::Integrity(
            "ssh adapter self-reported binary SHA-512 digest does not match enrolled digest",
        ));
    }
    if require_string_field(map, "operation")? != operation.subcommand() {
        return Err(SshError::Integrity(
            "ssh adapter response operation does not match requested subcommand",
        ));
    }
    if require_string_field(map, "target_id")? != input.target_id {
        return Err(SshError::Integrity(
            "ssh adapter response target_id does not match step input",
        ));
    }
    if require_string_field(map, "step_id")? != input.step_id {
        return Err(SshError::Integrity(
            "ssh adapter response step_id does not match step input",
        ));
    }
    let reported_plan = require_digest_field(map, "plan_digest")?;
    if reported_plan != input.plan_digest {
        return Err(SshError::Integrity(
            "ssh adapter response plan_digest does not match step input",
        ));
    }

    let mut envelope = BTreeMap::new();
    envelope.insert(
        String::from("host_identity_kind"),
        JsonValue::String(evidence_ctx.host_identity_kind.to_owned()),
    );
    envelope.insert(
        String::from("host_identity_sha512"),
        JsonValue::String(evidence_ctx.host_identity_sha512.to_hex()),
    );
    envelope.insert(
        String::from("request_sha512"),
        JsonValue::String(evidence_ctx.request_sha512.to_hex()),
    );
    envelope.insert(String::from("response"), val.clone());
    envelope.insert(
        String::from("session_id_sha512"),
        JsonValue::String(evidence_ctx.session_id_sha512.to_hex()),
    );
    let canonical_envelope = JsonValue::Object(envelope)
        .to_canonical_string()
        .map_err(|_| SshError::Integrity("failed to canonicalize ssh adapter evidence envelope"))?;
    let evidence_digest = try_sha512_domain(
        DOMAIN_SSH_ADAPTER_EVIDENCE_SHA512_TAG,
        canonical_envelope.as_bytes(),
    )
    .map_err(|_| SshError::Integrity("failed to hash ssh adapter evidence"))?;

    let status = require_string_field(map, "status")?;
    match operation {
        TypedSshOperation::InvokeStep => match status {
            "applied" => {
                reject_unknown_fields(map, &BASE_ADAPTER_RESPONSE_KEYS)?;
                Ok(AdapterResponse::Step(ConnectorStepResult::Applied {
                    evidence_digest,
                }))
            }
            "reboot_required" => {
                reject_unknown_fields(map, &REBOOT_ADAPTER_RESPONSE_KEYS)?;
                let pre_reboot_boot_digest = require_digest_field(map, "pre_reboot_boot_digest")?;
                if pre_reboot_boot_digest.as_bytes().iter().all(|&b| b == 0) {
                    return Err(SshError::Integrity(
                        "ssh adapter pre_reboot_boot_digest must not be all-zero",
                    ));
                }
                Ok(AdapterResponse::Step(ConnectorStepResult::RebootRequired {
                    pre_reboot_boot_digest,
                }))
            }
            "failed" => {
                reject_unknown_fields(map, &BASE_ADAPTER_RESPONSE_KEYS)?;
                Ok(AdapterResponse::Step(ConnectorStepResult::Failed))
            }
            _ => Err(SshError::Adapter(
                "ssh adapter invoke-step returned unrecognized status",
            )),
        },
        TypedSshOperation::VerifyPostcondition => match status {
            "verified" => {
                reject_unknown_fields(map, &BASE_ADAPTER_RESPONSE_KEYS)?;
                Ok(AdapterResponse::Postcondition(
                    PostconditionResult::Verified { evidence_digest },
                ))
            }
            "failed" => {
                reject_unknown_fields(map, &BASE_ADAPTER_RESPONSE_KEYS)?;
                Ok(AdapterResponse::Postcondition(PostconditionResult::Failed))
            }
            _ => Err(SshError::Adapter(
                "ssh adapter verify-postcondition returned unrecognized status",
            )),
        },
        TypedSshOperation::ProbeBootIdentity => {
            if status != "ok" {
                return Err(SshError::Adapter(
                    "ssh adapter probe-boot-identity returned non-ok status",
                ));
            }
            reject_unknown_fields(map, &BOOT_PROBE_ADAPTER_RESPONSE_KEYS)?;
            let boot_digest = require_digest_field(map, "boot_digest")?;
            if boot_digest.as_bytes().iter().all(|&b| b == 0) {
                return Err(SshError::Integrity(
                    "ssh adapter boot_digest must not be all-zero",
                ));
            }
            let Some(JsonValue::Bool(effect_already_applied)) = map.get("effect_already_applied")
            else {
                return Err(SshError::Adapter(
                    "ssh adapter probe-boot-identity missing boolean effect_already_applied",
                ));
            };
            Ok(AdapterResponse::BootProbe(RebootBootObservation {
                boot_digest,
                effect_already_applied: *effect_already_applied,
            }))
        }
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(12)]
    fn kani_unix_adapter_path_rejects_traversal_and_shell_metacharacters() {
        let any_byte: u8 = kani::any();
        if any_byte >= 0x80
            || matches!(
                any_byte,
                b' ' | b';' | b'|' | b'&' | b'$' | b'`' | b'\'' | b'"' | b'\\' | b'\n' | b'\r' | 0
            )
        {
            assert!(!is_safe_unix_path_byte(any_byte));
        }

        let buf: [u8; 8] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= buf.len());
        let slice = &buf[..len];
        let res = validate_unix_adapter_path_bytes(slice);
        kani::cover!(res.is_ok(), "valid unix adapter path reaches acceptance");
        kani::cover!(res.is_err(), "invalid unix adapter path reaches rejection");
        if res.is_ok() {
            assert!(len >= 2 && len <= MAX_ADAPTER_PATH_BYTES);
            assert_eq!(slice[0], b'/');
            assert_ne!(slice[len - 1], b'/');
            for &b in slice {
                assert!(is_safe_unix_path_byte(b));
                assert!(b < 0x80);
                assert!(b != b' ' && b != b';' && b != b'|' && b != b'&' && b != b'$');
                assert!(b != b'`' && b != b'\'' && b != b'"' && b != b'\\' && b != b'\n');
            }
            let mut seg_start = 1usize;
            let mut i = 1usize;
            while i <= len {
                if i == len || slice[i] == b'/' {
                    let seg = &slice[seg_start..i];
                    assert!(!seg.is_empty() && seg != b"." && seg != b"..");
                    seg_start = i + 1;
                }
                i += 1;
            }
        }
    }

    #[kani::proof]
    #[kani::unwind(15)]
    fn kani_windows_adapter_path_rejects_traversal_reserved_and_shell_metacharacters() {
        let any_byte: u8 = kani::any();
        if any_byte >= 0x80
            || matches!(
                any_byte,
                b' ' | b';' | b'|' | b'&' | b'$' | b'`' | b'\'' | b'"' | b'/' | b'\n' | b'\r' | 0
            )
        {
            assert!(!is_safe_windows_path_byte(any_byte));
        }

        let buf: [u8; 11] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= buf.len());
        let slice = &buf[..len];
        let res = validate_windows_adapter_path_bytes(slice);
        kani::cover!(res.is_ok(), "valid windows adapter path reaches acceptance");
        kani::cover!(
            res.is_err(),
            "invalid windows adapter path reaches rejection"
        );
        if res.is_ok() {
            assert!(len >= 8 && len <= MAX_ADAPTER_PATH_BYTES);
            assert!(slice[0].is_ascii_alphabetic());
            assert_eq!(slice[1], b':');
            assert_eq!(slice[2], b'\\');
            assert!(slice[len - 4..].eq_ignore_ascii_case(b".exe"));
            let mut seg_start = 3usize;
            let mut stem_end = 3usize;
            let mut saw_dot = false;
            let mut all_dots = true;
            let mut i = 3usize;
            while i <= len {
                if i == len || slice[i] == b'\\' {
                    let seg = &slice[seg_start..i];
                    assert!(!seg.is_empty() && seg != b"." && seg != b"..");
                    assert!(seg[seg.len() - 1] != b'.');
                    assert!(!all_dots);
                    let stem = &slice[seg_start..stem_end];
                    assert!(!is_windows_reserved_device_stem(stem));
                    seg_start = i + 1;
                    stem_end = seg_start;
                    saw_dot = false;
                    all_dots = true;
                } else {
                    let b = slice[i];
                    assert!(is_safe_windows_path_byte(b));
                    assert!(b < 0x80);
                    assert!(b != b' ' && b != b';' && b != b'|' && b != b'&' && b != b'$');
                    assert!(b != b'`' && b != b'\'' && b != b'"' && b != b'/' && b != b'\n');
                    if b != b'.' {
                        all_dots = false;
                    }
                    if !saw_dot {
                        if b == b'.' {
                            saw_dot = true;
                        } else {
                            stem_end = i + 1;
                        }
                    }
                }
                i += 1;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use munio_approver_verify::subject::ImpactClass;

    use super::*;

    fn sample_digest(byte: u8) -> Sha512Digest {
        Sha512Digest::from_bytes([byte; 64])
    }

    fn sample_input() -> AgentlessStepInput {
        AgentlessStepInput {
            target_id: "host-linux-01".to_owned(),
            step_id: "action-patch-linux".to_owned(),
            impact_class: ImpactClass::StandardChange,
            plan_digest: sample_digest(0x33),
            sealed_refs: None,
        }
    }

    #[test]
    fn adapter_path_validation_unix_and_windows() {
        assert!(!AdapterPlatform::Unix.is_jea_equivalent());
        assert!(!AdapterPlatform::WindowsOpenSsh.is_jea_equivalent());

        let u = FixedSignedAdapter::new(
            AdapterPlatform::Unix,
            "/usr/libexec/munio/munio-ssh-adapter",
            sample_digest(0x11),
        );
        assert!(u.is_ok());
        if let Ok(a) = u {
            assert_eq!(a.platform(), AdapterPlatform::Unix);
            assert_eq!(a.path(), "/usr/libexec/munio/munio-ssh-adapter");
            assert_eq!(
                a.exec_command(TypedSshOperation::InvokeStep),
                "/usr/libexec/munio/munio-ssh-adapter invoke-step"
            );
            assert_eq!(
                a.exec_command(TypedSshOperation::VerifyPostcondition),
                "/usr/libexec/munio/munio-ssh-adapter verify-postcondition"
            );
            assert_eq!(
                a.exec_command(TypedSshOperation::ProbeBootIdentity),
                "/usr/libexec/munio/munio-ssh-adapter probe-boot-identity"
            );
        }

        for bad_unix in [
            "",
            "usr/libexec/adapter",
            "/usr/libexec/",
            "/usr/../bin/sh",
            "/usr/./bin/adapter",
            "/usr//bin/adapter",
            "/usr/bin/adapter;id",
            "/usr/bin/adapter $(id)",
            "/usr/bin/adapter|cat",
            "/usr/bin/adapter&",
            "/usr/bin/adapter`id`",
            "/usr/bin/adapter\nid",
        ] {
            assert!(
                validate_unix_adapter_path(bad_unix).is_err(),
                "must reject {bad_unix:?}"
            );
        }

        let exact_unix = format!("/{}", "a".repeat(MAX_ADAPTER_PATH_BYTES - 1));
        assert!(validate_unix_adapter_path(&exact_unix).is_ok());
        assert!(validate_unix_adapter_path(&format!("{exact_unix}b")).is_err());

        let w = FixedSignedAdapter::new(
            AdapterPlatform::WindowsOpenSsh,
            r"C:\ProgramFiles\Munio\munio-ssh-adapter.exe",
            sample_digest(0x22),
        );
        assert!(w.is_ok());

        for bad_win in [
            "",
            r"C:\a.ex",
            r"1:\Munio\a.exe",
            r"\\server\share\a.exe",
            r"C:/Munio/a.exe",
            r"C:\Munio\..\a.exe",
            r"C:\Munio\.\a.exe",
            r"C:\Munio\\a.exe",
            r"C:\Munio\a.bat",
            r"C:\Program Files\Munio\a.exe",
            r"C:\Munio\a.exe&calc",
            r"C:\Munio.\a.exe",
            r"C:\...\a.exe",
            r"C:\....\a.exe",
            r"C:\CON\a.exe",
            r"C:\con.txt\a.exe",
            r"C:\Munio\CON.exe",
            r"C:\Munio\prn.exe",
            r"C:\Munio\Aux.exe",
            r"C:\Munio\nul.bin.exe",
            r"C:\Munio\COM1.exe",
            r"C:\Munio\com9.exe",
            r"C:\Munio\LPT1.exe",
            r"C:\Munio\lpt9.exe",
        ] {
            assert!(
                validate_windows_adapter_path(bad_win).is_err(),
                "must reject {bad_win:?}"
            );
        }

        // Non-reserved names adjacent to reserved stems remain admitted.
        for ok_win in [
            r"C:\Munio\COM0.exe",
            r"C:\Munio\LPT0.exe",
            r"C:\Munio\COM10.exe",
            r"C:\Munio\CONSOLE.exe",
            r"C:\Munio\adapter.EXE",
        ] {
            assert!(
                validate_windows_adapter_path(ok_win).is_ok(),
                "must accept {ok_win:?}"
            );
        }

        // Exact Windows bounds.
        assert!(validate_windows_adapter_path(r"C:\a.exe").is_ok());
        let exact_win = format!(r"C:\{}.exe", "a".repeat(MAX_ADAPTER_PATH_BYTES - 7));
        assert_eq!(exact_win.len(), MAX_ADAPTER_PATH_BYTES);
        assert!(validate_windows_adapter_path(&exact_win).is_ok());
        assert!(
            validate_windows_adapter_path(&format!(
                r"C:\{}.exe",
                "a".repeat(MAX_ADAPTER_PATH_BYTES - 6)
            ))
            .is_err()
        );

        // Zero digest rejected.
        assert!(
            FixedSignedAdapter::new(
                AdapterPlatform::Unix,
                "/usr/libexec/munio/adapter",
                Sha512Digest::from_bytes([0u8; 64]),
            )
            .is_err()
        );
    }

    #[test]
    fn structured_stdin_and_response_verification() {
        let adapter = FixedSignedAdapter::new(
            AdapterPlatform::Unix,
            "/usr/libexec/munio/munio-ssh-adapter",
            sample_digest(0x44),
        );
        assert!(adapter.is_ok());
        let Ok(adapter) = adapter else {
            return;
        };
        let input = sample_input();

        let stdin = TypedSshOperation::InvokeStep.encode_structured_stdin(&input);
        assert!(stdin.is_ok());
        if let Ok(bytes) = stdin {
            let text = String::from_utf8(bytes);
            assert!(text.is_ok());
            if let Ok(s) = text {
                assert!(s.contains("\"operation\":\"invoke-step\""));
                assert!(s.contains("\"target_id\":\"host-linux-01\""));
            }
        }

        let mut bad_target = input.clone();
        bad_target.target_id = "bad host;id".to_owned();
        assert!(
            TypedSshOperation::InvokeStep
                .encode_structured_stdin(&bad_target)
                .is_err()
        );

        let mut bad_step = input.clone();
        bad_step.step_id = "bad step".to_owned();
        assert!(
            TypedSshOperation::InvokeStep
                .encode_structured_stdin(&bad_step)
                .is_err()
        );

        let make_resp_with_extra = |op: &str, status: &str, extra: &[(&str, JsonValue)]| {
            let mut obj = BTreeMap::new();
            obj.insert(
                String::from("adapter_binary_sha512"),
                JsonValue::String(adapter.expected_binary_sha512().to_hex()),
            );
            obj.insert(String::from("operation"), JsonValue::String(op.to_owned()));
            obj.insert(
                String::from("plan_digest"),
                JsonValue::String(input.plan_digest.to_hex()),
            );
            obj.insert(String::from("status"), JsonValue::String(status.to_owned()));
            obj.insert(
                String::from("step_id"),
                JsonValue::String(input.step_id.clone()),
            );
            obj.insert(
                String::from("target_id"),
                JsonValue::String(input.target_id.clone()),
            );
            for (k, v) in extra {
                obj.insert((*k).to_owned(), v.clone());
            }
            JsonValue::Object(obj)
                .to_canonical_string()
                .unwrap_or_default()
        };

        let evidence_ctx = AdapterEvidenceContext {
            request_sha512: sample_digest(0xA1),
            session_id_sha512: sample_digest(0xB2),
            host_identity_kind: "pinned_host_key",
            host_identity_sha512: sample_digest(0xC3),
        };
        let expected_envelope_digest = |canonical_resp: &str, ctx: &AdapterEvidenceContext| {
            let envelope = format!(
                r#"{{"host_identity_kind":"{}","host_identity_sha512":"{}","request_sha512":"{}","response":{canonical_resp},"session_id_sha512":"{}"}}"#,
                ctx.host_identity_kind,
                ctx.host_identity_sha512.to_hex(),
                ctx.request_sha512.to_hex(),
                ctx.session_id_sha512.to_hex(),
            );
            try_sha512_domain(DOMAIN_SSH_ADAPTER_EVIDENCE_SHA512_TAG, envelope.as_bytes())
        };

        // Applied (bare, single trailing LF, and single trailing CRLF all accepted) with
        // domain-separated contextualized evidence digest verified against known-answer digest.
        let applied_canonical = make_resp_with_extra("invoke-step", "applied", &[]);
        let expected_applied_digest = expected_envelope_digest(&applied_canonical, &evidence_ctx);
        let raw_unseparated_digest = munio_crypto::digest::try_sha512(applied_canonical.as_bytes());
        assert!(expected_applied_digest.is_ok());
        assert!(raw_unseparated_digest.is_ok());
        for suffix in ["", "\n", "\r\n"] {
            let r1 = parse_adapter_response(
                &adapter,
                TypedSshOperation::InvokeStep,
                &input,
                format!("{applied_canonical}{suffix}").as_bytes(),
                &evidence_ctx,
            );
            assert!(matches!(
                r1,
                Ok(AdapterResponse::Step(ConnectorStepResult::Applied {
                    evidence_digest
                })) if Ok(evidence_digest) == expected_applied_digest
                    && Ok(evidence_digest) != raw_unseparated_digest
            ));
        }

        // Changing any bound context field alters the evidence digest; invalid contexts fail closed.
        let alt_ctxs = [
            AdapterEvidenceContext {
                request_sha512: sample_digest(0xAA),
                ..evidence_ctx
            },
            AdapterEvidenceContext {
                session_id_sha512: sample_digest(0xBB),
                ..evidence_ctx
            },
            AdapterEvidenceContext {
                host_identity_kind: "pinned_host_ca",
                ..evidence_ctx
            },
            AdapterEvidenceContext {
                host_identity_sha512: sample_digest(0xCC),
                ..evidence_ctx
            },
        ];
        for alt in alt_ctxs {
            let r_alt = parse_adapter_response(
                &adapter,
                TypedSshOperation::InvokeStep,
                &input,
                applied_canonical.as_bytes(),
                &alt,
            );
            assert!(matches!(
                r_alt,
                Ok(AdapterResponse::Step(ConnectorStepResult::Applied {
                    evidence_digest
                })) if Ok(evidence_digest) != expected_applied_digest
            ));
        }
        let zero_d = Sha512Digest::from_bytes([0u8; 64]);
        for bad_ctx in [
            AdapterEvidenceContext {
                request_sha512: zero_d,
                ..evidence_ctx
            },
            AdapterEvidenceContext {
                session_id_sha512: zero_d,
                ..evidence_ctx
            },
            AdapterEvidenceContext {
                host_identity_sha512: zero_d,
                ..evidence_ctx
            },
            AdapterEvidenceContext {
                host_identity_kind: "tofu",
                ..evidence_ctx
            },
        ] {
            assert!(matches!(
                parse_adapter_response(
                    &adapter,
                    TypedSshOperation::InvokeStep,
                    &input,
                    applied_canonical.as_bytes(),
                    &bad_ctx,
                ),
                Err(SshError::Validation(_))
            ));
        }

        // Non-canonical JSON (unsorted keys, whitespace padding, double newline) rejected.
        let unsorted_keys = format!(
            r#"{{"target_id":"{}","adapter_binary_sha512":"{}","operation":"invoke-step","plan_digest":"{}","status":"applied","step_id":"{}"}}"#,
            input.target_id,
            adapter.expected_binary_sha512().to_hex(),
            input.plan_digest.to_hex(),
            input.step_id,
        );
        for non_canonical in [
            unsorted_keys,
            format!(" {applied_canonical}"),
            format!("{applied_canonical} "),
            format!("{applied_canonical}\n\n"),
            applied_canonical.replace(':', ": "),
        ] {
            assert!(
                matches!(
                    parse_adapter_response(
                        &adapter,
                        TypedSshOperation::InvokeStep,
                        &input,
                        non_canonical.as_bytes(),
                        &evidence_ctx,
                    ),
                    Err(SshError::Adapter(_))
                ),
                "must reject non-canonical stdout: {non_canonical:?}"
            );
        }

        // Unknown extra keys rejected across every (operation, status) combination.
        let boot_hex = sample_digest(0x77).to_hex();
        for (op, status, extra) in [
            (
                TypedSshOperation::InvokeStep,
                "applied",
                vec![("extra", JsonValue::String("sneaky".to_owned()))],
            ),
            (
                TypedSshOperation::InvokeStep,
                "failed",
                vec![("extra", JsonValue::Bool(true))],
            ),
            (
                TypedSshOperation::InvokeStep,
                "reboot_required",
                vec![
                    (
                        "pre_reboot_boot_digest",
                        JsonValue::String(boot_hex.clone()),
                    ),
                    ("extra", JsonValue::String("sneaky".to_owned())),
                ],
            ),
            (
                TypedSshOperation::VerifyPostcondition,
                "verified",
                vec![("extra", JsonValue::String("sneaky".to_owned()))],
            ),
            (
                TypedSshOperation::VerifyPostcondition,
                "failed",
                vec![("extra", JsonValue::String("sneaky".to_owned()))],
            ),
            (
                TypedSshOperation::ProbeBootIdentity,
                "ok",
                vec![
                    ("boot_digest", JsonValue::String(boot_hex.clone())),
                    ("effect_already_applied", JsonValue::Bool(true)),
                    ("extra", JsonValue::String("sneaky".to_owned())),
                ],
            ),
        ] {
            let payload = make_resp_with_extra(op.subcommand(), status, &extra);
            assert!(
                matches!(
                    parse_adapter_response(&adapter, op, &input, payload.as_bytes(), &evidence_ctx),
                    Err(SshError::Adapter(_))
                ),
                "must reject unknown fields for {:?}/{status}",
                op
            );
        }

        // Reboot required (valid + zero-digest rejected).
        let r2 = parse_adapter_response(
            &adapter,
            TypedSshOperation::InvokeStep,
            &input,
            make_resp_with_extra(
                "invoke-step",
                "reboot_required",
                &[(
                    "pre_reboot_boot_digest",
                    JsonValue::String(boot_hex.clone()),
                )],
            )
            .as_bytes(),
            &evidence_ctx,
        );
        assert!(matches!(
            r2,
            Ok(AdapterResponse::Step(ConnectorStepResult::RebootRequired {
                pre_reboot_boot_digest
            })) if pre_reboot_boot_digest == sample_digest(0x77)
        ));

        let zero_hex = Sha512Digest::from_bytes([0u8; 64]).to_hex();
        assert!(matches!(
            parse_adapter_response(
                &adapter,
                TypedSshOperation::InvokeStep,
                &input,
                make_resp_with_extra(
                    "invoke-step",
                    "reboot_required",
                    &[(
                        "pre_reboot_boot_digest",
                        JsonValue::String(zero_hex.clone()),
                    )],
                )
                .as_bytes(),
                &evidence_ctx,
            ),
            Err(SshError::Integrity(_))
        ));

        // Failed.
        let r3 = parse_adapter_response(
            &adapter,
            TypedSshOperation::InvokeStep,
            &input,
            make_resp_with_extra("invoke-step", "failed", &[]).as_bytes(),
            &evidence_ctx,
        );
        assert_eq!(r3, Ok(AdapterResponse::Step(ConnectorStepResult::Failed)));

        // Postcondition verified / failed / unknown (also verify domain-separated evidence digest).
        let post_verified_canonical = make_resp_with_extra("verify-postcondition", "verified", &[]);
        let expected_post_digest =
            expected_envelope_digest(&post_verified_canonical, &evidence_ctx);
        let post_verified = parse_adapter_response(
            &adapter,
            TypedSshOperation::VerifyPostcondition,
            &input,
            post_verified_canonical.as_bytes(),
            &evidence_ctx,
        );
        assert!(matches!(
            post_verified,
            Ok(AdapterResponse::Postcondition(
                PostconditionResult::Verified { evidence_digest }
            )) if Ok(evidence_digest) == expected_post_digest
        ));
        let post_failed = parse_adapter_response(
            &adapter,
            TypedSshOperation::VerifyPostcondition,
            &input,
            make_resp_with_extra("verify-postcondition", "failed", &[]).as_bytes(),
            &evidence_ctx,
        );
        assert_eq!(
            post_failed,
            Ok(AdapterResponse::Postcondition(PostconditionResult::Failed))
        );
        assert!(
            parse_adapter_response(
                &adapter,
                TypedSshOperation::VerifyPostcondition,
                &input,
                make_resp_with_extra("verify-postcondition", "unknown", &[]).as_bytes(),
                &evidence_ctx,
            )
            .is_err()
        );

        // Probe boot identity.
        let b1 = parse_adapter_response(
            &adapter,
            TypedSshOperation::ProbeBootIdentity,
            &input,
            make_resp_with_extra(
                "probe-boot-identity",
                "ok",
                &[
                    ("boot_digest", JsonValue::String(boot_hex.clone())),
                    ("effect_already_applied", JsonValue::Bool(true)),
                ],
            )
            .as_bytes(),
            &evidence_ctx,
        );
        assert_eq!(
            b1,
            Ok(AdapterResponse::BootProbe(RebootBootObservation {
                boot_digest: sample_digest(0x77),
                effect_already_applied: true,
            }))
        );
        assert!(
            parse_adapter_response(
                &adapter,
                TypedSshOperation::ProbeBootIdentity,
                &input,
                make_resp_with_extra(
                    "probe-boot-identity",
                    "ok",
                    &[
                        ("boot_digest", JsonValue::String(zero_hex)),
                        ("effect_already_applied", JsonValue::Bool(false)),
                    ],
                )
                .as_bytes(),
                &evidence_ctx,
            )
            .is_err()
        );
        assert!(
            parse_adapter_response(
                &adapter,
                TypedSshOperation::ProbeBootIdentity,
                &input,
                make_resp_with_extra("probe-boot-identity", "error", &[]).as_bytes(),
                &evidence_ctx,
            )
            .is_err()
        );
        assert!(
            parse_adapter_response(
                &adapter,
                TypedSshOperation::ProbeBootIdentity,
                &input,
                make_resp_with_extra(
                    "probe-boot-identity",
                    "ok",
                    &[("boot_digest", JsonValue::String(boot_hex))],
                )
                .as_bytes(),
                &evidence_ctx,
            )
            .is_err()
        );

        // Tampered adapter binary digest rejected.
        let wrong_bin = format!(
            r#"{{"adapter_binary_sha512":"{}","operation":"invoke-step","plan_digest":"{}","status":"applied","step_id":"{}","target_id":"{}"}}"#,
            sample_digest(0x99).to_hex(),
            input.plan_digest.to_hex(),
            input.step_id,
            input.target_id,
        );
        assert!(matches!(
            parse_adapter_response(
                &adapter,
                TypedSshOperation::InvokeStep,
                &input,
                wrong_bin.as_bytes(),
                &evidence_ctx,
            ),
            Err(SshError::Integrity(_))
        ));

        // Mismatched operation / target / step / plan / unknown status / missing or malformed fields.
        assert!(matches!(
            parse_adapter_response(
                &adapter,
                TypedSshOperation::InvokeStep,
                &input,
                make_resp_with_extra("verify-postcondition", "applied", &[]).as_bytes(),
                &evidence_ctx,
            ),
            Err(SshError::Integrity(_))
        ));
        let wrong_target = format!(
            r#"{{"adapter_binary_sha512":"{}","operation":"invoke-step","plan_digest":"{}","status":"applied","step_id":"{}","target_id":"other-host"}}"#,
            adapter.expected_binary_sha512().to_hex(),
            input.plan_digest.to_hex(),
            input.step_id,
        );
        assert!(matches!(
            parse_adapter_response(
                &adapter,
                TypedSshOperation::InvokeStep,
                &input,
                wrong_target.as_bytes(),
                &evidence_ctx,
            ),
            Err(SshError::Integrity(_))
        ));
        let wrong_step = format!(
            r#"{{"adapter_binary_sha512":"{}","operation":"invoke-step","plan_digest":"{}","status":"applied","step_id":"other-action","target_id":"{}"}}"#,
            adapter.expected_binary_sha512().to_hex(),
            input.plan_digest.to_hex(),
            input.target_id,
        );
        assert!(matches!(
            parse_adapter_response(
                &adapter,
                TypedSshOperation::InvokeStep,
                &input,
                wrong_step.as_bytes(),
                &evidence_ctx,
            ),
            Err(SshError::Integrity(_))
        ));
        let wrong_plan = format!(
            r#"{{"adapter_binary_sha512":"{}","operation":"invoke-step","plan_digest":"{}","status":"applied","step_id":"{}","target_id":"{}"}}"#,
            adapter.expected_binary_sha512().to_hex(),
            sample_digest(0xEE).to_hex(),
            input.step_id,
            input.target_id,
        );
        assert!(matches!(
            parse_adapter_response(
                &adapter,
                TypedSshOperation::InvokeStep,
                &input,
                wrong_plan.as_bytes(),
                &evidence_ctx,
            ),
            Err(SshError::Integrity(_))
        ));
        let bad_hex_plan = format!(
            r#"{{"adapter_binary_sha512":"{}","operation":"invoke-step","plan_digest":"not-a-hex-digest","status":"applied","step_id":"{}","target_id":"{}"}}"#,
            adapter.expected_binary_sha512().to_hex(),
            input.step_id,
            input.target_id,
        );
        assert!(matches!(
            parse_adapter_response(
                &adapter,
                TypedSshOperation::InvokeStep,
                &input,
                bad_hex_plan.as_bytes(),
                &evidence_ctx,
            ),
            Err(SshError::Integrity(_))
        ));
        let missing_status = format!(
            r#"{{"adapter_binary_sha512":"{}","operation":"invoke-step","plan_digest":"{}","step_id":"{}","target_id":"{}"}}"#,
            adapter.expected_binary_sha512().to_hex(),
            input.plan_digest.to_hex(),
            input.step_id,
            input.target_id,
        );
        assert!(matches!(
            parse_adapter_response(
                &adapter,
                TypedSshOperation::InvokeStep,
                &input,
                missing_status.as_bytes(),
                &evidence_ctx,
            ),
            Err(SshError::Adapter(_))
        ));
        assert!(matches!(
            parse_adapter_response(
                &adapter,
                TypedSshOperation::InvokeStep,
                &input,
                make_resp_with_extra("invoke-step", "unexpected", &[]).as_bytes(),
                &evidence_ctx,
            ),
            Err(SshError::Adapter(_))
        ));
        assert!(matches!(
            parse_adapter_response(
                &adapter,
                TypedSshOperation::InvokeStep,
                &input,
                make_resp_with_extra("invoke-step", "reboot_required", &[]).as_bytes(),
                &evidence_ctx,
            ),
            Err(SshError::Adapter(_))
        ));
        assert!(
            parse_adapter_response(
                &adapter,
                TypedSshOperation::InvokeStep,
                &input,
                b"[1,2]",
                &evidence_ctx,
            )
            .is_err()
        );
        assert!(
            parse_adapter_response(
                &adapter,
                TypedSshOperation::InvokeStep,
                &input,
                b"{not-json",
                &evidence_ctx,
            )
            .is_err()
        );
        assert!(
            parse_adapter_response(
                &adapter,
                TypedSshOperation::InvokeStep,
                &input,
                &[0xFF, 0xFE],
                &evidence_ctx,
            )
            .is_err()
        );
    }

    #[test]
    fn sealed_refs_json_helper_encodes_plan_and_payload_digests() {
        assert_eq!(MAX_SSH_STDIN_BYTES, 262_144);
        assert!(validate_windows_adapter_path(r"C:munio\adapter.exe").is_err());
        assert!(validate_windows_adapter_path(r"C;\munio\adapter.exe").is_err());

        let mut obj = BTreeMap::new();
        let plan_d = sample_digest(0xA1);
        let payload_first = sample_digest(0xB2);
        let payload_second = sample_digest(0xC3);
        insert_sealed_refs_json(&mut obj, plan_d, &[payload_first, payload_second]);
        assert_eq!(
            obj.get("sealed_plan_digest"),
            Some(&JsonValue::String(plan_d.to_hex()))
        );
        assert_eq!(
            obj.get("sealed_payload_digests"),
            Some(&JsonValue::Array(vec![
                JsonValue::String(payload_first.to_hex()),
                JsonValue::String(payload_second.to_hex()),
            ]))
        );

        let exact = finalize_structured_stdin(obj.clone(), MAX_SSH_STDIN_BYTES);
        assert!(exact.is_ok());
        if let Ok(bytes) = exact {
            assert!(finalize_structured_stdin(obj.clone(), bytes.len()).is_ok());
            assert!(finalize_structured_stdin(obj.clone(), bytes.len() - 1).is_err());
            assert!(finalize_structured_stdin(obj, bytes.len() - 2).is_err());
        }
    }
}
