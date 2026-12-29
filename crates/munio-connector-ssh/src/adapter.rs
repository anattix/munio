//! Fixed signed SSH adapter path validation, canonical MCJ-1 structured stdin encoding, and
//! authenticated structured response parsing (zero shell interpolation, zero encoded script
//! wrappers).

use std::collections::BTreeMap;

use munio_contracts::digest::Sha512Digest;
use munio_contracts::ids::is_canonical_identifier;
use munio_contracts::mcj1::{self, JsonValue};
use munio_crypto::digest::try_sha512;
use munio_execution::{
    AgentlessStepInput, ConnectorStepResult, PostconditionResult, RebootBootObservation,
};

use crate::error::SshError;

/// Maximum byte length of a validated fixed signed adapter path (`256` bytes).
pub const MAX_ADAPTER_PATH_BYTES: usize = 256;

/// Maximum structured MCJ-1 JSON stdin payload transmitted to the fixed adapter (`256 KiB`).
pub const MAX_SSH_STDIN_BYTES: usize = 256 * 1024;

/// Minimum admitted in-box Windows OpenSSH server version (`7.9`).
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
    if path.is_empty() || path.len() > MAX_ADAPTER_PATH_BYTES {
        return Err(SshError::Validation(
            "unix fixed adapter path must be 1..=256 bytes",
        ));
    }
    if !path.starts_with('/') || path.ends_with('/') {
        return Err(SshError::Validation(
            "unix fixed adapter path must be an absolute file path",
        ));
    }
    if !path.bytes().all(is_safe_unix_path_byte) {
        return Err(SshError::Validation(
            "unix fixed adapter path contains disallowed or shell-metacharacter bytes",
        ));
    }
    for segment in path.as_bytes()[1..].split(|&b| b == b'/') {
        if segment.is_empty() || segment == b"." || segment == b".." {
            return Err(SshError::Validation(
                "unix fixed adapter path must not contain empty, `.`, or `..` segments",
            ));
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
/// segments, and non-`.exe` binaries.
///
/// # Errors
///
/// Returns [`SshError::Validation`] if the path violates confinement or character rules.
pub fn validate_windows_adapter_path(path: &str) -> Result<(), SshError> {
    if path.len() < 8 || path.len() > MAX_ADAPTER_PATH_BYTES {
        return Err(SshError::Validation(
            "windows fixed adapter path length out of bounds",
        ));
    }
    let bytes = path.as_bytes();
    if !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || bytes[2] != b'\\' {
        return Err(SshError::Validation(
            "windows fixed adapter path must start with `<drive>:\\`",
        ));
    }
    if !path[3..].bytes().all(is_safe_windows_path_byte) {
        return Err(SshError::Validation(
            "windows fixed adapter path contains disallowed or shell-metacharacter bytes",
        ));
    }
    if !path.to_ascii_lowercase().ends_with(".exe") {
        return Err(SshError::Validation(
            "windows fixed adapter path must point to a `.exe` binary",
        ));
    }
    for segment in path[3..].split('\\') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(SshError::Validation(
                "windows fixed adapter path must not contain empty, `.`, or `..` segments",
            ));
        }
    }
    Ok(())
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

    /// Expected SHA-512 digest of the signed remote adapter binary.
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

/// Parse and verify structured JSON stdout emitted by `adapter` for `(operation, input)`.
///
/// Enforces:
/// - Valid UTF-8 canonical JSON object;
/// - `adapter_binary_sha512 == adapter.expected_binary_sha512()`;
/// - `operation == operation.subcommand()`, `target_id == input.target_id`,
///   `step_id == input.step_id`, `plan_digest == input.plan_digest`;
/// - Exact status variant for `operation` with non-zero digests.
///
/// # Errors
///
/// Returns [`SshError::Adapter`] on malformed JSON/schema or [`SshError::Integrity`] on
/// mismatched adapter digest, target/step/plan binding, or invalid evidence/boot digests.
pub fn parse_adapter_response(
    adapter: &FixedSignedAdapter,
    operation: TypedSshOperation,
    input: &AgentlessStepInput,
    stdout: &[u8],
) -> Result<AdapterResponse, SshError> {
    let text = std::str::from_utf8(stdout)
        .map_err(|_| SshError::Adapter("ssh adapter stdout is not valid UTF-8"))?;
    let val = mcj1::parse(text.trim())
        .map_err(|_| SshError::Adapter("ssh adapter stdout is not valid JSON"))?;
    let JsonValue::Object(map) = &val else {
        return Err(SshError::Adapter(
            "ssh adapter stdout must be a JSON object",
        ));
    };

    let reported_bin = require_digest_field(map, "adapter_binary_sha512")?;
    if reported_bin != adapter.expected_binary_sha512() {
        return Err(SshError::Integrity(
            "ssh adapter binary SHA-512 attestation does not match enrolled digest",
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

    let canonical_bytes = val
        .to_canonical_string()
        .map(String::into_bytes)
        .map_err(|_| SshError::Adapter("failed to canonicalize ssh adapter response"))?;
    let evidence_digest = try_sha512(&canonical_bytes)
        .map_err(|_| SshError::Integrity("failed to hash ssh adapter evidence"))?;

    let status = require_string_field(map, "status")?;
    match operation {
        TypedSshOperation::InvokeStep => match status {
            "applied" => Ok(AdapterResponse::Step(ConnectorStepResult::Applied {
                evidence_digest,
            })),
            "reboot_required" => {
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
            "failed" => Ok(AdapterResponse::Step(ConnectorStepResult::Failed)),
            _ => Err(SshError::Adapter(
                "ssh adapter invoke-step returned unrecognized status",
            )),
        },
        TypedSshOperation::VerifyPostcondition => match status {
            "verified" => Ok(AdapterResponse::Postcondition(
                PostconditionResult::Verified { evidence_digest },
            )),
            "failed" => Ok(AdapterResponse::Postcondition(PostconditionResult::Failed)),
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
    #[kani::unwind(10)]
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

        let b1: u8 = kani::any();
        let b2: u8 = kani::any();
        let b3: u8 = kani::any();
        let b4: u8 = kani::any();
        kani::assume(b1 < 0x80 && b2 < 0x80 && b3 < 0x80 && b4 < 0x80);
        let raw = [b'/', b'a', b'/', b1, b2, b3, b4];
        if let Ok(path) = std::str::from_utf8(&raw) {
            let res = validate_unix_adapter_path(path);
            kani::cover!(res.is_ok(), "valid unix adapter path reaches acceptance");
            kani::cover!(res.is_err(), "invalid unix adapter path reaches rejection");
            if res.is_ok() {
                for &b in &raw {
                    assert!(is_safe_unix_path_byte(b));
                    assert!(b != b' ' && b != b';' && b != b'|' && b != b'&' && b != b'$');
                    assert!(b != b'`' && b != b'\'' && b != b'"' && b != b'\\' && b != b'\n');
                }
                assert!(!path.ends_with('/'));
                for seg in raw[1..].split(|&b| b == b'/') {
                    assert!(!seg.is_empty() && seg != b"." && seg != b"..");
                }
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
        ] {
            assert!(
                validate_windows_adapter_path(bad_win).is_err(),
                "must reject {bad_win:?}"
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

        let make_resp = |op: &str, status: &str, extra: &str| {
            format!(
                r#"{{"adapter_binary_sha512":"{}","operation":"{}","target_id":"{}","step_id":"{}","plan_digest":"{}","status":"{}"{}}}"#,
                adapter.expected_binary_sha512().to_hex(),
                op,
                input.target_id,
                input.step_id,
                input.plan_digest.to_hex(),
                status,
                extra
            )
        };

        // Applied.
        let r1 = parse_adapter_response(
            &adapter,
            TypedSshOperation::InvokeStep,
            &input,
            make_resp("invoke-step", "applied", "").as_bytes(),
        );
        assert!(matches!(
            r1,
            Ok(AdapterResponse::Step(ConnectorStepResult::Applied { .. }))
        ));

        // Reboot required (valid + zero-digest rejected).
        let boot_hex = sample_digest(0x77).to_hex();
        let r2 = parse_adapter_response(
            &adapter,
            TypedSshOperation::InvokeStep,
            &input,
            make_resp(
                "invoke-step",
                "reboot_required",
                &format!(r#","pre_reboot_boot_digest":"{boot_hex}""#),
            )
            .as_bytes(),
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
                make_resp(
                    "invoke-step",
                    "reboot_required",
                    &format!(r#","pre_reboot_boot_digest":"{zero_hex}""#),
                )
                .as_bytes(),
            ),
            Err(SshError::Integrity(_))
        ));

        // Failed.
        let r3 = parse_adapter_response(
            &adapter,
            TypedSshOperation::InvokeStep,
            &input,
            make_resp("invoke-step", "failed", "").as_bytes(),
        );
        assert_eq!(r3, Ok(AdapterResponse::Step(ConnectorStepResult::Failed)));

        // Postcondition verified / failed / unknown.
        let p1 = parse_adapter_response(
            &adapter,
            TypedSshOperation::VerifyPostcondition,
            &input,
            make_resp("verify-postcondition", "verified", "").as_bytes(),
        );
        assert!(matches!(
            p1,
            Ok(AdapterResponse::Postcondition(
                PostconditionResult::Verified { .. }
            ))
        ));
        let p2 = parse_adapter_response(
            &adapter,
            TypedSshOperation::VerifyPostcondition,
            &input,
            make_resp("verify-postcondition", "failed", "").as_bytes(),
        );
        assert_eq!(
            p2,
            Ok(AdapterResponse::Postcondition(PostconditionResult::Failed))
        );
        assert!(
            parse_adapter_response(
                &adapter,
                TypedSshOperation::VerifyPostcondition,
                &input,
                make_resp("verify-postcondition", "unknown", "").as_bytes(),
            )
            .is_err()
        );

        // Probe boot identity.
        let b1 = parse_adapter_response(
            &adapter,
            TypedSshOperation::ProbeBootIdentity,
            &input,
            make_resp(
                "probe-boot-identity",
                "ok",
                &format!(r#","boot_digest":"{boot_hex}","effect_already_applied":true"#),
            )
            .as_bytes(),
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
                make_resp(
                    "probe-boot-identity",
                    "ok",
                    &format!(r#","boot_digest":"{zero_hex}","effect_already_applied":false"#),
                )
                .as_bytes(),
            )
            .is_err()
        );
        assert!(
            parse_adapter_response(
                &adapter,
                TypedSshOperation::ProbeBootIdentity,
                &input,
                make_resp("probe-boot-identity", "error", "").as_bytes(),
            )
            .is_err()
        );
        assert!(
            parse_adapter_response(
                &adapter,
                TypedSshOperation::ProbeBootIdentity,
                &input,
                make_resp(
                    "probe-boot-identity",
                    "ok",
                    &format!(r#","boot_digest":"{boot_hex}""#),
                )
                .as_bytes(),
            )
            .is_err()
        );

        // Tampered adapter binary digest rejected.
        let wrong_bin = format!(
            r#"{{"adapter_binary_sha512":"{}","operation":"invoke-step","target_id":"{}","step_id":"{}","plan_digest":"{}","status":"applied"}}"#,
            sample_digest(0x99).to_hex(),
            input.target_id,
            input.step_id,
            input.plan_digest.to_hex(),
        );
        assert!(matches!(
            parse_adapter_response(
                &adapter,
                TypedSshOperation::InvokeStep,
                &input,
                wrong_bin.as_bytes(),
            ),
            Err(SshError::Integrity(_))
        ));

        // Mismatched operation / target / step / plan / unknown status / missing or malformed fields.
        assert!(matches!(
            parse_adapter_response(
                &adapter,
                TypedSshOperation::InvokeStep,
                &input,
                make_resp("verify-postcondition", "applied", "").as_bytes(),
            ),
            Err(SshError::Integrity(_))
        ));
        let wrong_target = format!(
            r#"{{"adapter_binary_sha512":"{}","operation":"invoke-step","target_id":"other-host","step_id":"{}","plan_digest":"{}","status":"applied"}}"#,
            adapter.expected_binary_sha512().to_hex(),
            input.step_id,
            input.plan_digest.to_hex(),
        );
        assert!(matches!(
            parse_adapter_response(
                &adapter,
                TypedSshOperation::InvokeStep,
                &input,
                wrong_target.as_bytes(),
            ),
            Err(SshError::Integrity(_))
        ));
        let wrong_step = format!(
            r#"{{"adapter_binary_sha512":"{}","operation":"invoke-step","target_id":"{}","step_id":"other-action","plan_digest":"{}","status":"applied"}}"#,
            adapter.expected_binary_sha512().to_hex(),
            input.target_id,
            input.plan_digest.to_hex(),
        );
        assert!(matches!(
            parse_adapter_response(
                &adapter,
                TypedSshOperation::InvokeStep,
                &input,
                wrong_step.as_bytes(),
            ),
            Err(SshError::Integrity(_))
        ));
        let wrong_plan = format!(
            r#"{{"adapter_binary_sha512":"{}","operation":"invoke-step","target_id":"{}","step_id":"{}","plan_digest":"{}","status":"applied"}}"#,
            adapter.expected_binary_sha512().to_hex(),
            input.target_id,
            input.step_id,
            sample_digest(0xEE).to_hex(),
        );
        assert!(matches!(
            parse_adapter_response(
                &adapter,
                TypedSshOperation::InvokeStep,
                &input,
                wrong_plan.as_bytes(),
            ),
            Err(SshError::Integrity(_))
        ));
        let bad_hex_plan = format!(
            r#"{{"adapter_binary_sha512":"{}","operation":"invoke-step","target_id":"{}","step_id":"{}","plan_digest":"not-a-hex-digest","status":"applied"}}"#,
            adapter.expected_binary_sha512().to_hex(),
            input.target_id,
            input.step_id,
        );
        assert!(matches!(
            parse_adapter_response(
                &adapter,
                TypedSshOperation::InvokeStep,
                &input,
                bad_hex_plan.as_bytes(),
            ),
            Err(SshError::Integrity(_))
        ));
        let missing_status = format!(
            r#"{{"adapter_binary_sha512":"{}","operation":"invoke-step","target_id":"{}","step_id":"{}","plan_digest":"{}"}}"#,
            adapter.expected_binary_sha512().to_hex(),
            input.target_id,
            input.step_id,
            input.plan_digest.to_hex(),
        );
        assert!(matches!(
            parse_adapter_response(
                &adapter,
                TypedSshOperation::InvokeStep,
                &input,
                missing_status.as_bytes(),
            ),
            Err(SshError::Adapter(_))
        ));
        assert!(matches!(
            parse_adapter_response(
                &adapter,
                TypedSshOperation::InvokeStep,
                &input,
                make_resp("invoke-step", "unexpected", "").as_bytes(),
            ),
            Err(SshError::Adapter(_))
        ));
        assert!(matches!(
            parse_adapter_response(
                &adapter,
                TypedSshOperation::InvokeStep,
                &input,
                make_resp("invoke-step", "reboot_required", "").as_bytes(),
            ),
            Err(SshError::Adapter(_))
        ));
        assert!(
            parse_adapter_response(&adapter, TypedSshOperation::InvokeStep, &input, b"[1,2]")
                .is_err()
        );
        assert!(
            parse_adapter_response(
                &adapter,
                TypedSshOperation::InvokeStep,
                &input,
                b"{not-json",
            )
            .is_err()
        );
        assert!(
            parse_adapter_response(
                &adapter,
                TypedSshOperation::InvokeStep,
                &input,
                &[0xFF, 0xFE],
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
        let p1 = sample_digest(0xB2);
        let p2 = sample_digest(0xC3);
        insert_sealed_refs_json(&mut obj, plan_d, &[p1, p2]);
        assert_eq!(
            obj.get("sealed_plan_digest"),
            Some(&JsonValue::String(plan_d.to_hex()))
        );
        assert_eq!(
            obj.get("sealed_payload_digests"),
            Some(&JsonValue::Array(vec![
                JsonValue::String(p1.to_hex()),
                JsonValue::String(p2.to_hex()),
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
