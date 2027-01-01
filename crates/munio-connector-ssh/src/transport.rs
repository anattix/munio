//! SSH transport policy bound to [`VerifiedTransportAppraisal`], endpoint parsing, non-secret
//! `SSH_MSG_KEXINIT` capability probing, live handshake re-verification, and pluggable
//! [`SshTransport`] boundary.

use munio_contracts::digest::Sha512Digest;
use munio_crypto::digest::try_sha512;
use munio_crypto::registry::CryptoProfile;
use munio_execution::{
    ADMITTED_SSH_EXCEPTION_CLASSICAL_KEX, ConnectorTransport, NegotiatedTransportProperties,
    SSH_PQ_KEX_LATTICE_ONLY, SSH_PQ_KEX_PREFERRED, TransportAppraisalInput,
    VerifiedTransportAppraisal,
};

use crate::adapter::{AdapterPlatform, MIN_WINDOWS_OPENSSH_VERSION};
use crate::auth::{SSH_LEGACY_CLIENT_AUTH_PREFIX, SshAuthMechanism, SshAuthToken};
use crate::channel::{ChannelLimits, ChannelOutput};
use crate::error::SshError;
use crate::host_identity::{
    SshHostCaVerifier, SshHostIdentityPolicy, SshSkSignatureMetadata, check_cert_validity_window,
    parse_ssh_signature_blob, verify_host_identity,
};
use crate::wire::{
    ADMITTED_SSH_AEAD_CIPHERS, ADMITTED_SSH_HOST_KEY_ALGORITHMS, ADMITTED_SSH_MAC_ALGORITHMS,
    ADMITTED_SSH_NON_AEAD_CIPHERS, DEFAULT_OFFERED_SSH_KEX, LegacyNonKexCategory,
    SSH_HOST_KEY_BINDINGS, SSH_STRICT_KEX_CLIENT_EXT, SshBanner, SshKexInit,
    classify_legacy_non_kex_algorithm, find_host_key_binding, negotiate_kexinit,
    validate_algorithm_name,
};

/// Standard SSH listener port (`22`).
pub const DEFAULT_SSH_PORT: u16 = 22;

/// Default non-secret `SSH_MSG_KEXINIT` capability probe timeout (`15` seconds).
pub const DEFAULT_SSH_PROBE_TIMEOUT_SECS: u64 = 15;

/// Hard ceiling on non-secret `SSH_MSG_KEXINIT` capability probe timeout (`30` seconds).
pub const MAX_SSH_PROBE_TIMEOUT_SECS: u64 = 30;

/// Default TCP + SSH-2.0 handshake connect timeout (`30` seconds).
pub const DEFAULT_SSH_CONNECT_TIMEOUT_SECS: u64 = 30;

/// Hard ceiling on TCP + SSH-2.0 handshake connect timeout (`60` seconds).
pub const MAX_SSH_CONNECT_TIMEOUT_SECS: u64 = 60;

/// Default SSH client authentication exchange timeout (`15` seconds).
pub const DEFAULT_SSH_AUTH_TIMEOUT_SECS: u64 = 15;

/// Hard ceiling on SSH client authentication exchange timeout (`30` seconds).
pub const MAX_SSH_AUTH_TIMEOUT_SECS: u64 = 30;

/// Default RFC 4254 fixed adapter execution timeout (`300` seconds).
pub const DEFAULT_SSH_EXEC_TIMEOUT_SECS: u64 = 300;

/// Hard ceiling on RFC 4254 fixed adapter execution timeout (`3600` seconds).
pub const MAX_SSH_EXEC_TIMEOUT_SECS: u64 = 3_600;

/// Maximum admitted raw SSH exchange-hash (`H`) byte length (`256` bytes).
const MAX_EXCHANGE_HASH_BYTES: usize = 256;

/// Maximum admitted raw SSH exchange-hash signature wire blob size (`4 KiB`).
const MAX_EXCHANGE_HASH_SIGNATURE_BYTES: usize = 4 * 1024;

/// Bounded per-phase timeout budgets enforced across all [`SshTransport`] operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SshOperationTimeouts {
    /// Timeout budget for non-secret `SSH_MSG_KEXINIT` probing (`1..=30` seconds).
    pub probe_secs: u64,
    /// Timeout budget for TCP + SSH-2.0 KEX handshake (`1..=60` seconds).
    pub connect_secs: u64,
    /// Timeout budget for client authentication (`1..=30` seconds).
    pub auth_secs: u64,
    /// Timeout budget for a single fixed adapter exec channel (`1..=3600` seconds).
    pub exec_secs: u64,
}

impl Default for SshOperationTimeouts {
    fn default() -> Self {
        Self {
            probe_secs: DEFAULT_SSH_PROBE_TIMEOUT_SECS,
            connect_secs: DEFAULT_SSH_CONNECT_TIMEOUT_SECS,
            auth_secs: DEFAULT_SSH_AUTH_TIMEOUT_SECS,
            exec_secs: DEFAULT_SSH_EXEC_TIMEOUT_SECS,
        }
    }
}

impl SshOperationTimeouts {
    /// Validate that every timeout budget is non-zero and within its hard ceiling.
    ///
    /// # Errors
    ///
    /// Returns [`SshError::Validation`] if any timeout is `0` or exceeds its hard ceiling.
    pub fn validate(&self) -> Result<(), SshError> {
        if self.probe_secs == 0 || self.probe_secs > MAX_SSH_PROBE_TIMEOUT_SECS {
            return Err(SshError::Validation(
                "ssh probe timeout must be within 1..=MAX_SSH_PROBE_TIMEOUT_SECS",
            ));
        }
        if self.connect_secs == 0 || self.connect_secs > MAX_SSH_CONNECT_TIMEOUT_SECS {
            return Err(SshError::Validation(
                "ssh connect timeout must be within 1..=MAX_SSH_CONNECT_TIMEOUT_SECS",
            ));
        }
        if self.auth_secs == 0 || self.auth_secs > MAX_SSH_AUTH_TIMEOUT_SECS {
            return Err(SshError::Validation(
                "ssh auth timeout must be within 1..=MAX_SSH_AUTH_TIMEOUT_SECS",
            ));
        }
        if self.exec_secs == 0 || self.exec_secs > MAX_SSH_EXEC_TIMEOUT_SECS {
            return Err(SshError::Validation(
                "ssh exec timeout must be within 1..=MAX_SSH_EXEC_TIMEOUT_SECS",
            ));
        }
        Ok(())
    }
}

/// Absolute Unix-second deadline passed into every [`SshTransport`] call and checked after
/// transport return against the fresh [`crate::connector::SshClock`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct SshOperationDeadline {
    deadline_unix_secs: u64,
}

impl SshOperationDeadline {
    /// Construct a deadline from a non-zero Unix timestamp in seconds.
    ///
    /// # Errors
    ///
    /// Returns [`SshError::Validation`] if `deadline_unix_secs == 0`.
    pub fn from_unix_secs(deadline_unix_secs: u64) -> Result<Self, SshError> {
        if deadline_unix_secs == 0 {
            return Err(SshError::Validation(
                "ssh operation deadline must be a positive Unix timestamp",
            ));
        }
        Ok(Self { deadline_unix_secs })
    }

    /// Derive a bounded deadline from `now_unix + budget_secs`, optionally capped by an active
    /// certificate expiry ceiling `cap_unix_secs`.
    ///
    /// # Errors
    ///
    /// Returns [`SshError::Validation`] if `budget_secs == 0`, timestamp addition overflows, or
    /// the capped deadline is already at or before `now_unix`.
    pub fn bounded(
        now_unix: u64,
        budget_secs: u64,
        cap_unix_secs: Option<u64>,
    ) -> Result<Self, SshError> {
        if budget_secs == 0 {
            return Err(SshError::Validation(
                "ssh operation timeout budget must be >= 1 second",
            ));
        }
        let raw_deadline = now_unix
            .checked_add(budget_secs)
            .ok_or(SshError::Validation("ssh operation deadline overflow"))?;
        let effective = cap_unix_secs.map_or(raw_deadline, |cap| raw_deadline.min(cap));
        if effective <= now_unix {
            return Err(SshError::Validation(
                "ssh operation deadline already expired under active certificate cap",
            ));
        }
        Ok(Self {
            deadline_unix_secs: effective,
        })
    }

    /// Absolute Unix timestamp in seconds at which the operation expires.
    #[must_use]
    pub const fn deadline_unix_secs(self) -> u64 {
        self.deadline_unix_secs
    }

    /// Whole seconds remaining before expiration at `now_unix` (`0` once expired).
    #[must_use]
    pub const fn remaining_secs(self, now_unix: u64) -> u64 {
        self.deadline_unix_secs.saturating_sub(now_unix)
    }

    /// Returns `true` when `now_unix` has reached or passed this deadline.
    #[must_use]
    pub const fn is_expired_at(self, now_unix: u64) -> bool {
        now_unix >= self.deadline_unix_secs
    }
}

/// Maximum DNS hostname length permitted in [`SshEndpoint`] (`253` bytes per RFC 1035 / RFC 1123).
pub const MAX_SSH_HOSTNAME_BYTES: usize = 253;

/// Maximum raw authority length (`253`-byte hostname + `:` + `5`-digit port = `259` bytes).
const MAX_SSH_ENDPOINT_RAW_BYTES: usize = MAX_SSH_HOSTNAME_BYTES + 6;

/// Validated canonical SSH target authority (`host:port` or `[ipv6]:port`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SshEndpoint {
    canonical_authority: String,
    host: String,
    port: u16,
}

impl SshEndpoint {
    /// Parse and canonicalize a `host[:port]` or `[ipv6][:port]` SSH endpoint.
    ///
    /// Rejects URI schemes, embedded userinfo (`@`), paths/queries, whitespace, control bytes,
    /// leading-zero or zero ports, invalid DNS labels (`> 63` bytes, leading/trailing `-`,
    /// hostnames `> 253` bytes, all-numeric top-level labels), and ambiguous numeric IPv4 forms
    /// (`12345`, `127.1`, `010.0.0.1`, `999.1.1.1`, `1.2.3.4.5`). Defaults to port `22` when
    /// omitted and normalizes DNS hostnames to ASCII lowercase, IPv4 addresses to canonical
    /// dotted-quad form, IPv6 literals to RFC 5952 compressed form, and [`Self::authority`] to
    /// `<host>:<port>` / `[<ipv6>]:<port>`.
    ///
    /// # Errors
    ///
    /// Returns [`SshError::Validation`] if the authority is malformed.
    pub fn parse(raw: &str) -> Result<Self, SshError> {
        if raw.is_empty() || raw.len() > MAX_SSH_ENDPOINT_RAW_BYTES {
            return Err(SshError::Validation(
                "ssh endpoint authority must be 1..=259 ASCII bytes",
            ));
        }
        if !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'))
        {
            return Err(SshError::Validation(
                "ssh endpoint must be a bare host[:port] authority without scheme, userinfo, or path",
            ));
        }

        let (host, port, is_ipv6) = if let Some(rest) = raw.strip_prefix('[') {
            let (ipv6_str, tail) = rest.split_once(']').ok_or(SshError::Validation(
                "unclosed IPv6 bracket in ssh endpoint",
            ))?;
            let ipv6 = ipv6_str
                .parse::<std::net::Ipv6Addr>()
                .map_err(|_| SshError::Validation("invalid IPv6 literal in ssh endpoint"))?;
            let port = if tail.is_empty() {
                DEFAULT_SSH_PORT
            } else {
                let port_str = tail.strip_prefix(':').ok_or(SshError::Validation(
                    "invalid port separator after IPv6 host",
                ))?;
                parse_nonzero_port(port_str)?
            };
            (ipv6.to_string(), port, true)
        } else if let Some((h, port_str)) = raw.rsplit_once(':') {
            if h.contains(':') {
                return Err(SshError::Validation(
                    "unbracketed IPv6 literal is not permitted in ssh endpoint",
                ));
            }
            let canonical_host = canonicalize_hostname(h)?;
            let port = parse_nonzero_port(port_str)?;
            (canonical_host, port, false)
        } else {
            let canonical_host = canonicalize_hostname(raw)?;
            (canonical_host, DEFAULT_SSH_PORT, false)
        };

        let canonical_authority = if is_ipv6 {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };

        Ok(Self {
            canonical_authority,
            host,
            port,
        })
    }

    /// Canonical `<host>:<port>` or `[<ipv6>]:<port>` authority string.
    #[must_use]
    pub fn authority(&self) -> &str {
        &self.canonical_authority
    }

    /// Canonical lowercase hostname, dotted-quad IPv4 address, or RFC 5952 IPv6 address (without
    /// brackets).
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// SSH port (default `22`).
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }
}

fn canonicalize_hostname(host: &str) -> Result<String, SshError> {
    if host.is_empty()
        || host.len() > MAX_SSH_HOSTNAME_BYTES
        || host.contains('[')
        || host.contains(']')
    {
        return Err(SshError::Validation("invalid ssh hostname"));
    }
    if host.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        let ipv4 = host
            .parse::<std::net::Ipv4Addr>()
            .map_err(|_| SshError::Validation("invalid IPv4 literal in ssh endpoint"))?;
        return Ok(ipv4.to_string());
    }
    let mut last_label = "";
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 || label.starts_with('-') || label.ends_with('-') {
            return Err(SshError::Validation("invalid ssh hostname"));
        }
        last_label = label;
    }
    if last_label.bytes().all(|b| b.is_ascii_digit()) {
        return Err(SshError::Validation("invalid ssh hostname"));
    }
    Ok(host.to_ascii_lowercase())
}

fn parse_nonzero_port(port_str: &str) -> Result<u16, SshError> {
    if port_str.starts_with('0') {
        return Err(SshError::Validation(
            "ssh port must be >= 1 without leading zeros",
        ));
    }
    port_str
        .parse::<u16>()
        .map_err(|_| SshError::Validation("invalid ssh port"))
}

/// Non-secret `SSH_MSG_KEXINIT` capability probe result (no credentials exchanged; cannot start
/// execution).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshKexProbeResult {
    /// Validated peer `SSH-2.0` identification banner.
    pub server_banner: SshBanner,
    /// Parsed peer `SSH_MSG_KEXINIT` algorithm offers.
    pub server_kexinit: SshKexInit,
    /// Optional host key or Host CA identity digest observed during probing (never trusted
    /// without zero-TOFU verification).
    pub presented_host_identity: Option<Sha512Digest>,
}

impl SshKexProbeResult {
    /// Select the best offerable KEX advertised by the peer under `crypto_profile` in Munio's
    /// canonical client preference order, excluding signaling markers, `sntrup761x25519-sha512`,
    /// and unadmitted classical algorithms.
    #[must_use]
    pub fn preferred_offered_kex_for_profile(
        &self,
        crypto_profile: CryptoProfile,
    ) -> Option<String> {
        select_probe_kex_for_profile(&self.server_kexinit.kex_algorithms, crypto_profile)
    }

    /// Build a [`TransportAppraisalInput`] for centralized floor checking in
    /// `munio_execution::appraise_transport_floor` under `crypto_profile` prior to credential
    /// acquisition.
    #[must_use]
    pub fn to_appraisal_input(&self, crypto_profile: CryptoProfile) -> TransportAppraisalInput {
        TransportAppraisalInput {
            tls_version: None,
            tls_named_group: None,
            ssh_kex_algorithm: self.preferred_offered_kex_for_profile(crypto_profile),
            presented_host_identity: self.presented_host_identity,
        }
    }

    /// Inspect a peer banner and raw `SSH_MSG_KEXINIT` payload without transmitting credentials.
    ///
    /// # Errors
    ///
    /// Returns [`SshError::Wire`] if banner or `SSH_MSG_KEXINIT` is malformed.
    pub fn from_wire_probe(
        server_banner_line: &str,
        server_kexinit_bytes: &[u8],
        presented_host_identity: Option<Sha512Digest>,
    ) -> Result<Self, SshError> {
        let server_banner = SshBanner::parse(server_banner_line)?;
        let server_kexinit = SshKexInit::decode(server_kexinit_bytes)?;
        Ok(Self {
            server_banner,
            server_kexinit,
            presented_host_identity,
        })
    }
}

fn select_probe_kex_for_profile(
    server_kex: &[String],
    crypto_profile: CryptoProfile,
) -> Option<String> {
    // Evaluate strictly against Munio's closed client-preference offer order for `crypto_profile`
    // (mirroring `derive_offered_kex` and `munio_execution::appraise_transport_floor`, never
    // selecting signaling markers, `sntrup761x25519-sha512`, or unadmitted classical algorithms
    // such as `diffie-hellman-group14-sha256`):
    // - `HybridDefenseInDepth`: `mlkem768x25519-sha256`, then `ADMITTED_SSH_EXCEPTION_CLASSICAL_KEX`
    //   in canonical client preference order.
    // - `Cnsa2_0`: strictly `"ecdh-sha2-nistp384"` (the sole CNSA-aligned SSH exception KEX).
    match crypto_profile {
        CryptoProfile::HybridDefenseInDepth => {
            if server_kex.iter().any(|k| k == SSH_PQ_KEX_PREFERRED) {
                return Some(SSH_PQ_KEX_PREFERRED.to_owned());
            }
            ADMITTED_SSH_EXCEPTION_CLASSICAL_KEX
                .iter()
                .find(|&&alg| server_kex.iter().any(|k| k == alg))
                .map(|&alg| alg.to_owned())
        }
        CryptoProfile::Cnsa2_0 => server_kex
            .iter()
            .find(|k| k.as_str() == "ecdh-sha2-nistp384")
            .cloned(),
    }
}

/// Transport policy derived strictly from a verified [`VerifiedTransportAppraisal`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshTransportPolicy {
    endpoint: SshEndpoint,
    host_identity_policy: SshHostIdentityPolicy,
    offered_kex: Vec<&'static str>,
    admitted_kex: Vec<&'static str>,
    legacy_non_kex_allowlist: Vec<String>,
    pinned_host_identity: Sha512Digest,
    pinned_host_key_wire_type: Option<String>,
    expect_host_cert: bool,
    exception_applied: bool,
}

impl SshTransportPolicy {
    /// Derive a concrete wire policy from `appraisal`, verifying transport kind, endpoint
    /// authority, non-empty admitted KEX floor, and pinned host identity consistency with
    /// `host_identity_policy`.
    ///
    /// Note: Under default policy (`exception_applied == false`), `offered_kex` strictly offers
    /// `mlkem768x25519-sha256` and never offers `sntrup761x25519-sha512` (while still recognizing
    /// `admitted_kex` from `appraisal` when observing a peer's negotiated KEX).
    ///
    /// # Errors
    ///
    /// Returns [`SshError::Validation`], [`SshError::TransportFloorRefused`],
    /// [`SshError::LegacyMechanismRefused`], [`SshError::UnknownHostIdentity`], or
    /// [`SshError::HostKeyMismatch`].
    pub fn from_appraisal(
        endpoint: &SshEndpoint,
        appraisal: &VerifiedTransportAppraisal,
        host_identity_policy: &SshHostIdentityPolicy,
    ) -> Result<Self, SshError> {
        if appraisal.transport() != ConnectorTransport::Ssh {
            return Err(SshError::Validation(
                "ssh transport policy requires an SSH VerifiedTransportAppraisal",
            ));
        }
        let appraisal_endpoint = SshEndpoint::parse(appraisal.host_endpoint()).map_err(|_| {
            SshError::Validation("ssh VerifiedTransportAppraisal contains invalid endpoint")
        })?;
        if &appraisal_endpoint != endpoint {
            return Err(SshError::Validation(
                "ssh VerifiedTransportAppraisal endpoint does not match connector endpoint",
            ));
        }
        host_identity_policy.validate_for_endpoint_host(endpoint.host())?;
        let Some(appraisal_pin) = appraisal.pinned_host_identity() else {
            return Err(SshError::UnknownHostIdentity);
        };
        if appraisal_pin != host_identity_policy.appraisal_identity_digest() {
            return Err(SshError::HostKeyMismatch);
        }
        let admitted_kex = appraisal.admitted_ssh_kex().to_vec();
        let offered_kex = derive_offered_kex(&admitted_kex, appraisal.exception_applied())?;
        let mut legacy_non_kex_allowlist = Vec::new();
        for alg in appraisal.legacy_algorithm_allowlist() {
            if let Some(client_alg) = alg.strip_prefix(SSH_LEGACY_CLIENT_AUTH_PREFIX) {
                let valid_legacy_client = SSH_HOST_KEY_BINDINGS
                    .iter()
                    .any(|b| !b.admitted_by_default && b.negotiated_algorithm == client_alg);
                if !valid_legacy_client {
                    return Err(SshError::LegacyMechanismRefused(
                        "legacy SSH client-auth allowlist contains an unsupported or prohibited algorithm",
                    ));
                }
            } else if classify_legacy_non_kex_algorithm(alg).is_some() {
                legacy_non_kex_allowlist.push(alg.clone());
            } else {
                return Err(SshError::LegacyMechanismRefused(
                    "legacy SSH algorithm allowlist contains an unsupported or prohibited algorithm",
                ));
            }
        }

        let pinned_host_key_wire_type = match host_identity_policy {
            SshHostIdentityPolicy::PinnedHostKey { wire_key_type, .. } => {
                let admitted_for_pin = SSH_HOST_KEY_BINDINGS.iter().any(|b| {
                    !b.is_certificate
                        && b.wire_key_type == wire_key_type.as_str()
                        && (b.admitted_by_default
                            || legacy_non_kex_allowlist
                                .iter()
                                .any(|a| a == b.negotiated_algorithm))
                });
                if !admitted_for_pin {
                    return Err(SshError::LegacyMechanismRefused(
                        "pinned SSH host key wire type is not admitted under active host-key policy",
                    ));
                }
                Some(wire_key_type.clone())
            }
            SshHostIdentityPolicy::PinnedHostCa(_) => None,
        };

        Ok(Self {
            endpoint: endpoint.clone(),
            host_identity_policy: host_identity_policy.clone(),
            offered_kex,
            admitted_kex,
            legacy_non_kex_allowlist,
            pinned_host_identity: appraisal_pin,
            pinned_host_key_wire_type,
            expect_host_cert: matches!(
                host_identity_policy,
                SshHostIdentityPolicy::PinnedHostCa(_)
            ),
            exception_applied: appraisal.exception_applied(),
        })
    }

    /// Target SSH endpoint.
    #[must_use]
    pub const fn endpoint(&self) -> &SshEndpoint {
        &self.endpoint
    }

    /// Validated zero-TOFU host identity policy bound to this transport policy.
    #[must_use]
    pub const fn host_identity_policy(&self) -> &SshHostIdentityPolicy {
        &self.host_identity_policy
    }

    /// Concrete KEX algorithms offered by the client in `SSH_MSG_KEXINIT`.
    #[must_use]
    pub fn offered_kex(&self) -> &[&'static str] {
        &self.offered_kex
    }

    /// Concrete KEX algorithms admitted by `VerifiedTransportAppraisal`.
    #[must_use]
    pub fn admitted_kex(&self) -> &[&'static str] {
        &self.admitted_kex
    }

    /// Bounded non-KEX legacy algorithms explicitly authorized by a verified
    /// `LegacyMechanismException`.
    #[must_use]
    pub fn legacy_non_kex_allowlist(&self) -> &[String] {
        &self.legacy_non_kex_allowlist
    }

    /// Pinned host identity SHA-512 digest enforced on the handshake.
    #[must_use]
    pub const fn pinned_host_identity(&self) -> Sha512Digest {
        self.pinned_host_identity
    }

    /// Pinned plain host key wire type when using [`SshHostIdentityPolicy::PinnedHostKey`],
    /// scoping client `server_host_key_algorithms` offers to compatible algorithms.
    #[must_use]
    pub fn pinned_host_key_wire_type(&self) -> Option<&str> {
        self.pinned_host_key_wire_type.as_deref()
    }

    /// Returns `true` when host identity verification expects an OpenSSH Host CA certificate
    /// (`PinnedHostCa`) rather than a direct pinned host public key (`PinnedHostKey`).
    #[must_use]
    pub const fn expects_host_certificate(&self) -> bool {
        self.expect_host_cert
    }

    /// Returns `true` if a quorum-verified transport downgrade exception is active.
    #[must_use]
    pub const fn exception_applied(&self) -> bool {
        self.exception_applied
    }

    /// Build the exact client `SSH_MSG_KEXINIT` packet corresponding to this policy, including the
    /// mandatory OpenSSH strict-KEX client extension marker.
    #[must_use]
    pub fn build_client_kexinit(&self, cookie: [u8; 16]) -> SshKexInit {
        build_kexinit_for_policy(
            &self.offered_kex,
            &self.legacy_non_kex_allowlist,
            self.expect_host_cert,
            self.pinned_host_key_wire_type.as_deref(),
            cookie,
        )
    }
}

fn derive_offered_kex(
    admitted_kex: &[&'static str],
    exception_applied: bool,
) -> Result<Vec<&'static str>, SshError> {
    if admitted_kex.is_empty() {
        return Err(SshError::TransportFloorRefused(
            "no SSH key-exchange algorithms admitted by verified transport appraisal",
        ));
    }

    // Default client KEX offer is strictly RFC 10042 `mlkem768x25519-sha256`; never offer
    // `sntrup761x25519-sha512`. Under an authorized exception, also offer admitted exception
    // KEX algorithms (still excluding `sntrup761x25519-sha512`).
    let mut offered_kex: Vec<&'static str> = Vec::new();
    for &alg in &DEFAULT_OFFERED_SSH_KEX {
        if admitted_kex.contains(&alg) {
            offered_kex.push(alg);
        }
    }
    if exception_applied {
        for &alg in admitted_kex {
            if alg != SSH_PQ_KEX_LATTICE_ONLY && !offered_kex.contains(&alg) {
                offered_kex.push(alg);
            }
        }
    }
    if offered_kex.is_empty() {
        return Err(SshError::TransportFloorRefused(
            "no offerable SSH key-exchange algorithm remains under active policy",
        ));
    }
    Ok(offered_kex)
}

fn build_kexinit_for_policy(
    offered_kex: &[&'static str],
    legacy_non_kex_allowlist: &[String],
    expect_host_cert: bool,
    pinned_host_key_wire_type: Option<&str>,
    cookie: [u8; 16],
) -> SshKexInit {
    let mut kex_algorithms: Vec<String> = offered_kex.iter().map(|&s| s.to_owned()).collect();
    kex_algorithms.push(SSH_STRICT_KEX_CLIENT_EXT.to_owned());

    let mut host_keys: Vec<String> = if let Some(pinned_type) = pinned_host_key_wire_type
        && !expect_host_cert
    {
        SSH_HOST_KEY_BINDINGS
            .iter()
            .filter(|b| {
                !b.is_certificate
                    && b.wire_key_type == pinned_type
                    && (b.admitted_by_default
                        || legacy_non_kex_allowlist
                            .iter()
                            .any(|a| a == b.negotiated_algorithm))
            })
            .map(|b| b.negotiated_algorithm.to_owned())
            .collect()
    } else {
        ADMITTED_SSH_HOST_KEY_ALGORITHMS
            .iter()
            .filter(|&&s| s.ends_with("-cert-v01@openssh.com") == expect_host_cert)
            .map(|&s| s.to_owned())
            .collect()
    };
    let mut ciphers: Vec<String> = ADMITTED_SSH_AEAD_CIPHERS
        .iter()
        .chain(ADMITTED_SSH_NON_AEAD_CIPHERS.iter())
        .map(|&s| s.to_owned())
        .collect();
    let mut macs: Vec<String> = ADMITTED_SSH_MAC_ALGORITHMS
        .iter()
        .map(|&s| s.to_owned())
        .collect();

    for legacy in legacy_non_kex_allowlist {
        match classify_legacy_non_kex_algorithm(legacy) {
            Some(LegacyNonKexCategory::HostKeyPlain)
                if !expect_host_cert && pinned_host_key_wire_type.is_none() =>
            {
                if !host_keys.contains(legacy) {
                    host_keys.push(legacy.clone());
                }
            }
            Some(LegacyNonKexCategory::HostKeyCertificate) if expect_host_cert => {
                if !host_keys.contains(legacy) {
                    host_keys.push(legacy.clone());
                }
            }
            Some(LegacyNonKexCategory::Cipher) => {
                if !ciphers.contains(legacy) {
                    ciphers.push(legacy.clone());
                }
            }
            Some(LegacyNonKexCategory::Mac) => {
                if !macs.contains(legacy) {
                    macs.push(legacy.clone());
                }
            }
            Some(LegacyNonKexCategory::HostKeyPlain | LegacyNonKexCategory::HostKeyCertificate)
            | None => {}
        }
    }

    SshKexInit {
        cookie,
        kex_algorithms,
        server_host_key_algorithms: host_keys,
        encryption_c2s: ciphers.clone(),
        encryption_s2c: ciphers,
        mac_c2s: macs.clone(),
        mac_s2c: macs,
        compression_c2s: vec!["none".to_owned()],
        compression_s2c: vec!["none".to_owned()],
        languages_c2s: Vec::new(),
        languages_s2c: Vec::new(),
        first_kex_packet_follows: false,
    }
}

/// Cryptographic verifier hook for the server's SSH exchange-hash (`H`) host signature.
///
/// Implementations must verify `signature_bytes` over `exchange_hash` using
/// `expected_host_key_blob` under `signature_algorithm`, failing closed on any algorithm
/// mismatch, malformed key/signature encoding, or invalid cryptographic signature.
///
/// For OpenSSH FIDO2/U2F security-key (`sk-*`) host keys, `signature_bytes` preserves the full
/// `PROTOCOL.u2f` wire blob (`string alg || string raw_sig || byte flags || uint32 counter`).
/// Unattended server host keys are typically provisioned with `no-touch-required` (`flags == 0x00`),
/// so this policy layer parses and exposes `flags`/`counter` without mandating the user-presence
/// bit globally. Concrete verifier backends MUST cryptographically verify the signed message
/// `SHA-256(application) || flags || counter || SHA-256(exchange_hash)` against the `application`
/// string embedded in `expected_host_key_blob` and enforce any deployment-specific
/// [`SshSkSignatureMetadata::user_presence`] / [`SshSkSignatureMetadata::user_verification`] policy.
pub trait SshHostSignatureVerifier {
    /// Verify `signature_bytes` over `exchange_hash` using `expected_host_key_blob` and
    /// `signature_algorithm`.
    ///
    /// # Errors
    ///
    /// Returns [`SshError::HostKeyMismatch`] or [`SshError::Wire`] if signature verification
    /// fails.
    fn verify_exchange_hash_signature(
        &self,
        expected_host_key_blob: &[u8],
        signature_algorithm: &str,
        exchange_hash: &[u8],
        signature_bytes: &[u8],
    ) -> Result<(), SshError>;
}

/// Unverified raw SSH exchange-hash (`H`) host signature reported by an [`SshTransport`] backend.
///
/// Passed into [`VerifiedSshHandshake::verify`], which enforces host-key / algorithm binding and
/// invokes [`SshHostSignatureVerifier::verify_exchange_hash_signature`] to produce a
/// [`VerifiedExchangeHashSignature`] before any credential acquisition occurs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnverifiedExchangeHashSignature {
    /// SSH signature algorithm identifier asserted for `signature_bytes` (for example
    /// `"ssh-ed25519"` or `"rsa-sha2-512"`).
    pub signature_algorithm: String,
    /// Raw negotiated SSH exchange hash (`H`) bytes covered by `signature_bytes`.
    pub exchange_hash: Vec<u8>,
    /// Raw SSH signature wire blob produced by the server's host private key over
    /// `exchange_hash`.
    pub signature_bytes: Vec<u8>,
}

/// Raw negotiated SSH session identifier (`H`, RFC 4253 §7.2) paired with its canonical
/// `SHA-512(H)` digest.
///
/// Supplies [`crate::auth::SshAuthProvider`] implementations with the exact raw `session_id`
/// bytes required to build RFC 4252 §7 `SSH_MSG_USERAUTH_REQUEST` public-key signing payloads
/// while preserving the fixed-width `SHA-512(H)` digest for evidence and audit binding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshSessionId {
    raw: Vec<u8>,
    sha512: Sha512Digest,
}

impl SshSessionId {
    /// Construct a validated [`SshSessionId`] from raw exchange-hash (`H`) bytes (`1..=256`
    /// bytes) and compute `SHA-512(H)`.
    ///
    /// # Errors
    ///
    /// Returns [`SshError::Wire`] if `raw` is empty or exceeds `256` bytes.
    pub fn from_raw(raw: Vec<u8>) -> Result<Self, SshError> {
        if raw.is_empty() || raw.len() > MAX_EXCHANGE_HASH_BYTES {
            return Err(SshError::Wire("ssh exchange hash must be 1..=256 bytes"));
        }
        let sha512 =
            try_sha512(&raw).map_err(|_| SshError::Wire("failed to hash SSH exchange hash"))?;
        Ok(Self { raw, sha512 })
    }

    /// Raw SSH session identifier (`H`) bytes for RFC 4252 §7 `publickey` signing payloads.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.raw
    }

    /// Canonical `SHA-512(H)` digest of the raw session identifier.
    #[must_use]
    pub const fn sha512(&self) -> Sha512Digest {
        self.sha512
    }
}

/// SSH exchange-hash (`H`) host signature verified by a caller-supplied
/// [`SshHostSignatureVerifier`] over the exchange hash reported by the concrete [`SshTransport`].
///
/// Constructible only via [`VerifiedExchangeHashSignature::verify`], ensuring callers outside
/// this crate cannot forge or mutate a verified proof via struct literals or direct field writes:
///
/// ```compile_fail,E0451
/// use munio_connector_ssh::{
///     SshSessionId, SshSkSignatureMetadata, VerifiedExchangeHashSignature,
/// };
///
/// fn forge(
///     session_id: SshSessionId,
///     sk_metadata: Option<SshSkSignatureMetadata>,
/// ) -> VerifiedExchangeHashSignature {
///     VerifiedExchangeHashSignature {
///         signature_algorithm: String::from("ssh-ed25519"),
///         signer_public_key_blob: vec![1, 2, 3],
///         session_id,
///         sk_metadata,
///     }
/// }
/// ```
///
/// ```compile_fail,E0616
/// use munio_connector_ssh::VerifiedExchangeHashSignature;
///
/// fn mutate(mut sig: VerifiedExchangeHashSignature) {
///     sig.signature_algorithm = String::from("ssh-rsa");
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedExchangeHashSignature {
    signature_algorithm: String,
    signer_public_key_blob: Vec<u8>,
    session_id: SshSessionId,
    sk_metadata: Option<SshSkSignatureMetadata>,
}

impl VerifiedExchangeHashSignature {
    /// Cryptographically verify `raw` against `expected_signer_blob` using `verifier` and return
    /// a sealed [`VerifiedExchangeHashSignature`] carrying the validated raw [`SshSessionId`],
    /// its `SHA-512(H)` digest, and any OpenSSH `PROTOCOL.u2f` security-key trailer metadata.
    ///
    /// For `sk-*` algorithms, the full `PROTOCOL.u2f` signature blob (including `flags` and
    /// `counter`) is passed verbatim to `verifier`; unattended host keys may legitimately carry
    /// `flags == 0x00` (`no-touch-required`), and `verifier` is responsible for enforcing FIDO2
    /// `application` and `user_presence`/`user_verification` policy.
    ///
    /// # Errors
    ///
    /// Returns [`SshError::HostKeyMismatch`] if `expected_signer_blob` is empty or cryptographic
    /// verification rejects the signature, or [`SshError::Wire`] if `raw` fields are malformed.
    pub fn verify<S: SshHostSignatureVerifier>(
        expected_signer_blob: &[u8],
        raw: &UnverifiedExchangeHashSignature,
        verifier: &S,
    ) -> Result<Self, SshError> {
        if expected_signer_blob.is_empty() {
            return Err(SshError::HostKeyMismatch);
        }
        validate_algorithm_name(&raw.signature_algorithm)?;
        let session_id = SshSessionId::from_raw(raw.exchange_hash.clone())?;
        if raw.signature_bytes.len() > MAX_EXCHANGE_HASH_SIGNATURE_BYTES {
            return Err(SshError::Wire(
                "ssh exchange-hash signature blob exceeds 4096-byte ceiling",
            ));
        }
        let parsed_sig =
            parse_ssh_signature_blob(&raw.signature_bytes, MAX_EXCHANGE_HASH_SIGNATURE_BYTES)?;
        if parsed_sig.algorithm != raw.signature_algorithm {
            return Err(SshError::HostKeyMismatch);
        }
        verifier.verify_exchange_hash_signature(
            expected_signer_blob,
            &raw.signature_algorithm,
            session_id.as_bytes(),
            &raw.signature_bytes,
        )?;
        Ok(Self {
            signature_algorithm: raw.signature_algorithm.clone(),
            signer_public_key_blob: expected_signer_blob.to_vec(),
            session_id,
            sk_metadata: parsed_sig.sk_metadata,
        })
    }

    /// Verified SSH signature algorithm identifier.
    #[must_use]
    pub fn signature_algorithm(&self) -> &str {
        &self.signature_algorithm
    }

    /// Verified host public-key wire blob (or OpenSSH host certificate subject key blob) that
    /// signed the exchange hash.
    #[must_use]
    pub fn signer_public_key_blob(&self) -> &[u8] {
        &self.signer_public_key_blob
    }

    /// Validated raw SSH session identifier (`H`) and its `SHA-512(H)` digest.
    #[must_use]
    pub const fn session_id(&self) -> &SshSessionId {
        &self.session_id
    }

    /// Raw verified SSH exchange-hash (`H`) bytes.
    #[must_use]
    pub fn exchange_hash(&self) -> &[u8] {
        self.session_id.as_bytes()
    }

    /// SHA-512 digest of the verified SSH exchange hash (`H`).
    #[must_use]
    pub const fn exchange_hash_sha512(&self) -> Sha512Digest {
        self.session_id.sha512()
    }

    /// Parsed OpenSSH `PROTOCOL.u2f` security-key trailer metadata (`flags`, `counter`) when
    /// verified under an SK signature algorithm, or `None` for non-SK algorithms.
    ///
    /// Callers inspecting host-key attestation posture can query
    /// [`SshSkSignatureMetadata::user_presence`] and [`SshSkSignatureMetadata::user_verification`];
    /// note that unattended server SK host keys commonly use `no-touch-required` (`flags == 0x00`).
    #[must_use]
    pub const fn sk_metadata(&self) -> Option<SshSkSignatureMetadata> {
        self.sk_metadata
    }
}

/// Concrete live SSH handshake properties reported by an [`SshTransport`] immediately after key
/// exchange and **before** any client authentication occurs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshTransportObservation {
    /// Raw peer `SSH-2.0` identification banner line.
    pub server_banner: String,
    /// Client `SSH_MSG_KEXINIT` sent on the wire (verified against
    /// [`SshTransportPolicy::build_client_kexinit`]).
    pub client_kexinit: SshKexInit,
    /// Server `SSH_MSG_KEXINIT` received from the wire.
    pub server_kexinit: SshKexInit,
    /// `true` iff the transport enforced OpenSSH strict-KEX packet sequence rules during initial
    /// key exchange (rejecting stray pre-`NEWKEYS` packets and resetting sequence counters at
    /// `NEWKEYS`).
    pub strict_kex_enforced: bool,
    /// Actual negotiated KEX algorithm reported by the transport (`observed_ssh_kex`).
    pub observed_ssh_kex: String,
    /// Raw SSH host public-key or OpenSSH host-certificate wire blob presented by the peer.
    pub presented_host_key_blob: Option<Vec<u8>>,
    /// Unverified raw host signature over the SSH exchange hash (`H`), cryptographically verified
    /// by [`VerifiedSshHandshake::verify`] via [`SshHostSignatureVerifier`].
    pub exchange_hash_signature: Option<UnverifiedExchangeHashSignature>,
    /// SHA-512 hash of the negotiated SSH exchange hash (`session_id`), verified against
    /// `SHA-512(exchange_hash)` and used to bind client authentication tokens to the live session.
    pub session_id_sha512: Sha512Digest,
}

fn expected_exchange_hash_len(kex: &str) -> Option<usize> {
    match kex {
        "mlkem768x25519-sha256" | "curve25519-sha256" | "curve25519-sha256@libssh.org" => Some(32),
        "ecdh-sha2-nistp384" => Some(48),
        _ => None,
    }
}

fn verify_host_key_and_signature_binding(
    expect_host_cert: bool,
    negotiated_host_key: &str,
    wire_key_type: &str,
    sig_alg: &str,
) -> Result<(), SshError> {
    if find_host_key_binding(
        expect_host_cert,
        negotiated_host_key,
        wire_key_type,
        sig_alg,
    )
    .is_some()
    {
        return Ok(());
    }
    if expect_host_cert {
        Err(SshError::HostCertificateInvalid(
            "negotiated host certificate algorithm, wire cert type, and exchange-hash signature algorithm are inconsistent",
        ))
    } else {
        Err(SshError::HostKeyMismatch)
    }
}

/// Verified post-handshake transport summary bound to an active SSH session.
///
/// Constructible only via [`VerifiedSshHandshake::verify`] so callers outside this crate cannot
/// forge or mutate verified handshake properties:
///
/// ```compile_fail,E0451
/// use munio_connector_ssh::{SshBanner, VerifiedExchangeHashSignature, VerifiedSshHandshake};
/// use munio_contracts::digest::Sha512Digest;
///
/// fn forge(
///     banner: SshBanner,
///     exchange_hash_signature: VerifiedExchangeHashSignature,
/// ) -> VerifiedSshHandshake {
///     VerifiedSshHandshake {
///         banner,
///         observed_ssh_kex: String::from("mlkem768x25519-sha256"),
///         verified_host_identity: Sha512Digest::from_bytes([1u8; 64]),
///         negotiated_legacy_algorithms: Vec::new(),
///         exchange_hash_signature,
///         cert_validity_window: None,
///     }
/// }
/// ```
///
/// ```compile_fail,E0616
/// use munio_connector_ssh::VerifiedSshHandshake;
///
/// fn mutate(mut handshake: VerifiedSshHandshake) {
///     handshake.observed_ssh_kex = String::from("curve25519-sha256");
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedSshHandshake {
    banner: SshBanner,
    observed_ssh_kex: String,
    verified_host_identity: Sha512Digest,
    negotiated_legacy_algorithms: Vec<String>,
    exchange_hash_signature: VerifiedExchangeHashSignature,
    cert_validity_window: Option<(u64, u64, u64, u64)>,
}

impl VerifiedSshHandshake {
    /// Validate a live [`SshTransportObservation`] against `policy` (including its bound
    /// [`SshHostIdentityPolicy`]), `platform`, `ca_verifier`, and `host_sig_verifier` **before**
    /// any credential acquisition or transmission.
    ///
    /// **Residual transport trust boundary:** This policy verifier cryptographically verifies the
    /// Host CA certificate signature (via `ca_verifier`) and the server's exchange-hash (`H`)
    /// signature (via `host_sig_verifier`), checks exact client/server `SSH_MSG_KEXINIT`
    /// negotiation, unconditionally refuses `sntrup761x25519-sha512` on live handshakes, and
    /// binds `session_id_sha512 == SHA-512(H)`. Reconstructing raw `H` from the live wire
    /// transcript (`V_C || V_S || I_C || I_S || K_S || Q_C || Q_S || K`), faithfully reporting
    /// observed socket packets, and enforcing strict-KEX sequence resets prior to `NEWKEYS`
    /// remain the explicit responsibility of the concrete [`SshTransport`] backend.
    ///
    /// # Errors
    ///
    /// Returns [`SshError::Wire`], [`SshError::TransportFloorRefused`],
    /// [`SshError::LegacyMechanismRefused`], [`SshError::UnknownHostIdentity`],
    /// [`SshError::HostKeyMismatch`], [`SshError::HostCertificateInvalid`], or
    /// [`SshError::Validation`].
    pub fn verify<V: SshHostCaVerifier, S: SshHostSignatureVerifier>(
        obs: &SshTransportObservation,
        policy: &SshTransportPolicy,
        platform: AdapterPlatform,
        now_unix: u64,
        ca_verifier: &V,
        host_sig_verifier: &S,
    ) -> Result<Self, SshError> {
        if !obs.strict_kex_enforced {
            return Err(SshError::Wire(
                "SSH transport did not enforce strict-KEX packet sequence framing",
            ));
        }
        let banner = SshBanner::parse(&obs.server_banner)?;
        if platform == AdapterPlatform::WindowsOpenSsh {
            let Some(ver) = banner.parse_openssh_version() else {
                return Err(SshError::Validation(
                    "windows SSH target must identify as OpenSSH >= 7.9",
                ));
            };
            if ver < MIN_WINDOWS_OPENSSH_VERSION {
                return Err(SshError::Validation(
                    "windows OpenSSH server version is below the minimum 7.9 floor",
                ));
            }
        }
        if obs.session_id_sha512.as_bytes().iter().all(|&b| b == 0) {
            return Err(SshError::Wire(
                "ssh handshake session_id_sha512 must not be all-zero",
            ));
        }
        if obs.observed_ssh_kex == SSH_PQ_KEX_LATTICE_ONLY {
            return Err(SshError::TransportFloorRefused(
                "sntrup761x25519-sha512 is unconditionally refused on live SSH handshakes",
            ));
        }

        let expected_client_kexinit = policy.build_client_kexinit(obs.client_kexinit.cookie);
        if obs.client_kexinit != expected_client_kexinit {
            return Err(SshError::TransportFloorRefused(
                "observed client SSH_MSG_KEXINIT deviates from verified transport policy",
            ));
        }

        let negotiated = negotiate_kexinit(
            &obs.client_kexinit,
            &obs.server_kexinit,
            policy.admitted_kex(),
            policy.legacy_non_kex_allowlist(),
        )?;
        if obs.observed_ssh_kex != negotiated.kex {
            return Err(SshError::TransportFloorRefused(
                "observed SSH KEX does not match RFC 4253 KEXINIT negotiation",
            ));
        }
        if !policy
            .admitted_kex()
            .contains(&obs.observed_ssh_kex.as_str())
        {
            return Err(SshError::TransportFloorRefused(
                "observed SSH KEX violates verified transport floor",
            ));
        }

        let verified_host = verify_host_identity(
            policy.host_identity_policy(),
            obs.presented_host_key_blob.as_deref(),
            now_unix,
            ca_verifier,
        )?;

        let Some(raw_sig) = obs.exchange_hash_signature.as_ref() else {
            return Err(SshError::Wire(
                "ssh handshake missing exchange-hash host signature",
            ));
        };
        verify_host_key_and_signature_binding(
            policy.expects_host_certificate(),
            &negotiated.server_host_key,
            verified_host.wire_key_type(),
            &raw_sig.signature_algorithm,
        )?;
        if expected_exchange_hash_len(&negotiated.kex) != Some(raw_sig.exchange_hash.len()) {
            return Err(SshError::Wire(
                "ssh exchange hash length does not match negotiated KEX digest size",
            ));
        }
        let exchange_hash_signature = VerifiedExchangeHashSignature::verify(
            verified_host.exchange_hash_signer_blob(),
            raw_sig,
            host_sig_verifier,
        )?;
        if exchange_hash_signature.exchange_hash_sha512() != obs.session_id_sha512 {
            return Err(SshError::Wire(
                "ssh handshake session_id_sha512 does not match verified exchange hash",
            ));
        }

        Ok(Self {
            banner,
            observed_ssh_kex: obs.observed_ssh_kex.clone(),
            verified_host_identity: verified_host.appraisal_digest(),
            negotiated_legacy_algorithms: negotiated.legacy_algorithms_used,
            exchange_hash_signature,
            cert_validity_window: verified_host.cert_validity_window(),
        })
    }

    /// Validated peer `SSH-2.0` identification banner.
    #[must_use]
    pub const fn banner(&self) -> &SshBanner {
        &self.banner
    }

    /// Actual observed and verified KEX algorithm (`sntrup761x25519-sha512` is unconditionally
    /// refused on live handshakes).
    #[must_use]
    pub fn observed_ssh_kex(&self) -> &str {
        &self.observed_ssh_kex
    }

    /// Verified host identity SHA-512 digest matching `VerifiedTransportAppraisal`.
    #[must_use]
    pub const fn verified_host_identity(&self) -> Sha512Digest {
        self.verified_host_identity
    }

    /// Any non-KEX legacy algorithms negotiated under `legacy_non_kex_allowlist`.
    #[must_use]
    pub fn negotiated_legacy_algorithms(&self) -> &[String] {
        &self.negotiated_legacy_algorithms
    }

    /// Verified session identifier digest (`SHA-512(H)`), sourced directly from the verified
    /// exchange-hash signature proof.
    #[must_use]
    pub const fn session_id_sha512(&self) -> Sha512Digest {
        self.exchange_hash_signature.exchange_hash_sha512()
    }

    /// Validated raw SSH session identifier (`H`) and its `SHA-512(H)` digest.
    #[must_use]
    pub const fn session_id(&self) -> &SshSessionId {
        self.exchange_hash_signature.session_id()
    }

    /// Exchange-hash (`H`) host signature proof verified by the caller-supplied
    /// [`SshHostSignatureVerifier`] over the exchange hash reported by the concrete
    /// [`SshTransport`].
    #[must_use]
    pub const fn exchange_hash_signature(&self) -> &VerifiedExchangeHashSignature {
        &self.exchange_hash_signature
    }

    /// Effective conservative host-certificate expiry ceiling in Unix seconds
    /// (`valid_before - clock_uncertainty_secs`), or `None` when using a direct pinned host key.
    #[must_use]
    pub const fn host_cert_expiry_cap_unix(&self) -> Option<u64> {
        match self.cert_validity_window {
            Some((_, valid_before, _, clock_uncertainty_secs)) => {
                Some(valid_before.saturating_sub(clock_uncertainty_secs))
            }
            None => None,
        }
    }

    /// Re-verify the OpenSSH Host CA certificate validity window at a fresh `now_unix` timestamp
    /// (for example immediately prior to `authenticate` after credential signing completes).
    ///
    /// # Errors
    ///
    /// Returns [`SshError::HostCertificateInvalid`] if the host certificate is no longer active
    /// under conservative clock uncertainty.
    pub fn revalidate_host_cert_at(&self, now_unix: u64) -> Result<(), SshError> {
        if let Some((valid_after, valid_before, max_validity_secs, clock_uncertainty_secs)) =
            self.cert_validity_window
        {
            check_cert_validity_window(
                valid_after,
                valid_before,
                max_validity_secs,
                now_unix,
                clock_uncertainty_secs,
            )?;
        }
        Ok(())
    }

    /// Convert this verified live handshake into `munio-execution`'s
    /// [`NegotiatedTransportProperties`] for post-acquire drift re-verification.
    #[must_use]
    pub fn to_negotiated_properties(
        &self,
        endpoint: &SshEndpoint,
    ) -> NegotiatedTransportProperties {
        NegotiatedTransportProperties {
            host_endpoint: endpoint.authority().to_owned(),
            observed: TransportAppraisalInput {
                tls_version: None,
                tls_named_group: None,
                ssh_kex_algorithm: Some(self.observed_ssh_kex.clone()),
                presented_host_identity: Some(self.verified_host_identity),
            },
            negotiated_ssh_algorithms: self.negotiated_legacy_algorithms.clone(),
        }
    }
}

/// Pluggable SSH-2.0 transport seam enabling both real network backends and deterministic
/// adversarial/conformance fixtures without native C `-sys` dependencies.
pub trait SshTransport {
    /// Active authenticated or pre-auth SSH connection handle.
    type Connection;

    /// Perform a non-secret `SSH_MSG_KEXINIT` capability probe against `endpoint` bounded by
    /// `deadline` (zero credentials transmitted).
    ///
    /// # Errors
    ///
    /// Returns [`SshError::Transport`] or [`SshError::Wire`].
    fn probe_kexinit(
        &mut self,
        endpoint: &SshEndpoint,
        deadline: SshOperationDeadline,
    ) -> Result<SshKexProbeResult, SshError>;

    /// Establish TCP + SSH-2.0 banner + KEX handshake using `policy` bounded by `deadline` and
    /// return the unauthenticated connection alongside its live [`SshTransportObservation`].
    ///
    /// **Residual transport trust boundary:** Concrete implementations must faithfully
    /// reconstruct raw `H` from the live wire transcript (`V_C || V_S || I_C || I_S || K_S ||
    /// Q_C || Q_S || K`) and truthfully report the raw server banner, client/server
    /// `SSH_MSG_KEXINIT` payloads, raw exchange hash `H`, server signature bytes, and strict-KEX
    /// packet framing state actually enforced on the socket.
    ///
    /// # Errors
    ///
    /// Returns [`SshError::Transport`], [`SshError::Wire`], or [`SshError::TransportFloorRefused`].
    fn connect(
        &mut self,
        policy: &SshTransportPolicy,
        deadline: SshOperationDeadline,
    ) -> Result<(Self::Connection, SshTransportObservation), SshError>;

    /// Authenticate `conn` using validated `mechanism` and session-bound `token` bounded by
    /// `deadline` (called strictly AFTER [`VerifiedSshHandshake::verify`] succeeds).
    ///
    /// # Errors
    ///
    /// Returns [`SshError::AuthFailed`] or [`SshError::Transport`].
    fn authenticate(
        &mut self,
        conn: &mut Self::Connection,
        mechanism: &SshAuthMechanism,
        token: &SshAuthToken,
        deadline: SshOperationDeadline,
    ) -> Result<(), SshError>;

    /// Execute the fixed non-interpolated command string `exec_command` on an RFC 4254 exec
    /// channel bounded by `deadline`, transmitting `stdin_bytes` followed by EOF and collecting
    /// bounded output.
    ///
    /// Mid-flight transport drop or deadline expiration MUST return [`SshError::ConnectionLost`].
    ///
    /// # Errors
    ///
    /// Returns [`SshError::ConnectionLost`], [`SshError::Channel`], or [`SshError::Transport`].
    fn exec_fixed_adapter(
        &mut self,
        conn: &mut Self::Connection,
        exec_command: &str,
        stdin_bytes: &[u8],
        limits: ChannelLimits,
        deadline: SshOperationDeadline,
    ) -> Result<ChannelOutput, SshError>;

    /// Close `conn` cleanly and release transport resources.
    fn close(&mut self, conn: Self::Connection);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_parsing_covers_host_port_ipv6_and_rejects_malformed() {
        let e1 = SshEndpoint::parse("linux01.example");
        assert!(e1.is_ok());
        if let Ok(ref e) = e1 {
            assert_eq!(e.authority(), "linux01.example:22");
            assert_eq!(e.host(), "linux01.example");
            assert_eq!(e.port(), DEFAULT_SSH_PORT);
        }

        let e1_upper = SshEndpoint::parse("LINUX01.Example");
        assert_eq!(e1_upper, e1);

        let e2 = SshEndpoint::parse("linux01.example:2222");
        assert!(e2.is_ok());
        if let Ok(e) = e2 {
            assert_eq!(e.authority(), "linux01.example:2222");
            assert_eq!(e.host(), "linux01.example");
            assert_eq!(e.port(), 2222);
        }

        let e3 = SshEndpoint::parse("[2001:0DB8::0001]");
        assert!(e3.is_ok());
        if let Ok(ref e) = e3 {
            assert_eq!(e.authority(), "[2001:db8::1]:22");
            assert_eq!(e.host(), "2001:db8::1");
            assert_eq!(e.port(), DEFAULT_SSH_PORT);
        }
        assert_eq!(SshEndpoint::parse("[2001:db8::1]:22"), e3);

        let e4 = SshEndpoint::parse("[2001:db8::1]:2200");
        assert!(e4.is_ok());
        if let Ok(e) = e4 {
            assert_eq!(e.authority(), "[2001:db8::1]:2200");
            assert_eq!(e.host(), "2001:db8::1");
            assert_eq!(e.port(), 2200);
        }

        // Valid RFC 1123 numeric labels and canonical IPv4 literals are accepted.
        for (input, exp_host, exp_auth) in [
            ("3com.example", "3com.example", "3com.example:22"),
            (
                "node.123.example:2200",
                "node.123.example",
                "node.123.example:2200",
            ),
            ("198.51.100.10", "198.51.100.10", "198.51.100.10:22"),
            ("198.51.100.10:2222", "198.51.100.10", "198.51.100.10:2222"),
        ] {
            let parsed = SshEndpoint::parse(input);
            assert!(parsed.is_ok(), "must accept {input:?}");
            if let Ok(ep) = parsed {
                assert_eq!(ep.host(), exp_host);
                assert_eq!(ep.authority(), exp_auth);
            }
        }

        for bad in [
            "",
            "ssh://host:22",
            "user@host",
            "host/path",
            "host:0",
            "host:00",
            "host:022",
            "host:65536",
            "host:notaport",
            "host:",
            "[2001:db8::1]:0",
            "[2001:db8::1]:022",
            "2001:db8::1",
            "[2001:db8::1",
            "[notipv6]:22",
            "[::::]:22",
            "[2001:db8:::1]:22",
            "[gggg::1]:22",
            "[:]:22",
            "[]:22",
            "[2001:db8::1]bad",
            ".leading",
            "trailing.",
            "-leading",
            "trailing-",
            "a.-b.example",
            "a.b-.example",
            "a..b",
            "a[b",
            "a]b",
            "12345",
            "127.1",
            "010.0.0.1",
            "999.1.1.1",
            "1.2.3.4.5",
            "host.123",
            "host.123:22",
        ] {
            assert!(SshEndpoint::parse(bad).is_err(), "must reject {bad:?}");
        }

        // RFC 1035 / RFC 1123 label (63-byte) and hostname (253-byte) + port (259-byte) ceilings.
        let label_63 = "a".repeat(63);
        let label_64 = "a".repeat(64);
        assert!(SshEndpoint::parse(&label_63).is_ok());
        assert!(SshEndpoint::parse(&label_64).is_err());
        assert!(SshEndpoint::parse(&format!("{label_64}.example")).is_err());

        // 63 + 1 + 63 + 1 + 63 + 1 + 61 = 253 bytes.
        let host_253 = format!("{label_63}.{label_63}.{label_63}.{}", "b".repeat(61));
        assert_eq!(host_253.len(), MAX_SSH_HOSTNAME_BYTES);
        assert!(SshEndpoint::parse(&host_253).is_ok());
        assert!(SshEndpoint::parse(&format!("{host_253}:65535")).is_ok());
        let host_254 = format!("{label_63}.{label_63}.{label_63}.{}", "b".repeat(62));
        assert_eq!(host_254.len(), MAX_SSH_HOSTNAME_BYTES + 1);
        assert!(SshEndpoint::parse(&host_254).is_err());
        assert_eq!(
            SshEndpoint::parse(""),
            Err(SshError::Validation(
                "ssh endpoint authority must be 1..=259 ASCII bytes",
            ))
        );
        assert_eq!(
            SshEndpoint::parse(&format!("{host_253}:655350")),
            Err(SshError::Validation(
                "ssh endpoint authority must be 1..=259 ASCII bytes",
            ))
        );
    }

    #[test]
    fn operation_timeouts_and_deadlines_enforce_strict_bounds() {
        let def = SshOperationTimeouts::default();
        assert_eq!(def.probe_secs, DEFAULT_SSH_PROBE_TIMEOUT_SECS);
        assert_eq!(def.connect_secs, DEFAULT_SSH_CONNECT_TIMEOUT_SECS);
        assert_eq!(def.auth_secs, DEFAULT_SSH_AUTH_TIMEOUT_SECS);
        assert_eq!(def.exec_secs, DEFAULT_SSH_EXEC_TIMEOUT_SECS);
        assert_eq!(def.validate(), Ok(()));

        let min_valid = SshOperationTimeouts {
            probe_secs: 1,
            connect_secs: 1,
            auth_secs: 1,
            exec_secs: 1,
        };
        assert_eq!(min_valid.validate(), Ok(()));
        let max_valid = SshOperationTimeouts {
            probe_secs: MAX_SSH_PROBE_TIMEOUT_SECS,
            connect_secs: MAX_SSH_CONNECT_TIMEOUT_SECS,
            auth_secs: MAX_SSH_AUTH_TIMEOUT_SECS,
            exec_secs: MAX_SSH_EXEC_TIMEOUT_SECS,
        };
        assert_eq!(max_valid.validate(), Ok(()));

        for bad in [
            SshOperationTimeouts {
                probe_secs: 0,
                ..def
            },
            SshOperationTimeouts {
                probe_secs: MAX_SSH_PROBE_TIMEOUT_SECS + 1,
                ..def
            },
            SshOperationTimeouts {
                connect_secs: 0,
                ..def
            },
            SshOperationTimeouts {
                connect_secs: MAX_SSH_CONNECT_TIMEOUT_SECS + 1,
                ..def
            },
            SshOperationTimeouts {
                auth_secs: 0,
                ..def
            },
            SshOperationTimeouts {
                auth_secs: MAX_SSH_AUTH_TIMEOUT_SECS + 1,
                ..def
            },
            SshOperationTimeouts {
                exec_secs: 0,
                ..def
            },
            SshOperationTimeouts {
                exec_secs: MAX_SSH_EXEC_TIMEOUT_SECS + 1,
                ..def
            },
        ] {
            assert!(matches!(bad.validate(), Err(SshError::Validation(_))));
        }

        assert!(matches!(
            SshOperationDeadline::from_unix_secs(0),
            Err(SshError::Validation(_))
        ));
        let d = SshOperationDeadline::from_unix_secs(100);
        assert!(d.is_ok());
        if let Ok(dl) = d {
            assert_eq!(dl.deadline_unix_secs(), 100);
            assert_eq!(dl.remaining_secs(90), 10);
            assert_eq!(dl.remaining_secs(100), 0);
            assert_eq!(dl.remaining_secs(120), 0);
            assert!(!dl.is_expired_at(99));
            assert!(dl.is_expired_at(100));
            assert!(dl.is_expired_at(101));
        }

        assert!(matches!(
            SshOperationDeadline::bounded(1_000, 0, None),
            Err(SshError::Validation(_))
        ));
        assert!(matches!(
            SshOperationDeadline::bounded(u64::MAX, 1, None),
            Err(SshError::Validation(_))
        ));
        assert!(matches!(
            SshOperationDeadline::bounded(1_000, 30, Some(1_000)),
            Err(SshError::Validation(_))
        ));
        assert!(matches!(
            SshOperationDeadline::bounded(1_000, 30, Some(999)),
            Err(SshError::Validation(_))
        ));
        assert_eq!(
            SshOperationDeadline::bounded(1_000, 30, None)
                .map(SshOperationDeadline::deadline_unix_secs),
            Ok(1_030)
        );
        assert_eq!(
            SshOperationDeadline::bounded(1_000, 30, Some(1_010))
                .map(SshOperationDeadline::deadline_unix_secs),
            Ok(1_010)
        );
        assert_eq!(
            SshOperationDeadline::bounded(1_000, 30, Some(2_000))
                .map(SshOperationDeadline::deadline_unix_secs),
            Ok(1_030)
        );
    }

    #[test]
    fn kex_probe_selects_pq_first_and_skips_sntrup_and_markers() {
        let mut kex = SshKexInit {
            cookie: [0x55; 16],
            kex_algorithms: vec![
                "curve25519-sha256".to_owned(),
                SSH_PQ_KEX_PREFERRED.to_owned(),
            ],
            server_host_key_algorithms: vec!["ssh-ed25519".to_owned()],
            encryption_c2s: vec!["chacha20-poly1305@openssh.com".to_owned()],
            encryption_s2c: vec!["chacha20-poly1305@openssh.com".to_owned()],
            mac_c2s: vec!["hmac-sha2-512-etm@openssh.com".to_owned()],
            mac_s2c: vec!["hmac-sha2-512-etm@openssh.com".to_owned()],
            compression_c2s: vec!["none".to_owned()],
            compression_s2c: vec!["none".to_owned()],
            languages_c2s: Vec::new(),
            languages_s2c: Vec::new(),
            first_kex_packet_follows: false,
        };
        let enc = kex.encode();
        assert!(enc.is_ok());
        if let Ok(bytes) = enc {
            let probe = SshKexProbeResult::from_wire_probe("SSH-2.0-OpenSSH_10.0", &bytes, None);
            assert!(probe.is_ok());
            if let Ok(p) = probe {
                assert_eq!(
                    p.to_appraisal_input(CryptoProfile::HybridDefenseInDepth)
                        .ssh_kex_algorithm
                        .as_deref(),
                    Some(SSH_PQ_KEX_PREFERRED)
                );
                assert_eq!(
                    p.to_appraisal_input(CryptoProfile::Cnsa2_0)
                        .ssh_kex_algorithm,
                    None
                );
            }
        }

        // Probe skips signaling markers, sntrup761x25519-sha512, and unadmitted classical KEX
        // (such as diffie-hellman-group14-sha256) and applies Munio's client preference order
        // for the active CryptoProfile, regardless of server offer order.
        for peer_list in [
            vec![
                SSH_PQ_KEX_LATTICE_ONLY.to_owned(),
                "curve25519-sha256".to_owned(),
            ],
            vec![
                "curve25519-sha256".to_owned(),
                SSH_PQ_KEX_LATTICE_ONLY.to_owned(),
            ],
            vec![
                crate::wire::SSH_STRICT_KEX_SERVER_EXT.to_owned(),
                SSH_PQ_KEX_LATTICE_ONLY.to_owned(),
                "diffie-hellman-group14-sha256".to_owned(),
                "ecdh-sha2-nistp384".to_owned(),
                "curve25519-sha256".to_owned(),
            ],
        ] {
            kex.kex_algorithms = peer_list;
            if let Ok(bytes) = kex.encode() {
                let probe = SshKexProbeResult::from_wire_probe("SSH-2.0-OpenSSH_9.9", &bytes, None);
                assert!(probe.is_ok());
                if let Ok(p) = probe {
                    assert_eq!(
                        p.preferred_offered_kex_for_profile(CryptoProfile::HybridDefenseInDepth)
                            .as_deref(),
                        Some("curve25519-sha256")
                    );
                }
            }
        }

        // Reversed server list containing unsupported first entry, P-384, and Curve25519 selects
        // client-preferred curve25519-sha256 under HybridDefenseInDepth and ecdh-sha2-nistp384
        // under Cnsa2_0.
        kex.kex_algorithms = vec![
            "diffie-hellman-group14-sha256".to_owned(),
            "ecdh-sha2-nistp384".to_owned(),
            "curve25519-sha256@libssh.org".to_owned(),
        ];
        if let Ok(bytes) = kex.encode() {
            let probe = SshKexProbeResult::from_wire_probe("SSH-2.0-OpenSSH_9.9", &bytes, None);
            assert!(probe.is_ok());
            if let Ok(p) = probe {
                assert_eq!(
                    p.to_appraisal_input(CryptoProfile::HybridDefenseInDepth)
                        .ssh_kex_algorithm
                        .as_deref(),
                    Some("curve25519-sha256@libssh.org")
                );
                assert_eq!(
                    p.to_appraisal_input(CryptoProfile::Cnsa2_0)
                        .ssh_kex_algorithm
                        .as_deref(),
                    Some("ecdh-sha2-nistp384")
                );
            }
        }

        // Peer offering mlkem768x25519-sha256 plus ecdh-sha2-nistp384 selects mlkem under
        // HybridDefenseInDepth and ecdh-sha2-nistp384 under Cnsa2_0.
        kex.kex_algorithms = vec![
            "ecdh-sha2-nistp384".to_owned(),
            SSH_PQ_KEX_PREFERRED.to_owned(),
        ];
        if let Ok(bytes) = kex.encode() {
            let probe = SshKexProbeResult::from_wire_probe("SSH-2.0-OpenSSH_10.0", &bytes, None);
            assert!(probe.is_ok());
            if let Ok(p) = probe {
                assert_eq!(
                    p.to_appraisal_input(CryptoProfile::HybridDefenseInDepth)
                        .ssh_kex_algorithm
                        .as_deref(),
                    Some(SSH_PQ_KEX_PREFERRED)
                );
                assert_eq!(
                    p.to_appraisal_input(CryptoProfile::Cnsa2_0)
                        .ssh_kex_algorithm
                        .as_deref(),
                    Some("ecdh-sha2-nistp384")
                );
            }
        }

        // Peer advertising only signaling markers, sntrup761x25519-sha512, and unadmitted
        // classical KEX has no offerable KEX under either profile.
        kex.kex_algorithms = vec![
            crate::wire::SSH_STRICT_KEX_SERVER_EXT.to_owned(),
            SSH_PQ_KEX_LATTICE_ONLY.to_owned(),
            "diffie-hellman-group14-sha256".to_owned(),
        ];
        if let Ok(bytes) = kex.encode() {
            let probe = SshKexProbeResult::from_wire_probe("SSH-2.0-OpenSSH_9.9", &bytes, None);
            assert!(probe.is_ok());
            if let Ok(p) = probe {
                assert_eq!(
                    p.preferred_offered_kex_for_profile(CryptoProfile::HybridDefenseInDepth),
                    None
                );
                assert_eq!(
                    p.preferred_offered_kex_for_profile(CryptoProfile::Cnsa2_0),
                    None
                );
            }
        }
    }

    #[test]
    fn derive_offered_kex_and_kexinit_builder_enforce_pq_and_legacy_allowlist() {
        // Empty admitted fails closed.
        assert!(matches!(
            derive_offered_kex(&[], false),
            Err(SshError::TransportFloorRefused(_))
        ));
        // Only sntrup without mlkem fails closed (never offers sntrup).
        assert!(matches!(
            derive_offered_kex(&[SSH_PQ_KEX_LATTICE_ONLY], false),
            Err(SshError::TransportFloorRefused(_))
        ));
        assert!(matches!(
            derive_offered_kex(&[SSH_PQ_KEX_LATTICE_ONLY], true),
            Err(SshError::TransportFloorRefused(_))
        ));
        // Default mode offers mlkem768x25519-sha256 only, ignoring sntrup and classical.
        assert_eq!(
            derive_offered_kex(
                &[
                    SSH_PQ_KEX_PREFERRED,
                    SSH_PQ_KEX_LATTICE_ONLY,
                    "curve25519-sha256",
                ],
                false
            ),
            Ok(vec![SSH_PQ_KEX_PREFERRED])
        );
        // Exception mode offers mlkem first plus admitted classical, still excluding sntrup and duplicates.
        assert_eq!(
            derive_offered_kex(
                &[
                    SSH_PQ_KEX_PREFERRED,
                    SSH_PQ_KEX_LATTICE_ONLY,
                    "curve25519-sha256",
                ],
                true
            ),
            Ok(vec![SSH_PQ_KEX_PREFERRED, "curve25519-sha256"])
        );

        let kex_plain = build_kexinit_for_policy(
            &[SSH_PQ_KEX_PREFERRED],
            &[
                "rsa-sha2-512".to_owned(),
                "rsa-sha2-512-cert-v01@openssh.com".to_owned(),
                "ssh-ed25519".to_owned(),
                "aes256-gcm@openssh.com".to_owned(),
                "aes128-ctr".to_owned(),
                "hmac-sha2-512-etm@openssh.com".to_owned(),
                "hmac-sha2-256".to_owned(),
                "aes128-cbc".to_owned(),
                "hmac-sha1".to_owned(),
                "ssh-rsa".to_owned(),
            ],
            false,
            None,
            [0x22; 16],
        );
        assert_eq!(
            kex_plain.kex_algorithms,
            vec![
                SSH_PQ_KEX_PREFERRED.to_owned(),
                SSH_STRICT_KEX_CLIENT_EXT.to_owned()
            ]
        );
        assert!(
            kex_plain
                .server_host_key_algorithms
                .contains(&"rsa-sha2-512".to_owned())
        );
        assert!(
            kex_plain
                .server_host_key_algorithms
                .iter()
                .all(|s| !s.ends_with("-cert-v01@openssh.com"))
        );
        // Strictly category-isolated: ciphers, MACs, and prohibited names NEVER pollute host keys.
        for unexpected_hk in [
            "aes128-ctr",
            "aes256-gcm@openssh.com",
            "hmac-sha2-256",
            "aes128-cbc",
            "hmac-sha1",
            "ssh-rsa",
        ] {
            assert!(
                !kex_plain
                    .server_host_key_algorithms
                    .contains(&unexpected_hk.to_owned()),
                "{unexpected_hk} must not appear in server_host_key_algorithms"
            );
        }
        assert_eq!(
            kex_plain
                .server_host_key_algorithms
                .iter()
                .filter(|s| s.as_str() == "ssh-ed25519")
                .count(),
            1
        );
        assert_eq!(
            kex_plain
                .encryption_c2s
                .iter()
                .filter(|s| s.as_str() == "aes128-ctr")
                .count(),
            1
        );
        assert_eq!(
            kex_plain
                .encryption_c2s
                .iter()
                .filter(|s| s.as_str() == "aes256-gcm@openssh.com")
                .count(),
            1
        );
        for unexpected_cipher in [
            "rsa-sha2-512",
            "rsa-sha2-512-cert-v01@openssh.com",
            "ssh-ed25519",
            "hmac-sha2-256",
            "aes128-cbc",
            "hmac-sha1",
            "ssh-rsa",
        ] {
            assert!(
                !kex_plain
                    .encryption_c2s
                    .contains(&unexpected_cipher.to_owned()),
                "{unexpected_cipher} must not appear in encryption_c2s"
            );
        }
        assert_eq!(kex_plain.encryption_s2c, kex_plain.encryption_c2s);
        assert_eq!(
            kex_plain
                .mac_c2s
                .iter()
                .filter(|s| s.as_str() == "hmac-sha2-256")
                .count(),
            1
        );
        assert_eq!(
            kex_plain
                .mac_c2s
                .iter()
                .filter(|s| s.as_str() == "hmac-sha2-512-etm@openssh.com")
                .count(),
            1
        );
        for unexpected_mac in [
            "rsa-sha2-512",
            "aes128-ctr",
            "aes128-cbc",
            "hmac-sha1",
            "ssh-rsa",
        ] {
            assert!(
                !kex_plain.mac_c2s.contains(&unexpected_mac.to_owned()),
                "{unexpected_mac} must not appear in mac_c2s"
            );
        }
        assert_eq!(kex_plain.mac_s2c, kex_plain.mac_c2s);

        let kex_cert = build_kexinit_for_policy(
            &[SSH_PQ_KEX_PREFERRED],
            &[
                "rsa-sha2-512".to_owned(),
                "rsa-sha2-512-cert-v01@openssh.com".to_owned(),
                "ssh-ed25519-cert-v01@openssh.com".to_owned(),
                "aes128-ctr".to_owned(),
            ],
            true,
            None,
            [0x22; 16],
        );
        assert!(
            kex_cert
                .server_host_key_algorithms
                .iter()
                .all(|s| s.ends_with("-cert-v01@openssh.com"))
        );
        assert!(
            kex_cert
                .server_host_key_algorithms
                .contains(&"rsa-sha2-512-cert-v01@openssh.com".to_owned())
        );
        assert_eq!(
            kex_cert
                .server_host_key_algorithms
                .iter()
                .filter(|s| s.as_str() == "ssh-ed25519-cert-v01@openssh.com")
                .count(),
            1
        );
        assert!(
            !kex_cert
                .server_host_key_algorithms
                .contains(&"aes128-ctr".to_owned())
        );
        assert!(kex_cert.encryption_c2s.contains(&"aes128-ctr".to_owned()));
        assert!(
            !kex_cert
                .encryption_c2s
                .contains(&"rsa-sha2-512-cert-v01@openssh.com".to_owned())
        );

        // Pinned host key wire type scopes KEXINIT server_host_key_algorithms strictly to
        // algorithms compatible with the pinned key type.
        let kex_pinned_ecdsa = build_kexinit_for_policy(
            &[SSH_PQ_KEX_PREFERRED],
            &["rsa-sha2-512".to_owned()],
            false,
            Some("ecdsa-sha2-nistp384"),
            [0x22; 16],
        );
        assert_eq!(
            kex_pinned_ecdsa.server_host_key_algorithms,
            vec!["ecdsa-sha2-nistp384".to_owned()]
        );

        let kex_pinned_rsa = build_kexinit_for_policy(
            &[SSH_PQ_KEX_PREFERRED],
            &["rsa-sha2-512".to_owned()],
            false,
            Some("ssh-rsa"),
            [0x22; 16],
        );
        assert_eq!(
            kex_pinned_rsa.server_host_key_algorithms,
            vec!["rsa-sha2-512".to_owned()]
        );

        assert_eq!(
            expected_exchange_hash_len("mlkem768x25519-sha256"),
            Some(32)
        );
        assert_eq!(expected_exchange_hash_len("curve25519-sha256"), Some(32));
        assert_eq!(
            expected_exchange_hash_len("curve25519-sha256@libssh.org"),
            Some(32)
        );
        assert_eq!(expected_exchange_hash_len("ecdh-sha2-nistp384"), Some(48));
        assert_eq!(expected_exchange_hash_len("sntrup761x25519-sha512"), None);
        assert_eq!(expected_exchange_hash_len("unknown-kex"), None);
    }

    #[test]
    fn transport_policy_and_handshake_verify_cover_error_paths_and_accessors()
    -> Result<(), Box<dyn std::error::Error>> {
        use munio_approver_verify::subject::ImpactClass;
        use munio_approver_verify::verifier::TrustedEpochFloors;
        use munio_contracts::ids::TenantId;
        use munio_crypto::digest::try_sha512;
        use munio_execution::{
            ConnectorCryptoFloor, ConnectorProfile, TlsVersion, TransportAppraisalContext,
            appraise_transport_floor,
        };

        use crate::host_identity::{
            SshHostCaPolicy, SshHostCaRevocations, SshHostPrincipalBinding,
            encode_ed25519_public_key_blob, encode_ssh_signature_blob,
            encode_ssh_sk_signature_blob,
        };
        use crate::wire::SSH_STRICT_KEX_SERVER_EXT;

        struct NoopCaVerifier;
        impl SshHostCaVerifier for NoopCaVerifier {
            fn verify_host_cert_signature(
                &self,
                _: &[u8],
                _: &str,
                _: &[u8],
                _: &[u8],
            ) -> Result<(), SshError> {
                Ok(())
            }
        }

        struct MatchingHostSigVerifier {
            expected_key: Vec<u8>,
            expected_alg: &'static str,
            expected_sig: Vec<u8>,
        }
        impl SshHostSignatureVerifier for MatchingHostSigVerifier {
            fn verify_exchange_hash_signature(
                &self,
                expected_host_key_blob: &[u8],
                signature_algorithm: &str,
                exchange_hash: &[u8],
                signature_bytes: &[u8],
            ) -> Result<(), SshError> {
                if expected_host_key_blob == self.expected_key.as_slice()
                    && signature_algorithm == self.expected_alg
                    && !exchange_hash.is_empty()
                    && signature_bytes == self.expected_sig.as_slice()
                {
                    Ok(())
                } else {
                    Err(SshError::HostKeyMismatch)
                }
            }
        }

        let tenant = TenantId::parse("11111111-2222-4333-8444-555555555555")?;
        let host_blob = encode_ed25519_public_key_blob(&[0x5A; 32])?;
        let host_pin = try_sha512(&host_blob)?;
        let other_pin = Sha512Digest::from_bytes([0x99; 64]);
        let endpoint = SshEndpoint::parse("linux01.example:22")?;
        let host_policy = SshHostIdentityPolicy::PinnedHostKey {
            wire_key_type: "ssh-ed25519".to_owned(),
            expected_sha512: host_pin,
        };

        let ctx = TransportAppraisalContext {
            tenant_id: &tenant,
            crypto_profile: CryptoProfile::HybridDefenseInDepth,
            impact_class: ImpactClass::StandardChange,
            target_id: "host-linux-01",
            plan_digest: Some(Sha512Digest::from_bytes([0x33; 64])),
            authorized_target_set: None,
            now_unix: 1_700_000_100,
            transport_exception: None,
            legacy_mechanism_exception: None,
            min_epochs: TrustedEpochFloors {
                min_trust_epoch: 0,
                min_revocation_epoch: 0,
                min_profile_epoch: 0,
                min_key_set_epoch: 0,
                min_recovery_generation: 0,
            },
        };

        // 1. Non-SSH appraisal rejected.
        let winrm_profile = ConnectorProfile::new(
            tenant.clone(),
            "prof-winrm-01".to_owned(),
            "host-linux-01".to_owned(),
            ConnectorTransport::WinRmHttps,
            ConnectorCryptoFloor::Tls13HybridPqOrAuthorizedException,
            "linux01.example:5986".to_owned(),
            Some(host_pin),
            None,
            None,
            2,
            1,
        )?;
        let winrm_appraisal = appraise_transport_floor(
            &winrm_profile,
            &TransportAppraisalInput {
                tls_version: Some(TlsVersion::Tls13),
                tls_named_group: Some("X25519MLKEM768".to_owned()),
                ssh_kex_algorithm: None,
                presented_host_identity: Some(host_pin),
            },
            &ctx,
        )?;
        assert!(matches!(
            SshTransportPolicy::from_appraisal(&endpoint, &winrm_appraisal, &host_policy),
            Err(SshError::Validation(_))
        ));

        // 2. Valid SSH appraisal + endpoint mismatch + pin mismatch + accessors.
        let ssh_profile = ConnectorProfile::new(
            tenant.clone(),
            "prof-ssh-01".to_owned(),
            "host-linux-01".to_owned(),
            ConnectorTransport::Ssh,
            ConnectorCryptoFloor::SshHybridPqKexOrAuthorizedException,
            "linux01.example:22".to_owned(),
            Some(host_pin),
            None,
            None,
            2,
            1,
        )?;
        let ssh_appraisal = appraise_transport_floor(
            &ssh_profile,
            &TransportAppraisalInput {
                tls_version: None,
                tls_named_group: None,
                ssh_kex_algorithm: Some(SSH_PQ_KEX_PREFERRED.to_owned()),
                presented_host_identity: Some(host_pin),
            },
            &ctx,
        )?;

        let wrong_ep = SshEndpoint::parse("other.example:22")?;
        assert!(matches!(
            SshTransportPolicy::from_appraisal(&wrong_ep, &ssh_appraisal, &host_policy),
            Err(SshError::Validation(_))
        ));
        // Equivalent non-canonical endpoint forms (uppercase hostname or omitted default port)
        // match canonical appraisal endpoints; malformed appraisal endpoints fail closed.
        let non_canonical_profile = ConnectorProfile::new(
            tenant.clone(),
            "prof-ssh-noncanon".to_owned(),
            "host-linux-01".to_owned(),
            ConnectorTransport::Ssh,
            ConnectorCryptoFloor::SshHybridPqKexOrAuthorizedException,
            "LINUX01.EXAMPLE".to_owned(),
            Some(host_pin),
            None,
            None,
            2,
            1,
        )?;
        let non_canonical_appraisal = appraise_transport_floor(
            &non_canonical_profile,
            &TransportAppraisalInput {
                tls_version: None,
                tls_named_group: None,
                ssh_kex_algorithm: Some(SSH_PQ_KEX_PREFERRED.to_owned()),
                presented_host_identity: Some(host_pin),
            },
            &ctx,
        )?;
        assert!(
            SshTransportPolicy::from_appraisal(&endpoint, &non_canonical_appraisal, &host_policy)
                .is_ok()
        );
        let malformed_ep_profile = ConnectorProfile::new(
            tenant.clone(),
            "prof-ssh-bad-ep".to_owned(),
            "host-linux-01".to_owned(),
            ConnectorTransport::Ssh,
            ConnectorCryptoFloor::SshHybridPqKexOrAuthorizedException,
            "linux01.example:022".to_owned(),
            Some(host_pin),
            None,
            None,
            2,
            1,
        )?;
        let malformed_ep_appraisal = appraise_transport_floor(
            &malformed_ep_profile,
            &TransportAppraisalInput {
                tls_version: None,
                tls_named_group: None,
                ssh_kex_algorithm: Some(SSH_PQ_KEX_PREFERRED.to_owned()),
                presented_host_identity: Some(host_pin),
            },
            &ctx,
        )?;
        assert!(matches!(
            SshTransportPolicy::from_appraisal(&endpoint, &malformed_ep_appraisal, &host_policy),
            Err(SshError::Validation(_))
        ));
        let wrong_pin_policy = SshHostIdentityPolicy::PinnedHostKey {
            wire_key_type: "ssh-ed25519".to_owned(),
            expected_sha512: other_pin,
        };
        assert_eq!(
            SshTransportPolicy::from_appraisal(&endpoint, &ssh_appraisal, &wrong_pin_policy),
            Err(SshError::HostKeyMismatch)
        );
        // Host CA expected_principal mismatched against endpoint.host() fails closed in
        // `from_appraisal` even when the CA pin digest matches.
        let mismatched_principal_ca = SshHostIdentityPolicy::PinnedHostCa(SshHostCaPolicy {
            ca_key_sha512: host_pin,
            expected_principal: "different.example".to_owned(),
            principal_binding: SshHostPrincipalBinding::MatchEndpoint,
            max_cert_validity_secs: 3_600,
            clock_uncertainty_secs: 30,
            revocations: SshHostCaRevocations::default(),
        });
        assert!(matches!(
            SshTransportPolicy::from_appraisal(&endpoint, &ssh_appraisal, &mismatched_principal_ca),
            Err(SshError::Validation(_))
        ));

        let policy = SshTransportPolicy::from_appraisal(&endpoint, &ssh_appraisal, &host_policy)?;
        assert_eq!(policy.endpoint(), &endpoint);
        assert_eq!(policy.host_identity_policy(), &host_policy);
        assert_eq!(policy.offered_kex(), &[SSH_PQ_KEX_PREFERRED]);
        assert!(policy.admitted_kex().contains(&SSH_PQ_KEX_PREFERRED));
        assert!(policy.legacy_non_kex_allowlist().is_empty());
        assert_eq!(policy.pinned_host_identity(), host_pin);
        assert_eq!(policy.pinned_host_key_wire_type(), Some("ssh-ed25519"));
        assert!(!policy.exception_applied());
        assert_eq!(
            policy
                .build_client_kexinit([0x11; 16])
                .server_host_key_algorithms,
            vec!["ssh-ed25519".to_owned()]
        );

        // Pinned legacy host key wire type (`ssh-rsa`) is refused when no legacy host-key
        // algorithm is allowlisted in `from_appraisal`.
        let rsa_host_policy = SshHostIdentityPolicy::PinnedHostKey {
            wire_key_type: "ssh-rsa".to_owned(),
            expected_sha512: host_pin,
        };
        assert!(matches!(
            SshTransportPolicy::from_appraisal(&endpoint, &ssh_appraisal, &rsa_host_policy),
            Err(SshError::LegacyMechanismRefused(_))
        ));

        // Exercise non-empty legacy allowlist and exception_applied == true accessors directly.
        let mut exc_policy = policy.clone();
        exc_policy.legacy_non_kex_allowlist = vec!["rsa-sha2-512".to_owned()];
        exc_policy.exception_applied = true;
        assert_eq!(
            exc_policy.legacy_non_kex_allowlist(),
            &["rsa-sha2-512".to_owned()]
        );
        assert!(exc_policy.exception_applied());

        // Legacy mechanism exception with permitted SSH algorithms succeeds in `from_appraisal`,
        // while any prohibited/unsupported algorithm (`aes128-cbc`, `hmac-sha1`, `ssh-rsa`,
        // `ssh-dss`, `none`) fails closed in `from_appraisal` with `LegacyMechanismRefused`.
        use munio_approver_verify::activation::DeviceActivationAssertion;
        use munio_approver_verify::enrollment::{
            ApprovalPolicy, ApprovalPolicyInput, ApproverEnrollment, ApproverSetSnapshot,
            ComponentCustody, DeviceAttestationVerifier, EnrolledComponentKey,
            HardwareActivationPolicy, HardwareDeviceAttestationEvidence, HardwarePinPolicy,
            HardwarePresencePolicy, SignedApproverEnrollment, VerifiedApproverEnrollment,
            encode_approver_set_auth_subject, encode_enrollment_auth_subject,
        };
        use munio_approver_verify::error::ApproverError;
        use munio_approver_verify::subject::{
            ApproverAttestation, AttestationSubjectType, QuorumSpec,
        };
        use munio_approver_verify::verifier::SignedApproval;
        use munio_contracts::ids::PrincipalId;
        use munio_crypto::digest::try_sha256;
        use munio_crypto::registry::{AssuranceLabel, SignatureDomain, SignatureSuite};
        use munio_crypto::roles::SignatureVerifier;
        use munio_crypto::verify::{
            CoSignatureEnvelope, ComponentSignature, GovernanceTrustRootEntry,
            GovernanceTrustRootRegister, TrustedComponentKey,
        };
        use munio_execution::{
            ExceptionQuorumContext, LegacyMechanismException, LegacyMechanismKind,
            VerifiedLegacyMechanismException,
        };

        struct AcceptAllVerifier;
        impl SignatureVerifier for AcceptAllVerifier {
            fn verify_component(
                &self,
                _: &str,
                _: &[u8],
                _: &[u8],
                _: Option<&[u8]>,
                _: &[u8],
            ) -> bool {
                true
            }
        }
        impl DeviceAttestationVerifier for AcceptAllVerifier {
            fn verify_device_attestation(
                &self,
                _: &TenantId,
                _: &PrincipalId,
                _: &EnrolledComponentKey,
                evidence: &HardwareDeviceAttestationEvidence,
            ) -> Result<(), ApproverError> {
                evidence.validate_structure()
            }
        }

        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let sign_stub = |domain: SignatureDomain,
                         canonical_subject: Vec<u8>,
                         kids: &[(String, String)]|
         -> Result<CoSignatureEnvelope, Box<dyn std::error::Error>> {
            Ok(CoSignatureEnvelope {
                domain,
                suite,
                subject_sha256: try_sha256(&canonical_subject)?,
                subject_sha512: try_sha512(&canonical_subject)?,
                canonical_subject,
                components: kids
                    .iter()
                    .map(|(alg, kid)| ComponentSignature {
                        algorithm: alg.clone(),
                        key_id: kid.clone(),
                        signature: vec![0xAA; 32],
                    })
                    .collect(),
            })
        };

        let gov_kids: Vec<(String, String)> = suite
            .component_algorithms()
            .iter()
            .enumerate()
            .map(|(i, &alg)| (alg.to_owned(), format!("gov:1:{i}")))
            .collect();
        let gov_reg =
            GovernanceTrustRootRegister::from_configured_entries(vec![GovernanceTrustRootEntry {
                root_epoch: 1,
                governance_suite: suite,
                trusted_keys: gov_kids
                    .iter()
                    .enumerate()
                    .map(|(i, (alg, kid))| TrustedComponentKey {
                        algorithm: alg.clone(),
                        key_id: kid.clone(),
                        public_key: vec![u8::try_from(i + 1).unwrap_or(1); 32],
                    })
                    .collect(),
            }])?;
        let trust_root = gov_reg
            .resolve_epoch(1)
            .ok_or("missing trust root")?
            .clone();

        type MemberWithKids = (VerifiedApproverEnrollment, Vec<(String, String)>);
        let make_member = |principal: &str,
                           key_id: &str,
                           seed: u8|
         -> Result<MemberWithKids, Box<dyn std::error::Error>> {
            let pid = PrincipalId::parse(principal)?;
            let mut comps = Vec::new();
            let mut kids = Vec::new();
            let mut attests = Vec::new();
            for (idx, &alg) in suite.component_algorithms().iter().enumerate() {
                let comp_kid = format!("{key_id}:{alg}:{idx}");
                let custody = if suite.is_classical_component(alg) {
                    ComponentCustody::HardwareToken
                } else {
                    ComponentCustody::TenantHsm
                };
                let comp = EnrolledComponentKey {
                    algorithm: alg.to_owned(),
                    key_id: comp_kid.clone(),
                    public_key: vec![seed.wrapping_add(u8::try_from(idx).unwrap_or(0)); 32],
                    custody,
                    certified_non_exportable: true,
                    enforced_pin_policy: HardwarePinPolicy::Always,
                    enforced_presence_policy: HardwarePresencePolicy::AlwaysPerSignature,
                };
                attests.push(HardwareDeviceAttestationEvidence {
                    component_algorithm: comp.algorithm.clone(),
                    component_key_id: comp.key_id.clone(),
                    attestation_format: String::from("hsm-key-attestation"),
                    attested_pin_policy: comp.enforced_pin_policy,
                    attested_presence_policy: comp.enforced_presence_policy,
                    certificate_chain_der: vec![b"LEAF".to_vec(), b"ROOT".to_vec()],
                    attestation_statement: vec![seed; 32],
                });
                comps.push(comp);
                kids.push((alg.to_owned(), comp_kid));
            }
            let enrollment = ApproverEnrollment::new(pid, key_id.to_owned(), suite, comps, false)?;
            let subj = encode_enrollment_auth_subject(
                &tenant,
                trust_root.root_epoch(),
                &enrollment,
                &attests,
            )?;
            let env = sign_stub(SignatureDomain::TrustRootUpdate, subj, &gov_kids)?;
            let verified = VerifiedApproverEnrollment::verify(
                SignedApproverEnrollment {
                    tenant_id: tenant.clone(),
                    enrollment,
                    device_attestations: attests,
                    governance_envelope: env,
                },
                &trust_root,
                0,
                None,
                &AcceptAllVerifier,
                &AcceptAllVerifier,
            )?;
            Ok((verified, kids))
        };

        let (alice_v, alice_kids) = make_member("alice@hospital.example", "key:alice", 0x21)?;
        let (bob_v, bob_kids) = make_member("bob@hospital.example", "key:bob", 0x41)?;
        let raw_members = vec![alice_v.enrollment().clone(), bob_v.enrollment().clone()];
        let (_, snap_digest) = ApproverSetSnapshot::canonical_snapshot_bytes(&tenant, raw_members)?;
        let snap_subj =
            encode_approver_set_auth_subject(&tenant, trust_root.root_epoch(), snap_digest)?;
        let snap_env = sign_stub(SignatureDomain::TrustRootUpdate, snap_subj, &gov_kids)?;
        let snapshot = ApproverSetSnapshot::verify_signed(
            tenant.clone(),
            vec![alice_v.clone(), bob_v.clone()],
            &snap_env,
            &trust_root,
            0,
            None,
            &AcceptAllVerifier,
        )?;
        let approval_policy = ApprovalPolicy::new(ApprovalPolicyInput {
            tenant_id: tenant.clone(),
            quorum: QuorumSpec::new(2, 2)?,
            enforce_requester_separation: true,
            profile: CryptoProfile::HybridDefenseInDepth,
            suite,
            assurance_label: AssuranceLabel::FullDiversity,
            activation_policy: HardwareActivationPolicy {
                require_pin: true,
                require_per_signature_presence: true,
                require_certified_non_exportable: true,
                allow_local_sealed_pq_software: false,
                max_activation_age_secs: 60,
            },
            max_validity_secs: 3_600,
            min_recovery_generation: 1,
            min_trust_epoch: 1,
            min_revocation_epoch: 1,
            min_profile_epoch: 0,
            min_key_set_epoch: 1,
        })?;
        let requester = PrincipalId::parse("requester@hospital.example")?;
        let root_binding = trust_root.binding();
        let policy_floors = TrustedEpochFloors::from_policy(&approval_policy);

        let sign_member = |member: &VerifiedApproverEnrollment,
                           kids: &[(String, String)],
                           subject_digest: Sha512Digest,
                           nonce_byte: u8|
         -> Result<SignedApproval, Box<dyn std::error::Error>> {
            let e = member.enrollment();
            let hw = e
                .components()
                .iter()
                .find(|c| c.custody.is_hardware_backed())
                .ok_or("missing hw component")?;
            let assertion = DeviceActivationAssertion {
                subject_digest,
                challenge_nonce: [nonce_byte; 32],
                issued_at_unix_secs: 1_700_000_100,
                principal_id: e.principal_id().clone(),
                key_id: e.key_id().to_owned(),
                domain: SignatureDomain::ExecutionException,
                suite,
                pin_verified: true,
                per_signature_presence_verified: true,
                hardware_component_algorithm: hw.algorithm.clone(),
                hardware_component_key_id: hw.key_id.clone(),
                component_custodies: e
                    .components()
                    .iter()
                    .map(EnrolledComponentKey::custody_record)
                    .collect(),
                device_signature: vec![0xBB; 32],
            };
            let att = ApproverAttestation {
                subject_type: AttestationSubjectType::LegacyMechanismException,
                subject_digest,
                key_id: e.key_id().to_owned(),
                signer_principal_id: e.principal_id().clone(),
                enrollment_binding_digest: e.binding_digest(),
                activation_assertion_digest: assertion.evidence_digest()?,
                signed_at_unix_secs: 1_700_000_100,
            };
            let envelope = sign_stub(
                SignatureDomain::ExecutionException,
                att.to_canonical_bytes()?,
                kids,
            )?;
            Ok(SignedApproval {
                envelope,
                activation_assertion: assertion,
            })
        };

        let make_legacy_profile_and_appraisal =
            |algs: Vec<String>| -> Result<VerifiedTransportAppraisal, Box<dyn std::error::Error>> {
                let record = LegacyMechanismException::new(
                    "leg-ssh-01".to_owned(),
                    tenant.clone(),
                    requester.clone(),
                    ConnectorTransport::Ssh,
                    "host-linux-01".to_owned(),
                    "linux01.example:22".to_owned(),
                    ImpactClass::StandardChange,
                    LegacyMechanismKind::SshLegacyPeer {
                        legacy_algorithms: algs,
                    },
                    1_700_000_000,
                    1_700_003_600,
                    approval_policy.policy_digest(),
                    snapshot.snapshot_digest(),
                    policy_floors,
                    None,
                    None,
                    SignatureDomain::ExecutionException,
                )?;
                let approvals = vec![
                    sign_member(&alice_v, &alice_kids, record.subject_digest(), 0x11)?,
                    sign_member(&bob_v, &bob_kids, record.subject_digest(), 0x22)?,
                ];
                let qctx = ExceptionQuorumContext {
                    expected_approver_set_digest: snapshot.snapshot_digest(),
                    expected_approval_policy_digest: approval_policy.policy_digest(),
                    min_epochs: policy_floors,
                    profile_epoch: 0,
                    now_unix: 1_700_000_100,
                    profile_selection: None,
                    profile_exception: None,
                    expected_trust_root: Some(&root_binding),
                    verifier: &AcceptAllVerifier,
                };
                let exc = VerifiedLegacyMechanismException::verify(
                    record,
                    &snapshot,
                    &approval_policy,
                    &approvals,
                    &qctx,
                )?;
                let leg_profile = ConnectorProfile::new(
                    tenant.clone(),
                    "prof-ssh-leg".to_owned(),
                    "host-linux-01".to_owned(),
                    ConnectorTransport::Ssh,
                    ConnectorCryptoFloor::SshHybridPqKexOrAuthorizedException,
                    "linux01.example:22".to_owned(),
                    Some(host_pin),
                    None,
                    Some("leg-ssh-01".to_owned()),
                    2,
                    1,
                )?;
                let leg_ctx = TransportAppraisalContext {
                    legacy_mechanism_exception: Some(&exc),
                    min_epochs: policy_floors,
                    ..ctx
                };
                Ok(appraise_transport_floor(
                    &leg_profile,
                    &TransportAppraisalInput {
                        tls_version: None,
                        tls_named_group: None,
                        ssh_kex_algorithm: Some(SSH_PQ_KEX_PREFERRED.to_owned()),
                        presented_host_identity: Some(host_pin),
                    },
                    &leg_ctx,
                )?)
            };

        let ok_leg_appraisal = make_legacy_profile_and_appraisal(vec![
            "rsa-sha2-512".to_owned(),
            "aes128-ctr".to_owned(),
            "hmac-sha2-256".to_owned(),
            "client-auth:rsa-sha2-512".to_owned(),
        ])?;
        let ok_leg_policy =
            SshTransportPolicy::from_appraisal(&endpoint, &ok_leg_appraisal, &host_policy)?;
        // Prefixed `client-auth:*` entries are strictly excluded from server KEXINIT non-KEX
        // allowlists.
        assert_eq!(
            ok_leg_policy.legacy_non_kex_allowlist(),
            &[
                "rsa-sha2-512".to_owned(),
                "aes128-ctr".to_owned(),
                "hmac-sha2-256".to_owned(),
            ]
        );
        // Pinned `ssh-rsa` host key succeeds when `rsa-sha2-512` is allowlisted and scopes KEXINIT.
        let rsa_leg_policy =
            SshTransportPolicy::from_appraisal(&endpoint, &ok_leg_appraisal, &rsa_host_policy)?;
        assert_eq!(
            rsa_leg_policy
                .build_client_kexinit([0x11; 16])
                .server_host_key_algorithms,
            vec!["rsa-sha2-512".to_owned()]
        );
        // Client-auth-only exception never admits a pinned legacy `ssh-rsa` server host key.
        let client_only_appraisal =
            make_legacy_profile_and_appraisal(vec!["client-auth:rsa-sha2-512".to_owned()])?;
        let client_only_policy =
            SshTransportPolicy::from_appraisal(&endpoint, &client_only_appraisal, &host_policy)?;
        assert!(client_only_policy.legacy_non_kex_allowlist().is_empty());
        // Unrelated legacy non-KEX allowlist entry never admits a pinned legacy `ssh-rsa` host key.
        let unrelated_leg_appraisal =
            make_legacy_profile_and_appraisal(vec!["ecdsa-sha2-nistp256".to_owned()])?;
        assert!(matches!(
            SshTransportPolicy::from_appraisal(
                &endpoint,
                &unrelated_leg_appraisal,
                &rsa_host_policy
            ),
            Err(SshError::LegacyMechanismRefused(_))
        ));
        assert!(matches!(
            SshTransportPolicy::from_appraisal(&endpoint, &client_only_appraisal, &rsa_host_policy),
            Err(SshError::LegacyMechanismRefused(_))
        ));
        for prohibited_alg in [
            "aes128-cbc",
            "hmac-sha1",
            "ssh-rsa",
            "ssh-dss",
            "none",
            "client-auth:ssh-rsa",
            "client-auth:ssh-ed25519",
            "client-auth:aes128-ctr",
        ] {
            let bad_leg_appraisal =
                make_legacy_profile_and_appraisal(vec![prohibited_alg.to_owned()])?;
            assert!(
                matches!(
                    SshTransportPolicy::from_appraisal(&endpoint, &bad_leg_appraisal, &host_policy),
                    Err(SshError::LegacyMechanismRefused(_))
                ),
                "from_appraisal must reject prohibited legacy algorithm {prohibited_alg}"
            );
        }

        // 3. VerifiedSshHandshake::verify error paths and Windows OpenSSH floor (including exact 7.9).
        assert!(!policy.expects_host_certificate());
        let client_kex = policy.build_client_kexinit([0x11; 16]);
        let mut server_kex = client_kex.clone();
        server_kex.kex_algorithms = vec![
            SSH_PQ_KEX_PREFERRED.to_owned(),
            SSH_STRICT_KEX_SERVER_EXT.to_owned(),
        ];
        let exchange_hash = b"test-exchange-hash-H-bytes-32len".to_vec();
        let exchange_hash_digest = try_sha512(&exchange_hash)?;
        let valid_host_sig = encode_ssh_signature_blob("ssh-ed25519", b"valid-exchange-hash-sig")?;
        let host_sig_verifier = MatchingHostSigVerifier {
            expected_key: host_blob.clone(),
            expected_alg: "ssh-ed25519",
            expected_sig: valid_host_sig.clone(),
        };

        // Direct unit checks on VerifiedExchangeHashSignature::verify boundary validation.
        let sample_raw_sig = UnverifiedExchangeHashSignature {
            signature_algorithm: "ssh-ed25519".to_owned(),
            exchange_hash: exchange_hash.clone(),
            signature_bytes: valid_host_sig.clone(),
        };
        assert_eq!(
            VerifiedExchangeHashSignature::verify(&[], &sample_raw_sig, &host_sig_verifier),
            Err(SshError::HostKeyMismatch)
        );
        let mut empty_h = sample_raw_sig.clone();
        empty_h.exchange_hash = Vec::new();
        assert!(matches!(
            VerifiedExchangeHashSignature::verify(&host_blob, &empty_h, &host_sig_verifier),
            Err(SshError::Wire(_))
        ));
        let mut huge_h = sample_raw_sig.clone();
        huge_h.exchange_hash = vec![0x11; MAX_EXCHANGE_HASH_BYTES + 1];
        assert!(matches!(
            VerifiedExchangeHashSignature::verify(&host_blob, &huge_h, &host_sig_verifier),
            Err(SshError::Wire(_))
        ));
        let mut max_h = sample_raw_sig.clone();
        max_h.exchange_hash = vec![0x11; MAX_EXCHANGE_HASH_BYTES];
        assert!(
            VerifiedExchangeHashSignature::verify(&host_blob, &max_h, &host_sig_verifier).is_ok()
        );
        let mut empty_sig = sample_raw_sig.clone();
        empty_sig.signature_bytes = Vec::new();
        assert!(matches!(
            VerifiedExchangeHashSignature::verify(&host_blob, &empty_sig, &host_sig_verifier),
            Err(SshError::Wire(_))
        ));
        let mut huge_sig = sample_raw_sig.clone();
        huge_sig.signature_bytes = vec![0x22; MAX_EXCHANGE_HASH_SIGNATURE_BYTES + 1];
        assert!(matches!(
            VerifiedExchangeHashSignature::verify(&host_blob, &huge_sig, &host_sig_verifier),
            Err(SshError::Wire(_))
        ));
        let mut embedded_mismatch = sample_raw_sig.clone();
        embedded_mismatch.signature_bytes =
            encode_ssh_signature_blob("rsa-sha2-512", b"mismatched-alg")?;
        assert_eq!(
            VerifiedExchangeHashSignature::verify(
                &host_blob,
                &embedded_mismatch,
                &host_sig_verifier,
            ),
            Err(SshError::HostKeyMismatch)
        );
        let mut raw_non_wire_sig = sample_raw_sig.clone();
        raw_non_wire_sig.signature_bytes = b"not-an-ssh-signature-blob".to_vec();
        assert!(matches!(
            VerifiedExchangeHashSignature::verify(
                &host_blob,
                &raw_non_wire_sig,
                &host_sig_verifier,
            ),
            Err(SshError::Wire(_))
        ));
        assert_eq!(MAX_EXCHANGE_HASH_SIGNATURE_BYTES, 4_096);
        let max_sig_payload = vec![0x22; MAX_EXCHANGE_HASH_SIGNATURE_BYTES - (4 + 11 + 4)];
        let max_sig_bytes = encode_ssh_signature_blob("ssh-ed25519", &max_sig_payload)?;
        assert_eq!(max_sig_bytes.len(), MAX_EXCHANGE_HASH_SIGNATURE_BYTES);
        let max_sig_verifier = MatchingHostSigVerifier {
            expected_key: host_blob.clone(),
            expected_alg: "ssh-ed25519",
            expected_sig: max_sig_bytes.clone(),
        };
        let mut max_sig = sample_raw_sig.clone();
        max_sig.signature_bytes = max_sig_bytes;
        assert!(
            VerifiedExchangeHashSignature::verify(&host_blob, &max_sig, &max_sig_verifier).is_ok()
        );

        // SshSessionId::from_raw boundaries and accessors.
        assert!(matches!(
            SshSessionId::from_raw(Vec::new()),
            Err(SshError::Wire(_))
        ));
        assert!(matches!(
            SshSessionId::from_raw(vec![0xAB; MAX_EXCHANGE_HASH_BYTES + 1]),
            Err(SshError::Wire(_))
        ));
        let sid_1 = SshSessionId::from_raw(vec![0x42])?;
        assert_eq!(sid_1.as_bytes(), &[0x42]);
        assert_eq!(sid_1.sha512(), try_sha512(&[0x42])?);
        let sid_max = SshSessionId::from_raw(vec![0xCD; MAX_EXCHANGE_HASH_BYTES])?;
        assert_eq!(sid_max.as_bytes().len(), MAX_EXCHANGE_HASH_BYTES);
        assert_eq!(
            sid_max.sha512(),
            try_sha512(&[0xCD; MAX_EXCHANGE_HASH_BYTES])?
        );

        // OpenSSH PROTOCOL.u2f SK signature framing (`sk-ssh-ed25519@openssh.com` and
        // `sk-ecdsa-sha2-nistp256@openssh.com`) parses `flags`/`counter` into `sk_metadata()`
        // (including `flags == 0x00` for unattended `no-touch-required` host keys) and forwards
        // the full raw signature blob (including the 5-byte trailer) to the verifier.
        for (sk_alg, sk_meta, expected_up, expected_uv) in [
            (
                "sk-ssh-ed25519@openssh.com",
                SshSkSignatureMetadata {
                    flags: 0x00,
                    counter: 3,
                },
                false,
                false,
            ),
            (
                "sk-ssh-ed25519@openssh.com",
                SshSkSignatureMetadata {
                    flags: 0x01,
                    counter: 7,
                },
                true,
                false,
            ),
            (
                "sk-ecdsa-sha2-nistp256@openssh.com",
                SshSkSignatureMetadata {
                    flags: 0x05,
                    counter: 0x0102_0304,
                },
                true,
                true,
            ),
        ] {
            let sk_sig_bytes = encode_ssh_sk_signature_blob(sk_alg, b"sk-raw-payload", sk_meta)?;
            let sk_verifier = MatchingHostSigVerifier {
                expected_key: host_blob.clone(),
                expected_alg: sk_alg,
                expected_sig: sk_sig_bytes.clone(),
            };
            let sk_raw = UnverifiedExchangeHashSignature {
                signature_algorithm: sk_alg.to_owned(),
                exchange_hash: exchange_hash.clone(),
                signature_bytes: sk_sig_bytes,
            };
            let verified_sk =
                VerifiedExchangeHashSignature::verify(&host_blob, &sk_raw, &sk_verifier)?;
            assert_eq!(verified_sk.signature_algorithm(), sk_alg);
            assert_eq!(verified_sk.sk_metadata(), Some(sk_meta));
            assert_eq!(
                verified_sk.sk_metadata().map(|m| m.user_presence()),
                Some(expected_up)
            );
            assert_eq!(
                verified_sk.sk_metadata().map(|m| m.user_verification()),
                Some(expected_uv)
            );
            assert_eq!(verified_sk.exchange_hash(), exchange_hash.as_slice());
            assert_eq!(
                verified_sk.session_id().as_bytes(),
                exchange_hash.as_slice()
            );
            assert_eq!(verified_sk.exchange_hash_sha512(), exchange_hash_digest);
        }

        // A deployment-strict SK backend enforcing user-presence rejects `flags == 0x00`
        // (`no-touch-required`) while accepting `flags == 0x01`.
        struct RequireUserPresenceSkVerifier;
        impl SshHostSignatureVerifier for RequireUserPresenceSkVerifier {
            fn verify_exchange_hash_signature(
                &self,
                _: &[u8],
                _: &str,
                _: &[u8],
                signature_bytes: &[u8],
            ) -> Result<(), SshError> {
                let parsed =
                    parse_ssh_signature_blob(signature_bytes, MAX_EXCHANGE_HASH_SIGNATURE_BYTES)?;
                if parsed.sk_metadata.is_some_and(|m| m.user_presence()) {
                    Ok(())
                } else {
                    Err(SshError::HostKeyMismatch)
                }
            }
        }
        let no_touch_raw = UnverifiedExchangeHashSignature {
            signature_algorithm: "sk-ssh-ed25519@openssh.com".to_owned(),
            exchange_hash: exchange_hash.clone(),
            signature_bytes: encode_ssh_sk_signature_blob(
                "sk-ssh-ed25519@openssh.com",
                b"sk-raw-payload",
                SshSkSignatureMetadata {
                    flags: 0x00,
                    counter: 1,
                },
            )?,
        };
        assert_eq!(
            VerifiedExchangeHashSignature::verify(
                &host_blob,
                &no_touch_raw,
                &RequireUserPresenceSkVerifier,
            ),
            Err(SshError::HostKeyMismatch)
        );
        let touch_raw = UnverifiedExchangeHashSignature {
            signature_algorithm: "sk-ssh-ed25519@openssh.com".to_owned(),
            exchange_hash: exchange_hash.clone(),
            signature_bytes: encode_ssh_sk_signature_blob(
                "sk-ssh-ed25519@openssh.com",
                b"sk-raw-payload",
                SshSkSignatureMetadata {
                    flags: 0x01,
                    counter: 2,
                },
            )?,
        };
        assert!(
            VerifiedExchangeHashSignature::verify(
                &host_blob,
                &touch_raw,
                &RequireUserPresenceSkVerifier,
            )
            .is_ok()
        );

        let base_obs = SshTransportObservation {
            server_banner: "SSH-2.0-OpenSSH_for_Windows_7.9".to_owned(),
            client_kexinit: client_kex,
            server_kexinit: server_kex,
            strict_kex_enforced: true,
            observed_ssh_kex: SSH_PQ_KEX_PREFERRED.to_owned(),
            presented_host_key_blob: Some(host_blob.clone()),
            exchange_hash_signature: Some(sample_raw_sig),
            session_id_sha512: exchange_hash_digest,
        };
        let verified_win = VerifiedSshHandshake::verify(
            &base_obs,
            &policy,
            AdapterPlatform::WindowsOpenSsh,
            1_700_000_100,
            &NoopCaVerifier,
            &host_sig_verifier,
        )?;
        assert_eq!(
            verified_win.banner().as_str(),
            "SSH-2.0-OpenSSH_for_Windows_7.9"
        );
        assert_eq!(verified_win.observed_ssh_kex(), SSH_PQ_KEX_PREFERRED);
        assert_eq!(verified_win.verified_host_identity(), host_pin);
        assert!(verified_win.negotiated_legacy_algorithms().is_empty());
        assert_eq!(verified_win.session_id_sha512(), exchange_hash_digest);
        assert_eq!(
            verified_win.session_id().as_bytes(),
            exchange_hash.as_slice()
        );
        assert_eq!(verified_win.session_id().sha512(), exchange_hash_digest);
        assert_eq!(
            verified_win.exchange_hash_signature().signature_algorithm(),
            "ssh-ed25519"
        );
        assert_eq!(
            verified_win
                .exchange_hash_signature()
                .signer_public_key_blob(),
            host_blob.as_slice()
        );
        assert_eq!(
            verified_win.exchange_hash_signature().exchange_hash(),
            exchange_hash.as_slice()
        );
        assert_eq!(
            verified_win
                .exchange_hash_signature()
                .exchange_hash_sha512(),
            exchange_hash_digest
        );
        assert_eq!(verified_win.exchange_hash_signature().sk_metadata(), None);
        assert_eq!(verified_win.host_cert_expiry_cap_unix(), None);
        assert_eq!(verified_win.revalidate_host_cert_at(1_700_000_100), Ok(()));
        let props = verified_win.to_negotiated_properties(&endpoint);
        assert_eq!(props.host_endpoint, "linux01.example:22");

        // Negotiated legacy algorithms are surfaced verbatim through `negotiated_legacy_algorithms()`.
        let mut legacy_obs = base_obs.clone();
        legacy_obs.client_kexinit = ok_leg_policy.build_client_kexinit([0x11; 16]);
        legacy_obs.server_kexinit.encryption_c2s = vec!["aes128-ctr".to_owned()];
        legacy_obs.server_kexinit.encryption_s2c = vec!["aes128-ctr".to_owned()];
        let verified_legacy = VerifiedSshHandshake::verify(
            &legacy_obs,
            &ok_leg_policy,
            AdapterPlatform::Unix,
            1_700_000_100,
            &NoopCaVerifier,
            &host_sig_verifier,
        )?;
        assert_eq!(
            verified_legacy.negotiated_legacy_algorithms(),
            &["aes128-ctr".to_owned()]
        );

        // sntrup761x25519-sha512 is unconditionally refused on live handshakes.
        let mut sntrup_obs = base_obs.clone();
        sntrup_obs.observed_ssh_kex = SSH_PQ_KEX_LATTICE_ONLY.to_owned();
        assert_eq!(
            VerifiedSshHandshake::verify(
                &sntrup_obs,
                &policy,
                AdapterPlatform::Unix,
                1_700_000_100,
                &NoopCaVerifier,
                &host_sig_verifier,
            ),
            Err(SshError::TransportFloorRefused(
                "sntrup761x25519-sha512 is unconditionally refused on live SSH handshakes",
            ))
        );

        // Strict-KEX enforcement disabled rejected.
        let mut no_strict_flag = base_obs.clone();
        no_strict_flag.strict_kex_enforced = false;
        assert!(matches!(
            VerifiedSshHandshake::verify(
                &no_strict_flag,
                &policy,
                AdapterPlatform::Unix,
                1_700_000_100,
                &NoopCaVerifier,
                &host_sig_verifier,
            ),
            Err(SshError::Wire(_))
        ));

        // Client KEXINIT deviating from policy rejected.
        let mut drifted_client = base_obs.clone();
        drifted_client
            .client_kexinit
            .kex_algorithms
            .push("curve25519-sha256".to_owned());
        assert!(matches!(
            VerifiedSshHandshake::verify(
                &drifted_client,
                &policy,
                AdapterPlatform::Unix,
                1_700_000_100,
                &NoopCaVerifier,
                &host_sig_verifier,
            ),
            Err(SshError::TransportFloorRefused(_))
        ));

        // Missing or mismatched exchange-hash signature rejected.
        let mut missing_sig = base_obs.clone();
        missing_sig.exchange_hash_signature = None;
        assert!(matches!(
            VerifiedSshHandshake::verify(
                &missing_sig,
                &policy,
                AdapterPlatform::Unix,
                1_700_000_100,
                &NoopCaVerifier,
                &host_sig_verifier,
            ),
            Err(SshError::Wire(_))
        ));

        let mut bad_sig_bytes = base_obs.clone();
        bad_sig_bytes.exchange_hash_signature = Some(UnverifiedExchangeHashSignature {
            signature_algorithm: "ssh-ed25519".to_owned(),
            exchange_hash: exchange_hash.clone(),
            signature_bytes: encode_ssh_signature_blob("ssh-ed25519", b"forged-signature")?,
        });
        assert_eq!(
            VerifiedSshHandshake::verify(
                &bad_sig_bytes,
                &policy,
                AdapterPlatform::Unix,
                1_700_000_100,
                &NoopCaVerifier,
                &host_sig_verifier,
            ),
            Err(SshError::HostKeyMismatch)
        );

        // Exchange hash length mismatch for negotiated SHA-256 KEX rejected.
        let mut wrong_hash_len = base_obs.clone();
        let short_hash = vec![0xAA; 48];
        wrong_hash_len.session_id_sha512 = try_sha512(&short_hash)?;
        wrong_hash_len.exchange_hash_signature = Some(UnverifiedExchangeHashSignature {
            signature_algorithm: "ssh-ed25519".to_owned(),
            exchange_hash: short_hash,
            signature_bytes: valid_host_sig.clone(),
        });
        assert!(matches!(
            VerifiedSshHandshake::verify(
                &wrong_hash_len,
                &policy,
                AdapterPlatform::Unix,
                1_700_000_100,
                &NoopCaVerifier,
                &host_sig_verifier,
            ),
            Err(SshError::Wire(_))
        ));

        let mut wrong_sig_alg = base_obs.clone();
        wrong_sig_alg.exchange_hash_signature = Some(UnverifiedExchangeHashSignature {
            signature_algorithm: "rsa-sha2-512".to_owned(),
            exchange_hash: exchange_hash.clone(),
            signature_bytes: valid_host_sig.clone(),
        });
        assert_eq!(
            VerifiedSshHandshake::verify(
                &wrong_sig_alg,
                &policy,
                AdapterPlatform::Unix,
                1_700_000_100,
                &NoopCaVerifier,
                &host_sig_verifier,
            ),
            Err(SshError::HostKeyMismatch)
        );

        // session_id_sha512 mismatch against SHA-512(exchange_hash) rejected.
        let mut mismatched_session_id = base_obs.clone();
        mismatched_session_id.session_id_sha512 = Sha512Digest::from_bytes([0x44; 64]);
        assert!(matches!(
            VerifiedSshHandshake::verify(
                &mismatched_session_id,
                &policy,
                AdapterPlatform::Unix,
                1_700_000_100,
                &NoopCaVerifier,
                &host_sig_verifier,
            ),
            Err(SshError::Wire(_))
        ));

        // Verify host key & signature binding matrix covers every SSH_HOST_KEY_BINDINGS entry
        // (including RSA SHA-2 mapping) and rejects SHA-1 / mode mismatches with distinct errors.
        for binding in &crate::wire::SSH_HOST_KEY_BINDINGS {
            assert_eq!(
                verify_host_key_and_signature_binding(
                    binding.is_certificate,
                    binding.negotiated_algorithm,
                    binding.wire_key_type,
                    binding.signature_algorithm,
                ),
                Ok(())
            );
        }
        assert!(matches!(
            verify_host_key_and_signature_binding(
                true,
                "rsa-sha2-512-cert-v01@openssh.com",
                "ssh-rsa-cert-v01@openssh.com",
                "ssh-rsa"
            ),
            Err(SshError::HostCertificateInvalid(_))
        ));
        assert_eq!(
            verify_host_key_and_signature_binding(false, "ssh-rsa", "ssh-rsa", "ssh-rsa"),
            Err(SshError::HostKeyMismatch)
        );

        // Windows non-OpenSSH banner rejected.
        let mut non_openssh = base_obs.clone();
        non_openssh.server_banner = "SSH-2.0-Dropbear_2024.85".to_owned();
        assert!(matches!(
            VerifiedSshHandshake::verify(
                &non_openssh,
                &policy,
                AdapterPlatform::WindowsOpenSsh,
                1_700_000_100,
                &NoopCaVerifier,
                &host_sig_verifier,
            ),
            Err(SshError::Validation(_))
        ));

        // Windows OpenSSH < 7.9 rejected.
        let mut old_win = base_obs.clone();
        old_win.server_banner = "SSH-2.0-OpenSSH_for_Windows_7.8".to_owned();
        assert!(matches!(
            VerifiedSshHandshake::verify(
                &old_win,
                &policy,
                AdapterPlatform::WindowsOpenSsh,
                1_700_000_100,
                &NoopCaVerifier,
                &host_sig_verifier,
            ),
            Err(SshError::Validation(_))
        ));

        // All-zero session_id_sha512 rejected.
        let mut zero_sid = base_obs.clone();
        zero_sid.session_id_sha512 = Sha512Digest::from_bytes([0u8; 64]);
        assert!(matches!(
            VerifiedSshHandshake::verify(
                &zero_sid,
                &policy,
                AdapterPlatform::Unix,
                1_700_000_100,
                &NoopCaVerifier,
                &host_sig_verifier,
            ),
            Err(SshError::Wire(_))
        ));

        // Observed KEX mismatch against negotiated KEX rejected.
        let mut bad_obs_kex = base_obs.clone();
        bad_obs_kex.observed_ssh_kex = "curve25519-sha256".to_owned();
        assert!(matches!(
            VerifiedSshHandshake::verify(
                &bad_obs_kex,
                &policy,
                AdapterPlatform::Unix,
                1_700_000_100,
                &NoopCaVerifier,
                &host_sig_verifier,
            ),
            Err(SshError::TransportFloorRefused(_))
        ));

        // Presented host key differing from policy.host_identity_policy() is rejected.
        let alt_blob = encode_ed25519_public_key_blob(&[0x7C; 32])?;
        let alt_sig_verifier = MatchingHostSigVerifier {
            expected_key: alt_blob.clone(),
            expected_alg: "ssh-ed25519",
            expected_sig: valid_host_sig,
        };
        let mut alt_obs = base_obs;
        alt_obs.presented_host_key_blob = Some(alt_blob);
        assert_eq!(
            VerifiedSshHandshake::verify(
                &alt_obs,
                &policy,
                AdapterPlatform::Unix,
                1_700_000_100,
                &NoopCaVerifier,
                &alt_sig_verifier,
            ),
            Err(SshError::HostKeyMismatch)
        );

        // Host CA handshake reports exact conservative expiry ceiling (`valid_before - uncertainty`)
        // and enforces `revalidate_host_cert_at` across the boundary.
        let ca_key_blob = encode_ed25519_public_key_blob(&[0x55; 32])?;
        let ca_pin = try_sha512(&ca_key_blob)?;
        let subject_pk = [0x44u8; 32];
        let subject_blob = encode_ed25519_public_key_blob(&subject_pk)?;
        let mut nonce_state: u64 = 0x484F_5354_4345_5254;
        let mut host_cert_nonce = Vec::with_capacity(32);
        while host_cert_nonce.len() < 32 {
            nonce_state = nonce_state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = nonce_state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            host_cert_nonce.extend_from_slice(&(z ^ (z >> 31)).to_le_bytes());
        }
        let valid_ca_sig = encode_ssh_signature_blob("ssh-ed25519", b"valid-ca-sig")?;
        let host_cert_blob = crate::host_identity::OpenSshCertificate::encode_ed25519_cert_v01(
            &host_cert_nonce,
            &subject_pk,
            7,
            crate::host_identity::OPENSSH_CERT_TYPE_HOST,
            "linux01-cert",
            &["linux01.example"],
            1_700_000_000,
            1_700_003_600,
            &[],
            &[],
            &ca_key_blob,
            &valid_ca_sig,
        )?;
        let ca_host_policy = SshHostIdentityPolicy::PinnedHostCa(SshHostCaPolicy {
            ca_key_sha512: ca_pin,
            expected_principal: "linux01.example".to_owned(),
            principal_binding: SshHostPrincipalBinding::MatchEndpoint,
            max_cert_validity_secs: 3_600,
            clock_uncertainty_secs: 30,
            revocations: SshHostCaRevocations::default(),
        });
        let ca_profile = ConnectorProfile::new(
            tenant.clone(),
            "prof-ssh-ca-01".to_owned(),
            "host-linux-01".to_owned(),
            ConnectorTransport::Ssh,
            ConnectorCryptoFloor::SshHybridPqKexOrAuthorizedException,
            "linux01.example:22".to_owned(),
            Some(ca_pin),
            None,
            None,
            2,
            1,
        )?;
        let ca_appraisal = appraise_transport_floor(
            &ca_profile,
            &TransportAppraisalInput {
                tls_version: None,
                tls_named_group: None,
                ssh_kex_algorithm: Some(SSH_PQ_KEX_PREFERRED.to_owned()),
                presented_host_identity: Some(ca_pin),
            },
            &ctx,
        )?;
        let ca_transport_policy =
            SshTransportPolicy::from_appraisal(&endpoint, &ca_appraisal, &ca_host_policy)?;
        let ca_client_kex = ca_transport_policy.build_client_kexinit([0x21; 16]);
        let ca_server_kex = SshKexInit {
            cookie: [0x22; 16],
            kex_algorithms: vec![
                SSH_PQ_KEX_PREFERRED.to_owned(),
                SSH_STRICT_KEX_SERVER_EXT.to_owned(),
            ],
            server_host_key_algorithms: vec!["ssh-ed25519-cert-v01@openssh.com".to_owned()],
            encryption_c2s: vec!["chacha20-poly1305@openssh.com".to_owned()],
            encryption_s2c: vec!["chacha20-poly1305@openssh.com".to_owned()],
            mac_c2s: vec!["hmac-sha2-512-etm@openssh.com".to_owned()],
            mac_s2c: vec!["hmac-sha2-512-etm@openssh.com".to_owned()],
            compression_c2s: vec!["none".to_owned()],
            compression_s2c: vec!["none".to_owned()],
            languages_c2s: Vec::new(),
            languages_s2c: Vec::new(),
            first_kex_packet_follows: false,
        };
        let ca_exchange_hash = b"ca-handshake-exchange-hash-32byt".to_vec();
        let ca_exchange_hash_digest = try_sha512(&ca_exchange_hash)?;
        let ca_host_sig = encode_ssh_signature_blob("ssh-ed25519", b"valid-host-sig")?;
        let ca_sig_verifier = MatchingHostSigVerifier {
            expected_key: subject_blob,
            expected_alg: "ssh-ed25519",
            expected_sig: ca_host_sig.clone(),
        };
        let ca_obs = SshTransportObservation {
            server_banner: "SSH-2.0-OpenSSH_10.0".to_owned(),
            client_kexinit: ca_client_kex,
            server_kexinit: ca_server_kex,
            strict_kex_enforced: true,
            observed_ssh_kex: SSH_PQ_KEX_PREFERRED.to_owned(),
            presented_host_key_blob: Some(host_cert_blob),
            exchange_hash_signature: Some(UnverifiedExchangeHashSignature {
                signature_algorithm: "ssh-ed25519".to_owned(),
                exchange_hash: ca_exchange_hash,
                signature_bytes: ca_host_sig,
            }),
            session_id_sha512: ca_exchange_hash_digest,
        };
        let verified_ca = VerifiedSshHandshake::verify(
            &ca_obs,
            &ca_transport_policy,
            AdapterPlatform::Unix,
            1_700_000_100,
            &NoopCaVerifier,
            &ca_sig_verifier,
        )?;
        assert_eq!(verified_ca.host_cert_expiry_cap_unix(), Some(1_700_003_570));
        assert_eq!(verified_ca.revalidate_host_cert_at(1_700_003_569), Ok(()));
        assert!(verified_ca.revalidate_host_cert_at(1_700_003_570).is_err());

        Ok(())
    }
}
