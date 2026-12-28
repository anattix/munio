//! SSH transport policy bound to [`VerifiedTransportAppraisal`], endpoint parsing, non-secret
//! `SSH_MSG_KEXINIT` capability probing, live handshake re-verification, and pluggable
//! [`SshTransport`] boundary.

use munio_contracts::digest::Sha512Digest;
use munio_execution::{
    ConnectorTransport, NegotiatedTransportProperties, SSH_PQ_KEX_LATTICE_ONLY,
    SSH_PQ_KEX_PREFERRED, TransportAppraisalInput, VerifiedTransportAppraisal,
};

use crate::adapter::{AdapterPlatform, MIN_WINDOWS_OPENSSH_VERSION};
use crate::auth::{SshAuthMechanism, SshAuthToken};
use crate::channel::{ChannelLimits, ChannelOutput};
use crate::error::SshError;
use crate::host_identity::{SshHostCaVerifier, SshHostIdentityPolicy, verify_host_identity};
use crate::wire::{
    ADMITTED_SSH_AEAD_CIPHERS, ADMITTED_SSH_HOST_KEY_ALGORITHMS, ADMITTED_SSH_MAC_ALGORITHMS,
    ADMITTED_SSH_NON_AEAD_CIPHERS, DEFAULT_OFFERED_SSH_KEX, SshBanner, SshKexInit,
    negotiate_kexinit,
};

/// Standard SSH listener port (`22`).
pub const DEFAULT_SSH_PORT: u16 = 22;

/// Validated SSH target authority (`host` or `host:port` or `[ipv6]:port`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SshEndpoint {
    raw_authority: String,
    host: String,
    port: u16,
}

impl SshEndpoint {
    /// Parse a canonical `host[:port]` or `[ipv6][:port]` SSH endpoint.
    ///
    /// Rejects URI schemes, embedded userinfo (`@`), paths/queries, whitespace, control bytes,
    /// and port `0`. Defaults to port `22` when omitted.
    ///
    /// # Errors
    ///
    /// Returns [`SshError::Validation`] if the authority is malformed.
    pub fn parse(raw: &str) -> Result<Self, SshError> {
        if raw.is_empty() || raw.len() > 256 {
            return Err(SshError::Validation(
                "ssh endpoint authority must be 1..=256 ASCII bytes",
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

        let (host, port) = if let Some(rest) = raw.strip_prefix('[') {
            let (ipv6, tail) = rest.split_once(']').ok_or(SshError::Validation(
                "unclosed IPv6 bracket in ssh endpoint",
            ))?;
            if ipv6.is_empty() || !ipv6.contains(':') {
                return Err(SshError::Validation("invalid IPv6 literal in ssh endpoint"));
            }
            let port = if tail.is_empty() {
                DEFAULT_SSH_PORT
            } else {
                let port_str = tail.strip_prefix(':').ok_or(SshError::Validation(
                    "invalid port separator after IPv6 host",
                ))?;
                parse_nonzero_port(port_str)?
            };
            (ipv6.to_owned(), port)
        } else if let Some((h, port_str)) = raw.rsplit_once(':') {
            if h.contains(':') {
                return Err(SshError::Validation(
                    "unbracketed IPv6 literal is not permitted in ssh endpoint",
                ));
            }
            validate_hostname(h)?;
            let port = parse_nonzero_port(port_str)?;
            (h.to_owned(), port)
        } else {
            validate_hostname(raw)?;
            (raw.to_owned(), DEFAULT_SSH_PORT)
        };

        Ok(Self {
            raw_authority: raw.to_owned(),
            host,
            port,
        })
    }

    /// Original canonical `host[:port]` authority string matching `ConnectorProfile::host_endpoint`.
    #[must_use]
    pub fn authority(&self) -> &str {
        &self.raw_authority
    }

    /// Parsed hostname or IPv6 address (without brackets).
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

fn validate_hostname(host: &str) -> Result<(), SshError> {
    if host.is_empty()
        || host.starts_with('.')
        || host.ends_with('.')
        || host.starts_with('-')
        || host.ends_with('-')
        || host.contains("..")
        || host.contains('[')
        || host.contains(']')
    {
        return Err(SshError::Validation("invalid ssh hostname"));
    }
    Ok(())
}

fn parse_nonzero_port(port_str: &str) -> Result<u16, SshError> {
    let port: u16 = port_str
        .parse()
        .map_err(|_| SshError::Validation("invalid ssh port"))?;
    if port == 0 {
        return Err(SshError::Validation("ssh port must be >= 1"));
    }
    Ok(port)
}

/// Non-secret `SSH_MSG_KEXINIT` capability probe result (no credentials exchanged; cannot start
/// execution).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshKexProbeResult {
    /// Validated peer `SSH-2.0` identification banner.
    pub server_banner: SshBanner,
    /// Parsed peer `SSH_MSG_KEXINIT` algorithm offers.
    pub server_kexinit: SshKexInit,
    /// Best KEX offered by the peer from Munio's preference order, if any.
    pub preferred_offered_kex: Option<String>,
    /// Optional host key or Host CA identity digest observed during probing (never trusted
    /// without zero-TOFU verification).
    pub presented_host_identity: Option<Sha512Digest>,
}

impl SshKexProbeResult {
    /// Build a [`TransportAppraisalInput`] for centralized floor checking in
    /// `munio_execution::appraise_transport_floor` prior to credential acquisition.
    #[must_use]
    pub fn to_appraisal_input(&self) -> TransportAppraisalInput {
        TransportAppraisalInput {
            tls_version: None,
            tls_named_group: None,
            ssh_kex_algorithm: self.preferred_offered_kex.clone(),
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
        let preferred_offered_kex = select_probe_kex(&server_kexinit.kex_algorithms);
        Ok(Self {
            server_banner,
            server_kexinit,
            preferred_offered_kex,
            presented_host_identity,
        })
    }
}

fn select_probe_kex(server_kex: &[String]) -> Option<String> {
    // Prefer RFC 10042 hybrid-PQ KEX, then sntrup (which execution labels lattice-only PQ), then
    // the peer's first offered classical KEX so centralized floor appraisal can report exact
    // refusal or evaluate an authorized AgentlessTransportException.
    if server_kex.iter().any(|k| k == SSH_PQ_KEX_PREFERRED) {
        return Some(SSH_PQ_KEX_PREFERRED.to_owned());
    }
    if server_kex.iter().any(|k| k == SSH_PQ_KEX_LATTICE_ONLY) {
        return Some(SSH_PQ_KEX_LATTICE_ONLY.to_owned());
    }
    server_kex.first().cloned()
}

/// Transport policy derived strictly from a verified [`VerifiedTransportAppraisal`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshTransportPolicy {
    endpoint: SshEndpoint,
    offered_kex: Vec<&'static str>,
    admitted_kex: Vec<&'static str>,
    legacy_non_kex_allowlist: Vec<String>,
    pinned_host_identity: Sha512Digest,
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
    /// [`SshError::UnknownHostIdentity`], or [`SshError::HostKeyMismatch`].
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
        if appraisal.host_endpoint() != endpoint.authority() {
            return Err(SshError::Validation(
                "ssh VerifiedTransportAppraisal endpoint does not match connector endpoint",
            ));
        }
        let Some(appraisal_pin) = appraisal.pinned_host_identity() else {
            return Err(SshError::UnknownHostIdentity);
        };
        if appraisal_pin != host_identity_policy.appraisal_identity_digest() {
            return Err(SshError::HostKeyMismatch);
        }
        let admitted_kex = appraisal.admitted_ssh_kex().to_vec();
        let offered_kex = derive_offered_kex(&admitted_kex, appraisal.exception_applied())?;

        Ok(Self {
            endpoint: endpoint.clone(),
            offered_kex,
            admitted_kex,
            legacy_non_kex_allowlist: appraisal.legacy_algorithm_allowlist().to_vec(),
            pinned_host_identity: appraisal_pin,
            exception_applied: appraisal.exception_applied(),
        })
    }

    /// Target SSH endpoint.
    #[must_use]
    pub const fn endpoint(&self) -> &SshEndpoint {
        &self.endpoint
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

    /// Returns `true` if a quorum-verified transport downgrade exception is active.
    #[must_use]
    pub const fn exception_applied(&self) -> bool {
        self.exception_applied
    }

    /// Build the exact client `SSH_MSG_KEXINIT` packet corresponding to this policy.
    #[must_use]
    pub fn build_client_kexinit(&self, cookie: [u8; 16]) -> SshKexInit {
        build_kexinit_for_policy(&self.offered_kex, &self.legacy_non_kex_allowlist, cookie)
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
    cookie: [u8; 16],
) -> SshKexInit {
    let mut host_keys: Vec<String> = ADMITTED_SSH_HOST_KEY_ALGORITHMS
        .iter()
        .map(|&s| s.to_owned())
        .collect();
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
        if !host_keys.contains(legacy) {
            host_keys.push(legacy.clone());
        }
        if !ciphers.contains(legacy) {
            ciphers.push(legacy.clone());
        }
        if !macs.contains(legacy) {
            macs.push(legacy.clone());
        }
    }

    SshKexInit {
        cookie,
        kex_algorithms: offered_kex.iter().map(|&s| s.to_owned()).collect(),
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

/// Concrete live SSH handshake properties reported by an [`SshTransport`] immediately after key
/// exchange and **before** any client authentication occurs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshTransportObservation {
    /// Raw peer `SSH-2.0` identification banner line.
    pub server_banner: String,
    /// Client `SSH_MSG_KEXINIT` sent on the wire.
    pub client_kexinit: SshKexInit,
    /// Server `SSH_MSG_KEXINIT` received from the wire.
    pub server_kexinit: SshKexInit,
    /// Actual negotiated KEX algorithm reported by the transport (`observed_ssh_kex`).
    pub observed_ssh_kex: String,
    /// Raw SSH host public-key or OpenSSH host-certificate wire blob presented by the peer.
    pub presented_host_key_blob: Option<Vec<u8>>,
    /// SHA-512 hash of the negotiated SSH exchange hash (`session_id`), used to bind client
    /// authentication tokens to the live session.
    pub session_id_sha512: Sha512Digest,
}

/// Verified post-handshake transport summary bound to an active SSH session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedSshHandshake {
    /// Validated peer `SSH-2.0` banner.
    pub banner: SshBanner,
    /// Actual observed and verified KEX algorithm.
    pub observed_ssh_kex: String,
    /// `true` iff `observed_ssh_kex == "sntrup761x25519-sha512"`.
    pub lattice_only_pq: bool,
    /// Verified host identity SHA-512 digest matching `VerifiedTransportAppraisal`.
    pub verified_host_identity: Sha512Digest,
    /// Any non-KEX legacy algorithms negotiated under `legacy_non_kex_allowlist`.
    pub negotiated_legacy_algorithms: Vec<String>,
    /// Verified session identifier digest.
    pub session_id_sha512: Sha512Digest,
}

impl VerifiedSshHandshake {
    /// Validate a live [`SshTransportObservation`] against `policy`, `host_identity_policy`,
    /// `platform`, and `ca_verifier` **before** any credential acquisition or transmission.
    ///
    /// # Errors
    ///
    /// Returns [`SshError::Wire`], [`SshError::TransportFloorRefused`],
    /// [`SshError::LegacyMechanismRefused`], [`SshError::UnknownHostIdentity`],
    /// [`SshError::HostKeyMismatch`], [`SshError::HostCertificateInvalid`], or
    /// [`SshError::Validation`].
    pub fn verify<V: SshHostCaVerifier>(
        obs: &SshTransportObservation,
        policy: &SshTransportPolicy,
        host_identity_policy: &SshHostIdentityPolicy,
        platform: AdapterPlatform,
        now_unix: u64,
        ca_verifier: &V,
    ) -> Result<Self, SshError> {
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

        let verified_host_identity = verify_host_identity(
            host_identity_policy,
            obs.presented_host_key_blob.as_deref(),
            now_unix,
            ca_verifier,
        )?;
        if verified_host_identity != policy.pinned_host_identity() {
            return Err(SshError::HostKeyMismatch);
        }

        Ok(Self {
            banner,
            observed_ssh_kex: obs.observed_ssh_kex.clone(),
            lattice_only_pq: negotiated.lattice_only_pq,
            verified_host_identity,
            negotiated_legacy_algorithms: negotiated.legacy_algorithms_used,
            session_id_sha512: obs.session_id_sha512,
        })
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

    /// Perform a non-secret `SSH_MSG_KEXINIT` capability probe against `endpoint` (zero
    /// credentials transmitted).
    ///
    /// # Errors
    ///
    /// Returns [`SshError::Transport`] or [`SshError::Wire`].
    fn probe_kexinit(&mut self, endpoint: &SshEndpoint) -> Result<SshKexProbeResult, SshError>;

    /// Establish TCP + SSH-2.0 banner + KEX handshake using `policy` and return the unauthenticated
    /// connection alongside its live [`SshTransportObservation`].
    ///
    /// # Errors
    ///
    /// Returns [`SshError::Transport`], [`SshError::Wire`], or [`SshError::TransportFloorRefused`].
    fn connect(
        &mut self,
        policy: &SshTransportPolicy,
    ) -> Result<(Self::Connection, SshTransportObservation), SshError>;

    /// Authenticate `conn` using validated `mechanism` and session-bound `token` (called strictly
    /// AFTER [`VerifiedSshHandshake::verify`] succeeds).
    ///
    /// # Errors
    ///
    /// Returns [`SshError::AuthFailed`] or [`SshError::Transport`].
    fn authenticate(
        &mut self,
        conn: &mut Self::Connection,
        mechanism: &SshAuthMechanism,
        token: &SshAuthToken,
    ) -> Result<(), SshError>;

    /// Execute the fixed non-interpolated command string `exec_command` on an RFC 4254 exec
    /// channel, transmitting `stdin_bytes` followed by EOF and collecting bounded output.
    ///
    /// Mid-flight transport drop MUST return [`SshError::ConnectionLost`].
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
        if let Ok(e) = e1 {
            assert_eq!(e.authority(), "linux01.example");
            assert_eq!(e.host(), "linux01.example");
            assert_eq!(e.port(), DEFAULT_SSH_PORT);
        }

        let e2 = SshEndpoint::parse("linux01.example:2222");
        assert!(e2.is_ok());
        if let Ok(e) = e2 {
            assert_eq!(e.host(), "linux01.example");
            assert_eq!(e.port(), 2222);
        }

        let e3 = SshEndpoint::parse("[2001:db8::1]");
        assert!(e3.is_ok());
        if let Ok(e) = e3 {
            assert_eq!(e.host(), "2001:db8::1");
            assert_eq!(e.port(), DEFAULT_SSH_PORT);
        }

        let e4 = SshEndpoint::parse("[2001:db8::1]:2200");
        assert!(e4.is_ok());
        if let Ok(e) = e4 {
            assert_eq!(e.host(), "2001:db8::1");
            assert_eq!(e.port(), 2200);
        }

        for bad in [
            "",
            "ssh://host:22",
            "user@host",
            "host/path",
            "host:0",
            "host:notaport",
            "2001:db8::1",
            "[2001:db8::1",
            "[notipv6]:22",
            "[2001:db8::1]bad",
            ".leading",
            "trailing.",
            "-leading",
            "trailing-",
            "a..b",
            "a[b",
            "a]b",
        ] {
            assert!(SshEndpoint::parse(bad).is_err(), "must reject {bad:?}");
        }

        let exact = "a".repeat(256);
        assert!(SshEndpoint::parse(&exact).is_ok());
        assert!(SshEndpoint::parse(&format!("{exact}b")).is_err());
    }

    #[test]
    fn kex_probe_selects_pq_first_then_sntrup_then_classical() {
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
                    p.to_appraisal_input().ssh_kex_algorithm.as_deref(),
                    Some(SSH_PQ_KEX_PREFERRED)
                );
            }
        }

        kex.kex_algorithms = vec![
            "curve25519-sha256".to_owned(),
            SSH_PQ_KEX_LATTICE_ONLY.to_owned(),
        ];
        if let Ok(bytes) = kex.encode() {
            let probe = SshKexProbeResult::from_wire_probe("SSH-2.0-OpenSSH_9.9", &bytes, None);
            assert!(probe.is_ok());
            if let Ok(p) = probe {
                assert_eq!(
                    p.preferred_offered_kex.as_deref(),
                    Some(SSH_PQ_KEX_LATTICE_ONLY)
                );
            }
        }

        kex.kex_algorithms = vec!["curve25519-sha256".to_owned()];
        if let Ok(bytes) = kex.encode() {
            let probe =
                SshKexProbeResult::from_wire_probe("SSH-2.0-OpenSSH_for_Windows_8.1", &bytes, None);
            assert!(probe.is_ok());
            if let Ok(p) = probe {
                assert_eq!(
                    p.preferred_offered_kex.as_deref(),
                    Some("curve25519-sha256")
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

        let kex = build_kexinit_for_policy(
            &[SSH_PQ_KEX_PREFERRED],
            &["ssh-rsa".to_owned(), "ssh-ed25519".to_owned()],
            [0x22; 16],
        );
        assert_eq!(kex.kex_algorithms, vec![SSH_PQ_KEX_PREFERRED.to_owned()]);
        assert!(
            kex.server_host_key_algorithms
                .contains(&"ssh-rsa".to_owned())
        );
        assert_eq!(
            kex.server_host_key_algorithms
                .iter()
                .filter(|s| s.as_str() == "ssh-ed25519")
                .count(),
            1
        );
        assert!(kex.encryption_c2s.contains(&"ssh-rsa".to_owned()));
        assert!(kex.mac_c2s.contains(&"ssh-rsa".to_owned()));
    }

    #[test]
    fn transport_policy_and_handshake_verify_cover_error_paths_and_accessors()
    -> Result<(), Box<dyn std::error::Error>> {
        use munio_approver_verify::subject::ImpactClass;
        use munio_approver_verify::verifier::TrustedEpochFloors;
        use munio_contracts::ids::TenantId;
        use munio_crypto::digest::try_sha512;
        use munio_crypto::registry::CryptoProfile;
        use munio_execution::{
            ConnectorCryptoFloor, ConnectorProfile, TlsVersion, TransportAppraisalContext,
            appraise_transport_floor,
        };

        struct NoopCaVerifier;
        impl SshHostCaVerifier for NoopCaVerifier {
            fn verify_host_cert_signature(
                &self,
                _: &[u8],
                _: &[u8],
                _: &[u8],
            ) -> Result<(), SshError> {
                Ok(())
            }
        }

        let tenant = TenantId::parse("11111111-2222-4333-8444-555555555555")?;
        let host_blob = b"ssh-ed25519-unit-host-key".to_vec();
        let host_pin = try_sha512(&host_blob)?;
        let other_pin = Sha512Digest::from_bytes([0x99; 64]);
        let endpoint = SshEndpoint::parse("linux01.example:22")?;
        let host_policy = SshHostIdentityPolicy::PinnedHostKey {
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
        let wrong_pin_policy = SshHostIdentityPolicy::PinnedHostKey {
            expected_sha512: other_pin,
        };
        assert_eq!(
            SshTransportPolicy::from_appraisal(&endpoint, &ssh_appraisal, &wrong_pin_policy),
            Err(SshError::HostKeyMismatch)
        );

        let policy = SshTransportPolicy::from_appraisal(&endpoint, &ssh_appraisal, &host_policy)?;
        assert_eq!(policy.endpoint(), &endpoint);
        assert_eq!(policy.offered_kex(), &[SSH_PQ_KEX_PREFERRED]);
        assert!(policy.admitted_kex().contains(&SSH_PQ_KEX_PREFERRED));
        assert!(policy.legacy_non_kex_allowlist().is_empty());
        assert_eq!(policy.pinned_host_identity(), host_pin);
        assert!(!policy.exception_applied());

        // Exercise non-empty legacy allowlist and exception_applied == true accessors directly.
        let mut exc_policy = policy.clone();
        exc_policy.legacy_non_kex_allowlist = vec!["ssh-rsa".to_owned()];
        exc_policy.exception_applied = true;
        assert_eq!(
            exc_policy.legacy_non_kex_allowlist(),
            &["ssh-rsa".to_owned()]
        );
        assert!(exc_policy.exception_applied());

        // 3. VerifiedSshHandshake::verify error paths and Windows OpenSSH floor (including exact 7.9).
        let client_kex = policy.build_client_kexinit([0x11; 16]);
        let base_obs = SshTransportObservation {
            server_banner: "SSH-2.0-OpenSSH_for_Windows_7.9".to_owned(),
            client_kexinit: client_kex.clone(),
            server_kexinit: client_kex,
            observed_ssh_kex: SSH_PQ_KEX_PREFERRED.to_owned(),
            presented_host_key_blob: Some(host_blob),
            session_id_sha512: Sha512Digest::from_bytes([0x44; 64]),
        };
        let verified_win = VerifiedSshHandshake::verify(
            &base_obs,
            &policy,
            &host_policy,
            AdapterPlatform::WindowsOpenSsh,
            1_700_000_100,
            &NoopCaVerifier,
        )?;
        assert_eq!(verified_win.observed_ssh_kex, SSH_PQ_KEX_PREFERRED);
        let props = verified_win.to_negotiated_properties(&endpoint);
        assert_eq!(props.host_endpoint, "linux01.example:22");

        // Windows non-OpenSSH banner rejected.
        let mut non_openssh = base_obs.clone();
        non_openssh.server_banner = "SSH-2.0-Dropbear_2024.85".to_owned();
        assert!(matches!(
            VerifiedSshHandshake::verify(
                &non_openssh,
                &policy,
                &host_policy,
                AdapterPlatform::WindowsOpenSsh,
                1_700_000_100,
                &NoopCaVerifier,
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
                &host_policy,
                AdapterPlatform::WindowsOpenSsh,
                1_700_000_100,
                &NoopCaVerifier,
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
                &host_policy,
                AdapterPlatform::Unix,
                1_700_000_100,
                &NoopCaVerifier,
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
                &host_policy,
                AdapterPlatform::Unix,
                1_700_000_100,
                &NoopCaVerifier,
            ),
            Err(SshError::TransportFloorRefused(_))
        ));

        // Verified host identity differs from policy.pinned_host_identity() rejected.
        let alt_blob = b"different-host-key-blob".to_vec();
        let alt_pin = try_sha512(&alt_blob)?;
        let alt_host_policy = SshHostIdentityPolicy::PinnedHostKey {
            expected_sha512: alt_pin,
        };
        let mut alt_obs = base_obs;
        alt_obs.presented_host_key_blob = Some(alt_blob);
        assert_eq!(
            VerifiedSshHandshake::verify(
                &alt_obs,
                &policy,
                &alt_host_policy,
                AdapterPlatform::Unix,
                1_700_000_100,
                &NoopCaVerifier,
            ),
            Err(SshError::HostKeyMismatch)
        );

        Ok(())
    }
}
