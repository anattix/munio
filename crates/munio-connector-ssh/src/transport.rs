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
use crate::host_identity::{
    SshHostCaVerifier, SshHostIdentityPolicy, check_cert_validity_window, verify_host_identity,
};
use crate::wire::{
    ADMITTED_SSH_AEAD_CIPHERS, ADMITTED_SSH_HOST_KEY_ALGORITHMS, ADMITTED_SSH_MAC_ALGORITHMS,
    ADMITTED_SSH_NON_AEAD_CIPHERS, DEFAULT_OFFERED_SSH_KEX, LegacyNonKexCategory,
    SSH_STRICT_KEX_CLIENT_EXT, SshBanner, SshKexInit, classify_legacy_non_kex_algorithm,
    find_host_key_binding, is_kex_signaling_marker, negotiate_kexinit,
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
    // the peer's first offered non-marker classical KEX so centralized floor appraisal can report
    // exact refusal or evaluate an authorized AgentlessTransportException.
    if server_kex.iter().any(|k| k == SSH_PQ_KEX_PREFERRED) {
        return Some(SSH_PQ_KEX_PREFERRED.to_owned());
    }
    if server_kex.iter().any(|k| k == SSH_PQ_KEX_LATTICE_ONLY) {
        return Some(SSH_PQ_KEX_LATTICE_ONLY.to_owned());
    }
    server_kex
        .iter()
        .find(|k| !is_kex_signaling_marker(k))
        .cloned()
}

/// Transport policy derived strictly from a verified [`VerifiedTransportAppraisal`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshTransportPolicy {
    endpoint: SshEndpoint,
    offered_kex: Vec<&'static str>,
    admitted_kex: Vec<&'static str>,
    legacy_non_kex_allowlist: Vec<String>,
    pinned_host_identity: Sha512Digest,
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
        for alg in appraisal.legacy_algorithm_allowlist() {
            if classify_legacy_non_kex_algorithm(alg).is_none() {
                return Err(SshError::LegacyMechanismRefused(
                    "legacy SSH algorithm allowlist contains an unsupported or prohibited algorithm",
                ));
            }
        }

        Ok(Self {
            endpoint: endpoint.clone(),
            offered_kex,
            admitted_kex,
            legacy_non_kex_allowlist: appraisal.legacy_algorithm_allowlist().to_vec(),
            pinned_host_identity: appraisal_pin,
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
    cookie: [u8; 16],
) -> SshKexInit {
    let mut kex_algorithms: Vec<String> = offered_kex.iter().map(|&s| s.to_owned()).collect();
    kex_algorithms.push(SSH_STRICT_KEX_CLIENT_EXT.to_owned());

    let mut host_keys: Vec<String> = ADMITTED_SSH_HOST_KEY_ALGORITHMS
        .iter()
        .filter(|&&s| s.ends_with("-cert-v01@openssh.com") == expect_host_cert)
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
        match classify_legacy_non_kex_algorithm(legacy) {
            Some(LegacyNonKexCategory::HostKeyPlain) if !expect_host_cert => {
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

/// Cryptographically verified SSH exchange-hash (`H`) host signature reported by an
/// [`SshTransport`] backend.
///
/// Binds the server's live proof of possession over exchange hash `H` to the verified pinned host
/// key (under `PinnedHostKey`) or verified OpenSSH host certificate subject key (under
/// `PinnedHostCa`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedExchangeHashSignature {
    /// SSH signature algorithm verified over exchange hash `H` (for example `"ssh-ed25519"` or
    /// `"rsa-sha2-512"`).
    pub signature_algorithm: String,
    /// Public-key wire blob that verified the exchange-hash signature.
    pub signer_public_key_blob: Vec<u8>,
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
    /// Verified host signature over the SSH exchange hash (`H`), binding the peer's live key
    /// possession to `presented_host_key_blob`.
    pub exchange_hash_signature: Option<VerifiedExchangeHashSignature>,
    /// SHA-512 hash of the negotiated SSH exchange hash (`session_id`), used to bind client
    /// authentication tokens to the live session.
    pub session_id_sha512: Sha512Digest,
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
    cert_validity_window: Option<(u64, u64, u64, u64)>,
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
            host_identity_policy,
            obs.presented_host_key_blob.as_deref(),
            now_unix,
            ca_verifier,
        )?;
        if verified_host.appraisal_digest != policy.pinned_host_identity() {
            return Err(SshError::HostKeyMismatch);
        }

        let Some(sig) = obs.exchange_hash_signature.as_ref() else {
            return Err(SshError::Wire(
                "ssh handshake missing verified exchange-hash host signature",
            ));
        };
        if sig.signer_public_key_blob.is_empty()
            || sig.signer_public_key_blob != verified_host.exchange_hash_signer_blob
        {
            return Err(SshError::HostKeyMismatch);
        }
        verify_host_key_and_signature_binding(
            policy.expects_host_certificate(),
            &negotiated.server_host_key,
            &verified_host.wire_key_type,
            &sig.signature_algorithm,
        )?;

        Ok(Self {
            banner,
            observed_ssh_kex: obs.observed_ssh_kex.clone(),
            lattice_only_pq: negotiated.lattice_only_pq,
            verified_host_identity: verified_host.appraisal_digest,
            negotiated_legacy_algorithms: negotiated.legacy_algorithms_used,
            session_id_sha512: obs.session_id_sha512,
            cert_validity_window: verified_host.cert_validity_window,
        })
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

        kex.kex_algorithms = vec![
            crate::wire::SSH_STRICT_KEX_SERVER_EXT.to_owned(),
            "curve25519-sha256".to_owned(),
        ];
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

        use crate::host_identity::encode_ed25519_public_key_blob;
        use crate::wire::SSH_STRICT_KEX_SERVER_EXT;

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
        let host_blob = encode_ed25519_public_key_blob(&[0x5A; 32])?;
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
        ])?;
        let ok_leg_policy =
            SshTransportPolicy::from_appraisal(&endpoint, &ok_leg_appraisal, &host_policy)?;
        assert_eq!(
            ok_leg_policy.legacy_non_kex_allowlist(),
            &[
                "rsa-sha2-512".to_owned(),
                "aes128-ctr".to_owned(),
                "hmac-sha2-256".to_owned(),
            ]
        );
        for prohibited_alg in ["aes128-cbc", "hmac-sha1", "ssh-rsa", "ssh-dss", "none"] {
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
        let base_obs = SshTransportObservation {
            server_banner: "SSH-2.0-OpenSSH_for_Windows_7.9".to_owned(),
            client_kexinit: client_kex,
            server_kexinit: server_kex,
            strict_kex_enforced: true,
            observed_ssh_kex: SSH_PQ_KEX_PREFERRED.to_owned(),
            presented_host_key_blob: Some(host_blob.clone()),
            exchange_hash_signature: Some(VerifiedExchangeHashSignature {
                signature_algorithm: "ssh-ed25519".to_owned(),
                signer_public_key_blob: host_blob,
            }),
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
        assert_eq!(verified_win.revalidate_host_cert_at(1_700_000_100), Ok(()));
        let props = verified_win.to_negotiated_properties(&endpoint);
        assert_eq!(props.host_endpoint, "linux01.example:22");

        // Strict-KEX enforcement disabled rejected.
        let mut no_strict_flag = base_obs.clone();
        no_strict_flag.strict_kex_enforced = false;
        assert!(matches!(
            VerifiedSshHandshake::verify(
                &no_strict_flag,
                &policy,
                &host_policy,
                AdapterPlatform::Unix,
                1_700_000_100,
                &NoopCaVerifier,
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
                &host_policy,
                AdapterPlatform::Unix,
                1_700_000_100,
                &NoopCaVerifier,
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
                &host_policy,
                AdapterPlatform::Unix,
                1_700_000_100,
                &NoopCaVerifier,
            ),
            Err(SshError::Wire(_))
        ));

        let mut wrong_signer = base_obs.clone();
        wrong_signer.exchange_hash_signature = Some(VerifiedExchangeHashSignature {
            signature_algorithm: "ssh-ed25519".to_owned(),
            signer_public_key_blob: encode_ed25519_public_key_blob(&[0xBB; 32])?,
        });
        assert_eq!(
            VerifiedSshHandshake::verify(
                &wrong_signer,
                &policy,
                &host_policy,
                AdapterPlatform::Unix,
                1_700_000_100,
                &NoopCaVerifier,
            ),
            Err(SshError::HostKeyMismatch)
        );

        let mut wrong_sig_alg = base_obs.clone();
        wrong_sig_alg.exchange_hash_signature = Some(VerifiedExchangeHashSignature {
            signature_algorithm: "rsa-sha2-512".to_owned(),
            signer_public_key_blob: base_obs.presented_host_key_blob.clone().unwrap_or_default(),
        });
        assert_eq!(
            VerifiedSshHandshake::verify(
                &wrong_sig_alg,
                &policy,
                &host_policy,
                AdapterPlatform::Unix,
                1_700_000_100,
                &NoopCaVerifier,
            ),
            Err(SshError::HostKeyMismatch)
        );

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
        let alt_blob = encode_ed25519_public_key_blob(&[0x7C; 32])?;
        let alt_pin = try_sha512(&alt_blob)?;
        let alt_host_policy = SshHostIdentityPolicy::PinnedHostKey {
            expected_sha512: alt_pin,
        };
        let mut alt_obs = base_obs;
        alt_obs.presented_host_key_blob = Some(alt_blob.clone());
        alt_obs.exchange_hash_signature = Some(VerifiedExchangeHashSignature {
            signature_algorithm: "ssh-ed25519".to_owned(),
            signer_public_key_blob: alt_blob,
        });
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
