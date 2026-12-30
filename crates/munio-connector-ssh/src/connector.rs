//! Concrete [`munio_execution::AgentlessConnector`] implementation for SSH-2.0 enforcing hybrid
//! post-quantum KEX, zero-TOFU host identity verification, session-bound non-password
//! authentication, fixed signed adapter execution over canonical MCJ-1 stdin, and distinct exit
//! status / signal / truncation accounting.

use std::time::{SystemTime, UNIX_EPOCH};

use munio_execution::{
    AgentlessConnector, AgentlessStepInput, BoundCredential, ConnectorStepResult,
    ConnectorTransport, ExecutionError, NegotiatedTransportProperties, PostconditionResult,
    RebootBootObservation, VerifiedTransportAppraisal,
};

use crate::adapter::{
    AdapterResponse, FixedSignedAdapter, TypedSshOperation, parse_adapter_response,
};
use crate::auth::{
    SshAuthMechanism, SshAuthProvider, validate_auth_mechanism, verify_credential_binding,
};
use crate::channel::{ChannelLimits, ChannelOutput, ExitOutcome};
use crate::error::SshError;
use crate::host_identity::{SshHostCaVerifier, SshHostIdentityPolicy};
use crate::transport::{
    SshEndpoint, SshKexProbeResult, SshTransport, SshTransportPolicy, VerifiedSshHandshake,
};

/// Trusted Unix time source queried freshly on every [`SshConnector::acquire`] call.
///
/// Production implementations must return a fresh trusted Unix timestamp in seconds on every call
/// (never a timestamp cached at connector construction) so OpenSSH Host CA validity windows,
/// short-lived user certificates, and step-bound credentials cannot be validated against stale
/// time across repeated acquisitions.
pub trait SshClock {
    /// Sample the current trusted Unix timestamp in seconds.
    ///
    /// # Errors
    ///
    /// Returns [`SshError::Validation`] if a valid Unix timestamp cannot be obtained.
    fn now_unix(&self) -> Result<u64, SshError>;
}

/// Default production [`SshClock`] backed by [`SystemTime::now`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SystemSshClock;

fn system_time_to_unix_secs(now: SystemTime) -> Result<u64, SshError> {
    now.duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| SshError::Validation("system clock precedes Unix epoch"))
}

impl SshClock for SystemSshClock {
    fn now_unix(&self) -> Result<u64, SshError> {
        system_time_to_unix_secs(SystemTime::now())
    }
}

/// Validated configuration for [`SshConnector`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshConnectorConfig {
    endpoint: SshEndpoint,
    host_identity_policy: SshHostIdentityPolicy,
    auth_mechanism: SshAuthMechanism,
    adapter: FixedSignedAdapter,
    channel_limits: ChannelLimits,
    clock_uncertainty_secs: u64,
}

impl SshConnectorConfig {
    /// Construct a validated SSH connector configuration.
    ///
    /// Enforces:
    /// - Zero-TOFU host identity policy invariants (`PinnedHostKey` or `PinnedHostCa`);
    /// - Unconditional refusal of password, keyboard-interactive, and `none` auth;
    /// - Bounded RFC 4254 channel stdout/stderr ceilings.
    ///
    /// Initializes the conservative credential clock-uncertainty margin from
    /// [`SshHostIdentityPolicy::clock_uncertainty_secs`]. Call
    /// [`Self::with_clock_uncertainty_secs`] to raise this margin further when using direct host
    /// key pins or stricter credential skew budgets.
    ///
    /// # Errors
    ///
    /// Returns [`SshError::LegacyMechanismRefused`] or [`SshError::Validation`].
    pub fn new(
        endpoint: SshEndpoint,
        host_identity_policy: SshHostIdentityPolicy,
        auth_mechanism: SshAuthMechanism,
        adapter: FixedSignedAdapter,
        channel_limits: ChannelLimits,
    ) -> Result<Self, SshError> {
        host_identity_policy.validate()?;
        validate_auth_mechanism(&auth_mechanism)?;
        channel_limits.validate()?;
        let clock_uncertainty_secs = host_identity_policy.clock_uncertainty_secs();
        Ok(Self {
            endpoint,
            host_identity_policy,
            auth_mechanism,
            adapter,
            channel_limits,
            clock_uncertainty_secs,
        })
    }

    /// Validated SSH endpoint authority.
    #[must_use]
    pub const fn endpoint(&self) -> &SshEndpoint {
        &self.endpoint
    }

    /// Configured zero-TOFU host identity policy.
    #[must_use]
    pub const fn host_identity_policy(&self) -> &SshHostIdentityPolicy {
        &self.host_identity_policy
    }

    /// Configured client authentication mechanism.
    #[must_use]
    pub const fn auth_mechanism(&self) -> &SshAuthMechanism {
        &self.auth_mechanism
    }

    /// Configured fixed signed remote adapter.
    #[must_use]
    pub const fn adapter(&self) -> &FixedSignedAdapter {
        &self.adapter
    }

    /// Configured bounded channel output limits.
    #[must_use]
    pub const fn channel_limits(&self) -> &ChannelLimits {
        &self.channel_limits
    }

    /// Configured conservative clock-uncertainty margin in seconds applied when verifying
    /// step-bound credential and OpenSSH user-certificate validity windows.
    #[must_use]
    pub const fn clock_uncertainty_secs(&self) -> u64 {
        self.clock_uncertainty_secs
    }

    /// Override the conservative clock-uncertainty margin applied to step-bound credential and
    /// user-certificate validity checks.
    ///
    /// The margin may be increased above [`SshHostIdentityPolicy::clock_uncertainty_secs`], but
    /// may never be lowered below the host identity policy's configured floor.
    ///
    /// # Errors
    ///
    /// Returns [`SshError::Validation`] if `clock_uncertainty_secs` is smaller than
    /// `self.host_identity_policy.clock_uncertainty_secs()`.
    pub fn with_clock_uncertainty_secs(
        mut self,
        clock_uncertainty_secs: u64,
    ) -> Result<Self, SshError> {
        if clock_uncertainty_secs < self.host_identity_policy.clock_uncertainty_secs() {
            return Err(SshError::Validation(
                "connector clock_uncertainty_secs must not be smaller than host identity policy floor",
            ));
        }
        self.clock_uncertainty_secs = clock_uncertainty_secs;
        Ok(self)
    }
}

/// Active authenticated SSH-2.0 session handle managed by [`SshConnector`].
///
/// Ephemeral session-bound authentication material ([`crate::auth::SshAuthToken`]) is zeroized and
/// dropped immediately when [`SshTransport::authenticate`] returns and is never retained for the
/// lifetime of the session.
pub struct SshSession<C> {
    conn: C,
    endpoint: SshEndpoint,
    handshake: VerifiedSshHandshake,
    last_channel_output: Option<ChannelOutput>,
}

impl<C> SshSession<C> {
    /// Verified live SSH handshake parameters (banner, KEX, lattice-only flag, pinned host
    /// identity, session hash).
    #[must_use]
    pub const fn handshake(&self) -> &VerifiedSshHandshake {
        &self.handshake
    }

    /// Most recent bounded RFC 4254 channel output observed on this session, preserving distinct
    /// exit status, exit signal, stdout truncation, and stderr truncation metadata.
    #[must_use]
    pub const fn last_channel_output(&self) -> Option<&ChannelOutput> {
        self.last_channel_output.as_ref()
    }

    /// Returns `false` unconditionally: SSH targets (including Windows in-box OpenSSH) never claim
    /// PowerShell JEA equivalence.
    #[must_use]
    pub const fn is_jea_equivalent(&self) -> bool {
        false
    }
}

/// SSH-2.0 [`AgentlessConnector`] policy layer parameterized by pluggable transport,
/// session-bound auth provider, Host CA signature verifier, and trusted fresh clock source.
pub struct SshConnector<T, A, V, C = SystemSshClock> {
    config: SshConnectorConfig,
    transport: T,
    auth_provider: A,
    ca_verifier: V,
    clock: C,
}

impl<T, A, V, C> SshConnector<T, A, V, C> {
    /// Construct a new [`SshConnector`] with a validated [`SshConnectorConfig`] and fresh
    /// [`SshClock`] time source.
    #[must_use]
    pub const fn new(
        config: SshConnectorConfig,
        transport: T,
        auth_provider: A,
        ca_verifier: V,
        clock: C,
    ) -> Self {
        Self {
            config,
            transport,
            auth_provider,
            ca_verifier,
            clock,
        }
    }

    /// Borrow the trusted clock source.
    #[must_use]
    pub const fn clock_ref(&self) -> &C {
        &self.clock
    }

    /// Mutably borrow the trusted clock source.
    #[must_use]
    pub const fn clock_mut(&mut self) -> &mut C {
        &mut self.clock
    }

    /// Borrow the validated connector configuration.
    #[must_use]
    pub const fn config(&self) -> &SshConnectorConfig {
        &self.config
    }

    /// Borrow the underlying transport implementation.
    #[must_use]
    pub const fn transport_ref(&self) -> &T {
        &self.transport
    }

    /// Mutably borrow the underlying transport implementation.
    #[must_use]
    pub const fn transport_mut(&mut self) -> &mut T {
        &mut self.transport
    }

    /// Borrow the authentication provider.
    #[must_use]
    pub const fn auth_provider_ref(&self) -> &A {
        &self.auth_provider
    }
}

impl<T, A, V, C> SshConnector<T, A, V, C>
where
    T: SshTransport,
{
    /// Execute a non-secret `SSH_MSG_KEXINIT` capability probe against the configured endpoint.
    ///
    /// Transmits zero credentials and never starts step execution.
    ///
    /// # Errors
    ///
    /// Returns [`SshError::Transport`] or [`SshError::Wire`].
    pub fn probe_kexinit(&mut self) -> Result<SshKexProbeResult, SshError> {
        self.transport.probe_kexinit(self.config.endpoint())
    }

    fn run_typed_operation(
        &mut self,
        session: &mut SshSession<T::Connection>,
        operation: TypedSshOperation,
        input: &AgentlessStepInput,
    ) -> Result<AdapterResponse, SshError> {
        let stdin_bytes = operation.encode_structured_stdin(input)?;
        let exec_cmd = self.config.adapter().exec_command(operation);
        let output = self.transport.exec_fixed_adapter(
            &mut session.conn,
            &exec_cmd,
            &stdin_bytes,
            *self.config.channel_limits(),
        )?;
        output.validate(*self.config.channel_limits())?;
        session.last_channel_output = Some(output.clone());

        if output.stdout_truncated {
            return Err(SshError::Channel(
                "ssh fixed adapter stdout was truncated; refusing partial structured output",
            ));
        }

        match &output.exit {
            ExitOutcome::ExitStatus(0) => {
                parse_adapter_response(self.config.adapter(), operation, input, &output.stdout)
            }
            ExitOutcome::ExitStatus(_) => Err(SshError::Channel(
                "ssh fixed adapter exited with non-zero exit status",
            )),
            ExitOutcome::ExitSignal { .. } => Err(SshError::Channel(
                "ssh fixed adapter terminated by POSIX signal",
            )),
            ExitOutcome::Missing => Err(SshError::Channel(
                "ssh exec channel closed without exit-status or exit-signal",
            )),
        }
    }
}

impl<T, A, V, C> AgentlessConnector for SshConnector<T, A, V, C>
where
    T: SshTransport,
    A: SshAuthProvider,
    V: SshHostCaVerifier,
    C: SshClock,
{
    type Session = SshSession<T::Connection>;

    fn transport(&self) -> ConnectorTransport {
        ConnectorTransport::Ssh
    }

    fn acquire(
        &mut self,
        appraisal: &VerifiedTransportAppraisal,
        credential: &BoundCredential,
    ) -> Result<Self::Session, ExecutionError> {
        let policy = SshTransportPolicy::from_appraisal(
            self.config.endpoint(),
            appraisal,
            self.config.host_identity_policy(),
        )
        .map_err(SshError::into_execution_error)?;

        let (mut conn, obs) = self
            .transport
            .connect(&policy)
            .map_err(SshError::into_execution_error)?;

        let now_after_connect = match self.clock.now_unix() {
            Ok(ts) => ts,
            Err(err) => {
                self.transport.close(conn);
                return Err(err.into_execution_error());
            }
        };

        let handshake = match VerifiedSshHandshake::verify(
            &obs,
            &policy,
            self.config.host_identity_policy(),
            self.config.adapter().platform(),
            now_after_connect,
            &self.ca_verifier,
        ) {
            Ok(h) => h,
            Err(err) => {
                self.transport.close(conn);
                return Err(err.into_execution_error());
            }
        };

        if let Err(err) = verify_credential_binding(
            self.config.auth_mechanism(),
            credential,
            now_after_connect,
            self.config.clock_uncertainty_secs(),
        ) {
            self.transport.close(conn);
            return Err(err.into_execution_error());
        }

        let auth_token = match self.auth_provider.acquire_auth_token(
            self.config.auth_mechanism(),
            handshake.session_id_sha512,
            credential,
        ) {
            Ok(tok) => tok,
            Err(err) => {
                self.transport.close(conn);
                return Err(err.into_execution_error());
            }
        };

        let now_before_auth = match self.clock.now_unix() {
            Ok(ts) => ts,
            Err(err) => {
                drop(auth_token);
                self.transport.close(conn);
                return Err(err.into_execution_error());
            }
        };

        if let Err(err) = handshake.revalidate_host_cert_at(now_before_auth) {
            drop(auth_token);
            self.transport.close(conn);
            return Err(err.into_execution_error());
        }

        if let Err(err) = verify_credential_binding(
            self.config.auth_mechanism(),
            credential,
            now_before_auth,
            self.config.clock_uncertainty_secs(),
        ) {
            drop(auth_token);
            self.transport.close(conn);
            return Err(err.into_execution_error());
        }

        let auth_res =
            self.transport
                .authenticate(&mut conn, self.config.auth_mechanism(), &auth_token);
        drop(auth_token);
        if let Err(err) = auth_res {
            self.transport.close(conn);
            return Err(err.into_execution_error());
        }

        Ok(SshSession {
            conn,
            endpoint: self.config.endpoint().clone(),
            handshake,
            last_channel_output: None,
        })
    }

    fn negotiated_properties(
        &self,
        session: &Self::Session,
    ) -> Result<NegotiatedTransportProperties, ExecutionError> {
        Ok(session
            .handshake
            .to_negotiated_properties(&session.endpoint))
    }

    fn execute_step(
        &mut self,
        session: &mut Self::Session,
        input: &AgentlessStepInput,
    ) -> Result<ConnectorStepResult, ExecutionError> {
        match self.run_typed_operation(session, TypedSshOperation::InvokeStep, input) {
            Ok(AdapterResponse::Step(res)) => Ok(res),
            Ok(_) => Err(SshError::Adapter("unexpected response variant for invoke-step").into()),
            Err(err) if err.is_connection_lost() => Ok(ConnectorStepResult::ConnectionLost),
            Err(err) => Err(err.into_execution_error()),
        }
    }

    fn verify_postcondition(
        &mut self,
        session: &mut Self::Session,
        input: &AgentlessStepInput,
    ) -> Result<PostconditionResult, ExecutionError> {
        match self.run_typed_operation(session, TypedSshOperation::VerifyPostcondition, input) {
            Ok(AdapterResponse::Postcondition(res)) => Ok(res),
            Ok(_) => Err(
                SshError::Adapter("unexpected response variant for verify-postcondition").into(),
            ),
            Err(err) if err.is_connection_lost() => Ok(PostconditionResult::ConnectionLost),
            Err(err) => Err(err.into_execution_error()),
        }
    }

    fn probe_boot_identity(
        &mut self,
        session: &mut Self::Session,
        input: &AgentlessStepInput,
    ) -> Result<RebootBootObservation, ExecutionError> {
        match self.run_typed_operation(session, TypedSshOperation::ProbeBootIdentity, input) {
            Ok(AdapterResponse::BootProbe(obs)) => Ok(obs),
            Ok(_) => {
                Err(SshError::Adapter("unexpected response variant for probe-boot-identity").into())
            }
            Err(err) => Err(err.into_execution_error()),
        }
    }

    fn release(&mut self, session: Self::Session) {
        let SshSession { conn, .. } = session;
        self.transport.close(conn);
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::time::Duration;

    use munio_approver_verify::subject::ImpactClass;
    use munio_approver_verify::verifier::TrustedEpochFloors;
    use munio_contracts::digest::Sha512Digest;
    use munio_contracts::ids::TenantId;
    use munio_crypto::digest::try_sha512;
    use munio_crypto::registry::CryptoProfile;
    use munio_execution::{
        ConnectorCryptoFloor, ConnectorProfile, SSH_PQ_KEX_PREFERRED, TransportAppraisalContext,
        TransportAppraisalInput, appraise_transport_floor,
    };

    use super::*;
    use crate::adapter::AdapterPlatform;
    use crate::auth::{SshAuthToken, SshPublicKeyAuth, SshUserCertificateAuth};
    use crate::host_identity::{
        OPENSSH_CERT_TYPE_HOST, OPENSSH_CERT_TYPE_USER, OpenSshCertificate, SshHostCaPolicy,
        encode_ed25519_public_key_blob,
    };
    use crate::transport::{SshTransportObservation, VerifiedExchangeHashSignature};
    use crate::wire::{SSH_STRICT_KEX_SERVER_EXT, SshKexInit};

    struct StubClock {
        now: Cell<u64>,
        advance_secs: u64,
        fail_after: Option<usize>,
        calls: Cell<usize>,
    }

    impl StubClock {
        const fn fixed(now: u64) -> Self {
            Self {
                now: Cell::new(now),
                advance_secs: 0,
                fail_after: None,
                calls: Cell::new(0),
            }
        }

        const fn advancing(start: u64, advance_secs: u64) -> Self {
            Self {
                now: Cell::new(start),
                advance_secs,
                fail_after: None,
                calls: Cell::new(0),
            }
        }

        const fn failing_at(call_index: usize, start: u64) -> Self {
            Self {
                now: Cell::new(start),
                advance_secs: 0,
                fail_after: Some(call_index),
                calls: Cell::new(0),
            }
        }
    }

    impl SshClock for StubClock {
        fn now_unix(&self) -> Result<u64, SshError> {
            let idx = self.calls.get();
            self.calls.set(idx + 1);
            if self.fail_after == Some(idx) {
                return Err(SshError::Validation("clock unavailable"));
            }
            let current = self.now.get();
            self.now.set(current.saturating_add(self.advance_secs));
            Ok(current)
        }
    }

    fn digest(b: u8) -> Sha512Digest {
        Sha512Digest::from_bytes([b; 64])
    }

    struct StubCaVerifier;
    impl SshHostCaVerifier for StubCaVerifier {
        fn verify_host_cert_signature(&self, _: &[u8], _: &[u8], _: &[u8]) -> Result<(), SshError> {
            Ok(())
        }
    }

    struct StubAuthProvider {
        calls: usize,
        fail: bool,
    }
    impl SshAuthProvider for StubAuthProvider {
        fn acquire_auth_token(
            &mut self,
            _: &SshAuthMechanism,
            _: Sha512Digest,
            _: &BoundCredential,
        ) -> Result<SshAuthToken, SshError> {
            self.calls += 1;
            if self.fail {
                return Err(SshError::AuthFailed("signer refused"));
            }
            SshAuthToken::new(b"bound-session-signature".to_vec())
        }
    }

    struct StubTransport {
        obs: SshTransportObservation,
        next_output: Result<ChannelOutput, SshError>,
        auth_fail: bool,
        auth_calls: usize,
        closed: usize,
    }

    impl SshTransport for StubTransport {
        type Connection = u64;

        fn probe_kexinit(&mut self, _: &SshEndpoint) -> Result<SshKexProbeResult, SshError> {
            let enc = self.obs.server_kexinit.encode()?;
            SshKexProbeResult::from_wire_probe(&self.obs.server_banner, &enc, None)
        }

        fn connect(
            &mut self,
            policy: &SshTransportPolicy,
        ) -> Result<(Self::Connection, SshTransportObservation), SshError> {
            let mut obs = self.obs.clone();
            obs.client_kexinit = policy.build_client_kexinit(obs.client_kexinit.cookie);
            Ok((1, obs))
        }

        fn authenticate(
            &mut self,
            _: &mut Self::Connection,
            _: &SshAuthMechanism,
            _: &SshAuthToken,
        ) -> Result<(), SshError> {
            self.auth_calls += 1;
            if self.auth_fail {
                return Err(SshError::AuthFailed("peer rejected publickey"));
            }
            Ok(())
        }

        fn exec_fixed_adapter(
            &mut self,
            _: &mut Self::Connection,
            _: &str,
            _: &[u8],
            _: ChannelLimits,
        ) -> Result<ChannelOutput, SshError> {
            self.next_output.clone()
        }

        fn close(&mut self, _: Self::Connection) {
            self.closed += 1;
        }
    }

    fn base_server_kex(kex_list: &[&str], host_keys: &[&str]) -> SshKexInit {
        let mut kex_algorithms: Vec<String> = kex_list.iter().map(|&s| s.to_owned()).collect();
        kex_algorithms.push(SSH_STRICT_KEX_SERVER_EXT.to_owned());
        SshKexInit {
            cookie: [0x11; 16],
            kex_algorithms,
            server_host_key_algorithms: host_keys.iter().map(|&s| s.to_owned()).collect(),
            encryption_c2s: vec!["chacha20-poly1305@openssh.com".to_owned()],
            encryption_s2c: vec!["chacha20-poly1305@openssh.com".to_owned()],
            mac_c2s: vec!["hmac-sha2-512-etm@openssh.com".to_owned()],
            mac_s2c: vec!["hmac-sha2-512-etm@openssh.com".to_owned()],
            compression_c2s: vec!["none".to_owned()],
            compression_s2c: vec!["none".to_owned()],
            languages_c2s: Vec::new(),
            languages_s2c: Vec::new(),
            first_kex_packet_follows: false,
        }
    }

    fn make_appraisal(
        host_pin: Sha512Digest,
    ) -> Result<VerifiedTransportAppraisal, ExecutionError> {
        let tenant = TenantId::parse("11111111-2222-4333-8444-555555555555")
            .map_err(|_| ExecutionError::Validation("invalid tenant"))?;
        let profile = ConnectorProfile::new(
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
        let observed = TransportAppraisalInput {
            tls_version: None,
            tls_named_group: None,
            ssh_kex_algorithm: Some(SSH_PQ_KEX_PREFERRED.to_owned()),
            presented_host_identity: Some(host_pin),
        };
        let ctx = TransportAppraisalContext {
            tenant_id: &tenant,
            crypto_profile: CryptoProfile::HybridDefenseInDepth,
            impact_class: ImpactClass::StandardChange,
            target_id: "host-linux-01",
            plan_digest: Some(digest(0x33)),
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
        appraise_transport_floor(&profile, &observed, &ctx)
    }

    fn make_credential(mat: Sha512Digest) -> Result<BoundCredential, ExecutionError> {
        let tenant = TenantId::parse("11111111-2222-4333-8444-555555555555")
            .map_err(|_| ExecutionError::Validation("invalid tenant"))?;
        BoundCredential::new(
            tenant,
            "op-ssh-unit".to_owned(),
            "lease-ssh-unit".to_owned(),
            digest(0x33),
            "action-ssh-unit".to_owned(),
            "host-linux-01".to_owned(),
            1_700_000_000,
            1_700_003_000,
            mat,
        )
    }

    #[test]
    fn connector_enforces_handshake_before_auth_and_distinct_channel_outcomes()
    -> Result<(), Box<dyn std::error::Error>> {
        let host_blob = encode_ed25519_public_key_blob(&[0x42; 32])?;
        let host_pin = try_sha512(&host_blob)?;
        let endpoint = SshEndpoint::parse("linux01.example:22")?;
        let adapter = FixedSignedAdapter::new(
            AdapterPlatform::Unix,
            "/usr/libexec/munio/munio-ssh-adapter",
            digest(0x44),
        )?;
        let cfg = SshConnectorConfig::new(
            endpoint,
            SshHostIdentityPolicy::PinnedHostKey {
                expected_sha512: host_pin,
            },
            SshAuthMechanism::PublicKey(SshPublicKeyAuth {
                username: "munio_svc".to_owned(),
                key_algorithm: "ssh-ed25519".to_owned(),
                public_key_sha512: digest(0x55),
            }),
            adapter,
            ChannelLimits::default(),
        )?;
        assert_eq!(cfg.endpoint().authority(), "linux01.example:22");
        assert_eq!(cfg.adapter().path(), "/usr/libexec/munio/munio-ssh-adapter");
        assert_eq!(
            cfg.channel_limits().max_stdout_bytes,
            ChannelLimits::default().max_stdout_bytes
        );

        let appraisal = make_appraisal(host_pin)?;
        let cred = make_credential(digest(0x55))?;

        // 1. Wrong host key closes connection and NEVER invokes auth provider.
        let wrong_host_blob = encode_ed25519_public_key_blob(&[0x99; 32])?;
        let bad_obs = SshTransportObservation {
            server_banner: "SSH-2.0-OpenSSH_10.0".to_owned(),
            client_kexinit: base_server_kex(&[SSH_PQ_KEX_PREFERRED], &["ssh-ed25519"]),
            server_kexinit: base_server_kex(&[SSH_PQ_KEX_PREFERRED], &["ssh-ed25519"]),
            strict_kex_enforced: true,
            observed_ssh_kex: SSH_PQ_KEX_PREFERRED.to_owned(),
            presented_host_key_blob: Some(wrong_host_blob.clone()),
            exchange_hash_signature: Some(VerifiedExchangeHashSignature {
                signature_algorithm: "ssh-ed25519".to_owned(),
                signer_public_key_blob: wrong_host_blob,
            }),
            session_id_sha512: digest(0x77),
        };
        let mut conn_bad = SshConnector::new(
            cfg.clone(),
            StubTransport {
                obs: bad_obs,
                next_output: Err(SshError::Transport("unused")),
                auth_fail: false,
                auth_calls: 0,
                closed: 0,
            },
            StubAuthProvider {
                calls: 0,
                fail: false,
            },
            StubCaVerifier,
            StubClock::fixed(1_700_000_100),
        );
        assert_eq!(conn_bad.transport(), ConnectorTransport::Ssh);
        assert!(conn_bad.probe_kexinit().is_ok());
        assert_eq!(conn_bad.auth_provider_ref().calls, 0);
        assert!(matches!(
            conn_bad.acquire(&appraisal, &cred),
            Err(ExecutionError::HostKeyMismatch)
        ));
        assert_eq!(conn_bad.auth_provider_ref().calls, 0);
        assert_eq!(conn_bad.transport_ref().closed, 1);

        // 2. Credential binding mismatch / auth provider failure / wire auth failure all close conn.
        let good_obs = SshTransportObservation {
            server_banner: "SSH-2.0-OpenSSH_10.0".to_owned(),
            client_kexinit: base_server_kex(&[SSH_PQ_KEX_PREFERRED], &["ssh-ed25519"]),
            server_kexinit: base_server_kex(&[SSH_PQ_KEX_PREFERRED], &["ssh-ed25519"]),
            strict_kex_enforced: true,
            observed_ssh_kex: SSH_PQ_KEX_PREFERRED.to_owned(),
            presented_host_key_blob: Some(host_blob.clone()),
            exchange_hash_signature: Some(VerifiedExchangeHashSignature {
                signature_algorithm: "ssh-ed25519".to_owned(),
                signer_public_key_blob: host_blob,
            }),
            session_id_sha512: digest(0x77),
        };
        if let Ok(wrong_cred) = make_credential(digest(0xEE)) {
            let mut c = SshConnector::new(
                cfg.clone(),
                StubTransport {
                    obs: good_obs.clone(),
                    next_output: Err(SshError::Transport("unused")),
                    auth_fail: false,
                    auth_calls: 0,
                    closed: 0,
                },
                StubAuthProvider {
                    calls: 0,
                    fail: false,
                },
                StubCaVerifier,
                StubClock::fixed(1_700_000_100),
            );
            assert!(matches!(
                c.acquire(&appraisal, &wrong_cred),
                Err(ExecutionError::AuthDenied(_))
            ));
            assert_eq!(c.auth_provider_ref().calls, 0);
            assert_eq!(c.transport_ref().closed, 1);
        }

        {
            let mut c = SshConnector::new(
                cfg.clone(),
                StubTransport {
                    obs: good_obs.clone(),
                    next_output: Err(SshError::Transport("unused")),
                    auth_fail: false,
                    auth_calls: 0,
                    closed: 0,
                },
                StubAuthProvider {
                    calls: 0,
                    fail: true,
                },
                StubCaVerifier,
                StubClock::fixed(1_700_000_100),
            );
            assert!(matches!(
                c.acquire(&appraisal, &cred),
                Err(ExecutionError::AuthDenied(_))
            ));
            assert_eq!(c.transport_ref().closed, 1);
        }

        {
            let mut c = SshConnector::new(
                cfg.clone(),
                StubTransport {
                    obs: good_obs.clone(),
                    next_output: Err(SshError::Transport("unused")),
                    auth_fail: true,
                    auth_calls: 0,
                    closed: 0,
                },
                StubAuthProvider {
                    calls: 0,
                    fail: false,
                },
                StubCaVerifier,
                StubClock::fixed(1_700_000_100),
            );
            assert!(matches!(
                c.acquire(&appraisal, &cred),
                Err(ExecutionError::AuthDenied(_))
            ));
            assert_eq!(c.transport_ref().closed, 1);
        }

        // 3. Valid session exercises exit status, exit signal, truncation, missing exit, and release.
        let input = AgentlessStepInput {
            target_id: "host-linux-01".to_owned(),
            step_id: "action-ssh-unit".to_owned(),
            impact_class: ImpactClass::StandardChange,
            plan_digest: digest(0x33),
            sealed_refs: None,
        };
        let mut c = SshConnector::new(
            cfg.clone(),
            StubTransport {
                obs: good_obs.clone(),
                next_output: Ok(ChannelOutput {
                    stdout: b"{}".to_vec(),
                    stderr: Vec::new(),
                    stdout_truncated: true,
                    stderr_truncated: false,
                    exit: ExitOutcome::ExitStatus(0),
                }),
                auth_fail: false,
                auth_calls: 0,
                closed: 0,
            },
            StubAuthProvider {
                calls: 0,
                fail: false,
            },
            StubCaVerifier,
            StubClock::fixed(1_700_000_100),
        );
        c.clock_mut().now.set(1_700_000_200);
        assert_eq!(c.clock_ref().now.get(), 1_700_000_200);
        assert_eq!(c.config().endpoint().port(), 22);
        let mut sess = c.acquire(&appraisal, &cred)?;
        assert!(!sess.is_jea_equivalent());
        assert_eq!(sess.handshake().observed_ssh_kex, SSH_PQ_KEX_PREFERRED);
        assert!(c.negotiated_properties(&sess).is_ok());

        // Truncated stdout fails closed even on exit 0.
        assert!(matches!(
            c.execute_step(&mut sess, &input),
            Err(ExecutionError::Connector(_))
        ));
        assert!(matches!(
            sess.last_channel_output(),
            Some(ChannelOutput {
                stdout_truncated: true,
                exit: ExitOutcome::ExitStatus(0),
                ..
            })
        ));

        // Non-zero exit status fails closed and stays distinct.
        c.transport_mut().next_output = Ok(ChannelOutput {
            stdout: Vec::new(),
            stderr: b"denied".to_vec(),
            stdout_truncated: false,
            stderr_truncated: false,
            exit: ExitOutcome::ExitStatus(2),
        });
        assert!(matches!(
            c.execute_step(&mut sess, &input),
            Err(ExecutionError::Connector(_))
        ));
        assert!(matches!(
            sess.last_channel_output(),
            Some(ChannelOutput {
                exit: ExitOutcome::ExitStatus(2),
                ..
            })
        ));

        // Signal termination fails closed and stays distinct from exit status.
        c.transport_mut().next_output = Ok(ChannelOutput {
            stdout: Vec::new(),
            stderr: Vec::new(),
            stdout_truncated: false,
            stderr_truncated: false,
            exit: ExitOutcome::ExitSignal {
                signal_name: "KILL".to_owned(),
                core_dumped: false,
                error_message: "oom".to_owned(),
            },
        });
        assert!(matches!(
            c.verify_postcondition(&mut sess, &input),
            Err(ExecutionError::Connector(_))
        ));
        assert!(matches!(
            sess.last_channel_output(),
            Some(ChannelOutput {
                exit: ExitOutcome::ExitSignal { .. },
                ..
            })
        ));

        // Missing exit fails closed.
        c.transport_mut().next_output = Ok(ChannelOutput {
            stdout: Vec::new(),
            stderr: Vec::new(),
            stdout_truncated: false,
            stderr_truncated: false,
            exit: ExitOutcome::Missing,
        });
        assert!(matches!(
            c.probe_boot_identity(&mut sess, &input),
            Err(ExecutionError::Connector(_))
        ));

        // Hostile transport returning oversized stdout or malformed ExitSignal fails closed
        // BEFORE mutating session.last_channel_output.
        let prev_output = sess.last_channel_output().cloned();
        c.transport_mut().next_output = Ok(ChannelOutput {
            stdout: vec![b'x'; cfg.channel_limits().max_stdout_bytes + 1],
            stderr: Vec::new(),
            stdout_truncated: false,
            stderr_truncated: false,
            exit: ExitOutcome::ExitStatus(0),
        });
        assert!(matches!(
            c.execute_step(&mut sess, &input),
            Err(ExecutionError::Connector(_))
        ));
        assert_eq!(sess.last_channel_output(), prev_output.as_ref());

        c.transport_mut().next_output = Ok(ChannelOutput {
            stdout: Vec::new(),
            stderr: Vec::new(),
            stdout_truncated: false,
            stderr_truncated: false,
            exit: ExitOutcome::ExitSignal {
                signal_name: "KILL".to_owned(),
                core_dumped: false,
                error_message: format!("bad{}msg", char::from_u32(0x202E).unwrap_or(' ')),
            },
        });
        assert!(matches!(
            c.execute_step(&mut sess, &input),
            Err(ExecutionError::Connector(_))
        ));
        assert_eq!(sess.last_channel_output(), prev_output.as_ref());

        // Mid-flight connection lost maps to ConnectionLost for step & postcondition, Err for boot probe.
        c.transport_mut().next_output = Err(SshError::ConnectionLost("tcp reset"));
        assert_eq!(
            c.execute_step(&mut sess, &input),
            Ok(ConnectorStepResult::ConnectionLost)
        );
        assert_eq!(
            c.verify_postcondition(&mut sess, &input),
            Ok(PostconditionResult::ConnectionLost)
        );
        assert!(matches!(
            c.probe_boot_identity(&mut sess, &input),
            Err(ExecutionError::Connector(_))
        ));

        c.release(sess);
        assert_eq!(c.transport_ref().closed, 1);

        // 4. Fresh post-connect & pre-auth clock sampling rejects user cert that expires during
        // acquire_auth_token (between post-connect check and pre-auth revalidation).
        let user_ca_key = b"ssh-ed25519-user-ca-key";
        let user_ca_pin = try_sha512(user_ca_key)?;
        let derive_test_nonce = |seed: u64| -> Vec<u8> {
            let mut state = seed;
            let mut out = Vec::with_capacity(32);
            for _ in 0..4 {
                state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
                let mut z = state;
                z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                out.extend_from_slice(&(z ^ (z >> 31)).to_le_bytes());
            }
            out
        };
        let user_cert_nonce = derive_test_nonce(0x5553_4552_4144_5631);
        let user_cert_blob = OpenSshCertificate::encode_ed25519_cert_v01(
            &user_cert_nonce,
            &[0x55; 32],
            11,
            OPENSSH_CERT_TYPE_USER,
            "user-cert-advancing",
            &["munio_svc"],
            1_700_000_000,
            1_700_003_000,
            &[],
            &[],
            user_ca_key,
            b"user-ca-sig",
        )?;
        let user_cert_sha512 = try_sha512(&user_cert_blob)?;
        let user_cred = make_credential(user_cert_sha512)?;
        let advancing_cfg = SshConnectorConfig::new(
            cfg.endpoint().clone(),
            cfg.host_identity_policy().clone(),
            SshAuthMechanism::UserCertificate(SshUserCertificateAuth {
                username: "munio_svc".to_owned(),
                cert_algorithm: "ssh-ed25519-cert-v01@openssh.com".to_owned(),
                cert_blob: user_cert_blob,
                ca_public_key_sha512: user_ca_pin,
            }),
            cfg.adapter().clone(),
            *cfg.channel_limits(),
        )?;
        // First clock read (post-connect) = 1_700_000_100 (valid); second read (pre-auth) =
        // 1_700_003_600 (expired) -> must reject BEFORE transport.authenticate and close conn.
        let mut mid_acquire_expiring = SshConnector::new(
            advancing_cfg.clone(),
            StubTransport {
                obs: good_obs.clone(),
                next_output: Err(SshError::Transport("unused")),
                auth_fail: false,
                auth_calls: 0,
                closed: 0,
            },
            StubAuthProvider {
                calls: 0,
                fail: false,
            },
            StubCaVerifier,
            StubClock::advancing(1_700_000_100, 3_500),
        );
        assert!(matches!(
            mid_acquire_expiring.acquire(&appraisal, &user_cred),
            Err(ExecutionError::AuthDenied(_))
        ));
        assert_eq!(mid_acquire_expiring.auth_provider_ref().calls, 1);
        assert_eq!(mid_acquire_expiring.transport_ref().auth_calls, 0);
        assert_eq!(mid_acquire_expiring.transport_ref().closed, 1);

        // Host CA cert expiring between post-connect verification and pre-auth revalidation is
        // also rejected before transport.authenticate.
        let host_ca_key = b"ssh-ed25519-host-ca-key";
        let host_ca_pin = try_sha512(host_ca_key)?;
        let host_subj_pk = [0x61; 32];
        let host_cert_nonce = derive_test_nonce(0x484F_5354_4144_5632);
        let host_cert_blob = OpenSshCertificate::encode_ed25519_cert_v01(
            &host_cert_nonce,
            &host_subj_pk,
            12,
            OPENSSH_CERT_TYPE_HOST,
            "host-cert-advancing",
            &["linux01.example"],
            1_700_000_000,
            1_700_003_000,
            &[],
            &[],
            host_ca_key,
            b"host-ca-sig",
        )?;
        let host_ca_appraisal = make_appraisal(host_ca_pin)?;
        let host_ca_cfg = SshConnectorConfig::new(
            cfg.endpoint().clone(),
            SshHostIdentityPolicy::PinnedHostCa(SshHostCaPolicy {
                ca_key_sha512: host_ca_pin,
                expected_principal: "linux01.example".to_owned(),
                max_cert_validity_secs: 3_600,
                clock_uncertainty_secs: 30,
            }),
            cfg.auth_mechanism().clone(),
            cfg.adapter().clone(),
            *cfg.channel_limits(),
        )?;
        let host_ca_obs = SshTransportObservation {
            server_banner: "SSH-2.0-OpenSSH_10.0".to_owned(),
            client_kexinit: base_server_kex(
                &[SSH_PQ_KEX_PREFERRED],
                &["ssh-ed25519-cert-v01@openssh.com"],
            ),
            server_kexinit: base_server_kex(
                &[SSH_PQ_KEX_PREFERRED],
                &["ssh-ed25519-cert-v01@openssh.com"],
            ),
            strict_kex_enforced: true,
            observed_ssh_kex: SSH_PQ_KEX_PREFERRED.to_owned(),
            presented_host_key_blob: Some(host_cert_blob),
            exchange_hash_signature: Some(VerifiedExchangeHashSignature {
                signature_algorithm: "ssh-ed25519".to_owned(),
                signer_public_key_blob: encode_ed25519_public_key_blob(&host_subj_pk)?,
            }),
            session_id_sha512: digest(0x77),
        };
        let mut expiring_host_cert_conn = SshConnector::new(
            host_ca_cfg.clone(),
            StubTransport {
                obs: host_ca_obs,
                next_output: Err(SshError::Transport("unused")),
                auth_fail: false,
                auth_calls: 0,
                closed: 0,
            },
            StubAuthProvider {
                calls: 0,
                fail: false,
            },
            StubCaVerifier,
            StubClock::advancing(1_700_000_100, 3_500),
        );
        assert!(matches!(
            expiring_host_cert_conn.acquire(&host_ca_appraisal, &cred),
            Err(ExecutionError::HostKeyMismatch)
        ));
        assert_eq!(expiring_host_cert_conn.auth_provider_ref().calls, 1);
        assert_eq!(expiring_host_cert_conn.transport_ref().auth_calls, 0);
        assert_eq!(expiring_host_cert_conn.transport_ref().closed, 1);

        // 4b. PublicKey BoundCredential expiry is enforced both post-connect and pre-auth,
        // including when clock_uncertainty_secs is non-zero or when a user certificate outlives
        // its step-bound credential.
        let mut pk_expired_during_connect = SshConnector::new(
            cfg.clone(),
            StubTransport {
                obs: good_obs.clone(),
                next_output: Err(SshError::Transport("unused")),
                auth_fail: false,
                auth_calls: 0,
                closed: 0,
            },
            StubAuthProvider {
                calls: 0,
                fail: false,
            },
            StubCaVerifier,
            StubClock::fixed(1_700_003_000),
        );
        assert!(matches!(
            pk_expired_during_connect.acquire(&appraisal, &cred),
            Err(ExecutionError::AuthDenied(_))
        ));
        assert_eq!(pk_expired_during_connect.auth_provider_ref().calls, 0);
        assert_eq!(pk_expired_during_connect.transport_ref().auth_calls, 0);
        assert_eq!(pk_expired_during_connect.transport_ref().closed, 1);

        let mut pk_expired_during_signing = SshConnector::new(
            cfg.clone(),
            StubTransport {
                obs: good_obs.clone(),
                next_output: Err(SshError::Transport("unused")),
                auth_fail: false,
                auth_calls: 0,
                closed: 0,
            },
            StubAuthProvider {
                calls: 0,
                fail: false,
            },
            StubCaVerifier,
            StubClock::advancing(1_700_002_999, 1),
        );
        assert!(matches!(
            pk_expired_during_signing.acquire(&appraisal, &cred),
            Err(ExecutionError::AuthDenied(_))
        ));
        assert_eq!(pk_expired_during_signing.auth_provider_ref().calls, 1);
        assert_eq!(pk_expired_during_signing.transport_ref().auth_calls, 0);
        assert_eq!(pk_expired_during_signing.transport_ref().closed, 1);

        // UserCertificate valid until 1_700_003_600 while BoundCredential expires at 1_700_003_000:
        // signing drifts across 1_700_003_000 -> must fail closed BEFORE transport.authenticate.
        let long_lived_cert_nonce = derive_test_nonce(0x5553_4552_4C4F_4E47);
        let long_lived_cert_blob = OpenSshCertificate::encode_ed25519_cert_v01(
            &long_lived_cert_nonce,
            &[0x56; 32],
            13,
            OPENSSH_CERT_TYPE_USER,
            "user-cert-longer-than-cred",
            &["munio_svc"],
            1_700_000_000,
            1_700_003_600,
            &[],
            &[],
            user_ca_key,
            b"user-ca-sig",
        )?;
        let long_lived_cred = make_credential(try_sha512(&long_lived_cert_blob)?)?;
        let long_lived_cfg = SshConnectorConfig::new(
            cfg.endpoint().clone(),
            cfg.host_identity_policy().clone(),
            SshAuthMechanism::UserCertificate(SshUserCertificateAuth {
                username: "munio_svc".to_owned(),
                cert_algorithm: "ssh-ed25519-cert-v01@openssh.com".to_owned(),
                cert_blob: long_lived_cert_blob,
                ca_public_key_sha512: user_ca_pin,
            }),
            cfg.adapter().clone(),
            *cfg.channel_limits(),
        )?;
        let mut uc_cred_expired_during_signing = SshConnector::new(
            long_lived_cfg,
            StubTransport {
                obs: good_obs.clone(),
                next_output: Err(SshError::Transport("unused")),
                auth_fail: false,
                auth_calls: 0,
                closed: 0,
            },
            StubAuthProvider {
                calls: 0,
                fail: false,
            },
            StubCaVerifier,
            StubClock::advancing(1_700_002_999, 1),
        );
        assert!(matches!(
            uc_cred_expired_during_signing.acquire(&appraisal, &long_lived_cred),
            Err(ExecutionError::AuthDenied(_))
        ));
        assert_eq!(uc_cred_expired_during_signing.auth_provider_ref().calls, 1);
        assert_eq!(uc_cred_expired_during_signing.transport_ref().auth_calls, 0);
        assert_eq!(uc_cred_expired_during_signing.transport_ref().closed, 1);

        // Non-zero clock_uncertainty_secs configuration and floor invariants.
        assert_eq!(cfg.clock_uncertainty_secs(), 0);
        assert_eq!(host_ca_cfg.clock_uncertainty_secs(), 30);
        assert!(matches!(
            host_ca_cfg.clone().with_clock_uncertainty_secs(29),
            Err(SshError::Validation(_))
        ));
        assert_eq!(
            host_ca_cfg
                .clone()
                .with_clock_uncertainty_secs(30)?
                .clock_uncertainty_secs(),
            30
        );
        let skewed_cfg = cfg.clone().with_clock_uncertainty_secs(30)?;
        assert_eq!(skewed_cfg.clock_uncertainty_secs(), 30);

        // At 1_700_002_970 with uncertainty=30, latest=1_700_003_000 == expires_at -> refused.
        let mut skewed_refused = SshConnector::new(
            skewed_cfg.clone(),
            StubTransport {
                obs: good_obs.clone(),
                next_output: Err(SshError::Transport("unused")),
                auth_fail: false,
                auth_calls: 0,
                closed: 0,
            },
            StubAuthProvider {
                calls: 0,
                fail: false,
            },
            StubCaVerifier,
            StubClock::fixed(1_700_002_970),
        );
        assert!(matches!(
            skewed_refused.acquire(&appraisal, &cred),
            Err(ExecutionError::AuthDenied(_))
        ));
        assert_eq!(skewed_refused.auth_provider_ref().calls, 0);
        assert_eq!(skewed_refused.transport_ref().auth_calls, 0);
        assert_eq!(skewed_refused.transport_ref().closed, 1);

        // At 1_700_002_969 with uncertainty=30, latest=1_700_002_999 < expires_at -> admitted.
        let mut skewed_admitted = SshConnector::new(
            skewed_cfg,
            StubTransport {
                obs: good_obs.clone(),
                next_output: Err(SshError::Transport("unused")),
                auth_fail: false,
                auth_calls: 0,
                closed: 0,
            },
            StubAuthProvider {
                calls: 0,
                fail: false,
            },
            StubCaVerifier,
            StubClock::fixed(1_700_002_969),
        );
        let skewed_sess = skewed_admitted.acquire(&appraisal, &cred)?;
        assert_eq!(skewed_admitted.transport_ref().auth_calls, 1);
        skewed_admitted.release(skewed_sess);
        assert_eq!(skewed_admitted.transport_ref().closed, 1);

        // 5. Failing clock (both post-connect and pre-auth) fails closed and closes connection.
        let mut broken_clock_post = SshConnector::new(
            cfg.clone(),
            StubTransport {
                obs: good_obs.clone(),
                next_output: Err(SshError::Transport("unused")),
                auth_fail: false,
                auth_calls: 0,
                closed: 0,
            },
            StubAuthProvider {
                calls: 0,
                fail: false,
            },
            StubCaVerifier,
            StubClock::failing_at(0, 1_700_000_100),
        );
        assert!(matches!(
            broken_clock_post.acquire(&appraisal, &cred),
            Err(ExecutionError::Validation(_))
        ));
        assert_eq!(broken_clock_post.transport_ref().closed, 1);

        let mut broken_clock_pre_auth = SshConnector::new(
            cfg,
            StubTransport {
                obs: good_obs,
                next_output: Err(SshError::Transport("unused")),
                auth_fail: false,
                auth_calls: 0,
                closed: 0,
            },
            StubAuthProvider {
                calls: 0,
                fail: false,
            },
            StubCaVerifier,
            StubClock::failing_at(1, 1_700_000_100),
        );
        assert!(matches!(
            broken_clock_pre_auth.acquire(&appraisal, &cred),
            Err(ExecutionError::Validation(_))
        ));
        assert_eq!(broken_clock_pre_auth.transport_ref().closed, 1);

        // 6. SystemSshClock returns post-epoch Unix seconds and helper rejects pre-epoch times.
        let sys_now = SystemSshClock.now_unix()?;
        assert!(sys_now > 1_700_000_000);
        let before_epoch = UNIX_EPOCH.checked_sub(Duration::from_secs(1));
        if let Some(pre) = before_epoch {
            assert!(matches!(
                system_time_to_unix_secs(pre),
                Err(SshError::Validation(_))
            ));
        }
        Ok(())
    }
}
