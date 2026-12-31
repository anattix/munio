//! Concrete [`munio_execution::AgentlessConnector`] implementation for SSH-2.0 enforcing hybrid
//! post-quantum KEX, zero-TOFU host identity verification, session-bound non-password
//! authentication, fixed signed adapter execution over canonical MCJ-1 stdin, and distinct exit
//! status / signal / truncation accounting.

use std::time::{SystemTime, UNIX_EPOCH};

use munio_contracts::digest::Sha512Digest;
use munio_crypto::digest::try_sha512;
use munio_execution::{
    AgentlessConnector, AgentlessStepInput, BoundCredential, ConnectorStepResult,
    ConnectorTransport, ExecutionError, MAX_BOUND_CREDENTIAL_LIFETIME_SECS,
    NegotiatedTransportProperties, PostconditionResult, RebootBootObservation,
    VerifiedTransportAppraisal,
};

use crate::adapter::{
    AdapterEvidenceContext, AdapterResponse, FixedSignedAdapter, TypedSshOperation,
    parse_adapter_response,
};
use crate::auth::{
    MAX_USER_CERT_LIFETIME_SECS, SshAuthMechanism, SshAuthProvider, SshUserCaVerifier,
    validate_auth_mechanism_default_with_span, validate_auth_mechanism_structural,
    validate_auth_mechanism_with_legacy, verify_credential_binding,
};
use crate::channel::{ChannelLimits, ChannelOutput, ExitOutcome};
use crate::error::SshError;
use crate::host_identity::{
    MAX_CLOCK_UNCERTAINTY_SECS, SshHostCaVerifier, SshHostIdentityPolicy,
    check_cert_validity_window,
};
use crate::transport::{
    SshEndpoint, SshHostSignatureVerifier, SshKexProbeResult, SshOperationDeadline,
    SshOperationTimeouts, SshTransport, SshTransportPolicy, VerifiedSshHandshake,
};

const _: () = {
    assert!(MAX_CLOCK_UNCERTAINTY_SECS * 2 < MAX_BOUND_CREDENTIAL_LIFETIME_SECS);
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
    user_cert_validity_span: Option<u64>,
    adapter: FixedSignedAdapter,
    channel_limits: ChannelLimits,
    operation_timeouts: SshOperationTimeouts,
    clock_uncertainty_secs: u64,
}

fn validate_connector_clock_uncertainty(
    host_identity_policy: &SshHostIdentityPolicy,
    user_cert_validity_span: Option<u64>,
    clock_uncertainty_secs: u64,
) -> Result<(), SshError> {
    if clock_uncertainty_secs < host_identity_policy.clock_uncertainty_secs() {
        return Err(SshError::Validation(
            "connector clock_uncertainty_secs must not be smaller than host identity policy floor",
        ));
    }
    if clock_uncertainty_secs > MAX_CLOCK_UNCERTAINTY_SECS {
        return Err(SshError::Validation(
            "connector clock_uncertainty_secs exceeds MAX_CLOCK_UNCERTAINTY_SECS ceiling",
        ));
    }
    if let Some(span) = user_cert_validity_span
        && clock_uncertainty_secs.saturating_mul(2) >= span
    {
        return Err(SshError::Validation(
            "connector clock_uncertainty_secs leaves no valid window for configured user certificate",
        ));
    }
    Ok(())
}

impl SshConnectorConfig {
    /// Construct a validated SSH connector configuration under default modern-only client
    /// authentication policy.
    ///
    /// Enforces:
    /// - Zero-TOFU host identity policy invariants (`PinnedHostKey` or `PinnedHostCa`), including
    ///   endpoint-host binding for `PinnedHostCa`;
    /// - Unconditional refusal of password, keyboard-interactive, `none`, and non-default legacy
    ///   client auth algorithms;
    /// - Bounded RFC 4254 channel stdout/stderr ceilings and default per-phase operation timeouts.
    ///
    /// Initializes the conservative credential clock-uncertainty margin from
    /// [`SshHostIdentityPolicy::clock_uncertainty_secs`] (`0` seconds for direct
    /// [`SshHostIdentityPolicy::PinnedHostKey`] pins, or the Host CA policy's configured margin
    /// for [`SshHostIdentityPolicy::PinnedHostCa`]). Callers using direct host-key pins that want
    /// non-zero credential/user-cert skew protection should construct with
    /// [`Self::new_with_clock_uncertainty`] or call [`Self::with_clock_uncertainty_secs`].
    ///
    /// # Errors
    ///
    /// Returns [`SshError::LegacyMechanismRefused`], [`SshError::HostCertificateInvalid`],
    /// [`SshError::Wire`], or [`SshError::Validation`].
    pub fn new(
        endpoint: SshEndpoint,
        host_identity_policy: SshHostIdentityPolicy,
        auth_mechanism: SshAuthMechanism,
        adapter: FixedSignedAdapter,
        channel_limits: ChannelLimits,
    ) -> Result<Self, SshError> {
        let clock_uncertainty_secs = host_identity_policy.clock_uncertainty_secs();
        Self::new_with_clock_uncertainty(
            endpoint,
            host_identity_policy,
            auth_mechanism,
            adapter,
            channel_limits,
            clock_uncertainty_secs,
        )
    }

    /// Construct a validated SSH connector configuration under default modern-only client
    /// authentication policy with an explicit validated `clock_uncertainty_secs` margin
    /// (`host_identity_policy.clock_uncertainty_secs()..=MAX_CLOCK_UNCERTAINTY_SECS` and strictly
    /// less than half of any configured user certificate validity span).
    ///
    /// # Errors
    ///
    /// Returns [`SshError::LegacyMechanismRefused`], [`SshError::HostCertificateInvalid`],
    /// [`SshError::Wire`], or [`SshError::Validation`].
    pub fn new_with_clock_uncertainty(
        endpoint: SshEndpoint,
        host_identity_policy: SshHostIdentityPolicy,
        auth_mechanism: SshAuthMechanism,
        adapter: FixedSignedAdapter,
        channel_limits: ChannelLimits,
        clock_uncertainty_secs: u64,
    ) -> Result<Self, SshError> {
        host_identity_policy.validate_for_endpoint_host(endpoint.host())?;
        let user_cert_validity_span = validate_auth_mechanism_default_with_span(&auth_mechanism)?;
        channel_limits.validate()?;
        validate_connector_clock_uncertainty(
            &host_identity_policy,
            user_cert_validity_span,
            clock_uncertainty_secs,
        )?;
        Ok(Self {
            endpoint,
            host_identity_policy,
            auth_mechanism,
            user_cert_validity_span,
            adapter,
            channel_limits,
            operation_timeouts: SshOperationTimeouts::default(),
            clock_uncertainty_secs,
        })
    }

    /// Construct a validated SSH connector configuration permitting a structurally valid legacy
    /// client authentication algorithm from [`crate::wire::SSH_HOST_KEY_BINDINGS`] (such as
    /// `rsa-sha2-512` or `ecdsa-sha2-nistp256-cert-v01@openssh.com`).
    ///
    /// Prohibited mechanisms (`Password`, `KeyboardInteractive`, `None`) remain unconditionally
    /// refused here, and [`SshConnector::acquire`] still fails closed before dialing unless the
    /// active [`VerifiedTransportAppraisal::legacy_algorithm_allowlist`] explicitly authorizes
    /// the configured legacy client algorithm.
    ///
    /// # Errors
    ///
    /// Returns [`SshError::LegacyMechanismRefused`], [`SshError::HostCertificateInvalid`],
    /// [`SshError::Wire`], or [`SshError::Validation`].
    pub fn new_with_legacy_client_auth(
        endpoint: SshEndpoint,
        host_identity_policy: SshHostIdentityPolicy,
        auth_mechanism: SshAuthMechanism,
        adapter: FixedSignedAdapter,
        channel_limits: ChannelLimits,
    ) -> Result<Self, SshError> {
        host_identity_policy.validate_for_endpoint_host(endpoint.host())?;
        let user_cert_validity_span = validate_auth_mechanism_structural(&auth_mechanism)?;
        channel_limits.validate()?;
        let clock_uncertainty_secs = host_identity_policy.clock_uncertainty_secs();
        validate_connector_clock_uncertainty(
            &host_identity_policy,
            user_cert_validity_span,
            clock_uncertainty_secs,
        )?;
        Ok(Self {
            endpoint,
            host_identity_policy,
            auth_mechanism,
            user_cert_validity_span,
            adapter,
            channel_limits,
            operation_timeouts: SshOperationTimeouts::default(),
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

    /// Configured bounded per-phase operation timeouts.
    #[must_use]
    pub const fn operation_timeouts(&self) -> SshOperationTimeouts {
        self.operation_timeouts
    }

    /// Override per-phase operation timeouts after verifying every phase is non-zero and within
    /// its hard ceiling.
    ///
    /// # Errors
    ///
    /// Returns [`SshError::Validation`] if any configured timeout violates its bounds.
    pub fn with_operation_timeouts(
        mut self,
        operation_timeouts: SshOperationTimeouts,
    ) -> Result<Self, SshError> {
        operation_timeouts.validate()?;
        self.operation_timeouts = operation_timeouts;
        Ok(self)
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
    /// The margin may be increased above [`SshHostIdentityPolicy::clock_uncertainty_secs`] up to
    /// [`MAX_CLOCK_UNCERTAINTY_SECS`], provided it still leaves a non-empty validity window for
    /// any configured user certificate (`2 * clock_uncertainty_secs < valid_before - valid_after`).
    ///
    /// # Errors
    ///
    /// Returns [`SshError::Validation`] if `clock_uncertainty_secs` is smaller than
    /// `self.host_identity_policy.clock_uncertainty_secs()`, exceeds
    /// [`MAX_CLOCK_UNCERTAINTY_SECS`], or exhausts a configured user certificate's validity window.
    pub fn with_clock_uncertainty_secs(
        mut self,
        clock_uncertainty_secs: u64,
    ) -> Result<Self, SshError> {
        validate_connector_clock_uncertainty(
            &self.host_identity_policy,
            self.user_cert_validity_span,
            clock_uncertainty_secs,
        )?;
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
    host_identity_kind: &'static str,
    credential_plan_digest: Sha512Digest,
    credential_step_id: String,
    credential_target_id: String,
    credential_validity_window: (u64, u64, u64),
    user_cert_validity_window: Option<(u64, u64, u64)>,
    cert_expiry_cap_unix: Option<u64>,
    negotiated_client_auth_legacy: Option<String>,
    poison_reason: Option<SshError>,
    last_channel_output: Option<ChannelOutput>,
}

impl<C> SshSession<C> {
    /// Verified live SSH handshake parameters (banner, KEX, pinned host identity, raw session ID
    /// and `SHA-512(H)`).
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

    /// Returns `true` after any post-execution failure (transport drop, deadline expiry,
    /// channel/output violation, non-zero exit, signal termination, missing exit, or tampered
    /// adapter response) has permanently poisoned this session against further reuse.
    #[must_use]
    pub const fn is_poisoned(&self) -> bool {
        self.poison_reason.is_some()
    }

    /// Original [`SshError`] that permanently poisoned this session, preserving the exact failure
    /// category (for example [`SshError::Integrity`] vs [`SshError::Channel`] vs
    /// [`SshError::ConnectionLost`]) on subsequent reuse attempts.
    #[must_use]
    pub const fn poison_reason(&self) -> Option<&SshError> {
        self.poison_reason.as_ref()
    }

    /// Returns `false` unconditionally: SSH targets (including Windows in-box OpenSSH) never claim
    /// PowerShell JEA equivalence.
    #[must_use]
    pub const fn is_jea_equivalent(&self) -> bool {
        false
    }
}

/// SSH-2.0 [`AgentlessConnector`] policy layer parameterized by pluggable transport,
/// session-bound auth provider, Host CA signature verifier, User CA signature verifier, host
/// exchange-hash signature verifier, and trusted fresh clock source.
pub struct SshConnector<T, A, V, U, S, C = SystemSshClock> {
    config: SshConnectorConfig,
    transport: T,
    auth_provider: A,
    ca_verifier: V,
    user_ca_verifier: U,
    host_sig_verifier: S,
    clock: C,
}

impl<T, A, V, U, S, C> SshConnector<T, A, V, U, S, C> {
    /// Construct a new [`SshConnector`] with a validated [`SshConnectorConfig`], cryptographic
    /// Host CA, User CA, and host exchange-hash signature verifiers, and fresh [`SshClock`] time
    /// source.
    #[must_use]
    pub const fn new(
        config: SshConnectorConfig,
        transport: T,
        auth_provider: A,
        ca_verifier: V,
        user_ca_verifier: U,
        host_sig_verifier: S,
        clock: C,
    ) -> Self {
        Self {
            config,
            transport,
            auth_provider,
            ca_verifier,
            user_ca_verifier,
            host_sig_verifier,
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

    /// Borrow the OpenSSH user-certificate User CA signature verifier.
    #[must_use]
    pub const fn user_ca_verifier_ref(&self) -> &U {
        &self.user_ca_verifier
    }

    /// Borrow the host exchange-hash signature verifier.
    #[must_use]
    pub const fn host_sig_verifier_ref(&self) -> &S {
        &self.host_sig_verifier
    }
}

impl<T, A, V, U, S, C> SshConnector<T, A, V, U, S, C>
where
    T: SshTransport,
    C: SshClock,
{
    /// Execute a bounded, non-secret `SSH_MSG_KEXINIT` capability probe against the configured
    /// endpoint.
    ///
    /// Transmits zero credentials and never starts step execution.
    ///
    /// # Errors
    ///
    /// Returns [`SshError::Transport`], [`SshError::Wire`], or [`SshError::Validation`].
    pub fn probe_kexinit(&mut self) -> Result<SshKexProbeResult, SshError> {
        let now_before = self.clock.now_unix()?;
        let deadline = SshOperationDeadline::bounded(
            now_before,
            self.config.operation_timeouts().probe_secs,
            None,
        )?;
        let res = self
            .transport
            .probe_kexinit(self.config.endpoint(), deadline)?;
        let now_after = self.clock.now_unix()?;
        if deadline.is_expired_at(now_after) {
            return Err(SshError::Transport("ssh kexinit probe exceeded deadline"));
        }
        Ok(res)
    }

    fn run_typed_operation(
        &mut self,
        session: &mut SshSession<T::Connection>,
        operation: TypedSshOperation,
        input: &AgentlessStepInput,
    ) -> Result<AdapterResponse, SshError> {
        if let Some(reason) = session.poison_reason.as_ref() {
            return Err(reason.clone());
        }
        if input.plan_digest != session.credential_plan_digest
            || input.step_id != session.credential_step_id
            || input.target_id != session.credential_target_id
        {
            return Err(SshError::Integrity(
                "agentless step input does not match session BoundCredential scope",
            ));
        }

        let now_before = self.clock.now_unix()?;
        session.handshake.revalidate_host_cert_at(now_before)?;
        let (cred_issued_at, cred_expires_at, cred_uncertainty) =
            session.credential_validity_window;
        let cred_earliest = now_before.checked_sub(cred_uncertainty);
        let cred_latest = now_before.checked_add(cred_uncertainty);
        if cred_earliest.is_none_or(|t| t < cred_issued_at)
            || cred_latest.is_none_or(|t| t >= cred_expires_at)
        {
            return Err(SshError::AuthFailed(
                "step-bound credential expired during active session",
            ));
        }
        if let Some((valid_after, valid_before, clock_uncertainty_secs)) =
            session.user_cert_validity_window
        {
            check_cert_validity_window(
                valid_after,
                valid_before,
                MAX_USER_CERT_LIFETIME_SECS,
                now_before,
                clock_uncertainty_secs,
            )
            .map_err(|_| {
                SshError::AuthFailed("ssh user certificate expired during active session")
            })?;
        }
        let exec_deadline = SshOperationDeadline::bounded(
            now_before,
            self.config.operation_timeouts().exec_secs,
            session.cert_expiry_cap_unix,
        )?;

        let stdin_bytes = operation.encode_structured_stdin(input)?;
        let request_sha512 = try_sha512(&stdin_bytes)
            .map_err(|_| SshError::Validation("failed to hash structured adapter stdin"))?;
        let exec_cmd = self.config.adapter().exec_command(operation);
        let exec_result = self.transport.exec_fixed_adapter(
            &mut session.conn,
            &exec_cmd,
            &stdin_bytes,
            *self.config.channel_limits(),
            exec_deadline,
        );
        let res = (|| -> Result<AdapterResponse, SshError> {
            let output = exec_result?;
            let now_after = self.clock.now_unix()?;
            if exec_deadline.is_expired_at(now_after) {
                return Err(SshError::ConnectionLost(
                    "ssh fixed adapter execution exceeded operation deadline",
                ));
            }
            output.validate(*self.config.channel_limits())?;
            session.last_channel_output = Some(output.clone());

            if output.stdout_truncated {
                return Err(SshError::Channel(
                    "ssh fixed adapter stdout was truncated; refusing partial structured output",
                ));
            }

            let evidence_ctx = AdapterEvidenceContext {
                request_sha512,
                session_id_sha512: session.handshake.session_id_sha512(),
                host_identity_kind: session.host_identity_kind,
                host_identity_sha512: session.handshake.verified_host_identity(),
            };

            match &output.exit {
                ExitOutcome::ExitStatus(0) => parse_adapter_response(
                    self.config.adapter(),
                    operation,
                    input,
                    &output.stdout,
                    &evidence_ctx,
                ),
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
        })();
        if let Err(ref err) = res {
            session.poison_reason = Some(err.clone());
        }
        res
    }
}

impl<T, A, V, U, S, C> AgentlessConnector for SshConnector<T, A, V, U, S, C>
where
    T: SshTransport,
    A: SshAuthProvider,
    V: SshHostCaVerifier,
    U: SshUserCaVerifier,
    S: SshHostSignatureVerifier,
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

        validate_auth_mechanism_with_legacy(
            self.config.auth_mechanism(),
            appraisal.legacy_algorithm_allowlist(),
        )
        .map_err(SshError::into_execution_error)?;

        let now_before_connect = self
            .clock
            .now_unix()
            .map_err(SshError::into_execution_error)?;
        let connect_deadline = SshOperationDeadline::bounded(
            now_before_connect,
            self.config.operation_timeouts().connect_secs,
            None,
        )
        .map_err(SshError::into_execution_error)?;

        let (mut conn, obs) = self
            .transport
            .connect(&policy, connect_deadline)
            .map_err(SshError::into_execution_error)?;

        let now_after_connect = match self.clock.now_unix() {
            Ok(ts) => ts,
            Err(err) => {
                self.transport.close(conn);
                return Err(err.into_execution_error());
            }
        };
        if connect_deadline.is_expired_at(now_after_connect) {
            self.transport.close(conn);
            return Err(
                SshError::Transport("ssh connect exceeded operation deadline")
                    .into_execution_error(),
            );
        }

        let handshake = match VerifiedSshHandshake::verify(
            &obs,
            &policy,
            self.config.adapter().platform(),
            now_after_connect,
            &self.ca_verifier,
            &self.host_sig_verifier,
        ) {
            Ok(h) => h,
            Err(err) => {
                self.transport.close(conn);
                return Err(err.into_execution_error());
            }
        };

        let user_cert_bounds = match verify_credential_binding(
            self.config.auth_mechanism(),
            credential,
            now_after_connect,
            self.config.clock_uncertainty_secs(),
            appraisal.legacy_algorithm_allowlist(),
            &self.user_ca_verifier,
        ) {
            Ok(bounds) => bounds,
            Err(err) => {
                self.transport.close(conn);
                return Err(err.into_execution_error());
            }
        };

        let auth_token = match self.auth_provider.acquire_auth_token(
            self.config.auth_mechanism(),
            handshake.session_id(),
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
            appraisal.legacy_algorithm_allowlist(),
            &self.user_ca_verifier,
        ) {
            drop(auth_token);
            self.transport.close(conn);
            return Err(err.into_execution_error());
        }

        let cred_cap = credential
            .expires_at_unix()
            .saturating_sub(self.config.clock_uncertainty_secs());
        let mut cap = cred_cap;
        if let Some(host_cap) = handshake.host_cert_expiry_cap_unix() {
            cap = cap.min(host_cap);
        }
        if let Some((_, vb)) = user_cert_bounds {
            cap = cap.min(vb.saturating_sub(self.config.clock_uncertainty_secs()));
        }
        let cert_expiry_cap_unix = Some(cap);
        let auth_deadline = match SshOperationDeadline::bounded(
            now_before_auth,
            self.config.operation_timeouts().auth_secs,
            cert_expiry_cap_unix,
        ) {
            Ok(d) => d,
            Err(err) => {
                drop(auth_token);
                self.transport.close(conn);
                return Err(err.into_execution_error());
            }
        };

        let auth_res = self.transport.authenticate(
            &mut conn,
            self.config.auth_mechanism(),
            &auth_token,
            auth_deadline,
        );
        drop(auth_token);
        if let Err(err) = auth_res {
            self.transport.close(conn);
            return Err(err.into_execution_error());
        }

        let now_after_auth = match self.clock.now_unix() {
            Ok(ts) => ts,
            Err(err) => {
                self.transport.close(conn);
                return Err(err.into_execution_error());
            }
        };
        if let Err(err) = handshake.revalidate_host_cert_at(now_after_auth) {
            self.transport.close(conn);
            return Err(err.into_execution_error());
        }
        if let Err(err) = verify_credential_binding(
            self.config.auth_mechanism(),
            credential,
            now_after_auth,
            self.config.clock_uncertainty_secs(),
            appraisal.legacy_algorithm_allowlist(),
            &self.user_ca_verifier,
        ) {
            self.transport.close(conn);
            return Err(err.into_execution_error());
        }
        if auth_deadline.is_expired_at(now_after_auth) {
            self.transport.close(conn);
            return Err(
                SshError::Transport("ssh authentication exceeded operation deadline")
                    .into_execution_error(),
            );
        }

        let host_identity_kind = if policy.expects_host_certificate() {
            "pinned_host_ca"
        } else {
            "pinned_host_key"
        };
        let credential_validity_window = (
            credential.issued_at_unix(),
            credential.expires_at_unix(),
            self.config.clock_uncertainty_secs(),
        );
        let user_cert_validity_window =
            user_cert_bounds.map(|(va, vb)| (va, vb, self.config.clock_uncertainty_secs()));
        let negotiated_client_auth_legacy = self.config.auth_mechanism().legacy_client_auth_token();

        Ok(SshSession {
            conn,
            endpoint: self.config.endpoint().clone(),
            handshake,
            host_identity_kind,
            credential_plan_digest: credential.plan_digest(),
            credential_step_id: credential.step_id().to_owned(),
            credential_target_id: credential.target_id().to_owned(),
            credential_validity_window,
            user_cert_validity_window,
            cert_expiry_cap_unix,
            negotiated_client_auth_legacy,
            poison_reason: None,
            last_channel_output: None,
        })
    }

    fn negotiated_properties(
        &self,
        session: &Self::Session,
    ) -> Result<NegotiatedTransportProperties, ExecutionError> {
        let mut props = session
            .handshake
            .to_negotiated_properties(&session.endpoint);
        if let Some(ref client_legacy) = session.negotiated_client_auth_legacy
            && !props.negotiated_ssh_algorithms.contains(client_legacy)
        {
            props.negotiated_ssh_algorithms.push(client_legacy.clone());
        }
        Ok(props)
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
        SshHostPrincipalBinding, encode_ed25519_public_key_blob, encode_ssh_signature_blob,
    };
    use crate::transport::{
        SshSessionId, SshTransportObservation, UnverifiedExchangeHashSignature,
    };
    use crate::wire::{SSH_STRICT_KEX_SERVER_EXT, SshKexInit};

    struct StubClock {
        now: Cell<u64>,
        sequence: Vec<u64>,
        fail_after: Option<usize>,
        calls: Cell<usize>,
    }

    impl StubClock {
        const fn fixed(now: u64) -> Self {
            Self {
                now: Cell::new(now),
                sequence: Vec::new(),
                fail_after: None,
                calls: Cell::new(0),
            }
        }

        fn sequence(points: &[u64]) -> Self {
            let start = points.first().copied().unwrap_or(0);
            Self {
                now: Cell::new(start),
                sequence: points.to_vec(),
                fail_after: None,
                calls: Cell::new(0),
            }
        }

        const fn failing_at(call_index: usize, start: u64) -> Self {
            Self {
                now: Cell::new(start),
                sequence: Vec::new(),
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
            if !self.sequence.is_empty() {
                let ts = self
                    .sequence
                    .get(idx)
                    .copied()
                    .unwrap_or_else(|| self.sequence.last().copied().unwrap_or(0));
                return Ok(ts);
            }
            Ok(self.now.get())
        }
    }

    fn digest(b: u8) -> Sha512Digest {
        Sha512Digest::from_bytes([b; 64])
    }

    struct StubCaVerifier;
    impl SshHostCaVerifier for StubCaVerifier {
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

    struct StubUserCaVerifier {
        fail: bool,
    }
    impl StubUserCaVerifier {
        const fn ok() -> Self {
            Self { fail: false }
        }
    }
    impl SshUserCaVerifier for StubUserCaVerifier {
        fn verify_user_cert_signature(
            &self,
            ca_key_blob: &[u8],
            _: &str,
            signed_bytes: &[u8],
            signature: &[u8],
        ) -> Result<(), SshError> {
            if self.fail
                || ca_key_blob.is_empty()
                || signed_bytes.is_empty()
                || signature.is_empty()
            {
                return Err(SshError::AuthFailed("stub user CA signature rejected"));
            }
            Ok(())
        }
    }

    struct StubHostSigVerifier {
        fail: bool,
    }
    impl StubHostSigVerifier {
        const fn ok() -> Self {
            Self { fail: false }
        }
    }
    impl SshHostSignatureVerifier for StubHostSigVerifier {
        fn verify_exchange_hash_signature(
            &self,
            expected_host_key_blob: &[u8],
            _: &str,
            exchange_hash: &[u8],
            signature_bytes: &[u8],
        ) -> Result<(), SshError> {
            if self.fail
                || expected_host_key_blob.is_empty()
                || exchange_hash.is_empty()
                || signature_bytes.is_empty()
            {
                return Err(SshError::HostKeyMismatch);
            }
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
            session_id: &SshSessionId,
            _: &BoundCredential,
        ) -> Result<SshAuthToken, SshError> {
            self.calls += 1;
            if self.fail || session_id.as_bytes().is_empty() {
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
        exec_calls: usize,
        closed: usize,
        last_deadline: Option<SshOperationDeadline>,
    }

    impl StubTransport {
        fn new(obs: SshTransportObservation, next_output: Result<ChannelOutput, SshError>) -> Self {
            Self {
                obs,
                next_output,
                auth_fail: false,
                auth_calls: 0,
                exec_calls: 0,
                closed: 0,
                last_deadline: None,
            }
        }
    }

    impl SshTransport for StubTransport {
        type Connection = u64;

        fn probe_kexinit(
            &mut self,
            _: &SshEndpoint,
            deadline: SshOperationDeadline,
        ) -> Result<SshKexProbeResult, SshError> {
            self.last_deadline = Some(deadline);
            let enc = self.obs.server_kexinit.encode()?;
            SshKexProbeResult::from_wire_probe(&self.obs.server_banner, &enc, None)
        }

        fn connect(
            &mut self,
            policy: &SshTransportPolicy,
            deadline: SshOperationDeadline,
        ) -> Result<(Self::Connection, SshTransportObservation), SshError> {
            self.last_deadline = Some(deadline);
            let mut obs = self.obs.clone();
            obs.client_kexinit = policy.build_client_kexinit(obs.client_kexinit.cookie);
            Ok((1, obs))
        }

        fn authenticate(
            &mut self,
            _: &mut Self::Connection,
            _: &SshAuthMechanism,
            _: &SshAuthToken,
            deadline: SshOperationDeadline,
        ) -> Result<(), SshError> {
            self.last_deadline = Some(deadline);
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
            deadline: SshOperationDeadline,
        ) -> Result<ChannelOutput, SshError> {
            self.last_deadline = Some(deadline);
            self.exec_calls += 1;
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
        let client_pk_blob = encode_ed25519_public_key_blob(&[0x55; 32])?;
        let client_pk_pin = try_sha512(&client_pk_blob)?;
        let endpoint = SshEndpoint::parse("linux01.example:22")?;
        let adapter = FixedSignedAdapter::new(
            AdapterPlatform::Unix,
            "/usr/libexec/munio/munio-ssh-adapter",
            digest(0x44),
        )?;
        let cfg = SshConnectorConfig::new(
            endpoint,
            SshHostIdentityPolicy::PinnedHostKey {
                wire_key_type: "ssh-ed25519".to_owned(),
                expected_sha512: host_pin,
            },
            SshAuthMechanism::PublicKey(SshPublicKeyAuth {
                username: "munio_svc".to_owned(),
                key_algorithm: "ssh-ed25519".to_owned(),
                public_key_blob: client_pk_blob.clone(),
                public_key_sha512: client_pk_pin,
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
        assert_eq!(cfg.operation_timeouts(), SshOperationTimeouts::default());
        assert!(matches!(
            cfg.clone().with_operation_timeouts(SshOperationTimeouts {
                probe_secs: 0,
                ..SshOperationTimeouts::default()
            }),
            Err(SshError::Validation(_))
        ));

        let appraisal = make_appraisal(host_pin)?;
        let cred = make_credential(client_pk_pin)?;
        let exchange_hash = b"connector-unit-exchange-hash-H32".to_vec();
        let session_id_sha512 = try_sha512(&exchange_hash)?;
        let raw_host_sig = UnverifiedExchangeHashSignature {
            signature_algorithm: "ssh-ed25519".to_owned(),
            exchange_hash: exchange_hash.clone(),
            signature_bytes: encode_ssh_signature_blob(
                "ssh-ed25519",
                b"valid-exchange-hash-signature",
            )?,
        };

        // 1. Wrong host key closes connection and NEVER invokes auth provider.
        let wrong_host_blob = encode_ed25519_public_key_blob(&[0x99; 32])?;
        let bad_obs = SshTransportObservation {
            server_banner: "SSH-2.0-OpenSSH_10.0".to_owned(),
            client_kexinit: base_server_kex(&[SSH_PQ_KEX_PREFERRED], &["ssh-ed25519"]),
            server_kexinit: base_server_kex(&[SSH_PQ_KEX_PREFERRED], &["ssh-ed25519"]),
            strict_kex_enforced: true,
            observed_ssh_kex: SSH_PQ_KEX_PREFERRED.to_owned(),
            presented_host_key_blob: Some(wrong_host_blob),
            exchange_hash_signature: Some(raw_host_sig.clone()),
            session_id_sha512,
        };
        let mut conn_bad = SshConnector::new(
            cfg.clone(),
            StubTransport::new(bad_obs, Err(SshError::Transport("unused"))),
            StubAuthProvider {
                calls: 0,
                fail: false,
            },
            StubCaVerifier,
            StubUserCaVerifier::ok(),
            StubHostSigVerifier::ok(),
            StubClock::fixed(1_700_000_100),
        );
        assert_eq!(conn_bad.transport(), ConnectorTransport::Ssh);
        assert!(!conn_bad.user_ca_verifier_ref().fail);
        assert!(!conn_bad.host_sig_verifier_ref().fail);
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
            presented_host_key_blob: Some(host_blob),
            exchange_hash_signature: Some(raw_host_sig.clone()),
            session_id_sha512,
        };
        if let Ok(wrong_cred) = make_credential(digest(0xEE)) {
            let mut c = SshConnector::new(
                cfg.clone(),
                StubTransport::new(good_obs.clone(), Err(SshError::Transport("unused"))),
                StubAuthProvider {
                    calls: 0,
                    fail: false,
                },
                StubCaVerifier,
                StubUserCaVerifier::ok(),
                StubHostSigVerifier::ok(),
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
                StubTransport::new(good_obs.clone(), Err(SshError::Transport("unused"))),
                StubAuthProvider {
                    calls: 0,
                    fail: true,
                },
                StubCaVerifier,
                StubUserCaVerifier::ok(),
                StubHostSigVerifier::ok(),
                StubClock::fixed(1_700_000_100),
            );
            assert!(matches!(
                c.acquire(&appraisal, &cred),
                Err(ExecutionError::AuthDenied(_))
            ));
            assert_eq!(c.transport_ref().closed, 1);
        }

        {
            let mut tr = StubTransport::new(good_obs.clone(), Err(SshError::Transport("unused")));
            tr.auth_fail = true;
            let mut c = SshConnector::new(
                cfg.clone(),
                tr,
                StubAuthProvider {
                    calls: 0,
                    fail: false,
                },
                StubCaVerifier,
                StubUserCaVerifier::ok(),
                StubHostSigVerifier::ok(),
                StubClock::fixed(1_700_000_100),
            );
            assert!(matches!(
                c.acquire(&appraisal, &cred),
                Err(ExecutionError::AuthDenied(_))
            ));
            assert_eq!(c.transport_ref().closed, 1);
        }

        // 3. Valid session exercises exit status, exit signal, truncation, missing exit, poisoning, and release.
        let input = AgentlessStepInput {
            target_id: "host-linux-01".to_owned(),
            step_id: "action-ssh-unit".to_owned(),
            impact_class: ImpactClass::StandardChange,
            plan_digest: digest(0x33),
            sealed_refs: None,
        };
        let mut c = SshConnector::new(
            cfg.clone(),
            StubTransport::new(
                good_obs.clone(),
                Ok(ChannelOutput {
                    stdout: b"{}".to_vec(),
                    stderr: Vec::new(),
                    stdout_truncated: true,
                    stderr_truncated: false,
                    exit: ExitOutcome::ExitStatus(0),
                }),
            ),
            StubAuthProvider {
                calls: 0,
                fail: false,
            },
            StubCaVerifier,
            StubUserCaVerifier::ok(),
            StubHostSigVerifier::ok(),
            StubClock::fixed(1_700_000_100),
        );
        c.clock_mut().now.set(1_700_000_200);
        assert_eq!(c.clock_ref().now.get(), 1_700_000_200);
        assert_eq!(c.config().endpoint().port(), 22);
        let mut sess = c.acquire(&appraisal, &cred)?;
        assert!(!sess.is_jea_equivalent());
        assert!(!sess.is_poisoned());
        assert_eq!(sess.poison_reason(), None);
        assert_eq!(sess.handshake().observed_ssh_kex(), SSH_PQ_KEX_PREFERRED);
        assert!(c.negotiated_properties(&sess).is_ok());

        // Mismatched BoundCredential scope (plan_digest, step_id, target_id) fails closed with
        // IntegrityMismatch BEFORE touching the transport and without poisoning the session.
        let exec_calls_before_scope = c.transport_ref().exec_calls;
        let mut wrong_plan = input.clone();
        wrong_plan.plan_digest = digest(0x99);
        assert!(matches!(
            c.execute_step(&mut sess, &wrong_plan),
            Err(ExecutionError::IntegrityMismatch(_))
        ));
        let mut wrong_step = input.clone();
        wrong_step.step_id = "other-step".to_owned();
        assert!(matches!(
            c.verify_postcondition(&mut sess, &wrong_step),
            Err(ExecutionError::IntegrityMismatch(_))
        ));
        let mut wrong_target = input.clone();
        wrong_target.target_id = "other-host".to_owned();
        assert!(matches!(
            c.probe_boot_identity(&mut sess, &wrong_target),
            Err(ExecutionError::IntegrityMismatch(_))
        ));
        assert_eq!(c.transport_ref().exec_calls, exec_calls_before_scope);
        assert!(!sess.is_poisoned());

        // Truncated stdout fails closed even on exit 0, poisons the session with the original
        // Channel error, and subsequent reuse preserves that Channel error (never collapsing into
        // ConnectionLost) with zero further transport calls.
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
        assert!(sess.is_poisoned());
        assert!(matches!(sess.poison_reason(), Some(SshError::Channel(_))));
        let exec_calls_after_trunc = c.transport_ref().exec_calls;
        assert!(matches!(
            c.execute_step(&mut sess, &input),
            Err(ExecutionError::Connector(_))
        ));
        assert!(matches!(
            c.verify_postcondition(&mut sess, &input),
            Err(ExecutionError::Connector(_))
        ));
        assert!(matches!(
            c.probe_boot_identity(&mut sess, &input),
            Err(ExecutionError::Connector(_))
        ));
        assert_eq!(c.transport_ref().exec_calls, exec_calls_after_trunc);
        c.release(sess);

        // Tampered adapter binary digest poisons the session with `SshError::Integrity` and
        // preserves `ExecutionError::IntegrityMismatch` on every subsequent reuse attempt with
        // zero additional transport calls.
        let mut sess = c.acquire(&appraisal, &cred)?;
        let tampered_stdout = format!(
            "{{\"adapter_binary_sha512\":\"{}\",\"operation\":\"invoke-step\",\"plan_digest\":\"{}\",\"status\":\"applied\",\"step_id\":\"action-ssh-unit\",\"target_id\":\"host-linux-01\"}}",
            digest(0xEE).to_hex(),
            digest(0x33).to_hex(),
        );
        c.transport_mut().next_output = Ok(ChannelOutput {
            stdout: tampered_stdout.into_bytes(),
            stderr: Vec::new(),
            stdout_truncated: false,
            stderr_truncated: false,
            exit: ExitOutcome::ExitStatus(0),
        });
        assert!(matches!(
            c.execute_step(&mut sess, &input),
            Err(ExecutionError::IntegrityMismatch(_))
        ));
        assert!(sess.is_poisoned());
        assert!(matches!(sess.poison_reason(), Some(SshError::Integrity(_))));
        let exec_calls_after_tamper = c.transport_ref().exec_calls;
        assert!(matches!(
            c.execute_step(&mut sess, &input),
            Err(ExecutionError::IntegrityMismatch(_))
        ));
        assert!(matches!(
            c.verify_postcondition(&mut sess, &input),
            Err(ExecutionError::IntegrityMismatch(_))
        ));
        assert!(matches!(
            c.probe_boot_identity(&mut sess, &input),
            Err(ExecutionError::IntegrityMismatch(_))
        ));
        assert_eq!(c.transport_ref().exec_calls, exec_calls_after_tamper);
        c.release(sess);

        // Non-zero exit status fails closed, stays distinct, and poisons the session.
        let mut sess = c.acquire(&appraisal, &cred)?;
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
        assert!(sess.is_poisoned());
        c.release(sess);

        // Signal termination fails closed, stays distinct from exit status, and poisons session.
        let mut sess = c.acquire(&appraisal, &cred)?;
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
        assert!(sess.is_poisoned());
        c.release(sess);

        // Missing exit fails closed and poisons session.
        let mut sess = c.acquire(&appraisal, &cred)?;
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
        assert!(sess.is_poisoned());
        c.release(sess);

        // Hostile transport returning oversized stdout or malformed ExitSignal fails closed
        // BEFORE mutating session.last_channel_output, and poisons the session.
        let mut sess = c.acquire(&appraisal, &cred)?;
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
        assert!(sess.is_poisoned());
        c.release(sess);

        let mut sess = c.acquire(&appraisal, &cred)?;
        let prev_output = sess.last_channel_output().cloned();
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
        assert!(sess.is_poisoned());
        c.release(sess);

        // Mid-flight connection lost maps to ConnectionLost for step & postcondition, poisons
        // the session against subsequent reuse, and returns Err for boot probe.
        let mut sess = c.acquire(&appraisal, &cred)?;
        c.transport_mut().next_output = Err(SshError::ConnectionLost("tcp reset"));
        assert_eq!(
            c.execute_step(&mut sess, &input),
            Ok(ConnectorStepResult::ConnectionLost)
        );
        assert!(sess.is_poisoned());
        assert!(matches!(
            sess.poison_reason(),
            Some(SshError::ConnectionLost(_))
        ));
        let exec_calls_after_drop = c.transport_ref().exec_calls;
        // Even if the transport were to yield Ok afterwards, the poisoned session refuses reuse
        // and preserves the original ConnectionLost outcome with zero transport calls.
        c.transport_mut().next_output = Ok(ChannelOutput {
            stdout: b"{}".to_vec(),
            stderr: Vec::new(),
            stdout_truncated: false,
            stderr_truncated: false,
            exit: ExitOutcome::ExitStatus(0),
        });
        assert_eq!(
            c.verify_postcondition(&mut sess, &input),
            Ok(PostconditionResult::ConnectionLost)
        );
        assert!(matches!(
            c.probe_boot_identity(&mut sess, &input),
            Err(ExecutionError::Connector(_))
        ));
        assert_eq!(c.transport_ref().exec_calls, exec_calls_after_drop);

        c.release(sess);
        assert_eq!(c.transport_ref().closed, 8);

        // 4. Fresh post-connect, pre-auth, and post-auth clock sampling rejects certs/creds that
        // expire during acquire_auth_token or authenticate.
        let user_ca_key = encode_ed25519_public_key_blob(&[0x71; 32])?;
        let user_ca_pin = try_sha512(&user_ca_key)?;
        let user_ca_sig = encode_ssh_signature_blob("ssh-ed25519", b"user-ca-sig")?;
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
            &user_ca_key,
            &user_ca_sig,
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
        // Failing User CA signature verifier aborts UserCertificate acquire before auth_provider.
        let mut rejected_user_ca = SshConnector::new(
            advancing_cfg.clone(),
            StubTransport::new(good_obs.clone(), Err(SshError::Transport("unused"))),
            StubAuthProvider {
                calls: 0,
                fail: false,
            },
            StubCaVerifier,
            StubUserCaVerifier { fail: true },
            StubHostSigVerifier::ok(),
            StubClock::fixed(1_700_000_100),
        );
        assert!(rejected_user_ca.user_ca_verifier_ref().fail);
        assert!(matches!(
            rejected_user_ca.acquire(&appraisal, &user_cred),
            Err(ExecutionError::AuthDenied(_))
        ));
        assert_eq!(rejected_user_ca.auth_provider_ref().calls, 0);
        assert_eq!(rejected_user_ca.transport_ref().auth_calls, 0);
        assert_eq!(rejected_user_ca.transport_ref().closed, 1);

        // Call 0 (before connect) = 100, call 1 (after connect) = 101 (valid), call 2 (pre-auth)
        // = 3_600 (expired) -> must reject BEFORE transport.authenticate and close conn.
        let mut mid_acquire_expiring = SshConnector::new(
            advancing_cfg.clone(),
            StubTransport::new(good_obs.clone(), Err(SshError::Transport("unused"))),
            StubAuthProvider {
                calls: 0,
                fail: false,
            },
            StubCaVerifier,
            StubUserCaVerifier::ok(),
            StubHostSigVerifier::ok(),
            StubClock::sequence(&[1_700_000_100, 1_700_000_101, 1_700_003_600]),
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
        let host_ca_key = encode_ed25519_public_key_blob(&[0x72; 32])?;
        let host_ca_pin = try_sha512(&host_ca_key)?;
        let host_ca_sig = encode_ssh_signature_blob("ssh-ed25519", b"host-ca-sig")?;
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
            &host_ca_key,
            &host_ca_sig,
        )?;
        let host_ca_appraisal = make_appraisal(host_ca_pin)?;
        let host_ca_cfg = SshConnectorConfig::new(
            cfg.endpoint().clone(),
            SshHostIdentityPolicy::PinnedHostCa(SshHostCaPolicy {
                ca_key_sha512: host_ca_pin,
                expected_principal: "linux01.example".to_owned(),
                principal_binding: SshHostPrincipalBinding::MatchEndpoint,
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
            exchange_hash_signature: Some(raw_host_sig),
            session_id_sha512,
        };
        let mut expiring_host_cert_conn = SshConnector::new(
            host_ca_cfg.clone(),
            StubTransport::new(host_ca_obs.clone(), Err(SshError::Transport("unused"))),
            StubAuthProvider {
                calls: 0,
                fail: false,
            },
            StubCaVerifier,
            StubUserCaVerifier::ok(),
            StubHostSigVerifier::ok(),
            StubClock::sequence(&[1_700_000_100, 1_700_000_101, 1_700_003_600]),
        );
        assert!(matches!(
            expiring_host_cert_conn.acquire(&host_ca_appraisal, &cred),
            Err(ExecutionError::HostCertificateInvalid(_))
        ));
        assert_eq!(expiring_host_cert_conn.auth_provider_ref().calls, 1);
        assert_eq!(expiring_host_cert_conn.transport_ref().auth_calls, 0);
        assert_eq!(expiring_host_cert_conn.transport_ref().closed, 1);

        // Post-auth expiry: credential expires during `transport.authenticate` -> rejected and closed.
        let mut post_auth_cred_expired = SshConnector::new(
            cfg.clone(),
            StubTransport::new(good_obs.clone(), Err(SshError::Transport("unused"))),
            StubAuthProvider {
                calls: 0,
                fail: false,
            },
            StubCaVerifier,
            StubUserCaVerifier::ok(),
            StubHostSigVerifier::ok(),
            StubClock::sequence(&[1_700_002_990, 1_700_002_991, 1_700_002_992, 1_700_003_000]),
        );
        assert!(matches!(
            post_auth_cred_expired.acquire(&appraisal, &cred),
            Err(ExecutionError::AuthDenied(_))
        ));
        assert_eq!(post_auth_cred_expired.transport_ref().auth_calls, 1);
        assert_eq!(post_auth_cred_expired.transport_ref().closed, 1);

        // 4b. PublicKey BoundCredential expiry is enforced both post-connect and pre-auth,
        // including when clock_uncertainty_secs is non-zero or when a user certificate outlives
        // its step-bound credential.
        let mut pk_expired_during_connect = SshConnector::new(
            cfg.clone(),
            StubTransport::new(good_obs.clone(), Err(SshError::Transport("unused"))),
            StubAuthProvider {
                calls: 0,
                fail: false,
            },
            StubCaVerifier,
            StubUserCaVerifier::ok(),
            StubHostSigVerifier::ok(),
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
            StubTransport::new(good_obs.clone(), Err(SshError::Transport("unused"))),
            StubAuthProvider {
                calls: 0,
                fail: false,
            },
            StubCaVerifier,
            StubUserCaVerifier::ok(),
            StubHostSigVerifier::ok(),
            StubClock::sequence(&[1_700_002_998, 1_700_002_999, 1_700_003_000]),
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
            &user_ca_key,
            &user_ca_sig,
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
            StubTransport::new(good_obs.clone(), Err(SshError::Transport("unused"))),
            StubAuthProvider {
                calls: 0,
                fail: false,
            },
            StubCaVerifier,
            StubUserCaVerifier::ok(),
            StubHostSigVerifier::ok(),
            StubClock::sequence(&[1_700_002_998, 1_700_002_999, 1_700_003_000]),
        );
        assert!(matches!(
            uc_cred_expired_during_signing.acquire(&appraisal, &long_lived_cred),
            Err(ExecutionError::AuthDenied(_))
        ));
        assert_eq!(uc_cred_expired_during_signing.auth_provider_ref().calls, 1);
        assert_eq!(uc_cred_expired_during_signing.transport_ref().auth_calls, 0);
        assert_eq!(uc_cred_expired_during_signing.transport_ref().closed, 1);

        // Non-zero clock_uncertainty_secs configuration, ceiling, floor, and user-cert window
        // invariants.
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
        assert_eq!(
            cfg.clone()
                .with_clock_uncertainty_secs(MAX_CLOCK_UNCERTAINTY_SECS)?
                .clock_uncertainty_secs(),
            MAX_CLOCK_UNCERTAINTY_SECS
        );
        assert!(matches!(
            cfg.clone()
                .with_clock_uncertainty_secs(MAX_CLOCK_UNCERTAINTY_SECS + 1),
            Err(SshError::Validation(_))
        ));
        let explicit_skew_cfg = SshConnectorConfig::new_with_clock_uncertainty(
            cfg.endpoint().clone(),
            cfg.host_identity_policy().clone(),
            cfg.auth_mechanism().clone(),
            cfg.adapter().clone(),
            *cfg.channel_limits(),
            45,
        )?;
        assert_eq!(explicit_skew_cfg.clock_uncertainty_secs(), 45);
        assert!(matches!(
            SshConnectorConfig::new_with_clock_uncertainty(
                cfg.endpoint().clone(),
                host_ca_cfg.host_identity_policy().clone(),
                cfg.auth_mechanism().clone(),
                cfg.adapter().clone(),
                *cfg.channel_limits(),
                29,
            ),
            Err(SshError::Validation(_))
        ));
        // Short 60-second user certificate fails when `2 * clock_uncertainty_secs >= 60`
        // (`30` fails, `29` succeeds) both at construction and via `with_clock_uncertainty_secs`.
        let short_cert_nonce = derive_test_nonce(0x5553_4552_5348_5254);
        let short_user_cert_blob = OpenSshCertificate::encode_ed25519_cert_v01(
            &short_cert_nonce,
            &[0x57; 32],
            14,
            OPENSSH_CERT_TYPE_USER,
            "user-cert-60s",
            &["munio_svc"],
            1_700_000_000,
            1_700_000_060,
            &[],
            &[],
            &user_ca_key,
            &user_ca_sig,
        )?;
        let short_user_auth = SshAuthMechanism::UserCertificate(SshUserCertificateAuth {
            username: "munio_svc".to_owned(),
            cert_algorithm: "ssh-ed25519-cert-v01@openssh.com".to_owned(),
            cert_blob: short_user_cert_blob,
            ca_public_key_sha512: user_ca_pin,
        });
        assert!(matches!(
            SshConnectorConfig::new(
                cfg.endpoint().clone(),
                host_ca_cfg.host_identity_policy().clone(),
                short_user_auth.clone(),
                cfg.adapter().clone(),
                *cfg.channel_limits(),
            ),
            Err(SshError::Validation(_))
        ));
        let short_user_cfg_ok = SshConnectorConfig::new_with_clock_uncertainty(
            cfg.endpoint().clone(),
            cfg.host_identity_policy().clone(),
            short_user_auth.clone(),
            cfg.adapter().clone(),
            *cfg.channel_limits(),
            29,
        )?;
        assert_eq!(short_user_cfg_ok.clock_uncertainty_secs(), 29);
        assert!(matches!(
            short_user_cfg_ok.with_clock_uncertainty_secs(30),
            Err(SshError::Validation(_))
        ));
        assert!(matches!(
            SshConnectorConfig::new_with_legacy_client_auth(
                cfg.endpoint().clone(),
                host_ca_cfg.host_identity_policy().clone(),
                short_user_auth,
                cfg.adapter().clone(),
                *cfg.channel_limits(),
            ),
            Err(SshError::Validation(_))
        ));
        let skewed_cfg = cfg.clone().with_clock_uncertainty_secs(30)?;
        assert_eq!(skewed_cfg.clock_uncertainty_secs(), 30);

        // At 1_700_002_970 with uncertainty=30, latest=1_700_003_000 == expires_at -> refused.
        let mut skewed_refused = SshConnector::new(
            skewed_cfg.clone(),
            StubTransport::new(good_obs.clone(), Err(SshError::Transport("unused"))),
            StubAuthProvider {
                calls: 0,
                fail: false,
            },
            StubCaVerifier,
            StubUserCaVerifier::ok(),
            StubHostSigVerifier::ok(),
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
            skewed_cfg.clone(),
            StubTransport::new(good_obs.clone(), Err(SshError::Transport("unused"))),
            StubAuthProvider {
                calls: 0,
                fail: false,
            },
            StubCaVerifier,
            StubUserCaVerifier::ok(),
            StubHostSigVerifier::ok(),
            StubClock::fixed(1_700_002_969),
        );
        let skewed_sess = skewed_admitted.acquire(&appraisal, &cred)?;
        assert_eq!(skewed_admitted.transport_ref().auth_calls, 1);
        skewed_admitted.release(skewed_sess);
        assert_eq!(skewed_admitted.transport_ref().closed, 1);

        // During execute_step, `cred_earliest < cred_issued_at` (now_before = issued_at + 29)
        // fails closed with AuthDenied without poisoning the session, whereas
        // `cred_earliest == cred_issued_at` (now_before = issued_at + 30) passes the credential
        // window check and reaches the transport layer.
        let mut skewed_not_before = SshConnector::new(
            skewed_cfg,
            StubTransport::new(
                good_obs.clone(),
                Err(SshError::Transport("reached-transport")),
            ),
            StubAuthProvider {
                calls: 0,
                fail: false,
            },
            StubCaVerifier,
            StubUserCaVerifier::ok(),
            StubHostSigVerifier::ok(),
            StubClock::fixed(1_700_000_100),
        );
        let mut nb_sess = skewed_not_before.acquire(&appraisal, &cred)?;
        // Also verify negotiated_properties appends a distinct legacy client-auth algorithm
        // once without duplicating already-present algorithms.
        nb_sess.negotiated_client_auth_legacy = Some("rsa-sha2-512".to_owned());
        let props_with_legacy = skewed_not_before.negotiated_properties(&nb_sess)?;
        assert_eq!(
            props_with_legacy
                .negotiated_ssh_algorithms
                .iter()
                .filter(|a| a.as_str() == "rsa-sha2-512")
                .count(),
            1
        );
        nb_sess.negotiated_client_auth_legacy = Some("ssh-ed25519".to_owned());
        let props_dedup = skewed_not_before.negotiated_properties(&nb_sess)?;
        assert_eq!(
            props_dedup
                .negotiated_ssh_algorithms
                .iter()
                .filter(|a| a.as_str() == "ssh-ed25519")
                .count(),
            1
        );
        nb_sess.negotiated_client_auth_legacy = None;
        skewed_not_before.clock_mut().now.set(1_700_000_029);
        assert!(matches!(
            skewed_not_before.execute_step(&mut nb_sess, &input),
            Err(ExecutionError::AuthDenied(_))
        ));
        assert!(!nb_sess.is_poisoned());
        skewed_not_before.clock_mut().now.set(1_700_000_030);
        assert!(matches!(
            skewed_not_before.execute_step(&mut nb_sess, &input),
            Err(ExecutionError::Connector(_))
        ));
        skewed_not_before.release(nb_sess);

        // 4c. Deadline enforcement across probe, connect, auth, and exec + user-cert session
        // revalidation + cert-expiry deadline capping.
        let short_timeouts = SshOperationTimeouts {
            probe_secs: 5,
            connect_secs: 10,
            auth_secs: 10,
            exec_secs: 20,
        };
        let timed_cfg = cfg.clone().with_operation_timeouts(short_timeouts)?;
        assert_eq!(timed_cfg.operation_timeouts(), short_timeouts);

        // Probe exceeding deadline fails closed.
        let mut probe_slow = SshConnector::new(
            timed_cfg.clone(),
            StubTransport::new(good_obs.clone(), Err(SshError::Transport("unused"))),
            StubAuthProvider {
                calls: 0,
                fail: false,
            },
            StubCaVerifier,
            StubUserCaVerifier::ok(),
            StubHostSigVerifier::ok(),
            StubClock::sequence(&[1_700_000_100, 1_700_000_105]),
        );
        assert!(matches!(
            probe_slow.probe_kexinit(),
            Err(SshError::Transport(_))
        ));

        // Connect exceeding deadline closes conn and fails closed.
        let mut connect_slow = SshConnector::new(
            timed_cfg.clone(),
            StubTransport::new(good_obs.clone(), Err(SshError::Transport("unused"))),
            StubAuthProvider {
                calls: 0,
                fail: false,
            },
            StubCaVerifier,
            StubUserCaVerifier::ok(),
            StubHostSigVerifier::ok(),
            StubClock::sequence(&[1_700_000_100, 1_700_000_110]),
        );
        assert!(matches!(
            connect_slow.acquire(&appraisal, &cred),
            Err(ExecutionError::Connector(_))
        ));
        assert_eq!(connect_slow.transport_ref().closed, 1);

        // Auth exceeding deadline closes conn and fails closed.
        let mut auth_slow = SshConnector::new(
            timed_cfg.clone(),
            StubTransport::new(good_obs.clone(), Err(SshError::Transport("unused"))),
            StubAuthProvider {
                calls: 0,
                fail: false,
            },
            StubCaVerifier,
            StubUserCaVerifier::ok(),
            StubHostSigVerifier::ok(),
            StubClock::sequence(&[1_700_000_100, 1_700_000_101, 1_700_000_102, 1_700_000_112]),
        );
        assert!(matches!(
            auth_slow.acquire(&appraisal, &cred),
            Err(ExecutionError::Connector(_))
        ));
        assert_eq!(auth_slow.transport_ref().closed, 1);

        // Exec exceeding deadline poisons session and returns ConnectionLost.
        let mut exec_slow = SshConnector::new(
            timed_cfg,
            StubTransport::new(
                good_obs.clone(),
                Ok(ChannelOutput {
                    stdout: b"{}".to_vec(),
                    stderr: Vec::new(),
                    stdout_truncated: false,
                    stderr_truncated: false,
                    exit: ExitOutcome::ExitStatus(0),
                }),
            ),
            StubAuthProvider {
                calls: 0,
                fail: false,
            },
            StubCaVerifier,
            StubUserCaVerifier::ok(),
            StubHostSigVerifier::ok(),
            StubClock::sequence(&[
                1_700_000_100,
                1_700_000_100,
                1_700_000_100,
                1_700_000_100,
                1_700_000_100, // exec now_before (deadline = 120)
                1_700_000_120, // exec now_after (expired)
            ]),
        );
        let mut slow_sess = exec_slow.acquire(&appraisal, &cred)?;
        assert_eq!(
            exec_slow.execute_step(&mut slow_sess, &input),
            Ok(ConnectorStepResult::ConnectionLost)
        );
        assert!(slow_sess.is_poisoned());
        exec_slow.release(slow_sess);

        // Host CA + UserCertificate active session caps exec deadline to min(host_cap, user_cap)
        // and rejects exec once host/user certificate expires mid-session.
        let valid_applied_stdout = format!(
            "{{\"adapter_binary_sha512\":\"{}\",\"operation\":\"invoke-step\",\"plan_digest\":\"{}\",\"status\":\"applied\",\"step_id\":\"action-ssh-unit\",\"target_id\":\"host-linux-01\"}}",
            digest(0x44).to_hex(),
            digest(0x33).to_hex(),
        );
        let host_and_user_cfg = SshConnectorConfig::new(
            cfg.endpoint().clone(),
            host_ca_cfg.host_identity_policy().clone(),
            advancing_cfg.auth_mechanism().clone(),
            cfg.adapter().clone(),
            *cfg.channel_limits(),
        )?;
        let mut capped_conn = SshConnector::new(
            host_and_user_cfg,
            StubTransport::new(
                host_ca_obs,
                Ok(ChannelOutput {
                    stdout: valid_applied_stdout.as_bytes().to_vec(),
                    stderr: Vec::new(),
                    stdout_truncated: false,
                    stderr_truncated: false,
                    exit: ExitOutcome::ExitStatus(0),
                }),
            ),
            StubAuthProvider {
                calls: 0,
                fail: false,
            },
            StubCaVerifier,
            StubUserCaVerifier::ok(),
            StubHostSigVerifier::ok(),
            StubClock::sequence(&[
                1_700_002_960,
                1_700_002_960,
                1_700_002_960,
                1_700_002_960,
                1_700_002_965, // exec before -> deadline capped to 1_700_002_970 (3000 - 30)
                1_700_002_966, // exec after (still < 2970)
                1_700_002_970, // next exec before -> host cert expired!
            ]),
        );
        let mut capped_sess = capped_conn.acquire(&host_ca_appraisal, &user_cred)?;
        assert_eq!(
            capped_conn.transport_ref().last_deadline,
            Some(SshOperationDeadline::from_unix_secs(1_700_002_970)?)
        );
        // First exec succeeds cleanly (leaving session unpoisoned) and verifies deadline cap.
        assert!(matches!(
            capped_conn.execute_step(&mut capped_sess, &input)?,
            ConnectorStepResult::Applied { .. }
        ));
        assert!(!capped_sess.is_poisoned());
        assert_eq!(
            capped_conn.transport_ref().last_deadline,
            Some(SshOperationDeadline::from_unix_secs(1_700_002_970)?)
        );
        // Next exec at 1_700_002_970 fails closed before invoking transport due to host cert expiry.
        assert!(matches!(
            capped_conn.execute_step(&mut capped_sess, &input),
            Err(ExecutionError::HostCertificateInvalid(_))
        ));
        capped_conn.release(capped_sess);

        // PublicKey BoundCredential expiry alone caps exec deadline and refuses mid-session exec
        // with AuthDenied once the step-bound credential expires.
        let mut pk_cred_expiry_conn = SshConnector::new(
            cfg.clone().with_clock_uncertainty_secs(30)?,
            StubTransport::new(
                good_obs.clone(),
                Ok(ChannelOutput {
                    stdout: valid_applied_stdout.as_bytes().to_vec(),
                    stderr: Vec::new(),
                    stdout_truncated: false,
                    stderr_truncated: false,
                    exit: ExitOutcome::ExitStatus(0),
                }),
            ),
            StubAuthProvider {
                calls: 0,
                fail: false,
            },
            StubCaVerifier,
            StubUserCaVerifier::ok(),
            StubHostSigVerifier::ok(),
            StubClock::sequence(&[
                1_700_002_960,
                1_700_002_960,
                1_700_002_960,
                1_700_002_960,
                1_700_002_965, // exec before -> deadline capped to 1_700_002_970 (cred cap)
                1_700_002_966, // exec after
                1_700_002_970, // next exec before -> step-bound credential expired!
            ]),
        );
        let mut pk_sess = pk_cred_expiry_conn.acquire(&appraisal, &cred)?;
        assert!(matches!(
            pk_cred_expiry_conn.execute_step(&mut pk_sess, &input)?,
            ConnectorStepResult::Applied { .. }
        ));
        assert_eq!(
            pk_cred_expiry_conn.transport_ref().last_deadline,
            Some(SshOperationDeadline::from_unix_secs(1_700_002_970)?)
        );
        assert!(matches!(
            pk_cred_expiry_conn.execute_step(&mut pk_sess, &input),
            Err(ExecutionError::AuthDenied(_))
        ));
        pk_cred_expiry_conn.release(pk_sess);

        // User cert expiry alone on PinnedHostKey session fails with AuthDenied before exec.
        let mut user_cert_only_conn = SshConnector::new(
            advancing_cfg,
            StubTransport::new(good_obs.clone(), Err(SshError::Transport("unused"))),
            StubAuthProvider {
                calls: 0,
                fail: false,
            },
            StubCaVerifier,
            StubUserCaVerifier::ok(),
            StubHostSigVerifier::ok(),
            StubClock::sequence(&[
                1_700_002_990,
                1_700_002_990,
                1_700_002_990,
                1_700_002_990,
                1_700_003_000, // exec before -> user cert expired!
            ]),
        );
        let mut uc_sess = user_cert_only_conn.acquire(&appraisal, &user_cred)?;
        assert!(matches!(
            user_cert_only_conn.execute_step(&mut uc_sess, &input),
            Err(ExecutionError::AuthDenied(_))
        ));
        user_cert_only_conn.release(uc_sess);

        // 4d. Legacy client auth config (`new_with_legacy_client_auth`) rejects prohibited methods
        // and refuses acquisition when appraisal carries no legacy allowlist.
        assert!(matches!(
            SshConnectorConfig::new_with_legacy_client_auth(
                cfg.endpoint().clone(),
                cfg.host_identity_policy().clone(),
                SshAuthMechanism::Password,
                cfg.adapter().clone(),
                *cfg.channel_limits(),
            ),
            Err(SshError::LegacyMechanismRefused(_))
        ));
        let mut rsa_modulus = vec![0x00, 0x80];
        rsa_modulus.resize(257, 0x01);
        let mut rsa_blob_w = crate::wire::SshWireWriter::new();
        rsa_blob_w.write_bytes(b"ssh-rsa")?;
        rsa_blob_w.write_bytes(&[0x01, 0x00, 0x01])?;
        rsa_blob_w.write_bytes(&rsa_modulus)?;
        let rsa_blob = rsa_blob_w.into_bytes();
        let rsa_pin = try_sha512(&rsa_blob)?;
        let legacy_client_cfg = SshConnectorConfig::new_with_legacy_client_auth(
            cfg.endpoint().clone(),
            cfg.host_identity_policy().clone(),
            SshAuthMechanism::PublicKey(SshPublicKeyAuth {
                username: "munio_svc".to_owned(),
                key_algorithm: "rsa-sha2-512".to_owned(),
                public_key_blob: rsa_blob,
                public_key_sha512: rsa_pin,
            }),
            cfg.adapter().clone(),
            *cfg.channel_limits(),
        )?;
        let rsa_cred = make_credential(rsa_pin)?;
        let mut legacy_no_exc = SshConnector::new(
            legacy_client_cfg,
            StubTransport::new(good_obs.clone(), Err(SshError::Transport("unused"))),
            StubAuthProvider {
                calls: 0,
                fail: false,
            },
            StubCaVerifier,
            StubUserCaVerifier::ok(),
            StubHostSigVerifier::ok(),
            StubClock::fixed(1_700_000_100),
        );
        assert!(matches!(
            legacy_no_exc.acquire(&appraisal, &rsa_cred),
            Err(ExecutionError::CapabilityUnavailable { limit_id: None, .. })
        ));
        assert_eq!(legacy_no_exc.transport_ref().closed, 0);

        // 5. Failing clock (before connect, post-connect, pre-auth, post-auth) fails closed.
        for fail_idx in 0..=3 {
            let mut broken_clock = SshConnector::new(
                cfg.clone(),
                StubTransport::new(good_obs.clone(), Err(SshError::Transport("unused"))),
                StubAuthProvider {
                    calls: 0,
                    fail: false,
                },
                StubCaVerifier,
                StubUserCaVerifier::ok(),
                StubHostSigVerifier::ok(),
                StubClock::failing_at(fail_idx, 1_700_000_100),
            );
            assert!(matches!(
                broken_clock.acquire(&appraisal, &cred),
                Err(ExecutionError::Validation(_))
            ));
            let expected_closes = usize::from(fail_idx > 0);
            assert_eq!(broken_clock.transport_ref().closed, expected_closes);
        }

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
