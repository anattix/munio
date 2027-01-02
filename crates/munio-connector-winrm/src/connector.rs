//! Concrete [`munio_execution::AgentlessConnector`] implementation for WinRM over HTTPS using
//! WS-Man SOAP 1.2 and `[MS-PSRP]` rev 21.0 typed non-interpolated pipelines.

use std::collections::BTreeMap;
use std::fmt;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use munio_contracts::digest::Sha512Digest;
use munio_contracts::ids::is_canonical_identifier;
use munio_contracts::mcj1::{self, JsonValue};
use munio_crypto::kdf::HmacSha256Key;
use munio_custody::secret::{SecretBytes, SecretVec, scrub_bytes};
use munio_execution::{
    AgentlessConnector, AgentlessStepInput, BoundCredential, ConnectorStepResult,
    ConnectorTransport, ExecutionError, MAX_BOUND_CREDENTIAL_LIFETIME_SECS,
    NegotiatedTransportProperties, PostconditionResult, RebootBootObservation,
    VerifiedTransportAppraisal,
};

use crate::auth::{
    AuthHeader, JeaEndpointPolicy, MAX_NEGOTIATE_ROUNDS, WinRmAuthMechanism, WinRmAuthProvider,
    validate_auth_mechanism, validate_server_negotiate_response_token,
    validate_server_negotiate_token, validate_www_authenticate_challenge,
};
use crate::error::WinRmError;
use crate::psrp::{
    PSRP_DESTINATION_SERVER, PSRP_MSG_CREATE_PIPELINE, PSRP_MSG_INIT_RUNSPACEPOOL,
    PSRP_MSG_SESSION_CAPABILITY, PipelineFsm, PipelineState, PsrpFragmenter, PsrpMessage,
    PsrpReassembler, RunspacePoolFsm, RunspacePoolState, decode_fragment_stream,
    encode_psrp_string,
};
use crate::transport::{
    HttpSoapRequest, TlsChannelBinding, WinRmEndpoint, WinRmTlsPolicy, WinRmTransport,
    WinRmTransportObservation, decode_http_soap_response, encode_http_soap_request,
};
use crate::wsman::{
    CommandState, DEFAULT_WSMAN_OPERATION_TIMEOUT_SECS, MAX_WSMAN_OPERATION_TIMEOUT_SECS,
    WsManSendParams, build_command_envelope, build_create_envelope, build_delete_envelope,
    build_receive_envelope, build_send_envelope, build_signal_terminate_envelope,
    format_dotnet_guid_upper, format_message_id, parse_command_response, parse_create_response,
    parse_delete_response, parse_receive_response, parse_send_response, parse_signal_response,
    parse_soap_fault,
};
use crate::xml::escape_xml_text;

/// Default maximum WS-Man `Receive` polling rounds for a single RunspacePool open or pipeline
/// execution before failing closed.
pub const DEFAULT_MAX_RECEIVE_ROUNDS: usize = 32;

/// Hard upper bound on configurable WS-Man `Receive` polling rounds.
pub const MAX_RECEIVE_ROUNDS_CEILING: usize = 256;

/// Default TCP + TLS connect timeout in seconds applied to [`WinRmTransport::connect`] (`30`s).
pub const DEFAULT_CONNECT_TIMEOUT_SECS: u64 = 30;

/// Hard upper bound on configurable TCP + TLS connect timeout in seconds (`5` minutes).
pub const MAX_CONNECT_TIMEOUT_SECS: u64 = 300;

/// Default wall-clock budget in seconds across WS-Man `Receive` polling rounds (`5` minutes).
pub const DEFAULT_RECEIVE_WALL_BUDGET_SECS: u64 = 300;

/// Hard upper bound on configurable WS-Man `Receive` wall-clock budget in seconds (`1` hour).
pub const MAX_RECEIVE_WALL_BUDGET_SECS: u64 = 3_600;

/// Transport response grace margin added on top of WS-Man `<w:OperationTimeout>` when computing
/// per-exchange socket deadlines so a peer returning a normal `OperationTimeout` SOAP fault at
/// `PT<N>S` is not prematurely cut off by the local socket timer.
pub const EXCHANGE_RESPONSE_GRACE: Duration = Duration::from_secs(5);

/// Bounded ring capacity of [`OrphanedShellRecord`] entries retained on [`WinRmConnector`] when
/// remote WS-Man shell deletion cannot be confirmed.
pub const MAX_ORPHANED_SHELL_RECORDS: usize = 64;

/// Default conservative clock-uncertainty margin in seconds applied when enforcing
/// [`BoundCredential`] validity windows.
pub const DEFAULT_CLOCK_UNCERTAINTY_SECS: u64 = 0;

/// Domain-separation prefix for keyed RFC 2104 `HMAC-SHA-256` WinRM/PSRP identifier and
/// invocation-nonce derivations.
const WINRM_DERIVE_CONTEXT_PREFIX: &[u8] = b"munio.winrm.derive.v1\0";

/// Maximum configurable clock-uncertainty margin in seconds (`5` minutes).
pub const MAX_CLOCK_UNCERTAINTY_SECS: u64 = 300;

const _: () = {
    assert!(MAX_CLOCK_UNCERTAINTY_SECS * 2 < MAX_BOUND_CREDENTIAL_LIFETIME_SECS);
};

/// Structured record emitted on [`WinRmConnector`] whenever a remote WS-Man shell may still exist
/// on the target peer because `Create` failed ambiguously after transmission or `Delete` could not
/// be confirmed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrphanedShellRecord {
    /// Connector-local monotonic session sequence number.
    pub session_id: u64,
    /// Remote WS-Man `ShellId` when known (`None` if `Create` failed before a valid `ShellId`
    /// could be parsed).
    pub shell_id: Option<String>,
    /// Static reason tag explaining why shell deletion could not be confirmed.
    pub reason: &'static str,
}

/// Default WS-Man HTTP path (`"/wsman"`).
const WSMAN_HTTP_PATH: &str = "/wsman";

/// Validated configuration for [`WinRmConnector`].
///
/// `nonce_seed` is stored in owned [`SecretBytes`] (whose owned buffer is zeroized on drop) and
/// redacted in [`fmt::Debug`] so configuration diagnostics never leak derivation seed material.
/// Callers remain responsible for any copies created outside [`SecretBytes`] prior to passing it
/// into [`Self::new`].
pub struct WinRmConnectorConfig {
    endpoint: WinRmEndpoint,
    auth_mechanism: WinRmAuthMechanism,
    jea_policy: JeaEndpointPolicy,
    max_fragment_bytes: usize,
    max_receive_rounds: usize,
    connect_timeout: Duration,
    operation_timeout_secs: u32,
    receive_wall_budget: Duration,
    clock_uncertainty_secs: u64,
    nonce_seed: SecretBytes<32>,
}

impl fmt::Debug for WinRmConnectorConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WinRmConnectorConfig")
            .field("endpoint", &self.endpoint)
            .field("auth_mechanism", &self.auth_mechanism)
            .field("jea_policy", &self.jea_policy)
            .field("max_fragment_bytes", &self.max_fragment_bytes)
            .field("max_receive_rounds", &self.max_receive_rounds)
            .field("connect_timeout_secs", &self.connect_timeout.as_secs())
            .field("operation_timeout_secs", &self.operation_timeout_secs)
            .field(
                "receive_wall_budget_secs",
                &self.receive_wall_budget.as_secs(),
            )
            .field("clock_uncertainty_secs", &self.clock_uncertainty_secs)
            .field("nonce_seed", &"[REDACTED]")
            .finish()
    }
}

impl WinRmConnectorConfig {
    /// Construct a validated WinRM connector configuration.
    ///
    /// Enforces:
    /// - Legacy auth refusal (`LIM-WINRM-LEGACY-MECH`) and SPN/endpoint consistency;
    /// - Non-zero owned [`SecretBytes<32>`] `nonce_seed` (zeroized on drop; callers remain
    ///   responsible for any stack or buffer copies made before constructing [`SecretBytes`])
    ///   mixed with per-connector OS randomness when deriving RunspacePool / Pipeline GUIDs and
    ///   WS-Man `MessageID` values;
    /// - Bounded `max_fragment_bytes` (`1..=MAX_PSRP_FRAGMENT_BYTES`) and `max_receive_rounds`
    ///   (`1..=MAX_RECEIVE_ROUNDS_CEILING`);
    /// - Default `<w:OperationTimeout>` (`DEFAULT_WSMAN_OPERATION_TIMEOUT_SECS`) and wall-clock
    ///   `Receive` budget (`DEFAULT_RECEIVE_WALL_BUDGET_SECS`).
    ///
    /// # Errors
    ///
    /// Returns [`WinRmError::LegacyMechanismRefused`] or [`WinRmError::Validation`].
    pub fn new(
        endpoint: WinRmEndpoint,
        auth_mechanism: WinRmAuthMechanism,
        jea_policy: JeaEndpointPolicy,
        max_fragment_bytes: usize,
        max_receive_rounds: usize,
        nonce_seed: SecretBytes<32>,
    ) -> Result<Self, WinRmError> {
        validate_auth_mechanism(&auth_mechanism, &endpoint)?;
        let _ = PsrpFragmenter::new(max_fragment_bytes)?;
        if max_receive_rounds == 0 || max_receive_rounds > MAX_RECEIVE_ROUNDS_CEILING {
            return Err(WinRmError::Validation(
                "winrm max_receive_rounds must be within 1..=MAX_RECEIVE_ROUNDS_CEILING",
            ));
        }
        if nonce_seed.as_bytes().iter().all(|&b| b == 0) {
            return Err(WinRmError::Validation(
                "winrm connector nonce_seed must not be all-zero",
            ));
        }
        Ok(Self {
            endpoint,
            auth_mechanism,
            jea_policy,
            max_fragment_bytes,
            max_receive_rounds,
            connect_timeout: Duration::from_secs(DEFAULT_CONNECT_TIMEOUT_SECS),
            operation_timeout_secs: DEFAULT_WSMAN_OPERATION_TIMEOUT_SECS,
            receive_wall_budget: Duration::from_secs(DEFAULT_RECEIVE_WALL_BUDGET_SECS),
            clock_uncertainty_secs: DEFAULT_CLOCK_UNCERTAINTY_SECS,
            nonce_seed,
        })
    }

    /// Override the TCP + TLS connect timeout in seconds (`1..=MAX_CONNECT_TIMEOUT_SECS`).
    ///
    /// # Errors
    ///
    /// Returns [`WinRmError::Validation`] if `secs` is `0` or exceeds
    /// [`MAX_CONNECT_TIMEOUT_SECS`].
    pub fn with_connect_timeout_secs(mut self, secs: u64) -> Result<Self, WinRmError> {
        if secs == 0 || secs > MAX_CONNECT_TIMEOUT_SECS {
            return Err(WinRmError::Validation(
                "winrm connect_timeout_secs must be within 1..=MAX_CONNECT_TIMEOUT_SECS",
            ));
        }
        self.connect_timeout = Duration::from_secs(secs);
        Ok(self)
    }

    /// Override the conservative clock-uncertainty margin in seconds applied when enforcing
    /// [`BoundCredential`] validity windows (`0..=MAX_CLOCK_UNCERTAINTY_SECS`).
    ///
    /// # Errors
    ///
    /// Returns [`WinRmError::Validation`] if `secs` exceeds [`MAX_CLOCK_UNCERTAINTY_SECS`].
    pub fn with_clock_uncertainty_secs(mut self, secs: u64) -> Result<Self, WinRmError> {
        if secs > MAX_CLOCK_UNCERTAINTY_SECS {
            return Err(WinRmError::Validation(
                "winrm clock_uncertainty_secs exceeds MAX_CLOCK_UNCERTAINTY_SECS ceiling",
            ));
        }
        self.clock_uncertainty_secs = secs;
        Ok(self)
    }

    /// Override the WS-Man `<w:OperationTimeout>` value (`1..=MAX_WSMAN_OPERATION_TIMEOUT_SECS`).
    ///
    /// # Errors
    ///
    /// Returns [`WinRmError::Validation`] if `secs` is `0` or exceeds
    /// [`MAX_WSMAN_OPERATION_TIMEOUT_SECS`].
    pub fn with_operation_timeout_secs(mut self, secs: u32) -> Result<Self, WinRmError> {
        if secs == 0 || secs > MAX_WSMAN_OPERATION_TIMEOUT_SECS {
            return Err(WinRmError::Validation(
                "winrm operation_timeout_secs must be within 1..=MAX_WSMAN_OPERATION_TIMEOUT_SECS",
            ));
        }
        self.operation_timeout_secs = secs;
        Ok(self)
    }

    /// Override the wall-clock budget in seconds across WS-Man `Receive` polling rounds
    /// (`1..=MAX_RECEIVE_WALL_BUDGET_SECS`).
    ///
    /// # Errors
    ///
    /// Returns [`WinRmError::Validation`] if `secs` is `0` or exceeds
    /// [`MAX_RECEIVE_WALL_BUDGET_SECS`].
    pub fn with_receive_wall_budget_secs(mut self, secs: u64) -> Result<Self, WinRmError> {
        if secs == 0 || secs > MAX_RECEIVE_WALL_BUDGET_SECS {
            return Err(WinRmError::Validation(
                "winrm receive_wall_budget_secs must be within 1..=MAX_RECEIVE_WALL_BUDGET_SECS",
            ));
        }
        self.receive_wall_budget = Duration::from_secs(secs);
        Ok(self)
    }

    #[cfg(test)]
    pub(crate) const fn with_receive_wall_budget_duration_for_test(
        mut self,
        budget: Duration,
    ) -> Self {
        self.receive_wall_budget = budget;
        self
    }

    /// Validated HTTPS endpoint.
    #[must_use]
    pub const fn endpoint(&self) -> &WinRmEndpoint {
        &self.endpoint
    }

    /// Configured authentication mechanism.
    #[must_use]
    pub const fn auth_mechanism(&self) -> &WinRmAuthMechanism {
        &self.auth_mechanism
    }

    /// Configured JEA endpoint policy.
    #[must_use]
    pub const fn jea_policy(&self) -> &JeaEndpointPolicy {
        &self.jea_policy
    }

    /// Configured PSRP fragment payload ceiling.
    #[must_use]
    pub const fn max_fragment_bytes(&self) -> usize {
        self.max_fragment_bytes
    }

    /// Configured maximum WS-Man `Receive` rounds per operation.
    #[must_use]
    pub const fn max_receive_rounds(&self) -> usize {
        self.max_receive_rounds
    }

    /// Configured TCP + TLS connect timeout in seconds.
    #[must_use]
    pub const fn connect_timeout_secs(&self) -> u64 {
        self.connect_timeout.as_secs()
    }

    /// Configured WS-Man `<w:OperationTimeout>` in seconds.
    #[must_use]
    pub const fn operation_timeout_secs(&self) -> u32 {
        self.operation_timeout_secs
    }

    /// Configured wall-clock `Receive` polling budget in seconds.
    #[must_use]
    pub const fn receive_wall_budget_secs(&self) -> u64 {
        self.receive_wall_budget.as_secs()
    }

    /// Configured conservative clock-uncertainty margin in seconds.
    #[must_use]
    pub const fn clock_uncertainty_secs(&self) -> u64 {
        self.clock_uncertainty_secs
    }
}

/// Typed, non-interpolated remote command kind dispatched over a `[MS-PSRP]` pipeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TypedWinRmCommand {
    /// Execute a verified agentless plan step (`Munio-InvokeTypedStep`).
    InvokeStep,
    /// Independently verify postconditions (`Munio-VerifyPostcondition`).
    VerifyPostcondition,
    /// Probe live host boot identity and effect status after reboot (`Munio-ProbeBootIdentity`).
    ProbeBootIdentity,
}

impl TypedWinRmCommand {
    /// Fixed JEA-compatible PowerShell cmdlet name (never interpolated from untrusted strings).
    #[must_use]
    pub const fn cmdlet_name(self) -> &'static str {
        match self {
            Self::InvokeStep => "Munio-InvokeTypedStep",
            Self::VerifyPostcondition => "Munio-VerifyPostcondition",
            Self::ProbeBootIdentity => "Munio-ProbeBootIdentity",
        }
    }

    /// Encode `input` as a strict `[MS-PSRP]` §2.2.2.10 CLIXML `CREATE_PIPELINE` payload invoking
    /// [`Self::cmdlet_name`] with a single canonical MCJ-1 JSON named argument (`PayloadJson`)
    /// carrying per-invocation binding (`command`, `target_id`, `step_id`, `plan_digest`,
    /// `invocation_nonce`) escaped using `[MS-PSRP]` §2.2.5.3.1 string encoding before XML text
    /// escaping, preventing any shell string interpolation.
    ///
    /// Requires `peer_protocol_version >= (2, 3)` and always emits the PSRP 2.3+ `MergeInformation`
    /// command field.
    ///
    /// # Errors
    ///
    /// Returns [`WinRmError::Validation`], [`WinRmError::Psrp`], or [`WinRmError::Xml`] if
    /// `input` identifiers are not canonical, `invocation_nonce` is not 64 lowercase hex digits,
    /// `peer_protocol_version < (2, 3)`, or encoding fails.
    pub fn encode_create_pipeline_clixml(
        self,
        input: &AgentlessStepInput,
        peer_protocol_version: (u16, u16),
        invocation_nonce: &str,
    ) -> Result<String, WinRmError> {
        if peer_protocol_version < (2, 3) {
            return Err(WinRmError::Psrp(
                "peer PSRP protocol version is below minimum supported 2.3",
            ));
        }
        if !is_canonical_identifier(&input.target_id) {
            return Err(WinRmError::Validation(
                "winrm step target_id must be a canonical identifier",
            ));
        }
        if !is_canonical_identifier(&input.step_id) {
            return Err(WinRmError::Validation(
                "winrm step step_id must be a canonical identifier",
            ));
        }
        if invocation_nonce.len() != 64
            || !invocation_nonce
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(WinRmError::Validation(
                "winrm invocation_nonce must be 64 lowercase hexadecimal characters",
            ));
        }
        let mut payload = BTreeMap::new();
        payload.insert(
            String::from("command"),
            JsonValue::String(String::from(self.cmdlet_name())),
        );
        payload.insert(
            String::from("target_id"),
            JsonValue::String(input.target_id.clone()),
        );
        payload.insert(
            String::from("step_id"),
            JsonValue::String(input.step_id.clone()),
        );
        payload.insert(
            String::from("impact_class"),
            JsonValue::String(String::from(input.impact_class.as_str())),
        );
        payload.insert(
            String::from("plan_digest"),
            JsonValue::String(input.plan_digest.to_hex()),
        );
        payload.insert(
            String::from("invocation_nonce"),
            JsonValue::String(invocation_nonce.to_owned()),
        );
        if let Some(sealed) = &input.sealed_refs {
            payload.insert(
                String::from("sealed_plan_digest"),
                JsonValue::String(sealed.sealed_plan_ref().envelope_digest().to_hex()),
            );
            let mut sub_digests = Vec::with_capacity(sealed.sealed_payloads().len());
            for item in sealed.sealed_payloads() {
                sub_digests.push(JsonValue::String(item.envelope_digest().to_hex()));
            }
            payload.insert(
                String::from("sealed_payload_digests"),
                JsonValue::Array(sub_digests),
            );
        }
        let canonical_json = JsonValue::Object(payload)
            .to_canonical_string()
            .map_err(|_| WinRmError::Validation("failed to encode typed WinRM step payload"))?;
        let psrp_escaped_json = encode_psrp_string(&canonical_json)?;
        let cmd_esc = escape_xml_text(self.cmdlet_name())?;
        let json_esc = escape_xml_text(&psrp_escaped_json)?;
        Ok(format!(
            "<Obj RefId=\"0\"><MS>\
<B N=\"NoInput\">true</B>\
<Obj N=\"ApartmentState\" RefId=\"1\"><I32>2</I32></Obj>\
<Obj N=\"RemoteStreamOptions\" RefId=\"2\"><I32>0</I32></Obj>\
<B N=\"AddToHistory\">false</B>\
<Obj N=\"HostInfo\" RefId=\"3\"><MS>\
<B N=\"_isHostNull\">true</B>\
<B N=\"_isHostUINull\">true</B>\
<B N=\"_isHostRawUINull\">true</B>\
<B N=\"_useRunspaceHost\">false</B>\
</MS></Obj>\
<Obj N=\"PowerShell\" RefId=\"4\"><MS>\
<Obj N=\"Cmds\" RefId=\"5\"><LST>\
<Obj RefId=\"6\"><MS>\
<S N=\"Cmd\">{cmd_esc}</S>\
<B N=\"IsScript\">false</B>\
<B N=\"UseLocalScope\">false</B>\
<Obj N=\"MergeMyResult\" RefId=\"7\"><I32>0</I32></Obj>\
<Obj N=\"MergeToResult\" RefId=\"8\"><I32>0</I32></Obj>\
<Obj N=\"MergePreviousResults\" RefId=\"9\"><I32>0</I32></Obj>\
<Obj N=\"MergeError\" RefId=\"10\"><I32>0</I32></Obj>\
<Obj N=\"MergeWarning\" RefId=\"11\"><I32>0</I32></Obj>\
<Obj N=\"MergeVerbose\" RefId=\"12\"><I32>0</I32></Obj>\
<Obj N=\"MergeDebug\" RefId=\"13\"><I32>0</I32></Obj>\
<Obj N=\"MergeInformation\" RefId=\"14\"><I32>0</I32></Obj>\
<Obj N=\"Args\" RefId=\"15\"><LST>\
<Obj RefId=\"16\"><MS><S N=\"N\">PayloadJson</S><S N=\"V\">{json_esc}</S></MS></Obj>\
</LST></Obj>\
</MS></Obj>\
</LST></Obj>\
<B N=\"IsNested\">false</B>\
<Nil N=\"History\"/>\
<B N=\"RedirectShellErrorOutputPipe\">true</B>\
</MS></Obj>\
<B N=\"IsNested\">false</B>\
</MS></Obj>"
        ))
    }
}

/// Active authenticated WinRM / `[MS-PSRP]` session handle managed by [`WinRmConnector`].
///
/// Initial authentication headers are dropped and zeroized immediately after transmission; the
/// session retains only the bound channel binding and step-bound credential metadata needed to
/// query [`WinRmAuthProvider::subsequent_request_header`] for later WS-Man requests.
pub struct WinRmSession<C> {
    conn: Option<C>,
    conn_unusable: bool,
    session_id: u64,
    endpoint: WinRmEndpoint,
    resource_uri: String,
    observation: WinRmTransportObservation,
    channel_binding: TlsChannelBinding,
    credential: BoundCredential,
    credential_deadline: Instant,
    clock_uncertainty_secs: u64,
    shell_id: String,
    pool: RunspacePoolFsm,
    reassembler: PsrpReassembler,
    next_object_id: u64,
    next_seq: u64,
    poisoned: bool,
}

impl<C> WinRmSession<C> {
    /// Active WS-Man `ShellId`.
    #[must_use]
    pub fn shell_id(&self) -> &str {
        &self.shell_id
    }

    /// Whether a prior pipeline failed after a `Command` dispatch attempt and poisoned this
    /// session against further pipeline execution.
    #[must_use]
    pub const fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    /// Current `[MS-PSRP]` RunspacePool state.
    #[must_use]
    pub const fn pool_state(&self) -> RunspacePoolState {
        self.pool.state()
    }

    /// Negotiated live TLS observation captured during [`AgentlessConnector::acquire`].
    #[must_use]
    pub const fn observation(&self) -> &WinRmTransportObservation {
        &self.observation
    }

    /// Verified RFC 5929 `tls-server-end-point` channel binding bound to this live session.
    #[must_use]
    pub const fn channel_binding(&self) -> &TlsChannelBinding {
        &self.channel_binding
    }

    /// Peer PSRP protocol version `(major, minor)` negotiated during `Create`.
    #[must_use]
    pub const fn peer_protocol_version(&self) -> Option<(u16, u16)> {
        self.pool.peer_protocol_version()
    }
}

/// Clock source used by [`WinRmConnector`] to enforce Receive polling deadlines, clamp
/// `<w:OperationTimeout>` values deterministically, and validate [`BoundCredential`] Unix
/// validity windows on every acquisition and pipeline execution.
pub trait WinRmClock {
    /// Return the current monotonic instant.
    fn now(&self) -> Instant;

    /// Sample the current trusted Unix timestamp in seconds.
    ///
    /// # Errors
    ///
    /// Returns [`WinRmError::Validation`] if a valid Unix timestamp cannot be obtained.
    fn now_unix(&self) -> Result<u64, WinRmError>;
}

/// Default clock backed by [`Instant::now`] and [`SystemTime::now`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SystemWinRmClock;

fn system_time_to_unix_secs(now: SystemTime) -> Result<u64, WinRmError> {
    now.duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| WinRmError::Validation("system clock precedes Unix epoch"))
}

impl WinRmClock for SystemWinRmClock {
    fn now(&self) -> Instant {
        Instant::now()
    }

    fn now_unix(&self) -> Result<u64, WinRmError> {
        system_time_to_unix_secs(SystemTime::now())
    }
}

fn verify_bound_credential_window(
    credential: &BoundCredential,
    now_unix: u64,
    clock_uncertainty_secs: u64,
) -> Result<(), WinRmError> {
    let earliest = now_unix.checked_sub(clock_uncertainty_secs);
    let latest = now_unix.checked_add(clock_uncertainty_secs);
    if earliest.is_none_or(|t| t < credential.issued_at_unix())
        || latest.is_none_or(|t| t >= credential.expires_at_unix())
    {
        return Err(WinRmError::AuthFailed(
            "step-bound credential is outside its valid time window",
        ));
    }
    Ok(())
}

fn compute_credential_deadline(
    now: Instant,
    now_unix: u64,
    credential: &BoundCredential,
    clock_uncertainty_secs: u64,
) -> Result<Instant, WinRmError> {
    verify_bound_credential_window(credential, now_unix, clock_uncertainty_secs)?;
    let latest = now_unix
        .checked_add(clock_uncertainty_secs)
        .ok_or(WinRmError::AuthFailed(
            "step-bound credential is outside its valid time window",
        ))?;
    let remaining_secs = credential
        .expires_at_unix()
        .checked_sub(latest)
        .filter(|&secs| secs >= 1)
        .ok_or(WinRmError::AuthFailed(
            "step-bound credential is outside its valid time window",
        ))?;
    now.checked_add(Duration::from_secs(remaining_secs))
        .ok_or(WinRmError::AuthFailed(
            "step-bound credential deadline overflow",
        ))
}

/// First-party pure-Rust WinRM / WS-Man / `[MS-PSRP]` connector implementing
/// [`munio_execution::AgentlessConnector`].
pub struct WinRmConnector<T, A, C = SystemWinRmClock> {
    config: WinRmConnectorConfig,
    transport: T,
    auth_provider: A,
    clock: C,
    instance_entropy: SecretBytes<32>,
    session_counter: u64,
    orphaned_shells: Vec<OrphanedShellRecord>,
    orphaned_shell_overflow: u64,
}

fn validate_instance_entropy(mut entropy: [u8; 32]) -> Result<SecretBytes<32>, WinRmError> {
    if entropy.iter().all(|&b| b == 0) {
        return Err(WinRmError::Psrp(
            "OS entropy source returned all-zero seed for WinRM connector",
        ));
    }
    let secret = SecretBytes::from_array(entropy);
    scrub_bytes(&mut entropy);
    Ok(secret)
}

fn remaining_receive_timeout_secs(
    now: Instant,
    deadline: Instant,
    configured_secs: u32,
) -> Result<u32, WinRmError> {
    let remaining = deadline
        .checked_duration_since(now)
        .filter(|d| !d.is_zero())
        .ok_or(WinRmError::Psrp(
            "winrm receive polling exceeded configured wall-clock budget",
        ))?;
    let secs_u32 = u32::try_from(remaining.as_secs()).unwrap_or(u32::MAX);
    Ok(secs_u32.max(1).min(configured_secs))
}

fn ensure_within_deadline(now: Instant, deadline: Instant) -> Result<(), WinRmError> {
    if now >= deadline {
        return Err(WinRmError::Psrp(
            "winrm receive polling exceeded configured wall-clock budget",
        ));
    }
    Ok(())
}

fn ensure_within_exchange_deadline(now: Instant, deadline: Instant) -> Result<(), WinRmError> {
    if now >= deadline {
        return Err(WinRmError::Psrp(
            "winrm exchange exceeded configured timeout deadline",
        ));
    }
    Ok(())
}

fn ensure_within_connect_deadline(now: Instant, deadline: Instant) -> Result<(), WinRmError> {
    if now >= deadline {
        return Err(WinRmError::Transport(
            "winrm TLS connect exceeded configured connect timeout deadline",
        ));
    }
    Ok(())
}

impl<T, A> WinRmConnector<T, A, SystemWinRmClock> {
    /// Create a new WinRM connector from a validated configuration, HTTPS transport, and
    /// authentication provider, mixing fresh OS cryptographic entropy into per-instance GUID
    /// derivation so two connectors sharing a `nonce_seed` never collide on remote WinRM
    /// `ShellId`/`CommandId`/`MessageID` values.
    ///
    /// # Errors
    ///
    /// Returns [`WinRmError::Psrp`] if OS randomness cannot be obtained.
    pub fn new(
        config: WinRmConnectorConfig,
        transport: T,
        auth_provider: A,
    ) -> Result<Self, WinRmError> {
        Self::with_clock(config, transport, auth_provider, SystemWinRmClock)
    }
}

impl<T, A, C> WinRmConnector<T, A, C> {
    /// Create a new WinRM connector with an explicit [`WinRmClock`] for deterministic deadline
    /// enforcement.
    ///
    /// # Errors
    ///
    /// Returns [`WinRmError::Psrp`] if OS randomness cannot be obtained.
    pub fn with_clock(
        config: WinRmConnectorConfig,
        transport: T,
        auth_provider: A,
        clock: C,
    ) -> Result<Self, WinRmError> {
        let mut raw_entropy = [0u8; 32];
        if getrandom::fill(&mut raw_entropy).is_err() {
            scrub_bytes(&mut raw_entropy);
            return Err(WinRmError::Psrp(
                "failed to obtain OS entropy for WinRM connector",
            ));
        }
        let entropy_res = validate_instance_entropy(raw_entropy);
        scrub_bytes(&mut raw_entropy);
        let instance_entropy = entropy_res?;
        Ok(Self {
            config,
            transport,
            auth_provider,
            clock,
            instance_entropy,
            session_counter: 0,
            orphaned_shells: Vec::new(),
            orphaned_shell_overflow: 0,
        })
    }

    /// Borrow the validated connector configuration.
    #[must_use]
    pub const fn config(&self) -> &WinRmConnectorConfig {
        &self.config
    }

    /// Borrow the underlying transport adapter (useful for telemetry or test assertions).
    #[must_use]
    pub const fn transport_adapter(&self) -> &T {
        &self.transport
    }

    /// Mutably borrow the underlying transport adapter.
    pub fn transport_adapter_mut(&mut self) -> &mut T {
        &mut self.transport
    }

    /// Borrow the authentication provider.
    #[must_use]
    pub const fn auth_provider(&self) -> &A {
        &self.auth_provider
    }

    /// Borrow the bounded queue of remote shells whose deletion could not be confirmed.
    #[must_use]
    pub fn orphaned_shells(&self) -> &[OrphanedShellRecord] {
        &self.orphaned_shells
    }

    /// Drain and return all currently queued [`OrphanedShellRecord`] entries.
    #[must_use]
    pub fn take_orphaned_shells(&mut self) -> Vec<OrphanedShellRecord> {
        std::mem::take(&mut self.orphaned_shells)
    }

    /// Number of orphaned-shell events dropped because [`MAX_ORPHANED_SHELL_RECORDS`] was full.
    #[must_use]
    pub const fn orphaned_shell_overflow_count(&self) -> u64 {
        self.orphaned_shell_overflow
    }

    fn record_orphaned_shell(
        &mut self,
        session_id: u64,
        shell_id: Option<String>,
        reason: &'static str,
    ) {
        if self.orphaned_shells.len() < MAX_ORPHANED_SHELL_RECORDS {
            self.orphaned_shells.push(OrphanedShellRecord {
                session_id,
                shell_id,
                reason,
            });
        } else {
            self.orphaned_shell_overflow = self.orphaned_shell_overflow.saturating_add(1);
        }
    }

    /// Compute a 32-byte RFC 2104 `HMAC-SHA-256` value keyed by `nonce_seed || instance_entropy`
    /// over the explicitly domain-separated, length-framed message
    /// `WINRM_DERIVE_CONTEXT_PREFIX || u32_be(domain.len()) || domain || counter_a || counter_b`.
    fn derive_hmac_sha256(
        &self,
        domain: &[u8],
        counter_a: u64,
        counter_b: u64,
    ) -> Result<[u8; 32], WinRmError> {
        let domain_len = u32::try_from(domain.len())
            .map_err(|_| WinRmError::Psrp("derivation domain exceeds u32 length"))?
            .to_be_bytes();
        let mut key_material = [0u8; 64];
        key_material[..32].copy_from_slice(self.config.nonce_seed.as_bytes());
        key_material[32..].copy_from_slice(self.instance_entropy.as_bytes());
        let hmac_res = HmacSha256Key::try_new(&key_material);
        scrub_bytes(&mut key_material);
        let hmac = hmac_res.map_err(|_| WinRmError::Psrp("failed to initialize winrm hmac key"))?;
        let mut digest = [0u8; 32];
        hmac.mac_parts_into(
            &[
                WINRM_DERIVE_CONTEXT_PREFIX,
                &domain_len,
                domain,
                &counter_a.to_be_bytes(),
                &counter_b.to_be_bytes(),
            ],
            &mut digest,
        )
        .map_err(|_| WinRmError::Psrp("failed to compute winrm hmac derivation"))?;
        Ok(digest)
    }

    /// Derive a 16-byte `.NET` / `[MS-DTYP]` mixed-endian RFC 4122 v4 GUID using
    /// [`Self::derive_hmac_sha256`].
    ///
    /// Because `.NET` `Guid.ToByteArray()` encodes `Data3` (`bytes[6..8]`) in little-endian order,
    /// the RFC 4122 version nibble (`4`) is placed in the high nibble of `out[7]`, while the
    /// RFC 4122 variant bits (`10`) occupy the top two bits of `out[8]`.
    fn derive_guid(
        &self,
        domain: &[u8],
        counter_a: u64,
        counter_b: u64,
    ) -> Result<[u8; 16], WinRmError> {
        let mut digest = self.derive_hmac_sha256(domain, counter_a, counter_b)?;
        let mut out = [0u8; 16];
        out.copy_from_slice(&digest[..16]);
        scrub_bytes(&mut digest);
        // .NET mixed-endian Data3 is bytes[6..8] LE -> version nibble is high nibble of out[7].
        out[7] = (out[7] & 0x0F) + 0x40;
        out[8] = (out[8] & 0x3F) + 0x80;
        Ok(out)
    }

    fn derive_invocation_nonce(&self, session_id: u64, seq: u64) -> Result<String, WinRmError> {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut digest = self.derive_hmac_sha256(b"munio-psrp-inv-nonce", session_id, seq)?;
        let mut hex = String::with_capacity(64);
        for &b in &digest {
            hex.push(char::from(HEX[usize::from(b >> 4)]));
            hex.push(char::from(HEX[usize::from(b & 0x0F)]));
        }
        scrub_bytes(&mut digest);
        Ok(hex)
    }
}

enum PipelineRunError {
    PreDispatch(WinRmError),
    PostDispatch,
}

struct CreateExchange<'a> {
    credential: &'a BoundCredential,
    credential_deadline: Instant,
    channel_binding: &'a TlsChannelBinding,
    initial_header: Option<AuthHeader>,
    soap_xml: &'a [u8],
    expected_relates_to: &'a str,
}

struct ShellContext<'a> {
    session_id: u64,
    endpoint: &'a WinRmEndpoint,
    to_url: &'a str,
    resource_uri: &'a str,
    credential: &'a BoundCredential,
    credential_deadline: Instant,
    clock_uncertainty_secs: u64,
    channel_binding: &'a TlsChannelBinding,
    shell_id: &'a str,
}

impl<T, A, C> WinRmConnector<T, A, C>
where
    T: WinRmTransport,
    A: WinRmAuthProvider,
    C: WinRmClock,
{
    fn ensure_credential_valid(
        &self,
        credential: &BoundCredential,
        credential_deadline: Instant,
        clock_uncertainty_secs: u64,
    ) -> Result<(), WinRmError> {
        if self.clock.now() >= credential_deadline {
            return Err(WinRmError::AuthFailed(
                "step-bound credential is outside its valid time window",
            ));
        }
        let now_unix = self.clock.now_unix()?;
        verify_bound_credential_window(credential, now_unix, clock_uncertainty_secs)
    }

    fn exchange_deadline(&self) -> Result<Instant, WinRmError> {
        let total = Duration::from_secs(u64::from(self.config.operation_timeout_secs))
            .checked_add(EXCHANGE_RESPONSE_GRACE)
            .ok_or(WinRmError::Psrp("winrm exchange deadline overflow"))?;
        self.clock
            .now()
            .checked_add(total)
            .ok_or(WinRmError::Psrp("winrm exchange deadline overflow"))
    }

    fn capped_exchange_deadline(
        &self,
        credential_deadline: Instant,
    ) -> Result<Instant, WinRmError> {
        if self.clock.now() >= credential_deadline {
            return Err(WinRmError::AuthFailed(
                "step-bound credential is outside its valid time window",
            ));
        }
        Ok(self.exchange_deadline()?.min(credential_deadline))
    }

    fn receive_call_deadline(
        &self,
        op_timeout_secs: u32,
        wall_deadline: Instant,
    ) -> Result<Instant, WinRmError> {
        let per_call = Duration::from_secs(u64::from(op_timeout_secs))
            .checked_add(EXCHANGE_RESPONSE_GRACE)
            .ok_or(WinRmError::Psrp("winrm receive deadline overflow"))?;
        let candidate = self
            .clock
            .now()
            .checked_add(per_call)
            .ok_or(WinRmError::Psrp("winrm receive deadline overflow"))?;
        Ok(candidate.min(wall_deadline))
    }

    fn build_creation_fragments(
        &self,
        rpid: [u8; 16],
        fragmenter: PsrpFragmenter,
    ) -> Result<(Vec<u8>, u64), WinRmError> {
        let cap_msg = PsrpMessage::new(
            PSRP_DESTINATION_SERVER,
            PSRP_MSG_SESSION_CAPABILITY,
            rpid,
            [0u8; 16],
            String::from(
                "<Obj RefId=\"0\"><MS>\
<Version N=\"protocolversion\">2.3</Version>\
<Version N=\"PSVersion\">2.0</Version>\
<Version N=\"SerializationVersion\">1.1.0.1</Version>\
</MS></Obj>",
            ),
        )?;
        let init_msg = PsrpMessage::new(
            PSRP_DESTINATION_SERVER,
            PSRP_MSG_INIT_RUNSPACEPOOL,
            rpid,
            [0u8; 16],
            String::from(
                "<Obj RefId=\"0\"><MS>\
<I32 N=\"MinRunspaces\">1</I32>\
<I32 N=\"MaxRunspaces\">1</I32>\
<Obj N=\"PSThreadOptions\" RefId=\"1\"><I32>0</I32></Obj>\
<Obj N=\"ApartmentState\" RefId=\"2\"><I32>2</I32></Obj>\
<Obj N=\"HostInfo\" RefId=\"3\"><MS>\
<B N=\"_isHostNull\">true</B>\
<B N=\"_isHostUINull\">true</B>\
<B N=\"_isHostRawUINull\">true</B>\
<B N=\"_useRunspaceHost\">false</B>\
</MS></Obj>\
<Nil N=\"ApplicationArguments\"/>\
</MS></Obj>",
            ),
        )?;
        let mut wire = Vec::new();
        for (obj_id, msg) in [(1u64, cap_msg), (2u64, init_msg)] {
            let encoded_msg = msg.encode();
            for frag in fragmenter.fragment(obj_id, &encoded_msg)? {
                wire.extend_from_slice(&frag.encode()?);
            }
        }
        Ok((wire, 3))
    }

    /// Execute the initial WS-Man `Create` exchange, supporting bounded HTTP `401 Unauthorized`
    /// `Negotiate` multi-round continuation up to [`MAX_NEGOTIATE_ROUNDS`]. Every outbound
    /// [`AuthHeader`] is dropped and zeroized immediately after transmission, raw HTTP response
    /// bytes arrive in a zeroizing [`SecretVec`], and the entire exchange is bounded by both the
    /// exchange timeout deadline and the step-bound credential lifetime.
    fn send_soap_with_negotiate(
        &mut self,
        conn: &mut T::Connection,
        exchange: CreateExchange<'_>,
        create_transmitted: &mut bool,
        recovered_shell_id: &mut Option<String>,
    ) -> Result<SecretVec, WinRmError> {
        let CreateExchange {
            credential,
            credential_deadline,
            channel_binding,
            initial_header: mut current_header,
            soap_xml,
            expected_relates_to,
        } = exchange;
        let deadline = self.capped_exchange_deadline(credential_deadline)?;
        let mut auth_started = current_header.is_some();
        let mut saw_server_token_reply = false;
        for round in 0..=MAX_NEGOTIATE_ROUNDS {
            self.ensure_credential_valid(
                credential,
                credential_deadline,
                self.config.clock_uncertainty_secs,
            )?;
            ensure_within_exchange_deadline(self.clock.now(), deadline)?;
            let request: HttpSoapRequest = encode_http_soap_request(
                &self.config.endpoint,
                WSMAN_HTTP_PATH,
                current_header.as_ref(),
                soap_xml,
            )?;
            if current_header.is_some()
                || !matches!(
                    self.config.auth_mechanism,
                    WinRmAuthMechanism::KerberosSpnego(_)
                )
            {
                *create_transmitted = true;
            }
            let raw_resp = self.transport.post_soap(conn, &request, deadline)?;
            // Zeroize and drop the framed HTTP request, auth token, and raw response buffer
            // immediately after decoding.
            drop(request);
            drop(current_header);
            let decode_res = decode_http_soap_response(raw_resp.as_slice());
            drop(raw_resp);
            let post_call_check = self
                .ensure_credential_valid(
                    credential,
                    credential_deadline,
                    self.config.clock_uncertainty_secs,
                )
                .and_then(|()| ensure_within_exchange_deadline(self.clock.now(), deadline));
            if let Err(err) = post_call_check {
                if let Ok(resp) = decode_res
                    && resp.status_code() == 200
                {
                    let mutual_auth_ok = match &self.config.auth_mechanism {
                        WinRmAuthMechanism::KerberosSpnego(_) => resp
                            .www_authenticate()
                            .and_then(|www_auth| validate_server_negotiate_token(www_auth).ok())
                            .is_some_and(|decoded_token| {
                                validate_server_negotiate_response_token(
                                    decoded_token.as_slice(),
                                    !saw_server_token_reply,
                                    true,
                                )
                                .is_ok()
                                    && self
                                        .auth_provider
                                        .verify_server_mutual_auth(
                                            &self.config.auth_mechanism,
                                            Some(decoded_token.as_slice()),
                                        )
                                        .is_ok()
                            }),
                        _ => self
                            .auth_provider
                            .verify_server_mutual_auth(&self.config.auth_mechanism, None)
                            .is_ok(),
                    };
                    if mutual_auth_ok
                        && let Ok(parsed) = parse_create_response(resp.body(), expected_relates_to)
                    {
                        *recovered_shell_id = Some(parsed.shell_id);
                    }
                }
                return Err(err);
            }
            let resp = decode_res?;

            if resp.status_code() == 401 {
                *create_transmitted = false;
                if !matches!(
                    self.config.auth_mechanism,
                    WinRmAuthMechanism::KerberosSpnego(_)
                ) {
                    return Err(WinRmError::AuthFailed(
                        "winrm peer returned HTTP 401 for non-Negotiate mechanism",
                    ));
                }
                if round == MAX_NEGOTIATE_ROUNDS {
                    return Err(WinRmError::AuthFailed(
                        "winrm Negotiate authentication exceeded MAX_NEGOTIATE_ROUNDS",
                    ));
                }
                let Some(www_auth) = resp.www_authenticate() else {
                    return Err(WinRmError::AuthFailed(
                        "winrm HTTP 401 response missing WWW-Authenticate header",
                    ));
                };
                let challenge_token = validate_www_authenticate_challenge(www_auth)?;
                if challenge_token.is_none() && auth_started {
                    return Err(WinRmError::AuthFailed(
                        "winrm peer repeated bare Negotiate challenge after authentication started",
                    ));
                }
                if let Some(tok) = challenge_token.as_ref() {
                    let _ = validate_server_negotiate_response_token(
                        tok.as_slice(),
                        !saw_server_token_reply,
                        false,
                    )?;
                    saw_server_token_reply = true;
                }
                let next_hdr = self.auth_provider.step_challenge(
                    &self.config.auth_mechanism,
                    &self.config.endpoint,
                    credential,
                    channel_binding,
                    challenge_token
                        .as_ref()
                        .map(munio_custody::secret::SecretVec::as_slice),
                )?;
                if next_hdr.is_none() {
                    return Err(WinRmError::AuthFailed(
                        "Kerberos SPNEGO auth provider did not emit continuation Authorization header",
                    ));
                }
                auth_started = true;
                current_header = next_hdr;
                continue;
            }
            if resp.status_code() == 403 {
                *create_transmitted = false;
                return Err(WinRmError::AuthFailed(
                    "winrm peer rejected authorization (HTTP 403)",
                ));
            }
            if resp.status_code() != 200 {
                if let Err(err @ WinRmError::SoapFault { .. }) =
                    parse_soap_fault(resp.body(), expected_relates_to)
                {
                    *create_transmitted = false;
                    return Err(err);
                }
                return Err(WinRmError::WsMan("winrm peer returned non-200 HTTP status"));
            }
            match &self.config.auth_mechanism {
                WinRmAuthMechanism::KerberosSpnego(_) => {
                    let Some(www_auth) = resp.www_authenticate() else {
                        return Err(WinRmError::AuthFailed(
                            "winrm HTTP 200 response missing Kerberos Negotiate mutual auth header",
                        ));
                    };
                    let decoded_token = validate_server_negotiate_token(www_auth)?;
                    let _ = validate_server_negotiate_response_token(
                        decoded_token.as_slice(),
                        !saw_server_token_reply,
                        true,
                    )?;
                    self.auth_provider.verify_server_mutual_auth(
                        &self.config.auth_mechanism,
                        Some(decoded_token.as_slice()),
                    )?;
                }
                _ => {
                    self.auth_provider
                        .verify_server_mutual_auth(&self.config.auth_mechanism, None)?;
                }
            }
            return Ok(resp.into_body());
        }
        Err(WinRmError::AuthFailed(
            "winrm Negotiate authentication exceeded MAX_NEGOTIATE_ROUNDS",
        ))
    }

    fn send_soap_checked(
        &mut self,
        conn: &mut T::Connection,
        conn_unusable: &mut bool,
        auth_header: Option<AuthHeader>,
        soap_xml: &[u8],
        expected_relates_to: &str,
        deadline: Instant,
    ) -> Result<SecretVec, WinRmError> {
        if *conn_unusable {
            return Err(WinRmError::ConnectionLost(
                "winrm connection is unusable after prior transport, framing, or timeout fault",
            ));
        }
        let request: HttpSoapRequest = encode_http_soap_request(
            &self.config.endpoint,
            WSMAN_HTTP_PATH,
            auth_header.as_ref(),
            soap_xml,
        )?;
        let raw_resp = match self.transport.post_soap(conn, &request, deadline) {
            Ok(raw) => raw,
            Err(err) => {
                *conn_unusable = true;
                return Err(err);
            }
        };
        drop(request);
        drop(auth_header);
        let decode_res = decode_http_soap_response(raw_resp.as_slice());
        drop(raw_resp);
        let resp = match decode_res {
            Ok(r) => r,
            Err(err) => {
                *conn_unusable = true;
                return Err(err);
            }
        };
        if resp.status_code() == 401 || resp.status_code() == 403 {
            *conn_unusable = true;
            return Err(WinRmError::AuthFailed(
                "winrm peer rejected authentication or authorization",
            ));
        }
        if resp.status_code() != 200 {
            if let Err(err @ WinRmError::SoapFault { .. }) =
                parse_soap_fault(resp.body(), expected_relates_to)
            {
                return Err(err);
            }
            *conn_unusable = true;
            return Err(WinRmError::WsMan("winrm peer returned non-200 HTTP status"));
        }
        Ok(resp.into_body())
    }

    fn send_session_soap_checked(
        &mut self,
        session: &mut WinRmSession<T::Connection>,
        auth_header: Option<AuthHeader>,
        soap_xml: &[u8],
        expected_relates_to: &str,
        deadline: Instant,
    ) -> Result<SecretVec, WinRmError> {
        let Some(conn) = session.conn.as_mut() else {
            return Err(WinRmError::ConnectionLost(
                "winrm session connection is closed",
            ));
        };
        self.send_soap_checked(
            conn,
            &mut session.conn_unusable,
            auth_header,
            soap_xml,
            expected_relates_to,
            deadline,
        )
    }

    fn retire_untrusted_session(&mut self, session: &mut WinRmSession<T::Connection>) {
        session.poisoned = true;
        if let Some(mut conn) = session.conn.take() {
            if session.conn_unusable {
                self.record_orphaned_shell(
                    session.session_id,
                    Some(session.shell_id.clone()),
                    "retire_conn_unusable",
                );
            } else {
                let to_url = session.endpoint.wsman_url();
                let seq = session.next_seq.saturating_add(1);
                session.next_seq = seq;
                let shell_ctx = ShellContext {
                    session_id: session.session_id,
                    endpoint: &session.endpoint,
                    to_url: &to_url,
                    resource_uri: &session.resource_uri,
                    credential: &session.credential,
                    credential_deadline: session.credential_deadline,
                    clock_uncertainty_secs: session.clock_uncertainty_secs,
                    channel_binding: &session.channel_binding,
                    shell_id: &session.shell_id,
                };
                if !self.best_effort_delete_shell(
                    &mut conn,
                    &mut session.conn_unusable,
                    &shell_ctx,
                    seq,
                ) {
                    self.record_orphaned_shell(
                        session.session_id,
                        Some(session.shell_id.clone()),
                        "retire_delete_failed",
                    );
                }
            }
            self.transport.close(conn);
        }
        session.pool.mark_closed();
    }

    fn subsequent_header(
        &mut self,
        endpoint: &WinRmEndpoint,
        credential: &BoundCredential,
        channel_binding: &TlsChannelBinding,
    ) -> Result<Option<AuthHeader>, WinRmError> {
        self.auth_provider.subsequent_request_header(
            &self.config.auth_mechanism,
            endpoint,
            credential,
            channel_binding,
        )
    }

    fn run_typed_pipeline(
        &mut self,
        session: &mut WinRmSession<T::Connection>,
        command: TypedWinRmCommand,
        input: &AgentlessStepInput,
    ) -> Result<(PipelineFsm, String), PipelineRunError> {
        if session.poisoned {
            return Err(PipelineRunError::PreDispatch(WinRmError::Psrp(
                "winrm session is poisoned after a prior pipeline failure",
            )));
        }
        if input.plan_digest != session.credential.plan_digest()
            || input.step_id != session.credential.step_id()
            || input.target_id != session.credential.target_id()
        {
            return Err(PipelineRunError::PreDispatch(WinRmError::Integrity(
                "agentless step input does not match session BoundCredential scope",
            )));
        }
        self.ensure_credential_valid(
            &session.credential,
            session.credential_deadline,
            session.clock_uncertainty_secs,
        )
        .map_err(PipelineRunError::PreDispatch)?;
        session
            .pool
            .require_opened()
            .map_err(PipelineRunError::PreDispatch)?;
        let fragmenter = PsrpFragmenter::new(self.config.max_fragment_bytes)
            .map_err(PipelineRunError::PreDispatch)?;

        session.next_seq = session
            .next_seq
            .checked_add(1)
            .ok_or(PipelineRunError::PreDispatch(WinRmError::Psrp(
                "session sequence counter overflow",
            )))?;
        let pid = self
            .derive_guid(b"munio-psrp-pid", session.session_id, session.next_seq)
            .map_err(PipelineRunError::PreDispatch)?;
        let invocation_nonce = self
            .derive_invocation_nonce(session.session_id, session.next_seq)
            .map_err(PipelineRunError::PreDispatch)?;
        let cmd_id = format_dotnet_guid_upper(&pid);

        let peer_ver =
            session
                .pool
                .peer_protocol_version()
                .ok_or(PipelineRunError::PreDispatch(WinRmError::Psrp(
                    "runspace pool missing negotiated peer protocol version",
                )))?;
        let clixml = command
            .encode_create_pipeline_clixml(input, peer_ver, &invocation_nonce)
            .map_err(PipelineRunError::PreDispatch)?;
        let create_msg = PsrpMessage::new(
            PSRP_DESTINATION_SERVER,
            PSRP_MSG_CREATE_PIPELINE,
            session.pool.rpid(),
            pid,
            clixml,
        )
        .map_err(PipelineRunError::PreDispatch)?;
        let encoded_msg = create_msg.encode();
        let obj_id = session.next_object_id;
        session.next_object_id =
            session
                .next_object_id
                .checked_add(1)
                .ok_or(PipelineRunError::PreDispatch(WinRmError::Psrp(
                    "psrp object_id counter overflow",
                )))?;

        let frags = fragmenter
            .fragment(obj_id, &encoded_msg)
            .map_err(PipelineRunError::PreDispatch)?;
        let mut frag_iter = frags.into_iter();
        let first_frag =
            frag_iter
                .next()
                .ok_or(PipelineRunError::PreDispatch(WinRmError::Psrp(
                    "psrp fragmenter produced zero fragments",
                )))?;
        let first_frag_wire = first_frag.encode().map_err(PipelineRunError::PreDispatch)?;
        let remaining_frags: Vec<_> = frag_iter.collect();

        let to_url = session.endpoint.wsman_url();
        let cmd_mid = self
            .next_message_id(session)
            .map_err(PipelineRunError::PreDispatch)?;
        let cmd_env = build_command_envelope(
            &to_url,
            &session.resource_uri,
            &cmd_mid,
            &session.shell_id,
            &cmd_id,
            &first_frag_wire,
            self.config.operation_timeout_secs,
        )
        .map_err(PipelineRunError::PreDispatch)?;
        let cmd_hdr = self
            .subsequent_header(
                &session.endpoint,
                &session.credential,
                &session.channel_binding,
            )
            .map_err(PipelineRunError::PreDispatch)?;
        let cmd_deadline = self
            .capped_exchange_deadline(session.credential_deadline)
            .map_err(PipelineRunError::PreDispatch)?;

        // Arm fail-closed poisoning BEFORE attempting Command dispatch: once transmission is
        // attempted, the remote peer may have started executing the pipeline even if transport,
        // deadline, CommandResponse framing, or CommandId verification subsequently fails.
        session.poisoned = true;

        let cmd_body = match self.send_session_soap_checked(
            session,
            cmd_hdr,
            &cmd_env,
            &cmd_mid,
            cmd_deadline,
        ) {
            Ok(body) => body,
            Err(_err) => {
                self.best_effort_signal_terminate(session, &to_url, &cmd_id);
                self.retire_untrusted_session(session);
                return Err(PipelineRunError::PostDispatch);
            }
        };
        if ensure_within_exchange_deadline(self.clock.now(), cmd_deadline).is_err()
            || self
                .ensure_credential_valid(
                    &session.credential,
                    session.credential_deadline,
                    session.clock_uncertainty_secs,
                )
                .is_err()
        {
            self.best_effort_signal_terminate(session, &to_url, &cmd_id);
            self.retire_untrusted_session(session);
            return Err(PipelineRunError::PostDispatch);
        }
        let cmd_resp = match parse_command_response(cmd_body.as_slice(), &cmd_mid) {
            Ok(resp) => resp,
            Err(_err) => {
                self.best_effort_signal_terminate(session, &to_url, &cmd_id);
                self.retire_untrusted_session(session);
                return Err(PipelineRunError::PostDispatch);
            }
        };
        if !cmd_resp.command_id.eq_ignore_ascii_case(&cmd_id) {
            self.best_effort_signal_terminate(session, &to_url, &cmd_id);
            self.retire_untrusted_session(session);
            return Err(PipelineRunError::PostDispatch);
        }

        let outcome = self.drive_active_pipeline(
            session,
            pid,
            &to_url,
            &cmd_resp.command_id,
            &remaining_frags,
        );
        match outcome {
            Ok(pipeline) => {
                self.best_effort_signal_terminate(session, &to_url, &cmd_resp.command_id);
                // Keep `session.poisoned = true` armed until the caller confirms
                // `PipelineState::Completed` and parses/validates invocation-bound output.
                Ok((pipeline, invocation_nonce))
            }
            Err(_err) => {
                self.best_effort_signal_terminate(session, &to_url, &cmd_resp.command_id);
                self.retire_untrusted_session(session);
                Err(PipelineRunError::PostDispatch)
            }
        }
    }

    fn finalize_typed_pipeline_result<R>(
        &mut self,
        session: &mut WinRmSession<T::Connection>,
        parsed: Result<R, WinRmError>,
    ) -> Result<R, ExecutionError> {
        match parsed {
            Ok(result) => {
                if session.conn_unusable || session.reassembler.inflight_count() != 0 {
                    self.retire_untrusted_session(session);
                } else {
                    session.poisoned = false;
                }
                Ok(result)
            }
            Err(err) => {
                self.retire_untrusted_session(session);
                Err(err.into())
            }
        }
    }

    fn drive_active_pipeline(
        &mut self,
        session: &mut WinRmSession<T::Connection>,
        pid: [u8; 16],
        to_url: &str,
        command_id: &str,
        remaining_frags: &[crate::psrp::PsrpFragment],
    ) -> Result<PipelineFsm, WinRmError> {
        // Per [MS-PSRP] §3.1.5.2.2, fragments 1..N of a multi-fragment CREATE_PIPELINE are sent
        // sequentially via WS-Man `Send` (`Name="stdin"`) with `End="true"` on the final fragment.
        for (idx, frag) in remaining_frags.iter().enumerate() {
            self.ensure_credential_valid(
                &session.credential,
                session.credential_deadline,
                session.clock_uncertainty_secs,
            )?;
            let frag_wire = frag.encode()?;
            let end_of_stream = idx + 1 == remaining_frags.len();
            let send_mid = self.next_message_id(session)?;
            let send_env = build_send_envelope(&WsManSendParams {
                to_url,
                resource_uri: &session.resource_uri,
                message_id: &send_mid,
                shell_id: &session.shell_id,
                command_id,
                stream_bytes: &frag_wire,
                end_of_stream,
                operation_timeout_secs: self.config.operation_timeout_secs,
            })?;
            let send_hdr = self.subsequent_header(
                &session.endpoint,
                &session.credential,
                &session.channel_binding,
            )?;
            let send_deadline = self.capped_exchange_deadline(session.credential_deadline)?;
            let send_body = self.send_session_soap_checked(
                session,
                send_hdr,
                &send_env,
                &send_mid,
                send_deadline,
            )?;
            self.ensure_credential_valid(
                &session.credential,
                session.credential_deadline,
                session.clock_uncertainty_secs,
            )?;
            ensure_within_exchange_deadline(self.clock.now(), send_deadline)?;
            parse_send_response(send_body.as_slice(), &send_mid)?;
        }

        let mut pipeline = PipelineFsm::new(session.pool.rpid(), pid)?;
        pipeline.mark_running()?;

        let deadline = self
            .clock
            .now()
            .checked_add(self.config.receive_wall_budget)
            .ok_or(WinRmError::Psrp(
                "winrm receive wall-clock deadline overflow",
            ))?
            .min(session.credential_deadline);
        for _ in 0..self.config.max_receive_rounds {
            if pipeline.state().is_terminal() {
                break;
            }
            self.ensure_credential_valid(
                &session.credential,
                session.credential_deadline,
                session.clock_uncertainty_secs,
            )?;
            let op_timeout_secs = remaining_receive_timeout_secs(
                self.clock.now(),
                deadline,
                self.config.operation_timeout_secs,
            )?;
            let recv_mid = self.next_message_id(session)?;
            let recv_env = build_receive_envelope(
                to_url,
                &session.resource_uri,
                &recv_mid,
                &session.shell_id,
                Some(command_id),
                op_timeout_secs,
            )?;
            let recv_hdr = self.subsequent_header(
                &session.endpoint,
                &session.credential,
                &session.channel_binding,
            )?;
            let recv_call_deadline = self.receive_call_deadline(op_timeout_secs, deadline)?;
            let recv_body = match self.send_session_soap_checked(
                session,
                recv_hdr,
                &recv_env,
                &recv_mid,
                recv_call_deadline,
            ) {
                Ok(body) => {
                    ensure_within_deadline(self.clock.now(), deadline)?;
                    self.ensure_credential_valid(
                        &session.credential,
                        session.credential_deadline,
                        session.clock_uncertainty_secs,
                    )?;
                    body
                }
                Err(err) if err.is_wsman_operation_timeout() => {
                    // Normal idle Receive OperationTimeout (0x80338029) correlated to `recv_mid`:
                    // verify wall-clock budget and credential lifetime before continuing to poll
                    // without re-issuing Command.
                    ensure_within_deadline(self.clock.now(), deadline)?;
                    self.ensure_credential_valid(
                        &session.credential,
                        session.credential_deadline,
                        session.clock_uncertainty_secs,
                    )?;
                    continue;
                }
                Err(err) => return Err(err),
            };
            let recv_resp = parse_receive_response(recv_body.as_slice(), &recv_mid)?;
            if recv_resp.command_state.is_some()
                && !recv_resp
                    .command_state_command_id
                    .as_deref()
                    .is_some_and(|cid| cid.eq_ignore_ascii_case(command_id))
            {
                return Err(WinRmError::WsMan(
                    "ReceiveResponse CommandState CommandId missing or mismatched",
                ));
            }
            for chunk in recv_resp.streams {
                if chunk.name != "stdout" {
                    return Err(WinRmError::WsMan(
                        "ReceiveResponse stream name must be stdout",
                    ));
                }
                match chunk.command_id.as_deref() {
                    Some(cid) if cid.eq_ignore_ascii_case(command_id) => {}
                    Some(_) => {
                        return Err(WinRmError::WsMan(
                            "ReceiveResponse stream CommandId does not match active pipeline",
                        ));
                    }
                    None => {
                        return Err(WinRmError::WsMan(
                            "ReceiveResponse pipeline stream missing CommandId attribute",
                        ));
                    }
                }
                let frags = decode_fragment_stream(&chunk.bytes)?;
                for frag in frags {
                    if let Some(msg_bytes) = session.reassembler.push(frag)? {
                        let msg = PsrpMessage::decode(&msg_bytes)?;
                        pipeline.apply_server_message(&msg)?;
                    }
                }
            }
            if !pipeline.state().is_terminal()
                && recv_resp.command_state == Some(CommandState::Done)
            {
                return Err(WinRmError::Psrp(
                    "WS-Man CommandState Done received before terminal PSRP PIPELINE_STATE",
                ));
            }
        }
        if !pipeline.state().is_terminal() {
            return Err(WinRmError::Psrp(
                "winrm pipeline exceeded max_receive_rounds without terminal state",
            ));
        }
        Ok(pipeline)
    }

    fn best_effort_signal_terminate(
        &mut self,
        session: &mut WinRmSession<T::Connection>,
        to_url: &str,
        command_id: &str,
    ) {
        if session.conn_unusable
            || self
                .ensure_credential_valid(
                    &session.credential,
                    session.credential_deadline,
                    session.clock_uncertainty_secs,
                )
                .is_err()
        {
            return;
        }
        if let Ok(sig_mid) = self.next_message_id(session)
            && let Ok(sig_env) = build_signal_terminate_envelope(
                to_url,
                &session.resource_uri,
                &sig_mid,
                &session.shell_id,
                command_id,
                self.config.operation_timeout_secs,
            )
            && let Ok(sig_hdr) = self.subsequent_header(
                &session.endpoint,
                &session.credential,
                &session.channel_binding,
            )
            && let Ok(sig_deadline) = self.capped_exchange_deadline(session.credential_deadline)
            && let Ok(sig_body) =
                self.send_session_soap_checked(session, sig_hdr, &sig_env, &sig_mid, sig_deadline)
        {
            let _ = parse_signal_response(sig_body.as_slice(), &sig_mid);
        }
    }

    fn next_message_id(
        &self,
        session: &mut WinRmSession<T::Connection>,
    ) -> Result<String, WinRmError> {
        session.next_seq = session
            .next_seq
            .checked_add(1)
            .ok_or(WinRmError::WsMan("wsman message sequence counter overflow"))?;
        let bytes = self.derive_guid(b"munio-wsman-mid", session.session_id, session.next_seq)?;
        Ok(format_message_id(&bytes))
    }

    fn best_effort_delete_shell(
        &mut self,
        conn: &mut T::Connection,
        conn_unusable: &mut bool,
        ctx: &ShellContext<'_>,
        seq: u64,
    ) -> bool {
        if *conn_unusable
            || self
                .ensure_credential_valid(
                    ctx.credential,
                    ctx.credential_deadline,
                    ctx.clock_uncertainty_secs,
                )
                .is_err()
        {
            return false;
        }
        if let Ok(mid_bytes) = self.derive_guid(b"munio-wsman-del", ctx.session_id, seq) {
            let mid = format_message_id(&mid_bytes);
            if let Ok(env) = build_delete_envelope(
                ctx.to_url,
                ctx.resource_uri,
                &mid,
                ctx.shell_id,
                self.config.operation_timeout_secs,
            ) && let Ok(hdr) =
                self.subsequent_header(ctx.endpoint, ctx.credential, ctx.channel_binding)
                && let Ok(del_deadline) = self.capped_exchange_deadline(ctx.credential_deadline)
                && let Ok(body) =
                    self.send_soap_checked(conn, conn_unusable, hdr, &env, &mid, del_deadline)
            {
                return parse_delete_response(body.as_slice(), &mid).is_ok();
            }
        }
        false
    }

    fn complete_runspace_pool_open(
        &mut self,
        conn: &mut T::Connection,
        conn_unusable: &mut bool,
        ctx: &ShellContext<'_>,
        rpid: [u8; 16],
        initial_creation_bytes: Option<&[u8]>,
        seq: &mut u64,
    ) -> Result<(RunspacePoolFsm, PsrpReassembler), WinRmError> {
        let mut pool = RunspacePoolFsm::new(rpid)?;
        pool.begin_open()?;
        let mut reassembler = PsrpReassembler::new();
        if let Some(initial_bytes) = initial_creation_bytes {
            feed_runspace_stream(&mut reassembler, &mut pool, initial_bytes)?;
        }
        let deadline = self
            .clock
            .now()
            .checked_add(self.config.receive_wall_budget)
            .ok_or(WinRmError::Psrp(
                "winrm receive wall-clock deadline overflow",
            ))?
            .min(ctx.credential_deadline);
        for _ in 0..self.config.max_receive_rounds {
            if pool.state() == RunspacePoolState::Opened {
                break;
            }
            self.ensure_credential_valid(
                ctx.credential,
                ctx.credential_deadline,
                ctx.clock_uncertainty_secs,
            )?;
            let op_timeout_secs = remaining_receive_timeout_secs(
                self.clock.now(),
                deadline,
                self.config.operation_timeout_secs,
            )?;
            *seq = seq
                .checked_add(1)
                .ok_or(WinRmError::WsMan("wsman message sequence counter overflow"))?;
            let recv_mid =
                format_message_id(&self.derive_guid(b"munio-wsman-mid", ctx.session_id, *seq)?);
            let recv_env = build_receive_envelope(
                ctx.to_url,
                ctx.resource_uri,
                &recv_mid,
                ctx.shell_id,
                None,
                op_timeout_secs,
            )?;
            let recv_hdr =
                self.subsequent_header(ctx.endpoint, ctx.credential, ctx.channel_binding)?;
            let recv_call_deadline = self.receive_call_deadline(op_timeout_secs, deadline)?;
            let recv_body = match self.send_soap_checked(
                conn,
                conn_unusable,
                recv_hdr,
                &recv_env,
                &recv_mid,
                recv_call_deadline,
            ) {
                Ok(body) => {
                    ensure_within_deadline(self.clock.now(), deadline)?;
                    self.ensure_credential_valid(
                        ctx.credential,
                        ctx.credential_deadline,
                        ctx.clock_uncertainty_secs,
                    )?;
                    body
                }
                Err(err) if err.is_wsman_operation_timeout() => {
                    ensure_within_deadline(self.clock.now(), deadline)?;
                    self.ensure_credential_valid(
                        ctx.credential,
                        ctx.credential_deadline,
                        ctx.clock_uncertainty_secs,
                    )?;
                    continue;
                }
                Err(err) => return Err(err),
            };
            let recv_resp = parse_receive_response(recv_body.as_slice(), &recv_mid)?;
            if recv_resp.command_state.is_some() {
                return Err(WinRmError::WsMan(
                    "shell-level ReceiveResponse must not carry CommandState",
                ));
            }
            for chunk in recv_resp.streams {
                if chunk.name != "stdout" {
                    return Err(WinRmError::WsMan(
                        "ReceiveResponse stream name must be stdout",
                    ));
                }
                if chunk.command_id.is_some() {
                    return Err(WinRmError::WsMan(
                        "shell-level ReceiveResponse stream must not carry a CommandId attribute",
                    ));
                }
                feed_runspace_stream(&mut reassembler, &mut pool, &chunk.bytes)?;
            }
        }
        if pool.state() != RunspacePoolState::Opened {
            return Err(WinRmError::Psrp(
                "runspace pool did not reach Opened within max_receive_rounds",
            ));
        }
        Ok((pool, reassembler))
    }
}

impl<T, A, C> AgentlessConnector for WinRmConnector<T, A, C>
where
    T: WinRmTransport,
    A: WinRmAuthProvider,
    C: WinRmClock,
{
    type Session = WinRmSession<T::Connection>;

    fn transport(&self) -> ConnectorTransport {
        ConnectorTransport::WinRmHttps
    }

    fn acquire(
        &mut self,
        appraisal: &VerifiedTransportAppraisal,
        credential: &BoundCredential,
    ) -> Result<Self::Session, ExecutionError> {
        // 1. Validate mechanism & fail closed on legacy mechanisms BEFORE touching transport.
        validate_auth_mechanism(&self.config.auth_mechanism, &self.config.endpoint)?;

        // 1b. Enforce step-bound credential validity window (with conservative clock uncertainty)
        //     BEFORE touching transport so expired or not-yet-valid credentials never dial a peer,
        //     and compute a monotonic upper bound for continuous lifetime enforcement.
        let now = self.clock.now();
        let now_unix = self.clock.now_unix()?;
        let credential_deadline = compute_credential_deadline(
            now,
            now_unix,
            credential,
            self.config.clock_uncertainty_secs,
        )?;

        // 2. Derive concrete TLS policy from VerifiedTransportAppraisal.
        let policy = WinRmTlsPolicy::from_appraisal(appraisal, &self.config.endpoint)?;

        // 3. When using client-certificate mTLS, bind cert_sha512 to step-bound credential BEFORE
        //    opening the TLS handshake so an unbound certificate is never transmitted.
        let client_cert = match &self.config.auth_mechanism {
            WinRmAuthMechanism::ClientCertificate(binding) => {
                if binding.cert_sha512 != credential.material_digest() {
                    return Err(WinRmError::AuthFailed(
                        "client certificate digest does not match step-bound credential digest",
                    )
                    .into());
                }
                Some(binding)
            }
            WinRmAuthMechanism::KerberosSpnego(_) => None,
            WinRmAuthMechanism::Ntlm
            | WinRmAuthMechanism::CredSsp
            | WinRmAuthMechanism::Basic
            | WinRmAuthMechanism::Digest => {
                return Err(WinRmError::LegacyMechanismRefused(
                    "legacy mechanism refused during acquire",
                )
                .into());
            }
        };

        // 4. Establish live HTTPS connection enforcing policy within a bounded connect deadline
        //    (`min(now + connect_timeout, credential_deadline)`).
        let connect_deadline = now
            .checked_add(self.config.connect_timeout)
            .ok_or(WinRmError::Transport("winrm connect deadline overflow"))?
            .min(credential_deadline);
        let (mut conn, live_obs) = self.transport.connect(
            &self.config.endpoint,
            &policy,
            client_cert,
            connect_deadline,
        )?;

        // 4b. Re-verify credential lifetime and connect timeout immediately after TLS connect so
        //     a slow or non-cooperative handshake cannot proceed past credential expiry or the
        //     connect deadline.
        if let Err(err) = self
            .ensure_credential_valid(
                credential,
                credential_deadline,
                self.config.clock_uncertainty_secs,
            )
            .and_then(|()| ensure_within_connect_deadline(self.clock.now(), connect_deadline))
        {
            self.transport.close(conn);
            return Err(err.into());
        }

        // 5. Re-verify live TLS observation (including client-cert mTLS identity when applicable)
        //    and compute RFC 5929 §4.1 channel binding BEFORE requesting or transmitting any
        //    authentication token.
        let channel_binding = match policy.verify_observation(&live_obs, client_cert) {
            Ok(cb) => cb,
            Err(err) => {
                self.transport.close(conn);
                return Err(err.into());
            }
        };

        // 6. Acquire initial step-bound auth header (for Kerberos SPNEGO) bound to live channel
        //    binding.
        let auth_header = match self.auth_provider.initial_header(
            &self.config.auth_mechanism,
            &self.config.endpoint,
            credential,
            &channel_binding,
        ) {
            Ok(hdr) => hdr,
            Err(err) => {
                self.transport.close(conn);
                return Err(err.into());
            }
        };

        // Enforce that Kerberos SPNEGO actually yielded a Negotiate header.
        if matches!(
            self.config.auth_mechanism,
            WinRmAuthMechanism::KerberosSpnego(_)
        ) && auth_header.is_none()
        {
            self.transport.close(conn);
            return Err(WinRmError::AuthFailed(
                "Kerberos SPNEGO auth provider did not emit an Authorization header",
            )
            .into());
        }

        // 7. Open WS-Man Shell + PSRP RunspacePool (`SESSION_CAPABILITY` + `INIT_RUNSPACEPOOL`).
        let Some(session_id) = self.session_counter.checked_add(1) else {
            self.transport.close(conn);
            return Err(WinRmError::Psrp("winrm session counter overflow").into());
        };
        self.session_counter = session_id;
        let rpid = match self.derive_guid(b"munio-psrp-rpid", session_id, 0) {
            Ok(g) => g,
            Err(err) => {
                self.transport.close(conn);
                return Err(err.into());
            }
        };
        let fragmenter = match PsrpFragmenter::new(self.config.max_fragment_bytes) {
            Ok(f) => f,
            Err(err) => {
                self.transport.close(conn);
                return Err(err.into());
            }
        };
        let (creation_frags, next_object_id) = match self.build_creation_fragments(rpid, fragmenter)
        {
            Ok(v) => v,
            Err(err) => {
                self.transport.close(conn);
                return Err(err.into());
            }
        };

        let resource_uri = self.config.jea_policy.resource_uri();
        let to_url = self.config.endpoint.wsman_url();
        let mut seq = 1u64;
        let create_mid = match self.derive_guid(b"munio-wsman-mid", session_id, seq) {
            Ok(b) => format_message_id(&b),
            Err(err) => {
                self.transport.close(conn);
                return Err(err.into());
            }
        };
        let shell_hint = format_dotnet_guid_upper(&rpid);
        let create_env = match build_create_envelope(
            &to_url,
            &resource_uri,
            &create_mid,
            &shell_hint,
            &creation_frags,
            self.config.operation_timeout_secs,
        ) {
            Ok(e) => e,
            Err(err) => {
                self.transport.close(conn);
                return Err(err.into());
            }
        };

        let mut create_transmitted = false;
        let mut recovered_shell_id = None;
        let create_body = match self.send_soap_with_negotiate(
            &mut conn,
            CreateExchange {
                credential,
                credential_deadline,
                channel_binding: &channel_binding,
                initial_header: auth_header,
                soap_xml: &create_env,
                expected_relates_to: &create_mid,
            },
            &mut create_transmitted,
            &mut recovered_shell_id,
        ) {
            Ok(b) => b,
            Err(err) => {
                if create_transmitted {
                    self.record_orphaned_shell(
                        session_id,
                        recovered_shell_id,
                        "create_exchange_failed_after_transmission",
                    );
                }
                self.transport.close(conn);
                return Err(err.into());
            }
        };
        let create_resp = match parse_create_response(create_body.as_slice(), &create_mid) {
            Ok(r) => r,
            Err(err) => {
                self.record_orphaned_shell(session_id, None, "create_response_parse_failed");
                self.transport.close(conn);
                return Err(err.into());
            }
        };

        let endpoint_clone = self.config.endpoint.clone();
        let mut conn_unusable = false;
        let shell_ctx = ShellContext {
            session_id,
            endpoint: &endpoint_clone,
            to_url: &to_url,
            resource_uri: &resource_uri,
            credential,
            credential_deadline,
            clock_uncertainty_secs: self.config.clock_uncertainty_secs,
            channel_binding: &channel_binding,
            shell_id: &create_resp.shell_id,
        };
        let (pool, reassembler) = match self.complete_runspace_pool_open(
            &mut conn,
            &mut conn_unusable,
            &shell_ctx,
            rpid,
            create_resp.creation_bytes.as_deref(),
            &mut seq,
        ) {
            Ok(opened) => opened,
            Err(err) => {
                if conn_unusable {
                    self.record_orphaned_shell(
                        session_id,
                        Some(create_resp.shell_id.clone()),
                        "runspace_open_failed_conn_unusable",
                    );
                } else if !self.best_effort_delete_shell(
                    &mut conn,
                    &mut conn_unusable,
                    &shell_ctx,
                    seq.saturating_add(1),
                ) {
                    self.record_orphaned_shell(
                        session_id,
                        Some(create_resp.shell_id.clone()),
                        "runspace_open_failed_delete_failed",
                    );
                }
                self.transport.close(conn);
                return Err(err.into());
            }
        };

        Ok(WinRmSession {
            conn: Some(conn),
            conn_unusable,
            session_id,
            endpoint: endpoint_clone,
            resource_uri,
            observation: live_obs,
            channel_binding,
            credential: credential.clone(),
            credential_deadline,
            clock_uncertainty_secs: self.config.clock_uncertainty_secs,
            shell_id: create_resp.shell_id,
            pool,
            reassembler,
            next_object_id,
            next_seq: seq,
            poisoned: false,
        })
    }

    fn negotiated_properties(
        &self,
        session: &Self::Session,
    ) -> Result<NegotiatedTransportProperties, ExecutionError> {
        Ok(session
            .observation
            .to_negotiated_properties(&session.endpoint))
    }

    /// Execute a typed remote step over a `[MS-PSRP]` pipeline.
    ///
    /// Authoritative typed-result contract:
    /// - When the pipeline reaches [`PipelineState::Completed`] and emits structured JSON output
    ///   matching the exact per-invocation binding (`command`, `target_id`, `step_id`,
    ///   `plan_digest`, `invocation_nonce`), that structured output is authoritative even if
    ///   non-terminating `ERROR_RECORD` entries were also emitted during execution (malformed or
    ///   mismatched JSON fails closed with [`WinRmError::Integrity`]).
    /// - Once WS-Man `Command` dispatch has been attempted, any transport, framing, timeout,
    ///   protocol, or non-`Completed`/output-less pipeline failure leaves remote side-effect state
    ///   **uncertain**, so this poisons/retires the session and returns
    ///   `Ok(ConnectorStepResult::ConnectionLost)` instead of falsely asserting `Failed`.
    fn execute_step(
        &mut self,
        session: &mut Self::Session,
        input: &AgentlessStepInput,
    ) -> Result<ConnectorStepResult, ExecutionError> {
        let (pipeline, invocation_nonce) =
            match self.run_typed_pipeline(session, TypedWinRmCommand::InvokeStep, input) {
                Ok(p) => p,
                Err(PipelineRunError::PostDispatch) => {
                    return Ok(ConnectorStepResult::ConnectionLost);
                }
                Err(PipelineRunError::PreDispatch(err)) => return Err(err.into()),
            };
        if pipeline.state() == PipelineState::Completed && !pipeline.outputs().is_empty() {
            let expected = ExpectedOutputBinding {
                command: TypedWinRmCommand::InvokeStep.cmdlet_name(),
                target_id: &input.target_id,
                step_id: &input.step_id,
                plan_digest_hex: input.plan_digest.to_hex(),
                invocation_nonce: &invocation_nonce,
            };
            return self.finalize_typed_pipeline_result(
                session,
                parse_execute_step_output(pipeline.outputs(), &expected),
            );
        }
        self.retire_untrusted_session(session);
        Ok(ConnectorStepResult::ConnectionLost)
    }

    /// Independently verify postconditions over a `[MS-PSRP]` pipeline.
    ///
    /// Follows the same authoritative typed-result contract as [`Self::execute_step`]: a completed
    /// pipeline with binding-verified structured output parses and returns that authoritative
    /// result (even alongside non-terminating `ERROR_RECORD`s); any post-`Command` failure or
    /// non-`Completed`/output-less pipeline poisons/retires the session and returns
    /// `Ok(PostconditionResult::ConnectionLost)`.
    fn verify_postcondition(
        &mut self,
        session: &mut Self::Session,
        input: &AgentlessStepInput,
    ) -> Result<PostconditionResult, ExecutionError> {
        let (pipeline, invocation_nonce) =
            match self.run_typed_pipeline(session, TypedWinRmCommand::VerifyPostcondition, input) {
                Ok(p) => p,
                Err(PipelineRunError::PostDispatch) => {
                    return Ok(PostconditionResult::ConnectionLost);
                }
                Err(PipelineRunError::PreDispatch(err)) => return Err(err.into()),
            };
        if pipeline.state() == PipelineState::Completed && !pipeline.outputs().is_empty() {
            let expected = ExpectedOutputBinding {
                command: TypedWinRmCommand::VerifyPostcondition.cmdlet_name(),
                target_id: &input.target_id,
                step_id: &input.step_id,
                plan_digest_hex: input.plan_digest.to_hex(),
                invocation_nonce: &invocation_nonce,
            };
            return self.finalize_typed_pipeline_result(
                session,
                parse_postcondition_output(pipeline.outputs(), &expected),
            );
        }
        self.retire_untrusted_session(session);
        Ok(PostconditionResult::ConnectionLost)
    }

    fn probe_boot_identity(
        &mut self,
        session: &mut Self::Session,
        input: &AgentlessStepInput,
    ) -> Result<RebootBootObservation, ExecutionError> {
        let (pipeline, invocation_nonce) =
            match self.run_typed_pipeline(session, TypedWinRmCommand::ProbeBootIdentity, input) {
                Ok(p) => p,
                Err(PipelineRunError::PostDispatch) => {
                    return Err(WinRmError::ConnectionLost(
                    "winrm boot-identity probe lost connection or failed after Command dispatch",
                )
                .into());
                }
                Err(PipelineRunError::PreDispatch(err)) => return Err(err.into()),
            };
        if pipeline.state() == PipelineState::Completed && !pipeline.outputs().is_empty() {
            let expected = ExpectedOutputBinding {
                command: TypedWinRmCommand::ProbeBootIdentity.cmdlet_name(),
                target_id: &input.target_id,
                step_id: &input.step_id,
                plan_digest_hex: input.plan_digest.to_hex(),
                invocation_nonce: &invocation_nonce,
            };
            return self.finalize_typed_pipeline_result(
                session,
                parse_boot_probe_output(pipeline.outputs(), &expected),
            );
        }
        self.retire_untrusted_session(session);
        Err(
            WinRmError::Psrp("boot-identity probe pipeline did not emit authoritative output")
                .into(),
        )
    }

    fn release(&mut self, mut session: Self::Session) {
        if let Some(mut conn) = session.conn.take() {
            if session.conn_unusable {
                self.record_orphaned_shell(
                    session.session_id,
                    Some(session.shell_id.clone()),
                    "release_conn_unusable",
                );
            } else {
                let seq = session.next_seq.saturating_add(1);
                let to_url = session.endpoint.wsman_url();
                let shell_ctx = ShellContext {
                    session_id: session.session_id,
                    endpoint: &session.endpoint,
                    to_url: &to_url,
                    resource_uri: &session.resource_uri,
                    credential: &session.credential,
                    credential_deadline: session.credential_deadline,
                    clock_uncertainty_secs: session.clock_uncertainty_secs,
                    channel_binding: &session.channel_binding,
                    shell_id: &session.shell_id,
                };
                if !self.best_effort_delete_shell(
                    &mut conn,
                    &mut session.conn_unusable,
                    &shell_ctx,
                    seq,
                ) {
                    self.record_orphaned_shell(
                        session.session_id,
                        Some(session.shell_id.clone()),
                        "release_delete_failed",
                    );
                }
            }
            self.transport.close(conn);
        }
        session.pool.mark_closed();
    }
}

fn feed_runspace_stream(
    reassembler: &mut PsrpReassembler,
    pool: &mut RunspacePoolFsm,
    chunk_bytes: &[u8],
) -> Result<(), WinRmError> {
    let frags = decode_fragment_stream(chunk_bytes)?;
    for frag in frags {
        if let Some(msg_bytes) = reassembler.push(frag)? {
            let msg = PsrpMessage::decode(&msg_bytes)?;
            pool.apply_server_message(&msg)?;
        }
    }
    Ok(())
}

fn require_single_json_object(
    outputs: &[String],
) -> Result<BTreeMap<String, JsonValue>, WinRmError> {
    if outputs.len() != 1 {
        return Err(WinRmError::Integrity(
            "winrm typed pipeline must emit exactly one structured JSON object",
        ));
    }
    let val = mcj1::parse(&outputs[0]).map_err(|_| {
        WinRmError::Integrity("winrm typed pipeline output is not valid MCJ-1 JSON")
    })?;
    let canonical = val.to_canonical_string().map_err(|_| {
        WinRmError::Integrity("winrm typed pipeline output cannot be canonicalized as MCJ-1 JSON")
    })?;
    if canonical != outputs[0] {
        return Err(WinRmError::Integrity(
            "winrm typed pipeline output is not canonical MCJ-1 JSON",
        ));
    }
    match val {
        JsonValue::Object(map) => Ok(map),
        _ => Err(WinRmError::Integrity(
            "winrm typed pipeline output root must be a JSON object",
        )),
    }
}

fn parse_digest_field(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
) -> Result<Sha512Digest, WinRmError> {
    let Some(JsonValue::String(hex)) = map.get(key) else {
        return Err(WinRmError::Integrity(
            "winrm typed output missing required SHA-512 hex digest field",
        ));
    };
    Sha512Digest::from_hex(hex).map_err(|_| {
        WinRmError::Integrity("winrm typed output contains invalid SHA-512 hex digest")
    })
}

struct ExpectedOutputBinding<'a> {
    command: &'static str,
    target_id: &'a str,
    step_id: &'a str,
    plan_digest_hex: String,
    invocation_nonce: &'a str,
}

fn verify_output_binding(
    map: &BTreeMap<String, JsonValue>,
    expected: &ExpectedOutputBinding<'_>,
) -> Result<(), WinRmError> {
    let checks: [(&str, &str); 5] = [
        ("command", expected.command),
        ("target_id", expected.target_id),
        ("step_id", expected.step_id),
        ("plan_digest", &expected.plan_digest_hex),
        ("invocation_nonce", expected.invocation_nonce),
    ];
    for (key, expected_val) in checks {
        match map.get(key) {
            Some(JsonValue::String(actual)) if actual == expected_val => {}
            _ => {
                return Err(WinRmError::Integrity(
                    "winrm typed output invocation binding mismatch",
                ));
            }
        }
    }
    Ok(())
}

fn parse_execute_step_output(
    outputs: &[String],
    expected: &ExpectedOutputBinding<'_>,
) -> Result<ConnectorStepResult, WinRmError> {
    let map = require_single_json_object(outputs)?;
    verify_output_binding(&map, expected)?;
    let Some(JsonValue::String(status)) = map.get("status") else {
        return Err(WinRmError::Integrity(
            "winrm step output missing string status field",
        ));
    };
    match status.as_str() {
        "applied" => {
            if map.len() != 7 {
                return Err(WinRmError::Integrity(
                    "winrm applied step output contains unexpected fields",
                ));
            }
            let evidence_digest = parse_digest_field(&map, "evidence_digest")?;
            Ok(ConnectorStepResult::Applied { evidence_digest })
        }
        "reboot_required" => {
            if map.len() != 7 {
                return Err(WinRmError::Integrity(
                    "winrm reboot_required step output contains unexpected fields",
                ));
            }
            let pre_reboot_boot_digest = parse_digest_field(&map, "pre_reboot_boot_digest")?;
            Ok(ConnectorStepResult::RebootRequired {
                pre_reboot_boot_digest,
            })
        }
        "failed" => {
            if map.len() != 6 {
                return Err(WinRmError::Integrity(
                    "winrm failed step output contains unexpected fields",
                ));
            }
            Ok(ConnectorStepResult::Failed)
        }
        _ => Err(WinRmError::Integrity(
            "winrm step output contains unrecognized status value",
        )),
    }
}

fn parse_postcondition_output(
    outputs: &[String],
    expected: &ExpectedOutputBinding<'_>,
) -> Result<PostconditionResult, WinRmError> {
    let map = require_single_json_object(outputs)?;
    verify_output_binding(&map, expected)?;
    let Some(JsonValue::String(status)) = map.get("status") else {
        return Err(WinRmError::Integrity(
            "winrm postcondition output missing string status field",
        ));
    };
    match status.as_str() {
        "verified" => {
            if map.len() != 7 {
                return Err(WinRmError::Integrity(
                    "winrm verified postcondition output contains unexpected fields",
                ));
            }
            let evidence_digest = parse_digest_field(&map, "evidence_digest")?;
            Ok(PostconditionResult::Verified { evidence_digest })
        }
        "failed" => {
            if map.len() != 6 {
                return Err(WinRmError::Integrity(
                    "winrm failed postcondition output contains unexpected fields",
                ));
            }
            Ok(PostconditionResult::Failed)
        }
        _ => Err(WinRmError::Integrity(
            "winrm postcondition output contains unrecognized status value",
        )),
    }
}

fn parse_boot_probe_output(
    outputs: &[String],
    expected: &ExpectedOutputBinding<'_>,
) -> Result<RebootBootObservation, WinRmError> {
    let map = require_single_json_object(outputs)?;
    verify_output_binding(&map, expected)?;
    if map.len() != 7 {
        return Err(WinRmError::Integrity(
            "winrm boot probe output contains unexpected fields",
        ));
    }
    let boot_digest = parse_digest_field(&map, "boot_digest")?;
    let Some(JsonValue::Bool(effect_already_applied)) = map.get("effect_already_applied") else {
        return Err(WinRmError::Integrity(
            "winrm boot probe output missing boolean effect_already_applied field",
        ));
    };
    Ok(RebootBootObservation {
        boot_digest,
        effect_already_applied: *effect_already_applied,
    })
}

#[cfg(test)]
mod tests;
