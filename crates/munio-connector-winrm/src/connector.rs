//! Concrete [`munio_execution::AgentlessConnector`] implementation for WinRM over HTTPS using
//! WS-Man SOAP 1.2 and `[MS-PSRP]` rev 21.0 typed non-interpolated pipelines.

use std::collections::BTreeMap;
use std::fmt;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use munio_contracts::digest::Sha512Digest;
use munio_contracts::ids::is_canonical_identifier;
use munio_contracts::mcj1::{self, JsonValue};
use munio_crypto::digest::try_sha256;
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
    build_command_envelope, build_create_envelope, build_delete_envelope, build_receive_envelope,
    build_send_envelope, build_signal_terminate_envelope, format_dotnet_guid_upper,
    format_message_id, parse_command_response, parse_create_response, parse_delete_response,
    parse_receive_response, parse_send_response, parse_signal_response, parse_soap_fault,
};
use crate::xml::escape_xml_text;

/// Default maximum WS-Man `Receive` polling rounds for a single RunspacePool open or pipeline
/// execution before failing closed.
pub const DEFAULT_MAX_RECEIVE_ROUNDS: usize = 32;

/// Hard upper bound on configurable WS-Man `Receive` polling rounds.
pub const MAX_RECEIVE_ROUNDS_CEILING: usize = 256;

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
            operation_timeout_secs: DEFAULT_WSMAN_OPERATION_TIMEOUT_SECS,
            receive_wall_budget: Duration::from_secs(DEFAULT_RECEIVE_WALL_BUDGET_SECS),
            clock_uncertainty_secs: DEFAULT_CLOCK_UNCERTAINTY_SECS,
            nonce_seed,
        })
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

    /// Derive a 16-byte `.NET` / `[MS-DTYP]` mixed-endian RFC 4122 v4 GUID by hashing
    /// `nonce_seed || instance_entropy || domain || counter_a || counter_b`.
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
        let mut preimage = Vec::with_capacity(64 + domain.len() + 16);
        preimage.extend_from_slice(self.config.nonce_seed.as_bytes());
        preimage.extend_from_slice(self.instance_entropy.as_bytes());
        preimage.extend_from_slice(domain);
        preimage.extend_from_slice(&counter_a.to_be_bytes());
        preimage.extend_from_slice(&counter_b.to_be_bytes());
        let digest_res = try_sha256(&preimage);
        scrub_bytes(&mut preimage);
        let digest =
            digest_res.map_err(|_| WinRmError::Psrp("failed to derive deterministic psrp guid"))?;
        let mut out = [0u8; 16];
        out.copy_from_slice(&digest.as_bytes()[..16]);
        // .NET mixed-endian Data3 is bytes[6..8] LE -> version nibble is high nibble of out[7].
        out[7] = (out[7] & 0x0F) + 0x40;
        out[8] = (out[8] & 0x3F) + 0x80;
        Ok(out)
    }

    fn derive_invocation_nonce(&self, session_id: u64, seq: u64) -> Result<String, WinRmError> {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut preimage = Vec::with_capacity(64 + 20 + 16);
        preimage.extend_from_slice(self.config.nonce_seed.as_bytes());
        preimage.extend_from_slice(self.instance_entropy.as_bytes());
        preimage.extend_from_slice(b"munio-psrp-inv-nonce");
        preimage.extend_from_slice(&session_id.to_be_bytes());
        preimage.extend_from_slice(&seq.to_be_bytes());
        let digest_res = try_sha256(&preimage);
        scrub_bytes(&mut preimage);
        let digest = digest_res
            .map_err(|_| WinRmError::Psrp("failed to derive deterministic invocation nonce"))?;
        let mut hex = String::with_capacity(64);
        for &b in digest.as_bytes() {
            hex.push(char::from(HEX[usize::from(b >> 4)]));
            hex.push(char::from(HEX[usize::from(b & 0x0F)]));
        }
        Ok(hex)
    }
}

enum PipelineRunError {
    PreDispatch(WinRmError),
    PostDispatch,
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
    #[expect(
        clippy::too_many_arguments,
        reason = "Initial Create exchange carries connection, credential, credential deadline, channel binding, auth header, payload, correlation id, and orphan-tracking outputs explicitly"
    )]
    fn send_soap_with_negotiate(
        &mut self,
        conn: &mut T::Connection,
        credential: &BoundCredential,
        credential_deadline: Instant,
        channel_binding: &TlsChannelBinding,
        mut current_header: Option<AuthHeader>,
        soap_xml: &[u8],
        expected_relates_to: &str,
        create_transmitted: &mut bool,
        recovered_shell_id: &mut Option<String>,
    ) -> Result<SecretVec, WinRmError> {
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
                if !self.best_effort_delete_shell(
                    &mut conn,
                    &mut session.conn_unusable,
                    session.session_id,
                    &session.endpoint,
                    &to_url,
                    &session.resource_uri,
                    &session.credential,
                    session.credential_deadline,
                    session.clock_uncertainty_secs,
                    &session.channel_binding,
                    &session.shell_id,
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
            let send_env = build_send_envelope(
                to_url,
                &session.resource_uri,
                &send_mid,
                &session.shell_id,
                command_id,
                &frag_wire,
                end_of_stream,
                self.config.operation_timeout_secs,
            )?;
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

    #[expect(
        clippy::too_many_arguments,
        reason = "Best-effort shell deletion passes connection, usability state, session_id, addressing, credential lifetime, channel binding, and shell selector explicitly"
    )]
    fn best_effort_delete_shell(
        &mut self,
        conn: &mut T::Connection,
        conn_unusable: &mut bool,
        session_id: u64,
        endpoint: &WinRmEndpoint,
        to_url: &str,
        resource_uri: &str,
        credential: &BoundCredential,
        credential_deadline: Instant,
        clock_uncertainty_secs: u64,
        channel_binding: &TlsChannelBinding,
        shell_id: &str,
        seq: u64,
    ) -> bool {
        if *conn_unusable
            || self
                .ensure_credential_valid(credential, credential_deadline, clock_uncertainty_secs)
                .is_err()
        {
            return false;
        }
        if let Ok(mid_bytes) = self.derive_guid(b"munio-wsman-del", session_id, seq) {
            let mid = format_message_id(&mid_bytes);
            if let Ok(env) = build_delete_envelope(
                to_url,
                resource_uri,
                &mid,
                shell_id,
                self.config.operation_timeout_secs,
            ) && let Ok(hdr) = self.subsequent_header(endpoint, credential, channel_binding)
                && let Ok(del_deadline) = self.capped_exchange_deadline(credential_deadline)
                && let Ok(body) =
                    self.send_soap_checked(conn, conn_unusable, hdr, &env, &mid, del_deadline)
            {
                return parse_delete_response(body.as_slice(), &mid).is_ok();
            }
        }
        false
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "RunspacePool open helper encapsulates shell initialization state so failure cleanup runs in one place"
    )]
    fn complete_runspace_pool_open(
        &mut self,
        conn: &mut T::Connection,
        conn_unusable: &mut bool,
        session_id: u64,
        endpoint: &WinRmEndpoint,
        to_url: &str,
        resource_uri: &str,
        credential: &BoundCredential,
        credential_deadline: Instant,
        channel_binding: &TlsChannelBinding,
        rpid: [u8; 16],
        shell_id: &str,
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
            .min(credential_deadline);
        for _ in 0..self.config.max_receive_rounds {
            if pool.state() == RunspacePoolState::Opened {
                break;
            }
            self.ensure_credential_valid(
                credential,
                credential_deadline,
                self.config.clock_uncertainty_secs,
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
                format_message_id(&self.derive_guid(b"munio-wsman-mid", session_id, *seq)?);
            let recv_env = build_receive_envelope(
                to_url,
                resource_uri,
                &recv_mid,
                shell_id,
                None,
                op_timeout_secs,
            )?;
            let recv_hdr = self.subsequent_header(endpoint, credential, channel_binding)?;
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
                        credential,
                        credential_deadline,
                        self.config.clock_uncertainty_secs,
                    )?;
                    body
                }
                Err(err) if err.is_wsman_operation_timeout() => {
                    ensure_within_deadline(self.clock.now(), deadline)?;
                    self.ensure_credential_valid(
                        credential,
                        credential_deadline,
                        self.config.clock_uncertainty_secs,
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

        // 4. Establish live HTTPS connection enforcing policy.
        let (mut conn, live_obs) =
            self.transport
                .connect(&self.config.endpoint, &policy, client_cert)?;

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

        // 6. Re-verify credential lifetime after TLS connect, then acquire initial step-bound auth
        //    header (for Kerberos SPNEGO) bound to live channel binding.
        if let Err(err) = self.ensure_credential_valid(
            credential,
            credential_deadline,
            self.config.clock_uncertainty_secs,
        ) {
            self.transport.close(conn);
            return Err(err.into());
        }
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
            credential,
            credential_deadline,
            &channel_binding,
            auth_header,
            &create_env,
            &create_mid,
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
        let (pool, reassembler) = match self.complete_runspace_pool_open(
            &mut conn,
            &mut conn_unusable,
            session_id,
            &endpoint_clone,
            &to_url,
            &resource_uri,
            credential,
            credential_deadline,
            &channel_binding,
            rpid,
            &create_resp.shell_id,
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
                    session_id,
                    &endpoint_clone,
                    &to_url,
                    &resource_uri,
                    credential,
                    credential_deadline,
                    self.config.clock_uncertainty_secs,
                    &channel_binding,
                    &create_resp.shell_id,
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
                if !self.best_effort_delete_shell(
                    &mut conn,
                    &mut session.conn_unusable,
                    session.session_id,
                    &session.endpoint,
                    &to_url,
                    &session.resource_uri,
                    &session.credential,
                    session.credential_deadline,
                    session.clock_uncertainty_secs,
                    &session.channel_binding,
                    &session.shell_id,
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
mod tests {
    use std::cell::Cell;
    use std::rc::Rc;

    use munio_approver_verify::subject::ImpactClass;
    use munio_crypto::digest::try_sha512;

    use super::*;
    use crate::WSMAN_SOAP_CONTENT_TYPE;
    use crate::auth::{ClientCertBinding, KerberosSpnegoConfig};
    use crate::psrp::MAX_PSRP_FRAGMENT_BYTES;
    use crate::transport::ServerCertBindingMaterial;
    use crate::wsman::WSMAN_FAULT_CODE_OPERATION_TIMEDOUT;
    use crate::xml::parse_document;

    const SOAP_NS: &str = "http://www.w3.org/2003/05/soap-envelope";
    const WSA_NS: &str = "http://schemas.xmlsoap.org/ws/2004/08/addressing";
    const WSMAN_NS: &str = "http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd";
    const RSP_NS: &str = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell";
    const FAULT_NS: &str = "http://schemas.microsoft.com/wbem/wsman/1/wsmanfault";

    // Valid DER GSS-API SPNEGO client NegTokenInit (mechTypes=[KRB5_OID]).
    const VALID_CLIENT_SPNEGO_HDR: &str = "Negotiate YBsGBisGAQUFAqARMA+gDTALBgkqhkiG9xIBAgI=";
    // Valid DER SPNEGO NegTokenResp accept-completed carrying a GSS-API Kerberos 5 AP-REP token:
    // 0xA1 0x1D 0x30 0x1B 0xA0 0x03 0x0A 0x01 0x00 0xA2 0x14 0x04 0x12
    //   0x60 0x10 0x06 0x09 <KRB5 OID> 0x02 0x00 0x6F 0x01 0x00.
    const VALID_SERVER_SPNEGO_COMPLETE: &str =
        "Negotiate oR0wG6ADCgEAohQEEmAQBgkqhkiG9xIBAgICAG8BAA==";
    // Valid DER SPNEGO NegTokenResp accept-completed without responseToken (valid only on
    // subsequent completion rounds after an earlier server reply, rejected on first HTTP 200):
    // 0xA1 0x07 0x30 0x05 0xA0 0x03 0x0A 0x01 0x00.
    const VALID_SERVER_SPNEGO_COMPLETE_NO_TOKEN: &str = "Negotiate oQcwBaADCgEA";
    // Valid DER SPNEGO NegTokenResp accept-incomplete: 0xA1 0x07 0x30 0x05 0xA0 0x03 0x0A 0x01 0x01.
    const VALID_SERVER_SPNEGO_CONTINUE: &str = "Negotiate oQcwBaADCgEB";
    // Valid DER SPNEGO NegTokenResp reject: 0xA1 0x07 0x30 0x05 0xA0 0x03 0x0A 0x01 0x02.
    const VALID_SERVER_SPNEGO_REJECT: &str = "Negotiate oQcwBaADCgEC";
    // Valid DER SPNEGO NegTokenResp request-mic: 0xA1 0x07 0x30 0x05 0xA0 0x03 0x0A 0x01 0x03.
    const VALID_SERVER_SPNEGO_REQUEST_MIC: &str = "Negotiate oQcwBaADCgED";

    fn der_tlv(tag: u8, val: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if val.len() < 128 {
            out.push(u8::try_from(val.len()).unwrap_or(0));
        } else if val.len() <= 0xFF {
            out.push(0x81);
            out.push(u8::try_from(val.len()).unwrap_or(0));
        } else {
            out.push(0x82);
            let len_u16 = u16::try_from(val.len()).unwrap_or(0);
            out.extend_from_slice(&len_u16.to_be_bytes());
        }
        out.extend_from_slice(val);
        out
    }

    fn test_server_cert_der() -> Vec<u8> {
        // Minimal RFC 5280 v3 X.509 certificate signed with sha256WithRSAEncryption.
        let oid_sha256_rsa: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B];
        let mut alg_inner = der_tlv(0x06, oid_sha256_rsa);
        alg_inner.extend_from_slice(&der_tlv(0x05, &[]));
        let alg_id = der_tlv(0x30, &alg_inner);
        let mut tbs_inner = der_tlv(0xA0, &der_tlv(0x02, &[0x02]));
        tbs_inner.extend_from_slice(&der_tlv(0x02, &[0x01]));
        tbs_inner.extend_from_slice(&alg_id);
        tbs_inner.extend_from_slice(&der_tlv(0x04, b"munio-unit-test-winrm-server-leaf-der-v1"));
        let mut cert_inner = der_tlv(0x30, &tbs_inner);
        cert_inner.extend_from_slice(&alg_id);
        cert_inner.extend_from_slice(&der_tlv(0x03, &[0x00, 0x01, 0x02]));
        der_tlv(0x30, &cert_inner)
    }

    fn test_server_cert_pin() -> Result<Sha512Digest, WinRmError> {
        try_sha512(&test_server_cert_der()).map_err(|_| WinRmError::Transport("sha512 failed"))
    }

    fn test_live_obs(pin: Sha512Digest) -> WinRmTransportObservation {
        WinRmTransportObservation {
            tls_version: munio_execution::TlsVersion::Tls13,
            tls_named_group: String::from("X25519MLKEM768"),
            server_cert_sha512: Some(pin),
            server_cert_binding: Some(ServerCertBindingMaterial::Der {
                cert_der: test_server_cert_der(),
            }),
            server_chain_verified: true,
            server_hostname_verified_for: Some(String::from("win01.corp.example")),
            client_cert_sha512: None,
            client_issuer_sha512: None,
            tls12_cipher_suite: None,
            tls12_renegotiation_disabled: None,
            tls12_extended_master_secret: None,
        }
    }

    fn http_raw_resp(
        status: u16,
        www_auth: Option<&str>,
        content_type: Option<&str>,
        body: &[u8],
    ) -> Vec<u8> {
        let reason = match status {
            200 => "OK",
            401 => "Unauthorized",
            403 => "Forbidden",
            500 => "Internal Server Error",
            _ => "Status",
        };
        let mut head = format!("HTTP/1.1 {status} {reason}\r\n");
        if let Some(wa) = www_auth {
            head.push_str("WWW-Authenticate: ");
            head.push_str(wa);
            head.push_str("\r\n");
        }
        if let Some(ct) = content_type {
            head.push_str("Content-Type: ");
            head.push_str(ct);
            head.push_str("\r\n");
        }
        head.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
        let mut raw = head.into_bytes();
        raw.extend_from_slice(body);
        raw
    }

    fn bound_json(
        command: &str,
        target_id: &str,
        step_id: &str,
        plan_digest_hex: &str,
        invocation_nonce: &str,
        extra: &[(&str, JsonValue)],
    ) -> Result<String, WinRmError> {
        let mut map = BTreeMap::new();
        map.insert(
            String::from("command"),
            JsonValue::String(command.to_owned()),
        );
        map.insert(
            String::from("invocation_nonce"),
            JsonValue::String(invocation_nonce.to_owned()),
        );
        map.insert(
            String::from("plan_digest"),
            JsonValue::String(plan_digest_hex.to_owned()),
        );
        map.insert(
            String::from("step_id"),
            JsonValue::String(step_id.to_owned()),
        );
        map.insert(
            String::from("target_id"),
            JsonValue::String(target_id.to_owned()),
        );
        for (k, v) in extra {
            map.insert((*k).to_owned(), v.clone());
        }
        JsonValue::Object(map)
            .to_canonical_string()
            .map_err(|_| WinRmError::Validation("failed to serialize canonical bound JSON"))
    }

    fn wrap_soap(body_inner: &str) -> String {
        format!(
            "<s:Envelope xmlns:s=\"{SOAP_NS}\" xmlns:a=\"{WSA_NS}\" xmlns:w=\"{WSMAN_NS}\" xmlns:rsp=\"{RSP_NS}\" xmlns:f=\"{FAULT_NS}\">\
<s:Header><a:Action>__RESPONSE_ACTION__</a:Action><a:RelatesTo>__RELATES_TO__</a:RelatesTo></s:Header>\
<s:Body>{body_inner}</s:Body></s:Envelope>"
        )
    }

    #[test]
    fn config_validation_timeouts_and_debug_redaction() -> Result<(), Box<dyn std::error::Error>> {
        let ep = WinRmEndpoint::parse("win01.corp.example:5986")?;
        let krb = WinRmAuthMechanism::KerberosSpnego(KerberosSpnegoConfig {
            service_principal: String::from("HTTP/win01.corp.example"),
            realm: String::from("CORP.EXAMPLE"),
            require_channel_binding: true,
            require_mutual_auth: true,
        });
        assert!(
            WinRmConnectorConfig::new(
                ep.clone(),
                krb.clone(),
                JeaEndpointPolicy::default_powershell(),
                1024,
                0,
                SecretBytes::from_array([1u8; 32]),
            )
            .is_err()
        );
        assert!(
            WinRmConnectorConfig::new(
                ep.clone(),
                krb.clone(),
                JeaEndpointPolicy::default_powershell(),
                1024,
                MAX_RECEIVE_ROUNDS_CEILING + 1,
                SecretBytes::from_array([1u8; 32]),
            )
            .is_err()
        );
        assert!(
            WinRmConnectorConfig::new(
                ep.clone(),
                krb.clone(),
                JeaEndpointPolicy::default_powershell(),
                1024,
                DEFAULT_MAX_RECEIVE_ROUNDS,
                SecretBytes::from_array([0u8; 32]),
            )
            .is_err()
        );
        assert!(
            WinRmConnectorConfig::new(
                ep.clone(),
                WinRmAuthMechanism::Ntlm,
                JeaEndpointPolicy::default_powershell(),
                1024,
                DEFAULT_MAX_RECEIVE_ROUNDS,
                SecretBytes::from_array([1u8; 32]),
            )
            .is_err()
        );

        let seed = [0xA5u8; 32];
        let mk_cfg = || {
            WinRmConnectorConfig::new(
                ep.clone(),
                krb.clone(),
                JeaEndpointPolicy::default_powershell(),
                MAX_PSRP_FRAGMENT_BYTES,
                DEFAULT_MAX_RECEIVE_ROUNDS,
                SecretBytes::from_array(seed),
            )
        };
        let cfg = mk_cfg()?;
        assert_eq!(cfg.endpoint(), &ep);
        assert_eq!(cfg.auth_mechanism(), &krb);
        assert_eq!(cfg.jea_policy(), &JeaEndpointPolicy::default_powershell());
        assert_eq!(cfg.max_fragment_bytes(), MAX_PSRP_FRAGMENT_BYTES);
        assert_eq!(cfg.max_receive_rounds(), DEFAULT_MAX_RECEIVE_ROUNDS);
        assert_eq!(
            cfg.operation_timeout_secs(),
            DEFAULT_WSMAN_OPERATION_TIMEOUT_SECS
        );
        assert_eq!(
            cfg.receive_wall_budget_secs(),
            DEFAULT_RECEIVE_WALL_BUDGET_SECS
        );

        // Debug redacts nonce_seed completely.
        let dbg = format!("{cfg:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("165"));
        assert!(!dbg.contains("0xa5"));

        // Timeout and wall-budget builder bounds.
        assert!(mk_cfg()?.with_operation_timeout_secs(0).is_err());
        assert!(
            mk_cfg()?
                .with_operation_timeout_secs(MAX_WSMAN_OPERATION_TIMEOUT_SECS + 1)
                .is_err()
        );
        let cfg_t1 = mk_cfg()?.with_operation_timeout_secs(1)?;
        assert_eq!(cfg_t1.operation_timeout_secs(), 1);
        let cfg_tmax = mk_cfg()?.with_operation_timeout_secs(MAX_WSMAN_OPERATION_TIMEOUT_SECS)?;
        assert_eq!(
            cfg_tmax.operation_timeout_secs(),
            MAX_WSMAN_OPERATION_TIMEOUT_SECS
        );

        assert!(mk_cfg()?.with_receive_wall_budget_secs(0).is_err());
        assert!(
            mk_cfg()?
                .with_receive_wall_budget_secs(MAX_RECEIVE_WALL_BUDGET_SECS + 1)
                .is_err()
        );
        let cfg_b1 = mk_cfg()?.with_receive_wall_budget_secs(1)?;
        assert_eq!(cfg_b1.receive_wall_budget_secs(), 1);
        let cfg_bmax = cfg.with_receive_wall_budget_secs(MAX_RECEIVE_WALL_BUDGET_SECS)?;
        assert_eq!(
            cfg_bmax.receive_wall_budget_secs(),
            MAX_RECEIVE_WALL_BUDGET_SECS
        );

        // Helpers: entropy validation and wall-clock deadline / timeout clamping boundaries.
        assert!(validate_instance_entropy([0u8; 32]).is_err());
        let mut non_zero = [0u8; 32];
        non_zero[31] = 1;
        assert_eq!(validate_instance_entropy(non_zero)?.as_bytes(), &non_zero);

        let base = Instant::now();
        let deadline = base + Duration::from_secs(10);
        // Sub-second remaining rounds up to 1s; mid remaining clamps configured_secs;
        // large remaining stays capped at configured_secs.
        assert_eq!(
            remaining_receive_timeout_secs(base + Duration::from_millis(9_500), deadline, 45)?,
            1
        );
        assert_eq!(
            remaining_receive_timeout_secs(base + Duration::from_secs(3), deadline, 45)?,
            7
        );
        assert_eq!(
            remaining_receive_timeout_secs(base, base + Duration::from_secs(120), 45)?,
            45
        );
        assert!(remaining_receive_timeout_secs(deadline, deadline, 45).is_err());
        assert!(
            remaining_receive_timeout_secs(deadline + Duration::from_secs(1), deadline, 45)
                .is_err()
        );
        assert!(ensure_within_deadline(base + Duration::from_secs(9), deadline).is_ok());
        assert!(ensure_within_deadline(deadline, deadline).is_err());
        assert!(ensure_within_deadline(deadline + Duration::from_secs(1), deadline).is_err());
        Ok(())
    }

    #[test]
    fn typed_command_clixml_schema_version_gating_and_psrp_escaping()
    -> Result<(), Box<dyn std::error::Error>> {
        let valid_input = AgentlessStepInput {
            target_id: String::from("target-win-01"),
            step_id: String::from("step-patch-01"),
            impact_class: ImpactClass::StandardChange,
            plan_digest: Sha512Digest::from_bytes([0x42; 64]),
            sealed_refs: None,
        };
        let valid_nonce = "a1".repeat(32);
        for cmd in [
            TypedWinRmCommand::InvokeStep,
            TypedWinRmCommand::VerifyPostcondition,
            TypedWinRmCommand::ProbeBootIdentity,
        ] {
            let xml_23 = cmd.encode_create_pipeline_clixml(&valid_input, (2, 3), &valid_nonce)?;
            assert!(parse_document(xml_23.as_bytes()).is_ok());
            assert!(xml_23.contains(cmd.cmdlet_name()));
            assert!(xml_23.contains("<B N=\"IsScript\">false</B>"));
            assert!(xml_23.contains("<S N=\"N\">PayloadJson</S>"));
            assert!(xml_23.contains(&valid_nonce));
            assert!(xml_23.contains("N=\"HostInfo\""));
            assert!(xml_23.contains("N=\"ApartmentState\""));
            assert!(xml_23.contains("N=\"MergeInformation\""));
            assert!(!xml_23.contains("<TN"));

            let xml_24 = cmd.encode_create_pipeline_clixml(&valid_input, (2, 4), &valid_nonce)?;
            assert!(parse_document(xml_24.as_bytes()).is_ok());
            assert!(xml_24.contains("N=\"MergeInformation\""));

            assert!(
                cmd.encode_create_pipeline_clixml(&valid_input, (2, 2), &valid_nonce)
                    .is_err()
            );
        }

        // Non-hex or wrong-length invocation_nonce fails closed.
        assert!(
            TypedWinRmCommand::InvokeStep
                .encode_create_pipeline_clixml(&valid_input, (2, 3), "short")
                .is_err()
        );
        assert!(
            TypedWinRmCommand::InvokeStep
                .encode_create_pipeline_clixml(&valid_input, (2, 3), &"A1".repeat(32))
                .is_err()
        );

        // Canonical identifier containing literal `_x0041_` sequence is PSRP-escaped cleanly.
        let mut tricky = valid_input.clone();
        tricky.step_id = String::from("step_x0041_literal");
        let xml_tricky = TypedWinRmCommand::InvokeStep.encode_create_pipeline_clixml(
            &tricky,
            (2, 3),
            &valid_nonce,
        )?;
        assert!(xml_tricky.contains("step_x005F_x0041_literal"));

        let mut bad_target = valid_input.clone();
        bad_target.target_id = String::from("bad;whoami");
        assert!(
            TypedWinRmCommand::InvokeStep
                .encode_create_pipeline_clixml(&bad_target, (2, 3), &valid_nonce)
                .is_err()
        );

        let mut bad_action = valid_input;
        bad_action.step_id = String::from("bad step");
        assert!(
            TypedWinRmCommand::InvokeStep
                .encode_create_pipeline_clixml(&bad_action, (2, 3), &valid_nonce)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn structured_output_parsers_validate_status_and_digests_strictly()
    -> Result<(), Box<dyn std::error::Error>> {
        let digest = Sha512Digest::from_bytes([0x5A; 64]);
        let hex = digest.to_hex();
        let plan_digest = Sha512Digest::from_bytes([0x19; 64]);
        let plan_hex = plan_digest.to_hex();
        let nonce = "b2".repeat(32);
        let input = AgentlessStepInput {
            target_id: String::from("target-win-01"),
            step_id: String::from("step-parse-01"),
            impact_class: ImpactClass::StandardChange,
            plan_digest,
            sealed_refs: None,
        };
        let exp_exec = ExpectedOutputBinding {
            command: TypedWinRmCommand::InvokeStep.cmdlet_name(),
            target_id: &input.target_id,
            step_id: &input.step_id,
            plan_digest_hex: plan_hex.clone(),
            invocation_nonce: &nonce,
        };
        let exp_post = ExpectedOutputBinding {
            command: TypedWinRmCommand::VerifyPostcondition.cmdlet_name(),
            target_id: &input.target_id,
            step_id: &input.step_id,
            plan_digest_hex: plan_hex.clone(),
            invocation_nonce: &nonce,
        };
        let exp_boot = ExpectedOutputBinding {
            command: TypedWinRmCommand::ProbeBootIdentity.cmdlet_name(),
            target_id: &input.target_id,
            step_id: &input.step_id,
            plan_digest_hex: plan_hex.clone(),
            invocation_nonce: &nonce,
        };

        let applied_json = bound_json(
            "Munio-InvokeTypedStep",
            "target-win-01",
            "step-parse-01",
            &plan_hex,
            &nonce,
            &[
                ("evidence_digest", JsonValue::String(hex.clone())),
                ("status", JsonValue::String(String::from("applied"))),
            ],
        )?;
        assert_eq!(
            parse_execute_step_output(&[applied_json], &exp_exec),
            Ok(ConnectorStepResult::Applied {
                evidence_digest: digest
            })
        );
        let reboot_json = bound_json(
            "Munio-InvokeTypedStep",
            "target-win-01",
            "step-parse-01",
            &plan_hex,
            &nonce,
            &[
                ("pre_reboot_boot_digest", JsonValue::String(hex.clone())),
                ("status", JsonValue::String(String::from("reboot_required"))),
            ],
        )?;
        assert_eq!(
            parse_execute_step_output(&[reboot_json], &exp_exec),
            Ok(ConnectorStepResult::RebootRequired {
                pre_reboot_boot_digest: digest
            })
        );
        let failed_json = bound_json(
            "Munio-InvokeTypedStep",
            "target-win-01",
            "step-parse-01",
            &plan_hex,
            &nonce,
            &[("status", JsonValue::String(String::from("failed")))],
        )?;
        assert_eq!(
            parse_execute_step_output(&[failed_json], &exp_exec),
            Ok(ConnectorStepResult::Failed)
        );
        assert!(parse_execute_step_output(&[], &exp_exec).is_err());
        assert!(parse_execute_step_output(&[String::from("not json")], &exp_exec).is_err());
        assert!(parse_execute_step_output(&[String::from("{}")], &exp_exec).is_err());
        assert!(
            parse_execute_step_output(
                &[bound_json(
                    "Munio-InvokeTypedStep",
                    "target-win-01",
                    "step-parse-01",
                    &plan_hex,
                    &nonce,
                    &[("status", JsonValue::String(String::from("applied")))],
                )?],
                &exp_exec,
            )
            .is_err()
        );
        assert!(
            parse_execute_step_output(
                &[bound_json(
                    "Munio-InvokeTypedStep",
                    "target-win-01",
                    "step-parse-01",
                    &plan_hex,
                    &nonce,
                    &[("status", JsonValue::String(String::from("unknown")))],
                )?],
                &exp_exec,
            )
            .is_err()
        );
        assert!(parse_execute_step_output(&[String::from("[]")], &exp_exec).is_err());
        assert!(
            parse_execute_step_output(
                &[bound_json(
                    "Munio-InvokeTypedStep",
                    "target-win-01",
                    "step-parse-01",
                    &plan_hex,
                    &nonce,
                    &[
                        (
                            "evidence_digest",
                            JsonValue::String(String::from("not-hex"))
                        ),
                        ("status", JsonValue::String(String::from("applied"))),
                    ],
                )?],
                &exp_exec,
            )
            .is_err()
        );

        // Tampering ANY of the 5 invocation-binding fields fails closed with Integrity.
        for bad_binding in [
            bound_json(
                "Munio-VerifyPostcondition",
                "target-win-01",
                "step-parse-01",
                &plan_hex,
                &nonce,
                &[("status", JsonValue::String(String::from("failed")))],
            )?,
            bound_json(
                "Munio-InvokeTypedStep",
                "target-win-99",
                "step-parse-01",
                &plan_hex,
                &nonce,
                &[("status", JsonValue::String(String::from("failed")))],
            )?,
            bound_json(
                "Munio-InvokeTypedStep",
                "target-win-01",
                "step-other",
                &plan_hex,
                &nonce,
                &[("status", JsonValue::String(String::from("failed")))],
            )?,
            bound_json(
                "Munio-InvokeTypedStep",
                "target-win-01",
                "step-parse-01",
                &Sha512Digest::from_bytes([0x99; 64]).to_hex(),
                &nonce,
                &[("status", JsonValue::String(String::from("failed")))],
            )?,
            bound_json(
                "Munio-InvokeTypedStep",
                "target-win-01",
                "step-parse-01",
                &plan_hex,
                &"c3".repeat(32),
                &[("status", JsonValue::String(String::from("failed")))],
            )?,
        ] {
            assert!(matches!(
                parse_execute_step_output(&[bad_binding], &exp_exec),
                Err(WinRmError::Integrity(_))
            ));
        }

        assert_eq!(
            parse_postcondition_output(
                &[bound_json(
                    "Munio-VerifyPostcondition",
                    "target-win-01",
                    "step-parse-01",
                    &plan_hex,
                    &nonce,
                    &[
                        ("evidence_digest", JsonValue::String(hex.clone())),
                        ("status", JsonValue::String(String::from("verified"))),
                    ],
                )?],
                &exp_post,
            ),
            Ok(PostconditionResult::Verified {
                evidence_digest: digest
            })
        );
        assert_eq!(
            parse_postcondition_output(
                &[bound_json(
                    "Munio-VerifyPostcondition",
                    "target-win-01",
                    "step-parse-01",
                    &plan_hex,
                    &nonce,
                    &[("status", JsonValue::String(String::from("failed")))],
                )?],
                &exp_post,
            ),
            Ok(PostconditionResult::Failed)
        );
        assert!(parse_postcondition_output(&[String::from("{}")], &exp_post).is_err());
        assert!(
            parse_postcondition_output(
                &[bound_json(
                    "Munio-VerifyPostcondition",
                    "target-win-01",
                    "step-parse-01",
                    &plan_hex,
                    &nonce,
                    &[("status", JsonValue::String(String::from("other")))],
                )?],
                &exp_post,
            )
            .is_err()
        );

        assert_eq!(
            parse_boot_probe_output(
                &[bound_json(
                    "Munio-ProbeBootIdentity",
                    "target-win-01",
                    "step-parse-01",
                    &plan_hex,
                    &nonce,
                    &[
                        ("boot_digest", JsonValue::String(hex.clone())),
                        ("effect_already_applied", JsonValue::Bool(true)),
                    ],
                )?],
                &exp_boot,
            ),
            Ok(RebootBootObservation {
                boot_digest: digest,
                effect_already_applied: true,
            })
        );
        assert!(
            parse_boot_probe_output(
                &[bound_json(
                    "Munio-ProbeBootIdentity",
                    "target-win-01",
                    "step-parse-01",
                    &plan_hex,
                    &nonce,
                    &[("boot_digest", JsonValue::String(hex.clone()))],
                )?],
                &exp_boot,
            )
            .is_err()
        );

        // Non-canonical MCJ-1 JSON (whitespace or unsorted keys) MUST fail closed.
        assert!(
            parse_execute_step_output(
                &[format!(
                    "{{\"status\":\"failed\",\"command\":\"Munio-InvokeTypedStep\",\"invocation_nonce\":\"{nonce}\",\"plan_digest\":\"{plan_hex}\",\"step_id\":\"step-parse-01\",\"target_id\":\"target-win-01\"}}"
                )],
                &exp_exec,
            )
            .is_err()
        );
        assert!(
            parse_execute_step_output(&[String::from("{ \"status\" : \"failed\" }")], &exp_exec)
                .is_err()
        );
        assert!(
            parse_postcondition_output(
                &[format!(
                    "{{\"status\":\"failed\",\"command\":\"Munio-VerifyPostcondition\",\"invocation_nonce\":\"{nonce}\",\"plan_digest\":\"{plan_hex}\",\"step_id\":\"step-parse-01\",\"target_id\":\"target-win-01\"}}"
                )],
                &exp_post,
            )
            .is_err()
        );
        assert!(
            parse_boot_probe_output(
                &[format!(
                    "{{\"effect_already_applied\":true,\"boot_digest\":\"{hex}\",\"command\":\"Munio-ProbeBootIdentity\",\"invocation_nonce\":\"{nonce}\",\"plan_digest\":\"{plan_hex}\",\"step_id\":\"step-parse-01\",\"target_id\":\"target-win-01\"}}"
                )],
                &exp_boot,
            )
            .is_err()
        );

        // Unknown extra keys MUST fail closed on every structured output variant.
        assert!(
            parse_execute_step_output(
                &[bound_json(
                    "Munio-InvokeTypedStep",
                    "target-win-01",
                    "step-parse-01",
                    &plan_hex,
                    &nonce,
                    &[
                        ("evidence_digest", JsonValue::String(hex.clone())),
                        ("extra", JsonValue::Bool(true)),
                        ("status", JsonValue::String(String::from("applied"))),
                    ],
                )?],
                &exp_exec,
            )
            .is_err()
        );
        assert!(
            parse_execute_step_output(
                &[bound_json(
                    "Munio-InvokeTypedStep",
                    "target-win-01",
                    "step-parse-01",
                    &plan_hex,
                    &nonce,
                    &[
                        ("extra", JsonValue::Bool(true)),
                        ("pre_reboot_boot_digest", JsonValue::String(hex.clone())),
                        ("status", JsonValue::String(String::from("reboot_required"))),
                    ],
                )?],
                &exp_exec,
            )
            .is_err()
        );
        assert!(
            parse_execute_step_output(
                &[bound_json(
                    "Munio-InvokeTypedStep",
                    "target-win-01",
                    "step-parse-01",
                    &plan_hex,
                    &nonce,
                    &[
                        ("extra", JsonValue::Bool(true)),
                        ("status", JsonValue::String(String::from("failed"))),
                    ],
                )?],
                &exp_exec,
            )
            .is_err()
        );
        assert!(
            parse_postcondition_output(
                &[bound_json(
                    "Munio-VerifyPostcondition",
                    "target-win-01",
                    "step-parse-01",
                    &plan_hex,
                    &nonce,
                    &[
                        ("evidence_digest", JsonValue::String(hex.clone())),
                        ("extra", JsonValue::Bool(true)),
                        ("status", JsonValue::String(String::from("verified"))),
                    ],
                )?],
                &exp_post,
            )
            .is_err()
        );
        assert!(
            parse_postcondition_output(
                &[bound_json(
                    "Munio-VerifyPostcondition",
                    "target-win-01",
                    "step-parse-01",
                    &plan_hex,
                    &nonce,
                    &[
                        ("extra", JsonValue::Bool(true)),
                        ("status", JsonValue::String(String::from("failed"))),
                    ],
                )?],
                &exp_post,
            )
            .is_err()
        );
        assert!(
            parse_boot_probe_output(
                &[bound_json(
                    "Munio-ProbeBootIdentity",
                    "target-win-01",
                    "step-parse-01",
                    &plan_hex,
                    &nonce,
                    &[
                        ("boot_digest", JsonValue::String(hex)),
                        ("effect_already_applied", JsonValue::Bool(true)),
                        ("extra", JsonValue::Bool(true)),
                    ],
                )?],
                &exp_boot,
            )
            .is_err()
        );
        Ok(())
    }

    struct FakeClock {
        now: Rc<Cell<Instant>>,
        unix_now: Rc<Cell<u64>>,
    }

    impl FakeClock {
        fn new(now: Rc<Cell<Instant>>) -> Self {
            let unix = SystemWinRmClock.now_unix().unwrap_or(1_700_000_100);
            Self {
                now,
                unix_now: Rc::new(Cell::new(unix)),
            }
        }

        fn with_unix(now: Rc<Cell<Instant>>, unix_now: Rc<Cell<u64>>) -> Self {
            Self { now, unix_now }
        }
    }

    impl WinRmClock for FakeClock {
        fn now(&self) -> Instant {
            self.now.get()
        }

        fn now_unix(&self) -> Result<u64, WinRmError> {
            Ok(self.unix_now.get())
        }
    }

    struct StubTransport {
        responses: Vec<Vec<u8>>,
        seen_message_ids: Vec<String>,
        seen_auth_headers: Vec<Option<String>>,
        seen_envelopes: Vec<String>,
        seen_deadlines: Vec<Instant>,
        close_calls: usize,
        server_cert_pin: Sha512Digest,
        client_cert_obs: Option<(Sha512Digest, Sha512Digest)>,
        advance_clock_on_post: Option<(Rc<Cell<Instant>>, Vec<Duration>)>,
        fail_connection_lost_at: Option<usize>,
    }

    impl StubTransport {
        fn new(responses: Vec<Vec<u8>>, pin: Sha512Digest) -> Self {
            Self {
                responses,
                seen_message_ids: Vec::new(),
                seen_auth_headers: Vec::new(),
                seen_envelopes: Vec::new(),
                seen_deadlines: Vec::new(),
                close_calls: 0,
                server_cert_pin: pin,
                client_cert_obs: None,
                advance_clock_on_post: None,
                fail_connection_lost_at: None,
            }
        }
    }

    impl WinRmTransport for StubTransport {
        type Connection = ();

        fn connect(
            &mut self,
            _endpoint: &WinRmEndpoint,
            _policy: &WinRmTlsPolicy,
            _client_cert: Option<&crate::auth::ClientCertBinding>,
        ) -> Result<
            (
                Self::Connection,
                crate::transport::WinRmTransportObservation,
            ),
            WinRmError,
        > {
            let mut obs = test_live_obs(self.server_cert_pin);
            if let Some((cert, issuer)) = self.client_cert_obs {
                obs.client_cert_sha512 = Some(cert);
                obs.client_issuer_sha512 = Some(issuer);
            }
            Ok(((), obs))
        }

        fn post_soap(
            &mut self,
            _conn: &mut Self::Connection,
            request: &HttpSoapRequest,
            deadline: Instant,
        ) -> Result<SecretVec, WinRmError> {
            self.seen_deadlines.push(deadline);
            let raw = request.as_bytes();
            let sep = raw
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .ok_or(WinRmError::WsMan("stub missing HTTP separator"))?;
            let head = std::str::from_utf8(&raw[..sep])
                .map_err(|_| WinRmError::WsMan("stub non-UTF-8 HTTP head"))?;
            let soap_xml = &raw[sep + 4..];
            let mut auth_header: Option<String> = None;
            for line in head.split("\r\n").skip(1) {
                if let Some((name, val)) = line.split_once(':')
                    && name.trim().eq_ignore_ascii_case("authorization")
                {
                    auth_header = Some(val.trim().to_owned());
                }
            }
            self.seen_auth_headers.push(auth_header);
            if let Ok(s) = std::str::from_utf8(soap_xml) {
                self.seen_envelopes.push(s.to_owned());
            }
            let doc = parse_document(soap_xml)?;
            let header = doc.root.child_by_local("Header");
            let mid = header
                .and_then(|h| h.child_by_local("MessageID"))
                .map(|m| m.text.clone())
                .unwrap_or_default();
            let req_action = header
                .and_then(|h| h.child_by_local("Action"))
                .map(|a| a.text.clone())
                .unwrap_or_default();
            self.seen_message_ids.push(mid.clone());
            if let Some((clock, steps)) = &mut self.advance_clock_on_post
                && !steps.is_empty()
            {
                let delta = steps.remove(0);
                clock.set(clock.get() + delta);
            }
            if self.fail_connection_lost_at == Some(self.seen_message_ids.len()) {
                return Err(WinRmError::ConnectionLost("simulated socket drop"));
            }
            if self.responses.is_empty() {
                return Err(WinRmError::WsMan("stub transport ran out of responses"));
            }
            let resp = self.responses.remove(0);
            if let Some(rsep) = resp.windows(4).position(|w| w == b"\r\n\r\n")
                && let Ok(rhead) = std::str::from_utf8(&resp[..rsep])
                && let Ok(rbody) = std::str::from_utf8(&resp[rsep + 4..])
                && (rbody.contains("__RELATES_TO__") || rbody.contains("__RESPONSE_ACTION__"))
            {
                let resp_action = if rbody.contains("<s:Fault>") {
                    String::from("http://schemas.dmtf.org/wbem/wsman/1/wsman/fault")
                } else if !req_action.is_empty() {
                    format!("{req_action}Response")
                } else {
                    String::from("http://schemas.xmlsoap.org/ws/2004/09/transfer/DeleteResponse")
                };
                let replaced_body = rbody
                    .replace("__RELATES_TO__", &mid)
                    .replace("__RESPONSE_ACTION__", &resp_action);
                let mut rebuilt_head = String::new();
                for (i, line) in rhead.split("\r\n").enumerate() {
                    if i > 0 {
                        rebuilt_head.push_str("\r\n");
                    }
                    if line.to_ascii_lowercase().starts_with("content-length:") {
                        rebuilt_head.push_str(&format!("Content-Length: {}", replaced_body.len()));
                    } else {
                        rebuilt_head.push_str(line);
                    }
                }
                let mut out = rebuilt_head.into_bytes();
                out.extend_from_slice(b"\r\n\r\n");
                out.extend_from_slice(replaced_body.as_bytes());
                return Ok(SecretVec::new(out));
            }
            Ok(SecretVec::new(resp))
        }

        fn close(&mut self, _conn: Self::Connection) {
            self.close_calls += 1;
        }
    }

    struct StubAuth {
        challenge_rounds: usize,
        subsequent_calls: usize,
        return_none_on_step: bool,
        fail_mutual_auth: bool,
        mutual_auth_tokens: Vec<Option<Vec<u8>>>,
    }

    impl StubAuth {
        const fn new() -> Self {
            Self {
                challenge_rounds: 0,
                subsequent_calls: 0,
                return_none_on_step: false,
                fail_mutual_auth: false,
                mutual_auth_tokens: Vec::new(),
            }
        }
    }

    impl WinRmAuthProvider for StubAuth {
        fn initial_header(
            &mut self,
            mechanism: &WinRmAuthMechanism,
            _endpoint: &WinRmEndpoint,
            _credential: &BoundCredential,
            _channel_binding: &TlsChannelBinding,
        ) -> Result<Option<AuthHeader>, WinRmError> {
            match mechanism {
                WinRmAuthMechanism::KerberosSpnego(_) => Ok(Some(AuthHeader::new(String::from(
                    VALID_CLIENT_SPNEGO_HDR,
                ))?)),
                WinRmAuthMechanism::ClientCertificate(_) => Ok(None),
                _ => Err(WinRmError::LegacyMechanismRefused("legacy")),
            }
        }

        fn step_challenge(
            &mut self,
            _mechanism: &WinRmAuthMechanism,
            _endpoint: &WinRmEndpoint,
            _credential: &BoundCredential,
            _channel_binding: &TlsChannelBinding,
            _server_challenge_token: Option<&[u8]>,
        ) -> Result<Option<AuthHeader>, WinRmError> {
            self.challenge_rounds += 1;
            if self.return_none_on_step {
                Ok(None)
            } else {
                Ok(Some(AuthHeader::new(String::from(
                    VALID_CLIENT_SPNEGO_HDR,
                ))?))
            }
        }

        fn subsequent_request_header(
            &mut self,
            _mechanism: &WinRmAuthMechanism,
            _endpoint: &WinRmEndpoint,
            _credential: &BoundCredential,
            _channel_binding: &TlsChannelBinding,
        ) -> Result<Option<AuthHeader>, WinRmError> {
            self.subsequent_calls += 1;
            Ok(None)
        }

        fn verify_server_mutual_auth(
            &mut self,
            _mechanism: &WinRmAuthMechanism,
            server_negotiate_token: Option<&[u8]>,
        ) -> Result<(), WinRmError> {
            self.mutual_auth_tokens
                .push(server_negotiate_token.map(<[u8]>::to_vec));
            if self.fail_mutual_auth {
                return Err(WinRmError::AuthFailed("stub mutual auth rejected"));
            }
            Ok(())
        }
    }

    fn soap_ok_resp(xml: String) -> Vec<u8> {
        http_raw_resp(
            200,
            Some(VALID_SERVER_SPNEGO_COMPLETE),
            Some("application/soap+xml;charset=UTF-8"),
            xml.as_bytes(),
        )
    }

    fn operation_timeout_resp() -> Vec<u8> {
        let fault = wrap_soap(&format!(
            "<s:Fault>\
<s:Code><s:Value>s:Receiver</s:Value><s:Subcode><s:Value>w:TimedOut</s:Value></s:Subcode></s:Code>\
<s:Reason><s:Text xml:lang=\"en-US\">The WS-Management service cannot complete the operation within the time specified in OperationTimeout.</s:Text></s:Reason>\
<s:Detail><f:WSManFault Code=\"{WSMAN_FAULT_CODE_OPERATION_TIMEDOUT}\" Machine=\"win01.corp.example\"/></s:Detail>\
</s:Fault>"
        ));
        http_raw_resp(
            500,
            None,
            Some("application/soap+xml;charset=UTF-8"),
            fault.as_bytes(),
        )
    }

    fn encode_server_psrp_b64(obj_id: u64, msg: &PsrpMessage) -> Result<String, WinRmError> {
        let encoded = msg.encode();
        let frag = crate::psrp::PsrpFragment {
            object_id: obj_id,
            fragment_id: 0,
            flags: crate::psrp::PSRP_FLAG_START | crate::psrp::PSRP_FLAG_END,
            data: encoded,
        };
        Ok(crate::wsman::encode_base64_strict(&frag.encode()?))
    }

    fn make_appraisal_and_cred_for_step(
        pin: Sha512Digest,
        step_id: &str,
    ) -> Result<
        (VerifiedTransportAppraisal, BoundCredential, Sha512Digest),
        Box<dyn std::error::Error>,
    > {
        let now_unix = SystemWinRmClock.now_unix()?;
        let tenant_id =
            munio_contracts::ids::TenantId::parse("11111111-1111-4111-8111-111111111111")?;
        let profile = munio_execution::ConnectorProfile::new(
            tenant_id.clone(),
            String::from("prof-winrm-unit"),
            String::from("target-win-01"),
            ConnectorTransport::WinRmHttps,
            munio_execution::ConnectorCryptoFloor::Tls13HybridPqOrAuthorizedException,
            String::from("win01.corp.example:5986"),
            Some(pin),
            None,
            None,
            2,
            1,
        )?;
        let obs = test_live_obs(pin);
        let app_ctx = munio_execution::TransportAppraisalContext {
            tenant_id: &tenant_id,
            crypto_profile: munio_crypto::registry::CryptoProfile::HybridDefenseInDepth,
            target_id: "target-win-01",
            impact_class: ImpactClass::Observe,
            plan_digest: None,
            authorized_target_set: None,
            now_unix,
            min_epochs: munio_approver_verify::verifier::TrustedEpochFloors {
                min_trust_epoch: 0,
                min_revocation_epoch: 0,
                min_profile_epoch: 0,
                min_key_set_epoch: 0,
                min_recovery_generation: 0,
            },
            transport_exception: None,
            legacy_mechanism_exception: None,
        };
        let appraisal = munio_execution::appraise_transport_floor(
            &profile,
            &obs.to_appraisal_input(),
            &app_ctx,
        )?;
        let plan_digest = Sha512Digest::from_bytes([0x11; 64]);
        let cred = BoundCredential::new(
            tenant_id,
            String::from("op-unit-1"),
            String::from("lease-unit-1"),
            plan_digest,
            String::from(step_id),
            String::from("target-win-01"),
            now_unix.saturating_sub(60),
            now_unix.saturating_add(600),
            Sha512Digest::from_bytes([0x22; 64]),
        )?;
        Ok((appraisal, cred, plan_digest))
    }

    fn make_appraisal_and_cred(
        pin: Sha512Digest,
    ) -> Result<
        (VerifiedTransportAppraisal, BoundCredential, Sha512Digest),
        Box<dyn std::error::Error>,
    > {
        make_appraisal_and_cred_for_step(pin, "step-boot-err")
    }

    #[test]
    fn derive_guid_mixed_endian_v4_entropy_and_http500_soap_fault()
    -> Result<(), Box<dyn std::error::Error>> {
        let ep = WinRmEndpoint::parse("win01.corp.example:5986")?;
        let pin = test_server_cert_pin()?;
        let krb = WinRmAuthMechanism::KerberosSpnego(KerberosSpnegoConfig {
            service_principal: String::from("HTTP/win01.corp.example"),
            realm: String::from("CORP.EXAMPLE"),
            require_channel_binding: true,
            require_mutual_auth: true,
        });
        let make_cfg = || -> Result<WinRmConnectorConfig, WinRmError> {
            WinRmConnectorConfig::new(
                ep.clone(),
                krb.clone(),
                JeaEndpointPolicy::default_powershell(),
                1024,
                3,
                SecretBytes::from_array([0x37; 32]),
            )
        };
        let fault_xml = wrap_soap(
            "<s:Fault><s:Code><s:Value>s:Receiver</s:Value><s:Subcode><s:Value>w:InternalError</s:Value></s:Subcode></s:Code>\
            <s:Reason><s:Text>shell crashed</s:Text></s:Reason></s:Fault>",
        )
        .into_bytes();
        let mut conn_a = WinRmConnector::new(
            make_cfg()?,
            StubTransport::new(
                vec![
                    http_raw_resp(500, None, Some("application/soap+xml"), &fault_xml),
                    http_raw_resp(500, None, None, &[]),
                ],
                pin,
            ),
            StubAuth::new(),
        )?;
        let conn_b = WinRmConnector::new(
            make_cfg()?,
            StubTransport::new(Vec::new(), pin),
            StubAuth::new(),
        )?;

        // 1. Two instances sharing the same nonce_seed MUST derive distinct GUIDs via OS entropy.
        assert_ne!(
            conn_a.derive_guid(b"munio-test", 1, 0)?,
            conn_b.derive_guid(b"munio-test", 1, 0)?
        );

        // 2. Verify .NET mixed-endian RFC 4122 v4 bit placement (out[7] version, out[8] variant).
        let mut saw_upper_7_nonzero = false;
        let mut saw_lower_7_nonzero = false;
        let mut saw_upper_8_nonzero = false;
        let mut saw_lower_8_nonzero = false;
        for c in 0u64..32 {
            let g = conn_a.derive_guid(b"munio-test", 1, c)?;
            let mut pre = Vec::new();
            pre.extend_from_slice(&[0x37; 32]);
            pre.extend_from_slice(conn_a.instance_entropy.as_bytes());
            pre.extend_from_slice(b"munio-test");
            pre.extend_from_slice(&1u64.to_be_bytes());
            pre.extend_from_slice(&c.to_be_bytes());
            let raw = try_sha256(&pre)?;
            let raw_b = raw.as_bytes();
            assert_eq!(g[7], (raw_b[7] & 0x0F) | 0x40);
            assert_eq!(g[8], (raw_b[8] & 0x3F) | 0x80);
            let formatted = format_dotnet_guid_upper(&g);
            assert_eq!(formatted.as_bytes()[14], b'4');
            assert!(matches!(
                formatted.as_bytes()[19],
                b'8' | b'9' | b'A' | b'B'
            ));
            saw_upper_7_nonzero |= (raw_b[7] & 0xF0) != 0;
            saw_lower_7_nonzero |= (raw_b[7] & 0x0F) != 0;
            saw_upper_8_nonzero |= (raw_b[8] & 0xC0) != 0;
            saw_lower_8_nonzero |= (raw_b[8] & 0x3F) != 0;
        }
        assert!(
            saw_upper_7_nonzero
                && saw_lower_7_nonzero
                && saw_upper_8_nonzero
                && saw_lower_8_nonzero
        );

        // 3. HTTP 500 with SOAP Fault surfaces WinRmError::SoapFault; empty body returns WsMan
        //    and marks the connection unusable.
        let dummy_soap = format!(
            "<s:Envelope xmlns:s=\"{SOAP_NS}\" xmlns:a=\"{WSA_NS}\"><s:Header><a:MessageID>uuid:1</a:MessageID></s:Header><s:Body/></s:Envelope>"
        );
        let mut unit_conn = ();
        let mut conn_unusable = false;
        let deadline = Instant::now() + Duration::from_secs(30);
        assert_eq!(
            conn_a
                .send_soap_checked(
                    &mut unit_conn,
                    &mut conn_unusable,
                    None,
                    dummy_soap.as_bytes(),
                    "uuid:1",
                    deadline
                )
                .err(),
            Some(WinRmError::SoapFault {
                code: String::from("w:InternalError"),
                reason: String::from("shell crashed"),
                wsman_fault_code: None,
            })
        );
        assert!(!conn_unusable);
        assert!(matches!(
            conn_a.send_soap_checked(
                &mut unit_conn,
                &mut conn_unusable,
                None,
                dummy_soap.as_bytes(),
                "uuid:1",
                deadline
            ),
            Err(WinRmError::WsMan(_))
        ));
        assert!(conn_unusable);
        // Once unusable, subsequent sends fail immediately with ConnectionLost.
        assert!(matches!(
            conn_a.send_soap_checked(
                &mut unit_conn,
                &mut conn_unusable,
                None,
                dummy_soap.as_bytes(),
                "uuid:1",
                deadline
            ),
            Err(WinRmError::ConnectionLost(_))
        ));
        Ok(())
    }

    #[test]
    fn negotiate_401_continuation_no_ap_req_replay_and_operation_timeout_polling()
    -> Result<(), Box<dyn std::error::Error>> {
        let ep = WinRmEndpoint::parse("win01.corp.example:5986")?;
        let pin = test_server_cert_pin()?;
        let (appraisal, cred, plan_digest) =
            make_appraisal_and_cred_for_step(pin, "step-timeout-poll")?;
        let krb = WinRmAuthMechanism::KerberosSpnego(KerberosSpnegoConfig {
            service_principal: String::from("HTTP/win01.corp.example"),
            realm: String::from("CORP.EXAMPLE"),
            require_channel_binding: true,
            require_mutual_auth: true,
        });
        let make_cfg = || -> Result<WinRmConnectorConfig, WinRmError> {
            WinRmConnectorConfig::new(
                ep.clone(),
                krb.clone(),
                JeaEndpointPolicy::default_powershell(),
                4096,
                4,
                SecretBytes::from_array([0x37; 32]),
            )?
            .with_operation_timeout_secs(45)
        };

        let mut engine = WinRmConnector::new(
            make_cfg()?,
            StubTransport::new(Vec::new(), pin),
            StubAuth::new(),
        )?;
        let rpid = engine.derive_guid(b"munio-psrp-rpid", 1, 0)?;
        let pid = engine.derive_guid(b"munio-psrp-pid", 1, 5)?;
        let inv_nonce = engine.derive_invocation_nonce(1, 5)?;
        let cmd_id = format_dotnet_guid_upper(&pid);

        let cap_b64 = encode_server_psrp_b64(
            1,
            &PsrpMessage::new(
                crate::psrp::PSRP_DESTINATION_CLIENT,
                crate::psrp::PSRP_MSG_SESSION_CAPABILITY,
                [0u8; 16],
                [0u8; 16],
                String::from("<Obj><MS><Version N=\"protocolversion\">2.3</Version></MS></Obj>"),
            )?,
        )?;
        let open_b64 = encode_server_psrp_b64(
            2,
            &PsrpMessage::new(
                crate::psrp::PSRP_DESTINATION_CLIENT,
                crate::psrp::PSRP_MSG_RUNSPACEPOOL_STATE,
                rpid,
                [0u8; 16],
                String::from("<Obj><MS><I32 N=\"RunspaceState\">2</I32></MS></Obj>"),
            )?,
        )?;
        let applied_digest = Sha512Digest::from_bytes([0x91; 64]);
        let step_json = bound_json(
            "Munio-InvokeTypedStep",
            "target-win-01",
            "step-timeout-poll",
            &plan_digest.to_hex(),
            &inv_nonce,
            &[
                (
                    "evidence_digest",
                    JsonValue::String(applied_digest.to_hex()),
                ),
                ("status", JsonValue::String(String::from("applied"))),
            ],
        )?;
        let out_b64 = encode_server_psrp_b64(
            3,
            &PsrpMessage::new(
                crate::psrp::PSRP_DESTINATION_CLIENT,
                crate::psrp::PSRP_MSG_PIPELINE_OUTPUT,
                rpid,
                pid,
                format!("<S>{}</S>", escape_xml_text(&step_json)?),
            )?,
        )?;
        let err_b64 = encode_server_psrp_b64(
            4,
            &PsrpMessage::new(
                crate::psrp::PSRP_DESTINATION_CLIENT,
                crate::psrp::PSRP_MSG_ERROR_RECORD,
                rpid,
                pid,
                String::from("<S>non-terminating advisory error</S>"),
            )?,
        )?;
        let done_b64 = encode_server_psrp_b64(
            5,
            &PsrpMessage::new(
                crate::psrp::PSRP_DESTINATION_CLIENT,
                crate::psrp::PSRP_MSG_PIPELINE_STATE,
                rpid,
                pid,
                String::from("<Obj><MS><I32 N=\"PipelineState\">4</I32></MS></Obj>"),
            )?,
        )?;

        let create_resp =
            wrap_soap("<rsp:Shell><rsp:ShellId>shell-unit-1</rsp:ShellId></rsp:Shell>");
        let recv_cap = wrap_soap(&format!(
            "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\">{cap_b64}</rsp:Stream></rsp:ReceiveResponse>"
        ));
        let recv_open = wrap_soap(&format!(
            "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\">{open_b64}</rsp:Stream></rsp:ReceiveResponse>"
        ));
        let cmd_resp = wrap_soap(&format!(
            "<rsp:CommandResponse><rsp:CommandId>{cmd_id}</rsp:CommandId></rsp:CommandResponse>"
        ));
        let recv_step_out = wrap_soap(&format!(
            "<rsp:ReceiveResponse>\
<rsp:Stream Name=\"stdout\" CommandId=\"{cmd_id}\">{out_b64}</rsp:Stream>\
<rsp:Stream Name=\"stdout\" CommandId=\"{cmd_id}\">{err_b64}</rsp:Stream>\
<rsp:Stream Name=\"stdout\" CommandId=\"{cmd_id}\">{done_b64}</rsp:Stream>\
</rsp:ReceiveResponse>"
        ));
        let empty_ok = wrap_soap("");

        // Sequence:
        // 1. Create -> HTTP 401 Negotiate continuation challenge
        // 2. Create retry -> HTTP 200 CreateResponse
        // 3. Open Receive #1 -> HTTP 500 WSMan OperationTimeout (continues!)
        // 4. Open Receive #2 -> SESSION_CAPABILITY
        // 5. Open Receive #3 -> RUNSPACEPOOL_STATE(Opened)
        // 6. Command -> CommandResponse
        // 7. Pipeline Receive #1 -> OperationTimeout (continues without resending Command!)
        // 8. Pipeline Receive #2 -> Output + non-terminating ErrorRecord + Completed
        // 9. Signal -> OK
        // 10. Delete -> OK
        engine.transport.responses = vec![
            http_raw_resp(401, Some(VALID_SERVER_SPNEGO_CONTINUE), None, &[]),
            soap_ok_resp(create_resp),
            operation_timeout_resp(),
            soap_ok_resp(recv_cap),
            soap_ok_resp(recv_open),
            soap_ok_resp(cmd_resp),
            operation_timeout_resp(),
            soap_ok_resp(recv_step_out),
            soap_ok_resp(empty_ok.clone()),
            soap_ok_resp(empty_ok),
        ];

        let mut sess = engine.acquire(&appraisal, &cred)?;
        assert_eq!(engine.auth_provider().challenge_rounds, 1);
        assert_eq!(sess.channel_binding().cert_hash().len(), 32);

        // Verify Authorization header sent ONLY on the 2 Create/Negotiate exchanges, NOT replayed
        // on subsequent Receive requests.
        assert_eq!(
            engine.transport.seen_auth_headers[0].as_deref(),
            Some(VALID_CLIENT_SPNEGO_HDR)
        );
        assert_eq!(
            engine.transport.seen_auth_headers[1].as_deref(),
            Some(VALID_CLIENT_SPNEGO_HDR)
        );
        assert_eq!(engine.transport.seen_auth_headers[2], None);
        assert_eq!(engine.transport.seen_auth_headers[3], None);
        assert_eq!(engine.transport.seen_auth_headers[4], None);
        // Verify configured OperationTimeout PT45S appears in envelopes.
        assert!(
            engine.transport.seen_envelopes[0]
                .contains("<w:OperationTimeout>PT45S</w:OperationTimeout>")
        );

        let step_input = AgentlessStepInput {
            target_id: String::from("target-win-01"),
            step_id: String::from("step-timeout-poll"),
            impact_class: ImpactClass::Observe,
            plan_digest,
            sealed_refs: None,
        };
        // Authoritative structured JSON wins over non-terminating ErrorRecord when Completed.
        let res = engine.execute_step(&mut sess, &step_input)?;
        assert_eq!(
            res,
            ConnectorStepResult::Applied {
                evidence_digest: applied_digest
            }
        );
        engine.release(sess);

        // Wall-clock budget exhaustion aborts Receive immediately before exhausting rounds.
        let cfg_zero_budget =
            make_cfg()?.with_receive_wall_budget_duration_for_test(Duration::ZERO);
        let mut budget_conn = WinRmConnector::new(
            cfg_zero_budget,
            StubTransport::new(
                vec![
                    soap_ok_resp(wrap_soap(
                        "<rsp:Shell><rsp:ShellId>shell-budget</rsp:ShellId></rsp:Shell>",
                    )),
                    soap_ok_resp(wrap_soap("")),
                ],
                pin,
            ),
            StubAuth::new(),
        )?;
        assert!(matches!(
            budget_conn.acquire(&appraisal, &cred),
            Err(ExecutionError::Connector(_))
        ));
        Ok(())
    }

    #[test]
    fn negotiate_401_failure_paths_and_delete_cleanup_seq() -> Result<(), Box<dyn std::error::Error>>
    {
        let ep = WinRmEndpoint::parse("win01.corp.example:5986")?;
        let pin = test_server_cert_pin()?;
        let (appraisal, cred, _) = make_appraisal_and_cred(pin)?;
        let krb = WinRmAuthMechanism::KerberosSpnego(KerberosSpnegoConfig {
            service_principal: String::from("HTTP/win01.corp.example"),
            realm: String::from("CORP.EXAMPLE"),
            require_channel_binding: true,
            require_mutual_auth: true,
        });
        let make_cfg = || -> Result<WinRmConnectorConfig, WinRmError> {
            WinRmConnectorConfig::new(
                ep.clone(),
                krb.clone(),
                JeaEndpointPolicy::default_powershell(),
                1024,
                2,
                SecretBytes::from_array([0x37; 32]),
            )
        };

        // 1. Exceeding MAX_NEGOTIATE_ROUNDS (401 on every round) fails closed.
        let endless_401 = (0..=MAX_NEGOTIATE_ROUNDS)
            .map(|_| http_raw_resp(401, Some(VALID_SERVER_SPNEGO_CONTINUE), None, &[]))
            .collect();
        let mut c_401_loop = WinRmConnector::new(
            make_cfg()?,
            StubTransport::new(endless_401, pin),
            StubAuth::new(),
        )?;
        assert!(matches!(
            c_401_loop.acquire(&appraisal, &cred),
            Err(ExecutionError::AuthDenied(_))
        ));
        assert_eq!(
            c_401_loop.auth_provider().challenge_rounds,
            MAX_NEGOTIATE_ROUNDS
        );

        // 2. HTTP 401 missing WWW-Authenticate fails closed.
        let mut c_401_nohdr = WinRmConnector::new(
            make_cfg()?,
            StubTransport::new(vec![http_raw_resp(401, None, None, &[])], pin),
            StubAuth::new(),
        )?;
        assert!(matches!(
            c_401_nohdr.acquire(&appraisal, &cred),
            Err(ExecutionError::AuthDenied(_))
        ));

        // 3. HTTP 401 when step_challenge returns Ok(None) fails closed.
        let mut auth_none = StubAuth::new();
        auth_none.return_none_on_step = true;
        let mut c_401_none = WinRmConnector::new(
            make_cfg()?,
            StubTransport::new(
                vec![http_raw_resp(
                    401,
                    Some(VALID_SERVER_SPNEGO_CONTINUE),
                    None,
                    &[],
                )],
                pin,
            ),
            auth_none,
        )?;
        assert!(matches!(
            c_401_none.acquire(&appraisal, &cred),
            Err(ExecutionError::AuthDenied(_))
        ));

        // 4. HTTP 403 on Create fails closed immediately without retrying.
        let mut c_403 = WinRmConnector::new(
            make_cfg()?,
            StubTransport::new(vec![http_raw_resp(403, None, None, &[])], pin),
            StubAuth::new(),
        )?;
        assert!(matches!(
            c_403.acquire(&appraisal, &cred),
            Err(ExecutionError::AuthDenied(_))
        ));

        // 5. HTTP 401 on ClientCertificate mTLS fails closed (no Negotiate continuation).
        let mtls_issuer = Sha512Digest::from_bytes([0x88; 64]);
        let mtls_cfg = WinRmConnectorConfig::new(
            ep.clone(),
            WinRmAuthMechanism::ClientCertificate(crate::auth::ClientCertBinding {
                cert_sha512: cred.material_digest(),
                issuer_sha512: mtls_issuer,
            }),
            JeaEndpointPolicy::default_powershell(),
            1024,
            2,
            SecretBytes::from_array([0x37; 32]),
        )?;
        let mut mtls_transport =
            StubTransport::new(vec![http_raw_resp(401, Some("Negotiate"), None, &[])], pin);
        mtls_transport.client_cert_obs = Some((cred.material_digest(), mtls_issuer));
        let mut c_mtls_401 = WinRmConnector::new(mtls_cfg, mtls_transport, StubAuth::new())?;
        assert!(matches!(
            c_mtls_401.acquire(&appraisal, &cred),
            Err(ExecutionError::AuthDenied(_))
        ));

        // 6. Failed RunspacePool open after 2 rounds sends Delete using seq + 1.
        let mut fail_open = WinRmConnector::new(
            make_cfg()?,
            StubTransport::new(Vec::new(), pin),
            StubAuth::new(),
        )?;
        let cap_b64 = encode_server_psrp_b64(
            1,
            &PsrpMessage::new(
                crate::psrp::PSRP_DESTINATION_CLIENT,
                crate::psrp::PSRP_MSG_SESSION_CAPABILITY,
                [0u8; 16],
                [0u8; 16],
                String::from("<Obj><MS><Version N=\"protocolversion\">2.3</Version></MS></Obj>"),
            )?,
        )?;
        fail_open.transport.responses = vec![
            soap_ok_resp(wrap_soap(
                "<rsp:Shell><rsp:ShellId>shell-unit-fail</rsp:ShellId></rsp:Shell>",
            )),
            soap_ok_resp(wrap_soap(&format!(
                "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\">{cap_b64}</rsp:Stream></rsp:ReceiveResponse>"
            ))),
            soap_ok_resp(wrap_soap("<rsp:ReceiveResponse/>")),
            soap_ok_resp(wrap_soap("")),
        ];
        assert!(fail_open.acquire(&appraisal, &cred).is_err());
        assert_eq!(fail_open.transport.seen_message_ids.len(), 4);
        let expected_del_mid =
            format_message_id(&fail_open.derive_guid(b"munio-wsman-del", 1, 4)?);
        assert_eq!(fail_open.transport.seen_message_ids[3], expected_del_mid);
        Ok(())
    }

    #[test]
    fn probe_boot_identity_rejects_failed_or_empty_pipeline()
    -> Result<(), Box<dyn std::error::Error>> {
        let ep = WinRmEndpoint::parse("win01.corp.example:5986")?;
        let pin = test_server_cert_pin()?;
        let (appraisal, cred, plan_digest) =
            make_appraisal_and_cred_for_step(pin, "step-boot-probe")?;
        let krb = WinRmAuthMechanism::KerberosSpnego(KerberosSpnegoConfig {
            service_principal: String::from("HTTP/win01.corp.example"),
            realm: String::from("CORP.EXAMPLE"),
            require_channel_binding: true,
            require_mutual_auth: true,
        });
        let make_cfg = || -> Result<WinRmConnectorConfig, WinRmError> {
            WinRmConnectorConfig::new(
                ep.clone(),
                krb.clone(),
                JeaEndpointPolicy::default_powershell(),
                4096,
                4,
                SecretBytes::from_array([0x42; 32]),
            )
        };
        let step_input = AgentlessStepInput {
            target_id: String::from("target-win-01"),
            step_id: String::from("step-boot-probe"),
            impact_class: ImpactClass::Observe,
            plan_digest,
            sealed_refs: None,
        };
        let boot_digest = Sha512Digest::from_bytes([0x77; 64]);

        // Case 1: PipelineState::Failed (5) with a valid JSON output MUST fail closed.
        let mut engine_failed = WinRmConnector::new(
            make_cfg()?,
            StubTransport::new(Vec::new(), pin),
            StubAuth::new(),
        )?;
        let rpid_1 = engine_failed.derive_guid(b"munio-psrp-rpid", 1, 0)?;
        let pid_1 = engine_failed.derive_guid(b"munio-psrp-pid", 1, 3)?;
        let nonce_1 = engine_failed.derive_invocation_nonce(1, 3)?;
        let cmd_id_1 = format_dotnet_guid_upper(&pid_1);
        let boot_json = bound_json(
            "Munio-ProbeBootIdentity",
            "target-win-01",
            "step-boot-probe",
            &plan_digest.to_hex(),
            &nonce_1,
            &[
                ("boot_digest", JsonValue::String(boot_digest.to_hex())),
                ("effect_already_applied", JsonValue::Bool(true)),
            ],
        )?;
        let cap_1 = encode_server_psrp_b64(
            1,
            &PsrpMessage::new(
                crate::psrp::PSRP_DESTINATION_CLIENT,
                crate::psrp::PSRP_MSG_SESSION_CAPABILITY,
                [0u8; 16],
                [0u8; 16],
                String::from("<Obj><MS><Version N=\"protocolversion\">2.3</Version></MS></Obj>"),
            )?,
        )?;
        let open_1 = encode_server_psrp_b64(
            2,
            &PsrpMessage::new(
                crate::psrp::PSRP_DESTINATION_CLIENT,
                crate::psrp::PSRP_MSG_RUNSPACEPOOL_STATE,
                rpid_1,
                [0u8; 16],
                String::from("<Obj><MS><I32 N=\"RunspaceState\">2</I32></MS></Obj>"),
            )?,
        )?;
        let out_1 = encode_server_psrp_b64(
            3,
            &PsrpMessage::new(
                crate::psrp::PSRP_DESTINATION_CLIENT,
                crate::psrp::PSRP_MSG_PIPELINE_OUTPUT,
                rpid_1,
                pid_1,
                format!("<S>{}</S>", crate::xml::escape_xml_text(&boot_json)?),
            )?,
        )?;
        let fail_state_1 = encode_server_psrp_b64(
            4,
            &PsrpMessage::new(
                crate::psrp::PSRP_DESTINATION_CLIENT,
                crate::psrp::PSRP_MSG_PIPELINE_STATE,
                rpid_1,
                pid_1,
                String::from("<Obj><MS><I32 N=\"PipelineState\">5</I32></MS></Obj>"),
            )?,
        )?;
        engine_failed.transport.responses = vec![
            soap_ok_resp(wrap_soap(
                "<rsp:Shell><rsp:ShellId>shell-boot-fail</rsp:ShellId></rsp:Shell>",
            )),
            soap_ok_resp(wrap_soap(&format!(
                "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\">{cap_1}</rsp:Stream><rsp:Stream Name=\"stdout\">{open_1}</rsp:Stream></rsp:ReceiveResponse>"
            ))),
            soap_ok_resp(wrap_soap(&format!(
                "<rsp:CommandResponse><rsp:CommandId>{cmd_id_1}</rsp:CommandId></rsp:CommandResponse>"
            ))),
            soap_ok_resp(wrap_soap(&format!(
                "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\" CommandId=\"{cmd_id_1}\">{out_1}</rsp:Stream><rsp:Stream Name=\"stdout\" CommandId=\"{cmd_id_1}\">{fail_state_1}</rsp:Stream></rsp:ReceiveResponse>"
            ))),
            soap_ok_resp(wrap_soap("<rsp:SignalResponse/>")),
            soap_ok_resp(wrap_soap("")),
        ];
        let mut sess_1 = engine_failed.acquire(&appraisal, &cred)?;
        let res_failed = engine_failed.probe_boot_identity(&mut sess_1, &step_input);
        assert!(
            matches!(res_failed, Err(ExecutionError::Connector(msg)) if msg.contains("boot-identity probe pipeline did not emit authoritative output")),
            "expected authoritative output error on Failed pipeline, got {res_failed:?}"
        );
        engine_failed.release(sess_1);

        // Case 2: PipelineState::Completed (4) with zero outputs MUST fail closed.
        let mut engine_empty = WinRmConnector::new(
            make_cfg()?,
            StubTransport::new(Vec::new(), pin),
            StubAuth::new(),
        )?;
        let rpid_2 = engine_empty.derive_guid(b"munio-psrp-rpid", 1, 0)?;
        let pid_2 = engine_empty.derive_guid(b"munio-psrp-pid", 1, 3)?;
        let cmd_id_2 = format_dotnet_guid_upper(&pid_2);
        let cap_2 = encode_server_psrp_b64(
            1,
            &PsrpMessage::new(
                crate::psrp::PSRP_DESTINATION_CLIENT,
                crate::psrp::PSRP_MSG_SESSION_CAPABILITY,
                [0u8; 16],
                [0u8; 16],
                String::from("<Obj><MS><Version N=\"protocolversion\">2.3</Version></MS></Obj>"),
            )?,
        )?;
        let open_2 = encode_server_psrp_b64(
            2,
            &PsrpMessage::new(
                crate::psrp::PSRP_DESTINATION_CLIENT,
                crate::psrp::PSRP_MSG_RUNSPACEPOOL_STATE,
                rpid_2,
                [0u8; 16],
                String::from("<Obj><MS><I32 N=\"RunspaceState\">2</I32></MS></Obj>"),
            )?,
        )?;
        let done_state_2 = encode_server_psrp_b64(
            3,
            &PsrpMessage::new(
                crate::psrp::PSRP_DESTINATION_CLIENT,
                crate::psrp::PSRP_MSG_PIPELINE_STATE,
                rpid_2,
                pid_2,
                String::from("<Obj><MS><I32 N=\"PipelineState\">4</I32></MS></Obj>"),
            )?,
        )?;
        engine_empty.transport.responses = vec![
            soap_ok_resp(wrap_soap(
                "<rsp:Shell><rsp:ShellId>shell-boot-empty</rsp:ShellId></rsp:Shell>",
            )),
            soap_ok_resp(wrap_soap(&format!(
                "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\">{cap_2}</rsp:Stream><rsp:Stream Name=\"stdout\">{open_2}</rsp:Stream></rsp:ReceiveResponse>"
            ))),
            soap_ok_resp(wrap_soap(&format!(
                "<rsp:CommandResponse><rsp:CommandId>{cmd_id_2}</rsp:CommandId></rsp:CommandResponse>"
            ))),
            soap_ok_resp(wrap_soap(&format!(
                "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\" CommandId=\"{cmd_id_2}\">{done_state_2}</rsp:Stream></rsp:ReceiveResponse>"
            ))),
            soap_ok_resp(wrap_soap("<rsp:SignalResponse/>")),
            soap_ok_resp(wrap_soap("")),
        ];
        let mut sess_2 = engine_empty.acquire(&appraisal, &cred)?;
        let res_empty = engine_empty.probe_boot_identity(&mut sess_2, &step_input);
        assert!(
            matches!(res_empty, Err(ExecutionError::Connector(msg)) if msg.contains("boot-identity probe pipeline did not emit authoritative output")),
            "expected authoritative output error on empty Completed pipeline, got {res_empty:?}"
        );
        engine_empty.release(sess_2);
        Ok(())
    }

    #[test]
    fn send_soap_checked_maps_401_and_403_to_auth_failed() -> Result<(), Box<dyn std::error::Error>>
    {
        let ep = WinRmEndpoint::parse("win01.corp.example:5986")?;
        let pin = test_server_cert_pin()?;
        let krb = WinRmAuthMechanism::KerberosSpnego(KerberosSpnegoConfig {
            service_principal: String::from("HTTP/win01.corp.example"),
            realm: String::from("CORP.EXAMPLE"),
            require_channel_binding: true,
            require_mutual_auth: true,
        });
        let cfg = WinRmConnectorConfig::new(
            ep,
            krb,
            JeaEndpointPolicy::default_powershell(),
            1024,
            4,
            SecretBytes::from_array([0x42; 32]),
        )?;
        let req_xml = b"<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\"><s:Header><a:MessageID xmlns:a=\"http://schemas.xmlsoap.org/ws/2004/08/addressing\">uuid:00000000-0000-0000-0000-000000000001</a:MessageID></s:Header><s:Body/></s:Envelope>";
        let req_mid = "uuid:00000000-0000-0000-0000-000000000001";
        let responses = vec![
            http_raw_resp(401, None, None, &[]),
            http_raw_resp(403, None, None, &[]),
            http_raw_resp(500, None, None, &[]),
        ];
        let mut engine =
            WinRmConnector::new(cfg, StubTransport::new(responses, pin), StubAuth::new())?;
        let mut conn = ();
        let mut conn_unusable = false;
        let deadline = Instant::now() + Duration::from_secs(30);
        assert!(matches!(
            engine.send_soap_checked(
                &mut conn,
                &mut conn_unusable,
                None,
                req_xml,
                req_mid,
                deadline
            ),
            Err(WinRmError::AuthFailed(_))
        ));
        assert!(conn_unusable);
        conn_unusable = false;
        assert!(matches!(
            engine.send_soap_checked(
                &mut conn,
                &mut conn_unusable,
                None,
                req_xml,
                req_mid,
                deadline
            ),
            Err(WinRmError::AuthFailed(_))
        ));
        assert!(conn_unusable);
        conn_unusable = false;
        assert!(matches!(
            engine.send_soap_checked(
                &mut conn,
                &mut conn_unusable,
                None,
                req_xml,
                req_mid,
                deadline
            ),
            Err(WinRmError::WsMan(_))
        ));
        assert!(conn_unusable);
        Ok(())
    }

    #[test]
    fn receive_deadline_clamps_operation_timeout_and_rejects_post_call_overrun()
    -> Result<(), Box<dyn std::error::Error>> {
        let ep = WinRmEndpoint::parse("win01.corp.example:5986")?;
        let pin = test_server_cert_pin()?;
        let (appraisal, cred, plan_digest) =
            make_appraisal_and_cred_for_step(pin, "step-clock-clamp")?;
        let krb = WinRmAuthMechanism::KerberosSpnego(KerberosSpnegoConfig {
            service_principal: String::from("HTTP/win01.corp.example"),
            realm: String::from("CORP.EXAMPLE"),
            require_channel_binding: true,
            require_mutual_auth: true,
        });
        let make_cfg = || -> Result<WinRmConnectorConfig, WinRmError> {
            WinRmConnectorConfig::new(
                ep.clone(),
                krb.clone(),
                JeaEndpointPolicy::default_powershell(),
                4096,
                4,
                SecretBytes::from_array([0x51; 32]),
            )?
            .with_operation_timeout_secs(45)?
            .with_receive_wall_budget_secs(10)
        };

        // Case 1: Fake clock advances 3s during RunspacePool Receive #1 (OperationTimeout),
        // clamping Receive #2's <w:OperationTimeout> from PT45S down to PT7S, and passing a
        // finite deadline on EVERY SOAP call (Create, Receive, Command, Signal, Delete).
        let t0 = Instant::now();
        let clock_cell = Rc::new(Cell::new(t0));
        let mut engine = WinRmConnector::with_clock(
            make_cfg()?,
            StubTransport::new(Vec::new(), pin),
            StubAuth::new(),
            FakeClock::new(Rc::clone(&clock_cell)),
        )?;
        let rpid = engine.derive_guid(b"munio-psrp-rpid", 1, 0)?;
        let pid = engine.derive_guid(b"munio-psrp-pid", 1, 4)?;
        let inv_nonce = engine.derive_invocation_nonce(1, 4)?;
        let cmd_id = format_dotnet_guid_upper(&pid);
        let cap_b64 = encode_server_psrp_b64(
            1,
            &PsrpMessage::new(
                crate::psrp::PSRP_DESTINATION_CLIENT,
                crate::psrp::PSRP_MSG_SESSION_CAPABILITY,
                [0u8; 16],
                [0u8; 16],
                String::from("<Obj><MS><Version N=\"protocolversion\">2.3</Version></MS></Obj>"),
            )?,
        )?;
        let open_b64 = encode_server_psrp_b64(
            2,
            &PsrpMessage::new(
                crate::psrp::PSRP_DESTINATION_CLIENT,
                crate::psrp::PSRP_MSG_RUNSPACEPOOL_STATE,
                rpid,
                [0u8; 16],
                String::from("<Obj><MS><I32 N=\"RunspaceState\">2</I32></MS></Obj>"),
            )?,
        )?;
        let failed_clock_json = bound_json(
            "Munio-InvokeTypedStep",
            "target-win-01",
            "step-clock-clamp",
            &plan_digest.to_hex(),
            &inv_nonce,
            &[("status", JsonValue::String(String::from("failed")))],
        )?;
        let out_b64 = encode_server_psrp_b64(
            3,
            &PsrpMessage::new(
                crate::psrp::PSRP_DESTINATION_CLIENT,
                crate::psrp::PSRP_MSG_PIPELINE_OUTPUT,
                rpid,
                pid,
                format!("<S>{}</S>", escape_xml_text(&failed_clock_json)?),
            )?,
        )?;
        let done_b64 = encode_server_psrp_b64(
            4,
            &PsrpMessage::new(
                crate::psrp::PSRP_DESTINATION_CLIENT,
                crate::psrp::PSRP_MSG_PIPELINE_STATE,
                rpid,
                pid,
                String::from("<Obj><MS><I32 N=\"PipelineState\">4</I32></MS></Obj>"),
            )?,
        )?;
        engine.transport.responses = vec![
            soap_ok_resp(wrap_soap(
                "<rsp:Shell><rsp:ShellId>shell-clock-1</rsp:ShellId></rsp:Shell>",
            )),
            operation_timeout_resp(),
            soap_ok_resp(wrap_soap(&format!(
                "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\">{cap_b64}</rsp:Stream><rsp:Stream Name=\"stdout\">{open_b64}</rsp:Stream></rsp:ReceiveResponse>"
            ))),
            soap_ok_resp(wrap_soap(&format!(
                "<rsp:CommandResponse><rsp:CommandId>{cmd_id}</rsp:CommandId></rsp:CommandResponse>"
            ))),
            operation_timeout_resp(),
            soap_ok_resp(wrap_soap(&format!(
                "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\" CommandId=\"{cmd_id}\">{out_b64}</rsp:Stream><rsp:Stream Name=\"stdout\" CommandId=\"{cmd_id}\">{done_b64}</rsp:Stream></rsp:ReceiveResponse>"
            ))),
            soap_ok_resp(wrap_soap("<rsp:SignalResponse/>")),
            soap_ok_resp(wrap_soap("")),
        ];
        engine.transport.advance_clock_on_post = Some((
            Rc::clone(&clock_cell),
            vec![
                Duration::ZERO,         // Create
                Duration::from_secs(3), // Open Receive #1 (OperationTimeout) -> 7s remaining
                Duration::from_secs(1), // Open Receive #2 -> completes within 10s budget
                Duration::ZERO,         // Command
                Duration::from_secs(4), // Pipeline Receive #1 (OperationTimeout) -> 6s remaining
                Duration::from_secs(1), // Pipeline Receive #2 -> completes within 10s budget
                Duration::ZERO,         // Signal
                Duration::ZERO,         // Delete
            ],
        ));
        let mut sess = engine.acquire(&appraisal, &cred)?;
        // Open Receive #1 clamped 45s -> 10s; Open Receive #2 clamped 45s -> 7s.
        assert!(
            engine.transport.seen_envelopes[1]
                .contains("<w:OperationTimeout>PT10S</w:OperationTimeout>")
        );
        assert!(
            engine.transport.seen_envelopes[2]
                .contains("<w:OperationTimeout>PT7S</w:OperationTimeout>")
        );
        assert_eq!(
            engine.transport.seen_deadlines[0],
            t0 + Duration::from_secs(45) + EXCHANGE_RESPONSE_GRACE
        );
        assert_eq!(
            engine.transport.seen_deadlines[1],
            t0 + Duration::from_secs(10)
        );
        assert_eq!(
            engine.transport.seen_deadlines[2],
            t0 + Duration::from_secs(10)
        );

        let step_input = AgentlessStepInput {
            target_id: String::from("target-win-01"),
            step_id: String::from("step-clock-clamp"),
            impact_class: ImpactClass::Observe,
            plan_digest,
            sealed_refs: None,
        };
        assert_eq!(
            engine.execute_step(&mut sess, &step_input)?,
            ConnectorStepResult::Failed
        );
        // Pipeline Receive #1 clamped -> PT10S; Pipeline Receive #2 clamped -> PT6S.
        assert!(
            engine.transport.seen_envelopes[4]
                .contains("<w:OperationTimeout>PT10S</w:OperationTimeout>")
        );
        assert!(
            engine.transport.seen_envelopes[5]
                .contains("<w:OperationTimeout>PT6S</w:OperationTimeout>")
        );
        // Command at t0 + 4s gets operation_timeout_secs (45s) + EXCHANGE_RESPONSE_GRACE;
        // Receive gets min(op_timeout + grace, wall_budget=10s); Signal/Delete get 45s + grace.
        assert_eq!(
            engine.transport.seen_deadlines[3],
            t0 + Duration::from_secs(4 + 45) + EXCHANGE_RESPONSE_GRACE
        );
        assert_eq!(
            engine.transport.seen_deadlines[4],
            t0 + Duration::from_secs(4 + 10)
        );
        assert_eq!(
            engine.transport.seen_deadlines[5],
            t0 + Duration::from_secs(4 + 10)
        );
        assert_eq!(
            engine.transport.seen_deadlines[6],
            t0 + Duration::from_secs(9 + 45) + EXCHANGE_RESPONSE_GRACE
        );
        engine.release(sess);
        assert_eq!(
            engine.transport.seen_deadlines[7],
            t0 + Duration::from_secs(9 + 45) + EXCHANGE_RESPONSE_GRACE
        );

        // Case 2: Post-call overrun during RunspacePool Receive rejects even if the response
        // carried Opened, skips Delete because the connection is timed-out/unusable, and closes.
        let clock_overrun_open = Rc::new(Cell::new(Instant::now()));
        let mut engine_overrun_open = WinRmConnector::with_clock(
            make_cfg()?,
            StubTransport::new(Vec::new(), pin),
            StubAuth::new(),
            FakeClock::new(Rc::clone(&clock_overrun_open)),
        )?;
        let rpid_o = engine_overrun_open.derive_guid(b"munio-psrp-rpid", 1, 0)?;
        let cap_o = encode_server_psrp_b64(
            1,
            &PsrpMessage::new(
                crate::psrp::PSRP_DESTINATION_CLIENT,
                crate::psrp::PSRP_MSG_SESSION_CAPABILITY,
                [0u8; 16],
                [0u8; 16],
                String::from("<Obj><MS><Version N=\"protocolversion\">2.3</Version></MS></Obj>"),
            )?,
        )?;
        let open_o = encode_server_psrp_b64(
            2,
            &PsrpMessage::new(
                crate::psrp::PSRP_DESTINATION_CLIENT,
                crate::psrp::PSRP_MSG_RUNSPACEPOOL_STATE,
                rpid_o,
                [0u8; 16],
                String::from("<Obj><MS><I32 N=\"RunspaceState\">2</I32></MS></Obj>"),
            )?,
        )?;
        engine_overrun_open.transport.responses = vec![
            soap_ok_resp(wrap_soap(
                "<rsp:Shell><rsp:ShellId>shell-overrun-open</rsp:ShellId></rsp:Shell>",
            )),
            soap_ok_resp(wrap_soap(&format!(
                "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\">{cap_o}</rsp:Stream><rsp:Stream Name=\"stdout\">{open_o}</rsp:Stream></rsp:ReceiveResponse>"
            ))),
            soap_ok_resp(wrap_soap("")),
        ];
        engine_overrun_open.transport.advance_clock_on_post = Some((
            Rc::clone(&clock_overrun_open),
            vec![Duration::ZERO, Duration::from_secs(10), Duration::ZERO],
        ));
        assert!(matches!(
            engine_overrun_open.acquire(&appraisal, &cred),
            Err(ExecutionError::Connector(_))
        ));
        // Because the HTTP 200 Receive completed cleanly on the wire, the connection remains
        // usable for best-effort Delete cleanup, leaving zero orphaned shells.
        assert_eq!(engine_overrun_open.transport.seen_deadlines.len(), 3);
        assert!(
            engine_overrun_open
                .transport
                .seen_envelopes
                .iter()
                .any(|e| e.contains("transfer/Delete"))
        );
        assert!(engine_overrun_open.orphaned_shells().is_empty());
        assert_eq!(engine_overrun_open.transport_adapter().close_calls, 1);

        // Case 3: Post-call overrun during Command or pipeline Receive returns ConnectionLost
        // (uncertain post-dispatch execution outcome), sends best-effort Signal(Terminate) +
        // Delete on the still-synchronized HTTP connection, closes once, leaves zero orphaned
        // shells when cleanup succeeds, and poisons the session against further pipeline execution.
        let run_overrun_case = |advance_after_cmd: Duration,
                                recv_resp: Vec<u8>,
                                advance_after_recv: Duration,
                                expect_recv: bool|
         -> Result<(), Box<dyn std::error::Error>> {
            let clk = Rc::new(Cell::new(Instant::now()));
            let mut eng = WinRmConnector::with_clock(
                make_cfg()?,
                StubTransport::new(Vec::new(), pin),
                StubAuth::new(),
                FakeClock::new(Rc::clone(&clk)),
            )?;
            let rpid_c = eng.derive_guid(b"munio-psrp-rpid", 1, 0)?;
            let pid_c = eng.derive_guid(b"munio-psrp-pid", 1, 3)?;
            let cmd_id_c = format_dotnet_guid_upper(&pid_c);
            let cap_c = encode_server_psrp_b64(
                1,
                &PsrpMessage::new(
                    crate::psrp::PSRP_DESTINATION_CLIENT,
                    crate::psrp::PSRP_MSG_SESSION_CAPABILITY,
                    [0u8; 16],
                    [0u8; 16],
                    String::from(
                        "<Obj><MS><Version N=\"protocolversion\">2.3</Version></MS></Obj>",
                    ),
                )?,
            )?;
            let open_c = encode_server_psrp_b64(
                2,
                &PsrpMessage::new(
                    crate::psrp::PSRP_DESTINATION_CLIENT,
                    crate::psrp::PSRP_MSG_RUNSPACEPOOL_STATE,
                    rpid_c,
                    [0u8; 16],
                    String::from("<Obj><MS><I32 N=\"RunspaceState\">2</I32></MS></Obj>"),
                )?,
            )?;
            let mut responses = vec![
                soap_ok_resp(wrap_soap(
                    "<rsp:Shell><rsp:ShellId>shell-overrun-pipe</rsp:ShellId></rsp:Shell>",
                )),
                soap_ok_resp(wrap_soap(&format!(
                    "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\">{cap_c}</rsp:Stream><rsp:Stream Name=\"stdout\">{open_c}</rsp:Stream></rsp:ReceiveResponse>"
                ))),
                soap_ok_resp(wrap_soap(&format!(
                    "<rsp:CommandResponse><rsp:CommandId>{cmd_id_c}</rsp:CommandId></rsp:CommandResponse>"
                ))),
            ];
            let mut advances = vec![Duration::ZERO, Duration::ZERO, advance_after_cmd];
            if expect_recv {
                responses.push(recv_resp);
                advances.push(advance_after_recv);
            }
            // Supply clean SignalResponse and DeleteResponse for post-overrun teardown.
            responses.push(soap_ok_resp(wrap_soap("<rsp:SignalResponse/>")));
            responses.push(soap_ok_resp(wrap_soap("")));
            advances.push(Duration::ZERO);
            advances.push(Duration::ZERO);
            eng.transport.responses = responses;
            eng.transport.advance_clock_on_post = Some((Rc::clone(&clk), advances));

            let mut sess_c = eng.acquire(&appraisal, &cred)?;
            assert_eq!(
                eng.execute_step(&mut sess_c, &step_input)?,
                ConnectorStepResult::ConnectionLost
            );
            assert!(sess_c.is_poisoned());
            assert_eq!(sess_c.pool_state(), RunspacePoolState::Closed);
            assert!(
                eng.transport
                    .seen_envelopes
                    .iter()
                    .any(|e| e.contains("windows/shell/Signal"))
            );
            assert!(
                eng.transport
                    .seen_envelopes
                    .iter()
                    .any(|e| e.contains("transfer/Delete"))
            );
            assert!(eng.orphaned_shells().is_empty());
            assert_eq!(eng.transport_adapter().close_calls, 1);
            let before_retry = eng.transport.seen_envelopes.len();
            assert!(eng.execute_step(&mut sess_c, &step_input).is_err());
            assert_eq!(eng.transport.seen_envelopes.len(), before_retry);
            eng.release(sess_c);
            assert_eq!(eng.transport_adapter().close_calls, 1);
            Ok(())
        };

        // 3a: Receive returns Ok after budget overrun -> Signal + Delete + close + poisoned.
        let recv_ok_overrun = soap_ok_resp(wrap_soap(
            "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\" CommandId=\"CMD\">AA==</rsp:Stream></rsp:ReceiveResponse>",
        ));
        run_overrun_case(
            Duration::ZERO,
            recv_ok_overrun,
            Duration::from_secs(10),
            true,
        )?;
        // 3b: Receive returns OperationTimeout after budget overrun -> Signal + Delete + close + poisoned.
        run_overrun_case(
            Duration::ZERO,
            operation_timeout_resp(),
            Duration::from_secs(10),
            true,
        )?;
        // 3c: Command exchange itself overruns before CommandResponse parsed -> Signal(requested
        // cmd_id) + Delete + close + poisoned; retry sends nothing.
        run_overrun_case(
            Duration::from_secs(45) + EXCHANGE_RESPONSE_GRACE,
            operation_timeout_resp(),
            Duration::ZERO,
            false,
        )?;

        // Case 4: Stalled Create exchange exceeding operation_timeout_secs + grace fails closed,
        // and recovers the mutually-authenticated ShellId into the orphan ledger when present.
        let clock_overrun_create = Rc::new(Cell::new(Instant::now()));
        let mut engine_overrun_create = WinRmConnector::with_clock(
            make_cfg()?,
            StubTransport::new(
                vec![soap_ok_resp(wrap_soap(
                    "<rsp:Shell><rsp:ShellId>shell-overrun-create</rsp:ShellId></rsp:Shell>",
                ))],
                pin,
            ),
            StubAuth::new(),
            FakeClock::new(Rc::clone(&clock_overrun_create)),
        )?;
        engine_overrun_create.transport.advance_clock_on_post = Some((
            Rc::clone(&clock_overrun_create),
            vec![Duration::from_secs(45) + EXCHANGE_RESPONSE_GRACE],
        ));
        assert!(matches!(
            engine_overrun_create.acquire(&appraisal, &cred),
            Err(ExecutionError::Connector(_))
        ));
        assert_eq!(engine_overrun_create.orphaned_shells().len(), 1);
        assert_eq!(
            engine_overrun_create.orphaned_shells()[0].shell_id,
            Some(String::from("shell-overrun-create"))
        );
        assert_eq!(
            engine_overrun_create.orphaned_shells()[0].reason,
            "create_exchange_failed_after_transmission"
        );

        // Case 4b: Stalled Create HTTP 200 WITHOUT valid server mutual auth must NOT trust or
        // record the unauthenticated ShellId in the orphan ledger.
        let clock_overrun_unauth = Rc::new(Cell::new(Instant::now()));
        let mut engine_overrun_unauth = WinRmConnector::with_clock(
            make_cfg()?,
            StubTransport::new(
                vec![http_raw_resp(
                    200,
                    None,
                    Some("application/soap+xml;charset=UTF-8"),
                    wrap_soap(
                        "<rsp:Shell><rsp:ShellId>shell-unauthenticated</rsp:ShellId></rsp:Shell>",
                    )
                    .as_bytes(),
                )],
                pin,
            ),
            StubAuth::new(),
            FakeClock::new(Rc::clone(&clock_overrun_unauth)),
        )?;
        engine_overrun_unauth.transport.advance_clock_on_post = Some((
            Rc::clone(&clock_overrun_unauth),
            vec![Duration::from_secs(45) + EXCHANGE_RESPONSE_GRACE],
        ));
        assert!(matches!(
            engine_overrun_unauth.acquire(&appraisal, &cred),
            Err(ExecutionError::Connector(_))
        ));
        assert_eq!(engine_overrun_unauth.orphaned_shells().len(), 1);
        assert_eq!(engine_overrun_unauth.orphaned_shells()[0].shell_id, None);
        assert_eq!(
            engine_overrun_unauth.orphaned_shells()[0].reason,
            "create_exchange_failed_after_transmission"
        );
        Ok(())
    }

    #[test]
    fn mutual_auth_gate_multi_fragment_send_stream_binding_and_counter_overflow()
    -> Result<(), Box<dyn std::error::Error>> {
        let ep = WinRmEndpoint::parse("win01.corp.example:5986")?;
        let pin = test_server_cert_pin()?;
        let (appraisal, cred, plan_digest) =
            make_appraisal_and_cred_for_step(pin, "step-send-hardening")?;
        let krb = WinRmAuthMechanism::KerberosSpnego(KerberosSpnegoConfig {
            service_principal: String::from("HTTP/win01.corp.example"),
            realm: String::from("CORP.EXAMPLE"),
            require_channel_binding: true,
            require_mutual_auth: true,
        });
        let step_input = AgentlessStepInput {
            target_id: String::from("target-win-01"),
            step_id: String::from("step-send-hardening"),
            impact_class: ImpactClass::Observe,
            plan_digest,
            sealed_refs: None,
        };

        // 1. Permissive StubAuth MUST still fail closed on invalid/missing HTTP 200 mutual auth.
        for bad_www_auth in [
            None,
            Some("Negotiate"),
            Some("Negotiate TlRMTVNTUAACAAAAAAAAAAA="), // NTLMSSP
            Some("Negotiate not-valid-base64!!!"),
            Some("Basic dXNlcjpwYXNz"),
        ] {
            let cfg = WinRmConnectorConfig::new(
                ep.clone(),
                krb.clone(),
                JeaEndpointPolicy::default_powershell(),
                1024,
                2,
                SecretBytes::from_array([0x61; 32]),
            )?;
            let mut eng = WinRmConnector::new(
                cfg,
                StubTransport::new(
                    vec![http_raw_resp(
                        200,
                        bad_www_auth,
                        Some("application/soap+xml;charset=UTF-8"),
                        wrap_soap("<rsp:Shell><rsp:ShellId>shell-ma</rsp:ShellId></rsp:Shell>")
                            .as_bytes(),
                    )],
                    pin,
                ),
                StubAuth::new(),
            )?;
            let err = eng.acquire(&appraisal, &cred).err();
            if matches!(
                bad_www_auth,
                Some("Basic dXNlcjpwYXNz" | "Negotiate TlRMTVNTUAACAAAAAAAAAAA=")
            ) {
                assert!(
                    matches!(
                        err,
                        Some(ExecutionError::CapabilityUnavailable {
                            limit_id: Some(munio_execution::LIMIT_WINRM_LEGACY_MECH),
                            ..
                        })
                    ),
                    "expected CapabilityUnavailable(LIMIT_WINRM_LEGACY_MECH) for legacy www_authenticate={bad_www_auth:?}, got {err:?}"
                );
            } else {
                assert!(
                    matches!(err, Some(ExecutionError::AuthDenied(_))),
                    "expected AuthDenied for www_authenticate={bad_www_auth:?}, got {err:?}"
                );
            }
            assert!(eng.auth_provider().mutual_auth_tokens.is_empty());
            assert_eq!(eng.transport_adapter().close_calls, 1);
        }

        // 2. Multi-fragment CREATE_PIPELINE (max_fragment_bytes=1024 -> Command + 1 Send(End="true"))
        //    with case-insensitive CommandId matching, plus SendResponse failure poisoning.
        let cfg_1024 = WinRmConnectorConfig::new(
            ep.clone(),
            krb.clone(),
            JeaEndpointPolicy::default_powershell(),
            1024,
            4,
            SecretBytes::from_array([0x62; 32]),
        )?;
        let mut eng_mf = WinRmConnector::new(
            cfg_1024,
            StubTransport::new(Vec::new(), pin),
            StubAuth::new(),
        )?;
        let rpid = eng_mf.derive_guid(b"munio-psrp-rpid", 1, 0)?;
        let pid = eng_mf.derive_guid(b"munio-psrp-pid", 1, 3)?;
        let nonce_mf = eng_mf.derive_invocation_nonce(1, 3)?;
        let cmd_id_lower = format_dotnet_guid_upper(&pid).to_ascii_lowercase();
        let cap = encode_server_psrp_b64(
            1,
            &PsrpMessage::new(
                crate::psrp::PSRP_DESTINATION_CLIENT,
                crate::psrp::PSRP_MSG_SESSION_CAPABILITY,
                [0u8; 16],
                [0u8; 16],
                String::from("<Obj><MS><Version N=\"protocolversion\">2.3</Version></MS></Obj>"),
            )?,
        )?;
        let open = encode_server_psrp_b64(
            2,
            &PsrpMessage::new(
                crate::psrp::PSRP_DESTINATION_CLIENT,
                crate::psrp::PSRP_MSG_RUNSPACEPOOL_STATE,
                rpid,
                [0u8; 16],
                String::from("<Obj><MS><I32 N=\"RunspaceState\">2</I32></MS></Obj>"),
            )?,
        )?;
        let mf_failed_json = bound_json(
            "Munio-InvokeTypedStep",
            "target-win-01",
            "step-send-hardening",
            &plan_digest.to_hex(),
            &nonce_mf,
            &[("status", JsonValue::String(String::from("failed")))],
        )?;
        let out_msg = encode_server_psrp_b64(
            3,
            &PsrpMessage::new(
                crate::psrp::PSRP_DESTINATION_CLIENT,
                crate::psrp::PSRP_MSG_PIPELINE_OUTPUT,
                rpid,
                pid,
                format!("<S>{}</S>", escape_xml_text(&mf_failed_json)?),
            )?,
        )?;
        let done_msg = encode_server_psrp_b64(
            4,
            &PsrpMessage::new(
                crate::psrp::PSRP_DESTINATION_CLIENT,
                crate::psrp::PSRP_MSG_PIPELINE_STATE,
                rpid,
                pid,
                String::from("<Obj><MS><I32 N=\"PipelineState\">4</I32></MS></Obj>"),
            )?,
        )?;
        eng_mf.transport.responses = vec![
            soap_ok_resp(wrap_soap(
                "<rsp:Shell><rsp:ShellId>shell-mf</rsp:ShellId></rsp:Shell>",
            )),
            soap_ok_resp(wrap_soap(&format!(
                "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\">{cap}</rsp:Stream><rsp:Stream Name=\"stdout\">{open}</rsp:Stream></rsp:ReceiveResponse>"
            ))),
            // Echo lowercase GUID to verify case-insensitive CommandId match.
            soap_ok_resp(wrap_soap(&format!(
                "<rsp:CommandResponse><rsp:CommandId>{cmd_id_lower}</rsp:CommandId></rsp:CommandResponse>"
            ))),
            soap_ok_resp(wrap_soap("<rsp:SendResponse/>")),
            soap_ok_resp(wrap_soap(&format!(
                "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\" CommandId=\"{cmd_id_lower}\">{out_msg}</rsp:Stream><rsp:Stream Name=\"stdout\" CommandId=\"{cmd_id_lower}\">{done_msg}</rsp:Stream></rsp:ReceiveResponse>"
            ))),
            soap_ok_resp(wrap_soap("<rsp:SignalResponse/>")),
            soap_ok_resp(wrap_soap("")),
        ];
        let mut sess = eng_mf.acquire(&appraisal, &cred)?;
        assert_eq!(eng_mf.auth_provider().mutual_auth_tokens.len(), 1);
        assert!(eng_mf.auth_provider().mutual_auth_tokens[0].is_some());
        assert_eq!(
            eng_mf.execute_step(&mut sess, &step_input)?,
            ConnectorStepResult::Failed
        );
        assert!(!sess.is_poisoned());
        // Envelope 2 = Command (fragment 0 only), Envelope 3 = Send (fragment 1 with End="true").
        assert!(eng_mf.transport.seen_envelopes[2].contains("windows/shell/Command"));
        assert!(eng_mf.transport.seen_envelopes[3].contains("windows/shell/Send"));
        assert!(eng_mf.transport.seen_envelopes[3].contains("End=\"true\""));
        eng_mf.release(sess);

        // 3. CommandResponse CommandId mismatch rejects, terminates with requested cmd_id,
        //    retires shell + closes connection once, poisons session, and blocks retries.
        let cfg_mismatch = WinRmConnectorConfig::new(
            ep.clone(),
            krb.clone(),
            JeaEndpointPolicy::default_powershell(),
            4096,
            4,
            SecretBytes::from_array([0x63; 32]),
        )?;
        let mut eng_mm = WinRmConnector::new(
            cfg_mismatch,
            StubTransport::new(Vec::new(), pin),
            StubAuth::new(),
        )?;
        let rpid_m = eng_mm.derive_guid(b"munio-psrp-rpid", 1, 0)?;
        let pid_m = eng_mm.derive_guid(b"munio-psrp-pid", 1, 3)?;
        let expected_cid_m = format_dotnet_guid_upper(&pid_m);
        let open_m = encode_server_psrp_b64(
            2,
            &PsrpMessage::new(
                crate::psrp::PSRP_DESTINATION_CLIENT,
                crate::psrp::PSRP_MSG_RUNSPACEPOOL_STATE,
                rpid_m,
                [0u8; 16],
                String::from("<Obj><MS><I32 N=\"RunspaceState\">2</I32></MS></Obj>"),
            )?,
        )?;
        eng_mm.transport.responses = vec![
            soap_ok_resp(wrap_soap(
                "<rsp:Shell><rsp:ShellId>shell-mm</rsp:ShellId></rsp:Shell>",
            )),
            soap_ok_resp(wrap_soap(&format!(
                "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\">{cap}</rsp:Stream><rsp:Stream Name=\"stdout\">{open_m}</rsp:Stream></rsp:ReceiveResponse>"
            ))),
            soap_ok_resp(wrap_soap(
                "<rsp:CommandResponse><rsp:CommandId>WRONG-COMMAND-ID</rsp:CommandId></rsp:CommandResponse>",
            )),
            soap_ok_resp(wrap_soap("<rsp:SignalResponse/>")),
            soap_ok_resp(wrap_soap("")),
        ];
        let mut sess_m = eng_mm.acquire(&appraisal, &cred)?;
        assert_eq!(
            eng_mm.execute_step(&mut sess_m, &step_input)?,
            ConnectorStepResult::ConnectionLost
        );
        assert!(sess_m.is_poisoned());
        assert_eq!(sess_m.pool_state(), RunspacePoolState::Closed);
        assert!(
            eng_mm
                .transport
                .seen_envelopes
                .iter()
                .any(|e| { e.contains("windows/shell/Signal") && e.contains(&expected_cid_m) })
        );
        assert!(
            eng_mm
                .transport
                .seen_envelopes
                .iter()
                .any(|e| e.contains("transfer/Delete"))
        );
        assert_eq!(eng_mm.transport_adapter().close_calls, 1);
        let mm_before_retry = eng_mm.transport.seen_envelopes.len();
        assert!(eng_mm.execute_step(&mut sess_m, &step_input).is_err());
        assert_eq!(eng_mm.transport.seen_envelopes.len(), mm_before_retry);
        eng_mm.release(sess_m);
        assert_eq!(eng_mm.transport_adapter().close_calls, 1);

        // 4. ReceiveResponse missing CommandId or non-stdout stream name rejects, signals, and poisons.
        for bad_stream in [
            "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\">AA==</rsp:Stream></rsp:ReceiveResponse>",
            "<rsp:ReceiveResponse><rsp:Stream Name=\"stderr\" CommandId=\"__CMD__\">AA==</rsp:Stream></rsp:ReceiveResponse>",
        ] {
            let cfg_bs = WinRmConnectorConfig::new(
                ep.clone(),
                krb.clone(),
                JeaEndpointPolicy::default_powershell(),
                4096,
                4,
                SecretBytes::from_array([0x64; 32]),
            )?;
            let mut eng_bs =
                WinRmConnector::new(cfg_bs, StubTransport::new(Vec::new(), pin), StubAuth::new())?;
            let rpid_b = eng_bs.derive_guid(b"munio-psrp-rpid", 1, 0)?;
            let pid_b = eng_bs.derive_guid(b"munio-psrp-pid", 1, 3)?;
            let cid_b = format_dotnet_guid_upper(&pid_b);
            let open_b = encode_server_psrp_b64(
                2,
                &PsrpMessage::new(
                    crate::psrp::PSRP_DESTINATION_CLIENT,
                    crate::psrp::PSRP_MSG_RUNSPACEPOOL_STATE,
                    rpid_b,
                    [0u8; 16],
                    String::from("<Obj><MS><I32 N=\"RunspaceState\">2</I32></MS></Obj>"),
                )?,
            )?;
            eng_bs.transport.responses = vec![
                soap_ok_resp(wrap_soap(
                    "<rsp:Shell><rsp:ShellId>shell-bs</rsp:ShellId></rsp:Shell>",
                )),
                soap_ok_resp(wrap_soap(&format!(
                    "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\">{cap}</rsp:Stream><rsp:Stream Name=\"stdout\">{open_b}</rsp:Stream></rsp:ReceiveResponse>"
                ))),
                soap_ok_resp(wrap_soap(&format!(
                    "<rsp:CommandResponse><rsp:CommandId>{cid_b}</rsp:CommandId></rsp:CommandResponse>"
                ))),
                soap_ok_resp(wrap_soap(&bad_stream.replace("__CMD__", &cid_b))),
                soap_ok_resp(wrap_soap("<rsp:SignalResponse/>")),
                soap_ok_resp(wrap_soap("")),
            ];
            let mut sess_b = eng_bs.acquire(&appraisal, &cred)?;
            assert_eq!(
                eng_bs.execute_step(&mut sess_b, &step_input)?,
                ConnectorStepResult::ConnectionLost
            );
            assert!(sess_b.is_poisoned());
            assert!(
                eng_bs
                    .transport
                    .seen_envelopes
                    .iter()
                    .any(|e| e.contains("windows/shell/Signal"))
            );
            eng_bs.release(sess_b);
        }

        // 5. RunspacePool open Receive with non-stdout stream name fails closed and cleans up.
        let cfg_open_stderr = WinRmConnectorConfig::new(
            ep.clone(),
            krb.clone(),
            JeaEndpointPolicy::default_powershell(),
            4096,
            2,
            SecretBytes::from_array([0x65; 32]),
        )?;
        let mut eng_os = WinRmConnector::new(
            cfg_open_stderr,
            StubTransport::new(
                vec![
                    soap_ok_resp(wrap_soap(
                        "<rsp:Shell><rsp:ShellId>shell-stderr</rsp:ShellId></rsp:Shell>",
                    )),
                    soap_ok_resp(wrap_soap(
                        "<rsp:ReceiveResponse><rsp:Stream Name=\"stderr\">AA==</rsp:Stream></rsp:ReceiveResponse>",
                    )),
                    soap_ok_resp(wrap_soap("")),
                ],
                pin,
            ),
            StubAuth::new(),
        )?;
        assert!(eng_os.acquire(&appraisal, &cred).is_err());
        assert_eq!(eng_os.transport_adapter().close_calls, 1);

        // 6. Send failure (missing SendResponse) triggers Signal(terminate) and poisons session.
        let cfg_sf = WinRmConnectorConfig::new(
            ep.clone(),
            krb.clone(),
            JeaEndpointPolicy::default_powershell(),
            1024,
            4,
            SecretBytes::from_array([0x66; 32]),
        )?;
        let mut eng_sf =
            WinRmConnector::new(cfg_sf, StubTransport::new(Vec::new(), pin), StubAuth::new())?;
        let rpid_s = eng_sf.derive_guid(b"munio-psrp-rpid", 1, 0)?;
        let pid_s = eng_sf.derive_guid(b"munio-psrp-pid", 1, 3)?;
        let cid_s = format_dotnet_guid_upper(&pid_s);
        let open_s = encode_server_psrp_b64(
            2,
            &PsrpMessage::new(
                crate::psrp::PSRP_DESTINATION_CLIENT,
                crate::psrp::PSRP_MSG_RUNSPACEPOOL_STATE,
                rpid_s,
                [0u8; 16],
                String::from("<Obj><MS><I32 N=\"RunspaceState\">2</I32></MS></Obj>"),
            )?,
        )?;
        eng_sf.transport.responses = vec![
            soap_ok_resp(wrap_soap(
                "<rsp:Shell><rsp:ShellId>shell-sf</rsp:ShellId></rsp:Shell>",
            )),
            soap_ok_resp(wrap_soap(&format!(
                "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\">{cap}</rsp:Stream><rsp:Stream Name=\"stdout\">{open_s}</rsp:Stream></rsp:ReceiveResponse>"
            ))),
            soap_ok_resp(wrap_soap(&format!(
                "<rsp:CommandResponse><rsp:CommandId>{cid_s}</rsp:CommandId></rsp:CommandResponse>"
            ))),
            soap_ok_resp(wrap_soap("")), // Invalid SendResponse (missing <rsp:SendResponse/>)
            soap_ok_resp(wrap_soap("<rsp:SignalResponse/>")),
            soap_ok_resp(wrap_soap("")),
        ];
        let mut sess_s = eng_sf.acquire(&appraisal, &cred)?;
        assert_eq!(
            eng_sf.execute_step(&mut sess_s, &step_input)?,
            ConnectorStepResult::ConnectionLost
        );
        assert!(sess_s.is_poisoned());
        assert!(
            eng_sf
                .transport
                .seen_envelopes
                .iter()
                .any(|e| e.contains("windows/shell/Signal"))
        );
        eng_sf.release(sess_s);

        // 7. session_counter overflow in acquire closes connection before returning Err.
        let cfg_ov = WinRmConnectorConfig::new(
            ep,
            krb,
            JeaEndpointPolicy::default_powershell(),
            4096,
            2,
            SecretBytes::from_array([0x67; 32]),
        )?;
        let mut eng_ov =
            WinRmConnector::new(cfg_ov, StubTransport::new(Vec::new(), pin), StubAuth::new())?;
        eng_ov.session_counter = u64::MAX;
        assert!(eng_ov.acquire(&appraisal, &cred).is_err());
        assert_eq!(eng_ov.transport_adapter().close_calls, 1);
        Ok(())
    }

    #[test]
    fn command_dispatch_failures_poison_terminate_retire_and_block_retries()
    -> Result<(), Box<dyn std::error::Error>> {
        let ep = WinRmEndpoint::parse("win01.corp.example:5986")?;
        let pin = test_server_cert_pin()?;
        let (appraisal, cred, plan_digest) =
            make_appraisal_and_cred_for_step(pin, "step-cmd-failure")?;
        let krb = WinRmAuthMechanism::KerberosSpnego(KerberosSpnegoConfig {
            service_principal: String::from("HTTP/win01.corp.example"),
            realm: String::from("CORP.EXAMPLE"),
            require_channel_binding: true,
            require_mutual_auth: true,
        });
        let step_input = AgentlessStepInput {
            target_id: String::from("target-win-01"),
            step_id: String::from("step-cmd-failure"),
            impact_class: ImpactClass::Observe,
            plan_digest,
            sealed_refs: None,
        };
        let cap = encode_server_psrp_b64(
            1,
            &PsrpMessage::new(
                crate::psrp::PSRP_DESTINATION_CLIENT,
                crate::psrp::PSRP_MSG_SESSION_CAPABILITY,
                [0u8; 16],
                [0u8; 16],
                String::from("<Obj><MS><Version N=\"protocolversion\">2.3</Version></MS></Obj>"),
            )?,
        )?;
        type TestConnector = WinRmConnector<StubTransport, StubAuth>;
        let make_eng =
            |seed_byte: u8| -> Result<(TestConnector, String, String), Box<dyn std::error::Error>> {
                let cfg = WinRmConnectorConfig::new(
                    ep.clone(),
                    krb.clone(),
                    JeaEndpointPolicy::default_powershell(),
                    4096,
                    4,
                    SecretBytes::from_array([seed_byte; 32]),
                )?;
                let eng =
                    WinRmConnector::new(cfg, StubTransport::new(Vec::new(), pin), StubAuth::new())?;
                let rpid = eng.derive_guid(b"munio-psrp-rpid", 1, 0)?;
                let pid = eng.derive_guid(b"munio-psrp-pid", 1, 3)?;
                let open = encode_server_psrp_b64(
                    2,
                    &PsrpMessage::new(
                        crate::psrp::PSRP_DESTINATION_CLIENT,
                        crate::psrp::PSRP_MSG_RUNSPACEPOOL_STATE,
                        rpid,
                        [0u8; 16],
                        String::from("<Obj><MS><I32 N=\"RunspaceState\">2</I32></MS></Obj>"),
                    )?,
                )?;
                Ok((eng, open, format_dotnet_guid_upper(&pid)))
            };

        // 1. Transport ConnectionLost on Command dispatch -> returns ConnectionLost, poisons and
        //    closes once WITHOUT issuing Signal/Delete on dead socket, retry sends zero envelopes.
        let (mut eng_cl, open_cl, _cid_cl) = make_eng(0x71)?;
        eng_cl.transport.responses = vec![
            soap_ok_resp(wrap_soap(
                "<rsp:Shell><rsp:ShellId>shell-cl</rsp:ShellId></rsp:Shell>",
            )),
            soap_ok_resp(wrap_soap(&format!(
                "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\">{cap}</rsp:Stream><rsp:Stream Name=\"stdout\">{open_cl}</rsp:Stream></rsp:ReceiveResponse>"
            ))),
        ];
        eng_cl.transport.fail_connection_lost_at = Some(3);
        let mut sess_cl = eng_cl.acquire(&appraisal, &cred)?;
        assert_eq!(
            eng_cl.execute_step(&mut sess_cl, &step_input)?,
            ConnectorStepResult::ConnectionLost
        );
        assert!(sess_cl.is_poisoned());
        assert_eq!(sess_cl.pool_state(), RunspacePoolState::Closed);
        assert_eq!(eng_cl.transport_adapter().close_calls, 1);
        assert!(
            !eng_cl
                .transport
                .seen_envelopes
                .iter()
                .any(|e| e.contains("windows/shell/Signal") || e.contains("transfer/Delete"))
        );
        let cl_before_retry = eng_cl.transport.seen_envelopes.len();
        assert!(eng_cl.execute_step(&mut sess_cl, &step_input).is_err());
        assert_eq!(eng_cl.transport.seen_envelopes.len(), cl_before_retry);
        assert!(matches!(
            eng_cl.send_session_soap_checked(
                &mut sess_cl,
                None,
                b"<s/>",
                "uuid:closed",
                Instant::now() + Duration::from_secs(5),
            ),
            Err(WinRmError::ConnectionLost(_))
        ));
        eng_cl.release(sess_cl);
        assert_eq!(eng_cl.transport_adapter().close_calls, 1);

        // 2. HTTP 500 SOAP Fault on Command dispatch -> returns ConnectionLost (uncertain
        //    post-dispatch outcome), Signal(requested cmd_id) + Delete + close once + poisoned +
        //    retry sends zero envelopes.
        let (mut eng_http, open_http, cid_http) = make_eng(0x72)?;
        let cmd_fault_body = wrap_soap(
            "<s:Fault><s:Code><s:Value>s:Receiver</s:Value><s:Subcode><s:Value>w:InternalError</s:Value></s:Subcode></s:Code>\
            <s:Reason><s:Text>transient fault</s:Text></s:Reason></s:Fault>",
        );
        let cmd_fault = http_raw_resp(
            500,
            None,
            Some("application/soap+xml;charset=UTF-8"),
            cmd_fault_body.as_bytes(),
        );
        eng_http.transport.responses = vec![
            soap_ok_resp(wrap_soap(
                "<rsp:Shell><rsp:ShellId>shell-http500</rsp:ShellId></rsp:Shell>",
            )),
            soap_ok_resp(wrap_soap(&format!(
                "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\">{cap}</rsp:Stream><rsp:Stream Name=\"stdout\">{open_http}</rsp:Stream></rsp:ReceiveResponse>"
            ))),
            cmd_fault,
            soap_ok_resp(wrap_soap("<rsp:SignalResponse/>")),
            soap_ok_resp(wrap_soap("")),
        ];
        let mut sess_http = eng_http.acquire(&appraisal, &cred)?;
        assert_eq!(
            eng_http.execute_step(&mut sess_http, &step_input)?,
            ConnectorStepResult::ConnectionLost
        );
        assert!(sess_http.is_poisoned());
        assert_eq!(sess_http.pool_state(), RunspacePoolState::Closed);
        assert!(
            eng_http
                .transport
                .seen_envelopes
                .iter()
                .any(|e| { e.contains("windows/shell/Signal") && e.contains(&cid_http) })
        );
        assert!(
            eng_http
                .transport
                .seen_envelopes
                .iter()
                .any(|e| e.contains("transfer/Delete"))
        );
        assert_eq!(eng_http.transport_adapter().close_calls, 1);
        let http_before_retry = eng_http.transport.seen_envelopes.len();
        assert!(eng_http.execute_step(&mut sess_http, &step_input).is_err());
        assert_eq!(eng_http.transport.seen_envelopes.len(), http_before_retry);
        eng_http.release(sess_http);
        assert_eq!(eng_http.transport_adapter().close_calls, 1);

        // 3. Invalid CommandResponse XML -> returns ConnectionLost + Signal(requested cmd_id) +
        //    Delete + close once + poisoned + retry sends zero envelopes.
        let (mut eng_bad, open_bad, cid_bad) = make_eng(0x73)?;
        eng_bad.transport.responses = vec![
            soap_ok_resp(wrap_soap(
                "<rsp:Shell><rsp:ShellId>shell-bad-cmd-resp</rsp:ShellId></rsp:Shell>",
            )),
            soap_ok_resp(wrap_soap(&format!(
                "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\">{cap}</rsp:Stream><rsp:Stream Name=\"stdout\">{open_bad}</rsp:Stream></rsp:ReceiveResponse>"
            ))),
            soap_ok_resp(wrap_soap("<rsp:UnexpectedNotCommandResponse/>")),
            soap_ok_resp(wrap_soap("<rsp:SignalResponse/>")),
            soap_ok_resp(wrap_soap("")),
        ];
        let mut sess_bad = eng_bad.acquire(&appraisal, &cred)?;
        assert_eq!(
            eng_bad.execute_step(&mut sess_bad, &step_input)?,
            ConnectorStepResult::ConnectionLost
        );
        assert!(sess_bad.is_poisoned());
        assert_eq!(sess_bad.pool_state(), RunspacePoolState::Closed);
        assert!(
            eng_bad
                .transport
                .seen_envelopes
                .iter()
                .any(|e| { e.contains("windows/shell/Signal") && e.contains(&cid_bad) })
        );
        assert!(
            eng_bad
                .transport
                .seen_envelopes
                .iter()
                .any(|e| e.contains("transfer/Delete"))
        );
        assert_eq!(eng_bad.transport_adapter().close_calls, 1);
        let bad_before_retry = eng_bad.transport.seen_envelopes.len();
        assert!(eng_bad.execute_step(&mut sess_bad, &step_input).is_err());
        assert_eq!(eng_bad.transport.seen_envelopes.len(), bad_before_retry);
        eng_bad.release(sess_bad);
        assert_eq!(eng_bad.transport_adapter().close_calls, 1);

        // 4. Transport ConnectionLost during active Receive -> returns ConnectionLost, poisons
        //    and closes once WITHOUT issuing Signal/Delete on dead socket.
        let (mut eng_rcl, open_rcl, cid_rcl) = make_eng(0x74)?;
        eng_rcl.transport.responses = vec![
            soap_ok_resp(wrap_soap(
                "<rsp:Shell><rsp:ShellId>shell-rcl</rsp:ShellId></rsp:Shell>",
            )),
            soap_ok_resp(wrap_soap(&format!(
                "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\">{cap}</rsp:Stream><rsp:Stream Name=\"stdout\">{open_rcl}</rsp:Stream></rsp:ReceiveResponse>"
            ))),
            soap_ok_resp(wrap_soap(&format!(
                "<rsp:CommandResponse><rsp:CommandId>{cid_rcl}</rsp:CommandId></rsp:CommandResponse>"
            ))),
        ];
        eng_rcl.transport.fail_connection_lost_at = Some(4);
        let mut sess_rcl = eng_rcl.acquire(&appraisal, &cred)?;
        assert_eq!(
            eng_rcl.execute_step(&mut sess_rcl, &step_input)?,
            ConnectorStepResult::ConnectionLost
        );
        assert!(sess_rcl.is_poisoned());
        assert_eq!(sess_rcl.pool_state(), RunspacePoolState::Closed);
        assert_eq!(eng_rcl.transport_adapter().close_calls, 1);
        assert!(
            !eng_rcl
                .transport
                .seen_envelopes
                .iter()
                .any(|e| e.contains("windows/shell/Signal") || e.contains("transfer/Delete"))
        );
        eng_rcl.release(sess_rcl);
        assert_eq!(eng_rcl.transport_adapter().close_calls, 1);
        Ok(())
    }

    #[test]
    fn interleaved_two_session_lifecycle_isolates_identifier_namespaces()
    -> Result<(), Box<dyn std::error::Error>> {
        let ep = WinRmEndpoint::parse("win01.corp.example:5986")?;
        let pin = test_server_cert_pin()?;
        let (appraisal, cred, plan_digest) =
            make_appraisal_and_cred_for_step(pin, "step-interleaved")?;
        let krb = WinRmAuthMechanism::KerberosSpnego(KerberosSpnegoConfig {
            service_principal: String::from("HTTP/win01.corp.example"),
            realm: String::from("CORP.EXAMPLE"),
            require_channel_binding: true,
            require_mutual_auth: true,
        });
        let step_input = AgentlessStepInput {
            target_id: String::from("target-win-01"),
            step_id: String::from("step-interleaved"),
            impact_class: ImpactClass::Observe,
            plan_digest,
            sealed_refs: None,
        };
        let cfg = WinRmConnectorConfig::new(
            ep,
            krb,
            JeaEndpointPolicy::default_powershell(),
            4096,
            4,
            SecretBytes::from_array([0x7A; 32]),
        )?;
        let mut eng =
            WinRmConnector::new(cfg, StubTransport::new(Vec::new(), pin), StubAuth::new())?;

        let rpid_1 = eng.derive_guid(b"munio-psrp-rpid", 1, 0)?;
        let rpid_2 = eng.derive_guid(b"munio-psrp-rpid", 2, 0)?;
        let pid_1 = eng.derive_guid(b"munio-psrp-pid", 1, 3)?;
        let pid_2 = eng.derive_guid(b"munio-psrp-pid", 2, 3)?;
        let nonce_1 = eng.derive_invocation_nonce(1, 3)?;
        let nonce_2 = eng.derive_invocation_nonce(2, 3)?;
        let cid_1 = format_dotnet_guid_upper(&pid_1);
        let cid_2 = format_dotnet_guid_upper(&pid_2);
        let expected_cmd_mid_1 = format_message_id(&eng.derive_guid(b"munio-wsman-mid", 1, 4)?);
        let expected_cmd_mid_2 = format_message_id(&eng.derive_guid(b"munio-wsman-mid", 2, 4)?);
        let expected_del_mid_1 = format_message_id(&eng.derive_guid(b"munio-wsman-del", 1, 7)?);
        let expected_del_mid_2 = format_message_id(&eng.derive_guid(b"munio-wsman-del", 2, 7)?);

        let cap = encode_server_psrp_b64(
            1,
            &PsrpMessage::new(
                crate::psrp::PSRP_DESTINATION_CLIENT,
                crate::psrp::PSRP_MSG_SESSION_CAPABILITY,
                [0u8; 16],
                [0u8; 16],
                String::from("<Obj><MS><Version N=\"protocolversion\">2.3</Version></MS></Obj>"),
            )?,
        )?;
        let open_1 = encode_server_psrp_b64(
            2,
            &PsrpMessage::new(
                crate::psrp::PSRP_DESTINATION_CLIENT,
                crate::psrp::PSRP_MSG_RUNSPACEPOOL_STATE,
                rpid_1,
                [0u8; 16],
                String::from("<Obj><MS><I32 N=\"RunspaceState\">2</I32></MS></Obj>"),
            )?,
        )?;
        let open_2 = encode_server_psrp_b64(
            2,
            &PsrpMessage::new(
                crate::psrp::PSRP_DESTINATION_CLIENT,
                crate::psrp::PSRP_MSG_RUNSPACEPOOL_STATE,
                rpid_2,
                [0u8; 16],
                String::from("<Obj><MS><I32 N=\"RunspaceState\">2</I32></MS></Obj>"),
            )?,
        )?;
        let json_1 = bound_json(
            "Munio-InvokeTypedStep",
            "target-win-01",
            "step-interleaved",
            &plan_digest.to_hex(),
            &nonce_1,
            &[("status", JsonValue::String(String::from("failed")))],
        )?;
        let out_1 = encode_server_psrp_b64(
            3,
            &PsrpMessage::new(
                crate::psrp::PSRP_DESTINATION_CLIENT,
                crate::psrp::PSRP_MSG_PIPELINE_OUTPUT,
                rpid_1,
                pid_1,
                format!("<S>{}</S>", escape_xml_text(&json_1)?),
            )?,
        )?;
        let done_1 = encode_server_psrp_b64(
            4,
            &PsrpMessage::new(
                crate::psrp::PSRP_DESTINATION_CLIENT,
                crate::psrp::PSRP_MSG_PIPELINE_STATE,
                rpid_1,
                pid_1,
                String::from("<Obj><MS><I32 N=\"PipelineState\">4</I32></MS></Obj>"),
            )?,
        )?;
        let json_2 = bound_json(
            "Munio-InvokeTypedStep",
            "target-win-01",
            "step-interleaved",
            &plan_digest.to_hex(),
            &nonce_2,
            &[("status", JsonValue::String(String::from("failed")))],
        )?;
        let out_2 = encode_server_psrp_b64(
            3,
            &PsrpMessage::new(
                crate::psrp::PSRP_DESTINATION_CLIENT,
                crate::psrp::PSRP_MSG_PIPELINE_OUTPUT,
                rpid_2,
                pid_2,
                format!("<S>{}</S>", escape_xml_text(&json_2)?),
            )?,
        )?;
        let done_2 = encode_server_psrp_b64(
            4,
            &PsrpMessage::new(
                crate::psrp::PSRP_DESTINATION_CLIENT,
                crate::psrp::PSRP_MSG_PIPELINE_STATE,
                rpid_2,
                pid_2,
                String::from("<Obj><MS><I32 N=\"PipelineState\">4</I32></MS></Obj>"),
            )?,
        )?;

        eng.transport.responses = vec![
            // Acquire sess_1 (session_id = 1)
            soap_ok_resp(wrap_soap(
                "<rsp:Shell><rsp:ShellId>shell-s1</rsp:ShellId></rsp:Shell>",
            )),
            soap_ok_resp(wrap_soap(&format!(
                "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\">{cap}</rsp:Stream><rsp:Stream Name=\"stdout\">{open_1}</rsp:Stream></rsp:ReceiveResponse>"
            ))),
            // Acquire sess_2 (session_id = 2) BEFORE running pipeline on sess_1!
            soap_ok_resp(wrap_soap(
                "<rsp:Shell><rsp:ShellId>shell-s2</rsp:ShellId></rsp:Shell>",
            )),
            soap_ok_resp(wrap_soap(&format!(
                "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\">{cap}</rsp:Stream><rsp:Stream Name=\"stdout\">{open_2}</rsp:Stream></rsp:ReceiveResponse>"
            ))),
            // Execute pipeline on sess_1 (must STILL use session_id = 1!)
            soap_ok_resp(wrap_soap(&format!(
                "<rsp:CommandResponse><rsp:CommandId>{cid_1}</rsp:CommandId></rsp:CommandResponse>"
            ))),
            soap_ok_resp(wrap_soap(&format!(
                "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\" CommandId=\"{cid_1}\">{out_1}</rsp:Stream><rsp:Stream Name=\"stdout\" CommandId=\"{cid_1}\">{done_1}</rsp:Stream></rsp:ReceiveResponse>"
            ))),
            soap_ok_resp(wrap_soap("<rsp:SignalResponse/>")),
            // Execute pipeline on sess_2 (must use session_id = 2!)
            soap_ok_resp(wrap_soap(&format!(
                "<rsp:CommandResponse><rsp:CommandId>{cid_2}</rsp:CommandId></rsp:CommandResponse>"
            ))),
            soap_ok_resp(wrap_soap(&format!(
                "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\" CommandId=\"{cid_2}\">{out_2}</rsp:Stream><rsp:Stream Name=\"stdout\" CommandId=\"{cid_2}\">{done_2}</rsp:Stream></rsp:ReceiveResponse>"
            ))),
            soap_ok_resp(wrap_soap("<rsp:SignalResponse/>")),
            // Release sess_1 then sess_2
            soap_ok_resp(wrap_soap("")),
            soap_ok_resp(wrap_soap("")),
        ];

        let mut sess_1 = eng.acquire(&appraisal, &cred)?;
        let mut sess_2 = eng.acquire(&appraisal, &cred)?;
        assert_eq!(
            eng.execute_step(&mut sess_1, &step_input)?,
            ConnectorStepResult::Failed
        );
        assert_eq!(
            eng.execute_step(&mut sess_2, &step_input)?,
            ConnectorStepResult::Failed
        );
        eng.release(sess_1);
        eng.release(sess_2);

        // Verify sess_1's Command and Delete MessageIDs remained anchored to session_id = 1,
        // and sess_2's remained anchored to session_id = 2, with zero collisions across all 12 IDs.
        assert_eq!(eng.transport.seen_message_ids[4], expected_cmd_mid_1);
        assert_eq!(eng.transport.seen_message_ids[7], expected_cmd_mid_2);
        assert_eq!(eng.transport.seen_message_ids[10], expected_del_mid_1);
        assert_eq!(eng.transport.seen_message_ids[11], expected_del_mid_2);
        let unique: std::collections::BTreeSet<&String> =
            eng.transport.seen_message_ids.iter().collect();
        assert_eq!(unique.len(), eng.transport.seen_message_ids.len());
        Ok(())
    }

    #[test]
    fn uncorrelated_receive_operation_timeout_fault_fails_closed()
    -> Result<(), Box<dyn std::error::Error>> {
        let ep = WinRmEndpoint::parse("win01.corp.example:5986")?;
        let pin = test_server_cert_pin()?;
        let (appraisal, cred, plan_digest) =
            make_appraisal_and_cred_for_step(pin, "step-fault-corr")?;
        let krb = WinRmAuthMechanism::KerberosSpnego(KerberosSpnegoConfig {
            service_principal: String::from("HTTP/win01.corp.example"),
            realm: String::from("CORP.EXAMPLE"),
            require_channel_binding: true,
            require_mutual_auth: true,
        });
        let step_input = AgentlessStepInput {
            target_id: String::from("target-win-01"),
            step_id: String::from("step-fault-corr"),
            impact_class: ImpactClass::Observe,
            plan_digest,
            sealed_refs: None,
        };
        let cap = encode_server_psrp_b64(
            1,
            &PsrpMessage::new(
                crate::psrp::PSRP_DESTINATION_CLIENT,
                crate::psrp::PSRP_MSG_SESSION_CAPABILITY,
                [0u8; 16],
                [0u8; 16],
                String::from("<Obj><MS><Version N=\"protocolversion\">2.3</Version></MS></Obj>"),
            )?,
        )?;
        let missing_relates_body = format!(
            "<s:Envelope xmlns:s=\"{SOAP_NS}\" xmlns:a=\"{WSA_NS}\" xmlns:f=\"{FAULT_NS}\">\
            <s:Header/><s:Body><s:Fault>\
            <s:Code><s:Value>s:Receiver</s:Value><s:Subcode><s:Value>w:TimedOut</s:Value></s:Subcode></s:Code>\
            <s:Reason><s:Text>Timed out.</s:Text></s:Reason>\
            <s:Detail><f:WSManFault Code=\"{WSMAN_FAULT_CODE_OPERATION_TIMEDOUT}\"/></s:Detail>\
            </s:Fault></s:Body></s:Envelope>"
        );
        let missing_relates_timeout = http_raw_resp(
            500,
            None,
            Some("application/soap+xml;charset=UTF-8"),
            missing_relates_body.as_bytes(),
        );
        let mismatched_relates_body = format!(
            "<s:Envelope xmlns:s=\"{SOAP_NS}\" xmlns:a=\"{WSA_NS}\" xmlns:f=\"{FAULT_NS}\">\
            <s:Header><a:RelatesTo>uuid:00000000-0000-0000-0000-000000000000</a:RelatesTo></s:Header>\
            <s:Body><s:Fault>\
            <s:Code><s:Value>s:Receiver</s:Value><s:Subcode><s:Value>w:TimedOut</s:Value></s:Subcode></s:Code>\
            <s:Reason><s:Text>Timed out.</s:Text></s:Reason>\
            <s:Detail><f:WSManFault Code=\"{WSMAN_FAULT_CODE_OPERATION_TIMEDOUT}\"/></s:Detail>\
            </s:Fault></s:Body></s:Envelope>"
        );
        let mismatched_relates_timeout = http_raw_resp(
            500,
            None,
            Some("application/soap+xml;charset=UTF-8"),
            mismatched_relates_body.as_bytes(),
        );

        // Both missing and mismatched RelatesTo on OperationTimeout MUST fail closed in both
        // RunspacePool open Receive and active pipeline Receive (never treated as idle poll).
        for (idx, bad_fault) in [missing_relates_timeout, mismatched_relates_timeout]
            .into_iter()
            .enumerate()
        {
            let seed_byte = u8::try_from(0x80 + idx).unwrap_or(0x80);
            // 1. RunspacePool open Receive rejects uncorrelated OperationTimeout immediately.
            let cfg_open = WinRmConnectorConfig::new(
                ep.clone(),
                krb.clone(),
                JeaEndpointPolicy::default_powershell(),
                4096,
                4,
                SecretBytes::from_array([seed_byte; 32]),
            )?;
            let mut eng_open = WinRmConnector::new(
                cfg_open,
                StubTransport::new(
                    vec![
                        soap_ok_resp(wrap_soap(
                            "<rsp:Shell><rsp:ShellId>shell-uncorr-open</rsp:ShellId></rsp:Shell>",
                        )),
                        bad_fault.clone(),
                    ],
                    pin,
                ),
                StubAuth::new(),
            )?;
            assert!(eng_open.acquire(&appraisal, &cred).is_err());
            assert_eq!(eng_open.transport_adapter().close_calls, 1);

            // 2. Active pipeline Receive rejects uncorrelated OperationTimeout, returns
            //    ConnectionLost (uncertain post-dispatch outcome), retires and closes without
            //    reusing the desynchronized connection, and poisons the session.
            let cfg_pipe = WinRmConnectorConfig::new(
                ep.clone(),
                krb.clone(),
                JeaEndpointPolicy::default_powershell(),
                4096,
                4,
                SecretBytes::from_array([seed_byte + 0x10; 32]),
            )?;
            let mut eng_pipe = WinRmConnector::new(
                cfg_pipe,
                StubTransport::new(Vec::new(), pin),
                StubAuth::new(),
            )?;
            let rpid = eng_pipe.derive_guid(b"munio-psrp-rpid", 1, 0)?;
            let pid = eng_pipe.derive_guid(b"munio-psrp-pid", 1, 3)?;
            let cid = format_dotnet_guid_upper(&pid);
            let open = encode_server_psrp_b64(
                2,
                &PsrpMessage::new(
                    crate::psrp::PSRP_DESTINATION_CLIENT,
                    crate::psrp::PSRP_MSG_RUNSPACEPOOL_STATE,
                    rpid,
                    [0u8; 16],
                    String::from("<Obj><MS><I32 N=\"RunspaceState\">2</I32></MS></Obj>"),
                )?,
            )?;
            eng_pipe.transport.responses = vec![
                soap_ok_resp(wrap_soap(
                    "<rsp:Shell><rsp:ShellId>shell-uncorr-pipe</rsp:ShellId></rsp:Shell>",
                )),
                soap_ok_resp(wrap_soap(&format!(
                    "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\">{cap}</rsp:Stream><rsp:Stream Name=\"stdout\">{open}</rsp:Stream></rsp:ReceiveResponse>"
                ))),
                soap_ok_resp(wrap_soap(&format!(
                    "<rsp:CommandResponse><rsp:CommandId>{cid}</rsp:CommandId></rsp:CommandResponse>"
                ))),
                bad_fault,
            ];
            let mut sess = eng_pipe.acquire(&appraisal, &cred)?;
            assert_eq!(
                eng_pipe.execute_step(&mut sess, &step_input)?,
                ConnectorStepResult::ConnectionLost
            );
            assert!(sess.is_poisoned());
            assert_eq!(eng_pipe.transport_adapter().close_calls, 1);
            assert!(
                !eng_pipe
                    .transport
                    .seen_envelopes
                    .iter()
                    .any(|e| e.contains("windows/shell/Signal") || e.contains("transfer/Delete"))
            );
            eng_pipe.release(sess);
            assert_eq!(eng_pipe.transport_adapter().close_calls, 1);
        }
        Ok(())
    }

    #[test]
    fn spnego_neg_state_framing_fault_and_shell_command_id_hardening()
    -> Result<(), Box<dyn std::error::Error>> {
        let ep = WinRmEndpoint::parse("win01.corp.example:5986")?;
        let pin = test_server_cert_pin()?;
        let (appraisal, cred, plan_digest) = make_appraisal_and_cred_for_step(pin, "step-framing")?;
        let krb = WinRmAuthMechanism::KerberosSpnego(KerberosSpnegoConfig {
            service_principal: String::from("HTTP/win01.corp.example"),
            realm: String::from("CORP.EXAMPLE"),
            require_channel_binding: true,
            require_mutual_auth: true,
        });
        let make_cfg = |seed: u8| -> Result<WinRmConnectorConfig, WinRmError> {
            WinRmConnectorConfig::new(
                ep.clone(),
                krb.clone(),
                JeaEndpointPolicy::default_powershell(),
                4096,
                4,
                SecretBytes::from_array([seed; 32]),
            )
        };

        // 1. Repeated bare `401 Negotiate` after auth already started fails closed.
        let mut eng_bare = WinRmConnector::new(
            make_cfg(0x91)?,
            StubTransport::new(vec![http_raw_resp(401, Some("Negotiate"), None, &[])], pin),
            StubAuth::new(),
        )?;
        assert!(matches!(
            eng_bare.acquire(&appraisal, &cred),
            Err(ExecutionError::AuthDenied(_))
        ));

        // 2. HTTP 401 with SPNEGO Reject or AcceptCompleted fails closed.
        for bad_401 in [VALID_SERVER_SPNEGO_REJECT, VALID_SERVER_SPNEGO_COMPLETE] {
            let mut eng = WinRmConnector::new(
                make_cfg(0x92)?,
                StubTransport::new(vec![http_raw_resp(401, Some(bad_401), None, &[])], pin),
                StubAuth::new(),
            )?;
            assert!(matches!(
                eng.acquire(&appraisal, &cred),
                Err(ExecutionError::AuthDenied(_))
            ));
        }

        // 3. HTTP 200 mutual auth with SPNEGO AcceptIncomplete, RequestMic, or Reject fails closed.
        let ok_body = wrap_soap("<rsp:Shell><rsp:ShellId>shell-neg</rsp:ShellId></rsp:Shell>");
        for bad_200 in [
            VALID_SERVER_SPNEGO_CONTINUE,
            VALID_SERVER_SPNEGO_REQUEST_MIC,
            VALID_SERVER_SPNEGO_REJECT,
        ] {
            let mut eng = WinRmConnector::new(
                make_cfg(0x93)?,
                StubTransport::new(
                    vec![http_raw_resp(
                        200,
                        Some(bad_200),
                        Some("application/soap+xml;charset=UTF-8"),
                        ok_body.as_bytes(),
                    )],
                    pin,
                ),
                StubAuth::new(),
            )?;
            assert!(matches!(
                eng.acquire(&appraisal, &cred),
                Err(ExecutionError::AuthDenied(_))
            ));
        }

        // 4. Malformed HTTP/1.1 raw framing mid-pipeline returns ConnectionLost, skips Signal and
        //    Delete on the desynchronized connection, closes once, and poisons the session.
        let mut eng_frame = WinRmConnector::new(
            make_cfg(0x94)?,
            StubTransport::new(Vec::new(), pin),
            StubAuth::new(),
        )?;
        let rpid = eng_frame.derive_guid(b"munio-psrp-rpid", 1, 0)?;
        let pid = eng_frame.derive_guid(b"munio-psrp-pid", 1, 3)?;
        let cid = format_dotnet_guid_upper(&pid);
        let cap = encode_server_psrp_b64(
            1,
            &PsrpMessage::new(
                crate::psrp::PSRP_DESTINATION_CLIENT,
                crate::psrp::PSRP_MSG_SESSION_CAPABILITY,
                [0u8; 16],
                [0u8; 16],
                String::from("<Obj><MS><Version N=\"protocolversion\">2.3</Version></MS></Obj>"),
            )?,
        )?;
        let open = encode_server_psrp_b64(
            2,
            &PsrpMessage::new(
                crate::psrp::PSRP_DESTINATION_CLIENT,
                crate::psrp::PSRP_MSG_RUNSPACEPOOL_STATE,
                rpid,
                [0u8; 16],
                String::from("<Obj><MS><I32 N=\"RunspaceState\">2</I32></MS></Obj>"),
            )?,
        )?;
        eng_frame.transport.responses = vec![
            soap_ok_resp(wrap_soap(
                "<rsp:Shell><rsp:ShellId>shell-frame</rsp:ShellId></rsp:Shell>",
            )),
            soap_ok_resp(wrap_soap(&format!(
                "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\">{cap}</rsp:Stream><rsp:Stream Name=\"stdout\">{open}</rsp:Stream></rsp:ReceiveResponse>"
            ))),
            soap_ok_resp(wrap_soap(&format!(
                "<rsp:CommandResponse><rsp:CommandId>{cid}</rsp:CommandId></rsp:CommandResponse>"
            ))),
            b"NOT-HTTP-1.1 GARBAGE\r\n\r\n".to_vec(),
        ];
        let step_input = AgentlessStepInput {
            target_id: String::from("target-win-01"),
            step_id: String::from("step-framing"),
            impact_class: ImpactClass::Observe,
            plan_digest,
            sealed_refs: None,
        };
        let mut sess_f = eng_frame.acquire(&appraisal, &cred)?;
        assert_eq!(
            eng_frame.execute_step(&mut sess_f, &step_input)?,
            ConnectorStepResult::ConnectionLost
        );
        assert!(sess_f.is_poisoned());
        assert_eq!(eng_frame.transport_adapter().close_calls, 1);
        assert!(
            !eng_frame
                .transport
                .seen_envelopes
                .iter()
                .any(|e| e.contains("windows/shell/Signal") || e.contains("transfer/Delete"))
        );
        eng_frame.release(sess_f);
        assert_eq!(eng_frame.transport_adapter().close_calls, 1);

        // 5. Shell-level ReceiveResponse stream carrying a CommandId attribute during acquire
        //    fails closed, sends Delete, and closes the connection.
        let mut eng_shell_cid = WinRmConnector::new(
            make_cfg(0x95)?,
            StubTransport::new(
                vec![
                    soap_ok_resp(wrap_soap(
                        "<rsp:Shell><rsp:ShellId>shell-cid-attr</rsp:ShellId></rsp:Shell>",
                    )),
                    soap_ok_resp(wrap_soap(&format!(
                        "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\" CommandId=\"UNEXPECTED-CID\">{cap}</rsp:Stream></rsp:ReceiveResponse>"
                    ))),
                    soap_ok_resp(wrap_soap("")),
                ],
                pin,
            ),
            StubAuth::new(),
        )?;
        assert!(matches!(
            eng_shell_cid.acquire(&appraisal, &cred),
            Err(ExecutionError::Connector(_))
        ));
        assert!(
            eng_shell_cid
                .transport
                .seen_envelopes
                .iter()
                .any(|e| e.contains("transfer/Delete"))
        );
        assert_eq!(eng_shell_cid.transport_adapter().close_calls, 1);

        // 6. Client-initiator NegTokenInit, Kerberos AP-REQ, and first-reply NegTokenResp without
        //    negState are rejected on HTTP 401 and HTTP 200; subsequent-reply NegTokenResp without
        //    negState (after an earlier HTTP 401 AcceptIncomplete) succeeds on HTTP 200; and
        //    direct Kerberos AP-REP is rejected on HTTP 401 but succeeds on HTTP 200.
        let neg_init_hdr = "Negotiate YBsGBisGAQUFAqARMA+gDTALBgkqhkiG9xIBAgI=";
        let krb_ap_req_hdr = format!(
            "Negotiate {}",
            crate::wsman::encode_base64_strict(&[
                0x60, 16, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x12, 0x01, 0x02, 0x02, 0x01,
                0x00, 0x6E, 0x01, 0x00,
            ])
        );
        let krb_ap_rep_hdr = format!(
            "Negotiate {}",
            crate::wsman::encode_base64_strict(&[
                0x60, 16, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x12, 0x01, 0x02, 0x02, 0x02,
                0x00, 0x6F, 0x01, 0x00,
            ])
        );
        let resp_no_state_hdr = format!(
            "Negotiate {}",
            crate::wsman::encode_base64_strict(&[
                0xA1, 24, 0x30, 22, 0xA2, 20, 0x04, 18, 0x60, 16, 0x06, 0x09, 0x2A, 0x86, 0x48,
                0x86, 0xF7, 0x12, 0x01, 0x02, 0x02, 0x02, 0x00, 0x6F, 0x01, 0x00,
            ])
        );
        for bad_first_401 in [
            neg_init_hdr,
            krb_ap_req_hdr.as_str(),
            krb_ap_rep_hdr.as_str(),
            resp_no_state_hdr.as_str(),
        ] {
            let mut eng = WinRmConnector::new(
                make_cfg(0x96)?,
                StubTransport::new(
                    vec![http_raw_resp(401, Some(bad_first_401), None, &[])],
                    pin,
                ),
                StubAuth::new(),
            )?;
            assert!(matches!(
                eng.acquire(&appraisal, &cred),
                Err(ExecutionError::AuthDenied(_))
            ));
        }
        for bad_first_200 in [
            neg_init_hdr,
            krb_ap_req_hdr.as_str(),
            resp_no_state_hdr.as_str(),
        ] {
            let mut eng = WinRmConnector::new(
                make_cfg(0x97)?,
                StubTransport::new(
                    vec![http_raw_resp(
                        200,
                        Some(bad_first_200),
                        Some("application/soap+xml;charset=UTF-8"),
                        ok_body.as_bytes(),
                    )],
                    pin,
                ),
                StubAuth::new(),
            )?;
            assert!(matches!(
                eng.acquire(&appraisal, &cred),
                Err(ExecutionError::AuthDenied(_))
            ));
        }
        // Subsequent-reply omitted negState on HTTP 200 after an earlier HTTP 401 continuation
        // token succeeds cleanly per RFC 4178 §4.2.2.
        let mut eng_subsequent = WinRmConnector::new(
            make_cfg(0x98)?,
            StubTransport::new(Vec::new(), pin),
            StubAuth::new(),
        )?;
        let rpid_sub = eng_subsequent.derive_guid(b"munio-psrp-rpid", 1, 0)?;
        let open_sub = encode_server_psrp_b64(
            2,
            &PsrpMessage::new(
                crate::psrp::PSRP_DESTINATION_CLIENT,
                crate::psrp::PSRP_MSG_RUNSPACEPOOL_STATE,
                rpid_sub,
                [0u8; 16],
                String::from("<Obj><MS><I32 N=\"RunspaceState\">2</I32></MS></Obj>"),
            )?,
        )?;
        eng_subsequent.transport.responses = vec![
            http_raw_resp(401, Some(VALID_SERVER_SPNEGO_CONTINUE), None, &[]),
            http_raw_resp(
                200,
                Some(&resp_no_state_hdr),
                Some("application/soap+xml;charset=UTF-8"),
                ok_body.as_bytes(),
            ),
            soap_ok_resp(wrap_soap(&format!(
                "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\">{cap}</rsp:Stream><rsp:Stream Name=\"stdout\">{open_sub}</rsp:Stream></rsp:ReceiveResponse>"
            ))),
            soap_ok_resp(wrap_soap("")),
        ];
        let sess_sub = eng_subsequent.acquire(&appraisal, &cred)?;
        eng_subsequent.release(sess_sub);

        // Direct Kerberos AP-REP on HTTP 200 mutual-authentication completion succeeds cleanly.
        let mut eng_krb_ap_rep = WinRmConnector::new(
            make_cfg(0x9A)?,
            StubTransport::new(Vec::new(), pin),
            StubAuth::new(),
        )?;
        let rpid_ap = eng_krb_ap_rep.derive_guid(b"munio-psrp-rpid", 1, 0)?;
        let open_ap = encode_server_psrp_b64(
            2,
            &PsrpMessage::new(
                crate::psrp::PSRP_DESTINATION_CLIENT,
                crate::psrp::PSRP_MSG_RUNSPACEPOOL_STATE,
                rpid_ap,
                [0u8; 16],
                String::from("<Obj><MS><I32 N=\"RunspaceState\">2</I32></MS></Obj>"),
            )?,
        )?;
        eng_krb_ap_rep.transport.responses = vec![
            http_raw_resp(
                200,
                Some(&krb_ap_rep_hdr),
                Some("application/soap+xml;charset=UTF-8"),
                ok_body.as_bytes(),
            ),
            soap_ok_resp(wrap_soap(&format!(
                "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\">{cap}</rsp:Stream><rsp:Stream Name=\"stdout\">{open_ap}</rsp:Stream></rsp:ReceiveResponse>"
            ))),
            soap_ok_resp(wrap_soap("")),
        ];
        let sess_ap = eng_krb_ap_rep.acquire(&appraisal, &cred)?;
        eng_krb_ap_rep.release(sess_ap);

        // 7. Partial uncompleted PSRP fragment left in `session.reassembler` when a pipeline
        //    completes keeps `session.is_poisoned() == true` and retires the session so it cannot
        //    be reused by subsequent steps.
        let mut eng_inflight = WinRmConnector::new(
            make_cfg(0x99)?,
            StubTransport::new(Vec::new(), pin),
            StubAuth::new(),
        )?;
        let rpid_inf = eng_inflight.derive_guid(b"munio-psrp-rpid", 1, 0)?;
        let pid_inf = eng_inflight.derive_guid(b"munio-psrp-pid", 1, 3)?;
        let cid_inf = format_dotnet_guid_upper(&pid_inf);
        let nonce_inf = eng_inflight.derive_invocation_nonce(1, 3)?;
        let open_inf = encode_server_psrp_b64(
            2,
            &PsrpMessage::new(
                crate::psrp::PSRP_DESTINATION_CLIENT,
                crate::psrp::PSRP_MSG_RUNSPACEPOOL_STATE,
                rpid_inf,
                [0u8; 16],
                String::from("<Obj><MS><I32 N=\"RunspaceState\">2</I32></MS></Obj>"),
            )?,
        )?;
        let ev_inf = Sha512Digest::from_bytes([0x66; 64]);
        let out_json_inf = bound_json(
            "Munio-InvokeTypedStep",
            "target-win-01",
            "step-inflight",
            &plan_digest.to_hex(),
            &nonce_inf,
            &[
                ("evidence_digest", JsonValue::String(ev_inf.to_hex())),
                ("status", JsonValue::String(String::from("applied"))),
            ],
        )?;
        let out_msg_inf = encode_server_psrp_b64(
            3,
            &PsrpMessage::new(
                crate::psrp::PSRP_DESTINATION_CLIENT,
                crate::psrp::PSRP_MSG_PIPELINE_OUTPUT,
                rpid_inf,
                pid_inf,
                format!("<S>{}</S>", escape_xml_text(&out_json_inf)?),
            )?,
        )?;
        let done_msg_inf = encode_server_psrp_b64(
            4,
            &PsrpMessage::new(
                crate::psrp::PSRP_DESTINATION_CLIENT,
                crate::psrp::PSRP_MSG_PIPELINE_STATE,
                rpid_inf,
                pid_inf,
                String::from("<Obj><MS><I32 N=\"PipelineState\">4</I32></MS></Obj>"),
            )?,
        )?;
        // Stalled START-only fragment (no END flag) appended on object_id 5 right before terminal
        // pipeline completion.
        let stalled_frag_b64 = crate::wsman::encode_base64_strict(
            &crate::psrp::PsrpFragment {
                object_id: 5,
                fragment_id: 0,
                flags: crate::psrp::PSRP_FLAG_START,
                data: vec![0xAA, 0xBB, 0xCC, 0xDD],
            }
            .encode()?,
        );
        eng_inflight.transport.responses = vec![
            soap_ok_resp(wrap_soap(
                "<rsp:Shell><rsp:ShellId>shell-inflight</rsp:ShellId></rsp:Shell>",
            )),
            soap_ok_resp(wrap_soap(&format!(
                "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\">{cap}</rsp:Stream><rsp:Stream Name=\"stdout\">{open_inf}</rsp:Stream></rsp:ReceiveResponse>"
            ))),
            soap_ok_resp(wrap_soap(&format!(
                "<rsp:CommandResponse><rsp:CommandId>{cid_inf}</rsp:CommandId></rsp:CommandResponse>"
            ))),
            soap_ok_resp(wrap_soap(&format!(
                "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\" CommandId=\"{cid_inf}\">{out_msg_inf}</rsp:Stream><rsp:Stream Name=\"stdout\" CommandId=\"{cid_inf}\">{stalled_frag_b64}</rsp:Stream><rsp:Stream Name=\"stdout\" CommandId=\"{cid_inf}\">{done_msg_inf}</rsp:Stream><rsp:CommandState CommandId=\"{cid_inf}\" State=\"http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done\"/></rsp:ReceiveResponse>"
            ))),
            soap_ok_resp(wrap_soap("")),
            soap_ok_resp(wrap_soap("")),
        ];
        let step_inf = AgentlessStepInput {
            target_id: String::from("target-win-01"),
            step_id: String::from("step-inflight"),
            impact_class: ImpactClass::StandardChange,
            plan_digest,
            sealed_refs: None,
        };
        let (appraisal_inf, cred_inf, _) = make_appraisal_and_cred_for_step(pin, "step-inflight")?;
        let mut sess_inf = eng_inflight.acquire(&appraisal_inf, &cred_inf)?;
        assert_eq!(
            eng_inflight.execute_step(&mut sess_inf, &step_inf)?,
            ConnectorStepResult::Applied {
                evidence_digest: ev_inf
            }
        );
        assert!(sess_inf.is_poisoned());
        assert_eq!(eng_inflight.transport_adapter().close_calls, 1);
        assert!(eng_inflight.execute_step(&mut sess_inf, &step_inf).is_err());
        eng_inflight.release(sess_inf);
        Ok(())
    }

    #[test]
    fn receive_call_deadline_auth_unusable_orphan_tracking_and_command_state_binding()
    -> Result<(), Box<dyn std::error::Error>> {
        let ep = WinRmEndpoint::parse("win01.corp.example:5986")?;
        let pin = test_server_cert_pin()?;
        let (appraisal, cred, plan_digest) =
            make_appraisal_and_cred_for_step(pin, "step-hardening-extra")?;
        let client_cert_obs = Some((cred.material_digest(), Sha512Digest::from_bytes([0x42; 64])));
        let make_transport = |responses: Vec<Vec<u8>>| {
            let mut transport = StubTransport::new(responses, pin);
            transport.client_cert_obs = client_cert_obs;
            transport
        };
        let cert_auth = WinRmAuthMechanism::ClientCertificate(ClientCertBinding {
            cert_sha512: cred.material_digest(),
            issuer_sha512: Sha512Digest::from_bytes([0x42; 64]),
        });
        let step_input = AgentlessStepInput {
            target_id: String::from("target-win-01"),
            step_id: String::from("step-hardening-extra"),
            impact_class: ImpactClass::Observe,
            plan_digest,
            sealed_refs: None,
        };

        // 1. Per-Receive deadline is clamped to min(now + op_timeout + grace, wall_deadline),
        //    strictly tighter than a larger wall budget.
        let t0 = Instant::now();
        let clk = Rc::new(Cell::new(t0));
        let cfg = WinRmConnectorConfig::new(
            ep.clone(),
            cert_auth.clone(),
            JeaEndpointPolicy::default_powershell(),
            MAX_PSRP_FRAGMENT_BYTES,
            DEFAULT_MAX_RECEIVE_ROUNDS,
            SecretBytes::from_array([0x61; 32]),
        )?
        .with_operation_timeout_secs(10)?
        .with_receive_wall_budget_secs(120)?;
        let mut eng = WinRmConnector::with_clock(
            cfg,
            make_transport(Vec::new()),
            StubAuth::new(),
            FakeClock::new(Rc::clone(&clk)),
        )?;
        let rpid = eng.derive_guid(b"munio-psrp-rpid", 1, 0)?;
        let pid = eng.derive_guid(b"munio-psrp-pid", 1, 3)?;
        let inv_nonce = eng.derive_invocation_nonce(1, 3)?;
        let cmd_id = format_dotnet_guid_upper(&pid);
        let cap_b64 = encode_server_psrp_b64(
            1,
            &PsrpMessage::new(
                crate::psrp::PSRP_DESTINATION_CLIENT,
                crate::psrp::PSRP_MSG_SESSION_CAPABILITY,
                [0u8; 16],
                [0u8; 16],
                String::from("<Obj><MS><Version N=\"protocolversion\">2.3</Version></MS></Obj>"),
            )?,
        )?;
        let open_b64 = encode_server_psrp_b64(
            2,
            &PsrpMessage::new(
                crate::psrp::PSRP_DESTINATION_CLIENT,
                crate::psrp::PSRP_MSG_RUNSPACEPOOL_STATE,
                rpid,
                [0u8; 16],
                String::from("<Obj><MS><I32 N=\"RunspaceState\">2</I32></MS></Obj>"),
            )?,
        )?;
        let ok_json = bound_json(
            "Munio-InvokeTypedStep",
            "target-win-01",
            "step-hardening-extra",
            &plan_digest.to_hex(),
            &inv_nonce,
            &[("status", JsonValue::String(String::from("failed")))],
        )?;
        let out_b64 = encode_server_psrp_b64(
            3,
            &PsrpMessage::new(
                crate::psrp::PSRP_DESTINATION_CLIENT,
                crate::psrp::PSRP_MSG_PIPELINE_OUTPUT,
                rpid,
                pid,
                format!("<S>{}</S>", escape_xml_text(&ok_json)?),
            )?,
        )?;
        let done_b64 = encode_server_psrp_b64(
            4,
            &PsrpMessage::new(
                crate::psrp::PSRP_DESTINATION_CLIENT,
                crate::psrp::PSRP_MSG_PIPELINE_STATE,
                rpid,
                pid,
                String::from("<Obj><MS><I32 N=\"PipelineState\">4</I32></MS></Obj>"),
            )?,
        )?;
        eng.transport.responses = vec![
            soap_ok_resp(wrap_soap(
                "<rsp:Shell><rsp:ShellId>sh-grace</rsp:ShellId></rsp:Shell>",
            )),
            soap_ok_resp(wrap_soap(&format!(
                "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\">{cap_b64}</rsp:Stream><rsp:Stream Name=\"stdout\">{open_b64}</rsp:Stream></rsp:ReceiveResponse>"
            ))),
            soap_ok_resp(wrap_soap(&format!(
                "<rsp:CommandResponse><rsp:CommandId>{cmd_id}</rsp:CommandId></rsp:CommandResponse>"
            ))),
            soap_ok_resp(wrap_soap(&format!(
                "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\" CommandId=\"{cmd_id}\">{out_b64}</rsp:Stream><rsp:Stream Name=\"stdout\" CommandId=\"{cmd_id}\">{done_b64}</rsp:Stream><rsp:CommandState CommandId=\"{cmd_id}\" State=\"http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done\"/></rsp:ReceiveResponse>"
            ))),
            soap_ok_resp(wrap_soap("<rsp:SignalResponse/>")),
            // Delete fails with HTTP 500 -> recorded as orphaned shell on release!
            b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n".to_vec(),
        ];
        eng.transport.advance_clock_on_post = Some((
            Rc::clone(&clk),
            vec![
                Duration::from_secs(12), // Create within 10s + 5s grace
                Duration::ZERO,
                Duration::ZERO,
                Duration::ZERO,
                Duration::ZERO,
                Duration::ZERO,
            ],
        ));
        let mut sess = eng.acquire(&appraisal, &cred)?;
        assert_eq!(
            eng.transport.seen_deadlines[0],
            t0 + Duration::from_secs(10) + EXCHANGE_RESPONSE_GRACE
        );
        // Open Receive gets min(t0+12 + 15, t0+12 + 120) = t0 + 27s (strictly < wall deadline).
        assert_eq!(
            eng.transport.seen_deadlines[1],
            t0 + Duration::from_secs(12 + 10) + EXCHANGE_RESPONSE_GRACE
        );
        assert_eq!(
            eng.execute_step(&mut sess, &step_input)?,
            ConnectorStepResult::Failed
        );
        // Pipeline Receive also gets op_timeout + grace (strictly < 120s wall deadline).
        assert_eq!(
            eng.transport.seen_deadlines[3],
            t0 + Duration::from_secs(12 + 10) + EXCHANGE_RESPONSE_GRACE
        );
        eng.release(sess);
        let orphans = eng.take_orphaned_shells();
        assert_eq!(orphans.len(), 1);
        assert_eq!(orphans[0].shell_id.as_deref(), Some("sh-grace"));
        assert_eq!(orphans[0].reason, "release_delete_failed");
        assert!(eng.orphaned_shells().is_empty());

        // 2. Mid-session HTTP 401/403 marks connection unusable (skipping follow-up Signal/Delete)
        //    and records an orphaned shell.
        for status_line in [
            "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Negotiate\r\nContent-Length: 0\r\n\r\n",
            "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n",
        ] {
            let mut eng_auth = WinRmConnector::new(
                WinRmConnectorConfig::new(
                    ep.clone(),
                    cert_auth.clone(),
                    JeaEndpointPolicy::default_powershell(),
                    MAX_PSRP_FRAGMENT_BYTES,
                    DEFAULT_MAX_RECEIVE_ROUNDS,
                    SecretBytes::from_array([0x62; 32]),
                )?,
                make_transport(Vec::new()),
                StubAuth::new(),
            )?;
            let rpid_a = eng_auth.derive_guid(b"munio-psrp-rpid", 1, 0)?;
            let cap_a = encode_server_psrp_b64(
                1,
                &PsrpMessage::new(
                    crate::psrp::PSRP_DESTINATION_CLIENT,
                    crate::psrp::PSRP_MSG_SESSION_CAPABILITY,
                    [0u8; 16],
                    [0u8; 16],
                    String::from(
                        "<Obj><MS><Version N=\"protocolversion\">2.3</Version></MS></Obj>",
                    ),
                )?,
            )?;
            let open_a = encode_server_psrp_b64(
                2,
                &PsrpMessage::new(
                    crate::psrp::PSRP_DESTINATION_CLIENT,
                    crate::psrp::PSRP_MSG_RUNSPACEPOOL_STATE,
                    rpid_a,
                    [0u8; 16],
                    String::from("<Obj><MS><I32 N=\"RunspaceState\">2</I32></MS></Obj>"),
                )?,
            )?;
            eng_auth.transport.responses = vec![
                soap_ok_resp(wrap_soap(
                    "<rsp:Shell><rsp:ShellId>sh-auth-drop</rsp:ShellId></rsp:Shell>",
                )),
                soap_ok_resp(wrap_soap(&format!(
                    "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\">{cap_a}</rsp:Stream><rsp:Stream Name=\"stdout\">{open_a}</rsp:Stream></rsp:ReceiveResponse>"
                ))),
                status_line.as_bytes().to_vec(),
            ];
            let mut sess_a = eng_auth.acquire(&appraisal, &cred)?;
            assert_eq!(
                eng_auth.execute_step(&mut sess_a, &step_input)?,
                ConnectorStepResult::ConnectionLost
            );
            // Connection marked unusable on 401/403 so neither Signal nor Delete is sent.
            assert_eq!(eng_auth.transport.seen_envelopes.len(), 3);
            assert_eq!(eng_auth.orphaned_shells().len(), 1);
            assert_eq!(
                eng_auth.orphaned_shells()[0].shell_id.as_deref(),
                Some("sh-auth-drop")
            );
            assert_eq!(eng_auth.orphaned_shells()[0].reason, "retire_conn_unusable");
            eng_auth.release(sess_a);
        }

        // 3. Shell-level ReceiveResponse with CommandState fails closed and deletes/tracks shell.
        let mut eng_shell_cs = WinRmConnector::new(
            WinRmConnectorConfig::new(
                ep.clone(),
                cert_auth.clone(),
                JeaEndpointPolicy::default_powershell(),
                MAX_PSRP_FRAGMENT_BYTES,
                DEFAULT_MAX_RECEIVE_ROUNDS,
                SecretBytes::from_array([0x63; 32]),
            )?,
            make_transport(vec![
                soap_ok_resp(wrap_soap(
                    "<rsp:Shell><rsp:ShellId>sh-bad-cs</rsp:ShellId></rsp:Shell>",
                )),
                soap_ok_resp(wrap_soap(
                    "<rsp:ReceiveResponse><rsp:CommandState CommandId=\"cmd-x\" State=\"http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Running\"/></rsp:ReceiveResponse>",
                )),
                soap_ok_resp(wrap_soap("")),
            ]),
            StubAuth::new(),
        )?;
        assert!(eng_shell_cs.acquire(&appraisal, &cred).is_err());
        assert!(eng_shell_cs.orphaned_shells().is_empty());

        // 4. Pipeline ReceiveResponse with mismatched or missing CommandState/@CommandId fails closed.
        for bad_cs in [
            "<rsp:CommandState State=\"http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Running\"/>",
            "<rsp:CommandState CommandId=\"wrong-cmd\" State=\"http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Running\"/>",
        ] {
            let mut eng_pipe_cs = WinRmConnector::new(
                WinRmConnectorConfig::new(
                    ep.clone(),
                    cert_auth.clone(),
                    JeaEndpointPolicy::default_powershell(),
                    MAX_PSRP_FRAGMENT_BYTES,
                    DEFAULT_MAX_RECEIVE_ROUNDS,
                    SecretBytes::from_array([0x64; 32]),
                )?,
                make_transport(Vec::new()),
                StubAuth::new(),
            )?;
            let rpid_p = eng_pipe_cs.derive_guid(b"munio-psrp-rpid", 1, 0)?;
            let pid_p = eng_pipe_cs.derive_guid(b"munio-psrp-pid", 1, 3)?;
            let cid_p = format_dotnet_guid_upper(&pid_p);
            let cap_p = encode_server_psrp_b64(
                1,
                &PsrpMessage::new(
                    crate::psrp::PSRP_DESTINATION_CLIENT,
                    crate::psrp::PSRP_MSG_SESSION_CAPABILITY,
                    [0u8; 16],
                    [0u8; 16],
                    String::from(
                        "<Obj><MS><Version N=\"protocolversion\">2.3</Version></MS></Obj>",
                    ),
                )?,
            )?;
            let open_p = encode_server_psrp_b64(
                2,
                &PsrpMessage::new(
                    crate::psrp::PSRP_DESTINATION_CLIENT,
                    crate::psrp::PSRP_MSG_RUNSPACEPOOL_STATE,
                    rpid_p,
                    [0u8; 16],
                    String::from("<Obj><MS><I32 N=\"RunspaceState\">2</I32></MS></Obj>"),
                )?,
            )?;
            eng_pipe_cs.transport.responses = vec![
                soap_ok_resp(wrap_soap(
                    "<rsp:Shell><rsp:ShellId>sh-pipe-cs</rsp:ShellId></rsp:Shell>",
                )),
                soap_ok_resp(wrap_soap(&format!(
                    "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\">{cap_p}</rsp:Stream><rsp:Stream Name=\"stdout\">{open_p}</rsp:Stream></rsp:ReceiveResponse>"
                ))),
                soap_ok_resp(wrap_soap(&format!(
                    "<rsp:CommandResponse><rsp:CommandId>{cid_p}</rsp:CommandId></rsp:CommandResponse>"
                ))),
                soap_ok_resp(wrap_soap(&format!(
                    "<rsp:ReceiveResponse>{bad_cs}</rsp:ReceiveResponse>"
                ))),
                soap_ok_resp(wrap_soap("<rsp:SignalResponse/>")),
                soap_ok_resp(wrap_soap("")),
            ];
            let mut sess_p = eng_pipe_cs.acquire(&appraisal, &cred)?;
            assert_eq!(
                eng_pipe_cs.execute_step(&mut sess_p, &step_input)?,
                ConnectorStepResult::ConnectionLost
            );
            assert!(sess_p.is_poisoned());
            eng_pipe_cs.release(sess_p);
        }

        // 5. Create parse failure & orphan queue overflow cap are tracked cleanly.
        let mut eng_ovf = WinRmConnector::new(
            WinRmConnectorConfig::new(
                ep,
                cert_auth,
                JeaEndpointPolicy::default_powershell(),
                MAX_PSRP_FRAGMENT_BYTES,
                DEFAULT_MAX_RECEIVE_ROUNDS,
                SecretBytes::from_array([0x65; 32]),
            )?,
            make_transport(vec![soap_ok_resp(wrap_soap("<rsp:Unexpected/>"))]),
            StubAuth::new(),
        )?;
        assert!(eng_ovf.acquire(&appraisal, &cred).is_err());
        assert_eq!(eng_ovf.orphaned_shells().len(), 1);
        assert_eq!(eng_ovf.orphaned_shells()[0].shell_id, None);
        assert_eq!(
            eng_ovf.orphaned_shells()[0].reason,
            "create_response_parse_failed"
        );
        for i in 0..(MAX_ORPHANED_SHELL_RECORDS + 3) {
            eng_ovf.record_orphaned_shell(i as u64, None, "synthetic_overflow");
        }
        assert_eq!(eng_ovf.orphaned_shells().len(), MAX_ORPHANED_SHELL_RECORDS);
        assert_eq!(eng_ovf.orphaned_shell_overflow_count(), 4);

        Ok(())
    }

    #[test]
    fn orphan_tracking_all_failure_paths_and_json_root_validation()
    -> Result<(), Box<dyn std::error::Error>> {
        let ep = WinRmEndpoint::parse("win01.corp.example:5986")?;
        let pin = test_server_cert_pin()?;
        let (appraisal, cred, plan_digest) =
            make_appraisal_and_cred_for_step(pin, "step-orphan-retire")?;
        let cert_auth = WinRmAuthMechanism::ClientCertificate(crate::auth::ClientCertBinding {
            cert_sha512: cred.material_digest(),
            issuer_sha512: Sha512Digest::from_bytes([0x67; 64]),
        });
        let make_transport = |responses: Vec<Vec<u8>>| {
            let mut t = StubTransport::new(responses, pin);
            t.client_cert_obs =
                Some((cred.material_digest(), Sha512Digest::from_bytes([0x67; 64])));
            t
        };

        // 1. Create exchange failure after transmission records an unknown-id orphaned shell.
        let mut t_create_fail = make_transport(Vec::new());
        t_create_fail.fail_connection_lost_at = Some(1);
        let mut eng_create_fail = WinRmConnector::new(
            WinRmConnectorConfig::new(
                ep.clone(),
                cert_auth.clone(),
                JeaEndpointPolicy::default_powershell(),
                MAX_PSRP_FRAGMENT_BYTES,
                DEFAULT_MAX_RECEIVE_ROUNDS,
                SecretBytes::from_array([0x68; 32]),
            )?,
            t_create_fail,
            StubAuth::new(),
        )?;
        assert!(eng_create_fail.acquire(&appraisal, &cred).is_err());
        assert_eq!(eng_create_fail.orphaned_shells().len(), 1);
        assert_eq!(eng_create_fail.orphaned_shells()[0].shell_id, None);
        assert_eq!(
            eng_create_fail.orphaned_shells()[0].reason,
            "create_exchange_failed_after_transmission"
        );

        // 2. Runspace open failure with unusable connection skips Delete and records orphan.
        let mut t_open_drop = make_transport(vec![soap_ok_resp(wrap_soap(
            "<rsp:Shell><rsp:ShellId>sh-open-conn-drop</rsp:ShellId></rsp:Shell>",
        ))]);
        t_open_drop.fail_connection_lost_at = Some(2);
        let mut eng_open_drop = WinRmConnector::new(
            WinRmConnectorConfig::new(
                ep.clone(),
                cert_auth.clone(),
                JeaEndpointPolicy::default_powershell(),
                MAX_PSRP_FRAGMENT_BYTES,
                DEFAULT_MAX_RECEIVE_ROUNDS,
                SecretBytes::from_array([0x69; 32]),
            )?,
            t_open_drop,
            StubAuth::new(),
        )?;
        assert!(eng_open_drop.acquire(&appraisal, &cred).is_err());
        assert_eq!(eng_open_drop.transport.seen_envelopes.len(), 2);
        assert_eq!(eng_open_drop.orphaned_shells().len(), 1);
        assert_eq!(
            eng_open_drop.orphaned_shells()[0].shell_id.as_deref(),
            Some("sh-open-conn-drop")
        );
        assert_eq!(
            eng_open_drop.orphaned_shells()[0].reason,
            "runspace_open_failed_conn_unusable"
        );

        // 3. Shell-level ReceiveResponse with non-stdout stream fails closed, and failed Delete
        //    records runspace_open_failed_delete_failed.
        let mut eng_open_del_fail = WinRmConnector::new(
            WinRmConnectorConfig::new(
                ep.clone(),
                cert_auth.clone(),
                JeaEndpointPolicy::default_powershell(),
                MAX_PSRP_FRAGMENT_BYTES,
                DEFAULT_MAX_RECEIVE_ROUNDS,
                SecretBytes::from_array([0x6A; 32]),
            )?,
            make_transport(vec![
                soap_ok_resp(wrap_soap(
                    "<rsp:Shell><rsp:ShellId>sh-open-del-fail</rsp:ShellId></rsp:Shell>",
                )),
                soap_ok_resp(wrap_soap(
                    "<rsp:ReceiveResponse><rsp:Stream Name=\"stderr\">AAAA</rsp:Stream></rsp:ReceiveResponse>",
                )),
                b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n".to_vec(),
            ]),
            StubAuth::new(),
        )?;
        assert!(eng_open_del_fail.acquire(&appraisal, &cred).is_err());
        assert_eq!(eng_open_del_fail.orphaned_shells().len(), 1);
        assert_eq!(
            eng_open_del_fail.orphaned_shells()[0].shell_id.as_deref(),
            Some("sh-open-del-fail")
        );
        assert_eq!(
            eng_open_del_fail.orphaned_shells()[0].reason,
            "runspace_open_failed_delete_failed"
        );

        // 4. Retiring an untrusted session when Delete fails records retire_delete_failed.
        let mut eng_retire_fail = WinRmConnector::new(
            WinRmConnectorConfig::new(
                ep,
                cert_auth,
                JeaEndpointPolicy::default_powershell(),
                MAX_PSRP_FRAGMENT_BYTES,
                DEFAULT_MAX_RECEIVE_ROUNDS,
                SecretBytes::from_array([0x6B; 32]),
            )?,
            make_transport(Vec::new()),
            StubAuth::new(),
        )?;
        let rpid = eng_retire_fail.derive_guid(b"munio-psrp-rpid", 1, 0)?;
        let pid = eng_retire_fail.derive_guid(b"munio-psrp-pid", 1, 3)?;
        let cid = format_dotnet_guid_upper(&pid);
        let cap_b64 = encode_server_psrp_b64(
            1,
            &PsrpMessage::new(
                crate::psrp::PSRP_DESTINATION_CLIENT,
                crate::psrp::PSRP_MSG_SESSION_CAPABILITY,
                [0u8; 16],
                [0u8; 16],
                String::from("<Obj><MS><Version N=\"protocolversion\">2.3</Version></MS></Obj>"),
            )?,
        )?;
        let open_b64 = encode_server_psrp_b64(
            2,
            &PsrpMessage::new(
                crate::psrp::PSRP_DESTINATION_CLIENT,
                crate::psrp::PSRP_MSG_RUNSPACEPOOL_STATE,
                rpid,
                [0u8; 16],
                String::from("<Obj><MS><I32 N=\"RunspaceState\">2</I32></MS></Obj>"),
            )?,
        )?;
        eng_retire_fail.transport.responses = vec![
            soap_ok_resp(wrap_soap(
                "<rsp:Shell><rsp:ShellId>sh-retire-del-fail</rsp:ShellId></rsp:Shell>",
            )),
            soap_ok_resp(wrap_soap(&format!(
                "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\">{cap_b64}</rsp:Stream><rsp:Stream Name=\"stdout\">{open_b64}</rsp:Stream></rsp:ReceiveResponse>"
            ))),
            soap_ok_resp(wrap_soap(&format!(
                "<rsp:CommandResponse><rsp:CommandId>{cid}</rsp:CommandId></rsp:CommandResponse>"
            ))),
            soap_ok_resp(wrap_soap(
                "<rsp:ReceiveResponse><rsp:CommandState State=\"http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Running\"/></rsp:ReceiveResponse>",
            )),
            soap_ok_resp(wrap_soap("<rsp:SignalResponse/>")),
            b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n".to_vec(),
        ];
        let step_input = AgentlessStepInput {
            target_id: String::from("target-win-01"),
            step_id: String::from("step-orphan-retire"),
            impact_class: ImpactClass::Observe,
            plan_digest,
            sealed_refs: None,
        };
        let mut sess = eng_retire_fail.acquire(&appraisal, &cred)?;
        assert_eq!(
            eng_retire_fail.execute_step(&mut sess, &step_input)?,
            ConnectorStepResult::ConnectionLost
        );
        assert!(sess.is_poisoned());
        assert_eq!(eng_retire_fail.orphaned_shells().len(), 1);
        assert_eq!(
            eng_retire_fail.orphaned_shells()[0].shell_id.as_deref(),
            Some("sh-retire-del-fail")
        );
        assert_eq!(
            eng_retire_fail.orphaned_shells()[0].reason,
            "retire_delete_failed"
        );
        eng_retire_fail.release(sess);

        // 5. require_single_json_object rejects non-object JSON roots and malformed JSON.
        assert!(require_single_json_object(&[String::from("[1,2]")]).is_err());
        assert!(require_single_json_object(&[String::from("{malformed")]).is_err());
        assert!(require_single_json_object(&[]).is_err());

        Ok(())
    }

    #[test]
    fn credential_window_scope_binding_clock_uncertainty_and_first_reply_mutual_auth_token()
    -> Result<(), Box<dyn std::error::Error>> {
        let ep = WinRmEndpoint::parse("win01.corp.example:5986")?;
        let pin = test_server_cert_pin()?;
        let krb = WinRmAuthMechanism::KerberosSpnego(KerberosSpnegoConfig {
            service_principal: String::from("HTTP/win01.corp.example"),
            realm: String::from("CORP.EXAMPLE"),
            require_channel_binding: true,
            require_mutual_auth: true,
        });
        let base_cfg = WinRmConnectorConfig::new(
            ep.clone(),
            krb.clone(),
            JeaEndpointPolicy::default_powershell(),
            MAX_PSRP_FRAGMENT_BYTES,
            4,
            SecretBytes::from_array([0x77; 32]),
        )?;
        assert_eq!(
            base_cfg.clock_uncertainty_secs(),
            DEFAULT_CLOCK_UNCERTAINTY_SECS
        );
        let cfg_max_unc = base_cfg.with_clock_uncertainty_secs(MAX_CLOCK_UNCERTAINTY_SECS)?;
        assert_eq!(
            cfg_max_unc.clock_uncertainty_secs(),
            MAX_CLOCK_UNCERTAINTY_SECS
        );
        assert!(format!("{cfg_max_unc:?}").contains("clock_uncertainty_secs: 300"));
        assert_eq!(
            WinRmConnectorConfig::new(
                ep.clone(),
                krb.clone(),
                JeaEndpointPolicy::default_powershell(),
                MAX_PSRP_FRAGMENT_BYTES,
                4,
                SecretBytes::from_array([0x77; 32]),
            )?
            .with_clock_uncertainty_secs(MAX_CLOCK_UNCERTAINTY_SECS + 1)
            .err(),
            Some(WinRmError::Validation(
                "winrm clock_uncertainty_secs exceeds MAX_CLOCK_UNCERTAINTY_SECS ceiling"
            ))
        );

        // system_time_to_unix_secs rejects pre-epoch SystemTime and accepts post-epoch.
        assert!(system_time_to_unix_secs(UNIX_EPOCH + Duration::from_secs(42)).is_ok());
        assert_eq!(
            system_time_to_unix_secs(UNIX_EPOCH - Duration::from_secs(1)),
            Err(WinRmError::Validation("system clock precedes Unix epoch"))
        );

        let (appraisal, _default_cred, plan_digest) =
            make_appraisal_and_cred_for_step(pin, "step-cred-scope")?;
        let tenant_id =
            munio_contracts::ids::TenantId::parse("11111111-1111-4111-8111-111111111111")?;
        let cred = BoundCredential::new(
            tenant_id,
            String::from("op-window"),
            String::from("lease-window"),
            plan_digest,
            String::from("step-cred-scope"),
            String::from("target-win-01"),
            1_700_000_000,
            1_700_000_300,
            Sha512Digest::from_bytes([0x22; 64]),
        )?;

        // verify_bound_credential_window exact boundaries and checked arithmetic.
        assert!(verify_bound_credential_window(&cred, 1_700_000_000, 0).is_ok());
        assert!(verify_bound_credential_window(&cred, 1_700_000_299, 0).is_ok());
        assert!(verify_bound_credential_window(&cred, 1_699_999_999, 0).is_err());
        assert!(verify_bound_credential_window(&cred, 1_700_000_300, 0).is_err());
        assert!(verify_bound_credential_window(&cred, 1_700_000_010, 10).is_ok());
        assert!(verify_bound_credential_window(&cred, 1_700_000_009, 10).is_err());
        assert!(verify_bound_credential_window(&cred, 1_700_000_289, 10).is_ok());
        assert!(verify_bound_credential_window(&cred, 1_700_000_290, 10).is_err());
        assert!(verify_bound_credential_window(&cred, 5, 10).is_err());
        assert!(verify_bound_credential_window(&cred, u64::MAX - 5, 10).is_err());

        // acquire() fails closed BEFORE touching transport when credential is expired or not yet active.
        for bad_now in [
            1_699_999_999u64,
            1_700_000_009,
            1_700_000_290,
            1_700_000_300,
        ] {
            let clk = Rc::new(Cell::new(Instant::now()));
            let unix_clk = Rc::new(Cell::new(bad_now));
            let cfg = WinRmConnectorConfig::new(
                ep.clone(),
                krb.clone(),
                JeaEndpointPolicy::default_powershell(),
                MAX_PSRP_FRAGMENT_BYTES,
                4,
                SecretBytes::from_array([0x78; 32]),
            )?
            .with_clock_uncertainty_secs(10)?;
            let mut eng = WinRmConnector::with_clock(
                cfg,
                StubTransport::new(Vec::new(), pin),
                StubAuth::new(),
                FakeClock::with_unix(clk, unix_clk),
            )?;
            assert!(matches!(
                eng.acquire(&appraisal, &cred),
                Err(ExecutionError::AuthDenied(_))
            ));
            assert!(eng.transport.seen_envelopes.is_empty());
            assert_eq!(eng.transport.close_calls, 0);
        }

        // First-reply HTTP 200 SPNEGO AcceptCompleted WITHOUT responseToken fails closed;
        // multi-round HTTP 401 AcceptIncomplete -> HTTP 200 AcceptCompleted without responseToken succeeds.
        let mut eng_no_tok = WinRmConnector::with_clock(
            WinRmConnectorConfig::new(
                ep.clone(),
                krb.clone(),
                JeaEndpointPolicy::default_powershell(),
                MAX_PSRP_FRAGMENT_BYTES,
                4,
                SecretBytes::from_array([0x79; 32]),
            )?,
            StubTransport::new(
                vec![http_raw_resp(
                    200,
                    Some(VALID_SERVER_SPNEGO_COMPLETE_NO_TOKEN),
                    Some(WSMAN_SOAP_CONTENT_TYPE),
                    wrap_soap("<rsp:Shell><rsp:ShellId>sh-no-tok</rsp:ShellId></rsp:Shell>")
                        .as_bytes(),
                )],
                pin,
            ),
            StubAuth::new(),
            FakeClock::with_unix(
                Rc::new(Cell::new(Instant::now())),
                Rc::new(Cell::new(1_700_000_100)),
            ),
        )?;
        assert!(matches!(
            eng_no_tok.acquire(&appraisal, &cred),
            Err(ExecutionError::AuthDenied(_))
        ));

        let clk_ok = Rc::new(Cell::new(Instant::now()));
        let unix_ok = Rc::new(Cell::new(1_700_000_100));
        let mut eng = WinRmConnector::with_clock(
            WinRmConnectorConfig::new(
                ep,
                krb,
                JeaEndpointPolicy::default_powershell(),
                MAX_PSRP_FRAGMENT_BYTES,
                4,
                SecretBytes::from_array([0x7A; 32]),
            )?
            .with_clock_uncertainty_secs(10)?,
            StubTransport::new(Vec::new(), pin),
            StubAuth::new(),
            FakeClock::with_unix(Rc::clone(&clk_ok), Rc::clone(&unix_ok)),
        )?;
        let rpid = eng.derive_guid(b"munio-psrp-rpid", 1, 0)?;
        let cap_b64 = encode_server_psrp_b64(
            1,
            &PsrpMessage::new(
                crate::psrp::PSRP_DESTINATION_CLIENT,
                crate::psrp::PSRP_MSG_SESSION_CAPABILITY,
                [0u8; 16],
                [0u8; 16],
                String::from("<Obj><MS><Version N=\"protocolversion\">2.3</Version></MS></Obj>"),
            )?,
        )?;
        let open_b64 = encode_server_psrp_b64(
            2,
            &PsrpMessage::new(
                crate::psrp::PSRP_DESTINATION_CLIENT,
                crate::psrp::PSRP_MSG_RUNSPACEPOOL_STATE,
                rpid,
                [0u8; 16],
                String::from("<Obj><MS><I32 N=\"RunspaceState\">2</I32></MS></Obj>"),
            )?,
        )?;
        eng.transport.responses = vec![
            http_raw_resp(401, Some(VALID_SERVER_SPNEGO_CONTINUE), None, &[]),
            http_raw_resp(
                200,
                Some(VALID_SERVER_SPNEGO_COMPLETE_NO_TOKEN),
                Some(WSMAN_SOAP_CONTENT_TYPE),
                wrap_soap("<rsp:Shell><rsp:ShellId>sh-scope-1</rsp:ShellId></rsp:Shell>")
                    .as_bytes(),
            ),
            soap_ok_resp(wrap_soap(&format!(
                "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\">{cap_b64}</rsp:Stream><rsp:Stream Name=\"stdout\">{open_b64}</rsp:Stream></rsp:ReceiveResponse>"
            ))),
            soap_ok_resp(wrap_soap("")),
        ];
        let mut sess = eng.acquire(&appraisal, &cred)?;
        let envelopes_after_acquire = eng.transport.seen_envelopes.len();

        // Scope mismatches on plan_digest, step_id, and target_id fail closed pre-dispatch with
        // Integrity without poisoning the session or dispatching a WS-Man Command.
        let wrong_plan = AgentlessStepInput {
            target_id: String::from("target-win-01"),
            step_id: String::from("step-cred-scope"),
            impact_class: ImpactClass::Observe,
            plan_digest: Sha512Digest::from_bytes([0x99; 64]),
            sealed_refs: None,
        };
        assert!(matches!(
            eng.execute_step(&mut sess, &wrong_plan),
            Err(ExecutionError::IntegrityMismatch(_))
        ));
        let wrong_step = AgentlessStepInput {
            target_id: String::from("target-win-01"),
            step_id: String::from("step-other"),
            impact_class: ImpactClass::Observe,
            plan_digest,
            sealed_refs: None,
        };
        assert!(matches!(
            eng.verify_postcondition(&mut sess, &wrong_step),
            Err(ExecutionError::IntegrityMismatch(_))
        ));
        let wrong_target = AgentlessStepInput {
            target_id: String::from("target-win-02"),
            step_id: String::from("step-cred-scope"),
            impact_class: ImpactClass::Observe,
            plan_digest,
            sealed_refs: None,
        };
        assert!(matches!(
            eng.probe_boot_identity(&mut sess, &wrong_target),
            Err(ExecutionError::IntegrityMismatch(_))
        ));
        assert!(!sess.is_poisoned());
        assert_eq!(eng.transport.seen_envelopes.len(), envelopes_after_acquire);

        // Mid-session credential expiry (including uncertainty boundary) fails closed pre-dispatch
        // with AuthDenied without dispatching a WS-Man Command, and release skips Delete with the
        // expired credential and records the orphaned shell instead.
        unix_ok.set(1_700_000_290);
        let matching_input = AgentlessStepInput {
            target_id: String::from("target-win-01"),
            step_id: String::from("step-cred-scope"),
            impact_class: ImpactClass::Observe,
            plan_digest,
            sealed_refs: None,
        };
        assert!(matches!(
            eng.execute_step(&mut sess, &matching_input),
            Err(ExecutionError::AuthDenied(_))
        ));
        assert!(!sess.is_poisoned());
        assert_eq!(eng.transport.seen_envelopes.len(), envelopes_after_acquire);
        eng.release(sess);
        assert_eq!(eng.transport.seen_envelopes.len(), envelopes_after_acquire);
        assert_eq!(eng.orphaned_shells().len(), 1);
        assert_eq!(
            eng.orphaned_shells()[0].shell_id,
            Some(String::from("sh-scope-1"))
        );

        Ok(())
    }

    #[test]
    fn continuous_credential_lifetime_caps_deadlines_and_blocks_post_expiry_rounds()
    -> Result<(), Box<dyn std::error::Error>> {
        let ep = WinRmEndpoint::parse("win01.corp.example:5986")?;
        let pin = test_server_cert_pin()?;
        let (appraisal, base_cred, plan_digest) =
            make_appraisal_and_cred_for_step(pin, "step-cred-life")?;
        let cred = BoundCredential::new(
            base_cred.tenant_id().clone(),
            base_cred.operation_id().to_owned(),
            base_cred.lease_id().to_owned(),
            plan_digest,
            base_cred.step_id().to_owned(),
            base_cred.target_id().to_owned(),
            1_700_000_000,
            1_700_000_030,
            base_cred.material_digest(),
        )?;
        let krb = WinRmAuthMechanism::KerberosSpnego(KerberosSpnegoConfig {
            service_principal: String::from("HTTP/win01.corp.example"),
            realm: String::from("CORP.EXAMPLE"),
            require_channel_binding: true,
            require_mutual_auth: true,
        });
        let make_cfg = || -> Result<WinRmConnectorConfig, WinRmError> {
            WinRmConnectorConfig::new(
                ep.clone(),
                krb.clone(),
                JeaEndpointPolicy::default_powershell(),
                MAX_PSRP_FRAGMENT_BYTES,
                4,
                SecretBytes::from_array([0x7B; 32]),
            )?
            .with_operation_timeout_secs(60)?
            .with_receive_wall_budget_secs(120)?
            .with_clock_uncertainty_secs(10)
        };

        // 1. Credential deadline caps Create exchange deadline to remaining 10s (expires 30 -
        //    (now 10 + uncertainty 10) = 10s), and expiry during 401 Negotiate continuation aborts
        //    before sending a second round.
        let t0 = Instant::now();
        let clk_401 = Rc::new(Cell::new(t0));
        let unix_401 = Rc::new(Cell::new(1_700_000_010));
        let mut eng_401 = WinRmConnector::with_clock(
            make_cfg()?,
            StubTransport::new(
                vec![http_raw_resp(
                    401,
                    Some(VALID_SERVER_SPNEGO_CONTINUE),
                    None,
                    &[],
                )],
                pin,
            ),
            StubAuth::new(),
            FakeClock::with_unix(Rc::clone(&clk_401), Rc::clone(&unix_401)),
        )?;
        eng_401.transport.advance_clock_on_post =
            Some((Rc::clone(&clk_401), vec![Duration::from_secs(10)]));
        assert!(matches!(
            eng_401.acquire(&appraisal, &cred),
            Err(ExecutionError::AuthDenied(_))
        ));
        assert_eq!(
            eng_401.transport.seen_deadlines,
            vec![t0 + Duration::from_secs(10)]
        );
        assert_eq!(eng_401.transport.seen_envelopes.len(), 1);
        assert_eq!(eng_401.auth_provider().challenge_rounds, 0);

        // 2. Credential expiring during RunspacePool Receive open aborts open, skips Delete with
        //    the expired credential, and records the opened ShellId in the orphan ledger.
        let t1 = Instant::now();
        let clk_open = Rc::new(Cell::new(t1));
        let unix_open = Rc::new(Cell::new(1_700_000_010));
        let mut eng_open = WinRmConnector::with_clock(
            make_cfg()?,
            StubTransport::new(
                vec![
                    soap_ok_resp(wrap_soap(
                        "<rsp:Shell><rsp:ShellId>shell-cred-exp-open</rsp:ShellId></rsp:Shell>",
                    )),
                    operation_timeout_resp(),
                ],
                pin,
            ),
            StubAuth::new(),
            FakeClock::with_unix(Rc::clone(&clk_open), Rc::clone(&unix_open)),
        )?;
        eng_open.transport.advance_clock_on_post = Some((
            Rc::clone(&clk_open),
            vec![Duration::from_secs(2), Duration::from_secs(8)],
        ));
        assert!(matches!(
            eng_open.acquire(&appraisal, &cred),
            Err(ExecutionError::Connector(_)) | Err(ExecutionError::AuthDenied(_))
        ));
        assert_eq!(eng_open.transport.seen_envelopes.len(), 2);
        assert!(
            !eng_open
                .transport
                .seen_envelopes
                .iter()
                .any(|e| e.contains("transfer/Delete"))
        );
        assert_eq!(eng_open.orphaned_shells().len(), 1);
        assert_eq!(
            eng_open.orphaned_shells()[0].shell_id,
            Some(String::from("shell-cred-exp-open"))
        );

        // 3. Credential expiring after Command dispatch returns ConnectionLost, skips Signal and
        //    Delete with the expired credential, poisons the session, and records orphan.
        let t2 = Instant::now();
        let clk_pipe = Rc::new(Cell::new(t2));
        let unix_pipe = Rc::new(Cell::new(1_700_000_010));
        let mut eng_pipe = WinRmConnector::with_clock(
            make_cfg()?,
            StubTransport::new(Vec::new(), pin),
            StubAuth::new(),
            FakeClock::with_unix(Rc::clone(&clk_pipe), Rc::clone(&unix_pipe)),
        )?;
        let rpid_p = eng_pipe.derive_guid(b"munio-psrp-rpid", 1, 0)?;
        let pid_p = eng_pipe.derive_guid(b"munio-psrp-pid", 1, 3)?;
        let cmd_id_p = format_dotnet_guid_upper(&pid_p);
        let cap_p = encode_server_psrp_b64(
            1,
            &PsrpMessage::new(
                crate::psrp::PSRP_DESTINATION_CLIENT,
                crate::psrp::PSRP_MSG_SESSION_CAPABILITY,
                [0u8; 16],
                [0u8; 16],
                String::from("<Obj><MS><Version N=\"protocolversion\">2.3</Version></MS></Obj>"),
            )?,
        )?;
        let open_p = encode_server_psrp_b64(
            2,
            &PsrpMessage::new(
                crate::psrp::PSRP_DESTINATION_CLIENT,
                crate::psrp::PSRP_MSG_RUNSPACEPOOL_STATE,
                rpid_p,
                [0u8; 16],
                String::from("<Obj><MS><I32 N=\"RunspaceState\">2</I32></MS></Obj>"),
            )?,
        )?;
        eng_pipe.transport.responses = vec![
            soap_ok_resp(wrap_soap(
                "<rsp:Shell><rsp:ShellId>shell-cred-exp-pipe</rsp:ShellId></rsp:Shell>",
            )),
            soap_ok_resp(wrap_soap(&format!(
                "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\">{cap_p}</rsp:Stream><rsp:Stream Name=\"stdout\">{open_p}</rsp:Stream></rsp:ReceiveResponse>"
            ))),
            soap_ok_resp(wrap_soap(&format!(
                "<rsp:CommandResponse><rsp:CommandId>{cmd_id_p}</rsp:CommandId></rsp:CommandResponse>"
            ))),
        ];
        eng_pipe.transport.advance_clock_on_post = Some((
            Rc::clone(&clk_pipe),
            vec![Duration::ZERO, Duration::ZERO, Duration::from_secs(10)],
        ));
        let mut sess_p = eng_pipe.acquire(&appraisal, &cred)?;
        let step_input = AgentlessStepInput {
            target_id: String::from("target-win-01"),
            step_id: String::from("step-cred-life"),
            impact_class: ImpactClass::Observe,
            plan_digest,
            sealed_refs: None,
        };
        assert_eq!(
            eng_pipe.execute_step(&mut sess_p, &step_input)?,
            ConnectorStepResult::ConnectionLost
        );
        assert!(sess_p.is_poisoned());
        assert_eq!(eng_pipe.transport.seen_envelopes.len(), 3);
        assert_eq!(eng_pipe.auth_provider().subsequent_calls, 2);
        assert!(
            !eng_pipe
                .transport
                .seen_envelopes
                .iter()
                .any(|e| e.contains("windows/shell/Signal") || e.contains("transfer/Delete"))
        );
        assert_eq!(eng_pipe.orphaned_shells().len(), 1);
        assert_eq!(
            eng_pipe.orphaned_shells()[0].shell_id,
            Some(String::from("shell-cred-exp-pipe"))
        );

        // 4. Post-expiry HTTP 200 Create response recovers ShellId into the orphan ledger ONLY
        //    when both the first-reply SPNEGO token rules and provider mutual-auth verification
        //    succeed.
        let ok_body_rec =
            wrap_soap("<rsp:Shell><rsp:ShellId>shell-post-exp-rec</rsp:ShellId></rsp:Shell>");
        for (hdr, fail_ma, expected_shell) in [
            (
                VALID_SERVER_SPNEGO_COMPLETE,
                false,
                Some(String::from("shell-post-exp-rec")),
            ),
            (VALID_SERVER_SPNEGO_COMPLETE_NO_TOKEN, false, None),
            (VALID_SERVER_SPNEGO_COMPLETE, true, None),
        ] {
            let t3 = Instant::now();
            let clk_rec = Rc::new(Cell::new(t3));
            let unix_rec = Rc::new(Cell::new(1_700_000_010));
            let mut auth_rec = StubAuth::new();
            auth_rec.fail_mutual_auth = fail_ma;
            let mut eng_rec = WinRmConnector::with_clock(
                make_cfg()?,
                StubTransport::new(
                    vec![http_raw_resp(
                        200,
                        Some(hdr),
                        Some("application/soap+xml;charset=UTF-8"),
                        ok_body_rec.as_bytes(),
                    )],
                    pin,
                ),
                auth_rec,
                FakeClock::with_unix(Rc::clone(&clk_rec), Rc::clone(&unix_rec)),
            )?;
            eng_rec.transport.advance_clock_on_post =
                Some((Rc::clone(&clk_rec), vec![Duration::from_secs(10)]));
            assert!(matches!(
                eng_rec.acquire(&appraisal, &cred),
                Err(ExecutionError::AuthDenied(_))
            ));
            assert_eq!(eng_rec.orphaned_shells().len(), 1);
            assert_eq!(eng_rec.orphaned_shells()[0].shell_id, expected_shell);
        }
        Ok(())
    }
}
