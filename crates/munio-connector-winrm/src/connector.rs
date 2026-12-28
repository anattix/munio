//! Concrete [`munio_execution::AgentlessConnector`] implementation for WinRM over HTTPS using
//! WS-Man SOAP 1.2 and `[MS-PSRP]` rev 21.0 typed non-interpolated pipelines.

use std::collections::BTreeMap;

use munio_contracts::digest::Sha512Digest;
use munio_contracts::ids::is_canonical_identifier;
use munio_contracts::mcj1::{self, JsonValue};
use munio_crypto::digest::try_sha256;
use munio_execution::{
    AgentlessConnector, AgentlessStepInput, BoundCredential, ConnectorStepResult,
    ConnectorTransport, ExecutionError, NegotiatedTransportProperties, PostconditionResult,
    RebootBootObservation, VerifiedTransportAppraisal,
};

use crate::auth::{
    AuthHeader, JeaEndpointPolicy, WinRmAuthMechanism, WinRmAuthProvider, validate_auth_mechanism,
};
use crate::error::WinRmError;
use crate::psrp::{
    PSRP_DESTINATION_SERVER, PSRP_MSG_CREATE_PIPELINE, PSRP_MSG_INIT_RUNSPACEPOOL,
    PSRP_MSG_SESSION_CAPABILITY, PipelineFsm, PipelineState, PsrpFragmenter, PsrpMessage,
    PsrpReassembler, RunspacePoolFsm, RunspacePoolState, decode_fragment_stream,
};
use crate::transport::{WinRmEndpoint, WinRmTlsPolicy, WinRmTransport, WinRmTransportObservation};
use crate::wsman::{
    CommandState, build_command_envelope, build_create_envelope, build_delete_envelope,
    build_receive_envelope, build_signal_terminate_envelope, format_message_id,
    parse_command_response, parse_create_response, parse_delete_response, parse_receive_response,
    parse_signal_response, parse_soap_fault,
};
use crate::xml::escape_xml_text;

/// Default maximum WS-Man `Receive` polling rounds for a single RunspacePool open or pipeline
/// execution before failing closed.
pub const DEFAULT_MAX_RECEIVE_ROUNDS: usize = 32;

/// Hard upper bound on configurable WS-Man `Receive` polling rounds.
pub const MAX_RECEIVE_ROUNDS_CEILING: usize = 256;

/// Default WS-Man HTTP path (`"/wsman"`).
const WSMAN_HTTP_PATH: &str = "/wsman";

/// Validated configuration for [`WinRmConnector`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WinRmConnectorConfig {
    endpoint: WinRmEndpoint,
    auth_mechanism: WinRmAuthMechanism,
    jea_policy: JeaEndpointPolicy,
    max_fragment_bytes: usize,
    max_receive_rounds: usize,
    nonce_seed: [u8; 32],
}

impl WinRmConnectorConfig {
    /// Construct a validated WinRM connector configuration.
    ///
    /// Enforces:
    /// - Legacy auth refusal (`LIM-WINRM-LEGACY-MECH`) and SPN/endpoint consistency;
    /// - Non-zero `nonce_seed` used to derive distinct RunspacePool/Pipeline GUIDs and WS-Man
    ///   `MessageID` values;
    /// - Bounded `max_fragment_bytes` (`1..=MAX_PSRP_FRAGMENT_BYTES`) and `max_receive_rounds`
    ///   (`1..=MAX_RECEIVE_ROUNDS_CEILING`).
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
        nonce_seed: [u8; 32],
    ) -> Result<Self, WinRmError> {
        validate_auth_mechanism(&auth_mechanism, &endpoint)?;
        let _ = PsrpFragmenter::new(max_fragment_bytes)?;
        if max_receive_rounds == 0 || max_receive_rounds > MAX_RECEIVE_ROUNDS_CEILING {
            return Err(WinRmError::Validation(
                "winrm max_receive_rounds must be within 1..=MAX_RECEIVE_ROUNDS_CEILING",
            ));
        }
        if nonce_seed.iter().all(|&b| b == 0) {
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
            nonce_seed,
        })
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

    /// Encode `input` as a strict CLIXML `CREATE_PIPELINE` payload invoking [`Self::cmdlet_name`]
    /// with a single canonical MCJ-1 JSON parameter (`-PayloadJson`), preventing any shell
    /// string interpolation.
    ///
    /// # Errors
    ///
    /// Returns [`WinRmError::Validation`] or [`WinRmError::Xml`] if `input` identifiers are not
    /// canonical or canonical JSON serialization fails.
    pub fn encode_create_pipeline_clixml(
        self,
        input: &AgentlessStepInput,
    ) -> Result<String, WinRmError> {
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
        let cmd_esc = escape_xml_text(self.cmdlet_name())?;
        let json_esc = escape_xml_text(&canonical_json)?;
        Ok(format!(
            "<Obj RefId=\"0\"><MS>\
<B N=\"NoInput\">true</B>\
<Obj N=\"PowerShell\" RefId=\"1\"><MS>\
<Obj N=\"Cmds\" RefId=\"2\"><LST>\
<Obj RefId=\"3\"><MS>\
<S N=\"Cmd\">{cmd_esc}</S>\
<B N=\"IsScript\">false</B>\
<Obj N=\"Args\" RefId=\"4\"><LST>\
<Obj RefId=\"5\"><MS><S N=\"N\">-PayloadJson</S><S N=\"V\">{json_esc}</S></MS></Obj>\
</LST></Obj>\
</MS></Obj>\
</LST></Obj>\
</MS></Obj>\
</MS></Obj>"
        ))
    }
}

/// Active authenticated WinRM / `[MS-PSRP]` session handle managed by [`WinRmConnector`].
///
/// The session-scoped [`AuthHeader`] (if Kerberos SPNEGO is used) is automatically zeroized when
/// this session is released or dropped.
pub struct WinRmSession<C> {
    conn: C,
    endpoint: WinRmEndpoint,
    resource_uri: String,
    observation: WinRmTransportObservation,
    shell_id: String,
    pool: RunspacePoolFsm,
    reassembler: PsrpReassembler,
    auth_header: Option<AuthHeader>,
    next_object_id: u64,
    next_seq: u64,
}

impl<C> WinRmSession<C> {
    /// Active WS-Man `ShellId`.
    #[must_use]
    pub fn shell_id(&self) -> &str {
        &self.shell_id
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

    /// Peer PSRP protocol version `(major, minor)` negotiated during `Create`.
    #[must_use]
    pub const fn peer_protocol_version(&self) -> Option<(u16, u16)> {
        self.pool.peer_protocol_version()
    }
}

/// First-party pure-Rust WinRM / WS-Man / `[MS-PSRP]` connector implementing
/// [`munio_execution::AgentlessConnector`].
pub struct WinRmConnector<T, A> {
    config: WinRmConnectorConfig,
    transport: T,
    auth_provider: A,
    session_counter: u64,
}

impl<T, A> WinRmConnector<T, A> {
    /// Create a new WinRM connector from a validated configuration, HTTPS transport, and
    /// authentication provider.
    #[must_use]
    pub const fn new(config: WinRmConnectorConfig, transport: T, auth_provider: A) -> Self {
        Self {
            config,
            transport,
            auth_provider,
            session_counter: 0,
        }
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

    fn derive_guid(
        &self,
        domain: &[u8],
        counter_a: u64,
        counter_b: u64,
    ) -> Result<[u8; 16], WinRmError> {
        let mut preimage = Vec::with_capacity(32 + domain.len() + 16);
        preimage.extend_from_slice(&self.config.nonce_seed);
        preimage.extend_from_slice(domain);
        preimage.extend_from_slice(&counter_a.to_be_bytes());
        preimage.extend_from_slice(&counter_b.to_be_bytes());
        let digest = try_sha256(&preimage)
            .map_err(|_| WinRmError::Psrp("failed to derive deterministic psrp guid"))?;
        let mut out = [0u8; 16];
        out.copy_from_slice(&digest.as_bytes()[..16]);
        // Guarantee non-zero GUID (set RFC 4122 version/variant bits; disjoint bitfields)
        out[6] = (out[6] & 0x0F) + 0x40;
        out[8] = (out[8] & 0x3F) + 0x80;
        Ok(out)
    }
}

impl<T, A> WinRmConnector<T, A>
where
    T: WinRmTransport,
    A: WinRmAuthProvider,
{
    fn build_creation_fragments(
        &self,
        rpid: [u8; 16],
        fragmenter: PsrpFragmenter,
    ) -> Result<(Vec<u8>, u64), WinRmError> {
        let cap_msg = PsrpMessage {
            destination: PSRP_DESTINATION_SERVER,
            message_type: PSRP_MSG_SESSION_CAPABILITY,
            rpid,
            pid: [0u8; 16],
            data_xml: String::from(
                "<Obj RefId=\"0\"><MS>\
<Version N=\"protocolversion\">2.3</Version>\
<Version N=\"PSVersion\">2.0</Version>\
<Version N=\"SerializationVersion\">1.1.0.1</Version>\
</MS></Obj>",
            ),
        };
        let init_msg = PsrpMessage {
            destination: PSRP_DESTINATION_SERVER,
            message_type: PSRP_MSG_INIT_RUNSPACEPOOL,
            rpid,
            pid: [0u8; 16],
            data_xml: String::from(
                "<Obj RefId=\"0\"><MS>\
<I32 N=\"MinRunspaces\">1</I32>\
<I32 N=\"MaxRunspaces\">1</I32>\
</MS></Obj>",
            ),
        };
        let mut wire = Vec::new();
        for (obj_id, msg) in [(1u64, cap_msg), (2u64, init_msg)] {
            let encoded_msg = msg.encode()?;
            for frag in fragmenter.fragment(obj_id, &encoded_msg)? {
                wire.extend_from_slice(&frag.encode()?);
            }
        }
        Ok((wire, 3))
    }

    fn send_soap_checked(
        &mut self,
        conn: &mut T::Connection,
        auth_header: Option<&AuthHeader>,
        soap_xml: &[u8],
        verify_mutual_auth: bool,
    ) -> Result<Vec<u8>, WinRmError> {
        let resp = self.transport.post_soap(
            conn,
            WSMAN_HTTP_PATH,
            auth_header.map(AuthHeader::as_str),
            soap_xml,
        )?;
        if verify_mutual_auth {
            self.auth_provider.verify_server_mutual_auth(
                &self.config.auth_mechanism,
                resp.www_authenticate.as_deref(),
            )?;
        }
        if resp.status_code == 401 || resp.status_code == 403 {
            return Err(WinRmError::AuthFailed(
                "winrm peer rejected authentication or authorization",
            ));
        }
        if resp.status_code != 200 {
            if let Err(err @ WinRmError::SoapFault { .. }) = parse_soap_fault(&resp.body) {
                return Err(err);
            }
            return Err(WinRmError::WsMan("winrm peer returned non-200 HTTP status"));
        }
        Ok(resp.body)
    }

    fn run_typed_pipeline(
        &mut self,
        session: &mut WinRmSession<T::Connection>,
        command: TypedWinRmCommand,
        input: &AgentlessStepInput,
    ) -> Result<PipelineFsm, WinRmError> {
        session.pool.require_opened()?;
        let fragmenter = PsrpFragmenter::new(self.config.max_fragment_bytes)?;

        session.next_seq = session
            .next_seq
            .checked_add(1)
            .ok_or(WinRmError::Psrp("session sequence counter overflow"))?;
        let pid = self.derive_guid(b"munio-psrp-pid", self.session_counter, session.next_seq)?;
        let cmd_id = format_guid_uuid_upper(&pid);

        let clixml = command.encode_create_pipeline_clixml(input)?;
        let create_msg = PsrpMessage {
            destination: PSRP_DESTINATION_SERVER,
            message_type: PSRP_MSG_CREATE_PIPELINE,
            rpid: session.pool.rpid(),
            pid,
            data_xml: clixml,
        };
        let encoded_msg = create_msg.encode()?;
        let obj_id = session.next_object_id;
        session.next_object_id = session
            .next_object_id
            .checked_add(1)
            .ok_or(WinRmError::Psrp("psrp object_id counter overflow"))?;

        let mut frag_stream = Vec::new();
        for frag in fragmenter.fragment(obj_id, &encoded_msg)? {
            frag_stream.extend_from_slice(&frag.encode()?);
        }

        let to_url = session.endpoint.wsman_url();
        let cmd_mid = self.next_message_id(session)?;
        let cmd_env = build_command_envelope(
            &to_url,
            &session.resource_uri,
            &cmd_mid,
            &session.shell_id,
            &cmd_id,
            &frag_stream,
        )?;
        let cmd_body = self.send_soap_checked(
            &mut session.conn,
            session.auth_header.as_ref(),
            &cmd_env,
            false,
        )?;
        let cmd_resp = parse_command_response(&cmd_body, &cmd_mid)?;

        let mut pipeline = PipelineFsm::new(session.pool.rpid(), pid)?;
        pipeline.mark_running()?;

        for _ in 0..self.config.max_receive_rounds {
            if pipeline.state().is_terminal() {
                break;
            }
            let recv_mid = self.next_message_id(session)?;
            let recv_env = build_receive_envelope(
                &to_url,
                &session.resource_uri,
                &recv_mid,
                &session.shell_id,
                Some(&cmd_resp.command_id),
            )?;
            let recv_body = self.send_soap_checked(
                &mut session.conn,
                session.auth_header.as_ref(),
                &recv_env,
                false,
            )?;
            let recv_resp = parse_receive_response(&recv_body, &recv_mid)?;
            for chunk in recv_resp.streams {
                if let Some(cid) = &chunk.command_id
                    && cid != &cmd_resp.command_id
                {
                    return Err(WinRmError::WsMan(
                        "ReceiveResponse stream CommandId does not match active pipeline",
                    ));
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

        // Best-effort WS-Man Signal(terminate) cleanup after terminal pipeline state.
        if let Ok(sig_mid) = self.next_message_id(session)
            && let Ok(sig_env) = build_signal_terminate_envelope(
                &to_url,
                &session.resource_uri,
                &sig_mid,
                &session.shell_id,
                &cmd_resp.command_id,
            )
            && let Ok(sig_body) = self.send_soap_checked(
                &mut session.conn,
                session.auth_header.as_ref(),
                &sig_env,
                false,
            )
        {
            let _ = parse_signal_response(&sig_body, &sig_mid);
        }

        Ok(pipeline)
    }

    fn next_message_id(
        &self,
        session: &mut WinRmSession<T::Connection>,
    ) -> Result<String, WinRmError> {
        session.next_seq = session
            .next_seq
            .checked_add(1)
            .ok_or(WinRmError::WsMan("wsman message sequence counter overflow"))?;
        let bytes = self.derive_guid(b"munio-wsman-mid", self.session_counter, session.next_seq)?;
        Ok(format_message_id(&bytes))
    }

    fn best_effort_delete_shell(
        &mut self,
        conn: &mut T::Connection,
        to_url: &str,
        resource_uri: &str,
        auth_header: Option<&AuthHeader>,
        shell_id: &str,
        seq: u64,
    ) {
        if let Ok(mid_bytes) = self.derive_guid(b"munio-wsman-del", self.session_counter, seq) {
            let mid = format_message_id(&mid_bytes);
            if let Ok(env) = build_delete_envelope(to_url, resource_uri, &mid, shell_id)
                && let Ok(body) = self.send_soap_checked(conn, auth_header, &env, false)
            {
                let _ = parse_delete_response(&body, &mid);
            }
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "RunspacePool open helper encapsulates shell initialization state so failure cleanup runs in one place"
    )]
    fn complete_runspace_pool_open(
        &mut self,
        conn: &mut T::Connection,
        to_url: &str,
        resource_uri: &str,
        auth_header: Option<&AuthHeader>,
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
        for _ in 0..self.config.max_receive_rounds {
            if pool.state() == RunspacePoolState::Opened {
                break;
            }
            *seq = seq
                .checked_add(1)
                .ok_or(WinRmError::WsMan("wsman message sequence counter overflow"))?;
            let recv_mid = format_message_id(&self.derive_guid(
                b"munio-wsman-mid",
                self.session_counter,
                *seq,
            )?);
            let recv_env = build_receive_envelope(to_url, resource_uri, &recv_mid, shell_id, None)?;
            let recv_body = self.send_soap_checked(conn, auth_header, &recv_env, false)?;
            let recv_resp = parse_receive_response(&recv_body, &recv_mid)?;
            for chunk in recv_resp.streams {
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

impl<T, A> AgentlessConnector for WinRmConnector<T, A>
where
    T: WinRmTransport,
    A: WinRmAuthProvider,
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

        // 5. Re-verify live TLS observation and compute RFC 5929 channel binding BEFORE requesting
        //    or transmitting any authentication token.
        let channel_binding = match policy.verify_observation(&live_obs) {
            Ok(cb) => cb,
            Err(err) => {
                self.transport.close(conn);
                return Err(err.into());
            }
        };

        // 6. Acquire step-bound auth header (for Kerberos SPNEGO) bound to live channel binding.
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
        self.session_counter = self
            .session_counter
            .checked_add(1)
            .ok_or(WinRmError::Psrp("winrm session counter overflow"))?;
        let rpid = match self.derive_guid(b"munio-psrp-rpid", self.session_counter, 0) {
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
        let create_mid = match self.derive_guid(b"munio-wsman-mid", self.session_counter, seq) {
            Ok(b) => format_message_id(&b),
            Err(err) => {
                self.transport.close(conn);
                return Err(err.into());
            }
        };
        let shell_hint = format_guid_uuid_upper(&rpid);
        let create_env = match build_create_envelope(
            &to_url,
            &resource_uri,
            &create_mid,
            &shell_hint,
            &creation_frags,
        ) {
            Ok(e) => e,
            Err(err) => {
                self.transport.close(conn);
                return Err(err.into());
            }
        };

        let create_body =
            match self.send_soap_checked(&mut conn, auth_header.as_ref(), &create_env, true) {
                Ok(b) => b,
                Err(err) => {
                    self.transport.close(conn);
                    return Err(err.into());
                }
            };
        let create_resp = match parse_create_response(&create_body, &create_mid) {
            Ok(r) => r,
            Err(err) => {
                self.transport.close(conn);
                return Err(err.into());
            }
        };

        let (pool, reassembler) = match self.complete_runspace_pool_open(
            &mut conn,
            &to_url,
            &resource_uri,
            auth_header.as_ref(),
            rpid,
            &create_resp.shell_id,
            create_resp.creation_bytes.as_deref(),
            &mut seq,
        ) {
            Ok(opened) => opened,
            Err(err) => {
                self.best_effort_delete_shell(
                    &mut conn,
                    &to_url,
                    &resource_uri,
                    auth_header.as_ref(),
                    &create_resp.shell_id,
                    seq + 1,
                );
                self.transport.close(conn);
                return Err(err.into());
            }
        };

        Ok(WinRmSession {
            conn,
            endpoint: self.config.endpoint.clone(),
            resource_uri,
            observation: live_obs,
            shell_id: create_resp.shell_id,
            pool,
            reassembler,
            auth_header,
            next_object_id,
            next_seq: seq,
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

    fn execute_step(
        &mut self,
        session: &mut Self::Session,
        input: &AgentlessStepInput,
    ) -> Result<ConnectorStepResult, ExecutionError> {
        let pipeline = match self.run_typed_pipeline(session, TypedWinRmCommand::InvokeStep, input)
        {
            Ok(p) => p,
            Err(WinRmError::ConnectionLost(_)) => return Ok(ConnectorStepResult::ConnectionLost),
            Err(err) => return Err(err.into()),
        };
        if pipeline.state() != PipelineState::Completed || !pipeline.error_records().is_empty() {
            return Ok(ConnectorStepResult::Failed);
        }
        parse_execute_step_output(pipeline.outputs()).map_err(ExecutionError::from)
    }

    fn verify_postcondition(
        &mut self,
        session: &mut Self::Session,
        input: &AgentlessStepInput,
    ) -> Result<PostconditionResult, ExecutionError> {
        let pipeline =
            match self.run_typed_pipeline(session, TypedWinRmCommand::VerifyPostcondition, input) {
                Ok(p) => p,
                Err(WinRmError::ConnectionLost(_)) => {
                    return Ok(PostconditionResult::ConnectionLost);
                }
                Err(err) => return Err(err.into()),
            };
        if pipeline.state() != PipelineState::Completed || !pipeline.error_records().is_empty() {
            return Ok(PostconditionResult::Failed);
        }
        parse_postcondition_output(pipeline.outputs()).map_err(ExecutionError::from)
    }

    fn probe_boot_identity(
        &mut self,
        session: &mut Self::Session,
        input: &AgentlessStepInput,
    ) -> Result<RebootBootObservation, ExecutionError> {
        let pipeline =
            self.run_typed_pipeline(session, TypedWinRmCommand::ProbeBootIdentity, input)?;
        if pipeline.state() != PipelineState::Completed || !pipeline.error_records().is_empty() {
            return Err(
                WinRmError::Psrp("boot-identity probe pipeline did not complete cleanly").into(),
            );
        }
        parse_boot_probe_output(pipeline.outputs()).map_err(ExecutionError::from)
    }

    fn release(&mut self, mut session: Self::Session) {
        let seq = session.next_seq.saturating_add(1);
        let to_url = session.endpoint.wsman_url();
        self.best_effort_delete_shell(
            &mut session.conn,
            &to_url,
            &session.resource_uri,
            session.auth_header.as_ref(),
            &session.shell_id,
            seq,
        );
        session.pool.mark_closed();
        self.transport.close(session.conn);
        // `session.auth_header` drops here, zeroizing its bytes.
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

fn parse_execute_step_output(outputs: &[String]) -> Result<ConnectorStepResult, WinRmError> {
    let map = require_single_json_object(outputs)?;
    let Some(JsonValue::String(status)) = map.get("status") else {
        return Err(WinRmError::Integrity(
            "winrm step output missing string status field",
        ));
    };
    match status.as_str() {
        "applied" => {
            let evidence_digest = parse_digest_field(&map, "evidence_digest")?;
            Ok(ConnectorStepResult::Applied { evidence_digest })
        }
        "reboot_required" => {
            let pre_reboot_boot_digest = parse_digest_field(&map, "pre_reboot_boot_digest")?;
            Ok(ConnectorStepResult::RebootRequired {
                pre_reboot_boot_digest,
            })
        }
        "failed" => Ok(ConnectorStepResult::Failed),
        _ => Err(WinRmError::Integrity(
            "winrm step output contains unrecognized status value",
        )),
    }
}

fn parse_postcondition_output(outputs: &[String]) -> Result<PostconditionResult, WinRmError> {
    let map = require_single_json_object(outputs)?;
    let Some(JsonValue::String(status)) = map.get("status") else {
        return Err(WinRmError::Integrity(
            "winrm postcondition output missing string status field",
        ));
    };
    match status.as_str() {
        "verified" => {
            let evidence_digest = parse_digest_field(&map, "evidence_digest")?;
            Ok(PostconditionResult::Verified { evidence_digest })
        }
        "failed" => Ok(PostconditionResult::Failed),
        _ => Err(WinRmError::Integrity(
            "winrm postcondition output contains unrecognized status value",
        )),
    }
}

fn parse_boot_probe_output(outputs: &[String]) -> Result<RebootBootObservation, WinRmError> {
    let map = require_single_json_object(outputs)?;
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

fn format_guid_uuid_upper(bytes: &[u8; 16]) -> String {
    format!(
        "{:02X}{:02X}{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        bytes[0],
        bytes[1],
        bytes[2],
        bytes[3],
        bytes[4],
        bytes[5],
        bytes[6],
        bytes[7],
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15]
    )
}

#[cfg(test)]
mod tests {
    use munio_approver_verify::subject::ImpactClass;

    use super::*;
    use crate::auth::KerberosSpnegoConfig;
    use crate::psrp::MAX_PSRP_FRAGMENT_BYTES;
    use crate::xml::parse_document;

    #[test]
    fn config_validation_enforces_seed_bounds_and_legacy_refusal() {
        let Some(ep) = WinRmEndpoint::parse("win01.corp.example:5986").ok() else {
            return;
        };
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
                [1u8; 32]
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
                [1u8; 32]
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
                [0u8; 32]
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
                [1u8; 32]
            )
            .is_err()
        );
        let cfg = WinRmConnectorConfig::new(
            ep.clone(),
            krb.clone(),
            JeaEndpointPolicy::default_powershell(),
            MAX_PSRP_FRAGMENT_BYTES,
            DEFAULT_MAX_RECEIVE_ROUNDS,
            [9u8; 32],
        )
        .ok();
        assert!(cfg.is_some());
        if let Some(c) = cfg {
            assert_eq!(c.endpoint(), &ep);
            assert_eq!(c.auth_mechanism(), &krb);
            assert_eq!(c.jea_policy(), &JeaEndpointPolicy::default_powershell());
            assert_eq!(c.max_fragment_bytes(), MAX_PSRP_FRAGMENT_BYTES);
            assert_eq!(c.max_receive_rounds(), DEFAULT_MAX_RECEIVE_ROUNDS);
        }
    }

    #[test]
    fn typed_command_clixml_is_valid_xml_and_rejects_bad_identifiers()
    -> Result<(), Box<dyn std::error::Error>> {
        let valid_input = AgentlessStepInput {
            target_id: String::from("target-win-01"),
            step_id: String::from("step-patch-01"),
            impact_class: ImpactClass::StandardChange,
            plan_digest: Sha512Digest::from_bytes([0x42; 64]),
            sealed_refs: None,
        };
        for cmd in [
            TypedWinRmCommand::InvokeStep,
            TypedWinRmCommand::VerifyPostcondition,
            TypedWinRmCommand::ProbeBootIdentity,
        ] {
            let xml = cmd.encode_create_pipeline_clixml(&valid_input)?;
            assert!(parse_document(xml.as_bytes()).is_ok());
            assert!(xml.contains(cmd.cmdlet_name()));
            assert!(xml.contains("<B N=\"IsScript\">false</B>"));
        }

        let mut bad_target = valid_input.clone();
        bad_target.target_id = String::from("bad;whoami");
        assert!(
            TypedWinRmCommand::InvokeStep
                .encode_create_pipeline_clixml(&bad_target)
                .is_err()
        );

        let mut bad_step = valid_input;
        bad_step.step_id = String::from("bad step");
        assert!(
            TypedWinRmCommand::InvokeStep
                .encode_create_pipeline_clixml(&bad_step)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn structured_output_parsers_validate_status_and_digests_strictly() {
        let digest = Sha512Digest::from_bytes([0x5A; 64]);
        let hex = digest.to_hex();

        assert_eq!(
            parse_execute_step_output(&[format!(
                "{{\"evidence_digest\":\"{hex}\",\"status\":\"applied\"}}"
            )]),
            Ok(ConnectorStepResult::Applied {
                evidence_digest: digest
            })
        );
        assert_eq!(
            parse_execute_step_output(&[format!(
                "{{\"pre_reboot_boot_digest\":\"{hex}\",\"status\":\"reboot_required\"}}"
            )]),
            Ok(ConnectorStepResult::RebootRequired {
                pre_reboot_boot_digest: digest
            })
        );
        assert_eq!(
            parse_execute_step_output(&[String::from("{\"status\":\"failed\"}")]),
            Ok(ConnectorStepResult::Failed)
        );
        assert!(parse_execute_step_output(&[]).is_err());
        assert!(parse_execute_step_output(&[String::from("not json")]).is_err());
        assert!(parse_execute_step_output(&[String::from("{}")]).is_err());
        assert!(parse_execute_step_output(&[String::from("{\"status\":\"applied\"}")]).is_err());
        assert!(parse_execute_step_output(&[String::from("{\"status\":\"unknown\"}")]).is_err());
        assert!(parse_execute_step_output(&[String::from("[]")]).is_err());
        assert!(
            parse_execute_step_output(&[String::from(
                "{\"evidence_digest\":\"not-hex\",\"status\":\"applied\"}"
            )])
            .is_err()
        );

        assert_eq!(
            parse_postcondition_output(&[format!(
                "{{\"evidence_digest\":\"{hex}\",\"status\":\"verified\"}}"
            )]),
            Ok(PostconditionResult::Verified {
                evidence_digest: digest
            })
        );
        assert_eq!(
            parse_postcondition_output(&[String::from("{\"status\":\"failed\"}")]),
            Ok(PostconditionResult::Failed)
        );
        assert!(parse_postcondition_output(&[String::from("{}")]).is_err());
        assert!(parse_postcondition_output(&[String::from("{\"status\":\"other\"}")]).is_err());

        assert_eq!(
            parse_boot_probe_output(&[format!(
                "{{\"boot_digest\":\"{hex}\",\"effect_already_applied\":true}}"
            )]),
            Ok(RebootBootObservation {
                boot_digest: digest,
                effect_already_applied: true,
            })
        );
        assert!(parse_boot_probe_output(&[format!("{{\"boot_digest\":\"{hex}\"}}")]).is_err());
    }

    struct StubTransport {
        responses: Vec<crate::transport::WinRmHttpResponse>,
        seen_message_ids: Vec<String>,
        server_cert_pin: Sha512Digest,
    }

    impl WinRmTransport for StubTransport {
        type Connection = ();

        fn probe_transport(
            &mut self,
            _endpoint: &WinRmEndpoint,
        ) -> Result<crate::transport::WinRmTransportObservation, WinRmError> {
            Ok(crate::transport::WinRmTransportObservation {
                tls_version: munio_execution::TlsVersion::Tls13,
                tls_named_group: String::from("X25519MLKEM768"),
                server_cert_sha512: Some(self.server_cert_pin),
            })
        }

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
            Ok((
                (),
                crate::transport::WinRmTransportObservation {
                    tls_version: munio_execution::TlsVersion::Tls13,
                    tls_named_group: String::from("X25519MLKEM768"),
                    server_cert_sha512: Some(self.server_cert_pin),
                },
            ))
        }

        fn post_soap(
            &mut self,
            _conn: &mut Self::Connection,
            _path: &str,
            _auth_header: Option<&str>,
            soap_xml: &[u8],
        ) -> Result<crate::transport::WinRmHttpResponse, WinRmError> {
            let doc = parse_document(soap_xml)?;
            let mid = doc
                .root
                .child_by_local("Header")
                .and_then(|h| h.child_by_local("MessageID"))
                .map(|m| m.text.clone())
                .unwrap_or_default();
            self.seen_message_ids.push(mid.clone());
            if self.responses.is_empty() {
                return Err(WinRmError::WsMan("stub transport ran out of responses"));
            }
            let mut resp = self.responses.remove(0);
            if let Ok(body_str) = std::str::from_utf8(&resp.body) {
                resp.body = body_str.replace("__RELATES_TO__", &mid).into_bytes();
            }
            Ok(resp)
        }

        fn close(&mut self, _conn: Self::Connection) {}
    }

    struct StubAuth;

    impl WinRmAuthProvider for StubAuth {
        fn initial_header(
            &mut self,
            _mechanism: &WinRmAuthMechanism,
            _endpoint: &WinRmEndpoint,
            _credential: &BoundCredential,
            _channel_binding: &crate::transport::TlsChannelBinding,
        ) -> Result<Option<AuthHeader>, WinRmError> {
            Ok(Some(AuthHeader::new(String::from("Negotiate YII="))?))
        }

        fn verify_server_mutual_auth(
            &mut self,
            _mechanism: &WinRmAuthMechanism,
            _www_authenticate: Option<&str>,
        ) -> Result<(), WinRmError> {
            Ok(())
        }
    }

    fn soap_ok_resp(xml: String) -> crate::transport::WinRmHttpResponse {
        crate::transport::WinRmHttpResponse {
            status_code: 200,
            www_authenticate: Some(String::from("Negotiate oRQ=")),
            content_type: Some(String::from("application/soap+xml;charset=UTF-8")),
            body: xml.into_bytes(),
        }
    }

    fn encode_server_psrp_b64(obj_id: u64, msg: &PsrpMessage) -> Result<String, WinRmError> {
        let encoded = msg.encode()?;
        let frag = crate::psrp::PsrpFragment {
            object_id: obj_id,
            fragment_id: 0,
            flags: crate::psrp::PSRP_FLAG_START | crate::psrp::PSRP_FLAG_END,
            data: encoded,
        };
        Ok(crate::wsman::encode_base64_strict(&frag.encode()?))
    }

    #[test]
    fn derive_guid_and_http500_soap_fault_and_multiround_bounds()
    -> Result<(), Box<dyn std::error::Error>> {
        let ep = WinRmEndpoint::parse("win01.corp.example:5986")?;
        let pin = Sha512Digest::from_bytes([0x44; 64]);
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
            2,
            [0x37; 32],
        )?;
        let fault_xml = b"<s:Envelope><s:Header/><s:Body>\
            <s:Fault><s:Code><s:Value>s:Receiver</s:Value><s:Subcode><s:Value>w:InternalError</s:Value></s:Subcode></s:Code>\
            <s:Reason><s:Text>shell crashed</s:Text></s:Reason></s:Fault>\
            </s:Body></s:Envelope>"
            .to_vec();
        let mut conn_engine = WinRmConnector::new(
            cfg.clone(),
            StubTransport {
                responses: vec![
                    crate::transport::WinRmHttpResponse {
                        status_code: 500,
                        www_authenticate: None,
                        content_type: Some(String::from("application/soap+xml")),
                        body: fault_xml,
                    },
                    crate::transport::WinRmHttpResponse {
                        status_code: 500,
                        www_authenticate: None,
                        content_type: None,
                        body: Vec::new(),
                    },
                ],
                seen_message_ids: Vec::new(),
                server_cert_pin: pin,
            },
            StubAuth,
        );

        // 1. Verify derive_guid sets exact RFC 4122 v4 version/variant bits across 32 seeds.
        let mut saw_upper_6_nonzero = false;
        let mut saw_lower_6_nonzero = false;
        let mut saw_upper_8_nonzero = false;
        let mut saw_lower_8_nonzero = false;
        for c in 0u64..32 {
            let g = conn_engine.derive_guid(b"munio-test", 1, c)?;
            let mut pre = Vec::new();
            pre.extend_from_slice(&[0x37; 32]);
            pre.extend_from_slice(b"munio-test");
            pre.extend_from_slice(&1u64.to_be_bytes());
            pre.extend_from_slice(&c.to_be_bytes());
            let raw = try_sha256(&pre)?;
            let raw_b = raw.as_bytes();
            assert_eq!(g[6], (raw_b[6] & 0x0F) | 0x40);
            assert_eq!(g[8], (raw_b[8] & 0x3F) | 0x80);
            saw_upper_6_nonzero |= (raw_b[6] & 0xF0) != 0;
            saw_lower_6_nonzero |= (raw_b[6] & 0x0F) != 0;
            saw_upper_8_nonzero |= (raw_b[8] & 0xC0) != 0;
            saw_lower_8_nonzero |= (raw_b[8] & 0x3F) != 0;
        }
        assert!(
            saw_upper_6_nonzero
                && saw_lower_6_nonzero
                && saw_upper_8_nonzero
                && saw_lower_8_nonzero
        );

        // 2. HTTP 500 with SOAP Fault surfaces WinRmError::SoapFault; empty body returns WsMan.
        let dummy_soap = b"<s:Envelope><s:Header><a:MessageID>uuid:1</a:MessageID></s:Header><s:Body/></s:Envelope>";
        let mut unit_conn = ();
        assert_eq!(
            conn_engine.send_soap_checked(&mut unit_conn, None, dummy_soap, false),
            Err(WinRmError::SoapFault {
                code: String::from("w:InternalError"),
                reason: String::from("shell crashed"),
            })
        );
        assert!(matches!(
            conn_engine.send_soap_checked(&mut unit_conn, None, dummy_soap, false),
            Err(WinRmError::WsMan(_))
        ));

        // 3. Two-round RunspacePool open verifies distinct sequential MessageIDs, and failed open
        //    verifies Delete cleanup uses seq + 1 (not seq - 1 or seq * 1).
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
        let obs = crate::transport::WinRmTransportObservation {
            tls_version: munio_execution::TlsVersion::Tls13,
            tls_named_group: String::from("X25519MLKEM768"),
            server_cert_sha512: Some(pin),
        };
        let app_ctx = munio_execution::TransportAppraisalContext {
            tenant_id: &tenant_id,
            crypto_profile: munio_crypto::registry::CryptoProfile::HybridDefenseInDepth,
            target_id: "target-win-01",
            impact_class: ImpactClass::Observe,
            plan_digest: None,
            authorized_target_set: None,
            now_unix: 1_700_000_000,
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
            String::from("step-boot-err"),
            String::from("target-win-01"),
            1_700_000_000,
            1_700_000_300,
            Sha512Digest::from_bytes([0x22; 64]),
        )?;

        let rpid1 = conn_engine.derive_guid(b"munio-psrp-rpid", 1, 0)?;
        let cap_b64 = encode_server_psrp_b64(
            1,
            &PsrpMessage {
                destination: crate::psrp::PSRP_DESTINATION_CLIENT,
                message_type: crate::psrp::PSRP_MSG_SESSION_CAPABILITY,
                rpid: rpid1,
                pid: [0u8; 16],
                data_xml: String::from(
                    "<Obj><MS><Version N=\"protocolversion\">2.3</Version></MS></Obj>",
                ),
            },
        )?;
        let open_b64 = encode_server_psrp_b64(
            2,
            &PsrpMessage {
                destination: crate::psrp::PSRP_DESTINATION_CLIENT,
                message_type: crate::psrp::PSRP_MSG_RUNSPACEPOOL_STATE,
                rpid: rpid1,
                pid: [0u8; 16],
                data_xml: String::from("<Obj><MS><I32 N=\"RunspaceState\">2</I32></MS></Obj>"),
            },
        )?;
        let create_resp = String::from(
            "<s:Envelope><s:Header><a:RelatesTo>__RELATES_TO__</a:RelatesTo></s:Header>\
            <s:Body><rsp:Shell><rsp:ShellId>shell-unit-1</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>",
        );
        let recv_cap = format!(
            "<s:Envelope><s:Header><a:RelatesTo>__RELATES_TO__</a:RelatesTo></s:Header>\
            <s:Body><rsp:ReceiveResponse><rsp:Stream Name=\"stdout\">{cap_b64}</rsp:Stream></rsp:ReceiveResponse></s:Body></s:Envelope>"
        );
        let recv_open = format!(
            "<s:Envelope><s:Header><a:RelatesTo>__RELATES_TO__</a:RelatesTo></s:Header>\
            <s:Body><rsp:ReceiveResponse><rsp:Stream Name=\"stdout\">{open_b64}</rsp:Stream></rsp:ReceiveResponse></s:Body></s:Envelope>"
        );
        let empty_ok = String::from(
            "<s:Envelope><s:Header><a:RelatesTo>__RELATES_TO__</a:RelatesTo></s:Header><s:Body/></s:Envelope>",
        );

        // 3a. Open succeeds on exact round 2 with distinct MessageIDs across rounds 1 and 2.
        let mut two_round_open = WinRmConnector::new(
            cfg.clone(),
            StubTransport {
                responses: vec![
                    soap_ok_resp(create_resp.clone()),
                    soap_ok_resp(recv_cap.clone()),
                    soap_ok_resp(recv_open),
                    soap_ok_resp(empty_ok.clone()),
                ],
                seen_message_ids: Vec::new(),
                server_cert_pin: pin,
            },
            StubAuth,
        );
        let sess = two_round_open.acquire(&appraisal, &cred)?;
        assert_eq!(two_round_open.transport.seen_message_ids.len(), 3);
        assert_ne!(
            two_round_open.transport.seen_message_ids[1],
            two_round_open.transport.seen_message_ids[2]
        );
        two_round_open.release(sess);

        // 3b. Open fails after 2 rounds without Opened -> sends Delete using seq + 1.
        let mut fail_open = WinRmConnector::new(
            cfg.clone(),
            StubTransport {
                responses: vec![
                    soap_ok_resp(create_resp.clone()),
                    soap_ok_resp(recv_cap),
                    soap_ok_resp(String::from(
                        "<s:Envelope><s:Header><a:RelatesTo>__RELATES_TO__</a:RelatesTo></s:Header>\
                        <s:Body><rsp:ReceiveResponse/></s:Body></s:Envelope>",
                    )),
                    soap_ok_resp(empty_ok.clone()),
                ],
                seen_message_ids: Vec::new(),
                server_cert_pin: pin,
            },
            StubAuth,
        );
        assert!(fail_open.acquire(&appraisal, &cred).is_err());
        assert_eq!(fail_open.transport.seen_message_ids.len(), 4);
        let expected_del_mid =
            format_message_id(&fail_open.derive_guid(b"munio-wsman-del", 1, 4)?);
        assert_eq!(fail_open.transport.seen_message_ids[3], expected_del_mid);

        // 4. probe_boot_identity fails closed when pipeline reaches Completed WITH an ErrorRecord.
        let mut boot_err_conn = WinRmConnector::new(
            cfg,
            StubTransport {
                responses: Vec::new(),
                seen_message_ids: Vec::new(),
                server_cert_pin: pin,
            },
            StubAuth,
        );
        let rpid_b = boot_err_conn.derive_guid(b"munio-psrp-rpid", 1, 0)?;
        let pid_b = boot_err_conn.derive_guid(b"munio-psrp-pid", 1, 3)?;
        let cmd_id_b = format_guid_uuid_upper(&pid_b);
        let cap_open_b64 = {
            let m1 = PsrpMessage {
                destination: crate::psrp::PSRP_DESTINATION_CLIENT,
                message_type: crate::psrp::PSRP_MSG_SESSION_CAPABILITY,
                rpid: rpid_b,
                pid: [0u8; 16],
                data_xml: String::from(
                    "<Obj><MS><Version N=\"protocolversion\">2.3</Version></MS></Obj>",
                ),
            }
            .encode()?;
            let m2 = PsrpMessage {
                destination: crate::psrp::PSRP_DESTINATION_CLIENT,
                message_type: crate::psrp::PSRP_MSG_RUNSPACEPOOL_STATE,
                rpid: rpid_b,
                pid: [0u8; 16],
                data_xml: String::from("<Obj><MS><I32 N=\"RunspaceState\">2</I32></MS></Obj>"),
            }
            .encode()?;
            let mut raw = crate::psrp::PsrpFragment {
                object_id: 1,
                fragment_id: 0,
                flags: crate::psrp::PSRP_FLAG_START | crate::psrp::PSRP_FLAG_END,
                data: m1,
            }
            .encode()?;
            raw.extend_from_slice(
                &crate::psrp::PsrpFragment {
                    object_id: 2,
                    fragment_id: 0,
                    flags: crate::psrp::PSRP_FLAG_START | crate::psrp::PSRP_FLAG_END,
                    data: m2,
                }
                .encode()?,
            );
            crate::wsman::encode_base64_strict(&raw)
        };
        let boot_json = format!(
            "{{\"boot_digest\":\"{}\",\"effect_already_applied\":true}}",
            Sha512Digest::from_bytes([0x55; 64]).to_hex()
        );
        let boot_out_b64 = encode_server_psrp_b64(
            3,
            &PsrpMessage {
                destination: crate::psrp::PSRP_DESTINATION_CLIENT,
                message_type: crate::psrp::PSRP_MSG_PIPELINE_OUTPUT,
                rpid: rpid_b,
                pid: pid_b,
                data_xml: format!("<S>{}</S>", crate::xml::escape_xml_text(&boot_json)?),
            },
        )?;
        let err_rec_b64 = encode_server_psrp_b64(
            4,
            &PsrpMessage {
                destination: crate::psrp::PSRP_DESTINATION_CLIENT,
                message_type: crate::psrp::PSRP_MSG_ERROR_RECORD,
                rpid: rpid_b,
                pid: pid_b,
                data_xml: String::from("<S>non-terminating probe error</S>"),
            },
        )?;
        let done_b64 = encode_server_psrp_b64(
            5,
            &PsrpMessage {
                destination: crate::psrp::PSRP_DESTINATION_CLIENT,
                message_type: crate::psrp::PSRP_MSG_PIPELINE_STATE,
                rpid: rpid_b,
                pid: pid_b,
                data_xml: String::from("<Obj><MS><I32 N=\"PipelineState\">4</I32></MS></Obj>"),
            },
        )?;
        boot_err_conn.transport.responses = vec![
            soap_ok_resp(create_resp),
            soap_ok_resp(format!(
                "<s:Envelope><s:Header><a:RelatesTo>__RELATES_TO__</a:RelatesTo></s:Header>\
                <s:Body><rsp:ReceiveResponse><rsp:Stream Name=\"stdout\">{cap_open_b64}</rsp:Stream></rsp:ReceiveResponse></s:Body></s:Envelope>"
            )),
            soap_ok_resp(format!(
                "<s:Envelope><s:Header><a:RelatesTo>__RELATES_TO__</a:RelatesTo></s:Header>\
                <s:Body><rsp:CommandResponse><rsp:CommandId>{cmd_id_b}</rsp:CommandId></rsp:CommandResponse></s:Body></s:Envelope>"
            )),
            soap_ok_resp(format!(
                "<s:Envelope><s:Header><a:RelatesTo>__RELATES_TO__</a:RelatesTo></s:Header>\
                <s:Body><rsp:ReceiveResponse>\
                <rsp:Stream Name=\"stdout\" CommandId=\"{cmd_id_b}\">{boot_out_b64}</rsp:Stream>\
                <rsp:Stream Name=\"stdout\" CommandId=\"{cmd_id_b}\">{err_rec_b64}</rsp:Stream>\
                </rsp:ReceiveResponse></s:Body></s:Envelope>"
            )),
            soap_ok_resp(format!(
                "<s:Envelope><s:Header><a:RelatesTo>__RELATES_TO__</a:RelatesTo></s:Header>\
                <s:Body><rsp:ReceiveResponse>\
                <rsp:Stream Name=\"stdout\" CommandId=\"{cmd_id_b}\">{done_b64}</rsp:Stream>\
                </rsp:ReceiveResponse></s:Body></s:Envelope>"
            )),
            soap_ok_resp(empty_ok.clone()),
            soap_ok_resp(empty_ok),
        ];
        let mut boot_sess = boot_err_conn.acquire(&appraisal, &cred)?;
        let step_input = AgentlessStepInput {
            target_id: String::from("target-win-01"),
            step_id: String::from("step-boot-err"),
            impact_class: ImpactClass::Observe,
            plan_digest,
            sealed_refs: None,
        };
        assert!(
            boot_err_conn
                .probe_boot_identity(&mut boot_sess, &step_input)
                .is_err()
        );
        boot_err_conn.release(boot_sess);
        Ok(())
    }
}
