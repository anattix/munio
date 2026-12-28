//! End-to-end WinRM / WS-Man SOAP 1.2 / `[MS-PSRP]` rev 21.0 integration tests covering
//! Kerberos SPNEGO + RFC 5929 channel binding, JEA constrained endpoints, client-certificate
//! mTLS binding, TLS 1.3 hybrid-PQ floor enforcement, server-certificate pin re-verification,
//! reboot-spanning boot-identity probing, mid-flight `ConnectionLost`, and hostile peer attacks.

use std::collections::VecDeque;

use munio_approver_verify::subject::ImpactClass;
use munio_approver_verify::verifier::TrustedEpochFloors;
use munio_connector_winrm::{
    AuthHeader, ClientCertBinding, DEFAULT_MAX_RECEIVE_ROUNDS, JeaEndpointPolicy,
    KerberosSpnegoConfig, MAX_PSRP_FRAGMENT_BYTES, PSRP_DESTINATION_CLIENT, PSRP_MSG_ERROR_RECORD,
    PSRP_MSG_PIPELINE_OUTPUT, PSRP_MSG_PIPELINE_STATE, PSRP_MSG_RUNSPACEPOOL_STATE,
    PSRP_MSG_SESSION_CAPABILITY, PsrpFragmenter, PsrpMessage, PsrpReassembler, RunspacePoolState,
    TlsChannelBinding, WinRmAuthMechanism, WinRmAuthProvider, WinRmConnector, WinRmConnectorConfig,
    WinRmEndpoint, WinRmError, WinRmHttpResponse, WinRmTlsPolicy, WinRmTransport,
    WinRmTransportObservation, decode_base64_strict, decode_http_soap_response,
    encode_base64_strict, encode_http_soap_request, parse_document,
};
use munio_contracts::digest::Sha512Digest;
use munio_contracts::ids::TenantId;
use munio_crypto::registry::CryptoProfile;
use munio_execution::{
    AgentlessConnector, AgentlessStepInput, BoundCredential, ConnectorCryptoFloor,
    ConnectorProfile, ConnectorStepResult, ConnectorTransport, ExecutionError, LIMIT_WINRM_PQ,
    PostconditionResult, RebootBootObservation, TlsVersion, TransportAppraisalContext,
    TransportAppraisalInput, VerifiedTransportAppraisal, appraise_transport_floor,
};

const WSMAN_NS: &str = "http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd";
const SHELL_NS: &str = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell";
const ADDRESSING_NS: &str = "http://schemas.xmlsoap.org/ws/2004/08/addressing";
const SOAP_NS: &str = "http://www.w3.org/2003/05/soap-envelope";

const ACTION_CREATE: &str = "http://schemas.xmlsoap.org/ws/2004/09/transfer/Create";
const ACTION_DELETE: &str = "http://schemas.xmlsoap.org/ws/2004/09/transfer/Delete";
const ACTION_COMMAND: &str = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Command";
const ACTION_RECEIVE: &str = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Receive";
const ACTION_SIGNAL: &str = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Signal";

#[derive(Debug, Clone)]
enum ScriptedReply {
    Normal,
    InlineRunspaceOpen,
    HttpStatus(u16, Vec<u8>),
    ConnectionLost,
    RawXml(Vec<u8>),
    WrongRelatesTo,
    WrongCommandId,
    WrongPidInOutput,
    ErrorRecord,
    PipelineFailedState,
    PrematureCommandDone,
    EmptyReceiveLoop,
    MissingMutualAuthHeader,
}

#[derive(Debug, Clone)]
struct MockConn {
    id: u64,
    closed: bool,
}

struct MockWinRmServer {
    live_obs: WinRmTransportObservation,
    connect_calls: usize,
    close_calls: usize,
    post_calls: usize,
    delete_calls: usize,
    signal_calls: usize,
    last_resource_uri: Option<String>,
    last_auth_header: Option<String>,
    captured_commands_clixml: Vec<String>,
    next_conn_id: u64,
    server_obj_id: u64,
    active_rpid: [u8; 16],
    active_pid: [u8; 16],
    active_shell_id: String,
    active_command_id: String,
    step_outputs: VecDeque<String>,
    pending_receive_chunks: VecDeque<(Option<String>, Vec<u8>, bool)>,
    reply_override: ScriptedReply,
    fail_on_action: Option<&'static str>,
    response_frag_size: usize,
}

impl MockWinRmServer {
    fn new(live_obs: WinRmTransportObservation) -> Self {
        Self {
            live_obs,
            connect_calls: 0,
            close_calls: 0,
            post_calls: 0,
            delete_calls: 0,
            signal_calls: 0,
            last_resource_uri: None,
            last_auth_header: None,
            captured_commands_clixml: Vec::new(),
            next_conn_id: 0,
            server_obj_id: 100,
            active_rpid: [0u8; 16],
            active_pid: [0u8; 16],
            active_shell_id: String::from("SHELL-MOCK-0001"),
            active_command_id: String::from("CMD-MOCK-0001"),
            step_outputs: VecDeque::new(),
            pending_receive_chunks: VecDeque::new(),
            reply_override: ScriptedReply::Normal,
            fail_on_action: None,
            response_frag_size: 48,
        }
    }

    fn push_output(&mut self, json: String) {
        self.step_outputs.push_back(json);
    }

    fn encode_psrp_fragments(&mut self, msg: &PsrpMessage) -> Result<Vec<u8>, WinRmError> {
        self.server_obj_id += 1;
        let raw = msg.encode()?;
        let frag = PsrpFragmenter::new(self.response_frag_size)?;
        let mut wire = Vec::new();
        for f in frag.fragment(self.server_obj_id, &raw)? {
            wire.extend_from_slice(&f.encode()?);
        }
        Ok(wire)
    }

    fn build_open_pool_wire(&mut self) -> Result<Vec<u8>, WinRmError> {
        let cap = PsrpMessage {
            destination: PSRP_DESTINATION_CLIENT,
            message_type: PSRP_MSG_SESSION_CAPABILITY,
            rpid: self.active_rpid,
            pid: [0u8; 16],
            data_xml: String::from(
                "<Obj RefId=\"0\"><MS><Version N=\"protocolversion\">2.3</Version></MS></Obj>",
            ),
        };
        let opened = PsrpMessage {
            destination: PSRP_DESTINATION_CLIENT,
            message_type: PSRP_MSG_RUNSPACEPOOL_STATE,
            rpid: self.active_rpid,
            pid: [0u8; 16],
            data_xml: String::from(
                "<Obj RefId=\"0\"><MS><I32 N=\"RunspaceState\">2</I32></MS></Obj>",
            ),
        };
        let mut wire = self.encode_psrp_fragments(&cap)?;
        wire.extend_from_slice(&self.encode_psrp_fragments(&opened)?);
        Ok(wire)
    }

    fn parse_client_psrp_messages(b64: &str) -> Result<Vec<PsrpMessage>, WinRmError> {
        let wire = decode_base64_strict(b64).map_err(|_| WinRmError::WsMan("bad client base64"))?;
        let mut reasm = PsrpReassembler::new();
        let mut out = Vec::new();
        let mut pos = 0usize;
        while pos < wire.len() {
            let Some(len_slice) = wire.get(pos + 17..pos + 21) else {
                return Err(WinRmError::Psrp("truncated client fragment"));
            };
            let mut len_arr = [0u8; 4];
            len_arr.copy_from_slice(len_slice);
            let blob_len = usize::try_from(u32::from_be_bytes(len_arr))
                .map_err(|_| WinRmError::Psrp("length overflow"))?;
            let end = pos + 21 + blob_len;
            let Some(frag_bytes) = wire.get(pos..end) else {
                return Err(WinRmError::Psrp("truncated client fragment payload"));
            };
            let frag = munio_connector_winrm::PsrpFragment::decode_single(frag_bytes)?;
            if let Some(full) = reasm.push(frag)? {
                out.push(PsrpMessage::decode(&full)?);
            }
            pos = end;
        }
        Ok(out)
    }

    fn make_response_envelope(relates_to: &str, body_inner: &str) -> Vec<u8> {
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
<s:Envelope xmlns:s=\"{SOAP_NS}\" xmlns:a=\"{ADDRESSING_NS}\" xmlns:w=\"{WSMAN_NS}\" xmlns:rsp=\"{SHELL_NS}\">\
<s:Header><a:RelatesTo>{relates_to}</a:RelatesTo></s:Header>\
<s:Body>{body_inner}</s:Body>\
</s:Envelope>"
        )
        .into_bytes()
    }
}

impl WinRmTransport for MockWinRmServer {
    type Connection = MockConn;

    fn probe_transport(
        &mut self,
        _endpoint: &WinRmEndpoint,
    ) -> Result<WinRmTransportObservation, WinRmError> {
        Ok(self.live_obs.clone())
    }

    fn connect(
        &mut self,
        _endpoint: &WinRmEndpoint,
        _policy: &WinRmTlsPolicy,
        _client_cert: Option<&ClientCertBinding>,
    ) -> Result<(Self::Connection, WinRmTransportObservation), WinRmError> {
        self.connect_calls += 1;
        self.next_conn_id += 1;
        Ok((
            MockConn {
                id: self.next_conn_id,
                closed: false,
            },
            self.live_obs.clone(),
        ))
    }

    fn post_soap(
        &mut self,
        conn: &mut Self::Connection,
        _path: &str,
        auth_header: Option<&str>,
        soap_xml: &[u8],
    ) -> Result<WinRmHttpResponse, WinRmError> {
        if conn.closed || conn.id == 0 {
            return Err(WinRmError::ConnectionLost("connection already closed"));
        }
        self.post_calls += 1;
        self.last_auth_header = auth_header.map(ToOwned::to_owned);

        let doc = parse_document(soap_xml)?;
        let header = doc
            .root
            .child_by_local("Header")
            .ok_or(WinRmError::WsMan("mock server missing Header"))?;
        let body = doc
            .root
            .child_by_local("Body")
            .ok_or(WinRmError::WsMan("mock server missing Body"))?;
        let action = header
            .child_by_local("Action")
            .ok_or(WinRmError::WsMan("mock server missing Action"))?
            .text
            .clone();
        let message_id = header
            .child_by_local("MessageID")
            .ok_or(WinRmError::WsMan("mock server missing MessageID"))?
            .text
            .clone();
        if let Some(res_uri) = header.child_by_local("ResourceURI") {
            self.last_resource_uri = Some(res_uri.text.clone());
        }

        let applies = self.fail_on_action.is_none_or(|target| target == action);
        if applies {
            match &self.reply_override {
                ScriptedReply::ConnectionLost => {
                    return Err(WinRmError::ConnectionLost("simulated network drop"));
                }
                ScriptedReply::HttpStatus(code, raw) => {
                    return Ok(WinRmHttpResponse {
                        status_code: *code,
                        www_authenticate: Some(String::from("Negotiate oRswGaADCgEAoxIEEAEAAAB==")),
                        content_type: Some(String::from("application/soap+xml;charset=UTF-8")),
                        body: raw.clone(),
                    });
                }
                ScriptedReply::RawXml(raw) => {
                    return Ok(WinRmHttpResponse {
                        status_code: 200,
                        www_authenticate: Some(String::from("Negotiate oRswGaADCgEAoxIEEAEAAAB==")),
                        content_type: Some(String::from("application/soap+xml;charset=UTF-8")),
                        body: raw.clone(),
                    });
                }
                _ => {}
            }
        }

        let relates = if applies && matches!(self.reply_override, ScriptedReply::WrongRelatesTo) {
            String::from("uuid:00000000-0000-0000-0000-000000000000")
        } else {
            message_id
        };

        let www_auth =
            if applies && matches!(self.reply_override, ScriptedReply::MissingMutualAuthHeader) {
                None
            } else {
                Some(String::from("Negotiate oRswGaADCgEAoxIEEAEAAAB=="))
            };

        match action.as_str() {
            ACTION_CREATE => {
                let shell = body
                    .child_by_local("Shell")
                    .ok_or(WinRmError::WsMan("missing Shell"))?;
                let creation_b64 = shell
                    .child_by_local("creationXml")
                    .ok_or(WinRmError::WsMan("missing creationXml"))?
                    .text
                    .clone();
                let msgs = Self::parse_client_psrp_messages(&creation_b64)?;
                if let Some(first) = msgs.first() {
                    self.active_rpid = first.rpid;
                }
                let open_wire = self.build_open_pool_wire()?;
                let body_inner = if matches!(self.reply_override, ScriptedReply::InlineRunspaceOpen)
                {
                    let b64 = encode_base64_strict(&open_wire);
                    format!(
                        "<rsp:Shell><rsp:ShellId>{}</rsp:ShellId><creationXml>{b64}</creationXml></rsp:Shell>",
                        self.active_shell_id
                    )
                } else {
                    if !matches!(self.reply_override, ScriptedReply::EmptyReceiveLoop) {
                        self.pending_receive_chunks
                            .push_back((None, open_wire, false));
                    }
                    format!(
                        "<rsp:Shell><rsp:ShellId>{}</rsp:ShellId></rsp:Shell>",
                        self.active_shell_id
                    )
                };
                Ok(WinRmHttpResponse {
                    status_code: 200,
                    www_authenticate: www_auth,
                    content_type: Some(String::from("application/soap+xml;charset=UTF-8")),
                    body: Self::make_response_envelope(&relates, &body_inner),
                })
            }
            ACTION_COMMAND => {
                let cmd_line = body
                    .child_by_local("CommandLine")
                    .ok_or(WinRmError::WsMan("missing CommandLine"))?;
                let args_b64 = cmd_line
                    .child_by_local("Arguments")
                    .ok_or(WinRmError::WsMan("missing Arguments"))?
                    .text
                    .clone();
                let msgs = Self::parse_client_psrp_messages(&args_b64)?;
                if let Some(first) = msgs.first() {
                    self.active_pid = first.pid;
                    self.captured_commands_clixml.push(first.data_xml.clone());
                }

                let out_json = self
                    .step_outputs
                    .pop_front()
                    .unwrap_or_else(|| String::from("{\"status\":\"failed\"}"));

                match self.reply_override {
                    ScriptedReply::WrongPidInOutput => {
                        let mut bad_pid = self.active_pid;
                        bad_pid[0] ^= 0xFF;
                        let out_msg = PsrpMessage {
                            destination: PSRP_DESTINATION_CLIENT,
                            message_type: PSRP_MSG_PIPELINE_OUTPUT,
                            rpid: self.active_rpid,
                            pid: bad_pid,
                            data_xml: format!(
                                "<S>{}</S>",
                                munio_connector_winrm::escape_xml_text(&out_json)?
                            ),
                        };
                        let wire = self.encode_psrp_fragments(&out_msg)?;
                        self.pending_receive_chunks.push_back((
                            Some(self.active_command_id.clone()),
                            wire,
                            true,
                        ));
                    }
                    ScriptedReply::ErrorRecord => {
                        let err_msg = PsrpMessage {
                            destination: PSRP_DESTINATION_CLIENT,
                            message_type: PSRP_MSG_ERROR_RECORD,
                            rpid: self.active_rpid,
                            pid: self.active_pid,
                            data_xml: String::from(
                                "<Obj RefId=\"0\"><MS><S N=\"Exception\">access denied</S></MS></Obj>",
                            ),
                        };
                        let done_msg = PsrpMessage {
                            destination: PSRP_DESTINATION_CLIENT,
                            message_type: PSRP_MSG_PIPELINE_STATE,
                            rpid: self.active_rpid,
                            pid: self.active_pid,
                            data_xml: String::from(
                                "<Obj RefId=\"0\"><MS><I32 N=\"PipelineState\">4</I32></MS></Obj>",
                            ),
                        };
                        let mut wire = self.encode_psrp_fragments(&err_msg)?;
                        wire.extend_from_slice(&self.encode_psrp_fragments(&done_msg)?);
                        self.pending_receive_chunks.push_back((
                            Some(self.active_command_id.clone()),
                            wire,
                            true,
                        ));
                    }
                    ScriptedReply::PipelineFailedState => {
                        let fail_msg = PsrpMessage {
                            destination: PSRP_DESTINATION_CLIENT,
                            message_type: PSRP_MSG_PIPELINE_STATE,
                            rpid: self.active_rpid,
                            pid: self.active_pid,
                            data_xml: String::from(
                                "<Obj RefId=\"0\"><MS><I32 N=\"PipelineState\">5</I32></MS></Obj>",
                            ),
                        };
                        let wire = self.encode_psrp_fragments(&fail_msg)?;
                        self.pending_receive_chunks.push_back((
                            Some(self.active_command_id.clone()),
                            wire,
                            true,
                        ));
                    }
                    ScriptedReply::PrematureCommandDone => {
                        self.pending_receive_chunks.push_back((
                            Some(self.active_command_id.clone()),
                            Vec::new(),
                            true,
                        ));
                    }
                    ScriptedReply::EmptyReceiveLoop => {}
                    _ => {
                        let out_msg = PsrpMessage {
                            destination: PSRP_DESTINATION_CLIENT,
                            message_type: PSRP_MSG_PIPELINE_OUTPUT,
                            rpid: self.active_rpid,
                            pid: self.active_pid,
                            data_xml: format!(
                                "<S>{}</S>",
                                munio_connector_winrm::escape_xml_text(&out_json)?
                            ),
                        };
                        let done_msg = PsrpMessage {
                            destination: PSRP_DESTINATION_CLIENT,
                            message_type: PSRP_MSG_PIPELINE_STATE,
                            rpid: self.active_rpid,
                            pid: self.active_pid,
                            data_xml: String::from(
                                "<Obj RefId=\"0\"><MS><I32 N=\"PipelineState\">4</I32></MS></Obj>",
                            ),
                        };
                        let out_wire = self.encode_psrp_fragments(&out_msg)?;
                        let done_wire = self.encode_psrp_fragments(&done_msg)?;
                        // Split across two Receive rounds to exercise multi-round streaming!
                        self.pending_receive_chunks.push_back((
                            Some(self.active_command_id.clone()),
                            out_wire,
                            false,
                        ));
                        self.pending_receive_chunks.push_back((
                            Some(self.active_command_id.clone()),
                            done_wire,
                            true,
                        ));
                    }
                }

                let body_inner = format!(
                    "<rsp:CommandResponse><rsp:CommandId>{}</rsp:CommandId></rsp:CommandResponse>",
                    self.active_command_id
                );
                Ok(WinRmHttpResponse {
                    status_code: 200,
                    www_authenticate: www_auth,
                    content_type: Some(String::from("application/soap+xml;charset=UTF-8")),
                    body: Self::make_response_envelope(&relates, &body_inner),
                })
            }
            ACTION_RECEIVE => {
                let (stream_xml, state_xml) = if let Some((cmd_id, wire, done)) =
                    self.pending_receive_chunks.pop_front()
                {
                    let stream = if wire.is_empty() {
                        String::new()
                    } else {
                        let b64 = encode_base64_strict(&wire);
                        let effective_cmd_id =
                            if matches!(self.reply_override, ScriptedReply::WrongCommandId) {
                                Some(String::from("CMD-OTHER-9999"))
                            } else {
                                cmd_id.clone()
                            };
                        match effective_cmd_id {
                            Some(cid) => {
                                format!(
                                    "<rsp:Stream Name=\"stdout\" CommandId=\"{cid}\">{b64}</rsp:Stream>"
                                )
                            }
                            None => format!("<rsp:Stream Name=\"stdout\">{b64}</rsp:Stream>"),
                        }
                    };
                    let state_uri = if done {
                        "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done"
                    } else {
                        "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Running"
                    };
                    let st = match cmd_id {
                        Some(cid) => {
                            format!("<rsp:CommandState CommandId=\"{cid}\" State=\"{state_uri}\"/>")
                        }
                        None => String::new(),
                    };
                    (stream, st)
                } else {
                    (
                        String::new(),
                        format!(
                            "<rsp:CommandState CommandId=\"{}\" State=\"http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Running\"/>",
                            self.active_command_id
                        ),
                    )
                };
                let body_inner =
                    format!("<rsp:ReceiveResponse>{stream_xml}{state_xml}</rsp:ReceiveResponse>");
                Ok(WinRmHttpResponse {
                    status_code: 200,
                    www_authenticate: www_auth,
                    content_type: Some(String::from("application/soap+xml;charset=UTF-8")),
                    body: Self::make_response_envelope(&relates, &body_inner),
                })
            }
            ACTION_SIGNAL => {
                self.signal_calls += 1;
                Ok(WinRmHttpResponse {
                    status_code: 200,
                    www_authenticate: www_auth,
                    content_type: Some(String::from("application/soap+xml;charset=UTF-8")),
                    body: Self::make_response_envelope(&relates, "<rsp:SignalResponse/>"),
                })
            }
            ACTION_DELETE => {
                self.delete_calls += 1;
                Ok(WinRmHttpResponse {
                    status_code: 200,
                    www_authenticate: www_auth,
                    content_type: Some(String::from("application/soap+xml;charset=UTF-8")),
                    body: Self::make_response_envelope(&relates, ""),
                })
            }
            _ => Err(WinRmError::WsMan("unexpected WS-Man action in mock server")),
        }
    }

    fn close(&mut self, _conn: Self::Connection) {
        self.close_calls += 1;
    }
}

struct MockAuthProvider {
    initial_calls: usize,
    mutual_verify_calls: usize,
    last_channel_binding: Option<TlsChannelBinding>,
    return_none_for_krb: bool,
}

impl MockAuthProvider {
    const fn new() -> Self {
        Self {
            initial_calls: 0,
            mutual_verify_calls: 0,
            last_channel_binding: None,
            return_none_for_krb: false,
        }
    }
}

impl WinRmAuthProvider for MockAuthProvider {
    fn initial_header(
        &mut self,
        mechanism: &WinRmAuthMechanism,
        _endpoint: &WinRmEndpoint,
        _credential: &BoundCredential,
        channel_binding: &TlsChannelBinding,
    ) -> Result<Option<AuthHeader>, WinRmError> {
        self.initial_calls += 1;
        self.last_channel_binding = Some(*channel_binding);
        match mechanism {
            WinRmAuthMechanism::KerberosSpnego(_) => {
                if self.return_none_for_krb {
                    Ok(None)
                } else {
                    Ok(Some(AuthHeader::new(String::from(
                        "Negotiate YIIFegYGKwYBBQUCoIIFbjCCBWqgDTALBgkqhkiG9xIBAgK=",
                    ))?))
                }
            }
            WinRmAuthMechanism::ClientCertificate(_) => Ok(None),
            WinRmAuthMechanism::Ntlm
            | WinRmAuthMechanism::CredSsp
            | WinRmAuthMechanism::Basic
            | WinRmAuthMechanism::Digest => Err(WinRmError::LegacyMechanismRefused(
                "legacy mechanism refused in mock auth provider",
            )),
        }
    }

    fn verify_server_mutual_auth(
        &mut self,
        mechanism: &WinRmAuthMechanism,
        www_authenticate: Option<&str>,
    ) -> Result<(), WinRmError> {
        self.mutual_verify_calls += 1;
        if let WinRmAuthMechanism::KerberosSpnego(cfg) = mechanism
            && cfg.require_mutual_auth
        {
            match www_authenticate {
                Some(hdr) if hdr.starts_with("Negotiate ") && hdr.len() > 12 => Ok(()),
                _ => Err(WinRmError::AuthFailed(
                    "missing or invalid Kerberos mutual auth token",
                )),
            }
        } else {
            Ok(())
        }
    }
}

fn build_verified_appraisal(
    cert_pin: Sha512Digest,
    endpoint_str: &str,
) -> Result<
    (
        VerifiedTransportAppraisal,
        BoundCredential,
        AgentlessStepInput,
    ),
    ExecutionError,
> {
    let tenant = TenantId::parse("11111111-2222-4333-8444-555555555555")
        .map_err(|_| ExecutionError::Validation("invalid tenant"))?;
    let plan_digest = Sha512Digest::from_bytes([0x11; 64]);
    let profile = ConnectorProfile::new(
        tenant.clone(),
        String::from("winrm-prod-01"),
        String::from("target-win-01"),
        ConnectorTransport::WinRmHttps,
        ConnectorCryptoFloor::Tls13HybridPqOrAuthorizedException,
        endpoint_str.to_owned(),
        Some(cert_pin),
        None,
        None,
        2,
        1,
    )?;
    let observed = TransportAppraisalInput {
        tls_version: Some(TlsVersion::Tls13),
        tls_named_group: Some(String::from("X25519MLKEM768")),
        ssh_kex_algorithm: None,
        presented_host_identity: Some(cert_pin),
    };
    let ctx = TransportAppraisalContext {
        tenant_id: &tenant,
        crypto_profile: CryptoProfile::HybridDefenseInDepth,
        impact_class: ImpactClass::StandardChange,
        target_id: "target-win-01",
        plan_digest: Some(plan_digest),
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
    let appraisal = appraise_transport_floor(&profile, &observed, &ctx)?;
    let credential = BoundCredential::new(
        tenant,
        String::from("op-patch-01"),
        String::from("lease-01"),
        plan_digest,
        String::from("install-pkg"),
        String::from("target-win-01"),
        1_700_000_000,
        1_700_000_600,
        Sha512Digest::from_bytes([0xCC; 64]),
    )?;
    let input = AgentlessStepInput {
        target_id: String::from("target-win-01"),
        step_id: String::from("install-pkg"),
        impact_class: ImpactClass::StandardChange,
        plan_digest,
        sealed_refs: None,
    };
    Ok((appraisal, credential, input))
}

fn krb_config(
    endpoint_str: &str,
    jea: JeaEndpointPolicy,
    max_rounds: usize,
) -> Result<WinRmConnectorConfig, WinRmError> {
    let ep = WinRmEndpoint::parse(endpoint_str)?;
    let krb = WinRmAuthMechanism::KerberosSpnego(KerberosSpnegoConfig {
        service_principal: format!("HTTP/{}", ep.host()),
        realm: String::from("CORP.EXAMPLE"),
        require_channel_binding: true,
        require_mutual_auth: true,
    });
    WinRmConnectorConfig::new(ep, krb, jea, 64, max_rounds, [0x77; 32])
}

#[test]
fn kerberos_spnego_jea_full_lifecycle_step_postcondition_and_release()
-> Result<(), Box<dyn std::error::Error>> {
    let cert_pin = Sha512Digest::from_bytes([0xAB; 64]);
    let (appraisal, credential, input) =
        build_verified_appraisal(cert_pin, "win01.corp.example:5986")?;
    let jea = JeaEndpointPolicy::constrained(String::from("Munio.EndpointObserver"))?;
    let cfg = krb_config("win01.corp.example:5986", jea, DEFAULT_MAX_RECEIVE_ROUNDS)?;

    let mut server = MockWinRmServer::new(WinRmTransportObservation {
        tls_version: TlsVersion::Tls13,
        tls_named_group: String::from("X25519MLKEM768"),
        server_cert_sha512: Some(cert_pin),
    });
    let apply_digest = Sha512Digest::from_bytes([0x31; 64]);
    let verify_digest = Sha512Digest::from_bytes([0x32; 64]);
    server.push_output(format!(
        "{{\"evidence_digest\":\"{}\",\"status\":\"applied\"}}",
        apply_digest.to_hex()
    ));
    server.push_output(format!(
        "{{\"evidence_digest\":\"{}\",\"status\":\"verified\"}}",
        verify_digest.to_hex()
    ));

    let mut connector = WinRmConnector::new(cfg, server, MockAuthProvider::new());
    assert_eq!(connector.transport(), ConnectorTransport::WinRmHttps);
    assert_eq!(
        connector.config().endpoint().authority(),
        "win01.corp.example:5986"
    );

    let mut session = connector.acquire(&appraisal, &credential)?;
    assert_eq!(session.pool_state(), RunspacePoolState::Opened);
    assert_eq!(session.shell_id(), "SHELL-MOCK-0001");
    assert_eq!(session.peer_protocol_version(), Some((2, 3)));
    assert_eq!(session.observation().tls_named_group, "X25519MLKEM768");

    let expected_cb = TlsChannelBinding::from_server_cert_sha512(&cert_pin)?;
    assert_eq!(connector.auth_provider().initial_calls, 1);
    assert_eq!(connector.auth_provider().mutual_verify_calls, 1);
    assert_eq!(
        connector.auth_provider().last_channel_binding,
        Some(expected_cb)
    );
    assert_eq!(
        connector.transport_adapter().last_resource_uri.as_deref(),
        Some("http://schemas.microsoft.com/powershell/Munio.EndpointObserver")
    );

    let props = connector.negotiated_properties(&session)?;
    assert_eq!(props.host_endpoint, "win01.corp.example:5986");
    assert_eq!(props.observed.presented_host_identity, Some(cert_pin));

    let step_res = connector.execute_step(&mut session, &input)?;
    assert_eq!(
        step_res,
        ConnectorStepResult::Applied {
            evidence_digest: apply_digest
        }
    );

    let post_res = connector.verify_postcondition(&mut session, &input)?;
    assert_eq!(
        post_res,
        PostconditionResult::Verified {
            evidence_digest: verify_digest
        }
    );

    assert_eq!(
        connector.transport_adapter().captured_commands_clixml.len(),
        2
    );
    assert!(
        connector.transport_adapter().captured_commands_clixml[0].contains("Munio-InvokeTypedStep")
    );
    assert!(
        connector.transport_adapter().captured_commands_clixml[1]
            .contains("Munio-VerifyPostcondition")
    );
    assert_eq!(connector.transport_adapter().signal_calls, 2);

    connector.release(session);
    assert_eq!(connector.transport_adapter().delete_calls, 1);
    assert_eq!(connector.transport_adapter().close_calls, 1);
    Ok(())
}

#[test]
fn inline_runspace_open_and_client_cert_mtls_binding() -> Result<(), Box<dyn std::error::Error>> {
    let cert_pin = Sha512Digest::from_bytes([0xAB; 64]);
    let (appraisal, credential, _input) =
        build_verified_appraisal(cert_pin, "win01.corp.example:5986")?;
    let ep = WinRmEndpoint::parse("win01.corp.example:5986")?;

    // 1. Client-certificate digest mismatch MUST fail BEFORE transport.connect().
    let bad_binding = ClientCertBinding {
        cert_sha512: Sha512Digest::from_bytes([0x99; 64]),
        issuer_sha512: Sha512Digest::from_bytes([0x88; 64]),
    };
    let bad_cfg = WinRmConnectorConfig::new(
        ep.clone(),
        WinRmAuthMechanism::ClientCertificate(bad_binding),
        JeaEndpointPolicy::default_powershell(),
        MAX_PSRP_FRAGMENT_BYTES,
        DEFAULT_MAX_RECEIVE_ROUNDS,
        [0x22; 32],
    )?;
    let server = MockWinRmServer::new(WinRmTransportObservation {
        tls_version: TlsVersion::Tls13,
        tls_named_group: String::from("X25519MLKEM768"),
        server_cert_sha512: Some(cert_pin),
    });
    let mut bad_conn = WinRmConnector::new(bad_cfg, server, MockAuthProvider::new());
    let err = bad_conn.acquire(&appraisal, &credential).err();
    assert!(matches!(err, Some(ExecutionError::AuthDenied(_))));
    assert_eq!(bad_conn.transport_adapter().connect_calls, 0);
    assert_eq!(bad_conn.auth_provider().initial_calls, 0);

    // 2. Matching client-certificate digest + inline CreateResponse RunspacePool open succeeds.
    let ok_binding = ClientCertBinding {
        cert_sha512: credential.material_digest(),
        issuer_sha512: Sha512Digest::from_bytes([0x88; 64]),
    };
    let ok_cfg = WinRmConnectorConfig::new(
        ep,
        WinRmAuthMechanism::ClientCertificate(ok_binding),
        JeaEndpointPolicy::default_powershell(),
        MAX_PSRP_FRAGMENT_BYTES,
        DEFAULT_MAX_RECEIVE_ROUNDS,
        [0x33; 32],
    )?;
    let mut server2 = MockWinRmServer::new(WinRmTransportObservation {
        tls_version: TlsVersion::Tls13,
        tls_named_group: String::from("X25519MLKEM768"),
        server_cert_sha512: Some(cert_pin),
    });
    server2.reply_override = ScriptedReply::InlineRunspaceOpen;
    let mut ok_conn = WinRmConnector::new(ok_cfg, server2, MockAuthProvider::new());
    let session = ok_conn.acquire(&appraisal, &credential)?;
    assert_eq!(session.pool_state(), RunspacePoolState::Opened);
    assert_eq!(ok_conn.transport_adapter().post_calls, 1); // Only Create, 0 Receive rounds!
    assert_eq!(ok_conn.transport_adapter().last_auth_header, None);
    ok_conn.release(session);
    Ok(())
}

#[test]
fn live_tls_downgrade_and_pin_mismatch_abort_before_auth_emission()
-> Result<(), Box<dyn std::error::Error>> {
    let cert_pin = Sha512Digest::from_bytes([0xAB; 64]);
    let (appraisal, credential, _input) =
        build_verified_appraisal(cert_pin, "win01.corp.example:5986")?;

    // Case A: Live TLS 1.2 downgrade after probe -> LIM-WINRM-PQ, 0 auth calls, connection closed.
    let cfg_a = krb_config(
        "win01.corp.example:5986",
        JeaEndpointPolicy::default_powershell(),
        DEFAULT_MAX_RECEIVE_ROUNDS,
    )?;
    let server_a = MockWinRmServer::new(WinRmTransportObservation {
        tls_version: TlsVersion::Tls12,
        tls_named_group: String::from("X25519MLKEM768"),
        server_cert_sha512: Some(cert_pin),
    });
    let mut conn_a = WinRmConnector::new(cfg_a, server_a, MockAuthProvider::new());
    assert!(matches!(
        conn_a.acquire(&appraisal, &credential),
        Err(ExecutionError::CryptoProfileUnavailable {
            limit_id: Some(LIMIT_WINRM_PQ),
            ..
        })
    ));
    assert_eq!(conn_a.auth_provider().initial_calls, 0);
    assert_eq!(conn_a.transport_adapter().close_calls, 1);

    // Case B: Classical group downgrade -> LIM-WINRM-PQ, 0 auth calls.
    let cfg_b = krb_config(
        "win01.corp.example:5986",
        JeaEndpointPolicy::default_powershell(),
        DEFAULT_MAX_RECEIVE_ROUNDS,
    )?;
    let server_b = MockWinRmServer::new(WinRmTransportObservation {
        tls_version: TlsVersion::Tls13,
        tls_named_group: String::from("X25519"),
        server_cert_sha512: Some(cert_pin),
    });
    let mut conn_b = WinRmConnector::new(cfg_b, server_b, MockAuthProvider::new());
    assert!(matches!(
        conn_b.acquire(&appraisal, &credential),
        Err(ExecutionError::CryptoProfileUnavailable {
            limit_id: Some(LIMIT_WINRM_PQ),
            ..
        })
    ));
    assert_eq!(conn_b.auth_provider().initial_calls, 0);
    assert_eq!(conn_b.transport_adapter().close_calls, 1);

    // Case C: Wrong server cert pin -> HostKeyMismatch, 0 auth calls.
    let cfg_c = krb_config(
        "win01.corp.example:5986",
        JeaEndpointPolicy::default_powershell(),
        DEFAULT_MAX_RECEIVE_ROUNDS,
    )?;
    let server_c = MockWinRmServer::new(WinRmTransportObservation {
        tls_version: TlsVersion::Tls13,
        tls_named_group: String::from("X25519MLKEM768"),
        server_cert_sha512: Some(Sha512Digest::from_bytes([0xCD; 64])),
    });
    let mut conn_c = WinRmConnector::new(cfg_c, server_c, MockAuthProvider::new());
    assert!(matches!(
        conn_c.acquire(&appraisal, &credential),
        Err(ExecutionError::HostKeyMismatch)
    ));
    assert_eq!(conn_c.auth_provider().initial_calls, 0);
    assert_eq!(conn_c.transport_adapter().close_calls, 1);

    // Case D: Missing server cert -> UnknownHostIdentity, 0 auth calls.
    let cfg_d = krb_config(
        "win01.corp.example:5986",
        JeaEndpointPolicy::default_powershell(),
        DEFAULT_MAX_RECEIVE_ROUNDS,
    )?;
    let server_d = MockWinRmServer::new(WinRmTransportObservation {
        tls_version: TlsVersion::Tls13,
        tls_named_group: String::from("X25519MLKEM768"),
        server_cert_sha512: None,
    });
    let mut conn_d = WinRmConnector::new(cfg_d, server_d, MockAuthProvider::new());
    assert!(matches!(
        conn_d.acquire(&appraisal, &credential),
        Err(ExecutionError::UnknownHostIdentity)
    ));
    assert_eq!(conn_d.auth_provider().initial_calls, 0);
    assert_eq!(conn_d.transport_adapter().close_calls, 1);
    Ok(())
}

#[test]
fn reboot_required_and_post_reboot_boot_identity_probe() -> Result<(), Box<dyn std::error::Error>> {
    let cert_pin = Sha512Digest::from_bytes([0xAB; 64]);
    let (appraisal, credential, input) =
        build_verified_appraisal(cert_pin, "win01.corp.example:5986")?;
    let cfg = krb_config(
        "win01.corp.example:5986",
        JeaEndpointPolicy::default_powershell(),
        DEFAULT_MAX_RECEIVE_ROUNDS,
    )?;

    let pre_boot = Sha512Digest::from_bytes([0x41; 64]);
    let post_boot = Sha512Digest::from_bytes([0x42; 64]);

    let mut server = MockWinRmServer::new(WinRmTransportObservation {
        tls_version: TlsVersion::Tls13,
        tls_named_group: String::from("X25519MLKEM768"),
        server_cert_sha512: Some(cert_pin),
    });
    server.push_output(format!(
        "{{\"pre_reboot_boot_digest\":\"{}\",\"status\":\"reboot_required\"}}",
        pre_boot.to_hex()
    ));
    server.push_output(format!(
        "{{\"boot_digest\":\"{}\",\"effect_already_applied\":true}}",
        post_boot.to_hex()
    ));

    let mut connector = WinRmConnector::new(cfg, server, MockAuthProvider::new());
    let mut session = connector.acquire(&appraisal, &credential)?;
    let step_res = connector.execute_step(&mut session, &input)?;
    assert_eq!(
        step_res,
        ConnectorStepResult::RebootRequired {
            pre_reboot_boot_digest: pre_boot
        }
    );
    connector.release(session);

    // Re-acquire after reboot and probe boot identity.
    let mut resumed_session = connector.acquire(&appraisal, &credential)?;
    let obs = connector.probe_boot_identity(&mut resumed_session, &input)?;
    assert_eq!(
        obs,
        RebootBootObservation {
            boot_digest: post_boot,
            effect_already_applied: true,
        }
    );
    assert!(
        connector
            .transport_adapter()
            .captured_commands_clixml
            .last()
            .is_some_and(|xml| xml.contains("Munio-ProbeBootIdentity"))
    );
    connector.release(resumed_session);
    Ok(())
}

#[test]
fn mid_flight_connection_lost_and_auth_rejections() -> Result<(), Box<dyn std::error::Error>> {
    let cert_pin = Sha512Digest::from_bytes([0xAB; 64]);
    let (appraisal, credential, input) =
        build_verified_appraisal(cert_pin, "win01.corp.example:5986")?;

    // 1. Mid-flight ConnectionLost during execute_step -> ConnectorStepResult::ConnectionLost.
    let mut server = MockWinRmServer::new(WinRmTransportObservation {
        tls_version: TlsVersion::Tls13,
        tls_named_group: String::from("X25519MLKEM768"),
        server_cert_sha512: Some(cert_pin),
    });
    server.reply_override = ScriptedReply::ConnectionLost;
    server.fail_on_action = Some(ACTION_COMMAND);
    let mut connector = WinRmConnector::new(
        krb_config(
            "win01.corp.example:5986",
            JeaEndpointPolicy::default_powershell(),
            DEFAULT_MAX_RECEIVE_ROUNDS,
        )?,
        server,
        MockAuthProvider::new(),
    );
    let mut session = connector.acquire(&appraisal, &credential)?;
    assert_eq!(
        connector.execute_step(&mut session, &input)?,
        ConnectorStepResult::ConnectionLost
    );
    assert_eq!(
        connector.verify_postcondition(&mut session, &input)?,
        PostconditionResult::ConnectionLost
    );
    connector.release(session);

    // 2. Kerberos provider emits None -> AuthDenied + close.
    let server2 = MockWinRmServer::new(WinRmTransportObservation {
        tls_version: TlsVersion::Tls13,
        tls_named_group: String::from("X25519MLKEM768"),
        server_cert_sha512: Some(cert_pin),
    });
    let mut auth2 = MockAuthProvider::new();
    auth2.return_none_for_krb = true;
    let mut conn2 = WinRmConnector::new(
        krb_config(
            "win01.corp.example:5986",
            JeaEndpointPolicy::default_powershell(),
            DEFAULT_MAX_RECEIVE_ROUNDS,
        )?,
        server2,
        auth2,
    );
    assert!(matches!(
        conn2.acquire(&appraisal, &credential),
        Err(ExecutionError::AuthDenied(_))
    ));
    assert_eq!(conn2.transport_adapter().close_calls, 1);

    // 3. Missing Kerberos mutual auth header on CreateResponse -> AuthDenied + close.
    let mut server3 = MockWinRmServer::new(WinRmTransportObservation {
        tls_version: TlsVersion::Tls13,
        tls_named_group: String::from("X25519MLKEM768"),
        server_cert_sha512: Some(cert_pin),
    });
    server3.reply_override = ScriptedReply::MissingMutualAuthHeader;
    let mut conn3 = WinRmConnector::new(
        krb_config(
            "win01.corp.example:5986",
            JeaEndpointPolicy::default_powershell(),
            DEFAULT_MAX_RECEIVE_ROUNDS,
        )?,
        server3,
        MockAuthProvider::new(),
    );
    assert!(matches!(
        conn3.acquire(&appraisal, &credential),
        Err(ExecutionError::AuthDenied(_))
    ));
    assert_eq!(conn3.transport_adapter().close_calls, 1);

    // 4. HTTP 401 -> AuthDenied.
    let mut server4 = MockWinRmServer::new(WinRmTransportObservation {
        tls_version: TlsVersion::Tls13,
        tls_named_group: String::from("X25519MLKEM768"),
        server_cert_sha512: Some(cert_pin),
    });
    server4.reply_override = ScriptedReply::HttpStatus(401, Vec::new());
    let mut conn4 = WinRmConnector::new(
        krb_config(
            "win01.corp.example:5986",
            JeaEndpointPolicy::default_powershell(),
            DEFAULT_MAX_RECEIVE_ROUNDS,
        )?,
        server4,
        MockAuthProvider::new(),
    );
    assert!(matches!(
        conn4.acquire(&appraisal, &credential),
        Err(ExecutionError::AuthDenied(_))
    ));
    Ok(())
}

#[test]
fn hostile_peer_defenses_dtd_relatesto_pid_command_id_faults_and_round_limits()
-> Result<(), Box<dyn std::error::Error>> {
    let cert_pin = Sha512Digest::from_bytes([0xAB; 64]);
    let (appraisal, credential, input) =
        build_verified_appraisal(cert_pin, "win01.corp.example:5986")?;

    let make_connector =
        |reply: ScriptedReply,
         fail_action: Option<&'static str>,
         max_rounds: usize|
         -> Result<WinRmConnector<MockWinRmServer, MockAuthProvider>, WinRmError> {
            let mut server = MockWinRmServer::new(WinRmTransportObservation {
                tls_version: TlsVersion::Tls13,
                tls_named_group: String::from("X25519MLKEM768"),
                server_cert_sha512: Some(cert_pin),
            });
            server.reply_override = reply;
            server.fail_on_action = fail_action;
            Ok(WinRmConnector::new(
                krb_config(
                    "win01.corp.example:5986",
                    JeaEndpointPolicy::default_powershell(),
                    max_rounds,
                )?,
                server,
                MockAuthProvider::new(),
            ))
        };

    // 1. DTD/XXE in CreateResponse -> rejected.
    let dtd_xml =
        b"<!DOCTYPE foo [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]><s:Envelope/>".to_vec();
    let mut c_dtd = make_connector(ScriptedReply::RawXml(dtd_xml), Some(ACTION_CREATE), 4)?;
    assert!(c_dtd.acquire(&appraisal, &credential).is_err());

    // 2. RelatesTo mismatch on CreateResponse -> rejected.
    let mut c_rel = make_connector(ScriptedReply::WrongRelatesTo, Some(ACTION_CREATE), 4)?;
    assert!(c_rel.acquire(&appraisal, &credential).is_err());

    // 3. HTTP 500 with SOAP Fault -> fails closed.
    let soap_fault = format!(
        "<s:Envelope xmlns:s=\"{SOAP_NS}\"><s:Body><s:Fault>\
<s:Code><s:Value>s:Receiver</s:Value><s:Subcode><s:Value>w:InternalError</s:Value></s:Subcode></s:Code>\
<s:Reason><s:Text xml:lang=\"en-US\">quota exceeded</s:Text></s:Reason>\
</s:Fault></s:Body></s:Envelope>"
    )
    .into_bytes();
    let mut c_fault = make_connector(
        ScriptedReply::HttpStatus(500, soap_fault),
        Some(ACTION_CREATE),
        4,
    )?;
    assert!(matches!(
        c_fault.acquire(&appraisal, &credential),
        Err(ExecutionError::Connector(_))
    ));

    // 3b. HTTP 500 with non-SOAP body -> fails closed cleanly.
    let mut c_500 = make_connector(
        ScriptedReply::HttpStatus(500, b"plain error".to_vec()),
        Some(ACTION_CREATE),
        4,
    )?;
    assert!(matches!(
        c_500.acquire(&appraisal, &credential),
        Err(ExecutionError::Connector(_))
    ));

    // 3c. HTTP 503 with empty body -> fails closed cleanly.
    let mut c_503 = make_connector(
        ScriptedReply::HttpStatus(503, Vec::new()),
        Some(ACTION_CREATE),
        4,
    )?;
    assert!(matches!(
        c_503.acquire(&appraisal, &credential),
        Err(ExecutionError::Connector(_))
    ));

    // 4. Exceeding max_receive_rounds during RunspacePool open -> Delete + close + error.
    let mut c_loop = make_connector(ScriptedReply::EmptyReceiveLoop, None, 2)?;
    assert!(c_loop.acquire(&appraisal, &credential).is_err());
    assert_eq!(c_loop.transport_adapter().delete_calls, 1);
    assert_eq!(c_loop.transport_adapter().close_calls, 1);

    // 5. Wrong CommandId in ReceiveResponse stream -> fails closed.
    let mut c_cid = make_connector(ScriptedReply::WrongCommandId, Some(ACTION_RECEIVE), 4)?;
    let mut sess = c_cid.acquire(&appraisal, &credential)?;
    assert!(c_cid.execute_step(&mut sess, &input).is_err());
    c_cid.release(sess);

    // 6. Cross-pipeline PID injection in PSRP output -> fails closed.
    let mut c_pid = make_connector(ScriptedReply::WrongPidInOutput, Some(ACTION_COMMAND), 4)?;
    let mut sess = c_pid.acquire(&appraisal, &credential)?;
    assert!(c_pid.execute_step(&mut sess, &input).is_err());
    c_pid.release(sess);

    // 7. PSRP ERROR_RECORD -> ConnectorStepResult::Failed & PostconditionResult::Failed & probe Err.
    let mut c_err = make_connector(ScriptedReply::ErrorRecord, Some(ACTION_COMMAND), 4)?;
    let mut sess = c_err.acquire(&appraisal, &credential)?;
    assert_eq!(
        c_err.execute_step(&mut sess, &input)?,
        ConnectorStepResult::Failed
    );
    assert_eq!(
        c_err.verify_postcondition(&mut sess, &input)?,
        PostconditionResult::Failed
    );
    assert!(c_err.probe_boot_identity(&mut sess, &input).is_err());
    c_err.release(sess);

    // 8. PIPELINE_STATE = Failed -> ConnectorStepResult::Failed.
    let mut c_pfail = make_connector(ScriptedReply::PipelineFailedState, Some(ACTION_COMMAND), 4)?;
    let mut sess = c_pfail.acquire(&appraisal, &credential)?;
    assert_eq!(
        c_pfail.execute_step(&mut sess, &input)?,
        ConnectorStepResult::Failed
    );
    c_pfail.release(sess);

    // 9. WS-Man CommandState Done before terminal PIPELINE_STATE -> fails closed.
    let mut c_done = make_connector(ScriptedReply::PrematureCommandDone, Some(ACTION_COMMAND), 4)?;
    let mut sess = c_done.acquire(&appraisal, &credential)?;
    assert!(c_done.execute_step(&mut sess, &input).is_err());
    c_done.release(sess);

    // 10. Exceeding max_receive_rounds during pipeline execution -> fails closed.
    let mut c_ploop = make_connector(ScriptedReply::Normal, None, 2)?;
    let mut sess = c_ploop.acquire(&appraisal, &credential)?;
    c_ploop.transport_adapter_mut().reply_override = ScriptedReply::EmptyReceiveLoop;
    assert!(c_ploop.execute_step(&mut sess, &input).is_err());
    c_ploop.release(sess);
    Ok(())
}

#[test]
fn http11_soap_framing_roundtrip_with_ipv6_endpoint() -> Result<(), Box<dyn std::error::Error>> {
    let ep = WinRmEndpoint::parse("[fd00::5986]:5986")?;
    let body = b"<?xml version=\"1.0\"?><s:Envelope/>".as_slice();
    let req = encode_http_soap_request(&ep, "/wsman", Some("Negotiate ABC=="), body)?;
    let req_str = std::str::from_utf8(&req)?;
    assert!(req_str.starts_with("POST /wsman HTTP/1.1\r\nHost: [fd00::5986]:5986\r\n"));
    assert!(req_str.contains("Authorization: Negotiate ABC==\r\n"));

    let raw_resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/soap+xml;charset=UTF-8\r\nWWW-Authenticate: Negotiate XYZ==\r\nContent-Length: {}\r\n\r\n{}",
        body.len(),
        std::str::from_utf8(body)?
    );
    let parsed = decode_http_soap_response(raw_resp.as_bytes())?;
    assert_eq!(parsed.status_code, 200);
    assert_eq!(parsed.www_authenticate.as_deref(), Some("Negotiate XYZ=="));
    assert_eq!(parsed.body, body);
    Ok(())
}
