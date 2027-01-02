//! End-to-end WinRM / WS-Man SOAP 1.2 / `[MS-PSRP]` rev 21.0 integration tests covering
//! Kerberos SPNEGO + RFC 5929 §4.1 channel binding + HTTP 401 Negotiate continuation, JEA
//! constrained endpoints, client-certificate mTLS binding, pinned and unpinned server
//! authentication, TLS 1.3 hybrid-PQ policy verification, `APPLICATION_PRIVATE_DATA` and
//! informational PSRP streams, idle `OperationTimeout` polling, reboot-spanning boot-identity
//! probing, authoritative typed-result vs `ConnectionLost` semantics, and hostile peer attacks.

use std::collections::VecDeque;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use munio_approver_verify::subject::ImpactClass;
use munio_approver_verify::verifier::TrustedEpochFloors;
use munio_connector_winrm::{
    AuthHeader, ClientCertBinding, DEFAULT_MAX_RECEIVE_ROUNDS, HttpSoapRequest, JeaEndpointPolicy,
    KerberosSpnegoConfig, MAX_PSRP_FRAGMENT_BYTES, PSRP_DESTINATION_CLIENT,
    PSRP_MSG_APPLICATION_PRIVATE_DATA, PSRP_MSG_ERROR_RECORD, PSRP_MSG_INFORMATION_RECORD,
    PSRP_MSG_PIPELINE_OUTPUT, PSRP_MSG_PIPELINE_STATE, PSRP_MSG_RUNSPACEPOOL_STATE,
    PSRP_MSG_SESSION_CAPABILITY, PSRP_MSG_WARNING_RECORD, PsrpFragmenter, PsrpMessage,
    PsrpReassembler, RunspacePoolState, SecretBytes, SecretVec, ServerCertBindingMaterial,
    TlsChannelBinding, WSMAN_FAULT_CODE_OPERATION_TIMEDOUT, WinRmAuthMechanism, WinRmAuthProvider,
    WinRmConnector, WinRmConnectorConfig, WinRmEndpoint, WinRmError, WinRmTlsPolicy,
    WinRmTransport, WinRmTransportObservation, XmlElement, decode_base64_strict,
    decode_fragment_stream, decode_http_soap_response, encode_base64_strict,
    encode_http_soap_request, encode_psrp_string, parse_document,
};
use munio_contracts::digest::Sha512Digest;
use munio_contracts::ids::TenantId;
use munio_contracts::mcj1::{JsonValue, parse as parse_mcj1};
use munio_crypto::digest::try_sha512;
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
const PSRP_NS: &str = "http://schemas.microsoft.com/powershell";
const FAULT_NS: &str = "http://schemas.microsoft.com/wbem/wsman/1/wsmanfault";

const ACTION_CREATE: &str = "http://schemas.xmlsoap.org/ws/2004/09/transfer/Create";
const ACTION_DELETE: &str = "http://schemas.xmlsoap.org/ws/2004/09/transfer/Delete";
const ACTION_COMMAND: &str = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Command";
const ACTION_SEND: &str = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Send";
const ACTION_RECEIVE: &str = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Receive";
const ACTION_SIGNAL: &str = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Signal";
const ACTION_CREATE_RESP: &str = "http://schemas.xmlsoap.org/ws/2004/09/transfer/CreateResponse";
const ACTION_DELETE_RESP: &str = "http://schemas.xmlsoap.org/ws/2004/09/transfer/DeleteResponse";
const ACTION_COMMAND_RESP: &str =
    "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandResponse";
const ACTION_SEND_RESP: &str =
    "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/SendResponse";
const ACTION_RECEIVE_RESP: &str =
    "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/ReceiveResponse";
const ACTION_SIGNAL_RESP: &str =
    "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/SignalResponse";
const ACTION_FAULT: &str = "http://schemas.dmtf.org/wbem/wsman/1/wsman/fault";

const CLIENT_SPNEGO_TOKEN_HDR: &str = "Negotiate YBsGBisGAQUFAqARMA+gDTALBgkqhkiG9xIBAgI=";
const SERVER_SPNEGO_COMPLETE_HDR: &str = "Negotiate oR0wG6ADCgEAohQEEmAQBgkqhkiG9xIBAgICAG8BAA==";
const SERVER_SPNEGO_CONTINUE_HDR: &str = "Negotiate oQcwBaADCgEB";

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

fn mock_server_cert_der() -> Vec<u8> {
    let oid_sha256_rsa: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B];
    let mut alg_inner = der_tlv(0x06, oid_sha256_rsa);
    alg_inner.extend_from_slice(&der_tlv(0x05, &[]));
    let alg_id = der_tlv(0x30, &alg_inner);
    let mut tbs_inner = der_tlv(0xA0, &der_tlv(0x02, &[0x02]));
    tbs_inner.extend_from_slice(&der_tlv(0x02, &[0x01]));
    tbs_inner.extend_from_slice(&alg_id);
    tbs_inner.extend_from_slice(&der_tlv(
        0x04,
        b"munio-integration-mock-winrm-server-leaf-cert-der-v1",
    ));
    let mut cert_inner = der_tlv(0x30, &tbs_inner);
    cert_inner.extend_from_slice(&alg_id);
    cert_inner.extend_from_slice(&der_tlv(0x03, &[0x00, 0x01, 0x02]));
    der_tlv(0x30, &cert_inner)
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
        503 => "Service Unavailable",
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

fn find_payload_json_in_clixml(elem: &XmlElement) -> Option<&str> {
    let has_name = elem
        .children
        .iter()
        .any(|c| c.local_name == "S" && c.attr("N") == Some("N") && c.text == "PayloadJson");
    if has_name
        && let Some(val) = elem
            .children
            .iter()
            .find(|c| c.local_name == "S" && c.attr("N") == Some("V"))
    {
        return Some(val.text.as_str());
    }
    for child in &elem.children {
        if let Some(found) = find_payload_json_in_clixml(child) {
            return Some(found);
        }
    }
    None
}

fn mock_server_pin() -> Result<Sha512Digest, Box<dyn std::error::Error>> {
    Ok(try_sha512(&mock_server_cert_der())?)
}

fn default_obs(cert_pin: Sha512Digest) -> WinRmTransportObservation {
    WinRmTransportObservation {
        tls_version: TlsVersion::Tls13,
        tls_named_group: String::from("X25519MLKEM768"),
        server_cert_sha512: Some(cert_pin),
        server_cert_binding: Some(ServerCertBindingMaterial::Der {
            cert_der: mock_server_cert_der(),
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

#[derive(Debug, Clone)]
enum ScriptedReply {
    Normal,
    InlineRunspaceOpen,
    SplitRunspaceOpenWithAppPrivateData,
    HttpStatus(u16, Vec<u8>),
    ConnectionLost,
    RawXml(Vec<u8>),
    WrongRelatesTo,
    WrongCommandId,
    WrongPidInOutput,
    TamperedOutputBinding,
    ErrorRecordOnlyNoOutput,
    OutputPlusNonTerminatingErrorAndInfo,
    PipelineFailedState,
    PrematureCommandDone,
    EmptyReceiveLoop,
    MissingMutualAuthHeader,
    NonZeroRpidSessionCapability,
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
    command_calls: usize,
    send_calls: usize,
    delete_calls: usize,
    signal_calls: usize,
    action_sequence: Vec<String>,
    send_end_flags: Vec<bool>,
    last_resource_uri: Option<String>,
    seen_auth_headers: Vec<Option<String>>,
    captured_commands_clixml: Vec<String>,
    next_conn_id: u64,
    server_obj_id: u64,
    active_rpid: [u8; 16],
    active_pid: [u8; 16],
    active_shell_id: String,
    active_command_id: String,
    pending_command_reasm: Option<(String, PsrpReassembler)>,
    step_outputs: VecDeque<String>,
    pending_receive_chunks: VecDeque<(Option<String>, Vec<u8>, bool)>,
    inject_401_negotiate_once: bool,
    inject_receive_timeout_once: bool,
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
            command_calls: 0,
            send_calls: 0,
            delete_calls: 0,
            signal_calls: 0,
            action_sequence: Vec::new(),
            send_end_flags: Vec::new(),
            last_resource_uri: None,
            seen_auth_headers: Vec::new(),
            captured_commands_clixml: Vec::new(),
            next_conn_id: 0,
            server_obj_id: 100,
            active_rpid: [0u8; 16],
            active_pid: [0u8; 16],
            active_shell_id: String::from("SHELL-MOCK-0001"),
            active_command_id: String::from("CMD-MOCK-0001"),
            pending_command_reasm: None,
            step_outputs: VecDeque::new(),
            pending_receive_chunks: VecDeque::new(),
            inject_401_negotiate_once: false,
            inject_receive_timeout_once: false,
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
        let raw = msg.encode();
        let frag = PsrpFragmenter::new(self.response_frag_size)?;
        let mut wire = Vec::new();
        for f in frag.fragment(self.server_obj_id, &raw)? {
            wire.extend_from_slice(&f.encode()?);
        }
        Ok(wire)
    }

    fn build_open_pool_wire_messages(&mut self) -> Result<[Vec<u8>; 3], WinRmError> {
        let cap_rpid = if matches!(
            self.reply_override,
            ScriptedReply::NonZeroRpidSessionCapability
        ) {
            self.active_rpid
        } else {
            [0u8; 16]
        };
        let cap = PsrpMessage::new(
            PSRP_DESTINATION_CLIENT,
            PSRP_MSG_SESSION_CAPABILITY,
            cap_rpid,
            [0u8; 16],
            String::from(
                "<Obj RefId=\"0\"><MS><Version N=\"protocolversion\">2.3</Version></MS></Obj>",
            ),
        )?;
        let app_private = PsrpMessage::new(
            PSRP_DESTINATION_CLIENT,
            PSRP_MSG_APPLICATION_PRIVATE_DATA,
            self.active_rpid,
            [0u8; 16],
            String::from("<Obj RefId=\"0\"><MS><S N=\"PSVersionTable\">5.1</S></MS></Obj>"),
        )?;
        let opened = PsrpMessage::new(
            PSRP_DESTINATION_CLIENT,
            PSRP_MSG_RUNSPACEPOOL_STATE,
            self.active_rpid,
            [0u8; 16],
            String::from("<Obj RefId=\"0\"><MS><I32 N=\"RunspaceState\">2</I32></MS></Obj>"),
        )?;
        Ok([
            self.encode_psrp_fragments(&cap)?,
            self.encode_psrp_fragments(&app_private)?,
            self.encode_psrp_fragments(&opened)?,
        ])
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

    fn enqueue_pipeline_responses(&mut self, msg: &PsrpMessage) -> Result<(), WinRmError> {
        self.active_pid = msg.pid();
        self.captured_commands_clixml
            .push(msg.data_xml().to_owned());

        let raw_out_json = self
            .step_outputs
            .pop_front()
            .unwrap_or_else(|| String::from("{\"status\":\"failed\"}"));

        // Bind scripted output to the exact request's PayloadJson invocation fields.
        let out_json = {
            let doc = parse_document(msg.data_xml().as_bytes())?;
            let payload_str = find_payload_json_in_clixml(&doc.root).ok_or(WinRmError::Psrp(
                "mock server missing PayloadJson in CLIXML",
            ))?;
            let JsonValue::Object(req_map) = parse_mcj1(payload_str)
                .map_err(|_| WinRmError::Psrp("mock server invalid PayloadJson"))?
            else {
                return Err(WinRmError::Psrp("mock server PayloadJson not an object"));
            };
            let JsonValue::Object(mut out_map) = parse_mcj1(&raw_out_json)
                .map_err(|_| WinRmError::Psrp("mock server invalid scripted output JSON"))?
            else {
                return Err(WinRmError::Psrp(
                    "mock server scripted output not an object",
                ));
            };
            for key in [
                "command",
                "target_id",
                "step_id",
                "plan_digest",
                "invocation_nonce",
            ] {
                if let Some(val) = req_map.get(key) {
                    if key == "invocation_nonce"
                        && matches!(self.reply_override, ScriptedReply::TamperedOutputBinding)
                    {
                        out_map.insert(String::from(key), JsonValue::String("00".repeat(32)));
                    } else {
                        out_map.insert(String::from(key), val.clone());
                    }
                }
            }
            JsonValue::Object(out_map)
                .to_canonical_string()
                .map_err(|_| WinRmError::Psrp("mock server failed to canonicalize output JSON"))?
        };

        match self.reply_override {
            ScriptedReply::WrongPidInOutput => {
                let mut bad_pid = self.active_pid;
                bad_pid[0] ^= 0xFF;
                let out_msg = PsrpMessage::new(
                    PSRP_DESTINATION_CLIENT,
                    PSRP_MSG_PIPELINE_OUTPUT,
                    self.active_rpid,
                    bad_pid,
                    format!(
                        "<S>{}</S>",
                        munio_connector_winrm::escape_xml_text(&encode_psrp_string(&out_json)?)?
                    ),
                )?;
                let wire = self.encode_psrp_fragments(&out_msg)?;
                self.pending_receive_chunks.push_back((
                    Some(self.active_command_id.clone()),
                    wire,
                    true,
                ));
            }
            ScriptedReply::ErrorRecordOnlyNoOutput => {
                let err_msg = PsrpMessage::new(
                    PSRP_DESTINATION_CLIENT,
                    PSRP_MSG_ERROR_RECORD,
                    self.active_rpid,
                    self.active_pid,
                    String::from(
                        "<Obj RefId=\"0\"><MS><S N=\"Exception\">access denied</S></MS></Obj>",
                    ),
                )?;
                let done_msg = PsrpMessage::new(
                    PSRP_DESTINATION_CLIENT,
                    PSRP_MSG_PIPELINE_STATE,
                    self.active_rpid,
                    self.active_pid,
                    String::from(
                        "<Obj RefId=\"0\"><MS><I32 N=\"PipelineState\">4</I32></MS></Obj>",
                    ),
                )?;
                let mut wire = self.encode_psrp_fragments(&err_msg)?;
                wire.extend_from_slice(&self.encode_psrp_fragments(&done_msg)?);
                self.pending_receive_chunks.push_back((
                    Some(self.active_command_id.clone()),
                    wire,
                    true,
                ));
            }
            ScriptedReply::OutputPlusNonTerminatingErrorAndInfo => {
                let warn_msg = PsrpMessage::new(
                    PSRP_DESTINATION_CLIENT,
                    PSRP_MSG_WARNING_RECORD,
                    self.active_rpid,
                    self.active_pid,
                    String::from("<S>reboot pending check</S>"),
                )?;
                let info_msg = PsrpMessage::new(
                    PSRP_DESTINATION_CLIENT,
                    PSRP_MSG_INFORMATION_RECORD,
                    self.active_rpid,
                    self.active_pid,
                    String::from("<S>service restarted</S>"),
                )?;
                let err_msg = PsrpMessage::new(
                    PSRP_DESTINATION_CLIENT,
                    PSRP_MSG_ERROR_RECORD,
                    self.active_rpid,
                    self.active_pid,
                    String::from("<S>non-terminating advisory error</S>"),
                )?;
                let out_msg = PsrpMessage::new(
                    PSRP_DESTINATION_CLIENT,
                    PSRP_MSG_PIPELINE_OUTPUT,
                    self.active_rpid,
                    self.active_pid,
                    format!(
                        "<S>{}</S>",
                        munio_connector_winrm::escape_xml_text(&encode_psrp_string(&out_json)?)?
                    ),
                )?;
                let done_msg = PsrpMessage::new(
                    PSRP_DESTINATION_CLIENT,
                    PSRP_MSG_PIPELINE_STATE,
                    self.active_rpid,
                    self.active_pid,
                    String::from(
                        "<Obj RefId=\"0\"><MS><I32 N=\"PipelineState\">4</I32></MS></Obj>",
                    ),
                )?;
                let mut wire = self.encode_psrp_fragments(&warn_msg)?;
                wire.extend_from_slice(&self.encode_psrp_fragments(&info_msg)?);
                wire.extend_from_slice(&self.encode_psrp_fragments(&err_msg)?);
                wire.extend_from_slice(&self.encode_psrp_fragments(&out_msg)?);
                wire.extend_from_slice(&self.encode_psrp_fragments(&done_msg)?);
                self.pending_receive_chunks.push_back((
                    Some(self.active_command_id.clone()),
                    wire,
                    true,
                ));
            }
            ScriptedReply::PipelineFailedState => {
                let fail_msg = PsrpMessage::new(
                    PSRP_DESTINATION_CLIENT,
                    PSRP_MSG_PIPELINE_STATE,
                    self.active_rpid,
                    self.active_pid,
                    String::from(
                        "<Obj RefId=\"0\"><MS><I32 N=\"PipelineState\">5</I32></MS></Obj>",
                    ),
                )?;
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
                let out_msg = PsrpMessage::new(
                    PSRP_DESTINATION_CLIENT,
                    PSRP_MSG_PIPELINE_OUTPUT,
                    self.active_rpid,
                    self.active_pid,
                    format!(
                        "<S>{}</S>",
                        munio_connector_winrm::escape_xml_text(&encode_psrp_string(&out_json)?)?
                    ),
                )?;
                let done_msg = PsrpMessage::new(
                    PSRP_DESTINATION_CLIENT,
                    PSRP_MSG_PIPELINE_STATE,
                    self.active_rpid,
                    self.active_pid,
                    String::from(
                        "<Obj RefId=\"0\"><MS><I32 N=\"PipelineState\">4</I32></MS></Obj>",
                    ),
                )?;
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
        Ok(())
    }

    fn make_response_envelope(relates_to: &str, action_uri: &str, body_inner: &str) -> Vec<u8> {
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
<s:Envelope xmlns:s=\"{SOAP_NS}\" xmlns:a=\"{ADDRESSING_NS}\" xmlns:w=\"{WSMAN_NS}\" xmlns:rsp=\"{SHELL_NS}\" xmlns:p=\"{PSRP_NS}\" xmlns:f=\"{FAULT_NS}\">\
<s:Header><a:Action>{action_uri}</a:Action><a:RelatesTo>{relates_to}</a:RelatesTo></s:Header>\
<s:Body>{body_inner}</s:Body>\
</s:Envelope>"
        )
        .into_bytes()
    }
}

impl WinRmTransport for MockWinRmServer {
    type Connection = MockConn;

    fn connect(
        &mut self,
        _endpoint: &WinRmEndpoint,
        _policy: &WinRmTlsPolicy,
        _client_cert: Option<&ClientCertBinding>,
        _deadline: Instant,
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
        request: &HttpSoapRequest,
        _deadline: Instant,
    ) -> Result<SecretVec, WinRmError> {
        if conn.closed || conn.id == 0 {
            return Err(WinRmError::ConnectionLost("connection already closed"));
        }
        let raw = request.as_bytes();
        let sep = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or(WinRmError::WsMan(
                "mock server missing HTTP header terminator",
            ))?;
        let head_str = std::str::from_utf8(&raw[..sep])
            .map_err(|_| WinRmError::WsMan("mock server non-UTF-8 HTTP head"))?;
        let soap_xml = &raw[sep + 4..];
        let mut auth_header: Option<String> = None;
        for line in head_str.split("\r\n").skip(1) {
            if let Some((name, value)) = line.split_once(':')
                && name.trim().eq_ignore_ascii_case("authorization")
            {
                auth_header = Some(value.trim().to_owned());
            }
        }
        self.post_calls += 1;
        self.seen_auth_headers.push(auth_header);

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
        self.action_sequence.push(action.clone());
        let message_id = header
            .child_by_local("MessageID")
            .ok_or(WinRmError::WsMan("mock server missing MessageID"))?
            .text
            .clone();
        if let Some(res_uri) = header.child_by_local("ResourceURI") {
            self.last_resource_uri = Some(res_uri.text.clone());
        }

        if action == ACTION_CREATE && self.inject_401_negotiate_once {
            self.inject_401_negotiate_once = false;
            return Ok(SecretVec::new(http_raw_resp(
                401,
                Some(SERVER_SPNEGO_CONTINUE_HDR),
                None,
                &[],
            )));
        }

        if action == ACTION_RECEIVE && self.inject_receive_timeout_once {
            self.inject_receive_timeout_once = false;
            let fault_body = format!(
                "<s:Fault>\
<s:Code><s:Value>s:Receiver</s:Value><s:Subcode><s:Value>w:TimedOut</s:Value></s:Subcode></s:Code>\
<s:Reason><s:Text xml:lang=\"en-US\">OperationTimeout</s:Text></s:Reason>\
<s:Detail><f:WSManFault Code=\"{WSMAN_FAULT_CODE_OPERATION_TIMEDOUT}\" Machine=\"win01.corp.example\"/></s:Detail>\
</s:Fault>"
            );
            return Ok(SecretVec::new(http_raw_resp(
                500,
                None,
                Some("application/soap+xml;charset=UTF-8"),
                &Self::make_response_envelope(&message_id, ACTION_FAULT, &fault_body),
            )));
        }

        let applies = self.fail_on_action.is_none_or(|target| target == action);
        if applies {
            match &self.reply_override {
                ScriptedReply::ConnectionLost => {
                    return Err(WinRmError::ConnectionLost("simulated network drop"));
                }
                ScriptedReply::HttpStatus(code, raw) => {
                    let wa = if *code == 401 {
                        Some(SERVER_SPNEGO_CONTINUE_HDR)
                    } else {
                        Some(SERVER_SPNEGO_COMPLETE_HDR)
                    };
                    return Ok(SecretVec::new(http_raw_resp(
                        *code,
                        wa,
                        Some("application/soap+xml;charset=UTF-8"),
                        raw,
                    )));
                }
                ScriptedReply::RawXml(raw) => {
                    return Ok(SecretVec::new(http_raw_resp(
                        200,
                        Some(SERVER_SPNEGO_COMPLETE_HDR),
                        Some("application/soap+xml;charset=UTF-8"),
                        raw,
                    )));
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
                Some(SERVER_SPNEGO_COMPLETE_HDR)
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
                    self.active_rpid = first.rpid();
                }
                let [cap_wire, app_wire, open_wire] = self.build_open_pool_wire_messages()?;
                let body_inner = if matches!(self.reply_override, ScriptedReply::InlineRunspaceOpen)
                {
                    let mut combined = cap_wire;
                    combined.extend_from_slice(&app_wire);
                    combined.extend_from_slice(&open_wire);
                    let b64 = encode_base64_strict(&combined);
                    format!(
                        "<rsp:Shell><rsp:ShellId>{}</rsp:ShellId><p:creationXml>{b64}</p:creationXml></rsp:Shell>",
                        self.active_shell_id
                    )
                } else if matches!(
                    self.reply_override,
                    ScriptedReply::SplitRunspaceOpenWithAppPrivateData
                ) {
                    // Deliver SESSION_CAPABILITY, APPLICATION_PRIVATE_DATA, and
                    // RUNSPACEPOOL_STATE(Opened) across three separate Receive responses.
                    self.pending_receive_chunks
                        .push_back((None, cap_wire, false));
                    self.pending_receive_chunks
                        .push_back((None, app_wire, false));
                    self.pending_receive_chunks
                        .push_back((None, open_wire, false));
                    format!(
                        "<rsp:Shell><rsp:ShellId>{}</rsp:ShellId></rsp:Shell>",
                        self.active_shell_id
                    )
                } else {
                    if !matches!(self.reply_override, ScriptedReply::EmptyReceiveLoop) {
                        let mut combined = cap_wire;
                        combined.extend_from_slice(&app_wire);
                        combined.extend_from_slice(&open_wire);
                        self.pending_receive_chunks
                            .push_back((None, combined, false));
                    }
                    format!(
                        "<rsp:Shell><rsp:ShellId>{}</rsp:ShellId></rsp:Shell>",
                        self.active_shell_id
                    )
                };
                Ok(SecretVec::new(http_raw_resp(
                    200,
                    www_auth,
                    Some("application/soap+xml;charset=UTF-8"),
                    &Self::make_response_envelope(&relates, ACTION_CREATE_RESP, &body_inner),
                )))
            }
            ACTION_COMMAND => {
                self.command_calls += 1;
                let cmd_line = body
                    .child_by_local("CommandLine")
                    .ok_or(WinRmError::WsMan("missing CommandLine"))?;
                let requested_cmd_id = cmd_line
                    .attr("CommandId")
                    .ok_or(WinRmError::WsMan("missing CommandLine CommandId"))?
                    .to_owned();
                self.active_command_id = requested_cmd_id;
                let args_b64 = cmd_line
                    .child_by_local("Arguments")
                    .ok_or(WinRmError::WsMan("missing Arguments"))?
                    .text
                    .clone();
                let args_wire = decode_base64_strict(&args_b64)
                    .map_err(|_| WinRmError::WsMan("bad client base64 in Arguments"))?;
                let frags = decode_fragment_stream(&args_wire)?;
                if frags.len() != 1 {
                    return Err(WinRmError::Psrp(
                        "mock server strictly requires exactly 1 PSRP fragment in WS-Man Command Arguments",
                    ));
                }
                let mut reasm = PsrpReassembler::new();
                if let Some(full) = reasm.push(
                    frags
                        .into_iter()
                        .next()
                        .ok_or(WinRmError::Psrp("missing fragment 0"))?,
                )? {
                    let msg = PsrpMessage::decode(&full)?;
                    self.pending_command_reasm = None;
                    self.enqueue_pipeline_responses(&msg)?;
                } else {
                    self.pending_command_reasm = Some((self.active_command_id.clone(), reasm));
                }

                let body_inner = format!(
                    "<rsp:CommandResponse><rsp:CommandId>{}</rsp:CommandId></rsp:CommandResponse>",
                    self.active_command_id
                );
                Ok(SecretVec::new(http_raw_resp(
                    200,
                    www_auth,
                    Some("application/soap+xml;charset=UTF-8"),
                    &Self::make_response_envelope(&relates, ACTION_COMMAND_RESP, &body_inner),
                )))
            }
            ACTION_SEND => {
                self.send_calls += 1;
                let send_elem = body
                    .child_by_local("Send")
                    .ok_or(WinRmError::WsMan("missing Send body"))?;
                let stream_elem = send_elem
                    .child_by_local("Stream")
                    .ok_or(WinRmError::WsMan("missing Send Stream"))?;
                if stream_elem.attr("Name") != Some("stdin") {
                    return Err(WinRmError::WsMan("Send Stream Name must be stdin"));
                }
                let stream_cid = stream_elem
                    .attr("CommandId")
                    .ok_or(WinRmError::WsMan("Send Stream missing CommandId"))?;
                let is_end = stream_elem.attr("End") == Some("true");
                self.send_end_flags.push(is_end);

                let stream_wire = decode_base64_strict(stream_elem.text.trim())
                    .map_err(|_| WinRmError::WsMan("bad client base64 in Send Stream"))?;
                let frags = decode_fragment_stream(&stream_wire)?;
                if frags.len() != 1 {
                    return Err(WinRmError::Psrp(
                        "mock server strictly requires exactly 1 PSRP fragment per WS-Man Send",
                    ));
                }
                let (expected_cid, mut reasm) = self
                    .pending_command_reasm
                    .take()
                    .ok_or(WinRmError::Psrp("unexpected Send with no pending command"))?;
                if !expected_cid.eq_ignore_ascii_case(stream_cid) {
                    return Err(WinRmError::WsMan(
                        "Send Stream CommandId does not match pending command",
                    ));
                }
                let frag = frags
                    .into_iter()
                    .next()
                    .ok_or(WinRmError::Psrp("missing Send fragment"))?;
                if let Some(full) = reasm.push(frag)? {
                    if !is_end {
                        return Err(WinRmError::WsMan(
                            "final Send fragment must set End=\"true\"",
                        ));
                    }
                    let msg = PsrpMessage::decode(&full)?;
                    self.enqueue_pipeline_responses(&msg)?;
                } else {
                    if is_end {
                        return Err(WinRmError::WsMan(
                            "non-final Send fragment must not set End=\"true\"",
                        ));
                    }
                    self.pending_command_reasm = Some((expected_cid, reasm));
                }
                Ok(SecretVec::new(http_raw_resp(
                    200,
                    www_auth,
                    Some("application/soap+xml;charset=UTF-8"),
                    &Self::make_response_envelope(
                        &relates,
                        ACTION_SEND_RESP,
                        "<rsp:SendResponse/>",
                    ),
                )))
            }
            ACTION_RECEIVE => {
                if self.pending_command_reasm.is_some() {
                    return Err(WinRmError::Psrp(
                        "Receive invoked before Send completed multi-fragment CREATE_PIPELINE",
                    ));
                }
                let (stream_xml, state_xml) = if let Some((cmd_id, wire, done)) =
                    self.pending_receive_chunks.pop_front()
                {
                    let stream = if wire.is_empty() {
                        String::new()
                    } else {
                        let b64 = encode_base64_strict(&wire);
                        let effective_cmd_id = if cmd_id.is_some()
                            && matches!(self.reply_override, ScriptedReply::WrongCommandId)
                        {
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
                Ok(SecretVec::new(http_raw_resp(
                    200,
                    www_auth,
                    Some("application/soap+xml;charset=UTF-8"),
                    &Self::make_response_envelope(&relates, ACTION_RECEIVE_RESP, &body_inner),
                )))
            }
            ACTION_SIGNAL => {
                self.signal_calls += 1;
                Ok(SecretVec::new(http_raw_resp(
                    200,
                    www_auth,
                    Some("application/soap+xml;charset=UTF-8"),
                    &Self::make_response_envelope(
                        &relates,
                        ACTION_SIGNAL_RESP,
                        "<rsp:SignalResponse/>",
                    ),
                )))
            }
            ACTION_DELETE => {
                self.delete_calls += 1;
                Ok(SecretVec::new(http_raw_resp(
                    200,
                    www_auth,
                    Some("application/soap+xml;charset=UTF-8"),
                    &Self::make_response_envelope(&relates, ACTION_DELETE_RESP, ""),
                )))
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
    challenge_calls: usize,
    subsequent_calls: usize,
    mutual_verify_calls: usize,
    last_channel_binding: Option<TlsChannelBinding>,
    last_server_negotiate_token: Option<Vec<u8>>,
    return_none_for_krb: bool,
}

impl MockAuthProvider {
    const fn new() -> Self {
        Self {
            initial_calls: 0,
            challenge_calls: 0,
            subsequent_calls: 0,
            mutual_verify_calls: 0,
            last_channel_binding: None,
            last_server_negotiate_token: None,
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
        self.last_channel_binding = Some(channel_binding.clone());
        match mechanism {
            WinRmAuthMechanism::KerberosSpnego(_) => {
                if self.return_none_for_krb {
                    Ok(None)
                } else {
                    Ok(Some(AuthHeader::new(SecretVec::new(
                        CLIENT_SPNEGO_TOKEN_HDR.as_bytes().to_vec(),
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

    fn step_challenge(
        &mut self,
        _mechanism: &WinRmAuthMechanism,
        _endpoint: &WinRmEndpoint,
        _credential: &BoundCredential,
        _channel_binding: &TlsChannelBinding,
        _server_challenge_token: Option<&[u8]>,
    ) -> Result<Option<AuthHeader>, WinRmError> {
        self.challenge_calls += 1;
        Ok(Some(AuthHeader::new(SecretVec::new(
            CLIENT_SPNEGO_TOKEN_HDR.as_bytes().to_vec(),
        ))?))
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
        mechanism: &WinRmAuthMechanism,
        server_negotiate_token: Option<&[u8]>,
    ) -> Result<(), WinRmError> {
        self.mutual_verify_calls += 1;
        self.last_server_negotiate_token = server_negotiate_token.map(<[u8]>::to_vec);
        if let WinRmAuthMechanism::KerberosSpnego(cfg) = mechanism
            && cfg.require_mutual_auth
            && server_negotiate_token.is_none()
        {
            return Err(WinRmError::AuthFailed("missing Kerberos mutual auth token"));
        }
        Ok(())
    }
}

fn build_verified_appraisal_with_pin(
    cert_pin: Option<Sha512Digest>,
    observed_cert: Sha512Digest,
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
        cert_pin,
        None,
        None,
        2,
        1,
    )?;
    let observed = TransportAppraisalInput {
        tls_version: Some(TlsVersion::Tls13),
        tls_named_group: Some(String::from("X25519MLKEM768")),
        ssh_kex_algorithm: None,
        presented_host_identity: Some(observed_cert),
    };
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| ExecutionError::Validation("system clock precedes Unix epoch"))?
        .as_secs();
    let ctx = TransportAppraisalContext {
        tenant_id: &tenant,
        crypto_profile: CryptoProfile::HybridDefenseInDepth,
        impact_class: ImpactClass::StandardChange,
        target_id: "target-win-01",
        plan_digest: Some(plan_digest),
        authorized_target_set: None,
        now_unix,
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
        now_unix.saturating_sub(60),
        now_unix.saturating_add(600),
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
    build_verified_appraisal_with_pin(Some(cert_pin), cert_pin, endpoint_str)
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
    WinRmConnectorConfig::new(
        ep,
        krb,
        jea,
        64,
        max_rounds,
        SecretBytes::from_array([0x77; 32]),
    )
}

#[test]
fn kerberos_spnego_jea_full_lifecycle_step_postcondition_and_release()
-> Result<(), Box<dyn std::error::Error>> {
    let cert_pin = mock_server_pin()?;
    let (appraisal, credential, input) =
        build_verified_appraisal(cert_pin, "win01.corp.example:5986")?;
    let jea = JeaEndpointPolicy::constrained(String::from("Munio.EndpointObserver"))?;
    let cfg = krb_config("win01.corp.example:5986", jea, DEFAULT_MAX_RECEIVE_ROUNDS)?;

    let mut server = MockWinRmServer::new(default_obs(cert_pin));
    server.reply_override = ScriptedReply::SplitRunspaceOpenWithAppPrivateData;
    server.inject_401_negotiate_once = true;
    server.inject_receive_timeout_once = true;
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

    let mut connector = WinRmConnector::new(cfg, server, MockAuthProvider::new())?;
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

    // Standards-defined RFC 5929 §4.1 SHA-256 certificate hash over live leaf DER.
    let expected_cb = TlsChannelBinding::from_server_cert_der(&mock_server_cert_der())?;
    assert_eq!(connector.auth_provider().initial_calls, 1);
    assert_eq!(connector.auth_provider().challenge_calls, 1);
    assert_eq!(connector.auth_provider().mutual_verify_calls, 1);
    assert_eq!(
        connector.auth_provider().last_channel_binding.as_ref(),
        Some(&expected_cb)
    );
    assert_eq!(session.channel_binding(), &expected_cb);
    assert_eq!(
        connector.transport_adapter().last_resource_uri.as_deref(),
        Some("http://schemas.microsoft.com/powershell/Munio.EndpointObserver")
    );
    // Initial AP-REQ was never replayed on post-Create Receive requests.
    assert!(
        connector.transport_adapter().seen_auth_headers[2..]
            .iter()
            .all(Option::is_none)
    );

    let props = connector.negotiated_properties(&session)?;
    assert_eq!(props.host_endpoint, "win01.corp.example:5986");
    assert_eq!(props.observed.presented_host_identity, Some(cert_pin));

    // Also test idle OperationTimeout during execute_step without resending Command.
    connector
        .transport_adapter_mut()
        .inject_receive_timeout_once = true;
    let step_res = connector.execute_step(&mut session, &input)?;
    assert_eq!(
        step_res,
        ConnectorStepResult::Applied {
            evidence_digest: apply_digest
        }
    );
    assert_eq!(connector.transport_adapter().command_calls, 1);

    let post_res = connector.verify_postcondition(&mut session, &input)?;
    assert_eq!(
        post_res,
        PostconditionResult::Verified {
            evidence_digest: verify_digest
        }
    );
    assert_eq!(connector.transport_adapter().command_calls, 2);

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
fn unpinned_server_requires_verified_chain_and_matching_hostname()
-> Result<(), Box<dyn std::error::Error>> {
    let cert_pin = mock_server_pin()?;
    let (appraisal, credential, _input) =
        build_verified_appraisal_with_pin(None, cert_pin, "win01.corp.example:5986")?;

    // 1. Unpinned with unverified chain -> UnknownHostIdentity before auth emission.
    let mut bad_chain_obs = default_obs(cert_pin);
    bad_chain_obs.server_chain_verified = false;
    let mut c_bad_chain = WinRmConnector::new(
        krb_config(
            "win01.corp.example:5986",
            JeaEndpointPolicy::default_powershell(),
            DEFAULT_MAX_RECEIVE_ROUNDS,
        )?,
        MockWinRmServer::new(bad_chain_obs),
        MockAuthProvider::new(),
    )?;
    assert!(matches!(
        c_bad_chain.acquire(&appraisal, &credential),
        Err(ExecutionError::UnknownHostIdentity)
    ));
    assert_eq!(c_bad_chain.auth_provider().initial_calls, 0);

    // 2. Unpinned with wrong hostname -> UnknownHostIdentity before auth emission.
    let mut bad_host_obs = default_obs(cert_pin);
    bad_host_obs.server_hostname_verified_for = Some(String::from("other.corp.example"));
    let mut c_bad_host = WinRmConnector::new(
        krb_config(
            "win01.corp.example:5986",
            JeaEndpointPolicy::default_powershell(),
            DEFAULT_MAX_RECEIVE_ROUNDS,
        )?,
        MockWinRmServer::new(bad_host_obs),
        MockAuthProvider::new(),
    )?;
    assert!(matches!(
        c_bad_host.acquire(&appraisal, &credential),
        Err(ExecutionError::UnknownHostIdentity)
    ));
    assert_eq!(c_bad_host.auth_provider().initial_calls, 0);

    // 3. Unpinned with verified chain + case-insensitive matching hostname -> succeeds.
    let mut ok_obs = default_obs(cert_pin);
    ok_obs.server_hostname_verified_for = Some(String::from("WIN01.CORP.EXAMPLE"));
    let mut c_ok = WinRmConnector::new(
        krb_config(
            "win01.corp.example:5986",
            JeaEndpointPolicy::default_powershell(),
            DEFAULT_MAX_RECEIVE_ROUNDS,
        )?,
        MockWinRmServer::new(ok_obs),
        MockAuthProvider::new(),
    )?;
    let sess = c_ok.acquire(&appraisal, &credential)?;
    assert_eq!(sess.pool_state(), RunspacePoolState::Opened);
    c_ok.release(sess);
    Ok(())
}

#[test]
fn inline_runspace_open_and_client_cert_mtls_binding() -> Result<(), Box<dyn std::error::Error>> {
    let cert_pin = mock_server_pin()?;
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
        SecretBytes::from_array([0x22; 32]),
    )?;
    let server = MockWinRmServer::new(default_obs(cert_pin));
    let mut bad_conn = WinRmConnector::new(bad_cfg, server, MockAuthProvider::new())?;
    let err = bad_conn.acquire(&appraisal, &credential).err();
    assert!(matches!(err, Some(ExecutionError::AuthDenied(_))));
    assert_eq!(bad_conn.transport_adapter().connect_calls, 0);
    assert_eq!(bad_conn.auth_provider().initial_calls, 0);

    // 2. Live TLS observation with mismatched or missing client cert/issuer MUST fail closed
    //    before any SOAP request is sent.
    let ok_binding = ClientCertBinding {
        cert_sha512: credential.material_digest(),
        issuer_sha512: Sha512Digest::from_bytes([0x88; 64]),
    };
    let make_ok_cfg = || -> Result<WinRmConnectorConfig, WinRmError> {
        WinRmConnectorConfig::new(
            ep.clone(),
            WinRmAuthMechanism::ClientCertificate(ok_binding.clone()),
            JeaEndpointPolicy::default_powershell(),
            MAX_PSRP_FRAGMENT_BYTES,
            DEFAULT_MAX_RECEIVE_ROUNDS,
            SecretBytes::from_array([0x33; 32]),
        )
    };
    let mut bad_mtls_obs = default_obs(cert_pin);
    bad_mtls_obs.client_cert_sha512 = Some(Sha512Digest::from_bytes([0x77; 64]));
    bad_mtls_obs.client_issuer_sha512 = Some(ok_binding.issuer_sha512);
    let mut mismatch_conn = WinRmConnector::new(
        make_ok_cfg()?,
        MockWinRmServer::new(bad_mtls_obs),
        MockAuthProvider::new(),
    )?;
    assert!(matches!(
        mismatch_conn.acquire(&appraisal, &credential),
        Err(ExecutionError::AuthDenied(_))
    ));
    assert_eq!(mismatch_conn.transport_adapter().close_calls, 1);
    assert_eq!(mismatch_conn.transport_adapter().post_calls, 0);

    // 3. Matching client-certificate digest + live mTLS observation + inline CreateResponse
    //    RunspacePool open succeeds.
    let mut ok_mtls_obs = default_obs(cert_pin);
    ok_mtls_obs.client_cert_sha512 = Some(ok_binding.cert_sha512);
    ok_mtls_obs.client_issuer_sha512 = Some(ok_binding.issuer_sha512);
    let mut server2 = MockWinRmServer::new(ok_mtls_obs);
    server2.reply_override = ScriptedReply::InlineRunspaceOpen;
    let mut ok_conn = WinRmConnector::new(make_ok_cfg()?, server2, MockAuthProvider::new())?;
    let session = ok_conn.acquire(&appraisal, &credential)?;
    assert_eq!(session.pool_state(), RunspacePoolState::Opened);
    assert_eq!(ok_conn.transport_adapter().post_calls, 1); // Only Create, 0 Receive rounds!
    assert_eq!(ok_conn.transport_adapter().seen_auth_headers, vec![None]);
    ok_conn.release(session);
    Ok(())
}

#[test]
fn live_tls_downgrade_and_pin_mismatch_abort_before_auth_emission()
-> Result<(), Box<dyn std::error::Error>> {
    let cert_pin = mock_server_pin()?;
    let (appraisal, credential, _input) =
        build_verified_appraisal(cert_pin, "win01.corp.example:5986")?;

    // Case A: Live TLS 1.2 downgrade after probe -> LIM-WINRM-PQ, 0 auth calls, connection closed.
    let cfg_a = krb_config(
        "win01.corp.example:5986",
        JeaEndpointPolicy::default_powershell(),
        DEFAULT_MAX_RECEIVE_ROUNDS,
    )?;
    let mut obs_a = default_obs(cert_pin);
    obs_a.tls_version = TlsVersion::Tls12;
    let mut conn_a =
        WinRmConnector::new(cfg_a, MockWinRmServer::new(obs_a), MockAuthProvider::new())?;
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
    let mut obs_b = default_obs(cert_pin);
    obs_b.tls_named_group = String::from("X25519");
    let mut conn_b =
        WinRmConnector::new(cfg_b, MockWinRmServer::new(obs_b), MockAuthProvider::new())?;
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
    let mut obs_c = default_obs(cert_pin);
    obs_c.server_cert_sha512 = Some(Sha512Digest::from_bytes([0xCD; 64]));
    let mut conn_c =
        WinRmConnector::new(cfg_c, MockWinRmServer::new(obs_c), MockAuthProvider::new())?;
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
    let mut obs_d = default_obs(cert_pin);
    obs_d.server_cert_sha512 = None;
    let mut conn_d =
        WinRmConnector::new(cfg_d, MockWinRmServer::new(obs_d), MockAuthProvider::new())?;
    assert!(matches!(
        conn_d.acquire(&appraisal, &credential),
        Err(ExecutionError::UnknownHostIdentity)
    ));
    assert_eq!(conn_d.auth_provider().initial_calls, 0);
    assert_eq!(conn_d.transport_adapter().close_calls, 1);

    // Case E: Missing RFC 5929 binding material -> UnknownHostIdentity, 0 auth calls.
    let cfg_e = krb_config(
        "win01.corp.example:5986",
        JeaEndpointPolicy::default_powershell(),
        DEFAULT_MAX_RECEIVE_ROUNDS,
    )?;
    let mut obs_e = default_obs(cert_pin);
    obs_e.server_cert_binding = None;
    let mut conn_e =
        WinRmConnector::new(cfg_e, MockWinRmServer::new(obs_e), MockAuthProvider::new())?;
    assert!(matches!(
        conn_e.acquire(&appraisal, &credential),
        Err(ExecutionError::UnknownHostIdentity)
    ));
    assert_eq!(conn_e.auth_provider().initial_calls, 0);
    assert_eq!(conn_e.transport_adapter().close_calls, 1);
    Ok(())
}

#[test]
fn reboot_required_and_post_reboot_boot_identity_probe() -> Result<(), Box<dyn std::error::Error>> {
    let cert_pin = mock_server_pin()?;
    let (appraisal, credential, input) =
        build_verified_appraisal(cert_pin, "win01.corp.example:5986")?;
    let cfg = krb_config(
        "win01.corp.example:5986",
        JeaEndpointPolicy::default_powershell(),
        DEFAULT_MAX_RECEIVE_ROUNDS,
    )?;

    let pre_boot = Sha512Digest::from_bytes([0x41; 64]);
    let post_boot = Sha512Digest::from_bytes([0x42; 64]);

    let mut server = MockWinRmServer::new(default_obs(cert_pin));
    server.push_output(format!(
        "{{\"pre_reboot_boot_digest\":\"{}\",\"status\":\"reboot_required\"}}",
        pre_boot.to_hex()
    ));
    server.push_output(format!(
        "{{\"boot_digest\":\"{}\",\"effect_already_applied\":true}}",
        post_boot.to_hex()
    ));

    let mut connector = WinRmConnector::new(cfg, server, MockAuthProvider::new())?;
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
fn authoritative_output_with_info_and_non_terminating_error_vs_uncertain_connection_lost()
-> Result<(), Box<dyn std::error::Error>> {
    let cert_pin = mock_server_pin()?;
    let (appraisal, credential, input) =
        build_verified_appraisal(cert_pin, "win01.corp.example:5986")?;
    let apply_digest = Sha512Digest::from_bytes([0x71; 64]);
    let verify_digest = Sha512Digest::from_bytes([0x72; 64]);
    let boot_digest = Sha512Digest::from_bytes([0x73; 64]);

    let mut server = MockWinRmServer::new(default_obs(cert_pin));
    server.reply_override = ScriptedReply::OutputPlusNonTerminatingErrorAndInfo;
    server.push_output(format!(
        "{{\"evidence_digest\":\"{}\",\"status\":\"applied\"}}",
        apply_digest.to_hex()
    ));
    server.push_output(format!(
        "{{\"evidence_digest\":\"{}\",\"status\":\"verified\"}}",
        verify_digest.to_hex()
    ));
    server.push_output(format!(
        "{{\"boot_digest\":\"{}\",\"effect_already_applied\":true}}",
        boot_digest.to_hex()
    ));

    let mut connector = WinRmConnector::new(
        krb_config(
            "win01.corp.example:5986",
            JeaEndpointPolicy::default_powershell(),
            DEFAULT_MAX_RECEIVE_ROUNDS,
        )?,
        server,
        MockAuthProvider::new(),
    )?;
    let mut sess = connector.acquire(&appraisal, &credential)?;
    assert_eq!(
        connector.execute_step(&mut sess, &input)?,
        ConnectorStepResult::Applied {
            evidence_digest: apply_digest
        }
    );
    assert_eq!(
        connector.verify_postcondition(&mut sess, &input)?,
        PostconditionResult::Verified {
            evidence_digest: verify_digest
        }
    );
    assert_eq!(
        connector.probe_boot_identity(&mut sess, &input)?,
        RebootBootObservation {
            boot_digest,
            effect_already_applied: true,
        }
    );
    connector.release(sess);
    Ok(())
}

#[test]
fn mid_flight_connection_lost_and_auth_rejections() -> Result<(), Box<dyn std::error::Error>> {
    let cert_pin = mock_server_pin()?;
    let (appraisal, credential, input) =
        build_verified_appraisal(cert_pin, "win01.corp.example:5986")?;

    // 1. Mid-flight ConnectionLost during execute_step -> ConnectorStepResult::ConnectionLost.
    let mut server = MockWinRmServer::new(default_obs(cert_pin));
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
    )?;
    let mut session = connector.acquire(&appraisal, &credential)?;
    assert_eq!(
        connector.execute_step(&mut session, &input)?,
        ConnectorStepResult::ConnectionLost
    );
    assert!(session.is_poisoned());
    assert_eq!(connector.transport_adapter().close_calls, 1);
    // Reusing the poisoned/retired session MUST fail closed rather than issuing another Command.
    assert!(matches!(
        connector.verify_postcondition(&mut session, &input),
        Err(ExecutionError::Connector(_))
    ));
    connector.release(session);
    assert_eq!(connector.transport_adapter().close_calls, 1);

    // Fresh session experiencing ConnectionLost during verify_postcondition also poisons & retires.
    let mut session_verify = connector.acquire(&appraisal, &credential)?;
    assert_eq!(
        connector.verify_postcondition(&mut session_verify, &input)?,
        PostconditionResult::ConnectionLost
    );
    assert!(session_verify.is_poisoned());
    assert_eq!(connector.transport_adapter().close_calls, 2);
    connector.release(session_verify);
    assert_eq!(connector.transport_adapter().close_calls, 2);

    // 2. Kerberos provider emits None -> AuthDenied + close.
    let mut auth2 = MockAuthProvider::new();
    auth2.return_none_for_krb = true;
    let mut conn2 = WinRmConnector::new(
        krb_config(
            "win01.corp.example:5986",
            JeaEndpointPolicy::default_powershell(),
            DEFAULT_MAX_RECEIVE_ROUNDS,
        )?,
        MockWinRmServer::new(default_obs(cert_pin)),
        auth2,
    )?;
    assert!(matches!(
        conn2.acquire(&appraisal, &credential),
        Err(ExecutionError::AuthDenied(_))
    ));
    assert_eq!(conn2.transport_adapter().close_calls, 1);

    // 3. Missing Kerberos mutual auth header on CreateResponse -> AuthDenied + close.
    let mut server3 = MockWinRmServer::new(default_obs(cert_pin));
    server3.reply_override = ScriptedReply::MissingMutualAuthHeader;
    let mut conn3 = WinRmConnector::new(
        krb_config(
            "win01.corp.example:5986",
            JeaEndpointPolicy::default_powershell(),
            DEFAULT_MAX_RECEIVE_ROUNDS,
        )?,
        server3,
        MockAuthProvider::new(),
    )?;
    assert!(matches!(
        conn3.acquire(&appraisal, &credential),
        Err(ExecutionError::AuthDenied(_))
    ));
    assert_eq!(conn3.transport_adapter().close_calls, 1);

    // 4. Persistent HTTP 401 -> exhausts MAX_NEGOTIATE_ROUNDS -> AuthDenied.
    let mut server4 = MockWinRmServer::new(default_obs(cert_pin));
    server4.reply_override = ScriptedReply::HttpStatus(401, Vec::new());
    let mut conn4 = WinRmConnector::new(
        krb_config(
            "win01.corp.example:5986",
            JeaEndpointPolicy::default_powershell(),
            DEFAULT_MAX_RECEIVE_ROUNDS,
        )?,
        server4,
        MockAuthProvider::new(),
    )?;
    assert!(matches!(
        conn4.acquire(&appraisal, &credential),
        Err(ExecutionError::AuthDenied(_))
    ));
    Ok(())
}

#[test]
fn hostile_peer_defenses_dtd_relatesto_pid_command_id_faults_and_round_limits()
-> Result<(), Box<dyn std::error::Error>> {
    let cert_pin = mock_server_pin()?;
    let (appraisal, credential, input) =
        build_verified_appraisal(cert_pin, "win01.corp.example:5986")?;

    let make_connector =
        |reply: ScriptedReply,
         fail_action: Option<&'static str>,
         max_rounds: usize|
         -> Result<WinRmConnector<MockWinRmServer, MockAuthProvider>, WinRmError> {
            let mut server = MockWinRmServer::new(default_obs(cert_pin));
            server.reply_override = reply;
            server.fail_on_action = fail_action;
            WinRmConnector::new(
                krb_config(
                    "win01.corp.example:5986",
                    JeaEndpointPolicy::default_powershell(),
                    max_rounds,
                )?,
                server,
                MockAuthProvider::new(),
            )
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

    // 5. Wrong CommandId in ReceiveResponse stream -> returns ConnectionLost + poisons session.
    let mut c_cid = make_connector(ScriptedReply::WrongCommandId, Some(ACTION_RECEIVE), 4)?;
    let mut sess = c_cid.acquire(&appraisal, &credential)?;
    assert_eq!(
        c_cid.execute_step(&mut sess, &input)?,
        ConnectorStepResult::ConnectionLost
    );
    assert!(sess.is_poisoned());
    c_cid.release(sess);

    // 6. Cross-pipeline PID injection in PSRP output -> returns ConnectionLost + poisons session.
    let mut c_pid = make_connector(ScriptedReply::WrongPidInOutput, Some(ACTION_COMMAND), 4)?;
    let mut sess = c_pid.acquire(&appraisal, &credential)?;
    assert_eq!(
        c_pid.execute_step(&mut sess, &input)?,
        ConnectorStepResult::ConnectionLost
    );
    assert!(sess.is_poisoned());
    c_pid.release(sess);

    // 6b. Tampered invocation_nonce in structured JSON output -> fails closed (IntegrityMismatch),
    //     poisons/retires session (1 close), and retries dispatch zero further Command envelopes
    //     across all three typed operations.
    {
        let mut c_t = make_connector(
            ScriptedReply::TamperedOutputBinding,
            Some(ACTION_COMMAND),
            4,
        )?;
        let mut sess = c_t.acquire(&appraisal, &credential)?;
        assert!(matches!(
            c_t.execute_step(&mut sess, &input),
            Err(ExecutionError::IntegrityMismatch(_))
        ));
        assert!(sess.is_poisoned());
        assert_eq!(c_t.transport_adapter().close_calls, 1);
        assert_eq!(c_t.transport_adapter().command_calls, 1);
        assert!(c_t.execute_step(&mut sess, &input).is_err());
        assert_eq!(c_t.transport_adapter().command_calls, 1);
        c_t.release(sess);
        assert_eq!(c_t.transport_adapter().close_calls, 1);

        let mut c_tv = make_connector(
            ScriptedReply::TamperedOutputBinding,
            Some(ACTION_COMMAND),
            4,
        )?;
        let mut sess = c_tv.acquire(&appraisal, &credential)?;
        assert!(matches!(
            c_tv.verify_postcondition(&mut sess, &input),
            Err(ExecutionError::IntegrityMismatch(_))
        ));
        assert!(sess.is_poisoned());
        assert_eq!(c_tv.transport_adapter().close_calls, 1);
        assert_eq!(c_tv.transport_adapter().command_calls, 1);
        assert!(c_tv.verify_postcondition(&mut sess, &input).is_err());
        assert_eq!(c_tv.transport_adapter().command_calls, 1);
        c_tv.release(sess);
        assert_eq!(c_tv.transport_adapter().close_calls, 1);

        let mut c_tb = make_connector(
            ScriptedReply::TamperedOutputBinding,
            Some(ACTION_COMMAND),
            4,
        )?;
        let mut sess = c_tb.acquire(&appraisal, &credential)?;
        assert!(matches!(
            c_tb.probe_boot_identity(&mut sess, &input),
            Err(ExecutionError::IntegrityMismatch(_))
        ));
        assert!(sess.is_poisoned());
        assert_eq!(c_tb.transport_adapter().close_calls, 1);
        assert_eq!(c_tb.transport_adapter().command_calls, 1);
        assert!(c_tb.probe_boot_identity(&mut sess, &input).is_err());
        assert_eq!(c_tb.transport_adapter().command_calls, 1);
        c_tb.release(sess);
        assert_eq!(c_tb.transport_adapter().close_calls, 1);
    }

    // 7. PSRP ERROR_RECORD with no authoritative output -> uncertain effect (ConnectionLost /
    //    boot probe Err), poisons/retires session (1 close), and retries dispatch zero further
    //    Command envelopes across all three typed operations.
    {
        let mut c_err = make_connector(
            ScriptedReply::ErrorRecordOnlyNoOutput,
            Some(ACTION_COMMAND),
            4,
        )?;
        let mut sess = c_err.acquire(&appraisal, &credential)?;
        assert_eq!(
            c_err.execute_step(&mut sess, &input)?,
            ConnectorStepResult::ConnectionLost
        );
        assert!(sess.is_poisoned());
        assert_eq!(c_err.transport_adapter().close_calls, 1);
        assert_eq!(c_err.transport_adapter().command_calls, 1);
        assert!(c_err.execute_step(&mut sess, &input).is_err());
        assert_eq!(c_err.transport_adapter().command_calls, 1);
        c_err.release(sess);
        assert_eq!(c_err.transport_adapter().close_calls, 1);

        let mut c_err_v = make_connector(
            ScriptedReply::ErrorRecordOnlyNoOutput,
            Some(ACTION_COMMAND),
            4,
        )?;
        let mut sess = c_err_v.acquire(&appraisal, &credential)?;
        assert_eq!(
            c_err_v.verify_postcondition(&mut sess, &input)?,
            PostconditionResult::ConnectionLost
        );
        assert!(sess.is_poisoned());
        assert_eq!(c_err_v.transport_adapter().close_calls, 1);
        assert_eq!(c_err_v.transport_adapter().command_calls, 1);
        assert!(c_err_v.verify_postcondition(&mut sess, &input).is_err());
        assert_eq!(c_err_v.transport_adapter().command_calls, 1);
        c_err_v.release(sess);
        assert_eq!(c_err_v.transport_adapter().close_calls, 1);

        let mut c_err_b = make_connector(
            ScriptedReply::ErrorRecordOnlyNoOutput,
            Some(ACTION_COMMAND),
            4,
        )?;
        let mut sess = c_err_b.acquire(&appraisal, &credential)?;
        assert!(c_err_b.probe_boot_identity(&mut sess, &input).is_err());
        assert!(sess.is_poisoned());
        assert_eq!(c_err_b.transport_adapter().close_calls, 1);
        assert_eq!(c_err_b.transport_adapter().command_calls, 1);
        assert!(c_err_b.probe_boot_identity(&mut sess, &input).is_err());
        assert_eq!(c_err_b.transport_adapter().command_calls, 1);
        c_err_b.release(sess);
        assert_eq!(c_err_b.transport_adapter().close_calls, 1);
    }

    // 8. PIPELINE_STATE = Failed (no authoritative output) -> uncertain effect (ConnectionLost /
    //    boot probe Err), poisons/retires session (1 close), and retries dispatch zero further
    //    Command envelopes across all three typed operations.
    {
        let mut c_pfail =
            make_connector(ScriptedReply::PipelineFailedState, Some(ACTION_COMMAND), 4)?;
        let mut sess = c_pfail.acquire(&appraisal, &credential)?;
        assert_eq!(
            c_pfail.execute_step(&mut sess, &input)?,
            ConnectorStepResult::ConnectionLost
        );
        assert!(sess.is_poisoned());
        assert_eq!(c_pfail.transport_adapter().close_calls, 1);
        assert_eq!(c_pfail.transport_adapter().command_calls, 1);
        assert!(c_pfail.execute_step(&mut sess, &input).is_err());
        assert_eq!(c_pfail.transport_adapter().command_calls, 1);
        c_pfail.release(sess);
        assert_eq!(c_pfail.transport_adapter().close_calls, 1);

        let mut c_pfail_v =
            make_connector(ScriptedReply::PipelineFailedState, Some(ACTION_COMMAND), 4)?;
        let mut sess = c_pfail_v.acquire(&appraisal, &credential)?;
        assert_eq!(
            c_pfail_v.verify_postcondition(&mut sess, &input)?,
            PostconditionResult::ConnectionLost
        );
        assert!(sess.is_poisoned());
        assert_eq!(c_pfail_v.transport_adapter().close_calls, 1);
        assert_eq!(c_pfail_v.transport_adapter().command_calls, 1);
        assert!(c_pfail_v.verify_postcondition(&mut sess, &input).is_err());
        assert_eq!(c_pfail_v.transport_adapter().command_calls, 1);
        c_pfail_v.release(sess);
        assert_eq!(c_pfail_v.transport_adapter().close_calls, 1);

        let mut c_pfail_b =
            make_connector(ScriptedReply::PipelineFailedState, Some(ACTION_COMMAND), 4)?;
        let mut sess = c_pfail_b.acquire(&appraisal, &credential)?;
        assert!(c_pfail_b.probe_boot_identity(&mut sess, &input).is_err());
        assert!(sess.is_poisoned());
        assert_eq!(c_pfail_b.transport_adapter().close_calls, 1);
        assert_eq!(c_pfail_b.transport_adapter().command_calls, 1);
        assert!(c_pfail_b.probe_boot_identity(&mut sess, &input).is_err());
        assert_eq!(c_pfail_b.transport_adapter().command_calls, 1);
        c_pfail_b.release(sess);
        assert_eq!(c_pfail_b.transport_adapter().close_calls, 1);
    }

    // 9. WS-Man CommandState Done before terminal PIPELINE_STATE -> returns ConnectionLost + poisons.
    let mut c_done = make_connector(ScriptedReply::PrematureCommandDone, Some(ACTION_COMMAND), 4)?;
    let mut sess = c_done.acquire(&appraisal, &credential)?;
    assert_eq!(
        c_done.execute_step(&mut sess, &input)?,
        ConnectorStepResult::ConnectionLost
    );
    assert!(sess.is_poisoned());
    c_done.release(sess);

    // 10. Exceeding max_receive_rounds during pipeline execution -> returns ConnectionLost + poisons.
    let mut c_ploop = make_connector(ScriptedReply::Normal, None, 2)?;
    let mut sess = c_ploop.acquire(&appraisal, &credential)?;
    c_ploop.transport_adapter_mut().reply_override = ScriptedReply::EmptyReceiveLoop;
    assert_eq!(
        c_ploop.execute_step(&mut sess, &input)?,
        ConnectorStepResult::ConnectionLost
    );
    assert!(sess.is_poisoned());
    c_ploop.release(sess);

    // 11. Server SESSION_CAPABILITY carrying a non-zero RPID violates [MS-PSRP] §2.2.2.1 ->
    //     fails closed, cleans up shell via Delete, and closes the connection.
    let mut c_bad_cap_rpid = make_connector(ScriptedReply::NonZeroRpidSessionCapability, None, 4)?;
    assert!(matches!(
        c_bad_cap_rpid.acquire(&appraisal, &credential),
        Err(ExecutionError::Connector(_))
    ));
    assert_eq!(c_bad_cap_rpid.transport_adapter().delete_calls, 1);
    assert_eq!(c_bad_cap_rpid.transport_adapter().close_calls, 1);
    Ok(())
}

#[test]
fn http11_soap_framing_roundtrip_with_ipv6_endpoint() -> Result<(), Box<dyn std::error::Error>> {
    let ep = WinRmEndpoint::parse("[fd00::5986]:5986")?;
    let body = b"<?xml version=\"1.0\"?><s:Envelope/>".as_slice();
    let auth = AuthHeader::new(SecretVec::new(CLIENT_SPNEGO_TOKEN_HDR.as_bytes().to_vec()))?;
    let req = encode_http_soap_request(&ep, "/wsman", Some(&auth), body)?;
    let req_str = std::str::from_utf8(req.as_bytes())?;
    assert!(req_str.starts_with("POST /wsman HTTP/1.1\r\nHost: [fd00::5986]:5986\r\n"));
    assert!(req_str.contains(&format!("Authorization: {CLIENT_SPNEGO_TOKEN_HDR}\r\n")));

    let raw_resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/soap+xml;charset=UTF-8\r\nWWW-Authenticate: {SERVER_SPNEGO_COMPLETE_HDR}\r\nContent-Length: {}\r\n\r\n{}",
        body.len(),
        std::str::from_utf8(body)?
    );
    let parsed = decode_http_soap_response(raw_resp.as_bytes())?;
    assert_eq!(parsed.status_code(), 200);
    assert_eq!(parsed.www_authenticate(), Some(SERVER_SPNEGO_COMPLETE_HDR));
    assert_eq!(parsed.body(), body);
    Ok(())
}

#[test]
fn multi_fragment_command_send_continuation_at_64_and_1024_bytes()
-> Result<(), Box<dyn std::error::Error>> {
    let cert_pin = mock_server_pin()?;
    let (appraisal, credential, input) =
        build_verified_appraisal(cert_pin, "win01.corp.example:5986")?;

    for max_frag in [64usize, 1024usize] {
        let ep = WinRmEndpoint::parse("win01.corp.example:5986")?;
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
            max_frag,
            DEFAULT_MAX_RECEIVE_ROUNDS,
            SecretBytes::from_array([0x88; 32]),
        )?;
        let apply_digest = Sha512Digest::from_bytes([0x9A; 64]);
        let mut server = MockWinRmServer::new(default_obs(cert_pin));
        server.push_output(format!(
            "{{\"evidence_digest\":\"{}\",\"status\":\"applied\"}}",
            apply_digest.to_hex()
        ));

        let mut connector = WinRmConnector::new(cfg, server, MockAuthProvider::new())?;
        let mut session = connector.acquire(&appraisal, &credential)?;
        assert!(
            connector
                .auth_provider()
                .last_server_negotiate_token
                .is_some()
        );

        let step_res = connector.execute_step(&mut session, &input)?;
        assert_eq!(
            step_res,
            ConnectorStepResult::Applied {
                evidence_digest: apply_digest,
            }
        );
        assert!(!session.is_poisoned());
        let srv = connector.transport_adapter();
        assert_eq!(srv.command_calls, 1);
        assert!(
            srv.send_calls >= 1,
            "expected multi-fragment Send calls for max_frag={max_frag}"
        );
        assert_eq!(srv.send_end_flags.len(), srv.send_calls);
        assert!(srv.send_end_flags[..srv.send_calls - 1].iter().all(|&f| !f));
        assert!(srv.send_end_flags[srv.send_calls - 1]);
        // Verify exact WS-Man action ordering: Command -> Send+ -> Receive+ -> Signal.
        let cmd_pos = srv
            .action_sequence
            .iter()
            .position(|a| a == ACTION_COMMAND)
            .ok_or("missing Command")?;
        let first_send = srv
            .action_sequence
            .iter()
            .position(|a| a == ACTION_SEND)
            .ok_or("missing Send")?;
        let last_send = srv
            .action_sequence
            .iter()
            .rposition(|a| a == ACTION_SEND)
            .ok_or("missing last Send")?;
        let first_pipe_recv = srv
            .action_sequence
            .iter()
            .enumerate()
            .skip(cmd_pos + 1)
            .find(|(_, a)| a.as_str() == ACTION_RECEIVE)
            .map(|(i, _)| i)
            .ok_or("missing pipeline Receive")?;
        let sig_pos = srv
            .action_sequence
            .iter()
            .position(|a| a == ACTION_SIGNAL)
            .ok_or("missing Signal")?;
        assert_eq!(first_send, cmd_pos + 1);
        assert_eq!(first_pipe_recv, last_send + 1);
        assert!(sig_pos > first_pipe_recv);
        assert_eq!(srv.captured_commands_clixml.len(), 1);
        assert!(srv.captured_commands_clixml[0].contains("Munio-InvokeTypedStep"));

        connector.release(session);
        assert_eq!(connector.transport_adapter().delete_calls, 1);
    }
    Ok(())
}

#[test]
fn post_command_failure_sends_signal_and_poisons_session() -> Result<(), Box<dyn std::error::Error>>
{
    let cert_pin = mock_server_pin()?;
    let (appraisal, credential, input) =
        build_verified_appraisal(cert_pin, "win01.corp.example:5986")?;

    // 1. max_receive_rounds exhaustion during pipeline -> returns ConnectionLost + Signal + poisoned.
    let mut c_rounds = WinRmConnector::new(
        krb_config(
            "win01.corp.example:5986",
            JeaEndpointPolicy::default_powershell(),
            2,
        )?,
        MockWinRmServer::new(default_obs(cert_pin)),
        MockAuthProvider::new(),
    )?;
    let mut sess_1 = c_rounds.acquire(&appraisal, &credential)?;
    c_rounds.transport_adapter_mut().reply_override = ScriptedReply::EmptyReceiveLoop;
    assert_eq!(
        c_rounds.execute_step(&mut sess_1, &input)?,
        ConnectorStepResult::ConnectionLost
    );
    assert_eq!(c_rounds.transport_adapter().signal_calls, 1);
    assert!(sess_1.is_poisoned());
    let posts_after_poison = c_rounds.transport_adapter().post_calls;
    assert!(c_rounds.execute_step(&mut sess_1, &input).is_err());
    assert_eq!(c_rounds.transport_adapter().post_calls, posts_after_poison);
    c_rounds.release(sess_1);
    assert_eq!(c_rounds.transport_adapter().delete_calls, 1);
    assert_eq!(c_rounds.transport_adapter().close_calls, 1);

    // 2. Wrong CommandId in ReceiveResponse -> returns ConnectionLost + Signal + poisoned.
    let mut srv_cid = MockWinRmServer::new(default_obs(cert_pin));
    srv_cid.reply_override = ScriptedReply::WrongCommandId;
    srv_cid.fail_on_action = Some(ACTION_RECEIVE);
    let mut c_cid = WinRmConnector::new(
        krb_config(
            "win01.corp.example:5986",
            JeaEndpointPolicy::default_powershell(),
            4,
        )?,
        srv_cid,
        MockAuthProvider::new(),
    )?;
    let mut sess_2 = c_cid.acquire(&appraisal, &credential)?;
    assert_eq!(
        c_cid.execute_step(&mut sess_2, &input)?,
        ConnectorStepResult::ConnectionLost
    );
    assert_eq!(c_cid.transport_adapter().signal_calls, 1);
    assert!(sess_2.is_poisoned());
    c_cid.release(sess_2);
    assert_eq!(c_cid.transport_adapter().delete_calls, 1);
    assert_eq!(c_cid.transport_adapter().close_calls, 1);
    Ok(())
}
