//! First-party WinRM / WS-Man SOAP 1.2 / `[MS-PSRP]` (rev 21.0) agentless connector protocol
//! and policy core for Munio.
//!
//! # Security Boundary (Protocol Core vs. Concrete Adapters)
//!
//! This crate is a `#![forbid(unsafe_code)]`, pure-Rust **protocol and policy core** implementing
//! [`munio_execution::AgentlessConnector`] over pluggable [`WinRmTransport`] and
//! [`WinRmAuthProvider`] traits. No production socket/TLS or GSSAPI/SSPI adapter is compiled into
//! this crate; end-to-end transport and authentication guarantees therefore depend on a validated
//! production adapter honoring the trait contracts documented on [`WinRmTransport`] and
//! [`WinRmAuthProvider`]:
//! - **Handshake-time TLS group and version enforcement:** The transport adapter MUST restrict
//!   TLS versions and key-exchange named groups at handshake time according to [`WinRmTlsPolicy`]
//!   (post-connect re-verification is defense-in-depth and cannot undo an insecure handshake).
//! - **Server authentication:** When unpinned, the transport adapter MUST validate the server
//!   certificate chain against trusted roots and verify the target hostname/IP SAN against
//!   [`WinRmEndpoint::host`], reporting `server_chain_verified` and
//!   `server_hostname_verified_for` honestly; when pinned, the SHA-512 leaf pin is additionally
//!   verified before any authentication token is requested or transmitted.
//! - **Standards-defined RFC 5929 channel binding:** The transport adapter MUST supply the live
//!   server leaf certificate DER via [`ServerCertBindingMaterial::Der`], and the authentication
//!   adapter MUST bind the variable-length [`TlsChannelBinding`] `tls-server-end-point:`
//!   application data into GSSAPI/SSPI Kerberos authentication.
//! - **Authentication token and credential-memory custody:** The authentication adapter MUST
//!   negotiate Kerberos only (never NTLM/CredSSP/Basic/Digest), verify mutual authentication on
//!   handshake completion, never replay single-use `AP-REQ` tokens across requests, and zeroize
//!   all transient credential buffers in memory.
//!
//! # Modules
//!
//! - [`xml`]: Hardened, bounded, namespace-aware XML 1.0 parser unconditionally rejecting
//!   `<!DOCTYPE`, `<!ENTITY`, unexpected processing instructions, duplicate attributes, illegal
//!   control characters, and resource exhaustion.
//! - [`psrp`]: Clean-room `[MS-PSRP]` rev 21.0 binary fragment framing, bounded replay-fenced
//!   reassembly, `[MS-PSRP]` §2.2.5.3.1 string escaping/decoding, 40-byte message headers, and
//!   RunspacePool / Pipeline state machines (including `APPLICATION_PRIVATE_DATA` and bounded
//!   informational streams).
//! - [`wsman`]: Namespace-validated WS-Man SOAP 1.2 envelope builders/parsers with explicit
//!   `<w:OperationTimeout>`, `RelatesTo` correlation, `.NET` mixed-endian GUID formatting, strict
//!   RFC 4648 Base64, and structured SOAP `Fault` / `WSManFault` inspection.
//! - [`auth`]: Allowlisted `Authorization` / `WWW-Authenticate` header validation (without
//!   heap-copying secrets), SPNEGO DER OID inspection rejecting NTLM, Kerberos-only and mTLS
//!   policies, JEA constrained endpoint naming, and `LIM-WINRM-LEGACY-MECH` enforcement.
//! - [`transport`]: HTTPS-only endpoint and TLS policy derivation bound to
//!   [`munio_execution::VerifiedTransportAppraisal`], RFC 5929 §4.1 `tls-server-end-point`
//!   channel binding, unpinned chain+hostname verification, and strict RFC 9112 HTTP/1.1 framing.
//! - [`connector`]: Typed non-interpolated remote execution (`INIT_RUNSPACEPOOL` /
//!   `CREATE_PIPELINE`), multi-round HTTP 401 `Negotiate` continuation, idle `Receive`
//!   `OperationTimeout` polling with wall-clock budget, and authoritative typed-result handling.

#![forbid(unsafe_code)]

pub mod auth;
pub mod connector;
pub(crate) mod der;
pub mod error;
pub mod psrp;
pub mod transport;
pub mod wsman;
pub mod xml;

pub use auth::{
    AuthHeader, ClientCertBinding, JeaEndpointPolicy, KerberosSpnegoConfig, MAX_AUTH_HEADER_BYTES,
    MAX_JEA_CONFIG_NAME_LEN, MAX_KERBEROS_FIELD_LEN, MAX_NEGOTIATE_ROUNDS, NegotiateTokenKind,
    SpnegoNegState, WinRmAuthMechanism, WinRmAuthProvider, classify_negotiate_token,
    inspect_spnego_neg_state, validate_auth_mechanism, validate_server_negotiate_response_token,
    validate_server_negotiate_token, validate_www_authenticate_challenge,
};
pub use connector::{
    DEFAULT_CLOCK_UNCERTAINTY_SECS, DEFAULT_CONNECT_TIMEOUT_SECS, DEFAULT_MAX_RECEIVE_ROUNDS,
    DEFAULT_RECEIVE_WALL_BUDGET_SECS, EXCHANGE_RESPONSE_GRACE, MAX_CLOCK_UNCERTAINTY_SECS,
    MAX_CONNECT_TIMEOUT_SECS, MAX_ORPHANED_SHELL_RECORDS, MAX_RECEIVE_ROUNDS_CEILING,
    MAX_RECEIVE_WALL_BUDGET_SECS, OrphanedShellRecord, SystemWinRmClock, TypedWinRmCommand,
    WinRmClock, WinRmConnector, WinRmConnectorConfig, WinRmSession,
};
pub use error::WinRmError;
pub use munio_custody::secret::{SecretBytes, SecretVec};
pub use psrp::{
    CLIXML_NS, MAX_APPLICATION_PRIVATE_DATA_BYTES, MAX_FRAGMENTS_PER_OBJECT,
    MAX_FRAGMENTS_PER_STREAM_CHUNK, MAX_INBOUND_PSRP_FRAGMENT_BYTES, MAX_INFLIGHT_OBJECTS,
    MAX_PIPELINE_ERROR_BYTES, MAX_PIPELINE_ERROR_RECORDS, MAX_PIPELINE_INFO_BYTES,
    MAX_PIPELINE_INFO_RECORDS, MAX_PSRP_FRAGMENT_BYTES, MAX_PSRP_MESSAGE_BYTES,
    MAX_REASSEMBLER_BUFFER_BYTES, PSRP_DESTINATION_CLIENT, PSRP_DESTINATION_SERVER, PSRP_FLAG_END,
    PSRP_FLAG_START, PSRP_FRAGMENT_HEADER_BYTES, PSRP_MESSAGE_HEADER_BYTES,
    PSRP_MSG_APPLICATION_PRIVATE_DATA, PSRP_MSG_CREATE_PIPELINE, PSRP_MSG_DEBUG_RECORD,
    PSRP_MSG_END_OF_PIPELINE_INPUT, PSRP_MSG_ERROR_RECORD, PSRP_MSG_INFORMATION_RECORD,
    PSRP_MSG_INIT_RUNSPACEPOOL, PSRP_MSG_PIPELINE_HOST_CALL, PSRP_MSG_PIPELINE_INPUT,
    PSRP_MSG_PIPELINE_OUTPUT, PSRP_MSG_PIPELINE_STATE, PSRP_MSG_PROGRESS_RECORD,
    PSRP_MSG_RUNSPACEPOOL_HOST_CALL, PSRP_MSG_RUNSPACEPOOL_INIT_DATA, PSRP_MSG_RUNSPACEPOOL_STATE,
    PSRP_MSG_SESSION_CAPABILITY, PSRP_MSG_VERBOSE_RECORD, PSRP_MSG_WARNING_RECORD, PipelineFsm,
    PipelineInfoRecord, PipelineInfoStream, PipelineState, PsrpFragment, PsrpFragmenter,
    PsrpMessage, PsrpReassembler, RunspacePoolFsm, RunspacePoolState, decode_fragment_stream,
    decode_psrp_string, encode_psrp_string,
};
pub use transport::{
    ADMITTED_TLS12_CNSA_EXCEPTION_CIPHER_SUITES, ADMITTED_TLS12_EXCEPTION_CIPHER_SUITES,
    DEFAULT_WINRM_HTTPS_PORT, HttpSoapRequest, MAX_HTTP_BODY_BYTES, MAX_HTTP_HEADER_BYTES,
    MAX_HTTP_HEADER_COUNT, MAX_SERVER_CERT_DER_BYTES, ServerCertBindingMaterial,
    ServerCertSignatureHash, TlsChannelBinding, WinRmEndpoint, WinRmHttpResponse, WinRmTlsPolicy,
    WinRmTransport, WinRmTransportObservation, decode_http_soap_response, encode_http_soap_request,
};
pub use wsman::{
    Base64Error, CommandState, DEFAULT_PSRP_RESOURCE_URI, DEFAULT_WSMAN_OPERATION_TIMEOUT_SECS,
    MAX_WSMAN_ENVELOPE_BYTES, MAX_WSMAN_OPERATION_TIMEOUT_SECS, MAX_WSMAN_SOAP_TEXT_BYTES,
    WSMAN_FAULT_CODE_OPERATION_TIMEDOUT, WSMAN_SOAP_CONTENT_TYPE, WsManCommandResponse,
    WsManCreateResponse, WsManIdentifyResponse, WsManReceiveResponse, WsManSendParams,
    WsManStreamChunk, build_command_envelope, build_create_envelope, build_delete_envelope,
    build_identify_envelope, build_receive_envelope, build_send_envelope,
    build_signal_terminate_envelope, decode_base64_strict, encode_base64_strict,
    format_dotnet_guid_lower, format_dotnet_guid_upper, format_message_id, parse_command_response,
    parse_create_response, parse_delete_response, parse_identify_response, parse_receive_response,
    parse_send_response, parse_signal_response,
};
pub use xml::{
    MAX_XML_ATTRS_PER_ELEMENT, MAX_XML_BYTES, MAX_XML_DEPTH, MAX_XML_ELEMENTS, MAX_XML_NAME_BYTES,
    MAX_XML_NAMESPACE_URI_BYTES, MAX_XML_RETAINED_BYTES, MAX_XML_TEXT_BYTES,
    MAX_XML_TOTAL_NAMESPACE_BYTES, XmlDocument, XmlElement, escape_xml_attr, escape_xml_text,
    parse_document,
};
