//! First-party WinRM / WS-Man SOAP 1.2 / MS-PSRP (rev 21.0) agentless connector for Munio.
//!
//! This crate implements [`munio_execution::AgentlessConnector`] over HTTPS (default port `5986`)
//! using strictly pure Rust (`#![forbid(unsafe_code)]`, zero native C `-sys` dependencies):
//! - Hardened, bounded XML 1.0 parsing ([`xml`]) that unconditionally rejects `<!DOCTYPE`,
//!   `<!ENTITY`, unexpected processing instructions, duplicate attributes, illegal control
//!   characters, and resource exhaustion.
//! - Clean-room `[MS-PSRP]` rev 21.0 binary fragment framing, bounded stateful reassembly,
//!   40-byte message headers, and RunspacePool / Pipeline state machines ([`psrp`]).
//! - WS-Man SOAP 1.2 envelope encoding/decoding with `RelatesTo` correlation, strict RFC 4648
//!   Base64, and SOAP `Fault` inspection ([`wsman`]).
//! - Kerberos SPNEGO (with TLS `tls-server-end-point` channel binding and mutual authentication)
//!   and client-certificate authentication adapters, optional JEA constrained endpoint naming,
//!   and unconditional fail-closed refusal of legacy NTLM/CredSSP/Basic/Digest mechanisms under
//!   `LIM-WINRM-LEGACY-MECH` ([`auth`]).
//! - HTTPS-only transport policy bound to [`munio_execution::VerifiedTransportAppraisal`] with
//!   TLS 1.3 hybrid-PQ floor enforcement (`LIM-WINRM-PQ`), server certificate SHA-512 pinning,
//!   post-connect re-verification, and bounded HTTP/1.1 SOAP framing ([`transport`]).
//! - Typed, non-interpolated remote step execution, independent postcondition verification,
//!   post-reboot boot-identity probing, and fail-closed `ConnectionLost` reporting ([`connector`]).

#![forbid(unsafe_code)]

pub mod auth;
pub mod connector;
pub mod error;
pub mod psrp;
pub mod transport;
pub mod wsman;
pub mod xml;

pub use auth::{
    AuthHeader, ClientCertBinding, JeaEndpointPolicy, KerberosSpnegoConfig, WinRmAuthMechanism,
    WinRmAuthProvider, validate_auth_mechanism,
};
pub use connector::{
    DEFAULT_MAX_RECEIVE_ROUNDS, TypedWinRmCommand, WinRmConnector, WinRmConnectorConfig,
    WinRmSession,
};
pub use error::WinRmError;
pub use psrp::{
    MAX_FRAGMENTS_PER_OBJECT, MAX_INFLIGHT_OBJECTS, MAX_PSRP_FRAGMENT_BYTES,
    MAX_PSRP_MESSAGE_BYTES, MAX_REASSEMBLER_BUFFER_BYTES, PSRP_DESTINATION_CLIENT,
    PSRP_DESTINATION_SERVER, PSRP_FLAG_END, PSRP_FLAG_START, PSRP_FRAGMENT_HEADER_BYTES,
    PSRP_MESSAGE_HEADER_BYTES, PSRP_MSG_CREATE_PIPELINE, PSRP_MSG_END_OF_PIPELINE_INPUT,
    PSRP_MSG_ERROR_RECORD, PSRP_MSG_INIT_RUNSPACEPOOL, PSRP_MSG_PIPELINE_INPUT,
    PSRP_MSG_PIPELINE_OUTPUT, PSRP_MSG_PIPELINE_STATE, PSRP_MSG_RUNSPACEPOOL_STATE,
    PSRP_MSG_SESSION_CAPABILITY, PipelineFsm, PipelineState, PsrpFragment, PsrpFragmenter,
    PsrpMessage, PsrpReassembler, RunspacePoolFsm, RunspacePoolState,
};
pub use transport::{
    DEFAULT_WINRM_HTTPS_PORT, MAX_HTTP_BODY_BYTES, MAX_HTTP_HEADER_BYTES, TlsChannelBinding,
    WinRmEndpoint, WinRmHttpResponse, WinRmTlsPolicy, WinRmTransport, WinRmTransportObservation,
    decode_http_soap_response, encode_http_soap_request,
};
pub use wsman::{
    Base64Error, CommandState, DEFAULT_PSRP_RESOURCE_URI, MAX_WSMAN_ENVELOPE_BYTES,
    WSMAN_SOAP_CONTENT_TYPE, WsManCommandResponse, WsManCreateResponse, WsManFault,
    WsManIdentifyResponse, WsManReceiveResponse, WsManStreamChunk, build_command_envelope,
    build_create_envelope, build_delete_envelope, build_identify_envelope, build_receive_envelope,
    build_send_envelope, build_signal_terminate_envelope, decode_base64_strict,
    encode_base64_strict, parse_command_response, parse_create_response, parse_delete_response,
    parse_identify_response, parse_receive_response, parse_signal_response,
};
pub use xml::{
    MAX_XML_ATTRS_PER_ELEMENT, MAX_XML_BYTES, MAX_XML_DEPTH, MAX_XML_ELEMENTS, MAX_XML_NAME_BYTES,
    MAX_XML_TEXT_BYTES, XmlDocument, XmlElement, escape_xml_attr, escape_xml_text, parse_document,
};
