//! SSH-2.0 agentless connector policy layer, wire/host-identity/adapter contract, and pluggable
//! transport/auth/Host-CA seam for Munio.
//!
//! This crate implements [`munio_execution::AgentlessConnector`] over pluggable SSH-2.0 backend
//! traits (`#![forbid(unsafe_code)]`, zero native C `-sys` dependencies). It enforces policy,
//! framing, certificate verification rules, credential binding, and adapter response verification;
//! concrete network/cryptographic backends are supplied separately through the traits below:
//! - [`SshTransport`]: executes live TCP/SSH-2.0 transport handshakes, non-secret
//!   `SSH_MSG_KEXINIT` probes, client authentication exchanges, bounded RFC 4254 exec channels,
//!   and session teardown, returning raw wire observations for re-verification.
//! - [`SshAuthProvider`]: produces ephemeral session-bound public-key or short-lived user
//!   certificate authentication material (`SshAuthToken`) bound to [`munio_execution::BoundCredential`]
//!   and the live SSH session hash.
//! - [`SshHostCaVerifier`]: verifies the cryptographic OpenSSH Host CA signature over the parsed
//!   certificate's signed prefix bytes against the pinned CA public-key wire blob.
//! - [`SshClock`]: supplies a fresh trusted Unix timestamp on every session acquisition (default
//!   [`SystemSshClock`]).
//!
//! Enforced security invariants:
//! - Bounded RFC 4251 / RFC 4253 binary wire encoding/decoding, `SSH-2.0` identification banner
//!   validation (including Windows OpenSSH `>= 7.9` floor detection with explicit non-JEA
//!   posture), mandatory OpenSSH strict-KEX (`kex-strict-c-v00@openssh.com` /
//!   `kex-strict-s-v00@openssh.com`) signaling and transport framing verification, and
//!   `SSH_MSG_KEXINIT` first-match negotiation enforcing the RFC 10042
//!   `mlkem768x25519-sha256` hybrid-PQ KEX floor without offering `sntrup761x25519-sha512` by
//!   default ([`wire`]).
//! - Zero-TOFU host identity verification requiring either a pre-enrolled host public-key
//!   SHA-512 pin or a pinned OpenSSH Host CA root with clean-room OpenSSH certificate v01
//!   wire parsing, exact principal checking, conservative clock-uncertainty validity windows,
//!   fail-closed critical option handling, delegated cryptographic CA signature verification,
//!   and exchange-hash (`H`) host signature binding to the verified host or certificate subject
//!   key ([`host_identity`], [`transport`]).
//! - Client authentication policy permitting only public-key and short-lived OpenSSH user
//!   certificate blobs (parsed directly from wire bytes for type, CA pin, principals, critical
//!   options, and lifetime) bound to [`munio_execution::BoundCredential`] and session hash, with
//!   zeroized ephemeral token custody dropped immediately after `authenticate` completes and
//!   unconditional refusal of password, keyboard-interactive, and `none` authentication ([`auth`]).
//! - Fixed signed adapter path validation and exact canonical MCJ-1 structured stdin/stdout
//!   framing with unknown-field rejection, self-reported adapter binary SHA-512 matching under
//!   the trusted-host model (independent remote binary attestation is outside the SSH stdout
//!   protocol boundary), domain-separated evidence digesting, and zero shell interpolation
//!   ([`adapter`]).
//! - Bounded RFC 4254 exec channel state machine and post-transport output validation preserving
//!   distinct exit status, exit signal (rejecting control and Unicode bidi characters), stdout
//!   truncation, and stderr truncation accounting ([`channel`]).
//! - Transport policy bound to [`munio_execution::VerifiedTransportAppraisal`], non-secret
//!   KEXINIT capability probing, exact client `SSH_MSG_KEXINIT` verification, fresh post-connect
//!   and pre-auth clock revalidation, independent postcondition verification, post-reboot
//!   boot-identity probing, and fail-closed `ConnectionLost` reporting ([`transport`],
//!   [`connector`]).

#![forbid(unsafe_code)]

pub mod adapter;
pub mod auth;
pub mod channel;
pub mod connector;
pub mod error;
pub mod host_identity;
pub mod transport;
pub mod wire;

pub use adapter::{
    AdapterPlatform, AdapterResponse, FixedSignedAdapter, MAX_ADAPTER_PATH_BYTES,
    MAX_SSH_STDIN_BYTES, MIN_WINDOWS_OPENSSH_VERSION, TypedSshOperation, parse_adapter_response,
};
pub use auth::{
    MAX_SSH_USERNAME_LEN, SshAuthMechanism, SshAuthProvider, SshAuthToken, SshPublicKeyAuth,
    SshUserCertificateAuth, validate_auth_mechanism, validate_username,
};
pub use channel::{
    ChannelLimits, ChannelOutput, ChannelState, ExitOutcome, MAX_EXIT_SIGNAL_BYTES,
    MAX_SSH_STDERR_BYTES, MAX_SSH_STDOUT_BYTES, SshExecChannelFsm, validate_exit_signal,
};
pub use connector::{SshClock, SshConnector, SshConnectorConfig, SshSession, SystemSshClock};
pub use error::SshError;
pub use host_identity::{
    MAX_HOST_CERT_BYTES, MAX_HOST_CERT_PRINCIPALS, MAX_HOST_CERT_VALIDITY_SECS,
    OPENSSH_CERT_TYPE_HOST, OPENSSH_CERT_TYPE_USER, OpenSshCertificate, SshHostCaPolicy,
    SshHostCaVerifier, SshHostIdentityPolicy, VerifiedHostIdentity, encode_ed25519_public_key_blob,
    extract_ssh_key_type, verify_host_identity,
};
pub use transport::{
    DEFAULT_SSH_PORT, SshEndpoint, SshKexProbeResult, SshTransport, SshTransportObservation,
    SshTransportPolicy, VerifiedExchangeHashSignature, VerifiedSshHandshake,
};
pub use wire::{
    ADMITTED_SSH_AEAD_CIPHERS, ADMITTED_SSH_HOST_KEY_ALGORITHMS, ADMITTED_SSH_MAC_ALGORITHMS,
    ADMITTED_SSH_NON_AEAD_CIPHERS, DEFAULT_OFFERED_SSH_KEX, LegacyNonKexCategory,
    MAX_SSH_BANNER_BYTES, MAX_SSH_NAMELIST_ENTRIES, MAX_SSH_STRING_BYTES, NegotiatedAlgorithms,
    PERMITTED_LEGACY_SSH_CIPHERS, PERMITTED_LEGACY_SSH_HOST_KEY_ALGORITHMS,
    PERMITTED_LEGACY_SSH_MAC_ALGORITHMS, SSH_EXT_INFO_CLIENT, SSH_EXT_INFO_SERVER,
    SSH_HOST_KEY_BINDINGS, SSH_MSG_KEXINIT, SSH_STRICT_KEX_CLIENT_EXT, SSH_STRICT_KEX_SERVER_EXT,
    SshBanner, SshHostKeyBinding, SshKexInit, SshWireReader, SshWireWriter,
    classify_legacy_non_kex_algorithm, find_host_key_binding, is_aead_cipher,
    is_kex_signaling_marker, negotiate_kexinit,
};
