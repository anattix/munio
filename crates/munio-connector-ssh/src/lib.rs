//! SSH-2.0 agentless connector policy layer, wire/host-identity/adapter contract, and pluggable
//! transport/auth/Host-CA/User-CA/signature-verifier seam for Munio.
//!
//! This crate implements [`munio_execution::AgentlessConnector`] over pluggable SSH-2.0 backend
//! traits (`#![forbid(unsafe_code)]`, zero native C `-sys` dependencies). It enforces policy,
//! framing, certificate verification rules, credential binding, bounded operation deadlines, and
//! contextualized adapter response verification; concrete network/cryptographic backends are
//! supplied separately through the traits below:
//! - [`SshTransport`]: executes bounded TCP/SSH-2.0 transport handshakes, non-secret
//!   `SSH_MSG_KEXINIT` probes, client authentication exchanges, bounded RFC 4254 exec channels,
//!   and session teardown, returning raw wire observations for re-verification. Reconstructing the
//!   raw exchange hash (`H` / `session_id`) from the live wire transcript
//!   (`V_C || V_S || I_C || I_S || K_S || Q_C || Q_S || K` per RFC 4253 §8 / RFC 10042) is the
//!   concrete transport backend's responsibility; [`VerifiedSshHandshake::verify`] enforces digest
//!   length, verifies the server host signature over `H`, and binds
//!   `session_id_sha512 == SHA-512(H)`.
//! - [`SshAuthProvider`]: produces ephemeral session-bound public-key or short-lived user
//!   certificate authentication material (`SshAuthToken`) bound to [`munio_execution::BoundCredential`]
//!   and the live raw SSH session identifier ([`SshSessionId`], using
//!   [`build_rfc4252_publickey_signing_payload`] for exact RFC 4252 §7 signing bytes).
//! - [`SshHostCaVerifier`]: verifies the cryptographic OpenSSH Host CA signature over the parsed
//!   host certificate's signed prefix bytes against the pinned Host CA public-key wire blob.
//! - [`SshUserCaVerifier`]: verifies the cryptographic OpenSSH User CA signature over the parsed
//!   user certificate's signed prefix bytes against the pinned User CA public-key wire blob
//!   (kept strictly separate at the type level from [`SshHostCaVerifier`]).
//! - [`SshHostSignatureVerifier`]: cryptographically verifies the server's exchange-hash (`H`)
//!   signature over the raw exchange hash using the verified pinned host key or OpenSSH host
//!   certificate subject key, producing a sealed [`VerifiedExchangeHashSignature`].
//! - [`SshClock`]: supplies a fresh trusted Unix timestamp on every probe, connect, auth, and
//!   exec boundary (default [`SystemSshClock`]).
//!
//! Enforced security invariants:
//! - Bounded RFC 4251 / RFC 4253 binary wire encoding/decoding, `SSH-2.0` identification banner
//!   validation (including Windows OpenSSH `>= 7.9` floor detection with explicit non-JEA
//!   posture), mandatory OpenSSH strict-KEX (`kex-strict-c-v00@openssh.com` /
//!   `kex-strict-s-v00@openssh.com`) signaling and transport framing verification, and
//!   `SSH_MSG_KEXINIT` first-match negotiation enforcing the RFC 10042
//!   `mlkem768x25519-sha256` hybrid-PQ KEX floor while unconditionally refusing
//!   `sntrup761x25519-sha512` on live handshakes (probes skip `sntrup761x25519-sha512` so
//!   centralized floor appraisal evaluates an offerable KEX algorithm, while low-level
//!   [`negotiate_kexinit`] still identifies and tags `sntrup761x25519-sha512` as
//!   `lattice_only_pq`) ([`wire`]).
//! - Zero-TOFU host identity verification requiring either a pre-enrolled host public-key
//!   SHA-512 pin (bound to its declared plain wire key type and strictly structurally validated)
//!   or a pinned OpenSSH Host CA root with clean-room OpenSSH certificate v01 wire parsing
//!   (including strict uncompressed SEC1 ECDSA point length, odd `2048..=8192`-bit RSA modulus
//!   bounds, strict CA key structure and closed CA signature-algorithm checks), exact principal
//!   checking, endpoint-host binding (`MatchEndpoint` default or `ExplicitAlias`), conservative
//!   clock-uncertainty validity windows, fail-closed critical option handling, delegated
//!   cryptographic CA signature verification, and cryptographically verified exchange-hash (`H`)
//!   host signature binding (verifying digest length against the negotiated KEX, supporting both
//!   RFC 4253/8332 2-string signatures and OpenSSH `PROTOCOL.u2f` security-key `flags || counter`
//!   framing via [`SshSkSignatureMetadata`], where unattended SK host keys may carry
//!   `no-touch-required` (`flags == 0x00`) and concrete [`SshHostSignatureVerifier`] backends
//!   enforce FIDO2 `application`, `user_presence`, and `user_verification` policy, and matching
//!   the embedded SSH signature-blob algorithm before invoking [`SshHostSignatureVerifier`])
//!   ([`host_identity`], [`transport`]).
//! - Client authentication policy governed uniformly by [`SSH_HOST_KEY_BINDINGS`] permitting only
//!   public-key (with strict plain public-key wire validation and digest verification) and
//!   short-lived OpenSSH user certificate blobs (parsed directly from wire bytes for type, CA
//!   pin, principals, critical options, lifetime, and delegated cryptographic User CA signature
//!   verification via [`SshUserCaVerifier`]) bound to [`munio_execution::BoundCredential`] and
//!   the raw live [`SshSessionId`] (RFC 4252 §7 payload via
//!   [`build_rfc4252_publickey_signing_payload`]), with legacy client-auth allowlist entries
//!   strictly isolated under the [`SSH_LEGACY_CLIENT_AUTH_PREFIX`] (`"client-auth:"`) namespace
//!   so client-auth exceptions cannot widen server host-key or KEXINIT negotiation, zeroized
//!   ephemeral token custody dropped immediately after `authenticate` completes, session-lifetime
//!   credential expiry enforcement, and unconditional refusal of password, keyboard-interactive,
//!   and `none` authentication ([`auth`]).
//! - Fixed signed adapter path validation and exact canonical MCJ-1 structured stdin/stdout
//!   framing with unknown-field rejection, self-reported adapter binary SHA-512 matching under
//!   the trusted-host model (independent remote binary attestation is outside the SSH stdout
//!   protocol boundary), contextualized domain-separated evidence digesting over
//!   [`AdapterEvidenceContext`] (`request_sha512`, `session_id_sha512`, `host_identity_kind`,
//!   `host_identity_sha512`), and zero shell interpolation ([`adapter`]).
//! - Bounded RFC 4254 exec channel state machine and post-transport output validation preserving
//!   distinct exit status, exit signal (rejecting non-printable-ASCII, control, and Unicode bidi
//!   characters), stdout truncation, and stderr truncation accounting ([`channel`]).
//! - Transport policy bound to [`munio_execution::VerifiedTransportAppraisal`], strict IPv6
//!   endpoint parsing, bounded per-phase operation deadlines ([`SshOperationTimeouts`] /
//!   [`SshOperationDeadline`]) capped by active credential and host/user certificate expiry,
//!   fail-closed session poisoning on any post-exec failure, non-secret KEXINIT capability
//!   probing, exact client `SSH_MSG_KEXINIT` verification, fresh pre/post-phase clock
//!   revalidation, independent postcondition verification, and post-reboot boot-identity probing
//!   ([`transport`], [`connector`]).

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
    AdapterEvidenceContext, AdapterPlatform, AdapterResponse, FixedSignedAdapter,
    MAX_ADAPTER_PATH_BYTES, MAX_SSH_STDIN_BYTES, MIN_WINDOWS_OPENSSH_VERSION, TypedSshOperation,
    parse_adapter_response,
};
pub use auth::{
    MAX_SSH_USERNAME_LEN, SSH_LEGACY_CLIENT_AUTH_PREFIX, SSH_MSG_USERAUTH_REQUEST,
    SshAuthMechanism, SshAuthProvider, SshAuthToken, SshPublicKeyAuth, SshUserCaVerifier,
    SshUserCertificateAuth, build_rfc4252_publickey_signing_payload, validate_auth_mechanism,
    validate_auth_mechanism_with_legacy, validate_username, verify_credential_binding,
};
pub use channel::{
    ChannelLimits, ChannelOutput, ChannelState, ExitOutcome, MAX_EXIT_SIGNAL_BYTES,
    MAX_SSH_STDERR_BYTES, MAX_SSH_STDOUT_BYTES, SshExecChannelFsm, validate_exit_signal,
};
pub use connector::{SshClock, SshConnector, SshConnectorConfig, SshSession, SystemSshClock};
pub use error::SshError;
pub use host_identity::{
    MAX_CLOCK_UNCERTAINTY_SECS, MAX_HOST_CA_REVOKED_KEY_DIGESTS, MAX_HOST_CA_REVOKED_SERIALS,
    MAX_HOST_CERT_BYTES, MAX_HOST_CERT_PRINCIPALS, MAX_HOST_CERT_VALIDITY_SECS,
    OPENSSH_CERT_TYPE_HOST, OPENSSH_CERT_TYPE_USER, OpenSshCertificate, SSH_SK_FLAG_USER_PRESENCE,
    SSH_SK_FLAG_USER_VERIFICATION, SshHostCaPolicy, SshHostCaRevocations, SshHostCaVerifier,
    SshHostIdentityPolicy, SshHostPrincipalBinding, SshSkSignatureMetadata, VerifiedHostIdentity,
    encode_ed25519_public_key_blob, encode_ssh_signature_blob, encode_ssh_sk_signature_blob,
    extract_ssh_key_type, host_matches_principal, verify_host_identity,
};
pub use transport::{
    DEFAULT_SSH_AUTH_TIMEOUT_SECS, DEFAULT_SSH_CONNECT_TIMEOUT_SECS, DEFAULT_SSH_EXEC_TIMEOUT_SECS,
    DEFAULT_SSH_PORT, DEFAULT_SSH_PROBE_TIMEOUT_SECS, MAX_SSH_AUTH_TIMEOUT_SECS,
    MAX_SSH_CONNECT_TIMEOUT_SECS, MAX_SSH_EXEC_TIMEOUT_SECS, MAX_SSH_HOSTNAME_BYTES,
    MAX_SSH_PROBE_TIMEOUT_SECS, SshEndpoint, SshHostSignatureVerifier, SshKexProbeResult,
    SshOperationDeadline, SshOperationTimeouts, SshSessionId, SshTransport,
    SshTransportObservation, SshTransportPolicy, UnverifiedExchangeHashSignature,
    VerifiedExchangeHashSignature, VerifiedSshHandshake,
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
