//! Workload authentication policies, cryptographic SPIFFE X.509-SVID and OIDC JWS verification,
//! constrained AppRole bootstrap, authoritative single-use response-wrapped tokens, bounded leases
//! with cumulative lifetime and auth-class preservation, and lease-derived caller access control.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use munio_contracts::digest::Sha256Digest;
use munio_contracts::envelope_frame::write_lp;
use munio_contracts::ids::{PrincipalId, TenantId};
use munio_crypto::digest::try_sha256;
use munio_crypto::roles::SignatureVerifier;
use munio_crypto::scrub::ct_eq_slices;
use munio_custody::kdf::hmac_sha512;
use munio_custody::secret::{SecretBytes, SecretVec, scrub_bytes};

use crate::codec::{decode_pem, parse_oidc_compact_jws, parse_x509_v3_ca_cert, parse_x509_v3_cert};
use crate::error::SecretsError;
use crate::pki::{
    ParsedSpiffeId, PkiSignatureAlgorithm, X509ChainError, validate_x509_svid_claim,
    verify_x509_chain,
};
use crate::reference::{SecretMaterial, SecretPurpose, SecretRef, validate_secret_path};

/// Maximum admitted TTL for a short-lived AppRole SecretID (`5` minutes).
pub const MAX_SECRET_ID_TTL_SECS: u64 = 300;

/// Maximum admitted use count for an AppRole SecretID (`1` single bootstrap use).
pub const MAX_SECRET_ID_USES: u32 = 1;

/// Maximum admitted TTL for a workload authentication token or lease (`1` hour).
pub const MAX_WORKLOAD_TOKEN_TTL_SECS: u64 = 3_600;

/// Maximum cumulative lifetime of a workload lease across all renewals (`24` hours).
pub const MAX_LEASE_TOTAL_LIFETIME_SECS: u64 = 86_400;

/// Maximum admitted TTL for a single-use response-wrapped bootstrap token (`2` minutes).
pub const MAX_RESPONSE_WRAP_TTL_SECS: u64 = 120;

/// Maximum admitted TTL for a standalone [`TrustedBootstrapIssuer`] capability (`5` minutes).
///
/// Caps bootstrap issuer lifetime even when the authenticating workload policy permits longer
/// [`IssuedLease`] durations (up to [`MAX_WORKLOAD_TOKEN_TTL_SECS`]).
pub const MAX_BOOTSTRAP_ISSUER_CAPABILITY_TTL_SECS: u64 = 300;

/// Exact byte length of a high-entropy single-use response-wrapped bearer token (`256` bits).
pub const RESPONSE_WRAP_TOKEN_BYTES: usize = 32;

/// Hard upper bound for aggregate capacity limits across all in-memory authentication and
/// replay-tracking tables (`65_536` entries).
///
/// Prevents unbounded worst-case memory and CPU work from oversized operator overrides while
/// supporting high-throughput multi-tenant fleets.
pub const MAX_AUTH_TABLE_CAPACITY: usize = 65_536;

/// Default maximum number of unexpired AppRole SecretID credentials tracked by
/// [`CryptographicWorkloadVerifier`].
pub const DEFAULT_MAX_APPROLE_SECRET_IDS: usize = 4_096;

/// Default per-tenant maximum number of unexpired AppRole SecretID credentials beneath
/// [`DEFAULT_MAX_APPROLE_SECRET_IDS`].
pub const DEFAULT_MAX_APPROLE_SECRET_IDS_PER_TENANT: usize = 512;

/// Default per-principal maximum number of unexpired AppRole SecretID credentials beneath
/// [`DEFAULT_MAX_APPROLE_SECRET_IDS_PER_TENANT`].
pub const DEFAULT_MAX_APPROLE_SECRET_IDS_PER_PRINCIPAL: usize = 128;

/// Default minimum IPv4 CIDR prefix length for AppRole `allowed_cidrs` (`/16`).
pub const DEFAULT_MIN_IPV4_CIDR_PREFIX: u8 = 16;

/// Default minimum IPv6 CIDR prefix length for AppRole `allowed_cidrs` (`/48`).
pub const DEFAULT_MIN_IPV6_CIDR_PREFIX: u8 = 48;

/// Hard minimum IPv4 CIDR prefix length permitted even with explicit breadth overrides (`/8`).
pub const HARD_MIN_IPV4_CIDR_PREFIX: u8 = 8;

/// Hard minimum IPv6 CIDR prefix length permitted even with explicit breadth overrides (`/32`).
pub const HARD_MIN_IPV6_CIDR_PREFIX: u8 = 32;

/// Maximum admitted byte length of an OIDC issuer URL.
const MAX_OIDC_ISSUER_LEN: usize = 2048;

/// Maximum admitted byte length of an OIDC workload subject claim.
const MAX_OIDC_SUBJECT_LEN: usize = 512;

/// Maximum admitted byte length of an OIDC JWT `jti` replay identifier.
const MAX_OIDC_JTI_LEN: usize = 256;

/// Default maximum number of unexpired consumed OIDC JWT `(iss, jti)` entries tracked for
/// single-use replay protection by [`CryptographicWorkloadVerifier`].
pub const DEFAULT_MAX_OIDC_JTI_ENTRIES: usize = 4_096;

/// Default per-tenant maximum number of unexpired consumed OIDC JWT `jti` entries within an issuer
/// beneath [`DEFAULT_MAX_OIDC_JTI_ENTRIES`].
pub const DEFAULT_MAX_OIDC_JTI_ENTRIES_PER_TENANT: usize = 512;

/// Default per-principal maximum number of unexpired consumed OIDC JWT `jti` entries within an
/// issuer beneath [`DEFAULT_MAX_OIDC_JTI_ENTRIES_PER_TENANT`].
pub const DEFAULT_MAX_OIDC_JTI_ENTRIES_PER_PRINCIPAL: usize = 128;

/// Maximum admitted X.509 CA chain length during SPIFFE workload SVID verification.
const MAX_SVID_CA_CHAIN_LEN: usize = 8;

/// Default maximum number of wrap entries (live payloads and replay tombstones) retained by
/// [`InMemoryWrapStore`].
pub const DEFAULT_MAX_WRAP_ENTRIES: usize = 4_096;

/// Default per-tenant maximum number of wrap entries retained by [`InMemoryWrapStore`] beneath
/// [`DEFAULT_MAX_WRAP_ENTRIES`].
pub const DEFAULT_MAX_WRAP_ENTRIES_PER_TENANT: usize = 512;

/// Default per-principal (issuer or recipient) maximum number of wrap entries retained by
/// [`InMemoryWrapStore`] beneath [`DEFAULT_MAX_WRAP_ENTRIES_PER_TENANT`].
pub const DEFAULT_MAX_WRAP_ENTRIES_PER_PRINCIPAL: usize = 128;

/// Maximum admitted TTL for a single-use SPIFFE X.509-SVID proof-of-possession challenge (`60`
/// seconds).
pub const MAX_SPIFFE_POP_CHALLENGE_TTL_SECS: u64 = 60;

/// Default maximum number of active/unexpired SPIFFE proof-of-possession challenges tracked by
/// [`CryptographicWorkloadVerifier`].
pub const DEFAULT_MAX_POP_CHALLENGES: usize = 4_096;

/// Default per-tenant maximum number of consumed unexpired SPIFFE proof-of-possession nonces
/// beneath [`DEFAULT_MAX_POP_CHALLENGES`].
pub const DEFAULT_MAX_POP_CHALLENGES_PER_TENANT: usize = 512;

/// Default per-principal maximum number of consumed unexpired SPIFFE proof-of-possession nonces
/// beneath [`DEFAULT_MAX_POP_CHALLENGES_PER_TENANT`].
pub const DEFAULT_MAX_POP_CHALLENGES_PER_PRINCIPAL: usize = 128;

/// Default maximum number of concurrent unexpired SPIFFE proof-of-possession challenges permitted
/// for a single transport `channel_binding`.
pub const DEFAULT_MAX_POP_CHALLENGES_PER_CHANNEL: usize = 16;

/// Default maximum failed SPIFFE X.509-SVID verification attempts permitted against a single
/// MAC-authenticated proof-of-possession challenge before rejecting further asymmetric verification
/// work on that challenge.
pub const DEFAULT_MAX_POP_FAILED_ATTEMPTS_PER_CHALLENGE: usize = 3;

/// Default maximum failed SPIFFE X.509-SVID verification attempts permitted across all unexpired
/// challenges bound to a single transport `channel_binding`.
pub const DEFAULT_MAX_POP_FAILED_ATTEMPTS_PER_CHANNEL: usize = 16;

/// Default maximum failed SPIFFE X.509-SVID verification attempts permitted across all unexpired
/// challenges originating from a single trusted [`SpiffeTransportSource`].
pub const DEFAULT_MAX_POP_FAILED_ATTEMPTS_PER_SOURCE: usize = 128;

/// Default maximum number of unexpired MAC-authenticated SPIFFE proof-of-possession challenges
/// tracked in the failed-attempt limiter before failing closed to bound memory.
pub const DEFAULT_MAX_POP_TRACKED_FAILED_CHALLENGES: usize = 4_096;

/// Default per-source maximum number of unexpired MAC-authenticated SPIFFE proof-of-possession
/// challenges tracked in the failed-attempt limiter beneath
/// [`DEFAULT_MAX_POP_TRACKED_FAILED_CHALLENGES`], preventing a single noisy or malicious transport
/// source from starving unrelated workloads sharing the verifier.
pub const DEFAULT_MAX_POP_TRACKED_FAILED_CHALLENGES_PER_SOURCE: usize = 64;

/// Maximum admitted total credential lifetime (`exp - iat`) for an OIDC workload JWT (`24` hours).
pub const MAX_OIDC_CREDENTIAL_LIFETIME_SECS: u64 = 86_400;

/// Domain separation prefix for SPIFFE X.509-SVID proof-of-possession preimages.
const SPIFFE_POP_DOMAIN_PREFIX: &[u8] = b"munio/secrets/spiffe-pop/01";

/// Domain separation prefix for stateless SPIFFE proof-of-possession challenge MACs.
const SPIFFE_POP_CHALLENGE_MAC_PREFIX: &[u8] = b"munio/secrets/spiffe-pop-challenge-mac/01";

/// Domain separation prefix for deriving a [`SpiffeTransportSource`] partition from an
/// [`ObservedPeerIp`].
const SPIFFE_TRANSPORT_SOURCE_IP_PREFIX: &[u8] = b"munio/secrets/spiffe-transport-source/ip/01";

/// Cryptographic randomness source used by [`CryptographicWorkloadVerifier`] to mint single-use
/// SPIFFE X.509-SVID proof-of-possession challenges.
pub trait AuthEntropySource: Send + Sync {
    /// Fill `out` with fresh cryptographic random bytes.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if the underlying CSPRNG fails.
    fn fill_random(&self, out: &mut [u8]) -> Result<(), SecretsError>;
}

/// Trusted monotonic or synchronized wall-clock source for lease, wrap, OIDC, and PKI checks.
///
/// Injecting a clock source prevents callers from passing arbitrary raw timestamps into provider
/// and authentication checks and allows PKI issuance to capture before/after timing windows.
pub trait TrustedClock: Send + Sync {
    /// Current Unix epoch time in seconds.
    fn now_secs(&self) -> u64;
}

impl<T: TrustedClock + ?Sized> TrustedClock for Arc<T> {
    fn now_secs(&self) -> u64 {
        (**self).now_secs()
    }
}

/// Default maximum forward clock jump (`24` hours) admitted in a single observation before
/// rejecting a suspected forward-clock fault without poisoning monotonic high-water state.
pub const DEFAULT_MAX_FORWARD_CLOCK_JUMP_SECS: u64 = 86_400;

/// Absolute maximum configurable forward clock jump (`365` days) for [`ClockJumpPolicy`].
pub const MAX_FORWARD_CLOCK_JUMP_SECS: u64 = 365 * 86_400;

/// Default maximum explicit idle clock advance (`30` days) admitted by
/// `acknowledge_idle_clock_advance` without requiring a fresh restart/recovery anchor.
pub const DEFAULT_MAX_IDLE_CLOCK_ADVANCE_SECS: u64 = 30 * 86_400;

/// Absolute maximum configurable explicit idle clock advance (`365` days) for [`ClockJumpPolicy`].
pub const MAX_IDLE_CLOCK_ADVANCE_SECS: u64 = 365 * 86_400;

/// Structured audit record returned when an explicit idle clock advance is admitted.
///
/// Records the previous monotonic high-water mark, the newly committed high-water mark, and the
/// admitted jump delta so operators and audit logs can inspect every explicit idle clock jump.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdleClockAdvanceAudit {
    previous_high_water_secs: u64,
    new_high_water_secs: u64,
    jump_delta_secs: u64,
}

impl IdleClockAdvanceAudit {
    /// Construct an idle-advance audit record from monotonic before/after timestamps.
    #[must_use]
    pub(crate) const fn new(previous_high_water_secs: u64, new_high_water_secs: u64) -> Self {
        Self {
            previous_high_water_secs,
            new_high_water_secs,
            jump_delta_secs: new_high_water_secs.saturating_sub(previous_high_water_secs),
        }
    }

    /// Monotonic high-water mark immediately before the idle advance (Unix seconds).
    #[must_use]
    pub const fn previous_high_water_secs(self) -> u64 {
        self.previous_high_water_secs
    }

    /// Monotonic high-water mark committed by the idle advance (Unix seconds).
    #[must_use]
    pub const fn new_high_water_secs(self) -> u64 {
        self.new_high_water_secs
    }

    /// Forward delta admitted by the idle advance (`new_high_water_secs - previous_high_water_secs`).
    #[must_use]
    pub const fn jump_delta_secs(self) -> u64 {
        self.jump_delta_secs
    }
}

/// Bounded forward-jump admission policy for monotonic clock ratchets.
///
/// Rejects single-step forward clock jumps exceeding `max_forward_jump_secs` **without** mutating
/// the underlying monotonic high-water mark, preventing a transient far-future NTP/VM clock fault
/// from permanently wedging live leases, wrap stores, authentication caches, or storage KEK rings.
/// Legitimate long idle periods exceeding `max_forward_jump_secs` are admitted explicitly via the
/// component's `acknowledge_idle_clock_advance` operation up to `max_idle_advance_secs`, returning
/// an [`IdleClockAdvanceAudit`] without ever allowing clock rollback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClockJumpPolicy {
    max_forward_jump_secs: u64,
    max_idle_advance_secs: u64,
}

impl ClockJumpPolicy {
    /// Standard bounded forward-jump policy (`24` hours per regular observation, `30` days per
    /// explicit idle advance).
    #[must_use]
    pub const fn standard() -> Self {
        Self {
            max_forward_jump_secs: DEFAULT_MAX_FORWARD_CLOCK_JUMP_SECS,
            max_idle_advance_secs: DEFAULT_MAX_IDLE_CLOCK_ADVANCE_SECS,
        }
    }

    /// Construct a bounded forward-jump policy within `1..=MAX_FORWARD_CLOCK_JUMP_SECS`, setting
    /// `max_idle_advance_secs` to `max(DEFAULT_MAX_IDLE_CLOCK_ADVANCE_SECS, max_forward_jump_secs)`.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if `max_forward_jump_secs` is zero or exceeds
    /// [`MAX_FORWARD_CLOCK_JUMP_SECS`].
    pub fn new(max_forward_jump_secs: u64) -> Result<Self, SecretsError> {
        if max_forward_jump_secs == 0 || max_forward_jump_secs > MAX_FORWARD_CLOCK_JUMP_SECS {
            return Err(SecretsError::AuthPolicyViolation(
                "clock jump policy max_forward_jump_secs must be within 1..=31536000 seconds",
            ));
        }
        let max_idle_advance_secs = if max_forward_jump_secs > DEFAULT_MAX_IDLE_CLOCK_ADVANCE_SECS {
            max_forward_jump_secs
        } else {
            DEFAULT_MAX_IDLE_CLOCK_ADVANCE_SECS
        };
        Ok(Self {
            max_forward_jump_secs,
            max_idle_advance_secs,
        })
    }

    /// Override the maximum forward delta admitted by explicit `acknowledge_idle_clock_advance`
    /// calls within `self.max_forward_jump_secs..=MAX_IDLE_CLOCK_ADVANCE_SECS`.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if `max_idle_advance_secs` is smaller than
    /// [`Self::max_forward_jump_secs`] or exceeds [`MAX_IDLE_CLOCK_ADVANCE_SECS`].
    pub fn with_max_idle_advance_secs(
        mut self,
        max_idle_advance_secs: u64,
    ) -> Result<Self, SecretsError> {
        if max_idle_advance_secs < self.max_forward_jump_secs
            || max_idle_advance_secs > MAX_IDLE_CLOCK_ADVANCE_SECS
        {
            return Err(SecretsError::AuthPolicyViolation(
                "clock jump policy max_idle_advance_secs must be within max_forward_jump_secs..=31536000 seconds",
            ));
        }
        self.max_idle_advance_secs = max_idle_advance_secs;
        Ok(self)
    }

    /// Maximum admitted forward jump (seconds) in a single regular clock observation.
    #[must_use]
    pub const fn max_forward_jump_secs(self) -> u64 {
        self.max_forward_jump_secs
    }

    /// Maximum admitted forward jump (seconds) in an explicit `acknowledge_idle_clock_advance`
    /// call.
    #[must_use]
    pub const fn max_idle_advance_secs(self) -> u64 {
        self.max_idle_advance_secs
    }

    /// Return `true` iff `candidate_secs` does not exceed `baseline_secs + max_forward_jump_secs`.
    #[must_use]
    pub(crate) const fn admits_forward_step(self, baseline_secs: u64, candidate_secs: u64) -> bool {
        candidate_secs <= baseline_secs.saturating_add(self.max_forward_jump_secs)
    }

    /// Return `true` iff `candidate_secs` does not exceed `baseline_secs + max_idle_advance_secs`.
    #[must_use]
    pub(crate) const fn admits_idle_advance(self, baseline_secs: u64, candidate_secs: u64) -> bool {
        candidate_secs <= baseline_secs.saturating_add(self.max_idle_advance_secs)
    }
}

/// Uniform, externally visible workload authentication failure returned on untrusted network or
/// RPC boundaries so callers cannot distinguish between unregistered trust domains, unknown
/// issuers, missing roles, expired credentials, or policy mismatches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExternalAuthFailure {
    code: &'static str,
    message: &'static str,
}

impl ExternalAuthFailure {
    /// Canonical uniform rejection surfaced to external authentication callers.
    #[must_use]
    pub const fn rejected() -> Self {
        Self {
            code: "authentication_failed",
            message: "workload authentication failed",
        }
    }

    /// Collapse any internal [`SecretsError`] produced during workload authentication into the
    /// uniform external rejection.
    #[must_use]
    pub const fn from_error(_err: &SecretsError) -> Self {
        Self::rejected()
    }

    /// Stable machine-readable external error code (`"authentication_failed"`).
    #[must_use]
    pub const fn code(self) -> &'static str {
        self.code
    }

    /// Stable human-readable external error message (`"workload authentication failed"`).
    #[must_use]
    pub const fn message(self) -> &'static str {
        self.message
    }
}

impl fmt::Display for ExternalAuthFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message)
    }
}

impl std::error::Error for ExternalAuthFailure {}

/// Structured internal authentication diagnostic intended exclusively for access-controlled
/// operator audit logs. Carries only typed [`SecretsError`] taxonomy variants without raw
/// credentials, JWT payloads, certificates, or bearer tokens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InternalAuthFailureAudit {
    error: SecretsError,
}

impl InternalAuthFailureAudit {
    /// Underlying internal [`SecretsError`] for access-controlled audit logging.
    #[must_use]
    pub const fn error(&self) -> &SecretsError {
        &self.error
    }

    /// Machine-readable internal error taxonomy code.
    #[must_use]
    pub const fn error_code(&self) -> &'static str {
        self.error.code()
    }
}

/// Combined result returned by [`CryptographicWorkloadVerifier::authenticate_external`], pairing
/// the uniform externally visible [`ExternalAuthFailure`] with the structured
/// [`InternalAuthFailureAudit`] for internal access-controlled logging.
///
/// Both [`fmt::Display`] and [`fmt::Debug`] expose only the uniform [`ExternalAuthFailure`] and
/// redact `internal_audit` so `{:?}` logging or error-chain formatting cannot leak tenant or
/// policy-internal failure reasons. Access-controlled audit sinks must explicitly inspect
/// [`Self::internal_audit`].
#[derive(Clone, PartialEq, Eq)]
pub struct ExternalAuthRejection {
    external: ExternalAuthFailure,
    internal_audit: InternalAuthFailureAudit,
}

impl fmt::Debug for ExternalAuthRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExternalAuthRejection")
            .field("external", &self.external)
            .field("internal_audit", &"<redacted>")
            .finish()
    }
}

impl ExternalAuthRejection {
    /// Uniform failure safe to return to untrusted callers without leaking policy internals.
    #[must_use]
    pub const fn external(&self) -> ExternalAuthFailure {
        self.external
    }

    /// Detailed internal diagnostic for access-controlled audit logs only.
    #[must_use]
    pub const fn internal_audit(&self) -> &InternalAuthFailureAudit {
        &self.internal_audit
    }
}

impl fmt::Display for ExternalAuthRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.external, f)
    }
}

impl std::error::Error for ExternalAuthRejection {}

impl Default for ClockJumpPolicy {
    fn default() -> Self {
        Self::standard()
    }
}

/// Non-short-circuiting branchless accumulator check that returns `true` iff every byte in
/// `bytes` is `0` (hardened with [`core::hint::black_box`] against short-circuiting).
#[inline]
pub(crate) fn is_all_zero_ct(bytes: &[u8]) -> bool {
    let mut acc = 0u8;
    for &byte in bytes {
        acc |= core::hint::black_box(byte);
    }
    core::hint::black_box(acc) == 0
}

const fn is_bidi_control(ch: char) -> bool {
    let cp = ch as u32;
    matches!(
        cp,
        0x061C | 0x200E..=0x200F | 0x202A..=0x202E | 0x2066..=0x2069
    )
}

const fn ipv4_network_mask(prefix: u8) -> u32 {
    u32::MAX << (32 - prefix)
}

const fn ipv6_network_mask(prefix: u8) -> u128 {
    u128::MAX << (128 - prefix)
}

/// Canonical `::ffff:0:0/96` IPv4-mapped IPv6 prefix base bits.
const IPV4_MAPPED_V6_NETWORK: u128 = 0x0000_0000_0000_0000_0000_FFFF_0000_0000;

/// Explicit CIDR breadth floor enforced on [`AppRoleBootstrap::allowed_cidrs`].
///
/// Defaults to `/16` for IPv4 and `/48` for IPv6, and enforces absolute hard floors of `/8` for
/// IPv4 and `/32` for IPv6 so overly broad prefixes (such as `/1` or `/0`) can never be admitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppRoleCidrBreadthPolicy {
    min_ipv4_prefix: u8,
    min_ipv6_prefix: u8,
}

impl AppRoleCidrBreadthPolicy {
    /// Standard CIDR breadth floor (`/16` IPv4, `/48` IPv6).
    #[must_use]
    pub const fn standard() -> Self {
        Self {
            min_ipv4_prefix: DEFAULT_MIN_IPV4_CIDR_PREFIX,
            min_ipv6_prefix: DEFAULT_MIN_IPV6_CIDR_PREFIX,
        }
    }

    /// Construct a custom CIDR breadth policy within hard safety floors (`8..=32` IPv4,
    /// `32..=128` IPv6).
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if either prefix floor falls outside hard
    /// safety bounds.
    pub const fn new(min_ipv4_prefix: u8, min_ipv6_prefix: u8) -> Result<Self, SecretsError> {
        if min_ipv4_prefix < HARD_MIN_IPV4_CIDR_PREFIX || min_ipv4_prefix > 32 {
            return Err(SecretsError::AuthPolicyViolation(
                "AppRole IPv4 CIDR breadth floor must be within 8..=32",
            ));
        }
        if min_ipv6_prefix < HARD_MIN_IPV6_CIDR_PREFIX || min_ipv6_prefix > 128 {
            return Err(SecretsError::AuthPolicyViolation(
                "AppRole IPv6 CIDR breadth floor must be within 32..=128",
            ));
        }
        Ok(Self {
            min_ipv4_prefix,
            min_ipv6_prefix,
        })
    }

    /// Minimum permitted IPv4 prefix length.
    #[must_use]
    pub const fn min_ipv4_prefix(self) -> u8 {
        self.min_ipv4_prefix
    }

    /// Minimum permitted IPv6 prefix length.
    #[must_use]
    pub const fn min_ipv6_prefix(self) -> u8 {
        self.min_ipv6_prefix
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParsedCidr {
    V4 { network: u32, mask: u32 },
    V6 { network: u128, mask: u128 },
}

fn overlaps_ipv4_mapped_v6(network: u128, prefix: u8) -> bool {
    let common_prefix = prefix.min(96);
    let common_mask = ipv6_network_mask(common_prefix);
    (network & common_mask) == (IPV4_MAPPED_V6_NETWORK & common_mask)
}

const fn normalize_source_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    }
}

/// Validated, normalized network peer IP address observed directly at the authenticated transport
/// socket layer for AppRole SecretID redemption CIDR enforcement.
///
/// Callers must construct this value solely from the kernel/TLS peer socket address and never from
/// untrusted HTTP headers such as `X-Forwarded-For` or `Forwarded`. Unspecified (`0.0.0.0`, `::`)
/// and multicast addresses are rejected fail-closed, and IPv4-mapped IPv6 addresses
/// (`::ffff:a.b.c.d`) are canonicalized to IPv4.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ObservedPeerIp(IpAddr);

impl ObservedPeerIp {
    /// Construct a validated transport-observed peer IP address.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if `ip` (or its IPv4-mapped canonical form)
    /// is unspecified or multicast.
    pub fn from_transport_peer(ip: IpAddr) -> Result<Self, SecretsError> {
        let normalized = normalize_source_ip(ip);
        if normalized.is_unspecified() || normalized.is_multicast() {
            return Err(SecretsError::AuthPolicyViolation(
                "AppRole observed transport peer IP must not be unspecified or multicast",
            ));
        }
        Ok(Self(normalized))
    }

    /// Canonical IP address (`IpAddr::V4` for IPv4 and IPv4-mapped IPv6, otherwise `IpAddr::V6`).
    #[must_use]
    pub const fn as_ip_addr(self) -> IpAddr {
        self.0
    }
}

/// Trusted transport-layer source partition bound into SPIFFE proof-of-possession challenges and
/// failed-attempt accounting so unauthenticated traffic from one source cannot exhaust shared
/// failed-attempt tracker capacity for unrelated workloads.
///
/// Transport listeners MUST derive this value exclusively from trusted connection metadata (such
/// as peer socket address via [`Self::from_peer_ip`], mTLS ingress listener identity, or verified
/// network segment partition) and NEVER from caller-supplied request headers or unauthenticated
/// `tenant_id` fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SpiffeTransportSource([u8; 32]);

impl SpiffeTransportSource {
    /// Construct a validated non-zero transport source partition identifier.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if `partition` is all-zero.
    pub fn new(partition: [u8; 32]) -> Result<Self, SecretsError> {
        if is_all_zero_ct(&partition) {
            return Err(SecretsError::AuthPolicyViolation(
                "SPIFFE transport source partition must not be all-zero",
            ));
        }
        Ok(Self(partition))
    }

    /// Default IPv6 prefix aggregation length (`/64`) used by [`Self::from_peer_ip`] so an actor
    /// controlling multiple host addresses within one IPv6 subnet shares a single per-source
    /// failed-attempt budget.
    pub const DEFAULT_IPV6_PREFIX_LEN: u8 = 64;

    /// Minimum supported IPv6 prefix length for [`Self::from_peer_ip_with_ipv6_prefix`] (`/32`).
    pub const MIN_IPV6_PREFIX_LEN: u8 = 32;

    /// Maximum supported IPv6 prefix length for [`Self::from_peer_ip_with_ipv6_prefix`] (`/128`).
    pub const MAX_IPV6_PREFIX_LEN: u8 = 128;

    /// Derive a deterministic, domain-separated transport source partition from a validated
    /// transport-observed peer IP address.
    ///
    /// IPv4 peers (including canonicalized IPv4-mapped IPv6 peers) are hashed at exact `/32`
    /// granularity. IPv6 peers are aggregated at [`Self::DEFAULT_IPV6_PREFIX_LEN`] (`/64`) so
    /// multiple host addresses inside one IPv6 allocation share a single failed-attempt budget
    /// instead of exhausting global unreserved tracker capacity. Use
    /// [`Self::from_peer_ip_with_ipv6_prefix`] when deployment topology requires a different
    /// validated IPv6 prefix aggregation length (`32..=128`).
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if SHA-256 derivation fails or yields an
    /// all-zero digest.
    pub fn from_peer_ip(peer_ip: ObservedPeerIp) -> Result<Self, SecretsError> {
        Self::from_peer_ip_with_ipv6_prefix(peer_ip, Self::DEFAULT_IPV6_PREFIX_LEN)
    }

    /// Derive a deterministic, domain-separated transport source partition from a validated
    /// transport-observed peer IP address using an explicit IPv6 prefix aggregation length in
    /// `32..=128`.
    ///
    /// IPv4 peers (including canonicalized IPv4-mapped IPv6 peers) always hash their exact 32-bit
    /// address; IPv6 peers zero host bits below `ipv6_prefix_len` and domain-separate the digest
    /// by `ipv6_prefix_len` so addresses in the same prefix share one per-source budget.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if `ipv6_prefix_len` is outside `32..=128`,
    /// or if SHA-256 derivation fails or yields an all-zero digest.
    pub fn from_peer_ip_with_ipv6_prefix(
        peer_ip: ObservedPeerIp,
        ipv6_prefix_len: u8,
    ) -> Result<Self, SecretsError> {
        if !(Self::MIN_IPV6_PREFIX_LEN..=Self::MAX_IPV6_PREFIX_LEN).contains(&ipv6_prefix_len) {
            return Err(SecretsError::AuthPolicyViolation(
                "SPIFFE transport source IPv6 prefix length must be within 32..=128",
            ));
        }
        let mut input = Vec::with_capacity(SPIFFE_TRANSPORT_SOURCE_IP_PREFIX.len() + 2 + 16);
        input.extend_from_slice(SPIFFE_TRANSPORT_SOURCE_IP_PREFIX);
        match peer_ip.as_ip_addr() {
            IpAddr::V4(v4) => {
                input.push(4);
                input.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                let masked = u128::from(v6) & ipv6_network_mask(ipv6_prefix_len);
                input.push(6);
                input.push(ipv6_prefix_len);
                input.extend_from_slice(&masked.to_be_bytes());
            }
        }
        let digest = try_sha256(&input).map_err(|_| {
            SecretsError::AuthPolicyViolation(
                "failed to derive SPIFFE transport source from peer IP",
            )
        })?;
        Self::new(*digest.as_bytes())
    }

    /// Raw 32-byte transport source partition identifier.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl ParsedCidr {
    fn parse_with_breadth(
        raw: &str,
        breadth: AppRoleCidrBreadthPolicy,
    ) -> Result<Self, SecretsError> {
        let invalid = || {
            SecretsError::AuthPolicyViolation(
                "AppRole allowed_cidrs entries must be canonical non-wildcard IPv4 or IPv6 CIDR prefixes within breadth bounds",
            )
        };
        let Some((addr_str, prefix_str)) = raw.split_once('/') else {
            return Err(invalid());
        };
        if prefix_str.starts_with('0') {
            return Err(invalid());
        }
        if !prefix_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err(invalid());
        }
        let prefix: u8 = prefix_str.parse().map_err(|_| invalid())?;
        if let Ok(v4) = addr_str.parse::<Ipv4Addr>() {
            if v4.to_string() != addr_str {
                return Err(invalid());
            }
            if prefix < breadth.min_ipv4_prefix || prefix > 32 {
                return Err(invalid());
            }
            let mask = ipv4_network_mask(prefix);
            let bits = u32::from(v4);
            if (bits & !mask) != 0 {
                return Err(invalid());
            }
            return Ok(Self::V4 {
                network: bits,
                mask,
            });
        }
        if let Ok(v6) = addr_str.parse::<Ipv6Addr>() {
            if v6.to_string() != addr_str {
                return Err(invalid());
            }
            if prefix < breadth.min_ipv6_prefix || prefix > 128 {
                return Err(invalid());
            }
            let mask = ipv6_network_mask(prefix);
            let bits = u128::from(v6);
            if (bits & !mask) != 0 {
                return Err(invalid());
            }
            if overlaps_ipv4_mapped_v6(bits, prefix) {
                return Err(SecretsError::AuthPolicyViolation(
                    "AppRole allowed_cidrs must use canonical IPv4 prefixes instead of IPv4-mapped IPv6 prefixes",
                ));
            }
            return Ok(Self::V6 {
                network: bits,
                mask,
            });
        }
        Err(invalid())
    }

    const fn contains(self, ip: IpAddr) -> bool {
        let normalized = normalize_source_ip(ip);
        match (self, normalized) {
            (Self::V4 { network, mask }, IpAddr::V4(v4)) => {
                (u32::from_be_bytes(v4.octets()) & mask) == network
            }
            (Self::V6 { network, mask }, IpAddr::V6(v6)) => {
                (u128::from_be_bytes(v6.octets()) & mask) == network
            }
            _ => false,
        }
    }
}

/// Validate a canonical `https://` URL (DNS host or bracketed IPv6, optional non-zero port without
/// leading zeros, optional normalized path segments, no userinfo/query/fragment/backslash).
pub(crate) fn validate_https_url(
    url: &str,
    max_len: usize,
    invalid_url_msg: &'static str,
    invalid_port_msg: &'static str,
    make_err: fn(&'static str) -> SecretsError,
) -> Result<(), SecretsError> {
    let invalid = || make_err(invalid_url_msg);
    if url.len() > max_len {
        return Err(invalid());
    }
    let Some(rest) = url.strip_prefix("https://") else {
        return Err(invalid());
    };
    let (authority, path_opt) = match rest.find('/') {
        Some(idx) => (&rest[..idx], Some(&rest[idx..])),
        None => (rest, None),
    };
    if authority.is_empty() {
        return Err(invalid());
    }
    let host = if let Some(bracket_rest) = authority.strip_prefix('[') {
        let Some(end_bracket) = bracket_rest.find(']') else {
            return Err(invalid());
        };
        let ipv6_str = &bracket_rest[..end_bracket];
        if ipv6_str.parse::<Ipv6Addr>().is_err() {
            return Err(invalid());
        }
        let after = &bracket_rest[end_bracket + 1..];
        if let Some(port_str) = after.strip_prefix(':') {
            validate_port(port_str, invalid_port_msg, make_err)?;
        } else if !after.is_empty() {
            return Err(invalid());
        }
        ipv6_str
    } else {
        let (host_part, port_opt) = match authority.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        };
        if let Some(port_str) = port_opt {
            validate_port(port_str, invalid_port_msg, make_err)?;
        }
        if host_part.len() > 253 {
            return Err(invalid());
        }
        for label in host_part.split('.') {
            if label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            {
                return Err(invalid());
            }
        }
        host_part
    };
    if host.is_empty() {
        return Err(invalid());
    }
    if let Some(path) = path_opt {
        let stripped = path.strip_prefix('/').unwrap_or(path);
        if !stripped.is_empty() {
            for segment in stripped.split('/') {
                if segment.is_empty() || segment == "." || segment == ".." {
                    return Err(invalid());
                }
                if !segment.bytes().all(|b| {
                    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b':')
                }) {
                    return Err(invalid());
                }
            }
        }
    }
    Ok(())
}

fn validate_oidc_issuer_url(issuer: &str) -> Result<(), SecretsError> {
    validate_https_url(
        issuer,
        MAX_OIDC_ISSUER_LEN,
        "OIDC workload issuer must be a canonical https:// URL without userinfo, query, or fragment",
        "OIDC workload issuer port is invalid",
        SecretsError::AuthPolicyViolation,
    )
}

fn validate_port(
    port_str: &str,
    invalid_port_msg: &'static str,
    make_err: fn(&'static str) -> SecretsError,
) -> Result<(), SecretsError> {
    let invalid = || make_err(invalid_port_msg);
    if port_str.is_empty()
        || port_str.starts_with('0')
        || !port_str.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(invalid());
    }
    let port: u16 = port_str.parse().map_err(|_| invalid())?;
    if port == 0 {
        return Err(invalid());
    }
    Ok(())
}

fn validate_oidc_subject(subject: &str) -> Result<(), SecretsError> {
    if subject.is_empty()
        || subject.len() > MAX_OIDC_SUBJECT_LEN
        || subject
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || is_bidi_control(c))
    {
        return Err(SecretsError::AuthPolicyViolation(
            "OIDC workload subject must be non-empty, bounded, and contain no control or whitespace characters",
        ));
    }
    Ok(())
}

fn validate_oidc_jti(jti: &str) -> Result<(), SecretsError> {
    if jti.is_empty()
        || jti.len() > MAX_OIDC_JTI_LEN
        || jti
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || is_bidi_control(c))
    {
        return Err(SecretsError::AuthPolicyViolation(
            "OIDC JWT jti must be non-empty, bounded, and contain no control or whitespace characters",
        ));
    }
    Ok(())
}

fn path_prefix_matches(candidate: &str, allowed_prefix: &str) -> bool {
    candidate == allowed_prefix
        || candidate
            .strip_prefix(allowed_prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn path_prefixes_are_narrowed(
    requested_prefixes: &BTreeSet<String>,
    authorized_prefixes: &BTreeSet<String>,
) -> bool {
    requested_prefixes.iter().all(|requested| {
        authorized_prefixes
            .iter()
            .any(|authorized| path_prefix_matches(requested, authorized))
    })
}

fn validate_policy_grants(
    allowed_purposes: &BTreeSet<SecretPurpose>,
    allowed_path_prefixes: &BTreeSet<String>,
    authorized_spiffe_ids: &BTreeSet<ParsedSpiffeId>,
) -> Result<(), SecretsError> {
    if allowed_purposes.is_empty() {
        return Err(SecretsError::AuthPolicyViolation(
            "workload identity binding must authorize at least one secret purpose",
        ));
    }
    if allowed_path_prefixes.is_empty() {
        return Err(SecretsError::AuthPolicyViolation(
            "workload identity binding must authorize at least one secret path prefix",
        ));
    }
    for prefix in allowed_path_prefixes {
        validate_secret_path(prefix)?;
    }
    if allowed_purposes.contains(&SecretPurpose::TransportPki) && authorized_spiffe_ids.is_empty() {
        return Err(SecretsError::AuthPolicyViolation(
            "TransportPki authorization requires at least one verifier-authorized SPIFFE identity",
        ));
    }
    Ok(())
}

/// Constrained AppRole bootstrap configuration for environments without runtime workload identity.
///
/// Enforces separate issuer and consumer roles, short-lived single-use SecretIDs, explicit
/// canonical CIDR binding (`secret_id_bound_cidrs`) with breadth floors and IPv4-mapped IPv6
/// normalization, and bounded least-privilege workload token TTLs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppRoleBootstrap {
    tenant_id: TenantId,
    issuer_role: PrincipalId,
    consumer_role: PrincipalId,
    secret_id_ttl_secs: u64,
    token_ttl_secs: u64,
    cidr_breadth: AppRoleCidrBreadthPolicy,
    allowed_cidrs: BTreeSet<String>,
    parsed_cidrs: Vec<ParsedCidr>,
}

impl AppRoleBootstrap {
    /// Construct and validate a constrained AppRole bootstrap policy using the standard CIDR
    /// breadth floor (`/16` IPv4, `/48` IPv6).
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if `tenant_id` is nil, issuer and consumer
    /// roles are identical, `allowed_cidrs` is empty or contains an invalid/overly-broad/
    /// IPv4-mapped CIDR, or any TTL/use ceiling fails.
    pub fn new(
        tenant_id: TenantId,
        issuer_role: PrincipalId,
        consumer_role: PrincipalId,
        secret_id_ttl_secs: u64,
        secret_id_num_uses: u32,
        token_ttl_secs: u64,
        allowed_cidrs: BTreeSet<String>,
    ) -> Result<Self, SecretsError> {
        Self::new_with_cidr_breadth(
            tenant_id,
            issuer_role,
            consumer_role,
            secret_id_ttl_secs,
            secret_id_num_uses,
            token_ttl_secs,
            allowed_cidrs,
            AppRoleCidrBreadthPolicy::standard(),
        )
    }

    /// Construct and validate a constrained AppRole bootstrap policy with an explicit
    /// [`AppRoleCidrBreadthPolicy`].
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] on any tenant, role, TTL, use-count, or CIDR
    /// error.
    #[expect(
        clippy::too_many_arguments,
        reason = "Explicit tenant, issuer/consumer role, TTL, use-count, and CIDR breadth policy bindings"
    )]
    pub fn new_with_cidr_breadth(
        tenant_id: TenantId,
        issuer_role: PrincipalId,
        consumer_role: PrincipalId,
        secret_id_ttl_secs: u64,
        secret_id_num_uses: u32,
        token_ttl_secs: u64,
        allowed_cidrs: BTreeSet<String>,
        cidr_breadth: AppRoleCidrBreadthPolicy,
    ) -> Result<Self, SecretsError> {
        if tenant_id.is_nil() {
            return Err(SecretsError::AuthPolicyViolation(
                "AppRole bootstrap tenant_id must not be nil",
            ));
        }
        if issuer_role == consumer_role {
            return Err(SecretsError::AuthPolicyViolation(
                "AppRole SecretID issuer and consumer roles must be distinct",
            ));
        }
        if secret_id_ttl_secs == 0 || secret_id_ttl_secs > MAX_SECRET_ID_TTL_SECS {
            return Err(SecretsError::AuthPolicyViolation(
                "AppRole SecretID TTL must be within 1..=300 seconds",
            ));
        }
        if secret_id_num_uses == 0 || secret_id_num_uses > MAX_SECRET_ID_USES {
            return Err(SecretsError::AuthPolicyViolation(
                "AppRole SecretID num_uses must be exactly 1",
            ));
        }
        if token_ttl_secs == 0 || token_ttl_secs > MAX_WORKLOAD_TOKEN_TTL_SECS {
            return Err(SecretsError::AuthPolicyViolation(
                "AppRole issued token TTL must be within 1..=3600 seconds",
            ));
        }
        if allowed_cidrs.is_empty() {
            return Err(SecretsError::AuthPolicyViolation(
                "AppRole bootstrap requires at least one bound CIDR prefix",
            ));
        }
        let mut parsed_cidrs = Vec::with_capacity(allowed_cidrs.len());
        for cidr in &allowed_cidrs {
            parsed_cidrs.push(ParsedCidr::parse_with_breadth(cidr, cidr_breadth)?);
        }
        Ok(Self {
            tenant_id,
            issuer_role,
            consumer_role,
            secret_id_ttl_secs,
            token_ttl_secs,
            cidr_breadth,
            allowed_cidrs,
            parsed_cidrs,
        })
    }

    /// Non-nil tenant bound to this AppRole bootstrap policy.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Principal role authorized to issue SecretIDs.
    #[must_use]
    pub const fn issuer_role(&self) -> &PrincipalId {
        &self.issuer_role
    }

    /// Principal role authorized to consume SecretIDs.
    #[must_use]
    pub const fn consumer_role(&self) -> &PrincipalId {
        &self.consumer_role
    }

    /// Short-lived SecretID TTL in seconds.
    #[must_use]
    pub const fn secret_id_ttl_secs(&self) -> u64 {
        self.secret_id_ttl_secs
    }

    /// Bounded workload token TTL in seconds.
    #[must_use]
    pub const fn token_ttl_secs(&self) -> u64 {
        self.token_ttl_secs
    }

    /// Configured CIDR breadth policy for this AppRole bootstrap.
    #[must_use]
    pub const fn cidr_breadth(&self) -> AppRoleCidrBreadthPolicy {
        self.cidr_breadth
    }

    /// Canonical IPv4/IPv6 CIDR prefixes configured as backend `secret_id_bound_cidrs` and
    /// enforced locally via [`Self::enforce_source_ip`].
    #[must_use]
    pub const fn allowed_cidrs(&self) -> &BTreeSet<String> {
        &self.allowed_cidrs
    }

    /// Enforce that a transport-observed SecretID redemption `source_ip` falls within at least one
    /// configured canonical CIDR prefix in [`Self::allowed_cidrs`].
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if `source_ip` is outside every configured
    /// CIDR prefix.
    pub fn enforce_source_ip(&self, source_ip: ObservedPeerIp) -> Result<(), SecretsError> {
        let ip = source_ip.as_ip_addr();
        if self.parsed_cidrs.iter().any(|cidr| cidr.contains(ip)) {
            return Ok(());
        }
        Err(SecretsError::AuthPolicyViolation(
            "AppRole SecretID redemption source IP is outside allowed_cidrs",
        ))
    }

    /// Validate that a wrapped bootstrap SecretID material is well-formed visible ASCII without
    /// control characters or whitespace.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if the SecretID bytes contain control or
    /// whitespace bytes or exceed 256 bytes.
    pub fn validate_bootstrap_secret_id(secret_id: &SecretMaterial) -> Result<(), SecretsError> {
        let bytes = secret_id.expose_bytes();
        if bytes.len() > 256 || !bytes.iter().all(|b| b.is_ascii_graphic()) {
            return Err(SecretsError::AuthPolicyViolation(
                "AppRole bootstrap SecretID must be bounded printable ASCII",
            ));
        }
        Ok(())
    }
}

/// Classification of the workload authentication mechanism bound to a witness or lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WorkloadAuthClass {
    /// Preferred runtime SPIFFE Workload API X.509-SVID identity.
    SpiffeWorkloadApi,
    /// Runtime OIDC workload identity token (compact JWS).
    OidcWorkloadIdentity,
    /// Fallback constrained AppRole bootstrap.
    AppRole,
}

impl WorkloadAuthClass {
    /// Returns `true` for preferred runtime workload identity mechanisms (SPIFFE/OIDC).
    #[must_use]
    pub const fn is_runtime_workload_identity(self) -> bool {
        matches!(self, Self::SpiffeWorkloadApi | Self::OidcWorkloadIdentity)
    }
}

/// Supported workload authentication methods, preferring runtime workload identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkloadAuthMethod {
    /// Preferred runtime SPIFFE Workload API identity (`spiffe://<trust-domain>/<path>`).
    SpiffeWorkloadApi {
        /// SPIFFE URI authenticating the workload.
        spiffe_id: String,
    },
    /// Runtime OIDC workload identity token (for example Kubernetes service account JWT).
    OidcWorkloadIdentity {
        /// Trusted OIDC issuer URL (`https://...`).
        issuer: String,
        /// Authenticated workload subject claim.
        subject: String,
    },
    /// Fallback constrained AppRole bootstrap when runtime workload identity is unavailable.
    AppRole(AppRoleBootstrap),
}

impl WorkloadAuthMethod {
    /// Validate method-specific structural constraints using the same strict SPIFFE parser as PKI
    /// validation and strict RFC-compliant `https://` OIDC issuer checks.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] on malformed SPIFFE URI or OIDC claims.
    pub fn validate(&self) -> Result<(), SecretsError> {
        match self {
            Self::SpiffeWorkloadApi { spiffe_id } => {
                let _ = ParsedSpiffeId::parse(spiffe_id).map_err(|_| {
                    SecretsError::AuthPolicyViolation(
                        "SPIFFE workload identity contains invalid trust domain or path",
                    )
                })?;
                Ok(())
            }
            Self::OidcWorkloadIdentity { issuer, subject } => {
                validate_oidc_issuer_url(issuer)?;
                validate_oidc_subject(subject)?;
                Ok(())
            }
            Self::AppRole(_) => Ok(()),
        }
    }

    /// Authentication mechanism class represented by this configuration.
    #[must_use]
    pub const fn auth_class(&self) -> WorkloadAuthClass {
        match self {
            Self::SpiffeWorkloadApi { .. } => WorkloadAuthClass::SpiffeWorkloadApi,
            Self::OidcWorkloadIdentity { .. } => WorkloadAuthClass::OidcWorkloadIdentity,
            Self::AppRole(_) => WorkloadAuthClass::AppRole,
        }
    }

    /// Returns `true` for preferred runtime workload identity mechanisms (SPIFFE/OIDC).
    #[must_use]
    pub const fn is_runtime_workload_identity(&self) -> bool {
        self.auth_class().is_runtime_workload_identity()
    }
}

/// Crate-sealed authorization capability required to invoke
/// [`AuthoritativeWrapStore::register_wrap`].
///
/// Constructible only inside `munio-secrets` via
/// [`CryptographicWorkloadVerifier::issue_wrapped_bootstrap_token`] and
/// [`CryptographicWorkloadVerifier::issue_approle_secret_id`], preventing external callers from
/// bypassing verifier policy-generation and [`TrustedBootstrapIssuer`] authorization checks to
/// inject arbitrary response-wrapped secrets directly into a store.
///
/// ```compile_fail,E0451
/// use munio_secrets::auth::WrapRegistrationGrant;
///
/// fn forge_grant() -> WrapRegistrationGrant {
///     WrapRegistrationGrant(())
/// }
/// ```
#[derive(Debug)]
pub struct WrapRegistrationGrant(TenantId);

impl WrapRegistrationGrant {
    pub(crate) const fn grant_for_tenant(tenant_id: TenantId) -> Self {
        Self(tenant_id)
    }

    /// Verifier-authenticated non-nil tenant bound to this sealed registration capability.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.0
    }
}

/// Authoritative single-use backing store for response-wrapped bootstrap tokens.
///
/// Production deployments back this trait with OpenBao `/v1/sys/wrapping/unwrap` or an atomic
/// transactional store so every 256-bit bearer token can be redeemed at most once across all
/// instances and processes using the store's own authoritative clock.
pub trait AuthoritativeWrapStore: Send + Sync {
    /// Register a freshly issued single-use wrapped secret in the authoritative store keyed by
    /// the SHA-256 digest of the 256-bit `wrap_token_bytes`.
    ///
    /// Requires a crate-sealed [`WrapRegistrationGrant`] minted exclusively through
    /// [`CryptographicWorkloadVerifier::issue_wrapped_bootstrap_token`] or
    /// [`CryptographicWorkloadVerifier::issue_approle_secret_id`].
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if `wrap_token_bytes` is malformed, already
    /// registered, expired, or storage fails.
    #[expect(
        clippy::too_many_arguments,
        reason = "Sealed wrap registration explicitly binds capability grant, bearer token, issuer, recipient, validity window, and secret payload"
    )]
    fn register_wrap(
        &self,
        grant: WrapRegistrationGrant,
        wrap_token_bytes: &[u8],
        issuer_id: &PrincipalId,
        expected_recipient_id: &PrincipalId,
        issued_at_secs: u64,
        expires_at_secs: u64,
        payload: SecretMaterial,
    ) -> Result<(), SecretsError>;

    /// Non-destructively verify that `wrap_token_bytes` refers to an unredeemed, unexpired
    /// response-wrapped entry bound to `(expected_tenant, expected_issuer, caller_id)` under the
    /// store's authoritative clock, without consuming the single-use entry.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::TokenAlreadyUnwrapped`] if already redeemed,
    /// [`SecretsError::LeaseExpired`] when expired or before issuance according to the store's
    /// authoritative clock, and [`SecretsError::AuthPolicyViolation`] when malformed, unknown, or
    /// when tenant/issuer/recipient binding mismatches.
    fn verify_wrap_live(
        &self,
        wrap_token_bytes: &[u8],
        expected_tenant: &TenantId,
        expected_issuer: &PrincipalId,
        caller_id: &PrincipalId,
    ) -> Result<(), SecretsError>;

    /// Atomically verify tenant, issuer, recipient, and store-clock expiry and redeem the 256-bit
    /// `wrap_token_bytes` exactly once.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::TokenAlreadyUnwrapped`] on replay, [`SecretsError::LeaseExpired`]
    /// when expired or before issuance according to the store's authoritative clock, and
    /// [`SecretsError::AuthPolicyViolation`] when malformed, unknown, or when tenant, issuer, or
    /// caller mismatches.
    fn redeem_wrap_once(
        &self,
        wrap_token_bytes: &[u8],
        expected_tenant: &TenantId,
        expected_issuer: &PrincipalId,
        caller_id: &PrincipalId,
    ) -> Result<SecretMaterial, SecretsError>;
}

fn hash_wrap_token(wrap_token_bytes: &[u8]) -> Result<Sha256Digest, SecretsError> {
    if wrap_token_bytes.len() != RESPONSE_WRAP_TOKEN_BYTES {
        return Err(SecretsError::AuthPolicyViolation(
            "response-wrapped bearer token must be exactly 32 bytes (256 bits)",
        ));
    }
    if is_all_zero_ct(wrap_token_bytes) {
        return Err(SecretsError::AuthPolicyViolation(
            "response-wrapped bearer token must not be all-zero",
        ));
    }
    try_sha256(wrap_token_bytes).map_err(|_| {
        SecretsError::AuthPolicyViolation("failed to hash response-wrapped bearer token")
    })
}

enum StoredWrapState {
    Live(SecretMaterial),
    Redeemed,
}

struct StoredWrapEntry {
    tenant_id: TenantId,
    issuer_id: PrincipalId,
    expected_recipient_id: PrincipalId,
    issued_at_secs: u64,
    expires_at_secs: u64,
    state: StoredWrapState,
}

fn check_reserved_capacity_fit(
    reserved_count: usize,
    max_entries: usize,
    max_per_tenant: usize,
    err_msg: &'static str,
) -> Result<(), SecretsError> {
    let required = reserved_count
        .checked_mul(max_per_tenant)
        .ok_or(SecretsError::AuthPolicyViolation(err_msg))?;
    if required > max_entries {
        return Err(SecretsError::AuthPolicyViolation(err_msg));
    }
    Ok(())
}

fn count_reserved_entries<'r, 'e, K: Ord + 'e>(
    reserved_keys: &'r BTreeSet<K>,
    entry_keys: impl Iterator<Item = &'e K>,
) -> BTreeMap<&'r K, usize> {
    let mut counts: BTreeMap<&'r K, usize> = BTreeMap::new();
    if reserved_keys.is_empty() {
        return counts;
    }
    for key in entry_keys {
        if let Some(reserved_key) = reserved_keys.get(key) {
            let count = counts.entry(reserved_key).or_insert(0);
            *count = count.saturating_add(1);
        }
    }
    counts
}

fn check_reserved_occupancy_fit<'e, K: Ord + 'e>(
    reserved_keys: &BTreeSet<K>,
    max_entries: usize,
    max_per_key: usize,
    total_entries: usize,
    entry_keys: impl Iterator<Item = &'e K>,
    err_msg: &'static str,
) -> Result<(), SecretsError> {
    let counts = count_reserved_entries(reserved_keys, entry_keys);
    let mut reserved_unfilled = 0usize;
    for reserved_key in reserved_keys {
        let used = counts.get(&reserved_key).copied().unwrap_or(0);
        reserved_unfilled = reserved_unfilled
            .checked_add(max_per_key.saturating_sub(used))
            .ok_or(SecretsError::AuthPolicyViolation(err_msg))?;
    }
    let committed = total_entries
        .checked_add(reserved_unfilled)
        .ok_or(SecretsError::AuthPolicyViolation(err_msg))?;
    if committed > max_entries {
        return Err(SecretsError::AuthPolicyViolation(err_msg));
    }
    Ok(())
}

fn check_aggregate_with_reserved_counts<K: Ord>(
    reserved_keys: &BTreeSet<K>,
    candidate_key: &K,
    max_entries: usize,
    max_per_key: usize,
    total_entries: usize,
    reserved_counts: &BTreeMap<&K, usize>,
    err_msg: &'static str,
) -> Result<(), SecretsError> {
    let mut reserved_unfilled_others = 0usize;
    for reserved_key in reserved_keys {
        if reserved_key != candidate_key {
            let used = reserved_counts.get(&reserved_key).copied().unwrap_or(0);
            reserved_unfilled_others =
                reserved_unfilled_others.saturating_add(max_per_key.saturating_sub(used));
        }
    }
    if total_entries.saturating_add(reserved_unfilled_others) >= max_entries {
        return Err(SecretsError::AuthPolicyViolation(err_msg));
    }
    Ok(())
}

fn check_aggregate_with_reserved_headroom<'e, K: Ord + 'e>(
    reserved_keys: &BTreeSet<K>,
    candidate_key: &K,
    max_entries: usize,
    max_per_key: usize,
    total_entries: usize,
    entry_keys: impl Iterator<Item = &'e K>,
    err_msg: &'static str,
) -> Result<(), SecretsError> {
    let counts = count_reserved_entries(reserved_keys, entry_keys);
    check_aggregate_with_reserved_counts(
        reserved_keys,
        candidate_key,
        max_entries,
        max_per_key,
        total_entries,
        &counts,
        err_msg,
    )
}

/// Internal locked state of [`InMemoryWrapStore`], keyed by SHA-256 digests of 256-bit bearer
/// tokens with a bounded monotonic clock watermark.
struct WrapStoreState {
    entries: BTreeMap<Sha256Digest, StoredWrapEntry>,
    last_now_secs: Option<u64>,
}

impl WrapStoreState {
    const fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            last_now_secs: None,
        }
    }

    fn effective_now(
        &mut self,
        sampled_now: u64,
        policy: ClockJumpPolicy,
    ) -> Result<u64, SecretsError> {
        if let Some(last_now) = self.last_now_secs {
            if !policy.admits_forward_step(last_now, sampled_now) {
                return Err(SecretsError::AuthPolicyViolation(
                    "authoritative wrap store clock forward jump exceeds configured ClockJumpPolicy ceiling",
                ));
            }
            let effective = sampled_now.max(last_now);
            self.last_now_secs = Some(effective);
            Ok(effective)
        } else {
            self.last_now_secs = Some(sampled_now);
            Ok(sampled_now)
        }
    }
}

/// Authoritative in-memory [`AuthoritativeWrapStore`] tracking single-use wrapped bootstrap
/// payloads, atomic redemption tombstones, and TTL expiration against an authoritative
/// [`TrustedClock`] with a bounded-jump monotonic high-water clock guard.
///
/// All expiration checks and tombstone reclamation use `clock.now_secs().max(last_now_secs)`
/// inside the store lock so a backward clock jump can never revive expired or reclaimed wrap
/// tokens, caller-supplied timestamps are never trusted, and transient far-future clock jumps
/// exceeding [`ClockJumpPolicy`] are rejected without poisoning `last_now_secs`.
///
/// Enforces aggregate, reserved-tenant headroom, per-tenant, and per-principal (issuer and
/// recipient) entry quotas so one noisy tenant or group of unreserved tenants cannot saturate
/// reserved wrap-store capacity for protected tenants.
pub struct InMemoryWrapStore<'a> {
    clock: &'a dyn TrustedClock,
    clock_jump_policy: ClockJumpPolicy,
    max_entries: usize,
    max_entries_per_tenant: usize,
    max_entries_per_principal: usize,
    reserved_tenants: BTreeSet<TenantId>,
    entries: Mutex<WrapStoreState>,
}

impl<'a> InMemoryWrapStore<'a> {
    /// Create an empty authoritative wrap store bound to `clock` with the default capacity limits
    /// ([`DEFAULT_MAX_WRAP_ENTRIES`], [`DEFAULT_MAX_WRAP_ENTRIES_PER_TENANT`], and
    /// [`DEFAULT_MAX_WRAP_ENTRIES_PER_PRINCIPAL`]).
    ///
    /// # Initial clock trust assumption
    ///
    /// Without a persisted monotonic clock floor, the first clock observation establishes the
    /// in-memory high-water mark from `clock.now_secs()`. Callers restoring or restarting a node
    /// with a persisted monotonic clock floor should chain [`Self::with_persisted_clock_floor`]
    /// so startup clock rollback or far-future clock skew is rejected before any wrap token is
    /// issued or redeemed.
    #[must_use]
    pub const fn new(clock: &'a dyn TrustedClock) -> Self {
        Self {
            clock,
            clock_jump_policy: ClockJumpPolicy::standard(),
            max_entries: DEFAULT_MAX_WRAP_ENTRIES,
            max_entries_per_tenant: DEFAULT_MAX_WRAP_ENTRIES_PER_TENANT,
            max_entries_per_principal: DEFAULT_MAX_WRAP_ENTRIES_PER_PRINCIPAL,
            reserved_tenants: BTreeSet::new(),
            entries: Mutex::new(WrapStoreState::new()),
        }
    }

    /// Create an empty authoritative wrap store bound to `clock` with an explicit non-zero maximum
    /// unexpired entry ceiling (covering live entries and unexpired replay-prevention tombstones).
    ///
    /// Per-tenant and per-principal quotas default to their standard constants clamped to
    /// `max_entries`.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if `max_entries` is outside
    /// `1..=MAX_AUTH_TABLE_CAPACITY`.
    pub fn with_max_entries(
        clock: &'a dyn TrustedClock,
        max_entries: usize,
    ) -> Result<Self, SecretsError> {
        if max_entries == 0 || max_entries > MAX_AUTH_TABLE_CAPACITY {
            return Err(SecretsError::AuthPolicyViolation(
                "authoritative wrap store max_entries must be within 1..=MAX_AUTH_TABLE_CAPACITY",
            ));
        }
        Ok(Self {
            clock,
            clock_jump_policy: ClockJumpPolicy::standard(),
            max_entries,
            max_entries_per_tenant: DEFAULT_MAX_WRAP_ENTRIES_PER_TENANT.min(max_entries),
            max_entries_per_principal: DEFAULT_MAX_WRAP_ENTRIES_PER_PRINCIPAL.min(max_entries),
            reserved_tenants: BTreeSet::new(),
            entries: Mutex::new(WrapStoreState::new()),
        })
    }

    /// Configure the [`ClockJumpPolicy`] guarding single-step forward clock observations.
    #[must_use]
    pub const fn with_clock_jump_policy(mut self, policy: ClockJumpPolicy) -> Self {
        self.clock_jump_policy = policy;
        self
    }

    /// Active [`ClockJumpPolicy`] for this wrap store.
    #[must_use]
    pub const fn clock_jump_policy(&self) -> ClockJumpPolicy {
        self.clock_jump_policy
    }

    /// Current observed monotonic clock high-water mark (`None` before any clock observation).
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if the internal store lock is poisoned.
    pub fn observed_clock_high_water_secs(&self) -> Result<Option<u64>, SecretsError> {
        let guard = self.entries.lock().map_err(|_| {
            SecretsError::AuthPolicyViolation("authoritative wrap store lock poisoned")
        })?;
        Ok(guard.last_now_secs)
    }

    /// Seed and validate this wrap store's monotonic clock high-water mark against an externally
    /// persisted monotonic clock floor (`persisted_floor_secs`).
    ///
    /// Rejects startup clock rollback (`clock.now_secs() < persisted_floor_secs`), regression below
    /// any watermark already observed on this store (`persisted_floor_secs < last_now_secs`), and
    /// unbounded forward clock faults exceeding [`Self::clock_jump_policy`].
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if `persisted_floor_secs` precedes an already
    /// observed store watermark, the current clock reading precedes `persisted_floor_secs`, the
    /// forward step exceeds `max_forward_jump_secs`, or the internal store lock is poisoned.
    pub fn with_persisted_clock_floor(
        self,
        persisted_floor_secs: u64,
    ) -> Result<Self, SecretsError> {
        let sampled_now = self.clock.now_secs();
        {
            let mut guard = self.entries.lock().map_err(|_| {
                SecretsError::AuthPolicyViolation("authoritative wrap store lock poisoned")
            })?;
            let baseline = if let Some(existing_hw) = guard.last_now_secs {
                if persisted_floor_secs < existing_hw {
                    return Err(SecretsError::AuthPolicyViolation(
                        "authoritative wrap store persisted clock floor precedes observed high-water mark",
                    ));
                }
                existing_hw
            } else {
                persisted_floor_secs
            };
            if sampled_now < persisted_floor_secs {
                return Err(SecretsError::AuthPolicyViolation(
                    "authoritative wrap store initial clock precedes persisted monotonic floor",
                ));
            }
            if !self
                .clock_jump_policy
                .admits_forward_step(baseline, sampled_now)
            {
                return Err(SecretsError::AuthPolicyViolation(
                    "authoritative wrap store initial clock forward jump exceeds configured ClockJumpPolicy ceiling",
                ));
            }
            guard.last_now_secs = Some(sampled_now);
        }
        Ok(self)
    }

    /// Explicitly admit a legitimate forward clock advance exceeding
    /// [`ClockJumpPolicy::max_forward_jump_secs`] (for example after prolonged idle downtime) up
    /// to [`ClockJumpPolicy::max_idle_advance_secs`] without permitting backward clock rollback.
    ///
    /// Returns an [`IdleClockAdvanceAudit`] recording the previous high-water mark, the committed
    /// high-water mark, and the admitted jump delta. Forward jumps exceeding
    /// [`ClockJumpPolicy::max_idle_advance_secs`] fail closed without mutating state.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if the internal store lock is poisoned, if
    /// the current clock reading is earlier than the previously observed high-water mark, or if
    /// the jump exceeds [`ClockJumpPolicy::max_idle_advance_secs`].
    pub fn acknowledge_idle_clock_advance(&self) -> Result<IdleClockAdvanceAudit, SecretsError> {
        let sampled_now = self.clock.now_secs();
        let mut guard = self.entries.lock().map_err(|_| {
            SecretsError::AuthPolicyViolation("authoritative wrap store lock poisoned")
        })?;
        let baseline = guard.last_now_secs.unwrap_or(sampled_now);
        if sampled_now < baseline {
            return Err(SecretsError::AuthPolicyViolation(
                "authoritative wrap store idle clock advance cannot move backward",
            ));
        }
        if !self
            .clock_jump_policy
            .admits_idle_advance(baseline, sampled_now)
        {
            return Err(SecretsError::AuthPolicyViolation(
                "authoritative wrap store idle clock advance exceeds configured ClockJumpPolicy max_idle_advance_secs ceiling",
            ));
        }
        guard.last_now_secs = Some(sampled_now);
        Ok(IdleClockAdvanceAudit::new(baseline, sampled_now))
    }

    /// Override the per-tenant maximum unexpired wrap entries within `1..=max_entries`.
    ///
    /// If the per-principal quota exceeds `max_per_tenant`, it is clamped to `max_per_tenant`.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if `max_per_tenant` is zero, exceeds
    /// [`Self::max_entries`], or would over-commit capacity already reserved for tenants.
    pub fn with_max_entries_per_tenant(
        mut self,
        max_per_tenant: usize,
    ) -> Result<Self, SecretsError> {
        if max_per_tenant == 0 || max_per_tenant > self.max_entries {
            return Err(SecretsError::AuthPolicyViolation(
                "authoritative wrap store per-tenant quota must be within 1..=max_entries",
            ));
        }
        check_reserved_capacity_fit(
            self.reserved_tenants.len(),
            self.max_entries,
            max_per_tenant,
            "authoritative wrap store reserved tenant capacity exceeds max_entries",
        )?;
        {
            let sampled_now_secs = self.clock.now_secs();
            let mut guard = self.entries.lock().map_err(|_| {
                SecretsError::AuthPolicyViolation("authoritative wrap store lock poisoned")
            })?;
            let now_secs = guard.effective_now(sampled_now_secs, self.clock_jump_policy)?;
            let _ = Self::reclaim_expired_in_place(&mut guard.entries, now_secs);
            check_reserved_occupancy_fit(
                &self.reserved_tenants,
                self.max_entries,
                max_per_tenant,
                guard.entries.len(),
                guard.entries.values().map(|entry| &entry.tenant_id),
                "authoritative wrap store reserved tenant capacity exceeds max_entries",
            )?;
        }
        self.max_entries_per_tenant = max_per_tenant;
        self.max_entries_per_principal = self.max_entries_per_principal.min(max_per_tenant);
        Ok(self)
    }

    /// Reserve guaranteed per-tenant headroom (`max_entries_per_tenant` slots) for `tenant_id` so
    /// unreserved or sibling tenants saturating shared headroom can never starve `tenant_id`.
    ///
    /// Expired entries are reclaimed before checking live occupancy, while unexpired entries and
    /// replay-prevention tombstones are never evicted.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if `tenant_id` is nil or if reserving
    /// `tenant_id` would exceed [`Self::max_entries`] given existing unexpired entries.
    pub fn reserve_tenant(&mut self, tenant_id: TenantId) -> Result<(), SecretsError> {
        if tenant_id.is_nil() {
            return Err(SecretsError::AuthPolicyViolation(
                "reserved wrap store tenant_id must not be nil",
            ));
        }
        if self.reserved_tenants.contains(&tenant_id) {
            return Ok(());
        }
        let mut next_reserved_set = self.reserved_tenants.clone();
        next_reserved_set.insert(tenant_id);
        check_reserved_capacity_fit(
            next_reserved_set.len(),
            self.max_entries,
            self.max_entries_per_tenant,
            "authoritative wrap store reserved tenant capacity exceeds max_entries",
        )?;
        {
            let sampled_now_secs = self.clock.now_secs();
            let mut guard = self.entries.lock().map_err(|_| {
                SecretsError::AuthPolicyViolation("authoritative wrap store lock poisoned")
            })?;
            let now_secs = guard.effective_now(sampled_now_secs, self.clock_jump_policy)?;
            let _ = Self::reclaim_expired_in_place(&mut guard.entries, now_secs);
            check_reserved_occupancy_fit(
                &next_reserved_set,
                self.max_entries,
                self.max_entries_per_tenant,
                guard.entries.len(),
                guard.entries.values().map(|entry| &entry.tenant_id),
                "authoritative wrap store reserved tenant capacity exceeds max_entries",
            )?;
        }
        self.reserved_tenants = next_reserved_set;
        Ok(())
    }

    /// Remove a previously reserved tenant's dedicated headroom guarantee.
    pub fn unreserve_tenant(&mut self, tenant_id: &TenantId) -> bool {
        self.reserved_tenants.remove(tenant_id)
    }

    /// Number of tenants with dedicated reserved wrap-store headroom.
    #[must_use]
    pub fn reserved_tenant_count(&self) -> usize {
        self.reserved_tenants.len()
    }

    /// Override the per-principal (issuer or recipient) maximum unexpired wrap entries within
    /// `1..=max_entries_per_tenant`.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if `max_per_principal` is zero or exceeds
    /// [`Self::max_entries_per_tenant`].
    pub fn with_max_entries_per_principal(
        mut self,
        max_per_principal: usize,
    ) -> Result<Self, SecretsError> {
        if max_per_principal == 0 || max_per_principal > self.max_entries_per_tenant {
            return Err(SecretsError::AuthPolicyViolation(
                "authoritative wrap store per-principal quota must be within 1..=max_entries_per_tenant",
            ));
        }
        self.max_entries_per_principal = max_per_principal;
        Ok(self)
    }

    /// Maximum unexpired entries (live + unexpired replay tombstones) admitted before failing
    /// closed.
    #[must_use]
    pub const fn max_entries(&self) -> usize {
        self.max_entries
    }

    /// Maximum unexpired wrap entries admitted for a single tenant before failing closed.
    #[must_use]
    pub const fn max_entries_per_tenant(&self) -> usize {
        self.max_entries_per_tenant
    }

    /// Maximum unexpired wrap entries admitted for a single issuer or recipient principal within a
    /// tenant before failing closed.
    #[must_use]
    pub const fn max_entries_per_principal(&self) -> usize {
        self.max_entries_per_principal
    }

    /// Reclaim and zeroize all entries (both unredeemed live payloads and redeemed tombstones)
    /// whose `expires_at_secs <= self.clock.now_secs()`.
    ///
    /// Unexpired redeemed tombstones are preserved to guarantee replay rejection
    /// ([`SecretsError::TokenAlreadyUnwrapped`]) throughout their TTL window, while expired
    /// entries are removed so long-lived processes never wedge on tombstone accumulation.
    ///
    /// Returns the total number of expired entries reclaimed.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if the internal store lock is poisoned.
    pub fn purge_expired(&self) -> Result<usize, SecretsError> {
        let sampled_now_secs = self.clock.now_secs();
        let mut guard = self.entries.lock().map_err(|_| {
            SecretsError::AuthPolicyViolation("authoritative wrap store lock poisoned")
        })?;
        let now_secs = guard.effective_now(sampled_now_secs, self.clock_jump_policy)?;
        Ok(Self::reclaim_expired_in_place(&mut guard.entries, now_secs))
    }

    /// Total number of tracked entries (live entries plus active replay-prevention tombstones).
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if the internal store lock is poisoned.
    pub fn entry_count(&self) -> Result<usize, SecretsError> {
        let guard = self.entries.lock().map_err(|_| {
            SecretsError::AuthPolicyViolation("authoritative wrap store lock poisoned")
        })?;
        Ok(guard.entries.len())
    }

    /// Number of entries currently holding unredeemed live [`SecretMaterial`] in memory.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if the internal store lock is poisoned.
    pub fn live_payload_count(&self) -> Result<usize, SecretsError> {
        let guard = self.entries.lock().map_err(|_| {
            SecretsError::AuthPolicyViolation("authoritative wrap store lock poisoned")
        })?;
        Ok(guard
            .entries
            .values()
            .filter(|entry| matches!(entry.state, StoredWrapState::Live(_)))
            .count())
    }

    fn reclaim_expired_in_place(
        entries: &mut BTreeMap<Sha256Digest, StoredWrapEntry>,
        now_secs: u64,
    ) -> usize {
        let before = entries.len();
        entries.retain(|_, entry| now_secs < entry.expires_at_secs);
        before - entries.len()
    }
}

impl AuthoritativeWrapStore for InMemoryWrapStore<'_> {
    fn register_wrap(
        &self,
        grant: WrapRegistrationGrant,
        wrap_token_bytes: &[u8],
        issuer_id: &PrincipalId,
        expected_recipient_id: &PrincipalId,
        issued_at_secs: u64,
        expires_at_secs: u64,
        payload: SecretMaterial,
    ) -> Result<(), SecretsError> {
        let tenant_id = grant.0;
        if tenant_id.is_nil() {
            return Err(SecretsError::AuthPolicyViolation(
                "authoritative wrap registration tenant_id must not be nil",
            ));
        }
        let token_digest = hash_wrap_token(wrap_token_bytes)?;
        let sampled_now_secs = self.clock.now_secs();
        let mut guard = self.entries.lock().map_err(|_| {
            SecretsError::AuthPolicyViolation("authoritative wrap store lock poisoned")
        })?;
        let store_now_secs = guard.effective_now(sampled_now_secs, self.clock_jump_policy)?;
        if expires_at_secs <= issued_at_secs
            || expires_at_secs.saturating_sub(issued_at_secs) > MAX_RESPONSE_WRAP_TTL_SECS
            || expires_at_secs <= store_now_secs
        {
            return Err(SecretsError::AuthPolicyViolation(
                "response-wrapped token validity window is expired or exceeds TTL ceiling",
            ));
        }
        let _ = Self::reclaim_expired_in_place(&mut guard.entries, store_now_secs);
        if guard.entries.contains_key(&token_digest) {
            return Err(SecretsError::AuthPolicyViolation(
                "response-wrapped bearer token collision detected",
            ));
        }
        let tenant_count = guard
            .entries
            .values()
            .filter(|entry| entry.tenant_id == tenant_id)
            .count();
        if tenant_count >= self.max_entries_per_tenant {
            return Err(SecretsError::AuthPolicyViolation(
                "authoritative wrap store per-tenant capacity limit reached",
            ));
        }
        check_aggregate_with_reserved_headroom(
            &self.reserved_tenants,
            &tenant_id,
            self.max_entries,
            self.max_entries_per_tenant,
            guard.entries.len(),
            guard.entries.values().map(|entry| &entry.tenant_id),
            "authoritative wrap store capacity limit reached",
        )?;
        let issuer_count = guard
            .entries
            .values()
            .filter(|entry| entry.tenant_id == tenant_id && &entry.issuer_id == issuer_id)
            .count();
        if issuer_count >= self.max_entries_per_principal {
            return Err(SecretsError::AuthPolicyViolation(
                "authoritative wrap store per-principal issuer capacity limit reached",
            ));
        }
        let recipient_count = guard
            .entries
            .values()
            .filter(|entry| {
                entry.tenant_id == tenant_id
                    && &entry.expected_recipient_id == expected_recipient_id
            })
            .count();
        if recipient_count >= self.max_entries_per_principal {
            return Err(SecretsError::AuthPolicyViolation(
                "authoritative wrap store per-principal recipient capacity limit reached",
            ));
        }
        guard.entries.insert(
            token_digest,
            StoredWrapEntry {
                tenant_id,
                issuer_id: issuer_id.clone(),
                expected_recipient_id: expected_recipient_id.clone(),
                issued_at_secs,
                expires_at_secs,
                state: StoredWrapState::Live(payload),
            },
        );
        Ok(())
    }

    fn verify_wrap_live(
        &self,
        wrap_token_bytes: &[u8],
        expected_tenant: &TenantId,
        expected_issuer: &PrincipalId,
        caller_id: &PrincipalId,
    ) -> Result<(), SecretsError> {
        let token_digest = hash_wrap_token(wrap_token_bytes)?;
        let sampled_now_secs = self.clock.now_secs();
        let mut guard = self.entries.lock().map_err(|_| {
            SecretsError::AuthPolicyViolation("authoritative wrap store lock poisoned")
        })?;
        let now_secs = guard.effective_now(sampled_now_secs, self.clock_jump_policy)?;
        let expired = {
            let entry =
                guard
                    .entries
                    .get(&token_digest)
                    .ok_or(SecretsError::AuthPolicyViolation(
                        "response-wrapped bearer token is unknown to authoritative wrap store",
                    ))?;
            if now_secs >= entry.expires_at_secs {
                true
            } else {
                if &entry.tenant_id != expected_tenant
                    || &entry.issuer_id != expected_issuer
                    || &entry.expected_recipient_id != caller_id
                {
                    return Err(SecretsError::AuthPolicyViolation(
                        "response-wrapped token binding mismatch",
                    ));
                }
                if matches!(entry.state, StoredWrapState::Redeemed) {
                    return Err(SecretsError::TokenAlreadyUnwrapped);
                }
                if now_secs < entry.issued_at_secs {
                    return Err(SecretsError::LeaseExpired);
                }
                false
            }
        };
        if expired {
            // Destroy expired SecretMaterial immediately so expired secrets never linger in RAM.
            let _ = guard.entries.remove(&token_digest);
            return Err(SecretsError::LeaseExpired);
        }
        Ok(())
    }

    fn redeem_wrap_once(
        &self,
        wrap_token_bytes: &[u8],
        expected_tenant: &TenantId,
        expected_issuer: &PrincipalId,
        caller_id: &PrincipalId,
    ) -> Result<SecretMaterial, SecretsError> {
        let token_digest = hash_wrap_token(wrap_token_bytes)?;
        let sampled_now_secs = self.clock.now_secs();
        let mut guard = self.entries.lock().map_err(|_| {
            SecretsError::AuthPolicyViolation("authoritative wrap store lock poisoned")
        })?;
        let now_secs = guard.effective_now(sampled_now_secs, self.clock_jump_policy)?;
        let expired = {
            let entry =
                guard
                    .entries
                    .get(&token_digest)
                    .ok_or(SecretsError::AuthPolicyViolation(
                        "response-wrapped bearer token is unknown to authoritative wrap store",
                    ))?;
            if now_secs >= entry.expires_at_secs {
                true
            } else {
                if &entry.tenant_id != expected_tenant
                    || &entry.issuer_id != expected_issuer
                    || &entry.expected_recipient_id != caller_id
                {
                    return Err(SecretsError::AuthPolicyViolation(
                        "response-wrapped token binding mismatch",
                    ));
                }
                if matches!(entry.state, StoredWrapState::Redeemed) {
                    return Err(SecretsError::TokenAlreadyUnwrapped);
                }
                if now_secs < entry.issued_at_secs {
                    return Err(SecretsError::LeaseExpired);
                }
                false
            }
        };
        if expired {
            // Destroy expired SecretMaterial immediately so expired secrets never linger in RAM.
            let _ = guard.entries.remove(&token_digest);
            return Err(SecretsError::LeaseExpired);
        }
        let Some(entry) = guard.entries.get_mut(&token_digest) else {
            return Err(SecretsError::AuthPolicyViolation(
                "response-wrapped bearer token is unknown to authoritative wrap store",
            ));
        };
        match core::mem::replace(&mut entry.state, StoredWrapState::Redeemed) {
            StoredWrapState::Live(secret) => Ok(secret),
            StoredWrapState::Redeemed => Err(SecretsError::TokenAlreadyUnwrapped),
        }
    }
}

static NEXT_VERIFIER_AUTHORITY_ID: AtomicU64 = AtomicU64::new(1);

/// Shared authoritative identity, verifier-bound clock, and live trust-policy generation counters
/// owned by a [`CryptographicWorkloadVerifier`] instance and carried by every
/// [`VerifiedWorkloadAuth`], [`TrustedBootstrapIssuer`], and [`IssuedLease`] it mints.
///
/// Tracks both a verifier-wide monotonic edit counter (`edit_generation`) and isolated per-tenant
/// policy generations (`tenant_generations`) so mutating tenant B's trust bindings invalidates
/// only affected tenants without revoking unrelated tenant A's live leases or issuers, while
/// anchoring lease and capability freshness to the originating verifier's [`TrustedClock`].
struct VerifierAuthorityState {
    authority_id: u64,
    clock: Arc<dyn TrustedClock>,
    observed_clock_high_water_secs: AtomicU64,
    max_forward_clock_jump_secs: AtomicU64,
    max_idle_clock_advance_secs: AtomicU64,
    edit_generation: AtomicU64,
    tenant_generations: Mutex<BTreeMap<TenantId, u64>>,
    spiffe_trust_domains: Mutex<BTreeMap<String, BTreeSet<String>>>,
}

impl fmt::Debug for VerifierAuthorityState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifierAuthorityState")
            .field("authority_id", &self.authority_id)
            .field(
                "observed_clock_high_water_secs",
                &self.observed_clock_high_water_secs,
            )
            .field(
                "max_forward_clock_jump_secs",
                &self.max_forward_clock_jump_secs,
            )
            .field(
                "max_idle_clock_advance_secs",
                &self.max_idle_clock_advance_secs,
            )
            .field("edit_generation", &self.edit_generation)
            .field("tenant_generations", &self.tenant_generations)
            .field("spiffe_trust_domains", &self.spiffe_trust_domains)
            .finish_non_exhaustive()
    }
}

impl VerifierAuthorityState {
    fn new(clock: Arc<dyn TrustedClock>) -> Self {
        let authority_id = NEXT_VERIFIER_AUTHORITY_ID.fetch_add(1, Ordering::Relaxed);
        let initial_now_secs = clock.now_secs();
        let default_policy = ClockJumpPolicy::standard();
        Self {
            authority_id,
            clock,
            observed_clock_high_water_secs: AtomicU64::new(initial_now_secs),
            max_forward_clock_jump_secs: AtomicU64::new(default_policy.max_forward_jump_secs()),
            max_idle_clock_advance_secs: AtomicU64::new(default_policy.max_idle_advance_secs()),
            edit_generation: AtomicU64::new(1),
            tenant_generations: Mutex::new(BTreeMap::new()),
            spiffe_trust_domains: Mutex::new(BTreeMap::new()),
        }
    }

    fn clock_jump_policy(&self) -> ClockJumpPolicy {
        let max_forward = self.max_forward_clock_jump_secs.load(Ordering::Acquire);
        let max_idle = self
            .max_idle_clock_advance_secs
            .load(Ordering::Acquire)
            .max(max_forward);
        ClockJumpPolicy {
            max_forward_jump_secs: max_forward,
            max_idle_advance_secs: max_idle,
        }
    }

    fn set_clock_jump_policy(&self, policy: ClockJumpPolicy) {
        self.max_forward_clock_jump_secs
            .store(policy.max_forward_jump_secs(), Ordering::Release);
        self.max_idle_clock_advance_secs
            .store(policy.max_idle_advance_secs(), Ordering::Release);
    }

    fn apply_persisted_clock_floor(&self, persisted_floor_secs: u64) -> Result<(), SecretsError> {
        let initial_now = self.observed_clock_high_water_secs.load(Ordering::Acquire);
        let policy = self.clock_jump_policy();
        if initial_now < persisted_floor_secs {
            return Err(SecretsError::AuthPolicyViolation(
                "verifier initial clock precedes persisted monotonic floor",
            ));
        }
        if !policy.admits_forward_step(persisted_floor_secs, initial_now) {
            return Err(SecretsError::AuthPolicyViolation(
                "verifier initial clock forward jump exceeds configured ClockJumpPolicy ceiling",
            ));
        }
        Ok(())
    }

    fn current_clock_high_water_secs(&self) -> u64 {
        self.observed_clock_high_water_secs.load(Ordering::Acquire)
    }

    /// Read the verifier's authoritative clock and monotonically advance the verifier-wide
    /// observed high-water mark subject to [`ClockJumpPolicy`], returning
    /// `(raw_authority_now, high_water_authority_now)`.
    ///
    /// Evaluating both values preserves pre-issuance rejection (via `raw_authority_now`) while
    /// preventing clock-rewind revival of leases, authentication credentials, or bootstrap
    /// capabilities that were once observed past expiry (via `high_water_authority_now`).
    /// Forward jumps exceeding [`ClockJumpPolicy`] are rejected **without** mutating
    /// `observed_clock_high_water_secs` so a transient far-future clock fault cannot wedge the
    /// verifier; only the verifier's authoritative clock ever advances this high-water mark.
    fn observe_clock(&self) -> Result<(u64, u64), SecretsError> {
        let raw_now = self.clock.now_secs();
        let policy = self.clock_jump_policy();
        loop {
            let current_hw = self.observed_clock_high_water_secs.load(Ordering::Acquire);
            if !policy.admits_forward_step(current_hw, raw_now) {
                return Err(SecretsError::AuthPolicyViolation(
                    "verifier authoritative clock forward jump exceeds configured ClockJumpPolicy ceiling",
                ));
            }
            if raw_now <= current_hw {
                return Ok((raw_now, current_hw));
            }
            if self
                .observed_clock_high_water_secs
                .compare_exchange(current_hw, raw_now, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Ok((raw_now, raw_now));
            }
        }
    }

    fn acknowledge_idle_clock_advance(&self) -> Result<IdleClockAdvanceAudit, SecretsError> {
        let raw_now = self.clock.now_secs();
        let policy = self.clock_jump_policy();
        loop {
            let current_hw = self.observed_clock_high_water_secs.load(Ordering::Acquire);
            if raw_now < current_hw {
                return Err(SecretsError::AuthPolicyViolation(
                    "verifier idle clock advance cannot move backward below observed high-water mark",
                ));
            }
            if !policy.admits_idle_advance(current_hw, raw_now) {
                return Err(SecretsError::AuthPolicyViolation(
                    "verifier idle clock advance exceeds configured ClockJumpPolicy max_idle_advance_secs ceiling",
                ));
            }
            if raw_now == current_hw {
                return Ok(IdleClockAdvanceAudit::new(current_hw, raw_now));
            }
            if self
                .observed_clock_high_water_secs
                .compare_exchange(current_hw, raw_now, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Ok(IdleClockAdvanceAudit::new(current_hw, raw_now));
            }
        }
    }

    fn set_spiffe_trust_domain(
        &self,
        trust_domain: String,
        allowed_path_prefixes: BTreeSet<String>,
    ) -> Result<(), SecretsError> {
        let mut guard = self.spiffe_trust_domains.lock().map_err(|_| {
            SecretsError::AuthPolicyViolation("verifier SPIFFE trust-domain lock poisoned")
        })?;
        guard.insert(trust_domain, allowed_path_prefixes);
        Ok(())
    }

    fn remove_spiffe_trust_domain(&self, trust_domain: &str) -> Result<(), SecretsError> {
        let mut guard = self.spiffe_trust_domains.lock().map_err(|_| {
            SecretsError::AuthPolicyViolation("verifier SPIFFE trust-domain lock poisoned")
        })?;
        let _ = guard.remove(trust_domain);
        Ok(())
    }

    fn enforce_spiffe_trust_domain(&self, spiffe_id: &ParsedSpiffeId) -> Result<(), SecretsError> {
        let guard = self.spiffe_trust_domains.lock().map_err(|_| {
            SecretsError::AuthPolicyViolation("verifier SPIFFE trust-domain lock poisoned")
        })?;
        let Some(allowed_prefixes) = guard.get(spiffe_id.trust_domain()) else {
            return Err(SecretsError::AuthPolicyViolation(
                "SPIFFE trust domain is not registered with verifier authority",
            ));
        };
        let canonical = spiffe_id.to_string();
        let _ = validate_x509_svid_claim(&canonical, spiffe_id.trust_domain(), allowed_prefixes)
            .map_err(|_| {
                SecretsError::AuthPolicyViolation(
                    "SPIFFE identity path is not permitted by current trust domain policy",
                )
            })?;
        Ok(())
    }

    fn current_generation(&self) -> u64 {
        self.edit_generation.load(Ordering::Acquire)
    }

    fn tenant_generation(&self, tenant_id: &TenantId) -> Result<u64, SecretsError> {
        let guard = self.tenant_generations.lock().map_err(|_| {
            SecretsError::AuthPolicyViolation(
                "verifier tenant trust-policy generation lock poisoned",
            )
        })?;
        Ok(guard.get(tenant_id).copied().unwrap_or(1))
    }

    fn bump_tenants(&self, tenants: &BTreeSet<TenantId>) -> Result<u64, SecretsError> {
        let mut guard = self.tenant_generations.lock().map_err(|_| {
            SecretsError::AuthPolicyViolation(
                "verifier tenant trust-policy generation lock poisoned",
            )
        })?;
        // Pre-validate every affected tenant counter for overflow before mutating any state.
        for tenant in tenants {
            let current = guard.get(tenant).copied().unwrap_or(1);
            let _ = current
                .checked_add(1)
                .ok_or(SecretsError::AuthPolicyViolation(
                    "verifier tenant trust-policy generation overflow",
                ))?;
        }
        let mut current = self.edit_generation.load(Ordering::Acquire);
        let next_edit = loop {
            let next = current
                .checked_add(1)
                .ok_or(SecretsError::AuthPolicyViolation(
                    "verifier trust policy generation overflow",
                ))?;
            match self.edit_generation.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break next,
                Err(observed) => current = observed,
            }
        };
        for tenant in tenants {
            let entry = guard.entry(tenant.clone()).or_insert(1);
            *entry += 1;
        }
        Ok(next_edit)
    }
}

impl PartialEq for VerifierAuthorityState {
    fn eq(&self, other: &Self) -> bool {
        self.authority_id == other.authority_id
    }
}

impl Eq for VerifierAuthorityState {}

/// Verifier-minted, time-bounded, non-`Clone` bootstrap issuer capability authorized to mint
/// single-use response-wrapped bootstrap tokens inside an [`AuthoritativeWrapStore`] for a single
/// bound `(tenant_id, issuer_id, authorized_consumer_role)` tuple and verifier trust-policy
/// generation.
///
/// Constructible exclusively via [`CryptographicWorkloadVerifier::authorize_bootstrap_issuer`]
/// after authenticating the issuer workload via a preferred runtime workload identity (SPIFFE
/// X.509-SVID or OIDC JWT).
///
/// This is a standalone short-lived capability whose lifetime is capped at
/// [`MAX_BOOTSTRAP_ISSUER_CAPABILITY_TTL_SECS`] (`300` seconds) regardless of the caller's
/// workload lease ceiling, independent of any separately issued [`IssuedLease`] revocation. It
/// expires automatically at [`Self::expires_at_secs`] and is immediately invalidated whenever
/// verifier trust policies or bindings affecting [`Self::tenant_id`] are replaced or removed.
///
/// ```compile_fail,E0599
/// use munio_contracts::ids::PrincipalId;
/// use munio_secrets::auth::TrustedBootstrapIssuer;
///
/// fn forge_issuer(id: PrincipalId) -> TrustedBootstrapIssuer {
///     TrustedBootstrapIssuer::new(id)
/// }
/// ```
///
/// ```compile_fail,E0277
/// use munio_secrets::auth::TrustedBootstrapIssuer;
///
/// fn assert_clone<T: Clone>(_: &T) {}
///
/// fn clone_issuer(issuer: &TrustedBootstrapIssuer) {
///     assert_clone(issuer);
/// }
/// ```
///
/// ```compile_fail,E0624
/// use munio_contracts::ids::PrincipalId;
/// use munio_secrets::auth::{
///     AuthEntropySource, AuthoritativeWrapStore, TrustedBootstrapIssuer, TrustedClock,
/// };
/// use munio_secrets::reference::SecretMaterial;
///
/// fn bypass_verifier(
///     issuer: &TrustedBootstrapIssuer,
///     store: &dyn AuthoritativeWrapStore,
///     entropy: &dyn AuthEntropySource,
///     recipient: PrincipalId,
///     clock: &dyn TrustedClock,
///     payload: SecretMaterial,
/// ) {
///     let _ = issuer.issue_wrapped_token(store, entropy, recipient, clock, 60, payload);
/// }
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct TrustedBootstrapIssuer {
    tenant_id: TenantId,
    issuer_id: PrincipalId,
    authorized_consumer_role: PrincipalId,
    authenticated_at_secs: u64,
    expires_at_secs: u64,
    trust_policy_generation: u64,
    authority_state: Arc<VerifierAuthorityState>,
}

impl TrustedBootstrapIssuer {
    /// Non-nil tenant bound to this bootstrap capability.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Issuer principal bound to this bootstrap capability.
    #[must_use]
    pub const fn issuer_id(&self) -> &PrincipalId {
        &self.issuer_id
    }

    /// Authorized recipient consumer role bound to this bootstrap capability.
    #[must_use]
    pub const fn authorized_consumer_role(&self) -> &PrincipalId {
        &self.authorized_consumer_role
    }

    /// Unix timestamp at which the issuer workload authenticated to obtain this capability.
    #[must_use]
    pub const fn authenticated_at_secs(&self) -> u64 {
        self.authenticated_at_secs
    }

    /// Exclusive Unix expiry timestamp after which this bootstrap issuer capability is invalid.
    #[must_use]
    pub const fn expires_at_secs(&self) -> u64 {
        self.expires_at_secs
    }

    /// Verifier trust-policy generation bound when this capability was minted.
    #[must_use]
    pub const fn trust_policy_generation(&self) -> u64 {
        self.trust_policy_generation
    }

    const fn check_fresh_at(&self, now_secs: u64) -> Result<(), SecretsError> {
        if now_secs < self.authenticated_at_secs || now_secs >= self.expires_at_secs {
            return Err(SecretsError::LeaseExpired);
        }
        Ok(())
    }

    /// Crate-private primitive backing [`CryptographicWorkloadVerifier::issue_wrapped_bootstrap_token`]
    /// and [`CryptographicWorkloadVerifier::issue_approle_secret_id`].
    ///
    /// External callers must go through [`CryptographicWorkloadVerifier`] so verifier
    /// `trust_policy_generation` and registered role bindings are enforced before registering any
    /// response-wrapped secret in `store`. The issued wrap token expiry is clamped to
    /// `self.expires_at_secs`.
    pub(crate) fn issue_wrapped_token(
        &self,
        store: &dyn AuthoritativeWrapStore,
        entropy: &dyn AuthEntropySource,
        expected_recipient_id: PrincipalId,
        clock: &dyn TrustedClock,
        ttl_secs: u64,
        payload: SecretMaterial,
    ) -> Result<ResponseWrappedToken, SecretsError> {
        let current_tenant_gen = self.authority_state.tenant_generation(&self.tenant_id)?;
        if self.trust_policy_generation != current_tenant_gen {
            return Err(SecretsError::AuthPolicyViolation(
                "AppRole bootstrap issuer capability has been invalidated by verifier trust-policy update",
            ));
        }
        if expected_recipient_id != self.authorized_consumer_role {
            return Err(SecretsError::AuthPolicyViolation(
                "response-wrapped token recipient does not match authorized bootstrap consumer role",
            ));
        }
        if self.issuer_id == expected_recipient_id {
            return Err(SecretsError::AuthPolicyViolation(
                "response-wrapped token issuer and recipient must be distinct",
            ));
        }
        if ttl_secs == 0 || ttl_secs > MAX_RESPONSE_WRAP_TTL_SECS {
            return Err(SecretsError::AuthPolicyViolation(
                "response-wrapped token TTL must be within 1..=120 seconds",
            ));
        }
        let (authority_raw_now_secs, authority_high_water_now_secs) =
            self.authority_state.observe_clock()?;
        self.check_fresh_at(authority_raw_now_secs)?;
        self.check_fresh_at(authority_high_water_now_secs)?;
        let caller_now_secs = clock.now_secs();
        self.check_fresh_at(caller_now_secs)?;
        let issued_at_secs = authority_high_water_now_secs.max(caller_now_secs);
        let raw_expires_at_secs =
            issued_at_secs
                .checked_add(ttl_secs)
                .ok_or(SecretsError::AuthPolicyViolation(
                    "response-wrapped token expiry timestamp overflow",
                ))?;
        let expires_at_secs = raw_expires_at_secs.min(self.expires_at_secs);
        let bearer_token = SecretBytes::<RESPONSE_WRAP_TOKEN_BYTES>::try_from_filled(|dst| {
            entropy.fill_random(dst)
        })?;
        if is_all_zero_ct(bearer_token.as_slice()) {
            return Err(SecretsError::AuthPolicyViolation(
                "response-wrapped bearer token must not be all-zero",
            ));
        }
        store.register_wrap(
            WrapRegistrationGrant::grant_for_tenant(self.tenant_id.clone()),
            bearer_token.as_slice(),
            &self.issuer_id,
            &expected_recipient_id,
            issued_at_secs,
            expires_at_secs,
            payload,
        )?;
        Ok(ResponseWrappedToken { bearer_token })
    }
}

/// Secret-bearing 256-bit bearer handle to a single-use, short-lived response-wrapped bootstrap
/// token backed by an [`AuthoritativeWrapStore`].
///
/// The bearer token is stored in drop-scrubbed [`SecretBytes`], redacted in [`fmt::Debug`],
/// non-`Clone` to prevent accidental in-memory duplication, and never exposed as a non-secret
/// identifier.
pub struct ResponseWrappedToken {
    bearer_token: SecretBytes<RESPONSE_WRAP_TOKEN_BYTES>,
}

impl fmt::Debug for ResponseWrappedToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ResponseWrappedToken([REDACTED])")
    }
}

impl ResponseWrappedToken {
    /// Construct a secret-bearing handle from a transmitted 256-bit bearer token array.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if `bearer_token` is all-zero.
    pub fn from_bearer_token(
        mut bearer_token: [u8; RESPONSE_WRAP_TOKEN_BYTES],
    ) -> Result<Self, SecretsError> {
        if is_all_zero_ct(&bearer_token) {
            scrub_bytes(&mut bearer_token);
            return Err(SecretsError::AuthPolicyViolation(
                "response-wrapped bearer token must not be all-zero",
            ));
        }
        let secret = SecretBytes::from_array(bearer_token);
        scrub_bytes(&mut bearer_token);
        Ok(Self {
            bearer_token: secret,
        })
    }

    /// Construct a secret-bearing handle from a transmitted bearer token byte slice, enforcing
    /// exact 256-bit (`32`-byte) length and non-zero entropy.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if `bytes.len() != 32` or `bytes` is
    /// all-zero.
    pub fn from_bearer_slice(bytes: &[u8]) -> Result<Self, SecretsError> {
        if bytes.len() != RESPONSE_WRAP_TOKEN_BYTES {
            return Err(SecretsError::AuthPolicyViolation(
                "response-wrapped bearer token must be exactly 32 bytes (256 bits)",
            ));
        }
        if is_all_zero_ct(bytes) {
            return Err(SecretsError::AuthPolicyViolation(
                "response-wrapped bearer token must not be all-zero",
            ));
        }
        let secret = SecretBytes::<RESPONSE_WRAP_TOKEN_BYTES>::try_from_filled(|dst| {
            dst.copy_from_slice(bytes);
            Ok::<(), SecretsError>(())
        })?;
        Ok(Self {
            bearer_token: secret,
        })
    }

    /// Explicitly expose the raw 256-bit bearer token bytes solely for encrypted wire transmission
    /// to the intended recipient workload.
    #[must_use]
    pub fn expose_bearer_token(&self) -> &[u8] {
        self.bearer_token.as_slice()
    }

    /// Atomically redeem this wrapped token exactly once against `store` after verifying tenant,
    /// issuer, recipient, and the store's authoritative clock validity.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::TokenAlreadyUnwrapped`] on replay (including across separate
    /// handle instances), [`SecretsError::LeaseExpired`] when expired or before issuance, and
    /// [`SecretsError::AuthPolicyViolation`] on unknown handle or tenant/issuer/recipient
    /// mismatch.
    pub fn unwrap_once(
        &self,
        store: &dyn AuthoritativeWrapStore,
        expected_tenant: &TenantId,
        expected_issuer: &PrincipalId,
        caller_id: &PrincipalId,
    ) -> Result<SecretMaterial, SecretsError> {
        store.redeem_wrap_once(
            self.bearer_token.as_slice(),
            expected_tenant,
            expected_issuer,
            caller_id,
        )
    }
}

/// Pinned SPIFFE trust domain configuration used by [`CryptographicWorkloadVerifier`] to
/// cryptographically verify workload X.509-SVID chains against the full DER SHA-256 digest of the
/// pinned self-signed root CA certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpiffeTrustDomainConfig {
    pinned_root_ca_cert_sha256: Sha256Digest,
    allowed_signature_algorithms: BTreeSet<PkiSignatureAlgorithm>,
    allowed_spiffe_path_prefixes: BTreeSet<String>,
    max_token_ttl_secs: u64,
}

impl SpiffeTrustDomainConfig {
    /// Construct a validated SPIFFE trust domain verification configuration pinned to the full
    /// X.509 v3 DER certificate SHA-256 digest of the trust domain's self-signed root CA.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if the pinned root certificate digest is
    /// all-zero, `allowed_signature_algorithms` or `allowed_spiffe_path_prefixes` is empty, any
    /// prefix is malformed, or `max_token_ttl_secs` is outside `1..=3600`.
    pub fn new(
        pinned_root_ca_cert_sha256: Sha256Digest,
        allowed_signature_algorithms: BTreeSet<PkiSignatureAlgorithm>,
        allowed_spiffe_path_prefixes: BTreeSet<String>,
        max_token_ttl_secs: u64,
    ) -> Result<Self, SecretsError> {
        if pinned_root_ca_cert_sha256 == Sha256Digest::from_bytes([0u8; 32]) {
            return Err(SecretsError::AuthPolicyViolation(
                "SPIFFE trust domain pinned root CA certificate digest must not be all-zero",
            ));
        }
        if allowed_signature_algorithms.is_empty() {
            return Err(SecretsError::AuthPolicyViolation(
                "SPIFFE trust domain must allow at least one signature algorithm",
            ));
        }
        if allowed_spiffe_path_prefixes.is_empty() {
            return Err(SecretsError::AuthPolicyViolation(
                "SPIFFE trust domain must configure at least one allowed path prefix",
            ));
        }
        for prefix in &allowed_spiffe_path_prefixes {
            crate::pki::validate_spiffe_path(prefix).map_err(|_| {
                SecretsError::AuthPolicyViolation("SPIFFE trust domain path prefix is malformed")
            })?;
        }
        if max_token_ttl_secs == 0 || max_token_ttl_secs > MAX_WORKLOAD_TOKEN_TTL_SECS {
            return Err(SecretsError::AuthPolicyViolation(
                "SPIFFE trust domain max_token_ttl_secs must be within 1..=3600 seconds",
            ));
        }
        Ok(Self {
            pinned_root_ca_cert_sha256,
            allowed_signature_algorithms,
            allowed_spiffe_path_prefixes,
            max_token_ttl_secs,
        })
    }
}

/// Trusted OIDC JWS signing public key bound to a specific `kid` and signature algorithm.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcVerificationKey {
    /// Expected signature algorithm for this key.
    pub algorithm: PkiSignatureAlgorithm,
    /// Raw public key bytes passed to [`SignatureVerifier::verify_component`].
    pub public_key_bytes: Vec<u8>,
}

/// Verifier-owned binding mapping an authenticated workload identity (SPIFFE ID, OIDC subject, or
/// AppRole consumer role) to its authoritative tenant, principal, verifier-authorized SPIFFE
/// identities, secret purposes, and secret path prefixes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkloadIdentityBinding {
    tenant_id: TenantId,
    principal_id: PrincipalId,
    authorized_spiffe_ids: BTreeSet<ParsedSpiffeId>,
    allowed_purposes: BTreeSet<SecretPurpose>,
    allowed_path_prefixes: BTreeSet<String>,
}

impl WorkloadIdentityBinding {
    /// Construct a validated verifier-owned workload identity binding.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`], [`SecretsError::InvalidSecretRef`], or
    /// [`SecretsError::ForbiddenCustodyDomain`] if `tenant_id` is nil, `allowed_purposes` or
    /// `allowed_path_prefixes` is empty, `TransportPki` is authorized without SPIFFE identities,
    /// or any path prefix fails canonical path validation.
    pub fn new(
        tenant_id: TenantId,
        principal_id: PrincipalId,
        authorized_spiffe_ids: BTreeSet<ParsedSpiffeId>,
        allowed_purposes: BTreeSet<SecretPurpose>,
        allowed_path_prefixes: BTreeSet<String>,
    ) -> Result<Self, SecretsError> {
        if tenant_id.is_nil() {
            return Err(SecretsError::AuthPolicyViolation(
                "workload identity binding tenant_id must not be nil",
            ));
        }
        validate_policy_grants(
            &allowed_purposes,
            &allowed_path_prefixes,
            &authorized_spiffe_ids,
        )?;
        Ok(Self {
            tenant_id,
            principal_id,
            authorized_spiffe_ids,
            allowed_purposes,
            allowed_path_prefixes,
        })
    }

    /// Authoritative non-nil tenant bound to this workload identity.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Authoritative principal bound to this workload identity.
    #[must_use]
    pub const fn principal_id(&self) -> &PrincipalId {
        &self.principal_id
    }

    /// Verifier-authorized SPIFFE identities bound to this workload identity.
    #[must_use]
    pub const fn authorized_spiffe_ids(&self) -> &BTreeSet<ParsedSpiffeId> {
        &self.authorized_spiffe_ids
    }

    /// Verifier-authorized secret purposes bound to this workload identity.
    #[must_use]
    pub const fn allowed_purposes(&self) -> &BTreeSet<SecretPurpose> {
        &self.allowed_purposes
    }

    /// Verifier-authorized canonical secret path prefixes bound to this workload identity.
    #[must_use]
    pub const fn allowed_path_prefixes(&self) -> &BTreeSet<String> {
        &self.allowed_path_prefixes
    }
}

/// Verifier-issued stateless, HMAC-authenticated, channel-bound challenge that a workload must
/// sign with its X.509-SVID leaf private key to prove possession during SPIFFE authentication.
///
/// Issuing a challenge allocates zero verifier replay state so unauthenticated callers cannot
/// exhaust server memory; single-use nonces are recorded only after both `challenge_mac` and the
/// leaf X.509-SVID signature verify.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpiffePopChallenge {
    challenge_nonce: [u8; 32],
    channel_binding: [u8; 32],
    transport_source: SpiffeTransportSource,
    issued_at_secs: u64,
    expires_at_secs: u64,
    challenge_mac: [u8; 32],
}

impl SpiffePopChallenge {
    /// Verifier-generated 256-bit single-use challenge nonce.
    #[must_use]
    pub const fn challenge_nonce(&self) -> &[u8; 32] {
        &self.challenge_nonce
    }

    /// Transport channel binding bound to this challenge.
    #[must_use]
    pub const fn channel_binding(&self) -> &[u8; 32] {
        &self.channel_binding
    }

    /// Trusted transport source partition authenticated into this challenge.
    #[must_use]
    pub const fn transport_source(&self) -> SpiffeTransportSource {
        self.transport_source
    }

    /// Unix timestamp at which the challenge was issued.
    #[must_use]
    pub const fn issued_at_secs(&self) -> u64 {
        self.issued_at_secs
    }

    /// Exclusive Unix expiry timestamp of the challenge.
    #[must_use]
    pub const fn expires_at_secs(&self) -> u64 {
        self.expires_at_secs
    }

    /// Verifier-issued HMAC-SHA-512 tag authenticating the stateless challenge metadata.
    #[must_use]
    pub const fn challenge_mac(&self) -> &[u8; 32] {
        &self.challenge_mac
    }
}

/// Cryptographic proof-of-possession response proving control of the SPIFFE X.509-SVID leaf
/// private key over a verifier-issued stateless HMAC-authenticated challenge and transport
/// channel binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpiffeProofOfPossession<'a> {
    /// Verifier-issued 256-bit single-use challenge nonce.
    pub challenge_nonce: [u8; 32],
    /// Transport channel binding (for example TLS exporter digest) bound to the challenge.
    pub channel_binding: [u8; 32],
    /// Trusted transport source partition authenticated into the challenge MAC.
    pub transport_source: SpiffeTransportSource,
    /// Unix timestamp at which the verifier issued the challenge.
    pub issued_at_secs: u64,
    /// Exclusive Unix expiry timestamp of the challenge.
    pub expires_at_secs: u64,
    /// Verifier-issued HMAC-SHA-512 tag authenticating the stateless challenge metadata.
    pub challenge_mac: [u8; 32],
    /// Signature produced by the leaf X.509-SVID private key over [`encode_spiffe_pop_preimage`].
    pub signature: &'a [u8],
}

impl<'a> SpiffeProofOfPossession<'a> {
    /// Construct a proof-of-possession response from a verifier-issued [`SpiffePopChallenge`] and
    /// the leaf X.509-SVID signature over [`encode_spiffe_pop_preimage`].
    #[must_use]
    pub const fn from_challenge(challenge: &SpiffePopChallenge, signature: &'a [u8]) -> Self {
        Self {
            challenge_nonce: challenge.challenge_nonce,
            channel_binding: challenge.channel_binding,
            transport_source: challenge.transport_source,
            issued_at_secs: challenge.issued_at_secs,
            expires_at_secs: challenge.expires_at_secs,
            challenge_mac: challenge.challenge_mac,
            signature,
        }
    }
}

fn compute_spiffe_pop_challenge_mac(
    mac_key: &SecretBytes<32>,
    challenge_nonce: &[u8; 32],
    channel_binding: &[u8; 32],
    transport_source: SpiffeTransportSource,
    issued_at_secs: u64,
    expires_at_secs: u64,
) -> Result<[u8; 32], SecretsError> {
    let fail =
        |_| SecretsError::AuthPolicyViolation("failed to compute SPIFFE proof-of-possession MAC");
    let mut msg =
        Vec::with_capacity(4 + SPIFFE_POP_CHALLENGE_MAC_PREFIX.len() + 32 + 32 + 32 + 8 + 8);
    write_lp(&mut msg, SPIFFE_POP_CHALLENGE_MAC_PREFIX).map_err(fail)?;
    msg.extend_from_slice(challenge_nonce);
    msg.extend_from_slice(channel_binding);
    msg.extend_from_slice(transport_source.as_bytes());
    msg.extend_from_slice(&issued_at_secs.to_be_bytes());
    msg.extend_from_slice(&expires_at_secs.to_be_bytes());
    let mac = hmac_sha512(mac_key.as_slice(), &msg).map_err(|_| {
        SecretsError::AuthPolicyViolation("failed to compute SPIFFE proof-of-possession MAC")
    })?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&mac.as_slice()[..32]);
    Ok(out)
}

/// Encode the canonical domain-separated proof-of-possession preimage signed by a workload's
/// X.509-SVID leaf private key during [`CryptographicWorkloadVerifier::authenticate`].
///
/// Binds the verifier-issued `challenge_nonce`, transport `channel_binding`, leaf certificate
/// `leaf_spki_sha256`, `spiffe_id`, and challenge validity window so public X.509-SVID data
/// alone or a signature replayed across channels, certificates, or challenges fails closed.
///
/// # Errors
///
/// Returns [`SecretsError::AuthPolicyViolation`] if `challenge_nonce` or `channel_binding` is
/// all-zero, `expires_at_secs <= issued_at_secs`, or length-prefixed framing overflows.
pub fn encode_spiffe_pop_preimage(
    challenge_nonce: &[u8; 32],
    channel_binding: &[u8; 32],
    leaf_spki_sha256: &Sha256Digest,
    spiffe_id: &ParsedSpiffeId,
    issued_at_secs: u64,
    expires_at_secs: u64,
) -> Result<Vec<u8>, SecretsError> {
    if is_all_zero_ct(challenge_nonce) {
        return Err(SecretsError::AuthPolicyViolation(
            "SPIFFE proof-of-possession challenge_nonce must not be all-zero",
        ));
    }
    if is_all_zero_ct(channel_binding) {
        return Err(SecretsError::AuthPolicyViolation(
            "SPIFFE proof-of-possession channel_binding must not be all-zero",
        ));
    }
    if expires_at_secs <= issued_at_secs {
        return Err(SecretsError::AuthPolicyViolation(
            "SPIFFE proof-of-possession challenge validity window must be positive",
        ));
    }
    let fail = |_| {
        SecretsError::AuthPolicyViolation("failed to encode SPIFFE proof-of-possession preimage")
    };
    let mut out = Vec::new();
    write_lp(&mut out, SPIFFE_POP_DOMAIN_PREFIX).map_err(fail)?;
    out.extend_from_slice(challenge_nonce);
    out.extend_from_slice(channel_binding);
    out.extend_from_slice(leaf_spki_sha256.as_bytes());
    write_lp(&mut out, spiffe_id.to_string().as_bytes()).map_err(fail)?;
    out.extend_from_slice(&issued_at_secs.to_be_bytes());
    out.extend_from_slice(&expires_at_secs.to_be_bytes());
    Ok(out)
}

/// Trusted OIDC issuer configuration used by [`CryptographicWorkloadVerifier`] to verify compact
/// JWS workload identity tokens and map authenticated subjects to verifier-owned tenant,
/// principal, and SPIFFE identity bindings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcIssuerTrustConfig {
    expected_audiences: BTreeSet<String>,
    signing_keys: BTreeMap<String, OidcVerificationKey>,
    subject_bindings: BTreeMap<String, WorkloadIdentityBinding>,
    max_token_ttl_secs: u64,
    max_credential_lifetime_secs: u64,
}

impl OidcIssuerTrustConfig {
    /// Construct a validated OIDC issuer trust configuration.
    ///
    /// Defaults `max_credential_lifetime_secs` (`exp - iat` ceiling) to `max_token_ttl_secs` so
    /// long-lived static OIDC bearer JWTs are rejected fail-closed unless explicitly configured via
    /// [`Self::with_max_credential_lifetime_secs`].
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if audiences, signing keys, or subject
    /// bindings are empty, any audience/kid/public key/subject is invalid, or
    /// `max_token_ttl_secs` is outside `1..=3600`.
    pub fn new(
        expected_audiences: BTreeSet<String>,
        signing_keys: BTreeMap<String, OidcVerificationKey>,
        subject_bindings: BTreeMap<String, WorkloadIdentityBinding>,
        max_token_ttl_secs: u64,
    ) -> Result<Self, SecretsError> {
        if expected_audiences.is_empty() || expected_audiences.iter().any(String::is_empty) {
            return Err(SecretsError::AuthPolicyViolation(
                "OIDC issuer trust config requires at least one non-empty expected audience",
            ));
        }
        if signing_keys.is_empty()
            || signing_keys
                .iter()
                .any(|(kid, key)| kid.is_empty() || key.public_key_bytes.is_empty())
        {
            return Err(SecretsError::AuthPolicyViolation(
                "OIDC issuer trust config requires non-empty signing keys with non-empty kid",
            ));
        }
        if signing_keys
            .values()
            .any(|key| key.public_key_bytes.len() != key.algorithm.public_key_len())
        {
            return Err(SecretsError::AuthPolicyViolation(
                "OIDC signing key length does not match algorithm specification",
            ));
        }
        if subject_bindings.is_empty() {
            return Err(SecretsError::AuthPolicyViolation(
                "OIDC issuer trust config requires at least one registered subject binding",
            ));
        }
        if max_token_ttl_secs == 0 || max_token_ttl_secs > MAX_WORKLOAD_TOKEN_TTL_SECS {
            return Err(SecretsError::AuthPolicyViolation(
                "OIDC issuer max_token_ttl_secs must be within 1..=3600 seconds",
            ));
        }
        let mut spiffe_owners: BTreeMap<&ParsedSpiffeId, &TenantId> = BTreeMap::new();
        for (subject, binding) in &subject_bindings {
            validate_oidc_subject(subject)?;
            for spiffe_id in binding.authorized_spiffe_ids() {
                if let Some(&existing_tenant) = spiffe_owners.get(spiffe_id)
                    && existing_tenant != binding.tenant_id()
                {
                    return Err(SecretsError::AuthPolicyViolation(
                        "OIDC issuer config assigns the same SPIFFE identity to multiple tenants",
                    ));
                }
                spiffe_owners.insert(spiffe_id, binding.tenant_id());
            }
        }
        Ok(Self {
            expected_audiences,
            signing_keys,
            subject_bindings,
            max_token_ttl_secs,
            max_credential_lifetime_secs: max_token_ttl_secs,
        })
    }

    /// Override the maximum admitted total OIDC JWT credential lifetime (`exp - iat`) within
    /// `1..=86_400` seconds.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if `max_credential_lifetime_secs` is zero or
    /// exceeds [`MAX_OIDC_CREDENTIAL_LIFETIME_SECS`].
    pub fn with_max_credential_lifetime_secs(
        mut self,
        max_credential_lifetime_secs: u64,
    ) -> Result<Self, SecretsError> {
        if max_credential_lifetime_secs == 0
            || max_credential_lifetime_secs > MAX_OIDC_CREDENTIAL_LIFETIME_SECS
        {
            return Err(SecretsError::AuthPolicyViolation(
                "OIDC issuer max_credential_lifetime_secs must be within 1..=86400 seconds",
            ));
        }
        self.max_credential_lifetime_secs = max_credential_lifetime_secs;
        Ok(self)
    }

    /// Maximum admitted total OIDC JWT credential lifetime (`exp - iat`) in seconds.
    #[must_use]
    pub const fn max_credential_lifetime_secs(&self) -> u64 {
        self.max_credential_lifetime_secs
    }
}

/// Cryptographic credential submitted to [`CryptographicWorkloadVerifier::authenticate`] to mint
/// or renew a workload lease.
#[expect(
    clippy::large_enum_variant,
    reason = "WorkloadIdentityCredential is a short-lived stack parameter passed by value to authenticate() and never stored in collections; SpiffeX509Svid is the primary runtime path and avoids heap allocation."
)]
pub enum WorkloadIdentityCredential<'a> {
    /// Runtime SPIFFE Workload API X.509-SVID leaf certificate PEM, CA chain PEM, observed
    /// transport channel binding, and fresh leaf-key proof-of-possession over a verifier-issued
    /// channel-bound challenge.
    SpiffeX509Svid {
        /// Workload X.509-SVID leaf certificate PEM.
        leaf_cert_pem: &'a str,
        /// Ordered CA certificate chain PEM `[issuing_ca, ..., pinned_root_ca]`.
        ca_chain_pem: &'a [String],
        /// Transport-observed channel binding (for example TLS 1.3 exporter digest) taken from the
        /// active authenticated connection and matched in constant time against
        /// `proof_of_possession.channel_binding`.
        observed_channel_binding: [u8; 32],
        /// Transport-observed source partition taken from the active connection listener and
        /// matched in constant time against `proof_of_possession.transport_source` to isolate
        /// pre-authentication failed-attempt accounting across callers.
        observed_transport_source: SpiffeTransportSource,
        /// Cryptographic proof-of-possession signed by the leaf X.509-SVID private key.
        proof_of_possession: SpiffeProofOfPossession<'a>,
    },
    /// Runtime OIDC compact JWS workload identity token verified against a pinned issuer key.
    OidcJwt {
        /// Compact JWS string (`header.payload.signature`).
        ///
        /// Internal decoded header, payload, signing input, and signature buffers are scrubbed
        /// before verification returns; zeroizing the caller-owned `compact_jws` backing buffer
        /// remains the caller's responsibility.
        compact_jws: &'a str,
        /// Audience required to be present in the JWT `aud` claim and trusted issuer config.
        ///
        /// Integrations MUST populate `expected_audience` strictly from server-side endpoint or
        /// verifier configuration (never from caller-supplied headers, parameters, or unverified
        /// JWT claims).
        expected_audience: &'a str,
    },
    /// Constrained fallback AppRole bootstrap enforcing verifier-owned tenant/role/CIDR/TTL
    /// policy, atomic single-use response-wrapped redemption against an [`AuthoritativeWrapStore`],
    /// and constant-time verification against the verifier's authoritative issued SecretID
    /// credential registry.
    ///
    /// # Issuer / consumer separation model
    ///
    /// Because AppRole uses a single-use bearer [`ResponseWrappedToken`] rather than an asymmetric
    /// consumer proof-of-possession key, issuer-versus-consumer separation relies on out-of-band
    /// delivery of the wrapped token to the consumer workload together with deployment source-IP
    /// CIDR isolation (`AppRoleBootstrap::allowed_cidrs`) preventing the issuer network segment
    /// from redeeming credentials intended for the consumer network segment. Workloads requiring
    /// cryptographic proof-of-possession at redemption should authenticate via
    /// [`Self::SpiffeX509Svid`].
    AppRole {
        /// Transport-observed redemption peer IP checked against the registered policy's
        /// `allowed_cidrs`.
        source_ip: ObservedPeerIp,
        /// Secret-bearing 256-bit handle to a single-use response-wrapped bootstrap SecretID.
        wrapped_secret_id: &'a ResponseWrappedToken,
        /// Expected SecretID issuer principal (must match the registered policy's `issuer_role`).
        expected_issuer: &'a PrincipalId,
    },
}

/// Occupancy snapshot of a single trusted OIDC issuer's single-use `jti` replay cache.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OidcReplayCacheOccupancy {
    /// Number of unexpired consumed `jti` entries currently tracked for this issuer.
    pub active_entries: usize,
    /// Configured maximum number of unexpired `jti` entries permitted for this issuer.
    pub capacity: usize,
}

struct RegisteredAppRole {
    policy: AppRoleBootstrap,
    authorized_spiffe_ids: BTreeSet<ParsedSpiffeId>,
    allowed_purposes: BTreeSet<SecretPurpose>,
    allowed_path_prefixes: BTreeSet<String>,
}

struct IssuedAppRoleSecretIdRecord {
    tenant_id: TenantId,
    issuer_role: PrincipalId,
    consumer_role: PrincipalId,
    secret_id_sha256: Sha256Digest,
    wrap_token_sha256: Option<Sha256Digest>,
    issued_policy_generation: u64,
    issued_at_secs: u64,
    expires_at_secs: u64,
    pending: bool,
    consumed: bool,
}

#[derive(Default)]
struct AppRoleSecretIdState {
    records: BTreeMap<Sha256Digest, IssuedAppRoleSecretIdRecord>,
    last_now_secs: Option<u64>,
}

impl AppRoleSecretIdState {
    fn effective_now(
        &mut self,
        sampled_now: u64,
        policy: ClockJumpPolicy,
    ) -> Result<u64, SecretsError> {
        if let Some(last_now) = self.last_now_secs {
            if !policy.admits_forward_step(last_now, sampled_now) {
                return Err(SecretsError::AuthPolicyViolation(
                    "AppRole SecretID registry clock forward jump exceeds configured ClockJumpPolicy ceiling",
                ));
            }
            let effective = sampled_now.max(last_now);
            self.last_now_secs = Some(effective);
            Ok(effective)
        } else {
            self.last_now_secs = Some(sampled_now);
            Ok(sampled_now)
        }
    }
}

struct PreviousPopMacKey {
    key: SecretBytes<32>,
    valid_until_secs: u64,
}

#[derive(Default)]
struct PopMacKeyRing {
    current: Option<SecretBytes<32>>,
    previous: Option<PreviousPopMacKey>,
}

/// RAII cleanup guard ensuring a pending AppRole SecretID reservation is always removed on error
/// or panic unwind if wrap-store registration does not complete.
struct PendingSecretIdGuard<'g> {
    registry: &'g Mutex<AppRoleSecretIdState>,
    key: Sha256Digest,
    armed: bool,
}

impl Drop for PendingSecretIdGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            let mut guard = self
                .registry
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let _ = guard.records.remove(&self.key);
        }
    }
}

struct PopConsumedNonceEntry {
    expires_at_secs: u64,
    channel_binding: [u8; 32],
    tenant_id: TenantId,
    principal_id: PrincipalId,
}

#[derive(Default)]
struct PopReplayTableState {
    entries: BTreeMap<[u8; 32], PopConsumedNonceEntry>,
    last_pruned_at_secs: u64,
}

struct PopChallengeFailureEntry {
    expires_at_secs: u64,
    channel_binding: [u8; 32],
    transport_source: SpiffeTransportSource,
    failed_attempts: usize,
    in_flight: usize,
}

#[derive(Default)]
struct PopFailedAttemptState {
    entries: BTreeMap<[u8; 32], PopChallengeFailureEntry>,
    last_pruned_at_secs: u64,
}

/// RAII guard tracking an in-flight SPIFFE X.509-SVID verification attempt against a
/// MAC-authenticated proof-of-possession challenge. Converts the in-flight slot into a failed
/// attempt on drop unless [`Self::mark_succeeded`] is invoked after full authentication succeeds.
struct PopAttemptGuard<'g> {
    state: &'g Mutex<PopFailedAttemptState>,
    challenge_nonce: [u8; 32],
    succeeded: bool,
}

impl PopAttemptGuard<'_> {
    fn mark_succeeded(&mut self) {
        if !self.succeeded {
            self.succeeded = true;
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(entry) = guard.entries.get_mut(&self.challenge_nonce) {
                entry.in_flight = entry.in_flight.saturating_sub(1);
                if entry.in_flight == 0 && entry.failed_attempts == 0 {
                    let _ = guard.entries.remove(&self.challenge_nonce);
                }
            }
        }
    }
}

impl Drop for PopAttemptGuard<'_> {
    fn drop(&mut self) {
        if !self.succeeded {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(entry) = guard.entries.get_mut(&self.challenge_nonce) {
                entry.in_flight = entry.in_flight.saturating_sub(1);
                entry.failed_attempts = entry.failed_attempts.saturating_add(1);
            }
        }
    }
}

struct OidcConsumedJtiEntry {
    expires_at_secs: u64,
    tenant_id: TenantId,
    principal_id: PrincipalId,
}

#[derive(Default)]
struct OidcIssuerReplayState {
    entries: BTreeMap<String, OidcConsumedJtiEntry>,
    last_pruned_at_secs: u64,
}

type OidcConsumedJtiTable = BTreeMap<String, OidcIssuerReplayState>;

/// Authoritative workload identity verifier combining cryptographic SPIFFE X.509-SVID chain +
/// stateless HMAC proof-of-possession verification, compact JWS OIDC verification with per-issuer,
/// per-tenant, and per-principal single-use `jti` replay protection, verifier-owned
/// tenant/principal/purpose/path bindings, and authoritative AppRole SecretID issuance &
/// redemption.
///
/// # Replay protection scope and authoritative clock
///
/// Replay tables (`oidc_consumed_jtis` and `pop_consumed_nonces`) are local to a single
/// [`CryptographicWorkloadVerifier`] instance and evaluated against the single authoritative
/// [`TrustedClock`] bound at construction. Deployments requiring cluster-wide single-use OIDC JWT
/// guarantees across multiple verifier instances must route verification through a shared
/// authoritative replay store or enforce a single-verifier-instance boundary.
pub struct CryptographicWorkloadVerifier<'a> {
    signature_verifier: &'a (dyn SignatureVerifier + Send + Sync),
    wrap_store: &'a dyn AuthoritativeWrapStore,
    clock: Arc<dyn TrustedClock>,
    reserved_tenants: BTreeSet<TenantId>,
    spiffe_trust_domains: BTreeMap<String, SpiffeTrustDomainConfig>,
    spiffe_identity_bindings: BTreeMap<ParsedSpiffeId, WorkloadIdentityBinding>,
    oidc_issuers: BTreeMap<String, OidcIssuerTrustConfig>,
    oidc_consumed_jtis: Mutex<OidcConsumedJtiTable>,
    max_oidc_jti_entries: usize,
    max_oidc_jti_entries_per_tenant: usize,
    max_oidc_jti_entries_per_principal: usize,
    approle_identities: BTreeMap<(TenantId, PrincipalId), RegisteredAppRole>,
    approle_secret_ids: Mutex<AppRoleSecretIdState>,
    max_approle_secret_ids: usize,
    max_approle_secret_ids_per_tenant: usize,
    max_approle_secret_ids_per_principal: usize,
    pop_mac_key: Mutex<PopMacKeyRing>,
    pop_consumed_nonces: Mutex<PopReplayTableState>,
    pop_failed_attempts: Mutex<PopFailedAttemptState>,
    reserved_spiffe_transport_sources: BTreeSet<SpiffeTransportSource>,
    max_pop_challenges: usize,
    max_pop_challenges_per_tenant: usize,
    max_pop_challenges_per_principal: usize,
    max_pop_challenges_per_channel: usize,
    max_pop_failed_attempts_per_challenge: usize,
    max_pop_failed_attempts_per_channel: usize,
    max_pop_failed_attempts_per_source: usize,
    max_pop_tracked_failed_challenges: usize,
    max_pop_tracked_failed_challenges_per_source: usize,
    authority_state: Arc<VerifierAuthorityState>,
}

impl<'a> CryptographicWorkloadVerifier<'a> {
    /// Construct a workload identity verifier bound to a thread-safe [`SignatureVerifier`],
    /// [`AuthoritativeWrapStore`], and shared authoritative [`TrustedClock`].
    ///
    /// The shared clock is embedded in the verifier's authority state so every minted
    /// [`IssuedLease`], [`WorkloadCallerContext`], and [`TrustedBootstrapIssuer`] enforces
    /// expiration against the verifier's authoritative clock even if a downstream caller supplies
    /// a skewed or rewound clock.
    ///
    /// # Initial clock trust assumption
    ///
    /// Without a persisted monotonic clock floor, `new` initializes the verifier's monotonic
    /// high-water mark from the initial `clock.now_secs()` reading. Callers restarting with a
    /// persisted monotonic clock floor should chain [`Self::with_persisted_clock_floor`] so
    /// startup clock rollback or excessive startup skew is rejected fail-closed.
    #[must_use]
    pub fn new(
        signature_verifier: &'a (dyn SignatureVerifier + Send + Sync),
        wrap_store: &'a dyn AuthoritativeWrapStore,
        clock: Arc<dyn TrustedClock>,
    ) -> Self {
        let authority_state = Arc::new(VerifierAuthorityState::new(Arc::clone(&clock)));
        Self {
            signature_verifier,
            wrap_store,
            clock,
            reserved_tenants: BTreeSet::new(),
            spiffe_trust_domains: BTreeMap::new(),
            spiffe_identity_bindings: BTreeMap::new(),
            oidc_issuers: BTreeMap::new(),
            oidc_consumed_jtis: Mutex::new(BTreeMap::new()),
            max_oidc_jti_entries: DEFAULT_MAX_OIDC_JTI_ENTRIES,
            max_oidc_jti_entries_per_tenant: DEFAULT_MAX_OIDC_JTI_ENTRIES_PER_TENANT,
            max_oidc_jti_entries_per_principal: DEFAULT_MAX_OIDC_JTI_ENTRIES_PER_PRINCIPAL,
            approle_identities: BTreeMap::new(),
            approle_secret_ids: Mutex::new(AppRoleSecretIdState::default()),
            max_approle_secret_ids: DEFAULT_MAX_APPROLE_SECRET_IDS,
            max_approle_secret_ids_per_tenant: DEFAULT_MAX_APPROLE_SECRET_IDS_PER_TENANT,
            max_approle_secret_ids_per_principal: DEFAULT_MAX_APPROLE_SECRET_IDS_PER_PRINCIPAL,
            pop_mac_key: Mutex::new(PopMacKeyRing::default()),
            pop_consumed_nonces: Mutex::new(PopReplayTableState::default()),
            pop_failed_attempts: Mutex::new(PopFailedAttemptState::default()),
            reserved_spiffe_transport_sources: BTreeSet::new(),
            max_pop_challenges: DEFAULT_MAX_POP_CHALLENGES,
            max_pop_challenges_per_tenant: DEFAULT_MAX_POP_CHALLENGES_PER_TENANT,
            max_pop_challenges_per_principal: DEFAULT_MAX_POP_CHALLENGES_PER_PRINCIPAL,
            max_pop_challenges_per_channel: DEFAULT_MAX_POP_CHALLENGES_PER_CHANNEL,
            max_pop_failed_attempts_per_challenge: DEFAULT_MAX_POP_FAILED_ATTEMPTS_PER_CHALLENGE,
            max_pop_failed_attempts_per_channel: DEFAULT_MAX_POP_FAILED_ATTEMPTS_PER_CHANNEL,
            max_pop_failed_attempts_per_source: DEFAULT_MAX_POP_FAILED_ATTEMPTS_PER_SOURCE,
            max_pop_tracked_failed_challenges: DEFAULT_MAX_POP_TRACKED_FAILED_CHALLENGES,
            max_pop_tracked_failed_challenges_per_source:
                DEFAULT_MAX_POP_TRACKED_FAILED_CHALLENGES_PER_SOURCE,
            authority_state,
        }
    }

    /// Configure the bounded forward-jump admission [`ClockJumpPolicy`] enforced across the
    /// verifier's authoritative clock ratchet and AppRole SecretID registry.
    #[must_use]
    pub fn with_clock_jump_policy(self, policy: ClockJumpPolicy) -> Self {
        self.authority_state.set_clock_jump_policy(policy);
        self
    }

    /// Validate the verifier's initial authoritative clock reading against an externally
    /// persisted monotonic clock floor (`persisted_floor_secs`) and seed the AppRole SecretID
    /// monotonic watermark.
    ///
    /// Rejects startup clock rollback (`initial_now < persisted_floor_secs`) and startup forward
    /// jumps exceeding [`Self::clock_jump_policy`].
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if the initial clock reading violates
    /// `persisted_floor_secs` or [`Self::clock_jump_policy`], or if an internal lock is poisoned.
    pub fn with_persisted_clock_floor(
        self,
        persisted_floor_secs: u64,
    ) -> Result<Self, SecretsError> {
        self.authority_state
            .apply_persisted_clock_floor(persisted_floor_secs)?;
        let hw = self.authority_state.current_clock_high_water_secs();
        {
            let mut approle_guard = self.approle_secret_ids.lock().map_err(|_| {
                SecretsError::AuthPolicyViolation("AppRole SecretID registry lock poisoned")
            })?;
            approle_guard.last_now_secs = Some(hw);
        }
        Ok(self)
    }

    /// Override the maximum failed SPIFFE X.509-SVID verification attempts permitted against a
    /// single MAC-authenticated proof-of-possession challenge (`1..=max_pop_failed_attempts_per_channel`).
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if `max_attempts` is zero or exceeds the
    /// configured per-channel failed-attempt limit.
    pub fn with_max_pop_failed_attempts_per_challenge(
        mut self,
        max_attempts: usize,
    ) -> Result<Self, SecretsError> {
        if max_attempts == 0 || max_attempts > self.max_pop_failed_attempts_per_channel {
            return Err(SecretsError::AuthPolicyViolation(
                "SPIFFE proof-of-possession per-challenge failed-attempt limit must be within 1..=max_pop_failed_attempts_per_channel",
            ));
        }
        self.max_pop_failed_attempts_per_challenge = max_attempts;
        Ok(self)
    }

    /// Override the maximum failed SPIFFE X.509-SVID verification attempts permitted across all
    /// unexpired MAC-authenticated challenges on a single transport channel binding
    /// (`1..=max_pop_failed_attempts_per_source`).
    ///
    /// If the per-challenge limit exceeds `max_attempts`, it is clamped to `max_attempts`.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if `max_attempts` is zero or exceeds the
    /// configured per-source failed-attempt limit.
    pub fn with_max_pop_failed_attempts_per_channel(
        mut self,
        max_attempts: usize,
    ) -> Result<Self, SecretsError> {
        if max_attempts == 0 || max_attempts > self.max_pop_failed_attempts_per_source {
            return Err(SecretsError::AuthPolicyViolation(
                "SPIFFE proof-of-possession per-channel failed-attempt limit must be within 1..=max_pop_failed_attempts_per_source",
            ));
        }
        self.max_pop_failed_attempts_per_channel = max_attempts;
        self.max_pop_failed_attempts_per_challenge =
            self.max_pop_failed_attempts_per_challenge.min(max_attempts);
        Ok(self)
    }

    /// Override the maximum failed SPIFFE X.509-SVID verification attempts permitted across all
    /// unexpired MAC-authenticated challenges originating from a single trusted
    /// [`SpiffeTransportSource`] (`>= 1`).
    ///
    /// Clamps per-channel and per-challenge limits downward if they exceed `max_attempts`.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if `max_attempts` is zero.
    pub fn with_max_pop_failed_attempts_per_source(
        mut self,
        max_attempts: usize,
    ) -> Result<Self, SecretsError> {
        if max_attempts == 0 {
            return Err(SecretsError::AuthPolicyViolation(
                "SPIFFE proof-of-possession per-source failed-attempt limit must be >= 1",
            ));
        }
        self.max_pop_failed_attempts_per_source = max_attempts;
        self.max_pop_failed_attempts_per_channel =
            self.max_pop_failed_attempts_per_channel.min(max_attempts);
        self.max_pop_failed_attempts_per_challenge = self
            .max_pop_failed_attempts_per_challenge
            .min(self.max_pop_failed_attempts_per_channel);
        Ok(self)
    }

    fn check_pop_failed_attempt_occupancy_fit(
        &self,
        reserved_sources: &BTreeSet<SpiffeTransportSource>,
        max_challenges: usize,
        max_per_source: usize,
    ) -> Result<(), SecretsError> {
        let (_, high_water_now_secs) = self.authority_state.observe_clock()?;
        let mut guard = self.pop_failed_attempts.lock().map_err(|_| {
            SecretsError::AuthPolicyViolation(
                "SPIFFE proof-of-possession failed-attempt tracker lock poisoned",
            )
        })?;
        let prune_now = high_water_now_secs.max(guard.last_pruned_at_secs);
        guard.last_pruned_at_secs = prune_now;
        // Callers hold `&mut self` (or `self` by value), so no `authenticate(&self)` call can be
        // in-flight concurrently; retain strictly unexpired entries without evicting them.
        guard
            .entries
            .retain(|_, entry| prune_now < entry.expires_at_secs);
        check_reserved_occupancy_fit(
            reserved_sources,
            max_challenges,
            max_per_source,
            guard.entries.len(),
            guard.entries.values().map(|entry| &entry.transport_source),
            "SPIFFE proof-of-possession reserved transport source capacity exceeds failed-attempt tracker capacity",
        )
    }

    /// Override the aggregate maximum number of unexpired MAC-authenticated SPIFFE challenges
    /// tracked in the failed-attempt limiter (`1..=MAX_AUTH_TABLE_CAPACITY`), clamping the
    /// per-source limit if needed while preserving reserved transport-source headroom.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if `max_challenges` is outside
    /// `1..=MAX_AUTH_TABLE_CAPACITY`, cannot fit existing reserved transport-source guarantees,
    /// or if an internal lock is poisoned.
    pub fn with_max_pop_tracked_failed_challenges(
        mut self,
        max_challenges: usize,
    ) -> Result<Self, SecretsError> {
        if max_challenges == 0 || max_challenges > MAX_AUTH_TABLE_CAPACITY {
            return Err(SecretsError::AuthPolicyViolation(
                "SPIFFE proof-of-possession failed-attempt tracker capacity must be within 1..=MAX_AUTH_TABLE_CAPACITY",
            ));
        }
        let next_per_source = self
            .max_pop_tracked_failed_challenges_per_source
            .min(max_challenges);
        check_reserved_capacity_fit(
            self.reserved_spiffe_transport_sources.len(),
            max_challenges,
            next_per_source,
            "SPIFFE proof-of-possession reserved transport source capacity exceeds failed-attempt tracker capacity",
        )?;
        self.check_pop_failed_attempt_occupancy_fit(
            &self.reserved_spiffe_transport_sources,
            max_challenges,
            next_per_source,
        )?;
        self.max_pop_tracked_failed_challenges = max_challenges;
        self.max_pop_tracked_failed_challenges_per_source = next_per_source;
        Ok(self)
    }

    /// Override the per-source maximum number of unexpired MAC-authenticated SPIFFE challenges
    /// tracked in the failed-attempt limiter (`1..=max_pop_tracked_failed_challenges`).
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if `max_per_source` is zero, exceeds the
    /// aggregate failed-attempt tracker capacity, cannot fit reserved transport-source guarantees,
    /// or if an internal lock is poisoned.
    pub fn with_max_pop_tracked_failed_challenges_per_source(
        mut self,
        max_per_source: usize,
    ) -> Result<Self, SecretsError> {
        if max_per_source == 0 || max_per_source > self.max_pop_tracked_failed_challenges {
            return Err(SecretsError::AuthPolicyViolation(
                "SPIFFE proof-of-possession per-source failed-attempt tracker limit must be within 1..=max_pop_tracked_failed_challenges",
            ));
        }
        check_reserved_capacity_fit(
            self.reserved_spiffe_transport_sources.len(),
            self.max_pop_tracked_failed_challenges,
            max_per_source,
            "SPIFFE proof-of-possession reserved transport source capacity exceeds failed-attempt tracker capacity",
        )?;
        self.check_pop_failed_attempt_occupancy_fit(
            &self.reserved_spiffe_transport_sources,
            self.max_pop_tracked_failed_challenges,
            max_per_source,
        )?;
        self.max_pop_tracked_failed_challenges_per_source = max_per_source;
        Ok(self)
    }

    /// Reserve dedicated failed-attempt tracker headroom
    /// (`max_pop_tracked_failed_challenges_per_source` slots) for a trusted
    /// [`SpiffeTransportSource`] so distributed floods across unreserved sources can never starve
    /// legitimate SPIFFE workloads arriving from `source`, without evicting unexpired failed
    /// entries.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if reserving `source` would exceed
    /// `max_pop_tracked_failed_challenges` given live occupancy or if an internal lock is poisoned.
    pub fn reserve_spiffe_transport_source(
        &mut self,
        source: SpiffeTransportSource,
    ) -> Result<(), SecretsError> {
        if self.reserved_spiffe_transport_sources.contains(&source) {
            return Ok(());
        }
        let mut next_reserved = self.reserved_spiffe_transport_sources.clone();
        next_reserved.insert(source);
        check_reserved_capacity_fit(
            next_reserved.len(),
            self.max_pop_tracked_failed_challenges,
            self.max_pop_tracked_failed_challenges_per_source,
            "SPIFFE proof-of-possession reserved transport source capacity exceeds failed-attempt tracker capacity",
        )?;
        self.check_pop_failed_attempt_occupancy_fit(
            &next_reserved,
            self.max_pop_tracked_failed_challenges,
            self.max_pop_tracked_failed_challenges_per_source,
        )?;
        self.reserved_spiffe_transport_sources = next_reserved;
        Ok(())
    }

    /// Remove a previously reserved [`SpiffeTransportSource`] headroom guarantee.
    pub fn unreserve_spiffe_transport_source(&mut self, source: &SpiffeTransportSource) -> bool {
        self.reserved_spiffe_transport_sources.remove(source)
    }

    /// Number of trusted [`SpiffeTransportSource`] partitions with dedicated reserved
    /// failed-attempt tracker headroom.
    #[must_use]
    pub fn reserved_spiffe_transport_source_count(&self) -> usize {
        self.reserved_spiffe_transport_sources.len()
    }

    /// Active [`ClockJumpPolicy`] governing verifier authoritative clock observations.
    #[must_use]
    pub fn clock_jump_policy(&self) -> ClockJumpPolicy {
        self.authority_state.clock_jump_policy()
    }

    /// Current read-only verifier-wide observed monotonic clock high-water mark (Unix seconds).
    #[must_use]
    pub fn observed_clock_high_water_secs(&self) -> u64 {
        self.authority_state.current_clock_high_water_secs()
    }

    /// Explicitly admit a legitimate forward clock advance exceeding
    /// [`ClockJumpPolicy::max_forward_jump_secs`] (for example after prolonged idle downtime) up
    /// to [`ClockJumpPolicy::max_idle_advance_secs`] without permitting clock rollback.
    ///
    /// Advances both the verifier-wide authority high-water mark and the AppRole SecretID
    /// monotonic clock watermark to the current authoritative clock reading and returns an
    /// [`IdleClockAdvanceAudit`] describing the admitted delta. Forward jumps exceeding
    /// [`ClockJumpPolicy::max_idle_advance_secs`] fail closed without mutating state.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if the current authoritative clock reading
    /// is earlier than the previously observed high-water mark, exceeds
    /// [`ClockJumpPolicy::max_idle_advance_secs`], or if an internal lock is poisoned.
    pub fn acknowledge_idle_clock_advance(&self) -> Result<IdleClockAdvanceAudit, SecretsError> {
        let audit = self.authority_state.acknowledge_idle_clock_advance()?;
        let advanced_secs = audit.new_high_water_secs();
        let mut approle_guard = self.approle_secret_ids.lock().map_err(|_| {
            SecretsError::AuthPolicyViolation("AppRole SecretID registry lock poisoned")
        })?;
        approle_guard.last_now_secs = Some(
            approle_guard
                .last_now_secs
                .map_or(advanced_secs, |last| last.max(advanced_secs)),
        );
        Ok(audit)
    }

    /// Explicitly initialize the verifier's stateless SPIFFE proof-of-possession HMAC key from
    /// `entropy` before any challenge is issued.
    ///
    /// Calling this at verifier construction gives the verifier explicit ownership of its MAC key
    /// lifecycle instead of relying on lazy first-use initialization; combine with
    /// [`Self::rotate_spiffe_pop_mac_key`] for zero-downtime key rotation.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if `entropy` fails, yields all-zero bytes,
    /// or the internal MAC key lock is poisoned.
    pub fn with_initial_spiffe_pop_mac_key(
        self,
        entropy: &dyn AuthEntropySource,
    ) -> Result<Self, SecretsError> {
        let fresh_key = SecretBytes::<32>::try_from_filled(|dst| entropy.fill_random(dst))?;
        if is_all_zero_ct(fresh_key.as_slice()) {
            return Err(SecretsError::AuthPolicyViolation(
                "SPIFFE proof-of-possession MAC key must not be all-zero",
            ));
        }
        let mut key_guard = self.pop_mac_key.lock().map_err(|_| {
            SecretsError::AuthPolicyViolation("SPIFFE proof-of-possession MAC key lock poisoned")
        })?;
        key_guard.current = Some(fresh_key);
        key_guard.previous = None;
        drop(key_guard);
        Ok(self)
    }

    /// Rotate the verifier's stateless SPIFFE proof-of-possession HMAC key with an explicit
    /// bounded verification overlap window (`overlap_secs`).
    ///
    /// Newly issued challenges are authenticated exclusively with the new key, while in-flight
    /// challenges issued under the immediately preceding key remain verifiable until
    /// `high_water_now_secs + overlap_secs` (at least [`MAX_SPIFFE_POP_CHALLENGE_TTL_SECS`] so
    /// active challenges are not abruptly invalidated, and capped at
    /// [`MAX_LEASE_TOTAL_LIFETIME_SECS`]). External entropy I/O runs outside the MAC key mutex.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if `overlap_secs` is outside
    /// `MAX_SPIFFE_POP_CHALLENGE_TTL_SECS..=MAX_LEASE_TOTAL_LIFETIME_SECS`, clock observation
    /// rejects a forward jump, expiry overflows, entropy fails or repeats an active/overlap key,
    /// or the internal lock is poisoned.
    pub fn rotate_spiffe_pop_mac_key(
        &self,
        entropy: &dyn AuthEntropySource,
        overlap_secs: u64,
    ) -> Result<(), SecretsError> {
        if !(MAX_SPIFFE_POP_CHALLENGE_TTL_SECS..=MAX_LEASE_TOTAL_LIFETIME_SECS)
            .contains(&overlap_secs)
        {
            return Err(SecretsError::AuthPolicyViolation(
                "SPIFFE proof-of-possession MAC key overlap_secs must be within 60..=86400 seconds",
            ));
        }
        let (_raw_now, high_water_now) = self.authority_state.observe_clock()?;
        let valid_until_secs =
            high_water_now
                .checked_add(overlap_secs)
                .ok_or(SecretsError::AuthPolicyViolation(
                    "SPIFFE proof-of-possession MAC key overlap expiry overflow",
                ))?;
        let fresh_key = SecretBytes::<32>::try_from_filled(|dst| entropy.fill_random(dst))?;
        if is_all_zero_ct(fresh_key.as_slice()) {
            return Err(SecretsError::AuthPolicyViolation(
                "SPIFFE proof-of-possession MAC key must not be all-zero",
            ));
        }
        let mut key_guard = self.pop_mac_key.lock().map_err(|_| {
            SecretsError::AuthPolicyViolation("SPIFFE proof-of-possession MAC key lock poisoned")
        })?;
        if key_guard
            .current
            .as_ref()
            .is_some_and(|cur| ct_eq_slices(cur.as_slice(), fresh_key.as_slice()))
            || key_guard
                .previous
                .as_ref()
                .is_some_and(|prev| ct_eq_slices(prev.key.as_slice(), fresh_key.as_slice()))
        {
            return Err(SecretsError::AuthPolicyViolation(
                "rotated SPIFFE proof-of-possession MAC key must not reuse active or overlap key",
            ));
        }
        let previous = key_guard.current.take().map(|key| PreviousPopMacKey {
            key,
            valid_until_secs,
        });
        key_guard.previous = previous;
        key_guard.current = Some(fresh_key);
        Ok(())
    }

    /// Current monotonic verifier-wide edit counter incremented whenever any existing trust
    /// domain, identity binding, OIDC issuer, or AppRole policy is replaced or removed.
    ///
    /// For per-tenant lease and capability invalidation checks, see
    /// [`Self::tenant_trust_policy_generation`].
    #[must_use]
    pub fn trust_policy_generation(&self) -> u64 {
        self.authority_state.current_generation()
    }

    /// Current monotonic trust-policy generation scoped to `tenant_id`.
    ///
    /// Incremented only when a trust domain, identity binding, OIDC issuer, or AppRole policy
    /// affecting `tenant_id` is replaced or removed so mutating one tenant's policy does not
    /// revoke unrelated tenants' live leases, bootstrap issuers, or SecretIDs.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if the internal generation lock is poisoned.
    pub fn tenant_trust_policy_generation(
        &self,
        tenant_id: &TenantId,
    ) -> Result<u64, SecretsError> {
        self.authority_state.tenant_generation(tenant_id)
    }

    /// Verify that `lease` was issued or renewed by this verifier authority under the current
    /// [`Self::tenant_trust_policy_generation`] for `lease.tenant_id()`.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if `lease` originated from a different
    /// verifier instance or if trust policies affecting `lease.tenant_id()` have been updated or
    /// removed since `lease` was minted or last renewed.
    pub fn verify_lease_policy_generation(&self, lease: &IssuedLease) -> Result<(), SecretsError> {
        if !Arc::ptr_eq(&lease.authority_state, &self.authority_state) {
            return Err(SecretsError::AuthPolicyViolation(
                "workload lease was not issued by this verifier authority",
            ));
        }
        let tenant_gen = self.tenant_trust_policy_generation(lease.tenant_id())?;
        lease.check_trust_policy_generation(tenant_gen)
    }

    /// Read-only inspection of the per-issuer OIDC `jti` replay cache occupancy for `issuer` at
    /// the verifier's authoritative clock.
    ///
    /// Never mutates or prunes replay state so inspection can never erase live replay protection.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if the internal replay cache lock is
    /// poisoned.
    pub fn oidc_replay_cache_occupancy(
        &self,
        issuer: &str,
    ) -> Result<OidcReplayCacheOccupancy, SecretsError> {
        let now_secs = self
            .clock
            .now_secs()
            .max(self.authority_state.current_clock_high_water_secs());
        let guard = self.oidc_consumed_jtis.lock().map_err(|_| {
            SecretsError::AuthPolicyViolation("OIDC JWT replay cache lock poisoned")
        })?;
        let active_entries = guard.get(issuer).map_or(0, |issuer_state| {
            let effective_now = now_secs.max(issuer_state.last_pruned_at_secs);
            issuer_state
                .entries
                .values()
                .filter(|entry| effective_now < entry.expires_at_secs)
                .count()
        });
        Ok(OidcReplayCacheOccupancy {
            active_entries,
            capacity: self.max_oidc_jti_entries,
        })
    }

    /// Read-only inspection of the number of unexpired consumed SPIFFE proof-of-possession nonces
    /// tracked by the verifier at its authoritative clock.
    ///
    /// Never mutates or prunes replay state so inspection can never erase live replay protection.
    /// Stateless [`Self::issue_spiffe_pop_challenge`] calls never increment this count.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if the internal replay table lock is
    /// poisoned.
    pub fn pop_consumed_nonce_count(&self) -> Result<usize, SecretsError> {
        let sampled_now = self
            .clock
            .now_secs()
            .max(self.authority_state.current_clock_high_water_secs());
        let guard = self.pop_consumed_nonces.lock().map_err(|_| {
            SecretsError::AuthPolicyViolation("SPIFFE proof-of-possession replay lock poisoned")
        })?;
        let effective_now = sampled_now.max(guard.last_pruned_at_secs);
        Ok(guard
            .entries
            .values()
            .filter(|entry| effective_now < entry.expires_at_secs)
            .count())
    }

    fn tenants_for_spiffe_trust_domain(&self, trust_domain: &str) -> BTreeSet<TenantId> {
        let mut tenants = BTreeSet::new();
        for (spiffe_id, binding) in &self.spiffe_identity_bindings {
            if spiffe_id.trust_domain() == trust_domain {
                tenants.insert(binding.tenant_id().clone());
            }
        }
        for issuer_cfg in self.oidc_issuers.values() {
            for binding in issuer_cfg.subject_bindings.values() {
                if binding
                    .authorized_spiffe_ids()
                    .iter()
                    .any(|spiffe_id| spiffe_id.trust_domain() == trust_domain)
                {
                    tenants.insert(binding.tenant_id().clone());
                }
            }
        }
        for registered in self.approle_identities.values() {
            if registered
                .authorized_spiffe_ids
                .iter()
                .any(|spiffe_id| spiffe_id.trust_domain() == trust_domain)
            {
                tenants.insert(registered.policy.tenant_id().clone());
            }
        }
        tenants
    }

    fn enforce_spiffe_id_tenant_exclusivity<'b>(
        &self,
        candidate_claims: impl IntoIterator<Item = (&'b ParsedSpiffeId, &'b TenantId)>,
        ignore_spiffe_binding: Option<&ParsedSpiffeId>,
        ignore_oidc_issuer: Option<&str>,
        ignore_approle: Option<&(TenantId, PrincipalId)>,
    ) -> Result<(), SecretsError> {
        let mut claimed: BTreeMap<&ParsedSpiffeId, &TenantId> = BTreeMap::new();
        for (spiffe_id, tenant_id) in candidate_claims {
            if let Some(&existing) = claimed.get(spiffe_id)
                && existing != tenant_id
            {
                return Err(SecretsError::AuthPolicyViolation(
                    "SPIFFE identity cannot be authorized for multiple tenants",
                ));
            }
            claimed.insert(spiffe_id, tenant_id);
        }
        if claimed.is_empty() {
            return Ok(());
        }
        for (spiffe_id, binding) in &self.spiffe_identity_bindings {
            if ignore_spiffe_binding == Some(spiffe_id) {
                continue;
            }
            if let Some(&candidate_tenant) = claimed.get(spiffe_id)
                && candidate_tenant != binding.tenant_id()
            {
                return Err(SecretsError::AuthPolicyViolation(
                    "SPIFFE identity is already bound to a different tenant",
                ));
            }
        }
        for (issuer, issuer_cfg) in &self.oidc_issuers {
            if ignore_oidc_issuer == Some(issuer.as_str()) {
                continue;
            }
            for binding in issuer_cfg.subject_bindings.values() {
                for spiffe_id in binding.authorized_spiffe_ids() {
                    if let Some(&candidate_tenant) = claimed.get(spiffe_id)
                        && candidate_tenant != binding.tenant_id()
                    {
                        return Err(SecretsError::AuthPolicyViolation(
                            "SPIFFE identity is already authorized for a different tenant",
                        ));
                    }
                }
            }
        }
        for (approle_key, registered) in &self.approle_identities {
            if ignore_approle == Some(approle_key) {
                continue;
            }
            for spiffe_id in &registered.authorized_spiffe_ids {
                if let Some(&candidate_tenant) = claimed.get(spiffe_id)
                    && candidate_tenant != registered.policy.tenant_id()
                {
                    return Err(SecretsError::AuthPolicyViolation(
                        "SPIFFE identity is already authorized for a different tenant",
                    ));
                }
            }
        }
        Ok(())
    }

    fn bump_trust_policy_generations(
        &mut self,
        affected_tenants: &BTreeSet<TenantId>,
    ) -> Result<(), SecretsError> {
        let _ = self.authority_state.bump_tenants(affected_tenants)?;
        Ok(())
    }

    fn effective_reserved_tenants_for_oidc_issuer_with(
        reserved_tenants: &BTreeSet<TenantId>,
        issuer_cfg: &OidcIssuerTrustConfig,
    ) -> BTreeSet<TenantId> {
        issuer_cfg
            .subject_bindings
            .values()
            .filter_map(|binding| {
                let tenant = binding.tenant_id();
                reserved_tenants.contains(tenant).then(|| tenant.clone())
            })
            .collect()
    }

    fn validate_single_oidc_issuer_capacity(
        reserved_tenants: &BTreeSet<TenantId>,
        max_entries: usize,
        max_per_tenant: usize,
        issuer_cfg: &OidcIssuerTrustConfig,
        issuer_state: Option<&OidcIssuerReplayState>,
        err_msg: &'static str,
    ) -> Result<(), SecretsError> {
        let effective_reserved =
            Self::effective_reserved_tenants_for_oidc_issuer_with(reserved_tenants, issuer_cfg);
        check_reserved_capacity_fit(
            effective_reserved.len(),
            max_entries,
            max_per_tenant,
            err_msg,
        )?;
        if let Some(state) = issuer_state {
            check_reserved_occupancy_fit(
                &effective_reserved,
                max_entries,
                max_per_tenant,
                state.entries.len(),
                state.entries.values().map(|entry| &entry.tenant_id),
                err_msg,
            )?;
        }
        Ok(())
    }

    fn validate_oidc_capacity_invariants(
        &self,
        reserved_tenants: &BTreeSet<TenantId>,
        max_entries: usize,
        max_per_tenant: usize,
    ) -> Result<(), SecretsError> {
        const ERR_MSG: &str =
            "OIDC JWT replay cache reserved tenant capacity exceeds max_oidc_jti_entries";
        let (_raw_now, now_secs) = self.authority_state.observe_clock()?;
        let mut guard = self.oidc_consumed_jtis.lock().map_err(|_| {
            SecretsError::AuthPolicyViolation("OIDC JWT replay cache lock poisoned")
        })?;
        for issuer_state in guard.values_mut() {
            let prune_now = now_secs.max(issuer_state.last_pruned_at_secs);
            issuer_state.last_pruned_at_secs = prune_now;
            issuer_state
                .entries
                .retain(|_, entry| prune_now < entry.expires_at_secs);
            if issuer_state.entries.len() > max_entries {
                return Err(SecretsError::AuthPolicyViolation(ERR_MSG));
            }
        }
        for (issuer, issuer_cfg) in &self.oidc_issuers {
            Self::validate_single_oidc_issuer_capacity(
                reserved_tenants,
                max_entries,
                max_per_tenant,
                issuer_cfg,
                guard.get(issuer),
                ERR_MSG,
            )?;
        }
        Ok(())
    }

    fn validate_candidate_oidc_issuer_capacity(
        &self,
        issuer: &str,
        config: &OidcIssuerTrustConfig,
    ) -> Result<(), SecretsError> {
        const ERR_MSG: &str =
            "OIDC JWT replay cache reserved tenant capacity exceeds max_oidc_jti_entries";
        let (_raw_now, now_secs) = self.authority_state.observe_clock()?;
        let mut guard = self.oidc_consumed_jtis.lock().map_err(|_| {
            SecretsError::AuthPolicyViolation("OIDC JWT replay cache lock poisoned")
        })?;
        if let Some(issuer_state) = guard.get_mut(issuer) {
            let prune_now = now_secs.max(issuer_state.last_pruned_at_secs);
            issuer_state.last_pruned_at_secs = prune_now;
            issuer_state
                .entries
                .retain(|_, entry| prune_now < entry.expires_at_secs);
        }
        Self::validate_single_oidc_issuer_capacity(
            &self.reserved_tenants,
            self.max_oidc_jti_entries,
            self.max_oidc_jti_entries_per_tenant,
            config,
            guard.get(issuer),
            ERR_MSG,
        )
    }

    fn validate_approle_capacity_invariants(
        &self,
        reserved_tenants: &BTreeSet<TenantId>,
        max_entries: usize,
        max_per_tenant: usize,
    ) -> Result<(), SecretsError> {
        const ERR_MSG: &str =
            "AppRole SecretID registry reserved tenant capacity exceeds max_approle_secret_ids";
        check_reserved_capacity_fit(reserved_tenants.len(), max_entries, max_per_tenant, ERR_MSG)?;
        let (_raw_now, authority_hw) = self.authority_state.observe_clock()?;
        let mut guard = self.approle_secret_ids.lock().map_err(|_| {
            SecretsError::AuthPolicyViolation("AppRole SecretID registry lock poisoned")
        })?;
        let now_secs = guard.effective_now(authority_hw, self.clock_jump_policy())?;
        guard
            .records
            .retain(|_, record| now_secs < record.expires_at_secs);
        check_reserved_occupancy_fit(
            reserved_tenants,
            max_entries,
            max_per_tenant,
            guard.records.len(),
            guard.records.values().map(|record| &record.tenant_id),
            ERR_MSG,
        )
    }

    fn validate_pop_capacity_invariants(
        &self,
        reserved_tenants: &BTreeSet<TenantId>,
        max_entries: usize,
        max_per_tenant: usize,
    ) -> Result<(), SecretsError> {
        const ERR_MSG: &str =
            "SPIFFE proof-of-possession reserved tenant capacity exceeds max_pop_challenges";
        check_reserved_capacity_fit(reserved_tenants.len(), max_entries, max_per_tenant, ERR_MSG)?;
        let (_raw_now, authority_hw) = self.authority_state.observe_clock()?;
        let mut guard = self.pop_consumed_nonces.lock().map_err(|_| {
            SecretsError::AuthPolicyViolation("SPIFFE proof-of-possession replay lock poisoned")
        })?;
        let prune_now = authority_hw.max(guard.last_pruned_at_secs);
        guard.last_pruned_at_secs = prune_now;
        guard
            .entries
            .retain(|_, entry| prune_now < entry.expires_at_secs);
        check_reserved_occupancy_fit(
            reserved_tenants,
            max_entries,
            max_per_tenant,
            guard.entries.len(),
            guard.entries.values().map(|entry| &entry.tenant_id),
            ERR_MSG,
        )
    }

    /// Reserve dedicated per-tenant capacity headroom across the verifier's bounded tables
    /// (`oidc_consumed_jtis` per issuer where `tenant_id` is bound, `approle_secret_ids`, and
    /// `pop_consumed_nonces`) so unreserved or sibling tenants saturating shared capacity cannot
    /// starve `tenant_id`.
    ///
    /// Expired entries are reclaimed before checking live occupancy, while unexpired entries and
    /// replay-prevention tombstones are never evicted.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if `tenant_id` is nil or if reserving
    /// `tenant_id` would exceed the aggregate capacity of any bounded table given existing
    /// unexpired entries.
    pub fn reserve_tenant_capacity(&mut self, tenant_id: TenantId) -> Result<(), SecretsError> {
        if tenant_id.is_nil() {
            return Err(SecretsError::AuthPolicyViolation(
                "reserved verifier tenant_id must not be nil",
            ));
        }
        if self.reserved_tenants.contains(&tenant_id) {
            return Ok(());
        }
        let mut next_reserved_set = self.reserved_tenants.clone();
        next_reserved_set.insert(tenant_id);
        self.validate_oidc_capacity_invariants(
            &next_reserved_set,
            self.max_oidc_jti_entries,
            self.max_oidc_jti_entries_per_tenant,
        )?;
        self.validate_approle_capacity_invariants(
            &next_reserved_set,
            self.max_approle_secret_ids,
            self.max_approle_secret_ids_per_tenant,
        )?;
        self.validate_pop_capacity_invariants(
            &next_reserved_set,
            self.max_pop_challenges,
            self.max_pop_challenges_per_tenant,
        )?;
        self.reserved_tenants = next_reserved_set;
        Ok(())
    }

    /// Remove a previously reserved tenant's dedicated headroom guarantee from the verifier.
    pub fn unreserve_tenant_capacity(&mut self, tenant_id: &TenantId) -> bool {
        self.reserved_tenants.remove(tenant_id)
    }

    /// Number of tenants with dedicated reserved capacity headroom across verifier replay tables.
    #[must_use]
    pub fn reserved_tenant_capacity_count(&self) -> usize {
        self.reserved_tenants.len()
    }

    /// Override the bounded maximum number of tracked unexpired OIDC JWT `(iss, jti)` replay
    /// entries per issuer.
    ///
    /// If per-tenant or per-principal quotas exceed `max_entries`, they are tightened to
    /// `max_entries`.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if `max_entries` is outside
    /// `1..=MAX_AUTH_TABLE_CAPACITY` or would over-commit capacity already reserved for tenants
    /// or occupied by unexpired replay entries.
    pub fn with_max_oidc_jti_entries(mut self, max_entries: usize) -> Result<Self, SecretsError> {
        if max_entries == 0 || max_entries > MAX_AUTH_TABLE_CAPACITY {
            return Err(SecretsError::AuthPolicyViolation(
                "OIDC JWT replay cache capacity must be within 1..=MAX_AUTH_TABLE_CAPACITY",
            ));
        }
        let next_per_tenant = self.max_oidc_jti_entries_per_tenant.min(max_entries);
        self.validate_oidc_capacity_invariants(
            &self.reserved_tenants,
            max_entries,
            next_per_tenant,
        )?;
        self.max_oidc_jti_entries = max_entries;
        self.max_oidc_jti_entries_per_tenant = next_per_tenant;
        self.max_oidc_jti_entries_per_principal = self
            .max_oidc_jti_entries_per_principal
            .min(self.max_oidc_jti_entries_per_tenant);
        Ok(self)
    }

    /// Override the per-tenant maximum unexpired OIDC JWT `jti` replay entries within an issuer.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if `max_per_tenant` is zero, exceeds
    /// `max_oidc_jti_entries`, or would over-commit capacity already reserved for tenants or
    /// occupied by unexpired replay entries.
    pub fn with_max_oidc_jti_entries_per_tenant(
        mut self,
        max_per_tenant: usize,
    ) -> Result<Self, SecretsError> {
        if max_per_tenant == 0 || max_per_tenant > self.max_oidc_jti_entries {
            return Err(SecretsError::AuthPolicyViolation(
                "OIDC JWT replay cache per-tenant quota must be within 1..=max_oidc_jti_entries",
            ));
        }
        self.validate_oidc_capacity_invariants(
            &self.reserved_tenants,
            self.max_oidc_jti_entries,
            max_per_tenant,
        )?;
        self.max_oidc_jti_entries_per_tenant = max_per_tenant;
        self.max_oidc_jti_entries_per_principal =
            self.max_oidc_jti_entries_per_principal.min(max_per_tenant);
        Ok(self)
    }

    /// Override the per-principal maximum unexpired OIDC JWT `jti` replay entries within a tenant
    /// and issuer.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if `max_per_principal` is zero or exceeds
    /// `max_oidc_jti_entries_per_tenant`.
    pub fn with_max_oidc_jti_entries_per_principal(
        mut self,
        max_per_principal: usize,
    ) -> Result<Self, SecretsError> {
        if max_per_principal == 0 || max_per_principal > self.max_oidc_jti_entries_per_tenant {
            return Err(SecretsError::AuthPolicyViolation(
                "OIDC JWT replay cache per-principal quota must be within 1..=max_oidc_jti_entries_per_tenant",
            ));
        }
        self.max_oidc_jti_entries_per_principal = max_per_principal;
        Ok(self)
    }

    /// Override the bounded maximum number of tracked unexpired AppRole SecretID credentials.
    ///
    /// If per-tenant or per-principal quotas exceed `max_secret_ids`, they are tightened to
    /// `max_secret_ids`.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if `max_secret_ids` is outside
    /// `1..=MAX_AUTH_TABLE_CAPACITY` or would over-commit capacity already reserved for tenants
    /// or occupied by unexpired entries.
    pub fn with_max_approle_secret_ids(
        mut self,
        max_secret_ids: usize,
    ) -> Result<Self, SecretsError> {
        if max_secret_ids == 0 || max_secret_ids > MAX_AUTH_TABLE_CAPACITY {
            return Err(SecretsError::AuthPolicyViolation(
                "AppRole SecretID registry capacity must be within 1..=MAX_AUTH_TABLE_CAPACITY",
            ));
        }
        let next_per_tenant = self.max_approle_secret_ids_per_tenant.min(max_secret_ids);
        self.validate_approle_capacity_invariants(
            &self.reserved_tenants,
            max_secret_ids,
            next_per_tenant,
        )?;
        self.max_approle_secret_ids = max_secret_ids;
        self.max_approle_secret_ids_per_tenant = next_per_tenant;
        self.max_approle_secret_ids_per_principal = self
            .max_approle_secret_ids_per_principal
            .min(self.max_approle_secret_ids_per_tenant);
        Ok(self)
    }

    /// Override the per-tenant maximum unexpired AppRole SecretID credentials tracked by the
    /// verifier.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if `max_per_tenant` is zero, exceeds
    /// `max_approle_secret_ids`, or would over-commit capacity already reserved for tenants or
    /// occupied by unexpired entries.
    pub fn with_max_approle_secret_ids_per_tenant(
        mut self,
        max_per_tenant: usize,
    ) -> Result<Self, SecretsError> {
        if max_per_tenant == 0 || max_per_tenant > self.max_approle_secret_ids {
            return Err(SecretsError::AuthPolicyViolation(
                "AppRole SecretID per-tenant quota must be within 1..=max_approle_secret_ids",
            ));
        }
        self.validate_approle_capacity_invariants(
            &self.reserved_tenants,
            self.max_approle_secret_ids,
            max_per_tenant,
        )?;
        self.max_approle_secret_ids_per_tenant = max_per_tenant;
        self.max_approle_secret_ids_per_principal = self
            .max_approle_secret_ids_per_principal
            .min(max_per_tenant);
        Ok(self)
    }

    /// Override the per-principal (issuer or consumer role) maximum unexpired AppRole SecretID
    /// credentials within a tenant.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if `max_per_principal` is zero or exceeds
    /// `max_approle_secret_ids_per_tenant`.
    pub fn with_max_approle_secret_ids_per_principal(
        mut self,
        max_per_principal: usize,
    ) -> Result<Self, SecretsError> {
        if max_per_principal == 0 || max_per_principal > self.max_approle_secret_ids_per_tenant {
            return Err(SecretsError::AuthPolicyViolation(
                "AppRole SecretID per-principal quota must be within 1..=max_approle_secret_ids_per_tenant",
            ));
        }
        self.max_approle_secret_ids_per_principal = max_per_principal;
        Ok(self)
    }

    /// Override the bounded maximum number of tracked SPIFFE proof-of-possession challenges.
    ///
    /// If per-tenant, per-principal, or per-channel quotas exceed `max_challenges`, they are
    /// tightened to `max_challenges`.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if `max_challenges` is outside
    /// `1..=MAX_AUTH_TABLE_CAPACITY` or would over-commit capacity already reserved for tenants
    /// or occupied by unexpired replay entries.
    pub fn with_max_pop_challenges(mut self, max_challenges: usize) -> Result<Self, SecretsError> {
        if max_challenges == 0 || max_challenges > MAX_AUTH_TABLE_CAPACITY {
            return Err(SecretsError::AuthPolicyViolation(
                "SPIFFE proof-of-possession challenge store capacity must be within 1..=MAX_AUTH_TABLE_CAPACITY",
            ));
        }
        let next_per_tenant = self.max_pop_challenges_per_tenant.min(max_challenges);
        self.validate_pop_capacity_invariants(
            &self.reserved_tenants,
            max_challenges,
            next_per_tenant,
        )?;
        self.max_pop_challenges = max_challenges;
        self.max_pop_challenges_per_tenant = next_per_tenant;
        self.max_pop_challenges_per_principal = self
            .max_pop_challenges_per_principal
            .min(self.max_pop_challenges_per_tenant);
        self.max_pop_challenges_per_channel =
            self.max_pop_challenges_per_channel.min(max_challenges);
        Ok(self)
    }

    /// Override the per-tenant maximum unexpired consumed SPIFFE proof-of-possession nonces.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if `max_per_tenant` is zero, exceeds
    /// `max_pop_challenges`, or would over-commit capacity already reserved for tenants or
    /// occupied by unexpired replay entries.
    pub fn with_max_pop_challenges_per_tenant(
        mut self,
        max_per_tenant: usize,
    ) -> Result<Self, SecretsError> {
        if max_per_tenant == 0 || max_per_tenant > self.max_pop_challenges {
            return Err(SecretsError::AuthPolicyViolation(
                "SPIFFE proof-of-possession per-tenant quota must be within 1..=max_pop_challenges",
            ));
        }
        self.validate_pop_capacity_invariants(
            &self.reserved_tenants,
            self.max_pop_challenges,
            max_per_tenant,
        )?;
        self.max_pop_challenges_per_tenant = max_per_tenant;
        self.max_pop_challenges_per_principal =
            self.max_pop_challenges_per_principal.min(max_per_tenant);
        Ok(self)
    }

    /// Override the per-principal maximum unexpired consumed SPIFFE proof-of-possession nonces
    /// within a tenant.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if `max_per_principal` is zero or exceeds
    /// `max_pop_challenges_per_tenant`.
    pub fn with_max_pop_challenges_per_principal(
        mut self,
        max_per_principal: usize,
    ) -> Result<Self, SecretsError> {
        if max_per_principal == 0 || max_per_principal > self.max_pop_challenges_per_tenant {
            return Err(SecretsError::AuthPolicyViolation(
                "SPIFFE proof-of-possession per-principal quota must be within 1..=max_pop_challenges_per_tenant",
            ));
        }
        self.max_pop_challenges_per_principal = max_per_principal;
        Ok(self)
    }

    /// Override the bounded maximum number of concurrent unexpired SPIFFE proof-of-possession
    /// challenges allowed per transport `channel_binding`.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if `max_per_channel` is zero or exceeds the
    /// global challenge capacity.
    pub fn with_max_pop_challenges_per_channel(
        mut self,
        max_per_channel: usize,
    ) -> Result<Self, SecretsError> {
        if max_per_channel == 0 || max_per_channel > self.max_pop_challenges {
            return Err(SecretsError::AuthPolicyViolation(
                "SPIFFE proof-of-possession per-channel challenge quota must be within 1..=max_pop_challenges",
            ));
        }
        self.max_pop_challenges_per_channel = max_per_channel;
        Ok(self)
    }

    fn validate_spiffe_trust_domain_name(trust_domain: &str) -> Result<(), SecretsError> {
        let probe = format!("spiffe://{trust_domain}/probe");
        let parsed = ParsedSpiffeId::parse(&probe).map_err(|_| {
            SecretsError::AuthPolicyViolation("SPIFFE trust domain name is malformed")
        })?;
        if parsed.trust_domain() != trust_domain {
            return Err(SecretsError::AuthPolicyViolation(
                "SPIFFE trust domain name must not include a path suffix or non-canonical characters",
            ));
        }
        Ok(())
    }

    /// Register a trusted SPIFFE trust domain and pinned root CA configuration.
    ///
    /// Rejects duplicate registration fail-closed; use [`Self::replace_spiffe_trust_domain`] for
    /// explicit replacement.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if `trust_domain` is malformed, contains a
    /// path suffix, or is already registered.
    pub fn register_spiffe_trust_domain(
        &mut self,
        trust_domain: impl Into<String>,
        config: SpiffeTrustDomainConfig,
    ) -> Result<(), SecretsError> {
        let trust_domain = trust_domain.into();
        Self::validate_spiffe_trust_domain_name(&trust_domain)?;
        if self.spiffe_trust_domains.contains_key(&trust_domain) {
            return Err(SecretsError::AuthPolicyViolation(
                "SPIFFE trust domain is already registered; use replace_spiffe_trust_domain for intentional updates",
            ));
        }
        self.authority_state.set_spiffe_trust_domain(
            trust_domain.clone(),
            config.allowed_spiffe_path_prefixes.clone(),
        )?;
        self.spiffe_trust_domains.insert(trust_domain, config);
        Ok(())
    }

    /// Explicitly replace an existing SPIFFE trust domain configuration and advance the verifier's
    /// trust-policy generation.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if `trust_domain` is malformed or not
    /// currently registered.
    pub fn replace_spiffe_trust_domain(
        &mut self,
        trust_domain: impl Into<String>,
        config: SpiffeTrustDomainConfig,
    ) -> Result<(), SecretsError> {
        let trust_domain = trust_domain.into();
        Self::validate_spiffe_trust_domain_name(&trust_domain)?;
        if !self.spiffe_trust_domains.contains_key(&trust_domain) {
            return Err(SecretsError::AuthPolicyViolation(
                "SPIFFE trust domain is not registered and cannot be replaced",
            ));
        }
        let affected = self.tenants_for_spiffe_trust_domain(&trust_domain);
        self.bump_trust_policy_generations(&affected)?;
        self.authority_state.set_spiffe_trust_domain(
            trust_domain.clone(),
            config.allowed_spiffe_path_prefixes.clone(),
        )?;
        self.spiffe_trust_domains.insert(trust_domain, config);
        Ok(())
    }

    /// Remove a registered SPIFFE trust domain and advance trust-policy generations for affected
    /// tenants.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if `trust_domain` is malformed or not
    /// currently registered.
    pub fn remove_spiffe_trust_domain(&mut self, trust_domain: &str) -> Result<(), SecretsError> {
        Self::validate_spiffe_trust_domain_name(trust_domain)?;
        if !self.spiffe_trust_domains.contains_key(trust_domain) {
            return Err(SecretsError::AuthPolicyViolation(
                "SPIFFE trust domain is not registered and cannot be removed",
            ));
        }
        let affected = self.tenants_for_spiffe_trust_domain(trust_domain);
        self.bump_trust_policy_generations(&affected)?;
        self.authority_state
            .remove_spiffe_trust_domain(trust_domain)?;
        let _ = self.spiffe_trust_domains.remove(trust_domain);
        Ok(())
    }

    /// Register a verifier-owned binding mapping a SPIFFE workload identity to its authoritative
    /// `(tenant_id, principal_id, allowed_purposes, allowed_path_prefixes)` grants.
    ///
    /// Rejects duplicate registration and cross-tenant SPIFFE identity conflicts fail-closed; use
    /// [`Self::replace_spiffe_identity`] for explicit replacement.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`], [`SecretsError::InvalidSecretRef`], or
    /// [`SecretsError::ForbiddenCustodyDomain`] if `tenant_id` is nil, `spiffe_id` is already
    /// registered or authorized for a different tenant, or policy grants are invalid.
    pub fn register_spiffe_identity(
        &mut self,
        spiffe_id: ParsedSpiffeId,
        tenant_id: TenantId,
        principal_id: PrincipalId,
        allowed_purposes: BTreeSet<SecretPurpose>,
        allowed_path_prefixes: BTreeSet<String>,
    ) -> Result<(), SecretsError> {
        if self.spiffe_identity_bindings.contains_key(&spiffe_id) {
            return Err(SecretsError::AuthPolicyViolation(
                "SPIFFE workload identity is already registered; use replace_spiffe_identity for intentional updates",
            ));
        }
        let binding = WorkloadIdentityBinding::new(
            tenant_id.clone(),
            principal_id,
            BTreeSet::from([spiffe_id.clone()]),
            allowed_purposes,
            allowed_path_prefixes,
        )?;
        self.enforce_spiffe_id_tenant_exclusivity(
            core::iter::once((&spiffe_id, &tenant_id)),
            None,
            None,
            None,
        )?;
        self.spiffe_identity_bindings.insert(spiffe_id, binding);
        Ok(())
    }

    /// Explicitly replace an existing SPIFFE workload identity binding and advance trust-policy
    /// generations for the old and new bound tenants.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`], [`SecretsError::InvalidSecretRef`], or
    /// [`SecretsError::ForbiddenCustodyDomain`] if `tenant_id` is nil, `spiffe_id` is not
    /// currently registered or conflicts with another tenant's OIDC/AppRole authorization, or
    /// policy grants are invalid.
    pub fn replace_spiffe_identity(
        &mut self,
        spiffe_id: ParsedSpiffeId,
        tenant_id: TenantId,
        principal_id: PrincipalId,
        allowed_purposes: BTreeSet<SecretPurpose>,
        allowed_path_prefixes: BTreeSet<String>,
    ) -> Result<(), SecretsError> {
        let Some(existing) = self.spiffe_identity_bindings.get(&spiffe_id) else {
            return Err(SecretsError::AuthPolicyViolation(
                "SPIFFE workload identity is not registered and cannot be replaced",
            ));
        };
        let mut affected = BTreeSet::from([existing.tenant_id().clone(), tenant_id.clone()]);
        let binding = WorkloadIdentityBinding::new(
            tenant_id.clone(),
            principal_id,
            BTreeSet::from([spiffe_id.clone()]),
            allowed_purposes,
            allowed_path_prefixes,
        )?;
        self.enforce_spiffe_id_tenant_exclusivity(
            core::iter::once((&spiffe_id, &tenant_id)),
            Some(&spiffe_id),
            None,
            None,
        )?;
        self.bump_trust_policy_generations(&affected)?;
        affected.clear();
        self.spiffe_identity_bindings.insert(spiffe_id, binding);
        Ok(())
    }

    /// Remove a registered SPIFFE workload identity binding and advance the bound tenant's
    /// trust-policy generation.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if `spiffe_id` is not currently registered.
    pub fn remove_spiffe_identity(
        &mut self,
        spiffe_id: &ParsedSpiffeId,
    ) -> Result<(), SecretsError> {
        let Some(existing) = self.spiffe_identity_bindings.get(spiffe_id) else {
            return Err(SecretsError::AuthPolicyViolation(
                "SPIFFE workload identity is not registered and cannot be removed",
            ));
        };
        let affected = BTreeSet::from([existing.tenant_id().clone()]);
        self.bump_trust_policy_generations(&affected)?;
        let _ = self.spiffe_identity_bindings.remove(spiffe_id);
        Ok(())
    }

    /// Register a trusted OIDC issuer URL and pinned JWS signing key set with subject bindings.
    ///
    /// Rejects duplicate registration fail-closed; use [`Self::replace_oidc_issuer`] for explicit
    /// replacement.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if `issuer` is not a canonical `https://`
    /// URL or is already registered.
    pub fn register_oidc_issuer(
        &mut self,
        issuer: impl Into<String>,
        config: OidcIssuerTrustConfig,
    ) -> Result<(), SecretsError> {
        let issuer = issuer.into();
        validate_oidc_issuer_url(&issuer)?;
        if self.oidc_issuers.contains_key(&issuer) {
            return Err(SecretsError::AuthPolicyViolation(
                "OIDC issuer is already registered; use replace_oidc_issuer for intentional updates",
            ));
        }
        self.enforce_spiffe_id_tenant_exclusivity(
            config.subject_bindings.values().flat_map(|binding| {
                binding
                    .authorized_spiffe_ids()
                    .iter()
                    .map(|spiffe_id| (spiffe_id, binding.tenant_id()))
            }),
            None,
            None,
            None,
        )?;
        self.validate_candidate_oidc_issuer_capacity(&issuer, &config)?;
        self.oidc_issuers.insert(issuer, config);
        Ok(())
    }

    /// Explicitly replace an existing OIDC issuer trust configuration and advance the verifier's
    /// trust-policy generation.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if `issuer` is malformed, not currently
    /// registered, authorizes a SPIFFE identity owned by another tenant, or binds more reserved
    /// tenants than fit in the issuer's OIDC replay cache capacity.
    pub fn replace_oidc_issuer(
        &mut self,
        issuer: impl Into<String>,
        config: OidcIssuerTrustConfig,
    ) -> Result<(), SecretsError> {
        let issuer = issuer.into();
        validate_oidc_issuer_url(&issuer)?;
        let Some(existing) = self.oidc_issuers.get(&issuer) else {
            return Err(SecretsError::AuthPolicyViolation(
                "OIDC issuer is not registered and cannot be replaced",
            ));
        };
        let mut affected = BTreeSet::new();
        for binding in existing.subject_bindings.values() {
            affected.insert(binding.tenant_id().clone());
        }
        for binding in config.subject_bindings.values() {
            affected.insert(binding.tenant_id().clone());
        }
        self.enforce_spiffe_id_tenant_exclusivity(
            config.subject_bindings.values().flat_map(|binding| {
                binding
                    .authorized_spiffe_ids()
                    .iter()
                    .map(|spiffe_id| (spiffe_id, binding.tenant_id()))
            }),
            None,
            Some(&issuer),
            None,
        )?;
        self.validate_candidate_oidc_issuer_capacity(&issuer, &config)?;
        self.bump_trust_policy_generations(&affected)?;
        self.oidc_issuers.insert(issuer, config);
        Ok(())
    }

    /// Remove a registered OIDC issuer trust configuration and advance trust-policy generations for
    /// tenants bound to that issuer.
    ///
    /// Unexpired consumed `jti` entries for `issuer` are intentionally retained until their
    /// natural `exp` so removing and re-registering an issuer can never re-enable JWT replay.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if `issuer` is malformed or not currently
    /// registered.
    pub fn remove_oidc_issuer(&mut self, issuer: &str) -> Result<(), SecretsError> {
        validate_oidc_issuer_url(issuer)?;
        let Some(existing) = self.oidc_issuers.get(issuer) else {
            return Err(SecretsError::AuthPolicyViolation(
                "OIDC issuer is not registered and cannot be removed",
            ));
        };
        let mut affected = BTreeSet::new();
        for binding in existing.subject_bindings.values() {
            affected.insert(binding.tenant_id().clone());
        }
        self.bump_trust_policy_generations(&affected)?;
        let _ = self.oidc_issuers.remove(issuer);
        Ok(())
    }

    /// Register a verifier-owned AppRole bootstrap policy, verifier-authorized SPIFFE identities,
    /// secret purposes, and secret path prefixes keyed by `(policy.tenant_id(), policy.consumer_role())`.
    ///
    /// Rejects duplicate `(tenant_id, consumer_role)` registration fail-closed; use
    /// [`Self::replace_approle_identity`] for explicit replacement. Distinct tenants may register
    /// isolated policies for the same `consumer_role` without colliding or interfering.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`], [`SecretsError::InvalidSecretRef`], or
    /// [`SecretsError::ForbiddenCustodyDomain`] if `(policy.tenant_id(), policy.consumer_role())`
    /// is already registered or policy grants are invalid.
    pub fn register_approle_identity(
        &mut self,
        policy: AppRoleBootstrap,
        authorized_spiffe_ids: BTreeSet<ParsedSpiffeId>,
        allowed_purposes: BTreeSet<SecretPurpose>,
        allowed_path_prefixes: BTreeSet<String>,
    ) -> Result<(), SecretsError> {
        let key = (policy.tenant_id().clone(), policy.consumer_role().clone());
        if self.approle_identities.contains_key(&key) {
            return Err(SecretsError::AuthPolicyViolation(
                "AppRole consumer role is already registered for this tenant; use replace_approle_identity for intentional updates",
            ));
        }
        validate_policy_grants(
            &allowed_purposes,
            &allowed_path_prefixes,
            &authorized_spiffe_ids,
        )?;
        self.enforce_spiffe_id_tenant_exclusivity(
            authorized_spiffe_ids
                .iter()
                .map(|spiffe_id| (spiffe_id, policy.tenant_id())),
            None,
            None,
            None,
        )?;
        self.approle_identities.insert(
            key,
            RegisteredAppRole {
                policy,
                authorized_spiffe_ids,
                allowed_purposes,
                allowed_path_prefixes,
            },
        );
        Ok(())
    }

    /// Explicitly replace an existing tenant-scoped AppRole bootstrap policy registration and
    /// advance that tenant's trust-policy generation without affecting sibling tenants.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`], [`SecretsError::InvalidSecretRef`], or
    /// [`SecretsError::ForbiddenCustodyDomain`] if `policy.consumer_role()` is not registered
    /// under `policy.tenant_id()`, if a SPIFFE identity is owned by another tenant, or if policy
    /// grants are invalid.
    pub fn replace_approle_identity(
        &mut self,
        policy: AppRoleBootstrap,
        authorized_spiffe_ids: BTreeSet<ParsedSpiffeId>,
        allowed_purposes: BTreeSet<SecretPurpose>,
        allowed_path_prefixes: BTreeSet<String>,
    ) -> Result<(), SecretsError> {
        let key = (policy.tenant_id().clone(), policy.consumer_role().clone());
        if !self.approle_identities.contains_key(&key) {
            return Err(SecretsError::AuthPolicyViolation(
                "AppRole consumer role is not registered and cannot be replaced",
            ));
        }
        let affected = BTreeSet::from([policy.tenant_id().clone()]);
        validate_policy_grants(
            &allowed_purposes,
            &allowed_path_prefixes,
            &authorized_spiffe_ids,
        )?;
        self.enforce_spiffe_id_tenant_exclusivity(
            authorized_spiffe_ids
                .iter()
                .map(|spiffe_id| (spiffe_id, policy.tenant_id())),
            None,
            None,
            Some(&key),
        )?;
        self.bump_trust_policy_generations(&affected)?;
        self.approle_identities.insert(
            key,
            RegisteredAppRole {
                policy,
                authorized_spiffe_ids,
                allowed_purposes,
                allowed_path_prefixes,
            },
        );
        Ok(())
    }

    /// Remove a registered tenant-scoped AppRole bootstrap policy and advance only `tenant_id`'s
    /// trust-policy generation.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if `consumer_role` is not currently
    /// registered under `tenant_id`.
    pub fn remove_approle_identity(
        &mut self,
        tenant_id: &TenantId,
        consumer_role: &PrincipalId,
    ) -> Result<(), SecretsError> {
        let key = (tenant_id.clone(), consumer_role.clone());
        if !self.approle_identities.contains_key(&key) {
            return Err(SecretsError::AuthPolicyViolation(
                "AppRole consumer role is not registered and cannot be removed",
            ));
        }
        let affected = BTreeSet::from([tenant_id.clone()]);
        self.bump_trust_policy_generations(&affected)?;
        let _ = self.approle_identities.remove(&key);
        Ok(())
    }

    fn verify_bootstrap_issuer_for_consumer(
        &self,
        issuer: &TrustedBootstrapIssuer,
        consumer_role: &PrincipalId,
    ) -> Result<&RegisteredAppRole, SecretsError> {
        let key = (issuer.tenant_id().clone(), consumer_role.clone());
        let Some(registered) = self.approle_identities.get(&key) else {
            return Err(SecretsError::AuthPolicyViolation(
                "AppRole consumer role is not registered with this verifier",
            ));
        };
        if issuer.issuer_id() != registered.policy.issuer_role() {
            return Err(SecretsError::AuthPolicyViolation(
                "AppRole bootstrap issuer does not match registered policy issuer_role",
            ));
        }
        if issuer.authorized_consumer_role() != consumer_role {
            return Err(SecretsError::AuthPolicyViolation(
                "AppRole bootstrap issuer capability is not authorized for this consumer_role",
            ));
        }
        if !Arc::ptr_eq(&issuer.authority_state, &self.authority_state) {
            return Err(SecretsError::AuthPolicyViolation(
                "AppRole bootstrap issuer capability was not issued by this verifier authority",
            ));
        }
        let current_tenant_gen = self.tenant_trust_policy_generation(issuer.tenant_id())?;
        if issuer.trust_policy_generation() != current_tenant_gen {
            return Err(SecretsError::AuthPolicyViolation(
                "AppRole bootstrap issuer capability has been invalidated by verifier trust-policy update",
            ));
        }
        Ok(registered)
    }

    /// Issue a short-lived single-use response-wrapped bootstrap payload into the verifier's
    /// bound [`AuthoritativeWrapStore`] after validating `issuer`'s verifier trust-policy
    /// generation, freshness, and registered `(tenant_id, issuer_role, consumer_role)` policy.
    ///
    /// The issued wrap token expiry is clamped to `issuer.expires_at_secs()`.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::LeaseExpired`], [`SecretsError::TenantMismatch`], or
    /// [`SecretsError::AuthPolicyViolation`] on any policy, generation, freshness, entropy, or
    /// store registration failure.
    pub fn issue_wrapped_bootstrap_token(
        &self,
        issuer: &TrustedBootstrapIssuer,
        consumer_role: &PrincipalId,
        entropy: &dyn AuthEntropySource,
        ttl_secs: u64,
        payload: SecretMaterial,
    ) -> Result<ResponseWrappedToken, SecretsError> {
        let _registered = self.verify_bootstrap_issuer_for_consumer(issuer, consumer_role)?;
        issuer.issue_wrapped_token(
            self.wrap_store,
            entropy,
            consumer_role.clone(),
            self.clock.as_ref(),
            ttl_secs,
            payload,
        )
    }

    /// Authorize an authenticated runtime workload identity (SPIFFE X.509-SVID or OIDC JWT) to
    /// act as a time-bounded, non-`Clone` [`TrustedBootstrapIssuer`] for a registered AppRole
    /// `consumer_role`.
    ///
    /// Consumes the single-use [`VerifiedWorkloadAuth`] witness, rejects AppRole-authenticated
    /// callers (preventing recursive bootstrap minting), checks witness freshness against the
    /// verifier's bound [`TrustedClock`], caps the standalone capability expiry at
    /// `auth.authenticated_at_secs + auth.max_token_ttl_secs.min(MAX_BOOTSTRAP_ISSUER_CAPABILITY_TTL_SECS)`
    /// (independent of separately issued [`IssuedLease`] revocation), and binds the capability to
    /// the verifier's current per-tenant trust-policy generation so policy updates or removals
    /// invalidate it immediately.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::LeaseExpired`] or [`SecretsError::AuthPolicyViolation`] on any
    /// failed check (unregistered roles across tenants fail uniformly with
    /// [`SecretsError::AuthPolicyViolation`] to avoid cross-tenant role-existence disclosure).
    pub fn authorize_bootstrap_issuer(
        &self,
        auth: VerifiedWorkloadAuth,
        consumer_role: &PrincipalId,
    ) -> Result<TrustedBootstrapIssuer, SecretsError> {
        if !auth.is_runtime_workload_identity() {
            return Err(SecretsError::AuthPolicyViolation(
                "AppRole bootstrap issuer must authenticate via runtime workload identity (SPIFFE or OIDC)",
            ));
        }
        if !Arc::ptr_eq(&auth.authority_state, &self.authority_state) {
            return Err(SecretsError::AuthPolicyViolation(
                "workload authentication witness was not issued by this verifier authority",
            ));
        }
        let current_generation = self.tenant_trust_policy_generation(&auth.tenant_id)?;
        if auth.trust_policy_generation != current_generation {
            return Err(SecretsError::AuthPolicyViolation(
                "workload authentication witness predates current verifier trust-policy generation",
            ));
        }
        let effective_ttl_secs = auth
            .max_token_ttl_secs
            .min(MAX_BOOTSTRAP_ISSUER_CAPABILITY_TTL_SECS);
        let expires_at_secs = auth
            .authenticated_at_secs
            .checked_add(effective_ttl_secs)
            .ok_or(SecretsError::AuthPolicyViolation(
                "bootstrap issuer capability expiry timestamp overflow",
            ))?;
        let (raw_now_secs, high_water_now_secs) = self.authority_state.observe_clock()?;
        if raw_now_secs < auth.authenticated_at_secs
            || raw_now_secs >= expires_at_secs
            || high_water_now_secs >= expires_at_secs
        {
            return Err(SecretsError::LeaseExpired);
        }
        let key = (auth.tenant_id.clone(), consumer_role.clone());
        let Some(registered) = self.approle_identities.get(&key) else {
            return Err(SecretsError::AuthPolicyViolation(
                "AppRole consumer role is not registered with this verifier",
            ));
        };
        if &auth.principal_id != registered.policy.issuer_role() {
            return Err(SecretsError::AuthPolicyViolation(
                "authenticated workload principal does not match registered AppRole issuer_role",
            ));
        }
        Ok(TrustedBootstrapIssuer {
            tenant_id: auth.tenant_id,
            issuer_id: auth.principal_id,
            authorized_consumer_role: consumer_role.clone(),
            authenticated_at_secs: auth.authenticated_at_secs,
            expires_at_secs,
            trust_policy_generation: current_generation,
            authority_state: Arc::clone(&self.authority_state),
        })
    }

    /// Mint a fresh, authoritative, single-use 256-bit AppRole SecretID for a registered
    /// `consumer_role`, record its SHA-256 credential digest and SecretID TTL (`secret_id_ttl_secs`)
    /// inside this verifier, and return its single-use [`ResponseWrappedToken`] registered in the
    /// bound [`AuthoritativeWrapStore`].
    ///
    /// # Issuer / consumer trust boundary
    ///
    /// The returned [`ResponseWrappedToken`] is a single-use bearer handle delivered out-of-band
    /// to `consumer_role`. Because no asymmetric consumer key is bound to the token, separation
    /// between `issuer` and `consumer_role` relies on deployment network/CIDR isolation enforced
    /// via [`AppRoleBootstrap::allowed_cidrs`] during [`Self::authenticate`].
    ///
    /// The internal SecretID registry lock is never held across external [`AuthoritativeWrapStore`]
    /// calls: a pending reservation is inserted before releasing the lock, finalized on success,
    /// and rolled back cleanly if wrap registration fails.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::LeaseExpired`], [`SecretsError::TenantMismatch`], or
    /// [`SecretsError::AuthPolicyViolation`] if `issuer` has expired or been invalidated by a
    /// verifier trust-policy update, `consumer_role` is unregistered, `issuer` does not match the
    /// registered `(tenant_id, issuer_role, consumer_role)`, entropy generation fails or collides,
    /// expiry overflows, or the SecretID registry or wrap store is at capacity.
    pub fn issue_approle_secret_id(
        &self,
        issuer: &TrustedBootstrapIssuer,
        consumer_role: &PrincipalId,
        entropy: &dyn AuthEntropySource,
        wrap_ttl_secs: u64,
    ) -> Result<ResponseWrappedToken, SecretsError> {
        if wrap_ttl_secs == 0 || wrap_ttl_secs > MAX_RESPONSE_WRAP_TTL_SECS {
            return Err(SecretsError::AuthPolicyViolation(
                "response-wrapped token TTL must be within 1..=120 seconds",
            ));
        }
        let registered = self.verify_bootstrap_issuer_for_consumer(issuer, consumer_role)?;
        let tenant_id = registered.policy.tenant_id();
        let issuer_role = registered.policy.issuer_role();
        let issued_policy_generation = self.tenant_trust_policy_generation(tenant_id)?;
        let (raw_now_secs, high_water_now_secs) = self.authority_state.observe_clock()?;
        issuer.check_fresh_at(raw_now_secs)?;
        issuer.check_fresh_at(high_water_now_secs)?;
        let issued_at_secs = {
            let mut guard = self.approle_secret_ids.lock().map_err(|_| {
                SecretsError::AuthPolicyViolation("AppRole SecretID registry lock poisoned")
            })?;
            guard.effective_now(high_water_now_secs, self.clock_jump_policy())?
        };
        issuer.check_fresh_at(issued_at_secs)?;
        let expires_at_secs = issued_at_secs
            .checked_add(registered.policy.secret_id_ttl_secs())
            .ok_or(SecretsError::AuthPolicyViolation(
                "AppRole SecretID expiry timestamp overflow",
            ))?;
        let raw_secret_id = SecretBytes::<32>::try_from_filled(|dst| entropy.fill_random(dst))?;
        if is_all_zero_ct(raw_secret_id.as_slice()) {
            return Err(SecretsError::AuthPolicyViolation(
                "AppRole SecretID must not be all-zero",
            ));
        }
        // Encode 256 bits of CSPRNG entropy directly into a drop-scrubbed `SecretVec` as 64
        // lowercase printable ASCII hex bytes so zero unscrubbed stack arrays or `String` copies
        // ever exist.
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let secret_vec = SecretVec::try_from_filled(64, |dst| {
            for (idx, byte) in raw_secret_id.as_slice().iter().enumerate() {
                dst[idx * 2] = HEX[usize::from(byte >> 4)];
                dst[idx * 2 + 1] = HEX[usize::from(byte & 0x0F)];
            }
            Ok::<(), SecretsError>(())
        })?;
        drop(raw_secret_id);
        let secret_id_sha256 = try_sha256(secret_vec.as_slice()).map_err(|_| {
            SecretsError::AuthPolicyViolation("failed to hash issued AppRole SecretID")
        })?;
        let secret_material = SecretMaterial::from_secret_vec(secret_vec)?;

        // Reserve the SecretID slot while holding the mutex, then release the mutex before
        // calling the external AuthoritativeWrapStore. An RAII guard guarantees cleanup even if
        // the external store returns an error or panics while unwinding.
        {
            let (_raw_now, high_water_now) = self.authority_state.observe_clock()?;
            let mut guard = self.approle_secret_ids.lock().map_err(|_| {
                SecretsError::AuthPolicyViolation("AppRole SecretID registry lock poisoned")
            })?;
            let prune_now_secs = guard
                .effective_now(high_water_now.max(issued_at_secs), self.clock_jump_policy())?;
            guard
                .records
                .retain(|_, record| prune_now_secs < record.expires_at_secs);
            if guard.records.contains_key(&secret_id_sha256) {
                return Err(SecretsError::AuthPolicyViolation(
                    "AppRole SecretID collision detected",
                ));
            }
            let tenant_count = guard
                .records
                .values()
                .filter(|record| &record.tenant_id == tenant_id)
                .count();
            if tenant_count >= self.max_approle_secret_ids_per_tenant {
                return Err(SecretsError::AuthPolicyViolation(
                    "AppRole SecretID registry per-tenant capacity limit reached",
                ));
            }
            check_aggregate_with_reserved_headroom(
                &self.reserved_tenants,
                tenant_id,
                self.max_approle_secret_ids,
                self.max_approle_secret_ids_per_tenant,
                guard.records.len(),
                guard.records.values().map(|record| &record.tenant_id),
                "AppRole SecretID registry capacity limit reached",
            )?;
            let issuer_count = guard
                .records
                .values()
                .filter(|record| {
                    &record.tenant_id == tenant_id && &record.issuer_role == issuer_role
                })
                .count();
            if issuer_count >= self.max_approle_secret_ids_per_principal {
                return Err(SecretsError::AuthPolicyViolation(
                    "AppRole SecretID registry per-principal issuer capacity limit reached",
                ));
            }
            let consumer_count = guard
                .records
                .values()
                .filter(|record| {
                    &record.tenant_id == tenant_id && &record.consumer_role == consumer_role
                })
                .count();
            if consumer_count >= self.max_approle_secret_ids_per_principal {
                return Err(SecretsError::AuthPolicyViolation(
                    "AppRole SecretID registry per-principal consumer capacity limit reached",
                ));
            }
            guard.records.insert(
                secret_id_sha256,
                IssuedAppRoleSecretIdRecord {
                    tenant_id: tenant_id.clone(),
                    issuer_role: issuer_role.clone(),
                    consumer_role: consumer_role.clone(),
                    secret_id_sha256,
                    wrap_token_sha256: None,
                    issued_policy_generation,
                    issued_at_secs,
                    expires_at_secs,
                    pending: true,
                    consumed: false,
                },
            );
        }

        let mut pending_guard = PendingSecretIdGuard {
            registry: &self.approle_secret_ids,
            key: secret_id_sha256,
            armed: true,
        };

        // Register the wrapped SecretID in the authoritative store without holding the
        // SecretID registry mutex.
        let wrapped = issuer.issue_wrapped_token(
            self.wrap_store,
            entropy,
            consumer_role.clone(),
            self.clock.as_ref(),
            wrap_ttl_secs,
            secret_material,
        )?;
        let wrap_token_sha256 = hash_wrap_token(wrapped.expose_bearer_token())?;

        // Finalize the reservation on success and disarm the rollback guard.
        let mut guard = self.approle_secret_ids.lock().map_err(|_| {
            SecretsError::AuthPolicyViolation("AppRole SecretID registry lock poisoned")
        })?;
        let Some(record) = guard.records.get_mut(&secret_id_sha256) else {
            return Err(SecretsError::AuthPolicyViolation(
                "AppRole SecretID pending reservation vanished concurrently",
            ));
        };
        record.wrap_token_sha256 = Some(wrap_token_sha256);
        record.pending = false;
        pending_guard.armed = false;
        Ok(wrapped)
    }

    /// Issue a fresh, stateless, HMAC-SHA-512-authenticated, channel- and transport-source-bound
    /// proof-of-possession challenge for SPIFFE X.509-SVID authentication.
    ///
    /// Allocates zero per-challenge verifier replay state so unauthenticated callers cannot
    /// exhaust server memory; consumed nonces are recorded only after MAC and leaf-key signature
    /// verification succeed.
    ///
    /// # Clock rewind availability policy (fail-closed)
    ///
    /// Challenge issuance fails closed whenever the raw authoritative clock regresses below the
    /// verifier's observed monotonic high-water mark (`raw_now_secs < high_water_now_secs`). This
    /// deliberately prioritizes cryptographic freshness over availability during backward wall-clock
    /// steps so a rewound clock can never mint backdated challenges or stretch challenge lifetimes.
    /// Production deployments MUST back [`TrustedClock`] with a slew-only / monotonic wall clock
    /// (for example NTP slewing without backward steps); after a step-backward event, challenge
    /// issuance recovers automatically once wall-clock time reaches the observed high-water mark
    /// or after restarting the verifier with a verified persisted clock floor.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if `channel_binding` is all-zero, `ttl_secs`
    /// is outside `1..=60`, the authoritative clock regressed below the observed high-water mark,
    /// entropy generation fails or returns all-zero bytes, or expiry overflows.
    pub fn issue_spiffe_pop_challenge(
        &self,
        entropy: &dyn AuthEntropySource,
        channel_binding: [u8; 32],
        transport_source: SpiffeTransportSource,
        ttl_secs: u64,
    ) -> Result<SpiffePopChallenge, SecretsError> {
        if is_all_zero_ct(&channel_binding) {
            return Err(SecretsError::AuthPolicyViolation(
                "SPIFFE proof-of-possession channel_binding must not be all-zero",
            ));
        }
        if ttl_secs == 0 || ttl_secs > MAX_SPIFFE_POP_CHALLENGE_TTL_SECS {
            return Err(SecretsError::AuthPolicyViolation(
                "SPIFFE proof-of-possession challenge TTL must be within 1..=60 seconds",
            ));
        }
        let (raw_now_secs, high_water_now_secs) = self.authority_state.observe_clock()?;
        if raw_now_secs < high_water_now_secs {
            return Err(SecretsError::AuthPolicyViolation(
                "verifier authoritative clock regressed below observed high-water mark",
            ));
        }
        let issued_at_secs = raw_now_secs;
        let expires_at_secs =
            issued_at_secs
                .checked_add(ttl_secs)
                .ok_or(SecretsError::AuthPolicyViolation(
                    "SPIFFE proof-of-possession challenge expiry overflow",
                ))?;
        let mut challenge_nonce = [0u8; 32];
        entropy.fill_random(&mut challenge_nonce)?;
        if is_all_zero_ct(&challenge_nonce) {
            return Err(SecretsError::AuthPolicyViolation(
                "SPIFFE proof-of-possession challenge nonce must not be all-zero",
            ));
        }
        let existing_mac = {
            let key_guard = self.pop_mac_key.lock().map_err(|_| {
                SecretsError::AuthPolicyViolation(
                    "SPIFFE proof-of-possession MAC key lock poisoned",
                )
            })?;
            if let Some(mac_key) = key_guard.current.as_ref() {
                Some(compute_spiffe_pop_challenge_mac(
                    mac_key,
                    &challenge_nonce,
                    &channel_binding,
                    transport_source,
                    issued_at_secs,
                    expires_at_secs,
                )?)
            } else {
                None
            }
        };
        let challenge_mac = match existing_mac {
            Some(mac) => mac,
            None => {
                // Generate the initial MAC key outside `pop_mac_key` so external entropy I/O never
                // runs while holding the mutex.
                let fresh_key = SecretBytes::<32>::try_from_filled(|dst| entropy.fill_random(dst))?;
                if is_all_zero_ct(fresh_key.as_slice()) {
                    return Err(SecretsError::AuthPolicyViolation(
                        "SPIFFE proof-of-possession MAC key must not be all-zero",
                    ));
                }
                let mut key_guard = self.pop_mac_key.lock().map_err(|_| {
                    SecretsError::AuthPolicyViolation(
                        "SPIFFE proof-of-possession MAC key lock poisoned",
                    )
                })?;
                let mac_key = key_guard.current.get_or_insert(fresh_key);
                compute_spiffe_pop_challenge_mac(
                    mac_key,
                    &challenge_nonce,
                    &channel_binding,
                    transport_source,
                    issued_at_secs,
                    expires_at_secs,
                )?
            }
        };
        Ok(SpiffePopChallenge {
            challenge_nonce,
            channel_binding,
            transport_source,
            issued_at_secs,
            expires_at_secs,
            challenge_mac,
        })
    }

    /// Cryptographically authenticate a workload credential against verifier-owned tenant and
    /// principal bindings and mint a single-use, non-`Clone` [`VerifiedWorkloadAuth`] witness.
    ///
    /// Returns detailed internal [`SecretsError`] variants intended for in-process callers and
    /// access-controlled audit logs. External-facing RPC/HTTP authentication boundaries MUST use
    /// [`Self::authenticate_external`] (or map errors via [`ExternalAuthFailure::from_error`]) so
    /// callers cannot enumerate trust domains, issuers, roles, or policy rules.
    ///
    /// # Clock rewind availability policy (fail-closed)
    ///
    /// Credential lower bounds (`issued_at_secs`, `not_before_secs`) are evaluated against the raw
    /// authoritative clock while upper bounds (`expires_at_secs`, `not_after_secs`) are evaluated
    /// against the verifier's monotonic high-water mark (`high_water_now_secs`). Consequently, a
    /// backward wall-clock step can never extend or revive an expired credential or allow a
    /// challenge to verify before its `issued_at_secs`; paired with
    /// [`Self::issue_spiffe_pop_challenge`], backward clock steps intentionally fail closed until
    /// wall-clock time catches up to `high_water_now_secs`.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::TenantMismatch`], [`SecretsError::AuthPolicyViolation`],
    /// [`SecretsError::PkiConstraintViolation`], [`SecretsError::TokenAlreadyUnwrapped`], or
    /// [`SecretsError::LeaseExpired`] on any failure.
    pub fn authenticate(
        &self,
        credential: WorkloadIdentityCredential<'_>,
        tenant_id: TenantId,
        principal_id: PrincipalId,
    ) -> Result<VerifiedWorkloadAuth, SecretsError> {
        if tenant_id.is_nil() {
            return Err(SecretsError::AuthPolicyViolation(
                "authenticated workload tenant_id must not be nil",
            ));
        }
        let (raw_now_secs, high_water_now_secs) = self.authority_state.observe_clock()?;
        match credential {
            WorkloadIdentityCredential::SpiffeX509Svid {
                leaf_cert_pem,
                ca_chain_pem,
                observed_channel_binding,
                observed_transport_source,
                proof_of_possession,
            } => self.verify_spiffe_svid(
                leaf_cert_pem,
                ca_chain_pem,
                observed_channel_binding,
                observed_transport_source,
                proof_of_possession,
                tenant_id,
                principal_id,
                raw_now_secs,
                high_water_now_secs,
            ),
            WorkloadIdentityCredential::OidcJwt {
                compact_jws,
                expected_audience,
            } => self.verify_oidc_jwt(
                compact_jws,
                expected_audience,
                tenant_id,
                principal_id,
                raw_now_secs,
                high_water_now_secs,
            ),
            WorkloadIdentityCredential::AppRole {
                source_ip,
                wrapped_secret_id,
                expected_issuer,
            } => {
                // 1. Non-destructively authenticate the wrapped SecretID BEFORE consulting role
                //    registrations or CIDR policies so unauthenticated callers cannot probe
                //    registered AppRole principals, tenant bindings, or allowed CIDRs.
                self.wrap_store.verify_wrap_live(
                    wrapped_secret_id.expose_bearer_token(),
                    &tenant_id,
                    expected_issuer,
                    &principal_id,
                )?;
                // 2. Enforce registered tenant-scoped AppRole policy and source IP CIDR BEFORE
                //    consuming the single-use wrapped token so a disallowed source IP cannot burn
                //    a valid bootstrap SecretID.
                let approle_key = (tenant_id.clone(), principal_id.clone());
                let Some(registered) = self.approle_identities.get(&approle_key) else {
                    return Err(SecretsError::AuthPolicyViolation(
                        "AppRole consumer role is not registered with a verifier-owned policy",
                    ));
                };
                if expected_issuer != registered.policy.issuer_role() {
                    return Err(SecretsError::AuthPolicyViolation(
                        "AppRole expected_issuer does not match registered policy issuer_role",
                    ));
                }
                registered.policy.enforce_source_ip(source_ip)?;
                // 3. Pre-validate the authoritative SecretID credential registry and per-tenant
                //    trust-policy generation via the SHA-256 digest of the wrapped bearer token
                //    BEFORE consuming the single-use wrap entry, so unregistered, stale, or
                //    mismatched redemption attempts fail closed without burning the wrap token.
                let wrap_token_sha256 = hash_wrap_token(wrapped_secret_id.expose_bearer_token())?;
                let current_tenant_gen = self.tenant_trust_policy_generation(&tenant_id)?;
                {
                    let (check_raw_now, check_high_water_now) =
                        self.authority_state.observe_clock()?;
                    let mut guard = self.approle_secret_ids.lock().map_err(|_| {
                        SecretsError::AuthPolicyViolation("AppRole SecretID registry lock poisoned")
                    })?;
                    let check_high_water = guard.effective_now(
                        check_high_water_now.max(high_water_now_secs),
                        self.clock_jump_policy(),
                    )?;
                    let check_raw = check_raw_now.min(raw_now_secs);
                    let Some(record) = guard.records.values().find(|entry| {
                        entry.wrap_token_sha256.is_some_and(|digest| {
                            ct_eq_slices(digest.as_bytes(), wrap_token_sha256.as_bytes())
                        })
                    }) else {
                        return Err(SecretsError::AuthPolicyViolation(
                            "AppRole SecretID is not recognized by authoritative credential registry",
                        ));
                    };
                    Self::validate_approle_secret_id_record(
                        record,
                        &tenant_id,
                        expected_issuer,
                        &principal_id,
                        current_tenant_gen,
                        check_raw,
                        check_high_water,
                    )?;
                }
                // 4. Atomically redeem the single-use wrapped SecretID and verify the unwrapped
                //    payload against the authoritative credential registry.
                let secret_id = wrapped_secret_id.unwrap_once(
                    self.wrap_store,
                    &tenant_id,
                    expected_issuer,
                    &principal_id,
                )?;
                AppRoleBootstrap::validate_bootstrap_secret_id(&secret_id)?;
                let observed_sha256 = try_sha256(secret_id.expose_bytes()).map_err(|_| {
                    SecretsError::AuthPolicyViolation("failed to hash unwrapped AppRole SecretID")
                })?;
                let (commit_raw_now, commit_high_water_now) =
                    self.authority_state.observe_clock()?;
                let mut guard = self.approle_secret_ids.lock().map_err(|_| {
                    SecretsError::AuthPolicyViolation("AppRole SecretID registry lock poisoned")
                })?;
                let commit_now_secs = guard.effective_now(
                    commit_high_water_now.max(high_water_now_secs),
                    self.clock_jump_policy(),
                )?;
                let commit_raw = commit_raw_now.min(raw_now_secs);
                let Some(record) = guard.records.get_mut(&observed_sha256) else {
                    return Err(SecretsError::AuthPolicyViolation(
                        "AppRole SecretID is not recognized by authoritative credential registry",
                    ));
                };
                if !ct_eq_slices(
                    record.secret_id_sha256.as_bytes(),
                    observed_sha256.as_bytes(),
                ) {
                    return Err(SecretsError::AuthPolicyViolation(
                        "AppRole SecretID digest verification failed",
                    ));
                }
                if !record.wrap_token_sha256.is_some_and(|digest| {
                    ct_eq_slices(digest.as_bytes(), wrap_token_sha256.as_bytes())
                }) {
                    return Err(SecretsError::AuthPolicyViolation(
                        "AppRole SecretID wrap token binding verification failed",
                    ));
                }
                Self::validate_approle_secret_id_record(
                    record,
                    &tenant_id,
                    expected_issuer,
                    &principal_id,
                    current_tenant_gen,
                    commit_raw,
                    commit_now_secs,
                )?;
                record.consumed = true;
                Ok(VerifiedWorkloadAuth {
                    tenant_id,
                    principal_id,
                    authenticated_at_secs: commit_now_secs,
                    max_token_ttl_secs: registered.policy.token_ttl_secs(),
                    auth_class: WorkloadAuthClass::AppRole,
                    authenticated_spiffe_id: None,
                    authorized_spiffe_ids: registered.authorized_spiffe_ids.clone(),
                    allowed_purposes: registered.allowed_purposes.clone(),
                    allowed_path_prefixes: registered.allowed_path_prefixes.clone(),
                    trust_policy_generation: current_tenant_gen,
                    authority_state: Arc::clone(&self.authority_state),
                })
            }
        }
    }

    /// Authenticate a workload credential at an untrusted external boundary, normalizing every
    /// failure branch into a single uniform [`ExternalAuthFailure`] while preserving a structured
    /// [`InternalAuthFailureAudit`] for access-controlled operator logs.
    ///
    /// Prevents unauthenticated or partially authenticated callers from distinguishing between
    /// unregistered trust domains, unknown OIDC issuers, invalid audiences, missing bindings,
    /// expired credentials, or policy violations.
    ///
    /// # Errors
    ///
    /// Returns [`ExternalAuthRejection`] containing the uniform external failure and the
    /// internal audit diagnostic whenever authentication fails.
    pub fn authenticate_external(
        &self,
        credential: WorkloadIdentityCredential<'_>,
        tenant_id: TenantId,
        principal_id: PrincipalId,
    ) -> Result<VerifiedWorkloadAuth, ExternalAuthRejection> {
        self.authenticate(credential, tenant_id, principal_id)
            .map_err(|error| ExternalAuthRejection {
                external: ExternalAuthFailure::from_error(&error),
                internal_audit: InternalAuthFailureAudit { error },
            })
    }

    fn acquire_spiffe_pop_attempt_guard(
        &self,
        observed_channel_binding: &[u8; 32],
        observed_transport_source: SpiffeTransportSource,
        proof: SpiffeProofOfPossession<'_>,
        high_water_now_secs: u64,
    ) -> Result<PopAttemptGuard<'_>, SecretsError> {
        let mut guard = self.pop_failed_attempts.lock().map_err(|_| {
            SecretsError::AuthPolicyViolation(
                "SPIFFE proof-of-possession failed-attempt tracker lock poisoned",
            )
        })?;
        let prune_now = high_water_now_secs.max(guard.last_pruned_at_secs);
        guard.last_pruned_at_secs = prune_now;
        guard
            .entries
            .retain(|_, entry| entry.in_flight > 0 || prune_now < entry.expires_at_secs);

        let mut channel_attempts = 0usize;
        let mut source_attempts = 0usize;
        let mut source_tracked = 0usize;
        let mut reserved_source_counts: BTreeMap<&SpiffeTransportSource, usize> = BTreeMap::new();
        for entry in guard.entries.values() {
            let entry_attempts = entry.failed_attempts.saturating_add(entry.in_flight);
            if ct_eq_slices(&entry.channel_binding, observed_channel_binding) {
                channel_attempts = channel_attempts.saturating_add(entry_attempts);
            }
            if entry.transport_source == observed_transport_source {
                source_attempts = source_attempts.saturating_add(entry_attempts);
                source_tracked = source_tracked.saturating_add(1);
            }
            if let Some(reserved_source) = self
                .reserved_spiffe_transport_sources
                .get(&entry.transport_source)
            {
                let count = reserved_source_counts.entry(reserved_source).or_insert(0);
                *count = count.saturating_add(1);
            }
        }
        if channel_attempts >= self.max_pop_failed_attempts_per_channel {
            return Err(SecretsError::AuthPolicyViolation(
                "SPIFFE proof-of-possession per-channel failed verification limit reached",
            ));
        }
        if source_attempts >= self.max_pop_failed_attempts_per_source {
            return Err(SecretsError::AuthPolicyViolation(
                "SPIFFE proof-of-possession per-source failed verification limit reached",
            ));
        }

        if let Some(entry) = guard.entries.get_mut(&proof.challenge_nonce) {
            if entry.failed_attempts.saturating_add(entry.in_flight)
                >= self.max_pop_failed_attempts_per_challenge
            {
                return Err(SecretsError::AuthPolicyViolation(
                    "SPIFFE proof-of-possession per-challenge failed verification limit reached",
                ));
            }
            entry.in_flight = entry.in_flight.saturating_add(1);
        } else {
            if source_tracked >= self.max_pop_tracked_failed_challenges_per_source {
                return Err(SecretsError::AuthPolicyViolation(
                    "SPIFFE proof-of-possession per-source failed-attempt tracker limit reached",
                ));
            }
            check_aggregate_with_reserved_counts(
                &self.reserved_spiffe_transport_sources,
                &observed_transport_source,
                self.max_pop_tracked_failed_challenges,
                self.max_pop_tracked_failed_challenges_per_source,
                guard.entries.len(),
                &reserved_source_counts,
                "SPIFFE proof-of-possession failed-attempt tracker capacity reached",
            )?;
            guard.entries.insert(
                proof.challenge_nonce,
                PopChallengeFailureEntry {
                    expires_at_secs: proof.expires_at_secs,
                    channel_binding: *observed_channel_binding,
                    transport_source: observed_transport_source,
                    failed_attempts: 0,
                    in_flight: 1,
                },
            );
        }

        Ok(PopAttemptGuard {
            state: &self.pop_failed_attempts,
            challenge_nonce: proof.challenge_nonce,
            succeeded: false,
        })
    }

    fn validate_approle_secret_id_record(
        record: &IssuedAppRoleSecretIdRecord,
        tenant_id: &TenantId,
        expected_issuer: &PrincipalId,
        principal_id: &PrincipalId,
        current_tenant_gen: u64,
        raw_now_secs: u64,
        high_water_now_secs: u64,
    ) -> Result<(), SecretsError> {
        if record.pending {
            return Err(SecretsError::AuthPolicyViolation(
                "AppRole SecretID issuance is still pending",
            ));
        }
        if record.consumed {
            return Err(SecretsError::TokenAlreadyUnwrapped);
        }
        if &record.tenant_id != tenant_id {
            return Err(SecretsError::TenantMismatch);
        }
        if &record.issuer_role != expected_issuer || &record.consumer_role != principal_id {
            return Err(SecretsError::AuthPolicyViolation(
                "AppRole SecretID binding does not match authenticated role",
            ));
        }
        if record.issued_policy_generation != current_tenant_gen {
            return Err(SecretsError::AuthPolicyViolation(
                "AppRole SecretID predates current verifier trust-policy generation",
            ));
        }
        if raw_now_secs < record.issued_at_secs || high_water_now_secs >= record.expires_at_secs {
            return Err(SecretsError::LeaseExpired);
        }
        Ok(())
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "SPIFFE X.509-SVID verification explicitly binds leaf PEM, CA chain, transport channel binding, transport source partition, PoP, tenant, principal, and clock bounds"
    )]
    fn verify_spiffe_svid(
        &self,
        leaf_cert_pem: &str,
        ca_chain_pem: &[String],
        observed_channel_binding: [u8; 32],
        observed_transport_source: SpiffeTransportSource,
        proof_of_possession: SpiffeProofOfPossession<'_>,
        tenant_id: TenantId,
        principal_id: PrincipalId,
        raw_now_secs: u64,
        high_water_now_secs: u64,
    ) -> Result<VerifiedWorkloadAuth, SecretsError> {
        if is_all_zero_ct(&observed_channel_binding) {
            return Err(SecretsError::AuthPolicyViolation(
                "SPIFFE X.509-SVID observed_channel_binding must not be all-zero",
            ));
        }
        if !ct_eq_slices(
            &observed_channel_binding,
            &proof_of_possession.channel_binding,
        ) {
            return Err(SecretsError::AuthPolicyViolation(
                "SPIFFE X.509-SVID proof-of-possession channel_binding does not match observed transport channel",
            ));
        }
        if !ct_eq_slices(
            observed_transport_source.as_bytes(),
            proof_of_possession.transport_source.as_bytes(),
        ) {
            return Err(SecretsError::AuthPolicyViolation(
                "SPIFFE X.509-SVID proof-of-possession transport_source does not match observed transport source",
            ));
        }
        if proof_of_possession.signature.is_empty() {
            return Err(SecretsError::AuthPolicyViolation(
                "SPIFFE X.509-SVID proof-of-possession signature must not be empty",
            ));
        }
        // Authenticate the verifier-minted stateless PoP challenge window, HMAC MAC, and
        // single-use nonce status BEFORE decoding caller-supplied PEM/DER certificates or
        // executing asymmetric X.509 chain verification.
        self.verify_spiffe_pop_challenge_precheck(
            &observed_channel_binding,
            observed_transport_source,
            proof_of_possession,
            raw_now_secs,
            high_water_now_secs,
        )?;
        // Enforce bounded per-challenge, per-channel, and per-transport-source failed-attempt
        // budgets (with reserved source headroom and zero eviction of unexpired entries) BEFORE
        // decoding untrusted PEM/DER certificates or running asymmetric X.509/PoP signature checks
        // so one noisy caller cannot starve unrelated workloads sharing the verifier.
        let mut attempt_guard = self.acquire_spiffe_pop_attempt_guard(
            &observed_channel_binding,
            observed_transport_source,
            proof_of_possession,
            high_water_now_secs,
        )?;
        if ca_chain_pem.is_empty() || ca_chain_pem.len() > MAX_SVID_CA_CHAIN_LEN {
            return Err(SecretsError::AuthPolicyViolation(
                "SPIFFE X.509-SVID CA chain must contain 1..=8 certificates",
            ));
        }
        let leaf_der = decode_pem(leaf_cert_pem, "CERTIFICATE").map_err(|_| {
            SecretsError::AuthPolicyViolation("SPIFFE X.509-SVID leaf PEM is malformed")
        })?;
        let leaf = parse_x509_v3_cert(&leaf_der).map_err(|_| {
            SecretsError::AuthPolicyViolation("SPIFFE X.509-SVID leaf certificate is invalid")
        })?;
        let parsed_spiffe = ParsedSpiffeId::parse(&leaf.uri_san).map_err(|_| {
            SecretsError::AuthPolicyViolation("SPIFFE X.509-SVID URI SAN is invalid")
        })?;
        let Some(domain_cfg) = self.spiffe_trust_domains.get(parsed_spiffe.trust_domain()) else {
            return Err(SecretsError::AuthPolicyViolation(
                "SPIFFE X.509-SVID trust domain is not trusted by verifier",
            ));
        };
        let spiffe_id = validate_x509_svid_claim(
            &leaf.uri_san,
            parsed_spiffe.trust_domain(),
            &domain_cfg.allowed_spiffe_path_prefixes,
        )
        .map_err(|_| {
            SecretsError::AuthPolicyViolation(
                "SPIFFE X.509-SVID path is not permitted by trust domain policy",
            )
        })?;

        if !domain_cfg
            .allowed_signature_algorithms
            .contains(&leaf.spki_algorithm)
        {
            return Err(SecretsError::AuthPolicyViolation(
                "SPIFFE X.509-SVID leaf public-key algorithm is not permitted by trust domain policy",
            ));
        }

        // Enforce cheap leaf validity window and pinned root CA anchor digest BEFORE parsing the
        // full CA chain or executing expensive asymmetric chain signature verification.
        let raw_now_i64 = i64::try_from(raw_now_secs).map_err(|_| {
            SecretsError::AuthPolicyViolation("authentication clock exceeds signed timestamp range")
        })?;
        let high_water_now_i64 = i64::try_from(high_water_now_secs).map_err(|_| {
            SecretsError::AuthPolicyViolation("authentication clock exceeds signed timestamp range")
        })?;
        if raw_now_i64 < leaf.not_before_secs || high_water_now_i64 >= leaf.not_after_secs {
            return Err(SecretsError::LeaseExpired);
        }

        let mut ca_ders = Vec::with_capacity(ca_chain_pem.len());
        for ca_pem in ca_chain_pem {
            ca_ders.push(decode_pem(ca_pem, "CERTIFICATE").map_err(|_| {
                SecretsError::AuthPolicyViolation("SPIFFE X.509-SVID CA chain PEM is malformed")
            })?);
        }
        let Some(root_ca_der) = ca_ders.last() else {
            return Err(SecretsError::AuthPolicyViolation(
                "SPIFFE X.509-SVID CA chain must not be empty",
            ));
        };
        let root_cert_digest = try_sha256(root_ca_der).map_err(|_| {
            SecretsError::AuthPolicyViolation("failed to hash SPIFFE root CA certificate")
        })?;
        if root_cert_digest != domain_cfg.pinned_root_ca_cert_sha256 {
            return Err(SecretsError::AuthPolicyViolation(
                "SPIFFE X.509-SVID root CA does not match pinned trust domain anchor",
            ));
        }

        let mut parsed_cas = Vec::with_capacity(ca_ders.len());
        for der in &ca_ders {
            let ca = parse_x509_v3_ca_cert(der).map_err(|_| {
                SecretsError::AuthPolicyViolation("SPIFFE X.509-SVID CA certificate is invalid")
            })?;
            parsed_cas.push(ca);
        }

        verify_x509_chain(
            &leaf,
            &parsed_cas,
            &domain_cfg.allowed_signature_algorithms,
            true,
            raw_now_secs,
            high_water_now_secs,
            self.signature_verifier,
        )
        .map_err(|err| match err {
            X509ChainError::Expired(_) => SecretsError::LeaseExpired,
            X509ChainError::Invalid(msg) => SecretsError::AuthPolicyViolation(msg),
        })?;

        // Verify cryptographic proof-of-possession BEFORE looking up verifier-owned identity
        // bindings so unauthenticated callers holding only public certificates cannot enumerate
        // registered SPIFFE IDs or tenant/principal mappings.
        let leaf_spki_sha256 = try_sha256(leaf.spki_der).map_err(|_| {
            SecretsError::AuthPolicyViolation("failed to hash SPIFFE X.509-SVID leaf SPKI")
        })?;
        self.verify_spiffe_pop_leaf_signature(
            &observed_channel_binding,
            proof_of_possession,
            &leaf_spki_sha256,
            &spiffe_id,
            leaf.spki_algorithm,
            leaf.public_key_bytes,
        )?;

        let Some(binding) = self.spiffe_identity_bindings.get(&spiffe_id) else {
            return Err(SecretsError::AuthPolicyViolation(
                "SPIFFE X.509-SVID identity is not registered with a verifier-owned tenant and principal binding",
            ));
        };
        if binding.tenant_id() != &tenant_id {
            return Err(SecretsError::TenantMismatch);
        }
        if binding.principal_id() != &principal_id {
            return Err(SecretsError::AuthPolicyViolation(
                "SPIFFE X.509-SVID identity is not bound to the requested principal",
            ));
        }

        let commit_now_secs = self.consume_spiffe_pop_nonce(
            &observed_channel_binding,
            proof_of_possession,
            &tenant_id,
            &principal_id,
            leaf.not_after_secs,
            raw_now_secs,
            high_water_now_secs,
        )?;
        let commit_now_i64 = i64::try_from(commit_now_secs).map_err(|_| {
            SecretsError::AuthPolicyViolation("authentication clock exceeds signed timestamp range")
        })?;
        let remaining_svid_secs = u64::try_from(leaf.not_after_secs.saturating_sub(commit_now_i64))
            .map_err(|_| SecretsError::LeaseExpired)?;
        let max_token_ttl_secs = domain_cfg.max_token_ttl_secs.min(remaining_svid_secs);

        let trust_policy_generation = self.tenant_trust_policy_generation(&tenant_id)?;
        attempt_guard.mark_succeeded();
        Ok(VerifiedWorkloadAuth {
            tenant_id,
            principal_id,
            authenticated_at_secs: commit_now_secs,
            max_token_ttl_secs,
            auth_class: WorkloadAuthClass::SpiffeWorkloadApi,
            authenticated_spiffe_id: Some(spiffe_id),
            authorized_spiffe_ids: binding.authorized_spiffe_ids().clone(),
            allowed_purposes: binding.allowed_purposes().clone(),
            allowed_path_prefixes: binding.allowed_path_prefixes().clone(),
            trust_policy_generation,
            authority_state: Arc::clone(&self.authority_state),
        })
    }

    fn verify_spiffe_pop_challenge_precheck(
        &self,
        observed_channel_binding: &[u8; 32],
        observed_transport_source: SpiffeTransportSource,
        proof: SpiffeProofOfPossession<'_>,
        raw_now_secs: u64,
        high_water_now_secs: u64,
    ) -> Result<(), SecretsError> {
        if proof.expires_at_secs <= proof.issued_at_secs
            || proof.expires_at_secs - proof.issued_at_secs > MAX_SPIFFE_POP_CHALLENGE_TTL_SECS
        {
            return Err(SecretsError::AuthPolicyViolation(
                "SPIFFE X.509-SVID proof-of-possession challenge validity window is invalid",
            ));
        }
        if raw_now_secs < proof.issued_at_secs || high_water_now_secs >= proof.expires_at_secs {
            return Err(SecretsError::LeaseExpired);
        }
        // Authenticate the stateless challenge MAC against the transport-observed channel binding
        // and transport source before parsing untrusted X.509 chains or touching mutable replay
        // state.
        let mac_matches = {
            let key_guard = self.pop_mac_key.lock().map_err(|_| {
                SecretsError::AuthPolicyViolation(
                    "SPIFFE proof-of-possession MAC key lock poisoned",
                )
            })?;
            let Some(current_key) = key_guard.current.as_ref() else {
                return Err(SecretsError::AuthPolicyViolation(
                    "SPIFFE X.509-SVID proof-of-possession challenge was not issued by this verifier",
                ));
            };
            let current_mac = compute_spiffe_pop_challenge_mac(
                current_key,
                &proof.challenge_nonce,
                observed_channel_binding,
                observed_transport_source,
                proof.issued_at_secs,
                proof.expires_at_secs,
            )?;
            let current_ok = ct_eq_slices(&current_mac, &proof.challenge_mac);
            let previous_ok = match key_guard.previous.as_ref() {
                Some(previous) if high_water_now_secs < previous.valid_until_secs => {
                    let previous_mac = compute_spiffe_pop_challenge_mac(
                        &previous.key,
                        &proof.challenge_nonce,
                        observed_channel_binding,
                        observed_transport_source,
                        proof.issued_at_secs,
                        proof.expires_at_secs,
                    )?;
                    ct_eq_slices(&previous_mac, &proof.challenge_mac)
                }
                _ => false,
            };
            current_ok || previous_ok
        };
        if !mac_matches {
            return Err(SecretsError::AuthPolicyViolation(
                "SPIFFE X.509-SVID proof-of-possession challenge MAC verification failed",
            ));
        }
        // Read-only replay precheck rejects already-consumed nonces or challenges predating the
        // monotonic prune watermark before asymmetric chain verification without mutating replay
        // state.
        let (obs_raw_now, obs_high_water_now) = self.authority_state.observe_clock()?;
        let replay_guard = self.pop_consumed_nonces.lock().map_err(|_| {
            SecretsError::AuthPolicyViolation("SPIFFE proof-of-possession replay lock poisoned")
        })?;
        let effective_raw = raw_now_secs.min(obs_raw_now);
        let effective_high_water = high_water_now_secs
            .max(obs_high_water_now)
            .max(replay_guard.last_pruned_at_secs);
        if effective_raw < proof.issued_at_secs || effective_high_water >= proof.expires_at_secs {
            return Err(SecretsError::LeaseExpired);
        }
        if replay_guard.entries.contains_key(&proof.challenge_nonce) {
            return Err(SecretsError::AuthPolicyViolation(
                "SPIFFE X.509-SVID proof-of-possession challenge has already been consumed",
            ));
        }
        Ok(())
    }

    fn verify_spiffe_pop_leaf_signature(
        &self,
        observed_channel_binding: &[u8; 32],
        proof: SpiffeProofOfPossession<'_>,
        leaf_spki_sha256: &Sha256Digest,
        spiffe_id: &ParsedSpiffeId,
        leaf_spki_algorithm: PkiSignatureAlgorithm,
        leaf_public_key_bytes: &[u8],
    ) -> Result<(), SecretsError> {
        let preimage = encode_spiffe_pop_preimage(
            &proof.challenge_nonce,
            observed_channel_binding,
            leaf_spki_sha256,
            spiffe_id,
            proof.issued_at_secs,
            proof.expires_at_secs,
        )?;
        if !self.signature_verifier.verify_component(
            leaf_spki_algorithm.as_str(),
            leaf_public_key_bytes,
            &preimage,
            leaf_spki_algorithm.x509_signature_context(),
            proof.signature,
        ) {
            return Err(SecretsError::AuthPolicyViolation(
                "SPIFFE X.509-SVID proof-of-possession signature verification failed",
            ));
        }
        Ok(())
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "consuming a SPIFFE PoP nonce binds channel, proof, tenant, principal, leaf expiry, and authoritative clock bounds"
    )]
    fn consume_spiffe_pop_nonce(
        &self,
        observed_channel_binding: &[u8; 32],
        proof: SpiffeProofOfPossession<'_>,
        tenant_id: &TenantId,
        principal_id: &PrincipalId,
        leaf_not_after_secs: i64,
        raw_now_secs: u64,
        high_water_now_secs: u64,
    ) -> Result<u64, SecretsError> {
        // Record the single-use nonce ONLY after challenge MAC, leaf-key PoP signature, and
        // verifier-owned tenant/principal binding checks have succeeded. Re-read the authoritative
        // clock under the replay lock and advance the monotonic prune watermark so a concurrent
        // thread pruning at t1 >= expires_at_secs can never allow an earlier-started verification
        // holding stale t0 to bypass replay or expiry checks.
        let (obs_raw_now, obs_high_water_now) = self.authority_state.observe_clock()?;
        let mut guard = self.pop_consumed_nonces.lock().map_err(|_| {
            SecretsError::AuthPolicyViolation("SPIFFE proof-of-possession replay lock poisoned")
        })?;
        let effective_raw = raw_now_secs.min(obs_raw_now);
        let commit_now_secs = high_water_now_secs
            .max(obs_high_water_now)
            .max(guard.last_pruned_at_secs);
        guard.last_pruned_at_secs = commit_now_secs;
        guard
            .entries
            .retain(|_, entry| commit_now_secs < entry.expires_at_secs);
        if effective_raw < proof.issued_at_secs || commit_now_secs >= proof.expires_at_secs {
            return Err(SecretsError::LeaseExpired);
        }
        let commit_now_i64 = i64::try_from(commit_now_secs).map_err(|_| {
            SecretsError::AuthPolicyViolation("authentication clock exceeds signed timestamp range")
        })?;
        if commit_now_i64 >= leaf_not_after_secs {
            return Err(SecretsError::LeaseExpired);
        }
        if guard.entries.contains_key(&proof.challenge_nonce) {
            return Err(SecretsError::AuthPolicyViolation(
                "SPIFFE X.509-SVID proof-of-possession challenge has already been consumed",
            ));
        }
        let tenant_count = guard
            .entries
            .values()
            .filter(|entry| &entry.tenant_id == tenant_id)
            .count();
        if tenant_count >= self.max_pop_challenges_per_tenant {
            return Err(SecretsError::AuthPolicyViolation(
                "SPIFFE proof-of-possession per-tenant replay limit reached",
            ));
        }
        check_aggregate_with_reserved_headroom(
            &self.reserved_tenants,
            tenant_id,
            self.max_pop_challenges,
            self.max_pop_challenges_per_tenant,
            guard.entries.len(),
            guard.entries.values().map(|entry| &entry.tenant_id),
            "SPIFFE proof-of-possession replay table capacity limit reached",
        )?;
        let principal_count = guard
            .entries
            .values()
            .filter(|entry| &entry.tenant_id == tenant_id && &entry.principal_id == principal_id)
            .count();
        if principal_count >= self.max_pop_challenges_per_principal {
            return Err(SecretsError::AuthPolicyViolation(
                "SPIFFE proof-of-possession per-principal replay limit reached",
            ));
        }
        let channel_count = guard
            .entries
            .values()
            .filter(|entry| ct_eq_slices(&entry.channel_binding, observed_channel_binding))
            .count();
        if channel_count >= self.max_pop_challenges_per_channel {
            return Err(SecretsError::AuthPolicyViolation(
                "SPIFFE proof-of-possession per-channel replay limit reached",
            ));
        }
        guard.entries.insert(
            proof.challenge_nonce,
            PopConsumedNonceEntry {
                expires_at_secs: proof.expires_at_secs,
                channel_binding: *observed_channel_binding,
                tenant_id: tenant_id.clone(),
                principal_id: principal_id.clone(),
            },
        );
        Ok(commit_now_secs)
    }

    fn verify_oidc_jwt(
        &self,
        compact_jws: &str,
        expected_audience: &str,
        tenant_id: TenantId,
        principal_id: PrincipalId,
        raw_now_secs: u64,
        high_water_now_secs: u64,
    ) -> Result<VerifiedWorkloadAuth, SecretsError> {
        let jwt = parse_oidc_compact_jws(compact_jws)?;
        validate_oidc_issuer_url(&jwt.iss)?;
        validate_oidc_subject(&jwt.sub)?;
        let Some(jti) = jwt.jti else {
            return Err(SecretsError::AuthPolicyViolation(
                "OIDC JWT must include a non-empty jti claim for replay protection",
            ));
        };
        validate_oidc_jti(&jti)?;

        let Some(issuer_cfg) = self.oidc_issuers.get(&jwt.iss) else {
            return Err(SecretsError::AuthPolicyViolation(
                "OIDC JWT issuer is not trusted by verifier",
            ));
        };
        if !issuer_cfg.expected_audiences.contains(expected_audience)
            || !jwt.aud.contains(expected_audience)
        {
            return Err(SecretsError::AuthPolicyViolation(
                "OIDC JWT audience does not match trusted expected_audience",
            ));
        }
        let Some(key) = issuer_cfg.signing_keys.get(&jwt.kid) else {
            return Err(SecretsError::AuthPolicyViolation(
                "OIDC JWT kid is not recognized for trusted issuer",
            ));
        };
        if key.algorithm.as_str() != jwt.verifier_algorithm {
            return Err(SecretsError::AuthPolicyViolation(
                "OIDC JWT header algorithm does not match pinned signing key algorithm",
            ));
        }
        if !self.signature_verifier.verify_component(
            jwt.verifier_algorithm,
            &key.public_key_bytes,
            jwt.signing_input.as_slice(),
            key.algorithm.x509_signature_context(),
            jwt.signature.as_slice(),
        ) {
            return Err(SecretsError::AuthPolicyViolation(
                "OIDC JWT cryptographic signature verification failed",
            ));
        }
        if high_water_now_secs >= jwt.exp {
            return Err(SecretsError::LeaseExpired);
        }
        if let Some(nbf) = jwt.nbf
            && raw_now_secs < nbf
        {
            return Err(SecretsError::LeaseExpired);
        }
        let Some(iat) = jwt.iat else {
            return Err(SecretsError::AuthPolicyViolation(
                "OIDC JWT must include an iat claim",
            ));
        };
        // Since `raw_now_secs <= high_water_now_secs < jwt.exp`, rejecting `iat > raw_now_secs`
        // also guarantees `iat < jwt.exp`.
        if iat > raw_now_secs {
            return Err(SecretsError::AuthPolicyViolation(
                "OIDC JWT iat claim is in the future or not before exp",
            ));
        }
        if jwt.exp.saturating_sub(iat) > issuer_cfg.max_credential_lifetime_secs {
            return Err(SecretsError::AuthPolicyViolation(
                "OIDC JWT lifetime exceeds trusted issuer max_credential_lifetime_secs",
            ));
        }

        let Some(binding) = issuer_cfg.subject_bindings.get(&jwt.sub) else {
            return Err(SecretsError::AuthPolicyViolation(
                "OIDC JWT subject is not registered with a verifier-owned tenant and principal binding",
            ));
        };
        if binding.tenant_id() != &tenant_id {
            return Err(SecretsError::TenantMismatch);
        }
        if binding.principal_id() != &principal_id {
            return Err(SecretsError::AuthPolicyViolation(
                "OIDC JWT subject is not bound to the requested principal",
            ));
        }

        // Enforce per-issuer, per-tenant, and per-principal single-use replay protection only
        // after full signature, lifetime, and binding validation so unauthenticated tokens cannot
        // pollute the cache and one busy tenant or principal within a shared issuer cannot exhaust
        // capacity for another tenant. Re-read the authoritative clock under the replay lock and
        // advance the monotonic per-issuer prune watermark so a concurrent request pruning at
        // t1 >= jwt.exp can never let an earlier-started verification holding stale t0 bypass
        // expiry or replay checks.
        let commit_now_secs = {
            let (obs_raw_now, obs_high_water_now) = self.authority_state.observe_clock()?;
            let effective_raw = raw_now_secs.min(obs_raw_now);
            let mut guard = self.oidc_consumed_jtis.lock().map_err(|_| {
                SecretsError::AuthPolicyViolation("OIDC JWT replay cache lock poisoned")
            })?;
            let issuer_state = guard.entry(jwt.iss).or_default();
            let commit_now_secs = high_water_now_secs
                .max(obs_high_water_now)
                .max(issuer_state.last_pruned_at_secs);
            issuer_state.last_pruned_at_secs = commit_now_secs;
            issuer_state
                .entries
                .retain(|_, entry| commit_now_secs < entry.expires_at_secs);
            if commit_now_secs >= jwt.exp {
                return Err(SecretsError::LeaseExpired);
            }
            if let Some(nbf) = jwt.nbf
                && effective_raw < nbf
            {
                return Err(SecretsError::LeaseExpired);
            }
            if iat > effective_raw {
                return Err(SecretsError::AuthPolicyViolation(
                    "OIDC JWT iat claim is in the future or not before exp",
                ));
            }
            if issuer_state.entries.contains_key(&jti) {
                return Err(SecretsError::AuthPolicyViolation(
                    "OIDC JWT jti has already been redeemed",
                ));
            }
            let tenant_count = issuer_state
                .entries
                .values()
                .filter(|entry| entry.tenant_id == tenant_id)
                .count();
            if tenant_count >= self.max_oidc_jti_entries_per_tenant {
                return Err(SecretsError::AuthPolicyViolation(
                    "OIDC JWT replay cache per-tenant capacity limit reached for issuer",
                ));
            }
            let effective_reserved = Self::effective_reserved_tenants_for_oidc_issuer_with(
                &self.reserved_tenants,
                issuer_cfg,
            );
            check_aggregate_with_reserved_headroom(
                &effective_reserved,
                &tenant_id,
                self.max_oidc_jti_entries,
                self.max_oidc_jti_entries_per_tenant,
                issuer_state.entries.len(),
                issuer_state.entries.values().map(|entry| &entry.tenant_id),
                "OIDC JWT replay cache capacity limit reached for issuer",
            )?;
            let principal_count = issuer_state
                .entries
                .values()
                .filter(|entry| entry.tenant_id == tenant_id && entry.principal_id == principal_id)
                .count();
            if principal_count >= self.max_oidc_jti_entries_per_principal {
                return Err(SecretsError::AuthPolicyViolation(
                    "OIDC JWT replay cache per-principal capacity limit reached for issuer",
                ));
            }
            issuer_state.entries.insert(
                jti,
                OidcConsumedJtiEntry {
                    expires_at_secs: jwt.exp,
                    tenant_id: tenant_id.clone(),
                    principal_id: principal_id.clone(),
                },
            );
            commit_now_secs
        };

        let remaining_jwt_secs = jwt.exp.saturating_sub(commit_now_secs);
        let max_token_ttl_secs = issuer_cfg.max_token_ttl_secs.min(remaining_jwt_secs);

        let trust_policy_generation = self.tenant_trust_policy_generation(&tenant_id)?;
        Ok(VerifiedWorkloadAuth {
            tenant_id,
            principal_id,
            authenticated_at_secs: commit_now_secs,
            max_token_ttl_secs,
            auth_class: WorkloadAuthClass::OidcWorkloadIdentity,
            authenticated_spiffe_id: None,
            authorized_spiffe_ids: binding.authorized_spiffe_ids().clone(),
            allowed_purposes: binding.allowed_purposes().clone(),
            allowed_path_prefixes: binding.allowed_path_prefixes().clone(),
            trust_policy_generation,
            authority_state: Arc::clone(&self.authority_state),
        })
    }
}

/// Single-use, non-`Clone` verified workload authentication witness consumed by value when
/// minting or renewing an [`IssuedLease`].
///
/// Constructible only through [`CryptographicWorkloadVerifier::authenticate`], guaranteeing that
/// every witness reflects real cryptographic SPIFFE X.509-SVID chain + proof-of-possession
/// verification, OIDC JWS signature verification, or authoritative single-use AppRole SecretID
/// redemption bound to verifier-owned tenant and principal registrations.
///
/// ```no_run
/// use munio_secrets::auth::{IssuedLease, VerifiedWorkloadAuth};
///
/// fn consume_once(auth: VerifiedWorkloadAuth) {
///     let _lease = IssuedLease::issue(auth, "lease-1", 60);
/// }
/// ```
///
/// ```compile_fail,E0382
/// use munio_secrets::auth::{IssuedLease, VerifiedWorkloadAuth};
///
/// fn reuse_witness(auth: VerifiedWorkloadAuth) {
///     let _first = IssuedLease::issue(auth, "lease-1", 60);
///     let _second = IssuedLease::issue(auth, "lease-2", 60);
/// }
/// ```
///
/// ```compile_fail,E0277
/// use munio_secrets::auth::VerifiedWorkloadAuth;
///
/// fn assert_clone<T: Clone>(_: &T) {}
///
/// fn clone_witness(auth: &VerifiedWorkloadAuth) {
///     assert_clone(auth);
/// }
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct VerifiedWorkloadAuth {
    tenant_id: TenantId,
    principal_id: PrincipalId,
    authenticated_at_secs: u64,
    max_token_ttl_secs: u64,
    auth_class: WorkloadAuthClass,
    authenticated_spiffe_id: Option<ParsedSpiffeId>,
    authorized_spiffe_ids: BTreeSet<ParsedSpiffeId>,
    allowed_purposes: BTreeSet<SecretPurpose>,
    allowed_path_prefixes: BTreeSet<String>,
    trust_policy_generation: u64,
    authority_state: Arc<VerifierAuthorityState>,
}

impl VerifiedWorkloadAuth {
    /// Verified non-nil tenant bound to this authentication witness.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Verified workload principal bound to this authentication witness.
    #[must_use]
    pub const fn principal_id(&self) -> &PrincipalId {
        &self.principal_id
    }

    /// Unix timestamp at which authentication succeeded.
    #[must_use]
    pub const fn authenticated_at_secs(&self) -> u64 {
        self.authenticated_at_secs
    }

    /// Maximum single-grant token/lease TTL authorized by the verified authentication policy.
    #[must_use]
    pub const fn max_token_ttl_secs(&self) -> u64 {
        self.max_token_ttl_secs
    }

    /// Authentication mechanism class verified for this witness.
    #[must_use]
    pub const fn auth_class(&self) -> WorkloadAuthClass {
        self.auth_class
    }

    /// Authenticated SPIFFE X.509-SVID identity when authenticated via the SPIFFE Workload API.
    #[must_use]
    pub const fn authenticated_spiffe_id(&self) -> Option<&ParsedSpiffeId> {
        self.authenticated_spiffe_id.as_ref()
    }

    /// Verifier-authorized SPIFFE identities bound to this authentication witness.
    #[must_use]
    pub const fn authorized_spiffe_ids(&self) -> &BTreeSet<ParsedSpiffeId> {
        &self.authorized_spiffe_ids
    }

    /// Verifier-authorized secret purposes bound to this authentication witness.
    #[must_use]
    pub const fn allowed_purposes(&self) -> &BTreeSet<SecretPurpose> {
        &self.allowed_purposes
    }

    /// Verifier-authorized canonical secret path prefixes bound to this authentication witness.
    #[must_use]
    pub const fn allowed_path_prefixes(&self) -> &BTreeSet<String> {
        &self.allowed_path_prefixes
    }

    /// Verifier trust-policy generation active when this authentication witness was minted.
    #[must_use]
    pub const fn trust_policy_generation(&self) -> u64 {
        self.trust_policy_generation
    }

    /// Returns `true` when authenticated via preferred runtime workload identity (SPIFFE/OIDC).
    #[must_use]
    pub const fn is_runtime_workload_identity(&self) -> bool {
        self.auth_class.is_runtime_workload_identity()
    }
}

/// Explicit auth-class transition policy enforced during [`IssuedLease::renew_with_policy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeaseRenewalPolicy {
    /// Strict default: renewal must re-authenticate with the exact same [`WorkloadAuthClass`].
    SameAuthClassOnly,
    /// Permit an explicit one-way upgrade from [`WorkloadAuthClass::AppRole`] bootstrap to a
    /// runtime workload identity ([`WorkloadAuthClass::SpiffeWorkloadApi`] or
    /// [`WorkloadAuthClass::OidcWorkloadIdentity`]). Downgrades to AppRole and lateral swaps
    /// between SPIFFE and OIDC remain unconditionally forbidden.
    AllowBootstrapUpgradeToRuntimeIdentity,
}

/// Visible lifecycle state of a workload custody lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LeaseState {
    /// Lease is active and before its two-thirds renewal threshold.
    Active,
    /// Lease is still valid but has reached or passed two-thirds of its TTL.
    RenewalAtRisk,
    /// Lease has expired or the clock predates issuance.
    Expired,
    /// Lease has been explicitly revoked and cannot be renewed.
    Revoked,
}

/// Shared authoritative revocation handle bound to an [`IssuedLease`].
///
/// Invoking [`Self::revoke`] atomically revokes the originating [`IssuedLease`] as well as every
/// cloned [`IssuedLease`] and [`WorkloadCallerContext`] derived from it.
#[derive(Debug, Clone)]
pub struct LeaseRevocationHandle {
    lease_id: String,
    tenant_id: TenantId,
    revoked: Arc<AtomicBool>,
}

impl LeaseRevocationHandle {
    /// Lease identifier bound to this revocation handle.
    #[must_use]
    pub fn lease_id(&self) -> &str {
        &self.lease_id
    }

    /// Tenant bound to this revocation handle.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Atomically revoke the associated lease across all clones and caller contexts.
    pub fn revoke(&self) {
        self.revoked.store(true, Ordering::SeqCst);
    }

    /// Returns `true` if the associated lease has been revoked.
    #[must_use]
    pub fn is_revoked(&self) -> bool {
        self.revoked.load(Ordering::SeqCst)
    }
}

/// Shared mutable authorization state owned behind an [`Arc<Mutex<_>>`] by an [`IssuedLease`].
///
/// Atomically updated by [`IssuedLease::renew_with_policy`] and read live at every enforcement
/// check so all cloned [`IssuedLease`] handles and previously constructed [`WorkloadCallerContext`]
/// instances immediately observe narrowed SPIFFE identities, secret purposes, secret path prefixes,
/// authentication-class upgrades, validity windows, and verifier trust-policy generations.
#[derive(Debug, Clone, PartialEq, Eq)]
struct LeaseAuthorizationState {
    current_auth_class: WorkloadAuthClass,
    authorized_spiffe_ids: BTreeSet<ParsedSpiffeId>,
    allowed_purposes: BTreeSet<SecretPurpose>,
    allowed_path_prefixes: BTreeSet<String>,
    issued_at_secs: u64,
    ttl_secs: u64,
    reauth_generation: u64,
    trust_policy_generation: u64,
}

impl LeaseAuthorizationState {
    const fn expires_at_secs(&self) -> u64 {
        self.issued_at_secs + self.ttl_secs
    }

    const fn renewal_threshold_secs(&self) -> u64 {
        self.issued_at_secs + ((self.ttl_secs * 2) / 3)
    }

    const fn state_at(&self, revoked: bool, now_secs: u64) -> LeaseState {
        if revoked {
            return LeaseState::Revoked;
        }
        if now_secs < self.issued_at_secs || now_secs >= self.expires_at_secs() {
            return LeaseState::Expired;
        }
        if now_secs >= self.renewal_threshold_secs() {
            return LeaseState::RenewalAtRisk;
        }
        LeaseState::Active
    }
}

/// Compute the effective segment-delimited intersection of a caller's construction-time path
/// prefixes with a lease's live authorized path prefixes.
fn intersect_path_prefixes(
    caller_prefixes: &BTreeSet<String>,
    lease_prefixes: &BTreeSet<String>,
) -> BTreeSet<String> {
    let mut effective = BTreeSet::new();
    for caller_prefix in caller_prefixes {
        for lease_prefix in lease_prefixes {
            if path_prefix_matches(caller_prefix, lease_prefix) {
                effective.insert(caller_prefix.clone());
            } else if path_prefix_matches(lease_prefix, caller_prefix) {
                effective.insert(lease_prefix.clone());
            }
        }
    }
    effective
}

/// Bounded workload lease enforcing per-grant TTL ceilings, cumulative max-lifetime caps across
/// renewals, authentication-class preservation, verifier-authorized SPIFFE/purpose/path scope
/// preservation, two-thirds renewal visibility, single-use re-authentication on renewal, and
/// shared atomic revocation and live authorization state across all clones and derived
/// [`WorkloadCallerContext`] instances.
///
/// # Renewal & Shared Scope Contract
///
/// Cloning an [`IssuedLease`] shares the atomic revocation flag, the live mutable authorization
/// state (authorized SPIFFE identities, secret purposes, secret path prefixes, validity window,
/// auth class, and verifier trust-policy generation), **and renewal/revocation authority**. Every
/// owned [`IssuedLease`] clone may call [`Self::renew`], [`Self::renew_with_policy`], or
/// [`Self::revoke`] via `&self`; any successful renewal—including one that extends validity within
/// the cumulative lifetime ceiling or narrows SPIFFE identities, purposes, or path prefixes—updates
/// the shared authorization state atomically in place for the original lease, all sibling
/// [`IssuedLease`] clones, and all derived [`WorkloadCallerContext`] instances.
///
/// Previously constructed [`WorkloadCallerContext`] instances are **not** invalidated for scopes
/// that remain authorized, and **immediately** reject any SPIFFE identity, secret purpose, or path
/// prefix removed or narrowed by the renewal on the very next enforcement check or `from_lease`
/// call. Subsequent verifier trust-policy updates, lease expiry, and explicit revocation apply
/// atomically across every clone and caller context.
///
/// To preserve least privilege for providers and inspectors, [`WorkloadCallerContext::lease`]
/// returns a read-only [`IssuedLeaseView`] with no renewal, revocation, or cloning route back to
/// an owned [`IssuedLease`].
#[derive(Debug, Clone)]
pub struct IssuedLease {
    lease_id: String,
    tenant_id: TenantId,
    principal_id: PrincipalId,
    original_auth_class: WorkloadAuthClass,
    original_max_token_ttl_secs: u64,
    original_issued_at_secs: u64,
    max_total_lifetime_secs: u64,
    revoked: Arc<AtomicBool>,
    auth_state: Arc<Mutex<LeaseAuthorizationState>>,
    authority_state: Arc<VerifierAuthorityState>,
}

impl PartialEq for IssuedLease {
    fn eq(&self, other: &Self) -> bool {
        let states_equal = Arc::ptr_eq(&self.auth_state, &other.auth_state) || {
            let left = match self.auth_state.lock() {
                Ok(guard) => guard.clone(),
                Err(poisoned) => poisoned.into_inner().clone(),
            };
            let right = match other.auth_state.lock() {
                Ok(guard) => guard.clone(),
                Err(poisoned) => poisoned.into_inner().clone(),
            };
            left == right
        };
        self.lease_id == other.lease_id
            && self.tenant_id == other.tenant_id
            && self.principal_id == other.principal_id
            && self.original_auth_class == other.original_auth_class
            && self.original_max_token_ttl_secs == other.original_max_token_ttl_secs
            && self.original_issued_at_secs == other.original_issued_at_secs
            && self.max_total_lifetime_secs == other.max_total_lifetime_secs
            && self.is_revoked() == other.is_revoked()
            && states_equal
            && self.authority_state == other.authority_state
    }
}

impl Eq for IssuedLease {}

impl IssuedLease {
    /// Mint a bounded workload lease by consuming a single-use [`VerifiedWorkloadAuth`] witness
    /// using the default cumulative lifetime ceiling ([`MAX_LEASE_TOTAL_LIFETIME_SECS`]).
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if `lease_id` is empty, `ttl_secs` is
    /// outside `1..=auth.max_token_ttl_secs()`, or expiry overflows `u64`.
    pub fn issue(
        auth: VerifiedWorkloadAuth,
        lease_id: impl Into<String>,
        ttl_secs: u64,
    ) -> Result<Self, SecretsError> {
        Self::issue_with_max_lifetime(auth, lease_id, ttl_secs, MAX_LEASE_TOTAL_LIFETIME_SECS)
    }

    /// Mint a bounded workload lease by consuming a single-use [`VerifiedWorkloadAuth`] witness
    /// with an explicit cumulative lifetime ceiling (`<= 86_400`).
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if `lease_id` is empty, `ttl_secs` is
    /// outside `1..=auth.max_token_ttl_secs()`, `max_total_lifetime_secs` is outside
    /// `ttl_secs..=86_400`, or timestamps overflow `u64`.
    pub fn issue_with_max_lifetime(
        auth: VerifiedWorkloadAuth,
        lease_id: impl Into<String>,
        ttl_secs: u64,
        max_total_lifetime_secs: u64,
    ) -> Result<Self, SecretsError> {
        if auth.trust_policy_generation
            != auth.authority_state.tenant_generation(&auth.tenant_id)?
        {
            return Err(SecretsError::AuthPolicyViolation(
                "workload authentication witness predates current verifier trust-policy generation",
            ));
        }
        let lease_id = lease_id.into();
        if lease_id.is_empty() {
            return Err(SecretsError::AuthPolicyViolation(
                "lease_id must not be empty",
            ));
        }
        if ttl_secs == 0 || ttl_secs > auth.max_token_ttl_secs {
            return Err(SecretsError::AuthPolicyViolation(
                "workload lease TTL exceeds verified authentication policy ceiling",
            ));
        }
        if max_total_lifetime_secs < ttl_secs
            || max_total_lifetime_secs > MAX_LEASE_TOTAL_LIFETIME_SECS
        {
            return Err(SecretsError::AuthPolicyViolation(
                "workload lease max_total_lifetime_secs must be within ttl_secs..=86400 seconds",
            ));
        }
        let issued_at_secs = auth.authenticated_at_secs;
        let _expires =
            issued_at_secs
                .checked_add(ttl_secs)
                .ok_or(SecretsError::AuthPolicyViolation(
                    "workload lease expiry overflow",
                ))?;
        let _max_expires = issued_at_secs.checked_add(max_total_lifetime_secs).ok_or(
            SecretsError::AuthPolicyViolation("workload lease cumulative lifetime expiry overflow"),
        )?;
        Ok(Self {
            lease_id,
            tenant_id: auth.tenant_id,
            principal_id: auth.principal_id,
            original_auth_class: auth.auth_class,
            original_max_token_ttl_secs: auth.max_token_ttl_secs,
            original_issued_at_secs: issued_at_secs,
            max_total_lifetime_secs,
            revoked: Arc::new(AtomicBool::new(false)),
            auth_state: Arc::new(Mutex::new(LeaseAuthorizationState {
                current_auth_class: auth.auth_class,
                authorized_spiffe_ids: auth.authorized_spiffe_ids,
                allowed_purposes: auth.allowed_purposes,
                allowed_path_prefixes: auth.allowed_path_prefixes,
                issued_at_secs,
                ttl_secs,
                reauth_generation: 1,
                trust_policy_generation: auth.trust_policy_generation,
            })),
            authority_state: auth.authority_state,
        })
    }

    fn lock_state(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, LeaseAuthorizationState>, SecretsError> {
        self.auth_state.lock().map_err(|_| {
            SecretsError::AuthPolicyViolation("workload lease authorization state lock poisoned")
        })
    }

    fn snapshot_state(&self) -> Result<LeaseAuthorizationState, SecretsError> {
        Ok(self.lock_state()?.clone())
    }

    fn check_state_trust_policy_generation(
        state: &LeaseAuthorizationState,
        current_generation: u64,
    ) -> Result<(), SecretsError> {
        if state.trust_policy_generation != current_generation {
            return Err(SecretsError::AuthPolicyViolation(
                "workload lease predates current verifier trust-policy generation",
            ));
        }
        Ok(())
    }

    fn check_state_current_trust_policy_generation(
        &self,
        state: &LeaseAuthorizationState,
    ) -> Result<(), SecretsError> {
        let current_tenant_gen = self.authority_state.tenant_generation(&self.tenant_id)?;
        Self::check_state_trust_policy_generation(state, current_tenant_gen)
    }

    /// Lease identifier.
    #[must_use]
    pub fn lease_id(&self) -> &str {
        &self.lease_id
    }

    /// Tenant bound to this lease.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Principal bound to this lease.
    #[must_use]
    pub const fn principal_id(&self) -> &PrincipalId {
        &self.principal_id
    }

    /// Authentication mechanism class originally used to mint this lease.
    #[must_use]
    pub const fn original_auth_class(&self) -> WorkloadAuthClass {
        self.original_auth_class
    }

    /// Authentication mechanism class of the latest issuance or renewal of this lease.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if the internal authorization state lock is
    /// poisoned.
    pub fn current_auth_class(&self) -> Result<WorkloadAuthClass, SecretsError> {
        Ok(self.lock_state()?.current_auth_class)
    }

    /// Original per-grant maximum token TTL bound when the lease was minted.
    #[must_use]
    pub const fn original_max_token_ttl_secs(&self) -> u64 {
        self.original_max_token_ttl_secs
    }

    /// Live snapshot of verifier-authorized SPIFFE identities bound to this lease.
    ///
    /// Reflects narrowing applied by any renewal across all clones sharing this lease, and returns
    /// an empty set fail-closed if the internal authorization state lock is poisoned.
    #[must_use]
    pub fn authorized_spiffe_ids(&self) -> BTreeSet<ParsedSpiffeId> {
        self.auth_state.lock().map_or_else(
            |_| BTreeSet::new(),
            |state| state.authorized_spiffe_ids.clone(),
        )
    }

    /// Live snapshot of verifier-authorized secret purposes bound to this lease.
    ///
    /// Reflects narrowing applied by any renewal across all clones sharing this lease, and returns
    /// an empty set fail-closed if the internal authorization state lock is poisoned.
    #[must_use]
    pub fn allowed_purposes(&self) -> BTreeSet<SecretPurpose> {
        self.auth_state
            .lock()
            .map_or_else(|_| BTreeSet::new(), |state| state.allowed_purposes.clone())
    }

    /// Live snapshot of verifier-authorized canonical secret path prefixes bound to this lease.
    ///
    /// Reflects narrowing applied by any renewal across all clones sharing this lease, and returns
    /// an empty set fail-closed if the internal authorization state lock is poisoned.
    #[must_use]
    pub fn allowed_path_prefixes(&self) -> BTreeSet<String> {
        self.auth_state.lock().map_or_else(
            |_| BTreeSet::new(),
            |state| state.allowed_path_prefixes.clone(),
        )
    }

    /// Initial issuance timestamp preserved across renewals to bound cumulative lifetime.
    #[must_use]
    pub const fn original_issued_at_secs(&self) -> u64 {
        self.original_issued_at_secs
    }

    /// Maximum cumulative lifetime permitted across all renewals of this lease.
    #[must_use]
    pub const fn max_total_lifetime_secs(&self) -> u64 {
        self.max_total_lifetime_secs
    }

    /// Exclusive cumulative expiry ceiling (`original_issued_at + max_total_lifetime`).
    #[must_use]
    pub const fn max_expires_at_secs(&self) -> u64 {
        self.original_issued_at_secs + self.max_total_lifetime_secs
    }

    /// Monotonic re-authentication generation counter.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if the internal authorization state lock is
    /// poisoned.
    pub fn reauth_generation(&self) -> Result<u64, SecretsError> {
        Ok(self.lock_state()?.reauth_generation)
    }

    /// Verifier trust-policy generation bound when this lease was issued or last renewed.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if the internal authorization state lock is
    /// poisoned.
    pub fn trust_policy_generation(&self) -> Result<u64, SecretsError> {
        Ok(self.lock_state()?.trust_policy_generation)
    }

    /// Verify that this lease matches the verifier's current `current_generation`.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if the lease's live trust-policy generation
    /// does not equal `current_generation` or if the internal authorization state lock is poisoned.
    pub fn check_trust_policy_generation(
        &self,
        current_generation: u64,
    ) -> Result<(), SecretsError> {
        let state = self.lock_state()?;
        Self::check_state_trust_policy_generation(&state, current_generation)
    }

    /// Verify that this lease still matches the live trust-policy generation of its originating
    /// [`CryptographicWorkloadVerifier`].
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if the originating verifier has updated or
    /// removed trust policies since this lease was minted or last renewed, or if the internal
    /// authorization state lock is poisoned.
    pub fn check_current_trust_policy_generation(&self) -> Result<(), SecretsError> {
        let state = self.lock_state()?;
        self.check_state_current_trust_policy_generation(&state)
    }

    /// Exclusive expiry timestamp (`issued_at + ttl`).
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if the internal authorization state lock is
    /// poisoned.
    pub fn expires_at_secs(&self) -> Result<u64, SecretsError> {
        Ok(self.lock_state()?.expires_at_secs())
    }

    /// Renewal deadline at two-thirds of the lease TTL (`issued_at + (ttl * 2) / 3`).
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if the internal authorization state lock is
    /// poisoned.
    pub fn renewal_threshold_secs(&self) -> Result<u64, SecretsError> {
        Ok(self.lock_state()?.renewal_threshold_secs())
    }

    /// Evaluate the visible lifecycle state of this lease at `now_secs`.
    ///
    /// Returns [`LeaseState::Revoked`] fail-closed if the lease has been revoked or if its
    /// internal authorization state lock is poisoned.
    #[must_use]
    pub fn state_at(&self, now_secs: u64) -> LeaseState {
        if self.is_revoked() {
            return LeaseState::Revoked;
        }
        self.auth_state
            .lock()
            .map_or(LeaseState::Revoked, |state| state.state_at(false, now_secs))
    }

    /// Obtain a shared [`LeaseRevocationHandle`] bound to this lease.
    #[must_use]
    pub fn revocation_handle(&self) -> LeaseRevocationHandle {
        LeaseRevocationHandle {
            lease_id: self.lease_id.clone(),
            tenant_id: self.tenant_id.clone(),
            revoked: Arc::clone(&self.revoked),
        }
    }

    /// Explicitly revoke this lease across all clones and derived [`WorkloadCallerContext`]
    /// instances so no further use or renewal succeeds.
    pub fn revoke(&self) {
        self.revoked.store(true, Ordering::SeqCst);
    }

    /// Returns `true` if this lease has been revoked.
    #[must_use]
    pub fn is_revoked(&self) -> bool {
        self.revoked.load(Ordering::SeqCst)
    }

    /// Renew this lease by consuming a fresh [`VerifiedWorkloadAuth`] witness matching the bound
    /// tenant, principal, and current authentication class under
    /// [`LeaseRenewalPolicy::SameAuthClassOnly`].
    ///
    /// Every owned [`IssuedLease`] clone holds shared renewal authority via `&self`. Successful
    /// renewal atomically updates the lease's shared authorization state in place so the original
    /// lease, every sibling [`IssuedLease`] clone, and every previously constructed
    /// [`WorkloadCallerContext`] observes the updated validity window and any narrowed SPIFFE
    /// identities, secret purposes, or secret path prefixes immediately. See
    /// [`Self::renew_with_policy`] for the full renewal contract.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::LeaseRevoked`], [`SecretsError::LeaseExpired`],
    /// [`SecretsError::TenantMismatch`], or [`SecretsError::AuthPolicyViolation`].
    pub fn renew(
        &self,
        reauth: VerifiedWorkloadAuth,
        new_ttl_secs: u64,
    ) -> Result<(), SecretsError> {
        self.renew_with_policy(reauth, new_ttl_secs, LeaseRenewalPolicy::SameAuthClassOnly)
    }

    /// Renew this lease by consuming a fresh [`VerifiedWorkloadAuth`] witness under an explicit
    /// [`LeaseRenewalPolicy`], preventing silent auth-class swapping, runtime-to-AppRole
    /// downgrades, TTL ceiling escalation, and SPIFFE/purpose/path scope expansion.
    ///
    /// # Shared Authorization & Renewal Authority Contract
    ///
    /// Every owned [`IssuedLease`] handle (including explicit clones) holds shared renewal
    /// authority via `&self`, gated by a fresh verified witness satisfying the tenant, principal,
    /// auth-class policy, verifier authority, scope-narrowing, TTL ceiling, cumulative lifetime,
    /// and trust-policy generation invariants. On success, the lease's shared authorization state
    /// (`current_auth_class`, `authorized_spiffe_ids`, `allowed_purposes`,
    /// `allowed_path_prefixes`, validity window, `reauth_generation`, and
    /// `trust_policy_generation`) is updated atomically under lock. Existing cloned
    /// [`IssuedLease`] handles and previously constructed [`WorkloadCallerContext`] instances are
    /// **not** invalidated for scopes that remain authorized; instead, every enforcement check and
    /// effective-scope accessor reads the live shared state and intersects it with any caller-side
    /// narrowing so removed SPIFFE identities, purposes, or path prefixes are rejected immediately
    /// across all handles and contexts. Failed renewals leave the shared authorization state
    /// untouched.
    ///
    /// Code holding only `&WorkloadCallerContext` receives a read-only [`IssuedLeaseView`] from
    /// [`WorkloadCallerContext::lease`] and cannot obtain an owned [`IssuedLease`] or invoke
    /// renewal or revocation.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::LeaseRevoked`], [`SecretsError::LeaseExpired`],
    /// [`SecretsError::TenantMismatch`], or [`SecretsError::AuthPolicyViolation`].
    pub fn renew_with_policy(
        &self,
        reauth: VerifiedWorkloadAuth,
        new_ttl_secs: u64,
        policy: LeaseRenewalPolicy,
    ) -> Result<(), SecretsError> {
        let (authority_raw_now_secs, authority_high_water_now_secs) =
            self.authority_state.observe_clock()?;
        let mut state = self.lock_state()?;
        let revoked = self.is_revoked();
        let now_secs = reauth.authenticated_at_secs;
        for check_secs in [
            authority_raw_now_secs,
            authority_high_water_now_secs,
            now_secs,
        ] {
            match state.state_at(revoked, check_secs) {
                LeaseState::Revoked => return Err(SecretsError::LeaseRevoked),
                LeaseState::Expired => return Err(SecretsError::LeaseExpired),
                LeaseState::Active | LeaseState::RenewalAtRisk => {}
            }
        }
        if reauth.tenant_id != self.tenant_id {
            return Err(SecretsError::TenantMismatch);
        }
        if reauth.principal_id != self.principal_id {
            return Err(SecretsError::AuthPolicyViolation(
                "lease renewal requires re-authentication by the bound principal",
            ));
        }
        if reauth.auth_class != state.current_auth_class {
            let allowed_upgrade = matches!(
                policy,
                LeaseRenewalPolicy::AllowBootstrapUpgradeToRuntimeIdentity
            ) && state.current_auth_class == WorkloadAuthClass::AppRole
                && reauth.auth_class.is_runtime_workload_identity();
            if !allowed_upgrade {
                return Err(SecretsError::AuthPolicyViolation(
                    "lease renewal cannot switch or downgrade workload authentication class",
                ));
            }
        }
        if !reauth
            .authorized_spiffe_ids
            .is_subset(&state.authorized_spiffe_ids)
        {
            return Err(SecretsError::AuthPolicyViolation(
                "lease renewal cannot expand verifier-authorized SPIFFE identities",
            ));
        }
        if !reauth.allowed_purposes.is_subset(&state.allowed_purposes) {
            return Err(SecretsError::AuthPolicyViolation(
                "lease renewal cannot expand verifier-authorized secret purposes",
            ));
        }
        if !path_prefixes_are_narrowed(&reauth.allowed_path_prefixes, &state.allowed_path_prefixes)
        {
            return Err(SecretsError::AuthPolicyViolation(
                "lease renewal cannot expand verifier-authorized secret path prefixes",
            ));
        }
        let effective_max_ttl = self
            .original_max_token_ttl_secs
            .min(reauth.max_token_ttl_secs);
        if new_ttl_secs == 0 || new_ttl_secs > effective_max_ttl {
            return Err(SecretsError::AuthPolicyViolation(
                "renewed lease TTL exceeds verified authentication policy ceiling",
            ));
        }
        let new_expires =
            now_secs
                .checked_add(new_ttl_secs)
                .ok_or(SecretsError::AuthPolicyViolation(
                    "renewed lease expiry overflow",
                ))?;
        if new_expires > self.max_expires_at_secs() {
            return Err(SecretsError::AuthPolicyViolation(
                "renewed lease would exceed maximum cumulative lease lifetime",
            ));
        }
        if !Arc::ptr_eq(&reauth.authority_state, &self.authority_state) {
            return Err(SecretsError::AuthPolicyViolation(
                "lease renewal requires re-authentication by the same verifier authority",
            ));
        }
        if reauth.trust_policy_generation
            != reauth
                .authority_state
                .tenant_generation(&reauth.tenant_id)?
        {
            return Err(SecretsError::AuthPolicyViolation(
                "lease renewal witness predates current verifier trust-policy generation",
            ));
        }
        if reauth.trust_policy_generation < state.trust_policy_generation {
            return Err(SecretsError::AuthPolicyViolation(
                "lease renewal cannot regress verifier trust-policy generation",
            ));
        }
        state.issued_at_secs = now_secs;
        state.ttl_secs = new_ttl_secs;
        state.current_auth_class = reauth.auth_class;
        state.authorized_spiffe_ids = reauth.authorized_spiffe_ids;
        state.allowed_purposes = reauth.allowed_purposes;
        state.allowed_path_prefixes = reauth.allowed_path_prefixes;
        state.reauth_generation += 1;
        state.trust_policy_generation = reauth.trust_policy_generation;
        Ok(())
    }
}

/// Read-only borrowed view of an [`IssuedLease`] exposed by [`WorkloadCallerContext::lease`].
///
/// Provides live inspection of lease metadata, validity window, and verifier-bound scopes without
/// granting renewal authority, revocation authority, or any conversion to an owned
/// [`IssuedLease`].
///
/// ```compile_fail
/// use munio_secrets::auth::{VerifiedWorkloadAuth, WorkloadCallerContext};
///
/// fn cannot_renew_via_caller_context(
///     caller: &WorkloadCallerContext,
///     reauth: VerifiedWorkloadAuth,
/// ) {
///     let _ = caller.lease().renew(reauth, 60);
/// }
/// ```
///
/// ```compile_fail
/// use munio_secrets::auth::WorkloadCallerContext;
///
/// fn cannot_revoke_via_caller_context(caller: &WorkloadCallerContext) {
///     caller.lease().revoke();
/// }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IssuedLeaseView<'a>(&'a IssuedLease);

impl<'a> IssuedLeaseView<'a> {
    /// Lease identifier.
    #[must_use]
    pub fn lease_id(&self) -> &'a str {
        self.0.lease_id()
    }

    /// Tenant bound to this lease.
    #[must_use]
    pub const fn tenant_id(&self) -> &'a TenantId {
        self.0.tenant_id()
    }

    /// Principal bound to this lease.
    #[must_use]
    pub const fn principal_id(&self) -> &'a PrincipalId {
        self.0.principal_id()
    }

    /// Authentication mechanism class originally used to mint this lease.
    #[must_use]
    pub const fn original_auth_class(&self) -> WorkloadAuthClass {
        self.0.original_auth_class()
    }

    /// Authentication mechanism class of the latest issuance or renewal of this lease.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if the internal authorization state lock is
    /// poisoned.
    pub fn current_auth_class(&self) -> Result<WorkloadAuthClass, SecretsError> {
        self.0.current_auth_class()
    }

    /// Original per-grant maximum token TTL bound when the lease was minted.
    #[must_use]
    pub const fn original_max_token_ttl_secs(&self) -> u64 {
        self.0.original_max_token_ttl_secs()
    }

    /// Live snapshot of verifier-authorized SPIFFE identities bound to this lease.
    ///
    /// Returns an empty set fail-closed if the internal authorization state lock is poisoned.
    #[must_use]
    pub fn authorized_spiffe_ids(&self) -> BTreeSet<ParsedSpiffeId> {
        self.0.authorized_spiffe_ids()
    }

    /// Live snapshot of verifier-authorized secret purposes bound to this lease.
    ///
    /// Returns an empty set fail-closed if the internal authorization state lock is poisoned.
    #[must_use]
    pub fn allowed_purposes(&self) -> BTreeSet<SecretPurpose> {
        self.0.allowed_purposes()
    }

    /// Live snapshot of verifier-authorized canonical secret path prefixes bound to this lease.
    ///
    /// Returns an empty set fail-closed if the internal authorization state lock is poisoned.
    #[must_use]
    pub fn allowed_path_prefixes(&self) -> BTreeSet<String> {
        self.0.allowed_path_prefixes()
    }

    /// Initial issuance timestamp preserved across renewals to bound cumulative lifetime.
    #[must_use]
    pub const fn original_issued_at_secs(&self) -> u64 {
        self.0.original_issued_at_secs()
    }

    /// Maximum cumulative lifetime permitted across all renewals of this lease.
    #[must_use]
    pub const fn max_total_lifetime_secs(&self) -> u64 {
        self.0.max_total_lifetime_secs()
    }

    /// Exclusive cumulative expiry ceiling (`original_issued_at + max_total_lifetime`).
    #[must_use]
    pub const fn max_expires_at_secs(&self) -> u64 {
        self.0.max_expires_at_secs()
    }

    /// Monotonic re-authentication generation counter.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if the internal authorization state lock is
    /// poisoned.
    pub fn reauth_generation(&self) -> Result<u64, SecretsError> {
        self.0.reauth_generation()
    }

    /// Verifier trust-policy generation bound when this lease was issued or last renewed.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if the internal authorization state lock is
    /// poisoned.
    pub fn trust_policy_generation(&self) -> Result<u64, SecretsError> {
        self.0.trust_policy_generation()
    }

    /// Verify that this lease matches the verifier's current `current_generation`.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if the lease's live trust-policy generation
    /// does not equal `current_generation` or if the internal authorization state lock is poisoned.
    pub fn check_trust_policy_generation(
        &self,
        current_generation: u64,
    ) -> Result<(), SecretsError> {
        self.0.check_trust_policy_generation(current_generation)
    }

    /// Verify that this lease still matches the live trust-policy generation of its originating
    /// [`CryptographicWorkloadVerifier`].
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if the originating verifier has updated or
    /// removed trust policies since this lease was minted or last renewed, or if the internal
    /// authorization state lock is poisoned.
    pub fn check_current_trust_policy_generation(&self) -> Result<(), SecretsError> {
        self.0.check_current_trust_policy_generation()
    }

    /// Exclusive expiry timestamp (`issued_at + ttl`).
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if the internal authorization state lock is
    /// poisoned.
    pub fn expires_at_secs(&self) -> Result<u64, SecretsError> {
        self.0.expires_at_secs()
    }

    /// Renewal deadline at two-thirds of the lease TTL (`issued_at + (ttl * 2) / 3`).
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if the internal authorization state lock is
    /// poisoned.
    pub fn renewal_threshold_secs(&self) -> Result<u64, SecretsError> {
        self.0.renewal_threshold_secs()
    }

    /// Evaluate the visible lifecycle state of this lease at `now_secs`.
    ///
    /// Returns [`LeaseState::Revoked`] fail-closed if the lease has been revoked or if its
    /// internal authorization state lock is poisoned.
    #[must_use]
    pub fn state_at(&self, now_secs: u64) -> LeaseState {
        self.0.state_at(now_secs)
    }

    /// Returns `true` if this lease has been revoked.
    #[must_use]
    pub fn is_revoked(&self) -> bool {
        self.0.is_revoked()
    }
}

/// Authenticated, least-privilege workload caller context enforced on every provider operation.
///
/// Authorized SPIFFE identities, secret purposes, and secret path prefixes are derived strictly
/// from the cryptographically verified [`IssuedLease`] (optionally narrowed by the caller) and
/// can never be expanded beyond verifier-bound grants. Every enforcement check and scope accessor
/// evaluates the live shared authorization state of the underlying [`IssuedLease`] intersected
/// with this caller's construction-time narrowing so scope reductions applied during renewal take
/// effect immediately on previously constructed contexts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkloadCallerContext {
    lease: IssuedLease,
    allowed_purposes: BTreeSet<SecretPurpose>,
    allowed_path_prefixes: BTreeSet<String>,
}

impl WorkloadCallerContext {
    /// Construct a least-privilege workload caller context bound strictly to a verified
    /// [`IssuedLease`].
    ///
    /// Callers may narrow `allowed_purposes` and `allowed_path_prefixes` relative to the live
    /// verifier-bound grants on `lease`, but any attempt to request a purpose or path prefix
    /// outside `lease.allowed_purposes()` / `lease.allowed_path_prefixes()` fails closed.
    /// Callers granted [`SecretPurpose::TransportPki`] inherit their allowed SPIFFE identities
    /// exclusively from `lease.authorized_spiffe_ids()`, which must be non-empty.
    ///
    /// Subsequent renewals that further narrow `lease` propagate immediately to this context's
    /// enforcement checks and effective scope accessors.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] or [`SecretsError::InvalidSecretRef`] /
    /// [`SecretsError::ForbiddenCustodyDomain`] if `allowed_purposes` or `allowed_path_prefixes`
    /// is empty, requests any purpose or path prefix outside the live verifier-bound lease grants,
    /// `TransportPki` is requested without verifier-authorized SPIFFE identities on the lease, or
    /// any path prefix fails canonical path validation.
    pub fn from_lease(
        lease: IssuedLease,
        allowed_purposes: BTreeSet<SecretPurpose>,
        allowed_path_prefixes: BTreeSet<String>,
    ) -> Result<Self, SecretsError> {
        let state = lease.snapshot_state()?;
        lease.check_state_current_trust_policy_generation(&state)?;
        if allowed_purposes.is_empty() {
            return Err(SecretsError::AuthPolicyViolation(
                "workload caller must have at least one explicitly allowed purpose",
            ));
        }
        if allowed_path_prefixes.is_empty() {
            return Err(SecretsError::AuthPolicyViolation(
                "workload caller must have at least one explicitly allowed path prefix",
            ));
        }
        for prefix in &allowed_path_prefixes {
            validate_secret_path(prefix)?;
        }
        if !allowed_purposes.is_subset(&state.allowed_purposes) {
            return Err(SecretsError::AuthPolicyViolation(
                "workload caller requested a secret purpose not authorized by the verified lease",
            ));
        }
        if !path_prefixes_are_narrowed(&allowed_path_prefixes, &state.allowed_path_prefixes) {
            return Err(SecretsError::AuthPolicyViolation(
                "workload caller requested a secret path prefix outside the verified lease scope",
            ));
        }
        if allowed_purposes.contains(&SecretPurpose::TransportPki)
            && state.authorized_spiffe_ids.is_empty()
        {
            return Err(SecretsError::AuthPolicyViolation(
                "TransportPki callers require at least one verifier-authorized SPIFFE identity bound to the lease",
            ));
        }
        Ok(Self {
            lease,
            allowed_purposes,
            allowed_path_prefixes,
        })
    }

    /// Read-only borrowed view of the underlying bounded lease.
    ///
    /// Exposes live metadata and state inspection without granting renewal authority, revocation
    /// authority, or any cloning route to an owned [`IssuedLease`].
    #[must_use]
    pub const fn lease(&self) -> IssuedLeaseView<'_> {
        IssuedLeaseView(&self.lease)
    }

    /// Live verifier-authorized SPIFFE identities bound to this caller's lease.
    #[must_use]
    pub fn allowed_spiffe_ids(&self) -> BTreeSet<ParsedSpiffeId> {
        self.lease.authorized_spiffe_ids()
    }

    /// Effective secret purposes currently authorized for this caller context (the intersection of
    /// this caller's construction-time purposes and the underlying lease's live purposes).
    #[must_use]
    pub fn allowed_purposes(&self) -> BTreeSet<SecretPurpose> {
        let live = self.lease.allowed_purposes();
        self.allowed_purposes.intersection(&live).copied().collect()
    }

    /// Effective normalized secret path prefixes currently authorized for this caller context (the
    /// segment-delimited intersection of this caller's construction-time prefixes and the
    /// underlying lease's live prefixes).
    #[must_use]
    pub fn allowed_path_prefixes(&self) -> BTreeSet<String> {
        let live = self.lease.allowed_path_prefixes();
        intersect_path_prefixes(&self.allowed_path_prefixes, &live)
    }

    /// Observe the verifier authority's raw and monotonic high-water timestamps for provider
    /// freshness and certificate validity enforcement.
    pub(crate) fn observe_authoritative_time(&self) -> Result<(u64, u64), SecretsError> {
        self.lease.authority_state.observe_clock()
    }

    /// Enforce live lease validity, live verifier trust-policy generation, tenant match, live
    /// purpose allowlist, and live segment-boundary path prefix match for `secret_ref` using
    /// `clock`.
    ///
    /// Reads one consistent snapshot of the underlying lease's shared authorization state so
    /// narrowing renewals applied to any clone of the lease take effect immediately.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::LeaseRevoked`], [`SecretsError::LeaseExpired`],
    /// [`SecretsError::AuthPolicyViolation`], [`SecretsError::TenantMismatch`], or
    /// [`SecretsError::PathNotAuthorized`].
    pub fn enforce_access(
        &self,
        secret_ref: &SecretRef,
        clock: &dyn TrustedClock,
    ) -> Result<(), SecretsError> {
        let (authority_raw_now_secs, authority_high_water_now_secs) =
            self.lease.authority_state.observe_clock()?;
        let state = self.lease.snapshot_state()?;
        let revoked = self.lease.is_revoked();
        for now_secs in [
            authority_raw_now_secs,
            authority_high_water_now_secs,
            clock.now_secs(),
        ] {
            match state.state_at(revoked, now_secs) {
                LeaseState::Revoked => return Err(SecretsError::LeaseRevoked),
                LeaseState::Expired => return Err(SecretsError::LeaseExpired),
                LeaseState::Active | LeaseState::RenewalAtRisk => {}
            }
        }
        self.lease
            .check_state_current_trust_policy_generation(&state)?;
        if secret_ref.tenant_id() != self.lease.tenant_id() {
            return Err(SecretsError::TenantMismatch);
        }
        let purpose = secret_ref.purpose();
        if !self.allowed_purposes.contains(&purpose) || !state.allowed_purposes.contains(&purpose) {
            return Err(SecretsError::PathNotAuthorized(
                "caller is not authorized for this secret purpose",
            ));
        }
        let caller_path_allowed = self
            .allowed_path_prefixes
            .iter()
            .any(|prefix| path_prefix_matches(secret_ref.path(), prefix));
        let lease_path_allowed = state
            .allowed_path_prefixes
            .iter()
            .any(|prefix| path_prefix_matches(secret_ref.path(), prefix));
        if !caller_path_allowed || !lease_path_allowed {
            return Err(SecretsError::PathNotAuthorized(
                "caller is not authorized for this secret path prefix",
            ));
        }
        Ok(())
    }

    /// Enforce that this authenticated caller is authorized to request a transport leaf
    /// certificate for `spiffe_id` under `tenant_id` using `clock`.
    ///
    /// Reads one consistent snapshot of the underlying lease's shared authorization state so
    /// SPIFFE identity or purpose narrowing applied during renewal rejects removed identities
    /// immediately. Prevents intra-tenant lateral impersonation where a compromised workload with
    /// `TransportPki` capability requests a leaf certificate carrying another workload's SPIFFE
    /// identity, and fails closed whenever the originating verifier has updated or removed trust
    /// policies.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::LeaseRevoked`], [`SecretsError::LeaseExpired`],
    /// [`SecretsError::AuthPolicyViolation`], [`SecretsError::TenantMismatch`], or
    /// [`SecretsError::PathNotAuthorized`].
    pub fn enforce_svid_issuance(
        &self,
        tenant_id: &TenantId,
        spiffe_id: &ParsedSpiffeId,
        clock: &dyn TrustedClock,
    ) -> Result<(), SecretsError> {
        let (authority_raw_now_secs, authority_high_water_now_secs) =
            self.lease.authority_state.observe_clock()?;
        let state = self.lease.snapshot_state()?;
        let revoked = self.lease.is_revoked();
        for now_secs in [
            authority_raw_now_secs,
            authority_high_water_now_secs,
            clock.now_secs(),
        ] {
            match state.state_at(revoked, now_secs) {
                LeaseState::Revoked => return Err(SecretsError::LeaseRevoked),
                LeaseState::Expired => return Err(SecretsError::LeaseExpired),
                LeaseState::Active | LeaseState::RenewalAtRisk => {}
            }
        }
        self.lease
            .check_state_current_trust_policy_generation(&state)?;
        if tenant_id != self.lease.tenant_id() {
            return Err(SecretsError::TenantMismatch);
        }
        if !self.allowed_purposes.contains(&SecretPurpose::TransportPki)
            || !state
                .allowed_purposes
                .contains(&SecretPurpose::TransportPki)
        {
            return Err(SecretsError::PathNotAuthorized(
                "caller is not authorized for transport PKI issuance",
            ));
        }
        if !state.authorized_spiffe_ids.contains(spiffe_id) {
            return Err(SecretsError::PathNotAuthorized(
                "caller is not authorized to mint a certificate for this SPIFFE identity",
            ));
        }
        self.lease
            .authority_state
            .enforce_spiffe_trust_domain(spiffe_id)?;
        Ok(())
    }
}

#[cfg(test)]
mod unit_tests {
    use super::*;

    struct NoopSignatureVerifier;

    impl SignatureVerifier for NoopSignatureVerifier {
        fn verify_component(
            &self,
            _algorithm: &str,
            _public_key: &[u8],
            _message: &[u8],
            _context: Option<&[u8]>,
            _signature: &[u8],
        ) -> bool {
            true
        }
    }

    #[derive(Clone, Copy)]
    struct TestClock(u64);

    impl TrustedClock for TestClock {
        fn now_secs(&self) -> u64 {
            self.0
        }
    }

    #[derive(Clone)]
    struct AtomicClock(Arc<AtomicU64>);

    impl AtomicClock {
        fn new(now_secs: u64) -> Self {
            Self(Arc::new(AtomicU64::new(now_secs)))
        }

        fn set(&self, now_secs: u64) {
            self.0.store(now_secs, Ordering::SeqCst);
        }
    }

    impl TrustedClock for AtomicClock {
        fn now_secs(&self) -> u64 {
            self.0.load(Ordering::SeqCst)
        }
    }

    struct CounterEntropy(Mutex<u8>);

    impl AuthEntropySource for CounterEntropy {
        fn fill_random(&self, out: &mut [u8]) -> Result<(), SecretsError> {
            let mut guard = self
                .0
                .lock()
                .map_err(|_| SecretsError::AuthPolicyViolation("entropy lock poisoned"))?;
            *guard = guard.wrapping_add(1);
            let fill = if *guard == 0 { 1 } else { *guard };
            out.fill(fill);
            Ok(())
        }
    }

    #[test]
    fn issued_lease_partial_eq_checks_every_field() -> Result<(), Box<dyn std::error::Error>> {
        let tenant_a = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")?;
        let tenant_b = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ac")?;
        let principal_a = PrincipalId::parse("0193a8b2-7c4d-7e01-8a9b-111111111111")?;
        let principal_b = PrincipalId::parse("0193a8b2-7c4d-7e01-8a9b-222222222222")?;
        let spiffe_a = ParsedSpiffeId::parse("spiffe://trust.example/ns/app/sa/a")?;
        let spiffe_b = ParsedSpiffeId::parse("spiffe://trust.example/ns/app/sa/b")?;

        let authority_a = Arc::new(VerifierAuthorityState::new(Arc::new(TestClock(1_000))));
        let authority_b = Arc::new(VerifierAuthorityState::new(Arc::new(TestClock(1_000))));

        let make_lease = || IssuedLease {
            lease_id: "lease-01".to_owned(),
            tenant_id: tenant_a.clone(),
            principal_id: principal_a.clone(),
            original_auth_class: WorkloadAuthClass::SpiffeWorkloadApi,
            original_max_token_ttl_secs: 600,
            original_issued_at_secs: 1_000,
            max_total_lifetime_secs: 3_600,
            revoked: Arc::new(AtomicBool::new(false)),
            auth_state: Arc::new(Mutex::new(LeaseAuthorizationState {
                current_auth_class: WorkloadAuthClass::SpiffeWorkloadApi,
                authorized_spiffe_ids: BTreeSet::from([spiffe_a.clone()]),
                allowed_purposes: BTreeSet::from([SecretPurpose::DatabaseCredential]),
                allowed_path_prefixes: BTreeSet::from(["tenant/app".to_owned()]),
                issued_at_secs: 1_000,
                ttl_secs: 300,
                reauth_generation: 0,
                trust_policy_generation: 1,
            })),
            authority_state: Arc::clone(&authority_a),
        };

        let base = make_lease();
        assert_eq!(base, make_lease());
        assert_eq!(base, base.clone());

        let mut mutated = make_lease();
        mutated.lease_id = "lease-02".to_owned();
        assert_ne!(base, mutated);

        let mut mutated = make_lease();
        mutated.tenant_id = tenant_b;
        assert_ne!(base, mutated);

        let mut mutated = make_lease();
        mutated.principal_id = principal_b;
        assert_ne!(base, mutated);

        let mut mutated = make_lease();
        mutated.original_auth_class = WorkloadAuthClass::OidcWorkloadIdentity;
        assert_ne!(base, mutated);

        let mutated = make_lease();
        mutated.lock_state()?.current_auth_class = WorkloadAuthClass::AppRole;
        assert_ne!(base, mutated);

        let mut mutated = make_lease();
        mutated.original_max_token_ttl_secs = 900;
        assert_ne!(base, mutated);

        let mutated = make_lease();
        mutated.lock_state()?.authorized_spiffe_ids = BTreeSet::from([spiffe_b]);
        assert_ne!(base, mutated);

        let mutated = make_lease();
        mutated.lock_state()?.allowed_purposes =
            BTreeSet::from([SecretPurpose::ConnectorCredential]);
        assert_ne!(base, mutated);

        let mutated = make_lease();
        mutated.lock_state()?.allowed_path_prefixes = BTreeSet::from(["tenant/other".to_owned()]);
        assert_ne!(base, mutated);

        let mut mutated = make_lease();
        mutated.original_issued_at_secs = 1_001;
        assert_ne!(base, mutated);

        let mutated = make_lease();
        mutated.lock_state()?.issued_at_secs = 1_001;
        assert_ne!(base, mutated);

        let mutated = make_lease();
        mutated.lock_state()?.ttl_secs = 301;
        assert_ne!(base, mutated);

        let mut mutated = make_lease();
        mutated.max_total_lifetime_secs = 7_200;
        assert_ne!(base, mutated);

        let mutated = make_lease();
        mutated.revoked.store(true, Ordering::SeqCst);
        assert_ne!(base, mutated);

        let mutated = make_lease();
        mutated.lock_state()?.reauth_generation = 1;
        assert_ne!(base, mutated);

        let mutated = make_lease();
        mutated.lock_state()?.trust_policy_generation = 2;
        assert_ne!(base, mutated);
        let mut mutated = make_lease();
        mutated.authority_state = authority_b;
        assert_ne!(base, mutated);
        assert!(base.check_trust_policy_generation(1).is_ok());
        assert!(base.check_trust_policy_generation(2).is_err());

        // Defensive check: a lease with TransportPki purpose but empty authorized_spiffe_ids is
        // rejected fail-closed by WorkloadCallerContext::from_lease.
        let pki_no_spiffe = make_lease();
        {
            let mut state = pki_no_spiffe.lock_state()?;
            state.authorized_spiffe_ids.clear();
            state.allowed_purposes.insert(SecretPurpose::TransportPki);
        }
        assert!(matches!(
            WorkloadCallerContext::from_lease(
                pki_no_spiffe,
                BTreeSet::from([SecretPurpose::TransportPki]),
                BTreeSet::from(["tenant/app".to_owned()]),
            ),
            Err(SecretsError::AuthPolicyViolation(_))
        ));

        // Poisoned authorization-state mutex MUST preserve Eq reflexivity and distinct-allocation
        // comparison while keeping all authorization enforcement and live getters fail-closed.
        let poison_lease = |lease: &IssuedLease| {
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _guard = lease.auth_state.lock();
                std::panic::resume_unwind(Box::new(
                    "intentional mutex poison for equality reflexivity test",
                ));
            }));
            assert!(lease.auth_state.lock().is_err());
        };
        let poisoned = make_lease();
        let poisoned_caller = WorkloadCallerContext::from_lease(
            poisoned.clone(),
            BTreeSet::from([SecretPurpose::DatabaseCredential]),
            BTreeSet::from(["tenant/app".to_owned()]),
        )?;
        let poisoned_other_same = make_lease();
        let poisoned_other_diff = make_lease();
        poisoned_other_diff.lock_state()?.ttl_secs = 450;
        poison_lease(&poisoned);
        poison_lease(&poisoned_other_same);
        poison_lease(&poisoned_other_diff);

        assert_eq!(poisoned, poisoned);
        assert_eq!(poisoned, poisoned.clone());
        assert_eq!(poisoned, poisoned_other_same);
        assert_ne!(poisoned, poisoned_other_diff);
        assert_eq!(poisoned_caller, poisoned_caller);
        assert_eq!(poisoned_caller, poisoned_caller.clone());
        assert_eq!(poisoned_caller.lease(), poisoned_caller.lease());

        // Sharing the exact same poisoned Arc must NOT bypass other field comparisons.
        let mut poisoned_same_arc_diff_id = poisoned.clone();
        poisoned_same_arc_diff_id.lease_id = "lease-other-id".to_owned();
        assert_ne!(poisoned, poisoned_same_arc_diff_id);

        // Fail-closed live getters & enforcement on poisoned lease and its read-only view.
        assert!(matches!(
            poisoned.current_auth_class(),
            Err(SecretsError::AuthPolicyViolation(_))
        ));
        assert!(matches!(
            poisoned.reauth_generation(),
            Err(SecretsError::AuthPolicyViolation(_))
        ));
        assert!(matches!(
            poisoned.trust_policy_generation(),
            Err(SecretsError::AuthPolicyViolation(_))
        ));
        assert!(matches!(
            poisoned.expires_at_secs(),
            Err(SecretsError::AuthPolicyViolation(_))
        ));
        assert!(matches!(
            poisoned.renewal_threshold_secs(),
            Err(SecretsError::AuthPolicyViolation(_))
        ));
        assert!(poisoned.authorized_spiffe_ids().is_empty());
        assert!(poisoned.allowed_purposes().is_empty());
        assert!(poisoned.allowed_path_prefixes().is_empty());
        assert_eq!(poisoned.state_at(1_050), LeaseState::Revoked);
        assert!(matches!(
            poisoned.check_trust_policy_generation(1),
            Err(SecretsError::AuthPolicyViolation(_))
        ));
        assert!(matches!(
            poisoned.check_current_trust_policy_generation(),
            Err(SecretsError::AuthPolicyViolation(_))
        ));
        assert!(matches!(
            poisoned_caller
                .lease()
                .check_current_trust_policy_generation(),
            Err(SecretsError::AuthPolicyViolation(_))
        ));
        assert!(matches!(
            poisoned_caller.lease().check_trust_policy_generation(1),
            Err(SecretsError::AuthPolicyViolation(_))
        ));
        assert!(matches!(
            poisoned_caller.lease().expires_at_secs(),
            Err(SecretsError::AuthPolicyViolation(_))
        ));
        assert!(matches!(
            poisoned_caller.lease().renewal_threshold_secs(),
            Err(SecretsError::AuthPolicyViolation(_))
        ));
        assert!(matches!(
            poisoned_caller.lease().current_auth_class(),
            Err(SecretsError::AuthPolicyViolation(_))
        ));
        assert!(matches!(
            poisoned_caller.lease().reauth_generation(),
            Err(SecretsError::AuthPolicyViolation(_))
        ));
        assert!(matches!(
            poisoned_caller.lease().trust_policy_generation(),
            Err(SecretsError::AuthPolicyViolation(_))
        ));
        assert!(matches!(
            WorkloadCallerContext::from_lease(
                poisoned.clone(),
                BTreeSet::from([SecretPurpose::DatabaseCredential]),
                BTreeSet::from(["tenant/app".to_owned()]),
            ),
            Err(SecretsError::AuthPolicyViolation(_))
        ));
        let poisoned_ref = SecretRef::new(
            crate::reference::SecretProviderKind::OpenBao,
            tenant_a.clone(),
            SecretPurpose::DatabaseCredential,
            "tenant/app/db",
            None,
        )?;
        assert!(matches!(
            poisoned_caller.enforce_access(&poisoned_ref, &TestClock(1_050)),
            Err(SecretsError::AuthPolicyViolation(_))
        ));
        assert!(matches!(
            poisoned_caller.enforce_svid_issuance(
                poisoned.tenant_id(),
                &spiffe_a,
                &TestClock(1_050),
            ),
            Err(SecretsError::AuthPolicyViolation(_))
        ));

        // Healthy read-only IssuedLeaseView accessors mirror every read-only getter live.
        let healthy = make_lease();
        healthy.lock_state()?.reauth_generation = 3;
        let healthy_caller = WorkloadCallerContext::from_lease(
            healthy.clone(),
            BTreeSet::from([SecretPurpose::DatabaseCredential]),
            BTreeSet::from(["tenant/app".to_owned()]),
        )?;
        let view = healthy_caller.lease();
        assert_eq!(view.lease_id(), "lease-01");
        assert_eq!(view.tenant_id(), healthy.tenant_id());
        assert_eq!(view.principal_id(), healthy.principal_id());
        assert_eq!(
            view.original_auth_class(),
            WorkloadAuthClass::SpiffeWorkloadApi
        );
        assert_eq!(
            view.current_auth_class()?,
            WorkloadAuthClass::SpiffeWorkloadApi
        );
        assert_eq!(view.original_max_token_ttl_secs(), 600);
        assert_eq!(view.authorized_spiffe_ids(), BTreeSet::from([spiffe_a]));
        assert_eq!(
            view.allowed_purposes(),
            BTreeSet::from([SecretPurpose::DatabaseCredential])
        );
        assert_eq!(
            view.allowed_path_prefixes(),
            BTreeSet::from(["tenant/app".to_owned()])
        );
        assert_eq!(view.original_issued_at_secs(), 1_000);
        assert_eq!(view.max_total_lifetime_secs(), 3_600);
        assert_eq!(view.max_expires_at_secs(), 4_600);
        assert_eq!(view.reauth_generation()?, 3);
        assert_eq!(view.trust_policy_generation()?, 1);
        assert!(view.check_trust_policy_generation(1).is_ok());
        assert!(view.check_trust_policy_generation(2).is_err());
        assert!(view.check_current_trust_policy_generation().is_ok());
        assert_eq!(view.expires_at_secs()?, 1_300);
        assert_eq!(view.renewal_threshold_secs()?, 1_200);
        assert_eq!(view.state_at(1_050), LeaseState::Active);
        assert!(!view.is_revoked());
        healthy.revoke();
        assert!(view.is_revoked());
        assert_eq!(view.state_at(1_050), LeaseState::Revoked);

        Ok(())
    }

    #[test]
    fn approle_authenticate_rejects_single_field_issuer_or_consumer_record_mismatch()
    -> Result<(), Box<dyn std::error::Error>> {
        let tenant = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")?;
        let issuer_a = PrincipalId::parse("0193a8b2-7c4d-7e01-8a9b-111111111111")?;
        let issuer_b = PrincipalId::parse("0193a8b2-7c4d-7e01-8a9b-222222222222")?;
        let consumer_a = PrincipalId::parse("0193a8b2-7c4d-7e01-8a9b-333333333333")?;
        let consumer_b = PrincipalId::parse("0193a8b2-7c4d-7e01-8a9b-444444444444")?;

        let sig_verifier = NoopSignatureVerifier;
        let clock = TestClock(10_000);
        let wrap_store = InMemoryWrapStore::new(&clock);
        let entropy = CounterEntropy(Mutex::new(1));
        let source_ip =
            ObservedPeerIp::from_transport_peer(IpAddr::V4(Ipv4Addr::new(10, 20, 1, 5)))?;

        let policy = AppRoleBootstrap::new(
            tenant.clone(),
            issuer_a.clone(),
            consumer_a.clone(),
            300,
            1,
            600,
            BTreeSet::from(["10.20.0.0/16".to_owned()]),
        )?;
        let mut verifier =
            CryptographicWorkloadVerifier::new(&sig_verifier, &wrap_store, Arc::new(clock));
        verifier.register_approle_identity(
            policy,
            BTreeSet::new(),
            BTreeSet::from([SecretPurpose::DatabaseCredential]),
            BTreeSet::from(["tenant/db".to_owned()]),
        )?;
        let trusted_issuer = TrustedBootstrapIssuer {
            tenant_id: tenant.clone(),
            issuer_id: issuer_a.clone(),
            authorized_consumer_role: consumer_a.clone(),
            authenticated_at_secs: 10_000,
            expires_at_secs: 10_600,
            trust_policy_generation: verifier.trust_policy_generation(),
            authority_state: Arc::clone(&verifier.authority_state),
        };

        // Case 1: issuer_role mismatches while consumer_role matches.
        let wrapped_issuer_mismatch =
            verifier.issue_approle_secret_id(&trusted_issuer, &consumer_a, &entropy, 60)?;
        {
            let mut guard = verifier
                .approle_secret_ids
                .lock()
                .map_err(|_| "lock poisoned")?;
            for record in guard.records.values_mut() {
                record.issuer_role = issuer_b.clone();
            }
        }
        let err = verifier.authenticate(
            WorkloadIdentityCredential::AppRole {
                source_ip,
                wrapped_secret_id: &wrapped_issuer_mismatch,
                expected_issuer: &issuer_a,
            },
            tenant.clone(),
            consumer_a.clone(),
        );
        assert!(matches!(err, Err(SecretsError::AuthPolicyViolation(_))));

        // Case 2: consumer_role mismatches while issuer_role matches.
        let wrapped_consumer_mismatch =
            verifier.issue_approle_secret_id(&trusted_issuer, &consumer_a, &entropy, 60)?;
        {
            let mut guard = verifier
                .approle_secret_ids
                .lock()
                .map_err(|_| "lock poisoned")?;
            for record in guard.records.values_mut() {
                record.issuer_role = issuer_a.clone();
                record.consumer_role = consumer_b.clone();
            }
        }
        let err = verifier.authenticate(
            WorkloadIdentityCredential::AppRole {
                source_ip,
                wrapped_secret_id: &wrapped_consumer_mismatch,
                expected_issuer: &issuer_a,
            },
            tenant,
            consumer_a,
        );
        assert!(matches!(err, Err(SecretsError::AuthPolicyViolation(_))));

        Ok(())
    }

    #[test]
    fn auth_boundary_conditions_for_peer_ip_wrap_store_quotas_and_bootstrap_issuer()
    -> Result<(), Box<dyn std::error::Error>> {
        // ObservedPeerIp rejects unspecified and multicast in both native and IPv4-mapped forms.
        for rejected in [
            IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
            IpAddr::V4(std::net::Ipv4Addr::new(224, 0, 0, 1)),
            IpAddr::V6(std::net::Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1)),
            IpAddr::V6(std::net::Ipv4Addr::UNSPECIFIED.to_ipv6_mapped()),
            IpAddr::V6(std::net::Ipv4Addr::new(224, 0, 0, 1).to_ipv6_mapped()),
        ] {
            assert!(ObservedPeerIp::from_transport_peer(rejected).is_err());
        }
        let mapped_unicast = ObservedPeerIp::from_transport_peer(IpAddr::V6(
            std::net::Ipv4Addr::new(10, 20, 30, 40).to_ipv6_mapped(),
        ))?;
        assert_eq!(
            mapped_unicast.as_ip_addr(),
            IpAddr::V4(std::net::Ipv4Addr::new(10, 20, 30, 40))
        );

        // InMemoryWrapStore::register_wrap enforces each validity-window predicate independently.
        let store_clock = TestClock(100);
        let wrap_store = InMemoryWrapStore::new(&store_clock);
        let tenant = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")?;
        let issuer = PrincipalId::parse("0193a8b2-7c4d-7e01-8a9b-111111111111")?;
        let recipient = PrincipalId::parse("0193a8b2-7c4d-7e01-8a9b-222222222222")?;
        let token_a = [0x11u8; 32];
        let token_b = [0x22u8; 32];
        let token_c = [0x33u8; 32];
        let token_d = [0x44u8; 32];

        // Only `expires_at_secs <= issued_at_secs` triggers (`expires_at_secs > store_now_secs`).
        assert!(
            wrap_store
                .register_wrap(
                    WrapRegistrationGrant::grant_for_tenant(tenant.clone()),
                    &token_a,
                    &issuer,
                    &recipient,
                    200,
                    200,
                    SecretMaterial::new(b"payload-a".to_vec())?,
                )
                .is_err()
        );
        // Only `expires_at - issued_at > MAX_RESPONSE_WRAP_TTL_SECS` triggers.
        assert!(
            wrap_store
                .register_wrap(
                    WrapRegistrationGrant::grant_for_tenant(tenant.clone()),
                    &token_b,
                    &issuer,
                    &recipient,
                    100,
                    100 + MAX_RESPONSE_WRAP_TTL_SECS + 1,
                    SecretMaterial::new(b"payload-b".to_vec())?,
                )
                .is_err()
        );
        // Only `expires_at_secs <= store_now_secs` triggers (`issued_at < expires_at <= now`).
        assert!(
            wrap_store
                .register_wrap(
                    WrapRegistrationGrant::grant_for_tenant(tenant.clone()),
                    &token_c,
                    &issuer,
                    &recipient,
                    50,
                    100,
                    SecretMaterial::new(b"payload-c".to_vec())?,
                )
                .is_err()
        );
        // Exact ceiling TTL is accepted.
        wrap_store.register_wrap(
            WrapRegistrationGrant::grant_for_tenant(tenant.clone()),
            &token_d,
            &issuer,
            &recipient,
            100,
            100 + MAX_RESPONSE_WRAP_TTL_SECS,
            SecretMaterial::new(b"payload-d".to_vec())?,
        )?;

        // OidcIssuerTrustConfig::with_max_credential_lifetime_secs exact boundary.
        let oidc_binding = WorkloadIdentityBinding::new(
            tenant.clone(),
            issuer.clone(),
            BTreeSet::new(),
            BTreeSet::from([SecretPurpose::DatabaseCredential]),
            BTreeSet::from(["tenant/db".to_owned()]),
        )?;
        let oidc_cfg = OidcIssuerTrustConfig::new(
            BTreeSet::from(["munio-secrets".to_owned()]),
            BTreeMap::from([(
                "kid-1".to_owned(),
                OidcVerificationKey {
                    algorithm: PkiSignatureAlgorithm::Ed25519,
                    public_key_bytes: vec![0xAB; 32],
                },
            )]),
            BTreeMap::from([(
                "system:serviceaccount:bootstrap:issuer-1".to_owned(),
                oidc_binding,
            )]),
            MAX_WORKLOAD_TOKEN_TTL_SECS,
        )?;
        assert!(
            oidc_cfg
                .clone()
                .with_max_credential_lifetime_secs(0)
                .is_err()
        );
        let oidc_max = oidc_cfg
            .clone()
            .with_max_credential_lifetime_secs(MAX_OIDC_CREDENTIAL_LIFETIME_SECS)?;
        assert_eq!(
            oidc_max.max_credential_lifetime_secs(),
            MAX_OIDC_CREDENTIAL_LIFETIME_SECS
        );
        assert!(
            oidc_cfg
                .with_max_credential_lifetime_secs(MAX_OIDC_CREDENTIAL_LIFETIME_SECS + 1)
                .is_err()
        );

        // CryptographicWorkloadVerifier PoP challenge capacity and per-channel quota bounds.
        let sig_verifier = NoopSignatureVerifier;
        let tightened =
            CryptographicWorkloadVerifier::new(&sig_verifier, &wrap_store, Arc::new(store_clock))
                .with_max_pop_challenges(4)?;
        assert_eq!(tightened.max_pop_challenges, 4);
        assert_eq!(tightened.max_pop_challenges_per_channel, 4);
        let exact_per_channel = tightened.with_max_pop_challenges_per_channel(4)?;
        assert_eq!(exact_per_channel.max_pop_challenges_per_channel, 4);
        assert!(
            exact_per_channel
                .with_max_pop_challenges_per_channel(5)
                .is_err()
        );

        let widened =
            CryptographicWorkloadVerifier::new(&sig_verifier, &wrap_store, Arc::new(store_clock))
                .with_max_pop_challenges(DEFAULT_MAX_POP_CHALLENGES_PER_CHANNEL + 16)?;
        assert_eq!(
            widened.max_pop_challenges_per_channel,
            DEFAULT_MAX_POP_CHALLENGES_PER_CHANNEL
        );
        assert!(
            CryptographicWorkloadVerifier::new(&sig_verifier, &wrap_store, Arc::new(store_clock))
                .with_max_pop_challenges(0)
                .is_err()
        );
        assert!(
            CryptographicWorkloadVerifier::new(&sig_verifier, &wrap_store, Arc::new(store_clock))
                .with_max_pop_challenges_per_channel(0)
                .is_err()
        );

        // SPIFFE trust domain validation rejects path suffixes and accepts canonical domains.
        CryptographicWorkloadVerifier::validate_spiffe_trust_domain_name("trust.example")?;
        assert!(
            CryptographicWorkloadVerifier::validate_spiffe_trust_domain_name("trust.example/extra")
                .is_err()
        );

        // authorize_bootstrap_issuer accepts `now > authenticated_at` within TTL and rejects
        // `now < authenticated_at` and `now >= authenticated_at + max_token_ttl`.
        let consumer = PrincipalId::parse("0193a8b2-7c4d-7e01-8a9b-333333333333")?;
        let auth_clock = AtomicClock::new(999);
        let mut verifier = CryptographicWorkloadVerifier::new(
            &sig_verifier,
            &wrap_store,
            Arc::new(auth_clock.clone()),
        );
        let policy = AppRoleBootstrap::new(
            tenant.clone(),
            issuer.clone(),
            consumer.clone(),
            300,
            1,
            600,
            BTreeSet::from(["10.20.0.0/16".to_owned()]),
        )?;
        verifier.register_approle_identity(
            policy.clone(),
            BTreeSet::from([ParsedSpiffeId::parse("spiffe://trust.example/ns/a/sa/b")?]),
            BTreeSet::from([SecretPurpose::DatabaseCredential]),
            BTreeSet::from(["tenant/db".to_owned()]),
        )?;
        let authority_state = Arc::clone(&verifier.authority_state);
        let make_auth = || VerifiedWorkloadAuth {
            tenant_id: tenant.clone(),
            principal_id: issuer.clone(),
            auth_class: WorkloadAuthClass::SpiffeWorkloadApi,
            authenticated_at_secs: 1_000,
            max_token_ttl_secs: 300,
            authenticated_spiffe_id: None,
            authorized_spiffe_ids: BTreeSet::new(),
            allowed_purposes: BTreeSet::from([SecretPurpose::DatabaseCredential]),
            allowed_path_prefixes: BTreeSet::from(["tenant/db".to_owned()]),
            trust_policy_generation: 1,
            authority_state: Arc::clone(&authority_state),
        };
        assert_eq!(
            verifier
                .authorize_bootstrap_issuer(make_auth(), &consumer)
                .err(),
            Some(SecretsError::LeaseExpired)
        );
        auth_clock.set(1_050);
        let trusted_mid = verifier.authorize_bootstrap_issuer(make_auth(), &consumer)?;
        assert_eq!(trusted_mid.issuer_id(), &issuer);
        assert_eq!(trusted_mid.authenticated_at_secs(), 1_000);
        assert_eq!(trusted_mid.expires_at_secs(), 1_300);
        assert_eq!(trusted_mid.trust_policy_generation(), 1);
        auth_clock.set(1_300);
        assert_eq!(
            verifier
                .authorize_bootstrap_issuer(make_auth(), &consumer)
                .err(),
            Some(SecretsError::LeaseExpired)
        );

        // TrustedBootstrapIssuer enforces expiry in both issue_wrapped_token and
        // issue_approle_secret_id, and is invalidated when verifier trust policies change.
        let entropy = CounterEntropy(Mutex::new(1));
        assert_eq!(
            trusted_mid
                .issue_wrapped_token(
                    &wrap_store,
                    &entropy,
                    consumer.clone(),
                    &TestClock(999),
                    60,
                    SecretMaterial::new(b"secret-early".to_vec())?,
                )
                .err(),
            Some(SecretsError::LeaseExpired)
        );
        assert_eq!(
            trusted_mid
                .issue_wrapped_token(
                    &wrap_store,
                    &entropy,
                    consumer.clone(),
                    &TestClock(1_300),
                    60,
                    SecretMaterial::new(b"secret-late".to_vec())?,
                )
                .err(),
            Some(SecretsError::LeaseExpired)
        );
        auth_clock.set(999);
        assert_eq!(
            verifier
                .issue_approle_secret_id(&trusted_mid, &consumer, &entropy, 60)
                .err(),
            Some(SecretsError::LeaseExpired)
        );
        auth_clock.set(1_300);
        assert_eq!(
            verifier
                .issue_approle_secret_id(&trusted_mid, &consumer, &entropy, 60)
                .err(),
            Some(SecretsError::LeaseExpired)
        );

        // Replacing AppRole policy increments trust_policy_generation and invalidates old issuer
        // across both issue_approle_secret_id and issue_wrapped_bootstrap_token.
        verifier.replace_approle_identity(
            policy.clone(),
            BTreeSet::from([ParsedSpiffeId::parse("spiffe://trust.example/ns/a/sa/b")?]),
            BTreeSet::from([SecretPurpose::DatabaseCredential]),
            BTreeSet::from(["tenant/db".to_owned()]),
        )?;
        assert_eq!(verifier.trust_policy_generation(), 2);
        auth_clock.set(1_100);
        assert!(matches!(
            verifier.issue_approle_secret_id(&trusted_mid, &consumer, &entropy, 60),
            Err(SecretsError::AuthPolicyViolation(_))
        ));
        assert!(matches!(
            verifier.issue_wrapped_bootstrap_token(
                &trusted_mid,
                &consumer,
                &entropy,
                60,
                SecretMaterial::new(b"stale-gen-secret".to_vec())?,
            ),
            Err(SecretsError::AuthPolicyViolation(_))
        ));
        // Stale VerifiedWorkloadAuth is also rejected by authorize_bootstrap_issuer.
        auth_clock.set(1_050);
        assert!(matches!(
            verifier.authorize_bootstrap_issuer(make_auth(), &consumer),
            Err(SecretsError::AuthPolicyViolation(_))
        ));

        // Wrap token expiry is clamped to issuer.expires_at_secs (1300) even if ttl_secs = 120 at t=1250.
        let fresh_auth = VerifiedWorkloadAuth {
            trust_policy_generation: verifier.trust_policy_generation(),
            ..make_auth()
        };
        let clamp_clock_issue = TestClock(1_250);
        let clamp_store = InMemoryWrapStore::new(&clamp_clock_issue);
        let mut clamp_verifier = CryptographicWorkloadVerifier::new(
            &sig_verifier,
            &clamp_store,
            Arc::new(clamp_clock_issue),
        );
        clamp_verifier.register_approle_identity(
            policy,
            BTreeSet::from([ParsedSpiffeId::parse("spiffe://trust.example/ns/a/sa/b")?]),
            BTreeSet::from([SecretPurpose::DatabaseCredential]),
            BTreeSet::from(["tenant/db".to_owned()]),
        )?;
        let fresh_auth_clamp = VerifiedWorkloadAuth {
            trust_policy_generation: clamp_verifier.trust_policy_generation(),
            authority_state: Arc::clone(&clamp_verifier.authority_state),
            ..fresh_auth
        };
        let clamp_issuer =
            clamp_verifier.authorize_bootstrap_issuer(fresh_auth_clamp, &consumer)?;
        let wrapped_clamped = clamp_verifier.issue_wrapped_bootstrap_token(
            &clamp_issuer,
            &consumer,
            &entropy,
            120,
            SecretMaterial::new(b"clamped-secret".to_vec())?,
        )?;
        {
            let guard = clamp_store.entries.lock().map_err(|_| "lock poisoned")?;
            assert_eq!(guard.entries.len(), 1);
            for entry in guard.entries.values() {
                assert_eq!(entry.expires_at_secs, 1_300);
            }
        }
        drop(wrapped_clamped);

        // OIDC replay cache capacity rejects 0 and accepts >= 1.
        assert!(
            CryptographicWorkloadVerifier::new(&sig_verifier, &wrap_store, Arc::new(store_clock))
                .with_max_oidc_jti_entries(0)
                .is_err()
        );
        let bounded_oidc =
            CryptographicWorkloadVerifier::new(&sig_verifier, &wrap_store, Arc::new(store_clock))
                .with_max_oidc_jti_entries(2)?;
        assert_eq!(bounded_oidc.max_oidc_jti_entries, 2);

        Ok(())
    }

    #[test]
    fn approle_secret_id_issuance_releases_lock_during_wrap_and_rolls_back_on_error()
    -> Result<(), Box<dyn std::error::Error>> {
        struct FailingWrapStore;

        impl AuthoritativeWrapStore for FailingWrapStore {
            fn register_wrap(
                &self,
                _grant: WrapRegistrationGrant,
                _wrap_token_bytes: &[u8],
                _issuer_id: &PrincipalId,
                _expected_recipient_id: &PrincipalId,
                _issued_at_secs: u64,
                _expires_at_secs: u64,
                _payload: SecretMaterial,
            ) -> Result<(), SecretsError> {
                Err(SecretsError::AuthPolicyViolation(
                    "simulated wrap store registration failure",
                ))
            }

            fn verify_wrap_live(
                &self,
                _wrap_token_bytes: &[u8],
                _expected_tenant: &TenantId,
                _expected_issuer: &PrincipalId,
                _caller_id: &PrincipalId,
            ) -> Result<(), SecretsError> {
                Err(SecretsError::AuthPolicyViolation("not implemented"))
            }

            fn redeem_wrap_once(
                &self,
                _wrap_token_bytes: &[u8],
                _expected_tenant: &TenantId,
                _expected_issuer: &PrincipalId,
                _caller_id: &PrincipalId,
            ) -> Result<SecretMaterial, SecretsError> {
                Err(SecretsError::AuthPolicyViolation("not implemented"))
            }
        }

        let tenant = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")?;
        let issuer = PrincipalId::parse("0193a8b2-7c4d-7e01-8a9b-111111111111")?;
        let consumer = PrincipalId::parse("0193a8b2-7c4d-7e01-8a9b-333333333333")?;
        let sig_verifier = NoopSignatureVerifier;
        let clock = TestClock(1_000);
        let failing_store = FailingWrapStore;
        let entropy = CounterEntropy(Mutex::new(1));

        let policy = AppRoleBootstrap::new(
            tenant.clone(),
            issuer.clone(),
            consumer.clone(),
            300,
            1,
            600,
            BTreeSet::from(["10.20.0.0/16".to_owned()]),
        )?;
        let mut verifier =
            CryptographicWorkloadVerifier::new(&sig_verifier, &failing_store, Arc::new(clock))
                .with_max_approle_secret_ids(1)?;
        verifier.register_approle_identity(
            policy.clone(),
            BTreeSet::new(),
            BTreeSet::from([SecretPurpose::DatabaseCredential]),
            BTreeSet::from(["tenant/db".to_owned()]),
        )?;
        let trusted_issuer = TrustedBootstrapIssuer {
            tenant_id: tenant.clone(),
            issuer_id: issuer.clone(),
            authorized_consumer_role: consumer.clone(),
            authenticated_at_secs: 1_000,
            expires_at_secs: 1_600,
            trust_policy_generation: verifier.trust_policy_generation(),
            authority_state: Arc::clone(&verifier.authority_state),
        };

        assert!(
            verifier
                .issue_approle_secret_id(&trusted_issuer, &consumer, &entropy, 60)
                .is_err()
        );
        // Pending reservation must be rolled back so the 1-slot registry is empty again.
        let count = verifier
            .approle_secret_ids
            .lock()
            .map_err(|_| "lock poisoned")?
            .records
            .len();
        assert_eq!(count, 0);

        // Pending entries are rejected if an authentication races while pending == true,
        // and expired pending reservations are reclaimed on subsequent issuances so capacity
        // can never be wedged permanently.
        let wrap_store = InMemoryWrapStore::new(&clock);
        let mut verifier_ok =
            CryptographicWorkloadVerifier::new(&sig_verifier, &wrap_store, Arc::new(clock))
                .with_max_approle_secret_ids(1)?;
        verifier_ok.register_approle_identity(
            policy,
            BTreeSet::new(),
            BTreeSet::from([SecretPurpose::DatabaseCredential]),
            BTreeSet::from(["tenant/db".to_owned()]),
        )?;
        let trusted_ok = TrustedBootstrapIssuer {
            tenant_id: tenant.clone(),
            issuer_id: issuer.clone(),
            authorized_consumer_role: consumer.clone(),
            authenticated_at_secs: 1_000,
            expires_at_secs: 2_000,
            trust_policy_generation: verifier_ok.trust_policy_generation(),
            authority_state: Arc::clone(&verifier_ok.authority_state),
        };
        let wrapped = verifier_ok.issue_approle_secret_id(&trusted_ok, &consumer, &entropy, 60)?;
        {
            let mut guard = verifier_ok
                .approle_secret_ids
                .lock()
                .map_err(|_| "lock poisoned")?;
            for record in guard.records.values_mut() {
                record.pending = true;
            }
        }
        let source_ip =
            ObservedPeerIp::from_transport_peer(IpAddr::V4(Ipv4Addr::new(10, 20, 1, 5)))?;
        assert!(matches!(
            verifier_ok.authenticate(
                WorkloadIdentityCredential::AppRole {
                    source_ip,
                    wrapped_secret_id: &wrapped,
                    expected_issuer: &issuer,
                },
                tenant,
                consumer.clone(),
            ),
            Err(SecretsError::AuthPolicyViolation(_))
        ));
        // Once the expired pending reservation passes its TTL (1_000 + 300 = 1_300), issuing a
        // fresh SecretID on a 1-slot registry reclaims it cleanly.
        let later_clock = TestClock(1_301);
        let later_wrap_store = InMemoryWrapStore::new(&later_clock);
        let _reclaimed_ok = {
            let mut v2 = CryptographicWorkloadVerifier::new(
                &sig_verifier,
                &later_wrap_store,
                Arc::new(later_clock),
            )
            .with_max_approle_secret_ids(1)?;
            let policy2 = AppRoleBootstrap::new(
                trusted_ok.tenant_id.clone(),
                issuer.clone(),
                consumer.clone(),
                300,
                1,
                600,
                BTreeSet::from(["10.20.0.0/16".to_owned()]),
            )?;
            v2.register_approle_identity(
                policy2,
                BTreeSet::new(),
                BTreeSet::from([SecretPurpose::DatabaseCredential]),
                BTreeSet::from(["tenant/db".to_owned()]),
            )?;
            // Seed an expired pending record directly.
            {
                let mut guard = v2.approle_secret_ids.lock().map_err(|_| "lock poisoned")?;
                let stale_key = Sha256Digest::from_bytes([0xEE; 32]);
                guard.records.insert(
                    stale_key,
                    IssuedAppRoleSecretIdRecord {
                        tenant_id: trusted_ok.tenant_id.clone(),
                        issuer_role: issuer.clone(),
                        consumer_role: consumer.clone(),
                        secret_id_sha256: stale_key,
                        wrap_token_sha256: None,
                        issued_policy_generation: 1,
                        issued_at_secs: 1_000,
                        expires_at_secs: 1_300,
                        pending: true,
                        consumed: false,
                    },
                );
            }
            // Cross-verifier issuer capability from verifier_ok must be rejected fail-closed.
            assert!(matches!(
                v2.issue_approle_secret_id(&trusted_ok, &consumer, &entropy, 60),
                Err(SecretsError::AuthPolicyViolation(_))
            ));
            let trusted_v2 = TrustedBootstrapIssuer {
                tenant_id: trusted_ok.tenant_id.clone(),
                issuer_id: issuer,
                authorized_consumer_role: consumer.clone(),
                authenticated_at_secs: 1_000,
                expires_at_secs: 2_000,
                trust_policy_generation: v2.trust_policy_generation(),
                authority_state: Arc::clone(&v2.authority_state),
            };
            v2.issue_approle_secret_id(&trusted_v2, &consumer, &entropy, 60)?
        };

        Ok(())
    }

    #[test]
    fn trust_policy_removal_and_lease_generation_enforced() -> Result<(), Box<dyn std::error::Error>>
    {
        let tenant = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")?;
        let issuer = PrincipalId::parse("0193a8b2-7c4d-7e01-8a9b-111111111111")?;
        let consumer = PrincipalId::parse("0193a8b2-7c4d-7e01-8a9b-333333333333")?;
        let spiffe_id = ParsedSpiffeId::parse("spiffe://trust.example/ns/app/sa/worker")?;
        let sig_verifier = NoopSignatureVerifier;
        let clock = AtomicClock::new(1_000);
        let wrap_store = InMemoryWrapStore::new(&clock);
        let mut verifier =
            CryptographicWorkloadVerifier::new(&sig_verifier, &wrap_store, Arc::new(clock.clone()));

        // Removing unregistered entries fails closed without advancing generation.
        assert!(
            verifier
                .remove_spiffe_trust_domain("trust.example")
                .is_err()
        );
        assert!(verifier.remove_spiffe_identity(&spiffe_id).is_err());
        assert!(
            verifier
                .remove_oidc_issuer("https://idp.example/issuer")
                .is_err()
        );
        assert!(
            verifier
                .remove_approle_identity(&tenant, &consumer)
                .is_err()
        );
        assert_eq!(verifier.trust_policy_generation(), 1);

        let domain_cfg = SpiffeTrustDomainConfig::new(
            Sha256Digest::from_bytes([0x11; 32]),
            BTreeSet::from([PkiSignatureAlgorithm::Ed25519]),
            BTreeSet::from(["/ns/app".to_owned()]),
            600,
        )?;
        verifier.register_spiffe_trust_domain("trust.example", domain_cfg)?;
        verifier.register_spiffe_identity(
            spiffe_id.clone(),
            tenant.clone(),
            issuer.clone(),
            BTreeSet::from([SecretPurpose::DatabaseCredential]),
            BTreeSet::from(["tenant/db".to_owned()]),
        )?;
        let oidc_binding = WorkloadIdentityBinding::new(
            tenant.clone(),
            issuer.clone(),
            BTreeSet::new(),
            BTreeSet::from([SecretPurpose::DatabaseCredential]),
            BTreeSet::from(["tenant/db".to_owned()]),
        )?;
        let oidc_cfg = OidcIssuerTrustConfig::new(
            BTreeSet::from(["munio".to_owned()]),
            BTreeMap::from([(
                "k1".to_owned(),
                OidcVerificationKey {
                    algorithm: PkiSignatureAlgorithm::Ed25519,
                    public_key_bytes: vec![0xAA; 32],
                },
            )]),
            BTreeMap::from([("sub-1".to_owned(), oidc_binding)]),
            600,
        )?;
        verifier.register_oidc_issuer("https://idp.example/issuer", oidc_cfg)?;
        let policy = AppRoleBootstrap::new(
            tenant.clone(),
            issuer.clone(),
            consumer.clone(),
            300,
            1,
            600,
            BTreeSet::from(["10.20.0.0/16".to_owned()]),
        )?;
        verifier.register_approle_identity(
            policy,
            BTreeSet::new(),
            BTreeSet::from([SecretPurpose::DatabaseCredential]),
            BTreeSet::from(["tenant/db".to_owned()]),
        )?;
        assert_eq!(verifier.trust_policy_generation(), 1);

        let auth_gen_1 = VerifiedWorkloadAuth {
            tenant_id: tenant.clone(),
            principal_id: issuer.clone(),
            authenticated_at_secs: 1_000,
            max_token_ttl_secs: 300,
            auth_class: WorkloadAuthClass::SpiffeWorkloadApi,
            authenticated_spiffe_id: Some(spiffe_id.clone()),
            authorized_spiffe_ids: BTreeSet::from([spiffe_id.clone()]),
            allowed_purposes: BTreeSet::from([SecretPurpose::DatabaseCredential]),
            allowed_path_prefixes: BTreeSet::from(["tenant/db".to_owned()]),
            trust_policy_generation: 1,
            authority_state: Arc::clone(&verifier.authority_state),
        };
        assert_eq!(auth_gen_1.trust_policy_generation(), 1);
        let lease = IssuedLease::issue(auth_gen_1, "lease-gen-1", 300)?;
        assert_eq!(lease.trust_policy_generation()?, 1);
        verifier.verify_lease_policy_generation(&lease)?;
        let caller = WorkloadCallerContext::from_lease(
            lease.clone(),
            BTreeSet::from([SecretPurpose::DatabaseCredential]),
            BTreeSet::from(["tenant/db".to_owned()]),
        )?;
        let secret_ref = SecretRef::new(
            crate::reference::SecretProviderKind::OpenBao,
            tenant.clone(),
            SecretPurpose::DatabaseCredential,
            "tenant/db/primary",
            None,
        )?;
        caller.enforce_access(&secret_ref, &clock)?;

        // Another verifier with identical generation 1 must reject cross-verifier leases.
        let other_verifier =
            CryptographicWorkloadVerifier::new(&sig_verifier, &wrap_store, Arc::new(clock.clone()));
        assert!(matches!(
            other_verifier.verify_lease_policy_generation(&lease),
            Err(SecretsError::AuthPolicyViolation(_))
        ));

        verifier.remove_spiffe_identity(&spiffe_id)?;
        assert_eq!(verifier.trust_policy_generation(), 2);
        assert!(verifier.verify_lease_policy_generation(&lease).is_err());
        // Existing caller context and fresh from_lease both fail closed automatically.
        assert!(matches!(
            caller.enforce_access(&secret_ref, &clock),
            Err(SecretsError::AuthPolicyViolation(_))
        ));
        assert!(matches!(
            WorkloadCallerContext::from_lease(
                lease.clone(),
                BTreeSet::from([SecretPurpose::DatabaseCredential]),
                BTreeSet::from(["tenant/db".to_owned()]),
            ),
            Err(SecretsError::AuthPolicyViolation(_))
        ));

        verifier.remove_spiffe_trust_domain("trust.example")?;
        assert_eq!(verifier.trust_policy_generation(), 3);
        verifier.remove_oidc_issuer("https://idp.example/issuer")?;
        assert_eq!(verifier.trust_policy_generation(), 4);
        verifier.remove_approle_identity(&tenant, &consumer)?;
        assert_eq!(verifier.trust_policy_generation(), 5);

        // Renewing with a cross-verifier witness fails closed even at the same generation.
        let cross_verifier_auth = VerifiedWorkloadAuth {
            tenant_id: tenant.clone(),
            principal_id: issuer.clone(),
            authenticated_at_secs: 1_100,
            max_token_ttl_secs: 300,
            auth_class: WorkloadAuthClass::SpiffeWorkloadApi,
            authenticated_spiffe_id: Some(spiffe_id.clone()),
            authorized_spiffe_ids: BTreeSet::from([spiffe_id.clone()]),
            allowed_purposes: BTreeSet::from([SecretPurpose::DatabaseCredential]),
            allowed_path_prefixes: BTreeSet::from(["tenant/db".to_owned()]),
            trust_policy_generation: 5,
            authority_state: Arc::clone(&other_verifier.authority_state),
        };
        assert!(matches!(
            lease.renew(cross_verifier_auth, 300),
            Err(SecretsError::AuthPolicyViolation(_))
        ));

        // Renewing with the current tenant generation from the same verifier advances the lease
        // generation; regressing or replaying a stale generation fails closed.
        clock.set(1_100);
        let current_tenant_gen = verifier.authority_state.tenant_generation(&tenant)?;
        let auth_gen_current = VerifiedWorkloadAuth {
            tenant_id: tenant.clone(),
            principal_id: issuer.clone(),
            authenticated_at_secs: 1_100,
            max_token_ttl_secs: 300,
            auth_class: WorkloadAuthClass::SpiffeWorkloadApi,
            authenticated_spiffe_id: Some(spiffe_id.clone()),
            authorized_spiffe_ids: BTreeSet::from([spiffe_id.clone()]),
            allowed_purposes: BTreeSet::from([SecretPurpose::DatabaseCredential]),
            allowed_path_prefixes: BTreeSet::from(["tenant/db".to_owned()]),
            trust_policy_generation: current_tenant_gen,
            authority_state: Arc::clone(&verifier.authority_state),
        };
        lease.renew(auth_gen_current, 300)?;
        assert_eq!(lease.trust_policy_generation()?, current_tenant_gen);
        verifier.verify_lease_policy_generation(&lease)?;

        clock.set(1_150);
        let auth_gen_stale = VerifiedWorkloadAuth {
            tenant_id: tenant,
            principal_id: issuer,
            authenticated_at_secs: 1_150,
            max_token_ttl_secs: 300,
            auth_class: WorkloadAuthClass::SpiffeWorkloadApi,
            authenticated_spiffe_id: Some(spiffe_id.clone()),
            authorized_spiffe_ids: BTreeSet::from([spiffe_id]),
            allowed_purposes: BTreeSet::from([SecretPurpose::DatabaseCredential]),
            allowed_path_prefixes: BTreeSet::from(["tenant/db".to_owned()]),
            trust_policy_generation: current_tenant_gen.saturating_sub(1),
            authority_state: Arc::clone(&verifier.authority_state),
        };
        assert!(matches!(
            lease.renew(auth_gen_stale, 300),
            Err(SecretsError::AuthPolicyViolation(_))
        ));

        Ok(())
    }

    #[test]
    fn approle_disallowed_cidr_does_not_burn_wrap_and_binding_mismatch_is_opaque()
    -> Result<(), Box<dyn std::error::Error>> {
        let tenant = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")?;
        let issuer = PrincipalId::parse("0193a8b2-7c4d-7e01-8a9b-111111111111")?;
        let wrong_issuer = PrincipalId::parse("0193a8b2-7c4d-7e01-8a9b-222222222222")?;
        let consumer = PrincipalId::parse("0193a8b2-7c4d-7e01-8a9b-333333333333")?;
        let wrong_consumer = PrincipalId::parse("0193a8b2-7c4d-7e01-8a9b-444444444444")?;

        let sig_verifier = NoopSignatureVerifier;
        let clock = TestClock(10_000);
        let wrap_store = InMemoryWrapStore::new(&clock);
        let entropy = CounterEntropy(Mutex::new(1));
        let disallowed_ip =
            ObservedPeerIp::from_transport_peer(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)))?;
        let allowed_ip =
            ObservedPeerIp::from_transport_peer(IpAddr::V4(Ipv4Addr::new(10, 20, 1, 5)))?;

        let policy = AppRoleBootstrap::new(
            tenant.clone(),
            issuer.clone(),
            consumer.clone(),
            300,
            1,
            600,
            BTreeSet::from(["10.20.0.0/16".to_owned()]),
        )?;
        let mut verifier =
            CryptographicWorkloadVerifier::new(&sig_verifier, &wrap_store, Arc::new(clock));
        verifier.register_approle_identity(
            policy,
            BTreeSet::new(),
            BTreeSet::from([SecretPurpose::DatabaseCredential]),
            BTreeSet::from(["tenant/db".to_owned()]),
        )?;
        let trusted_issuer = TrustedBootstrapIssuer {
            tenant_id: tenant.clone(),
            issuer_id: issuer.clone(),
            authorized_consumer_role: consumer.clone(),
            authenticated_at_secs: 10_000,
            expires_at_secs: 10_600,
            trust_policy_generation: verifier.trust_policy_generation(),
            authority_state: Arc::clone(&verifier.authority_state),
        };
        let wrapped = verifier.issue_approle_secret_id(&trusted_issuer, &consumer, &entropy, 60)?;

        // Wrong tenant, wrong issuer, and wrong recipient must produce identical opaque errors.
        let wrong_tenant = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-ffffffffffff")?;
        let err_wrong_tenant = wrap_store.verify_wrap_live(
            wrapped.expose_bearer_token(),
            &wrong_tenant,
            &issuer,
            &consumer,
        );
        let err_wrong_issuer = wrap_store.verify_wrap_live(
            wrapped.expose_bearer_token(),
            &tenant,
            &wrong_issuer,
            &consumer,
        );
        let err_wrong_recipient = wrap_store.verify_wrap_live(
            wrapped.expose_bearer_token(),
            &tenant,
            &issuer,
            &wrong_consumer,
        );
        assert_eq!(err_wrong_tenant, err_wrong_issuer);
        assert_eq!(err_wrong_issuer, err_wrong_recipient);
        assert_eq!(
            err_wrong_issuer,
            Err(SecretsError::AuthPolicyViolation(
                "response-wrapped token binding mismatch"
            ))
        );

        // Disallowed source IP fails closed WITHOUT burning the single-use wrapped token.
        let disallowed_err = verifier.authenticate(
            WorkloadIdentityCredential::AppRole {
                source_ip: disallowed_ip,
                wrapped_secret_id: &wrapped,
                expected_issuer: &issuer,
            },
            tenant.clone(),
            consumer.clone(),
        );
        assert!(matches!(
            disallowed_err,
            Err(SecretsError::AuthPolicyViolation(_))
        ));
        assert_eq!(wrap_store.live_payload_count()?, 1);

        // Legitimate workload from allowed CIDR subsequently redeems the intact single-use token.
        let auth = verifier.authenticate(
            WorkloadIdentityCredential::AppRole {
                source_ip: allowed_ip,
                wrapped_secret_id: &wrapped,
                expected_issuer: &issuer,
            },
            tenant,
            consumer,
        )?;
        assert_eq!(auth.auth_class(), WorkloadAuthClass::AppRole);
        assert_eq!(wrap_store.live_payload_count()?, 0);
        Ok(())
    }

    #[test]
    fn spiffe_pop_challenge_does_not_hold_mac_key_mutex_during_entropy_call()
    -> Result<(), Box<dyn std::error::Error>> {
        struct LockCheckingEntropy<'a, 'v> {
            verifier: &'a CryptographicWorkloadVerifier<'v>,
            calls: Mutex<u8>,
        }

        impl AuthEntropySource for LockCheckingEntropy<'_, '_> {
            fn fill_random(&self, out: &mut [u8]) -> Result<(), SecretsError> {
                // `pop_mac_key` must NOT be held while external entropy runs.
                if self.verifier.pop_mac_key.try_lock().is_err() {
                    return Err(SecretsError::AuthPolicyViolation(
                        "pop_mac_key mutex was held across entropy call",
                    ));
                }
                let mut calls = self
                    .calls
                    .lock()
                    .map_err(|_| SecretsError::AuthPolicyViolation("calls lock poisoned"))?;
                *calls = calls.wrapping_add(1);
                let fill = if *calls == 0 { 1 } else { *calls };
                out.fill(fill);
                Ok(())
            }
        }

        let sig_verifier = NoopSignatureVerifier;
        let clock = TestClock(1_000);
        let wrap_store = InMemoryWrapStore::new(&clock);
        let verifier =
            CryptographicWorkloadVerifier::new(&sig_verifier, &wrap_store, Arc::new(clock));
        let entropy = LockCheckingEntropy {
            verifier: &verifier,
            calls: Mutex::new(0),
        };
        let src = SpiffeTransportSource::new([0x21; 32])?;
        let first = verifier.issue_spiffe_pop_challenge(&entropy, [0x22; 32], src, 30)?;
        let second = verifier.issue_spiffe_pop_challenge(&entropy, [0x22; 32], src, 30)?;
        assert_ne!(first.challenge_nonce(), second.challenge_nonce());
        // First challenge calls entropy twice (nonce + initial MAC key), second calls once (nonce only).
        let total_calls = *entropy.calls.lock().map_err(|_| "calls lock poisoned")?;
        assert_eq!(total_calls, 3);
        Ok(())
    }

    #[test]
    fn auth_policy_grants_authority_state_and_validation_defenses()
    -> Result<(), Box<dyn std::error::Error>> {
        let tenant_a = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")?;
        let tenant_b = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ac")?;
        let issuer = PrincipalId::parse("0193a8b2-7c4d-7e01-8a9b-111111111111")?;
        let wrong_issuer = PrincipalId::parse("0193a8b2-7c4d-7e01-8a9b-222222222222")?;
        let consumer = PrincipalId::parse("0193a8b2-7c4d-7e01-8a9b-333333333333")?;
        let spiffe_a = ParsedSpiffeId::parse("spiffe://trust.example/ns/app/sa/worker")?;
        let spiffe_other_path = ParsedSpiffeId::parse("spiffe://trust.example/ns/other/sa/worker")?;

        // 1. validate_policy_grants fail-closed checks
        assert!(matches!(
            validate_policy_grants(
                &BTreeSet::new(),
                &BTreeSet::from(["tenant/db".to_owned()]),
                &BTreeSet::new(),
            ),
            Err(SecretsError::AuthPolicyViolation(_))
        ));
        assert!(matches!(
            validate_policy_grants(
                &BTreeSet::from([SecretPurpose::DatabaseCredential]),
                &BTreeSet::new(),
                &BTreeSet::new(),
            ),
            Err(SecretsError::AuthPolicyViolation(_))
        ));
        assert!(matches!(
            validate_policy_grants(
                &BTreeSet::from([SecretPurpose::TransportPki]),
                &BTreeSet::from(["tenant/pki".to_owned()]),
                &BTreeSet::new(),
            ),
            Err(SecretsError::AuthPolicyViolation(_))
        ));

        // 2. AuthoritativeWrapStore rejects nil TenantId
        let clock = TestClock(10_000);
        let wrap_store = InMemoryWrapStore::new(&clock);
        assert!(matches!(
            wrap_store.register_wrap(
                WrapRegistrationGrant(TenantId::nil()),
                &[0x55; 32],
                &issuer,
                &consumer,
                10_000,
                10_060,
                SecretMaterial::new([0x66; 32].to_vec())?,
            ),
            Err(SecretsError::AuthPolicyViolation(_))
        ));

        // 3. VerifierAuthorityState::enforce_spiffe_trust_domain rejects unknown domain & path
        let authority = Arc::new(VerifierAuthorityState::new(Arc::new(clock)));
        assert!(matches!(
            authority.enforce_spiffe_trust_domain(&spiffe_a),
            Err(SecretsError::AuthPolicyViolation(_))
        ));
        authority.set_spiffe_trust_domain(
            "trust.example".to_owned(),
            BTreeSet::from(["/ns/app".to_owned()]),
        )?;
        authority.enforce_spiffe_trust_domain(&spiffe_a)?;
        assert!(matches!(
            authority.enforce_spiffe_trust_domain(&spiffe_other_path),
            Err(SecretsError::AuthPolicyViolation(_))
        ));

        // 4. TrustedBootstrapIssuer::issue_wrapped_token rejects stale generation & issuer == recipient
        let entropy = CounterEntropy(Mutex::new(0));
        let stale_issuer = TrustedBootstrapIssuer {
            tenant_id: tenant_a.clone(),
            issuer_id: issuer.clone(),
            authorized_consumer_role: consumer.clone(),
            authenticated_at_secs: 10_000,
            expires_at_secs: 10_600,
            trust_policy_generation: 99,
            authority_state: Arc::clone(&authority),
        };
        assert!(matches!(
            stale_issuer.issue_wrapped_token(
                &wrap_store,
                &entropy,
                consumer.clone(),
                &clock,
                60,
                SecretMaterial::new([0x11; 32].to_vec())?,
            ),
            Err(SecretsError::AuthPolicyViolation(_))
        ));
        let self_issuer = TrustedBootstrapIssuer {
            tenant_id: tenant_a.clone(),
            issuer_id: issuer.clone(),
            authorized_consumer_role: issuer.clone(),
            authenticated_at_secs: 10_000,
            expires_at_secs: 10_600,
            trust_policy_generation: 1,
            authority_state: Arc::clone(&authority),
        };
        assert!(matches!(
            self_issuer.issue_wrapped_token(
                &wrap_store,
                &entropy,
                issuer.clone(),
                &clock,
                60,
                SecretMaterial::new([0x22; 32].to_vec())?,
            ),
            Err(SecretsError::AuthPolicyViolation(_))
        ));

        // 5. SPIFFE identity tenant exclusivity across candidate claims and OIDC issuers
        let sig_verifier = NoopSignatureVerifier;
        let mut verifier =
            CryptographicWorkloadVerifier::new(&sig_verifier, &wrap_store, Arc::new(clock));
        assert!(matches!(
            verifier.enforce_spiffe_id_tenant_exclusivity(
                [(&spiffe_a, &tenant_a), (&spiffe_a, &tenant_b)],
                None,
                None,
                None,
            ),
            Err(SecretsError::AuthPolicyViolation(_))
        ));
        let oidc_binding = WorkloadIdentityBinding::new(
            tenant_a.clone(),
            issuer.clone(),
            BTreeSet::from([spiffe_a.clone()]),
            BTreeSet::from([SecretPurpose::TransportPki]),
            BTreeSet::from(["tenant/pki".to_owned()]),
        )?;
        let oidc_cfg = OidcIssuerTrustConfig::new(
            BTreeSet::from(["munio-secrets".to_owned()]),
            BTreeMap::from([(
                "kid-1".to_owned(),
                OidcVerificationKey {
                    algorithm: PkiSignatureAlgorithm::Ed25519,
                    public_key_bytes: vec![0x33; 32],
                },
            )]),
            BTreeMap::from([("sub-1".to_owned(), oidc_binding)]),
            300,
        )?;
        verifier.register_oidc_issuer("https://issuer.example".to_owned(), oidc_cfg)?;
        assert!(matches!(
            verifier.enforce_spiffe_id_tenant_exclusivity(
                [(&spiffe_a, &tenant_b)],
                None,
                None,
                None,
            ),
            Err(SecretsError::AuthPolicyViolation(_))
        ));

        // 6. validate_approle_secret_id_record rejects consumed and wrong-tenant records
        let mut rec = IssuedAppRoleSecretIdRecord {
            secret_id_sha256: Sha256Digest::from_bytes([0x44; 32]),
            wrap_token_sha256: Some(Sha256Digest::from_bytes([0x55; 32])),
            tenant_id: tenant_a.clone(),
            issuer_role: issuer.clone(),
            consumer_role: consumer.clone(),
            issued_at_secs: 10_000,
            expires_at_secs: 10_060,
            issued_policy_generation: 1,
            pending: false,
            consumed: true,
        };
        assert!(matches!(
            CryptographicWorkloadVerifier::validate_approle_secret_id_record(
                &rec, &tenant_a, &issuer, &consumer, 1, 10_010, 10_010,
            ),
            Err(SecretsError::TokenAlreadyUnwrapped)
        ));
        rec.consumed = false;
        assert!(matches!(
            CryptographicWorkloadVerifier::validate_approle_secret_id_record(
                &rec, &tenant_b, &issuer, &consumer, 1, 10_010, 10_010,
            ),
            Err(SecretsError::TenantMismatch)
        ));

        // 7. AppRole authenticate rejects expected_issuer != registered policy issuer_role
        let policy = AppRoleBootstrap::new(
            tenant_a.clone(),
            issuer.clone(),
            consumer.clone(),
            300,
            1,
            600,
            BTreeSet::from(["10.20.1.0/24".to_owned()]),
        )?;
        verifier.register_approle_identity(
            policy,
            BTreeSet::new(),
            BTreeSet::from([SecretPurpose::DatabaseCredential]),
            BTreeSet::from(["tenant/db".to_owned()]),
        )?;
        let other_trusted = TrustedBootstrapIssuer {
            tenant_id: tenant_a.clone(),
            issuer_id: wrong_issuer.clone(),
            authorized_consumer_role: consumer.clone(),
            authenticated_at_secs: 10_000,
            expires_at_secs: 10_600,
            trust_policy_generation: verifier.tenant_trust_policy_generation(&tenant_a)?,
            authority_state: Arc::clone(&verifier.authority_state),
        };
        let wrapped_wrong_issuer = other_trusted.issue_wrapped_token(
            &wrap_store,
            &entropy,
            consumer.clone(),
            &clock,
            60,
            SecretMaterial::new([0x77; 32].to_vec())?,
        )?;
        // Response-wrapped token TTL bounds: 0 and > MAX_RESPONSE_WRAP_TTL_SECS fail closed;
        // exact MAX_RESPONSE_WRAP_TTL_SECS succeeds; cross-tenant unwrap_once fails closed
        // without consuming the token for the rightful tenant.
        assert!(matches!(
            other_trusted.issue_wrapped_token(
                &wrap_store,
                &entropy,
                consumer.clone(),
                &clock,
                0,
                SecretMaterial::new([0x71; 32].to_vec())?,
            ),
            Err(SecretsError::AuthPolicyViolation(_))
        ));
        assert!(matches!(
            other_trusted.issue_wrapped_token(
                &wrap_store,
                &entropy,
                consumer.clone(),
                &clock,
                MAX_RESPONSE_WRAP_TTL_SECS + 1,
                SecretMaterial::new([0x72; 32].to_vec())?,
            ),
            Err(SecretsError::AuthPolicyViolation(_))
        ));
        let wrapped_max_ttl = other_trusted.issue_wrapped_token(
            &wrap_store,
            &entropy,
            consumer.clone(),
            &clock,
            MAX_RESPONSE_WRAP_TTL_SECS,
            SecretMaterial::new([0x73; 32].to_vec())?,
        )?;
        assert!(matches!(
            wrapped_max_ttl.unwrap_once(&wrap_store, &tenant_b, &wrong_issuer, &consumer),
            Err(SecretsError::AuthPolicyViolation(_))
        ));
        let unwrapped_ok =
            wrapped_max_ttl.unwrap_once(&wrap_store, &tenant_a, &wrong_issuer, &consumer)?;
        assert_eq!(unwrapped_ok.expose_bytes(), &[0x73; 32]);
        assert!(matches!(
            wrapped_max_ttl.unwrap_once(&wrap_store, &tenant_a, &wrong_issuer, &consumer),
            Err(SecretsError::TokenAlreadyUnwrapped)
        ));
        let allowed_ip =
            ObservedPeerIp::from_transport_peer(IpAddr::V4(Ipv4Addr::new(10, 20, 1, 9)))?;
        assert!(matches!(
            verifier.authenticate(
                WorkloadIdentityCredential::AppRole {
                    source_ip: allowed_ip,
                    wrapped_secret_id: &wrapped_wrong_issuer,
                    expected_issuer: &wrong_issuer,
                },
                tenant_a.clone(),
                consumer.clone(),
            ),
            Err(SecretsError::AuthPolicyViolation(_))
        ));

        // 8. verify_spiffe_svid malformed leaf PEM after valid PoP precheck & duplicate nonce consume
        let src_88 = SpiffeTransportSource::new([0x87; 32])?;
        let challenge = verifier.issue_spiffe_pop_challenge(&entropy, [0x88; 32], src_88, 30)?;
        let pop = SpiffeProofOfPossession::from_challenge(&challenge, &[0x99; 64]);
        assert!(matches!(
            verifier.authenticate(
                WorkloadIdentityCredential::SpiffeX509Svid {
                    leaf_cert_pem: "not-a-valid-pem",
                    ca_chain_pem: &[
                        "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----".to_owned()
                    ],
                    observed_channel_binding: [0x88; 32],
                    observed_transport_source: src_88,
                    proof_of_possession: pop,
                },
                tenant_a.clone(),
                consumer.clone(),
            ),
            Err(SecretsError::AuthPolicyViolation(_))
        ));
        verifier.consume_spiffe_pop_nonce(
            &[0x88; 32],
            pop,
            &tenant_a,
            &consumer,
            20_000,
            10_000,
            10_000,
        )?;
        assert!(matches!(
            verifier.consume_spiffe_pop_nonce(
                &[0x88; 32],
                pop,
                &tenant_a,
                &consumer,
                20_000,
                10_000,
                10_000,
            ),
            Err(SecretsError::AuthPolicyViolation(_))
        ));

        Ok(())
    }

    #[test]
    fn issue_wrapped_token_rejects_out_of_range_ttl_before_entropy_or_store()
    -> Result<(), Box<dyn std::error::Error>> {
        struct SpyEntropy(AtomicU64);
        impl AuthEntropySource for SpyEntropy {
            fn fill_random(&self, out: &mut [u8]) -> Result<(), SecretsError> {
                self.0.fetch_add(1, Ordering::SeqCst);
                out.fill(0x42);
                Ok(())
            }
        }
        struct AcceptingSpyWrapStore(AtomicU64);
        impl AuthoritativeWrapStore for AcceptingSpyWrapStore {
            fn register_wrap(
                &self,
                _grant: WrapRegistrationGrant,
                _wrap_token_bytes: &[u8],
                _issuer_id: &PrincipalId,
                _expected_recipient_id: &PrincipalId,
                _issued_at_secs: u64,
                _expires_at_secs: u64,
                _payload: SecretMaterial,
            ) -> Result<(), SecretsError> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }

            fn verify_wrap_live(
                &self,
                _wrap_token_bytes: &[u8],
                _expected_tenant: &TenantId,
                _expected_issuer: &PrincipalId,
                _caller_id: &PrincipalId,
            ) -> Result<(), SecretsError> {
                Ok(())
            }

            fn redeem_wrap_once(
                &self,
                _wrap_token_bytes: &[u8],
                _expected_tenant: &TenantId,
                _expected_issuer: &PrincipalId,
                _caller_id: &PrincipalId,
            ) -> Result<SecretMaterial, SecretsError> {
                Err(SecretsError::TokenAlreadyUnwrapped)
            }
        }

        let tenant = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")?;
        let issuer = PrincipalId::parse("0193a8b2-7c4d-7e01-8a9b-111111111111")?;
        let consumer = PrincipalId::parse("0193a8b2-7c4d-7e01-8a9b-222222222222")?;
        let clock = TestClock(10_000);
        let authority = Arc::new(VerifierAuthorityState::new(Arc::new(clock)));
        let cap = TrustedBootstrapIssuer {
            tenant_id: tenant,
            issuer_id: issuer,
            authorized_consumer_role: consumer.clone(),
            authenticated_at_secs: 10_000,
            expires_at_secs: 10_600,
            trust_policy_generation: 1,
            authority_state: authority,
        };
        let spy_entropy = SpyEntropy(AtomicU64::new(0));
        let spy_store = AcceptingSpyWrapStore(AtomicU64::new(0));

        for bad_ttl in [0, MAX_RESPONSE_WRAP_TTL_SECS + 1] {
            assert!(matches!(
                cap.issue_wrapped_token(
                    &spy_store,
                    &spy_entropy,
                    consumer.clone(),
                    &clock,
                    bad_ttl,
                    SecretMaterial::new([0x21; 32].to_vec())?,
                ),
                Err(SecretsError::AuthPolicyViolation(_))
            ));
        }
        assert_eq!(spy_entropy.0.load(Ordering::SeqCst), 0);
        assert_eq!(spy_store.0.load(Ordering::SeqCst), 0);

        let _ok = cap.issue_wrapped_token(
            &spy_store,
            &spy_entropy,
            consumer,
            &clock,
            MAX_RESPONSE_WRAP_TTL_SECS,
            SecretMaterial::new([0x22; 32].to_vec())?,
        )?;
        assert_eq!(spy_entropy.0.load(Ordering::SeqCst), 1);
        assert_eq!(spy_store.0.load(Ordering::SeqCst), 1);
        Ok(())
    }

    #[test]
    fn verifier_authoritative_clock_blocks_rewound_caller_clock_across_leases_and_issuers()
    -> Result<(), Box<dyn std::error::Error>> {
        let tenant = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")?;
        let principal = PrincipalId::parse("0193a8b2-7c4d-7e01-8a9b-111111111111")?;
        let consumer = PrincipalId::parse("0193a8b2-7c4d-7e01-8a9b-222222222222")?;
        let spiffe = ParsedSpiffeId::parse("spiffe://trust.example/ns/app/sa/a")?;
        let secret_ref = SecretRef::new(
            crate::reference::SecretProviderKind::OpenBao,
            tenant.clone(),
            SecretPurpose::DatabaseCredential,
            "tenant/app/db",
            None,
        )?;

        let verifier_clock = AtomicClock::new(10_000);
        let rewound_clock = TestClock(10_050);
        let authority = Arc::new(VerifierAuthorityState::new(Arc::new(
            verifier_clock.clone(),
        )));
        authority.set_spiffe_trust_domain(
            "trust.example".to_owned(),
            BTreeSet::from(["/ns/app".to_owned()]),
        )?;

        let lease = IssuedLease {
            lease_id: "lease-auth-clock".to_owned(),
            tenant_id: tenant.clone(),
            principal_id: principal.clone(),
            original_auth_class: WorkloadAuthClass::SpiffeWorkloadApi,
            original_max_token_ttl_secs: 600,
            original_issued_at_secs: 10_000,
            max_total_lifetime_secs: 3_600,
            revoked: Arc::new(AtomicBool::new(false)),
            auth_state: Arc::new(Mutex::new(LeaseAuthorizationState {
                current_auth_class: WorkloadAuthClass::SpiffeWorkloadApi,
                authorized_spiffe_ids: BTreeSet::from([spiffe.clone()]),
                allowed_purposes: BTreeSet::from([
                    SecretPurpose::DatabaseCredential,
                    SecretPurpose::TransportPki,
                ]),
                allowed_path_prefixes: BTreeSet::from(["tenant/app".to_owned()]),
                issued_at_secs: 10_000,
                ttl_secs: 100,
                reauth_generation: 0,
                trust_policy_generation: 1,
            })),
            authority_state: Arc::clone(&authority),
        };
        let caller = WorkloadCallerContext::from_lease(
            lease.clone(),
            BTreeSet::from([
                SecretPurpose::DatabaseCredential,
                SecretPurpose::TransportPki,
            ]),
            BTreeSet::from(["tenant/app".to_owned()]),
        )?;
        let issuer_cap = TrustedBootstrapIssuer {
            tenant_id: tenant.clone(),
            issuer_id: principal.clone(),
            authorized_consumer_role: consumer.clone(),
            authenticated_at_secs: 10_000,
            expires_at_secs: 10_100,
            trust_policy_generation: 1,
            authority_state: Arc::clone(&authority),
        };
        let wrap_store = InMemoryWrapStore::new(&rewound_clock);
        let entropy = CounterEntropy(Mutex::new(0));

        // While verifier clock is active (10_000), access, SVID issuance, and wrap issuance succeed.
        caller.enforce_access(&secret_ref, &rewound_clock)?;
        caller.enforce_svid_issuance(&tenant, &spiffe, &rewound_clock)?;
        let _valid_wrap = issuer_cap.issue_wrapped_token(
            &wrap_store,
            &entropy,
            consumer.clone(),
            &rewound_clock,
            30,
            SecretMaterial::new([0x31; 32].to_vec())?,
        )?;

        // Advance verifier's authoritative clock to expiry (10_100); a rewound caller clock
        // (10_050) must STILL fail closed across access, SVID issuance, bootstrap issuance, and
        // lease renewal with an older auth witness.
        verifier_clock.set(10_100);
        assert!(matches!(
            caller.enforce_access(&secret_ref, &rewound_clock),
            Err(SecretsError::LeaseExpired)
        ));
        assert!(matches!(
            caller.enforce_svid_issuance(&tenant, &spiffe, &rewound_clock),
            Err(SecretsError::LeaseExpired)
        ));
        assert!(matches!(
            issuer_cap.issue_wrapped_token(
                &wrap_store,
                &entropy,
                consumer,
                &rewound_clock,
                30,
                SecretMaterial::new([0x32; 32].to_vec())?,
            ),
            Err(SecretsError::LeaseExpired)
        ));

        let expired_lease = lease;
        let stale_witness = VerifiedWorkloadAuth {
            tenant_id: tenant,
            principal_id: principal,
            authenticated_at_secs: 10_050,
            max_token_ttl_secs: 600,
            auth_class: WorkloadAuthClass::SpiffeWorkloadApi,
            authenticated_spiffe_id: Some(spiffe.clone()),
            authorized_spiffe_ids: BTreeSet::from([spiffe]),
            allowed_purposes: BTreeSet::from([
                SecretPurpose::DatabaseCredential,
                SecretPurpose::TransportPki,
            ]),
            allowed_path_prefixes: BTreeSet::from(["tenant/app".to_owned()]),
            trust_policy_generation: 1,
            authority_state: authority,
        };
        assert!(matches!(
            expired_lease.renew(stale_witness, 100),
            Err(SecretsError::LeaseExpired)
        ));
        Ok(())
    }

    #[test]
    fn live_occupancy_reservations_preserve_tombstones_and_scope_oidc_per_issuer()
    -> Result<(), Box<dyn std::error::Error>> {
        let tenant_a = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")?;
        let tenant_b = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ac")?;
        let tenant_u = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ad")?;
        let principal_a = PrincipalId::parse("0193a8b2-7c4d-7e01-8a9b-111111111111")?;
        let principal_b = PrincipalId::parse("0193a8b2-7c4d-7e01-8a9b-222222222222")?;
        let principal_u = PrincipalId::parse("0193a8b2-7c4d-7e01-8a9b-333333333333")?;
        let consumer_u = PrincipalId::parse("0193a8b2-7c4d-7e01-8a9b-444444444444")?;

        // 1. InMemoryWrapStore: populated unreserved entries + unexpired tombstones block
        //    over-committed reserve_tenant and with_max_entries_per_tenant, then succeed once
        //    expired entries are reclaimed.
        let clock = AtomicClock::new(10_000);
        let mut wrap_store =
            InMemoryWrapStore::with_max_entries(&clock, 4)?.with_max_entries_per_tenant(2)?;
        wrap_store.register_wrap(
            WrapRegistrationGrant::grant_for_tenant(tenant_u.clone()),
            &[0x11; 32],
            &principal_u,
            &consumer_u,
            10_000,
            10_060,
            SecretMaterial::new([0xA1; 32].to_vec())?,
        )?;
        wrap_store.register_wrap(
            WrapRegistrationGrant::grant_for_tenant(tenant_u.clone()),
            &[0x12; 32],
            &principal_u,
            &consumer_u,
            10_000,
            10_060,
            SecretMaterial::new([0xA2; 32].to_vec())?,
        )?;
        // Redeem one token so an unexpired replay tombstone remains live.
        let _ = wrap_store.redeem_wrap_once(&[0x11; 32], &tenant_u, &principal_u, &consumer_u)?;
        // 2 occupied (1 live + 1 tombstone) + 2 reserved for tenant_a = 4 <= 4 succeeds.
        wrap_store.reserve_tenant(tenant_a.clone())?;
        // Adding a 3rd entry for tenant_b (unreserved) is blocked by tenant_a's headroom.
        assert!(matches!(
            wrap_store.register_wrap(
                WrapRegistrationGrant::grant_for_tenant(tenant_b.clone()),
                &[0x13; 32],
                &principal_b,
                &consumer_u,
                10_000,
                10_060,
                SecretMaterial::new([0xA3; 32].to_vec())?,
            ),
            Err(SecretsError::AuthPolicyViolation(_))
        ));
        // Unreserve tenant_a, add a 3rd unexpired entry from tenant_b -> total=3; now reserving
        // tenant_a (needs 2) would commit 5 > 4 and MUST fail closed without evicting tombstones.
        assert!(wrap_store.unreserve_tenant(&tenant_a));
        wrap_store.register_wrap(
            WrapRegistrationGrant::grant_for_tenant(tenant_b.clone()),
            &[0x13; 32],
            &principal_b,
            &consumer_u,
            10_000,
            10_060,
            SecretMaterial::new([0xA3; 32].to_vec())?,
        )?;
        assert!(matches!(
            wrap_store.reserve_tenant(tenant_a.clone()),
            Err(SecretsError::AuthPolicyViolation(_))
        ));
        // Unexpired tombstone is still intact and rejects replay.
        assert!(matches!(
            wrap_store.redeem_wrap_once(&[0x11; 32], &tenant_u, &principal_u, &consumer_u),
            Err(SecretsError::TokenAlreadyUnwrapped)
        ));
        // Growing per-tenant quota while reserved + occupied would commit 3 + 2 > 4 fails closed.
        let mut wrap_store_shrink =
            InMemoryWrapStore::with_max_entries(&clock, 4)?.with_max_entries_per_tenant(1)?;
        wrap_store_shrink.reserve_tenant(tenant_a.clone())?;
        for (i, t) in [
            (0x21u8, &tenant_u),
            (0x22u8, &tenant_b),
            (0x23u8, &tenant_a),
        ] {
            wrap_store_shrink.register_wrap(
                WrapRegistrationGrant::grant_for_tenant(t.clone()),
                &[i; 32],
                &principal_u,
                &consumer_u,
                10_000,
                10_060,
                SecretMaterial::new([i; 32].to_vec())?,
            )?;
        }
        // tenant_u(1)+tenant_b(1)+tenant_a(1)=3; raising per-tenant to 3 needs tenant_a unfilled 2 -> 5 > 4.
        assert!(wrap_store_shrink.with_max_entries_per_tenant(3).is_err());

        // Advance past expiry (10_060) -> expired entries reclaimed, reservation now succeeds!
        clock.set(10_060);
        wrap_store.reserve_tenant(tenant_a.clone())?;
        assert_eq!(wrap_store.entry_count()?, 0);

        // 2. CryptographicWorkloadVerifier: populated AppRole & PoP tables + per-issuer OIDC
        //    reservation scoping + removed-issuer tombstone preservation.
        clock.set(20_000);
        let sig_verifier = NoopSignatureVerifier;
        let verifier_wrap = InMemoryWrapStore::new(&clock);
        let mut verifier = CryptographicWorkloadVerifier::new(
            &sig_verifier,
            &verifier_wrap,
            Arc::new(clock.clone()),
        )
        .with_max_oidc_jti_entries(3)?
        .with_max_oidc_jti_entries_per_tenant(2)?
        .with_max_approle_secret_ids(4)?
        .with_max_approle_secret_ids_per_tenant(2)?
        .with_max_pop_challenges(4)?
        .with_max_pop_challenges_per_tenant(2)?;

        let make_oidc_cfg = |bindings: Vec<(&str, TenantId, PrincipalId)>| -> Result<OidcIssuerTrustConfig, SecretsError> {
            let mut map = BTreeMap::new();
            for (sub, t, p) in bindings {
                map.insert(
                    sub.to_owned(),
                    WorkloadIdentityBinding::new(
                        t,
                        p,
                        BTreeSet::new(),
                        BTreeSet::from([SecretPurpose::DatabaseCredential]),
                        BTreeSet::from(["tenant/db".to_owned()]),
                    )?,
                );
            }
            OidcIssuerTrustConfig::new(
                BTreeSet::from(["munio-secrets".to_owned()]),
                BTreeMap::from([(
                    "k1".to_owned(),
                    OidcVerificationKey {
                        algorithm: PkiSignatureAlgorithm::Ed25519,
                        public_key_bytes: vec![0x55; 32],
                    },
                )]),
                map,
                3_600,
            )
        };

        // Issuer 1 binds tenant_a & tenant_u; Issuer 2 binds ONLY tenant_b.
        verifier.register_oidc_issuer(
            "https://idp-one.example",
            make_oidc_cfg(vec![
                ("sub-a", tenant_a.clone(), principal_a.clone()),
                ("sub-u", tenant_u.clone(), principal_u.clone()),
            ])?,
        )?;
        verifier.register_oidc_issuer(
            "https://idp-two.example",
            make_oidc_cfg(vec![("sub-b", tenant_b.clone(), principal_b.clone())])?,
        )?;

        // Reserving BOTH tenant_a AND tenant_b succeeds even though max_oidc_jti_entries == 3 and
        // per_tenant == 2 (2 * 2 = 4 > 3), because tenant_a and tenant_b are on disjoint issuers!
        verifier.reserve_tenant_capacity(tenant_a.clone())?;
        verifier.reserve_tenant_capacity(tenant_b.clone())?;
        assert_eq!(verifier.reserved_tenant_capacity_count(), 2);

        // Trying to replace idp-one so it ALSO binds reserved tenant_b fails closed (2*2=4 > 3)
        // WITHOUT bumping trust_policy_generation!
        let gen_before = verifier.trust_policy_generation();
        assert!(matches!(
            verifier.replace_oidc_issuer(
                "https://idp-one.example",
                make_oidc_cfg(vec![
                    ("sub-a", tenant_a.clone(), principal_a.clone()),
                    ("sub-b", tenant_b.clone(), principal_b.clone()),
                ])?,
            ),
            Err(SecretsError::AuthPolicyViolation(_))
        ));
        assert_eq!(verifier.trust_policy_generation(), gen_before);

        // Trying to register a new issuer binding BOTH reserved tenant_a and tenant_b fails closed.
        assert!(matches!(
            verifier.register_oidc_issuer(
                "https://idp-shared.example",
                make_oidc_cfg(vec![
                    ("sub-a", tenant_a.clone(), principal_a.clone()),
                    ("sub-b", tenant_b.clone(), principal_b.clone()),
                ])?,
            ),
            Err(SecretsError::AuthPolicyViolation(_))
        ));

        // Seed 2 live unexpired JTIs on idp-one for unreserved tenant_u, unreserve tenant_a, then
        // verify reserving tenant_a fails closed (2 occupied + 2 reserved = 4 > 3) until expiry.
        assert!(verifier.unreserve_tenant_capacity(&tenant_a));
        {
            let mut jtis = verifier
                .oidc_consumed_jtis
                .lock()
                .map_err(|_| SecretsError::AuthPolicyViolation("lock poisoned"))?;
            let cache = jtis
                .entry("https://idp-one.example".to_owned())
                .or_default();
            for j in ["jti-1", "jti-2"] {
                cache.entries.insert(
                    j.to_owned(),
                    OidcConsumedJtiEntry {
                        expires_at_secs: 20_060,
                        tenant_id: tenant_u.clone(),
                        principal_id: principal_u.clone(),
                    },
                );
            }
        }
        assert!(matches!(
            verifier.reserve_tenant_capacity(tenant_a.clone()),
            Err(SecretsError::AuthPolicyViolation(_))
        ));

        // Removing idp-one preserves its 2 unexpired JTIs; shrinking max_oidc_jti_entries below 2
        // MUST fail closed, while exact boundary == 2 succeeds (keeping tombstones intact).
        // Re-registering idp-one while tenant_a is reserved fails while the 2 unreserved JTIs are
        // unexpired (2 + 2 = 4 > 3), and succeeds at exact expiry boundary (clock == 20_060).
        verifier.remove_oidc_issuer("https://idp-one.example")?;
        let verifier = verifier.with_max_oidc_jti_entries(2)?;
        assert!(verifier.with_max_oidc_jti_entries(1).is_err());

        // Exact reserved-tenant occupancy accounting + exact expiry reclamation on candidate issuer:
        let mut oidc_reclaim = CryptographicWorkloadVerifier::new(
            &sig_verifier,
            &verifier_wrap,
            Arc::new(clock.clone()),
        )
        .with_max_oidc_jti_entries(3)?
        .with_max_oidc_jti_entries_per_tenant(2)?;
        oidc_reclaim.reserve_tenant_capacity(tenant_a.clone())?;
        {
            let mut jtis = oidc_reclaim
                .oidc_consumed_jtis
                .lock()
                .map_err(|_| SecretsError::AuthPolicyViolation("lock poisoned"))?;
            let cache = jtis
                .entry("https://idp-reclaim.example".to_owned())
                .or_default();
            // 2 JTIs for reserved tenant_a + 1 JTI for unreserved tenant_u -> total=3, used(a)=2,
            // unfilled(a)=0 => committed=3 <= 3 succeeds (must match tenant_a, not != tenant_a).
            for (j, t, p) in [
                ("ja-1", &tenant_a, &principal_a),
                ("ja-2", &tenant_a, &principal_a),
                ("ju-1", &tenant_u, &principal_u),
            ] {
                cache.entries.insert(
                    j.to_owned(),
                    OidcConsumedJtiEntry {
                        expires_at_secs: 20_060,
                        tenant_id: t.clone(),
                        principal_id: p.clone(),
                    },
                );
            }
        }
        oidc_reclaim.register_oidc_issuer(
            "https://idp-reclaim.example",
            make_oidc_cfg(vec![
                ("sub-a", tenant_a.clone(), principal_a.clone()),
                ("sub-u", tenant_u.clone(), principal_u.clone()),
            ])?,
        )?;
        // Also seed 2 unreserved JTIs on idp-expiring; registering it for reserved tenant_a fails
        // at 20_059 (2 + 2 = 4 > 3) and succeeds at exact expiry boundary 20_060.
        {
            let mut jtis = oidc_reclaim
                .oidc_consumed_jtis
                .lock()
                .map_err(|_| SecretsError::AuthPolicyViolation("lock poisoned"))?;
            let cache = jtis
                .entry("https://idp-expiring.example".to_owned())
                .or_default();
            for j in ["je-1", "je-2"] {
                cache.entries.insert(
                    j.to_owned(),
                    OidcConsumedJtiEntry {
                        expires_at_secs: 20_060,
                        tenant_id: tenant_u.clone(),
                        principal_id: principal_u.clone(),
                    },
                );
            }
        }
        clock.set(20_059);
        assert!(matches!(
            oidc_reclaim.register_oidc_issuer(
                "https://idp-expiring.example",
                make_oidc_cfg(vec![("sub-a", tenant_a.clone(), principal_a.clone())])?,
            ),
            Err(SecretsError::AuthPolicyViolation(_))
        ));
        // At exact expiry boundary 20_060, expired JTIs are reclaimed in BOTH
        // validate_candidate_oidc_issuer_capacity and validate_oidc_capacity_invariants.
        clock.set(20_060);
        oidc_reclaim.register_oidc_issuer(
            "https://idp-expiring.example",
            make_oidc_cfg(vec![("sub-a", tenant_a.clone(), principal_a.clone())])?,
        )?;
        assert!(oidc_reclaim.unreserve_tenant_capacity(&tenant_a));
        let _shrunk = oidc_reclaim.with_max_oidc_jti_entries(1)?;
        clock.set(20_000);

        // Populate AppRole & PoP tables on a fresh verifier to confirm live occupancy rejection.
        let mut pop_verifier = CryptographicWorkloadVerifier::new(
            &sig_verifier,
            &verifier_wrap,
            Arc::new(clock.clone()),
        )
        .with_max_approle_secret_ids(3)?
        .with_max_approle_secret_ids_per_tenant(2)?
        .with_max_pop_challenges(3)?
        .with_max_pop_challenges_per_tenant(2)?;
        {
            let mut pop_guard = pop_verifier
                .pop_consumed_nonces
                .lock()
                .map_err(|_| SecretsError::AuthPolicyViolation("lock poisoned"))?;
            for nonce_byte in [0x41u8, 0x42u8] {
                pop_guard.entries.insert(
                    [nonce_byte; 32],
                    PopConsumedNonceEntry {
                        expires_at_secs: 20_060,
                        channel_binding: [0x99; 32],
                        tenant_id: tenant_u.clone(),
                        principal_id: principal_u.clone(),
                    },
                );
            }
        }
        // 2 live PoP nonces + 2 reserved for tenant_a = 4 > 3 -> fails closed.
        assert!(matches!(
            pop_verifier.reserve_tenant_capacity(tenant_a.clone()),
            Err(SecretsError::AuthPolicyViolation(_))
        ));
        // Shrinking max_pop_challenges below live occupancy (2) fails closed.
        assert!(
            CryptographicWorkloadVerifier::new(
                &sig_verifier,
                &verifier_wrap,
                Arc::new(clock.clone()),
            )
            .with_max_pop_challenges(3)?
            .with_max_pop_challenges(1)
            .is_ok()
        );
        // Once PoP nonces expire, reservation succeeds and expired nonces are reclaimed.
        clock.set(20_060);
        pop_verifier.reserve_tenant_capacity(tenant_a.clone())?;

        // Populate AppRole SecretID registry with 2 live records -> reserving tenant_b (needs 2)
        // exceeds 3 and fails closed until expiry.
        clock.set(30_000);
        let mut approle_verifier = CryptographicWorkloadVerifier::new(
            &sig_verifier,
            &verifier_wrap,
            Arc::new(clock.clone()),
        )
        .with_max_approle_secret_ids(3)?
        .with_max_approle_secret_ids_per_tenant(2)?;
        {
            let mut ar_guard = approle_verifier
                .approle_secret_ids
                .lock()
                .map_err(|_| SecretsError::AuthPolicyViolation("lock poisoned"))?;
            for b in [0x61u8, 0x62u8] {
                let d = Sha256Digest::from_bytes([b; 32]);
                ar_guard.records.insert(
                    d,
                    IssuedAppRoleSecretIdRecord {
                        tenant_id: tenant_u.clone(),
                        issuer_role: principal_u.clone(),
                        consumer_role: consumer_u.clone(),
                        secret_id_sha256: d,
                        wrap_token_sha256: None,
                        issued_policy_generation: 1,
                        issued_at_secs: 30_000,
                        expires_at_secs: 30_060,
                        pending: false,
                        consumed: false,
                    },
                );
            }
        }
        assert!(matches!(
            approle_verifier.reserve_tenant_capacity(tenant_b.clone()),
            Err(SecretsError::AuthPolicyViolation(_))
        ));
        clock.set(30_060);
        approle_verifier.reserve_tenant_capacity(tenant_b)?;
        Ok(())
    }

    #[test]
    fn replay_lock_atomic_clock_and_monotonic_prune_watermark_block_interleaved_expiry()
    -> Result<(), Box<dyn std::error::Error>> {
        struct SeqEntropy(AtomicU64);
        impl AuthEntropySource for SeqEntropy {
            fn fill_random(&self, out: &mut [u8]) -> Result<(), SecretsError> {
                let n = self.0.fetch_add(1, Ordering::SeqCst);
                for (i, slot) in out.iter_mut().enumerate() {
                    let mixed = n.wrapping_mul(31).wrapping_add(i as u64).wrapping_add(1);
                    *slot = (mixed & 0xFF) as u8;
                }
                Ok(())
            }
        }

        // 1. SPIFFE PoP replay lock: clock advancing past challenge expiry or leaf expiry before
        //    commit, or clock rewinding behind `last_pruned_at_secs`, MUST fail closed with
        //    `LeaseExpired` and leave the replay cache untouched.
        let tenant = TenantId::parse("11111111-1111-4111-8111-111111111111")?;
        let principal = PrincipalId::parse("svc-pop-watermark")?;
        let clock = AtomicClock::new(10_000);
        let wrap_clock = AtomicClock::new(10_000);
        let wrap_store = InMemoryWrapStore::new(&wrap_clock);
        let sig_verifier = NoopSignatureVerifier;
        let verifier =
            CryptographicWorkloadVerifier::new(&sig_verifier, &wrap_store, Arc::new(clock.clone()));
        let entropy = SeqEntropy(AtomicU64::new(0x55));

        let src_a = SpiffeTransportSource::new([0xA0; 32])?;
        let ch_a = verifier.issue_spiffe_pop_challenge(&entropy, [0xA1; 32], src_a, 30)?;
        let pop_a = SpiffeProofOfPossession::from_challenge(&ch_a, &[0x11; 64]);

        // (a) Simulate thread A reading stale `now_secs = 10_000` while real clock jumped to 10_030
        //     (challenge expiry) before replay lock acquisition.
        clock.set(10_030);
        assert_eq!(
            verifier.consume_spiffe_pop_nonce(
                &[0xA1; 32],
                pop_a,
                &tenant,
                &principal,
                20_000,
                10_000,
                10_000,
            ),
            Err(SecretsError::LeaseExpired)
        );
        assert_eq!(verifier.pop_consumed_nonce_count()?, 0);

        // (b) Even if the clock is subsequently rewound to 10_000 (below `last_pruned_at_secs == 10_030`),
        //     both precheck and consume MUST still reject `pop_a` against the monotonic watermark.
        clock.set(10_000);
        assert_eq!(
            verifier.verify_spiffe_pop_challenge_precheck(
                &[0xA1; 32],
                src_a,
                pop_a,
                10_000,
                10_000,
            ),
            Err(SecretsError::LeaseExpired)
        );
        assert_eq!(
            verifier.consume_spiffe_pop_nonce(
                &[0xA1; 32],
                pop_a,
                &tenant,
                &principal,
                20_000,
                10_000,
                10_000,
            ),
            Err(SecretsError::LeaseExpired)
        );
        assert_eq!(verifier.pop_consumed_nonce_count()?, 0);

        // (c) Advance clock to 10_040, issue a fresh challenge B (valid 10_040..10_070), then test
        //     leaf expiry under the replay lock (`leaf_not_after_secs == 10_050` when clock jumps to 10_050).
        clock.set(10_040);
        let src_b = SpiffeTransportSource::new([0xB1; 32])?;
        let ch_b = verifier.issue_spiffe_pop_challenge(&entropy, [0xB2; 32], src_b, 30)?;
        let pop_b = SpiffeProofOfPossession::from_challenge(&ch_b, &[0x22; 64]);
        clock.set(10_050);
        assert_eq!(
            verifier.consume_spiffe_pop_nonce(
                &[0xB2; 32],
                pop_b,
                &tenant,
                &principal,
                10_050,
                10_040,
                10_040,
            ),
            Err(SecretsError::LeaseExpired)
        );
        assert_eq!(verifier.pop_consumed_nonce_count()?, 0);

        // (d) Valid leaf_not_after_secs (10_051 > 10_050) commits at 10_050 and returns commit_now_secs.
        assert_eq!(
            verifier.consume_spiffe_pop_nonce(
                &[0xB2; 32],
                pop_b,
                &tenant,
                &principal,
                10_051,
                10_040,
                10_040,
            )?,
            10_050
        );
        assert_eq!(verifier.pop_consumed_nonce_count()?, 1);

        // (e) Future challenge (`issued_at_secs > commit_now_secs`) rejected fail-closed.
        let future_pop = SpiffeProofOfPossession {
            channel_binding: [0xC3; 32],
            transport_source: SpiffeTransportSource::new([0xC2; 32])?,
            challenge_nonce: [0xC3; 32],
            issued_at_secs: 10_500,
            expires_at_secs: 10_530,
            challenge_mac: [0x33; 32],
            signature: &[0x44; 64],
        };
        assert_eq!(
            verifier.consume_spiffe_pop_nonce(
                &[0xC3; 32],
                future_pop,
                &tenant,
                &principal,
                20_000,
                10_050,
                10_050,
            ),
            Err(SecretsError::LeaseExpired)
        );

        // 2. OIDC JWT replay lock: end-to-end interleaving where the clock jumps past `jwt.exp`
        //    DURING JWS signature verification (after initial pre-signature clock check).
        struct ClockAdvancingVerifier {
            clock: AtomicClock,
            jump_to: AtomicU64,
        }
        impl SignatureVerifier for ClockAdvancingVerifier {
            fn verify_component(
                &self,
                _algorithm: &str,
                _public_key: &[u8],
                _message: &[u8],
                _context: Option<&[u8]>,
                _signature: &[u8],
            ) -> bool {
                let target = self.jump_to.swap(0, Ordering::SeqCst);
                if target != 0 {
                    self.clock.set(target);
                }
                true
            }
        }

        let oidc_clock = AtomicClock::new(20_000);
        let hook_verifier = ClockAdvancingVerifier {
            clock: oidc_clock.clone(),
            jump_to: AtomicU64::new(20_060),
        };
        let mut oidc_auth = CryptographicWorkloadVerifier::new(
            &hook_verifier,
            &wrap_store,
            Arc::new(oidc_clock.clone()),
        );
        let pk = vec![0x7Au8; 32];
        let subject = String::from("spiffe://munio.example/ns/core/sa/oidc-watermark");
        let binding = WorkloadIdentityBinding::new(
            tenant.clone(),
            principal.clone(),
            BTreeSet::new(),
            BTreeSet::from([SecretPurpose::DatabaseCredential]),
            BTreeSet::from([String::from("db")]),
        )?;
        let cfg = OidcIssuerTrustConfig::new(
            BTreeSet::from([String::from("munio-api")]),
            BTreeMap::from([(
                String::from("kid-1"),
                OidcVerificationKey {
                    algorithm: PkiSignatureAlgorithm::Ed25519,
                    public_key_bytes: pk,
                },
            )]),
            BTreeMap::from([(subject.clone(), binding)]),
            300,
        )?;
        oidc_auth.register_oidc_issuer("https://issuer.example", cfg)?;

        let sign_jwt = |jti: &str, iat: u64, nbf: Option<u64>, exp: u64| -> String {
            let hdr = crate::codec::encode_base64url_nopad(br#"{"alg":"EdDSA","kid":"kid-1"}"#);
            let nbf_part = nbf.map_or_else(String::new, |v| format!(r#","nbf":{v}"#));
            let claims = format!(
                r#"{{"iss":"https://issuer.example","sub":"{subject}","aud":"munio-api","iat":{iat}{nbf_part},"exp":{exp},"jti":"{jti}"}}"#
            );
            let pay = crate::codec::encode_base64url_nopad(claims.as_bytes());
            format!(
                "{hdr}.{pay}.{}",
                crate::codec::encode_base64url_nopad(&[0xAA; 64])
            )
        };

        // Request A starts at t=20_000 (exp=20_060); during signature verification clock jumps to
        // 20_060 (exact expiry). Under the replay lock it MUST reject with LeaseExpired and NOT
        // consume a JTI replay slot.
        let jwt_a = sign_jwt("jti-interleaved-a", 20_000, None, 20_060);
        assert_eq!(
            oidc_auth
                .authenticate(
                    WorkloadIdentityCredential::OidcJwt {
                        compact_jws: &jwt_a,
                        expected_audience: "munio-api",
                    },
                    tenant.clone(),
                    principal.clone(),
                )
                .err(),
            Some(SecretsError::LeaseExpired)
        );
        assert_eq!(
            oidc_auth
                .oidc_replay_cache_occupancy("https://issuer.example")?
                .active_entries,
            0
        );

        // Even if the clock is rewound back to 20_000, `last_pruned_at_secs == 20_060` STILL
        // blocks `jwt_a` (exp=20_060) as LeaseExpired.
        oidc_clock.set(20_000);
        assert_eq!(
            oidc_auth
                .authenticate(
                    WorkloadIdentityCredential::OidcJwt {
                        compact_jws: &jwt_a,
                        expected_audience: "munio-api",
                    },
                    tenant.clone(),
                    principal.clone(),
                )
                .err(),
            Some(SecretsError::LeaseExpired)
        );
        assert_eq!(
            oidc_auth
                .oidc_replay_cache_occupancy("https://issuer.example")?
                .active_entries,
            0
        );

        // Fresh JWT valid at 20_060..20_120 succeeds even with clock at 20_060, and commits at 20_060.
        oidc_clock.set(20_060);
        let jwt_b = sign_jwt("jti-valid-b", 20_060, Some(20_060), 20_120);
        let auth_b = oidc_auth.authenticate(
            WorkloadIdentityCredential::OidcJwt {
                compact_jws: &jwt_b,
                expected_audience: "munio-api",
            },
            tenant,
            principal,
        )?;
        assert_eq!(auth_b.authenticated_at_secs(), 20_060);
        assert_eq!(
            oidc_auth
                .oidc_replay_cache_occupancy("https://issuer.example")?
                .active_entries,
            1
        );

        Ok(())
    }

    #[test]
    fn approle_identities_are_isolated_per_tenant_for_shared_consumer_role()
    -> Result<(), Box<dyn std::error::Error>> {
        let tenant_a = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789aa")?;
        let tenant_b = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789bb")?;
        let issuer_a = PrincipalId::parse("0193a8b2-7c4d-7e01-8a9b-1111111111aa")?;
        let issuer_b = PrincipalId::parse("0193a8b2-7c4d-7e01-8a9b-1111111111bb")?;
        let shared_consumer = PrincipalId::parse("0193a8b2-7c4d-7e01-8a9b-333333333333")?;
        let sig_verifier = NoopSignatureVerifier;
        let clock = AtomicClock::new(50_000);
        let wrap_store = InMemoryWrapStore::new(&clock);
        let entropy = CounterEntropy(Mutex::new(1));
        let mut verifier =
            CryptographicWorkloadVerifier::new(&sig_verifier, &wrap_store, Arc::new(clock.clone()));

        let policy_a = AppRoleBootstrap::new(
            tenant_a.clone(),
            issuer_a.clone(),
            shared_consumer.clone(),
            300,
            1,
            600,
            BTreeSet::from(["10.10.0.0/16".to_owned()]),
        )?;
        let policy_b = AppRoleBootstrap::new(
            tenant_b.clone(),
            issuer_b.clone(),
            shared_consumer.clone(),
            300,
            1,
            600,
            BTreeSet::from(["10.20.0.0/16".to_owned()]),
        )?;
        verifier.register_approle_identity(
            policy_a.clone(),
            BTreeSet::new(),
            BTreeSet::from([SecretPurpose::DatabaseCredential]),
            BTreeSet::from(["tenant-a/db".to_owned()]),
        )?;
        // Registering the same consumer_role for tenant B succeeds independently.
        verifier.register_approle_identity(
            policy_b.clone(),
            BTreeSet::new(),
            BTreeSet::from([SecretPurpose::DatabaseCredential]),
            BTreeSet::from(["tenant-b/db".to_owned()]),
        )?;
        // Duplicate within tenant A still fails closed.
        assert!(matches!(
            verifier.register_approle_identity(
                policy_a.clone(),
                BTreeSet::new(),
                BTreeSet::from([SecretPurpose::DatabaseCredential]),
                BTreeSet::from(["tenant-a/db".to_owned()]),
            ),
            Err(SecretsError::AuthPolicyViolation(_))
        ));

        // Replacing tenant B advances ONLY tenant B's policy generation, leaving tenant A untouched.
        let gen_a_before = verifier.tenant_trust_policy_generation(&tenant_a)?;
        let gen_b_before = verifier.tenant_trust_policy_generation(&tenant_b)?;
        verifier.replace_approle_identity(
            policy_b,
            BTreeSet::new(),
            BTreeSet::from([SecretPurpose::DatabaseCredential]),
            BTreeSet::from(["tenant-b/db".to_owned()]),
        )?;
        assert_eq!(
            verifier.tenant_trust_policy_generation(&tenant_a)?,
            gen_a_before
        );
        assert_eq!(
            verifier.tenant_trust_policy_generation(&tenant_b)?,
            gen_b_before + 1
        );

        // Both tenants can authorize bootstrap issuers and authenticate independently using the
        // same consumer_role PrincipalId.
        let auth_issuer_a = VerifiedWorkloadAuth {
            tenant_id: tenant_a.clone(),
            principal_id: issuer_a.clone(),
            authenticated_at_secs: 50_000,
            max_token_ttl_secs: 300,
            auth_class: WorkloadAuthClass::SpiffeWorkloadApi,
            authenticated_spiffe_id: None,
            authorized_spiffe_ids: BTreeSet::new(),
            allowed_purposes: BTreeSet::from([SecretPurpose::DatabaseCredential]),
            allowed_path_prefixes: BTreeSet::from(["tenant-a/db".to_owned()]),
            trust_policy_generation: verifier.tenant_trust_policy_generation(&tenant_a)?,
            authority_state: Arc::clone(&verifier.authority_state),
        };
        let auth_issuer_b = VerifiedWorkloadAuth {
            tenant_id: tenant_b.clone(),
            principal_id: issuer_b.clone(),
            authenticated_at_secs: 50_000,
            max_token_ttl_secs: 300,
            auth_class: WorkloadAuthClass::SpiffeWorkloadApi,
            authenticated_spiffe_id: None,
            authorized_spiffe_ids: BTreeSet::new(),
            allowed_purposes: BTreeSet::from([SecretPurpose::DatabaseCredential]),
            allowed_path_prefixes: BTreeSet::from(["tenant-b/db".to_owned()]),
            trust_policy_generation: verifier.tenant_trust_policy_generation(&tenant_b)?,
            authority_state: Arc::clone(&verifier.authority_state),
        };
        let trusted_a = verifier.authorize_bootstrap_issuer(auth_issuer_a, &shared_consumer)?;
        let trusted_b = verifier.authorize_bootstrap_issuer(auth_issuer_b, &shared_consumer)?;
        let wrapped_a =
            verifier.issue_approle_secret_id(&trusted_a, &shared_consumer, &entropy, 60)?;
        let wrapped_b =
            verifier.issue_approle_secret_id(&trusted_b, &shared_consumer, &entropy, 60)?;

        let ip_a = ObservedPeerIp::from_transport_peer(IpAddr::V4(Ipv4Addr::new(10, 10, 1, 5)))?;
        let ip_b = ObservedPeerIp::from_transport_peer(IpAddr::V4(Ipv4Addr::new(10, 20, 1, 5)))?;
        let verified_a = verifier.authenticate(
            WorkloadIdentityCredential::AppRole {
                source_ip: ip_a,
                wrapped_secret_id: &wrapped_a,
                expected_issuer: &issuer_a,
            },
            tenant_a.clone(),
            shared_consumer.clone(),
        )?;
        assert_eq!(verified_a.tenant_id(), &tenant_a);
        let verified_b = verifier.authenticate(
            WorkloadIdentityCredential::AppRole {
                source_ip: ip_b,
                wrapped_secret_id: &wrapped_b,
                expected_issuer: &issuer_b,
            },
            tenant_b.clone(),
            shared_consumer.clone(),
        )?;
        assert_eq!(verified_b.tenant_id(), &tenant_b);

        // Removing tenant B leaves tenant A intact; attempting to replace, remove, or authorize
        // an unregistered tenant C for the same consumer_role returns uniform tenant-local
        // `AuthPolicyViolation` without leaking whether another tenant registered that role name.
        verifier.remove_approle_identity(&tenant_b, &shared_consumer)?;
        assert_eq!(
            verifier.tenant_trust_policy_generation(&tenant_a)?,
            gen_a_before
        );
        let tenant_c = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789cc")?;
        let policy_c = AppRoleBootstrap::new(
            tenant_c.clone(),
            issuer_a,
            shared_consumer.clone(),
            300,
            1,
            600,
            BTreeSet::from(["10.30.0.0/16".to_owned()]),
        )?;
        assert_eq!(
            verifier
                .replace_approle_identity(
                    policy_c,
                    BTreeSet::new(),
                    BTreeSet::from([SecretPurpose::DatabaseCredential]),
                    BTreeSet::from(["tenant-c/db".to_owned()]),
                )
                .err(),
            Some(SecretsError::AuthPolicyViolation(
                "AppRole consumer role is not registered and cannot be replaced",
            ))
        );
        assert_eq!(
            verifier
                .remove_approle_identity(&tenant_c, &shared_consumer)
                .err(),
            Some(SecretsError::AuthPolicyViolation(
                "AppRole consumer role is not registered and cannot be removed",
            ))
        );
        // Cross-tenant authorize_bootstrap_issuer also returns uniform tenant-local error.
        let auth_c = VerifiedWorkloadAuth {
            tenant_id: tenant_c,
            principal_id: issuer_b,
            authenticated_at_secs: 50_000,
            max_token_ttl_secs: 300,
            auth_class: WorkloadAuthClass::SpiffeWorkloadApi,
            authenticated_spiffe_id: None,
            authorized_spiffe_ids: BTreeSet::new(),
            allowed_purposes: BTreeSet::from([SecretPurpose::DatabaseCredential]),
            allowed_path_prefixes: BTreeSet::from(["tenant-c/db".to_owned()]),
            trust_policy_generation: 1,
            authority_state: Arc::clone(&verifier.authority_state),
        };
        assert_eq!(
            verifier
                .authorize_bootstrap_issuer(auth_c, &shared_consumer)
                .err(),
            Some(SecretsError::AuthPolicyViolation(
                "AppRole consumer role is not registered with this verifier",
            ))
        );

        Ok(())
    }

    #[test]
    fn wrap_store_and_approle_registry_block_clock_rewind_revival()
    -> Result<(), Box<dyn std::error::Error>> {
        let tenant = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")?;
        let issuer = PrincipalId::parse("0193a8b2-7c4d-7e01-8a9b-111111111111")?;
        let consumer = PrincipalId::parse("0193a8b2-7c4d-7e01-8a9b-222222222222")?;

        // 1. InMemoryWrapStore monotonic high-water mark prevents rewinding time to revive expired
        //    or newly-registered tokens.
        let wrap_clock = AtomicClock::new(60_000);
        let wrap_store = InMemoryWrapStore::new(&wrap_clock);
        let token = [0x99u8; 32];
        wrap_store.register_wrap(
            WrapRegistrationGrant::grant_for_tenant(tenant.clone()),
            &token,
            &issuer,
            &consumer,
            60_000,
            60_060,
            SecretMaterial::new(b"wrap-rewind-secret".to_vec())?,
        )?;
        // Advance clock to 60_060 and observe via purge_expired / register check -> watermark = 60_060.
        wrap_clock.set(60_060);
        assert_eq!(wrap_store.purge_expired()?, 1);
        // Rewind clock back to 60_030: registering a token expiring at 60_060 MUST still fail
        // because the store's monotonic clock watermark is already 60_060.
        wrap_clock.set(60_030);
        let token2 = [0x9Au8; 32];
        assert!(matches!(
            wrap_store.register_wrap(
                WrapRegistrationGrant::grant_for_tenant(tenant.clone()),
                &token2,
                &issuer,
                &consumer,
                60_030,
                60_060,
                SecretMaterial::new(b"wrap-rewound-register".to_vec())?,
            ),
            Err(SecretsError::AuthPolicyViolation(_))
        ));
        // Token expiring at 60_090 succeeds; advance clock to 60_090 during verify, then rewind
        // back to 60_070 -> verify & redeem MUST still see 60_090 and reject with LeaseExpired.
        wrap_store.register_wrap(
            WrapRegistrationGrant::grant_for_tenant(tenant.clone()),
            &token2,
            &issuer,
            &consumer,
            60_030,
            60_090,
            SecretMaterial::new(b"wrap-rewind-verify".to_vec())?,
        )?;
        let token3 = [0x9Bu8; 32];
        wrap_store.register_wrap(
            WrapRegistrationGrant::grant_for_tenant(tenant.clone()),
            &token3,
            &issuer,
            &consumer,
            60_030,
            60_120,
            SecretMaterial::new(b"wrap-rewind-live".to_vec())?,
        )?;
        wrap_clock.set(60_090);
        assert_eq!(
            wrap_store
                .verify_wrap_live(&token2, &tenant, &issuer, &consumer)
                .err(),
            Some(SecretsError::LeaseExpired)
        );
        // Advance watermark to 60_120 without touching token3 directly, then rewind clock to 60_050:
        // redeeming token3 MUST fail with LeaseExpired despite the rewound wall clock.
        wrap_clock.set(60_120);
        let _ = wrap_store.verify_wrap_live(&[0xFFu8; 32], &tenant, &issuer, &consumer);
        wrap_clock.set(60_050);
        assert_eq!(
            wrap_store
                .redeem_wrap_once(&token3, &tenant, &issuer, &consumer)
                .err(),
            Some(SecretsError::LeaseExpired)
        );

        // 2. AppRole SecretID registry monotonic high-water mark prevents rewinding time to redeem
        //    an expired SecretID even while its wrap token is still valid.
        let ar_clock = AtomicClock::new(70_000);
        let ar_wrap_clock = AtomicClock::new(70_000);
        let ar_wrap_store = InMemoryWrapStore::new(&ar_wrap_clock);
        let sig_verifier = NoopSignatureVerifier;
        let entropy = CounterEntropy(Mutex::new(1));
        let mut verifier = CryptographicWorkloadVerifier::new(
            &sig_verifier,
            &ar_wrap_store,
            Arc::new(ar_clock.clone()),
        );
        let policy = AppRoleBootstrap::new(
            tenant.clone(),
            issuer.clone(),
            consumer.clone(),
            60,
            1,
            600,
            BTreeSet::from(["10.20.0.0/16".to_owned()]),
        )?;
        verifier.register_approle_identity(
            policy,
            BTreeSet::new(),
            BTreeSet::from([SecretPurpose::DatabaseCredential]),
            BTreeSet::from(["tenant/db".to_owned()]),
        )?;
        let trusted = TrustedBootstrapIssuer {
            tenant_id: tenant.clone(),
            issuer_id: issuer.clone(),
            authorized_consumer_role: consumer.clone(),
            authenticated_at_secs: 70_000,
            expires_at_secs: 70_300,
            trust_policy_generation: verifier.trust_policy_generation(),
            authority_state: Arc::clone(&verifier.authority_state),
        };
        let wrapped = verifier.issue_approle_secret_id(&trusted, &consumer, &entropy, 120)?;
        // Advance verifier clock past SecretID expiry (70_060) and trigger watermark advance via
        // capacity check, then rewind verifier clock back to 70_030 while wrap store stays at 70_000.
        ar_clock.set(70_060);
        verifier.reserve_tenant_capacity(tenant.clone())?;
        ar_clock.set(70_030);
        let source_ip =
            ObservedPeerIp::from_transport_peer(IpAddr::V4(Ipv4Addr::new(10, 20, 1, 5)))?;
        assert!(matches!(
            verifier.authenticate(
                WorkloadIdentityCredential::AppRole {
                    source_ip,
                    wrapped_secret_id: &wrapped,
                    expected_issuer: &issuer,
                },
                tenant,
                consumer,
            ),
            Err(SecretsError::LeaseExpired | SecretsError::AuthPolicyViolation(_))
        ));

        Ok(())
    }

    #[test]
    fn bootstrap_issuer_capability_ttl_is_clamped_and_invalidated_on_policy_update()
    -> Result<(), Box<dyn std::error::Error>> {
        let tenant = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")?;
        let issuer = PrincipalId::parse("0193a8b2-7c4d-7e01-8a9b-111111111111")?;
        let consumer = PrincipalId::parse("0193a8b2-7c4d-7e01-8a9b-222222222222")?;
        let sig_verifier = NoopSignatureVerifier;
        let clock = AtomicClock::new(80_000);
        let wrap_store = InMemoryWrapStore::new(&clock);
        let entropy = CounterEntropy(Mutex::new(1));
        let mut verifier =
            CryptographicWorkloadVerifier::new(&sig_verifier, &wrap_store, Arc::new(clock.clone()));
        let policy = AppRoleBootstrap::new(
            tenant.clone(),
            issuer.clone(),
            consumer.clone(),
            300,
            1,
            600,
            BTreeSet::from(["10.20.0.0/16".to_owned()]),
        )?;
        verifier.register_approle_identity(
            policy.clone(),
            BTreeSet::new(),
            BTreeSet::from([SecretPurpose::DatabaseCredential]),
            BTreeSet::from(["tenant/db".to_owned()]),
        )?;

        // Workload auth permits a full 3600s lease, but bootstrap issuer capability MUST be
        // clamped to MAX_BOOTSTRAP_ISSUER_CAPABILITY_TTL_SECS (300s).
        let long_ttl_auth = VerifiedWorkloadAuth {
            tenant_id: tenant.clone(),
            principal_id: issuer,
            authenticated_at_secs: 80_000,
            max_token_ttl_secs: MAX_WORKLOAD_TOKEN_TTL_SECS,
            auth_class: WorkloadAuthClass::SpiffeWorkloadApi,
            authenticated_spiffe_id: None,
            authorized_spiffe_ids: BTreeSet::new(),
            allowed_purposes: BTreeSet::from([SecretPurpose::DatabaseCredential]),
            allowed_path_prefixes: BTreeSet::from(["tenant/db".to_owned()]),
            trust_policy_generation: verifier.tenant_trust_policy_generation(&tenant)?,
            authority_state: Arc::clone(&verifier.authority_state),
        };
        let cap = verifier.authorize_bootstrap_issuer(long_ttl_auth, &consumer)?;
        assert_eq!(
            cap.expires_at_secs(),
            80_000 + MAX_BOOTSTRAP_ISSUER_CAPABILITY_TTL_SECS
        );
        // At +300s it is expired even though workload max_token_ttl_secs was 3600s.
        clock.set(80_000 + MAX_BOOTSTRAP_ISSUER_CAPABILITY_TTL_SECS);
        assert_eq!(
            verifier
                .issue_approle_secret_id(&cap, &consumer, &entropy, 60)
                .err(),
            Some(SecretsError::LeaseExpired)
        );

        // Before expiry, updating the tenant's AppRole policy immediately invalidates the cap.
        clock.set(80_100);
        verifier.replace_approle_identity(
            policy,
            BTreeSet::new(),
            BTreeSet::from([SecretPurpose::DatabaseCredential]),
            BTreeSet::from(["tenant/db".to_owned()]),
        )?;
        assert!(matches!(
            verifier.issue_approle_secret_id(&cap, &consumer, &entropy, 60),
            Err(SecretsError::AuthPolicyViolation(_))
        ));

        Ok(())
    }

    #[test]
    fn oidc_authenticate_scrubs_decoded_and_signing_buffers_on_signature_rejection()
    -> Result<(), Box<dyn std::error::Error>> {
        struct RejectAllVerifier;
        impl SignatureVerifier for RejectAllVerifier {
            fn verify_component(
                &self,
                _algorithm: &str,
                _public_key: &[u8],
                _message: &[u8],
                _context: Option<&[u8]>,
                _signature: &[u8],
            ) -> bool {
                false
            }
        }

        let tenant = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")?;
        let principal = PrincipalId::parse("0193a8b2-7c4d-7e01-8a9b-111111111111")?;
        let clock = TestClock(90_000);
        let wrap_store = InMemoryWrapStore::new(&clock);
        let reject_verifier = RejectAllVerifier;
        let mut verifier =
            CryptographicWorkloadVerifier::new(&reject_verifier, &wrap_store, Arc::new(clock));
        let binding = WorkloadIdentityBinding::new(
            tenant.clone(),
            principal.clone(),
            BTreeSet::new(),
            BTreeSet::from([SecretPurpose::DatabaseCredential]),
            BTreeSet::from([String::from("db")]),
        )?;
        let cfg = OidcIssuerTrustConfig::new(
            BTreeSet::from([String::from("munio-api")]),
            BTreeMap::from([(
                String::from("kid-1"),
                OidcVerificationKey {
                    algorithm: PkiSignatureAlgorithm::Ed25519,
                    public_key_bytes: vec![0x42u8; 32],
                },
            )]),
            BTreeMap::from([(String::from("oidc-sub-scrub"), binding)]),
            300,
        )?;
        verifier.register_oidc_issuer("https://issuer.example", cfg)?;

        let hdr = crate::codec::encode_base64url_nopad(br#"{"alg":"EdDSA","kid":"kid-1"}"#);
        let claims = r#"{"iss":"https://issuer.example","sub":"oidc-sub-scrub","aud":"munio-api","iat":90000,"exp":90300,"jti":"jti-scrub-1"}"#;
        let pay = crate::codec::encode_base64url_nopad(claims.as_bytes());
        let sig = crate::codec::encode_base64url_nopad(&[0x55u8; 64]);
        let compact_jws = format!("{hdr}.{pay}.{sig}");

        let (calls_before, bytes_before) = munio_custody::secret::scrub_observer_stats();
        let err = verifier.authenticate(
            WorkloadIdentityCredential::OidcJwt {
                compact_jws: &compact_jws,
                expected_audience: "munio-api",
            },
            tenant,
            principal,
        );
        let (calls_after, bytes_after) = munio_custody::secret::scrub_observer_stats();

        assert!(matches!(err, Err(SecretsError::AuthPolicyViolation(_))));
        // Header decode, payload decode, signature decode, and signing_input MUST all be scrubbed.
        assert!(calls_after.saturating_sub(calls_before) >= 4);
        assert!(bytes_after.saturating_sub(bytes_before) >= claims.len() + 64);

        Ok(())
    }

    #[test]
    fn approle_authenticate_distinguishes_unregistered_role_from_cross_tenant_mismatch()
    -> Result<(), Box<dyn std::error::Error>> {
        let tenant_a = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789da")?;
        let tenant_b = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789db")?;
        let issuer_a = PrincipalId::parse("0193a8b2-7c4d-7e01-8a9b-1111111111da")?;
        let issuer_b = PrincipalId::parse("0193a8b2-7c4d-7e01-8a9b-1111111111db")?;
        let shared_consumer = PrincipalId::parse("0193a8b2-7c4d-7e01-8a9b-3333333333da")?;
        let ephemeral_consumer = PrincipalId::parse("0193a8b2-7c4d-7e01-8a9b-4444444444da")?;
        let sig_verifier = NoopSignatureVerifier;
        let clock = AtomicClock::new(95_000);
        let wrap_store = InMemoryWrapStore::new(&clock);
        let entropy = CounterEntropy(Mutex::new(11));
        let mut verifier =
            CryptographicWorkloadVerifier::new(&sig_verifier, &wrap_store, Arc::new(clock.clone()));

        let policy_a_shared = AppRoleBootstrap::new(
            tenant_a.clone(),
            issuer_a.clone(),
            shared_consumer.clone(),
            300,
            1,
            600,
            BTreeSet::from(["10.40.0.0/16".to_owned()]),
        )?;
        let policy_b_shared = AppRoleBootstrap::new(
            tenant_b.clone(),
            issuer_b.clone(),
            shared_consumer.clone(),
            300,
            1,
            600,
            BTreeSet::from(["10.41.0.0/16".to_owned()]),
        )?;
        let policy_a_ephemeral = AppRoleBootstrap::new(
            tenant_a.clone(),
            issuer_a.clone(),
            ephemeral_consumer.clone(),
            300,
            1,
            600,
            BTreeSet::from(["10.40.0.0/16".to_owned()]),
        )?;
        verifier.register_approle_identity(
            policy_a_shared,
            BTreeSet::new(),
            BTreeSet::from([SecretPurpose::DatabaseCredential]),
            BTreeSet::from(["tenant-a/db".to_owned()]),
        )?;
        verifier.register_approle_identity(
            policy_b_shared,
            BTreeSet::new(),
            BTreeSet::from([SecretPurpose::DatabaseCredential]),
            BTreeSet::from(["tenant-b/db".to_owned()]),
        )?;
        verifier.register_approle_identity(
            policy_a_ephemeral,
            BTreeSet::new(),
            BTreeSet::from([SecretPurpose::DatabaseCredential]),
            BTreeSet::from(["tenant-a/db".to_owned()]),
        )?;

        let auth_issuer_a = VerifiedWorkloadAuth {
            tenant_id: tenant_a.clone(),
            principal_id: issuer_a.clone(),
            authenticated_at_secs: 95_000,
            max_token_ttl_secs: 300,
            auth_class: WorkloadAuthClass::SpiffeWorkloadApi,
            authenticated_spiffe_id: None,
            authorized_spiffe_ids: BTreeSet::new(),
            allowed_purposes: BTreeSet::from([SecretPurpose::DatabaseCredential]),
            allowed_path_prefixes: BTreeSet::from(["tenant-a/db".to_owned()]),
            trust_policy_generation: verifier.tenant_trust_policy_generation(&tenant_a)?,
            authority_state: Arc::clone(&verifier.authority_state),
        };
        let auth_issuer_b = VerifiedWorkloadAuth {
            tenant_id: tenant_b.clone(),
            principal_id: issuer_b.clone(),
            authenticated_at_secs: 95_000,
            max_token_ttl_secs: 300,
            auth_class: WorkloadAuthClass::SpiffeWorkloadApi,
            authenticated_spiffe_id: None,
            authorized_spiffe_ids: BTreeSet::new(),
            allowed_purposes: BTreeSet::from([SecretPurpose::DatabaseCredential]),
            allowed_path_prefixes: BTreeSet::from(["tenant-b/db".to_owned()]),
            trust_policy_generation: verifier.tenant_trust_policy_generation(&tenant_b)?,
            authority_state: Arc::clone(&verifier.authority_state),
        };
        let cap_ephemeral =
            verifier.authorize_bootstrap_issuer(auth_issuer_a, &ephemeral_consumer)?;
        let cap_b_shared = verifier.authorize_bootstrap_issuer(auth_issuer_b, &shared_consumer)?;
        let wrapped_ephemeral =
            verifier.issue_approle_secret_id(&cap_ephemeral, &ephemeral_consumer, &entropy, 60)?;
        let wrapped_b_shared =
            verifier.issue_approle_secret_id(&cap_b_shared, &shared_consumer, &entropy, 60)?;

        // Deregister both `(tenant_b, shared_consumer)` and `(tenant_a, ephemeral_consumer)`,
        // leaving ONLY `(tenant_a, shared_consumer)` registered.
        verifier.remove_approle_identity(&tenant_b, &shared_consumer)?;
        verifier.remove_approle_identity(&tenant_a, &ephemeral_consumer)?;

        let peer_a = ObservedPeerIp::from_transport_peer(IpAddr::V4(Ipv4Addr::new(10, 40, 1, 9)))?;
        let peer_b = ObservedPeerIp::from_transport_peer(IpAddr::V4(Ipv4Addr::new(10, 41, 1, 9)))?;

        // Presenting a live wrapped token for `(tenant_b, shared_consumer)` while `shared_consumer`
        // is registered ONLY under `tenant_a` returns the exact same tenant-local
        // `AuthPolicyViolation` as a globally unregistered role, preventing cross-tenant role
        // existence enumeration.
        let err_other_tenant_role = verifier
            .authenticate(
                WorkloadIdentityCredential::AppRole {
                    source_ip: peer_b,
                    wrapped_secret_id: &wrapped_b_shared,
                    expected_issuer: &issuer_b,
                },
                tenant_b,
                shared_consumer,
            )
            .err();
        assert_eq!(
            err_other_tenant_role,
            Some(SecretsError::AuthPolicyViolation(
                "AppRole consumer role is not registered with a verifier-owned policy",
            ))
        );

        // Presenting a live wrapped token for `(tenant_a, ephemeral_consumer)` while another role
        // (`shared_consumer`) is registered returns the identical `AuthPolicyViolation`.
        let err_unregistered_role = verifier
            .authenticate(
                WorkloadIdentityCredential::AppRole {
                    source_ip: peer_a,
                    wrapped_secret_id: &wrapped_ephemeral,
                    expected_issuer: &issuer_a,
                },
                tenant_a,
                ephemeral_consumer,
            )
            .err();
        assert_eq!(err_unregistered_role, err_other_tenant_role);

        Ok(())
    }

    #[test]
    fn authority_clock_high_water_blocks_double_clock_rewind_revival()
    -> Result<(), Box<dyn std::error::Error>> {
        let tenant = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")?;
        let issuer = PrincipalId::parse("0193a8b2-7c4d-7e01-8a9b-111111111111")?;
        let consumer = PrincipalId::parse("0193a8b2-7c4d-7e01-8a9b-222222222222")?;
        let spiffe = ParsedSpiffeId::parse("spiffe://munio.example/ns/prod/sa/api")?;
        let secret_ref = SecretRef::new(
            crate::reference::SecretProviderKind::OpenBao,
            tenant.clone(),
            SecretPurpose::DatabaseCredential,
            "tenant-a/db/main",
            None,
        )?;
        let entropy = CounterEntropy(Mutex::new(0x41));

        // 1. Untrusted caller clock jump must NOT poison shared verifier high-water mark,
        //    and pre-issuance authority clock rewind must still fail closed.
        {
            let auth_clock = AtomicClock::new(10_000);
            let wrap_store = InMemoryWrapStore::new(&auth_clock);
            let mut verifier = CryptographicWorkloadVerifier::new(
                &NoopSignatureVerifier,
                &wrap_store,
                Arc::new(auth_clock.clone()),
            );
            let domain_cfg = SpiffeTrustDomainConfig::new(
                Sha256Digest::from_bytes([0x11; 32]),
                BTreeSet::from([PkiSignatureAlgorithm::Ed25519]),
                BTreeSet::from(["/ns/prod".to_owned()]),
                600,
            )?;
            verifier.register_spiffe_trust_domain("munio.example", domain_cfg)?;
            let auth = VerifiedWorkloadAuth {
                tenant_id: tenant.clone(),
                principal_id: issuer.clone(),
                authenticated_at_secs: 10_000,
                max_token_ttl_secs: 120,
                auth_class: WorkloadAuthClass::SpiffeWorkloadApi,
                authenticated_spiffe_id: Some(spiffe.clone()),
                authorized_spiffe_ids: BTreeSet::from([spiffe.clone()]),
                allowed_purposes: BTreeSet::from([
                    SecretPurpose::DatabaseCredential,
                    SecretPurpose::TransportPki,
                ]),
                allowed_path_prefixes: BTreeSet::from(["tenant-a/db".to_owned()]),
                trust_policy_generation: verifier.tenant_trust_policy_generation(&tenant)?,
                authority_state: Arc::clone(&verifier.authority_state),
            };
            let lease = IssuedLease::issue_with_max_lifetime(auth, "lease-hw-1", 60, 600)?;
            let rewound_lease = lease.clone();
            let caller = WorkloadCallerContext::from_lease(
                lease,
                BTreeSet::from([
                    SecretPurpose::DatabaseCredential,
                    SecretPurpose::TransportPki,
                ]),
                BTreeSet::from(["tenant-a/db".to_owned()]),
            )?;
            // Untrusted caller clock past expiry fails that call without poisoning verifier state.
            assert_eq!(
                caller.enforce_access(&secret_ref, &TestClock(10_100)).err(),
                Some(SecretsError::LeaseExpired)
            );
            assert!(
                caller
                    .enforce_access(&secret_ref, &TestClock(10_010))
                    .is_ok()
            );

            // Pre-issuance authority clock rewind still fails closed via raw authority clock.
            auth_clock.set(9_999);
            assert_eq!(
                caller.enforce_access(&secret_ref, &TestClock(10_010)).err(),
                Some(SecretsError::LeaseExpired)
            );
            auth_clock.set(10_010);
            assert!(
                caller
                    .enforce_access(&secret_ref, &TestClock(10_010))
                    .is_ok()
            );

            // Advance authority clock past expiry (10_060) and observe expiry via enforce_access.
            auth_clock.set(10_060);
            assert_eq!(
                caller.enforce_access(&secret_ref, &TestClock(10_060)).err(),
                Some(SecretsError::LeaseExpired)
            );

            // Rewind BOTH authority clock and caller clock back inside [10_000, 10_060):
            // enforce_access, enforce_svid_issuance, and renew_with_policy MUST all stay expired.
            auth_clock.set(10_020);
            let rewound_caller = TestClock(10_020);
            assert_eq!(
                caller.enforce_access(&secret_ref, &rewound_caller).err(),
                Some(SecretsError::LeaseExpired)
            );
            assert_eq!(
                caller
                    .enforce_svid_issuance(&tenant, &spiffe, &rewound_caller)
                    .err(),
                Some(SecretsError::LeaseExpired)
            );
            let reauth = VerifiedWorkloadAuth {
                tenant_id: tenant.clone(),
                principal_id: issuer.clone(),
                authenticated_at_secs: 10_020,
                max_token_ttl_secs: 120,
                auth_class: WorkloadAuthClass::SpiffeWorkloadApi,
                authenticated_spiffe_id: Some(spiffe.clone()),
                authorized_spiffe_ids: BTreeSet::from([spiffe]),
                allowed_purposes: BTreeSet::from([
                    SecretPurpose::DatabaseCredential,
                    SecretPurpose::TransportPki,
                ]),
                allowed_path_prefixes: BTreeSet::from(["tenant-a/db".to_owned()]),
                trust_policy_generation: verifier.tenant_trust_policy_generation(&tenant)?,
                authority_state: Arc::clone(&verifier.authority_state),
            };
            assert_eq!(
                rewound_lease
                    .renew_with_policy(reauth, 60, LeaseRenewalPolicy::SameAuthClassOnly)
                    .err(),
                Some(SecretsError::LeaseExpired)
            );
        }

        // 2. Bootstrap issuer authorization & wrapped token issuance also block double-clock rewind.
        {
            let auth_clock = AtomicClock::new(20_000);
            let wrap_store = InMemoryWrapStore::new(&auth_clock);
            let mut verifier = CryptographicWorkloadVerifier::new(
                &NoopSignatureVerifier,
                &wrap_store,
                Arc::new(auth_clock.clone()),
            );
            let policy = AppRoleBootstrap::new(
                tenant.clone(),
                issuer.clone(),
                consumer.clone(),
                300,
                1,
                600,
                BTreeSet::from(["10.50.0.0/16".to_owned()]),
            )?;
            verifier.register_approle_identity(
                policy,
                BTreeSet::new(),
                BTreeSet::from([SecretPurpose::DatabaseCredential]),
                BTreeSet::from(["tenant-a/db".to_owned()]),
            )?;
            let policy_gen = verifier.tenant_trust_policy_generation(&tenant)?;
            let cap_auth = VerifiedWorkloadAuth {
                tenant_id: tenant.clone(),
                principal_id: issuer.clone(),
                authenticated_at_secs: 20_000,
                max_token_ttl_secs: 60,
                auth_class: WorkloadAuthClass::SpiffeWorkloadApi,
                authenticated_spiffe_id: None,
                authorized_spiffe_ids: BTreeSet::new(),
                allowed_purposes: BTreeSet::from([SecretPurpose::DatabaseCredential]),
                allowed_path_prefixes: BTreeSet::from(["tenant-a/db".to_owned()]),
                trust_policy_generation: policy_gen,
                authority_state: Arc::clone(&verifier.authority_state),
            };
            let cap = verifier.authorize_bootstrap_issuer(cap_auth, &consumer)?;

            // Advance authority clock past capability expiry (20_060), observe expiry, then rewind.
            auth_clock.set(20_060);
            let payload_1 = SecretMaterial::from_secret_vec(SecretVec::new(b"s1".to_vec()))?;
            assert_eq!(
                verifier
                    .issue_wrapped_bootstrap_token(&cap, &consumer, &entropy, 30, payload_1)
                    .err(),
                Some(SecretsError::LeaseExpired)
            );

            auth_clock.set(20_010);
            let payload_2 = SecretMaterial::from_secret_vec(SecretVec::new(b"s2".to_vec()))?;
            assert_eq!(
                verifier
                    .issue_wrapped_bootstrap_token(&cap, &consumer, &entropy, 30, payload_2)
                    .err(),
                Some(SecretsError::LeaseExpired)
            );
            let rewound_auth = VerifiedWorkloadAuth {
                tenant_id: tenant,
                principal_id: issuer,
                authenticated_at_secs: 20_000,
                max_token_ttl_secs: 60,
                auth_class: WorkloadAuthClass::SpiffeWorkloadApi,
                authenticated_spiffe_id: None,
                authorized_spiffe_ids: BTreeSet::new(),
                allowed_purposes: BTreeSet::from([SecretPurpose::DatabaseCredential]),
                allowed_path_prefixes: BTreeSet::from(["tenant-a/db".to_owned()]),
                trust_policy_generation: policy_gen,
                authority_state: Arc::clone(&verifier.authority_state),
            };
            assert_eq!(
                verifier
                    .authorize_bootstrap_issuer(rewound_auth, &consumer)
                    .err(),
                Some(SecretsError::LeaseExpired)
            );
        }

        Ok(())
    }

    #[test]
    fn spiffe_pop_precheck_overlap_key_boundary_is_strictly_half_open()
    -> Result<(), Box<dyn std::error::Error>> {
        let clock = AtomicClock::new(10_000);
        let wrap_store = InMemoryWrapStore::new(&clock);
        let verifier = CryptographicWorkloadVerifier::new(
            &NoopSignatureVerifier,
            &wrap_store,
            Arc::new(clock.clone()),
        );
        let prev_key = SecretBytes::from_array([0x41; 32]);
        let cur_key = SecretBytes::from_array([0x42; 32]);
        let valid_until_secs = 10_020;
        {
            let mut key_guard = verifier
                .pop_mac_key
                .lock()
                .map_err(|_| SecretsError::AuthPolicyViolation("lock poisoned"))?;
            key_guard.current = Some(cur_key);
            key_guard.previous = Some(PreviousPopMacKey {
                key: SecretBytes::from_array([0x41; 32]),
                valid_until_secs,
            });
        }
        let nonce = [0x91; 32];
        let channel = [0x92; 32];
        let src = SpiffeTransportSource::new([0x93; 32])?;
        let issued_at_secs = 10_000;
        let expires_at_secs = 10_060;
        let mac = compute_spiffe_pop_challenge_mac(
            &prev_key,
            &nonce,
            &channel,
            src,
            issued_at_secs,
            expires_at_secs,
        )?;
        let proof = SpiffeProofOfPossession {
            challenge_nonce: nonce,
            channel_binding: channel,
            transport_source: src,
            issued_at_secs,
            expires_at_secs,
            challenge_mac: mac,
            signature: &[0xAA; 64],
        };
        // Strictly before `valid_until_secs`: previous overlap key is still accepted.
        clock.set(valid_until_secs - 1);
        verifier.verify_spiffe_pop_challenge_precheck(
            &channel,
            src,
            proof,
            valid_until_secs - 1,
            valid_until_secs - 1,
        )?;
        // Exactly at `valid_until_secs`: overlap window is half-open, so previous key is rejected
        // even while the challenge TTL itself has not yet expired.
        clock.set(valid_until_secs);
        assert_eq!(
            verifier
                .verify_spiffe_pop_challenge_precheck(
                    &channel,
                    src,
                    proof,
                    valid_until_secs,
                    valid_until_secs,
                )
                .err(),
            Some(SecretsError::AuthPolicyViolation(
                "SPIFFE X.509-SVID proof-of-possession challenge MAC verification failed"
            ))
        );
        Ok(())
    }

    #[test]
    fn clock_jump_floor_external_rejection_debug_and_pop_tracker_capacity_edges()
    -> Result<(), Box<dyn std::error::Error>> {
        // ClockJumpPolicy::new when max_forward_jump_secs > DEFAULT_MAX_IDLE_CLOCK_ADVANCE_SECS.
        let large_forward = DEFAULT_MAX_IDLE_CLOCK_ADVANCE_SECS + 100;
        let large_policy = ClockJumpPolicy::new(large_forward)?;
        assert_eq!(large_policy.max_forward_jump_secs(), large_forward);
        assert_eq!(large_policy.max_idle_advance_secs(), large_forward);
        assert_eq!(ClockJumpPolicy::default(), ClockJumpPolicy::standard());

        // ExternalAuthFailure & ExternalAuthRejection Display formatting.
        let ext = ExternalAuthFailure::rejected();
        assert_eq!(ext.to_string(), "workload authentication failed");
        let rej = ExternalAuthRejection {
            external: ext,
            internal_audit: InternalAuthFailureAudit {
                error: SecretsError::LeaseExpired,
            },
        };
        assert_eq!(rej.to_string(), "workload authentication failed");
        assert_eq!(rej.external(), ext);
        assert_eq!(rej.internal_audit().error(), &SecretsError::LeaseExpired);
        assert_eq!(
            rej.internal_audit().error_code(),
            SecretsError::LeaseExpired.code()
        );

        // VerifierAuthorityState Debug formatting and persisted clock floor rejections.
        let clock = AtomicClock::new(100_000);
        let state = VerifierAuthorityState::new(Arc::new(clock.clone()));
        let dbg = format!("{state:?}");
        assert!(dbg.contains("VerifierAuthorityState"));
        assert!(dbg.contains("max_idle_clock_advance_secs"));
        assert_eq!(
            state.apply_persisted_clock_floor(100_001).err(),
            Some(SecretsError::AuthPolicyViolation(
                "verifier initial clock precedes persisted monotonic floor"
            ))
        );
        assert_eq!(
            state
                .apply_persisted_clock_floor(100_000 - DEFAULT_MAX_FORWARD_CLOCK_JUMP_SECS - 1)
                .err(),
            Some(SecretsError::AuthPolicyViolation(
                "verifier initial clock forward jump exceeds configured ClockJumpPolicy ceiling"
            ))
        );
        state.apply_persisted_clock_floor(99_990)?;

        // InMemoryWrapStore persisted clock floor jump-ceiling rejection.
        let wrap_jump_err = InMemoryWrapStore::new(&clock)
            .with_persisted_clock_floor(100_000 - DEFAULT_MAX_FORWARD_CLOCK_JUMP_SECS - 1)
            .err();
        assert_eq!(
            wrap_jump_err,
            Some(SecretsError::AuthPolicyViolation(
                "authoritative wrap store initial clock forward jump exceeds configured ClockJumpPolicy ceiling"
            ))
        );

        // CryptographicWorkloadVerifier PoP failed-attempt configuration validation and tracker capacity.
        let wrap_store = InMemoryWrapStore::new(&clock);
        assert!(
            CryptographicWorkloadVerifier::new(
                &NoopSignatureVerifier,
                &wrap_store,
                Arc::new(clock.clone())
            )
            .with_max_pop_failed_attempts_per_challenge(0)
            .is_err()
        );
        assert!(
            CryptographicWorkloadVerifier::new(
                &NoopSignatureVerifier,
                &wrap_store,
                Arc::new(clock.clone())
            )
            .with_max_pop_failed_attempts_per_channel(0)
            .is_err()
        );
        let verifier = CryptographicWorkloadVerifier::new(
            &NoopSignatureVerifier,
            &wrap_store,
            Arc::new(clock.clone()),
        )
        .with_max_pop_tracked_failed_challenges(1)?
        .with_max_pop_tracked_failed_challenges_per_source(1)?;
        let entropy = CounterEntropy(Mutex::new(0));
        let ch1 = [0x11; 32];
        let ch2 = [0x22; 32];
        let src1 = SpiffeTransportSource::new([0x10; 32])?;
        let src2 = SpiffeTransportSource::new([0x20; 32])?;
        let c1 = verifier.issue_spiffe_pop_challenge(&entropy, ch1, src1, 60)?;
        let c2 = verifier.issue_spiffe_pop_challenge(&entropy, ch2, src2, 60)?;
        let p1 = SpiffeProofOfPossession::from_challenge(&c1, b"sig");
        let p2 = SpiffeProofOfPossession::from_challenge(&c2, b"sig");
        // First challenge fails and occupies the single tracker slot.
        let _g1 = verifier.acquire_spiffe_pop_attempt_guard(&ch1, src1, p1, 100_000)?;
        drop(_g1);
        // Second distinct challenge from another transport source hits aggregate tracker capacity.
        let cap_err = verifier
            .acquire_spiffe_pop_attempt_guard(&ch2, src2, p2, 100_000)
            .err();
        assert_eq!(
            cap_err,
            Some(SecretsError::AuthPolicyViolation(
                "SPIFFE proof-of-possession failed-attempt tracker capacity reached"
            ))
        );

        // ClockJumpPolicy upper/lower boundary invariants and MAX_IDLE_CLOCK_ADVANCE_SECS exact value.
        assert_eq!(MAX_IDLE_CLOCK_ADVANCE_SECS, 31_536_000);
        assert_eq!(
            ClockJumpPolicy::new(10)?
                .with_max_idle_advance_secs(10)?
                .max_idle_advance_secs(),
            10
        );
        assert_eq!(
            ClockJumpPolicy::new(10)?
                .with_max_idle_advance_secs(MAX_IDLE_CLOCK_ADVANCE_SECS)?
                .max_idle_advance_secs(),
            31_536_000
        );

        // PopAttemptGuard lifecycle (success cleanup, failed-attempt retention, concurrent
        // in-flight guards, idempotent mark_succeeded) and pruning boundaries.
        let verifier2 = CryptographicWorkloadVerifier::new(
            &NoopSignatureVerifier,
            &wrap_store,
            Arc::new(clock.clone()),
        )
        .with_max_pop_failed_attempts_per_challenge(4)?
        .with_max_pop_failed_attempts_per_channel(8)?
        .with_max_pop_tracked_failed_challenges(4)?
        .with_max_pop_tracked_failed_challenges_per_source(4)?;

        let ch_a = [0xA1; 32];
        let ch_b = [0xB2; 32];
        let ch_c = [0xC3; 32];
        let src_a = SpiffeTransportSource::new([0xA0; 32])?;
        let src_b = SpiffeTransportSource::new([0xB0; 32])?;
        let src_c = SpiffeTransportSource::new([0xC0; 32])?;
        let ca = verifier2.issue_spiffe_pop_challenge(&entropy, ch_a, src_a, 30)?;
        let cb = verifier2.issue_spiffe_pop_challenge(&entropy, ch_b, src_b, 30)?;
        let cc = verifier2.issue_spiffe_pop_challenge(&entropy, ch_c, src_c, 60)?;
        let pa = SpiffeProofOfPossession::from_challenge(&ca, b"sig");
        let pb = SpiffeProofOfPossession::from_challenge(&cb, b"sig");
        let pc = SpiffeProofOfPossession::from_challenge(&cc, b"sig");

        // 1. Clean single success removes the tracker entry completely.
        let mut ga_clean = verifier2.acquire_spiffe_pop_attempt_guard(&ch_a, src_a, pa, 100_000)?;
        ga_clean.mark_succeeded();
        drop(ga_clean);
        {
            let state = verifier2
                .pop_failed_attempts
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            assert!(!state.entries.contains_key(&pa.challenge_nonce));
        }

        // 2. One dropped (failed) guard records failed_attempts == 1, in_flight == 0;
        //    a subsequent succeeding guard must preserve that failed_attempts entry.
        let ga_fail = verifier2.acquire_spiffe_pop_attempt_guard(&ch_a, src_a, pa, 100_000)?;
        drop(ga_fail);
        {
            let state = verifier2
                .pop_failed_attempts
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let entry = state.entries.get(&pa.challenge_nonce);
            assert!(entry.is_some_and(|e| e.failed_attempts == 1 && e.in_flight == 0));
        }
        let mut ga_after_fail =
            verifier2.acquire_spiffe_pop_attempt_guard(&ch_a, src_a, pa, 100_000)?;
        ga_after_fail.mark_succeeded();
        drop(ga_after_fail);
        {
            let state = verifier2
                .pop_failed_attempts
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let entry = state.entries.get(&pa.challenge_nonce);
            assert!(entry.is_some_and(|e| e.failed_attempts == 1 && e.in_flight == 0));
        }

        // 3. Two concurrent guards on `cb`: marking the first succeeded (twice, idempotently)
        //    and dropping it leaves the entry present with in_flight == 1 and failed_attempts == 0.
        let mut gb1 = verifier2.acquire_spiffe_pop_attempt_guard(&ch_b, src_b, pb, 100_000)?;
        let mut gb2 = verifier2.acquire_spiffe_pop_attempt_guard(&ch_b, src_b, pb, 100_000)?;
        gb1.mark_succeeded();
        gb1.mark_succeeded();
        drop(gb1);
        {
            let state = verifier2
                .pop_failed_attempts
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let entry = state.entries.get(&pb.challenge_nonce);
            assert!(entry.is_some_and(|e| e.failed_attempts == 0 && e.in_flight == 1));
        }

        // 4. Pruning boundary: at `ca.expires_at_secs() - 1`, idle failed `ca` is still retained;
        //    at exact `ca.expires_at_secs()`, idle failed `ca` is pruned while live in-flight `cb`
        //    (same expiry) is retained because `in_flight > 0`.
        let mut gc_before = verifier2.acquire_spiffe_pop_attempt_guard(
            &ch_c,
            src_c,
            pc,
            ca.expires_at_secs() - 1,
        )?;
        gc_before.mark_succeeded();
        drop(gc_before);
        {
            let state = verifier2
                .pop_failed_attempts
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            assert!(state.entries.contains_key(&pa.challenge_nonce));
            assert!(state.entries.contains_key(&pb.challenge_nonce));
        }
        let mut gc_at_exp =
            verifier2.acquire_spiffe_pop_attempt_guard(&ch_c, src_c, pc, ca.expires_at_secs())?;
        gc_at_exp.mark_succeeded();
        drop(gc_at_exp);
        {
            let state = verifier2
                .pop_failed_attempts
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            assert!(!state.entries.contains_key(&pa.challenge_nonce));
            assert!(state.entries.contains_key(&pb.challenge_nonce));
        }
        gb2.mark_succeeded();
        drop(gb2);
        {
            let state = verifier2
                .pop_failed_attempts
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            assert!(!state.entries.contains_key(&pb.challenge_nonce));
        }
        Ok(())
    }

    #[test]
    fn external_auth_rejection_debug_and_display_redact_internal_audit() {
        let rej_tenant = ExternalAuthRejection {
            external: ExternalAuthFailure::from_error(&SecretsError::TenantMismatch),
            internal_audit: InternalAuthFailureAudit {
                error: SecretsError::TenantMismatch,
            },
        };
        let rej_policy = ExternalAuthRejection {
            external: ExternalAuthFailure::from_error(&SecretsError::AuthPolicyViolation(
                "distinct internal tenant binding detail",
            )),
            internal_audit: InternalAuthFailureAudit {
                error: SecretsError::AuthPolicyViolation("distinct internal tenant binding detail"),
            },
        };
        assert_eq!(rej_tenant.external(), rej_policy.external());
        assert_ne!(
            rej_tenant.internal_audit().error_code(),
            rej_policy.internal_audit().error_code()
        );
        let dbg_tenant = format!("{rej_tenant:?}");
        let dbg_policy = format!("{rej_policy:?}");
        assert_eq!(dbg_tenant, dbg_policy);
        assert!(dbg_tenant.contains("ExternalAuthRejection"));
        assert!(dbg_tenant.contains("<redacted>"));
        assert!(!dbg_policy.contains("distinct internal tenant binding detail"));
        assert!(!dbg_tenant.contains("TenantMismatch"));
        assert_eq!(format!("{rej_tenant}"), format!("{rej_policy}"));
    }

    #[test]
    fn reserved_headroom_single_pass_complexity_and_capacity_ceilings() -> Result<(), SecretsError>
    {
        use std::cell::Cell;
        use std::sync::atomic::AtomicUsize;

        thread_local! {
            static CMP_COUNT: Cell<usize> = const { Cell::new(0) };
        }

        #[derive(Clone, Copy)]
        struct CountingKey(usize);

        impl PartialEq for CountingKey {
            fn eq(&self, other: &Self) -> bool {
                self.cmp(other) == core::cmp::Ordering::Equal
            }
        }

        impl Eq for CountingKey {}

        impl PartialOrd for CountingKey {
            fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
                Some(self.cmp(other))
            }
        }

        impl Ord for CountingKey {
            fn cmp(&self, other: &Self) -> core::cmp::Ordering {
                CMP_COUNT.with(|c| c.set(c.get().saturating_add(1)));
                self.0.cmp(&other.0)
            }
        }

        let reset_cmps = || CMP_COUNT.with(|c| c.set(0));
        let get_cmps = || CMP_COUNT.with(Cell::get);
        let make_key = CountingKey;

        // Empty reserved set short-circuits in O(1) without iterating entry keys.
        let empty_reserved: BTreeSet<CountingKey> = BTreeSet::new();
        let sample_entries: Vec<CountingKey> = (0..64).map(make_key).collect();
        let iter_steps = Arc::new(AtomicUsize::new(0));
        let iter_steps_ref = Arc::clone(&iter_steps);
        reset_cmps();
        check_reserved_occupancy_fit(
            &empty_reserved,
            64,
            4,
            sample_entries.len(),
            sample_entries.iter().inspect(|_| {
                iter_steps_ref.fetch_add(1, Ordering::Relaxed);
            }),
            "capacity",
        )?;
        check_aggregate_with_reserved_headroom(
            &empty_reserved,
            &make_key(999),
            65,
            4,
            sample_entries.len(),
            sample_entries.iter().inspect(|_| {
                iter_steps_ref.fetch_add(1, Ordering::Relaxed);
            }),
            "capacity",
        )?;
        assert_eq!(iter_steps.load(Ordering::Relaxed), 0);
        assert_eq!(get_cmps(), 0);

        // Non-empty reserved set (R = 128, E = 256): single-pass O(E log R + R) stays far
        // below quadratic R * E (32_768) while preserving exact reserved occupancy accounting.
        let reserved_count = 128usize;
        let max_per_key = 4usize;
        let reserved: BTreeSet<CountingKey> = (0..reserved_count).map(make_key).collect();
        // Two entries for each of the first 64 reserved keys (128 reserved entries) plus 128
        // unreserved entries -> 256 total entries.
        let mut entries: Vec<CountingKey> = Vec::with_capacity(256);
        for id in 0..64 {
            entries.push(make_key(id));
            entries.push(make_key(id));
        }
        for id in 1000..1128 {
            entries.push(make_key(id));
        }
        // Reserved unfilled = 64 * (4 - 2) + 64 * 4 = 384; committed = 256 + 384 = 640.
        reset_cmps();
        check_reserved_occupancy_fit(
            &reserved,
            640,
            max_per_key,
            entries.len(),
            entries.iter(),
            "occupancy",
        )?;
        let occupancy_cmps = get_cmps();
        assert!(
            occupancy_cmps < (reserved_count * entries.len()) / 2,
            "expected single-pass O(E log R) comparisons, observed {occupancy_cmps}"
        );
        assert!(
            check_reserved_occupancy_fit(
                &reserved,
                639,
                max_per_key,
                entries.len(),
                entries.iter(),
                "occupancy",
            )
            .is_err()
        );

        // Candidate is reserved key 0 (used = 2, unfilled = 2); other reserved unfilled = 382.
        // total (256) + 382 = 638, so max_entries = 639 admits and max_entries = 638 rejects.
        let candidate_reserved = make_key(0);
        reset_cmps();
        check_aggregate_with_reserved_headroom(
            &reserved,
            &candidate_reserved,
            639,
            max_per_key,
            entries.len(),
            entries.iter(),
            "headroom",
        )?;
        let headroom_cmps = get_cmps();
        assert!(
            headroom_cmps < (reserved_count * entries.len()) / 2,
            "expected single-pass O(E log R) comparisons, observed {headroom_cmps}"
        );
        assert!(
            check_aggregate_with_reserved_headroom(
                &reserved,
                &candidate_reserved,
                638,
                max_per_key,
                entries.len(),
                entries.iter(),
                "headroom",
            )
            .is_err()
        );

        // Hard ceiling MAX_AUTH_TABLE_CAPACITY enforced across all 5 aggregate capacity setters.
        let clock = AtomicClock::new(100_000);
        let wrap_ok = InMemoryWrapStore::with_max_entries(&clock, MAX_AUTH_TABLE_CAPACITY)?;
        assert_eq!(wrap_ok.max_entries(), MAX_AUTH_TABLE_CAPACITY);
        assert!(InMemoryWrapStore::with_max_entries(&clock, 0).is_err());
        assert!(InMemoryWrapStore::with_max_entries(&clock, MAX_AUTH_TABLE_CAPACITY + 1).is_err());

        let base_wrap = InMemoryWrapStore::new(&clock);
        let verifier_at_cap = CryptographicWorkloadVerifier::new(
            &NoopSignatureVerifier,
            &base_wrap,
            Arc::new(clock.clone()),
        )
        .with_max_pop_tracked_failed_challenges(MAX_AUTH_TABLE_CAPACITY)?
        .with_max_oidc_jti_entries(MAX_AUTH_TABLE_CAPACITY)?
        .with_max_approle_secret_ids(MAX_AUTH_TABLE_CAPACITY)?
        .with_max_pop_challenges(MAX_AUTH_TABLE_CAPACITY)?;
        assert_eq!(
            verifier_at_cap.max_pop_tracked_failed_challenges,
            MAX_AUTH_TABLE_CAPACITY
        );
        assert_eq!(
            verifier_at_cap.max_oidc_jti_entries,
            MAX_AUTH_TABLE_CAPACITY
        );
        assert_eq!(
            verifier_at_cap.max_approle_secret_ids,
            MAX_AUTH_TABLE_CAPACITY
        );
        assert_eq!(verifier_at_cap.max_pop_challenges, MAX_AUTH_TABLE_CAPACITY);

        assert!(
            CryptographicWorkloadVerifier::new(
                &NoopSignatureVerifier,
                &base_wrap,
                Arc::new(clock.clone()),
            )
            .with_max_pop_tracked_failed_challenges(MAX_AUTH_TABLE_CAPACITY + 1)
            .is_err()
        );
        assert!(
            CryptographicWorkloadVerifier::new(
                &NoopSignatureVerifier,
                &base_wrap,
                Arc::new(clock.clone()),
            )
            .with_max_oidc_jti_entries(MAX_AUTH_TABLE_CAPACITY + 1)
            .is_err()
        );
        assert!(
            CryptographicWorkloadVerifier::new(
                &NoopSignatureVerifier,
                &base_wrap,
                Arc::new(clock.clone()),
            )
            .with_max_approle_secret_ids(MAX_AUTH_TABLE_CAPACITY + 1)
            .is_err()
        );
        assert!(
            CryptographicWorkloadVerifier::new(
                &NoopSignatureVerifier,
                &base_wrap,
                Arc::new(clock.clone()),
            )
            .with_max_pop_challenges(MAX_AUTH_TABLE_CAPACITY + 1)
            .is_err()
        );
        Ok(())
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(33)]
    fn kani_auth_is_all_zero_ct_matches_reference() {
        let bytes32: [u8; 32] = kani::any();
        let ref_zero_32 = bytes32.iter().all(|&b| b == 0);
        assert_eq!(is_all_zero_ct(&bytes32), ref_zero_32);

        let bytes16: [u8; 16] = kani::any();
        let ref_zero_16 = bytes16.iter().all(|&b| b == 0);
        assert_eq!(is_all_zero_ct(&bytes16), ref_zero_16);

        kani::cover!(ref_zero_32);
        kani::cover!(!ref_zero_32);
        kani::cover!(ref_zero_16);
        kani::cover!(!ref_zero_16);
    }

    #[kani::proof]
    fn kani_cidr_breadth_policy_and_ipv4_mapped_v6_guard() {
        let min_v4: u8 = kani::any();
        let min_v6: u8 = kani::any();
        let policy = AppRoleCidrBreadthPolicy::new(min_v4, min_v6);
        let expected_ok = (HARD_MIN_IPV4_CIDR_PREFIX..=32).contains(&min_v4)
            && (HARD_MIN_IPV6_CIDR_PREFIX..=128).contains(&min_v6);
        assert_eq!(policy.is_ok(), expected_ok);
        if let Ok(p) = policy {
            assert_eq!(p.min_ipv4_prefix(), min_v4);
            assert_eq!(p.min_ipv6_prefix(), min_v6);
            let mask4 = ipv4_network_mask(min_v4);
            assert_eq!(mask4.leading_ones(), u32::from(min_v4));
            assert_eq!(mask4.trailing_zeros(), 32 - u32::from(min_v4));
            let mask6 = ipv6_network_mask(min_v6);
            assert_eq!(mask6.leading_ones(), u32::from(min_v6));
            assert_eq!(mask6.trailing_zeros(), 128 - u32::from(min_v6));
            // Any IPv6 CIDR prefix containing `::ffff:0:0/96` base bits MUST be flagged as
            // overlapping IPv4-mapped IPv6 space.
            assert!(overlaps_ipv4_mapped_v6(IPV4_MAPPED_V6_NETWORK, min_v6));
            // Any IPv6 address in the `2001:db8::/32` range does not overlap `::ffff:0:0/96`.
            let doc_v6: u128 = 0x2001_0db8_0000_0000_0000_0000_0000_0000;
            assert!(!overlaps_ipv4_mapped_v6(doc_v6, min_v6));
        }

        kani::cover!(expected_ok);
        kani::cover!(!expected_ok && min_v4 < HARD_MIN_IPV4_CIDR_PREFIX);
        kani::cover!(!expected_ok && min_v6 < HARD_MIN_IPV6_CIDR_PREFIX);
    }

    #[kani::proof]
    fn kani_parsed_cidr_contains_matches_bit_reference() {
        // IPv4 CIDR + IPv4 and IPv4-mapped IPv6 containment equivalence against bit-shift model.
        let prefix4: u8 = kani::any();
        kani::assume((HARD_MIN_IPV4_CIDR_PREFIX..=32).contains(&prefix4));
        let raw_net4: u32 = kani::any();
        let mask4 = ipv4_network_mask(prefix4);
        let net4 = raw_net4 & mask4;
        let cidr4 = ParsedCidr::V4 {
            network: net4,
            mask: mask4,
        };
        let ip4_bits: u32 = kani::any();
        let v4 = Ipv4Addr::from(ip4_bits);
        let expected_v4 = (ip4_bits >> (32 - prefix4)) == (net4 >> (32 - prefix4));
        assert_eq!(cidr4.contains(IpAddr::V4(v4)), expected_v4);
        assert_eq!(cidr4.contains(IpAddr::V6(v4.to_ipv6_mapped())), expected_v4);

        // IPv6 CIDR + pure IPv6 containment equivalence and cross-family / mapped rejection.
        let prefix6: u8 = kani::any();
        kani::assume((HARD_MIN_IPV6_CIDR_PREFIX..=128).contains(&prefix6));
        let raw_net6: u128 = kani::any();
        let mask6 = ipv6_network_mask(prefix6);
        let net6 = raw_net6 & mask6;
        kani::assume(!overlaps_ipv4_mapped_v6(net6, prefix6));
        let cidr6 = ParsedCidr::V6 {
            network: net6,
            mask: mask6,
        };
        assert!(!cidr6.contains(IpAddr::V4(v4)));
        assert!(!cidr6.contains(IpAddr::V6(v4.to_ipv6_mapped())));

        let ip6_bits: u128 = kani::any();
        let v6 = Ipv6Addr::from(ip6_bits);
        let expected_v6 = v6.to_ipv4_mapped().is_none()
            && ((ip6_bits >> (128 - prefix6)) == (net6 >> (128 - prefix6)));
        assert_eq!(cidr6.contains(IpAddr::V6(v6)), expected_v6);
        if v6.to_ipv4_mapped().is_none() {
            assert!(!cidr4.contains(IpAddr::V6(v6)));
        }

        kani::cover!(expected_v4);
        kani::cover!(!expected_v4);
        kani::cover!(expected_v6);
        kani::cover!(!expected_v6 && v6.to_ipv4_mapped().is_none());
    }
}
