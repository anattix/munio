//! Tenancy bounded context for Munio.
//!
//! `munio-tenancy` implements the IO-free tenancy domain model and repository ports:
//! - Tenant aggregate lifecycle (`Provisioning`, `Active`, `Suspended`, `Offboarding`, `Purged`)
//!   with composition-root verifier context binding ([`tenant::OffboardingVerifierContext`],
//!   [`tenant::OffboardingVerifierContextId`], [`tenant::OffboardingEvidenceVerifier`]),
//!   single-use tenant- and revision-bound offboarding witnesses
//!   ([`tenant::VerifiedOffboardingWitness`]), and context-bound completion audit receipts
//!   ([`tenant::OffboardingCompletionAudit`]) enforcing legal-hold, compliance retention, and
//!   signed evidence bundle clearance atomically with persistence.
//! - Data residency policies with lock ratcheting, per-tenant fairness quotas, and privacy
//!   processing/erasure precedence evaluation.
//! - Tenant-scoped organisational hierarchies with cycle detection, depth bounds, and GPO-class
//!   inheritance (`Inherit`, `BlockInheritance`, `Enforced`).
//! - Site CIDR network boundaries strictly scoped to non-authoritative location hints.
//! - Verified identities, direct principal bindings, scoped time-bounded cross-tenant delegations,
//!   and fail-closed tenant context resolution producing fixed transaction-local PostgreSQL GUC
//!   bindings.
//! - Human-only, strongly authenticated, time-bounded break-glass sessions with mandatory post-hoc
//!   M-of-N distinct-principal quorum review.
//!
//! # Example
//!
//! ```
//! use munio_contracts::digest::Sha256Digest;
//! use munio_contracts::ids::PrincipalId;
//! use munio_contracts::tenancy::{ContextGucStatement, TenantId};
//! use munio_tenancy::error::TenancyError;
//! use munio_tenancy::identity::{
//!     ActionScope, AuthAssurance, IdentityVerifier, IssuerId, OrgScope, PrincipalBinding,
//!     PrincipalKind, RequestId, SubjectId, TenantResolutionRequest, VerifiedClaims,
//!     resolve_tenant_context, verify_identity,
//! };
//! use munio_tenancy::tenant::{
//!     CanonicalSlug, DataResidencyPolicy, RegionId, Tenant, TenantQuotas,
//! };
//!
//! // Illustrative in-memory test double only: production composition roots MUST wire an
//! // audited cryptographic `IdentityVerifier` (SPIFFE mTLS, WebAuthn/FIDO2, or signed OIDC).
//! struct StaticVerifier;
//!
//! impl IdentityVerifier for StaticVerifier {
//!     type Credential = VerifiedClaims;
//!
//!     fn verify_credential(
//!         &self,
//!         credential: &Self::Credential,
//!     ) -> Result<VerifiedClaims, TenancyError> {
//!         Ok(credential.clone())
//!     }
//! }
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let tenant_id = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")?;
//! let fr = RegionId::parse("eu-west-fr")?;
//! let mut tenant = Tenant::new_provisioning(
//!     tenant_id.clone(),
//!     CanonicalSlug::parse("hospital-lyon")?,
//!     "Hospital Lyon",
//!     None,
//!     DataResidencyPolicy::new(fr.clone(), vec![fr], true)?,
//!     TenantQuotas::new(1_000, 500, 128, 100)?,
//! )?;
//! tenant.activate()?;
//!
//! let principal = PrincipalId::parse("alice@hospital.invalid")?;
//! let issuer = IssuerId::parse("oidc.hospital.invalid")?;
//! let subject = SubjectId::parse("alice")?;
//! let identity = verify_identity(
//!     &StaticVerifier,
//!     &VerifiedClaims {
//!         principal_id: principal.clone(),
//!         kind: PrincipalKind::Human,
//!         issuer: issuer.clone(),
//!         subject: subject.clone(),
//!         assurance: AuthAssurance::PhishingResistantMfa,
//!     },
//! )?;
//! let binding = PrincipalBinding::new(
//!     tenant_id,
//!     principal,
//!     PrincipalKind::Human,
//!     issuer,
//!     subject,
//!     true,
//!     OrgScope::whole_tenant(),
//! )?;
//! let req = TenantResolutionRequest {
//!     identity,
//!     action: ActionScope::parse("fleet.read")?,
//!     target_org_unit: None,
//!     request_id: RequestId::parse("req-1")?,
//!     policy_revision: Sha256Digest::from_bytes([0x11; 32]),
//!     recovery_generation: 1,
//!     now_unix_secs: 1_700_000_000,
//!     allow_ai_assistant: false,
//! };
//! let ctx = resolve_tenant_context(&req, &tenant, Some(&binding), None, None)?;
//! let gucs = ctx.context_guc_bindings(&req.action, req.target_org_unit.as_ref())?;
//! assert_eq!(gucs[0].0, ContextGucStatement::TenantId);
//! assert_eq!(gucs[0].1, "0193a8b2-7c4d-7e01-8a9b-0123456789ab");
//! # Ok(())
//! # }
//! ```

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;
#[cfg(test)]
extern crate std;

pub mod break_glass;
pub mod error;
pub mod hierarchy;
pub mod identity;
pub mod ports;
pub mod tenant;

/// Tracks whether an aggregate value was produced directly by a persistence-rehydration
/// constructor (`restore` / `restore_with_committed_policy` / `from_persisted`) without passing
/// through a domain creation or mutation method.
///
/// `PartialEq` and `Eq` intentionally ignore the provenance flag so round-tripping
/// rehydrated snapshots preserves domain-value equality while repository write paths reject
/// unmutated rehydrated snapshots submitted as forged writes.
#[derive(Debug, Clone, Copy)]
pub(crate) struct RehydrationMarker(bool);

impl RehydrationMarker {
    pub(crate) const DOMAIN: Self = Self(false);
    pub(crate) const REHYDRATED: Self = Self(true);

    pub(crate) const fn is_rehydrated(self) -> bool {
        self.0
    }
}

impl PartialEq for RehydrationMarker {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

impl Eq for RehydrationMarker {}

// Fast deterministic chunked non-cryptographic mixer (distinct from byte-wise FNV-1a) used solely
// to fold crate sources into `__MUNIO_TENANCY_SOURCE_FINGERPRINT` within const-eval step limits.
#[cfg(feature = "compile-fail-fingerprint")]
const fn source_fingerprint_update(mut hash: u64, bytes: &[u8]) -> u64 {
    let (blocks, mut tail) = bytes.as_chunks::<8>();
    let (mut quads, mut rem_blocks) = blocks.as_chunks::<4>();
    while let Some((q, rest)) = quads.split_first() {
        hash ^= u64::from_le_bytes(q[0])
            ^ u64::from_le_bytes(q[1]).rotate_left(13)
            ^ u64::from_le_bytes(q[2]).rotate_left(29)
            ^ u64::from_le_bytes(q[3]).rotate_left(47);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        quads = rest;
    }
    while let Some((b, rest)) = rem_blocks.split_first() {
        hash ^= u64::from_le_bytes(*b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        rem_blocks = rest;
    }
    while let Some((&b, rest)) = tail.split_first() {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        tail = rest;
    }
    hash ^= 0xff;
    hash.wrapping_mul(0x0000_0100_0000_01b3)
}

/// Internal, non-public test-support list of `src/*.rs` modules folded into
/// [`__MUNIO_TENANCY_SOURCE_FINGERPRINT`].
///
/// This item is hidden from documentation and is **not** part of the SemVer-stable public API of
/// `munio-tenancy`; it exists solely so integration compile-fail tests detect missing modules
/// without relying on a `build.rs` script.
#[cfg(feature = "compile-fail-fingerprint")]
#[doc(hidden)]
pub const __MUNIO_TENANCY_FINGERPRINTED_MODULES: &[&str] = &[
    "break_glass.rs",
    "error.rs",
    "hierarchy.rs",
    "identity.rs",
    "lib.rs",
    "ports.rs",
    "tenant.rs",
];

/// Internal, non-public, non-cryptographic compile-time build-staleness fingerprint over
/// `munio-tenancy` crate sources (computed without a `build.rs` script, which workspace policy
/// forbids).
///
/// This item is **not** part of the SemVer-stable public API and is **not** a cryptographic or
/// tamper-evident authenticator; it exists solely so integration compile-fail harnesses detect
/// stale cached rlib artifacts within the same local build.
#[cfg(feature = "compile-fail-fingerprint")]
#[doc(hidden)]
pub const __MUNIO_TENANCY_SOURCE_FINGERPRINT: u64 = {
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    hash = source_fingerprint_update(hash, include_bytes!("../Cargo.toml"));
    hash = source_fingerprint_update(hash, include_bytes!("break_glass.rs"));
    hash = source_fingerprint_update(hash, include_bytes!("error.rs"));
    hash = source_fingerprint_update(hash, include_bytes!("hierarchy.rs"));
    hash = source_fingerprint_update(hash, include_bytes!("identity.rs"));
    hash = source_fingerprint_update(hash, include_bytes!("lib.rs"));
    hash = source_fingerprint_update(hash, include_bytes!("ports.rs"));
    source_fingerprint_update(hash, include_bytes!("tenant.rs"))
};
