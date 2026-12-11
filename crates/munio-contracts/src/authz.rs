//! Canonical authorization decision models and deterministic MCJ-1 encoding.
//!
//! `munio-contracts::authz` is `#![no_std]` (with `alloc`) and owns only the
//! pure data structures exchanged between authorization evaluators (`munio-authz`)
//! and the authorization gate in `munio-kernel`.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

use crate::digest::{AUTHZ_INPUT_DIGEST_PROFILE, Sha256Digest};
use crate::ids::TenantId;
use crate::mcj1::{JsonValue, Mcj1Error};

/// Deterministic authorization outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuthzDecision {
    /// Request is explicitly permitted within the same tenant with admissible input,
    /// zero diagnostics, at least one matching permit, and zero matching forbids.
    Allow,
    /// Request is denied (inadmissible input, diagnostic error, forbid override,
    /// tenant mismatch, or default deny).
    Deny,
}

impl AuthzDecision {
    /// Return the canonical lowercase wire representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
        }
    }

    /// Parse a canonical wire string into an [`AuthzDecision`].
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "allow" => Some(Self::Allow),
            "deny" => Some(Self::Deny),
            _ => None,
        }
    }
}

/// Typed denial reason emitted alongside [`AuthzDecision::Deny`].
///
/// Pre-evaluation admissibility failures follow a strict deterministic priority:
/// 1. [`Self::Validation`]
/// 2. [`Self::IncompleteEntityClosure`] / [`Self::IncompleteContext`]
/// 3. [`Self::StaleSnapshot`]
/// 4. [`Self::UnsupportedLanguageFeature`]
/// 5. [`Self::BudgetExhausted`]
///
/// Post-evaluation denials follow:
/// 6. [`Self::DiagnosticError`]
/// 7. [`Self::ForbidOverride`]
/// 8. [`Self::TenantMismatch`]
/// 9. [`Self::DefaultDeny`]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AuthzDenyReason {
    /// Schema, entity-hierarchy, attribute-type, or caller-invented context validation failed.
    Validation,
    /// One or more referenced or reachable stored entities (request principal/resource, entity
    /// parents/attributes, context references, or policy scope/condition entity literals,
    /// excluding schema-backed action UIDs) are absent from the entity closure.
    IncompleteEntityClosure,
    /// One or more schema-required context attributes are absent from the request.
    IncompleteContext,
    /// Request policy-set or schema digest does not match the current snapshot revision table.
    StaleSnapshot,
    /// Policy uses an extension function or language construct outside the admitted feature set.
    UnsupportedLanguageFeature,
    /// Input size, policy count, entity count, AST node count, or nesting depth exceeded budget.
    BudgetExhausted,
    /// Policy evaluation produced one or more runtime diagnostics (fail-closed strengthening).
    DiagnosticError,
    /// One or more `forbid` policies matched the request.
    ForbidOverride,
    /// Acting principal tenant differs from target resource tenant.
    TenantMismatch,
    /// Zero `permit` policies matched the request.
    DefaultDeny,
}

impl AuthzDenyReason {
    /// Return the canonical snake_case wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Validation => "validation",
            Self::IncompleteEntityClosure => "incomplete_entity_closure",
            Self::IncompleteContext => "incomplete_context",
            Self::StaleSnapshot => "stale_snapshot",
            Self::UnsupportedLanguageFeature => "unsupported_language_feature",
            Self::BudgetExhausted => "budget_exhausted",
            Self::DiagnosticError => "diagnostic_error",
            Self::ForbidOverride => "forbid_override",
            Self::TenantMismatch => "tenant_mismatch",
            Self::DefaultDeny => "default_deny",
        }
    }

    /// Parse a canonical snake_case wire string into an [`AuthzDenyReason`].
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "validation" => Some(Self::Validation),
            "incomplete_entity_closure" => Some(Self::IncompleteEntityClosure),
            "incomplete_context" => Some(Self::IncompleteContext),
            "stale_snapshot" => Some(Self::StaleSnapshot),
            "unsupported_language_feature" => Some(Self::UnsupportedLanguageFeature),
            "budget_exhausted" => Some(Self::BudgetExhausted),
            "diagnostic_error" => Some(Self::DiagnosticError),
            "forbid_override" => Some(Self::ForbidOverride),
            "tenant_mismatch" => Some(Self::TenantMismatch),
            "default_deny" => Some(Self::DefaultDeny),
            _ => None,
        }
    }

    /// Return whether this denial reason represents a pre-evaluation admissibility failure.
    #[must_use]
    pub const fn is_admissibility_failure(self) -> bool {
        matches!(
            self,
            Self::Validation
                | Self::IncompleteEntityClosure
                | Self::IncompleteContext
                | Self::StaleSnapshot
                | Self::UnsupportedLanguageFeature
                | Self::BudgetExhausted
        )
    }
}

/// Five-term boolean authorization decision vector consumed by the kernel gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AuthzFiveTermVector {
    /// True iff zero evaluation diagnostics occurred.
    pub diagnostics_empty: bool,
    /// True iff at least one `permit` policy matched.
    pub permit_matched: bool,
    /// True iff zero `forbid` policies matched.
    pub forbid_absent: bool,
    /// True iff principal tenant equals resource tenant.
    pub tenant_equal: bool,
    /// True iff all ordered pre-evaluation admissibility gates succeeded.
    pub input_admissible: bool,
}

impl AuthzFiveTermVector {
    /// Return `true` if and only if all five boolean terms hold simultaneously.
    #[must_use]
    pub const fn is_allow(self) -> bool {
        self.diagnostics_empty
            && self.permit_matched
            && self.forbid_absent
            && self.tenant_equal
            && self.input_admissible
    }

    /// Encode the five-term vector into a canonical [`JsonValue::Object`].
    #[must_use]
    pub fn to_json_value(self) -> JsonValue {
        let mut obj = BTreeMap::new();
        obj.insert(
            String::from("diagnostics_empty"),
            JsonValue::Bool(self.diagnostics_empty),
        );
        obj.insert(
            String::from("forbid_absent"),
            JsonValue::Bool(self.forbid_absent),
        );
        obj.insert(
            String::from("input_admissible"),
            JsonValue::Bool(self.input_admissible),
        );
        obj.insert(
            String::from("permit_matched"),
            JsonValue::Bool(self.permit_matched),
        );
        obj.insert(
            String::from("tenant_equal"),
            JsonValue::Bool(self.tenant_equal),
        );
        JsonValue::Object(obj)
    }
}

/// Validation failure returned by [`AuthzDecisionRecord::validate_invariants`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AuthzRecordError {
    /// `decision` disagrees with the five-term boolean vector.
    DecisionVectorMismatch,
    /// `deny_reason` is `Some` on `Allow`, `None` on `Deny`, or inconsistent with admissibility.
    DenyReasonMismatch,
    /// `vector.tenant_equal` disagrees with `principal_tenant` / `resource_tenant`, a tenant is
    /// the nil sentinel, or an admissible record is missing a tenant identifier.
    TenantEqualityMismatch,
    /// `vector.diagnostics_empty` disagrees with `diagnostic_policy_ids.is_empty()`.
    DiagnosticsMismatch,
    /// `evaluator_revision` is empty or contains non-printable ASCII characters.
    InvalidEvaluatorRevision,
    /// `input_digest` and `input_digest_profile` are inconsistent, missing on an
    /// `Allow`/admissible record, or carry an unrecognized digest profile identifier.
    InvalidInputDigest,
    /// `determining_policy_ids` is inconsistent with the five-term vector or overlaps
    /// `diagnostic_policy_ids`.
    DeterminingPoliciesMismatch,
}

impl fmt::Display for AuthzRecordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DecisionVectorMismatch => {
                f.write_str("authorization decision disagrees with five-term boolean vector")
            }
            Self::DenyReasonMismatch => {
                f.write_str("authorization deny_reason is inconsistent with decision/admissibility")
            }
            Self::TenantEqualityMismatch => {
                f.write_str("authorization vector.tenant_equal disagrees with tenant identifiers")
            }
            Self::DiagnosticsMismatch => {
                f.write_str("authorization vector.diagnostics_empty disagrees with diagnostics set")
            }
            Self::InvalidEvaluatorRevision => {
                f.write_str("authorization evaluator_revision must be non-empty printable ASCII")
            }
            Self::InvalidInputDigest => f.write_str(
                "authorization input_digest and input_digest_profile are missing or inconsistent",
            ),
            Self::DeterminingPoliciesMismatch => f.write_str(
                "authorization determining_policy_ids is inconsistent with decision vector or diagnostics",
            ),
        }
    }
}

impl core::error::Error for AuthzRecordError {}

/// Canonical, deterministic authorization decision record emitted by `munio-authz`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthzDecisionRecord {
    /// Final authorization decision.
    pub decision: AuthzDecision,
    /// Typed denial reason (`None` iff `decision == AuthzDecision::Allow`).
    pub deny_reason: Option<AuthzDenyReason>,
    /// Five-term boolean vector evaluated by the kernel gate.
    pub vector: AuthzFiveTermVector,
    /// Acting principal tenant identifier (`None` when an inadmissible request lacked a unique
    /// valid principal entity record).
    pub principal_tenant: Option<TenantId>,
    /// Target resource tenant identifier (`None` when an inadmissible request lacked a unique
    /// valid resource entity record).
    pub resource_tenant: Option<TenantId>,
    /// Sorted set of policy IDs determining the decision (matching forbids if non-empty,
    /// otherwise matching permits).
    pub determining_policy_ids: BTreeSet<String>,
    /// Sorted set of policy IDs that encountered evaluation diagnostics.
    pub diagnostic_policy_ids: BTreeSet<String>,
    /// Domain-separated SHA-256 digest of the canonical MCJ-1 authorization input snapshot, or
    /// `None` when an inadmissible input could not be canonically hashed within hard bounds.
    pub input_digest: Option<Sha256Digest>,
    /// Canonical domain-separation profile identifier for [`Self::input_digest`]
    /// (`Some(AUTHZ_INPUT_DIGEST_PROFILE)` iff [`Self::input_digest`] is `Some`).
    pub input_digest_profile: Option<String>,
    /// Immutable identifier and version of the policy evaluator that produced this record.
    pub evaluator_revision: String,
}

impl AuthzDecisionRecord {
    /// Verify internal consistency invariants on this decision record.
    ///
    /// # Errors
    ///
    /// Returns [`AuthzRecordError`] if any invariant between `decision`, `deny_reason`,
    /// `vector`, tenants, diagnostics, determining policies, input digest metadata, or
    /// `evaluator_revision` is violated.
    pub fn validate_invariants(&self) -> Result<(), AuthzRecordError> {
        if self.evaluator_revision.is_empty()
            || !self
                .evaluator_revision
                .bytes()
                .all(|b| (0x21..=0x7E).contains(&b))
        {
            return Err(AuthzRecordError::InvalidEvaluatorRevision);
        }
        match (&self.input_digest, &self.input_digest_profile) {
            (Some(_), Some(profile)) => {
                if profile != AUTHZ_INPUT_DIGEST_PROFILE {
                    return Err(AuthzRecordError::InvalidInputDigest);
                }
            }
            (None, None) => {
                if self.decision == AuthzDecision::Allow || self.vector.input_admissible {
                    return Err(AuthzRecordError::InvalidInputDigest);
                }
            }
            _ => return Err(AuthzRecordError::InvalidInputDigest),
        }
        if self.principal_tenant.as_ref().is_some_and(TenantId::is_nil)
            || self.resource_tenant.as_ref().is_some_and(TenantId::is_nil)
        {
            return Err(AuthzRecordError::TenantEqualityMismatch);
        }
        if self.vector.input_admissible
            && (self.principal_tenant.is_none() || self.resource_tenant.is_none())
        {
            return Err(AuthzRecordError::TenantEqualityMismatch);
        }
        let tenants_eq = matches!(
            (&self.principal_tenant, &self.resource_tenant),
            (Some(p), Some(r)) if p == r
        );
        if self.vector.tenant_equal != tenants_eq {
            return Err(AuthzRecordError::TenantEqualityMismatch);
        }
        if self.vector.diagnostics_empty != self.diagnostic_policy_ids.is_empty() {
            return Err(AuthzRecordError::DiagnosticsMismatch);
        }
        if !self.vector.input_admissible {
            if !self.determining_policy_ids.is_empty()
                || self.vector.permit_matched
                || !self.vector.forbid_absent
                || !self.vector.diagnostics_empty
            {
                return Err(AuthzRecordError::DeterminingPoliciesMismatch);
            }
        } else {
            let expects_determining = self.vector.permit_matched || !self.vector.forbid_absent;
            if self.determining_policy_ids.is_empty() == expects_determining
                || !self
                    .determining_policy_ids
                    .is_disjoint(&self.diagnostic_policy_ids)
            {
                return Err(AuthzRecordError::DeterminingPoliciesMismatch);
            }
        }
        let expected_decision = if self.vector.is_allow() {
            AuthzDecision::Allow
        } else {
            AuthzDecision::Deny
        };
        if self.decision != expected_decision {
            return Err(AuthzRecordError::DecisionVectorMismatch);
        }
        match (self.decision, self.deny_reason) {
            (AuthzDecision::Allow, None) => Ok(()),
            (AuthzDecision::Deny, Some(reason)) => {
                if !self.vector.input_admissible {
                    if !reason.is_admissibility_failure() {
                        return Err(AuthzRecordError::DenyReasonMismatch);
                    }
                    return Ok(());
                }
                let expected_reason = if !self.vector.diagnostics_empty {
                    AuthzDenyReason::DiagnosticError
                } else if !self.vector.forbid_absent {
                    AuthzDenyReason::ForbidOverride
                } else if !self.vector.tenant_equal {
                    AuthzDenyReason::TenantMismatch
                } else {
                    AuthzDenyReason::DefaultDeny
                };
                if reason != expected_reason {
                    return Err(AuthzRecordError::DenyReasonMismatch);
                }
                Ok(())
            }
            _ => Err(AuthzRecordError::DenyReasonMismatch),
        }
    }

    /// Encode this record into a deterministic [`JsonValue::Object`].
    #[must_use]
    pub fn to_json_value(&self) -> JsonValue {
        let mut obj = BTreeMap::new();
        obj.insert(
            String::from("decision"),
            JsonValue::String(String::from(self.decision.as_str())),
        );
        obj.insert(
            String::from("deny_reason"),
            match self.deny_reason {
                Some(reason) => JsonValue::String(String::from(reason.as_str())),
                None => JsonValue::Null,
            },
        );
        obj.insert(
            String::from("determining_policy_ids"),
            JsonValue::Array(
                self.determining_policy_ids
                    .iter()
                    .cloned()
                    .map(JsonValue::String)
                    .collect::<Vec<_>>(),
            ),
        );
        obj.insert(
            String::from("diagnostic_policy_ids"),
            JsonValue::Array(
                self.diagnostic_policy_ids
                    .iter()
                    .cloned()
                    .map(JsonValue::String)
                    .collect::<Vec<_>>(),
            ),
        );
        obj.insert(
            String::from("evaluator_revision"),
            JsonValue::String(self.evaluator_revision.clone()),
        );
        obj.insert(
            String::from("input_digest"),
            match self.input_digest {
                Some(digest) => JsonValue::String(digest.to_hex()),
                None => JsonValue::Null,
            },
        );
        obj.insert(
            String::from("input_digest_profile"),
            match &self.input_digest_profile {
                Some(profile) => JsonValue::String(profile.clone()),
                None => JsonValue::Null,
            },
        );
        obj.insert(
            String::from("principal_tenant"),
            match &self.principal_tenant {
                Some(tenant) => JsonValue::String(tenant.as_str().to_string()),
                None => JsonValue::Null,
            },
        );
        obj.insert(
            String::from("resource_tenant"),
            match &self.resource_tenant {
                Some(tenant) => JsonValue::String(tenant.as_str().to_string()),
                None => JsonValue::Null,
            },
        );
        obj.insert(String::from("vector"), self.vector.to_json_value());
        JsonValue::Object(obj)
    }

    /// Serialize this record to canonical MCJ-1 UTF-8 JSON bytes.
    ///
    /// # Errors
    ///
    /// Returns [`Mcj1Error`] if canonicalization violates MCJ-1 bounds.
    pub fn to_canonical_json(&self) -> Result<String, Mcj1Error> {
        self.to_json_value().to_canonical_string()
    }
}

#[cfg(test)]
mod tests {
    use alloc::boxed::Box;

    use super::*;
    use crate::ids::TenantIdError;

    fn sample_tenant(suffix: &str) -> Result<TenantId, TenantIdError> {
        let mut raw = String::from("0193a8b2-7c4d-7e01-8a9b-0123456789");
        raw.push_str(suffix);
        TenantId::parse(&raw)
    }

    #[test]
    fn decision_and_deny_reason_round_trip_wire_strings() {
        for d in [AuthzDecision::Allow, AuthzDecision::Deny] {
            assert_eq!(AuthzDecision::parse(d.as_str()), Some(d));
        }
        assert_eq!(AuthzDecision::parse("ALLOW"), None);
        assert_eq!(AuthzDecision::parse(""), None);

        let admissibility = [
            AuthzDenyReason::Validation,
            AuthzDenyReason::IncompleteEntityClosure,
            AuthzDenyReason::IncompleteContext,
            AuthzDenyReason::StaleSnapshot,
            AuthzDenyReason::UnsupportedLanguageFeature,
            AuthzDenyReason::BudgetExhausted,
        ];
        for r in admissibility {
            assert_eq!(AuthzDenyReason::parse(r.as_str()), Some(r));
            assert!(r.is_admissibility_failure());
        }

        let post_eval = [
            AuthzDenyReason::DiagnosticError,
            AuthzDenyReason::ForbidOverride,
            AuthzDenyReason::TenantMismatch,
            AuthzDenyReason::DefaultDeny,
        ];
        for r in post_eval {
            assert_eq!(AuthzDenyReason::parse(r.as_str()), Some(r));
            assert!(!r.is_admissibility_failure());
        }
        assert_eq!(AuthzDenyReason::parse("unknown"), None);
    }

    #[test]
    fn five_term_vector_allows_only_when_all_five_terms_true() {
        for diag in [false, true] {
            for perm in [false, true] {
                for forb in [false, true] {
                    for ten in [false, true] {
                        for adm in [false, true] {
                            let vec = AuthzFiveTermVector {
                                diagnostics_empty: diag,
                                permit_matched: perm,
                                forbid_absent: forb,
                                tenant_equal: ten,
                                input_admissible: adm,
                            };
                            assert_eq!(vec.is_allow(), diag && perm && forb && ten && adm);
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn record_invariants_and_canonical_json_encoding() -> Result<(), Box<dyn core::error::Error>> {
        let t1 = sample_tenant("ab")?;
        let t2 = sample_tenant("ac")?;
        let digest = Sha256Digest::from_bytes([0x11; 32]);

        let mut allow_rec = AuthzDecisionRecord {
            decision: AuthzDecision::Allow,
            deny_reason: None,
            vector: AuthzFiveTermVector {
                diagnostics_empty: true,
                permit_matched: true,
                forbid_absent: true,
                tenant_equal: true,
                input_admissible: true,
            },
            principal_tenant: Some(t1.clone()),
            resource_tenant: Some(t1.clone()),
            determining_policy_ids: BTreeSet::from([String::from("p1")]),
            diagnostic_policy_ids: BTreeSet::new(),
            input_digest: Some(digest),
            input_digest_profile: Some(String::from(AUTHZ_INPUT_DIGEST_PROFILE)),
            evaluator_revision: String::from("munio-authz-subset@0.1.0"),
        };
        assert_eq!(allow_rec.validate_invariants(), Ok(()));
        let canonical = allow_rec.to_canonical_json()?;
        assert!(canonical.contains(r#""decision":"allow""#));
        assert!(canonical.contains(r#""deny_reason":null"#));
        assert!(canonical.contains(r#""determining_policy_ids":["p1"]"#));
        assert!(canonical.contains(r#""evaluator_revision":"munio-authz-subset@0.1.0""#));
        assert!(canonical.contains(AUTHZ_INPUT_DIGEST_PROFILE));
        assert_eq!(allow_rec.to_canonical_json()?, canonical);

        // Input digest and profile invariants.
        let mut bad_digest_none = allow_rec.clone();
        bad_digest_none.input_digest = None;
        bad_digest_none.input_digest_profile = None;
        assert_eq!(
            bad_digest_none.validate_invariants(),
            Err(AuthzRecordError::InvalidInputDigest)
        );
        assert!(!AuthzRecordError::InvalidInputDigest.to_string().is_empty());

        let mut bad_digest_half_a = allow_rec.clone();
        bad_digest_half_a.input_digest_profile = None;
        assert_eq!(
            bad_digest_half_a.validate_invariants(),
            Err(AuthzRecordError::InvalidInputDigest)
        );
        let mut bad_digest_half_b = allow_rec.clone();
        bad_digest_half_b.input_digest = None;
        assert_eq!(
            bad_digest_half_b.validate_invariants(),
            Err(AuthzRecordError::InvalidInputDigest)
        );
        let mut bad_digest_profile = allow_rec.clone();
        bad_digest_profile.input_digest_profile = Some(String::from("munio:wrong:profile:v1"));
        assert_eq!(
            bad_digest_profile.validate_invariants(),
            Err(AuthzRecordError::InvalidInputDigest)
        );

        // Determining policy invariants on Allow (cannot be empty, cannot overlap diagnostics).
        let mut bad_det_empty = allow_rec.clone();
        bad_det_empty.determining_policy_ids.clear();
        assert_eq!(
            bad_det_empty.validate_invariants(),
            Err(AuthzRecordError::DeterminingPoliciesMismatch)
        );
        assert!(
            !AuthzRecordError::DeterminingPoliciesMismatch
                .to_string()
                .is_empty()
        );

        let mut bad_det_overlap = allow_rec.clone();
        bad_det_overlap.decision = AuthzDecision::Deny;
        bad_det_overlap.deny_reason = Some(AuthzDenyReason::DiagnosticError);
        bad_det_overlap.vector.diagnostics_empty = false;
        bad_det_overlap
            .diagnostic_policy_ids
            .insert(String::from("p1"));
        assert_eq!(
            bad_det_overlap.validate_invariants(),
            Err(AuthzRecordError::DeterminingPoliciesMismatch)
        );

        // Bad evaluator revision (empty, space, DEL, non-ASCII).
        for bad_rev in ["", "bad rev", "bad\x7frev", "bad\u{00E9}"] {
            let mut bad = allow_rec.clone();
            bad.evaluator_revision = String::from(bad_rev);
            assert_eq!(
                bad.validate_invariants(),
                Err(AuthzRecordError::InvalidEvaluatorRevision)
            );
            assert!(
                !AuthzRecordError::InvalidEvaluatorRevision
                    .to_string()
                    .is_empty()
            );
        }

        // Tenant equality mismatch (different tenants, nil sentinel, or missing tenant on admissible record).
        let mut bad_tenant = allow_rec.clone();
        bad_tenant.resource_tenant = Some(t2.clone());
        assert_eq!(
            bad_tenant.validate_invariants(),
            Err(AuthzRecordError::TenantEqualityMismatch)
        );
        let mut bad_nil_principal = allow_rec.clone();
        bad_nil_principal.principal_tenant = Some(TenantId::nil());
        bad_nil_principal.resource_tenant = Some(TenantId::nil());
        assert_eq!(
            bad_nil_principal.validate_invariants(),
            Err(AuthzRecordError::TenantEqualityMismatch)
        );
        let mut bad_nil_resource = allow_rec.clone();
        bad_nil_resource.resource_tenant = Some(TenantId::nil());
        bad_nil_resource.vector.tenant_equal = false;
        assert_eq!(
            bad_nil_resource.validate_invariants(),
            Err(AuthzRecordError::TenantEqualityMismatch)
        );
        let mut bad_missing_admissible = allow_rec.clone();
        bad_missing_admissible.principal_tenant = None;
        bad_missing_admissible.resource_tenant = None;
        bad_missing_admissible.vector.tenant_equal = false;
        bad_missing_admissible.decision = AuthzDecision::Deny;
        bad_missing_admissible.deny_reason = Some(AuthzDenyReason::TenantMismatch);
        assert_eq!(
            bad_missing_admissible.validate_invariants(),
            Err(AuthzRecordError::TenantEqualityMismatch)
        );
        assert!(
            !AuthzRecordError::TenantEqualityMismatch
                .to_string()
                .is_empty()
        );

        // Diagnostics mismatch.
        let mut bad_diag = allow_rec.clone();
        bad_diag.diagnostic_policy_ids.insert(String::from("p2"));
        assert_eq!(
            bad_diag.validate_invariants(),
            Err(AuthzRecordError::DiagnosticsMismatch)
        );
        assert!(!AuthzRecordError::DiagnosticsMismatch.to_string().is_empty());

        // Decision disagrees with vector.
        let mut bad_dec = allow_rec.clone();
        bad_dec.decision = AuthzDecision::Deny;
        bad_dec.deny_reason = Some(AuthzDenyReason::DefaultDeny);
        assert_eq!(
            bad_dec.validate_invariants(),
            Err(AuthzRecordError::DecisionVectorMismatch)
        );
        assert!(
            !AuthzRecordError::DecisionVectorMismatch
                .to_string()
                .is_empty()
        );

        // Allow with Some(deny_reason).
        allow_rec.deny_reason = Some(AuthzDenyReason::DefaultDeny);
        assert_eq!(
            allow_rec.validate_invariants(),
            Err(AuthzRecordError::DenyReasonMismatch)
        );
        assert!(!AuthzRecordError::DenyReasonMismatch.to_string().is_empty());

        // Deny with None deny_reason.
        let mut deny_rec = AuthzDecisionRecord {
            decision: AuthzDecision::Deny,
            deny_reason: None,
            vector: AuthzFiveTermVector {
                diagnostics_empty: true,
                permit_matched: false,
                forbid_absent: true,
                tenant_equal: true,
                input_admissible: true,
            },
            principal_tenant: Some(t1.clone()),
            resource_tenant: Some(t1.clone()),
            determining_policy_ids: BTreeSet::new(),
            diagnostic_policy_ids: BTreeSet::new(),
            input_digest: Some(digest),
            input_digest_profile: Some(String::from(AUTHZ_INPUT_DIGEST_PROFILE)),
            evaluator_revision: String::from("munio-authz-subset@0.1.0"),
        };
        assert_eq!(
            deny_rec.validate_invariants(),
            Err(AuthzRecordError::DenyReasonMismatch)
        );

        // Admissible deny with None input_digest -> InvalidInputDigest.
        let mut adm_no_digest = deny_rec.clone();
        adm_no_digest.deny_reason = Some(AuthzDenyReason::DefaultDeny);
        adm_no_digest.input_digest = None;
        adm_no_digest.input_digest_profile = None;
        assert_eq!(
            adm_no_digest.validate_invariants(),
            Err(AuthzRecordError::InvalidInputDigest)
        );

        // DefaultDeny with non-empty determining_policy_ids -> DeterminingPoliciesMismatch.
        let mut default_with_det = deny_rec.clone();
        default_with_det.deny_reason = Some(AuthzDenyReason::DefaultDeny);
        default_with_det
            .determining_policy_ids
            .insert(String::from("p1"));
        assert_eq!(
            default_with_det.validate_invariants(),
            Err(AuthzRecordError::DeterminingPoliciesMismatch)
        );

        // Admissible deny with admissibility reason -> mismatch.
        deny_rec.deny_reason = Some(AuthzDenyReason::Validation);
        assert_eq!(
            deny_rec.validate_invariants(),
            Err(AuthzRecordError::DenyReasonMismatch)
        );

        // Admissible deny with post-eval reason matching priority -> ok; wrong post-eval reason -> mismatch.
        deny_rec.deny_reason = Some(AuthzDenyReason::ForbidOverride);
        assert_eq!(
            deny_rec.validate_invariants(),
            Err(AuthzRecordError::DenyReasonMismatch)
        );
        deny_rec.deny_reason = Some(AuthzDenyReason::DefaultDeny);
        assert_eq!(deny_rec.validate_invariants(), Ok(()));
        let deny_json = deny_rec.to_canonical_json()?;
        assert!(deny_json.contains(r#""deny_reason":"default_deny""#));

        // Diagnostic error takes precedence over forbid/tenant/default.
        let mut diag_deny = deny_rec.clone();
        diag_deny.vector.diagnostics_empty = false;
        diag_deny.diagnostic_policy_ids.insert(String::from("p1"));
        diag_deny.deny_reason = Some(AuthzDenyReason::ForbidOverride);
        assert_eq!(
            diag_deny.validate_invariants(),
            Err(AuthzRecordError::DenyReasonMismatch)
        );
        diag_deny.deny_reason = Some(AuthzDenyReason::DiagnosticError);
        assert_eq!(diag_deny.validate_invariants(), Ok(()));

        // Forbid override takes precedence over tenant mismatch and default deny.
        let mut forbid_deny = deny_rec.clone();
        forbid_deny.vector.forbid_absent = false;
        forbid_deny.vector.tenant_equal = false;
        forbid_deny.resource_tenant = Some(t2.clone());
        forbid_deny
            .determining_policy_ids
            .insert(String::from("f1"));
        forbid_deny.deny_reason = Some(AuthzDenyReason::TenantMismatch);
        assert_eq!(
            forbid_deny.validate_invariants(),
            Err(AuthzRecordError::DenyReasonMismatch)
        );
        forbid_deny.deny_reason = Some(AuthzDenyReason::ForbidOverride);
        assert_eq!(forbid_deny.validate_invariants(), Ok(()));

        // Tenant mismatch takes precedence over default deny.
        let mut tenant_deny = deny_rec.clone();
        tenant_deny.vector.tenant_equal = false;
        tenant_deny.resource_tenant = Some(t2);
        tenant_deny.deny_reason = Some(AuthzDenyReason::DefaultDeny);
        assert_eq!(
            tenant_deny.validate_invariants(),
            Err(AuthzRecordError::DenyReasonMismatch)
        );
        tenant_deny.deny_reason = Some(AuthzDenyReason::TenantMismatch);
        assert_eq!(tenant_deny.validate_invariants(), Ok(()));

        // Inadmissible deny with post-eval reason -> mismatch.
        deny_rec.vector.input_admissible = false;
        assert_eq!(
            deny_rec.validate_invariants(),
            Err(AuthzRecordError::DenyReasonMismatch)
        );

        // Inadmissible deny with admissibility reason -> ok (with or without input_digest).
        deny_rec.deny_reason = Some(AuthzDenyReason::StaleSnapshot);
        assert_eq!(deny_rec.validate_invariants(), Ok(()));

        let mut inad_no_digest = deny_rec.clone();
        inad_no_digest.input_digest = None;
        inad_no_digest.input_digest_profile = None;
        inad_no_digest.principal_tenant = None;
        inad_no_digest.resource_tenant = None;
        inad_no_digest.vector.tenant_equal = false;
        assert_eq!(inad_no_digest.validate_invariants(), Ok(()));
        let inad_json = inad_no_digest.to_canonical_json()?;
        assert!(inad_json.contains(r#""input_digest":null"#));
        assert!(inad_json.contains(r#""input_digest_profile":null"#));
        assert!(inad_json.contains(r#""principal_tenant":null"#));
        assert!(inad_json.contains(r#""resource_tenant":null"#));

        // Missing tenants on an inadmissible record must NEVER claim tenant_equal = true.
        let mut inad_none_equal = inad_no_digest;
        inad_none_equal.vector.tenant_equal = true;
        assert_eq!(
            inad_none_equal.validate_invariants(),
            Err(AuthzRecordError::TenantEqualityMismatch)
        );

        // Inadmissible deny must not carry determining policies or post-eval vector flags.
        let mut inad_det = deny_rec.clone();
        inad_det.determining_policy_ids.insert(String::from("p1"));
        assert_eq!(
            inad_det.validate_invariants(),
            Err(AuthzRecordError::DeterminingPoliciesMismatch)
        );
        let mut inad_perm = deny_rec.clone();
        inad_perm.vector.permit_matched = true;
        assert_eq!(
            inad_perm.validate_invariants(),
            Err(AuthzRecordError::DeterminingPoliciesMismatch)
        );
        let mut inad_forb = deny_rec.clone();
        inad_forb.vector.forbid_absent = false;
        assert_eq!(
            inad_forb.validate_invariants(),
            Err(AuthzRecordError::DeterminingPoliciesMismatch)
        );
        let mut inad_diag = deny_rec;
        inad_diag.vector.diagnostics_empty = false;
        inad_diag.diagnostic_policy_ids.insert(String::from("p1"));
        assert_eq!(
            inad_diag.validate_invariants(),
            Err(AuthzRecordError::DeterminingPoliciesMismatch)
        );

        // Admissible record with only one missing tenant must fail closed even when
        // `vector.tenant_equal` is already `false`.
        let mut missing_resource_tenant = tenant_deny.clone();
        missing_resource_tenant.resource_tenant = None;
        assert_eq!(
            missing_resource_tenant.validate_invariants(),
            Err(AuthzRecordError::TenantEqualityMismatch)
        );

        let mut missing_principal_tenant = tenant_deny;
        missing_principal_tenant.principal_tenant = None;
        assert_eq!(
            missing_principal_tenant.validate_invariants(),
            Err(AuthzRecordError::TenantEqualityMismatch)
        );
        Ok(())
    }
}
