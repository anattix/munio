//! Digest value types and domain-separation constants (no hash implementation).

use alloc::string::String;
use core::fmt;

/// Canonical profile identifier for MCJ-1 plan SHA-512 digests (domain tag without trailing NUL).
pub const PLAN_CANONICAL_DIGEST_PROFILE: &str = "munio:plan:mcj1:sha512:v1";

/// Domain-separation prefix for canonical MCJ-1 plan SHA-512 digests.
pub const DOMAIN_PLAN_CANONICAL_SHA512: &[u8] = b"munio:plan:mcj1:sha512:v1\0";

/// Canonical profile identifier for content-addressed storage SHA-256 object digests
/// (domain tag without trailing NUL).
pub const CAS_OBJECT_DIGEST_PROFILE: &str = "munio:cas:object:sha256:v1";

/// Domain-separation prefix for content-addressed storage SHA-256 object digests.
pub const DOMAIN_CAS_OBJECT_SHA256: &[u8] = b"munio:cas:object:sha256:v1\0";

/// Canonical profile identifier for outer cryptographic signing payloads of Evidence 0.2 records
/// (domain tag without trailing NUL).
pub const EVIDENCE_OUTER_SIGNING_V1_PROFILE: &str = "munio:evidence:mcj1:outer:v1";

/// Domain-separation prefix for outer cryptographic signing payloads of Evidence 0.2 records.
///
/// The v0.2 outer signing payload is `DOMAIN_EVIDENCE_OUTER_SIGNING_V1` concatenated with the
/// canonical MCJ-1 JSON of the record where `"signature"` is replaced by
/// `{"algorithm": <signature.algorithm>, "signer": <signature.signer>}`, binding both signer
/// identity and declared algorithm under the signature while excluding `digest` and `value`.
pub const DOMAIN_EVIDENCE_OUTER_SIGNING_V1: &[u8] = b"munio:evidence:mcj1:outer:v1\0";

/// Canonical profile identifier for local receipt-journal rotation-WAL active payload SHA-256
/// digests (domain tag without trailing NUL).
pub const ROTATION_WAL_ACTIVE_DIGEST_PROFILE: &str = "munio:store:rotation-wal-active:sha256:v1";

/// Domain-separation prefix for local receipt-journal rotation-WAL active payload SHA-256 digests.
pub const DOMAIN_ROTATION_WAL_ACTIVE_SHA256: &[u8] = b"munio:store:rotation-wal-active:sha256:v1\0";

/// Canonical profile identifier for local receipt-journal rotation-WAL previous sealed-index
/// SHA-256 digests (domain tag without trailing NUL).
pub const ROTATION_WAL_SEALED_PREV_DIGEST_PROFILE: &str =
    "munio:store:rotation-wal-sealed-prev:sha256:v1";

/// Domain-separation prefix for local receipt-journal rotation-WAL previous sealed-index SHA-256
/// digests.
pub const DOMAIN_ROTATION_WAL_SEALED_PREV_SHA256: &[u8] =
    b"munio:store:rotation-wal-sealed-prev:sha256:v1\0";

/// Canonical profile identifier for local receipt-journal rotation-WAL next sealed-index SHA-256
/// digests (domain tag without trailing NUL).
pub const ROTATION_WAL_SEALED_NEXT_DIGEST_PROFILE: &str =
    "munio:store:rotation-wal-sealed-next:sha256:v1";

/// Domain-separation prefix for local receipt-journal rotation-WAL next sealed-index SHA-256
/// digests.
pub const DOMAIN_ROTATION_WAL_SEALED_NEXT_SHA256: &[u8] =
    b"munio:store:rotation-wal-sealed-next:sha256:v1\0";

/// Canonical profile identifier for local store cached journal whole-prefix SHA-256 fingerprints
/// (domain tag without trailing NUL).
pub const JOURNAL_PREFIX_FINGERPRINT_DIGEST_PROFILE: &str =
    "munio:store:journal-prefix-fingerprint:sha256:v1";

/// Domain-separation prefix for local store cached journal whole-prefix SHA-256 fingerprints.
pub const DOMAIN_JOURNAL_PREFIX_FINGERPRINT_SHA256: &[u8] =
    b"munio:store:journal-prefix-fingerprint:sha256:v1\0";

/// Canonical profile identifier for local store cached journal rolling-chunk SHA-256 fingerprints
/// (domain tag without trailing NUL).
pub const JOURNAL_CHUNK_FINGERPRINT_DIGEST_PROFILE: &str =
    "munio:store:journal-chunk-fingerprint:sha256:v1";

/// Domain-separation prefix for local store cached journal rolling-chunk SHA-256 fingerprints.
pub const DOMAIN_JOURNAL_CHUNK_FINGERPRINT_SHA256: &[u8] =
    b"munio:store:journal-chunk-fingerprint:sha256:v1\0";

/// Canonical profile identifier for canonical MCJ-1 authorization input SHA-256 digests
/// (domain tag without trailing NUL).
pub const AUTHZ_INPUT_DIGEST_PROFILE: &str = "munio:authz:input:mcj1:sha256:v1";

/// Domain-separation prefix for canonical MCJ-1 authorization input SHA-256 digests.
pub const DOMAIN_AUTHZ_INPUT_SHA256: &[u8] = b"munio:authz:input:mcj1:sha256:v1\0";

/// Canonical profile identifier for canonical MCJ-1 authorization policy-set snapshot SHA-256
/// digests (domain tag without trailing NUL).
pub const AUTHZ_POLICY_SNAPSHOT_DIGEST_PROFILE: &str = "munio:authz:policy-snapshot:mcj1:sha256:v1";

/// Domain-separation prefix for canonical MCJ-1 authorization policy-set snapshot SHA-256 digests.
pub const DOMAIN_AUTHZ_POLICY_SNAPSHOT_SHA256: &[u8] =
    b"munio:authz:policy-snapshot:mcj1:sha256:v1\0";

/// Canonical profile identifier for canonical MCJ-1 authorization schema snapshot SHA-256 digests
/// (domain tag without trailing NUL).
pub const AUTHZ_SCHEMA_SNAPSHOT_DIGEST_PROFILE: &str = "munio:authz:schema-snapshot:mcj1:sha256:v1";

/// Domain-separation prefix for canonical MCJ-1 authorization schema snapshot SHA-256 digests.
pub const DOMAIN_AUTHZ_SCHEMA_SNAPSHOT_SHA256: &[u8] =
    b"munio:authz:schema-snapshot:mcj1:sha256:v1\0";

/// Canonical profile identifier for canonical MCJ-1 authorization entity-store snapshot SHA-256
/// digests (domain tag without trailing NUL).
pub const AUTHZ_ENTITIES_SNAPSHOT_DIGEST_PROFILE: &str =
    "munio:authz:entities-snapshot:mcj1:sha256:v1";

/// Domain-separation prefix for canonical MCJ-1 authorization entity-store snapshot SHA-256
/// digests.
pub const DOMAIN_AUTHZ_ENTITIES_SNAPSHOT_SHA256: &[u8] =
    b"munio:authz:entities-snapshot:mcj1:sha256:v1\0";

/// Canonical profile identifier for canonical MCJ-1 policy revision content SHA-256 digests
/// (domain tag without trailing NUL).
pub const POLICY_REVISION_CONTENT_DIGEST_PROFILE: &str =
    "munio:policy:revision-content:mcj1:sha256:v1";

/// Domain-separation prefix for canonical MCJ-1 policy revision content SHA-256 digests.
pub const DOMAIN_POLICY_REVISION_CONTENT_SHA256: &[u8] =
    b"munio:policy:revision-content:mcj1:sha256:v1\0";

/// Canonical profile identifier for canonical MCJ-1 policy effective-value SHA-256 digests
/// (domain tag without trailing NUL).
pub const POLICY_EFFECTIVE_VALUE_DIGEST_PROFILE: &str =
    "munio:policy:effective-value:mcj1:sha256:v1";

/// Domain-separation prefix for canonical MCJ-1 policy effective-value SHA-256 digests.
pub const DOMAIN_POLICY_EFFECTIVE_VALUE_SHA256: &[u8] =
    b"munio:policy:effective-value:mcj1:sha256:v1\0";

/// Canonical profile identifier for canonical MCJ-1 policy ownership-ledger payload SHA-256
/// digests (domain tag without trailing NUL).
pub const POLICY_OWNERSHIP_LEDGER_DIGEST_PROFILE: &str =
    "munio:policy:ownership-ledger:mcj1:sha256:v1";

/// Domain-separation prefix for canonical MCJ-1 policy ownership-ledger payload SHA-256 digests.
pub const DOMAIN_POLICY_OWNERSHIP_LEDGER_SHA256: &[u8] =
    b"munio:policy:ownership-ledger:mcj1:sha256:v1\0";

/// Canonical profile identifier for canonical MCJ-1 policy deletion-receipt proof SHA-256 digests
/// (domain tag without trailing NUL).
pub const POLICY_DELETION_RECEIPT_DIGEST_PROFILE: &str =
    "munio:policy:deletion-receipt:mcj1:sha256:v1";

/// Domain-separation prefix for canonical MCJ-1 policy deletion-receipt proof SHA-256 digests.
pub const DOMAIN_POLICY_DELETION_RECEIPT_SHA256: &[u8] =
    b"munio:policy:deletion-receipt:mcj1:sha256:v1\0";

/// Canonical profile identifier for canonical MCJ-1 OSCAL compliance assessment-results export
/// SHA-256 digests (domain tag without trailing NUL).
pub const POLICY_COMPLIANCE_EXPORT_DIGEST_PROFILE: &str =
    "munio:policy:compliance-export:mcj1:sha256:v1";

/// Domain-separation prefix for canonical MCJ-1 OSCAL compliance assessment-results export SHA-256
/// digests.
pub const DOMAIN_POLICY_COMPLIANCE_EXPORT_SHA256: &[u8] =
    b"munio:policy:compliance-export:mcj1:sha256:v1\0";

/// Canonical profile identifier for deterministic OSCAL UUID derivation SHA-256 digests
/// (domain tag without trailing NUL).
pub const POLICY_OSCAL_UUID_DIGEST_PROFILE: &str = "munio:policy:oscal-uuid:sha256:v1";

/// Domain-separation prefix for deterministic OSCAL UUID derivation SHA-256 digests.
pub const DOMAIN_POLICY_OSCAL_UUID_SHA256: &[u8] = b"munio:policy:oscal-uuid:sha256:v1\0";

/// Canonical profile identifier for canonical MCJ-1 policy auto-correct authorization SHA-256
/// digests (domain tag without trailing NUL).
pub const POLICY_AUTOCORRECT_AUTH_DIGEST_PROFILE: &str =
    "munio:policy:autocorrect-auth:mcj1:sha256:v1";

/// Domain-separation prefix for canonical MCJ-1 policy auto-correct authorization SHA-256 digests.
pub const DOMAIN_POLICY_AUTOCORRECT_AUTH_SHA256: &[u8] =
    b"munio:policy:autocorrect-auth:mcj1:sha256:v1\0";

/// Canonical profile identifier for canonical MCJ-1 complete-scope desired-state declaration
/// SHA-256 digests (domain tag without trailing NUL).
pub const POLICY_DESIRED_SCOPE_DIGEST_PROFILE: &str = "munio:policy:desired-scope:mcj1:sha256:v1";

/// Domain-separation prefix for canonical MCJ-1 complete-scope desired-state declaration SHA-256
/// digests.
pub const DOMAIN_POLICY_DESIRED_SCOPE_SHA256: &[u8] =
    b"munio:policy:desired-scope:mcj1:sha256:v1\0";

/// Canonical profile identifier for canonical MCJ-1 compliance pack distribution-rights record
/// SHA-256 digests (domain tag without trailing NUL).
pub const POLICY_DISTRIBUTION_RIGHTS_DIGEST_PROFILE: &str =
    "munio:policy:distribution-rights:mcj1:sha256:v1";

/// Domain-separation prefix for canonical MCJ-1 compliance pack distribution-rights record SHA-256
/// digests.
pub const DOMAIN_POLICY_DISTRIBUTION_RIGHTS_SHA256: &[u8] =
    b"munio:policy:distribution-rights:mcj1:sha256:v1\0";

/// Canonical profile identifier for canonical MCJ-1 compliance pack inspected control-manifest
/// SHA-256 digests (domain tag without trailing NUL).
pub const POLICY_COMPLIANCE_MANIFEST_DIGEST_PROFILE: &str =
    "munio:policy:compliance-manifest:mcj1:sha256:v1";

/// Domain-separation prefix for canonical MCJ-1 compliance pack inspected control-manifest SHA-256
/// digests.
pub const DOMAIN_POLICY_COMPLIANCE_MANIFEST_SHA256: &[u8] =
    b"munio:policy:compliance-manifest:mcj1:sha256:v1\0";

/// Canonical profile identifier for canonical MCJ-1 partial-order matrix SHA-256 digests (domain
/// tag without trailing NUL).
pub const POLICY_PARTIAL_ORDER_DIGEST_PROFILE: &str = "munio:policy:partial-order:mcj1:sha256:v1";

/// Domain-separation prefix for canonical MCJ-1 partial-order matrix SHA-256 digests.
pub const DOMAIN_POLICY_PARTIAL_ORDER_SHA256: &[u8] =
    b"munio:policy:partial-order:mcj1:sha256:v1\0";

/// Canonical profile identifier for canonical MCJ-1 OSCAL compliance assessment-plan export
/// SHA-256 digests (domain tag without trailing NUL).
pub const POLICY_COMPLIANCE_ASSESSMENT_PLAN_DIGEST_PROFILE: &str =
    "munio:policy:compliance-assessment-plan:mcj1:sha256:v1";

/// Domain-separation prefix for canonical MCJ-1 OSCAL compliance assessment-plan export SHA-256
/// digests.
pub const DOMAIN_POLICY_COMPLIANCE_ASSESSMENT_PLAN_SHA256: &[u8] =
    b"munio:policy:compliance-assessment-plan:mcj1:sha256:v1\0";

/// Canonical profile identifier for canonical MCJ-1 authenticated legal-hold snapshot SHA-256
/// digests (domain tag without trailing NUL).
pub const POLICY_LEGAL_HOLD_SNAPSHOT_DIGEST_PROFILE: &str =
    "munio:policy:legal-hold-snapshot:mcj1:sha256:v1";

/// Domain-separation prefix for canonical MCJ-1 authenticated legal-hold snapshot SHA-256 digests.
pub const DOMAIN_POLICY_LEGAL_HOLD_SNAPSHOT_SHA256: &[u8] =
    b"munio:policy:legal-hold-snapshot:mcj1:sha256:v1\0";

/// Canonical profile identifier for canonical MCJ-1 policy scope-tree SHA-256 digests (domain tag
/// without trailing NUL).
pub const POLICY_SCOPE_TREE_DIGEST_PROFILE: &str = "munio:policy:scope-tree:mcj1:sha256:v1";

/// Domain-separation prefix for canonical MCJ-1 policy scope-tree SHA-256 digests.
pub const DOMAIN_POLICY_SCOPE_TREE_SHA256: &[u8] = b"munio:policy:scope-tree:mcj1:sha256:v1\0";

/// Canonical profile identifier for canonical MCJ-1 authenticated retention-provenance snapshot
/// SHA-256 digests (domain tag without trailing NUL).
pub const POLICY_RETENTION_PROVENANCE_DIGEST_PROFILE: &str =
    "munio:policy:retention-provenance:mcj1:sha256:v1";

/// Domain-separation prefix for canonical MCJ-1 authenticated retention-provenance snapshot
/// SHA-256 digests.
pub const DOMAIN_POLICY_RETENTION_PROVENANCE_SHA256: &[u8] =
    b"munio:policy:retention-provenance:mcj1:sha256:v1\0";

/// Canonical profile identifier for canonical MCJ-1 compliance check Evidence `0.2` content
/// SHA-256 digests (domain tag without trailing NUL).
pub const POLICY_COMPLIANCE_CHECK_CONTENT_DIGEST_PROFILE: &str =
    "munio:policy:compliance-check-content:mcj1:sha256:v1";

/// Domain-separation prefix for canonical MCJ-1 compliance check Evidence `0.2` content SHA-256
/// digests.
pub const DOMAIN_POLICY_COMPLIANCE_CHECK_CONTENT_SHA256: &[u8] =
    b"munio:policy:compliance-check-content:mcj1:sha256:v1\0";

/// Canonical profile identifier for canonical MCJ-1 compliance export Evidence `0.2` content
/// SHA-256 digests (domain tag without trailing NUL).
pub const POLICY_COMPLIANCE_EXPORT_CONTENT_DIGEST_PROFILE: &str =
    "munio:policy:compliance-export-content:mcj1:sha256:v1";

/// Domain-separation prefix for canonical MCJ-1 compliance export Evidence `0.2` content SHA-256
/// digests.
pub const DOMAIN_POLICY_COMPLIANCE_EXPORT_CONTENT_SHA256: &[u8] =
    b"munio:policy:compliance-export-content:mcj1:sha256:v1\0";

/// Canonical profile identifier for canonical MCJ-1 policy assignment-set SHA-256 digests
/// (domain tag without trailing NUL).
pub const POLICY_ASSIGNMENT_SET_DIGEST_PROFILE: &str = "munio:policy:assignment-set:mcj1:sha256:v1";

/// Domain-separation prefix for canonical MCJ-1 policy assignment-set SHA-256 digests.
pub const DOMAIN_POLICY_ASSIGNMENT_SET_SHA256: &[u8] =
    b"munio:policy:assignment-set:mcj1:sha256:v1\0";

/// Canonical profile identifier for canonical MCJ-1 sealed prune-apply token SHA-256 digests
/// (domain tag without trailing NUL).
pub const POLICY_PRUNE_APPLY_TOKEN_DIGEST_PROFILE: &str =
    "munio:policy:prune-apply-token:mcj1:sha256:v1";

/// Domain-separation prefix for canonical MCJ-1 sealed prune-apply token SHA-256 digests.
pub const DOMAIN_POLICY_PRUNE_APPLY_TOKEN_SHA256: &[u8] =
    b"munio:policy:prune-apply-token:mcj1:sha256:v1\0";

/// Canonical profile identifier for patch catalog artifact-root SHA-256 commitments
/// (domain tag without trailing NUL).
pub const PATCH_CATALOG_ARTIFACTS_ROOT_DIGEST_PROFILE: &str =
    "munio:patch:catalog-artifacts-root:sha256:v1";

/// Domain-separation prefix for patch catalog artifact-root SHA-256 commitments.
pub const DOMAIN_PATCH_CATALOG_ARTIFACTS_ROOT_SHA256: &[u8] =
    b"munio:patch:catalog-artifacts-root:sha256:v1\0";

/// Canonical profile identifier for canonical MCJ-1 patch catalog artifact-entry SHA-256 digests
/// (domain tag without trailing NUL).
pub const PATCH_CATALOG_ARTIFACT_ENTRY_DIGEST_PROFILE: &str =
    "munio:patch:catalog-artifact-entry:mcj1:sha256:v1";

/// Domain-separation prefix for canonical MCJ-1 patch catalog artifact-entry SHA-256 digests.
pub const DOMAIN_PATCH_CATALOG_ARTIFACT_ENTRY_SHA256: &[u8] =
    b"munio:patch:catalog-artifact-entry:mcj1:sha256:v1\0";

/// Canonical profile identifier for canonical MCJ-1 patch catalog snapshot-content SHA-256 digests
/// (domain tag without trailing NUL).
pub const PATCH_CATALOG_SNAPSHOT_CONTENT_DIGEST_PROFILE: &str =
    "munio:patch:catalog-snapshot-content:mcj1:sha256:v1";

/// Domain-separation prefix for canonical MCJ-1 patch catalog snapshot-content SHA-256 digests.
pub const DOMAIN_PATCH_CATALOG_SNAPSHOT_CONTENT_SHA256: &[u8] =
    b"munio:patch:catalog-snapshot-content:mcj1:sha256:v1\0";

/// Canonical profile identifier for canonical MCJ-1 patch campaign cohort SHA-256 digests
/// (domain tag without trailing NUL).
pub const PATCH_COHORT_DIGEST_PROFILE: &str = "munio:patch:cohort:mcj1:sha256:v1";

/// Domain-separation prefix for canonical MCJ-1 patch campaign cohort SHA-256 digests.
pub const DOMAIN_PATCH_COHORT_SHA256: &[u8] = b"munio:patch:cohort:mcj1:sha256:v1\0";

/// Canonical profile identifier for canonical MCJ-1 pinned timezone-rules SHA-256 digests
/// (domain tag without trailing NUL).
pub const PATCH_PINNED_TIMEZONE_RULES_DIGEST_PROFILE: &str =
    "munio:patch:pinned-timezone-rules:mcj1:sha256:v1";

/// Domain-separation prefix for canonical MCJ-1 pinned timezone-rules SHA-256 digests.
pub const DOMAIN_PATCH_PINNED_TIMEZONE_RULES_SHA256: &[u8] =
    b"munio:patch:pinned-timezone-rules:mcj1:sha256:v1\0";

/// Canonical profile identifier for canonical MCJ-1 maintenance window-registry SHA-256 digests
/// (domain tag without trailing NUL).
pub const PATCH_WINDOW_REGISTRY_DIGEST_PROFILE: &str = "munio:patch:window-registry:mcj1:sha256:v1";

/// Domain-separation prefix for canonical MCJ-1 maintenance window-registry SHA-256 digests.
pub const DOMAIN_PATCH_WINDOW_REGISTRY_SHA256: &[u8] =
    b"munio:patch:window-registry:mcj1:sha256:v1\0";

/// Canonical profile identifier for canonical MCJ-1 patch campaign-structure SHA-256 digests
/// (domain tag without trailing NUL).
pub const PATCH_CAMPAIGN_STRUCTURE_DIGEST_PROFILE: &str =
    "munio:patch:campaign-structure:mcj1:sha256:v1";

/// Domain-separation prefix for canonical MCJ-1 patch campaign-structure SHA-256 digests.
pub const DOMAIN_PATCH_CAMPAIGN_STRUCTURE_SHA256: &[u8] =
    b"munio:patch:campaign-structure:mcj1:sha256:v1\0";

/// Canonical profile identifier for durable retired-campaign floor anchor state SHA-256 digests
/// (domain tag without trailing NUL).
pub const PATCH_FLOOR_ANCHOR_STATE_DIGEST_PROFILE: &str =
    "munio:patch:floor-anchor-state:sha256:v1";

/// Domain-separation prefix for durable retired-campaign floor anchor state SHA-256 digests.
pub const DOMAIN_PATCH_FLOOR_ANCHOR_STATE_SHA256: &[u8] =
    b"munio:patch:floor-anchor-state:sha256:v1\0";

/// Canonical profile identifier for durable retired-campaign floor anchor history-chain SHA-256
/// digests (domain tag without trailing NUL).
pub const PATCH_FLOOR_ANCHOR_HISTORY_DIGEST_PROFILE: &str =
    "munio:patch:floor-anchor-history:sha256:v1";

/// Domain-separation prefix for durable retired-campaign floor anchor history-chain SHA-256
/// digests.
pub const DOMAIN_PATCH_FLOOR_ANCHOR_HISTORY_SHA256: &[u8] =
    b"munio:patch:floor-anchor-history:sha256:v1\0";

/// Canonical profile identifier for durable revocation archive state SHA-256 digests
/// (domain tag without trailing NUL).
pub const PATCH_REVOCATION_ARCHIVE_STATE_DIGEST_PROFILE: &str =
    "munio:patch:revocation-archive-state:sha256:v1";

/// Domain-separation prefix for durable revocation archive state SHA-256 digests.
pub const DOMAIN_PATCH_REVOCATION_ARCHIVE_STATE_SHA256: &[u8] =
    b"munio:patch:revocation-archive-state:sha256:v1\0";

/// Canonical profile identifier for durable revocation archive history-chain SHA-256 digests
/// (domain tag without trailing NUL).
pub const PATCH_REVOCATION_ARCHIVE_HISTORY_DIGEST_PROFILE: &str =
    "munio:patch:revocation-archive-history:sha256:v1";

/// Domain-separation prefix for durable revocation archive history-chain SHA-256 digests.
pub const DOMAIN_PATCH_REVOCATION_ARCHIVE_HISTORY_SHA256: &[u8] =
    b"munio:patch:revocation-archive-history:sha256:v1\0";

/// Canonical profile identifier for canonical MCJ-1 patch execution compliance-check SHA-256
/// digests (domain tag without trailing NUL).
pub const PATCH_COMPLIANCE_CHECK_DIGEST_PROFILE: &str =
    "munio:patch:compliance-check:mcj1:sha256:v1";

/// Domain-separation prefix for canonical MCJ-1 patch execution compliance-check SHA-256 digests.
pub const DOMAIN_PATCH_COMPLIANCE_CHECK_SHA256: &[u8] =
    b"munio:patch:compliance-check:mcj1:sha256:v1\0";

/// Canonical profile identifier for canonical MCJ-1 patch compliance-rollup SHA-256 digests
/// (domain tag without trailing NUL).
pub const PATCH_COMPLIANCE_ROLLUP_DIGEST_PROFILE: &str =
    "munio:patch:compliance-rollup:mcj1:sha256:v1";

/// Domain-separation prefix for canonical MCJ-1 patch compliance-rollup SHA-256 digests.
pub const DOMAIN_PATCH_COMPLIANCE_ROLLUP_SHA256: &[u8] =
    b"munio:patch:compliance-rollup:mcj1:sha256:v1\0";

/// Canonical profile identifier for canonical MCJ-1 host policy-setting value SHA-512 digests
/// (domain tag without trailing NUL).
pub const HOST_POLICY_VALUE_DIGEST_PROFILE: &str = "munio:host:policy-value:mcj1:sha512:v1";

/// Domain-separation prefix for canonical MCJ-1 host policy-setting value SHA-512 digests.
pub const DOMAIN_HOST_POLICY_VALUE_SHA512: &[u8] = b"munio:host:policy-value:mcj1:sha512:v1\0";

/// Canonical profile identifier for canonical MCJ-1 host refusal/failure evidence SHA-512 digests
/// (domain tag without trailing NUL).
pub const HOST_REFUSAL_EVIDENCE_DIGEST_PROFILE: &str = "munio:host:refusal-evidence:mcj1:sha512:v1";

/// Domain-separation prefix for canonical MCJ-1 host refusal/failure evidence SHA-512 digests.
pub const DOMAIN_HOST_REFUSAL_EVIDENCE_SHA512: &[u8] =
    b"munio:host:refusal-evidence:mcj1:sha512:v1\0";

/// Canonical profile identifier for canonical MCJ-1 host step action/parameter commitment SHA-512
/// digests (domain tag without trailing NUL).
pub const HOST_STEP_COMMITMENT_DIGEST_PROFILE: &str = "munio:host:step-commitment:mcj1:sha512:v1";

/// Domain-separation prefix for canonical MCJ-1 host step action/parameter commitment SHA-512
/// digests.
pub const DOMAIN_HOST_STEP_COMMITMENT_SHA512: &[u8] =
    b"munio:host:step-commitment:mcj1:sha512:v1\0";

/// Canonical profile identifier for trust-anchor checkpoint digests (domain tag without trailing
/// NUL).
pub const ANCHOR_CHECKPOINT_DIGEST_PROFILE: &str = "munio:trust-anchor:checkpoint-digest:sha512:v1";

/// Domain-separation prefix for trust-anchor checkpoint SHA-512 digests.
pub const DOMAIN_ANCHOR_CHECKPOINT_DIGEST_SHA512: &[u8] =
    b"munio:trust-anchor:checkpoint-digest:sha512:v1\0";

/// Canonical profile identifier for bound anchor signing-key fingerprints (domain tag without
/// trailing NUL).
pub const BOUND_ANCHOR_KEY_SHA512_PROFILE: &str = "munio:approver:bound-anchor-key:sha512:v1";

/// Domain-separation prefix binding an anchor signing key's `(algorithm, key_id, public_key)`
/// into the approver principal binding file.
pub const DOMAIN_BOUND_ANCHOR_KEY_SHA512: &[u8] = b"munio:approver:bound-anchor-key:sha512:v1\0";

/// Canonical profile identifier for bound governance signing-key fingerprints (domain tag without
/// trailing NUL).
pub const BOUND_GOVERNANCE_KEY_SHA512_PROFILE: &str =
    "munio:approver:bound-governance-key:sha512:v1";

/// Domain-separation prefix binding a governance component key's `(algorithm, key_id, public_key)`
/// into the approver principal binding file.
///
/// Distinct from [`DOMAIN_BOUND_ANCHOR_KEY_SHA512`] so anchor signing-key fingerprints and
/// governance signing-key fingerprints remain cryptographically domain-separated.
pub const DOMAIN_BOUND_GOVERNANCE_KEY_SHA512: &[u8] =
    b"munio:approver:bound-governance-key:sha512:v1\0";

/// Canonical profile identifier for hash-chained high-water manual-reset audit records (domain
/// tag without trailing NUL).
pub const HIGHWATER_RESET_AUDIT_SHA512_PROFILE: &str =
    "munio:trust-anchor:highwater-reset-audit:sha512:v1";

/// Domain-separation prefix for canonical SHA-512 hash-chain digests over high-water manual-reset
/// audit records (`.munio-highwater-reset-audit`).
pub const DOMAIN_HIGHWATER_RESET_AUDIT_SHA512: &[u8] =
    b"munio:trust-anchor:highwater-reset-audit:sha512:v1\0";

/// Canonical profile identifier for `munio-agent-proto` `CanonicalCarrier` SHA-256 digests
/// (domain tag without trailing NUL).
pub const AGENT_CARRIER_DIGEST_SHA256_PROFILE: &str = "munio:agent:carrier:sha256:v1";

/// Domain-separation prefix for `munio-agent-proto` `munio.agent.v1` `CanonicalCarrier` SHA-256
/// digests binding RPC method path, `schema_id`, `request_id`, `critical_extensions`, and
/// `canonical_bytes`.
pub const DOMAIN_AGENT_CARRIER_SHA256: &[u8] = b"munio:agent:carrier:sha256:v1\0";

/// Canonical profile identifier for `munio-agent-proto` `munio.agent.v1` `CanonicalCarrier`
/// SHA-512 digests (domain tag without trailing NUL).
pub const AGENT_CARRIER_DIGEST_SHA512_PROFILE: &str = "munio:agent:carrier:sha512:v1";

/// Domain-separation prefix for `munio-agent-proto` `munio.agent.v1` `CanonicalCarrier` SHA-512
/// digests binding RPC method path, `schema_id`, `request_id`, `critical_extensions`, and
/// `canonical_bytes`.
pub const DOMAIN_AGENT_CARRIER_SHA512: &[u8] = b"munio:agent:carrier:sha512:v1\0";

/// Canonical profile identifier for `munio-agent-proto` `munio.cas.v1` `CanonicalCarrier` SHA-256
/// digests (domain tag without trailing NUL).
pub const CAS_CARRIER_DIGEST_SHA256_PROFILE: &str = "munio:cas:carrier:sha256:v1";

/// Domain-separation prefix for `munio-agent-proto` `munio.cas.v1` `CanonicalCarrier` SHA-256
/// digests binding RPC method path, `schema_id`, `request_id`, `critical_extensions`, and
/// `canonical_bytes`.
pub const DOMAIN_CAS_CARRIER_SHA256: &[u8] = b"munio:cas:carrier:sha256:v1\0";

/// Canonical profile identifier for `munio-agent-proto` `munio.cas.v1` `CanonicalCarrier` SHA-512
/// digests (domain tag without trailing NUL).
pub const CAS_CARRIER_DIGEST_SHA512_PROFILE: &str = "munio:cas:carrier:sha512:v1";

/// Domain-separation prefix for `munio-agent-proto` `munio.cas.v1` `CanonicalCarrier` SHA-512
/// digests binding RPC method path, `schema_id`, `request_id`, `critical_extensions`, and
/// `canonical_bytes`.
pub const DOMAIN_CAS_CARRIER_SHA512: &[u8] = b"munio:cas:carrier:sha512:v1\0";

/// Canonical profile identifier for chunked CAS protocol chunk SHA-256 digests (domain tag
/// without trailing NUL).
///
/// Distinct from [`CAS_OBJECT_DIGEST_PROFILE`], which addresses generic unchunked local-store
/// CAS objects.
pub const CAS_CHUNK_DIGEST_PROFILE: &str = "munio:cas:chunk:sha256:v1";

/// Domain-separation prefix for chunked CAS protocol chunk SHA-256 digests.
pub const DOMAIN_CAS_CHUNK_SHA256: &[u8] = b"munio:cas:chunk:sha256:v1\0";

/// Canonical profile identifier for chunked CAS protocol file-manifest SHA-256 digests (domain
/// tag without trailing NUL).
///
/// Distinct from [`CAS_OBJECT_DIGEST_PROFILE`] and [`CAS_CHUNK_DIGEST_PROFILE`].
pub const CAS_FILE_DIGEST_PROFILE: &str = "munio:cas:file:sha256:v1";

/// Domain-separation prefix for chunked CAS protocol file-manifest SHA-256 digests.
pub const DOMAIN_CAS_FILE_SHA256: &[u8] = b"munio:cas:file:sha256:v1\0";

/// Canonical profile identifier for chunked CAS protocol Merkle interior-node SHA-256 digests
/// (domain tag without trailing NUL).
///
/// Distinct from [`CAS_OBJECT_DIGEST_PROFILE`], [`CAS_CHUNK_DIGEST_PROFILE`], and
/// [`CAS_FILE_DIGEST_PROFILE`].
pub const CAS_NODE_DIGEST_PROFILE: &str = "munio:cas:node:sha256:v1";

/// Domain-separation prefix for chunked CAS protocol Merkle interior-node SHA-256 digests.
pub const DOMAIN_CAS_NODE_SHA256: &[u8] = b"munio:cas:node:sha256:v1\0";

/// Canonical profile identifier for chunked CAS protocol chunk SHA-512 digests (domain tag
/// without trailing NUL).
pub const CAS_CHUNK_SHA512_DIGEST_PROFILE: &str = "munio:cas:chunk:sha512:v1";

/// Domain-separation prefix for chunked CAS protocol chunk SHA-512 digests.
pub const DOMAIN_CAS_CHUNK_SHA512: &[u8] = b"munio:cas:chunk:sha512:v1\0";

/// Canonical profile identifier for chunked CAS protocol file-manifest SHA-512 digests (domain
/// tag without trailing NUL).
pub const CAS_FILE_SHA512_DIGEST_PROFILE: &str = "munio:cas:file:sha512:v1";

/// Domain-separation prefix for chunked CAS protocol file-manifest SHA-512 digests.
pub const DOMAIN_CAS_FILE_SHA512: &[u8] = b"munio:cas:file:sha512:v1\0";

/// Canonical profile identifier for chunked CAS protocol Merkle interior-node SHA-512 digests
/// (domain tag without trailing NUL).
pub const CAS_NODE_SHA512_DIGEST_PROFILE: &str = "munio:cas:node:sha512:v1";

/// Domain-separation prefix for chunked CAS protocol Merkle interior-node SHA-512 digests.
pub const DOMAIN_CAS_NODE_SHA512: &[u8] = b"munio:cas:node:sha512:v1\0";

/// Canonical profile identifier for canonical MCJ-1 SSH fixed-adapter response evidence SHA-512
/// digests (domain tag without trailing NUL).
pub const SSH_ADAPTER_EVIDENCE_DIGEST_PROFILE: &str =
    "munio:connector-ssh:adapter-evidence:mcj1:sha512:v1";

/// Domain-separation prefix for canonical MCJ-1 SSH fixed-adapter response evidence SHA-512
/// digests.
pub const DOMAIN_SSH_ADAPTER_EVIDENCE_SHA512: &[u8] =
    b"munio:connector-ssh:adapter-evidence:mcj1:sha512:v1\0";

/// Canonical profile identifier for non-protected application `mne2` recipient envelope public
/// headers (domain tag without trailing NUL).
pub const APP_UNPROTECTED_ENVELOPE_HEADER_PROFILE: &str = "munio:app:envelope-class:unprotected:v1";

/// Domain-separation prefix bound into the authenticated public header of non-protected
/// application `mne2` recipient envelopes.
pub const DOMAIN_APP_UNPROTECTED_ENVELOPE_HEADER: &[u8] =
    b"munio:app:envelope-class:unprotected:v1\0";

/// Canonical profile identifier for canonical clear `TenantId` application encodings.
pub const APP_CLEAR_TENANT_ID_PROFILE: &str = "munio:app:clear:tenant-id:v1";

/// Domain-separation prefix for canonical clear `TenantId` application encodings.
pub const DOMAIN_APP_CLEAR_TENANT_ID: &[u8] = b"munio:app:clear:tenant-id:v1\0";

/// Canonical profile identifier for canonical clear `PrincipalId` application encodings.
pub const APP_CLEAR_PRINCIPAL_ID_PROFILE: &str = "munio:app:clear:principal-id:v1";

/// Domain-separation prefix for canonical clear `PrincipalId` application encodings.
pub const DOMAIN_APP_CLEAR_PRINCIPAL_ID: &[u8] = b"munio:app:clear:principal-id:v1\0";

/// Canonical profile identifier for canonical clear SHA-256 digest application encodings.
pub const APP_CLEAR_SHA256_PROFILE: &str = "munio:app:clear:sha256:v1";

/// Domain-separation prefix for canonical clear SHA-256 digest application encodings.
pub const DOMAIN_APP_CLEAR_SHA256: &[u8] = b"munio:app:clear:sha256:v1\0";

/// Canonical profile identifier for canonical clear SHA-384 digest application encodings.
pub const APP_CLEAR_SHA384_PROFILE: &str = "munio:app:clear:sha384:v1";

/// Domain-separation prefix for canonical clear SHA-384 digest application encodings.
pub const DOMAIN_APP_CLEAR_SHA384: &[u8] = b"munio:app:clear:sha384:v1\0";

/// Canonical profile identifier for canonical clear SHA-512 digest application encodings.
pub const APP_CLEAR_SHA512_PROFILE: &str = "munio:app:clear:sha512:v1";

/// Domain-separation prefix for canonical clear SHA-512 digest application encodings.
pub const DOMAIN_APP_CLEAR_SHA512: &[u8] = b"munio:app:clear:sha512:v1\0";

/// Canonical profile identifier for canonical clear SHA3-512 digest application encodings.
pub const APP_CLEAR_SHA3_512_PROFILE: &str = "munio:app:clear:sha3-512:v1";

/// Domain-separation prefix for canonical clear SHA3-512 digest application encodings.
pub const DOMAIN_APP_CLEAR_SHA3_512: &[u8] = b"munio:app:clear:sha3-512:v1\0";

/// Canonical profile identifier for canonical clear `PayloadClass` application encodings.
pub const APP_CLEAR_PAYLOAD_CLASS_PROFILE: &str = "munio:app:clear:payload-class:v1";

/// Domain-separation prefix for canonical clear `PayloadClass` application encodings.
pub const DOMAIN_APP_CLEAR_PAYLOAD_CLASS: &[u8] = b"munio:app:clear:payload-class:v1\0";

/// Canonical profile identifier for canonical clear `PayloadMode` application encodings.
pub const APP_CLEAR_PAYLOAD_MODE_PROFILE: &str = "munio:app:clear:payload-mode:v1";

/// Domain-separation prefix for canonical clear `PayloadMode` application encodings.
pub const DOMAIN_APP_CLEAR_PAYLOAD_MODE: &[u8] = b"munio:app:clear:payload-mode:v1\0";

/// Canonical profile identifier for canonical clear `RequiredSuite` application encodings.
pub const APP_CLEAR_REQUIRED_SUITE_PROFILE: &str = "munio:app:clear:required-suite:v1";

/// Domain-separation prefix for canonical clear `RequiredSuite` application encodings.
pub const DOMAIN_APP_CLEAR_REQUIRED_SUITE: &[u8] = b"munio:app:clear:required-suite:v1\0";

/// Canonical profile identifier for canonical clear `u64` application encodings.
pub const APP_CLEAR_U64_PROFILE: &str = "munio:app:clear:u64:v1";

/// Domain-separation prefix for canonical clear `u64` application encodings.
pub const DOMAIN_APP_CLEAR_U64: &[u8] = b"munio:app:clear:u64:v1\0";

/// Canonical profile identifier for canonical clear `bool` application encodings.
pub const APP_CLEAR_BOOL_PROFILE: &str = "munio:app:clear:bool:v1";

/// Domain-separation prefix for canonical clear `bool` application encodings.
pub const DOMAIN_APP_CLEAR_BOOL: &[u8] = b"munio:app:clear:bool:v1\0";
/// Error returned when constructing a [`DomainTag`] from invalid domain-separation bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DomainTagError {
    /// Domain tag must contain at least one non-NUL prefix byte followed by a single trailing NUL
    /// (`0x00`).
    MissingPrefixOrTrailingNul,
    /// Domain tag must not contain any interior NUL (`0x00`) byte before the trailing NUL.
    InteriorNul {
        /// Byte offset of the first interior NUL byte.
        index: usize,
    },
}

impl fmt::Display for DomainTagError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingPrefixOrTrailingNul => {
                f.write_str("domain tag must be non-empty and end with a trailing NUL byte")
            }
            Self::InteriorNul { index } => {
                write!(
                    f,
                    "domain tag contains an interior NUL byte at index {index}"
                )
            }
        }
    }
}

impl core::error::Error for DomainTagError {}

/// Validated NUL-terminated, prefix-free cryptographic domain-separation tag.
///
/// Enforces in both debug and release builds that the underlying byte slice:
/// - contains at least one non-NUL prefix byte,
/// - terminates with a single `0x00` byte, and
/// - contains no interior `0x00` bytes before the terminal `0x00`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DomainTag<'a>(&'a [u8]);

impl<'a> DomainTag<'a> {
    /// Validate and construct a [`DomainTag`] from a NUL-terminated domain-separation byte slice.
    ///
    /// # Errors
    ///
    /// Returns [`DomainTagError::MissingPrefixOrTrailingNul`] if `bytes` is empty, contains only a
    /// NUL byte, or does not end with `0x00`, or [`DomainTagError::InteriorNul`] if any byte
    /// before the terminal `0x00` is `0x00`.
    pub const fn new(bytes: &'a [u8]) -> Result<Self, DomainTagError> {
        let len = bytes.len();
        if len < 2 || bytes[len - 1] != 0 {
            return Err(DomainTagError::MissingPrefixOrTrailingNul);
        }
        let mut index = 0;
        while index < len - 1 {
            if bytes[index] == 0 {
                return Err(DomainTagError::InteriorNul { index });
            }
            index += 1;
        }
        Ok(Self(bytes))
    }

    /// Borrow the validated NUL-terminated domain-separation bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.0
    }
}

/// Validated [`DomainTag`] for canonical MCJ-1 plan SHA-512 digests.
pub const DOMAIN_PLAN_CANONICAL_SHA512_TAG: DomainTag<'static> =
    DomainTag(DOMAIN_PLAN_CANONICAL_SHA512);

/// Validated [`DomainTag`] for content-addressed storage SHA-256 object digests.
pub const DOMAIN_CAS_OBJECT_SHA256_TAG: DomainTag<'static> = DomainTag(DOMAIN_CAS_OBJECT_SHA256);

/// Validated [`DomainTag`] for outer cryptographic signing payloads of Evidence 0.2 records.
pub const DOMAIN_EVIDENCE_OUTER_SIGNING_V1_TAG: DomainTag<'static> =
    DomainTag(DOMAIN_EVIDENCE_OUTER_SIGNING_V1);

/// Validated [`DomainTag`] for local receipt-journal rotation-WAL active payload SHA-256 digests.
pub const DOMAIN_ROTATION_WAL_ACTIVE_SHA256_TAG: DomainTag<'static> =
    DomainTag(DOMAIN_ROTATION_WAL_ACTIVE_SHA256);

/// Validated [`DomainTag`] for local receipt-journal rotation-WAL previous sealed-index SHA-256
/// digests.
pub const DOMAIN_ROTATION_WAL_SEALED_PREV_SHA256_TAG: DomainTag<'static> =
    DomainTag(DOMAIN_ROTATION_WAL_SEALED_PREV_SHA256);

/// Validated [`DomainTag`] for local receipt-journal rotation-WAL next sealed-index SHA-256
/// digests.
pub const DOMAIN_ROTATION_WAL_SEALED_NEXT_SHA256_TAG: DomainTag<'static> =
    DomainTag(DOMAIN_ROTATION_WAL_SEALED_NEXT_SHA256);

/// Validated [`DomainTag`] for local store cached journal whole-prefix SHA-256 fingerprints.
pub const DOMAIN_JOURNAL_PREFIX_FINGERPRINT_SHA256_TAG: DomainTag<'static> =
    DomainTag(DOMAIN_JOURNAL_PREFIX_FINGERPRINT_SHA256);

/// Validated [`DomainTag`] for local store cached journal rolling-chunk SHA-256 fingerprints.
pub const DOMAIN_JOURNAL_CHUNK_FINGERPRINT_SHA256_TAG: DomainTag<'static> =
    DomainTag(DOMAIN_JOURNAL_CHUNK_FINGERPRINT_SHA256);

/// Validated [`DomainTag`] for canonical MCJ-1 authorization input SHA-256 digests.
pub const DOMAIN_AUTHZ_INPUT_SHA256_TAG: DomainTag<'static> = DomainTag(DOMAIN_AUTHZ_INPUT_SHA256);

/// Validated [`DomainTag`] for canonical MCJ-1 authorization policy-set snapshot SHA-256 digests.
pub const DOMAIN_AUTHZ_POLICY_SNAPSHOT_SHA256_TAG: DomainTag<'static> =
    DomainTag(DOMAIN_AUTHZ_POLICY_SNAPSHOT_SHA256);

/// Validated [`DomainTag`] for canonical MCJ-1 authorization schema snapshot SHA-256 digests.
pub const DOMAIN_AUTHZ_SCHEMA_SNAPSHOT_SHA256_TAG: DomainTag<'static> =
    DomainTag(DOMAIN_AUTHZ_SCHEMA_SNAPSHOT_SHA256);

/// Validated [`DomainTag`] for canonical MCJ-1 authorization entity-store snapshot SHA-256
/// digests.
pub const DOMAIN_AUTHZ_ENTITIES_SNAPSHOT_SHA256_TAG: DomainTag<'static> =
    DomainTag(DOMAIN_AUTHZ_ENTITIES_SNAPSHOT_SHA256);

/// Validated [`DomainTag`] for canonical MCJ-1 policy revision content SHA-256 digests.
pub const DOMAIN_POLICY_REVISION_CONTENT_SHA256_TAG: DomainTag<'static> =
    DomainTag(DOMAIN_POLICY_REVISION_CONTENT_SHA256);

/// Validated [`DomainTag`] for canonical MCJ-1 policy effective-value SHA-256 digests.
pub const DOMAIN_POLICY_EFFECTIVE_VALUE_SHA256_TAG: DomainTag<'static> =
    DomainTag(DOMAIN_POLICY_EFFECTIVE_VALUE_SHA256);

/// Validated [`DomainTag`] for canonical MCJ-1 policy ownership-ledger payload SHA-256 digests.
pub const DOMAIN_POLICY_OWNERSHIP_LEDGER_SHA256_TAG: DomainTag<'static> =
    DomainTag(DOMAIN_POLICY_OWNERSHIP_LEDGER_SHA256);

/// Validated [`DomainTag`] for canonical MCJ-1 policy deletion-receipt proof SHA-256 digests.
pub const DOMAIN_POLICY_DELETION_RECEIPT_SHA256_TAG: DomainTag<'static> =
    DomainTag(DOMAIN_POLICY_DELETION_RECEIPT_SHA256);

/// Validated [`DomainTag`] for canonical MCJ-1 OSCAL compliance assessment-results export SHA-256
/// digests.
pub const DOMAIN_POLICY_COMPLIANCE_EXPORT_SHA256_TAG: DomainTag<'static> =
    DomainTag(DOMAIN_POLICY_COMPLIANCE_EXPORT_SHA256);

/// Validated [`DomainTag`] for deterministic OSCAL UUID derivation SHA-256 digests.
pub const DOMAIN_POLICY_OSCAL_UUID_SHA256_TAG: DomainTag<'static> =
    DomainTag(DOMAIN_POLICY_OSCAL_UUID_SHA256);

/// Validated [`DomainTag`] for canonical MCJ-1 policy auto-correct authorization SHA-256 digests.
pub const DOMAIN_POLICY_AUTOCORRECT_AUTH_SHA256_TAG: DomainTag<'static> =
    DomainTag(DOMAIN_POLICY_AUTOCORRECT_AUTH_SHA256);

/// Validated [`DomainTag`] for canonical MCJ-1 complete-scope desired-state declaration SHA-256
/// digests.
pub const DOMAIN_POLICY_DESIRED_SCOPE_SHA256_TAG: DomainTag<'static> =
    DomainTag(DOMAIN_POLICY_DESIRED_SCOPE_SHA256);

/// Validated [`DomainTag`] for canonical MCJ-1 compliance pack distribution-rights record SHA-256
/// digests.
pub const DOMAIN_POLICY_DISTRIBUTION_RIGHTS_SHA256_TAG: DomainTag<'static> =
    DomainTag(DOMAIN_POLICY_DISTRIBUTION_RIGHTS_SHA256);

/// Validated [`DomainTag`] for canonical MCJ-1 compliance pack inspected control-manifest SHA-256
/// digests.
pub const DOMAIN_POLICY_COMPLIANCE_MANIFEST_SHA256_TAG: DomainTag<'static> =
    DomainTag(DOMAIN_POLICY_COMPLIANCE_MANIFEST_SHA256);

/// Validated [`DomainTag`] for canonical MCJ-1 partial-order matrix SHA-256 digests.
pub const DOMAIN_POLICY_PARTIAL_ORDER_SHA256_TAG: DomainTag<'static> =
    DomainTag(DOMAIN_POLICY_PARTIAL_ORDER_SHA256);

/// Validated [`DomainTag`] for canonical MCJ-1 OSCAL compliance assessment-plan export SHA-256
/// digests.
pub const DOMAIN_POLICY_COMPLIANCE_ASSESSMENT_PLAN_SHA256_TAG: DomainTag<'static> =
    DomainTag(DOMAIN_POLICY_COMPLIANCE_ASSESSMENT_PLAN_SHA256);

/// Validated [`DomainTag`] for canonical MCJ-1 authenticated legal-hold snapshot SHA-256 digests.
pub const DOMAIN_POLICY_LEGAL_HOLD_SNAPSHOT_SHA256_TAG: DomainTag<'static> =
    DomainTag(DOMAIN_POLICY_LEGAL_HOLD_SNAPSHOT_SHA256);

/// Validated [`DomainTag`] for canonical MCJ-1 policy scope-tree SHA-256 digests.
pub const DOMAIN_POLICY_SCOPE_TREE_SHA256_TAG: DomainTag<'static> =
    DomainTag(DOMAIN_POLICY_SCOPE_TREE_SHA256);

/// Validated [`DomainTag`] for canonical MCJ-1 authenticated retention-provenance snapshot
/// SHA-256 digests.
pub const DOMAIN_POLICY_RETENTION_PROVENANCE_SHA256_TAG: DomainTag<'static> =
    DomainTag(DOMAIN_POLICY_RETENTION_PROVENANCE_SHA256);

/// Validated [`DomainTag`] for canonical MCJ-1 compliance check Evidence `0.2` content SHA-256
/// digests.
pub const DOMAIN_POLICY_COMPLIANCE_CHECK_CONTENT_SHA256_TAG: DomainTag<'static> =
    DomainTag(DOMAIN_POLICY_COMPLIANCE_CHECK_CONTENT_SHA256);

/// Validated [`DomainTag`] for canonical MCJ-1 compliance export Evidence `0.2` content SHA-256
/// digests.
pub const DOMAIN_POLICY_COMPLIANCE_EXPORT_CONTENT_SHA256_TAG: DomainTag<'static> =
    DomainTag(DOMAIN_POLICY_COMPLIANCE_EXPORT_CONTENT_SHA256);

/// Validated [`DomainTag`] for canonical MCJ-1 policy assignment-set SHA-256 digests.
pub const DOMAIN_POLICY_ASSIGNMENT_SET_SHA256_TAG: DomainTag<'static> =
    DomainTag(DOMAIN_POLICY_ASSIGNMENT_SET_SHA256);

/// Validated [`DomainTag`] for canonical MCJ-1 sealed prune-apply token SHA-256 digests.
pub const DOMAIN_POLICY_PRUNE_APPLY_TOKEN_SHA256_TAG: DomainTag<'static> =
    DomainTag(DOMAIN_POLICY_PRUNE_APPLY_TOKEN_SHA256);

/// Validated [`DomainTag`] for patch catalog artifact-root SHA-256 commitments.
pub const DOMAIN_PATCH_CATALOG_ARTIFACTS_ROOT_SHA256_TAG: DomainTag<'static> =
    DomainTag(DOMAIN_PATCH_CATALOG_ARTIFACTS_ROOT_SHA256);

/// Validated [`DomainTag`] for canonical MCJ-1 patch catalog artifact-entry SHA-256 digests.
pub const DOMAIN_PATCH_CATALOG_ARTIFACT_ENTRY_SHA256_TAG: DomainTag<'static> =
    DomainTag(DOMAIN_PATCH_CATALOG_ARTIFACT_ENTRY_SHA256);

/// Validated [`DomainTag`] for canonical MCJ-1 patch catalog snapshot-content SHA-256 digests.
pub const DOMAIN_PATCH_CATALOG_SNAPSHOT_CONTENT_SHA256_TAG: DomainTag<'static> =
    DomainTag(DOMAIN_PATCH_CATALOG_SNAPSHOT_CONTENT_SHA256);

/// Validated [`DomainTag`] for canonical MCJ-1 patch campaign cohort SHA-256 digests.
pub const DOMAIN_PATCH_COHORT_SHA256_TAG: DomainTag<'static> =
    DomainTag(DOMAIN_PATCH_COHORT_SHA256);

/// Validated [`DomainTag`] for canonical MCJ-1 pinned timezone-rules SHA-256 digests.
pub const DOMAIN_PATCH_PINNED_TIMEZONE_RULES_SHA256_TAG: DomainTag<'static> =
    DomainTag(DOMAIN_PATCH_PINNED_TIMEZONE_RULES_SHA256);

/// Validated [`DomainTag`] for canonical MCJ-1 maintenance window-registry SHA-256 digests.
pub const DOMAIN_PATCH_WINDOW_REGISTRY_SHA256_TAG: DomainTag<'static> =
    DomainTag(DOMAIN_PATCH_WINDOW_REGISTRY_SHA256);

/// Validated [`DomainTag`] for canonical MCJ-1 patch campaign-structure SHA-256 digests.
pub const DOMAIN_PATCH_CAMPAIGN_STRUCTURE_SHA256_TAG: DomainTag<'static> =
    DomainTag(DOMAIN_PATCH_CAMPAIGN_STRUCTURE_SHA256);

/// Validated [`DomainTag`] for durable retired-campaign floor anchor state SHA-256 digests.
pub const DOMAIN_PATCH_FLOOR_ANCHOR_STATE_SHA256_TAG: DomainTag<'static> =
    DomainTag(DOMAIN_PATCH_FLOOR_ANCHOR_STATE_SHA256);

/// Validated [`DomainTag`] for durable retired-campaign floor anchor history-chain SHA-256 digests.
pub const DOMAIN_PATCH_FLOOR_ANCHOR_HISTORY_SHA256_TAG: DomainTag<'static> =
    DomainTag(DOMAIN_PATCH_FLOOR_ANCHOR_HISTORY_SHA256);

/// Validated [`DomainTag`] for durable revocation archive state SHA-256 digests.
pub const DOMAIN_PATCH_REVOCATION_ARCHIVE_STATE_SHA256_TAG: DomainTag<'static> =
    DomainTag(DOMAIN_PATCH_REVOCATION_ARCHIVE_STATE_SHA256);

/// Validated [`DomainTag`] for durable revocation archive history-chain SHA-256 digests.
pub const DOMAIN_PATCH_REVOCATION_ARCHIVE_HISTORY_SHA256_TAG: DomainTag<'static> =
    DomainTag(DOMAIN_PATCH_REVOCATION_ARCHIVE_HISTORY_SHA256);

/// Validated [`DomainTag`] for canonical MCJ-1 patch execution compliance-check SHA-256 digests.
pub const DOMAIN_PATCH_COMPLIANCE_CHECK_SHA256_TAG: DomainTag<'static> =
    DomainTag(DOMAIN_PATCH_COMPLIANCE_CHECK_SHA256);

/// Validated [`DomainTag`] for canonical MCJ-1 patch compliance-rollup SHA-256 digests.
pub const DOMAIN_PATCH_COMPLIANCE_ROLLUP_SHA256_TAG: DomainTag<'static> =
    DomainTag(DOMAIN_PATCH_COMPLIANCE_ROLLUP_SHA256);

/// Validated [`DomainTag`] for canonical MCJ-1 host policy-setting value SHA-512 digests.
pub const DOMAIN_HOST_POLICY_VALUE_SHA512_TAG: DomainTag<'static> =
    DomainTag(DOMAIN_HOST_POLICY_VALUE_SHA512);

/// Validated [`DomainTag`] for canonical MCJ-1 host refusal/failure evidence SHA-512 digests.
pub const DOMAIN_HOST_REFUSAL_EVIDENCE_SHA512_TAG: DomainTag<'static> =
    DomainTag(DOMAIN_HOST_REFUSAL_EVIDENCE_SHA512);

/// Validated [`DomainTag`] for canonical MCJ-1 host step action/parameter commitment SHA-512
/// digests.
pub const DOMAIN_HOST_STEP_COMMITMENT_SHA512_TAG: DomainTag<'static> =
    DomainTag(DOMAIN_HOST_STEP_COMMITMENT_SHA512);

/// Validated [`DomainTag`] for trust-anchor checkpoint SHA-512 digests.
pub const DOMAIN_ANCHOR_CHECKPOINT_DIGEST_SHA512_TAG: DomainTag<'static> =
    DomainTag(DOMAIN_ANCHOR_CHECKPOINT_DIGEST_SHA512);

/// Validated [`DomainTag`] for bound anchor signing-key SHA-512 fingerprints.
pub const DOMAIN_BOUND_ANCHOR_KEY_SHA512_TAG: DomainTag<'static> =
    DomainTag(DOMAIN_BOUND_ANCHOR_KEY_SHA512);

/// Validated [`DomainTag`] for bound governance signing-key SHA-512 fingerprints.
pub const DOMAIN_BOUND_GOVERNANCE_KEY_SHA512_TAG: DomainTag<'static> =
    DomainTag(DOMAIN_BOUND_GOVERNANCE_KEY_SHA512);

/// Validated [`DomainTag`] for hash-chained high-water manual-reset audit SHA-512 digests.
pub const DOMAIN_HIGHWATER_RESET_AUDIT_SHA512_TAG: DomainTag<'static> =
    DomainTag(DOMAIN_HIGHWATER_RESET_AUDIT_SHA512);

/// Validated [`DomainTag`] for `munio-agent-proto` `munio.agent.v1` `CanonicalCarrier` SHA-256
/// digests.
pub const DOMAIN_AGENT_CARRIER_SHA256_TAG: DomainTag<'static> =
    DomainTag(DOMAIN_AGENT_CARRIER_SHA256);

/// Validated [`DomainTag`] for `munio-agent-proto` `munio.agent.v1` `CanonicalCarrier` SHA-512
/// digests.
pub const DOMAIN_AGENT_CARRIER_SHA512_TAG: DomainTag<'static> =
    DomainTag(DOMAIN_AGENT_CARRIER_SHA512);

/// Validated [`DomainTag`] for `munio-agent-proto` `munio.cas.v1` `CanonicalCarrier` SHA-256
/// digests.
pub const DOMAIN_CAS_CARRIER_SHA256_TAG: DomainTag<'static> = DomainTag(DOMAIN_CAS_CARRIER_SHA256);

/// Validated [`DomainTag`] for `munio-agent-proto` `munio.cas.v1` `CanonicalCarrier` SHA-512
/// digests.
pub const DOMAIN_CAS_CARRIER_SHA512_TAG: DomainTag<'static> = DomainTag(DOMAIN_CAS_CARRIER_SHA512);

/// Validated [`DomainTag`] for chunked CAS protocol chunk SHA-256 digests.
pub const DOMAIN_CAS_CHUNK_SHA256_TAG: DomainTag<'static> = DomainTag(DOMAIN_CAS_CHUNK_SHA256);

/// Validated [`DomainTag`] for chunked CAS protocol file-manifest SHA-256 digests.
pub const DOMAIN_CAS_FILE_SHA256_TAG: DomainTag<'static> = DomainTag(DOMAIN_CAS_FILE_SHA256);

/// Validated [`DomainTag`] for chunked CAS protocol Merkle interior-node SHA-256 digests.
pub const DOMAIN_CAS_NODE_SHA256_TAG: DomainTag<'static> = DomainTag(DOMAIN_CAS_NODE_SHA256);

/// Validated [`DomainTag`] for chunked CAS protocol chunk SHA-512 digests.
pub const DOMAIN_CAS_CHUNK_SHA512_TAG: DomainTag<'static> = DomainTag(DOMAIN_CAS_CHUNK_SHA512);

/// Validated [`DomainTag`] for chunked CAS protocol file-manifest SHA-512 digests.
pub const DOMAIN_CAS_FILE_SHA512_TAG: DomainTag<'static> = DomainTag(DOMAIN_CAS_FILE_SHA512);

/// Validated [`DomainTag`] for chunked CAS protocol Merkle interior-node SHA-512 digests.
pub const DOMAIN_CAS_NODE_SHA512_TAG: DomainTag<'static> = DomainTag(DOMAIN_CAS_NODE_SHA512);

/// Validated [`DomainTag`] for canonical MCJ-1 SSH fixed-adapter response evidence SHA-512
/// digests.
pub const DOMAIN_SSH_ADAPTER_EVIDENCE_SHA512_TAG: DomainTag<'static> =
    DomainTag(DOMAIN_SSH_ADAPTER_EVIDENCE_SHA512);

/// Validated [`DomainTag`] for non-protected application `mne2` recipient envelope public headers.
pub const DOMAIN_APP_UNPROTECTED_ENVELOPE_HEADER_TAG: DomainTag<'static> =
    DomainTag(DOMAIN_APP_UNPROTECTED_ENVELOPE_HEADER);

/// Validated [`DomainTag`] for canonical clear `TenantId` application encodings.
pub const DOMAIN_APP_CLEAR_TENANT_ID_TAG: DomainTag<'static> =
    DomainTag(DOMAIN_APP_CLEAR_TENANT_ID);

/// Validated [`DomainTag`] for canonical clear `PrincipalId` application encodings.
pub const DOMAIN_APP_CLEAR_PRINCIPAL_ID_TAG: DomainTag<'static> =
    DomainTag(DOMAIN_APP_CLEAR_PRINCIPAL_ID);

/// Validated [`DomainTag`] for canonical clear SHA-256 digest application encodings.
pub const DOMAIN_APP_CLEAR_SHA256_TAG: DomainTag<'static> = DomainTag(DOMAIN_APP_CLEAR_SHA256);

/// Validated [`DomainTag`] for canonical clear SHA-384 digest application encodings.
pub const DOMAIN_APP_CLEAR_SHA384_TAG: DomainTag<'static> = DomainTag(DOMAIN_APP_CLEAR_SHA384);

/// Validated [`DomainTag`] for canonical clear SHA-512 digest application encodings.
pub const DOMAIN_APP_CLEAR_SHA512_TAG: DomainTag<'static> = DomainTag(DOMAIN_APP_CLEAR_SHA512);

/// Validated [`DomainTag`] for canonical clear SHA3-512 digest application encodings.
pub const DOMAIN_APP_CLEAR_SHA3_512_TAG: DomainTag<'static> = DomainTag(DOMAIN_APP_CLEAR_SHA3_512);

/// Validated [`DomainTag`] for canonical clear `PayloadClass` application encodings.
pub const DOMAIN_APP_CLEAR_PAYLOAD_CLASS_TAG: DomainTag<'static> =
    DomainTag(DOMAIN_APP_CLEAR_PAYLOAD_CLASS);

/// Validated [`DomainTag`] for canonical clear `PayloadMode` application encodings.
pub const DOMAIN_APP_CLEAR_PAYLOAD_MODE_TAG: DomainTag<'static> =
    DomainTag(DOMAIN_APP_CLEAR_PAYLOAD_MODE);

/// Validated [`DomainTag`] for canonical clear `RequiredSuite` application encodings.
pub const DOMAIN_APP_CLEAR_REQUIRED_SUITE_TAG: DomainTag<'static> =
    DomainTag(DOMAIN_APP_CLEAR_REQUIRED_SUITE);

/// Validated [`DomainTag`] for canonical clear `u64` application encodings.
pub const DOMAIN_APP_CLEAR_U64_TAG: DomainTag<'static> = DomainTag(DOMAIN_APP_CLEAR_U64);

/// Validated [`DomainTag`] for canonical clear `bool` application encodings.
pub const DOMAIN_APP_CLEAR_BOOL_TAG: DomainTag<'static> = DomainTag(DOMAIN_APP_CLEAR_BOOL);
const BUILTIN_DOMAIN_TAGS: &[DomainTag<'static>] = &[
    DOMAIN_PLAN_CANONICAL_SHA512_TAG,
    DOMAIN_CAS_OBJECT_SHA256_TAG,
    DOMAIN_EVIDENCE_OUTER_SIGNING_V1_TAG,
    DOMAIN_ROTATION_WAL_ACTIVE_SHA256_TAG,
    DOMAIN_ROTATION_WAL_SEALED_PREV_SHA256_TAG,
    DOMAIN_ROTATION_WAL_SEALED_NEXT_SHA256_TAG,
    DOMAIN_JOURNAL_PREFIX_FINGERPRINT_SHA256_TAG,
    DOMAIN_JOURNAL_CHUNK_FINGERPRINT_SHA256_TAG,
    DOMAIN_AUTHZ_INPUT_SHA256_TAG,
    DOMAIN_AUTHZ_POLICY_SNAPSHOT_SHA256_TAG,
    DOMAIN_AUTHZ_SCHEMA_SNAPSHOT_SHA256_TAG,
    DOMAIN_AUTHZ_ENTITIES_SNAPSHOT_SHA256_TAG,
    DOMAIN_POLICY_REVISION_CONTENT_SHA256_TAG,
    DOMAIN_POLICY_EFFECTIVE_VALUE_SHA256_TAG,
    DOMAIN_POLICY_OWNERSHIP_LEDGER_SHA256_TAG,
    DOMAIN_POLICY_DELETION_RECEIPT_SHA256_TAG,
    DOMAIN_POLICY_COMPLIANCE_EXPORT_SHA256_TAG,
    DOMAIN_POLICY_OSCAL_UUID_SHA256_TAG,
    DOMAIN_POLICY_AUTOCORRECT_AUTH_SHA256_TAG,
    DOMAIN_POLICY_DESIRED_SCOPE_SHA256_TAG,
    DOMAIN_POLICY_DISTRIBUTION_RIGHTS_SHA256_TAG,
    DOMAIN_POLICY_COMPLIANCE_MANIFEST_SHA256_TAG,
    DOMAIN_POLICY_PARTIAL_ORDER_SHA256_TAG,
    DOMAIN_POLICY_COMPLIANCE_ASSESSMENT_PLAN_SHA256_TAG,
    DOMAIN_POLICY_LEGAL_HOLD_SNAPSHOT_SHA256_TAG,
    DOMAIN_POLICY_SCOPE_TREE_SHA256_TAG,
    DOMAIN_POLICY_RETENTION_PROVENANCE_SHA256_TAG,
    DOMAIN_POLICY_COMPLIANCE_CHECK_CONTENT_SHA256_TAG,
    DOMAIN_POLICY_COMPLIANCE_EXPORT_CONTENT_SHA256_TAG,
    DOMAIN_POLICY_ASSIGNMENT_SET_SHA256_TAG,
    DOMAIN_POLICY_PRUNE_APPLY_TOKEN_SHA256_TAG,
    DOMAIN_PATCH_CATALOG_ARTIFACTS_ROOT_SHA256_TAG,
    DOMAIN_PATCH_CATALOG_ARTIFACT_ENTRY_SHA256_TAG,
    DOMAIN_PATCH_CATALOG_SNAPSHOT_CONTENT_SHA256_TAG,
    DOMAIN_PATCH_COHORT_SHA256_TAG,
    DOMAIN_PATCH_PINNED_TIMEZONE_RULES_SHA256_TAG,
    DOMAIN_PATCH_WINDOW_REGISTRY_SHA256_TAG,
    DOMAIN_PATCH_CAMPAIGN_STRUCTURE_SHA256_TAG,
    DOMAIN_PATCH_FLOOR_ANCHOR_STATE_SHA256_TAG,
    DOMAIN_PATCH_FLOOR_ANCHOR_HISTORY_SHA256_TAG,
    DOMAIN_PATCH_REVOCATION_ARCHIVE_STATE_SHA256_TAG,
    DOMAIN_PATCH_REVOCATION_ARCHIVE_HISTORY_SHA256_TAG,
    DOMAIN_PATCH_COMPLIANCE_CHECK_SHA256_TAG,
    DOMAIN_PATCH_COMPLIANCE_ROLLUP_SHA256_TAG,
    DOMAIN_HOST_POLICY_VALUE_SHA512_TAG,
    DOMAIN_HOST_REFUSAL_EVIDENCE_SHA512_TAG,
    DOMAIN_HOST_STEP_COMMITMENT_SHA512_TAG,
    DOMAIN_ANCHOR_CHECKPOINT_DIGEST_SHA512_TAG,
    DOMAIN_BOUND_ANCHOR_KEY_SHA512_TAG,
    DOMAIN_BOUND_GOVERNANCE_KEY_SHA512_TAG,
    DOMAIN_HIGHWATER_RESET_AUDIT_SHA512_TAG,
    DOMAIN_AGENT_CARRIER_SHA256_TAG,
    DOMAIN_AGENT_CARRIER_SHA512_TAG,
    DOMAIN_CAS_CARRIER_SHA256_TAG,
    DOMAIN_CAS_CARRIER_SHA512_TAG,
    DOMAIN_CAS_CHUNK_SHA256_TAG,
    DOMAIN_CAS_FILE_SHA256_TAG,
    DOMAIN_CAS_NODE_SHA256_TAG,
    DOMAIN_CAS_CHUNK_SHA512_TAG,
    DOMAIN_CAS_FILE_SHA512_TAG,
    DOMAIN_CAS_NODE_SHA512_TAG,
    DOMAIN_SSH_ADAPTER_EVIDENCE_SHA512_TAG,
    DOMAIN_APP_UNPROTECTED_ENVELOPE_HEADER_TAG,
    DOMAIN_APP_CLEAR_TENANT_ID_TAG,
    DOMAIN_APP_CLEAR_PRINCIPAL_ID_TAG,
    DOMAIN_APP_CLEAR_SHA256_TAG,
    DOMAIN_APP_CLEAR_SHA384_TAG,
    DOMAIN_APP_CLEAR_SHA512_TAG,
    DOMAIN_APP_CLEAR_SHA3_512_TAG,
    DOMAIN_APP_CLEAR_PAYLOAD_CLASS_TAG,
    DOMAIN_APP_CLEAR_PAYLOAD_MODE_TAG,
    DOMAIN_APP_CLEAR_REQUIRED_SUITE_TAG,
    DOMAIN_APP_CLEAR_U64_TAG,
    DOMAIN_APP_CLEAR_BOOL_TAG,
];

const fn const_bytes_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

const fn domain_tags_valid_and_distinct(tags: &[DomainTag<'_>]) -> bool {
    let mut i = 0;
    while i < tags.len() {
        if DomainTag::new(tags[i].as_bytes()).is_err() {
            return false;
        }
        let mut j = i + 1;
        while j < tags.len() {
            if const_bytes_eq(tags[i].as_bytes(), tags[j].as_bytes()) {
                return false;
            }
            j += 1;
        }
        i += 1;
    }
    true
}

// Compile-time proof that every built-in `DomainTag` satisfies `DomainTag::new` (non-empty prefix,
// single trailing NUL, no interior NULs) and that all built-in domain tags are pairwise distinct.
const _: [(); 1] = [(); domain_tags_valid_and_distinct(BUILTIN_DOMAIN_TAGS) as usize];
/// Error returned when parsing a hex-encoded digest string.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DigestParseError {
    /// Hex string length did not match `2 * N`.
    InvalidLength {
        /// Expected hexadecimal character count.
        expected: usize,
        /// Observed hexadecimal character count.
        actual: usize,
    },
    /// Non-lowercase-hexadecimal byte encountered.
    InvalidHexByte {
        /// Byte index in the input string.
        index: usize,
    },
}

impl fmt::Display for DigestParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "digest length mismatch: expected {expected} hex chars, got {actual}"
                )
            }
            Self::InvalidHexByte { index } => {
                write!(f, "invalid lowercase hex byte at index {index}")
            }
        }
    }
}

impl core::error::Error for DigestParseError {}

fn encode_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0F)]));
    }
    out
}

fn decode_nibble(b: u8, index: usize) -> Result<u8, DigestParseError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        _ => Err(DigestParseError::InvalidHexByte { index }),
    }
}

fn decode_lower_hex<const N: usize>(hex: &str) -> Result<[u8; N], DigestParseError> {
    let raw = hex.as_bytes();
    if raw.len() != N * 2 {
        return Err(DigestParseError::InvalidLength {
            expected: N * 2,
            actual: raw.len(),
        });
    }
    let mut out = [0u8; N];
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi = decode_nibble(raw[idx * 2], idx * 2)?;
        let lo = decode_nibble(raw[idx * 2 + 1], idx * 2 + 1)?;
        *slot = hi * 16 + lo;
    }
    Ok(out)
}

/// 32-byte SHA-256 digest value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Sha256Digest([u8; 32]);

impl Sha256Digest {
    /// Construct from raw 32-byte digest output.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Borrow the raw 32-byte digest.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Format as a 64-character lowercase hex string.
    #[must_use]
    pub fn to_hex(&self) -> String {
        encode_lower_hex(&self.0)
    }

    /// Parse a strict 64-character lowercase hex string.
    ///
    /// # Errors
    ///
    /// Returns [`DigestParseError`] if length or hex characters are invalid.
    pub fn from_hex(hex: &str) -> Result<Self, DigestParseError> {
        decode_lower_hex::<32>(hex).map(Self)
    }
}

impl fmt::Display for Sha256Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// 48-byte SHA-384 digest value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Sha384Digest([u8; 48]);

impl Sha384Digest {
    /// Construct from raw 48-byte digest output.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 48]) -> Self {
        Self(bytes)
    }

    /// Borrow the raw 48-byte digest.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 48] {
        &self.0
    }

    /// Format as a 96-character lowercase hex string.
    #[must_use]
    pub fn to_hex(&self) -> String {
        encode_lower_hex(&self.0)
    }

    /// Parse a strict 96-character lowercase hex string.
    ///
    /// # Errors
    ///
    /// Returns [`DigestParseError`] if length or hex characters are invalid.
    pub fn from_hex(hex: &str) -> Result<Self, DigestParseError> {
        decode_lower_hex::<48>(hex).map(Self)
    }
}

impl fmt::Display for Sha384Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// 64-byte SHA-512 digest value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Sha512Digest([u8; 64]);

impl Sha512Digest {
    /// Construct from raw 64-byte digest output.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 64]) -> Self {
        Self(bytes)
    }

    /// Borrow the raw 64-byte digest.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 64] {
        &self.0
    }

    /// Format as a 128-character lowercase hex string.
    #[must_use]
    pub fn to_hex(&self) -> String {
        encode_lower_hex(&self.0)
    }

    /// Parse a strict 128-character lowercase hex string.
    ///
    /// # Errors
    ///
    /// Returns [`DigestParseError`] if length or hex characters are invalid.
    pub fn from_hex(hex: &str) -> Result<Self, DigestParseError> {
        decode_lower_hex::<64>(hex).map(Self)
    }
}

impl fmt::Display for Sha512Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// 64-byte SHA3-512 digest value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Sha3_512Digest([u8; 64]);

impl Sha3_512Digest {
    /// Construct from raw 64-byte digest output.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 64]) -> Self {
        Self(bytes)
    }

    /// Borrow the raw 64-byte digest.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 64] {
        &self.0
    }

    /// Format as a 128-character lowercase hex string.
    #[must_use]
    pub fn to_hex(&self) -> String {
        encode_lower_hex(&self.0)
    }

    /// Parse a strict 128-character lowercase hex string.
    ///
    /// # Errors
    ///
    /// Returns [`DigestParseError`] if length or hex characters are invalid.
    pub fn from_hex(hex: &str) -> Result<Self, DigestParseError> {
        decode_lower_hex::<64>(hex).map(Self)
    }
}

impl fmt::Display for Sha3_512Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(6)]
    #[kani::solver(cadical)]
    fn digest_byte_hex_roundtrip() {
        let b: u8 = kani::any();
        let bytes = [b];
        let hex = encode_lower_hex(&bytes);
        let decoded = decode_lower_hex::<1>(&hex);
        assert_eq!(decoded, Ok([b]));
        kani::cover!(b == 0x00 && decoded == Ok([0x00]));
        kani::cover!(b == 0xaf && decoded == Ok([0xaf]));
    }

    #[kani::proof]
    #[kani::unwind(4)]
    #[kani::solver(cadical)]
    fn digest_nibble_rejects_uppercase_and_non_hex() {
        let b: u8 = kani::any();
        let res = decode_nibble(b, 0);
        if b.is_ascii_digit() || (b'a'..=b'f').contains(&b) {
            assert!(res.is_ok());
        } else {
            assert_eq!(res, Err(DigestParseError::InvalidHexByte { index: 0 }));
        }
        kani::cover!(res.is_ok() && b.is_ascii_digit());
        kani::cover!(res.is_ok() && (b'a'..=b'f').contains(&b));
        kani::cover!(res.is_err() && (b'A'..=b'F').contains(&b));
        kani::cover!(res.is_err() && !b.is_ascii_hexdigit());
    }
}

#[cfg(test)]
mod tests {
    use alloc::format;

    use super::*;

    #[test]
    fn sha256_sha512_and_sha3_512_round_trip_hex() -> Result<(), DigestParseError> {
        let h256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let d256 = Sha256Digest::from_hex(h256)?;
        assert_eq!(d256.to_hex(), h256);
        assert_eq!(format!("{d256}"), h256);
        assert_eq!(Sha256Digest::from_bytes(*d256.as_bytes()), d256);
        assert_eq!(
            Sha256Digest::from_hex("abcd"),
            Err(DigestParseError::InvalidLength {
                expected: 64,
                actual: 4,
            })
        );
        assert_eq!(
            format!(
                "{}",
                DigestParseError::InvalidLength {
                    expected: 64,
                    actual: 4,
                }
            ),
            "digest length mismatch: expected 64 hex chars, got 4"
        );
        assert_eq!(
            Sha256Digest::from_hex(
                "0123456789ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef"
            ),
            Err(DigestParseError::InvalidHexByte { index: 10 })
        );
        assert_eq!(
            Sha256Digest::from_hex(
                "0123456789aBCDEF0123456789abcdef0123456789abcdef0123456789abcdef"
            ),
            Err(DigestParseError::InvalidHexByte { index: 11 })
        );
        assert_eq!(
            format!("{}", DigestParseError::InvalidHexByte { index: 10 }),
            "invalid lowercase hex byte at index 10"
        );

        let h384 = format!("{h256}0123456789abcdef0123456789abcdef");
        let d384 = Sha384Digest::from_hex(&h384)?;
        assert_eq!(d384.to_hex(), h384);
        assert_eq!(format!("{d384}"), h384);
        assert_eq!(Sha384Digest::from_bytes(*d384.as_bytes()), d384);
        assert_eq!(
            Sha384Digest::from_hex("abcd"),
            Err(DigestParseError::InvalidLength {
                expected: 96,
                actual: 4,
            })
        );

        let h512 = format!("{h256}{h256}");
        let d512 = Sha512Digest::from_hex(&h512)?;
        assert_eq!(d512.to_hex(), h512);
        assert_eq!(format!("{d512}"), h512);
        assert_eq!(Sha512Digest::from_bytes(*d512.as_bytes()), d512);

        let d3 = Sha3_512Digest::from_hex(&h512)?;
        assert_eq!(d3.to_hex(), h512);
        assert_eq!(format!("{d3}"), h512);
        assert_eq!(Sha3_512Digest::from_bytes(*d3.as_bytes()), d3);
        Ok(())
    }

    #[derive(Clone, Copy)]
    struct RegisteredDomain {
        profile_name: &'static str,
        prefix_name: &'static str,
        tag_name: &'static str,
        profile: &'static str,
        prefix: &'static [u8],
        tag: DomainTag<'static>,
    }

    #[test]
    fn domain_separation_prefixes_match_profile_labels_and_are_prefix_free() {
        let entries: &[RegisteredDomain] = &[
            RegisteredDomain {
                profile_name: "PLAN_CANONICAL_DIGEST_PROFILE",
                prefix_name: "DOMAIN_PLAN_CANONICAL_SHA512",
                tag_name: "DOMAIN_PLAN_CANONICAL_SHA512_TAG",
                profile: PLAN_CANONICAL_DIGEST_PROFILE,
                prefix: DOMAIN_PLAN_CANONICAL_SHA512,
                tag: DOMAIN_PLAN_CANONICAL_SHA512_TAG,
            },
            RegisteredDomain {
                profile_name: "CAS_OBJECT_DIGEST_PROFILE",
                prefix_name: "DOMAIN_CAS_OBJECT_SHA256",
                tag_name: "DOMAIN_CAS_OBJECT_SHA256_TAG",
                profile: CAS_OBJECT_DIGEST_PROFILE,
                prefix: DOMAIN_CAS_OBJECT_SHA256,
                tag: DOMAIN_CAS_OBJECT_SHA256_TAG,
            },
            RegisteredDomain {
                profile_name: "EVIDENCE_OUTER_SIGNING_V1_PROFILE",
                prefix_name: "DOMAIN_EVIDENCE_OUTER_SIGNING_V1",
                tag_name: "DOMAIN_EVIDENCE_OUTER_SIGNING_V1_TAG",
                profile: EVIDENCE_OUTER_SIGNING_V1_PROFILE,
                prefix: DOMAIN_EVIDENCE_OUTER_SIGNING_V1,
                tag: DOMAIN_EVIDENCE_OUTER_SIGNING_V1_TAG,
            },
            RegisteredDomain {
                profile_name: "ROTATION_WAL_ACTIVE_DIGEST_PROFILE",
                prefix_name: "DOMAIN_ROTATION_WAL_ACTIVE_SHA256",
                tag_name: "DOMAIN_ROTATION_WAL_ACTIVE_SHA256_TAG",
                profile: ROTATION_WAL_ACTIVE_DIGEST_PROFILE,
                prefix: DOMAIN_ROTATION_WAL_ACTIVE_SHA256,
                tag: DOMAIN_ROTATION_WAL_ACTIVE_SHA256_TAG,
            },
            RegisteredDomain {
                profile_name: "ROTATION_WAL_SEALED_PREV_DIGEST_PROFILE",
                prefix_name: "DOMAIN_ROTATION_WAL_SEALED_PREV_SHA256",
                tag_name: "DOMAIN_ROTATION_WAL_SEALED_PREV_SHA256_TAG",
                profile: ROTATION_WAL_SEALED_PREV_DIGEST_PROFILE,
                prefix: DOMAIN_ROTATION_WAL_SEALED_PREV_SHA256,
                tag: DOMAIN_ROTATION_WAL_SEALED_PREV_SHA256_TAG,
            },
            RegisteredDomain {
                profile_name: "ROTATION_WAL_SEALED_NEXT_DIGEST_PROFILE",
                prefix_name: "DOMAIN_ROTATION_WAL_SEALED_NEXT_SHA256",
                tag_name: "DOMAIN_ROTATION_WAL_SEALED_NEXT_SHA256_TAG",
                profile: ROTATION_WAL_SEALED_NEXT_DIGEST_PROFILE,
                prefix: DOMAIN_ROTATION_WAL_SEALED_NEXT_SHA256,
                tag: DOMAIN_ROTATION_WAL_SEALED_NEXT_SHA256_TAG,
            },
            RegisteredDomain {
                profile_name: "JOURNAL_PREFIX_FINGERPRINT_DIGEST_PROFILE",
                prefix_name: "DOMAIN_JOURNAL_PREFIX_FINGERPRINT_SHA256",
                tag_name: "DOMAIN_JOURNAL_PREFIX_FINGERPRINT_SHA256_TAG",
                profile: JOURNAL_PREFIX_FINGERPRINT_DIGEST_PROFILE,
                prefix: DOMAIN_JOURNAL_PREFIX_FINGERPRINT_SHA256,
                tag: DOMAIN_JOURNAL_PREFIX_FINGERPRINT_SHA256_TAG,
            },
            RegisteredDomain {
                profile_name: "JOURNAL_CHUNK_FINGERPRINT_DIGEST_PROFILE",
                prefix_name: "DOMAIN_JOURNAL_CHUNK_FINGERPRINT_SHA256",
                tag_name: "DOMAIN_JOURNAL_CHUNK_FINGERPRINT_SHA256_TAG",
                profile: JOURNAL_CHUNK_FINGERPRINT_DIGEST_PROFILE,
                prefix: DOMAIN_JOURNAL_CHUNK_FINGERPRINT_SHA256,
                tag: DOMAIN_JOURNAL_CHUNK_FINGERPRINT_SHA256_TAG,
            },
            RegisteredDomain {
                profile_name: "AUTHZ_INPUT_DIGEST_PROFILE",
                prefix_name: "DOMAIN_AUTHZ_INPUT_SHA256",
                tag_name: "DOMAIN_AUTHZ_INPUT_SHA256_TAG",
                profile: AUTHZ_INPUT_DIGEST_PROFILE,
                prefix: DOMAIN_AUTHZ_INPUT_SHA256,
                tag: DOMAIN_AUTHZ_INPUT_SHA256_TAG,
            },
            RegisteredDomain {
                profile_name: "AUTHZ_POLICY_SNAPSHOT_DIGEST_PROFILE",
                prefix_name: "DOMAIN_AUTHZ_POLICY_SNAPSHOT_SHA256",
                tag_name: "DOMAIN_AUTHZ_POLICY_SNAPSHOT_SHA256_TAG",
                profile: AUTHZ_POLICY_SNAPSHOT_DIGEST_PROFILE,
                prefix: DOMAIN_AUTHZ_POLICY_SNAPSHOT_SHA256,
                tag: DOMAIN_AUTHZ_POLICY_SNAPSHOT_SHA256_TAG,
            },
            RegisteredDomain {
                profile_name: "AUTHZ_SCHEMA_SNAPSHOT_DIGEST_PROFILE",
                prefix_name: "DOMAIN_AUTHZ_SCHEMA_SNAPSHOT_SHA256",
                tag_name: "DOMAIN_AUTHZ_SCHEMA_SNAPSHOT_SHA256_TAG",
                profile: AUTHZ_SCHEMA_SNAPSHOT_DIGEST_PROFILE,
                prefix: DOMAIN_AUTHZ_SCHEMA_SNAPSHOT_SHA256,
                tag: DOMAIN_AUTHZ_SCHEMA_SNAPSHOT_SHA256_TAG,
            },
            RegisteredDomain {
                profile_name: "AUTHZ_ENTITIES_SNAPSHOT_DIGEST_PROFILE",
                prefix_name: "DOMAIN_AUTHZ_ENTITIES_SNAPSHOT_SHA256",
                tag_name: "DOMAIN_AUTHZ_ENTITIES_SNAPSHOT_SHA256_TAG",
                profile: AUTHZ_ENTITIES_SNAPSHOT_DIGEST_PROFILE,
                prefix: DOMAIN_AUTHZ_ENTITIES_SNAPSHOT_SHA256,
                tag: DOMAIN_AUTHZ_ENTITIES_SNAPSHOT_SHA256_TAG,
            },
            RegisteredDomain {
                profile_name: "POLICY_REVISION_CONTENT_DIGEST_PROFILE",
                prefix_name: "DOMAIN_POLICY_REVISION_CONTENT_SHA256",
                tag_name: "DOMAIN_POLICY_REVISION_CONTENT_SHA256_TAG",
                profile: POLICY_REVISION_CONTENT_DIGEST_PROFILE,
                prefix: DOMAIN_POLICY_REVISION_CONTENT_SHA256,
                tag: DOMAIN_POLICY_REVISION_CONTENT_SHA256_TAG,
            },
            RegisteredDomain {
                profile_name: "POLICY_EFFECTIVE_VALUE_DIGEST_PROFILE",
                prefix_name: "DOMAIN_POLICY_EFFECTIVE_VALUE_SHA256",
                tag_name: "DOMAIN_POLICY_EFFECTIVE_VALUE_SHA256_TAG",
                profile: POLICY_EFFECTIVE_VALUE_DIGEST_PROFILE,
                prefix: DOMAIN_POLICY_EFFECTIVE_VALUE_SHA256,
                tag: DOMAIN_POLICY_EFFECTIVE_VALUE_SHA256_TAG,
            },
            RegisteredDomain {
                profile_name: "POLICY_OWNERSHIP_LEDGER_DIGEST_PROFILE",
                prefix_name: "DOMAIN_POLICY_OWNERSHIP_LEDGER_SHA256",
                tag_name: "DOMAIN_POLICY_OWNERSHIP_LEDGER_SHA256_TAG",
                profile: POLICY_OWNERSHIP_LEDGER_DIGEST_PROFILE,
                prefix: DOMAIN_POLICY_OWNERSHIP_LEDGER_SHA256,
                tag: DOMAIN_POLICY_OWNERSHIP_LEDGER_SHA256_TAG,
            },
            RegisteredDomain {
                profile_name: "POLICY_DELETION_RECEIPT_DIGEST_PROFILE",
                prefix_name: "DOMAIN_POLICY_DELETION_RECEIPT_SHA256",
                tag_name: "DOMAIN_POLICY_DELETION_RECEIPT_SHA256_TAG",
                profile: POLICY_DELETION_RECEIPT_DIGEST_PROFILE,
                prefix: DOMAIN_POLICY_DELETION_RECEIPT_SHA256,
                tag: DOMAIN_POLICY_DELETION_RECEIPT_SHA256_TAG,
            },
            RegisteredDomain {
                profile_name: "POLICY_COMPLIANCE_EXPORT_DIGEST_PROFILE",
                prefix_name: "DOMAIN_POLICY_COMPLIANCE_EXPORT_SHA256",
                tag_name: "DOMAIN_POLICY_COMPLIANCE_EXPORT_SHA256_TAG",
                profile: POLICY_COMPLIANCE_EXPORT_DIGEST_PROFILE,
                prefix: DOMAIN_POLICY_COMPLIANCE_EXPORT_SHA256,
                tag: DOMAIN_POLICY_COMPLIANCE_EXPORT_SHA256_TAG,
            },
            RegisteredDomain {
                profile_name: "POLICY_OSCAL_UUID_DIGEST_PROFILE",
                prefix_name: "DOMAIN_POLICY_OSCAL_UUID_SHA256",
                tag_name: "DOMAIN_POLICY_OSCAL_UUID_SHA256_TAG",
                profile: POLICY_OSCAL_UUID_DIGEST_PROFILE,
                prefix: DOMAIN_POLICY_OSCAL_UUID_SHA256,
                tag: DOMAIN_POLICY_OSCAL_UUID_SHA256_TAG,
            },
            RegisteredDomain {
                profile_name: "POLICY_AUTOCORRECT_AUTH_DIGEST_PROFILE",
                prefix_name: "DOMAIN_POLICY_AUTOCORRECT_AUTH_SHA256",
                tag_name: "DOMAIN_POLICY_AUTOCORRECT_AUTH_SHA256_TAG",
                profile: POLICY_AUTOCORRECT_AUTH_DIGEST_PROFILE,
                prefix: DOMAIN_POLICY_AUTOCORRECT_AUTH_SHA256,
                tag: DOMAIN_POLICY_AUTOCORRECT_AUTH_SHA256_TAG,
            },
            RegisteredDomain {
                profile_name: "POLICY_DESIRED_SCOPE_DIGEST_PROFILE",
                prefix_name: "DOMAIN_POLICY_DESIRED_SCOPE_SHA256",
                tag_name: "DOMAIN_POLICY_DESIRED_SCOPE_SHA256_TAG",
                profile: POLICY_DESIRED_SCOPE_DIGEST_PROFILE,
                prefix: DOMAIN_POLICY_DESIRED_SCOPE_SHA256,
                tag: DOMAIN_POLICY_DESIRED_SCOPE_SHA256_TAG,
            },
            RegisteredDomain {
                profile_name: "POLICY_DISTRIBUTION_RIGHTS_DIGEST_PROFILE",
                prefix_name: "DOMAIN_POLICY_DISTRIBUTION_RIGHTS_SHA256",
                tag_name: "DOMAIN_POLICY_DISTRIBUTION_RIGHTS_SHA256_TAG",
                profile: POLICY_DISTRIBUTION_RIGHTS_DIGEST_PROFILE,
                prefix: DOMAIN_POLICY_DISTRIBUTION_RIGHTS_SHA256,
                tag: DOMAIN_POLICY_DISTRIBUTION_RIGHTS_SHA256_TAG,
            },
            RegisteredDomain {
                profile_name: "POLICY_COMPLIANCE_MANIFEST_DIGEST_PROFILE",
                prefix_name: "DOMAIN_POLICY_COMPLIANCE_MANIFEST_SHA256",
                tag_name: "DOMAIN_POLICY_COMPLIANCE_MANIFEST_SHA256_TAG",
                profile: POLICY_COMPLIANCE_MANIFEST_DIGEST_PROFILE,
                prefix: DOMAIN_POLICY_COMPLIANCE_MANIFEST_SHA256,
                tag: DOMAIN_POLICY_COMPLIANCE_MANIFEST_SHA256_TAG,
            },
            RegisteredDomain {
                profile_name: "POLICY_PARTIAL_ORDER_DIGEST_PROFILE",
                prefix_name: "DOMAIN_POLICY_PARTIAL_ORDER_SHA256",
                tag_name: "DOMAIN_POLICY_PARTIAL_ORDER_SHA256_TAG",
                profile: POLICY_PARTIAL_ORDER_DIGEST_PROFILE,
                prefix: DOMAIN_POLICY_PARTIAL_ORDER_SHA256,
                tag: DOMAIN_POLICY_PARTIAL_ORDER_SHA256_TAG,
            },
            RegisteredDomain {
                profile_name: "POLICY_COMPLIANCE_ASSESSMENT_PLAN_DIGEST_PROFILE",
                prefix_name: "DOMAIN_POLICY_COMPLIANCE_ASSESSMENT_PLAN_SHA256",
                tag_name: "DOMAIN_POLICY_COMPLIANCE_ASSESSMENT_PLAN_SHA256_TAG",
                profile: POLICY_COMPLIANCE_ASSESSMENT_PLAN_DIGEST_PROFILE,
                prefix: DOMAIN_POLICY_COMPLIANCE_ASSESSMENT_PLAN_SHA256,
                tag: DOMAIN_POLICY_COMPLIANCE_ASSESSMENT_PLAN_SHA256_TAG,
            },
            RegisteredDomain {
                profile_name: "POLICY_LEGAL_HOLD_SNAPSHOT_DIGEST_PROFILE",
                prefix_name: "DOMAIN_POLICY_LEGAL_HOLD_SNAPSHOT_SHA256",
                tag_name: "DOMAIN_POLICY_LEGAL_HOLD_SNAPSHOT_SHA256_TAG",
                profile: POLICY_LEGAL_HOLD_SNAPSHOT_DIGEST_PROFILE,
                prefix: DOMAIN_POLICY_LEGAL_HOLD_SNAPSHOT_SHA256,
                tag: DOMAIN_POLICY_LEGAL_HOLD_SNAPSHOT_SHA256_TAG,
            },
            RegisteredDomain {
                profile_name: "POLICY_SCOPE_TREE_DIGEST_PROFILE",
                prefix_name: "DOMAIN_POLICY_SCOPE_TREE_SHA256",
                tag_name: "DOMAIN_POLICY_SCOPE_TREE_SHA256_TAG",
                profile: POLICY_SCOPE_TREE_DIGEST_PROFILE,
                prefix: DOMAIN_POLICY_SCOPE_TREE_SHA256,
                tag: DOMAIN_POLICY_SCOPE_TREE_SHA256_TAG,
            },
            RegisteredDomain {
                profile_name: "POLICY_RETENTION_PROVENANCE_DIGEST_PROFILE",
                prefix_name: "DOMAIN_POLICY_RETENTION_PROVENANCE_SHA256",
                tag_name: "DOMAIN_POLICY_RETENTION_PROVENANCE_SHA256_TAG",
                profile: POLICY_RETENTION_PROVENANCE_DIGEST_PROFILE,
                prefix: DOMAIN_POLICY_RETENTION_PROVENANCE_SHA256,
                tag: DOMAIN_POLICY_RETENTION_PROVENANCE_SHA256_TAG,
            },
            RegisteredDomain {
                profile_name: "POLICY_COMPLIANCE_CHECK_CONTENT_DIGEST_PROFILE",
                prefix_name: "DOMAIN_POLICY_COMPLIANCE_CHECK_CONTENT_SHA256",
                tag_name: "DOMAIN_POLICY_COMPLIANCE_CHECK_CONTENT_SHA256_TAG",
                profile: POLICY_COMPLIANCE_CHECK_CONTENT_DIGEST_PROFILE,
                prefix: DOMAIN_POLICY_COMPLIANCE_CHECK_CONTENT_SHA256,
                tag: DOMAIN_POLICY_COMPLIANCE_CHECK_CONTENT_SHA256_TAG,
            },
            RegisteredDomain {
                profile_name: "POLICY_COMPLIANCE_EXPORT_CONTENT_DIGEST_PROFILE",
                prefix_name: "DOMAIN_POLICY_COMPLIANCE_EXPORT_CONTENT_SHA256",
                tag_name: "DOMAIN_POLICY_COMPLIANCE_EXPORT_CONTENT_SHA256_TAG",
                profile: POLICY_COMPLIANCE_EXPORT_CONTENT_DIGEST_PROFILE,
                prefix: DOMAIN_POLICY_COMPLIANCE_EXPORT_CONTENT_SHA256,
                tag: DOMAIN_POLICY_COMPLIANCE_EXPORT_CONTENT_SHA256_TAG,
            },
            RegisteredDomain {
                profile_name: "POLICY_ASSIGNMENT_SET_DIGEST_PROFILE",
                prefix_name: "DOMAIN_POLICY_ASSIGNMENT_SET_SHA256",
                tag_name: "DOMAIN_POLICY_ASSIGNMENT_SET_SHA256_TAG",
                profile: POLICY_ASSIGNMENT_SET_DIGEST_PROFILE,
                prefix: DOMAIN_POLICY_ASSIGNMENT_SET_SHA256,
                tag: DOMAIN_POLICY_ASSIGNMENT_SET_SHA256_TAG,
            },
            RegisteredDomain {
                profile_name: "POLICY_PRUNE_APPLY_TOKEN_DIGEST_PROFILE",
                prefix_name: "DOMAIN_POLICY_PRUNE_APPLY_TOKEN_SHA256",
                tag_name: "DOMAIN_POLICY_PRUNE_APPLY_TOKEN_SHA256_TAG",
                profile: POLICY_PRUNE_APPLY_TOKEN_DIGEST_PROFILE,
                prefix: DOMAIN_POLICY_PRUNE_APPLY_TOKEN_SHA256,
                tag: DOMAIN_POLICY_PRUNE_APPLY_TOKEN_SHA256_TAG,
            },
            RegisteredDomain {
                profile_name: "PATCH_CATALOG_ARTIFACTS_ROOT_DIGEST_PROFILE",
                prefix_name: "DOMAIN_PATCH_CATALOG_ARTIFACTS_ROOT_SHA256",
                tag_name: "DOMAIN_PATCH_CATALOG_ARTIFACTS_ROOT_SHA256_TAG",
                profile: PATCH_CATALOG_ARTIFACTS_ROOT_DIGEST_PROFILE,
                prefix: DOMAIN_PATCH_CATALOG_ARTIFACTS_ROOT_SHA256,
                tag: DOMAIN_PATCH_CATALOG_ARTIFACTS_ROOT_SHA256_TAG,
            },
            RegisteredDomain {
                profile_name: "PATCH_CATALOG_ARTIFACT_ENTRY_DIGEST_PROFILE",
                prefix_name: "DOMAIN_PATCH_CATALOG_ARTIFACT_ENTRY_SHA256",
                tag_name: "DOMAIN_PATCH_CATALOG_ARTIFACT_ENTRY_SHA256_TAG",
                profile: PATCH_CATALOG_ARTIFACT_ENTRY_DIGEST_PROFILE,
                prefix: DOMAIN_PATCH_CATALOG_ARTIFACT_ENTRY_SHA256,
                tag: DOMAIN_PATCH_CATALOG_ARTIFACT_ENTRY_SHA256_TAG,
            },
            RegisteredDomain {
                profile_name: "PATCH_CATALOG_SNAPSHOT_CONTENT_DIGEST_PROFILE",
                prefix_name: "DOMAIN_PATCH_CATALOG_SNAPSHOT_CONTENT_SHA256",
                tag_name: "DOMAIN_PATCH_CATALOG_SNAPSHOT_CONTENT_SHA256_TAG",
                profile: PATCH_CATALOG_SNAPSHOT_CONTENT_DIGEST_PROFILE,
                prefix: DOMAIN_PATCH_CATALOG_SNAPSHOT_CONTENT_SHA256,
                tag: DOMAIN_PATCH_CATALOG_SNAPSHOT_CONTENT_SHA256_TAG,
            },
            RegisteredDomain {
                profile_name: "PATCH_COHORT_DIGEST_PROFILE",
                prefix_name: "DOMAIN_PATCH_COHORT_SHA256",
                tag_name: "DOMAIN_PATCH_COHORT_SHA256_TAG",
                profile: PATCH_COHORT_DIGEST_PROFILE,
                prefix: DOMAIN_PATCH_COHORT_SHA256,
                tag: DOMAIN_PATCH_COHORT_SHA256_TAG,
            },
            RegisteredDomain {
                profile_name: "PATCH_PINNED_TIMEZONE_RULES_DIGEST_PROFILE",
                prefix_name: "DOMAIN_PATCH_PINNED_TIMEZONE_RULES_SHA256",
                tag_name: "DOMAIN_PATCH_PINNED_TIMEZONE_RULES_SHA256_TAG",
                profile: PATCH_PINNED_TIMEZONE_RULES_DIGEST_PROFILE,
                prefix: DOMAIN_PATCH_PINNED_TIMEZONE_RULES_SHA256,
                tag: DOMAIN_PATCH_PINNED_TIMEZONE_RULES_SHA256_TAG,
            },
            RegisteredDomain {
                profile_name: "PATCH_WINDOW_REGISTRY_DIGEST_PROFILE",
                prefix_name: "DOMAIN_PATCH_WINDOW_REGISTRY_SHA256",
                tag_name: "DOMAIN_PATCH_WINDOW_REGISTRY_SHA256_TAG",
                profile: PATCH_WINDOW_REGISTRY_DIGEST_PROFILE,
                prefix: DOMAIN_PATCH_WINDOW_REGISTRY_SHA256,
                tag: DOMAIN_PATCH_WINDOW_REGISTRY_SHA256_TAG,
            },
            RegisteredDomain {
                profile_name: "PATCH_CAMPAIGN_STRUCTURE_DIGEST_PROFILE",
                prefix_name: "DOMAIN_PATCH_CAMPAIGN_STRUCTURE_SHA256",
                tag_name: "DOMAIN_PATCH_CAMPAIGN_STRUCTURE_SHA256_TAG",
                profile: PATCH_CAMPAIGN_STRUCTURE_DIGEST_PROFILE,
                prefix: DOMAIN_PATCH_CAMPAIGN_STRUCTURE_SHA256,
                tag: DOMAIN_PATCH_CAMPAIGN_STRUCTURE_SHA256_TAG,
            },
            RegisteredDomain {
                profile_name: "PATCH_FLOOR_ANCHOR_STATE_DIGEST_PROFILE",
                prefix_name: "DOMAIN_PATCH_FLOOR_ANCHOR_STATE_SHA256",
                tag_name: "DOMAIN_PATCH_FLOOR_ANCHOR_STATE_SHA256_TAG",
                profile: PATCH_FLOOR_ANCHOR_STATE_DIGEST_PROFILE,
                prefix: DOMAIN_PATCH_FLOOR_ANCHOR_STATE_SHA256,
                tag: DOMAIN_PATCH_FLOOR_ANCHOR_STATE_SHA256_TAG,
            },
            RegisteredDomain {
                profile_name: "PATCH_FLOOR_ANCHOR_HISTORY_DIGEST_PROFILE",
                prefix_name: "DOMAIN_PATCH_FLOOR_ANCHOR_HISTORY_SHA256",
                tag_name: "DOMAIN_PATCH_FLOOR_ANCHOR_HISTORY_SHA256_TAG",
                profile: PATCH_FLOOR_ANCHOR_HISTORY_DIGEST_PROFILE,
                prefix: DOMAIN_PATCH_FLOOR_ANCHOR_HISTORY_SHA256,
                tag: DOMAIN_PATCH_FLOOR_ANCHOR_HISTORY_SHA256_TAG,
            },
            RegisteredDomain {
                profile_name: "PATCH_REVOCATION_ARCHIVE_STATE_DIGEST_PROFILE",
                prefix_name: "DOMAIN_PATCH_REVOCATION_ARCHIVE_STATE_SHA256",
                tag_name: "DOMAIN_PATCH_REVOCATION_ARCHIVE_STATE_SHA256_TAG",
                profile: PATCH_REVOCATION_ARCHIVE_STATE_DIGEST_PROFILE,
                prefix: DOMAIN_PATCH_REVOCATION_ARCHIVE_STATE_SHA256,
                tag: DOMAIN_PATCH_REVOCATION_ARCHIVE_STATE_SHA256_TAG,
            },
            RegisteredDomain {
                profile_name: "PATCH_REVOCATION_ARCHIVE_HISTORY_DIGEST_PROFILE",
                prefix_name: "DOMAIN_PATCH_REVOCATION_ARCHIVE_HISTORY_SHA256",
                tag_name: "DOMAIN_PATCH_REVOCATION_ARCHIVE_HISTORY_SHA256_TAG",
                profile: PATCH_REVOCATION_ARCHIVE_HISTORY_DIGEST_PROFILE,
                prefix: DOMAIN_PATCH_REVOCATION_ARCHIVE_HISTORY_SHA256,
                tag: DOMAIN_PATCH_REVOCATION_ARCHIVE_HISTORY_SHA256_TAG,
            },
            RegisteredDomain {
                profile_name: "PATCH_COMPLIANCE_CHECK_DIGEST_PROFILE",
                prefix_name: "DOMAIN_PATCH_COMPLIANCE_CHECK_SHA256",
                tag_name: "DOMAIN_PATCH_COMPLIANCE_CHECK_SHA256_TAG",
                profile: PATCH_COMPLIANCE_CHECK_DIGEST_PROFILE,
                prefix: DOMAIN_PATCH_COMPLIANCE_CHECK_SHA256,
                tag: DOMAIN_PATCH_COMPLIANCE_CHECK_SHA256_TAG,
            },
            RegisteredDomain {
                profile_name: "PATCH_COMPLIANCE_ROLLUP_DIGEST_PROFILE",
                prefix_name: "DOMAIN_PATCH_COMPLIANCE_ROLLUP_SHA256",
                tag_name: "DOMAIN_PATCH_COMPLIANCE_ROLLUP_SHA256_TAG",
                profile: PATCH_COMPLIANCE_ROLLUP_DIGEST_PROFILE,
                prefix: DOMAIN_PATCH_COMPLIANCE_ROLLUP_SHA256,
                tag: DOMAIN_PATCH_COMPLIANCE_ROLLUP_SHA256_TAG,
            },
            RegisteredDomain {
                profile_name: "HOST_POLICY_VALUE_DIGEST_PROFILE",
                prefix_name: "DOMAIN_HOST_POLICY_VALUE_SHA512",
                tag_name: "DOMAIN_HOST_POLICY_VALUE_SHA512_TAG",
                profile: HOST_POLICY_VALUE_DIGEST_PROFILE,
                prefix: DOMAIN_HOST_POLICY_VALUE_SHA512,
                tag: DOMAIN_HOST_POLICY_VALUE_SHA512_TAG,
            },
            RegisteredDomain {
                profile_name: "HOST_REFUSAL_EVIDENCE_DIGEST_PROFILE",
                prefix_name: "DOMAIN_HOST_REFUSAL_EVIDENCE_SHA512",
                tag_name: "DOMAIN_HOST_REFUSAL_EVIDENCE_SHA512_TAG",
                profile: HOST_REFUSAL_EVIDENCE_DIGEST_PROFILE,
                prefix: DOMAIN_HOST_REFUSAL_EVIDENCE_SHA512,
                tag: DOMAIN_HOST_REFUSAL_EVIDENCE_SHA512_TAG,
            },
            RegisteredDomain {
                profile_name: "HOST_STEP_COMMITMENT_DIGEST_PROFILE",
                prefix_name: "DOMAIN_HOST_STEP_COMMITMENT_SHA512",
                tag_name: "DOMAIN_HOST_STEP_COMMITMENT_SHA512_TAG",
                profile: HOST_STEP_COMMITMENT_DIGEST_PROFILE,
                prefix: DOMAIN_HOST_STEP_COMMITMENT_SHA512,
                tag: DOMAIN_HOST_STEP_COMMITMENT_SHA512_TAG,
            },
            RegisteredDomain {
                profile_name: "ANCHOR_CHECKPOINT_DIGEST_PROFILE",
                prefix_name: "DOMAIN_ANCHOR_CHECKPOINT_DIGEST_SHA512",
                tag_name: "DOMAIN_ANCHOR_CHECKPOINT_DIGEST_SHA512_TAG",
                profile: ANCHOR_CHECKPOINT_DIGEST_PROFILE,
                prefix: DOMAIN_ANCHOR_CHECKPOINT_DIGEST_SHA512,
                tag: DOMAIN_ANCHOR_CHECKPOINT_DIGEST_SHA512_TAG,
            },
            RegisteredDomain {
                profile_name: "BOUND_ANCHOR_KEY_SHA512_PROFILE",
                prefix_name: "DOMAIN_BOUND_ANCHOR_KEY_SHA512",
                tag_name: "DOMAIN_BOUND_ANCHOR_KEY_SHA512_TAG",
                profile: BOUND_ANCHOR_KEY_SHA512_PROFILE,
                prefix: DOMAIN_BOUND_ANCHOR_KEY_SHA512,
                tag: DOMAIN_BOUND_ANCHOR_KEY_SHA512_TAG,
            },
            RegisteredDomain {
                profile_name: "BOUND_GOVERNANCE_KEY_SHA512_PROFILE",
                prefix_name: "DOMAIN_BOUND_GOVERNANCE_KEY_SHA512",
                tag_name: "DOMAIN_BOUND_GOVERNANCE_KEY_SHA512_TAG",
                profile: BOUND_GOVERNANCE_KEY_SHA512_PROFILE,
                prefix: DOMAIN_BOUND_GOVERNANCE_KEY_SHA512,
                tag: DOMAIN_BOUND_GOVERNANCE_KEY_SHA512_TAG,
            },
            RegisteredDomain {
                profile_name: "HIGHWATER_RESET_AUDIT_SHA512_PROFILE",
                prefix_name: "DOMAIN_HIGHWATER_RESET_AUDIT_SHA512",
                tag_name: "DOMAIN_HIGHWATER_RESET_AUDIT_SHA512_TAG",
                profile: HIGHWATER_RESET_AUDIT_SHA512_PROFILE,
                prefix: DOMAIN_HIGHWATER_RESET_AUDIT_SHA512,
                tag: DOMAIN_HIGHWATER_RESET_AUDIT_SHA512_TAG,
            },
            RegisteredDomain {
                profile_name: "AGENT_CARRIER_DIGEST_SHA256_PROFILE",
                prefix_name: "DOMAIN_AGENT_CARRIER_SHA256",
                tag_name: "DOMAIN_AGENT_CARRIER_SHA256_TAG",
                profile: AGENT_CARRIER_DIGEST_SHA256_PROFILE,
                prefix: DOMAIN_AGENT_CARRIER_SHA256,
                tag: DOMAIN_AGENT_CARRIER_SHA256_TAG,
            },
            RegisteredDomain {
                profile_name: "AGENT_CARRIER_DIGEST_SHA512_PROFILE",
                prefix_name: "DOMAIN_AGENT_CARRIER_SHA512",
                tag_name: "DOMAIN_AGENT_CARRIER_SHA512_TAG",
                profile: AGENT_CARRIER_DIGEST_SHA512_PROFILE,
                prefix: DOMAIN_AGENT_CARRIER_SHA512,
                tag: DOMAIN_AGENT_CARRIER_SHA512_TAG,
            },
            RegisteredDomain {
                profile_name: "CAS_CARRIER_DIGEST_SHA256_PROFILE",
                prefix_name: "DOMAIN_CAS_CARRIER_SHA256",
                tag_name: "DOMAIN_CAS_CARRIER_SHA256_TAG",
                profile: CAS_CARRIER_DIGEST_SHA256_PROFILE,
                prefix: DOMAIN_CAS_CARRIER_SHA256,
                tag: DOMAIN_CAS_CARRIER_SHA256_TAG,
            },
            RegisteredDomain {
                profile_name: "CAS_CARRIER_DIGEST_SHA512_PROFILE",
                prefix_name: "DOMAIN_CAS_CARRIER_SHA512",
                tag_name: "DOMAIN_CAS_CARRIER_SHA512_TAG",
                profile: CAS_CARRIER_DIGEST_SHA512_PROFILE,
                prefix: DOMAIN_CAS_CARRIER_SHA512,
                tag: DOMAIN_CAS_CARRIER_SHA512_TAG,
            },
            RegisteredDomain {
                profile_name: "CAS_CHUNK_DIGEST_PROFILE",
                prefix_name: "DOMAIN_CAS_CHUNK_SHA256",
                tag_name: "DOMAIN_CAS_CHUNK_SHA256_TAG",
                profile: CAS_CHUNK_DIGEST_PROFILE,
                prefix: DOMAIN_CAS_CHUNK_SHA256,
                tag: DOMAIN_CAS_CHUNK_SHA256_TAG,
            },
            RegisteredDomain {
                profile_name: "CAS_FILE_DIGEST_PROFILE",
                prefix_name: "DOMAIN_CAS_FILE_SHA256",
                tag_name: "DOMAIN_CAS_FILE_SHA256_TAG",
                profile: CAS_FILE_DIGEST_PROFILE,
                prefix: DOMAIN_CAS_FILE_SHA256,
                tag: DOMAIN_CAS_FILE_SHA256_TAG,
            },
            RegisteredDomain {
                profile_name: "CAS_NODE_DIGEST_PROFILE",
                prefix_name: "DOMAIN_CAS_NODE_SHA256",
                tag_name: "DOMAIN_CAS_NODE_SHA256_TAG",
                profile: CAS_NODE_DIGEST_PROFILE,
                prefix: DOMAIN_CAS_NODE_SHA256,
                tag: DOMAIN_CAS_NODE_SHA256_TAG,
            },
            RegisteredDomain {
                profile_name: "CAS_CHUNK_SHA512_DIGEST_PROFILE",
                prefix_name: "DOMAIN_CAS_CHUNK_SHA512",
                tag_name: "DOMAIN_CAS_CHUNK_SHA512_TAG",
                profile: CAS_CHUNK_SHA512_DIGEST_PROFILE,
                prefix: DOMAIN_CAS_CHUNK_SHA512,
                tag: DOMAIN_CAS_CHUNK_SHA512_TAG,
            },
            RegisteredDomain {
                profile_name: "CAS_FILE_SHA512_DIGEST_PROFILE",
                prefix_name: "DOMAIN_CAS_FILE_SHA512",
                tag_name: "DOMAIN_CAS_FILE_SHA512_TAG",
                profile: CAS_FILE_SHA512_DIGEST_PROFILE,
                prefix: DOMAIN_CAS_FILE_SHA512,
                tag: DOMAIN_CAS_FILE_SHA512_TAG,
            },
            RegisteredDomain {
                profile_name: "CAS_NODE_SHA512_DIGEST_PROFILE",
                prefix_name: "DOMAIN_CAS_NODE_SHA512",
                tag_name: "DOMAIN_CAS_NODE_SHA512_TAG",
                profile: CAS_NODE_SHA512_DIGEST_PROFILE,
                prefix: DOMAIN_CAS_NODE_SHA512,
                tag: DOMAIN_CAS_NODE_SHA512_TAG,
            },
            RegisteredDomain {
                profile_name: "SSH_ADAPTER_EVIDENCE_DIGEST_PROFILE",
                prefix_name: "DOMAIN_SSH_ADAPTER_EVIDENCE_SHA512",
                tag_name: "DOMAIN_SSH_ADAPTER_EVIDENCE_SHA512_TAG",
                profile: SSH_ADAPTER_EVIDENCE_DIGEST_PROFILE,
                prefix: DOMAIN_SSH_ADAPTER_EVIDENCE_SHA512,
                tag: DOMAIN_SSH_ADAPTER_EVIDENCE_SHA512_TAG,
            },
            RegisteredDomain {
                profile_name: "APP_UNPROTECTED_ENVELOPE_HEADER_PROFILE",
                prefix_name: "DOMAIN_APP_UNPROTECTED_ENVELOPE_HEADER",
                tag_name: "DOMAIN_APP_UNPROTECTED_ENVELOPE_HEADER_TAG",
                profile: APP_UNPROTECTED_ENVELOPE_HEADER_PROFILE,
                prefix: DOMAIN_APP_UNPROTECTED_ENVELOPE_HEADER,
                tag: DOMAIN_APP_UNPROTECTED_ENVELOPE_HEADER_TAG,
            },
            RegisteredDomain {
                profile_name: "APP_CLEAR_TENANT_ID_PROFILE",
                prefix_name: "DOMAIN_APP_CLEAR_TENANT_ID",
                tag_name: "DOMAIN_APP_CLEAR_TENANT_ID_TAG",
                profile: APP_CLEAR_TENANT_ID_PROFILE,
                prefix: DOMAIN_APP_CLEAR_TENANT_ID,
                tag: DOMAIN_APP_CLEAR_TENANT_ID_TAG,
            },
            RegisteredDomain {
                profile_name: "APP_CLEAR_PRINCIPAL_ID_PROFILE",
                prefix_name: "DOMAIN_APP_CLEAR_PRINCIPAL_ID",
                tag_name: "DOMAIN_APP_CLEAR_PRINCIPAL_ID_TAG",
                profile: APP_CLEAR_PRINCIPAL_ID_PROFILE,
                prefix: DOMAIN_APP_CLEAR_PRINCIPAL_ID,
                tag: DOMAIN_APP_CLEAR_PRINCIPAL_ID_TAG,
            },
            RegisteredDomain {
                profile_name: "APP_CLEAR_SHA256_PROFILE",
                prefix_name: "DOMAIN_APP_CLEAR_SHA256",
                tag_name: "DOMAIN_APP_CLEAR_SHA256_TAG",
                profile: APP_CLEAR_SHA256_PROFILE,
                prefix: DOMAIN_APP_CLEAR_SHA256,
                tag: DOMAIN_APP_CLEAR_SHA256_TAG,
            },
            RegisteredDomain {
                profile_name: "APP_CLEAR_SHA384_PROFILE",
                prefix_name: "DOMAIN_APP_CLEAR_SHA384",
                tag_name: "DOMAIN_APP_CLEAR_SHA384_TAG",
                profile: APP_CLEAR_SHA384_PROFILE,
                prefix: DOMAIN_APP_CLEAR_SHA384,
                tag: DOMAIN_APP_CLEAR_SHA384_TAG,
            },
            RegisteredDomain {
                profile_name: "APP_CLEAR_SHA512_PROFILE",
                prefix_name: "DOMAIN_APP_CLEAR_SHA512",
                tag_name: "DOMAIN_APP_CLEAR_SHA512_TAG",
                profile: APP_CLEAR_SHA512_PROFILE,
                prefix: DOMAIN_APP_CLEAR_SHA512,
                tag: DOMAIN_APP_CLEAR_SHA512_TAG,
            },
            RegisteredDomain {
                profile_name: "APP_CLEAR_SHA3_512_PROFILE",
                prefix_name: "DOMAIN_APP_CLEAR_SHA3_512",
                tag_name: "DOMAIN_APP_CLEAR_SHA3_512_TAG",
                profile: APP_CLEAR_SHA3_512_PROFILE,
                prefix: DOMAIN_APP_CLEAR_SHA3_512,
                tag: DOMAIN_APP_CLEAR_SHA3_512_TAG,
            },
            RegisteredDomain {
                profile_name: "APP_CLEAR_PAYLOAD_CLASS_PROFILE",
                prefix_name: "DOMAIN_APP_CLEAR_PAYLOAD_CLASS",
                tag_name: "DOMAIN_APP_CLEAR_PAYLOAD_CLASS_TAG",
                profile: APP_CLEAR_PAYLOAD_CLASS_PROFILE,
                prefix: DOMAIN_APP_CLEAR_PAYLOAD_CLASS,
                tag: DOMAIN_APP_CLEAR_PAYLOAD_CLASS_TAG,
            },
            RegisteredDomain {
                profile_name: "APP_CLEAR_PAYLOAD_MODE_PROFILE",
                prefix_name: "DOMAIN_APP_CLEAR_PAYLOAD_MODE",
                tag_name: "DOMAIN_APP_CLEAR_PAYLOAD_MODE_TAG",
                profile: APP_CLEAR_PAYLOAD_MODE_PROFILE,
                prefix: DOMAIN_APP_CLEAR_PAYLOAD_MODE,
                tag: DOMAIN_APP_CLEAR_PAYLOAD_MODE_TAG,
            },
            RegisteredDomain {
                profile_name: "APP_CLEAR_REQUIRED_SUITE_PROFILE",
                prefix_name: "DOMAIN_APP_CLEAR_REQUIRED_SUITE",
                tag_name: "DOMAIN_APP_CLEAR_REQUIRED_SUITE_TAG",
                profile: APP_CLEAR_REQUIRED_SUITE_PROFILE,
                prefix: DOMAIN_APP_CLEAR_REQUIRED_SUITE,
                tag: DOMAIN_APP_CLEAR_REQUIRED_SUITE_TAG,
            },
            RegisteredDomain {
                profile_name: "APP_CLEAR_U64_PROFILE",
                prefix_name: "DOMAIN_APP_CLEAR_U64",
                tag_name: "DOMAIN_APP_CLEAR_U64_TAG",
                profile: APP_CLEAR_U64_PROFILE,
                prefix: DOMAIN_APP_CLEAR_U64,
                tag: DOMAIN_APP_CLEAR_U64_TAG,
            },
            RegisteredDomain {
                profile_name: "APP_CLEAR_BOOL_PROFILE",
                prefix_name: "DOMAIN_APP_CLEAR_BOOL",
                tag_name: "DOMAIN_APP_CLEAR_BOOL_TAG",
                profile: APP_CLEAR_BOOL_PROFILE,
                prefix: DOMAIN_APP_CLEAR_BOOL,
                tag: DOMAIN_APP_CLEAR_BOOL_TAG,
            },
        ];

        for &entry in entries {
            let prefix_name = entry.prefix_name;
            let tag_name = entry.tag_name;
            let profile = entry.profile;
            let prefix = entry.prefix;
            let tag = entry.tag;
            assert!(
                entry.profile_name.ends_with("_PROFILE"),
                "profile constant `{}` must end with `_PROFILE`",
                entry.profile_name
            );
            assert!(
                prefix_name.starts_with("DOMAIN_"),
                "domain constant `{prefix_name}` must start with `DOMAIN_`"
            );
            assert_eq!(
                tag_name,
                format!("{prefix_name}_TAG"),
                "domain tag constant `{tag_name}` must match `{prefix_name}_TAG`"
            );
            assert_eq!(DomainTag::new(prefix), Ok(tag));
            assert_eq!(tag.as_bytes(), prefix);
            assert_eq!(prefix, format!("{profile}\0").as_bytes());
            assert_eq!(prefix.last(), Some(&0u8));
            assert!(!profile.as_bytes().contains(&0u8));
            // Enforce consistent colon-separated lowercase kebab-case naming with `munio:` prefix
            // and trailing version segment (`v<digits>`).
            let segments: alloc::vec::Vec<&str> = profile.split(':').collect();
            assert!(
                segments.len() >= 4,
                "domain profile `{profile}` must have at least 4 colon-separated segments"
            );
            assert_eq!(
                segments.first().copied(),
                Some("munio"),
                "domain profile `{profile}` must start with `munio:`"
            );
            for seg in &segments {
                assert!(
                    !seg.is_empty()
                        && seg
                            .bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'),
                    "domain profile `{profile}` segment `{seg}` must be non-empty lowercase ASCII alphanumeric/hyphen"
                );
            }
            let version_seg = segments.last().copied().unwrap_or("");
            assert!(
                version_seg.starts_with('v')
                    && version_seg.len() > 1
                    && version_seg.as_bytes()[1..].iter().all(u8::is_ascii_digit),
                "domain profile `{profile}` must end with version segment `v<digits>`"
            );
        }

        // Verify every visibility-qualified item in this module's production code is exhaustively
        // classified: public constants must follow the `DOMAIN_` / `*_PROFILE` naming conventions,
        // be registered in `entries`, and carry initializers matching their registered values;
        // fixed-size byte-array references, unrecognized types, and unclassified `pub`/`pub(...)`
        // `static`, `const`, or `use` items fail closed.
        let src = include_str!("digest.rs");
        let scanned = scan_domain_module_pub_consts(src, entries);
        assert_eq!(scanned, Ok((entries.len(), entries.len(), entries.len())));

        // Regression checks: byte-array reference types, aliased byte types, `pub static`,
        // `pub(crate) const`, `pub use`, comments mentioning `#[cfg(test)]`, and swapped/mismatched
        // constant initializers cannot bypass the registry check.
        assert!(matches!(
            scan_domain_module_pub_consts(
                "pub const UNREGISTERED_ARRAY: &[u8; 4] = b\"abc\\0\";",
                &[],
            ),
            Err(ref msg) if msg.contains("must start with `DOMAIN_`")
        ));
        assert!(matches!(
            scan_domain_module_pub_consts(
                "pub const DOMAIN_FIXED: &'static [u8; 4] = b\"abc\\0\";",
                &[],
            ),
            Err(ref msg) if msg.contains("must be registered")
        ));
        assert!(matches!(
            scan_domain_module_pub_consts(
                "pub const DOMAIN_OWNED: [u8; 4] = *b\"abc\\0\";",
                &[],
            ),
            Err(ref msg) if msg.contains("must be registered")
        ));
        assert!(matches!(
            scan_domain_module_pub_consts(
                "pub const DOMAIN_ALIASED: DomainBytesAlias = b\"abc\\0\";",
                &[],
            ),
            Err(ref msg) if msg.contains("unrecognized public constant type")
        ));
        assert!(matches!(
            scan_domain_module_pub_consts(
                "pub static DOMAIN_STATIC: &[u8] = b\"abc\\0\";",
                &[],
            ),
            Err(ref msg) if msg.contains("unclassified `static` item")
        ));
        assert!(matches!(
            scan_domain_module_pub_consts(
                "pub(crate) const DOMAIN_CRATE_LOCAL: &[u8] = b\"abc\\0\";",
                &[],
            ),
            Err(ref msg) if msg.contains("visibility-restricted `const` item")
        ));
        assert!(matches!(
            scan_domain_module_pub_consts("pub use other::DOMAIN_REEXPORTED;", &[]),
            Err(ref msg) if msg.contains("unclassified `use` re-export")
        ));
        assert!(matches!(
            scan_domain_module_pub_consts(
                "// #[cfg(test)]\npub const DOMAIN_AFTER_COMMENT: &[u8] = b\"abc\\0\";\n#[cfg(test)]\nmod tests {}\n",
                &[],
            ),
            Err(ref msg) if msg.contains("DOMAIN_AFTER_COMMENT") && msg.contains("must be registered")
        ));
        let single_entry = [RegisteredDomain {
            profile_name: "SAMPLE_PROFILE",
            prefix_name: "DOMAIN_SAMPLE",
            tag_name: "DOMAIN_SAMPLE_TAG",
            profile: "munio:sample:test:v1",
            prefix: b"munio:sample:test:v1\0",
            tag: DomainTag(b"munio:sample:test:v1\0"),
        }];
        assert!(matches!(
            scan_domain_module_pub_consts(
                "pub const SAMPLE_PROFILE: &str = \"munio:other:test:v1\";",
                &single_entry,
            ),
            Err(ref msg) if msg.contains("profile initializer mismatch")
        ));
        assert!(matches!(
            scan_domain_module_pub_consts(
                "pub const DOMAIN_SAMPLE: &[u8] = b\"munio:other:test:v1\\0\";",
                &single_entry,
            ),
            Err(ref msg) if msg.contains("domain prefix initializer mismatch")
        ));
        assert!(matches!(
            scan_domain_module_pub_consts(
                "pub const DOMAIN_SAMPLE_TAG: DomainTag<'static> = DomainTag(DOMAIN_OTHER);",
                &single_entry,
            ),
            Err(ref msg) if msg.contains("DomainTag initializer mismatch")
        ));
        let swapped_entries = [
            RegisteredDomain {
                profile_name: "A_PROFILE",
                prefix_name: "DOMAIN_B",
                tag_name: "DOMAIN_B_TAG",
                profile: "munio:a:test:v1",
                prefix: b"munio:a:test:v1\0",
                tag: DomainTag(b"munio:a:test:v1\0"),
            },
            RegisteredDomain {
                profile_name: "B_PROFILE",
                prefix_name: "DOMAIN_A",
                tag_name: "DOMAIN_A_TAG",
                profile: "munio:b:test:v1",
                prefix: b"munio:b:test:v1\0",
                tag: DomainTag(b"munio:b:test:v1\0"),
            },
        ];
        assert!(matches!(
            scan_domain_module_pub_consts(
                "pub const A_PROFILE: &str = \"munio:a:test:v1\";\n\
                 pub const DOMAIN_A: &[u8] = b\"munio:a:test:v1\\0\";\n\
                 pub const DOMAIN_A_TAG: DomainTag<'static> = DomainTag(DOMAIN_A);\n\
                 pub const B_PROFILE: &str = \"munio:b:test:v1\";\n\
                 pub const DOMAIN_B: &[u8] = b\"munio:b:test:v1\\0\";\n\
                 pub const DOMAIN_B_TAG: DomainTag<'static> = DomainTag(DOMAIN_B);\n",
                &swapped_entries,
            ),
            Err(ref msg) if msg.contains("domain prefix initializer mismatch")
        ));

        for (i, a) in entries.iter().enumerate() {
            for (j, b) in entries.iter().enumerate() {
                if i != j {
                    assert_ne!(
                        a.prefix, b.prefix,
                        "duplicate domain-separation prefix at {i} and {j}"
                    );
                    assert!(
                        !a.prefix.starts_with(b.prefix),
                        "domain prefix {j} must not be a prefix of domain prefix {i}"
                    );
                }
            }
        }
    }

    fn is_byte_array_type(ty_compact: &str) -> bool {
        let inner = ty_compact
            .strip_prefix("&'static")
            .or_else(|| ty_compact.strip_prefix('&'))
            .unwrap_or(ty_compact);
        if let Some(rest) = inner.strip_prefix("[u8;").and_then(|s| s.strip_suffix(']')) {
            !rest.is_empty()
        } else {
            false
        }
    }

    fn strip_trailing_line_comment(line: &str) -> &str {
        let bytes = line.as_bytes();
        let mut in_string = false;
        let mut escaped = false;
        let mut i = 0usize;
        while i < bytes.len() {
            let b = bytes[i];
            if in_string {
                if escaped {
                    escaped = false;
                } else if b == b'\\' {
                    escaped = true;
                } else if b == b'"' {
                    in_string = false;
                }
                i += 1;
                continue;
            }
            if b == b'"' {
                in_string = true;
                i += 1;
                continue;
            }
            if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                return &line[..i];
            }
            i += 1;
        }
        line
    }

    fn extract_prod_source(src: &str) -> alloc::string::String {
        let cleaned_lines: alloc::vec::Vec<&str> =
            src.lines().map(strip_trailing_line_comment).collect();
        let mut prod_lines = alloc::vec::Vec::new();
        for (idx, &line) in cleaned_lines.iter().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if trimmed == "#[cfg(test)]"
                && cleaned_lines[idx + 1..]
                    .iter()
                    .map(|next| next.trim())
                    .find(|next| !next.is_empty())
                    .is_some_and(|next| {
                        next.strip_prefix("mod tests").is_some_and(|rest| {
                            rest.is_empty()
                                || rest.starts_with(|c: char| {
                                    c.is_whitespace() || c == '{' || c == ';'
                                })
                        })
                    })
            {
                break;
            }
            prod_lines.push(trimmed);
        }
        prod_lines.join(" ")
    }

    fn is_ident_byte(b: u8) -> bool {
        b.is_ascii_alphanumeric() || b == b'_'
    }

    fn next_keyword(s: &str) -> (&str, &str) {
        let trimmed = s.trim_start();
        let end = trimmed
            .bytes()
            .position(|b| !is_ident_byte(b))
            .unwrap_or(trimmed.len());
        (&trimmed[..end], &trimmed[end..])
    }

    fn split_const_initializer(after_eq: &str) -> Option<&str> {
        let bytes = after_eq.as_bytes();
        let mut in_string = false;
        let mut escaped = false;
        for (idx, &b) in bytes.iter().enumerate() {
            if in_string {
                if escaped {
                    escaped = false;
                } else if b == b'\\' {
                    escaped = true;
                } else if b == b'"' {
                    in_string = false;
                }
                continue;
            }
            if b == b'"' {
                in_string = true;
            } else if b == b';' {
                return Some(after_eq[..idx].trim());
            }
        }
        None
    }

    fn decode_rust_quoted_bytes(inner: &str) -> Option<alloc::vec::Vec<u8>> {
        let mut out = alloc::vec::Vec::with_capacity(inner.len());
        let bytes = inner.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i] == b'\\' {
                i += 1;
                let esc = *bytes.get(i)?;
                match esc {
                    b'0' => out.push(0),
                    b'n' => out.push(b'\n'),
                    b'r' => out.push(b'\r'),
                    b't' => out.push(b'\t'),
                    b'\\' => out.push(b'\\'),
                    b'"' => out.push(b'"'),
                    _ => return None,
                }
            } else {
                out.push(bytes[i]);
            }
            i += 1;
        }
        Some(out)
    }

    fn parse_rust_str_literal(init: &str) -> Option<alloc::string::String> {
        let inner = init.strip_prefix('"')?.strip_suffix('"')?;
        let bytes = decode_rust_quoted_bytes(inner)?;
        alloc::string::String::from_utf8(bytes).ok()
    }

    fn parse_rust_byte_str_literal(init: &str) -> Option<alloc::vec::Vec<u8>> {
        let inner = init.strip_prefix("b\"")?.strip_suffix('"')?;
        decode_rust_quoted_bytes(inner)
    }

    fn scan_domain_module_pub_consts(
        src: &str,
        registered: &[RegisteredDomain],
    ) -> Result<(usize, usize, usize), alloc::string::String> {
        let code_only = extract_prod_source(src);
        let bytes = code_only.as_bytes();
        let mut offset = 0usize;
        let mut discovered_profiles = 0usize;
        let mut discovered_prefixes = 0usize;
        let mut discovered_tags = 0usize;
        while let Some(rel_pos) = code_only[offset..].find("pub") {
            let pos = offset + rel_pos;
            offset = pos + 3;
            let prev_is_ident = pos > 0 && is_ident_byte(bytes[pos - 1]);
            let next_byte = bytes.get(pos + 3).copied();
            let valid_follow = next_byte.is_some_and(|b| b.is_ascii_whitespace() || b == b'(');
            if prev_is_ident || !valid_follow {
                continue;
            }

            let mut rest = code_only[pos + 3..].trim_start();
            let mut restricted = false;
            if let Some(after_lparen) = rest.strip_prefix('(') {
                let Some((_, after_rparen)) = after_lparen.split_once(')') else {
                    return Err(alloc::format!(
                        "malformed restricted visibility near `{}`",
                        &rest[..rest.len().min(48)]
                    ));
                };
                restricted = true;
                rest = after_rparen.trim_start();
            }

            let (kw, after_kw) = next_keyword(rest);
            match kw {
                "const" => {
                    let (maybe_fn, _) = next_keyword(after_kw);
                    if maybe_fn == "fn" {
                        continue;
                    }
                    if restricted {
                        return Err(alloc::format!(
                            "visibility-restricted `const` item near `{}` is not permitted in digest module",
                            &after_kw.trim_start()[..after_kw.trim_start().len().min(48)]
                        ));
                    }
                    let after_const = after_kw.trim_start();
                    let Some((raw_name, after_colon)) = after_const.split_once(':') else {
                        return Err(alloc::format!(
                            "malformed `pub const` declaration without type annotation near `{}`",
                            &after_const[..after_const.len().min(48)]
                        ));
                    };
                    let name = raw_name.trim();
                    if name.is_empty() || !name.bytes().all(is_ident_byte) {
                        return Err(alloc::format!(
                            "invalid `pub const` identifier `{name}` in digest module"
                        ));
                    }
                    let Some((raw_ty, after_eq)) = after_colon.split_once('=') else {
                        return Err(alloc::format!(
                            "malformed `pub const` declaration `{name}` missing `=` initializer"
                        ));
                    };
                    let Some(init) = split_const_initializer(after_eq) else {
                        return Err(alloc::format!(
                            "malformed `pub const` declaration `{name}` missing `;` terminator"
                        ));
                    };
                    let ty_compact: alloc::string::String =
                        raw_ty.chars().filter(|c| !c.is_whitespace()).collect();
                    if ty_compact == "&str" || ty_compact == "&'staticstr" {
                        if !name.ends_with("_PROFILE") {
                            return Err(alloc::format!(
                                "public string constant `{name}` must end with `_PROFILE`"
                            ));
                        }
                        let Some(entry) = registered.iter().find(|e| e.profile_name == name) else {
                            return Err(alloc::format!(
                                "public profile constant `{name}` must be registered in the registry test"
                            ));
                        };
                        if parse_rust_str_literal(init).as_deref() != Some(entry.profile) {
                            return Err(alloc::format!(
                                "profile initializer mismatch for `{name}`"
                            ));
                        }
                        discovered_profiles += 1;
                    } else if ty_compact == "&[u8]"
                        || ty_compact == "&'static[u8]"
                        || is_byte_array_type(&ty_compact)
                    {
                        if !name.starts_with("DOMAIN_") {
                            return Err(alloc::format!(
                                "public byte domain constant `{name}` must start with `DOMAIN_`"
                            ));
                        }
                        let Some(entry) = registered.iter().find(|e| e.prefix_name == name) else {
                            return Err(alloc::format!(
                                "public domain constant `{name}` must be registered in the registry test"
                            ));
                        };
                        if parse_rust_byte_str_literal(init).as_deref() != Some(entry.prefix) {
                            return Err(alloc::format!(
                                "domain prefix initializer mismatch for `{name}`"
                            ));
                        }
                        discovered_prefixes += 1;
                    } else if ty_compact.starts_with("DomainTag<") {
                        if !(name.starts_with("DOMAIN_") && name.ends_with("_TAG")) {
                            return Err(alloc::format!(
                                "public DomainTag constant `{name}` must use `DOMAIN_*_TAG` naming"
                            ));
                        }
                        let Some(entry) = registered.iter().find(|e| e.tag_name == name) else {
                            return Err(alloc::format!(
                                "public DomainTag constant `{name}` must be registered in the registry test"
                            ));
                        };
                        let init_compact: alloc::string::String =
                            init.chars().filter(|c| !c.is_whitespace()).collect();
                        let expected_init = alloc::format!("DomainTag({})", entry.prefix_name);
                        if init_compact != expected_init {
                            return Err(alloc::format!(
                                "DomainTag initializer mismatch for `{name}`: expected `{expected_init}`, got `{init_compact}`"
                            ));
                        }
                        discovered_tags += 1;
                    } else {
                        return Err(alloc::format!(
                            "unrecognized public constant type `{ty_compact}` on `{name}` in digest module"
                        ));
                    }
                }
                "static" => {
                    return Err(alloc::format!(
                        "unclassified `static` item near `{}` is not permitted in digest module",
                        &after_kw.trim_start()[..after_kw.trim_start().len().min(48)]
                    ));
                }
                "use" => {
                    return Err(alloc::format!(
                        "unclassified `use` re-export near `{}` is not permitted in digest module",
                        &after_kw.trim_start()[..after_kw.trim_start().len().min(48)]
                    ));
                }
                "fn" | "struct" | "enum" => {}
                _ => {
                    return Err(alloc::format!(
                        "unclassified visibility-qualified item `{kw}` near `{}` in digest module",
                        &rest[..rest.len().min(48)]
                    ));
                }
            }
        }
        Ok((discovered_profiles, discovered_prefixes, discovered_tags))
    }

    #[test]
    fn domain_tag_rejects_empty_unterminated_and_interior_nul_inputs() -> Result<(), DomainTagError>
    {
        assert_eq!(
            DomainTag::new(b""),
            Err(DomainTagError::MissingPrefixOrTrailingNul)
        );
        assert_eq!(
            DomainTag::new(b"\0"),
            Err(DomainTagError::MissingPrefixOrTrailingNul)
        );
        assert_eq!(
            DomainTag::new(b"munio:test:sha256:v1"),
            Err(DomainTagError::MissingPrefixOrTrailingNul)
        );
        assert_eq!(
            DomainTag::new(b"a"),
            Err(DomainTagError::MissingPrefixOrTrailingNul)
        );
        assert_eq!(
            DomainTag::new(b"\0a\0"),
            Err(DomainTagError::InteriorNul { index: 0 })
        );
        assert_eq!(
            DomainTag::new(b"munio:a\0b\0"),
            Err(DomainTagError::InteriorNul { index: 7 })
        );
        assert_eq!(
            DomainTag::new(b"munio:a\0\0"),
            Err(DomainTagError::InteriorNul { index: 7 })
        );
        let minimal = DomainTag::new(b"a\0")?;
        assert_eq!(minimal.as_bytes(), b"a\0");
        assert_eq!(
            format!("{}", DomainTagError::MissingPrefixOrTrailingNul),
            "domain tag must be non-empty and end with a trailing NUL byte"
        );
        assert_eq!(
            format!("{}", DomainTagError::InteriorNul { index: 7 }),
            "domain tag contains an interior NUL byte at index 7"
        );
        Ok(())
    }

    #[test]
    fn const_domain_tag_validation_helpers_catch_invalid_and_duplicate_tags() {
        assert!(const_bytes_eq(b"ab\0", b"ab\0"));
        assert!(!const_bytes_eq(b"a\0", b"ab\0"));
        assert!(!const_bytes_eq(b"ab\0", b"ac\0"));
        assert!(domain_tags_valid_and_distinct(BUILTIN_DOMAIN_TAGS));
        assert!(!domain_tags_valid_and_distinct(&[DomainTag(b"no-nul")]));
        assert!(!domain_tags_valid_and_distinct(&[
            DomainTag(b"a\0"),
            DomainTag(b"a\0"),
        ]));
        assert!(!domain_tags_valid_and_distinct(&[
            DomainTag(b"a\0"),
            DomainTag(b"b\0"),
            DomainTag(b"a\0"),
        ]));
    }
}
