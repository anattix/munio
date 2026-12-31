//! Mode-neutral canonical `0.2` evidence schema validation, cryptographic authentication, and
//! OCSF `1.10.0` projection.

use munio_evidence::ocsf::{OcsfProjection, project_authenticated_to_ocsf, project_to_ocsf};
use munio_evidence::verifier::{
    AuthenticatedEvidence, EvidenceSignatureVerifier, SchemaValidatedEvidence,
    validate_evidence_schema_bytes, verify_evidence_authenticated,
};

use crate::error::AppError;

/// Perform unauthenticated structural validation of raw canonical `0.2` Munio evidence bytes.
///
/// # Errors
///
/// Returns [`AppError::Validation`] if `raw` violates the evidence schema or MCJ-1 bounds, or
/// [`AppError::PolicyRefused`] if imported-authority invariants fail.
pub fn verify_evidence_schema(raw: &[u8]) -> Result<SchemaValidatedEvidence, AppError> {
    validate_evidence_schema_bytes(raw).map_err(|err| AppError::from_evidence_error(&err))
}

/// Cryptographically authenticate raw canonical `0.2` Munio evidence bytes using `verifier`.
///
/// # Errors
///
/// Returns [`AppError::Validation`] if schema validation fails, or [`AppError::PolicyRefused`] if
/// signature verification or imported-authority checks fail.
pub fn verify_evidence(
    raw: &[u8],
    verifier: &dyn EvidenceSignatureVerifier,
) -> Result<AuthenticatedEvidence, AppError> {
    verify_evidence_authenticated(raw, verifier).map_err(|err| AppError::from_evidence_error(&err))
}

/// Project schema-validated (unauthenticated) evidence into pinned OCSF `1.10.0`.
#[must_use]
pub fn project_schema_evidence_to_ocsf(evidence: &SchemaValidatedEvidence) -> OcsfProjection {
    project_to_ocsf(evidence)
}

/// Project cryptographically authenticated evidence into pinned OCSF `1.10.0`.
#[must_use]
pub fn project_authenticated_evidence_to_ocsf(evidence: &AuthenticatedEvidence) -> OcsfProjection {
    project_authenticated_to_ocsf(evidence)
}

#[cfg(test)]
mod tests {
    use munio_contracts::ids::MunioExitCode;
    use munio_evidence::verifier::{
        EvidenceError, SignatureContext, SignatureEnvelope, SignatureVerificationState,
    };

    use super::*;

    const COMPLIANCE_02: &str = concat!(
        r#"{"schema_version":"0.2","record_id":"rec-app-01","tenant_id":"tenant-1","#,
        r#""authority":{"source":"self","executed_via":"self-local","origin":"native","import_ref":null},"#,
        r#""critical_extensions":[],"#,
        r#""signature":{"signer":"agent-01","algorithm":"ml-dsa-65","digest":"sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"},"#,
        r#""subject":{"kind":"asset","id":"asset-1"},"profile":"compliance-assessment","#,
        r#""observation":{"method":"local","collected_at":"2026-12-01T00:00:00Z"},"#,
        r#""policy_revision_digest":"sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789","#,
        r#""check":{"check_id":"c1","pack_id":"cis-baseline","pack_version":"1.0"},"#,
        r#""mappings":[],"result":{"status":"pass","status_id":1}}"#
    );

    struct AcceptingVerifier;

    impl EvidenceSignatureVerifier for AcceptingVerifier {
        fn verify_signature(
            &self,
            _context: SignatureContext,
            _canonical_payload: &[u8],
            _envelope: &SignatureEnvelope,
        ) -> Result<(), EvidenceError> {
            Ok(())
        }
    }

    struct RejectingVerifier;

    impl EvidenceSignatureVerifier for RejectingVerifier {
        fn verify_signature(
            &self,
            context: SignatureContext,
            _canonical_payload: &[u8],
            _envelope: &SignatureEnvelope,
        ) -> Result<(), EvidenceError> {
            Err(EvidenceError::SignatureVerificationFailed { context })
        }
    }

    #[test]
    fn schema_and_authenticated_evidence_verification_and_ocsf_projection_work()
    -> Result<(), Box<dyn std::error::Error>> {
        let schema_ok = verify_evidence_schema(COMPLIANCE_02.as_bytes())?;
        assert_eq!(schema_ok.record_id(), "rec-app-01");
        assert_eq!(
            schema_ok.signature_verification(),
            SignatureVerificationState::UnverifiedSchemaOnly
        );
        let schema_proj = project_schema_evidence_to_ocsf(&schema_ok);
        assert_eq!(schema_proj.manifest.class_uid, Some(2003));

        let auth_ok = verify_evidence(COMPLIANCE_02.as_bytes(), &AcceptingVerifier)?;
        assert_eq!(
            auth_ok.evidence().signature_verification(),
            SignatureVerificationState::Authenticated
        );
        let auth_proj = project_authenticated_evidence_to_ocsf(&auth_ok);
        assert_eq!(auth_proj.manifest.class_uid, Some(2003));

        let Err(auth_err) = verify_evidence(COMPLIANCE_02.as_bytes(), &RejectingVerifier) else {
            return Err("expected rejecting verifier failure".into());
        };
        assert_eq!(auth_err.exit_code(), MunioExitCode::PolicyRefused);
        assert_eq!(auth_err.code(), "signature_verification_failed");

        let Err(schema_err) = verify_evidence_schema(b"{bad") else {
            return Err("expected invalid evidence schema failure".into());
        };
        assert_eq!(schema_err.exit_code(), MunioExitCode::ValidationError);
        Ok(())
    }
}
