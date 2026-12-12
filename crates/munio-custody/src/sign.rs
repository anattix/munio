//! Custody-side composite co-signature signing adapters producing [`CoSignatureEnvelope`] records
//! compatible with `munio-crypto` strict AND-verification.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use munio_contracts::envelope_frame::check_component_order;
use munio_crypto::digest::{try_sha256, try_sha512};
use munio_crypto::registry::{SignatureDomain, SignatureSuite};
use munio_crypto::verify::{
    CoSignatureEnvelope, ComponentSignature, encode_signature_preimage, signature_context,
};

use crate::secret::SecretVec;

/// Uniform error returned by custody co-signature signing operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CustodySignError {
    /// Generic signing or component-binding failure.
    Integrity,
}

impl fmt::Display for CustodySignError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Integrity => f.write_str("custody co-signature signing failed"),
        }
    }
}

impl core::error::Error for CustodySignError {}

/// Single private component signing key held inside the custody boundary.
#[derive(Debug)]
pub struct SigningComponentKey {
    /// Canonical component algorithm identifier (for example `"ed25519"`, `"ml-dsa-65"`).
    pub algorithm: String,
    /// Stable logical key identifier bound to this signing slot.
    pub key_id: String,
    /// Private signing key bytes (redacted and scrubbed on drop).
    pub secret_key: SecretVec,
}

/// Pure-Rust provider adapter trait for signing a single composite signature component.
pub trait SignatureSigner {
    /// Produce raw signature bytes for `algorithm` using `secret_key` over `message` and optional
    /// context `context` (`None` for `"ed25519"`, `Some(b"munio/01/<domain>")` for ML-DSA/SLH-DSA).
    ///
    /// # Errors
    ///
    /// Returns [`CustodySignError::Integrity`] on unsupported algorithm or signing failure.
    fn sign_component(
        &self,
        algorithm: &str,
        secret_key: &[u8],
        message: &[u8],
        context: Option<&[u8]>,
    ) -> Result<Vec<u8>, CustodySignError>;
}

/// Sign `canonical_subject` across every required component of `suite` in exact suite order under
/// `domain`, returning a complete [`CoSignatureEnvelope`].
///
/// # Errors
///
/// Returns [`CustodySignError::Integrity`] if `signing_keys` do not match
/// `suite.component_algorithms()` in exact order, if any key ID or secret key is empty, if any
/// component signing call fails or returns an empty signature, or if preimage/digest bounds fail.
pub fn sign_cosignature_envelope(
    domain: SignatureDomain,
    suite: SignatureSuite,
    canonical_subject: &[u8],
    signing_keys: &[SigningComponentKey],
    signer: &dyn SignatureSigner,
) -> Result<CoSignatureEnvelope, CustodySignError> {
    let expected_algs = suite.component_algorithms();
    let observed_algs: Vec<&str> = signing_keys.iter().map(|k| k.algorithm.as_str()).collect();
    check_component_order(expected_algs, &observed_algs)
        .map_err(|_| CustodySignError::Integrity)?;

    let subject_sha256 = try_sha256(canonical_subject).map_err(|_| CustodySignError::Integrity)?;
    let subject_sha512 = try_sha512(canonical_subject).map_err(|_| CustodySignError::Integrity)?;

    let mut components = Vec::with_capacity(expected_algs.len());
    for key in signing_keys {
        if key.key_id.is_empty() || key.secret_key.is_empty() {
            return Err(CustodySignError::Integrity);
        }
        let context =
            signature_context(domain, &key.algorithm).map_err(|_| CustodySignError::Integrity)?;
        let preimage = encode_signature_preimage(domain, suite, &key.algorithm, canonical_subject)
            .map_err(|_| CustodySignError::Integrity)?;
        let signature = signer.sign_component(
            &key.algorithm,
            key.secret_key.as_slice(),
            &preimage,
            context,
        )?;
        if signature.is_empty() {
            return Err(CustodySignError::Integrity);
        }
        components.push(ComponentSignature {
            algorithm: key.algorithm.clone(),
            key_id: key.key_id.clone(),
            signature,
        });
    }

    Ok(CoSignatureEnvelope {
        domain,
        suite,
        subject_sha256,
        subject_sha512,
        canonical_subject: canonical_subject.to_vec(),
        components,
    })
}

#[cfg(test)]
mod tests {
    use alloc::format;

    use munio_crypto::digest::{try_sha256, try_sha512, try_sha512_parts};
    use munio_crypto::registry::{
        AssuranceLabel, CryptoPolicyError, CryptoProfile, ExceptionScope, SuiteId,
    };
    use munio_crypto::roles::SignatureVerifier;
    use munio_crypto::verify::{
        FailClosedGovernanceVerifier, GovernanceTrustRootEntry, GovernanceTrustRootRegister,
        GovernanceVerifyError, PolicyVerifyError, TrustedComponentKey, VerifyError,
        encode_profile_exception_record, encode_profile_selection_record,
        verify_cosignature_envelope_with_policy, verify_profile_exception_envelope,
        verify_profile_selection_envelope,
    };

    use super::*;

    struct DeterministicTestSignerVerifier;

    impl DeterministicTestSignerVerifier {
        fn derive_pk(algorithm: &str, secret_key: &[u8]) -> Vec<u8> {
            try_sha512_parts(&[b"sig-pk", algorithm.as_bytes(), secret_key])
                .map(|d| d.as_bytes()[..32].to_vec())
                .unwrap_or_default()
        }

        fn compute_sig(
            algorithm: &str,
            public_key: &[u8],
            message: &[u8],
            context: Option<&[u8]>,
        ) -> Vec<u8> {
            let ctx_flag = [u8::from(context.is_some())];
            let ctx_bytes = context.unwrap_or(b"");
            try_sha512_parts(&[
                b"sig",
                algorithm.as_bytes(),
                public_key,
                &ctx_flag,
                ctx_bytes,
                message,
            ])
            .map(|d| d.as_bytes().to_vec())
            .unwrap_or_default()
        }
    }

    impl SignatureSigner for DeterministicTestSignerVerifier {
        fn sign_component(
            &self,
            algorithm: &str,
            secret_key: &[u8],
            message: &[u8],
            context: Option<&[u8]>,
        ) -> Result<Vec<u8>, CustodySignError> {
            let pk = Self::derive_pk(algorithm, secret_key);
            Ok(Self::compute_sig(algorithm, &pk, message, context))
        }
    }

    impl SignatureVerifier for DeterministicTestSignerVerifier {
        fn verify_component(
            &self,
            algorithm: &str,
            public_key: &[u8],
            message: &[u8],
            context: Option<&[u8]>,
            signature: &[u8],
        ) -> bool {
            Self::compute_sig(algorithm, public_key, message, context) == signature
        }
    }

    struct EmptySigSigner;

    impl SignatureSigner for EmptySigSigner {
        fn sign_component(
            &self,
            _algorithm: &str,
            _secret_key: &[u8],
            _message: &[u8],
            _context: Option<&[u8]>,
        ) -> Result<Vec<u8>, CustodySignError> {
            Ok(Vec::new())
        }
    }

    #[test]
    fn custody_signing_roundtrips_through_munio_crypto_and_verifier_across_all_suites()
    -> Result<(), CustodySignError> {
        let adapter = DeterministicTestSignerVerifier;
        let subject = br#"{"plan_id":"p-1","tenant":"t-1"}"#;
        let expected_sha256 = try_sha256(subject).map_err(|_| CustodySignError::Integrity)?;
        let expected_sha512 = try_sha512(subject).map_err(|_| CustodySignError::Integrity)?;

        // Production governance verifier fails closed on both selection and exception envelopes.
        let build_root = |suite: SignatureSuite,
                          label: &str|
         -> Result<
            (Vec<SigningComponentKey>, GovernanceTrustRootRegister),
            CustodySignError,
        > {
            let mut sks = Vec::new();
            let mut pks = Vec::new();
            for (idx, &alg) in suite.component_algorithms().iter().enumerate() {
                let key_id = format!("gov-{label}-{idx}-{alg}");
                let sk = format!("gov-{label}-sk-{alg}-{idx}").into_bytes();
                let pk = DeterministicTestSignerVerifier::derive_pk(alg, &sk);
                sks.push(SigningComponentKey {
                    algorithm: String::from(alg),
                    key_id: key_id.clone(),
                    secret_key: SecretVec::new(sk),
                });
                pks.push(TrustedComponentKey {
                    algorithm: String::from(alg),
                    key_id,
                    public_key: pk,
                });
            }
            let reg = GovernanceTrustRootRegister::from_configured_entries(alloc::vec![
                GovernanceTrustRootEntry {
                    root_epoch: 1,
                    governance_suite: suite,
                    trusted_keys: pks,
                },
            ])
            .map_err(|_| CustodySignError::Integrity)?;
            Ok((sks, reg))
        };
        let (hybrid_gov_sks, hybrid_gov_reg) =
            build_root(SignatureSuite::Mns3Ed25519MlDsa65Slh192s, "hybrid")?;
        let (cnsa_gov_sks, cnsa_gov_reg) = build_root(SignatureSuite::Cnsa2MlDsa87, "cnsa")?;

        let cnsa_sel_payload = encode_profile_selection_record(CryptoProfile::Cnsa2_0, 1)
            .map_err(|_| CustodySignError::Integrity)?;
        let cnsa_sel_env = sign_cosignature_envelope(
            SignatureDomain::TrustRootUpdate,
            SignatureSuite::Cnsa2MlDsa87,
            &cnsa_sel_payload,
            &cnsa_gov_sks,
            &adapter,
        )?;
        assert_eq!(
            verify_profile_selection_envelope(
                &cnsa_sel_env,
                cnsa_gov_reg.active_root(),
                &FailClosedGovernanceVerifier,
            ),
            Err(GovernanceVerifyError::Integrity(VerifyError::Integrity))
        );

        let exc_payload = encode_profile_exception_record(
            CryptoProfile::HybridDefenseInDepth,
            0,
            SuiteId::Mns2Ed25519MlDsa65,
            ExceptionScope::SignatureDomain(SignatureDomain::Delivery),
        )
        .map_err(|_| CustodySignError::Integrity)?;
        let exc_env = sign_cosignature_envelope(
            SignatureDomain::TrustRootUpdate,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            &exc_payload,
            &hybrid_gov_sks,
            &adapter,
        )?;
        assert_eq!(
            verify_profile_exception_envelope(
                &exc_env,
                hybrid_gov_reg.active_root(),
                &FailClosedGovernanceVerifier,
            ),
            Err(GovernanceVerifyError::Integrity(VerifyError::Integrity))
        );

        for suite in SignatureSuite::ALL {
            for domain in SignatureDomain::ALL {
                let mut signing_keys = Vec::new();
                let mut trusted_keys = Vec::new();
                for (idx, &alg) in suite.component_algorithms().iter().enumerate() {
                    let key_id = format!("custody-key-{idx}-{alg}");
                    let sk = format!("sk-{alg}-{idx}").into_bytes();
                    let pk = DeterministicTestSignerVerifier::derive_pk(alg, &sk);
                    signing_keys.push(SigningComponentKey {
                        algorithm: String::from(alg),
                        key_id: key_id.clone(),
                        secret_key: SecretVec::new(sk),
                    });
                    trusted_keys.push(TrustedComponentKey {
                        algorithm: String::from(alg),
                        key_id,
                        public_key: pk,
                    });
                }

                let envelope =
                    sign_cosignature_envelope(domain, suite, subject, &signing_keys, &adapter)?;
                assert_eq!(envelope.domain, domain);
                assert_eq!(envelope.suite, suite);
                assert_eq!(envelope.subject_sha256, expected_sha256);
                assert_eq!(envelope.subject_sha512, expected_sha512);
                assert_eq!(envelope.canonical_subject, subject);
                assert_eq!(envelope.components.len(), trusted_keys.len());

                // Verify every component preimage, context, key_id, and signature across all suites.
                for (comp, tk) in envelope.components.iter().zip(trusted_keys.iter()) {
                    assert_eq!(comp.algorithm, tk.algorithm);
                    assert_eq!(comp.key_id, tk.key_id);
                    let preimage =
                        encode_signature_preimage(domain, suite, &comp.algorithm, subject)
                            .map_err(|_| CustodySignError::Integrity)?;
                    let context = signature_context(domain, &comp.algorithm)
                        .map_err(|_| CustodySignError::Integrity)?;
                    assert!(adapter.verify_component(
                        &comp.algorithm,
                        &tk.public_key,
                        &preimage,
                        context,
                        &comp.signature,
                    ));
                }

                // Policy-bound verification succeeds at genesis for MNS-3 and fails closed without
                // verified governance witnesses for MNS-2 and CNSA 2.0.
                match suite {
                    SignatureSuite::Mns3Ed25519MlDsa65Slh192s => {
                        let decision = verify_cosignature_envelope_with_policy(
                            &envelope,
                            CryptoProfile::HybridDefenseInDepth,
                            domain,
                            suite,
                            0,
                            None,
                            None,
                            None,
                            Some(AssuranceLabel::FullDiversity),
                            &trusted_keys,
                            &adapter,
                        );
                        assert!(decision.is_ok());
                    }
                    SignatureSuite::Mns2Ed25519MlDsa65 => {
                        let decision = verify_cosignature_envelope_with_policy(
                            &envelope,
                            CryptoProfile::HybridDefenseInDepth,
                            domain,
                            suite,
                            0,
                            None,
                            None,
                            None,
                            Some(AssuranceLabel::ReducedDiversity),
                            &trusted_keys,
                            &adapter,
                        );
                        assert_eq!(
                            decision,
                            Err(PolicyVerifyError::Policy(
                                CryptoPolicyError::ExceptionRequiredForReducedSuite {
                                    suite: SuiteId::Mns2Ed25519MlDsa65,
                                }
                            ))
                        );
                    }
                    SignatureSuite::Cnsa2MlDsa87 | SignatureSuite::Cnsa2MlDsa87Slh256s => {
                        let decision = verify_cosignature_envelope_with_policy(
                            &envelope,
                            CryptoProfile::Cnsa2_0,
                            domain,
                            suite,
                            1,
                            None,
                            None,
                            None,
                            None,
                            &trusted_keys,
                            &adapter,
                        );
                        assert_eq!(
                            decision,
                            Err(PolicyVerifyError::Policy(
                                CryptoPolicyError::SelectionRefRequired {
                                    profile: CryptoProfile::Cnsa2_0,
                                    profile_epoch: 1,
                                }
                            ))
                        );
                    }
                }
            }
        }

        // Reject wrong component order, empty key_id, empty secret_key, and empty signature.
        let mut keys = Vec::new();
        for &alg in SignatureSuite::Mns2Ed25519MlDsa65.component_algorithms() {
            keys.push(SigningComponentKey {
                algorithm: String::from(alg),
                key_id: format!("k-{alg}"),
                secret_key: SecretVec::new(format!("sk-{alg}").into_bytes()),
            });
        }
        keys.reverse();
        assert_eq!(
            sign_cosignature_envelope(
                SignatureDomain::Delivery,
                SignatureSuite::Mns2Ed25519MlDsa65,
                subject,
                &keys,
                &adapter,
            ),
            Err(CustodySignError::Integrity)
        );
        keys.reverse();
        keys[0].key_id.clear();
        assert_eq!(
            sign_cosignature_envelope(
                SignatureDomain::Delivery,
                SignatureSuite::Mns2Ed25519MlDsa65,
                subject,
                &keys,
                &adapter,
            ),
            Err(CustodySignError::Integrity)
        );
        keys[0].key_id = String::from("k-ed25519");
        keys[1].secret_key = SecretVec::new(Vec::new());
        assert_eq!(
            sign_cosignature_envelope(
                SignatureDomain::Delivery,
                SignatureSuite::Mns2Ed25519MlDsa65,
                subject,
                &keys,
                &adapter,
            ),
            Err(CustodySignError::Integrity)
        );
        keys[1].secret_key = SecretVec::new(b"sk-mldsa".to_vec());
        assert_eq!(
            sign_cosignature_envelope(
                SignatureDomain::Delivery,
                SignatureSuite::Mns2Ed25519MlDsa65,
                subject,
                &keys,
                &EmptySigSigner,
            ),
            Err(CustodySignError::Integrity)
        );

        assert_eq!(
            format!("{}", CustodySignError::Integrity),
            "custody co-signature signing failed"
        );
        let dyn_err: &dyn core::error::Error = &CustodySignError::Integrity;
        assert!(dyn_err.source().is_none());
        Ok(())
    }
}
