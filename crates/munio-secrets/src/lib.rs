//! Provider-agnostic secrets custody, OpenBao/Vault-compat/offline adapters, per-object storage
//! key wrapping, and short-lived transport PKI issuance policies for Munio.
//!
//! `munio-secrets` forbids `unsafe` code, keeps raw secret values out of metadata-only
//! [`reference::SecretRef`] identifiers and non-secret surfaces, enforces four strictly separated
//! custody domains (keeping tenant-approval keys outside OpenBao), fails closed whenever custody
//! is unavailable, and delegates protected-payload escrow sealing exclusively to `munio-custody`.
//!
//! # Example
//!
//! ```
//! use munio_contracts::ids::TenantId;
//! use munio_secrets::reference::{SecretProviderKind, SecretPurpose, SecretRef};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let tenant = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")?;
//! let secret_ref = SecretRef::new(
//!     SecretProviderKind::OpenBao,
//!     tenant,
//!     SecretPurpose::DatabaseCredential,
//!     "db/read-only",
//!     Some(2),
//! )?;
//! let parsed = SecretRef::parse(&secret_ref.to_string())?;
//! assert_eq!(parsed, secret_ref);
//! # Ok(())
//! # }
//! ```

#![forbid(unsafe_code)]

pub mod auth;
mod codec;
pub mod error;
pub mod health;
pub mod pki;
pub mod provider;
pub mod reference;
pub mod storage;

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::collections::{BTreeMap, BTreeSet};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    use munio_contracts::digest::Sha256Digest;
    use munio_contracts::ids::{MunioExitCode, PrincipalId, TenantId};
    use munio_contracts::mcj1::JsonValue;
    use munio_contracts::protection::PayloadClass;
    use munio_crypto::digest::{try_sha256, try_sha512_parts};
    use munio_crypto::registry::{
        CryptoProfile, EnvelopeSuite, GovernanceTrustRootBinding, SignatureDomain, SignatureSuite,
        StopGateLimitation,
    };
    use munio_crypto::roles::SignatureVerifier;
    use munio_crypto::verify::{
        GovernanceTrustRootEntry, GovernanceTrustRootRegister, TrustedComponentKey,
    };
    use munio_custody::kdf::hmac_sha512;
    use munio_custody::keyset::{InMemoryCustodyStore, RecipientKeySet};
    use munio_custody::mne::{
        AEAD_TAG_LEN, AeadCipher, CustodyEnvelopeError, EncryptedEnvelope, KemComponent,
        KemEncapsulationOutput, ML_KEM_768_CIPHERTEXT_LEN, ML_KEM_768_ENCAPSULATION_KEY_LEN,
        RecipientPublicComponent, X25519_PUBLIC_KEY_LEN, seal_envelope,
    };
    use munio_custody::protection::{
        CustodyAttestationAuthority, CustodyAuthorityRole, ProductionHqcStopGate,
        ProtectedSealError, VerifiedProtectedEnvelope,
        encode_custody_authority_registration_subject,
        encode_protected_envelope_attestation_subject, encode_protected_envelope_header,
        verify_custody_attested_protected_envelope,
    };
    use munio_custody::secret::{SecretBytes, SecretVec, ct_eq_slices};
    use munio_custody::sign::{
        CustodySignError, SignatureSigner, SigningComponentKey, sign_cosignature_envelope,
    };

    use crate::auth::{
        AppRoleBootstrap, AppRoleCidrBreadthPolicy, AuthEntropySource,
        CryptographicWorkloadVerifier, DEFAULT_MAX_APPROLE_SECRET_IDS, DEFAULT_MAX_POP_CHALLENGES,
        DEFAULT_MAX_POP_CHALLENGES_PER_CHANNEL, DEFAULT_MAX_WRAP_ENTRIES, InMemoryWrapStore,
        IssuedLease, LeaseRenewalPolicy, LeaseRevocationHandle, LeaseState,
        MAX_LEASE_TOTAL_LIFETIME_SECS, MAX_OIDC_CREDENTIAL_LIFETIME_SECS,
        MAX_RESPONSE_WRAP_TTL_SECS, MAX_SECRET_ID_TTL_SECS, MAX_SECRET_ID_USES,
        MAX_SPIFFE_POP_CHALLENGE_TTL_SECS, MAX_WORKLOAD_TOKEN_TTL_SECS, ObservedPeerIp,
        OidcIssuerTrustConfig, OidcReplayCacheOccupancy, OidcVerificationKey,
        RESPONSE_WRAP_TOKEN_BYTES, ResponseWrappedToken, SpiffePopChallenge,
        SpiffeProofOfPossession, SpiffeTrustDomainConfig, TrustedBootstrapIssuer, TrustedClock,
        VerifiedWorkloadAuth, WorkloadAuthClass, WorkloadAuthMethod, WorkloadCallerContext,
        WorkloadIdentityBinding, WorkloadIdentityCredential, encode_spiffe_pop_preimage,
    };
    use crate::codec::{
        MAX_OIDC_JWT_BYTES, MAX_PKI_DER_BYTES, MAX_PKI_PEM_BYTES, OID_BASIC_CONSTRAINTS,
        OID_ED25519, OID_EKU_ANY_EXTENDED_KEY_USAGE, OID_EKU_CLIENT_AUTH, OID_EKU_SERVER_AUTH,
        OID_EXT_KEY_USAGE, OID_EXTENSION_REQUEST, OID_KEY_USAGE, OID_ML_DSA_65, OID_ML_DSA_87,
        OID_SUBJECT_ALT_NAME, decode_base64_strict, decode_base64url_nopad, decode_pem,
        encode_base64, encode_base64url_nopad, encode_pem, extract_kv_v2_secret_from_bytes,
        normalize_serial_hex, parse_oidc_compact_jws, parse_pkcs10_csr, parse_x509_v3_ca_cert,
        parse_x509_v3_cert,
    };
    use crate::error::SecretsError;
    use crate::health::{
        AutoUnsealEdge, BackupRestoreVerification, CustodyHealthReport, CustodyHealthState,
        validate_auto_unseal_acyclic,
    };
    use crate::pki::{
        CertEku, DEFAULT_MAX_FUTURE_CLOCK_SKEW_SECS, DEFAULT_MAX_NOT_BEFORE_BACKDATE_SECS,
        DEFAULT_MAX_SIGNING_DELAY_SECS, IssuanceTimingWindow, IssuedLeafCertMetadata,
        LeafCertRevocationHandle, MAX_LEAF_TTL_SECS, MAX_SESSION_LIFETIME_SECS, MAX_SPIFFE_ID_LEN,
        ParsedSpiffeId, PinnedCaTrustAnchor, PkiCsrRequest, PkiIssuancePolicy,
        PkiSignatureAlgorithm, PkiSubjectPolicy, SessionRevalidationState,
        validate_x509_svid_claim,
    };
    use crate::provider::{
        MAX_SECRET_TRANSPORT_PAYLOAD_BYTES, OfflineLocalProvider, OpenBaoMountConfig,
        OpenBaoProvider, OpenBaoQualification, OpenBaoTransport, PinnedTransportEndpoint,
        SecretTransportPayload, SecretsProvider, VaultCompatProvider, VaultCompatQualification,
    };
    use crate::reference::{
        CustodyDomain, MAX_SECRET_PATH_LEN, MAX_SECRET_PATH_SEGMENTS, SecretMaterial,
        SecretProviderKind, SecretPurpose, SecretRef, reject_secret_in_surface,
    };
    use crate::storage::{
        KeyDestructionApproval, KeyLifecycleState, MAX_KEK_VERSIONS,
        MAX_KEY_DESTRUCTION_APPROVAL_TTL_SECS, MinDecryptionFloorApproval, RestoredKekAnchor,
        RestoredKekVersion, StorageEncryptionControls, StorageEntropySource, StorageKekRing,
        TenantKeyDestructionAuthority, WrappedStorageObject, compute_consumed_approval_ids_digest,
        compute_kek_version_fingerprint, encode_key_destruction_approval_subject,
        encode_min_decryption_floor_approval_subject, seal_escrow_secret,
    };

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    /// Canonical test ring instance identifier.
    const TEST_RING_INSTANCE_ID: &str = "ring-inst-001";

    /// Deterministic test issuing CA public key (distinct from workload leaf keys).
    const TEST_CA_PK: [u8; 32] = [0xCA; 32];
    /// Canonical Common Name for the test issuing CA.
    const TEST_ISSUER_CN: &str = "Munio Test Issuing CA";
    /// `2026-12-01T00:00:00Z` in Unix epoch seconds.
    const TEST_ISSUED_AT: u64 = 1_796_083_200;

    fn tenant_a() -> Result<TenantId, Box<dyn std::error::Error>> {
        Ok(TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")?)
    }

    fn tenant_b() -> Result<TenantId, Box<dyn std::error::Error>> {
        Ok(TenantId::parse("0193a8b2-7c4d-7e01-8a9b-fedcba987654")?)
    }

    fn principal(raw: &str) -> Result<PrincipalId, Box<dyn std::error::Error>> {
        Ok(PrincipalId::parse(raw)?)
    }

    // -----------------------------------------------------------------------
    // Deterministic pure-Rust test doubles (AEAD, Entropy, Signature, MNE3)
    // -----------------------------------------------------------------------

    struct TestAead;

    impl TestAead {
        fn keystream_block(key: &SecretBytes<32>, nonce: &[u8; 12], block: u64) -> [u8; 64] {
            let mut msg = Vec::with_capacity(20);
            msg.extend_from_slice(nonce);
            msg.extend_from_slice(&block.to_be_bytes());
            match hmac_sha512(key.as_slice(), &msg) {
                Ok(out) => {
                    let mut buf = [0u8; 64];
                    buf.copy_from_slice(out.as_slice());
                    buf
                }
                Err(_) => [0u8; 64],
            }
        }

        fn compute_tag(
            key: &SecretBytes<32>,
            nonce: &[u8; 12],
            aad: &[u8],
            ciphertext: &[u8],
        ) -> Result<[u8; AEAD_TAG_LEN], CustodyEnvelopeError> {
            let mut msg = Vec::with_capacity(12 + 8 + aad.len() + ciphertext.len());
            msg.extend_from_slice(nonce);
            msg.extend_from_slice(&(aad.len() as u64).to_be_bytes());
            msg.extend_from_slice(aad);
            msg.extend_from_slice(ciphertext);
            let mac =
                hmac_sha512(key.as_slice(), &msg).map_err(|_| CustodyEnvelopeError::Integrity)?;
            let mut tag = [0u8; AEAD_TAG_LEN];
            tag.copy_from_slice(&mac.as_slice()[..AEAD_TAG_LEN]);
            Ok(tag)
        }
    }

    impl AeadCipher for TestAead {
        fn seal(
            &self,
            key: &SecretBytes<32>,
            nonce: &[u8; 12],
            aad: &[u8],
            plaintext: &[u8],
        ) -> Result<(Vec<u8>, [u8; AEAD_TAG_LEN]), CustodyEnvelopeError> {
            let mut ciphertext = Vec::with_capacity(plaintext.len());
            for (idx, &byte) in plaintext.iter().enumerate() {
                let block = (idx / 64) as u64;
                let stream = Self::keystream_block(key, nonce, block);
                ciphertext.push(byte ^ stream[idx % 64]);
            }
            let tag = Self::compute_tag(key, nonce, aad, &ciphertext)?;
            Ok((ciphertext, tag))
        }

        fn open(
            &self,
            key: &SecretBytes<32>,
            nonce: &[u8; 12],
            aad: &[u8],
            ciphertext: &[u8],
            tag: &[u8; AEAD_TAG_LEN],
        ) -> Result<SecretVec, CustodyEnvelopeError> {
            let expected = Self::compute_tag(key, nonce, aad, ciphertext)?;
            if !ct_eq_slices(&expected, tag) {
                return Err(CustodyEnvelopeError::Integrity);
            }
            let mut plaintext = Vec::with_capacity(ciphertext.len());
            for (idx, &byte) in ciphertext.iter().enumerate() {
                let block = (idx / 64) as u64;
                let stream = Self::keystream_block(key, nonce, block);
                plaintext.push(byte ^ stream[idx % 64]);
            }
            Ok(SecretVec::new(plaintext))
        }
    }

    struct CounterEntropy {
        counter: AtomicU64,
    }

    impl CounterEntropy {
        const fn new(seed: u64) -> Self {
            Self {
                counter: AtomicU64::new(seed),
            }
        }
    }

    impl StorageEntropySource for CounterEntropy {
        fn fill_random(&self, out: &mut [u8]) -> Result<(), SecretsError> {
            let step = self.counter.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
            let mac = hmac_sha512(b"munio-test-entropy-key", &step.to_be_bytes())
                .map_err(|_| SecretsError::StorageIntegrityFailure("test entropy hmac failed"))?;
            for (idx, slot) in out.iter_mut().enumerate() {
                *slot = mac.as_slice()[idx % 64];
            }
            if out.iter().all(|&b| b == 0) && !out.is_empty() {
                out[0] = 1;
            }
            Ok(())
        }
    }

    impl AuthEntropySource for CounterEntropy {
        fn fill_random(&self, out: &mut [u8]) -> Result<(), SecretsError> {
            StorageEntropySource::fill_random(self, out)
        }
    }

    struct FixedBytesEntropy {
        bytes: [u8; 32],
    }

    impl FixedBytesEntropy {
        const fn new(bytes: [u8; 32]) -> Self {
            Self { bytes }
        }
    }

    impl AuthEntropySource for FixedBytesEntropy {
        fn fill_random(&self, out: &mut [u8]) -> Result<(), SecretsError> {
            for (idx, slot) in out.iter_mut().enumerate() {
                *slot = self.bytes[idx % self.bytes.len()];
            }
            Ok(())
        }
    }

    struct ConstantEntropy {
        byte: u8,
        fail: bool,
    }

    impl StorageEntropySource for ConstantEntropy {
        fn fill_random(&self, out: &mut [u8]) -> Result<(), SecretsError> {
            if self.fail {
                return Err(SecretsError::StorageIntegrityFailure(
                    "entropy source failed",
                ));
            }
            out.fill(self.byte);
            Ok(())
        }
    }

    impl AuthEntropySource for ConstantEntropy {
        fn fill_random(&self, out: &mut [u8]) -> Result<(), SecretsError> {
            if self.fail {
                return Err(SecretsError::AuthPolicyViolation(
                    "auth entropy source failed",
                ));
            }
            out.fill(self.byte);
            Ok(())
        }
    }

    /// HMAC-SHA-512 deterministic test signature verifier used for PKCS#10 PoP and custody
    /// attestation tests without external crypto crates.
    struct HmacSignatureVerifier;

    impl HmacSignatureVerifier {
        fn sign(
            algorithm: &str,
            public_key: &[u8],
            message: &[u8],
            context: Option<&[u8]>,
        ) -> Vec<u8> {
            let mut key = Vec::new();
            key.extend_from_slice(algorithm.as_bytes());
            key.push(0);
            key.extend_from_slice(public_key);
            if let Some(ctx) = context {
                key.push(1);
                key.extend_from_slice(ctx);
            }
            let base = hmac_sha512(&key, message)
                .map_or_else(|_| vec![0u8; 64], |mac| mac.as_slice().to_vec());
            let target_len = match algorithm {
                "ml-dsa-65" => 3_309,
                "ml-dsa-87" => 4_627,
                _ => 64,
            };
            if target_len == base.len() {
                return base;
            }
            let mut out = Vec::with_capacity(target_len);
            while out.len() < target_len {
                let take = (target_len - out.len()).min(base.len());
                out.extend_from_slice(&base[..take]);
            }
            out
        }
    }

    impl SignatureVerifier for HmacSignatureVerifier {
        fn verify_component(
            &self,
            algorithm: &str,
            public_key: &[u8],
            message: &[u8],
            context: Option<&[u8]>,
            signature: &[u8],
        ) -> bool {
            let expected = Self::sign(algorithm, public_key, message, context);
            ct_eq_slices(&expected, signature)
        }
    }

    impl SignatureSigner for HmacSignatureVerifier {
        fn sign_component(
            &self,
            algorithm: &str,
            secret_key: &[u8],
            preimage: &[u8],
            context: Option<&[u8]>,
        ) -> Result<Vec<u8>, CustodySignError> {
            Ok(Self::sign(algorithm, secret_key, preimage, context))
        }
    }

    /// Deterministic pure-Rust `KemComponent` test double for building a genuine
    /// `VerifiedProtectedEnvelope` via `munio-custody`.
    struct TestKemComponent {
        algorithm: &'static str,
        ct_len: usize,
        tag_byte: u8,
    }

    impl KemComponent for TestKemComponent {
        fn algorithm(&self) -> &'static str {
            self.algorithm
        }

        fn encapsulate(
            &self,
            recipient_public_key: &[u8],
        ) -> Result<KemEncapsulationOutput, CustodyEnvelopeError> {
            let mut ct = vec![self.tag_byte; self.ct_len];
            if let (Some(dst), Some(src)) = (ct.first_mut(), recipient_public_key.first()) {
                *dst ^= *src;
            }
            let ss = hmac_sha512(&[self.tag_byte; 32], recipient_public_key)
                .map_err(|_| CustodyEnvelopeError::Integrity)?;
            Ok(KemEncapsulationOutput {
                ciphertext: ct,
                shared_secret: SecretVec::new(ss.as_slice()[..32].to_vec()),
            })
        }

        fn decapsulate(
            &self,
            recipient_secret_key: &[u8],
            ciphertext: &[u8],
        ) -> Result<SecretVec, CustodyEnvelopeError> {
            let ss = hmac_sha512(recipient_secret_key, ciphertext)
                .map_err(|_| CustodyEnvelopeError::Integrity)?;
            Ok(SecretVec::new(ss.as_slice()[..32].to_vec()))
        }
    }

    fn build_verified_protected_envelope(
        tenant_id: TenantId,
        payload_class: PayloadClass,
        plaintext: &[u8],
    ) -> Result<VerifiedProtectedEnvelope, Box<dyn std::error::Error>> {
        let mut store = InMemoryCustodyStore::new();
        let recipient_keys = vec![
            RecipientPublicComponent {
                algorithm: String::from("x25519"),
                public_key: vec![1; X25519_PUBLIC_KEY_LEN],
            },
            RecipientPublicComponent {
                algorithm: String::from("ml-kem-768"),
                public_key: vec![2; ML_KEM_768_ENCAPSULATION_KEY_LEN],
            },
            RecipientPublicComponent {
                algorithm: String::from("hqc-3-r20261012"),
                public_key: vec![3; 16],
            },
        ];
        let keyset = RecipientKeySet::new(
            tenant_id.clone(),
            String::from("ks-escrow"),
            1,
            EnvelopeSuite::Mne3X25519MlKem768Hqc3,
            recipient_keys.clone(),
        )?;
        store.insert(keyset)?;
        let header = encode_protected_envelope_header(
            EnvelopeSuite::Mne3X25519MlKem768Hqc3,
            payload_class,
            &tenant_id,
            "ks-escrow",
            1,
            b"escrow-meta",
        )?;
        let kem_x = TestKemComponent {
            algorithm: "x25519",
            ct_len: X25519_PUBLIC_KEY_LEN,
            tag_byte: 0x5A,
        };
        let kem_ml = TestKemComponent {
            algorithm: "ml-kem-768",
            ct_len: ML_KEM_768_CIPHERTEXT_LEN,
            tag_byte: 0x42,
        };
        let kem_hqc = TestKemComponent {
            algorithm: "hqc-3-r20261012",
            ct_len: 16,
            tag_byte: 0x77,
        };
        let kems: [&dyn KemComponent; 3] = [&kem_x, &kem_ml, &kem_hqc];
        let env: EncryptedEnvelope = seal_envelope(
            EnvelopeSuite::Mne3X25519MlKem768Hqc3,
            "agent-1",
            "escrow-srv",
            &header,
            &recipient_keys,
            &kems,
            &TestAead,
            plaintext,
            64,
        )?;
        let digest = env.canonical_digest()?;
        let att_subject = encode_protected_envelope_attestation_subject(
            payload_class,
            &tenant_id,
            "ks-escrow",
            1,
            "agent-1",
            "escrow-srv",
            &digest,
            TEST_ISSUED_AT,
            TEST_ISSUED_AT + 3_600,
        )?;
        let sig_suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let (gov_signing_keys, gov_trusted_keys) = test_cosign_keypair(sig_suite, "gov-k", 0x51);
        let gov_register =
            GovernanceTrustRootRegister::from_configured_entries(vec![GovernanceTrustRootEntry {
                root_epoch: 1,
                governance_suite: sig_suite,
                trusted_keys: gov_trusted_keys,
            }])?;
        let gov_root = gov_register.active_root();
        let (signing_keys, trusted_keys) = test_cosign_keypair(sig_suite, "custody-k", 0x11);
        let reg_subject = encode_custody_authority_registration_subject(
            &tenant_id,
            CustodyAuthorityRole::EnvelopeAttestation,
            &trusted_keys,
            &gov_root.binding(),
            TEST_ISSUED_AT,
            TEST_ISSUED_AT + 86_400,
            1,
        )?;
        let reg_attestation = sign_cosignature_envelope(
            SignatureDomain::CustodyAuthorityRegistration,
            sig_suite,
            &reg_subject,
            &gov_signing_keys,
            &HmacSignatureVerifier,
        )?;
        let att_env = sign_cosignature_envelope(
            SignatureDomain::CustodyAttestation,
            sig_suite,
            &att_subject,
            &signing_keys,
            &HmacSignatureVerifier,
        )?;
        let authority = CustodyAttestationAuthority::from_governance_registration(
            tenant_id.clone(),
            trusted_keys,
            &reg_attestation,
            gov_root,
            TEST_ISSUED_AT,
            TEST_ISSUED_AT + 86_400,
            1,
            TEST_ISSUED_AT,
            1,
            CryptoProfile::HybridDefenseInDepth,
            0,
            None,
            None,
            None,
            &HmacSignatureVerifier,
        )?;
        let expected_root = gov_root.binding();
        Ok(verify_custody_attested_protected_envelope(
            &env,
            payload_class,
            &tenant_id,
            "ks-escrow",
            1,
            "agent-1",
            "escrow-srv",
            &store,
            &att_env,
            TEST_ISSUED_AT,
            TEST_ISSUED_AT + 3_600,
            TEST_ISSUED_AT,
            CryptoProfile::HybridDefenseInDepth,
            sig_suite,
            0,
            None,
            None,
            &expected_root,
            None,
            &authority,
            1,
            &HmacSignatureVerifier,
        )?)
    }

    fn test_cosign_keypair(
        sig_suite: SignatureSuite,
        prefix: &str,
        seed_base: u8,
    ) -> (Vec<SigningComponentKey>, Vec<TrustedComponentKey>) {
        let mut signing_keys = Vec::new();
        let mut trusted_keys = Vec::new();
        for (idx, alg) in sig_suite.component_algorithms().iter().enumerate() {
            let key_bytes = vec![seed_base.wrapping_add(u8::try_from(idx).unwrap_or(0)); 32];
            let key_id = format!("{prefix}{idx}");
            signing_keys.push(SigningComponentKey {
                algorithm: String::from(*alg),
                key_id: key_id.clone(),
                secret_key: SecretVec::new(key_bytes.clone()),
            });
            trusted_keys.push(TrustedComponentKey {
                algorithm: String::from(*alg),
                key_id,
                public_key: key_bytes,
            });
        }
        (signing_keys, trusted_keys)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "test helper explicitly binds all key destruction approval subject fields"
    )]
    fn sign_destruction_approval_full(
        tenant_id: &TenantId,
        ring_instance_id: &str,
        ring_genesis_fingerprint: Sha256Digest,
        key_name: &str,
        version: u64,
        expected_min_decryption_version: u64,
        approval_record_id: &str,
        issued_at_secs: u64,
        expires_at_secs: u64,
        dependency_inventory_verified: bool,
        backup_restore_verified: bool,
        signing_keys: &[SigningComponentKey],
    ) -> Result<KeyDestructionApproval, Box<dyn std::error::Error>> {
        let sig_suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let subject = encode_key_destruction_approval_subject(
            tenant_id,
            ring_instance_id,
            ring_genesis_fingerprint,
            key_name,
            version,
            expected_min_decryption_version,
            approval_record_id,
            issued_at_secs,
            expires_at_secs,
            dependency_inventory_verified,
            backup_restore_verified,
        )?;
        let approval_signature = sign_cosignature_envelope(
            SignatureDomain::TenantAuthorization,
            sig_suite,
            &subject,
            signing_keys,
            &HmacSignatureVerifier,
        )?;
        Ok(KeyDestructionApproval {
            dependency_inventory_verified,
            backup_restore_verified,
            approval_record_id: String::from(approval_record_id),
            issued_at_secs,
            expires_at_secs,
            approval_signature,
        })
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "test helper explicitly binds tenant, ring genesis fingerprint, key, version, and approval fields"
    )]
    fn sign_destruction_approval(
        tenant_id: &TenantId,
        ring_genesis_fingerprint: Sha256Digest,
        key_name: &str,
        version: u64,
        approval_record_id: &str,
        dependency_inventory_verified: bool,
        backup_restore_verified: bool,
        signing_keys: &[SigningComponentKey],
    ) -> Result<KeyDestructionApproval, Box<dyn std::error::Error>> {
        sign_destruction_approval_full(
            tenant_id,
            TEST_RING_INSTANCE_ID,
            ring_genesis_fingerprint,
            key_name,
            version,
            version + 1,
            approval_record_id,
            TEST_ISSUED_AT,
            TEST_ISSUED_AT + 3_600,
            dependency_inventory_verified,
            backup_restore_verified,
            signing_keys,
        )
    }

    fn build_destruction_authority(
        tenant_id: TenantId,
        sig_suite: SignatureSuite,
        approver_trusted_keys: Vec<TrustedComponentKey>,
        gov_seed: u8,
    ) -> Result<TenantKeyDestructionAuthority, Box<dyn std::error::Error>> {
        let (gov_signing_keys, gov_trusted_keys) =
            test_cosign_keypair(sig_suite, "gov-k", gov_seed);
        let gov_register =
            GovernanceTrustRootRegister::from_configured_entries(vec![GovernanceTrustRootEntry {
                root_epoch: 1,
                governance_suite: sig_suite,
                trusted_keys: gov_trusted_keys,
            }])?;
        let gov_root = gov_register.active_root();
        let reg_subject = encode_custody_authority_registration_subject(
            &tenant_id,
            CustodyAuthorityRole::TenantApprover,
            &approver_trusted_keys,
            &gov_root.binding(),
            TEST_ISSUED_AT,
            TEST_ISSUED_AT + 86_400,
            1,
        )?;
        let reg_attestation = sign_cosignature_envelope(
            SignatureDomain::CustodyAuthorityRegistration,
            sig_suite,
            &reg_subject,
            &gov_signing_keys,
            &HmacSignatureVerifier,
        )?;
        Ok(TenantKeyDestructionAuthority::from_governance_registration(
            tenant_id,
            approver_trusted_keys,
            TEST_ISSUED_AT,
            TEST_ISSUED_AT + 86_400,
            1,
            TEST_ISSUED_AT,
            1,
            &reg_attestation,
            gov_root,
            CryptoProfile::HybridDefenseInDepth,
            0,
            None,
            None,
            None,
            &HmacSignatureVerifier,
        )?)
    }

    fn test_governance_trust_root(
        prefix: &str,
        gov_seed: u8,
    ) -> Result<GovernanceTrustRootBinding, Box<dyn std::error::Error>> {
        let sig_suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let (_gov_signing_keys, gov_trusted_keys) =
            test_cosign_keypair(sig_suite, prefix, gov_seed);
        let gov_register =
            GovernanceTrustRootRegister::from_configured_entries(vec![GovernanceTrustRootEntry {
                root_epoch: 1,
                governance_suite: sig_suite,
                trusted_keys: gov_trusted_keys,
            }])?;
        Ok(gov_register.active_root().binding())
    }

    fn test_pinned_endpoint() -> Result<PinnedTransportEndpoint, Box<dyn std::error::Error>> {
        Ok(PinnedTransportEndpoint::new_tls13(
            "https://openbao.munio.example:8200",
            Sha256Digest::from_bytes([0x5Au8; 32]),
        )?)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "Test helper mirrors full signed floor-advance subject parameters"
    )]
    fn sign_min_decryption_floor_approval(
        tenant_id: &TenantId,
        ring_instance_id: &str,
        ring_genesis_fingerprint: Sha256Digest,
        key_name: &str,
        current_min_decryption_version: u64,
        target_min_decryption_version: u64,
        approval_record_id: &str,
        issued_at_secs: u64,
        expires_at_secs: u64,
        signing_keys: &[SigningComponentKey],
    ) -> Result<MinDecryptionFloorApproval, Box<dyn std::error::Error>> {
        let sig_suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let subject = encode_min_decryption_floor_approval_subject(
            tenant_id,
            ring_instance_id,
            ring_genesis_fingerprint,
            key_name,
            current_min_decryption_version,
            target_min_decryption_version,
            approval_record_id,
            issued_at_secs,
            expires_at_secs,
        )?;
        let approval_signature = sign_cosignature_envelope(
            SignatureDomain::TenantAuthorization,
            sig_suite,
            &subject,
            signing_keys,
            &HmacSignatureVerifier,
        )?;
        Ok(MinDecryptionFloorApproval {
            approval_record_id: String::from(approval_record_id),
            issued_at_secs,
            expires_at_secs,
            approval_signature,
        })
    }

    fn advance_ring_min_decryption_version(
        ring: &mut StorageKekRing,
        target_version: u64,
        approval_record_id: &str,
        gov_seed: u8,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let sig_suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let (approver_signing_keys, approver_trusted_keys) =
            test_cosign_keypair(sig_suite, "floor-apr", 0x62);
        let authority = build_destruction_authority(
            ring.tenant_id().clone(),
            sig_suite,
            approver_trusted_keys,
            gov_seed,
        )?;
        let approval = sign_min_decryption_floor_approval(
            ring.tenant_id(),
            ring.ring_instance_id(),
            ring.ring_genesis_fingerprint(),
            ring.key_name(),
            ring.controls().min_decryption_version,
            target_version,
            approval_record_id,
            TEST_ISSUED_AT,
            TEST_ISSUED_AT + 3_600,
            &approver_signing_keys,
        )?;
        let clock = FixedClock::new(TEST_ISSUED_AT);
        ring.set_min_decryption_version(
            target_version,
            &approval,
            CryptoProfile::HybridDefenseInDepth,
            sig_suite,
            0,
            None,
            None,
            None,
            &authority,
            1,
            &HmacSignatureVerifier,
            &clock,
        )?;
        Ok(())
    }

    fn build_test_restore_anchor(
        tenant_id: &TenantId,
        ring_instance_id: &str,
        key_name: &str,
        min_decryption_floor: u64,
        versions: &BTreeMap<u64, RestoredKekVersion>,
    ) -> Result<RestoredKekAnchor, Box<dyn std::error::Error>> {
        let mut destroyed_versions = BTreeSet::new();
        let mut key_fingerprints = BTreeMap::new();
        let mut latest_version_floor = min_decryption_floor;
        let mut active_key_activated_at_secs = TEST_ISSUED_AT;
        for (&version, state) in versions {
            if version > latest_version_floor {
                latest_version_floor = version;
            }
            match state {
                RestoredKekVersion::Destroyed => {
                    destroyed_versions.insert(version);
                }
                RestoredKekVersion::Active {
                    key: kek,
                    activated_at_secs,
                } => {
                    active_key_activated_at_secs = *activated_at_secs;
                    key_fingerprints.insert(
                        version,
                        compute_kek_version_fingerprint(
                            tenant_id,
                            ring_instance_id,
                            key_name,
                            version,
                            kek,
                        )?,
                    );
                }
                RestoredKekVersion::DecryptOnly { key: kek, .. } => {
                    key_fingerprints.insert(
                        version,
                        compute_kek_version_fingerprint(
                            tenant_id,
                            ring_instance_id,
                            key_name,
                            version,
                            kek,
                        )?,
                    );
                }
            }
        }
        let ring_genesis_fingerprint = key_fingerprints
            .get(&1)
            .copied()
            .unwrap_or_else(|| Sha256Digest::from_bytes([0x6E; 32]));
        let consumed_approval_ids_digest = compute_consumed_approval_ids_digest(&BTreeSet::new())?;
        Ok(RestoredKekAnchor {
            min_decryption_floor,
            latest_version_floor,
            active_key_activated_at_secs,
            auto_rotate_period_secs: 86_400,
            min_authority_revocation_epoch: 1,
            monotonic_clock_floor_secs: active_key_activated_at_secs,
            ring_genesis_fingerprint,
            consumed_approval_ids_digest,
            destroyed_versions,
            key_fingerprints,
            governance_trust_root: test_governance_trust_root("gov-k", 0x51)?,
        })
    }

    // -----------------------------------------------------------------------
    // Minimal RFC 2986 PKCS#10 DER and RFC 5280 X.509 v3 DER test builders
    // -----------------------------------------------------------------------

    fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(value.len() + 5);
        out.push(tag);
        if value.len() < 128 {
            out.push(u8::try_from(value.len()).unwrap_or(0));
        } else if value.len() <= 0xFF {
            out.push(0x81);
            out.push(u8::try_from(value.len()).unwrap_or(0));
        } else {
            out.push(0x82);
            let len_u16 = u16::try_from(value.len()).unwrap_or(0);
            out.extend_from_slice(&len_u16.to_be_bytes());
        }
        out.extend_from_slice(value);
        out
    }

    fn der_seq(parts: &[Vec<u8>]) -> Vec<u8> {
        let mut body = Vec::new();
        for p in parts {
            body.extend_from_slice(p);
        }
        der_tlv(0x30, &body)
    }

    fn der_set(parts: &[Vec<u8>]) -> Vec<u8> {
        let mut body = Vec::new();
        for p in parts {
            body.extend_from_slice(p);
        }
        der_tlv(0x31, &body)
    }

    fn der_oid(content: &[u8]) -> Vec<u8> {
        der_tlv(0x06, content)
    }

    fn der_bit_string(unused: u8, bytes: &[u8]) -> Vec<u8> {
        let mut body = Vec::with_capacity(bytes.len() + 1);
        body.push(unused);
        body.extend_from_slice(bytes);
        der_tlv(0x03, &body)
    }

    fn der_octet_string(bytes: &[u8]) -> Vec<u8> {
        der_tlv(0x04, bytes)
    }

    fn der_bool(val: bool) -> Vec<u8> {
        der_tlv(0x01, &[if val { 0xFF } else { 0x00 }])
    }

    fn der_int(bytes: &[u8]) -> Vec<u8> {
        der_tlv(0x02, bytes)
    }

    fn der_alg(oid: &[u8]) -> Vec<u8> {
        der_seq(&[der_oid(oid)])
    }

    fn der_alg_ed25519() -> Vec<u8> {
        der_alg(OID_ED25519)
    }

    fn der_spki_with_alg(oid: &[u8], public_key: &[u8]) -> Vec<u8> {
        der_seq(&[der_alg(oid), der_bit_string(0, public_key)])
    }

    fn der_spki(public_key: &[u8]) -> Vec<u8> {
        der_spki_with_alg(OID_ED25519, public_key)
    }

    fn der_dn(cn: &str) -> Vec<u8> {
        // OID 2.5.4.3 (id-at-commonName)
        let cn_oid = der_oid(&[0x55, 0x04, 0x03]);
        let cn_val = der_tlv(0x0C, cn.as_bytes());
        let atv = der_seq(&[cn_oid, cn_val]);
        der_seq(&[der_set(&[atv])])
    }

    fn der_ext(oid: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
        let mut parts = vec![der_oid(oid)];
        if critical {
            parts.push(der_bool(true));
        }
        parts.push(der_octet_string(value));
        der_seq(&parts)
    }

    fn der_san_ext(uri_sans: &[&str], extra_dns: Option<&str>) -> Vec<u8> {
        let mut entries = Vec::new();
        for uri in uri_sans {
            entries.push(der_tlv(0x86, uri.as_bytes()));
        }
        if let Some(dns) = extra_dns {
            entries.push(der_tlv(0x82, dns.as_bytes()));
        }
        let san_seq = der_seq(&entries);
        der_ext(OID_SUBJECT_ALT_NAME, true, &san_seq)
    }

    fn der_eku_ext(ekus: &[CertEku]) -> Vec<u8> {
        let oids: Vec<Vec<u8>> = ekus
            .iter()
            .map(|e| match e {
                CertEku::ServerAuth => der_oid(OID_EKU_SERVER_AUTH),
                CertEku::ClientAuth => der_oid(OID_EKU_CLIENT_AUTH),
            })
            .collect();
        let seq = der_seq(&oids);
        der_ext(OID_EXT_KEY_USAGE, false, &seq)
    }

    fn der_basic_constraints_ext_with_critical(
        is_ca: bool,
        path_len: Option<u8>,
        critical: bool,
    ) -> Vec<u8> {
        let mut parts = Vec::new();
        if is_ca {
            parts.push(der_bool(true));
        }
        if let Some(pl) = path_len {
            parts.push(der_int(&[pl]));
        }
        let seq = der_seq(&parts);
        der_ext(OID_BASIC_CONSTRAINTS, critical, &seq)
    }

    fn der_basic_constraints_ext(is_ca: bool, path_len: Option<u8>) -> Vec<u8> {
        der_basic_constraints_ext_with_critical(is_ca, path_len, true)
    }

    fn der_key_usage_ext_raw(unused_bits: u8, bytes: &[u8], critical: bool) -> Vec<u8> {
        let bits = der_bit_string(unused_bits, bytes);
        der_ext(OID_KEY_USAGE, critical, &bits)
    }

    fn der_key_usage_ext(first_byte: u8) -> Vec<u8> {
        let unused_bits = if first_byte == 0 {
            0
        } else {
            u8::try_from(first_byte.trailing_zeros()).unwrap_or(0)
        };
        der_key_usage_ext_raw(unused_bits, &[first_byte], true)
    }

    fn build_pkcs10_csr_der_with_alg(
        alg: PkiSignatureAlgorithm,
        public_key: &[u8],
        extensions: &[Vec<u8>],
        corrupt_signature: bool,
    ) -> Result<(Vec<u8>, Sha256Digest), Box<dyn std::error::Error>> {
        let spki = der_spki_with_alg(alg.oid_der(), public_key);
        let spki_fp = try_sha256(&spki)?;
        let exts_seq = der_seq(extensions);
        let ext_req_attr = der_seq(&[der_oid(OID_EXTENSION_REQUEST), der_set(&[exts_seq])]);
        let attrs = der_tlv(0xA0, &ext_req_attr);
        let subject = der_seq(&[]);
        let cri = der_seq(&[der_int(&[0x00]), subject, spki, attrs]);
        let mut sig = HmacSignatureVerifier::sign(
            alg.as_str(),
            public_key,
            &cri,
            alg.x509_signature_context(),
        );
        if corrupt_signature && let Some(first) = sig.first_mut() {
            *first ^= 0xFF;
        }
        let csr = der_seq(&[cri, der_alg(alg.oid_der()), der_bit_string(0, &sig)]);
        Ok((csr, spki_fp))
    }

    fn build_pkcs10_csr_der(
        public_key: &[u8],
        extensions: &[Vec<u8>],
        corrupt_signature: bool,
    ) -> Result<(Vec<u8>, Sha256Digest), Box<dyn std::error::Error>> {
        build_pkcs10_csr_der_with_alg(
            PkiSignatureAlgorithm::Ed25519,
            public_key,
            extensions,
            corrupt_signature,
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "test X.509 CA chain builder parameterizes subject, issuer, keys, validity, and extensions"
    )]
    fn build_x509_v3_ca_cert_pem_signed(
        subject_alg: PkiSignatureAlgorithm,
        subject_public_key: &[u8],
        subject_cn: &str,
        issuer_alg: PkiSignatureAlgorithm,
        issuer_public_key: &[u8],
        issuer_cn: &str,
        not_before_tag: u8,
        not_before_str: &[u8],
        not_after_tag: u8,
        not_after_str: &[u8],
        extensions: &[Vec<u8>],
        corrupt_signature: bool,
    ) -> Result<(String, Sha256Digest), Box<dyn std::error::Error>> {
        let version = der_tlv(0xA0, &der_int(&[0x02]));
        let serial = der_int(&[0x01]);
        let sig_alg = der_alg(issuer_alg.oid_der());
        let issuer_dn = der_dn(issuer_cn);
        let subject_dn = der_dn(subject_cn);
        let validity = der_seq(&[
            der_tlv(not_before_tag, not_before_str),
            der_tlv(not_after_tag, not_after_str),
        ]);
        let spki = der_spki_with_alg(subject_alg.oid_der(), subject_public_key);
        let exts = der_tlv(0xA3, &der_seq(extensions));
        let tbs = der_seq(&[
            version,
            serial,
            sig_alg.clone(),
            issuer_dn,
            validity,
            subject_dn,
            spki,
            exts,
        ]);
        let mut sig = HmacSignatureVerifier::sign(
            issuer_alg.as_str(),
            issuer_public_key,
            &tbs,
            issuer_alg.x509_signature_context(),
        );
        if corrupt_signature && let Some(first) = sig.first_mut() {
            *first ^= 0xFF;
        }
        let cert = der_seq(&[tbs, sig_alg, der_bit_string(0, &sig)]);
        let cert_fp = try_sha256(&cert)?;
        Ok((encode_pem("CERTIFICATE", &cert), cert_fp))
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "test X.509 CA builder parameterizes explicit DER validity and extension fields"
    )]
    fn build_x509_v3_ca_cert_pem(
        alg: PkiSignatureAlgorithm,
        ca_public_key: &[u8],
        cn: &str,
        not_before_tag: u8,
        not_before_str: &[u8],
        not_after_tag: u8,
        not_after_str: &[u8],
        extensions: &[Vec<u8>],
    ) -> Result<(String, Sha256Digest), Box<dyn std::error::Error>> {
        build_x509_v3_ca_cert_pem_signed(
            alg,
            ca_public_key,
            cn,
            alg,
            ca_public_key,
            cn,
            not_before_tag,
            not_before_str,
            not_after_tag,
            not_after_str,
            extensions,
            false,
        )
    }

    fn test_issuing_ca() -> Result<(String, Sha256Digest), Box<dyn std::error::Error>> {
        build_x509_v3_ca_cert_pem(
            PkiSignatureAlgorithm::Ed25519,
            &TEST_CA_PK,
            TEST_ISSUER_CN,
            0x17,
            b"261101000000Z",
            0x17,
            b"271201000000Z",
            &[
                der_basic_constraints_ext(true, Some(0)),
                der_key_usage_ext(0x04),
            ],
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "test helper for X.509 v3 cert variants"
    )]
    fn build_x509_v3_cert_pem_custom(
        serial_bytes: &[u8],
        not_before_tag: u8,
        not_before_str: &[u8],
        not_after_tag: u8,
        not_after_str: &[u8],
        issuer_cn: &str,
        leaf_alg: PkiSignatureAlgorithm,
        sig_alg_enum: PkiSignatureAlgorithm,
        public_key: &[u8],
        signer_ca_pk: &[u8],
        extensions: &[Vec<u8>],
        corrupt_signature: bool,
    ) -> String {
        let version = der_tlv(0xA0, &der_int(&[0x02]));
        let serial = der_int(serial_bytes);
        let sig_alg = der_alg(sig_alg_enum.oid_der());
        let issuer = der_dn(issuer_cn);
        let validity = der_seq(&[
            der_tlv(not_before_tag, not_before_str),
            der_tlv(not_after_tag, not_after_str),
        ]);
        let subject = der_seq(&[]);
        let spki = der_spki_with_alg(leaf_alg.oid_der(), public_key);
        let exts = der_tlv(0xA3, &der_seq(extensions));
        let tbs = der_seq(&[
            version,
            serial,
            sig_alg.clone(),
            issuer,
            validity,
            subject,
            spki,
            exts,
        ]);
        let mut sig = HmacSignatureVerifier::sign(
            sig_alg_enum.as_str(),
            signer_ca_pk,
            &tbs,
            sig_alg_enum.x509_signature_context(),
        );
        if corrupt_signature && let Some(first) = sig.first_mut() {
            *first ^= 0xFF;
        }
        let cert = der_seq(&[tbs, sig_alg, der_bit_string(0, &sig)]);
        encode_pem("CERTIFICATE", &cert)
    }

    fn build_x509_v3_cert_pem(
        serial_bytes: &[u8],
        not_before_tag: u8,
        not_before_str: &[u8],
        not_after_tag: u8,
        not_after_str: &[u8],
        public_key: &[u8],
        extensions: &[Vec<u8>],
    ) -> String {
        build_x509_v3_cert_pem_custom(
            serial_bytes,
            not_before_tag,
            not_before_str,
            not_after_tag,
            not_after_str,
            TEST_ISSUER_CN,
            PkiSignatureAlgorithm::Ed25519,
            PkiSignatureAlgorithm::Ed25519,
            public_key,
            &TEST_CA_PK,
            extensions,
            false,
        )
    }

    // -----------------------------------------------------------------------
    // Stub OpenBao 2.2.0 transport
    // -----------------------------------------------------------------------

    struct StubTransport {
        pinned_endpoint: PinnedTransportEndpoint,
        get_json_responses: BTreeMap<String, Result<JsonValue, SecretsError>>,
        secret_payload_responses: BTreeMap<String, Result<Vec<u8>, SecretsError>>,
        post_json_responses: BTreeMap<String, Result<JsonValue, SecretsError>>,
        recorded_gets: RefCell<Vec<String>>,
        recorded_secret_gets: RefCell<Vec<String>>,
        recorded_posts: RefCell<Vec<(String, JsonValue)>>,
    }

    impl StubTransport {
        fn healthy_openbao() -> Self {
            let pinned_endpoint = PinnedTransportEndpoint::fixture_openbao_tls13();
            let mut transport = Self {
                pinned_endpoint,
                get_json_responses: BTreeMap::new(),
                secret_payload_responses: BTreeMap::new(),
                post_json_responses: BTreeMap::new(),
                recorded_gets: RefCell::new(Vec::new()),
                recorded_secret_gets: RefCell::new(Vec::new()),
                recorded_posts: RefCell::new(Vec::new()),
            };
            transport.set_native_health(true, false, false, "2.2.0", "cluster-uuid-1", "bao-prod");
            transport
        }

        fn set_native_health(
            &mut self,
            initialized: bool,
            sealed: bool,
            standby: bool,
            version: &str,
            cluster_id: &str,
            cluster_name: &str,
        ) {
            let mut map = BTreeMap::new();
            map.insert(String::from("initialized"), JsonValue::Bool(initialized));
            map.insert(String::from("sealed"), JsonValue::Bool(sealed));
            map.insert(String::from("standby"), JsonValue::Bool(standby));
            map.insert(
                String::from("version"),
                JsonValue::String(String::from(version)),
            );
            map.insert(
                String::from("cluster_id"),
                JsonValue::String(String::from(cluster_id)),
            );
            map.insert(
                String::from("cluster_name"),
                JsonValue::String(String::from(cluster_name)),
            );
            self.get_json_responses
                .insert(String::from("/v1/sys/health"), Ok(JsonValue::Object(map)));
        }

        fn set_kv_v2_secret(
            &mut self,
            path: &str,
            value: &str,
            version: u64,
            destroyed: bool,
            deletion_time: &str,
        ) {
            let payload = format!(
                "{{\"request_id\":\"req-1\",\"data\":{{\"data\":{{\"value\":\"{value}\"}},\"metadata\":{{\"version\":{version},\"destroyed\":{destroyed},\"deletion_time\":\"{deletion_time}\"}}}}}}"
            );
            self.secret_payload_responses
                .insert(String::from(path), Ok(payload.into_bytes()));
        }

        fn set_pki_sign_response(
            &mut self,
            path: &str,
            cert_pem: &str,
            issuing_ca_pem: &str,
            serial: &str,
            expiration: i64,
        ) {
            let mut data = BTreeMap::new();
            data.insert(
                String::from("certificate"),
                JsonValue::String(String::from(cert_pem)),
            );
            data.insert(
                String::from("issuing_ca"),
                JsonValue::String(String::from(issuing_ca_pem)),
            );
            data.insert(
                String::from("serial_number"),
                JsonValue::String(String::from(serial)),
            );
            data.insert(String::from("expiration"), JsonValue::Int(expiration));
            let mut root = BTreeMap::new();
            root.insert(String::from("data"), JsonValue::Object(data));
            self.post_json_responses
                .insert(String::from(path), Ok(JsonValue::Object(root)));
        }
    }

    impl OpenBaoTransport for StubTransport {
        fn pinned_endpoint(&self) -> &PinnedTransportEndpoint {
            &self.pinned_endpoint
        }

        fn get_json(&self, path: &str) -> Result<JsonValue, SecretsError> {
            self.recorded_gets.borrow_mut().push(String::from(path));
            self.get_json_responses
                .get(path)
                .cloned()
                .unwrap_or(Err(SecretsError::NotFound))
        }

        fn get_secret_payload(&self, path: &str) -> Result<SecretTransportPayload, SecretsError> {
            self.recorded_secret_gets
                .borrow_mut()
                .push(String::from(path));
            let raw = self
                .secret_payload_responses
                .get(path)
                .cloned()
                .unwrap_or(Err(SecretsError::NotFound))?;
            SecretTransportPayload::new(raw)
        }

        fn post_json(&self, path: &str, body: &JsonValue) -> Result<JsonValue, SecretsError> {
            self.recorded_posts
                .borrow_mut()
                .push((String::from(path), body.clone()));
            self.post_json_responses
                .get(path)
                .cloned()
                .unwrap_or(Err(SecretsError::NotFound))
        }
    }

    #[derive(Clone, Copy)]
    struct FixedClock(u64);

    impl FixedClock {
        const fn new(now_secs: u64) -> Self {
            Self(now_secs)
        }
    }

    impl TrustedClock for FixedClock {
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

    fn peer_ip(ip: IpAddr) -> Result<ObservedPeerIp, Box<dyn std::error::Error>> {
        Ok(ObservedPeerIp::from_transport_peer(ip)?)
    }

    static BOOTSTRAP_ISSUER_COUNTER: AtomicU64 = AtomicU64::new(1);
    static OIDC_JTI_COUNTER: AtomicU64 = AtomicU64::new(1);

    fn default_test_purposes() -> BTreeSet<SecretPurpose> {
        BTreeSet::from([
            SecretPurpose::DatabaseCredential,
            SecretPurpose::StorageKek,
            SecretPurpose::TransportPki,
            SecretPurpose::EscrowSecret,
            SecretPurpose::ConnectorCredential,
            SecretPurpose::WorkloadBootstrap,
        ])
    }

    fn default_test_non_pki_purposes() -> BTreeSet<SecretPurpose> {
        BTreeSet::from([
            SecretPurpose::DatabaseCredential,
            SecretPurpose::StorageKek,
            SecretPurpose::EscrowSecret,
            SecretPurpose::ConnectorCredential,
            SecretPurpose::WorkloadBootstrap,
        ])
    }

    fn default_test_prefixes() -> BTreeSet<String> {
        BTreeSet::from([
            String::from("db"),
            String::from("pki"),
            String::from("tenant"),
            String::from("kv"),
            String::from("escrow"),
            String::from("connector"),
            String::from("storage"),
            String::from("bootstrap"),
        ])
    }

    fn authorize_test_bootstrap_issuer(
        verifier: &mut CryptographicWorkloadVerifier<'_>,
        tenant: &TenantId,
        issuer_role: &PrincipalId,
        consumer_role: &PrincipalId,
        clock: &dyn TrustedClock,
    ) -> Result<TrustedBootstrapIssuer, Box<dyn std::error::Error>> {
        let seq = BOOTSTRAP_ISSUER_COUNTER.fetch_add(1, Ordering::Relaxed);
        let issuer_url = format!("https://bootstrap-issuer-{seq}.munio.example");
        let subject = format!("system:serviceaccount:bootstrap:issuer-{seq}");
        let binding = WorkloadIdentityBinding::new(
            tenant.clone(),
            issuer_role.clone(),
            BTreeSet::new(),
            default_test_non_pki_purposes(),
            default_test_prefixes(),
        )?;
        let cfg = OidcIssuerTrustConfig::new(
            BTreeSet::from([String::from(TEST_OIDC_AUDIENCE)]),
            BTreeMap::from([(
                String::from(TEST_OIDC_KID),
                OidcVerificationKey {
                    algorithm: PkiSignatureAlgorithm::Ed25519,
                    public_key_bytes: TEST_OIDC_PK.to_vec(),
                },
            )]),
            BTreeMap::from([(subject.clone(), binding)]),
            MAX_WORKLOAD_TOKEN_TTL_SECS,
        )?;
        verifier.register_oidc_issuer(issuer_url.clone(), cfg)?;
        let now = clock.now_secs();
        let jwt = build_signed_oidc_jwt(
            &issuer_url,
            &subject,
            TEST_OIDC_AUDIENCE,
            now,
            Some(now),
            now.saturating_add(MAX_WORKLOAD_TOKEN_TTL_SECS),
        );
        let auth = verifier.authenticate(
            WorkloadIdentityCredential::OidcJwt {
                compact_jws: &jwt,
                expected_audience: TEST_OIDC_AUDIENCE,
            },
            tenant.clone(),
            issuer_role.clone(),
        )?;
        Ok(verifier.authorize_bootstrap_issuer(auth, consumer_role)?)
    }

    fn mint_standalone_bootstrap_issuer(
        tenant: &TenantId,
        issuer_role: &PrincipalId,
        consumer_role: &PrincipalId,
        now_secs: u64,
    ) -> Result<TrustedBootstrapIssuer, Box<dyn std::error::Error>> {
        let clock = FixedClock::new(now_secs);
        let wrap_store = InMemoryWrapStore::new(&clock);
        let mut verifier = CryptographicWorkloadVerifier::new(
            &HmacSignatureVerifier,
            &wrap_store,
            Arc::new(clock),
        );
        let policy = AppRoleBootstrap::new(
            tenant.clone(),
            issuer_role.clone(),
            consumer_role.clone(),
            MAX_SECRET_ID_TTL_SECS,
            MAX_SECRET_ID_USES,
            MAX_WORKLOAD_TOKEN_TTL_SECS,
            BTreeSet::from([String::from("10.0.0.0/16")]),
        )?;
        verifier.register_approle_identity(
            policy,
            BTreeSet::new(),
            default_test_non_pki_purposes(),
            default_test_prefixes(),
        )?;
        authorize_test_bootstrap_issuer(&mut verifier, tenant, issuer_role, consumer_role, &clock)
    }

    struct SteppingClock {
        ticks: std::sync::Mutex<std::collections::VecDeque<u64>>,
        fallback: u64,
    }

    impl SteppingClock {
        fn new(ticks: &[u64]) -> Self {
            let fallback = ticks.last().copied().unwrap_or(TEST_ISSUED_AT);
            Self {
                ticks: std::sync::Mutex::new(ticks.iter().copied().collect()),
                fallback,
            }
        }
    }

    impl TrustedClock for SteppingClock {
        fn now_secs(&self) -> u64 {
            self.ticks
                .lock()
                .ok()
                .and_then(|mut q| q.pop_front())
                .unwrap_or(self.fallback)
        }
    }

    const TEST_OIDC_ISSUER: &str = "https://oidc.munio.example";
    const TEST_OIDC_SUBJECT: &str = "system:serviceaccount:core:workload";
    const TEST_OIDC_AUDIENCE: &str = "munio-secrets";
    const TEST_OIDC_KID: &str = "oidc-k1";
    const TEST_OIDC_PK: [u8; 32] = [0x0Du8; 32];

    fn build_signed_oidc_jwt_raw(
        header_json: &str,
        payload_json: &str,
        alg: PkiSignatureAlgorithm,
        public_key: &[u8],
        corrupt_signature: bool,
    ) -> String {
        let header_b64 = encode_base64url_nopad(header_json.as_bytes());
        let payload_b64 = encode_base64url_nopad(payload_json.as_bytes());
        let signing_input = format!("{header_b64}.{payload_b64}");
        let mut sig = HmacSignatureVerifier::sign(
            alg.as_str(),
            public_key,
            signing_input.as_bytes(),
            alg.x509_signature_context(),
        );
        if corrupt_signature && let Some(first) = sig.first_mut() {
            *first ^= 0xFF;
        }
        let sig_b64 = encode_base64url_nopad(&sig);
        format!("{signing_input}.{sig_b64}")
    }

    fn build_signed_oidc_jwt(
        issuer: &str,
        subject: &str,
        audience: &str,
        iat: u64,
        nbf: Option<u64>,
        exp: u64,
    ) -> String {
        let jti_seq = OIDC_JTI_COUNTER.fetch_add(1, Ordering::Relaxed);
        let header = format!(r#"{{"alg":"EdDSA","kid":"{TEST_OIDC_KID}","typ":"JWT"}}"#);
        let nbf_part = nbf.map_or_else(String::new, |v| format!(r#","nbf":{v}"#));
        let payload = format!(
            r#"{{"iss":"{issuer}","sub":"{subject}","aud":"{audience}","jti":"oidc-jti-{jti_seq}","iat":{iat}{nbf_part},"exp":{exp}}}"#
        );
        build_signed_oidc_jwt_raw(
            &header,
            &payload,
            PkiSignatureAlgorithm::Ed25519,
            &TEST_OIDC_PK,
            false,
        )
    }

    struct OwnedSpiffePop {
        challenge_nonce: [u8; 32],
        channel_binding: [u8; 32],
        issued_at_secs: u64,
        expires_at_secs: u64,
        challenge_mac: [u8; 32],
        signature: Vec<u8>,
    }

    impl OwnedSpiffePop {
        fn as_proof(&self) -> SpiffeProofOfPossession<'_> {
            SpiffeProofOfPossession {
                challenge_nonce: self.challenge_nonce,
                channel_binding: self.channel_binding,
                issued_at_secs: self.issued_at_secs,
                expires_at_secs: self.expires_at_secs,
                challenge_mac: self.challenge_mac,
                signature: &self.signature,
            }
        }
    }

    fn sign_spiffe_pop(
        verifier: &CryptographicWorkloadVerifier<'_>,
        entropy: &dyn AuthEntropySource,
        leaf_cert_pem: &str,
        _clock: &dyn TrustedClock,
        channel_binding: [u8; 32],
    ) -> Result<(SpiffePopChallenge, OwnedSpiffePop), Box<dyn std::error::Error>> {
        let leaf_der = decode_pem(leaf_cert_pem, "CERTIFICATE")?;
        let leaf = parse_x509_v3_cert(&leaf_der)?;
        let spiffe_id = ParsedSpiffeId::parse(&leaf.uri_san)?;
        let leaf_spki_sha256 = try_sha256(leaf.spki_der)?;
        let challenge = verifier.issue_spiffe_pop_challenge(
            entropy,
            channel_binding,
            MAX_SPIFFE_POP_CHALLENGE_TTL_SECS,
        )?;
        let preimage = encode_spiffe_pop_preimage(
            challenge.challenge_nonce(),
            challenge.channel_binding(),
            &leaf_spki_sha256,
            &spiffe_id,
            challenge.issued_at_secs(),
            challenge.expires_at_secs(),
        )?;
        let signature = HmacSignatureVerifier::sign(
            leaf.spki_algorithm.as_str(),
            leaf.public_key_bytes,
            &preimage,
            leaf.spki_algorithm.x509_signature_context(),
        );
        let proof = OwnedSpiffePop {
            challenge_nonce: *challenge.challenge_nonce(),
            channel_binding: *challenge.channel_binding(),
            issued_at_secs: challenge.issued_at_secs(),
            expires_at_secs: challenge.expires_at_secs(),
            challenge_mac: *challenge.challenge_mac(),
            signature,
        };
        Ok((challenge, proof))
    }

    fn dummy_spiffe_pop() -> OwnedSpiffePop {
        OwnedSpiffePop {
            challenge_nonce: [0x11; 32],
            channel_binding: [0x22; 32],
            issued_at_secs: TEST_ISSUED_AT,
            expires_at_secs: TEST_ISSUED_AT + 30,
            challenge_mac: [0x44; 32],
            signature: vec![0x33; 64],
        }
    }

    fn valid_unverified_spiffe_pop(
        verifier: &CryptographicWorkloadVerifier<'_>,
        entropy: &dyn AuthEntropySource,
        channel_binding: [u8; 32],
    ) -> Result<OwnedSpiffePop, Box<dyn std::error::Error>> {
        let challenge = verifier.issue_spiffe_pop_challenge(
            entropy,
            channel_binding,
            MAX_SPIFFE_POP_CHALLENGE_TTL_SECS,
        )?;
        Ok(OwnedSpiffePop {
            challenge_nonce: *challenge.challenge_nonce(),
            channel_binding: *challenge.channel_binding(),
            issued_at_secs: challenge.issued_at_secs(),
            expires_at_secs: challenge.expires_at_secs(),
            challenge_mac: *challenge.challenge_mac(),
            signature: vec![0x33; 64],
        })
    }

    fn oidc_auth_with_grants(
        tenant: TenantId,
        principal_id: PrincipalId,
        now_secs: u64,
        authorized_spiffe_ids: BTreeSet<ParsedSpiffeId>,
        allowed_purposes: BTreeSet<SecretPurpose>,
        allowed_path_prefixes: BTreeSet<String>,
    ) -> Result<VerifiedWorkloadAuth, SecretsError> {
        let clock = FixedClock::new(now_secs);
        let wrap_store = InMemoryWrapStore::new(&clock);
        let mut verifier = CryptographicWorkloadVerifier::new(
            &HmacSignatureVerifier,
            &wrap_store,
            Arc::new(clock),
        );
        let mut td_paths: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for spiffe_id in &authorized_spiffe_ids {
            td_paths
                .entry(spiffe_id.trust_domain().to_owned())
                .or_default()
                .insert(spiffe_id.path().to_owned());
        }
        for (td, paths) in td_paths {
            let td_cfg = SpiffeTrustDomainConfig::new(
                Sha256Digest::from_bytes([0xAAu8; 32]),
                PkiSignatureAlgorithm::default_allowed(),
                paths,
                MAX_WORKLOAD_TOKEN_TTL_SECS,
            )?;
            verifier.register_spiffe_trust_domain(&td, td_cfg)?;
        }
        let binding = WorkloadIdentityBinding::new(
            tenant.clone(),
            principal_id.clone(),
            authorized_spiffe_ids,
            allowed_purposes,
            allowed_path_prefixes,
        )?;
        let subject_map = BTreeMap::from([(String::from(TEST_OIDC_SUBJECT), binding)]);
        let cfg = OidcIssuerTrustConfig::new(
            BTreeSet::from([String::from(TEST_OIDC_AUDIENCE)]),
            BTreeMap::from([(
                String::from(TEST_OIDC_KID),
                OidcVerificationKey {
                    algorithm: PkiSignatureAlgorithm::Ed25519,
                    public_key_bytes: TEST_OIDC_PK.to_vec(),
                },
            )]),
            subject_map,
            MAX_WORKLOAD_TOKEN_TTL_SECS,
        )?;
        verifier.register_oidc_issuer(TEST_OIDC_ISSUER, cfg)?;
        let exp = now_secs.saturating_add(MAX_WORKLOAD_TOKEN_TTL_SECS);
        let jwt = build_signed_oidc_jwt(
            TEST_OIDC_ISSUER,
            TEST_OIDC_SUBJECT,
            TEST_OIDC_AUDIENCE,
            now_secs,
            Some(now_secs),
            exp,
        );
        verifier.authenticate(
            WorkloadIdentityCredential::OidcJwt {
                compact_jws: &jwt,
                expected_audience: TEST_OIDC_AUDIENCE,
            },
            tenant,
            principal_id,
        )
    }

    fn oidc_auth_with_spiffe_ids(
        tenant: TenantId,
        principal_id: PrincipalId,
        now_secs: u64,
        authorized_spiffe_ids: BTreeSet<ParsedSpiffeId>,
    ) -> Result<VerifiedWorkloadAuth, SecretsError> {
        let purposes = if authorized_spiffe_ids.is_empty() {
            default_test_non_pki_purposes()
        } else {
            default_test_purposes()
        };
        oidc_auth_with_grants(
            tenant,
            principal_id,
            now_secs,
            authorized_spiffe_ids,
            purposes,
            default_test_prefixes(),
        )
    }

    fn oidc_auth_on_verifier(
        verifier: &mut CryptographicWorkloadVerifier<'_>,
        clock: &AtomicClock,
        tenant: TenantId,
        principal_id: PrincipalId,
        now_secs: u64,
    ) -> Result<VerifiedWorkloadAuth, SecretsError> {
        let prev = clock.now_secs();
        clock.set(now_secs);
        let binding = WorkloadIdentityBinding::new(
            tenant.clone(),
            principal_id.clone(),
            BTreeSet::new(),
            default_test_non_pki_purposes(),
            default_test_prefixes(),
        )?;
        let subject_map = BTreeMap::from([(String::from(TEST_OIDC_SUBJECT), binding)]);
        let cfg = OidcIssuerTrustConfig::new(
            BTreeSet::from([String::from(TEST_OIDC_AUDIENCE)]),
            BTreeMap::from([(
                String::from(TEST_OIDC_KID),
                OidcVerificationKey {
                    algorithm: PkiSignatureAlgorithm::Ed25519,
                    public_key_bytes: TEST_OIDC_PK.to_vec(),
                },
            )]),
            subject_map,
            MAX_WORKLOAD_TOKEN_TTL_SECS,
        )?;
        if verifier
            .register_oidc_issuer(TEST_OIDC_ISSUER, cfg.clone())
            .is_err()
        {
            verifier.replace_oidc_issuer(TEST_OIDC_ISSUER, cfg)?;
        }
        let exp = now_secs.saturating_add(MAX_WORKLOAD_TOKEN_TTL_SECS);
        let jwt = build_signed_oidc_jwt(
            TEST_OIDC_ISSUER,
            TEST_OIDC_SUBJECT,
            TEST_OIDC_AUDIENCE,
            now_secs,
            Some(now_secs),
            exp,
        );
        let result = verifier.authenticate(
            WorkloadIdentityCredential::OidcJwt {
                compact_jws: &jwt,
                expected_audience: TEST_OIDC_AUDIENCE,
            },
            tenant,
            principal_id,
        );
        clock.set(prev);
        result
    }

    fn oidc_auth(
        tenant: TenantId,
        principal_id: PrincipalId,
        now_secs: u64,
    ) -> Result<VerifiedWorkloadAuth, SecretsError> {
        oidc_auth_with_spiffe_ids(tenant, principal_id, now_secs, BTreeSet::new())
    }

    fn spiffe_auth_with_grants(
        spiffe_id: &str,
        tenant: TenantId,
        principal_id: PrincipalId,
        now_secs: u64,
        allowed_purposes: BTreeSet<SecretPurpose>,
        allowed_path_prefixes: BTreeSet<String>,
    ) -> Result<VerifiedWorkloadAuth, Box<dyn std::error::Error>> {
        let parsed = ParsedSpiffeId::parse(spiffe_id)?;
        let (ca_pem, ca_fp) = build_x509_v3_ca_cert_pem(
            PkiSignatureAlgorithm::Ed25519,
            &TEST_CA_PK,
            TEST_ISSUER_CN,
            0x17,
            b"700101000000Z",
            0x17,
            b"491231235959Z",
            &[
                der_basic_constraints_ext(true, Some(0)),
                der_key_usage_ext(0x04),
            ],
        )?;
        let leaf_pem = build_x509_v3_cert_pem(
            &[0x5F, 0x01],
            0x17,
            b"700101000000Z",
            0x17,
            b"491231235959Z",
            &[0x55u8; 32],
            &[
                der_basic_constraints_ext(false, None),
                der_key_usage_ext(0x80),
                der_san_ext(&[spiffe_id], None),
                der_eku_ext(&[CertEku::ClientAuth, CertEku::ServerAuth]),
            ],
        );
        let clock = FixedClock::new(now_secs);
        let wrap_store = InMemoryWrapStore::new(&clock);
        let mut verifier = CryptographicWorkloadVerifier::new(
            &HmacSignatureVerifier,
            &wrap_store,
            Arc::new(clock),
        );
        let td_cfg = SpiffeTrustDomainConfig::new(
            ca_fp,
            PkiSignatureAlgorithm::default_allowed(),
            BTreeSet::from([String::from(parsed.path())]),
            MAX_WORKLOAD_TOKEN_TTL_SECS,
        )?;
        verifier.register_spiffe_trust_domain(parsed.trust_domain(), td_cfg)?;
        verifier.register_spiffe_identity(
            parsed,
            tenant.clone(),
            principal_id.clone(),
            allowed_purposes,
            allowed_path_prefixes,
        )?;
        let chain = vec![ca_pem];
        let entropy = CounterEntropy::new(701);
        let (_pop_challenge, pop_proof) =
            sign_spiffe_pop(&verifier, &entropy, &leaf_pem, &clock, [0x5A; 32])?;
        Ok(verifier.authenticate(
            WorkloadIdentityCredential::SpiffeX509Svid {
                leaf_cert_pem: &leaf_pem,
                ca_chain_pem: &chain,
                proof_of_possession: pop_proof.as_proof(),
                observed_channel_binding: pop_proof.channel_binding,
            },
            tenant,
            principal_id,
        )?)
    }

    fn spiffe_auth_for(
        spiffe_id: &str,
        tenant: TenantId,
        principal_id: PrincipalId,
        now_secs: u64,
    ) -> Result<VerifiedWorkloadAuth, Box<dyn std::error::Error>> {
        spiffe_auth_with_grants(
            spiffe_id,
            tenant,
            principal_id,
            now_secs,
            default_test_purposes(),
            default_test_prefixes(),
        )
    }

    fn caller_for(
        tenant: TenantId,
        purposes: &[SecretPurpose],
        prefixes: &[&str],
        spiffe_ids: &[&str],
        issued_at: u64,
        ttl: u64,
    ) -> Result<WorkloadCallerContext, Box<dyn std::error::Error>> {
        let caller_principal = principal("workload:server-a")?;
        let purpose_set: BTreeSet<SecretPurpose> = purposes.iter().copied().collect();
        let prefix_set: BTreeSet<String> = prefixes.iter().map(|s| String::from(*s)).collect();
        let grant_purposes = if purpose_set.is_empty() {
            if spiffe_ids.is_empty() {
                default_test_non_pki_purposes()
            } else {
                default_test_purposes()
            }
        } else {
            purpose_set.clone()
        };
        let grant_prefixes = if prefix_set.is_empty() {
            default_test_prefixes()
        } else {
            prefix_set.clone()
        };
        let auth = if spiffe_ids.len() == 1 {
            spiffe_auth_with_grants(
                spiffe_ids[0],
                tenant,
                caller_principal,
                issued_at,
                grant_purposes,
                grant_prefixes,
            )?
        } else {
            let mut spiffe_set = BTreeSet::new();
            for s in spiffe_ids {
                spiffe_set.insert(ParsedSpiffeId::parse(s)?);
            }
            oidc_auth_with_grants(
                tenant,
                caller_principal,
                issued_at,
                spiffe_set,
                grant_purposes,
                grant_prefixes,
            )?
        };
        let lease = IssuedLease::issue(auth, "lease-001", ttl)?;
        Ok(WorkloadCallerContext::from_lease(
            lease,
            purpose_set,
            prefix_set,
        )?)
    }

    fn standard_openbao_qualification(
        trust_bundle_epoch: u64,
    ) -> Result<OpenBaoQualification, Box<dyn std::error::Error>> {
        let (_, ca_cert_fp) = test_issuing_ca()?;
        Ok(OpenBaoQualification {
            expected_openbao_version: String::from("2.2.0"),
            expected_cluster_id: String::from("cluster-uuid-1"),
            expected_cluster_name: String::from("bao-prod"),
            expected_endpoint: test_pinned_endpoint()?,
            mounts: OpenBaoMountConfig::standard(
                trust_bundle_epoch,
                PinnedCaTrustAnchor::IssuingCaCertSha256(ca_cert_fp),
            )?,
        })
    }

    // -----------------------------------------------------------------------
    // Tests: Reference, Surface Leak Detection, Health
    // -----------------------------------------------------------------------

    #[test]
    fn secret_ref_roundtrip_and_domain_isolation() -> TestResult {
        let ta = tenant_a()?;
        for kind in [
            SecretProviderKind::OpenBao,
            SecretProviderKind::VaultCompat,
            SecretProviderKind::OfflineLocal,
        ] {
            assert_eq!(SecretProviderKind::parse(kind.as_str()), Ok(kind));
            assert_eq!(format!("{kind}"), kind.as_str());
        }
        assert!(SecretProviderKind::parse("unknown").is_err());

        for purpose in [
            SecretPurpose::DatabaseCredential,
            SecretPurpose::StorageKek,
            SecretPurpose::TransportPki,
            SecretPurpose::EscrowSecret,
            SecretPurpose::ConnectorCredential,
            SecretPurpose::WorkloadBootstrap,
        ] {
            assert_eq!(SecretPurpose::parse(purpose.as_str()), Ok(purpose));
            assert_eq!(format!("{purpose}"), purpose.as_str());
            assert!(purpose.custody_domain().is_management_plane_reachable());
            assert!(
                purpose
                    .custody_domain()
                    .require_management_plane_reachable()
                    .is_ok()
            );
        }
        assert_eq!(
            SecretPurpose::WorkloadBootstrap.custody_domain(),
            CustodyDomain::WorkloadAuthentication
        );
        assert_eq!(
            SecretPurpose::DatabaseCredential.custody_domain(),
            CustodyDomain::TransportPkiAndStorage
        );
        assert!(SecretPurpose::parse("invalid").is_err());

        assert!(!CustodyDomain::SealAdministration.is_management_plane_reachable());
        assert!(!CustodyDomain::TenantApproval.is_management_plane_reachable());
        assert_eq!(
            CustodyDomain::SealAdministration.as_str(),
            "seal-administration"
        );
        assert_eq!(
            CustodyDomain::WorkloadAuthentication.as_str(),
            "workload-authentication"
        );
        assert_eq!(
            CustodyDomain::TransportPkiAndStorage.as_str(),
            "transport-pki-and-storage"
        );
        assert_eq!(CustodyDomain::TenantApproval.as_str(), "tenant-approval");
        assert!(matches!(
            CustodyDomain::SealAdministration.require_management_plane_reachable(),
            Err(SecretsError::ForbiddenCustodyDomain {
                domain: CustodyDomain::SealAdministration,
                ..
            })
        ));
        assert!(matches!(
            CustodyDomain::TenantApproval.require_management_plane_reachable(),
            Err(SecretsError::ForbiddenCustodyDomain {
                domain: CustodyDomain::TenantApproval,
                ..
            })
        ));

        let unversioned = SecretRef::new(
            SecretProviderKind::OpenBao,
            ta.clone(),
            SecretPurpose::DatabaseCredential,
            "db/app-rw",
            None,
        )?;
        assert_eq!(unversioned.provider(), SecretProviderKind::OpenBao);
        assert_eq!(unversioned.tenant_id(), &ta);
        assert_eq!(unversioned.domain(), CustodyDomain::TransportPkiAndStorage);
        assert_eq!(unversioned.purpose(), SecretPurpose::DatabaseCredential);
        assert_eq!(unversioned.path(), "db/app-rw");
        assert_eq!(unversioned.version(), None);
        assert_eq!(SecretRef::parse(&unversioned.to_string()), Ok(unversioned));

        let versioned = SecretRef::new(
            SecretProviderKind::VaultCompat,
            ta.clone(),
            SecretPurpose::ConnectorCredential,
            "connectors/ssh-1.prod",
            Some(7),
        )?;
        assert_eq!(versioned.version(), Some(7));
        assert_eq!(SecretRef::parse(&versioned.to_string()), Ok(versioned));

        for bad_root in [
            "sys/health",
            "auth/approle",
            "seal/root",
            "unseal/key",
            "approver/key1",
            "tenant-approval/key1",
            "tenant_approval/key1",
        ] {
            assert!(matches!(
                SecretRef::new(
                    SecretProviderKind::OpenBao,
                    ta.clone(),
                    SecretPurpose::DatabaseCredential,
                    bad_root,
                    None,
                ),
                Err(SecretsError::ForbiddenCustodyDomain { .. })
            ));
        }

        assert!(
            SecretRef::new(
                SecretProviderKind::OpenBao,
                TenantId::nil(),
                SecretPurpose::DatabaseCredential,
                "db/rw",
                None,
            )
            .is_err()
        );
        assert!(
            SecretRef::new(
                SecretProviderKind::OpenBao,
                ta.clone(),
                SecretPurpose::DatabaseCredential,
                "db/rw",
                Some(0),
            )
            .is_err()
        );
        for bad_path in [
            "",
            "/leading",
            "trailing/",
            "double//slash",
            "db/../other",
            "db/./other",
            "Upper/Case",
            "space in/path",
        ] {
            assert!(
                SecretRef::new(
                    SecretProviderKind::OpenBao,
                    ta.clone(),
                    SecretPurpose::DatabaseCredential,
                    bad_path,
                    None,
                )
                .is_err()
            );
        }
        let max_len_path = "a".repeat(MAX_SECRET_PATH_LEN);
        assert!(
            SecretRef::new(
                SecretProviderKind::OpenBao,
                ta.clone(),
                SecretPurpose::DatabaseCredential,
                max_len_path,
                None,
            )
            .is_ok()
        );
        let too_long_path = "a".repeat(MAX_SECRET_PATH_LEN + 1);
        assert!(
            SecretRef::new(
                SecretProviderKind::OpenBao,
                ta.clone(),
                SecretPurpose::DatabaseCredential,
                too_long_path,
                None,
            )
            .is_err()
        );
        let max_segments = vec!["s"; MAX_SECRET_PATH_SEGMENTS].join("/");
        assert!(
            SecretRef::new(
                SecretProviderKind::OpenBao,
                ta.clone(),
                SecretPurpose::DatabaseCredential,
                max_segments,
                None,
            )
            .is_ok()
        );
        let too_many_segments = vec!["s"; MAX_SECRET_PATH_SEGMENTS + 1].join("/");
        assert!(
            SecretRef::new(
                SecretProviderKind::OpenBao,
                ta,
                SecretPurpose::DatabaseCredential,
                too_many_segments,
                None,
            )
            .is_err()
        );

        for bad_uri in [
            "http://openbao/a/b/c",
            "secretref://openbao",
            "secretref://openbao/0193a8b2-7c4d-7e01-8a9b-0123456789ab",
            "secretref://openbao/0193a8b2-7c4d-7e01-8a9b-0123456789ab/database-credential",
            "secretref://openbao/bad-uuid/database-credential/db/rw",
            "secretref://openbao/0193a8b2-7c4d-7e01-8a9b-0123456789ab/database-credential/db/rw?x=1",
            "secretref://openbao/0193a8b2-7c4d-7e01-8a9b-0123456789ab/database-credential/db/rw?v=01",
            "secretref://openbao/0193a8b2-7c4d-7e01-8a9b-0123456789ab/database-credential/db/rw?v=+1",
            "secretref://openbao/0193a8b2-7c4d-7e01-8a9b-0123456789ab/database-credential/db/rw?v=",
            "secretref://openbao/0193a8b2-7c4d-7e01-8a9b-0123456789ab/database-credential/db/rw?v=99999999999999999999999999",
        ] {
            assert!(
                SecretRef::parse(bad_uri).is_err(),
                "expected err for {bad_uri}"
            );
        }
        Ok(())
    }

    #[test]
    fn secret_material_redaction_and_surface_leak_rejection() -> TestResult {
        assert!(SecretMaterial::new(Vec::new()).is_err());
        assert!(SecretMaterial::from_secret_vec(SecretVec::new(Vec::new())).is_err());
        let mat = SecretMaterial::new(b"top-secret-password".to_vec())?;
        assert_eq!(mat.len(), 19);
        assert_eq!(mat.expose_bytes(), b"top-secret-password");
        let debug_str = format!("{mat:?}");
        assert_eq!(debug_str, "SecretMaterial([REDACTED])");
        assert!(!debug_str.contains("top-secret"));

        // Safe non-secret text passes without false positives.
        assert!(
            reject_secret_in_surface(
                "secretref://openbao/0193a8b2-7c4d-7e01-8a9b-0123456789ab/database-credential/db/keys.prod"
            )
            .is_ok()
        );
        assert!(reject_secret_in_surface("docs.reference_123456789012").is_ok());
        assert!(reject_secret_in_surface("my_s.abcdef1234567890").is_ok());
        assert!(reject_secret_in_surface("my-s.abcdef1234567890").is_ok());
        assert!(reject_secret_in_surface("s.12345678901").is_ok());
        assert!(reject_secret_in_surface("v1.2.3-rc1").is_ok());
        assert!(reject_secret_in_surface("eyJshort.short.sig").is_ok());
        assert!(reject_secret_in_surface("s.123456789012").is_err());

        for leaked in [
            concat!("---", "--BEGIN ", "PRIVATE ", "KEY---", "--\nabc"),
            concat!("---", "--BEGIN ", "EC ", "PRIVATE ", "KEY---", "--\nabc"),
            concat!("---", "--BEGIN ", "RSA ", "PRIVATE ", "KEY---", "--\nabc"),
            concat!("---", "--BEGIN ", "DSA ", "PRIVATE ", "KEY---", "--\nabc"),
            concat!(
                "---", "--BEGIN ", "OPENSSH ", "PRIVATE ", "KEY---", "--\nabc"
            ),
            concat!(
                "---",
                "--BEGIN ",
                "ENCRYPTED ",
                "PRIVATE ",
                "KEY---",
                "--\nabc"
            ),
            concat!(
                "---",
                "--BEGIN ",
                "PGP ",
                "PRIVATE ",
                "KEY BLOCK---",
                "--\nabc"
            ),
            concat!("token=", "hvs", ".CAESIJ1234567890abcdef"),
            concat!("hvb", ".AAAAA1234567890abcdef"),
            concat!("hvr", ".AAAAA1234567890abcdef"),
            "auth s.abcdef1234567890",
            concat!("SECRET_ID", "=abcd-1234"),
            concat!("secret-id", "=abcd-1234"),
            concat!("secret_id", ": abcd-1234"),
            concat!("secret-id", ": abcd-1234"),
            concat!("X-Vault-", "Token: foo"),
            concat!("X-OpenBao-", "Token: bar"),
            concat!("BAO_TOKEN", "=xyz"),
            concat!("VAULT_TOKEN", "=xyz"),
            concat!(
                "eyJhbGciOiJSUzI1NiJ9",
                ".",
                "eyJzdWIiOiJ3b3JrbG9hZCJ9",
                ".",
                "c2lnbmF0dXJlMTIzNDU2"
            ),
        ] {
            assert!(
                matches!(
                    reject_secret_in_surface(leaked),
                    Err(SecretsError::SecretExposureDetected(_))
                ),
                "expected leak detection for {leaked}"
            );
        }
        Ok(())
    }

    #[test]
    fn health_states_auto_unseal_cycles_and_backup_recovery() -> TestResult {
        for (state, expected_str, operational) in [
            (CustodyHealthState::Sealed, "sealed", false),
            (CustodyHealthState::Unsealed, "unsealed", true),
            (CustodyHealthState::Degraded, "degraded", false),
            (CustodyHealthState::RenewalAtRisk, "renewal-at-risk", true),
            (CustodyHealthState::Expired, "expired", false),
            (
                CustodyHealthState::RecoveryRequired,
                "recovery-required",
                false,
            ),
        ] {
            assert_eq!(state.as_str(), expected_str);
            assert_eq!(state.allows_new_secret_work(), operational);
            assert_eq!(state.require_operational().is_ok(), operational);
        }

        assert!(
            CustodyHealthReport::new(
                SecretProviderKind::OpenBao,
                CustodyHealthState::Unsealed,
                BTreeSet::new(),
                "",
                "ok",
            )
            .is_err()
        );

        let mut affected = BTreeSet::new();
        affected.insert(String::from("pki"));
        let report = CustodyHealthReport::new(
            SecretProviderKind::OpenBao,
            CustodyHealthState::Sealed,
            affected.clone(),
            "bao-eu-1",
            "cluster sealed",
        )?;
        assert_eq!(report.provider(), SecretProviderKind::OpenBao);
        assert_eq!(report.state(), CustodyHealthState::Sealed);
        assert_eq!(report.affected_capabilities(), &affected);
        assert_eq!(report.seal_cluster_id(), "bao-eu-1");
        assert_eq!(report.detail(), "cluster sealed");

        assert!(
            validate_auto_unseal_acyclic(&[
                AutoUnsealEdge {
                    cluster_id: String::from("bao-prod"),
                    unseal_provider_id: String::from("bao-mid"),
                },
                AutoUnsealEdge {
                    cluster_id: String::from("bao-prod"),
                    unseal_provider_id: String::from("bao-mid"),
                },
                AutoUnsealEdge {
                    cluster_id: String::from("bao-mid"),
                    unseal_provider_id: String::from("kms-hsm-1"),
                },
                AutoUnsealEdge {
                    cluster_id: String::from("bao-staging"),
                    unseal_provider_id: String::from("kms-hsm-1"),
                },
            ])
            .is_ok()
        );

        assert!(matches!(
            validate_auto_unseal_acyclic(&[AutoUnsealEdge {
                cluster_id: String::new(),
                unseal_provider_id: String::from("kms"),
            }]),
            Err(SecretsError::CircularAutoUnseal(_))
        ));
        assert!(matches!(
            validate_auto_unseal_acyclic(&[AutoUnsealEdge {
                cluster_id: String::from("bao-a"),
                unseal_provider_id: String::from("bao-a"),
            }]),
            Err(SecretsError::CircularAutoUnseal(_))
        ));
        assert!(matches!(
            validate_auto_unseal_acyclic(&[
                AutoUnsealEdge {
                    cluster_id: String::from("bao-a"),
                    unseal_provider_id: String::from("bao-b"),
                },
                AutoUnsealEdge {
                    cluster_id: String::from("bao-b"),
                    unseal_provider_id: String::from("bao-c"),
                },
                AutoUnsealEdge {
                    cluster_id: String::from("bao-c"),
                    unseal_provider_id: String::from("bao-a"),
                },
            ]),
            Err(SecretsError::CircularAutoUnseal(_))
        ));

        assert!(matches!(
            BackupRestoreVerification {
                surviving_seal_keys_verified: false,
                independent_tenant_trust_recovered: true,
                recovery_shares_present: true,
            }
            .validate(),
            Err(SecretsError::RecoveryRequirementUnmet(_))
        ));
        assert!(matches!(
            BackupRestoreVerification {
                surviving_seal_keys_verified: true,
                independent_tenant_trust_recovered: false,
                recovery_shares_present: true,
            }
            .validate(),
            Err(SecretsError::RecoveryRequirementUnmet(_))
        ));
        assert!(
            BackupRestoreVerification {
                surviving_seal_keys_verified: true,
                independent_tenant_trust_recovered: true,
                recovery_shares_present: false,
            }
            .validate()
            .is_ok()
        );
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Tests: Workload Auth, CIDRs, Cumulative Lease Cap, SVID Caller Binding
    // -----------------------------------------------------------------------

    #[test]
    fn workload_auth_wrapped_token_lease_and_access_enforcement() -> TestResult {
        let ta = tenant_a()?;
        let tb = tenant_b()?;
        let issuer = principal("workload:issuer")?;
        let consumer = principal("workload:consumer")?;
        let cidrs: BTreeSet<String> =
            [String::from("10.10.0.0/24"), String::from("fd00:1234::/64")]
                .into_iter()
                .collect();

        // AppRole validation including CIDR bounds, non-nil tenant, and SecretID check.
        assert!(
            AppRoleBootstrap::new(
                TenantId::nil(),
                issuer.clone(),
                consumer.clone(),
                MAX_SECRET_ID_TTL_SECS,
                MAX_SECRET_ID_USES,
                MAX_WORKLOAD_TOKEN_TTL_SECS,
                cidrs.clone(),
            )
            .is_err()
        );
        assert!(
            AppRoleBootstrap::new(
                ta.clone(),
                issuer.clone(),
                issuer.clone(),
                MAX_SECRET_ID_TTL_SECS,
                MAX_SECRET_ID_USES,
                MAX_WORKLOAD_TOKEN_TTL_SECS,
                cidrs.clone(),
            )
            .is_err()
        );
        assert!(
            AppRoleBootstrap::new(
                ta.clone(),
                issuer.clone(),
                consumer.clone(),
                0,
                1,
                600,
                cidrs.clone()
            )
            .is_err()
        );
        assert!(
            AppRoleBootstrap::new(
                ta.clone(),
                issuer.clone(),
                consumer.clone(),
                MAX_SECRET_ID_TTL_SECS + 1,
                1,
                600,
                cidrs.clone(),
            )
            .is_err()
        );
        assert!(
            AppRoleBootstrap::new(
                ta.clone(),
                issuer.clone(),
                consumer.clone(),
                60,
                2,
                600,
                cidrs.clone()
            )
            .is_err()
        );
        assert!(
            AppRoleBootstrap::new(
                ta.clone(),
                issuer.clone(),
                consumer.clone(),
                60,
                0,
                600,
                cidrs.clone()
            )
            .is_err()
        );
        assert!(
            AppRoleBootstrap::new(
                ta.clone(),
                issuer.clone(),
                consumer.clone(),
                60,
                1,
                0,
                cidrs.clone()
            )
            .is_err()
        );
        assert!(
            AppRoleBootstrap::new(
                ta.clone(),
                issuer.clone(),
                consumer.clone(),
                60,
                1,
                MAX_WORKLOAD_TOKEN_TTL_SECS + 1,
                cidrs.clone(),
            )
            .is_err()
        );
        assert!(
            AppRoleBootstrap::new(
                ta.clone(),
                issuer.clone(),
                consumer.clone(),
                60,
                1,
                600,
                BTreeSet::new(),
            )
            .is_err()
        );
        for bad_cidr in [
            "10.0.0.1",
            "10.0.0.5/8",
            "10.10.0.1/24",
            "10.0.0.0/33",
            "10.0.0.0/08",
            "10.0.0.0/",
            "10.0.0.0/abc",
            "fd00:1234::1/64",
            "fd00::/129",
            "not-an-ip/24",
        ] {
            let bad_set: BTreeSet<String> = [String::from(bad_cidr)].into_iter().collect();
            assert!(
                AppRoleBootstrap::new(
                    ta.clone(),
                    issuer.clone(),
                    consumer.clone(),
                    60,
                    1,
                    600,
                    bad_set
                )
                .is_err(),
                "expected bad CIDR rejection for {bad_cidr}"
            );
        }

        let approle = AppRoleBootstrap::new(
            ta.clone(),
            issuer.clone(),
            consumer.clone(),
            MAX_SECRET_ID_TTL_SECS,
            MAX_SECRET_ID_USES,
            MAX_WORKLOAD_TOKEN_TTL_SECS,
            cidrs.clone(),
        )?;
        assert_eq!(approle.tenant_id(), &ta);
        assert_eq!(approle.issuer_role(), &issuer);
        assert_eq!(approle.consumer_role(), &consumer);
        assert_eq!(approle.secret_id_ttl_secs(), MAX_SECRET_ID_TTL_SECS);
        assert_eq!(approle.token_ttl_secs(), MAX_WORKLOAD_TOKEN_TTL_SECS);
        assert_eq!(approle.allowed_cidrs(), &cidrs);
        assert!(
            approle
                .enforce_source_ip(peer_ip(IpAddr::V4(Ipv4Addr::new(10, 10, 0, 42)))?)
                .is_ok()
        );
        assert!(
            approle
                .enforce_source_ip(peer_ip(IpAddr::V4(Ipv4Addr::new(10, 10, 1, 1)))?)
                .is_err()
        );
        assert!(
            approle
                .enforce_source_ip(peer_ip(IpAddr::V6(Ipv6Addr::new(
                    0xfd00, 0x1234, 0, 0, 0, 0, 0, 7
                )))?)
                .is_ok()
        );
        assert!(
            approle
                .enforce_source_ip(peer_ip(IpAddr::V6(Ipv6Addr::new(
                    0xfd00, 0x9999, 0, 0, 0, 0, 0, 7
                )))?)
                .is_err()
        );
        assert!(
            AppRoleBootstrap::validate_bootstrap_secret_id(&SecretMaterial::new(
                b"sid-9f8e7d6c".to_vec()
            )?)
            .is_ok()
        );
        assert!(
            AppRoleBootstrap::validate_bootstrap_secret_id(&SecretMaterial::new(
                b"bad secret with space".to_vec()
            )?)
            .is_err()
        );
        assert!(
            AppRoleBootstrap::validate_bootstrap_secret_id(&SecretMaterial::new(vec![b'a'; 257])?)
                .is_err()
        );

        // Strict SPIFFE & OIDC workload auth validation.
        let spiffe = WorkloadAuthMethod::SpiffeWorkloadApi {
            spiffe_id: String::from("spiffe://munio.example/ns/core/sa/server"),
        };
        assert!(spiffe.validate().is_ok());
        assert!(spiffe.is_runtime_workload_identity());
        for bad_spiffe in [
            "https://wrong",
            "spiffe://no-path",
            "spiffe:///empty-domain",
            "spiffe://domain/",
            "spiffe://domain/../escape",
            "spiffe://UPPER.EXAMPLE/ns/core",
            "spiffe://munio.example/ns/core?q=1",
            "spiffe://munio.example/ns/core#frag",
        ] {
            assert!(
                WorkloadAuthMethod::SpiffeWorkloadApi {
                    spiffe_id: String::from(bad_spiffe),
                }
                .validate()
                .is_err()
            );
        }

        for good_issuer in [
            "https://issuer.example",
            "https://issuer.example:8443/realms/munio",
            "https://[2001:db8::1]:8443/oidc",
            "https://[2001:db8::1]/",
        ] {
            let oidc = WorkloadAuthMethod::OidcWorkloadIdentity {
                issuer: String::from(good_issuer),
                subject: String::from("system:serviceaccount:munio:server"),
            };
            assert!(oidc.validate().is_ok(), "expected ok for {good_issuer}");
            assert!(oidc.is_runtime_workload_identity());
        }
        let bidi_rlo = char::from_u32(0x202E).unwrap_or('x');
        let bidi_issuer = format!("https://issuer.example/{bidi_rlo}path");
        let bidi_subject = format!("sub{bidi_rlo}1");
        let long_issuer = format!("https://issuer.example/{}", "a".repeat(2050));
        for bad_issuer in [
            "http://insecure.example",
            "https://",
            "https://user@issuer.example",
            "https://issuer.example?query=1",
            "https://issuer.example#frag",
            "https://issuer.example/a/../b",
            "https://issuer.example/a/./b",
            "https://issuer.example//double",
            "https://UPPER.example",
            "https://issuer.example:0",
            "https://issuer.example:0443",
            "https://issuer.example:99999",
            "https://[not-ipv6]/oidc",
            "https://[2001:db8::1]junk",
            "https://[2001:db8::1/oidc",
            "https://issuer.example/bad space",
            bidi_issuer.as_str(),
            long_issuer.as_str(),
        ] {
            assert!(
                WorkloadAuthMethod::OidcWorkloadIdentity {
                    issuer: String::from(bad_issuer),
                    subject: String::from("sub"),
                }
                .validate()
                .is_err(),
                "expected rejection for issuer {bad_issuer}"
            );
        }
        for bad_sub in ["", "sub with space", bidi_subject.as_str()] {
            assert!(
                WorkloadAuthMethod::OidcWorkloadIdentity {
                    issuer: String::from("https://issuer.example"),
                    subject: String::from(bad_sub),
                }
                .validate()
                .is_err()
            );
        }

        let approle_method = WorkloadAuthMethod::AppRole(approle);
        assert!(approle_method.validate().is_ok());
        assert!(!approle_method.is_runtime_workload_identity());

        // Single-use response-wrapped token lifecycle backed by an authoritative wrap store.
        let wrap_clock = AtomicClock::new(1_000);
        let wrap_store = InMemoryWrapStore::new(&wrap_clock);
        let wrap_entropy = CounterEntropy::new(101);
        let trusted_issuer = mint_standalone_bootstrap_issuer(&ta, &issuer, &consumer, 1_000)?;
        assert_eq!(trusted_issuer.tenant_id(), &ta);
        assert_eq!(trusted_issuer.issuer_id(), &issuer);
        assert_eq!(trusted_issuer.authorized_consumer_role(), &consumer);
        let secret = SecretMaterial::new(b"bootstrap-secret-id".to_vec())?;
        let wrapped = trusted_issuer.issue_wrapped_token(
            &wrap_store,
            &wrap_entropy,
            consumer.clone(),
            &wrap_clock,
            MAX_RESPONSE_WRAP_TTL_SECS,
            secret,
        )?;
        assert_eq!(
            wrapped.expose_bearer_token().len(),
            RESPONSE_WRAP_TOKEN_BYTES
        );
        assert_eq!(format!("{wrapped:?}"), "ResponseWrappedToken([REDACTED])");
        // Duplicate bearer-token registration (colliding CSPRNG output) fails closed.
        let mut dup_bearer = [0u8; RESPONSE_WRAP_TOKEN_BYTES];
        dup_bearer.copy_from_slice(wrapped.expose_bearer_token());
        let colliding_entropy = FixedBytesEntropy::new(dup_bearer);
        assert!(
            trusted_issuer
                .issue_wrapped_token(
                    &wrap_store,
                    &colliding_entropy,
                    consumer.clone(),
                    &wrap_clock,
                    60,
                    SecretMaterial::new(b"dup".to_vec())?,
                )
                .is_err()
        );
        // Wrong issuer, wrong consumer, wrong tenant, pre-issuance, and expired unwrap fail closed.
        wrap_clock.set(1_010);
        assert!(
            wrapped
                .unwrap_once(
                    &wrap_store,
                    &ta,
                    &principal("workload:impostor")?,
                    &consumer
                )
                .is_err()
        );
        assert!(
            wrapped
                .unwrap_once(&wrap_store, &ta, &issuer, &principal("workload:other")?)
                .is_err()
        );
        assert_eq!(
            wrapped
                .unwrap_once(&wrap_store, &tenant_b()?, &issuer, &consumer)
                .err(),
            Some(SecretsError::AuthPolicyViolation(
                "response-wrapped token binding mismatch"
            ))
        );
        // Pre-issuance unwrap on a fresh store whose clock precedes issued_at fails closed.
        let early_clock = FixedClock::new(999);
        let early_store = InMemoryWrapStore::new(&early_clock);
        let early_wrapped = trusted_issuer.issue_wrapped_token(
            &early_store,
            &wrap_entropy,
            consumer.clone(),
            &FixedClock::new(1_000),
            MAX_RESPONSE_WRAP_TTL_SECS,
            SecretMaterial::new(b"early-secret".to_vec())?,
        )?;
        assert_eq!(
            early_wrapped
                .unwrap_once(&early_store, &ta, &issuer, &consumer)
                .err(),
            Some(SecretsError::LeaseExpired)
        );
        wrap_clock.set(1_000 + MAX_RESPONSE_WRAP_TTL_SECS);
        assert_eq!(
            wrapped
                .unwrap_once(&wrap_store, &ta, &issuer, &consumer)
                .err(),
            Some(SecretsError::LeaseExpired)
        );
        // Expired redemption immediately destroys and reclaims the expired entry; rolling clock back still fails.
        assert_eq!(wrap_store.live_payload_count(), Ok(0));
        assert_eq!(wrap_store.entry_count(), Ok(0));
        wrap_clock.set(1_000);
        assert!(
            wrapped
                .unwrap_once(&wrap_store, &ta, &issuer, &consumer)
                .is_err()
        );
        // Cross-instance handle reconstructed from the bearer token bytes redeems once; replay fails.
        let live_wrap_clock = AtomicClock::new(1_000);
        let live_wrap_store = InMemoryWrapStore::new(&live_wrap_clock);
        let wrapped_live = trusted_issuer.issue_wrapped_token(
            &live_wrap_store,
            &wrap_entropy,
            consumer.clone(),
            &live_wrap_clock,
            MAX_RESPONSE_WRAP_TTL_SECS,
            SecretMaterial::new(b"bootstrap-secret-id".to_vec())?,
        )?;
        let transmitted_handle =
            ResponseWrappedToken::from_bearer_slice(wrapped_live.expose_bearer_token())?;
        let unwrapped =
            transmitted_handle.unwrap_once(&live_wrap_store, &ta, &issuer, &consumer)?;
        assert_eq!(unwrapped.expose_bytes(), b"bootstrap-secret-id");
        live_wrap_clock.set(1_051);
        assert_eq!(
            wrapped_live
                .unwrap_once(&live_wrap_store, &ta, &issuer, &consumer)
                .err(),
            Some(SecretsError::TokenAlreadyUnwrapped)
        );
        // Unexpired redeemed tombstone prevents bearer-token reuse.
        let mut replay_bearer = [0u8; RESPONSE_WRAP_TOKEN_BYTES];
        replay_bearer.copy_from_slice(wrapped_live.expose_bearer_token());
        let replay_entropy = FixedBytesEntropy::new(replay_bearer);
        live_wrap_clock.set(1_052);
        assert!(
            trusted_issuer
                .issue_wrapped_token(
                    &live_wrap_store,
                    &replay_entropy,
                    consumer.clone(),
                    &live_wrap_clock,
                    60,
                    SecretMaterial::new(b"reused".to_vec())?,
                )
                .is_err()
        );
        // Short, all-zero, or unknown bearer tokens are rejected.
        assert!(ResponseWrappedToken::from_bearer_slice(b"").is_err());
        assert!(ResponseWrappedToken::from_bearer_slice(&[0x11; 31]).is_err());
        assert!(ResponseWrappedToken::from_bearer_token([0u8; 32]).is_err());
        let unknown_handle = ResponseWrappedToken::from_bearer_token([0xEE; 32])?;
        wrap_clock.set(1_010);
        assert!(
            unknown_handle
                .unwrap_once(&wrap_store, &ta, &issuer, &consumer)
                .is_err()
        );

        // Wrap constructor rejection boundaries.
        let zero_entropy = FixedBytesEntropy::new([0u8; 32]);
        assert!(
            trusted_issuer
                .issue_wrapped_token(
                    &wrap_store,
                    &zero_entropy,
                    consumer.clone(),
                    &FixedClock::new(1_000),
                    60,
                    SecretMaterial::new(b"x".to_vec())?,
                )
                .is_err()
        );
        assert!(
            trusted_issuer
                .issue_wrapped_token(
                    &wrap_store,
                    &wrap_entropy,
                    issuer.clone(),
                    &FixedClock::new(1_000),
                    60,
                    SecretMaterial::new(b"x".to_vec())?,
                )
                .is_err()
        );
        assert!(
            trusted_issuer
                .issue_wrapped_token(
                    &wrap_store,
                    &wrap_entropy,
                    consumer.clone(),
                    &FixedClock::new(1_000),
                    0,
                    SecretMaterial::new(b"x".to_vec())?,
                )
                .is_err()
        );
        assert!(
            trusted_issuer
                .issue_wrapped_token(
                    &wrap_store,
                    &wrap_entropy,
                    consumer.clone(),
                    &FixedClock::new(1_000),
                    121,
                    SecretMaterial::new(b"x".to_vec())?,
                )
                .is_err()
        );
        assert!(
            trusted_issuer
                .issue_wrapped_token(
                    &wrap_store,
                    &wrap_entropy,
                    consumer.clone(),
                    &FixedClock::new(u64::MAX),
                    10,
                    SecretMaterial::new(b"x".to_vec())?,
                )
                .is_err()
        );

        // Lease boundaries, cumulative lifetime cap, renewal at 2/3 threshold, and revocation.
        assert!(oidc_auth(TenantId::nil(), consumer.clone(), 100).is_err());
        assert!(
            IssuedLease::issue(oidc_auth(ta.clone(), consumer.clone(), 100)?, "", 300).is_err()
        );
        assert!(IssuedLease::issue(oidc_auth(ta.clone(), consumer.clone(), 100)?, "l", 0).is_err());
        assert!(
            IssuedLease::issue(oidc_auth(ta.clone(), consumer.clone(), 100)?, "l", 3_601).is_err()
        );
        // Overflow checks on issued_at + ttl and issued_at + max_total_lifetime via near-u64::MAX AppRole auth.
        let near_max_policy = AppRoleBootstrap::new(
            ta.clone(),
            issuer.clone(),
            consumer.clone(),
            10,
            1,
            600,
            BTreeSet::from([String::from("10.0.0.0/16")]),
        )?;
        let mut near_max_verifier = CryptographicWorkloadVerifier::new(
            &HmacSignatureVerifier,
            &wrap_store,
            Arc::new(wrap_clock.clone()),
        );
        near_max_verifier.register_approle_identity(
            near_max_policy,
            BTreeSet::new(),
            default_test_non_pki_purposes(),
            default_test_prefixes(),
        )?;
        wrap_clock.set(u64::MAX - 10);
        let near_max_issuer = authorize_test_bootstrap_issuer(
            &mut near_max_verifier,
            &ta,
            &issuer,
            &consumer,
            &wrap_clock,
        )?;
        let near_max_wrap_1 = near_max_verifier.issue_approle_secret_id(
            &near_max_issuer,
            &consumer,
            &wrap_entropy,
            10,
        )?;
        let near_max_wrap_2 = near_max_verifier.issue_approle_secret_id(
            &near_max_issuer,
            &consumer,
            &wrap_entropy,
            10,
        )?;
        wrap_clock.set(u64::MAX - 1);
        let auth_overflow_ttl = near_max_verifier.authenticate(
            WorkloadIdentityCredential::AppRole {
                source_ip: peer_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 1, 2)))?,
                wrapped_secret_id: &near_max_wrap_1,
                expected_issuer: &issuer,
            },
            ta.clone(),
            consumer.clone(),
        )?;
        assert!(IssuedLease::issue(auth_overflow_ttl, "l", 10).is_err());
        wrap_clock.set(u64::MAX - 5);
        let auth_overflow_max = near_max_verifier.authenticate(
            WorkloadIdentityCredential::AppRole {
                source_ip: peer_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 1, 2)))?,
                wrapped_secret_id: &near_max_wrap_2,
                expected_issuer: &issuer,
            },
            ta.clone(),
            consumer.clone(),
        )?;
        assert!(IssuedLease::issue_with_max_lifetime(auth_overflow_max, "l", 2, 20).is_err());

        assert!(
            IssuedLease::issue_with_max_lifetime(
                oidc_auth(ta.clone(), consumer.clone(), 100)?,
                "l",
                600,
                300,
            )
            .is_err()
        );
        assert!(
            IssuedLease::issue_with_max_lifetime(
                oidc_auth(ta.clone(), consumer.clone(), 100)?,
                "l",
                600,
                MAX_LEASE_TOTAL_LIFETIME_SECS + 1,
            )
            .is_err()
        );

        let lease_wrap_clock = AtomicClock::new(1_000);
        let lease_wrap_store = InMemoryWrapStore::new(&lease_wrap_clock);
        let mut lease_verifier = CryptographicWorkloadVerifier::new(
            &HmacSignatureVerifier,
            &lease_wrap_store,
            Arc::new(lease_wrap_clock.clone()),
        );
        let auth_1000 = oidc_auth_on_verifier(
            &mut lease_verifier,
            &lease_wrap_clock,
            ta.clone(),
            consumer.clone(),
            1_000,
        )?;
        let mut lease = IssuedLease::issue_with_max_lifetime(auth_1000, "lease-42", 300, 1_000)?;
        assert_eq!(lease.lease_id(), "lease-42");
        assert_eq!(lease.tenant_id(), &ta);
        assert_eq!(lease.principal_id(), &consumer);
        assert_eq!(
            lease.original_auth_class(),
            WorkloadAuthClass::OidcWorkloadIdentity
        );
        assert_eq!(
            lease.current_auth_class(),
            WorkloadAuthClass::OidcWorkloadIdentity
        );
        assert_eq!(
            lease.original_max_token_ttl_secs(),
            MAX_WORKLOAD_TOKEN_TTL_SECS
        );
        assert_eq!(lease.original_issued_at_secs(), 1_000);
        assert_eq!(lease.max_total_lifetime_secs(), 1_000);
        assert_eq!(lease.max_expires_at_secs(), 2_000);
        assert_eq!(lease.reauth_generation(), 1);
        assert_eq!(lease.expires_at_secs(), 1_300);
        assert_eq!(lease.renewal_threshold_secs(), 1_200);
        assert_eq!(lease.state_at(999), LeaseState::Expired);
        assert_eq!(lease.state_at(1_000), LeaseState::Active);
        assert_eq!(lease.state_at(1_199), LeaseState::Active);
        assert_eq!(lease.state_at(1_200), LeaseState::RenewalAtRisk);
        assert_eq!(lease.state_at(1_299), LeaseState::RenewalAtRisk);
        assert_eq!(lease.state_at(1_300), LeaseState::Expired);

        assert!(
            lease
                .renew(
                    oidc_auth_on_verifier(
                        &mut lease_verifier,
                        &lease_wrap_clock,
                        ta.clone(),
                        issuer.clone(),
                        1_200,
                    )?,
                    300,
                )
                .is_err()
        );
        assert_eq!(
            lease.renew(
                oidc_auth_on_verifier(
                    &mut lease_verifier,
                    &lease_wrap_clock,
                    tb.clone(),
                    consumer.clone(),
                    1_200,
                )?,
                300,
            ),
            Err(SecretsError::TenantMismatch)
        );
        assert!(
            lease
                .renew(
                    oidc_auth_on_verifier(
                        &mut lease_verifier,
                        &lease_wrap_clock,
                        ta.clone(),
                        consumer.clone(),
                        1_200,
                    )?,
                    0,
                )
                .is_err()
        );
        assert!(
            lease
                .renew(
                    oidc_auth_on_verifier(
                        &mut lease_verifier,
                        &lease_wrap_clock,
                        ta.clone(),
                        consumer.clone(),
                        1_200,
                    )?,
                    3_601,
                )
                .is_err()
        );
        // Cumulative lifetime ceiling enforced: 1200 + 801 = 2001 > 2000 rejected; 1200 + 800 = 2000 accepted.
        assert!(matches!(
            lease.renew(
                oidc_auth_on_verifier(
                    &mut lease_verifier,
                    &lease_wrap_clock,
                    ta.clone(),
                    consumer.clone(),
                    1_200,
                )?,
                801,
            ),
            Err(SecretsError::AuthPolicyViolation(_))
        ));
        assert!(
            lease
                .renew(
                    oidc_auth_on_verifier(
                        &mut lease_verifier,
                        &lease_wrap_clock,
                        ta.clone(),
                        consumer.clone(),
                        1_200,
                    )?,
                    800,
                )
                .is_ok()
        );
        // After advancing past the renewed expiry (2000), renewal fails with LeaseExpired.
        assert_eq!(
            lease.renew(
                oidc_auth_on_verifier(
                    &mut lease_verifier,
                    &lease_wrap_clock,
                    ta.clone(),
                    consumer.clone(),
                    2_000,
                )?,
                300,
            ),
            Err(SecretsError::LeaseExpired)
        );
        assert_eq!(lease.reauth_generation(), 2);
        assert_eq!(lease.expires_at_secs(), 2_000);
        assert_eq!(lease.state_at(1_200), LeaseState::Active);
        lease.revoke();
        assert_eq!(lease.state_at(1_200), LeaseState::Revoked);
        assert_eq!(
            lease.renew(
                oidc_auth_on_verifier(
                    &mut lease_verifier,
                    &lease_wrap_clock,
                    ta.clone(),
                    consumer.clone(),
                    1_200,
                )?,
                600,
            ),
            Err(SecretsError::LeaseRevoked)
        );

        // Caller access enforcement + TransportPki SVID binding derived strictly from lease.
        let bare_lease = IssuedLease::issue(
            oidc_auth(ta.clone(), consumer.clone(), 1_000)?,
            "l-bare",
            600,
        )?;
        assert!(
            WorkloadCallerContext::from_lease(
                bare_lease.clone(),
                [SecretPurpose::TransportPki].into_iter().collect(),
                [String::from("pki")].into_iter().collect(),
            )
            .is_err()
        );
        assert!(
            WorkloadCallerContext::from_lease(
                bare_lease.clone(),
                BTreeSet::new(),
                [String::from("db")].into_iter().collect(),
            )
            .is_err()
        );
        assert!(
            WorkloadCallerContext::from_lease(
                bare_lease,
                [SecretPurpose::DatabaseCredential].into_iter().collect(),
                BTreeSet::new(),
            )
            .is_err()
        );

        let caller = caller_for(
            ta.clone(),
            &[
                SecretPurpose::DatabaseCredential,
                SecretPurpose::TransportPki,
            ],
            &["db/app", "pki"],
            &["spiffe://munio.example/ns/core/sa/api"],
            1_000,
            600,
        )?;
        assert_eq!(caller.lease().lease_id(), "lease-001");
        assert_eq!(caller.allowed_spiffe_ids().len(), 1);
        let allowed_exact = SecretRef::new(
            SecretProviderKind::OpenBao,
            ta.clone(),
            SecretPurpose::DatabaseCredential,
            "db/app",
            None,
        )?;
        let allowed_child = SecretRef::new(
            SecretProviderKind::OpenBao,
            ta.clone(),
            SecretPurpose::DatabaseCredential,
            "db/app/ro",
            None,
        )?;
        let sibling_prefix = SecretRef::new(
            SecretProviderKind::OpenBao,
            ta.clone(),
            SecretPurpose::DatabaseCredential,
            "db/app2",
            None,
        )?;
        let wrong_purpose = SecretRef::new(
            SecretProviderKind::OpenBao,
            ta.clone(),
            SecretPurpose::ConnectorCredential,
            "db/app/ro",
            None,
        )?;
        let wrong_tenant = SecretRef::new(
            SecretProviderKind::OpenBao,
            tb.clone(),
            SecretPurpose::DatabaseCredential,
            "db/app/ro",
            None,
        )?;
        assert!(
            caller
                .enforce_access(&allowed_exact, &FixedClock::new(1_100))
                .is_ok()
        );
        assert!(
            caller
                .enforce_access(&allowed_child, &FixedClock::new(1_100))
                .is_ok()
        );
        assert!(matches!(
            caller.enforce_access(&sibling_prefix, &FixedClock::new(1_100)),
            Err(SecretsError::PathNotAuthorized(_))
        ));
        assert!(matches!(
            caller.enforce_access(&wrong_purpose, &FixedClock::new(1_100)),
            Err(SecretsError::PathNotAuthorized(_))
        ));
        assert_eq!(
            caller.enforce_access(&wrong_tenant, &FixedClock::new(1_100)),
            Err(SecretsError::TenantMismatch)
        );
        assert_eq!(
            caller.enforce_access(&allowed_exact, &FixedClock::new(1_600)),
            Err(SecretsError::LeaseExpired)
        );

        // SVID issuance binding rejects sibling SPIFFE ID and cross-tenant requests.
        let own_svid = ParsedSpiffeId::parse("spiffe://munio.example/ns/core/sa/api")?;
        let other_svid = ParsedSpiffeId::parse("spiffe://munio.example/ns/core/sa/billing")?;
        assert!(
            caller
                .enforce_svid_issuance(&ta, &own_svid, &FixedClock::new(1_100))
                .is_ok()
        );
        assert!(matches!(
            caller.enforce_svid_issuance(&ta, &other_svid, &FixedClock::new(1_100)),
            Err(SecretsError::PathNotAuthorized(_))
        ));
        assert_eq!(
            caller.enforce_svid_issuance(&tb, &own_svid, &FixedClock::new(1_100)),
            Err(SecretsError::TenantMismatch)
        );
        assert_eq!(
            caller.enforce_svid_issuance(&ta, &own_svid, &FixedClock::new(1_600)),
            Err(SecretsError::LeaseExpired)
        );
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Tests: Storage KEK Ring (Entropy, HKDF Salt, VerifiedProtectedEnvelope,
    //        Expected Revision, Lifecycle, Escrow Stop Gate)
    // -----------------------------------------------------------------------

    #[test]
    fn storage_kek_ring_lifecycle_rewrap_reencrypt_and_escrow_stop_gate() -> TestResult {
        let ta = tenant_a()?;
        let tb = tenant_b()?;

        let mut bad_conv = StorageEncryptionControls::standard(86_400);
        bad_conv.convergent_encryption = true;
        assert_eq!(
            bad_conv.validate(),
            Err(SecretsError::ConvergentEncryptionForbidden)
        );

        let mut bad_export = StorageEncryptionControls::standard(86_400);
        bad_export.exportable = true;
        assert!(bad_export.validate().is_err());

        let mut bad_backup = StorageEncryptionControls::standard(86_400);
        bad_backup.allow_plaintext_backup = true;
        assert!(bad_backup.validate().is_err());

        let mut bad_min = StorageEncryptionControls::standard(86_400);
        bad_min.min_decryption_version = 0;
        assert!(bad_min.validate().is_err());

        let mut bad_order = StorageEncryptionControls::standard(86_400);
        bad_order.min_decryption_version = 2;
        bad_order.min_encryption_version = 1;
        assert!(bad_order.validate().is_err());

        assert!(StorageEncryptionControls::standard(0).validate().is_err());

        let aead = TestAead;
        let entropy = CounterEntropy::new(1);
        let ring_clock = FixedClock::new(TEST_ISSUED_AT);
        let mut ring = StorageKekRing::new(
            ta.clone(),
            TEST_RING_INSTANCE_ID,
            "storage/blobs",
            Box::new(SecretBytes::from_array([0x11; 32])),
            StorageEncryptionControls::standard(86_400),
            test_governance_trust_root("gov-k", 0x61)?,
            &ring_clock,
        )?;
        assert_eq!(ring.tenant_id(), &ta);
        assert_eq!(ring.ring_instance_id(), TEST_RING_INSTANCE_ID);
        assert_eq!(ring.key_name(), "storage/blobs");
        assert_eq!(ring.latest_version(), 1);
        assert_eq!(ring.version_state(1), Some(KeyLifecycleState::Active));

        // Protected classes cannot be wrapped raw via storage encryption.
        for protected in [
            PayloadClass::EscrowSecret,
            PayloadClass::SealedResourceValue,
            PayloadClass::BundleAtRest,
            PayloadClass::Backup,
            PayloadClass::EvidenceWithPii,
            PayloadClass::PlanWithSealedRefs,
        ] {
            assert_eq!(
                ring.wrap_unprotected_object(
                    &aead,
                    &entropy,
                    &ring_clock,
                    "obj-1",
                    protected,
                    b"sensitive",
                    None
                ),
                Err(SecretsError::ProtectedClassRequiresMne3)
            );
        }

        // Unprotected object wrap, revision check, and roundtrip unwrap.
        let wrapped = ring.wrap_unprotected_object(
            &aead,
            &entropy,
            &ring_clock,
            "obj-1",
            PayloadClass::Unprotected,
            b"artifact-index-payload",
            None,
        )?;
        assert_eq!(wrapped.tenant_id(), &ta);
        assert_eq!(wrapped.key_name(), "storage/blobs");
        assert_eq!(wrapped.object_id(), "obj-1");
        assert_eq!(wrapped.payload_class(), PayloadClass::Unprotected);
        assert_eq!(wrapped.object_revision(), 1);
        assert_eq!(wrapped.kek_version(), 1);
        assert_ne!(wrapped.dek_wrap_salt(), &[0u8; 32]);
        assert!(wrapped.protected_envelope_digest().is_none());

        // Mismatched or zero expected_revision rejected fail-closed before decryption.
        assert!(matches!(
            ring.unwrap_object(&aead, &wrapped, "obj-1", PayloadClass::Unprotected, 0),
            Err(SecretsError::StorageRevisionConflict(_))
        ));
        assert!(matches!(
            ring.unwrap_object(&aead, &wrapped, "obj-1", PayloadClass::Unprotected, 2),
            Err(SecretsError::StorageRevisionConflict(_))
        ));
        let opened = ring.unwrap_object(&aead, &wrapped, "obj-1", PayloadClass::Unprotected, 1)?;
        assert_eq!(opened.expose_bytes(), b"artifact-index-payload");

        // All-zero entropy and failing entropy rejected fail-closed; immutable &self wrapping
        // operates in O(versions) memory without storing per-object wrap salts.
        assert!(matches!(
            ring.wrap_unprotected_object(
                &aead,
                &ConstantEntropy {
                    byte: 0,
                    fail: false
                },
                &ring_clock,
                "obj-zero",
                PayloadClass::Unprotected,
                b"payload",
                None,
            ),
            Err(SecretsError::StorageIntegrityFailure(_))
        ));
        assert!(matches!(
            ring.wrap_unprotected_object(
                &aead,
                &ConstantEntropy {
                    byte: 1,
                    fail: true
                },
                &ring_clock,
                "obj-fail",
                PayloadClass::Unprotected,
                b"payload",
                None,
            ),
            Err(SecretsError::StorageIntegrityFailure(_))
        ));
        let ring_ref: &StorageKekRing = &ring;
        let wrapped_const_1 = ring_ref.wrap_unprotected_object(
            &aead,
            &entropy,
            &ring_clock,
            "obj-mem-1",
            PayloadClass::Unprotected,
            b"payload-1",
            None,
        )?;
        let wrapped_const_2 = ring_ref.wrap_unprotected_object(
            &aead,
            &entropy,
            &ring_clock,
            "obj-mem-2",
            PayloadClass::Unprotected,
            b"payload-2",
            None,
        )?;
        assert_ne!(
            wrapped_const_1.dek_wrap_salt(),
            wrapped_const_2.dek_wrap_salt()
        );

        // Rotate KEK to v2, rewrap DEK preserving ciphertext and object_revision with new HKDF salt.
        let v2 = ring.rotate(Box::new(SecretBytes::from_array([0x33; 32])), &ring_clock)?;
        assert_eq!(v2, 2);
        assert_eq!(ring.latest_version(), 2);
        assert_eq!(ring.version_state(1), Some(KeyLifecycleState::DecryptOnly));
        assert_eq!(ring.version_state(2), Some(KeyLifecycleState::Active));

        let rewrapped = ring.rewrap_dek(
            &aead,
            &entropy,
            &ring_clock,
            &wrapped,
            "obj-1",
            PayloadClass::Unprotected,
            1,
        )?;
        assert_eq!(rewrapped.kek_version(), 2);
        assert_eq!(rewrapped.object_revision(), 1);
        assert_ne!(rewrapped.dek_wrap_salt(), wrapped.dek_wrap_salt());
        assert_eq!(rewrapped.ciphertext(), wrapped.ciphertext());
        assert_eq!(rewrapped.object_nonce(), wrapped.object_nonce());
        assert_eq!(rewrapped.object_tag(), wrapped.object_tag());
        let opened_rewrapped =
            ring.unwrap_object(&aead, &rewrapped, "obj-1", PayloadClass::Unprotected, 1)?;
        assert_eq!(opened_rewrapped.expose_bytes(), b"artifact-index-payload");

        // Re-encrypt advances object_revision and changes ciphertext (rejecting wrong expected_revision).
        assert!(matches!(
            ring.reencrypt_object(
                &aead,
                &entropy,
                &ring_clock,
                &rewrapped,
                "obj-1",
                PayloadClass::Unprotected,
                2,
            ),
            Err(SecretsError::StorageRevisionConflict(_))
        ));
        let reencrypted = ring.reencrypt_object(
            &aead,
            &entropy,
            &ring_clock,
            &rewrapped,
            "obj-1",
            PayloadClass::Unprotected,
            1,
        )?;
        assert_eq!(reencrypted.object_revision(), 2);
        assert_eq!(reencrypted.kek_version(), 2);
        assert_ne!(reencrypted.ciphertext(), rewrapped.ciphertext());
        let opened_reenc =
            ring.unwrap_object(&aead, &reencrypted, "obj-1", PayloadClass::Unprotected, 2)?;
        assert_eq!(opened_reenc.expose_bytes(), b"artifact-index-payload");

        // Advance min_decryption_version to 2 via signed authorization; v1 object fails closed.
        let sig_suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let (approver_sk, approver_pk) = test_cosign_keypair(sig_suite, "approver-k", 0x31);
        let approver_authority =
            build_destruction_authority(ta.clone(), sig_suite, approver_pk, 0x61)?;
        let floor_approval_v2 = sign_min_decryption_floor_approval(
            &ta,
            TEST_RING_INSTANCE_ID,
            ring.ring_genesis_fingerprint(),
            "storage/blobs",
            1,
            2,
            "chg-floor-2026-0001",
            TEST_ISSUED_AT,
            TEST_ISSUED_AT + 3_600,
            &approver_sk,
        )?;
        ring.set_min_decryption_version(
            2,
            &floor_approval_v2,
            CryptoProfile::HybridDefenseInDepth,
            sig_suite,
            0,
            None,
            None,
            None,
            &approver_authority,
            1,
            &HmacSignatureVerifier,
            &ring_clock,
        )?;
        assert_eq!(ring.controls().min_decryption_version, 2);
        assert_eq!(ring.controls().min_encryption_version, 2);
        // Replaying the consumed floor approval fails closed on replay check before state inspection.
        assert_eq!(
            ring.set_min_decryption_version(
                2,
                &floor_approval_v2,
                CryptoProfile::HybridDefenseInDepth,
                sig_suite,
                0,
                None,
                None,
                None,
                &approver_authority,
                1,
                &HmacSignatureVerifier,
                &ring_clock,
            ),
            Err(SecretsError::KeyRetirementUnapproved(
                "key retirement approval_record_id has already been consumed"
            ))
        );
        // Approval signed for a fresh ID passes ceremony checks before state validation rejects
        // rollback (`1 <= current 2`) with KeyVersionUnavailable(1).
        let floor_approval_rollback = sign_min_decryption_floor_approval(
            &ta,
            TEST_RING_INSTANCE_ID,
            ring.ring_genesis_fingerprint(),
            "storage/blobs",
            1,
            2,
            "chg-floor-2026-0002",
            TEST_ISSUED_AT,
            TEST_ISSUED_AT + 3_600,
            &approver_sk,
        )?;
        assert_eq!(
            ring.set_min_decryption_version(
                1,
                &floor_approval_rollback,
                CryptoProfile::HybridDefenseInDepth,
                sig_suite,
                0,
                None,
                None,
                None,
                &approver_authority,
                1,
                &HmacSignatureVerifier,
                &ring_clock,
            ),
            Err(SecretsError::KeyVersionUnavailable(1))
        );
        let floor_approval_future = sign_min_decryption_floor_approval(
            &ta,
            TEST_RING_INSTANCE_ID,
            ring.ring_genesis_fingerprint(),
            "storage/blobs",
            2,
            3,
            "chg-floor-2026-0003",
            TEST_ISSUED_AT,
            TEST_ISSUED_AT + 3_600,
            &approver_sk,
        )?;
        assert_eq!(
            ring.set_min_decryption_version(
                3,
                &floor_approval_future,
                CryptoProfile::HybridDefenseInDepth,
                sig_suite,
                0,
                None,
                None,
                None,
                &approver_authority,
                1,
                &HmacSignatureVerifier,
                &ring_clock,
            ),
            Err(SecretsError::KeyVersionUnavailable(3))
        );
        assert_eq!(
            ring.unwrap_object(&aead, &wrapped, "obj-1", PayloadClass::Unprotected, 1)
                .err(),
            Some(SecretsError::KeyVersionUnavailable(1))
        );

        let approval_v1 = sign_destruction_approval(
            &ta,
            ring.ring_genesis_fingerprint(),
            "storage/blobs",
            1,
            "chg-2026-0042",
            true,
            true,
            &approver_sk,
        )?;
        let approval_v2 = sign_destruction_approval(
            &ta,
            ring.ring_genesis_fingerprint(),
            "storage/blobs",
            2,
            "chg-2026-0042",
            true,
            true,
            &approver_sk,
        )?;
        let destroy_clock = FixedClock::new(TEST_ISSUED_AT);
        assert!(matches!(
            ring.destroy_version(
                2,
                &approval_v2,
                CryptoProfile::HybridDefenseInDepth,
                sig_suite,
                0,
                None,
                None,
                None,
                &approver_authority,
                1,
                &HmacSignatureVerifier,
                &destroy_clock,
            ),
            Err(SecretsError::KeyRetirementUnapproved(_))
        ));
        assert!(matches!(
            ring.destroy_version(
                1,
                &KeyDestructionApproval {
                    dependency_inventory_verified: false,
                    backup_restore_verified: true,
                    approval_record_id: String::from("chg-1"),
                    issued_at_secs: TEST_ISSUED_AT,
                    expires_at_secs: TEST_ISSUED_AT + 3_600,
                    approval_signature: approval_v1.approval_signature.clone(),
                },
                CryptoProfile::HybridDefenseInDepth,
                sig_suite,
                0,
                None,
                None,
                None,
                &approver_authority,
                1,
                &HmacSignatureVerifier,
                &destroy_clock,
            ),
            Err(SecretsError::KeyRetirementUnapproved(_))
        ));
        assert!(matches!(
            ring.destroy_version(
                1,
                &KeyDestructionApproval {
                    dependency_inventory_verified: true,
                    backup_restore_verified: false,
                    approval_record_id: String::from("chg-1"),
                    issued_at_secs: TEST_ISSUED_AT,
                    expires_at_secs: TEST_ISSUED_AT + 3_600,
                    approval_signature: approval_v1.approval_signature.clone(),
                },
                CryptoProfile::HybridDefenseInDepth,
                sig_suite,
                0,
                None,
                None,
                None,
                &approver_authority,
                1,
                &HmacSignatureVerifier,
                &destroy_clock,
            ),
            Err(SecretsError::KeyRetirementUnapproved(_))
        ));
        assert!(matches!(
            ring.destroy_version(
                1,
                &KeyDestructionApproval {
                    dependency_inventory_verified: true,
                    backup_restore_verified: true,
                    approval_record_id: String::new(),
                    issued_at_secs: TEST_ISSUED_AT,
                    expires_at_secs: TEST_ISSUED_AT + 3_600,
                    approval_signature: approval_v1.approval_signature.clone(),
                },
                CryptoProfile::HybridDefenseInDepth,
                sig_suite,
                0,
                None,
                None,
                None,
                &approver_authority,
                1,
                &HmacSignatureVerifier,
                &destroy_clock,
            ),
            Err(SecretsError::KeyRetirementUnapproved(_))
        ));
        // Wrong version signature, wrong-tenant authority, or mismatched approver authority rejected.
        assert!(matches!(
            ring.destroy_version(
                1,
                &approval_v2,
                CryptoProfile::HybridDefenseInDepth,
                sig_suite,
                0,
                None,
                None,
                None,
                &approver_authority,
                1,
                &HmacSignatureVerifier,
                &destroy_clock,
            ),
            Err(SecretsError::KeyRetirementUnapproved(_))
        ));
        let (_, wrong_approver_pk) = test_cosign_keypair(sig_suite, "approver-k", 0x77);
        let wrong_approver_authority =
            build_destruction_authority(ta.clone(), sig_suite, wrong_approver_pk, 0x61)?;
        assert!(matches!(
            ring.destroy_version(
                1,
                &approval_v1,
                CryptoProfile::HybridDefenseInDepth,
                sig_suite,
                0,
                None,
                None,
                None,
                &wrong_approver_authority,
                1,
                &HmacSignatureVerifier,
                &destroy_clock,
            ),
            Err(SecretsError::KeyRetirementUnapproved(_))
        ));
        ring.destroy_version(
            1,
            &approval_v1,
            CryptoProfile::HybridDefenseInDepth,
            sig_suite,
            0,
            None,
            None,
            None,
            &approver_authority,
            1,
            &HmacSignatureVerifier,
            &destroy_clock,
        )?;
        assert_eq!(ring.version_state(1), Some(KeyLifecycleState::Destroyed));
        assert!(ring.consumed_approval_ids().contains("chg-2026-0042"));
        // Replaying the same approval_record_id fails closed before version state check.
        assert!(matches!(
            ring.destroy_version(
                1,
                &approval_v1,
                CryptoProfile::HybridDefenseInDepth,
                sig_suite,
                0,
                None,
                None,
                None,
                &approver_authority,
                1,
                &HmacSignatureVerifier,
                &destroy_clock,
            ),
            Err(SecretsError::KeyRetirementUnapproved(_))
        ));
        // Presenting a fresh approval_record_id for an already-destroyed version returns KeyVersionDestroyed.
        let approval_v1_fresh = sign_destruction_approval(
            &ta,
            ring.ring_genesis_fingerprint(),
            "storage/blobs",
            1,
            "chg-2026-0043",
            true,
            true,
            &approver_sk,
        )?;
        assert_eq!(
            ring.destroy_version(
                1,
                &approval_v1_fresh,
                CryptoProfile::HybridDefenseInDepth,
                sig_suite,
                0,
                None,
                None,
                None,
                &approver_authority,
                1,
                &HmacSignatureVerifier,
                &destroy_clock,
            ),
            Err(SecretsError::KeyVersionDestroyed(1))
        );
        assert_eq!(
            ring.unwrap_object(&aead, &wrapped, "obj-1", PayloadClass::Unprotected, 1)
                .err(),
            Some(SecretsError::KeyVersionDestroyed(1))
        );

        let other_ring = StorageKekRing::new(
            tb,
            TEST_RING_INSTANCE_ID,
            "storage/blobs",
            Box::new(SecretBytes::from_array([0x33; 32])),
            StorageEncryptionControls::standard(86_400),
            test_governance_trust_root("gov-k", 0x61)?,
            &ring_clock,
        )?;
        assert_eq!(
            other_ring
                .unwrap_object(&aead, &reencrypted, "obj-1", PayloadClass::Unprotected, 2)
                .err(),
            Some(SecretsError::TenantMismatch)
        );

        // Escrow sealing delegates through munio-custody and hits the production HQC stop gate.
        let mut store = InMemoryCustodyStore::new();
        let keyset = RecipientKeySet::new(
            ta.clone(),
            String::from("ks-escrow"),
            1,
            EnvelopeSuite::Mne3X25519MlKem768Hqc3,
            vec![
                RecipientPublicComponent {
                    algorithm: String::from("x25519"),
                    public_key: vec![1; X25519_PUBLIC_KEY_LEN],
                },
                RecipientPublicComponent {
                    algorithm: String::from("ml-kem-768"),
                    public_key: vec![2; ML_KEM_768_ENCAPSULATION_KEY_LEN],
                },
                RecipientPublicComponent {
                    algorithm: String::from("hqc-3-r20261012"),
                    public_key: vec![3; 16],
                },
            ],
        )?;
        store.insert(keyset)?;
        let stop_gate = ProductionHqcStopGate::new();
        let escrow_res = seal_escrow_secret(
            CryptoProfile::HybridDefenseInDepth,
            EnvelopeSuite::Mne3X25519MlKem768Hqc3,
            0,
            None,
            None,
            None,
            None,
            ta,
            "ks-escrow",
            "agent-1",
            "escrow-srv",
            b"hdr",
            b"recovery-key-material",
            64,
            &store,
            &stop_gate,
        );
        let expected_err = SecretsError::Protection(ProtectedSealError::StopGate(
            StopGateLimitation::ProtectedClassHqc,
        ));
        assert_eq!(escrow_res.err(), Some(expected_err.clone()));
        assert_eq!(
            expected_err.exit_code(),
            MunioExitCode::CryptoProfileUnavailable
        );
        Ok(())
    }

    struct FailingAead {
        fail_seal_on_call: usize,
        fail_open_on_call: usize,
        short_dek_on_open: bool,
        seal_calls: RefCell<usize>,
        open_calls: RefCell<usize>,
    }

    impl FailingAead {
        fn new(
            fail_seal_on_call: usize,
            fail_open_on_call: usize,
            short_dek_on_open: bool,
        ) -> Self {
            Self {
                fail_seal_on_call,
                fail_open_on_call,
                short_dek_on_open,
                seal_calls: RefCell::new(0),
                open_calls: RefCell::new(0),
            }
        }
    }

    impl AeadCipher for FailingAead {
        fn seal(
            &self,
            key: &SecretBytes<32>,
            nonce: &[u8; 12],
            aad: &[u8],
            plaintext: &[u8],
        ) -> Result<(Vec<u8>, [u8; AEAD_TAG_LEN]), CustodyEnvelopeError> {
            let mut calls = self.seal_calls.borrow_mut();
            *calls += 1;
            if *calls == self.fail_seal_on_call {
                return Err(CustodyEnvelopeError::Integrity);
            }
            TestAead.seal(key, nonce, aad, plaintext)
        }

        fn open(
            &self,
            key: &SecretBytes<32>,
            nonce: &[u8; 12],
            aad: &[u8],
            ciphertext: &[u8],
            tag: &[u8; AEAD_TAG_LEN],
        ) -> Result<SecretVec, CustodyEnvelopeError> {
            let mut calls = self.open_calls.borrow_mut();
            *calls += 1;
            if *calls == self.fail_open_on_call {
                return Err(CustodyEnvelopeError::Integrity);
            }
            if self.short_dek_on_open && *calls == 1 {
                return Ok(SecretVec::new(vec![0xaa; 16]));
            }
            TestAead.open(key, nonce, aad, ciphertext, tag)
        }
    }

    #[test]
    fn storage_verified_protected_envelope_edge_cases_and_aead_failures() -> TestResult {
        let ta = tenant_a()?;
        let tb = tenant_b()?;
        let aead = TestAead;
        let entropy = CounterEntropy::new(100);
        let ring_clock = FixedClock::new(TEST_ISSUED_AT);

        assert!(
            StorageKekRing::new(
                TenantId::nil(),
                TEST_RING_INSTANCE_ID,
                "storage/blobs",
                Box::new(SecretBytes::from_array([0x11; 32])),
                StorageEncryptionControls::standard(86_400),
                test_governance_trust_root("gov-k", 0x63)?,
                &ring_clock,
            )
            .is_err()
        );
        let mut high_min = StorageEncryptionControls::standard(86_400);
        high_min.min_decryption_version = 2;
        high_min.min_encryption_version = 2;
        assert!(
            StorageKekRing::new(
                ta.clone(),
                TEST_RING_INSTANCE_ID,
                "storage/blobs",
                Box::new(SecretBytes::from_array([0x11; 32])),
                high_min,
                test_governance_trust_root("gov-k", 0x63)?,
                &ring_clock,
            )
            .is_err()
        );
        let mut high_enc = StorageEncryptionControls::standard(86_400);
        high_enc.min_encryption_version = 2;
        assert!(
            StorageKekRing::new(
                ta.clone(),
                TEST_RING_INSTANCE_ID,
                "storage/blobs",
                Box::new(SecretBytes::from_array([0x11; 32])),
                high_enc,
                test_governance_trust_root("gov-k", 0x63)?,
                &ring_clock,
            )
            .is_err()
        );

        let mut ring = StorageKekRing::new(
            ta.clone(),
            TEST_RING_INSTANCE_ID,
            "storage/blobs",
            Box::new(SecretBytes::from_array([0x11; 32])),
            StorageEncryptionControls::standard(86_400),
            test_governance_trust_root("gov-k", 0x63)?,
            &ring_clock,
        )?;

        assert!(
            ring.wrap_unprotected_object(
                &aead,
                &entropy,
                &ring_clock,
                "",
                PayloadClass::Unprotected,
                b"data",
                None
            )
            .is_err()
        );
        assert!(
            ring.wrap_unprotected_object(
                &aead,
                &entropy,
                &ring_clock,
                "obj-empty",
                PayloadClass::Unprotected,
                b"",
                None,
            )
            .is_err()
        );

        // Custody-verified mne3 envelope defense-in-depth wrapping + tenant isolation.
        let verified_ta = build_verified_protected_envelope(
            ta.clone(),
            PayloadClass::EscrowSecret,
            b"escrow-secret",
        )?;
        let verified_tb =
            build_verified_protected_envelope(tb, PayloadClass::EscrowSecret, b"other-tenant")?;

        assert_eq!(
            ring.wrap_protected_envelope(
                &aead,
                &entropy,
                &ring_clock,
                "escrow-obj-1",
                &verified_tb,
                None
            ),
            Err(SecretsError::TenantMismatch)
        );

        let wrapped_prot = ring.wrap_protected_envelope(
            &aead,
            &entropy,
            &ring_clock,
            "escrow-obj-1",
            &verified_ta,
            None,
        )?;
        assert_eq!(wrapped_prot.payload_class(), PayloadClass::EscrowSecret);
        assert_eq!(
            wrapped_prot.protected_envelope_digest(),
            Some(verified_ta.envelope_digest())
        );
        let opened_prot = ring.unwrap_object(
            &aead,
            &wrapped_prot,
            "escrow-obj-1",
            PayloadClass::EscrowSecret,
            1,
        )?;
        assert_eq!(opened_prot.expose_bytes(), verified_ta.canonical_bytes());

        let _v2 = ring.rotate(Box::new(SecretBytes::from_array([0x66; 32])), &ring_clock)?;
        let sig_suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let (approver_sk, approver_pk) = test_cosign_keypair(sig_suite, "approver-k", 0x35);
        let approver_authority =
            build_destruction_authority(ta.clone(), sig_suite, approver_pk, 0x63)?;
        let destroy_clock = FixedClock::new(TEST_ISSUED_AT);
        let approval_v1 = sign_destruction_approval(
            &ta,
            ring.ring_genesis_fingerprint(),
            "storage/blobs",
            1,
            "chg-99",
            true,
            true,
            &approver_sk,
        )?;
        assert!(
            encode_key_destruction_approval_subject(
                &ta,
                TEST_RING_INSTANCE_ID,
                ring.ring_genesis_fingerprint(),
                "storage/blobs",
                0,
                1,
                "chg-99",
                TEST_ISSUED_AT,
                TEST_ISSUED_AT + 3_600,
                true,
                true,
            )
            .is_err()
        );
        assert!(matches!(
            ring.destroy_version(
                1,
                &approval_v1,
                CryptoProfile::HybridDefenseInDepth,
                sig_suite,
                0,
                None,
                None,
                None,
                &approver_authority,
                1,
                &HmacSignatureVerifier,
                &destroy_clock,
            ),
            Err(SecretsError::KeyRetirementUnapproved(_))
        ));

        let rewrapped_prot = ring.rewrap_dek(
            &aead,
            &entropy,
            &ring_clock,
            &wrapped_prot,
            "escrow-obj-1",
            PayloadClass::EscrowSecret,
            1,
        )?;
        assert_eq!(rewrapped_prot.kek_version(), 2);
        assert_eq!(
            rewrapped_prot.protected_envelope_digest(),
            Some(verified_ta.envelope_digest())
        );
        assert_eq!(
            ring.unwrap_object(
                &aead,
                &rewrapped_prot,
                "escrow-obj-1",
                PayloadClass::EscrowSecret,
                1,
            )?
            .expose_bytes(),
            verified_ta.canonical_bytes()
        );
        let reenc_prot = ring.reencrypt_object(
            &aead,
            &entropy,
            &ring_clock,
            &rewrapped_prot,
            "escrow-obj-1",
            PayloadClass::EscrowSecret,
            1,
        )?;
        assert_eq!(reenc_prot.object_revision(), 2);
        assert_eq!(
            reenc_prot.protected_envelope_digest(),
            Some(verified_ta.envelope_digest())
        );
        assert_eq!(
            ring.unwrap_object(
                &aead,
                &reenc_prot,
                "escrow-obj-1",
                PayloadClass::EscrowSecret,
                2,
            )?
            .expose_bytes(),
            verified_ta.canonical_bytes()
        );

        advance_ring_min_decryption_version(&mut ring, 2, "chg-floor-99", 0x63)?;
        assert!(
            advance_ring_min_decryption_version(&mut ring, 2, "chg-floor-99-dup", 0x63).is_err()
        );
        assert_eq!(
            ring.destroy_version(
                0,
                &approval_v1,
                CryptoProfile::HybridDefenseInDepth,
                sig_suite,
                0,
                None,
                None,
                None,
                &approver_authority,
                1,
                &HmacSignatureVerifier,
                &destroy_clock,
            ),
            Err(SecretsError::KeyVersionUnavailable(0))
        );

        let sibling_ring = StorageKekRing::new(
            ta.clone(),
            TEST_RING_INSTANCE_ID,
            "storage/other",
            Box::new(SecretBytes::from_array([0x66; 32])),
            StorageEncryptionControls::standard(86_400),
            test_governance_trust_root("gov-k", 0x63)?,
            &ring_clock,
        )?;
        assert!(matches!(
            sibling_ring.unwrap_object(
                &aead,
                &reenc_prot,
                "escrow-obj-1",
                PayloadClass::EscrowSecret,
                2,
            ),
            Err(SecretsError::StorageIntegrityFailure(_))
        ));
        let v1_only_ring = StorageKekRing::new(
            ta,
            TEST_RING_INSTANCE_ID,
            "storage/blobs",
            Box::new(SecretBytes::from_array([0x11; 32])),
            StorageEncryptionControls::standard(86_400),
            test_governance_trust_root("gov-k", 0x63)?,
            &ring_clock,
        )?;
        assert_eq!(
            v1_only_ring
                .unwrap_object(
                    &aead,
                    &reenc_prot,
                    "escrow-obj-1",
                    PayloadClass::EscrowSecret,
                    2,
                )
                .err(),
            Some(SecretsError::KeyVersionUnavailable(2))
        );

        // AEAD failure propagation on seal/rewrap/open.
        assert!(matches!(
            ring.wrap_unprotected_object(
                &FailingAead::new(1, 0, false),
                &entropy,
                &ring_clock,
                "obj-fail-1",
                PayloadClass::Unprotected,
                b"abc",
                None,
            ),
            Err(SecretsError::StorageIntegrityFailure(_))
        ));
        assert!(matches!(
            ring.wrap_unprotected_object(
                &FailingAead::new(2, 0, false),
                &entropy,
                &ring_clock,
                "obj-fail-2",
                PayloadClass::Unprotected,
                b"abc",
                None,
            ),
            Err(SecretsError::StorageIntegrityFailure(_))
        ));
        assert!(matches!(
            ring.rewrap_dek(
                &FailingAead::new(1, 0, false),
                &entropy,
                &ring_clock,
                &reenc_prot,
                "escrow-obj-1",
                PayloadClass::EscrowSecret,
                2,
            ),
            Err(SecretsError::StorageIntegrityFailure(_))
        ));
        assert!(matches!(
            ring.unwrap_object(
                &FailingAead::new(0, 1, false),
                &reenc_prot,
                "escrow-obj-1",
                PayloadClass::EscrowSecret,
                2,
            ),
            Err(SecretsError::StorageIntegrityFailure(_))
        ));
        assert!(matches!(
            ring.unwrap_object(
                &FailingAead::new(0, 2, false),
                &reenc_prot,
                "escrow-obj-1",
                PayloadClass::EscrowSecret,
                2,
            ),
            Err(SecretsError::StorageIntegrityFailure(_))
        ));
        assert!(matches!(
            ring.unwrap_object(
                &FailingAead::new(0, 0, true),
                &reenc_prot,
                "escrow-obj-1",
                PayloadClass::EscrowSecret,
                2,
            ),
            Err(SecretsError::StorageIntegrityFailure(_))
        ));
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Tests: PKI DER CSR PoP, CA/KeyUsage/SAN/EKU Rejection, Leaf Cert Verify
    // -----------------------------------------------------------------------

    #[test]
    fn pki_policy_spiffe_csr_pop_cert_verification_and_session_revalidation() -> TestResult {
        let ta = tenant_a()?;
        let tb = tenant_b()?;
        let prefixes: BTreeSet<String> = [String::from("/ns/core/sa")].into_iter().collect();
        let ekus: BTreeSet<CertEku> = [CertEku::ClientAuth, CertEku::ServerAuth]
            .into_iter()
            .collect();

        let allowed_algs = PkiSignatureAlgorithm::default_allowed();
        let policy = PkiIssuancePolicy::new(
            "munio.example",
            prefixes.clone(),
            ekus.clone(),
            allowed_algs.clone(),
            MAX_LEAF_TTL_SECS,
        )?;
        assert_eq!(policy.trust_domain(), "munio.example");
        assert_eq!(policy.allowed_signature_algorithms(), &allowed_algs);
        assert_eq!(policy.max_leaf_ttl_secs(), MAX_LEAF_TTL_SECS);

        // Policy constructor rejections.
        assert!(
            PkiIssuancePolicy::new(
                "BAD.DOMAIN",
                prefixes.clone(),
                ekus.clone(),
                allowed_algs.clone(),
                3_600
            )
            .is_err()
        );
        assert!(
            PkiIssuancePolicy::new(
                "munio.example",
                BTreeSet::new(),
                ekus.clone(),
                allowed_algs.clone(),
                3_600
            )
            .is_err()
        );
        assert!(
            PkiIssuancePolicy::new(
                "munio.example",
                prefixes.clone(),
                BTreeSet::new(),
                allowed_algs.clone(),
                3_600
            )
            .is_err()
        );
        assert!(
            PkiIssuancePolicy::new(
                "munio.example",
                prefixes.clone(),
                ekus.clone(),
                BTreeSet::new(),
                3_600
            )
            .is_err()
        );
        assert!(
            PkiIssuancePolicy::new(
                "munio.example",
                prefixes.clone(),
                ekus.clone(),
                allowed_algs.clone(),
                0
            )
            .is_err()
        );
        assert!(
            PkiIssuancePolicy::new(
                "munio.example",
                prefixes.clone(),
                ekus,
                allowed_algs,
                MAX_LEAF_TTL_SECS + 1
            )
            .is_err()
        );

        // Strict SPIFFE X.509-SVID validation.
        let parsed = validate_x509_svid_claim(
            "spiffe://munio.example/ns/core/sa/api",
            "munio.example",
            &prefixes,
        )?;
        assert_eq!(parsed.trust_domain(), "munio.example");
        assert_eq!(parsed.path(), "/ns/core/sa/api");
        assert_eq!(parsed.to_string(), "spiffe://munio.example/ns/core/sa/api");

        for bad_svid in [
            "https://munio.example/ns/core/sa/api",
            "spiffe://munio.example",
            "spiffe://other.example/ns/core/sa/api",
            "spiffe://munio.example/ns/core/sa2/api",
            "spiffe://munio.example/ns/core/sa/../other",
            "spiffe://munio.example/ns/core/sa/api?foo=1",
            "spiffe://munio.example/ns/core/sa/api#frag",
            "spiffe://user@munio.example/ns/core/sa/api",
            "spiffe://munio.example/ns/core/sa//api",
        ] {
            assert!(
                validate_x509_svid_claim(bad_svid, "munio.example", &prefixes).is_err(),
                "expected rejection for {bad_svid}"
            );
        }

        // Valid PKCS#10 DER CSR passes cryptographic PoP, SPKI fingerprint, SAN, and EKU checks.
        let pk = [0x42u8; 32];
        let good_exts = vec![
            der_basic_constraints_ext(false, None),
            der_key_usage_ext(0x80), // digitalSignature only
            der_san_ext(&["spiffe://munio.example/ns/core/sa/api"], None),
            der_eku_ext(&[CertEku::ClientAuth, CertEku::ServerAuth]),
        ];
        let (good_csr_der, spki_fp) = build_pkcs10_csr_der(&pk, &good_exts, false)?;
        let valid_req = PkiCsrRequest {
            tenant_id: ta.clone(),
            requested_ttl_secs: 3_600,
            public_key_fingerprint: spki_fp,
            csr_der_bytes: good_csr_der,
        };
        let validated = policy.validate_csr(&valid_req, &HmacSignatureVerifier)?;
        assert_eq!(
            validated.spiffe_id().to_string(),
            "spiffe://munio.example/ns/core/sa/api"
        );
        assert_eq!(
            validated.ekus(),
            &[CertEku::ClientAuth, CertEku::ServerAuth]
                .into_iter()
                .collect()
        );
        assert!(
            validated
                .csr_pem()
                .starts_with("-----BEGIN CERTIFICATE REQUEST-----")
        );

        // Corrupt PoP signature rejected.
        let (bad_sig_der, _) = build_pkcs10_csr_der(&pk, &good_exts, true)?;
        assert!(
            policy
                .validate_csr(
                    &PkiCsrRequest {
                        tenant_id: ta.clone(),
                        requested_ttl_secs: 3_600,
                        public_key_fingerprint: spki_fp,
                        csr_der_bytes: bad_sig_der,
                    },
                    &HmacSignatureVerifier,
                )
                .is_err()
        );

        // Wrong SPKI fingerprint rejected.
        let mut wrong_fp = valid_req.clone();
        wrong_fp.public_key_fingerprint = Sha256Digest::from_bytes([0x99; 32]);
        assert!(
            policy
                .validate_csr(&wrong_fp, &HmacSignatureVerifier)
                .is_err()
        );

        // CA BasicConstraints, pathLen, keyCertSign, cRLSign, extra DNS SAN, multiple URI SANs,
        // unknown critical extension, and missing EKU all rejected fail-closed.
        let forbidden_ext_sets = [
            vec![
                der_basic_constraints_ext(true, None),
                der_san_ext(&["spiffe://munio.example/ns/core/sa/api"], None),
                der_eku_ext(&[CertEku::ClientAuth]),
            ],
            vec![
                der_basic_constraints_ext(false, Some(0)),
                der_san_ext(&["spiffe://munio.example/ns/core/sa/api"], None),
                der_eku_ext(&[CertEku::ClientAuth]),
            ],
            vec![
                der_key_usage_ext(0x04), // keyCertSign
                der_san_ext(&["spiffe://munio.example/ns/core/sa/api"], None),
                der_eku_ext(&[CertEku::ClientAuth]),
            ],
            vec![
                der_key_usage_ext(0x02), // cRLSign
                der_san_ext(&["spiffe://munio.example/ns/core/sa/api"], None),
                der_eku_ext(&[CertEku::ClientAuth]),
            ],
            vec![
                der_san_ext(
                    &["spiffe://munio.example/ns/core/sa/api"],
                    Some("evil.example"),
                ),
                der_eku_ext(&[CertEku::ClientAuth]),
            ],
            vec![
                der_san_ext(
                    &[
                        "spiffe://munio.example/ns/core/sa/api",
                        "spiffe://munio.example/ns/core/sa/other",
                    ],
                    None,
                ),
                der_eku_ext(&[CertEku::ClientAuth]),
            ],
            vec![
                der_ext(&[0x55, 0x1D, 0x20], true, &[0x30, 0x00]), // unknown critical extension
                der_san_ext(&["spiffe://munio.example/ns/core/sa/api"], None),
                der_eku_ext(&[CertEku::ClientAuth]),
            ],
            vec![der_san_ext(
                &["spiffe://munio.example/ns/core/sa/api"],
                None,
            )],
        ];
        for bad_exts in &forbidden_ext_sets {
            let (bad_der, bad_fp) = build_pkcs10_csr_der(&pk, bad_exts, false)?;
            assert!(
                policy
                    .validate_csr(
                        &PkiCsrRequest {
                            tenant_id: ta.clone(),
                            requested_ttl_secs: 3_600,
                            public_key_fingerprint: bad_fp,
                            csr_der_bytes: bad_der,
                        },
                        &HmacSignatureVerifier,
                    )
                    .is_err()
            );
        }

        // Issued X.509 v3 leaf certificate verification (happy path + mismatch rejections).
        let (ca_pem, ca_spki_fp) = test_issuing_ca()?;
        let cert_pem = build_x509_v3_cert_pem(
            &[0x01, 0xAB, 0xCD],
            0x17,
            b"261201000000Z",
            0x17,
            b"261201010000Z",
            &pk,
            &good_exts,
        );
        let verified_leaf = policy.verify_issued_leaf_certificate(
            &valid_req,
            &cert_pem,
            &ca_pem,
            vec![ca_pem.clone()],
            &PinnedCaTrustAnchor::IssuingCaCertSha256(ca_spki_fp),
            "01:AB:CD",
            Some(TEST_ISSUED_AT + 3_600),
            4,
            &HmacSignatureVerifier,
            IssuanceTimingWindow::exact(TEST_ISSUED_AT),
        )?;
        assert_eq!(verified_leaf.metadata().serial_number(), "1abcd");
        assert_eq!(verified_leaf.metadata().trust_bundle_epoch(), 4);
        assert_eq!(
            verified_leaf.metadata().expires_at_secs(),
            TEST_ISSUED_AT + 3_600
        );
        assert_eq!(verified_leaf.certificate_pem(), cert_pem);
        assert!(!verified_leaf.certificate_der().is_empty());
        assert_eq!(verified_leaf.issuing_ca_pem(), ca_pem);
        assert!(!verified_leaf.issuing_ca_der().is_empty());
        assert_eq!(verified_leaf.ca_chain_pem(), std::slice::from_ref(&ca_pem));

        // Wrong public key, wrong SPIFFE URI, wrong EKU, wrong serial, wrong expiration, CA cert,
        // or over-TTL cert rejected.
        let wrong_pk_cert = build_x509_v3_cert_pem(
            &[0x01, 0xAB, 0xCD],
            0x17,
            b"261201000000Z",
            0x17,
            b"261201010000Z",
            &[0x99u8; 32],
            &good_exts,
        );
        assert!(
            policy
                .verify_issued_leaf_certificate(
                    &valid_req,
                    &wrong_pk_cert,
                    &ca_pem,
                    vec![ca_pem.clone()],
                    &PinnedCaTrustAnchor::IssuingCaCertSha256(ca_spki_fp),
                    "01:ab:cd",
                    Some(TEST_ISSUED_AT + 3_600),
                    4,
                    &HmacSignatureVerifier,
                    IssuanceTimingWindow::exact(TEST_ISSUED_AT),
                )
                .is_err()
        );
        assert!(
            policy
                .verify_issued_leaf_certificate(
                    &valid_req,
                    &cert_pem,
                    &ca_pem,
                    vec![ca_pem.clone()],
                    &PinnedCaTrustAnchor::IssuingCaCertSha256(ca_spki_fp),
                    "99:99:99",
                    Some(TEST_ISSUED_AT + 3_600),
                    4,
                    &HmacSignatureVerifier,
                    IssuanceTimingWindow::exact(TEST_ISSUED_AT),
                )
                .is_err()
        );
        assert!(
            policy
                .verify_issued_leaf_certificate(
                    &valid_req,
                    &cert_pem,
                    &ca_pem,
                    vec![ca_pem.clone()],
                    &PinnedCaTrustAnchor::IssuingCaCertSha256(ca_spki_fp),
                    "01:ab:cd",
                    Some(TEST_ISSUED_AT + 3_601),
                    4,
                    &HmacSignatureVerifier,
                    IssuanceTimingWindow::exact(TEST_ISSUED_AT),
                )
                .is_err()
        );
        let over_ttl_cert = build_x509_v3_cert_pem(
            &[0x01, 0xAB, 0xCD],
            0x17,
            b"261201000000Z",
            0x17,
            b"261201020000Z", // 7200s > requested 3600s
            &pk,
            &good_exts,
        );
        assert!(
            policy
                .verify_issued_leaf_certificate(
                    &valid_req,
                    &over_ttl_cert,
                    &ca_pem,
                    vec![ca_pem.clone()],
                    &PinnedCaTrustAnchor::IssuingCaCertSha256(ca_spki_fp),
                    "01:ab:cd",
                    Some(TEST_ISSUED_AT + 7_200),
                    4,
                    &HmacSignatureVerifier,
                    IssuanceTimingWindow::exact(TEST_ISSUED_AT),
                )
                .is_err()
        );
        let ca_cert = build_x509_v3_cert_pem(
            &[0x01, 0xAB, 0xCD],
            0x17,
            b"261201000000Z",
            0x17,
            b"261201010000Z",
            &pk,
            &[
                der_basic_constraints_ext(true, None),
                der_key_usage_ext(0x80),
                der_san_ext(&["spiffe://munio.example/ns/core/sa/api"], None),
                der_eku_ext(&[CertEku::ClientAuth, CertEku::ServerAuth]),
            ],
        );
        assert!(
            policy
                .verify_issued_leaf_certificate(
                    &valid_req,
                    &ca_cert,
                    &ca_pem,
                    vec![ca_pem.clone()],
                    &PinnedCaTrustAnchor::IssuingCaCertSha256(ca_spki_fp),
                    "01:ab:cd",
                    Some(TEST_ISSUED_AT + 3_600),
                    4,
                    &HmacSignatureVerifier,
                    IssuanceTimingWindow::exact(TEST_ISSUED_AT),
                )
                .is_err()
        );

        // Leaf metadata renewal at 2/3 threshold and revocation (dual-EKU mandatory).
        assert!(
            IssuedLeafCertMetadata::new(
                "01:ab:cd",
                ta.clone(),
                "spiffe://munio.example/ns/core/sa/api",
                [CertEku::ClientAuth].into_iter().collect(),
                4,
                10_000,
                3_600,
            )
            .is_err()
        );
        let leaf = IssuedLeafCertMetadata::new(
            "01:ab:cd",
            ta.clone(),
            "spiffe://munio.example/ns/core/sa/api",
            [CertEku::ClientAuth, CertEku::ServerAuth]
                .into_iter()
                .collect(),
            4,
            10_000,
            3_600,
        )?;
        assert_eq!(leaf.serial_number(), "01:ab:cd");
        assert_eq!(leaf.tenant_id(), &ta);
        assert_eq!(leaf.spiffe_uri(), "spiffe://munio.example/ns/core/sa/api");
        assert_eq!(leaf.trust_bundle_epoch(), 4);
        assert_eq!(leaf.expires_at_secs(), 13_600);
        assert_eq!(leaf.renewal_threshold_secs(), 12_400);
        assert!(!leaf.needs_renewal(12_399));
        assert!(leaf.needs_renewal(12_400));
        assert!(leaf.is_valid_at(10_000));
        assert!(!leaf.is_valid_at(9_999));
        assert!(!leaf.is_valid_at(13_600));
        assert!(!leaf.is_revoked());
        leaf.revoke();
        assert!(leaf.is_revoked());
        assert!(!leaf.is_valid_at(10_000));

        // Session revalidation across all failure causes.
        let base_session = SessionRevalidationState {
            session_tenant_id: ta.clone(),
            active_rls_tenant_id: ta,
            session_trust_bundle_epoch: 4,
            current_trust_bundle_epoch: 4,
            leaf_revoked: false,
            session_started_at_secs: 10_000,
            session_max_lifetime_secs: MAX_SESSION_LIFETIME_SECS,
            leaf_issued_at_secs: 9_000,
            leaf_expires_at_secs: 20_000,
        };
        assert!(base_session.revalidate(11_000).is_ok());
        assert!(base_session.revalidate(10_000).is_ok());

        let mut rls_mismatch = base_session.clone();
        rls_mismatch.active_rls_tenant_id = tb;
        assert!(matches!(
            rls_mismatch.revalidate(11_000),
            Err(SecretsError::SessionRevalidationFailed(_))
        ));

        let mut revoked_session = base_session.clone();
        revoked_session.leaf_revoked = true;
        assert!(matches!(
            revoked_session.revalidate(11_000),
            Err(SecretsError::SessionRevalidationFailed(_))
        ));

        let mut stale_bundle = base_session.clone();
        stale_bundle.current_trust_bundle_epoch = 5;
        assert!(matches!(
            stale_bundle.revalidate(11_000),
            Err(SecretsError::SessionRevalidationFailed(_))
        ));

        let mut oversized_lifetime = base_session.clone();
        oversized_lifetime.session_max_lifetime_secs = MAX_SESSION_LIFETIME_SECS + 1;
        assert!(matches!(
            oversized_lifetime.revalidate(11_000),
            Err(SecretsError::SessionRevalidationFailed(_))
        ));

        assert!(matches!(
            base_session.revalidate(10_000 + MAX_SESSION_LIFETIME_SECS),
            Err(SecretsError::SessionRevalidationFailed(_))
        ));

        let mut expired_leaf = base_session;
        expired_leaf.leaf_expires_at_secs = 10_500;
        assert!(matches!(
            expired_leaf.revalidate(10_500),
            Err(SecretsError::SessionRevalidationFailed(_))
        ));
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Tests: Providers (Native OpenBao 2.2.0, VaultCompat, OfflineLocal)
    // -----------------------------------------------------------------------

    #[test]
    fn providers_openbao_vault_compat_and_offline_local_enforce_boundaries() -> TestResult {
        let ta = tenant_a()?;
        let pk = [0x51u8; 32];
        let exts = vec![
            der_key_usage_ext(0x80),
            der_san_ext(&["spiffe://munio.example/ns/core/sa/api"], None),
            der_eku_ext(&[CertEku::ClientAuth, CertEku::ServerAuth]),
        ];
        let (csr_der, spki_fp) = build_pkcs10_csr_der(&pk, &exts, false)?;
        let cert_pem = build_x509_v3_cert_pem(
            &[0x00, 0xAA, 0xBB, 0xCC],
            0x17,
            b"261201000000Z",
            0x17,
            b"261201003000Z", // 1800s
            &pk,
            &exts,
        );
        let (ca_pem, ca_spki_fp) = test_issuing_ca()?;

        // OpenBaoMountConfig validation.
        assert!(
            OpenBaoMountConfig::standard(0, PinnedCaTrustAnchor::IssuingCaCertSha256(ca_spki_fp))
                .is_err()
        );
        assert!(
            OpenBaoMountConfig::standard(
                1,
                PinnedCaTrustAnchor::IssuingCaCertSha256(Sha256Digest::from_bytes([0u8; 32]))
            )
            .is_err()
        );
        assert!(
            OpenBaoMountConfig::new(
                "sys",
                "pki",
                "role",
                1,
                PinnedCaTrustAnchor::IssuingCaCertSha256(ca_spki_fp)
            )
            .is_err()
        );
        assert!(
            OpenBaoMountConfig::new(
                "secret",
                "auth",
                "role",
                1,
                PinnedCaTrustAnchor::IssuingCaCertSha256(ca_spki_fp)
            )
            .is_err()
        );
        assert!(
            OpenBaoMountConfig::new(
                "secret",
                "pki",
                "BAD_ROLE",
                1,
                PinnedCaTrustAnchor::IssuingCaCertSha256(ca_spki_fp)
            )
            .is_err()
        );
        let mounts =
            OpenBaoMountConfig::standard(2, PinnedCaTrustAnchor::IssuingCaCertSha256(ca_spki_fp))?;
        assert_eq!(mounts.kv_mount(), "secret");
        assert_eq!(mounts.pki_mount(), "pki");
        assert_eq!(mounts.pki_role(), "munio-workload-leaf");
        assert_eq!(mounts.trust_bundle_epoch(), 2);
        assert_eq!(
            mounts.pinned_ca_anchor(),
            &PinnedCaTrustAnchor::IssuingCaCertSha256(ca_spki_fp)
        );

        // OpenBao provider native KV v2 + native PKI sign/<role>.
        let mut transport = StubTransport::healthy_openbao();
        let db_path = format!("/v1/secret/data/tenants/{ta}/database-credential/db/app?version=3");
        transport.set_kv_v2_secret(&db_path, "ephemeral-db-pass", 3, false, "");
        let pki_path = "/v1/pki/sign/munio-workload-leaf";
        transport.set_pki_sign_response(
            pki_path,
            &cert_pem,
            &ca_pem,
            "aa:bb:cc",
            i64::try_from(TEST_ISSUED_AT + 1_800)?,
        );

        let openbao = OpenBaoProvider::new(transport, standard_openbao_qualification(2)?)?;
        assert_eq!(openbao.provider_kind(), SecretProviderKind::OpenBao);
        assert_eq!(openbao.qualification().expected_openbao_version, "2.2.0");
        assert_eq!(openbao.health()?.state(), CustodyHealthState::Unsealed);

        let caller = caller_for(
            ta.clone(),
            &[
                SecretPurpose::DatabaseCredential,
                SecretPurpose::TransportPki,
            ],
            &["db/app", "pki"],
            &["spiffe://munio.example/ns/core/sa/api"],
            TEST_ISSUED_AT,
            600,
        )?;
        let secret_ref = SecretRef::new(
            SecretProviderKind::OpenBao,
            ta.clone(),
            SecretPurpose::DatabaseCredential,
            "db/app",
            Some(3),
        )?;
        let resolved =
            openbao.resolve_secret(&caller, &secret_ref, &FixedClock::new(TEST_ISSUED_AT + 100))?;
        assert_eq!(resolved.expose_bytes(), b"ephemeral-db-pass");

        let policy = PkiIssuancePolicy::new(
            "munio.example",
            [String::from("/ns/core/sa")].into_iter().collect(),
            [CertEku::ClientAuth, CertEku::ServerAuth]
                .into_iter()
                .collect(),
            PkiSignatureAlgorithm::default_allowed(),
            3_600,
        )?;
        let csr = PkiCsrRequest {
            tenant_id: ta.clone(),
            requested_ttl_secs: 1_800,
            public_key_fingerprint: spki_fp,
            csr_der_bytes: csr_der,
        };
        let leaf = openbao.issue_leaf_certificate(
            &caller,
            &policy,
            &csr,
            &HmacSignatureVerifier,
            &FixedClock::new(TEST_ISSUED_AT),
        )?;
        assert_eq!(leaf.metadata().serial_number(), "aabbcc");
        assert_eq!(leaf.metadata().trust_bundle_epoch(), 2);
        assert_eq!(leaf.metadata().expires_at_secs(), TEST_ISSUED_AT + 1_800);
        assert_eq!(leaf.certificate_pem(), cert_pem);
        assert_eq!(leaf.issuing_ca_pem(), ca_pem);
        assert_eq!(leaf.ca_chain_pem(), &[ca_pem]);

        // Intra-tenant lateral SVID impersonation blocked by caller SVID binding.
        let other_caller = caller_for(
            ta.clone(),
            &[SecretPurpose::TransportPki],
            &["pki"],
            &["spiffe://munio.example/ns/core/sa/different-service"],
            TEST_ISSUED_AT,
            600,
        )?;
        assert!(matches!(
            openbao.issue_leaf_certificate(
                &other_caller,
                &policy,
                &csr,
                &HmacSignatureVerifier,
                &FixedClock::new(TEST_ISSUED_AT),
            ),
            Err(SecretsError::PathNotAuthorized(_))
        ));

        // Sealed, uninitialized, and standby OpenBao fail closed.
        let mut sealed_tr = StubTransport::healthy_openbao();
        sealed_tr.set_native_health(true, true, false, "2.2.0", "cluster-uuid-1", "bao-prod");
        let sealed_openbao = OpenBaoProvider::new(sealed_tr, standard_openbao_qualification(2)?)?;
        assert!(matches!(
            sealed_openbao.resolve_secret(
                &caller,
                &secret_ref,
                &FixedClock::new(TEST_ISSUED_AT + 100)
            ),
            Err(SecretsError::CustodyUnavailable {
                state: CustodyHealthState::Sealed,
                ..
            })
        ));

        let mut uninit_tr = StubTransport::healthy_openbao();
        uninit_tr.set_native_health(false, true, false, "2.2.0", "cluster-uuid-1", "bao-prod");
        let uninit_openbao = OpenBaoProvider::new(uninit_tr, standard_openbao_qualification(2)?)?;
        assert_eq!(
            uninit_openbao.health()?.state(),
            CustodyHealthState::RecoveryRequired
        );

        let mut standby_tr = StubTransport::healthy_openbao();
        standby_tr.set_native_health(true, false, true, "2.2.0", "cluster-uuid-1", "bao-prod");
        let standby_openbao = OpenBaoProvider::new(standby_tr, standard_openbao_qualification(2)?)?;
        let standby_health = standby_openbao.health()?;
        assert_eq!(standby_health.state(), CustodyHealthState::Degraded);
        assert_eq!(
            standby_health.affected_capabilities(),
            &BTreeSet::from([String::from("kv-v2"), String::from("pki")])
        );
        assert!(matches!(
            standby_openbao.resolve_secret(
                &caller,
                &secret_ref,
                &FixedClock::new(TEST_ISSUED_AT + 100)
            ),
            Err(SecretsError::CustodyUnavailable {
                state: CustodyHealthState::Degraded,
                ..
            })
        ));
        assert!(matches!(
            standby_openbao.issue_leaf_certificate(
                &caller,
                &policy,
                &csr,
                &HmacSignatureVerifier,
                &FixedClock::new(TEST_ISSUED_AT),
            ),
            Err(SecretsError::CustodyUnavailable {
                state: CustodyHealthState::Degraded,
                ..
            })
        ));

        // Live server version / cluster identity mismatch fails closed.
        let mut wrong_ver_tr = StubTransport::healthy_openbao();
        wrong_ver_tr.set_native_health(true, false, false, "2.1.0", "cluster-uuid-1", "bao-prod");
        let wrong_ver = OpenBaoProvider::new(wrong_ver_tr, standard_openbao_qualification(2)?)?;
        assert!(matches!(
            wrong_ver.health(),
            Err(SecretsError::ProviderNotQualified(_))
        ));

        let mut wrong_cluster_tr = StubTransport::healthy_openbao();
        wrong_cluster_tr.set_native_health(
            true,
            false,
            false,
            "2.2.0",
            "cluster-other",
            "bao-prod",
        );
        let wrong_cluster =
            OpenBaoProvider::new(wrong_cluster_tr, standard_openbao_qualification(2)?)?;
        assert!(matches!(
            wrong_cluster.health(),
            Err(SecretsError::ProviderNotQualified(_))
        ));

        // Vault-compat requires separate qualification per capability.
        let mut vault_transport = StubTransport::healthy_openbao();
        vault_transport.set_native_health(
            true,
            false,
            false,
            "1.17.2",
            "vault-ext-1",
            "vault-prod",
        );
        let vault_db_path = format!("/v1/secret/data/tenants/{ta}/database-credential/db/app");
        vault_transport.set_kv_v2_secret(&vault_db_path, "vault-secret", 1, false, "");
        let vault = VaultCompatProvider::new(
            vault_transport,
            VaultCompatQualification {
                expected_vendor_version: String::from("1.17.2"),
                expected_cluster_id: String::from("vault-ext-1"),
                expected_cluster_name: String::from("vault-prod"),
                expected_endpoint: test_pinned_endpoint()?,
                mounts: OpenBaoMountConfig::standard(
                    2,
                    PinnedCaTrustAnchor::IssuingCaCertSha256(ca_spki_fp),
                )?,
                secret_api_qualified: true,
                pki_api_qualified: false,
            },
        )?;
        assert_eq!(vault.provider_kind(), SecretProviderKind::VaultCompat);
        assert_eq!(vault.qualification().expected_vendor_version, "1.17.2");
        let vault_ref = SecretRef::new(
            SecretProviderKind::VaultCompat,
            ta.clone(),
            SecretPurpose::DatabaseCredential,
            "db/app",
            None,
        )?;
        assert_eq!(
            vault
                .resolve_secret(&caller, &vault_ref, &FixedClock::new(TEST_ISSUED_AT + 100))
                .map(|m| m.expose_bytes().to_vec()),
            Ok(b"vault-secret".to_vec())
        );
        assert!(matches!(
            vault.issue_leaf_certificate(
                &caller,
                &policy,
                &csr,
                &HmacSignatureVerifier,
                &FixedClock::new(TEST_ISSUED_AT),
            ),
            Err(SecretsError::ProviderNotQualified(_))
        ));
        assert!(matches!(
            vault.resolve_secret(&caller, &secret_ref, &FixedClock::new(TEST_ISSUED_AT + 100)),
            Err(SecretsError::InvalidSecretRef(_))
        ));

        // Offline local provider enforces zero online calls and local health state.
        let mut offline = OfflineLocalProvider::new("self-local", CustodyHealthState::Unsealed)?;
        assert_eq!(offline.provider_kind(), SecretProviderKind::OfflineLocal);
        assert!(
            offline
                .insert_preprovisioned(secret_ref.clone(), SecretMaterial::new(b"x".to_vec())?)
                .is_err()
        );
        let offline_ref = SecretRef::new(
            SecretProviderKind::OfflineLocal,
            ta,
            SecretPurpose::DatabaseCredential,
            "db/app",
            None,
        )?;
        offline.insert_preprovisioned(
            offline_ref.clone(),
            SecretMaterial::new(b"offline-db-secret".to_vec())?,
        )?;
        assert_eq!(
            offline
                .resolve_secret(
                    &caller,
                    &offline_ref,
                    &FixedClock::new(TEST_ISSUED_AT + 100)
                )
                .map(|m| m.expose_bytes().to_vec()),
            Ok(b"offline-db-secret".to_vec())
        );
        assert!(matches!(
            offline.resolve_secret(&caller, &secret_ref, &FixedClock::new(TEST_ISSUED_AT + 100)),
            Err(SecretsError::OfflineCallForbidden(_))
        ));
        assert!(matches!(
            offline.issue_leaf_certificate(
                &caller,
                &policy,
                &csr,
                &HmacSignatureVerifier,
                &FixedClock::new(TEST_ISSUED_AT),
            ),
            Err(SecretsError::OfflineCallForbidden(_))
        ));
        offline.set_health_state(CustodyHealthState::Sealed);
        let offline_health = offline.health()?;
        assert_eq!(offline_health.state(), CustodyHealthState::Sealed);
        assert!(matches!(
            offline.resolve_secret(
                &caller,
                &offline_ref,
                &FixedClock::new(TEST_ISSUED_AT + 100)
            ),
            Err(SecretsError::CustodyUnavailable {
                state: CustodyHealthState::Sealed,
                ..
            })
        ));
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Tests: Codec (Base64, PEM, DER, KV v2 Raw-Byte Secret Streaming)
    // -----------------------------------------------------------------------

    #[test]
    fn codec_base64_pem_serial_and_kv_v2_streaming_boundaries() -> TestResult {
        // Base64 roundtrip across all length mod 3 classes and strict rejection cases.
        for sample in [b"a".as_slice(), b"ab", b"abc", b"hello-world!"] {
            let encoded = encode_base64(sample);
            assert_eq!(decode_base64_strict(encoded.as_bytes())?, sample);
        }
        for bad_b64 in [
            b"".as_slice(),
            b"abc",
            b"AB=A",
            b"AB==", // non-zero trailing pad bits (B = 0b000001)
            b"AAB=", // non-zero trailing pad bits (B = 0b000001)
            b"AA==AA==",
            b"A!AA",
        ] {
            assert!(decode_base64_strict(bad_b64).is_err());
        }

        // PEM roundtrip and trailing garbage / label mismatch / blank body line / >64-char line rejection.
        let pem = encode_pem("CERTIFICATE", b"der-bytes");
        assert_eq!(decode_pem(&pem, "CERTIFICATE")?, b"der-bytes");
        assert!(decode_pem(&pem, "PRIVATE KEY").is_err());
        assert!(decode_pem(&format!("{pem}EXTRA"), "CERTIFICATE").is_err());
        assert!(decode_pem("-----BEGIN CERTIFICATE-----\nQUFB", "CERTIFICATE").is_err());
        assert!(
            decode_pem(
                "-----BEGIN CERTIFICATE-----\nQUFB\n\nQUFB\n-----END CERTIFICATE-----\n",
                "CERTIFICATE",
            )
            .is_err()
        );
        let overlong_pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            "A".repeat(68)
        );
        assert!(decode_pem(&overlong_pem, "CERTIFICATE").is_err());

        // Serial hex normalization.
        assert_eq!(normalize_serial_hex("00:0A:bC:12")?, "abc12");
        assert_eq!(normalize_serial_hex("00-0A-bC-12")?, "abc12");
        assert!(normalize_serial_hex("00:0A-bC:12").is_err());
        assert!(normalize_serial_hex("").is_err());
        assert!(normalize_serial_hex("00:00").is_err());
        assert!(normalize_serial_hex("gg:11").is_err());

        // SecretTransportPayload redaction & empty rejection.
        assert!(SecretTransportPayload::new(Vec::new()).is_err());
        let stp = SecretTransportPayload::new(b"{\"secret\":\"value\"}".to_vec())?;
        assert_eq!(format!("{stp:?}"), "SecretTransportPayload([REDACTED])");

        // KV v2 raw-byte streaming extractor: valid escapes, surrogate pairs, value_b64, metadata checks.
        let escaped_kv = br#"{"data":{"data":{"value":"p\u0041ss\"\\\/\b\f\n\r\t\uD83D\uDE00","extra":[1,true,null,{"nested":"ok"}]},"metadata":{"version":5,"destroyed":false,"deletion_time":""}}}"#;
        let extracted = extract_kv_v2_secret_from_bytes(escaped_kv, Some(5), TEST_ISSUED_AT)?;
        assert_eq!(
            extracted.expose_bytes(),
            "pAss\"\\/\x08\x0c\n\r\t\u{1F600}".as_bytes()
        );
        let b64_kv = br#"{"data":{"data":{"value_b64":"AQID/w=="},"metadata":{"version":2,"destroyed":false,"deletion_time":""}}}"#;
        let extracted_b64 = extract_kv_v2_secret_from_bytes(b64_kv, Some(2), TEST_ISSUED_AT)?;
        assert_eq!(extracted_b64.expose_bytes(), &[0x01, 0x02, 0x03, 0xFF]);

        // Destroyed, soft-deleted, version-mismatched, missing value, dual fields, and malformed JSON fail closed.
        let destroyed_kv = br#"{"data":{"data":{"value":"val"},"metadata":{"version":5,"destroyed":true,"deletion_time":""}}}"#;
        assert_eq!(
            extract_kv_v2_secret_from_bytes(destroyed_kv, Some(5), TEST_ISSUED_AT).err(),
            Some(SecretsError::NotFound)
        );
        let deleted_kv = br#"{"data":{"data":{"value":"val"},"metadata":{"version":5,"destroyed":false,"deletion_time":"2026-12-01T00:00:00Z"}}}"#;
        assert_eq!(
            extract_kv_v2_secret_from_bytes(deleted_kv, Some(5), TEST_ISSUED_AT).err(),
            Some(SecretsError::NotFound)
        );
        let wrong_ver_kv = br#"{"data":{"data":{"value":"val"},"metadata":{"version":4,"destroyed":false,"deletion_time":""}}}"#;
        assert!(matches!(
            extract_kv_v2_secret_from_bytes(wrong_ver_kv, Some(5), TEST_ISSUED_AT),
            Err(SecretsError::TransportFailure(_))
        ));
        for bad_kv in [
            br#"[]"#.as_slice(),
            br#"{"data":{}}"#,
            br#"{"data":{"data":{"other":"v"},"metadata":{"version":1,"destroyed":false,"deletion_time":""}}}"#,
            br#"{"data":{"data":{"value":"a","value_b64":"YQ=="},"metadata":{"version":1,"destroyed":false,"deletion_time":""}}}"#,
            br#"{"data":{"data":{"value":"a"},"data":{"value":"b"}}}"#,
            br#"{"data":{"data":{"value":"a"}}}"#,
            br#"{"data":{"data":{"value":"a"},"metadata":{"version":1,"destroyed":false,"deletion_time":""}}} trailing"#,
        ] {
            assert!(
                extract_kv_v2_secret_from_bytes(bad_kv, None, TEST_ISSUED_AT).is_err(),
                "expected KV v2 error"
            );
        }

        // Malformed DER CSR and X.509 cert edge cases.
        assert!(parse_pkcs10_csr(&[]).is_err());
        assert!(parse_pkcs10_csr(&[0x30, 0x80, 0x00, 0x00]).is_err()); // indefinite length
        assert!(parse_x509_v3_cert(&[]).is_err());
        assert!(parse_x509_v3_cert(&[0x30, 0x00]).is_err());
        Ok(())
    }

    #[test]
    fn error_codes_display_and_exit_codes_are_complete() {
        let samples = [
            (
                SecretsError::InvalidSecretRef("bad"),
                "invalid_secret_ref",
                MunioExitCode::ValidationError,
            ),
            (
                SecretsError::ForbiddenCustodyDomain {
                    domain: CustodyDomain::TenantApproval,
                    reason: "isolated",
                },
                "forbidden_custody_domain",
                MunioExitCode::AuthDenied,
            ),
            (
                SecretsError::SecretExposureDetected("token"),
                "secret_exposure_detected",
                MunioExitCode::PolicyRefused,
            ),
            (
                SecretsError::CustodyUnavailable {
                    state: CustodyHealthState::Sealed,
                    reason: "sealed",
                },
                "custody_unavailable",
                MunioExitCode::GeneralError,
            ),
            (
                SecretsError::CircularAutoUnseal("cycle"),
                "circular_auto_unseal",
                MunioExitCode::ValidationError,
            ),
            (
                SecretsError::RecoveryRequirementUnmet("keys"),
                "recovery_requirement_unmet",
                MunioExitCode::PolicyRefused,
            ),
            (
                SecretsError::AuthPolicyViolation("ttl"),
                "auth_policy_violation",
                MunioExitCode::AuthDenied,
            ),
            (
                SecretsError::LeaseExpired,
                "lease_expired",
                MunioExitCode::AuthDenied,
            ),
            (
                SecretsError::LeaseRevoked,
                "lease_revoked",
                MunioExitCode::AuthDenied,
            ),
            (
                SecretsError::TokenAlreadyUnwrapped,
                "token_already_unwrapped",
                MunioExitCode::AuthDenied,
            ),
            (
                SecretsError::TenantMismatch,
                "tenant_mismatch",
                MunioExitCode::AuthDenied,
            ),
            (
                SecretsError::PathNotAuthorized("prefix"),
                "path_not_authorized",
                MunioExitCode::AuthDenied,
            ),
            (
                SecretsError::ProtectedClassRequiresMne3,
                "protected_class_requires_mne3",
                MunioExitCode::CryptoProfileUnavailable,
            ),
            (
                SecretsError::ConvergentEncryptionForbidden,
                "convergent_encryption_forbidden",
                MunioExitCode::ValidationError,
            ),
            (
                SecretsError::KeyVersionUnavailable(1),
                "key_version_unavailable",
                MunioExitCode::NotFound,
            ),
            (
                SecretsError::KeyVersionDestroyed(1),
                "key_version_destroyed",
                MunioExitCode::Conflict,
            ),
            (
                SecretsError::KeyRetirementUnapproved("approval"),
                "key_retirement_unapproved",
                MunioExitCode::PolicyRefused,
            ),
            (
                SecretsError::StorageIntegrityFailure("aead"),
                "storage_integrity_failure",
                MunioExitCode::GeneralError,
            ),
            (
                SecretsError::StorageRevisionConflict("rev"),
                "storage_revision_conflict",
                MunioExitCode::Conflict,
            ),
            (
                SecretsError::StorageConfigurationError("cfg"),
                "storage_configuration_error",
                MunioExitCode::ValidationError,
            ),
            (
                SecretsError::Protection(munio_custody::protection::ProtectedSealError::Envelope(
                    munio_custody::mne::CustodyEnvelopeError::Integrity,
                )),
                "custody_protection_error",
                MunioExitCode::CryptoProfileUnavailable,
            ),
            (
                SecretsError::Protection(munio_custody::protection::ProtectedSealError::StopGate(
                    munio_crypto::registry::StopGateLimitation::ProtectedClassHqc,
                )),
                "crypto_profile_unavailable",
                MunioExitCode::CryptoProfileUnavailable,
            ),
            (
                SecretsError::PkiConstraintViolation("san"),
                "pki_constraint_violation",
                MunioExitCode::ValidationError,
            ),
            (
                SecretsError::SessionRevalidationFailed("stale"),
                "session_revalidation_failed",
                MunioExitCode::AuthDenied,
            ),
            (
                SecretsError::ProviderNotQualified("pki"),
                "provider_not_qualified",
                MunioExitCode::PolicyRefused,
            ),
            (
                SecretsError::OfflineCallForbidden("online"),
                "offline_call_forbidden",
                MunioExitCode::PolicyRefused,
            ),
            (
                SecretsError::TransportFailure("io"),
                "transport_failure",
                MunioExitCode::GeneralError,
            ),
            (
                SecretsError::NotFound,
                "secret_not_found",
                MunioExitCode::NotFound,
            ),
        ];
        for (err, expected_code, expected_exit) in samples {
            assert_eq!(err.code(), expected_code);
            assert_eq!(err.exit_code(), expected_exit);
            assert!(!err.to_string().is_empty());
        }
    }

    #[test]
    fn provider_qualification_malformed_transport_and_health_parsing() -> TestResult {
        let ta = tenant_a()?;
        let pk = [0x61u8; 32];
        let exts = vec![
            der_key_usage_ext(0x80),
            der_san_ext(&["spiffe://munio.example/ns/core/sa/api"], None),
            der_eku_ext(&[CertEku::ClientAuth, CertEku::ServerAuth]),
        ];
        let (csr_der, spki_fp) = build_pkcs10_csr_der(&pk, &exts, false)?;
        let cert_pem = build_x509_v3_cert_pem(
            &[0x00, 0xFF, 0x00, 0x11],
            0x17,
            b"261201000000Z",
            0x17,
            b"261201003000Z",
            &pk,
            &exts,
        );
        let (ca_pem, ca_spki_fp) = test_issuing_ca()?;

        let caller = caller_for(
            ta.clone(),
            &[
                SecretPurpose::DatabaseCredential,
                SecretPurpose::TransportPki,
            ],
            &["db/app", "pki"],
            &["spiffe://munio.example/ns/core/sa/api"],
            TEST_ISSUED_AT,
            600,
        )?;
        let policy = PkiIssuancePolicy::new(
            "munio.example",
            [String::from("/ns/core/sa")].into_iter().collect(),
            [CertEku::ClientAuth, CertEku::ServerAuth]
                .into_iter()
                .collect(),
            PkiSignatureAlgorithm::default_allowed(),
            3_600,
        )?;
        let csr = PkiCsrRequest {
            tenant_id: ta.clone(),
            requested_ttl_secs: 1_800,
            public_key_fingerprint: spki_fp,
            csr_der_bytes: csr_der,
        };

        // OpenBao and VaultCompat qualification validation edges.
        let mounts =
            OpenBaoMountConfig::standard(1, PinnedCaTrustAnchor::IssuingCaCertSha256(ca_spki_fp))?;
        assert!(
            OpenBaoProvider::new(
                StubTransport::healthy_openbao(),
                OpenBaoQualification {
                    expected_openbao_version: String::new(),
                    expected_cluster_id: String::from("cluster-uuid-1"),
                    expected_cluster_name: String::from("bao-prod"),
                    expected_endpoint: test_pinned_endpoint()?,
                    mounts: mounts.clone(),
                },
            )
            .is_err()
        );
        assert!(
            OpenBaoProvider::new(
                StubTransport::healthy_openbao(),
                OpenBaoQualification {
                    expected_openbao_version: String::from("2.2.0"),
                    expected_cluster_id: String::new(),
                    expected_cluster_name: String::from("bao-prod"),
                    expected_endpoint: test_pinned_endpoint()?,
                    mounts: mounts.clone(),
                },
            )
            .is_err()
        );
        assert!(
            VaultCompatProvider::new(
                StubTransport::healthy_openbao(),
                VaultCompatQualification {
                    expected_vendor_version: String::new(),
                    expected_cluster_id: String::from("v-1"),
                    expected_cluster_name: String::from("vault"),
                    expected_endpoint: test_pinned_endpoint()?,
                    mounts: mounts.clone(),
                    secret_api_qualified: true,
                    pki_api_qualified: true,
                },
            )
            .is_err()
        );
        assert!(
            VaultCompatProvider::new(
                StubTransport::healthy_openbao(),
                VaultCompatQualification {
                    expected_vendor_version: String::from("1.17.2"),
                    expected_cluster_id: String::from("v-1"),
                    expected_cluster_name: String::from("vault"),
                    expected_endpoint: test_pinned_endpoint()?,
                    mounts: mounts.clone(),
                    secret_api_qualified: false,
                    pki_api_qualified: true,
                },
            )
            .is_err()
        );
        assert!(OfflineLocalProvider::new("", CustodyHealthState::Unsealed).is_err());

        // Offline NotFound path.
        let offline = OfflineLocalProvider::new("self-local", CustodyHealthState::Unsealed)?;
        let missing_offline_ref = SecretRef::new(
            SecretProviderKind::OfflineLocal,
            ta,
            SecretPurpose::DatabaseCredential,
            "db/app",
            None,
        )?;
        assert_eq!(
            offline
                .resolve_secret(
                    &caller,
                    &missing_offline_ref,
                    &FixedClock::new(TEST_ISSUED_AT + 100)
                )
                .err(),
            Some(SecretsError::NotFound)
        );

        // Malformed /v1/sys/health payloads fail closed.
        for bad_health in [
            JsonValue::String(String::from("not-an-object")),
            JsonValue::Object(BTreeMap::new()),
            JsonValue::Object(
                [(String::from("initialized"), JsonValue::Bool(true))]
                    .into_iter()
                    .collect(),
            ),
        ] {
            let mut tr = StubTransport::healthy_openbao();
            tr.get_json_responses
                .insert(String::from("/v1/sys/health"), Ok(bad_health));
            let prov = OpenBaoProvider::new(tr, standard_openbao_qualification(1)?)?;
            assert!(matches!(
                prov.health(),
                Err(SecretsError::TransportFailure(_))
            ));
        }

        // VaultCompat qualified PKI happy path + malformed PKI responses.
        let pki_path = "/v1/pki/sign/munio-workload-leaf";
        let mut vault_tr = StubTransport::healthy_openbao();
        vault_tr.set_native_health(true, false, false, "1.17.2", "vault-ext-2", "vault-prod");
        vault_tr.set_pki_sign_response(
            pki_path,
            &cert_pem,
            &ca_pem,
            "ff:00:11",
            i64::try_from(TEST_ISSUED_AT + 1_800)?,
        );
        let vault_full = VaultCompatProvider::new(
            vault_tr,
            VaultCompatQualification {
                expected_vendor_version: String::from("1.17.2"),
                expected_cluster_id: String::from("vault-ext-2"),
                expected_cluster_name: String::from("vault-prod"),
                expected_endpoint: test_pinned_endpoint()?,
                mounts: OpenBaoMountConfig::standard(
                    5,
                    PinnedCaTrustAnchor::IssuingCaCertSha256(ca_spki_fp),
                )?,
                secret_api_qualified: true,
                pki_api_qualified: true,
            },
        )?;
        assert_eq!(vault_full.health()?.state(), CustodyHealthState::Unsealed);
        let issued = vault_full.issue_leaf_certificate(
            &caller,
            &policy,
            &csr,
            &HmacSignatureVerifier,
            &FixedClock::new(TEST_ISSUED_AT),
        )?;
        assert_eq!(issued.metadata().serial_number(), "ff0011");
        assert_eq!(issued.metadata().trust_bundle_epoch(), 5);
        assert_eq!(issued.metadata().expires_at_secs(), TEST_ISSUED_AT + 1_800);

        // Malformed PKI responses (non-object, missing data, bad issuing_ca, negative expiration).
        let mut bad_ca_data = BTreeMap::new();
        bad_ca_data.insert(
            String::from("certificate"),
            JsonValue::String(cert_pem.clone()),
        );
        bad_ca_data.insert(
            String::from("issuing_ca"),
            JsonValue::String(String::from("not-pem")),
        );
        bad_ca_data.insert(
            String::from("serial_number"),
            JsonValue::String(String::from("ff:00:11")),
        );
        bad_ca_data.insert(
            String::from("expiration"),
            JsonValue::Int(i64::try_from(TEST_ISSUED_AT + 1_800)?),
        );

        let mut neg_exp_data = BTreeMap::new();
        neg_exp_data.insert(String::from("certificate"), JsonValue::String(cert_pem));
        neg_exp_data.insert(String::from("issuing_ca"), JsonValue::String(ca_pem));
        neg_exp_data.insert(
            String::from("serial_number"),
            JsonValue::String(String::from("ff:00:11")),
        );
        neg_exp_data.insert(String::from("expiration"), JsonValue::Int(-1));

        for bad_pki in [
            JsonValue::Int(1),
            JsonValue::Object(BTreeMap::new()),
            JsonValue::Object(
                [(String::from("data"), JsonValue::Object(BTreeMap::new()))]
                    .into_iter()
                    .collect(),
            ),
            JsonValue::Object(
                [(String::from("data"), JsonValue::Object(bad_ca_data))]
                    .into_iter()
                    .collect(),
            ),
            JsonValue::Object(
                [(String::from("data"), JsonValue::Object(neg_exp_data))]
                    .into_iter()
                    .collect(),
            ),
        ] {
            let mut tr = StubTransport::healthy_openbao();
            tr.post_json_responses
                .insert(String::from(pki_path), Ok(bad_pki));
            let prov = OpenBaoProvider::new(tr, standard_openbao_qualification(1)?)?;
            assert!(matches!(
                prov.issue_leaf_certificate(
                    &caller,
                    &policy,
                    &csr,
                    &HmacSignatureVerifier,
                    &FixedClock::new(TEST_ISSUED_AT),
                ),
                Err(SecretsError::TransportFailure(_))
            ));
        }
        Ok(())
    }

    #[test]
    fn pki_edge_and_negative_validation_paths() -> TestResult {
        let ta = tenant_a()?;
        assert_eq!(CertEku::ClientAuth.as_str(), "client-auth");
        assert_eq!(CertEku::ServerAuth.as_str(), "server-auth");

        let (ca_pem, ca_spki_fp) = test_issuing_ca()?;
        let ekus: BTreeSet<CertEku> = [CertEku::ClientAuth, CertEku::ServerAuth]
            .into_iter()
            .collect();
        let policy = PkiIssuancePolicy::new(
            "munio.example",
            [String::from("/ns/core/sa")].into_iter().collect(),
            ekus.clone(),
            PkiSignatureAlgorithm::default_allowed(),
            1_800,
        )?;
        // Single-EKU policies are rejected fail-closed; dual-EKU {ClientAuth, ServerAuth} is mandatory.
        assert!(
            PkiIssuancePolicy::new(
                "munio.example",
                [String::from("/ns/core/sa")].into_iter().collect(),
                [CertEku::ClientAuth].into_iter().collect(),
                PkiSignatureAlgorithm::default_allowed(),
                1_800,
            )
            .is_err()
        );
        assert!(
            PkiIssuancePolicy::new(
                "munio.example",
                [String::from("/ns/core/sa")].into_iter().collect(),
                [CertEku::ServerAuth].into_iter().collect(),
                PkiSignatureAlgorithm::default_allowed(),
                1_800,
            )
            .is_err()
        );

        let pk = [0x71u8; 32];
        let valid_exts = vec![
            der_key_usage_ext(0x80),
            der_san_ext(&["spiffe://munio.example/ns/core/sa/api"], None),
            der_eku_ext(&[CertEku::ClientAuth, CertEku::ServerAuth]),
        ];
        let (csr_der, spki_fp) = build_pkcs10_csr_der(&pk, &valid_exts, false)?;

        // CSR validation edges: nil tenant, empty DER, TTL > policy ceiling, single-EKU CSR.
        assert!(
            policy
                .validate_csr(
                    &PkiCsrRequest {
                        tenant_id: TenantId::nil(),
                        requested_ttl_secs: 600,
                        public_key_fingerprint: spki_fp,
                        csr_der_bytes: csr_der.clone(),
                    },
                    &HmacSignatureVerifier,
                )
                .is_err()
        );
        assert!(
            policy
                .validate_csr(
                    &PkiCsrRequest {
                        tenant_id: ta.clone(),
                        requested_ttl_secs: 600,
                        public_key_fingerprint: spki_fp,
                        csr_der_bytes: Vec::new(),
                    },
                    &HmacSignatureVerifier,
                )
                .is_err()
        );
        assert!(
            policy
                .validate_csr(
                    &PkiCsrRequest {
                        tenant_id: ta.clone(),
                        requested_ttl_secs: 3_600,
                        public_key_fingerprint: spki_fp,
                        csr_der_bytes: csr_der.clone(),
                    },
                    &HmacSignatureVerifier,
                )
                .is_err()
        );
        let single_eku_exts = vec![
            der_key_usage_ext(0x80),
            der_san_ext(&["spiffe://munio.example/ns/core/sa/api"], None),
            der_eku_ext(&[CertEku::ServerAuth]),
        ];
        let (bad_eku_csr_der, bad_eku_fp) = build_pkcs10_csr_der(&pk, &single_eku_exts, false)?;
        assert!(
            policy
                .validate_csr(
                    &PkiCsrRequest {
                        tenant_id: ta.clone(),
                        requested_ttl_secs: 600,
                        public_key_fingerprint: bad_eku_fp,
                        csr_der_bytes: bad_eku_csr_der,
                    },
                    &HmacSignatureVerifier,
                )
                .is_err()
        );

        let valid_csr_req = PkiCsrRequest {
            tenant_id: ta.clone(),
            requested_ttl_secs: 1_800,
            public_key_fingerprint: spki_fp,
            csr_der_bytes: csr_der,
        };
        let _validated_csr = policy.validate_csr(&valid_csr_req, &HmacSignatureVerifier)?;

        // Issued certificate mismatches: SPIFFE URI SAN mismatch, EKU mismatch, inverted validity,
        // not yet valid at issuance time.
        let wrong_spiffe_pem = build_x509_v3_cert_pem(
            &[0x01, 0x02],
            0x17,
            b"261201000000Z",
            0x17,
            b"261201003000Z",
            &pk,
            &[
                der_key_usage_ext(0x80),
                der_san_ext(&["spiffe://munio.example/ns/core/sa/other"], None),
                der_eku_ext(&[CertEku::ClientAuth, CertEku::ServerAuth]),
            ],
        );
        assert!(
            policy
                .verify_issued_leaf_certificate(
                    &valid_csr_req,
                    &wrong_spiffe_pem,
                    &ca_pem,
                    vec![ca_pem.clone()],
                    &PinnedCaTrustAnchor::IssuingCaCertSha256(ca_spki_fp),
                    "0102",
                    None,
                    1,
                    &HmacSignatureVerifier,
                    IssuanceTimingWindow::exact(TEST_ISSUED_AT),
                )
                .is_err()
        );

        let wrong_eku_pem = build_x509_v3_cert_pem(
            &[0x01, 0x03],
            0x17,
            b"261201000000Z",
            0x17,
            b"261201003000Z",
            &pk,
            &[
                der_key_usage_ext(0x80),
                der_san_ext(&["spiffe://munio.example/ns/core/sa/api"], None),
                der_eku_ext(&[CertEku::ClientAuth]),
            ],
        );
        assert!(
            policy
                .verify_issued_leaf_certificate(
                    &valid_csr_req,
                    &wrong_eku_pem,
                    &ca_pem,
                    vec![ca_pem.clone()],
                    &PinnedCaTrustAnchor::IssuingCaCertSha256(ca_spki_fp),
                    "0103",
                    None,
                    1,
                    &HmacSignatureVerifier,
                    IssuanceTimingWindow::exact(TEST_ISSUED_AT),
                )
                .is_err()
        );

        let inverted_window_pem = build_x509_v3_cert_pem(
            &[0x01, 0x04],
            0x17,
            b"261201003000Z",
            0x17,
            b"261201000000Z",
            &pk,
            &valid_exts,
        );
        assert!(
            policy
                .verify_issued_leaf_certificate(
                    &valid_csr_req,
                    &inverted_window_pem,
                    &ca_pem,
                    vec![ca_pem.clone()],
                    &PinnedCaTrustAnchor::IssuingCaCertSha256(ca_spki_fp),
                    "0104",
                    None,
                    1,
                    &HmacSignatureVerifier,
                    IssuanceTimingWindow::exact(TEST_ISSUED_AT),
                )
                .is_err()
        );

        let future_window_pem = build_x509_v3_cert_pem(
            &[0x01, 0x05],
            0x17,
            b"261201000500Z",
            0x17,
            b"261201003000Z",
            &pk,
            &valid_exts,
        );
        assert!(
            policy
                .verify_issued_leaf_certificate(
                    &valid_csr_req,
                    &future_window_pem,
                    &ca_pem,
                    vec![ca_pem.clone()],
                    &PinnedCaTrustAnchor::IssuingCaCertSha256(ca_spki_fp),
                    "0105",
                    None,
                    1,
                    &HmacSignatureVerifier,
                    IssuanceTimingWindow::exact(TEST_ISSUED_AT),
                )
                .is_err()
        );

        // IssuedLeafCertMetadata::new validation edges + ekus() accessor.
        assert!(
            IssuedLeafCertMetadata::new(
                "",
                ta.clone(),
                "spiffe://munio.example/ns/core/sa/api",
                ekus.clone(),
                1,
                TEST_ISSUED_AT,
                600,
            )
            .is_err()
        );
        assert!(
            IssuedLeafCertMetadata::new(
                "0106",
                TenantId::nil(),
                "spiffe://munio.example/ns/core/sa/api",
                ekus.clone(),
                1,
                TEST_ISSUED_AT,
                600,
            )
            .is_err()
        );
        assert!(
            IssuedLeafCertMetadata::new(
                "0106",
                ta.clone(),
                "spiffe://munio.example/ns/core/sa/api",
                BTreeSet::new(),
                1,
                TEST_ISSUED_AT,
                600,
            )
            .is_err()
        );
        assert!(
            IssuedLeafCertMetadata::new(
                "0106",
                ta.clone(),
                "spiffe://munio.example/ns/core/sa/api",
                ekus.clone(),
                0,
                TEST_ISSUED_AT,
                600,
            )
            .is_err()
        );
        assert!(
            IssuedLeafCertMetadata::new(
                "0106",
                ta.clone(),
                "spiffe://munio.example/ns/core/sa/api",
                ekus.clone(),
                1,
                TEST_ISSUED_AT,
                0,
            )
            .is_err()
        );
        assert!(
            IssuedLeafCertMetadata::new(
                "0106",
                ta.clone(),
                "spiffe://munio.example/ns/core/sa/api",
                ekus.clone(),
                1,
                TEST_ISSUED_AT,
                MAX_LEAF_TTL_SECS + 1,
            )
            .is_err()
        );
        let ok_leaf = IssuedLeafCertMetadata::new(
            "0106",
            ta,
            "spiffe://munio.example/ns/core/sa/api",
            ekus.clone(),
            2,
            TEST_ISSUED_AT,
            600,
        )?;
        assert_eq!(ok_leaf.ekus(), &ekus);

        Ok(())
    }

    #[test]
    fn auth_cidr_oidc_secret_id_and_lease_exact_boundaries() -> TestResult {
        let ta = tenant_a()?;
        let issuer_role = principal("role/issuer")?;
        let consumer_role = principal("role/consumer")?;

        // Wildcard /0, overly broad /1, /15, /47 under default breadth floor, and leading-zero '08'
        // rejected; exact default floor (/16 IPv4, /48 IPv6) and explicit override floor (/8, /32) accepted.
        for broad in [
            "0.0.0.0/0",
            "::/0",
            "0.0.0.0/1",
            "::/1",
            "10.0.0.0/15",
            "2001:db8:0::/47",
            "::ffff:10.0.0.0/112",
            "::ffff:0:0/96",
            "0:0:0:0:0:ffff:0:0/96",
            "10.0.0.0/08",
        ] {
            assert!(
                AppRoleBootstrap::new(
                    ta.clone(),
                    issuer_role.clone(),
                    consumer_role.clone(),
                    MAX_SECRET_ID_TTL_SECS,
                    MAX_SECRET_ID_USES,
                    MAX_WORKLOAD_TOKEN_TTL_SECS,
                    BTreeSet::from([String::from(broad)]),
                )
                .is_err()
            );
        }
        let bootstrap = AppRoleBootstrap::new(
            ta.clone(),
            issuer_role.clone(),
            consumer_role.clone(),
            MAX_SECRET_ID_TTL_SECS,
            MAX_SECRET_ID_USES,
            MAX_WORKLOAD_TOKEN_TTL_SECS,
            BTreeSet::from([
                String::from("10.20.0.0/16"),
                String::from("2001:db8:abcd::/48"),
            ]),
        )?;
        assert!(bootstrap.allowed_cidrs().contains("10.20.0.0/16"));
        assert!(bootstrap.allowed_cidrs().contains("2001:db8:abcd::/48"));
        assert_eq!(
            bootstrap.cidr_breadth(),
            AppRoleCidrBreadthPolicy::standard()
        );
        assert_eq!(bootstrap.cidr_breadth().min_ipv4_prefix(), 16);
        assert_eq!(bootstrap.cidr_breadth().min_ipv6_prefix(), 48);
        // IPv4-mapped IPv6 source IPs normalize to IPv4 and match IPv4 CIDR rules.
        let mapped_allowed = peer_ip(IpAddr::V6(Ipv4Addr::new(10, 20, 4, 9).to_ipv6_mapped()))?;
        let mapped_denied = peer_ip(IpAddr::V6(Ipv4Addr::new(10, 21, 4, 9).to_ipv6_mapped()))?;
        assert!(bootstrap.enforce_source_ip(mapped_allowed).is_ok());
        assert!(bootstrap.enforce_source_ip(mapped_denied).is_err());

        // Hard floor overrides: /7 and /31 rejected, /8 and /32 accepted.
        assert!(AppRoleCidrBreadthPolicy::new(7, 48).is_err());
        assert!(AppRoleCidrBreadthPolicy::new(33, 48).is_err());
        assert!(AppRoleCidrBreadthPolicy::new(16, 31).is_err());
        assert!(AppRoleCidrBreadthPolicy::new(16, 129).is_err());
        let wide_floor = AppRoleCidrBreadthPolicy::new(8, 32)?;
        let wide_bootstrap = AppRoleBootstrap::new_with_cidr_breadth(
            ta.clone(),
            issuer_role.clone(),
            consumer_role.clone(),
            MAX_SECRET_ID_TTL_SECS,
            MAX_SECRET_ID_USES,
            MAX_WORKLOAD_TOKEN_TTL_SECS,
            BTreeSet::from([String::from("10.0.0.0/8"), String::from("2001:db8::/32")]),
            wide_floor,
        )?;
        assert_eq!(wide_bootstrap.cidr_breadth(), wide_floor);
        assert!(
            AppRoleBootstrap::new_with_cidr_breadth(
                ta.clone(),
                issuer_role,
                consumer_role.clone(),
                60,
                1,
                300,
                BTreeSet::from([String::from("10.0.0.0/7")]),
                wide_floor,
            )
            .is_err()
        );

        // SecretID length boundary: 256 accepted, 257 rejected.
        let s256 = SecretMaterial::new(vec![b'a'; 256])?;
        AppRoleBootstrap::validate_bootstrap_secret_id(&s256)?;
        let s257 = SecretMaterial::new(vec![b'a'; 257])?;
        assert!(AppRoleBootstrap::validate_bootstrap_secret_id(&s257).is_err());

        // OIDC issuer exact length 2048 accepted, 2049 rejected.
        let prefix = "https://oidc-1.example/";
        let exact_2048 = format!("{prefix}{}", "a".repeat(2048 - prefix.len()));
        assert_eq!(exact_2048.len(), 2048);
        WorkloadAuthMethod::OidcWorkloadIdentity {
            issuer: exact_2048,
            subject: "a".repeat(512),
        }
        .validate()?;
        assert!(
            WorkloadAuthMethod::OidcWorkloadIdentity {
                issuer: format!("{prefix}{}", "a".repeat(2049 - prefix.len())),
                subject: String::from("sub"),
            }
            .validate()
            .is_err()
        );
        assert!(
            WorkloadAuthMethod::OidcWorkloadIdentity {
                issuer: String::from("https://oidc-1.example"),
                subject: "a".repeat(513),
            }
            .validate()
            .is_err()
        );

        // Control, whitespace, bidi, empty rest, query, fragment, userinfo rejections.
        let Some(rlo) = char::from_u32(0x202E) else {
            return Err("invalid scalar".into());
        };
        for bad_issuer in [
            String::from("https://oidc.example/\x01"),
            String::from("https://oidc.example/ path"),
            format!("https://oidc.example/{rlo}"),
            String::from("https://"),
            String::from("https://oidc.example?k=v"),
            String::from("https://oidc.example#frag"),
            String::from("https://user@oidc.example"),
            String::from("https://.example"),
            String::from("https://example."),
            String::from("https://a..b.example"),
            String::from("https://-a.example"),
            String::from("https://a-.example"),
            format!("https://{}.example", "a".repeat(64)),
            format!(
                "https://{}.{}.{}.{}",
                "a".repeat(63),
                "b".repeat(63),
                "c".repeat(63),
                "d".repeat(62)
            ),
        ] {
            assert!(
                WorkloadAuthMethod::OidcWorkloadIdentity {
                    issuer: bad_issuer,
                    subject: String::from("sub"),
                }
                .validate()
                .is_err()
            );
        }

        // Exact 253-byte hostname with exact 63-byte labels and interior hyphen accepted.
        let host_253 = format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61)
        );
        assert_eq!(host_253.len(), 253);
        WorkloadAuthMethod::OidcWorkloadIdentity {
            issuer: format!("https://{host_253}"),
            subject: String::from("sub"),
        }
        .validate()?;

        // Lease boundaries: ttl == MAX_WORKLOAD_TOKEN_TTL_SECS, max_total_lifetime == ttl,
        // and renew at exact MAX_WORKLOAD_TOKEN_TTL_SECS vs +1.
        let lease_exact = IssuedLease::issue_with_max_lifetime(
            oidc_auth(ta.clone(), consumer_role.clone(), TEST_ISSUED_AT)?,
            "lease-exact",
            MAX_WORKLOAD_TOKEN_TTL_SECS,
            MAX_WORKLOAD_TOKEN_TTL_SECS,
        )?;
        assert_eq!(
            lease_exact.expires_at_secs(),
            TEST_ISSUED_AT + MAX_WORKLOAD_TOKEN_TTL_SECS
        );

        let renew_clock = AtomicClock::new(TEST_ISSUED_AT);
        let renew_store = InMemoryWrapStore::new(&renew_clock);
        let mut renew_verifier = CryptographicWorkloadVerifier::new(
            &HmacSignatureVerifier,
            &renew_store,
            Arc::new(renew_clock.clone()),
        );
        let mut renewable = IssuedLease::issue_with_max_lifetime(
            oidc_auth_on_verifier(
                &mut renew_verifier,
                &renew_clock,
                ta.clone(),
                consumer_role.clone(),
                TEST_ISSUED_AT,
            )?,
            "lease-renew-max",
            1_800,
            MAX_LEASE_TOTAL_LIFETIME_SECS,
        )?;
        assert!(
            renewable
                .renew(
                    oidc_auth_on_verifier(
                        &mut renew_verifier,
                        &renew_clock,
                        ta.clone(),
                        consumer_role.clone(),
                        TEST_ISSUED_AT + 1_200,
                    )?,
                    MAX_WORKLOAD_TOKEN_TTL_SECS + 1,
                )
                .is_err()
        );
        renewable.renew(
            oidc_auth_on_verifier(
                &mut renew_verifier,
                &renew_clock,
                ta,
                consumer_role,
                TEST_ISSUED_AT + 1_200,
            )?,
            MAX_WORKLOAD_TOKEN_TTL_SECS,
        )?;
        assert_eq!(renewable.reauth_generation(), 2);

        Ok(())
    }

    #[test]
    fn csr_bitstring_cert_trailing_bytes_pki_provider_and_jwt_boundaries() -> TestResult {
        let ta = tenant_a()?;
        let pk = [0x42u8; 32];
        let uri = "spiffe://munio.example/ns/core/sa/api";
        let exts = vec![
            der_san_ext(&[uri], None),
            der_eku_ext(&[CertEku::ClientAuth, CertEku::ServerAuth]),
            der_basic_constraints_ext(false, None),
            der_key_usage_ext(0x80),
        ];

        // CSR with non-zero unused bits in signature BIT STRING or empty signature rejected.
        let spki = der_spki(&pk);
        let exts_seq = der_seq(&exts);
        let ext_req_attr = der_seq(&[der_oid(OID_EXTENSION_REQUEST), der_set(&[exts_seq])]);
        let attrs = der_tlv(0xA0, &ext_req_attr);
        let cri = der_seq(&[der_int(&[0x00]), der_seq(&[]), spki.clone(), attrs.clone()]);
        let bad_sig_unused = der_seq(&[
            cri.clone(),
            der_alg_ed25519(),
            der_bit_string(1, &[0x80, 0x80]),
        ]);
        assert!(parse_pkcs10_csr(&bad_sig_unused).is_err());
        let bad_sig_empty = der_seq(&[cri, der_alg_ed25519(), der_bit_string(0, &[])]);
        assert!(parse_pkcs10_csr(&bad_sig_empty).is_err());

        // CSR with non-zero unused bits in SPKI BIT STRING or empty SPKI key rejected.
        let bad_spki_unused = der_seq(&[der_alg_ed25519(), der_bit_string(1, &[0x80])]);
        let bad_cri_1 = der_seq(&[
            der_int(&[0x00]),
            der_seq(&[]),
            bad_spki_unused,
            attrs.clone(),
        ]);
        let bad_csr_1 = der_seq(&[bad_cri_1, der_alg_ed25519(), der_bit_string(0, &[0x11; 64])]);
        assert!(parse_pkcs10_csr(&bad_csr_1).is_err());

        let bad_spki_empty = der_seq(&[der_alg_ed25519(), der_bit_string(0, &[])]);
        let bad_cri_2 = der_seq(&[der_int(&[0x00]), der_seq(&[]), bad_spki_empty, attrs]);
        let bad_csr_2 = der_seq(&[bad_cri_2, der_alg_ed25519(), der_bit_string(0, &[0x11; 64])]);
        assert!(parse_pkcs10_csr(&bad_csr_2).is_err());

        // SPIFFE trust-domain and path exact boundaries.
        let td_255 = "a".repeat(255);
        assert!(ParsedSpiffeId::parse(&format!("spiffe://{td_255}/ns/a")).is_ok());
        let td_256 = "a".repeat(256);
        assert!(ParsedSpiffeId::parse(&format!("spiffe://{td_256}/ns/a")).is_err());
        for bad_td in [
            "spiffe://.example/ns/a",
            "spiffe://example./ns/a",
            "spiffe://-example/ns/a",
            "spiffe://example-/ns/a",
            "spiffe://a..b/ns/a",
            "spiffe://munio.example/",
        ] {
            assert!(ParsedSpiffeId::parse(bad_td).is_err());
        }
        // SPIFFE full URI length exact boundary: 2048 accepted, 2049 rejected.
        let spiffe_prefix = "spiffe://munio.example/";
        let uri_2048 = format!("{spiffe_prefix}{}", "a".repeat(2048 - spiffe_prefix.len()));
        assert_eq!(uri_2048.len(), 2048);
        assert!(ParsedSpiffeId::parse(&uri_2048).is_ok());
        let uri_2049 = format!("{spiffe_prefix}{}", "a".repeat(2049 - spiffe_prefix.len()));
        assert_eq!(uri_2049.len(), 2049);
        assert!(ParsedSpiffeId::parse(&uri_2049).is_err());

        // Cross-policy verify_issued_leaf_certificate: dual-EKU policy enforcement & exact max_leaf_ttl_secs.
        let (ca_pem, ca_spki_fp) = test_issuing_ca()?;
        let broad_policy = PkiIssuancePolicy::new(
            "munio.example",
            BTreeSet::from([String::from("/ns/core")]),
            BTreeSet::from([CertEku::ClientAuth, CertEku::ServerAuth]),
            PkiSignatureAlgorithm::default_allowed(),
            3_600,
        )?;
        assert!(
            PkiIssuancePolicy::new(
                "munio.example",
                BTreeSet::from([String::from("/ns/core")]),
                BTreeSet::from([CertEku::ClientAuth]),
                PkiSignatureAlgorithm::default_allowed(),
                3_600,
            )
            .is_err()
        );
        let shorter_ttl_policy = PkiIssuancePolicy::new(
            "munio.example",
            BTreeSet::from([String::from("/ns/core")]),
            BTreeSet::from([CertEku::ClientAuth, CertEku::ServerAuth]),
            PkiSignatureAlgorithm::default_allowed(),
            1_800,
        )?;

        let (csr_der, spki_fp) = build_pkcs10_csr_der(&pk, &exts, false)?;
        let req = PkiCsrRequest {
            tenant_id: ta.clone(),
            requested_ttl_secs: 3_600,
            public_key_fingerprint: spki_fp,
            csr_der_bytes: csr_der,
        };
        let _validated = broad_policy.validate_csr(&req, &HmacSignatureVerifier)?;
        // Cert validity: 2026-12-01T00:00:00Z .. 2026-12-01T01:00:00Z (exact 3600s == max_leaf_ttl_secs).
        let cert_pem = build_x509_v3_cert_pem(
            &[0x09, 0x0A],
            0x17,
            b"261201000000Z",
            0x17,
            b"261201010000Z",
            &pk,
            &exts,
        );
        // Accepted at exact max_leaf_ttl_secs == requested_ttl_secs.
        let issued = broad_policy.verify_issued_leaf_certificate(
            &req,
            &cert_pem,
            &ca_pem,
            vec![ca_pem.clone()],
            &PinnedCaTrustAnchor::IssuingCaCertSha256(ca_spki_fp),
            "09:0a",
            Some(TEST_ISSUED_AT + 3_600),
            1,
            &HmacSignatureVerifier,
            IssuanceTimingWindow::exact(TEST_ISSUED_AT),
        )?;
        assert_eq!(issued.metadata().expires_at_secs(), TEST_ISSUED_AT + 3_600);
        // Rejected when lifetime (3600) exceeds policy max_leaf_ttl_secs (1800) even though <= requested (3600).
        assert!(
            shorter_ttl_policy
                .verify_issued_leaf_certificate(
                    &req,
                    &cert_pem,
                    &ca_pem,
                    vec![ca_pem.clone()],
                    &PinnedCaTrustAnchor::IssuingCaCertSha256(ca_spki_fp),
                    "09:0a",
                    Some(TEST_ISSUED_AT + 3_600),
                    1,
                    &HmacSignatureVerifier,
                    IssuanceTimingWindow::exact(TEST_ISSUED_AT),
                )
                .is_err()
        );

        // SessionRevalidationState::revalidate exact leaf_issued_at_secs boundary.
        let session = SessionRevalidationState {
            session_tenant_id: ta.clone(),
            active_rls_tenant_id: ta,
            session_trust_bundle_epoch: 1,
            current_trust_bundle_epoch: 1,
            leaf_revoked: false,
            session_started_at_secs: TEST_ISSUED_AT,
            session_max_lifetime_secs: MAX_SESSION_LIFETIME_SECS,
            leaf_issued_at_secs: TEST_ISSUED_AT + 100,
            leaf_expires_at_secs: TEST_ISSUED_AT + 1_000,
        };
        assert!(session.revalidate(TEST_ISSUED_AT + 99).is_err());
        session.revalidate(TEST_ISSUED_AT + 100)?;

        // OpenBaoMountConfig segment length exact 64 vs 65 vs empty.
        let seg_64 = "a".repeat(64);
        let mounts_64 = OpenBaoMountConfig::new(
            seg_64,
            "pki",
            "role",
            1,
            PinnedCaTrustAnchor::IssuingCaCertSha256(ca_spki_fp),
        )?;
        assert!(
            OpenBaoMountConfig::new(
                "a".repeat(65),
                "pki",
                "role",
                1,
                PinnedCaTrustAnchor::IssuingCaCertSha256(ca_spki_fp)
            )
            .is_err()
        );
        assert!(
            OpenBaoMountConfig::new(
                "",
                "pki",
                "role",
                1,
                PinnedCaTrustAnchor::IssuingCaCertSha256(ca_spki_fp)
            )
            .is_err()
        );

        // VaultCompatQualification empty cluster_name rejected.
        assert!(
            VaultCompatQualification {
                expected_vendor_version: String::from("1.19.0"),
                expected_cluster_id: String::from("cid-1"),
                expected_cluster_name: String::new(),
                expected_endpoint: test_pinned_endpoint()?,
                mounts: mounts_64,
                secret_api_qualified: true,
                pki_api_qualified: false,
            }
            .validate()
            .is_err()
        );

        // OfflineLocalProvider::health affected_capabilities empty when Unsealed, non-empty when Degraded.
        let mut offline =
            OfflineLocalProvider::new("offline-cluster-1", CustodyHealthState::Unsealed)?;
        let healthy_report = offline.health()?;
        assert!(healthy_report.affected_capabilities().is_empty());
        offline.set_health_state(CustodyHealthState::Degraded);
        let degraded_report = offline.health()?;
        assert!(!degraded_report.affected_capabilities().is_empty());

        // Compact JWT delimiter and segment-length boundaries (assembled dynamically so synthetic
        // test fixtures never appear as raw bearer-token literals in source).
        let jwt_hdr = "eyJhbGciOiJFZERTQSJ9";
        let jwt_pay = "eyJzdWIiOiJ3MSJ9";
        let jwt_sig = "0123456789abcdef";
        let synthetic_jws = format!("{jwt_hdr}.{jwt_pay}.{jwt_sig}");
        assert!(reject_secret_in_surface(&format!("{{\"token\":\"{synthetic_jws}\"}}")).is_err());
        assert!(reject_secret_in_surface(&format!("{} {synthetic_jws}", "bearer")).is_err());
        // Short payload (< 10) or short signature (< 16) must NOT false-positive.
        reject_secret_in_surface(&format!("{jwt_hdr}.short.{jwt_sig}"))?;
        reject_secret_in_surface(&format!("{jwt_hdr}.{jwt_pay}.short"))?;

        Ok(())
    }

    #[test]
    fn pki_ca_pinning_signature_der_strictness_json_and_custody_domain_separation() -> TestResult {
        let ta = tenant_a()?;
        let tb = tenant_b()?;
        let pk = [0x88u8; 32];
        let uri = "spiffe://munio.example/ns/core/sa/api";
        let exts = vec![
            der_san_ext(&[uri], None),
            der_eku_ext(&[CertEku::ClientAuth, CertEku::ServerAuth]),
            der_basic_constraints_ext(false, None),
            der_key_usage_ext(0x80),
        ];
        let (ca_pem, ca_spki_fp) = test_issuing_ca()?;
        let policy = PkiIssuancePolicy::new(
            "munio.example",
            BTreeSet::from([String::from("/ns/core/sa")]),
            BTreeSet::from([CertEku::ClientAuth, CertEku::ServerAuth]),
            PkiSignatureAlgorithm::default_allowed(),
            3_600,
        )?;
        let (csr_der, spki_fp) = build_pkcs10_csr_der(&pk, &exts, false)?;
        let req = PkiCsrRequest {
            tenant_id: ta.clone(),
            requested_ttl_secs: 1_800,
            public_key_fingerprint: spki_fp,
            csr_der_bytes: csr_der,
        };
        let _validated = policy.validate_csr(&req, &HmacSignatureVerifier)?;
        let good_leaf = build_x509_v3_cert_pem(
            &[0x2A, 0x2B],
            0x17,
            b"261201000000Z",
            0x17,
            b"261201003000Z",
            &pk,
            &exts,
        );

        // 1. All-zero pinned CA digest, wrong pinned CA digest, empty ca_chain, and malformed ca_chain rejected.
        assert!(
            policy
                .verify_issued_leaf_certificate(
                    &req,
                    &good_leaf,
                    &ca_pem,
                    vec![ca_pem.clone()],
                    &PinnedCaTrustAnchor::IssuingCaCertSha256(Sha256Digest::from_bytes([0u8; 32])),
                    "2a:2b",
                    Some(TEST_ISSUED_AT + 1_800),
                    1,
                    &HmacSignatureVerifier,
                    IssuanceTimingWindow::exact(TEST_ISSUED_AT),
                )
                .is_err()
        );
        assert!(
            policy
                .verify_issued_leaf_certificate(
                    &req,
                    &good_leaf,
                    &ca_pem,
                    vec![ca_pem.clone()],
                    &PinnedCaTrustAnchor::IssuingCaCertSha256(Sha256Digest::from_bytes([0xEE; 32])),
                    "2a:2b",
                    Some(TEST_ISSUED_AT + 1_800),
                    1,
                    &HmacSignatureVerifier,
                    IssuanceTimingWindow::exact(TEST_ISSUED_AT),
                )
                .is_err()
        );
        assert!(
            policy
                .verify_issued_leaf_certificate(
                    &req,
                    &good_leaf,
                    &ca_pem,
                    Vec::new(),
                    &PinnedCaTrustAnchor::IssuingCaCertSha256(ca_spki_fp),
                    "2a:2b",
                    Some(TEST_ISSUED_AT + 1_800),
                    1,
                    &HmacSignatureVerifier,
                    IssuanceTimingWindow::exact(TEST_ISSUED_AT),
                )
                .is_err()
        );
        assert!(
            policy
                .verify_issued_leaf_certificate(
                    &req,
                    &good_leaf,
                    &ca_pem,
                    vec![String::from("not-a-pem")],
                    &PinnedCaTrustAnchor::IssuingCaCertSha256(ca_spki_fp),
                    "2a:2b",
                    Some(TEST_ISSUED_AT + 1_800),
                    1,
                    &HmacSignatureVerifier,
                    IssuanceTimingWindow::exact(TEST_ISSUED_AT),
                )
                .is_err()
        );

        // 2. Forged leaf signature, wrong issuer DN, leaf reusing CA key, and leaf exceeding CA validity rejected.
        let forged_leaf = build_x509_v3_cert_pem_custom(
            &[0x2A, 0x2B],
            0x17,
            b"261201000000Z",
            0x17,
            b"261201003000Z",
            TEST_ISSUER_CN,
            PkiSignatureAlgorithm::Ed25519,
            PkiSignatureAlgorithm::Ed25519,
            &pk,
            &TEST_CA_PK,
            &exts,
            true,
        );
        assert!(
            policy
                .verify_issued_leaf_certificate(
                    &req,
                    &forged_leaf,
                    &ca_pem,
                    vec![ca_pem.clone()],
                    &PinnedCaTrustAnchor::IssuingCaCertSha256(ca_spki_fp),
                    "2a:2b",
                    Some(TEST_ISSUED_AT + 1_800),
                    1,
                    &HmacSignatureVerifier,
                    IssuanceTimingWindow::exact(TEST_ISSUED_AT),
                )
                .is_err()
        );
        let wrong_issuer_leaf = build_x509_v3_cert_pem_custom(
            &[0x2A, 0x2B],
            0x17,
            b"261201000000Z",
            0x17,
            b"261201003000Z",
            "Rogue Issuing CA",
            PkiSignatureAlgorithm::Ed25519,
            PkiSignatureAlgorithm::Ed25519,
            &pk,
            &TEST_CA_PK,
            &exts,
            false,
        );
        assert!(
            policy
                .verify_issued_leaf_certificate(
                    &req,
                    &wrong_issuer_leaf,
                    &ca_pem,
                    vec![ca_pem.clone()],
                    &PinnedCaTrustAnchor::IssuingCaCertSha256(ca_spki_fp),
                    "2a:2b",
                    Some(TEST_ISSUED_AT + 1_800),
                    1,
                    &HmacSignatureVerifier,
                    IssuanceTimingWindow::exact(TEST_ISSUED_AT),
                )
                .is_err()
        );

        // Leaf reusing issuing CA key rejected.
        let (ca_key_csr_der, ca_key_spki_fp) = build_pkcs10_csr_der(&TEST_CA_PK, &exts, false)?;
        let ca_key_req = PkiCsrRequest {
            tenant_id: ta.clone(),
            requested_ttl_secs: 1_800,
            public_key_fingerprint: ca_key_spki_fp,
            csr_der_bytes: ca_key_csr_der,
        };
        let _ca_key_validated = policy.validate_csr(&ca_key_req, &HmacSignatureVerifier)?;
        let ca_key_leaf = build_x509_v3_cert_pem(
            &[0x2A, 0x2C],
            0x17,
            b"261201000000Z",
            0x17,
            b"261201003000Z",
            &TEST_CA_PK,
            &exts,
        );
        assert!(
            policy
                .verify_issued_leaf_certificate(
                    &ca_key_req,
                    &ca_key_leaf,
                    &ca_pem,
                    vec![ca_pem.clone()],
                    &PinnedCaTrustAnchor::IssuingCaCertSha256(ca_spki_fp),
                    "2a:2c",
                    Some(TEST_ISSUED_AT + 1_800),
                    1,
                    &HmacSignatureVerifier,
                    IssuanceTimingWindow::exact(TEST_ISSUED_AT),
                )
                .is_err()
        );

        // Issuing CA without cA:TRUE, without keyCertSign, expired, or narrower than leaf rejected.
        let (non_ca_pem, non_ca_fp) = build_x509_v3_ca_cert_pem(
            PkiSignatureAlgorithm::Ed25519,
            &TEST_CA_PK,
            TEST_ISSUER_CN,
            0x17,
            b"261101000000Z",
            0x17,
            b"271201000000Z",
            &[
                der_basic_constraints_ext(false, None),
                der_key_usage_ext(0x04),
            ],
        )?;
        assert!(parse_x509_v3_ca_cert(&decode_pem(&non_ca_pem, "CERTIFICATE")?).is_err());
        assert!(
            policy
                .verify_issued_leaf_certificate(
                    &req,
                    &good_leaf,
                    &non_ca_pem,
                    vec![non_ca_pem.clone()],
                    &PinnedCaTrustAnchor::IssuingCaCertSha256(non_ca_fp),
                    "2a:2b",
                    Some(TEST_ISSUED_AT + 1_800),
                    1,
                    &HmacSignatureVerifier,
                    IssuanceTimingWindow::exact(TEST_ISSUED_AT),
                )
                .is_err()
        );
        let (no_kcs_ca_pem, _) = build_x509_v3_ca_cert_pem(
            PkiSignatureAlgorithm::Ed25519,
            &TEST_CA_PK,
            TEST_ISSUER_CN,
            0x17,
            b"261101000000Z",
            0x17,
            b"271201000000Z",
            &[
                der_basic_constraints_ext(true, Some(0)),
                der_key_usage_ext(0x80),
            ],
        )?;
        assert!(parse_x509_v3_ca_cert(&decode_pem(&no_kcs_ca_pem, "CERTIFICATE")?).is_err());
        let (expired_ca_pem, expired_ca_fp) = build_x509_v3_ca_cert_pem(
            PkiSignatureAlgorithm::Ed25519,
            &TEST_CA_PK,
            TEST_ISSUER_CN,
            0x17,
            b"251101000000Z",
            0x17,
            b"261101000000Z",
            &[
                der_basic_constraints_ext(true, Some(0)),
                der_key_usage_ext(0x04),
            ],
        )?;
        assert!(
            policy
                .verify_issued_leaf_certificate(
                    &req,
                    &good_leaf,
                    &expired_ca_pem,
                    vec![expired_ca_pem.clone()],
                    &PinnedCaTrustAnchor::IssuingCaCertSha256(expired_ca_fp),
                    "2a:2b",
                    Some(TEST_ISSUED_AT + 1_800),
                    1,
                    &HmacSignatureVerifier,
                    IssuanceTimingWindow::exact(TEST_ISSUED_AT),
                )
                .is_err()
        );
        let (short_ca_pem, short_ca_fp) = build_x509_v3_ca_cert_pem(
            PkiSignatureAlgorithm::Ed25519,
            &TEST_CA_PK,
            TEST_ISSUER_CN,
            0x17,
            b"261101000000Z",
            0x17,
            b"261201001500Z", // expires 15m after issuance, before leaf's 30m
            &[
                der_basic_constraints_ext(true, Some(0)),
                der_key_usage_ext(0x04),
            ],
        )?;
        assert!(
            policy
                .verify_issued_leaf_certificate(
                    &req,
                    &good_leaf,
                    &short_ca_pem,
                    vec![short_ca_pem.clone()],
                    &PinnedCaTrustAnchor::IssuingCaCertSha256(short_ca_fp),
                    "2a:2b",
                    Some(TEST_ISSUED_AT + 1_800),
                    1,
                    &HmacSignatureVerifier,
                    IssuanceTimingWindow::exact(TEST_ISSUED_AT),
                )
                .is_err()
        );

        // 3. Signature algorithm allowlist: ML-DSA-65/87 accepted when allowed, rejected when excluded.
        assert_eq!(PkiSignatureAlgorithm::Ed25519.as_str(), "ed25519");
        assert_eq!(PkiSignatureAlgorithm::MlDsa65.as_str(), "ml-dsa-65");
        assert_eq!(PkiSignatureAlgorithm::MlDsa87.as_str(), "ml-dsa-87");
        assert_eq!(PkiSignatureAlgorithm::Ed25519.oid_der(), OID_ED25519);
        assert_eq!(PkiSignatureAlgorithm::MlDsa65.oid_der(), OID_ML_DSA_65);
        assert_eq!(PkiSignatureAlgorithm::MlDsa87.oid_der(), OID_ML_DSA_87);
        let mldsa65_pk = vec![0x42u8; PkiSignatureAlgorithm::MlDsa65.public_key_len()];
        let (mldsa_csr_der, mldsa_fp) = build_pkcs10_csr_der_with_alg(
            PkiSignatureAlgorithm::MlDsa65,
            &mldsa65_pk,
            &exts,
            false,
        )?;
        let mldsa_req = PkiCsrRequest {
            tenant_id: ta.clone(),
            requested_ttl_secs: 1_800,
            public_key_fingerprint: mldsa_fp,
            csr_der_bytes: mldsa_csr_der,
        };
        assert!(
            policy
                .validate_csr(&mldsa_req, &HmacSignatureVerifier)
                .is_ok()
        );
        let ed_only_policy = PkiIssuancePolicy::new(
            "munio.example",
            BTreeSet::from([String::from("/ns/core/sa")]),
            BTreeSet::from([CertEku::ClientAuth, CertEku::ServerAuth]),
            BTreeSet::from([PkiSignatureAlgorithm::Ed25519]),
            3_600,
        )?;
        assert!(
            ed_only_policy
                .validate_csr(&mldsa_req, &HmacSignatureVerifier)
                .is_err()
        );

        // 4. DER strictness: tbs.signature != outer signatureAlgorithm, explicit DEFAULT FALSE,
        //    algorithm parameters present, and GeneralizedTime < 2050 rejected.
        let version = der_tlv(0xA0, &der_int(&[0x02]));
        let tbs_mismatch = der_seq(&[
            version.clone(),
            der_int(&[0x33]),
            der_alg(OID_ED25519),
            der_dn(TEST_ISSUER_CN),
            der_seq(&[
                der_tlv(0x17, b"261201000000Z"),
                der_tlv(0x17, b"261201003000Z"),
            ]),
            der_seq(&[]),
            der_spki(&pk),
            der_tlv(0xA3, &der_seq(&exts)),
        ]);
        let mismatched_cert = der_seq(&[
            tbs_mismatch,
            der_alg(OID_ML_DSA_65),
            der_bit_string(0, &[0x11; 64]),
        ]);
        assert!(parse_x509_v3_cert(&mismatched_cert).is_err());

        // Explicit DER DEFAULT FALSE on extension critical and BasicConstraints cA rejected.
        let explicit_false_crit_ext = der_seq(&[
            der_oid(OID_EXT_KEY_USAGE),
            der_bool(false),
            der_octet_string(&der_seq(&[der_oid(OID_EKU_CLIENT_AUTH)])),
        ]);
        let bad_crit_exts = vec![der_san_ext(&[uri], None), explicit_false_crit_ext];
        let (bad_crit_csr, _) = build_pkcs10_csr_der(&pk, &bad_crit_exts, false)?;
        assert!(parse_pkcs10_csr(&bad_crit_csr).is_err());

        let explicit_false_bc = der_ext(OID_BASIC_CONSTRAINTS, true, &der_seq(&[der_bool(false)]));
        let bad_bc_exts = vec![
            explicit_false_bc,
            der_san_ext(&[uri], None),
            der_eku_ext(&[CertEku::ClientAuth]),
        ];
        let (bad_bc_csr, _) = build_pkcs10_csr_der(&pk, &bad_bc_exts, false)?;
        assert!(parse_pkcs10_csr(&bad_bc_csr).is_err());

        // AlgorithmIdentifier with unexpected NULL parameter rejected.
        let alg_with_null = der_seq(&[der_oid(OID_ED25519), der_tlv(0x05, &[])]);
        let bad_param_csr = der_seq(&[
            der_seq(&[
                der_int(&[0x00]),
                der_seq(&[]),
                der_spki(&pk),
                der_tlv(
                    0xA0,
                    &der_seq(&[der_oid(OID_EXTENSION_REQUEST), der_set(&[der_seq(&exts)])]),
                ),
            ]),
            alg_with_null,
            der_bit_string(0, &[0x22; 64]),
        ]);
        assert!(parse_pkcs10_csr(&bad_param_csr).is_err());

        // GeneralizedTime with year < 2050 rejected; year >= 2050 accepted by parser.
        let bad_gentime_pem = build_x509_v3_cert_pem(
            &[0x44],
            0x18,
            b"20261201000000Z",
            0x18,
            b"20261201003000Z",
            &pk,
            &exts,
        );
        assert!(parse_x509_v3_cert(&decode_pem(&bad_gentime_pem, "CERTIFICATE")?).is_err());
        let good_gentime_pem = build_x509_v3_cert_pem(
            &[0x45],
            0x18,
            b"20501201000000Z",
            0x18,
            b"20501201003000Z",
            &pk,
            &exts,
        );
        assert!(parse_x509_v3_cert(&decode_pem(&good_gentime_pem, "CERTIFICATE")?).is_ok());

        // 5. Strict JSON number grammar and duplicate-key rejection at nested levels.
        for bad_json in [
            br#"{"data":{"data":{"value":"a","value":"b"},"metadata":{"version":1,"destroyed":false,"deletion_time":""}}}"#.as_slice(),
            br#"{"data":{"data":{"value":"a","nested":{"k":1,"k":2}},"metadata":{"version":1,"destroyed":false,"deletion_time":""}}}"#,
            br#"{"data":{"data":{"value":"a","bad_num":01},"metadata":{"version":1,"destroyed":false,"deletion_time":""}}}"#,
            br#"{"data":{"data":{"value":"a","bad_num":1.},"metadata":{"version":1,"destroyed":false,"deletion_time":""}}}"#,
            br#"{"data":{"data":{"value":"a","bad_num":1e},"metadata":{"version":1,"destroyed":false,"deletion_time":""}}}"#,
            br#"{"data":{"data":{"value":"a"},"metadata":{"version":1,"version":2,"destroyed":false,"deletion_time":""}}}"#,
        ] {
            assert!(extract_kv_v2_secret_from_bytes(bad_json, None, TEST_ISSUED_AT).is_err());
        }

        // 6. Explicit provider ca_chain handling (valid multi-cert chain accepted, malformed rejected).
        let pki_path = "/v1/pki/sign/munio-workload-leaf";
        let mut chain_data = BTreeMap::new();
        chain_data.insert(
            String::from("certificate"),
            JsonValue::String(good_leaf.clone()),
        );
        chain_data.insert(
            String::from("issuing_ca"),
            JsonValue::String(ca_pem.clone()),
        );
        chain_data.insert(
            String::from("ca_chain"),
            JsonValue::Array(vec![JsonValue::String(ca_pem.clone())]),
        );
        chain_data.insert(
            String::from("serial_number"),
            JsonValue::String(String::from("2a:2b")),
        );
        chain_data.insert(
            String::from("expiration"),
            JsonValue::Int(i64::try_from(TEST_ISSUED_AT + 1_800)?),
        );
        let mut chain_tr = StubTransport::healthy_openbao();
        chain_tr.post_json_responses.insert(
            String::from(pki_path),
            Ok(JsonValue::Object(BTreeMap::from([(
                String::from("data"),
                JsonValue::Object(chain_data.clone()),
            )]))),
        );
        let chain_prov = OpenBaoProvider::new(chain_tr, standard_openbao_qualification(1)?)?;
        let caller = caller_for(
            ta.clone(),
            &[SecretPurpose::TransportPki],
            &["pki"],
            &[uri],
            TEST_ISSUED_AT,
            600,
        )?;
        let issued_chain = chain_prov.issue_leaf_certificate(
            &caller,
            &policy,
            &req,
            &HmacSignatureVerifier,
            &FixedClock::new(TEST_ISSUED_AT),
        )?;
        assert_eq!(issued_chain.ca_chain_pem(), &[ca_pem]);

        // Empty or non-string ca_chain rejected fail-closed.
        let mut bad_chain = chain_data;
        bad_chain.insert(String::from("ca_chain"), JsonValue::Array(Vec::new()));
        let mut bad_chain_tr = StubTransport::healthy_openbao();
        bad_chain_tr.post_json_responses.insert(
            String::from(pki_path),
            Ok(JsonValue::Object(BTreeMap::from([(
                String::from("data"),
                JsonValue::Object(bad_chain),
            )]))),
        );
        let bad_chain_prov =
            OpenBaoProvider::new(bad_chain_tr, standard_openbao_qualification(1)?)?;
        assert!(
            bad_chain_prov
                .issue_leaf_certificate(
                    &caller,
                    &policy,
                    &req,
                    &HmacSignatureVerifier,
                    &FixedClock::new(TEST_ISSUED_AT),
                )
                .is_err()
        );

        // 7. CustodyAttestation authority rejects TenantApprover role and requires governance registration.
        let sig_suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let (gov_sign, gov_trust) = test_cosign_keypair(sig_suite, "gov-k", 0x61);
        let gov_register =
            GovernanceTrustRootRegister::from_configured_entries(vec![GovernanceTrustRootEntry {
                root_epoch: 1,
                governance_suite: sig_suite,
                trusted_keys: gov_trust,
            }])?;
        let gov_root = gov_register.active_root();
        let (_, trusted) = test_cosign_keypair(sig_suite, "k", 0x42);

        let wrong_role_subject = encode_custody_authority_registration_subject(
            &ta,
            CustodyAuthorityRole::TenantApprover,
            &trusted,
            &gov_root.binding(),
            TEST_ISSUED_AT,
            TEST_ISSUED_AT + 86_400,
            1,
        )?;
        let wrong_role_att = sign_cosignature_envelope(
            SignatureDomain::CustodyAuthorityRegistration,
            sig_suite,
            &wrong_role_subject,
            &gov_sign,
            &HmacSignatureVerifier,
        )?;
        assert!(
            CustodyAttestationAuthority::from_governance_registration(
                ta,
                trusted.clone(),
                &wrong_role_att,
                gov_root,
                TEST_ISSUED_AT,
                TEST_ISSUED_AT + 86_400,
                1,
                TEST_ISSUED_AT,
                1,
                CryptoProfile::HybridDefenseInDepth,
                0,
                None,
                None,
                None,
                &HmacSignatureVerifier,
            )
            .is_err()
        );

        let ok_subject = encode_custody_authority_registration_subject(
            &tb,
            CustodyAuthorityRole::EnvelopeAttestation,
            &trusted,
            &gov_root.binding(),
            TEST_ISSUED_AT,
            TEST_ISSUED_AT + 86_400,
            1,
        )?;
        let ok_att = sign_cosignature_envelope(
            SignatureDomain::CustodyAuthorityRegistration,
            sig_suite,
            &ok_subject,
            &gov_sign,
            &HmacSignatureVerifier,
        )?;
        assert!(
            CustodyAttestationAuthority::from_governance_registration(
                tb,
                trusted,
                &ok_att,
                gov_root,
                TEST_ISSUED_AT,
                TEST_ISSUED_AT + 86_400,
                1,
                TEST_ISSUED_AT,
                1,
                CryptoProfile::HybridDefenseInDepth,
                0,
                None,
                None,
                None,
                &HmacSignatureVerifier,
            )
            .is_ok()
        );

        Ok(())
    }

    #[test]
    fn provider_malformed_health_and_pki_response_fields_fail_closed() -> TestResult {
        let ta = tenant_a()?;
        let uri = "spiffe://munio.example/ns/core/sa/worker-malformed";
        let pk = [0x99u8; 32];
        let exts = vec![
            der_key_usage_ext(0x80),
            der_san_ext(&[uri], None),
            der_eku_ext(&[CertEku::ClientAuth, CertEku::ServerAuth]),
        ];
        let (csr_der, spki_fp) = build_pkcs10_csr_der(&pk, &exts, false)?;
        let req = PkiCsrRequest {
            tenant_id: ta.clone(),
            requested_ttl_secs: 1_800,
            public_key_fingerprint: spki_fp,
            csr_der_bytes: csr_der,
        };
        let policy = PkiIssuancePolicy::new(
            "munio.example",
            BTreeSet::from([String::from("/ns/core/sa")]),
            BTreeSet::from([CertEku::ClientAuth, CertEku::ServerAuth]),
            BTreeSet::from([PkiSignatureAlgorithm::Ed25519]),
            3_600,
        )?;
        let caller = caller_for(
            ta,
            &[SecretPurpose::TransportPki],
            &["pki"],
            &[uri],
            TEST_ISSUED_AT,
            600,
        )?;

        // Missing or wrong-typed fields in /v1/sys/health fail closed.
        for missing_key in ["standby", "version", "cluster_id", "cluster_name"] {
            let mut tr = StubTransport::healthy_openbao();
            let mut health_obj = BTreeMap::from([
                (String::from("initialized"), JsonValue::Bool(true)),
                (String::from("sealed"), JsonValue::Bool(false)),
                (String::from("standby"), JsonValue::Bool(false)),
                (
                    String::from("version"),
                    JsonValue::String(String::from("2.2.0")),
                ),
                (
                    String::from("cluster_id"),
                    JsonValue::String(String::from("cluster-uuid-1")),
                ),
                (
                    String::from("cluster_name"),
                    JsonValue::String(String::from("bao-prod")),
                ),
            ]);
            health_obj.remove(missing_key);
            tr.get_json_responses.insert(
                String::from("/v1/sys/health"),
                Ok(JsonValue::Object(health_obj)),
            );
            let prov = OpenBaoProvider::new(tr, standard_openbao_qualification(1)?)?;
            assert!(
                prov.health().is_err(),
                "missing health field `{missing_key}` must fail"
            );
        }

        // Malformed PKI sign response fields fail closed before certificate verification.
        let (ca_pem, _) = test_issuing_ca()?;
        let good_leaf = build_x509_v3_cert_pem(
            &[0x55],
            0x17,
            b"261201000000Z",
            0x17,
            b"261201003000Z",
            &pk,
            &exts,
        );
        let base_data = BTreeMap::from([
            (String::from("certificate"), JsonValue::String(good_leaf)),
            (
                String::from("issuing_ca"),
                JsonValue::String(ca_pem.clone()),
            ),
            (
                String::from("serial_number"),
                JsonValue::String(String::from("55")),
            ),
            (
                String::from("expiration"),
                JsonValue::Int(i64::try_from(TEST_ISSUED_AT + 1_800)?),
            ),
        ]);

        let mut bad_cases: Vec<BTreeMap<String, JsonValue>> = Vec::new();
        for remove_key in ["issuing_ca", "serial_number", "expiration"] {
            let mut m = base_data.clone();
            m.remove(remove_key);
            bad_cases.push(m);
        }
        let mut bad_issuing_pem = base_data.clone();
        bad_issuing_pem.insert(
            String::from("issuing_ca"),
            JsonValue::String(String::from("not-pem")),
        );
        bad_cases.push(bad_issuing_pem);

        let mut non_string_chain = base_data.clone();
        non_string_chain.insert(
            String::from("ca_chain"),
            JsonValue::Array(vec![JsonValue::Int(42)]),
        );
        bad_cases.push(non_string_chain);

        let mut malformed_chain_pem = base_data.clone();
        malformed_chain_pem.insert(
            String::from("ca_chain"),
            JsonValue::Array(vec![JsonValue::String(String::from("not-pem"))]),
        );
        bad_cases.push(malformed_chain_pem);

        let mut non_array_chain = base_data.clone();
        non_array_chain.insert(String::from("ca_chain"), JsonValue::String(ca_pem));
        bad_cases.push(non_array_chain);

        let mut negative_exp = base_data;
        negative_exp.insert(String::from("expiration"), JsonValue::Int(-1));
        bad_cases.push(negative_exp);

        for bad_data in bad_cases {
            let mut tr = StubTransport::healthy_openbao();
            tr.post_json_responses.insert(
                String::from("/v1/pki/sign/munio-workload-leaf"),
                Ok(JsonValue::Object(BTreeMap::from([(
                    String::from("data"),
                    JsonValue::Object(bad_data),
                )]))),
            );
            let prov = OpenBaoProvider::new(tr, standard_openbao_qualification(1)?)?;
            assert!(
                prov.issue_leaf_certificate(
                    &caller,
                    &policy,
                    &req,
                    &HmacSignatureVerifier,
                    &FixedClock::new(TEST_ISSUED_AT),
                )
                .is_err()
            );
        }

        Ok(())
    }

    #[test]
    fn x509_csr_and_ca_extension_edge_cases_enforced_strictly() -> TestResult {
        let uri = "spiffe://munio.example/ns/core/sa/edge";
        let pk = [0x61u8; 32];
        let base_exts = vec![
            der_key_usage_ext(0x80),
            der_san_ext(&[uri], None),
            der_eku_ext(&[CertEku::ClientAuth]),
        ];

        // 1. Leaf/CSR extension parser branches:
        //    - unrecognized non-critical extension rejected fail-closed; non-critical SKI/AKI accepted
        let non_crit_unknown = der_ext(&[0x55, 0x1D, 0x37], false, &[0x05, 0x00]);
        let mut with_non_crit = base_exts.clone();
        with_non_crit.push(non_crit_unknown);
        let (csr_non_crit, _) = build_pkcs10_csr_der(&pk, &with_non_crit, false)?;
        assert!(parse_pkcs10_csr(&csr_non_crit).is_err());

        let non_crit_ski = der_ext(&[0x55, 0x1D, 0x0E], false, &[0x04, 0x02, 0xAA, 0xBB]);
        let non_crit_aki = der_ext(
            &[0x55, 0x1D, 0x23],
            false,
            &[0x30, 0x04, 0x80, 0x02, 0xCC, 0xDD],
        );
        let mut with_ski_aki = base_exts.clone();
        with_ski_aki.push(non_crit_ski);
        with_ski_aki.push(non_crit_aki);
        let (csr_ski_aki, _) = build_pkcs10_csr_der(&pk, &with_ski_aki, false)?;
        assert!(parse_pkcs10_csr(&csr_ski_aki).is_ok());

        //    - duplicate extension OID rejected
        let mut dup_exts = base_exts.clone();
        dup_exts.push(der_eku_ext(&[CertEku::ServerAuth]));
        let (csr_dup, _) = build_pkcs10_csr_der(&pk, &dup_exts, false)?;
        assert!(parse_pkcs10_csr(&csr_dup).is_err());

        //    - non-ASCII SAN URI rejected
        let bad_uri_san = der_ext(
            OID_SUBJECT_ALT_NAME,
            true,
            &der_seq(&[der_tlv(0x86, b"spiffe://munio.example/\xFF")]),
        );
        let (csr_bad_uri, _) = build_pkcs10_csr_der(
            &pk,
            &[bad_uri_san, der_eku_ext(&[CertEku::ClientAuth])],
            false,
        )?;
        assert!(parse_pkcs10_csr(&csr_bad_uri).is_err());

        //    - unsupported EKU OID, duplicate EKU OID, empty EKU sequence rejected
        let unsupported_eku = der_ext(
            OID_EXT_KEY_USAGE,
            false,
            &der_seq(&[der_oid(&[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x04])]),
        );
        let dup_eku = der_ext(
            OID_EXT_KEY_USAGE,
            false,
            &der_seq(&[der_oid(OID_EKU_CLIENT_AUTH), der_oid(OID_EKU_CLIENT_AUTH)]),
        );
        let empty_eku = der_ext(OID_EXT_KEY_USAGE, false, &der_seq(&[]));
        for bad_eku in [unsupported_eku, dup_eku, empty_eku] {
            let (csr_bad_eku, _) =
                build_pkcs10_csr_der(&pk, &[der_san_ext(&[uri], None), bad_eku], false)?;
            assert!(parse_pkcs10_csr(&csr_bad_eku).is_err());
        }

        // 2. PKCS#10 CSR structural edge cases:
        //    - CSR version != 0 rejected
        let exts_seq = der_seq(&base_exts);
        let ext_req_attr = der_seq(&[der_oid(OID_EXTENSION_REQUEST), der_set(&[exts_seq])]);
        let bad_ver_cri = der_seq(&[
            der_int(&[0x01]),
            der_seq(&[]),
            der_spki(&pk),
            der_tlv(0xA0, &ext_req_attr),
        ]);
        let bad_ver_csr = der_seq(&[
            bad_ver_cri,
            der_alg(OID_ED25519),
            der_bit_string(0, &[0xAA; 64]),
        ]);
        assert!(parse_pkcs10_csr(&bad_ver_csr).is_err());

        //    - CSR signature algorithm mismatch with SPKI algorithm rejected
        let good_cri = der_seq(&[
            der_int(&[0x00]),
            der_seq(&[]),
            der_spki(&pk),
            der_tlv(0xA0, &ext_req_attr),
        ]);
        let alg_mismatch_csr = der_seq(&[
            good_cri.clone(),
            der_alg(OID_ML_DSA_65),
            der_bit_string(0, &[0xAA; 64]),
        ]);
        assert!(parse_pkcs10_csr(&alg_mismatch_csr).is_err());

        //    - CSR empty signature BIT STRING rejected
        let empty_sig_csr = der_seq(&[good_cri, der_alg(OID_ED25519), der_bit_string(0, &[])]);
        assert!(parse_pkcs10_csr(&empty_sig_csr).is_err());

        //    - Duplicate extensionRequest and unrelated attributes rejected fail-closed
        let other_attr = der_seq(&[
            der_oid(&[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x07]),
            der_set(&[der_tlv(0x0C, b"ignored")]),
        ]);
        let mut two_ext_reqs = ext_req_attr.clone();
        two_ext_reqs.extend_from_slice(&ext_req_attr);
        let dup_attr_cri = der_seq(&[
            der_int(&[0x00]),
            der_seq(&[]),
            der_spki(&pk),
            der_tlv(0xA0, &two_ext_reqs),
        ]);
        let dup_attr_csr = der_seq(&[
            dup_attr_cri,
            der_alg(OID_ED25519),
            der_bit_string(0, &[0xAA; 64]),
        ]);
        assert!(parse_pkcs10_csr(&dup_attr_csr).is_err());

        let mut other_and_ext = other_attr;
        other_and_ext.extend_from_slice(&ext_req_attr);
        let other_attr_cri = der_seq(&[
            der_int(&[0x00]),
            der_seq(&[]),
            der_spki(&pk),
            der_tlv(0xA0, &other_and_ext),
        ]);
        let other_attr_csr = der_seq(&[
            other_attr_cri,
            der_alg(OID_ED25519),
            der_bit_string(0, &[0xAA; 64]),
        ]);
        assert!(parse_pkcs10_csr(&other_attr_csr).is_err());

        // 3. X.509 v3 base parser edge cases:
        //    - empty signature, non-v3 version, empty issuer rejected; optional [1]/[2] unique IDs skipped
        let validity = der_seq(&[
            der_tlv(0x17, b"261201000000Z"),
            der_tlv(0x17, b"261201003000Z"),
        ]);
        let build_raw_cert = |ver: u8,
                              issuer: Vec<u8>,
                              subject: Vec<u8>,
                              unique_ids: bool,
                              exts: &[Vec<u8>],
                              sig_bytes: &[u8]|
         -> Vec<u8> {
            let mut fields = vec![
                der_tlv(0xA0, &der_int(&[ver])),
                der_int(&[0x01]),
                der_alg(OID_ED25519),
                issuer,
                validity.clone(),
                subject,
                der_spki(&pk),
            ];
            if unique_ids {
                fields.push(der_tlv(0x81, &[0x00, 0xAA]));
                fields.push(der_tlv(0x82, &[0x00, 0xBB]));
            }
            fields.push(der_tlv(0xA3, &der_seq(exts)));
            der_seq(&[
                der_seq(&fields),
                der_alg(OID_ED25519),
                der_bit_string(0, sig_bytes),
            ])
        };

        assert!(
            parse_x509_v3_cert(&build_raw_cert(
                2,
                der_dn(TEST_ISSUER_CN),
                der_seq(&[]),
                false,
                &base_exts,
                &[],
            ))
            .is_err()
        );
        assert!(
            parse_x509_v3_cert(&build_raw_cert(
                1,
                der_dn(TEST_ISSUER_CN),
                der_seq(&[]),
                false,
                &base_exts,
                &[0x55; 64],
            ))
            .is_err()
        );
        assert!(
            parse_x509_v3_cert(&build_raw_cert(
                2,
                der_seq(&[]),
                der_seq(&[]),
                false,
                &base_exts,
                &[0x55; 64],
            ))
            .is_err()
        );
        let leaf_valid_exts = vec![
            der_key_usage_ext(0x80),
            der_san_ext(&[uri], None),
            der_eku_ext(&[CertEku::ClientAuth, CertEku::ServerAuth]),
        ];
        // Deprecated RFC 5280 issuerUniqueID ([1] / 0x81) and subjectUniqueID ([2] / 0x82) must fail closed.
        assert!(
            parse_x509_v3_cert(&build_raw_cert(
                2,
                der_dn(TEST_ISSUER_CN),
                der_seq(&[]),
                true,
                &leaf_valid_exts,
                &[0x55; 64],
            ))
            .is_err()
        );
        assert!(
            parse_x509_v3_cert(&build_raw_cert(
                2,
                der_dn(TEST_ISSUER_CN),
                der_seq(&[]),
                false,
                &leaf_valid_exts,
                &[0x55; 64],
            ))
            .is_ok()
        );

        // 4. Issuing CA X.509 extension & metadata branches:
        let ca_valid_exts = vec![
            der_basic_constraints_ext(true, Some(1)),
            der_key_usage_ext(0x04),
            der_ext(&[0x55, 0x1D, 0x0E], false, &[0x04, 0x02, 0x11, 0x22]), // non-critical SKI
            der_ext(&[0x55, 0x1D, 0x23], false, &der_seq(&[])),             // non-critical AKI
            der_ext(
                OID_SUBJECT_ALT_NAME,
                false,
                &der_seq(&[der_tlv(0x86, uri.as_bytes())]),
            ),
            der_eku_ext(&[CertEku::ClientAuth]),
        ];
        assert!(
            parse_x509_v3_ca_cert(&build_raw_cert(
                2,
                der_dn(TEST_ISSUER_CN),
                der_dn(TEST_ISSUER_CN),
                false,
                &ca_valid_exts,
                &[0x55; 64],
            ))
            .is_ok()
        );

        //    - CA empty subject rejected
        assert!(
            parse_x509_v3_ca_cert(&build_raw_cert(
                2,
                der_dn(TEST_ISSUER_CN),
                der_seq(&[]),
                false,
                &ca_valid_exts,
                &[0x55; 64],
            ))
            .is_err()
        );

        //    - CA inverted validity rejected
        let (inv_ca_pem, _) = build_x509_v3_ca_cert_pem(
            PkiSignatureAlgorithm::Ed25519,
            &TEST_CA_PK,
            TEST_ISSUER_CN,
            0x17,
            b"261201003000Z",
            0x17,
            b"261201000000Z",
            &[
                der_basic_constraints_ext(true, Some(0)),
                der_key_usage_ext(0x04),
            ],
        )?;
        assert!(parse_x509_v3_ca_cert(&decode_pem(&inv_ca_pem, "CERTIFICATE")?).is_err());

        //    - CA duplicate extension OID, unrecognized critical extension, missing BC, missing KU,
        //      and explicit cA:FALSE rejected
        let ca_bad_ext_sets = [
            vec![
                der_basic_constraints_ext(true, Some(0)),
                der_key_usage_ext(0x04),
                der_key_usage_ext(0x04),
            ],
            vec![
                der_basic_constraints_ext(true, Some(0)),
                der_key_usage_ext(0x04),
                der_ext(&[0x55, 0x1D, 0x37], true, &[0x05, 0x00]),
            ],
            vec![der_key_usage_ext(0x04)],
            vec![der_basic_constraints_ext(true, Some(0))],
            vec![
                der_ext(OID_BASIC_CONSTRAINTS, true, &der_seq(&[der_bool(false)])),
                der_key_usage_ext(0x04),
            ],
            vec![
                der_basic_constraints_ext(true, Some(0)),
                der_key_usage_ext(0x04),
                der_ext(&[0x55, 0x1D, 0x0E], true, &[0x04, 0x02, 0x11, 0x22]), // critical SKI
            ],
        ];
        for bad_ca_exts in ca_bad_ext_sets {
            assert!(
                parse_x509_v3_ca_cert(&build_raw_cert(
                    2,
                    der_dn(TEST_ISSUER_CN),
                    der_dn(TEST_ISSUER_CN),
                    false,
                    &bad_ca_exts,
                    &[0x55; 64],
                ))
                .is_err()
            );
        }

        Ok(())
    }

    #[test]
    fn cidr_host_prefixes_and_pki_exact_validity_boundaries_and_accessors() -> TestResult {
        let ta = tenant_a()?;
        // Exact host CIDR prefixes (/32 for IPv4, /128 for IPv6) accepted and enforced.
        let boot = AppRoleBootstrap::new(
            ta,
            principal("service:issuer-host")?,
            principal("service:consumer-host")?,
            300,
            1,
            120,
            BTreeSet::from(["192.0.2.10/32".to_owned(), "2001:db8::1/128".to_owned()]),
        )?;
        assert!(
            boot.enforce_source_ip(peer_ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)))?)
                .is_ok()
        );
        assert!(
            boot.enforce_source_ip(peer_ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 11)))?)
                .is_err()
        );
        assert!(
            boot.enforce_source_ip(peer_ip(IpAddr::V6(Ipv6Addr::new(
                0x2001, 0x0db8, 0, 0, 0, 0, 0, 1
            )))?)
            .is_ok()
        );
        assert!(
            boot.enforce_source_ip(peer_ip(IpAddr::V6(Ipv6Addr::new(
                0x2001, 0x0db8, 0, 0, 0, 0, 0, 2
            )))?)
            .is_err()
        );

        // ML-DSA-87 OID recognition and unknown OID rejection.
        assert_eq!(
            PkiSignatureAlgorithm::from_oid_der(OID_ML_DSA_87)?,
            PkiSignatureAlgorithm::MlDsa87
        );
        assert!(PkiSignatureAlgorithm::from_oid_der(&[0x01, 0x02, 0x03]).is_err());

        // Exact CA/leaf validity window boundaries and DER accessors on IssuedLeafCertificate.
        let tenant = tenant_a()?;
        let uri = "spiffe://prod.munio.example/ns/core/sa/relay";
        let exts = vec![
            der_san_ext(&[uri], None),
            der_eku_ext(&[CertEku::ClientAuth, CertEku::ServerAuth]),
            der_basic_constraints_ext(false, None),
            der_key_usage_ext(0x80),
        ];
        let policy = PkiIssuancePolicy::new(
            "prod.munio.example",
            BTreeSet::from([String::from("/ns/core/sa")]),
            BTreeSet::from([CertEku::ClientAuth, CertEku::ServerAuth]),
            PkiSignatureAlgorithm::default_allowed(),
            3_600,
        )?;
        let leaf_pk = [0x44u8; 32];
        let (csr_der, spki_fp) = build_pkcs10_csr_der(&leaf_pk, &exts, false)?;
        let req = PkiCsrRequest {
            tenant_id: tenant,
            requested_ttl_secs: 3_600,
            public_key_fingerprint: spki_fp,
            csr_der_bytes: csr_der,
        };
        let _validated_csr = policy.validate_csr(&req, &HmacSignatureVerifier)?;

        // CA valid on [2026-12-01T00:00:00Z, 2026-12-01T01:00:00Z) = [TEST_ISSUED_AT, TEST_ISSUED_AT + 3600).
        let (ca_pem, ca_spki_digest) = build_x509_v3_ca_cert_pem(
            PkiSignatureAlgorithm::Ed25519,
            &TEST_CA_PK,
            TEST_ISSUER_CN,
            0x17,
            b"261201000000Z",
            0x17,
            b"261201010000Z",
            &[
                der_basic_constraints_ext(true, Some(0)),
                der_key_usage_ext(0x04),
            ],
        )?;
        let ca_der = decode_pem(&ca_pem, "CERTIFICATE")?;
        let leaf_exact_pem = build_x509_v3_cert_pem(
            &[0x09, 0x10],
            0x17,
            b"261201000000Z",
            0x17,
            b"261201010000Z",
            &leaf_pk,
            &exts,
        );
        let leaf_exact_der = decode_pem(&leaf_exact_pem, "CERTIFICATE")?;

        // Exact lower boundary now_secs == ca.not_before_secs and leaf == CA window must succeed.
        let issued = policy.verify_issued_leaf_certificate(
            &req,
            &leaf_exact_pem,
            &ca_pem,
            vec![ca_pem.clone()],
            &PinnedCaTrustAnchor::IssuingCaCertSha256(ca_spki_digest),
            "09:10",
            Some(TEST_ISSUED_AT + 3_600),
            1,
            &HmacSignatureVerifier,
            IssuanceTimingWindow::exact(TEST_ISSUED_AT),
        )?;
        assert_eq!(issued.certificate_der(), leaf_exact_der.as_slice());
        assert_eq!(issued.issuing_ca_der(), ca_der.as_slice());

        // One second before CA notBefore must fail closed specifically on issuing CA validity.
        let ca_not_yet_valid = policy.verify_issued_leaf_certificate(
            &req,
            &leaf_exact_pem,
            &ca_pem,
            vec![ca_pem.clone()],
            &PinnedCaTrustAnchor::IssuingCaCertSha256(ca_spki_digest),
            "09:10",
            Some(TEST_ISSUED_AT + 3_600),
            1,
            &HmacSignatureVerifier,
            IssuanceTimingWindow::exact(TEST_ISSUED_AT - 1),
        );
        assert!(matches!(
            ca_not_yet_valid,
            Err(SecretsError::PkiConstraintViolation(msg))
                if msg.contains("CA chain certificate is not valid")
        ));

        // Leaf starting 1 second before CA notBefore must fail closed even when now_secs >= ca.not_before.
        let leaf_early_pem = build_x509_v3_cert_pem(
            &[0x09, 0x11],
            0x17,
            b"261130235959Z",
            0x17,
            b"261201005959Z",
            &leaf_pk,
            &exts,
        );
        assert!(
            policy
                .verify_issued_leaf_certificate(
                    &req,
                    &leaf_early_pem,
                    &ca_pem,
                    vec![ca_pem.clone()],
                    &PinnedCaTrustAnchor::IssuingCaCertSha256(ca_spki_digest),
                    "09:11",
                    Some(TEST_ISSUED_AT + 3_599),
                    1,
                    &HmacSignatureVerifier,
                    IssuanceTimingWindow::exact(TEST_ISSUED_AT),
                )
                .is_err()
        );

        Ok(())
    }

    #[test]
    fn pki_backdate_window_svid_extensions_and_ca_chain_verification_boundaries() -> TestResult {
        let ta = tenant_a()?;
        let uri = "spiffe://munio.example/ns/core/sa/mesh";
        let leaf_pk = [0x33u8; 32];
        let full_exts = vec![
            der_basic_constraints_ext(false, None),
            der_key_usage_ext(0x80),
            der_san_ext(&[uri], None),
            der_eku_ext(&[CertEku::ClientAuth, CertEku::ServerAuth]),
        ];
        let (csr_der, spki_fp) = build_pkcs10_csr_der(&leaf_pk, &full_exts, false)?;
        let req = PkiCsrRequest {
            tenant_id: ta.clone(),
            requested_ttl_secs: 3_600,
            public_key_fingerprint: spki_fp,
            csr_der_bytes: csr_der,
        };
        let policy = PkiIssuancePolicy::new(
            "munio.example",
            BTreeSet::from([String::from("/ns/core/sa")]),
            BTreeSet::from([CertEku::ClientAuth, CertEku::ServerAuth]),
            PkiSignatureAlgorithm::default_allowed(),
            3_600,
        )?;
        assert_eq!(
            policy.max_not_before_backdate_secs(),
            DEFAULT_MAX_NOT_BEFORE_BACKDATE_SECS
        );
        assert!(
            policy
                .clone()
                .with_max_not_before_backdate_secs(3_600)
                .is_err()
        );
        let strict_backdate = policy.clone().with_max_not_before_backdate_secs(30)?;
        assert_eq!(strict_backdate.max_not_before_backdate_secs(), 30);

        let (ca_pem, ca_spki_fp) = test_issuing_ca()?;

        // 1. OpenBao default 30-second notBefore backdate succeeds (direct and via OpenBaoProvider).
        let backdated_30s_pem = build_x509_v3_cert_pem(
            &[0x10, 0x01],
            0x17,
            b"261130235930Z", // TEST_ISSUED_AT - 30s
            0x17,
            b"261201005930Z", // lifetime == 3600s, not_after == TEST_ISSUED_AT + 3570s
            &leaf_pk,
            &full_exts,
        );
        let verified_30s = policy.verify_issued_leaf_certificate(
            &req,
            &backdated_30s_pem,
            &ca_pem,
            vec![ca_pem.clone()],
            &PinnedCaTrustAnchor::IssuingCaCertSha256(ca_spki_fp),
            "10:01",
            Some(TEST_ISSUED_AT + 3_570),
            1,
            &HmacSignatureVerifier,
            IssuanceTimingWindow::exact(TEST_ISSUED_AT),
        )?;
        assert_eq!(
            verified_30s.metadata().expires_at_secs(),
            TEST_ISSUED_AT + 3_570
        );

        let mut transport = StubTransport::healthy_openbao();
        transport.set_pki_sign_response(
            "/v1/pki/sign/munio-workload-leaf",
            &backdated_30s_pem,
            &ca_pem,
            "10:01",
            i64::try_from(TEST_ISSUED_AT + 3_570)?,
        );
        let openbao = OpenBaoProvider::new(transport, standard_openbao_qualification(1)?)?;
        let caller = caller_for(
            ta.clone(),
            &[SecretPurpose::TransportPki],
            &["pki"],
            &[uri],
            TEST_ISSUED_AT,
            600,
        )?;
        let provider_leaf = openbao.issue_leaf_certificate(
            &caller,
            &policy,
            &req,
            &HmacSignatureVerifier,
            &FixedClock::new(TEST_ISSUED_AT),
        )?;
        assert_eq!(provider_leaf.metadata().serial_number(), "1001");

        // Exact 60s backdate succeeds; 61s backdate fails; backdate pushing lifetime > max_leaf_ttl fails.
        let backdated_60s_pem = build_x509_v3_cert_pem(
            &[0x10, 0x02],
            0x17,
            b"261130235900Z", // TEST_ISSUED_AT - 60s
            0x17,
            b"261201005900Z", // lifetime == 3600s
            &leaf_pk,
            &full_exts,
        );
        policy.verify_issued_leaf_certificate(
            &req,
            &backdated_60s_pem,
            &ca_pem,
            vec![ca_pem.clone()],
            &PinnedCaTrustAnchor::IssuingCaCertSha256(ca_spki_fp),
            "10:02",
            Some(TEST_ISSUED_AT + 3_540),
            1,
            &HmacSignatureVerifier,
            IssuanceTimingWindow::exact(TEST_ISSUED_AT),
        )?;
        // With 30s tolerance, 60s backdate is rejected.
        assert!(
            strict_backdate
                .verify_issued_leaf_certificate(
                    &req,
                    &backdated_60s_pem,
                    &ca_pem,
                    vec![ca_pem.clone()],
                    &PinnedCaTrustAnchor::IssuingCaCertSha256(ca_spki_fp),
                    "10:02",
                    Some(TEST_ISSUED_AT + 3_540),
                    1,
                    &HmacSignatureVerifier,
                    IssuanceTimingWindow::exact(TEST_ISSUED_AT),
                )
                .is_err()
        );
        let backdated_61s_pem = build_x509_v3_cert_pem(
            &[0x10, 0x03],
            0x17,
            b"261130235859Z", // TEST_ISSUED_AT - 61s
            0x17,
            b"261201005859Z",
            &leaf_pk,
            &full_exts,
        );
        assert!(
            policy
                .verify_issued_leaf_certificate(
                    &req,
                    &backdated_61s_pem,
                    &ca_pem,
                    vec![ca_pem.clone()],
                    &PinnedCaTrustAnchor::IssuingCaCertSha256(ca_spki_fp),
                    "10:03",
                    Some(TEST_ISSUED_AT + 3_539),
                    1,
                    &HmacSignatureVerifier,
                    IssuanceTimingWindow::exact(TEST_ISSUED_AT),
                )
                .is_err()
        );
        // Backdated 30s with notAfter = now + 3600 -> total lifetime 3630s > max_leaf_ttl_secs (3600s).
        let over_lifetime_pem = build_x509_v3_cert_pem(
            &[0x10, 0x04],
            0x17,
            b"261130235930Z",
            0x17,
            b"261201010000Z",
            &leaf_pk,
            &full_exts,
        );
        assert!(
            policy
                .verify_issued_leaf_certificate(
                    &req,
                    &over_lifetime_pem,
                    &ca_pem,
                    vec![ca_pem.clone()],
                    &PinnedCaTrustAnchor::IssuingCaCertSha256(ca_spki_fp),
                    "10:04",
                    Some(TEST_ISSUED_AT + 3_600),
                    1,
                    &HmacSignatureVerifier,
                    IssuanceTimingWindow::exact(TEST_ISSUED_AT),
                )
                .is_err()
        );

        // 2. SPIFFE X.509-SVID leaf extension requirements:
        //    - missing KeyUsage, non-critical KeyUsage, KeyUsage without digitalSignature,
        //      single-EKU leaf, and non-critical SAN with empty subject are all rejected.
        let non_crit_ku = der_key_usage_ext_raw(7, &[0x80], false);
        let non_crit_san = der_ext(
            OID_SUBJECT_ALT_NAME,
            false,
            &der_seq(&[der_tlv(0x86, uri.as_bytes())]),
        );
        for bad_leaf_exts in [
            vec![
                der_san_ext(&[uri], None),
                der_eku_ext(&[CertEku::ClientAuth, CertEku::ServerAuth]),
            ],
            vec![
                non_crit_ku,
                der_san_ext(&[uri], None),
                der_eku_ext(&[CertEku::ClientAuth, CertEku::ServerAuth]),
            ],
            vec![
                der_key_usage_ext(0x20), // keyEncipherment without digitalSignature
                der_san_ext(&[uri], None),
                der_eku_ext(&[CertEku::ClientAuth, CertEku::ServerAuth]),
            ],
            vec![
                der_key_usage_ext(0x80),
                der_san_ext(&[uri], None),
                der_eku_ext(&[CertEku::ClientAuth]),
            ],
            vec![
                der_key_usage_ext(0x80),
                der_san_ext(&[uri], None),
                der_eku_ext(&[CertEku::ServerAuth]),
            ],
            vec![
                der_key_usage_ext(0x80),
                non_crit_san.clone(),
                der_eku_ext(&[CertEku::ClientAuth, CertEku::ServerAuth]),
            ],
        ] {
            let bad_pem = build_x509_v3_cert_pem(
                &[0x10, 0x10],
                0x17,
                b"261201000000Z",
                0x17,
                b"261201003000Z",
                &leaf_pk,
                &bad_leaf_exts,
            );
            assert!(parse_x509_v3_cert(&decode_pem(&bad_pem, "CERTIFICATE")?).is_err());
        }
        // Non-empty subject with non-critical SAN is allowed by RFC 5280 §4.2.1.6.
        let non_empty_subj_tbs = der_seq(&[
            der_tlv(0xA0, &der_int(&[0x02])),
            der_int(&[0x10, 0x11]),
            der_alg(OID_ED25519),
            der_dn(TEST_ISSUER_CN),
            der_seq(&[
                der_tlv(0x17, b"261201000000Z"),
                der_tlv(0x17, b"261201003000Z"),
            ]),
            der_dn("workload-mesh"),
            der_spki(&leaf_pk),
            der_tlv(
                0xA3,
                &der_seq(&[
                    der_key_usage_ext(0x80),
                    non_crit_san,
                    der_eku_ext(&[CertEku::ClientAuth, CertEku::ServerAuth]),
                ]),
            ),
        ]);
        let non_empty_subj_cert = der_seq(&[
            non_empty_subj_tbs,
            der_alg(OID_ED25519),
            der_bit_string(0, &[0x55; 64]),
        ]);
        assert!(parse_x509_v3_cert(&non_empty_subj_cert).is_ok());

        // 3. Re-validation of raw CSR inside verify_issued_leaf_certificate rejects forged PoP.
        let (bad_pop_csr, _) = build_pkcs10_csr_der(&leaf_pk, &full_exts, true)?;
        let forged_req = PkiCsrRequest {
            tenant_id: ta,
            requested_ttl_secs: 3_600,
            public_key_fingerprint: spki_fp,
            csr_der_bytes: bad_pop_csr,
        };
        assert!(
            policy
                .verify_issued_leaf_certificate(
                    &forged_req,
                    &backdated_30s_pem,
                    &ca_pem,
                    vec![ca_pem.clone()],
                    &PinnedCaTrustAnchor::IssuingCaCertSha256(ca_spki_fp),
                    "10:01",
                    Some(TEST_ISSUED_AT + 3_570),
                    1,
                    &HmacSignatureVerifier,
                    IssuanceTimingWindow::exact(TEST_ISSUED_AT),
                )
                .is_err()
        );

        // 4. Full cryptographic CA-chain verification (2-CA and 3-CA chains + negative boundaries).
        let root_pk = [0xC1u8; 32];
        let inter_pk = [0xC2u8; 32];
        let issuing_pk = TEST_CA_PK;

        let (root_ca_pem, _) = build_x509_v3_ca_cert_pem_signed(
            PkiSignatureAlgorithm::Ed25519,
            &root_pk,
            "Munio Root CA",
            PkiSignatureAlgorithm::Ed25519,
            &root_pk,
            "Munio Root CA",
            0x17,
            b"260101000000Z",
            0x17,
            b"300101000000Z",
            &[
                der_basic_constraints_ext(true, Some(2)),
                der_key_usage_ext(0x04),
            ],
            false,
        )?;
        let (inter_ca_pem, _) = build_x509_v3_ca_cert_pem_signed(
            PkiSignatureAlgorithm::Ed25519,
            &inter_pk,
            "Munio Intermediate CA",
            PkiSignatureAlgorithm::Ed25519,
            &root_pk,
            "Munio Root CA",
            0x17,
            b"260601000000Z",
            0x17,
            b"290601000000Z",
            &[
                der_basic_constraints_ext(true, Some(1)),
                der_key_usage_ext(0x04),
            ],
            false,
        )?;
        let (issuing_from_inter_pem, issuing_fp) = build_x509_v3_ca_cert_pem_signed(
            PkiSignatureAlgorithm::Ed25519,
            &issuing_pk,
            TEST_ISSUER_CN,
            PkiSignatureAlgorithm::Ed25519,
            &inter_pk,
            "Munio Intermediate CA",
            0x17,
            b"261101000000Z",
            0x17,
            b"281101000000Z",
            &[
                der_basic_constraints_ext(true, Some(0)),
                der_key_usage_ext(0x04),
            ],
            false,
        )?;
        let leaf_pem = build_x509_v3_cert_pem(
            &[0x10, 0x20],
            0x17,
            b"261201000000Z",
            0x17,
            b"261201010000Z",
            &leaf_pk,
            &full_exts,
        );
        // Valid 3-CA chain: [issuing, intermediate, root].
        let chained = policy.verify_issued_leaf_certificate(
            &req,
            &leaf_pem,
            &issuing_from_inter_pem,
            vec![
                issuing_from_inter_pem.clone(),
                inter_ca_pem.clone(),
                root_ca_pem.clone(),
            ],
            &PinnedCaTrustAnchor::IssuingCaCertSha256(issuing_fp),
            "10:20",
            Some(TEST_ISSUED_AT + 3_600),
            2,
            &HmacSignatureVerifier,
            IssuanceTimingWindow::exact(TEST_ISSUED_AT),
        )?;
        assert_eq!(chained.ca_chain_pem().len(), 3);

        // Chain head != issuing_ca rejected.
        assert!(
            policy
                .verify_issued_leaf_certificate(
                    &req,
                    &leaf_pem,
                    &issuing_from_inter_pem,
                    vec![inter_ca_pem.clone(), root_ca_pem.clone()],
                    &PinnedCaTrustAnchor::IssuingCaCertSha256(issuing_fp),
                    "10:20",
                    Some(TEST_ISSUED_AT + 3_600),
                    2,
                    &HmacSignatureVerifier,
                    IssuanceTimingWindow::exact(TEST_ISSUED_AT),
                )
                .is_err()
        );

        // Broken issuer DN link (skipping intermediate directly to root) rejected.
        assert!(
            policy
                .verify_issued_leaf_certificate(
                    &req,
                    &leaf_pem,
                    &issuing_from_inter_pem,
                    vec![issuing_from_inter_pem.clone(), root_ca_pem.clone()],
                    &PinnedCaTrustAnchor::IssuingCaCertSha256(issuing_fp),
                    "10:20",
                    Some(TEST_ISSUED_AT + 3_600),
                    2,
                    &HmacSignatureVerifier,
                    IssuanceTimingWindow::exact(TEST_ISSUED_AT),
                )
                .is_err()
        );

        // Forged intermediate signature rejected.
        let (forged_inter_pem, _) = build_x509_v3_ca_cert_pem_signed(
            PkiSignatureAlgorithm::Ed25519,
            &inter_pk,
            "Munio Intermediate CA",
            PkiSignatureAlgorithm::Ed25519,
            &root_pk,
            "Munio Root CA",
            0x17,
            b"260601000000Z",
            0x17,
            b"290601000000Z",
            &[
                der_basic_constraints_ext(true, Some(1)),
                der_key_usage_ext(0x04),
            ],
            true,
        )?;
        assert!(
            policy
                .verify_issued_leaf_certificate(
                    &req,
                    &leaf_pem,
                    &issuing_from_inter_pem,
                    vec![
                        issuing_from_inter_pem.clone(),
                        forged_inter_pem,
                        root_ca_pem.clone(),
                    ],
                    &PinnedCaTrustAnchor::IssuingCaCertSha256(issuing_fp),
                    "10:20",
                    Some(TEST_ISSUED_AT + 3_600),
                    2,
                    &HmacSignatureVerifier,
                    IssuanceTimingWindow::exact(TEST_ISSUED_AT),
                )
                .is_err()
        );

        // Forged self-signed root signature rejected.
        let (forged_root_pem, _) = build_x509_v3_ca_cert_pem_signed(
            PkiSignatureAlgorithm::Ed25519,
            &root_pk,
            "Munio Root CA",
            PkiSignatureAlgorithm::Ed25519,
            &root_pk,
            "Munio Root CA",
            0x17,
            b"260101000000Z",
            0x17,
            b"300101000000Z",
            &[
                der_basic_constraints_ext(true, Some(2)),
                der_key_usage_ext(0x04),
            ],
            true,
        )?;
        assert!(
            policy
                .verify_issued_leaf_certificate(
                    &req,
                    &leaf_pem,
                    &issuing_from_inter_pem,
                    vec![
                        issuing_from_inter_pem.clone(),
                        inter_ca_pem.clone(),
                        forged_root_pem,
                    ],
                    &PinnedCaTrustAnchor::IssuingCaCertSha256(issuing_fp),
                    "10:20",
                    Some(TEST_ISSUED_AT + 3_600),
                    2,
                    &HmacSignatureVerifier,
                    IssuanceTimingWindow::exact(TEST_ISSUED_AT),
                )
                .is_err()
        );

        // pathLenConstraint violation: root with pathLen=0 cannot sign intermediate + issuing CA.
        let (tight_root_pem, _) = build_x509_v3_ca_cert_pem_signed(
            PkiSignatureAlgorithm::Ed25519,
            &root_pk,
            "Munio Root CA",
            PkiSignatureAlgorithm::Ed25519,
            &root_pk,
            "Munio Root CA",
            0x17,
            b"260101000000Z",
            0x17,
            b"300101000000Z",
            &[
                der_basic_constraints_ext(true, Some(0)),
                der_key_usage_ext(0x04),
            ],
            false,
        )?;
        assert!(
            policy
                .verify_issued_leaf_certificate(
                    &req,
                    &leaf_pem,
                    &issuing_from_inter_pem,
                    vec![
                        issuing_from_inter_pem.clone(),
                        inter_ca_pem.clone(),
                        tight_root_pem,
                    ],
                    &PinnedCaTrustAnchor::IssuingCaCertSha256(issuing_fp),
                    "10:20",
                    Some(TEST_ISSUED_AT + 3_600),
                    2,
                    &HmacSignatureVerifier,
                    IssuanceTimingWindow::exact(TEST_ISSUED_AT),
                )
                .is_err()
        );
        // Intermediate with pathLen=0 cannot sign an issuing CA below it (1 intermediate below inter).
        let (tight_inter_pem, _) = build_x509_v3_ca_cert_pem_signed(
            PkiSignatureAlgorithm::Ed25519,
            &inter_pk,
            "Munio Intermediate CA",
            PkiSignatureAlgorithm::Ed25519,
            &root_pk,
            "Munio Root CA",
            0x17,
            b"260601000000Z",
            0x17,
            b"290601000000Z",
            &[
                der_basic_constraints_ext(true, Some(0)),
                der_key_usage_ext(0x04),
            ],
            false,
        )?;
        assert!(
            policy
                .verify_issued_leaf_certificate(
                    &req,
                    &leaf_pem,
                    &issuing_from_inter_pem,
                    vec![
                        issuing_from_inter_pem.clone(),
                        tight_inter_pem,
                        root_ca_pem.clone(),
                    ],
                    &PinnedCaTrustAnchor::IssuingCaCertSha256(issuing_fp),
                    "10:20",
                    Some(TEST_ISSUED_AT + 3_600),
                    2,
                    &HmacSignatureVerifier,
                    IssuanceTimingWindow::exact(TEST_ISSUED_AT),
                )
                .is_err()
        );

        // Parent CA narrower validity window than child CA rejected.
        let (short_inter_pem, _) = build_x509_v3_ca_cert_pem_signed(
            PkiSignatureAlgorithm::Ed25519,
            &inter_pk,
            "Munio Intermediate CA",
            PkiSignatureAlgorithm::Ed25519,
            &root_pk,
            "Munio Root CA",
            0x17,
            b"260601000000Z",
            0x17,
            b"271101000000Z", // expires before issuing_from_inter (281101)
            &[
                der_basic_constraints_ext(true, Some(1)),
                der_key_usage_ext(0x04),
            ],
            false,
        )?;
        assert!(
            policy
                .verify_issued_leaf_certificate(
                    &req,
                    &leaf_pem,
                    &issuing_from_inter_pem,
                    vec![
                        issuing_from_inter_pem.clone(),
                        short_inter_pem,
                        root_ca_pem.clone(),
                    ],
                    &PinnedCaTrustAnchor::IssuingCaCertSha256(issuing_fp),
                    "10:20",
                    Some(TEST_ISSUED_AT + 3_600),
                    2,
                    &HmacSignatureVerifier,
                    IssuanceTimingWindow::exact(TEST_ISSUED_AT),
                )
                .is_err()
        );

        // Reused SPKI across CA chain rejected.
        let (dup_key_inter_pem, _) = build_x509_v3_ca_cert_pem_signed(
            PkiSignatureAlgorithm::Ed25519,
            &issuing_pk,
            "Munio Intermediate CA",
            PkiSignatureAlgorithm::Ed25519,
            &root_pk,
            "Munio Root CA",
            0x17,
            b"260601000000Z",
            0x17,
            b"290601000000Z",
            &[
                der_basic_constraints_ext(true, Some(1)),
                der_key_usage_ext(0x04),
            ],
            false,
        )?;
        assert!(
            policy
                .verify_issued_leaf_certificate(
                    &req,
                    &leaf_pem,
                    &issuing_from_inter_pem,
                    vec![
                        issuing_from_inter_pem.clone(),
                        dup_key_inter_pem,
                        root_ca_pem.clone(),
                    ],
                    &PinnedCaTrustAnchor::IssuingCaCertSha256(issuing_fp),
                    "10:20",
                    Some(TEST_ISSUED_AT + 3_600),
                    2,
                    &HmacSignatureVerifier,
                    IssuanceTimingWindow::exact(TEST_ISSUED_AT),
                )
                .is_err()
        );

        // Chain exceeding MAX_CA_CHAIN_LEN (9 entries) rejected.
        let oversized_chain = vec![issuing_from_inter_pem.clone(); 9];
        assert!(
            policy
                .verify_issued_leaf_certificate(
                    &req,
                    &leaf_pem,
                    &issuing_from_inter_pem,
                    oversized_chain,
                    &PinnedCaTrustAnchor::IssuingCaCertSha256(issuing_fp),
                    "10:20",
                    Some(TEST_ISSUED_AT + 3_600),
                    2,
                    &HmacSignatureVerifier,
                    IssuanceTimingWindow::exact(TEST_ISSUED_AT),
                )
                .is_err()
        );

        // Disallowed CA signature algorithm in chain rejected.
        let mldsa_root_pk = vec![0xC1u8; PkiSignatureAlgorithm::MlDsa65.public_key_len()];
        let (mldsa_root_pem, _) = build_x509_v3_ca_cert_pem_signed(
            PkiSignatureAlgorithm::MlDsa65,
            &mldsa_root_pk,
            "Munio Root CA",
            PkiSignatureAlgorithm::MlDsa65,
            &mldsa_root_pk,
            "Munio Root CA",
            0x17,
            b"260101000000Z",
            0x17,
            b"300101000000Z",
            &[
                der_basic_constraints_ext(true, Some(1)),
                der_key_usage_ext(0x04),
            ],
            false,
        )?;
        let (issuing_from_mldsa_pem, issuing_mldsa_fp) = build_x509_v3_ca_cert_pem_signed(
            PkiSignatureAlgorithm::Ed25519,
            &issuing_pk,
            TEST_ISSUER_CN,
            PkiSignatureAlgorithm::MlDsa65,
            &mldsa_root_pk,
            "Munio Root CA",
            0x17,
            b"261101000000Z",
            0x17,
            b"281101000000Z",
            &[
                der_basic_constraints_ext(true, Some(0)),
                der_key_usage_ext(0x04),
            ],
            false,
        )?;
        let ed_only_policy = PkiIssuancePolicy::new(
            "munio.example",
            BTreeSet::from([String::from("/ns/core/sa")]),
            BTreeSet::from([CertEku::ClientAuth, CertEku::ServerAuth]),
            BTreeSet::from([PkiSignatureAlgorithm::Ed25519]),
            3_600,
        )?;
        assert!(
            ed_only_policy
                .verify_issued_leaf_certificate(
                    &req,
                    &leaf_pem,
                    &issuing_from_mldsa_pem,
                    vec![issuing_from_mldsa_pem.clone(), mldsa_root_pem.clone()],
                    &PinnedCaTrustAnchor::IssuingCaCertSha256(issuing_mldsa_fp),
                    "10:20",
                    Some(TEST_ISSUED_AT + 3_600),
                    2,
                    &HmacSignatureVerifier,
                    IssuanceTimingWindow::exact(TEST_ISSUED_AT),
                )
                .is_err()
        );
        // Same 2-CA ML-DSA root -> Ed25519 issuing chain succeeds under default_allowed() policy!
        let two_ca = policy.verify_issued_leaf_certificate(
            &req,
            &leaf_pem,
            &issuing_from_mldsa_pem,
            vec![issuing_from_mldsa_pem.clone(), mldsa_root_pem],
            &PinnedCaTrustAnchor::IssuingCaCertSha256(issuing_mldsa_fp),
            "10:20",
            Some(TEST_ISSUED_AT + 3_600),
            2,
            &HmacSignatureVerifier,
            IssuanceTimingWindow::exact(TEST_ISSUED_AT),
        )?;
        assert_eq!(two_ca.ca_chain_pem().len(), 2);

        Ok(())
    }

    #[test]
    fn workload_auth_witness_approle_flow_and_spiffe_caller_binding() -> TestResult {
        let ta = tenant_a()?;
        let tb = tenant_b()?;
        let issuer = principal("service:approle-issuer")?;
        let consumer = principal("service:approle-consumer")?;
        let other = principal("service:other")?;

        let bootstrap = AppRoleBootstrap::new(
            ta.clone(),
            issuer.clone(),
            consumer.clone(),
            120,
            1,
            600,
            BTreeSet::from([String::from("10.20.0.0/16")]),
        )?;

        let wrap_clock = AtomicClock::new(TEST_ISSUED_AT);
        let wrap_store = InMemoryWrapStore::new(&wrap_clock);
        let entropy = CounterEntropy::new(201);
        let mut verifier = CryptographicWorkloadVerifier::new(
            &HmacSignatureVerifier,
            &wrap_store,
            Arc::new(wrap_clock.clone()),
        );
        verifier.register_approle_identity(
            bootstrap,
            BTreeSet::new(),
            default_test_non_pki_purposes(),
            default_test_prefixes(),
        )?;
        let trusted_issuer = authorize_test_bootstrap_issuer(
            &mut verifier,
            &ta,
            &issuer,
            &consumer,
            &FixedClock::new(TEST_ISSUED_AT),
        )?;

        // Valid AppRole authentication consumes wrapped SecretID atomically and caps token TTL to policy (600s).
        let wrapped = verifier.issue_approle_secret_id(&trusted_issuer, &consumer, &entropy, 60)?;
        wrap_clock.set(TEST_ISSUED_AT + 10);
        let app_auth = verifier.authenticate(
            WorkloadIdentityCredential::AppRole {
                source_ip: peer_ip(IpAddr::V4(Ipv4Addr::new(10, 20, 1, 5)))?,
                wrapped_secret_id: &wrapped,
                expected_issuer: &issuer,
            },
            ta.clone(),
            consumer.clone(),
        )?;
        assert_eq!(app_auth.max_token_ttl_secs(), 600);
        assert_eq!(app_auth.auth_class(), WorkloadAuthClass::AppRole);
        assert!(!app_auth.is_runtime_workload_identity());
        assert!(app_auth.authenticated_spiffe_id().is_none());

        // Replay of the same wrapped token fails closed.
        wrap_clock.set(TEST_ISSUED_AT + 11);
        assert_eq!(
            verifier.authenticate(
                WorkloadIdentityCredential::AppRole {
                    source_ip: peer_ip(IpAddr::V4(Ipv4Addr::new(10, 20, 1, 5)))?,
                    wrapped_secret_id: &wrapped,
                    expected_issuer: &issuer,
                },
                ta.clone(),
                consumer.clone(),
            ),
            Err(SecretsError::TokenAlreadyUnwrapped)
        );

        // Lease capped to policy.token_ttl_secs() (601s rejected, 600s succeeds with fresh single-use witness).
        assert!(IssuedLease::issue(app_auth, "lease-over", 601).is_err());
        wrap_clock.set(TEST_ISSUED_AT);
        let wrapped_ok =
            verifier.issue_approle_secret_id(&trusted_issuer, &consumer, &entropy, 60)?;
        wrap_clock.set(TEST_ISSUED_AT + 10);
        let app_auth_ok = verifier.authenticate(
            WorkloadIdentityCredential::AppRole {
                source_ip: peer_ip(IpAddr::V4(Ipv4Addr::new(10, 20, 1, 5)))?,
                wrapped_secret_id: &wrapped_ok,
                expected_issuer: &issuer,
            },
            ta.clone(),
            consumer.clone(),
        )?;
        let lease = IssuedLease::issue(app_auth_ok, "lease-ok", 600)?;
        assert_eq!(lease.expires_at_secs(), TEST_ISSUED_AT + 610);

        // Wrong issuer, wrong consumer, disallowed CIDR, nil tenant, and unregistered SecretID all fail closed.
        wrap_clock.set(TEST_ISSUED_AT);
        let fresh_wrap =
            verifier.issue_approle_secret_id(&trusted_issuer, &consumer, &entropy, 60)?;
        wrap_clock.set(TEST_ISSUED_AT + 10);
        assert!(
            verifier
                .authenticate(
                    WorkloadIdentityCredential::AppRole {
                        source_ip: peer_ip(IpAddr::V4(Ipv4Addr::new(10, 20, 1, 5)))?,
                        wrapped_secret_id: &fresh_wrap,
                        expected_issuer: &other,
                    },
                    ta.clone(),
                    consumer.clone(),
                )
                .is_err()
        );
        assert!(
            verifier
                .authenticate(
                    WorkloadIdentityCredential::AppRole {
                        source_ip: peer_ip(IpAddr::V4(Ipv4Addr::new(10, 20, 1, 5)))?,
                        wrapped_secret_id: &fresh_wrap,
                        expected_issuer: &issuer,
                    },
                    ta.clone(),
                    other,
                )
                .is_err()
        );
        assert!(
            verifier
                .authenticate(
                    WorkloadIdentityCredential::AppRole {
                        source_ip: peer_ip(IpAddr::V4(Ipv4Addr::new(10, 20, 1, 5)))?,
                        wrapped_secret_id: &fresh_wrap,
                        expected_issuer: &issuer,
                    },
                    TenantId::nil(),
                    consumer.clone(),
                )
                .is_err()
        );
        // Wrong issuer, wrong consumer, and nil tenant did not consume fresh_wrap; a valid call succeeds.
        assert!(
            verifier
                .authenticate(
                    WorkloadIdentityCredential::AppRole {
                        source_ip: peer_ip(IpAddr::V4(Ipv4Addr::new(10, 20, 1, 5)))?,
                        wrapped_secret_id: &fresh_wrap,
                        expected_issuer: &issuer,
                    },
                    ta.clone(),
                    consumer.clone(),
                )
                .is_ok()
        );
        // A disallowed CIDR check runs after non-destructive wrap verification so callers cannot
        // probe CIDRs with invalid tokens AND a disallowed source IP never burns a valid single-use
        // wrapped SecretID before the legitimate consumer redeems it.
        wrap_clock.set(TEST_ISSUED_AT);
        let cidr_wrap =
            verifier.issue_approle_secret_id(&trusted_issuer, &consumer, &entropy, 60)?;
        wrap_clock.set(TEST_ISSUED_AT + 10);
        assert!(
            verifier
                .authenticate(
                    WorkloadIdentityCredential::AppRole {
                        source_ip: peer_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)))?,
                        wrapped_secret_id: &cidr_wrap,
                        expected_issuer: &issuer,
                    },
                    ta.clone(),
                    consumer.clone(),
                )
                .is_err()
        );
        assert!(
            verifier
                .authenticate(
                    WorkloadIdentityCredential::AppRole {
                        source_ip: peer_ip(IpAddr::V4(Ipv4Addr::new(10, 20, 1, 5)))?,
                        wrapped_secret_id: &cidr_wrap,
                        expected_issuer: &issuer,
                    },
                    ta.clone(),
                    consumer.clone(),
                )
                .is_ok()
        );
        assert_eq!(
            verifier
                .authenticate(
                    WorkloadIdentityCredential::AppRole {
                        source_ip: peer_ip(IpAddr::V4(Ipv4Addr::new(10, 20, 1, 5)))?,
                        wrapped_secret_id: &cidr_wrap,
                        expected_issuer: &issuer,
                    },
                    ta.clone(),
                    consumer.clone(),
                )
                .err(),
            Some(SecretsError::TokenAlreadyUnwrapped)
        );

        // Directly wrapped arbitrary payload not minted by the verifier's SecretID registry fails closed.
        wrap_clock.set(TEST_ISSUED_AT);
        let bad_secret_wrap = trusted_issuer.issue_wrapped_token(
            &wrap_store,
            &entropy,
            consumer.clone(),
            &FixedClock::new(TEST_ISSUED_AT),
            60,
            SecretMaterial::new(b"0123456789abcdef0123456789abcdef".to_vec())?,
        )?;
        wrap_clock.set(TEST_ISSUED_AT + 10);
        assert!(
            verifier
                .authenticate(
                    WorkloadIdentityCredential::AppRole {
                        source_ip: peer_ip(IpAddr::V4(Ipv4Addr::new(10, 20, 1, 5)))?,
                        wrapped_secret_id: &bad_secret_wrap,
                        expected_issuer: &issuer,
                    },
                    ta.clone(),
                    consumer.clone(),
                )
                .is_err()
        );

        // Cryptographic SPIFFE X.509-SVID witness binds allowed_spiffe_ids strictly to the verified SPIFFE ID.
        let spiffe_auth = spiffe_auth_for(
            "spiffe://munio.example/ns/core/sa/api",
            ta.clone(),
            consumer.clone(),
            TEST_ISSUED_AT,
        )?;
        assert!(spiffe_auth.is_runtime_workload_identity());
        assert_eq!(
            spiffe_auth
                .authenticated_spiffe_id()
                .map(ToString::to_string),
            Some(String::from("spiffe://munio.example/ns/core/sa/api"))
        );
        let spiffe_lease = IssuedLease::issue(spiffe_auth, "lease-spiffe", 600)?;
        let spiffe_caller = WorkloadCallerContext::from_lease(
            spiffe_lease,
            BTreeSet::from([SecretPurpose::TransportPki]),
            BTreeSet::from([String::from("pki")]),
        )?;
        // Foreign SPIFFE ID rejected even for the same tenant; cross-tenant rejected.
        let own_svid = ParsedSpiffeId::parse("spiffe://munio.example/ns/core/sa/api")?;
        let foreign_svid = ParsedSpiffeId::parse("spiffe://munio.example/ns/core/sa/other")?;
        assert!(
            spiffe_caller
                .enforce_svid_issuance(&ta, &own_svid, &FixedClock::new(TEST_ISSUED_AT + 10))
                .is_ok()
        );
        assert!(
            spiffe_caller
                .enforce_svid_issuance(&ta, &foreign_svid, &FixedClock::new(TEST_ISSUED_AT + 10))
                .is_err()
        );
        assert_eq!(
            spiffe_caller.enforce_svid_issuance(
                &tb,
                &own_svid,
                &FixedClock::new(TEST_ISSUED_AT + 10)
            ),
            Err(SecretsError::TenantMismatch)
        );

        Ok(())
    }

    #[test]
    fn key_destruction_approval_rejects_wrong_domain_tenant_key_and_flags() -> TestResult {
        let ta = tenant_a()?;
        let tb = tenant_b()?;
        let sig_suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let (approver_sign, approver_trust) = test_cosign_keypair(sig_suite, "app-k", 0x31);
        let ring_clock = FixedClock::new(TEST_ISSUED_AT);
        let mut ring = StorageKekRing::new(
            ta.clone(),
            TEST_RING_INSTANCE_ID,
            "kek-domain",
            Box::new(SecretBytes::from_array([0x90; 32])),
            StorageEncryptionControls::standard(86_400),
            test_governance_trust_root("gov-k", 0x64)?,
            &ring_clock,
        )?;
        let _v2 = ring.rotate(Box::new(SecretBytes::from_array([0x91; 32])), &ring_clock)?;
        advance_ring_min_decryption_version(&mut ring, 2, "chg-floor-kd-1", 0x64)?;
        let approver_authority =
            build_destruction_authority(ta.clone(), sig_suite, approver_trust, 0x64)?;

        // Signature minted under CustodyAttestation instead of TenantAuthorization fails closed.
        let subject = encode_key_destruction_approval_subject(
            &ta,
            TEST_RING_INSTANCE_ID,
            ring.ring_genesis_fingerprint(),
            "kek-domain",
            1,
            2,
            "appr-wrong-domain",
            TEST_ISSUED_AT,
            TEST_ISSUED_AT + 3_600,
            true,
            true,
        )?;
        let wrong_domain_sig = sign_cosignature_envelope(
            SignatureDomain::CustodyAttestation,
            sig_suite,
            &subject,
            &approver_sign,
            &HmacSignatureVerifier,
        )?;
        assert!(
            ring.destroy_version(
                1,
                &KeyDestructionApproval {
                    dependency_inventory_verified: true,
                    backup_restore_verified: true,
                    approval_record_id: String::from("appr-wrong-domain"),
                    issued_at_secs: TEST_ISSUED_AT,
                    expires_at_secs: TEST_ISSUED_AT + 3_600,
                    approval_signature: wrong_domain_sig,
                },
                CryptoProfile::HybridDefenseInDepth,
                sig_suite,
                0,
                None,
                None,
                None,
                &approver_authority,
                1,
                &HmacSignatureVerifier,
                &FixedClock::new(TEST_ISSUED_AT + 10),
            )
            .is_err()
        );

        // Approval signed for tenant_b cannot destroy tenant_a's key.
        let wrong_tenant_approval = sign_destruction_approval(
            &tb,
            ring.ring_genesis_fingerprint(),
            "kek-domain",
            1,
            "appr-wrong-tenant",
            true,
            true,
            &approver_sign,
        )?;
        assert!(
            ring.destroy_version(
                1,
                &wrong_tenant_approval,
                CryptoProfile::HybridDefenseInDepth,
                sig_suite,
                0,
                None,
                None,
                None,
                &approver_authority,
                1,
                &HmacSignatureVerifier,
                &FixedClock::new(TEST_ISSUED_AT + 10),
            )
            .is_err()
        );

        // Approval signed for a different key name cannot destroy this ring's key.
        let wrong_key_approval = sign_destruction_approval(
            &ta,
            ring.ring_genesis_fingerprint(),
            "kek-other",
            1,
            "appr-wrong-key",
            true,
            true,
            &approver_sign,
        )?;
        assert!(
            ring.destroy_version(
                1,
                &wrong_key_approval,
                CryptoProfile::HybridDefenseInDepth,
                sig_suite,
                0,
                None,
                None,
                None,
                &approver_authority,
                1,
                &HmacSignatureVerifier,
                &FixedClock::new(TEST_ISSUED_AT + 10),
            )
            .is_err()
        );

        // Valid TenantAuthorization approval for exact tenant, key, version, and flags succeeds.
        let valid_approval = sign_destruction_approval(
            &ta,
            ring.ring_genesis_fingerprint(),
            "kek-domain",
            1,
            "appr-valid-destroy",
            true,
            true,
            &approver_sign,
        )?;
        ring.destroy_version(
            1,
            &valid_approval,
            CryptoProfile::HybridDefenseInDepth,
            sig_suite,
            0,
            None,
            None,
            None,
            &approver_authority,
            1,
            &HmacSignatureVerifier,
            &FixedClock::new(TEST_ISSUED_AT + 10),
        )?;
        assert_eq!(ring.version_state(1), Some(KeyLifecycleState::Destroyed));

        Ok(())
    }

    #[test]
    fn pki_chain_length_validity_eku_boundaries_and_destruction_validation_guards() -> TestResult {
        let ta = tenant_a()?;
        let uri = "spiffe://munio.example/ns/core/sa/mesh";
        let leaf_pk = [0x37u8; 32];
        let full_exts = vec![
            der_basic_constraints_ext(false, None),
            der_key_usage_ext(0x80),
            der_san_ext(&[uri], None),
            der_eku_ext(&[CertEku::ClientAuth, CertEku::ServerAuth]),
        ];
        let (csr_der, spki_fp) = build_pkcs10_csr_der(&leaf_pk, &full_exts, false)?;
        let req = PkiCsrRequest {
            tenant_id: ta.clone(),
            requested_ttl_secs: 3_600,
            public_key_fingerprint: spki_fp,
            csr_der_bytes: csr_der,
        };
        let policy = PkiIssuancePolicy::new(
            "munio.example",
            BTreeSet::from([String::from("/ns/core/sa")]),
            BTreeSet::from([CertEku::ClientAuth, CertEku::ServerAuth]),
            PkiSignatureAlgorithm::default_allowed(),
            3_600,
        )?;
        let leaf_pem = build_x509_v3_cert_pem(
            &[0x20, 0x01],
            0x17,
            b"261201000000Z",
            0x17,
            b"261201010000Z",
            &leaf_pk,
            &full_exts,
        );

        // 1. Exact MAX_CA_CHAIN_LEN (8) chain succeeds; 9-certificate chain is rejected.
        //    Also sets identical child/parent notBefore == TEST_ISSUED_AT and identical notAfter
        //    so exact inclusive validity boundaries (==) are verified on every chain link.
        let mut pks = [[0u8; 32]; 8];
        pks[0] = TEST_CA_PK;
        for (idx, slot) in pks.iter_mut().enumerate().skip(1) {
            let tag = u8::try_from(0xD0 + idx)?;
            *slot = [tag; 32];
        }
        let mut names: Vec<String> = Vec::with_capacity(8);
        names.push(String::from(TEST_ISSUER_CN));
        for idx in 1..8 {
            names.push(format!("Munio Chain CA {idx}"));
        }
        let mut chain_8: Vec<String> = Vec::with_capacity(8);
        let mut issuing_fp_8 = Sha256Digest::from_bytes([0u8; 32]);
        for idx in 0..8 {
            let issuer_idx = if idx + 1 < 8 { idx + 1 } else { idx };
            let (pem, fp) = build_x509_v3_ca_cert_pem_signed(
                PkiSignatureAlgorithm::Ed25519,
                &pks[idx],
                &names[idx],
                PkiSignatureAlgorithm::Ed25519,
                &pks[issuer_idx],
                &names[issuer_idx],
                0x17,
                b"261201000000Z", // exact TEST_ISSUED_AT boundary
                0x17,
                b"281201000000Z", // identical notAfter across child and parent
                &[
                    der_basic_constraints_ext(true, None),
                    der_key_usage_ext(0x04),
                ],
                false,
            )?;
            if idx == 0 {
                issuing_fp_8 = fp;
            }
            chain_8.push(pem);
        }
        let verified_8 = policy.verify_issued_leaf_certificate(
            &req,
            &leaf_pem,
            &chain_8[0],
            chain_8.clone(),
            &PinnedCaTrustAnchor::IssuingCaCertSha256(issuing_fp_8),
            "20:01",
            Some(TEST_ISSUED_AT + 3_600),
            1,
            &HmacSignatureVerifier,
            IssuanceTimingWindow::exact(TEST_ISSUED_AT),
        )?;
        assert_eq!(verified_8.ca_chain_pem().len(), 8);

        let mut chain_9 = chain_8.clone();
        chain_9.push(chain_8[7].clone());
        assert!(matches!(
            policy.verify_issued_leaf_certificate(
                &req,
                &leaf_pem,
                &chain_8[0],
                chain_9,
                &PinnedCaTrustAnchor::IssuingCaCertSha256(issuing_fp_8),
                "20:01",
                Some(TEST_ISSUED_AT + 3_600),
                1,
                &HmacSignatureVerifier,
                IssuanceTimingWindow::exact(TEST_ISSUED_AT),
            ),
            Err(SecretsError::PkiConstraintViolation(_))
        ));

        // 2. Parent CA not yet valid at issuance time (now_secs < issuer.not_before_secs,
        //    with now_secs < issuer.not_after_secs) is rejected.
        let future_root_pk = [0xE1u8; 32];
        let (future_root_pem, _) = build_x509_v3_ca_cert_pem_signed(
            PkiSignatureAlgorithm::Ed25519,
            &future_root_pk,
            "Munio Future Root",
            PkiSignatureAlgorithm::Ed25519,
            &future_root_pk,
            "Munio Future Root",
            0x17,
            b"261201000010Z", // TEST_ISSUED_AT + 10s
            0x17,
            b"291201000000Z",
            &[
                der_basic_constraints_ext(true, Some(1)),
                der_key_usage_ext(0x04),
            ],
            false,
        )?;
        let (issuing_under_future_pem, issuing_under_future_fp) = build_x509_v3_ca_cert_pem_signed(
            PkiSignatureAlgorithm::Ed25519,
            &TEST_CA_PK,
            TEST_ISSUER_CN,
            PkiSignatureAlgorithm::Ed25519,
            &future_root_pk,
            "Munio Future Root",
            0x17,
            b"261101000000Z",
            0x17,
            b"281201000000Z",
            &[
                der_basic_constraints_ext(true, Some(0)),
                der_key_usage_ext(0x04),
            ],
            false,
        )?;
        assert_eq!(
            policy
                .verify_issued_leaf_certificate(
                    &req,
                    &leaf_pem,
                    &issuing_under_future_pem,
                    vec![issuing_under_future_pem.clone(), future_root_pem.clone()],
                    &PinnedCaTrustAnchor::IssuingCaCertSha256(issuing_under_future_fp),
                    "20:01",
                    Some(TEST_ISSUED_AT + 3_600),
                    1,
                    &HmacSignatureVerifier,
                    IssuanceTimingWindow::exact(TEST_ISSUED_AT),
                )
                .err(),
            Some(SecretsError::PkiConstraintViolation(
                "CA chain certificate is not valid across the verification window",
            ))
        );

        // 3. Child CA with notBefore strictly earlier than parent CA notBefore (while both are
        //    valid at evaluation time) is rejected.
        let late_root_pk = [0xE2u8; 32];
        let (late_root_pem, _) = build_x509_v3_ca_cert_pem_signed(
            PkiSignatureAlgorithm::Ed25519,
            &late_root_pk,
            "Munio Late Root",
            PkiSignatureAlgorithm::Ed25519,
            &late_root_pk,
            "Munio Late Root",
            0x17,
            b"261115000000Z", // valid at TEST_ISSUED_AT, but later than child's 261101
            0x17,
            b"291201000000Z",
            &[
                der_basic_constraints_ext(true, Some(1)),
                der_key_usage_ext(0x04),
            ],
            false,
        )?;
        let (early_child_pem, early_child_fp) = build_x509_v3_ca_cert_pem_signed(
            PkiSignatureAlgorithm::Ed25519,
            &TEST_CA_PK,
            TEST_ISSUER_CN,
            PkiSignatureAlgorithm::Ed25519,
            &late_root_pk,
            "Munio Late Root",
            0x17,
            b"261101000000Z", // strictly earlier than parent's 261115
            0x17,
            b"281201000000Z",
            &[
                der_basic_constraints_ext(true, Some(0)),
                der_key_usage_ext(0x04),
            ],
            false,
        )?;
        assert!(matches!(
            policy.verify_issued_leaf_certificate(
                &req,
                &leaf_pem,
                &early_child_pem,
                vec![early_child_pem.clone(), late_root_pem],
                &PinnedCaTrustAnchor::IssuingCaCertSha256(early_child_fp),
                "20:01",
                Some(TEST_ISSUED_AT + 3_600),
                1,
                &HmacSignatureVerifier,
                IssuanceTimingWindow::exact(TEST_ISSUED_AT),
            ),
            Err(SecretsError::PkiConstraintViolation(_))
        ));

        // 4. CSR requesting a strict subset of policy.allowed_ekus ({ClientAuth}) must fail when
        //    the issued leaf widens EKUs to {ClientAuth, ServerAuth} (still a subset of policy).
        let client_only_csr_exts = vec![
            der_basic_constraints_ext(false, None),
            der_key_usage_ext(0x80),
            der_san_ext(&[uri], None),
            der_eku_ext(&[CertEku::ClientAuth]),
        ];
        let (client_only_csr_der, client_only_fp) =
            build_pkcs10_csr_der(&leaf_pk, &client_only_csr_exts, false)?;
        let client_only_req = PkiCsrRequest {
            tenant_id: ta.clone(),
            requested_ttl_secs: 3_600,
            public_key_fingerprint: client_only_fp,
            csr_der_bytes: client_only_csr_der,
        };
        let (ca_pem, ca_fp) = test_issuing_ca()?;
        assert!(matches!(
            policy.verify_issued_leaf_certificate(
                &client_only_req,
                &leaf_pem,
                &ca_pem,
                vec![ca_pem.clone()],
                &PinnedCaTrustAnchor::IssuingCaCertSha256(ca_fp),
                "20:01",
                Some(TEST_ISSUED_AT + 3_600),
                1,
                &HmacSignatureVerifier,
                IssuanceTimingWindow::exact(TEST_ISSUED_AT),
            ),
            Err(SecretsError::PkiConstraintViolation(_))
        ));

        // 5. KeyDestructionApproval::validate and trusted_approver_keys structural guards fail
        //    closed with KeyRetirementUnapproved even when the co-signature itself is valid.
        let sig_suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let (approver_sign, approver_trust) = test_cosign_keypair(sig_suite, "app-guard", 0x41);
        let ring_clock = FixedClock::new(TEST_ISSUED_AT);
        let mut ring = StorageKekRing::new(
            ta.clone(),
            TEST_RING_INSTANCE_ID,
            "kek-guard",
            Box::new(SecretBytes::from_array([0x95; 32])),
            StorageEncryptionControls::standard(86_400),
            test_governance_trust_root("gov-k", 0x65)?,
            &ring_clock,
        )?;
        let _v2 = ring.rotate(Box::new(SecretBytes::from_array([0x96; 32])), &ring_clock)?;
        advance_ring_min_decryption_version(&mut ring, 2, "chg-floor-kg-1", 0x65)?;
        let approver_authority =
            build_destruction_authority(ta.clone(), sig_suite, approver_trust, 0x65)?;

        for (record_id, dep_ok, backup_ok) in [
            ("appr-no-dep", false, true),
            ("appr-no-backup", true, false),
        ] {
            let signed_invalid = sign_destruction_approval(
                &ta,
                ring.ring_genesis_fingerprint(),
                "kek-guard",
                1,
                record_id,
                dep_ok,
                backup_ok,
                &approver_sign,
            )?;
            assert!(matches!(
                signed_invalid.validate(),
                Err(SecretsError::KeyRetirementUnapproved(_))
            ));
            assert!(matches!(
                ring.destroy_version(
                    1,
                    &signed_invalid,
                    CryptoProfile::HybridDefenseInDepth,
                    sig_suite,
                    0,
                    None,
                    None,
                    None,
                    &approver_authority,
                    0,
                    &HmacSignatureVerifier,
                    &FixedClock::new(TEST_ISSUED_AT + 10),
                ),
                Err(SecretsError::KeyRetirementUnapproved(_))
            ));
        }

        let valid_approval = sign_destruction_approval(
            &ta,
            ring.ring_genesis_fingerprint(),
            "kek-guard",
            1,
            "appr-keys-check",
            true,
            true,
            &approver_sign,
        )?;
        let mut empty_id_approval = valid_approval.clone();
        empty_id_approval.approval_record_id = String::new();
        assert!(matches!(
            empty_id_approval.validate(),
            Err(SecretsError::KeyRetirementUnapproved(_))
        ));
        // Empty and malformed TrustedComponentKey lists are rejected at governance registration time.
        let (gov_sk, gov_pk) = test_cosign_keypair(sig_suite, "gov-guard", 0x66);
        let gov_reg =
            GovernanceTrustRootRegister::from_configured_entries(vec![GovernanceTrustRootEntry {
                root_epoch: 1,
                governance_suite: sig_suite,
                trusted_keys: gov_pk,
            }])?;
        let gov_root = gov_reg.active_root();
        for bad_keys in [
            Vec::new(),
            vec![TrustedComponentKey {
                algorithm: String::new(),
                key_id: String::from("k1"),
                public_key: vec![1, 2, 3],
            }],
            vec![TrustedComponentKey {
                algorithm: String::from("ed25519"),
                key_id: String::new(),
                public_key: vec![1, 2, 3],
            }],
            vec![TrustedComponentKey {
                algorithm: String::from("ed25519"),
                key_id: String::from("k1"),
                public_key: Vec::new(),
            }],
        ] {
            let dummy_sig = sign_cosignature_envelope(
                SignatureDomain::CustodyAuthorityRegistration,
                sig_suite,
                b"dummy",
                &gov_sk,
                &HmacSignatureVerifier,
            )?;
            assert_eq!(
                TenantKeyDestructionAuthority::from_governance_registration(
                    ta.clone(),
                    bad_keys,
                    TEST_ISSUED_AT,
                    TEST_ISSUED_AT + 86_400,
                    1,
                    TEST_ISSUED_AT,
                    0,
                    &dummy_sig,
                    gov_root,
                    CryptoProfile::HybridDefenseInDepth,
                    0,
                    None,
                    None,
                    None,
                    &HmacSignatureVerifier,
                )
                .err(),
                Some(SecretsError::KeyRetirementUnapproved(
                    "invalid tenant key-destruction authority registration parameters",
                ))
            );
        }

        Ok(())
    }

    #[test]
    fn cryptographic_workload_verifier_spiffe_oidc_and_approle_end_to_end() -> TestResult {
        let ta = tenant_a()?;
        let workload = principal("svc-api")?;
        let issuer_role = principal("svc-bootstrap-issuer")?;
        let clock = AtomicClock::new(TEST_ISSUED_AT);
        let wrap_store = InMemoryWrapStore::new(&clock);

        let root_pk = [0xAAu8; 32];
        let inter_pk = [0xBBu8; 32];
        let rogue_pk = [0xCCu8; 32];
        let (root_pem, root_spki_fp) = build_x509_v3_ca_cert_pem(
            PkiSignatureAlgorithm::Ed25519,
            &root_pk,
            "Verifier Root CA",
            0x17,
            b"700101000000Z",
            0x17,
            b"491231235959Z",
            &[
                der_basic_constraints_ext(true, Some(1)),
                der_key_usage_ext(0x04),
            ],
        )?;
        let (inter_pem, _inter_fp) = build_x509_v3_ca_cert_pem_signed(
            PkiSignatureAlgorithm::Ed25519,
            &inter_pk,
            "Verifier Intermediate CA",
            PkiSignatureAlgorithm::Ed25519,
            &root_pk,
            "Verifier Root CA",
            0x17,
            b"700101000000Z",
            0x17,
            b"491231235959Z",
            &[
                der_basic_constraints_ext(true, Some(0)),
                der_key_usage_ext(0x04),
            ],
            false,
        )?;

        // SpiffeTrustDomainConfig validation guards.
        let valid_td_cfg = SpiffeTrustDomainConfig::new(
            root_spki_fp,
            PkiSignatureAlgorithm::default_allowed(),
            BTreeSet::from([String::from("/ns/core")]),
            900,
        )?;
        assert!(
            SpiffeTrustDomainConfig::new(
                Sha256Digest::from_bytes([0u8; 32]),
                PkiSignatureAlgorithm::default_allowed(),
                BTreeSet::from([String::from("/ns/core")]),
                900,
            )
            .is_err()
        );
        assert!(
            SpiffeTrustDomainConfig::new(
                root_spki_fp,
                BTreeSet::new(),
                BTreeSet::from([String::from("/ns/core")]),
                900,
            )
            .is_err()
        );
        assert!(
            SpiffeTrustDomainConfig::new(
                root_spki_fp,
                PkiSignatureAlgorithm::default_allowed(),
                BTreeSet::new(),
                900,
            )
            .is_err()
        );
        assert!(
            SpiffeTrustDomainConfig::new(
                root_spki_fp,
                PkiSignatureAlgorithm::default_allowed(),
                BTreeSet::from([String::from("/ns/../bad")]),
                900,
            )
            .is_err()
        );
        for bad_ttl in [0, MAX_WORKLOAD_TOKEN_TTL_SECS + 1] {
            assert!(
                SpiffeTrustDomainConfig::new(
                    root_spki_fp,
                    PkiSignatureAlgorithm::default_allowed(),
                    BTreeSet::from([String::from("/ns/core")]),
                    bad_ttl,
                )
                .is_err()
            );
        }

        // OidcIssuerTrustConfig validation guards.
        let oidc_ed25519_pk = [0x21u8; 32];
        let oidc_mldsa65_pk = vec![0x65u8; 1_952];
        let oidc_mldsa87_pk = vec![0x87u8; 2_592];
        let oidc_key = OidcVerificationKey {
            algorithm: PkiSignatureAlgorithm::Ed25519,
            public_key_bytes: oidc_ed25519_pk.to_vec(),
        };
        let oidc_mldsa65_key = OidcVerificationKey {
            algorithm: PkiSignatureAlgorithm::MlDsa65,
            public_key_bytes: oidc_mldsa65_pk.clone(),
        };
        let oidc_mldsa87_key = OidcVerificationKey {
            algorithm: PkiSignatureAlgorithm::MlDsa87,
            public_key_bytes: oidc_mldsa87_pk.clone(),
        };
        let mut oidc_keys = BTreeMap::new();
        oidc_keys.insert(String::from("k-ed"), oidc_key.clone());
        oidc_keys.insert(String::from("k-65"), oidc_mldsa65_key);
        oidc_keys.insert(String::from("k-87"), oidc_mldsa87_key);

        let spiffe_api = ParsedSpiffeId::parse("spiffe://munio.example/ns/core/sa/api")?;
        let api_binding = WorkloadIdentityBinding::new(
            ta.clone(),
            workload.clone(),
            BTreeSet::from([spiffe_api.clone()]),
            default_test_purposes(),
            default_test_prefixes(),
        )?;
        let mut subj_map = BTreeMap::new();
        subj_map.insert(
            String::from("system:serviceaccount:core:api"),
            api_binding.clone(),
        );

        let valid_oidc_cfg = OidcIssuerTrustConfig::new(
            BTreeSet::from([String::from("munio-secrets")]),
            oidc_keys.clone(),
            subj_map.clone(),
            600,
        )?;
        assert!(
            OidcIssuerTrustConfig::new(BTreeSet::new(), oidc_keys.clone(), subj_map.clone(), 600)
                .is_err()
        );
        assert!(
            OidcIssuerTrustConfig::new(
                BTreeSet::from([String::new()]),
                oidc_keys.clone(),
                subj_map.clone(),
                600,
            )
            .is_err()
        );
        assert!(
            OidcIssuerTrustConfig::new(
                BTreeSet::from([String::from("aud")]),
                BTreeMap::new(),
                subj_map.clone(),
                600,
            )
            .is_err()
        );
        assert!(
            OidcIssuerTrustConfig::new(
                BTreeSet::from([String::from("aud")]),
                BTreeMap::from([(String::new(), oidc_key)]),
                subj_map.clone(),
                600,
            )
            .is_err()
        );
        assert!(
            OidcIssuerTrustConfig::new(
                BTreeSet::from([String::from("aud")]),
                BTreeMap::from([(
                    String::from("k1"),
                    OidcVerificationKey {
                        algorithm: PkiSignatureAlgorithm::Ed25519,
                        public_key_bytes: Vec::new(),
                    },
                )]),
                subj_map.clone(),
                600,
            )
            .is_err()
        );
        for bad_ttl in [0, MAX_WORKLOAD_TOKEN_TTL_SECS + 1] {
            assert!(
                OidcIssuerTrustConfig::new(
                    BTreeSet::from([String::from("aud")]),
                    oidc_keys.clone(),
                    subj_map.clone(),
                    bad_ttl,
                )
                .is_err()
            );
        }
        assert!(
            OidcIssuerTrustConfig::new(
                BTreeSet::from([String::from("aud")]),
                oidc_keys.clone(),
                BTreeMap::new(),
                600,
            )
            .is_err()
        );
        assert!(
            OidcIssuerTrustConfig::new(
                BTreeSet::from([String::from("aud")]),
                oidc_keys,
                BTreeMap::from([(String::from("bad\nsub"), api_binding)]),
                600,
            )
            .is_err()
        );

        let mut verifier = CryptographicWorkloadVerifier::new(
            &HmacSignatureVerifier,
            &wrap_store,
            Arc::new(clock.clone()),
        );
        assert!(
            verifier
                .register_spiffe_trust_domain("bad..domain", valid_td_cfg.clone())
                .is_err()
        );
        verifier.register_spiffe_trust_domain("munio.example", valid_td_cfg)?;
        verifier.register_spiffe_identity(
            spiffe_api.clone(),
            ta.clone(),
            workload.clone(),
            default_test_purposes(),
            default_test_prefixes(),
        )?;
        assert!(
            verifier
                .register_oidc_issuer("http://insecure.example", valid_oidc_cfg.clone())
                .is_err()
        );
        verifier.register_oidc_issuer("https://idp.munio.example", valid_oidc_cfg)?;

        // 2-CA SPIFFE X.509-SVID verification (root -> intermediate -> leaf).
        let leaf_pk = [0x42u8; 32];
        let leaf_exts = vec![
            der_basic_constraints_ext(false, None),
            der_key_usage_ext(0x80),
            der_san_ext(&["spiffe://munio.example/ns/core/sa/api"], None),
            der_eku_ext(&[CertEku::ClientAuth, CertEku::ServerAuth]),
        ];
        // Valid 2026-12-01T00:00:00Z .. 2026-12-01T00:05:00Z (300s after TEST_ISSUED_AT).
        let leaf_pem = build_x509_v3_cert_pem_custom(
            &[0x01, 0x02],
            0x17,
            b"261201000000Z",
            0x17,
            b"261201000500Z",
            "Verifier Intermediate CA",
            PkiSignatureAlgorithm::Ed25519,
            PkiSignatureAlgorithm::Ed25519,
            &leaf_pk,
            &inter_pk,
            &leaf_exts,
            false,
        );
        let chain_2ca = vec![inter_pem, root_pem.clone()];
        let pop_entropy = CounterEntropy::new(801);
        let dummy_pop = dummy_spiffe_pop();

        // Nil tenant rejected.
        assert!(
            verifier
                .authenticate(
                    WorkloadIdentityCredential::SpiffeX509Svid {
                        leaf_cert_pem: &leaf_pem,
                        ca_chain_pem: &chain_2ca,
                        proof_of_possession: dummy_pop.as_proof(),
                        observed_channel_binding: dummy_pop.channel_binding,
                    },
                    TenantId::nil(),
                    workload.clone(),
                )
                .is_err()
        );

        // Valid 2-CA chain with fresh PoP succeeds and caps max_token_ttl_secs by remaining SVID lifetime (300s < 900s).
        let (_svid_pop_ch, svid_pop) =
            sign_spiffe_pop(&verifier, &pop_entropy, &leaf_pem, &clock, [0xA1; 32])?;
        let svid_auth = verifier.authenticate(
            WorkloadIdentityCredential::SpiffeX509Svid {
                leaf_cert_pem: &leaf_pem,
                ca_chain_pem: &chain_2ca,
                proof_of_possession: svid_pop.as_proof(),
                observed_channel_binding: svid_pop.channel_binding,
            },
            ta.clone(),
            workload.clone(),
        )?;
        assert_eq!(svid_auth.auth_class(), WorkloadAuthClass::SpiffeWorkloadApi);
        assert!(svid_auth.is_runtime_workload_identity());
        assert_eq!(svid_auth.authenticated_spiffe_id(), Some(&spiffe_api));
        assert!(svid_auth.authorized_spiffe_ids().contains(&spiffe_api));
        assert_eq!(svid_auth.max_token_ttl_secs(), 300);

        // SPIFFE negative cases: empty chain, >8 chain, bad leaf PEM, expired/early leaf,
        // foreign trust domain, disallowed path, tampered leaf signature, unpinned root.
        assert!(
            verifier
                .authenticate(
                    WorkloadIdentityCredential::SpiffeX509Svid {
                        leaf_cert_pem: &leaf_pem,
                        ca_chain_pem: &[],
                        proof_of_possession: dummy_pop.as_proof(),
                        observed_channel_binding: dummy_pop.channel_binding,
                    },
                    ta.clone(),
                    workload.clone(),
                )
                .is_err()
        );
        let oversized_chain = vec![root_pem; 9];
        assert!(
            verifier
                .authenticate(
                    WorkloadIdentityCredential::SpiffeX509Svid {
                        leaf_cert_pem: &leaf_pem,
                        ca_chain_pem: &oversized_chain,
                        proof_of_possession: dummy_pop.as_proof(),
                        observed_channel_binding: dummy_pop.channel_binding,
                    },
                    ta.clone(),
                    workload.clone(),
                )
                .is_err()
        );
        assert!(
            verifier
                .authenticate(
                    WorkloadIdentityCredential::SpiffeX509Svid {
                        leaf_cert_pem: "not-a-pem",
                        ca_chain_pem: &chain_2ca,
                        proof_of_possession: dummy_pop.as_proof(),
                        observed_channel_binding: dummy_pop.channel_binding,
                    },
                    ta.clone(),
                    workload.clone(),
                )
                .is_err()
        );
        clock.set(TEST_ISSUED_AT + 300);
        let expired_pop = valid_unverified_spiffe_pop(&verifier, &pop_entropy, [0xE1; 32])?;
        assert_eq!(
            verifier
                .authenticate(
                    WorkloadIdentityCredential::SpiffeX509Svid {
                        leaf_cert_pem: &leaf_pem,
                        ca_chain_pem: &chain_2ca,
                        proof_of_possession: expired_pop.as_proof(),
                        observed_channel_binding: expired_pop.channel_binding,
                    },
                    ta.clone(),
                    workload.clone(),
                )
                .err(),
            Some(SecretsError::LeaseExpired)
        );
        clock.set(TEST_ISSUED_AT - 1);
        let early_pop = valid_unverified_spiffe_pop(&verifier, &pop_entropy, [0xE2; 32])?;
        assert_eq!(
            verifier
                .authenticate(
                    WorkloadIdentityCredential::SpiffeX509Svid {
                        leaf_cert_pem: &leaf_pem,
                        ca_chain_pem: &chain_2ca,
                        proof_of_possession: early_pop.as_proof(),
                        observed_channel_binding: early_pop.channel_binding,
                    },
                    ta.clone(),
                    workload.clone(),
                )
                .err(),
            Some(SecretsError::LeaseExpired)
        );
        clock.set(TEST_ISSUED_AT);
        let foreign_td_leaf = build_x509_v3_cert_pem_custom(
            &[0x01, 0x03],
            0x17,
            b"261201000000Z",
            0x17,
            b"261201001000Z",
            "Verifier Intermediate CA",
            PkiSignatureAlgorithm::Ed25519,
            PkiSignatureAlgorithm::Ed25519,
            &leaf_pk,
            &inter_pk,
            &[
                der_basic_constraints_ext(false, None),
                der_key_usage_ext(0x80),
                der_san_ext(&["spiffe://other.example/ns/core/sa/api"], None),
                der_eku_ext(&[CertEku::ClientAuth, CertEku::ServerAuth]),
            ],
            false,
        );
        assert!(
            verifier
                .authenticate(
                    WorkloadIdentityCredential::SpiffeX509Svid {
                        leaf_cert_pem: &foreign_td_leaf,
                        ca_chain_pem: &chain_2ca,
                        proof_of_possession: dummy_pop.as_proof(),
                        observed_channel_binding: dummy_pop.channel_binding,
                    },
                    ta.clone(),
                    workload.clone(),
                )
                .is_err()
        );
        let bad_path_leaf = build_x509_v3_cert_pem_custom(
            &[0x01, 0x04],
            0x17,
            b"261201000000Z",
            0x17,
            b"261201001000Z",
            "Verifier Intermediate CA",
            PkiSignatureAlgorithm::Ed25519,
            PkiSignatureAlgorithm::Ed25519,
            &leaf_pk,
            &inter_pk,
            &[
                der_basic_constraints_ext(false, None),
                der_key_usage_ext(0x80),
                der_san_ext(&["spiffe://munio.example/ns/other/sa/api"], None),
                der_eku_ext(&[CertEku::ClientAuth, CertEku::ServerAuth]),
            ],
            false,
        );
        assert!(
            verifier
                .authenticate(
                    WorkloadIdentityCredential::SpiffeX509Svid {
                        leaf_cert_pem: &bad_path_leaf,
                        ca_chain_pem: &chain_2ca,
                        proof_of_possession: dummy_pop.as_proof(),
                        observed_channel_binding: dummy_pop.channel_binding,
                    },
                    ta.clone(),
                    workload.clone(),
                )
                .is_err()
        );
        let bad_sig_leaf = build_x509_v3_cert_pem_custom(
            &[0x01, 0x05],
            0x17,
            b"261201000000Z",
            0x17,
            b"261201001000Z",
            "Verifier Intermediate CA",
            PkiSignatureAlgorithm::Ed25519,
            PkiSignatureAlgorithm::Ed25519,
            &leaf_pk,
            &inter_pk,
            &leaf_exts,
            true,
        );
        assert!(
            verifier
                .authenticate(
                    WorkloadIdentityCredential::SpiffeX509Svid {
                        leaf_cert_pem: &bad_sig_leaf,
                        ca_chain_pem: &chain_2ca,
                        proof_of_possession: dummy_pop.as_proof(),
                        observed_channel_binding: dummy_pop.channel_binding,
                    },
                    ta.clone(),
                    workload.clone(),
                )
                .is_err()
        );
        let (rogue_root_pem, _rogue_fp) = build_x509_v3_ca_cert_pem(
            PkiSignatureAlgorithm::Ed25519,
            &rogue_pk,
            "Rogue Root CA",
            0x17,
            b"700101000000Z",
            0x17,
            b"491231235959Z",
            &[
                der_basic_constraints_ext(true, Some(0)),
                der_key_usage_ext(0x04),
            ],
        )?;
        let rogue_leaf = build_x509_v3_cert_pem_custom(
            &[0x01, 0x06],
            0x17,
            b"261201000000Z",
            0x17,
            b"261201001000Z",
            "Rogue Root CA",
            PkiSignatureAlgorithm::Ed25519,
            PkiSignatureAlgorithm::Ed25519,
            &leaf_pk,
            &rogue_pk,
            &leaf_exts,
            false,
        );
        assert!(
            verifier
                .authenticate(
                    WorkloadIdentityCredential::SpiffeX509Svid {
                        leaf_cert_pem: &rogue_leaf,
                        ca_chain_pem: &[rogue_root_pem],
                        proof_of_possession: dummy_pop.as_proof(),
                        observed_channel_binding: dummy_pop.channel_binding,
                    },
                    ta.clone(),
                    workload.clone(),
                )
                .is_err()
        );

        // OIDC compact JWS verification: EdDSA, ML-DSA-65, ML-DSA-87, array aud, nbf/iat.
        let exp = TEST_ISSUED_AT + 420;
        let payload_array_aud = format!(
            "{{\"iss\":\"https://idp.munio.example\",\"sub\":\"system:serviceaccount:core:api\",\"aud\":[\"other\",\"munio-secrets\"],\"jti\":\"arr-aud-neg\",\"exp\":{exp},\"nbf\":{},\"iat\":{},\"extra\":true}}",
            TEST_ISSUED_AT - 5,
            TEST_ISSUED_AT - 5,
        );
        for (alg_str, kid, alg_enum, key_bytes) in [
            (
                "EdDSA",
                "k-ed",
                PkiSignatureAlgorithm::Ed25519,
                oidc_ed25519_pk.as_slice(),
            ),
            (
                "ML-DSA-65",
                "k-65",
                PkiSignatureAlgorithm::MlDsa65,
                oidc_mldsa65_pk.as_slice(),
            ),
            (
                "ML-DSA-87",
                "k-87",
                PkiSignatureAlgorithm::MlDsa87,
                oidc_mldsa87_pk.as_slice(),
            ),
        ] {
            let header =
                format!("{{\"alg\":\"{alg_str}\",\"kid\":\"{kid}\",\"typ\":\"JWT\",\"x\":1}}");
            let loop_payload = format!(
                "{{\"iss\":\"https://idp.munio.example\",\"sub\":\"system:serviceaccount:core:api\",\"aud\":[\"other\",\"munio-secrets\"],\"jti\":\"arr-aud-{kid}\",\"exp\":{exp},\"nbf\":{},\"iat\":{},\"extra\":true}}",
                TEST_ISSUED_AT - 5,
                TEST_ISSUED_AT - 5,
            );
            let jws = build_signed_oidc_jwt_raw(&header, &loop_payload, alg_enum, key_bytes, false);
            let auth = verifier.authenticate(
                WorkloadIdentityCredential::OidcJwt {
                    compact_jws: &jws,
                    expected_audience: "munio-secrets",
                },
                ta.clone(),
                workload.clone(),
            )?;
            assert_eq!(auth.auth_class(), WorkloadAuthClass::OidcWorkloadIdentity);
            assert_eq!(auth.max_token_ttl_secs(), 420);
            assert!(auth.authorized_spiffe_ids().contains(&spiffe_api));
        }

        // OIDC negative cases: wrong aud, bad sig, alg mismatch, unknown kid, future nbf/iat,
        // duplicate keys, crit header, bad typ, unsupported alg, malformed base64url.
        let valid_hdr = "{\"alg\":\"EdDSA\",\"kid\":\"k-ed\"}";
        let valid_jws = build_signed_oidc_jwt_raw(
            valid_hdr,
            &payload_array_aud,
            PkiSignatureAlgorithm::Ed25519,
            &oidc_ed25519_pk,
            false,
        );
        assert!(
            verifier
                .authenticate(
                    WorkloadIdentityCredential::OidcJwt {
                        compact_jws: &valid_jws,
                        expected_audience: "wrong-aud",
                    },
                    ta.clone(),
                    workload.clone(),
                )
                .is_err()
        );
        let bad_sig_jws = build_signed_oidc_jwt_raw(
            valid_hdr,
            &payload_array_aud,
            PkiSignatureAlgorithm::Ed25519,
            &oidc_ed25519_pk,
            true,
        );
        assert!(
            verifier
                .authenticate(
                    WorkloadIdentityCredential::OidcJwt {
                        compact_jws: &bad_sig_jws,
                        expected_audience: "munio-secrets",
                    },
                    ta.clone(),
                    workload.clone(),
                )
                .is_err()
        );
        let alg_mismatch_jws = build_signed_oidc_jwt_raw(
            "{\"alg\":\"ML-DSA-65\",\"kid\":\"k-ed\"}",
            &payload_array_aud,
            PkiSignatureAlgorithm::MlDsa65,
            &oidc_ed25519_pk,
            false,
        );
        assert!(
            verifier
                .authenticate(
                    WorkloadIdentityCredential::OidcJwt {
                        compact_jws: &alg_mismatch_jws,
                        expected_audience: "munio-secrets",
                    },
                    ta.clone(),
                    workload.clone(),
                )
                .is_err()
        );
        let unknown_kid_jws = build_signed_oidc_jwt_raw(
            "{\"alg\":\"EdDSA\",\"kid\":\"unknown\"}",
            &payload_array_aud,
            PkiSignatureAlgorithm::Ed25519,
            &oidc_ed25519_pk,
            false,
        );
        assert!(
            verifier
                .authenticate(
                    WorkloadIdentityCredential::OidcJwt {
                        compact_jws: &unknown_kid_jws,
                        expected_audience: "munio-secrets",
                    },
                    ta.clone(),
                    workload.clone(),
                )
                .is_err()
        );
        let future_nbf_jws = build_signed_oidc_jwt_raw(
            valid_hdr,
            &format!(
                "{{\"iss\":\"https://idp.munio.example\",\"sub\":\"system:serviceaccount:core:api\",\"aud\":\"munio-secrets\",\"jti\":\"future-nbf-1\",\"exp\":{exp},\"nbf\":{}}}",
                TEST_ISSUED_AT + 1
            ),
            PkiSignatureAlgorithm::Ed25519,
            &oidc_ed25519_pk,
            false,
        );
        assert_eq!(
            verifier
                .authenticate(
                    WorkloadIdentityCredential::OidcJwt {
                        compact_jws: &future_nbf_jws,
                        expected_audience: "munio-secrets",
                    },
                    ta.clone(),
                    workload.clone(),
                )
                .err(),
            Some(SecretsError::LeaseExpired)
        );
        let future_iat_jws = build_signed_oidc_jwt_raw(
            valid_hdr,
            &format!(
                "{{\"iss\":\"https://idp.munio.example\",\"sub\":\"system:serviceaccount:core:api\",\"aud\":\"munio-secrets\",\"jti\":\"future-iat-1\",\"exp\":{exp},\"iat\":{}}}",
                TEST_ISSUED_AT + 1
            ),
            PkiSignatureAlgorithm::Ed25519,
            &oidc_ed25519_pk,
            false,
        );
        assert!(
            verifier
                .authenticate(
                    WorkloadIdentityCredential::OidcJwt {
                        compact_jws: &future_iat_jws,
                        expected_audience: "munio-secrets",
                    },
                    ta.clone(),
                    workload.clone(),
                )
                .is_err()
        );
        for (bad_hdr, bad_pay) in [
            (
                "{\"alg\":\"none\",\"kid\":\"k-ed\"}",
                payload_array_aud.as_str(),
            ),
            (
                "{\"alg\":\"EdDSA\",\"kid\":\"k-ed\",\"typ\":\"JWE\"}",
                payload_array_aud.as_str(),
            ),
            (
                "{\"alg\":\"EdDSA\",\"kid\":\"k-ed\",\"crit\":[\"exp\"]}",
                payload_array_aud.as_str(),
            ),
            (
                "{\"alg\":\"EdDSA\",\"alg\":\"EdDSA\",\"kid\":\"k-ed\"}",
                payload_array_aud.as_str(),
            ),
            (
                valid_hdr,
                "{\"iss\":\"https://idp.munio.example\",\"iss\":\"https://idp.munio.example\",\"sub\":\"s\",\"aud\":\"munio-secrets\",\"exp\":9999999999}",
            ),
            (
                valid_hdr,
                "{\"iss\":\"https://idp.munio.example\",\"sub\":\"s\",\"aud\":[],\"exp\":9999999999}",
            ),
            (
                valid_hdr,
                "{\"iss\":\"https://idp.munio.example\",\"sub\":\"s\",\"aud\":[\"\"],\"exp\":9999999999}",
            ),
        ] {
            let bad_jws = build_signed_oidc_jwt_raw(
                bad_hdr,
                bad_pay,
                PkiSignatureAlgorithm::Ed25519,
                &oidc_ed25519_pk,
                false,
            );
            assert!(
                verifier
                    .authenticate(
                        WorkloadIdentityCredential::OidcJwt {
                            compact_jws: &bad_jws,
                            expected_audience: "munio-secrets",
                        },
                        ta.clone(),
                        workload.clone(),
                    )
                    .is_err()
            );
        }
        for malformed_jws in ["", "only.two", "a.b.c.d", "a=.b.c", "a.bb.cc"] {
            assert!(
                verifier
                    .authenticate(
                        WorkloadIdentityCredential::OidcJwt {
                            compact_jws: malformed_jws,
                            expected_audience: "munio-secrets",
                        },
                        ta.clone(),
                        workload.clone(),
                    )
                    .is_err()
            );
        }
        // Unpadded base64url exact non-zero trailing bit checks.
        assert!(decode_base64url_nopad(b"").is_err());
        assert!(decode_base64url_nopad(b"A").is_err());
        assert!(decode_base64url_nopad(b"AB").is_err()); // 2-char tail with non-zero lower 4 bits
        assert!(decode_base64url_nopad(b"AAB").is_err()); // 3-char tail with non-zero lower 2 bits
        assert_eq!(decode_base64url_nopad(b"AA")?.as_slice(), &[0]);
        assert_eq!(decode_base64url_nopad(b"AAA")?.as_slice(), &[0, 0]);

        // AppRole bootstrap + register_approle_identity + ResponseWrappedToken guards.
        let bootstrap = AppRoleBootstrap::new(
            ta.clone(),
            issuer_role.clone(),
            workload.clone(),
            60,
            1,
            600,
            BTreeSet::from([String::from("10.20.0.0/16")]),
        )?;
        let wrap_entropy = CounterEntropy::new(301);
        assert!(ResponseWrappedToken::from_bearer_slice(b"").is_err());
        let forged_handle = ResponseWrappedToken::from_bearer_token([0xDD; 32])?;
        assert!(
            forged_handle
                .unwrap_once(&wrap_store, &ta, &issuer_role, &workload)
                .is_err()
        );
        verifier.register_approle_identity(
            bootstrap,
            BTreeSet::from([spiffe_api.clone()]),
            default_test_purposes(),
            default_test_prefixes(),
        )?;
        let trusted_issuer = authorize_test_bootstrap_issuer(
            &mut verifier,
            &ta,
            &issuer_role,
            &workload,
            &FixedClock::new(TEST_ISSUED_AT),
        )?;
        let zero_entropy = FixedBytesEntropy::new([0u8; 32]);
        assert!(
            trusted_issuer
                .issue_wrapped_token(
                    &wrap_store,
                    &zero_entropy,
                    workload.clone(),
                    &clock,
                    60,
                    SecretMaterial::new(b"sid-1234567890123456".to_vec())?,
                )
                .is_err()
        );
        assert!(
            trusted_issuer
                .issue_wrapped_token(
                    &wrap_store,
                    &wrap_entropy,
                    issuer_role.clone(),
                    &clock,
                    60,
                    SecretMaterial::new(b"sid-1234567890123456".to_vec())?,
                )
                .is_err()
        );
        let wrapped =
            verifier.issue_approle_secret_id(&trusted_issuer, &workload, &wrap_entropy, 60)?;
        let mut dup_bearer = [0u8; RESPONSE_WRAP_TOKEN_BYTES];
        dup_bearer.copy_from_slice(wrapped.expose_bearer_token());
        let dup_entropy = FixedBytesEntropy::new(dup_bearer);
        assert!(
            trusted_issuer
                .issue_wrapped_token(
                    &wrap_store,
                    &dup_entropy,
                    workload.clone(),
                    &clock,
                    60,
                    SecretMaterial::new(b"sid-bound-spiffe-002".to_vec())?,
                )
                .is_err()
        );
        let approle_auth = verifier.authenticate(
            WorkloadIdentityCredential::AppRole {
                source_ip: peer_ip(IpAddr::V4(Ipv4Addr::new(10, 20, 1, 5)))?,
                wrapped_secret_id: &wrapped,
                expected_issuer: &issuer_role,
            },
            ta,
            workload,
        )?;
        assert_eq!(approle_auth.auth_class(), WorkloadAuthClass::AppRole);
        assert!(!approle_auth.is_runtime_workload_identity());
        assert_eq!(approle_auth.authenticated_spiffe_id(), None);
        assert!(approle_auth.authorized_spiffe_ids().contains(&spiffe_api));
        let approle_lease = IssuedLease::issue(approle_auth, "lease-approle-spiffe", 300)?;
        let caller = WorkloadCallerContext::from_lease(
            approle_lease,
            BTreeSet::from([SecretPurpose::TransportPki]),
            BTreeSet::from([String::from("pki")]),
        )?;
        assert!(caller.allowed_spiffe_ids().contains(&spiffe_api));

        Ok(())
    }

    #[test]
    fn lease_renewal_policy_upgrades_and_anti_escalation_invariants() -> TestResult {
        let ta = tenant_a()?;
        let workload = principal("svc-upgrade")?;
        let issuer_role = principal("svc-upgrade-issuer")?;
        let clock_t1 = FixedClock::new(TEST_ISSUED_AT + 100);
        let wrap_clock = AtomicClock::new(TEST_ISSUED_AT);
        let wrap_store = InMemoryWrapStore::new(&wrap_clock);

        let spiffe_a = ParsedSpiffeId::parse("spiffe://munio.example/ns/core/sa/api")?;
        let spiffe_b = ParsedSpiffeId::parse("spiffe://munio.example/ns/core/sa/worker")?;
        let spiffe_c = ParsedSpiffeId::parse("spiffe://munio.example/ns/core/sa/extra")?;

        let root_pk = [0xADu8; 32];
        let (root_pem, root_fp) = build_x509_v3_ca_cert_pem(
            PkiSignatureAlgorithm::Ed25519,
            &root_pk,
            "Upgrade Root CA",
            0x17,
            b"700101000000Z",
            0x17,
            b"491231235959Z",
            &[
                der_basic_constraints_ext(true, Some(0)),
                der_key_usage_ext(0x04),
            ],
        )?;
        let mut verifier = CryptographicWorkloadVerifier::new(
            &HmacSignatureVerifier,
            &wrap_store,
            Arc::new(wrap_clock.clone()),
        );
        verifier.register_spiffe_trust_domain(
            "munio.example",
            SpiffeTrustDomainConfig::new(
                root_fp,
                PkiSignatureAlgorithm::default_allowed(),
                BTreeSet::from([String::from("/ns/core")]),
                3_600,
            )?,
        )?;
        verifier.register_spiffe_identity(
            spiffe_a.clone(),
            ta.clone(),
            workload.clone(),
            default_test_purposes(),
            default_test_prefixes(),
        )?;
        verifier.register_spiffe_identity(
            spiffe_c.clone(),
            ta.clone(),
            workload.clone(),
            default_test_purposes(),
            default_test_prefixes(),
        )?;
        verifier.register_oidc_issuer(
            "https://idp.munio.example",
            OidcIssuerTrustConfig::new(
                BTreeSet::from([String::from("munio-secrets")]),
                BTreeMap::from([(
                    String::from("k1"),
                    OidcVerificationKey {
                        algorithm: PkiSignatureAlgorithm::Ed25519,
                        public_key_bytes: [0x91u8; 32].to_vec(),
                    },
                )]),
                BTreeMap::from([(
                    String::from("system:serviceaccount:core:api"),
                    WorkloadIdentityBinding::new(
                        ta.clone(),
                        workload.clone(),
                        BTreeSet::from([spiffe_a.clone()]),
                        default_test_purposes(),
                        default_test_prefixes(),
                    )?,
                )]),
                3_600,
            )?,
        )?;
        let bootstrap = AppRoleBootstrap::new(
            ta.clone(),
            issuer_role.clone(),
            workload.clone(),
            60,
            1,
            600,
            BTreeSet::from([String::from("10.20.0.0/16")]),
        )?;
        verifier.register_approle_identity(
            bootstrap,
            BTreeSet::from([spiffe_a.clone(), spiffe_b]),
            default_test_purposes(),
            default_test_prefixes(),
        )?;
        let wrap_entropy = CounterEntropy::new(401);
        let trusted_issuer = authorize_test_bootstrap_issuer(
            &mut verifier,
            &ta,
            &issuer_role,
            &workload,
            &FixedClock::new(TEST_ISSUED_AT),
        )?;
        let w0 = verifier.issue_approle_secret_id(&trusted_issuer, &workload, &wrap_entropy, 60)?;
        let auth0 = verifier.authenticate(
            WorkloadIdentityCredential::AppRole {
                source_ip: peer_ip(IpAddr::V4(Ipv4Addr::new(10, 20, 0, 1)))?,
                wrapped_secret_id: &w0,
                expected_issuer: &issuer_role,
            },
            ta.clone(),
            workload.clone(),
        )?;
        let mut lease = IssuedLease::issue(auth0, "lease-upgrade", 300)?;
        assert_eq!(lease.original_auth_class(), WorkloadAuthClass::AppRole);
        assert_eq!(lease.current_auth_class(), WorkloadAuthClass::AppRole);
        assert_eq!(lease.original_max_token_ttl_secs(), 600);

        let leaf_pk = [0x44u8; 32];
        let make_svid = |uri: &str| -> String {
            build_x509_v3_cert_pem_custom(
                &[0x09],
                0x17,
                b"700101000000Z",
                0x17,
                b"491231235959Z",
                "Upgrade Root CA",
                PkiSignatureAlgorithm::Ed25519,
                PkiSignatureAlgorithm::Ed25519,
                &leaf_pk,
                &root_pk,
                &[
                    der_basic_constraints_ext(false, None),
                    der_key_usage_ext(0x80),
                    der_san_ext(&[uri], None),
                    der_eku_ext(&[CertEku::ClientAuth, CertEku::ServerAuth]),
                ],
                false,
            )
        };
        let svid_a_pem = make_svid("spiffe://munio.example/ns/core/sa/api");
        let svid_c_pem = make_svid("spiffe://munio.example/ns/core/sa/extra");
        let ca_chain = vec![root_pem];
        let pop_entropy = CounterEntropy::new(811);

        // 1. Strict default renew() rejects AppRole -> SPIFFE switch.
        wrap_clock.set(TEST_ISSUED_AT + 100);
        let (_pop1_ch, pop1) =
            sign_spiffe_pop(&verifier, &pop_entropy, &svid_a_pem, &clock_t1, [0xB1; 32])?;
        let reauth_strict = verifier.authenticate(
            WorkloadIdentityCredential::SpiffeX509Svid {
                leaf_cert_pem: &svid_a_pem,
                ca_chain_pem: &ca_chain,
                proof_of_possession: pop1.as_proof(),
                observed_channel_binding: pop1.channel_binding,
            },
            ta.clone(),
            workload.clone(),
        )?;
        assert!(lease.renew(reauth_strict, 300).is_err());

        // 2. SPIFFE scope expansion ({spiffe_c} not subset of {spiffe_a, spiffe_b}) rejected.
        let (_pop2_ch, pop2) =
            sign_spiffe_pop(&verifier, &pop_entropy, &svid_c_pem, &clock_t1, [0xB2; 32])?;
        let reauth_expand = verifier.authenticate(
            WorkloadIdentityCredential::SpiffeX509Svid {
                leaf_cert_pem: &svid_c_pem,
                ca_chain_pem: &ca_chain,
                proof_of_possession: pop2.as_proof(),
                observed_channel_binding: pop2.channel_binding,
            },
            ta.clone(),
            workload.clone(),
        )?;
        assert!(
            lease
                .renew_with_policy(
                    reauth_expand,
                    300,
                    LeaseRenewalPolicy::AllowBootstrapUpgradeToRuntimeIdentity,
                )
                .is_err()
        );
        assert!(!lease.authorized_spiffe_ids().contains(&spiffe_c));

        // 3. TTL ceiling escalation (> original_max_token_ttl_secs 600) rejected.
        let (_pop3_ch, pop3) =
            sign_spiffe_pop(&verifier, &pop_entropy, &svid_a_pem, &clock_t1, [0xB3; 32])?;
        let reauth_ttl_esc = verifier.authenticate(
            WorkloadIdentityCredential::SpiffeX509Svid {
                leaf_cert_pem: &svid_a_pem,
                ca_chain_pem: &ca_chain,
                proof_of_possession: pop3.as_proof(),
                observed_channel_binding: pop3.channel_binding,
            },
            ta.clone(),
            workload.clone(),
        )?;
        assert!(
            lease
                .renew_with_policy(
                    reauth_ttl_esc,
                    601,
                    LeaseRenewalPolicy::AllowBootstrapUpgradeToRuntimeIdentity,
                )
                .is_err()
        );

        // 4. Valid one-way upgrade AppRole -> SPIFFE at ceiling 600 succeeds and narrows scope.
        let (_pop4_ch, pop4) =
            sign_spiffe_pop(&verifier, &pop_entropy, &svid_a_pem, &clock_t1, [0xB4; 32])?;
        let reauth_upgrade = verifier.authenticate(
            WorkloadIdentityCredential::SpiffeX509Svid {
                leaf_cert_pem: &svid_a_pem,
                ca_chain_pem: &ca_chain,
                proof_of_possession: pop4.as_proof(),
                observed_channel_binding: pop4.channel_binding,
            },
            ta.clone(),
            workload.clone(),
        )?;
        lease.renew_with_policy(
            reauth_upgrade,
            600,
            LeaseRenewalPolicy::AllowBootstrapUpgradeToRuntimeIdentity,
        )?;
        assert_eq!(lease.original_auth_class(), WorkloadAuthClass::AppRole);
        assert_eq!(
            lease.current_auth_class(),
            WorkloadAuthClass::SpiffeWorkloadApi
        );
        assert_eq!(lease.original_max_token_ttl_secs(), 600);
        assert_eq!(lease.authorized_spiffe_ids(), &BTreeSet::from([spiffe_a]));
        assert_eq!(lease.reauth_generation(), 2);

        // 5. Downgrade SPIFFE -> AppRole unconditionally rejected.
        wrap_clock.set(TEST_ISSUED_AT + 200);
        let w_down =
            verifier.issue_approle_secret_id(&trusted_issuer, &workload, &wrap_entropy, 60)?;
        let reauth_down = verifier.authenticate(
            WorkloadIdentityCredential::AppRole {
                source_ip: peer_ip(IpAddr::V4(Ipv4Addr::new(10, 20, 0, 2)))?,
                wrapped_secret_id: &w_down,
                expected_issuer: &issuer_role,
            },
            ta.clone(),
            workload.clone(),
        )?;
        assert!(
            lease
                .renew_with_policy(
                    reauth_down,
                    300,
                    LeaseRenewalPolicy::AllowBootstrapUpgradeToRuntimeIdentity,
                )
                .is_err()
        );

        // 6. Lateral swap SPIFFE -> OIDC unconditionally rejected.
        let oidc_jws = build_signed_oidc_jwt_raw(
            "{\"alg\":\"EdDSA\",\"kid\":\"k1\"}",
            &format!(
                "{{\"iss\":\"https://idp.munio.example\",\"sub\":\"system:serviceaccount:core:api\",\"aud\":\"munio-secrets\",\"jti\":\"lateral-swap-1\",\"iat\":{},\"exp\":{}}}",
                TEST_ISSUED_AT + 200,
                TEST_ISSUED_AT + 1_200
            ),
            PkiSignatureAlgorithm::Ed25519,
            &[0x91u8; 32],
            false,
        );
        let reauth_lateral = verifier.authenticate(
            WorkloadIdentityCredential::OidcJwt {
                compact_jws: &oidc_jws,
                expected_audience: "munio-secrets",
            },
            ta,
            workload,
        )?;
        assert!(
            lease
                .renew_with_policy(
                    reauth_lateral,
                    300,
                    LeaseRenewalPolicy::AllowBootstrapUpgradeToRuntimeIdentity,
                )
                .is_err()
        );

        Ok(())
    }

    #[test]
    fn pki_issuance_timing_window_size_caps_namedbitlist_and_unique_ids() -> TestResult {
        let ta = tenant_a()?;
        let (ca_pem, ca_spki_fp) = test_issuing_ca()?;

        // IssuanceTimingWindow monotonic construction and elapsed_secs.
        assert!(IssuanceTimingWindow::new(101, 100).is_err());
        let win = IssuanceTimingWindow::new(TEST_ISSUED_AT, TEST_ISSUED_AT + 15)?;
        assert_eq!(win.elapsed_secs(), 15);
        assert_eq!(
            IssuanceTimingWindow::exact(TEST_ISSUED_AT).elapsed_secs(),
            0
        );

        // Policy setter boundaries.
        let base_policy = PkiIssuancePolicy::new(
            "munio.example",
            BTreeSet::from([String::from("/ns/core")]),
            BTreeSet::from([CertEku::ClientAuth, CertEku::ServerAuth]),
            PkiSignatureAlgorithm::default_allowed(),
            3_600,
        )?;
        assert_eq!(
            base_policy.max_signing_delay_secs(),
            DEFAULT_MAX_SIGNING_DELAY_SECS
        );
        assert_eq!(
            base_policy.max_future_clock_skew_secs(),
            DEFAULT_MAX_FUTURE_CLOCK_SKEW_SECS
        );
        assert!(
            base_policy
                .clone()
                .with_max_signing_delay_secs(3_600)
                .is_err()
        );
        assert!(
            base_policy
                .clone()
                .with_max_future_clock_skew_secs(3_600)
                .is_err()
        );
        let custom_policy = base_policy
            .clone()
            .with_max_signing_delay_secs(20)?
            .with_max_future_clock_skew_secs(4)?;
        assert_eq!(custom_policy.max_signing_delay_secs(), 20);
        assert_eq!(custom_policy.max_future_clock_skew_secs(), 4);

        let uri = "spiffe://munio.example/ns/core/sa/api";
        let leaf_pk = [0x55u8; 32];
        let exts = vec![
            der_basic_constraints_ext(false, None),
            der_key_usage_ext(0x80),
            der_san_ext(&[uri], None),
            der_eku_ext(&[CertEku::ClientAuth, CertEku::ServerAuth]),
        ];
        let (csr_der, pub_fp) = build_pkcs10_csr_der(&leaf_pk, &exts, false)?;
        let csr_req = PkiCsrRequest {
            tenant_id: ta.clone(),
            requested_ttl_secs: 3_600,
            public_key_fingerprint: pub_fp,
            csr_der_bytes: csr_der,
        };
        // Leaf valid 2026-12-01T00:00:00Z .. 2026-12-01T01:00:00Z.
        let leaf_pem = build_x509_v3_cert_pem(
            &[0x11],
            0x17,
            b"261201000000Z",
            0x17,
            b"261201010000Z",
            &leaf_pk,
            &exts,
        );

        // Exact max signing delay (30s) accepted, 31s rejected.
        let delay_30 = IssuanceTimingWindow::new(TEST_ISSUED_AT, TEST_ISSUED_AT + 30)?;
        assert!(
            base_policy
                .verify_issued_leaf_certificate(
                    &csr_req,
                    &leaf_pem,
                    &ca_pem,
                    vec![ca_pem.clone()],
                    &PinnedCaTrustAnchor::IssuingCaCertSha256(ca_spki_fp),
                    "11",
                    Some(TEST_ISSUED_AT + 3_600),
                    1,
                    &HmacSignatureVerifier,
                    delay_30,
                )
                .is_ok()
        );
        let delay_31 = IssuanceTimingWindow::new(TEST_ISSUED_AT, TEST_ISSUED_AT + 31)?;
        assert!(
            base_policy
                .verify_issued_leaf_certificate(
                    &csr_req,
                    &leaf_pem,
                    &ca_pem,
                    vec![ca_pem.clone()],
                    &PinnedCaTrustAnchor::IssuingCaCertSha256(ca_spki_fp),
                    "11",
                    Some(TEST_ISSUED_AT + 3_600),
                    1,
                    &HmacSignatureVerifier,
                    delay_31,
                )
                .is_err()
        );

        // Forward clock skew +5s accepted, +6s rejected.
        let skew_5 = IssuanceTimingWindow::exact(TEST_ISSUED_AT - 5);
        assert!(
            base_policy
                .verify_issued_leaf_certificate(
                    &csr_req,
                    &leaf_pem,
                    &ca_pem,
                    vec![ca_pem.clone()],
                    &PinnedCaTrustAnchor::IssuingCaCertSha256(ca_spki_fp),
                    "11",
                    Some(TEST_ISSUED_AT + 3_600),
                    1,
                    &HmacSignatureVerifier,
                    skew_5,
                )
                .is_ok()
        );
        let skew_6 = IssuanceTimingWindow::exact(TEST_ISSUED_AT - 6);
        assert!(
            base_policy
                .verify_issued_leaf_certificate(
                    &csr_req,
                    &leaf_pem,
                    &ca_pem,
                    vec![ca_pem.clone()],
                    &PinnedCaTrustAnchor::IssuingCaCertSha256(ca_spki_fp),
                    "11",
                    Some(TEST_ISSUED_AT + 3_600),
                    1,
                    &HmacSignatureVerifier,
                    skew_6,
                )
                .is_err()
        );

        // OpenBaoProvider::issue_leaf_certificate captures pre/post clock via SteppingClock.
        let mut transport = StubTransport::healthy_openbao();
        transport.set_pki_sign_response(
            "/v1/pki/sign/munio-workload-leaf",
            &leaf_pem,
            &ca_pem,
            "11",
            i64::try_from(TEST_ISSUED_AT + 3_600)?,
        );
        let provider = OpenBaoProvider::new(transport, standard_openbao_qualification(2)?)?;
        let caller = caller_for(
            ta,
            &[SecretPurpose::TransportPki],
            &["pki"],
            &[uri],
            TEST_ISSUED_AT,
            600,
        )?;
        let ok_step_clock = SteppingClock::new(&[
            TEST_ISSUED_AT,
            TEST_ISSUED_AT,
            TEST_ISSUED_AT,
            TEST_ISSUED_AT + 30,
        ]);
        assert!(
            provider
                .issue_leaf_certificate(
                    &caller,
                    &base_policy,
                    &csr_req,
                    &HmacSignatureVerifier,
                    &ok_step_clock,
                )
                .is_ok()
        );
        let slow_step_clock = SteppingClock::new(&[
            TEST_ISSUED_AT,
            TEST_ISSUED_AT,
            TEST_ISSUED_AT,
            TEST_ISSUED_AT + 31,
        ]);
        assert!(matches!(
            provider.issue_leaf_certificate(
                &caller,
                &base_policy,
                &csr_req,
                &HmacSignatureVerifier,
                &slow_step_clock,
            ),
            Err(SecretsError::PkiConstraintViolation(_))
        ));

        // Pre-allocation PEM/DER caps (MAX_PKI_DER_BYTES = 64 KiB).
        let huge_pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            "A".repeat(MAX_PKI_PEM_BYTES + 4)
        );
        assert!(decode_pem(&huge_pem, "CERTIFICATE").is_err());
        let huge_der = vec![0x30; MAX_PKI_DER_BYTES + 1];
        assert!(parse_pkcs10_csr(&huge_der).is_err());
        assert!(parse_x509_v3_cert(&huge_der).is_err());
        assert!(parse_x509_v3_ca_cert(&huge_der).is_err());

        // KeyUsage X.690 §11.2.2 minimal NamedBitList enforcement.
        for (unused_bits, ku_bytes) in [
            (0u8, &[0x80u8][..]),
            (7u8, &[0x81u8][..]),
            (0u8, &[0x80u8, 0x00u8][..]),
            (0u8, &[0x00u8][..]),
            (8u8, &[0x80u8][..]),
        ] {
            let bad_ku_exts = vec![
                der_basic_constraints_ext(false, None),
                der_key_usage_ext_raw(unused_bits, ku_bytes, true),
                der_san_ext(&[uri], None),
                der_eku_ext(&[CertEku::ClientAuth, CertEku::ServerAuth]),
            ];
            let (bad_csr, _) = build_pkcs10_csr_der(&leaf_pk, &bad_ku_exts, false)?;
            assert!(parse_pkcs10_csr(&bad_csr).is_err());
        }

        // Deprecated X.509 v2 issuerUniqueID (0x81) and subjectUniqueID (0x82) rejected on both
        // leaf and CA certificates.
        let build_cert_with_unique_id = |unique_tag: u8, is_ca: bool| -> Vec<u8> {
            let cert_exts = if is_ca {
                vec![
                    der_basic_constraints_ext(true, Some(0)),
                    der_key_usage_ext(0x04),
                ]
            } else {
                exts.clone()
            };
            let version = der_tlv(0xA0, &der_int(&[0x02]));
            let serial = der_int(&[0x21]);
            let alg_id = der_alg_ed25519();
            let dn = der_dn("UniqueID");
            let validity = der_seq(&[
                der_tlv(0x17, b"261201000000Z"),
                der_tlv(0x17, b"261201010000Z"),
            ]);
            let spki = der_spki(&leaf_pk);
            let unique_id = der_tlv(unique_tag, &[0x00, 0xAA]);
            let exts_wrap = der_tlv(0xA3, &der_seq(&cert_exts));
            let tbs = der_seq(&[
                version,
                serial,
                alg_id.clone(),
                dn.clone(),
                validity,
                dn,
                spki,
                unique_id,
                exts_wrap,
            ]);
            let sig = HmacSignatureVerifier::sign("ed25519", &TEST_CA_PK, &tbs, None);
            der_seq(&[tbs, alg_id, der_bit_string(0, &sig)])
        };
        for tag in [0x81u8, 0x82u8] {
            let leaf_uid = build_cert_with_unique_id(tag, false);
            assert!(parse_x509_v3_cert(&leaf_uid).is_err());
            let ca_uid = build_cert_with_unique_id(tag, true);
            assert!(parse_x509_v3_ca_cert(&ca_uid).is_err());
        }

        // Non-critical CA BasicConstraints(cA=true) rejected per RFC 5280 §4.2.1.9.
        let non_crit_ca_exts = vec![
            der_basic_constraints_ext_with_critical(true, Some(0), false),
            der_key_usage_ext(0x04),
        ];
        let (non_crit_ca_pem, _) = build_x509_v3_ca_cert_pem(
            PkiSignatureAlgorithm::Ed25519,
            &TEST_CA_PK,
            "NonCrit CA",
            0x17,
            b"261201000000Z",
            0x17,
            b"261201010000Z",
            &non_crit_ca_exts,
        )?;
        let non_crit_ca_der = decode_pem(&non_crit_ca_pem, "CERTIFICATE")?;
        assert!(parse_x509_v3_ca_cert(&non_crit_ca_der).is_err());

        Ok(())
    }

    #[test]
    fn secret_exposure_surface_percent_encoding_and_arbitrary_jwt_delimiters() -> TestResult {
        let jwt = concat!(
            "eyJhbGciOiJFZERTQSJ9",
            ".",
            "eyJzdWIiOiJ1c2VyMTIzNDU2In0",
            ".",
            "signaturePayloadBytes123456"
        );
        for wrapped in [
            format!("<{jwt}>"),
            format!("({jwt})."),
            format!("https://api.example/cb?token={jwt}&next=1"),
            format!("`{jwt}`"),
            format!("[{jwt}]"),
            format!("...{jwt}..."),
        ] {
            assert!(
                reject_secret_in_surface(&wrapped).is_err(),
                "expected wrapped JWT to be rejected: {wrapped}"
            );
        }

        // Single and double percent-encoded secret markers rejected.
        for encoded in [
            "token=%68%76%73%2e1234567890abcdef",
            "token=%2568%2576%2573%252e1234567890abcdef",
            "%2d%2d%2d%2d%2dBEGIN%20PRIVATE%20KEY%2d%2d%2d%2d%2d",
            "%252d%252d%252d%252d%252dBEGIN%2520PRIVATE%2520KEY%252d%252d%252d%252d%252d",
            concat!(
                "hdr=%65%79JhbGciOiJFZERTQSJ9",
                ".",
                "eyJzdWIiOiJ1c2VyMTIzNDU2In0",
                ".",
                "signaturePayloadBytes123456"
            ),
            concat!(
                "hdr=%2565%2579JhbGciOiJFZERTQSJ9",
                ".",
                "eyJzdWIiOiJ1c2VyMTIzNDU2In0",
                ".",
                "signaturePayloadBytes123456"
            ),
        ] {
            assert!(
                reject_secret_in_surface(encoded).is_err(),
                "expected percent-encoded secret to be rejected: {encoded}"
            );
        }

        // Benign strings with percent signs, invalid %ZZ, non-ASCII %FF, or dotted identifiers pass.
        for benign in [
            "progress=100% done (50% cached) %ZZ %2 %FF",
            "secretref://openbao/01950000-0000-7000-8000-000000000001/application-secret/db/url",
            "normal.dotted.identifier.without.jwt.header",
        ] {
            reject_secret_in_surface(benign)?;
        }

        Ok(())
    }

    #[test]
    fn cryptographic_workload_verifier_svid_chain_and_oidc_error_branches() -> TestResult {
        let ta = tenant_a()?;
        let workload = principal("workload-branch-test")?;
        let clock = FixedClock::new(TEST_ISSUED_AT);
        let wrap_store = InMemoryWrapStore::new(&clock);
        let uri = "spiffe://munio.example/ns/core/sa/api";

        let root_pk = [0x93u8; 32];
        let inter_pk = [0x94u8; 32];
        let inter2_pk = [0x95u8; 32];
        let leaf_pk = [0x96u8; 32];
        let (root_pem, root_fp) = build_x509_v3_ca_cert_pem_signed(
            PkiSignatureAlgorithm::Ed25519,
            &root_pk,
            "SVID Branch Root",
            PkiSignatureAlgorithm::Ed25519,
            &root_pk,
            "SVID Branch Root",
            0x17,
            b"700101000000Z",
            0x17,
            b"491231235959Z",
            &[
                der_basic_constraints_ext(true, Some(1)),
                der_key_usage_ext(0x04),
            ],
            false,
        )?;
        let (inter_pem, inter_fp) = build_x509_v3_ca_cert_pem_signed(
            PkiSignatureAlgorithm::Ed25519,
            &inter_pk,
            "SVID Branch Inter",
            PkiSignatureAlgorithm::Ed25519,
            &root_pk,
            "SVID Branch Root",
            0x17,
            b"700101000000Z",
            0x17,
            b"491231235959Z",
            &[
                der_basic_constraints_ext(true, Some(0)),
                der_key_usage_ext(0x04),
            ],
            false,
        )?;

        let mut verifier = CryptographicWorkloadVerifier::new(
            &HmacSignatureVerifier,
            &wrap_store,
            Arc::new(clock),
        );
        verifier.register_spiffe_trust_domain(
            "munio.example",
            SpiffeTrustDomainConfig::new(
                root_fp,
                BTreeSet::from([PkiSignatureAlgorithm::Ed25519]),
                BTreeSet::from([String::from("/ns/core")]),
                3_600,
            )?,
        )?;
        verifier.register_spiffe_identity(
            ParsedSpiffeId::parse(uri)?,
            ta.clone(),
            workload.clone(),
            default_test_purposes(),
            default_test_prefixes(),
        )?;
        verifier.register_oidc_issuer(
            "https://idp.munio.example",
            OidcIssuerTrustConfig::new(
                BTreeSet::from([String::from("munio-secrets")]),
                BTreeMap::from([(
                    String::from(TEST_OIDC_KID),
                    OidcVerificationKey {
                        algorithm: PkiSignatureAlgorithm::Ed25519,
                        public_key_bytes: TEST_OIDC_PK.to_vec(),
                    },
                )]),
                BTreeMap::from([(
                    String::from("svc"),
                    WorkloadIdentityBinding::new(
                        ta.clone(),
                        workload.clone(),
                        BTreeSet::new(),
                        default_test_non_pki_purposes(),
                        default_test_prefixes(),
                    )?,
                )]),
                3_600,
            )?,
        )?;

        let leaf_exts = vec![
            der_basic_constraints_ext(false, None),
            der_key_usage_ext(0x80),
            der_san_ext(&[uri], None),
            der_eku_ext(&[CertEku::ClientAuth, CertEku::ServerAuth]),
        ];
        let valid_leaf_pem = build_x509_v3_cert_pem_custom(
            &[0x31],
            0x17,
            b"700101000000Z",
            0x17,
            b"491231235959Z",
            "SVID Branch Inter",
            PkiSignatureAlgorithm::Ed25519,
            PkiSignatureAlgorithm::Ed25519,
            &leaf_pk,
            &inter_pk,
            &leaf_exts,
            false,
        );
        let pop_entropy = CounterEntropy::new(821);
        let dummy_pop = valid_unverified_spiffe_pop(&verifier, &pop_entropy, [0xC2; 32])?;

        // Happy 2-CA chain exercises getters on VerifiedWorkloadAuth.
        let (_pop_ch, pop) =
            sign_spiffe_pop(&verifier, &pop_entropy, &valid_leaf_pem, &clock, [0xC1; 32])?;
        let auth = verifier.authenticate(
            WorkloadIdentityCredential::SpiffeX509Svid {
                leaf_cert_pem: &valid_leaf_pem,
                ca_chain_pem: &[inter_pem.clone(), root_pem.clone()],
                proof_of_possession: pop.as_proof(),
                observed_channel_binding: pop.channel_binding,
            },
            ta.clone(),
            workload.clone(),
        )?;
        assert_eq!(auth.tenant_id(), &ta);
        assert_eq!(auth.principal_id(), &workload);
        assert_eq!(auth.authenticated_at_secs(), TEST_ISSUED_AT);
        assert_eq!(auth.max_token_ttl_secs(), 3_600);
        assert_eq!(auth.auth_class(), WorkloadAuthClass::SpiffeWorkloadApi);
        assert!(auth.is_runtime_workload_identity());
        assert!(auth.authenticated_spiffe_id().is_some());
        assert_eq!(auth.authorized_spiffe_ids().len(), 1);

        // Invalid leaf DER inside valid PEM framing.
        let garbage_pem = "-----BEGIN CERTIFICATE-----\nAQIDBA==\n-----END CERTIFICATE-----\n";
        assert!(matches!(
            verifier.authenticate(
                WorkloadIdentityCredential::SpiffeX509Svid {
                    leaf_cert_pem: garbage_pem,
                    ca_chain_pem: std::slice::from_ref(&root_pem),
                    proof_of_possession: dummy_pop.as_proof(),
                    observed_channel_binding: dummy_pop.channel_binding,
                },
                ta.clone(),
                workload.clone(),
            ),
            Err(SecretsError::AuthPolicyViolation(
                "SPIFFE X.509-SVID leaf certificate is invalid"
            ))
        ));

        // Disallowed leaf signature algorithm (ML-DSA-65 under Ed25519-only domain).
        let ecdsa_leaf_pem = build_x509_v3_cert_pem_custom(
            &[0x32],
            0x17,
            b"700101000000Z",
            0x17,
            b"491231235959Z",
            "SVID Branch Inter",
            PkiSignatureAlgorithm::Ed25519,
            PkiSignatureAlgorithm::MlDsa65,
            &leaf_pk,
            &inter_pk,
            &leaf_exts,
            false,
        );
        assert!(matches!(
            verifier.authenticate(
                WorkloadIdentityCredential::SpiffeX509Svid {
                    leaf_cert_pem: &ecdsa_leaf_pem,
                    ca_chain_pem: &[inter_pem.clone(), root_pem.clone()],
                    proof_of_possession: dummy_pop.as_proof(),
                    observed_channel_binding: dummy_pop.channel_binding,
                },
                ta.clone(),
                workload.clone(),
            ),
            Err(SecretsError::AuthPolicyViolation(
                "leaf certificate signature algorithm is not permitted by policy"
            ))
        ));

        // Malformed CA PEM and invalid CA DER.
        assert!(matches!(
            verifier.authenticate(
                WorkloadIdentityCredential::SpiffeX509Svid {
                    leaf_cert_pem: &valid_leaf_pem,
                    ca_chain_pem: &[String::from("not-pem")],
                    proof_of_possession: dummy_pop.as_proof(),
                    observed_channel_binding: dummy_pop.channel_binding,
                },
                ta.clone(),
                workload.clone(),
            ),
            Err(SecretsError::AuthPolicyViolation(
                "SPIFFE X.509-SVID CA chain PEM is malformed"
            ))
        ));
        assert!(matches!(
            verifier.authenticate(
                WorkloadIdentityCredential::SpiffeX509Svid {
                    leaf_cert_pem: &valid_leaf_pem,
                    ca_chain_pem: &[String::from(garbage_pem), root_pem.clone()],
                    proof_of_possession: dummy_pop.as_proof(),
                    observed_channel_binding: dummy_pop.channel_binding,
                },
                ta.clone(),
                workload.clone(),
            ),
            Err(SecretsError::AuthPolicyViolation(
                "SPIFFE X.509-SVID CA certificate is invalid"
            ))
        ));

        // Disallowed CA signature algorithm.
        let mldsa_inter_pk = vec![0x22u8; PkiSignatureAlgorithm::MlDsa65.public_key_len()];
        let mldsa_root_pk = vec![0x11u8; PkiSignatureAlgorithm::MlDsa65.public_key_len()];
        let (ecdsa_ca_pem, _) = build_x509_v3_ca_cert_pem_signed(
            PkiSignatureAlgorithm::MlDsa65,
            &mldsa_inter_pk,
            "SVID Branch Inter",
            PkiSignatureAlgorithm::MlDsa65,
            &mldsa_root_pk,
            "SVID Branch Root",
            0x17,
            b"700101000000Z",
            0x17,
            b"491231235959Z",
            &[
                der_basic_constraints_ext(true, Some(0)),
                der_key_usage_ext(0x04),
            ],
            false,
        )?;
        assert!(matches!(
            verifier.authenticate(
                WorkloadIdentityCredential::SpiffeX509Svid {
                    leaf_cert_pem: &valid_leaf_pem,
                    ca_chain_pem: &[ecdsa_ca_pem, root_pem.clone()],
                    proof_of_possession: dummy_pop.as_proof(),
                    observed_channel_binding: dummy_pop.channel_binding,
                },
                ta.clone(),
                workload.clone(),
            ),
            Err(SecretsError::AuthPolicyViolation(
                "CA chain certificate signature algorithm is not permitted by policy"
            ))
        ));

        // Expired CA certificate.
        let (expired_ca_pem, _) = build_x509_v3_ca_cert_pem_signed(
            PkiSignatureAlgorithm::Ed25519,
            &inter_pk,
            "SVID Branch Inter",
            PkiSignatureAlgorithm::Ed25519,
            &root_pk,
            "SVID Branch Root",
            0x17,
            b"200101000000Z",
            0x17,
            b"210101000000Z",
            &[
                der_basic_constraints_ext(true, Some(0)),
                der_key_usage_ext(0x04),
            ],
            false,
        )?;
        assert!(matches!(
            verifier.authenticate(
                WorkloadIdentityCredential::SpiffeX509Svid {
                    leaf_cert_pem: &valid_leaf_pem,
                    ca_chain_pem: &[expired_ca_pem, root_pem.clone()],
                    proof_of_possession: dummy_pop.as_proof(),
                    observed_channel_binding: dummy_pop.channel_binding,
                },
                ta.clone(),
                workload.clone(),
            ),
            Err(SecretsError::LeaseExpired)
        ));

        // Leaf issuer mismatch with issuing CA subject.
        assert!(matches!(
            verifier.authenticate(
                WorkloadIdentityCredential::SpiffeX509Svid {
                    leaf_cert_pem: &valid_leaf_pem,
                    ca_chain_pem: std::slice::from_ref(&root_pem),
                    proof_of_possession: dummy_pop.as_proof(),
                    observed_channel_binding: dummy_pop.channel_binding,
                },
                ta.clone(),
                workload.clone(),
            ),
            Err(SecretsError::AuthPolicyViolation(
                "leaf certificate issuer DN does not match issuing CA subject DN"
            ))
        ));

        // pathLenConstraint violation (3-cert chain where intermediate has pathLen=0 and root has pathLen=1).
        let (inter2_pem, _) = build_x509_v3_ca_cert_pem_signed(
            PkiSignatureAlgorithm::Ed25519,
            &inter2_pk,
            "SVID Branch Inter2",
            PkiSignatureAlgorithm::Ed25519,
            &inter_pk,
            "SVID Branch Inter",
            0x17,
            b"700101000000Z",
            0x17,
            b"491231235959Z",
            &[
                der_basic_constraints_ext(true, Some(0)),
                der_key_usage_ext(0x04),
            ],
            false,
        )?;
        let leaf_under_inter2 = build_x509_v3_cert_pem_custom(
            &[0x33],
            0x17,
            b"700101000000Z",
            0x17,
            b"491231235959Z",
            "SVID Branch Inter2",
            PkiSignatureAlgorithm::Ed25519,
            PkiSignatureAlgorithm::Ed25519,
            &leaf_pk,
            &inter2_pk,
            &leaf_exts,
            false,
        );
        assert!(matches!(
            verifier.authenticate(
                WorkloadIdentityCredential::SpiffeX509Svid {
                    leaf_cert_pem: &leaf_under_inter2,
                    ca_chain_pem: &[inter2_pem, inter_pem.clone(), root_pem.clone()],
                    proof_of_possession: dummy_pop.as_proof(),
                    observed_channel_binding: dummy_pop.channel_binding,
                },
                ta.clone(),
                workload.clone(),
            ),
            Err(SecretsError::AuthPolicyViolation(
                "CA chain exceeds parent CA BasicConstraints pathLenConstraint"
            ))
        ));

        // Intermediate issuer mismatch with parent subject (with pinned root so pre-parse pin passes).
        let (bad_issuer_inter_pem, _) = build_x509_v3_ca_cert_pem_signed(
            PkiSignatureAlgorithm::Ed25519,
            &inter_pk,
            "SVID Branch Inter",
            PkiSignatureAlgorithm::Ed25519,
            &root_pk,
            "Different Root",
            0x17,
            b"700101000000Z",
            0x17,
            b"491231235959Z",
            &[
                der_basic_constraints_ext(true, Some(0)),
                der_key_usage_ext(0x04),
            ],
            false,
        )?;
        assert!(matches!(
            verifier.authenticate(
                WorkloadIdentityCredential::SpiffeX509Svid {
                    leaf_cert_pem: &valid_leaf_pem,
                    ca_chain_pem: &[bad_issuer_inter_pem, root_pem.clone()],
                    proof_of_possession: dummy_pop.as_proof(),
                    observed_channel_binding: dummy_pop.channel_binding,
                },
                ta.clone(),
                workload.clone(),
            ),
            Err(SecretsError::AuthPolicyViolation(
                "CA chain certificate issuer DN does not match parent subject DN"
            ))
        ));

        // Intermediate signature verification failure (corrupted signature).
        let (bad_sig_inter_pem, _) = build_x509_v3_ca_cert_pem_signed(
            PkiSignatureAlgorithm::Ed25519,
            &inter_pk,
            "SVID Branch Inter",
            PkiSignatureAlgorithm::Ed25519,
            &root_pk,
            "SVID Branch Root",
            0x17,
            b"700101000000Z",
            0x17,
            b"491231235959Z",
            &[
                der_basic_constraints_ext(true, Some(0)),
                der_key_usage_ext(0x04),
            ],
            true,
        )?;
        assert!(matches!(
            verifier.authenticate(
                WorkloadIdentityCredential::SpiffeX509Svid {
                    leaf_cert_pem: &valid_leaf_pem,
                    ca_chain_pem: &[bad_sig_inter_pem, root_pem.clone()],
                    proof_of_possession: dummy_pop.as_proof(),
                    observed_channel_binding: dummy_pop.channel_binding,
                },
                ta.clone(),
                workload.clone(),
            ),
            Err(SecretsError::AuthPolicyViolation(
                "CA chain certificate cryptographic signature verification failed"
            ))
        ));

        // Root CA not self-issued (pin inter_fp so pre-parse root pin passes and reaches self-issued check).
        verifier.replace_spiffe_trust_domain(
            "munio.example",
            SpiffeTrustDomainConfig::new(
                inter_fp,
                BTreeSet::from([PkiSignatureAlgorithm::Ed25519]),
                BTreeSet::from([String::from("/ns/core")]),
                3_600,
            )?,
        )?;
        assert!(matches!(
            verifier.authenticate(
                WorkloadIdentityCredential::SpiffeX509Svid {
                    leaf_cert_pem: &valid_leaf_pem,
                    ca_chain_pem: std::slice::from_ref(&inter_pem),
                    proof_of_possession: dummy_pop.as_proof(),
                    observed_channel_binding: dummy_pop.channel_binding,
                },
                ta.clone(),
                workload.clone(),
            ),
            Err(SecretsError::AuthPolicyViolation(
                "CA chain trust anchor root must be self-issued"
            ))
        ));

        // Root CA self-signature verification failure (pin bad_self_root_fp so pre-parse root pin passes).
        let (bad_self_root_pem, bad_self_root_fp) = build_x509_v3_ca_cert_pem_signed(
            PkiSignatureAlgorithm::Ed25519,
            &inter_pk,
            "SVID Branch Inter",
            PkiSignatureAlgorithm::Ed25519,
            &inter_pk,
            "SVID Branch Inter",
            0x17,
            b"700101000000Z",
            0x17,
            b"491231235959Z",
            &[
                der_basic_constraints_ext(true, Some(0)),
                der_key_usage_ext(0x04),
            ],
            true,
        )?;
        verifier.replace_spiffe_trust_domain(
            "munio.example",
            SpiffeTrustDomainConfig::new(
                bad_self_root_fp,
                BTreeSet::from([PkiSignatureAlgorithm::Ed25519]),
                BTreeSet::from([String::from("/ns/core")]),
                3_600,
            )?,
        )?;
        assert!(matches!(
            verifier.authenticate(
                WorkloadIdentityCredential::SpiffeX509Svid {
                    leaf_cert_pem: &valid_leaf_pem,
                    ca_chain_pem: &[bad_self_root_pem],
                    proof_of_possession: dummy_pop.as_proof(),
                    observed_channel_binding: dummy_pop.channel_binding,
                },
                ta.clone(),
                workload.clone(),
            ),
            Err(SecretsError::AuthPolicyViolation(
                "self-signed root CA signature verification failed"
            ))
        ));

        // OIDC untrusted issuer and expired JWT.
        let untrusted_jwt = build_signed_oidc_jwt(
            "https://other.munio.example",
            "svc",
            "munio-secrets",
            TEST_ISSUED_AT - 10,
            None,
            TEST_ISSUED_AT + 600,
        );
        assert!(matches!(
            verifier.authenticate(
                WorkloadIdentityCredential::OidcJwt {
                    compact_jws: &untrusted_jwt,
                    expected_audience: "munio-secrets",
                },
                ta.clone(),
                workload.clone(),
            ),
            Err(SecretsError::AuthPolicyViolation(
                "OIDC JWT issuer is not trusted by verifier"
            ))
        ));
        let expired_jwt = build_signed_oidc_jwt(
            "https://idp.munio.example",
            "svc",
            "munio-secrets",
            TEST_ISSUED_AT - 10,
            None,
            TEST_ISSUED_AT,
        );
        assert!(matches!(
            verifier.authenticate(
                WorkloadIdentityCredential::OidcJwt {
                    compact_jws: &expired_jwt,
                    expected_audience: "munio-secrets",
                },
                ta,
                workload,
            ),
            Err(SecretsError::LeaseExpired)
        ));

        Ok(())
    }

    #[test]
    fn codec_auth_pki_and_reference_cap_and_boundary_invariants()
    -> Result<(), Box<dyn std::error::Error>> {
        // 1. AppRole IPv4-mapped IPv6 CIDR overlap boundaries (< 96, == 96, > 96, non-overlapping).
        let ta = tenant_a()?;
        let issuer = PrincipalId::parse("svc:approle-cidr-issuer")?;
        let consumer = PrincipalId::parse("svc:approle-cidr-check")?;
        for rejected_cidr in [
            "::/64",
            "::/80",
            "::ffff:0.0.0.0/96",
            "::ffff:192.0.2.0/120",
        ] {
            let err = AppRoleBootstrap::new(
                ta.clone(),
                issuer.clone(),
                consumer.clone(),
                60,
                1,
                600,
                BTreeSet::from([String::from(rejected_cidr)]),
            );
            assert!(
                matches!(
                    err,
                    Err(SecretsError::AuthPolicyViolation(
                        "AppRole allowed_cidrs must use canonical IPv4 prefixes instead of IPv4-mapped IPv6 prefixes"
                    ))
                ),
                "expected IPv4-mapped overlap rejection for {rejected_cidr}"
            );
        }
        for allowed_cidr in ["2001:db8::/64", "::fffe:0:0/96"] {
            assert!(
                AppRoleBootstrap::new(
                    ta.clone(),
                    issuer.clone(),
                    consumer.clone(),
                    60,
                    1,
                    600,
                    BTreeSet::from([String::from(allowed_cidr)]),
                )
                .is_ok(),
                "expected canonical IPv6 CIDR {allowed_cidr} to be accepted"
            );
        }

        // 2. SPIFFE path length and empty-path boundaries in PkiIssuancePolicy::new.
        let exact_max_path = format!("/{}", "a".repeat(MAX_SPIFFE_ID_LEN - 1));
        assert_eq!(exact_max_path.len(), MAX_SPIFFE_ID_LEN);
        let both_ekus = BTreeSet::from([CertEku::ServerAuth, CertEku::ClientAuth]);
        let ed_algs = BTreeSet::from([PkiSignatureAlgorithm::Ed25519]);
        assert!(
            PkiIssuancePolicy::new(
                "munio.example",
                BTreeSet::from([exact_max_path]),
                both_ekus.clone(),
                ed_algs.clone(),
                3600,
            )
            .is_ok()
        );
        for bad_path in [
            String::from("/"),
            format!("/{}", "a".repeat(MAX_SPIFFE_ID_LEN)),
            format!("/{}", "a".repeat(MAX_SPIFFE_ID_LEN + 1)),
        ] {
            assert!(
                PkiIssuancePolicy::new(
                    "munio.example",
                    BTreeSet::from([bad_path]),
                    both_ekus.clone(),
                    ed_algs.clone(),
                    3600,
                )
                .is_err()
            );
        }

        // 3. SPIFFE SVID CA chain length boundary (8 vs 9 vs 10) and CA not_before exact boundary,
        //    plus asymmetric OIDC expected_audience mismatch on both sides.
        let workload = PrincipalId::parse("svc:boundary-verifier")?;
        let exact_clock = FixedClock(TEST_ISSUED_AT);
        let root_pk = [0x61u8; 32];
        let (root_pem, root_spki) = build_x509_v3_ca_cert_pem_signed(
            PkiSignatureAlgorithm::Ed25519,
            &root_pk,
            "Boundary Root CA",
            PkiSignatureAlgorithm::Ed25519,
            &root_pk,
            "Boundary Root CA",
            0x17,
            b"261201000000Z", // exact TEST_ISSUED_AT (1_796_083_200)
            0x17,
            b"491231235959Z",
            &[
                der_basic_constraints_ext(true, Some(1)),
                der_key_usage_ext(0x04),
            ],
            false,
        )?;
        let leaf_pk = [0x62u8; 32];
        let leaf_exts = vec![
            der_basic_constraints_ext(false, None),
            der_key_usage_ext(0x80),
            der_san_ext(&["spiffe://munio.example/ns/core/sa/boundary"], None),
            der_eku_ext(&[CertEku::ClientAuth, CertEku::ServerAuth]),
        ];
        let leaf_pem = build_x509_v3_cert_pem_custom(
            &[0x01; 20], // exact RFC 5280 20-octet serial number
            0x17,
            b"261201000000Z", // nested within root not_before
            0x17,
            b"261201001000Z",
            "Boundary Root CA",
            PkiSignatureAlgorithm::Ed25519,
            PkiSignatureAlgorithm::Ed25519,
            &leaf_pk,
            &root_pk,
            &leaf_exts,
            false,
        );
        let wrap_clock = AtomicClock::new(TEST_ISSUED_AT);
        let wrap_store = InMemoryWrapStore::new(&wrap_clock);
        let mut verifier = CryptographicWorkloadVerifier::new(
            &HmacSignatureVerifier,
            &wrap_store,
            Arc::new(wrap_clock.clone()),
        );
        let boundary_spiffe = ParsedSpiffeId::parse("spiffe://munio.example/ns/core/sa/boundary")?;
        verifier.register_spiffe_trust_domain(
            "munio.example",
            SpiffeTrustDomainConfig::new(
                root_spki,
                BTreeSet::from([PkiSignatureAlgorithm::Ed25519]),
                BTreeSet::from([String::from("/ns/core/sa")]),
                600,
            )?,
        )?;
        verifier.register_spiffe_identity(
            boundary_spiffe.clone(),
            ta.clone(),
            workload.clone(),
            default_test_purposes(),
            default_test_prefixes(),
        )?;
        let oidc_keys = BTreeMap::from([(
            String::from("k1"),
            OidcVerificationKey {
                algorithm: PkiSignatureAlgorithm::Ed25519,
                public_key_bytes: vec![0x99u8; 32],
            },
        )]);
        verifier.register_oidc_issuer(
            "https://idp.munio.example",
            OidcIssuerTrustConfig::new(
                BTreeSet::from([String::from("munio-secrets")]),
                oidc_keys,
                BTreeMap::from([(
                    String::from("svc"),
                    WorkloadIdentityBinding::new(
                        ta.clone(),
                        workload.clone(),
                        BTreeSet::from([boundary_spiffe]),
                        default_test_purposes(),
                        default_test_prefixes(),
                    )?,
                )]),
                600,
            )?,
        )?;

        // Exact CA not_before == now_secs succeeds; now_secs == ca.not_before - 1 fails LeaseExpired.
        let pop_entropy = CounterEntropy::new(831);
        let (_pop_ch, pop) =
            sign_spiffe_pop(&verifier, &pop_entropy, &leaf_pem, &exact_clock, [0xD1; 32])?;
        let dummy_pop = valid_unverified_spiffe_pop(&verifier, &pop_entropy, [0xD2; 32])?;
        let _ = verifier.authenticate(
            WorkloadIdentityCredential::SpiffeX509Svid {
                leaf_cert_pem: &leaf_pem,
                ca_chain_pem: std::slice::from_ref(&root_pem),
                proof_of_possession: pop.as_proof(),
                observed_channel_binding: pop.channel_binding,
            },
            ta.clone(),
            workload.clone(),
        )?;
        wrap_clock.set(TEST_ISSUED_AT - 1);
        let before_ca_pop = valid_unverified_spiffe_pop(&verifier, &pop_entropy, [0xD3; 32])?;
        assert!(matches!(
            verifier.authenticate(
                WorkloadIdentityCredential::SpiffeX509Svid {
                    leaf_cert_pem: &leaf_pem,
                    ca_chain_pem: std::slice::from_ref(&root_pem),
                    proof_of_possession: before_ca_pop.as_proof(),
                    observed_channel_binding: before_ca_pop.channel_binding,
                },
                ta.clone(),
                workload.clone(),
            ),
            Err(SecretsError::LeaseExpired)
        ));
        wrap_clock.set(TEST_ISSUED_AT);

        // CA chain length boundary: 8 passes length gate; 9 and 10 fail length gate.
        let chain_8 = vec![root_pem.clone(); 8];
        let res_8 = verifier.authenticate(
            WorkloadIdentityCredential::SpiffeX509Svid {
                leaf_cert_pem: &leaf_pem,
                ca_chain_pem: &chain_8,
                proof_of_possession: dummy_pop.as_proof(),
                observed_channel_binding: dummy_pop.channel_binding,
            },
            ta.clone(),
            workload.clone(),
        );
        assert!(!matches!(
            res_8,
            Err(SecretsError::AuthPolicyViolation(
                "SPIFFE X.509-SVID CA chain must contain 1..=8 certificates"
            ))
        ));
        for len in [9usize, 10usize] {
            let over_chain = vec![root_pem.clone(); len];
            assert!(matches!(
                verifier.authenticate(
                    WorkloadIdentityCredential::SpiffeX509Svid {
                        leaf_cert_pem: &leaf_pem,
                        ca_chain_pem: &over_chain,
                        proof_of_possession: dummy_pop.as_proof(),
                        observed_channel_binding: dummy_pop.channel_binding,
                    },
                    ta.clone(),
                    workload.clone(),
                ),
                Err(SecretsError::AuthPolicyViolation(
                    "SPIFFE X.509-SVID CA chain must contain 1..=8 certificates"
                ))
            ));
        }

        // OIDC audience mismatch: (a) expected in issuer config, absent from JWT; (b) expected in JWT, absent from issuer config.
        let jwt_other_aud = build_signed_oidc_jwt(
            "https://idp.munio.example",
            "svc",
            "other-aud",
            TEST_ISSUED_AT - 10,
            None,
            TEST_ISSUED_AT + 600,
        );
        for expected_aud in ["munio-secrets", "other-aud"] {
            assert!(matches!(
                verifier.authenticate(
                    WorkloadIdentityCredential::OidcJwt {
                        compact_jws: &jwt_other_aud,
                        expected_audience: expected_aud,
                    },
                    ta.clone(),
                    workload.clone(),
                ),
                Err(SecretsError::AuthPolicyViolation(
                    "OIDC JWT audience does not match trusted expected_audience"
                ))
            ));
        }

        // 4. PEM / Base64 / DER / serial size cap exact boundaries.
        let exact_pem_err = decode_pem(&"X".repeat(MAX_PKI_PEM_BYTES), "CERTIFICATE");
        assert!(matches!(
            exact_pem_err,
            Err(SecretsError::PkiConstraintViolation("malformed PEM block"))
        ));
        for extra in [1usize, 2usize] {
            let over_pem_err = decode_pem(&"X".repeat(MAX_PKI_PEM_BYTES + extra), "CERTIFICATE");
            assert!(matches!(
                over_pem_err,
                Err(SecretsError::PkiConstraintViolation(
                    "PEM block exceeds maximum admitted size"
                ))
            ));
        }

        let max_der = vec![0u8; MAX_PKI_DER_BYTES];
        let max_der_pem = encode_pem("CERTIFICATE", &max_der);
        assert!(max_der_pem.len() <= MAX_PKI_PEM_BYTES);
        assert_eq!(
            decode_pem(&max_der_pem, "CERTIFICATE")?.len(),
            MAX_PKI_DER_BYTES
        );

        for extra_der in [1usize, 2usize] {
            let over_der_pem = encode_pem("CERTIFICATE", &vec![0u8; MAX_PKI_DER_BYTES + extra_der]);
            assert!(matches!(
                decode_pem(&over_der_pem, "CERTIFICATE"),
                Err(SecretsError::PkiConstraintViolation(
                    "decoded PEM DER payload exceeds maximum admitted size"
                ))
            ));
        }

        for extra_b64 in [1usize, 2usize] {
            let raw_b64 = "A".repeat(87_384 + extra_b64);
            let mut over_b64_pem = String::from("-----BEGIN CERTIFICATE-----\n");
            for chunk in raw_b64.as_bytes().chunks(64) {
                over_b64_pem.push_str(core::str::from_utf8(chunk)?);
                over_b64_pem.push('\n');
            }
            over_b64_pem.push_str("-----END CERTIFICATE-----\n");
            assert!(matches!(
                decode_pem(&over_b64_pem, "CERTIFICATE"),
                Err(SecretsError::PkiConstraintViolation(
                    "PEM base64 body exceeds maximum admitted size"
                ))
            ));
        }

        let exact_der_buf = vec![0x30u8; MAX_PKI_DER_BYTES];
        let exact_csr_res = parse_pkcs10_csr(&exact_der_buf);
        assert!(!matches!(
            exact_csr_res,
            Err(SecretsError::PkiConstraintViolation(
                "CSR DER payload exceeds maximum admitted size"
            ))
        ));
        for extra in [1usize, 2usize] {
            let over_der_buf = vec![0x30u8; MAX_PKI_DER_BYTES + extra];
            assert!(matches!(
                parse_pkcs10_csr(&over_der_buf),
                Err(SecretsError::PkiConstraintViolation(
                    "CSR DER payload exceeds maximum admitted size"
                ))
            ));
        }

        let exact_x509_res = parse_x509_v3_cert(&exact_der_buf);
        assert!(!matches!(
            exact_x509_res,
            Err(SecretsError::PkiConstraintViolation(
                "X.509 certificate DER payload exceeds maximum admitted size"
            ))
        ));
        for extra in [1usize, 2usize] {
            let over_der_buf = vec![0x30u8; MAX_PKI_DER_BYTES + extra];
            assert!(matches!(
                parse_x509_v3_cert(&over_der_buf),
                Err(SecretsError::PkiConstraintViolation(
                    "X.509 certificate DER payload exceeds maximum admitted size"
                ))
            ));
        }

        // Serial length boundaries: 20 octets accepted, 21 and 22 octets rejected.
        assert_eq!(
            parse_x509_v3_cert(&decode_pem(&leaf_pem, "CERTIFICATE")?)?
                .serial_hex_lower
                .len(),
            39
        );
        for bad_serial_len in [21usize, 22usize] {
            let bad_serial = vec![0x01u8; bad_serial_len];
            let bad_serial_pem = build_x509_v3_cert_pem_custom(
                &bad_serial,
                0x17,
                b"261130000000Z",
                0x17,
                b"261201001000Z",
                "Boundary Root CA",
                PkiSignatureAlgorithm::Ed25519,
                PkiSignatureAlgorithm::Ed25519,
                &leaf_pk,
                &root_pk,
                &leaf_exts,
                false,
            );
            assert!(matches!(
                parse_x509_v3_cert(&decode_pem(&bad_serial_pem, "CERTIFICATE")?),
                Err(SecretsError::PkiConstraintViolation(
                    "X.509 certificate serial number exceeds RFC 5280 20-octet maximum"
                ))
            ));
        }

        // normalize_serial_hex boundaries: 40 hex chars accepted, 41 and 42 rejected.
        assert_eq!(normalize_serial_hex(&"a".repeat(40))?.len(), 40);
        assert!(normalize_serial_hex(&"a".repeat(41)).is_err());
        assert!(normalize_serial_hex(&"a".repeat(42)).is_err());

        // 5. Base64url nopad round-trip across all tail lengths and invalid lengths.
        for sample in [
            &[0xFFu8][..],
            &[0xAB, 0xCD][..],
            &[0xFF, 0x00, 0xAB][..],
            &[0xDE, 0xAD, 0xBE, 0xEF, 0x5A][..],
        ] {
            let encoded = encode_base64url_nopad(sample);
            assert_eq!(
                decode_base64url_nopad(encoded.as_bytes())?.as_slice(),
                sample
            );
        }
        assert!(decode_base64url_nopad(b"").is_err());
        assert!(decode_base64url_nopad(b"A").is_err());
        assert!(decode_base64url_nopad(b"AAAAA").is_err());

        // 6. parse_oidc_compact_jws size & empty-segment boundaries.
        assert!(matches!(
            parse_oidc_compact_jws(""),
            Err(SecretsError::AuthPolicyViolation(
                "OIDC JWT length is empty or exceeds maximum admitted size"
            ))
        ));
        assert!(matches!(
            parse_oidc_compact_jws(&"a".repeat(MAX_OIDC_JWT_BYTES)),
            Err(SecretsError::AuthPolicyViolation(
                "malformed compact OIDC JWS token"
            ))
        ));
        for extra in [1usize, 2usize] {
            assert!(matches!(
                parse_oidc_compact_jws(&"a".repeat(MAX_OIDC_JWT_BYTES + extra)),
                Err(SecretsError::AuthPolicyViolation(
                    "OIDC JWT length is empty or exceeds maximum admitted size"
                ))
            ));
        }
        for bad_parts in ["a.b.c.d", ".bb.cc", "aa..cc", "aa.bb."] {
            assert!(matches!(
                parse_oidc_compact_jws(bad_parts),
                Err(SecretsError::AuthPolicyViolation(
                    "malformed compact OIDC JWS token"
                ))
            ));
        }

        // 7. Uppercase hex percent-decoding and trailing incomplete '%' boundaries in reference scanner.
        assert!(reject_secret_in_surface("token=%68%76%73%2Euppercase_hex_test").is_err());
        assert!(
            reject_secret_in_surface(
                "prefix=%2D%2D%2D%2D%2D%42%45%47%49%4E%20%50%52%49%56%41%54%45%20%4B%45%59%2D%2D%2D%2D%2D"
            )
            .is_err()
        );
        assert!(reject_secret_in_surface("safe-tail%4").is_ok());
        assert!(reject_secret_in_surface("safe-tail%").is_ok());

        Ok(())
    }

    #[test]
    fn workload_identity_binding_enforces_tenant_and_principal_across_all_methods() -> TestResult {
        let ta = tenant_a()?;
        let tb = tenant_b()?;
        let workload = principal("workload:api")?;
        let other_workload = principal("workload:other")?;
        let issuer = principal("workload:provisioner")?;
        let spiffe_api = ParsedSpiffeId::parse("spiffe://munio.example/ns/core/sa/api")?;
        let spiffe_extra = ParsedSpiffeId::parse("spiffe://munio.example/ns/core/sa/extra")?;

        // WorkloadIdentityBinding rejects nil tenant and exposes verified getters.
        assert!(matches!(
            WorkloadIdentityBinding::new(
                TenantId::nil(),
                workload.clone(),
                BTreeSet::new(),
                default_test_non_pki_purposes(),
                default_test_prefixes(),
            ),
            Err(SecretsError::AuthPolicyViolation(
                "workload identity binding tenant_id must not be nil"
            ))
        ));
        let binding = WorkloadIdentityBinding::new(
            ta.clone(),
            workload.clone(),
            BTreeSet::from([spiffe_api.clone()]),
            default_test_purposes(),
            default_test_prefixes(),
        )?;
        assert_eq!(binding.tenant_id(), &ta);
        assert_eq!(binding.principal_id(), &workload);
        assert_eq!(
            binding.authorized_spiffe_ids(),
            &BTreeSet::from([spiffe_api.clone()])
        );

        let wrap_clock = AtomicClock::new(TEST_ISSUED_AT);
        let wrap_store = InMemoryWrapStore::new(&wrap_clock);
        let mut verifier = CryptographicWorkloadVerifier::new(
            &HmacSignatureVerifier,
            &wrap_store,
            Arc::new(wrap_clock.clone()),
        );
        assert!(
            verifier
                .register_spiffe_identity(
                    spiffe_api.clone(),
                    TenantId::nil(),
                    workload.clone(),
                    default_test_purposes(),
                    default_test_prefixes(),
                )
                .is_err()
        );

        // 1. SPIFFE: unregistered identity, foreign tenant, foreign principal, exact match.
        let (root_pem, root_fp) = build_x509_v3_ca_cert_pem(
            PkiSignatureAlgorithm::Ed25519,
            &[0x19u8; 32],
            "Binding Root CA",
            0x17,
            b"261101000000Z",
            0x17,
            b"271201000000Z",
            &[
                der_basic_constraints_ext(true, Some(0)),
                der_key_usage_ext(0x04),
            ],
        )?;
        let leaf_pem = build_x509_v3_cert_pem_custom(
            &[0x61],
            0x17,
            b"261201000000Z",
            0x17,
            b"261201001000Z",
            "Binding Root CA",
            PkiSignatureAlgorithm::Ed25519,
            PkiSignatureAlgorithm::Ed25519,
            &[0x29u8; 32],
            &[0x19u8; 32],
            &[
                der_basic_constraints_ext(false, None),
                der_key_usage_ext(0x80),
                der_san_ext(&["spiffe://munio.example/ns/core/sa/api"], None),
                der_eku_ext(&[CertEku::ClientAuth, CertEku::ServerAuth]),
            ],
            false,
        );
        verifier.register_spiffe_trust_domain(
            "munio.example",
            SpiffeTrustDomainConfig::new(
                root_fp,
                PkiSignatureAlgorithm::default_allowed(),
                BTreeSet::from([String::from("/ns/core/sa")]),
                600,
            )?,
        )?;
        let clock = FixedClock::new(TEST_ISSUED_AT);
        let pop_entropy = CounterEntropy::new(901);

        // Unregistered SPIFFE identity fails closed after valid PoP.
        let (_ch_unreg, pop_unreg) =
            sign_spiffe_pop(&verifier, &pop_entropy, &leaf_pem, &clock, [0xDD; 32])?;
        assert!(matches!(
            verifier.authenticate(
                WorkloadIdentityCredential::SpiffeX509Svid {
                    leaf_cert_pem: &leaf_pem,
                    ca_chain_pem: std::slice::from_ref(&root_pem),
                    proof_of_possession: pop_unreg.as_proof(),
                    observed_channel_binding: pop_unreg.channel_binding,
                },
                ta.clone(),
                workload.clone(),
            ),
            Err(SecretsError::AuthPolicyViolation(
                "SPIFFE X.509-SVID identity is not registered with a verifier-owned tenant and principal binding"
            ))
        ));

        verifier.register_spiffe_identity(
            spiffe_api.clone(),
            ta.clone(),
            workload.clone(),
            default_test_purposes(),
            default_test_prefixes(),
        )?;
        // Foreign tenant fails TenantMismatch after valid PoP.
        let (_ch_tb, pop_tb) =
            sign_spiffe_pop(&verifier, &pop_entropy, &leaf_pem, &clock, [0xDE; 32])?;
        assert_eq!(
            verifier
                .authenticate(
                    WorkloadIdentityCredential::SpiffeX509Svid {
                        leaf_cert_pem: &leaf_pem,
                        ca_chain_pem: std::slice::from_ref(&root_pem),
                        proof_of_possession: pop_tb.as_proof(),
                        observed_channel_binding: pop_tb.channel_binding,
                    },
                    tb.clone(),
                    workload.clone(),
                )
                .err(),
            Some(SecretsError::TenantMismatch)
        );
        // Foreign principal fails AuthPolicyViolation after valid PoP.
        let (_ch_other, pop_other) =
            sign_spiffe_pop(&verifier, &pop_entropy, &leaf_pem, &clock, [0xDF; 32])?;
        assert!(matches!(
            verifier.authenticate(
                WorkloadIdentityCredential::SpiffeX509Svid {
                    leaf_cert_pem: &leaf_pem,
                    ca_chain_pem: std::slice::from_ref(&root_pem),
                    proof_of_possession: pop_other.as_proof(),
                    observed_channel_binding: pop_other.channel_binding,
                },
                ta.clone(),
                other_workload.clone(),
            ),
            Err(SecretsError::AuthPolicyViolation(
                "SPIFFE X.509-SVID identity is not bound to the requested principal"
            ))
        ));
        // Exact match with valid PoP succeeds.
        let (_ch, pop) = sign_spiffe_pop(&verifier, &pop_entropy, &leaf_pem, &clock, [0xE1; 32])?;
        let spiffe_auth = verifier.authenticate(
            WorkloadIdentityCredential::SpiffeX509Svid {
                leaf_cert_pem: &leaf_pem,
                ca_chain_pem: std::slice::from_ref(&root_pem),
                proof_of_possession: pop.as_proof(),
                observed_channel_binding: pop.channel_binding,
            },
            ta.clone(),
            workload.clone(),
        )?;
        assert_eq!(spiffe_auth.tenant_id(), &ta);
        assert_eq!(spiffe_auth.principal_id(), &workload);

        // 2. OIDC: empty subject_bindings rejected; unregistered sub, foreign tenant, foreign principal, exact match.
        let oidc_keys = BTreeMap::from([(
            String::from(TEST_OIDC_KID),
            OidcVerificationKey {
                algorithm: PkiSignatureAlgorithm::Ed25519,
                public_key_bytes: TEST_OIDC_PK.to_vec(),
            },
        )]);
        assert!(
            OidcIssuerTrustConfig::new(
                BTreeSet::from([String::from(TEST_OIDC_AUDIENCE)]),
                oidc_keys.clone(),
                BTreeMap::new(),
                600,
            )
            .is_err()
        );
        let oidc_cfg = OidcIssuerTrustConfig::new(
            BTreeSet::from([String::from(TEST_OIDC_AUDIENCE)]),
            oidc_keys,
            BTreeMap::from([(String::from(TEST_OIDC_SUBJECT), binding)]),
            600,
        )?;
        verifier.register_oidc_issuer(TEST_OIDC_ISSUER, oidc_cfg)?;

        let unbound_jwt = build_signed_oidc_jwt(
            TEST_OIDC_ISSUER,
            "system:serviceaccount:core:unregistered",
            TEST_OIDC_AUDIENCE,
            TEST_ISSUED_AT,
            Some(TEST_ISSUED_AT),
            TEST_ISSUED_AT + 300,
        );
        assert!(matches!(
            verifier.authenticate(
                WorkloadIdentityCredential::OidcJwt {
                    compact_jws: &unbound_jwt,
                    expected_audience: TEST_OIDC_AUDIENCE,
                },
                ta.clone(),
                workload.clone(),
            ),
            Err(SecretsError::AuthPolicyViolation(
                "OIDC JWT subject is not registered with a verifier-owned tenant and principal binding"
            ))
        ));

        let bound_jwt = build_signed_oidc_jwt(
            TEST_OIDC_ISSUER,
            TEST_OIDC_SUBJECT,
            TEST_OIDC_AUDIENCE,
            TEST_ISSUED_AT,
            Some(TEST_ISSUED_AT),
            TEST_ISSUED_AT + 300,
        );
        assert_eq!(
            verifier
                .authenticate(
                    WorkloadIdentityCredential::OidcJwt {
                        compact_jws: &bound_jwt,
                        expected_audience: TEST_OIDC_AUDIENCE,
                    },
                    tb.clone(),
                    workload.clone(),
                )
                .err(),
            Some(SecretsError::TenantMismatch)
        );
        assert!(matches!(
            verifier.authenticate(
                WorkloadIdentityCredential::OidcJwt {
                    compact_jws: &bound_jwt,
                    expected_audience: TEST_OIDC_AUDIENCE,
                },
                ta.clone(),
                other_workload.clone(),
            ),
            Err(SecretsError::AuthPolicyViolation(
                "OIDC JWT subject is not bound to the requested principal"
            ))
        ));
        let oidc_verified = verifier.authenticate(
            WorkloadIdentityCredential::OidcJwt {
                compact_jws: &bound_jwt,
                expected_audience: TEST_OIDC_AUDIENCE,
            },
            ta.clone(),
            workload.clone(),
        )?;
        assert_eq!(
            oidc_verified.authorized_spiffe_ids(),
            &BTreeSet::from([spiffe_api.clone()])
        );

        // 3. AppRole: policy nil tenant rejected, unregistered consumer role rejected, tenant mismatch
        //    on verifier-owned binding rejected, and verifier-owned SPIFFE scope enforced.
        let allowed_cidrs = BTreeSet::from([String::from("10.42.1.0/24")]);
        assert!(
            AppRoleBootstrap::new(
                TenantId::nil(),
                issuer.clone(),
                workload.clone(),
                300,
                1,
                600,
                allowed_cidrs.clone(),
            )
            .is_err()
        );
        let policy_a = AppRoleBootstrap::new(
            ta.clone(),
            issuer.clone(),
            workload.clone(),
            300,
            1,
            600,
            allowed_cidrs,
        )?;
        assert_eq!(policy_a.tenant_id(), &ta);

        let unreg_bootstrap_issuer =
            mint_standalone_bootstrap_issuer(&ta, &issuer, &workload, TEST_ISSUED_AT)?;
        let bind_entropy = CounterEntropy::new(501);
        let src_ip = peer_ip(IpAddr::V4(Ipv4Addr::new(10, 42, 1, 15)))?;

        // Unregistered AppRole consumer fails closed on both SecretID issuance and authentication.
        assert!(
            verifier
                .issue_approle_secret_id(&unreg_bootstrap_issuer, &workload, &bind_entropy, 60,)
                .is_err()
        );
        let tok_unreg = unreg_bootstrap_issuer.issue_wrapped_token(
            &wrap_store,
            &bind_entropy,
            workload.clone(),
            &clock,
            60,
            SecretMaterial::new(b"s1".to_vec())?,
        )?;
        assert!(matches!(
            verifier.authenticate(
                WorkloadIdentityCredential::AppRole {
                    source_ip: src_ip,
                    wrapped_secret_id: &tok_unreg,
                    expected_issuer: &issuer,
                },
                ta.clone(),
                workload.clone(),
            ),
            Err(SecretsError::AuthPolicyViolation(
                "AppRole consumer role is not registered with a verifier-owned policy"
            ))
        ));

        // Register AppRole consumer under tenant A with verifier-owned policy and spiffe_extra.
        verifier.register_approle_identity(
            policy_a,
            BTreeSet::from([spiffe_extra.clone()]),
            default_test_purposes(),
            default_test_prefixes(),
        )?;
        let bootstrap_issuer =
            authorize_test_bootstrap_issuer(&mut verifier, &ta, &issuer, &workload, &clock)?;
        let tok_reg_wrong_tenant =
            verifier.issue_approle_secret_id(&bootstrap_issuer, &workload, &bind_entropy, 60)?;
        // Registered tenant A != requested tenant B -> uniform response-wrapped binding mismatch.
        assert_eq!(
            verifier
                .authenticate(
                    WorkloadIdentityCredential::AppRole {
                        source_ip: src_ip,
                        wrapped_secret_id: &tok_reg_wrong_tenant,
                        expected_issuer: &issuer,
                    },
                    tb,
                    workload.clone(),
                )
                .err(),
            Some(SecretsError::AuthPolicyViolation(
                "response-wrapped token binding mismatch"
            ))
        );
        // Exact match redeems a fresh wrapped token and inherits verifier-owned SPIFFE scope.
        let tok_reg =
            verifier.issue_approle_secret_id(&bootstrap_issuer, &workload, &bind_entropy, 60)?;
        let approle_auth = verifier.authenticate(
            WorkloadIdentityCredential::AppRole {
                source_ip: src_ip,
                wrapped_secret_id: &tok_reg,
                expected_issuer: &issuer,
            },
            ta,
            workload,
        )?;
        assert_eq!(
            approle_auth.authorized_spiffe_ids(),
            &BTreeSet::from([spiffe_extra])
        );
        Ok(())
    }

    #[test]
    fn spiffe_pop_challenge_and_verification_hardening() -> TestResult {
        let ta = tenant_a()?;
        let workload = principal("workload:pop")?;
        let spiffe_id = ParsedSpiffeId::parse("spiffe://munio.example/ns/core/sa/pop")?;

        let wrap_clock = AtomicClock::new(TEST_ISSUED_AT);
        let wrap_store = InMemoryWrapStore::new(&wrap_clock);
        assert!(
            CryptographicWorkloadVerifier::new(
                &HmacSignatureVerifier,
                &wrap_store,
                Arc::new(wrap_clock.clone())
            )
            .with_max_pop_challenges(0)
            .is_err()
        );
        let mut verifier = CryptographicWorkloadVerifier::new(
            &HmacSignatureVerifier,
            &wrap_store,
            Arc::new(wrap_clock.clone()),
        )
        .with_max_pop_challenges(2)?;
        assert_eq!(DEFAULT_MAX_POP_CHALLENGES, 4_096);

        let (root_pem, root_fp) = build_x509_v3_ca_cert_pem(
            PkiSignatureAlgorithm::Ed25519,
            &[0x41u8; 32],
            "PoP Root CA",
            0x17,
            b"261101000000Z",
            0x17,
            b"271201000000Z",
            &[
                der_basic_constraints_ext(true, Some(0)),
                der_key_usage_ext(0x04),
            ],
        )?;
        let leaf_pk = [0x42u8; 32];
        let other_pk = [0x43u8; 32];
        let leaf_pem = build_x509_v3_cert_pem_custom(
            &[0x62],
            0x17,
            b"261201000000Z",
            0x17,
            b"261201001000Z",
            "PoP Root CA",
            PkiSignatureAlgorithm::Ed25519,
            PkiSignatureAlgorithm::Ed25519,
            &leaf_pk,
            &[0x41u8; 32],
            &[
                der_basic_constraints_ext(false, None),
                der_key_usage_ext(0x80),
                der_san_ext(&["spiffe://munio.example/ns/core/sa/pop"], None),
                der_eku_ext(&[CertEku::ClientAuth, CertEku::ServerAuth]),
            ],
            false,
        );
        let leaf_der = decode_pem(&leaf_pem, "CERTIFICATE")?;
        let leaf = parse_x509_v3_cert(&leaf_der)?;
        let leaf_spki_sha256 = try_sha256(leaf.spki_der)?;

        verifier.register_spiffe_trust_domain(
            "munio.example",
            SpiffeTrustDomainConfig::new(
                root_fp,
                PkiSignatureAlgorithm::default_allowed(),
                BTreeSet::from([String::from("/ns/core/sa")]),
                600,
            )?,
        )?;
        verifier.register_spiffe_identity(
            spiffe_id.clone(),
            ta.clone(),
            workload.clone(),
            default_test_purposes(),
            default_test_prefixes(),
        )?;

        // encode_spiffe_pop_preimage boundary checks.
        assert!(
            encode_spiffe_pop_preimage(
                &[0u8; 32],
                &[0xAA; 32],
                &leaf_spki_sha256,
                &spiffe_id,
                TEST_ISSUED_AT,
                TEST_ISSUED_AT + 10,
            )
            .is_err()
        );
        assert!(
            encode_spiffe_pop_preimage(
                &[0xAA; 32],
                &[0u8; 32],
                &leaf_spki_sha256,
                &spiffe_id,
                TEST_ISSUED_AT,
                TEST_ISSUED_AT + 10,
            )
            .is_err()
        );
        assert!(
            encode_spiffe_pop_preimage(
                &[0xAA; 32],
                &[0xBB; 32],
                &leaf_spki_sha256,
                &spiffe_id,
                TEST_ISSUED_AT,
                TEST_ISSUED_AT,
            )
            .is_err()
        );
        let pre1 = encode_spiffe_pop_preimage(
            &[0xAA; 32],
            &[0xBB; 32],
            &leaf_spki_sha256,
            &spiffe_id,
            TEST_ISSUED_AT,
            TEST_ISSUED_AT + 1,
        )?;
        let pre2 = encode_spiffe_pop_preimage(
            &[0xAA; 32],
            &[0xBB; 32],
            &leaf_spki_sha256,
            &spiffe_id,
            TEST_ISSUED_AT,
            TEST_ISSUED_AT + 2,
        )?;
        assert_ne!(pre1, pre2);

        let entropy = CounterEntropy::new(911);
        let zero_entropy = ConstantEntropy {
            byte: 0,
            fail: false,
        };
        let fail_entropy = ConstantEntropy {
            byte: 1,
            fail: true,
        };
        let fixed_entropy = ConstantEntropy {
            byte: 0x77,
            fail: false,
        };

        // issue_spiffe_pop_challenge validation and entropy checks.
        assert!(
            verifier
                .issue_spiffe_pop_challenge(&entropy, [0u8; 32], 10)
                .is_err()
        );
        assert!(
            verifier
                .issue_spiffe_pop_challenge(&entropy, [0x01; 32], 0)
                .is_err()
        );
        assert!(
            verifier
                .issue_spiffe_pop_challenge(
                    &entropy,
                    [0x01; 32],
                    MAX_SPIFFE_POP_CHALLENGE_TTL_SECS + 1,
                )
                .is_err()
        );
        wrap_clock.set(u64::MAX);
        assert!(
            verifier
                .issue_spiffe_pop_challenge(&entropy, [0x01; 32], 1)
                .is_err()
        );
        wrap_clock.set(TEST_ISSUED_AT);
        assert!(
            verifier
                .issue_spiffe_pop_challenge(&fail_entropy, [0x01; 32], 10)
                .is_err()
        );
        assert!(
            verifier
                .issue_spiffe_pop_challenge(&zero_entropy, [0x01; 32], 10)
                .is_err()
        );

        // Stateless challenge issuance does not allocate verifier replay state until verified PoP
        // consumption.
        let ch1 = verifier.issue_spiffe_pop_challenge(&fixed_entropy, [0x11; 32], 10)?;
        assert_eq!(ch1.challenge_nonce(), &[0x77; 32]);
        assert_eq!(ch1.channel_binding(), &[0x11; 32]);
        assert_eq!(ch1.issued_at_secs(), TEST_ISSUED_AT);
        assert_eq!(ch1.expires_at_secs(), TEST_ISSUED_AT + 10);
        let ch2 = verifier.issue_spiffe_pop_challenge(&entropy, [0x22; 32], 20)?;
        wrap_clock.set(TEST_ISSUED_AT + 10);
        let ch3 = verifier.issue_spiffe_pop_challenge(&entropy, [0x33; 32], 15)?;
        wrap_clock.set(TEST_ISSUED_AT);
        assert_eq!(verifier.pop_consumed_nonce_count()?, 0);

        // Sign ch2 with the leaf key and verify all negative and positive PoP paths.
        let ch2_preimage = encode_spiffe_pop_preimage(
            ch2.challenge_nonce(),
            ch2.channel_binding(),
            &leaf_spki_sha256,
            &spiffe_id,
            ch2.issued_at_secs(),
            ch2.expires_at_secs(),
        )?;
        let ch2_sig = HmacSignatureVerifier::sign(
            leaf.spki_algorithm.as_str(),
            &leaf_pk,
            &ch2_preimage,
            None,
        );
        let wrong_key_sig = HmacSignatureVerifier::sign(
            leaf.spki_algorithm.as_str(),
            &other_pk,
            &ch2_preimage,
            None,
        );

        // Unknown challenge nonce (fails stateless HMAC MAC verification).
        assert!(matches!(
            verifier.authenticate(
                WorkloadIdentityCredential::SpiffeX509Svid {
                    leaf_cert_pem: &leaf_pem,
                    ca_chain_pem: std::slice::from_ref(&root_pem),
                    proof_of_possession: SpiffeProofOfPossession {
                        challenge_nonce: [0x99; 32],
                        channel_binding: *ch2.channel_binding(),
                        issued_at_secs: ch2.issued_at_secs(),
                        expires_at_secs: ch2.expires_at_secs(),
                        challenge_mac: *ch2.challenge_mac(),
                        signature: &ch2_sig,
                    },
                    observed_channel_binding: *ch2.channel_binding(),
                },
                ta.clone(),
                workload.clone(),
            ),
            Err(SecretsError::AuthPolicyViolation(
                "SPIFFE X.509-SVID proof-of-possession challenge MAC verification failed"
            ))
        ));
        // Channel binding mismatch (fails stateless HMAC MAC verification).
        assert!(matches!(
            verifier.authenticate(
                WorkloadIdentityCredential::SpiffeX509Svid {
                    leaf_cert_pem: &leaf_pem,
                    ca_chain_pem: std::slice::from_ref(&root_pem),
                    proof_of_possession: SpiffeProofOfPossession {
                        challenge_nonce: *ch2.challenge_nonce(),
                        channel_binding: [0xEE; 32],
                        issued_at_secs: ch2.issued_at_secs(),
                        expires_at_secs: ch2.expires_at_secs(),
                        challenge_mac: *ch2.challenge_mac(),
                        signature: &ch2_sig,
                    },
                    observed_channel_binding: [0xEE; 32],
                },
                ta.clone(),
                workload.clone(),
            ),
            Err(SecretsError::AuthPolicyViolation(
                "SPIFFE X.509-SVID proof-of-possession challenge MAC verification failed"
            ))
        ));
        // Challenge used before issued_at (ch3 issued at t+10, used at t+9) -> LeaseExpired.
        wrap_clock.set(TEST_ISSUED_AT + 9);
        assert_eq!(
            verifier
                .authenticate(
                    WorkloadIdentityCredential::SpiffeX509Svid {
                        leaf_cert_pem: &leaf_pem,
                        ca_chain_pem: std::slice::from_ref(&root_pem),
                        proof_of_possession: SpiffeProofOfPossession::from_challenge(
                            &ch3, &ch2_sig,
                        ),
                        observed_channel_binding: *ch3.channel_binding(),
                    },
                    ta.clone(),
                    workload.clone(),
                )
                .err(),
            Some(SecretsError::LeaseExpired)
        );
        // Challenge used at exact expires_at (ch3 expires at t+25) -> LeaseExpired.
        wrap_clock.set(TEST_ISSUED_AT + 25);
        assert_eq!(
            verifier
                .authenticate(
                    WorkloadIdentityCredential::SpiffeX509Svid {
                        leaf_cert_pem: &leaf_pem,
                        ca_chain_pem: std::slice::from_ref(&root_pem),
                        proof_of_possession: SpiffeProofOfPossession::from_challenge(
                            &ch3, &ch2_sig,
                        ),
                        observed_channel_binding: *ch3.channel_binding(),
                    },
                    ta.clone(),
                    workload.clone(),
                )
                .err(),
            Some(SecretsError::LeaseExpired)
        );
        // Wrong signing key and empty signature rejected without consuming challenge.
        wrap_clock.set(TEST_ISSUED_AT);
        for (bad_sig, expected_msg) in [
            (
                &wrong_key_sig[..],
                "SPIFFE X.509-SVID proof-of-possession signature verification failed",
            ),
            (
                &[][..],
                "SPIFFE X.509-SVID proof-of-possession signature must not be empty",
            ),
        ] {
            assert_eq!(
                verifier
                    .authenticate(
                        WorkloadIdentityCredential::SpiffeX509Svid {
                            leaf_cert_pem: &leaf_pem,
                            ca_chain_pem: std::slice::from_ref(&root_pem),
                            proof_of_possession: SpiffeProofOfPossession::from_challenge(
                                &ch2, bad_sig,
                            ),
                            observed_channel_binding: *ch2.channel_binding(),
                        },
                        ta.clone(),
                        workload.clone(),
                    )
                    .err(),
                Some(SecretsError::AuthPolicyViolation(expected_msg))
            );
        }
        // Valid signature at exact last valid second (expires_at - 1) succeeds.
        wrap_clock.set(TEST_ISSUED_AT + 19);
        let _auth = verifier.authenticate(
            WorkloadIdentityCredential::SpiffeX509Svid {
                leaf_cert_pem: &leaf_pem,
                ca_chain_pem: std::slice::from_ref(&root_pem),
                proof_of_possession: SpiffeProofOfPossession::from_challenge(&ch2, &ch2_sig),
                observed_channel_binding: *ch2.channel_binding(),
            },
            ta.clone(),
            workload.clone(),
        )?;
        // Replaying the same valid PoP fails closed (single-use consumption).
        assert!(matches!(
            verifier.authenticate(
                WorkloadIdentityCredential::SpiffeX509Svid {
                    leaf_cert_pem: &leaf_pem,
                    ca_chain_pem: std::slice::from_ref(&root_pem),
                    proof_of_possession: SpiffeProofOfPossession::from_challenge(&ch2, &ch2_sig),
                    observed_channel_binding: *ch2.channel_binding(),
                },
                ta,
                workload,
            ),
            Err(SecretsError::AuthPolicyViolation(
                "SPIFFE X.509-SVID proof-of-possession challenge has already been consumed"
            ))
        ));
        Ok(())
    }

    #[test]
    fn in_memory_wrap_store_bounds_capacity_and_destroys_expired_payloads() -> TestResult {
        let ta = tenant_a()?;
        let issuer = principal("workload:wrap-issuer")?;
        let recipient = principal("workload:wrap-consumer")?;
        let bootstrap = mint_standalone_bootstrap_issuer(&ta, &issuer, &recipient, TEST_ISSUED_AT)?;

        let default_clock = FixedClock::new(TEST_ISSUED_AT);
        assert_eq!(
            InMemoryWrapStore::new(&default_clock).max_entries(),
            DEFAULT_MAX_WRAP_ENTRIES
        );
        assert!(InMemoryWrapStore::with_max_entries(&default_clock, 0).is_err());

        let store_clock = AtomicClock::new(TEST_ISSUED_AT);
        let store = InMemoryWrapStore::with_max_entries(&store_clock, 2)?;
        assert_eq!(store.max_entries(), 2);
        assert_eq!(store.entry_count()?, 0);
        assert_eq!(store.live_payload_count()?, 0);
        let entropy = CounterEntropy::new(601);

        let tok1 = bootstrap.issue_wrapped_token(
            &store,
            &entropy,
            recipient.clone(),
            &FixedClock::new(TEST_ISSUED_AT),
            30,
            SecretMaterial::new(b"secret-one".to_vec())?,
        )?;
        let tok2 = bootstrap.issue_wrapped_token(
            &store,
            &entropy,
            recipient.clone(),
            &FixedClock::new(TEST_ISSUED_AT),
            60,
            SecretMaterial::new(b"secret-two".to_vec())?,
        )?;
        assert_eq!(store.entry_count()?, 2);
        assert_eq!(store.live_payload_count()?, 2);

        // At capacity (2/2) while both entries are unexpired, registering a third fails closed.
        store_clock.set(TEST_ISSUED_AT + 29);
        assert!(matches!(
            bootstrap.issue_wrapped_token(
                &store,
                &entropy,
                recipient.clone(),
                &FixedClock::new(TEST_ISSUED_AT + 29),
                30,
                SecretMaterial::new(b"secret-three".to_vec())?,
            ),
            Err(SecretsError::AuthPolicyViolation(
                "authoritative wrap store per-tenant capacity limit reached"
            ))
        ));
        assert_eq!(store.entry_count()?, 2);
        assert_eq!(store.live_payload_count()?, 2);

        // Redeeming tok2 leaves an unexpired Redeemed tombstone until its TTL expires.
        store_clock.set(TEST_ISSUED_AT + 10);
        let unwrapped_2 = tok2.unwrap_once(&store, &ta, &issuer, &recipient)?;
        assert_eq!(unwrapped_2.expose_bytes(), b"secret-two");
        assert_eq!(store.entry_count()?, 2);
        assert_eq!(store.live_payload_count()?, 1);
        store_clock.set(TEST_ISSUED_AT + 11);
        assert_eq!(
            tok2.unwrap_once(&store, &ta, &issuer, &recipient).err(),
            Some(SecretsError::TokenAlreadyUnwrapped)
        );
        // Unexpired redeemed tombstone still counts against capacity until TTL expiry.
        store_clock.set(TEST_ISSUED_AT + 29);
        assert!(matches!(
            bootstrap.issue_wrapped_token(
                &store,
                &entropy,
                recipient.clone(),
                &FixedClock::new(TEST_ISSUED_AT + 29),
                30,
                SecretMaterial::new(b"secret-three".to_vec())?,
            ),
            Err(SecretsError::AuthPolicyViolation(
                "authoritative wrap store per-tenant capacity limit reached"
            ))
        ));

        // Once tok1 expires at t+30, registering tok3 automatically reclaims the expired slot!
        store_clock.set(TEST_ISSUED_AT + 30);
        let tok3 = bootstrap.issue_wrapped_token(
            &store,
            &entropy,
            recipient.clone(),
            &FixedClock::new(TEST_ISSUED_AT + 30),
            60,
            SecretMaterial::new(b"secret-three".to_vec())?,
        )?;
        assert_eq!(store.entry_count()?, 2);
        assert_eq!(store.live_payload_count()?, 1);
        // Expired and reclaimed tok1 can no longer be unwrapped even if clock rolls back.
        store_clock.set(TEST_ISSUED_AT + 10);
        assert!(tok1.unwrap_once(&store, &ta, &issuer, &recipient).is_err());

        // Explicit purge_expired boundaries: t+59 reclaims 0, t+60 reclaims 1 (redeemed tok2 tombstone),
        // t+89 reclaims 0, t+90 reclaims 1 (live tok3), repeated purge reclaims 0.
        store_clock.set(TEST_ISSUED_AT + 59);
        assert_eq!(store.purge_expired()?, 0);
        assert_eq!(store.entry_count()?, 2);
        store_clock.set(TEST_ISSUED_AT + 60);
        assert_eq!(store.purge_expired()?, 1);
        assert_eq!(store.entry_count()?, 1);
        assert_eq!(store.live_payload_count()?, 1);
        store_clock.set(TEST_ISSUED_AT + 89);
        assert_eq!(store.purge_expired()?, 0);
        store_clock.set(TEST_ISSUED_AT + 90);
        assert_eq!(store.purge_expired()?, 1);
        assert_eq!(store.entry_count()?, 0);
        assert_eq!(store.live_payload_count()?, 0);
        assert_eq!(store.purge_expired()?, 0);
        drop(tok3);

        // Sustained issuance well beyond max_entries (12 tokens on max_entries=2) never deadlocks.
        for idx in 0..12u64 {
            let t = TEST_ISSUED_AT + 200 + idx * 40;
            store_clock.set(t);
            let loop_bootstrap = mint_standalone_bootstrap_issuer(&ta, &issuer, &recipient, t)?;
            let token = loop_bootstrap.issue_wrapped_token(
                &store,
                &entropy,
                recipient.clone(),
                &FixedClock::new(t),
                30,
                SecretMaterial::new(format!("sustained-{idx}").into_bytes())?,
            )?;
            store_clock.set(t + 5);
            let out = token.unwrap_once(&store, &ta, &issuer, &recipient)?;
            assert_eq!(out.expose_bytes(), format!("sustained-{idx}").as_bytes());
        }
        assert!(store.entry_count()? <= store.max_entries());
        Ok(())
    }

    #[test]
    fn spiffe_svid_enforces_shared_x509_chain_invariants() -> TestResult {
        let ta = tenant_a()?;
        let workload = principal("workload:chain")?;
        let spiffe_id = ParsedSpiffeId::parse("spiffe://munio.example/ns/core/sa/chain")?;
        let root_pk = [0x51u8; 32];
        let inter_pk = [0x52u8; 32];
        let leaf_pk = [0x53u8; 32];

        let (root_pem, root_fp) = build_x509_v3_ca_cert_pem(
            PkiSignatureAlgorithm::Ed25519,
            &root_pk,
            "Chain Root CA",
            0x17,
            b"261115000000Z",
            0x17,
            b"261215000000Z",
            &[
                der_basic_constraints_ext(true, Some(1)),
                der_key_usage_ext(0x04),
            ],
        )?;
        let (inter_pem, _) = build_x509_v3_ca_cert_pem_signed(
            PkiSignatureAlgorithm::Ed25519,
            &inter_pk,
            "Chain Inter CA",
            PkiSignatureAlgorithm::Ed25519,
            &root_pk,
            "Chain Root CA",
            0x17,
            b"261120000000Z",
            0x17,
            b"261210000000Z",
            &[
                der_basic_constraints_ext(true, Some(0)),
                der_key_usage_ext(0x04),
            ],
            false,
        )?;
        let leaf_exts = vec![
            der_basic_constraints_ext(false, None),
            der_key_usage_ext(0x80),
            der_san_ext(&["spiffe://munio.example/ns/core/sa/chain"], None),
            der_eku_ext(&[CertEku::ClientAuth, CertEku::ServerAuth]),
        ];

        let wrap_clock = AtomicClock::new(TEST_ISSUED_AT);
        let wrap_store = InMemoryWrapStore::new(&wrap_clock);
        let mut verifier = CryptographicWorkloadVerifier::new(
            &HmacSignatureVerifier,
            &wrap_store,
            Arc::new(wrap_clock.clone()),
        );
        verifier.register_spiffe_trust_domain(
            "munio.example",
            SpiffeTrustDomainConfig::new(
                root_fp,
                PkiSignatureAlgorithm::default_allowed(),
                BTreeSet::from([String::from("/ns/core/sa")]),
                600,
            )?,
        )?;
        verifier.register_spiffe_identity(
            spiffe_id,
            ta.clone(),
            workload.clone(),
            default_test_purposes(),
            default_test_prefixes(),
        )?;
        let pop_entropy = CounterEntropy::new(922);
        let dummy_pop = valid_unverified_spiffe_pop(&verifier, &pop_entropy, [0x71; 32])?;

        // 1. Leaf sig_alg != issuing CA SPKI alg (ML-DSA-65 sig under Ed25519 CA).
        let mismatch_alg_leaf = build_x509_v3_cert_pem_custom(
            &[0x71],
            0x17,
            b"261201000000Z",
            0x17,
            b"261201001000Z",
            "Chain Inter CA",
            PkiSignatureAlgorithm::Ed25519,
            PkiSignatureAlgorithm::MlDsa65,
            &leaf_pk,
            &inter_pk,
            &leaf_exts,
            false,
        );
        assert!(matches!(
            verifier.authenticate(
                WorkloadIdentityCredential::SpiffeX509Svid {
                    leaf_cert_pem: &mismatch_alg_leaf,
                    ca_chain_pem: &[inter_pem.clone(), root_pem.clone()],
                    proof_of_possession: dummy_pop.as_proof(),
                    observed_channel_binding: dummy_pop.channel_binding,
                },
                ta.clone(),
                workload.clone(),
            ),
            Err(SecretsError::AuthPolicyViolation(
                "leaf certificate signature algorithm does not match issuing CA key algorithm"
            ))
        ));

        // 2. Leaf reusing issuing CA SPKI rejected.
        let reused_spki_leaf = build_x509_v3_cert_pem_custom(
            &[0x72],
            0x17,
            b"261201000000Z",
            0x17,
            b"261201001000Z",
            "Chain Inter CA",
            PkiSignatureAlgorithm::Ed25519,
            PkiSignatureAlgorithm::Ed25519,
            &inter_pk,
            &inter_pk,
            &leaf_exts,
            false,
        );
        assert!(matches!(
            verifier.authenticate(
                WorkloadIdentityCredential::SpiffeX509Svid {
                    leaf_cert_pem: &reused_spki_leaf,
                    ca_chain_pem: &[inter_pem.clone(), root_pem.clone()],
                    proof_of_possession: dummy_pop.as_proof(),
                    observed_channel_binding: dummy_pop.channel_binding,
                },
                ta.clone(),
                workload.clone(),
            ),
            Err(SecretsError::AuthPolicyViolation(
                "leaf certificate must not reuse any CA public key in the chain"
            ))
        ));

        // 3. Leaf validity extending before or after issuing CA validity rejected.
        for (nb, na) in [
            (&b"261119000000Z"[..], &b"261201001000Z"[..]),
            (&b"261201000000Z"[..], &b"261211000000Z"[..]),
        ] {
            let outside_leaf = build_x509_v3_cert_pem_custom(
                &[0x73],
                0x17,
                nb,
                0x17,
                na,
                "Chain Inter CA",
                PkiSignatureAlgorithm::Ed25519,
                PkiSignatureAlgorithm::Ed25519,
                &leaf_pk,
                &inter_pk,
                &leaf_exts,
                false,
            );
            assert!(matches!(
                verifier.authenticate(
                    WorkloadIdentityCredential::SpiffeX509Svid {
                        leaf_cert_pem: &outside_leaf,
                        ca_chain_pem: &[inter_pem.clone(), root_pem.clone()],
                        proof_of_possession: dummy_pop.as_proof(),
                        observed_channel_binding: dummy_pop.channel_binding,
                    },
                    ta.clone(),
                    workload.clone(),
                ),
                Err(SecretsError::AuthPolicyViolation(
                    "leaf certificate validity window extends outside issuing CA validity"
                ))
            ));
        }

        let valid_leaf = build_x509_v3_cert_pem_custom(
            &[0x74],
            0x17,
            b"261201000000Z",
            0x17,
            b"261201001000Z",
            "Chain Inter CA",
            PkiSignatureAlgorithm::Ed25519,
            PkiSignatureAlgorithm::Ed25519,
            &leaf_pk,
            &inter_pk,
            &leaf_exts,
            false,
        );

        // 4. Intermediate sig_alg != parent root SPKI alg.
        let (alg_mismatch_inter, _) = build_x509_v3_ca_cert_pem_signed(
            PkiSignatureAlgorithm::Ed25519,
            &inter_pk,
            "Chain Inter CA",
            PkiSignatureAlgorithm::MlDsa65,
            &root_pk,
            "Chain Root CA",
            0x17,
            b"261120000000Z",
            0x17,
            b"261210000000Z",
            &[
                der_basic_constraints_ext(true, Some(0)),
                der_key_usage_ext(0x04),
            ],
            false,
        )?;
        assert!(matches!(
            verifier.authenticate(
                WorkloadIdentityCredential::SpiffeX509Svid {
                    leaf_cert_pem: &valid_leaf,
                    ca_chain_pem: &[alg_mismatch_inter, root_pem.clone()],
                    proof_of_possession: dummy_pop.as_proof(),
                    observed_channel_binding: dummy_pop.channel_binding,
                },
                ta.clone(),
                workload.clone(),
            ),
            Err(SecretsError::AuthPolicyViolation(
                "CA chain certificate signature algorithm does not match parent CA key algorithm"
            ))
        ));

        // 5. Intermediate reusing root SPKI rejected.
        let (dup_spki_inter, _) = build_x509_v3_ca_cert_pem_signed(
            PkiSignatureAlgorithm::Ed25519,
            &root_pk,
            "Chain Inter CA",
            PkiSignatureAlgorithm::Ed25519,
            &root_pk,
            "Chain Root CA",
            0x17,
            b"261120000000Z",
            0x17,
            b"261210000000Z",
            &[
                der_basic_constraints_ext(true, Some(0)),
                der_key_usage_ext(0x04),
            ],
            false,
        )?;
        let leaf_under_dup_inter = build_x509_v3_cert_pem_custom(
            &[0x75],
            0x17,
            b"261201000000Z",
            0x17,
            b"261201001000Z",
            "Chain Inter CA",
            PkiSignatureAlgorithm::Ed25519,
            PkiSignatureAlgorithm::Ed25519,
            &leaf_pk,
            &root_pk,
            &leaf_exts,
            false,
        );
        assert!(matches!(
            verifier.authenticate(
                WorkloadIdentityCredential::SpiffeX509Svid {
                    leaf_cert_pem: &leaf_under_dup_inter,
                    ca_chain_pem: &[dup_spki_inter, root_pem.clone()],
                    proof_of_possession: dummy_pop.as_proof(),
                    observed_channel_binding: dummy_pop.channel_binding,
                },
                ta.clone(),
                workload.clone(),
            ),
            Err(SecretsError::AuthPolicyViolation(
                "CA chain certificates must not reuse identical SubjectPublicKeyInfo"
            ))
        ));

        // 6. Intermediate validity extending outside root validity rejected.
        let (outside_inter, _) = build_x509_v3_ca_cert_pem_signed(
            PkiSignatureAlgorithm::Ed25519,
            &inter_pk,
            "Chain Inter CA",
            PkiSignatureAlgorithm::Ed25519,
            &root_pk,
            "Chain Root CA",
            0x17,
            b"261110000000Z",
            0x17,
            b"261210000000Z",
            &[
                der_basic_constraints_ext(true, Some(0)),
                der_key_usage_ext(0x04),
            ],
            false,
        )?;
        assert!(matches!(
            verifier.authenticate(
                WorkloadIdentityCredential::SpiffeX509Svid {
                    leaf_cert_pem: &valid_leaf,
                    ca_chain_pem: &[outside_inter, root_pem],
                    proof_of_possession: dummy_pop.as_proof(),
                    observed_channel_binding: dummy_pop.channel_binding,
                },
                ta.clone(),
                workload.clone(),
            ),
            Err(SecretsError::AuthPolicyViolation(
                "CA chain certificate validity extends outside parent CA validity"
            ))
        ));

        // 7. Self-signed root CA with sig_alg != root SPKI alg rejected (even when pinned).
        let (mismatched_root, mismatched_root_fp) = build_x509_v3_ca_cert_pem_signed(
            PkiSignatureAlgorithm::Ed25519,
            &inter_pk,
            "Chain Inter CA",
            PkiSignatureAlgorithm::MlDsa65,
            &inter_pk,
            "Chain Inter CA",
            0x17,
            b"261120000000Z",
            0x17,
            b"261210000000Z",
            &[
                der_basic_constraints_ext(true, Some(0)),
                der_key_usage_ext(0x04),
            ],
            false,
        )?;
        verifier.replace_spiffe_trust_domain(
            "munio.example",
            SpiffeTrustDomainConfig::new(
                mismatched_root_fp,
                BTreeSet::from([
                    PkiSignatureAlgorithm::Ed25519,
                    PkiSignatureAlgorithm::MlDsa65,
                ]),
                BTreeSet::from([String::from("/ns/core")]),
                3_600,
            )?,
        )?;
        assert!(matches!(
            verifier.authenticate(
                WorkloadIdentityCredential::SpiffeX509Svid {
                    leaf_cert_pem: &valid_leaf,
                    ca_chain_pem: &[mismatched_root],
                    proof_of_possession: dummy_pop.as_proof(),
                    observed_channel_binding: dummy_pop.channel_binding,
                },
                ta,
                workload,
            ),
            Err(SecretsError::AuthPolicyViolation(
                "self-signed root CA signature algorithm does not match its public key algorithm"
            ))
        ));
        Ok(())
    }

    #[test]
    fn storage_kek_ring_rejects_zero_reused_keks_and_unregistered_destruction_authorities()
    -> TestResult {
        let ta = tenant_a()?;
        let tb = tenant_b()?;
        let controls = StorageEncryptionControls::standard(86_400);

        let ring_clock = FixedClock::new(TEST_ISSUED_AT);
        // 1. All-zero initial KEK rejected fail-closed.
        assert!(matches!(
            StorageKekRing::new(
                ta.clone(),
                TEST_RING_INSTANCE_ID,
                "storage/tenant-a",
                Box::new(SecretBytes::from_array([0u8; 32])),
                controls,
                test_governance_trust_root("gov-k", 0x61)?,
                &ring_clock,
            ),
            Err(SecretsError::StorageConfigurationError(
                "storage KEK material must not be all-zero"
            ))
        ));

        let mut ring = StorageKekRing::new(
            ta.clone(),
            TEST_RING_INSTANCE_ID,
            "storage/tenant-a",
            Box::new(SecretBytes::from_array([0x11u8; 32])),
            controls,
            test_governance_trust_root("gov-k", 0x61)?,
            &ring_clock,
        )?;
        // All-zero rotation KEK rejected without mutating ring version.
        assert!(matches!(
            ring.rotate(Box::new(SecretBytes::from_array([0u8; 32])), &ring_clock),
            Err(SecretsError::StorageConfigurationError(
                "storage KEK material must not be all-zero"
            ))
        ));
        assert_eq!(ring.latest_version(), 1);
        assert_eq!(ring.version_state(1), Some(KeyLifecycleState::Active));

        // Reusing active v1 KEK rejected without mutating ring version.
        assert!(matches!(
            ring.rotate(Box::new(SecretBytes::from_array([0x11u8; 32])), &ring_clock),
            Err(SecretsError::StorageConfigurationError(
                "rotated storage KEK must not reuse an active or retained KEK version"
            ))
        ));
        assert_eq!(ring.latest_version(), 1);
        assert_eq!(ring.version_state(1), Some(KeyLifecycleState::Active));

        // Fresh v2 succeeds; reusing DecryptOnly v1 OR Active v2 both fail without mutating state.
        assert_eq!(
            ring.rotate(Box::new(SecretBytes::from_array([0x22u8; 32])), &ring_clock)?,
            2
        );
        assert_eq!(ring.version_state(1), Some(KeyLifecycleState::DecryptOnly));
        assert_eq!(ring.version_state(2), Some(KeyLifecycleState::Active));
        for reused in [[0x11u8; 32], [0x22u8; 32]] {
            assert!(matches!(
                ring.rotate(Box::new(SecretBytes::from_array(reused)), &ring_clock),
                Err(SecretsError::StorageConfigurationError(
                    "rotated storage KEK must not reuse an active or retained KEK version"
                ))
            ));
            assert_eq!(ring.latest_version(), 2);
            assert_eq!(ring.version_state(2), Some(KeyLifecycleState::Active));
        }
        advance_ring_min_decryption_version(&mut ring, 2, "chg-floor-zrk-1", 0x61)?;

        // 2. TenantKeyDestructionAuthority governance registration verification & role separation.
        let sig_suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let (approver_sign, approver_pub) = test_cosign_keypair(sig_suite, "app-k", 0x31);
        let (gov_sign, gov_pub) = test_cosign_keypair(sig_suite, "gov-k", 0x61);
        let gov_register =
            GovernanceTrustRootRegister::from_configured_entries(vec![GovernanceTrustRootEntry {
                root_epoch: 1,
                governance_suite: sig_suite,
                trusted_keys: gov_pub,
            }])?;
        let gov_root = gov_register.active_root();

        // Role-confusion: registration signed for EnvelopeAttestation is rejected for TenantApprover.
        let wrong_role_subject = encode_custody_authority_registration_subject(
            &ta,
            CustodyAuthorityRole::EnvelopeAttestation,
            &approver_pub,
            &gov_root.binding(),
            TEST_ISSUED_AT,
            TEST_ISSUED_AT + 86_400,
            1,
        )?;
        let wrong_role_att = sign_cosignature_envelope(
            SignatureDomain::CustodyAuthorityRegistration,
            sig_suite,
            &wrong_role_subject,
            &gov_sign,
            &HmacSignatureVerifier,
        )?;
        assert!(matches!(
            TenantKeyDestructionAuthority::from_governance_registration(
                ta.clone(),
                approver_pub.clone(),
                TEST_ISSUED_AT,
                TEST_ISSUED_AT + 86_400,
                1,
                TEST_ISSUED_AT,
                1,
                &wrong_role_att,
                gov_root,
                CryptoProfile::HybridDefenseInDepth,
                0,
                None,
                None,
                None,
                &HmacSignatureVerifier,
            ),
            Err(SecretsError::KeyRetirementUnapproved(
                "tenant key-destruction authority registration subject mismatch"
            ))
        ));

        // Nil tenant and empty keys rejected.
        assert!(
            TenantKeyDestructionAuthority::from_governance_registration(
                TenantId::nil(),
                approver_pub.clone(),
                TEST_ISSUED_AT,
                TEST_ISSUED_AT + 86_400,
                1,
                TEST_ISSUED_AT,
                1,
                &wrong_role_att,
                gov_root,
                CryptoProfile::HybridDefenseInDepth,
                0,
                None,
                None,
                None,
                &HmacSignatureVerifier,
            )
            .is_err()
        );

        // Governance suite not admitted for target crypto profile (hybrid governance root under Cnsa2_0).
        assert!(matches!(
            TenantKeyDestructionAuthority::from_governance_registration(
                ta.clone(),
                approver_pub.clone(),
                TEST_ISSUED_AT,
                TEST_ISSUED_AT + 86_400,
                1,
                TEST_ISSUED_AT,
                1,
                &wrong_role_att,
                gov_root,
                CryptoProfile::Cnsa2_0,
                0,
                None,
                None,
                None,
                &HmacSignatureVerifier,
            ),
            Err(SecretsError::KeyRetirementUnapproved(
                "governance trust root suite is not admitted for target crypto profile"
            ))
        ));

        // Forged governance registration signature rejected.
        let valid_subject = encode_custody_authority_registration_subject(
            &ta,
            CustodyAuthorityRole::TenantApprover,
            &approver_pub,
            &gov_root.binding(),
            TEST_ISSUED_AT,
            TEST_ISSUED_AT + 86_400,
            1,
        )?;
        let (rogue_gov_sign, _) = test_cosign_keypair(sig_suite, "gov-k", 0x99);
        let forged_att = sign_cosignature_envelope(
            SignatureDomain::CustodyAuthorityRegistration,
            sig_suite,
            &valid_subject,
            &rogue_gov_sign,
            &HmacSignatureVerifier,
        )?;
        assert!(matches!(
            TenantKeyDestructionAuthority::from_governance_registration(
                ta.clone(),
                approver_pub.clone(),
                TEST_ISSUED_AT,
                TEST_ISSUED_AT + 86_400,
                1,
                TEST_ISSUED_AT,
                1,
                &forged_att,
                gov_root,
                CryptoProfile::HybridDefenseInDepth,
                0,
                None,
                None,
                None,
                &HmacSignatureVerifier,
            ),
            Err(SecretsError::KeyRetirementUnapproved(
                "tenant key-destruction authority governance registration verification failed"
            ))
        ));

        // Valid governance registration exposes exact getters and enforces tenant binding on destroy.
        let valid_att = sign_cosignature_envelope(
            SignatureDomain::CustodyAuthorityRegistration,
            sig_suite,
            &valid_subject,
            &gov_sign,
            &HmacSignatureVerifier,
        )?;
        let authority_a = TenantKeyDestructionAuthority::from_governance_registration(
            ta.clone(),
            approver_pub.clone(),
            TEST_ISSUED_AT,
            TEST_ISSUED_AT + 86_400,
            1,
            TEST_ISSUED_AT,
            1,
            &valid_att,
            gov_root,
            CryptoProfile::HybridDefenseInDepth,
            0,
            None,
            None,
            None,
            &HmacSignatureVerifier,
        )?;
        assert_eq!(authority_a.tenant_id(), &ta);
        assert_eq!(authority_a.role(), CustodyAuthorityRole::TenantApprover);
        assert_eq!(authority_a.trust_root_binding(), gov_root.binding());
        assert_eq!(authority_a.trusted_keys(), approver_pub.as_slice());

        let authority_b = build_destruction_authority(tb, sig_suite, approver_pub, 0x61)?;
        let approval = sign_destruction_approval(
            &ta,
            ring.ring_genesis_fingerprint(),
            "storage/tenant-a",
            1,
            "chg-destroy-v1",
            true,
            true,
            &approver_sign,
        )?;
        // Foreign-tenant authority rejected with TenantMismatch.
        assert_eq!(
            ring.destroy_version(
                1,
                &approval,
                CryptoProfile::HybridDefenseInDepth,
                sig_suite,
                0,
                None,
                None,
                None,
                &authority_b,
                1,
                &HmacSignatureVerifier,
                &FixedClock::new(TEST_ISSUED_AT + 10),
            )
            .err(),
            Some(SecretsError::TenantMismatch)
        );
        assert_eq!(ring.version_state(1), Some(KeyLifecycleState::DecryptOnly));

        // Unregistered/different approver keys inside valid authority rejected.
        let (_, other_approver_pub) = test_cosign_keypair(sig_suite, "app-k", 0xB5);
        let wrong_keys_auth = build_destruction_authority(ta, sig_suite, other_approver_pub, 0x61)?;
        assert!(
            ring.destroy_version(
                1,
                &approval,
                CryptoProfile::HybridDefenseInDepth,
                sig_suite,
                0,
                None,
                None,
                None,
                &wrong_keys_auth,
                1,
                &HmacSignatureVerifier,
                &FixedClock::new(TEST_ISSUED_AT + 10),
            )
            .is_err()
        );

        // Governance-registered tenant-A authority destroys v1; fresh v3 rotation succeeds at
        // monotonic clock timestamp >= ceremony timestamp.
        let post_destroy_clock = FixedClock::new(TEST_ISSUED_AT + 10);
        ring.destroy_version(
            1,
            &approval,
            CryptoProfile::HybridDefenseInDepth,
            sig_suite,
            0,
            None,
            None,
            None,
            &authority_a,
            1,
            &HmacSignatureVerifier,
            &post_destroy_clock,
        )?;
        assert_eq!(ring.version_state(1), Some(KeyLifecycleState::Destroyed));
        assert_eq!(
            ring.rotate(
                Box::new(SecretBytes::from_array([0x33u8; 32])),
                &post_destroy_clock
            )?,
            3
        );
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Tests: AppRole CIDR leading-zero, SecretID registry, and TTL boundaries
    // -----------------------------------------------------------------------

    #[test]
    fn approle_cidr_leading_zero_and_secret_id_registry_hardening() -> TestResult {
        let ta = tenant_a()?;
        let issuer = principal("workload:approle-reg-issuer")?;
        let other_issuer = principal("workload:approle-reg-other")?;
        let consumer = principal("workload:approle-reg-consumer")?;

        // Reject leading-zero CIDR prefix lengths on both IPv4 and IPv6.
        for bad_cidr in [
            "10.0.0.0/024",
            "10.0.0.0/00",
            "2001:db8::/064",
            "2001:db8::/00",
        ] {
            assert!(
                AppRoleBootstrap::new(
                    ta.clone(),
                    issuer.clone(),
                    consumer.clone(),
                    60,
                    1,
                    600,
                    BTreeSet::from([String::from(bad_cidr)]),
                )
                .is_err(),
                "expected leading-zero CIDR {bad_cidr} to be rejected"
            );
        }

        // ResponseWrappedToken length and redaction bounds.
        assert!(ResponseWrappedToken::from_bearer_slice(&[0x11; 31]).is_err());
        assert!(ResponseWrappedToken::from_bearer_slice(&[0x11; 33]).is_err());
        assert!(ResponseWrappedToken::from_bearer_slice(&[0u8; 32]).is_err());
        let valid_bearer = ResponseWrappedToken::from_bearer_slice(&[0xAB; 32])?;
        let dbg_out = format!("{valid_bearer:?}");
        assert_eq!(dbg_out, "ResponseWrappedToken([REDACTED])");
        assert!(!dbg_out.contains("171"));

        let wrap_clock = AtomicClock::new(TEST_ISSUED_AT);
        let wrap_store = InMemoryWrapStore::new(&wrap_clock);
        assert_eq!(DEFAULT_MAX_APPROLE_SECRET_IDS, 4_096);
        assert!(
            CryptographicWorkloadVerifier::new(
                &HmacSignatureVerifier,
                &wrap_store,
                Arc::new(wrap_clock.clone())
            )
            .with_max_approle_secret_ids(0)
            .is_err()
        );
        let mut verifier = CryptographicWorkloadVerifier::new(
            &HmacSignatureVerifier,
            &wrap_store,
            Arc::new(wrap_clock.clone()),
        )
        .with_max_approle_secret_ids(2)?;

        // Configure secret_id_ttl_secs (30s) strictly shorter than wrap_ttl_secs (120s).
        let policy = AppRoleBootstrap::new(
            ta.clone(),
            issuer.clone(),
            consumer.clone(),
            30,
            1,
            600,
            BTreeSet::from([String::from("10.20.0.0/16")]),
        )?;
        verifier.register_approle_identity(
            policy,
            BTreeSet::new(),
            default_test_non_pki_purposes(),
            default_test_prefixes(),
        )?;

        let trusted_issuer = authorize_test_bootstrap_issuer(
            &mut verifier,
            &ta,
            &issuer,
            &consumer,
            &FixedClock::new(TEST_ISSUED_AT),
        )?;
        let wrong_issuer =
            mint_standalone_bootstrap_issuer(&ta, &other_issuer, &consumer, TEST_ISSUED_AT)?;
        let entropy = CounterEntropy::new(7_001);
        let src_ip = peer_ip(IpAddr::V4(Ipv4Addr::new(10, 20, 3, 4)))?;

        // Wrong issuer cannot mint a SecretID for the registered AppRole consumer.
        assert!(
            verifier
                .issue_approle_secret_id(&wrong_issuer, &consumer, &entropy, 60,)
                .is_err()
        );
        // Zero entropy rejected during SecretID generation.
        let zero_entropy = FixedBytesEntropy::new([0u8; 32]);
        assert!(
            verifier
                .issue_approle_secret_id(&trusted_issuer, &consumer, &zero_entropy, 60,)
                .is_err()
        );

        // Issue two live SecretIDs (filling max_approle_secret_ids = 2) with wrap TTL 120s > SecretID TTL 30s.
        let tok_boundary_ok =
            verifier.issue_approle_secret_id(&trusted_issuer, &consumer, &entropy, 120)?;
        let tok_boundary_exp =
            verifier.issue_approle_secret_id(&trusted_issuer, &consumer, &entropy, 120)?;

        // At capacity (2/2) while unexpired, issuing a third SecretID fails closed.
        wrap_clock.set(TEST_ISSUED_AT + 10);
        assert!(matches!(
            verifier.issue_approle_secret_id(&trusted_issuer, &consumer, &entropy, 60,),
            Err(SecretsError::AuthPolicyViolation(
                "AppRole SecretID registry per-tenant capacity limit reached"
            ))
        ));

        // Exact last valid second (issued_at + 29) succeeds.
        wrap_clock.set(TEST_ISSUED_AT + 29);
        let auth_ok = verifier.authenticate(
            WorkloadIdentityCredential::AppRole {
                source_ip: src_ip,
                wrapped_secret_id: &tok_boundary_ok,
                expected_issuer: &issuer,
            },
            ta.clone(),
            consumer.clone(),
        )?;
        assert_eq!(auth_ok.max_token_ttl_secs(), 600);

        // Exact SecretID expiry (issued_at + 30) fails with LeaseExpired even though wrap TTL (120s) is still live!
        wrap_clock.set(TEST_ISSUED_AT + 30);
        assert_eq!(
            verifier
                .authenticate(
                    WorkloadIdentityCredential::AppRole {
                        source_ip: src_ip,
                        wrapped_secret_id: &tok_boundary_exp,
                        expected_issuer: &issuer,
                    },
                    ta.clone(),
                    consumer.clone(),
                )
                .err(),
            Some(SecretsError::LeaseExpired)
        );
        // Rewinding the clock after expiry cannot revive the expired SecretID (monotonic watermark).
        wrap_clock.set(TEST_ISSUED_AT - 1);
        assert_eq!(
            verifier
                .authenticate(
                    WorkloadIdentityCredential::AppRole {
                        source_ip: src_ip,
                        wrapped_secret_id: &tok_boundary_exp,
                        expected_issuer: &issuer,
                    },
                    ta.clone(),
                    consumer.clone(),
                )
                .err(),
            Some(SecretsError::LeaseExpired)
        );
        wrap_clock.set(TEST_ISSUED_AT + 30);

        // After SecretID expiry at t+30, expired SecretID records are reclaimed so fresh issuance succeeds.
        let tok_reclaimed =
            verifier.issue_approle_secret_id(&trusted_issuer, &consumer, &entropy, 60)?;
        // Manually unwrapping `tok_reclaimed` and re-wrapping its raw SecretID into a fresh wrap
        // token MUST be rejected fail-closed BEFORE unwrapping, because authoritative AppRole
        // redemption pins each SecretID to the exact wrap token issued by `issue_approle_secret_id`.
        wrap_clock.set(TEST_ISSUED_AT + 31);
        let raw_sid = tok_reclaimed.unwrap_once(&wrap_store, &ta, &issuer, &consumer)?;
        let rewrap_1 = trusted_issuer.issue_wrapped_token(
            &wrap_store,
            &entropy,
            consumer.clone(),
            &FixedClock::new(TEST_ISSUED_AT + 31),
            60,
            raw_sid,
        )?;
        wrap_clock.set(TEST_ISSUED_AT + 32);
        assert!(matches!(
            verifier.authenticate(
                WorkloadIdentityCredential::AppRole {
                    source_ip: src_ip,
                    wrapped_secret_id: &rewrap_1,
                    expected_issuer: &issuer,
                },
                ta.clone(),
                consumer.clone(),
            ),
            Err(SecretsError::AuthPolicyViolation(_))
        ));
        // Rejected pre-unwrap registry check MUST NOT consume the unrelated `rewrap_1` wrap token.
        assert!(
            rewrap_1
                .unwrap_once(&wrap_store, &ta, &issuer, &consumer)
                .is_ok()
        );

        // Presenting a genuine freshly-issued AppRole token succeeds once and its second
        // presentation fails closed as already consumed.
        let tok_fresh =
            verifier.issue_approle_secret_id(&trusted_issuer, &consumer, &entropy, 60)?;
        assert!(
            verifier
                .authenticate(
                    WorkloadIdentityCredential::AppRole {
                        source_ip: src_ip,
                        wrapped_secret_id: &tok_fresh,
                        expected_issuer: &issuer,
                    },
                    ta.clone(),
                    consumer.clone(),
                )
                .is_ok()
        );
        wrap_clock.set(TEST_ISSUED_AT + 33);
        assert!(matches!(
            verifier.authenticate(
                WorkloadIdentityCredential::AppRole {
                    source_ip: src_ip,
                    wrapped_secret_id: &tok_fresh,
                    expected_issuer: &issuer,
                },
                ta,
                consumer,
            ),
            Err(SecretsError::TokenAlreadyUnwrapped)
        ));
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Tests: Shared revocation propagation on leases and leaf certificates
    // -----------------------------------------------------------------------

    #[test]
    fn shared_revocation_handles_propagate_to_existing_contexts_and_clones() -> TestResult {
        let ta = tenant_a()?;
        let consumer = principal("workload:revoke-prop")?;
        let spiffe_api = ParsedSpiffeId::parse("spiffe://munio.example/ns/core/sa/api")?;
        let clock = FixedClock::new(TEST_ISSUED_AT + 10);

        // 1. LeaseRevocationHandle revokes existing WorkloadCallerContext and all its clones.
        let spiffe_auth = spiffe_auth_for(
            "spiffe://munio.example/ns/core/sa/api",
            ta.clone(),
            consumer.clone(),
            TEST_ISSUED_AT,
        )?;
        let lease = IssuedLease::issue(spiffe_auth, "lease-shared-1", 600)?;
        let lease_handle: LeaseRevocationHandle = lease.revocation_handle();
        assert_eq!(lease_handle.lease_id(), "lease-shared-1");
        assert_eq!(lease_handle.tenant_id(), &ta);
        assert!(!lease_handle.is_revoked());
        assert!(!lease.is_revoked());

        let caller_1 = WorkloadCallerContext::from_lease(
            lease,
            BTreeSet::from([
                SecretPurpose::DatabaseCredential,
                SecretPurpose::TransportPki,
            ]),
            BTreeSet::from([String::from("db/app"), String::from("pki")]),
        )?;
        let caller_2 = caller_1.clone();
        let db_ref = SecretRef::new(
            SecretProviderKind::OpenBao,
            ta.clone(),
            SecretPurpose::DatabaseCredential,
            "db/app",
            None,
        )?;
        assert!(caller_1.enforce_access(&db_ref, &clock).is_ok());
        assert!(caller_2.enforce_access(&db_ref, &clock).is_ok());
        assert!(
            caller_1
                .enforce_svid_issuance(&ta, &spiffe_api, &clock)
                .is_ok()
        );
        assert!(
            caller_2
                .enforce_svid_issuance(&ta, &spiffe_api, &clock)
                .is_ok()
        );

        lease_handle.revoke();
        assert!(lease_handle.is_revoked());
        assert_eq!(
            caller_1.enforce_access(&db_ref, &clock),
            Err(SecretsError::LeaseRevoked)
        );
        assert_eq!(
            caller_2.enforce_access(&db_ref, &clock),
            Err(SecretsError::LeaseRevoked)
        );
        assert_eq!(
            caller_1.enforce_svid_issuance(&ta, &spiffe_api, &clock),
            Err(SecretsError::LeaseRevoked)
        );
        assert_eq!(
            caller_2.enforce_svid_issuance(&ta, &spiffe_api, &clock),
            Err(SecretsError::LeaseRevoked)
        );

        // 2. Direct revocation via a retained IssuedLease clone revokes original lease and blocks renew().
        let mut lease_a = IssuedLease::issue(
            oidc_auth(ta.clone(), consumer.clone(), TEST_ISSUED_AT)?,
            "lease-shared-2",
            600,
        )?;
        let lease_b = lease_a.clone();
        let handle_b = lease_a.revocation_handle();
        assert_eq!(lease_a, lease_b);
        lease_b.revoke();
        assert!(lease_a.is_revoked());
        assert!(handle_b.is_revoked());
        assert_eq!(lease_a.state_at(TEST_ISSUED_AT + 10), LeaseState::Revoked);
        assert_eq!(
            lease_a.renew(oidc_auth(ta.clone(), consumer, TEST_ISSUED_AT + 100)?, 600,),
            Err(SecretsError::LeaseRevoked)
        );

        // 3. LeafCertRevocationHandle propagates revocation across clones of IssuedLeafCertMetadata.
        let leaf_1 = IssuedLeafCertMetadata::new(
            "01:02:03",
            ta.clone(),
            "spiffe://munio.example/ns/core/sa/api",
            BTreeSet::from([CertEku::ClientAuth, CertEku::ServerAuth]),
            3,
            TEST_ISSUED_AT,
            1_800,
        )?;
        let leaf_2 = leaf_1.clone();
        let leaf_fresh = IssuedLeafCertMetadata::new(
            "01:02:03",
            ta.clone(),
            "spiffe://munio.example/ns/core/sa/api",
            BTreeSet::from([CertEku::ClientAuth, CertEku::ServerAuth]),
            3,
            TEST_ISSUED_AT,
            1_800,
        )?;
        let leaf_handle: LeafCertRevocationHandle = leaf_1.revocation_handle();
        assert_eq!(leaf_handle.serial_number(), "01:02:03");
        assert_eq!(leaf_handle.tenant_id(), &ta);
        assert!(!leaf_handle.is_revoked());
        assert_eq!(leaf_1, leaf_fresh);
        assert!(leaf_1.is_valid_at(TEST_ISSUED_AT + 10));
        assert!(leaf_2.is_valid_at(TEST_ISSUED_AT + 10));

        leaf_handle.revoke();
        assert!(leaf_handle.is_revoked());
        assert!(leaf_1.is_revoked());
        assert!(leaf_2.is_revoked());
        assert!(!leaf_1.is_valid_at(TEST_ISSUED_AT + 10));
        assert!(!leaf_2.is_valid_at(TEST_ISSUED_AT + 10));
        assert_eq!(leaf_1, leaf_2);
        assert_ne!(leaf_1, leaf_fresh);
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Tests: CA EKU constraint enforcement and leaf EKU escalation rejection
    // -----------------------------------------------------------------------

    #[test]
    fn ca_eku_constraints_and_leaf_eku_escalation_enforced() -> TestResult {
        let ta = tenant_a()?;
        let workload = principal("workload:ca-eku")?;
        let spiffe_str = "spiffe://munio.example/ns/core/sa/ca-eku";
        let spiffe_id = ParsedSpiffeId::parse(spiffe_str)?;
        let root_pk = [0x61u8; 32];
        let inter_pk = [0x62u8; 32];
        let leaf_pk = [0x63u8; 32];

        // Helper to build a CA EKU extension with explicit critical flag and raw OID payloads.
        let build_raw_eku_ext = |critical: bool, oids: &[&[u8]]| -> Vec<u8> {
            let mut inner = Vec::new();
            for oid in oids {
                inner.extend(der_tlv(0x06, oid));
            }
            let seq = der_tlv(0x30, &inner);
            let mut ext = Vec::new();
            ext.extend(der_tlv(0x06, OID_EXT_KEY_USAGE));
            if critical {
                ext.extend(der_tlv(0x01, &[0xFF]));
            }
            ext.extend(der_tlv(0x04, &seq));
            der_tlv(0x30, &ext)
        };
        let oid_code_signing: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x03];

        // 1. Backend EKU escalation: policy allows {ClientAuth, ServerAuth}, CSR requests {ClientAuth}
        //    only, but backend returns leaf with {ClientAuth, ServerAuth} -> must be rejected!
        let (unrestricted_root_pem, unrestricted_root_fp) = build_x509_v3_ca_cert_pem(
            PkiSignatureAlgorithm::Ed25519,
            &root_pk,
            "CA EKU Root",
            0x17,
            b"261101000000Z",
            0x17,
            b"271201000000Z",
            &[
                der_basic_constraints_ext(true, Some(1)),
                der_key_usage_ext(0x04),
            ],
        )?;
        let client_only_csr_exts = vec![
            der_key_usage_ext(0x80),
            der_san_ext(&[spiffe_str], None),
            der_eku_ext(&[CertEku::ClientAuth]),
        ];
        let (client_only_csr_der, leaf_spki_fp) =
            build_pkcs10_csr_der(&leaf_pk, &client_only_csr_exts, false)?;
        let dual_eku_leaf_exts = vec![
            der_basic_constraints_ext(false, None),
            der_key_usage_ext(0x80),
            der_san_ext(&[spiffe_str], None),
            der_eku_ext(&[CertEku::ClientAuth, CertEku::ServerAuth]),
        ];
        let leaf_under_root_pem = build_x509_v3_cert_pem_custom(
            &[0x0A],
            0x17,
            b"261201000000Z",
            0x17,
            b"261201003000Z",
            "CA EKU Root",
            PkiSignatureAlgorithm::Ed25519,
            PkiSignatureAlgorithm::Ed25519,
            &leaf_pk,
            &root_pk,
            &dual_eku_leaf_exts,
            false,
        );
        let policy = PkiIssuancePolicy::new(
            "munio.example",
            BTreeSet::from([String::from("/ns/core/sa")]),
            BTreeSet::from([CertEku::ClientAuth, CertEku::ServerAuth]),
            PkiSignatureAlgorithm::default_allowed(),
            3_600,
        )?;
        let client_only_csr = PkiCsrRequest {
            tenant_id: ta.clone(),
            requested_ttl_secs: 1_800,
            public_key_fingerprint: leaf_spki_fp,
            csr_der_bytes: client_only_csr_der,
        };
        let timing = IssuanceTimingWindow {
            request_sent_at_secs: TEST_ISSUED_AT,
            response_received_at_secs: TEST_ISSUED_AT,
        };
        // 1. Single-EKU CSR (clientAuth-only) is rejected fail-closed by CSR validation.
        assert!(matches!(
            policy.verify_issued_leaf_certificate(
                &client_only_csr,
                &leaf_under_root_pem,
                &unrestricted_root_pem,
                vec![unrestricted_root_pem.clone()],
                &PinnedCaTrustAnchor::IssuingCaCertSha256(unrestricted_root_fp),
                "0a",
                Some(TEST_ISSUED_AT + 1_800),
                1,
                &HmacSignatureVerifier,
                timing,
            ),
            Err(SecretsError::PkiConstraintViolation(
                "CSR Extended Key Usages must include both serverAuth and clientAuth within policy allowlist"
            ))
        ));
        // Standard dual-EKU CSR for CA EKU constraint tests.
        let (dual_csr_der, _) = build_pkcs10_csr_der(&leaf_pk, &dual_eku_leaf_exts, false)?;
        let dual_csr = PkiCsrRequest {
            tenant_id: ta.clone(),
            requested_ttl_secs: 1_800,
            public_key_fingerprint: leaf_spki_fp,
            csr_der_bytes: dual_csr_der,
        };
        let leaf_under_inter_pem = build_x509_v3_cert_pem_custom(
            &[0x0B],
            0x17,
            b"261201000000Z",
            0x17,
            b"261201003000Z",
            "CA EKU Inter",
            PkiSignatureAlgorithm::Ed25519,
            PkiSignatureAlgorithm::Ed25519,
            &leaf_pk,
            &inter_pk,
            &dual_eku_leaf_exts,
            false,
        );

        // Build intermediate CA cert with explicit subject CN="CA EKU Inter" signed by root_pk.
        let build_inter_ca_pem =
            |eku_ext: Option<Vec<u8>>| -> Result<(String, Sha256Digest), Box<dyn std::error::Error>> {
                let mut exts = vec![
                    der_basic_constraints_ext(true, Some(0)),
                    der_key_usage_ext(0x04),
                ];
                if let Some(ext) = eku_ext {
                    exts.push(ext);
                }
                let version = der_tlv(0xA0, &der_tlv(0x02, &[0x02]));
                let serial = der_tlv(0x02, &[0x21]);
                let alg = der_alg_ed25519();
                let issuer_dn = der_dn("CA EKU Root");
                let validity = der_tlv(
                    0x30,
                    &[
                        der_tlv(0x17, b"261110000000Z"),
                        der_tlv(0x17, b"271110000000Z"),
                    ]
                    .concat(),
                );
                let subject_dn = der_dn("CA EKU Inter");
                let spki = der_spki(&inter_pk);
                let exts_der = der_tlv(0xA3, &der_tlv(0x30, &exts.concat()));
                let tbs = der_tlv(
                    0x30,
                    &[
                        version,
                        serial,
                        alg.clone(),
                        issuer_dn,
                        validity,
                        subject_dn,
                        spki,
                        exts_der,
                    ]
                    .concat(),
                );
                let sig = HmacSignatureVerifier::sign("ed25519", &root_pk, &tbs, None);
                let mut sig_bits = Vec::with_capacity(1 + sig.len());
                sig_bits.push(0x00);
                sig_bits.extend_from_slice(&sig);
                let cert_der = der_tlv(0x30, &[tbs, alg, der_tlv(0x03, &sig_bits)].concat());
                let cert_fp = try_sha256(&cert_der)?;
                Ok((encode_pem("CERTIFICATE", &cert_der), cert_fp))
            };

        let clock = FixedClock::new(TEST_ISSUED_AT);
        let wrap_store = InMemoryWrapStore::new(&clock);
        let pop_entropy = CounterEntropy::new(8_001);

        let verify_spiffe_chain =
            |chain: &[String], root_fp: Sha256Digest, leaf_pem: &str| -> Result<(), SecretsError> {
                let mut verifier = CryptographicWorkloadVerifier::new(
                    &HmacSignatureVerifier,
                    &wrap_store,
                    Arc::new(clock),
                );
                verifier.register_spiffe_trust_domain(
                    "munio.example",
                    SpiffeTrustDomainConfig::new(
                        root_fp,
                        PkiSignatureAlgorithm::default_allowed(),
                        BTreeSet::from([String::from("/ns/core/sa")]),
                        3_600,
                    )?,
                )?;
                verifier.register_spiffe_identity(
                    spiffe_id.clone(),
                    ta.clone(),
                    workload.clone(),
                    default_test_purposes(),
                    default_test_prefixes(),
                )?;
                let cb = [0x99; 32];
                let ch = verifier.issue_spiffe_pop_challenge(&pop_entropy, cb, 60)?;
                let leaf_der = decode_pem(leaf_pem, "CERTIFICATE")?;
                let parsed_leaf = parse_x509_v3_cert(&leaf_der)?;
                let fp = try_sha256(parsed_leaf.spki_der)
                    .map_err(|_| SecretsError::PkiConstraintViolation("sha256 failed"))?;
                let preimage = encode_spiffe_pop_preimage(
                    ch.challenge_nonce(),
                    &cb,
                    &fp,
                    &spiffe_id,
                    ch.issued_at_secs(),
                    ch.expires_at_secs(),
                )?;
                let sig = HmacSignatureVerifier::sign("ed25519", &leaf_pk, &preimage, None);
                let pop = SpiffeProofOfPossession::from_challenge(&ch, &sig);
                verifier
                    .authenticate(
                        WorkloadIdentityCredential::SpiffeX509Svid {
                            leaf_cert_pem: leaf_pem,
                            ca_chain_pem: chain,
                            proof_of_possession: pop,
                            observed_channel_binding: pop.channel_binding,
                        },
                        ta.clone(),
                        workload.clone(),
                    )
                    .map(|_| ())
            };

        // 2. Restrictive intermediate CAs (non-critical serverAuth-only, critical clientAuth-only,
        //    unrelated codeSigning-only, empty EKU, duplicate EKU) MUST fail in BOTH PKI and SPIFFE.
        for bad_eku_ext in [
            build_raw_eku_ext(false, &[OID_EKU_SERVER_AUTH]),
            build_raw_eku_ext(true, &[OID_EKU_CLIENT_AUTH]),
            build_raw_eku_ext(false, &[oid_code_signing]),
            build_raw_eku_ext(false, &[]),
            build_raw_eku_ext(false, &[OID_EKU_SERVER_AUTH, OID_EKU_SERVER_AUTH]),
        ] {
            let (bad_inter, bad_inter_fp) = build_inter_ca_pem(Some(bad_eku_ext))?;
            let chain = vec![bad_inter.clone(), unrestricted_root_pem.clone()];
            assert!(
                policy
                    .verify_issued_leaf_certificate(
                        &dual_csr,
                        &leaf_under_inter_pem,
                        &bad_inter,
                        chain.clone(),
                        &PinnedCaTrustAnchor::IssuingCaCertSha256(bad_inter_fp),
                        "0b",
                        Some(TEST_ISSUED_AT + 1_800),
                        1,
                        &HmacSignatureVerifier,
                        timing,
                    )
                    .is_err()
            );
            assert!(
                verify_spiffe_chain(&chain, unrestricted_root_fp, &leaf_under_inter_pem).is_err()
            );
        }

        // 3. Compatible intermediate CAs ({serverAuth, clientAuth} and anyExtendedKeyUsage) succeed in BOTH.
        for good_eku_ext in [
            build_raw_eku_ext(false, &[OID_EKU_SERVER_AUTH, OID_EKU_CLIENT_AUTH]),
            build_raw_eku_ext(false, &[OID_EKU_ANY_EXTENDED_KEY_USAGE]),
        ] {
            let (good_inter, good_inter_fp) = build_inter_ca_pem(Some(good_eku_ext))?;
            let chain = vec![good_inter.clone(), unrestricted_root_pem.clone()];
            policy.verify_issued_leaf_certificate(
                &dual_csr,
                &leaf_under_inter_pem,
                &good_inter,
                chain.clone(),
                &PinnedCaTrustAnchor::IssuingCaCertSha256(good_inter_fp),
                "0b",
                Some(TEST_ISSUED_AT + 1_800),
                1,
                &HmacSignatureVerifier,
                timing,
            )?;
            verify_spiffe_chain(&chain, unrestricted_root_fp, &leaf_under_inter_pem)?;
        }

        // 4. Restrictive root CAs (serverAuth-only and codeSigning-only) MUST also fail in BOTH.
        for bad_root_eku in [
            build_raw_eku_ext(false, &[OID_EKU_SERVER_AUTH]),
            build_raw_eku_ext(false, &[oid_code_signing]),
        ] {
            let (bad_root_pem, bad_root_fp) = build_x509_v3_ca_cert_pem(
                PkiSignatureAlgorithm::Ed25519,
                &root_pk,
                "CA EKU Root",
                0x17,
                b"261101000000Z",
                0x17,
                b"271201000000Z",
                &[
                    der_basic_constraints_ext(true, Some(1)),
                    der_key_usage_ext(0x04),
                    bad_root_eku,
                ],
            )?;
            let (unrestricted_inter, unrestricted_inter_fp) = build_inter_ca_pem(None)?;
            let chain = vec![unrestricted_inter.clone(), bad_root_pem];
            assert!(
                policy
                    .verify_issued_leaf_certificate(
                        &dual_csr,
                        &leaf_under_inter_pem,
                        &unrestricted_inter,
                        chain.clone(),
                        &PinnedCaTrustAnchor::IssuingCaCertSha256(unrestricted_inter_fp),
                        "0b",
                        Some(TEST_ISSUED_AT + 1_800),
                        1,
                        &HmacSignatureVerifier,
                        timing,
                    )
                    .is_err()
            );
            assert!(verify_spiffe_chain(&chain, bad_root_fp, &leaf_under_inter_pem).is_err());
        }
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Tests: WrappedStorageObject canonical wire codec & StorageKekRing::restore
    // -----------------------------------------------------------------------

    #[test]
    fn storage_canonical_serialization_and_kek_ring_restore_roundtrip() -> TestResult {
        let ta = tenant_a()?;
        let entropy = CounterEntropy::new(9_001);
        let kek1 = || Box::new(SecretBytes::from_array([0x11; 32]));
        let kek2 = || Box::new(SecretBytes::from_array([0x22; 32]));
        let kek3 = || Box::new(SecretBytes::from_array([0x33; 32]));
        let kek4 = || Box::new(SecretBytes::from_array([0x44; 32]));

        let ring_clock = FixedClock::new(TEST_ISSUED_AT);
        let mut ring = StorageKekRing::new(
            ta.clone(),
            TEST_RING_INSTANCE_ID,
            "storage/restart",
            kek1(),
            StorageEncryptionControls::standard(86_400),
            test_governance_trust_root("gov-k", 0x74)?,
            &ring_clock,
        )?;
        let obj_v1 = ring.wrap_unprotected_object(
            &TestAead,
            &entropy,
            &ring_clock,
            "obj/v1",
            PayloadClass::Unprotected,
            b"v1-data",
            None,
        )?;
        assert_eq!(ring.rotate(kek2(), &ring_clock)?, 2);
        let obj_v2 = ring.wrap_unprotected_object(
            &TestAead,
            &entropy,
            &ring_clock,
            "obj/v2",
            PayloadClass::Unprotected,
            b"v2-data",
            None,
        )?;
        assert_eq!(ring.rotate(kek3(), &ring_clock)?, 3);

        // Wrap a custody-protected escrow object at v3.
        let sig_suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let (approver_sign, approver_pub) = test_cosign_keypair(sig_suite, "app-rst", 0x72);
        let destroy_auth = build_destruction_authority(ta.clone(), sig_suite, approver_pub, 0x74)?;
        let protected_env = build_verified_protected_envelope(
            ta.clone(),
            PayloadClass::EscrowSecret,
            b"custody-protected-secret",
        )?;
        let obj_v3 = ring.wrap_protected_envelope(
            &TestAead,
            &entropy,
            &ring_clock,
            "obj/v3-cred",
            &protected_env,
            None,
        )?;

        // Advance min_decryption_version to 2 and destroy v1.
        advance_ring_min_decryption_version(&mut ring, 2, "chg-floor-rst-1", 0x74)?;
        let approval = sign_destruction_approval(
            &ta,
            ring.ring_genesis_fingerprint(),
            "storage/restart",
            1,
            "chg-rst-v1",
            true,
            true,
            &approver_sign,
        )?;
        ring.destroy_version(
            1,
            &approval,
            CryptoProfile::HybridDefenseInDepth,
            sig_suite,
            0,
            None,
            None,
            None,
            &destroy_auth,
            1,
            &HmacSignatureVerifier,
            &FixedClock::new(TEST_ISSUED_AT + 10),
        )?;

        assert_eq!(
            ring.version_states(),
            BTreeMap::from([
                (1, KeyLifecycleState::Destroyed),
                (2, KeyLifecycleState::DecryptOnly),
                (3, KeyLifecycleState::Active),
            ])
        );

        // Serialize all 3 objects canonically and verify round-trip byte equality.
        let raw_v1 = obj_v1.encode_canonical()?;
        let raw_v2 = obj_v2.encode_canonical()?;
        let raw_v3 = obj_v3.encode_canonical()?;
        assert_eq!(WrappedStorageObject::decode_canonical(&raw_v1)?, obj_v1);
        assert_eq!(WrappedStorageObject::decode_canonical(&raw_v2)?, obj_v2);
        assert_eq!(WrappedStorageObject::decode_canonical(&raw_v3)?, obj_v3);

        // RestoredKekVersion Debug must redact raw KEK bytes.
        let dbg_active = format!(
            "{:?}",
            RestoredKekVersion::Active {
                key: kek3(),
                activated_at_secs: TEST_ISSUED_AT,
            }
        );
        let dbg_decrypt = format!(
            "{:?}",
            RestoredKekVersion::DecryptOnly {
                key: kek2(),
                activated_at_secs: TEST_ISSUED_AT,
            }
        );
        let dbg_destroyed = format!("{:?}", RestoredKekVersion::Destroyed);
        assert!(dbg_active.contains("Active") && dbg_active.contains("[REDACTED]"));
        assert!(dbg_decrypt.contains("DecryptOnly") && dbg_decrypt.contains("[REDACTED]"));
        assert_eq!(dbg_destroyed, "RestoredKekVersion::Destroyed");

        // Reconstruct a brand-new StorageKekRing across a simulated restart.
        let controls = ring.controls();
        let anchor = ring.export_restore_anchor()?;
        let mut restored = StorageKekRing::restore(
            ta.clone(),
            TEST_RING_INSTANCE_ID,
            "storage/restart",
            controls,
            anchor.governance_trust_root,
            &anchor,
            BTreeMap::from([
                (1, RestoredKekVersion::Destroyed),
                (
                    2,
                    RestoredKekVersion::DecryptOnly {
                        key: kek2(),
                        activated_at_secs: TEST_ISSUED_AT,
                    },
                ),
                (
                    3,
                    RestoredKekVersion::Active {
                        key: kek3(),
                        activated_at_secs: TEST_ISSUED_AT,
                    },
                ),
            ]),
            ring.consumed_approval_ids().clone(),
        )?;
        assert_eq!(restored.latest_version(), 3);
        assert_eq!(restored.version_states(), ring.version_states());

        let dec_v1 = WrappedStorageObject::decode_canonical(&raw_v1)?;
        let dec_v2 = WrappedStorageObject::decode_canonical(&raw_v2)?;
        let dec_v3 = WrappedStorageObject::decode_canonical(&raw_v3)?;
        assert_eq!(
            restored
                .unwrap_object(&TestAead, &dec_v1, "obj/v1", PayloadClass::Unprotected, 1)
                .err(),
            Some(SecretsError::KeyVersionDestroyed(1))
        );
        assert_eq!(
            restored
                .unwrap_object(&TestAead, &dec_v2, "obj/v2", PayloadClass::Unprotected, 1)?
                .expose_bytes(),
            b"v2-data"
        );
        let post_destroy_clock = FixedClock::new(TEST_ISSUED_AT + 10);
        let recovered_v3 = restored.unwrap_object(
            &TestAead,
            &dec_v3,
            "obj/v3-cred",
            PayloadClass::EscrowSecret,
            1,
        )?;
        assert_eq!(recovered_v3.expose_bytes(), protected_env.canonical_bytes());
        let rewrapped = restored.rewrap_dek(
            &TestAead,
            &entropy,
            &post_destroy_clock,
            &dec_v2,
            "obj/v2",
            PayloadClass::Unprotected,
            1,
        )?;
        assert_eq!(rewrapped.kek_version(), 3);
        assert_eq!(
            restored
                .unwrap_object(
                    &TestAead,
                    &rewrapped,
                    "obj/v2",
                    PayloadClass::Unprotected,
                    1,
                )?
                .expose_bytes(),
            b"v2-data"
        );
        let reencrypted = restored.reencrypt_object(
            &TestAead,
            &entropy,
            &post_destroy_clock,
            &dec_v2,
            "obj/v2",
            PayloadClass::Unprotected,
            1,
        )?;
        assert_eq!(reencrypted.kek_version(), 3);
        assert_eq!(reencrypted.object_revision(), 2);
        assert_eq!(restored.rotate(kek4(), &post_destroy_clock)?, 4);

        // Oversized object_id rejected on seal.
        assert!(
            restored
                .wrap_unprotected_object(
                    &TestAead,
                    &entropy,
                    &post_destroy_clock,
                    &"x".repeat(513),
                    PayloadClass::Unprotected,
                    b"a",
                    None,
                )
                .is_err()
        );

        // Exhaustive malformed decode_canonical rejection checks.
        assert!(WrappedStorageObject::decode_canonical(b"short").is_err());
        let mut bad_magic = raw_v2.clone();
        bad_magic[0] ^= 0xFF;
        assert!(WrappedStorageObject::decode_canonical(&bad_magic).is_err());

        let mut bad_ver = raw_v2.clone();
        bad_ver[8] = 0;
        bad_ver[9] = 2;
        assert!(WrappedStorageObject::decode_canonical(&bad_ver).is_err());

        let mut trailing = raw_v2.clone();
        trailing.push(0x00);
        assert!(WrappedStorageObject::decode_canonical(&trailing).is_err());

        let mut truncated = raw_v2.clone();
        truncated.pop();
        assert!(WrappedStorageObject::decode_canonical(&truncated).is_err());

        // Flip protected_flag byte (last byte of raw_v2 is 0x00 for unprotected Configuration).
        let mut bad_flag_2 = raw_v2.clone();
        if let Some(last) = bad_flag_2.last_mut() {
            *last = 2;
        }
        assert!(WrappedStorageObject::decode_canonical(&bad_flag_2).is_err());

        // Unprotected Configuration claiming protected digest (flag=1 + 64 bytes) rejected.
        let mut unexpected_digest = raw_v2;
        if let Some(last) = unexpected_digest.last_mut() {
            *last = 1;
        }
        unexpected_digest.extend_from_slice(&[0x55; 64]);
        assert!(WrappedStorageObject::decode_canonical(&unexpected_digest).is_err());

        // Protected Credential stripped of its protected digest (flag=0, drop 64 bytes) rejected.
        let mut missing_digest = raw_v3[..raw_v3.len() - 65].to_vec();
        missing_digest.push(0);
        assert!(WrappedStorageObject::decode_canonical(&missing_digest).is_err());

        // Synthesize malformed field frames directly (nil tenant, bad key_name, empty object_id,
        // unknown payload class, rev=0, kek_version=0, zero salt, empty wrapped_dek, zero nonce, empty ct).
        let build_frame = |tenant: &str,
                           key_name: &str,
                           obj_id: &str,
                           pclass: &str,
                           rev: u64,
                           kek_ver: u64,
                           salt: [u8; 32],
                           wdek: &[u8],
                           nonce: [u8; 12],
                           ct: &[u8]|
         -> Vec<u8> {
            let mut b = Vec::new();
            b.extend_from_slice(b"MNWSO001");
            b.extend_from_slice(&1u16.to_be_bytes());
            for s in [tenant, key_name, obj_id, pclass] {
                let len = u32::try_from(s.len()).unwrap_or(u32::MAX);
                b.extend_from_slice(&len.to_be_bytes());
                b.extend_from_slice(s.as_bytes());
            }
            b.extend_from_slice(&rev.to_be_bytes());
            b.extend_from_slice(&kek_ver.to_be_bytes());
            b.extend_from_slice(&salt);
            let wdek_len = u32::try_from(wdek.len()).unwrap_or(u32::MAX);
            b.extend_from_slice(&wdek_len.to_be_bytes());
            b.extend_from_slice(wdek);
            b.extend_from_slice(&[0xAA; AEAD_TAG_LEN]);
            b.extend_from_slice(&nonce);
            let ct_len = u32::try_from(ct.len()).unwrap_or(u32::MAX);
            b.extend_from_slice(&ct_len.to_be_bytes());
            b.extend_from_slice(ct);
            b.extend_from_slice(&[0xBB; AEAD_TAG_LEN]);
            b.push(0);
            b
        };
        let ta_str = ta.to_string();
        let nil_str = TenantId::nil().to_string();
        for bad in [
            build_frame(
                &nil_str,
                "storage/k",
                "o",
                "configuration",
                1,
                1,
                [1; 32],
                &[1; 32],
                [1; 12],
                &[1],
            ),
            build_frame(
                "not-a-uuid",
                "storage/k",
                "o",
                "configuration",
                1,
                1,
                [1; 32],
                &[1; 32],
                [1; 12],
                &[1],
            ),
            build_frame(
                &ta_str,
                "BAD//KEY",
                "o",
                "configuration",
                1,
                1,
                [1; 32],
                &[1; 32],
                [1; 12],
                &[1],
            ),
            build_frame(
                &ta_str,
                "storage/k",
                "",
                "configuration",
                1,
                1,
                [1; 32],
                &[1; 32],
                [1; 12],
                &[1],
            ),
            build_frame(
                &ta_str,
                "storage/k",
                "o",
                "unknown-class",
                1,
                1,
                [1; 32],
                &[1; 32],
                [1; 12],
                &[1],
            ),
            build_frame(
                &ta_str,
                "storage/k",
                "o",
                "configuration",
                0,
                1,
                [1; 32],
                &[1; 32],
                [1; 12],
                &[1],
            ),
            build_frame(
                &ta_str,
                "storage/k",
                "o",
                "configuration",
                1,
                0,
                [1; 32],
                &[1; 32],
                [1; 12],
                &[1],
            ),
            build_frame(
                &ta_str,
                "storage/k",
                "o",
                "configuration",
                1,
                1,
                [0; 32],
                &[1; 32],
                [1; 12],
                &[1],
            ),
            build_frame(
                &ta_str,
                "storage/k",
                "o",
                "configuration",
                1,
                1,
                [1; 32],
                &[],
                [1; 12],
                &[1],
            ),
            build_frame(
                &ta_str,
                "storage/k",
                "o",
                "configuration",
                1,
                1,
                [1; 32],
                &[1; 32],
                [0; 12],
                &[1],
            ),
            build_frame(
                &ta_str,
                "storage/k",
                "o",
                "configuration",
                1,
                1,
                [1; 32],
                &[1; 32],
                [1; 12],
                &[],
            ),
        ] {
            assert!(WrappedStorageObject::decode_canonical(&bad).is_err());
        }

        // Exhaustive StorageKekRing::restore invalid-state rejections.
        let mk_v1_active = || {
            BTreeMap::from([(
                1u64,
                RestoredKekVersion::Active {
                    key: kek1(),
                    activated_at_secs: TEST_ISSUED_AT,
                },
            )])
        };
        let anchor_nil = build_test_restore_anchor(
            &TenantId::nil(),
            TEST_RING_INSTANCE_ID,
            "storage/r",
            1,
            &mk_v1_active(),
        )?;
        assert!(
            StorageKekRing::restore(
                TenantId::nil(),
                TEST_RING_INSTANCE_ID,
                "storage/r",
                StorageEncryptionControls::standard(86_400),
                anchor_nil.governance_trust_root,
                &anchor_nil,
                mk_v1_active(),
                BTreeSet::new(),
            )
            .is_err()
        );
        let anchor_bad_name =
            build_test_restore_anchor(&ta, TEST_RING_INSTANCE_ID, "BAD//NAME", 1, &mk_v1_active())?;
        assert!(
            StorageKekRing::restore(
                ta.clone(),
                TEST_RING_INSTANCE_ID,
                "BAD//NAME",
                StorageEncryptionControls::standard(86_400),
                anchor_bad_name.governance_trust_root,
                &anchor_bad_name,
                mk_v1_active(),
                BTreeSet::new(),
            )
            .is_err()
        );
        let anchor_empty = build_test_restore_anchor(
            &ta,
            TEST_RING_INSTANCE_ID,
            "storage/r",
            1,
            &BTreeMap::new(),
        )?;
        assert!(
            StorageKekRing::restore(
                ta.clone(),
                TEST_RING_INSTANCE_ID,
                "storage/r",
                StorageEncryptionControls::standard(86_400),
                anchor_empty.governance_trust_root,
                &anchor_empty,
                BTreeMap::new(),
                BTreeSet::new(),
            )
            .is_err()
        );
        // Non-contiguous versions (gap at v2).
        let gap_versions = BTreeMap::from([
            (
                1,
                RestoredKekVersion::DecryptOnly {
                    key: kek1(),
                    activated_at_secs: TEST_ISSUED_AT,
                },
            ),
            (
                3,
                RestoredKekVersion::Active {
                    key: kek3(),
                    activated_at_secs: TEST_ISSUED_AT,
                },
            ),
        ]);
        let anchor_gap =
            build_test_restore_anchor(&ta, TEST_RING_INSTANCE_ID, "storage/r", 1, &gap_versions)?;
        assert!(
            StorageKekRing::restore(
                ta.clone(),
                TEST_RING_INSTANCE_ID,
                "storage/r",
                StorageEncryptionControls::standard(86_400),
                anchor_gap.governance_trust_root,
                &anchor_gap,
                gap_versions,
                BTreeSet::new(),
            )
            .is_err()
        );
        // min_decryption_version > latest_version or min_encryption_version > latest_version.
        let mut ctrl_hi_dec = StorageEncryptionControls::standard(86_400);
        ctrl_hi_dec.min_decryption_version = 2;
        ctrl_hi_dec.min_encryption_version = 2;
        let anchor_hi_dec =
            build_test_restore_anchor(&ta, TEST_RING_INSTANCE_ID, "storage/r", 2, &mk_v1_active())?;
        assert!(
            StorageKekRing::restore(
                ta.clone(),
                TEST_RING_INSTANCE_ID,
                "storage/r",
                ctrl_hi_dec,
                anchor_hi_dec.governance_trust_root,
                &anchor_hi_dec,
                mk_v1_active(),
                BTreeSet::new(),
            )
            .is_err()
        );
        let mut ctrl_hi_enc = StorageEncryptionControls::standard(86_400);
        ctrl_hi_enc.min_encryption_version = 2;
        let anchor_v1 =
            build_test_restore_anchor(&ta, TEST_RING_INSTANCE_ID, "storage/r", 1, &mk_v1_active())?;
        assert!(
            StorageKekRing::restore(
                ta.clone(),
                TEST_RING_INSTANCE_ID,
                "storage/r",
                ctrl_hi_enc,
                anchor_v1.governance_trust_root,
                &anchor_v1,
                mk_v1_active(),
                BTreeSet::new(),
            )
            .is_err()
        );
        // Latest version must be Active; older versions must NOT be Active.
        let v1_decrypt_only = BTreeMap::from([(
            1,
            RestoredKekVersion::DecryptOnly {
                key: kek1(),
                activated_at_secs: TEST_ISSUED_AT,
            },
        )]);
        let anchor_v1_dec = build_test_restore_anchor(
            &ta,
            TEST_RING_INSTANCE_ID,
            "storage/r",
            1,
            &v1_decrypt_only,
        )?;
        assert!(
            StorageKekRing::restore(
                ta.clone(),
                TEST_RING_INSTANCE_ID,
                "storage/r",
                StorageEncryptionControls::standard(86_400),
                anchor_v1_dec.governance_trust_root,
                &anchor_v1_dec,
                v1_decrypt_only,
                BTreeSet::new(),
            )
            .is_err()
        );
        let two_active = BTreeMap::from([
            (
                1,
                RestoredKekVersion::Active {
                    key: kek1(),
                    activated_at_secs: TEST_ISSUED_AT,
                },
            ),
            (
                2,
                RestoredKekVersion::Active {
                    key: kek2(),
                    activated_at_secs: TEST_ISSUED_AT,
                },
            ),
        ]);
        let anchor_two_active =
            build_test_restore_anchor(&ta, TEST_RING_INSTANCE_ID, "storage/r", 1, &two_active)?;
        assert!(
            StorageKekRing::restore(
                ta.clone(),
                TEST_RING_INSTANCE_ID,
                "storage/r",
                StorageEncryptionControls::standard(86_400),
                anchor_two_active.governance_trust_root,
                &anchor_two_active,
                two_active,
                BTreeSet::new(),
            )
            .is_err()
        );
        // Destroyed version >= min_decryption_version rejected.
        let destroyed_above_min = BTreeMap::from([
            (1, RestoredKekVersion::Destroyed),
            (
                2,
                RestoredKekVersion::Active {
                    key: kek2(),
                    activated_at_secs: TEST_ISSUED_AT,
                },
            ),
        ]);
        let anchor_destroyed = build_test_restore_anchor(
            &ta,
            TEST_RING_INSTANCE_ID,
            "storage/r",
            1,
            &destroyed_above_min,
        )?;
        assert!(
            StorageKekRing::restore(
                ta.clone(),
                TEST_RING_INSTANCE_ID,
                "storage/r",
                StorageEncryptionControls::standard(86_400),
                anchor_destroyed.governance_trust_root,
                &anchor_destroyed,
                destroyed_above_min,
                BTreeSet::new(),
            )
            .is_err()
        );
        // All-zero KEK and duplicate KEK material across versions rejected.
        let zero_v1 = BTreeMap::from([(
            1,
            RestoredKekVersion::Active {
                key: Box::new(SecretBytes::from_array([0; 32])),
                activated_at_secs: TEST_ISSUED_AT,
            },
        )]);
        let anchor_zero_v1 =
            build_test_restore_anchor(&ta, TEST_RING_INSTANCE_ID, "storage/r", 1, &zero_v1)?;
        assert!(
            StorageKekRing::restore(
                ta.clone(),
                TEST_RING_INSTANCE_ID,
                "storage/r",
                StorageEncryptionControls::standard(86_400),
                anchor_zero_v1.governance_trust_root,
                &anchor_zero_v1,
                zero_v1,
                BTreeSet::new(),
            )
            .is_err()
        );
        let zero_dec_v1 = BTreeMap::from([
            (
                1,
                RestoredKekVersion::DecryptOnly {
                    key: Box::new(SecretBytes::from_array([0; 32])),
                    activated_at_secs: TEST_ISSUED_AT,
                },
            ),
            (
                2,
                RestoredKekVersion::Active {
                    key: kek2(),
                    activated_at_secs: TEST_ISSUED_AT,
                },
            ),
        ]);
        let anchor_zero_dec =
            build_test_restore_anchor(&ta, TEST_RING_INSTANCE_ID, "storage/r", 1, &zero_dec_v1)?;
        assert!(
            StorageKekRing::restore(
                ta.clone(),
                TEST_RING_INSTANCE_ID,
                "storage/r",
                StorageEncryptionControls::standard(86_400),
                anchor_zero_dec.governance_trust_root,
                &anchor_zero_dec,
                zero_dec_v1,
                BTreeSet::new(),
            )
            .is_err()
        );
        let dup_keks = BTreeMap::from([
            (
                1,
                RestoredKekVersion::DecryptOnly {
                    key: kek1(),
                    activated_at_secs: TEST_ISSUED_AT,
                },
            ),
            (
                2,
                RestoredKekVersion::Active {
                    key: kek1(),
                    activated_at_secs: TEST_ISSUED_AT,
                },
            ),
        ]);
        let anchor_dup =
            build_test_restore_anchor(&ta, TEST_RING_INSTANCE_ID, "storage/r", 1, &dup_keks)?;
        assert!(
            StorageKekRing::restore(
                ta,
                TEST_RING_INSTANCE_ID,
                "storage/r",
                StorageEncryptionControls::standard(86_400),
                anchor_dup.governance_trust_root,
                &anchor_dup,
                dup_keks,
                BTreeSet::new(),
            )
            .is_err()
        );
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Pure-Rust RFC 8032 Ed25519 verifier (test-only) + OpenSSL 4.1.1 vectors
    // -----------------------------------------------------------------------

    /// Minimal pure-Rust RFC 8032 section 5.1.7 Ed25519 verifier backed by `munio-crypto` SHA-512.
    struct RealEd25519Verifier;

    mod ed25519_rfc8032 {
        use super::try_sha512_parts;

        const MASK51: u64 = (1u64 << 51) - 1;
        /// Canonical little-endian encoding of `p = 2^255 - 19`.
        const P_LE: [u8; 32] = [
            0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0x7f,
        ];
        /// Group order `L = 2^252 + 27742317777372353535851937790883648493` in 64-bit little-endian limbs.
        const L_LIMBS: [u64; 4] = [
            0x5812_631a_5cf5_d3ed,
            0x14de_f9de_a2f7_9cd6,
            0x0000_0000_0000_0000,
            0x1000_0000_0000_0000,
        ];
        /// `(p - 1) / 4 = 2^253 - 5` in little-endian bytes for computing `sqrt(-1) = 2^((p-1)/4)`.
        const P_MINUS_1_DIV_4_LE: [u8; 32] = [
            0xfb, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0x1f,
        ];
        /// `(p + 3) / 8 = 2^252 - 2` in little-endian bytes for square-root extraction.
        const P_PLUS_3_DIV_8_LE: [u8; 32] = [
            0xfe, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0x0f,
        ];
        /// `p - 2 = 2^255 - 21` in little-endian bytes for Fermat inversion.
        const P_MINUS_2_LE: [u8; 32] = [
            0xeb, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0x7f,
        ];

        #[derive(Clone, Copy)]
        struct Fe([u64; 5]);

        impl Fe {
            const ZERO: Self = Self([0, 0, 0, 0, 0]);
            const ONE: Self = Self([1, 0, 0, 0, 0]);

            const fn from_u64(v: u64) -> Self {
                Self([v & MASK51, v >> 51, 0, 0, 0])
            }

            fn carry(mut h: [u64; 5]) -> Self {
                for _ in 0..2 {
                    let c0 = h[0] >> 51;
                    h[0] &= MASK51;
                    h[1] += c0;
                    let c1 = h[1] >> 51;
                    h[1] &= MASK51;
                    h[2] += c1;
                    let c2 = h[2] >> 51;
                    h[2] &= MASK51;
                    h[3] += c2;
                    let c3 = h[3] >> 51;
                    h[3] &= MASK51;
                    h[4] += c3;
                    let c4 = h[4] >> 51;
                    h[4] &= MASK51;
                    h[0] += c4 * 19;
                }
                Self(h)
            }

            fn from_canonical_le(bytes: &[u8; 32]) -> Option<Self> {
                // Reject non-canonical encodings >= p.
                let mut idx = 32;
                while idx > 0 {
                    idx -= 1;
                    if bytes[idx] < P_LE[idx] {
                        break;
                    }
                    if bytes[idx] > P_LE[idx] {
                        return None;
                    }
                    if idx == 0 {
                        return None; // equal to p
                    }
                }
                let w0 = u64::from_le_bytes([
                    bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
                ]);
                let w1 = u64::from_le_bytes([
                    bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14],
                    bytes[15],
                ]);
                let w2 = u64::from_le_bytes([
                    bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22],
                    bytes[23],
                ]);
                let w3 = u64::from_le_bytes([
                    bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30],
                    bytes[31],
                ]);
                let l0 = w0 & MASK51;
                let l1 = ((w0 >> 51) | (w1 << 13)) & MASK51;
                let l2 = ((w1 >> 38) | (w2 << 26)) & MASK51;
                let l3 = ((w2 >> 25) | (w3 << 39)) & MASK51;
                let l4 = (w3 >> 12) & MASK51;
                Some(Self([l0, l1, l2, l3, l4]))
            }

            fn to_bytes(self) -> [u8; 32] {
                let mut h = Self::carry(self.0).0;
                // Add 19 and check if >= 2^255; if so, subtract p = 2^255 - 19.
                let mut q = h;
                q[0] += 19;
                let c0 = q[0] >> 51;
                q[0] &= MASK51;
                q[1] += c0;
                let c1 = q[1] >> 51;
                q[1] &= MASK51;
                q[2] += c1;
                let c2 = q[2] >> 51;
                q[2] &= MASK51;
                q[3] += c2;
                let c3 = q[3] >> 51;
                q[3] &= MASK51;
                q[4] += c3;
                if (q[4] >> 51) != 0 {
                    q[4] &= MASK51;
                    h = q;
                }
                let w0 = h[0] | (h[1] << 51);
                let w1 = (h[1] >> 13) | (h[2] << 38);
                let w2 = (h[2] >> 26) | (h[3] << 25);
                let w3 = (h[3] >> 39) | (h[4] << 12);
                let mut out = [0u8; 32];
                out[0..8].copy_from_slice(&w0.to_le_bytes());
                out[8..16].copy_from_slice(&w1.to_le_bytes());
                out[16..24].copy_from_slice(&w2.to_le_bytes());
                out[24..32].copy_from_slice(&w3.to_le_bytes());
                out
            }

            fn eq_fe(self, other: Self) -> bool {
                self.to_bytes() == other.to_bytes()
            }

            fn add(self, other: Self) -> Self {
                Self::carry([
                    self.0[0] + other.0[0],
                    self.0[1] + other.0[1],
                    self.0[2] + other.0[2],
                    self.0[3] + other.0[3],
                    self.0[4] + other.0[4],
                ])
            }

            fn sub(self, other: Self) -> Self {
                // Add 2p before subtracting so each limb remains non-negative.
                Self::carry([
                    self.0[0] + 0x000f_ffff_ffff_ffda - other.0[0],
                    self.0[1] + 0x000f_ffff_ffff_fffe - other.0[1],
                    self.0[2] + 0x000f_ffff_ffff_fffe - other.0[2],
                    self.0[3] + 0x000f_ffff_ffff_fffe - other.0[3],
                    self.0[4] + 0x000f_ffff_ffff_fffe - other.0[4],
                ])
            }

            fn neg(self) -> Self {
                Self::ZERO.sub(self)
            }

            fn mul(self, other: Self) -> Self {
                let a = [
                    u128::from(self.0[0]),
                    u128::from(self.0[1]),
                    u128::from(self.0[2]),
                    u128::from(self.0[3]),
                    u128::from(self.0[4]),
                ];
                let b = [
                    u128::from(other.0[0]),
                    u128::from(other.0[1]),
                    u128::from(other.0[2]),
                    u128::from(other.0[3]),
                    u128::from(other.0[4]),
                ];
                let mut t = [0u128; 5];
                for i in 0..5 {
                    for j in 0..5 {
                        let prod = a[i] * b[j];
                        if i + j < 5 {
                            t[i + j] += prod;
                        } else {
                            t[i + j - 5] += prod * 19;
                        }
                    }
                }
                let mask = u128::from(MASK51);
                for _ in 0..2 {
                    let c0 = t[0] >> 51;
                    t[0] &= mask;
                    t[1] += c0;
                    let c1 = t[1] >> 51;
                    t[1] &= mask;
                    t[2] += c1;
                    let c2 = t[2] >> 51;
                    t[2] &= mask;
                    t[3] += c2;
                    let c3 = t[3] >> 51;
                    t[3] &= mask;
                    t[4] += c3;
                    let c4 = t[4] >> 51;
                    t[4] &= mask;
                    t[0] += c4 * 19;
                }
                Self([
                    u64::try_from(t[0]).unwrap_or(0),
                    u64::try_from(t[1]).unwrap_or(0),
                    u64::try_from(t[2]).unwrap_or(0),
                    u64::try_from(t[3]).unwrap_or(0),
                    u64::try_from(t[4]).unwrap_or(0),
                ])
            }

            fn square(self) -> Self {
                self.mul(self)
            }

            fn pow_le(self, exp: &[u8; 32]) -> Self {
                let mut acc = Self::ONE;
                let mut base = self;
                for &byte in exp {
                    for bit in 0..8 {
                        if ((byte >> bit) & 1) != 0 {
                            acc = acc.mul(base);
                        }
                        base = base.square();
                    }
                }
                acc
            }

            fn invert(self) -> Self {
                self.pow_le(&P_MINUS_2_LE)
            }
        }

        #[derive(Clone, Copy)]
        struct ExtPoint {
            x: Fe,
            y: Fe,
            z: Fe,
            t: Fe,
        }

        impl ExtPoint {
            const IDENTITY: Self = Self {
                x: Fe::ZERO,
                y: Fe::ONE,
                z: Fe::ONE,
                t: Fe::ZERO,
            };

            fn curve_d() -> Fe {
                Fe::from_u64(121_665)
                    .neg()
                    .mul(Fe::from_u64(121_666).invert())
            }

            fn basepoint() -> Option<Self> {
                let y = Fe::from_u64(4).mul(Fe::from_u64(5).invert());
                let mut enc = y.to_bytes();
                enc[31] &= 0x7F; // positive (even) x coordinate
                Self::decode(&enc)
            }

            fn decode(bytes: &[u8; 32]) -> Option<Self> {
                let sign = (bytes[31] >> 7) & 1;
                let mut y_bytes = *bytes;
                y_bytes[31] &= 0x7F;
                let y = Fe::from_canonical_le(&y_bytes)?;
                let y2 = y.square();
                let u = y2.sub(Fe::ONE);
                let v = Self::curve_d().mul(y2).add(Fe::ONE);
                let x2 = u.mul(v.invert());
                let mut x = x2.pow_le(&P_PLUS_3_DIV_8_LE);
                if !x.square().eq_fe(x2) {
                    let sqrt_m1 = Fe::from_u64(2).pow_le(&P_MINUS_1_DIV_4_LE);
                    x = x.mul(sqrt_m1);
                    if !x.square().eq_fe(x2) {
                        return None;
                    }
                }
                let x_bytes = x.to_bytes();
                let x_is_zero = x_bytes.iter().all(|&b| b == 0);
                if x_is_zero && sign == 1 {
                    return None;
                }
                if (x_bytes[0] & 1) != sign {
                    x = x.neg();
                }
                Some(Self {
                    x,
                    y,
                    z: Fe::ONE,
                    t: x.mul(y),
                })
            }

            fn add(self, other: Self, two_d: Fe) -> Self {
                let a = self.y.sub(self.x).mul(other.y.sub(other.x));
                let b = self.y.add(self.x).mul(other.y.add(other.x));
                let c = self.t.mul(two_d).mul(other.t);
                let d = self.z.mul(other.z);
                let d = d.add(d);
                let e = b.sub(a);
                let f = d.sub(c);
                let g = d.add(c);
                let h = b.add(a);
                Self {
                    x: e.mul(f),
                    y: g.mul(h),
                    t: e.mul(h),
                    z: f.mul(g),
                }
            }

            fn scalar_mul(self, scalar_le: &[u8; 32], two_d: Fe) -> Self {
                let mut acc = Self::IDENTITY;
                let mut base = self;
                for &byte in scalar_le {
                    for bit in 0..8 {
                        if ((byte >> bit) & 1) != 0 {
                            acc = acc.add(base, two_d);
                        }
                        base = base.add(base, two_d);
                    }
                }
                acc
            }

            fn eq_point(self, other: Self) -> bool {
                self.x.mul(other.z).eq_fe(other.x.mul(self.z))
                    && self.y.mul(other.z).eq_fe(other.y.mul(self.z))
            }
        }

        fn ge_l(limbs: &[u64; 4]) -> bool {
            let mut idx = 4;
            while idx > 0 {
                idx -= 1;
                if limbs[idx] > L_LIMBS[idx] {
                    return true;
                }
                if limbs[idx] < L_LIMBS[idx] {
                    return false;
                }
            }
            true
        }

        fn sub_l(limbs: &mut [u64; 4]) {
            let mut borrow = 0u64;
            for i in 0..4 {
                let (d1, b1) = limbs[i].overflowing_sub(L_LIMBS[i]);
                let (d2, b2) = d1.overflowing_sub(borrow);
                limbs[i] = d2;
                borrow = u64::from(b1 || b2);
            }
        }

        fn reduce_64_mod_l(digest: &[u8; 64]) -> [u8; 32] {
            let mut rem = [0u64; 4];
            let mut byte_idx = 64;
            while byte_idx > 0 {
                byte_idx -= 1;
                let byte = digest[byte_idx];
                let mut bit = 8;
                while bit > 0 {
                    bit -= 1;
                    let incoming = u64::from((byte >> bit) & 1);
                    let carry0 = rem[0] >> 63;
                    rem[0] = (rem[0] << 1) | incoming;
                    let carry1 = rem[1] >> 63;
                    rem[1] = (rem[1] << 1) | carry0;
                    let carry2 = rem[2] >> 63;
                    rem[2] = (rem[2] << 1) | carry1;
                    rem[3] = (rem[3] << 1) | carry2;
                    if ge_l(&rem) {
                        sub_l(&mut rem);
                    }
                }
            }
            let mut out = [0u8; 32];
            for (i, limb) in rem.iter().enumerate() {
                out[i * 8..(i + 1) * 8].copy_from_slice(&limb.to_le_bytes());
            }
            out
        }

        pub(super) fn verify_ed25519(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
            let Ok(pk): Result<[u8; 32], _> = public_key.try_into() else {
                return false;
            };
            if signature.len() != 64 {
                return false;
            }
            let Ok(r_bytes): Result<[u8; 32], _> = signature[0..32].try_into() else {
                return false;
            };
            let Ok(s_bytes): Result<[u8; 32], _> = signature[32..64].try_into() else {
                return false;
            };
            // RFC 8032 section 5.1.7 requires 0 <= S < L.
            let s_limbs = [
                u64::from_le_bytes([
                    s_bytes[0], s_bytes[1], s_bytes[2], s_bytes[3], s_bytes[4], s_bytes[5],
                    s_bytes[6], s_bytes[7],
                ]),
                u64::from_le_bytes([
                    s_bytes[8],
                    s_bytes[9],
                    s_bytes[10],
                    s_bytes[11],
                    s_bytes[12],
                    s_bytes[13],
                    s_bytes[14],
                    s_bytes[15],
                ]),
                u64::from_le_bytes([
                    s_bytes[16],
                    s_bytes[17],
                    s_bytes[18],
                    s_bytes[19],
                    s_bytes[20],
                    s_bytes[21],
                    s_bytes[22],
                    s_bytes[23],
                ]),
                u64::from_le_bytes([
                    s_bytes[24],
                    s_bytes[25],
                    s_bytes[26],
                    s_bytes[27],
                    s_bytes[28],
                    s_bytes[29],
                    s_bytes[30],
                    s_bytes[31],
                ]),
            ];
            if ge_l(&s_limbs) {
                return false;
            }
            let Some(a_point) = ExtPoint::decode(&pk) else {
                return false;
            };
            let Some(r_point) = ExtPoint::decode(&r_bytes) else {
                return false;
            };
            let Some(base_b) = ExtPoint::basepoint() else {
                return false;
            };
            let Ok(digest) = try_sha512_parts(&[&r_bytes, &pk, message]) else {
                return false;
            };
            let k_scalar = reduce_64_mod_l(digest.as_bytes());
            let d = ExtPoint::curve_d();
            let two_d = d.add(d);
            let lhs = base_b.scalar_mul(&s_bytes, two_d);
            let rhs = r_point.add(a_point.scalar_mul(&k_scalar, two_d), two_d);
            lhs.eq_point(rhs)
        }
    }

    impl SignatureVerifier for RealEd25519Verifier {
        fn verify_component(
            &self,
            algorithm: &str,
            public_key: &[u8],
            message: &[u8],
            context: Option<&[u8]>,
            signature: &[u8],
        ) -> bool {
            if algorithm != "ed25519" || context.is_some() {
                return false;
            }
            ed25519_rfc8032::verify_ed25519(public_key, message, signature)
        }
    }

    fn decode_hex_bytes(hex: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let (pairs, remainder) = hex.as_bytes().as_chunks::<2>();
        if !remainder.is_empty() {
            return Err(std::io::Error::other("odd hex length").into());
        }
        let mut out = Vec::with_capacity(pairs.len());
        for pair in pairs {
            let s = core::str::from_utf8(pair)?;
            out.push(u8::from_str_radix(s, 16)?);
        }
        Ok(out)
    }

    /// Real Ed25519 X.509 v3 certificates, PKCS#10 CSR, SPIFFE PoP signature, and RFC 8037 EdDSA
    /// OIDC compact JWS generated with OpenSSL 4.1.1 (1 Dec 2026) (`openssl genpkey -algorithm ED25519`,
    /// `openssl req -new`, `openssl x509 -req`, and `openssl pkeyutl -sign -rawin`).
    const OPENSSL_ROOT_CA_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBHjCB0aADAgECAgEBMAUGAytlcDAlMSMwIQYDVQQDDBpNdW5pbyBPcGVuU1NM
IFRlc3QgUm9vdCBDQTAeFw0yNjExMDEwMDAwMDBaFw0yNzEyMDEwMDAwMDBaMCUx
IzAhBgNVBAMMGk11bmlvIE9wZW5TU0wgVGVzdCBSb290IENBMCowBQYDK2VwAyEA
yQwyPVVeLLLWpBsTXBhtXdEaSnD6SWZlffhSlRgrX3+jJjAkMBIGA1UdEwEB/wQI
MAYBAf8CAQEwDgYDVR0PAQH/BAQDAgEGMAUGAytlcANBACF1gGv+GytKejoFZ9l/
Z6oQKFIeosyL2wGiK+vSmD+j4ntj445vk2d2VO2Q9oOxudTdwBea1+QOneO1U7KL
KQU=
-----END CERTIFICATE-----
";
    const OPENSSL_ROOT_CA_SPKI_SHA256_HEX: &str =
        "9f61d4e5429e41fbe955ef28184d86755ccc536cca135746e6f84bf23faad936";
    const OPENSSL_INTER_CA_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBRTCB+KADAgECAgEQMAUGAytlcDAlMSMwIQYDVQQDDBpNdW5pbyBPcGVuU1NM
IFRlc3QgUm9vdCBDQTAeFw0yNjExMTUwMDAwMDBaFw0yNzExMTUwMDAwMDBaMC0x
KzApBgNVBAMMIk11bmlvIE9wZW5TU0wgVGVzdCBJbnRlcm1lZGlhdGUgQ0EwKjAF
BgMrZXADIQCvDlrHKxEovFJwgWPLGS9OJ+7dp735XeLFC2uemiuSiaNFMEMwEgYD
VR0TAQH/BAgwBgEB/wIBADAOBgNVHQ8BAf8EBAMCAgQwHQYDVR0lBBYwFAYIKwYB
BQUHAwEGCCsGAQUFBwMCMAUGAytlcANBAL28BtOoYrr9Rw4P4WkVncYLP90MJH/9
/RocyyjogHsYvhHH9TPACMbjeeivyKpUwakwjnbXETxzjQvJcYhsLwY=
-----END CERTIFICATE-----
";
    const OPENSSL_INTER_SERVERONLY_CA_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBQTCB9KADAgECAgERMAUGAytlcDAlMSMwIQYDVQQDDBpNdW5pbyBPcGVuU1NM
IFRlc3QgUm9vdCBDQTAeFw0yNjExMTUwMDAwMDBaFw0yNzExMTUwMDAwMDBaMDMx
MTAvBgNVBAMMKE11bmlvIE9wZW5TU0wgU2VydmVyT25seSBJbnRlcm1lZGlhdGUg
Q0EwKjAFBgMrZXADIQDYoKJg33y8QJprzg5KfR3FXrdn2uHnzt8ZvXuCDOuU/6M7
MDkwEgYDVR0TAQH/BAgwBgEB/wIBADAOBgNVHQ8BAf8EBAMCAgQwEwYDVR0lBAww
CgYIKwYBBQUHAwEwBQYDK2VwA0EATfTfP+UiOTaXPvlR6Fdkr+czn3SlGFsRHhRo
qPq1Qeqse5DwjC9FKpYi56HxFXmmJAy2JaH2byqE2mRnF4yuDQ==
-----END CERTIFICATE-----
";
    const OPENSSL_ROOT_CODESIGN_CA_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBOzCB7qADAgECAgECMAUGAytlcDApMScwJQYDVQQDDB5NdW5pbyBPcGVuU1NM
IENvZGVTaWduIFJvb3QgQ0EwHhcNMjYxMTAxMDAwMDAwWhcNMjcxMjAxMDAwMDAw
WjApMScwJQYDVQQDDB5NdW5pbyBPcGVuU1NMIENvZGVTaWduIFJvb3QgQ0EwKjAF
BgMrZXADIQBzZgdiemj84aP+w2q9Q1uELD18XV8nEaS6UhP5kkB8u6M7MDkwEgYD
VR0TAQH/BAgwBgEB/wIBATAOBgNVHQ8BAf8EBAMCAgQwEwYDVR0lBAwwCgYIKwYB
BQUHAwMwBQYDK2VwA0EA/gQZoOD+eALoYW2yLhn+p1acLlbFZ4VZFO2qp9vJhiF/
OPumyKZBJBRuctpvYsTwOZltTvP4Exu+6aoBbkngBw==
-----END CERTIFICATE-----
";
    const OPENSSL_ROOT_CODESIGN_CA_SPKI_SHA256_HEX: &str =
        "0695b8148d20ee5b5095af74ff68c6fef603af6b0080bef0e51fdab74e0ab886";
    const OPENSSL_LEAF_CSR_DER_B64: &str = "\
MIIBIzCB1gIBADAcMRowGAYDVQQDDBFtdW5pby1vcGVuc3NsLWFwaTAqMAUGAytlcAMhAAq9QM95XUQnhnVrKSfiBW5nwQwJfBab0epBxHMyDbvwoIGGMIGDBgkqhkiG9w0BCQ4xdjB0MAkGA1UdEwQCMAAwDgYDVR0PAQH/BAQDAgeAMDgGA1UdEQQxMC+GLXNwaWZmZTovL211bmlvLmV4YW1wbGUvbnMvY29yZS9zYS9vcGVuc3NsLWFwaTAdBgNVHSUEFjAUBggrBgEFBQcDAQYIKwYBBQUHAwIwBQYDK2VwA0EAaqSpc1HoAC79N1tn1WGgcGgDFCdn1xTrP8iw3VCD57iX7e59jidh8qPtinDsPqjfZtYg3z/ON06/YGV0zz5IBA==";
    const OPENSSL_LEAF_SPKI_SHA256_HEX: &str =
        "a81f06df3b9f65e2add189c7b9d74f816bc2eb9c82bcf166491446e5e173562b";
    const OPENSSL_LEAF_CERT_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBcTCCASOgAwIBAgIEESIzRDAFBgMrZXAwLTErMCkGA1UEAwwiTXVuaW8gT3Bl
blNTTCBUZXN0IEludGVybWVkaWF0ZSBDQTAeFw0yNjEyMDEwMDAwMDBaFw0yNjEy
MDEwMDMwMDBaMBwxGjAYBgNVBAMMEW11bmlvLW9wZW5zc2wtYXBpMCowBQYDK2Vw
AyEACr1Az3ldRCeGdWspJ+IFbmfBDAl8FpvR6kHEczINu/CjdjB0MAkGA1UdEwQC
MAAwDgYDVR0PAQH/BAQDAgeAMDgGA1UdEQQxMC+GLXNwaWZmZTovL211bmlvLmV4
YW1wbGUvbnMvY29yZS9zYS9vcGVuc3NsLWFwaTAdBgNVHSUEFjAUBggrBgEFBQcD
AQYIKwYBBQUHAwIwBQYDK2VwA0EAqkh9e1IZhQ6VF1+lLuovLjAuAZTmeabfTUnw
5p+mCSRF60m8zc8fNLvJZ89XRu7v5beSQEfQO6aPyqQF7CIBDg==
-----END CERTIFICATE-----
";
    const OPENSSL_LEAF_UNDER_SERVERONLY_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBdzCCASmgAwIBAgIEESIzRTAFBgMrZXAwMzExMC8GA1UEAwwoTXVuaW8gT3Bl
blNTTCBTZXJ2ZXJPbmx5IEludGVybWVkaWF0ZSBDQTAeFw0yNjEyMDEwMDAwMDBa
Fw0yNjEyMDEwMDMwMDBaMBwxGjAYBgNVBAMMEW11bmlvLW9wZW5zc2wtYXBpMCow
BQYDK2VwAyEACr1Az3ldRCeGdWspJ+IFbmfBDAl8FpvR6kHEczINu/CjdjB0MAkG
A1UdEwQCMAAwDgYDVR0PAQH/BAQDAgeAMDgGA1UdEQQxMC+GLXNwaWZmZTovL211
bmlvLmV4YW1wbGUvbnMvY29yZS9zYS9vcGVuc3NsLWFwaTAdBgNVHSUEFjAUBggr
BgEFBQcDAQYIKwYBBQUHAwIwBQYDK2VwA0EARglGX11MQbBY8o9Aj2NquaE+gWX/
pUU0R/uNIHibBoUru6fks/Xa6yLWh8clY1j6QT+z7jmBsPpY9rr1XSF7Cw==
-----END CERTIFICATE-----
";
    const OPENSSL_LEAF_UNDER_CODESIGN_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBbTCCAR+gAwIBAgIEESIzRjAFBgMrZXAwKTEnMCUGA1UEAwweTXVuaW8gT3Bl
blNTTCBDb2RlU2lnbiBSb290IENBMB4XDTI2MTIwMTAwMDAwMFoXDTI2MTIwMTAw
MzAwMFowHDEaMBgGA1UEAwwRbXVuaW8tb3BlbnNzbC1hcGkwKjAFBgMrZXADIQAK
vUDPeV1EJ4Z1aykn4gVuZ8EMCXwWm9HqQcRzMg278KN2MHQwCQYDVR0TBAIwADAO
BgNVHQ8BAf8EBAMCB4AwOAYDVR0RBDEwL4Ytc3BpZmZlOi8vbXVuaW8uZXhhbXBs
ZS9ucy9jb3JlL3NhL29wZW5zc2wtYXBpMB0GA1UdJQQWMBQGCCsGAQUFBwMBBggr
BgEFBQcDAjAFBgMrZXADQQAh60l1JylAeT3d+77+EB1f9C7Rdz/460XCQypnS6WA
TNrik/63KFkRfPDtykliCXW/dwtGWiCB5WlojBzF4L8B
-----END CERTIFICATE-----
";
    const OPENSSL_SPIFFE_POP_SIG_HEX: &str = "61cb752da74f7a4767c36968247bba44736678a2699becef2b24b7595ee2b28b44f0be594a690f8b50f023a52dea1e318f6f7330cd4d52842f5b01cd8239f501";
    const OPENSSL_OIDC_PUBKEY_HEX: &str =
        "a69d54cf336f33d2630c62664c0340e9b1fa0571837ab0c48c47949830d726fa";
    const OPENSSL_OIDC_COMPACT_JWS: &str = concat!(
        "eyJhbGciOiJFZERTQSIsImtpZCI6Im9wZW5zc2wtZWQyNTUxOS1rMSIsInR5cCI6IkpXVCJ9",
        ".",
        "eyJpc3MiOiJodHRwczovL2lkcC5tdW5pby5leGFtcGxlIiwic3ViIjoic3lzdGVtOnNlcnZpY2VhY2NvdW50OmNvcmU6b3BlbnNzbC1hcGkiLCJhdWQiOiJtdW5pby1zZWNyZXRzIiwianRpIjoib3BlbnNzbC1qdGktMDAxIiwiaWF0IjoxNzk2MDgzMjAwLCJuYmYiOjE3OTYwODMyMDAsImV4cCI6MTc5NjA4MzUwMH0",
        ".",
        "8V7lh9NDhaP5NWgNwqxXZbv9FsFWItnzxFS13zhBoYHcIXlWmAfbMpvw138voKmEgXQ5K3n2d8kzSVe4SFKYBg"
    );

    #[test]
    fn rfc8032_ed25519_and_openssl_interop_vectors() -> TestResult {
        // 1. Validate RealEd25519Verifier against official RFC 8032 section 7.1 test vectors 1..3.
        let rfc_vectors: [(&str, &str, &str); 3] = [
            (
                "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
                "",
                "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
            ),
            (
                "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
                "72",
                "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
            ),
            (
                "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
                "af82",
                "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
            ),
        ];
        for (pk_hex, msg_hex, sig_hex) in rfc_vectors {
            let pk = decode_hex_bytes(pk_hex)?;
            let msg = decode_hex_bytes(msg_hex)?;
            let sig = decode_hex_bytes(sig_hex)?;
            assert!(RealEd25519Verifier.verify_component("ed25519", &pk, &msg, None, &sig));
            let mut bad_sig = sig;
            bad_sig[0] ^= 0x01;
            assert!(!RealEd25519Verifier.verify_component("ed25519", &pk, &msg, None, &bad_sig));
            assert!(!RealEd25519Verifier.verify_component("ml-dsa-65", &pk, &msg, None, &bad_sig));
        }

        // 2. End-to-end verification of genuine OpenSSL 4.1.1 PKCS#10 CSR + 3-level X.509 v3 chain.
        let ta = tenant_a()?;
        let workload = principal("workload:openssl-api")?;
        let spiffe_id = ParsedSpiffeId::parse("spiffe://munio.example/ns/core/sa/openssl-api")?;
        let root_ca_der = decode_pem(OPENSSL_ROOT_CA_PEM, "CERTIFICATE")?;
        let root_fp = try_sha256(&root_ca_der)?;
        let root_spki_fp = Sha256Digest::from_hex(OPENSSL_ROOT_CA_SPKI_SHA256_HEX)?;
        assert_ne!(root_fp, root_spki_fp);
        let root_codesign_der = decode_pem(OPENSSL_ROOT_CODESIGN_CA_PEM, "CERTIFICATE")?;
        let root_codesign_fp = try_sha256(&root_codesign_der)?;
        let root_codesign_spki_fp =
            Sha256Digest::from_hex(OPENSSL_ROOT_CODESIGN_CA_SPKI_SHA256_HEX)?;
        assert_ne!(root_codesign_fp, root_codesign_spki_fp);
        let leaf_fp = Sha256Digest::from_hex(OPENSSL_LEAF_SPKI_SHA256_HEX)?;
        let inter_ca_der = decode_pem(OPENSSL_INTER_CA_PEM, "CERTIFICATE")?;
        let inter_fp = try_sha256(&inter_ca_der)?;
        let inter_serveronly_der = decode_pem(OPENSSL_INTER_SERVERONLY_CA_PEM, "CERTIFICATE")?;
        let inter_serveronly_fp = try_sha256(&inter_serveronly_der)?;
        let csr_der = decode_base64_strict(OPENSSL_LEAF_CSR_DER_B64.as_bytes())?;

        let default_empty_policy = PkiIssuancePolicy::new(
            "munio.example",
            BTreeSet::from([String::from("/ns/core/sa")]),
            BTreeSet::from([CertEku::ClientAuth, CertEku::ServerAuth]),
            BTreeSet::from([PkiSignatureAlgorithm::Ed25519]),
            3_600,
        )?;
        let openssl_csr_subject_der = {
            let parsed_openssl_csr = parse_pkcs10_csr(&csr_der)?;
            assert_ne!(parsed_openssl_csr.subject_der, &[0x30, 0x00]);
            parsed_openssl_csr.subject_der.to_vec()
        };
        let csr_req = PkiCsrRequest {
            tenant_id: ta.clone(),
            requested_ttl_secs: 1_800,
            public_key_fingerprint: leaf_fp,
            csr_der_bytes: csr_der,
        };
        let timing = IssuanceTimingWindow {
            request_sent_at_secs: TEST_ISSUED_AT,
            response_received_at_secs: TEST_ISSUED_AT,
        };
        let valid_chain = vec![
            String::from(OPENSSL_INTER_CA_PEM),
            String::from(OPENSSL_ROOT_CA_PEM),
        ];
        // Default subject policy (`RequireEmpty`) rejects the non-empty OpenSSL Subject DN.
        assert!(matches!(
            default_empty_policy.verify_issued_leaf_certificate(
                &csr_req,
                OPENSSL_LEAF_CERT_PEM,
                OPENSSL_INTER_CA_PEM,
                valid_chain.clone(),
                &PinnedCaTrustAnchor::IssuingCaCertSha256(inter_fp),
                "11:22:33:44",
                Some(TEST_ISSUED_AT + 1_800),
                7,
                &RealEd25519Verifier,
                timing,
            ),
            Err(SecretsError::PkiConstraintViolation(_))
        ));
        let policy = default_empty_policy
            .with_subject_policy(PkiSubjectPolicy::ExactDer(openssl_csr_subject_der))?;
        let issued = policy.verify_issued_leaf_certificate(
            &csr_req,
            OPENSSL_LEAF_CERT_PEM,
            OPENSSL_INTER_CA_PEM,
            valid_chain.clone(),
            &PinnedCaTrustAnchor::IssuingCaCertSha256(inter_fp),
            "11:22:33:44",
            Some(TEST_ISSUED_AT + 1_800),
            7,
            &RealEd25519Verifier,
            timing,
        )?;
        assert_eq!(issued.metadata().serial_number(), "11223344");
        assert_eq!(
            issued.metadata().spiffe_uri(),
            "spiffe://munio.example/ns/core/sa/openssl-api"
        );
        assert_eq!(issued.metadata().trust_bundle_epoch(), 7);

        // Tampering with a single byte of the OpenSSL leaf certificate signature fails closed.
        let mut tampered_leaf_der = decode_pem(OPENSSL_LEAF_CERT_PEM, "CERTIFICATE")?;
        if let Some(last) = tampered_leaf_der.last_mut() {
            *last ^= 0x01;
        }
        let tampered_leaf_pem = encode_pem("CERTIFICATE", &tampered_leaf_der);
        assert!(
            policy
                .verify_issued_leaf_certificate(
                    &csr_req,
                    &tampered_leaf_pem,
                    OPENSSL_INTER_CA_PEM,
                    valid_chain.clone(),
                    &PinnedCaTrustAnchor::IssuingCaCertSha256(inter_fp),
                    "11:22:33:44",
                    Some(TEST_ISSUED_AT + 1_800),
                    7,
                    &RealEd25519Verifier,
                    timing,
                )
                .is_err()
        );

        // Real OpenSSL restrictive non-critical CA EKU chains MUST fail closed in PKI verification.
        let serveronly_chain = vec![
            String::from(OPENSSL_INTER_SERVERONLY_CA_PEM),
            String::from(OPENSSL_ROOT_CA_PEM),
        ];
        assert!(
            policy
                .verify_issued_leaf_certificate(
                    &csr_req,
                    OPENSSL_LEAF_UNDER_SERVERONLY_PEM,
                    OPENSSL_INTER_SERVERONLY_CA_PEM,
                    serveronly_chain.clone(),
                    &PinnedCaTrustAnchor::IssuingCaCertSha256(inter_serveronly_fp),
                    "11:22:33:45",
                    Some(TEST_ISSUED_AT + 1_800),
                    7,
                    &RealEd25519Verifier,
                    timing,
                )
                .is_err()
        );
        let codesign_chain = vec![String::from(OPENSSL_ROOT_CODESIGN_CA_PEM)];
        assert!(
            policy
                .verify_issued_leaf_certificate(
                    &csr_req,
                    OPENSSL_LEAF_UNDER_CODESIGN_PEM,
                    OPENSSL_ROOT_CODESIGN_CA_PEM,
                    codesign_chain,
                    &PinnedCaTrustAnchor::IssuingCaCertSha256(root_codesign_fp),
                    "11:22:33:46",
                    Some(TEST_ISSUED_AT + 1_800),
                    7,
                    &RealEd25519Verifier,
                    timing,
                )
                .is_err()
        );

        // 3. End-to-end SPIFFE X.509-SVID + OpenSSL PoP authentication + OpenSSL OIDC EdDSA JWS.
        let clock = FixedClock::new(TEST_ISSUED_AT);
        let wrap_store = InMemoryWrapStore::new(&clock);
        let mut verifier =
            CryptographicWorkloadVerifier::new(&RealEd25519Verifier, &wrap_store, Arc::new(clock));
        verifier.register_spiffe_trust_domain(
            "munio.example",
            SpiffeTrustDomainConfig::new(
                root_fp,
                BTreeSet::from([PkiSignatureAlgorithm::Ed25519]),
                BTreeSet::from([String::from("/ns/core/sa")]),
                3_600,
            )?,
        )?;
        verifier.register_spiffe_identity(
            spiffe_id.clone(),
            ta.clone(),
            workload.clone(),
            default_test_purposes(),
            default_test_prefixes(),
        )?;

        let channel_binding = [0x77; 32];
        let fixed_nonce_entropy = FixedBytesEntropy::new([0x42; 32]);
        let challenge =
            verifier.issue_spiffe_pop_challenge(&fixed_nonce_entropy, channel_binding, 60)?;
        let pop_sig = decode_hex_bytes(OPENSSL_SPIFFE_POP_SIG_HEX)?;

        // Tampered PoP signature fails closed (without authenticating).
        let mut bad_pop_sig = pop_sig.clone();
        bad_pop_sig[0] ^= 0x80;
        let bad_challenge = verifier.issue_spiffe_pop_challenge(
            &FixedBytesEntropy::new([0x43; 32]),
            channel_binding,
            60,
        )?;
        assert!(
            verifier
                .authenticate(
                    WorkloadIdentityCredential::SpiffeX509Svid {
                        leaf_cert_pem: OPENSSL_LEAF_CERT_PEM,
                        ca_chain_pem: &valid_chain,
                        proof_of_possession: SpiffeProofOfPossession::from_challenge(
                            &bad_challenge,
                            &bad_pop_sig,
                        ),
                        observed_channel_binding: *bad_challenge.channel_binding(),
                    },
                    ta.clone(),
                    workload.clone(),
                )
                .is_err()
        );

        // Real OpenSSL restrictive intermediate CA fails SPIFFE authentication even with valid PoP.
        assert!(
            verifier
                .authenticate(
                    WorkloadIdentityCredential::SpiffeX509Svid {
                        leaf_cert_pem: OPENSSL_LEAF_UNDER_SERVERONLY_PEM,
                        ca_chain_pem: &serveronly_chain,
                        proof_of_possession: SpiffeProofOfPossession::from_challenge(
                            &challenge, &pop_sig,
                        ),
                        observed_channel_binding: *challenge.channel_binding(),
                    },
                    ta.clone(),
                    workload.clone(),
                )
                .is_err()
        );

        // Genuine OpenSSL chain + PoP succeeds under RealEd25519Verifier!
        let spiffe_auth = verifier.authenticate(
            WorkloadIdentityCredential::SpiffeX509Svid {
                leaf_cert_pem: OPENSSL_LEAF_CERT_PEM,
                ca_chain_pem: &valid_chain,
                proof_of_possession: SpiffeProofOfPossession::from_challenge(&challenge, &pop_sig),
                observed_channel_binding: *challenge.channel_binding(),
            },
            ta.clone(),
            workload.clone(),
        )?;
        assert_eq!(spiffe_auth.authenticated_spiffe_id(), Some(&spiffe_id));

        // 4. Genuine OpenSSL 4.1.1 RFC 8037 EdDSA OIDC compact JWS verification.
        let oidc_pk = decode_hex_bytes(OPENSSL_OIDC_PUBKEY_HEX)?;
        verifier.register_oidc_issuer(
            "https://idp.munio.example",
            OidcIssuerTrustConfig::new(
                BTreeSet::from([String::from("munio-secrets")]),
                BTreeMap::from([(
                    String::from("openssl-ed25519-k1"),
                    OidcVerificationKey {
                        algorithm: PkiSignatureAlgorithm::Ed25519,
                        public_key_bytes: oidc_pk,
                    },
                )]),
                BTreeMap::from([(
                    String::from("system:serviceaccount:core:openssl-api"),
                    WorkloadIdentityBinding::new(
                        ta.clone(),
                        workload.clone(),
                        BTreeSet::from([spiffe_id.clone()]),
                        default_test_purposes(),
                        default_test_prefixes(),
                    )?,
                )]),
                3_600,
            )?,
        )?;
        let oidc_verified = verifier.authenticate(
            WorkloadIdentityCredential::OidcJwt {
                compact_jws: OPENSSL_OIDC_COMPACT_JWS,
                expected_audience: "munio-secrets",
            },
            ta.clone(),
            workload.clone(),
        )?;
        assert_eq!(oidc_verified.tenant_id(), &ta);
        assert_eq!(oidc_verified.principal_id(), &workload);
        assert_eq!(
            oidc_verified.authorized_spiffe_ids(),
            &BTreeSet::from([spiffe_id])
        );
        // Immediate replay of the genuine OpenSSL OIDC JWT must fail closed.
        assert!(matches!(
            verifier.authenticate(
                WorkloadIdentityCredential::OidcJwt {
                    compact_jws: OPENSSL_OIDC_COMPACT_JWS,
                    expected_audience: "munio-secrets",
                },
                ta.clone(),
                workload.clone(),
            ),
            Err(SecretsError::AuthPolicyViolation(_))
        ));

        // Tampered OpenSSL JWS signature fails closed.
        let mut tampered_jws = String::from(OPENSSL_OIDC_COMPACT_JWS);
        let replacement = if tampered_jws.ends_with('w') {
            'x'
        } else {
            'w'
        };
        tampered_jws.pop();
        tampered_jws.push(replacement);
        assert!(
            verifier
                .authenticate(
                    WorkloadIdentityCredential::OidcJwt {
                        compact_jws: &tampered_jws,
                        expected_audience: "munio-secrets",
                    },
                    ta,
                    workload,
                )
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn wrapped_storage_object_decode_canonical_rejects_malformed_and_zero_invariant_frames()
    -> Result<(), Box<dyn std::error::Error>> {
        fn push_lp(buf: &mut Vec<u8>, bytes: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
            let len = u32::try_from(bytes.len())?;
            buf.extend_from_slice(&len.to_be_bytes());
            buf.extend_from_slice(bytes);
            Ok(())
        }

        #[expect(
            clippy::too_many_arguments,
            reason = "test frame builder varies each canonical wire field independently"
        )]
        fn build_frame(
            tenant_bytes: &[u8],
            key_name: &[u8],
            object_id: &[u8],
            payload_class: &[u8],
            object_revision: u64,
            kek_version: u64,
            dek_wrap_salt: [u8; 32],
            wrapped_dek: &[u8],
            object_nonce: [u8; 12],
            ciphertext: &[u8],
            digest_flag: u8,
            protected_digest: Option<[u8; 64]>,
            trailing: &[u8],
        ) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
            let mut out = Vec::new();
            out.extend_from_slice(b"MNWSO001");
            out.extend_from_slice(&1u16.to_be_bytes());
            push_lp(&mut out, tenant_bytes)?;
            push_lp(&mut out, key_name)?;
            push_lp(&mut out, object_id)?;
            push_lp(&mut out, payload_class)?;
            out.extend_from_slice(&object_revision.to_be_bytes());
            out.extend_from_slice(&kek_version.to_be_bytes());
            out.extend_from_slice(&dek_wrap_salt);
            push_lp(&mut out, wrapped_dek)?;
            out.extend_from_slice(&[0x11u8; 16]);
            out.extend_from_slice(&object_nonce);
            push_lp(&mut out, ciphertext)?;
            out.extend_from_slice(&[0x22u8; 16]);
            out.push(digest_flag);
            if let Some(d) = protected_digest {
                out.extend_from_slice(&d);
            }
            out.extend_from_slice(trailing);
            Ok(out)
        }

        let valid_tenant = b"11111111-1111-4111-8111-111111111111";
        let valid_key = b"app/storage-kek";
        let valid_obj = b"obj-1";
        let valid_class = PayloadClass::Unprotected.as_str().as_bytes();
        let valid_salt = [0x33u8; 32];
        let valid_dek = b"wrapped-dek-bytes-32-placeholder";
        let valid_nonce = [0x44u8; 12];
        let valid_ct = b"ciphertext-payload";

        // Baseline valid frame decodes cleanly.
        let baseline = build_frame(
            valid_tenant,
            valid_key,
            valid_obj,
            valid_class,
            1,
            1,
            valid_salt,
            valid_dek,
            valid_nonce,
            valid_ct,
            0,
            None,
            &[],
        )?;
        let decoded = WrappedStorageObject::decode_canonical(&baseline)?;
        assert_eq!(decoded.object_revision(), 1);
        assert_eq!(decoded.kek_version(), 1);
        assert_eq!(decoded.dek_wrap_salt(), &valid_salt);
        assert_eq!(decoded.object_nonce(), &valid_nonce);

        // Zero object_revision, zero kek_version, all-zero salt, empty wrapped_dek,
        // all-zero nonce, empty ciphertext, trailing bytes, invalid UTF-8, nil tenant,
        // invalid key_name, empty object_id, unknown payload_class, invalid digest flag,
        // missing/unexpected protected digest.
        let invalid_frames = [
            build_frame(
                valid_tenant,
                valid_key,
                valid_obj,
                valid_class,
                0,
                1,
                valid_salt,
                valid_dek,
                valid_nonce,
                valid_ct,
                0,
                None,
                &[],
            )?,
            build_frame(
                valid_tenant,
                valid_key,
                valid_obj,
                valid_class,
                1,
                0,
                valid_salt,
                valid_dek,
                valid_nonce,
                valid_ct,
                0,
                None,
                &[],
            )?,
            build_frame(
                valid_tenant,
                valid_key,
                valid_obj,
                valid_class,
                1,
                1,
                [0u8; 32],
                valid_dek,
                valid_nonce,
                valid_ct,
                0,
                None,
                &[],
            )?,
            build_frame(
                valid_tenant,
                valid_key,
                valid_obj,
                valid_class,
                1,
                1,
                valid_salt,
                b"",
                valid_nonce,
                valid_ct,
                0,
                None,
                &[],
            )?,
            build_frame(
                valid_tenant,
                valid_key,
                valid_obj,
                valid_class,
                1,
                1,
                valid_salt,
                valid_dek,
                [0u8; 12],
                valid_ct,
                0,
                None,
                &[],
            )?,
            build_frame(
                valid_tenant,
                valid_key,
                valid_obj,
                valid_class,
                1,
                1,
                valid_salt,
                valid_dek,
                valid_nonce,
                b"",
                0,
                None,
                &[],
            )?,
            build_frame(
                &[0xff, 0xfe],
                valid_key,
                valid_obj,
                valid_class,
                1,
                1,
                valid_salt,
                valid_dek,
                valid_nonce,
                valid_ct,
                0,
                None,
                &[],
            )?,
            build_frame(
                b"00000000-0000-0000-0000-000000000000",
                valid_key,
                valid_obj,
                valid_class,
                1,
                1,
                valid_salt,
                valid_dek,
                valid_nonce,
                valid_ct,
                0,
                None,
                &[],
            )?,
            build_frame(
                valid_tenant,
                b"../bad",
                valid_obj,
                valid_class,
                1,
                1,
                valid_salt,
                valid_dek,
                valid_nonce,
                valid_ct,
                0,
                None,
                &[],
            )?,
            build_frame(
                valid_tenant,
                valid_key,
                b"",
                valid_class,
                1,
                1,
                valid_salt,
                valid_dek,
                valid_nonce,
                valid_ct,
                0,
                None,
                &[],
            )?,
            build_frame(
                valid_tenant,
                valid_key,
                valid_obj,
                b"unknown_class",
                1,
                1,
                valid_salt,
                valid_dek,
                valid_nonce,
                valid_ct,
                0,
                None,
                &[],
            )?,
            build_frame(
                valid_tenant,
                valid_key,
                valid_obj,
                PayloadClass::EscrowSecret.as_str().as_bytes(),
                1,
                1,
                valid_salt,
                valid_dek,
                valid_nonce,
                valid_ct,
                0,
                None,
                &[],
            )?,
            build_frame(
                valid_tenant,
                valid_key,
                valid_obj,
                valid_class,
                1,
                1,
                valid_salt,
                valid_dek,
                valid_nonce,
                valid_ct,
                1,
                Some([0x55u8; 64]),
                &[],
            )?,
            build_frame(
                valid_tenant,
                valid_key,
                valid_obj,
                valid_class,
                1,
                1,
                valid_salt,
                valid_dek,
                valid_nonce,
                valid_ct,
                2,
                None,
                &[],
            )?,
            build_frame(
                valid_tenant,
                valid_key,
                valid_obj,
                valid_class,
                1,
                1,
                valid_salt,
                valid_dek,
                valid_nonce,
                valid_ct,
                0,
                None,
                b"extra",
            )?,
        ];
        for frame in &invalid_frames {
            assert!(matches!(
                WrappedStorageObject::decode_canonical(frame),
                Err(SecretsError::StorageIntegrityFailure(_))
            ));
        }

        // Oversized length prefix (> max_len) and truncated length-prefixed field.
        let mut oversized = Vec::new();
        oversized.extend_from_slice(b"MNWSO001");
        oversized.extend_from_slice(&1u16.to_be_bytes());
        oversized.extend_from_slice(&200u32.to_be_bytes());
        assert!(matches!(
            WrappedStorageObject::decode_canonical(&oversized),
            Err(SecretsError::StorageIntegrityFailure(_))
        ));

        let mut truncated = Vec::new();
        truncated.extend_from_slice(b"MNWSO001");
        truncated.extend_from_slice(&1u16.to_be_bytes());
        truncated.extend_from_slice(&36u32.to_be_bytes());
        truncated.extend_from_slice(b"short");
        assert!(matches!(
            WrappedStorageObject::decode_canonical(&truncated),
            Err(SecretsError::StorageIntegrityFailure(_))
        ));

        Ok(())
    }

    #[test]
    fn observed_peer_ip_wrap_store_clock_and_bootstrap_issuer_enforcement() -> TestResult {
        // 1. ObservedPeerIp rejects unspecified and multicast IPv4, IPv6, and IPv4-mapped addresses.
        for bad in [
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1)),
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            IpAddr::V6(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1)),
            IpAddr::V6(Ipv4Addr::UNSPECIFIED.to_ipv6_mapped()),
            IpAddr::V6(Ipv4Addr::new(224, 0, 0, 1).to_ipv6_mapped()),
        ] {
            assert!(matches!(
                ObservedPeerIp::from_transport_peer(bad),
                Err(SecretsError::AuthPolicyViolation(_))
            ));
        }
        let valid_ip =
            ObservedPeerIp::from_transport_peer(IpAddr::V4(Ipv4Addr::new(10, 42, 0, 9)))?;
        assert_eq!(
            valid_ip.as_ip_addr(),
            IpAddr::V4(Ipv4Addr::new(10, 42, 0, 9))
        );

        // 2. Wrap store owns its clock; callers cannot manipulate expiry with external clocks.
        let tenant = tenant_a()?;
        let other_tenant = tenant_b()?;
        let issuer_role = principal("spiffe-bootstrap-issuer")?;
        let consumer_role = principal("bootstrap-consumer")?;
        let other_consumer = principal("other-consumer")?;
        let bootstrap = AppRoleBootstrap::new(
            tenant.clone(),
            issuer_role.clone(),
            consumer_role.clone(),
            120,
            MAX_SECRET_ID_USES,
            600,
            BTreeSet::from(["10.42.0.0/24".to_owned()]),
        )?;

        let store_clock = AtomicClock::new(TEST_ISSUED_AT);
        let store = InMemoryWrapStore::new(&store_clock);
        let auth_clock = FixedClock::new(TEST_ISSUED_AT);
        let mut verifier = CryptographicWorkloadVerifier::new(
            &HmacSignatureVerifier,
            &store,
            Arc::new(store_clock.clone()),
        );
        verifier.register_approle_identity(
            bootstrap,
            BTreeSet::new(),
            default_test_non_pki_purposes(),
            default_test_prefixes(),
        )?;

        // Foreign-verifier bootstrap issuer is rejected; same-verifier issuer succeeds.
        let entropy = CounterEntropy::new(0x91);
        let standalone_issuer = mint_standalone_bootstrap_issuer(
            &tenant,
            &issuer_role,
            &consumer_role,
            TEST_ISSUED_AT,
        )?;
        assert!(matches!(
            verifier.issue_approle_secret_id(&standalone_issuer, &consumer_role, &entropy, 60,),
            Err(SecretsError::AuthPolicyViolation(_))
        ));
        let same_verifier_issuer = authorize_test_bootstrap_issuer(
            &mut verifier,
            &tenant,
            &issuer_role,
            &consumer_role,
            &auth_clock,
        )?;
        let secret_id_one = verifier.issue_approle_secret_id(
            &same_verifier_issuer,
            &consumer_role,
            &entropy,
            60,
        )?;
        let approle_witness = verifier.authenticate(
            WorkloadIdentityCredential::AppRole {
                source_ip: valid_ip,
                wrapped_secret_id: &secret_id_one,
                expected_issuer: &issuer_role,
            },
            tenant.clone(),
            consumer_role.clone(),
        )?;
        assert!(matches!(
            verifier.authorize_bootstrap_issuer(approle_witness, &consumer_role),
            Err(SecretsError::AuthPolicyViolation(_))
        ));

        // Runtime witness with wrong tenant or wrong issuer_role is rejected.
        let wrong_tenant_witness = oidc_auth_on_verifier(
            &mut verifier,
            &store_clock,
            other_tenant,
            issuer_role.clone(),
            TEST_ISSUED_AT,
        )?;
        // Cross-tenant role mismatch fails uniformly with AuthPolicyViolation to prevent
        // leaking whether `consumer_role` exists under another tenant.
        assert!(matches!(
            verifier.authorize_bootstrap_issuer(wrong_tenant_witness, &consumer_role),
            Err(SecretsError::AuthPolicyViolation(
                "AppRole consumer role is not registered with this verifier"
            ))
        ));
        let wrong_role_witness = oidc_auth_on_verifier(
            &mut verifier,
            &store_clock,
            tenant.clone(),
            other_consumer.clone(),
            TEST_ISSUED_AT,
        )?;
        assert!(matches!(
            verifier.authorize_bootstrap_issuer(wrong_role_witness, &consumer_role),
            Err(SecretsError::AuthPolicyViolation(_))
        ));

        // Expired runtime witness is rejected (minted at TEST_ISSUED_AT, then clock advances past expiry).
        let stale_witness = oidc_auth_on_verifier(
            &mut verifier,
            &store_clock,
            tenant.clone(),
            issuer_role.clone(),
            TEST_ISSUED_AT,
        )?;
        let advanced_now = TEST_ISSUED_AT + 5_000;
        store_clock.set(advanced_now);
        assert!(matches!(
            verifier.authorize_bootstrap_issuer(stale_witness, &consumer_role),
            Err(SecretsError::LeaseExpired)
        ));

        // Authorized runtime witness mints TrustedBootstrapIssuer scoped to bootstrap's consumer.
        let valid_witness = oidc_auth_on_verifier(
            &mut verifier,
            &store_clock,
            tenant.clone(),
            issuer_role.clone(),
            advanced_now,
        )?;
        let trusted_issuer = verifier.authorize_bootstrap_issuer(valid_witness, &consumer_role)?;
        assert_eq!(trusted_issuer.tenant_id(), &tenant);
        assert_eq!(trusted_issuer.issuer_id(), &issuer_role);
        assert_eq!(trusted_issuer.authorized_consumer_role(), &consumer_role);

        // Consumer mismatch on issue_wrapped_token fails closed.
        let advanced_clock = FixedClock::new(advanced_now);
        assert!(matches!(
            trusted_issuer.issue_wrapped_token(
                &store,
                &entropy,
                other_consumer,
                &advanced_clock,
                60,
                SecretMaterial::new(b"bootstrap-secret-material".to_vec())?,
            ),
            Err(SecretsError::AuthPolicyViolation(_))
        ));

        // Issuing and expiring are governed exclusively by store_clock.
        let dedicated_clock = AtomicClock::new(advanced_now);
        let dedicated_store = InMemoryWrapStore::new(&dedicated_clock);
        let wrapped = trusted_issuer.issue_wrapped_token(
            &dedicated_store,
            &entropy,
            consumer_role.clone(),
            &advanced_clock,
            60,
            SecretMaterial::new(b"bootstrap-secret-material".to_vec())?,
        )?;
        assert_eq!(dedicated_store.entry_count()?, 1);
        assert_eq!(dedicated_store.purge_expired()?, 0);
        dedicated_clock.set(advanced_now + 61);
        assert!(matches!(
            wrapped.unwrap_once(&dedicated_store, &tenant, &issuer_role, &consumer_role),
            Err(SecretsError::LeaseExpired)
        ));
        // Second expired wrap is evicted by purge_expired().
        dedicated_clock.set(advanced_now + 100);
        let clock_later = FixedClock::new(advanced_now + 100);
        let wrapped_two = trusted_issuer.issue_wrapped_token(
            &dedicated_store,
            &entropy,
            consumer_role.clone(),
            &clock_later,
            30,
            SecretMaterial::new(b"bootstrap-secret-material".to_vec())?,
        )?;
        assert_eq!(dedicated_store.entry_count()?, 1);
        dedicated_clock.set(advanced_now + 131);
        assert_eq!(dedicated_store.purge_expired()?, 1);
        assert_eq!(dedicated_store.entry_count()?, 0);
        assert!(matches!(
            wrapped_two.unwrap_once(&dedicated_store, &tenant, &issuer_role, &consumer_role),
            Err(SecretsError::TokenAlreadyUnwrapped | SecretsError::AuthPolicyViolation(_))
        ));

        Ok(())
    }

    #[test]
    fn verifier_registration_fail_closed_and_explicit_replace_semantics() -> TestResult {
        let tenant = tenant_a()?;
        let role = principal("svc-reg-check")?;
        let issuer_role = principal("svc-reg-issuer")?;
        let clock = FixedClock::new(TEST_ISSUED_AT);
        let wrap_store = InMemoryWrapStore::new(&clock);
        let mut verifier = CryptographicWorkloadVerifier::new(
            &HmacSignatureVerifier,
            &wrap_store,
            Arc::new(clock),
        );
        let (_ca_pem, ca_fp) = test_issuing_ca()?;

        let td = SpiffeTrustDomainConfig::new(
            ca_fp,
            BTreeSet::from([PkiSignatureAlgorithm::Ed25519]),
            BTreeSet::from([String::from("/ns/core")]),
            3_600,
        )?;

        // Trust domain with path suffix is rejected.
        assert!(matches!(
            verifier.register_spiffe_trust_domain("munio.example/ns/bad", td.clone()),
            Err(SecretsError::AuthPolicyViolation(_))
        ));

        // Replacing an unregistered trust domain fails closed.
        assert!(matches!(
            verifier.replace_spiffe_trust_domain("munio.example", td.clone()),
            Err(SecretsError::AuthPolicyViolation(_))
        ));
        verifier.register_spiffe_trust_domain("munio.example", td.clone())?;
        // Duplicate registration fails closed.
        assert!(matches!(
            verifier.register_spiffe_trust_domain("munio.example", td.clone()),
            Err(SecretsError::AuthPolicyViolation(_))
        ));
        // Explicit replacement succeeds.
        verifier.replace_spiffe_trust_domain("munio.example", td)?;

        // SPIFFE identity registration vs replacement.
        let spiffe_id = ParsedSpiffeId::parse("spiffe://munio.example/ns/core/sa/reg-check")?;
        assert!(matches!(
            verifier.replace_spiffe_identity(
                spiffe_id.clone(),
                tenant.clone(),
                role.clone(),
                default_test_purposes(),
                default_test_prefixes(),
            ),
            Err(SecretsError::AuthPolicyViolation(_))
        ));
        verifier.register_spiffe_identity(
            spiffe_id.clone(),
            tenant.clone(),
            role.clone(),
            default_test_purposes(),
            default_test_prefixes(),
        )?;
        assert!(matches!(
            verifier.register_spiffe_identity(
                spiffe_id.clone(),
                tenant.clone(),
                role.clone(),
                default_test_purposes(),
                default_test_prefixes(),
            ),
            Err(SecretsError::AuthPolicyViolation(_))
        ));
        verifier.replace_spiffe_identity(
            spiffe_id.clone(),
            tenant.clone(),
            role.clone(),
            default_test_purposes(),
            default_test_prefixes(),
        )?;

        // OIDC issuer registration vs replacement.
        let binding = WorkloadIdentityBinding::new(
            tenant.clone(),
            role.clone(),
            BTreeSet::from([spiffe_id.clone()]),
            default_test_purposes(),
            default_test_prefixes(),
        )?;
        let oidc_cfg = OidcIssuerTrustConfig::new(
            BTreeSet::from([String::from(TEST_OIDC_AUDIENCE)]),
            BTreeMap::from([(
                String::from(TEST_OIDC_KID),
                OidcVerificationKey {
                    algorithm: PkiSignatureAlgorithm::Ed25519,
                    public_key_bytes: TEST_OIDC_PK.to_vec(),
                },
            )]),
            BTreeMap::from([(String::from(TEST_OIDC_SUBJECT), binding)]),
            MAX_WORKLOAD_TOKEN_TTL_SECS,
        )?;
        assert!(matches!(
            verifier.replace_oidc_issuer(TEST_OIDC_ISSUER, oidc_cfg.clone()),
            Err(SecretsError::AuthPolicyViolation(_))
        ));
        verifier.register_oidc_issuer(TEST_OIDC_ISSUER, oidc_cfg.clone())?;
        assert!(matches!(
            verifier.register_oidc_issuer(TEST_OIDC_ISSUER, oidc_cfg.clone()),
            Err(SecretsError::AuthPolicyViolation(_))
        ));
        verifier.replace_oidc_issuer(TEST_OIDC_ISSUER, oidc_cfg)?;

        // AppRole identity registration vs replacement.
        let approle = AppRoleBootstrap::new(
            tenant,
            issuer_role,
            role,
            120,
            MAX_SECRET_ID_USES,
            600,
            BTreeSet::from(["10.50.0.0/24".to_owned()]),
        )?;
        let spiffe_set = BTreeSet::from([spiffe_id]);
        assert!(matches!(
            verifier.replace_approle_identity(
                approle.clone(),
                spiffe_set.clone(),
                default_test_purposes(),
                default_test_prefixes(),
            ),
            Err(SecretsError::AuthPolicyViolation(_))
        ));
        verifier.register_approle_identity(
            approle.clone(),
            spiffe_set.clone(),
            default_test_purposes(),
            default_test_prefixes(),
        )?;
        assert!(matches!(
            verifier.register_approle_identity(
                approle.clone(),
                spiffe_set.clone(),
                default_test_purposes(),
                default_test_prefixes(),
            ),
            Err(SecretsError::AuthPolicyViolation(_))
        ));
        verifier.replace_approle_identity(
            approle,
            spiffe_set,
            default_test_purposes(),
            default_test_prefixes(),
        )?;

        Ok(())
    }

    #[test]
    fn kv_v2_rfc3339_deletion_time_and_timestamp_validation() -> TestResult {
        // Empty deletion_time is accepted.
        let ok_empty = br#"{"data":{"data":{"value_b64":"aGVsbG8="},"metadata":{"version":1,"destroyed":false,"deletion_time":""}}}"#;
        assert_eq!(
            extract_kv_v2_secret_from_bytes(ok_empty, None, TEST_ISSUED_AT)?.expose_bytes(),
            b"hello"
        );

        // Future deletion_time (UTC, offset, fractional seconds, leap day) is accepted.
        for ts in [
            "2026-12-01T00:00:01Z",
            "2026-12-01T02:00:01+02:00",
            "2026-11-30T19:00:01-05:00",
            "2028-02-29T12:34:56.789123Z",
        ] {
            let body = format!(
                r#"{{"data":{{"data":{{"value_b64":"aGVsbG8="}},"metadata":{{"version":1,"destroyed":false,"deletion_time":"{ts}"}}}}}}"#
            );
            assert_eq!(
                extract_kv_v2_secret_from_bytes(body.as_bytes(), None, TEST_ISSUED_AT)?
                    .expose_bytes(),
                b"hello",
                "expected future timestamp {ts} to be accepted"
            );
        }

        // Exact boundary (deletion_time == TEST_ISSUED_AT = 2026-12-01T00:00:00Z) and past timestamps are rejected.
        for ts in [
            "2026-12-01T00:00:00Z",
            "2026-12-01T02:00:00+02:00",
            "2026-11-30T23:59:59Z",
            "2025-01-01T00:00:00Z",
        ] {
            let body = format!(
                r#"{{"data":{{"data":{{"value_b64":"aGVsbG8="}},"metadata":{{"version":1,"destroyed":false,"deletion_time":"{ts}"}}}}}}"#
            );
            assert!(
                matches!(
                    extract_kv_v2_secret_from_bytes(body.as_bytes(), None, TEST_ISSUED_AT),
                    Err(SecretsError::NotFound)
                ),
                "expected active/past deletion_time {ts} to be rejected as NotFound"
            );
        }

        // Malformed RFC 3339 deletion_time strings fail closed with TransportFailure.
        for bad in [
            "2027-02-29T00:00:00Z",
            "2026-00-01T00:00:00Z",
            "2026-13-01T00:00:00Z",
            "2026-04-31T00:00:00Z",
            "2026-12-01T24:00:00Z",
            "2026-12-01T00:60:00Z",
            "2026-12-01T00:00:60Z",
            "2026-12-01T00:00:00+24:00",
            "2026-12-01T00:00:00+00:60",
            "2026-12-01T00:00:00",
            "2026-12-01T00:00:00.Z",
            "not-a-timestamp",
        ] {
            let body = format!(
                r#"{{"data":{{"data":{{"value_b64":"aGVsbG8="}},"metadata":{{"version":1,"destroyed":false,"deletion_time":"{bad}"}}}}}}"#
            );
            assert!(
                matches!(
                    extract_kv_v2_secret_from_bytes(body.as_bytes(), None, TEST_ISSUED_AT),
                    Err(SecretsError::TransportFailure(_))
                ),
                "expected malformed deletion_time {bad} to fail closed"
            );
        }

        Ok(())
    }

    #[test]
    fn storage_kek_ring_version_cap_and_approval_replay_and_binding_enforcement() -> TestResult {
        let tenant = tenant_a()?;
        let max_u64 = u64::try_from(MAX_KEK_VERSIONS)?;

        // 1. Restoring a ring at exact MAX_KEK_VERSIONS succeeds, and further rotation fails closed.
        let mut full_versions = BTreeMap::new();
        for v in 1..max_u64 {
            full_versions.insert(v, RestoredKekVersion::Destroyed);
        }
        full_versions.insert(
            max_u64,
            RestoredKekVersion::Active {
                key: Box::new(SecretBytes::from_array([0x77; 32])),
                activated_at_secs: TEST_ISSUED_AT,
            },
        );
        let full_controls = StorageEncryptionControls {
            min_decryption_version: max_u64,
            min_encryption_version: max_u64,
            auto_rotate_period_secs: 86_400 * 30,
            convergent_encryption: false,
            exportable: false,
            allow_plaintext_backup: false,
        };
        let mut full_anchor = build_test_restore_anchor(
            &tenant,
            TEST_RING_INSTANCE_ID,
            "capped-kek",
            full_controls.min_decryption_version,
            &full_versions,
        )?;
        full_anchor.auto_rotate_period_secs = 86_400 * 30;
        let ring_clock = FixedClock::new(TEST_ISSUED_AT);
        let mut full_ring = StorageKekRing::restore(
            tenant.clone(),
            TEST_RING_INSTANCE_ID,
            "capped-kek",
            full_controls,
            full_anchor.governance_trust_root,
            &full_anchor,
            full_versions,
            BTreeSet::new(),
        )?;
        assert_eq!(full_ring.ring_instance_id(), TEST_RING_INSTANCE_ID);
        assert!(matches!(
            full_ring.rotate(Box::new(SecretBytes::from_array([0x78; 32])), &ring_clock),
            Err(SecretsError::StorageConfigurationError(_))
        ));

        // Exceeding MAX_KEK_VERSIONS on restore fails closed.
        let mut over_versions = BTreeMap::new();
        for v in 1..=max_u64 {
            over_versions.insert(v, RestoredKekVersion::Destroyed);
        }
        over_versions.insert(
            max_u64 + 1,
            RestoredKekVersion::Active {
                key: Box::new(SecretBytes::from_array([0x79; 32])),
                activated_at_secs: TEST_ISSUED_AT,
            },
        );
        let over_controls = StorageEncryptionControls {
            min_decryption_version: max_u64 + 1,
            min_encryption_version: max_u64 + 1,
            auto_rotate_period_secs: 86_400 * 30,
            convergent_encryption: false,
            exportable: false,
            allow_plaintext_backup: false,
        };
        let mut over_anchor = build_test_restore_anchor(
            &tenant,
            TEST_RING_INSTANCE_ID,
            "over-capped-kek",
            over_controls.min_decryption_version,
            &over_versions,
        )?;
        over_anchor.auto_rotate_period_secs = 86_400 * 30;
        assert!(matches!(
            StorageKekRing::restore(
                tenant.clone(),
                TEST_RING_INSTANCE_ID,
                "over-capped-kek",
                over_controls,
                over_anchor.governance_trust_root,
                &over_anchor,
                over_versions,
                BTreeSet::new(),
            ),
            Err(SecretsError::StorageConfigurationError(_))
        ));

        // Invalid consumed_approval_ids in restore fail closed.
        let single_version = BTreeMap::from([(
            1u64,
            RestoredKekVersion::Active {
                key: Box::new(SecretBytes::from_array([0x61; 32])),
                activated_at_secs: TEST_ISSUED_AT,
            },
        )]);
        let mut single_anchor = build_test_restore_anchor(
            &tenant,
            TEST_RING_INSTANCE_ID,
            "bad-ledger-kek",
            1,
            &single_version,
        )?;
        single_anchor.auto_rotate_period_secs = 86_400 * 30;
        assert!(matches!(
            StorageKekRing::restore(
                tenant.clone(),
                TEST_RING_INSTANCE_ID,
                "bad-ledger-kek",
                StorageEncryptionControls::standard(86_400 * 30),
                single_anchor.governance_trust_root,
                &single_anchor,
                single_version,
                BTreeSet::from([String::new()]),
            ),
            Err(SecretsError::StorageConfigurationError(_))
        ));

        // 2. Destruction approval binding, TTL, clock window, and replay prevention.
        let sig_suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let (approver_key, approver_trusted) = test_cosign_keypair(sig_suite, "approver-k", 0x41);
        let approver_authority =
            build_destruction_authority(tenant.clone(), sig_suite, approver_trusted, 0x51)?;
        let mut ring = StorageKekRing::new(
            tenant.clone(),
            TEST_RING_INSTANCE_ID,
            "replay-kek",
            Box::new(SecretBytes::from_array([0x11; 32])),
            StorageEncryptionControls::standard(86_400 * 30),
            approver_authority.trust_root_binding(),
            &ring_clock,
        )?;
        ring.rotate(Box::new(SecretBytes::from_array([0x22; 32])), &ring_clock)?;
        ring.rotate(Box::new(SecretBytes::from_array([0x33; 32])), &ring_clock)?;
        advance_ring_min_decryption_version(&mut ring, 3, "chg-floor-replay-1", 0x51)?;

        // Wrong ring_instance_id is rejected.
        let wrong_ring_approval = sign_destruction_approval_full(
            &tenant,
            "ring-inst-other",
            ring.ring_genesis_fingerprint(),
            "replay-kek",
            1,
            3,
            "chg-wrong-ring",
            TEST_ISSUED_AT,
            TEST_ISSUED_AT + 3_600,
            true,
            true,
            &approver_key,
        )?;
        assert!(matches!(
            ring.destroy_version(
                1,
                &wrong_ring_approval,
                CryptoProfile::HybridDefenseInDepth,
                sig_suite,
                0,
                None,
                None,
                None,
                &approver_authority,
                1,
                &HmacSignatureVerifier,
                &FixedClock::new(TEST_ISSUED_AT + 10),
            ),
            Err(SecretsError::KeyRetirementUnapproved(_))
        ));

        // Wrong expected_min_decryption_version is rejected.
        let wrong_min_dec_approval = sign_destruction_approval_full(
            &tenant,
            TEST_RING_INSTANCE_ID,
            ring.ring_genesis_fingerprint(),
            "replay-kek",
            1,
            2,
            "chg-wrong-mindec",
            TEST_ISSUED_AT,
            TEST_ISSUED_AT + 3_600,
            true,
            true,
            &approver_key,
        )?;
        assert!(matches!(
            ring.destroy_version(
                1,
                &wrong_min_dec_approval,
                CryptoProfile::HybridDefenseInDepth,
                sig_suite,
                0,
                None,
                None,
                None,
                &approver_authority,
                1,
                &HmacSignatureVerifier,
                &FixedClock::new(TEST_ISSUED_AT + 10),
            ),
            Err(SecretsError::KeyRetirementUnapproved(_))
        ));

        // Approval TTL exceeding MAX_KEY_DESTRUCTION_APPROVAL_TTL_SECS fails closed in both
        // subject encoding and destroy_version validation.
        assert!(matches!(
            encode_key_destruction_approval_subject(
                &tenant,
                TEST_RING_INSTANCE_ID,
                ring.ring_genesis_fingerprint(),
                "replay-kek",
                1,
                3,
                "chg-oversized-ttl",
                TEST_ISSUED_AT,
                TEST_ISSUED_AT + MAX_KEY_DESTRUCTION_APPROVAL_TTL_SECS + 1,
                true,
                true,
            ),
            Err(SecretsError::KeyRetirementUnapproved(_))
        ));
        let mut oversized_ttl_approval = sign_destruction_approval_full(
            &tenant,
            TEST_RING_INSTANCE_ID,
            ring.ring_genesis_fingerprint(),
            "replay-kek",
            1,
            3,
            "chg-oversized-ttl",
            TEST_ISSUED_AT,
            TEST_ISSUED_AT + 3_600,
            true,
            true,
            &approver_key,
        )?;
        oversized_ttl_approval.expires_at_secs =
            TEST_ISSUED_AT + MAX_KEY_DESTRUCTION_APPROVAL_TTL_SECS + 1;
        assert!(matches!(
            ring.destroy_version(
                1,
                &oversized_ttl_approval,
                CryptoProfile::HybridDefenseInDepth,
                sig_suite,
                0,
                None,
                None,
                None,
                &approver_authority,
                1,
                &HmacSignatureVerifier,
                &FixedClock::new(TEST_ISSUED_AT + 10),
            ),
            Err(SecretsError::KeyRetirementUnapproved(_))
        ));

        // Not-yet-valid and expired approval windows fail closed (keeping ring clock monotonic).
        let valid_v1_approval = sign_destruction_approval_full(
            &tenant,
            TEST_RING_INSTANCE_ID,
            ring.ring_genesis_fingerprint(),
            "replay-kek",
            1,
            3,
            "chg-replay-001",
            TEST_ISSUED_AT + 20,
            TEST_ISSUED_AT + 600,
            true,
            true,
            &approver_key,
        )?;
        assert!(matches!(
            ring.destroy_version(
                1,
                &valid_v1_approval,
                CryptoProfile::HybridDefenseInDepth,
                sig_suite,
                0,
                None,
                None,
                None,
                &approver_authority,
                1,
                &HmacSignatureVerifier,
                &FixedClock::new(TEST_ISSUED_AT + 10),
            ),
            Err(SecretsError::KeyRetirementUnapproved(_))
        ));

        // Valid destruction consumes approval_record_id.
        ring.destroy_version(
            1,
            &valid_v1_approval,
            CryptoProfile::HybridDefenseInDepth,
            sig_suite,
            0,
            None,
            None,
            None,
            &approver_authority,
            1,
            &HmacSignatureVerifier,
            &FixedClock::new(TEST_ISSUED_AT + 20),
        )?;
        assert!(ring.consumed_approval_ids().contains("chg-replay-001"));

        // Reusing the same approval_record_id on version 2 is rejected.
        let replayed_v2_approval = sign_destruction_approval_full(
            &tenant,
            TEST_RING_INSTANCE_ID,
            ring.ring_genesis_fingerprint(),
            "replay-kek",
            2,
            3,
            "chg-replay-001",
            TEST_ISSUED_AT + 20,
            TEST_ISSUED_AT + 600,
            true,
            true,
            &approver_key,
        )?;
        assert!(matches!(
            ring.destroy_version(
                2,
                &replayed_v2_approval,
                CryptoProfile::HybridDefenseInDepth,
                sig_suite,
                0,
                None,
                None,
                None,
                &approver_authority,
                1,
                &HmacSignatureVerifier,
                &FixedClock::new(TEST_ISSUED_AT + 20),
            ),
            Err(SecretsError::KeyRetirementUnapproved(_))
        ));

        // Persisted consumed_approval_ids prevent replay across restore.
        let ring_anchor = ring.export_restore_anchor()?;
        let mut restored_ring = StorageKekRing::restore(
            tenant.clone(),
            TEST_RING_INSTANCE_ID,
            "replay-kek",
            ring.controls(),
            ring_anchor.governance_trust_root,
            &ring_anchor,
            BTreeMap::from([
                (1, RestoredKekVersion::Destroyed),
                (
                    2,
                    RestoredKekVersion::DecryptOnly {
                        key: Box::new(SecretBytes::from_array([0x22; 32])),
                        activated_at_secs: TEST_ISSUED_AT,
                    },
                ),
                (
                    3,
                    RestoredKekVersion::Active {
                        key: Box::new(SecretBytes::from_array([0x33; 32])),
                        activated_at_secs: TEST_ISSUED_AT,
                    },
                ),
            ]),
            ring.consumed_approval_ids().clone(),
        )?;
        assert!(matches!(
            restored_ring.destroy_version(
                2,
                &replayed_v2_approval,
                CryptoProfile::HybridDefenseInDepth,
                sig_suite,
                0,
                None,
                None,
                None,
                &approver_authority,
                1,
                &HmacSignatureVerifier,
                &FixedClock::new(TEST_ISSUED_AT + 20),
            ),
            Err(SecretsError::KeyRetirementUnapproved(_))
        ));

        // Expired approval window fails closed at exact expiry boundary.
        let expired_v2_approval = sign_destruction_approval_full(
            &tenant,
            TEST_RING_INSTANCE_ID,
            restored_ring.ring_genesis_fingerprint(),
            "replay-kek",
            2,
            3,
            "chg-expired-002",
            TEST_ISSUED_AT + 20,
            TEST_ISSUED_AT + 600,
            true,
            true,
            &approver_key,
        )?;
        assert!(matches!(
            restored_ring.destroy_version(
                2,
                &expired_v2_approval,
                CryptoProfile::HybridDefenseInDepth,
                sig_suite,
                0,
                None,
                None,
                None,
                &approver_authority,
                1,
                &HmacSignatureVerifier,
                &FixedClock::new(TEST_ISSUED_AT + 600),
            ),
            Err(SecretsError::KeyRetirementUnapproved(_))
        ));

        Ok(())
    }

    #[test]
    fn spiffe_pop_per_channel_quota_immediate_eviction_and_reentrant_verification() -> TestResult {
        let tenant = tenant_a()?;
        let role = principal("svc-pop-quota")?;
        let clock = AtomicClock::new(TEST_ISSUED_AT);
        let wrap_store = InMemoryWrapStore::new(&clock);
        let (ca_pem, ca_fp) = test_issuing_ca()?;
        let spiffe_uri = "spiffe://munio.example/ns/core/sa/pop-quota";
        let spiffe_id = ParsedSpiffeId::parse(spiffe_uri)?;

        // Zero per-channel cap fails closed; default cap is accepted.
        assert!(matches!(
            CryptographicWorkloadVerifier::new(
                &HmacSignatureVerifier,
                &wrap_store,
                Arc::new(clock.clone())
            )
            .with_max_pop_challenges_per_channel(0),
            Err(SecretsError::AuthPolicyViolation(_))
        ));
        let _default_cap_ok = CryptographicWorkloadVerifier::new(
            &HmacSignatureVerifier,
            &wrap_store,
            Arc::new(clock.clone()),
        )
        .with_max_pop_challenges_per_channel(DEFAULT_MAX_POP_CHALLENGES_PER_CHANNEL)?;

        let mut verifier = CryptographicWorkloadVerifier::new(
            &HmacSignatureVerifier,
            &wrap_store,
            Arc::new(clock.clone()),
        )
        .with_max_pop_challenges_per_channel(2)?;
        verifier.register_spiffe_trust_domain(
            "munio.example",
            SpiffeTrustDomainConfig::new(
                ca_fp,
                BTreeSet::from([PkiSignatureAlgorithm::Ed25519]),
                BTreeSet::from([String::from("/ns/core")]),
                3_600,
            )?,
        )?;
        verifier.register_spiffe_identity(
            spiffe_id.clone(),
            tenant.clone(),
            role.clone(),
            default_test_purposes(),
            default_test_prefixes(),
        )?;

        let entropy = CounterEntropy::new(0xA5);
        let ch_a = [0x11u8; 32];
        let ch_b = [0x22u8; 32];
        // Issuing stateless HMAC challenges allocates zero verifier replay state, so unauthenticated
        // callers cannot exhaust verifier memory or per-channel quotas by flooding challenge requests.
        let c1 = verifier.issue_spiffe_pop_challenge(&entropy, ch_a, 20)?;
        let c2 = verifier.issue_spiffe_pop_challenge(&entropy, ch_a, 60)?;
        let c3 = verifier.issue_spiffe_pop_challenge(&entropy, ch_a, 20)?;
        let cb = verifier.issue_spiffe_pop_challenge(&entropy, ch_b, 30)?;
        assert_eq!(verifier.pop_consumed_nonce_count()?, 0);

        let leaf_pk = [0x5Au8; 32];
        let leaf_pem = build_x509_v3_cert_pem(
            &[0x01, 0x02],
            0x17,
            b"261130235900Z",
            0x17,
            b"261201010000Z",
            &leaf_pk,
            &[
                der_basic_constraints_ext(false, None),
                der_key_usage_ext(0x80),
                der_eku_ext(&[CertEku::ServerAuth, CertEku::ClientAuth]),
                der_san_ext(&[spiffe_uri], None),
            ],
        );
        let leaf_der = decode_pem(&leaf_pem, "CERTIFICATE")?;
        let leaf_parsed = parse_x509_v3_cert(&leaf_der)?;
        let leaf_spki_sha256 = try_sha256(leaf_parsed.spki_der)?;
        let sign_challenge =
            |ch: &SpiffePopChallenge| -> Result<OwnedSpiffePop, Box<dyn std::error::Error>> {
                let preimage = encode_spiffe_pop_preimage(
                    ch.challenge_nonce(),
                    ch.channel_binding(),
                    &leaf_spki_sha256,
                    &spiffe_id,
                    ch.issued_at_secs(),
                    ch.expires_at_secs(),
                )?;
                let sig = HmacSignatureVerifier::sign(
                    leaf_parsed.spki_algorithm.as_str(),
                    leaf_parsed.public_key_bytes,
                    &preimage,
                    None,
                );
                Ok(OwnedSpiffePop {
                    challenge_nonce: *ch.challenge_nonce(),
                    channel_binding: *ch.channel_binding(),
                    issued_at_secs: ch.issued_at_secs(),
                    expires_at_secs: ch.expires_at_secs(),
                    challenge_mac: *ch.challenge_mac(),
                    signature: sig,
                })
            };
        let ca_chain = vec![ca_pem];

        // A failed leaf-key signature does NOT allocate replay-table state.
        let bad_pop_c1 = OwnedSpiffePop {
            challenge_nonce: *c1.challenge_nonce(),
            channel_binding: *c1.channel_binding(),
            issued_at_secs: c1.issued_at_secs(),
            expires_at_secs: c1.expires_at_secs(),
            challenge_mac: *c1.challenge_mac(),
            signature: vec![0x00u8; 64],
        };
        assert!(matches!(
            verifier.authenticate(
                WorkloadIdentityCredential::SpiffeX509Svid {
                    leaf_cert_pem: &leaf_pem,
                    ca_chain_pem: &ca_chain,
                    proof_of_possession: bad_pop_c1.as_proof(),
                    observed_channel_binding: bad_pop_c1.channel_binding,
                },
                tenant.clone(),
                role.clone(),
            ),
            Err(SecretsError::AuthPolicyViolation(_))
        ));
        assert_eq!(verifier.pop_consumed_nonce_count()?, 0);

        // Consuming two authenticated challenges fills channel A's per-channel replay quota (2/2).
        let pop_c1 = sign_challenge(&c1)?;
        let pop_c2 = sign_challenge(&c2)?;
        let pop_c3 = sign_challenge(&c3)?;
        let pop_cb = sign_challenge(&cb)?;
        let _auth1 = verifier.authenticate(
            WorkloadIdentityCredential::SpiffeX509Svid {
                leaf_cert_pem: &leaf_pem,
                ca_chain_pem: &ca_chain,
                proof_of_possession: pop_c1.as_proof(),
                observed_channel_binding: pop_c1.channel_binding,
            },
            tenant.clone(),
            role.clone(),
        )?;
        let _auth2 = verifier.authenticate(
            WorkloadIdentityCredential::SpiffeX509Svid {
                leaf_cert_pem: &leaf_pem,
                ca_chain_pem: &ca_chain,
                proof_of_possession: pop_c2.as_proof(),
                observed_channel_binding: pop_c2.channel_binding,
            },
            tenant.clone(),
            role.clone(),
        )?;
        assert_eq!(verifier.pop_consumed_nonce_count()?, 2);

        // A third live authentication on channel A is rejected while channel B remains open.
        assert!(matches!(
            verifier.authenticate(
                WorkloadIdentityCredential::SpiffeX509Svid {
                    leaf_cert_pem: &leaf_pem,
                    ca_chain_pem: &ca_chain,
                    proof_of_possession: pop_c3.as_proof(),
                    observed_channel_binding: pop_c3.channel_binding,
                },
                tenant.clone(),
                role.clone(),
            ),
            Err(SecretsError::AuthPolicyViolation(
                "SPIFFE proof-of-possession per-channel replay limit reached"
            ))
        ));
        let _auth_b = verifier.authenticate(
            WorkloadIdentityCredential::SpiffeX509Svid {
                leaf_cert_pem: &leaf_pem,
                ca_chain_pem: &ca_chain,
                proof_of_possession: pop_cb.as_proof(),
                observed_channel_binding: pop_cb.channel_binding,
            },
            tenant.clone(),
            role.clone(),
        )?;
        assert_eq!(verifier.pop_consumed_nonce_count()?, 3);

        // Replaying consumed c1 fails closed; presenting expired c3 at t+20 returns LeaseExpired.
        assert!(matches!(
            verifier.authenticate(
                WorkloadIdentityCredential::SpiffeX509Svid {
                    leaf_cert_pem: &leaf_pem,
                    ca_chain_pem: &ca_chain,
                    proof_of_possession: pop_c1.as_proof(),
                    observed_channel_binding: pop_c1.channel_binding,
                },
                tenant.clone(),
                role.clone(),
            ),
            Err(SecretsError::AuthPolicyViolation(
                "SPIFFE X.509-SVID proof-of-possession challenge has already been consumed"
            ))
        ));
        clock.set(TEST_ISSUED_AT + 20);
        assert!(matches!(
            verifier.authenticate(
                WorkloadIdentityCredential::SpiffeX509Svid {
                    leaf_cert_pem: &leaf_pem,
                    ca_chain_pem: &ca_chain,
                    proof_of_possession: pop_c3.as_proof(),
                    observed_channel_binding: pop_c3.channel_binding,
                },
                tenant.clone(),
                role.clone(),
            ),
            Err(SecretsError::LeaseExpired)
        ));
        // Once c1's replay entry expires at t+20, a fresh challenge c4 on channel A succeeds while
        // c2 (TTL 60) remains recorded.
        let c4 = verifier.issue_spiffe_pop_challenge(&entropy, ch_a, 20)?;
        let pop_c4 = sign_challenge(&c4)?;
        let _auth4 = verifier.authenticate(
            WorkloadIdentityCredential::SpiffeX509Svid {
                leaf_cert_pem: &leaf_pem,
                ca_chain_pem: &ca_chain,
                proof_of_possession: pop_c4.as_proof(),
                observed_channel_binding: pop_c4.channel_binding,
            },
            tenant,
            role,
        )?;

        Ok(())
    }

    #[test]
    fn oidc_jwt_iat_max_lifetime_and_debug_redaction() -> TestResult {
        let tenant = tenant_a()?;
        let role = principal("svc-oidc-bounds")?;
        let clock = FixedClock::new(TEST_ISSUED_AT);
        let wrap_store = InMemoryWrapStore::new(&clock);

        // Max lifetime validation bounds.
        let binding = WorkloadIdentityBinding::new(
            tenant.clone(),
            role.clone(),
            BTreeSet::new(),
            default_test_non_pki_purposes(),
            default_test_prefixes(),
        )?;
        let base_cfg = OidcIssuerTrustConfig::new(
            BTreeSet::from([String::from(TEST_OIDC_AUDIENCE)]),
            BTreeMap::from([(
                String::from(TEST_OIDC_KID),
                OidcVerificationKey {
                    algorithm: PkiSignatureAlgorithm::Ed25519,
                    public_key_bytes: TEST_OIDC_PK.to_vec(),
                },
            )]),
            BTreeMap::from([(String::from(TEST_OIDC_SUBJECT), binding)]),
            MAX_WORKLOAD_TOKEN_TTL_SECS,
        )?;
        assert!(matches!(
            base_cfg.clone().with_max_credential_lifetime_secs(0),
            Err(SecretsError::AuthPolicyViolation(_))
        ));
        assert!(matches!(
            base_cfg
                .clone()
                .with_max_credential_lifetime_secs(MAX_OIDC_CREDENTIAL_LIFETIME_SECS + 1),
            Err(SecretsError::AuthPolicyViolation(_))
        ));
        let tight_cfg = base_cfg.with_max_credential_lifetime_secs(900)?;
        assert_eq!(tight_cfg.max_credential_lifetime_secs(), 900);

        let mut verifier = CryptographicWorkloadVerifier::new(
            &HmacSignatureVerifier,
            &wrap_store,
            Arc::new(clock),
        );
        verifier.register_oidc_issuer(TEST_OIDC_ISSUER, tight_cfg)?;

        // Missing iat claim fails closed.
        let header = format!(r#"{{"alg":"EdDSA","kid":"{TEST_OIDC_KID}","typ":"JWT"}}"#);
        let no_iat_payload = format!(
            r#"{{"iss":"{TEST_OIDC_ISSUER}","sub":"{TEST_OIDC_SUBJECT}","aud":"{TEST_OIDC_AUDIENCE}","jti":"no-iat-1","exp":{}}}"#,
            TEST_ISSUED_AT + 300
        );
        let no_iat_jwt = build_signed_oidc_jwt_raw(
            &header,
            &no_iat_payload,
            PkiSignatureAlgorithm::Ed25519,
            &TEST_OIDC_PK,
            false,
        );
        assert!(matches!(
            verifier.authenticate(
                WorkloadIdentityCredential::OidcJwt {
                    compact_jws: &no_iat_jwt,
                    expected_audience: TEST_OIDC_AUDIENCE,
                },
                tenant.clone(),
                role.clone(),
            ),
            Err(SecretsError::AuthPolicyViolation(_))
        ));

        // Future iat beyond clock skew fails closed.
        let future_iat_jwt = build_signed_oidc_jwt(
            TEST_OIDC_ISSUER,
            TEST_OIDC_SUBJECT,
            TEST_OIDC_AUDIENCE,
            TEST_ISSUED_AT + DEFAULT_MAX_FUTURE_CLOCK_SKEW_SECS + 10,
            None,
            TEST_ISSUED_AT + 600,
        );
        assert!(matches!(
            verifier.authenticate(
                WorkloadIdentityCredential::OidcJwt {
                    compact_jws: &future_iat_jwt,
                    expected_audience: TEST_OIDC_AUDIENCE,
                },
                tenant.clone(),
                role.clone(),
            ),
            Err(SecretsError::AuthPolicyViolation(_))
        ));

        // Lifetime exceeding max_credential_lifetime_secs (901 > 900) fails closed.
        let long_lived_jwt = build_signed_oidc_jwt(
            TEST_OIDC_ISSUER,
            TEST_OIDC_SUBJECT,
            TEST_OIDC_AUDIENCE,
            TEST_ISSUED_AT - 1,
            None,
            TEST_ISSUED_AT + 900,
        );
        assert!(matches!(
            verifier.authenticate(
                WorkloadIdentityCredential::OidcJwt {
                    compact_jws: &long_lived_jwt,
                    expected_audience: TEST_OIDC_AUDIENCE,
                },
                tenant.clone(),
                role.clone(),
            ),
            Err(SecretsError::AuthPolicyViolation(_))
        ));

        // Exact boundary (exp - iat == 900) succeeds.
        let exact_jwt = build_signed_oidc_jwt(
            TEST_OIDC_ISSUER,
            TEST_OIDC_SUBJECT,
            TEST_OIDC_AUDIENCE,
            TEST_ISSUED_AT,
            None,
            TEST_ISSUED_AT + 900,
        );
        let _verified = verifier.authenticate(
            WorkloadIdentityCredential::OidcJwt {
                compact_jws: &exact_jwt,
                expected_audience: TEST_OIDC_AUDIENCE,
            },
            tenant,
            role,
        )?;

        // Debug representation of ParsedOidcJwt redacts raw signing_input and signature.
        let parsed = parse_oidc_compact_jws(&exact_jwt)?;
        let debug_str = format!("{parsed:?}");
        assert!(debug_str.contains("[REDACTED]"));
        let signing_prefix = exact_jwt.split('.').next().unwrap_or("");
        assert!(!signing_prefix.is_empty());
        assert!(!debug_str.contains(signing_prefix));

        Ok(())
    }

    #[test]
    fn ca_full_der_pinning_root_anchor_and_rfc5280_mixed_san_parsing() -> TestResult {
        let tenant = tenant_a()?;
        let leaf_pk = [0x7Bu8; 32];
        let spiffe_uri = "spiffe://munio.example/ns/core/sa/der-pin";

        // 1. Re-signed CA certificate with identical keypair/SPKI has a different full DER digest.
        let (ca_pem, ca_der_fp) = test_issuing_ca()?;
        let (resigned_ca_pem, resigned_ca_der_fp) = build_x509_v3_ca_cert_pem(
            PkiSignatureAlgorithm::Ed25519,
            &TEST_CA_PK,
            TEST_ISSUER_CN,
            0x17,
            b"261102000000Z",
            0x17,
            b"271202000000Z",
            &[
                der_basic_constraints_ext(true, Some(0)),
                der_key_usage_ext(0x04),
            ],
        )?;
        assert_ne!(ca_der_fp, resigned_ca_der_fp);

        let policy = PkiIssuancePolicy::new(
            "munio.example",
            BTreeSet::from([String::from("/ns/core")]),
            BTreeSet::from([CertEku::ServerAuth, CertEku::ClientAuth]),
            BTreeSet::from([PkiSignatureAlgorithm::Ed25519]),
            3_600,
        )?;
        let (csr_der_bytes, public_key_fingerprint) = build_pkcs10_csr_der(
            &leaf_pk,
            &[
                der_key_usage_ext(0x80),
                der_san_ext(&[spiffe_uri], None),
                der_eku_ext(&[CertEku::ServerAuth, CertEku::ClientAuth]),
            ],
            false,
        )?;
        let csr = PkiCsrRequest {
            tenant_id: tenant,
            requested_ttl_secs: 3_600,
            public_key_fingerprint,
            csr_der_bytes,
        };
        let leaf_pem = build_x509_v3_cert_pem(
            &[0x11, 0x22],
            0x17,
            b"261130235930Z",
            0x17,
            b"261201003000Z",
            &leaf_pk,
            &[
                der_basic_constraints_ext(false, None),
                der_key_usage_ext(0x80),
                der_eku_ext(&[CertEku::ServerAuth, CertEku::ClientAuth]),
                der_san_ext(&[spiffe_uri], None),
            ],
        );
        let timing = IssuanceTimingWindow::exact(TEST_ISSUED_AT);

        // Pinning original CA DER accepts original CA and rejects re-signed CA with identical SPKI.
        let _ok_leaf = policy.verify_issued_leaf_certificate(
            &csr,
            &leaf_pem,
            &ca_pem,
            vec![ca_pem.clone()],
            &PinnedCaTrustAnchor::IssuingCaCertSha256(ca_der_fp),
            "11:22",
            None,
            1,
            &HmacSignatureVerifier,
            timing,
        )?;
        assert!(matches!(
            policy.verify_issued_leaf_certificate(
                &csr,
                &leaf_pem,
                &resigned_ca_pem,
                vec![resigned_ca_pem.clone()],
                &PinnedCaTrustAnchor::IssuingCaCertSha256(ca_der_fp),
                "11:22",
                None,
                1,
                &HmacSignatureVerifier,
                timing,
            ),
            Err(SecretsError::PkiConstraintViolation(_))
        ));

        // 2. RootCaCertSha256 verifies a full [intermediate, root] chain and rejects intermediate-only chains.
        let root_pk = [0x9Au8; 32];
        let inter_pk = [0x9Bu8; 32];
        let (root_pem, root_der_fp) = build_x509_v3_ca_cert_pem(
            PkiSignatureAlgorithm::Ed25519,
            &root_pk,
            "Munio Test Root CA",
            0x17,
            b"261101000000Z",
            0x17,
            b"281101000000Z",
            &[
                der_basic_constraints_ext(true, Some(1)),
                der_key_usage_ext(0x04),
            ],
        )?;
        let (inter_pem, inter_der_fp) = build_x509_v3_ca_cert_pem_signed(
            PkiSignatureAlgorithm::Ed25519,
            &inter_pk,
            "Munio Test Intermediate CA",
            PkiSignatureAlgorithm::Ed25519,
            &root_pk,
            "Munio Test Root CA",
            0x17,
            b"261101000000Z",
            0x17,
            b"271201000000Z",
            &[
                der_basic_constraints_ext(true, Some(0)),
                der_key_usage_ext(0x04),
            ],
            false,
        )?;
        let chained_leaf_pem = build_x509_v3_cert_pem_custom(
            &[0x33, 0x44],
            0x17,
            b"261130235930Z",
            0x17,
            b"261201003000Z",
            "Munio Test Intermediate CA",
            PkiSignatureAlgorithm::Ed25519,
            PkiSignatureAlgorithm::Ed25519,
            &leaf_pk,
            &inter_pk,
            &[
                der_basic_constraints_ext(false, None),
                der_key_usage_ext(0x80),
                der_eku_ext(&[CertEku::ServerAuth, CertEku::ClientAuth]),
                der_san_ext(&[spiffe_uri], None),
            ],
            false,
        );
        let _ok_root_anchored = policy.verify_issued_leaf_certificate(
            &csr,
            &chained_leaf_pem,
            &inter_pem,
            vec![inter_pem.clone(), root_pem],
            &PinnedCaTrustAnchor::RootCaCertSha256(root_der_fp),
            "33:44",
            None,
            1,
            &HmacSignatureVerifier,
            timing,
        )?;
        // Intermediate-only chain fails closed when RootCaCertSha256 is required.
        assert!(matches!(
            policy.verify_issued_leaf_certificate(
                &csr,
                &chained_leaf_pem,
                &inter_pem,
                vec![inter_pem.clone()],
                &PinnedCaTrustAnchor::RootCaCertSha256(inter_der_fp),
                "33:44",
                None,
                1,
                &HmacSignatureVerifier,
                timing,
            ),
            Err(SecretsError::PkiConstraintViolation(_))
        ));

        // 3. SPIFFE strict single-URI SAN parsing rejects any non-URI GeneralName
        // (DNS, IP, directoryName, otherName) alongside a SPIFFE URI SAN, as well as unknown tags.
        let mixed_san_ext = der_ext(
            OID_SUBJECT_ALT_NAME,
            true,
            &der_seq(&[
                der_tlv(0x82, b"workload.munio.example"),
                der_tlv(0x87, &[10, 0, 0, 1]),
                der_tlv(0xA4, &der_dn("Workload DirName")),
                der_tlv(0x86, spiffe_uri.as_bytes()),
            ]),
        );
        let mixed_san_leaf_pem = build_x509_v3_cert_pem(
            &[0x55, 0x66],
            0x17,
            b"261130235930Z",
            0x17,
            b"261201003000Z",
            &leaf_pk,
            &[
                der_basic_constraints_ext(false, None),
                der_key_usage_ext(0x80),
                der_eku_ext(&[CertEku::ServerAuth, CertEku::ClientAuth]),
                mixed_san_ext,
            ],
        );
        let mixed_der = decode_pem(&mixed_san_leaf_pem, "CERTIFICATE")?;
        assert!(matches!(
            parse_x509_v3_cert(&mixed_der),
            Err(SecretsError::PkiConstraintViolation(_))
        ));

        // Unknown GeneralName tag 0x89 fails closed.
        let unknown_tag_san_ext = der_ext(
            OID_SUBJECT_ALT_NAME,
            true,
            &der_seq(&[
                der_tlv(0x89, b"unknown-general-name"),
                der_tlv(0x86, spiffe_uri.as_bytes()),
            ]),
        );
        let unknown_san_leaf_pem = build_x509_v3_cert_pem(
            &[0x55, 0x67],
            0x17,
            b"261130235930Z",
            0x17,
            b"261201003000Z",
            &leaf_pk,
            &[
                der_basic_constraints_ext(false, None),
                der_key_usage_ext(0x80),
                der_eku_ext(&[CertEku::ServerAuth, CertEku::ClientAuth]),
                unknown_tag_san_ext,
            ],
        );
        let unknown_der = decode_pem(&unknown_san_leaf_pem, "CERTIFICATE")?;
        assert!(matches!(
            parse_x509_v3_cert(&unknown_der),
            Err(SecretsError::PkiConstraintViolation(_))
        ));

        Ok(())
    }

    #[test]
    fn bootstrap_issuer_expiry_and_policy_generation_invalidation() -> TestResult {
        let tenant = tenant_a()?;
        let issuer_role = principal("svc-bootstrap-gen-issuer")?;
        let consumer_role = principal("svc-bootstrap-gen-consumer")?;
        let clock = AtomicClock::new(TEST_ISSUED_AT);
        let wrap_store = InMemoryWrapStore::new(&clock);
        let mut verifier = CryptographicWorkloadVerifier::new(
            &HmacSignatureVerifier,
            &wrap_store,
            Arc::new(clock.clone()),
        );

        let spiffe_id = ParsedSpiffeId::parse("spiffe://munio.example/ns/core/sa/gen-check")?;
        let (_, ca_fp) = test_issuing_ca()?;
        let td_cfg = SpiffeTrustDomainConfig::new(
            ca_fp,
            BTreeSet::from([PkiSignatureAlgorithm::Ed25519]),
            BTreeSet::from([String::from("/ns/core/sa")]),
            3_600,
        )?;
        verifier.register_spiffe_trust_domain("munio.example", td_cfg.clone())?;
        verifier.register_spiffe_identity(
            spiffe_id.clone(),
            tenant.clone(),
            consumer_role.clone(),
            default_test_purposes(),
            default_test_prefixes(),
        )?;
        let approle = AppRoleBootstrap::new(
            tenant.clone(),
            issuer_role.clone(),
            consumer_role.clone(),
            120,
            1,
            600,
            BTreeSet::from([String::from("10.60.0.0/24")]),
        )?;
        verifier.register_approle_identity(
            approle.clone(),
            BTreeSet::from([spiffe_id.clone()]),
            default_test_purposes(),
            default_test_prefixes(),
        )?;
        let oidc_binding = WorkloadIdentityBinding::new(
            tenant.clone(),
            consumer_role.clone(),
            BTreeSet::from([spiffe_id.clone()]),
            default_test_purposes(),
            default_test_prefixes(),
        )?;
        let oidc_cfg = OidcIssuerTrustConfig::new(
            BTreeSet::from([String::from(TEST_OIDC_AUDIENCE)]),
            BTreeMap::from([(
                String::from(TEST_OIDC_KID),
                OidcVerificationKey {
                    algorithm: PkiSignatureAlgorithm::Ed25519,
                    public_key_bytes: TEST_OIDC_PK.to_vec(),
                },
            )]),
            BTreeMap::from([(String::from("sub-gen"), oidc_binding)]),
            600,
        )?;
        verifier.register_oidc_issuer("https://gen-oidc.munio.example", oidc_cfg.clone())?;

        let entropy = CounterEntropy::new(0xC1);

        // Replacement of each trust-policy table invalidates previously minted bootstrap issuers.
        for mutation in 0..4u8 {
            let witness = authorize_test_bootstrap_issuer(
                &mut verifier,
                &tenant,
                &issuer_role,
                &consumer_role,
                &clock,
            )?;
            let gen_before = witness.trust_policy_generation();
            assert_eq!(witness.authenticated_at_secs(), TEST_ISSUED_AT);
            assert_eq!(
                witness.expires_at_secs(),
                TEST_ISSUED_AT + crate::auth::MAX_BOOTSTRAP_ISSUER_CAPABILITY_TTL_SECS
            );
            // Valid before mutation.
            let _ok_before =
                verifier.issue_approle_secret_id(&witness, &consumer_role, &entropy, 30)?;
            match mutation {
                0 => verifier.replace_spiffe_trust_domain("munio.example", td_cfg.clone())?,
                1 => verifier.replace_spiffe_identity(
                    spiffe_id.clone(),
                    tenant.clone(),
                    consumer_role.clone(),
                    default_test_purposes(),
                    default_test_prefixes(),
                )?,
                2 => verifier
                    .replace_oidc_issuer("https://gen-oidc.munio.example", oidc_cfg.clone())?,
                _ => verifier.replace_approle_identity(
                    approle.clone(),
                    BTreeSet::from([spiffe_id.clone()]),
                    default_test_purposes(),
                    default_test_prefixes(),
                )?,
            }
            assert!(matches!(
                verifier.issue_approle_secret_id(&witness, &consumer_role, &entropy, 30),
                Err(SecretsError::AuthPolicyViolation(_))
            ));
            let fresh = authorize_test_bootstrap_issuer(
                &mut verifier,
                &tenant,
                &issuer_role,
                &consumer_role,
                &clock,
            )?;
            assert_eq!(fresh.trust_policy_generation(), gen_before + 1);
            let _ok_after =
                verifier.issue_approle_secret_id(&fresh, &consumer_role, &entropy, 30)?;
        }

        // Issuer fails closed before authenticated_at and at/after expires_at.
        let expiring = authorize_test_bootstrap_issuer(
            &mut verifier,
            &tenant,
            &issuer_role,
            &consumer_role,
            &clock,
        )?;
        clock.set(TEST_ISSUED_AT - 1);
        assert_eq!(
            verifier
                .issue_approle_secret_id(&expiring, &consumer_role, &entropy, 30,)
                .err(),
            Some(SecretsError::LeaseExpired)
        );
        clock.set(expiring.expires_at_secs());
        assert_eq!(
            verifier
                .issue_approle_secret_id(&expiring, &consumer_role, &entropy, 30,)
                .err(),
            Some(SecretsError::LeaseExpired)
        );
        clock.set(TEST_ISSUED_AT);

        Ok(())
    }

    #[test]
    fn spiffe_single_uri_san_rejects_every_non_uri_general_name_in_csr_and_leaf() -> TestResult {
        let spiffe_uri = "spiffe://munio.example/ns/core/sa/strict-san";
        let leaf_pk = [0x4Cu8; 32];
        let other_name_tlv = der_tlv(0xA0, &der_seq(&[der_oid(&[1, 3, 6, 1, 5, 5, 7, 8, 5])]));
        let non_uri_entries = [
            der_tlv(0x82, b"dns.munio.example"),
            der_tlv(0x87, &[10, 0, 0, 7]),
            der_tlv(0xA4, &der_dn("DirName Extra")),
            other_name_tlv,
        ];
        for extra in non_uri_entries {
            let san_ext = der_ext(
                OID_SUBJECT_ALT_NAME,
                true,
                &der_seq(&[extra, der_tlv(0x86, spiffe_uri.as_bytes())]),
            );
            let leaf_pem = build_x509_v3_cert_pem(
                &[0x77, 0x01],
                0x17,
                b"261130235930Z",
                0x17,
                b"261201003000Z",
                &leaf_pk,
                &[
                    der_basic_constraints_ext(false, None),
                    der_key_usage_ext(0x80),
                    der_eku_ext(&[CertEku::ServerAuth, CertEku::ClientAuth]),
                    san_ext.clone(),
                ],
            );
            let leaf_der = decode_pem(&leaf_pem, "CERTIFICATE")?;
            assert!(matches!(
                parse_x509_v3_cert(&leaf_der),
                Err(SecretsError::PkiConstraintViolation(_))
            ));
            let (csr_der, _) = build_pkcs10_csr_der(&leaf_pk, &[san_ext], false)?;
            assert!(matches!(
                parse_pkcs10_csr(&csr_der),
                Err(SecretsError::PkiConstraintViolation(_))
            ));
        }
        Ok(())
    }

    #[test]
    fn verifier_bound_caller_grants_reject_widening_and_allow_narrowing() -> TestResult {
        let tenant = tenant_a()?;
        let role = principal("svc-grant-check")?;
        let spiffe_uri = "spiffe://munio.example/ns/core/sa/grant-check";
        let parsed = ParsedSpiffeId::parse(spiffe_uri)?;
        let (ca_pem, ca_fp) = build_x509_v3_ca_cert_pem(
            PkiSignatureAlgorithm::Ed25519,
            &TEST_CA_PK,
            TEST_ISSUER_CN,
            0x17,
            b"700101000000Z",
            0x17,
            b"491231235959Z",
            &[
                der_basic_constraints_ext(true, Some(0)),
                der_key_usage_ext(0x04),
            ],
        )?;
        let leaf_pem = build_x509_v3_cert_pem(
            &[0x5F, 0x02],
            0x17,
            b"700101000000Z",
            0x17,
            b"491231235959Z",
            &[0x56u8; 32],
            &[
                der_basic_constraints_ext(false, None),
                der_key_usage_ext(0x80),
                der_san_ext(&[spiffe_uri], None),
                der_eku_ext(&[CertEku::ClientAuth, CertEku::ServerAuth]),
            ],
        );
        let clock = AtomicClock::new(TEST_ISSUED_AT);
        let wrap_store = InMemoryWrapStore::new(&clock);
        let mut verifier = CryptographicWorkloadVerifier::new(
            &HmacSignatureVerifier,
            &wrap_store,
            Arc::new(clock.clone()),
        );
        verifier.register_spiffe_trust_domain(
            parsed.trust_domain(),
            SpiffeTrustDomainConfig::new(
                ca_fp,
                PkiSignatureAlgorithm::default_allowed(),
                BTreeSet::from([String::from(parsed.path())]),
                MAX_WORKLOAD_TOKEN_TTL_SECS,
            )?,
        )?;
        verifier.register_spiffe_identity(
            parsed.clone(),
            tenant.clone(),
            role.clone(),
            BTreeSet::from([
                SecretPurpose::DatabaseCredential,
                SecretPurpose::TransportPki,
            ]),
            BTreeSet::from([String::from("db/app"), String::from("pki/leaf")]),
        )?;
        let entropy = CounterEntropy::new(711);
        let spiffe_reauth = |verifier: &mut CryptographicWorkloadVerifier<'_>,
                             now_secs: u64,
                             purposes: Option<BTreeSet<SecretPurpose>>,
                             prefixes: Option<BTreeSet<String>>|
         -> Result<VerifiedWorkloadAuth, Box<dyn std::error::Error>> {
            if let (Some(p), Some(pref)) = (purposes, prefixes) {
                verifier.replace_spiffe_identity(
                    parsed.clone(),
                    tenant.clone(),
                    role.clone(),
                    p,
                    pref,
                )?;
            }
            clock.set(now_secs);
            let step_clock = FixedClock::new(now_secs);
            let (_ch, pop) =
                sign_spiffe_pop(verifier, &entropy, &leaf_pem, &step_clock, [0x5B; 32])?;
            Ok(verifier.authenticate(
                WorkloadIdentityCredential::SpiffeX509Svid {
                    leaf_cert_pem: &leaf_pem,
                    ca_chain_pem: std::slice::from_ref(&ca_pem),
                    proof_of_possession: pop.as_proof(),
                    observed_channel_binding: pop.channel_binding,
                },
                tenant.clone(),
                role.clone(),
            )?)
        };
        let auth = spiffe_reauth(&mut verifier, TEST_ISSUED_AT, None, None)?;
        let lease = IssuedLease::issue(auth, "lease-grant-1", 300)?;

        // Self-granting an unauthorized purpose fails closed.
        assert!(matches!(
            WorkloadCallerContext::from_lease(
                lease.clone(),
                BTreeSet::from([SecretPurpose::StorageKek]),
                BTreeSet::from([String::from("db/app")]),
            ),
            Err(SecretsError::AuthPolicyViolation(_))
        ));

        // Self-granting a sibling or ancestor path prefix (including non-segment boundary) fails closed.
        for wider_prefix in ["db", "db/app-evil", "db/other", "pki"] {
            assert!(matches!(
                WorkloadCallerContext::from_lease(
                    lease.clone(),
                    BTreeSet::from([SecretPurpose::DatabaseCredential]),
                    BTreeSet::from([String::from(wider_prefix)]),
                ),
                Err(SecretsError::AuthPolicyViolation(_))
            ));
        }

        // Narrowing to a subset of purposes and segment-delimited child prefixes succeeds.
        let narrowed = WorkloadCallerContext::from_lease(
            lease.clone(),
            BTreeSet::from([SecretPurpose::DatabaseCredential]),
            BTreeSet::from([String::from("db/app/readonly")]),
        )?;
        assert_eq!(
            narrowed.allowed_purposes(),
            &BTreeSet::from([SecretPurpose::DatabaseCredential])
        );
        assert_eq!(
            narrowed.allowed_path_prefixes(),
            &BTreeSet::from([String::from("db/app/readonly")])
        );

        // Renewal cannot widen purposes or path prefixes, but may narrow them.
        let wider_purpose_reauth = spiffe_reauth(
            &mut verifier,
            TEST_ISSUED_AT + 120,
            Some(BTreeSet::from([
                SecretPurpose::DatabaseCredential,
                SecretPurpose::TransportPki,
                SecretPurpose::EscrowSecret,
            ])),
            Some(BTreeSet::from([String::from("db/app")])),
        )?;
        assert!(matches!(
            lease.clone().renew(wider_purpose_reauth, 300),
            Err(SecretsError::AuthPolicyViolation(_))
        ));

        let wider_prefix_reauth = spiffe_reauth(
            &mut verifier,
            TEST_ISSUED_AT + 120,
            Some(BTreeSet::from([SecretPurpose::DatabaseCredential])),
            Some(BTreeSet::from([String::from("db")])),
        )?;
        assert!(matches!(
            lease.clone().renew(wider_prefix_reauth, 300),
            Err(SecretsError::AuthPolicyViolation(_))
        ));

        let narrower_reauth = spiffe_reauth(
            &mut verifier,
            TEST_ISSUED_AT + 120,
            Some(BTreeSet::from([SecretPurpose::DatabaseCredential])),
            Some(BTreeSet::from([String::from("db/app/readonly")])),
        )?;
        let mut renewed = lease;
        renewed.renew(narrower_reauth, 300)?;
        assert_eq!(
            renewed.allowed_purposes(),
            &BTreeSet::from([SecretPurpose::DatabaseCredential])
        );
        assert_eq!(
            renewed.allowed_path_prefixes(),
            &BTreeSet::from([String::from("db/app/readonly")])
        );
        Ok(())
    }

    #[test]
    fn oidc_jwt_jti_validation_replay_protection_capacity_and_unauthenticated_isolation()
    -> TestResult {
        let tenant = tenant_a()?;
        let other_tenant = tenant_b()?;
        let role = principal("svc-oidc-jti")?;
        let clock = AtomicClock::new(TEST_ISSUED_AT);
        let wrap_store = InMemoryWrapStore::new(&clock);

        assert!(matches!(
            CryptographicWorkloadVerifier::new(
                &HmacSignatureVerifier,
                &wrap_store,
                Arc::new(clock.clone())
            )
            .with_max_oidc_jti_entries(0),
            Err(SecretsError::AuthPolicyViolation(_))
        ));

        let mut verifier = CryptographicWorkloadVerifier::new(
            &HmacSignatureVerifier,
            &wrap_store,
            Arc::new(clock.clone()),
        )
        .with_max_oidc_jti_entries(2)?;
        let binding = WorkloadIdentityBinding::new(
            tenant.clone(),
            role.clone(),
            BTreeSet::new(),
            default_test_non_pki_purposes(),
            default_test_prefixes(),
        )?;
        let cfg = OidcIssuerTrustConfig::new(
            BTreeSet::from([String::from(TEST_OIDC_AUDIENCE)]),
            BTreeMap::from([(
                String::from(TEST_OIDC_KID),
                OidcVerificationKey {
                    algorithm: PkiSignatureAlgorithm::Ed25519,
                    public_key_bytes: TEST_OIDC_PK.to_vec(),
                },
            )]),
            BTreeMap::from([(String::from(TEST_OIDC_SUBJECT), binding)]),
            600,
        )?;
        verifier.register_oidc_issuer(TEST_OIDC_ISSUER, cfg)?;

        let header = format!(r#"{{"alg":"EdDSA","kid":"{TEST_OIDC_KID}","typ":"JWT"}}"#);
        let exp = TEST_ISSUED_AT + 60;

        // Missing jti fails closed.
        let missing_jti = build_signed_oidc_jwt_raw(
            &header,
            &format!(
                r#"{{"iss":"{TEST_OIDC_ISSUER}","sub":"{TEST_OIDC_SUBJECT}","aud":"{TEST_OIDC_AUDIENCE}","iat":{TEST_ISSUED_AT},"exp":{exp}}}"#
            ),
            PkiSignatureAlgorithm::Ed25519,
            &TEST_OIDC_PK,
            false,
        );
        assert!(matches!(
            verifier.authenticate(
                WorkloadIdentityCredential::OidcJwt {
                    compact_jws: &missing_jti,
                    expected_audience: TEST_OIDC_AUDIENCE,
                },
                tenant.clone(),
                role.clone(),
            ),
            Err(SecretsError::AuthPolicyViolation(_))
        ));

        // Invalid jti (empty, whitespace, control, overlong) fails closed.
        let overlong = "a".repeat(257);
        for bad_jti in ["", "   ", "jti with space", "jti\\nctrl", overlong.as_str()] {
            let bad_jwt = build_signed_oidc_jwt_raw(
                &header,
                &format!(
                    r#"{{"iss":"{TEST_OIDC_ISSUER}","sub":"{TEST_OIDC_SUBJECT}","aud":"{TEST_OIDC_AUDIENCE}","jti":"{bad_jti}","iat":{TEST_ISSUED_AT},"exp":{exp}}}"#
                ),
                PkiSignatureAlgorithm::Ed25519,
                &TEST_OIDC_PK,
                false,
            );
            assert!(
                verifier
                    .authenticate(
                        WorkloadIdentityCredential::OidcJwt {
                            compact_jws: &bad_jwt,
                            expected_audience: TEST_OIDC_AUDIENCE,
                        },
                        tenant.clone(),
                        role.clone(),
                    )
                    .is_err()
            );
        }

        // Failed signature or wrong tenant must NOT consume or pollute the jti cache.
        let payload_j1 = format!(
            r#"{{"iss":"{TEST_OIDC_ISSUER}","sub":"{TEST_OIDC_SUBJECT}","aud":"{TEST_OIDC_AUDIENCE}","jti":"jti-001","iat":{TEST_ISSUED_AT},"exp":{exp}}}"#
        );
        let bad_sig_j1 = build_signed_oidc_jwt_raw(
            &header,
            &payload_j1,
            PkiSignatureAlgorithm::Ed25519,
            &TEST_OIDC_PK,
            true,
        );
        assert!(
            verifier
                .authenticate(
                    WorkloadIdentityCredential::OidcJwt {
                        compact_jws: &bad_sig_j1,
                        expected_audience: TEST_OIDC_AUDIENCE,
                    },
                    tenant.clone(),
                    role.clone(),
                )
                .is_err()
        );
        let valid_j1 = build_signed_oidc_jwt_raw(
            &header,
            &payload_j1,
            PkiSignatureAlgorithm::Ed25519,
            &TEST_OIDC_PK,
            false,
        );
        assert_eq!(
            verifier
                .authenticate(
                    WorkloadIdentityCredential::OidcJwt {
                        compact_jws: &valid_j1,
                        expected_audience: TEST_OIDC_AUDIENCE,
                    },
                    other_tenant,
                    role.clone(),
                )
                .err(),
            Some(SecretsError::TenantMismatch)
        );

        // First valid presentation succeeds; immediate replay fails closed.
        let _ok1 = verifier.authenticate(
            WorkloadIdentityCredential::OidcJwt {
                compact_jws: &valid_j1,
                expected_audience: TEST_OIDC_AUDIENCE,
            },
            tenant.clone(),
            role.clone(),
        )?;
        assert!(matches!(
            verifier.authenticate(
                WorkloadIdentityCredential::OidcJwt {
                    compact_jws: &valid_j1,
                    expected_audience: TEST_OIDC_AUDIENCE,
                },
                tenant.clone(),
                role.clone(),
            ),
            Err(SecretsError::AuthPolicyViolation(_))
        ));

        // Second distinct jti fills cache (capacity 2); third distinct unexpired jti fails closed.
        let valid_j2 = build_signed_oidc_jwt_raw(
            &header,
            &format!(
                r#"{{"iss":"{TEST_OIDC_ISSUER}","sub":"{TEST_OIDC_SUBJECT}","aud":"{TEST_OIDC_AUDIENCE}","jti":"jti-002","iat":{TEST_ISSUED_AT},"exp":{exp}}}"#
            ),
            PkiSignatureAlgorithm::Ed25519,
            &TEST_OIDC_PK,
            false,
        );
        let _ok2 = verifier.authenticate(
            WorkloadIdentityCredential::OidcJwt {
                compact_jws: &valid_j2,
                expected_audience: TEST_OIDC_AUDIENCE,
            },
            tenant.clone(),
            role.clone(),
        )?;
        let exact_max_jti = "a".repeat(256);
        let valid_j3 = build_signed_oidc_jwt_raw(
            &header,
            &format!(
                r#"{{"iss":"{TEST_OIDC_ISSUER}","sub":"{TEST_OIDC_SUBJECT}","aud":"{TEST_OIDC_AUDIENCE}","jti":"{exact_max_jti}","iat":{TEST_ISSUED_AT},"exp":{}}}"#,
                TEST_ISSUED_AT + 120
            ),
            PkiSignatureAlgorithm::Ed25519,
            &TEST_OIDC_PK,
            false,
        );
        assert!(matches!(
            verifier.authenticate(
                WorkloadIdentityCredential::OidcJwt {
                    compact_jws: &valid_j3,
                    expected_audience: TEST_OIDC_AUDIENCE,
                },
                tenant.clone(),
                role.clone(),
            ),
            Err(SecretsError::AuthPolicyViolation(_))
        ));

        // Advancing clock past exp of jti-001/jti-002 prunes them and admits jti-003.
        clock.set(exp);
        let _ok3 = verifier.authenticate(
            WorkloadIdentityCredential::OidcJwt {
                compact_jws: &valid_j3,
                expected_audience: TEST_OIDC_AUDIENCE,
            },
            tenant,
            role,
        )?;
        Ok(())
    }

    #[test]
    fn storage_kek_ring_restore_enforces_persisted_min_decryption_floor() -> TestResult {
        let tenant = tenant_a()?;
        let make_versions = || {
            BTreeMap::from([
                (1, RestoredKekVersion::Destroyed),
                (
                    2,
                    RestoredKekVersion::DecryptOnly {
                        key: Box::new(SecretBytes::from_array([0x22; 32])),
                        activated_at_secs: TEST_ISSUED_AT,
                    },
                ),
                (
                    3,
                    RestoredKekVersion::Active {
                        key: Box::new(SecretBytes::from_array([0x33; 32])),
                        activated_at_secs: TEST_ISSUED_AT,
                    },
                ),
            ])
        };
        let controls = StorageEncryptionControls {
            min_decryption_version: 2,
            min_encryption_version: 3,
            auto_rotate_period_secs: 86_400,
            convergent_encryption: false,
            exportable: false,
            allow_plaintext_backup: false,
        };
        let versions = make_versions();
        let anchor_zero = build_test_restore_anchor(
            &tenant,
            TEST_RING_INSTANCE_ID,
            "storage/floor",
            0,
            &versions,
        )?;
        // Zero floor rejected.
        assert!(matches!(
            StorageKekRing::restore(
                tenant.clone(),
                TEST_RING_INSTANCE_ID,
                "storage/floor",
                controls,
                anchor_zero.governance_trust_root,
                &anchor_zero,
                make_versions(),
                BTreeSet::new(),
            ),
            Err(SecretsError::StorageConfigurationError(_))
        ));
        // Control rollback below persisted floor rejected.
        let anchor_floor3 = build_test_restore_anchor(
            &tenant,
            TEST_RING_INSTANCE_ID,
            "storage/floor",
            3,
            &versions,
        )?;
        assert!(matches!(
            StorageKekRing::restore(
                tenant.clone(),
                TEST_RING_INSTANCE_ID,
                "storage/floor",
                controls,
                anchor_floor3.governance_trust_root,
                &anchor_floor3,
                make_versions(),
                BTreeSet::new(),
            ),
            Err(SecretsError::StorageConfigurationError(_))
        ));
        // Equal floor succeeds.
        let anchor_floor2 = build_test_restore_anchor(
            &tenant,
            TEST_RING_INSTANCE_ID,
            "storage/floor",
            2,
            &versions,
        )?;
        let restored = StorageKekRing::restore(
            tenant,
            TEST_RING_INSTANCE_ID,
            "storage/floor",
            controls,
            anchor_floor2.governance_trust_root,
            &anchor_floor2,
            make_versions(),
            BTreeSet::new(),
        )?;
        assert_eq!(restored.controls().min_decryption_version, 2);
        Ok(())
    }

    #[test]
    fn ml_dsa_x509_csr_pop_and_oidc_pass_explicit_empty_fips204_context() -> TestResult {
        struct ContextCheckingVerifier;
        impl SignatureVerifier for ContextCheckingVerifier {
            fn verify_component(
                &self,
                algorithm: &str,
                public_key: &[u8],
                message: &[u8],
                context: Option<&[u8]>,
                signature: &[u8],
            ) -> bool {
                let expected_ctx: Option<&[u8]> = match algorithm {
                    "ed25519" => None,
                    "ml-dsa-65" | "ml-dsa-87" => Some(&[]),
                    _ => return false,
                };
                if context != expected_ctx {
                    return false;
                }
                HmacSignatureVerifier
                    .verify_component(algorithm, public_key, message, context, signature)
            }
        }

        let tenant = tenant_a()?;
        let role = principal("svc-mldsa-ctx")?;
        let spiffe_uri = "spiffe://munio.example/ns/core/sa/mldsa-ctx";
        let spiffe_id = ParsedSpiffeId::parse(spiffe_uri)?;
        let clock = FixedClock::new(TEST_ISSUED_AT);
        let wrap_store = InMemoryWrapStore::new(&clock);

        for (alg, jws_alg_str, pk_seed) in [
            (PkiSignatureAlgorithm::Ed25519, "EdDSA", 0x31u8),
            (PkiSignatureAlgorithm::MlDsa65, "ML-DSA-65", 0x32u8),
            (PkiSignatureAlgorithm::MlDsa87, "ML-DSA-87", 0x33u8),
        ] {
            let ca_pk = vec![pk_seed; alg.public_key_len()];
            let leaf_pk = vec![pk_seed ^ 0x55; alg.public_key_len()];
            let (ca_pem, ca_fp) = build_x509_v3_ca_cert_pem(
                alg,
                &ca_pk,
                "Context Root CA",
                0x17,
                b"261101000000Z",
                0x17,
                b"271201000000Z",
                &[
                    der_basic_constraints_ext(true, Some(0)),
                    der_key_usage_ext(0x04),
                ],
            )?;
            let ku_ext = der_key_usage_ext(0x80);
            let san_ext = der_san_ext(&[spiffe_uri], None);
            let eku_ext = der_eku_ext(&[CertEku::ServerAuth, CertEku::ClientAuth]);
            let (csr_der, spki_fp) = build_pkcs10_csr_der_with_alg(
                alg,
                &leaf_pk,
                &[ku_ext, san_ext.clone(), eku_ext.clone()],
                false,
            )?;
            let req = PkiCsrRequest {
                tenant_id: tenant.clone(),
                requested_ttl_secs: 1_800,
                public_key_fingerprint: spki_fp,
                csr_der_bytes: csr_der,
            };
            let policy = PkiIssuancePolicy::new(
                "munio.example",
                BTreeSet::from([String::from("/ns/core")]),
                BTreeSet::from([CertEku::ServerAuth, CertEku::ClientAuth]),
                BTreeSet::from([alg]),
                3_600,
            )?;

            let leaf_pem = build_x509_v3_cert_pem_custom(
                &[0x08, pk_seed],
                0x17,
                b"261130235930Z",
                0x17,
                b"261201003000Z",
                "Context Root CA",
                alg,
                alg,
                &leaf_pk,
                &ca_pk,
                &[
                    der_basic_constraints_ext(false, None),
                    der_key_usage_ext(0x80),
                    eku_ext,
                    san_ext,
                ],
                false,
            );
            let _issued = policy.verify_issued_leaf_certificate(
                &req,
                &leaf_pem,
                &ca_pem,
                vec![ca_pem.clone()],
                &PinnedCaTrustAnchor::RootCaCertSha256(ca_fp),
                &format!("08:{pk_seed:02x}"),
                None,
                1,
                &ContextCheckingVerifier,
                IssuanceTimingWindow::exact(TEST_ISSUED_AT),
            )?;

            // SPIFFE X.509-SVID chain + PoP AND OIDC JWS under ContextCheckingVerifier.
            let mut verifier = CryptographicWorkloadVerifier::new(
                &ContextCheckingVerifier,
                &wrap_store,
                Arc::new(clock),
            );
            verifier.register_spiffe_trust_domain(
                "munio.example",
                SpiffeTrustDomainConfig::new(
                    ca_fp,
                    BTreeSet::from([alg]),
                    BTreeSet::from([String::from("/ns/core/sa")]),
                    3_600,
                )?,
            )?;
            verifier.register_spiffe_identity(
                spiffe_id.clone(),
                tenant.clone(),
                role.clone(),
                default_test_purposes(),
                default_test_prefixes(),
            )?;
            let entropy = CounterEntropy::new(u64::from(pk_seed) + 500);
            let (_ch, pop) =
                sign_spiffe_pop(&verifier, &entropy, &leaf_pem, &clock, [pk_seed; 32])?;
            let _spiffe_auth = verifier.authenticate(
                WorkloadIdentityCredential::SpiffeX509Svid {
                    leaf_cert_pem: &leaf_pem,
                    ca_chain_pem: std::slice::from_ref(&ca_pem),
                    proof_of_possession: pop.as_proof(),
                    observed_channel_binding: pop.channel_binding,
                },
                tenant.clone(),
                role.clone(),
            )?;

            let oidc_binding = WorkloadIdentityBinding::new(
                tenant.clone(),
                role.clone(),
                BTreeSet::from([spiffe_id.clone()]),
                default_test_purposes(),
                default_test_prefixes(),
            )?;
            verifier.register_oidc_issuer(
                "https://ctx-oidc.munio.example",
                OidcIssuerTrustConfig::new(
                    BTreeSet::from([String::from(TEST_OIDC_AUDIENCE)]),
                    BTreeMap::from([(
                        String::from("ctx-k1"),
                        OidcVerificationKey {
                            algorithm: alg,
                            public_key_bytes: leaf_pk.to_vec(),
                        },
                    )]),
                    BTreeMap::from([(String::from("ctx-sub"), oidc_binding)]),
                    600,
                )?,
            )?;
            let jws = build_signed_oidc_jwt_raw(
                &format!(r#"{{"alg":"{jws_alg_str}","kid":"ctx-k1","typ":"JWT"}}"#),
                &format!(
                    r#"{{"iss":"https://ctx-oidc.munio.example","sub":"ctx-sub","aud":"{TEST_OIDC_AUDIENCE}","jti":"ctx-jti-{pk_seed}","iat":{TEST_ISSUED_AT},"exp":{}}}"#,
                    TEST_ISSUED_AT + 300
                ),
                alg,
                &leaf_pk,
                false,
            );
            let _oidc_auth = verifier.authenticate(
                WorkloadIdentityCredential::OidcJwt {
                    compact_jws: &jws,
                    expected_audience: TEST_OIDC_AUDIENCE,
                },
                tenant.clone(),
                role.clone(),
            )?;
        }
        Ok(())
    }

    #[test]
    fn bootstrap_wrap_isolation_clamping_and_pending_secret_id_rollback_reclamation() -> TestResult
    {
        let ta = tenant_a()?;
        let issuer = principal("workload:boot-iso-issuer")?;
        let consumer = principal("workload:boot-iso-consumer")?;
        let other = principal("workload:boot-iso-other")?;
        let wrap_clock = AtomicClock::new(TEST_ISSUED_AT);
        let wrap_store = InMemoryWrapStore::with_max_entries(&wrap_clock, 1)?;
        let entropy = CounterEntropy::new(0x55);

        let mut verifier = CryptographicWorkloadVerifier::new(
            &HmacSignatureVerifier,
            &wrap_store,
            Arc::new(wrap_clock.clone()),
        )
        .with_max_approle_secret_ids(1)?;
        let approle_policy = AppRoleBootstrap::new(
            ta.clone(),
            issuer.clone(),
            consumer.clone(),
            MAX_SECRET_ID_TTL_SECS,
            MAX_SECRET_ID_USES,
            MAX_WORKLOAD_TOKEN_TTL_SECS,
            BTreeSet::from([String::from("10.20.0.0/16")]),
        )?;
        verifier.register_approle_identity(
            approle_policy,
            BTreeSet::new(),
            default_test_non_pki_purposes(),
            default_test_prefixes(),
        )?;

        // Register an OIDC issuer and authenticate the bootstrap issuer with a 45-second JWT
        // lifetime (shorter than the requested wrap TTL of 120s) to verify TTL clamping.
        let oidc_iss = "https://boot-iso.munio.example";
        let oidc_sub = "system:serviceaccount:bootstrap:iso-issuer";
        verifier.register_oidc_issuer(
            oidc_iss,
            OidcIssuerTrustConfig::new(
                BTreeSet::from([String::from(TEST_OIDC_AUDIENCE)]),
                BTreeMap::from([(
                    String::from(TEST_OIDC_KID),
                    OidcVerificationKey {
                        algorithm: PkiSignatureAlgorithm::Ed25519,
                        public_key_bytes: TEST_OIDC_PK.to_vec(),
                    },
                )]),
                BTreeMap::from([(
                    String::from(oidc_sub),
                    WorkloadIdentityBinding::new(
                        ta.clone(),
                        issuer.clone(),
                        BTreeSet::new(),
                        default_test_non_pki_purposes(),
                        default_test_prefixes(),
                    )?,
                )]),
                MAX_WORKLOAD_TOKEN_TTL_SECS,
            )?,
        )?;
        let short_jwt = build_signed_oidc_jwt(
            oidc_iss,
            oidc_sub,
            TEST_OIDC_AUDIENCE,
            TEST_ISSUED_AT,
            Some(TEST_ISSUED_AT),
            TEST_ISSUED_AT + 45,
        );
        let issuer_auth = verifier.authenticate(
            WorkloadIdentityCredential::OidcJwt {
                compact_jws: &short_jwt,
                expected_audience: TEST_OIDC_AUDIENCE,
            },
            ta.clone(),
            issuer.clone(),
        )?;
        let trusted_issuer = verifier.authorize_bootstrap_issuer(issuer_auth, &consumer)?;

        // issue_wrapped_bootstrap_token clamps wrap TTL to the issuer's remaining lifetime (t+45),
        // even though wrap_ttl=120 was requested at t+10.
        wrap_clock.set(TEST_ISSUED_AT + 10);
        let wrapped_boot = verifier.issue_wrapped_bootstrap_token(
            &trusted_issuer,
            &consumer,
            &entropy,
            120,
            SecretMaterial::new(b"bootstrap-secret-payload".to_vec())?,
        )?;
        // Unauthorized recipient rejected.
        assert!(matches!(
            verifier.issue_wrapped_bootstrap_token(
                &trusted_issuer,
                &other,
                &entropy,
                20,
                SecretMaterial::new(b"nope".to_vec())?,
            ),
            Err(SecretsError::AuthPolicyViolation(_))
        ));

        // Wrap store is now full (1/1). Attempting issue_approle_secret_id fails inside wrap_store,
        // and the RAII guard rolls back the pending SecretID entry so the single SecretID slot
        // does not leak.
        assert!(
            verifier
                .issue_approle_secret_id(&trusted_issuer, &consumer, &entropy, 20,)
                .is_err()
        );
        // At t+44 (1s before the clamped t+45 expiry), the wrap entry is still live; unwrapping
        // returns the payload once. At t+45 (clamped expiry, well before t+10+120=t+130), the
        // tombstone is reclaimed, confirming TTL clamping AND that the pending SecretID rollback
        // left the verifier's 1/1 SecretID slot free.
        wrap_clock.set(TEST_ISSUED_AT + 44);
        assert_eq!(wrap_store.purge_expired()?, 0);
        let unwrapped = wrapped_boot.unwrap_once(&wrap_store, &ta, &issuer, &consumer)?;
        assert_eq!(unwrapped.expose_bytes(), b"bootstrap-secret-payload");
        wrap_clock.set(TEST_ISSUED_AT + 45);
        assert_eq!(wrap_store.purge_expired()?, 1);
        wrap_clock.set(TEST_ISSUED_AT + 50);
        let fresh_issuer = authorize_test_bootstrap_issuer(
            &mut verifier,
            &ta,
            &issuer,
            &consumer,
            &FixedClock::new(TEST_ISSUED_AT + 50),
        )?;
        let _rolled_back_slot_works =
            verifier.issue_approle_secret_id(&fresh_issuer, &consumer, &entropy, 20)?;

        // Verify SecretID registry cap (2) and expiry reclamation using a 10-second SecretID TTL.
        let big_clock = AtomicClock::new(TEST_ISSUED_AT);
        let big_wrap_store = InMemoryWrapStore::new(&big_clock);
        let mut cap_verifier = CryptographicWorkloadVerifier::new(
            &HmacSignatureVerifier,
            &big_wrap_store,
            Arc::new(big_clock.clone()),
        )
        .with_max_approle_secret_ids(2)?;
        cap_verifier.register_approle_identity(
            AppRoleBootstrap::new(
                ta.clone(),
                issuer.clone(),
                consumer.clone(),
                10,
                MAX_SECRET_ID_USES,
                MAX_WORKLOAD_TOKEN_TTL_SECS,
                BTreeSet::from([String::from("10.20.0.0/16")]),
            )?,
            BTreeSet::new(),
            default_test_non_pki_purposes(),
            default_test_prefixes(),
        )?;
        let long_trusted = authorize_test_bootstrap_issuer(
            &mut cap_verifier,
            &ta,
            &issuer,
            &consumer,
            &FixedClock::new(TEST_ISSUED_AT),
        )?;
        let _w1 = cap_verifier.issue_approle_secret_id(&long_trusted, &consumer, &entropy, 10)?;
        let _w2 = cap_verifier.issue_approle_secret_id(&long_trusted, &consumer, &entropy, 10)?;
        // Third active SecretID hits the cap of 2.
        assert!(matches!(
            cap_verifier.issue_approle_secret_id(&long_trusted, &consumer, &entropy, 10,),
            Err(SecretsError::AuthPolicyViolation(_))
        ));
        // Advancing past SecretID expiry (t+10) reclaims both expired entries and permits issuance.
        big_clock.set(TEST_ISSUED_AT + 15);
        let _w3 = cap_verifier.issue_approle_secret_id(&long_trusted, &consumer, &entropy, 20)?;
        Ok(())
    }

    #[test]
    fn storage_restore_anchor_anti_rollback_rewrap_cas_and_authority_revocation() -> TestResult {
        let ta = tenant_a()?;
        let entropy = CounterEntropy::new(0x71);
        let kek1 = || Box::new(SecretBytes::from_array([0x11; 32]));
        let kek2 = || Box::new(SecretBytes::from_array([0x22; 32]));
        let kek3 = || Box::new(SecretBytes::from_array([0x33; 32]));

        let ring_clock = FixedClock::new(TEST_ISSUED_AT);
        let mut ring = StorageKekRing::new(
            ta.clone(),
            TEST_RING_INSTANCE_ID,
            "storage/anchored",
            kek1(),
            StorageEncryptionControls::standard(86_400),
            test_governance_trust_root("gov-k", 0x61)?,
            &ring_clock,
        )?;
        let wrapped_v1 = ring.wrap_unprotected_object(
            &TestAead,
            &entropy,
            &ring_clock,
            "obj-cas",
            PayloadClass::Unprotected,
            b"anchored-secret",
            None,
        )?;
        assert_eq!(ring.rotate(kek2(), &ring_clock)?, 2);
        assert_eq!(ring.rotate(kek3(), &ring_clock)?, 3);

        // rewrap_dek rejects stale expected_revision with StorageRevisionConflict.
        assert!(matches!(
            ring.rewrap_dek(
                &TestAead,
                &entropy,
                &ring_clock,
                &wrapped_v1,
                "obj-cas",
                PayloadClass::Unprotected,
                2,
            ),
            Err(SecretsError::StorageRevisionConflict(_))
        ));
        let rewrapped = ring.rewrap_dek(
            &TestAead,
            &entropy,
            &ring_clock,
            &wrapped_v1,
            "obj-cas",
            PayloadClass::Unprotected,
            1,
        )?;
        assert_eq!(rewrapped.kek_version(), 3);
        assert_eq!(rewrapped.object_revision(), 1);
        assert_eq!(
            ring.unwrap_object(
                &TestAead,
                &rewrapped,
                "obj-cas",
                PayloadClass::Unprotected,
                1,
            )?
            .expose_bytes(),
            b"anchored-secret"
        );
        advance_ring_min_decryption_version(&mut ring, 2, "chg-floor-anc-1", 0x61)?;

        // Authority registration domain separation, expiry, and revocation epoch enforcement.
        let sig_suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let (gov_sk, gov_pk) = test_cosign_keypair(sig_suite, "gov-k", 0x61);
        let gov_reg =
            GovernanceTrustRootRegister::from_configured_entries(vec![GovernanceTrustRootEntry {
                root_epoch: 1,
                governance_suite: sig_suite,
                trusted_keys: gov_pk,
            }])?;
        let gov_root = gov_reg.active_root();
        let (app_sk, app_pk) = test_cosign_keypair(sig_suite, "app-anc", 0x31);
        let reg_subject = encode_custody_authority_registration_subject(
            &ta,
            CustodyAuthorityRole::TenantApprover,
            &app_pk,
            &gov_root.binding(),
            TEST_ISSUED_AT,
            TEST_ISSUED_AT + 1_000,
            2,
        )?;
        // Wrong domain (TrustRootUpdate instead of CustodyAuthorityRegistration) fails closed.
        let wrong_domain_reg = sign_cosignature_envelope(
            SignatureDomain::TrustRootUpdate,
            sig_suite,
            &reg_subject,
            &gov_sk,
            &HmacSignatureVerifier,
        )?;
        assert!(
            TenantKeyDestructionAuthority::from_governance_registration(
                ta.clone(),
                app_pk.clone(),
                TEST_ISSUED_AT,
                TEST_ISSUED_AT + 1_000,
                2,
                TEST_ISSUED_AT,
                1,
                &wrong_domain_reg,
                gov_root,
                CryptoProfile::HybridDefenseInDepth,
                0,
                None,
                None,
                None,
                &HmacSignatureVerifier,
            )
            .is_err()
        );
        let valid_reg = sign_cosignature_envelope(
            SignatureDomain::CustodyAuthorityRegistration,
            sig_suite,
            &reg_subject,
            &gov_sk,
            &HmacSignatureVerifier,
        )?;
        // Expired registration or revocation_epoch < min_revocation_epoch fails at registration.
        assert!(
            TenantKeyDestructionAuthority::from_governance_registration(
                ta.clone(),
                app_pk.clone(),
                TEST_ISSUED_AT,
                TEST_ISSUED_AT + 1_000,
                2,
                TEST_ISSUED_AT + 1_000,
                1,
                &valid_reg,
                gov_root,
                CryptoProfile::HybridDefenseInDepth,
                0,
                None,
                None,
                None,
                &HmacSignatureVerifier,
            )
            .is_err()
        );
        assert!(
            TenantKeyDestructionAuthority::from_governance_registration(
                ta.clone(),
                app_pk.clone(),
                TEST_ISSUED_AT,
                TEST_ISSUED_AT + 1_000,
                2,
                TEST_ISSUED_AT,
                3,
                &valid_reg,
                gov_root,
                CryptoProfile::HybridDefenseInDepth,
                0,
                None,
                None,
                None,
                &HmacSignatureVerifier,
            )
            .is_err()
        );
        // Zero min_revocation_epoch fails closed even when timestamps and revocation_epoch are valid.
        assert!(
            TenantKeyDestructionAuthority::from_governance_registration(
                ta.clone(),
                app_pk.clone(),
                TEST_ISSUED_AT,
                TEST_ISSUED_AT + 1_000,
                2,
                TEST_ISSUED_AT,
                0,
                &valid_reg,
                gov_root,
                CryptoProfile::HybridDefenseInDepth,
                0,
                None,
                None,
                None,
                &HmacSignatureVerifier,
            )
            .is_err()
        );
        let authority = TenantKeyDestructionAuthority::from_governance_registration(
            ta.clone(),
            app_pk,
            TEST_ISSUED_AT,
            TEST_ISSUED_AT + 1_000,
            2,
            TEST_ISSUED_AT,
            2,
            &valid_reg,
            gov_root,
            CryptoProfile::HybridDefenseInDepth,
            0,
            None,
            None,
            None,
            &HmacSignatureVerifier,
        )?;
        assert_eq!(authority.issued_at_unix_secs(), TEST_ISSUED_AT);
        assert_eq!(authority.expires_at_unix_secs(), TEST_ISSUED_AT + 1_000);
        assert_eq!(authority.revocation_epoch(), 2);

        let approval = sign_destruction_approval_full(
            &ta,
            TEST_RING_INSTANCE_ID,
            ring.ring_genesis_fingerprint(),
            "storage/anchored",
            1,
            2,
            "chg-anc-v1",
            TEST_ISSUED_AT,
            TEST_ISSUED_AT + 1_000,
            true,
            true,
            &app_sk,
        )?;
        // Destroy rejected when authority is revoked by epoch floor.
        assert!(matches!(
            ring.destroy_version(
                1,
                &approval,
                CryptoProfile::HybridDefenseInDepth,
                sig_suite,
                0,
                None,
                None,
                None,
                &authority,
                3,
                &HmacSignatureVerifier,
                &FixedClock::new(TEST_ISSUED_AT + 10),
            ),
            Err(SecretsError::KeyRetirementUnapproved(_))
        ));
        // Valid authority + epoch succeeds.
        ring.destroy_version(
            1,
            &approval,
            CryptoProfile::HybridDefenseInDepth,
            sig_suite,
            0,
            None,
            None,
            None,
            &authority,
            2,
            &HmacSignatureVerifier,
            &FixedClock::new(TEST_ISSUED_AT + 10),
        )?;

        // Export trusted restore anchor and verify rollback, resurrection, and key substitution fail.
        let anchor = ring.export_restore_anchor()?;
        // Advancing clock to authority expiry rejects further ceremony calls fail-closed.
        assert!(matches!(
            ring.destroy_version(
                1,
                &approval,
                CryptoProfile::HybridDefenseInDepth,
                sig_suite,
                0,
                None,
                None,
                None,
                &authority,
                2,
                &HmacSignatureVerifier,
                &FixedClock::new(TEST_ISSUED_AT + 1_000),
            ),
            Err(SecretsError::KeyRetirementUnapproved(_))
        ));
        let good_versions = || {
            BTreeMap::from([
                (1u64, RestoredKekVersion::Destroyed),
                (
                    2u64,
                    RestoredKekVersion::DecryptOnly {
                        key: kek2(),
                        activated_at_secs: TEST_ISSUED_AT,
                    },
                ),
                (
                    3u64,
                    RestoredKekVersion::Active {
                        key: kek3(),
                        activated_at_secs: TEST_ISSUED_AT,
                    },
                ),
            ])
        };
        // Resurrecting destroyed v1 as DecryptOnly rejected.
        let resurrected = BTreeMap::from([
            (
                1u64,
                RestoredKekVersion::DecryptOnly {
                    key: kek1(),
                    activated_at_secs: TEST_ISSUED_AT,
                },
            ),
            (
                2u64,
                RestoredKekVersion::DecryptOnly {
                    key: kek2(),
                    activated_at_secs: TEST_ISSUED_AT,
                },
            ),
            (
                3u64,
                RestoredKekVersion::Active {
                    key: kek3(),
                    activated_at_secs: TEST_ISSUED_AT,
                },
            ),
        ]);
        assert!(matches!(
            StorageKekRing::restore(
                ta.clone(),
                TEST_RING_INSTANCE_ID,
                "storage/anchored",
                ring.controls(),
                anchor.governance_trust_root,
                &anchor,
                resurrected,
                ring.consumed_approval_ids().clone(),
            ),
            Err(SecretsError::StorageConfigurationError(_))
        ));
        // Truncating latest_version below anchor.latest_version_floor (v3 -> v2) rejected.
        let truncated = BTreeMap::from([
            (1u64, RestoredKekVersion::Destroyed),
            (
                2u64,
                RestoredKekVersion::Active {
                    key: kek2(),
                    activated_at_secs: TEST_ISSUED_AT,
                },
            ),
        ]);
        assert!(matches!(
            StorageKekRing::restore(
                ta.clone(),
                TEST_RING_INSTANCE_ID,
                "storage/anchored",
                StorageEncryptionControls {
                    min_decryption_version: 2,
                    min_encryption_version: 2,
                    ..ring.controls()
                },
                anchor.governance_trust_root,
                &anchor,
                truncated,
                ring.consumed_approval_ids().clone(),
            ),
            Err(SecretsError::StorageConfigurationError(_))
        ));
        // Substituting KEK material for v2 rejected via fingerprint mismatch.
        let substituted = BTreeMap::from([
            (1u64, RestoredKekVersion::Destroyed),
            (
                2u64,
                RestoredKekVersion::DecryptOnly {
                    key: Box::new(SecretBytes::from_array([0x99; 32])),
                    activated_at_secs: TEST_ISSUED_AT,
                },
            ),
            (
                3u64,
                RestoredKekVersion::Active {
                    key: kek3(),
                    activated_at_secs: TEST_ISSUED_AT,
                },
            ),
        ]);
        assert!(matches!(
            StorageKekRing::restore(
                ta.clone(),
                TEST_RING_INSTANCE_ID,
                "storage/anchored",
                ring.controls(),
                anchor.governance_trust_root,
                &anchor,
                substituted,
                ring.consumed_approval_ids().clone(),
            ),
            Err(SecretsError::StorageIntegrityFailure(_))
        ));
        // Exact anchored restore succeeds.
        let restored = StorageKekRing::restore(
            ta,
            TEST_RING_INSTANCE_ID,
            "storage/anchored",
            ring.controls(),
            anchor.governance_trust_root,
            &anchor,
            good_versions(),
            ring.consumed_approval_ids().clone(),
        )?;
        assert_eq!(restored.latest_version(), 3);
        Ok(())
    }

    #[test]
    fn oidc_per_issuer_replay_partitioning_occupancy_and_duplicate_aud_rejection() -> TestResult {
        let ta = tenant_a()?;
        let role_a = principal("svc-oidc-part-a")?;
        let role_b = principal("svc-oidc-part-b")?;
        let clock = AtomicClock::new(TEST_ISSUED_AT);
        let wrap_store = InMemoryWrapStore::new(&clock);
        let mut verifier = CryptographicWorkloadVerifier::new(
            &HmacSignatureVerifier,
            &wrap_store,
            Arc::new(clock.clone()),
        )
        .with_max_oidc_jti_entries(2)?;

        let key_a = vec![0xA1u8; 32];
        let key_b = vec![0xB2u8; 32];
        for (iss, key, role) in [
            ("https://iss-a.munio.example", &key_a, &role_a),
            ("https://iss-b.munio.example", &key_b, &role_b),
        ] {
            let binding = WorkloadIdentityBinding::new(
                ta.clone(),
                role.clone(),
                BTreeSet::new(),
                default_test_non_pki_purposes(),
                default_test_prefixes(),
            )?;
            verifier.register_oidc_issuer(
                iss,
                OidcIssuerTrustConfig::new(
                    BTreeSet::from([String::from(TEST_OIDC_AUDIENCE)]),
                    BTreeMap::from([(
                        String::from("k1"),
                        OidcVerificationKey {
                            algorithm: PkiSignatureAlgorithm::Ed25519,
                            public_key_bytes: key.clone(),
                        },
                    )]),
                    BTreeMap::from([(String::from("sub-1"), binding)]),
                    600,
                )?,
            )?;
        }

        let mint_jwt = |iss: &str, key: &[u8], jti: &str, exp: u64, aud_json: &str| {
            build_signed_oidc_jwt_raw(
                r#"{"alg":"EdDSA","kid":"k1","typ":"JWT"}"#,
                &format!(
                    r#"{{"iss":"{iss}","sub":"sub-1","aud":{aud_json},"jti":"{jti}","iat":{TEST_ISSUED_AT},"exp":{exp}}}"#
                ),
                PkiSignatureAlgorithm::Ed25519,
                key,
                false,
            )
        };

        // Duplicate aud array entries fail closed.
        let dup_aud_jwt = mint_jwt(
            "https://iss-a.munio.example",
            &key_a,
            "jti-dup-aud",
            TEST_ISSUED_AT + 100,
            r#"["munio-secrets","munio-secrets"]"#,
        );
        assert!(
            verifier
                .authenticate(
                    WorkloadIdentityCredential::OidcJwt {
                        compact_jws: &dup_aud_jwt,
                        expected_audience: TEST_OIDC_AUDIENCE,
                    },
                    ta.clone(),
                    role_a.clone(),
                )
                .is_err()
        );

        // Fill issuer A to its per-issuer quota (2/2).
        for jti in ["jti-a1", "jti-a2"] {
            let jwt = mint_jwt(
                "https://iss-a.munio.example",
                &key_a,
                jti,
                TEST_ISSUED_AT + 60,
                r#""munio-secrets""#,
            );
            let _auth = verifier.authenticate(
                WorkloadIdentityCredential::OidcJwt {
                    compact_jws: &jwt,
                    expected_audience: TEST_OIDC_AUDIENCE,
                },
                ta.clone(),
                role_a.clone(),
            )?;
        }
        // Third JTI for issuer A fails closed on per-issuer quota.
        let jwt_a3 = mint_jwt(
            "https://iss-a.munio.example",
            &key_a,
            "jti-a3",
            TEST_ISSUED_AT + 60,
            r#""munio-secrets""#,
        );
        assert!(matches!(
            verifier.authenticate(
                WorkloadIdentityCredential::OidcJwt {
                    compact_jws: &jwt_a3,
                    expected_audience: TEST_OIDC_AUDIENCE,
                },
                ta.clone(),
                role_a.clone(),
            ),
            Err(SecretsError::AuthPolicyViolation(
                "OIDC JWT replay cache per-tenant capacity limit reached for issuer"
            ))
        ));

        // Issuer B remains unaffected and can fill its own 2/2 quota.
        for jti in ["jti-b1", "jti-b2"] {
            let jwt = mint_jwt(
                "https://iss-b.munio.example",
                &key_b,
                jti,
                TEST_ISSUED_AT + 120,
                r#""munio-secrets""#,
            );
            let _auth = verifier.authenticate(
                WorkloadIdentityCredential::OidcJwt {
                    compact_jws: &jwt,
                    expected_audience: TEST_OIDC_AUDIENCE,
                },
                ta.clone(),
                role_b.clone(),
            )?;
        }

        let occ_a: OidcReplayCacheOccupancy =
            verifier.oidc_replay_cache_occupancy("https://iss-a.munio.example")?;
        let occ_b: OidcReplayCacheOccupancy =
            verifier.oidc_replay_cache_occupancy("https://iss-b.munio.example")?;
        assert_eq!(occ_a.active_entries, 2);
        assert_eq!(occ_a.capacity, 2);
        assert_eq!(occ_b.active_entries, 2);
        assert_eq!(occ_b.capacity, 2);

        // At exact expiry (t+60) issuer A's entries are evicted (strict `now < exp`), while t+59 keeps them.
        clock.set(TEST_ISSUED_AT + 59);
        assert_eq!(
            verifier
                .oidc_replay_cache_occupancy("https://iss-a.munio.example")?
                .active_entries,
            2
        );
        clock.set(TEST_ISSUED_AT + 60);
        let occ_a_exact = verifier.oidc_replay_cache_occupancy("https://iss-a.munio.example")?;
        assert_eq!(occ_a_exact.active_entries, 0);

        // Advancing past issuer A's expiry (t+60) keeps issuer B's longer-lived entries active.
        clock.set(TEST_ISSUED_AT + 61);
        let occ_a_later = verifier.oidc_replay_cache_occupancy("https://iss-a.munio.example")?;
        let occ_b_later = verifier.oidc_replay_cache_occupancy("https://iss-b.munio.example")?;
        assert_eq!(occ_a_later.active_entries, 0);
        assert_eq!(occ_b_later.active_entries, 2);
        let jwt_a4 = mint_jwt(
            "https://iss-a.munio.example",
            &key_a,
            "jti-a4",
            TEST_ISSUED_AT + 180,
            r#""munio-secrets""#,
        );
        let _auth_a4 = verifier.authenticate(
            WorkloadIdentityCredential::OidcJwt {
                compact_jws: &jwt_a4,
                expected_audience: TEST_OIDC_AUDIENCE,
            },
            ta,
            role_a,
        )?;
        Ok(())
    }

    #[test]
    fn provider_pinned_endpoint_validation_and_runtime_drift_rejection() -> TestResult {
        struct DriftTransport {
            inner: StubTransport,
            drifted_endpoint: PinnedTransportEndpoint,
            drifted: std::rc::Rc<Cell<bool>>,
        }

        impl OpenBaoTransport for DriftTransport {
            fn pinned_endpoint(&self) -> &PinnedTransportEndpoint {
                if self.drifted.get() {
                    &self.drifted_endpoint
                } else {
                    self.inner.pinned_endpoint()
                }
            }

            fn get_json(&self, path: &str) -> Result<JsonValue, SecretsError> {
                self.inner.get_json(path)
            }

            fn get_secret_payload(
                &self,
                path: &str,
            ) -> Result<SecretTransportPayload, SecretsError> {
                self.inner.get_secret_payload(path)
            }

            fn post_json(&self, path: &str, body: &JsonValue) -> Result<JsonValue, SecretsError> {
                self.inner.post_json(path, body)
            }
        }

        let ta = tenant_a()?;
        let pin = Sha256Digest::from_bytes([0x5Au8; 32]);
        let other_pin = Sha256Digest::from_bytes([0x6Bu8; 32]);
        // Invalid pinned endpoint configurations fail closed.
        assert!(
            PinnedTransportEndpoint::new_tls13("http://openbao.munio.example:8200", pin).is_err()
        );
        assert!(PinnedTransportEndpoint::new_tls13("https://", pin).is_err());
        assert!(
            PinnedTransportEndpoint::new_tls13("https://openbao.munio.example:8200?foo=bar", pin)
                .is_err()
        );
        assert!(
            PinnedTransportEndpoint::new_tls13("https://user@openbao.munio.example:8200", pin)
                .is_err()
        );
        assert!(
            PinnedTransportEndpoint::new_tls13(
                "https://openbao.munio.example:8200",
                Sha256Digest::from_bytes([0u8; 32]),
            )
            .is_err()
        );
        // Exact endpoint URI length ceiling (2,048 bytes) succeeds; 2,049 bytes fails closed.
        let prefix = "https://openbao.munio.example:8200/";
        let exact_max_uri = format!("{prefix}{}", "a".repeat(2_048 - prefix.len()));
        assert_eq!(exact_max_uri.len(), 2_048);
        assert!(PinnedTransportEndpoint::new_tls13(exact_max_uri.clone(), pin).is_ok());
        assert!(PinnedTransportEndpoint::new_tls13(format!("{exact_max_uri}b"), pin).is_err());

        let expected = test_pinned_endpoint()?;
        let wrong_url =
            PinnedTransportEndpoint::new_tls13("https://rogue.munio.example:8200", pin)?;
        let wrong_pin =
            PinnedTransportEndpoint::new_tls13("https://openbao.munio.example:8200", other_pin)?;
        assert!(expected.ct_matches(&expected));
        assert!(!expected.ct_matches(&wrong_url));
        assert!(!expected.ct_matches(&wrong_pin));
        assert_eq!(
            expected.endpoint_uri(),
            "https://openbao.munio.example:8200"
        );
        assert_eq!(expected.pinned_server_spki_sha256(), &pin);
        assert!(expected.tls13_required());

        // Construction rejects transport with wrong URL or wrong TLS root pin.
        let mut bad_tr = StubTransport::healthy_openbao();
        bad_tr.pinned_endpoint = wrong_pin.clone();
        assert!(matches!(
            OpenBaoProvider::new(bad_tr, standard_openbao_qualification(1)?),
            Err(SecretsError::ProviderNotQualified(_))
        ));

        let mut bad_vault_tr = StubTransport::healthy_openbao();
        bad_vault_tr.pinned_endpoint = wrong_url;
        let (_ca_pem, ca_fp) = test_issuing_ca()?;
        assert!(matches!(
            VaultCompatProvider::new(
                bad_vault_tr,
                VaultCompatQualification {
                    expected_vendor_version: String::from("1.17.2"),
                    expected_cluster_id: String::from("v-1"),
                    expected_cluster_name: String::from("vault"),
                    expected_endpoint: expected,
                    mounts: OpenBaoMountConfig::standard(
                        1,
                        PinnedCaTrustAnchor::IssuingCaCertSha256(ca_fp),
                    )?,
                    secret_api_qualified: true,
                    pki_api_qualified: true,
                },
            ),
            Err(SecretsError::ProviderNotQualified(_))
        ));

        // Runtime drift after construction causes health() and resolve_secret() to fail closed.
        let mut inner = StubTransport::healthy_openbao();
        let secret_path = format!("/v1/secret/data/tenants/{ta}/database-credential/db/drift");
        inner.set_kv_v2_secret(&secret_path, "secret-value", 1, false, "");
        let drifted_flag = std::rc::Rc::new(Cell::new(false));
        let drift_tr = DriftTransport {
            inner,
            drifted_endpoint: wrong_pin,
            drifted: std::rc::Rc::clone(&drifted_flag),
        };
        let prov = OpenBaoProvider::new(drift_tr, standard_openbao_qualification(1)?)?;
        assert_eq!(prov.health()?.state(), CustodyHealthState::Unsealed);
        drifted_flag.set(true);
        assert!(matches!(
            prov.health(),
            Err(SecretsError::ProviderNotQualified(_))
        ));
        let caller = caller_for(
            ta.clone(),
            &[SecretPurpose::DatabaseCredential],
            &["db"],
            &[],
            TEST_ISSUED_AT,
            300,
        )?;
        let secret_ref = SecretRef::new(
            SecretProviderKind::OpenBao,
            ta,
            SecretPurpose::DatabaseCredential,
            "db/drift",
            None,
        )?;
        assert!(matches!(
            prov.resolve_secret(&caller, &secret_ref, &FixedClock::new(TEST_ISSUED_AT + 10)),
            Err(SecretsError::ProviderNotQualified(_))
        ));
        Ok(())
    }

    #[test]
    fn trust_policy_revocation_generation_spiffe_preauth_ordering_and_leaf_alg_policy() -> TestResult
    {
        let ta = tenant_a()?;
        let workload = principal("svc-rev-spiffe")?;
        let oidc_role = principal("svc-rev-oidc")?;
        let app_role = principal("svc-rev-approle")?;
        let boot_issuer = principal("svc-rev-boot")?;
        let clock = FixedClock::new(TEST_ISSUED_AT);
        let wrap_store = InMemoryWrapStore::new(&clock);
        let entropy = CounterEntropy::new(0x88);
        let (ca_pem, ca_fp) = test_issuing_ca()?;
        let spiffe_uri = "spiffe://munio.example/ns/core/sa/rev-test";
        let spiffe_id = ParsedSpiffeId::parse(spiffe_uri)?;

        let mut verifier = CryptographicWorkloadVerifier::new(
            &HmacSignatureVerifier,
            &wrap_store,
            Arc::new(clock),
        );
        assert_eq!(verifier.trust_policy_generation(), 1);
        // Removing non-existent entries returns Err without bumping generation.
        assert!(verifier.remove_spiffe_identity(&spiffe_id).is_err());
        assert!(
            verifier
                .remove_spiffe_trust_domain("munio.example")
                .is_err()
        );
        assert!(
            verifier
                .remove_oidc_issuer("https://idp.munio.example")
                .is_err()
        );
        assert!(verifier.remove_approle_identity(&ta, &app_role).is_err());
        assert_eq!(verifier.trust_policy_generation(), 1);

        verifier.register_spiffe_trust_domain(
            "munio.example",
            SpiffeTrustDomainConfig::new(
                ca_fp,
                BTreeSet::from([PkiSignatureAlgorithm::Ed25519]),
                BTreeSet::from([String::from("/ns/core")]),
                3_600,
            )?,
        )?;
        verifier.register_spiffe_identity(
            spiffe_id.clone(),
            ta.clone(),
            workload.clone(),
            default_test_purposes(),
            default_test_prefixes(),
        )?;
        let oidc_binding = WorkloadIdentityBinding::new(
            ta.clone(),
            oidc_role,
            BTreeSet::new(),
            default_test_non_pki_purposes(),
            default_test_prefixes(),
        )?;
        verifier.register_oidc_issuer(
            "https://idp.munio.example",
            OidcIssuerTrustConfig::new(
                BTreeSet::from([String::from(TEST_OIDC_AUDIENCE)]),
                BTreeMap::from([(
                    String::from("k1"),
                    OidcVerificationKey {
                        algorithm: PkiSignatureAlgorithm::Ed25519,
                        public_key_bytes: vec![0x33u8; 32],
                    },
                )]),
                BTreeMap::from([(String::from("sub-rev"), oidc_binding)]),
                600,
            )?,
        )?;
        verifier.register_approle_identity(
            AppRoleBootstrap::new(
                ta.clone(),
                boot_issuer,
                app_role.clone(),
                MAX_SECRET_ID_TTL_SECS,
                MAX_SECRET_ID_USES,
                300,
                BTreeSet::from([String::from("10.30.0.0/16")]),
            )?,
            BTreeSet::new(),
            default_test_non_pki_purposes(),
            default_test_prefixes(),
        )?;

        // Pre-auth non-enumeration: an unregistered SPIFFE ID with a forged PoP fails at PoP
        // verification BEFORE revealing whether the SPIFFE ID is registered.
        let unreg_uri = "spiffe://munio.example/ns/core/sa/unregistered";
        let leaf_pk = [0x44u8; 32];
        let unreg_leaf_pem = build_x509_v3_cert_pem(
            &[0x01, 0x09],
            0x17,
            b"261130235900Z",
            0x17,
            b"261201010000Z",
            &leaf_pk,
            &[
                der_basic_constraints_ext(false, None),
                der_key_usage_ext(0x80),
                der_eku_ext(&[CertEku::ServerAuth, CertEku::ClientAuth]),
                der_san_ext(&[unreg_uri], None),
            ],
        );
        let ch_unreg = verifier.issue_spiffe_pop_challenge(&entropy, [0x77; 32], 30)?;
        let forged_sig = [0xFFu8; 64];
        assert_eq!(
            verifier
                .authenticate(
                    WorkloadIdentityCredential::SpiffeX509Svid {
                        leaf_cert_pem: &unreg_leaf_pem,
                        ca_chain_pem: std::slice::from_ref(&ca_pem),
                        proof_of_possession: SpiffeProofOfPossession::from_challenge(
                            &ch_unreg,
                            &forged_sig,
                        ),
                        observed_channel_binding: *ch_unreg.channel_binding(),
                    },
                    ta.clone(),
                    workload.clone(),
                )
                .err(),
            Some(SecretsError::AuthPolicyViolation(
                "SPIFFE X.509-SVID proof-of-possession signature verification failed"
            ))
        );

        // Leaf SPKI algorithm not in trust-domain allowed_signature_algorithms is rejected.
        let mldsa_leaf_pk = vec![0x55u8; PkiSignatureAlgorithm::MlDsa65.public_key_len()];
        let mldsa_leaf_pem = build_x509_v3_cert_pem_custom(
            &[0x01, 0x0A],
            0x17,
            b"261130235900Z",
            0x17,
            b"261201010000Z",
            TEST_ISSUER_CN,
            PkiSignatureAlgorithm::MlDsa65,
            PkiSignatureAlgorithm::Ed25519,
            &mldsa_leaf_pk,
            &TEST_CA_PK,
            &[
                der_basic_constraints_ext(false, None),
                der_key_usage_ext(0x80),
                der_eku_ext(&[CertEku::ServerAuth, CertEku::ClientAuth]),
                der_san_ext(&[spiffe_uri], None),
            ],
            false,
        );
        let ch_mldsa = verifier.issue_spiffe_pop_challenge(&entropy, [0x78; 32], 30)?;
        assert_eq!(
            verifier
                .authenticate(
                    WorkloadIdentityCredential::SpiffeX509Svid {
                        leaf_cert_pem: &mldsa_leaf_pem,
                        ca_chain_pem: std::slice::from_ref(&ca_pem),
                        proof_of_possession: SpiffeProofOfPossession::from_challenge(
                            &ch_mldsa,
                            &forged_sig,
                        ),
                        observed_channel_binding: *ch_mldsa.channel_binding(),
                    },
                    ta.clone(),
                    workload.clone(),
                )
                .err(),
            Some(SecretsError::AuthPolicyViolation(
                "SPIFFE X.509-SVID leaf public-key algorithm is not permitted by trust domain policy"
            ))
        );

        // Valid SPIFFE authentication captures trust_policy_generation == 1.
        let leaf_pem = build_x509_v3_cert_pem(
            &[0x01, 0x0B],
            0x17,
            b"261130235900Z",
            0x17,
            b"261201010000Z",
            &leaf_pk,
            &[
                der_basic_constraints_ext(false, None),
                der_key_usage_ext(0x80),
                der_eku_ext(&[CertEku::ServerAuth, CertEku::ClientAuth]),
                der_san_ext(&[spiffe_uri], None),
            ],
        );
        let (_ch, pop) = sign_spiffe_pop(&verifier, &entropy, &leaf_pem, &clock, [0x79; 32])?;
        let auth_before = verifier.authenticate(
            WorkloadIdentityCredential::SpiffeX509Svid {
                leaf_cert_pem: &leaf_pem,
                ca_chain_pem: std::slice::from_ref(&ca_pem),
                proof_of_possession: pop.as_proof(),
                observed_channel_binding: pop.channel_binding,
            },
            ta.clone(),
            workload.clone(),
        )?;
        assert_eq!(auth_before.trust_policy_generation(), 1);
        let lease_before = IssuedLease::issue(auth_before, "lease-gen-1", 300)?;
        assert_eq!(lease_before.trust_policy_generation(), 1);
        verifier.verify_lease_policy_generation(&lease_before)?;

        // Removing trust policies monotonically increments trust_policy_generation and blocks reuse.
        verifier.remove_spiffe_identity(&spiffe_id)?;
        assert_eq!(verifier.trust_policy_generation(), 2);
        assert!(
            verifier
                .verify_lease_policy_generation(&lease_before)
                .is_err()
        );
        let (_ch_after, pop_after) =
            sign_spiffe_pop(&verifier, &entropy, &leaf_pem, &clock, [0x7A; 32])?;
        assert!(
            verifier
                .authenticate(
                    WorkloadIdentityCredential::SpiffeX509Svid {
                        leaf_cert_pem: &leaf_pem,
                        ca_chain_pem: std::slice::from_ref(&ca_pem),
                        proof_of_possession: pop_after.as_proof(),
                        observed_channel_binding: pop_after.channel_binding,
                    },
                    ta.clone(),
                    workload,
                )
                .is_err()
        );
        verifier.remove_spiffe_trust_domain("munio.example")?;
        assert_eq!(verifier.trust_policy_generation(), 3);
        verifier.remove_oidc_issuer("https://idp.munio.example")?;
        assert_eq!(verifier.trust_policy_generation(), 4);
        verifier.remove_approle_identity(&ta, &app_role)?;
        assert_eq!(verifier.trust_policy_generation(), 5);
        assert!(lease_before.trust_policy_generation() < verifier.trust_policy_generation());
        Ok(())
    }

    #[test]
    fn strict_pem_formatting_and_pre_1970_x509_utctime_boundaries() -> TestResult {
        let ta = tenant_a()?;
        let (ca_pem, ca_fp) = test_issuing_ca()?;
        // Valid PEM with surrounding ASCII whitespace decodes cleanly.
        let padded_pem = format!("  \n{ca_pem}\t\n");
        let ca_der = decode_pem(&padded_pem, "CERTIFICATE")?;
        assert!(!ca_der.is_empty());

        // Trailing garbage after END marker fails closed.
        let trailing = format!("{ca_pem}EXTRA");
        assert!(decode_pem(&trailing, "CERTIFICATE").is_err());

        // Blank line inside PEM body fails closed.
        let with_blank = ca_pem.replacen('\n', "\n\n", 2);
        assert!(decode_pem(&with_blank, "CERTIFICATE").is_err());

        // Short interior line (<64 chars before final line) fails closed.
        let short_line_pem = "-----BEGIN CERTIFICATE-----\nAAAA\nBBBB\n-----END CERTIFICATE-----\n";
        assert!(decode_pem(short_line_pem, "CERTIFICATE").is_err());

        // RFC 5280 pre-1970 UTCTime (691231235959Z = 1969-12-31T23:59:59Z) parses as negative i64
        // and works as a valid notBefore when notAfter is in the future, while a pre-1970 notAfter
        // fails closed as expired!
        let leaf_pk = [0x66u8; 32];
        let spiffe_uri = "spiffe://munio.example/ns/core/sa/pre1970";
        let valid_pre1970_not_before = build_x509_v3_cert_pem(
            &[0x01, 0x0C],
            0x17,
            b"691231235959Z",
            0x17,
            b"271201000000Z",
            &leaf_pk,
            &[
                der_basic_constraints_ext(false, None),
                der_key_usage_ext(0x80),
                der_eku_ext(&[CertEku::ServerAuth, CertEku::ClientAuth]),
                der_san_ext(&[spiffe_uri], None),
            ],
        );
        let pre1970_der = decode_pem(&valid_pre1970_not_before, "CERTIFICATE")?;
        let parsed = parse_x509_v3_cert(&pre1970_der)?;
        assert!(parsed.not_before_secs < 0);
        assert!(parsed.not_after_secs > 0);

        // Pre-1970 notAfter is rejected by SPIFFE chain verification as expired.
        let expired_pre1970_not_after = build_x509_v3_cert_pem(
            &[0x01, 0x0D],
            0x17,
            b"550101000000Z",
            0x17,
            b"691231235959Z",
            &leaf_pk,
            &[
                der_basic_constraints_ext(false, None),
                der_key_usage_ext(0x80),
                der_eku_ext(&[CertEku::ServerAuth, CertEku::ClientAuth]),
                der_san_ext(&[spiffe_uri], None),
            ],
        );
        let clock = FixedClock::new(TEST_ISSUED_AT);
        let wrap_store = InMemoryWrapStore::new(&clock);
        let entropy = CounterEntropy::new(0x99);
        let mut verifier = CryptographicWorkloadVerifier::new(
            &HmacSignatureVerifier,
            &wrap_store,
            Arc::new(clock),
        );
        verifier.register_spiffe_trust_domain(
            "munio.example",
            SpiffeTrustDomainConfig::new(
                ca_fp,
                BTreeSet::from([PkiSignatureAlgorithm::Ed25519]),
                BTreeSet::from([String::from("/ns/core")]),
                3_600,
            )?,
        )?;
        let spiffe_id = ParsedSpiffeId::parse(spiffe_uri)?;
        let role = principal("svc-pre1970")?;
        verifier.register_spiffe_identity(
            spiffe_id,
            ta.clone(),
            role.clone(),
            default_test_purposes(),
            default_test_prefixes(),
        )?;
        let (_ch_exp, pop) = sign_spiffe_pop(
            &verifier,
            &entropy,
            &expired_pre1970_not_after,
            &clock,
            [0x66; 32],
        )?;
        assert!(
            verifier
                .authenticate(
                    WorkloadIdentityCredential::SpiffeX509Svid {
                        leaf_cert_pem: &expired_pre1970_not_after,
                        ca_chain_pem: std::slice::from_ref(&ca_pem),
                        proof_of_possession: pop.as_proof(),
                        observed_channel_binding: pop.channel_binding,
                    },
                    ta,
                    role,
                )
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn pki_chain_and_leaf_verification_edge_boundaries() -> TestResult {
        let tenant = tenant_a()?;
        let leaf_pk = [0x67u8; 32];
        let spiffe_uri = "spiffe://munio.example/ns/core/sa/pki-edges";
        let (ca_pem, ca_der_fp) = test_issuing_ca()?;
        let policy = PkiIssuancePolicy::new(
            "munio.example",
            BTreeSet::from([String::from("/ns/core")]),
            BTreeSet::from([CertEku::ServerAuth, CertEku::ClientAuth]),
            BTreeSet::from([PkiSignatureAlgorithm::Ed25519]),
            3_600,
        )?;
        let (csr_der_bytes, public_key_fingerprint) = build_pkcs10_csr_der(
            &leaf_pk,
            &[
                der_key_usage_ext(0x80),
                der_san_ext(&[spiffe_uri], None),
                der_eku_ext(&[CertEku::ServerAuth, CertEku::ClientAuth]),
            ],
            false,
        )?;
        let csr = PkiCsrRequest {
            tenant_id: tenant.clone(),
            requested_ttl_secs: 3_600,
            public_key_fingerprint,
            csr_der_bytes,
        };
        let leaf_pem = build_x509_v3_cert_pem(
            &[0x21, 0x22],
            0x17,
            b"261130235930Z",
            0x17,
            b"261201003000Z",
            &leaf_pk,
            &[
                der_basic_constraints_ext(false, None),
                der_key_usage_ext(0x80),
                der_eku_ext(&[CertEku::ServerAuth, CertEku::ClientAuth]),
                der_san_ext(&[spiffe_uri], None),
            ],
        );
        let timing = IssuanceTimingWindow::exact(TEST_ISSUED_AT);

        // 1. Valid issuance + shared-handle metadata revocation mark.
        let issued = policy.verify_issued_leaf_certificate(
            &csr,
            &leaf_pem,
            &ca_pem,
            vec![ca_pem.clone()],
            &PinnedCaTrustAnchor::IssuingCaCertSha256(ca_der_fp),
            "21:22",
            None,
            1,
            &HmacSignatureVerifier,
            timing,
        )?;
        assert!(!issued.metadata().is_revoked());
        issued.metadata().revoke();
        assert!(issued.metadata().is_revoked());

        // 2. Inverted timing window is rejected.
        let inverted = IssuanceTimingWindow {
            request_sent_at_secs: TEST_ISSUED_AT + 10,
            response_received_at_secs: TEST_ISSUED_AT,
        };
        assert_eq!(
            policy
                .verify_issued_leaf_certificate(
                    &csr,
                    &leaf_pem,
                    &ca_pem,
                    vec![ca_pem.clone()],
                    &PinnedCaTrustAnchor::IssuingCaCertSha256(ca_der_fp),
                    "21:22",
                    None,
                    1,
                    &HmacSignatureVerifier,
                    inverted,
                )
                .err(),
            Some(SecretsError::PkiConstraintViolation(
                "PKI issuance timing window is inverted"
            ))
        );

        // 3. RootCaCertSha256 mismatch is rejected.
        let wrong_root = Sha256Digest::from_bytes([0x5A; 32]);
        assert_eq!(
            policy
                .verify_issued_leaf_certificate(
                    &csr,
                    &leaf_pem,
                    &ca_pem,
                    vec![ca_pem.clone()],
                    &PinnedCaTrustAnchor::RootCaCertSha256(wrong_root),
                    "21:22",
                    None,
                    1,
                    &HmacSignatureVerifier,
                    timing,
                )
                .err(),
            Some(SecretsError::PkiConstraintViolation(
                "root CA DER certificate does not match pinned trust-bundle root CA digest"
            ))
        );

        // 4. Self-signed root CA with disallowed signature algorithm is rejected.
        let mldsa_ca_pk = vec![0x88u8; PkiSignatureAlgorithm::MlDsa65.public_key_len()];
        let (mldsa_ca_pem, mldsa_ca_fp) = build_x509_v3_ca_cert_pem(
            PkiSignatureAlgorithm::MlDsa65,
            &mldsa_ca_pk,
            "Munio ML-DSA Root CA",
            0x17,
            b"261101000000Z",
            0x17,
            b"281101000000Z",
            &[
                der_basic_constraints_ext(true, Some(0)),
                der_key_usage_ext(0x04),
            ],
        )?;
        assert_eq!(
            policy
                .verify_issued_leaf_certificate(
                    &csr,
                    &leaf_pem,
                    &mldsa_ca_pem,
                    vec![mldsa_ca_pem.clone()],
                    &PinnedCaTrustAnchor::RootCaCertSha256(mldsa_ca_fp),
                    "21:22",
                    None,
                    1,
                    &HmacSignatureVerifier,
                    timing,
                )
                .err(),
            Some(SecretsError::PkiConstraintViolation(
                "self-signed root CA signature algorithm is not permitted by policy"
            ))
        );

        // 5. Leaf with disallowed SPKI algorithm signed by allowed Ed25519 CA is rejected.
        let mldsa_leaf_pk = vec![0x67u8; PkiSignatureAlgorithm::MlDsa65.public_key_len()];
        let mldsa_leaf_pem = build_x509_v3_cert_pem_custom(
            &[0x21, 0x23],
            0x17,
            b"261130235930Z",
            0x17,
            b"261201003000Z",
            TEST_ISSUER_CN,
            PkiSignatureAlgorithm::MlDsa65,
            PkiSignatureAlgorithm::Ed25519,
            &mldsa_leaf_pk,
            &TEST_CA_PK,
            &[
                der_basic_constraints_ext(false, None),
                der_key_usage_ext(0x80),
                der_eku_ext(&[CertEku::ServerAuth, CertEku::ClientAuth]),
                der_san_ext(&[spiffe_uri], None),
            ],
            false,
        );
        assert_eq!(
            policy
                .verify_issued_leaf_certificate(
                    &csr,
                    &mldsa_leaf_pem,
                    &ca_pem,
                    vec![ca_pem.clone()],
                    &PinnedCaTrustAnchor::IssuingCaCertSha256(ca_der_fp),
                    "21:23",
                    None,
                    1,
                    &HmacSignatureVerifier,
                    timing,
                )
                .err(),
            Some(SecretsError::PkiConstraintViolation(
                "leaf certificate public key algorithm is not permitted by policy"
            ))
        );

        // 6. Issued leaf whose EKUs diverge from validated CSR is rejected.
        let narrowed_eku_leaf = build_x509_v3_cert_pem(
            &[0x21, 0x24],
            0x17,
            b"261130235930Z",
            0x17,
            b"261201003000Z",
            &leaf_pk,
            &[
                der_basic_constraints_ext(false, None),
                der_key_usage_ext(0x80),
                der_eku_ext(&[CertEku::ServerAuth]),
                der_san_ext(&[spiffe_uri], None),
            ],
        );
        assert_eq!(
            policy
                .verify_issued_leaf_certificate(
                    &csr,
                    &narrowed_eku_leaf,
                    &ca_pem,
                    vec![ca_pem.clone()],
                    &PinnedCaTrustAnchor::IssuingCaCertSha256(ca_der_fp),
                    "21:24",
                    None,
                    1,
                    &HmacSignatureVerifier,
                    timing,
                )
                .err(),
            Some(SecretsError::PkiConstraintViolation(
                "issued SPIFFE X.509-SVID Extended Key Usage must include both serverAuth and clientAuth"
            ))
        );

        // 7. Issued leaf already expired at response_received_at_secs is rejected.
        let expired_on_receipt_leaf = build_x509_v3_cert_pem(
            &[0x21, 0x25],
            0x17,
            b"261130235900Z",
            0x17,
            b"261201000000Z",
            &leaf_pk,
            &[
                der_basic_constraints_ext(false, None),
                der_key_usage_ext(0x80),
                der_eku_ext(&[CertEku::ServerAuth, CertEku::ClientAuth]),
                der_san_ext(&[spiffe_uri], None),
            ],
        );
        assert_eq!(
            policy
                .verify_issued_leaf_certificate(
                    &csr,
                    &expired_on_receipt_leaf,
                    &ca_pem,
                    vec![ca_pem.clone()],
                    &PinnedCaTrustAnchor::IssuingCaCertSha256(ca_der_fp),
                    "21:25",
                    None,
                    1,
                    &HmacSignatureVerifier,
                    timing,
                )
                .err(),
            Some(SecretsError::PkiConstraintViolation(
                "issued leaf certificate is already expired upon receipt"
            ))
        );

        // 8. verify_x509_chain rejects empty chain and out-of-range validity window timestamps.
        use crate::pki::{X509ChainError, verify_x509_chain};
        let leaf_der = decode_pem(&leaf_pem, "CERTIFICATE")?;
        let parsed_leaf = parse_x509_v3_cert(&leaf_der)?;
        assert!(matches!(
            verify_x509_chain(
                &parsed_leaf,
                &[],
                &BTreeSet::from([PkiSignatureAlgorithm::Ed25519]),
                false,
                TEST_ISSUED_AT,
                TEST_ISSUED_AT,
                &HmacSignatureVerifier,
            ),
            Err(X509ChainError::Invalid("CA chain must not be empty"))
        ));
        let ca_der = decode_pem(&test_issuing_ca()?.0, "CERTIFICATE")?;
        let parsed_ca = parse_x509_v3_ca_cert(&ca_der)?;
        assert!(matches!(
            verify_x509_chain(
                &parsed_leaf,
                std::slice::from_ref(&parsed_ca),
                &BTreeSet::from([PkiSignatureAlgorithm::Ed25519]),
                false,
                u64::MAX,
                TEST_ISSUED_AT,
                &HmacSignatureVerifier,
            ),
            Err(X509ChainError::Invalid(
                "verification window start exceeds signed range"
            ))
        ));
        assert!(matches!(
            verify_x509_chain(
                &parsed_leaf,
                std::slice::from_ref(&parsed_ca),
                &BTreeSet::from([PkiSignatureAlgorithm::Ed25519]),
                false,
                TEST_ISSUED_AT,
                u64::MAX,
                &HmacSignatureVerifier,
            ),
            Err(X509ChainError::Invalid(
                "verification window end exceeds signed range"
            ))
        ));
        let _ = tenant;
        Ok(())
    }

    #[test]
    fn auth_verifier_and_wrap_store_edge_boundaries() -> TestResult {
        struct FixedEntropy([u8; 32]);
        impl AuthEntropySource for FixedEntropy {
            fn fill_random(&self, dst: &mut [u8]) -> Result<(), SecretsError> {
                for (idx, b) in dst.iter_mut().enumerate() {
                    *b = self.0[idx % 32];
                }
                Ok(())
            }
        }
        struct SecondCallZeroEntropy(std::sync::atomic::AtomicUsize);
        impl AuthEntropySource for SecondCallZeroEntropy {
            fn fill_random(&self, dst: &mut [u8]) -> Result<(), SecretsError> {
                let n = self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if n == 0 {
                    dst.fill(0x5A);
                } else {
                    dst.fill(0x00);
                }
                Ok(())
            }
        }

        let ta = tenant_a()?;
        let (ca_pem, ca_fp) = test_issuing_ca()?;
        let clock = AtomicClock::new(TEST_ISSUED_AT);
        let wrap_store = InMemoryWrapStore::new(&clock);
        let issuer_role = principal("svc-bootstrap-issuer")?;
        let consumer_role = principal("svc-bootstrap-consumer")?;
        let unknown_role = principal("svc-unregistered-consumer")?;

        // 1. InMemoryWrapStore rejects wrong-length and all-zero bearer tokens.
        use crate::auth::AuthoritativeWrapStore;
        assert_eq!(
            wrap_store
                .redeem_wrap_once(&[0x11; 16], &ta, &issuer_role, &consumer_role)
                .err(),
            Some(SecretsError::AuthPolicyViolation(
                "response-wrapped bearer token must be exactly 32 bytes (256 bits)"
            ))
        );
        assert_eq!(
            wrap_store
                .redeem_wrap_once(&[0x00; 32], &ta, &issuer_role, &consumer_role)
                .err(),
            Some(SecretsError::AuthPolicyViolation(
                "response-wrapped bearer token must not be all-zero"
            ))
        );

        let mut verifier = CryptographicWorkloadVerifier::new(
            &HmacSignatureVerifier,
            &wrap_store,
            Arc::new(clock.clone()),
        )
        .with_max_pop_challenges(1)?;
        // 2. OIDC replay cache occupancy returns 0 for unknown issuer.
        let occ = verifier.oidc_replay_cache_occupancy("https://unknown.munio.example")?;
        assert_eq!(occ.active_entries, 0);

        // 3. Issue PoP challenge fails closed when entropy returns all-zero MAC key.
        let zero_mac_entropy = SecondCallZeroEntropy(std::sync::atomic::AtomicUsize::new(0));
        assert_eq!(
            verifier
                .issue_spiffe_pop_challenge(&zero_mac_entropy, [0x42; 32], 30)
                .err(),
            Some(SecretsError::AuthPolicyViolation(
                "SPIFFE proof-of-possession MAC key must not be all-zero"
            ))
        );

        // Configure SPIFFE trust domain + identity + AppRole policy.
        let spiffe_uri = "spiffe://munio.example/ns/core/sa/bootstrap-issuer";
        let spiffe_id = ParsedSpiffeId::parse(spiffe_uri)?;
        verifier.register_spiffe_trust_domain(
            "munio.example",
            SpiffeTrustDomainConfig::new(
                ca_fp,
                BTreeSet::from([PkiSignatureAlgorithm::Ed25519]),
                BTreeSet::from([String::from("/ns/core")]),
                3_600,
            )?,
        )?;
        verifier.register_spiffe_identity(
            spiffe_id.clone(),
            ta.clone(),
            issuer_role.clone(),
            default_test_purposes(),
            default_test_prefixes(),
        )?;
        let approle = AppRoleBootstrap::new(
            ta.clone(),
            issuer_role.clone(),
            consumer_role.clone(),
            300,
            1,
            600,
            BTreeSet::from([String::from("10.42.0.0/24")]),
        )?;
        verifier.register_approle_identity(
            approle,
            BTreeSet::from([spiffe_id]),
            default_test_purposes(),
            default_test_prefixes(),
        )?;

        let leaf_pk = [0x68u8; 32];
        let leaf_pem = build_x509_v3_cert_pem(
            &[0x41, 0x42],
            0x17,
            b"261130235900Z",
            0x17,
            b"261201010000Z",
            &leaf_pk,
            &[
                der_basic_constraints_ext(false, None),
                der_key_usage_ext(0x80),
                der_eku_ext(&[CertEku::ServerAuth, CertEku::ClientAuth]),
                der_san_ext(&[spiffe_uri], None),
            ],
        );
        let entropy = CounterEntropy::new(0xA1);

        // 4a. Not-yet-valid SPIFFE leaf certificate (CA valid, leaf notBefore > now) fails closed.
        let future_leaf_pem = build_x509_v3_cert_pem(
            &[0x41, 0x43],
            0x17,
            b"261201003000Z",
            0x17,
            b"261201010000Z",
            &leaf_pk,
            &[
                der_basic_constraints_ext(false, None),
                der_key_usage_ext(0x80),
                der_eku_ext(&[CertEku::ServerAuth, CertEku::ClientAuth]),
                der_san_ext(&[spiffe_uri], None),
            ],
        );
        let dummy_pop = valid_unverified_spiffe_pop(&verifier, &entropy, [0x13; 32])?;
        assert_eq!(
            verifier
                .authenticate(
                    WorkloadIdentityCredential::SpiffeX509Svid {
                        leaf_cert_pem: &future_leaf_pem,
                        ca_chain_pem: std::slice::from_ref(&ca_pem),
                        proof_of_possession: dummy_pop.as_proof(),
                        observed_channel_binding: dummy_pop.channel_binding,
                    },
                    ta.clone(),
                    issuer_role.clone(),
                )
                .err(),
            Some(SecretsError::LeaseExpired)
        );

        // 4b. Invalid PoP challenge validity windows (expires_at <= issued_at and TTL > MAX) fail closed.
        for bad_expires in [
            TEST_ISSUED_AT,
            TEST_ISSUED_AT + MAX_SPIFFE_POP_CHALLENGE_TTL_SECS + 1,
        ] {
            let bad_pop = SpiffeProofOfPossession {
                challenge_nonce: [0x12; 32],
                channel_binding: [0x13; 32],
                issued_at_secs: TEST_ISSUED_AT,
                expires_at_secs: bad_expires,
                challenge_mac: [0x14; 32],
                signature: &[0x15; 64],
            };
            assert_eq!(
                verifier
                    .authenticate(
                        WorkloadIdentityCredential::SpiffeX509Svid {
                            leaf_cert_pem: &leaf_pem,
                            ca_chain_pem: std::slice::from_ref(&ca_pem),
                            proof_of_possession: bad_pop,
                            observed_channel_binding: bad_pop.channel_binding,
                        },
                        ta.clone(),
                        issuer_role.clone(),
                    )
                    .err(),
                Some(SecretsError::AuthPolicyViolation(
                    "SPIFFE X.509-SVID proof-of-possession challenge validity window is invalid"
                ))
            );
        }

        // 5. Authenticate issuer, inspect VerifiedWorkloadAuth accessors, and fill PoP replay table.
        let (_ch1, pop1) = sign_spiffe_pop(&verifier, &entropy, &leaf_pem, &clock, [0xA1; 32])?;
        let auth1 = verifier.authenticate(
            WorkloadIdentityCredential::SpiffeX509Svid {
                leaf_cert_pem: &leaf_pem,
                ca_chain_pem: std::slice::from_ref(&ca_pem),
                proof_of_possession: pop1.as_proof(),
                observed_channel_binding: pop1.channel_binding,
            },
            ta.clone(),
            issuer_role.clone(),
        )?;
        assert_eq!(auth1.allowed_purposes(), &default_test_purposes());
        assert_eq!(auth1.allowed_path_prefixes(), &default_test_prefixes());
        assert_eq!(auth1.trust_policy_generation(), 1);
        clock.set(TEST_ISSUED_AT + 59);
        assert_eq!(verifier.pop_consumed_nonce_count()?, 1);
        clock.set(TEST_ISSUED_AT);

        // Second valid PoP hits max_pop_challenges == 1 global capacity limit.
        let (_ch2, pop2) = sign_spiffe_pop(&verifier, &entropy, &leaf_pem, &clock, [0xA2; 32])?;
        assert_eq!(
            verifier
                .authenticate(
                    WorkloadIdentityCredential::SpiffeX509Svid {
                        leaf_cert_pem: &leaf_pem,
                        ca_chain_pem: std::slice::from_ref(&ca_pem),
                        proof_of_possession: pop2.as_proof(),
                        observed_channel_binding: pop2.channel_binding,
                    },
                    ta.clone(),
                    issuer_role.clone(),
                )
                .err(),
            Some(SecretsError::AuthPolicyViolation(
                "SPIFFE proof-of-possession per-tenant replay limit reached"
            ))
        );
        // Exact PoP expiry boundary (`now == expires_at_secs`) evicts the consumed nonce (`now < exp`).
        clock.set(TEST_ISSUED_AT + 60);
        assert_eq!(verifier.pop_consumed_nonce_count()?, 0);
        clock.set(TEST_ISSUED_AT);

        // 6. authorize_bootstrap_issuer rejects unregistered consumer role.
        assert_eq!(
            verifier
                .authorize_bootstrap_issuer(auth1, &unknown_role)
                .err(),
            Some(SecretsError::AuthPolicyViolation(
                "AppRole consumer role is not registered with this verifier"
            ))
        );

        // Advance clock past PoP expiry (61s), bump trust policy generation via replacement,
        // and re-authenticate issuer to verify trust_policy_generation() reflects generation 2.
        verifier.replace_spiffe_identity(
            ParsedSpiffeId::parse(spiffe_uri)?,
            ta.clone(),
            issuer_role.clone(),
            default_test_purposes(),
            default_test_prefixes(),
        )?;
        clock.set(TEST_ISSUED_AT + 61);
        let (_ch3, pop3) = sign_spiffe_pop(&verifier, &entropy, &leaf_pem, &clock, [0xA3; 32])?;
        let auth2 = verifier.authenticate(
            WorkloadIdentityCredential::SpiffeX509Svid {
                leaf_cert_pem: &leaf_pem,
                ca_chain_pem: std::slice::from_ref(&ca_pem),
                proof_of_possession: pop3.as_proof(),
                observed_channel_binding: pop3.channel_binding,
            },
            ta.clone(),
            issuer_role.clone(),
        )?;
        assert_eq!(auth2.trust_policy_generation(), 2);
        let issuer_cap = verifier.authorize_bootstrap_issuer(auth2, &consumer_role)?;

        // 7. Duplicate entropy causes AppRole SecretID collision rejection.
        let fixed_entropy = FixedEntropy([0x3C; 32]);
        let _first_wrapped =
            verifier.issue_approle_secret_id(&issuer_cap, &consumer_role, &fixed_entropy, 60)?;
        assert_eq!(
            verifier
                .issue_approle_secret_id(&issuer_cap, &consumer_role, &fixed_entropy, 60,)
                .err(),
            Some(SecretsError::AuthPolicyViolation(
                "AppRole SecretID collision detected"
            ))
        );

        // 8. SecretID issuance at u64::MAX fails closed on expiry overflow (with unexpired issuer).
        // First verify clock > i64::MAX on SPIFFE auth fails closed.
        clock.set(u64::MAX);
        assert!(
            verifier
                .authenticate(
                    WorkloadIdentityCredential::SpiffeX509Svid {
                        leaf_cert_pem: &leaf_pem,
                        ca_chain_pem: std::slice::from_ref(&ca_pem),
                        proof_of_possession: pop3.as_proof(),
                        observed_channel_binding: pop3.channel_binding,
                    },
                    ta,
                    issuer_role,
                )
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn restored_kek_anchor_validate_exhaustive_boundaries() -> TestResult {
        use crate::storage::MAX_KEK_VERSIONS;

        let fp = Sha256Digest::from_bytes([0xAB; 32]);
        let empty_ledger_digest = compute_consumed_approval_ids_digest(&BTreeSet::new())?;
        let max_v = u64::try_from(MAX_KEK_VERSIONS)?;
        let gov_root = test_governance_trust_root("gov-k", 0x51)?;

        // 1. latest_version_floor > MAX_KEK_VERSIONS fails with out-of-bounds error.
        let over_latest = RestoredKekAnchor {
            min_decryption_floor: 1,
            latest_version_floor: max_v + 1,
            active_key_activated_at_secs: TEST_ISSUED_AT,
            auto_rotate_period_secs: 86_400,
            min_authority_revocation_epoch: 1,
            monotonic_clock_floor_secs: TEST_ISSUED_AT,
            ring_genesis_fingerprint: fp,
            consumed_approval_ids_digest: empty_ledger_digest,
            destroyed_versions: BTreeSet::new(),
            key_fingerprints: BTreeMap::from([(1, fp)]),
            governance_trust_root: gov_root,
        };
        assert_eq!(
            over_latest.validate(),
            Err(SecretsError::StorageConfigurationError(
                "restored storage KEK anchor latest_version_floor is out of bounds"
            ))
        );

        // 2. key_fingerprints.len() == MAX_KEK_VERSIONS succeeds; MAX_KEK_VERSIONS + 1 fails with metadata ceiling error.
        let mut full_fps: BTreeMap<u64, Sha256Digest> = (1..=max_v).map(|v| (v, fp)).collect();
        let at_cap_fps = RestoredKekAnchor {
            min_decryption_floor: 1,
            latest_version_floor: max_v,
            active_key_activated_at_secs: TEST_ISSUED_AT,
            auto_rotate_period_secs: 86_400,
            min_authority_revocation_epoch: 1,
            monotonic_clock_floor_secs: TEST_ISSUED_AT,
            ring_genesis_fingerprint: fp,
            consumed_approval_ids_digest: empty_ledger_digest,
            destroyed_versions: BTreeSet::new(),
            key_fingerprints: full_fps.clone(),
            governance_trust_root: gov_root,
        };
        assert_eq!(at_cap_fps.validate(), Ok(()));

        full_fps.insert(max_v + 1, fp);
        let over_cap_fps = RestoredKekAnchor {
            min_decryption_floor: 1,
            latest_version_floor: max_v,
            active_key_activated_at_secs: TEST_ISSUED_AT,
            auto_rotate_period_secs: 86_400,
            min_authority_revocation_epoch: 1,
            monotonic_clock_floor_secs: TEST_ISSUED_AT,
            ring_genesis_fingerprint: fp,
            consumed_approval_ids_digest: empty_ledger_digest,
            destroyed_versions: BTreeSet::new(),
            key_fingerprints: full_fps,
            governance_trust_root: gov_root,
        };
        assert_eq!(
            over_cap_fps.validate(),
            Err(SecretsError::StorageConfigurationError(
                "restored storage KEK anchor metadata exceeds MAX_KEK_VERSIONS"
            ))
        );

        // 3. destroyed_versions.len() == MAX_KEK_VERSIONS passes metadata ceiling and hits version range check;
        //    destroyed_versions.len() == MAX_KEK_VERSIONS + 1 hits metadata ceiling error directly.
        let mut full_destroyed: BTreeSet<u64> = (1..=max_v).collect();
        let at_cap_destroyed = RestoredKekAnchor {
            min_decryption_floor: 1,
            latest_version_floor: max_v,
            active_key_activated_at_secs: TEST_ISSUED_AT,
            auto_rotate_period_secs: 86_400,
            min_authority_revocation_epoch: 1,
            monotonic_clock_floor_secs: TEST_ISSUED_AT,
            ring_genesis_fingerprint: fp,
            consumed_approval_ids_digest: empty_ledger_digest,
            destroyed_versions: full_destroyed.clone(),
            key_fingerprints: BTreeMap::new(),
            governance_trust_root: gov_root,
        };
        assert_eq!(
            at_cap_destroyed.validate(),
            Err(SecretsError::StorageConfigurationError(
                "restored storage KEK anchor destroyed version must be in 1..min_decryption_floor"
            ))
        );

        full_destroyed.insert(max_v + 1);
        let over_cap_destroyed = RestoredKekAnchor {
            min_decryption_floor: 1,
            latest_version_floor: max_v,
            active_key_activated_at_secs: TEST_ISSUED_AT,
            auto_rotate_period_secs: 86_400,
            min_authority_revocation_epoch: 1,
            monotonic_clock_floor_secs: TEST_ISSUED_AT,
            ring_genesis_fingerprint: fp,
            consumed_approval_ids_digest: empty_ledger_digest,
            destroyed_versions: full_destroyed,
            key_fingerprints: BTreeMap::new(),
            governance_trust_root: gov_root,
        };
        assert_eq!(
            over_cap_destroyed.validate(),
            Err(SecretsError::StorageConfigurationError(
                "restored storage KEK anchor metadata exceeds MAX_KEK_VERSIONS"
            ))
        );

        // 4. Version 0 in destroyed_versions (with matching total count) is rejected.
        let zero_destroyed = RestoredKekAnchor {
            min_decryption_floor: 2,
            latest_version_floor: 2,
            active_key_activated_at_secs: TEST_ISSUED_AT,
            auto_rotate_period_secs: 86_400,
            min_authority_revocation_epoch: 1,
            monotonic_clock_floor_secs: TEST_ISSUED_AT,
            ring_genesis_fingerprint: fp,
            consumed_approval_ids_digest: empty_ledger_digest,
            destroyed_versions: BTreeSet::from([0]),
            key_fingerprints: BTreeMap::from([(2, fp)]),
            governance_trust_root: gov_root,
        };
        assert_eq!(
            zero_destroyed.validate(),
            Err(SecretsError::StorageConfigurationError(
                "restored storage KEK anchor destroyed version must be in 1..min_decryption_floor"
            ))
        );

        // 5. Version 0 in key_fingerprints (with matching total count) is rejected.
        let zero_fp = RestoredKekAnchor {
            min_decryption_floor: 1,
            latest_version_floor: 2,
            active_key_activated_at_secs: TEST_ISSUED_AT,
            auto_rotate_period_secs: 86_400,
            min_authority_revocation_epoch: 1,
            monotonic_clock_floor_secs: TEST_ISSUED_AT,
            ring_genesis_fingerprint: fp,
            consumed_approval_ids_digest: empty_ledger_digest,
            destroyed_versions: BTreeSet::new(),
            key_fingerprints: BTreeMap::from([(0, fp), (1, fp)]),
            governance_trust_root: gov_root,
        };
        assert_eq!(
            zero_fp.validate(),
            Err(SecretsError::StorageConfigurationError(
                "restored storage KEK anchor key fingerprint version is out of bounds"
            ))
        );
        Ok(())
    }

    #[test]
    fn storage_kek_ring_pins_governance_trust_root_and_enforces_revision_and_approval_nesting()
    -> TestResult {
        let ta = tenant_a()?;
        let entropy = CounterEntropy::new(0x91);
        let sig_suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let (approver_sk, approver_pk) = test_cosign_keypair(sig_suite, "pin-app", 0x31);
        let pinned_authority =
            build_destruction_authority(ta.clone(), sig_suite, approver_pk.clone(), 0x71)?;
        let forged_authority =
            build_destruction_authority(ta.clone(), sig_suite, approver_pk, 0x72)?;
        assert_ne!(
            pinned_authority.trust_root_binding(),
            forged_authority.trust_root_binding()
        );

        let ring_clock = FixedClock::new(TEST_ISSUED_AT);
        let mut ring = StorageKekRing::new(
            ta.clone(),
            TEST_RING_INSTANCE_ID,
            "storage/pinned",
            Box::new(SecretBytes::from_array([0x11; 32])),
            StorageEncryptionControls::standard(86_400),
            pinned_authority.trust_root_binding(),
            &ring_clock,
        )?;
        assert_eq!(
            ring.governance_trust_root(),
            pinned_authority.trust_root_binding()
        );

        // Sequential revision advancement via prior_revision on both unprotected and protected wraps.
        let rev1 = ring.wrap_unprotected_object(
            &TestAead,
            &entropy,
            &ring_clock,
            "obj-seq",
            PayloadClass::Unprotected,
            b"v1",
            None,
        )?;
        assert_eq!(rev1.object_revision(), 1);
        let rev2 = ring.wrap_unprotected_object(
            &TestAead,
            &entropy,
            &ring_clock,
            "obj-seq",
            PayloadClass::Unprotected,
            b"v2",
            Some(rev1.object_revision()),
        )?;
        assert_eq!(rev2.object_revision(), 2);
        assert_eq!(
            ring.unwrap_object(&TestAead, &rev2, "obj-seq", PayloadClass::Unprotected, 2)?
                .expose_bytes(),
            b"v2"
        );
        for bad_prior in [Some(0), Some(u64::MAX)] {
            assert!(matches!(
                ring.wrap_unprotected_object(
                    &TestAead,
                    &entropy,
                    &ring_clock,
                    "obj-seq",
                    PayloadClass::Unprotected,
                    b"bad",
                    bad_prior,
                ),
                Err(SecretsError::StorageRevisionConflict(_))
            ));
        }
        let protected_env = build_verified_protected_envelope(
            ta.clone(),
            PayloadClass::EscrowSecret,
            b"protected-escrow-payload",
        )?;
        let prot_rev1 = ring.wrap_protected_envelope(
            &TestAead,
            &entropy,
            &ring_clock,
            "prot-seq",
            &protected_env,
            None,
        )?;
        assert_eq!(prot_rev1.object_revision(), 1);
        let prot_rev2 = ring.wrap_protected_envelope(
            &TestAead,
            &entropy,
            &ring_clock,
            "prot-seq",
            &protected_env,
            Some(prot_rev1.object_revision()),
        )?;
        assert_eq!(prot_rev2.object_revision(), 2);
        assert!(matches!(
            ring.wrap_protected_envelope(
                &TestAead,
                &entropy,
                &ring_clock,
                "prot-seq",
                &protected_env,
                Some(0),
            ),
            Err(SecretsError::StorageRevisionConflict(_))
        ));

        assert_eq!(
            ring.rotate(Box::new(SecretBytes::from_array([0x22; 32])), &ring_clock)?,
            2
        );
        advance_ring_min_decryption_version(&mut ring, 2, "chg-floor-pin-1", 0x71)?;

        let approval_ok = sign_destruction_approval(
            &ta,
            ring.ring_genesis_fingerprint(),
            "storage/pinned",
            1,
            "chg-pinned-v1",
            true,
            true,
            &approver_sk,
        )?;
        let destroy_clock = FixedClock::new(TEST_ISSUED_AT);

        // A forged governance root bearing matching approver keys is rejected fail-closed without
        // mutating key state or consuming the approval ID.
        assert_eq!(
            ring.destroy_version(
                1,
                &approval_ok,
                CryptoProfile::HybridDefenseInDepth,
                sig_suite,
                0,
                None,
                None,
                None,
                &forged_authority,
                1,
                &HmacSignatureVerifier,
                &destroy_clock,
            ),
            Err(SecretsError::KeyRetirementUnapproved(
                "tenant key-retirement authority trust root does not match pinned ring governance trust root"
            ))
        );
        assert_eq!(ring.version_state(1), Some(KeyLifecycleState::DecryptOnly));

        // Destruction approval validity window MUST nest inside the authority registration window
        // (`[authority.issued_at, authority.expires_at]`), even when `now` lies inside both.
        let auth_start = pinned_authority.issued_at_unix_secs();
        let auth_end = pinned_authority.expires_at_unix_secs();
        let early_approval = sign_destruction_approval_full(
            &ta,
            TEST_RING_INSTANCE_ID,
            ring.ring_genesis_fingerprint(),
            "storage/pinned",
            1,
            2,
            "chg-early",
            auth_start - 1,
            auth_start + 60,
            true,
            true,
            &approver_sk,
        )?;
        assert!(matches!(
            ring.destroy_version(
                1,
                &early_approval,
                CryptoProfile::HybridDefenseInDepth,
                sig_suite,
                0,
                None,
                None,
                None,
                &pinned_authority,
                1,
                &HmacSignatureVerifier,
                &FixedClock::new(auth_start),
            ),
            Err(SecretsError::KeyRetirementUnapproved(_))
        ));
        let late_approval = sign_destruction_approval_full(
            &ta,
            TEST_RING_INSTANCE_ID,
            ring.ring_genesis_fingerprint(),
            "storage/pinned",
            1,
            2,
            "chg-late",
            auth_end - 60,
            auth_end + 1,
            true,
            true,
            &approver_sk,
        )?;
        assert!(matches!(
            ring.destroy_version(
                1,
                &late_approval,
                CryptoProfile::HybridDefenseInDepth,
                sig_suite,
                0,
                None,
                None,
                None,
                &pinned_authority,
                1,
                &HmacSignatureVerifier,
                &FixedClock::new(auth_end - 1),
            ),
            Err(SecretsError::KeyRetirementUnapproved(_))
        ));

        // Exact-boundary approval (`expires_at_secs == authority.expires_at_unix_secs()`) succeeds.
        let boundary_approval = sign_destruction_approval_full(
            &ta,
            TEST_RING_INSTANCE_ID,
            ring.ring_genesis_fingerprint(),
            "storage/pinned",
            1,
            2,
            "chg-boundary-ok",
            auth_end - 60,
            auth_end,
            true,
            true,
            &approver_sk,
        )?;
        ring.destroy_version(
            1,
            &boundary_approval,
            CryptoProfile::HybridDefenseInDepth,
            sig_suite,
            0,
            None,
            None,
            None,
            &pinned_authority,
            1,
            &HmacSignatureVerifier,
            &FixedClock::new(auth_end - 1),
        )?;
        assert_eq!(ring.version_state(1), Some(KeyLifecycleState::Destroyed));

        // Restore rejects mismatched expected_governance_trust_root vs anchor.governance_trust_root.
        let anchor = ring.export_restore_anchor()?;
        assert_eq!(
            anchor.governance_trust_root,
            pinned_authority.trust_root_binding()
        );
        let restore_versions = BTreeMap::from([
            (1u64, RestoredKekVersion::Destroyed),
            (
                2u64,
                RestoredKekVersion::Active {
                    key: Box::new(SecretBytes::from_array([0x22; 32])),
                    activated_at_secs: TEST_ISSUED_AT,
                },
            ),
        ]);
        assert!(matches!(
            StorageKekRing::restore(
                ta.clone(),
                TEST_RING_INSTANCE_ID,
                "storage/pinned",
                ring.controls(),
                forged_authority.trust_root_binding(),
                &anchor,
                restore_versions,
                ring.consumed_approval_ids().clone(),
            ),
            Err(SecretsError::StorageConfigurationError(_))
        ));
        Ok(())
    }

    #[test]
    fn spiffe_observed_channel_binding_and_pre_signature_policy_order() -> TestResult {
        use std::sync::atomic::AtomicUsize;

        struct CountingSignatureVerifier {
            calls: AtomicUsize,
        }

        impl SignatureVerifier for CountingSignatureVerifier {
            fn verify_component(
                &self,
                algorithm: &str,
                public_key: &[u8],
                preimage: &[u8],
                context: Option<&[u8]>,
                signature: &[u8],
            ) -> bool {
                self.calls.fetch_add(1, Ordering::SeqCst);
                HmacSignatureVerifier
                    .verify_component(algorithm, public_key, preimage, context, signature)
            }
        }

        let ta = tenant_a()?;
        let counting = CountingSignatureVerifier {
            calls: AtomicUsize::new(0),
        };

        // 1. PkiIssuancePolicy::validate_csr enforces EKU and SPIFFE policy BEFORE verifying PoP signature.
        let policy = PkiIssuancePolicy::new(
            "munio.example",
            BTreeSet::from([String::from("/ns/core")]),
            BTreeSet::from([CertEku::ServerAuth, CertEku::ClientAuth]),
            BTreeSet::from([PkiSignatureAlgorithm::Ed25519]),
            3_600,
        )?;
        let pk = [0x44u8; 32];
        let disallowed_eku_exts = vec![
            der_basic_constraints_ext(false, None),
            der_key_usage_ext(0x80),
            der_san_ext(&["spiffe://munio.example/ns/core/sa/api"], None),
            der_eku_ext(&[CertEku::ServerAuth]),
        ];
        let (bad_eku_csr, bad_eku_fp) = build_pkcs10_csr_der(&pk, &disallowed_eku_exts, true)?;
        assert!(matches!(
            policy.validate_csr(
                &PkiCsrRequest {
                    tenant_id: ta.clone(),
                    requested_ttl_secs: 600,
                    public_key_fingerprint: bad_eku_fp,
                    csr_der_bytes: bad_eku_csr,
                },
                &counting,
            ),
            Err(SecretsError::PkiConstraintViolation(_))
        ));
        assert_eq!(counting.calls.load(Ordering::SeqCst), 0);

        let wrong_prefix_exts = vec![
            der_basic_constraints_ext(false, None),
            der_key_usage_ext(0x80),
            der_san_ext(&["spiffe://munio.example/ns/other/sa/api"], None),
            der_eku_ext(&[CertEku::ServerAuth, CertEku::ClientAuth]),
        ];
        let (wrong_prefix_csr, wrong_prefix_fp) =
            build_pkcs10_csr_der(&pk, &wrong_prefix_exts, true)?;
        assert!(matches!(
            policy.validate_csr(
                &PkiCsrRequest {
                    tenant_id: ta.clone(),
                    requested_ttl_secs: 600,
                    public_key_fingerprint: wrong_prefix_fp,
                    csr_der_bytes: wrong_prefix_csr,
                },
                &counting,
            ),
            Err(SecretsError::PkiConstraintViolation(_))
        ));
        assert_eq!(counting.calls.load(Ordering::SeqCst), 0);

        // 2. SPIFFE auth enforces observed_channel_binding, leaf validity, and pinned root CA BEFORE signature verification.
        let (ca_pem, ca_fp) = test_issuing_ca()?;
        let (unpinned_ca_pem, _) = build_x509_v3_ca_cert_pem(
            PkiSignatureAlgorithm::Ed25519,
            &[0x99u8; 32],
            "unpinned-ca",
            0x17,
            b"261101000000Z",
            0x17,
            b"271201000000Z",
            &[
                der_basic_constraints_ext(true, Some(0)),
                der_key_usage_ext(0x04),
            ],
        )?;
        let clock = FixedClock::new(TEST_ISSUED_AT);
        let wrap_store = InMemoryWrapStore::new(&clock);
        let workload = principal("svc-spiffe-cb")?;
        let spiffe_uri = "spiffe://munio.example/ns/core/sa/cb-worker";
        let spiffe_id = ParsedSpiffeId::parse(spiffe_uri)?;

        let mut verifier =
            CryptographicWorkloadVerifier::new(&counting, &wrap_store, Arc::new(clock));
        verifier.register_spiffe_trust_domain(
            "munio.example",
            SpiffeTrustDomainConfig::new(
                ca_fp,
                BTreeSet::from([PkiSignatureAlgorithm::Ed25519]),
                BTreeSet::from([String::from("/ns/core")]),
                3_600,
            )?,
        )?;
        verifier.register_spiffe_identity(
            spiffe_id,
            ta.clone(),
            workload.clone(),
            default_test_purposes(),
            default_test_prefixes(),
        )?;

        let leaf_pk = [0x67u8; 32];
        let valid_leaf_pem = build_x509_v3_cert_pem(
            &[0x51, 0x52],
            0x17,
            b"261130235900Z",
            0x17,
            b"261201010000Z",
            &leaf_pk,
            &[
                der_basic_constraints_ext(false, None),
                der_key_usage_ext(0x80),
                der_eku_ext(&[CertEku::ServerAuth, CertEku::ClientAuth]),
                der_san_ext(&[spiffe_uri], None),
            ],
        );
        let expired_leaf_pem = build_x509_v3_cert_pem(
            &[0x51, 0x53],
            0x17,
            b"261130220000Z",
            0x17,
            b"261130230000Z",
            &leaf_pk,
            &[
                der_basic_constraints_ext(false, None),
                der_key_usage_ext(0x80),
                der_eku_ext(&[CertEku::ServerAuth, CertEku::ClientAuth]),
                der_san_ext(&[spiffe_uri], None),
            ],
        );

        let entropy = CounterEntropy::new(0x55);
        let expected_cb = [0x3Au8; 32];
        let (_challenge, pop) =
            sign_spiffe_pop(&verifier, &entropy, &valid_leaf_pem, &clock, expected_cb)?;

        // Zero observed_channel_binding rejected without calling signature verifier or consuming nonce.
        assert_eq!(
            verifier
                .authenticate(
                    WorkloadIdentityCredential::SpiffeX509Svid {
                        leaf_cert_pem: &valid_leaf_pem,
                        ca_chain_pem: std::slice::from_ref(&ca_pem),
                        proof_of_possession: pop.as_proof(),
                        observed_channel_binding: [0u8; 32],
                    },
                    ta.clone(),
                    workload.clone(),
                )
                .err(),
            Some(SecretsError::AuthPolicyViolation(
                "SPIFFE X.509-SVID observed_channel_binding must not be all-zero"
            ))
        );
        assert_eq!(counting.calls.load(Ordering::SeqCst), 0);

        // Mismatched observed_channel_binding rejected without calling signature verifier or consuming nonce.
        assert_eq!(
            verifier
                .authenticate(
                    WorkloadIdentityCredential::SpiffeX509Svid {
                        leaf_cert_pem: &valid_leaf_pem,
                        ca_chain_pem: std::slice::from_ref(&ca_pem),
                        proof_of_possession: pop.as_proof(),
                        observed_channel_binding: [0x3Bu8; 32],
                    },
                    ta.clone(),
                    workload.clone(),
                )
                .err(),
            Some(SecretsError::AuthPolicyViolation(
                "SPIFFE X.509-SVID proof-of-possession channel_binding does not match observed transport channel"
            ))
        );
        assert_eq!(counting.calls.load(Ordering::SeqCst), 0);

        // Expired leaf cert rejected BEFORE any signature verification.
        assert_eq!(
            verifier
                .authenticate(
                    WorkloadIdentityCredential::SpiffeX509Svid {
                        leaf_cert_pem: &expired_leaf_pem,
                        ca_chain_pem: std::slice::from_ref(&ca_pem),
                        proof_of_possession: pop.as_proof(),
                        observed_channel_binding: expected_cb,
                    },
                    ta.clone(),
                    workload.clone(),
                )
                .err(),
            Some(SecretsError::LeaseExpired)
        );
        assert_eq!(counting.calls.load(Ordering::SeqCst), 0);

        // Unpinned root CA rejected BEFORE any signature verification.
        assert_eq!(
            verifier
                .authenticate(
                    WorkloadIdentityCredential::SpiffeX509Svid {
                        leaf_cert_pem: &valid_leaf_pem,
                        ca_chain_pem: std::slice::from_ref(&unpinned_ca_pem),
                        proof_of_possession: pop.as_proof(),
                        observed_channel_binding: expected_cb,
                    },
                    ta.clone(),
                    workload.clone(),
                )
                .err(),
            Some(SecretsError::AuthPolicyViolation(
                "SPIFFE X.509-SVID root CA does not match pinned trust domain anchor"
            ))
        );
        assert_eq!(counting.calls.load(Ordering::SeqCst), 0);

        // Now authenticates cleanly with matching observed_channel_binding and pinned root CA!
        let auth = verifier.authenticate(
            WorkloadIdentityCredential::SpiffeX509Svid {
                leaf_cert_pem: &valid_leaf_pem,
                ca_chain_pem: std::slice::from_ref(&ca_pem),
                proof_of_possession: pop.as_proof(),
                observed_channel_binding: expected_cb,
            },
            ta,
            workload,
        )?;
        assert!(counting.calls.load(Ordering::SeqCst) > 0);
        assert_eq!(auth.trust_policy_generation(), 1);
        Ok(())
    }

    #[test]
    fn x509_constraint_extensions_kv_v2_deletion_boundary_and_endpoint_url_validation() -> TestResult
    {
        use crate::codec::{OID_INHIBIT_ANY_POLICY, OID_NAME_CONSTRAINTS, OID_POLICY_CONSTRAINTS};

        let leaf_pk = [0x71u8; 32];
        let spiffe_uri = "spiffe://munio.example/ns/core/sa/ext-check";

        // 1. Non-critical nameConstraints, policyConstraints, and inhibitAnyPolicy MUST be rejected
        //    on both leaf certificates and CA certificates.
        for oid in [
            OID_NAME_CONSTRAINTS,
            OID_POLICY_CONSTRAINTS,
            OID_INHIBIT_ANY_POLICY,
        ] {
            let ext_val = der_seq(&[]);
            let leaf_pem = build_x509_v3_cert_pem(
                &[0x61, 0x01],
                0x17,
                b"261130235900Z",
                0x17,
                b"261201010000Z",
                &leaf_pk,
                &[
                    der_basic_constraints_ext(false, None),
                    der_key_usage_ext(0x80),
                    der_eku_ext(&[CertEku::ClientAuth]),
                    der_san_ext(&[spiffe_uri], None),
                    der_ext(oid, false, &ext_val),
                ],
            );
            let leaf_der = decode_pem(&leaf_pem, "CERTIFICATE")?;
            assert!(matches!(
                parse_x509_v3_cert(&leaf_der),
                Err(SecretsError::PkiConstraintViolation(_))
            ));

            let (ca_pem, _) = build_x509_v3_ca_cert_pem(
                PkiSignatureAlgorithm::Ed25519,
                &TEST_CA_PK,
                "constrained-ca",
                0x17,
                b"261101000000Z",
                0x17,
                b"271201000000Z",
                &[
                    der_basic_constraints_ext(true, Some(0)),
                    der_key_usage_ext(0x04),
                    der_ext(oid, false, &ext_val),
                ],
            )?;
            let ca_der = decode_pem(&ca_pem, "CERTIFICATE")?;
            assert!(matches!(
                parse_x509_v3_ca_cert(&ca_der),
                Err(SecretsError::PkiConstraintViolation(_))
            ));
        }

        // 2. KV v2 deletion_time boundary fails closed at exact deletion timestamp (`now >= deletion_time`)
        //    while remaining readable strictly before `deletion_time`.
        let payload = br#"{"data":{"data":{"value":"top-secret"},"metadata":{"version":1,"destroyed":false,"deletion_time":"2026-12-01T00:00:00Z"}}}"#;
        // 2026-12-01T00:00:00Z == TEST_ISSUED_AT (1_796_083_200)
        assert_eq!(
            extract_kv_v2_secret_from_bytes(payload, Some(1), TEST_ISSUED_AT - 1)?.expose_bytes(),
            b"top-secret"
        );
        assert!(matches!(
            extract_kv_v2_secret_from_bytes(payload, Some(1), TEST_ISSUED_AT),
            Err(SecretsError::NotFound)
        ));
        assert!(matches!(
            extract_kv_v2_secret_from_bytes(payload, Some(1), TEST_ISSUED_AT + 1),
            Err(SecretsError::NotFound)
        ));

        // 3. PinnedTransportEndpoint::new_tls13 rejects malformed HTTPS URLs and accepts canonical DNS/IPv6.
        let pin = Sha256Digest::from_bytes([0x5Au8; 32]);
        for bad_url in [
            "http://openbao.munio.example:8200",
            "https://openbao.munio.example:0",
            "https://openbao.munio.example:08200",
            "https://openbao.munio.example:99999",
            "https://openbao.munio.example:abc",
            "https://OpenBao.munio.example:8200",
            "https://openbao.munio.example.:8200",
            "https://openbao..munio.example:8200",
            "https://openbao.munio.example\\v1",
            "https://openbao.munio.example/v1/../sys",
            "https://openbao.munio.example/v1/./sys",
            "https://openbao.munio.example/v1//sys",
            "https://user@openbao.munio.example:8200",
            "https://openbao.munio.example:8200?foo=bar",
            "https://openbao.munio.example:8200#frag",
            "https://[::1:8200",
            "https://[not-ipv6]:8200",
        ] {
            assert!(
                matches!(
                    PinnedTransportEndpoint::new_tls13(bad_url, pin),
                    Err(SecretsError::ProviderNotQualified(_))
                ),
                "expected malformed endpoint URL to be rejected: {bad_url}"
            );
        }
        for good_url in [
            "https://openbao.munio.example",
            "https://openbao.munio.example:8200",
            "https://openbao.munio.example:8200/v1",
            "https://[2001:db8::1]:8200/v1",
        ] {
            let ep = PinnedTransportEndpoint::new_tls13(good_url, pin)?;
            assert_eq!(ep.endpoint_uri(), good_url);
        }
        Ok(())
    }

    #[test]
    fn approle_cidr_rejection_preserves_wrapped_token_and_opaque_binding_mismatch() -> TestResult {
        let ta = tenant_a()?;
        let (ca_pem, ca_fp) = test_issuing_ca()?;
        let clock = AtomicClock::new(TEST_ISSUED_AT);
        let wrap_store = InMemoryWrapStore::new(&clock);
        let issuer_role = principal("svc-cidr-issuer")?;
        let consumer_role = principal("svc-cidr-consumer")?;

        let mut verifier = CryptographicWorkloadVerifier::new(
            &HmacSignatureVerifier,
            &wrap_store,
            Arc::new(clock.clone()),
        );
        let spiffe_uri = "spiffe://munio.example/ns/core/sa/cidr-issuer";
        let spiffe_id = ParsedSpiffeId::parse(spiffe_uri)?;
        verifier.register_spiffe_trust_domain(
            "munio.example",
            SpiffeTrustDomainConfig::new(
                ca_fp,
                BTreeSet::from([PkiSignatureAlgorithm::Ed25519]),
                BTreeSet::from([String::from("/ns/core")]),
                3_600,
            )?,
        )?;
        verifier.register_spiffe_identity(
            spiffe_id.clone(),
            ta.clone(),
            issuer_role.clone(),
            default_test_purposes(),
            default_test_prefixes(),
        )?;
        let approle = AppRoleBootstrap::new(
            ta.clone(),
            issuer_role.clone(),
            consumer_role.clone(),
            300,
            1,
            600,
            BTreeSet::from([String::from("10.42.0.0/24")]),
        )?;
        verifier.register_approle_identity(
            approle,
            BTreeSet::from([spiffe_id]),
            default_test_purposes(),
            default_test_prefixes(),
        )?;

        let leaf_pk = [0x74u8; 32];
        let leaf_pem = build_x509_v3_cert_pem(
            &[0x62, 0x01],
            0x17,
            b"261130235900Z",
            0x17,
            b"261201010000Z",
            &leaf_pk,
            &[
                der_basic_constraints_ext(false, None),
                der_key_usage_ext(0x80),
                der_eku_ext(&[CertEku::ServerAuth, CertEku::ClientAuth]),
                der_san_ext(&[spiffe_uri], None),
            ],
        );
        let entropy = CounterEntropy::new(0x77);
        let cb = [0x44u8; 32];
        let (_challenge, pop) = sign_spiffe_pop(&verifier, &entropy, &leaf_pem, &clock, cb)?;
        let issuer_auth = verifier.authenticate(
            WorkloadIdentityCredential::SpiffeX509Svid {
                leaf_cert_pem: &leaf_pem,
                ca_chain_pem: std::slice::from_ref(&ca_pem),
                proof_of_possession: pop.as_proof(),
                observed_channel_binding: cb,
            },
            ta.clone(),
            issuer_role.clone(),
        )?;
        let trusted_issuer = verifier.authorize_bootstrap_issuer(issuer_auth, &consumer_role)?;
        let wrapped =
            verifier.issue_approle_secret_id(&trusted_issuer, &consumer_role, &entropy, 60)?;

        // Wrong-issuer and wrong-recipient unwrap failures return the exact same opaque error.
        let wrong_issuer_err = wrapped
            .unwrap_once(
                &wrap_store,
                &ta,
                &principal("svc-impostor")?,
                &consumer_role,
            )
            .err();
        let wrong_recipient_err = wrapped
            .unwrap_once(&wrap_store, &ta, &issuer_role, &principal("svc-other")?)
            .err();
        assert_eq!(
            wrong_issuer_err,
            Some(SecretsError::AuthPolicyViolation(
                "response-wrapped token binding mismatch"
            ))
        );
        assert_eq!(wrong_issuer_err, wrong_recipient_err);

        // Disallowed source IP fails WITHOUT burning the single-use wrapped token.
        assert!(matches!(
            verifier.authenticate(
                WorkloadIdentityCredential::AppRole {
                    source_ip: ObservedPeerIp::from_transport_peer(IpAddr::V4(Ipv4Addr::new(
                        198, 51, 100, 7
                    )))?,
                    wrapped_secret_id: &wrapped,
                    expected_issuer: &issuer_role,
                },
                ta.clone(),
                consumer_role.clone(),
            ),
            Err(SecretsError::AuthPolicyViolation(_))
        ));

        // Immediate retry from an allowed IP succeeds with the SAME wrapped token.
        let auth_ok = verifier.authenticate(
            WorkloadIdentityCredential::AppRole {
                source_ip: ObservedPeerIp::from_transport_peer(IpAddr::V4(Ipv4Addr::new(
                    10, 42, 0, 9,
                )))?,
                wrapped_secret_id: &wrapped,
                expected_issuer: &issuer_role,
            },
            ta,
            consumer_role,
        )?;
        assert_eq!(auth_ok.auth_class(), WorkloadAuthClass::AppRole);
        Ok(())
    }

    #[test]
    fn approle_generation_binding_pre_unwrap_preservation_and_per_tenant_isolation() -> TestResult {
        let ta = tenant_a()?;
        let tb = tenant_b()?;
        let issuer_a = principal("svc-gen-issuer-a")?;
        let consumer_a = principal("svc-gen-consumer-a")?;
        let issuer_b = principal("svc-gen-issuer-b")?;
        let consumer_b = principal("svc-gen-consumer-b")?;
        let spiffe_a = ParsedSpiffeId::parse("spiffe://munio.example/ns/ta/sa/issuer")?;
        let spiffe_b = ParsedSpiffeId::parse("spiffe://munio.example/ns/tb/sa/issuer")?;

        let clock = AtomicClock::new(TEST_ISSUED_AT);
        let wrap_store = InMemoryWrapStore::new(&clock);
        let mut verifier = CryptographicWorkloadVerifier::new(
            &HmacSignatureVerifier,
            &wrap_store,
            Arc::new(clock.clone()),
        );
        let (ca_pem, ca_fp) = test_issuing_ca()?;
        verifier.register_spiffe_trust_domain(
            "munio.example",
            SpiffeTrustDomainConfig::new(
                ca_fp,
                BTreeSet::from([PkiSignatureAlgorithm::Ed25519]),
                BTreeSet::from([String::from("/ns/ta"), String::from("/ns/tb")]),
                3_600,
            )?,
        )?;
        verifier.register_spiffe_identity(
            spiffe_a.clone(),
            ta.clone(),
            issuer_a.clone(),
            default_test_purposes(),
            default_test_prefixes(),
        )?;
        verifier.register_spiffe_identity(
            spiffe_b.clone(),
            tb.clone(),
            issuer_b.clone(),
            default_test_purposes(),
            default_test_prefixes(),
        )?;

        let policy_a = AppRoleBootstrap::new(
            ta.clone(),
            issuer_a.clone(),
            consumer_a.clone(),
            120,
            MAX_SECRET_ID_USES,
            600,
            BTreeSet::from(["10.60.0.0/16".to_owned()]),
        )?;
        let policy_b = AppRoleBootstrap::new(
            tb.clone(),
            issuer_b.clone(),
            consumer_b.clone(),
            120,
            MAX_SECRET_ID_USES,
            600,
            BTreeSet::from(["10.61.0.0/16".to_owned()]),
        )?;
        let db_purposes = || BTreeSet::from([SecretPurpose::DatabaseCredential]);
        verifier.register_approle_identity(
            policy_a.clone(),
            BTreeSet::new(),
            db_purposes(),
            default_test_prefixes(),
        )?;
        verifier.register_approle_identity(
            policy_b,
            BTreeSet::new(),
            db_purposes(),
            default_test_prefixes(),
        )?;

        let spiffe_a_uri = spiffe_a.to_string();
        let spiffe_b_uri = spiffe_b.to_string();
        let leaf_a = build_x509_v3_cert_pem(
            &[0x31],
            0x17,
            b"261201000000Z",
            0x17,
            b"261201010000Z",
            &[0xA1; 32],
            &[
                der_basic_constraints_ext(false, None),
                der_key_usage_ext(0x80),
                der_san_ext(&[spiffe_a_uri.as_str()], None),
                der_eku_ext(&[CertEku::ServerAuth, CertEku::ClientAuth]),
            ],
        );
        let leaf_b = build_x509_v3_cert_pem(
            &[0x32],
            0x17,
            b"261201000000Z",
            0x17,
            b"261201010000Z",
            &[0xB1; 32],
            &[
                der_basic_constraints_ext(false, None),
                der_key_usage_ext(0x80),
                der_san_ext(&[spiffe_b_uri.as_str()], None),
                der_eku_ext(&[CertEku::ServerAuth, CertEku::ClientAuth]),
            ],
        );
        let entropy = CounterEntropy::new(0x41);
        let cb_a = [0x61; 32];
        let cb_b = [0x62; 32];
        let (_ch_a, pop_a) = sign_spiffe_pop(&verifier, &entropy, &leaf_a, &clock, cb_a)?;
        let (_ch_b, pop_b) = sign_spiffe_pop(&verifier, &entropy, &leaf_b, &clock, cb_b)?;

        let auth_issuer_a = verifier.authenticate(
            WorkloadIdentityCredential::SpiffeX509Svid {
                leaf_cert_pem: &leaf_a,
                ca_chain_pem: std::slice::from_ref(&ca_pem),
                proof_of_possession: pop_a.as_proof(),
                observed_channel_binding: cb_a,
            },
            ta.clone(),
            issuer_a.clone(),
        )?;
        let auth_issuer_b = verifier.authenticate(
            WorkloadIdentityCredential::SpiffeX509Svid {
                leaf_cert_pem: &leaf_b,
                ca_chain_pem: std::slice::from_ref(&ca_pem),
                proof_of_possession: pop_b.as_proof(),
                observed_channel_binding: cb_b,
            },
            tb.clone(),
            issuer_b.clone(),
        )?;
        let trusted_a = verifier.authorize_bootstrap_issuer(auth_issuer_a, &consumer_a)?;
        let trusted_b = verifier.authorize_bootstrap_issuer(auth_issuer_b, &consumer_b)?;

        // Issue two SecretIDs for tenant_a and two for tenant_b, plus live leases for both.
        let tok_a_stale =
            verifier.issue_approle_secret_id(&trusted_a, &consumer_a, &entropy, 60)?;
        let tok_a_rereg =
            verifier.issue_approle_secret_id(&trusted_a, &consumer_a, &entropy, 60)?;
        let tok_a_lease =
            verifier.issue_approle_secret_id(&trusted_a, &consumer_a, &entropy, 60)?;
        let tok_b_live = verifier.issue_approle_secret_id(&trusted_b, &consumer_b, &entropy, 60)?;
        let tok_b_lease =
            verifier.issue_approle_secret_id(&trusted_b, &consumer_b, &entropy, 60)?;

        let ip_a = ObservedPeerIp::from_transport_peer(IpAddr::V4(Ipv4Addr::new(10, 60, 0, 5)))?;
        let ip_b = ObservedPeerIp::from_transport_peer(IpAddr::V4(Ipv4Addr::new(10, 61, 0, 5)))?;
        let lease_auth_a = verifier.authenticate(
            WorkloadIdentityCredential::AppRole {
                source_ip: ip_a,
                wrapped_secret_id: &tok_a_lease,
                expected_issuer: &issuer_a,
            },
            ta.clone(),
            consumer_a.clone(),
        )?;
        let lease_auth_b = verifier.authenticate(
            WorkloadIdentityCredential::AppRole {
                source_ip: ip_b,
                wrapped_secret_id: &tok_b_lease,
                expected_issuer: &issuer_b,
            },
            tb.clone(),
            consumer_b.clone(),
        )?;
        let lease_a = IssuedLease::issue(lease_auth_a, "lease-gen-a", 600)?;
        let mut lease_b = IssuedLease::issue(lease_auth_b, "lease-gen-b", 600)?;

        let gen_a_before = verifier.tenant_trust_policy_generation(&ta)?;
        let gen_b_before = verifier.tenant_trust_policy_generation(&tb)?;

        // Mutating tenant_a's AppRole identity advances ONLY tenant_a's generation.
        verifier.replace_approle_identity(
            policy_a.clone(),
            BTreeSet::new(),
            db_purposes(),
            default_test_prefixes(),
        )?;
        assert!(verifier.tenant_trust_policy_generation(&ta)? > gen_a_before);
        assert_eq!(verifier.tenant_trust_policy_generation(&tb)?, gen_b_before);

        // Pre-change SecretID for tenant_a fails closed BEFORE unwrapping, leaving its wrap entry
        // unconsumed in `wrap_store`.
        assert!(matches!(
            verifier.authenticate(
                WorkloadIdentityCredential::AppRole {
                    source_ip: ip_a,
                    wrapped_secret_id: &tok_a_stale,
                    expected_issuer: &issuer_a,
                },
                ta.clone(),
                consumer_a.clone(),
            ),
            Err(SecretsError::AuthPolicyViolation(_))
        ));
        assert!(
            tok_a_stale
                .unwrap_once(&wrap_store, &ta, &issuer_a, &consumer_a)
                .is_ok()
        );

        // tenant_a's lease is invalidated by tenant_a's generation advance.
        assert!(matches!(
            lease_a.check_current_trust_policy_generation(),
            Err(SecretsError::AuthPolicyViolation(_))
        ));

        // Removing tenant_a's consumer and re-registering identical bindings STILL rejects
        // pre-removal SecretID `tok_a_rereg` (and preserves its wrap token before unwrapping).
        verifier.remove_approle_identity(&ta, &consumer_a)?;
        verifier.register_approle_identity(
            policy_a,
            BTreeSet::new(),
            db_purposes(),
            default_test_prefixes(),
        )?;
        assert!(matches!(
            verifier.authenticate(
                WorkloadIdentityCredential::AppRole {
                    source_ip: ip_a,
                    wrapped_secret_id: &tok_a_rereg,
                    expected_issuer: &issuer_a,
                },
                ta.clone(),
                consumer_a.clone(),
            ),
            Err(SecretsError::AuthPolicyViolation(_))
        ));
        assert!(
            tok_a_rereg
                .unwrap_once(&wrap_store, &ta, &issuer_a, &consumer_a)
                .is_ok()
        );

        // Meanwhile tenant_b is completely unaffected by tenant_a's mutations: its outstanding
        // SecretID redeems cleanly and its live lease renews cleanly.
        clock.set(TEST_ISSUED_AT + 10);
        let reauth_b = verifier.authenticate(
            WorkloadIdentityCredential::AppRole {
                source_ip: ip_b,
                wrapped_secret_id: &tok_b_live,
                expected_issuer: &issuer_b,
            },
            tb.clone(),
            consumer_b,
        )?;
        lease_b.renew(reauth_b, 600)?;

        // Mutating the SHARED SPIFFE trust domain advances BOTH tenant_a and tenant_b generations
        // and invalidates tenant_b's live lease as well.
        let gen_a_mid = verifier.tenant_trust_policy_generation(&ta)?;
        let gen_b_mid = verifier.tenant_trust_policy_generation(&tb)?;
        verifier.replace_spiffe_trust_domain(
            "munio.example",
            SpiffeTrustDomainConfig::new(
                ca_fp,
                BTreeSet::from([PkiSignatureAlgorithm::Ed25519]),
                BTreeSet::from([String::from("/ns/ta"), String::from("/ns/tb")]),
                1_800,
            )?,
        )?;
        assert!(verifier.tenant_trust_policy_generation(&ta)? > gen_a_mid);
        assert!(verifier.tenant_trust_policy_generation(&tb)? > gen_b_mid);
        assert!(matches!(
            lease_b.check_current_trust_policy_generation(),
            Err(SecretsError::AuthPolicyViolation(_))
        ));
        Ok(())
    }

    #[test]
    fn shared_auth_capacity_enforces_per_tenant_and_per_principal_isolation() -> TestResult {
        let ta = tenant_a()?;
        let tb = tenant_b()?;
        let issuer_a = principal("svc-q-issuer-a")?;
        let consumer_a1 = principal("svc-q-consumer-a1")?;
        let consumer_a2 = principal("svc-q-consumer-a2")?;
        let consumer_a3 = principal("svc-q-consumer-a3")?;
        let issuer_b = principal("svc-q-issuer-b")?;
        let consumer_b1 = principal("svc-q-consumer-b1")?;

        let clock = FixedClock::new(TEST_ISSUED_AT);
        let entropy = CounterEntropy::new(0x52);

        // 1. Wrap store per-tenant and per-principal quota validation & isolation.
        assert!(
            InMemoryWrapStore::new(&clock)
                .with_max_entries_per_tenant(0)
                .is_err()
        );
        assert!(
            InMemoryWrapStore::new(&clock)
                .with_max_entries_per_principal(0)
                .is_err()
        );
        let wrap_store = InMemoryWrapStore::with_max_entries(&clock, 6)?
            .with_max_entries_per_tenant(2)?
            .with_max_entries_per_principal(1)?;
        assert_eq!(wrap_store.max_entries_per_tenant(), 2);
        assert_eq!(wrap_store.max_entries_per_principal(), 1);
        assert!(
            InMemoryWrapStore::with_max_entries(&clock, 4)?
                .with_max_entries_per_tenant(5)
                .is_err()
        );
        assert!(
            InMemoryWrapStore::with_max_entries(&clock, 4)?
                .with_max_entries_per_tenant(2)?
                .with_max_entries_per_principal(3)
                .is_err()
        );

        let (ca_pem, ca_fp) = test_issuing_ca()?;
        let spiffe_a1 = ParsedSpiffeId::parse("spiffe://munio.example/ns/ta/sa/a1")?;
        let spiffe_a2 = ParsedSpiffeId::parse("spiffe://munio.example/ns/ta/sa/a2")?;
        let spiffe_a3 = ParsedSpiffeId::parse("spiffe://munio.example/ns/ta/sa/a3")?;
        let spiffe_b1 = ParsedSpiffeId::parse("spiffe://munio.example/ns/tb/sa/b1")?;

        // Configure verifier with small per-tenant (2) and per-principal (1) quotas beneath
        // aggregate caps (6) for AppRole SecretIDs, SPIFFE PoP nonces, and OIDC JTIs.
        // First validate invalid quota setter bounds fail closed.
        assert!(
            CryptographicWorkloadVerifier::new(
                &HmacSignatureVerifier,
                &wrap_store,
                Arc::new(clock)
            )
            .with_max_approle_secret_ids(4)?
            .with_max_approle_secret_ids_per_tenant(0)
            .is_err()
        );
        assert!(
            CryptographicWorkloadVerifier::new(
                &HmacSignatureVerifier,
                &wrap_store,
                Arc::new(clock)
            )
            .with_max_approle_secret_ids(4)?
            .with_max_approle_secret_ids_per_tenant(5)
            .is_err()
        );
        assert!(
            CryptographicWorkloadVerifier::new(
                &HmacSignatureVerifier,
                &wrap_store,
                Arc::new(clock)
            )
            .with_max_approle_secret_ids(4)?
            .with_max_approle_secret_ids_per_tenant(2)?
            .with_max_approle_secret_ids_per_principal(0)
            .is_err()
        );
        assert!(
            CryptographicWorkloadVerifier::new(
                &HmacSignatureVerifier,
                &wrap_store,
                Arc::new(clock)
            )
            .with_max_approle_secret_ids(4)?
            .with_max_approle_secret_ids_per_tenant(2)?
            .with_max_approle_secret_ids_per_principal(3)
            .is_err()
        );
        assert!(
            CryptographicWorkloadVerifier::new(
                &HmacSignatureVerifier,
                &wrap_store,
                Arc::new(clock)
            )
            .with_max_pop_challenges(4)?
            .with_max_pop_challenges_per_tenant(0)
            .is_err()
        );
        assert!(
            CryptographicWorkloadVerifier::new(
                &HmacSignatureVerifier,
                &wrap_store,
                Arc::new(clock)
            )
            .with_max_pop_challenges(4)?
            .with_max_pop_challenges_per_tenant(5)
            .is_err()
        );
        assert!(
            CryptographicWorkloadVerifier::new(
                &HmacSignatureVerifier,
                &wrap_store,
                Arc::new(clock)
            )
            .with_max_pop_challenges(4)?
            .with_max_pop_challenges_per_tenant(2)?
            .with_max_pop_challenges_per_principal(0)
            .is_err()
        );
        assert!(
            CryptographicWorkloadVerifier::new(
                &HmacSignatureVerifier,
                &wrap_store,
                Arc::new(clock)
            )
            .with_max_pop_challenges(4)?
            .with_max_pop_challenges_per_tenant(2)?
            .with_max_pop_challenges_per_principal(3)
            .is_err()
        );
        assert!(
            CryptographicWorkloadVerifier::new(
                &HmacSignatureVerifier,
                &wrap_store,
                Arc::new(clock)
            )
            .with_max_oidc_jti_entries(4)?
            .with_max_oidc_jti_entries_per_tenant(0)
            .is_err()
        );
        assert!(
            CryptographicWorkloadVerifier::new(
                &HmacSignatureVerifier,
                &wrap_store,
                Arc::new(clock)
            )
            .with_max_oidc_jti_entries(4)?
            .with_max_oidc_jti_entries_per_tenant(5)
            .is_err()
        );
        assert!(
            CryptographicWorkloadVerifier::new(
                &HmacSignatureVerifier,
                &wrap_store,
                Arc::new(clock)
            )
            .with_max_oidc_jti_entries(4)?
            .with_max_oidc_jti_entries_per_tenant(2)?
            .with_max_oidc_jti_entries_per_principal(0)
            .is_err()
        );
        assert!(
            CryptographicWorkloadVerifier::new(
                &HmacSignatureVerifier,
                &wrap_store,
                Arc::new(clock)
            )
            .with_max_oidc_jti_entries(4)?
            .with_max_oidc_jti_entries_per_tenant(2)?
            .with_max_oidc_jti_entries_per_principal(3)
            .is_err()
        );

        // Direct wrap-store per-tenant, per-issuer, per-recipient, and expired verify_wrap_live checks.
        {
            use crate::auth::{AuthoritativeWrapStore, WrapRegistrationGrant};

            let store_clock = AtomicClock::new(TEST_ISSUED_AT);
            let direct_store = InMemoryWrapStore::with_max_entries(&store_clock, 6)?
                .with_max_entries_per_tenant(2)?
                .with_max_entries_per_principal(1)?;
            let issuer_a2 = principal("svc-q-issuer-a2")?;
            let issuer_a3 = principal("svc-q-issuer-a3")?;
            let consumer_a3 = principal("svc-q-consumer-a3")?;
            let secret = || SecretMaterial::new(b"wrap-quota-secret-material-32byt".to_vec());
            let tok_1 = [0x21u8; RESPONSE_WRAP_TOKEN_BYTES];
            let tok_2 = [0x22u8; RESPONSE_WRAP_TOKEN_BYTES];
            let tok_3 = [0x23u8; RESPONSE_WRAP_TOKEN_BYTES];
            let tok_4 = [0x24u8; RESPONSE_WRAP_TOKEN_BYTES];
            let tok_5 = [0x25u8; RESPONSE_WRAP_TOKEN_BYTES];
            let tok_b = [0x26u8; RESPONSE_WRAP_TOKEN_BYTES];
            let grant_a = WrapRegistrationGrant::grant_for_tenant(ta.clone());
            assert_eq!(grant_a.tenant_id(), &ta);
            AuthoritativeWrapStore::register_wrap(
                &direct_store,
                grant_a,
                &tok_1,
                &issuer_a,
                &consumer_a1,
                TEST_ISSUED_AT,
                TEST_ISSUED_AT + 60,
                secret()?,
            )?;
            // Per-issuer cap (1) blocks second wrap from same issuer to a different recipient.
            assert!(matches!(
                AuthoritativeWrapStore::register_wrap(
                    &direct_store,
                    WrapRegistrationGrant::grant_for_tenant(ta.clone()),
                    &tok_2,
                    &issuer_a,
                    &consumer_a2,
                    TEST_ISSUED_AT,
                    TEST_ISSUED_AT + 60,
                    secret()?,
                ),
                Err(SecretsError::AuthPolicyViolation(_))
            ));
            // Per-recipient cap (1) blocks second wrap from a DIFFERENT issuer to same recipient.
            assert!(matches!(
                AuthoritativeWrapStore::register_wrap(
                    &direct_store,
                    WrapRegistrationGrant::grant_for_tenant(ta.clone()),
                    &tok_3,
                    &issuer_a2,
                    &consumer_a1,
                    TEST_ISSUED_AT,
                    TEST_ISSUED_AT + 60,
                    secret()?,
                ),
                Err(SecretsError::AuthPolicyViolation(_))
            ));
            // Distinct issuer + distinct recipient in tenant_a fills per-tenant cap (2).
            AuthoritativeWrapStore::register_wrap(
                &direct_store,
                WrapRegistrationGrant::grant_for_tenant(ta.clone()),
                &tok_4,
                &issuer_a2,
                &consumer_a2,
                TEST_ISSUED_AT,
                TEST_ISSUED_AT + 60,
                secret()?,
            )?;
            // Third wrap in tenant_a (even with fresh issuer/recipient) hits per-tenant cap (2).
            assert!(matches!(
                AuthoritativeWrapStore::register_wrap(
                    &direct_store,
                    WrapRegistrationGrant::grant_for_tenant(ta.clone()),
                    &tok_5,
                    &issuer_a3,
                    &consumer_a3,
                    TEST_ISSUED_AT,
                    TEST_ISSUED_AT + 60,
                    secret()?,
                ),
                Err(SecretsError::AuthPolicyViolation(_))
            ));
            // Tenant_b still wraps cleanly on the shared store.
            AuthoritativeWrapStore::register_wrap(
                &direct_store,
                WrapRegistrationGrant::grant_for_tenant(tb.clone()),
                &tok_b,
                &issuer_b,
                &consumer_b1,
                TEST_ISSUED_AT,
                TEST_ISSUED_AT + 60,
                secret()?,
            )?;
            // Expired verify_wrap_live fails closed with LeaseExpired and evicts the entry.
            store_clock.set(TEST_ISSUED_AT + 61);
            assert!(matches!(
                AuthoritativeWrapStore::verify_wrap_live(
                    &direct_store,
                    &tok_1,
                    &ta,
                    &issuer_a,
                    &consumer_a1,
                ),
                Err(SecretsError::LeaseExpired)
            ));
        }

        let mut verifier = CryptographicWorkloadVerifier::new(
            &HmacSignatureVerifier,
            &wrap_store,
            Arc::new(clock),
        )
        .with_max_approle_secret_ids(6)?
        .with_max_approle_secret_ids_per_tenant(2)?
        .with_max_approle_secret_ids_per_principal(1)?
        .with_max_pop_challenges(6)?
        .with_max_pop_challenges_per_channel(6)?
        .with_max_pop_challenges_per_tenant(2)?
        .with_max_pop_challenges_per_principal(1)?
        .with_max_oidc_jti_entries(6)?
        .with_max_oidc_jti_entries_per_tenant(2)?
        .with_max_oidc_jti_entries_per_principal(1)?;

        verifier.register_spiffe_trust_domain(
            "munio.example",
            SpiffeTrustDomainConfig::new(
                ca_fp,
                BTreeSet::from([PkiSignatureAlgorithm::Ed25519]),
                BTreeSet::from([String::from("/ns/ta"), String::from("/ns/tb")]),
                3_600,
            )?,
        )?;
        verifier.register_spiffe_identity(
            spiffe_a1.clone(),
            ta.clone(),
            issuer_a.clone(),
            default_test_purposes(),
            default_test_prefixes(),
        )?;
        verifier.register_spiffe_identity(
            spiffe_a2.clone(),
            ta.clone(),
            consumer_a2.clone(),
            default_test_purposes(),
            default_test_prefixes(),
        )?;
        verifier.register_spiffe_identity(
            spiffe_a3.clone(),
            ta.clone(),
            consumer_a3.clone(),
            default_test_purposes(),
            default_test_prefixes(),
        )?;
        verifier.register_spiffe_identity(
            spiffe_b1.clone(),
            tb.clone(),
            issuer_b.clone(),
            default_test_purposes(),
            default_test_prefixes(),
        )?;

        let db_purposes = || BTreeSet::from([SecretPurpose::DatabaseCredential]);
        // Register shared OIDC issuer covering BOTH tenant_a (2 principals) and tenant_b (1 principal).
        let oidc_cfg = OidcIssuerTrustConfig::new(
            BTreeSet::from([String::from(TEST_OIDC_AUDIENCE)]),
            BTreeMap::from([(
                String::from(TEST_OIDC_KID),
                OidcVerificationKey {
                    algorithm: PkiSignatureAlgorithm::Ed25519,
                    public_key_bytes: TEST_OIDC_PK.to_vec(),
                },
            )]),
            BTreeMap::from([
                (
                    String::from("sub-a1"),
                    WorkloadIdentityBinding::new(
                        ta.clone(),
                        consumer_a1.clone(),
                        BTreeSet::new(),
                        db_purposes(),
                        default_test_prefixes(),
                    )?,
                ),
                (
                    String::from("sub-a2"),
                    WorkloadIdentityBinding::new(
                        ta.clone(),
                        consumer_a2.clone(),
                        BTreeSet::new(),
                        db_purposes(),
                        default_test_prefixes(),
                    )?,
                ),
                (
                    String::from("sub-a3"),
                    WorkloadIdentityBinding::new(
                        ta.clone(),
                        consumer_a3.clone(),
                        BTreeSet::new(),
                        db_purposes(),
                        default_test_prefixes(),
                    )?,
                ),
                (
                    String::from("sub-b1"),
                    WorkloadIdentityBinding::new(
                        tb.clone(),
                        consumer_b1.clone(),
                        BTreeSet::new(),
                        db_purposes(),
                        default_test_prefixes(),
                    )?,
                ),
            ]),
            MAX_WORKLOAD_TOKEN_TTL_SECS,
        )?;
        verifier.register_oidc_issuer(TEST_OIDC_ISSUER, oidc_cfg)?;

        // 2. Shared OIDC issuer quota isolation:
        //    sub-a1 hits per-principal quota (1); sub-a2 succeeds and brings tenant_a to per-tenant
        //    quota (2); sub-b1 on the SAME OIDC issuer still succeeds!
        let jwt_a1_1 = build_signed_oidc_jwt(
            TEST_OIDC_ISSUER,
            "sub-a1",
            TEST_OIDC_AUDIENCE,
            TEST_ISSUED_AT,
            None,
            TEST_ISSUED_AT + 300,
        );
        let jwt_a1_2 = build_signed_oidc_jwt(
            TEST_OIDC_ISSUER,
            "sub-a1",
            TEST_OIDC_AUDIENCE,
            TEST_ISSUED_AT,
            None,
            TEST_ISSUED_AT + 300,
        );
        let jwt_a2_1 = build_signed_oidc_jwt(
            TEST_OIDC_ISSUER,
            "sub-a2",
            TEST_OIDC_AUDIENCE,
            TEST_ISSUED_AT,
            None,
            TEST_ISSUED_AT + 300,
        );
        let jwt_a3_1 = build_signed_oidc_jwt(
            TEST_OIDC_ISSUER,
            "sub-a3",
            TEST_OIDC_AUDIENCE,
            TEST_ISSUED_AT,
            None,
            TEST_ISSUED_AT + 300,
        );
        let jwt_b1_1 = build_signed_oidc_jwt(
            TEST_OIDC_ISSUER,
            "sub-b1",
            TEST_OIDC_AUDIENCE,
            TEST_ISSUED_AT,
            None,
            TEST_ISSUED_AT + 300,
        );
        assert!(
            verifier
                .authenticate(
                    WorkloadIdentityCredential::OidcJwt {
                        compact_jws: &jwt_a1_1,
                        expected_audience: TEST_OIDC_AUDIENCE,
                    },
                    ta.clone(),
                    consumer_a1.clone(),
                )
                .is_ok()
        );
        // Second auth for same principal hits per-principal OIDC quota (1).
        assert!(matches!(
            verifier.authenticate(
                WorkloadIdentityCredential::OidcJwt {
                    compact_jws: &jwt_a1_2,
                    expected_audience: TEST_OIDC_AUDIENCE,
                },
                ta.clone(),
                consumer_a1.clone(),
            ),
            Err(SecretsError::AuthPolicyViolation(_))
        ));
        // Different principal in tenant_a still succeeds (per-tenant quota = 2).
        assert!(
            verifier
                .authenticate(
                    WorkloadIdentityCredential::OidcJwt {
                        compact_jws: &jwt_a2_1,
                        expected_audience: TEST_OIDC_AUDIENCE,
                    },
                    ta.clone(),
                    consumer_a2.clone(),
                )
                .is_ok()
        );
        // Third distinct principal in tenant_a hits per-tenant OIDC quota (2).
        assert!(matches!(
            verifier.authenticate(
                WorkloadIdentityCredential::OidcJwt {
                    compact_jws: &jwt_a3_1,
                    expected_audience: TEST_OIDC_AUDIENCE,
                },
                ta.clone(),
                consumer_a3.clone(),
            ),
            Err(SecretsError::AuthPolicyViolation(_))
        ));
        // tenant_b on the EXACT SAME OIDC issuer still authenticates cleanly!
        assert!(
            verifier
                .authenticate(
                    WorkloadIdentityCredential::OidcJwt {
                        compact_jws: &jwt_b1_1,
                        expected_audience: TEST_OIDC_AUDIENCE,
                    },
                    tb.clone(),
                    consumer_b1.clone(),
                )
                .is_ok()
        );

        // 3. SPIFFE PoP identity-based quota isolation across distinct channels:
        let spiffe_a1_uri = spiffe_a1.to_string();
        let spiffe_a2_uri = spiffe_a2.to_string();
        let spiffe_a3_uri = spiffe_a3.to_string();
        let spiffe_b1_uri = spiffe_b1.to_string();
        let leaf_a1 = build_x509_v3_cert_pem(
            &[0x41],
            0x17,
            b"261201000000Z",
            0x17,
            b"261201010000Z",
            &[0xC1; 32],
            &[
                der_basic_constraints_ext(false, None),
                der_key_usage_ext(0x80),
                der_san_ext(&[spiffe_a1_uri.as_str()], None),
                der_eku_ext(&[CertEku::ServerAuth, CertEku::ClientAuth]),
            ],
        );
        let leaf_a2 = build_x509_v3_cert_pem(
            &[0x42],
            0x17,
            b"261201000000Z",
            0x17,
            b"261201010000Z",
            &[0xC2; 32],
            &[
                der_basic_constraints_ext(false, None),
                der_key_usage_ext(0x80),
                der_san_ext(&[spiffe_a2_uri.as_str()], None),
                der_eku_ext(&[CertEku::ServerAuth, CertEku::ClientAuth]),
            ],
        );
        let leaf_a3 = build_x509_v3_cert_pem(
            &[0x44],
            0x17,
            b"261201000000Z",
            0x17,
            b"261201010000Z",
            &[0xC4; 32],
            &[
                der_basic_constraints_ext(false, None),
                der_key_usage_ext(0x80),
                der_san_ext(&[spiffe_a3_uri.as_str()], None),
                der_eku_ext(&[CertEku::ServerAuth, CertEku::ClientAuth]),
            ],
        );
        let leaf_b1 = build_x509_v3_cert_pem(
            &[0x43],
            0x17,
            b"261201000000Z",
            0x17,
            b"261201010000Z",
            &[0xC3; 32],
            &[
                der_basic_constraints_ext(false, None),
                der_key_usage_ext(0x80),
                der_san_ext(&[spiffe_b1_uri.as_str()], None),
                der_eku_ext(&[CertEku::ServerAuth, CertEku::ClientAuth]),
            ],
        );
        // Empty CA chain and unissued PoP challenge fail closed before replay tracking.
        let unissued_pop = SpiffeProofOfPossession {
            challenge_nonce: [0xEE; 32],
            challenge_mac: [0xDD; 32],
            channel_binding: [0x10; 32],
            issued_at_secs: TEST_ISSUED_AT,
            expires_at_secs: TEST_ISSUED_AT + 60,
            signature: &[0xAA; 32],
        };
        assert!(matches!(
            verifier.authenticate(
                WorkloadIdentityCredential::SpiffeX509Svid {
                    leaf_cert_pem: &leaf_a1,
                    ca_chain_pem: &[],
                    proof_of_possession: unissued_pop,
                    observed_channel_binding: [0x10; 32],
                },
                ta.clone(),
                issuer_a.clone(),
            ),
            Err(SecretsError::AuthPolicyViolation(_))
        ));
        assert!(matches!(
            verifier.authenticate(
                WorkloadIdentityCredential::SpiffeX509Svid {
                    leaf_cert_pem: &leaf_a1,
                    ca_chain_pem: std::slice::from_ref(&ca_pem),
                    proof_of_possession: unissued_pop,
                    observed_channel_binding: [0x10; 32],
                },
                ta.clone(),
                issuer_a.clone(),
            ),
            Err(SecretsError::AuthPolicyViolation(_))
        ));
        let (_c1, pop_a1_1) = sign_spiffe_pop(&verifier, &entropy, &leaf_a1, &clock, [0x11; 32])?;
        let (_c2, pop_a1_2) = sign_spiffe_pop(&verifier, &entropy, &leaf_a1, &clock, [0x12; 32])?;
        let (_c3, pop_a2_1) = sign_spiffe_pop(&verifier, &entropy, &leaf_a2, &clock, [0x13; 32])?;
        let (_c3b, pop_a3_1) = sign_spiffe_pop(&verifier, &entropy, &leaf_a3, &clock, [0x15; 32])?;
        let (_c4, pop_b1_1) = sign_spiffe_pop(&verifier, &entropy, &leaf_b1, &clock, [0x14; 32])?;

        let auth_issuer_a = verifier.authenticate(
            WorkloadIdentityCredential::SpiffeX509Svid {
                leaf_cert_pem: &leaf_a1,
                ca_chain_pem: std::slice::from_ref(&ca_pem),
                proof_of_possession: pop_a1_1.as_proof(),
                observed_channel_binding: [0x11; 32],
            },
            ta.clone(),
            issuer_a.clone(),
        )?;
        // Second SPIFFE PoP for issuer_a on a BRAND NEW channel still hits per-principal PoP cap (1).
        assert!(matches!(
            verifier.authenticate(
                WorkloadIdentityCredential::SpiffeX509Svid {
                    leaf_cert_pem: &leaf_a1,
                    ca_chain_pem: std::slice::from_ref(&ca_pem),
                    proof_of_possession: pop_a1_2.as_proof(),
                    observed_channel_binding: [0x12; 32],
                },
                ta.clone(),
                issuer_a.clone(),
            ),
            Err(SecretsError::AuthPolicyViolation(_))
        ));
        // Second principal in tenant_a succeeds (per-tenant PoP cap = 2).
        let auth_a2 = verifier.authenticate(
            WorkloadIdentityCredential::SpiffeX509Svid {
                leaf_cert_pem: &leaf_a2,
                ca_chain_pem: std::slice::from_ref(&ca_pem),
                proof_of_possession: pop_a2_1.as_proof(),
                observed_channel_binding: [0x13; 32],
            },
            ta.clone(),
            consumer_a2.clone(),
        )?;
        // Third distinct principal in tenant_a hits per-tenant PoP cap (2).
        assert!(matches!(
            verifier.authenticate(
                WorkloadIdentityCredential::SpiffeX509Svid {
                    leaf_cert_pem: &leaf_a3,
                    ca_chain_pem: std::slice::from_ref(&ca_pem),
                    proof_of_possession: pop_a3_1.as_proof(),
                    observed_channel_binding: [0x15; 32],
                },
                ta.clone(),
                consumer_a3.clone(),
            ),
            Err(SecretsError::AuthPolicyViolation(_))
        ));
        // tenant_b still authenticates via SPIFFE PoP cleanly!
        let auth_issuer_b = verifier.authenticate(
            WorkloadIdentityCredential::SpiffeX509Svid {
                leaf_cert_pem: &leaf_b1,
                ca_chain_pem: std::slice::from_ref(&ca_pem),
                proof_of_possession: pop_b1_1.as_proof(),
                observed_channel_binding: [0x14; 32],
            },
            tb.clone(),
            issuer_b.clone(),
        )?;

        // 4. AppRole SecretID + InMemoryWrapStore quota isolation across tenants:
        verifier.register_approle_identity(
            AppRoleBootstrap::new(
                ta.clone(),
                issuer_a.clone(),
                consumer_a1.clone(),
                120,
                MAX_SECRET_ID_USES,
                600,
                BTreeSet::from(["10.70.0.0/16".to_owned()]),
            )?,
            BTreeSet::new(),
            db_purposes(),
            default_test_prefixes(),
        )?;
        verifier.register_approle_identity(
            AppRoleBootstrap::new(
                tb.clone(),
                issuer_b.clone(),
                consumer_b1.clone(),
                120,
                MAX_SECRET_ID_USES,
                600,
                BTreeSet::from(["10.71.0.0/16".to_owned()]),
            )?,
            BTreeSet::new(),
            db_purposes(),
            default_test_prefixes(),
        )?;
        let trusted_a = verifier.authorize_bootstrap_issuer(auth_issuer_a, &consumer_a1)?;
        let trusted_b = verifier.authorize_bootstrap_issuer(auth_issuer_b, &consumer_b1)?;

        let _tok_a1 = verifier.issue_approle_secret_id(&trusted_a, &consumer_a1, &entropy, 60)?;
        // Second issuance for tenant_a/consumer_a1 hits per-principal quota (1).
        assert!(matches!(
            verifier.issue_approle_secret_id(&trusted_a, &consumer_a1, &entropy, 60),
            Err(SecretsError::AuthPolicyViolation(_))
        ));
        // tenant_b still issues AND redeems AppRole SecretID cleanly on the shared store & verifier!
        let tok_b1 = verifier.issue_approle_secret_id(&trusted_b, &consumer_b1, &entropy, 60)?;
        // Mismatched expected_issuer fails closed without consuming the wrapped SecretID.
        assert!(matches!(
            verifier.authenticate(
                WorkloadIdentityCredential::AppRole {
                    source_ip: ObservedPeerIp::from_transport_peer(IpAddr::V4(Ipv4Addr::new(
                        10, 71, 0, 9,
                    )))?,
                    wrapped_secret_id: &tok_b1,
                    expected_issuer: &issuer_a,
                },
                tb.clone(),
                consumer_b1.clone(),
            ),
            Err(SecretsError::AuthPolicyViolation(_))
        ));
        let auth_b1 = verifier.authenticate(
            WorkloadIdentityCredential::AppRole {
                source_ip: ObservedPeerIp::from_transport_peer(IpAddr::V4(Ipv4Addr::new(
                    10, 71, 0, 9,
                )))?,
                wrapped_secret_id: &tok_b1,
                expected_issuer: &issuer_b,
            },
            tb.clone(),
            consumer_b1.clone(),
        )?;
        // Authenticated caller lacking TransportPki purpose fails closed on PKI issuance authorization.
        let lease_b1 = IssuedLease::issue(auth_b1, "lease-b1", 300)?;
        let caller_b1 =
            WorkloadCallerContext::from_lease(lease_b1, db_purposes(), default_test_prefixes())?;
        assert!(matches!(
            caller_b1.enforce_svid_issuance(&tb, &spiffe_b1, &clock),
            Err(SecretsError::PathNotAuthorized(_))
        ));

        // 5. AppRole SecretID per-tenant cap isolation across distinct issuers in the same tenant:
        let per_tenant_store = InMemoryWrapStore::with_max_entries(&clock, 4)?
            .with_max_entries_per_tenant(2)?
            .with_max_entries_per_principal(2)?;
        let mut per_tenant_verifier = CryptographicWorkloadVerifier::new(
            &HmacSignatureVerifier,
            &per_tenant_store,
            Arc::new(clock),
        )
        .with_max_approle_secret_ids(4)?
        .with_max_approle_secret_ids_per_tenant(1)?
        .with_max_approle_secret_ids_per_principal(1)?;
        per_tenant_verifier.register_spiffe_trust_domain(
            "munio.example",
            SpiffeTrustDomainConfig::new(
                ca_fp,
                BTreeSet::from([PkiSignatureAlgorithm::Ed25519]),
                BTreeSet::from([String::from("/ns/ta")]),
                3_600,
            )?,
        )?;
        per_tenant_verifier.register_spiffe_identity(
            spiffe_a1,
            ta.clone(),
            issuer_a.clone(),
            default_test_purposes(),
            default_test_prefixes(),
        )?;
        per_tenant_verifier.register_spiffe_identity(
            spiffe_a2,
            ta.clone(),
            consumer_a2.clone(),
            default_test_purposes(),
            default_test_prefixes(),
        )?;
        per_tenant_verifier.register_approle_identity(
            AppRoleBootstrap::new(
                ta.clone(),
                issuer_a.clone(),
                consumer_a1.clone(),
                120,
                MAX_SECRET_ID_USES,
                600,
                BTreeSet::from(["10.70.0.0/16".to_owned()]),
            )?,
            BTreeSet::new(),
            db_purposes(),
            default_test_prefixes(),
        )?;
        per_tenant_verifier.register_approle_identity(
            AppRoleBootstrap::new(
                ta.clone(),
                consumer_a2.clone(),
                consumer_a3.clone(),
                120,
                MAX_SECRET_ID_USES,
                600,
                BTreeSet::from(["10.70.0.0/16".to_owned()]),
            )?,
            BTreeSet::new(),
            db_purposes(),
            default_test_prefixes(),
        )?;
        let (_pt1, pt_pop_a1) =
            sign_spiffe_pop(&per_tenant_verifier, &entropy, &leaf_a1, &clock, [0x21; 32])?;
        let (_pt2, pt_pop_a2) =
            sign_spiffe_pop(&per_tenant_verifier, &entropy, &leaf_a2, &clock, [0x22; 32])?;
        let pt_auth_a1 = per_tenant_verifier.authenticate(
            WorkloadIdentityCredential::SpiffeX509Svid {
                leaf_cert_pem: &leaf_a1,
                ca_chain_pem: std::slice::from_ref(&ca_pem),
                proof_of_possession: pt_pop_a1.as_proof(),
                observed_channel_binding: [0x21; 32],
            },
            ta.clone(),
            issuer_a,
        )?;
        let pt_auth_a2 = per_tenant_verifier.authenticate(
            WorkloadIdentityCredential::SpiffeX509Svid {
                leaf_cert_pem: &leaf_a2,
                ca_chain_pem: std::slice::from_ref(&ca_pem),
                proof_of_possession: pt_pop_a2.as_proof(),
                observed_channel_binding: [0x22; 32],
            },
            ta,
            consumer_a2,
        )?;
        let pt_trusted_a1 =
            per_tenant_verifier.authorize_bootstrap_issuer(pt_auth_a1, &consumer_a1)?;
        let pt_trusted_a2 =
            per_tenant_verifier.authorize_bootstrap_issuer(pt_auth_a2, &consumer_a3)?;
        let _pt_tok_1 = per_tenant_verifier.issue_approle_secret_id(
            &pt_trusted_a1,
            &consumer_a1,
            &entropy,
            60,
        )?;
        // Distinct issuer/consumer in tenant_a hits AppRole per-tenant cap (1).
        assert!(matches!(
            per_tenant_verifier
                .issue_approle_secret_id(&pt_trusted_a2, &consumer_a3, &entropy, 60,),
            Err(SecretsError::AuthPolicyViolation(_))
        ));
        let _ = auth_a2;
        Ok(())
    }

    #[test]
    fn kv_v2_missing_lifecycle_metadata_fails_closed_and_secret_json_keys_deduped() -> TestResult {
        let ta = tenant_a()?;
        let (_ca_pem, ca_fp) = test_issuing_ca()?;
        let clock = FixedClock::new(TEST_ISSUED_AT);
        let secret_ref = SecretRef::new(
            SecretProviderKind::OpenBao,
            ta.clone(),
            SecretPurpose::DatabaseCredential,
            "db/meta-check",
            Some(1),
        )?;
        let vault_ref = SecretRef::new(
            SecretProviderKind::VaultCompat,
            ta.clone(),
            SecretPurpose::DatabaseCredential,
            "db/meta-check",
            Some(1),
        )?;
        let mount_path =
            format!("/v1/secret/data/tenants/{ta}/database-credential/db/meta-check?version=1");
        let b64_secret = encode_base64(b"super-secret-b64-bytes");
        let caller = caller_for(
            ta.clone(),
            &[SecretPurpose::DatabaseCredential],
            &["db"],
            &[],
            TEST_ISSUED_AT,
            600,
        )?;
        let pinned_endpoint = test_pinned_endpoint()?;
        let vault_qual = || -> Result<VaultCompatQualification, SecretsError> {
            Ok(VaultCompatQualification {
                expected_vendor_version: String::from("1.17.2"),
                expected_cluster_id: String::from("vault-ext-1"),
                expected_cluster_name: String::from("vault-prod"),
                expected_endpoint: pinned_endpoint.clone(),
                mounts: OpenBaoMountConfig::standard(
                    2,
                    PinnedCaTrustAnchor::IssuingCaCertSha256(ca_fp),
                )?,
                secret_api_qualified: true,
                pki_api_qualified: false,
            })
        };

        // All 6 malformed cases: omitting `destroyed`, omitting `deletion_time`, or omitting both,
        // across BOTH `"value"` and `"value_b64"` payload encodings.
        let malformed_payloads = [
            // Missing `destroyed`
            r#"{"data":{"data":{"value":"raw-secret"},"metadata":{"version":1,"deletion_time":""}}}"#.to_owned(),
            format!(
                r#"{{"data":{{"data":{{"value_b64":"{b64_secret}"}},"metadata":{{"version":1,"deletion_time":""}}}}}}"#
            ),
            // Missing `deletion_time`
            r#"{"data":{"data":{"value":"raw-secret"},"metadata":{"version":1,"destroyed":false}}}"#.to_owned(),
            format!(
                r#"{{"data":{{"data":{{"value_b64":"{b64_secret}"}},"metadata":{{"version":1,"destroyed":false}}}}}}"#
            ),
            // Missing both `destroyed` and `deletion_time`
            r#"{"data":{"data":{"value":"raw-secret"},"metadata":{"version":1}}}"#.to_owned(),
            format!(
                r#"{{"data":{{"data":{{"value_b64":"{b64_secret}"}},"metadata":{{"version":1}}}}}}"#
            ),
        ];

        for body in &malformed_payloads {
            assert!(matches!(
                extract_kv_v2_secret_from_bytes(body.as_bytes(), Some(1), TEST_ISSUED_AT),
                Err(SecretsError::TransportFailure(_))
            ));

            // OpenBaoProvider rejects fail-closed.
            let mut bao_transport = StubTransport::healthy_openbao();
            bao_transport
                .secret_payload_responses
                .insert(mount_path.clone(), Ok(body.as_bytes().to_vec()));
            let bao_provider =
                OpenBaoProvider::new(bao_transport, standard_openbao_qualification(2)?)?;
            assert!(matches!(
                bao_provider.resolve_secret(&caller, &secret_ref, &clock),
                Err(SecretsError::TransportFailure(_))
            ));

            // VaultCompatProvider also rejects fail-closed.
            let mut vault_transport = StubTransport::healthy_openbao();
            vault_transport.set_native_health(
                true,
                false,
                false,
                "1.17.2",
                "vault-ext-1",
                "vault-prod",
            );
            vault_transport
                .secret_payload_responses
                .insert(mount_path.clone(), Ok(body.as_bytes().to_vec()));
            let vault_provider = VaultCompatProvider::new(vault_transport, vault_qual()?)?;
            assert!(matches!(
                vault_provider.resolve_secret(&caller, &vault_ref, &clock),
                Err(SecretsError::TransportFailure(_))
            ));
        }

        // Valid explicit `destroyed: false` and `deletion_time: ""` succeed for both encodings
        // and both online adapters (including escaped JSON keys scanned without heap String copy).
        let valid_cases: [(&str, &[u8]); 2] = [
            (
                r#"{"data":{"data":{"value":"raw-secret"},"metadata":{"version":1,"\u0064estroyed":false,"deletion_time":""}}}"#,
                b"raw-secret",
            ),
            (
                &format!(
                    r#"{{"data":{{"data":{{"value_b64":"{b64_secret}"}},"metadata":{{"version":1,"destroyed":false,"deletion_time":""}}}}}}"#
                ),
                b"super-secret-b64-bytes",
            ),
        ];
        for (body, expected) in valid_cases {
            let mut bao_transport = StubTransport::healthy_openbao();
            bao_transport
                .secret_payload_responses
                .insert(mount_path.clone(), Ok(body.as_bytes().to_vec()));
            let bao_provider =
                OpenBaoProvider::new(bao_transport, standard_openbao_qualification(2)?)?;
            let got_bao = bao_provider.resolve_secret(&caller, &secret_ref, &clock)?;
            assert_eq!(got_bao.expose_bytes(), expected);

            let mut vault_transport = StubTransport::healthy_openbao();
            vault_transport.set_native_health(
                true,
                false,
                false,
                "1.17.2",
                "vault-ext-1",
                "vault-prod",
            );
            vault_transport
                .secret_payload_responses
                .insert(mount_path.clone(), Ok(body.as_bytes().to_vec()));
            let vault_provider = VaultCompatProvider::new(vault_transport, vault_qual()?)?;
            let got_vault = vault_provider.resolve_secret(&caller, &vault_ref, &clock)?;
            assert_eq!(got_vault.expose_bytes(), expected);
        }

        // Duplicate escaped vs unescaped keys in inner data AND in skipped nested objects fail closed.
        let dup_inner = br#"{"data":{"data":{"value":"a","\u0076alue":"b"},"metadata":{"version":1,"destroyed":false,"deletion_time":""}}}"#;
        assert!(matches!(
            extract_kv_v2_secret_from_bytes(dup_inner, Some(1), TEST_ISSUED_AT),
            Err(SecretsError::TransportFailure(_))
        ));
        let dup_skipped = br#"{"extra":{"k":1,"\u006b":2},"data":{"data":{"value":"a"},"metadata":{"version":1,"destroyed":false,"deletion_time":""}}}"#;
        assert!(matches!(
            extract_kv_v2_secret_from_bytes(dup_skipped, Some(1), TEST_ISSUED_AT),
            Err(SecretsError::TransportFailure(_))
        ));
        Ok(())
    }

    #[test]
    fn x509_name_der_csr_attributes_and_pki_subject_policy_enforcement() -> TestResult {
        let ta = tenant_a()?;
        let (ca_pem, ca_fp) = test_issuing_ca()?;
        let leaf_pk = [0x91u8; 32];
        let leaf_spki = der_spki(&leaf_pk);
        let leaf_spki_fp = try_sha256(&leaf_spki)?;
        let spiffe_uri = "spiffe://munio.example/ns/core/sa/subj-check";
        let csr_exts = vec![
            der_key_usage_ext(0x80),
            der_san_ext(&[spiffe_uri], None),
            der_eku_ext(&[CertEku::ServerAuth, CertEku::ClientAuth]),
        ];

        let build_csr_with_subject_and_attrs =
            |subject_der: Vec<u8>, extra_attrs: Vec<Vec<u8>>| -> Vec<u8> {
                let mut attrs = Vec::new();
                let ext_req = der_seq(&[
                    der_oid(OID_EXTENSION_REQUEST),
                    der_set(&[der_seq(&csr_exts)]),
                ]);
                attrs.push(ext_req);
                attrs.extend(extra_attrs);
                attrs.sort();
                let mut attr_bytes = Vec::new();
                for attr in attrs {
                    attr_bytes.extend_from_slice(&attr);
                }
                let cri = der_seq(&[
                    der_int(&[0x00]),
                    subject_der,
                    leaf_spki.clone(),
                    der_tlv(0xA0, &attr_bytes),
                ]);
                let sig = HmacSignatureVerifier::sign(
                    PkiSignatureAlgorithm::Ed25519.as_str(),
                    &leaf_pk,
                    &cri,
                    PkiSignatureAlgorithm::Ed25519.x509_signature_context(),
                );
                der_seq(&[cri, der_alg_ed25519(), der_bit_string(0, &sig)])
            };

        let build_leaf_with_subject = |subject_der: Vec<u8>| -> String {
            let version = der_tlv(0xA0, &der_int(&[0x02]));
            let serial = der_int(&[0x55]);
            let sig_alg = der_alg_ed25519();
            let issuer_dn = der_dn(TEST_ISSUER_CN);
            let validity = der_seq(&[
                der_tlv(0x17, b"261201000000Z"),
                der_tlv(0x17, b"261201003000Z"),
            ]);
            let exts = der_tlv(
                0xA3,
                &der_seq(&[
                    der_basic_constraints_ext(false, None),
                    der_key_usage_ext(0x80),
                    der_san_ext(&[spiffe_uri], None),
                    der_eku_ext(&[CertEku::ServerAuth, CertEku::ClientAuth]),
                ]),
            );
            let tbs = der_seq(&[
                version,
                serial,
                sig_alg.clone(),
                issuer_dn,
                validity,
                subject_der,
                leaf_spki.clone(),
                exts,
            ]);
            let sig = HmacSignatureVerifier::sign(
                PkiSignatureAlgorithm::Ed25519.as_str(),
                &TEST_CA_PK,
                &tbs,
                PkiSignatureAlgorithm::Ed25519.x509_signature_context(),
            );
            let cert = der_seq(&[tbs, sig_alg, der_bit_string(0, &sig)]);
            encode_pem("CERTIFICATE", &cert)
        };

        // 1. Malformed DER X.509 Name structures MUST fail parsing:
        //    (a) Empty RDN SET `{}` inside Name SEQUENCE.
        let bad_empty_rdn = der_seq(&[der_set(&[])]);
        assert!(
            parse_pkcs10_csr(&build_csr_with_subject_and_attrs(bad_empty_rdn, vec![])).is_err()
        );
        //    (b) Malformed AttributeTypeAndValue with trailing 3rd element.
        let bad_atv_extra = der_seq(&[der_set(&[der_seq(&[
            der_oid(&[0x55, 0x04, 0x03]),
            der_tlv(0x0C, b"cn"),
            der_tlv(0x0C, b"extra"),
        ])])]);
        assert!(
            parse_pkcs10_csr(&build_csr_with_subject_and_attrs(bad_atv_extra, vec![])).is_err()
        );
        //    (c) Duplicate OID inside a single RDN SET.
        let atv_cn_a = der_seq(&[der_oid(&[0x55, 0x04, 0x03]), der_tlv(0x0C, b"a")]);
        let atv_cn_b = der_seq(&[der_oid(&[0x55, 0x04, 0x03]), der_tlv(0x0C, b"b")]);
        let bad_dup_oid_rdn = der_seq(&[der_set(&[atv_cn_a.clone(), atv_cn_b])]);
        assert!(
            parse_pkcs10_csr(&build_csr_with_subject_and_attrs(bad_dup_oid_rdn, vec![])).is_err()
        );
        //    (d) Unsorted DER SET ordering inside a multi-valued RDN (OID 2.5.4.10 > 2.5.4.3).
        let atv_o = der_seq(&[der_oid(&[0x55, 0x04, 0x0A]), der_tlv(0x0C, b"org")]);
        let bad_unsorted_rdn = der_seq(&[der_set(&[atv_o.clone(), atv_cn_a.clone()])]);
        assert!(
            parse_pkcs10_csr(&build_csr_with_subject_and_attrs(bad_unsorted_rdn, vec![])).is_err()
        );
        //    Canonical sorted order (`atv_cn_a` < `atv_o`) parses cleanly!
        let valid_multi_rdn = der_seq(&[der_set(&[atv_cn_a, atv_o])]);
        assert!(
            parse_pkcs10_csr(&build_csr_with_subject_and_attrs(valid_multi_rdn, vec![])).is_ok()
        );

        // 2. Malformed PKCS#10 CSR Attributes MUST fail parsing:
        let custom_oid = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x07];
        //    (a) Empty value SET on non-extensionRequest attribute.
        let attr_empty_set = der_seq(&[der_oid(custom_oid), der_set(&[])]);
        assert!(
            parse_pkcs10_csr(&build_csr_with_subject_and_attrs(
                der_seq(&[]),
                vec![attr_empty_set]
            ))
            .is_err()
        );
        //    (b) Duplicate attribute OID in CSR attributes.
        let attr_v1 = der_seq(&[der_oid(custom_oid), der_set(&[der_tlv(0x0C, b"a")])]);
        let attr_v2 = der_seq(&[der_oid(custom_oid), der_set(&[der_tlv(0x0C, b"b")])]);
        assert!(
            parse_pkcs10_csr(&build_csr_with_subject_and_attrs(
                der_seq(&[]),
                vec![attr_v1.clone(), attr_v2]
            ))
            .is_err()
        );
        //    (c) Unsorted value SET in non-extensionRequest attribute.
        let attr_unsorted_vals = der_seq(&[
            der_oid(custom_oid),
            der_set(&[der_tlv(0x0C, b"b"), der_tlv(0x0C, b"a")]),
        ]);
        assert!(
            parse_pkcs10_csr(&build_csr_with_subject_and_attrs(
                der_seq(&[]),
                vec![attr_unsorted_vals]
            ))
            .is_err()
        );
        //    (d) Even a canonical sorted non-extensionRequest attribute is rejected fail-closed.
        let attr_sorted_vals = der_seq(&[
            der_oid(custom_oid),
            der_set(&[der_tlv(0x0C, b"a"), der_tlv(0x0C, b"b")]),
        ]);
        assert!(
            parse_pkcs10_csr(&build_csr_with_subject_and_attrs(
                der_seq(&[]),
                vec![attr_sorted_vals]
            ))
            .is_err()
        );

        // 3. PKI subject policy enforcement (`RequireEmpty` default & `ExactDer`):
        let empty_policy = PkiIssuancePolicy::new(
            "munio.example",
            BTreeSet::from([String::from("/ns/core/sa")]),
            BTreeSet::from([CertEku::ServerAuth, CertEku::ClientAuth]),
            BTreeSet::from([PkiSignatureAlgorithm::Ed25519]),
            3_600,
        )?;
        assert_eq!(
            empty_policy.subject_policy(),
            &PkiSubjectPolicy::RequireEmpty
        );

        // Malformed DER Name in `with_subject_policy(ExactDer(...))` fails closed.
        assert!(
            empty_policy
                .clone()
                .with_subject_policy(PkiSubjectPolicy::ExactDer(vec![0x30, 0x02, 0x31, 0x00]))
                .is_err()
        );

        let timing = IssuanceTimingWindow {
            request_sent_at_secs: TEST_ISSUED_AT,
            response_received_at_secs: TEST_ISSUED_AT,
        };
        let ca_chain = vec![ca_pem.clone()];
        let empty_csr = build_csr_with_subject_and_attrs(der_seq(&[]), vec![]);
        let cn_a = der_dn("workload-a");
        let cn_b = der_dn("workload-b");
        let cn_a_csr = build_csr_with_subject_and_attrs(cn_a.clone(), vec![]);
        let empty_leaf_pem = build_leaf_with_subject(der_seq(&[]));
        let cn_a_leaf_pem = build_leaf_with_subject(cn_a.clone());
        let cn_b_leaf_pem = build_leaf_with_subject(cn_b);

        let empty_csr_req = PkiCsrRequest {
            tenant_id: ta.clone(),
            requested_ttl_secs: 1_800,
            public_key_fingerprint: leaf_spki_fp,
            csr_der_bytes: empty_csr,
        };
        let cn_a_csr_req = PkiCsrRequest {
            tenant_id: ta,
            requested_ttl_secs: 1_800,
            public_key_fingerprint: leaf_spki_fp,
            csr_der_bytes: cn_a_csr,
        };

        // Under default `RequireEmpty`:
        // - empty CSR + empty leaf succeeds.
        assert!(
            empty_policy
                .verify_issued_leaf_certificate(
                    &empty_csr_req,
                    &empty_leaf_pem,
                    &ca_pem,
                    ca_chain.clone(),
                    &PinnedCaTrustAnchor::IssuingCaCertSha256(ca_fp),
                    "55",
                    Some(TEST_ISSUED_AT + 1_800),
                    1,
                    &HmacSignatureVerifier,
                    timing,
                )
                .is_ok()
        );
        // - non-empty CSR fails closed.
        assert!(matches!(
            empty_policy.verify_issued_leaf_certificate(
                &cn_a_csr_req,
                &empty_leaf_pem,
                &ca_pem,
                ca_chain.clone(),
                &PinnedCaTrustAnchor::IssuingCaCertSha256(ca_fp),
                "55",
                Some(TEST_ISSUED_AT + 1_800),
                1,
                &HmacSignatureVerifier,
                timing,
            ),
            Err(SecretsError::PkiConstraintViolation(_))
        ));
        // - empty CSR + non-empty leaf (CA injected arbitrary CN) fails closed.
        assert!(matches!(
            empty_policy.verify_issued_leaf_certificate(
                &empty_csr_req,
                &cn_a_leaf_pem,
                &ca_pem,
                ca_chain.clone(),
                &PinnedCaTrustAnchor::IssuingCaCertSha256(ca_fp),
                "55",
                Some(TEST_ISSUED_AT + 1_800),
                1,
                &HmacSignatureVerifier,
                timing,
            ),
            Err(SecretsError::PkiConstraintViolation(_))
        ));

        // Under `ExactDer(cn_a)`:
        let exact_policy = empty_policy
            .clone()
            .with_subject_policy(PkiSubjectPolicy::ExactDer(cn_a.clone()))?;
        // - matching CSR + matching leaf succeeds.
        assert!(
            exact_policy
                .verify_issued_leaf_certificate(
                    &cn_a_csr_req,
                    &cn_a_leaf_pem,
                    &ca_pem,
                    ca_chain.clone(),
                    &PinnedCaTrustAnchor::IssuingCaCertSha256(ca_fp),
                    "55",
                    Some(TEST_ISSUED_AT + 1_800),
                    1,
                    &HmacSignatureVerifier,
                    timing,
                )
                .is_ok()
        );
        // - cross-policy verification (CSR validated under `ExactDer(cn_a)`, verified under
        //   `RequireEmpty` with matching `cn_a` leaf) fails closed on `subject_policy.matches`.
        let validated_cn_a_csr =
            exact_policy.validate_csr(&cn_a_csr_req, &HmacSignatureVerifier)?;
        assert!(matches!(
            empty_policy.verify_issued_leaf_certificate_with_validated_csr(
                &cn_a_csr_req,
                &validated_cn_a_csr,
                &cn_a_leaf_pem,
                &ca_pem,
                ca_chain.clone(),
                &PinnedCaTrustAnchor::IssuingCaCertSha256(ca_fp),
                "55",
                Some(TEST_ISSUED_AT + 1_800),
                1,
                &HmacSignatureVerifier,
                timing,
            ),
            Err(SecretsError::PkiConstraintViolation(_))
        ));
        // - direct `PkiSubjectPolicy::matches` boundaries reject unvalidated empty `ExactDer`.
        assert!(PkiSubjectPolicy::RequireEmpty.matches(&[0x30, 0x00]));
        assert!(!PkiSubjectPolicy::RequireEmpty.matches(&cn_a));
        assert!(!PkiSubjectPolicy::ExactDer(vec![0x30, 0x00]).matches(&[0x30, 0x00]));
        assert!(PkiSubjectPolicy::ExactDer(cn_a.clone()).matches(&cn_a));
        assert!(!PkiSubjectPolicy::ExactDer(cn_a).matches(&der_dn("workload-b")));
        // - mismatched CSR (empty) fails closed.
        assert!(matches!(
            exact_policy.verify_issued_leaf_certificate(
                &empty_csr_req,
                &cn_a_leaf_pem,
                &ca_pem,
                ca_chain.clone(),
                &PinnedCaTrustAnchor::IssuingCaCertSha256(ca_fp),
                "55",
                Some(TEST_ISSUED_AT + 1_800),
                1,
                &HmacSignatureVerifier,
                timing,
            ),
            Err(SecretsError::PkiConstraintViolation(_))
        ));
        // - matching CSR + mismatched leaf (`cn_b`) fails closed.
        assert!(matches!(
            exact_policy.verify_issued_leaf_certificate(
                &cn_a_csr_req,
                &cn_b_leaf_pem,
                &ca_pem,
                ca_chain,
                &PinnedCaTrustAnchor::IssuingCaCertSha256(ca_fp),
                "55",
                Some(TEST_ISSUED_AT + 1_800),
                1,
                &HmacSignatureVerifier,
                timing,
            ),
            Err(SecretsError::PkiConstraintViolation(_))
        ));
        Ok(())
    }

    #[test]
    fn x509_name_der_string_types_rdn_ceiling_and_size_boundaries() -> TestResult {
        use crate::codec::validate_der_x509_name_der;

        let cn_oid: &[u8] = &[0x55, 0x04, 0x03];
        let single_rdn = |tag: u8, val: &[u8]| {
            der_seq(&[der_set(&[der_seq(&[der_oid(cn_oid), der_tlv(tag, val)])])])
        };

        // UTF8String (0x0C): valid, empty, invalid UTF-8.
        assert!(validate_der_x509_name_der(&single_rdn(0x0C, b"munio-cn"), false).is_ok());
        assert!(validate_der_x509_name_der(&single_rdn(0x0C, b""), false).is_err());
        assert!(validate_der_x509_name_der(&single_rdn(0x0C, &[0xFF]), false).is_err());

        // PrintableString (0x13): alphanumeric + punctuation, pure punctuation, empty, invalid char.
        assert!(validate_der_x509_name_der(&single_rdn(0x13, b"Munio-1"), false).is_ok());
        assert!(validate_der_x509_name_der(&single_rdn(0x13, b" -.,()"), false).is_ok());
        assert!(validate_der_x509_name_der(&single_rdn(0x13, b""), false).is_err());
        assert!(validate_der_x509_name_der(&single_rdn(0x13, b"bad@char"), false).is_err());

        // IA5String (0x16): valid ASCII, empty, non-ASCII byte.
        assert!(validate_der_x509_name_der(&single_rdn(0x16, b"ops@munio.example"), false).is_ok());
        assert!(validate_der_x509_name_der(&single_rdn(0x16, b""), false).is_err());
        assert!(validate_der_x509_name_der(&single_rdn(0x16, &[0x80]), false).is_err());

        // RDN count boundaries: 64 accepted, 65 and 66 rejected.
        let one_rdn = der_set(&[der_seq(&[der_oid(cn_oid), der_tlv(0x0C, b"n")])]);
        let rdns_64 = der_seq(&vec![one_rdn.clone(); 64]);
        let rdns_65 = der_seq(&vec![one_rdn.clone(); 65]);
        let rdns_66 = der_seq(&vec![one_rdn; 66]);
        assert!(validate_der_x509_name_der(&rdns_64, false).is_ok());
        assert!(validate_der_x509_name_der(&rdns_65, false).is_err());
        assert!(validate_der_x509_name_der(&rdns_66, false).is_err());

        // Exact `MAX_PKI_DER_BYTES` ceiling accepted; +1 and +2 rejected.
        let exact_payload = vec![b'a'; MAX_PKI_DER_BYTES - 21];
        let exact_der = single_rdn(0x0C, &exact_payload);
        assert_eq!(exact_der.len(), MAX_PKI_DER_BYTES);
        assert!(validate_der_x509_name_der(&exact_der, false).is_ok());

        let over_one = single_rdn(0x0C, &vec![b'a'; MAX_PKI_DER_BYTES - 20]);
        assert_eq!(over_one.len(), MAX_PKI_DER_BYTES + 1);
        assert!(validate_der_x509_name_der(&over_one, false).is_err());

        let over_two = single_rdn(0x0C, &vec![b'a'; MAX_PKI_DER_BYTES - 19]);
        assert_eq!(over_two.len(), MAX_PKI_DER_BYTES + 2);
        assert!(validate_der_x509_name_der(&over_two, false).is_err());
        Ok(())
    }

    #[test]
    fn quota_upper_boundaries_and_approle_multi_tenant_principal_isolation() -> TestResult {
        let clock = FixedClock::new(TEST_ISSUED_AT);
        let store = InMemoryWrapStore::with_max_entries(&clock, 4)?
            .with_max_entries_per_tenant(4)?
            .with_max_entries_per_principal(4)?;
        assert_eq!(store.max_entries(), 4);
        assert_eq!(store.max_entries_per_tenant(), 4);
        assert_eq!(store.max_entries_per_principal(), 4);
        let clamped_store = store.with_max_entries_per_tenant(2)?;
        assert_eq!(clamped_store.max_entries_per_tenant(), 2);
        assert_eq!(clamped_store.max_entries_per_principal(), 2);

        let wrap_store = InMemoryWrapStore::new(&clock);
        let _boundary_verifier = CryptographicWorkloadVerifier::new(
            &HmacSignatureVerifier,
            &wrap_store,
            Arc::new(clock),
        )
        .with_max_oidc_jti_entries(4)?
        .with_max_oidc_jti_entries_per_tenant(4)?
        .with_max_oidc_jti_entries_per_principal(4)?
        .with_max_approle_secret_ids(4)?
        .with_max_approle_secret_ids_per_tenant(4)?
        .with_max_approle_secret_ids_per_principal(4)?
        .with_max_pop_challenges(4)?
        .with_max_pop_challenges_per_tenant(4)?
        .with_max_pop_challenges_per_principal(4)?;

        let ta = tenant_a()?;
        let tb = tenant_b()?;
        let issuer_1 = principal("service:issuer-1")?;
        let issuer_2 = principal("service:issuer-2")?;
        let issuer_3 = principal("service:issuer-3")?;
        let consumer_1 = principal("service:consumer-1")?;
        let consumer_2 = principal("service:consumer-2")?;
        let consumer_3 = principal("service:consumer-3")?;
        let consumer_b1 = principal("service:tenant-b-consumer-1")?;

        let mut verifier = CryptographicWorkloadVerifier::new(
            &HmacSignatureVerifier,
            &wrap_store,
            Arc::new(clock),
        )
        .with_max_approle_secret_ids(8)?
        .with_max_approle_secret_ids_per_tenant(4)?
        .with_max_approle_secret_ids_per_principal(1)?;
        let entropy = CounterEntropy::new(301);

        let register_pair = |v: &mut CryptographicWorkloadVerifier<'_>,
                             tenant: &TenantId,
                             issuer: &PrincipalId,
                             consumer: &PrincipalId|
         -> Result<TrustedBootstrapIssuer, Box<dyn std::error::Error>> {
            let bootstrap = AppRoleBootstrap::new(
                tenant.clone(),
                issuer.clone(),
                consumer.clone(),
                120,
                1,
                600,
                BTreeSet::from([String::from("10.20.0.0/16")]),
            )?;
            v.register_approle_identity(
                bootstrap,
                BTreeSet::new(),
                default_test_non_pki_purposes(),
                default_test_prefixes(),
            )?;
            authorize_test_bootstrap_issuer(v, tenant, issuer, consumer, &clock)
        };
        let replace_pair = |v: &mut CryptographicWorkloadVerifier<'_>,
                            tenant: &TenantId,
                            issuer: &PrincipalId,
                            consumer: &PrincipalId|
         -> Result<TrustedBootstrapIssuer, Box<dyn std::error::Error>> {
            let bootstrap = AppRoleBootstrap::new(
                tenant.clone(),
                issuer.clone(),
                consumer.clone(),
                120,
                1,
                600,
                BTreeSet::from([String::from("10.20.0.0/16")]),
            )?;
            v.replace_approle_identity(
                bootstrap,
                BTreeSet::new(),
                default_test_non_pki_purposes(),
                default_test_prefixes(),
            )?;
            authorize_test_bootstrap_issuer(v, tenant, issuer, consumer, &clock)
        };

        let ta_i1_c1 = register_pair(&mut verifier, &ta, &issuer_1, &consumer_1)?;
        let ta_i2_c2 = register_pair(&mut verifier, &ta, &issuer_2, &consumer_2)?;
        let tb_i1_cb1 = register_pair(&mut verifier, &tb, &issuer_1, &consumer_b1)?;
        let ta_i1_c3 = register_pair(&mut verifier, &ta, &issuer_1, &consumer_3)?;

        // Tenant A issuer-1 -> consumer-1 fills both issuer-1 and consumer-1 principal quotas.
        let _w1 = verifier.issue_approle_secret_id(&ta_i1_c1, &consumer_1, &entropy, 60)?;
        // Tenant A issuer-2 -> consumer-2 succeeds (distinct issuer & consumer within same tenant).
        let _w2 = verifier.issue_approle_secret_id(&ta_i2_c2, &consumer_2, &entropy, 60)?;
        // Tenant B issuer-1 -> consumer-b1 succeeds (same issuer isolated in distinct tenant).
        let _w3 = verifier.issue_approle_secret_id(&tb_i1_cb1, &consumer_b1, &entropy, 60)?;
        // Tenant A issuer-1 -> consumer-3 fails on per-principal issuer quota.
        assert!(matches!(
            verifier.issue_approle_secret_id(&ta_i1_c3, &consumer_3, &entropy, 60),
            Err(SecretsError::AuthPolicyViolation(
                "AppRole SecretID registry per-principal issuer capacity limit reached"
            ))
        ));
        // Cross-tenant replace fails closed with TenantMismatch, while registering consumer-2 in
        // Tenant B with issuer-3 succeeds (isolated per tenant, verifying `tenant_id ==` in
        // consumer quota filter).
        assert!(replace_pair(&mut verifier, &tb, &issuer_3, &consumer_2).is_err());
        let tb_i3_c2 = register_pair(&mut verifier, &tb, &issuer_3, &consumer_2)?;
        let _w4 = verifier.issue_approle_secret_id(&tb_i3_c2, &consumer_2, &entropy, 60)?;
        // Rotate Tenant A consumer-1 to issuer-3: fails on per-principal consumer quota.
        let ta_i3_c1 = replace_pair(&mut verifier, &ta, &issuer_3, &consumer_1)?;
        assert!(matches!(
            verifier.issue_approle_secret_id(&ta_i3_c1, &consumer_1, &entropy, 60),
            Err(SecretsError::AuthPolicyViolation(
                "AppRole SecretID registry per-principal consumer capacity limit reached"
            ))
        ));
        Ok(())
    }

    #[test]
    fn storage_restore_version_bounds_enforces_zero_and_max_kek_ceiling() {
        let max_versions = crate::storage::MAX_KEK_VERSIONS as u64;
        assert_eq!(
            crate::storage::validate_restore_version_bounds(0, 1, 1, 0, 1),
            Err(SecretsError::StorageConfigurationError(
                "restored storage KEK ring must contain 1..=10000 contiguous versions"
            ))
        );
        assert_eq!(
            crate::storage::validate_restore_version_bounds(
                max_versions + 1,
                1,
                1,
                max_versions + 1,
                1,
            ),
            Err(SecretsError::StorageConfigurationError(
                "restored storage KEK ring must contain 1..=10000 contiguous versions"
            ))
        );
        assert_eq!(
            crate::storage::validate_restore_version_bounds(max_versions, 1, 1, max_versions, 1),
            Ok(())
        );
    }

    #[test]
    fn spiffe_pop_precheck_blocks_signature_verifier_before_x509_chain_work() -> TestResult {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct CountingSignatureVerifier {
            calls: AtomicUsize,
        }
        impl SignatureVerifier for CountingSignatureVerifier {
            fn verify_component(
                &self,
                algorithm: &str,
                public_key: &[u8],
                message: &[u8],
                context: Option<&[u8]>,
                signature: &[u8],
            ) -> bool {
                self.calls.fetch_add(1, Ordering::SeqCst);
                HmacSignatureVerifier
                    .verify_component(algorithm, public_key, message, context, signature)
            }
        }

        let ta = tenant_a()?;
        let role = principal("svc-pop-precheck")?;
        let spiffe_uri = "spiffe://munio.example/ns/core/sa/pop-precheck";
        let spiffe_id = ParsedSpiffeId::parse(spiffe_uri)?;
        let (ca_pem, ca_fp) = test_issuing_ca()?;
        let leaf_pk = [0x9Au8; 32];
        let leaf_pem = build_x509_v3_cert_pem(
            &[0x44, 0x01],
            0x17,
            b"261130235900Z",
            0x17,
            b"261201010000Z",
            &leaf_pk,
            &[
                der_basic_constraints_ext(false, None),
                der_key_usage_ext(0x80),
                der_eku_ext(&[CertEku::ServerAuth, CertEku::ClientAuth]),
                der_san_ext(&[spiffe_uri], None),
            ],
        );

        let clock = AtomicClock::new(TEST_ISSUED_AT);
        let wrap_store = InMemoryWrapStore::new(&clock);
        let counting_sig = CountingSignatureVerifier {
            calls: AtomicUsize::new(0),
        };
        let mut verifier =
            CryptographicWorkloadVerifier::new(&counting_sig, &wrap_store, Arc::new(clock.clone()));
        verifier.register_spiffe_trust_domain(
            "munio.example",
            SpiffeTrustDomainConfig::new(
                ca_fp,
                BTreeSet::from([PkiSignatureAlgorithm::Ed25519]),
                BTreeSet::from([String::from("/ns/core")]),
                3_600,
            )?,
        )?;
        verifier.register_spiffe_identity(
            spiffe_id,
            ta.clone(),
            role.clone(),
            default_test_purposes(),
            default_test_prefixes(),
        )?;

        let entropy = CounterEntropy::new(0xD1);

        // 1a. Before any challenge is issued, forged PoP fails before PEM/DER parsing or any
        //     signature verification.
        let forged_pop = SpiffeProofOfPossession {
            challenge_nonce: [0x11; 32],
            channel_binding: [0x22; 32],
            issued_at_secs: TEST_ISSUED_AT,
            expires_at_secs: TEST_ISSUED_AT + 30,
            challenge_mac: [0x33; 32],
            signature: &[0x44; 64],
        };
        assert_eq!(
            verifier
                .authenticate(
                    WorkloadIdentityCredential::SpiffeX509Svid {
                        leaf_cert_pem: &leaf_pem,
                        ca_chain_pem: std::slice::from_ref(&ca_pem),
                        proof_of_possession: forged_pop,
                        observed_channel_binding: forged_pop.channel_binding,
                    },
                    ta.clone(),
                    role.clone(),
                )
                .err(),
            Some(SecretsError::AuthPolicyViolation(
                "SPIFFE X.509-SVID proof-of-possession challenge was not issued by this verifier"
            ))
        );
        assert_eq!(counting_sig.calls.load(Ordering::SeqCst), 0);

        // 1b. After issuing a real challenge (initializing verifier MAC key), forged MAC fails
        //     before PEM/DER parsing or any signature verification.
        let _init_ch = verifier.issue_spiffe_pop_challenge(&entropy, [0x21; 32], 30)?;
        assert_eq!(
            verifier
                .authenticate(
                    WorkloadIdentityCredential::SpiffeX509Svid {
                        leaf_cert_pem: &leaf_pem,
                        ca_chain_pem: std::slice::from_ref(&ca_pem),
                        proof_of_possession: forged_pop,
                        observed_channel_binding: forged_pop.channel_binding,
                    },
                    ta.clone(),
                    role.clone(),
                )
                .err(),
            Some(SecretsError::AuthPolicyViolation(
                "SPIFFE X.509-SVID proof-of-possession challenge MAC verification failed"
            ))
        );
        assert_eq!(counting_sig.calls.load(Ordering::SeqCst), 0);

        // 2. Expired challenge fails before any signature verification.
        let (_expired_ch, expired_pop) =
            sign_spiffe_pop(&verifier, &entropy, &leaf_pem, &clock, [0x23; 32])?;
        clock.set(TEST_ISSUED_AT + 300);
        assert_eq!(
            verifier
                .authenticate(
                    WorkloadIdentityCredential::SpiffeX509Svid {
                        leaf_cert_pem: &leaf_pem,
                        ca_chain_pem: std::slice::from_ref(&ca_pem),
                        proof_of_possession: expired_pop.as_proof(),
                        observed_channel_binding: expired_pop.channel_binding,
                    },
                    ta.clone(),
                    role.clone(),
                )
                .err(),
            Some(SecretsError::LeaseExpired)
        );
        assert_eq!(counting_sig.calls.load(Ordering::SeqCst), 0);

        // 3. Valid PoP succeeds (invokes verifier), then replay fails early with 0 extra calls.
        clock.set(TEST_ISSUED_AT);
        let (_valid_ch, valid_pop) =
            sign_spiffe_pop(&verifier, &entropy, &leaf_pem, &clock, [0x24; 32])?;
        let _auth = verifier.authenticate(
            WorkloadIdentityCredential::SpiffeX509Svid {
                leaf_cert_pem: &leaf_pem,
                ca_chain_pem: std::slice::from_ref(&ca_pem),
                proof_of_possession: valid_pop.as_proof(),
                observed_channel_binding: valid_pop.channel_binding,
            },
            ta.clone(),
            role.clone(),
        )?;
        let calls_after_valid = counting_sig.calls.load(Ordering::SeqCst);
        assert!(calls_after_valid > 0);

        assert_eq!(
            verifier
                .authenticate(
                    WorkloadIdentityCredential::SpiffeX509Svid {
                        leaf_cert_pem: &leaf_pem,
                        ca_chain_pem: std::slice::from_ref(&ca_pem),
                        proof_of_possession: valid_pop.as_proof(),
                        observed_channel_binding: valid_pop.channel_binding,
                    },
                    ta,
                    role,
                )
                .err(),
            Some(SecretsError::AuthPolicyViolation(
                "SPIFFE X.509-SVID proof-of-possession challenge has already been consumed"
            ))
        );
        assert_eq!(counting_sig.calls.load(Ordering::SeqCst), calls_after_valid);
        Ok(())
    }

    #[test]
    fn trust_domain_changes_invalidate_approle_and_oidc_only_tenants_and_svid_issuance()
    -> TestResult {
        let ta = tenant_a()?;
        let tb = tenant_b()?;
        let issuer_a = principal("svc-td-approle-issuer")?;
        let consumer_a = principal("svc-td-approle-consumer")?;
        let oidc_role_b = principal("svc-td-oidc-role")?;
        let spiffe_a = ParsedSpiffeId::parse("spiffe://td-approle.example/ns/app/sa/worker")?;
        let spiffe_b = ParsedSpiffeId::parse("spiffe://td-oidc.example/ns/svc/sa/api")?;
        let (_, ca_fp) = test_issuing_ca()?;

        let clock = AtomicClock::new(TEST_ISSUED_AT);
        let wrap_store = InMemoryWrapStore::new(&clock);
        let entropy = CounterEntropy::new(0xD2);
        let mut verifier = CryptographicWorkloadVerifier::new(
            &HmacSignatureVerifier,
            &wrap_store,
            Arc::new(clock.clone()),
        );

        verifier.register_spiffe_trust_domain(
            "td-approle.example",
            SpiffeTrustDomainConfig::new(
                ca_fp,
                BTreeSet::from([PkiSignatureAlgorithm::Ed25519]),
                BTreeSet::from([String::from("/ns/app")]),
                3_600,
            )?,
        )?;
        verifier.register_spiffe_trust_domain(
            "td-oidc.example",
            SpiffeTrustDomainConfig::new(
                ca_fp,
                BTreeSet::from([PkiSignatureAlgorithm::Ed25519]),
                BTreeSet::from([String::from("/ns/svc")]),
                3_600,
            )?,
        )?;

        // Tenant A has only an AppRole grant authorizing spiffe_a (no direct SPIFFE binding).
        verifier.register_approle_identity(
            AppRoleBootstrap::new(
                ta.clone(),
                issuer_a.clone(),
                consumer_a.clone(),
                120,
                1,
                600,
                BTreeSet::from([String::from("10.70.0.0/24")]),
            )?,
            BTreeSet::from([spiffe_a.clone()]),
            BTreeSet::from([SecretPurpose::TransportPki]),
            BTreeSet::from([String::from("pki")]),
        )?;
        let trusted_issuer_a =
            authorize_test_bootstrap_issuer(&mut verifier, &ta, &issuer_a, &consumer_a, &clock)?;
        let wrapped_a =
            verifier.issue_approle_secret_id(&trusted_issuer_a, &consumer_a, &entropy, 60)?;
        let auth_a = verifier.authenticate(
            WorkloadIdentityCredential::AppRole {
                source_ip: peer_ip(IpAddr::V4(Ipv4Addr::new(10, 70, 0, 5)))?,
                wrapped_secret_id: &wrapped_a,
                expected_issuer: &issuer_a,
            },
            ta.clone(),
            consumer_a,
        )?;
        let lease_a = IssuedLease::issue(auth_a, "lease-td-approle", 600)?;
        let caller_a = WorkloadCallerContext::from_lease(
            lease_a.clone(),
            BTreeSet::from([SecretPurpose::TransportPki]),
            BTreeSet::from([String::from("pki")]),
        )?;
        assert!(
            caller_a
                .enforce_svid_issuance(&ta, &spiffe_a, &clock)
                .is_ok()
        );

        // Tenant B has only an OIDC grant authorizing spiffe_b (no direct SPIFFE binding).
        let oidc_iss = "https://td-oidc-idp.munio.example";
        let oidc_sub = "system:serviceaccount:svc:api";
        verifier.register_oidc_issuer(
            oidc_iss,
            OidcIssuerTrustConfig::new(
                BTreeSet::from([String::from(TEST_OIDC_AUDIENCE)]),
                BTreeMap::from([(
                    String::from(TEST_OIDC_KID),
                    OidcVerificationKey {
                        algorithm: PkiSignatureAlgorithm::Ed25519,
                        public_key_bytes: TEST_OIDC_PK.to_vec(),
                    },
                )]),
                BTreeMap::from([(
                    String::from(oidc_sub),
                    WorkloadIdentityBinding::new(
                        tb.clone(),
                        oidc_role_b.clone(),
                        BTreeSet::from([spiffe_b.clone()]),
                        BTreeSet::from([SecretPurpose::TransportPki]),
                        BTreeSet::from([String::from("pki")]),
                    )?,
                )]),
                600,
            )?,
        )?;
        let jwt_b = build_signed_oidc_jwt(
            oidc_iss,
            oidc_sub,
            TEST_OIDC_AUDIENCE,
            TEST_ISSUED_AT,
            Some(TEST_ISSUED_AT),
            TEST_ISSUED_AT + 300,
        );
        let auth_b = verifier.authenticate(
            WorkloadIdentityCredential::OidcJwt {
                compact_jws: &jwt_b,
                expected_audience: TEST_OIDC_AUDIENCE,
            },
            tb.clone(),
            oidc_role_b,
        )?;
        let lease_b = IssuedLease::issue(auth_b, "lease-td-oidc", 300)?;
        let caller_b = WorkloadCallerContext::from_lease(
            lease_b.clone(),
            BTreeSet::from([SecretPurpose::TransportPki]),
            BTreeSet::from([String::from("pki")]),
        )?;
        assert!(
            caller_b
                .enforce_svid_issuance(&tb, &spiffe_b, &clock)
                .is_ok()
        );

        // Removing td-approle.example advances Tenant A's generation and rejects issuance.
        let gen_a_before = verifier.tenant_trust_policy_generation(&ta)?;
        verifier.remove_spiffe_trust_domain("td-approle.example")?;
        assert!(verifier.tenant_trust_policy_generation(&ta)? > gen_a_before);
        assert!(verifier.verify_lease_policy_generation(&lease_a).is_err());
        assert!(
            caller_a
                .enforce_svid_issuance(&ta, &spiffe_a, &clock)
                .is_err()
        );

        // Replacing td-oidc.example advances Tenant B's generation and rejects issuance.
        let gen_b_before = verifier.tenant_trust_policy_generation(&tb)?;
        verifier.replace_spiffe_trust_domain(
            "td-oidc.example",
            SpiffeTrustDomainConfig::new(
                ca_fp,
                BTreeSet::from([PkiSignatureAlgorithm::Ed25519]),
                BTreeSet::from([String::from("/ns/other")]),
                3_600,
            )?,
        )?;
        assert!(verifier.tenant_trust_policy_generation(&tb)? > gen_b_before);
        assert!(verifier.verify_lease_policy_generation(&lease_b).is_err());
        assert!(
            caller_b
                .enforce_svid_issuance(&tb, &spiffe_b, &clock)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn cross_tenant_spiffe_id_ownership_conflicts_are_rejected_across_all_mechanisms() -> TestResult
    {
        let ta = tenant_a()?;
        let tb = tenant_b()?;
        let role_a = principal("svc-owner-a")?;
        let role_b = principal("svc-owner-b")?;
        let issuer_a = principal("svc-owner-issuer-a")?;
        let issuer_b = principal("svc-owner-issuer-b")?;
        let shared_spiffe = ParsedSpiffeId::parse("spiffe://munio.example/ns/shared/sa/worker")?;
        let other_spiffe = ParsedSpiffeId::parse("spiffe://munio.example/ns/other/sa/worker")?;
        let (_, ca_fp) = test_issuing_ca()?;

        let clock = FixedClock::new(TEST_ISSUED_AT);
        let wrap_store = InMemoryWrapStore::new(&clock);
        let mut verifier = CryptographicWorkloadVerifier::new(
            &HmacSignatureVerifier,
            &wrap_store,
            Arc::new(clock),
        );
        verifier.register_spiffe_trust_domain(
            "munio.example",
            SpiffeTrustDomainConfig::new(
                ca_fp,
                BTreeSet::from([PkiSignatureAlgorithm::Ed25519]),
                BTreeSet::from([String::from("/ns/shared"), String::from("/ns/other")]),
                3_600,
            )?,
        )?;

        // 1. Direct SPIFFE identity owned by Tenant A blocks AppRole and OIDC grants for Tenant B,
        //    while same-tenant AppRole and OIDC grants remain permitted.
        verifier.register_spiffe_identity(
            shared_spiffe.clone(),
            ta.clone(),
            role_a.clone(),
            default_test_purposes(),
            default_test_prefixes(),
        )?;
        let gen_before_conflict = verifier.trust_policy_generation();
        let approle_b = AppRoleBootstrap::new(
            tb.clone(),
            issuer_b.clone(),
            role_b.clone(),
            120,
            1,
            600,
            BTreeSet::from([String::from("10.80.0.0/24")]),
        )?;
        assert!(matches!(
            verifier.register_approle_identity(
                approle_b.clone(),
                BTreeSet::from([shared_spiffe.clone()]),
                default_test_purposes(),
                default_test_prefixes(),
            ),
            Err(SecretsError::AuthPolicyViolation(_))
        ));
        assert_eq!(verifier.trust_policy_generation(), gen_before_conflict);

        let oidc_cfg_b = OidcIssuerTrustConfig::new(
            BTreeSet::from([String::from(TEST_OIDC_AUDIENCE)]),
            BTreeMap::from([(
                String::from(TEST_OIDC_KID),
                OidcVerificationKey {
                    algorithm: PkiSignatureAlgorithm::Ed25519,
                    public_key_bytes: TEST_OIDC_PK.to_vec(),
                },
            )]),
            BTreeMap::from([(
                String::from("sub-b"),
                WorkloadIdentityBinding::new(
                    tb.clone(),
                    role_b.clone(),
                    BTreeSet::from([shared_spiffe.clone()]),
                    default_test_purposes(),
                    default_test_prefixes(),
                )?,
            )]),
            600,
        )?;
        assert!(matches!(
            verifier.register_oidc_issuer("https://conflict-b.munio.example", oidc_cfg_b.clone()),
            Err(SecretsError::AuthPolicyViolation(_))
        ));
        assert_eq!(verifier.trust_policy_generation(), gen_before_conflict);

        // Same-tenant AppRole & OIDC grants for Tenant A succeed.
        let approle_a = AppRoleBootstrap::new(
            ta.clone(),
            issuer_a,
            role_a.clone(),
            120,
            1,
            600,
            BTreeSet::from([String::from("10.81.0.0/24")]),
        )?;
        verifier.register_approle_identity(
            approle_a,
            BTreeSet::from([shared_spiffe.clone()]),
            default_test_purposes(),
            default_test_prefixes(),
        )?;

        // 2. Converse order: Tenant B registers an AppRole with other_spiffe; Tenant A cannot
        //    claim other_spiffe via SPIFFE registration, SPIFFE replace, or OIDC registration.
        verifier.register_approle_identity(
            approle_b.clone(),
            BTreeSet::from([other_spiffe.clone()]),
            default_test_purposes(),
            default_test_prefixes(),
        )?;
        assert!(matches!(
            verifier.register_spiffe_identity(
                other_spiffe.clone(),
                ta.clone(),
                role_a.clone(),
                default_test_purposes(),
                default_test_prefixes(),
            ),
            Err(SecretsError::AuthPolicyViolation(_))
        ));
        assert!(matches!(
            verifier.replace_spiffe_identity(
                shared_spiffe.clone(),
                tb.clone(),
                role_b.clone(),
                default_test_purposes(),
                default_test_prefixes(),
            ),
            Err(SecretsError::AuthPolicyViolation(_))
        ));

        // 3. Replace paths also enforce exclusivity without mutating existing policy.
        assert!(matches!(
            verifier.replace_approle_identity(
                approle_b,
                BTreeSet::from([shared_spiffe.clone()]),
                default_test_purposes(),
                default_test_prefixes(),
            ),
            Err(SecretsError::AuthPolicyViolation(_))
        ));
        // Intra-issuer OIDC conflict (two subjects in same issuer claiming same SPIFFE ID for
        // different tenants) fails closed at config construction.
        let intra_conflict_res = OidcIssuerTrustConfig::new(
            BTreeSet::from([String::from(TEST_OIDC_AUDIENCE)]),
            BTreeMap::from([(
                String::from(TEST_OIDC_KID),
                OidcVerificationKey {
                    algorithm: PkiSignatureAlgorithm::Ed25519,
                    public_key_bytes: TEST_OIDC_PK.to_vec(),
                },
            )]),
            BTreeMap::from([
                (
                    String::from("sub-a"),
                    WorkloadIdentityBinding::new(
                        ta,
                        role_a,
                        BTreeSet::from([ParsedSpiffeId::parse(
                            "spiffe://munio.example/ns/other/sa/intra",
                        )?]),
                        default_test_purposes(),
                        default_test_prefixes(),
                    )?,
                ),
                (
                    String::from("sub-b"),
                    WorkloadIdentityBinding::new(
                        tb,
                        role_b,
                        BTreeSet::from([ParsedSpiffeId::parse(
                            "spiffe://munio.example/ns/other/sa/intra",
                        )?]),
                        default_test_purposes(),
                        default_test_prefixes(),
                    )?,
                ),
            ]),
            600,
        );
        assert!(matches!(
            intra_conflict_res,
            Err(SecretsError::AuthPolicyViolation(_))
        ));
        let _ = oidc_cfg_b;
        Ok(())
    }

    #[test]
    fn read_only_replay_inspection_cannot_evict_live_oidc_or_pop_entries() -> TestResult {
        let ta = tenant_a()?;
        let role = principal("svc-replay-ro")?;
        let spiffe_uri = "spiffe://munio.example/ns/core/sa/replay-ro";
        let spiffe_id = ParsedSpiffeId::parse(spiffe_uri)?;
        let (ca_pem, ca_fp) = test_issuing_ca()?;
        let leaf_pk = [0x9Bu8; 32];
        let leaf_pem = build_x509_v3_cert_pem(
            &[0x44, 0x02],
            0x17,
            b"261130235900Z",
            0x17,
            b"261201010000Z",
            &leaf_pk,
            &[
                der_basic_constraints_ext(false, None),
                der_key_usage_ext(0x80),
                der_eku_ext(&[CertEku::ServerAuth, CertEku::ClientAuth]),
                der_san_ext(&[spiffe_uri], None),
            ],
        );

        let clock = AtomicClock::new(TEST_ISSUED_AT);
        let wrap_store = InMemoryWrapStore::new(&clock);
        let entropy = CounterEntropy::new(0xD3);
        let mut verifier = CryptographicWorkloadVerifier::new(
            &HmacSignatureVerifier,
            &wrap_store,
            Arc::new(clock.clone()),
        );
        verifier.register_spiffe_trust_domain(
            "munio.example",
            SpiffeTrustDomainConfig::new(
                ca_fp,
                BTreeSet::from([PkiSignatureAlgorithm::Ed25519]),
                BTreeSet::from([String::from("/ns/core")]),
                3_600,
            )?,
        )?;
        verifier.register_spiffe_identity(
            spiffe_id,
            ta.clone(),
            role.clone(),
            default_test_purposes(),
            default_test_prefixes(),
        )?;
        let oidc_iss = "https://replay-ro.munio.example";
        let oidc_sub = "system:serviceaccount:core:replay-ro";
        verifier.register_oidc_issuer(
            oidc_iss,
            OidcIssuerTrustConfig::new(
                BTreeSet::from([String::from(TEST_OIDC_AUDIENCE)]),
                BTreeMap::from([(
                    String::from(TEST_OIDC_KID),
                    OidcVerificationKey {
                        algorithm: PkiSignatureAlgorithm::Ed25519,
                        public_key_bytes: TEST_OIDC_PK.to_vec(),
                    },
                )]),
                BTreeMap::from([(
                    String::from(oidc_sub),
                    WorkloadIdentityBinding::new(
                        ta.clone(),
                        role.clone(),
                        BTreeSet::new(),
                        default_test_non_pki_purposes(),
                        default_test_prefixes(),
                    )?,
                )]),
                600,
            )?,
        )?;

        // Consume one OIDC JTI and one SPIFFE PoP nonce at TEST_ISSUED_AT.
        let jwt = build_signed_oidc_jwt(
            oidc_iss,
            oidc_sub,
            TEST_OIDC_AUDIENCE,
            TEST_ISSUED_AT,
            Some(TEST_ISSUED_AT),
            TEST_ISSUED_AT + 300,
        );
        let _oidc_auth = verifier.authenticate(
            WorkloadIdentityCredential::OidcJwt {
                compact_jws: &jwt,
                expected_audience: TEST_OIDC_AUDIENCE,
            },
            ta.clone(),
            role.clone(),
        )?;
        let (_pop_ch, pop) = sign_spiffe_pop(&verifier, &entropy, &leaf_pem, &clock, [0x25; 32])?;
        let _spiffe_auth = verifier.authenticate(
            WorkloadIdentityCredential::SpiffeX509Svid {
                leaf_cert_pem: &leaf_pem,
                ca_chain_pem: std::slice::from_ref(&ca_pem),
                proof_of_possession: pop.as_proof(),
                observed_channel_binding: pop.channel_binding,
            },
            ta.clone(),
            role.clone(),
        )?;
        assert_eq!(
            verifier
                .oidc_replay_cache_occupancy(oidc_iss)?
                .active_entries,
            1
        );
        assert_eq!(verifier.pop_consumed_nonce_count()?, 1);

        // Even if the clock jumps forward during read-only inspection and returns, inspection does
        // NOT prune the replay tables, so neither credential can be replayed.
        clock.set(TEST_ISSUED_AT + 10_000);
        assert_eq!(
            verifier
                .oidc_replay_cache_occupancy(oidc_iss)?
                .active_entries,
            0
        );
        assert_eq!(verifier.pop_consumed_nonce_count()?, 0);
        clock.set(TEST_ISSUED_AT + 5);
        assert_eq!(
            verifier
                .oidc_replay_cache_occupancy(oidc_iss)?
                .active_entries,
            1
        );
        assert_eq!(verifier.pop_consumed_nonce_count()?, 1);

        assert!(
            verifier
                .authenticate(
                    WorkloadIdentityCredential::OidcJwt {
                        compact_jws: &jwt,
                        expected_audience: TEST_OIDC_AUDIENCE,
                    },
                    ta.clone(),
                    role.clone(),
                )
                .is_err()
        );
        assert!(
            verifier
                .authenticate(
                    WorkloadIdentityCredential::SpiffeX509Svid {
                        leaf_cert_pem: &leaf_pem,
                        ca_chain_pem: std::slice::from_ref(&ca_pem),
                        proof_of_possession: pop.as_proof(),
                        observed_channel_binding: pop.channel_binding,
                    },
                    ta,
                    role,
                )
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn unwrap_object_verifies_protected_envelope_sha512_digest() -> TestResult {
        use crate::storage::{StorageEncryptionControls, StorageKekRing, WrappedStorageObject};
        let ta = tenant_a()?;
        let entropy = CounterEntropy::new(0xD4);
        let kek = Box::new(SecretBytes::from_array([0x49; 32]));
        let ring_clock = FixedClock::new(TEST_ISSUED_AT);
        let ring = StorageKekRing::new(
            ta.clone(),
            TEST_RING_INSTANCE_ID,
            "storage/protected-digest",
            kek,
            StorageEncryptionControls::standard(86_400),
            test_governance_trust_root("gov-pdig", 0x62)?,
            &ring_clock,
        )?;
        let valid_envelope = ring.wrap_unprotected_object(
            &TestAead,
            &entropy,
            &ring_clock,
            "obj-pdig",
            PayloadClass::Unprotected,
            b"envelope-bytes-v1",
            None,
        )?;
        assert_eq!(
            ring.unwrap_object(
                &TestAead,
                &valid_envelope,
                "obj-pdig",
                PayloadClass::Unprotected,
                1,
            )?
            .expose_bytes(),
            b"envelope-bytes-v1"
        );

        // TamperingProtectedAead unwraps the 32-byte DEK faithfully but flips one byte of the
        // decrypted object envelope plaintext, proving unwrap_object independently recomputes and
        // enforces SHA-512(plaintext) == protected_envelope_digest.
        struct TamperingProtectedAead;
        impl AeadCipher for TamperingProtectedAead {
            fn seal(
                &self,
                key: &SecretBytes<32>,
                nonce: &[u8; 12],
                aad: &[u8],
                plaintext: &[u8],
            ) -> Result<(Vec<u8>, [u8; AEAD_TAG_LEN]), CustodyEnvelopeError> {
                TestAead.seal(key, nonce, aad, plaintext)
            }
            fn open(
                &self,
                key: &SecretBytes<32>,
                nonce: &[u8; 12],
                aad: &[u8],
                ciphertext: &[u8],
                tag: &[u8; AEAD_TAG_LEN],
            ) -> Result<SecretVec, CustodyEnvelopeError> {
                let pt = TestAead.open(key, nonce, aad, ciphertext, tag)?;
                let mut bytes = pt.as_slice().to_vec();
                if bytes.len() > 32
                    && let Some(first) = bytes.first_mut()
                {
                    *first ^= 0xFF;
                }
                Ok(SecretVec::new(bytes))
            }
        }

        let verified_env = build_verified_protected_envelope(
            ta,
            PayloadClass::EscrowSecret,
            b"protected-escrow-payload",
        )?;
        let protected_wrapped: WrappedStorageObject = ring.wrap_protected_envelope(
            &TestAead,
            &entropy,
            &ring_clock,
            "obj-protected-check",
            &verified_env,
            None,
        )?;
        assert_eq!(
            ring.unwrap_object(
                &TestAead,
                &protected_wrapped,
                "obj-protected-check",
                PayloadClass::EscrowSecret,
                1,
            )?
            .expose_bytes(),
            verified_env.canonical_bytes()
        );
        assert!(matches!(
            ring.unwrap_object(
                &TamperingProtectedAead,
                &protected_wrapped,
                "obj-protected-check",
                PayloadClass::EscrowSecret,
                1,
            ),
            Err(SecretsError::StorageIntegrityFailure(
                "unwrapped protected envelope plaintext does not match authenticated digest"
            ))
        ));
        Ok(())
    }

    #[test]
    fn strict_oid_name_tags_spki_key_lengths_serial_grammar_and_empty_version_ref() -> TestResult {
        // 1. Empty ?v= in SecretRef::parse reports canonical positive integer error.
        let err = SecretRef::parse(
            "secretref://openbao/0193a8b2-7c4d-7e01-8a9b-0123456789ab/db/creds?v=",
        )
        .err();
        assert_eq!(
            err,
            Some(SecretsError::InvalidSecretRef(
                "secret reference version must be a canonical positive integer"
            ))
        );

        // 2. Serial hex grammar rejects leading, trailing, consecutive, and mixed separators.
        for bad_serial in [
            ":0a:bc", "0a:bc:", "-0a-bc", "0a-bc-", "0a::bc", "0a--bc", "0a:bc-12", "0a-bc:12",
            ":", "-",
        ] {
            assert!(
                normalize_serial_hex(bad_serial).is_err(),
                "serial `{bad_serial}` must be rejected"
            );
        }
        assert_eq!(normalize_serial_hex("00:0A:bC")?, "abc");
        assert_eq!(normalize_serial_hex("00-0A-bC")?, "abc");
        assert_eq!(normalize_serial_hex("000abC")?, "abc");

        // 3. Algorithm-specific SPKI public key lengths enforced for Ed25519, ML-DSA-65, ML-DSA-87.
        assert_eq!(PkiSignatureAlgorithm::Ed25519.public_key_len(), 32);
        assert_eq!(PkiSignatureAlgorithm::MlDsa65.public_key_len(), 1_952);
        assert_eq!(PkiSignatureAlgorithm::MlDsa87.public_key_len(), 2_592);
        for (alg, wrong_len) in [
            (PkiSignatureAlgorithm::Ed25519, 31usize),
            (PkiSignatureAlgorithm::Ed25519, 33usize),
            (PkiSignatureAlgorithm::MlDsa65, 32usize),
            (PkiSignatureAlgorithm::MlDsa87, 32usize),
        ] {
            let bad_pk = vec![0x42u8; wrong_len];
            let (bad_csr, _) = build_pkcs10_csr_der_with_alg(
                alg,
                &bad_pk,
                &[
                    der_san_ext(&["spiffe://munio.example/ns/core/sa/keylen"], None),
                    der_eku_ext(&[CertEku::ClientAuth, CertEku::ServerAuth]),
                ],
                false,
            )?;
            assert!(
                parse_pkcs10_csr(&bad_csr).is_err(),
                "CSR with wrong key length {wrong_len} for {alg:?} must be rejected"
            );
        }

        // 4. OIDC verification key length check rejects mismatched key size at config construction.
        let ta = tenant_a()?;
        let role = principal("svc-oidc-keylen")?;
        let binding = WorkloadIdentityBinding::new(
            ta,
            role,
            BTreeSet::new(),
            default_test_non_pki_purposes(),
            default_test_prefixes(),
        )?;
        assert!(
            OidcIssuerTrustConfig::new(
                BTreeSet::from([String::from(TEST_OIDC_AUDIENCE)]),
                BTreeMap::from([(
                    String::from("bad-k"),
                    OidcVerificationKey {
                        algorithm: PkiSignatureAlgorithm::MlDsa65,
                        public_key_bytes: vec![0x11; 32],
                    },
                )]),
                BTreeMap::from([(String::from("sub"), binding)]),
                600,
            )
            .is_err()
        );

        // 5. Unsupported X.509 Name string tag (TeletexString 0x14) and non-minimal OID VLQ
        //    (0x80 leading continuation byte) are rejected by certificate parser.
        let teletex_dn = der_seq(&[der_tlv(
            0x31,
            &der_seq(&[der_oid(&[2, 5, 4, 3]), der_tlv(0x14, b"BadTeletexCN")]),
        )]);
        let bad_tag_tbs = der_seq(&[
            der_tlv(0xA0, &der_int(&[0x02])),
            der_int(&[0x01, 0x02]),
            der_alg(OID_ED25519),
            teletex_dn,
            der_seq(&[
                der_tlv(0x17, b"261201000000Z"),
                der_tlv(0x17, b"261201010000Z"),
            ]),
            der_seq(&[]),
            der_spki(&[0x33u8; 32]),
            der_tlv(
                0xA3,
                &der_seq(&[
                    der_key_usage_ext(0x80),
                    der_san_ext(&["spiffe://munio.example/ns/core/sa/tag"], None),
                    der_eku_ext(&[CertEku::ClientAuth, CertEku::ServerAuth]),
                ]),
            ),
        ]);
        let bad_tag_cert = der_seq(&[
            bad_tag_tbs,
            der_alg(OID_ED25519),
            der_bit_string(0, &[0x55; 64]),
        ]);
        assert!(parse_x509_v3_cert(&bad_tag_cert).is_err());

        // Non-minimal OID (leading 0x80 continuation byte in VLQ arc).
        let non_minimal_oid_dn = der_seq(&[der_tlv(
            0x31,
            &der_seq(&[
                der_tlv(0x06, &[0x55, 0x04, 0x80, 0x03]),
                der_tlv(0x0C, b"NonMinimalOidCN"),
            ]),
        )]);
        let bad_oid_tbs = der_seq(&[
            der_tlv(0xA0, &der_int(&[0x02])),
            der_int(&[0x01, 0x03]),
            der_alg(OID_ED25519),
            non_minimal_oid_dn,
            der_seq(&[
                der_tlv(0x17, b"261201000000Z"),
                der_tlv(0x17, b"261201010000Z"),
            ]),
            der_seq(&[]),
            der_spki(&[0x33u8; 32]),
            der_tlv(
                0xA3,
                &der_seq(&[
                    der_key_usage_ext(0x80),
                    der_san_ext(&["spiffe://munio.example/ns/core/sa/oid"], None),
                    der_eku_ext(&[CertEku::ClientAuth, CertEku::ServerAuth]),
                ]),
            ),
        ]);
        let bad_oid_cert = der_seq(&[
            bad_oid_tbs,
            der_alg(OID_ED25519),
            der_bit_string(0, &[0x55; 64]),
        ]);
        assert!(parse_x509_v3_cert(&bad_oid_cert).is_err());
        Ok(())
    }

    #[test]
    fn codec_spki_alignment_csr_key_usage_x509_name_and_transport_payload_limits()
    -> Result<(), Box<dyn std::error::Error>> {
        // 1. SPKI BIT STRING with non-zero unused bits (pk_unused = 1, trailing unused bit = 0)
        //    must fail closed even when the decoded payload matches the Ed25519 key length.
        let unaligned_spki = der_seq(&[der_alg(OID_ED25519), der_bit_string(1, &[0x32u8; 32])]);
        let valid_issuer_dn = der_seq(&[der_tlv(
            0x31,
            &der_seq(&[der_oid(&[2, 5, 4, 3]), der_tlv(0x0C, b"Munio Test CA")]),
        )]);
        let unaligned_spki_tbs = der_seq(&[
            der_tlv(0xA0, &der_int(&[0x02])),
            der_int(&[0x01, 0x04]),
            der_alg(OID_ED25519),
            valid_issuer_dn,
            der_seq(&[
                der_tlv(0x17, b"261201000000Z"),
                der_tlv(0x17, b"261201010000Z"),
            ]),
            der_seq(&[]),
            unaligned_spki,
            der_tlv(
                0xA3,
                &der_seq(&[
                    der_key_usage_ext(0x80),
                    der_san_ext(&["spiffe://munio.example/ns/core/sa/spki"], None),
                    der_eku_ext(&[CertEku::ClientAuth]),
                ]),
            ),
        ]);
        let unaligned_spki_cert = der_seq(&[
            unaligned_spki_tbs,
            der_alg(OID_ED25519),
            der_bit_string(0, &[0x55; 64]),
        ]);
        assert!(matches!(
            parse_x509_v3_cert(&unaligned_spki_cert),
            Err(SecretsError::PkiConstraintViolation(msg)) if msg.contains("byte-aligned")
        ));

        // 2. CSR KeyUsage must require digitalSignature (0x80) and forbid empty / keyCertSign / cRLSign.
        let pk = [0x44u8; 32];
        let csr_with_ku = |ku_ext: Vec<u8>| -> Result<Vec<u8>, Box<dyn std::error::Error>> {
            let exts = vec![
                ku_ext,
                der_san_ext(&["spiffe://munio.example/ns/core/sa/ku"], None),
                der_eku_ext(&[CertEku::ClientAuth]),
            ];
            let (der, _) = build_pkcs10_csr_der(&pk, &exts, false)?;
            Ok(der)
        };
        assert!(parse_pkcs10_csr(&csr_with_ku(der_key_usage_ext(0x80))?).is_ok());
        assert!(matches!(
            parse_pkcs10_csr(&csr_with_ku(der_key_usage_ext_raw(0, &[], true))?),
            Err(SecretsError::PkiConstraintViolation(msg)) if msg.contains("digitalSignature")
        ));
        assert!(matches!(
            parse_pkcs10_csr(&csr_with_ku(der_key_usage_ext(0x20))?),
            Err(SecretsError::PkiConstraintViolation(msg)) if msg.contains("digitalSignature")
        ));
        assert!(matches!(
            parse_pkcs10_csr(&csr_with_ku(der_key_usage_ext(0x84))?),
            Err(SecretsError::PkiConstraintViolation(msg)) if msg.contains("signature bits")
        ));
        assert!(matches!(
            parse_pkcs10_csr(&csr_with_ku(der_key_usage_ext(0x82))?),
            Err(SecretsError::PkiConstraintViolation(msg)) if msg.contains("signature bits")
        ));
        assert!(matches!(
            parse_pkcs10_csr(&csr_with_ku(der_key_usage_ext(0xA0))?),
            Err(SecretsError::PkiConstraintViolation(msg)) if msg.contains("signature bits")
        ));

        // 3. X.509 Name UTF8String rejects control characters (ASCII + C1) while allowing valid UTF-8,
        //    and IA5String enforces exact printable ASCII range 0x20..=0x7E.
        let cert_with_dn = |val_tag: u8, val_bytes: &[u8]| -> Vec<u8> {
            let dn = der_seq(&[der_tlv(
                0x31,
                &der_seq(&[
                    der_tlv(0x06, &[0x55, 0x04, 0x03]),
                    der_tlv(val_tag, val_bytes),
                ]),
            )]);
            let tbs = der_seq(&[
                der_tlv(0xA0, &der_int(&[0x02])),
                der_int(&[0x01, 0x05]),
                der_alg(OID_ED25519),
                dn,
                der_seq(&[
                    der_tlv(0x17, b"261201000000Z"),
                    der_tlv(0x17, b"261201010000Z"),
                ]),
                der_seq(&[]),
                der_spki(&[0x33u8; 32]),
                der_tlv(
                    0xA3,
                    &der_seq(&[
                        der_basic_constraints_ext(false, None),
                        der_key_usage_ext(0x80),
                        der_san_ext(&["spiffe://munio.example/ns/core/sa/dn"], None),
                        der_eku_ext(&[CertEku::ClientAuth, CertEku::ServerAuth]),
                    ]),
                ),
            ]);
            der_seq(&[tbs, der_alg(OID_ED25519), der_bit_string(0, &[0x55; 64])])
        };
        assert!(parse_x509_v3_cert(&cert_with_dn(0x0C, "Hôpital-01".as_bytes())).is_ok());
        for bad_utf8 in [
            b"Bad\x00CN".as_slice(),
            b"Bad\nCN".as_slice(),
            b"Bad\x7FCN".as_slice(),
            "Bad\u{0085}CN".as_bytes(),
        ] {
            assert!(matches!(
                parse_x509_v3_cert(&cert_with_dn(0x0C, bad_utf8)),
                Err(SecretsError::PkiConstraintViolation(msg)) if msg.contains("UTF8String")
            ));
        }
        assert!(parse_x509_v3_cert(&cert_with_dn(0x16, b" ~")).is_ok());
        for bad_ia5 in [
            b"Bad\x00IA5".as_slice(),
            b"Bad\x1FIA5".as_slice(),
            b"Bad\x7FIA5".as_slice(),
        ] {
            assert!(matches!(
                parse_x509_v3_cert(&cert_with_dn(0x16, bad_ia5)),
                Err(SecretsError::PkiConstraintViolation(msg)) if msg.contains("IA5String")
            ));
        }

        // 4. SecretTransportPayload and extract_kv_v2_secret_from_bytes enforce exact 4 MiB ceiling
        //    and skip unknown JSON string values cleanly via prescan without heap-copying.
        assert!(
            SecretTransportPayload::new(vec![b' '; MAX_SECRET_TRANSPORT_PAYLOAD_BYTES]).is_ok()
        );
        assert!(matches!(
            SecretTransportPayload::new(vec![b' '; MAX_SECRET_TRANSPORT_PAYLOAD_BYTES + 1]),
            Err(SecretsError::TransportFailure(msg)) if msg.contains("maximum allowed size")
        ));
        let base_kv = br#"{"ignored":"esc\"\\\u0041","data":{"data":{"value":"ok-secret"},"metadata":{"version":1,"destroyed":false,"deletion_time":""}}}"#;
        let mut exact_max_kv = Vec::with_capacity(MAX_SECRET_TRANSPORT_PAYLOAD_BYTES);
        exact_max_kv.extend_from_slice(base_kv);
        exact_max_kv.resize(MAX_SECRET_TRANSPORT_PAYLOAD_BYTES, b' ');
        let parsed_exact = extract_kv_v2_secret_from_bytes(&exact_max_kv, Some(1), TEST_ISSUED_AT)?;
        assert_eq!(parsed_exact.expose_bytes(), b"ok-secret");
        exact_max_kv.push(b' ');
        assert!(matches!(
            extract_kv_v2_secret_from_bytes(&exact_max_kv, Some(1), TEST_ISSUED_AT),
            Err(SecretsError::TransportFailure(msg)) if msg.contains("maximum allowed size")
        ));
        let bad_ignored_str = br#"{"ignored":"bad\x01","data":{"data":{"value":"ok-secret"},"metadata":{"version":1,"destroyed":false,"deletion_time":""}}}"#;
        assert!(extract_kv_v2_secret_from_bytes(bad_ignored_str, Some(1), TEST_ISSUED_AT).is_err());
        Ok(())
    }

    #[test]
    fn reserved_tenant_headroom_enforces_wrap_store_and_verifier_isolation() -> TestResult {
        let ta = tenant_a()?;
        let tb = tenant_b()?;
        let tc = TenantId::parse("01950000-0000-7000-8000-00000000000c")?;
        let nil_tenant = TenantId::parse("00000000-0000-0000-0000-000000000000")?;
        let issuer_a = principal("svc-res-iss-a")?;
        let issuer_b = principal("svc-res-iss-b")?;
        let consumer_a = principal("svc-res-con-a")?;
        let consumer_b = principal("svc-res-con-b")?;
        let clock = AtomicClock::new(TEST_ISSUED_AT);
        let entropy = CounterEntropy::new(0x5B);

        // 1. InMemoryWrapStore reserved tenant headroom (max_entries=3, per_tenant=2).
        let mut wrap_store =
            InMemoryWrapStore::with_max_entries(&clock, 3)?.with_max_entries_per_tenant(2)?;
        assert_eq!(wrap_store.reserved_tenant_count(), 0);
        assert!(matches!(
            wrap_store.reserve_tenant(nil_tenant.clone()),
            Err(SecretsError::AuthPolicyViolation(msg)) if msg.contains("nil")
        ));
        wrap_store.reserve_tenant(ta.clone())?;
        // Idempotent re-reservation does not double-count capacity.
        wrap_store.reserve_tenant(ta.clone())?;
        assert_eq!(wrap_store.reserved_tenant_count(), 1);
        // Reserving a second tenant would require 4 > 3 aggregate slots -> fail closed.
        assert!(matches!(
            wrap_store.reserve_tenant(tb.clone()),
            Err(SecretsError::AuthPolicyViolation(msg)) if msg.contains("exceeds max_entries")
        ));

        let mut helper_verifier = CryptographicWorkloadVerifier::new(
            &HmacSignatureVerifier,
            &wrap_store,
            Arc::new(clock.clone()),
        );
        let helper_policy_a = AppRoleBootstrap::new(
            ta.clone(),
            issuer_a.clone(),
            consumer_a.clone(),
            300,
            1,
            600,
            BTreeSet::from([String::from("10.50.0.0/24")]),
        )?;
        let helper_policy_b = AppRoleBootstrap::new(
            tb.clone(),
            issuer_b.clone(),
            consumer_b.clone(),
            300,
            1,
            600,
            BTreeSet::from([String::from("10.51.0.0/24")]),
        )?;
        helper_verifier.register_approle_identity(
            helper_policy_a,
            BTreeSet::from([ParsedSpiffeId::parse(
                "spiffe://munio.example/ns/core/sa/wrap-a",
            )?]),
            default_test_purposes(),
            default_test_prefixes(),
        )?;
        helper_verifier.register_approle_identity(
            helper_policy_b,
            BTreeSet::from([ParsedSpiffeId::parse(
                "spiffe://munio.example/ns/core/sa/wrap-b",
            )?]),
            default_test_purposes(),
            default_test_prefixes(),
        )?;
        let boot_a = authorize_test_bootstrap_issuer(
            &mut helper_verifier,
            &ta,
            &issuer_a,
            &consumer_a,
            &clock,
        )?;
        let boot_b = authorize_test_bootstrap_issuer(
            &mut helper_verifier,
            &tb,
            &issuer_b,
            &consumer_b,
            &clock,
        )?;
        // Unreserved tenant B can take 1 shared slot, but its 2nd wrap is blocked to protect
        // reserved tenant A's 2 guaranteed slots.
        let _tb_wrap_1 = boot_b.issue_wrapped_token(
            &wrap_store,
            &entropy,
            consumer_b.clone(),
            &clock,
            60,
            SecretMaterial::new(b"tb-slot-1".to_vec())?,
        )?;
        assert!(matches!(
            boot_b.issue_wrapped_token(
                &wrap_store,
                &entropy,
                consumer_b.clone(),
                &clock,
                60,
                SecretMaterial::new(b"tb-slot-2".to_vec())?,
            ),
            Err(SecretsError::AuthPolicyViolation(
                "authoritative wrap store capacity limit reached"
            ))
        ));
        // Reserved tenant A still consumes both of its reserved slots cleanly.
        let _ta_wrap_1 = boot_a.issue_wrapped_token(
            &wrap_store,
            &entropy,
            consumer_a.clone(),
            &clock,
            60,
            SecretMaterial::new(b"ta-slot-1".to_vec())?,
        )?;
        let _ta_wrap_2 = boot_a.issue_wrapped_token(
            &wrap_store,
            &entropy,
            consumer_a.clone(),
            &clock,
            60,
            SecretMaterial::new(b"ta-slot-2".to_vec())?,
        )?;
        assert_eq!(wrap_store.entry_count()?, 3);
        drop(boot_a);
        drop(boot_b);
        drop(helper_verifier);
        assert!(wrap_store.unreserve_tenant(&ta));
        assert!(!wrap_store.unreserve_tenant(&ta));
        assert_eq!(wrap_store.reserved_tenant_count(), 0);

        // 2. CryptographicWorkloadVerifier reserve_tenant_capacity error branches across all 3 tables.
        let fresh_wrap_store = InMemoryWrapStore::new(&clock);
        let mut v_oidc_cap = CryptographicWorkloadVerifier::new(
            &HmacSignatureVerifier,
            &fresh_wrap_store,
            Arc::new(clock.clone()),
        )
        .with_max_oidc_jti_entries(2)?
        .with_max_oidc_jti_entries_per_tenant(2)?;
        let shared_oidc_cfg = OidcIssuerTrustConfig::new(
            BTreeSet::from([String::from(TEST_OIDC_AUDIENCE)]),
            BTreeMap::from([(
                String::from(TEST_OIDC_KID),
                OidcVerificationKey {
                    algorithm: PkiSignatureAlgorithm::Ed25519,
                    public_key_bytes: TEST_OIDC_PK.to_vec(),
                },
            )]),
            BTreeMap::from([
                (
                    String::from("sub-ta"),
                    WorkloadIdentityBinding::new(
                        ta.clone(),
                        issuer_a.clone(),
                        BTreeSet::new(),
                        default_test_non_pki_purposes(),
                        default_test_prefixes(),
                    )?,
                ),
                (
                    String::from("sub-tb"),
                    WorkloadIdentityBinding::new(
                        tb.clone(),
                        issuer_b.clone(),
                        BTreeSet::new(),
                        default_test_non_pki_purposes(),
                        default_test_prefixes(),
                    )?,
                ),
            ]),
            3_600,
        )?;
        v_oidc_cap.register_oidc_issuer("https://shared-cap.munio.example", shared_oidc_cfg)?;
        assert!(matches!(
            v_oidc_cap.reserve_tenant_capacity(nil_tenant),
            Err(SecretsError::AuthPolicyViolation(msg)) if msg.contains("nil")
        ));
        v_oidc_cap.reserve_tenant_capacity(ta.clone())?;
        v_oidc_cap.reserve_tenant_capacity(ta.clone())?;
        assert_eq!(v_oidc_cap.reserved_tenant_capacity_count(), 1);
        assert!(matches!(
            v_oidc_cap.reserve_tenant_capacity(tb.clone()),
            Err(SecretsError::AuthPolicyViolation(msg)) if msg.contains("max_oidc_jti_entries")
        ));
        assert!(v_oidc_cap.unreserve_tenant_capacity(&ta));
        assert!(!v_oidc_cap.unreserve_tenant_capacity(&ta));
        assert_eq!(v_oidc_cap.reserved_tenant_capacity_count(), 0);

        let mut v_approle_cap = CryptographicWorkloadVerifier::new(
            &HmacSignatureVerifier,
            &fresh_wrap_store,
            Arc::new(clock.clone()),
        )
        .with_max_approle_secret_ids(2)?
        .with_max_approle_secret_ids_per_tenant(2)?;
        v_approle_cap.reserve_tenant_capacity(ta.clone())?;
        assert!(matches!(
            v_approle_cap.reserve_tenant_capacity(tb.clone()),
            Err(SecretsError::AuthPolicyViolation(msg)) if msg.contains("max_approle_secret_ids")
        ));

        let mut v_pop_cap = CryptographicWorkloadVerifier::new(
            &HmacSignatureVerifier,
            &fresh_wrap_store,
            Arc::new(clock.clone()),
        )
        .with_max_pop_challenges(2)?
        .with_max_pop_challenges_per_tenant(2)?;
        v_pop_cap.reserve_tenant_capacity(ta.clone())?;
        assert!(matches!(
            v_pop_cap.reserve_tenant_capacity(tb.clone()),
            Err(SecretsError::AuthPolicyViolation(msg)) if msg.contains("max_pop_challenges")
        ));

        // 3. Active headroom protection across AppRole SecretID, OIDC JTI, and SPIFFE PoP.
        let mut verifier = CryptographicWorkloadVerifier::new(
            &HmacSignatureVerifier,
            &fresh_wrap_store,
            Arc::new(clock.clone()),
        )
        .with_max_approle_secret_ids(3)?
        .with_max_approle_secret_ids_per_tenant(2)?
        .with_max_oidc_jti_entries(3)?
        .with_max_oidc_jti_entries_per_tenant(2)?
        .with_max_pop_challenges(3)?
        .with_max_pop_challenges_per_tenant(2)?;
        verifier.reserve_tenant_capacity(ta.clone())?;

        // 3a. AppRole SecretID headroom: unreserved tenant B gets 1 shared slot, 2nd blocked,
        //     reserved tenant A gets both reserved slots.
        let (ca_pem, ca_fp) = test_issuing_ca()?;
        verifier.register_spiffe_trust_domain(
            "munio.example",
            SpiffeTrustDomainConfig::new(
                ca_fp,
                BTreeSet::from([PkiSignatureAlgorithm::Ed25519]),
                BTreeSet::from([String::from("/ns/core")]),
                3_600,
            )?,
        )?;
        let spiffe_a_uri = "spiffe://munio.example/ns/core/sa/res-a";
        let spiffe_b_uri = "spiffe://munio.example/ns/core/sa/res-b";
        let spiffe_a = ParsedSpiffeId::parse(spiffe_a_uri)?;
        let spiffe_b = ParsedSpiffeId::parse(spiffe_b_uri)?;
        verifier.register_spiffe_identity(
            spiffe_a.clone(),
            ta.clone(),
            issuer_a.clone(),
            default_test_purposes(),
            default_test_prefixes(),
        )?;
        verifier.register_spiffe_identity(
            spiffe_b.clone(),
            tb.clone(),
            issuer_b.clone(),
            default_test_purposes(),
            default_test_prefixes(),
        )?;
        let policy_a = AppRoleBootstrap::new(
            ta.clone(),
            issuer_a.clone(),
            consumer_a.clone(),
            300,
            1,
            600,
            BTreeSet::from([String::from("10.50.0.0/24")]),
        )?;
        let policy_b = AppRoleBootstrap::new(
            tb.clone(),
            issuer_b.clone(),
            consumer_b.clone(),
            300,
            1,
            600,
            BTreeSet::from([String::from("10.51.0.0/24")]),
        )?;
        verifier.register_approle_identity(
            policy_a,
            BTreeSet::from([spiffe_a]),
            default_test_purposes(),
            default_test_prefixes(),
        )?;
        verifier.register_approle_identity(
            policy_b,
            BTreeSet::from([spiffe_b]),
            default_test_purposes(),
            default_test_prefixes(),
        )?;
        let leaf_a_pem = build_x509_v3_cert_pem(
            &[0x61, 0x01],
            0x17,
            b"261130235900Z",
            0x17,
            b"261201010000Z",
            &[0x61; 32],
            &[
                der_basic_constraints_ext(false, None),
                der_key_usage_ext(0x80),
                der_eku_ext(&[CertEku::ServerAuth, CertEku::ClientAuth]),
                der_san_ext(&[spiffe_a_uri], None),
            ],
        );
        let leaf_b_pem = build_x509_v3_cert_pem(
            &[0x62, 0x01],
            0x17,
            b"261130235900Z",
            0x17,
            b"261201010000Z",
            &[0x62; 32],
            &[
                der_basic_constraints_ext(false, None),
                der_key_usage_ext(0x80),
                der_eku_ext(&[CertEku::ServerAuth, CertEku::ClientAuth]),
                der_san_ext(&[spiffe_b_uri], None),
            ],
        );
        // 3b. SPIFFE PoP headroom: tenant B consumes 1 shared slot, 2nd is blocked by reserved
        //     headroom for tenant A; tenant A consumes both of its reserved slots.
        let (_cb1, pop_b1) = sign_spiffe_pop(&verifier, &entropy, &leaf_b_pem, &clock, [0xB1; 32])?;
        let auth_b = verifier.authenticate(
            WorkloadIdentityCredential::SpiffeX509Svid {
                leaf_cert_pem: &leaf_b_pem,
                ca_chain_pem: std::slice::from_ref(&ca_pem),
                proof_of_possession: pop_b1.as_proof(),
                observed_channel_binding: pop_b1.channel_binding,
            },
            tb.clone(),
            issuer_b.clone(),
        )?;
        let (_cb2, pop_b2) = sign_spiffe_pop(&verifier, &entropy, &leaf_b_pem, &clock, [0xB2; 32])?;
        assert!(matches!(
            verifier.authenticate(
                WorkloadIdentityCredential::SpiffeX509Svid {
                    leaf_cert_pem: &leaf_b_pem,
                    ca_chain_pem: std::slice::from_ref(&ca_pem),
                    proof_of_possession: pop_b2.as_proof(),
                    observed_channel_binding: pop_b2.channel_binding,
                },
                tb.clone(),
                issuer_b.clone(),
            ),
            Err(SecretsError::AuthPolicyViolation(
                "SPIFFE proof-of-possession replay table capacity limit reached"
            ))
        ));
        let (_ca1, pop_a1) = sign_spiffe_pop(&verifier, &entropy, &leaf_a_pem, &clock, [0xA1; 32])?;
        let auth_a1 = verifier.authenticate(
            WorkloadIdentityCredential::SpiffeX509Svid {
                leaf_cert_pem: &leaf_a_pem,
                ca_chain_pem: std::slice::from_ref(&ca_pem),
                proof_of_possession: pop_a1.as_proof(),
                observed_channel_binding: pop_a1.channel_binding,
            },
            ta.clone(),
            issuer_a.clone(),
        )?;
        let (_ca2, pop_a2) = sign_spiffe_pop(&verifier, &entropy, &leaf_a_pem, &clock, [0xA2; 32])?;
        let _auth_a2 = verifier.authenticate(
            WorkloadIdentityCredential::SpiffeX509Svid {
                leaf_cert_pem: &leaf_a_pem,
                ca_chain_pem: std::slice::from_ref(&ca_pem),
                proof_of_possession: pop_a2.as_proof(),
                observed_channel_binding: pop_a2.channel_binding,
            },
            ta.clone(),
            issuer_a.clone(),
        )?;
        assert_eq!(verifier.pop_consumed_nonce_count()?, 3);

        // AppRole SecretID headroom check using authorized bootstrap issuers.
        let trusted_a = verifier.authorize_bootstrap_issuer(auth_a1, &consumer_a)?;
        let trusted_b = verifier.authorize_bootstrap_issuer(auth_b, &consumer_b)?;
        let _sid_b1 = verifier.issue_approle_secret_id(&trusted_b, &consumer_b, &entropy, 60)?;
        assert!(matches!(
            verifier.issue_approle_secret_id(&trusted_b, &consumer_b, &entropy, 60),
            Err(SecretsError::AuthPolicyViolation(
                "AppRole SecretID registry capacity limit reached"
            ))
        ));
        let _sid_a1 = verifier.issue_approle_secret_id(&trusted_a, &consumer_a, &entropy, 60)?;
        let _sid_a2 = verifier.issue_approle_secret_id(&trusted_a, &consumer_a, &entropy, 60)?;

        // 3c. OIDC JTI headroom: shared issuer serving both tenant A (reserved) and tenant B.
        let oidc_key = vec![0xD1u8; 32];
        let oidc_iss = "https://shared-iss.munio.example";
        let binding_a = WorkloadIdentityBinding::new(
            ta.clone(),
            consumer_a.clone(),
            BTreeSet::new(),
            default_test_non_pki_purposes(),
            default_test_prefixes(),
        )?;
        let binding_b = WorkloadIdentityBinding::new(
            tb.clone(),
            consumer_b.clone(),
            BTreeSet::new(),
            default_test_non_pki_purposes(),
            default_test_prefixes(),
        )?;
        let binding_c = WorkloadIdentityBinding::new(
            tc.clone(),
            principal("svc-res-con-c")?,
            BTreeSet::new(),
            default_test_non_pki_purposes(),
            default_test_prefixes(),
        )?;
        verifier.register_oidc_issuer(
            oidc_iss,
            OidcIssuerTrustConfig::new(
                BTreeSet::from([String::from(TEST_OIDC_AUDIENCE)]),
                BTreeMap::from([(
                    String::from("k1"),
                    OidcVerificationKey {
                        algorithm: PkiSignatureAlgorithm::Ed25519,
                        public_key_bytes: oidc_key.clone(),
                    },
                )]),
                BTreeMap::from([
                    (String::from("sub-a"), binding_a),
                    (String::from("sub-b"), binding_b),
                    (String::from("sub-c"), binding_c),
                ]),
                300,
            )?,
        )?;
        let mint_sub_jwt = |sub: &str, jti: &str| -> String {
            build_signed_oidc_jwt_raw(
                r#"{"alg":"EdDSA","kid":"k1","typ":"JWT"}"#,
                &format!(
                    r#"{{"iss":"{oidc_iss}","sub":"{sub}","aud":"{TEST_OIDC_AUDIENCE}","jti":"{jti}","iat":{},"exp":{}}}"#,
                    TEST_ISSUED_AT,
                    TEST_ISSUED_AT + 60,
                ),
                PkiSignatureAlgorithm::Ed25519,
                &oidc_key,
                false,
            )
        };
        let jwt_b1 = mint_sub_jwt("sub-b", "jti-res-b1");
        let _ = verifier.authenticate(
            WorkloadIdentityCredential::OidcJwt {
                compact_jws: &jwt_b1,
                expected_audience: TEST_OIDC_AUDIENCE,
            },
            tb.clone(),
            consumer_b.clone(),
        )?;
        let jwt_b2 = mint_sub_jwt("sub-b", "jti-res-b2");
        assert!(matches!(
            verifier.authenticate(
                WorkloadIdentityCredential::OidcJwt {
                    compact_jws: &jwt_b2,
                    expected_audience: TEST_OIDC_AUDIENCE,
                },
                tb,
                consumer_b,
            ),
            Err(SecretsError::AuthPolicyViolation(
                "OIDC JWT replay cache capacity limit reached for issuer"
            ))
        ));
        for jti in ["jti-res-a1", "jti-res-a2"] {
            let jwt_a = mint_sub_jwt("sub-a", jti);
            let _ = verifier.authenticate(
                WorkloadIdentityCredential::OidcJwt {
                    compact_jws: &jwt_a,
                    expected_audience: TEST_OIDC_AUDIENCE,
                },
                ta.clone(),
                consumer_a.clone(),
            )?;
        }
        // Unreserved tenant C is also blocked when table is at aggregate capacity.
        let jwt_c1 = mint_sub_jwt("sub-c", "jti-res-c1");
        assert!(matches!(
            verifier.authenticate(
                WorkloadIdentityCredential::OidcJwt {
                    compact_jws: &jwt_c1,
                    expected_audience: TEST_OIDC_AUDIENCE,
                },
                tc,
                principal("svc-res-con-c")?,
            ),
            Err(SecretsError::AuthPolicyViolation(
                "OIDC JWT replay cache capacity limit reached for issuer"
            ))
        ));
        Ok(())
    }

    #[test]
    fn storage_rotation_freshness_floor_ceremony_and_restore_timestamp_invariants() -> TestResult {
        let ta = tenant_a()?;
        let entropy = CounterEntropy::new(0x88);
        let sig_suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let clock = AtomicClock::new(TEST_ISSUED_AT);

        // 1. Subject encoder validation errors for destruction and min-decryption floor ceremonies,
        //    plus approval capacity constant and MinDecryptionFloorApproval::validate boundaries.
        assert_eq!(
            crate::storage::MAX_CONSUMED_APPROVAL_IDS,
            crate::storage::MAX_KEK_VERSIONS * 2
        );
        assert_eq!(crate::storage::MAX_CONSUMED_APPROVAL_IDS, 20_000);
        let nil_tenant = TenantId::parse("00000000-0000-0000-0000-000000000000")?;
        let max_ttl = crate::storage::MAX_KEY_DESTRUCTION_APPROVAL_TTL_SECS;
        let test_genesis_fp = Sha256Digest::from_bytes([0x42; 32]);
        assert!(matches!(
            encode_min_decryption_floor_approval_subject(
                &nil_tenant,
                TEST_RING_INSTANCE_ID,
                test_genesis_fp,
                "storage/fresh",
                1,
                2,
                "chg-fl-nil",
                TEST_ISSUED_AT,
                TEST_ISSUED_AT + 60,
            ),
            Err(SecretsError::KeyRetirementUnapproved(_))
        ));
        assert!(matches!(
            encode_min_decryption_floor_approval_subject(
                &ta,
                TEST_RING_INSTANCE_ID,
                test_genesis_fp,
                "storage/fresh",
                0,
                2,
                "chg-fl-zero",
                TEST_ISSUED_AT,
                TEST_ISSUED_AT + 60,
            ),
            Err(SecretsError::KeyRetirementUnapproved(_))
        ));
        assert!(matches!(
            encode_min_decryption_floor_approval_subject(
                &ta,
                TEST_RING_INSTANCE_ID,
                test_genesis_fp,
                "storage/fresh",
                2,
                2,
                "chg-fl-eq",
                TEST_ISSUED_AT,
                TEST_ISSUED_AT + 60,
            ),
            Err(SecretsError::KeyRetirementUnapproved(_))
        ));
        assert!(
            encode_min_decryption_floor_approval_subject(
                &ta,
                TEST_RING_INSTANCE_ID,
                test_genesis_fp,
                "storage/fresh",
                1,
                2,
                "chg-fl-exact-ttl",
                TEST_ISSUED_AT,
                TEST_ISSUED_AT + max_ttl,
            )
            .is_ok()
        );
        assert!(matches!(
            encode_min_decryption_floor_approval_subject(
                &ta,
                TEST_RING_INSTANCE_ID,
                test_genesis_fp,
                "storage/fresh",
                1,
                2,
                "chg-fl-over-ttl",
                TEST_ISSUED_AT,
                TEST_ISSUED_AT + max_ttl + 1,
            ),
            Err(SecretsError::KeyRetirementUnapproved(_))
        ));
        assert!(matches!(
            encode_key_destruction_approval_subject(
                &ta,
                "../bad-ring",
                test_genesis_fp,
                "storage/fresh",
                1,
                2,
                "chg-bad-1",
                TEST_ISSUED_AT,
                TEST_ISSUED_AT + 60,
                true,
                true,
            ),
            Err(SecretsError::KeyRetirementUnapproved(msg)) if msg.contains("ring_instance_id")
        ));
        assert!(matches!(
            encode_key_destruction_approval_subject(
                &ta,
                TEST_RING_INSTANCE_ID,
                test_genesis_fp,
                "../bad-key",
                1,
                2,
                "chg-bad-2",
                TEST_ISSUED_AT,
                TEST_ISSUED_AT + 60,
                true,
                true,
            ),
            Err(SecretsError::KeyRetirementUnapproved(msg)) if msg.contains("key_name")
        ));
        assert!(matches!(
            encode_key_destruction_approval_subject(
                &ta,
                TEST_RING_INSTANCE_ID,
                test_genesis_fp,
                "storage/fresh",
                1,
                2,
                "chg-bad-3",
                TEST_ISSUED_AT,
                TEST_ISSUED_AT,
                true,
                true,
            ),
            Err(SecretsError::KeyRetirementUnapproved(_))
        ));
        assert!(matches!(
            encode_min_decryption_floor_approval_subject(
                &ta,
                "../bad-ring",
                test_genesis_fp,
                "storage/fresh",
                1,
                2,
                "chg-fl-bad-1",
                TEST_ISSUED_AT,
                TEST_ISSUED_AT + 60,
            ),
            Err(SecretsError::KeyRetirementUnapproved(msg)) if msg.contains("ring_instance_id")
        ));
        assert!(matches!(
            encode_min_decryption_floor_approval_subject(
                &ta,
                TEST_RING_INSTANCE_ID,
                test_genesis_fp,
                "../bad-key",
                1,
                2,
                "chg-fl-bad-2",
                TEST_ISSUED_AT,
                TEST_ISSUED_AT + 60,
            ),
            Err(SecretsError::KeyRetirementUnapproved(msg)) if msg.contains("key_name")
        ));
        assert!(matches!(
            encode_min_decryption_floor_approval_subject(
                &ta,
                TEST_RING_INSTANCE_ID,
                test_genesis_fp,
                "storage/fresh",
                1,
                2,
                "chg-fl-bad-3",
                TEST_ISSUED_AT,
                TEST_ISSUED_AT,
            ),
            Err(SecretsError::KeyRetirementUnapproved(_))
        ));

        // 2. Rotation freshness accessors and fail-closed enforcement on wrap / rewrap / reencrypt / rotate.
        let period_secs = 1_000u64;
        let mut ring = StorageKekRing::new(
            ta.clone(),
            TEST_RING_INSTANCE_ID,
            "storage/fresh",
            Box::new(SecretBytes::from_array([0x31; 32])),
            StorageEncryptionControls::standard(period_secs),
            test_governance_trust_root("gov-k", 0x77)?,
            &clock,
        )?;
        assert_eq!(ring.active_version_activated_at_secs(), TEST_ISSUED_AT);
        assert_eq!(
            ring.active_version_rotation_due_at_secs(),
            TEST_ISSUED_AT + period_secs
        );
        assert_eq!(ring.version_activated_at_secs(1), Some(TEST_ISSUED_AT));
        assert_eq!(ring.version_activated_at_secs(99), None);
        assert!(!ring.is_rotation_due(&FixedClock::new(TEST_ISSUED_AT + period_secs - 1)));

        // Succeeds at exact due - 1 boundary.
        clock.set(TEST_ISSUED_AT + period_secs - 1);
        let obj_v1 = ring.wrap_unprotected_object(
            &TestAead,
            &entropy,
            &clock,
            "obj-fresh",
            PayloadClass::Unprotected,
            b"before-deadline",
            None,
        )?;
        // Regressed clock (< active_activated_at_secs) fails closed on wrap, rewrap, reencrypt, and rotate.
        let regressed = FixedClock::new(TEST_ISSUED_AT - 1);
        assert!(matches!(
            ring.wrap_unprotected_object(
                &TestAead,
                &entropy,
                &regressed,
                "obj-reg",
                PayloadClass::Unprotected,
                b"regressed",
                None,
            ),
            Err(SecretsError::StorageConfigurationError(msg)) if msg.contains("regressed")
        ));
        assert!(matches!(
            ring.rewrap_dek(
                &TestAead,
                &entropy,
                &regressed,
                &obj_v1,
                "obj-fresh",
                PayloadClass::Unprotected,
                1,
            ),
            Err(SecretsError::StorageConfigurationError(msg)) if msg.contains("regressed")
        ));
        assert!(matches!(
            ring.reencrypt_object(
                &TestAead,
                &entropy,
                &regressed,
                &obj_v1,
                "obj-fresh",
                PayloadClass::Unprotected,
                1,
            ),
            Err(SecretsError::StorageConfigurationError(msg)) if msg.contains("regressed")
        ));
        assert!(matches!(
            ring.rotate(Box::new(SecretBytes::from_array([0x32; 32])), &regressed),
            Err(SecretsError::StorageConfigurationError(msg)) if msg.contains("regressed")
        ));

        // At exact rotation deadline (activated_at + period_secs), is_rotation_due becomes true
        // and wrap / rewrap / reencrypt fail closed with KeyRotationRequired(1), while rotate
        // succeeds and advances the deadline.
        let due_clock = FixedClock::new(TEST_ISSUED_AT + period_secs);
        assert!(ring.is_rotation_due(&due_clock));
        assert_eq!(
            ring.wrap_unprotected_object(
                &TestAead,
                &entropy,
                &due_clock,
                "obj-overdue",
                PayloadClass::Unprotected,
                b"overdue",
                None,
            )
            .err(),
            Some(SecretsError::KeyRotationRequired(1))
        );
        assert_eq!(
            ring.rewrap_dek(
                &TestAead,
                &entropy,
                &due_clock,
                &obj_v1,
                "obj-fresh",
                PayloadClass::Unprotected,
                1,
            )
            .err(),
            Some(SecretsError::KeyRotationRequired(1))
        );
        assert_eq!(
            ring.reencrypt_object(
                &TestAead,
                &entropy,
                &due_clock,
                &obj_v1,
                "obj-fresh",
                PayloadClass::Unprotected,
                1,
            )
            .err(),
            Some(SecretsError::KeyRotationRequired(1))
        );
        assert_eq!(
            ring.rotate(Box::new(SecretBytes::from_array([0x32; 32])), &due_clock)?,
            2
        );
        assert_eq!(
            ring.active_version_activated_at_secs(),
            TEST_ISSUED_AT + period_secs
        );
        assert_eq!(
            ring.active_version_rotation_due_at_secs(),
            TEST_ISSUED_AT + 2 * period_secs
        );
        assert_eq!(ring.version_activated_at_secs(1), Some(TEST_ISSUED_AT));
        assert_eq!(
            ring.version_activated_at_secs(2),
            Some(TEST_ISSUED_AT + period_secs)
        );
        let obj_v2 = ring.rewrap_dek(
            &TestAead,
            &entropy,
            &due_clock,
            &obj_v1,
            "obj-fresh",
            PayloadClass::Unprotected,
            1,
        )?;
        assert_eq!(obj_v2.kek_version(), 2);

        // 3. set_min_decryption_version rejects out-of-window authority nesting, wrong subject,
        //    and corrupted approval signature fail-closed without consuming approval IDs.
        let (approver_sk, approver_pk) = test_cosign_keypair(sig_suite, "fl-cer", 0x78);
        let authority = build_destruction_authority(ta.clone(), sig_suite, approver_pk, 0x77)?;
        let out_of_window = sign_min_decryption_floor_approval(
            &ta,
            TEST_RING_INSTANCE_ID,
            ring.ring_genesis_fingerprint(),
            "storage/fresh",
            1,
            2,
            "chg-fl-out-window",
            authority.issued_at_unix_secs() - 1,
            authority.issued_at_unix_secs() + 3_600,
            &approver_sk,
        )?;
        assert!(matches!(
            ring.set_min_decryption_version(
                2,
                &out_of_window,
                CryptoProfile::HybridDefenseInDepth,
                sig_suite,
                0,
                None,
                None,
                None,
                &authority,
                1,
                &HmacSignatureVerifier,
                &due_clock,
            ),
            Err(SecretsError::KeyRetirementUnapproved(msg)) if msg.contains("outside authority")
        ));
        let wrong_subject = sign_min_decryption_floor_approval(
            &ta,
            TEST_RING_INSTANCE_ID,
            ring.ring_genesis_fingerprint(),
            "storage/other-ring",
            1,
            2,
            "chg-fl-wrong-sub",
            TEST_ISSUED_AT,
            TEST_ISSUED_AT + 3_600,
            &approver_sk,
        )?;
        assert!(matches!(
            ring.set_min_decryption_version(
                2,
                &wrong_subject,
                CryptoProfile::HybridDefenseInDepth,
                sig_suite,
                0,
                None,
                None,
                None,
                &authority,
                1,
                &HmacSignatureVerifier,
                &due_clock,
            ),
            Err(SecretsError::KeyRetirementUnapproved(msg)) if msg.contains("subject")
        ));
        let (wrong_approver_sk, _) = test_cosign_keypair(sig_suite, "fl-wrong", 0x79);
        let bad_sig_approval = sign_min_decryption_floor_approval(
            &ta,
            TEST_RING_INSTANCE_ID,
            ring.ring_genesis_fingerprint(),
            "storage/fresh",
            1,
            2,
            "chg-fl-bad-sig",
            TEST_ISSUED_AT,
            TEST_ISSUED_AT + 3_600,
            &wrong_approver_sk,
        )?;
        // Direct MinDecryptionFloorApproval::validate boundary checks.
        let mut max_ttl_approval = bad_sig_approval.clone();
        max_ttl_approval.expires_at_secs = max_ttl_approval.issued_at_secs + max_ttl;
        assert!(max_ttl_approval.validate().is_ok());
        let mut over_ttl_approval = bad_sig_approval.clone();
        over_ttl_approval.expires_at_secs = over_ttl_approval.issued_at_secs + max_ttl + 1;
        assert!(matches!(
            over_ttl_approval.validate(),
            Err(SecretsError::KeyRetirementUnapproved(_))
        ));
        let mut zero_ttl_approval = bad_sig_approval.clone();
        zero_ttl_approval.expires_at_secs = zero_ttl_approval.issued_at_secs;
        assert!(matches!(
            zero_ttl_approval.validate(),
            Err(SecretsError::KeyRetirementUnapproved(_))
        ));
        let mut empty_id_approval = bad_sig_approval.clone();
        empty_id_approval.approval_record_id = String::new();
        assert!(matches!(
            empty_id_approval.validate(),
            Err(SecretsError::KeyRetirementUnapproved(_))
        ));
        assert!(matches!(
            ring.set_min_decryption_version(
                2,
                &bad_sig_approval,
                CryptoProfile::HybridDefenseInDepth,
                sig_suite,
                0,
                None,
                None,
                None,
                &authority,
                1,
                &HmacSignatureVerifier,
                &due_clock,
            ),
            Err(SecretsError::KeyRetirementUnapproved(_))
        ));

        // 4. StorageKekRing::restore rejects non-contiguous version IDs, non-monotonic activation
        //    timestamps (both Active and DecryptOnly), and anchor active timestamp mismatches.
        let v3_clock = FixedClock::new(TEST_ISSUED_AT + 2 * period_secs);
        assert_eq!(
            ring.rotate(Box::new(SecretBytes::from_array([0x33; 32])), &v3_clock)?,
            3
        );
        let anchor = ring.export_restore_anchor()?;
        // Non-contiguous version map {1, 2, 4}.
        let mut non_contiguous = BTreeMap::new();
        non_contiguous.insert(
            1,
            RestoredKekVersion::DecryptOnly {
                key: Box::new(SecretBytes::from_array([0x31; 32])),
                activated_at_secs: TEST_ISSUED_AT,
            },
        );
        non_contiguous.insert(
            2,
            RestoredKekVersion::DecryptOnly {
                key: Box::new(SecretBytes::from_array([0x32; 32])),
                activated_at_secs: TEST_ISSUED_AT + period_secs,
            },
        );
        non_contiguous.insert(
            4,
            RestoredKekVersion::Active {
                key: Box::new(SecretBytes::from_array([0x33; 32])),
                activated_at_secs: TEST_ISSUED_AT + 2 * period_secs,
            },
        );
        assert!(matches!(
            StorageKekRing::restore(
                ta.clone(),
                TEST_RING_INSTANCE_ID,
                "storage/fresh",
                ring.controls(),
                anchor.governance_trust_root,
                &anchor,
                non_contiguous,
                ring.consumed_approval_ids().clone(),
            ),
            Err(SecretsError::StorageConfigurationError(msg)) if msg.contains("contiguous")
        ));

        // DecryptOnly timestamp decreasing (v2 < v1).
        let mut dec_regressed = BTreeMap::new();
        dec_regressed.insert(
            1,
            RestoredKekVersion::DecryptOnly {
                key: Box::new(SecretBytes::from_array([0x31; 32])),
                activated_at_secs: TEST_ISSUED_AT + period_secs,
            },
        );
        dec_regressed.insert(
            2,
            RestoredKekVersion::DecryptOnly {
                key: Box::new(SecretBytes::from_array([0x32; 32])),
                activated_at_secs: TEST_ISSUED_AT,
            },
        );
        dec_regressed.insert(
            3,
            RestoredKekVersion::Active {
                key: Box::new(SecretBytes::from_array([0x33; 32])),
                activated_at_secs: TEST_ISSUED_AT + 2 * period_secs,
            },
        );
        assert!(matches!(
            StorageKekRing::restore(
                ta.clone(),
                TEST_RING_INSTANCE_ID,
                "storage/fresh",
                ring.controls(),
                anchor.governance_trust_root,
                &anchor,
                dec_regressed,
                ring.consumed_approval_ids().clone(),
            ),
            Err(SecretsError::StorageConfigurationError(msg)) if msg.contains("non-decreasing")
        ));

        // Active timestamp decreasing (v3 < v2).
        let mut active_regressed = BTreeMap::new();
        active_regressed.insert(
            1,
            RestoredKekVersion::DecryptOnly {
                key: Box::new(SecretBytes::from_array([0x31; 32])),
                activated_at_secs: TEST_ISSUED_AT,
            },
        );
        active_regressed.insert(
            2,
            RestoredKekVersion::DecryptOnly {
                key: Box::new(SecretBytes::from_array([0x32; 32])),
                activated_at_secs: TEST_ISSUED_AT + 3 * period_secs,
            },
        );
        active_regressed.insert(
            3,
            RestoredKekVersion::Active {
                key: Box::new(SecretBytes::from_array([0x33; 32])),
                activated_at_secs: TEST_ISSUED_AT + 2 * period_secs,
            },
        );
        assert!(matches!(
            StorageKekRing::restore(
                ta.clone(),
                TEST_RING_INSTANCE_ID,
                "storage/fresh",
                ring.controls(),
                anchor.governance_trust_root,
                &anchor,
                active_regressed,
                ring.consumed_approval_ids().clone(),
            ),
            Err(SecretsError::StorageConfigurationError(msg)) if msg.contains("non-decreasing")
        ));

        // Active timestamp mismatch against persisted anchor.
        let mut active_anchor_mismatch = BTreeMap::new();
        active_anchor_mismatch.insert(
            1,
            RestoredKekVersion::DecryptOnly {
                key: Box::new(SecretBytes::from_array([0x31; 32])),
                activated_at_secs: TEST_ISSUED_AT,
            },
        );
        active_anchor_mismatch.insert(
            2,
            RestoredKekVersion::DecryptOnly {
                key: Box::new(SecretBytes::from_array([0x32; 32])),
                activated_at_secs: TEST_ISSUED_AT + period_secs,
            },
        );
        active_anchor_mismatch.insert(
            3,
            RestoredKekVersion::Active {
                key: Box::new(SecretBytes::from_array([0x33; 32])),
                activated_at_secs: TEST_ISSUED_AT + 2 * period_secs + 1,
            },
        );
        assert!(matches!(
            StorageKekRing::restore(
                ta.clone(),
                TEST_RING_INSTANCE_ID,
                "storage/fresh",
                ring.controls(),
                anchor.governance_trust_root,
                &anchor,
                active_anchor_mismatch,
                ring.consumed_approval_ids().clone(),
            ),
            Err(SecretsError::StorageConfigurationError(msg)) if msg.contains("persisted anchor")
        ));

        // 5. Same-second rotation preserves non-decreasing DecryptOnly activation timestamps on restore.
        let same_ts_clock = FixedClock::new(TEST_ISSUED_AT);
        let mut eq_ring = StorageKekRing::new(
            ta.clone(),
            TEST_RING_INSTANCE_ID,
            "storage/equal-ts",
            Box::new(SecretBytes::from_array([0x41; 32])),
            StorageEncryptionControls::standard(period_secs),
            test_governance_trust_root("gov-k", 0x77)?,
            &same_ts_clock,
        )?;
        assert_eq!(
            eq_ring.rotate(
                Box::new(SecretBytes::from_array([0x42; 32])),
                &same_ts_clock
            )?,
            2
        );
        let eq_v3_clock = FixedClock::new(TEST_ISSUED_AT + 10);
        assert_eq!(
            eq_ring.rotate(Box::new(SecretBytes::from_array([0x43; 32])), &eq_v3_clock)?,
            3
        );
        let eq_anchor = eq_ring.export_restore_anchor()?;
        let mut equal_ts_versions = BTreeMap::new();
        equal_ts_versions.insert(
            1,
            RestoredKekVersion::DecryptOnly {
                key: Box::new(SecretBytes::from_array([0x41; 32])),
                activated_at_secs: TEST_ISSUED_AT,
            },
        );
        equal_ts_versions.insert(
            2,
            RestoredKekVersion::DecryptOnly {
                key: Box::new(SecretBytes::from_array([0x42; 32])),
                activated_at_secs: TEST_ISSUED_AT,
            },
        );
        equal_ts_versions.insert(
            3,
            RestoredKekVersion::Active {
                key: Box::new(SecretBytes::from_array([0x43; 32])),
                activated_at_secs: TEST_ISSUED_AT + 10,
            },
        );
        let restored_eq = StorageKekRing::restore(
            ta,
            TEST_RING_INSTANCE_ID,
            "storage/equal-ts",
            eq_ring.controls(),
            eq_anchor.governance_trust_root,
            &eq_anchor,
            equal_ts_versions,
            eq_ring.consumed_approval_ids().clone(),
        )?;
        assert_eq!(
            restored_eq.version_activated_at_secs(1),
            Some(TEST_ISSUED_AT)
        );
        assert_eq!(
            restored_eq.version_activated_at_secs(2),
            Some(TEST_ISSUED_AT)
        );
        assert_eq!(
            restored_eq.version_activated_at_secs(3),
            Some(TEST_ISSUED_AT + 10)
        );
        Ok(())
    }

    #[test]
    fn storage_kek_ring_persists_revocation_epoch_and_monotonic_clock_floors_across_restore()
    -> TestResult {
        let ta = tenant_a()?;
        let sig_suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let entropy = CounterEntropy::new(77_001);
        let (approver_sign_e4, approver_pub_e4) = test_cosign_keypair(sig_suite, "app-e4", 0x91);
        let (approver_sign_e3, approver_pub_e3) = test_cosign_keypair(sig_suite, "app-e3", 0x92);
        let (approver_sign_e6, approver_pub_e6) = test_cosign_keypair(sig_suite, "app-e6", 0x93);
        let gov_seed = 0x94u8;
        let (gov_sign, gov_trusted_keys) = test_cosign_keypair(sig_suite, "gov-k", gov_seed);
        let gov_register =
            GovernanceTrustRootRegister::from_configured_entries(vec![GovernanceTrustRootEntry {
                root_epoch: 1,
                governance_suite: sig_suite,
                trusted_keys: gov_trusted_keys,
            }])?;
        let gov_root = gov_register.active_root();
        let gov_root_binding = gov_root.binding();

        let register_authority =
            |pub_keys: Vec<TrustedComponentKey>,
             rev_epoch: u64|
             -> Result<TenantKeyDestructionAuthority, Box<dyn std::error::Error>> {
                let subject = encode_custody_authority_registration_subject(
                    &ta,
                    CustodyAuthorityRole::TenantApprover,
                    &pub_keys,
                    &gov_root_binding,
                    TEST_ISSUED_AT,
                    TEST_ISSUED_AT + 86_400,
                    rev_epoch,
                )?;
                let att = sign_cosignature_envelope(
                    SignatureDomain::CustodyAuthorityRegistration,
                    sig_suite,
                    &subject,
                    &gov_sign,
                    &HmacSignatureVerifier,
                )?;
                Ok(TenantKeyDestructionAuthority::from_governance_registration(
                    ta.clone(),
                    pub_keys,
                    TEST_ISSUED_AT,
                    TEST_ISSUED_AT + 86_400,
                    rev_epoch,
                    TEST_ISSUED_AT,
                    rev_epoch,
                    &att,
                    gov_root,
                    CryptoProfile::HybridDefenseInDepth,
                    0,
                    None,
                    None,
                    None,
                    &HmacSignatureVerifier,
                )?)
            };

        let auth_e3 = register_authority(approver_pub_e3, 3)?;
        let auth_e4 = register_authority(approver_pub_e4, 4)?;
        let auth_e6 = register_authority(approver_pub_e6, 6)?;

        let init_clock = FixedClock::new(TEST_ISSUED_AT);
        let mut ring = StorageKekRing::new(
            ta.clone(),
            TEST_RING_INSTANCE_ID,
            "storage/monotonic-floors",
            Box::new(SecretBytes::from_array([0x51; 32])),
            StorageEncryptionControls::standard(86_400),
            gov_root_binding,
            &init_clock,
        )?;
        assert_eq!(ring.min_authority_revocation_epoch(), 1);
        assert_eq!(ring.monotonic_clock_floor_secs(), TEST_ISSUED_AT);

        // `advance_min_authority_revocation_epoch` rejects 0, accepts equal/higher, rejects regression.
        assert!(matches!(
            ring.advance_min_authority_revocation_epoch(0),
            Err(SecretsError::KeyRetirementUnapproved(_))
        ));
        ring.advance_min_authority_revocation_epoch(1)?;
        assert_eq!(ring.min_authority_revocation_epoch(), 1);
        ring.advance_min_authority_revocation_epoch(2)?;
        assert_eq!(ring.min_authority_revocation_epoch(), 2);
        assert!(matches!(
            ring.advance_min_authority_revocation_epoch(1),
            Err(SecretsError::KeyRetirementUnapproved(_))
        ));

        // Rotate to v2 and v3 at t0 + 10 and t0 + 20.
        assert_eq!(
            ring.rotate(
                Box::new(SecretBytes::from_array([0x52; 32])),
                &FixedClock::new(TEST_ISSUED_AT + 10)
            )?,
            2
        );
        assert_eq!(ring.monotonic_clock_floor_secs(), TEST_ISSUED_AT + 10);
        assert_eq!(
            ring.rotate(
                Box::new(SecretBytes::from_array([0x53; 32])),
                &FixedClock::new(TEST_ISSUED_AT + 20)
            )?,
            3
        );
        assert_eq!(ring.monotonic_clock_floor_secs(), TEST_ISSUED_AT + 20);

        // Advance min_decryption_version 1 -> 2 at t0 + 100 with revocation epoch 4;
        // both floors MUST ratchet to (epoch=4, clock=t0+100).
        let floor_subj = encode_min_decryption_floor_approval_subject(
            &ta,
            TEST_RING_INSTANCE_ID,
            ring.ring_genesis_fingerprint(),
            "storage/monotonic-floors",
            1,
            2,
            "chg-mon-floor-2",
            TEST_ISSUED_AT,
            TEST_ISSUED_AT + 3_600,
        )?;
        let floor_sig = sign_cosignature_envelope(
            SignatureDomain::TenantAuthorization,
            sig_suite,
            &floor_subj,
            &approver_sign_e4,
            &HmacSignatureVerifier,
        )?;
        let floor_approval = MinDecryptionFloorApproval {
            approval_record_id: String::from("chg-mon-floor-2"),
            issued_at_secs: TEST_ISSUED_AT,
            expires_at_secs: TEST_ISSUED_AT + 3_600,
            approval_signature: floor_sig,
        };
        ring.set_min_decryption_version(
            2,
            &floor_approval,
            CryptoProfile::HybridDefenseInDepth,
            sig_suite,
            0,
            None,
            None,
            None,
            &auth_e4,
            4,
            &HmacSignatureVerifier,
            &FixedClock::new(TEST_ISSUED_AT + 100),
        )?;
        assert_eq!(ring.min_authority_revocation_epoch(), 4);
        assert_eq!(ring.monotonic_clock_floor_secs(), TEST_ISSUED_AT + 100);

        // Export restore anchor and verify invalid anchor boundaries fail closed.
        let anchor = ring.export_restore_anchor()?;
        assert_eq!(anchor.min_authority_revocation_epoch, 4);
        assert_eq!(anchor.monotonic_clock_floor_secs, TEST_ISSUED_AT + 100);

        let mut bad_epoch_anchor = anchor.clone();
        bad_epoch_anchor.min_authority_revocation_epoch = 0;
        assert!(matches!(
            bad_epoch_anchor.validate(),
            Err(SecretsError::StorageConfigurationError(_))
        ));
        let mut bad_clock_anchor = anchor.clone();
        bad_clock_anchor.monotonic_clock_floor_secs = TEST_ISSUED_AT + 19;
        assert!(matches!(
            bad_clock_anchor.validate(),
            Err(SecretsError::StorageConfigurationError(_))
        ));

        // Restore ring and prove BOTH persisted floors survive restart.
        let restored_versions = BTreeMap::from([
            (
                1,
                RestoredKekVersion::DecryptOnly {
                    key: Box::new(SecretBytes::from_array([0x51; 32])),
                    activated_at_secs: TEST_ISSUED_AT,
                },
            ),
            (
                2,
                RestoredKekVersion::DecryptOnly {
                    key: Box::new(SecretBytes::from_array([0x52; 32])),
                    activated_at_secs: TEST_ISSUED_AT + 10,
                },
            ),
            (
                3,
                RestoredKekVersion::Active {
                    key: Box::new(SecretBytes::from_array([0x53; 32])),
                    activated_at_secs: TEST_ISSUED_AT + 20,
                },
            ),
        ]);
        let mut restored = StorageKekRing::restore(
            ta.clone(),
            TEST_RING_INSTANCE_ID,
            "storage/monotonic-floors",
            ring.controls(),
            gov_root_binding,
            &anchor,
            restored_versions,
            ring.consumed_approval_ids().clone(),
        )?;
        assert_eq!(restored.min_authority_revocation_epoch(), 4);
        assert_eq!(restored.monotonic_clock_floor_secs(), TEST_ISSUED_AT + 100);

        // 1. Regressed clock (< t0 + 100) rejected on wrap_unprotected_object, rotate, and destroy_version.
        let regressed_clock = FixedClock::new(TEST_ISSUED_AT + 99);
        assert!(matches!(
            restored.wrap_unprotected_object(
                &TestAead,
                &entropy,
                &regressed_clock,
                "obj/regressed",
                PayloadClass::Unprotected,
                b"hello",
                None,
            ),
            Err(SecretsError::StorageConfigurationError(_))
        ));
        assert!(matches!(
            restored.rotate(
                Box::new(SecretBytes::from_array([0x54; 32])),
                &regressed_clock
            ),
            Err(SecretsError::StorageConfigurationError(_))
        ));

        let destroy_subj_e3 = encode_key_destruction_approval_subject(
            &ta,
            TEST_RING_INSTANCE_ID,
            restored.ring_genesis_fingerprint(),
            "storage/monotonic-floors",
            1,
            2,
            "chg-mon-destroy-e3",
            TEST_ISSUED_AT,
            TEST_ISSUED_AT + 3_600,
            true,
            true,
        )?;
        let destroy_app_e3 = KeyDestructionApproval {
            approval_record_id: String::from("chg-mon-destroy-e3"),
            issued_at_secs: TEST_ISSUED_AT,
            expires_at_secs: TEST_ISSUED_AT + 3_600,
            dependency_inventory_verified: true,
            backup_restore_verified: true,
            approval_signature: sign_cosignature_envelope(
                SignatureDomain::TenantAuthorization,
                sig_suite,
                &destroy_subj_e3,
                &approver_sign_e3,
                &HmacSignatureVerifier,
            )?,
        };
        // Caller passing lowered revocation epoch (3 < persisted 4) fails closed even with fresh clock.
        assert!(matches!(
            restored.destroy_version(
                1,
                &destroy_app_e3,
                CryptoProfile::HybridDefenseInDepth,
                sig_suite,
                0,
                None,
                None,
                None,
                &auth_e3,
                3,
                &HmacSignatureVerifier,
                &FixedClock::new(TEST_ISSUED_AT + 100),
            ),
            Err(SecretsError::KeyRetirementUnapproved(_))
        ));
        // Caller passing regressed clock (t0 + 99 < persisted t0 + 100) fails closed even with epoch 6.
        let destroy_subj_e6 = encode_key_destruction_approval_subject(
            &ta,
            TEST_RING_INSTANCE_ID,
            restored.ring_genesis_fingerprint(),
            "storage/monotonic-floors",
            1,
            2,
            "chg-mon-destroy-e6",
            TEST_ISSUED_AT,
            TEST_ISSUED_AT + 3_600,
            true,
            true,
        )?;
        let destroy_app_e6 = KeyDestructionApproval {
            approval_record_id: String::from("chg-mon-destroy-e6"),
            issued_at_secs: TEST_ISSUED_AT,
            expires_at_secs: TEST_ISSUED_AT + 3_600,
            dependency_inventory_verified: true,
            backup_restore_verified: true,
            approval_signature: sign_cosignature_envelope(
                SignatureDomain::TenantAuthorization,
                sig_suite,
                &destroy_subj_e6,
                &approver_sign_e6,
                &HmacSignatureVerifier,
            )?,
        };
        assert!(matches!(
            restored.destroy_version(
                1,
                &destroy_app_e6,
                CryptoProfile::HybridDefenseInDepth,
                sig_suite,
                0,
                None,
                None,
                None,
                &auth_e6,
                6,
                &HmacSignatureVerifier,
                &regressed_clock,
            ),
            Err(SecretsError::KeyRetirementUnapproved(_))
        ));

        // Monotonic clock (t0 + 150) and epoch 6 succeed and ratchet both floors again.
        restored.destroy_version(
            1,
            &destroy_app_e6,
            CryptoProfile::HybridDefenseInDepth,
            sig_suite,
            0,
            None,
            None,
            None,
            &auth_e6,
            6,
            &HmacSignatureVerifier,
            &FixedClock::new(TEST_ISSUED_AT + 150),
        )?;
        assert_eq!(restored.min_authority_revocation_epoch(), 6);
        assert_eq!(restored.monotonic_clock_floor_secs(), TEST_ISSUED_AT + 150);
        // Encryption at exact persisted floor (t0 + 150) succeeds; at t0 + 149 fails closed.
        let _wrapped = restored.wrap_unprotected_object(
            &TestAead,
            &entropy,
            &FixedClock::new(TEST_ISSUED_AT + 150),
            "obj/at-floor",
            PayloadClass::Unprotected,
            b"ok",
            None,
        )?;
        assert!(matches!(
            restored.wrap_unprotected_object(
                &TestAead,
                &entropy,
                &FixedClock::new(TEST_ISSUED_AT + 149),
                "obj/below-floor",
                PayloadClass::Unprotected,
                b"nope",
                None,
            ),
            Err(SecretsError::StorageConfigurationError(_))
        ));
        Ok(())
    }

    #[test]
    fn csr_missing_key_usage_empty_secret_vec_scrub_and_pki_ca_chain_predecode_cap() -> TestResult {
        // 1. Empty Vec<u8> with dirty spare capacity passed to SecretMaterial::new is wrapped into
        //    SecretVec (scrubbing full backing allocation on drop) and still rejected as empty.
        let mut dirty_empty = Vec::with_capacity(64);
        dirty_empty.extend_from_slice(b"sensitive-leftover-secret-bytes-12345");
        dirty_empty.clear();
        assert_eq!(dirty_empty.len(), 0);
        assert!(dirty_empty.capacity() >= 64);
        assert!(matches!(
            SecretMaterial::new(dirty_empty),
            Err(SecretsError::StorageConfigurationError(_))
        ));

        // 2. CSR omitting KeyUsage fails fail-closed BEFORE SignatureVerifier or PKI transport.
        struct CountingVerifier(AtomicU64);
        impl SignatureVerifier for CountingVerifier {
            fn verify_component(
                &self,
                algorithm: &str,
                public_key: &[u8],
                message: &[u8],
                context: Option<&[u8]>,
                signature: &[u8],
            ) -> bool {
                self.0.fetch_add(1, Ordering::SeqCst);
                HmacSignatureVerifier
                    .verify_component(algorithm, public_key, message, context, signature)
            }
        }

        let ta = tenant_a()?;
        let spiffe_uri = "spiffe://munio.example/ns/core/sa/missing-ku";
        let leaf_pk = [0x8Cu8; 32];
        let (csr_no_ku_der, csr_no_ku_fp) = build_pkcs10_csr_der(
            &leaf_pk,
            &[
                der_san_ext(&[spiffe_uri], None),
                der_eku_ext(&[CertEku::ClientAuth, CertEku::ServerAuth]),
            ],
            false,
        )?;
        let csr_no_ku = PkiCsrRequest {
            tenant_id: ta.clone(),
            requested_ttl_secs: 1_800,
            public_key_fingerprint: csr_no_ku_fp,
            csr_der_bytes: csr_no_ku_der,
        };
        let policy = PkiIssuancePolicy::new(
            "munio.example",
            [String::from("/ns/core/sa")].into_iter().collect(),
            [CertEku::ClientAuth, CertEku::ServerAuth]
                .into_iter()
                .collect(),
            PkiSignatureAlgorithm::default_allowed(),
            3_600,
        )?;
        let counting_verifier = CountingVerifier(AtomicU64::new(0));
        assert_eq!(
            policy.validate_csr(&csr_no_ku, &counting_verifier).err(),
            Some(SecretsError::PkiConstraintViolation(
                "CSR missing required KeyUsage extension"
            ))
        );
        assert_eq!(counting_verifier.0.load(Ordering::SeqCst), 0);

        // Provider also rejects CSR without KeyUsage with zero PKI transport calls.
        let caller = caller_for(
            ta.clone(),
            &[SecretPurpose::TransportPki],
            &["pki"],
            &[spiffe_uri],
            TEST_ISSUED_AT,
            600,
        )?;
        let transport_no_ku = StubTransport::healthy_openbao();
        let openbao_no_ku =
            OpenBaoProvider::new(transport_no_ku, standard_openbao_qualification(2)?)?;
        assert_eq!(
            openbao_no_ku
                .issue_leaf_certificate(
                    &caller,
                    &policy,
                    &csr_no_ku,
                    &counting_verifier,
                    &FixedClock::new(TEST_ISSUED_AT),
                )
                .err(),
            Some(SecretsError::PkiConstraintViolation(
                "CSR missing required KeyUsage extension"
            ))
        );
        assert_eq!(counting_verifier.0.load(Ordering::SeqCst), 0);

        // 3. PKI sign response with ca_chain.len() > MAX_CA_CHAIN_LEN (9 entries, first entry
        //    malformed PEM) MUST fail with PkiConstraintViolation BEFORE decoding any chain PEM.
        let (csr_ok_der, csr_ok_fp) = build_pkcs10_csr_der(
            &leaf_pk,
            &[
                der_key_usage_ext(0x80),
                der_san_ext(&[spiffe_uri], None),
                der_eku_ext(&[CertEku::ClientAuth, CertEku::ServerAuth]),
            ],
            false,
        )?;
        let csr_ok = PkiCsrRequest {
            tenant_id: ta.clone(),
            requested_ttl_secs: 1_800,
            public_key_fingerprint: csr_ok_fp,
            csr_der_bytes: csr_ok_der,
        };
        let (ca_pem, _) = test_issuing_ca()?;
        let cert_pem = build_x509_v3_cert_pem(
            &[0x01, 0xAA, 0xBB],
            0x17,
            b"261130235930Z",
            0x17,
            b"261201003000Z",
            &leaf_pk,
            &[
                der_basic_constraints_ext(false, None),
                der_key_usage_ext(0x80),
                der_eku_ext(&[CertEku::ClientAuth, CertEku::ServerAuth]),
                der_san_ext(&[spiffe_uri], None),
            ],
        );
        let pki_path = String::from("/v1/pki/sign/munio-workload-leaf");
        let mut oversized_chain_items = Vec::new();
        for idx in 0..=crate::pki::MAX_CA_CHAIN_LEN {
            oversized_chain_items.push(JsonValue::String(format!("not-valid-pem-{idx}")));
        }
        let mut data_obj = BTreeMap::new();
        data_obj.insert(
            String::from("certificate"),
            JsonValue::String(cert_pem.clone()),
        );
        data_obj.insert(
            String::from("issuing_ca"),
            JsonValue::String(ca_pem.clone()),
        );
        data_obj.insert(
            String::from("ca_chain"),
            JsonValue::Array(oversized_chain_items),
        );
        data_obj.insert(
            String::from("serial_number"),
            JsonValue::String(String::from("01:aa:bb")),
        );
        data_obj.insert(
            String::from("expiration"),
            JsonValue::Int(i64::try_from(TEST_ISSUED_AT + 1_800)?),
        );
        let mut root_obj = BTreeMap::new();
        root_obj.insert(String::from("data"), JsonValue::Object(data_obj));

        let mut transport_chain = StubTransport::healthy_openbao();
        transport_chain
            .post_json_responses
            .insert(pki_path, Ok(JsonValue::Object(root_obj)));
        let openbao_chain =
            OpenBaoProvider::new(transport_chain, standard_openbao_qualification(2)?)?;
        assert_eq!(
            openbao_chain
                .issue_leaf_certificate(
                    &caller,
                    &policy,
                    &csr_ok,
                    &HmacSignatureVerifier,
                    &FixedClock::new(TEST_ISSUED_AT),
                )
                .err(),
            Some(SecretsError::PkiConstraintViolation(
                "OpenBao PKI sign response `data.ca_chain` exceeds maximum chain length"
            ))
        );

        // Exact MAX_CA_CHAIN_LEN boundary (8 distinct, cryptographically linked CA certs) succeeds.
        let mut chain_keys: Vec<[u8; 32]> = Vec::with_capacity(crate::pki::MAX_CA_CHAIN_LEN);
        let mut chain_cns: Vec<String> = Vec::with_capacity(crate::pki::MAX_CA_CHAIN_LEN);
        for idx in 0..crate::pki::MAX_CA_CHAIN_LEN {
            if idx == 0 {
                chain_keys.push(TEST_CA_PK);
                chain_cns.push(String::from(TEST_ISSUER_CN));
            } else {
                let mut key = [0x40u8; 32];
                key[0] = u8::try_from(idx)?;
                chain_keys.push(key);
                chain_cns.push(format!("munio-test-ca-{idx}"));
            }
        }
        let mut exact_chain_items = Vec::with_capacity(crate::pki::MAX_CA_CHAIN_LEN);
        let mut exact_issuing_ca_pem = String::new();
        let mut exact_issuing_ca_fp = None;
        for idx in 0..crate::pki::MAX_CA_CHAIN_LEN {
            let issuer_idx = if idx + 1 < crate::pki::MAX_CA_CHAIN_LEN {
                idx + 1
            } else {
                idx
            };
            let (link_pem, link_fp) = build_x509_v3_ca_cert_pem_signed(
                PkiSignatureAlgorithm::Ed25519,
                &chain_keys[idx],
                &chain_cns[idx],
                PkiSignatureAlgorithm::Ed25519,
                &chain_keys[issuer_idx],
                &chain_cns[issuer_idx],
                0x17,
                b"261101000000Z",
                0x17,
                b"271201000000Z",
                &[
                    der_basic_constraints_ext(true, Some(u8::try_from(idx)?)),
                    der_key_usage_ext(0x04),
                ],
                false,
            )?;
            if idx == 0 {
                exact_issuing_ca_pem = link_pem.clone();
                exact_issuing_ca_fp = Some(link_fp);
            }
            exact_chain_items.push(JsonValue::String(link_pem));
        }
        let exact_issuing_ca_fp =
            exact_issuing_ca_fp.ok_or("missing exact issuing CA fingerprint")?;
        let mut exact_data_obj = BTreeMap::new();
        exact_data_obj.insert(String::from("certificate"), JsonValue::String(cert_pem));
        exact_data_obj.insert(
            String::from("issuing_ca"),
            JsonValue::String(exact_issuing_ca_pem),
        );
        exact_data_obj.insert(
            String::from("ca_chain"),
            JsonValue::Array(exact_chain_items),
        );
        exact_data_obj.insert(
            String::from("serial_number"),
            JsonValue::String(String::from("01:aa:bb")),
        );
        exact_data_obj.insert(
            String::from("expiration"),
            JsonValue::Int(i64::try_from(TEST_ISSUED_AT + 1_800)?),
        );
        let mut exact_root_obj = BTreeMap::new();
        exact_root_obj.insert(String::from("data"), JsonValue::Object(exact_data_obj));
        let mut transport_exact_chain = StubTransport::healthy_openbao();
        transport_exact_chain.post_json_responses.insert(
            String::from("/v1/pki/sign/munio-workload-leaf"),
            Ok(JsonValue::Object(exact_root_obj)),
        );
        let mut qual_exact = standard_openbao_qualification(2)?;
        qual_exact.mounts = OpenBaoMountConfig::standard(
            2,
            PinnedCaTrustAnchor::IssuingCaCertSha256(exact_issuing_ca_fp),
        )?;
        let openbao_exact_chain = OpenBaoProvider::new(transport_exact_chain, qual_exact)?;
        let exact_issued = openbao_exact_chain.issue_leaf_certificate(
            &caller,
            &policy,
            &csr_ok,
            &HmacSignatureVerifier,
            &FixedClock::new(TEST_ISSUED_AT),
        )?;
        assert_eq!(
            exact_issued.ca_chain_pem().len(),
            crate::pki::MAX_CA_CHAIN_LEN
        );

        Ok(())
    }

    #[test]
    fn pki_verify_issued_leaf_reencodes_canonical_pem_from_verified_der() -> TestResult {
        let ta = tenant_a()?;
        let spiffe_uri = "spiffe://munio.example/ns/core/sa/canonical-pem";
        let leaf_pk = [0x4Au8; 32];
        let full_exts = vec![
            der_basic_constraints_ext(false, None),
            der_key_usage_ext(0x80),
            der_san_ext(&[spiffe_uri], None),
            der_eku_ext(&[CertEku::ClientAuth, CertEku::ServerAuth]),
        ];
        let (csr_der, spki_fp) = build_pkcs10_csr_der(&leaf_pk, &full_exts, false)?;
        let req = PkiCsrRequest {
            tenant_id: ta,
            requested_ttl_secs: 3_600,
            public_key_fingerprint: spki_fp,
            csr_der_bytes: csr_der,
        };
        let policy = PkiIssuancePolicy::new(
            "munio.example",
            BTreeSet::from([String::from("/ns/core/sa")]),
            BTreeSet::from([CertEku::ClientAuth, CertEku::ServerAuth]),
            PkiSignatureAlgorithm::default_allowed(),
            3_600,
        )?;
        let canonical_leaf_pem = build_x509_v3_cert_pem(
            &[0x21, 0x09],
            0x17,
            b"261201000000Z",
            0x17,
            b"261201010000Z",
            &leaf_pk,
            &full_exts,
        );
        let (canonical_ca_pem, ca_fp) = test_issuing_ca()?;

        // Wrap valid PEM blocks with non-canonical CRLF line endings and surrounding whitespace.
        let non_canonical_leaf_pem =
            format!("  \r\n{}\r\n\t", canonical_leaf_pem.replace('\n', "\r\n"));
        let non_canonical_ca_pem = format!("\t\r\n{}  ", canonical_ca_pem.replace('\n', "\r\n"));

        let verified = policy.verify_issued_leaf_certificate(
            &req,
            &non_canonical_leaf_pem,
            &non_canonical_ca_pem,
            vec![non_canonical_ca_pem.clone()],
            &PinnedCaTrustAnchor::IssuingCaCertSha256(ca_fp),
            "21:09",
            Some(TEST_ISSUED_AT + 3_600),
            1,
            &HmacSignatureVerifier,
            IssuanceTimingWindow::exact(TEST_ISSUED_AT),
        )?;

        assert_eq!(
            verified.certificate_pem(),
            encode_pem("CERTIFICATE", verified.certificate_der())
        );
        assert_eq!(
            verified.issuing_ca_pem(),
            encode_pem("CERTIFICATE", verified.issuing_ca_der())
        );
        assert_eq!(
            verified.ca_chain_pem(),
            core::slice::from_ref(&canonical_ca_pem)
        );
        assert_eq!(verified.certificate_pem(), canonical_leaf_pem);
        assert_eq!(verified.issuing_ca_pem(), canonical_ca_pem);
        assert!(!verified.certificate_pem().contains('\r'));
        assert!(!verified.issuing_ca_pem().contains('\r'));
        Ok(())
    }

    #[test]
    fn pki_enforces_exact_algorithm_signature_lengths_for_csrs_and_certificates() -> TestResult {
        assert_eq!(PkiSignatureAlgorithm::Ed25519.signature_len(), 64);
        assert_eq!(PkiSignatureAlgorithm::MlDsa65.signature_len(), 3_309);
        assert_eq!(PkiSignatureAlgorithm::MlDsa87.signature_len(), 4_627);

        let exts = vec![
            der_basic_constraints_ext(false, None),
            der_key_usage_ext(0x80),
            der_eku_ext(&[CertEku::ClientAuth, CertEku::ServerAuth]),
            der_san_ext(&["spiffe://munio.example/ns/core/sa/siglen"], None),
        ];
        let ca_exts = vec![
            der_basic_constraints_ext(true, Some(0)),
            der_key_usage_ext(0x04),
        ];
        let attrs = der_tlv(
            0xA0,
            &der_seq(&[der_oid(OID_EXTENSION_REQUEST), der_set(&[der_seq(&exts)])]),
        );

        for (alg, expected_len) in [
            (PkiSignatureAlgorithm::Ed25519, 64_usize),
            (PkiSignatureAlgorithm::MlDsa65, 3_309_usize),
            (PkiSignatureAlgorithm::MlDsa87, 4_627_usize),
        ] {
            let pk = vec![0x5Au8; alg.public_key_len()];
            let alg_der = der_alg(alg.oid_der());
            let spki = der_spki_with_alg(alg.oid_der(), &pk);
            let cri = der_seq(&[der_int(&[0x00]), der_seq(&[]), spki.clone(), attrs.clone()]);

            let exact_csr = der_seq(&[
                cri.clone(),
                alg_der.clone(),
                der_bit_string(0, &vec![0xA5u8; expected_len]),
            ]);
            assert!(parse_pkcs10_csr(&exact_csr).is_ok());
            for bad_len in [expected_len - 1, expected_len + 1, 16] {
                let bad_csr = der_seq(&[
                    cri.clone(),
                    alg_der.clone(),
                    der_bit_string(0, &vec![0xA5u8; bad_len]),
                ]);
                assert!(matches!(
                    parse_pkcs10_csr(&bad_csr),
                    Err(SecretsError::PkiConstraintViolation(_))
                ));
            }

            let tbs_leaf = der_seq(&[
                der_tlv(0xA0, &der_int(&[0x02])),
                der_int(&[0x01, 0x02]),
                alg_der.clone(),
                der_dn(TEST_ISSUER_CN),
                der_seq(&[
                    der_tlv(0x17, b"261201000000Z"),
                    der_tlv(0x17, b"261201010000Z"),
                ]),
                der_seq(&[]),
                spki.clone(),
                der_tlv(0xA3, &der_seq(&exts)),
            ]);
            let exact_leaf = der_seq(&[
                tbs_leaf.clone(),
                alg_der.clone(),
                der_bit_string(0, &vec![0x5Au8; expected_len]),
            ]);
            assert!(parse_x509_v3_cert(&exact_leaf).is_ok());
            for bad_len in [expected_len - 1, expected_len + 1, 16] {
                let bad_leaf = der_seq(&[
                    tbs_leaf.clone(),
                    alg_der.clone(),
                    der_bit_string(0, &vec![0x5Au8; bad_len]),
                ]);
                assert!(matches!(
                    parse_x509_v3_cert(&bad_leaf),
                    Err(SecretsError::PkiConstraintViolation(_))
                ));
            }

            let tbs_ca = der_seq(&[
                der_tlv(0xA0, &der_int(&[0x02])),
                der_int(&[0x01, 0x03]),
                alg_der.clone(),
                der_dn("munio-root"),
                der_seq(&[
                    der_tlv(0x17, b"261101000000Z"),
                    der_tlv(0x17, b"271201000000Z"),
                ]),
                der_dn("munio-root"),
                spki,
                der_tlv(0xA3, &der_seq(&ca_exts)),
            ]);
            let exact_ca = der_seq(&[
                tbs_ca.clone(),
                alg_der.clone(),
                der_bit_string(0, &vec![0x5Au8; expected_len]),
            ]);
            assert!(parse_x509_v3_ca_cert(&exact_ca).is_ok());
            let truncated_ca = der_seq(&[
                tbs_ca,
                alg_der,
                der_bit_string(0, &vec![0x5Au8; expected_len - 1]),
            ]);
            assert!(matches!(
                parse_x509_v3_ca_cert(&truncated_ca),
                Err(SecretsError::PkiConstraintViolation(_))
            ));
        }

        // Explicitly reject a 64-byte signature when OID is ML-DSA-65 or ML-DSA-87.
        for pq_alg in [
            PkiSignatureAlgorithm::MlDsa65,
            PkiSignatureAlgorithm::MlDsa87,
        ] {
            let pk = vec![0x6Bu8; pq_alg.public_key_len()];
            let cri = der_seq(&[
                der_int(&[0x00]),
                der_seq(&[]),
                der_spki_with_alg(pq_alg.oid_der(), &pk),
                attrs.clone(),
            ]);
            let short_pq_csr = der_seq(&[
                cri,
                der_alg(pq_alg.oid_der()),
                der_bit_string(0, &[0x33u8; 64]),
            ]);
            assert!(matches!(
                parse_pkcs10_csr(&short_pq_csr),
                Err(SecretsError::PkiConstraintViolation(_))
            ));
        }
        Ok(())
    }

    #[test]
    fn pki_verify_x509_chain_rejects_leaf_ancestor_and_non_adjacent_ca_spki_reuse() -> TestResult {
        use crate::pki::{X509ChainError, verify_x509_chain};

        let root_pk = [0xA1u8; 32];
        let mid_pk = [0xA2u8; 32];
        let inter_pk = [0xA3u8; 32];
        let leaf_pk = [0xA4u8; 32];

        let (root_pem, _) = build_x509_v3_ca_cert_pem(
            PkiSignatureAlgorithm::Ed25519,
            &root_pk,
            "munio-root-spki",
            0x17,
            b"261101000000Z",
            0x17,
            b"271201000000Z",
            &[
                der_basic_constraints_ext(true, Some(2)),
                der_key_usage_ext(0x04),
            ],
        )?;
        let (inter_pem, _) = build_x509_v3_ca_cert_pem_signed(
            PkiSignatureAlgorithm::Ed25519,
            &inter_pk,
            "munio-inter-spki",
            PkiSignatureAlgorithm::Ed25519,
            &root_pk,
            "munio-root-spki",
            0x17,
            b"261101000000Z",
            0x17,
            b"271201000000Z",
            &[
                der_basic_constraints_ext(true, Some(0)),
                der_key_usage_ext(0x04),
            ],
            false,
        )?;
        let leaf_exts = vec![
            der_basic_constraints_ext(false, None),
            der_key_usage_ext(0x80),
            der_eku_ext(&[CertEku::ClientAuth, CertEku::ServerAuth]),
            der_san_ext(&["spiffe://munio.example/ns/core/sa/spki-chain"], None),
        ];
        let valid_leaf_pem = build_x509_v3_cert_pem_custom(
            &[0x41, 0x01],
            0x17,
            b"261201000000Z",
            0x17,
            b"261201010000Z",
            "munio-inter-spki",
            PkiSignatureAlgorithm::Ed25519,
            PkiSignatureAlgorithm::Ed25519,
            &leaf_pk,
            &inter_pk,
            &leaf_exts,
            false,
        );
        let root_der = decode_pem(&root_pem, "CERTIFICATE")?;
        let inter_der = decode_pem(&inter_pem, "CERTIFICATE")?;
        let valid_leaf_der = decode_pem(&valid_leaf_pem, "CERTIFICATE")?;
        let parsed_root = parse_x509_v3_ca_cert(&root_der)?;
        let parsed_inter = parse_x509_v3_ca_cert(&inter_der)?;
        let parsed_valid_leaf = parse_x509_v3_cert(&valid_leaf_der)?;
        let allowed = BTreeSet::from([PkiSignatureAlgorithm::Ed25519]);

        // Baseline: distinct keys across root -> intermediate -> leaf succeeds.
        assert!(
            verify_x509_chain(
                &parsed_valid_leaf,
                &[parsed_inter.clone(), parsed_root.clone()],
                &allowed,
                true,
                TEST_ISSUED_AT,
                TEST_ISSUED_AT + 1_800,
                &HmacSignatureVerifier,
            )
            .is_ok()
        );

        // Case 1: Leaf reuses non-adjacent root CA SPKI while intermediate CA has a distinct key.
        let leaf_reusing_root_pem = build_x509_v3_cert_pem_custom(
            &[0x41, 0x02],
            0x17,
            b"261201000000Z",
            0x17,
            b"261201010000Z",
            "munio-inter-spki",
            PkiSignatureAlgorithm::Ed25519,
            PkiSignatureAlgorithm::Ed25519,
            &root_pk,
            &inter_pk,
            &leaf_exts,
            false,
        );
        let leaf_reusing_root_der = decode_pem(&leaf_reusing_root_pem, "CERTIFICATE")?;
        let parsed_leaf_reusing_root = parse_x509_v3_cert(&leaf_reusing_root_der)?;
        assert!(matches!(
            verify_x509_chain(
                &parsed_leaf_reusing_root,
                &[parsed_inter, parsed_root.clone()],
                &allowed,
                true,
                TEST_ISSUED_AT,
                TEST_ISSUED_AT + 1_800,
                &HmacSignatureVerifier,
            ),
            Err(X509ChainError::Invalid(
                "leaf certificate must not reuse any CA public key in the chain"
            ))
        ));

        // Case 2: Non-adjacent CA SPKI reuse (issuing CA reuses root CA SPKI across mid CA).
        let (mid_pem, _) = build_x509_v3_ca_cert_pem_signed(
            PkiSignatureAlgorithm::Ed25519,
            &mid_pk,
            "munio-mid-spki",
            PkiSignatureAlgorithm::Ed25519,
            &root_pk,
            "munio-root-spki",
            0x17,
            b"261101000000Z",
            0x17,
            b"271201000000Z",
            &[
                der_basic_constraints_ext(true, Some(1)),
                der_key_usage_ext(0x04),
            ],
            false,
        )?;
        let (issuing_reusing_root_pem, _) = build_x509_v3_ca_cert_pem_signed(
            PkiSignatureAlgorithm::Ed25519,
            &root_pk,
            "munio-issuing-dup-root",
            PkiSignatureAlgorithm::Ed25519,
            &mid_pk,
            "munio-mid-spki",
            0x17,
            b"261101000000Z",
            0x17,
            b"271201000000Z",
            &[
                der_basic_constraints_ext(true, Some(0)),
                der_key_usage_ext(0x04),
            ],
            false,
        )?;
        let leaf_under_dup_pem = build_x509_v3_cert_pem_custom(
            &[0x41, 0x03],
            0x17,
            b"261201000000Z",
            0x17,
            b"261201010000Z",
            "munio-issuing-dup-root",
            PkiSignatureAlgorithm::Ed25519,
            PkiSignatureAlgorithm::Ed25519,
            &leaf_pk,
            &root_pk,
            &leaf_exts,
            false,
        );
        let mid_der = decode_pem(&mid_pem, "CERTIFICATE")?;
        let issuing_dup_der = decode_pem(&issuing_reusing_root_pem, "CERTIFICATE")?;
        let leaf_under_dup_der = decode_pem(&leaf_under_dup_pem, "CERTIFICATE")?;
        let parsed_mid = parse_x509_v3_ca_cert(&mid_der)?;
        let parsed_issuing_dup = parse_x509_v3_ca_cert(&issuing_dup_der)?;
        let parsed_leaf_under_dup = parse_x509_v3_cert(&leaf_under_dup_der)?;
        assert!(matches!(
            verify_x509_chain(
                &parsed_leaf_under_dup,
                &[parsed_issuing_dup, parsed_mid, parsed_root],
                &allowed,
                true,
                TEST_ISSUED_AT,
                TEST_ISSUED_AT + 1_800,
                &HmacSignatureVerifier,
            ),
            Err(X509ChainError::Invalid(
                "CA chain certificates must not reuse identical SubjectPublicKeyInfo"
            ))
        ));
        Ok(())
    }
}
