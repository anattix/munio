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
pub mod error;
pub mod health;
pub mod pki;
pub mod provider;
pub mod reference;
pub mod storage;

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::{BTreeMap, BTreeSet};

    use munio_contracts::digest::Sha256Digest;
    use munio_contracts::ids::{MunioExitCode, PrincipalId, TenantId};
    use munio_contracts::mcj1::JsonValue;
    use munio_contracts::protection::{EncryptedEnvelopeRef, MNE3_SUITE_ID, PayloadClass};
    use munio_crypto::digest::try_sha512;
    use munio_crypto::registry::{CryptoProfile, EnvelopeSuite, StopGateLimitation};
    use munio_custody::kdf::hmac_sha512;
    use munio_custody::keyset::{InMemoryCustodyStore, RecipientKeySet};
    use munio_custody::mne::{
        AEAD_TAG_LEN, AeadCipher, CustodyEnvelopeError, ML_KEM_768_ENCAPSULATION_KEY_LEN,
        RecipientPublicComponent, X25519_PUBLIC_KEY_LEN,
    };
    use munio_custody::protection::{ProductionHqcStopGate, ProtectedSealError};
    use munio_custody::secret::{SecretBytes, SecretVec, ct_eq_slices};

    use crate::auth::{
        AppRoleBootstrap, IssuedLease, LeaseState, MAX_RESPONSE_WRAP_TTL_SECS,
        MAX_SECRET_ID_TTL_SECS, MAX_SECRET_ID_USES, MAX_WORKLOAD_TOKEN_TTL_SECS,
        ResponseWrappedToken, WorkloadAuthMethod, WorkloadCallerContext,
    };
    use crate::error::SecretsError;
    use crate::health::{
        AutoUnsealEdge, BackupRestoreVerification, CustodyHealthReport, CustodyHealthState,
        validate_auto_unseal_acyclic,
    };
    use crate::pki::{
        CertEku, IssuedLeafCertMetadata, MAX_LEAF_TTL_SECS, MAX_SESSION_LIFETIME_SECS,
        PkiCsrRequest, PkiIssuancePolicy, SessionRevalidationState, validate_x509_svid_claim,
    };
    use crate::provider::{
        OfflineLocalProvider, OpenBaoProvider, OpenBaoQualification, OpenBaoTransport,
        SecretsProvider, VaultCompatProvider, VaultCompatQualification,
    };
    use crate::reference::{
        CustodyDomain, MAX_SECRET_PATH_LEN, MAX_SECRET_PATH_SEGMENTS, SecretMaterial,
        SecretProviderKind, SecretPurpose, SecretRef, reject_secret_in_surface,
    };
    use crate::storage::{
        KeyDestructionApproval, KeyLifecycleState, StorageEncryptionControls, StorageKekRing,
        seal_escrow_secret,
    };

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn tenant_a() -> Result<TenantId, Box<dyn std::error::Error>> {
        Ok(TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")?)
    }

    fn tenant_b() -> Result<TenantId, Box<dyn std::error::Error>> {
        Ok(TenantId::parse("0193a8b2-7c4d-7e01-8a9b-fedcba987654")?)
    }

    fn principal(raw: &str) -> Result<PrincipalId, Box<dyn std::error::Error>> {
        Ok(PrincipalId::parse(raw)?)
    }

    /// Deterministic pure-Rust AEAD test double backed by `munio_custody::kdf::hmac_sha512`.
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

    struct StubTransport {
        get_responses: BTreeMap<String, Result<JsonValue, SecretsError>>,
        post_responses: BTreeMap<String, Result<JsonValue, SecretsError>>,
        recorded_gets: RefCell<Vec<String>>,
        recorded_posts: RefCell<Vec<(String, JsonValue)>>,
    }

    impl StubTransport {
        fn healthy() -> Self {
            let mut transport = Self {
                get_responses: BTreeMap::new(),
                post_responses: BTreeMap::new(),
                recorded_gets: RefCell::new(Vec::new()),
                recorded_posts: RefCell::new(Vec::new()),
            };
            transport.set_health("unsealed", "operational", &[]);
            transport
        }

        fn set_health(&mut self, state: &str, detail: &str, affected: &[&str]) {
            let mut map = BTreeMap::new();
            map.insert(
                String::from("state"),
                JsonValue::String(String::from(state)),
            );
            map.insert(
                String::from("detail"),
                JsonValue::String(String::from(detail)),
            );
            map.insert(
                String::from("affected_capabilities"),
                JsonValue::Array(
                    affected
                        .iter()
                        .map(|s| JsonValue::String(String::from(*s)))
                        .collect(),
                ),
            );
            self.get_responses
                .insert(String::from("/v1/sys/health"), Ok(JsonValue::Object(map)));
        }

        fn set_secret(&mut self, path: &str, value: &str) {
            let mut data = BTreeMap::new();
            data.insert(
                String::from("secret"),
                JsonValue::String(String::from(value)),
            );
            let mut root = BTreeMap::new();
            root.insert(String::from("data"), JsonValue::Object(data));
            self.get_responses
                .insert(String::from(path), Ok(JsonValue::Object(root)));
        }
    }

    impl OpenBaoTransport for StubTransport {
        fn get(&self, path: &str) -> Result<JsonValue, SecretsError> {
            self.recorded_gets.borrow_mut().push(String::from(path));
            self.get_responses
                .get(path)
                .cloned()
                .unwrap_or(Err(SecretsError::NotFound))
        }

        fn post(&self, path: &str, body: &JsonValue) -> Result<JsonValue, SecretsError> {
            self.recorded_posts
                .borrow_mut()
                .push((String::from(path), body.clone()));
            self.post_responses
                .get(path)
                .cloned()
                .unwrap_or(Err(SecretsError::NotFound))
        }
    }

    fn caller_for(
        tenant: TenantId,
        purposes: &[SecretPurpose],
        prefixes: &[&str],
        issued_at: u64,
        ttl: u64,
    ) -> Result<WorkloadCallerContext, Box<dyn std::error::Error>> {
        let lease = IssuedLease::new(
            "lease-001",
            tenant,
            principal("workload:server-a")?,
            issued_at,
            ttl,
        )?;
        let purpose_set = purposes.iter().copied().collect();
        let prefix_set = prefixes.iter().map(|s| String::from(*s)).collect();
        Ok(WorkloadCallerContext::new(lease, purpose_set, prefix_set)?)
    }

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

        // Reserved administrative and tenant-approval roots fail closed.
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

        // Structural validation edge cases.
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
        let mat = SecretMaterial::new(b"top-secret-password".to_vec())?;
        assert_eq!(mat.len(), 19);
        assert_eq!(mat.expose_bytes(), b"top-secret-password");
        let debug_str = format!("{mat:?}");
        assert_eq!(debug_str, "SecretMaterial([REDACTED])");
        assert!(!debug_str.contains("top-secret"));

        // Safe non-secret text passes without false positives (including _ / - boundary chars and
        // 11-char suffix below the 12-char token threshold).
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
        assert!(reject_secret_in_surface("s.123456789012").is_err());

        for leaked in [
            "-----BEGIN PRIVATE KEY-----\nabc",
            "-----BEGIN EC PRIVATE KEY-----\nabc",
            "-----BEGIN RSA PRIVATE KEY-----\nabc",
            "-----BEGIN OPENSSH PRIVATE KEY-----\nabc",
            "-----BEGIN ENCRYPTED PRIVATE KEY-----\nabc",
            "token=hvs.CAESIJ1234567890abcdef",
            "hvb.AAAAA1234567890abcdef",
            "hvr.AAAAA1234567890abcdef",
            "auth s.abcdef1234567890",
            "SECRET_ID=abcd-1234",
            "X-Vault-Token: foo",
            "X-OpenBao-Token: bar",
            "BAO_TOKEN=xyz",
            "VAULT_TOKEN=xyz",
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

        // Acyclic multi-hop diamond auto-unseal graph (including duplicate edge) succeeds.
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

        // Blank, direct self-loop, and transitive cycles fail closed.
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

        // Backup recovery requires both surviving seal keys and independent tenant trust recovery.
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

    #[test]
    fn workload_auth_wrapped_token_lease_and_access_enforcement() -> TestResult {
        let ta = tenant_a()?;
        let tb = tenant_b()?;
        let issuer = principal("workload:issuer")?;
        let consumer = principal("workload:consumer")?;

        assert!(
            AppRoleBootstrap::new(
                issuer.clone(),
                issuer.clone(),
                MAX_SECRET_ID_TTL_SECS,
                MAX_SECRET_ID_USES,
                MAX_WORKLOAD_TOKEN_TTL_SECS,
            )
            .is_err()
        );
        assert!(AppRoleBootstrap::new(issuer.clone(), consumer.clone(), 0, 1, 600).is_err());
        assert!(
            AppRoleBootstrap::new(
                issuer.clone(),
                consumer.clone(),
                MAX_SECRET_ID_TTL_SECS + 1,
                1,
                600,
            )
            .is_err()
        );
        assert!(AppRoleBootstrap::new(issuer.clone(), consumer.clone(), 60, 2, 600).is_err());
        assert!(AppRoleBootstrap::new(issuer.clone(), consumer.clone(), 60, 0, 600).is_err());
        assert!(AppRoleBootstrap::new(issuer.clone(), consumer.clone(), 60, 1, 0).is_err());
        assert!(
            AppRoleBootstrap::new(
                issuer.clone(),
                consumer.clone(),
                60,
                1,
                MAX_WORKLOAD_TOKEN_TTL_SECS + 1,
            )
            .is_err()
        );

        let approle = AppRoleBootstrap::new(
            issuer.clone(),
            consumer.clone(),
            MAX_SECRET_ID_TTL_SECS,
            MAX_SECRET_ID_USES,
            MAX_WORKLOAD_TOKEN_TTL_SECS,
        )?;
        assert_eq!(approle.issuer_role(), &issuer);
        assert_eq!(approle.consumer_role(), &consumer);
        assert_eq!(approle.secret_id_ttl_secs(), MAX_SECRET_ID_TTL_SECS);
        assert_eq!(approle.token_ttl_secs(), MAX_WORKLOAD_TOKEN_TTL_SECS);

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
        ] {
            assert!(
                WorkloadAuthMethod::SpiffeWorkloadApi {
                    spiffe_id: String::from(bad_spiffe),
                }
                .validate()
                .is_err()
            );
        }

        let oidc = WorkloadAuthMethod::OidcWorkloadIdentity {
            issuer: String::from("https://issuer.example"),
            subject: String::from("system:serviceaccount:munio:server"),
        };
        assert!(oidc.validate().is_ok());
        assert!(oidc.is_runtime_workload_identity());
        assert!(
            WorkloadAuthMethod::OidcWorkloadIdentity {
                issuer: String::from("http://insecure.example"),
                subject: String::from("sub"),
            }
            .validate()
            .is_err()
        );
        assert!(
            WorkloadAuthMethod::OidcWorkloadIdentity {
                issuer: String::from("https://issuer.example"),
                subject: String::new(),
            }
            .validate()
            .is_err()
        );

        let approle_method = WorkloadAuthMethod::AppRole(approle);
        assert!(approle_method.validate().is_ok());
        assert!(!approle_method.is_runtime_workload_identity());

        // Single-use response-wrapped token lifecycle.
        let secret = SecretMaterial::new(b"bootstrap-secret-id".to_vec())?;
        let mut wrapped = ResponseWrappedToken::wrap(
            "wrap-1",
            issuer.clone(),
            consumer.clone(),
            1_000,
            MAX_RESPONSE_WRAP_TTL_SECS,
            secret,
        )?;
        assert_eq!(wrapped.wrap_id(), "wrap-1");
        assert!(!wrapped.is_unwrapped());
        assert!(
            wrapped
                .unwrap_once(&principal("workload:impostor")?, &consumer, 1_010)
                .is_err()
        );
        assert!(
            wrapped
                .unwrap_once(&issuer, &principal("workload:other")?, 1_010)
                .is_err()
        );
        assert_eq!(
            wrapped.unwrap_once(&issuer, &consumer, 999).err(),
            Some(SecretsError::LeaseExpired)
        );
        assert_eq!(
            wrapped
                .unwrap_once(&issuer, &consumer, 1_000 + MAX_RESPONSE_WRAP_TTL_SECS)
                .err(),
            Some(SecretsError::LeaseExpired)
        );
        let unwrapped = wrapped.unwrap_once(&issuer, &consumer, 1_000)?;
        assert_eq!(unwrapped.expose_bytes(), b"bootstrap-secret-id");
        assert!(wrapped.is_unwrapped());
        assert_eq!(
            wrapped.unwrap_once(&issuer, &consumer, 1_051).err(),
            Some(SecretsError::TokenAlreadyUnwrapped)
        );

        // Wrap constructor rejection boundaries.
        assert!(
            ResponseWrappedToken::wrap(
                "",
                issuer.clone(),
                consumer.clone(),
                10,
                60,
                SecretMaterial::new(b"x".to_vec())?,
            )
            .is_err()
        );
        assert!(
            ResponseWrappedToken::wrap(
                "w",
                issuer.clone(),
                issuer.clone(),
                10,
                60,
                SecretMaterial::new(b"x".to_vec())?,
            )
            .is_err()
        );
        assert!(
            ResponseWrappedToken::wrap(
                "w",
                issuer.clone(),
                consumer.clone(),
                10,
                121,
                SecretMaterial::new(b"x".to_vec())?,
            )
            .is_err()
        );
        assert!(
            ResponseWrappedToken::wrap(
                "w",
                issuer.clone(),
                consumer.clone(),
                u64::MAX,
                10,
                SecretMaterial::new(b"x".to_vec())?,
            )
            .is_err()
        );

        // Lease boundaries, renewal at 2/3 threshold, re-auth, and revocation.
        assert!(IssuedLease::new("", ta.clone(), consumer.clone(), 100, 300).is_err());
        assert!(IssuedLease::new("l", TenantId::nil(), consumer.clone(), 100, 300).is_err());
        assert!(IssuedLease::new("l", ta.clone(), consumer.clone(), 100, 0).is_err());
        assert!(IssuedLease::new("l", ta.clone(), consumer.clone(), 100, 3_601).is_err());
        assert!(IssuedLease::new("l", ta.clone(), consumer.clone(), u64::MAX, 10).is_err());

        let mut lease = IssuedLease::new("lease-42", ta.clone(), consumer.clone(), 1_000, 300)?;
        assert_eq!(lease.lease_id(), "lease-42");
        assert_eq!(lease.tenant_id(), &ta);
        assert_eq!(lease.principal_id(), &consumer);
        assert_eq!(lease.reauth_generation(), 1);
        assert_eq!(lease.expires_at_secs(), 1_300);
        assert_eq!(lease.renewal_threshold_secs(), 1_200);
        assert_eq!(lease.state_at(999), LeaseState::Expired);
        assert_eq!(lease.state_at(1_000), LeaseState::Active);
        assert_eq!(lease.state_at(1_199), LeaseState::Active);
        assert_eq!(lease.state_at(1_200), LeaseState::RenewalAtRisk);
        assert_eq!(lease.state_at(1_299), LeaseState::RenewalAtRisk);
        assert_eq!(lease.state_at(1_300), LeaseState::Expired);

        assert!(lease.renew(1_200, &issuer, 300).is_err());
        assert!(lease.renew(1_200, &consumer, 0).is_err());
        assert!(lease.renew(1_200, &consumer, 3_601).is_err());
        assert_eq!(
            lease.renew(1_300, &consumer, 300),
            Err(SecretsError::LeaseExpired)
        );
        assert!(
            lease
                .renew(1_200, &consumer, MAX_WORKLOAD_TOKEN_TTL_SECS)
                .is_ok()
        );
        assert_eq!(lease.reauth_generation(), 2);
        assert_eq!(lease.expires_at_secs(), 1_200 + MAX_WORKLOAD_TOKEN_TTL_SECS);
        assert_eq!(lease.state_at(1_200), LeaseState::Active);
        lease.revoke();
        assert_eq!(lease.state_at(1_200), LeaseState::Revoked);
        assert_eq!(
            lease.renew(1_200, &consumer, 600),
            Err(SecretsError::LeaseRevoked)
        );

        // Caller access enforcement (segment prefix boundary, purpose, tenant, lease).
        let caller = caller_for(
            ta.clone(),
            &[SecretPurpose::DatabaseCredential],
            &["db/app"],
            1_000,
            600,
        )?;
        assert_eq!(caller.lease().lease_id(), "lease-001");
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
            ta,
            SecretPurpose::ConnectorCredential,
            "db/app/ro",
            None,
        )?;
        let wrong_tenant = SecretRef::new(
            SecretProviderKind::OpenBao,
            tb,
            SecretPurpose::DatabaseCredential,
            "db/app/ro",
            None,
        )?;
        assert!(caller.enforce_access(&allowed_exact, 1_100).is_ok());
        assert!(caller.enforce_access(&allowed_child, 1_100).is_ok());
        assert!(matches!(
            caller.enforce_access(&sibling_prefix, 1_100),
            Err(SecretsError::PathNotAuthorized(_))
        ));
        assert!(matches!(
            caller.enforce_access(&wrong_purpose, 1_100),
            Err(SecretsError::PathNotAuthorized(_))
        ));
        assert_eq!(
            caller.enforce_access(&wrong_tenant, 1_100),
            Err(SecretsError::TenantMismatch)
        );
        assert_eq!(
            caller.enforce_access(&allowed_exact, 1_600),
            Err(SecretsError::LeaseExpired)
        );
        Ok(())
    }

    #[test]
    fn storage_kek_ring_lifecycle_rewrap_reencrypt_and_escrow_stop_gate() -> TestResult {
        let ta = tenant_a()?;
        let tb = tenant_b()?;

        // Control rejections.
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
        let mut ring = StorageKekRing::new(
            ta.clone(),
            "storage/blobs",
            SecretBytes::from_array([0x11; 32]),
            StorageEncryptionControls::standard(86_400),
        )?;
        assert_eq!(ring.tenant_id(), &ta);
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
                    "obj-1",
                    protected,
                    &SecretBytes::from_array([0x22; 32]),
                    [1; 12],
                    [2; 12],
                    b"sensitive",
                ),
                Err(SecretsError::ProtectedClassRequiresMne3)
            );
        }

        // Unprotected object wrap and roundtrip unwrap.
        let wrapped = ring.wrap_unprotected_object(
            &aead,
            "obj-1",
            PayloadClass::Unprotected,
            &SecretBytes::from_array([0x22; 32]),
            [1; 12],
            [2; 12],
            b"artifact-index-payload",
        )?;
        assert_eq!(wrapped.tenant_id(), &ta);
        assert_eq!(wrapped.key_name(), "storage/blobs");
        assert_eq!(wrapped.object_id(), "obj-1");
        assert_eq!(wrapped.payload_class(), PayloadClass::Unprotected);
        assert_eq!(wrapped.object_revision(), 1);
        assert_eq!(wrapped.kek_version(), 1);
        assert!(wrapped.protected_envelope_digest().is_none());
        let opened = ring.unwrap_object(&aead, &wrapped)?;
        assert_eq!(opened.expose_bytes(), b"artifact-index-payload");

        // Rotate KEK to v2, rewrap DEK preserving ciphertext and object_revision.
        let v2 = ring.rotate(SecretBytes::from_array([0x33; 32]))?;
        assert_eq!(v2, 2);
        assert_eq!(ring.latest_version(), 2);
        assert_eq!(ring.version_state(1), Some(KeyLifecycleState::DecryptOnly));
        assert_eq!(ring.version_state(2), Some(KeyLifecycleState::Active));

        let rewrapped = ring.rewrap_dek(&aead, &wrapped, [3; 12])?;
        assert_eq!(rewrapped.kek_version(), 2);
        assert_eq!(rewrapped.object_revision(), 1);
        assert_eq!(rewrapped.ciphertext(), wrapped.ciphertext());
        assert_eq!(rewrapped.object_nonce(), wrapped.object_nonce());
        assert_eq!(rewrapped.object_tag(), wrapped.object_tag());
        let opened_rewrapped = ring.unwrap_object(&aead, &rewrapped)?;
        assert_eq!(opened_rewrapped.expose_bytes(), b"artifact-index-payload");

        // Re-encrypt advances object_revision and changes ciphertext.
        let reencrypted = ring.reencrypt_object(
            &aead,
            &rewrapped,
            &SecretBytes::from_array([0x44; 32]),
            [4; 12],
            [5; 12],
        )?;
        assert_eq!(reencrypted.object_revision(), 2);
        assert_eq!(reencrypted.kek_version(), 2);
        assert_ne!(reencrypted.ciphertext(), rewrapped.ciphertext());
        let opened_reenc = ring.unwrap_object(&aead, &reencrypted)?;
        assert_eq!(opened_reenc.expose_bytes(), b"artifact-index-payload");

        // Advance min_decryption_version to 2; v1 object fails closed with KeyVersionUnavailable.
        ring.set_min_decryption_version(2)?;
        assert_eq!(ring.controls().min_decryption_version, 2);
        assert_eq!(ring.controls().min_encryption_version, 2);
        assert_eq!(
            ring.set_min_decryption_version(1),
            Err(SecretsError::KeyVersionUnavailable(1))
        );
        assert_eq!(
            ring.set_min_decryption_version(3),
            Err(SecretsError::KeyVersionUnavailable(3))
        );
        assert_eq!(
            ring.unwrap_object(&aead, &wrapped).err(),
            Some(SecretsError::KeyVersionUnavailable(1))
        );

        // Destruction requires explicit approval and refuses active/live versions.
        let approval = KeyDestructionApproval {
            dependency_inventory_verified: true,
            backup_restore_verified: true,
            approval_record_id: String::from("chg-2026-0042"),
        };
        assert!(matches!(
            ring.destroy_version(2, &approval),
            Err(SecretsError::KeyRetirementUnapproved(_))
        ));
        assert!(matches!(
            ring.destroy_version(
                1,
                &KeyDestructionApproval {
                    dependency_inventory_verified: false,
                    backup_restore_verified: true,
                    approval_record_id: String::from("chg-1"),
                }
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
                }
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
                }
            ),
            Err(SecretsError::KeyRetirementUnapproved(_))
        ));
        ring.destroy_version(1, &approval)?;
        assert_eq!(ring.version_state(1), Some(KeyLifecycleState::Destroyed));
        assert_eq!(
            ring.destroy_version(1, &approval),
            Err(SecretsError::KeyVersionDestroyed(1))
        );
        assert_eq!(
            ring.unwrap_object(&aead, &wrapped).err(),
            Some(SecretsError::KeyVersionDestroyed(1))
        );

        // Cross-tenant and cross-ring unwrapping rejected.
        let other_ring = StorageKekRing::new(
            tb,
            "storage/blobs",
            SecretBytes::from_array([0x33; 32]),
            StorageEncryptionControls::standard(86_400),
        )?;
        assert_eq!(
            other_ring.unwrap_object(&aead, &reencrypted).err(),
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

    #[test]
    fn pki_policy_spiffe_validation_leaf_renewal_and_session_revalidation() -> TestResult {
        let ta = tenant_a()?;
        let tb = tenant_b()?;
        let mut prefixes = BTreeSet::new();
        prefixes.insert(String::from("/ns/core/sa"));
        let mut ekus = BTreeSet::new();
        ekus.insert(CertEku::ClientAuth);
        ekus.insert(CertEku::ServerAuth);

        let policy = PkiIssuancePolicy::new(
            "munio.example",
            prefixes.clone(),
            ekus.clone(),
            MAX_LEAF_TTL_SECS,
            false,
            true,
        )?;
        assert_eq!(policy.trust_domain(), "munio.example");
        assert_eq!(policy.max_leaf_ttl_secs(), MAX_LEAF_TTL_SECS);

        // Policy constructor rejections.
        assert!(
            PkiIssuancePolicy::new(
                "BAD.DOMAIN",
                prefixes.clone(),
                ekus.clone(),
                3_600,
                false,
                true
            )
            .is_err()
        );
        assert!(
            PkiIssuancePolicy::new(
                "munio.example",
                BTreeSet::new(),
                ekus.clone(),
                3_600,
                false,
                true
            )
            .is_err()
        );
        assert!(
            PkiIssuancePolicy::new(
                "munio.example",
                prefixes.clone(),
                BTreeSet::new(),
                3_600,
                false,
                true
            )
            .is_err()
        );
        assert!(
            PkiIssuancePolicy::new(
                "munio.example",
                prefixes.clone(),
                ekus.clone(),
                0,
                false,
                true
            )
            .is_err()
        );
        assert!(
            PkiIssuancePolicy::new(
                "munio.example",
                prefixes.clone(),
                ekus.clone(),
                MAX_LEAF_TTL_SECS + 1,
                false,
                true,
            )
            .is_err()
        );
        assert!(
            PkiIssuancePolicy::new(
                "munio.example",
                prefixes.clone(),
                ekus.clone(),
                3_600,
                true,
                true
            )
            .is_err()
        );
        assert!(
            PkiIssuancePolicy::new("munio.example", prefixes.clone(), ekus, 3_600, false, false)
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

        // CSR validation.
        let valid_csr = PkiCsrRequest {
            tenant_id: ta.clone(),
            spiffe_uri: String::from("spiffe://munio.example/ns/core/sa/api"),
            requested_ekus: [CertEku::ClientAuth].into_iter().collect(),
            requested_ttl_secs: 3_600,
            is_ca: false,
            local_key_generated: true,
            public_key_fingerprint: Sha256Digest::from_bytes([0xaa; 32]),
            csr_der_bytes: vec![0x30, 0x82, 0x01, 0x00],
        };
        assert!(policy.validate_csr(&valid_csr).is_ok());

        let mut ca_csr = valid_csr.clone();
        ca_csr.is_ca = true;
        assert!(policy.validate_csr(&ca_csr).is_err());

        let mut server_gen_csr = valid_csr.clone();
        server_gen_csr.local_key_generated = false;
        assert!(policy.validate_csr(&server_gen_csr).is_err());

        let mut long_ttl_csr = valid_csr.clone();
        long_ttl_csr.requested_ttl_secs = MAX_LEAF_TTL_SECS + 1;
        assert!(policy.validate_csr(&long_ttl_csr).is_err());

        let mut empty_der_csr = valid_csr;
        empty_der_csr.csr_der_bytes.clear();
        assert!(policy.validate_csr(&empty_der_csr).is_err());

        // Leaf metadata renewal at 2/3 threshold and revocation.
        let mut leaf = IssuedLeafCertMetadata::new(
            "01:ab:cd",
            ta.clone(),
            "spiffe://munio.example/ns/core/sa/api",
            [CertEku::ClientAuth].into_iter().collect(),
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

        // Session revalidation across all distinct failure causes.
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

    #[test]
    fn providers_openbao_vault_compat_and_offline_local_enforce_boundaries() -> TestResult {
        let ta = tenant_a()?;

        // OpenBao provider qualification and operations.
        assert!(
            OpenBaoProvider::new(
                StubTransport::healthy(),
                OpenBaoQualification {
                    openbao_version: String::from("2.2.0"),
                    seal_cluster_id: String::from("bao-1"),
                    api_compat_verified: false,
                }
            )
            .is_err()
        );

        let mut transport = StubTransport::healthy();
        let db_path = format!("/v1/tenants/{ta}/database-credential/db/app?version=3");
        transport.set_secret(&db_path, "ephemeral-db-pass");
        let pki_path = format!("/v1/tenants/{ta}/pki/sign");
        let mut pki_resp = BTreeMap::new();
        pki_resp.insert(
            String::from("serial_number"),
            JsonValue::String(String::from("aa:bb:cc")),
        );
        pki_resp.insert(String::from("trust_bundle_epoch"), JsonValue::Int(2));
        pki_resp.insert(String::from("ttl_secs"), JsonValue::Int(1_800));
        transport
            .post_responses
            .insert(pki_path, Ok(JsonValue::Object(pki_resp)));

        let openbao = OpenBaoProvider::new(
            transport,
            OpenBaoQualification {
                openbao_version: String::from("2.2.0"),
                seal_cluster_id: String::from("bao-prod-1"),
                api_compat_verified: true,
            },
        )?;
        assert_eq!(openbao.provider_kind(), SecretProviderKind::OpenBao);
        assert_eq!(openbao.qualification().openbao_version, "2.2.0");
        assert_eq!(openbao.health()?.detail(), "operational");

        let caller = caller_for(
            ta.clone(),
            &[
                SecretPurpose::DatabaseCredential,
                SecretPurpose::TransportPki,
            ],
            &["db/app", "pki"],
            1_000,
            600,
        )?;
        let secret_ref = SecretRef::new(
            SecretProviderKind::OpenBao,
            ta.clone(),
            SecretPurpose::DatabaseCredential,
            "db/app",
            Some(3),
        )?;
        let resolved = openbao.resolve_secret(&caller, &secret_ref, 1_100)?;
        assert_eq!(resolved.expose_bytes(), b"ephemeral-db-pass");

        let policy = PkiIssuancePolicy::new(
            "munio.example",
            [String::from("/ns/core/sa")].into_iter().collect(),
            [CertEku::ClientAuth].into_iter().collect(),
            3_600,
            false,
            true,
        )?;
        let csr = PkiCsrRequest {
            tenant_id: ta.clone(),
            spiffe_uri: String::from("spiffe://munio.example/ns/core/sa/api"),
            requested_ekus: [CertEku::ClientAuth].into_iter().collect(),
            requested_ttl_secs: 1_800,
            is_ca: false,
            local_key_generated: true,
            public_key_fingerprint: Sha256Digest::from_bytes([0x12; 32]),
            csr_der_bytes: vec![0x30, 0x01],
        };
        let leaf = openbao.issue_leaf_certificate(&caller, &policy, &csr, 1_100)?;
        assert_eq!(leaf.serial_number(), "aa:bb:cc");
        assert_eq!(leaf.trust_bundle_epoch(), 2);
        assert_eq!(leaf.expires_at_secs(), 2_900);

        // Sealed OpenBao fails closed with zero static fallback.
        let mut sealed_transport = StubTransport::healthy();
        sealed_transport.set_health("sealed", "hsm unavailable", &["db", "pki"]);
        let sealed_openbao = OpenBaoProvider::new(
            sealed_transport,
            OpenBaoQualification {
                openbao_version: String::from("2.2.0"),
                seal_cluster_id: String::from("bao-prod-1"),
                api_compat_verified: true,
            },
        )?;
        assert!(matches!(
            sealed_openbao.resolve_secret(&caller, &secret_ref, 1_100),
            Err(SecretsError::CustodyUnavailable {
                state: CustodyHealthState::Sealed,
                ..
            })
        ));

        // Vault-compat requires separate qualification per capability.
        let mut vault_transport = StubTransport::healthy();
        let vault_db_path = format!("/v1/tenants/{ta}/database-credential/db/app");
        vault_transport.set_secret(&vault_db_path, "vault-secret");
        let vault = VaultCompatProvider::new(
            vault_transport,
            VaultCompatQualification {
                vendor_version: String::from("1.17.2"),
                seal_cluster_id: String::from("vault-ext-1"),
                secret_api_qualified: true,
                pki_api_qualified: false,
                storage_api_qualified: false,
            },
        )?;
        assert_eq!(vault.provider_kind(), SecretProviderKind::VaultCompat);
        assert_eq!(vault.qualification().vendor_version, "1.17.2");
        let vault_ref = SecretRef::new(
            SecretProviderKind::VaultCompat,
            ta.clone(),
            SecretPurpose::DatabaseCredential,
            "db/app",
            None,
        )?;
        assert_eq!(
            vault
                .resolve_secret(&caller, &vault_ref, 1_100)
                .map(|m| m.expose_bytes().to_vec()),
            Ok(b"vault-secret".to_vec())
        );
        // Rejects PKI because pki_api_qualified == false.
        assert!(matches!(
            vault.issue_leaf_certificate(&caller, &policy, &csr, 1_100),
            Err(SecretsError::ProviderNotQualified(_))
        ));
        // Rejects mismatched provider kind in SecretRef.
        assert!(matches!(
            vault.resolve_secret(&caller, &secret_ref, 1_100),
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
                .resolve_secret(&caller, &offline_ref, 1_100)
                .map(|m| m.expose_bytes().to_vec()),
            Ok(b"offline-db-secret".to_vec())
        );
        assert!(matches!(
            offline.resolve_secret(&caller, &secret_ref, 1_100),
            Err(SecretsError::OfflineCallForbidden(_))
        ));
        assert!(matches!(
            offline.issue_leaf_certificate(&caller, &policy, &csr, 1_100),
            Err(SecretsError::OfflineCallForbidden(_))
        ));
        offline.set_health_state(CustodyHealthState::Sealed);
        let offline_health = offline.health()?;
        assert_eq!(offline_health.state(), CustodyHealthState::Sealed);
        assert!(matches!(
            offline.resolve_secret(&caller, &offline_ref, 1_100),
            Err(SecretsError::CustodyUnavailable {
                state: CustodyHealthState::Sealed,
                ..
            })
        ));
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
                MunioExitCode::CryptoProfileUnavailable,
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
                MunioExitCode::CryptoProfileUnavailable,
            ),
            (
                SecretsError::KeyVersionDestroyed(1),
                "key_version_destroyed",
                MunioExitCode::CryptoProfileUnavailable,
            ),
            (
                SecretsError::KeyRetirementUnapproved("approval"),
                "key_retirement_unapproved",
                MunioExitCode::PolicyRefused,
            ),
            (
                SecretsError::StorageCryptoFailure("aead"),
                "storage_crypto_failure",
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
    fn storage_protected_envelope_edge_cases_and_aead_failures() -> TestResult {
        let ta = tenant_a()?;
        let tb = tenant_b()?;
        let aead = TestAead;

        // Ring constructor boundaries.
        assert!(
            StorageKekRing::new(
                TenantId::nil(),
                "storage/blobs",
                SecretBytes::from_array([0x11; 32]),
                StorageEncryptionControls::standard(86_400),
            )
            .is_err()
        );
        let mut high_min = StorageEncryptionControls::standard(86_400);
        high_min.min_decryption_version = 2;
        high_min.min_encryption_version = 2;
        assert!(
            StorageKekRing::new(
                ta.clone(),
                "storage/blobs",
                SecretBytes::from_array([0x11; 32]),
                high_min,
            )
            .is_err()
        );
        let mut high_enc = StorageEncryptionControls::standard(86_400);
        high_enc.min_encryption_version = 2;
        assert!(
            StorageKekRing::new(
                ta.clone(),
                "storage/blobs",
                SecretBytes::from_array([0x11; 32]),
                high_enc,
            )
            .is_err()
        );

        let mut ring = StorageKekRing::new(
            ta.clone(),
            "storage/blobs",
            SecretBytes::from_array([0x11; 32]),
            StorageEncryptionControls::standard(86_400),
        )?;

        // Empty object_id and empty plaintext rejected.
        assert!(
            ring.wrap_unprotected_object(
                &aead,
                "",
                PayloadClass::Unprotected,
                &SecretBytes::from_array([0x22; 32]),
                [1; 12],
                [2; 12],
                b"data",
            )
            .is_err()
        );
        assert!(
            ring.wrap_unprotected_object(
                &aead,
                "obj-empty",
                PayloadClass::Unprotected,
                &SecretBytes::from_array([0x22; 32]),
                [1; 12],
                [2; 12],
                b"",
            )
            .is_err()
        );

        // Protected mne3 envelope defense-in-depth wrapping, digest binding, tenant isolation,
        // rewrap, and re-encrypt.
        let sealed_bytes = b"mne3-ciphertext-envelope-bytes-v1";
        let digest = try_sha512(sealed_bytes)?;
        let env_ref = EncryptedEnvelopeRef::new(
            MNE3_SUITE_ID,
            PayloadClass::EscrowSecret,
            ta.clone(),
            String::from("ks-escrow"),
            1,
            digest,
        )?;
        let wrong_tenant_env = EncryptedEnvelopeRef::new(
            MNE3_SUITE_ID,
            PayloadClass::EscrowSecret,
            tb,
            String::from("ks-escrow"),
            1,
            digest,
        )?;
        assert_eq!(
            ring.wrap_protected_envelope(
                &aead,
                "escrow-obj-1",
                &wrong_tenant_env,
                sealed_bytes,
                &SecretBytes::from_array([0x55; 32]),
                [7; 12],
                [8; 12],
            ),
            Err(SecretsError::TenantMismatch)
        );
        assert!(matches!(
            ring.wrap_protected_envelope(
                &aead,
                "escrow-obj-1",
                &env_ref,
                b"tampered-envelope-bytes",
                &SecretBytes::from_array([0x55; 32]),
                [7; 12],
                [8; 12],
            ),
            Err(SecretsError::StorageCryptoFailure(_))
        ));

        let wrapped_prot = ring.wrap_protected_envelope(
            &aead,
            "escrow-obj-1",
            &env_ref,
            sealed_bytes,
            &SecretBytes::from_array([0x55; 32]),
            [7; 12],
            [8; 12],
        )?;
        assert_eq!(wrapped_prot.payload_class(), PayloadClass::EscrowSecret);
        assert_eq!(wrapped_prot.protected_envelope_digest(), Some(&digest));
        let opened_prot = ring.unwrap_object(&aead, &wrapped_prot)?;
        assert_eq!(opened_prot.expose_bytes(), sealed_bytes);

        // Rotate to v2: cannot destroy v1 while min_decryption_version == 1.
        let _v2 = ring.rotate(SecretBytes::from_array([0x66; 32]))?;
        let approval = KeyDestructionApproval {
            dependency_inventory_verified: true,
            backup_restore_verified: true,
            approval_record_id: String::from("chg-99"),
        };
        assert!(matches!(
            ring.destroy_version(1, &approval),
            Err(SecretsError::KeyRetirementUnapproved(_))
        ));

        let rewrapped_prot = ring.rewrap_dek(&aead, &wrapped_prot, [9; 12])?;
        assert_eq!(rewrapped_prot.kek_version(), 2);
        assert_eq!(rewrapped_prot.protected_envelope_digest(), Some(&digest));
        assert_eq!(
            ring.unwrap_object(&aead, &rewrapped_prot)?.expose_bytes(),
            sealed_bytes
        );
        let reenc_prot = ring.reencrypt_object(
            &aead,
            &rewrapped_prot,
            &SecretBytes::from_array([0x77; 32]),
            [10; 12],
            [11; 12],
        )?;
        assert_eq!(reenc_prot.object_revision(), 2);
        assert_eq!(reenc_prot.protected_envelope_digest(), Some(&digest));
        assert_eq!(
            ring.unwrap_object(&aead, &reenc_prot)?.expose_bytes(),
            sealed_bytes
        );

        // Idempotent set_min_decryption_version(2) + unknown version destruction.
        ring.set_min_decryption_version(2)?;
        ring.set_min_decryption_version(2)?;
        assert_eq!(
            ring.destroy_version(0, &approval),
            Err(SecretsError::KeyVersionUnavailable(0))
        );

        // Same-tenant different key_name ring rejected.
        let sibling_ring = StorageKekRing::new(
            ta.clone(),
            "storage/other",
            SecretBytes::from_array([0x66; 32]),
            StorageEncryptionControls::standard(86_400),
        )?;
        assert!(matches!(
            sibling_ring.unwrap_object(&aead, &reenc_prot),
            Err(SecretsError::StorageCryptoFailure(_))
        ));
        // Fresh ring with same tenant+name at v1 cannot find v2 key.
        let v1_only_ring = StorageKekRing::new(
            ta,
            "storage/blobs",
            SecretBytes::from_array([0x11; 32]),
            StorageEncryptionControls::standard(86_400),
        )?;
        assert_eq!(
            v1_only_ring.unwrap_object(&aead, &reenc_prot).err(),
            Some(SecretsError::KeyVersionUnavailable(2))
        );

        // AEAD failure propagation on seal (DEK wrap, object seal, DEK rewrap) and open (DEK,
        // short DEK length, object open).
        assert!(matches!(
            ring.wrap_unprotected_object(
                &FailingAead::new(1, 0, false),
                "obj-fail-1",
                PayloadClass::Unprotected,
                &SecretBytes::from_array([0x22; 32]),
                [1; 12],
                [2; 12],
                b"abc",
            ),
            Err(SecretsError::StorageCryptoFailure(_))
        ));
        assert!(matches!(
            ring.wrap_unprotected_object(
                &FailingAead::new(2, 0, false),
                "obj-fail-2",
                PayloadClass::Unprotected,
                &SecretBytes::from_array([0x22; 32]),
                [1; 12],
                [2; 12],
                b"abc",
            ),
            Err(SecretsError::StorageCryptoFailure(_))
        ));
        assert!(matches!(
            ring.rewrap_dek(&FailingAead::new(1, 0, false), &reenc_prot, [12; 12]),
            Err(SecretsError::StorageCryptoFailure(_))
        ));
        assert!(matches!(
            ring.unwrap_object(&FailingAead::new(0, 1, false), &reenc_prot),
            Err(SecretsError::StorageCryptoFailure(_))
        ));
        assert!(matches!(
            ring.unwrap_object(&FailingAead::new(0, 2, false), &reenc_prot),
            Err(SecretsError::StorageCryptoFailure(_))
        ));
        assert!(matches!(
            ring.unwrap_object(&FailingAead::new(0, 0, true), &reenc_prot),
            Err(SecretsError::StorageCryptoFailure(_))
        ));
        Ok(())
    }

    #[test]
    fn pki_boundary_validation_and_session_edge_cases() -> TestResult {
        let ta = tenant_a()?;
        assert_eq!(CertEku::ClientAuth.as_str(), "client-auth");
        assert_eq!(CertEku::ServerAuth.as_str(), "server-auth");

        let prefixes: BTreeSet<String> = [String::from("/ns/core/sa")].into_iter().collect();
        let ekus: BTreeSet<CertEku> = [CertEku::ClientAuth].into_iter().collect();

        // Trust domain edge cases (including exact 255-byte boundary accepted).
        let max_domain = "a".repeat(255);
        assert!(
            PkiIssuancePolicy::new(
                max_domain.as_str(),
                prefixes.clone(),
                ekus.clone(),
                3_600,
                false,
                true,
            )
            .is_ok()
        );
        let long_domain = "a".repeat(256);
        for bad_domain in [
            "",
            ".leading.dot",
            "trailing.dot.",
            "-leading-dash",
            "trailing-dash-",
            "double..dot",
            "bad/slash",
            long_domain.as_str(),
        ] {
            assert!(
                validate_x509_svid_claim(
                    &format!("spiffe://{bad_domain}/ns/core/sa"),
                    "munio.example",
                    &prefixes,
                )
                .is_err()
            );
            assert!(
                PkiIssuancePolicy::new(
                    bad_domain,
                    prefixes.clone(),
                    ekus.clone(),
                    3_600,
                    false,
                    true
                )
                .is_err()
            );
        }

        // SPIFFE path edge cases (including exact 2048-byte boundary) + exact prefix match.
        let max_path = format!("/{}", "a".repeat(2047));
        let max_path_set: BTreeSet<String> = [max_path].into_iter().collect();
        assert!(
            PkiIssuancePolicy::new(
                "munio.example",
                max_path_set,
                ekus.clone(),
                3_600,
                false,
                true,
            )
            .is_ok()
        );
        let long_path = format!("/{}", "a".repeat(2049));
        for bad_prefix in [
            "no-leading-slash",
            "/",
            "/ns/./sa",
            "/ns/../sa",
            "/ns/bad char",
            long_path.as_str(),
        ] {
            let bad_set: BTreeSet<String> = [String::from(bad_prefix)].into_iter().collect();
            assert!(
                PkiIssuancePolicy::new("munio.example", bad_set, ekus.clone(), 3_600, false, true)
                    .is_err()
            );
        }
        let exact = validate_x509_svid_claim(
            "spiffe://munio.example/ns/core/sa",
            "munio.example",
            &prefixes,
        )?;
        assert_eq!(exact.path(), "/ns/core/sa");

        // CSR validation remaining branches: nil tenant, empty EKU, disallowed EKU, zero TTL.
        let policy =
            PkiIssuancePolicy::new("munio.example", prefixes, ekus.clone(), 3_600, false, true)?;
        let base_csr = PkiCsrRequest {
            tenant_id: ta.clone(),
            spiffe_uri: String::from("spiffe://munio.example/ns/core/sa/worker"),
            requested_ekus: ekus.clone(),
            requested_ttl_secs: 1_800,
            is_ca: false,
            local_key_generated: true,
            public_key_fingerprint: Sha256Digest::from_bytes([0xbb; 32]),
            csr_der_bytes: vec![0x30, 0x01],
        };
        let mut exact_max_ttl_csr = base_csr.clone();
        exact_max_ttl_csr.requested_ttl_secs = policy.max_leaf_ttl_secs();
        assert!(policy.validate_csr(&exact_max_ttl_csr).is_ok());

        let mut nil_tenant_csr = base_csr.clone();
        nil_tenant_csr.tenant_id = TenantId::nil();
        assert!(policy.validate_csr(&nil_tenant_csr).is_err());

        let mut empty_eku_csr = base_csr.clone();
        empty_eku_csr.requested_ekus.clear();
        assert!(policy.validate_csr(&empty_eku_csr).is_err());

        let mut wrong_eku_csr = base_csr.clone();
        wrong_eku_csr.requested_ekus = [CertEku::ServerAuth].into_iter().collect();
        assert!(policy.validate_csr(&wrong_eku_csr).is_err());

        let mut zero_ttl_csr = base_csr;
        zero_ttl_csr.requested_ttl_secs = 0;
        assert!(policy.validate_csr(&zero_ttl_csr).is_err());

        // IssuedLeafCertMetadata constructor validation branches and ekus() getter.
        assert!(
            IssuedLeafCertMetadata::new("", ta.clone(), "spiffe://a/b", ekus.clone(), 1, 10, 60)
                .is_err()
        );
        assert!(
            IssuedLeafCertMetadata::new(
                "01",
                TenantId::nil(),
                "spiffe://a/b",
                ekus.clone(),
                1,
                10,
                60
            )
            .is_err()
        );
        assert!(
            IssuedLeafCertMetadata::new("01", ta.clone(), "", ekus.clone(), 1, 10, 60).is_err()
        );
        assert!(
            IssuedLeafCertMetadata::new(
                "01",
                ta.clone(),
                "spiffe://a/b",
                BTreeSet::new(),
                1,
                10,
                60
            )
            .is_err()
        );
        assert!(
            IssuedLeafCertMetadata::new("01", ta.clone(), "spiffe://a/b", ekus.clone(), 0, 10, 60)
                .is_err()
        );
        assert!(
            IssuedLeafCertMetadata::new("01", ta.clone(), "spiffe://a/b", ekus.clone(), 1, 10, 0)
                .is_err()
        );
        assert!(
            IssuedLeafCertMetadata::new(
                "01",
                ta.clone(),
                "spiffe://a/b",
                ekus.clone(),
                1,
                10,
                MAX_LEAF_TTL_SECS + 1
            )
            .is_err()
        );
        assert!(
            IssuedLeafCertMetadata::new(
                "01",
                ta.clone(),
                "spiffe://a/b",
                ekus.clone(),
                1,
                u64::MAX,
                10
            )
            .is_err()
        );
        let leaf =
            IssuedLeafCertMetadata::new("01", ta.clone(), "spiffe://a/b", ekus.clone(), 1, 10, 60)?;
        assert_eq!(leaf.ekus(), &ekus);

        // SessionRevalidationState remaining branches.
        let base_session = SessionRevalidationState {
            session_tenant_id: ta.clone(),
            active_rls_tenant_id: ta,
            session_trust_bundle_epoch: 2,
            current_trust_bundle_epoch: 2,
            leaf_revoked: false,
            session_started_at_secs: 1_000,
            session_max_lifetime_secs: 600,
            leaf_issued_at_secs: 900,
            leaf_expires_at_secs: 5_000,
        };
        let mut both_nil = base_session.clone();
        both_nil.session_tenant_id = TenantId::nil();
        both_nil.active_rls_tenant_id = TenantId::nil();
        assert!(both_nil.revalidate(1_100).is_err());

        // Exact inclusive lower boundaries for session start and leaf issuance succeed.
        assert!(base_session.revalidate(1_000).is_ok());
        let mut leaf_start_eq = base_session.clone();
        leaf_start_eq.leaf_issued_at_secs = 1_000;
        assert!(leaf_start_eq.revalidate(1_000).is_ok());

        let mut nil_sess = base_session.clone();
        nil_sess.session_tenant_id = TenantId::nil();
        assert!(nil_sess.revalidate(1_100).is_err());

        let mut nil_rls = base_session.clone();
        nil_rls.active_rls_tenant_id = TenantId::nil();
        assert!(nil_rls.revalidate(1_100).is_err());

        let mut zero_epoch = base_session.clone();
        zero_epoch.session_trust_bundle_epoch = 0;
        zero_epoch.current_trust_bundle_epoch = 0;
        assert!(zero_epoch.revalidate(1_100).is_err());

        let mut zero_life = base_session.clone();
        zero_life.session_max_lifetime_secs = 0;
        assert!(zero_life.revalidate(1_100).is_err());

        let mut overflow_life = base_session.clone();
        overflow_life.session_started_at_secs = u64::MAX;
        assert!(overflow_life.revalidate(1_100).is_err());

        assert!(base_session.revalidate(999).is_err());

        let mut future_leaf = base_session;
        future_leaf.leaf_issued_at_secs = 1_200;
        assert!(future_leaf.revalidate(1_100).is_err());
        Ok(())
    }

    #[test]
    fn provider_qualification_malformed_transport_and_health_parsing() -> TestResult {
        let ta = tenant_a()?;
        let caller = caller_for(
            ta.clone(),
            &[
                SecretPurpose::DatabaseCredential,
                SecretPurpose::TransportPki,
            ],
            &["db/app", "pki"],
            1_000,
            600,
        )?;
        let policy = PkiIssuancePolicy::new(
            "munio.example",
            [String::from("/ns/core/sa")].into_iter().collect(),
            [CertEku::ClientAuth, CertEku::ServerAuth]
                .into_iter()
                .collect(),
            3_600,
            false,
            true,
        )?;
        let csr = PkiCsrRequest {
            tenant_id: ta.clone(),
            spiffe_uri: String::from("spiffe://munio.example/ns/core/sa/api"),
            requested_ekus: [CertEku::ClientAuth, CertEku::ServerAuth]
                .into_iter()
                .collect(),
            requested_ttl_secs: 1_800,
            is_ca: false,
            local_key_generated: true,
            public_key_fingerprint: Sha256Digest::from_bytes([0x33; 32]),
            csr_der_bytes: vec![0x30, 0x01],
        };

        // OpenBao and VaultCompat qualification validation edges.
        assert!(
            OpenBaoProvider::new(
                StubTransport::healthy(),
                OpenBaoQualification {
                    openbao_version: String::new(),
                    seal_cluster_id: String::from("bao-1"),
                    api_compat_verified: true,
                }
            )
            .is_err()
        );
        assert!(
            OpenBaoProvider::new(
                StubTransport::healthy(),
                OpenBaoQualification {
                    openbao_version: String::from("2.2.0"),
                    seal_cluster_id: String::new(),
                    api_compat_verified: true,
                }
            )
            .is_err()
        );
        assert!(
            VaultCompatProvider::new(
                StubTransport::healthy(),
                VaultCompatQualification {
                    vendor_version: String::new(),
                    seal_cluster_id: String::from("v-1"),
                    secret_api_qualified: true,
                    pki_api_qualified: true,
                    storage_api_qualified: true,
                }
            )
            .is_err()
        );
        assert!(
            VaultCompatProvider::new(
                StubTransport::healthy(),
                VaultCompatQualification {
                    vendor_version: String::from("1.17.2"),
                    seal_cluster_id: String::new(),
                    secret_api_qualified: true,
                    pki_api_qualified: true,
                    storage_api_qualified: true,
                }
            )
            .is_err()
        );
        assert!(
            VaultCompatProvider::new(
                StubTransport::healthy(),
                VaultCompatQualification {
                    vendor_version: String::from("1.17.2"),
                    seal_cluster_id: String::from("v-1"),
                    secret_api_qualified: false,
                    pki_api_qualified: true,
                    storage_api_qualified: true,
                }
            )
            .is_err()
        );
        assert!(OfflineLocalProvider::new("", CustodyHealthState::Unsealed).is_err());

        // Offline healthy report and NotFound path.
        let offline = OfflineLocalProvider::new("self-local", CustodyHealthState::Unsealed)?;
        let offline_health = offline.health()?;
        assert_eq!(offline_health.state(), CustodyHealthState::Unsealed);
        assert!(offline_health.affected_capabilities().is_empty());
        let missing_offline_ref = SecretRef::new(
            SecretProviderKind::OfflineLocal,
            ta.clone(),
            SecretPurpose::DatabaseCredential,
            "db/app",
            None,
        )?;
        assert_eq!(
            offline
                .resolve_secret(&caller, &missing_offline_ref, 1_100)
                .err(),
            Some(SecretsError::NotFound)
        );

        // OpenBao health() across all 6 canonical health states + omitted detail + malformed JSON.
        for (raw_state, expected_state) in [
            ("sealed", CustodyHealthState::Sealed),
            ("unsealed", CustodyHealthState::Unsealed),
            ("degraded", CustodyHealthState::Degraded),
            ("renewal-at-risk", CustodyHealthState::RenewalAtRisk),
            ("expired", CustodyHealthState::Expired),
            ("recovery-required", CustodyHealthState::RecoveryRequired),
        ] {
            let mut tr = StubTransport::healthy();
            let mut map = BTreeMap::new();
            map.insert(
                String::from("state"),
                JsonValue::String(String::from(raw_state)),
            );
            map.insert(
                String::from("affected_capabilities"),
                JsonValue::Array(vec![
                    JsonValue::String(String::from("pki")),
                    JsonValue::Int(42),
                ]),
            );
            tr.get_responses
                .insert(String::from("/v1/sys/health"), Ok(JsonValue::Object(map)));
            let prov = OpenBaoProvider::new(
                tr,
                OpenBaoQualification {
                    openbao_version: String::from("2.2.0"),
                    seal_cluster_id: String::from("bao-1"),
                    api_compat_verified: true,
                },
            )?;
            let report = prov.health()?;
            assert_eq!(report.state(), expected_state);
            assert_eq!(report.detail(), raw_state);
            assert!(report.affected_capabilities().contains("pki"));
        }

        for bad_health in [
            JsonValue::String(String::from("not-an-object")),
            JsonValue::Object(BTreeMap::new()),
            JsonValue::Object(
                [(
                    String::from("state"),
                    JsonValue::String(String::from("unknown-state")),
                )]
                .into_iter()
                .collect(),
            ),
        ] {
            let mut tr = StubTransport::healthy();
            tr.get_responses
                .insert(String::from("/v1/sys/health"), Ok(bad_health));
            let prov = OpenBaoProvider::new(
                tr,
                OpenBaoQualification {
                    openbao_version: String::from("2.2.0"),
                    seal_cluster_id: String::from("bao-1"),
                    api_compat_verified: true,
                },
            )?;
            assert!(matches!(
                prov.health(),
                Err(SecretsError::TransportFailure(_))
            ));
        }

        // Malformed resolve_secret responses.
        let secret_ref = SecretRef::new(
            SecretProviderKind::OpenBao,
            ta.clone(),
            SecretPurpose::DatabaseCredential,
            "db/app",
            None,
        )?;
        let api_secret_path = format!("/v1/tenants/{ta}/database-credential/db/app");
        for bad_secret_resp in [
            JsonValue::Array(Vec::new()),
            JsonValue::Object(BTreeMap::new()),
            JsonValue::Object(
                [(String::from("data"), JsonValue::Object(BTreeMap::new()))]
                    .into_iter()
                    .collect(),
            ),
        ] {
            let mut tr = StubTransport::healthy();
            tr.get_responses
                .insert(api_secret_path.clone(), Ok(bad_secret_resp));
            let prov = OpenBaoProvider::new(
                tr,
                OpenBaoQualification {
                    openbao_version: String::from("2.2.0"),
                    seal_cluster_id: String::from("bao-1"),
                    api_compat_verified: true,
                },
            )?;
            assert!(matches!(
                prov.resolve_secret(&caller, &secret_ref, 1_100),
                Err(SecretsError::TransportFailure(_))
            ));
        }

        // VaultCompat qualified health() and PKI happy path (including omitted ttl_secs default).
        let pki_path = format!("/v1/tenants/{ta}/pki/sign");
        let mut vault_tr = StubTransport::healthy();
        let mut pki_default_ttl = BTreeMap::new();
        pki_default_ttl.insert(
            String::from("serial_number"),
            JsonValue::String(String::from("ff:00:11")),
        );
        pki_default_ttl.insert(String::from("trust_bundle_epoch"), JsonValue::Int(5));
        vault_tr
            .post_responses
            .insert(pki_path.clone(), Ok(JsonValue::Object(pki_default_ttl)));
        let vault_full = VaultCompatProvider::new(
            vault_tr,
            VaultCompatQualification {
                vendor_version: String::from("1.17.2"),
                seal_cluster_id: String::from("vault-ext-2"),
                secret_api_qualified: true,
                pki_api_qualified: true,
                storage_api_qualified: true,
            },
        )?;
        assert_eq!(vault_full.health()?.state(), CustodyHealthState::Unsealed);
        let issued = vault_full.issue_leaf_certificate(&caller, &policy, &csr, 1_100)?;
        assert_eq!(issued.serial_number(), "ff:00:11");
        assert_eq!(issued.trust_bundle_epoch(), 5);
        assert_eq!(issued.expires_at_secs(), 1_100 + 1_800);

        // Malformed and over-TTL PKI sign responses.
        let mut neg_epoch = BTreeMap::new();
        neg_epoch.insert(
            String::from("serial_number"),
            JsonValue::String(String::from("01")),
        );
        neg_epoch.insert(String::from("trust_bundle_epoch"), JsonValue::Int(-1));

        let mut neg_ttl = BTreeMap::new();
        neg_ttl.insert(
            String::from("serial_number"),
            JsonValue::String(String::from("01")),
        );
        neg_ttl.insert(String::from("trust_bundle_epoch"), JsonValue::Int(1));
        neg_ttl.insert(String::from("ttl_secs"), JsonValue::Int(-5));

        let mut str_ttl = BTreeMap::new();
        str_ttl.insert(
            String::from("serial_number"),
            JsonValue::String(String::from("01")),
        );
        str_ttl.insert(String::from("trust_bundle_epoch"), JsonValue::Int(1));
        str_ttl.insert(
            String::from("ttl_secs"),
            JsonValue::String(String::from("3600")),
        );

        let mut missing_epoch = BTreeMap::new();
        missing_epoch.insert(
            String::from("serial_number"),
            JsonValue::String(String::from("01")),
        );

        for bad_pki_resp in [
            JsonValue::Int(1),
            JsonValue::Object(BTreeMap::new()),
            JsonValue::Object(missing_epoch),
            JsonValue::Object(neg_epoch),
            JsonValue::Object(neg_ttl),
            JsonValue::Object(str_ttl),
        ] {
            let mut tr = StubTransport::healthy();
            tr.post_responses.insert(pki_path.clone(), Ok(bad_pki_resp));
            let prov = OpenBaoProvider::new(
                tr,
                OpenBaoQualification {
                    openbao_version: String::from("2.2.0"),
                    seal_cluster_id: String::from("bao-1"),
                    api_compat_verified: true,
                },
            )?;
            assert!(matches!(
                prov.issue_leaf_certificate(&caller, &policy, &csr, 1_100),
                Err(SecretsError::TransportFailure(_))
            ));
        }

        let mut exact_max_ttl = BTreeMap::new();
        exact_max_ttl.insert(
            String::from("serial_number"),
            JsonValue::String(String::from("02")),
        );
        exact_max_ttl.insert(String::from("trust_bundle_epoch"), JsonValue::Int(1));
        exact_max_ttl.insert(String::from("ttl_secs"), JsonValue::Int(3_600));
        let mut exact_tr = StubTransport::healthy();
        exact_tr
            .post_responses
            .insert(pki_path.clone(), Ok(JsonValue::Object(exact_max_ttl)));
        let exact_prov = OpenBaoProvider::new(
            exact_tr,
            OpenBaoQualification {
                openbao_version: String::from("2.2.0"),
                seal_cluster_id: String::from("bao-1"),
                api_compat_verified: true,
            },
        )?;
        assert_eq!(
            exact_prov
                .issue_leaf_certificate(&caller, &policy, &csr, 1_100)?
                .expires_at_secs(),
            1_100 + 3_600
        );

        let mut over_ttl = BTreeMap::new();
        over_ttl.insert(
            String::from("serial_number"),
            JsonValue::String(String::from("01")),
        );
        over_ttl.insert(String::from("trust_bundle_epoch"), JsonValue::Int(1));
        over_ttl.insert(String::from("ttl_secs"), JsonValue::Int(7_200));
        let mut tr = StubTransport::healthy();
        tr.post_responses
            .insert(pki_path, Ok(JsonValue::Object(over_ttl)));
        let prov = OpenBaoProvider::new(
            tr,
            OpenBaoQualification {
                openbao_version: String::from("2.2.0"),
                seal_cluster_id: String::from("bao-1"),
                api_compat_verified: true,
            },
        )?;
        assert!(matches!(
            prov.issue_leaf_certificate(&caller, &policy, &csr, 1_100),
            Err(SecretsError::PkiConstraintViolation(_))
        ));
        Ok(())
    }
}
