//! Tenant-scoped asset inventory, issuer-qualified identity correlation, clinical and OT
//! device safety gating, relationship graph OpenGraph import/export, governor-bounded queries,
//! and OCSF 1.10.0 class `5001` evidence projection.
//!
//! # Example
//!
//! ```rust
//! use munio_contracts::ids::{PrincipalId, TenantId};
//! use munio_inventory::{
//!     AliasAuthority, AliasUniquenessScope, AssetId, AssetObservationRequest,
//!     CorrelationOutcome, ExternalIdAlias, InMemoryInventoryStore, InventoryRepository,
//! };
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let tenant = TenantId::parse("11111111-1111-4111-8111-111111111111")?;
//! let asset_id = AssetId::parse("22222222-2222-4222-8222-222222222222")?;
//! let actor = PrincipalId::parse("collector@hospital.example")?;
//!
//! let mut store = InMemoryInventoryStore::new();
//! let outcome = store.correlate_or_register_asset(AssetObservationRequest {
//!     tenant_id: tenant.clone(),
//!     proposed_asset_id: asset_id.clone(),
//!     display_name: "ward-a-workstation-01".to_owned(),
//!     hostname: Some("ward-a-ws01.hospital.example".to_owned()),
//!     aliases: vec![ExternalIdAlias {
//!         issuer: "munio-ca".to_owned(),
//!         realm: "hospital-prod".to_owned(),
//!         namespace: "device-cert-thumbprint".to_owned(),
//!         value: "sha256:abcdef0123456789".to_owned(),
//!         uniqueness_scope: AliasUniquenessScope::TenantWide,
//!         authority: AliasAuthority::AuthoritativeEnrolled,
//!         confidence_bps: 10_000,
//!         valid_from_unix: 1_700_000_000,
//!         valid_until_unix: None,
//!         cryptographically_verified: true,
//!     }],
//!     actor,
//!     observed_at_unix: 1_700_000_100,
//! })?;
//!
//! assert_eq!(outcome, CorrelationOutcome::CreatedNew { asset_id });
//! # Ok(())
//! # }
//! ```

#![forbid(unsafe_code)]

pub mod error;
pub mod graph;
pub mod identity;
pub mod repository;
pub mod safety;
pub mod snapshot;

pub use error::InventoryError;
pub use graph::{
    AssetQueryView, DynamicGroup, DynamicGroupDiff, GroupPurpose, MAX_EVIDENCE_REFS_PER_EDGE,
    MAX_GRAPH_EDGES, MAX_GRAPH_NODES, MAX_NODE_KINDS, MAX_NODE_PROPERTIES,
    MAX_QUERY_PREDICATE_DEPTH_CEILING, MAX_QUERY_PREDICATE_NODES_CEILING,
    MAX_QUERY_RESULTS_CEILING, MAX_QUERY_SCAN_CEILING, MAX_QUERY_WALL_CLOCK_MS_CEILING,
    OpenGraphDocument, OpenGraphNode, QueryGovernorLimits, QueryPredicate, QueryResult,
    Relationship, RelationshipKind, SavedQuery, evaluate_dynamic_group, evaluate_saved_query,
    export_opengraph_json, import_opengraph_json,
};
pub use identity::{
    AliasAuthority, AliasCollisionKey, AliasUniquenessScope, AmbiguityReason, Asset, AssetId,
    AssetLifecycleState, AuthorityInheritancePolicy, CorrelationOutcome, ExternalIdAlias,
    IdentityHistoryAction, IdentityHistoryEntry, LifecycleReconciliationKind,
    MAX_ALIASES_PER_ASSET, MAX_CONFIDENCE_BPS, MAX_IDENTITY_FIELD_BYTES,
};
pub use munio_kernel::device_safety::{
    ActionIntrusion, DeviceCriticality, SafetyDecision, SafetyGateBlockReason, SafetyProperty,
    SafetyValue, TargetSelection,
};
pub use repository::{
    AssetObservationRequest, InMemoryInventoryStore, InventoryDomainEvent,
    InventoryDomainEventKind, InventoryRepository, LifecycleReconciliationRequest,
    MAX_ASSETS_PER_TENANT, MAX_HISTORY_PER_ASSET, MAX_OUTBOX_EVENTS_PER_TENANT,
    MAX_RELATIONSHIPS_PER_TENANT, MergeAdjudicationRequest, SplitAdjudicationRequest,
};
pub use safety::{
    DeviceSafetyProfile, MAX_ADDITIONAL_SOURCES, MAX_ASSERTION_AGE_SECS,
    MAX_AUTHORIZED_OVERRIDE_APPROVERS, MAX_OVERRIDE_TTL_SECS, MAX_PROFILE_ACTIONS, ManagementPath,
    SafetyAssertion, SafetyEvaluationRequest, SafetyOverride, evaluate_profile_safety,
};
pub use snapshot::{
    AuthenticatedSnapshot, BootChainFacts, DOMAIN_INVENTORY_SNAPSHOT_SHA256, FreshnessState,
    HardwareOsFacts, InventoryEvidenceSignature, InventorySnapshot,
    MAX_EVIDENCE_SIGNATURE_B64_BYTES, MAX_SNAPSHOT_CLOCK_SKEW_SECS, MAX_SNAPSHOT_HISTORY_PER_ASSET,
    MAX_SOFTWARE_ITEMS, SnapshotAuthStatus, SoftwareItem, SoftwareScope, VirtualizationKind,
    VirtualizationLineage, build_inventory_evidence_record, evaluate_freshness,
    project_snapshot_to_ocsf,
};

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::time::Duration;

    use munio_contracts::digest::Sha256Digest;
    use munio_contracts::ids::{MunioExitCode, PrincipalId, TenantId};
    use munio_evidence::verifier::AuthoritySource;

    use crate::graph::{evaluate_dynamic_group_with_clock, evaluate_saved_query_with_clock};
    use crate::{
        ActionIntrusion, AliasAuthority, AliasCollisionKey, AliasUniquenessScope, AmbiguityReason,
        AssetId, AssetLifecycleState, AssetObservationRequest, AssetQueryView,
        AuthenticatedSnapshot, AuthorityInheritancePolicy, BootChainFacts, CorrelationOutcome,
        DeviceCriticality, DeviceSafetyProfile, DynamicGroup, ExternalIdAlias, FreshnessState,
        GroupPurpose, HardwareOsFacts, IdentityHistoryAction, InMemoryInventoryStore,
        InventoryDomainEventKind, InventoryError, InventoryEvidenceSignature, InventoryRepository,
        InventorySnapshot, LifecycleReconciliationKind, LifecycleReconciliationRequest,
        MAX_ADDITIONAL_SOURCES, MAX_ALIASES_PER_ASSET, MAX_ASSERTION_AGE_SECS,
        MAX_AUTHORIZED_OVERRIDE_APPROVERS, MAX_EVIDENCE_REFS_PER_EDGE, MAX_GRAPH_EDGES,
        MAX_GRAPH_NODES, MAX_NODE_KINDS, MAX_NODE_PROPERTIES, MAX_OVERRIDE_TTL_SECS,
        MAX_PROFILE_ACTIONS, MAX_QUERY_PREDICATE_DEPTH_CEILING, MAX_QUERY_PREDICATE_NODES_CEILING,
        MAX_QUERY_RESULTS_CEILING, MAX_QUERY_SCAN_CEILING, MAX_QUERY_WALL_CLOCK_MS_CEILING,
        MAX_SNAPSHOT_CLOCK_SKEW_SECS, MAX_SNAPSHOT_HISTORY_PER_ASSET, MAX_SOFTWARE_ITEMS,
        ManagementPath, MergeAdjudicationRequest, OpenGraphDocument, OpenGraphNode,
        QueryGovernorLimits, QueryPredicate, Relationship, RelationshipKind, SafetyAssertion,
        SafetyDecision, SafetyEvaluationRequest, SafetyGateBlockReason, SafetyOverride,
        SafetyProperty, SafetyValue, SavedQuery, SnapshotAuthStatus, SoftwareItem, SoftwareScope,
        SplitAdjudicationRequest, TargetSelection, VirtualizationKind, VirtualizationLineage,
        build_inventory_evidence_record, evaluate_dynamic_group, evaluate_freshness,
        evaluate_profile_safety, evaluate_saved_query, export_opengraph_json,
        import_opengraph_json, project_snapshot_to_ocsf,
    };

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn tenant_a() -> Result<TenantId, Box<dyn std::error::Error>> {
        Ok(TenantId::parse("11111111-1111-4111-8111-111111111111")?)
    }

    fn tenant_b() -> Result<TenantId, Box<dyn std::error::Error>> {
        Ok(TenantId::parse("22222222-2222-4222-8222-222222222222")?)
    }

    fn asset_id(n: u8) -> Result<AssetId, Box<dyn std::error::Error>> {
        Ok(AssetId::parse(&format!(
            "{n:02x}111111-1111-4111-8111-1111111111{n:02x}"
        ))?)
    }

    fn principal(raw: &str) -> Result<PrincipalId, Box<dyn std::error::Error>> {
        Ok(PrincipalId::parse(raw)?)
    }

    fn auth_alias(value: &str, from: u64, until: Option<u64>) -> ExternalIdAlias {
        ExternalIdAlias {
            issuer: "munio-ca".to_owned(),
            realm: "prod".to_owned(),
            namespace: "device-cert".to_owned(),
            value: value.to_owned(),
            uniqueness_scope: AliasUniquenessScope::TenantWide,
            authority: AliasAuthority::AuthoritativeEnrolled,
            confidence_bps: 10_000,
            valid_from_unix: from,
            valid_until_unix: until,
            cryptographically_verified: true,
        }
    }

    fn weak_alias(namespace: &str, value: &str) -> ExternalIdAlias {
        ExternalIdAlias {
            issuer: "dhcp-sensor".to_owned(),
            realm: "campus-east".to_owned(),
            namespace: namespace.to_owned(),
            value: value.to_owned(),
            uniqueness_scope: AliasUniquenessScope::IssuerRealm,
            authority: AliasAuthority::WeakIdentifier,
            confidence_bps: 6_500,
            valid_from_unix: 100,
            valid_until_unix: None,
            cryptographically_verified: false,
        }
    }

    fn sample_hardware_os(os_family: &str) -> HardwareOsFacts {
        HardwareOsFacts {
            os_family: os_family.to_owned(),
            os_name: "Enterprise Linux".to_owned(),
            os_version: "12.8".to_owned(),
            kernel_version: "6.12.10".to_owned(),
            architecture: "x86_64".to_owned(),
            cpu_cores: 8,
            memory_mib: 32_768,
            boot_chain: BootChainFacts {
                uefi_enabled: true,
                secure_boot_enabled: true,
                db_2011_ca_present: false,
                db_2023_ca_present: true,
                sbat_level: Some("sbat,1,2024010900".to_owned()),
                tpm_version: Some("2.0".to_owned()),
                measured_boot_verified: true,
            },
            virtualization: VirtualizationLineage {
                kind: VirtualizationKind::VirtualMachine,
                hypervisor: Some("kvm".to_owned()),
                pool_id: Some("pool-clinical-01".to_owned()),
                template_id: Some("tmpl-linux-2026".to_owned()),
            },
        }
    }

    fn sample_software(product: &str) -> SoftwareItem {
        SoftwareItem {
            publisher: "OpenSSL Project".to_owned(),
            product: product.to_owned(),
            version: "3.4.0".to_owned(),
            architecture: "x86_64".to_owned(),
            scope: SoftwareScope::Machine,
            install_source: "dpkg".to_owned(),
            catalog_id: Some("pkg:deb/debian/openssl@3.4.0".to_owned()),
            package_digest: Some(Sha256Digest::from_bytes([0xab; 32])),
        }
    }

    fn sample_snapshot(
        tenant_id: TenantId,
        asset_id: AssetId,
        snapshot_id: &str,
        collected_at_rfc3339: &str,
        collected_at_unix: u64,
        os_family: &str,
        software: Vec<SoftwareItem>,
    ) -> Result<InventorySnapshot, Box<dyn std::error::Error>> {
        let mut snap = InventorySnapshot {
            tenant_id,
            asset_id,
            snapshot_id: snapshot_id.to_owned(),
            schema_version: "1.0".to_owned(),
            collected_at_rfc3339: collected_at_rfc3339.to_owned(),
            collected_at_unix,
            collector: principal("agent@hospital.example")?,
            collection_path: ManagementPath::Agent,
            snapshot_digest: Sha256Digest::from_bytes([0u8; 32]),
            hardware_os: sample_hardware_os(os_family),
            software,
        };
        snap.snapshot_digest = snap.canonical_digest()?;
        Ok(snap)
    }

    fn auth_snapshot(
        snapshot: InventorySnapshot,
    ) -> Result<AuthenticatedSnapshot, Box<dyn std::error::Error>> {
        Ok(AuthenticatedSnapshot::authenticate(
            snapshot,
            SnapshotAuthStatus::Verified {
                auth_evidence_ref: "mtls-test-session".to_owned(),
            },
        )?)
    }

    fn sample_profile(
        tenant_id: TenantId,
        asset_id: AssetId,
        criticality: DeviceCriticality,
        owner: PrincipalId,
    ) -> DeviceSafetyProfile {
        let mut supported_paths = BTreeSet::new();
        supported_paths.insert(ManagementPath::Agent);
        supported_paths.insert(ManagementPath::VendorApi);
        supported_paths.insert(ManagementPath::PassiveNetwork);
        let mut permitted = BTreeSet::new();
        permitted.insert("patch.apply".to_owned());
        permitted.insert("firmware.update".to_owned());
        let mut excluded = BTreeSet::new();
        excluded.insert("reboot.force".to_owned());
        DeviceSafetyProfile {
            tenant_id,
            asset_id,
            criticality,
            accountable_owner: owner,
            authorized_override_approvers: BTreeSet::new(),
            supported_paths,
            permitted_intrusive_actions: permitted,
            vendor_excluded_actions: excluded,
            max_assertion_age_secs: 600,
            required_additional_sources: BTreeSet::new(),
        }
    }

    fn full_safe_assertions(
        tenant_id: &TenantId,
        asset_id: &AssetId,
        owner: &PrincipalId,
        monitor: &PrincipalId,
        now: u64,
    ) -> Vec<SafetyAssertion> {
        vec![
            SafetyAssertion {
                tenant_id: tenant_id.clone(),
                asset_id: asset_id.clone(),
                property: SafetyProperty::ActiveUse,
                value: SafetyValue::Safe,
                issuer: owner.clone(),
                source_id: "clinical-owner".to_owned(),
                observed_at_unix: now - 60,
                expires_at_unix: now + 300,
                cryptographically_verified: true,
            },
            SafetyAssertion {
                tenant_id: tenant_id.clone(),
                asset_id: asset_id.clone(),
                property: SafetyProperty::PatientInCare,
                value: SafetyValue::Safe,
                issuer: owner.clone(),
                source_id: "ehr-bed-feed".to_owned(),
                observed_at_unix: now - 60,
                expires_at_unix: now + 300,
                cryptographically_verified: true,
            },
            SafetyAssertion {
                tenant_id: tenant_id.clone(),
                asset_id: asset_id.clone(),
                property: SafetyProperty::ServiceHealth,
                value: SafetyValue::Safe,
                issuer: monitor.clone(),
                source_id: "service-monitor".to_owned(),
                observed_at_unix: now - 30,
                expires_at_unix: now + 300,
                cryptographically_verified: true,
            },
            SafetyAssertion {
                tenant_id: tenant_id.clone(),
                asset_id: asset_id.clone(),
                property: SafetyProperty::Redundancy,
                value: SafetyValue::Safe,
                issuer: monitor.clone(),
                source_id: "ha-monitor".to_owned(),
                observed_at_unix: now - 30,
                expires_at_unix: now + 300,
                cryptographically_verified: true,
            },
        ]
    }

    fn default_limits() -> QueryGovernorLimits {
        QueryGovernorLimits {
            max_nodes_scanned: 1000,
            max_results: 100,
            max_predicate_depth: 6,
            max_predicate_nodes: 64,
            max_wall_clock_ms: 5000,
        }
    }

    #[test]
    fn error_exit_codes_and_display_sanitization() -> TestResult {
        let cases: Vec<(InventoryError, MunioExitCode, &str)> = vec![
            (
                InventoryError::InvalidAssetId,
                MunioExitCode::ValidationError,
                "asset id must be a canonical non-nil",
            ),
            (
                InventoryError::NilTenant,
                MunioExitCode::ValidationError,
                "nil tenant id",
            ),
            (
                InventoryError::TenantMismatch,
                MunioExitCode::AuthDenied,
                "tenant id mismatch",
            ),
            (
                InventoryError::InvalidField {
                    field: "alias.issuer",
                    detail: "bad",
                },
                MunioExitCode::ValidationError,
                "alias.issuer",
            ),
            (
                InventoryError::AssetNotFound("a\x1b[31mb".to_owned()),
                MunioExitCode::NotFound,
                "not found",
            ),
            (
                InventoryError::AssetQuarantined("q-id".to_owned()),
                MunioExitCode::PolicyRefused,
                "quarantined",
            ),
            (
                InventoryError::AssetInactive("r-id".to_owned()),
                MunioExitCode::PolicyRefused,
                "not active",
            ),
            (
                InventoryError::UnauthenticatedIngest,
                MunioExitCode::AuthDenied,
                "authenticated source",
            ),
            (
                InventoryError::LimitExceeded {
                    limit: "aliases",
                    max: 64,
                    found: 65,
                },
                MunioExitCode::ValidationError,
                "65 > 64",
            ),
            (
                InventoryError::DuplicateEntity {
                    kind: "asset",
                    id: "dup".to_owned(),
                },
                MunioExitCode::Conflict,
                "duplicate asset",
            ),
            (
                InventoryError::AdjudicationConflict("conflict"),
                MunioExitCode::Conflict,
                "adjudication conflict",
            ),
            (
                InventoryError::QueryGovernorExceeded {
                    metric: "nodes_scanned",
                    limit: 10,
                    observed: 11,
                },
                MunioExitCode::PolicyRefused,
                "11 > 10",
            ),
            (
                InventoryError::GraphFormat("bad json"),
                MunioExitCode::ValidationError,
                "OpenGraph format error",
            ),
            (
                InventoryError::EvidenceProjection("schema err".to_owned()),
                MunioExitCode::ValidationError,
                "evidence projection failed",
            ),
        ];
        for (err, expected_code, expected_substr) in cases {
            assert_eq!(err.exit_code(), expected_code);
            let rendered = err.to_string();
            assert!(rendered.contains(expected_substr));
            assert!(!rendered.contains('\x1b'));
        }
        Ok(())
    }

    #[test]
    fn asset_id_and_alias_and_enum_parsers() -> TestResult {
        assert_eq!(
            AssetId::parse("00000000-0000-0000-0000-000000000000"),
            Err(InventoryError::InvalidAssetId)
        );
        assert_eq!(
            AssetId::parse("not-a-uuid"),
            Err(InventoryError::InvalidAssetId)
        );
        let id = asset_id(1)?;
        assert_eq!(id.to_string(), id.as_str());

        for (raw, expected) in [
            ("active", Some(AssetLifecycleState::Active)),
            ("quarantined", Some(AssetLifecycleState::Quarantined)),
            ("retired", Some(AssetLifecycleState::Retired)),
            ("cloned", Some(AssetLifecycleState::Cloned)),
            ("reimaged", Some(AssetLifecycleState::Reimaged)),
            ("unknown", None),
        ] {
            assert_eq!(AssetLifecycleState::parse(raw), expected);
            if let Some(state) = expected {
                assert_eq!(state.to_string(), raw);
                assert_eq!(state.is_targetable(), state == AssetLifecycleState::Active);
            }
        }

        assert_eq!(
            AliasAuthority::AuthoritativeEnrolled.as_str(),
            "authoritative-enrolled"
        );
        assert_eq!(AliasAuthority::WeakIdentifier.as_str(), "weak-identifier");
        assert_eq!(AliasUniquenessScope::TenantWide.as_str(), "tenant-wide");
        assert_eq!(AliasUniquenessScope::IssuerRealm.as_str(), "issuer-realm");

        assert_eq!(
            LifecycleReconciliationKind::Reimage.predecessor_next_state(),
            AssetLifecycleState::Reimaged
        );
        assert_eq!(
            LifecycleReconciliationKind::ReEnrolment.predecessor_next_state(),
            AssetLifecycleState::Retired
        );
        assert_eq!(
            LifecycleReconciliationKind::VmClone.predecessor_next_state(),
            AssetLifecycleState::Cloned
        );
        assert_eq!(
            LifecycleReconciliationKind::VdiPoolMember.predecessor_next_state(),
            AssetLifecycleState::Active
        );
        assert_eq!(
            LifecycleReconciliationKind::HostnameReuse.predecessor_next_state(),
            AssetLifecycleState::Active
        );
        assert_eq!(LifecycleReconciliationKind::Reimage.as_str(), "reimage");
        assert_eq!(
            LifecycleReconciliationKind::ReEnrolment.as_str(),
            "re-enrolment"
        );
        assert_eq!(LifecycleReconciliationKind::VmClone.as_str(), "vm-clone");
        assert_eq!(
            LifecycleReconciliationKind::VdiPoolMember.as_str(),
            "vdi-pool-member"
        );
        assert_eq!(
            LifecycleReconciliationKind::HostnameReuse.as_str(),
            "hostname-reuse"
        );

        assert_eq!(
            AmbiguityReason::AliasCollisionAcrossAssets.as_str(),
            "alias-collision-across-assets"
        );
        assert_eq!(
            AmbiguityReason::ConflictingAuthoritativeAliases.as_str(),
            "conflicting-authoritative-aliases"
        );

        for (action, label) in [
            (IdentityHistoryAction::Created, "created"),
            (IdentityHistoryAction::Quarantined, "quarantined"),
            (IdentityHistoryAction::Merged, "merged"),
            (IdentityHistoryAction::Split, "split"),
            (
                IdentityHistoryAction::QuarantineCleared,
                "quarantine-cleared",
            ),
            (
                IdentityHistoryAction::LifecycleReconciled,
                "lifecycle-reconciled",
            ),
        ] {
            assert_eq!(action.as_str(), label);
        }

        // Alias validation edge cases
        let mut bad = auth_alias("cert-1", 100, Some(200));
        assert!(bad.validate().is_ok());
        assert!(!bad.is_active_at(99));
        assert!(bad.is_active_at(100));
        assert!(bad.is_active_at(199));
        assert!(!bad.is_active_at(200));
        assert_eq!(
            bad.collision_key(),
            AliasCollisionKey::TenantWide {
                namespace: "device-cert".to_owned(),
                value: "cert-1".to_owned(),
            }
        );
        assert!(bad.collision_key().to_string().starts_with("tenant:"));

        bad.confidence_bps = 10_001;
        assert!(matches!(
            bad.validate(),
            Err(InventoryError::InvalidField {
                field: "alias.confidence_bps",
                ..
            })
        ));
        bad.confidence_bps = 10_000;
        bad.valid_until_unix = Some(99);
        assert!(matches!(
            bad.validate(),
            Err(InventoryError::InvalidField {
                field: "alias.valid_until_unix",
                ..
            })
        ));
        bad.valid_until_unix = Some(200);
        bad.cryptographically_verified = false;
        assert!(matches!(
            bad.validate(),
            Err(InventoryError::InvalidField {
                field: "alias.cryptographically_verified",
                ..
            })
        ));
        bad.cryptographically_verified = true;
        bad.issuer = "BAD UPPER".to_owned();
        assert!(matches!(
            bad.validate(),
            Err(InventoryError::InvalidField {
                field: "alias.issuer",
                ..
            })
        ));
        bad.issuer = "munio-ca".to_owned();
        bad.value = "has\nnewline".to_owned();
        assert!(matches!(
            bad.validate(),
            Err(InventoryError::InvalidField {
                field: "alias.value",
                ..
            })
        ));
        bad.value = "   ".to_owned();
        assert!(matches!(
            bad.validate(),
            Err(InventoryError::InvalidField {
                field: "alias.value",
                ..
            })
        ));

        let weak = weak_alias("hostname", "ws-01");
        assert_eq!(
            weak.collision_key(),
            AliasCollisionKey::IssuerRealm {
                issuer: "dhcp-sensor".to_owned(),
                realm: "campus-east".to_owned(),
                namespace: "hostname".to_owned(),
                value: "ws-01".to_owned(),
            }
        );
        assert!(weak.collision_key().to_string().starts_with("issuer:"));
        Ok(())
    }

    #[test]
    fn authoritative_correlation_weak_non_displacement_and_collision_quarantine() -> TestResult {
        let mut store = InMemoryInventoryStore::new();
        let t_a = tenant_a()?;
        let t_b = tenant_b()?;
        let a1 = asset_id(1)?;
        let a2 = asset_id(2)?;
        let a3 = asset_id(3)?;
        let a4 = asset_id(4)?;
        let actor = principal("collector@hospital.example")?;

        // Nil tenant rejected
        assert_eq!(
            store.correlate_or_register_asset(AssetObservationRequest {
                tenant_id: TenantId::nil(),
                proposed_asset_id: a1.clone(),
                display_name: "bad".to_owned(),
                hostname: None,
                aliases: vec![auth_alias("c1", 100, None)],
                actor: actor.clone(),
                observed_at_unix: 200,
            }),
            Err(InventoryError::NilTenant)
        );

        // Empty aliases and inactive aliases rejected
        assert!(matches!(
            store.correlate_or_register_asset(AssetObservationRequest {
                tenant_id: t_a.clone(),
                proposed_asset_id: a1.clone(),
                display_name: "ws-1".to_owned(),
                hostname: None,
                aliases: vec![],
                actor: actor.clone(),
                observed_at_unix: 200,
            }),
            Err(InventoryError::InvalidField {
                field: "observation.aliases",
                ..
            })
        ));
        assert!(matches!(
            store.correlate_or_register_asset(AssetObservationRequest {
                tenant_id: t_a.clone(),
                proposed_asset_id: a1.clone(),
                display_name: "ws-1".to_owned(),
                hostname: None,
                aliases: vec![auth_alias("c1", 500, None)],
                actor: actor.clone(),
                observed_at_unix: 200,
            }),
            Err(InventoryError::InvalidField {
                field: "observation.aliases",
                ..
            })
        ));

        // Register enrolled asset A1
        let out1 = store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t_a.clone(),
            proposed_asset_id: a1.clone(),
            display_name: "ws-1".to_owned(),
            hostname: Some("ws-1.hospital.example".to_owned()),
            aliases: vec![
                auth_alias("cert-1", 100, None),
                weak_alias("hostname", "ws-1"),
            ],
            actor: actor.clone(),
            observed_at_unix: 200,
        })?;
        assert_eq!(
            out1,
            CorrelationOutcome::CreatedNew {
                asset_id: a1.clone()
            }
        );

        // Duplicate proposed ID for brand new authoritative alias rejected
        assert!(matches!(
            store.correlate_or_register_asset(AssetObservationRequest {
                tenant_id: t_a.clone(),
                proposed_asset_id: a1.clone(),
                display_name: "ws-dup".to_owned(),
                hostname: None,
                aliases: vec![auth_alias("cert-unique", 100, None)],
                actor: actor.clone(),
                observed_at_unix: 205,
            }),
            Err(InventoryError::DuplicateEntity { kind: "asset", .. })
        ));

        // Same authoritative alias updates existing A1
        let out_match = store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t_a.clone(),
            proposed_asset_id: a4.clone(),
            display_name: "ws-1-updated".to_owned(),
            hostname: Some("ws-1b.hospital.example".to_owned()),
            aliases: vec![
                auth_alias("cert-1", 100, None),
                weak_alias("serial", "SN-1"),
            ],
            actor: actor.clone(),
            observed_at_unix: 210,
        })?;
        assert_eq!(
            out_match,
            CorrelationOutcome::MatchedExisting {
                asset_id: a1.clone()
            }
        );
        let fetched_a1 = store.get_asset(&t_a, &a1)?.ok_or("missing a1")?;
        assert_eq!(fetched_a1.display_name, "ws-1-updated");
        assert_eq!(fetched_a1.aliases.len(), 3);
        assert!(fetched_a1.has_active_authoritative_alias(210));
        assert!(fetched_a1.is_targetable());

        // Weak-identifier-only observation with SAME hostname does NOT merge into or displace A1
        let weak_out = store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t_a.clone(),
            proposed_asset_id: a2.clone(),
            display_name: "unverified-ws-1".to_owned(),
            hostname: Some("ws-1.hospital.example".to_owned()),
            aliases: vec![weak_alias("hostname", "ws-1")],
            actor: actor.clone(),
            observed_at_unix: 220,
        })?;
        assert_eq!(
            weak_out,
            CorrelationOutcome::WeakIdentifierOnlyNew {
                asset_id: a2.clone()
            }
        );
        let a1_after_weak = store.get_asset(&t_a, &a1)?.ok_or("missing a1")?;
        assert_eq!(a1_after_weak.lifecycle_state, AssetLifecycleState::Active);
        assert_eq!(a1_after_weak.display_name, "ws-1-updated");

        // Duplicate weak-only proposed asset ID rejected
        assert!(matches!(
            store.correlate_or_register_asset(AssetObservationRequest {
                tenant_id: t_a.clone(),
                proposed_asset_id: a2.clone(),
                display_name: "dup-weak".to_owned(),
                hostname: None,
                aliases: vec![weak_alias("mac", "aa:bb:cc:dd:ee:ff")],
                actor: actor.clone(),
                observed_at_unix: 225,
            }),
            Err(InventoryError::DuplicateEntity { kind: "asset", .. })
        ));

        // Tenant isolation: tenant B cannot see tenant A assets
        assert_eq!(store.get_asset(&t_b, &a1)?, None);
        assert!(store.list_assets(&t_b)?.is_empty());
        assert_eq!(store.list_assets(&t_a)?.len(), 2);

        // Register second authoritative asset A3
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t_a.clone(),
            proposed_asset_id: a3.clone(),
            display_name: "ws-3".to_owned(),
            hostname: None,
            aliases: vec![auth_alias("cert-3", 100, None)],
            actor: actor.clone(),
            observed_at_unix: 230,
        })?;

        // Conflicting authoritative aliases pointing to A1 and A3 -> quarantine BOTH!
        let conflict = store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t_a.clone(),
            proposed_asset_id: a4.clone(),
            display_name: "confused".to_owned(),
            hostname: None,
            aliases: vec![
                auth_alias("cert-1", 100, None),
                auth_alias("cert-3", 100, None),
            ],
            actor: actor.clone(),
            observed_at_unix: 240,
        })?;
        match conflict {
            CorrelationOutcome::QuarantinedAmbiguous {
                asset_ids, reason, ..
            } => {
                assert_eq!(reason, AmbiguityReason::ConflictingAuthoritativeAliases);
                assert!(asset_ids.contains(&a1));
                assert!(asset_ids.contains(&a3));
                assert_eq!(asset_ids.len(), 2);
            }
            other => return Err(format!("expected quarantine, got {other:?}").into()),
        }

        // Subsequent observation matching quarantined asset A1 fails closed
        assert!(matches!(
            store.correlate_or_register_asset(AssetObservationRequest {
                tenant_id: t_a.clone(),
                proposed_asset_id: a4.clone(),
                display_name: "retry-a1".to_owned(),
                hostname: None,
                aliases: vec![auth_alias("cert-1", 100, None)],
                actor: actor.clone(),
                observed_at_unix: 245,
            }),
            Err(InventoryError::AssetQuarantined(_))
        ));

        // Clear quarantine on A1 and A3
        let cleared = store.clear_quarantine(
            &t_a,
            &a1,
            principal("secops@hospital.example")?,
            250,
            "verified hardware identity".to_owned(),
        )?;
        assert_eq!(cleared.lifecycle_state, AssetLifecycleState::Active);
        assert_eq!(cleared.quarantine_reason, None);
        // Clearing quarantine on already-active asset fails closed
        assert!(matches!(
            store.clear_quarantine(
                &t_a,
                &a1,
                principal("secops@hospital.example")?,
                251,
                "duplicate clear".to_owned(),
            ),
            Err(InventoryError::AdjudicationConflict(_))
        ));
        store.clear_quarantine(
            &t_a,
            &a3,
            principal("secops@hospital.example")?,
            252,
            "verified hardware identity".to_owned(),
        )?;

        // Trigger AliasCollisionAcrossAssets via VdiPoolMember clone duplicating an authoritative cert
        let a5 = asset_id(5)?;
        store.reconcile_lifecycle_event(LifecycleReconciliationRequest {
            tenant_id: t_a.clone(),
            predecessor_asset_id: a1.clone(),
            successor_asset_id: a5.clone(),
            kind: LifecycleReconciliationKind::VdiPoolMember,
            successor_display_name: "vdi-dup-cert".to_owned(),
            successor_hostname: None,
            successor_aliases: vec![auth_alias("cert-1", 100, None)],
            actor: actor.clone(),
            occurred_at_unix: 260,
            reason: "pooled vdi clone with stale cert".to_owned(),
        })?;
        let dup_cert = store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t_a.clone(),
            proposed_asset_id: a4,
            display_name: "vdi-ping".to_owned(),
            hostname: None,
            aliases: vec![auth_alias("cert-1", 100, None)],
            actor,
            observed_at_unix: 270,
        })?;
        match dup_cert {
            CorrelationOutcome::QuarantinedAmbiguous {
                asset_ids,
                reason,
                collision_key,
            } => {
                assert_eq!(reason, AmbiguityReason::AliasCollisionAcrossAssets);
                assert_eq!(
                    collision_key,
                    AliasCollisionKey::TenantWide {
                        namespace: "device-cert".to_owned(),
                        value: "cert-1".to_owned(),
                    }
                );
                assert!(asset_ids.contains(&a1));
                assert!(asset_ids.contains(&a5));
            }
            other => {
                return Err(format!("expected alias collision quarantine, got {other:?}").into());
            }
        }

        // Duplicate alias keys inside one request rejected; > MAX_ALIASES_PER_ASSET rejected
        let dup_key = store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t_a.clone(),
            proposed_asset_id: asset_id(6)?,
            display_name: "dup-keys".to_owned(),
            hostname: None,
            aliases: vec![auth_alias("same", 100, None), auth_alias("same", 100, None)],
            actor: principal("collector@hospital.example")?,
            observed_at_unix: 280,
        });
        assert!(matches!(
            dup_key,
            Err(InventoryError::DuplicateEntity { kind: "alias", .. })
        ));

        let too_many: Vec<ExternalIdAlias> = (0..=MAX_ALIASES_PER_ASSET)
            .map(|i| weak_alias("tag", &format!("v-{i}")))
            .collect();
        let over_limit = store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t_a.clone(),
            proposed_asset_id: asset_id(7)?,
            display_name: "too-many".to_owned(),
            hostname: None,
            aliases: too_many,
            actor: principal("collector@hospital.example")?,
            observed_at_unix: 280,
        });
        assert!(matches!(
            over_limit,
            Err(InventoryError::LimitExceeded {
                limit: "asset.aliases",
                ..
            })
        ));

        let events = store.drain_outbox(&t_a)?;
        assert!(
            events
                .iter()
                .any(|e| e.kind == InventoryDomainEventKind::AssetObserved)
        );
        assert!(
            events
                .iter()
                .any(|e| e.kind == InventoryDomainEventKind::AssetQuarantined)
        );
        assert!(store.drain_outbox(&t_a)?.is_empty());
        Ok(())
    }

    #[test]
    fn lifecycle_reconciliation_and_explicit_merge_split_adjudication() -> TestResult {
        let mut store = InMemoryInventoryStore::new();
        let t = tenant_a()?;
        let a1 = asset_id(10)?;
        let a2 = asset_id(11)?;
        let a3 = asset_id(12)?;
        let a4 = asset_id(13)?;
        let actor = principal("admin@hospital.example")?;

        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: a1.clone(),
            display_name: "server-01".to_owned(),
            hostname: Some("srv01.hospital.example".to_owned()),
            aliases: vec![
                auth_alias("cert-old", 100, None),
                weak_alias("serial", "SER-01"),
            ],
            actor: actor.clone(),
            observed_at_unix: 100,
        })?;

        // Reimage creates distinct successor with NeverInherit and transitions predecessor to Reimaged
        let succ = store.reconcile_lifecycle_event(LifecycleReconciliationRequest {
            tenant_id: t.clone(),
            predecessor_asset_id: a1.clone(),
            successor_asset_id: a2.clone(),
            kind: LifecycleReconciliationKind::Reimage,
            successor_display_name: "server-01-reimaged".to_owned(),
            successor_hostname: Some("srv01.hospital.example".to_owned()),
            successor_aliases: vec![
                auth_alias("cert-new", 200, None),
                weak_alias("serial", "SER-01"),
            ],
            actor: actor.clone(),
            occurred_at_unix: 200,
            reason: "os upgrade reimage".to_owned(),
        })?;
        assert_eq!(succ.predecessor_asset_id, Some(a1.clone()));
        assert_eq!(
            succ.authority_inheritance,
            AuthorityInheritancePolicy::NeverInherit
        );
        let pred = store.get_asset(&t, &a1)?.ok_or("missing predecessor")?;
        assert_eq!(pred.lifecycle_state, AssetLifecycleState::Reimaged);
        assert!(!pred.is_targetable());

        // Same predecessor/successor fails closed
        assert!(matches!(
            store.reconcile_lifecycle_event(LifecycleReconciliationRequest {
                tenant_id: t.clone(),
                predecessor_asset_id: a2.clone(),
                successor_asset_id: a2.clone(),
                kind: LifecycleReconciliationKind::VmClone,
                successor_display_name: "bad".to_owned(),
                successor_hostname: None,
                successor_aliases: vec![auth_alias("cert-x", 210, None)],
                actor: actor.clone(),
                occurred_at_unix: 210,
                reason: "invalid".to_owned(),
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));

        // Register a3 and merge a3 into a2
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: a3.clone(),
            display_name: "server-01-dup".to_owned(),
            hostname: None,
            aliases: vec![weak_alias("mac", "00:11:22:33:44:55")],
            actor: actor.clone(),
            observed_at_unix: 220,
        })?;
        let mut retired = BTreeSet::new();
        retired.insert(a3.clone());
        let merged = store.adjudicate_merge(MergeAdjudicationRequest {
            tenant_id: t.clone(),
            survivor_asset_id: a2.clone(),
            retired_asset_ids: retired,
            carry_aliases: true,
            actor: actor.clone(),
            occurred_at_unix: 230,
            reason: "confirmed same hardware via CMDB".to_owned(),
        })?;
        assert_eq!(merged.aliases.len(), 3);
        let a3_after = store.get_asset(&t, &a3)?.ok_or("missing a3")?;
        assert_eq!(a3_after.lifecycle_state, AssetLifecycleState::Retired);

        // Merge conflict cases
        assert!(matches!(
            store.adjudicate_merge(MergeAdjudicationRequest {
                tenant_id: t.clone(),
                survivor_asset_id: a2.clone(),
                retired_asset_ids: BTreeSet::new(),
                carry_aliases: false,
                actor: actor.clone(),
                occurred_at_unix: 231,
                reason: "empty".to_owned(),
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));
        let mut self_set = BTreeSet::new();
        self_set.insert(a2.clone());
        assert!(matches!(
            store.adjudicate_merge(MergeAdjudicationRequest {
                tenant_id: t.clone(),
                survivor_asset_id: a2.clone(),
                retired_asset_ids: self_set,
                carry_aliases: false,
                actor: actor.clone(),
                occurred_at_unix: 231,
                reason: "self".to_owned(),
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));

        // Split moved alias out of a2 into a4
        let mut moved_keys = BTreeSet::new();
        moved_keys.insert(weak_alias("mac", "00:11:22:33:44:55").collision_key());
        let split_asset = store.adjudicate_split(SplitAdjudicationRequest {
            tenant_id: t.clone(),
            source_asset_id: a2.clone(),
            new_asset_id: a4.clone(),
            new_display_name: "nic-dongle-host".to_owned(),
            new_hostname: Some("dongle.hospital.example".to_owned()),
            moved_alias_keys: moved_keys,
            actor: actor.clone(),
            occurred_at_unix: 240,
            reason: "USB Ethernet adapter moved to another workstation".to_owned(),
        })?;
        assert_eq!(split_asset.aliases.len(), 1);
        assert_eq!(split_asset.predecessor_asset_id, Some(a2.clone()));
        assert_eq!(
            split_asset.authority_inheritance,
            AuthorityInheritancePolicy::NeverInherit
        );
        let a2_after_split = store.get_asset(&t, &a2)?.ok_or("missing a2")?;
        assert_eq!(a2_after_split.aliases.len(), 2);

        // Split rejecting all remaining aliases or missing alias keys
        let mut all_keys: BTreeSet<AliasCollisionKey> = a2_after_split
            .aliases
            .iter()
            .map(ExternalIdAlias::collision_key)
            .collect();
        assert!(matches!(
            store.adjudicate_split(SplitAdjudicationRequest {
                tenant_id: t.clone(),
                source_asset_id: a2.clone(),
                new_asset_id: asset_id(14)?,
                new_display_name: "empty-source".to_owned(),
                new_hostname: None,
                moved_alias_keys: all_keys.clone(),
                actor: actor.clone(),
                occurred_at_unix: 245,
                reason: "bad".to_owned(),
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));
        all_keys.insert(AliasCollisionKey::TenantWide {
            namespace: "missing".to_owned(),
            value: "key".to_owned(),
        });
        assert!(matches!(
            store.adjudicate_split(SplitAdjudicationRequest {
                tenant_id: t.clone(),
                source_asset_id: a2.clone(),
                new_asset_id: asset_id(14)?,
                new_display_name: "missing-key".to_owned(),
                new_hostname: None,
                moved_alias_keys: all_keys,
                actor,
                occurred_at_unix: 245,
                reason: "bad".to_owned(),
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));

        let hist = store.identity_history(&t, &a2)?;
        assert_eq!(hist.len(), 3);
        assert_eq!(hist[0].action, IdentityHistoryAction::LifecycleReconciled);
        assert_eq!(hist[1].action, IdentityHistoryAction::Merged);
        assert_eq!(hist[2].action, IdentityHistoryAction::Split);

        let events = store.drain_outbox(&t)?;
        assert!(
            events
                .iter()
                .any(|e| e.kind == InventoryDomainEventKind::AssetIdentityMerged)
        );
        assert!(
            events
                .iter()
                .any(|e| e.kind == InventoryDomainEventKind::AssetIdentitySplit)
        );
        for kind in [
            InventoryDomainEventKind::AssetObserved,
            InventoryDomainEventKind::AssetIdentityMerged,
            InventoryDomainEventKind::AssetIdentitySplit,
            InventoryDomainEventKind::AssetQuarantined,
            InventoryDomainEventKind::AssetQuarantineCleared,
            InventoryDomainEventKind::InventoryChanged,
            InventoryDomainEventKind::QueryResultAvailable,
        ] {
            assert!(!kind.to_string().is_empty());
        }
        Ok(())
    }

    #[test]
    fn clinical_ot_device_safety_gate_and_fail_closed_assertions() -> TestResult {
        let mut store = InMemoryInventoryStore::new();
        let t = tenant_a()?;
        let a1 = asset_id(20)?;
        let owner = principal("chief-nurse@hospital.example")?;
        let other = principal("it-ops@hospital.example")?;
        let monitor = principal("ha-monitor@hospital.example")?;
        let now = 1_700_001_000u64;

        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: a1.clone(),
            display_name: "icu-ventilator-01".to_owned(),
            hostname: Some("icu-vent-01.hospital.example".to_owned()),
            aliases: vec![auth_alias("vent-cert-01", now - 1000, None)],
            actor: owner.clone(),
            observed_at_unix: now - 500,
        })?;

        // Unprofiled asset fails closed as Unknown for intrusive actions
        let unprofiled_intrusive = store.evaluate_asset_safety(&SafetyEvaluationRequest {
            tenant_id: &t,
            asset_id: &a1,
            requester: &other,
            action_id: "patch.apply",
            intrusion: ActionIntrusion::Intrusive,
            target_selection: TargetSelection::NamedAsset,
            management_path: ManagementPath::Agent,
            now_unix: now,
            assertions: &[],
            override_grant: None,
            redundancy_reservation_leaves_healthy_member: true,
            execution_gates_satisfied: true,
        })?;
        assert_eq!(
            unprofiled_intrusive,
            SafetyDecision::Blocked {
                reason: SafetyGateBlockReason::UnknownClassification,
            }
        );
        // Unprofiled asset allows explicit passive observation when execution gates pass
        let unprofiled_passive = store.evaluate_asset_safety(&SafetyEvaluationRequest {
            tenant_id: &t,
            asset_id: &a1,
            requester: &other,
            action_id: "inventory.observe",
            intrusion: ActionIntrusion::PassiveObserve,
            target_selection: TargetSelection::NamedAsset,
            management_path: ManagementPath::PassiveNetwork,
            now_unix: now,
            assertions: &[],
            override_grant: None,
            redundancy_reservation_leaves_healthy_member: false,
            execution_gates_satisfied: true,
        })?;
        assert_eq!(unprofiled_passive, SafetyDecision::Allow);

        // Configure ClinicalLifeCritical profile requiring an additional biomedical-safety source
        let mut profile = sample_profile(
            t.clone(),
            a1.clone(),
            DeviceCriticality::ClinicalLifeCritical,
            owner.clone(),
        );
        profile
            .required_additional_sources
            .insert("biomed-interlock".to_owned());
        assert!(!profile.is_eligible_for_broad_campaign());
        store.upsert_safety_profile(profile.clone())?;
        assert_eq!(store.get_safety_profile(&t, &a1)?, Some(profile.clone()));

        // ManagementPath round-trip
        for (raw, path) in [
            ("agent", ManagementPath::Agent),
            ("winrm", ManagementPath::WinRm),
            ("ssh", ManagementPath::Ssh),
            ("vendor-api", ManagementPath::VendorApi),
            ("passive-network", ManagementPath::PassiveNetwork),
            ("offline-bundle", ManagementPath::OfflineBundle),
        ] {
            assert_eq!(ManagementPath::parse(raw), Some(path));
            assert_eq!(path.to_string(), raw);
        }
        assert_eq!(ManagementPath::parse("telnet"), None);

        let override_grant = SafetyOverride {
            tenant_id: t.clone(),
            asset_id: a1.clone(),
            action_id: "patch.apply".to_owned(),
            management_path: ManagementPath::VendorApi,
            requester: other.clone(),
            approver: owner.clone(),
            issued_at_unix: now - 100,
            expires_at_unix: now + 300,
            reason: "scheduled ICU maintenance window".to_owned(),
            cryptographically_verified: true,
        };

        // Without override -> blocked as PassiveOnlyDefault
        let mut assertions = full_safe_assertions(&t, &a1, &owner, &monitor, now);
        assertions.push(SafetyAssertion {
            tenant_id: t.clone(),
            asset_id: a1.clone(),
            property: SafetyProperty::ServiceHealth,
            value: SafetyValue::Safe,
            issuer: monitor.clone(),
            source_id: "biomed-interlock".to_owned(),
            observed_at_unix: now - 20,
            expires_at_unix: now + 300,
            cryptographically_verified: true,
        });
        let no_override = store.evaluate_asset_safety(&SafetyEvaluationRequest {
            tenant_id: &t,
            asset_id: &a1,
            requester: &other,
            action_id: "patch.apply",
            intrusion: ActionIntrusion::Intrusive,
            target_selection: TargetSelection::NamedAsset,
            management_path: ManagementPath::VendorApi,
            now_unix: now,
            assertions: &assertions,
            override_grant: None,
            redundancy_reservation_leaves_healthy_member: true,
            execution_gates_satisfied: true,
        })?;
        assert_eq!(
            no_override,
            SafetyDecision::Blocked {
                reason: SafetyGateBlockReason::PassiveOnlyRequiresOverride,
            }
        );

        // With valid narrow override and all safe verified assertions -> ALLOW
        let allowed = store.evaluate_asset_safety(&SafetyEvaluationRequest {
            tenant_id: &t,
            asset_id: &a1,
            requester: &other,
            action_id: "patch.apply",
            intrusion: ActionIntrusion::Intrusive,
            target_selection: TargetSelection::NamedAsset,
            management_path: ManagementPath::VendorApi,
            now_unix: now,
            assertions: &assertions,
            override_grant: Some(&override_grant),
            redundancy_reservation_leaves_healthy_member: true,
            execution_gates_satisfied: true,
        })?;
        assert_eq!(allowed, SafetyDecision::Allow);

        // Vendor-excluded action is ALWAYS blocked even with override
        let mut excluded_override = override_grant.clone();
        excluded_override.action_id = "reboot.force".to_owned();
        let vendor_blocked = store.evaluate_asset_safety(&SafetyEvaluationRequest {
            tenant_id: &t,
            asset_id: &a1,
            requester: &other,
            action_id: "reboot.force",
            intrusion: ActionIntrusion::Intrusive,
            target_selection: TargetSelection::NamedAsset,
            management_path: ManagementPath::VendorApi,
            now_unix: now,
            assertions: &assertions,
            override_grant: Some(&excluded_override),
            redundancy_reservation_leaves_healthy_member: true,
            execution_gates_satisfied: true,
        })?;
        assert_eq!(
            vendor_blocked,
            SafetyDecision::Blocked {
                reason: SafetyGateBlockReason::VendorPathExcluded,
            }
        );

        // Non-owner asserting ActiveUse=Safe cannot unlock active-use gate
        let mut non_owner_assertions = assertions.clone();
        non_owner_assertions[0].issuer = other.clone();
        let non_owner_res = store.evaluate_asset_safety(&SafetyEvaluationRequest {
            tenant_id: &t,
            asset_id: &a1,
            requester: &other,
            action_id: "patch.apply",
            intrusion: ActionIntrusion::Intrusive,
            target_selection: TargetSelection::NamedAsset,
            management_path: ManagementPath::VendorApi,
            now_unix: now,
            assertions: &non_owner_assertions,
            override_grant: Some(&override_grant),
            redundancy_reservation_leaves_healthy_member: true,
            execution_gates_satisfied: true,
        })?;
        assert_eq!(
            non_owner_res,
            SafetyDecision::SafetyUnknown {
                reason: SafetyGateBlockReason::SafetyPropertyUnknown,
            }
        );

        // Any verified Unsafe assertion vetoes even when owner also asserted Safe
        let mut veto_assertions = assertions.clone();
        veto_assertions.push(SafetyAssertion {
            tenant_id: t.clone(),
            asset_id: a1.clone(),
            property: SafetyProperty::PatientInCare,
            value: SafetyValue::Unsafe,
            issuer: monitor.clone(),
            source_id: "bedside-sensor".to_owned(),
            observed_at_unix: now - 5,
            expires_at_unix: now + 60,
            cryptographically_verified: true,
        });
        let veto_res = store.evaluate_asset_safety(&SafetyEvaluationRequest {
            tenant_id: &t,
            asset_id: &a1,
            requester: &other,
            action_id: "patch.apply",
            intrusion: ActionIntrusion::Intrusive,
            target_selection: TargetSelection::NamedAsset,
            management_path: ManagementPath::VendorApi,
            now_unix: now,
            assertions: &veto_assertions,
            override_grant: Some(&override_grant),
            redundancy_reservation_leaves_healthy_member: true,
            execution_gates_satisfied: true,
        })?;
        assert_eq!(
            veto_res,
            SafetyDecision::Blocked {
                reason: SafetyGateBlockReason::PatientInCareVeto,
            }
        );

        // Stale additional source fails closed
        let mut stale_additional = assertions.clone();
        if let Some(last) = stale_additional.last_mut() {
            last.observed_at_unix = now - 601;
        }
        let stale_res = store.evaluate_asset_safety(&SafetyEvaluationRequest {
            tenant_id: &t,
            asset_id: &a1,
            requester: &other,
            action_id: "patch.apply",
            intrusion: ActionIntrusion::Intrusive,
            target_selection: TargetSelection::NamedAsset,
            management_path: ManagementPath::VendorApi,
            now_unix: now,
            assertions: &stale_additional,
            override_grant: Some(&override_grant),
            redundancy_reservation_leaves_healthy_member: true,
            execution_gates_satisfied: true,
        })?;
        assert_eq!(
            stale_res,
            SafetyDecision::SafetyUnknown {
                reason: SafetyGateBlockReason::AdditionalSourceUnverified,
            }
        );

        // Additional source reporting Unknown fails closed
        let mut unknown_additional = assertions.clone();
        if let Some(last) = unknown_additional.last_mut() {
            last.value = SafetyValue::Unknown;
        }
        let unknown_add_res = store.evaluate_asset_safety(&SafetyEvaluationRequest {
            tenant_id: &t,
            asset_id: &a1,
            requester: &other,
            action_id: "patch.apply",
            intrusion: ActionIntrusion::Intrusive,
            target_selection: TargetSelection::NamedAsset,
            management_path: ManagementPath::VendorApi,
            now_unix: now,
            assertions: &unknown_additional,
            override_grant: Some(&override_grant),
            redundancy_reservation_leaves_healthy_member: true,
            execution_gates_satisfied: true,
        })?;
        assert_eq!(
            unknown_add_res,
            SafetyDecision::SafetyUnknown {
                reason: SafetyGateBlockReason::SafetyPropertyUnknown,
            }
        );

        // Override with wrong path fails closed
        let mut wrong_path_override = override_grant.clone();
        wrong_path_override.management_path = ManagementPath::Agent;
        let bad_ov = store.evaluate_asset_safety(&SafetyEvaluationRequest {
            tenant_id: &t,
            asset_id: &a1,
            requester: &other,
            action_id: "patch.apply",
            intrusion: ActionIntrusion::Intrusive,
            target_selection: TargetSelection::NamedAsset,
            management_path: ManagementPath::VendorApi,
            now_unix: now,
            assertions: &assertions,
            override_grant: Some(&wrong_path_override),
            redundancy_reservation_leaves_healthy_member: true,
            execution_gates_satisfied: true,
        })?;
        assert_eq!(
            bad_ov,
            SafetyDecision::Blocked {
                reason: SafetyGateBlockReason::OverrideScopeMismatch,
            }
        );

        // Profile validation error boundaries
        let mut bad_prof = profile.clone();
        bad_prof.tenant_id = TenantId::nil();
        assert_eq!(bad_prof.validate(), Err(InventoryError::NilTenant));
        bad_prof.tenant_id = t.clone();
        bad_prof.supported_paths.clear();
        assert!(matches!(
            bad_prof.validate(),
            Err(InventoryError::InvalidField {
                field: "safety_profile.supported_paths",
                ..
            })
        ));
        bad_prof = profile.clone();
        bad_prof.max_assertion_age_secs = MAX_ASSERTION_AGE_SECS + 1;
        assert!(matches!(
            bad_prof.validate(),
            Err(InventoryError::InvalidField {
                field: "safety_profile.max_assertion_age_secs",
                ..
            })
        ));
        bad_prof = profile.clone();
        for i in 0..=MAX_PROFILE_ACTIONS {
            bad_prof
                .permitted_intrusive_actions
                .insert(format!("act.{i}"));
        }
        assert!(matches!(
            bad_prof.validate(),
            Err(InventoryError::LimitExceeded {
                limit: "safety_profile.permitted_intrusive_actions",
                ..
            })
        ));
        bad_prof = profile.clone();
        for i in 0..=MAX_PROFILE_ACTIONS {
            bad_prof.vendor_excluded_actions.insert(format!("excl.{i}"));
        }
        assert!(matches!(
            bad_prof.validate(),
            Err(InventoryError::LimitExceeded {
                limit: "safety_profile.vendor_excluded_actions",
                ..
            })
        ));
        bad_prof = profile.clone();
        for i in 0..=MAX_ADDITIONAL_SOURCES {
            bad_prof
                .required_additional_sources
                .insert(format!("src.{i}"));
        }
        assert!(matches!(
            bad_prof.validate(),
            Err(InventoryError::LimitExceeded {
                limit: "safety_profile.required_additional_sources",
                ..
            })
        ));

        // Direct evaluate_profile_safety tenant/asset mismatch
        let t_b = tenant_b()?;
        assert_eq!(
            evaluate_profile_safety(
                &profile,
                &SafetyEvaluationRequest {
                    tenant_id: &t_b,
                    asset_id: &a1,
                    requester: &other,
                    action_id: "patch.apply",
                    intrusion: ActionIntrusion::Intrusive,
                    target_selection: TargetSelection::NamedAsset,
                    management_path: ManagementPath::VendorApi,
                    now_unix: now,
                    assertions: &[],
                    override_grant: None,
                    redundancy_reservation_leaves_healthy_member: true,
                    execution_gates_satisfied: true,
                }
            ),
            Err(InventoryError::TenantMismatch)
        );
        assert!(matches!(
            evaluate_profile_safety(
                &profile,
                &SafetyEvaluationRequest {
                    tenant_id: &t,
                    asset_id: &asset_id(21)?,
                    requester: &other,
                    action_id: "patch.apply",
                    intrusion: ActionIntrusion::Intrusive,
                    target_selection: TargetSelection::NamedAsset,
                    management_path: ManagementPath::VendorApi,
                    now_unix: now,
                    assertions: &[],
                    override_grant: None,
                    redundancy_reservation_leaves_healthy_member: true,
                    execution_gates_satisfied: true,
                }
            ),
            Err(InventoryError::InvalidField {
                field: "safety_request.asset_id",
                ..
            })
        ));
        Ok(())
    }

    #[test]
    fn snapshot_ingest_freshness_history_cap_and_ocsf_5001_projection() -> TestResult {
        let mut store = InMemoryInventoryStore::new();
        let t = tenant_a()?;
        let a1 = asset_id(30)?;
        let actor = principal("agent@hospital.example")?;

        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: a1.clone(),
            display_name: "app-node-01".to_owned(),
            hostname: Some("app01.hospital.example".to_owned()),
            aliases: vec![auth_alias("cert-app-01", 1_700_000_000, None)],
            actor,
            observed_at_unix: 1_700_000_000,
        })?;

        // Freshness helper boundaries
        assert_eq!(
            evaluate_freshness(None, None, 1000, 300),
            FreshnessState::NeverObserved
        );
        assert_eq!(
            evaluate_freshness(Some(900), None, 1000, 300),
            FreshnessState::Stale
        );
        assert_eq!(
            evaluate_freshness(None, Some(900), 1000, 300),
            FreshnessState::Stale
        );
        assert_eq!(
            evaluate_freshness(Some(1001), Some(950), 1000, 300),
            FreshnessState::Stale
        );
        assert_eq!(
            evaluate_freshness(Some(700), Some(700), 1000, 300),
            FreshnessState::Fresh
        );
        assert_eq!(
            evaluate_freshness(Some(699), Some(900), 1000, 300),
            FreshnessState::Stale
        );
        assert_eq!(FreshnessState::Fresh.as_str(), "fresh");
        assert_eq!(FreshnessState::Stale.as_str(), "stale");
        assert_eq!(FreshnessState::NeverObserved.as_str(), "never-observed");
        assert_eq!(SoftwareScope::Machine.as_str(), "machine");
        assert_eq!(SoftwareScope::User.as_str(), "user");
        for (kind, s) in [
            (VirtualizationKind::Physical, "physical"),
            (VirtualizationKind::VirtualMachine, "virtual-machine"),
            (VirtualizationKind::VdiNonPersistent, "vdi-non-persistent"),
            (VirtualizationKind::VdiPersistent, "vdi-persistent"),
            (VirtualizationKind::Container, "container"),
        ] {
            assert_eq!(kind.to_string(), s);
        }

        // Unauthenticated snapshot rejected at the admission wrapper boundary
        let unauth = sample_snapshot(
            t.clone(),
            a1.clone(),
            "snap-unauth",
            "2026-12-12T10:00:00Z",
            1_797_069_600,
            "linux",
            vec![sample_software("openssl")],
        )?;
        assert_eq!(
            AuthenticatedSnapshot::authenticate(unauth, SnapshotAuthStatus::Unauthenticated),
            Err(InventoryError::UnauthenticatedIngest)
        );

        // RFC 3339 / unix mismatch rejected
        let bad_ts = sample_snapshot(
            t.clone(),
            a1.clone(),
            "snap-bad-ts",
            "2026-12-12T10:00:00Z",
            1_797_069_601,
            "linux",
            vec![],
        )?;
        assert!(matches!(
            AuthenticatedSnapshot::authenticate(
                bad_ts,
                SnapshotAuthStatus::Verified {
                    auth_evidence_ref: "mtls-test-session".to_owned(),
                },
            ),
            Err(InventoryError::InvalidField {
                field: "snapshot.collected_at_unix",
                ..
            })
        ));

        // Software limit exceeded rejected
        let over_sw = sample_snapshot(
            t.clone(),
            a1.clone(),
            "snap-over-sw",
            "2026-12-12T10:00:00Z",
            1_797_069_600,
            "linux",
            vec![sample_software("openssl"); MAX_SOFTWARE_ITEMS + 1],
        )?;
        assert!(matches!(
            over_sw.validate(),
            Err(InventoryError::LimitExceeded {
                limit: "snapshot.software",
                ..
            })
        ));

        // Hardware zero cores / zero memory rejected
        let mut bad_hw = sample_snapshot(
            t.clone(),
            a1.clone(),
            "snap-bad-hw",
            "2026-12-12T10:00:00Z",
            1_797_069_600,
            "linux",
            vec![],
        )?;
        bad_hw.hardware_os.cpu_cores = 0;
        bad_hw.snapshot_digest = bad_hw.canonical_digest()?;
        assert!(matches!(
            bad_hw.validate(),
            Err(InventoryError::InvalidField {
                field: "hardware_os.cpu_cores",
                ..
            })
        ));
        bad_hw.hardware_os.cpu_cores = 4;
        bad_hw.hardware_os.memory_mib = 0;
        bad_hw.snapshot_digest = bad_hw.canonical_digest()?;
        assert!(matches!(
            bad_hw.validate(),
            Err(InventoryError::InvalidField {
                field: "hardware_os.memory_mib",
                ..
            })
        ));

        // Valid snapshot ingest + duplicate snapshot_id rejection + history ring cap
        for i in 0..=MAX_SNAPSHOT_HISTORY_PER_ASSET {
            let secs = 1_797_069_600 + u64::try_from(i)?;
            let sec_part = i % 60;
            let min_part = i / 60;
            let rfc = format!("2026-12-12T10:{min_part:02}:{sec_part:02}Z");
            let snap = sample_snapshot(
                t.clone(),
                a1.clone(),
                &format!("snap-{i:03}"),
                &rfc,
                secs,
                "linux",
                vec![sample_software("openssl")],
            )?;
            store.ingest_snapshot(auth_snapshot(snap)?, secs)?;
        }
        assert_eq!(
            store.snapshot_history(&t, &a1)?.len(),
            MAX_SNAPSHOT_HISTORY_PER_ASSET
        );
        let latest = store.latest_snapshot(&t, &a1)?.ok_or("missing latest")?;
        assert_eq!(
            latest.snapshot_id,
            format!("snap-{MAX_SNAPSHOT_HISTORY_PER_ASSET:03}")
        );

        // Duplicate snapshot ID fails closed
        let auth_latest = auth_snapshot(latest.clone())?;
        assert!(matches!(
            store.ingest_snapshot(auth_latest.clone(), latest.collected_at_unix),
            Err(InventoryError::DuplicateEntity {
                kind: "snapshot",
                ..
            })
        ));

        // OCSF 1.10.0 class 5001 projection via munio-evidence
        let asset = store.get_asset(&t, &a1)?.ok_or("missing asset")?;
        let sig = InventoryEvidenceSignature {
            signer: "signer@hospital.example".to_owned(),
            algorithm: "ml-dsa-65".to_owned(),
            digest: Sha256Digest::from_hex(
                "709e80c88487a2411e1ee4dfb9f22a861492d20c4765150c0c794abd70f8147c",
            )?,
            value_b64: "AAAA".to_owned(),
        };
        let ocsf = project_snapshot_to_ocsf(&asset, &auth_latest, AuthoritySource::Server, &sig)?;
        assert_eq!(ocsf.ocsf_version, "1.10.0");
        assert_eq!(ocsf.manifest.class_uid, Some(5001));
        assert!(ocsf.manifest.native_only_reason.is_none());
        assert!(ocsf.manifest.truncated_unmapped_fields.is_empty());
        assert!(
            ocsf.manifest
                .unmapped_preserved_fields
                .contains(&"snapshot_digest")
        );
        assert!(
            ocsf.manifest
                .unmapped_preserved_fields
                .contains(&"inventory_schema_version")
        );
        assert!(
            ocsf.manifest
                .projected_and_preserved_fields
                .contains(&"subject")
        );
        let event_json = ocsf
            .event
            .as_ref()
            .ok_or("missing OCSF event")?
            .to_canonical_string()?;
        assert!(event_json.contains("app01.hospital.example"));
        assert!(event_json.contains(&latest.snapshot_digest.to_hex()));

        // Self-mode authority projection and mismatched signature digest rejection
        let self_ocsf =
            project_snapshot_to_ocsf(&asset, &auth_latest, AuthoritySource::SelfMode, &sig)?;
        assert_eq!(self_ocsf.manifest.class_uid, Some(5001));
        let mut bad_sig = sig.clone();
        bad_sig.digest = Sha256Digest::from_bytes([0x22; 32]);
        assert!(matches!(
            project_snapshot_to_ocsf(&asset, &auth_latest, AuthoritySource::Server, &bad_sig),
            Err(InventoryError::EvidenceProjection(_))
        ));
        assert!(event_json.contains("sha256:"));

        // Empty signature value rejected
        let mut bad_sig = sig.clone();
        bad_sig.value_b64.clear();
        assert!(matches!(
            project_snapshot_to_ocsf(&asset, &auth_latest, AuthoritySource::Server, &bad_sig),
            Err(InventoryError::InvalidField {
                field: "evidence_signature.value_b64",
                ..
            })
        ));

        // Cross-tenant projection mismatch fails closed
        let mut wrong_tenant_asset = asset.clone();
        wrong_tenant_asset.tenant_id = tenant_b()?;
        assert_eq!(
            project_snapshot_to_ocsf(
                &wrong_tenant_asset,
                &auth_latest,
                AuthoritySource::Server,
                &sig
            ),
            Err(InventoryError::TenantMismatch)
        );
        Ok(())
    }

    #[test]
    fn opengraph_roundtrip_saved_queries_and_dynamic_group_campaign_exclusion() -> TestResult {
        let mut store = InMemoryInventoryStore::new();
        let t = tenant_a()?;
        let t_b = tenant_b()?;
        let a_std = asset_id(40)?;
        let a_clin = asset_id(41)?;
        let a_unk = asset_id(42)?;
        let owner = principal("owner@hospital.example")?;
        let now = 1_797_069_650u64;

        for (id, name, os, sw) in [
            (&a_std, "std-linux", "linux", "openssl"),
            (&a_clin, "clinical-mri", "linux", "openssl"),
            (&a_unk, "unclassified-box", "windows", "notepad"),
        ] {
            store.correlate_or_register_asset(AssetObservationRequest {
                tenant_id: t.clone(),
                proposed_asset_id: id.clone(),
                display_name: name.to_owned(),
                hostname: Some(format!("{name}.hospital.example")),
                aliases: vec![auth_alias(&format!("cert-{name}"), now - 1000, None)],
                actor: owner.clone(),
                observed_at_unix: now - 100,
            })?;
            let snap = sample_snapshot(
                t.clone(),
                id.clone(),
                &format!("snap-{name}"),
                "2026-12-12T10:00:00Z",
                1_797_069_600,
                os,
                vec![sample_software(sw)],
            )?;
            store.ingest_snapshot(auth_snapshot(snap)?, now)?;
        }

        store.upsert_safety_profile(sample_profile(
            t.clone(),
            a_std.clone(),
            DeviceCriticality::Standard,
            owner.clone(),
        ))?;
        store.upsert_safety_profile(sample_profile(
            t.clone(),
            a_clin.clone(),
            DeviceCriticality::ClinicalLifeCritical,
            owner.clone(),
        ))?;
        // a_unk intentionally left without a profile (defaults to Unknown)

        // Add relationships across all RelationshipKind variants
        for (raw, kind) in [
            ("member_of", RelationshipKind::MemberOf),
            ("admin_to", RelationshipKind::AdminTo),
            ("has_session", RelationshipKind::HasSession),
            ("runs", RelationshipKind::Runs),
            ("depends_on", RelationshipKind::DependsOn),
            ("owns", RelationshipKind::Owns),
        ] {
            assert_eq!(RelationshipKind::parse(raw), Some(kind));
            assert_eq!(kind.to_string(), raw);
        }
        assert_eq!(RelationshipKind::parse("invalid"), None);

        let mut ev = BTreeSet::new();
        ev.insert("ev-001".to_owned());
        let edge = Relationship {
            tenant_id: t.clone(),
            edge_id: "edge-01".to_owned(),
            kind: RelationshipKind::Owns,
            source_id: owner.as_str().to_owned(),
            target_id: a_clin.as_str().to_owned(),
            evidence_refs: ev.clone(),
            observed_at_unix: now,
        };
        store.add_relationship(edge.clone())?;
        assert!(matches!(
            store.add_relationship(edge.clone()),
            Err(InventoryError::DuplicateEntity {
                kind: "relationship",
                ..
            })
        ));
        assert_eq!(store.list_relationships(&t)?.len(), 1);

        // Self-loop and empty evidence rejected
        let mut bad_edge = edge.clone();
        bad_edge.edge_id = "edge-self".to_owned();
        bad_edge.target_id = bad_edge.source_id.clone();
        assert!(matches!(
            store.add_relationship(bad_edge),
            Err(InventoryError::InvalidField {
                field: "relationship.target_id",
                ..
            })
        ));
        let mut no_ev_edge = edge.clone();
        no_ev_edge.edge_id = "edge-noev".to_owned();
        no_ev_edge.evidence_refs.clear();
        assert!(matches!(
            store.add_relationship(no_ev_edge),
            Err(InventoryError::InvalidField {
                field: "relationship.evidence_refs",
                ..
            })
        ));
        let mut over_ev_edge = edge;
        over_ev_edge.edge_id = "edge-overev".to_owned();
        for i in 0..=MAX_EVIDENCE_REFS_PER_EDGE {
            over_ev_edge.evidence_refs.insert(format!("ev-{i}"));
        }
        assert!(matches!(
            store.add_relationship(over_ev_edge),
            Err(InventoryError::LimitExceeded {
                limit: "relationship.evidence_refs",
                ..
            })
        ));

        // OpenGraph deterministic export + strict import round-trip + tenant enforcement
        let exported = store.export_tenant_opengraph(&t)?;
        let imported = import_opengraph_json(&t, &exported)?;
        assert_eq!(imported.tenant_id, t);
        assert_eq!(imported.edges.len(), 1);
        assert_eq!(imported.nodes.len(), 4);
        let re_exported = export_opengraph_json(&imported)?;
        assert_eq!(exported, re_exported);
        assert_eq!(
            import_opengraph_json(&t_b, &exported),
            Err(InventoryError::TenantMismatch)
        );
        assert_eq!(
            import_opengraph_json(&TenantId::nil(), &exported),
            Err(InventoryError::NilTenant)
        );
        assert!(matches!(
            import_opengraph_json(&t, "not-json"),
            Err(InventoryError::GraphFormat(_))
        ));
        assert!(matches!(
            import_opengraph_json(&t, "[]"),
            Err(InventoryError::GraphFormat(_))
        ));

        // OpenGraph node/doc limit checks
        let mut bad_node = OpenGraphNode {
            id: "node-1".to_owned(),
            kinds: BTreeSet::new(),
            properties: BTreeMap::new(),
        };
        assert!(matches!(
            bad_node.validate(),
            Err(InventoryError::InvalidField {
                field: "opengraph.node.kinds",
                ..
            })
        ));
        for i in 0..=MAX_NODE_KINDS {
            bad_node.kinds.insert(format!("k-{i}"));
        }
        assert!(matches!(
            bad_node.validate(),
            Err(InventoryError::LimitExceeded {
                limit: "opengraph.node.kinds",
                ..
            })
        ));
        bad_node.kinds.clear();
        bad_node.kinds.insert("asset".to_owned());
        for i in 0..=MAX_NODE_PROPERTIES {
            bad_node
                .properties
                .insert(format!("p-{i}"), "val".to_owned());
        }
        assert!(matches!(
            bad_node.validate(),
            Err(InventoryError::LimitExceeded {
                limit: "opengraph.node.properties",
                ..
            })
        ));

        let too_many_nodes = OpenGraphDocument {
            tenant_id: t.clone(),
            nodes: vec![
                OpenGraphNode {
                    id: "n".to_owned(),
                    kinds: BTreeSet::from(["asset".to_owned()]),
                    properties: BTreeMap::new(),
                };
                MAX_GRAPH_NODES + 1
            ],
            edges: vec![],
        };
        assert!(matches!(
            export_opengraph_json(&too_many_nodes),
            Err(InventoryError::LimitExceeded {
                limit: "opengraph.nodes",
                ..
            })
        ));
        let too_many_edges = OpenGraphDocument {
            tenant_id: t.clone(),
            nodes: vec![],
            edges: vec![
                Relationship {
                    tenant_id: t.clone(),
                    edge_id: "e".to_owned(),
                    kind: RelationshipKind::Runs,
                    source_id: "a".to_owned(),
                    target_id: "b".to_owned(),
                    evidence_refs: ev,
                    observed_at_unix: now,
                };
                MAX_GRAPH_EDGES + 1
            ],
        };
        assert!(matches!(
            export_opengraph_json(&too_many_edges),
            Err(InventoryError::LimitExceeded {
                limit: "opengraph.edges",
                ..
            })
        ));

        // Saved query with compound predicates (And, Or, Not, Criticality, Lifecycle, OsFamily, Software, Relationship, Freshness)
        let query = SavedQuery {
            tenant_id: t.clone(),
            query_id: "q-linux-openssl".to_owned(),
            name: "Fresh Linux hosts with OpenSSL".to_owned(),
            predicate: QueryPredicate::And(vec![
                QueryPredicate::LifecycleEquals(AssetLifecycleState::Active),
                QueryPredicate::OsFamilyEquals("linux".to_owned()),
                QueryPredicate::SoftwareProductPresent("openssl".to_owned()),
                QueryPredicate::FreshnessEquals(FreshnessState::Fresh),
                QueryPredicate::Or(vec![
                    QueryPredicate::CriticalityEquals(DeviceCriticality::Standard),
                    QueryPredicate::HasRelationshipKind(RelationshipKind::Owns),
                ]),
                QueryPredicate::Not(Box::new(QueryPredicate::CriticalityEquals(
                    DeviceCriticality::Unknown,
                ))),
            ]),
            limits: default_limits(),
        };
        let res = store.run_saved_query(&query, now, 300)?;
        assert_eq!(res.scanned_count, 3);
        assert!(!res.truncated);
        assert_eq!(res.asset_ids, vec![a_std.clone(), a_clin.clone()]);

        // Truncation check when max_results = 1
        let mut trunc_q = query.clone();
        trunc_q.limits.max_results = 1;
        let trunc_res = store.run_saved_query(&trunc_q, now, 300)?;
        assert!(trunc_res.truncated);
        assert_eq!(trunc_res.asset_ids.len(), 1);

        // Scan governor failure when max_nodes_scanned = 2 (< 3 assets)
        let mut scan_q = query.clone();
        scan_q.limits.max_nodes_scanned = 2;
        assert!(matches!(
            store.run_saved_query(&scan_q, now, 300),
            Err(InventoryError::QueryGovernorExceeded {
                metric: "nodes_scanned",
                ..
            })
        ));

        // Predicate depth governor failure
        let mut depth_q = query.clone();
        depth_q.limits.max_predicate_depth = 2;
        assert!(matches!(
            store.run_saved_query(&depth_q, now, 300),
            Err(InventoryError::QueryGovernorExceeded {
                metric: "predicate_depth",
                ..
            })
        ));

        // Governor ceiling validation boundaries
        for bad_limits in [
            QueryGovernorLimits {
                max_nodes_scanned: 0,
                ..default_limits()
            },
            QueryGovernorLimits {
                max_nodes_scanned: MAX_QUERY_SCAN_CEILING + 1,
                ..default_limits()
            },
            QueryGovernorLimits {
                max_results: MAX_QUERY_RESULTS_CEILING + 1,
                ..default_limits()
            },
            QueryGovernorLimits {
                max_predicate_depth: MAX_QUERY_PREDICATE_DEPTH_CEILING + 1,
                ..default_limits()
            },
            QueryGovernorLimits {
                max_wall_clock_ms: MAX_QUERY_WALL_CLOCK_MS_CEILING + 1,
                ..default_limits()
            },
        ] {
            assert!(matches!(
                bad_limits.validate(),
                Err(InventoryError::InvalidField { .. })
            ));
        }

        // DynamicGroup campaign exclusion: Standard enters members; ClinicalLifeCritical & Unknown excluded
        let group = DynamicGroup {
            tenant_id: t.clone(),
            group_id: "grp-patch-ring".to_owned(),
            name: "Active fleet".to_owned(),
            predicate: QueryPredicate::LifecycleEquals(AssetLifecycleState::Active),
            limits: default_limits(),
            purpose: GroupPurpose::Campaign,
        };
        let mut prev = BTreeSet::new();
        prev.insert(a_unk.clone());
        let diff = store.evaluate_group(&group, &prev, now, 300)?;
        assert_eq!(diff.members, BTreeSet::from([a_std.clone()]));
        assert_eq!(diff.added, BTreeSet::from([a_std]));
        assert_eq!(diff.removed, BTreeSet::from([a_unk.clone()]));
        assert_eq!(diff.excluded_passive_only, BTreeSet::from([a_clin, a_unk]));
        assert!(!diff.truncated);

        // Outbox contains QueryResultAvailable
        let events = store.drain_outbox(&t)?;
        assert!(
            events
                .iter()
                .any(|e| e.kind == InventoryDomainEventKind::QueryResultAvailable)
        );
        Ok(())
    }

    #[test]
    fn edge_cases_validation_and_error_paths() -> TestResult {
        use crate::{AssetQueryView, evaluate_dynamic_group, evaluate_saved_query};

        let t1 = tenant_a()?;
        let t2 = tenant_b()?;
        let missing_tenant = TenantId::parse("33333333-3333-4333-8333-333333333333")?;
        let empty_grp_tenant = TenantId::parse("44444444-4444-4444-8444-444444444444")?;
        let nil_t = TenantId::nil();
        let actor = principal("auditor@hospital.example")?;
        let now = 1_796_206_400u64; // 2026-12-02T10:13:20Z

        // 1. OpenGraph export/import validation and error matrix
        let empty_doc = OpenGraphDocument {
            tenant_id: nil_t.clone(),
            nodes: Vec::new(),
            edges: Vec::new(),
        };
        assert!(matches!(
            export_opengraph_json(&empty_doc),
            Err(InventoryError::NilTenant)
        ));

        let valid_node = OpenGraphNode {
            id: "node-a".to_owned(),
            kinds: BTreeSet::from(["asset".to_owned()]),
            properties: BTreeMap::from([("env".to_owned(), "prod".to_owned())]),
        };
        assert!(matches!(
            export_opengraph_json(&OpenGraphDocument {
                tenant_id: t1.clone(),
                nodes: vec![valid_node.clone(), valid_node.clone()],
                edges: Vec::new(),
            }),
            Err(InventoryError::DuplicateEntity {
                kind: "opengraph-node",
                ..
            })
        ));

        let valid_node_b = OpenGraphNode {
            id: "node-b".to_owned(),
            kinds: BTreeSet::from(["asset".to_owned()]),
            properties: BTreeMap::new(),
        };
        let valid_edge = Relationship {
            tenant_id: t1.clone(),
            edge_id: "edge-1".to_owned(),
            kind: RelationshipKind::Runs,
            source_id: "node-a".to_owned(),
            target_id: "node-b".to_owned(),
            evidence_refs: BTreeSet::from(["ev-1".to_owned()]),
            observed_at_unix: now,
        };
        let mut wrong_tenant_edge = valid_edge.clone();
        wrong_tenant_edge.tenant_id = t2.clone();
        assert!(matches!(
            export_opengraph_json(&OpenGraphDocument {
                tenant_id: t1.clone(),
                nodes: vec![valid_node.clone(), valid_node_b.clone()],
                edges: vec![wrong_tenant_edge],
            }),
            Err(InventoryError::TenantMismatch)
        ));
        assert!(matches!(
            export_opengraph_json(&OpenGraphDocument {
                tenant_id: t1.clone(),
                nodes: vec![valid_node.clone(), valid_node_b.clone()],
                edges: vec![valid_edge.clone(), valid_edge.clone()],
            }),
            Err(InventoryError::DuplicateEntity {
                kind: "relationship",
                ..
            })
        ));
        let mut overflow_edge = valid_edge;
        overflow_edge.observed_at_unix = u64::MAX;
        assert!(matches!(
            export_opengraph_json(&OpenGraphDocument {
                tenant_id: t1.clone(),
                nodes: vec![valid_node, valid_node_b],
                edges: vec![overflow_edge],
            }),
            Err(InventoryError::GraphFormat(_))
        ));

        let t1s = t1.as_str();
        let bad_imports = [
            format!(
                r#"{{"schema_version":"opengraph/2.0","tenant_id":"{t1s}","graph":{{"nodes":[],"edges":[]}}}}"#
            ),
            r#"{"schema_version":"opengraph/1.0","tenant_id":"not-a-uuid","graph":{"nodes":[],"edges":[]}}"#
                .to_owned(),
            format!(r#"{{"schema_version":"opengraph/1.0","tenant_id":"{t1s}"}}"#),
            format!(
                r#"{{"schema_version":"opengraph/1.0","tenant_id":"{t1s}","graph":{{"edges":[]}}}}"#
            ),
            format!(
                r#"{{"schema_version":"opengraph/1.0","tenant_id":"{t1s}","graph":{{"nodes":[]}}}}"#
            ),
            format!(
                r#"{{"schema_version":"opengraph/1.0","tenant_id":"{t1s}","graph":{{"nodes":[123],"edges":[]}}}}"#
            ),
            format!(
                r#"{{"schema_version":"opengraph/1.0","tenant_id":"{t1s}","graph":{{"nodes":[{{"id":"n1","kinds":"bad","properties":{{}}}}],"edges":[]}}}}"#
            ),
            format!(
                r#"{{"schema_version":"opengraph/1.0","tenant_id":"{t1s}","graph":{{"nodes":[{{"id":"n1","kinds":[1],"properties":{{}}}}],"edges":[]}}}}"#
            ),
            format!(
                r#"{{"schema_version":"opengraph/1.0","tenant_id":"{t1s}","graph":{{"nodes":[{{"id":"n1","kinds":["asset"],"properties":[]}}],"edges":[]}}}}"#
            ),
            format!(
                r#"{{"schema_version":"opengraph/1.0","tenant_id":"{t1s}","graph":{{"nodes":[{{"id":"n1","kinds":["asset"],"properties":{{"k":5}}}}],"edges":[]}}}}"#
            ),
            format!(
                r#"{{"schema_version":"opengraph/1.0","tenant_id":"{t1s}","graph":{{"nodes":[{{"id":"n1","kinds":["asset"],"properties":{{}}}},{{"id":"n1","kinds":["asset"],"properties":{{}}}}],"edges":[]}}}}"#
            ),
            format!(
                r#"{{"schema_version":"opengraph/1.0","tenant_id":"{t1s}","graph":{{"nodes":[],"edges":[42]}}}}"#
            ),
            format!(
                r#"{{"schema_version":"opengraph/1.0","tenant_id":"{t1s}","graph":{{"nodes":[],"edges":[{{"id":"e1","kind":"runs","source":"a","target":"b","evidence_refs":"bad","observed_at_unix":1}}]}}}}"#
            ),
            format!(
                r#"{{"schema_version":"opengraph/1.0","tenant_id":"{t1s}","graph":{{"nodes":[],"edges":[{{"id":"e1","kind":"runs","source":"a","target":"b","evidence_refs":[9],"observed_at_unix":1}}]}}}}"#
            ),
            format!(
                r#"{{"schema_version":"opengraph/1.0","tenant_id":"{t1s}","graph":{{"nodes":[],"edges":[{{"id":"e1","kind":"runs","source":"a","target":"b","evidence_refs":[],"observed_at_unix":"nope"}}]}}}}"#
            ),
            format!(
                r#"{{"schema_version":"opengraph/1.0","tenant_id":"{t1s}","graph":{{"nodes":[],"edges":[{{"id":"e1","kind":"runs","source":"a","target":"b","evidence_refs":[],"observed_at_unix":-5}}]}}}}"#
            ),
            format!(
                r#"{{"schema_version":"opengraph/1.0","tenant_id":"{t1s}","graph":{{"nodes":[],"edges":[{{"id":"e1","kind":"runs","source":"a","target":"b","evidence_refs":[],"observed_at_unix":1}},{{"id":"e1","kind":"runs","source":"a","target":"b","evidence_refs":[],"observed_at_unix":1}}]}}}}"#
            ),
            format!(
                r#"{{"schema_version":123,"tenant_id":"{t1s}","graph":{{"nodes":[],"edges":[]}}}}"#
            ),
        ];
        for raw in &bad_imports {
            assert!(
                import_opengraph_json(&t1, raw).is_err(),
                "expected OpenGraph import rejection for {raw}"
            );
        }

        // 2. SavedQuery and DynamicGroup direct validation, cross-tenant, depth, scan, non-match, and truncation
        let bad_q = SavedQuery {
            tenant_id: nil_t.clone(),
            query_id: "q-nil".to_owned(),
            name: "Nil".to_owned(),
            predicate: QueryPredicate::LifecycleEquals(AssetLifecycleState::Active),
            limits: default_limits(),
        };
        assert!(matches!(bad_q.validate(), Err(InventoryError::NilTenant)));

        let mut store = InMemoryInventoryStore::new();
        let a1 = asset_id(0x71)?;
        let a2 = asset_id(0x72)?;
        let a_other = asset_id(0x73)?;
        let _ = store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t1.clone(),
            proposed_asset_id: a1.clone(),
            display_name: "Host One".to_owned(),
            hostname: Some("h1.hospital.example".to_owned()),
            aliases: vec![auth_alias("h1-tpm", now, None)],
            actor: actor.clone(),
            observed_at_unix: now,
        })?;
        let _ = store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t1.clone(),
            proposed_asset_id: a2.clone(),
            display_name: "Host Two".to_owned(),
            hostname: None,
            aliases: vec![auth_alias("h2-tpm", now, None)],
            actor: actor.clone(),
            observed_at_unix: now,
        })?;
        let _ = store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t2.clone(),
            proposed_asset_id: a_other.clone(),
            display_name: "Other Tenant Host".to_owned(),
            hostname: None,
            aliases: vec![auth_alias("other-tpm", now, None)],
            actor: actor.clone(),
            observed_at_unix: now,
        })?;
        let asset_t1_1 = store.get_asset(&t1, &a1)?.ok_or("missing a1")?;
        let asset_t1_2 = store.get_asset(&t1, &a2)?.ok_or("missing a2")?;
        let asset_t2 = store.get_asset(&t2, &a_other)?.ok_or("missing a_other")?;
        let prof_1 = sample_profile(
            t1.clone(),
            a1.clone(),
            DeviceCriticality::Standard,
            actor.clone(),
        );
        let prof_2 = sample_profile(
            t1.clone(),
            a2.clone(),
            DeviceCriticality::Standard,
            actor.clone(),
        );
        let empty_rels = BTreeSet::new();

        let cross_view = AssetQueryView::new(&asset_t2, None, None, &empty_rels)?;
        let valid_q = SavedQuery {
            tenant_id: t1.clone(),
            query_id: "q-ok".to_owned(),
            name: "Valid".to_owned(),
            predicate: QueryPredicate::LifecycleEquals(AssetLifecycleState::Active),
            limits: default_limits(),
        };
        assert!(matches!(
            evaluate_saved_query(&valid_q, &[cross_view], now, 300),
            Err(InventoryError::TenantMismatch)
        ));

        let mut grp = DynamicGroup {
            tenant_id: nil_t,
            group_id: "grp-test".to_owned(),
            name: "Test".to_owned(),
            predicate: QueryPredicate::LifecycleEquals(AssetLifecycleState::Active),
            limits: default_limits(),
            purpose: GroupPurpose::Campaign,
        };
        assert!(matches!(
            evaluate_dynamic_group(&grp, &[], &BTreeSet::new(), now, 300),
            Err(InventoryError::NilTenant)
        ));
        grp.tenant_id = t1.clone();
        grp.predicate = QueryPredicate::Not(Box::new(QueryPredicate::Not(Box::new(
            QueryPredicate::LifecycleEquals(AssetLifecycleState::Active),
        ))));
        grp.limits.max_predicate_depth = 1;
        assert!(matches!(
            evaluate_dynamic_group(&grp, &[], &BTreeSet::new(), now, 300),
            Err(InventoryError::QueryGovernorExceeded {
                metric: "predicate_depth",
                ..
            })
        ));
        grp.limits = default_limits();
        grp.predicate = QueryPredicate::LifecycleEquals(AssetLifecycleState::Active);
        assert!(matches!(
            evaluate_dynamic_group(&grp, &[cross_view], &BTreeSet::new(), now, 300),
            Err(InventoryError::TenantMismatch)
        ));
        let views = [
            AssetQueryView::new(&asset_t1_1, Some(&prof_1), None, &empty_rels)?,
            AssetQueryView::new(&asset_t1_2, Some(&prof_2), None, &empty_rels)?,
        ];
        grp.limits.max_nodes_scanned = 1;
        assert!(matches!(
            evaluate_dynamic_group(&grp, &views, &BTreeSet::new(), now, 300),
            Err(InventoryError::QueryGovernorExceeded {
                metric: "nodes_scanned",
                ..
            })
        ));
        grp.limits = default_limits();
        grp.limits.max_results = 1;
        let trunc_diff = evaluate_dynamic_group(&grp, &views, &BTreeSet::new(), now, 300)?;
        assert!(trunc_diff.truncated);
        assert_eq!(trunc_diff.members.len(), 1);
        grp.predicate = QueryPredicate::LifecycleEquals(AssetLifecycleState::Retired);
        let non_match_diff = evaluate_dynamic_group(&grp, &views, &BTreeSet::new(), now, 300)?;
        assert!(non_match_diff.members.is_empty());

        // 3. Snapshot validation, leap-year calendar edge cases, and evidence asset_id mismatch
        assert!(
            BootChainFacts {
                uefi_enabled: true,
                secure_boot_enabled: true,
                db_2011_ca_present: false,
                db_2023_ca_present: true,
                sbat_level: Some("\n".to_owned()),
                tpm_version: None,
                measured_boot_verified: false,
            }
            .validate()
            .is_err()
        );
        assert!(
            BootChainFacts {
                uefi_enabled: true,
                secure_boot_enabled: true,
                db_2011_ca_present: false,
                db_2023_ca_present: true,
                sbat_level: Some("sbat-1".to_owned()),
                tpm_version: Some(String::new()),
                measured_boot_verified: false,
            }
            .validate()
            .is_err()
        );
        assert!(
            VirtualizationLineage {
                kind: VirtualizationKind::VirtualMachine,
                hypervisor: Some("\t".to_owned()),
                pool_id: None,
                template_id: None,
            }
            .validate()
            .is_err()
        );
        assert!(
            VirtualizationLineage {
                kind: VirtualizationKind::VdiNonPersistent,
                hypervisor: Some("kvm".to_owned()),
                pool_id: Some("INVALID POOL".to_owned()),
                template_id: None,
            }
            .validate()
            .is_err()
        );
        assert!(
            VirtualizationLineage {
                kind: VirtualizationKind::VdiNonPersistent,
                hypervisor: Some("kvm".to_owned()),
                pool_id: Some("pool-1".to_owned()),
                template_id: Some("INVALID TMPL".to_owned()),
            }
            .validate()
            .is_err()
        );

        // Leap year & 30-day & invalid RFC 3339 timestamps
        for (ts, expected_unix) in [
            ("2024-02-29T00:00:00Z", Some(1_709_164_800u64)),
            ("2000-02-29T00:00:00Z", Some(951_782_400u64)),
            ("2026-04-30T12:00:00Z", Some(1_777_550_400u64)),
            ("2026-02-28T12:00:00Z", Some(1_772_280_000u64)),
            ("2100-02-29T00:00:00Z", None),
            ("2026-02-29T00:00:00Z", None),
            ("2026-04-31T00:00:00Z", None),
            ("1969-12-31T23:59:59Z", None),
            ("2026-13-01T00:00:00Z", None),
            ("2026-01-00T00:00:00Z", None),
            ("2026-01-01T24:00:00Z", None),
            ("2026-01-01T00:60:00Z", None),
            ("2026-01-01T00:00:60Z", None),
            ("202a-01-01T00:00:00Z", None),
            ("2026-01-01 00:00:00Z", None),
        ] {
            let snap = sample_snapshot(
                t1.clone(),
                a1.clone(),
                "snap-ts",
                ts,
                expected_unix.unwrap_or(now),
                "linux",
                Vec::new(),
            )?;
            if expected_unix.is_some() {
                assert!(snap.validate().is_ok(), "expected valid RFC3339 {ts}");
            } else {
                assert!(snap.validate().is_err(), "expected invalid RFC3339 {ts}");
            }
        }

        let snap_a1 = auth_snapshot(sample_snapshot(
            t1.clone(),
            a1.clone(),
            "snap-a1",
            "2026-12-02T10:13:20Z",
            now,
            "linux",
            Vec::new(),
        )?)?;
        let sig = InventoryEvidenceSignature {
            signer: "signer@hospital.example".to_owned(),
            algorithm: "ml-dsa-65".to_owned(),
            digest: Sha256Digest::from_hex(
                "709e80c88487a2411e1ee4dfb9f22a861492d20c4765150c0c794abd70f8147c",
            )?,
            value_b64: "AAAA".to_owned(),
        };
        assert!(matches!(
            project_snapshot_to_ocsf(&asset_t1_2, &snap_a1, AuthoritySource::Server, &sig),
            Err(InventoryError::InvalidField {
                field: "snapshot.asset_id",
                ..
            })
        ));
        let snap_a2 = auth_snapshot(sample_snapshot(
            t1.clone(),
            a2.clone(),
            "snap-a2",
            "2026-12-02T10:13:20Z",
            now,
            "linux",
            Vec::new(),
        )?)?;
        let ocsf_no_host =
            project_snapshot_to_ocsf(&asset_t1_2, &snap_a2, AuthoritySource::Server, &sig)?;
        assert_eq!(ocsf_no_host.manifest.class_uid, Some(5001));

        // 4. Repository error paths (unknown tenants/assets, quarantined/inactive guards, merge/split/reconcile edges)
        let missing_asset = asset_id(0x79)?;
        assert!(matches!(
            store.reconcile_lifecycle_event(LifecycleReconciliationRequest {
                tenant_id: t1.clone(),
                predecessor_asset_id: a1.clone(),
                successor_asset_id: a2.clone(),
                kind: LifecycleReconciliationKind::Reimage,
                successor_display_name: "Dup".to_owned(),
                successor_hostname: None,
                successor_aliases: vec![auth_alias("dup-tpm", now, None)],
                actor: actor.clone(),
                occurred_at_unix: now + 1,
                reason: "dup successor".to_owned(),
            }),
            Err(InventoryError::DuplicateEntity { kind: "asset", .. })
        ));
        assert!(matches!(
            store.reconcile_lifecycle_event(LifecycleReconciliationRequest {
                tenant_id: t1.clone(),
                predecessor_asset_id: missing_asset.clone(),
                successor_asset_id: asset_id(0x7a)?,
                kind: LifecycleReconciliationKind::Reimage,
                successor_display_name: "New".to_owned(),
                successor_hostname: None,
                successor_aliases: vec![auth_alias("new-tpm", now, None)],
                actor: actor.clone(),
                occurred_at_unix: now + 1,
                reason: "missing pred".to_owned(),
            }),
            Err(InventoryError::AssetNotFound(_))
        ));

        // Merge errors: unknown tenant, unknown survivor, unknown retired, carry_aliases cap
        assert!(matches!(
            store.adjudicate_merge(MergeAdjudicationRequest {
                tenant_id: missing_tenant.clone(),
                survivor_asset_id: a1.clone(),
                retired_asset_ids: BTreeSet::from([a2.clone()]),
                carry_aliases: false,
                actor: actor.clone(),
                occurred_at_unix: now + 2,
                reason: "missing tenant".to_owned(),
            }),
            Err(InventoryError::AssetNotFound(_))
        ));
        assert!(matches!(
            store.adjudicate_merge(MergeAdjudicationRequest {
                tenant_id: t1.clone(),
                survivor_asset_id: missing_asset.clone(),
                retired_asset_ids: BTreeSet::from([a2.clone()]),
                carry_aliases: false,
                actor: actor.clone(),
                occurred_at_unix: now + 2,
                reason: "missing survivor".to_owned(),
            }),
            Err(InventoryError::AssetNotFound(_))
        ));
        assert!(matches!(
            store.adjudicate_merge(MergeAdjudicationRequest {
                tenant_id: t1.clone(),
                survivor_asset_id: a1.clone(),
                retired_asset_ids: BTreeSet::from([missing_asset.clone()]),
                carry_aliases: false,
                actor: actor.clone(),
                occurred_at_unix: now + 2,
                reason: "missing retired".to_owned(),
            }),
            Err(InventoryError::AssetNotFound(_))
        ));

        // Merge with carry_aliases = true exceeding MAX_ALIASES_PER_ASSET
        let a_full_1 = asset_id(0x81)?;
        let a_full_2 = asset_id(0x82)?;
        let aliases_1: Vec<ExternalIdAlias> = (0..MAX_ALIASES_PER_ASSET)
            .map(|idx| auth_alias(&format!("a1-{idx}"), now, None))
            .collect();
        let aliases_2 = vec![auth_alias("a2-extra", now, None)];
        let _ = store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t1.clone(),
            proposed_asset_id: a_full_1.clone(),
            display_name: "Full 1".to_owned(),
            hostname: None,
            aliases: aliases_1,
            actor: actor.clone(),
            observed_at_unix: now,
        })?;
        let _ = store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t1.clone(),
            proposed_asset_id: a_full_2.clone(),
            display_name: "Full 2".to_owned(),
            hostname: None,
            aliases: aliases_2,
            actor: actor.clone(),
            observed_at_unix: now,
        })?;
        assert!(matches!(
            store.adjudicate_merge(MergeAdjudicationRequest {
                tenant_id: t1.clone(),
                survivor_asset_id: a_full_1,
                retired_asset_ids: BTreeSet::from([a_full_2]),
                carry_aliases: true,
                actor: actor.clone(),
                occurred_at_unix: now + 3,
                reason: "overflow aliases".to_owned(),
            }),
            Err(InventoryError::LimitExceeded {
                limit: "asset.aliases",
                ..
            })
        ));
        // Merge a2 into a1 with carry_aliases = true succeeds and retires a2
        let merged = store.adjudicate_merge(MergeAdjudicationRequest {
            tenant_id: t1.clone(),
            survivor_asset_id: a1.clone(),
            retired_asset_ids: BTreeSet::from([a2.clone()]),
            carry_aliases: true,
            actor: actor.clone(),
            occurred_at_unix: now + 4,
            reason: "carry aliases".to_owned(),
        })?;
        assert_eq!(merged.aliases.len(), 2);

        // Inactive asset guards for snapshot and safety evaluation (a2 is now Retired)
        assert!(matches!(
            store.ingest_snapshot(snap_a2, now + 4),
            Err(InventoryError::AssetInactive(_))
        ));
        let passive_req = SafetyEvaluationRequest {
            tenant_id: &t1,
            asset_id: &a2,
            requester: &actor,
            action_id: "inventory-read",
            management_path: ManagementPath::Agent,
            intrusion: ActionIntrusion::PassiveObserve,
            target_selection: TargetSelection::NamedAsset,
            now_unix: now + 5,
            assertions: &[],
            override_grant: None,
            redundancy_reservation_leaves_healthy_member: false,
            execution_gates_satisfied: true,
        };
        assert!(matches!(
            store.evaluate_asset_safety(&passive_req),
            Err(InventoryError::AssetInactive(_))
        ));

        // Split error matrix
        let sample_key = AliasCollisionKey::TenantWide {
            namespace: "device-cert".to_owned(),
            value: "k".to_owned(),
        };
        assert!(matches!(
            store.adjudicate_split(SplitAdjudicationRequest {
                tenant_id: t1.clone(),
                source_asset_id: a1.clone(),
                new_asset_id: a1.clone(),
                new_display_name: "Same".to_owned(),
                new_hostname: None,
                moved_alias_keys: BTreeSet::from([sample_key.clone()]),
                actor: actor.clone(),
                occurred_at_unix: now + 6,
                reason: "same id".to_owned(),
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));
        assert!(matches!(
            store.adjudicate_split(SplitAdjudicationRequest {
                tenant_id: t1.clone(),
                source_asset_id: a1.clone(),
                new_asset_id: asset_id(0x83)?,
                new_display_name: "Empty".to_owned(),
                new_hostname: None,
                moved_alias_keys: BTreeSet::new(),
                actor: actor.clone(),
                occurred_at_unix: now + 6,
                reason: "empty keys".to_owned(),
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));
        assert!(matches!(
            store.adjudicate_split(SplitAdjudicationRequest {
                tenant_id: missing_tenant.clone(),
                source_asset_id: a1.clone(),
                new_asset_id: asset_id(0x83)?,
                new_display_name: "MissingT".to_owned(),
                new_hostname: None,
                moved_alias_keys: BTreeSet::from([sample_key.clone()]),
                actor: actor.clone(),
                occurred_at_unix: now + 6,
                reason: "missing tenant".to_owned(),
            }),
            Err(InventoryError::AssetNotFound(_))
        ));
        assert!(matches!(
            store.adjudicate_split(SplitAdjudicationRequest {
                tenant_id: t1.clone(),
                source_asset_id: a1.clone(),
                new_asset_id: a2,
                new_display_name: "DupNew".to_owned(),
                new_hostname: None,
                moved_alias_keys: BTreeSet::from([sample_key.clone()]),
                actor: actor.clone(),
                occurred_at_unix: now + 6,
                reason: "dup new".to_owned(),
            }),
            Err(InventoryError::DuplicateEntity { kind: "asset", .. })
        ));
        assert!(matches!(
            store.adjudicate_split(SplitAdjudicationRequest {
                tenant_id: t1.clone(),
                source_asset_id: missing_asset.clone(),
                new_asset_id: asset_id(0x83)?,
                new_display_name: "MissingSrc".to_owned(),
                new_hostname: None,
                moved_alias_keys: BTreeSet::from([sample_key]),
                actor: actor.clone(),
                occurred_at_unix: now + 6,
                reason: "missing src".to_owned(),
            }),
            Err(InventoryError::AssetNotFound(_))
        ));

        // Quarantine guards on reconcile, ingest_snapshot, and evaluate_asset_safety
        let q_out = store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t1.clone(),
            proposed_asset_id: asset_id(0x84)?,
            display_name: "Colliding".to_owned(),
            hostname: None,
            aliases: vec![
                auth_alias("a1-0", now + 7, None),
                auth_alias("h1-tpm", now + 7, None),
            ],
            actor: actor.clone(),
            observed_at_unix: now + 7,
        })?;
        assert!(matches!(
            q_out,
            CorrelationOutcome::QuarantinedAmbiguous { .. }
        ));
        assert!(matches!(
            store.reconcile_lifecycle_event(LifecycleReconciliationRequest {
                tenant_id: t1.clone(),
                predecessor_asset_id: a1.clone(),
                successor_asset_id: asset_id(0x85)?,
                kind: LifecycleReconciliationKind::Reimage,
                successor_display_name: "QPred".to_owned(),
                successor_hostname: None,
                successor_aliases: vec![auth_alias("q-pred-tpm", now + 8, None)],
                actor: actor.clone(),
                occurred_at_unix: now + 8,
                reason: "quarantined pred".to_owned(),
            }),
            Err(InventoryError::AssetQuarantined(_))
        ));
        assert!(matches!(
            store.ingest_snapshot(snap_a1, now + 8),
            Err(InventoryError::AssetQuarantined(_))
        ));
        let q_safety_req = SafetyEvaluationRequest {
            tenant_id: &t1,
            asset_id: &a1,
            requester: &actor,
            action_id: "inventory-read",
            management_path: ManagementPath::Agent,
            intrusion: ActionIntrusion::PassiveObserve,
            target_selection: TargetSelection::NamedAsset,
            now_unix: now + 8,
            assertions: &[],
            override_grant: None,
            redundancy_reservation_leaves_healthy_member: false,
            execution_gates_satisfied: true,
        };
        assert!(matches!(
            store.evaluate_asset_safety(&q_safety_req),
            Err(InventoryError::AssetQuarantined(_))
        ));

        // Missing tenant & missing asset guards for clear_quarantine, ingest_snapshot, upsert_safety_profile, evaluate_asset_safety
        assert!(matches!(
            store.clear_quarantine(
                &missing_tenant,
                &a1,
                actor.clone(),
                now + 9,
                "ok".to_owned()
            ),
            Err(InventoryError::AssetNotFound(_))
        ));
        assert!(matches!(
            store.clear_quarantine(&t1, &missing_asset, actor.clone(), now + 9, "ok".to_owned()),
            Err(InventoryError::AssetNotFound(_))
        ));
        assert!(matches!(
            store.ingest_snapshot(
                auth_snapshot(sample_snapshot(
                    missing_tenant.clone(),
                    a1.clone(),
                    "s-mt",
                    "2026-12-02T10:13:20Z",
                    now,
                    "linux",
                    Vec::new(),
                )?)?,
                now + 9,
            ),
            Err(InventoryError::AssetNotFound(_))
        ));
        assert!(matches!(
            store.ingest_snapshot(
                auth_snapshot(sample_snapshot(
                    t1.clone(),
                    missing_asset.clone(),
                    "s-ma",
                    "2026-12-02T10:13:20Z",
                    now,
                    "linux",
                    Vec::new(),
                )?)?,
                now + 9,
            ),
            Err(InventoryError::AssetNotFound(_))
        ));
        assert!(matches!(
            store.upsert_safety_profile(sample_profile(
                missing_tenant.clone(),
                a1.clone(),
                DeviceCriticality::Standard,
                actor.clone()
            )),
            Err(InventoryError::AssetNotFound(_))
        ));
        assert!(matches!(
            store.upsert_safety_profile(sample_profile(
                t1.clone(),
                missing_asset.clone(),
                DeviceCriticality::Standard,
                actor.clone()
            )),
            Err(InventoryError::AssetNotFound(_))
        ));
        let mt_req = SafetyEvaluationRequest {
            tenant_id: &missing_tenant,
            asset_id: &a1,
            ..q_safety_req
        };
        assert!(matches!(
            store.evaluate_asset_safety(&mt_req),
            Err(InventoryError::AssetNotFound(_))
        ));
        let ma_req = SafetyEvaluationRequest {
            tenant_id: &t1,
            asset_id: &missing_asset,
            ..q_safety_req
        };
        assert!(matches!(
            store.evaluate_asset_safety(&ma_req),
            Err(InventoryError::AssetNotFound(_))
        ));

        // OpenGraph export with hostname + empty tenant queries/groups
        let og_t1 = store.export_tenant_opengraph(&t1)?;
        assert!(og_t1.contains("h1.hospital.example"));
        let og_empty = store.export_tenant_opengraph(&missing_tenant)?;
        assert!(
            import_opengraph_json(&missing_tenant, &og_empty)?
                .nodes
                .is_empty()
        );

        let empty_q = SavedQuery {
            tenant_id: missing_tenant,
            query_id: "q-empty".to_owned(),
            name: "Empty".to_owned(),
            predicate: QueryPredicate::LifecycleEquals(AssetLifecycleState::Active),
            limits: default_limits(),
        };
        assert!(
            store
                .run_saved_query(&empty_q, now, 300)?
                .asset_ids
                .is_empty()
        );
        let empty_grp = DynamicGroup {
            tenant_id: empty_grp_tenant,
            group_id: "grp-empty".to_owned(),
            name: "Empty".to_owned(),
            predicate: QueryPredicate::LifecycleEquals(AssetLifecycleState::Active),
            limits: default_limits(),
            purpose: GroupPurpose::Campaign,
        };
        assert!(
            store
                .evaluate_group(&empty_grp, &BTreeSet::new(), now, 300)?
                .members
                .is_empty()
        );

        // Reject Unicode bidi overrides/isolates and zero-width spoofers in printable fields
        for (cp, suffix) in [
            (0x202E_u32, "txt"),
            (0x2066_u32, "iso"),
            (0x200B_u32, "zwsp"),
            (0xFEFF_u32, "bom"),
            (0x00AD_u32, "shy"),
            (0x061C_u32, "alm"),
            (0x180E_u32, "mvs"),
            (0x2028_u32, "lsep"),
            (0xFFF9_u32, "ia"),
        ] {
            let Some(ch) = char::from_u32(cp) else {
                return Err("valid scalar value".into());
            };
            let spoofed = format!("safe{ch}{suffix}");
            assert!(matches!(
                crate::identity::validate_printable_bounded(&spoofed, "display_name"),
                Err(InventoryError::InvalidField {
                    field: "display_name",
                    ..
                })
            ));
        }
        assert!(
            crate::identity::validate_printable_bounded("ICU Pump #1 — Ward B", "display_name")
                .is_ok()
        );
        Ok(())
    }

    #[test]
    fn exact_boundary_and_mutation_guards() -> TestResult {
        let tenant = tenant_a()?;
        let actor = principal("operator@hospital.example")?;
        let a1 = asset_id(1)?;
        let a2 = asset_id(2)?;
        let a3 = asset_id(3)?;

        // 1. graph.rs exact limits: Relationship::validate, OpenGraphNode::validate,
        //    export_opengraph_json, import_opengraph_json.
        let exact_evidence: BTreeSet<String> = (0..MAX_EVIDENCE_REFS_PER_EDGE)
            .map(|i| format!("ev-{i:03}"))
            .collect();
        let exact_rel = Relationship {
            tenant_id: tenant.clone(),
            edge_id: "edge-exact-ev".to_owned(),
            kind: RelationshipKind::Runs,
            source_id: a1.as_str().to_owned(),
            target_id: a2.as_str().to_owned(),
            evidence_refs: exact_evidence,
            observed_at_unix: 1_700_000_000,
        };
        exact_rel.validate()?;

        let exact_kinds: BTreeSet<String> = (0..MAX_NODE_KINDS)
            .map(|i| format!("kind-{i:02}"))
            .collect();
        let exact_props: BTreeMap<String, String> = (0..MAX_NODE_PROPERTIES)
            .map(|i| (format!("prop-{i:02}"), format!("val-{i:02}")))
            .collect();
        let exact_node = OpenGraphNode {
            id: a1.as_str().to_owned(),
            kinds: exact_kinds,
            properties: exact_props,
        };
        exact_node.validate()?;

        // OpenGraph exact node ceiling & +2 overshoot for export and import.
        let exact_nodes: Vec<OpenGraphNode> = (0..MAX_GRAPH_NODES)
            .map(|i| OpenGraphNode {
                id: format!("node-{i:04}"),
                kinds: BTreeSet::from(["asset".to_owned()]),
                properties: BTreeMap::new(),
            })
            .collect();
        let exported_max_nodes = export_opengraph_json(&OpenGraphDocument {
            tenant_id: tenant.clone(),
            nodes: exact_nodes,
            edges: Vec::new(),
        })?;
        let imported_max_nodes = import_opengraph_json(&tenant, &exported_max_nodes)?;
        assert_eq!(imported_max_nodes.nodes.len(), MAX_GRAPH_NODES);

        let too_many_nodes_json = {
            let mut s = format!(
                "{{\"schema_version\":\"opengraph/1.0\",\"tenant_id\":\"{}\",\"graph\":{{\"nodes\":[",
                tenant.as_str()
            );
            for i in 0..(MAX_GRAPH_NODES + 2) {
                if i > 0 {
                    s.push(',');
                }
                s.push_str("{}");
            }
            s.push_str("],\"edges\":[]}}");
            s
        };
        assert!(matches!(
            import_opengraph_json(&tenant, &too_many_nodes_json),
            Err(InventoryError::LimitExceeded {
                limit: "opengraph.nodes",
                ..
            })
        ));

        // OpenGraph exact edge ceiling & +2 overshoot for export and import.
        let exact_edges: Vec<Relationship> = (0..MAX_GRAPH_EDGES)
            .map(|i| Relationship {
                tenant_id: tenant.clone(),
                edge_id: format!("e-{i:05}"),
                kind: RelationshipKind::Runs,
                source_id: "src-1".to_owned(),
                target_id: "dst-1".to_owned(),
                evidence_refs: BTreeSet::from(["ev-1".to_owned()]),
                observed_at_unix: 100,
            })
            .collect();
        let exported_max_edges = export_opengraph_json(&OpenGraphDocument {
            tenant_id: tenant.clone(),
            nodes: vec![
                OpenGraphNode {
                    id: "src-1".to_owned(),
                    kinds: BTreeSet::from(["asset".to_owned()]),
                    properties: BTreeMap::new(),
                },
                OpenGraphNode {
                    id: "dst-1".to_owned(),
                    kinds: BTreeSet::from(["asset".to_owned()]),
                    properties: BTreeMap::new(),
                },
            ],
            edges: exact_edges,
        })?;
        let imported_max_edges = import_opengraph_json(&tenant, &exported_max_edges)?;
        assert_eq!(imported_max_edges.edges.len(), MAX_GRAPH_EDGES);

        let too_many_edges_json = {
            let mut s = format!(
                "{{\"schema_version\":\"opengraph/1.0\",\"tenant_id\":\"{}\",\"graph\":{{\"nodes\":[],\"edges\":[",
                tenant.as_str()
            );
            for i in 0..(MAX_GRAPH_EDGES + 2) {
                if i > 0 {
                    s.push(',');
                }
                s.push_str("{}");
            }
            s.push_str("]}}");
            s
        };
        assert!(matches!(
            import_opengraph_json(&tenant, &too_many_edges_json),
            Err(InventoryError::LimitExceeded {
                limit: "opengraph.edges",
                ..
            })
        ));

        // 2. QueryGovernorLimits exact ceilings, SavedQuery & DynamicGroup exact depth & scan limits.
        let exact_ceiling_limits = QueryGovernorLimits {
            max_nodes_scanned: MAX_QUERY_SCAN_CEILING,
            max_results: MAX_QUERY_RESULTS_CEILING,
            max_predicate_depth: MAX_QUERY_PREDICATE_DEPTH_CEILING,
            max_predicate_nodes: MAX_QUERY_PREDICATE_NODES_CEILING,
            max_wall_clock_ms: MAX_QUERY_WALL_CLOCK_MS_CEILING,
        };
        exact_ceiling_limits.validate()?;

        let mut store = InMemoryInventoryStore::new();
        for (idx, aid) in [(1_u8, a1.clone()), (2_u8, a2.clone()), (3_u8, a3.clone())] {
            store.correlate_or_register_asset(AssetObservationRequest {
                tenant_id: tenant.clone(),
                proposed_asset_id: aid,
                display_name: format!("Node {idx}"),
                hostname: None,
                aliases: vec![auth_alias(&format!("cert-q-{idx}"), 100, None)],
                actor: actor.clone(),
                observed_at_unix: 200,
            })?;
        }
        let scan_limit_one = QueryGovernorLimits {
            max_nodes_scanned: 1,
            max_results: 10,
            max_predicate_depth: 1,
            max_predicate_nodes: 16,
            max_wall_clock_ms: 1_000,
        };
        let scan_limit_three = QueryGovernorLimits {
            max_nodes_scanned: 3,
            max_results: 10,
            max_predicate_depth: 1,
            max_predicate_nodes: 16,
            max_wall_clock_ms: 1_000,
        };
        let q_exact_depth_and_scan = SavedQuery {
            tenant_id: tenant.clone(),
            query_id: "q-exact".to_owned(),
            name: "Exact".to_owned(),
            predicate: QueryPredicate::LifecycleEquals(AssetLifecycleState::Active),
            limits: scan_limit_three,
        };
        assert_eq!(
            store
                .run_saved_query(&q_exact_depth_and_scan, 300, 500)?
                .scanned_count,
            3
        );
        // 3 views with limit 1 triggers scanned == 2 (which is > 1 and != 1, killing > -> ==).
        let q_over_scan = SavedQuery {
            limits: scan_limit_one,
            ..q_exact_depth_and_scan
        };
        assert!(matches!(
            store.run_saved_query(&q_over_scan, 300, 500),
            Err(InventoryError::QueryGovernorExceeded {
                metric: "nodes_scanned",
                ..
            })
        ));
        // Also test 2 views > limit 1 AND 3 views > limit 1 for DynamicGroup.
        let grp_exact = DynamicGroup {
            tenant_id: tenant.clone(),
            group_id: "grp-exact".to_owned(),
            name: "Exact Group".to_owned(),
            predicate: QueryPredicate::LifecycleEquals(AssetLifecycleState::Active),
            limits: scan_limit_three,
            purpose: GroupPurpose::PassiveObservation,
        };
        assert_eq!(
            store
                .evaluate_group(&grp_exact, &BTreeSet::new(), 300, 500)?
                .members
                .len(),
            3
        );
        let grp_over_scan = DynamicGroup {
            limits: scan_limit_one,
            ..grp_exact
        };
        assert!(matches!(
            store.evaluate_group(&grp_over_scan, &BTreeSet::new(), 300, 500),
            Err(InventoryError::QueryGovernorExceeded {
                metric: "nodes_scanned",
                ..
            })
        ));
        // Confirm > vs == on nodes_scanned with limit 1 and views.len() == 3 (scanned reaches 2 != 1,
        // and also test limit 2 with 4 views? No: loop breaks on scanned == limit + 1, so we need
        // scanned > limit to trigger at limit + 1, which fails if mutated to `== limit` only when
        // scanned never equals limit — wait: when scanned starts at 0 and increments by 1:
        // with views.len() == 1 and limit == 1, scanned == 1: `1 == 1` wrongly rejects!).
        // That's why we MUST also test views.len() == max_nodes_scanned (already tested above: 3 == 3)!

        // 3. identity.rs exact boundaries & has_active_authoritative_alias guards.
        let zero_len_valid_alias = auth_alias("cert-zero-win", 500, Some(500));
        zero_len_valid_alias.validate()?;
        let mut fake_asset = store.get_asset(&tenant, &a1)?.ok_or("missing asset a1")?;
        // Replace aliases with (a) weak active alias, (b) unverified authoritative active alias,
        // (c) verified authoritative expired alias -> all must fail has_active_authoritative_alias.
        fake_asset.aliases = vec![
            weak_alias("mac", "aa:bb:cc:dd:ee:01"),
            ExternalIdAlias {
                cryptographically_verified: false,
                ..auth_alias("unverified-auth", 100, None)
            },
            auth_alias("expired-auth", 100, Some(150)),
        ];
        assert!(!fake_asset.has_active_authoritative_alias(200));

        let exact_256_token = "a".repeat(crate::MAX_IDENTITY_FIELD_BYTES);
        let over_258_token = "a".repeat(crate::MAX_IDENTITY_FIELD_BYTES + 2);
        crate::identity::validate_canonical_token(&exact_256_token, "tok")?;
        assert!(crate::identity::validate_canonical_token(&over_258_token, "tok").is_err());
        crate::identity::validate_entity_id(&exact_256_token, "ent")?;
        assert!(crate::identity::validate_entity_id("", "ent").is_err());
        assert!(crate::identity::validate_entity_id(&over_258_token, "ent").is_err());
        assert!(crate::identity::validate_entity_id("BAD_ENTITY", "ent").is_err());
        crate::identity::validate_printable_bounded(&exact_256_token, "prt")?;
        assert!(crate::identity::validate_printable_bounded(&over_258_token, "prt").is_err());

        // 4. repository.rs: InventoryDomainEventKind::as_str/Display, first_key selection with leading
        //    unmatched alias, merged_by_key exact/overshoot MAX_ALIASES_PER_ASSET, adjudicate_merge exact.
        let expected_event_kinds = [
            (InventoryDomainEventKind::AssetObserved, "asset.observed"),
            (
                InventoryDomainEventKind::AssetIdentityMerged,
                "asset.identity_merged",
            ),
            (
                InventoryDomainEventKind::AssetIdentitySplit,
                "asset.identity_split",
            ),
            (
                InventoryDomainEventKind::AssetQuarantined,
                "asset.quarantined",
            ),
            (
                InventoryDomainEventKind::AssetQuarantineCleared,
                "asset.quarantine_cleared",
            ),
            (
                InventoryDomainEventKind::InventoryChanged,
                "inventory.changed",
            ),
            (
                InventoryDomainEventKind::QueryResultAvailable,
                "query.result_available",
            ),
        ];
        for (kind, wire) in expected_event_kinds {
            assert_eq!(kind.as_str(), wire);
            assert_eq!(format!("{kind}"), wire);
        }

        // Conflicting authoritative aliases with a leading unmatched alias: first_key must be the
        // first MATCHING alias (`TenantWide(device-cert, cert-q-1)`), not the leading unmatched alias,
        // and not overwritten by `cert-q-2`.
        let conflict_outcome = store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: tenant.clone(),
            proposed_asset_id: asset_id(99)?,
            display_name: "Conflict Probe".to_owned(),
            hostname: None,
            aliases: vec![
                auth_alias("unmatched-leading-cert", 100, None),
                auth_alias("cert-q-1", 100, None),
                auth_alias("cert-q-2", 100, None),
            ],
            actor: actor.clone(),
            observed_at_unix: 250,
        })?;
        match conflict_outcome {
            CorrelationOutcome::QuarantinedAmbiguous {
                collision_key,
                reason,
                ..
            } => {
                assert_eq!(reason, AmbiguityReason::ConflictingAuthoritativeAliases);
                assert_eq!(
                    collision_key,
                    AliasCollisionKey::TenantWide {
                        namespace: "device-cert".to_owned(),
                        value: "cert-q-1".to_owned(),
                    }
                );
            }
            other => return Err(format!("expected QuarantinedAmbiguous, got {other:?}").into()),
        }

        // Exact MAX_ALIASES_PER_ASSET on merge into existing asset, then +2 overshoot.
        let a_cap = asset_id(10)?;
        let initial_aliases: Vec<ExternalIdAlias> = (0..32)
            .map(|i| {
                if i == 0 {
                    auth_alias("cert-cap-0", 100, None)
                } else {
                    weak_alias("tag", &format!("cap-{i:02}"))
                }
            })
            .collect();
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: tenant.clone(),
            proposed_asset_id: a_cap.clone(),
            display_name: "Cap Host".to_owned(),
            hostname: None,
            aliases: initial_aliases,
            actor: actor.clone(),
            observed_at_unix: 300,
        })?;
        // Add 32 more distinct aliases (plus the shared auth alias) => total == 64 (MAX_ALIASES_PER_ASSET).
        let mut exact_fill_aliases = vec![auth_alias("cert-cap-0", 100, None)];
        for i in 32..MAX_ALIASES_PER_ASSET {
            exact_fill_aliases.push(weak_alias("tag", &format!("cap-{i:02}")));
        }
        assert!(matches!(
            store.correlate_or_register_asset(AssetObservationRequest {
                tenant_id: tenant.clone(),
                proposed_asset_id: asset_id(11)?,
                display_name: "Cap Host".to_owned(),
                hostname: None,
                aliases: exact_fill_aliases,
                actor: actor.clone(),
                observed_at_unix: 310,
            })?,
            CorrelationOutcome::MatchedExisting { .. }
        ));
        // Adding 2 more distinct aliases => total == 66 > 64 (kills > -> == and > -> >=).
        assert!(matches!(
            store.correlate_or_register_asset(AssetObservationRequest {
                tenant_id: tenant.clone(),
                proposed_asset_id: asset_id(12)?,
                display_name: "Cap Host".to_owned(),
                hostname: None,
                aliases: vec![
                    auth_alias("cert-cap-0", 100, None),
                    weak_alias("tag", "cap-extra-1"),
                    weak_alias("tag", "cap-extra-2"),
                ],
                actor: actor.clone(),
                observed_at_unix: 320,
            }),
            Err(InventoryError::LimitExceeded {
                limit: "asset.aliases",
                ..
            })
        ));

        // adjudicate_merge carrying exact MAX_ALIASES_PER_ASSET succeeds.
        let m_surv = asset_id(13)?;
        let m_ret = asset_id(14)?;
        let surv_aliases: Vec<ExternalIdAlias> = (0..32)
            .map(|i| {
                if i == 0 {
                    auth_alias("cert-msurv-0", 100, None)
                } else {
                    weak_alias("msurv", &format!("k-{i:02}"))
                }
            })
            .collect();
        let ret_aliases: Vec<ExternalIdAlias> = (0..32)
            .map(|i| {
                if i == 0 {
                    auth_alias("cert-mret-0", 100, None)
                } else {
                    weak_alias("mret", &format!("k-{i:02}"))
                }
            })
            .collect();
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: tenant.clone(),
            proposed_asset_id: m_surv.clone(),
            display_name: "Merge Survivor".to_owned(),
            hostname: None,
            aliases: surv_aliases,
            actor: actor.clone(),
            observed_at_unix: 330,
        })?;
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: tenant.clone(),
            proposed_asset_id: m_ret.clone(),
            display_name: "Merge Retired".to_owned(),
            hostname: None,
            aliases: ret_aliases,
            actor: actor.clone(),
            observed_at_unix: 330,
        })?;
        let merged = store.adjudicate_merge(MergeAdjudicationRequest {
            tenant_id: tenant.clone(),
            survivor_asset_id: m_surv,
            retired_asset_ids: BTreeSet::from([m_ret]),
            carry_aliases: true,
            actor: actor.clone(),
            occurred_at_unix: 340,
            reason: "Exact alias capacity merge".to_owned(),
        })?;
        assert_eq!(merged.aliases.len(), MAX_ALIASES_PER_ASSET);

        // 5. safety.rs exact ceilings & exact expiry boundaries.
        let mut exact_profile = sample_profile(
            tenant.clone(),
            a3.clone(),
            DeviceCriticality::Standard,
            actor.clone(),
        );
        exact_profile.max_assertion_age_secs = MAX_ASSERTION_AGE_SECS;
        exact_profile.permitted_intrusive_actions = (0..MAX_PROFILE_ACTIONS)
            .map(|i| format!("act-{i:03}"))
            .collect();
        exact_profile.vendor_excluded_actions = (0..MAX_PROFILE_ACTIONS)
            .map(|i| format!("excl-{i:03}"))
            .collect();
        exact_profile.required_additional_sources = (0..MAX_ADDITIONAL_SOURCES)
            .map(|i| format!("src-{i:02}"))
            .collect();
        exact_profile.validate()?;

        let exact_exp_assertion = SafetyAssertion {
            tenant_id: tenant.clone(),
            asset_id: a3.clone(),
            property: SafetyProperty::ActiveUse,
            value: SafetyValue::Safe,
            issuer: actor.clone(),
            source_id: "ehr-feed".to_owned(),
            observed_at_unix: 1_000,
            expires_at_unix: 1_500,
            cryptographically_verified: true,
        };
        assert!(exact_exp_assertion.is_fresh_and_verified(&exact_profile, 1_499));
        assert!(!exact_exp_assertion.is_fresh_and_verified(&exact_profile, 1_500));

        let req_principal = principal("requester@hospital.example")?;
        let exact_exp_override = SafetyOverride {
            tenant_id: tenant.clone(),
            asset_id: a3.clone(),
            action_id: "act-000".to_owned(),
            management_path: ManagementPath::Agent,
            requester: req_principal.clone(),
            approver: actor,
            issued_at_unix: 1_000,
            expires_at_unix: 1_500,
            reason: "Approved window".to_owned(),
            cryptographically_verified: true,
        };
        assert!(exact_exp_override.is_valid_for(
            &exact_profile,
            &req_principal,
            "act-000",
            ManagementPath::Agent,
            1_499
        ));
        assert!(!exact_exp_override.is_valid_for(
            &exact_profile,
            &req_principal,
            "act-000",
            ManagementPath::Agent,
            1_500
        ));

        // 6. snapshot.rs: SoftwareItem::validate error path, evaluate_freshness exact boundaries,
        //    MAX_SOFTWARE_ITEMS exact, MAX_EVIDENCE_SIGNATURE_B64_BYTES exact & +2,
        //    parse_rfc3339_utc_seconds & is_leap_year boundaries.
        let mut bad_sw = sample_software("openssl");
        bad_sw.publisher = String::new();
        let bad_sw_snap = sample_snapshot(
            tenant.clone(),
            a3.clone(),
            "snap-bad-sw",
            "2026-06-01T12:00:00Z",
            1_780_315_200,
            "linux",
            vec![bad_sw],
        )?;
        assert!(matches!(
            bad_sw_snap.validate(),
            Err(InventoryError::InvalidField {
                field: "software.publisher",
                ..
            })
        ));

        assert_eq!(
            evaluate_freshness(Some(2_000), Some(2_000), 2_000, 300),
            FreshnessState::Fresh
        );
        assert_eq!(
            evaluate_freshness(Some(2_000), Some(2_002), 2_000, 300),
            FreshnessState::Stale
        );
        assert_eq!(
            evaluate_freshness(Some(1_500), Some(1_000), 2_000, 600),
            FreshnessState::Stale
        );

        let exact_sw: Vec<SoftwareItem> = (0..MAX_SOFTWARE_ITEMS)
            .map(|_| sample_software("openssl"))
            .collect();
        let exact_sw_snap = sample_snapshot(
            tenant.clone(),
            a3.clone(),
            "snap-max-sw",
            "2026-06-01T12:00:00Z",
            1_780_315_200,
            "linux",
            exact_sw,
        )?;
        exact_sw_snap.validate()?;

        let exact_sig = InventoryEvidenceSignature {
            signer: "key-1".to_owned(),
            algorithm: "ml-dsa-65".to_owned(),
            digest: Sha256Digest::from_bytes([0x22; 32]),
            value_b64: "A".repeat(crate::MAX_EVIDENCE_SIGNATURE_B64_BYTES),
        };
        exact_sig.validate()?;
        let over_sig = InventoryEvidenceSignature {
            value_b64: "A".repeat(crate::MAX_EVIDENCE_SIGNATURE_B64_BYTES + 2),
            ..exact_sig
        };
        assert!(over_sig.validate().is_err());

        // RFC 3339 single-delimiter corruptions, epoch 1970, pre-1970, hour/min/sec/day bounds, leap years.
        let valid_dates: &[(&str, u64)] = &[
            ("1970-01-01T00:00:00Z", 0),
            ("2000-02-29T23:59:59Z", 951_868_799),
            ("2024-02-29T12:34:56Z", 1_709_210_096),
        ];
        for (ts, secs) in valid_dates {
            let snap = sample_snapshot(
                tenant.clone(),
                a3.clone(),
                "snap-ts-ok",
                ts,
                *secs,
                "linux",
                Vec::new(),
            )?;
            snap.validate()?;
        }
        let invalid_dates = [
            "2026-01-01T00:00:00Z0",
            "2026/01/01T00:00:00Z",
            "2026-01/01T00:00:00Z",
            "2026-01-01 00:00:00Z",
            "2026-01-01T00-00:00Z",
            "2026-01-01T00:00-00Z",
            "2026-01-01T00:00:00+",
            "1969-12-31T23:59:59Z",
            "1968-01-01T00:00:00Z",
            "2026-00-01T00:00:00Z",
            "2026-13-01T00:00:00Z",
            "2026-01-00T00:00:00Z",
            "2026-01-32T00:00:00Z",
            "2026-01-01T24:00:00Z",
            "2026-01-01T25:00:00Z",
            "2026-01-01T00:60:00Z",
            "2026-01-01T00:61:00Z",
            "2026-01-01T00:00:60Z",
            "2026-01-01T00:00:61Z",
            "2100-02-29T00:00:00Z",
            "2023-02-29T00:00:00Z",
        ];
        for ts in invalid_dates {
            let snap = sample_snapshot(
                tenant.clone(),
                a3.clone(),
                "snap-ts-bad",
                ts,
                0,
                "linux",
                Vec::new(),
            )?;
            assert!(
                matches!(
                    snap.validate(),
                    Err(InventoryError::InvalidField {
                        field: "snapshot.collected_at_rfc3339",
                        ..
                    })
                ),
                "expected invalid RFC 3339 rejection for {ts}"
            );
        }

        Ok(())
    }

    #[test]
    fn alias_collision_keys_are_injective_and_authority_never_downgrades() -> TestResult {
        let mut store = InMemoryInventoryStore::new();
        let t = tenant_a()?;
        let a1 = asset_id(0xA1)?;
        let a2 = asset_id(0xA2)?;
        let actor = principal("operator@hospital.example")?;
        let now = 1_797_070_000u64;

        // Colons in values cannot collide across (issuer, realm, namespace, value) tuples
        let k_a = ExternalIdAlias {
            namespace: "ns".to_owned(),
            value: "b:c".to_owned(),
            issuer: "a".to_owned(),
            realm: "r1".to_owned(),
            uniqueness_scope: AliasUniquenessScope::IssuerRealm,
            authority: AliasAuthority::AuthoritativeEnrolled,
            confidence_bps: crate::identity::MAX_CONFIDENCE_BPS,
            cryptographically_verified: true,
            valid_from_unix: 100,
            valid_until_unix: None,
        }
        .collision_key();
        let k_b = ExternalIdAlias {
            namespace: "ns".to_owned(),
            value: "c".to_owned(),
            issuer: "a:b".to_owned(),
            realm: "r1".to_owned(),
            uniqueness_scope: AliasUniquenessScope::IssuerRealm,
            authority: AliasAuthority::AuthoritativeEnrolled,
            confidence_bps: crate::identity::MAX_CONFIDENCE_BPS,
            cryptographically_verified: true,
            valid_from_unix: 100,
            valid_until_unix: None,
        }
        .collision_key();
        assert_ne!(k_a, k_b);

        // Weak/unverified alias sharing the same key never downgrades a verified authoritative alias
        let verified_alias = auth_alias("cert-solid", 100, None);
        let match_alias = auth_alias("cert-match", 100, None);
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: a1.clone(),
            display_name: "Solid Host".to_owned(),
            hostname: None,
            aliases: vec![verified_alias, match_alias.clone()],
            actor: actor.clone(),
            observed_at_unix: now,
        })?;
        let weak_same_key = ExternalIdAlias {
            namespace: "device-cert".to_owned(),
            value: "cert-solid".to_owned(),
            issuer: "dhcp-sensor".to_owned(),
            realm: "campus-east".to_owned(),
            uniqueness_scope: AliasUniquenessScope::TenantWide,
            authority: AliasAuthority::WeakIdentifier,
            confidence_bps: 5_000,
            cryptographically_verified: false,
            valid_from_unix: 100,
            valid_until_unix: None,
        };
        let weak_extra = weak_alias("tag", "extra");
        // Match a1 via cert-match while sending a weak/unverified shadow of cert-solid: rejected fail-closed!
        assert!(matches!(
            store.correlate_or_register_asset(AssetObservationRequest {
                tenant_id: t.clone(),
                proposed_asset_id: asset_id(0xA9)?,
                display_name: "Solid Host".to_owned(),
                hostname: None,
                aliases: vec![match_alias, weak_same_key.clone(), weak_extra],
                actor: actor.clone(),
                observed_at_unix: now + 10,
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));
        let stored_a1 = store.get_asset(&t, &a1)?.ok_or("missing a1")?;
        let cert_entry = stored_a1
            .aliases
            .iter()
            .find(|a| a.namespace == "device-cert" && a.value == "cert-solid")
            .ok_or("missing device-cert alias")?;
        assert_eq!(cert_entry.authority, AliasAuthority::AuthoritativeEnrolled);
        assert!(cert_entry.cryptographically_verified);

        // Merge with carry_aliases upgrades weak alias on survivor when retired holds verified authoritative
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: a2.clone(),
            display_name: "Weak Host".to_owned(),
            hostname: None,
            aliases: vec![weak_same_key],
            actor: actor.clone(),
            observed_at_unix: now + 20,
        })?;
        let merged = store.adjudicate_merge(MergeAdjudicationRequest {
            tenant_id: t.clone(),
            survivor_asset_id: a2.clone(),
            retired_asset_ids: BTreeSet::from([a1]),
            carry_aliases: true,
            actor: actor.clone(),
            occurred_at_unix: now + 30,
            reason: "Promote verified alias onto survivor".to_owned(),
        })?;
        let promoted = merged
            .aliases
            .iter()
            .find(|a| a.namespace == "device-cert" && a.value == "cert-solid")
            .ok_or("missing promoted alias")?;
        assert_eq!(promoted.authority, AliasAuthority::AuthoritativeEnrolled);
        assert!(promoted.cryptographically_verified);

        // Reverse merge: survivor already holds verified authoritative cert-solid, retired holds weak cert-solid -> survivor keeps authoritative
        let a3 = asset_id(0xA3)?;
        let weak_crypto_verified = ExternalIdAlias {
            namespace: "device-cert".to_owned(),
            value: "cert-solid".to_owned(),
            issuer: "dhcp-sensor".to_owned(),
            realm: "campus-east".to_owned(),
            uniqueness_scope: AliasUniquenessScope::TenantWide,
            authority: AliasAuthority::WeakIdentifier,
            confidence_bps: 7_000,
            cryptographically_verified: true,
            valid_from_unix: 100,
            valid_until_unix: None,
        };
        // Even with cryptographically_verified=true, WeakIdentifier never correlates as AuthoritativeEnrolled
        let weak_outcome = store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: a3.clone(),
            display_name: "Weak Verified Host".to_owned(),
            hostname: None,
            aliases: vec![weak_crypto_verified],
            actor: actor.clone(),
            observed_at_unix: now + 35,
        })?;
        assert_eq!(
            weak_outcome,
            CorrelationOutcome::WeakIdentifierOnlyNew {
                asset_id: a3.clone()
            }
        );
        let merged_rev = store.adjudicate_merge(MergeAdjudicationRequest {
            tenant_id: t.clone(),
            survivor_asset_id: a2,
            retired_asset_ids: BTreeSet::from([a3]),
            carry_aliases: true,
            actor: actor.clone(),
            occurred_at_unix: now + 40,
            reason: "Authoritative survivor must not downgrade to retired weak alias".to_owned(),
        })?;
        let kept_auth = merged_rev
            .aliases
            .iter()
            .find(|a| a.namespace == "device-cert" && a.value == "cert-solid")
            .ok_or("missing kept auth alias")?;
        assert_eq!(kept_auth.authority, AliasAuthority::AuthoritativeEnrolled);
        assert!(kept_auth.cryptographically_verified);

        // An authoritative observation MUST NOT match an existing asset whose same key is WeakIdentifier even if cryptographically_verified=true
        let a4 = asset_id(0xA4)?;
        let a5 = asset_id(0xA5)?;
        let weak_verified_only = ExternalIdAlias {
            namespace: "device-cert".to_owned(),
            value: "cert-weak-verified".to_owned(),
            issuer: "dhcp-sensor".to_owned(),
            realm: "campus-east".to_owned(),
            uniqueness_scope: AliasUniquenessScope::TenantWide,
            authority: AliasAuthority::WeakIdentifier,
            confidence_bps: 7_500,
            cryptographically_verified: true,
            valid_from_unix: 100,
            valid_until_unix: None,
        };
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: a4.clone(),
            display_name: "Weak Verified Asset".to_owned(),
            hostname: None,
            aliases: vec![weak_verified_only],
            actor: actor.clone(),
            observed_at_unix: now + 45,
        })?;
        let auth_no_match = store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: a5.clone(),
            display_name: "True Authoritative Asset".to_owned(),
            hostname: None,
            aliases: vec![auth_alias("cert-weak-verified", 100, None)],
            actor: actor.clone(),
            observed_at_unix: now + 46,
        })?;
        assert_eq!(
            auth_no_match,
            CorrelationOutcome::CreatedNew {
                asset_id: a5.clone()
            }
        );

        // Weak-onto-weak merge preserves survivor's weak alias metadata rather than overwriting with retired's weak alias
        let a6 = asset_id(0xA6)?;
        let survivor_weak = ExternalIdAlias {
            namespace: "tag".to_owned(),
            value: "shared-weak".to_owned(),
            issuer: "survivor-sensor".to_owned(),
            realm: "campus-east".to_owned(),
            uniqueness_scope: AliasUniquenessScope::TenantWide,
            authority: AliasAuthority::WeakIdentifier,
            confidence_bps: 9_000,
            cryptographically_verified: false,
            valid_from_unix: 100,
            valid_until_unix: None,
        };
        let retired_weak = ExternalIdAlias {
            namespace: "tag".to_owned(),
            value: "shared-weak".to_owned(),
            issuer: "retired-sensor".to_owned(),
            realm: "campus-west".to_owned(),
            uniqueness_scope: AliasUniquenessScope::TenantWide,
            authority: AliasAuthority::WeakIdentifier,
            confidence_bps: 1_000,
            cryptographically_verified: false,
            valid_from_unix: 100,
            valid_until_unix: None,
        };
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: a6.clone(),
            display_name: "Weak Survivor".to_owned(),
            hostname: None,
            aliases: vec![survivor_weak],
            actor: actor.clone(),
            observed_at_unix: now + 47,
        })?;
        let a7 = asset_id(0xA7)?;
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: a7.clone(),
            display_name: "Weak Retired".to_owned(),
            hostname: None,
            aliases: vec![retired_weak],
            actor: actor.clone(),
            observed_at_unix: now + 48,
        })?;
        let weak_merged = store.adjudicate_merge(MergeAdjudicationRequest {
            tenant_id: t,
            survivor_asset_id: a6,
            retired_asset_ids: BTreeSet::from([a7]),
            carry_aliases: true,
            actor,
            occurred_at_unix: now + 49,
            reason: "Survivor weak alias must not be overwritten by retired weak alias".to_owned(),
        })?;
        let preserved_weak = weak_merged
            .aliases
            .iter()
            .find(|a| a.namespace == "tag" && a.value == "shared-weak")
            .ok_or("missing preserved weak alias")?;
        assert_eq!(preserved_weak.issuer, "survivor-sensor");
        assert_eq!(preserved_weak.confidence_bps, 9_000);
        assert_ne!(a4, a5);
        Ok(())
    }

    #[test]
    fn snapshot_digest_clock_skew_out_of_order_and_eviction_floor() -> TestResult {
        let mut store = InMemoryInventoryStore::new();
        let t = tenant_a()?;
        let a1 = asset_id(0xB1)?;
        let actor = principal("agent@hospital.example")?;
        let base = 1_797_070_000u64; // 2026-12-12T10:06:40Z

        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: a1.clone(),
            display_name: "Time Host".to_owned(),
            hostname: Some("time.hospital.example".to_owned()),
            aliases: vec![auth_alias("cert-time", base - 100, None)],
            actor,
            observed_at_unix: base - 100,
        })?;

        // Tampered payload digest is rejected by validate() and AuthenticatedSnapshot::authenticate()
        let mut tampered = sample_snapshot(
            t.clone(),
            a1.clone(),
            "snap-tamper",
            "2026-12-12T10:06:40Z",
            base,
            "linux",
            vec![sample_software("openssl")],
        )?;
        tampered.hardware_os.os_version = "99.99".to_owned();
        assert!(matches!(
            tampered.validate(),
            Err(InventoryError::InvalidField {
                field: "snapshot.snapshot_digest",
                ..
            })
        ));
        assert!(matches!(
            AuthenticatedSnapshot::authenticate(
                tampered,
                SnapshotAuthStatus::Verified {
                    auth_evidence_ref: "mtls-1".to_owned(),
                },
            ),
            Err(InventoryError::InvalidField {
                field: "snapshot.snapshot_digest",
                ..
            })
        ));

        // Future timestamp beyond MAX_SNAPSHOT_CLOCK_SKEW_SECS (300s) is rejected fail-closed
        let future_secs = base + MAX_SNAPSHOT_CLOCK_SKEW_SECS + 1;
        let future_snap = sample_snapshot(
            t.clone(),
            a1.clone(),
            "snap-future",
            "2026-12-12T10:11:41Z",
            future_secs,
            "linux",
            Vec::new(),
        )?;
        assert!(matches!(
            store.ingest_snapshot(auth_snapshot(future_snap)?, base),
            Err(InventoryError::InvalidField {
                field: "snapshot.collected_at_unix",
                ..
            })
        ));
        // Exact clock skew boundary (+300s) is accepted
        let boundary_secs = base + MAX_SNAPSHOT_CLOCK_SKEW_SECS;
        let boundary_snap = sample_snapshot(
            t.clone(),
            a1.clone(),
            "snap-skew-ok",
            "2026-12-12T10:11:40Z",
            boundary_secs,
            "linux",
            Vec::new(),
        )?;
        store.ingest_snapshot(auth_snapshot(boundary_snap)?, base)?;

        // Out-of-order older snapshot sorts chronologically without overwriting latest_snapshot
        let older_snap = sample_snapshot(
            t.clone(),
            a1.clone(),
            "snap-older",
            "2026-12-12T10:06:40Z",
            base,
            "linux",
            Vec::new(),
        )?;
        store.ingest_snapshot(auth_snapshot(older_snap)?, base)?;
        let latest = store.latest_snapshot(&t, &a1)?.ok_or("missing latest")?;
        assert_eq!(latest.snapshot_id, "snap-skew-ok");
        let hist = store.snapshot_history(&t, &a1)?;
        assert_eq!(hist.len(), 2);
        assert_eq!(hist[0].snapshot_id, "snap-older");
        assert_eq!(hist[1].snapshot_id, "snap-skew-ok");

        // Fill history to EXACTLY MAX_SNAPSHOT_HISTORY_PER_ASSET (we already have 2 entries),
        // then confirm a snapshot older than the retained window is rejected BEFORE any eviction!
        for i in 1..=(MAX_SNAPSHOT_HISTORY_PER_ASSET - 2) {
            let secs = boundary_secs + u64::try_from(i)?;
            let total_sec = 40 + i;
            let min_part = 11 + total_sec / 60;
            let sec_part = total_sec % 60;
            let rfc = format!("2026-12-12T10:{min_part:02}:{sec_part:02}Z");
            let snap = sample_snapshot(
                t.clone(),
                a1.clone(),
                &format!("snap-fill-{i:03}"),
                &rfc,
                secs,
                "linux",
                Vec::new(),
            )?;
            store.ingest_snapshot(auth_snapshot(snap)?, secs)?;
        }
        let pre_evict_old = sample_snapshot(
            t.clone(),
            a1.clone(),
            "snap-too-old-window",
            "2026-12-12T10:06:39Z",
            base - 1,
            "linux",
            Vec::new(),
        )?;
        assert!(matches!(
            store.ingest_snapshot(auth_snapshot(pre_evict_old)?, boundary_secs + 100),
            Err(InventoryError::AdjudicationConflict(_))
        ));

        // Now ingest 2 more snapshots to push past MAX_SNAPSHOT_HISTORY_PER_ASSET and establish eviction floor
        for i in (MAX_SNAPSHOT_HISTORY_PER_ASSET - 1)..=MAX_SNAPSHOT_HISTORY_PER_ASSET {
            let secs = boundary_secs + u64::try_from(i)?;
            let total_sec = 40 + i;
            let min_part = 11 + total_sec / 60;
            let sec_part = total_sec % 60;
            let rfc = format!("2026-12-12T10:{min_part:02}:{sec_part:02}Z");
            let snap = sample_snapshot(
                t.clone(),
                a1.clone(),
                &format!("snap-fill-{i:03}"),
                &rfc,
                secs,
                "linux",
                Vec::new(),
            )?;
            store.ingest_snapshot(auth_snapshot(snap)?, secs)?;
        }
        // Replaying an evicted timestamp/snapshot is rejected instead of accepted
        let evicted_replay = sample_snapshot(
            t.clone(),
            a1.clone(),
            "snap-older",
            "2026-12-12T10:06:40Z",
            base,
            "linux",
            Vec::new(),
        )?;
        let verified_replay = auth_snapshot(evicted_replay)?;
        assert_eq!(verified_replay.auth_evidence_ref(), "mtls-test-session");
        assert!(matches!(
            store.ingest_snapshot(verified_replay, boundary_secs + 100),
            Err(InventoryError::AdjudicationConflict(_))
        ));

        // Exercise canonical_digest integer bounds and nil-tenant/optional-field validation
        let mut big_ts = sample_snapshot(
            t.clone(),
            a1.clone(),
            "snap-big-ts",
            "2026-12-12T10:06:40Z",
            base,
            "linux",
            vec![sample_software("openssl")],
        )?;
        big_ts.collected_at_unix = u64::MAX;
        assert!(matches!(
            big_ts.canonical_digest(),
            Err(InventoryError::InvalidField {
                field: "snapshot.collected_at_unix",
                ..
            })
        ));
        big_ts.collected_at_unix = base;
        big_ts.hardware_os.memory_mib = u64::MAX;
        assert!(matches!(
            big_ts.canonical_digest(),
            Err(InventoryError::InvalidField {
                field: "hardware_os.memory_mib",
                ..
            })
        ));
        big_ts.hardware_os.memory_mib = 1024;
        big_ts.tenant_id = TenantId::nil();
        assert!(matches!(big_ts.validate(), Err(InventoryError::NilTenant)));
        big_ts.tenant_id = t.clone();
        big_ts.hardware_os.boot_chain.sbat_level = Some(String::new());
        assert!(matches!(
            big_ts.hardware_os.boot_chain.validate(),
            Err(InventoryError::InvalidField {
                field: "boot_chain.sbat_level",
                ..
            })
        ));
        big_ts.hardware_os.boot_chain.sbat_level = None;
        big_ts.hardware_os.boot_chain.tpm_version = Some("\u{0007}".to_owned());
        assert!(matches!(
            big_ts.hardware_os.boot_chain.validate(),
            Err(InventoryError::InvalidField {
                field: "boot_chain.tpm_version",
                ..
            })
        ));
        big_ts.hardware_os.boot_chain.tpm_version = None;
        big_ts.hardware_os.boot_chain.validate()?;
        big_ts.hardware_os.virtualization.hypervisor = Some(String::new());
        assert!(matches!(
            big_ts.hardware_os.virtualization.validate(),
            Err(InventoryError::InvalidField {
                field: "virtualization.hypervisor",
                ..
            })
        ));
        big_ts.hardware_os.virtualization.hypervisor = None;
        big_ts.hardware_os.virtualization.pool_id = Some("BAD POOL".to_owned());
        assert!(matches!(
            big_ts.hardware_os.virtualization.validate(),
            Err(InventoryError::InvalidField {
                field: "virtualization.pool_id",
                ..
            })
        ));
        big_ts.hardware_os.virtualization.pool_id = None;
        big_ts.hardware_os.virtualization.template_id = Some("BAD TMPL".to_owned());
        assert!(matches!(
            big_ts.hardware_os.virtualization.validate(),
            Err(InventoryError::InvalidField {
                field: "virtualization.template_id",
                ..
            })
        ));
        big_ts.hardware_os.virtualization.template_id = None;
        big_ts.hardware_os.virtualization.validate()?;
        let mut bad_sw = sample_software("openssl");
        bad_sw.catalog_id = Some(String::new());
        assert!(matches!(
            bad_sw.validate(),
            Err(InventoryError::InvalidField {
                field: "software.catalog_id",
                ..
            })
        ));
        bad_sw.catalog_id = None;
        bad_sw.validate()?;

        // Oversized header or software strings exceed MCJ-1 canonical bounds cleanly
        let huge = "a".repeat(1_048_577);
        let mut huge_header = big_ts.clone();
        huge_header.hardware_os.os_name = huge.clone();
        assert!(matches!(
            huge_header.canonical_digest(),
            Err(InventoryError::InvalidField {
                field: "snapshot.snapshot_digest",
                ..
            })
        ));
        let mut huge_item = big_ts;
        if let Some(first_sw) = huge_item.software.first_mut() {
            first_sw.publisher = huge;
        }
        assert!(matches!(
            huge_item.canonical_digest(),
            Err(InventoryError::InvalidField {
                field: "snapshot.snapshot_digest",
                ..
            })
        ));

        // OCSF projection reflects the snapshot's actual collection_path in observation.method
        let mut ssh_snap = sample_snapshot(
            t.clone(),
            a1.clone(),
            "snap-ssh-path",
            "2026-12-12T10:20:00Z",
            1_797_070_800,
            "linux",
            Vec::new(),
        )?;
        ssh_snap.collection_path = ManagementPath::Ssh;
        ssh_snap.snapshot_digest = ssh_snap.canonical_digest()?;
        let auth_ssh = auth_snapshot(ssh_snap)?;
        let asset = store.get_asset(&t, &a1)?.ok_or("missing asset")?;
        let sig = InventoryEvidenceSignature {
            signer: "signer@hospital.example".to_owned(),
            algorithm: "ml-dsa-65".to_owned(),
            digest: Sha256Digest::from_hex(
                "709e80c88487a2411e1ee4dfb9f22a861492d20c4765150c0c794abd70f8147c",
            )?,
            value_b64: "AAAA".to_owned(),
        };
        let record =
            build_inventory_evidence_record(&asset, &auth_ssh, AuthoritySource::Server, &sig)?;
        let record_str = record.to_canonical_string()?;
        assert!(record_str.contains(r#""method":"ssh""#));
        assert!(!record_str.contains("authenticated-snapshot"));
        Ok(())
    }

    #[test]
    fn quarantine_three_way_partial_merge_and_inactive_mutation_guards() -> TestResult {
        let mut store = InMemoryInventoryStore::new();
        let t = tenant_a()?;
        let a1 = asset_id(0xC1)?;
        let a2 = asset_id(0xC2)?;
        let a3 = asset_id(0xC3)?;
        let actor = principal("operator@hospital.example")?;
        let now = 1_797_071_000u64;

        for (id, cert) in [(&a1, "c-1"), (&a2, "c-2"), (&a3, "c-3")] {
            store.correlate_or_register_asset(AssetObservationRequest {
                tenant_id: t.clone(),
                proposed_asset_id: id.clone(),
                display_name: format!("Host {cert}"),
                hostname: None,
                aliases: vec![auth_alias(cert, now - 100, None)],
                actor: actor.clone(),
                observed_at_unix: now - 100,
            })?;
        }

        // Trigger a 3-way quarantine involving a1, a2, and a3
        let outcome = store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: asset_id(0xC9)?,
            display_name: "Three-Way Collision".to_owned(),
            hostname: None,
            aliases: vec![
                auth_alias("c-1", now, None),
                auth_alias("c-2", now, None),
                auth_alias("c-3", now, None),
            ],
            actor: actor.clone(),
            observed_at_unix: now,
        })?;
        assert!(matches!(
            outcome,
            CorrelationOutcome::QuarantinedAmbiguous { .. }
        ));

        // Upsert safety profile on quarantined asset fails closed
        assert!(matches!(
            store.upsert_safety_profile(sample_profile(
                t.clone(),
                a1.clone(),
                DeviceCriticality::Standard,
                actor.clone(),
            )),
            Err(InventoryError::AssetQuarantined(_))
        ));

        // Partial merge retiring ONLY a2 into a1 leaves a3 unresolved -> survivor a1 MUST stay Quarantined
        let partial = store.adjudicate_merge(MergeAdjudicationRequest {
            tenant_id: t.clone(),
            survivor_asset_id: a1.clone(),
            retired_asset_ids: BTreeSet::from([a2.clone()]),
            carry_aliases: true,
            actor: actor.clone(),
            occurred_at_unix: now + 10,
            reason: "Merge a2 into a1 while a3 still unresolved".to_owned(),
        })?;
        assert_eq!(partial.lifecycle_state, AssetLifecycleState::Quarantined);

        // Merging with a Retired survivor (a2) fails closed
        assert!(matches!(
            store.adjudicate_merge(MergeAdjudicationRequest {
                tenant_id: t.clone(),
                survivor_asset_id: a2.clone(),
                retired_asset_ids: BTreeSet::from([a1.clone()]),
                carry_aliases: false,
                actor: actor.clone(),
                occurred_at_unix: now + 14,
                reason: "Retry retired survivor".to_owned(),
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));

        // Merging a Retired asset (a2) again fails closed
        assert!(matches!(
            store.adjudicate_merge(MergeAdjudicationRequest {
                tenant_id: t.clone(),
                survivor_asset_id: a1.clone(),
                retired_asset_ids: BTreeSet::from([a2.clone()]),
                carry_aliases: false,
                actor: actor.clone(),
                occurred_at_unix: now + 15,
                reason: "Retry retired asset".to_owned(),
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));

        // Splitting a Retired asset (a2) fails closed
        assert!(matches!(
            store.adjudicate_split(SplitAdjudicationRequest {
                tenant_id: t.clone(),
                source_asset_id: a2.clone(),
                new_asset_id: asset_id(0xCA)?,
                new_display_name: "From Retired".to_owned(),
                new_hostname: None,
                moved_alias_keys: BTreeSet::from([AliasCollisionKey::TenantWide {
                    namespace: "device-cert".to_owned(),
                    value: "c-2".to_owned(),
                }]),
                actor: actor.clone(),
                occurred_at_unix: now + 16,
                reason: "Invalid split of retired".to_owned(),
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));

        // Upsert safety profile on Retired asset (a2) fails closed
        assert!(matches!(
            store.upsert_safety_profile(sample_profile(
                t.clone(),
                a2.clone(),
                DeviceCriticality::Standard,
                actor.clone(),
            )),
            Err(InventoryError::AssetInactive(_))
        ));

        // Reconciling a Retired predecessor (a2) fails closed
        assert!(matches!(
            store.reconcile_lifecycle_event(LifecycleReconciliationRequest {
                tenant_id: t.clone(),
                predecessor_asset_id: a2,
                successor_asset_id: asset_id(0xCB)?,
                kind: LifecycleReconciliationKind::Reimage,
                successor_display_name: "From Retired".to_owned(),
                successor_hostname: None,
                successor_aliases: vec![auth_alias("c-new", now + 17, None)],
                actor: actor.clone(),
                occurred_at_unix: now + 17,
                reason: "Invalid reconcile of retired".to_owned(),
            }),
            Err(InventoryError::AssetInactive(_))
        ));

        // Now merge the remaining peer a3 into a1 -> all peers resolved -> a1 returns to Active
        let resolved = store.adjudicate_merge(MergeAdjudicationRequest {
            tenant_id: t.clone(),
            survivor_asset_id: a1.clone(),
            retired_asset_ids: BTreeSet::from([a3]),
            carry_aliases: true,
            actor: actor.clone(),
            occurred_at_unix: now + 20,
            reason: "Merge final peer a3 into a1".to_owned(),
        })?;
        assert_eq!(resolved.lifecycle_state, AssetLifecycleState::Active);

        // 4-way quarantine + external colliding alias / expired-alias merge invariants
        let q1 = asset_id(0xD1)?;
        let q2 = asset_id(0xD2)?;
        let q3 = asset_id(0xD3)?;
        let q4 = asset_id(0xD4)?;
        let q_ext = asset_id(0xD5)?;
        let q_now = now + 500;
        for (id, cert) in [(&q1, "q-c1"), (&q2, "q-c2"), (&q3, "q-c3"), (&q4, "q-c4")] {
            store.correlate_or_register_asset(AssetObservationRequest {
                tenant_id: t.clone(),
                proposed_asset_id: id.clone(),
                display_name: format!("Q-{cert}"),
                hostname: None,
                aliases: vec![auth_alias(cert, q_now - 100, None)],
                actor: actor.clone(),
                observed_at_unix: q_now - 50,
            })?;
        }
        // Quarantine q1, q2, q3, q4 together
        let q_out = store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: asset_id(0xD9)?,
            display_name: "Q-Four".to_owned(),
            hostname: None,
            aliases: vec![
                auth_alias("q-c1", q_now, None),
                auth_alias("q-c2", q_now, None),
                auth_alias("q-c3", q_now, None),
                auth_alias("q-c4", q_now, None),
            ],
            actor: actor.clone(),
            observed_at_unix: q_now,
        })?;
        assert!(matches!(
            q_out,
            CorrelationOutcome::QuarantinedAmbiguous { .. }
        ));
        // Merge q2 into q1 -> q3 and q4 remain -> q1 stays Quarantined AND keeps peers {q3, q4}
        let first_merge = store.adjudicate_merge(MergeAdjudicationRequest {
            tenant_id: t.clone(),
            survivor_asset_id: q1.clone(),
            retired_asset_ids: BTreeSet::from([q2]),
            carry_aliases: false,
            actor: actor.clone(),
            occurred_at_unix: q_now + 1,
            reason: "Merge first of four".to_owned(),
        })?;
        assert_eq!(
            first_merge.lifecycle_state,
            AssetLifecycleState::Quarantined
        );
        // Merge q3 into q1 -> q4 STILL remains -> q1 MUST still stay Quarantined (proves peers were not cleared!)
        let second_merge = store.adjudicate_merge(MergeAdjudicationRequest {
            tenant_id: t.clone(),
            survivor_asset_id: q1.clone(),
            retired_asset_ids: BTreeSet::from([q3]),
            carry_aliases: false,
            actor: actor.clone(),
            occurred_at_unix: q_now + 2,
            reason: "Merge second of four".to_owned(),
        })?;
        assert_eq!(
            second_merge.lifecycle_state,
            AssetLifecycleState::Quarantined
        );

        // Add external active asset q_ext carrying an expired alias AND a weak alias
        let mut q_ext_weak = weak_alias("tag", "ext-tag");
        q_ext_weak.cryptographically_verified = false;
        let q_ext_expired = auth_alias("q-c1", q_now - 100, Some(q_now));
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: q_ext,
            display_name: "External Active".to_owned(),
            hostname: None,
            aliases: vec![
                auth_alias("q-ext-only", q_now - 100, None),
                q_ext_expired,
                q_ext_weak,
            ],
            actor: actor.clone(),
            observed_at_unix: q_now + 3,
        })?;
        // Merging final peer q4 into q1 at q_now + 10: q_ext only shares EXPIRED q-c1 and weak/non-overlapping aliases -> q1 clears to Active!
        let third_merge = store.adjudicate_merge(MergeAdjudicationRequest {
            tenant_id: t.clone(),
            survivor_asset_id: q1,
            retired_asset_ids: BTreeSet::from([q4]),
            carry_aliases: true,
            actor: actor.clone(),
            occurred_at_unix: q_now + 10,
            reason: "Resolve final peer when external alias is expired".to_owned(),
        })?;
        assert_eq!(third_merge.lifecycle_state, AssetLifecycleState::Active);

        // Non-peer active authoritative collision: r1 and r2 quarantined, r3 (non-peer) holds active r-shared carried from r2
        let r1 = asset_id(0xE1)?;
        let r2 = asset_id(0xE2)?;
        let r3 = asset_id(0xE3)?;
        let r_now = q_now + 100;
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: r1.clone(),
            display_name: "R1".to_owned(),
            hostname: None,
            aliases: vec![
                auth_alias("r-c1", r_now - 50, None),
                auth_alias("r-exp", r_now - 50, Some(r_now)),
            ],
            actor: actor.clone(),
            observed_at_unix: r_now - 20,
        })?;
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: r2.clone(),
            display_name: "R2".to_owned(),
            hostname: None,
            aliases: vec![
                auth_alias("r-c2", r_now - 50, None),
                auth_alias("r-shared", r_now + 2, Some(r_now + 20)),
            ],
            actor: actor.clone(),
            observed_at_unix: r_now - 20,
        })?;
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: asset_id(0xE9)?,
            display_name: "R-Collide".to_owned(),
            hostname: None,
            aliases: vec![
                auth_alias("r-c1", r_now, None),
                auth_alias("r-c2", r_now, None),
            ],
            actor: actor.clone(),
            observed_at_unix: r_now,
        })?;
        // Register r3 (NOT a quarantine peer of r1) at r_now + 1 (after r1's r-exp expired and before r2's r-shared activates)
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: r3,
            display_name: "R3-NonPeer".to_owned(),
            hostname: None,
            aliases: vec![
                auth_alias("r-c3", r_now - 50, None),
                auth_alias("r-exp", r_now - 50, None),
                auth_alias("r-shared", r_now - 50, None),
            ],
            actor: actor.clone(),
            observed_at_unix: r_now + 1,
        })?;
        let r_merged = store.adjudicate_merge(MergeAdjudicationRequest {
            tenant_id: t.clone(),
            survivor_asset_id: r1,
            retired_asset_ids: BTreeSet::from([r2]),
            carry_aliases: true,
            actor: actor.clone(),
            occurred_at_unix: r_now + 5,
            reason: "Carry alias colliding with non-peer r3".to_owned(),
        })?;
        assert_eq!(r_merged.lifecycle_state, AssetLifecycleState::Quarantined);

        // Fresh pair s1/s2 where s1 carries an EXPIRED alias r-exp also active on r3 -> s1 clears to Active
        let s1 = asset_id(0xF1)?;
        let s2 = asset_id(0xF2)?;
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: s1.clone(),
            display_name: "S1".to_owned(),
            hostname: None,
            aliases: vec![
                auth_alias("s-c1", r_now - 50, None),
                auth_alias("r-exp", r_now - 50, Some(r_now)),
            ],
            actor: actor.clone(),
            observed_at_unix: r_now + 5,
        })?;
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: s2.clone(),
            display_name: "S2".to_owned(),
            hostname: None,
            aliases: vec![auth_alias("s-c2", r_now - 50, None)],
            actor: actor.clone(),
            observed_at_unix: r_now + 5,
        })?;
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: asset_id(0xF9)?,
            display_name: "S-Collide".to_owned(),
            hostname: None,
            aliases: vec![
                auth_alias("s-c1", r_now + 6, None),
                auth_alias("s-c2", r_now + 6, None),
            ],
            actor: actor.clone(),
            observed_at_unix: r_now + 6,
        })?;
        let s_merged = store.adjudicate_merge(MergeAdjudicationRequest {
            tenant_id: t.clone(),
            survivor_asset_id: s1,
            retired_asset_ids: BTreeSet::from([s2]),
            carry_aliases: true,
            actor: actor.clone(),
            occurred_at_unix: r_now + 10,
            reason: "Survivor expired alias does not block unquarantine".to_owned(),
        })?;
        assert_eq!(s_merged.lifecycle_state, AssetLifecycleState::Active);

        // Clearing quarantine emits AssetQuarantineCleared outbox event
        let a4 = asset_id(0xC4)?;
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: a4.clone(),
            display_name: "Host 4".to_owned(),
            hostname: None,
            aliases: vec![auth_alias("c-4", now + 25, None)],
            actor: actor.clone(),
            observed_at_unix: now + 25,
        })?;
        let _ = store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: asset_id(0xCC)?,
            display_name: "Clash 1-4".to_owned(),
            hostname: None,
            aliases: vec![
                auth_alias("c-1", now + 26, None),
                auth_alias("c-4", now + 26, None),
            ],
            actor: actor.clone(),
            observed_at_unix: now + 26,
        })?;
        let _ = store.drain_outbox(&t)?;
        store.clear_quarantine(
            &t,
            &a4,
            actor,
            now + 30,
            "Verified distinct hardware".to_owned(),
        )?;
        let cleared_events = store.drain_outbox(&t)?;
        assert_eq!(cleared_events.len(), 1);
        assert_eq!(
            cleared_events[0].kind,
            InventoryDomainEventKind::AssetQuarantineCleared
        );
        Ok(())
    }

    #[test]
    fn safety_override_authorization_separation_of_duty_and_ttl_bounds() -> TestResult {
        let t = tenant_a()?;
        let a1 = asset_id(0xD1)?;
        let owner = principal("owner@hospital.example")?;
        let delegate = principal("delegate-approver@hospital.example")?;
        let requester = principal("engineer@hospital.example")?;
        let unauthorized = principal("random@hospital.example")?;
        let monitor = principal("monitor@hospital.example")?;
        let now = 1_797_072_000u64;

        let mut profile = sample_profile(
            t.clone(),
            a1.clone(),
            DeviceCriticality::ClinicalLifeCritical,
            owner.clone(),
        );
        profile
            .authorized_override_approvers
            .insert(delegate.clone());
        profile.validate()?;

        // Too many authorized_override_approvers fails validation
        let mut over_approvers = profile.clone();
        for i in 0..=MAX_AUTHORIZED_OVERRIDE_APPROVERS {
            over_approvers
                .authorized_override_approvers
                .insert(principal(&format!("approver-{i:02}@hospital.example"))?);
        }
        assert!(matches!(
            over_approvers.validate(),
            Err(InventoryError::LimitExceeded {
                limit: "safety_profile.authorized_override_approvers",
                ..
            })
        ));

        let assertions = full_safe_assertions(&t, &a1, &owner, &monitor, now);

        // Self-approval (owner == requester) is rejected fail-closed
        let self_approved = SafetyOverride {
            tenant_id: t.clone(),
            asset_id: a1.clone(),
            action_id: "patch.apply".to_owned(),
            management_path: ManagementPath::VendorApi,
            requester: owner.clone(),
            approver: owner.clone(),
            issued_at_unix: now - 10,
            expires_at_unix: now + 600,
            reason: "Self-approval attempt".to_owned(),
            cryptographically_verified: true,
        };
        assert_eq!(
            evaluate_profile_safety(
                &profile,
                &SafetyEvaluationRequest {
                    tenant_id: &t,
                    asset_id: &a1,
                    requester: &owner,
                    action_id: "patch.apply",
                    intrusion: ActionIntrusion::Intrusive,
                    target_selection: TargetSelection::NamedAsset,
                    management_path: ManagementPath::VendorApi,
                    now_unix: now,
                    assertions: &assertions,
                    override_grant: Some(&self_approved),
                    redundancy_reservation_leaves_healthy_member: true,
                    execution_gates_satisfied: true,
                },
            )?,
            SafetyDecision::Blocked {
                reason: SafetyGateBlockReason::OverrideScopeMismatch,
            }
        );

        // Unauthorized approver is rejected fail-closed
        let unauth_override = SafetyOverride {
            requester: requester.clone(),
            approver: unauthorized,
            ..self_approved.clone()
        };
        assert!(!unauth_override.is_valid_for(
            &profile,
            &requester,
            "patch.apply",
            ManagementPath::VendorApi,
            now
        ));

        // Override TTL > MAX_OVERRIDE_TTL_SECS (24h) is rejected; exact 24h is allowed
        let too_long_override = SafetyOverride {
            requester: requester.clone(),
            approver: delegate.clone(),
            issued_at_unix: now,
            expires_at_unix: now + MAX_OVERRIDE_TTL_SECS + 1,
            ..self_approved.clone()
        };
        assert!(!too_long_override.is_valid_for(
            &profile,
            &requester,
            "patch.apply",
            ManagementPath::VendorApi,
            now
        ));
        let exact_ttl_delegate_override = SafetyOverride {
            requester: requester.clone(),
            approver: delegate,
            issued_at_unix: now,
            expires_at_unix: now + MAX_OVERRIDE_TTL_SECS,
            ..self_approved
        };
        assert_eq!(
            evaluate_profile_safety(
                &profile,
                &SafetyEvaluationRequest {
                    tenant_id: &t,
                    asset_id: &a1,
                    requester: &requester,
                    action_id: "patch.apply",
                    intrusion: ActionIntrusion::Intrusive,
                    target_selection: TargetSelection::NamedAsset,
                    management_path: ManagementPath::VendorApi,
                    now_unix: now,
                    assertions: &assertions,
                    override_grant: Some(&exact_ttl_delegate_override),
                    redundancy_reservation_leaves_healthy_member: true,
                    execution_gates_satisfied: true,
                },
            )?,
            SafetyDecision::Allow
        );
        Ok(())
    }

    #[test]
    fn graph_strict_schema_predicate_nodes_top_k_and_wall_clock_governors() -> TestResult {
        let t = tenant_a()?;
        let t_b = tenant_b()?;
        let actor = principal("operator@hospital.example")?;
        let now = 1_797_073_000u64;

        // 1. OpenGraph rejects dangling edges, unknown keys, and duplicate kinds/evidence_refs
        let dangling_doc = OpenGraphDocument {
            tenant_id: t.clone(),
            nodes: vec![OpenGraphNode {
                id: "n-1".to_owned(),
                kinds: BTreeSet::from(["asset".to_owned()]),
                properties: BTreeMap::new(),
            }],
            edges: vec![Relationship {
                tenant_id: t.clone(),
                edge_id: "e-dangling".to_owned(),
                kind: RelationshipKind::Runs,
                source_id: "n-1".to_owned(),
                target_id: "n-missing".to_owned(),
                evidence_refs: BTreeSet::from(["ev-1".to_owned()]),
                observed_at_unix: now,
            }],
        };
        assert!(matches!(
            export_opengraph_json(&dangling_doc),
            Err(InventoryError::GraphFormat(_))
        ));

        let ts = t.as_str();
        for strict_bad_json in [
            // Unknown top-level key
            format!(
                r#"{{"schema_version":"opengraph/1.0","tenant_id":"{ts}","extra":1,"graph":{{"nodes":[],"edges":[]}}}}"#
            ),
            // Unknown graph key
            format!(
                r#"{{"schema_version":"opengraph/1.0","tenant_id":"{ts}","graph":{{"nodes":[],"edges":[],"extra":true}}}}"#
            ),
            // Unknown node key
            format!(
                r#"{{"schema_version":"opengraph/1.0","tenant_id":"{ts}","graph":{{"nodes":[{{"id":"n1","kinds":["asset"],"properties":{{}},"extra":1}}],"edges":[]}}}}"#
            ),
            // Duplicate node kinds
            format!(
                r#"{{"schema_version":"opengraph/1.0","tenant_id":"{ts}","graph":{{"nodes":[{{"id":"n1","kinds":["asset","asset"],"properties":{{}}}}],"edges":[]}}}}"#
            ),
            // Unknown edge key
            format!(
                r#"{{"schema_version":"opengraph/1.0","tenant_id":"{ts}","graph":{{"nodes":[{{"id":"n1","kinds":["asset"],"properties":{{}}}},{{"id":"n2","kinds":["asset"],"properties":{{}}}}],"edges":[{{"id":"e1","kind":"runs","source":"n1","target":"n2","evidence_refs":["ev1"],"observed_at_unix":1,"extra":0}}]}}}}"#
            ),
            // Duplicate evidence_refs
            format!(
                r#"{{"schema_version":"opengraph/1.0","tenant_id":"{ts}","graph":{{"nodes":[{{"id":"n1","kinds":["asset"],"properties":{{}}}},{{"id":"n2","kinds":["asset"],"properties":{{}}}}],"edges":[{{"id":"e1","kind":"runs","source":"n1","target":"n2","evidence_refs":["ev1","ev1"],"observed_at_unix":1}}]}}}}"#
            ),
            // Dangling edge on import
            format!(
                r#"{{"schema_version":"opengraph/1.0","tenant_id":"{ts}","graph":{{"nodes":[{{"id":"n1","kinds":["asset"],"properties":{{}}}}],"edges":[{{"id":"e1","kind":"runs","source":"n1","target":"n2","evidence_refs":["ev1"],"observed_at_unix":1}}]}}}}"#
            ),
        ] {
            assert!(
                import_opengraph_json(&t, &strict_bad_json).is_err(),
                "expected strict schema rejection for {strict_bad_json}"
            );
        }

        // 2. Iterative predicate node budget (width explosion) and deep nesting without stack overflow
        let wide_pred = QueryPredicate::And(vec![
            QueryPredicate::LifecycleEquals(
                AssetLifecycleState::Active
            );
            10
        ]);
        assert_eq!(wide_pred.node_count(), 11);
        assert_eq!(wide_pred.depth(), 2);
        let mut tight_limits = default_limits();
        tight_limits.max_predicate_nodes = 10;
        assert!(matches!(
            wide_pred.validate_bounds(&tight_limits),
            Err(InventoryError::QueryGovernorExceeded {
                metric: "predicate_nodes",
                ..
            })
        ));
        tight_limits.max_predicate_nodes = 11;
        wide_pred.validate_bounds(&tight_limits)?;

        // Zero and over-ceiling max_predicate_nodes fail validation
        let zero_nodes = QueryGovernorLimits {
            max_predicate_nodes: 0,
            ..default_limits()
        };
        assert!(zero_nodes.validate().is_err());
        let over_nodes = QueryGovernorLimits {
            max_predicate_nodes: MAX_QUERY_PREDICATE_NODES_CEILING + 1,
            ..default_limits()
        };
        assert!(over_nodes.validate().is_err());

        // Deeply nested predicate (depth 128) is evaluated iteratively without overflowing stack
        let mut deep_pred = QueryPredicate::LifecycleEquals(AssetLifecycleState::Active);
        for _ in 0..128 {
            deep_pred = QueryPredicate::Not(Box::new(deep_pred));
        }
        assert_eq!(deep_pred.depth(), 129);
        assert_eq!(deep_pred.node_count(), 129);
        assert!(matches!(
            deep_pred.validate_bounds(&default_limits()),
            Err(InventoryError::QueryGovernorExceeded {
                metric: "predicate_depth",
                ..
            })
        ));

        // 3. AssetQueryView::new enforces tenant and asset_id consistency on profile & snapshot
        let mut store = InMemoryInventoryStore::new();
        let a1 = asset_id(0xE1)?;
        let a2 = asset_id(0xE2)?;
        let a3 = asset_id(0xE3)?;
        for (id, name) in [(&a1, "n1"), (&a2, "n2"), (&a3, "n3")] {
            store.correlate_or_register_asset(AssetObservationRequest {
                tenant_id: t.clone(),
                proposed_asset_id: id.clone(),
                display_name: name.to_owned(),
                hostname: None,
                aliases: vec![auth_alias(&format!("cert-{name}"), now, None)],
                actor: actor.clone(),
                observed_at_unix: now,
            })?;
        }
        let rec1 = store.get_asset(&t, &a1)?.ok_or("missing a1")?;
        let rec2 = store.get_asset(&t, &a2)?.ok_or("missing a2")?;
        let rec3 = store.get_asset(&t, &a3)?.ok_or("missing a3")?;
        let prof_wrong_tenant = sample_profile(
            t_b.clone(),
            a1.clone(),
            DeviceCriticality::Standard,
            actor.clone(),
        );
        let prof_wrong_asset = sample_profile(
            t.clone(),
            a2.clone(),
            DeviceCriticality::Standard,
            actor.clone(),
        );
        let snap_wrong_tenant = sample_snapshot(
            t_b,
            a1.clone(),
            "snap-wt",
            "2026-12-12T10:15:00Z",
            1_797_070_500,
            "linux",
            Vec::new(),
        )?;
        let snap_wrong_asset = sample_snapshot(
            t.clone(),
            a2.clone(),
            "snap-wa",
            "2026-12-12T10:15:00Z",
            1_797_070_500,
            "linux",
            Vec::new(),
        )?;
        let empty_rels = BTreeSet::new();
        assert!(matches!(
            AssetQueryView::new(&rec1, Some(&prof_wrong_tenant), None, &empty_rels),
            Err(InventoryError::TenantMismatch)
        ));
        assert!(matches!(
            AssetQueryView::new(&rec1, Some(&prof_wrong_asset), None, &empty_rels),
            Err(InventoryError::InvalidField {
                field: "query_view.safety_profile",
                ..
            })
        ));
        assert!(matches!(
            AssetQueryView::new(&rec1, None, Some(&snap_wrong_tenant), &empty_rels),
            Err(InventoryError::TenantMismatch)
        ));
        assert!(matches!(
            AssetQueryView::new(&rec1, None, Some(&snap_wrong_asset), &empty_rels),
            Err(InventoryError::InvalidField {
                field: "query_view.latest_snapshot",
                ..
            })
        ));

        // 4. Duplicate AssetId rejection & permutation-invariant top-K across saved query and dynamic group
        let prof1 = sample_profile(
            t.clone(),
            a1.clone(),
            DeviceCriticality::Standard,
            actor.clone(),
        );
        let prof2 = sample_profile(
            t.clone(),
            a2.clone(),
            DeviceCriticality::Standard,
            actor.clone(),
        );
        let prof3 = sample_profile(t.clone(), a3.clone(), DeviceCriticality::Standard, actor);
        // Exercise AssetQueryView accessors, GroupPurpose::as_str, and exact wall-clock budget boundary
        let snap1_valid = sample_snapshot(
            t.clone(),
            a1.clone(),
            "snap-v1",
            "2026-12-12T10:15:00Z",
            1_797_070_500,
            "linux",
            Vec::new(),
        )?;
        let v1_full = AssetQueryView::new(&rec1, Some(&prof1), Some(&snap1_valid), &empty_rels)?;
        assert_eq!(v1_full.asset().asset_id, a1);
        assert!(v1_full.safety_profile().is_some());
        assert!(v1_full.latest_snapshot().is_some());
        assert!(v1_full.relationship_kinds().is_empty());
        assert_eq!(GroupPurpose::Campaign.as_str(), "campaign");
        assert_eq!(
            GroupPurpose::PassiveObservation.as_str(),
            "passive-observation"
        );
        // Exact max_authorized_override_approvers boundary succeeds; +1 fails
        let mut exact_approvers_prof = prof1.clone();
        for idx in 0..crate::MAX_AUTHORIZED_OVERRIDE_APPROVERS {
            exact_approvers_prof
                .authorized_override_approvers
                .insert(principal(&format!("approver{idx}@hospital.example"))?);
        }
        exact_approvers_prof.validate()?;
        exact_approvers_prof
            .authorized_override_approvers
            .insert(principal("approver-over@hospital.example")?);
        assert!(matches!(
            exact_approvers_prof.validate(),
            Err(InventoryError::LimitExceeded {
                limit: "safety_profile.authorized_override_approvers",
                ..
            })
        ));
        // Exact wall-clock boundary (elapsed == max_wall_clock_ms) succeeds
        let exact_clock_query = SavedQuery {
            tenant_id: t.clone(),
            query_id: "q-clock-exact".to_owned(),
            name: "Exact Clock".to_owned(),
            predicate: QueryPredicate::CriticalityEquals(DeviceCriticality::Standard),
            limits: QueryGovernorLimits {
                max_results: 10,
                max_nodes_scanned: 10,
                max_predicate_depth: 2,
                max_predicate_nodes: 4,
                max_wall_clock_ms: 50,
            },
        };
        let exact_clock_res =
            evaluate_saved_query_with_clock(&exact_clock_query, &[v1_full], now, 3_600, || {
                Duration::from_millis(50)
            })?;
        assert_eq!(exact_clock_res.asset_ids, vec![a1.clone()]);

        let v1 = AssetQueryView::new(&rec1, Some(&prof1), None, &empty_rels)?;
        let v2 = AssetQueryView::new(&rec2, Some(&prof2), None, &empty_rels)?;
        let v3 = AssetQueryView::new(&rec3, Some(&prof3), None, &empty_rels)?;

        let q_top2 = SavedQuery {
            tenant_id: t.clone(),
            query_id: "q-top2".to_owned(),
            name: "Top 2".to_owned(),
            predicate: QueryPredicate::LifecycleEquals(AssetLifecycleState::Active),
            limits: QueryGovernorLimits {
                max_results: 2,
                ..default_limits()
            },
        };
        assert!(matches!(
            evaluate_saved_query(&q_top2, &[v1, v1], now, 300),
            Err(InventoryError::DuplicateEntity { kind: "asset", .. })
        ));
        let res_fwd = evaluate_saved_query(&q_top2, &[v1, v2, v3], now, 300)?;
        let res_rev = evaluate_saved_query(&q_top2, &[v3, v2, v1], now, 300)?;
        assert_eq!(res_fwd.asset_ids, vec![a1.clone(), a2.clone()]);
        assert_eq!(res_fwd.asset_ids, res_rev.asset_ids);
        assert!(res_fwd.truncated && res_rev.truncated);

        // DynamicGroup default purpose is Campaign (safe-by-default) and permutation-invariant top-K
        assert_eq!(GroupPurpose::default(), GroupPurpose::Campaign);
        let grp_top2 = DynamicGroup {
            tenant_id: t,
            group_id: "grp-top2".to_owned(),
            name: "Top 2 Group".to_owned(),
            predicate: QueryPredicate::LifecycleEquals(AssetLifecycleState::Active),
            limits: QueryGovernorLimits {
                max_results: 2,
                ..default_limits()
            },
            purpose: GroupPurpose::default(),
        };
        assert!(matches!(
            evaluate_dynamic_group(&grp_top2, &[v2, v2], &BTreeSet::new(), now, 300),
            Err(InventoryError::DuplicateEntity { kind: "asset", .. })
        ));
        let g_fwd = evaluate_dynamic_group(&grp_top2, &[v1, v2, v3], &BTreeSet::new(), now, 300)?;
        let g_rev = evaluate_dynamic_group(&grp_top2, &[v3, v2, v1], &BTreeSet::new(), now, 300)?;
        assert_eq!(g_fwd.members, BTreeSet::from([a1, a2]));
        assert_eq!(g_fwd.members, g_rev.members);
        assert!(g_fwd.truncated && g_rev.truncated);

        // 5. Deterministic wall-clock governor enforcement via evaluate_*_with_clock
        let expired_elapsed = || Duration::from_millis(q_top2.limits.max_wall_clock_ms + 1);
        assert!(matches!(
            evaluate_saved_query_with_clock(&q_top2, &[v1, v2], now, 300, expired_elapsed),
            Err(InventoryError::QueryGovernorExceeded {
                metric: "wall_clock_ms",
                ..
            })
        ));
        assert!(matches!(
            evaluate_dynamic_group_with_clock(
                &grp_top2,
                &[v1, v2],
                &BTreeSet::new(),
                now,
                300,
                expired_elapsed
            ),
            Err(InventoryError::QueryGovernorExceeded {
                metric: "wall_clock_ms",
                ..
            })
        ));
        Ok(())
    }
}
