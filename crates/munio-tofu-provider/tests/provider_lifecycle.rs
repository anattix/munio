//! End-to-end lifecycle integration tests for `munio-tofu-provider`.

use std::collections::BTreeMap;

use munio_contracts::ids::TenantId;
use munio_crypto::registry::CryptoProfile;
use munio_tofu_provider::client::{
    DeletePlan, InMemoryPublicApiClient, MunioPublicApiClient, PublicApiError, ResourceRecord,
};
use munio_tofu_provider::error::{DiagnosticCode, DiagnosticSeverity};
use munio_tofu_provider::protocol::{
    ApplyResourceChangeRequest, ConfigureProviderRequest, DynamicValue, HealthStatus,
    ImportResourceStateRequest, PlanResourceChangeRequest, ReadDataSourceRequest,
    ReadResourceRequest, StopProviderRequest, UpgradeResourceStateRequest,
    ValidateDataResourceConfigRequest, ValidateProviderConfigRequest,
    ValidateResourceConfigRequest,
};
use munio_tofu_provider::provider::MunioTofuProvider;
use munio_tofu_provider::schema::{CURRENT_RESOURCE_SCHEMA_VERSION, DataSourceKind, ResourceKind};

const TENANT_A: &str = "11111111-1111-4111-8111-111111111111";
const TENANT_B: &str = "22222222-2222-4222-8222-222222222222";
const PIN_HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn map(entries: &[(&str, DynamicValue)]) -> DynamicValue {
    let mut out = BTreeMap::new();
    for (k, v) in entries {
        out.insert((*k).to_owned(), v.clone());
    }
    DynamicValue::Map(out)
}

fn valid_provider_config(tenant: &str, crypto_floor: &str) -> DynamicValue {
    map(&[
        (
            "endpoint",
            DynamicValue::String("https://api.munio.example".to_owned()),
        ),
        (
            "credential_source_ref",
            DynamicValue::String("openbao://kv/munio/tofu-provider".to_owned()),
        ),
        ("tenant_selector", DynamicValue::String(tenant.to_owned())),
        ("timeout_seconds", DynamicValue::Int(45)),
        (
            "server_identity_pin",
            DynamicValue::String(PIN_HEX.to_owned()),
        ),
        (
            "crypto_floor",
            DynamicValue::String(crypto_floor.to_owned()),
        ),
    ])
}

fn configure_ok(provider: &mut MunioTofuProvider<InMemoryPublicApiClient>, tenant: &str) {
    let validate = provider.validate_provider_config(&ValidateProviderConfigRequest {
        config: valid_provider_config(tenant, "hybrid-defense-in-depth"),
    });
    assert!(
        validate.diagnostics.is_empty(),
        "{:?}",
        validate.diagnostics
    );

    let cfg = provider.configure_provider(&ConfigureProviderRequest {
        client_version: "1.9.0".to_owned(),
        config: valid_provider_config(tenant, "hybrid-defense-in-depth"),
    });
    assert!(cfg.diagnostics.is_empty(), "{:?}", cfg.diagnostics);
}

fn sample_attrs_for(kind: ResourceKind) -> DynamicValue {
    match kind {
        ResourceKind::PolicyRevision => map(&[
            ("name", DynamicValue::String("baseline-cis".to_owned())),
            (
                "policy_document_json",
                DynamicValue::String(r#"{"rules":[]}"#.to_owned()),
            ),
            (
                "scope_id",
                DynamicValue::String("ou/hospitals/ward-a".to_owned()),
            ),
            (
                "approval_ref",
                DynamicValue::String("appr-2026-001".to_owned()),
            ),
            (
                "clinical_safety_clearance_ref",
                DynamicValue::String("clin-clear-001".to_owned()),
            ),
        ]),
        ResourceKind::Assignment => map(&[
            (
                "scope_id",
                DynamicValue::String("ou/hospitals/ward-a".to_owned()),
            ),
            (
                "policy_revision_id",
                DynamicValue::String("pol-rev-1".to_owned()),
            ),
            (
                "approval_ref",
                DynamicValue::String("appr-2026-001".to_owned()),
            ),
            (
                "clinical_safety_clearance_ref",
                DynamicValue::String("clin-clear-001".to_owned()),
            ),
        ]),
        ResourceKind::Campaign => map(&[
            ("name", DynamicValue::String("patch-wave-q4".to_owned())),
            (
                "ring_template_id",
                DynamicValue::String("ring-tpl-1".to_owned()),
            ),
            (
                "policy_revision_id",
                DynamicValue::String("pol-rev-1".to_owned()),
            ),
            (
                "approval_ref",
                DynamicValue::String("appr-2026-001".to_owned()),
            ),
            (
                "clinical_safety_clearance_ref",
                DynamicValue::String("clin-clear-001".to_owned()),
            ),
        ]),
        ResourceKind::RingTemplate => map(&[
            (
                "name",
                DynamicValue::String("clinical-graduated".to_owned()),
            ),
            (
                "rings_json",
                DynamicValue::String(r#"["canary","pilot"]"#.to_owned()),
            ),
            ("soak_seconds", DynamicValue::Int(7200)),
        ]),
        ResourceKind::MaintenanceWindow => map(&[
            ("name", DynamicValue::String("sunday-0200-utc".to_owned())),
            (
                "start_rfc3339",
                DynamicValue::String("2026-12-27T02:00:00Z".to_owned()),
            ),
            ("duration_seconds", DynamicValue::Int(10800)),
            ("timezone", DynamicValue::String("UTC".to_owned())),
        ]),
        ResourceKind::Entitlement => map(&[
            (
                "principal_id",
                DynamicValue::String("group/clinical-ops".to_owned()),
            ),
            (
                "scope_id",
                DynamicValue::String("ou/hospitals/ward-a".to_owned()),
            ),
            (
                "package_id",
                DynamicValue::String("app/dicom-viewer".to_owned()),
            ),
            (
                "approval_ref",
                DynamicValue::String("appr-2026-001".to_owned()),
            ),
        ]),
        ResourceKind::ConnectorBinding => map(&[
            ("name", DynamicValue::String("ssh-linux-prod".to_owned())),
            ("connector_kind", DynamicValue::String("ssh".to_owned())),
            (
                "target_endpoint",
                DynamicValue::String("ssh://bastion.munio.example:22".to_owned()),
            ),
            (
                "credential_source_ref",
                DynamicValue::String("spiffe://munio.example/ns/connectors/sa/ssh".to_owned()),
            ),
            (
                "approval_ref",
                DynamicValue::String("appr-2026-001".to_owned()),
            ),
        ]),
        ResourceKind::TemplateRevision => map(&[
            ("name", DynamicValue::String("golden-debian-13".to_owned())),
            (
                "template_manifest_json",
                DynamicValue::String(r#"{"image":"debian-13"}"#.to_owned()),
            ),
            ("target_os", DynamicValue::String("linux".to_owned())),
            (
                "approval_ref",
                DynamicValue::String("appr-2026-001".to_owned()),
            ),
        ]),
    }
}

#[test]
fn all_eight_resources_and_four_data_sources_full_lifecycle() {
    let client = InMemoryPublicApiClient::new();
    let Ok(tenant) = TenantId::parse(TENANT_A) else {
        assert_eq!(TENANT_A, "");
        return;
    };
    client.register_approval_ref(&tenant, "appr-2026-001");
    client.register_clinical_clearance(&tenant, "clin-clear-001");
    client.seed_asset(&tenant, "asset-001", "ou/hospitals/ward-a", "linux");
    client.seed_asset(&tenant, "asset-002", "ou/hospitals/ward-a", "windows");
    client.seed_plan(&tenant, "plan-001", "approved", "verified", PIN_HEX);
    client.seed_evidence(&tenant, "ev-001", "1.0", "ocsf", PIN_HEX);

    let mut provider = MunioTofuProvider::new(client);
    assert_eq!(provider.health_check(""), HealthStatus::Serving);
    assert_eq!(
        provider.health_check("tfplugin6.Provider"),
        HealthStatus::Serving
    );
    assert_eq!(
        provider.health_check("unknown.Svc"),
        HealthStatus::ServiceUnknown
    );

    let schemas = provider.get_provider_schema();
    assert_eq!(schemas.resource_schemas.len(), 8);
    assert_eq!(schemas.data_source_schemas.len(), 4);
    assert_eq!(schemas.provider_attributes.len(), 6);

    configure_ok(&mut provider, TENANT_A);

    for kind in ResourceKind::ALL {
        let cfg = sample_attrs_for(kind);

        // 1. ValidateResourceConfig
        let v = provider.validate_resource_config(&ValidateResourceConfigRequest {
            type_name: kind.type_name().to_owned(),
            config: cfg.clone(),
        });
        assert!(v.diagnostics.is_empty(), "{kind:?}: {:?}", v.diagnostics);

        // 2. PlanResourceChange (create)
        let plan_create = provider.plan_resource_change(&PlanResourceChangeRequest {
            type_name: kind.type_name().to_owned(),
            prior_state: DynamicValue::Null,
            proposed_new_state: cfg.clone(),
            config: cfg.clone(),
        });
        assert!(
            plan_create.diagnostics.is_empty(),
            "{kind:?}: {:?}",
            plan_create.diagnostics
        );
        assert!(plan_create.requires_replace.is_empty());
        assert_eq!(
            plan_create
                .planned_state
                .as_map()
                .and_then(|m| m.get(kind.id_attribute())),
            Some(&DynamicValue::Unknown)
        );

        // 3. ApplyResourceChange (create)
        let applied = provider.apply_resource_change(&ApplyResourceChangeRequest {
            type_name: kind.type_name().to_owned(),
            prior_state: DynamicValue::Null,
            planned_state: plan_create.planned_state.clone(),
            config: cfg.clone(),
            planned_private: Vec::new(),
        });
        assert!(
            applied.diagnostics.is_empty(),
            "{kind:?}: {:?}",
            applied.diagnostics
        );
        let Some(state_map) = applied.new_state.as_map() else {
            assert!(applied.new_state.as_map().is_some());
            return;
        };
        let Some(res_id) = state_map
            .get(kind.id_attribute())
            .and_then(DynamicValue::as_str)
            .map(ToOwned::to_owned)
        else {
            assert!(state_map.contains_key(kind.id_attribute()));
            return;
        };
        assert_eq!(state_map.get("cas_version"), Some(&DynamicValue::Int(1)));

        // 4. PlanResourceChange + ApplyResourceChange (idempotent no-op reapply)
        let plan_noop = provider.plan_resource_change(&PlanResourceChangeRequest {
            type_name: kind.type_name().to_owned(),
            prior_state: applied.new_state.clone(),
            proposed_new_state: cfg.clone(),
            config: cfg.clone(),
        });
        assert!(plan_noop.diagnostics.is_empty());
        assert!(plan_noop.requires_replace.is_empty());
        assert_eq!(
            plan_noop
                .planned_state
                .as_map()
                .and_then(|m| m.get(kind.id_attribute())),
            Some(&DynamicValue::String(res_id.clone()))
        );
        let apply_noop = provider.apply_resource_change(&ApplyResourceChangeRequest {
            type_name: kind.type_name().to_owned(),
            prior_state: applied.new_state.clone(),
            planned_state: plan_noop.planned_state.clone(),
            config: cfg.clone(),
            planned_private: Vec::new(),
        });
        assert!(apply_noop.diagnostics.is_empty());
        assert_eq!(apply_noop.new_state, applied.new_state);

        // 5. ReadResource (clean refresh, zero drift)
        let refreshed = provider.read_resource(&ReadResourceRequest {
            type_name: kind.type_name().to_owned(),
            current_state: applied.new_state.clone(),
        });
        assert!(
            refreshed.diagnostics.is_empty(),
            "{kind:?}: {:?}",
            refreshed.diagnostics
        );
        assert_eq!(refreshed.new_state, applied.new_state);

        // 6. ImportResourceState (both bare id and tenant/id forms)
        let imp_bare = provider.import_resource_state(&ImportResourceStateRequest {
            type_name: kind.type_name().to_owned(),
            id: res_id.clone(),
        });
        assert!(imp_bare.diagnostics.is_empty());
        assert_eq!(imp_bare.imported_resources.len(), 1);
        assert_eq!(imp_bare.imported_resources[0].state, applied.new_state);

        let imp_scoped = provider.import_resource_state(&ImportResourceStateRequest {
            type_name: kind.type_name().to_owned(),
            id: format!("{TENANT_A}/{res_id}"),
        });
        assert!(imp_scoped.diagnostics.is_empty());
        assert_eq!(imp_scoped.imported_resources[0].state, applied.new_state);

        // 7. PlanResourceChange (destroy) + ApplyResourceChange (destroy)
        let plan_del = provider.plan_resource_change(&PlanResourceChangeRequest {
            type_name: kind.type_name().to_owned(),
            prior_state: applied.new_state.clone(),
            proposed_new_state: DynamicValue::Null,
            config: DynamicValue::Null,
        });
        assert!(
            plan_del.diagnostics.is_empty(),
            "{kind:?}: {:?}",
            plan_del.diagnostics
        );
        assert!(plan_del.planned_state.is_null());
        assert!(!plan_del.planned_private.is_empty());

        let apply_del = provider.apply_resource_change(&ApplyResourceChangeRequest {
            type_name: kind.type_name().to_owned(),
            prior_state: applied.new_state.clone(),
            planned_state: DynamicValue::Null,
            config: DynamicValue::Null,
            planned_private: plan_del.planned_private.clone(),
        });
        assert!(
            apply_del.diagnostics.is_empty(),
            "{kind:?}: {:?}",
            apply_del.diagnostics
        );
        assert!(apply_del.new_state.is_null());
    }

    // Exercise all 4 data sources
    for (kind, query) in [
        (DataSourceKind::Capabilities, map(&[])),
        (
            DataSourceKind::Assets,
            map(&[(
                "scope_id",
                DynamicValue::String("ou/hospitals/ward-a".to_owned()),
            )]),
        ),
        (
            DataSourceKind::Plan,
            map(&[("plan_id", DynamicValue::String("plan-001".to_owned()))]),
        ),
        (
            DataSourceKind::Evidence,
            map(&[("record_id", DynamicValue::String("ev-001".to_owned()))]),
        ),
    ] {
        let v = provider.validate_data_resource_config(&ValidateDataResourceConfigRequest {
            type_name: kind.type_name().to_owned(),
            config: query.clone(),
        });
        assert!(v.diagnostics.is_empty(), "{kind:?}: {:?}", v.diagnostics);

        let r = provider.read_data_source(&ReadDataSourceRequest {
            type_name: kind.type_name().to_owned(),
            config: query,
        });
        assert!(r.diagnostics.is_empty(), "{kind:?}: {:?}", r.diagnostics);
        assert!(r.state.as_map().is_some());
    }
}

#[test]
fn immutable_replacement_cas_update_conflict_and_drift_detection() {
    let mut provider = MunioTofuProvider::new(InMemoryPublicApiClient::new());
    configure_ok(&mut provider, TENANT_A);

    // 1. Immutable PolicyRevision: changing policy_document_json forces replacement; direct update is refused.
    let pol_cfg = sample_attrs_for(ResourceKind::PolicyRevision);
    let pol_plan = provider.plan_resource_change(&PlanResourceChangeRequest {
        type_name: "munio_policy_revision".to_owned(),
        prior_state: DynamicValue::Null,
        proposed_new_state: pol_cfg.clone(),
        config: pol_cfg.clone(),
    });
    let pol_state = provider
        .apply_resource_change(&ApplyResourceChangeRequest {
            type_name: "munio_policy_revision".to_owned(),
            prior_state: DynamicValue::Null,
            planned_state: pol_plan.planned_state,
            config: pol_cfg,
            planned_private: Vec::new(),
        })
        .new_state;

    let mut pol_cfg_v2 = sample_attrs_for(ResourceKind::PolicyRevision);
    if let DynamicValue::Map(ref mut m) = pol_cfg_v2 {
        m.insert(
            "policy_document_json".to_owned(),
            DynamicValue::String(r#"{"rules":["cis-1"]}"#.to_owned()),
        );
    }
    let replace_plan = provider.plan_resource_change(&PlanResourceChangeRequest {
        type_name: "munio_policy_revision".to_owned(),
        prior_state: pol_state.clone(),
        proposed_new_state: pol_cfg_v2.clone(),
        config: pol_cfg_v2.clone(),
    });
    assert!(replace_plan.diagnostics.is_empty());
    assert_eq!(replace_plan.requires_replace.len(), 1);
    assert_eq!(
        replace_plan.requires_replace[0].to_string(),
        "policy_document_json"
    );
    assert_eq!(
        replace_plan
            .planned_state
            .as_map()
            .and_then(|m| m.get("revision_id")),
        Some(&DynamicValue::Unknown)
    );

    // Attempting an in-place ApplyResourceChange on an immutable resource fails closed.
    let bad_inplace = provider.apply_resource_change(&ApplyResourceChangeRequest {
        type_name: "munio_policy_revision".to_owned(),
        prior_state: pol_state,
        planned_state: pol_cfg_v2.clone(),
        config: pol_cfg_v2,
        planned_private: Vec::new(),
    });
    assert_eq!(
        bad_inplace.diagnostics[0].code,
        DiagnosticCode::ImmutableMutation
    );

    // 2. Mutable MaintenanceWindow: CAS update increments cas_version; stale CAS fails closed.
    let win_cfg = sample_attrs_for(ResourceKind::MaintenanceWindow);
    let win_plan = provider.plan_resource_change(&PlanResourceChangeRequest {
        type_name: "munio_maintenance_window".to_owned(),
        prior_state: DynamicValue::Null,
        proposed_new_state: win_cfg.clone(),
        config: win_cfg.clone(),
    });
    let win_v1 = provider
        .apply_resource_change(&ApplyResourceChangeRequest {
            type_name: "munio_maintenance_window".to_owned(),
            prior_state: DynamicValue::Null,
            planned_state: win_plan.planned_state,
            config: win_cfg,
            planned_private: Vec::new(),
        })
        .new_state;
    let Some(win_id) = win_v1
        .as_map()
        .and_then(|m| m.get("window_id"))
        .and_then(DynamicValue::as_str)
        .map(ToOwned::to_owned)
    else {
        assert!(win_v1.as_map().is_some());
        return;
    };

    let mut win_cfg_v2 = sample_attrs_for(ResourceKind::MaintenanceWindow);
    if let DynamicValue::Map(ref mut m) = win_cfg_v2 {
        m.insert("duration_seconds".to_owned(), DynamicValue::Int(14400));
    }
    let update_plan = provider.plan_resource_change(&PlanResourceChangeRequest {
        type_name: "munio_maintenance_window".to_owned(),
        prior_state: win_v1.clone(),
        proposed_new_state: win_cfg_v2.clone(),
        config: win_cfg_v2.clone(),
    });
    assert!(update_plan.diagnostics.is_empty());
    assert!(update_plan.requires_replace.is_empty());
    assert_eq!(
        update_plan
            .planned_state
            .as_map()
            .and_then(|m| m.get("window_id")),
        Some(&DynamicValue::String(win_id))
    );
    assert_eq!(
        update_plan
            .planned_state
            .as_map()
            .and_then(|m| m.get("cas_version")),
        Some(&DynamicValue::Unknown)
    );

    let win_v2 = provider.apply_resource_change(&ApplyResourceChangeRequest {
        type_name: "munio_maintenance_window".to_owned(),
        prior_state: win_v1.clone(),
        planned_state: update_plan.planned_state.clone(),
        config: win_cfg_v2.clone(),
        planned_private: Vec::new(),
    });
    assert!(win_v2.diagnostics.is_empty());
    assert_eq!(
        win_v2.new_state.as_map().and_then(|m| m.get("cas_version")),
        Some(&DynamicValue::Int(2))
    );

    // Stale CAS update using win_v1 with a different payload hits CasConflict.
    let mut win_cfg_v3 = sample_attrs_for(ResourceKind::MaintenanceWindow);
    if let DynamicValue::Map(ref mut m) = win_cfg_v3 {
        m.insert("duration_seconds".to_owned(), DynamicValue::Int(18000));
    }
    let stale_apply = provider.apply_resource_change(&ApplyResourceChangeRequest {
        type_name: "munio_maintenance_window".to_owned(),
        prior_state: win_v1,
        planned_state: win_cfg_v3.clone(),
        config: win_cfg_v3,
        planned_private: Vec::new(),
    });
    assert_eq!(stale_apply.diagnostics[0].code, DiagnosticCode::CasConflict);

    // 3. Out-of-band drift detection (attribute drift + deletion drift).
    let Ok(tenant) = TenantId::parse(TENANT_A) else {
        assert_eq!(TENANT_A, "");
        return;
    };
    let a_cfg = sample_attrs_for(ResourceKind::Assignment);
    let a_plan = provider.plan_resource_change(&PlanResourceChangeRequest {
        type_name: "munio_assignment".to_owned(),
        prior_state: DynamicValue::Null,
        proposed_new_state: a_cfg.clone(),
        config: a_cfg.clone(),
    });
    let a_state = provider
        .apply_resource_change(&ApplyResourceChangeRequest {
            type_name: "munio_assignment".to_owned(),
            prior_state: DynamicValue::Null,
            planned_state: a_plan.planned_state,
            config: a_cfg,
            planned_private: Vec::new(),
        })
        .new_state;
    let Some(a_id) = a_state
        .as_map()
        .and_then(|m| m.get("assignment_id"))
        .and_then(DynamicValue::as_str)
        .map(ToOwned::to_owned)
    else {
        assert!(a_state.as_map().is_some());
        return;
    };

    assert!(
        provider
            .client()
            .simulate_remote_drift(
                &tenant,
                ResourceKind::Assignment,
                &a_id,
                "scope_id",
                DynamicValue::String("ou/hospitals/ward-b-drifted".to_owned()),
            )
            .is_ok()
    );
    let read_drift = provider.read_resource(&ReadResourceRequest {
        type_name: "munio_assignment".to_owned(),
        current_state: a_state.clone(),
    });
    assert!(!read_drift.diagnostics.is_empty());
    assert!(read_drift.diagnostics.iter().all(|d| {
        d.severity == DiagnosticSeverity::Warning && d.code == DiagnosticCode::DriftDetected
    }));
    assert!(
        read_drift
            .diagnostics
            .iter()
            .any(|d| d.attribute.to_string() == "scope_id")
    );

    // Simulate out-of-band remote deletion.
    provider
        .client()
        .simulate_remote_delete(&tenant, ResourceKind::Assignment, &a_id);
    let read_deleted = provider.read_resource(&ReadResourceRequest {
        type_name: "munio_assignment".to_owned(),
        current_state: a_state,
    });
    assert!(read_deleted.new_state.is_null());
    assert_eq!(
        read_deleted.diagnostics[0].code,
        DiagnosticCode::DriftDetected
    );
}

#[test]
fn approval_gate_clinical_safety_secret_rejection_import_upgrade_and_stop() {
    let client = InMemoryPublicApiClient::new();
    let Ok(tenant) = TenantId::parse(TENANT_A) else {
        assert_eq!(TENANT_A, "");
        return;
    };
    client.set_admitted_profiles([CryptoProfile::HybridDefenseInDepth]);
    client.register_approval_ref(&tenant, "appr-ok");
    client.mark_scope_clinically_protected(&tenant, "ou/icu/beds");
    let mut provider = MunioTofuProvider::new(client);

    // Unconfigured provider refuses resource/data/import RPCs.
    assert_eq!(
        provider
            .plan_resource_change(&PlanResourceChangeRequest {
                type_name: "munio_assignment".to_owned(),
                prior_state: DynamicValue::Null,
                proposed_new_state: DynamicValue::Null,
                config: DynamicValue::Null,
            })
            .diagnostics[0]
            .code,
        DiagnosticCode::ProviderNotConfigured
    );
    assert_eq!(
        provider
            .apply_resource_change(&ApplyResourceChangeRequest {
                type_name: "munio_assignment".to_owned(),
                prior_state: DynamicValue::Null,
                planned_state: DynamicValue::Null,
                config: DynamicValue::Null,
                planned_private: Vec::new(),
            })
            .diagnostics[0]
            .code,
        DiagnosticCode::ProviderNotConfigured
    );
    assert_eq!(
        provider
            .read_resource(&ReadResourceRequest {
                type_name: "munio_assignment".to_owned(),
                current_state: map(&[]),
            })
            .diagnostics[0]
            .code,
        DiagnosticCode::ProviderNotConfigured
    );
    assert_eq!(
        provider
            .import_resource_state(&ImportResourceStateRequest {
                type_name: "munio_assignment".to_owned(),
                id: "assign-1".to_owned(),
            })
            .diagnostics[0]
            .code,
        DiagnosticCode::ProviderNotConfigured
    );
    assert_eq!(
        provider
            .read_data_source(&ReadDataSourceRequest {
                type_name: "munio_capabilities".to_owned(),
                config: map(&[]),
            })
            .diagnostics[0]
            .code,
        DiagnosticCode::ProviderNotConfigured
    );

    // ConfigureProvider rejects empty client_version, invalid config, and unsupported crypto floor.
    let bad_ver = provider.configure_provider(&ConfigureProviderRequest {
        client_version: "   ".to_owned(),
        config: valid_provider_config(TENANT_A, "hybrid-defense-in-depth"),
    });
    assert_eq!(bad_ver.diagnostics[0].code, DiagnosticCode::InvalidConfig);

    let bad_cfg = provider.configure_provider(&ConfigureProviderRequest {
        client_version: "1.9.0".to_owned(),
        config: map(&[]),
    });
    assert_eq!(bad_cfg.diagnostics[0].code, DiagnosticCode::InvalidConfig);

    let bad_floor = provider.configure_provider(&ConfigureProviderRequest {
        client_version: "1.9.0".to_owned(),
        config: valid_provider_config(TENANT_A, "cnsa-2.0"),
    });
    assert_eq!(
        bad_floor.diagnostics[0].code,
        DiagnosticCode::CryptoFloorRefused
    );

    configure_ok(&mut provider, TENANT_A);

    // Creating an assignment on a clinically protected scope without clearance is blocked.
    let blocked_cfg = map(&[
        ("scope_id", DynamicValue::String("ou/icu/beds".to_owned())),
        (
            "policy_revision_id",
            DynamicValue::String("pol-rev-9".to_owned()),
        ),
    ]);
    let p_blocked = provider.plan_resource_change(&PlanResourceChangeRequest {
        type_name: "munio_assignment".to_owned(),
        prior_state: DynamicValue::Null,
        proposed_new_state: blocked_cfg.clone(),
        config: blocked_cfg.clone(),
    });
    let a_blocked = provider.apply_resource_change(&ApplyResourceChangeRequest {
        type_name: "munio_assignment".to_owned(),
        prior_state: DynamicValue::Null,
        planned_state: p_blocked.planned_state,
        config: blocked_cfg,
        planned_private: Vec::new(),
    });
    assert_eq!(
        a_blocked.diagnostics[0].code,
        DiagnosticCode::ClinicalSafetyBlocked
    );

    // Create an assignment on an unprotected scope WITHOUT approval_ref, then mark it protected before destroy.
    let no_appr_cfg = map(&[
        ("scope_id", DynamicValue::String("ou/ward/c".to_owned())),
        (
            "policy_revision_id",
            DynamicValue::String("pol-rev-9".to_owned()),
        ),
    ]);
    let p_create = provider.plan_resource_change(&PlanResourceChangeRequest {
        type_name: "munio_assignment".to_owned(),
        prior_state: DynamicValue::Null,
        proposed_new_state: no_appr_cfg.clone(),
        config: no_appr_cfg.clone(),
    });
    let created = provider
        .apply_resource_change(&ApplyResourceChangeRequest {
            type_name: "munio_assignment".to_owned(),
            prior_state: DynamicValue::Null,
            planned_state: p_create.planned_state,
            config: no_appr_cfg,
            planned_private: Vec::new(),
        })
        .new_state;
    provider
        .client()
        .mark_scope_clinically_protected(&tenant, "ou/ward/c");

    // Destroy plan warns about missing approval_ref, and Apply refuses delete without approval_ref.
    let p_del = provider.plan_resource_change(&PlanResourceChangeRequest {
        type_name: "munio_assignment".to_owned(),
        prior_state: created.clone(),
        proposed_new_state: DynamicValue::Null,
        config: DynamicValue::Null,
    });
    assert_eq!(p_del.diagnostics[0].severity, DiagnosticSeverity::Warning);
    assert_eq!(p_del.diagnostics[0].code, DiagnosticCode::ApprovalRequired);

    // Refuses delete with invalid UTF-8 private bytes or unknown plan_id.
    let bad_utf8_del = provider.apply_resource_change(&ApplyResourceChangeRequest {
        type_name: "munio_assignment".to_owned(),
        prior_state: created.clone(),
        planned_state: DynamicValue::Null,
        config: DynamicValue::Null,
        planned_private: vec![0xFF, 0xFE],
    });
    assert_eq!(
        bad_utf8_del.diagnostics[0].code,
        DiagnosticCode::ApprovalRequired
    );

    let unknown_plan_del = provider.apply_resource_change(&ApplyResourceChangeRequest {
        type_name: "munio_assignment".to_owned(),
        prior_state: created.clone(),
        planned_state: DynamicValue::Null,
        config: DynamicValue::Null,
        planned_private: b"nonexistent-plan".to_vec(),
    });
    assert_eq!(
        unknown_plan_del.diagnostics[0].code,
        DiagnosticCode::ApprovalRequired
    );

    // Refuses delete when plan_id is bound to a different resource id.
    let mut wrong_prior = created.clone();
    if let DynamicValue::Map(ref mut m) = wrong_prior {
        m.insert(
            "assignment_id".to_owned(),
            DynamicValue::String("other-id".to_owned()),
        );
    }
    let mismatch_del = provider.apply_resource_change(&ApplyResourceChangeRequest {
        type_name: "munio_assignment".to_owned(),
        prior_state: wrong_prior,
        planned_state: DynamicValue::Null,
        config: DynamicValue::Null,
        planned_private: p_del.planned_private.clone(),
    });
    assert_eq!(
        mismatch_del.diagnostics[0].code,
        DiagnosticCode::ApprovalRequired
    );

    // Valid plan_id but missing approval_ref -> ApprovalRequired from client.
    let refused_appr = provider.apply_resource_change(&ApplyResourceChangeRequest {
        type_name: "munio_assignment".to_owned(),
        prior_state: created.clone(),
        planned_state: DynamicValue::Null,
        config: DynamicValue::Null,
        planned_private: p_del.planned_private,
    });
    assert_eq!(
        refused_appr.diagnostics[0].code,
        DiagnosticCode::ApprovalRequired
    );

    // Now supply approval_ref without clinical clearance -> ClinicalSafetyBlocked.
    let mut with_appr_no_clin = created;
    if let DynamicValue::Map(ref mut m) = with_appr_no_clin {
        m.insert(
            "approval_ref".to_owned(),
            DynamicValue::String("appr-ok".to_owned()),
        );
    }
    let p_del2 = provider.plan_resource_change(&PlanResourceChangeRequest {
        type_name: "munio_assignment".to_owned(),
        prior_state: with_appr_no_clin.clone(),
        proposed_new_state: DynamicValue::Null,
        config: DynamicValue::Null,
    });
    assert!(p_del2.diagnostics.is_empty());
    let refused_clin = provider.apply_resource_change(&ApplyResourceChangeRequest {
        type_name: "munio_assignment".to_owned(),
        prior_state: with_appr_no_clin,
        planned_state: DynamicValue::Null,
        config: DynamicValue::Null,
        planned_private: p_del2.planned_private,
    });
    assert_eq!(
        refused_clin.diagnostics[0].code,
        DiagnosticCode::ClinicalSafetyBlocked
    );

    // Secret-in-state prevention across plan, apply, read, and upgrade.
    let secret_payload = map(&[
        ("scope_id", DynamicValue::String("ou/a".to_owned())),
        (
            "policy_revision_id",
            DynamicValue::String("pol-1".to_owned()),
        ),
        (
            "approval_ref",
            DynamicValue::String("-----BEGIN PRIVATE KEY-----\nabc".to_owned()),
        ),
    ]);
    assert_eq!(
        provider
            .plan_resource_change(&PlanResourceChangeRequest {
                type_name: "munio_assignment".to_owned(),
                prior_state: DynamicValue::Null,
                proposed_new_state: secret_payload.clone(),
                config: secret_payload.clone(),
            })
            .diagnostics[0]
            .code,
        DiagnosticCode::SecretInStateRejected
    );
    assert_eq!(
        provider
            .apply_resource_change(&ApplyResourceChangeRequest {
                type_name: "munio_assignment".to_owned(),
                prior_state: DynamicValue::Null,
                planned_state: secret_payload.clone(),
                config: secret_payload.clone(),
                planned_private: Vec::new(),
            })
            .diagnostics[0]
            .code,
        DiagnosticCode::SecretInStateRejected
    );
    assert_eq!(
        provider
            .read_resource(&ReadResourceRequest {
                type_name: "munio_assignment".to_owned(),
                current_state: secret_payload.clone(),
            })
            .diagnostics[0]
            .code,
        DiagnosticCode::SecretInStateRejected
    );
    assert_eq!(
        provider
            .upgrade_resource_state(&UpgradeResourceStateRequest {
                type_name: "munio_assignment".to_owned(),
                version: 0,
                raw_state: secret_payload,
            })
            .diagnostics[0]
            .code,
        DiagnosticCode::SecretInStateRejected
    );

    // Import error paths: empty, malformed, bad tenant UUID, cross-tenant, and not-found.
    for (bad_id, expected) in [
        ("", DiagnosticCode::InvalidAttribute),
        ("a/b/c", DiagnosticCode::InvalidAttribute),
        ("not-a-uuid/id-1", DiagnosticCode::InvalidAttribute),
        (&format!("{TENANT_B}/id-1"), DiagnosticCode::InvalidConfig),
        ("missing-id", DiagnosticCode::ResourceNotFound),
    ] {
        let resp = provider.import_resource_state(&ImportResourceStateRequest {
            type_name: "munio_assignment".to_owned(),
            id: bad_id.to_owned(),
        });
        assert_eq!(resp.diagnostics[0].code, expected, "id={bad_id}");
    }

    // State upgrade: v0 -> v1 succeeds, v1 passes through, future v2 fails closed.
    let v0_state = map(&[
        ("id", DynamicValue::String("win-v0-1".to_owned())),
        ("name", DynamicValue::String("nightly".to_owned())),
        (
            "start_rfc3339",
            DynamicValue::String("2026-12-27T01:00:00Z".to_owned()),
        ),
        ("duration_seconds", DynamicValue::Int(3600)),
        ("timezone", DynamicValue::String("UTC".to_owned())),
    ]);
    let upgraded = provider.upgrade_resource_state(&UpgradeResourceStateRequest {
        type_name: "munio_maintenance_window".to_owned(),
        version: 0,
        raw_state: v0_state,
    });
    assert!(
        upgraded.diagnostics.is_empty(),
        "{:?}",
        upgraded.diagnostics
    );
    assert_eq!(
        upgraded
            .upgraded_state
            .as_map()
            .and_then(|m| m.get("window_id")),
        Some(&DynamicValue::String("win-v0-1".to_owned()))
    );
    assert_eq!(
        upgraded
            .upgraded_state
            .as_map()
            .and_then(|m| m.get("cas_version")),
        Some(&DynamicValue::Int(1))
    );

    let future = provider.upgrade_resource_state(&UpgradeResourceStateRequest {
        type_name: "munio_maintenance_window".to_owned(),
        version: CURRENT_RESOURCE_SCHEMA_VERSION + 1,
        raw_state: upgraded.upgraded_state,
    });
    assert_eq!(
        future.diagnostics[0].code,
        DiagnosticCode::StateVersionUnsupported
    );

    // Unknown resource/data source diagnostics.
    assert_eq!(
        provider
            .validate_resource_config(&ValidateResourceConfigRequest {
                type_name: "munio_unknown".to_owned(),
                config: map(&[]),
            })
            .diagnostics[0]
            .code,
        DiagnosticCode::UnknownResourceType
    );
    assert_eq!(
        provider
            .validate_data_resource_config(&ValidateDataResourceConfigRequest {
                type_name: "munio_unknown_ds".to_owned(),
                config: map(&[]),
            })
            .diagnostics[0]
            .code,
        DiagnosticCode::UnknownDataSource
    );

    // StopProvider cancels execution and flips health to NotServing.
    let stop = provider.stop_provider(&StopProviderRequest);
    assert!(stop.error.is_none());
    assert_eq!(provider.health_check(""), HealthStatus::NotServing);
    assert_eq!(
        provider
            .validate_provider_config(&ValidateProviderConfigRequest {
                config: valid_provider_config(TENANT_A, "hybrid-defense-in-depth"),
            })
            .diagnostics[0]
            .code,
        DiagnosticCode::ProviderStopped
    );
    assert_eq!(
        provider
            .configure_provider(&ConfigureProviderRequest {
                client_version: "1.9.0".to_owned(),
                config: valid_provider_config(TENANT_A, "hybrid-defense-in-depth"),
            })
            .diagnostics[0]
            .code,
        DiagnosticCode::ProviderStopped
    );
    assert_eq!(
        provider
            .validate_resource_config(&ValidateResourceConfigRequest {
                type_name: "munio_assignment".to_owned(),
                config: map(&[]),
            })
            .diagnostics[0]
            .code,
        DiagnosticCode::ProviderStopped
    );
    assert_eq!(
        provider
            .validate_data_resource_config(&ValidateDataResourceConfigRequest {
                type_name: "munio_capabilities".to_owned(),
                config: map(&[]),
            })
            .diagnostics[0]
            .code,
        DiagnosticCode::ProviderStopped
    );
    assert_eq!(
        provider
            .plan_resource_change(&PlanResourceChangeRequest {
                type_name: "munio_assignment".to_owned(),
                prior_state: DynamicValue::Null,
                proposed_new_state: DynamicValue::Null,
                config: DynamicValue::Null,
            })
            .diagnostics[0]
            .code,
        DiagnosticCode::ProviderStopped
    );
    assert_eq!(
        provider
            .apply_resource_change(&ApplyResourceChangeRequest {
                type_name: "munio_assignment".to_owned(),
                prior_state: DynamicValue::Null,
                planned_state: DynamicValue::Null,
                config: DynamicValue::Null,
                planned_private: Vec::new(),
            })
            .diagnostics[0]
            .code,
        DiagnosticCode::ProviderStopped
    );
    assert_eq!(
        provider
            .read_resource(&ReadResourceRequest {
                type_name: "munio_assignment".to_owned(),
                current_state: map(&[]),
            })
            .diagnostics[0]
            .code,
        DiagnosticCode::ProviderStopped
    );
    assert_eq!(
        provider
            .import_resource_state(&ImportResourceStateRequest {
                type_name: "munio_assignment".to_owned(),
                id: "id-1".to_owned(),
            })
            .diagnostics[0]
            .code,
        DiagnosticCode::ProviderStopped
    );
    assert_eq!(
        provider
            .upgrade_resource_state(&UpgradeResourceStateRequest {
                type_name: "munio_assignment".to_owned(),
                version: 1,
                raw_state: map(&[]),
            })
            .diagnostics[0]
            .code,
        DiagnosticCode::ProviderStopped
    );
    assert_eq!(
        provider
            .read_data_source(&ReadDataSourceRequest {
                type_name: "munio_capabilities".to_owned(),
                config: map(&[]),
            })
            .diagnostics[0]
            .code,
        DiagnosticCode::ProviderStopped
    );
}

/// Fault-injecting client verifying provider transport/error-code mapping and secret-in-response refusal.
struct FaultClient {
    mode: FaultMode,
}

#[derive(Clone, Copy)]
enum FaultMode {
    Transport,
    InvalidRequest,
    Immutable,
    SecretLeakInRead,
}

impl MunioPublicApiClient for FaultClient {
    fn check_capabilities(
        &self,
        _tenant: &TenantId,
        _floor: CryptoProfile,
    ) -> Result<BTreeMap<String, DynamicValue>, PublicApiError> {
        Ok(BTreeMap::new())
    }

    fn create_resource(
        &self,
        tenant: &TenantId,
        kind: ResourceKind,
        _attrs: &BTreeMap<String, DynamicValue>,
        _idempotency_key: &str,
    ) -> Result<ResourceRecord, PublicApiError> {
        match self.mode {
            FaultMode::Transport => Err(PublicApiError::Transport("connection reset".to_owned())),
            FaultMode::InvalidRequest => {
                Err(PublicApiError::InvalidRequest("bad field".to_owned()))
            }
            FaultMode::Immutable => Err(PublicApiError::ImmutableResource),
            FaultMode::SecretLeakInRead => {
                let mut attrs = BTreeMap::new();
                attrs.insert(
                    "private_key".to_owned(),
                    DynamicValue::String("leak".to_owned()),
                );
                Ok(ResourceRecord {
                    kind,
                    tenant_id: tenant.clone(),
                    id: "r1".to_owned(),
                    cas_version: 1,
                    content_digest: PIN_HEX.to_owned(),
                    attributes: attrs,
                })
            }
        }
    }

    fn read_resource(
        &self,
        tenant: &TenantId,
        kind: ResourceKind,
        _id: &str,
    ) -> Result<Option<ResourceRecord>, PublicApiError> {
        match self.mode {
            FaultMode::Transport => Err(PublicApiError::Transport("timeout".to_owned())),
            FaultMode::SecretLeakInRead => {
                let mut attrs = BTreeMap::new();
                attrs.insert(
                    "client_secret".to_owned(),
                    DynamicValue::String("leaked".to_owned()),
                );
                Ok(Some(ResourceRecord {
                    kind,
                    tenant_id: tenant.clone(),
                    id: "r1".to_owned(),
                    cas_version: 1,
                    content_digest: PIN_HEX.to_owned(),
                    attributes: attrs,
                }))
            }
            FaultMode::InvalidRequest | FaultMode::Immutable => Ok(None),
        }
    }

    fn update_resource(
        &self,
        _tenant: &TenantId,
        _kind: ResourceKind,
        _id: &str,
        _expected_cas: u64,
        _attrs: &BTreeMap<String, DynamicValue>,
        _idempotency_key: &str,
    ) -> Result<ResourceRecord, PublicApiError> {
        Err(PublicApiError::ImmutableResource)
    }

    fn delete_resource(&self, _plan: &DeletePlan) -> Result<(), PublicApiError> {
        Err(PublicApiError::NotFound)
    }

    fn read_data_source(
        &self,
        _tenant: &TenantId,
        _kind: DataSourceKind,
        _query: &BTreeMap<String, DynamicValue>,
    ) -> Result<BTreeMap<String, DynamicValue>, PublicApiError> {
        match self.mode {
            FaultMode::SecretLeakInRead => {
                let mut attrs = BTreeMap::new();
                attrs.insert(
                    "api_token".to_owned(),
                    DynamicValue::String("leaked".to_owned()),
                );
                Ok(attrs)
            }
            _ => Err(PublicApiError::Transport("ds offline".to_owned())),
        }
    }
}

#[test]
fn fault_client_maps_api_errors_and_blocks_server_side_secret_leaks() {
    for (mode, expected_apply) in [
        (FaultMode::Transport, DiagnosticCode::TransportError),
        (FaultMode::InvalidRequest, DiagnosticCode::InvalidAttribute),
        (FaultMode::Immutable, DiagnosticCode::ImmutableMutation),
        (
            FaultMode::SecretLeakInRead,
            DiagnosticCode::SecretInStateRejected,
        ),
    ] {
        let mut provider = MunioTofuProvider::new(FaultClient { mode });
        let cfg = provider.configure_provider(&ConfigureProviderRequest {
            client_version: "1.9.0".to_owned(),
            config: valid_provider_config(TENANT_A, "hybrid-defense-in-depth"),
        });
        assert!(cfg.diagnostics.is_empty());

        let attrs = sample_attrs_for(ResourceKind::MaintenanceWindow);
        let apply = provider.apply_resource_change(&ApplyResourceChangeRequest {
            type_name: "munio_maintenance_window".to_owned(),
            prior_state: DynamicValue::Null,
            planned_state: attrs.clone(),
            config: attrs,
            planned_private: Vec::new(),
        });
        assert_eq!(apply.diagnostics[0].code, expected_apply);

        let read = provider.read_resource(&ReadResourceRequest {
            type_name: "munio_maintenance_window".to_owned(),
            current_state: map(&[("window_id", DynamicValue::String("w-1".to_owned()))]),
        });
        assert!(!read.diagnostics.is_empty());

        let import = provider.import_resource_state(&ImportResourceStateRequest {
            type_name: "munio_maintenance_window".to_owned(),
            id: "w-1".to_owned(),
        });
        assert!(!import.diagnostics.is_empty());

        let ds = provider.read_data_source(&ReadDataSourceRequest {
            type_name: "munio_capabilities".to_owned(),
            config: map(&[]),
        });
        assert!(!ds.diagnostics.is_empty());
    }
}

#[test]
fn provider_rpcs_reject_stopped_unconfigured_unknown_and_malformed_inputs() {
    // 1. Unconfigured provider rejects all 5 configured RPCs.
    let mut uncfg = MunioTofuProvider::new(InMemoryPublicApiClient::new());
    let attrs = sample_attrs_for(ResourceKind::RingTemplate);
    assert_eq!(
        uncfg
            .plan_resource_change(&PlanResourceChangeRequest {
                type_name: "munio_ring_template".to_owned(),
                prior_state: DynamicValue::Null,
                proposed_new_state: attrs.clone(),
                config: attrs.clone(),
            })
            .diagnostics[0]
            .code,
        DiagnosticCode::ProviderNotConfigured
    );
    assert_eq!(
        uncfg
            .apply_resource_change(&ApplyResourceChangeRequest {
                type_name: "munio_ring_template".to_owned(),
                prior_state: DynamicValue::Null,
                planned_state: attrs.clone(),
                config: attrs.clone(),
                planned_private: Vec::new(),
            })
            .diagnostics[0]
            .code,
        DiagnosticCode::ProviderNotConfigured
    );
    assert_eq!(
        uncfg
            .read_resource(&ReadResourceRequest {
                type_name: "munio_ring_template".to_owned(),
                current_state: attrs.clone(),
            })
            .diagnostics[0]
            .code,
        DiagnosticCode::ProviderNotConfigured
    );
    assert_eq!(
        uncfg
            .import_resource_state(&ImportResourceStateRequest {
                type_name: "munio_ring_template".to_owned(),
                id: "id-1".to_owned(),
            })
            .diagnostics[0]
            .code,
        DiagnosticCode::ProviderNotConfigured
    );
    assert_eq!(
        uncfg
            .read_data_source(&ReadDataSourceRequest {
                type_name: "munio_capabilities".to_owned(),
                config: map(&[]),
            })
            .diagnostics[0]
            .code,
        DiagnosticCode::ProviderNotConfigured
    );

    // 2. ConfigureProvider rejects empty client_version and invalid config.
    assert_eq!(
        uncfg
            .configure_provider(&ConfigureProviderRequest {
                client_version: "   ".to_owned(),
                config: valid_provider_config(TENANT_A, "hybrid-defense-in-depth"),
            })
            .diagnostics[0]
            .code,
        DiagnosticCode::InvalidConfig
    );
    assert_eq!(
        uncfg
            .configure_provider(&ConfigureProviderRequest {
                client_version: "1.9.0".to_owned(),
                config: DynamicValue::Null,
            })
            .diagnostics[0]
            .code,
        DiagnosticCode::InvalidConfig
    );

    // Configure cleanly for remaining guard tests.
    configure_ok(&mut uncfg, TENANT_A);
    let mut provider = uncfg;

    // 3. Unknown resource and data source types rejected across all typed RPCs.
    assert_eq!(
        provider
            .validate_resource_config(&ValidateResourceConfigRequest {
                type_name: "munio_unknown".to_owned(),
                config: attrs.clone(),
            })
            .diagnostics[0]
            .code,
        DiagnosticCode::UnknownResourceType
    );
    assert_eq!(
        provider
            .validate_data_resource_config(&ValidateDataResourceConfigRequest {
                type_name: "munio_unknown_ds".to_owned(),
                config: map(&[]),
            })
            .diagnostics[0]
            .code,
        DiagnosticCode::UnknownDataSource
    );
    assert_eq!(
        provider
            .plan_resource_change(&PlanResourceChangeRequest {
                type_name: "munio_unknown".to_owned(),
                prior_state: DynamicValue::Null,
                proposed_new_state: attrs.clone(),
                config: attrs.clone(),
            })
            .diagnostics[0]
            .code,
        DiagnosticCode::UnknownResourceType
    );
    assert_eq!(
        provider
            .apply_resource_change(&ApplyResourceChangeRequest {
                type_name: "munio_unknown".to_owned(),
                prior_state: DynamicValue::Null,
                planned_state: attrs.clone(),
                config: attrs.clone(),
                planned_private: Vec::new(),
            })
            .diagnostics[0]
            .code,
        DiagnosticCode::UnknownResourceType
    );
    assert_eq!(
        provider
            .read_resource(&ReadResourceRequest {
                type_name: "munio_unknown".to_owned(),
                current_state: attrs.clone(),
            })
            .diagnostics[0]
            .code,
        DiagnosticCode::UnknownResourceType
    );
    assert_eq!(
        provider
            .import_resource_state(&ImportResourceStateRequest {
                type_name: "munio_unknown".to_owned(),
                id: "x".to_owned(),
            })
            .diagnostics[0]
            .code,
        DiagnosticCode::UnknownResourceType
    );
    assert_eq!(
        provider
            .upgrade_resource_state(&UpgradeResourceStateRequest {
                type_name: "munio_unknown".to_owned(),
                version: CURRENT_RESOURCE_SCHEMA_VERSION,
                raw_state: attrs.clone(),
            })
            .diagnostics[0]
            .code,
        DiagnosticCode::UnknownResourceType
    );
    assert_eq!(
        provider
            .read_data_source(&ReadDataSourceRequest {
                type_name: "munio_unknown_ds".to_owned(),
                config: map(&[]),
            })
            .diagnostics[0]
            .code,
        DiagnosticCode::UnknownDataSource
    );

    // 4. Secret rejection & malformed states across Plan/Apply/Read/Upgrade/ReadDataSource.
    let secret_map = map(&[("private_key", DynamicValue::String("k".to_owned()))]);
    for (prior, proposed, cfg) in [
        (secret_map.clone(), attrs.clone(), attrs.clone()),
        (DynamicValue::Null, secret_map.clone(), attrs.clone()),
        (DynamicValue::Null, attrs.clone(), secret_map.clone()),
    ] {
        assert_eq!(
            provider
                .plan_resource_change(&PlanResourceChangeRequest {
                    type_name: "munio_ring_template".to_owned(),
                    prior_state: prior,
                    proposed_new_state: proposed,
                    config: cfg,
                })
                .diagnostics[0]
                .code,
            DiagnosticCode::SecretInStateRejected
        );
    }
    for (prior, planned, cfg) in [
        (secret_map.clone(), attrs.clone(), attrs.clone()),
        (DynamicValue::Null, secret_map.clone(), attrs.clone()),
        (DynamicValue::Null, attrs.clone(), secret_map.clone()),
    ] {
        assert_eq!(
            provider
                .apply_resource_change(&ApplyResourceChangeRequest {
                    type_name: "munio_ring_template".to_owned(),
                    prior_state: prior,
                    planned_state: planned,
                    config: cfg,
                    planned_private: Vec::new(),
                })
                .diagnostics[0]
                .code,
            DiagnosticCode::SecretInStateRejected
        );
    }
    assert_eq!(
        provider
            .read_resource(&ReadResourceRequest {
                type_name: "munio_ring_template".to_owned(),
                current_state: secret_map.clone(),
            })
            .diagnostics[0]
            .code,
        DiagnosticCode::SecretInStateRejected
    );
    assert_eq!(
        provider
            .upgrade_resource_state(&UpgradeResourceStateRequest {
                type_name: "munio_ring_template".to_owned(),
                version: CURRENT_RESOURCE_SCHEMA_VERSION,
                raw_state: secret_map,
            })
            .diagnostics[0]
            .code,
        DiagnosticCode::SecretInStateRejected
    );

    // Non-map / missing-id / invalid-schema errors on Plan, Apply, Read, Upgrade, ReadDataSource.
    assert_eq!(
        provider
            .plan_resource_change(&PlanResourceChangeRequest {
                type_name: "munio_ring_template".to_owned(),
                prior_state: DynamicValue::Null,
                proposed_new_state: DynamicValue::Int(1),
                config: DynamicValue::Int(1),
            })
            .diagnostics[0]
            .code,
        DiagnosticCode::InvalidAttribute
    );
    assert_eq!(
        provider
            .plan_resource_change(&PlanResourceChangeRequest {
                type_name: "munio_ring_template".to_owned(),
                prior_state: DynamicValue::Int(1),
                proposed_new_state: attrs.clone(),
                config: attrs.clone(),
            })
            .diagnostics[0]
            .code,
        DiagnosticCode::InvalidAttribute
    );
    assert_eq!(
        provider
            .plan_resource_change(&PlanResourceChangeRequest {
                type_name: "munio_ring_template".to_owned(),
                prior_state: DynamicValue::Null,
                proposed_new_state: DynamicValue::Null,
                config: DynamicValue::Null,
            })
            .diagnostics[0]
            .code,
        DiagnosticCode::InvalidAttribute
    );
    assert_eq!(
        provider
            .plan_resource_change(&PlanResourceChangeRequest {
                type_name: "munio_ring_template".to_owned(),
                prior_state: map(&[]),
                proposed_new_state: DynamicValue::Null,
                config: DynamicValue::Null,
            })
            .diagnostics[0]
            .code,
        DiagnosticCode::InvalidAttribute
    );
    assert_eq!(
        provider
            .plan_resource_change(&PlanResourceChangeRequest {
                type_name: "munio_ring_template".to_owned(),
                prior_state: DynamicValue::Null,
                proposed_new_state: map(&[]),
                config: map(&[]),
            })
            .diagnostics[0]
            .code,
        DiagnosticCode::InvalidAttribute
    );

    // Apply malformed states: non-map planned, non-map prior, missing id/cas on update, bad private on destroy.
    assert_eq!(
        provider
            .apply_resource_change(&ApplyResourceChangeRequest {
                type_name: "munio_ring_template".to_owned(),
                prior_state: DynamicValue::Null,
                planned_state: DynamicValue::Int(1),
                config: attrs.clone(),
                planned_private: Vec::new(),
            })
            .diagnostics[0]
            .code,
        DiagnosticCode::InvalidAttribute
    );
    assert_eq!(
        provider
            .apply_resource_change(&ApplyResourceChangeRequest {
                type_name: "munio_ring_template".to_owned(),
                prior_state: DynamicValue::Int(1),
                planned_state: attrs.clone(),
                config: attrs.clone(),
                planned_private: Vec::new(),
            })
            .diagnostics[0]
            .code,
        DiagnosticCode::InvalidAttribute
    );
    assert_eq!(
        provider
            .apply_resource_change(&ApplyResourceChangeRequest {
                type_name: "munio_ring_template".to_owned(),
                prior_state: map(&[]),
                planned_state: attrs.clone(),
                config: attrs.clone(),
                planned_private: Vec::new(),
            })
            .diagnostics[0]
            .code,
        DiagnosticCode::InvalidAttribute
    );
    assert_eq!(
        provider
            .apply_resource_change(&ApplyResourceChangeRequest {
                type_name: "munio_ring_template".to_owned(),
                prior_state: map(&[
                    ("ring_template_id", DynamicValue::String("rt-1".to_owned())),
                    ("cas_version", DynamicValue::Int(0)),
                ]),
                planned_state: attrs.clone(),
                config: attrs.clone(),
                planned_private: Vec::new(),
            })
            .diagnostics[0]
            .code,
        DiagnosticCode::InvalidAttribute
    );
    assert_eq!(
        provider
            .apply_resource_change(&ApplyResourceChangeRequest {
                type_name: "munio_ring_template".to_owned(),
                prior_state: map(&[("ring_template_id", DynamicValue::String("rt-1".to_owned()),)]),
                planned_state: attrs.clone(),
                config: attrs.clone(),
                planned_private: Vec::new(),
            })
            .diagnostics[0]
            .code,
        DiagnosticCode::InvalidAttribute
    );
    assert_eq!(
        provider
            .apply_resource_change(&ApplyResourceChangeRequest {
                type_name: "munio_ring_template".to_owned(),
                prior_state: map(&[("ring_template_id", DynamicValue::String("rt-1".to_owned()),)]),
                planned_state: DynamicValue::Null,
                config: DynamicValue::Null,
                planned_private: vec![0xff, 0xfe],
            })
            .diagnostics[0]
            .code,
        DiagnosticCode::ApprovalRequired
    );
    assert_eq!(
        provider
            .apply_resource_change(&ApplyResourceChangeRequest {
                type_name: "munio_ring_template".to_owned(),
                prior_state: map(&[("ring_template_id", DynamicValue::String("rt-1".to_owned()),)]),
                planned_state: DynamicValue::Null,
                config: DynamicValue::Null,
                planned_private: b"unknown-plan-id".to_vec(),
            })
            .diagnostics[0]
            .code,
        DiagnosticCode::ApprovalRequired
    );
    assert_eq!(
        provider
            .apply_resource_change(&ApplyResourceChangeRequest {
                type_name: "munio_ring_template".to_owned(),
                prior_state: DynamicValue::Null,
                planned_state: DynamicValue::Null,
                config: DynamicValue::Null,
                planned_private: Vec::new(),
            })
            .diagnostics[0]
            .code,
        DiagnosticCode::ApprovalRequired
    );
    // Real delete plan tested against missing prior ID, mismatched resource ID, mismatched kind,
    // and mismatched tenant_id after reconfiguration.
    let del_plan = provider.plan_resource_change(&PlanResourceChangeRequest {
        type_name: "munio_ring_template".to_owned(),
        prior_state: map(&[("ring_template_id", DynamicValue::String("rt-1".to_owned()))]),
        proposed_new_state: DynamicValue::Null,
        config: DynamicValue::Null,
    });
    assert!(del_plan.diagnostics.is_empty());
    assert_eq!(
        provider
            .apply_resource_change(&ApplyResourceChangeRequest {
                type_name: "munio_ring_template".to_owned(),
                prior_state: map(&[]),
                planned_state: DynamicValue::Null,
                config: DynamicValue::Null,
                planned_private: del_plan.planned_private.clone(),
            })
            .diagnostics[0]
            .code,
        DiagnosticCode::InvalidAttribute
    );
    assert_eq!(
        provider
            .apply_resource_change(&ApplyResourceChangeRequest {
                type_name: "munio_ring_template".to_owned(),
                prior_state: map(&[(
                    "ring_template_id",
                    DynamicValue::String("rt-other".to_owned()),
                )]),
                planned_state: DynamicValue::Null,
                config: DynamicValue::Null,
                planned_private: del_plan.planned_private.clone(),
            })
            .diagnostics[0]
            .code,
        DiagnosticCode::ApprovalRequired
    );
    assert_eq!(
        provider
            .apply_resource_change(&ApplyResourceChangeRequest {
                type_name: "munio_maintenance_window".to_owned(),
                prior_state: map(&[("window_id", DynamicValue::String("rt-1".to_owned()))]),
                planned_state: DynamicValue::Null,
                config: DynamicValue::Null,
                planned_private: del_plan.planned_private.clone(),
            })
            .diagnostics[0]
            .code,
        DiagnosticCode::ApprovalRequired
    );
    assert!(
        provider
            .configure_provider(&ConfigureProviderRequest {
                client_version: "1.10.0".to_owned(),
                config: valid_provider_config(TENANT_B, "hybrid-defense-in-depth"),
            })
            .diagnostics
            .is_empty()
    );
    assert_eq!(
        provider
            .apply_resource_change(&ApplyResourceChangeRequest {
                type_name: "munio_ring_template".to_owned(),
                prior_state: map(&[("ring_template_id", DynamicValue::String("rt-1".to_owned()))]),
                planned_state: DynamicValue::Null,
                config: DynamicValue::Null,
                planned_private: del_plan.planned_private,
            })
            .diagnostics[0]
            .code,
        DiagnosticCode::ApprovalRequired
    );
    assert!(
        provider
            .configure_provider(&ConfigureProviderRequest {
                client_version: "1.10.0".to_owned(),
                config: valid_provider_config(TENANT_A, "hybrid-defense-in-depth"),
            })
            .diagnostics
            .is_empty()
    );
    assert_eq!(
        provider
            .apply_resource_change(&ApplyResourceChangeRequest {
                type_name: "munio_ring_template".to_owned(),
                prior_state: DynamicValue::Null,
                planned_state: map(&[]),
                config: map(&[]),
                planned_private: Vec::new(),
            })
            .diagnostics[0]
            .code,
        DiagnosticCode::InvalidAttribute
    );

    // ReadResource malformed states.
    assert_eq!(
        provider
            .read_resource(&ReadResourceRequest {
                type_name: "munio_ring_template".to_owned(),
                current_state: DynamicValue::Int(1),
            })
            .diagnostics[0]
            .code,
        DiagnosticCode::InvalidAttribute
    );
    assert_eq!(
        provider
            .read_resource(&ReadResourceRequest {
                type_name: "munio_ring_template".to_owned(),
                current_state: map(&[]),
            })
            .diagnostics[0]
            .code,
        DiagnosticCode::InvalidAttribute
    );

    // ImportResourceState malformed / cross-tenant / missing ids.
    for bad_id in [
        "",
        "   ",
        "bad/too/many",
        "not-a-uuid/r1",
        &format!("{TENANT_A}/"),
    ] {
        assert_eq!(
            provider
                .import_resource_state(&ImportResourceStateRequest {
                    type_name: "munio_ring_template".to_owned(),
                    id: bad_id.to_owned(),
                })
                .diagnostics[0]
                .code,
            DiagnosticCode::InvalidAttribute
        );
    }
    assert_eq!(
        provider
            .import_resource_state(&ImportResourceStateRequest {
                type_name: "munio_ring_template".to_owned(),
                id: format!("{TENANT_B}/r1"),
            })
            .diagnostics[0]
            .code,
        DiagnosticCode::InvalidConfig
    );
    assert_eq!(
        provider
            .import_resource_state(&ImportResourceStateRequest {
                type_name: "munio_ring_template".to_owned(),
                id: "nonexistent-id".to_owned(),
            })
            .diagnostics[0]
            .code,
        DiagnosticCode::ResourceNotFound
    );

    // UpgradeResourceState non-map and invalid schema after upgrade.
    assert_eq!(
        provider
            .upgrade_resource_state(&UpgradeResourceStateRequest {
                type_name: "munio_ring_template".to_owned(),
                version: CURRENT_RESOURCE_SCHEMA_VERSION,
                raw_state: DynamicValue::Int(1),
            })
            .diagnostics[0]
            .code,
        DiagnosticCode::InvalidAttribute
    );
    assert_eq!(
        provider
            .upgrade_resource_state(&UpgradeResourceStateRequest {
                type_name: "munio_ring_template".to_owned(),
                version: CURRENT_RESOURCE_SCHEMA_VERSION,
                raw_state: map(&[]),
            })
            .diagnostics[0]
            .code,
        DiagnosticCode::InvalidAttribute
    );

    // ReadDataSource non-map and invalid query.
    assert_eq!(
        provider
            .read_data_source(&ReadDataSourceRequest {
                type_name: "munio_plan".to_owned(),
                config: DynamicValue::Int(1),
            })
            .diagnostics[0]
            .code,
        DiagnosticCode::InvalidAttribute
    );
    assert_eq!(
        provider
            .read_data_source(&ReadDataSourceRequest {
                type_name: "munio_plan".to_owned(),
                config: map(&[]),
            })
            .diagnostics[0]
            .code,
        DiagnosticCode::InvalidAttribute
    );

    // 5. Stopped provider rejects all 10 RPCs cleanly.
    let stop = provider.stop_provider(&StopProviderRequest {});
    assert!(stop.error.is_none());
    assert_eq!(provider.health_check(""), HealthStatus::NotServing);

    assert_eq!(
        provider
            .validate_provider_config(&ValidateProviderConfigRequest {
                config: valid_provider_config(TENANT_A, "hybrid-defense-in-depth"),
            })
            .diagnostics[0]
            .code,
        DiagnosticCode::ProviderStopped
    );
    assert_eq!(
        provider
            .configure_provider(&ConfigureProviderRequest {
                client_version: "1.9.0".to_owned(),
                config: valid_provider_config(TENANT_A, "hybrid-defense-in-depth"),
            })
            .diagnostics[0]
            .code,
        DiagnosticCode::ProviderStopped
    );
    assert_eq!(
        provider
            .validate_resource_config(&ValidateResourceConfigRequest {
                type_name: "munio_ring_template".to_owned(),
                config: attrs.clone(),
            })
            .diagnostics[0]
            .code,
        DiagnosticCode::ProviderStopped
    );
    assert_eq!(
        provider
            .validate_data_resource_config(&ValidateDataResourceConfigRequest {
                type_name: "munio_capabilities".to_owned(),
                config: map(&[]),
            })
            .diagnostics[0]
            .code,
        DiagnosticCode::ProviderStopped
    );
    assert_eq!(
        provider
            .plan_resource_change(&PlanResourceChangeRequest {
                type_name: "munio_ring_template".to_owned(),
                prior_state: DynamicValue::Null,
                proposed_new_state: attrs.clone(),
                config: attrs.clone(),
            })
            .diagnostics[0]
            .code,
        DiagnosticCode::ProviderStopped
    );
    assert_eq!(
        provider
            .apply_resource_change(&ApplyResourceChangeRequest {
                type_name: "munio_ring_template".to_owned(),
                prior_state: DynamicValue::Null,
                planned_state: attrs.clone(),
                config: attrs.clone(),
                planned_private: Vec::new(),
            })
            .diagnostics[0]
            .code,
        DiagnosticCode::ProviderStopped
    );
    assert_eq!(
        provider
            .read_resource(&ReadResourceRequest {
                type_name: "munio_ring_template".to_owned(),
                current_state: attrs.clone(),
            })
            .diagnostics[0]
            .code,
        DiagnosticCode::ProviderStopped
    );
    assert_eq!(
        provider
            .import_resource_state(&ImportResourceStateRequest {
                type_name: "munio_ring_template".to_owned(),
                id: "x".to_owned(),
            })
            .diagnostics[0]
            .code,
        DiagnosticCode::ProviderStopped
    );
    assert_eq!(
        provider
            .upgrade_resource_state(&UpgradeResourceStateRequest {
                type_name: "munio_ring_template".to_owned(),
                version: CURRENT_RESOURCE_SCHEMA_VERSION,
                raw_state: attrs,
            })
            .diagnostics[0]
            .code,
        DiagnosticCode::ProviderStopped
    );
    assert_eq!(
        provider
            .read_data_source(&ReadDataSourceRequest {
                type_name: "munio_capabilities".to_owned(),
                config: map(&[]),
            })
            .diagnostics[0]
            .code,
        DiagnosticCode::ProviderStopped
    );
}

#[test]
fn binary_cli_reports_version_and_refuses_unknown_arg() -> Result<(), Box<dyn std::error::Error>> {
    let bin = env!("CARGO_BIN_EXE_terraform-provider-munio");

    let version_out = std::process::Command::new(bin).arg("--version").output()?;
    assert!(version_out.status.success());
    let stdout = String::from_utf8_lossy(&version_out.stdout);
    assert!(stdout.contains("terraform-provider-munio"));
    assert!(stdout.contains("tfplugin6.10"));

    let bad_out = std::process::Command::new(bin)
        .arg("--invalid-flag")
        .output()?;
    assert_eq!(bad_out.status.code(), Some(2));

    let refuse_out = std::process::Command::new(bin)
        .env_remove("TF_PLUGIN_MAGIC_COOKIE")
        .env_remove("PLUGIN_CLIENT_CERT")
        .output()?;
    assert!(!refuse_out.status.success());
    Ok(())
}
