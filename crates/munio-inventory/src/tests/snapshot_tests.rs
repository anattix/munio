use super::*;

#[test]
fn snapshot_ingest_freshness_history_cap_and_ocsf_5001_projection() -> TestResult {
    let (clock, mut store) = clocked_store(1_797_069_600);
    let t = tenant_a()?;
    let a1 = asset_id(30)?;
    let actor = principal("agent@hospital.example")?;

    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: a1.clone(),
        display_name: "app-node-01".to_owned(),
        hostname: Some("app01.hospital.example".to_owned()),
        aliases: vec![auth_alias("cert-app-01", 1_700_000_000, None)?],
        actor: auth_requester_principal(&t, actor)?,
        observed_at_unix: 1_797_069_500,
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
    let snap_auth = test_verifier_context();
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
        AuthenticatedSnapshot::authenticate_at(
            unauth.clone(),
            SnapshotAuthStatus::Unauthenticated,
            &snap_auth,
            1_797_069_600,
        ),
        Err(InventoryError::UnauthenticatedIngest)
    );
    assert_eq!(
        AuthenticatedSnapshot::authenticate_at(
            unauth,
            SnapshotAuthStatus::Verified {
                auth_evidence_ref: "mtls-test-session".to_owned(),
            },
            &fail_closed_verifiers(),
            1_797_069_600,
        ),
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
        AuthenticatedSnapshot::authenticate_at(
            bad_ts,
            SnapshotAuthStatus::Verified {
                auth_evidence_ref: "mtls-test-session".to_owned(),
            },
            &snap_auth,
            1_797_069_601,
        ),
        Err(InventoryError::InvalidField {
            field: "snapshot.collected_at_unix",
            ..
        })
    ));

    // Software limit exceeded rejected
    let over_sw_items: Vec<SoftwareItem> = (0..=MAX_SOFTWARE_ITEMS)
        .map(|i| sample_software(&format!("openssl-{i:04}")))
        .collect();
    let over_sw = sample_snapshot(
        t.clone(),
        a1.clone(),
        "snap-over-sw",
        "2026-12-12T10:00:00Z",
        1_797_069_600,
        "linux",
        over_sw_items,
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
        clock.set(secs);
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
        store.ingest_snapshot(auth_snapshot(snap)?)?;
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
    clock.set(latest.collected_at_unix);
    assert!(matches!(
        store.ingest_snapshot(auth_latest.clone()),
        Err(InventoryError::DuplicateEntity {
            kind: "snapshot",
            ..
        })
    ));

    // OCSF 1.10.0 class 5001 projection via munio-evidence
    let asset = store.get_asset_view(&t, &a1)?.ok_or("missing asset")?;
    let sig = test_evidence_signature()?;
    let verifier = accepting_evidence_verifier();
    let ocsf = project_snapshot_to_ocsf(
        &asset,
        &auth_latest,
        AuthoritySource::Server,
        &sig,
        &verifier,
    )?;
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

    // Self-mode authority projection, mismatched signature digest rejection, and verifier failure
    let self_ocsf = project_snapshot_to_ocsf(
        &asset,
        &auth_latest,
        AuthoritySource::SelfMode,
        &sig,
        &verifier,
    )?;
    assert_eq!(self_ocsf.manifest.class_uid, Some(5001));
    let mut bad_sig = sig.clone();
    bad_sig.digest = Sha256Digest::from_bytes([0x22; 32]);
    assert!(matches!(
        project_snapshot_to_ocsf(
            &asset,
            &auth_latest,
            AuthoritySource::Server,
            &bad_sig,
            &verifier,
        ),
        Err(InventoryError::InvalidField {
            field: "evidence_signature.digest",
            ..
        })
    ));
    let rejecting_verifier = TestEvidenceVerifier {
        expected_signer: "signer@hospital.example",
        expected_algorithm: "ml-dsa-65",
        accept: false,
    };
    assert!(matches!(
        project_snapshot_to_ocsf(
            &asset,
            &auth_latest,
            AuthoritySource::Server,
            &sig,
            &rejecting_verifier,
        ),
        Err(InventoryError::EvidenceProjection(_))
    ));
    assert!(event_json.contains("sha256:"));

    // Empty and non-Base64 signature values rejected
    let mut bad_sig = sig.clone();
    bad_sig.value_b64.clear();
    assert!(matches!(
        project_snapshot_to_ocsf(
            &asset,
            &auth_latest,
            AuthoritySource::Server,
            &bad_sig,
            &verifier,
        ),
        Err(InventoryError::InvalidField {
            field: "evidence_signature.value_b64",
            ..
        })
    ));
    bad_sig.value_b64 = "not!valid!base64".to_owned();
    assert!(matches!(
        project_snapshot_to_ocsf(
            &asset,
            &auth_latest,
            AuthoritySource::Server,
            &bad_sig,
            &verifier,
        ),
        Err(InventoryError::InvalidField {
            field: "evidence_signature.value_b64",
            ..
        })
    ));

    // Cross-tenant projection mismatch fails closed
    let mut wrong_tenant_asset = asset.asset().clone();
    wrong_tenant_asset.tenant_id = tenant_b()?;
    let wrong_tenant_view = StoredAssetView::from_stored(wrong_tenant_asset);
    assert_eq!(
        project_snapshot_to_ocsf(
            &wrong_tenant_view,
            &auth_latest,
            AuthoritySource::Server,
            &sig,
            &verifier,
        ),
        Err(InventoryError::TenantMismatch)
    );
    Ok(())
}

#[test]
fn snapshot_digest_clock_skew_out_of_order_and_eviction_floor() -> TestResult {
    let base = 1_797_070_000u64; // 2026-12-12T10:06:40Z
    let (clock, mut store) = clocked_store(base);
    let t = tenant_a()?;
    let a1 = asset_id(0xB1)?;
    let actor = principal("agent@hospital.example")?;

    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: a1.clone(),
        display_name: "Time Host".to_owned(),
        hostname: Some("time.hospital.example".to_owned()),
        aliases: vec![auth_alias("cert-time", base - 100, None)?],
        actor: auth_requester_principal(&t, actor)?,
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
        AuthenticatedSnapshot::authenticate_at(
            tampered,
            SnapshotAuthStatus::Verified {
                auth_evidence_ref: "mtls-1".to_owned(),
            },
            &TEST_VERIFIER_CONTEXT,
            base,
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
        store.ingest_snapshot(auth_snapshot(future_snap)?),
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
    store.ingest_snapshot(auth_snapshot(boundary_snap)?)?;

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
    store.ingest_snapshot(auth_snapshot(older_snap)?)?;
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
        clock.set(secs);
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
        store.ingest_snapshot(auth_snapshot(snap)?)?;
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
    clock.set(boundary_secs + 100);
    assert!(matches!(
        store.ingest_snapshot(auth_snapshot(pre_evict_old)?),
        Err(InventoryError::AdjudicationConflict(_))
    ));

    // Now ingest 2 more snapshots to push past MAX_SNAPSHOT_HISTORY_PER_ASSET and establish eviction floor
    for i in (MAX_SNAPSHOT_HISTORY_PER_ASSET - 1)..=MAX_SNAPSHOT_HISTORY_PER_ASSET {
        let secs = boundary_secs + u64::try_from(i)?;
        clock.set(secs);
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
        store.ingest_snapshot(auth_snapshot(snap)?)?;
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
    clock.set(boundary_secs + 100);
    assert!(matches!(
        store.ingest_snapshot(verified_replay),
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
    let asset = store.get_asset_view(&t, &a1)?.ok_or("missing asset")?;
    let sig = test_evidence_signature()?;
    let record = build_inventory_evidence_record(&asset, &auth_ssh, AuthoritySource::Server, &sig)?;
    let record_str = record.to_canonical_string()?;
    assert!(record_str.contains(r#""method":"ssh""#));
    assert!(!record_str.contains("authenticated-snapshot"));
    Ok(())
}

#[test]
fn mcj1_safe_integer_boundaries_for_snapshots_and_relationships() -> TestResult {
    const MCJ1_MAX_SAFE: u64 = 9_007_199_254_740_991;

    let t = tenant_a()?;
    let a1 = asset_id(0xEA)?;
    let a2 = asset_id(0xEB)?;

    // Snapshot HardwareOsFacts::memory_mib boundary (2^53 - 1 accepted, 2^53 rejected)
    let mut hw = sample_hardware_os("linux");
    hw.memory_mib = MCJ1_MAX_SAFE;
    hw.validate()?;
    hw.memory_mib = MCJ1_MAX_SAFE + 1;
    assert!(matches!(
        hw.validate(),
        Err(InventoryError::InvalidField {
            field: "hardware_os.memory_mib",
            ..
        })
    ));

    let mut snap = sample_snapshot(
        t.clone(),
        a1.clone(),
        "snap-mcj1-ok",
        "2026-12-12T10:00:00Z",
        MCJ1_MAX_SAFE,
        "linux",
        Vec::new(),
    )?;
    snap.hardware_os.memory_mib = MCJ1_MAX_SAFE;
    let _ = snap.canonical_digest()?;

    snap.hardware_os.memory_mib = MCJ1_MAX_SAFE + 1;
    assert!(matches!(
        snap.canonical_digest(),
        Err(InventoryError::InvalidField {
            field: "hardware_os.memory_mib",
            ..
        })
    ));
    snap.hardware_os.memory_mib = MCJ1_MAX_SAFE;

    snap.collected_at_unix = MCJ1_MAX_SAFE + 1;
    assert!(matches!(
        snap.canonical_digest(),
        Err(InventoryError::InvalidField {
            field: "snapshot.collected_at_unix",
            ..
        })
    ));

    // Relationship::observed_at_unix boundary (2^53 - 1 accepted, 2^53 rejected in validate & export)
    let node_a1 = OpenGraphNode {
        id: RelationshipEndpoint::Asset(a1.clone()).to_wire_id(),
        kinds: BTreeSet::from(["asset".to_owned()]),
        properties: BTreeMap::new(),
    };
    let node_a2 = OpenGraphNode {
        id: RelationshipEndpoint::Asset(a2.clone()).to_wire_id(),
        kinds: BTreeSet::from(["asset".to_owned()]),
        properties: BTreeMap::new(),
    };
    let mut rel = Relationship {
        tenant_id: t.clone(),
        edge_id: "edge-mcj1".to_owned(),
        kind: RelationshipKind::DependsOn,
        source: RelationshipEndpoint::Asset(a1),
        target: RelationshipEndpoint::Asset(a2),
        observed_at_unix: MCJ1_MAX_SAFE,
        evidence_refs: BTreeSet::from(["ev-mcj1".to_owned()]),
    };
    rel.validate()?;
    let valid_doc = OpenGraphDocument {
        tenant_id: t.clone(),
        nodes: vec![node_a1.clone(), node_a2.clone()],
        edges: vec![rel.clone()],
    };
    let exported = export_opengraph_json(&valid_doc)?;
    assert!(exported.contains(&MCJ1_MAX_SAFE.to_string()));

    rel.observed_at_unix = MCJ1_MAX_SAFE + 1;
    assert!(matches!(
        rel.validate(),
        Err(InventoryError::InvalidField {
            field: "relationship.observed_at_unix",
            ..
        })
    ));
    let invalid_doc = OpenGraphDocument {
        tenant_id: t,
        nodes: vec![node_a1, node_a2],
        edges: vec![rel],
    };
    assert!(matches!(
        export_opengraph_json(&invalid_doc),
        Err(InventoryError::InvalidField {
            field: "relationship.observed_at_unix",
            ..
        })
    ));
    Ok(())
}

#[test]
fn authenticated_snapshot_rejects_future_skew_at_authentication_boundary() -> TestResult {
    let t = tenant_a()?;
    let a1 = asset_id(0xF9)?;
    let base = 1_797_070_000u64;
    let auth = test_verifier_context();

    // Exact skew boundary (+300s) is accepted and records authenticated_at_unix
    let boundary_snap = sample_snapshot(
        t.clone(),
        a1.clone(),
        "snap-skew-boundary",
        "2026-12-12T10:11:40Z",
        base + MAX_SNAPSHOT_CLOCK_SKEW_SECS,
        "linux",
        Vec::new(),
    )?;
    let verified = AuthenticatedSnapshot::authenticate_at(
        boundary_snap,
        SnapshotAuthStatus::Verified {
            auth_evidence_ref: "mtls-skew-test".to_owned(),
        },
        &auth,
        base,
    )?;
    assert_eq!(verified.authenticated_at_unix(), base);

    // Future timestamp (+301s) is rejected directly at authentication time before any downstream use
    let future_snap = sample_snapshot(
        t,
        a1,
        "snap-skew-future",
        "2026-12-12T10:11:41Z",
        base + MAX_SNAPSHOT_CLOCK_SKEW_SECS + 1,
        "linux",
        Vec::new(),
    )?;
    assert!(matches!(
        AuthenticatedSnapshot::authenticate_at(
            future_snap,
            SnapshotAuthStatus::Verified {
                auth_evidence_ref: "mtls-skew-test".to_owned(),
            },
            &auth,
            base,
        ),
        Err(InventoryError::InvalidField {
            field: "snapshot.collected_at_unix",
            ..
        })
    ));
    Ok(())
}

#[test]
fn stored_asset_view_and_authenticated_snapshot_round_trip_across_query_and_evidence() -> TestResult
{
    let now = 1_700_000_000u64;
    let (_clock, mut store) = clocked_store(now);
    let t = tenant_a()?;
    let a1 = asset_id(0xD2)?;
    let actor = principal("operator@hospital.example")?;
    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: a1.clone(),
        display_name: "verified-view-host".to_owned(),
        hostname: Some("verified-view.hospital.example".to_owned()),
        aliases: vec![auth_alias_for(&t, "ek-verified-view", now - 60, None)?],
        actor: auth_requester_principal(&t, actor)?,
        observed_at_unix: now,
    })?;
    let snap = sample_snapshot(
        t.clone(),
        a1.clone(),
        "snap-view-01",
        "2023-11-14T22:13:20Z",
        now,
        "linux",
        Vec::new(),
    )?;
    let auth_snap = auth_snapshot(snap)?;
    assert_eq!(
        auth_snap.clone().into_snapshot().snapshot_id,
        "snap-view-01"
    );
    store.ingest_snapshot(auth_snap.clone())?;

    let stored_view: StoredAssetView = store
        .get_asset_view(&t, &a1)?
        .ok_or("expected stored asset view")?;
    assert_eq!(stored_view.asset().asset_id, a1);
    let empty_kinds = BTreeSet::new();
    let query_view = AssetQueryView::new(&stored_view, None, Some(&auth_snap), &empty_kinds)?;
    let query = SavedQuery {
        tenant_id: t,
        query_id: "q-view-rt".to_owned(),
        name: "linux active".to_owned(),
        predicate: QueryPredicate::OsFamilyEquals("linux".to_owned()),
        limits: QueryGovernorLimits {
            max_nodes_scanned: 100,
            max_results: 100,
            max_predicate_depth: 8,
            max_predicate_nodes: 32,
            max_wall_clock_ms: 5_000,
        },
    };
    let res = evaluate_saved_query(&query, &[query_view], now, 3_600)?;
    assert_eq!(res.asset_ids, vec![a1]);

    let sig = test_evidence_signature()?;
    let ev =
        build_inventory_evidence_record(&stored_view, &auth_snap, AuthoritySource::Server, &sig)?;
    assert!(matches!(ev, JsonValue::Object(_)));
    let ocsf = project_snapshot_to_ocsf(
        &stored_view,
        &auth_snap,
        AuthoritySource::Server,
        &sig,
        &accepting_evidence_verifier(),
    )?;
    assert_eq!(ocsf.manifest.class_uid, Some(5001));
    Ok(())
}

#[test]
fn snapshot_retention_rollover_reused_label_produces_distinct_evidence_record_and_ocsf_uid()
-> TestResult {
    let base = 1_797_070_800u64;
    let (clock, mut store) = clocked_store(base);
    let t = tenant_a()?;
    let a1 = asset_id(0xF3)?;
    let actor = principal("collector@hospital.example")?;
    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: a1.clone(),
        display_name: "rollover-host".to_owned(),
        hostname: Some("rollover.hospital.example".to_owned()),
        aliases: vec![auth_alias_for(&t, "ek-rollover", base - 60, None)?],
        actor: auth_requester_principal(&t, actor)?,
        observed_at_unix: base,
    })?;

    // Build and ingest MAX_SNAPSHOT_HISTORY_PER_ASSET + 1 snapshots so snap-000 is evicted
    // by bounded FIFO retention.
    let mut first_auth_snap = None;
    for idx in 0..=MAX_SNAPSHOT_HISTORY_PER_ASSET {
        let ts = base + u64::try_from(idx)?;
        let secs = u64::try_from(idx)?;
        let mins = secs / 60;
        let rem_secs = secs % 60;
        let rfc3339 = format!("2026-12-12T10:{:02}:{:02}Z", 20 + mins, rem_secs);
        clock.set(ts);
        let snap = sample_snapshot(
            t.clone(),
            a1.clone(),
            &format!("snap-{idx:03}"),
            &rfc3339,
            ts,
            "linux",
            vec![sample_software(&format!("pkg-{idx:03}"))],
        )?;
        let auth = auth_snapshot(snap)?;
        if idx == 0 {
            first_auth_snap = Some(auth.clone());
        }
        store.ingest_snapshot(auth)?;
    }

    // Re-ingesting snap-000 with strictly newer timestamp and new content after eviction succeeds.
    let rollover_ts = base + 300;
    clock.set(rollover_ts);
    let rollover_snap = sample_snapshot(
        t.clone(),
        a1.clone(),
        "snap-000",
        "2026-12-12T10:25:00Z",
        rollover_ts,
        "linux",
        vec![sample_software("pkg-rollover")],
    )?;
    let rollover_auth = auth_snapshot(rollover_snap)?;
    store.ingest_snapshot(rollover_auth.clone())?;

    // Evidence records and OCSF projections for the evicted snap-000 vs rolled-over snap-000
    // must remain cryptographically distinct despite sharing snapshot_id = "snap-000".
    let stored_view = store.get_asset_view(&t, &a1)?.ok_or("missing asset view")?;
    let first_auth = first_auth_snap.ok_or("missing first snapshot")?;
    let sig = test_evidence_signature()?;
    let ev1 =
        build_inventory_evidence_record(&stored_view, &first_auth, AuthoritySource::Server, &sig)?;
    let ev2 = build_inventory_evidence_record(
        &stored_view,
        &rollover_auth,
        AuthoritySource::Server,
        &sig,
    )?;
    let (JsonValue::Object(map1), JsonValue::Object(map2)) = (ev1, ev2) else {
        return Err("expected evidence record objects".into());
    };
    assert_ne!(map1.get("record_id"), map2.get("record_id"));
    assert_eq!(
        map1.get("record_id"),
        Some(&JsonValue::String(derive_inventory_evidence_record_id(
            &t,
            &a1,
            "snap-000",
            &first_auth.snapshot().snapshot_digest,
        )?))
    );
    assert_eq!(
        map2.get("record_id"),
        Some(&JsonValue::String(derive_inventory_evidence_record_id(
            &t,
            &a1,
            "snap-000",
            &rollover_auth.snapshot().snapshot_digest,
        )?))
    );

    let verifier = accepting_evidence_verifier();
    let ocsf1 = project_snapshot_to_ocsf(
        &stored_view,
        &first_auth,
        AuthoritySource::Server,
        &sig,
        &verifier,
    )?;
    let ocsf2 = project_snapshot_to_ocsf(
        &stored_view,
        &rollover_auth,
        AuthoritySource::Server,
        &sig,
        &verifier,
    )?;
    let ev_ocsf1 = ocsf1.event.as_ref().ok_or("expected OCSF event 1")?;
    let ev_ocsf2 = ocsf2.event.as_ref().ok_or("expected OCSF event 2")?;
    assert_ne!(
        ev_ocsf1.to_canonical_string()?,
        ev_ocsf2.to_canonical_string()?
    );
    let (JsonValue::Object(o1), JsonValue::Object(o2)) = (ev_ocsf1, ev_ocsf2) else {
        return Err("expected OCSF event objects".into());
    };
    assert_ne!(o1.get("metadata"), o2.get("metadata"));
    Ok(())
}

#[test]
fn live_evidence_and_ocsf_projection_reject_post_query_lifecycle_drift_and_clock_skew() -> TestResult
{
    let base = 1_797_080_000u64;
    let (clock, mut store) = clocked_store(base);
    let t = tenant_a()?;
    let nil_t = TenantId::parse("00000000-0000-0000-0000-000000000000")?;
    let a1 = asset_id(0xF5)?;
    let a2 = asset_id(0xF6)?;
    let a3 = asset_id(0xF7)?;
    let missing = asset_id(0xF8)?;
    let actor = principal("collector@hospital.example")?;
    let sig = test_evidence_signature()?;
    let verifier = accepting_evidence_verifier();

    assert_eq!(
        store.build_live_inventory_evidence_record(&nil_t, &a1, AuthoritySource::Server, &sig),
        Err(InventoryError::NilTenant)
    );
    assert_eq!(
        store.project_live_snapshot_to_ocsf(&nil_t, &a1, AuthoritySource::Server, &sig, &verifier),
        Err(InventoryError::NilTenant)
    );
    assert!(matches!(
        store.build_live_inventory_evidence_record(&t, &missing, AuthoritySource::Server, &sig),
        Err(InventoryError::AssetNotFound(_))
    ));
    assert!(matches!(
        store
            .project_live_snapshot_to_ocsf(&t, &missing, AuthoritySource::Server, &sig, &verifier,),
        Err(InventoryError::AssetNotFound(_))
    ));

    for (aid, ek) in [(&a1, "ek-live-1"), (&a2, "ek-live-2"), (&a3, "ek-live-3")] {
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: aid.clone(),
            display_name: ek.to_owned(),
            hostname: None,
            aliases: vec![auth_alias_for(&t, ek, base - 60, None)?],
            actor: auth_requester_principal(&t, actor.clone())?,
            observed_at_unix: base,
        })?;
    }

    // Active asset without snapshot fails closed
    assert!(matches!(
        store.build_live_inventory_evidence_record(&t, &a1, AuthoritySource::Server, &sig),
        Err(InventoryError::InvalidField {
            field: "snapshot",
            ..
        })
    ));
    assert!(matches!(
        store.project_live_snapshot_to_ocsf(&t, &a1, AuthoritySource::Server, &sig, &verifier),
        Err(InventoryError::InvalidField {
            field: "snapshot",
            ..
        })
    ));

    // Ingest authenticated snapshots for a1 and a2
    for (aid, sid) in [(&a1, "snap-live-1"), (&a2, "snap-live-2")] {
        let snap = sample_snapshot(
            t.clone(),
            aid.clone(),
            sid,
            "2026-12-12T12:53:20Z",
            base,
            "linux",
            Vec::new(),
        )?;
        store.ingest_snapshot(auth_snapshot(snap)?)?;
    }

    // Active asset with valid snapshot succeeds on both live paths
    let live_ev =
        store.build_live_inventory_evidence_record(&t, &a1, AuthoritySource::Server, &sig)?;
    assert!(matches!(live_ev, JsonValue::Object(_)));
    let live_ocsf =
        store.project_live_snapshot_to_ocsf(&t, &a1, AuthoritySource::Server, &sig, &verifier)?;
    assert_eq!(live_ocsf.manifest.class_uid, Some(5001));

    // Clock rollback making latest snapshot future-skewed past MAX_SNAPSHOT_CLOCK_SKEW_SECS fails closed
    clock.set(base - MAX_SNAPSHOT_CLOCK_SKEW_SECS - 10);
    assert!(matches!(
        store.build_live_inventory_evidence_record(&t, &a1, AuthoritySource::Server, &sig),
        Err(InventoryError::InvalidField {
            field: "snapshot.collected_at_unix",
            ..
        })
    ));
    assert!(matches!(
        store.project_live_snapshot_to_ocsf(&t, &a1, AuthoritySource::Server, &sig, &verifier),
        Err(InventoryError::InvalidField {
            field: "snapshot.collected_at_unix",
            ..
        })
    ));
    clock.set(base);

    // Quarantine a1 and a2 via collision -> live helpers fail closed with AssetQuarantined
    let _ = store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: asset_id(0xF9)?,
        display_name: "collision".to_owned(),
        hostname: None,
        aliases: vec![
            auth_alias_for(&t, "ek-live-1", base, None)?,
            auth_alias_for(&t, "ek-live-2", base, None)?,
        ],
        actor: auth_requester_principal(&t, actor.clone())?,
        observed_at_unix: base,
    })?;
    assert!(matches!(
        store.build_live_inventory_evidence_record(&t, &a1, AuthoritySource::Server, &sig),
        Err(InventoryError::AssetQuarantined(_))
    ));
    assert!(matches!(
        store.project_live_snapshot_to_ocsf(&t, &a1, AuthoritySource::Server, &sig, &verifier),
        Err(InventoryError::AssetQuarantined(_))
    ));

    // Retire a3 via merge into a4 -> live helpers fail closed with AssetInactive
    let a4 = asset_id(0xFA)?;
    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: a4.clone(),
        display_name: "ek-live-4".to_owned(),
        hostname: None,
        aliases: vec![auth_alias_for(&t, "ek-live-4", base - 60, None)?],
        actor: auth_requester_principal(&t, actor.clone())?,
        observed_at_unix: base,
    })?;
    let snap3 = sample_snapshot(
        t.clone(),
        a3.clone(),
        "snap-live-3",
        "2026-12-12T12:53:20Z",
        base,
        "linux",
        Vec::new(),
    )?;
    store.ingest_snapshot(auth_snapshot(snap3)?)?;
    store.adjudicate_merge(MergeAdjudicationRequest {
        tenant_id: t.clone(),
        survivor_asset_id: a4,
        retired_asset_ids: BTreeSet::from([a3.clone()]),
        carry_aliases: false,
        actor: auth_requester_principal(&t, actor)?,
        occurred_at_unix: base,
        reason: "retire duplicate asset".to_owned(),
        merge_adjudication: None,
        safety_reconciliation: None,
    })?;
    assert!(matches!(
        store.build_live_inventory_evidence_record(&t, &a3, AuthoritySource::Server, &sig),
        Err(InventoryError::AssetInactive(_))
    ));
    assert!(matches!(
        store.project_live_snapshot_to_ocsf(&t, &a3, AuthoritySource::Server, &sig, &verifier),
        Err(InventoryError::AssetInactive(_))
    ));
    Ok(())
}
