//! Full `tfplugin6` provider lifecycle implementation over [`MunioPublicApiClient`].

use std::collections::{BTreeMap, BTreeSet};

use munio_contracts::ids::TenantId;
use munio_crypto::digest::try_sha256;

use crate::client::{DeletePlan, MunioPublicApiClient, PublicApiError};
use crate::error::{AttributePath, Diagnostic, DiagnosticCode, ProviderError};
use crate::protocol::{
    ApplyResourceChangeRequest, ApplyResourceChangeResponse, ConfigureProviderRequest,
    ConfigureProviderResponse, DynamicValue, HealthStateMachine, HealthStatus,
    ImportResourceStateRequest, ImportResourceStateResponse, ImportedResource,
    PlanResourceChangeRequest, PlanResourceChangeResponse, ReadDataSourceRequest,
    ReadDataSourceResponse, ReadResourceRequest, ReadResourceResponse, StopProviderRequest,
    StopProviderResponse, UpgradeResourceStateRequest, UpgradeResourceStateResponse,
    ValidateDataResourceConfigRequest, ValidateDataResourceConfigResponse,
    ValidateProviderConfigRequest, ValidateProviderConfigResponse, ValidateResourceConfigRequest,
    ValidateResourceConfigResponse,
};
use crate::schema::{
    CURRENT_RESOURCE_SCHEMA_VERSION, DataSourceKind, ProviderConfig, ProviderSchemaBundle,
    ResourceKind, ResourceMutability, build_provider_schema_bundle, data_source_schema,
    resource_schema, validate_attributes_against_schema, validate_state_free_of_raw_secrets,
};

/// Native Rust OpenTofu `tfplugin6` provider engine backed by a [`MunioPublicApiClient`].
#[derive(Debug)]
pub struct MunioTofuProvider<C: MunioPublicApiClient> {
    client: C,
    config: Option<ProviderConfig>,
    health: HealthStateMachine,
    stopped: bool,
    planned_delete_plans: BTreeMap<String, DeletePlan>,
}

impl<C: MunioPublicApiClient> MunioTofuProvider<C> {
    /// Construct a new unconfigured provider instance.
    #[must_use]
    pub const fn new(client: C) -> Self {
        Self {
            client,
            config: None,
            health: HealthStateMachine::new(),
            stopped: false,
            planned_delete_plans: BTreeMap::new(),
        }
    }

    /// Borrow the underlying public API client.
    #[must_use]
    pub const fn client(&self) -> &C {
        &self.client
    }

    /// Inspect current gRPC health status for `service`.
    #[must_use]
    pub fn health_check(&self, service: &str) -> HealthStatus {
        self.health.check(service)
    }

    /// Handle `GetProviderSchema`.
    #[must_use]
    pub fn get_provider_schema(&self) -> ProviderSchemaBundle {
        build_provider_schema_bundle()
    }

    /// Handle `ValidateProviderConfig`.
    #[must_use]
    pub fn validate_provider_config(
        &self,
        req: &ValidateProviderConfigRequest,
    ) -> ValidateProviderConfigResponse {
        if self.stopped {
            return ValidateProviderConfigResponse {
                diagnostics: vec![stopped_diagnostic()],
            };
        }
        let diagnostics = match ProviderConfig::from_dynamic_value(&req.config) {
            Ok(_) => Vec::new(),
            Err(err) => vec![err.to_diagnostic()],
        };
        ValidateProviderConfigResponse { diagnostics }
    }

    /// Handle `ConfigureProvider`.
    pub fn configure_provider(
        &mut self,
        req: &ConfigureProviderRequest,
    ) -> ConfigureProviderResponse {
        if self.stopped {
            return ConfigureProviderResponse {
                diagnostics: vec![stopped_diagnostic()],
            };
        }
        if req.client_version.trim().is_empty() {
            return ConfigureProviderResponse {
                diagnostics: vec![Diagnostic::error(
                    DiagnosticCode::InvalidConfig,
                    "missing client_version",
                    "ConfigureProvider requires a non-empty OpenTofu client version string",
                    AttributePath::root(),
                )],
            };
        }
        let parsed = match ProviderConfig::from_dynamic_value(&req.config) {
            Ok(cfg) => cfg,
            Err(err) => {
                return ConfigureProviderResponse {
                    diagnostics: vec![err.to_diagnostic()],
                };
            }
        };
        if let Err(api_err) = self
            .client
            .check_capabilities(&parsed.tenant_selector, parsed.crypto_floor)
        {
            return ConfigureProviderResponse {
                diagnostics: vec![api_error_to_diagnostic(&api_err)],
            };
        }
        self.config = Some(parsed);
        ConfigureProviderResponse {
            diagnostics: Vec::new(),
        }
    }

    /// Handle `ValidateResourceConfig`.
    #[must_use]
    pub fn validate_resource_config(
        &self,
        req: &ValidateResourceConfigRequest,
    ) -> ValidateResourceConfigResponse {
        if self.stopped {
            return ValidateResourceConfigResponse {
                diagnostics: vec![stopped_diagnostic()],
            };
        }
        let Some(kind) = ResourceKind::parse(&req.type_name) else {
            return ValidateResourceConfigResponse {
                diagnostics: vec![unknown_resource_diagnostic(&req.type_name)],
            };
        };
        let schema = resource_schema(kind);
        let diagnostics =
            match validate_attributes_against_schema(&schema.attributes, &req.config, true) {
                Ok(()) => Vec::new(),
                Err(err) => vec![err.to_diagnostic()],
            };
        ValidateResourceConfigResponse { diagnostics }
    }

    /// Handle `ValidateDataResourceConfig`.
    #[must_use]
    pub fn validate_data_resource_config(
        &self,
        req: &ValidateDataResourceConfigRequest,
    ) -> ValidateDataResourceConfigResponse {
        if self.stopped {
            return ValidateDataResourceConfigResponse {
                diagnostics: vec![stopped_diagnostic()],
            };
        }
        let Some(kind) = DataSourceKind::parse(&req.type_name) else {
            return ValidateDataResourceConfigResponse {
                diagnostics: vec![unknown_data_source_diagnostic(&req.type_name)],
            };
        };
        let schema = data_source_schema(kind);
        let diagnostics =
            match validate_attributes_against_schema(&schema.attributes, &req.config, true) {
                Ok(()) => Vec::new(),
                Err(err) => vec![err.to_diagnostic()],
            };
        ValidateDataResourceConfigResponse { diagnostics }
    }

    /// Handle `PlanResourceChange`.
    pub fn plan_resource_change(
        &mut self,
        req: &PlanResourceChangeRequest,
    ) -> PlanResourceChangeResponse {
        if self.stopped {
            return plan_error(stopped_diagnostic());
        }
        let Some(cfg) = self.config.as_ref().cloned() else {
            return plan_error(not_configured_diagnostic());
        };
        let Some(kind) = ResourceKind::parse(&req.type_name) else {
            return plan_error(unknown_resource_diagnostic(&req.type_name));
        };
        if let Err(err) =
            validate_state_free_of_raw_secrets(&req.prior_state, &AttributePath::root())
        {
            return plan_error(err.to_diagnostic());
        }
        if let Err(err) =
            validate_state_free_of_raw_secrets(&req.proposed_new_state, &AttributePath::root())
        {
            return plan_error(err.to_diagnostic());
        }
        if let Err(err) = validate_state_free_of_raw_secrets(&req.config, &AttributePath::root()) {
            return plan_error(err.to_diagnostic());
        }

        // Destroy plan: proposed_new_state is Null while prior_state is present.
        if req.proposed_new_state.is_null() {
            return self.plan_destroy(&cfg, kind, &req.prior_state);
        }

        let Some(proposed_map) = req.proposed_new_state.as_map() else {
            return plan_error(Diagnostic::error(
                DiagnosticCode::InvalidAttribute,
                "invalid proposed state",
                "proposed_new_state must be an object map or null",
                AttributePath::root(),
            ));
        };

        let schema = resource_schema(kind);
        if let Err(err) =
            validate_attributes_against_schema(&schema.attributes, &req.proposed_new_state, true)
        {
            return plan_error(err.to_diagnostic());
        }

        // Create plan: prior_state is Null.
        if req.prior_state.is_null() {
            let mut planned = proposed_map.clone();
            for attr in &schema.attributes {
                if attr.computed && !planned.contains_key(attr.name) {
                    planned.insert(attr.name.to_owned(), DynamicValue::Unknown);
                }
            }
            return PlanResourceChangeResponse {
                planned_state: DynamicValue::Map(planned),
                requires_replace: Vec::new(),
                planned_private: Vec::new(),
                diagnostics: Vec::new(),
            };
        }

        let Some(prior_map) = req.prior_state.as_map() else {
            return plan_error(Diagnostic::error(
                DiagnosticCode::InvalidAttribute,
                "invalid prior state",
                "prior_state must be an object map or null",
                AttributePath::root(),
            ));
        };

        // Check whether any immutable attribute changed (forces new revision replacement).
        let mut requires_replace = Vec::new();
        let mut user_changed = false;
        for attr in &schema.attributes {
            if attr.computed {
                continue;
            }
            let prior_val = prior_map.get(attr.name);
            let next_val = proposed_map.get(attr.name);
            if prior_val != next_val {
                user_changed = true;
                if attr.immutable {
                    requires_replace.push(AttributePath::attribute(attr.name));
                }
            }
        }

        let mut planned = proposed_map.clone();
        if !requires_replace.is_empty() {
            for attr in &schema.attributes {
                if attr.computed {
                    planned.insert(attr.name.to_owned(), DynamicValue::Unknown);
                }
            }
        } else if !user_changed {
            // Idempotent reapply: preserve exact computed attributes from prior state.
            for attr in &schema.attributes {
                if attr.computed
                    && let Some(prev) = prior_map.get(attr.name)
                {
                    planned.insert(attr.name.to_owned(), prev.clone());
                }
            }
        } else {
            // Mutable CAS update: preserve resource ID, mark cas_version Unknown until apply.
            if let Some(prev_id) = prior_map.get(kind.id_attribute()) {
                planned.insert(kind.id_attribute().to_owned(), prev_id.clone());
            }
            planned.insert("cas_version".to_owned(), DynamicValue::Unknown);
        }

        PlanResourceChangeResponse {
            planned_state: DynamicValue::Map(planned),
            requires_replace,
            planned_private: Vec::new(),
            diagnostics: Vec::new(),
        }
    }

    fn plan_destroy(
        &mut self,
        cfg: &ProviderConfig,
        kind: ResourceKind,
        prior_state: &DynamicValue,
    ) -> PlanResourceChangeResponse {
        let Some(prior_map) = prior_state.as_map() else {
            return plan_error(Diagnostic::error(
                DiagnosticCode::InvalidAttribute,
                "missing prior state for destroy",
                "cannot plan destructive prune without prior resource state",
                AttributePath::root(),
            ));
        };
        let Some(resource_id) = prior_map
            .get(kind.id_attribute())
            .and_then(DynamicValue::as_str)
        else {
            return plan_error(Diagnostic::error(
                DiagnosticCode::InvalidAttribute,
                "missing resource identifier in prior state",
                "prior state must contain the canonical resource identifier",
                AttributePath::attribute(kind.id_attribute()),
            ));
        };

        let approval_ref = prior_map
            .get("approval_ref")
            .and_then(DynamicValue::as_str)
            .map(ToOwned::to_owned);
        let clinical_clearance_ref = prior_map
            .get("clinical_safety_clearance_ref")
            .and_then(DynamicValue::as_str)
            .map(ToOwned::to_owned);

        let plan_id = deterministic_plan_id(&cfg.tenant_selector, kind, resource_id, "destroy");
        let idempotency_key =
            deterministic_plan_id(&cfg.tenant_selector, kind, resource_id, "destroy-idem");
        let delete_plan = DeletePlan {
            plan_id: plan_id.clone(),
            tenant_id: cfg.tenant_selector.clone(),
            kind,
            resource_id: resource_id.to_owned(),
            prune_scope: true,
            approval_ref: approval_ref.clone(),
            clinical_clearance_ref,
            idempotency_key,
        };
        self.planned_delete_plans
            .insert(plan_id.clone(), delete_plan);

        let mut diagnostics = Vec::new();
        if kind.requires_approval_on_destroy() && approval_ref.is_none() {
            diagnostics.push(Diagnostic::warning(
                DiagnosticCode::ApprovalRequired,
                "destructive delete plan requires external approval",
                format!(
                    "delete plan '{plan_id}' uses prune semantics and will be refused on apply until an externally approved approval_ref is supplied"
                ),
                AttributePath::attribute("approval_ref"),
            ));
        }

        PlanResourceChangeResponse {
            planned_state: DynamicValue::Null,
            requires_replace: Vec::new(),
            planned_private: plan_id.into_bytes(),
            diagnostics,
        }
    }

    /// Handle `ApplyResourceChange`.
    pub fn apply_resource_change(
        &mut self,
        req: &ApplyResourceChangeRequest,
    ) -> ApplyResourceChangeResponse {
        if self.stopped {
            return apply_error(stopped_diagnostic());
        }
        let Some(cfg) = self.config.as_ref().cloned() else {
            return apply_error(not_configured_diagnostic());
        };
        let Some(kind) = ResourceKind::parse(&req.type_name) else {
            return apply_error(unknown_resource_diagnostic(&req.type_name));
        };
        if let Err(err) =
            validate_state_free_of_raw_secrets(&req.prior_state, &AttributePath::root())
        {
            return apply_error(err.to_diagnostic());
        }
        if let Err(err) =
            validate_state_free_of_raw_secrets(&req.planned_state, &AttributePath::root())
        {
            return apply_error(err.to_diagnostic());
        }
        if let Err(err) = validate_state_free_of_raw_secrets(&req.config, &AttributePath::root()) {
            return apply_error(err.to_diagnostic());
        }

        // Destroy execution requires an exact planned delete reference with prune semantics.
        if req.planned_state.is_null() {
            return self.apply_destroy(&cfg, kind, &req.prior_state, &req.planned_private);
        }

        let schema = resource_schema(kind);
        let Some(planned_map) = req.planned_state.as_map() else {
            return apply_error(Diagnostic::error(
                DiagnosticCode::InvalidAttribute,
                "invalid planned state",
                "planned_state must be an object map or null",
                AttributePath::root(),
            ));
        };

        // Strip computed Unknown placeholders before validating user attributes.
        let mut user_attrs = BTreeMap::new();
        for attr in &schema.attributes {
            if !attr.computed
                && let Some(val) = planned_map.get(attr.name)
                && !val.is_null()
            {
                user_attrs.insert(attr.name.to_owned(), val.clone());
            }
        }
        if let Err(err) = validate_attributes_against_schema(
            &schema.attributes,
            &DynamicValue::Map(user_attrs.clone()),
            false,
        ) {
            return apply_error(err.to_diagnostic());
        }

        // Create (or immutable replacement) path.
        if req.prior_state.is_null() {
            let idem_key = match compute_apply_idempotency_key(
                &cfg.tenant_selector,
                kind,
                "create",
                &user_attrs,
            ) {
                Ok(k) => k,
                Err(err) => return apply_error(err.to_diagnostic()),
            };
            return match self.client.create_resource(
                &cfg.tenant_selector,
                kind,
                &user_attrs,
                &idem_key,
            ) {
                Ok(record) => finalize_apply_state(DynamicValue::Map(record.attributes)),
                Err(api_err) => apply_error(api_error_to_diagnostic(&api_err)),
            };
        }

        // Update path.
        let Some(prior_map) = req.prior_state.as_map() else {
            return apply_error(Diagnostic::error(
                DiagnosticCode::InvalidAttribute,
                "invalid prior state",
                "prior_state must be an object map or null",
                AttributePath::root(),
            ));
        };

        // Idempotent no-op reapply when user attributes are unchanged.
        let mut changed = false;
        for attr in &schema.attributes {
            if attr.computed {
                continue;
            }
            let prev = prior_map.get(attr.name).filter(|v| !v.is_null());
            let next = user_attrs.get(attr.name);
            if prev != next {
                changed = true;
                break;
            }
        }
        if !changed {
            return finalize_apply_state(req.prior_state.clone());
        }

        if kind.mutability() == ResourceMutability::ImmutableRevision {
            return apply_error(Diagnostic::error(
                DiagnosticCode::ImmutableMutation,
                "immutable revision cannot be updated in place",
                "immutable resources require replacement to create a new revision",
                AttributePath::root(),
            ));
        }

        let Some(resource_id) = prior_map
            .get(kind.id_attribute())
            .and_then(DynamicValue::as_str)
        else {
            return apply_error(Diagnostic::error(
                DiagnosticCode::InvalidAttribute,
                "missing resource ID in prior state",
                "cannot update resource without prior identifier",
                AttributePath::attribute(kind.id_attribute()),
            ));
        };
        let expected_cas = match prior_map
            .get("cas_version")
            .and_then(DynamicValue::as_i64)
            .and_then(|v| u64::try_from(v).ok())
        {
            Some(v) if v >= 1 => v,
            _ => {
                return apply_error(Diagnostic::error(
                    DiagnosticCode::InvalidAttribute,
                    "missing cas_version in prior state",
                    "compare-and-swap update requires a positive prior cas_version",
                    AttributePath::attribute("cas_version"),
                ));
            }
        };

        let idem_key = match compute_apply_idempotency_key(
            &cfg.tenant_selector,
            kind,
            &format!("update:{resource_id}:{expected_cas}"),
            &user_attrs,
        ) {
            Ok(k) => k,
            Err(err) => return apply_error(err.to_diagnostic()),
        };

        match self.client.update_resource(
            &cfg.tenant_selector,
            kind,
            resource_id,
            expected_cas,
            &user_attrs,
            &idem_key,
        ) {
            Ok(record) => finalize_apply_state(DynamicValue::Map(record.attributes)),
            Err(api_err) => apply_error(api_error_to_diagnostic(&api_err)),
        }
    }

    fn apply_destroy(
        &mut self,
        cfg: &ProviderConfig,
        kind: ResourceKind,
        prior_state: &DynamicValue,
        planned_private: &[u8],
    ) -> ApplyResourceChangeResponse {
        let Ok(plan_id) = std::str::from_utf8(planned_private) else {
            return apply_error(Diagnostic::error(
                DiagnosticCode::ApprovalRequired,
                "missing approved delete plan reference",
                "destructive delete requires an exact planned delete reference produced by PlanResourceChange",
                AttributePath::root(),
            ));
        };
        let Some(plan) = self.planned_delete_plans.get(plan_id).cloned() else {
            return apply_error(Diagnostic::error(
                DiagnosticCode::ApprovalRequired,
                "unknown delete plan reference",
                "destructive delete requires an exact planned delete reference produced by PlanResourceChange",
                AttributePath::root(),
            ));
        };

        let Some(prior_id) = prior_state
            .as_map()
            .and_then(|m| m.get(kind.id_attribute()))
            .and_then(DynamicValue::as_str)
        else {
            return apply_error(Diagnostic::error(
                DiagnosticCode::InvalidAttribute,
                "missing prior resource identifier",
                "prior state must contain the canonical resource identifier",
                AttributePath::attribute(kind.id_attribute()),
            ));
        };

        if plan.tenant_id != cfg.tenant_selector
            || plan.kind != kind
            || plan.resource_id != prior_id
        {
            return apply_error(Diagnostic::error(
                DiagnosticCode::ApprovalRequired,
                "delete plan binding mismatch",
                "delete plan does not match the configured tenant, resource type, and resource identifier",
                AttributePath::root(),
            ));
        }

        match self.client.delete_resource(&plan) {
            Ok(()) => {
                self.planned_delete_plans.remove(plan_id);
                ApplyResourceChangeResponse {
                    new_state: DynamicValue::Null,
                    diagnostics: Vec::new(),
                }
            }
            Err(api_err) => apply_error(api_error_to_diagnostic(&api_err)),
        }
    }

    /// Handle `ReadResource` (refresh + scope/revision/identity drift detection).
    #[must_use]
    pub fn read_resource(&self, req: &ReadResourceRequest) -> ReadResourceResponse {
        if self.stopped {
            return ReadResourceResponse {
                new_state: req.current_state.clone(),
                diagnostics: vec![stopped_diagnostic()],
            };
        }
        let Some(cfg) = self.config.as_ref() else {
            return ReadResourceResponse {
                new_state: req.current_state.clone(),
                diagnostics: vec![not_configured_diagnostic()],
            };
        };
        let Some(kind) = ResourceKind::parse(&req.type_name) else {
            return ReadResourceResponse {
                new_state: req.current_state.clone(),
                diagnostics: vec![unknown_resource_diagnostic(&req.type_name)],
            };
        };
        if let Err(err) =
            validate_state_free_of_raw_secrets(&req.current_state, &AttributePath::root())
        {
            return ReadResourceResponse {
                new_state: req.current_state.clone(),
                diagnostics: vec![err.to_diagnostic()],
            };
        }

        let Some(current_map) = req.current_state.as_map() else {
            return ReadResourceResponse {
                new_state: req.current_state.clone(),
                diagnostics: vec![Diagnostic::error(
                    DiagnosticCode::InvalidAttribute,
                    "invalid current state",
                    "current_state must be an object map",
                    AttributePath::root(),
                )],
            };
        };
        let Some(resource_id) = current_map
            .get(kind.id_attribute())
            .and_then(DynamicValue::as_str)
        else {
            return ReadResourceResponse {
                new_state: req.current_state.clone(),
                diagnostics: vec![Diagnostic::error(
                    DiagnosticCode::InvalidAttribute,
                    "missing resource identifier in current state",
                    "current_state must carry the resource identifier",
                    AttributePath::attribute(kind.id_attribute()),
                )],
            };
        };

        let remote = match self
            .client
            .read_resource(&cfg.tenant_selector, kind, resource_id)
        {
            Ok(Some(rec)) => rec,
            Ok(None) => {
                return ReadResourceResponse {
                    new_state: DynamicValue::Null,
                    diagnostics: vec![Diagnostic::warning(
                        DiagnosticCode::DriftDetected,
                        "remote resource deleted out of band",
                        format!(
                            "{} '{}' was removed outside OpenTofu and will be recreated on next apply",
                            kind.type_name(),
                            resource_id
                        ),
                        AttributePath::attribute(kind.id_attribute()),
                    )],
                };
            }
            Err(api_err) => {
                return ReadResourceResponse {
                    new_state: req.current_state.clone(),
                    diagnostics: vec![api_error_to_diagnostic(&api_err)],
                };
            }
        };

        let remote_val = DynamicValue::Map(remote.attributes.clone());
        if let Err(err) = validate_state_free_of_raw_secrets(&remote_val, &AttributePath::root()) {
            return ReadResourceResponse {
                new_state: req.current_state.clone(),
                diagnostics: vec![err.to_diagnostic()],
            };
        }

        let mut diagnostics = Vec::new();
        for drifted_attr in detect_drifted_attributes(current_map, &remote.attributes) {
            diagnostics.push(Diagnostic::warning(
                DiagnosticCode::DriftDetected,
                format!("remote drift detected on '{drifted_attr}'"),
                format!(
                    "{} '{}' diverged remotely on attribute '{drifted_attr}'",
                    kind.type_name(),
                    resource_id
                ),
                AttributePath::attribute(&drifted_attr),
            ));
        }

        ReadResourceResponse {
            new_state: remote_val,
            diagnostics,
        }
    }

    /// Handle `ImportResourceState` (`<resource_id>` or `<tenant_id>/<resource_id>`).
    #[must_use]
    pub fn import_resource_state(
        &self,
        req: &ImportResourceStateRequest,
    ) -> ImportResourceStateResponse {
        if self.stopped {
            return ImportResourceStateResponse {
                imported_resources: Vec::new(),
                diagnostics: vec![stopped_diagnostic()],
            };
        }
        let Some(cfg) = self.config.as_ref() else {
            return ImportResourceStateResponse {
                imported_resources: Vec::new(),
                diagnostics: vec![not_configured_diagnostic()],
            };
        };
        let Some(kind) = ResourceKind::parse(&req.type_name) else {
            return ImportResourceStateResponse {
                imported_resources: Vec::new(),
                diagnostics: vec![unknown_resource_diagnostic(&req.type_name)],
            };
        };

        let resource_id = match parse_import_id(&req.id, &cfg.tenant_selector) {
            Ok(id) => id,
            Err(diag) => {
                return ImportResourceStateResponse {
                    imported_resources: Vec::new(),
                    diagnostics: vec![diag],
                };
            }
        };

        let record = match self
            .client
            .read_resource(&cfg.tenant_selector, kind, resource_id)
        {
            Ok(Some(rec)) => rec,
            Ok(None) => {
                return ImportResourceStateResponse {
                    imported_resources: Vec::new(),
                    diagnostics: vec![Diagnostic::error(
                        DiagnosticCode::ResourceNotFound,
                        "resource not found for import",
                        format!(
                            "{} '{}' was not found in the configured tenant",
                            kind.type_name(),
                            resource_id
                        ),
                        AttributePath::root(),
                    )],
                };
            }
            Err(api_err) => {
                return ImportResourceStateResponse {
                    imported_resources: Vec::new(),
                    diagnostics: vec![api_error_to_diagnostic(&api_err)],
                };
            }
        };

        let state = DynamicValue::Map(record.attributes);
        if let Err(err) = validate_state_free_of_raw_secrets(&state, &AttributePath::root()) {
            return ImportResourceStateResponse {
                imported_resources: Vec::new(),
                diagnostics: vec![err.to_diagnostic()],
            };
        }

        ImportResourceStateResponse {
            imported_resources: vec![ImportedResource {
                type_name: kind.type_name().to_owned(),
                state,
            }],
            diagnostics: Vec::new(),
        }
    }

    /// Handle `UpgradeResourceState` (supports v0 -> v1 state normalization; rejects future versions).
    #[must_use]
    pub fn upgrade_resource_state(
        &self,
        req: &UpgradeResourceStateRequest,
    ) -> UpgradeResourceStateResponse {
        if self.stopped {
            return UpgradeResourceStateResponse {
                upgraded_state: DynamicValue::Null,
                diagnostics: vec![stopped_diagnostic()],
            };
        }
        let Some(kind) = ResourceKind::parse(&req.type_name) else {
            return UpgradeResourceStateResponse {
                upgraded_state: DynamicValue::Null,
                diagnostics: vec![unknown_resource_diagnostic(&req.type_name)],
            };
        };
        if let Err(err) = validate_state_free_of_raw_secrets(&req.raw_state, &AttributePath::root())
        {
            return UpgradeResourceStateResponse {
                upgraded_state: DynamicValue::Null,
                diagnostics: vec![err.to_diagnostic()],
            };
        }
        if req.version > CURRENT_RESOURCE_SCHEMA_VERSION {
            return UpgradeResourceStateResponse {
                upgraded_state: DynamicValue::Null,
                diagnostics: vec![Diagnostic::error(
                    DiagnosticCode::StateVersionUnsupported,
                    "unsupported future state schema version",
                    format!(
                        "{} state version {} exceeds current provider schema version {}",
                        kind.type_name(),
                        req.version,
                        CURRENT_RESOURCE_SCHEMA_VERSION
                    ),
                    AttributePath::root(),
                )],
            };
        }

        let Some(raw_map) = req.raw_state.as_map() else {
            return UpgradeResourceStateResponse {
                upgraded_state: DynamicValue::Null,
                diagnostics: vec![Diagnostic::error(
                    DiagnosticCode::InvalidAttribute,
                    "raw state must be an object map",
                    "UpgradeResourceState expects an object map state payload",
                    AttributePath::root(),
                )],
            };
        };

        let mut upgraded = raw_map.clone();
        if req.version == 0 {
            // Upgrade v0 generic `"id"` key into the canonical v1 resource ID attribute and
            // default missing `cas_version` to 1.
            if let Some(v0_id) = upgraded.remove("id")
                && !upgraded.contains_key(kind.id_attribute())
            {
                upgraded.insert(kind.id_attribute().to_owned(), v0_id);
            }
            if !upgraded.contains_key("cas_version") {
                upgraded.insert("cas_version".to_owned(), DynamicValue::Int(1));
            }
        }

        let upgraded_val = DynamicValue::Map(upgraded);
        let schema = resource_schema(kind);
        if let Err(err) =
            validate_attributes_against_schema(&schema.attributes, &upgraded_val, false)
        {
            return UpgradeResourceStateResponse {
                upgraded_state: DynamicValue::Null,
                diagnostics: vec![err.to_diagnostic()],
            };
        }

        UpgradeResourceStateResponse {
            upgraded_state: upgraded_val,
            diagnostics: Vec::new(),
        }
    }

    /// Handle `ReadDataSource`.
    #[must_use]
    pub fn read_data_source(&self, req: &ReadDataSourceRequest) -> ReadDataSourceResponse {
        if self.stopped {
            return ReadDataSourceResponse {
                state: DynamicValue::Null,
                diagnostics: vec![stopped_diagnostic()],
            };
        }
        let Some(cfg) = self.config.as_ref() else {
            return ReadDataSourceResponse {
                state: DynamicValue::Null,
                diagnostics: vec![not_configured_diagnostic()],
            };
        };
        let Some(kind) = DataSourceKind::parse(&req.type_name) else {
            return ReadDataSourceResponse {
                state: DynamicValue::Null,
                diagnostics: vec![unknown_data_source_diagnostic(&req.type_name)],
            };
        };

        let Some(query_map) = req.config.as_map() else {
            return ReadDataSourceResponse {
                state: DynamicValue::Null,
                diagnostics: vec![Diagnostic::error(
                    DiagnosticCode::InvalidAttribute,
                    "invalid data source config",
                    "data source config must be an object map",
                    AttributePath::root(),
                )],
            };
        };
        let schema = data_source_schema(kind);
        if let Err(err) = validate_attributes_against_schema(&schema.attributes, &req.config, false)
        {
            return ReadDataSourceResponse {
                state: DynamicValue::Null,
                diagnostics: vec![err.to_diagnostic()],
            };
        }

        match self
            .client
            .read_data_source(&cfg.tenant_selector, kind, query_map)
        {
            Ok(result_map) => {
                let state = DynamicValue::Map(result_map);
                if let Err(err) = validate_state_free_of_raw_secrets(&state, &AttributePath::root())
                {
                    return ReadDataSourceResponse {
                        state: DynamicValue::Null,
                        diagnostics: vec![err.to_diagnostic()],
                    };
                }
                ReadDataSourceResponse {
                    state,
                    diagnostics: Vec::new(),
                }
            }
            Err(api_err) => ReadDataSourceResponse {
                state: DynamicValue::Null,
                diagnostics: vec![api_error_to_diagnostic(&api_err)],
            },
        }
    }

    /// Handle `StopProvider` cancellation.
    pub fn stop_provider(&mut self, _req: &StopProviderRequest) -> StopProviderResponse {
        self.stopped = true;
        self.health.mark_stopped();
        self.planned_delete_plans.clear();
        StopProviderResponse { error: None }
    }
}

fn finalize_apply_state(state: DynamicValue) -> ApplyResourceChangeResponse {
    if let Err(err) = validate_state_free_of_raw_secrets(&state, &AttributePath::root()) {
        return apply_error(err.to_diagnostic());
    }
    ApplyResourceChangeResponse {
        new_state: state,
        diagnostics: Vec::new(),
    }
}

fn plan_error(diag: Diagnostic) -> PlanResourceChangeResponse {
    PlanResourceChangeResponse {
        planned_state: DynamicValue::Null,
        requires_replace: Vec::new(),
        planned_private: Vec::new(),
        diagnostics: vec![diag],
    }
}

fn apply_error(diag: Diagnostic) -> ApplyResourceChangeResponse {
    ApplyResourceChangeResponse {
        new_state: DynamicValue::Null,
        diagnostics: vec![diag],
    }
}

fn stopped_diagnostic() -> Diagnostic {
    Diagnostic::error(
        DiagnosticCode::ProviderStopped,
        "provider stopped",
        "provider execution was cancelled via StopProvider",
        AttributePath::root(),
    )
}

fn not_configured_diagnostic() -> Diagnostic {
    Diagnostic::error(
        DiagnosticCode::ProviderNotConfigured,
        "provider not configured",
        "ConfigureProvider must succeed before invoking resource or data-source RPCs",
        AttributePath::root(),
    )
}

fn unknown_resource_diagnostic(type_name: &str) -> Diagnostic {
    Diagnostic::error(
        DiagnosticCode::UnknownResourceType,
        "unknown resource type",
        format!("resource type '{type_name}' is not supported by the Munio provider"),
        AttributePath::root(),
    )
}

fn unknown_data_source_diagnostic(type_name: &str) -> Diagnostic {
    Diagnostic::error(
        DiagnosticCode::UnknownDataSource,
        "unknown data source type",
        format!("data source type '{type_name}' is not supported by the Munio provider"),
        AttributePath::root(),
    )
}

fn api_error_to_diagnostic(err: &PublicApiError) -> Diagnostic {
    match err {
        PublicApiError::NotFound => Diagnostic::error(
            DiagnosticCode::ResourceNotFound,
            "resource not found",
            "requested resource does not exist in the configured tenant",
            AttributePath::root(),
        ),
        PublicApiError::CasConflict { expected, actual } => Diagnostic::error(
            DiagnosticCode::CasConflict,
            "compare-and-swap version conflict",
            format!("expected cas_version {expected} but remote resource is at version {actual}"),
            AttributePath::attribute("cas_version"),
        ),
        PublicApiError::ImmutableResource => Diagnostic::error(
            DiagnosticCode::ImmutableMutation,
            "immutable revision cannot be modified in place",
            "create a new revision instead of mutating an existing immutable revision",
            AttributePath::root(),
        ),
        PublicApiError::ApprovalRequired { plan_id, reason } => Diagnostic::error(
            DiagnosticCode::ApprovalRequired,
            format!("plan '{plan_id}' requires external hardware approval"),
            reason,
            AttributePath::attribute("approval_ref"),
        ),
        PublicApiError::ClinicalSafetyBlocked { plan_id, reason } => Diagnostic::error(
            DiagnosticCode::ClinicalSafetyBlocked,
            format!("plan '{plan_id}' blocked by clinical safety policy"),
            reason,
            AttributePath::attribute("clinical_safety_clearance_ref"),
        ),
        PublicApiError::CryptoFloorUnsupported(detail) => Diagnostic::error(
            DiagnosticCode::CryptoFloorRefused,
            "server refused configured cryptographic floor",
            detail,
            AttributePath::attribute("crypto_floor"),
        ),
        PublicApiError::InvalidRequest(detail) => Diagnostic::error(
            DiagnosticCode::InvalidAttribute,
            "public API rejected request",
            detail,
            AttributePath::root(),
        ),
        PublicApiError::Transport(detail) => Diagnostic::error(
            DiagnosticCode::TransportError,
            "public API transport error",
            detail,
            AttributePath::root(),
        ),
    }
}

fn deterministic_plan_id(
    tenant: &TenantId,
    kind: ResourceKind,
    resource_id: &str,
    operation: &str,
) -> String {
    let payload = format!(
        "munio:tofu:{operation}:{tenant}:{}:{resource_id}",
        kind.type_name()
    );
    let hex = try_sha256(payload.as_bytes())
        .map(|d| d.to_hex())
        .unwrap_or_else(|_| "0000000000000000".to_owned());
    let prefix = hex.get(..16).unwrap_or("0000000000000000");
    format!("tofu-{operation}-{prefix}")
}

fn compute_apply_idempotency_key(
    tenant: &TenantId,
    kind: ResourceKind,
    operation: &str,
    attrs: &BTreeMap<String, DynamicValue>,
) -> Result<String, ProviderError> {
    let canonical = DynamicValue::Map(attrs.clone()).to_canonical_json()?;
    let payload = format!(
        "munio:tofu:idem:{operation}:{tenant}:{}:{canonical}",
        kind.type_name()
    );
    let digest = try_sha256(payload.as_bytes())
        .map_err(|_| ProviderError::ProtocolFraming("idempotency digest failed"))?;
    Ok(digest.to_hex())
}

fn detect_drifted_attributes(
    local: &BTreeMap<String, DynamicValue>,
    remote: &BTreeMap<String, DynamicValue>,
) -> Vec<String> {
    let mut keys = BTreeSet::new();
    for k in local.keys() {
        keys.insert(k.as_str());
    }
    for k in remote.keys() {
        keys.insert(k.as_str());
    }
    let mut drifted = Vec::new();
    for k in keys {
        if local.get(k) != remote.get(k) {
            drifted.push(k.to_owned());
        }
    }
    drifted
}

fn parse_import_id<'a>(raw: &'a str, configured_tenant: &TenantId) -> Result<&'a str, Diagnostic> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(Diagnostic::error(
            DiagnosticCode::InvalidAttribute,
            "empty import identifier",
            "import id must be '<resource_id>' or '<tenant_id>/<resource_id>'",
            AttributePath::root(),
        ));
    }
    if let Some((tenant_part, resource_part)) = trimmed.split_once('/') {
        if resource_part.is_empty() || resource_part.contains('/') {
            return Err(Diagnostic::error(
                DiagnosticCode::InvalidAttribute,
                "malformed import identifier",
                "import id must contain exactly '<tenant_id>/<resource_id>'",
                AttributePath::root(),
            ));
        }
        let parsed_tenant = TenantId::parse(tenant_part).map_err(|_| {
            Diagnostic::error(
                DiagnosticCode::InvalidAttribute,
                "invalid tenant UUID in import identifier",
                "tenant prefix in import id must be a canonical lowercase UUID",
                AttributePath::root(),
            )
        })?;
        if &parsed_tenant != configured_tenant {
            return Err(Diagnostic::error(
                DiagnosticCode::InvalidConfig,
                "cross-tenant import refused",
                "import tenant prefix does not match configured provider tenant_selector",
                AttributePath::attribute("tenant_selector"),
            ));
        }
        Ok(resource_part)
    } else {
        Ok(trimmed)
    }
}
