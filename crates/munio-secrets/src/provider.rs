//! Provider-agnostic [`SecretsProvider`] trait, transport-agnostic `OpenBaoProvider`, separately
//! qualified `VaultCompatProvider`, and strictly offline `OfflineLocalProvider`.

use std::collections::{BTreeMap, BTreeSet};

use munio_contracts::mcj1::JsonValue;

use crate::auth::WorkloadCallerContext;
use crate::error::SecretsError;
use crate::health::{CustodyHealthReport, CustodyHealthState};
use crate::pki::{IssuedLeafCertMetadata, PkiCsrRequest, PkiIssuancePolicy};
use crate::reference::{SecretMaterial, SecretProviderKind, SecretPurpose, SecretRef};

/// Provider-agnostic boundary for custody health, secret resolution, and short-lived transport
/// PKI issuance.
pub trait SecretsProvider {
    /// Concrete custody provider kind implemented by this adapter.
    fn provider_kind(&self) -> SecretProviderKind;

    /// Query the explicit operational health report of the backing custody provider.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::TransportFailure`] or [`SecretsError::ProviderNotQualified`] if
    /// health cannot be queried or decoded.
    fn health(&self) -> Result<CustodyHealthReport, SecretsError>;

    /// Resolve a metadata-only [`SecretRef`] into drop-scrubbed [`SecretMaterial`] after enforcing
    /// provider health, caller lease validity, custody domain, tenant isolation, and path prefix
    /// authorization.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError`] fail-closed on any health, auth, tenant, path, provider, or
    /// transport error.
    fn resolve_secret(
        &self,
        caller: &WorkloadCallerContext,
        secret_ref: &SecretRef,
        now_secs: u64,
    ) -> Result<SecretMaterial, SecretsError>;

    /// Issue a short-lived transport leaf certificate from a workload-generated CSR after
    /// enforcing provider health, caller lease and tenant scope, and [`PkiIssuancePolicy`].
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError`] fail-closed on any health, auth, PKI policy, offline refusal, or
    /// transport error.
    fn issue_leaf_certificate(
        &self,
        caller: &WorkloadCallerContext,
        policy: &PkiIssuancePolicy,
        request: &PkiCsrRequest,
        now_secs: u64,
    ) -> Result<IssuedLeafCertMetadata, SecretsError>;
}

/// Transport-agnostic JSON API channel used by [`OpenBaoProvider`] and [`VaultCompatProvider`].
///
/// Keeping HTTP/TLS transport behind this narrow trait keeps `munio-secrets` completely IO-free
/// and deterministic in unit and mutation tests.
pub trait OpenBaoTransport {
    /// Perform an authenticated GET request against a canonical API path.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::TransportFailure`] or [`SecretsError::NotFound`] on transport or
    /// backend failure.
    fn get(&self, path: &str) -> Result<JsonValue, SecretsError>;

    /// Perform an authenticated POST request with a canonical MCJ-1 JSON body.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::TransportFailure`] or [`SecretsError::NotFound`] on transport or
    /// backend failure.
    fn post(&self, path: &str, body: &JsonValue) -> Result<JsonValue, SecretsError>;
}

/// Qualification record for the primary OpenBao provider adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenBaoQualification {
    /// Qualified OpenBao server version string.
    pub openbao_version: String,
    /// Seal cluster identifier reported in health diagnostics.
    pub seal_cluster_id: String,
    /// Whether API compatibility checks passed for this OpenBao version.
    pub api_compat_verified: bool,
}

impl OpenBaoQualification {
    /// Validate OpenBao qualification metadata fail-closed.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::ProviderNotQualified`] if qualification is incomplete.
    pub fn validate(&self) -> Result<(), SecretsError> {
        if self.openbao_version.is_empty() || self.seal_cluster_id.is_empty() {
            return Err(SecretsError::ProviderNotQualified(
                "OpenBao qualification requires non-empty version and seal_cluster_id",
            ));
        }
        if !self.api_compat_verified {
            return Err(SecretsError::ProviderNotQualified(
                "OpenBao API compatibility has not been verified",
            ));
        }
        Ok(())
    }
}

/// Primary OpenBao custody provider adapter operating over [`OpenBaoTransport`].
pub struct OpenBaoProvider<T> {
    transport: T,
    qualification: OpenBaoQualification,
}

impl<T: OpenBaoTransport> OpenBaoProvider<T> {
    /// Construct a qualified OpenBao provider adapter.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::ProviderNotQualified`] if `qualification` is invalid.
    pub fn new(transport: T, qualification: OpenBaoQualification) -> Result<Self, SecretsError> {
        qualification.validate()?;
        Ok(Self {
            transport,
            qualification,
        })
    }

    /// Qualification record backing this adapter.
    #[must_use]
    pub const fn qualification(&self) -> &OpenBaoQualification {
        &self.qualification
    }
}

impl<T: OpenBaoTransport> SecretsProvider for OpenBaoProvider<T> {
    fn provider_kind(&self) -> SecretProviderKind {
        SecretProviderKind::OpenBao
    }

    fn health(&self) -> Result<CustodyHealthReport, SecretsError> {
        fetch_transport_health(
            &self.transport,
            SecretProviderKind::OpenBao,
            &self.qualification.seal_cluster_id,
        )
    }

    fn resolve_secret(
        &self,
        caller: &WorkloadCallerContext,
        secret_ref: &SecretRef,
        now_secs: u64,
    ) -> Result<SecretMaterial, SecretsError> {
        resolve_via_transport(
            &self.transport,
            SecretProviderKind::OpenBao,
            &self.qualification.seal_cluster_id,
            caller,
            secret_ref,
            now_secs,
        )
    }

    fn issue_leaf_certificate(
        &self,
        caller: &WorkloadCallerContext,
        policy: &PkiIssuancePolicy,
        request: &PkiCsrRequest,
        now_secs: u64,
    ) -> Result<IssuedLeafCertMetadata, SecretsError> {
        issue_leaf_via_transport(
            &self.transport,
            SecretProviderKind::OpenBao,
            &self.qualification.seal_cluster_id,
            caller,
            policy,
            request,
            now_secs,
        )
    }
}

/// Separate qualification record for Vault-compatible providers.
///
/// Compatibility with OpenBao is never assumed; each capability must be explicitly qualified
/// against the target Vault-compatible server version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultCompatQualification {
    /// Qualified Vault-compatible server version string.
    pub vendor_version: String,
    /// Seal cluster identifier reported in health diagnostics.
    pub seal_cluster_id: String,
    /// Whether KV/secret resolution compatibility was independently tested.
    pub secret_api_qualified: bool,
    /// Whether PKI CSR signing compatibility was independently tested.
    pub pki_api_qualified: bool,
    /// Whether transit/storage key wrapping compatibility was independently tested.
    pub storage_api_qualified: bool,
}

impl VaultCompatQualification {
    /// Validate baseline Vault-compat qualification metadata.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::ProviderNotQualified`] if version, cluster ID, or secret API
    /// qualification is missing.
    pub fn validate(&self) -> Result<(), SecretsError> {
        if self.vendor_version.is_empty() || self.seal_cluster_id.is_empty() {
            return Err(SecretsError::ProviderNotQualified(
                "Vault-compat qualification requires non-empty vendor_version and seal_cluster_id",
            ));
        }
        if !self.secret_api_qualified {
            return Err(SecretsError::ProviderNotQualified(
                "Vault-compat secret API has not been separately qualified",
            ));
        }
        Ok(())
    }
}

/// Separately qualified Vault-compatible custody adapter.
pub struct VaultCompatProvider<T> {
    transport: T,
    qualification: VaultCompatQualification,
}

impl<T: OpenBaoTransport> VaultCompatProvider<T> {
    /// Construct a separately qualified Vault-compatible adapter.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::ProviderNotQualified`] if baseline qualification fails.
    pub fn new(
        transport: T,
        qualification: VaultCompatQualification,
    ) -> Result<Self, SecretsError> {
        qualification.validate()?;
        Ok(Self {
            transport,
            qualification,
        })
    }

    /// Separate qualification record for this Vault-compatible adapter.
    #[must_use]
    pub const fn qualification(&self) -> &VaultCompatQualification {
        &self.qualification
    }
}

impl<T: OpenBaoTransport> SecretsProvider for VaultCompatProvider<T> {
    fn provider_kind(&self) -> SecretProviderKind {
        SecretProviderKind::VaultCompat
    }

    fn health(&self) -> Result<CustodyHealthReport, SecretsError> {
        fetch_transport_health(
            &self.transport,
            SecretProviderKind::VaultCompat,
            &self.qualification.seal_cluster_id,
        )
    }

    fn resolve_secret(
        &self,
        caller: &WorkloadCallerContext,
        secret_ref: &SecretRef,
        now_secs: u64,
    ) -> Result<SecretMaterial, SecretsError> {
        resolve_via_transport(
            &self.transport,
            SecretProviderKind::VaultCompat,
            &self.qualification.seal_cluster_id,
            caller,
            secret_ref,
            now_secs,
        )
    }

    fn issue_leaf_certificate(
        &self,
        caller: &WorkloadCallerContext,
        policy: &PkiIssuancePolicy,
        request: &PkiCsrRequest,
        now_secs: u64,
    ) -> Result<IssuedLeafCertMetadata, SecretsError> {
        if !self.qualification.pki_api_qualified {
            return Err(SecretsError::ProviderNotQualified(
                "Vault-compat PKI CSR issuance has not been separately qualified",
            ));
        }
        issue_leaf_via_transport(
            &self.transport,
            SecretProviderKind::VaultCompat,
            &self.qualification.seal_cluster_id,
            caller,
            policy,
            request,
            now_secs,
        )
    }
}

/// Strictly offline preprovisioned custody adapter for self-mode and air-gapped workflows.
///
/// Never performs network calls, rejects references targeting online providers, and refuses online
/// PKI issuance with [`SecretsError::OfflineCallForbidden`].
pub struct OfflineLocalProvider {
    seal_cluster_id: String,
    health_state: CustodyHealthState,
    secrets: BTreeMap<SecretRef, SecretMaterial>,
}

impl OfflineLocalProvider {
    /// Construct an offline custody provider with preprovisioned local secrets.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::InvalidSecretRef`] if `seal_cluster_id` is empty.
    pub fn new(
        seal_cluster_id: impl Into<String>,
        health_state: CustodyHealthState,
    ) -> Result<Self, SecretsError> {
        let seal_cluster_id = seal_cluster_id.into();
        if seal_cluster_id.is_empty() {
            return Err(SecretsError::InvalidSecretRef(
                "offline seal_cluster_id must not be empty",
            ));
        }
        Ok(Self {
            seal_cluster_id,
            health_state,
            secrets: BTreeMap::new(),
        })
    }

    /// Preprovision a local offline secret reference.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::OfflineCallForbidden`] if `secret_ref` targets an online provider.
    pub fn insert_preprovisioned(
        &mut self,
        secret_ref: SecretRef,
        material: SecretMaterial,
    ) -> Result<(), SecretsError> {
        if secret_ref.provider() != SecretProviderKind::OfflineLocal {
            return Err(SecretsError::OfflineCallForbidden(
                "offline custody accepts only offline-local secret references",
            ));
        }
        self.secrets.insert(secret_ref, material);
        Ok(())
    }

    /// Update the reported offline custody health state.
    pub const fn set_health_state(&mut self, state: CustodyHealthState) {
        self.health_state = state;
    }
}

impl SecretsProvider for OfflineLocalProvider {
    fn provider_kind(&self) -> SecretProviderKind {
        SecretProviderKind::OfflineLocal
    }

    fn health(&self) -> Result<CustodyHealthReport, SecretsError> {
        let mut affected = BTreeSet::new();
        if !self.health_state.allows_new_secret_work() {
            affected.insert(String::from("offline-secret-resolution"));
        }
        CustodyHealthReport::new(
            SecretProviderKind::OfflineLocal,
            self.health_state,
            affected,
            self.seal_cluster_id.clone(),
            "offline local preprovisioned custody",
        )
    }

    fn resolve_secret(
        &self,
        caller: &WorkloadCallerContext,
        secret_ref: &SecretRef,
        now_secs: u64,
    ) -> Result<SecretMaterial, SecretsError> {
        if secret_ref.provider() != SecretProviderKind::OfflineLocal {
            return Err(SecretsError::OfflineCallForbidden(
                "offline custody refuses online provider secret references",
            ));
        }
        self.health_state.require_operational()?;
        caller.enforce_access(secret_ref, now_secs)?;
        let stored = self.secrets.get(secret_ref).ok_or(SecretsError::NotFound)?;
        SecretMaterial::new(stored.expose_bytes().to_vec())
    }

    fn issue_leaf_certificate(
        &self,
        _caller: &WorkloadCallerContext,
        _policy: &PkiIssuancePolicy,
        _request: &PkiCsrRequest,
        _now_secs: u64,
    ) -> Result<IssuedLeafCertMetadata, SecretsError> {
        Err(SecretsError::OfflineCallForbidden(
            "offline custody cannot perform online PKI leaf issuance",
        ))
    }
}

fn fetch_transport_health<T: OpenBaoTransport>(
    transport: &T,
    provider: SecretProviderKind,
    seal_cluster_id: &str,
) -> Result<CustodyHealthReport, SecretsError> {
    let payload = transport.get("/v1/sys/health")?;
    let JsonValue::Object(map) = payload else {
        return Err(SecretsError::TransportFailure(
            "health response must be a JSON object",
        ));
    };
    let state = match map.get("state") {
        Some(JsonValue::String(raw)) => parse_health_state(raw)?,
        _ => {
            return Err(SecretsError::TransportFailure(
                "health response missing string field `state`",
            ));
        }
    };
    let detail = match map.get("detail") {
        Some(JsonValue::String(raw)) => raw.clone(),
        _ => String::from(state.as_str()),
    };
    let mut affected = BTreeSet::new();
    if let Some(JsonValue::Array(items)) = map.get("affected_capabilities") {
        for item in items {
            if let JsonValue::String(cap) = item {
                affected.insert(cap.clone());
            }
        }
    }
    CustodyHealthReport::new(provider, state, affected, seal_cluster_id, detail)
}

fn parse_health_state(raw: &str) -> Result<CustodyHealthState, SecretsError> {
    match raw {
        "sealed" => Ok(CustodyHealthState::Sealed),
        "unsealed" => Ok(CustodyHealthState::Unsealed),
        "degraded" => Ok(CustodyHealthState::Degraded),
        "renewal-at-risk" => Ok(CustodyHealthState::RenewalAtRisk),
        "expired" => Ok(CustodyHealthState::Expired),
        "recovery-required" => Ok(CustodyHealthState::RecoveryRequired),
        _ => Err(SecretsError::TransportFailure(
            "unrecognized custody health state",
        )),
    }
}

fn resolve_via_transport<T: OpenBaoTransport>(
    transport: &T,
    expected_provider: SecretProviderKind,
    seal_cluster_id: &str,
    caller: &WorkloadCallerContext,
    secret_ref: &SecretRef,
    now_secs: u64,
) -> Result<SecretMaterial, SecretsError> {
    if secret_ref.provider() != expected_provider {
        return Err(SecretsError::InvalidSecretRef(
            "secret reference provider does not match target adapter",
        ));
    }
    let health = fetch_transport_health(transport, expected_provider, seal_cluster_id)?;
    health.state().require_operational()?;
    caller.enforce_access(secret_ref, now_secs)?;

    let mut api_path = format!(
        "/v1/tenants/{}/{}/{}",
        secret_ref.tenant_id(),
        secret_ref.purpose(),
        secret_ref.path()
    );
    if let Some(version) = secret_ref.version() {
        api_path.push_str(&format!("?version={version}"));
    }
    let response = transport.get(&api_path)?;
    let JsonValue::Object(root) = response else {
        return Err(SecretsError::TransportFailure(
            "secret resolution response must be a JSON object",
        ));
    };
    let Some(JsonValue::Object(data)) = root.get("data") else {
        return Err(SecretsError::TransportFailure(
            "secret resolution response missing object field `data`",
        ));
    };
    let Some(JsonValue::String(secret_utf8)) = data.get("secret") else {
        return Err(SecretsError::TransportFailure(
            "secret resolution response missing string field `data.secret`",
        ));
    };
    SecretMaterial::new(secret_utf8.as_bytes().to_vec())
}

fn issue_leaf_via_transport<T: OpenBaoTransport>(
    transport: &T,
    expected_provider: SecretProviderKind,
    seal_cluster_id: &str,
    caller: &WorkloadCallerContext,
    policy: &PkiIssuancePolicy,
    request: &PkiCsrRequest,
    now_secs: u64,
) -> Result<IssuedLeafCertMetadata, SecretsError> {
    let health = fetch_transport_health(transport, expected_provider, seal_cluster_id)?;
    health.state().require_operational()?;
    let pki_ref = SecretRef::new(
        expected_provider,
        request.tenant_id.clone(),
        SecretPurpose::TransportPki,
        "pki/leaf-sign",
        None,
    )?;
    caller.enforce_access(&pki_ref, now_secs)?;
    let _parsed_svid = policy.validate_csr(request)?;

    let mut body = BTreeMap::new();
    body.insert(
        String::from("tenant_id"),
        JsonValue::String(request.tenant_id.to_string()),
    );
    body.insert(
        String::from("spiffe_uri"),
        JsonValue::String(request.spiffe_uri.clone()),
    );
    body.insert(
        String::from("ttl_secs"),
        JsonValue::Int(i64::try_from(request.requested_ttl_secs).map_err(|_| {
            SecretsError::PkiConstraintViolation("requested TTL exceeds MCJ-1 integer range")
        })?),
    );
    body.insert(
        String::from("public_key_sha256"),
        JsonValue::String(request.public_key_fingerprint.to_hex()),
    );
    let ekus_json = request
        .requested_ekus
        .iter()
        .map(|eku| JsonValue::String(String::from(eku.as_str())))
        .collect();
    body.insert(String::from("ekus"), JsonValue::Array(ekus_json));

    let api_path = format!("/v1/tenants/{}/pki/sign", request.tenant_id);
    let response = transport.post(&api_path, &JsonValue::Object(body))?;
    let JsonValue::Object(root) = response else {
        return Err(SecretsError::TransportFailure(
            "PKI sign response must be a JSON object",
        ));
    };
    let Some(JsonValue::String(serial)) = root.get("serial_number") else {
        return Err(SecretsError::TransportFailure(
            "PKI sign response missing string field `serial_number`",
        ));
    };
    let Some(JsonValue::Int(epoch_raw)) = root.get("trust_bundle_epoch") else {
        return Err(SecretsError::TransportFailure(
            "PKI sign response missing integer field `trust_bundle_epoch`",
        ));
    };
    let trust_bundle_epoch = u64::try_from(*epoch_raw).map_err(|_| {
        SecretsError::TransportFailure("PKI sign response `trust_bundle_epoch` must be positive")
    })?;
    let granted_ttl = match root.get("ttl_secs") {
        Some(JsonValue::Int(raw)) => u64::try_from(*raw).map_err(|_| {
            SecretsError::TransportFailure("PKI sign response `ttl_secs` must be positive")
        })?,
        None => request.requested_ttl_secs,
        Some(_) => {
            return Err(SecretsError::TransportFailure(
                "PKI sign response `ttl_secs` must be an integer",
            ));
        }
    };
    if granted_ttl > policy.max_leaf_ttl_secs() {
        return Err(SecretsError::PkiConstraintViolation(
            "issuer granted leaf TTL exceeding policy ceiling",
        ));
    }
    IssuedLeafCertMetadata::new(
        serial.clone(),
        request.tenant_id.clone(),
        request.spiffe_uri.clone(),
        request.requested_ekus.clone(),
        trust_bundle_epoch,
        now_secs,
        granted_ttl,
    )
}
