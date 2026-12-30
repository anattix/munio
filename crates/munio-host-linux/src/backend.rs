//! Linux [`HostStepBackend`] implementation over an injectable [`LinuxSystemOps`] port with
//! fail-closed Linux backend narrowing, defense-in-depth confinement, deadline/cancellation
//! enforcement, and domain-separated canonical MCJ-1 evidence hashing.

use std::collections::BTreeMap;

use munio_contracts::digest::{DomainTag, Sha512Digest};
use munio_contracts::mcj1::JsonValue;
use munio_execution::host_ipc::{HOST_IPC_PROTOCOL_VERSION, HostStepOutcome};
use munio_host::{
    ApplyPolicySettingCommand, FactScope, FileOperation, HostCommandPolicy, HostError,
    HostEvidenceHasher, HostFilePath, HostStepBackend, HostStepExecutionContext,
    HostStepExecutionOutput, ManageFileCommand, ManagePackageCommand, ManageServiceCommand,
    PackageManagerKind, PackageOperation, PolicyBackendKind, PostconditionCheckKind,
    ScheduleRebootCommand, ServiceManagerKind, TypedHostCommand, VerifiedHostStep,
    VerifyPostconditionCommand, is_protected_package_name, is_protected_policy_setting_key,
    is_protected_service_name,
};

use crate::confinement::{
    ResolvedLinuxPath, resolve_managed_linux_path, sysctl_key_to_proc_sys_components,
    validate_linux_file_mode_bits, validate_linux_posix_identifier,
};
use crate::error::{DETAIL_CODE_LINUX_SYSTEM_OP_FAILED, LinuxHostError};
use crate::facts::{LinuxHostFactsInput, build_facts_evidence_json};

/// Domain separation tag for canonical MCJ-1 execution evidence hashes produced by
/// `munio-host-linux`.
///
/// The canonical MCJ-1 envelope binds `version` ([`HOST_IPC_PROTOCOL_VERSION`]), `platform`
/// (`"linux"`), `request_id`, `tenant_id`, `operation_id`, `step_id`, `target_id`,
/// `adapter_host_id`, `executor_id`, `lease_id`, `plan_digest`, `action`, `outcome`, optional
/// `detail_code`, and `payload`—matching the execution-binding tuple enforced by
/// `munio_host::HostAdapterServer` while remaining domain-separated from server-synthesized
/// refusal evidence (`munio_contracts::digest::DOMAIN_HOST_REFUSAL_EVIDENCE_SHA512`).
pub const DOMAIN_HOST_LINUX_EVIDENCE_SHA512: &[u8] = b"munio:host-linux:evidence:mcj1:sha512:v1\0";

/// Construct the validated [`DomainTag`] for [`DOMAIN_HOST_LINUX_EVIDENCE_SHA512`].
///
/// # Errors
///
/// Returns [`LinuxHostError::EvidenceHash`] if the tag ever fails [`DomainTag::new`].
pub fn domain_host_linux_evidence_sha512() -> Result<DomainTag<'static>, LinuxHostError> {
    DomainTag::new(DOMAIN_HOST_LINUX_EVIDENCE_SHA512).map_err(|_| {
        LinuxHostError::EvidenceHash("invalid Linux host evidence domain separation tag")
    })
}

/// Narrowed set of [`PolicyBackendKind`] variants admitted on Linux hosts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LinuxPolicyBackend {
    /// Linux kernel `/proc/sys` `sysctl` parameter.
    Sysctl,
    /// Linux PAM declarative setting.
    Pam,
    /// Linux `systemd` unit drop-in setting.
    SystemdUnit,
    /// Linux host firewall rule (`nftables` / `iptables`).
    FirewallRule,
    /// Linux kernel audit subsystem (`auditd`) rule.
    AuditRule,
}

impl LinuxPolicyBackend {
    /// Narrow a platform-neutral [`PolicyBackendKind`] into a supported Linux backend.
    ///
    /// # Errors
    ///
    /// Returns [`LinuxHostError::UnsupportedPolicyBackend`] for non-Linux backends
    /// ([`PolicyBackendKind::Registry`], [`PolicyBackendKind::Defaults`]).
    pub const fn try_from_kind(kind: PolicyBackendKind) -> Result<Self, LinuxHostError> {
        match kind {
            PolicyBackendKind::Sysctl => Ok(Self::Sysctl),
            PolicyBackendKind::Pam => Ok(Self::Pam),
            PolicyBackendKind::SystemdUnit => Ok(Self::SystemdUnit),
            PolicyBackendKind::FirewallRule => Ok(Self::FirewallRule),
            PolicyBackendKind::AuditRule => Ok(Self::AuditRule),
            PolicyBackendKind::Registry => Err(LinuxHostError::UnsupportedPolicyBackend(
                "Windows registry policy backend is unsupported on Linux",
            )),
            PolicyBackendKind::Defaults => Err(LinuxHostError::UnsupportedPolicyBackend(
                "macOS defaults policy backend is unsupported on Linux",
            )),
        }
    }

    /// Canonical wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sysctl => "sysctl",
            Self::Pam => "pam",
            Self::SystemdUnit => "systemd-unit",
            Self::FirewallRule => "firewall-rule",
            Self::AuditRule => "audit-rule",
        }
    }
}

/// Narrowed set of [`ServiceManagerKind`] variants admitted on Linux hosts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LinuxServiceManager {
    /// Platform default Linux service manager (`systemd` or `openrc`).
    Default,
    /// Linux `systemd`.
    Systemd,
    /// Linux `OpenRC`.
    OpenRc,
}

impl LinuxServiceManager {
    /// Narrow a platform-neutral [`ServiceManagerKind`] into a supported Linux service manager.
    ///
    /// # Errors
    ///
    /// Returns [`LinuxHostError::UnsupportedServiceManager`] for non-Linux service managers
    /// ([`ServiceManagerKind::WindowsScm`], [`ServiceManagerKind::Launchd`]).
    pub const fn try_from_kind(kind: ServiceManagerKind) -> Result<Self, LinuxHostError> {
        match kind {
            ServiceManagerKind::Default => Ok(Self::Default),
            ServiceManagerKind::Systemd => Ok(Self::Systemd),
            ServiceManagerKind::OpenRc => Ok(Self::OpenRc),
            ServiceManagerKind::WindowsScm => Err(LinuxHostError::UnsupportedServiceManager(
                "Windows Service Control Manager is unsupported on Linux",
            )),
            ServiceManagerKind::Launchd => Err(LinuxHostError::UnsupportedServiceManager(
                "macOS launchd is unsupported on Linux",
            )),
        }
    }

    /// Canonical wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Systemd => "systemd",
            Self::OpenRc => "openrc",
        }
    }
}

/// Narrowed set of [`PackageManagerKind`] variants admitted on Linux hosts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LinuxPackageManager {
    /// Platform default native Linux package manager.
    Default,
    /// Debian/Ubuntu `apt`.
    Apt,
    /// Fedora/RHEL `dnf`.
    Dnf,
    /// Direct `rpm` transaction.
    Rpm,
    /// Alpine `apk`.
    Apk,
}

impl LinuxPackageManager {
    /// Narrow a platform-neutral [`PackageManagerKind`] into a supported Linux package manager.
    ///
    /// # Errors
    ///
    /// Returns [`LinuxHostError::UnsupportedPackageManager`] for non-Linux package managers
    /// (`winget`, `msi`, `pkg`, `homebrew`).
    pub const fn try_from_kind(kind: PackageManagerKind) -> Result<Self, LinuxHostError> {
        match kind {
            PackageManagerKind::Default => Ok(Self::Default),
            PackageManagerKind::Apt => Ok(Self::Apt),
            PackageManagerKind::Dnf => Ok(Self::Dnf),
            PackageManagerKind::Rpm => Ok(Self::Rpm),
            PackageManagerKind::Apk => Ok(Self::Apk),
            PackageManagerKind::Winget => Err(LinuxHostError::UnsupportedPackageManager(
                "winget package manager is unsupported on Linux",
            )),
            PackageManagerKind::Msi => Err(LinuxHostError::UnsupportedPackageManager(
                "msi package manager is unsupported on Linux",
            )),
            PackageManagerKind::Pkg => Err(LinuxHostError::UnsupportedPackageManager(
                "macOS pkg installer is unsupported on Linux",
            )),
            PackageManagerKind::Homebrew => Err(LinuxHostError::UnsupportedPackageManager(
                "macOS homebrew package manager is unsupported on Linux",
            )),
        }
    }

    /// Canonical wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Apt => "apt",
            Self::Dnf => "dnf",
            Self::Rpm => "rpm",
            Self::Apk => "apk",
        }
    }
}

/// Outcome metadata returned by [`LinuxSystemOps::apply_file_operation`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinuxFileOpResult {
    /// Whether the on-disk file state actually changed.
    pub changed: bool,
    /// Observed SHA-512 content digest after an `EnsurePresent` write/verify (must be `Some` for
    /// `EnsurePresent` and `None` for `EnsureAbsent`).
    pub observed_sha512: Option<Sha512Digest>,
    /// Observed final POSIX permission bits (if file is present).
    pub observed_mode: Option<u32>,
    /// Observed POSIX permission bits of the target file prior to mutation or removal, when an
    /// existing regular file was present.
    pub previous_mode: Option<u32>,
    /// Observed numeric owner UID after an `EnsurePresent` write/verify.
    pub observed_uid: Option<u32>,
    /// Observed numeric group GID after an `EnsurePresent` write/verify.
    pub observed_gid: Option<u32>,
    /// `true` when the on-disk file mutation (`renameat` or `unlinkat`) already committed, but
    /// the subsequent parent-directory `fsync` failed so crash-recovery durability could not be
    /// confirmed.
    pub durability_unconfirmed: bool,
}

/// Outcome metadata returned by [`LinuxSystemOps::apply_policy_setting`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinuxPolicyOpResult {
    /// Whether the policy setting changed on the Linux host.
    pub changed: bool,
    /// Optional canonical summary of the effective setting state after mutation.
    pub effective_summary: Option<String>,
}

/// Outcome metadata returned by [`LinuxSystemOps::manage_service`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinuxServiceOpResult {
    /// Whether the service runtime/enablement state changed.
    pub changed: bool,
    /// Observed active state string after applying the desired state.
    pub active_state: String,
}

/// Outcome metadata returned by [`LinuxSystemOps::manage_package`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinuxPackageOpResult {
    /// Whether the package database changed.
    pub changed: bool,
    /// Installed package version observed after the transaction (`None` when removed).
    pub installed_version: Option<String>,
    /// Verified artifact SHA-512 digest applied during `Install`/`Upgrade`.
    pub verified_artifact_sha512: Option<Sha512Digest>,
}

/// Outcome metadata returned by [`LinuxSystemOps::schedule_reboot`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinuxRebootOpResult {
    /// Whether the host reboot checkpoint was armed cleanly.
    pub scheduled: bool,
    /// Effective delay in seconds scheduled with the Linux init/logind layer.
    pub effective_delay_secs: u64,
}

/// Observation returned by [`LinuxSystemOps::verify_postcondition`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinuxPostconditionObservation {
    /// Observed SHA-512 digest (populated for `FileDigest`).
    pub observed_digest: Option<Sha512Digest>,
    /// Observed scalar string value (populated for `PackageVersion`, `ServiceState`,
    /// `PolicySetting`, `BootGeneration`, `FactAssertion`).
    pub observed_value: Option<String>,
}

/// Policy-derived leaf file-mode exceptions forwarded from [`LinuxHostBackend`] to
/// [`LinuxSystemOps`] file and postcondition operations.
///
/// This policy governs leaf regular-file permission validation only; it **never** relaxes
/// directory writability checks on managed roots or intermediate directories.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct LinuxFileModePolicy {
    /// Whether group-writable (`0o020`) leaf regular files are explicitly permitted for the
    /// target path by `FileTargetPolicy::group_writable_exception_roots` (or world-writable
    /// exception roots).
    pub allow_group_writable_file: bool,
    /// Whether world-writable (`0o002`) leaf regular files are explicitly permitted for the
    /// target path by `FileTargetPolicy::world_writable_exception_roots`.
    pub allow_world_writable_file: bool,
}

/// Injectable low-level Linux OS execution port consumed by [`LinuxHostBackend`].
///
/// Separates deterministic policy/confinement/evidence logic from live Linux syscalls so the full
/// backend state machine is exhaustively unit-tested, coverage-gated, and mutation-tested across
/// all host OSes while `linux_os::LinuxOsSystemOps` (available on Linux targets) provides the live Linux `rustix`
/// implementation.
pub trait LinuxSystemOps {
    /// Collect Linux host facts for `scope`, honoring cooperative cancellation and monotonic
    /// deadlines on `ctx`.
    ///
    /// # Errors
    ///
    /// Returns [`LinuxHostError`] if reading or parsing host fact sources fails or `ctx` expires.
    fn collect_facts(
        &mut self,
        scope: FactScope,
        ctx: &HostStepExecutionContext<'_>,
    ) -> Result<LinuxHostFactsInput, LinuxHostError>;

    /// Execute a confined Linux managed file mutation (`EnsurePresent` or `EnsureAbsent`),
    /// enforcing strict non-writable directory authority, leaf mode validation via
    /// `file_mode_policy`, and `ctx` cancellation/deadlines.
    ///
    /// # Errors
    ///
    /// Returns [`LinuxHostError`] on confinement, symlink, hardlink, timeout, cancellation, or
    /// I/O failure.
    fn apply_file_operation(
        &mut self,
        resolved: &ResolvedLinuxPath,
        cmd: &ManageFileCommand,
        validated_mode: Option<u32>,
        file_mode_policy: LinuxFileModePolicy,
        ctx: &HostStepExecutionContext<'_>,
    ) -> Result<LinuxFileOpResult, LinuxHostError>;

    /// Execute a narrowed Linux policy setting mutation (`sysctl`, `pam`, `systemd-unit`,
    /// `firewall-rule`, or `audit-rule`).
    ///
    /// # Errors
    ///
    /// Returns [`LinuxHostError`] if applying the setting fails or `ctx` expires.
    fn apply_policy_setting(
        &mut self,
        backend: LinuxPolicyBackend,
        cmd: &ApplyPolicySettingCommand,
        proc_sys_components: Option<&[String]>,
        ctx: &HostStepExecutionContext<'_>,
    ) -> Result<LinuxPolicyOpResult, LinuxHostError>;

    /// Execute a narrowed Linux service management command (`systemd` or `openrc`).
    ///
    /// # Errors
    ///
    /// Returns [`LinuxHostError`] if the service operation fails or `ctx` expires.
    fn manage_service(
        &mut self,
        manager: LinuxServiceManager,
        cmd: &ManageServiceCommand,
        ctx: &HostStepExecutionContext<'_>,
    ) -> Result<LinuxServiceOpResult, LinuxHostError>;

    /// Execute a narrowed Linux package management transaction (`apt`, `dnf`, `rpm`, or `apk`).
    ///
    /// # Errors
    ///
    /// Returns [`LinuxHostError`] if the package operation fails or `ctx` expires.
    fn manage_package(
        &mut self,
        manager: LinuxPackageManager,
        cmd: &ManagePackageCommand,
        ctx: &HostStepExecutionContext<'_>,
    ) -> Result<LinuxPackageOpResult, LinuxHostError>;

    /// Arm a Linux reboot checkpoint with a bounded delay.
    ///
    /// # Errors
    ///
    /// Returns [`LinuxHostError`] if scheduling the reboot fails or `ctx` expires.
    fn schedule_reboot(
        &mut self,
        cmd: &ScheduleRebootCommand,
        ctx: &HostStepExecutionContext<'_>,
    ) -> Result<LinuxRebootOpResult, LinuxHostError>;

    /// Observe a read-only Linux postcondition target (with `resolved_file` and
    /// `file_mode_policy` populated whenever `cmd.check_kind == PostconditionCheckKind::FileDigest`).
    ///
    /// # Errors
    ///
    /// Returns [`LinuxHostError`] if reading the postcondition subject fails or `ctx` expires.
    fn verify_postcondition(
        &mut self,
        cmd: &VerifyPostconditionCommand,
        resolved_file: Option<&ResolvedLinuxPath>,
        file_mode_policy: LinuxFileModePolicy,
        ctx: &HostStepExecutionContext<'_>,
    ) -> Result<LinuxPostconditionObservation, LinuxHostError>;
}

/// Concrete Linux [`HostStepBackend`] adapter wrapping a [`LinuxSystemOps`] implementation,
/// server-configured [`HostCommandPolicy`], and [`HostEvidenceHasher`].
#[derive(Debug)]
pub struct LinuxHostBackend<S, H> {
    ops: S,
    command_policy: HostCommandPolicy,
    evidence_hasher: H,
}

impl<S, H> LinuxHostBackend<S, H> {
    /// Construct a new [`LinuxHostBackend`].
    #[must_use]
    pub const fn new(ops: S, command_policy: HostCommandPolicy, evidence_hasher: H) -> Self {
        Self {
            ops,
            command_policy,
            evidence_hasher,
        }
    }

    /// Borrow the configured [`HostCommandPolicy`].
    #[must_use]
    pub const fn command_policy(&self) -> &HostCommandPolicy {
        &self.command_policy
    }

    /// Borrow the underlying [`LinuxSystemOps`] implementation.
    #[must_use]
    pub const fn ops(&self) -> &S {
        &self.ops
    }

    /// Mutably borrow the underlying [`LinuxSystemOps`] implementation.
    #[must_use]
    pub fn ops_mut(&mut self) -> &mut S {
        &mut self.ops
    }
}

impl<S, H> LinuxHostBackend<S, H>
where
    H: HostEvidenceHasher,
{
    fn check_ctx_budget(ctx: &HostStepExecutionContext<'_>) -> Result<(), HostError> {
        if ctx.is_cancelled() {
            return Err(LinuxHostError::Cancelled.into_host_error());
        }
        ctx.check_deadline().map(|_| ())
    }

    fn hash_evidence(
        &self,
        step: &VerifiedHostStep,
        outcome: HostStepOutcome,
        detail_code: Option<&str>,
        payload: JsonValue,
    ) -> Result<Sha512Digest, HostError> {
        let req = step.request();
        let mut envelope = BTreeMap::new();
        envelope.insert(
            "version".to_owned(),
            JsonValue::Int(HOST_IPC_PROTOCOL_VERSION),
        );
        envelope.insert("platform".to_owned(), JsonValue::String("linux".to_owned()));
        envelope.insert(
            "request_id".to_owned(),
            JsonValue::String(req.request_id.clone()),
        );
        envelope.insert(
            "tenant_id".to_owned(),
            JsonValue::String(req.tenant_id.as_str().to_owned()),
        );
        envelope.insert(
            "operation_id".to_owned(),
            JsonValue::String(req.operation_id.clone()),
        );
        envelope.insert("step_id".to_owned(), JsonValue::String(req.step_id.clone()));
        envelope.insert(
            "target_id".to_owned(),
            JsonValue::String(req.target_id.clone()),
        );
        envelope.insert(
            "adapter_host_id".to_owned(),
            JsonValue::String(req.adapter_host_id.clone()),
        );
        envelope.insert(
            "executor_id".to_owned(),
            JsonValue::String(req.executor_id.clone()),
        );
        envelope.insert(
            "lease_id".to_owned(),
            JsonValue::String(req.lease_id.clone()),
        );
        envelope.insert(
            "plan_digest".to_owned(),
            JsonValue::String(req.plan_digest.to_hex()),
        );
        envelope.insert(
            "action".to_owned(),
            JsonValue::String(req.action.as_str().to_owned()),
        );
        envelope.insert(
            "outcome".to_owned(),
            JsonValue::String(outcome.as_str().to_owned()),
        );
        if let Some(code) = detail_code {
            envelope.insert("detail_code".to_owned(), JsonValue::String(code.to_owned()));
        }
        envelope.insert("payload".to_owned(), payload);
        let canonical = JsonValue::Object(envelope)
            .to_canonical_string()
            .map_err(|_| {
                LinuxHostError::EvidenceHash("failed to canonicalize Linux step evidence")
                    .into_host_error()
            })?;
        let domain =
            domain_host_linux_evidence_sha512().map_err(LinuxHostError::into_host_error)?;
        self.evidence_hasher
            .sha512_domain(domain, canonical.as_bytes())
    }

    fn build_output(
        &self,
        step: &VerifiedHostStep,
        outcome: HostStepOutcome,
        detail_code: Option<&str>,
        payload: JsonValue,
    ) -> Result<HostStepExecutionOutput, HostError> {
        let evidence_digest = self.hash_evidence(step, outcome, detail_code, payload)?;
        Ok(HostStepExecutionOutput {
            outcome,
            evidence_digest,
            detail_code: detail_code.map(str::to_owned),
        })
    }

    fn refuse(
        &self,
        step: &VerifiedHostStep,
        err: &LinuxHostError,
    ) -> Result<HostStepExecutionOutput, HostError> {
        let mut payload = BTreeMap::new();
        payload.insert(
            "refusal_code".to_owned(),
            JsonValue::String(err.detail_code().to_owned()),
        );
        self.build_output(
            step,
            HostStepOutcome::Refused,
            Some(err.detail_code()),
            JsonValue::Object(payload),
        )
    }

    fn fail_with_evidence(
        &self,
        step: &VerifiedHostStep,
        err: &LinuxHostError,
    ) -> Result<HostStepExecutionOutput, HostError> {
        let mut payload = BTreeMap::new();
        payload.insert(
            "failure_code".to_owned(),
            JsonValue::String(err.detail_code().to_owned()),
        );
        self.build_output(
            step,
            HostStepOutcome::Failed,
            Some(err.detail_code()),
            JsonValue::Object(payload),
        )
    }
}

impl<S, H> HostStepBackend for LinuxHostBackend<S, H>
where
    S: LinuxSystemOps,
    H: HostEvidenceHasher,
{
    fn execute_step(
        &mut self,
        step: &VerifiedHostStep,
        ctx: &HostStepExecutionContext<'_>,
    ) -> Result<HostStepExecutionOutput, HostError> {
        Self::check_ctx_budget(ctx)?;
        match step.command() {
            TypedHostCommand::InspectFacts(cmd) => self.handle_inspect_facts(step, cmd, ctx),
            TypedHostCommand::ManageFile(cmd) => self.handle_manage_file(step, cmd, ctx),
            TypedHostCommand::ApplyPolicySetting(cmd) => {
                self.handle_apply_policy_setting(step, cmd, ctx)
            }
            TypedHostCommand::ManageService(cmd) => self.handle_manage_service(step, cmd, ctx),
            TypedHostCommand::ManagePackage(cmd) => self.handle_manage_package(step, cmd, ctx),
            TypedHostCommand::ScheduleReboot(cmd) => self.handle_schedule_reboot(step, cmd, ctx),
            TypedHostCommand::VerifyPostcondition(cmd) => {
                self.handle_verify_postcondition(step, cmd, ctx)
            }
        }
    }
}

impl<S, H> LinuxHostBackend<S, H>
where
    S: LinuxSystemOps,
    H: HostEvidenceHasher,
{
    fn file_mode_policy_for_path(&self, path: &HostFilePath) -> LinuxFileModePolicy {
        let allow_world_writable_file = self
            .command_policy
            .file
            .world_writable_exception_roots
            .iter()
            .any(|root| path.is_strict_descendant_of(root));
        let allow_group_writable_file = allow_world_writable_file
            || self
                .command_policy
                .file
                .group_writable_exception_roots
                .iter()
                .any(|root| path.is_strict_descendant_of(root));
        LinuxFileModePolicy {
            allow_group_writable_file,
            allow_world_writable_file,
        }
    }

    fn handle_inspect_facts(
        &mut self,
        step: &VerifiedHostStep,
        cmd: &munio_host::InspectFactsCommand,
        ctx: &HostStepExecutionContext<'_>,
    ) -> Result<HostStepExecutionOutput, HostError> {
        Self::check_ctx_budget(ctx)?;
        let raw_facts = self
            .ops
            .collect_facts(cmd.scope, ctx)
            .map_err(LinuxHostError::into_host_error)?;
        let payload = build_facts_evidence_json(cmd.scope, &cmd.include_keys, &raw_facts)
            .map_err(LinuxHostError::into_host_error)?;
        self.build_output(step, HostStepOutcome::Applied, None, payload)
    }

    fn handle_manage_file(
        &mut self,
        step: &VerifiedHostStep,
        cmd: &ManageFileCommand,
        ctx: &HostStepExecutionContext<'_>,
    ) -> Result<HostStepExecutionOutput, HostError> {
        let resolved = match resolve_managed_linux_path(&cmd.path, &self.command_policy.file, false)
        {
            Ok(r) => r,
            Err(err) => return self.refuse(step, &err),
        };

        let file_mode_policy = self.file_mode_policy_for_path(&cmd.path);

        let validated_mode = match cmd.mode_octal {
            Some(mode) => {
                match validate_linux_file_mode_bits(
                    u32::from(mode.bits()),
                    file_mode_policy.allow_group_writable_file,
                    file_mode_policy.allow_world_writable_file,
                ) {
                    Ok(bits) => Some(bits),
                    Err(err) => return self.refuse(step, &err),
                }
            }
            None => None,
        };

        if let Some(ref owner) = cmd.owner_id {
            if let Err(err) = validate_linux_posix_identifier(owner) {
                return self.refuse(step, &err);
            }
            if !self
                .command_policy
                .file
                .allowed_owners
                .iter()
                .any(|allowed| allowed == owner)
            {
                return self.refuse(
                    step,
                    &LinuxHostError::PathConfinement("owner_id is not admitted by file policy"),
                );
            }
        }
        if let Some(ref group) = cmd.group_id {
            if let Err(err) = validate_linux_posix_identifier(group) {
                return self.refuse(step, &err);
            }
            if !self
                .command_policy
                .file
                .allowed_groups
                .iter()
                .any(|allowed| allowed == group)
            {
                return self.refuse(
                    step,
                    &LinuxHostError::PathConfinement("group_id is not admitted by file policy"),
                );
            }
        }

        let expected_sha512 = if cmd.operation == FileOperation::EnsurePresent {
            let Some(expected) = cmd.content_sha512 else {
                return self.refuse(
                    step,
                    &LinuxHostError::PathConfinement("ensure-present requires content_sha512"),
                );
            };
            Some(expected)
        } else {
            None
        };

        Self::check_ctx_budget(ctx)?;
        let op_res = self
            .ops
            .apply_file_operation(&resolved, cmd, validated_mode, file_mode_policy, ctx)
            .map_err(LinuxHostError::into_host_error)?;

        if let Some(expected) = expected_sha512
            && op_res.observed_sha512 != Some(expected)
        {
            return self.fail_with_evidence(
                step,
                &LinuxHostError::DigestMismatch(
                    "managed Linux file content digest does not match pinned SHA-512",
                ),
            );
        }

        let mut payload = BTreeMap::new();
        payload.insert(
            "managed_root".to_owned(),
            JsonValue::String(resolved.managed_root().to_owned()),
        );
        payload.insert(
            "relative_path".to_owned(),
            JsonValue::String(resolved.relative_posix_path()),
        );
        payload.insert(
            "operation".to_owned(),
            JsonValue::String(cmd.operation.as_str().to_owned()),
        );
        payload.insert("changed".to_owned(), JsonValue::Bool(op_res.changed));
        if let Some(digest) = op_res.observed_sha512 {
            payload.insert(
                "observed_sha512".to_owned(),
                JsonValue::String(digest.to_hex()),
            );
        }
        if let Some(mode) = op_res.observed_mode {
            payload.insert(
                "observed_mode_octal".to_owned(),
                JsonValue::String(format!("{mode:04o}")),
            );
        }
        if let Some(prev_mode) = op_res.previous_mode {
            payload.insert(
                "previous_mode_octal".to_owned(),
                JsonValue::String(format!("{prev_mode:04o}")),
            );
        }
        if let Some(uid) = op_res.observed_uid {
            payload.insert("observed_uid".to_owned(), JsonValue::Int(i64::from(uid)));
        }
        if let Some(gid) = op_res.observed_gid {
            payload.insert("observed_gid".to_owned(), JsonValue::Int(i64::from(gid)));
        }
        if op_res.durability_unconfirmed {
            payload.insert(
                "failure_code".to_owned(),
                JsonValue::String(DETAIL_CODE_LINUX_SYSTEM_OP_FAILED.to_owned()),
            );
            payload.insert("durability_unconfirmed".to_owned(), JsonValue::Bool(true));
            return self.build_output(
                step,
                HostStepOutcome::Failed,
                Some(DETAIL_CODE_LINUX_SYSTEM_OP_FAILED),
                JsonValue::Object(payload),
            );
        }
        self.build_output(
            step,
            HostStepOutcome::Applied,
            None,
            JsonValue::Object(payload),
        )
    }

    fn handle_apply_policy_setting(
        &mut self,
        step: &VerifiedHostStep,
        cmd: &ApplyPolicySettingCommand,
        ctx: &HostStepExecutionContext<'_>,
    ) -> Result<HostStepExecutionOutput, HostError> {
        let linux_backend = match LinuxPolicyBackend::try_from_kind(cmd.backend_kind) {
            Ok(b) => b,
            Err(err) => return self.refuse(step, &err),
        };
        if is_protected_policy_setting_key(cmd.backend_kind, &cmd.setting_key) {
            return self.refuse(
                step,
                &LinuxHostError::PathConfinement("policy setting key is protected"),
            );
        }
        let proc_sys_components = if linux_backend == LinuxPolicyBackend::Sysctl {
            match sysctl_key_to_proc_sys_components(&cmd.setting_key) {
                Ok(parts) => Some(parts),
                Err(err) => return self.refuse(step, &err),
            }
        } else {
            None
        };

        Self::check_ctx_budget(ctx)?;
        let op_res = self
            .ops
            .apply_policy_setting(linux_backend, cmd, proc_sys_components.as_deref(), ctx)
            .map_err(LinuxHostError::into_host_error)?;

        let mut payload = BTreeMap::new();
        payload.insert(
            "backend".to_owned(),
            JsonValue::String(linux_backend.as_str().to_owned()),
        );
        payload.insert(
            "setting_key".to_owned(),
            JsonValue::String(cmd.setting_key.clone()),
        );
        payload.insert(
            "operation".to_owned(),
            JsonValue::String(cmd.operation.as_str().to_owned()),
        );
        payload.insert("changed".to_owned(), JsonValue::Bool(op_res.changed));
        if let Some(summary) = op_res.effective_summary {
            payload.insert("effective_summary".to_owned(), JsonValue::String(summary));
        }
        self.build_output(
            step,
            HostStepOutcome::Applied,
            None,
            JsonValue::Object(payload),
        )
    }

    fn handle_manage_service(
        &mut self,
        step: &VerifiedHostStep,
        cmd: &ManageServiceCommand,
        ctx: &HostStepExecutionContext<'_>,
    ) -> Result<HostStepExecutionOutput, HostError> {
        let linux_manager = match LinuxServiceManager::try_from_kind(cmd.manager) {
            Ok(m) => m,
            Err(err) => return self.refuse(step, &err),
        };
        if is_protected_service_name(&cmd.service_name) {
            return self.refuse(
                step,
                &LinuxHostError::PathConfinement("service name is protected"),
            );
        }

        Self::check_ctx_budget(ctx)?;
        let op_res = self
            .ops
            .manage_service(linux_manager, cmd, ctx)
            .map_err(LinuxHostError::into_host_error)?;

        let mut payload = BTreeMap::new();
        payload.insert(
            "manager".to_owned(),
            JsonValue::String(linux_manager.as_str().to_owned()),
        );
        payload.insert(
            "service_name".to_owned(),
            JsonValue::String(cmd.service_name.clone()),
        );
        payload.insert(
            "desired_state".to_owned(),
            JsonValue::String(cmd.desired_state.as_str().to_owned()),
        );
        payload.insert("changed".to_owned(), JsonValue::Bool(op_res.changed));
        payload.insert(
            "active_state".to_owned(),
            JsonValue::String(op_res.active_state),
        );
        self.build_output(
            step,
            HostStepOutcome::Applied,
            None,
            JsonValue::Object(payload),
        )
    }

    fn handle_manage_package(
        &mut self,
        step: &VerifiedHostStep,
        cmd: &ManagePackageCommand,
        ctx: &HostStepExecutionContext<'_>,
    ) -> Result<HostStepExecutionOutput, HostError> {
        let linux_manager = match LinuxPackageManager::try_from_kind(cmd.manager) {
            Ok(m) => m,
            Err(err) => return self.refuse(step, &err),
        };
        if is_protected_package_name(&cmd.package_name) {
            return self.refuse(
                step,
                &LinuxHostError::PathConfinement("package name is protected"),
            );
        }

        let expected_artifact_sha512 = if matches!(
            cmd.operation,
            PackageOperation::Install | PackageOperation::Upgrade
        ) {
            let Some(expected) = cmd.artifact_sha512 else {
                return self.refuse(
                    step,
                    &LinuxHostError::PathConfinement(
                        "package install or upgrade requires artifact_sha512",
                    ),
                );
            };
            Some(expected)
        } else {
            None
        };

        Self::check_ctx_budget(ctx)?;
        let op_res = self
            .ops
            .manage_package(linux_manager, cmd, ctx)
            .map_err(LinuxHostError::into_host_error)?;

        if let Some(expected) = expected_artifact_sha512
            && op_res.verified_artifact_sha512 != Some(expected)
        {
            return self.fail_with_evidence(
                step,
                &LinuxHostError::DigestMismatch(
                    "applied Linux package artifact digest does not match pinned SHA-512",
                ),
            );
        }

        let mut payload = BTreeMap::new();
        payload.insert(
            "manager".to_owned(),
            JsonValue::String(linux_manager.as_str().to_owned()),
        );
        payload.insert(
            "package_name".to_owned(),
            JsonValue::String(cmd.package_name.clone()),
        );
        payload.insert("version".to_owned(), JsonValue::String(cmd.version.clone()));
        payload.insert(
            "operation".to_owned(),
            JsonValue::String(cmd.operation.as_str().to_owned()),
        );
        payload.insert("changed".to_owned(), JsonValue::Bool(op_res.changed));
        if let Some(installed) = op_res.installed_version {
            payload.insert("installed_version".to_owned(), JsonValue::String(installed));
        }
        if let Some(digest) = op_res.verified_artifact_sha512 {
            payload.insert(
                "verified_artifact_sha512".to_owned(),
                JsonValue::String(digest.to_hex()),
            );
        }
        self.build_output(
            step,
            HostStepOutcome::Applied,
            None,
            JsonValue::Object(payload),
        )
    }

    fn handle_schedule_reboot(
        &mut self,
        step: &VerifiedHostStep,
        cmd: &ScheduleRebootCommand,
        ctx: &HostStepExecutionContext<'_>,
    ) -> Result<HostStepExecutionOutput, HostError> {
        if !self.command_policy.reboot.allow_schedule_reboot
            || cmd.delay_secs > self.command_policy.reboot.max_delay_secs
        {
            return self.refuse(
                step,
                &LinuxHostError::PathConfinement(
                    "reboot request denied by configured Linux reboot policy",
                ),
            );
        }

        Self::check_ctx_budget(ctx)?;
        let op_res = self
            .ops
            .schedule_reboot(cmd, ctx)
            .map_err(LinuxHostError::into_host_error)?;
        if !op_res.scheduled {
            return self.fail_with_evidence(
                step,
                &LinuxHostError::SystemOperationFailed("linux reboot could not be scheduled"),
            );
        }

        let mut payload = BTreeMap::new();
        payload.insert(
            "checkpoint_id".to_owned(),
            JsonValue::String(cmd.checkpoint_id.clone()),
        );
        payload.insert(
            "reason_code".to_owned(),
            JsonValue::String(cmd.reason_code.clone()),
        );
        let delay_i64 = i64::try_from(op_res.effective_delay_secs).map_err(|_| {
            LinuxHostError::SystemOperationFailed("reboot delay overflows i64").into_host_error()
        })?;
        payload.insert("effective_delay_secs".to_owned(), JsonValue::Int(delay_i64));
        self.build_output(
            step,
            HostStepOutcome::RebootRequired,
            None,
            JsonValue::Object(payload),
        )
    }

    fn handle_verify_postcondition(
        &mut self,
        step: &VerifiedHostStep,
        cmd: &VerifyPostconditionCommand,
        ctx: &HostStepExecutionContext<'_>,
    ) -> Result<HostStepExecutionOutput, HostError> {
        let (resolved_file, file_mode_policy) = if cmd.check_kind
            == PostconditionCheckKind::FileDigest
        {
            let parsed_path = match HostFilePath::parse(&cmd.subject_id) {
                Ok(p) => p,
                Err(_) => {
                    return self.refuse(
                        step,
                        &LinuxHostError::PathConfinement(
                            "file-digest postcondition subject is not a valid host file path",
                        ),
                    );
                }
            };
            let resolved =
                match resolve_managed_linux_path(&parsed_path, &self.command_policy.file, true) {
                    Ok(r) => r,
                    Err(err) => return self.refuse(step, &err),
                };
            let mode_policy = self.file_mode_policy_for_path(&parsed_path);
            (Some(resolved), mode_policy)
        } else {
            (None, LinuxFileModePolicy::default())
        };

        Self::check_ctx_budget(ctx)?;
        let observation = self
            .ops
            .verify_postcondition(cmd, resolved_file.as_ref(), file_mode_policy, ctx)
            .map_err(LinuxHostError::into_host_error)?;

        if let Some(expected_digest) = cmd.expected_digest
            && observation.observed_digest != Some(expected_digest)
        {
            return self.fail_with_evidence(
                step,
                &LinuxHostError::PostconditionMismatch(
                    "observed Linux postcondition digest does not match expected SHA-512",
                ),
            );
        }
        if let Some(ref expected_val) = cmd.expected_value
            && observation.observed_value.as_ref() != Some(expected_val)
        {
            return self.fail_with_evidence(
                step,
                &LinuxHostError::PostconditionMismatch(
                    "observed Linux postcondition value does not match expected value",
                ),
            );
        }

        let mut payload = BTreeMap::new();
        payload.insert(
            "check_kind".to_owned(),
            JsonValue::String(cmd.check_kind.as_str().to_owned()),
        );
        payload.insert(
            "subject_id".to_owned(),
            JsonValue::String(cmd.subject_id.clone()),
        );
        if let Some(digest) = observation.observed_digest {
            payload.insert(
                "observed_digest".to_owned(),
                JsonValue::String(digest.to_hex()),
            );
        }
        if let Some(val) = observation.observed_value {
            payload.insert("observed_value".to_owned(), JsonValue::String(val));
        }
        self.build_output(
            step,
            HostStepOutcome::Applied,
            None,
            JsonValue::Object(payload),
        )
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::collections::{BTreeMap, BTreeSet, VecDeque};
    use std::sync::atomic::AtomicBool;
    use std::time::Duration;

    use munio_approver_verify::activation::{
        DeviceActivationAssertion, activation_signature_context,
        encode_activation_assertion_preimage,
    };
    use munio_approver_verify::enrollment::{
        ApprovalPolicy, ApprovalPolicyInput, ApproverEnrollment, ApproverSetSnapshot,
        ComponentCustody, DeviceAttestationVerifier, EnrolledComponentKey,
        HardwareActivationPolicy, HardwareDeviceAttestationEvidence, HardwarePinPolicy,
        HardwarePresencePolicy, SignedApproverEnrollment, VerifiedApproverEnrollment,
        encode_approver_set_auth_subject, encode_enrollment_auth_subject,
    };
    use munio_approver_verify::error::ApproverError;
    use munio_approver_verify::plan::{
        ConservativeImpactClassifier, compute_target_scope_digests, compute_window_digest,
        extract_plan_content_digests,
    };
    use munio_approver_verify::subject::{
        ApproverAttestation, AttestationSubjectType, AuthorityScope, AuthorizationSubject,
        AuthorizationSubjectInput, ImpactClass, QuorumSpec,
    };
    use munio_approver_verify::verifier::{
        SignedApproval, TrustedEpochFloors, VerificationContext,
    };
    use munio_contracts::digest::{DomainTag, Sha256Digest, Sha512Digest};
    use munio_contracts::ids::{PrincipalId, TenantId};
    use munio_contracts::mcj1::JsonValue;
    use munio_contracts::plan::{
        ActionKind, CompiledPlan, PLAN_SCHEMA_VERSION, PlanAction, PlanSnapshot,
    };
    use munio_crypto::digest::{try_sha256, try_sha512, try_sha512_domain, try_sha512_parts};
    use munio_crypto::registry::{AssuranceLabel, CryptoProfile, SignatureDomain, SignatureSuite};
    use munio_crypto::roles::SignatureVerifier;
    use munio_crypto::verify::{
        CoSignatureEnvelope, ComponentSignature, GovernanceTrustRoot, GovernanceTrustRootEntry,
        GovernanceTrustRootRegister, TrustedComponentKey, encode_signature_preimage,
        signature_context,
    };
    use munio_execution::aggregates::{ExecutionLease, MAX_EXECUTION_LEASE_DURATION_SECS};
    use munio_execution::error::ExecutionError;
    use munio_execution::host_ipc::{
        FixedHostIpcClock, HostIpcAclPolicy, HostIpcAuthContext, HostIpcAuthorization,
        HostIpcFrameReadError, HostIpcInboundFramePort, HostIpcLeaseBinding, HostIpcMonotonicClock,
        HostIpcReplayGuard, HostStepRequest, HostStepResponse, InMemoryHostIpcLeaseLookup,
        PeerIdentity, TypedHostAction, compute_host_step_commitment, decode_frame, encode_frame,
        encode_host_ipc_authorization_subject, format_host_step_commitment_metadata,
    };
    use munio_execution::work_item::{
        HOST_STEP_COMMITMENT_KEY, QuorumAuthorizationBundle, SafetyGateVerdict, VerifiedWorkItem,
        WorkItem, WorkItemPayload, WorkItemVerificationContext, encode_delivery_binding_subject,
        verify_work_item,
    };
    use munio_host::{
        DOMAIN_HOST_POLICY_VALUE_SHA512_TAG, FileModeOctal, FileTargetPolicy, HostAdapterServer,
        HostAdapterServerConfig, HostCommandPolicy, HostConnectionOutcome, HostIpcServerConnection,
        HostManagedRoot, InMemoryHostAuditSink, IndependentWorkItemVerifier, PackageTargetName,
        PackageTargetPolicy, PeerRejectionAuditPolicy, PolicySettingPolicy, PolicySettingPrefix,
        RebootPolicy, ServiceDesiredState, ServiceTargetName, ServiceTargetPolicy,
        WorkItemStepReverifier,
    };
    use munio_kernel::lease::{LeaseEpochState, LeaseWindow};

    use super::*;
    use crate::error::{
        DETAIL_CODE_LINUX_CONFINEMENT_DENIED, DETAIL_CODE_LINUX_DIGEST_MISMATCH,
        DETAIL_CODE_LINUX_PACKAGE_MANAGER_UNSUPPORTED,
        DETAIL_CODE_LINUX_POLICY_BACKEND_UNSUPPORTED, DETAIL_CODE_LINUX_POSTCONDITION_MISMATCH,
        DETAIL_CODE_LINUX_SERVICE_MANAGER_UNSUPPORTED, DETAIL_CODE_LINUX_SYSTEM_OP_FAILED,
    };
    use crate::facts::{LinuxCpuFacts, LinuxMemoryFacts, LinuxOsRelease};

    type TestResult = Result<(), Box<dyn std::error::Error>>;
    type SigningKeyTuple = (String, String, Vec<u8>);
    type DispatchOutcome = (
        Result<HostConnectionOutcome, HostError>,
        Option<HostStepResponse>,
        MockLinuxOps,
    );

    const NOW_UNIX: u64 = 1_760_000_100;
    const TEST_TENANT_STR: &str = "0193a8b2-7c4d-7e01-8a9b-0123456789ab";

    struct TestVerifier;

    impl TestVerifier {
        fn derive_pk(algorithm: &str, secret: &[u8]) -> Vec<u8> {
            try_sha512_parts(&[b"linux-host-verify-pk", algorithm.as_bytes(), secret])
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
                b"linux-host-verify-sig",
                algorithm.as_bytes(),
                public_key,
                &ctx_flag,
                ctx_bytes,
                message,
            ])
            .map(|d| d.as_bytes()[..32].to_vec())
            .unwrap_or_default()
        }

        fn sign_envelope(
            domain: SignatureDomain,
            suite: SignatureSuite,
            canonical_subject: Vec<u8>,
            keys: &[SigningKeyTuple],
        ) -> Result<CoSignatureEnvelope, Box<dyn std::error::Error>> {
            let subject_sha256: Sha256Digest = try_sha256(&canonical_subject)?;
            let subject_sha512 = try_sha512(&canonical_subject)?;
            let mut components = Vec::new();
            for (alg, key_id, secret) in keys {
                let pk = Self::derive_pk(alg, secret);
                let ctx = signature_context(domain, alg)?;
                let preimage = encode_signature_preimage(domain, suite, alg, &canonical_subject)?;
                let signature = Self::compute_sig(alg, &pk, &preimage, ctx);
                components.push(ComponentSignature {
                    algorithm: alg.clone(),
                    key_id: key_id.clone(),
                    signature,
                });
            }
            Ok(CoSignatureEnvelope {
                domain,
                suite,
                subject_sha256,
                subject_sha512,
                canonical_subject,
                components,
            })
        }
    }

    impl SignatureVerifier for TestVerifier {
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

    fn make_keys(
        prefix: &str,
        suite: SignatureSuite,
    ) -> (Vec<TrustedComponentKey>, Vec<SigningKeyTuple>) {
        let mut trusted = Vec::new();
        let mut signing = Vec::new();
        for (idx, alg) in suite.component_algorithms().iter().enumerate() {
            let kid = format!("{prefix}-key-{idx}");
            let sk = format!("{prefix}-sk-{alg}-{idx}").into_bytes();
            let pk = TestVerifier::derive_pk(alg, &sk);
            trusted.push(TrustedComponentKey {
                algorithm: String::from(*alg),
                key_id: kid.clone(),
                public_key: pk,
            });
            signing.push((String::from(*alg), kid, sk));
        }
        (trusted, signing)
    }

    #[derive(Clone, Copy)]
    struct CryptoEvidenceHasher;

    impl HostEvidenceHasher for CryptoEvidenceHasher {
        fn sha512_domain(
            &self,
            domain: DomainTag<'_>,
            canonical_bytes: &[u8],
        ) -> Result<Sha512Digest, HostError> {
            try_sha512_domain(domain, canonical_bytes)
                .map_err(|_| HostError::Transport("sha512_domain failed"))
        }
    }

    #[derive(Clone, Copy)]
    struct FailingEvidenceHasher;

    impl HostEvidenceHasher for FailingEvidenceHasher {
        fn sha512_domain(
            &self,
            _domain: DomainTag<'_>,
            _canonical_bytes: &[u8],
        ) -> Result<Sha512Digest, HostError> {
            Err(HostError::Transport("injected hasher failure"))
        }
    }

    struct StubClock {
        now: Cell<u64>,
        step: u64,
    }

    impl StubClock {
        fn new(start: u64, step: u64) -> Self {
            Self {
                now: Cell::new(start),
                step,
            }
        }
    }

    impl HostIpcMonotonicClock for StubClock {
        fn now_monotonic_micros(&self) -> u64 {
            let cur = self.now.get();
            self.now.set(cur.saturating_add(self.step));
            cur
        }
    }

    struct MockConn {
        peer: PeerIdentity,
        inbound: VecDeque<u8>,
        response: Option<Vec<u8>>,
        closed: bool,
    }

    impl MockConn {
        fn new(peer: PeerIdentity, frame: Vec<u8>) -> Self {
            Self {
                peer,
                inbound: VecDeque::from(frame),
                response: None,
                closed: false,
            }
        }
    }

    impl HostIpcInboundFramePort for MockConn {
        fn set_read_timeout(
            &mut self,
            _timeout: Option<Duration>,
        ) -> Result<(), HostIpcFrameReadError> {
            Ok(())
        }

        fn read_chunk(&mut self, dst: &mut [u8]) -> Result<usize, HostIpcFrameReadError> {
            let mut n = 0usize;
            while n < dst.len() {
                let Some(byte) = self.inbound.pop_front() else {
                    break;
                };
                dst[n] = byte;
                n += 1;
            }
            Ok(n)
        }
    }

    impl HostIpcServerConnection for MockConn {
        fn client_peer_identity(&self) -> Result<PeerIdentity, HostError> {
            Ok(self.peer.clone())
        }

        fn write_response_frame(
            &mut self,
            frame: &[u8],
            _write_timeout: Duration,
        ) -> Result<(), HostError> {
            self.response = Some(frame.to_vec());
            Ok(())
        }

        fn close_connection(&mut self) {
            self.closed = true;
        }
    }

    struct TestDeviceAttestationVerifier {
        expected_root_der: Vec<u8>,
    }

    impl TestDeviceAttestationVerifier {
        fn new() -> Self {
            Self {
                expected_root_der: b"TRUSTED-LINUX-HOST-HSM-ROOT-CA-DER".to_vec(),
            }
        }

        fn make_statement(
            tenant_id: &TenantId,
            principal_id: &PrincipalId,
            component: &EnrolledComponentKey,
        ) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
            let d = try_sha512_parts(&[
                b"linux-host-hw-attest-stmt",
                tenant_id.as_str().as_bytes(),
                principal_id.as_str().as_bytes(),
                component.algorithm.as_bytes(),
                component.key_id.as_bytes(),
                &component.public_key,
                component.custody.as_str().as_bytes(),
                &[u8::from(component.certified_non_exportable)],
                component.enforced_pin_policy.as_str().as_bytes(),
                component.enforced_presence_policy.as_str().as_bytes(),
            ])?;
            Ok(d.as_bytes().to_vec())
        }

        fn make_evidence(
            &self,
            tenant_id: &TenantId,
            principal_id: &PrincipalId,
            component: &EnrolledComponentKey,
        ) -> Result<HardwareDeviceAttestationEvidence, Box<dyn std::error::Error>> {
            Ok(HardwareDeviceAttestationEvidence {
                component_algorithm: component.algorithm.clone(),
                component_key_id: component.key_id.clone(),
                attestation_format: String::from("hsm-key-attestation"),
                attested_pin_policy: component.enforced_pin_policy,
                attested_presence_policy: component.enforced_presence_policy,
                certificate_chain_der: vec![
                    b"LEAF-LINUX-HOST-DEVICE-CERT-DER".to_vec(),
                    self.expected_root_der.clone(),
                ],
                attestation_statement: Self::make_statement(tenant_id, principal_id, component)?,
            })
        }
    }

    impl DeviceAttestationVerifier for TestDeviceAttestationVerifier {
        fn verify_device_attestation(
            &self,
            tenant_id: &TenantId,
            principal_id: &PrincipalId,
            component: &EnrolledComponentKey,
            evidence: &HardwareDeviceAttestationEvidence,
        ) -> Result<(), ApproverError> {
            evidence.validate_structure()?;
            if evidence.certificate_chain_der.last() != Some(&self.expected_root_der) {
                return Err(ApproverError::EnrollmentAuthenticationFailed(
                    "untrusted device attestation root",
                ));
            }
            let expected_stmt = Self::make_statement(tenant_id, principal_id, component)
                .map_err(|_| ApproverError::CanonicalEncode("failed to derive statement"))?;
            if evidence.attestation_statement != expected_stmt {
                return Err(ApproverError::EnrollmentAuthenticationFailed(
                    "device attestation statement mismatch",
                ));
            }
            Ok(())
        }
    }

    struct QuorumFixture {
        trust_root: GovernanceTrustRoot,
        snapshot: ApproverSetSnapshot,
        policy: ApprovalPolicy,
        subject: AuthorizationSubject,
        approvals: Vec<SignedApproval>,
    }

    fn build_converge_quorum_fixture(
        tenant_id: &TenantId,
        operation_id: &str,
        plan: &CompiledPlan,
        plan_digest: Sha512Digest,
        impact: ImpactClass,
        now_unix: u64,
        suite: SignatureSuite,
    ) -> Result<QuorumFixture, Box<dyn std::error::Error>> {
        let gov_suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let (gov_trusted, gov_signing) = make_keys("gov-linux-host", gov_suite);
        let reg =
            GovernanceTrustRootRegister::from_configured_entries(vec![GovernanceTrustRootEntry {
                root_epoch: 1,
                governance_suite: gov_suite,
                trusted_keys: gov_trusted,
            }])?;
        let trust_root = reg.resolve_epoch(1).ok_or("missing trust root")?.clone();
        let dev = TestDeviceAttestationVerifier::new();

        let mut members = Vec::new();
        let mut member_keys = Vec::new();
        for (principal, key_id) in [
            ("alice@hospital.example", "key:alice"),
            ("bob@hospital.example", "key:bob"),
        ] {
            let principal_id = PrincipalId::parse(principal)?;
            let mut components = Vec::new();
            let mut signing_keys = Vec::new();
            let mut device_attestations = Vec::new();
            for (idx, alg) in suite.component_algorithms().iter().enumerate() {
                let comp_kid = format!("{key_id}:{alg}:{idx}");
                let sk = format!("sk:{principal}:{key_id}:{alg}").into_bytes();
                let pk = TestVerifier::derive_pk(alg, &sk);
                let custody = if suite.is_classical_component(alg) {
                    ComponentCustody::HardwareToken
                } else {
                    ComponentCustody::TenantHsm
                };
                let comp = EnrolledComponentKey {
                    algorithm: String::from(*alg),
                    key_id: comp_kid.clone(),
                    public_key: pk,
                    custody,
                    certified_non_exportable: true,
                    enforced_pin_policy: HardwarePinPolicy::Always,
                    enforced_presence_policy: HardwarePresencePolicy::AlwaysPerSignature,
                };
                device_attestations.push(dev.make_evidence(tenant_id, &principal_id, &comp)?);
                components.push(comp);
                signing_keys.push((String::from(*alg), comp_kid, sk));
            }
            let enrollment = ApproverEnrollment::new(
                principal_id,
                String::from(key_id),
                suite,
                components,
                false,
            )?;
            let auth_subject = encode_enrollment_auth_subject(
                tenant_id,
                trust_root.root_epoch(),
                &enrollment,
                &device_attestations,
            )?;
            let governance_envelope = TestVerifier::sign_envelope(
                SignatureDomain::TrustRootUpdate,
                trust_root.governance_suite(),
                auth_subject,
                &gov_signing,
            )?;
            let verified = VerifiedApproverEnrollment::verify(
                SignedApproverEnrollment {
                    tenant_id: tenant_id.clone(),
                    enrollment,
                    device_attestations,
                    governance_envelope,
                },
                &trust_root,
                0,
                None,
                &dev,
                &TestVerifier,
            )?;
            members.push(verified);
            member_keys.push(signing_keys);
        }

        let raw: Vec<ApproverEnrollment> = members.iter().map(|v| v.enrollment().clone()).collect();
        let (_, snap_digest) = ApproverSetSnapshot::canonical_snapshot_bytes(tenant_id, raw)?;
        let snap_subject =
            encode_approver_set_auth_subject(tenant_id, trust_root.root_epoch(), snap_digest)?;
        let snap_env = TestVerifier::sign_envelope(
            SignatureDomain::TrustRootUpdate,
            trust_root.governance_suite(),
            snap_subject,
            &gov_signing,
        )?;
        let snapshot = ApproverSetSnapshot::verify_signed(
            tenant_id.clone(),
            members.clone(),
            &snap_env,
            &trust_root,
            0,
            None,
            &TestVerifier,
        )?;

        let policy = ApprovalPolicy::new(ApprovalPolicyInput {
            tenant_id: tenant_id.clone(),
            quorum: QuorumSpec::new(2, 2)?,
            enforce_requester_separation: true,
            profile: CryptoProfile::HybridDefenseInDepth,
            suite,
            assurance_label: AssuranceLabel::FullDiversity,
            activation_policy: HardwareActivationPolicy {
                require_pin: true,
                require_per_signature_presence: true,
                require_certified_non_exportable: true,
                allow_local_sealed_pq_software: false,
                max_activation_age_secs: 60,
            },
            max_validity_secs: 3_600,
            min_recovery_generation: 0,
            min_trust_epoch: 1,
            min_revocation_epoch: 1,
            min_profile_epoch: 0,
            min_key_set_epoch: 1,
        })?;

        let quorum_issued_at = now_unix.saturating_sub(10);
        let (ts256, ts512) = compute_target_scope_digests(plan)?;
        let p = policy.fields();
        let subject = AuthorizationSubject::new(AuthorizationSubjectInput {
            ceremony_id: String::from("ceremony:linux-host-001"),
            logical_operation: String::from(operation_id),
            nonce_b64: String::from("YWJjZGVmZ2hpamtsbW5vcA"),
            tenant_id: tenant_id.clone(),
            authority: AuthorityScope::Tenant,
            signature_domain: SignatureDomain::TenantAuthorization,
            plan_digest: try_sha256(plan.canonical_bytes())?,
            secure_plan_digest: plan_digest,
            target_scope_digest: ts256,
            secure_scope_digest: ts512,
            impact_class: impact,
            content_digests: extract_plan_content_digests(plan)?,
            window_digest: compute_window_digest(plan)?,
            approval_refs: vec![String::from("CHG-9100")],
            approval_policy_revision: policy.policy_revision(),
            requester: PrincipalId::parse("requester@hospital.example")?,
            issued_at: quorum_issued_at,
            expires_at: quorum_issued_at + 3_600,
            recovery_generation: 0,
            trust_epoch: 1,
            revocation_epoch: 1,
            profile_epoch: 0,
            key_set_epoch: 1,
            required_components: suite
                .component_algorithms()
                .iter()
                .map(|s| String::from(*s))
                .collect(),
            approver_set_digest: snapshot.snapshot_digest(),
            approval_policy_digest: policy.policy_digest(),
            quorum: p.quorum,
            profile_exception_ref: None,
            profile_selection_ref: None,
            assurance_label: p.assurance_label,
        })?;

        let mut approvals = Vec::new();
        for (idx, (member, keys)) in members.iter().zip(member_keys.iter()).enumerate() {
            let e = member.enrollment();
            let hw_comp = e
                .components()
                .iter()
                .find(|c| c.custody.is_hardware_backed())
                .ok_or("missing hw component")?;
            let mut nonce = [0u8; 32];
            let nh = try_sha512_parts(&[
                b"linux-host-test-nonce",
                e.principal_id().as_str().as_bytes(),
                &(idx as u32).to_le_bytes(),
            ])?;
            nonce.copy_from_slice(&nh.as_bytes()[..32]);
            let mut assertion = DeviceActivationAssertion {
                subject_digest: subject.subject_digest(),
                challenge_nonce: nonce,
                issued_at_unix_secs: quorum_issued_at,
                principal_id: e.principal_id().clone(),
                key_id: String::from(e.key_id()),
                domain: SignatureDomain::TenantAuthorization,
                suite,
                pin_verified: true,
                per_signature_presence_verified: true,
                hardware_component_algorithm: hw_comp.algorithm.clone(),
                hardware_component_key_id: hw_comp.key_id.clone(),
                component_custodies: e
                    .components()
                    .iter()
                    .map(EnrolledComponentKey::custody_record)
                    .collect(),
                device_signature: Vec::new(),
            };
            let preimage = encode_activation_assertion_preimage(&assertion)?;
            let ctx = activation_signature_context(
                SignatureDomain::TenantAuthorization,
                &hw_comp.algorithm,
            )?;
            assertion.device_signature = TestVerifier::compute_sig(
                &hw_comp.algorithm,
                &hw_comp.public_key,
                &preimage,
                ctx.as_deref(),
            );
            let att = ApproverAttestation {
                subject_type: AttestationSubjectType::AuthorizationSubject,
                subject_digest: subject.subject_digest(),
                key_id: String::from(e.key_id()),
                signer_principal_id: e.principal_id().clone(),
                enrollment_binding_digest: e.binding_digest(),
                activation_assertion_digest: assertion.evidence_digest()?,
                signed_at_unix_secs: quorum_issued_at,
            };
            let envelope = TestVerifier::sign_envelope(
                SignatureDomain::TenantAuthorization,
                suite,
                att.to_canonical_bytes()?,
                keys,
            )?;
            approvals.push(SignedApproval {
                envelope,
                activation_assertion: assertion,
            });
        }

        Ok(QuorumFixture {
            trust_root,
            snapshot,
            policy,
            subject,
            approvals,
        })
    }

    fn build_verified_work_item(
        tenant_id: &TenantId,
        action: TypedHostAction,
        action_kind: ActionKind,
        params: &BTreeMap<String, JsonValue>,
        lease_window: LeaseWindow,
    ) -> Result<(VerifiedWorkItem, Sha512Digest), Box<dyn std::error::Error>> {
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let (trusted, signing) = make_keys("deliv-linux", suite);
        let caps: BTreeSet<String> = BTreeSet::from([String::from("host.ipc")]);

        let mut extra_fields = BTreeMap::new();
        let pkg_digest = try_sha256(b"linux-host-plan-content-1")?;
        extra_fields.insert(
            String::from("content_digests"),
            JsonValue::Array(vec![JsonValue::String(format!(
                "sha256:{}",
                pkg_digest.to_hex()
            ))]),
        );

        let commitment = compute_host_step_commitment(action, params)?;
        let mut action_extra_fields = BTreeMap::new();
        action_extra_fields.insert(
            String::from(HOST_STEP_COMMITMENT_KEY),
            format_host_step_commitment_metadata(commitment),
        );

        let plan = CompiledPlan::from_snapshot(PlanSnapshot {
            schema_version: PLAN_SCHEMA_VERSION,
            tenant_id: tenant_id.clone(),
            plan_id: String::from("plan-linux-01"),
            actions: vec![PlanAction {
                action_id: String::from("action-alpha"),
                target: String::from("target-linux-1"),
                kind: action_kind,
                priority: 1,
                extra_fields: action_extra_fields,
            }],
            extra_fields,
        })?;
        let plan_digest = try_sha512(plan.canonical_bytes())?;

        let impact = match action_kind {
            ActionKind::Observe | ActionKind::Verify => ImpactClass::Observe,
            ActionKind::Converge => ImpactClass::DisruptiveChange,
            _ => return Err("unexpected ActionKind variant".into()),
        };

        let quorum_fixture = if impact.requires_tenant_quorum() {
            Some(build_converge_quorum_fixture(
                tenant_id,
                "op-linux-1",
                &plan,
                plan_digest,
                impact,
                NOW_UNIX,
                suite,
            )?)
        } else {
            None
        };

        let lease = ExecutionLease::new(
            String::from("lease-linux-1"),
            tenant_id.clone(),
            String::from("op-linux-1"),
            String::from("action-alpha"),
            String::from("exec-linux-1"),
            LeaseEpochState {
                campaign_epoch: 1,
                recovery_generation: 0,
                window: lease_window,
            },
            300,
            false,
        )?;

        let canonical_subject = encode_delivery_binding_subject(
            tenant_id,
            "op-linux-1",
            "action-alpha",
            "target-linux-1",
            plan_digest,
            impact,
            &lease,
            &caps,
            None,
        )?;
        let delivery_envelope = TestVerifier::sign_envelope(
            SignatureDomain::Delivery,
            suite,
            canonical_subject,
            &signing,
        )?;

        let item = WorkItem {
            tenant_id: tenant_id.clone(),
            operation_id: String::from("op-linux-1"),
            step_id: String::from("action-alpha"),
            target_id: String::from("target-linux-1"),
            impact_class: impact,
            payload: WorkItemPayload::Clear {
                compiled_plan: plan,
            },
            lease,
            required_capabilities: caps.clone(),
            delivery_envelope,
        };

        let root_binding = quorum_fixture.as_ref().map(|qf| qf.trust_root.binding());
        let vctx = quorum_fixture.as_ref().map(|qf| VerificationContext {
            logical_operation: "op-linux-1",
            expected_authority: AuthorityScope::Tenant,
            expected_domain: SignatureDomain::TenantAuthorization,
            expected_approver_set_digest: qf.snapshot.snapshot_digest(),
            expected_approval_policy_digest: qf.policy.policy_digest(),
            min_epochs: TrustedEpochFloors::from_policy(&qf.policy),
            now: NOW_UNIX,
            impact_classifier: &ConservativeImpactClassifier,
            profile_selection: None,
            profile_exception: None,
            expected_trust_root: root_binding.as_ref(),
            verifier: &TestVerifier,
        });
        let quorum_bundle = match (quorum_fixture.as_ref(), vctx.as_ref()) {
            (Some(qf), Some(vc)) => Some(QuorumAuthorizationBundle {
                subject: &qf.subject,
                snapshot: &qf.snapshot,
                policy: &qf.policy,
                approvals: &qf.approvals,
                verification_ctx: vc,
            }),
            _ => None,
        };

        let ctx = WorkItemVerificationContext {
            local_executor_id: "exec-linux-1",
            available_capabilities: &caps,
            impact_classifier: &ConservativeImpactClassifier,
            crypto_profile: CryptoProfile::HybridDefenseInDepth,
            expected_delivery_suite: suite,
            profile_epoch: 0,
            profile_selection: None,
            profile_exception: None,
            expected_trust_root: None,
            observed_assurance_label: None,
            delivery_trusted_keys: &trusted,
            signature_verifier: &TestVerifier,
            now_unix: NOW_UNIX,
            clock_uncertainty_secs: 5,
            offline: false,
            offline_elapsed_secs: 0,
            external_horizon_unix: None,
            min_campaign_epoch: 1,
            min_recovery_generation: 0,
            max_lease_duration_secs: MAX_EXECUTION_LEASE_DURATION_SECS,
            safety_verdict: SafetyGateVerdict::Allow,
            quorum_bundle,
        };
        let verified = verify_work_item(&item, &ctx)?;
        Ok((verified, plan_digest))
    }

    struct StubWorkItemVerifier {
        tenant_id: TenantId,
        action: TypedHostAction,
        action_kind: ActionKind,
        params: BTreeMap<String, JsonValue>,
        lease_window: LeaseWindow,
    }

    impl IndependentWorkItemVerifier for StubWorkItemVerifier {
        fn verify_work_item(
            &self,
            _request: &HostStepRequest,
        ) -> Result<VerifiedWorkItem, ExecutionError> {
            let (verified, _) = build_verified_work_item(
                &self.tenant_id,
                self.action,
                self.action_kind,
                &self.params,
                self.lease_window,
            )
            .map_err(|_| ExecutionError::Validation("failed to build fixture"))?;
            Ok(verified)
        }
    }

    #[derive(Default)]
    struct MockLinuxOps {
        facts_calls: usize,
        file_calls: usize,
        policy_calls: usize,
        service_calls: usize,
        package_calls: usize,
        reboot_calls: usize,
        postcondition_calls: usize,
        override_file_digest: Option<Sha512Digest>,
        override_previous_mode: Option<u32>,
        override_observed_uid: Option<u32>,
        override_observed_gid: Option<u32>,
        override_durability_unconfirmed: bool,
        override_pkg_digest: Option<Sha512Digest>,
        override_reboot_delay: Option<u64>,
        reboot_scheduled: bool,
        postcondition_obs: Option<LinuxPostconditionObservation>,
        last_proc_sys: Option<Vec<String>>,
        last_resolved_root: Option<String>,
        last_file_mode_policy: Option<LinuxFileModePolicy>,
        fail_ops: bool,
    }

    impl MockLinuxOps {
        fn healthy() -> Self {
            Self {
                reboot_scheduled: true,
                ..Self::default()
            }
        }
    }

    impl LinuxSystemOps for MockLinuxOps {
        fn collect_facts(
            &mut self,
            _scope: FactScope,
            _ctx: &HostStepExecutionContext<'_>,
        ) -> Result<LinuxHostFactsInput, LinuxHostError> {
            self.facts_calls += 1;
            if self.fail_ops {
                return Err(LinuxHostError::SystemOperationFailed("mock facts fail"));
            }
            Ok(LinuxHostFactsInput {
                kernel_sysname: "Linux".to_owned(),
                kernel_release: "6.12.0".to_owned(),
                machine_arch: "x86_64".to_owned(),
                hostname: "linux-node-01".to_owned(),
                os_release: Some(LinuxOsRelease {
                    id: "debian".to_owned(),
                    name: "Debian GNU/Linux".to_owned(),
                    version_id: Some("13".to_owned()),
                    pretty_name: Some("Debian 13".to_owned()),
                    build_id: None,
                }),
                memory: Some(LinuxMemoryFacts {
                    mem_total_kib: 16_384_000,
                    mem_available_kib: 12_000_000,
                    swap_total_kib: 4_096_000,
                    swap_free_kib: 4_096_000,
                }),
                cpu: Some(LinuxCpuFacts {
                    logical_cpus: 8,
                    model_name: Some("Test CPU".to_owned()),
                }),
                uptime_secs: Some(3600),
                boot_id: Some("0193a8b2-7c4d-4e01-8a9b-0123456789ab".to_owned()),
                ..LinuxHostFactsInput::default()
            })
        }

        fn apply_file_operation(
            &mut self,
            resolved: &ResolvedLinuxPath,
            cmd: &ManageFileCommand,
            validated_mode: Option<u32>,
            file_mode_policy: LinuxFileModePolicy,
            _ctx: &HostStepExecutionContext<'_>,
        ) -> Result<LinuxFileOpResult, LinuxHostError> {
            self.file_calls += 1;
            self.last_resolved_root = Some(resolved.managed_root().to_owned());
            self.last_file_mode_policy = Some(file_mode_policy);
            if self.fail_ops {
                return Err(LinuxHostError::SystemOperationFailed("mock file fail"));
            }
            let observed_sha512 = if cmd.operation == FileOperation::EnsurePresent {
                self.override_file_digest.or(cmd.content_sha512)
            } else {
                None
            };
            Ok(LinuxFileOpResult {
                changed: true,
                observed_sha512,
                observed_mode: validated_mode.or(Some(0o640)),
                previous_mode: self.override_previous_mode,
                observed_uid: self.override_observed_uid,
                observed_gid: self.override_observed_gid,
                durability_unconfirmed: self.override_durability_unconfirmed,
            })
        }

        fn apply_policy_setting(
            &mut self,
            _backend: LinuxPolicyBackend,
            _cmd: &ApplyPolicySettingCommand,
            proc_sys_components: Option<&[String]>,
            _ctx: &HostStepExecutionContext<'_>,
        ) -> Result<LinuxPolicyOpResult, LinuxHostError> {
            self.policy_calls += 1;
            self.last_proc_sys = proc_sys_components.map(<[String]>::to_vec);
            if self.fail_ops {
                return Err(LinuxHostError::SystemOperationFailed("mock policy fail"));
            }
            Ok(LinuxPolicyOpResult {
                changed: true,
                effective_summary: Some("applied".to_owned()),
            })
        }

        fn manage_service(
            &mut self,
            _manager: LinuxServiceManager,
            cmd: &ManageServiceCommand,
            _ctx: &HostStepExecutionContext<'_>,
        ) -> Result<LinuxServiceOpResult, LinuxHostError> {
            self.service_calls += 1;
            if self.fail_ops {
                return Err(LinuxHostError::SystemOperationFailed("mock service fail"));
            }
            Ok(LinuxServiceOpResult {
                changed: true,
                active_state: cmd.desired_state.as_str().to_owned(),
            })
        }

        fn manage_package(
            &mut self,
            _manager: LinuxPackageManager,
            cmd: &ManagePackageCommand,
            _ctx: &HostStepExecutionContext<'_>,
        ) -> Result<LinuxPackageOpResult, LinuxHostError> {
            self.package_calls += 1;
            if self.fail_ops {
                return Err(LinuxHostError::SystemOperationFailed("mock pkg fail"));
            }
            let verified_artifact_sha512 = match cmd.operation {
                PackageOperation::Install | PackageOperation::Upgrade => {
                    self.override_pkg_digest.or(cmd.artifact_sha512)
                }
                PackageOperation::Remove => None,
            };
            Ok(LinuxPackageOpResult {
                changed: true,
                installed_version: (cmd.operation != PackageOperation::Remove)
                    .then(|| cmd.version.clone()),
                verified_artifact_sha512,
            })
        }

        fn schedule_reboot(
            &mut self,
            cmd: &ScheduleRebootCommand,
            _ctx: &HostStepExecutionContext<'_>,
        ) -> Result<LinuxRebootOpResult, LinuxHostError> {
            self.reboot_calls += 1;
            if self.fail_ops {
                return Err(LinuxHostError::SystemOperationFailed("mock reboot fail"));
            }
            Ok(LinuxRebootOpResult {
                scheduled: self.reboot_scheduled,
                effective_delay_secs: self.override_reboot_delay.unwrap_or(cmd.delay_secs),
            })
        }

        fn verify_postcondition(
            &mut self,
            _cmd: &VerifyPostconditionCommand,
            resolved_file: Option<&ResolvedLinuxPath>,
            file_mode_policy: LinuxFileModePolicy,
            _ctx: &HostStepExecutionContext<'_>,
        ) -> Result<LinuxPostconditionObservation, LinuxHostError> {
            self.postcondition_calls += 1;
            self.last_file_mode_policy = Some(file_mode_policy);
            if let Some(res) = resolved_file {
                self.last_resolved_root = Some(res.managed_root().to_owned());
            }
            if self.fail_ops {
                return Err(LinuxHostError::SystemOperationFailed("mock post fail"));
            }
            Ok(self
                .postcondition_obs
                .clone()
                .unwrap_or(LinuxPostconditionObservation {
                    observed_digest: None,
                    observed_value: None,
                }))
        }
    }

    struct TestFixture {
        tenant_id: TenantId,
        suite: SignatureSuite,
        ipc_trusted_keys: Vec<TrustedComponentKey>,
        ipc_signing_keys: Vec<SigningKeyTuple>,
        command_policy: HostCommandPolicy,
    }

    type CustomDispatchOutcome = (
        Result<HostConnectionOutcome, HostError>,
        Option<HostStepResponse>,
    );

    impl TestFixture {
        fn new() -> Result<Self, Box<dyn std::error::Error>> {
            let tenant_id = TenantId::parse(TEST_TENANT_STR)?;
            let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
            let (ipc_trusted_keys, ipc_signing_keys) = make_keys("ipc-linux", suite);

            let mut_root = HostManagedRoot::parse("/etc/munio-managed")?;
            let ro_root = HostManagedRoot::parse("/var/opt/munio-ro")?;
            let group_root = HostManagedRoot::parse("/etc/munio-managed/shared")?;
            let world_root = HostManagedRoot::parse("/etc/munio-managed/drop")?;
            let file_policy = FileTargetPolicy::new(vec![mut_root])
                .with_managed_read_roots(vec![ro_root])
                .with_group_writable_exception_roots(vec![group_root])
                .with_world_writable_exception_roots(vec![world_root])
                .with_allowed_owners(vec!["munio-svc".to_owned()])
                .with_allowed_groups(vec!["munio-grp".to_owned()]);
            let policy_settings = PolicySettingPolicy::new(vec![
                PolicySettingPrefix::parse(PolicyBackendKind::Sysctl, "net.ipv4")?,
                PolicySettingPrefix::parse(PolicyBackendKind::Registry, "HKLM\\Software\\Acme")?,
                PolicySettingPrefix::parse(PolicyBackendKind::Defaults, "com.example")?,
                PolicySettingPrefix::parse(PolicyBackendKind::SystemdUnit, "acme-app.service")?,
            ]);
            let service_targets =
                ServiceTargetPolicy::new(vec![ServiceTargetName::parse("acme-worker.service")?]);
            let package_targets =
                PackageTargetPolicy::new(vec![PackageTargetName::parse("acme-tools")?]);
            let command_policy = HostCommandPolicy::default()
                .with_file(file_policy)
                .with_policy_setting(policy_settings)
                .with_service(service_targets)
                .with_package(package_targets)
                .with_reboot(RebootPolicy::allow_up_to(300)?);

            Ok(Self {
                tenant_id,
                suite,
                ipc_trusted_keys,
                ipc_signing_keys,
                command_policy,
            })
        }

        fn dispatch_with_custom_backend<B: HostStepBackend>(
            &self,
            action: TypedHostAction,
            action_kind: ActionKind,
            params: BTreeMap<String, JsonValue>,
            backend: &mut B,
            cancel: &AtomicBool,
        ) -> Result<CustomDispatchOutcome, Box<dyn std::error::Error>> {
            let lease_window = LeaseWindow {
                issued_at_unix: NOW_UNIX - 100,
                expires_at_unix: NOW_UNIX + 900,
                max_duration_secs: 1_800,
            };
            let (_verified, plan_digest) = build_verified_work_item(
                &self.tenant_id,
                action,
                action_kind,
                &params,
                lease_window,
            )?;

            let req_subject = encode_host_ipc_authorization_subject(
                "req-linux-1",
                &self.tenant_id,
                "op-linux-1",
                "action-alpha",
                "target-linux-1",
                "adapter-linux-1",
                "exec-linux-1",
                "lease-linux-1",
                plan_digest,
                action,
                &params,
                NOW_UNIX - 5,
                NOW_UNIX + 60,
            )?;
            let req_env = TestVerifier::sign_envelope(
                SignatureDomain::HostIpcAuthorization,
                self.suite,
                req_subject,
                &self.ipc_signing_keys,
            )?;
            let request = HostStepRequest {
                request_id: "req-linux-1".to_owned(),
                tenant_id: self.tenant_id.clone(),
                operation_id: "op-linux-1".to_owned(),
                step_id: "action-alpha".to_owned(),
                target_id: "target-linux-1".to_owned(),
                adapter_host_id: "adapter-linux-1".to_owned(),
                executor_id: "exec-linux-1".to_owned(),
                lease_id: "lease-linux-1".to_owned(),
                plan_digest,
                action,
                params: params.clone(),
                authorization: HostIpcAuthorization {
                    issued_at_unix: NOW_UNIX - 5,
                    expires_at_unix: NOW_UNIX + 60,
                    envelope: req_env,
                },
            };
            let req_frame = encode_frame(&request.to_json()?)?;

            let peer = PeerIdentity::Unix {
                uid: 1000,
                gid: 1000,
            };
            let acl = HostIpcAclPolicy::for_executor(
                String::from("exec-linux-1"),
                BTreeSet::from([peer.clone()]),
            )?;
            let server_cfg = HostAdapterServerConfig {
                client_acl: acl,
                max_concurrent_connections: 4,
                request_deadline_micros: 10_000_000,
                send_error_frame_on_post_acl_denial: true,
                command_policy: self.command_policy.clone(),
                peer_rejection_audit: PeerRejectionAuditPolicy::default(),
            };
            let server = HostAdapterServer::new(server_cfg)?;

            let lease_binding = HostIpcLeaseBinding::new(
                String::from("lease-linux-1"),
                self.tenant_id.clone(),
                String::from("op-linux-1"),
                String::from("action-alpha"),
                String::from("target-linux-1"),
                String::from("exec-linux-1"),
                lease_window,
            )?;
            let lease_lookup = InMemoryHostIpcLeaseLookup::single(lease_binding);
            let wall_clock = FixedHostIpcClock::new(NOW_UNIX, 5);
            let auth_ctx = HostIpcAuthContext {
                local_target_id: "target-linux-1",
                local_adapter_host_id: "adapter-linux-1",
                lease_lookup: &lease_lookup,
                clock_provider: &wall_clock,
                trusted_max_lease_duration_secs: MAX_EXECUTION_LEASE_DURATION_SECS,
                crypto_profile: CryptoProfile::HybridDefenseInDepth,
                expected_suite: self.suite,
                profile_epoch: 0,
                profile_selection: None,
                profile_exception: None,
                expected_trust_root: None,
                observed_assurance_label: None,
                trusted_keys: &self.ipc_trusted_keys,
                signature_verifier: &TestVerifier,
            };

            let wi_verifier = StubWorkItemVerifier {
                tenant_id: self.tenant_id.clone(),
                action,
                action_kind,
                params,
                lease_window,
            };
            let reverifier = WorkItemStepReverifier::new(&wi_verifier, &wall_clock);

            let mut conn = MockConn::new(peer, req_frame);
            let clock = StubClock::new(1_000, 10);
            let mut replay = HostIpcReplayGuard::new();
            let mut audit = InMemoryHostAuditSink::default();

            let res = server.handle_connection_with_cancel(
                &mut conn,
                &clock,
                &auth_ctx,
                &mut replay,
                &reverifier,
                backend,
                &CryptoEvidenceHasher,
                &mut audit,
                cancel,
            );
            assert!(conn.closed);
            let decoded_resp = conn
                .response
                .as_deref()
                .and_then(|bytes| decode_frame(bytes).ok())
                .and_then(|val| HostStepResponse::from_json(&val).ok());
            Ok((res, decoded_resp))
        }

        #[expect(
            clippy::too_many_arguments,
            reason = "Test helper passes explicit action, params, mock ops, policy override, hasher, and cancel flag"
        )]
        fn dispatch_via_server<H: HostEvidenceHasher>(
            &self,
            action: TypedHostAction,
            action_kind: ActionKind,
            params: BTreeMap<String, JsonValue>,
            ops: MockLinuxOps,
            backend_policy_override: Option<HostCommandPolicy>,
            backend_hasher: H,
            cancel: &AtomicBool,
        ) -> Result<DispatchOutcome, Box<dyn std::error::Error>> {
            let backend_policy =
                backend_policy_override.unwrap_or_else(|| self.command_policy.clone());
            let mut backend = LinuxHostBackend::new(ops, backend_policy, backend_hasher);
            let (res, decoded_resp) = self.dispatch_with_custom_backend(
                action,
                action_kind,
                params,
                &mut backend,
                cancel,
            )?;
            Ok((res, decoded_resp, backend.ops))
        }
    }

    #[test]
    fn backend_narrowing_enums_accept_linux_and_reject_non_linux() {
        for (kind, expected) in [
            (PolicyBackendKind::Sysctl, "sysctl"),
            (PolicyBackendKind::Pam, "pam"),
            (PolicyBackendKind::SystemdUnit, "systemd-unit"),
            (PolicyBackendKind::FirewallRule, "firewall-rule"),
            (PolicyBackendKind::AuditRule, "audit-rule"),
        ] {
            let narrowed = LinuxPolicyBackend::try_from_kind(kind);
            assert!(narrowed.is_ok());
            assert_eq!(narrowed.map(LinuxPolicyBackend::as_str), Ok(expected));
        }
        assert!(LinuxPolicyBackend::try_from_kind(PolicyBackendKind::Registry).is_err());
        assert!(LinuxPolicyBackend::try_from_kind(PolicyBackendKind::Defaults).is_err());

        for (kind, expected) in [
            (ServiceManagerKind::Default, "default"),
            (ServiceManagerKind::Systemd, "systemd"),
            (ServiceManagerKind::OpenRc, "openrc"),
        ] {
            let narrowed = LinuxServiceManager::try_from_kind(kind);
            assert!(narrowed.is_ok());
            assert_eq!(narrowed.map(LinuxServiceManager::as_str), Ok(expected));
        }
        assert!(LinuxServiceManager::try_from_kind(ServiceManagerKind::WindowsScm).is_err());
        assert!(LinuxServiceManager::try_from_kind(ServiceManagerKind::Launchd).is_err());

        for (kind, expected) in [
            (PackageManagerKind::Default, "default"),
            (PackageManagerKind::Apt, "apt"),
            (PackageManagerKind::Dnf, "dnf"),
            (PackageManagerKind::Rpm, "rpm"),
            (PackageManagerKind::Apk, "apk"),
        ] {
            let narrowed = LinuxPackageManager::try_from_kind(kind);
            assert!(narrowed.is_ok());
            assert_eq!(narrowed.map(LinuxPackageManager::as_str), Ok(expected));
        }
        assert!(LinuxPackageManager::try_from_kind(PackageManagerKind::Winget).is_err());
        assert!(LinuxPackageManager::try_from_kind(PackageManagerKind::Msi).is_err());
        assert!(LinuxPackageManager::try_from_kind(PackageManagerKind::Pkg).is_err());
        assert!(LinuxPackageManager::try_from_kind(PackageManagerKind::Homebrew).is_err());
    }

    #[test]
    fn full_host_adapter_server_dispatch_covers_all_seven_linux_actions() -> TestResult {
        let fx = TestFixture::new()?;
        let cancel = AtomicBool::new(false);

        // 1. InspectFacts
        let mut params = BTreeMap::new();
        params.insert(
            "scope".to_owned(),
            JsonValue::String("system-summary".to_owned()),
        );
        let (res, resp, ops) = fx.dispatch_via_server(
            TypedHostAction::InspectFacts,
            ActionKind::Observe,
            params,
            MockLinuxOps::healthy(),
            None,
            CryptoEvidenceHasher,
            &cancel,
        )?;
        assert!(matches!(res, Ok(HostConnectionOutcome::Executed(_))));
        assert_eq!(ops.facts_calls, 1);
        assert_eq!(resp.map(|r| r.outcome), Some(HostStepOutcome::Applied));

        // 2. ManageFile EnsurePresent + group exception + owner/group
        let content_digest = Sha512Digest::from_bytes([0xaa; 64]);
        let mut params = BTreeMap::new();
        params.insert(
            "path".to_owned(),
            JsonValue::String("/etc/munio-managed/shared/app.conf".to_owned()),
        );
        params.insert(
            "operation".to_owned(),
            JsonValue::String("ensure-present".to_owned()),
        );
        params.insert(
            "content_sha512".to_owned(),
            JsonValue::String(content_digest.to_hex()),
        );
        params.insert(
            "mode_octal".to_owned(),
            JsonValue::String("0660".to_owned()),
        );
        params.insert(
            "owner_id".to_owned(),
            JsonValue::String("munio-svc".to_owned()),
        );
        params.insert(
            "group_id".to_owned(),
            JsonValue::String("munio-grp".to_owned()),
        );
        let (res, resp, ops) = fx.dispatch_via_server(
            TypedHostAction::ManageFile,
            ActionKind::Converge,
            params,
            MockLinuxOps::healthy(),
            None,
            CryptoEvidenceHasher,
            &cancel,
        )?;
        assert!(matches!(res, Ok(HostConnectionOutcome::Executed(_))));
        assert_eq!(ops.file_calls, 1);
        assert_eq!(
            ops.last_resolved_root.as_deref(),
            Some("/etc/munio-managed")
        );
        assert_eq!(
            ops.last_file_mode_policy,
            Some(LinuxFileModePolicy {
                allow_group_writable_file: true,
                allow_world_writable_file: false,
            })
        );
        assert_eq!(resp.map(|r| r.outcome), Some(HostStepOutcome::Applied));

        // 2a. ManageFile EnsurePresent + world-writable exception root
        let mut params = BTreeMap::new();
        params.insert(
            "path".to_owned(),
            JsonValue::String("/etc/munio-managed/drop/inbox.dat".to_owned()),
        );
        params.insert(
            "operation".to_owned(),
            JsonValue::String("ensure-present".to_owned()),
        );
        params.insert(
            "content_sha512".to_owned(),
            JsonValue::String(content_digest.to_hex()),
        );
        params.insert(
            "mode_octal".to_owned(),
            JsonValue::String("0666".to_owned()),
        );
        let (res, resp, ops) = fx.dispatch_via_server(
            TypedHostAction::ManageFile,
            ActionKind::Converge,
            params,
            MockLinuxOps::healthy(),
            None,
            CryptoEvidenceHasher,
            &cancel,
        )?;
        assert!(matches!(res, Ok(HostConnectionOutcome::Executed(_))));
        assert_eq!(ops.file_calls, 1);
        assert_eq!(
            ops.last_file_mode_policy,
            Some(LinuxFileModePolicy {
                allow_group_writable_file: true,
                allow_world_writable_file: true,
            })
        );
        assert_eq!(resp.map(|r| r.outcome), Some(HostStepOutcome::Applied));

        // 2b. ManageFile EnsureAbsent
        let mut params = BTreeMap::new();
        params.insert(
            "path".to_owned(),
            JsonValue::String("/etc/munio-managed/stale.conf".to_owned()),
        );
        params.insert(
            "operation".to_owned(),
            JsonValue::String("ensure-absent".to_owned()),
        );
        let (res, resp, ops) = fx.dispatch_via_server(
            TypedHostAction::ManageFile,
            ActionKind::Converge,
            params,
            MockLinuxOps::healthy(),
            None,
            CryptoEvidenceHasher,
            &cancel,
        )?;
        assert!(matches!(res, Ok(HostConnectionOutcome::Executed(_))));
        assert_eq!(ops.file_calls, 1);
        assert_eq!(
            ops.last_file_mode_policy,
            Some(LinuxFileModePolicy {
                allow_group_writable_file: false,
                allow_world_writable_file: false,
            })
        );
        assert_eq!(resp.map(|r| r.outcome), Some(HostStepOutcome::Applied));

        // 2c. ManageFile digest mismatch -> Failed with canonical detail_code
        let mut params = BTreeMap::new();
        params.insert(
            "path".to_owned(),
            JsonValue::String("/etc/munio-managed/app.conf".to_owned()),
        );
        params.insert(
            "operation".to_owned(),
            JsonValue::String("ensure-present".to_owned()),
        );
        params.insert(
            "content_sha512".to_owned(),
            JsonValue::String(content_digest.to_hex()),
        );
        let mut bad_file_ops = MockLinuxOps::healthy();
        bad_file_ops.override_file_digest = Some(Sha512Digest::from_bytes([0xbb; 64]));
        let (res, resp, _) = fx.dispatch_via_server(
            TypedHostAction::ManageFile,
            ActionKind::Converge,
            params,
            bad_file_ops,
            None,
            CryptoEvidenceHasher,
            &cancel,
        )?;
        assert!(matches!(res, Ok(HostConnectionOutcome::Executed(_))));
        assert_eq!(
            resp.as_ref().map(|r| (r.outcome, r.detail_code.as_deref())),
            Some((
                HostStepOutcome::Failed,
                Some(DETAIL_CODE_LINUX_DIGEST_MISMATCH)
            ))
        );

        // 3. ApplyPolicySetting (Sysctl + non-Sysctl Linux + non-Linux Registry refused)
        let desired_val = JsonValue::Int(0);
        let val_canonical = desired_val.to_canonical_string()?;
        let val_digest = try_sha512_domain(
            DOMAIN_HOST_POLICY_VALUE_SHA512_TAG,
            val_canonical.as_bytes(),
        )?;
        let mut params = BTreeMap::new();
        params.insert(
            "setting_key".to_owned(),
            JsonValue::String("net.ipv4.ip_forward".to_owned()),
        );
        params.insert(
            "backend_kind".to_owned(),
            JsonValue::String("sysctl".to_owned()),
        );
        params.insert("operation".to_owned(), JsonValue::String("set".to_owned()));
        params.insert("desired_value".to_owned(), desired_val);
        params.insert(
            "value_digest".to_owned(),
            JsonValue::String(val_digest.to_hex()),
        );
        let (res, resp, ops) = fx.dispatch_via_server(
            TypedHostAction::ApplyPolicySetting,
            ActionKind::Converge,
            params,
            MockLinuxOps::healthy(),
            None,
            CryptoEvidenceHasher,
            &cancel,
        )?;
        assert!(matches!(res, Ok(HostConnectionOutcome::Executed(_))));
        assert_eq!(ops.policy_calls, 1);
        assert_eq!(
            ops.last_proc_sys,
            Some(vec![
                "net".to_owned(),
                "ipv4".to_owned(),
                "ip_forward".to_owned()
            ])
        );
        assert_eq!(resp.map(|r| r.outcome), Some(HostStepOutcome::Applied));

        // 3b. Non-Linux policy backend (Registry) refused without calling ops
        let mut params = BTreeMap::new();
        params.insert(
            "setting_key".to_owned(),
            JsonValue::String("HKLM\\Software\\Acme\\Flag".to_owned()),
        );
        params.insert(
            "backend_kind".to_owned(),
            JsonValue::String("registry".to_owned()),
        );
        params.insert(
            "operation".to_owned(),
            JsonValue::String("delete".to_owned()),
        );
        let (res, resp, ops) = fx.dispatch_via_server(
            TypedHostAction::ApplyPolicySetting,
            ActionKind::Converge,
            params,
            MockLinuxOps::healthy(),
            None,
            CryptoEvidenceHasher,
            &cancel,
        )?;
        assert!(matches!(res, Ok(HostConnectionOutcome::Executed(_))));
        assert_eq!(ops.policy_calls, 0);
        assert_eq!(
            resp.as_ref().map(|r| (r.outcome, r.detail_code.as_deref())),
            Some((
                HostStepOutcome::Refused,
                Some(DETAIL_CODE_LINUX_POLICY_BACKEND_UNSUPPORTED)
            ))
        );

        // 3c. SystemdUnit Linux backend succeeds with proc_sys_components = None
        let mut params = BTreeMap::new();
        params.insert(
            "setting_key".to_owned(),
            JsonValue::String("acme-app.service:MemoryMax".to_owned()),
        );
        params.insert(
            "backend_kind".to_owned(),
            JsonValue::String("systemd-unit".to_owned()),
        );
        params.insert(
            "operation".to_owned(),
            JsonValue::String("delete".to_owned()),
        );
        let (res, _, ops) = fx.dispatch_via_server(
            TypedHostAction::ApplyPolicySetting,
            ActionKind::Converge,
            params,
            MockLinuxOps::healthy(),
            None,
            CryptoEvidenceHasher,
            &cancel,
        )?;
        assert!(matches!(res, Ok(HostConnectionOutcome::Executed(_))));
        assert_eq!(ops.last_proc_sys, None);

        // 4. ManageService (Systemd succeeds, WindowsScm refused)
        let mut params = BTreeMap::new();
        params.insert(
            "service_name".to_owned(),
            JsonValue::String("acme-worker.service".to_owned()),
        );
        params.insert(
            "desired_state".to_owned(),
            JsonValue::String(ServiceDesiredState::Restarted.as_str().to_owned()),
        );
        params.insert(
            "manager".to_owned(),
            JsonValue::String("systemd".to_owned()),
        );
        let (res, resp, ops) = fx.dispatch_via_server(
            TypedHostAction::ManageService,
            ActionKind::Converge,
            params,
            MockLinuxOps::healthy(),
            None,
            CryptoEvidenceHasher,
            &cancel,
        )?;
        assert!(matches!(res, Ok(HostConnectionOutcome::Executed(_))));
        assert_eq!(ops.service_calls, 1);
        assert_eq!(resp.map(|r| r.outcome), Some(HostStepOutcome::Applied));

        let mut params = BTreeMap::new();
        params.insert(
            "service_name".to_owned(),
            JsonValue::String("acme-worker.service".to_owned()),
        );
        params.insert(
            "desired_state".to_owned(),
            JsonValue::String("started".to_owned()),
        );
        params.insert(
            "manager".to_owned(),
            JsonValue::String("windows-scm".to_owned()),
        );
        let (res, resp, ops) = fx.dispatch_via_server(
            TypedHostAction::ManageService,
            ActionKind::Converge,
            params,
            MockLinuxOps::healthy(),
            None,
            CryptoEvidenceHasher,
            &cancel,
        )?;
        assert!(matches!(res, Ok(HostConnectionOutcome::Executed(_))));
        assert_eq!(ops.service_calls, 0);
        assert_eq!(
            resp.as_ref().map(|r| (r.outcome, r.detail_code.as_deref())),
            Some((
                HostStepOutcome::Refused,
                Some(DETAIL_CODE_LINUX_SERVICE_MANAGER_UNSUPPORTED)
            ))
        );

        // 5. ManagePackage (Apt install succeeds, digest mismatch fails, remove succeeds, Winget refused)
        let pkg_digest = Sha512Digest::from_bytes([0xcc; 64]);
        let mut params = BTreeMap::new();
        params.insert(
            "package_name".to_owned(),
            JsonValue::String("acme-tools".to_owned()),
        );
        params.insert("version".to_owned(), JsonValue::String("1.2.3".to_owned()));
        params.insert(
            "operation".to_owned(),
            JsonValue::String("install".to_owned()),
        );
        params.insert(
            "artifact_sha512".to_owned(),
            JsonValue::String(pkg_digest.to_hex()),
        );
        params.insert("manager".to_owned(), JsonValue::String("apt".to_owned()));
        let (res, resp, ops) = fx.dispatch_via_server(
            TypedHostAction::ManagePackage,
            ActionKind::Converge,
            params.clone(),
            MockLinuxOps::healthy(),
            None,
            CryptoEvidenceHasher,
            &cancel,
        )?;
        assert!(matches!(res, Ok(HostConnectionOutcome::Executed(_))));
        assert_eq!(ops.package_calls, 1);
        assert_eq!(resp.map(|r| r.outcome), Some(HostStepOutcome::Applied));

        let mut bad_pkg_ops = MockLinuxOps::healthy();
        bad_pkg_ops.override_pkg_digest = Some(Sha512Digest::from_bytes([0xdd; 64]));
        let (res, resp, _) = fx.dispatch_via_server(
            TypedHostAction::ManagePackage,
            ActionKind::Converge,
            params,
            bad_pkg_ops,
            None,
            CryptoEvidenceHasher,
            &cancel,
        )?;
        assert!(matches!(res, Ok(HostConnectionOutcome::Executed(_))));
        assert_eq!(
            resp.as_ref().map(|r| (r.outcome, r.detail_code.as_deref())),
            Some((
                HostStepOutcome::Failed,
                Some(DETAIL_CODE_LINUX_DIGEST_MISMATCH)
            ))
        );

        let mut remove_params = BTreeMap::new();
        remove_params.insert(
            "package_name".to_owned(),
            JsonValue::String("acme-tools".to_owned()),
        );
        remove_params.insert("version".to_owned(), JsonValue::String("1.2.3".to_owned()));
        remove_params.insert(
            "operation".to_owned(),
            JsonValue::String("remove".to_owned()),
        );
        remove_params.insert("manager".to_owned(), JsonValue::String("apt".to_owned()));
        let (res, resp, ops) = fx.dispatch_via_server(
            TypedHostAction::ManagePackage,
            ActionKind::Converge,
            remove_params,
            MockLinuxOps::healthy(),
            None,
            CryptoEvidenceHasher,
            &cancel,
        )?;
        assert!(matches!(res, Ok(HostConnectionOutcome::Executed(_))));
        assert_eq!(ops.package_calls, 1);
        assert_eq!(resp.map(|r| r.outcome), Some(HostStepOutcome::Applied));

        let mut params = BTreeMap::new();
        params.insert(
            "package_name".to_owned(),
            JsonValue::String("acme-tools".to_owned()),
        );
        params.insert("version".to_owned(), JsonValue::String("1.2.3".to_owned()));
        params.insert(
            "operation".to_owned(),
            JsonValue::String("remove".to_owned()),
        );
        params.insert("manager".to_owned(), JsonValue::String("winget".to_owned()));
        let (res, resp, ops) = fx.dispatch_via_server(
            TypedHostAction::ManagePackage,
            ActionKind::Converge,
            params,
            MockLinuxOps::healthy(),
            None,
            CryptoEvidenceHasher,
            &cancel,
        )?;
        assert!(matches!(res, Ok(HostConnectionOutcome::Executed(_))));
        assert_eq!(ops.package_calls, 0);
        assert_eq!(
            resp.as_ref().map(|r| (r.outcome, r.detail_code.as_deref())),
            Some((
                HostStepOutcome::Refused,
                Some(DETAIL_CODE_LINUX_PACKAGE_MANAGER_UNSUPPORTED)
            ))
        );

        // 6. ScheduleReboot (succeeds -> RebootRequired; unscheduled -> Failed; policy denied -> Refused)
        let mut params = BTreeMap::new();
        params.insert(
            "checkpoint_id".to_owned(),
            JsonValue::String("ckpt-1".to_owned()),
        );
        params.insert("delay_secs".to_owned(), JsonValue::Int(30));
        params.insert(
            "reason_code".to_owned(),
            JsonValue::String("kernel-upgrade".to_owned()),
        );
        let (res, resp, ops) = fx.dispatch_via_server(
            TypedHostAction::ScheduleReboot,
            ActionKind::Converge,
            params.clone(),
            MockLinuxOps::healthy(),
            None,
            CryptoEvidenceHasher,
            &cancel,
        )?;
        assert!(matches!(res, Ok(HostConnectionOutcome::Executed(_))));
        assert_eq!(ops.reboot_calls, 1);
        assert_eq!(
            resp.map(|r| r.outcome),
            Some(HostStepOutcome::RebootRequired)
        );

        let mut unsched_ops = MockLinuxOps::healthy();
        unsched_ops.reboot_scheduled = false;
        let (res, resp, _) = fx.dispatch_via_server(
            TypedHostAction::ScheduleReboot,
            ActionKind::Converge,
            params.clone(),
            unsched_ops,
            None,
            CryptoEvidenceHasher,
            &cancel,
        )?;
        assert!(matches!(res, Ok(HostConnectionOutcome::Executed(_))));
        assert_eq!(
            resp.as_ref().map(|r| (r.outcome, r.detail_code.as_deref())),
            Some((
                HostStepOutcome::Failed,
                Some(DETAIL_CODE_LINUX_SYSTEM_OP_FAILED)
            ))
        );

        let deny_reboot_policy = fx.command_policy.clone().with_reboot(RebootPolicy {
            allow_schedule_reboot: false,
            max_delay_secs: 0,
        });
        let (res, resp, ops) = fx.dispatch_via_server(
            TypedHostAction::ScheduleReboot,
            ActionKind::Converge,
            params.clone(),
            MockLinuxOps::healthy(),
            Some(deny_reboot_policy),
            CryptoEvidenceHasher,
            &cancel,
        )?;
        assert!(matches!(res, Ok(HostConnectionOutcome::Executed(_))));
        assert_eq!(ops.reboot_calls, 0);
        assert_eq!(
            resp.as_ref().map(|r| (r.outcome, r.detail_code.as_deref())),
            Some((
                HostStepOutcome::Refused,
                Some(DETAIL_CODE_LINUX_CONFINEMENT_DENIED)
            ))
        );

        let tight_delay_policy = fx
            .command_policy
            .clone()
            .with_reboot(RebootPolicy::allow_up_to(10)?);
        let (res, resp, ops) = fx.dispatch_via_server(
            TypedHostAction::ScheduleReboot,
            ActionKind::Converge,
            params,
            MockLinuxOps::healthy(),
            Some(tight_delay_policy),
            CryptoEvidenceHasher,
            &cancel,
        )?;
        assert!(matches!(res, Ok(HostConnectionOutcome::Executed(_))));
        assert_eq!(ops.reboot_calls, 0);
        assert_eq!(
            resp.as_ref().map(|r| (r.outcome, r.detail_code.as_deref())),
            Some((
                HostStepOutcome::Refused,
                Some(DETAIL_CODE_LINUX_CONFINEMENT_DENIED)
            ))
        );

        // 7. VerifyPostcondition (FileDigest under read-only root + mismatch + value check)
        let expected_file_digest = Sha512Digest::from_bytes([0xee; 64]);
        let mut params = BTreeMap::new();
        params.insert(
            "check_kind".to_owned(),
            JsonValue::String("file-digest".to_owned()),
        );
        params.insert(
            "subject_id".to_owned(),
            JsonValue::String("/var/opt/munio-ro/release.json".to_owned()),
        );
        params.insert(
            "expected_digest".to_owned(),
            JsonValue::String(expected_file_digest.to_hex()),
        );
        let mut post_ops = MockLinuxOps::healthy();
        post_ops.postcondition_obs = Some(LinuxPostconditionObservation {
            observed_digest: Some(expected_file_digest),
            observed_value: None,
        });
        let (res, resp, ops) = fx.dispatch_via_server(
            TypedHostAction::VerifyPostcondition,
            ActionKind::Verify,
            params.clone(),
            post_ops,
            None,
            CryptoEvidenceHasher,
            &cancel,
        )?;
        assert!(matches!(res, Ok(HostConnectionOutcome::Executed(_))));
        assert_eq!(ops.postcondition_calls, 1);
        assert_eq!(ops.last_resolved_root.as_deref(), Some("/var/opt/munio-ro"));
        assert_eq!(resp.map(|r| r.outcome), Some(HostStepOutcome::Applied));

        let mut mismatch_ops = MockLinuxOps::healthy();
        mismatch_ops.postcondition_obs = Some(LinuxPostconditionObservation {
            observed_digest: Some(Sha512Digest::from_bytes([0xff; 64])),
            observed_value: None,
        });
        let (res, resp, _) = fx.dispatch_via_server(
            TypedHostAction::VerifyPostcondition,
            ActionKind::Verify,
            params,
            mismatch_ops,
            None,
            CryptoEvidenceHasher,
            &cancel,
        )?;
        assert!(matches!(res, Ok(HostConnectionOutcome::Executed(_))));
        assert_eq!(
            resp.as_ref().map(|r| (r.outcome, r.detail_code.as_deref())),
            Some((
                HostStepOutcome::Failed,
                Some(DETAIL_CODE_LINUX_POSTCONDITION_MISMATCH)
            ))
        );

        let mut val_params = BTreeMap::new();
        val_params.insert(
            "check_kind".to_owned(),
            JsonValue::String("service-state".to_owned()),
        );
        val_params.insert(
            "subject_id".to_owned(),
            JsonValue::String("acme-worker.service".to_owned()),
        );
        val_params.insert(
            "expected_value".to_owned(),
            JsonValue::String("active".to_owned()),
        );
        let mut val_ok_ops = MockLinuxOps::healthy();
        val_ok_ops.postcondition_obs = Some(LinuxPostconditionObservation {
            observed_digest: None,
            observed_value: Some("active".to_owned()),
        });
        let (res, resp, _) = fx.dispatch_via_server(
            TypedHostAction::VerifyPostcondition,
            ActionKind::Verify,
            val_params.clone(),
            val_ok_ops,
            None,
            CryptoEvidenceHasher,
            &cancel,
        )?;
        assert!(matches!(res, Ok(HostConnectionOutcome::Executed(_))));
        assert_eq!(resp.map(|r| r.outcome), Some(HostStepOutcome::Applied));

        let mut val_bad_ops = MockLinuxOps::healthy();
        val_bad_ops.postcondition_obs = Some(LinuxPostconditionObservation {
            observed_digest: None,
            observed_value: Some("inactive".to_owned()),
        });
        let (res, resp, _) = fx.dispatch_via_server(
            TypedHostAction::VerifyPostcondition,
            ActionKind::Verify,
            val_params,
            val_bad_ops,
            None,
            CryptoEvidenceHasher,
            &cancel,
        )?;
        assert!(matches!(res, Ok(HostConnectionOutcome::Executed(_))));
        assert_eq!(
            resp.as_ref().map(|r| (r.outcome, r.detail_code.as_deref())),
            Some((
                HostStepOutcome::Failed,
                Some(DETAIL_CODE_LINUX_POSTCONDITION_MISMATCH)
            ))
        );

        Ok(())
    }

    #[test]
    fn backend_defense_in_depth_refuses_policy_drift_and_propagates_ops_errors() -> TestResult {
        let fx = TestFixture::new()?;
        let cancel = AtomicBool::new(false);

        // Backend policy stricter than server policy: empty managed roots refuses ManageFile.
        let content_digest = Sha512Digest::from_bytes([0xaa; 64]);
        let mut params = BTreeMap::new();
        params.insert(
            "path".to_owned(),
            JsonValue::String("/etc/munio-managed/app.conf".to_owned()),
        );
        params.insert(
            "operation".to_owned(),
            JsonValue::String("ensure-present".to_owned()),
        );
        params.insert(
            "content_sha512".to_owned(),
            JsonValue::String(content_digest.to_hex()),
        );
        let (res, resp, ops) = fx.dispatch_via_server(
            TypedHostAction::ManageFile,
            ActionKind::Converge,
            params.clone(),
            MockLinuxOps::healthy(),
            Some(HostCommandPolicy::default()),
            CryptoEvidenceHasher,
            &cancel,
        )?;
        assert!(matches!(res, Ok(HostConnectionOutcome::Executed(_))));
        assert_eq!(ops.file_calls, 0);
        assert_eq!(
            resp.as_ref().map(|r| (r.outcome, r.detail_code.as_deref())),
            Some((
                HostStepOutcome::Refused,
                Some(DETAIL_CODE_LINUX_CONFINEMENT_DENIED)
            ))
        );

        // Backend policy without owner/group/group-write exception refuses cleanly.
        let strict_root = HostManagedRoot::parse("/etc/munio-managed")?;
        let strict_file_policy = FileTargetPolicy::new(vec![strict_root]);
        let strict_backend_policy = fx.command_policy.clone().with_file(strict_file_policy);
        let mut mode_params = params.clone();
        mode_params.insert(
            "path".to_owned(),
            JsonValue::String("/etc/munio-managed/shared/a.conf".to_owned()),
        );
        mode_params.insert(
            "mode_octal".to_owned(),
            JsonValue::String("0660".to_owned()),
        );
        let (res, resp, ops) = fx.dispatch_via_server(
            TypedHostAction::ManageFile,
            ActionKind::Converge,
            mode_params,
            MockLinuxOps::healthy(),
            Some(strict_backend_policy.clone()),
            CryptoEvidenceHasher,
            &cancel,
        )?;
        assert!(matches!(res, Ok(HostConnectionOutcome::Executed(_))));
        assert_eq!(ops.file_calls, 0);
        assert_eq!(resp.map(|r| r.outcome), Some(HostStepOutcome::Refused));

        let mut owner_params = params.clone();
        owner_params.insert(
            "owner_id".to_owned(),
            JsonValue::String("munio-svc".to_owned()),
        );
        let (res, resp, ops) = fx.dispatch_via_server(
            TypedHostAction::ManageFile,
            ActionKind::Converge,
            owner_params,
            MockLinuxOps::healthy(),
            Some(strict_backend_policy.clone()),
            CryptoEvidenceHasher,
            &cancel,
        )?;
        assert!(matches!(res, Ok(HostConnectionOutcome::Executed(_))));
        assert_eq!(ops.file_calls, 0);
        assert_eq!(resp.map(|r| r.outcome), Some(HostStepOutcome::Refused));

        let mut group_params = params;
        group_params.insert(
            "group_id".to_owned(),
            JsonValue::String("munio-grp".to_owned()),
        );
        let (res, resp, ops) = fx.dispatch_via_server(
            TypedHostAction::ManageFile,
            ActionKind::Converge,
            group_params,
            MockLinuxOps::healthy(),
            Some(strict_backend_policy),
            CryptoEvidenceHasher,
            &cancel,
        )?;
        assert!(matches!(res, Ok(HostConnectionOutcome::Executed(_))));
        assert_eq!(ops.file_calls, 0);
        assert_eq!(resp.map(|r| r.outcome), Some(HostStepOutcome::Refused));

        // VerifyPostcondition FileDigest refused when backend policy has no read roots.
        let mut post_params = BTreeMap::new();
        post_params.insert(
            "check_kind".to_owned(),
            JsonValue::String("file-digest".to_owned()),
        );
        post_params.insert(
            "subject_id".to_owned(),
            JsonValue::String("/var/opt/munio-ro/release.json".to_owned()),
        );
        post_params.insert(
            "expected_digest".to_owned(),
            JsonValue::String(Sha512Digest::from_bytes([0xee; 64]).to_hex()),
        );
        let (res, resp, ops) = fx.dispatch_via_server(
            TypedHostAction::VerifyPostcondition,
            ActionKind::Verify,
            post_params,
            MockLinuxOps::healthy(),
            Some(HostCommandPolicy::default()),
            CryptoEvidenceHasher,
            &cancel,
        )?;
        assert!(matches!(res, Ok(HostConnectionOutcome::Executed(_))));
        assert_eq!(ops.postcondition_calls, 0);
        assert_eq!(
            resp.as_ref().map(|r| (r.outcome, r.detail_code.as_deref())),
            Some((
                HostStepOutcome::Refused,
                Some(DETAIL_CODE_LINUX_CONFINEMENT_DENIED)
            ))
        );

        // Underlying ops error propagates into server BackendFailure response.
        let mut fail_ops = MockLinuxOps::healthy();
        fail_ops.fail_ops = true;
        let mut fact_params = BTreeMap::new();
        fact_params.insert("scope".to_owned(), JsonValue::String("hardware".to_owned()));
        let (res, resp, ops) = fx.dispatch_via_server(
            TypedHostAction::InspectFacts,
            ActionKind::Observe,
            fact_params.clone(),
            fail_ops,
            None,
            CryptoEvidenceHasher,
            &cancel,
        )?;
        assert!(matches!(res, Ok(HostConnectionOutcome::RefusedOrFailed(_))));
        assert_eq!(ops.facts_calls, 1);
        assert_eq!(resp.map(|r| r.outcome), Some(HostStepOutcome::Failed));

        // Evidence hasher failure propagates as a backend transport failure.
        let (res, resp, _) = fx.dispatch_via_server(
            TypedHostAction::InspectFacts,
            ActionKind::Observe,
            fact_params,
            MockLinuxOps::healthy(),
            None,
            FailingEvidenceHasher,
            &cancel,
        )?;
        assert!(matches!(res, Ok(HostConnectionOutcome::RefusedOrFailed(_))));
        assert_eq!(resp.map(|r| r.outcome), Some(HostStepOutcome::Failed));

        // Accessor coverage on LinuxHostBackend.
        let mut backend = LinuxHostBackend::new(
            MockLinuxOps::healthy(),
            fx.command_policy.clone(),
            CryptoEvidenceHasher,
        );
        assert_eq!(backend.command_policy(), &fx.command_policy);
        assert_eq!(backend.ops().facts_calls, 0);
        backend.ops_mut().facts_calls = 7;
        assert_eq!(backend.ops().facts_calls, 7);
        assert_eq!(
            FileModeOctal::parse("0640").map(FileModeOctal::bits),
            Ok(0o640)
        );

        Ok(())
    }

    #[test]
    fn backend_direct_defense_in_depth_branches_and_cancellation() -> TestResult {
        struct ProbeBackend<'a> {
            command_policy: &'a HostCommandPolicy,
            probe_error: Option<String>,
        }

        impl HostStepBackend for ProbeBackend<'_> {
            fn execute_step(
                &mut self,
                step: &VerifiedHostStep,
                ctx: &HostStepExecutionContext<'_>,
            ) -> Result<HostStepExecutionOutput, HostError> {
                let mut backend = LinuxHostBackend::new(
                    MockLinuxOps::healthy(),
                    self.command_policy.clone(),
                    CryptoEvidenceHasher,
                );

                // 1. Cooperative cancellation and expired deadline via check_ctx_budget.
                let clock = StubClock::new(1_000, 10);
                let cancelled = AtomicBool::new(true);
                let cancelled_ctx = HostStepExecutionContext::new(
                    &clock,
                    5_000,
                    Duration::from_millis(4),
                    &cancelled,
                );
                if LinuxHostBackend::<MockLinuxOps, CryptoEvidenceHasher>::check_ctx_budget(
                    &cancelled_ctx,
                )
                .is_ok()
                {
                    self.probe_error = Some("cancelled context should fail closed".to_owned());
                }
                let not_cancelled = AtomicBool::new(false);
                let expired_ctx =
                    HostStepExecutionContext::new(&clock, 500, Duration::ZERO, &not_cancelled);
                if LinuxHostBackend::<MockLinuxOps, CryptoEvidenceHasher>::check_ctx_budget(
                    &expired_ctx,
                )
                .is_ok()
                {
                    self.probe_error = Some("expired context should fail closed".to_owned());
                }

                // 2. ManageFile: invalid POSIX owner_id, invalid group_id, missing EnsurePresent digest.
                let managed_path = match HostFilePath::parse("/etc/munio-managed/app.conf") {
                    Ok(p) => p,
                    Err(_) => {
                        self.probe_error = Some("failed to parse managed path".to_owned());
                        return Err(HostError::BackendFailure("fixture path parse failed"));
                    }
                };
                let valid_digest = Sha512Digest::from_bytes([0x11; 64]);

                let bad_owner_cmd = ManageFileCommand {
                    path: managed_path.clone(),
                    operation: FileOperation::EnsurePresent,
                    content_sha512: Some(valid_digest),
                    mode_octal: None,
                    owner_id: Some("bad;owner".to_owned()),
                    group_id: None,
                };
                let out = backend.handle_manage_file(step, &bad_owner_cmd, ctx)?;
                if out.outcome != HostStepOutcome::Refused
                    || out.detail_code.as_deref() != Some(DETAIL_CODE_LINUX_CONFINEMENT_DENIED)
                    || backend.ops().file_calls != 0
                {
                    self.probe_error = Some("invalid owner_id should refuse before ops".to_owned());
                }

                let bad_group_cmd = ManageFileCommand {
                    path: managed_path.clone(),
                    operation: FileOperation::EnsurePresent,
                    content_sha512: Some(valid_digest),
                    mode_octal: None,
                    owner_id: None,
                    group_id: Some("bad;group".to_owned()),
                };
                let out = backend.handle_manage_file(step, &bad_group_cmd, ctx)?;
                if out.outcome != HostStepOutcome::Refused
                    || out.detail_code.as_deref() != Some(DETAIL_CODE_LINUX_CONFINEMENT_DENIED)
                    || backend.ops().file_calls != 0
                {
                    self.probe_error = Some("invalid group_id should refuse before ops".to_owned());
                }

                let missing_file_digest_cmd = ManageFileCommand {
                    path: managed_path,
                    operation: FileOperation::EnsurePresent,
                    content_sha512: None,
                    mode_octal: None,
                    owner_id: None,
                    group_id: None,
                };
                let out = backend.handle_manage_file(step, &missing_file_digest_cmd, ctx)?;
                if out.outcome != HostStepOutcome::Refused
                    || out.detail_code.as_deref() != Some(DETAIL_CODE_LINUX_CONFINEMENT_DENIED)
                    || backend.ops().file_calls != 0
                {
                    self.probe_error = Some(
                        "EnsurePresent without content_sha512 should refuse before ops".to_owned(),
                    );
                }

                // 3. ApplyPolicySetting: protected key, invalid sysctl syntax, and non-sysctl backend.
                let protected_policy_cmd = ApplyPolicySettingCommand {
                    setting_key: "kernel.modules_disabled".to_owned(),
                    backend_kind: PolicyBackendKind::Sysctl,
                    operation: munio_host::PolicySettingOperation::Set,
                    value_digest: Some(valid_digest),
                    desired_value: Some(JsonValue::Int(1)),
                };
                let out = backend.handle_apply_policy_setting(step, &protected_policy_cmd, ctx)?;
                if out.outcome != HostStepOutcome::Refused
                    || out.detail_code.as_deref() != Some(DETAIL_CODE_LINUX_CONFINEMENT_DENIED)
                    || backend.ops().policy_calls != 0
                {
                    self.probe_error =
                        Some("protected policy setting should refuse before ops".to_owned());
                }

                let bad_sysctl_cmd = ApplyPolicySettingCommand {
                    setting_key: "net..bad".to_owned(),
                    backend_kind: PolicyBackendKind::Sysctl,
                    operation: munio_host::PolicySettingOperation::Set,
                    value_digest: Some(valid_digest),
                    desired_value: Some(JsonValue::Int(1)),
                };
                let out = backend.handle_apply_policy_setting(step, &bad_sysctl_cmd, ctx)?;
                if out.outcome != HostStepOutcome::Refused
                    || out.detail_code.as_deref() != Some(DETAIL_CODE_LINUX_CONFINEMENT_DENIED)
                    || backend.ops().policy_calls != 0
                {
                    self.probe_error =
                        Some("malformed sysctl key should refuse before ops".to_owned());
                }

                let systemd_unit_policy_cmd = ApplyPolicySettingCommand {
                    setting_key: "acme-app.service:Restart".to_owned(),
                    backend_kind: PolicyBackendKind::SystemdUnit,
                    operation: munio_host::PolicySettingOperation::Set,
                    value_digest: Some(valid_digest),
                    desired_value: Some(JsonValue::String("on-failure".to_owned())),
                };
                let out =
                    backend.handle_apply_policy_setting(step, &systemd_unit_policy_cmd, ctx)?;
                if out.outcome != HostStepOutcome::Applied
                    || backend.ops().policy_calls != 1
                    || backend.ops().last_proc_sys.is_some()
                {
                    self.probe_error = Some(
                        "non-sysctl Linux policy backend should apply with None proc_sys"
                            .to_owned(),
                    );
                }

                // 4. ManageService: protected service name refused before ops.
                let protected_service_cmd = ManageServiceCommand {
                    service_name: "sshd.service".to_owned(),
                    desired_state: ServiceDesiredState::Stopped,
                    manager: ServiceManagerKind::Systemd,
                };
                let out = backend.handle_manage_service(step, &protected_service_cmd, ctx)?;
                if out.outcome != HostStepOutcome::Refused
                    || out.detail_code.as_deref() != Some(DETAIL_CODE_LINUX_CONFINEMENT_DENIED)
                    || backend.ops().service_calls != 0
                {
                    self.probe_error =
                        Some("protected service name should refuse before ops".to_owned());
                }

                // 5. ManagePackage: protected package name and missing artifact_sha512 on Install/Upgrade.
                let protected_pkg_cmd = ManagePackageCommand {
                    package_name: "linux-image-6.12".to_owned(),
                    version: "6.12.0".to_owned(),
                    operation: PackageOperation::Remove,
                    artifact_sha512: None,
                    manager: PackageManagerKind::Apt,
                };
                let out = backend.handle_manage_package(step, &protected_pkg_cmd, ctx)?;
                if out.outcome != HostStepOutcome::Refused
                    || out.detail_code.as_deref() != Some(DETAIL_CODE_LINUX_CONFINEMENT_DENIED)
                    || backend.ops().package_calls != 0
                {
                    self.probe_error =
                        Some("protected package name should refuse before ops".to_owned());
                }

                for op in [PackageOperation::Install, PackageOperation::Upgrade] {
                    let missing_pkg_digest_cmd = ManagePackageCommand {
                        package_name: "acme-tools".to_owned(),
                        version: "1.2.3".to_owned(),
                        operation: op,
                        artifact_sha512: None,
                        manager: PackageManagerKind::Apt,
                    };
                    let out = backend.handle_manage_package(step, &missing_pkg_digest_cmd, ctx)?;
                    if out.outcome != HostStepOutcome::Refused
                        || out.detail_code.as_deref() != Some(DETAIL_CODE_LINUX_CONFINEMENT_DENIED)
                        || backend.ops().package_calls != 0
                    {
                        self.probe_error = Some(
                            "package install/upgrade without artifact_sha512 should refuse before ops"
                                .to_owned(),
                        );
                    }
                }

                // 6. ScheduleReboot: exact max_delay_secs admitted; u64::MAX effective_delay_secs
                // overflows i64 cleanly.
                let exact_delay_cmd = ScheduleRebootCommand {
                    checkpoint_id: "ckpt-exact-max-delay".to_owned(),
                    delay_secs: self.command_policy.reboot.max_delay_secs,
                    reason_code: "kernel_update".to_owned(),
                };
                let exact_out = backend.handle_schedule_reboot(step, &exact_delay_cmd, ctx)?;
                if exact_out.outcome != HostStepOutcome::RebootRequired {
                    self.probe_error = Some(
                        "reboot with exact max_delay_secs should return RebootRequired".to_owned(),
                    );
                }

                backend.ops_mut().override_reboot_delay = Some(u64::MAX);
                let reboot_cmd = ScheduleRebootCommand {
                    checkpoint_id: "ckpt-overflow".to_owned(),
                    delay_secs: 60,
                    reason_code: "kernel_update".to_owned(),
                };
                if backend
                    .handle_schedule_reboot(step, &reboot_cmd, ctx)
                    .is_ok()
                {
                    self.probe_error =
                        Some("reboot effective_delay_secs > i64::MAX should fail".to_owned());
                }

                // 7. VerifyPostcondition: FileDigest with invalid HostFilePath refused before ops.
                let bad_post_cmd = VerifyPostconditionCommand {
                    check_kind: PostconditionCheckKind::FileDigest,
                    subject_id: "relative/not-abs".to_owned(),
                    expected_digest: Some(valid_digest),
                    expected_value: None,
                };
                let out = backend.handle_verify_postcondition(step, &bad_post_cmd, ctx)?;
                if out.outcome != HostStepOutcome::Refused
                    || out.detail_code.as_deref() != Some(DETAIL_CODE_LINUX_CONFINEMENT_DENIED)
                    || backend.ops().postcondition_calls != 0
                {
                    self.probe_error = Some(
                        "invalid file-digest postcondition path should refuse before ops"
                            .to_owned(),
                    );
                }

                // Return a valid InspectFacts output so HostAdapterServer completes cleanly.
                backend.execute_step(step, ctx)
            }
        }

        let fx = TestFixture::new()?;
        let cancel = AtomicBool::new(false);
        let mut fact_params = BTreeMap::new();
        fact_params.insert("scope".to_owned(), JsonValue::String("hardware".to_owned()));

        let mut probe = ProbeBackend {
            command_policy: &fx.command_policy,
            probe_error: None,
        };
        let (outcome, resp) = fx.dispatch_with_custom_backend(
            TypedHostAction::InspectFacts,
            ActionKind::Observe,
            fact_params,
            &mut probe,
            &cancel,
        )?;
        assert_eq!(probe.probe_error, None);
        assert!(matches!(outcome, Ok(HostConnectionOutcome::Executed(_))));
        assert_eq!(resp.map(|r| r.outcome), Some(HostStepOutcome::Applied));

        Ok(())
    }

    #[test]
    fn evidence_digest_binds_execution_identity_fields_and_file_metadata() -> TestResult {
        let fx = TestFixture::new()?;
        let cancel = AtomicBool::new(false);

        // 1. Verify canonical MCJ-1 envelope matches the exact execution-binding fields
        //    (version, adapter_host_id, executor_id, lease_id, plan_digest) and mutating any
        //    single binding field alters the evidence digest.
        let mut fact_params = BTreeMap::new();
        fact_params.insert("scope".to_owned(), JsonValue::String("hardware".to_owned()));

        let lease_window = LeaseWindow {
            issued_at_unix: NOW_UNIX - 100,
            expires_at_unix: NOW_UNIX + 900,
            max_duration_secs: 1_800,
        };
        let (_verified, plan_digest) = build_verified_work_item(
            &fx.tenant_id,
            TypedHostAction::InspectFacts,
            ActionKind::Observe,
            &fact_params,
            lease_window,
        )?;

        let (_, resp_opt, _) = fx.dispatch_via_server(
            TypedHostAction::InspectFacts,
            ActionKind::Observe,
            fact_params,
            MockLinuxOps::healthy(),
            None,
            CryptoEvidenceHasher,
            &cancel,
        )?;
        let resp = resp_opt.ok_or("expected InspectFacts response")?;
        assert_eq!(resp.outcome, HostStepOutcome::Applied);

        let expected_payload = build_facts_evidence_json(
            FactScope::Hardware,
            &[],
            &LinuxHostFactsInput {
                kernel_sysname: "Linux".to_owned(),
                kernel_release: "6.12.0".to_owned(),
                machine_arch: "x86_64".to_owned(),
                hostname: "linux-node-01".to_owned(),
                os_release: Some(LinuxOsRelease {
                    id: "debian".to_owned(),
                    name: "Debian GNU/Linux".to_owned(),
                    version_id: Some("13".to_owned()),
                    pretty_name: Some("Debian 13".to_owned()),
                    build_id: None,
                }),
                memory: Some(LinuxMemoryFacts {
                    mem_total_kib: 16_384_000,
                    mem_available_kib: 12_000_000,
                    swap_total_kib: 4_096_000,
                    swap_free_kib: 4_096_000,
                }),
                cpu: Some(LinuxCpuFacts {
                    logical_cpus: 8,
                    model_name: Some("Test CPU".to_owned()),
                }),
                uptime_secs: Some(3600),
                boot_id: Some("0193a8b2-7c4d-4e01-8a9b-0123456789ab".to_owned()),
                ..LinuxHostFactsInput::default()
            },
        )?;

        let build_expected_digest = |version: i64,
                                     adapter_host_id: &str,
                                     executor_id: &str,
                                     lease_id: &str,
                                     plan_dig: Sha512Digest|
         -> Result<Sha512Digest, Box<dyn std::error::Error>> {
            let mut env = BTreeMap::new();
            env.insert("version".to_owned(), JsonValue::Int(version));
            env.insert("platform".to_owned(), JsonValue::String("linux".to_owned()));
            env.insert(
                "request_id".to_owned(),
                JsonValue::String("req-linux-1".to_owned()),
            );
            env.insert(
                "tenant_id".to_owned(),
                JsonValue::String(TEST_TENANT_STR.to_owned()),
            );
            env.insert(
                "operation_id".to_owned(),
                JsonValue::String("op-linux-1".to_owned()),
            );
            env.insert(
                "step_id".to_owned(),
                JsonValue::String("action-alpha".to_owned()),
            );
            env.insert(
                "target_id".to_owned(),
                JsonValue::String("target-linux-1".to_owned()),
            );
            env.insert(
                "adapter_host_id".to_owned(),
                JsonValue::String(adapter_host_id.to_owned()),
            );
            env.insert(
                "executor_id".to_owned(),
                JsonValue::String(executor_id.to_owned()),
            );
            env.insert(
                "lease_id".to_owned(),
                JsonValue::String(lease_id.to_owned()),
            );
            env.insert(
                "plan_digest".to_owned(),
                JsonValue::String(plan_dig.to_hex()),
            );
            env.insert(
                "action".to_owned(),
                JsonValue::String(TypedHostAction::InspectFacts.as_str().to_owned()),
            );
            env.insert(
                "outcome".to_owned(),
                JsonValue::String(HostStepOutcome::Applied.as_str().to_owned()),
            );
            env.insert("payload".to_owned(), expected_payload.clone());
            let canonical = JsonValue::Object(env).to_canonical_string()?;
            let domain = domain_host_linux_evidence_sha512()?;
            Ok(try_sha512_domain(domain, canonical.as_bytes())?)
        };

        let expected_digest = build_expected_digest(
            HOST_IPC_PROTOCOL_VERSION,
            "adapter-linux-1",
            "exec-linux-1",
            "lease-linux-1",
            plan_digest,
        )?;
        assert_eq!(resp.evidence_digest, expected_digest);
        assert_ne!(
            resp.evidence_digest,
            build_expected_digest(
                HOST_IPC_PROTOCOL_VERSION + 1,
                "adapter-linux-1",
                "exec-linux-1",
                "lease-linux-1",
                plan_digest,
            )?
        );
        assert_ne!(
            resp.evidence_digest,
            build_expected_digest(
                HOST_IPC_PROTOCOL_VERSION,
                "adapter-linux-2",
                "exec-linux-1",
                "lease-linux-1",
                plan_digest,
            )?
        );
        assert_ne!(
            resp.evidence_digest,
            build_expected_digest(
                HOST_IPC_PROTOCOL_VERSION,
                "adapter-linux-1",
                "exec-linux-2",
                "lease-linux-1",
                plan_digest,
            )?
        );
        assert_ne!(
            resp.evidence_digest,
            build_expected_digest(
                HOST_IPC_PROTOCOL_VERSION,
                "adapter-linux-1",
                "exec-linux-1",
                "lease-linux-2",
                plan_digest,
            )?
        );
        assert_ne!(
            resp.evidence_digest,
            build_expected_digest(
                HOST_IPC_PROTOCOL_VERSION,
                "adapter-linux-1",
                "exec-linux-1",
                "lease-linux-1",
                Sha512Digest::from_bytes([0x5a; 64]),
            )?
        );

        // 2. Verify ManageFile evidence digest binds previous_mode_octal, observed_uid, and
        //    observed_gid when populated.
        let content_digest = Sha512Digest::from_bytes([0xaa; 64]);
        let mut file_params = BTreeMap::new();
        file_params.insert(
            "path".to_owned(),
            JsonValue::String("/etc/munio-managed/app.conf".to_owned()),
        );
        file_params.insert(
            "operation".to_owned(),
            JsonValue::String("ensure-present".to_owned()),
        );
        file_params.insert(
            "content_sha512".to_owned(),
            JsonValue::String(content_digest.to_hex()),
        );

        let (_, base_resp, _) = fx.dispatch_via_server(
            TypedHostAction::ManageFile,
            ActionKind::Converge,
            file_params.clone(),
            MockLinuxOps::healthy(),
            None,
            CryptoEvidenceHasher,
            &cancel,
        )?;
        let base_digest = base_resp
            .ok_or("expected base ManageFile response")?
            .evidence_digest;

        let mut with_prev = MockLinuxOps::healthy();
        with_prev.override_previous_mode = Some(0o644);
        let (_, prev_resp, _) = fx.dispatch_via_server(
            TypedHostAction::ManageFile,
            ActionKind::Converge,
            file_params.clone(),
            with_prev,
            None,
            CryptoEvidenceHasher,
            &cancel,
        )?;
        assert_ne!(
            prev_resp
                .ok_or("expected previous_mode response")?
                .evidence_digest,
            base_digest
        );

        let mut with_uid = MockLinuxOps::healthy();
        with_uid.override_observed_uid = Some(1000);
        let (_, uid_resp, _) = fx.dispatch_via_server(
            TypedHostAction::ManageFile,
            ActionKind::Converge,
            file_params.clone(),
            with_uid,
            None,
            CryptoEvidenceHasher,
            &cancel,
        )?;
        assert_ne!(
            uid_resp
                .ok_or("expected observed_uid response")?
                .evidence_digest,
            base_digest
        );

        let mut with_gid = MockLinuxOps::healthy();
        with_gid.override_observed_gid = Some(1000);
        let (_, gid_resp, _) = fx.dispatch_via_server(
            TypedHostAction::ManageFile,
            ActionKind::Converge,
            file_params.clone(),
            with_gid,
            None,
            CryptoEvidenceHasher,
            &cancel,
        )?;
        assert_ne!(
            gid_resp
                .ok_or("expected observed_gid response")?
                .evidence_digest,
            base_digest
        );

        // 3. Post-mutation durability failure emits Failed with DETAIL_CODE_LINUX_SYSTEM_OP_FAILED
        //    while preserving committed mutation metadata in the evidence digest.
        let mut dur_present = MockLinuxOps::healthy();
        dur_present.override_durability_unconfirmed = true;
        dur_present.override_previous_mode = Some(0o644);
        dur_present.override_observed_uid = Some(1000);
        dur_present.override_observed_gid = Some(1000);
        let (_, dur_resp, _) = fx.dispatch_via_server(
            TypedHostAction::ManageFile,
            ActionKind::Converge,
            file_params.clone(),
            dur_present,
            None,
            CryptoEvidenceHasher,
            &cancel,
        )?;
        let dur_resp = dur_resp.ok_or("expected durability failure response")?;
        assert_eq!(dur_resp.outcome, HostStepOutcome::Failed);
        assert_eq!(
            dur_resp.detail_code.as_deref(),
            Some(DETAIL_CODE_LINUX_SYSTEM_OP_FAILED)
        );
        assert_ne!(dur_resp.evidence_digest, base_digest);

        let mut dur_present_diff_uid = MockLinuxOps::healthy();
        dur_present_diff_uid.override_durability_unconfirmed = true;
        dur_present_diff_uid.override_previous_mode = Some(0o644);
        dur_present_diff_uid.override_observed_uid = Some(2000);
        dur_present_diff_uid.override_observed_gid = Some(1000);
        let (_, dur_diff_resp, _) = fx.dispatch_via_server(
            TypedHostAction::ManageFile,
            ActionKind::Converge,
            file_params,
            dur_present_diff_uid,
            None,
            CryptoEvidenceHasher,
            &cancel,
        )?;
        assert_ne!(
            dur_diff_resp
                .ok_or("expected durability failure diff-uid response")?
                .evidence_digest,
            dur_resp.evidence_digest
        );

        let mut absent_params = BTreeMap::new();
        absent_params.insert(
            "path".to_owned(),
            JsonValue::String("/etc/munio-managed/app.conf".to_owned()),
        );
        absent_params.insert(
            "operation".to_owned(),
            JsonValue::String("ensure-absent".to_owned()),
        );
        let mut dur_absent = MockLinuxOps::healthy();
        dur_absent.override_durability_unconfirmed = true;
        dur_absent.override_previous_mode = Some(0o600);
        let (_, dur_absent_resp, _) = fx.dispatch_via_server(
            TypedHostAction::ManageFile,
            ActionKind::Converge,
            absent_params,
            dur_absent,
            None,
            CryptoEvidenceHasher,
            &cancel,
        )?;
        let dur_absent_resp = dur_absent_resp.ok_or("expected absent durability failure")?;
        assert_eq!(dur_absent_resp.outcome, HostStepOutcome::Failed);
        assert_eq!(
            dur_absent_resp.detail_code.as_deref(),
            Some(DETAIL_CODE_LINUX_SYSTEM_OP_FAILED)
        );

        Ok(())
    }
}
