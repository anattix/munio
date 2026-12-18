//! OS-neutral typed plan-step contract, independent `WorkItem` re-verification boundary, and
//! privileged local host-adapter IPC server over [`munio_execution::host_ipc`].
//!
//! This crate sits in the adapter layer, forbids `unsafe` code, carries zero external third-party
//! dependencies, and defines the privilege-separation boundary served by `muniod host-adapter`
//! across Linux, Windows, and macOS backends.
//!
//! # Examples
//!
//! Parse and validate a closed-schema read-only host fact inspection command:
//!
//! ```
//! use std::collections::BTreeMap;
//! use munio_contracts::mcj1::JsonValue;
//! use munio_execution::host_ipc::TypedHostAction;
//! use munio_host::{FactScope, FileTargetPolicy, PolicySettingPolicy, TypedHostCommand};
//!
//! let mut params = BTreeMap::new();
//! params.insert(String::from("scope"), JsonValue::String(String::from("system-summary")));
//! let file_policy = FileTargetPolicy::default();
//! let policy_setting_policy = PolicySettingPolicy::default();
//!
//! let command = TypedHostCommand::parse(
//!     TypedHostAction::InspectFacts,
//!     &params,
//!     &file_policy,
//!     &policy_setting_policy,
//! )?;
//! assert_eq!(command.action(), TypedHostAction::InspectFacts);
//! match command {
//!     TypedHostCommand::InspectFacts(cmd) => assert_eq!(cmd.scope, FactScope::SystemSummary),
//!     _ => return Err(munio_host::HostError::InvalidCommandParams("unexpected variant")),
//! }
//!
//! // Unknown parameter keys are rejected fail-closed.
//! params.insert(String::from("shell"), JsonValue::String(String::from("id")));
//! assert!(
//!     TypedHostCommand::parse(
//!         TypedHostAction::InspectFacts,
//!         &params,
//!         &file_policy,
//!         &policy_setting_policy,
//!     )
//!     .is_err()
//! );
//! # Ok::<(), munio_host::HostError>(())
//! ```

#![forbid(unsafe_code)]

pub mod command;
pub mod error;
pub mod reverify;
pub mod server;

pub use command::{
    ApplyPolicySettingCommand, FactScope, FileModeOctal, FileOperation, FileTargetPolicy,
    HostFilePath, HostManagedRoot, HostPathKind, InspectFactsCommand, MAX_FACT_INCLUDE_KEYS,
    MAX_FILE_TARGET_POLICY_ROOTS, MAX_HOST_FILE_PATH_LEN, MAX_OWNER_GROUP_LEN,
    MAX_PACKAGE_TOKEN_LEN, MAX_POLICY_SETTING_KEY_LEN, MAX_POLICY_SETTING_POLICY_PREFIXES,
    MAX_POLICY_STRING_LEN, MAX_POLICY_VALUE_DEPTH, MAX_POLICY_VALUE_NODES,
    MAX_POSTCONDITION_SUBJECT_LEN, MAX_POSTCONDITION_VALUE_LEN, MAX_REBOOT_DELAY_SECS,
    MAX_SERVICE_NAME_LEN, ManageFileCommand, ManagePackageCommand, ManageServiceCommand,
    PackageManagerKind, PackageOperation, PolicyBackendKind, PolicySettingOperation,
    PolicySettingPolicy, PolicySettingPrefix, PostconditionCheckKind, ScheduleRebootCommand,
    ServiceDesiredState, TypedHostCommand, VerifyPostconditionCommand,
    is_protected_policy_setting_key,
};
pub use error::{
    DETAIL_CODE_AUDIT_RECORD_FAILED, DETAIL_CODE_BACKEND_EXECUTION_FAILED,
    DETAIL_CODE_DISPATCH_DEADLINE_EXPIRED, DETAIL_CODE_EVIDENCE_HASH_FAILED,
    DETAIL_CODE_INVALID_BACKEND_OUTCOME, DETAIL_CODE_INVALID_COMMAND_PARAMS,
    DETAIL_CODE_REVERIFICATION_DENIED, HostError, WIRE_ERROR_MALFORMED_FRAME,
    WIRE_ERROR_REQUEST_DENIED, sanitize_wire_error,
};
pub use munio_contracts::digest::{
    DOMAIN_HOST_POLICY_VALUE_SHA512_TAG, DOMAIN_HOST_REFUSAL_EVIDENCE_SHA512_TAG,
    DOMAIN_HOST_STEP_COMMITMENT_SHA512_TAG,
};
pub use reverify::{
    HostStepReverifier, IndependentWorkItemVerifier, VerifiedHostStep, VerifiedWorkItemBinding,
    WorkItemStepReverifier, action_matches_plan_kind, bind_verified_work_item,
};
pub use server::{
    HostAdapterServer, HostAdapterServerConfig, HostAuditEvent, HostAuditSink,
    HostConnectionOutcome, HostEvidenceHasher, HostIpcServerConnection, HostStepBackend,
    HostStepExecutionContext, HostStepExecutionOutput, InMemoryHostAuditSink,
    MAX_HOST_SERVER_CONCURRENCY, MAX_REQUEST_DEADLINE_MICROS,
    MAX_SATURATION_REJECTION_WRITE_DEADLINE_MICROS, decode_wire_error_frame,
    encode_wire_error_frame,
};
