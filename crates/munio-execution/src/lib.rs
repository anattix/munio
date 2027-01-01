//! Munio execution bounded context: work-item verification, tenant-scoped execution aggregates,
//! runtime lifecycle tracking, centralized agentless transport floor enforcement, and privileged
//! local host-adapter IPC.
//!
//! This crate sits in the domain-service layer, forbids `unsafe` code, performs zero network or
//! filesystem IO directly, and exposes pure verification engines, aggregates, and IO-free port
//! traits implemented by concrete connector and host-adapter crates.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod aggregates;
pub mod connector;
pub mod error;
pub mod host_ipc;
pub mod runtime;
pub mod work_item;

pub use aggregates::{
    AGENT_HELLO_SUBJECT_TYPE, AGENT_IDENTITY_DIGEST_PREFIX, AGENT_RE_ENROLLMENT_SUBJECT_TYPE,
    AUTHORIZED_TARGET_SET_SUBJECT_TYPE, AgentHelloAuthContext, AgentReEnrollmentAuthContext,
    AgentRegistration, AgentRegistrationStore, AgentlessExceptionScope,
    AgentlessTransportException, AuthorizedTargetSet, ConnectorCryptoFloor, ConnectorProfile,
    ConnectorProfileStore, ConnectorTransport, EXCEPTION_SUBJECT_SCHEMA_VERSION,
    ExceptionQuorumContext, ExecutionLease, ExecutionLeaseStore, HelloNegotiationOutcome,
    InMemoryAgentRegistrationStore, InMemoryConnectorProfileStore, InMemoryExecutionLeaseStore,
    LegacyMechanismException, LegacyMechanismKind, MAX_AUTHORIZED_TARGET_SET_SIZE,
    MAX_EXCEPTION_LIFETIME_SECS, MAX_EXECUTION_LEASE_DURATION_SECS, MIN_AGENT_PROTOCOL_VERSION,
    VerifiedAgentHelloProof, VerifiedAgentReEnrollmentApproval,
    VerifiedAgentlessTransportException, VerifiedLegacyMechanismException,
    compute_agent_identity_digest, compute_capabilities_digest, encode_agent_hello_subject,
    encode_agent_re_enrollment_subject, reject_free_string_exception_ref,
};
pub use connector::{
    ADMITTED_CNSA2_TLS13_GROUP, ADMITTED_SSH_EXCEPTION_CLASSICAL_KEX,
    ADMITTED_TLS_EXCEPTION_CLASSICAL_GROUPS, ADMITTED_TLS13_HYBRID_PQ_GROUPS, ActionEffectKey,
    AgentlessConnector, AgentlessStepInput, BoundCredential, ConnectorRegistry,
    ConnectorRegistryKey, ConnectorStepResult, ConsumedExecutionPermit,
    DEFAULT_STEP_PERMIT_RESERVATION_TTL_SECS, DestructiveEffectRecord, DispatchContextProvider,
    DispatchHorizonContext, DispatchHorizonSnapshot, DurableDestructiveUpdate,
    ExecutionPermitLedger, INDEPENDENT_VERIFIER_SCHEMA_VERSION, INDEPENDENT_VERIFIER_SUBJECT_TYPE,
    InMemoryExecutionPermitLedger, IndependentVerifierAuthContext, IndependentVerifierPlacement,
    MAX_BOUND_CREDENTIAL_LIFETIME_SECS, MAX_INDEPENDENT_VERIFIER_LIFETIME_SECS,
    NegotiatedTransportProperties, OperationAuthorizationKey, OperationAuthorizationRecord,
    OperationAuthorizationStatus, PermitReservationToken, PostconditionResult,
    RebootBootObservation, RebootCheckpointUpdate, ReconciliationDecisionRecord,
    RegisteredIndependentVerifier, ResolvedConnector, RuntimeProgressWatermark,
    RuntimeTransitionCommit, SSH_PQ_KEX_LATTICE_ONLY, SSH_PQ_KEX_PREFERRED, StepPermitReplayKey,
    StepPermitReservation, TlsVersion, TransportAppraisalContext, TransportAppraisalInput,
    VerifiedIndependentVerifier, VerifiedPostconditionWitness, VerifiedTransportAppraisal,
    appraise_transport_floor, encode_independent_verifier_subject, enforce_independent_verifier,
    execute_agentless_step, is_admitted_ssh_exception_kex, is_admitted_tls_exception_floor,
    is_admitted_tls_hybrid_pq, resume_agentless_reboot,
};
pub use error::{
    ExecutionError, LIMIT_AUTH_AGENTLESS, LIMIT_SSH_PQ, LIMIT_WINRM_LEGACY_MECH, LIMIT_WINRM_PQ,
    REFUSAL_CAPABILITY_UNAVAILABLE, REFUSAL_CRYPTO_PROFILE_UNAVAILABLE,
    REFUSAL_HOST_CERTIFICATE_INVALID, REFUSAL_HOST_KEY_MISMATCH,
    REFUSAL_INDEPENDENT_AUTHORIZATION_UNAVAILABLE, REFUSAL_INTEGRITY_MISMATCH,
    REFUSAL_PROTOCOL_INCOMPATIBLE, REFUSAL_UNKNOWN_HOST_IDENTITY,
};
pub use host_ipc::{
    AuthorizedHostStepRequest, FixedHostIpcClock, HOST_IPC_AUTH_SUBJECT_TYPE,
    HOST_IPC_PROTOCOL_VERSION, HOST_IPC_READ_CHUNK_BYTES, HostIpcAclPolicy, HostIpcAuthContext,
    HostIpcAuthorization, HostIpcClient, HostIpcClockProvider, HostIpcClockSample,
    HostIpcConnectionLimiter, HostIpcConnectionPermit, HostIpcFrameReadError,
    HostIpcInboundFramePort, HostIpcLeaseBinding, HostIpcLeaseLookup, HostIpcLogicalReplayKey,
    HostIpcMonotonicClock, HostIpcMutatingActionReplayKey, HostIpcReplayGuard, HostIpcReplayKey,
    HostIpcReplayStore, HostIpcServerAclPolicy, HostIpcTransport, HostStepOutcome, HostStepRequest,
    HostStepResponse, InMemoryHostIpcLeaseLookup, MAX_HOST_ACTION_PARAMS,
    MAX_HOST_IPC_AUTH_COMPONENTS, MAX_HOST_IPC_AUTH_LIFETIME_SECS, MAX_HOST_IPC_FRAME_BYTES,
    MAX_HOST_IPC_REPLAY_ENTRIES, MAX_HOST_IPC_REPLAY_ENTRIES_PER_LEASE,
    MAX_HOST_IPC_REPLAY_ENTRIES_PER_TENANT, MAX_WINDOWS_SID_SUB_AUTHORITIES, PeerIdentity,
    TypedHostAction, WindowsSid, accept_and_authorize_request,
    attach_host_step_commitment_metadata, authorize_and_decode_request,
    compute_host_step_commitment, decode_frame, encode_frame,
    encode_host_ipc_authorization_subject, encode_host_step_commitment_payload,
    format_host_step_commitment_metadata, read_bounded_frame_port,
    require_host_step_commitment_metadata, sanitize_host_ipc_wire_error,
};
pub use runtime::{
    ExecutionReceipt, ExecutionRuntime, ExecutionRuntimeSnapshot, MAX_TRANSITION_HISTORY_LEN,
    RECONCILIATION_WITNESS_SCHEMA_VERSION, RECONCILIATION_WITNESS_SUBJECT_TYPE,
    RUNTIME_HISTORY_DIGEST_PREFIX, RebootCheckpoint, ReconciliationWitnessContext, RecoveryRecord,
    TransitionRecord, VerifiedReconciliationWitness, compute_runtime_history_digest,
    encode_reconciliation_witness_subject,
};
pub use work_item::{
    CONNECTOR_TARGET_BINDING_KEY, DELIVERY_BINDING_SCHEMA_VERSION, DELIVERY_BINDING_SUBJECT_TYPE,
    DeliverySealedPayloadRefs, HOST_STEP_COMMITMENT_KEY, MAX_SEALED_PAYLOADS,
    QuorumAuthorizationBundle, SafetyGateVerdict, SignedAuthorizationBounds,
    VerifiedConnectorTargetBinding, VerifiedPlanAction, VerifiedSealedEnvelopeRefs,
    VerifiedWorkItem, WorkItem, WorkItemPayload, WorkItemVerificationContext, ZeroizingSealedPlan,
    encode_delivery_binding_subject, verify_work_item,
};
