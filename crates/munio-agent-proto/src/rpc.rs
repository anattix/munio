//! Registered RPC catalogs for `munio.agent.v1.AgentService` and `munio.cas.v1.CasService`.

use crate::error::ProtoError;
use crate::limits::AgentWireLimits;

/// Protobuf package hosting an RPC method.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RpcPackage {
    /// Agent control, work, receipt, attestation, and KEM exchange package (`munio.agent.v1`).
    MunioAgentV1,
    /// Content-addressed storage read-only peer package (`munio.cas.v1`).
    MunioCasV1,
}

impl RpcPackage {
    /// Canonical Protobuf package name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MunioAgentV1 => "munio.agent.v1",
            Self::MunioCasV1 => "munio.cas.v1",
        }
    }

    /// Canonical `google.protobuf.Any.type_url` for this package's `ErrorCarrier`.
    #[must_use]
    pub const fn error_carrier_type_url(self) -> &'static str {
        match self {
            Self::MunioAgentV1 => "type.googleapis.com/munio.agent.v1.ErrorCarrier",
            Self::MunioCasV1 => "type.googleapis.com/munio.cas.v1.ErrorCarrier",
        }
    }
}

/// RPC streaming cardinality.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RpcStreamMode {
    /// Single request carrier and single response carrier.
    Unary,
    /// Single request carrier and ordered server stream of response carriers.
    ServerStream,
}

/// Wire response carrier message returned by an RPC method.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RpcResponseCarrier {
    /// Standard `ResponseCarrier` carrying a `CanonicalCarrier` or `ErrorCarrier`.
    ResponseCarrier,
    /// Binary-capable `CasChunkResponseCarrier` carrying a `CasChunkCarrier` (canonical
    /// `CasChunk` metadata + raw Protobuf `bytes` chunk payload) or `ErrorCarrier`.
    CasChunkResponseCarrier,
}

impl RpcResponseCarrier {
    /// Canonical Proto3 response message name in `api/proto/munio/{agent,cas}/v1/*.proto`.
    #[must_use]
    pub const fn as_proto_type(self) -> &'static str {
        match self {
            Self::ResponseCarrier => "ResponseCarrier",
            Self::CasChunkResponseCarrier => "CasChunkResponseCarrier",
        }
    }
}

/// All eleven RPC methods exposed by `munio.agent.v1.AgentService`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AgentRpcMethod {
    /// `/munio.agent.v1.AgentService/Enroll` (`EnrollRequest` -> `AgentIdentity`).
    Enroll,
    /// `/munio.agent.v1.AgentService/Hello` (`AgentHello` -> `AgentNegotiation`).
    Hello,
    /// `/munio.agent.v1.AgentService/WatchWork` [server stream] (`AgentHello` -> `WorkItem`).
    WatchWork,
    /// `/munio.agent.v1.AgentService/FetchPlan` (`ReadArguments` -> `WorkItem`).
    FetchPlan,
    /// `/munio.agent.v1.AgentService/RenewLease` (`ExecutionLease` -> `ExecutionLease`).
    RenewLease,
    /// `/munio.agent.v1.AgentService/SubmitReceipts` (`ReceiptBatch` -> `DurableAck`).
    SubmitReceipts,
    /// `/munio.agent.v1.AgentService/SyncState` (`SyncState` -> `SyncState`).
    SyncState,
    /// `/munio.agent.v1.AgentService/Attest` (`AttestationInput` -> `AttestationAppraisalProfile`).
    Attest,
    /// `/munio.agent.v1.AgentService/OfferKeys` (`KemOffer` -> `KemResponse`).
    OfferKeys,
    /// `/munio.agent.v1.AgentService/SubmitSealed` (`EncryptedEnvelopeRef` -> `DurableAck`).
    SubmitSealed,
    /// `/munio.agent.v1.AgentService/ConfirmKeys` (`KemConfirmation` -> `DurableAck`).
    ConfirmKeys,
}

impl AgentRpcMethod {
    /// All eleven registered `AgentService` methods in canonical service declaration order.
    pub const ALL: [Self; 11] = [
        Self::Enroll,
        Self::Hello,
        Self::WatchWork,
        Self::FetchPlan,
        Self::RenewLease,
        Self::SubmitReceipts,
        Self::SyncState,
        Self::Attest,
        Self::OfferKeys,
        Self::SubmitSealed,
        Self::ConfirmKeys,
    ];

    /// Resolve the canonical [`RpcDescriptor`] for this method.
    #[must_use]
    pub const fn descriptor(self) -> RpcDescriptor {
        match self {
            Self::Enroll => RpcDescriptor {
                path: "/munio.agent.v1.AgentService/Enroll",
                package: RpcPackage::MunioAgentV1,
                request_schema: "EnrollRequest",
                response_schema: "AgentIdentity",
                response_carrier: RpcResponseCarrier::ResponseCarrier,
                stream_mode: RpcStreamMode::Unary,
                control_record: true,
            },
            Self::Hello => RpcDescriptor {
                path: "/munio.agent.v1.AgentService/Hello",
                package: RpcPackage::MunioAgentV1,
                request_schema: "AgentHello",
                response_schema: "AgentNegotiation",
                response_carrier: RpcResponseCarrier::ResponseCarrier,
                stream_mode: RpcStreamMode::Unary,
                control_record: true,
            },
            Self::WatchWork => RpcDescriptor {
                path: "/munio.agent.v1.AgentService/WatchWork",
                package: RpcPackage::MunioAgentV1,
                request_schema: "AgentHello",
                response_schema: "WorkItem",
                response_carrier: RpcResponseCarrier::ResponseCarrier,
                stream_mode: RpcStreamMode::ServerStream,
                control_record: false,
            },
            Self::FetchPlan => RpcDescriptor {
                path: "/munio.agent.v1.AgentService/FetchPlan",
                package: RpcPackage::MunioAgentV1,
                request_schema: "ReadArguments",
                response_schema: "WorkItem",
                response_carrier: RpcResponseCarrier::ResponseCarrier,
                stream_mode: RpcStreamMode::Unary,
                control_record: false,
            },
            Self::RenewLease => RpcDescriptor {
                path: "/munio.agent.v1.AgentService/RenewLease",
                package: RpcPackage::MunioAgentV1,
                request_schema: "ExecutionLease",
                response_schema: "ExecutionLease",
                response_carrier: RpcResponseCarrier::ResponseCarrier,
                stream_mode: RpcStreamMode::Unary,
                control_record: true,
            },
            Self::SubmitReceipts => RpcDescriptor {
                path: "/munio.agent.v1.AgentService/SubmitReceipts",
                package: RpcPackage::MunioAgentV1,
                request_schema: "ReceiptBatch",
                response_schema: "DurableAck",
                response_carrier: RpcResponseCarrier::ResponseCarrier,
                stream_mode: RpcStreamMode::Unary,
                control_record: false,
            },
            Self::SyncState => RpcDescriptor {
                path: "/munio.agent.v1.AgentService/SyncState",
                package: RpcPackage::MunioAgentV1,
                request_schema: "SyncState",
                response_schema: "SyncState",
                response_carrier: RpcResponseCarrier::ResponseCarrier,
                stream_mode: RpcStreamMode::Unary,
                control_record: true,
            },
            Self::Attest => RpcDescriptor {
                path: "/munio.agent.v1.AgentService/Attest",
                package: RpcPackage::MunioAgentV1,
                request_schema: "AttestationInput",
                response_schema: "AttestationAppraisalProfile",
                response_carrier: RpcResponseCarrier::ResponseCarrier,
                stream_mode: RpcStreamMode::Unary,
                control_record: true,
            },
            Self::OfferKeys => RpcDescriptor {
                path: "/munio.agent.v1.AgentService/OfferKeys",
                package: RpcPackage::MunioAgentV1,
                request_schema: "KemOffer",
                response_schema: "KemResponse",
                response_carrier: RpcResponseCarrier::ResponseCarrier,
                stream_mode: RpcStreamMode::Unary,
                control_record: true,
            },
            Self::SubmitSealed => RpcDescriptor {
                path: "/munio.agent.v1.AgentService/SubmitSealed",
                package: RpcPackage::MunioAgentV1,
                request_schema: "EncryptedEnvelopeRef",
                response_schema: "DurableAck",
                response_carrier: RpcResponseCarrier::ResponseCarrier,
                stream_mode: RpcStreamMode::Unary,
                control_record: false,
            },
            Self::ConfirmKeys => RpcDescriptor {
                path: "/munio.agent.v1.AgentService/ConfirmKeys",
                package: RpcPackage::MunioAgentV1,
                request_schema: "KemConfirmation",
                response_schema: "DurableAck",
                response_carrier: RpcResponseCarrier::ResponseCarrier,
                stream_mode: RpcStreamMode::Unary,
                control_record: true,
            },
        }
    }
}

/// All three read-only RPC methods exposed by `munio.cas.v1.CasService`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CasRpcMethod {
    /// `/munio.cas.v1.CasService/GetManifest` (`CasRequest` -> `CasManifest`).
    GetManifest,
    /// `/munio.cas.v1.CasService/GetChunk` (`CasRequest` -> `CasChunk`).
    GetChunk,
    /// `/munio.cas.v1.CasService/HasObjects` (`CasRequest` -> `CasPresence`).
    HasObjects,
}

impl CasRpcMethod {
    /// All three registered `CasService` methods in canonical service declaration order.
    pub const ALL: [Self; 3] = [Self::GetManifest, Self::GetChunk, Self::HasObjects];

    /// Resolve the canonical [`RpcDescriptor`] for this method.
    #[must_use]
    pub const fn descriptor(self) -> RpcDescriptor {
        match self {
            Self::GetManifest => RpcDescriptor {
                path: "/munio.cas.v1.CasService/GetManifest",
                package: RpcPackage::MunioCasV1,
                request_schema: "CasRequest",
                response_schema: "CasManifest",
                response_carrier: RpcResponseCarrier::ResponseCarrier,
                stream_mode: RpcStreamMode::Unary,
                control_record: false,
            },
            Self::GetChunk => RpcDescriptor {
                path: "/munio.cas.v1.CasService/GetChunk",
                package: RpcPackage::MunioCasV1,
                request_schema: "CasRequest",
                response_schema: "CasChunk",
                response_carrier: RpcResponseCarrier::CasChunkResponseCarrier,
                stream_mode: RpcStreamMode::Unary,
                control_record: false,
            },
            Self::HasObjects => RpcDescriptor {
                path: "/munio.cas.v1.CasService/HasObjects",
                package: RpcPackage::MunioCasV1,
                request_schema: "CasRequest",
                response_schema: "CasPresence",
                response_carrier: RpcResponseCarrier::ResponseCarrier,
                stream_mode: RpcStreamMode::Unary,
                control_record: true,
            },
        }
    }
}

/// Unified descriptor for a registered agent or CAS RPC method.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RpcDescriptor {
    /// Full gRPC HTTP `:path` (e.g. `"/munio.agent.v1.AgentService/Hello"`).
    pub path: &'static str,
    /// Owning Protobuf package.
    pub package: RpcPackage,
    /// Expected `CanonicalCarrier.schema_id` on requests.
    pub request_schema: &'static str,
    /// Expected `CanonicalCarrier.schema_id` on success responses (or `CasChunkCarrier.metadata`
    /// for `CasService/GetChunk`).
    pub response_schema: &'static str,
    /// Proto3 response message carrier returned by this RPC.
    pub response_carrier: RpcResponseCarrier,
    /// Streaming cardinality (`Unary` or `ServerStream`).
    pub stream_mode: RpcStreamMode,
    /// Whether messages on this RPC are capped by `max_control_bytes` rather than
    /// `max_message_bytes`.
    pub control_record: bool,
}

impl RpcDescriptor {
    /// Return the active payload byte cap for this RPC under `limits`.
    #[must_use]
    pub const fn max_payload_bytes(&self, limits: &AgentWireLimits) -> u32 {
        if self.control_record {
            limits.max_control_bytes
        } else {
            limits.max_message_bytes
        }
    }

    /// Enforce this RPC's payload byte cap against `actual_bytes`.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::ControlRecordTooLarge`] for control RPCs or
    /// [`ProtoError::MessageTooLarge`] for data-bearing RPCs when `actual_bytes` exceeds the
    /// active limit.
    pub const fn check_payload_size(
        &self,
        actual_bytes: usize,
        limits: &AgentWireLimits,
    ) -> Result<(), ProtoError> {
        let cap = self.max_payload_bytes(limits);
        if actual_bytes > cap as usize {
            if self.control_record {
                return Err(ProtoError::ControlRecordTooLarge {
                    actual: actual_bytes,
                    limit: cap,
                });
            }
            return Err(ProtoError::MessageTooLarge {
                actual: actual_bytes,
                limit: cap,
            });
        }
        Ok(())
    }
}

/// Resolve a gRPC `:path` into its registered [`RpcDescriptor`].
///
/// Unrecognized paths are truncated to at most
/// [`crate::error::MAX_DIAGNOSTIC_VALUE_BYTES`] UTF-8 bytes before constructing
/// [`ProtoError::UnknownRpcPath`] so oversized untrusted `:path` inputs cannot trigger
/// unbounded diagnostic allocations.
///
/// # Errors
///
/// Returns [`ProtoError::UnknownRpcPath`] for any unregistered or malformed path.
pub fn resolve_rpc_path(path: &str) -> Result<RpcDescriptor, ProtoError> {
    for method in AgentRpcMethod::ALL {
        let desc = method.descriptor();
        if desc.path == path {
            return Ok(desc);
        }
    }
    for method in CasRpcMethod::ALL {
        let desc = method.descriptor();
        if desc.path == path {
            return Ok(desc);
        }
    }
    Err(ProtoError::UnknownRpcPath(
        crate::error::bound_diagnostic_string(path),
    ))
}

#[cfg(test)]
mod tests {
    use alloc::collections::BTreeSet;
    use alloc::string::ToString;

    use super::*;

    #[test]
    fn all_fourteen_rpcs_resolve_uniquely_and_enforce_size_caps() {
        let limits = AgentWireLimits::normative_defaults();
        let mut seen_paths = BTreeSet::new();

        for method in AgentRpcMethod::ALL {
            let desc = method.descriptor();
            assert_eq!(desc.package, RpcPackage::MunioAgentV1);
            assert_eq!(desc.response_carrier, RpcResponseCarrier::ResponseCarrier);
            assert_eq!(desc.response_carrier.as_proto_type(), "ResponseCarrier");
            assert_eq!(desc.package.as_str(), "munio.agent.v1");
            assert_eq!(
                desc.package.error_carrier_type_url(),
                "type.googleapis.com/munio.agent.v1.ErrorCarrier"
            );
            assert!(seen_paths.insert(desc.path));
            assert_eq!(resolve_rpc_path(desc.path), Ok(desc));
            let cap = desc.max_payload_bytes(&limits);
            assert_eq!(desc.check_payload_size(cap as usize, &limits), Ok(()));
            let over = desc.check_payload_size(cap as usize + 1, &limits);
            if desc.control_record {
                assert_eq!(
                    over,
                    Err(ProtoError::ControlRecordTooLarge {
                        actual: cap as usize + 1,
                        limit: cap
                    })
                );
            } else {
                assert_eq!(
                    over,
                    Err(ProtoError::MessageTooLarge {
                        actual: cap as usize + 1,
                        limit: cap
                    })
                );
            }
        }

        for method in CasRpcMethod::ALL {
            let desc = method.descriptor();
            assert_eq!(desc.package, RpcPackage::MunioCasV1);
            assert_eq!(desc.package.as_str(), "munio.cas.v1");
            assert_eq!(
                desc.package.error_carrier_type_url(),
                "type.googleapis.com/munio.cas.v1.ErrorCarrier"
            );
            assert!(seen_paths.insert(desc.path));
            assert_eq!(resolve_rpc_path(desc.path), Ok(desc));
            assert_eq!(desc.stream_mode, RpcStreamMode::Unary);
            let expected_carrier = if method == CasRpcMethod::GetChunk {
                RpcResponseCarrier::CasChunkResponseCarrier
            } else {
                RpcResponseCarrier::ResponseCarrier
            };
            assert_eq!(desc.response_carrier, expected_carrier);
            assert_eq!(
                desc.response_carrier.as_proto_type(),
                if method == CasRpcMethod::GetChunk {
                    "CasChunkResponseCarrier"
                } else {
                    "ResponseCarrier"
                }
            );
            let cap = desc.max_payload_bytes(&limits);
            assert_eq!(desc.check_payload_size(cap as usize, &limits), Ok(()));
            assert!(desc.check_payload_size(cap as usize + 1, &limits).is_err());
        }

        assert_eq!(seen_paths.len(), 14);
        assert_eq!(
            AgentRpcMethod::WatchWork.descriptor().stream_mode,
            RpcStreamMode::ServerStream
        );
        assert_eq!(
            AgentRpcMethod::Attest.descriptor().response_schema,
            "AttestationAppraisalProfile"
        );
        assert_eq!(
            resolve_rpc_path("/munio.cas.v1.CasService/SubmitPlan"),
            Err(ProtoError::UnknownRpcPath(
                "/munio.cas.v1.CasService/SubmitPlan".to_string()
            ))
        );

        // Oversized unrecognized RPC paths are bounded before allocation.
        let huge_path = alloc::format!("/{}", "a".repeat(10_000));
        match resolve_rpc_path(&huge_path) {
            Err(ProtoError::UnknownRpcPath(bounded)) => {
                assert_eq!(bounded.len(), crate::error::MAX_DIAGNOSTIC_VALUE_BYTES);
                assert!(bounded.starts_with("/aaa"));
                assert!(bounded.ends_with("..."));
            }
            other => {
                assert_eq!(
                    other,
                    Err(ProtoError::UnknownRpcPath(alloc::string::String::new()))
                );
            }
        }
    }
}
