//! Normative initial admission limits and hard quota ceilings for agent and CAS wire traffic.

use crate::error::ProtoError;

/// Default maximum message payload size in bytes (`16 MiB`).
pub const DEFAULT_MAX_MESSAGE_BYTES: u32 = 16 * 1024 * 1024;

/// Hard upper ceiling on configurable `max_message_bytes` (`64 MiB`).
pub const HARD_MAX_MESSAGE_BYTES: u32 = 64 * 1024 * 1024;

/// Default maximum control-record size in bytes (`1 MiB`).
pub const DEFAULT_MAX_CONTROL_BYTES: u32 = 1024 * 1024;

/// Hard upper ceiling on configurable `max_control_bytes` (`4 MiB`).
pub const HARD_MAX_CONTROL_BYTES: u32 = 4 * 1024 * 1024;

/// Default maximum concurrent work streams per agent (`4`).
pub const DEFAULT_MAX_CONCURRENT_WORK_STREAMS: u16 = 4;

/// Hard upper ceiling on concurrent work streams per agent (`64`).
pub const HARD_MAX_CONCURRENT_WORK_STREAMS: u16 = 64;

/// Default maximum outstanding unacknowledged receipts per agent (`64`).
pub const DEFAULT_MAX_OUTSTANDING_RECEIPTS: u16 = 64;

/// Hard upper ceiling on outstanding unacknowledged receipts per agent (`1024`).
pub const HARD_MAX_OUTSTANDING_RECEIPTS: u16 = 1024;

/// Fixed CAS chunk size in bytes (`1 MiB`), exact for every non-final chunk.
pub const CAS_CHUNK_BYTES: u32 = 1024 * 1024;

/// Default maximum relay forwarding hops (`4`).
pub const DEFAULT_MAX_RELAY_HOPS: u8 = 4;

/// Hard upper ceiling on relay forwarding hops (`8`).
pub const HARD_MAX_RELAY_HOPS: u8 = 8;

/// Maximum tolerated (and stripped) unknown Protobuf fields on standard gRPC interoperability
/// messages (`google.protobuf.Any` and `google.rpc.Status`, aggregated across outer status and
/// nested details). Munio-owned carriers reject unknown tags fail-closed.
pub const MAX_UNKNOWN_FIELDS: usize = 64;

/// Maximum cumulative tolerated (and stripped) unknown Protobuf field bytes on standard gRPC
/// interoperability messages (`google.protobuf.Any` and `google.rpc.Status`, `64 KiB`).
pub const MAX_UNKNOWN_FIELD_BYTES: usize = 64 * 1024;

/// Maximum [`crate::wire::ProtobufAny`] detail entries permitted in a single
/// [`crate::wire::GoogleRpcStatus`].
pub const MAX_STATUS_DETAILS: usize = 64;

/// Maximum critical extension identifiers per carrier or hello message.
pub const MAX_CRITICAL_EXTENSIONS: usize = 64;

/// Maximum transport bindings advertised in `AgentHello` or `NegotiationPolicy`.
pub const MAX_HELLO_TRANSPORT_BINDINGS: usize = 8;

/// Maximum schema version entries advertised in `AgentHello` or `NegotiationPolicy`.
pub const MAX_HELLO_SCHEMA_VERSIONS: usize = 32;

/// Maximum capability entries advertised in `AgentHello` or `NegotiationPolicy`.
pub const MAX_HELLO_CAPABILITIES: usize = 64;

/// Maximum cryptographic profiles advertised in `AgentHello`.
pub const MAX_HELLO_CRYPTO_PROFILES: usize = 8;

/// Maximum envelope suites advertised in `AgentHello`.
pub const MAX_HELLO_ENVELOPE_SUITES: usize = 16;

/// Maximum signature suites advertised in `AgentHello`.
pub const MAX_HELLO_SIGNATURE_SUITES: usize = 16;

/// Maximum UTF-8 byte length for identifier-like carrier string fields.
pub const MAX_FIELD_STRING_BYTES: usize = 4096;

/// Admission limits governing agent and CAS wire messages, work streams, receipt windows, and
/// relay hops.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgentWireLimits {
    /// Maximum encoded wire message size in bytes (default `16 MiB`, ceiling `64 MiB`).
    pub max_message_bytes: u32,
    /// Maximum control record size in bytes (default `1 MiB`, ceiling `4 MiB`).
    pub max_control_bytes: u32,
    /// Maximum concurrent work streams per agent (default `4`, ceiling `64`).
    pub max_concurrent_work_streams: u16,
    /// Maximum outstanding unacknowledged receipts per agent (default `64`, ceiling `1024`).
    pub max_outstanding_receipts: u16,
    /// Maximum relay forwarding hops (default `4`, ceiling `8`).
    pub max_relay_hops: u8,
}

impl Default for AgentWireLimits {
    fn default() -> Self {
        Self::normative_defaults()
    }
}

impl AgentWireLimits {
    /// Normative initial admission limits.
    #[must_use]
    pub const fn normative_defaults() -> Self {
        Self {
            max_message_bytes: DEFAULT_MAX_MESSAGE_BYTES,
            max_control_bytes: DEFAULT_MAX_CONTROL_BYTES,
            max_concurrent_work_streams: DEFAULT_MAX_CONCURRENT_WORK_STREAMS,
            max_outstanding_receipts: DEFAULT_MAX_OUTSTANDING_RECEIPTS,
            max_relay_hops: DEFAULT_MAX_RELAY_HOPS,
        }
    }

    /// Hard ceiling values admitted by protocol policy.
    #[must_use]
    pub const fn hard_ceilings() -> Self {
        Self {
            max_message_bytes: HARD_MAX_MESSAGE_BYTES,
            max_control_bytes: HARD_MAX_CONTROL_BYTES,
            max_concurrent_work_streams: HARD_MAX_CONCURRENT_WORK_STREAMS,
            max_outstanding_receipts: HARD_MAX_OUTSTANDING_RECEIPTS,
            max_relay_hops: HARD_MAX_RELAY_HOPS,
        }
    }

    /// Validate that every admission limit is strictly positive, consistent (`control <= message`),
    /// and within its hard protocol ceiling.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::LimitExceeded`] when any bound is zero, exceeds its hard ceiling, or
    /// sets `max_control_bytes > max_message_bytes`.
    pub const fn validate(&self) -> Result<(), ProtoError> {
        if self.max_message_bytes == 0 || self.max_message_bytes > HARD_MAX_MESSAGE_BYTES {
            return Err(ProtoError::LimitExceeded {
                limit: "max_message_bytes",
            });
        }
        if self.max_control_bytes == 0
            || self.max_control_bytes > HARD_MAX_CONTROL_BYTES
            || self.max_control_bytes > self.max_message_bytes
        {
            return Err(ProtoError::LimitExceeded {
                limit: "max_control_bytes",
            });
        }
        if self.max_concurrent_work_streams == 0
            || self.max_concurrent_work_streams > HARD_MAX_CONCURRENT_WORK_STREAMS
        {
            return Err(ProtoError::LimitExceeded {
                limit: "max_concurrent_work_streams",
            });
        }
        if self.max_outstanding_receipts == 0
            || self.max_outstanding_receipts > HARD_MAX_OUTSTANDING_RECEIPTS
        {
            return Err(ProtoError::LimitExceeded {
                limit: "max_outstanding_receipts",
            });
        }
        if self.max_relay_hops == 0 || self.max_relay_hops > HARD_MAX_RELAY_HOPS {
            return Err(ProtoError::LimitExceeded {
                limit: "max_relay_hops",
            });
        }
        Ok(())
    }

    /// Validate `self` against a tenant quota ceiling (`quota`), failing closed if either limit
    /// set is invalid or if any configured bound exceeds the tenant quota.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::LimitExceeded`] when either limit set fails [`Self::validate`] or
    /// any field of `self` exceeds the corresponding field of `quota`.
    pub fn enforce_within_quota(&self, quota: &Self) -> Result<(), ProtoError> {
        quota.validate()?;
        self.validate()?;
        if self.max_message_bytes > quota.max_message_bytes {
            return Err(ProtoError::LimitExceeded {
                limit: "quota_max_message_bytes",
            });
        }
        if self.max_control_bytes > quota.max_control_bytes {
            return Err(ProtoError::LimitExceeded {
                limit: "quota_max_control_bytes",
            });
        }
        if self.max_concurrent_work_streams > quota.max_concurrent_work_streams {
            return Err(ProtoError::LimitExceeded {
                limit: "quota_max_concurrent_work_streams",
            });
        }
        if self.max_outstanding_receipts > quota.max_outstanding_receipts {
            return Err(ProtoError::LimitExceeded {
                limit: "quota_max_outstanding_receipts",
            });
        }
        if self.max_relay_hops > quota.max_relay_hops {
            return Err(ProtoError::LimitExceeded {
                limit: "quota_max_relay_hops",
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_hard_ceilings_validate_cleanly() {
        let defaults = AgentWireLimits::default();
        assert_eq!(defaults, AgentWireLimits::normative_defaults());
        assert_eq!(defaults.max_message_bytes, 16 * 1024 * 1024);
        assert_eq!(defaults.max_control_bytes, 1024 * 1024);
        assert_eq!(defaults.max_concurrent_work_streams, 4);
        assert_eq!(defaults.max_outstanding_receipts, 64);
        assert_eq!(defaults.max_relay_hops, 4);
        assert_eq!(defaults.validate(), Ok(()));

        let hard = AgentWireLimits::hard_ceilings();
        assert_eq!(hard.validate(), Ok(()));
        assert_eq!(defaults.enforce_within_quota(&hard), Ok(()));
        assert_eq!(defaults.enforce_within_quota(&defaults), Ok(()));
    }

    #[test]
    fn validate_rejects_zero_oversized_and_inverted_bounds() {
        let base = AgentWireLimits::normative_defaults();

        let bad_cases = [
            (
                AgentWireLimits {
                    max_message_bytes: 0,
                    ..base
                },
                "max_message_bytes",
            ),
            (
                AgentWireLimits {
                    max_message_bytes: HARD_MAX_MESSAGE_BYTES + 1,
                    ..base
                },
                "max_message_bytes",
            ),
            (
                AgentWireLimits {
                    max_control_bytes: 0,
                    ..base
                },
                "max_control_bytes",
            ),
            (
                AgentWireLimits {
                    max_control_bytes: HARD_MAX_CONTROL_BYTES + 1,
                    ..base
                },
                "max_control_bytes",
            ),
            (
                AgentWireLimits {
                    max_message_bytes: 512,
                    max_control_bytes: 513,
                    ..base
                },
                "max_control_bytes",
            ),
            (
                AgentWireLimits {
                    max_concurrent_work_streams: 0,
                    ..base
                },
                "max_concurrent_work_streams",
            ),
            (
                AgentWireLimits {
                    max_concurrent_work_streams: HARD_MAX_CONCURRENT_WORK_STREAMS + 1,
                    ..base
                },
                "max_concurrent_work_streams",
            ),
            (
                AgentWireLimits {
                    max_outstanding_receipts: 0,
                    ..base
                },
                "max_outstanding_receipts",
            ),
            (
                AgentWireLimits {
                    max_outstanding_receipts: HARD_MAX_OUTSTANDING_RECEIPTS + 1,
                    ..base
                },
                "max_outstanding_receipts",
            ),
            (
                AgentWireLimits {
                    max_relay_hops: 0,
                    ..base
                },
                "max_relay_hops",
            ),
            (
                AgentWireLimits {
                    max_relay_hops: HARD_MAX_RELAY_HOPS + 1,
                    ..base
                },
                "max_relay_hops",
            ),
        ];

        for (limits, expected_limit) in bad_cases {
            assert_eq!(
                limits.validate(),
                Err(ProtoError::LimitExceeded {
                    limit: expected_limit
                })
            );
        }
    }

    #[test]
    fn enforce_within_quota_rejects_invalid_and_exceeding_limits() {
        let quota = AgentWireLimits::normative_defaults();
        let bad_quota = AgentWireLimits {
            max_relay_hops: 0,
            ..quota
        };
        assert_eq!(
            quota.enforce_within_quota(&bad_quota),
            Err(ProtoError::LimitExceeded {
                limit: "max_relay_hops"
            })
        );
        assert_eq!(
            bad_quota.enforce_within_quota(&quota),
            Err(ProtoError::LimitExceeded {
                limit: "max_relay_hops"
            })
        );

        let exceeding = [
            (
                AgentWireLimits {
                    max_message_bytes: quota.max_message_bytes + 1,
                    ..quota
                },
                "quota_max_message_bytes",
            ),
            (
                AgentWireLimits {
                    max_control_bytes: quota.max_control_bytes + 1,
                    ..quota
                },
                "quota_max_control_bytes",
            ),
            (
                AgentWireLimits {
                    max_concurrent_work_streams: quota.max_concurrent_work_streams + 1,
                    ..quota
                },
                "quota_max_concurrent_work_streams",
            ),
            (
                AgentWireLimits {
                    max_outstanding_receipts: quota.max_outstanding_receipts + 1,
                    ..quota
                },
                "quota_max_outstanding_receipts",
            ),
            (
                AgentWireLimits {
                    max_relay_hops: quota.max_relay_hops + 1,
                    ..quota
                },
                "quota_max_relay_hops",
            ),
        ];

        for (candidate, expected_limit) in exceeding {
            assert_eq!(
                candidate.enforce_within_quota(&quota),
                Err(ProtoError::LimitExceeded {
                    limit: expected_limit
                })
            );
        }
    }

    #[test]
    fn exact_limit_constants_and_control_equal_message_boundary() {
        assert_eq!(DEFAULT_MAX_MESSAGE_BYTES, 16_777_216);
        assert_eq!(HARD_MAX_MESSAGE_BYTES, 67_108_864);
        assert_eq!(DEFAULT_MAX_CONTROL_BYTES, 1_048_576);
        assert_eq!(HARD_MAX_CONTROL_BYTES, 4_194_304);
        assert_eq!(CAS_CHUNK_BYTES, 1_048_576);
        assert_eq!(MAX_UNKNOWN_FIELD_BYTES, 65_536);
        assert_eq!(MAX_STATUS_DETAILS, 64);

        let exact_equal = AgentWireLimits {
            max_message_bytes: 1024,
            max_control_bytes: 1024,
            ..AgentWireLimits::normative_defaults()
        };
        assert_eq!(exact_equal.validate(), Ok(()));
    }
}
