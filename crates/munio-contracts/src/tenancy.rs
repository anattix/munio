//! Tenancy identity contracts and fixed transaction-local PostgreSQL RLS context statements.
//!
//! This module provides the single authoritative definitions for:
//! - [`TenantId`] and [`TenantIdError`] (re-exported from [`crate::ids`]).
//! - [`ContextGucStatement`], mapping each of the six transaction-local PostgreSQL context GUCs
//!   to a fixed compile-time literal `SELECT set_config('<guc>', $1, true)` statement so GUC names
//!   are never derived from runtime input or bind parameters.
//! - [`RLS_RESTRICTIVE_TENANT_PREDICATE`], the exact normative restrictive row-level security
//!   predicate for tenant-owned tables.

pub use crate::ids::{TenantId, TenantIdError};

/// Normative PostgreSQL restrictive RLS predicate for tenant-owned tables.
///
/// The `NULLIF(..., '')` guard handles both fresh backends (`NULL`) and reused backends after a
/// transaction-local setting (`''`) so unset contexts always fail closed instead of raising a
/// cast error or matching any tenant row.
pub const RLS_RESTRICTIVE_TENANT_PREDICATE: &str =
    "tenant_id = NULLIF(current_setting('munio.tenant_id', true), '')::uuid";

/// Fixed transaction-local PostgreSQL context-binding statements.
///
/// Every variant maps to a compile-time constant `SELECT set_config('<guc>', $1, true)` literal
/// with exactly one bind parameter (`$1`) and transaction-local scope (`true`).
///
/// This enum is the authoritative PostgreSQL realization of the logical
/// [`crate::ids::TenantContextBinding`] contract, extending tenant and principal binding with
/// delegation, policy revision, request correlation, and recovery generation GUCs required by
/// PostgreSQL row-level security and audit triggers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum ContextGucStatement {
    /// Bind `munio.tenant_id` to the verified canonical lowercase tenant UUID.
    TenantId,
    /// Bind `munio.principal_id` to the verified canonical principal identifier.
    PrincipalId,
    /// Bind `munio.delegation_id` to the verified delegation grant identifier or empty string.
    DelegationId,
    /// Bind `munio.policy_revision` to the verified policy revision digest.
    PolicyRevision,
    /// Bind `munio.request_id` to the server-generated canonical request identifier.
    RequestId,
    /// Bind `munio.recovery_generation` to the trusted canonical decimal recovery generation.
    RecoveryGeneration,
}

impl ContextGucStatement {
    /// All six normative context-binding statements in canonical binding order.
    pub const ALL: [Self; 6] = [
        Self::TenantId,
        Self::PrincipalId,
        Self::DelegationId,
        Self::PolicyRevision,
        Self::RequestId,
        Self::RecoveryGeneration,
    ];

    /// Return all six normative context-binding statements in canonical binding order.
    #[must_use]
    pub const fn all() -> &'static [Self; 6] {
        &Self::ALL
    }

    /// Return the fixed literal PostgreSQL custom GUC name for this context dimension.
    #[must_use]
    pub const fn guc_name(self) -> &'static str {
        match self {
            Self::TenantId => "munio.tenant_id",
            Self::PrincipalId => "munio.principal_id",
            Self::DelegationId => "munio.delegation_id",
            Self::PolicyRevision => "munio.policy_revision",
            Self::RequestId => "munio.request_id",
            Self::RecoveryGeneration => "munio.recovery_generation",
        }
    }

    /// Return the fixed literal transaction-local `set_config` statement for this context GUC.
    #[must_use]
    pub const fn sql(self) -> &'static str {
        match self {
            Self::TenantId => "SELECT set_config('munio.tenant_id', $1, true)",
            Self::PrincipalId => "SELECT set_config('munio.principal_id', $1, true)",
            Self::DelegationId => "SELECT set_config('munio.delegation_id', $1, true)",
            Self::PolicyRevision => "SELECT set_config('munio.policy_revision', $1, true)",
            Self::RequestId => "SELECT set_config('munio.request_id', $1, true)",
            Self::RecoveryGeneration => "SELECT set_config('munio.recovery_generation', $1, true)",
        }
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;
    use crate::ids::{format_canonical_uuid_bytes, parse_canonical_uuid_bytes};

    const fn is_lower_hex(b: u8) -> bool {
        matches!(b, b'0'..=b'9' | b'a'..=b'f')
    }

    fn is_canonical_uuid_bytes(slice: &[u8]) -> bool {
        if slice.len() != 36 {
            return false;
        }
        let mut i = 0usize;
        while i < 36 {
            if matches!(i, 8 | 13 | 18 | 23) {
                if slice[i] != b'-' {
                    return false;
                }
            } else if !is_lower_hex(slice[i]) {
                return false;
            }
            i += 1;
        }
        true
    }

    #[kani::proof]
    #[kani::unwind(38)]
    #[kani::solver(cadical)]
    fn kani_rls_uuid_canonical() {
        let raw: [u8; 37] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= raw.len());
        let slice = &raw[..len];
        let expected_valid = is_canonical_uuid_bytes(slice);
        let mut accepted = false;
        let mut rejected = false;
        match parse_canonical_uuid_bytes(slice) {
            Ok(bytes) => {
                accepted = true;
                assert!(expected_valid);
                assert_eq!(format_canonical_uuid_bytes(&bytes).as_slice(), slice);
            }
            Err(TenantIdError::InvalidFormat) => {
                rejected = true;
                assert!(!expected_valid);
            }
        }
        kani::cover!(accepted);
        kani::cover!(rejected);
    }

    #[kani::proof]
    #[kani::unwind(64)]
    #[kani::solver(cadical)]
    fn kani_rls_statement_fixed() {
        let idx: usize = kani::any();
        kani::assume(idx < ContextGucStatement::ALL.len());
        let stmt = ContextGucStatement::ALL[idx];
        let sql = stmt.sql();
        let guc = stmt.guc_name();

        let expected = match stmt {
            ContextGucStatement::TenantId => (
                "munio.tenant_id",
                "SELECT set_config('munio.tenant_id', $1, true)",
            ),
            ContextGucStatement::PrincipalId => (
                "munio.principal_id",
                "SELECT set_config('munio.principal_id', $1, true)",
            ),
            ContextGucStatement::DelegationId => (
                "munio.delegation_id",
                "SELECT set_config('munio.delegation_id', $1, true)",
            ),
            ContextGucStatement::PolicyRevision => (
                "munio.policy_revision",
                "SELECT set_config('munio.policy_revision', $1, true)",
            ),
            ContextGucStatement::RequestId => (
                "munio.request_id",
                "SELECT set_config('munio.request_id', $1, true)",
            ),
            ContextGucStatement::RecoveryGeneration => (
                "munio.recovery_generation",
                "SELECT set_config('munio.recovery_generation', $1, true)",
            ),
        };
        assert_eq!(guc, expected.0);
        assert_eq!(sql, expected.1);

        // Pairwise distinctness across all six fixed statements.
        let other_idx: usize = kani::any();
        kani::assume(other_idx < ContextGucStatement::ALL.len());
        let other = ContextGucStatement::ALL[other_idx];
        assert_eq!(stmt == other, stmt.sql() == other.sql());
        assert_eq!(stmt == other, stmt.guc_name() == other.guc_name());

        kani::cover!(stmt == ContextGucStatement::TenantId);
        kani::cover!(stmt == ContextGucStatement::RecoveryGeneration);
    }

    #[kani::proof]
    #[kani::unwind(38)]
    #[kani::solver(cadical)]
    fn kani_tenant_id_parse_display_roundtrip() {
        let bytes: [u8; 16] = kani::any();
        let formatted = format_canonical_uuid_bytes(&bytes);
        assert!(is_canonical_uuid_bytes(&formatted));
        assert_eq!(parse_canonical_uuid_bytes(&formatted), Ok(bytes));

        let other: [u8; 16] = kani::any();
        let other_formatted = format_canonical_uuid_bytes(&other);
        assert_eq!(bytes == other, formatted == other_formatted);

        kani::cover!(bytes == [0u8; 16]);
        kani::cover!(bytes != [0u8; 16] && bytes != other);
    }
}

#[cfg(test)]
mod tests {
    use alloc::collections::BTreeSet;
    use alloc::format;

    use super::*;

    #[test]
    fn context_guc_statements_match_normative_register() {
        let expected = [
            (
                ContextGucStatement::TenantId,
                "munio.tenant_id",
                "SELECT set_config('munio.tenant_id', $1, true)",
            ),
            (
                ContextGucStatement::PrincipalId,
                "munio.principal_id",
                "SELECT set_config('munio.principal_id', $1, true)",
            ),
            (
                ContextGucStatement::DelegationId,
                "munio.delegation_id",
                "SELECT set_config('munio.delegation_id', $1, true)",
            ),
            (
                ContextGucStatement::PolicyRevision,
                "munio.policy_revision",
                "SELECT set_config('munio.policy_revision', $1, true)",
            ),
            (
                ContextGucStatement::RequestId,
                "munio.request_id",
                "SELECT set_config('munio.request_id', $1, true)",
            ),
            (
                ContextGucStatement::RecoveryGeneration,
                "munio.recovery_generation",
                "SELECT set_config('munio.recovery_generation', $1, true)",
            ),
        ];

        assert_eq!(ContextGucStatement::all().len(), expected.len());
        let mut seen_gucs = BTreeSet::new();
        let mut seen_sql = BTreeSet::new();
        for (idx, (variant, guc, sql)) in expected.iter().enumerate() {
            assert_eq!(ContextGucStatement::all()[idx], *variant);
            assert_eq!(variant.guc_name(), *guc);
            assert_eq!(variant.sql(), *sql);
            assert!(!variant.sql().contains("$2"));
            assert!(seen_gucs.insert(*guc));
            assert!(seen_sql.insert(*sql));
        }
        assert_eq!(
            RLS_RESTRICTIVE_TENANT_PREDICATE,
            "tenant_id = NULLIF(current_setting('munio.tenant_id', true), '')::uuid"
        );
    }

    #[test]
    fn tenant_id_roundtrips_16_bytes_ordering_hashing_and_display() -> Result<(), TenantIdError> {
        let a = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")?;
        let a2 = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")?;
        let b = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ac")?;
        assert_eq!(a, a2);
        assert_ne!(a, b);
        assert!(a < b);
        assert_eq!(a.partial_cmp(&b), Some(core::cmp::Ordering::Less));
        assert_eq!(
            *a.as_bytes(),
            [
                0x01, 0x93, 0xa8, 0xb2, 0x7c, 0x4d, 0x7e, 0x01, 0x8a, 0x9b, 0x01, 0x23, 0x45, 0x67,
                0x89, 0xab
            ]
        );
        assert_eq!(format!("{a}"), "0193a8b2-7c4d-7e01-8a9b-0123456789ab");
        assert_eq!(
            format!("{}", TenantId::nil()),
            "00000000-0000-0000-0000-000000000000"
        );

        let mut set = BTreeSet::new();
        assert!(set.insert(a.clone()));
        assert!(!set.insert(a2));
        assert!(set.insert(b));
        assert_eq!(set.len(), 2);

        // Reject uppercase hex in both nibbles, NULL-like, empty, and over-long inputs.
        for bad in [
            "",
            "null",
            "NULL",
            "0193a8b2-7c4d-7e01-8a9b-0123456789aB",
            "0193a8b2-7c4d-7e01-8a9b-0123456789Ab",
            "0193a8b2-7c4d-7e01-8a9b-0123456789ab0",
            "0193a8b2-7c4d-7e01-8a9b-0123456789a",
        ] {
            assert_eq!(TenantId::parse(bad), Err(TenantIdError::InvalidFormat));
        }
        Ok(())
    }
}
