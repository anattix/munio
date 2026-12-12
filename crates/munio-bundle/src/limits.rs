//! Admission size, count, path, and nesting bounds for `MNB-1` portable bundles.
//!
//! Default bounds cap in-memory whole-buffer verification safely:
//! - Maximum manifest objects: `4,096`
//! - Maximum total expanded bytes: `256 MiB`
//! - Maximum single object bytes: `64 MiB`
//! - Maximum manifest bytes: `16 MiB`
//! - Maximum JSON/path nesting depth: `64`
//! - Maximum entry path length: `240` UTF-8 bytes
//! - Maximum detached signature files: `128`
//!
//! Callers that accept larger archives (up to the POSIX ustar octal ceiling) after verifying a
//! signed local policy override externally may supply explicit limits bounded by an
//! administrator-declared quota via [`BundleLimits::with_caller_quota_override`]. Exceeding any
//! bound yields [`BundleError::SizeLimit`] with zero partial promotion.

use munio_contracts::mcj1::MCJ1_MAX_DEPTH;
use munio_contracts::mnb1_header::{MAX_USTAR_PATH_LEN, Mnb1Limits};

/// Number of fixed non-manifest structural archive entries (`manifest.json`,
/// `trust/timestamp.json`, `trust/snapshot.json`, `trust/targets.json`).
const FIXED_ARCHIVE_STRUCTURAL_ENTRIES: usize = 4;

use crate::error::BundleError;

/// Default maximum number of objects declared in `manifest.json` (`4,096`).
pub const DEFAULT_MAX_MANIFEST_OBJECTS: usize = 4_096;

/// Default maximum total expanded bytes across all entries in an in-memory `MNB-1` archive
/// (`256 MiB`).
///
/// Larger archives (up to the POSIX ustar ceiling) require an explicit caller-verified quota via
/// [`BundleLimits::with_caller_quota_override`].
pub const DEFAULT_MAX_TOTAL_EXPANDED_BYTES: u64 = 256 * 1024 * 1024;

/// Default maximum byte length for a single object entry (`64 MiB`).
pub const DEFAULT_MAX_SINGLE_OBJECT_BYTES: u64 = 64 * 1024 * 1024;

/// Default maximum byte length of `manifest.json` (`16 MiB`).
pub const DEFAULT_MAX_MANIFEST_BYTES: u64 = 16 * 1024 * 1024;

/// Default maximum nesting depth for canonical JSON structures (`64`).
pub const DEFAULT_MAX_NESTING_DEPTH: usize = 64;

/// Default maximum archive entry path length in UTF-8 bytes (`240`).
pub const DEFAULT_MAX_PATH_BYTES: usize = 240;

/// Maximum number of detached signature files admitted in addition to manifest + objects (`128`).
pub const DEFAULT_MAX_DETACHED_SIGNATURES: usize = 128;

/// Maximum byte length of a single detached signature file (`64 KiB`).
pub const DEFAULT_MAX_SIGNATURE_FILE_BYTES: u64 = 64 * 1024;

/// Admission limits enforced during `MNB-1` reading, parsing, and import.
///
/// # Trust boundary
///
/// `BundleLimits` is a trusted-caller policy configuration struct: archive contents can never
/// mutate it, while callers may construct or adjust its public fields directly. Because
/// [`BundleLimits::validate`] checks structural self-consistency only, callers raising byte
/// ceilings above [`BundleLimits::DEFAULT`] must enforce their administrator storage quota
/// (for example via [`BundleLimits::with_caller_quota_override`]) and verify any signed local
/// policy override externally regardless of how `BundleLimits` is constructed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BundleLimits {
    /// Maximum number of entries listed in `manifest.objects`.
    pub max_manifest_objects: usize,
    /// Maximum cumulative expanded payload bytes across the entire archive.
    pub max_total_expanded_bytes: u64,
    /// Maximum byte size of any single archive entry.
    pub max_single_object_bytes: u64,
    /// Maximum byte size of `manifest.json`.
    pub max_manifest_bytes: u64,
    /// Maximum nesting depth permitted in parsed metadata.
    pub max_nesting_depth: usize,
    /// Maximum archive entry path length in UTF-8 bytes (must never exceed `MAX_USTAR_PATH_LEN`).
    pub max_path_bytes: usize,
    /// Maximum number of detached signature files permitted alongside manifest and declared entries.
    pub max_detached_signatures: usize,
    /// Maximum byte size of a single detached signature JSON entry.
    pub max_signature_file_bytes: u64,
}

impl Default for BundleLimits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

impl BundleLimits {
    /// Normative `MNB-1` importer defaults.
    pub const DEFAULT: Self = Self {
        max_manifest_objects: DEFAULT_MAX_MANIFEST_OBJECTS,
        max_total_expanded_bytes: DEFAULT_MAX_TOTAL_EXPANDED_BYTES,
        max_single_object_bytes: DEFAULT_MAX_SINGLE_OBJECT_BYTES,
        max_manifest_bytes: DEFAULT_MAX_MANIFEST_BYTES,
        max_nesting_depth: DEFAULT_MAX_NESTING_DEPTH,
        max_path_bytes: DEFAULT_MAX_PATH_BYTES,
        max_detached_signatures: DEFAULT_MAX_DETACHED_SIGNATURES,
        max_signature_file_bytes: DEFAULT_MAX_SIGNATURE_FILE_BYTES,
    };

    /// Validate that every limit is non-zero and self-consistent.
    ///
    /// # Errors
    ///
    /// Returns [`BundleError::SizeLimit`] if any bound is zero, `max_path_bytes` exceeds the
    /// POSIX ustar limit (`255`), or a single-entry limit exceeds `max_total_expanded_bytes`.
    pub const fn validate(&self) -> Result<(), BundleError> {
        if self.max_manifest_objects == 0
            || self.max_total_expanded_bytes == 0
            || self.max_single_object_bytes == 0
            || self.max_manifest_bytes == 0
            || self.max_nesting_depth == 0
            || self.max_path_bytes == 0
            || self.max_detached_signatures == 0
            || self.max_signature_file_bytes == 0
        {
            return Err(BundleError::SizeLimit {
                dimension: "zero_limit",
            });
        }
        if self.max_nesting_depth > MCJ1_MAX_DEPTH {
            return Err(BundleError::SizeLimit {
                dimension: "nesting_depth",
            });
        }
        if self.max_path_bytes > MAX_USTAR_PATH_LEN {
            return Err(BundleError::SizeLimit {
                dimension: "path_bytes",
            });
        }
        if self.max_single_object_bytes > self.max_total_expanded_bytes {
            return Err(BundleError::SizeLimit {
                dimension: "single_object_exceeds_total",
            });
        }
        if self.max_manifest_bytes > self.max_total_expanded_bytes {
            return Err(BundleError::SizeLimit {
                dimension: "manifest_exceeds_total",
            });
        }
        if self.max_signature_file_bytes > self.max_total_expanded_bytes {
            return Err(BundleError::SizeLimit {
                dimension: "signature_file_exceeds_total",
            });
        }
        Ok(())
    }

    /// Validate caller-supplied limits against the administrator's storage quota
    /// (`admin_storage_quota_bytes`), rejecting any request whose total ceiling exceeds the quota
    /// without mutating or clamping the requested values.
    ///
    /// [`Self::validate`] is enforced first and transitively bounds `max_single_object_bytes`,
    /// `max_manifest_bytes`, and `max_signature_file_bytes` by `max_total_expanded_bytes`.
    ///
    /// This constructor enforces structural consistency and quota admission only; it does **not**
    /// verify cryptographic policy signatures. Callers raising bounds above [`Self::DEFAULT`]
    /// from a signed local policy override must verify that override's signature and authority
    /// externally before calling this constructor.
    ///
    /// # Errors
    ///
    /// Returns [`BundleError::SizeLimit`] if `requested` fails [`Self::validate`], if
    /// `admin_storage_quota_bytes == 0`, or if `requested.max_total_expanded_bytes` exceeds
    /// `admin_storage_quota_bytes`.
    pub fn with_caller_quota_override(
        requested: Self,
        admin_storage_quota_bytes: u64,
    ) -> Result<Self, BundleError> {
        requested.validate()?;
        if admin_storage_quota_bytes == 0
            || requested.max_total_expanded_bytes > admin_storage_quota_bytes
        {
            return Err(BundleError::SizeLimit {
                dimension: "admin_storage_quota",
            });
        }
        Ok(requested)
    }

    /// Maximum total ustar archive entries (`4` fixed structural entries — `manifest.json`,
    /// `trust/timestamp.json`, `trust/snapshot.json`, `trust/targets.json` — plus
    /// `max_manifest_objects` + `max_detached_signatures`), checked against `usize` overflow.
    ///
    /// # Errors
    ///
    /// Returns [`BundleError::SizeLimit`] if the combined entry budget overflows `usize`.
    pub const fn max_archive_entries(&self) -> Result<usize, BundleError> {
        let Some(with_structural) = self
            .max_manifest_objects
            .checked_add(FIXED_ARCHIVE_STRUCTURAL_ENTRIES)
        else {
            return Err(BundleError::SizeLimit {
                dimension: "archive_entry_count",
            });
        };
        let Some(total) = with_structural.checked_add(self.max_detached_signatures) else {
            return Err(BundleError::SizeLimit {
                dimension: "archive_entry_count",
            });
        };
        Ok(total)
    }

    /// Derive the underlying `munio_contracts::mnb1_header::Mnb1Limits` for header parsing.
    ///
    /// # Errors
    ///
    /// Returns [`BundleError::SizeLimit`] if limits are invalid or overflow `usize`.
    pub fn to_header_limits(&self) -> Result<Mnb1Limits, BundleError> {
        self.validate()?;
        let max_entries = self.max_archive_entries()?;
        let max_entry_bytes = self
            .max_single_object_bytes
            .max(self.max_manifest_bytes)
            .max(self.max_signature_file_bytes);
        Ok(Mnb1Limits {
            max_entry_bytes,
            max_entries,
        })
    }
}

#[cfg(test)]
mod tests {
    use munio_contracts::mnb1_header::MAX_USTAR_PATH_LEN;

    use super::{
        BundleLimits, DEFAULT_MAX_DETACHED_SIGNATURES, DEFAULT_MAX_MANIFEST_BYTES,
        DEFAULT_MAX_MANIFEST_OBJECTS, DEFAULT_MAX_NESTING_DEPTH, DEFAULT_MAX_PATH_BYTES,
        DEFAULT_MAX_SIGNATURE_FILE_BYTES, DEFAULT_MAX_SINGLE_OBJECT_BYTES,
        DEFAULT_MAX_TOTAL_EXPANDED_BYTES,
    };
    use crate::error::BundleError;

    #[test]
    fn defaults_match_normative_mnb1_bounds() {
        let limits = BundleLimits::default();
        assert_eq!(limits, BundleLimits::DEFAULT);
        assert_eq!(limits.max_manifest_objects, 4_096);
        assert_eq!(limits.max_total_expanded_bytes, 256 * 1024 * 1024);
        assert_eq!(limits.max_single_object_bytes, 64 * 1024 * 1024);
        assert_eq!(limits.max_manifest_bytes, 16 * 1024 * 1024);
        assert_eq!(limits.max_nesting_depth, 64);
        assert_eq!(limits.max_path_bytes, 240);
        assert_eq!(limits.max_detached_signatures, 128);
        assert_eq!(limits.max_signature_file_bytes, 64 * 1024);
        assert_eq!(limits.max_manifest_objects, DEFAULT_MAX_MANIFEST_OBJECTS);
        assert_eq!(
            limits.max_total_expanded_bytes,
            DEFAULT_MAX_TOTAL_EXPANDED_BYTES
        );
        assert_eq!(
            limits.max_single_object_bytes,
            DEFAULT_MAX_SINGLE_OBJECT_BYTES
        );
        assert_eq!(limits.max_manifest_bytes, DEFAULT_MAX_MANIFEST_BYTES);
        assert_eq!(limits.max_nesting_depth, DEFAULT_MAX_NESTING_DEPTH);
        assert_eq!(limits.max_path_bytes, DEFAULT_MAX_PATH_BYTES);
        assert_eq!(
            limits.max_detached_signatures,
            DEFAULT_MAX_DETACHED_SIGNATURES
        );
        assert_eq!(
            limits.max_signature_file_bytes,
            DEFAULT_MAX_SIGNATURE_FILE_BYTES
        );
        assert!(limits.validate().is_ok());
        assert_eq!(limits.max_archive_entries(), Ok(4_096 + 4 + 128));
        let header_limits = limits.to_header_limits();
        assert!(header_limits.is_ok());
        if let Ok(hl) = header_limits {
            assert_eq!(hl.max_entries, 4_228);
            assert_eq!(hl.max_entry_bytes, DEFAULT_MAX_SINGLE_OBJECT_BYTES);
        }
    }

    #[test]
    fn caller_quota_override_enforces_quota_and_consistency() {
        let raised = BundleLimits {
            max_manifest_objects: 8_192,
            max_total_expanded_bytes: 16 * 1024 * 1024 * 1024,
            max_single_object_bytes: 4 * 1024 * 1024 * 1024,
            max_manifest_bytes: 32 * 1024 * 1024,
            max_nesting_depth: 64,
            max_path_bytes: MAX_USTAR_PATH_LEN,
            max_detached_signatures: 128,
            max_signature_file_bytes: 64 * 1024,
        };
        assert_eq!(
            BundleLimits::with_caller_quota_override(raised, 16 * 1024 * 1024 * 1024),
            Ok(raised)
        );
        assert_eq!(
            BundleLimits::with_caller_quota_override(raised, 16 * 1024 * 1024 * 1024 - 1),
            Err(BundleError::SizeLimit {
                dimension: "admin_storage_quota",
            })
        );
        assert_eq!(
            BundleLimits::with_caller_quota_override(raised, 0),
            Err(BundleError::SizeLimit {
                dimension: "admin_storage_quota",
            })
        );
    }

    #[test]
    fn invalid_limits_are_rejected_fail_closed() {
        let mut bad_path = BundleLimits::DEFAULT;
        bad_path.max_path_bytes = MAX_USTAR_PATH_LEN + 1;
        assert_eq!(
            bad_path.validate(),
            Err(BundleError::SizeLimit {
                dimension: "path_bytes",
            })
        );
        assert!(bad_path.to_header_limits().is_err());

        let mut single_too_big = BundleLimits::DEFAULT;
        single_too_big.max_single_object_bytes = single_too_big.max_total_expanded_bytes + 1;
        assert_eq!(
            single_too_big.validate(),
            Err(BundleError::SizeLimit {
                dimension: "single_object_exceeds_total",
            })
        );

        let mut manifest_too_big = BundleLimits::DEFAULT;
        manifest_too_big.max_manifest_bytes = manifest_too_big.max_total_expanded_bytes + 1;
        assert_eq!(
            manifest_too_big.validate(),
            Err(BundleError::SizeLimit {
                dimension: "manifest_exceeds_total",
            })
        );

        let mut manifest_larger_than_object = BundleLimits::DEFAULT;
        manifest_larger_than_object.max_total_expanded_bytes = 200;
        manifest_larger_than_object.max_single_object_bytes = 50;
        manifest_larger_than_object.max_manifest_bytes = 100;
        manifest_larger_than_object.max_signature_file_bytes = 40;
        assert_eq!(
            manifest_larger_than_object
                .to_header_limits()
                .map(|h| h.max_entry_bytes),
            Ok(100)
        );
        manifest_larger_than_object.max_signature_file_bytes = 150;
        assert_eq!(
            manifest_larger_than_object
                .to_header_limits()
                .map(|h| h.max_entry_bytes),
            Ok(150)
        );

        let mut bad_depth = BundleLimits::DEFAULT;
        bad_depth.max_nesting_depth = DEFAULT_MAX_NESTING_DEPTH + 1;
        assert_eq!(
            bad_depth.validate(),
            Err(BundleError::SizeLimit {
                dimension: "nesting_depth",
            })
        );

        let mut sig_too_big = BundleLimits::DEFAULT;
        sig_too_big.max_signature_file_bytes = sig_too_big.max_total_expanded_bytes + 1;
        assert_eq!(
            sig_too_big.validate(),
            Err(BundleError::SizeLimit {
                dimension: "signature_file_exceeds_total",
            })
        );

        let mut overflow_manifest = BundleLimits::DEFAULT;
        overflow_manifest.max_manifest_objects = usize::MAX;
        assert_eq!(
            overflow_manifest.max_archive_entries(),
            Err(BundleError::SizeLimit {
                dimension: "archive_entry_count",
            })
        );
        assert!(overflow_manifest.to_header_limits().is_err());

        let mut overflow_sigs = BundleLimits::DEFAULT;
        overflow_sigs.max_manifest_objects = usize::MAX - 4;
        overflow_sigs.max_detached_signatures = 1;
        assert_eq!(
            overflow_sigs.max_archive_entries(),
            Err(BundleError::SizeLimit {
                dimension: "archive_entry_count",
            })
        );

        let zero_cases: [fn(&mut BundleLimits); 8] = [
            |l| l.max_manifest_objects = 0,
            |l| l.max_total_expanded_bytes = 0,
            |l| l.max_single_object_bytes = 0,
            |l| l.max_manifest_bytes = 0,
            |l| l.max_nesting_depth = 0,
            |l| l.max_path_bytes = 0,
            |l| l.max_detached_signatures = 0,
            |l| l.max_signature_file_bytes = 0,
        ];
        for mutate in zero_cases {
            let mut l = BundleLimits::DEFAULT;
            mutate(&mut l);
            assert_eq!(
                l.validate(),
                Err(BundleError::SizeLimit {
                    dimension: "zero_limit",
                })
            );
            assert!(BundleLimits::with_caller_quota_override(l, u64::MAX).is_err());
        }
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_bundle_limits_validate_enforces_invariants() {
        let limits = BundleLimits {
            max_manifest_objects: kani::any(),
            max_total_expanded_bytes: kani::any(),
            max_single_object_bytes: kani::any(),
            max_manifest_bytes: kani::any(),
            max_nesting_depth: kani::any(),
            max_path_bytes: kani::any(),
            max_detached_signatures: kani::any(),
            max_signature_file_bytes: kani::any(),
        };
        let valid = limits.validate();
        let expected_ok = limits.max_manifest_objects > 0
            && limits.max_total_expanded_bytes > 0
            && limits.max_single_object_bytes > 0
            && limits.max_manifest_bytes > 0
            && limits.max_nesting_depth > 0
            && limits.max_path_bytes > 0
            && limits.max_detached_signatures > 0
            && limits.max_signature_file_bytes > 0
            && limits.max_nesting_depth <= MCJ1_MAX_DEPTH
            && limits.max_path_bytes <= MAX_USTAR_PATH_LEN
            && limits.max_single_object_bytes <= limits.max_total_expanded_bytes
            && limits.max_manifest_bytes <= limits.max_total_expanded_bytes
            && limits.max_signature_file_bytes <= limits.max_total_expanded_bytes;
        assert_eq!(valid.is_ok(), expected_ok);
        kani::cover!(valid.is_ok());
        kani::cover!(valid.is_err());

        let quota: u64 = kani::any();
        let overridden = BundleLimits::with_caller_quota_override(limits, quota);
        let expected_override_ok =
            expected_ok && quota > 0 && limits.max_total_expanded_bytes <= quota;
        assert_eq!(overridden.is_ok(), expected_override_ok);
        kani::cover!(overridden.is_ok());
        kani::cover!(overridden.is_err());
    }
}
