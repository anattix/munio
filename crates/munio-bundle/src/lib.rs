//! `MNB-1` deterministic portable bundle format, TUF verify-before-plan import transactions,
//! custody-signed export, and lossless MCJ-1 round-trip comparison.
//!
//! `munio-bundle` owns no storage directly: callers inject a storage-neutral [`BundleImportSink`]
//! adapter that is invoked only after every archive, manifest, TUF trust chain, signature policy,
//! tenant-binding, protected-class custody stop-gate, and embedded evidence check succeeds.
//!
//! # Example
//!
//! ```
//! use munio_bundle::limits::BundleLimits;
//! use munio_bundle::ustar::{ArchiveEntry, read_mnb1_archive, write_mnb1_archive};
//!
//! let limits = BundleLimits::default();
//! let payload = br#"{"schema_version":"0.1"}"#;
//! let archive = write_mnb1_archive([("manifest.json", payload.as_slice())], limits)
//!     .expect("canonical archive");
//! let parsed = read_mnb1_archive(&archive, limits).expect("round-trip parse");
//! assert_eq!(
//!     parsed,
//!     vec![ArchiveEntry {
//!         path: "manifest.json".to_owned(),
//!         content: payload.to_vec(),
//!     }]
//! );
//! ```

#![forbid(unsafe_code)]

pub mod error;
pub mod import;
pub mod limits;
pub mod manifest;
pub mod roundtrip;
pub mod ustar;

pub use error::BundleError;
pub use import::{
    AdoptionAuthorityKeySet, BundleImportSink, DEFAULT_CLOCK_SKEW_SECS, ForeignTenantAdoption,
    ImportPolicy, MAX_CLOCK_SKEW_SECS, PinnedTrustRoot, StagedBundlePayload, TenantProvenance,
    VerifiedImportPlanInput, encode_adoption_signing_subject, verify_and_import_bundle,
};
pub use limits::{
    BundleLimits, DEFAULT_MAX_DETACHED_SIGNATURES, DEFAULT_MAX_MANIFEST_BYTES,
    DEFAULT_MAX_MANIFEST_OBJECTS, DEFAULT_MAX_NESTING_DEPTH, DEFAULT_MAX_PATH_BYTES,
    DEFAULT_MAX_SIGNATURE_FILE_BYTES, DEFAULT_MAX_SINGLE_OBJECT_BYTES,
    DEFAULT_MAX_TOTAL_EXPANDED_BYTES,
};
pub use manifest::{
    ArtifactClass, BundleManifest, BundleRole, CryptoKeyIdentity, DetachedSignatureFile,
    EntryContentKind, EntryPathClass, MAX_CRITICAL_EXTENSIONS, MAX_IDENTIFIER_LEN, MAX_KEY_ID_LEN,
    MNB1_BUNDLE_FORMAT, MNB1_SCHEMA_VERSION, ManifestEntry, ObjectDigestAlgorithm,
    SealedBundleProjection, TargetFileDigest, TufKeySpec, TufRoleSpec, TufRootMetadata,
    TufSnapshotMetadata, TufTargetsMetadata, TufTimestampMetadata, classify_entry_path,
};
pub use roundtrip::{
    CommittedBundleRecord, ExportObject, ExportRequest, ExportedBundle, RoleSigningKey,
    RoundTripReport, compare_round_trip, export_bundle, reexport_committed_bundle,
};
pub use ustar::{
    ArchiveEntry, BorrowedArchiveEntry, MAX_USTAR_OCTAL_SIZE, MNB1_REGULAR_FILE_MODE,
    read_mnb1_archive, read_mnb1_archive_borrowed, write_mnb1_archive,
};
