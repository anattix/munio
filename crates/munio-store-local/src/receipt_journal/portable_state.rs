//! Non-Unix content-fingerprint durability helpers for [`JournalState`].
//!
//! Isolated in a `#[cfg(not(unix))]` module so Unix builds and Unix mutation suites never compile
//! or mutate portable non-Unix durability fallback code paths, while Windows CI compiles and
//! exercises them natively.

use munio_contracts::digest::{DOMAIN_JOURNAL_PREFIX_FINGERPRINT_SHA256_TAG, Sha256Digest};
use munio_crypto::digest::try_sha256_domain;

use crate::LocalStoreError;

use super::state::JournalState;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ContentFingerprint {
    len: u64,
    hash: Sha256Digest,
}

impl ContentFingerprint {
    pub(super) fn try_of_bytes(bytes: &[u8]) -> Result<Self, LocalStoreError> {
        let hash = try_sha256_domain(DOMAIN_JOURNAL_PREFIX_FINGERPRINT_SHA256_TAG, bytes)?;
        Ok(Self {
            len: bytes.len() as u64,
            hash,
        })
    }
}

impl JournalState {
    pub(super) fn set_sealed_durable_fingerprint(
        &mut self,
        bytes: &[u8],
    ) -> Result<(), LocalStoreError> {
        self.sealed_durable_fingerprint = Some(ContentFingerprint::try_of_bytes(bytes)?);
        Ok(())
    }

    pub(super) fn matches_durable_sealed_content(
        &self,
        bytes: &[u8],
    ) -> Result<bool, LocalStoreError> {
        Ok(self.sealed_durable_fingerprint == Some(ContentFingerprint::try_of_bytes(bytes)?))
    }

    pub(super) fn set_active_durable_fingerprint(
        &mut self,
        len: u64,
    ) -> Result<(), LocalStoreError> {
        self.active_durable_fingerprint = Some(ContentFingerprint {
            len,
            hash: self.active_digest.try_full_hash()?,
        });
        Ok(())
    }

    pub(super) fn matches_durable_active_content(&self, len: u64, hash: Sha256Digest) -> bool {
        self.active_durable_fingerprint == Some(ContentFingerprint { len, hash })
    }

    pub(super) fn try_retain_durable_active_noop(&mut self, len: u64, hash: Sha256Digest) -> bool {
        let matched = self.matches_durable_active_content(len, hash);
        #[cfg(test)]
        if matched {
            self.active_noop_syncs += 1;
        }
        matched
    }
}
