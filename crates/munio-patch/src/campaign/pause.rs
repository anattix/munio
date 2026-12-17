//! Cryptographically verified disconnected pause receipts and pause confirmation inputs.

use std::collections::BTreeMap;

use munio_contracts::digest::Sha256Digest;
use munio_contracts::ids::{PrincipalId, TenantId};
use munio_contracts::mcj1::JsonValue;
use munio_crypto::registry::{PolicyDecision, SignatureDomain};
use munio_crypto::verify::CoSignatureEnvelope;

use crate::catalog::{
    AuthorizedSigner, PatchCryptoContext, SignedPayloadVerification, SignerPurpose,
    verify_signed_payload,
};
use crate::error::PatchError;

use super::{MAX_EXECUTION_ENDPOINT_ID_BYTES, validate_campaign_id, validate_challenge_nonce};

/// Signed pause acknowledgement payload emitted by an endpoint confirming that it has stopped work
/// at an exact campaign revision, content digest, epoch, and pause challenge nonce.
///
/// Must be verified cryptographically into a [`VerifiedPauseReceipt`] before confirming a pause.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PauseReceipt {
    /// Tenant owning the campaign.
    pub tenant_id: TenantId,
    /// Campaign identifier.
    pub campaign_id: String,
    /// Exact campaign revision number (`>= 1`).
    pub campaign_revision: u64,
    /// Exact campaign content digest bound to this revision.
    pub content_digest: Sha256Digest,
    /// Endpoint identifier acknowledging the pause.
    pub endpoint_id: String,
    /// Authorized signer principal authenticating the receipt.
    pub signer_id: PrincipalId,
    /// Exact campaign epoch observed and acknowledged by the endpoint.
    pub campaign_epoch: u64,
    /// UTC timestamp in seconds when the endpoint issued this receipt.
    pub issued_at_secs: i64,
    /// Challenge nonce bound into this pause/halt transition to defeat pre-signed receipt replay.
    pub nonce: String,
}

/// Encode the canonical MCJ-1 signing payload for a [`PauseReceipt`].
///
/// # Errors
///
/// Returns [`PatchError::Mcj1`] if canonicalization fails.
pub fn encode_pause_receipt_payload(receipt: &PauseReceipt) -> Result<Vec<u8>, PatchError> {
    let mut root = BTreeMap::new();
    root.insert(
        String::from("schema"),
        JsonValue::String(String::from("munio.patch.pause-receipt.v1")),
    );
    root.insert(
        String::from("tenant_id"),
        JsonValue::String(receipt.tenant_id.as_str().to_owned()),
    );
    root.insert(
        String::from("campaign_id"),
        JsonValue::String(receipt.campaign_id.clone()),
    );
    root.insert(
        String::from("campaign_revision"),
        JsonValue::String(receipt.campaign_revision.to_string()),
    );
    root.insert(
        String::from("content_digest"),
        JsonValue::String(receipt.content_digest.to_hex()),
    );
    root.insert(
        String::from("endpoint_id"),
        JsonValue::String(receipt.endpoint_id.clone()),
    );
    root.insert(
        String::from("signer_id"),
        JsonValue::String(receipt.signer_id.as_str().to_owned()),
    );
    root.insert(
        String::from("campaign_epoch"),
        JsonValue::String(receipt.campaign_epoch.to_string()),
    );
    root.insert(
        String::from("issued_at_secs"),
        JsonValue::String(receipt.issued_at_secs.to_string()),
    );
    root.insert(
        String::from("nonce"),
        JsonValue::String(receipt.nonce.clone()),
    );
    Ok(JsonValue::Object(root).to_canonical_string()?.into_bytes())
}

/// Cryptographically verified pause acknowledgement witness.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedPauseReceipt {
    receipt: PauseReceipt,
    policy_decision: PolicyDecision,
}

impl VerifiedPauseReceipt {
    /// Verify `receipt` structurally and cryptographically under `receipt.tenant_id` and
    /// `receipt.signer_id` in [`SignatureDomain::PatchPauseReceipt`] with
    /// [`SignerPurpose::PauseReceipt`].
    ///
    /// # Errors
    ///
    /// Returns [`PatchError::InvalidField`], [`PatchError::WeakChallengeNonce`],
    /// [`PatchError::UnauthorizedSigner`], [`PatchError::UnverifiedCatalogSignature`], or
    /// [`PatchError::CryptoPolicy`].
    pub fn verify(
        receipt: PauseReceipt,
        envelope: &CoSignatureEnvelope,
        authorized_signers: &[AuthorizedSigner<'_>],
        crypto: &PatchCryptoContext<'_>,
    ) -> Result<Self, PatchError> {
        if validate_campaign_id(&receipt.campaign_id).is_err()
            || receipt.campaign_revision == 0
            || receipt.endpoint_id.trim().is_empty()
            || receipt.endpoint_id.len() > MAX_EXECUTION_ENDPOINT_ID_BYTES
            || receipt.campaign_epoch == 0
        {
            return Err(PatchError::InvalidField {
                field: "pause_receipt",
            });
        }
        validate_challenge_nonce(&receipt.nonce)?;
        let payload = encode_pause_receipt_payload(&receipt)?;
        let policy_decision = verify_signed_payload(SignedPayloadVerification {
            expected_tenant: &receipt.tenant_id,
            signer_id: &receipt.signer_id,
            expected_purpose: SignerPurpose::PauseReceipt,
            expected_payload: &payload,
            expected_domain: SignatureDomain::PatchPauseReceipt,
            envelope,
            authorized_signers,
            crypto,
        })?;
        Ok(Self {
            receipt,
            policy_decision,
        })
    }

    /// Borrow the verified underlying [`PauseReceipt`].
    #[must_use]
    pub const fn receipt(&self) -> &PauseReceipt {
        &self.receipt
    }

    /// Cryptographic policy decision produced during verification.
    #[must_use]
    pub const fn policy_decision(&self) -> PolicyDecision {
        self.policy_decision
    }
}

/// Effective pause confirmation state for an endpoint (especially disconnected endpoints).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EffectivePauseStatus {
    /// Campaign is not currently paused or halted.
    NotPaused,
    /// Endpoint returned a verified signed [`VerifiedPauseReceipt`] bound to its expected signer
    /// identity, exact campaign revision and content digest, exact active campaign epoch,
    /// matching pause challenge nonce, and fresh issuance timestamp
    /// (`paused_at_secs <= issued_at_secs <= now_secs`).
    ConfirmedByReceipt,
    /// Endpoint's execution lease has provably expired even accounting for worst-case clock
    /// uncertainty (`now_secs >= lease_expires_at_secs + clock_uncertainty_secs`).
    ConfirmedByLeaseExpiry,
    /// Endpoint is disconnected without a valid receipt and its lease may still be live.
    PendingDisconnectConfirmation,
}

/// Inputs for evaluating whether a campaign pause or halt has taken effect on an endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PauseConfirmationInput<'a> {
    /// Target endpoint identifier.
    pub endpoint_id: &'a str,
    /// Expected endpoint signer principal bound to any submitted pause receipt.
    pub expected_endpoint_signer: &'a PrincipalId,
    /// Optional cryptographically verified pause receipt returned by the endpoint.
    pub receipt: Option<&'a VerifiedPauseReceipt>,
    /// UTC timestamp (seconds) at which the endpoint's execution lease expires.
    pub lease_expires_at_secs: i64,
    /// Worst-case clock uncertainty bound (seconds) added to lease expiry.
    pub clock_uncertainty_secs: u64,
    /// Trusted current UTC timestamp in seconds.
    pub now_secs: i64,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct AuthoritativePauseWindow<'a> {
    pub(super) epoch: u64,
    pub(super) paused_at_secs: Option<i64>,
    pub(super) pause_challenge_nonce: Option<&'a str>,
}
