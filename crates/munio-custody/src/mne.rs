//! MNE-01 hybrid KEM combiner, CNSA 2.0 application envelope key schedule, non-`Clone` monotonic
//! sender nonce sequencer, confirmation MACs, and authenticated chunked sealing and opening.
//!
//! Every decapsulation, framing, component-ordering, key-derivation, confirmation, and AEAD
//! authentication defect collapses to [`CustodyEnvelopeError::Integrity`] so no individual
//! component acts as a selective decapsulation oracle.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use munio_contracts::digest::Sha512Digest;
use munio_contracts::envelope_frame::{
    ChunkKind, EnvelopeNoncePrefix, MAX_CHUNKS, MAX_LP_LEN, StreamCompletionTracker,
    check_component_order, chunk_nonce, direction_label, read_lp_at, write_lp,
};
use munio_crypto::digest::{Sha512StreamHasher, sha3_512_into, try_sha384, try_sha512};
use munio_crypto::registry::EnvelopeSuite;
use munio_crypto::scrub::ct_eq_slices;

use crate::kdf::{
    hkdf_expand_sha384, hkdf_expand_sha512, hkdf_extract_sha384, hkdf_extract_sha512, hmac_sha384,
    hmac_sha512,
};
use crate::secret::{SecretBytes, SecretVec};

/// Maximum admitted plaintext byte length per MNE-01 chunk (`1 MiB = 1_048_576` bytes).
pub const MAX_CHUNK_PLAINTEXT_LEN: usize = 1_048_576;

/// AEAD authentication tag length in bytes (`16` bytes for AES-256-GCM).
pub const AEAD_TAG_LEN: usize = 16;

/// Canonical AEAD suite identifier required for envelope and storage authenticated encryption
/// (`"aes-256-gcm"`).
pub const AEAD_SUITE_AES_256_GCM: &str = "aes-256-gcm";

/// RFC 7748 X25519 public key byte length (`32` bytes).
pub const X25519_PUBLIC_KEY_LEN: usize = 32;

/// RFC 7748 X25519 ephemeral ciphertext byte length (`32` bytes).
pub const X25519_CIPHERTEXT_LEN: usize = 32;

/// RFC 7748 X25519 shared secret byte length (`32` bytes).
pub const X25519_SHARED_SECRET_LEN: usize = 32;

/// FIPS 203 ML-KEM-768 encapsulation key byte length (Table 3: `1_184` bytes).
pub const ML_KEM_768_ENCAPSULATION_KEY_LEN: usize = 1_184;

/// FIPS 203 ML-KEM-768 ciphertext byte length (Table 3: `1_088` bytes).
pub const ML_KEM_768_CIPHERTEXT_LEN: usize = 1_088;

/// FIPS 203 ML-KEM-768 shared secret byte length (Table 3: `32` bytes).
pub const ML_KEM_768_SHARED_SECRET_LEN: usize = 32;

/// FIPS 203 ML-KEM-1024 shared secret byte length (Table 3: `32` bytes).
pub const ML_KEM_1024_SHARED_SECRET_LEN: usize = 32;

/// FIPS 203 ML-KEM-1024 ciphertext byte length (Table 3: `1_568` bytes).
pub const ML_KEM_1024_CIPHERTEXT_LEN: usize = 1_568;

/// FIPS 203 ML-KEM-1024 encapsulation key byte length (Table 3: `1_568` bytes).
pub const ML_KEM_1024_ENCAPSULATION_KEY_LEN: usize = 1_568;

/// Return the standardized public encapsulation key byte length for a registered KEM component
/// algorithm when fixed by an adopted standard, or `None` for algorithms whose final parameter
/// sizes remain stop-gated (for example `hqc-3-r20261012`).
#[must_use]
pub fn expected_public_key_len(algorithm: &str) -> Option<usize> {
    match algorithm {
        "x25519" => Some(X25519_PUBLIC_KEY_LEN),
        "ml-kem-768" => Some(ML_KEM_768_ENCAPSULATION_KEY_LEN),
        "ml-kem-1024" => Some(ML_KEM_1024_ENCAPSULATION_KEY_LEN),
        _ => None,
    }
}

/// Return the standardized KEM ciphertext byte length for a registered KEM component algorithm
/// when fixed by an adopted standard, or `None` for algorithms whose final parameter sizes remain
/// stop-gated (for example `hqc-3-r20261012`).
#[must_use]
pub fn expected_ciphertext_len(algorithm: &str) -> Option<usize> {
    match algorithm {
        "x25519" => Some(X25519_CIPHERTEXT_LEN),
        "ml-kem-768" => Some(ML_KEM_768_CIPHERTEXT_LEN),
        "ml-kem-1024" => Some(ML_KEM_1024_CIPHERTEXT_LEN),
        _ => None,
    }
}

/// Return the standardized KEM shared secret byte length for a registered KEM component algorithm
/// when fixed by an adopted standard, or `None` for algorithms whose final parameter sizes remain
/// stop-gated (for example `hqc-3-r20261012`).
#[must_use]
pub fn expected_shared_secret_len(algorithm: &str) -> Option<usize> {
    match algorithm {
        "x25519" => Some(X25519_SHARED_SECRET_LEN),
        "ml-kem-768" => Some(ML_KEM_768_SHARED_SECRET_LEN),
        "ml-kem-1024" => Some(ML_KEM_1024_SHARED_SECRET_LEN),
        _ => None,
    }
}

/// MNE-01 combiner domain label.
pub const MNE_COMBINER_DOMAIN: &[u8] = b"munio/mne/combiner/01";

/// MNE-01 HKDF-SHA-512 content-encryption-key expansion label (32 bytes).
pub const MNE_CEK_LABEL: &[u8] = b"munio/mne/cek/01";

/// MNE-01 HKDF-SHA-512 nonce-prefix expansion label (4 bytes).
pub const MNE_NONCE_LABEL: &[u8] = b"munio/mne/nonce/01";

/// MNE-01 HKDF-SHA-512 confirmation-key expansion label (64 bytes).
pub const MNE_CONFIRM_LABEL: &[u8] = b"munio/mne/confirm/01";

/// CNSA 2.0 application envelope HKDF-SHA-384 salt binding domain label.
pub const CNSA2_SALT_DOMAIN: &[u8] = b"cnsa2-mlkem1024-aes256gcm-01/salt/01";

/// CNSA 2.0 application envelope HKDF-SHA-384 CEK expansion label (32 bytes).
pub const CNSA2_CEK_LABEL: &[u8] = b"cnsa2-mlkem1024-aes256gcm-01/cek/01";

/// CNSA 2.0 application envelope HKDF-SHA-384 nonce-prefix expansion label (4 bytes).
pub const CNSA2_NONCE_LABEL: &[u8] = b"cnsa2-mlkem1024-aes256gcm-01/nonce/01";

/// CNSA 2.0 application envelope HKDF-SHA-384 confirmation-key expansion label (48 bytes).
pub const CNSA2_CONFIRM_LABEL: &[u8] = b"cnsa2-mlkem1024-aes256gcm-01/confirm/01";

/// Canonical sender confirmation role label.
pub const CONFIRM_ROLE_SENDER: &str = "sender";

/// Canonical receiver confirmation role label.
pub const CONFIRM_ROLE_RECEIVER: &str = "receiver";

/// Canonical domain prefix for [`EncryptedEnvelope::canonical_digest`].
const ENVELOPE_DIGEST_PREFIX: &[u8] = b"munio/mne/envelope/01";

/// Maximum number of KEM ciphertext components permitted in canonical envelope encoding, decoding,
/// and digest calculation.
pub const MAX_ENVELOPE_KEM_COMPONENTS: usize = 16;

/// Uniform error returned by MNE-01 and CNSA 2.0 envelope custody operations.
///
/// Intentionally exhaustive with a single variant so decapsulation, framing, MAC, and AEAD
/// failures never leak per-component oracle distinctions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CustodyEnvelopeError {
    /// Generic envelope integrity or cryptographic operation failure.
    Integrity,
}

impl fmt::Display for CustodyEnvelopeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Integrity => f.write_str("custody envelope integrity error"),
        }
    }
}

impl core::error::Error for CustodyEnvelopeError {}

/// Non-`Clone`, strictly monotonic sender-side AEAD chunk nonce sequencer.
///
/// Enforces the [`munio_contracts::envelope_frame::chunk_nonce`] sender uniqueness contract:
/// indices strictly increment `0, 1, ...` up to `MAX_CHUNKS - 1`, and the sequencer permanently
/// latches closed after issuing a [`ChunkKind::Final`] nonce or upon any bounds error.
#[derive(Debug)]
pub struct SenderNonceSequencer {
    prefix: EnvelopeNoncePrefix,
    next_index: u64,
    closed: bool,
}

impl SenderNonceSequencer {
    /// Create a fresh sender sequencer bound to a per-envelope derived `prefix`.
    #[must_use]
    pub const fn new(prefix: EnvelopeNoncePrefix) -> Self {
        Self {
            prefix,
            next_index: 0,
            closed: false,
        }
    }

    /// Issue the next strictly monotonic `(chunk_index, nonce)` pair for `kind`.
    ///
    /// Permanently latches closed after issuing [`ChunkKind::Final`] or on any bounds error.
    ///
    /// # Errors
    ///
    /// Returns [`CustodyEnvelopeError::Integrity`] if the sequencer is already closed or
    /// `MAX_CHUNKS` has been exhausted.
    pub fn next_nonce(&mut self, kind: ChunkKind) -> Result<(u64, [u8; 12]), CustodyEnvelopeError> {
        if self.closed {
            return Err(CustodyEnvelopeError::Integrity);
        }
        let index = self.next_index;
        let Ok(nonce) = chunk_nonce(self.prefix, index, kind) else {
            self.closed = true;
            return Err(CustodyEnvelopeError::Integrity);
        };
        self.next_index += 1;
        if kind == ChunkKind::Final {
            self.closed = true;
        }
        Ok((index, nonce))
    }

    /// Returns `true` once the sequencer has latched closed.
    #[must_use]
    pub const fn is_closed(&self) -> bool {
        self.closed
    }

    /// Number of nonces issued so far (`0..=MAX_CHUNKS`).
    #[must_use]
    pub const fn issued_count(&self) -> u64 {
        self.next_index
    }
}

/// Output of a single KEM component encapsulation with redacted, scrub-on-drop shared secret.
#[derive(Debug)]
pub struct KemEncapsulationOutput {
    /// Encapsulated ciphertext bytes transmitted to the recipient.
    pub ciphertext: Vec<u8>,
    /// Shared secret bytes bound into the combiner.
    pub shared_secret: SecretVec,
}

/// Pure-Rust provider adapter trait for a single KEM component algorithm.
pub trait KemComponent {
    /// Canonical component algorithm identifier (for example `"x25519"`, `"ml-kem-768"`).
    fn algorithm(&self) -> &'static str;

    /// Encapsulate a fresh shared secret to `recipient_public_key`.
    ///
    /// # Errors
    ///
    /// Returns [`CustodyEnvelopeError::Integrity`] on invalid key material or encapsulation failure.
    fn encapsulate(
        &self,
        recipient_public_key: &[u8],
    ) -> Result<KemEncapsulationOutput, CustodyEnvelopeError>;

    /// Decapsulate `ciphertext` using `recipient_secret_key`.
    ///
    /// # Errors
    ///
    /// Returns [`CustodyEnvelopeError::Integrity`] on invalid key/ciphertext or decapsulation failure.
    fn decapsulate(
        &self,
        recipient_secret_key: &[u8],
        ciphertext: &[u8],
    ) -> Result<SecretVec, CustodyEnvelopeError>;
}

/// Pure-Rust provider adapter trait for AES-256-GCM chunk encryption and authentication.
///
/// # Trust Boundary & Cryptographic Qualification
///
/// Implementations injected through [`AeadCipher`] are trusted cryptographic dependencies of the
/// process boundary. Checking [`Self::suite_id`] detects accidental suite misconfiguration (for
/// example passing a ChaCha20-Poly1305 adapter where AES-256-GCM is required), but cannot defend
/// against an untrusted or malicious implementation that falsely declares a suite identifier.
/// Production deployments MUST supply only audited, FIPS/RFC-qualified AES-256-GCM adapters
/// verified by known-answer tests at build/startup time.
pub trait AeadCipher {
    /// Canonical authenticated-encryption suite identifier implemented by this provider
    /// (for example [`AEAD_SUITE_AES_256_GCM`]).
    ///
    /// Callers bind this suite identifier into envelope and storage headers and AAD and fail
    /// closed whenever the supplied provider does not match the expected suite.
    fn suite_id(&self) -> &str;

    /// Encrypt and authenticate `plaintext` under `key`, `nonce`, and `aad`.
    ///
    /// # Errors
    ///
    /// Returns [`CustodyEnvelopeError::Integrity`] on encryption failure.
    fn seal(
        &self,
        key: &SecretBytes<32>,
        nonce: &[u8; 12],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<(Vec<u8>, [u8; AEAD_TAG_LEN]), CustodyEnvelopeError>;

    /// Authenticate and decrypt `ciphertext` + `tag` under `key`, `nonce`, and `aad`, returning
    /// redacted, scrub-on-drop plaintext storage.
    ///
    /// Production implementations SHOULD decrypt directly into drop-scrubbed storage (or scrub any
    /// transient plaintext buffer before returning) so decrypted secrets never linger in unguarded
    /// heap allocations.
    ///
    /// # Errors
    ///
    /// Returns [`CustodyEnvelopeError::Integrity`] on tag mismatch or decryption failure.
    fn open(
        &self,
        key: &SecretBytes<32>,
        nonce: &[u8; 12],
        aad: &[u8],
        ciphertext: &[u8],
        tag: &[u8; AEAD_TAG_LEN],
    ) -> Result<SecretVec, CustodyEnvelopeError>;
}

/// Single recipient public encapsulation key component.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecipientPublicComponent {
    /// Canonical KEM component algorithm identifier.
    pub algorithm: String,
    /// Raw encapsulation public key bytes.
    pub public_key: Vec<u8>,
}

/// Single recipient secret decapsulation key component.
#[derive(Debug)]
pub struct RecipientSecretComponent {
    /// Canonical KEM component algorithm identifier.
    pub algorithm: String,
    /// Raw decapsulation secret key bytes (redacted and scrubbed on drop).
    pub secret_key: SecretVec,
}

/// Single encapsulated KEM ciphertext carried inside an [`EncryptedEnvelope`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KemCiphertextComponent {
    /// Canonical KEM component algorithm identifier.
    pub algorithm: String,
    /// Raw KEM ciphertext bytes.
    pub ciphertext: Vec<u8>,
}

/// Suite-selected confirmation MAC key.
#[derive(Debug)]
pub enum ConfirmationKey {
    /// 64-byte HMAC-SHA-512 confirmation key used by `mne3` and `mne2`.
    Sha512(SecretBytes<64>),
    /// 48-byte HMAC-SHA-384 confirmation key used by `cnsa2-mlkem1024-aes256gcm-01`.
    Sha384(SecretBytes<48>),
}

/// Per-envelope derived symmetric keys and nonce prefix (crate-internal key-schedule output).
#[derive(Debug)]
pub(crate) struct EnvelopeKeys {
    /// 32-byte AES-256-GCM content encryption key.
    pub(crate) cek: SecretBytes<32>,
    /// 4-byte derived nonce prefix bound to this envelope's key schedule.
    pub(crate) nonce_prefix: EnvelopeNoncePrefix,
    /// Suite-selected confirmation MAC key.
    pub(crate) confirm_key: ConfirmationKey,
}

/// Single authenticated encrypted chunk inside an [`EncryptedEnvelope`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedChunk {
    /// Sequential chunk index (`0..MAX_CHUNKS`).
    pub index: u64,
    /// Whether this chunk is intermediate or terminal.
    pub kind: ChunkKind,
    /// Declared plaintext byte length authenticated in chunk AAD.
    pub plaintext_len: u64,
    /// Ciphertext bytes.
    pub ciphertext: Vec<u8>,
    /// 16-byte AEAD authentication tag.
    pub tag: [u8; AEAD_TAG_LEN],
}

/// Sealed application envelope carrying KEM ciphertexts, public header, chunk stream, and
/// sender confirmation MAC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedEnvelope {
    /// Envelope cryptographic suite.
    pub suite: EnvelopeSuite,
    /// Declared sender identity bound into the key-schedule direction label (`sender -> receiver`).
    ///
    /// Note: KEM sealing binds this identifier into the derived keys and `sender_confirmation_mac`
    /// to prevent direction-swap or reflection attacks, but any party holding the recipient's
    /// public encapsulation keys can seal an envelope claiming an arbitrary `sender_id`. Callers
    /// requiring asymmetric sender-origin authentication MUST sign and verify
    /// [`EncryptedEnvelope::canonical_digest`] with a [`munio_crypto::verify::CoSignatureEnvelope`].
    pub sender_id: String,
    /// Exact receiver identity bound into the direction label.
    pub receiver_id: String,
    /// Canonical public header bytes authenticated in every chunk's AAD and key schedule context.
    pub public_header: Vec<u8>,
    /// Ordered KEM ciphertext components matching `suite.component_algorithms()`.
    pub kem_components: Vec<KemCiphertextComponent>,
    /// Ordered encrypted chunks ending in [`ChunkKind::Final`].
    pub chunks: Vec<EncryptedChunk>,
    /// Sender confirmation MAC over `LP("sender") || LP(transcript_digest)`.
    pub sender_confirmation_mac: Vec<u8>,
}

fn push_lp(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), CustodyEnvelopeError> {
    write_lp(out, bytes).map_err(|_| CustodyEnvelopeError::Integrity)
}

fn hash_bytes(hasher: &mut Sha512StreamHasher, bytes: &[u8]) -> Result<(), CustodyEnvelopeError> {
    hasher
        .try_update(bytes)
        .map_err(|_| CustodyEnvelopeError::Integrity)
}

fn hash_lp(hasher: &mut Sha512StreamHasher, bytes: &[u8]) -> Result<(), CustodyEnvelopeError> {
    if bytes.len() > MAX_LP_LEN {
        return Err(CustodyEnvelopeError::Integrity);
    }
    let len = u32::try_from(bytes.len()).map_err(|_| CustodyEnvelopeError::Integrity)?;
    hash_bytes(hasher, &len.to_be_bytes())?;
    hash_bytes(hasher, bytes)
}

trait CanonicalFieldSink {
    fn write_bytes(&mut self, bytes: &[u8]) -> Result<(), CustodyEnvelopeError>;
    fn write_lp(&mut self, bytes: &[u8]) -> Result<(), CustodyEnvelopeError>;
}

impl CanonicalFieldSink for Sha512StreamHasher {
    fn write_bytes(&mut self, bytes: &[u8]) -> Result<(), CustodyEnvelopeError> {
        hash_bytes(self, bytes)
    }

    fn write_lp(&mut self, bytes: &[u8]) -> Result<(), CustodyEnvelopeError> {
        hash_lp(self, bytes)
    }
}

impl CanonicalFieldSink for Vec<u8> {
    fn write_bytes(&mut self, bytes: &[u8]) -> Result<(), CustodyEnvelopeError> {
        self.extend_from_slice(bytes);
        Ok(())
    }

    fn write_lp(&mut self, bytes: &[u8]) -> Result<(), CustodyEnvelopeError> {
        push_lp(self, bytes)
    }
}

impl EncryptedEnvelope {
    fn write_canonical_fields<S: CanonicalFieldSink>(
        &self,
        sink: &mut S,
    ) -> Result<(), CustodyEnvelopeError> {
        let _ = self.validate_chunk_structure()?;
        self.write_canonical_fields_unchecked(sink)
    }

    fn write_canonical_fields_unchecked<S: CanonicalFieldSink>(
        &self,
        sink: &mut S,
    ) -> Result<(), CustodyEnvelopeError> {
        sink.write_lp(ENVELOPE_DIGEST_PREFIX)?;
        sink.write_lp(self.suite.as_str().as_bytes())?;
        sink.write_lp(self.sender_id.as_bytes())?;
        sink.write_lp(self.receiver_id.as_bytes())?;
        sink.write_lp(&self.public_header)?;

        if self.kem_components.len() > MAX_ENVELOPE_KEM_COMPONENTS {
            return Err(CustodyEnvelopeError::Integrity);
        }
        let kem_count = u32::try_from(self.kem_components.len())
            .map_err(|_| CustodyEnvelopeError::Integrity)?;
        sink.write_bytes(&kem_count.to_be_bytes())?;
        for comp in &self.kem_components {
            sink.write_lp(comp.algorithm.as_bytes())?;
            sink.write_lp(&comp.ciphertext)?;
        }

        let chunk_count_u64 =
            u64::try_from(self.chunks.len()).map_err(|_| CustodyEnvelopeError::Integrity)?;
        if chunk_count_u64 > MAX_CHUNKS {
            return Err(CustodyEnvelopeError::Integrity);
        }
        let chunk_count =
            u32::try_from(chunk_count_u64).map_err(|_| CustodyEnvelopeError::Integrity)?;
        sink.write_bytes(&chunk_count.to_be_bytes())?;
        for chunk in &self.chunks {
            sink.write_bytes(&chunk.index.to_be_bytes())?;
            sink.write_bytes(&[u8::from(chunk.kind == ChunkKind::Final)])?;
            sink.write_bytes(&chunk.plaintext_len.to_be_bytes())?;
            sink.write_lp(&chunk.ciphertext)?;
            sink.write_bytes(&chunk.tag)?;
        }

        sink.write_lp(&self.sender_confirmation_mac)
    }

    /// Validate structural chunk framing invariants shared by [`Self::decode_canonical_bytes`],
    /// [`open_envelope`], and protected-envelope admission:
    ///
    /// - At least one chunk and at most [`MAX_CHUNKS`] chunks.
    /// - Strictly sequential `0..chunks.len()` indices.
    /// - Every non-final chunk has [`ChunkKind::Intermediate`] and only the last chunk has
    ///   [`ChunkKind::Final`].
    /// - Each chunk's declared `plaintext_len` does not exceed [`MAX_CHUNK_PLAINTEXT_LEN`] and
    ///   exactly matches `chunk.ciphertext.len()`.
    /// - Total declared plaintext length fits in `usize`.
    ///
    /// Returns the total declared plaintext byte length across all chunks.
    ///
    /// # Errors
    ///
    /// Returns [`CustodyEnvelopeError::Integrity`] on any chunk-structure violation.
    pub fn validate_chunk_structure(&self) -> Result<usize, CustodyEnvelopeError> {
        if self.chunks.is_empty() {
            return Err(CustodyEnvelopeError::Integrity);
        }
        let chunk_count_u64 =
            u64::try_from(self.chunks.len()).map_err(|_| CustodyEnvelopeError::Integrity)?;
        if chunk_count_u64 > MAX_CHUNKS {
            return Err(CustodyEnvelopeError::Integrity);
        }
        let max_chunk_u64 =
            u64::try_from(MAX_CHUNK_PLAINTEXT_LEN).map_err(|_| CustodyEnvelopeError::Integrity)?;
        let mut total_plaintext: usize = 0;
        for (idx, chunk) in self.chunks.iter().enumerate() {
            let expected_index = u64::try_from(idx).map_err(|_| CustodyEnvelopeError::Integrity)?;
            let expected_kind = if idx + 1 == self.chunks.len() {
                ChunkKind::Final
            } else {
                ChunkKind::Intermediate
            };
            if chunk.index != expected_index
                || chunk.kind != expected_kind
                || chunk.plaintext_len > max_chunk_u64
            {
                return Err(CustodyEnvelopeError::Integrity);
            }
            let declared_len = usize::try_from(chunk.plaintext_len)
                .map_err(|_| CustodyEnvelopeError::Integrity)?;
            if chunk.ciphertext.len() != declared_len {
                return Err(CustodyEnvelopeError::Integrity);
            }
            total_plaintext = total_plaintext
                .checked_add(declared_len)
                .ok_or(CustodyEnvelopeError::Integrity)?;
        }
        Ok(total_plaintext)
    }

    /// Compute the canonical SHA-512 digest over every field of the encrypted envelope
    /// using incremental streaming (constant working memory, zero ciphertext duplication),
    /// enforcing both canonical wire framing and structural chunk invariants
    /// ([`Self::validate_chunk_structure`]).
    ///
    /// # Errors
    ///
    /// Returns [`CustodyEnvelopeError::Integrity`] if any field violates LP framing bounds,
    /// count bounds, chunk-structure invariants, or exceeds the SHA-512 streaming input limit.
    pub fn canonical_digest(&self) -> Result<Sha512Digest, CustodyEnvelopeError> {
        let mut hasher = Sha512StreamHasher::new();
        self.write_canonical_fields(&mut hasher)?;
        hasher
            .try_finalize()
            .map_err(|_| CustodyEnvelopeError::Integrity)
    }

    /// Encode this envelope into its exact canonical wire byte representation whose SHA-512
    /// digest equals [`Self::canonical_digest`], enforcing both canonical wire framing and
    /// structural chunk invariants ([`Self::validate_chunk_structure`]).
    ///
    /// # Errors
    ///
    /// Returns [`CustodyEnvelopeError::Integrity`] if any field violates LP framing bounds,
    /// count bounds, or chunk-structure invariants.
    pub fn encode_canonical_bytes(&self) -> Result<Vec<u8>, CustodyEnvelopeError> {
        let mut out = Vec::new();
        self.write_canonical_fields(&mut out)?;
        Ok(out)
    }

    /// Decode an [`EncryptedEnvelope`] from its exact canonical wire byte representation produced
    /// by [`Self::encode_canonical_bytes`], enforcing both canonical wire framing and structural
    /// chunk invariants ([`Self::validate_chunk_structure`]).
    ///
    /// Cryptographic authentication (KEM decapsulation, sender confirmation MAC, and chunk AEAD
    /// verification) is performed separately by [`open_envelope`] and protected-envelope admission.
    ///
    /// # Errors
    ///
    /// Returns [`CustodyEnvelopeError::Integrity`] on any framing, suite, UTF-8, count-bound,
    /// chunk-structure, or trailing-byte defect.
    pub fn decode_canonical_bytes(bytes: &[u8]) -> Result<Self, CustodyEnvelopeError> {
        let mut offset = 0usize;
        let prefix = read_lp_slice(bytes, &mut offset)?;
        if prefix != ENVELOPE_DIGEST_PREFIX {
            return Err(CustodyEnvelopeError::Integrity);
        }

        let suite_raw = read_lp_str(bytes, &mut offset)?;
        let suite = match suite_raw {
            s if s == EnvelopeSuite::Mne3X25519MlKem768Hqc3.as_str() => {
                EnvelopeSuite::Mne3X25519MlKem768Hqc3
            }
            s if s == EnvelopeSuite::Mne2X25519MlKem768.as_str() => {
                EnvelopeSuite::Mne2X25519MlKem768
            }
            s if s == EnvelopeSuite::Cnsa2MlKem1024Aes256Gcm.as_str() => {
                EnvelopeSuite::Cnsa2MlKem1024Aes256Gcm
            }
            _ => return Err(CustodyEnvelopeError::Integrity),
        };

        let sender_id = String::from(read_lp_str(bytes, &mut offset)?);
        let receiver_id = String::from(read_lp_str(bytes, &mut offset)?);
        let public_header = read_lp_slice(bytes, &mut offset)?.to_vec();

        let kem_count = usize::try_from(read_u32_be(bytes, &mut offset)?)
            .map_err(|_| CustodyEnvelopeError::Integrity)?;
        if kem_count > MAX_ENVELOPE_KEM_COMPONENTS {
            return Err(CustodyEnvelopeError::Integrity);
        }
        let mut kem_components = Vec::with_capacity(kem_count);
        for _ in 0..kem_count {
            let algorithm = String::from(read_lp_str(bytes, &mut offset)?);
            let ciphertext = read_lp_slice(bytes, &mut offset)?.to_vec();
            kem_components.push(KemCiphertextComponent {
                algorithm,
                ciphertext,
            });
        }

        let chunk_count_u32 = read_u32_be(bytes, &mut offset)?;
        if u64::from(chunk_count_u32) > MAX_CHUNKS {
            return Err(CustodyEnvelopeError::Integrity);
        }
        let chunk_count =
            usize::try_from(chunk_count_u32).map_err(|_| CustodyEnvelopeError::Integrity)?;
        let mut chunks = Vec::with_capacity(chunk_count);
        for _ in 0..chunk_count {
            let index = read_u64_be(bytes, &mut offset)?;
            let kind_byte = read_exact_array::<1>(bytes, &mut offset)?[0];
            let kind = match kind_byte {
                0 => ChunkKind::Intermediate,
                1 => ChunkKind::Final,
                _ => return Err(CustodyEnvelopeError::Integrity),
            };
            let plaintext_len = read_u64_be(bytes, &mut offset)?;
            let ciphertext = read_lp_slice(bytes, &mut offset)?.to_vec();
            let tag = read_exact_array::<AEAD_TAG_LEN>(bytes, &mut offset)?;
            chunks.push(EncryptedChunk {
                index,
                kind,
                plaintext_len,
                ciphertext,
                tag,
            });
        }

        let sender_confirmation_mac = read_lp_slice(bytes, &mut offset)?.to_vec();
        if offset != bytes.len() {
            return Err(CustodyEnvelopeError::Integrity);
        }

        let envelope = Self {
            suite,
            sender_id,
            receiver_id,
            public_header,
            kem_components,
            chunks,
            sender_confirmation_mac,
        };
        let _ = envelope.validate_chunk_structure()?;
        Ok(envelope)
    }
}

fn read_exact_array<const N: usize>(
    input: &[u8],
    offset: &mut usize,
) -> Result<[u8; N], CustodyEnvelopeError> {
    let end = offset
        .checked_add(N)
        .ok_or(CustodyEnvelopeError::Integrity)?;
    let slice = input
        .get(*offset..end)
        .ok_or(CustodyEnvelopeError::Integrity)?;
    let arr: [u8; N] = slice
        .try_into()
        .map_err(|_| CustodyEnvelopeError::Integrity)?;
    *offset = end;
    Ok(arr)
}

fn read_u32_be(input: &[u8], offset: &mut usize) -> Result<u32, CustodyEnvelopeError> {
    Ok(u32::from_be_bytes(read_exact_array::<4>(input, offset)?))
}

fn read_u64_be(input: &[u8], offset: &mut usize) -> Result<u64, CustodyEnvelopeError> {
    Ok(u64::from_be_bytes(read_exact_array::<8>(input, offset)?))
}

fn read_lp_slice<'a>(
    input: &'a [u8],
    offset: &mut usize,
) -> Result<&'a [u8], CustodyEnvelopeError> {
    read_lp_at(input, offset).map_err(|_| CustodyEnvelopeError::Integrity)
}

fn read_lp_str<'a>(input: &'a [u8], offset: &mut usize) -> Result<&'a str, CustodyEnvelopeError> {
    let bytes = read_lp_slice(input, offset)?;
    core::str::from_utf8(bytes).map_err(|_| CustodyEnvelopeError::Integrity)
}

/// Validate a single shared secret for `algorithm`, rejecting empty secrets, standardized length
/// mismatches (`x25519`, `ml-kem-768`, `ml-kem-1024`), and all-zero X25519 DH-KEM outputs.
fn validate_component_shared_secret(
    algorithm: &str,
    shared_secret: &[u8],
) -> Result<(), CustodyEnvelopeError> {
    if shared_secret.is_empty()
        || expected_shared_secret_len(algorithm).is_some_and(|n| shared_secret.len() != n)
    {
        return Err(CustodyEnvelopeError::Integrity);
    }
    if algorithm == "x25519" {
        let mut or_acc = 0u8;
        for &b in shared_secret {
            or_acc |= b;
        }
        if core::hint::black_box(or_acc) == 0 {
            return Err(CustodyEnvelopeError::Integrity);
        }
    }
    Ok(())
}

fn lp_encoded_len(bytes: &[u8]) -> Result<usize, CustodyEnvelopeError> {
    if bytes.len() > MAX_LP_LEN {
        return Err(CustodyEnvelopeError::Integrity);
    }
    bytes
        .len()
        .checked_add(4)
        .ok_or(CustodyEnvelopeError::Integrity)
}

/// Execute the MNE-01 hybrid KEM combiner (`SHA3-512` over LP-framed domain, secret vector,
/// ciphertext vector, encapsulation-key vector, and public context transcript).
///
/// Only `mne3-x25519-mlkem768-hqc3-r20261012-01` and `mne2-x25519-mlkem768-01` use the MNE-01
/// combiner; `cnsa2-mlkem1024-aes256gcm-01` uses its direct ML-KEM-1024 + HKDF-SHA-384 schedule.
///
/// # Errors
///
/// Returns [`CustodyEnvelopeError::Integrity`] on wrong suite, component mismatch/reordering,
/// empty component inputs, invalid/all-zero X25519 shared secret, or LP length overflow.
pub(crate) fn combine_mne01_shared_secret(
    suite: EnvelopeSuite,
    component_algorithms: &[&str],
    shared_secrets: &[&[u8]],
    ciphertexts: &[&[u8]],
    encapsulation_keys: &[&[u8]],
    context_transcript: &[u8],
) -> Result<SecretBytes<64>, CustodyEnvelopeError> {
    if !matches!(
        suite,
        EnvelopeSuite::Mne3X25519MlKem768Hqc3 | EnvelopeSuite::Mne2X25519MlKem768
    ) {
        return Err(CustodyEnvelopeError::Integrity);
    }

    let expected = suite.component_algorithms();
    check_component_order(expected, component_algorithms)
        .map_err(|_| CustodyEnvelopeError::Integrity)?;
    let count = expected.len();
    if shared_secrets.len() != count
        || ciphertexts.len() != count
        || encapsulation_keys.len() != count
    {
        return Err(CustodyEnvelopeError::Integrity);
    }

    let mut total_len = lp_encoded_len(MNE_COMBINER_DOMAIN)?
        .checked_add(12)
        .and_then(|acc| acc.checked_add(lp_encoded_len(context_transcript).ok()?))
        .ok_or(CustodyEnvelopeError::Integrity)?;
    for i in 0..count {
        validate_component_shared_secret(expected[i], shared_secrets[i])?;
        if ciphertexts[i].is_empty()
            || expected_ciphertext_len(expected[i]).is_some_and(|n| ciphertexts[i].len() != n)
            || encapsulation_keys[i].is_empty()
            || expected_public_key_len(expected[i])
                .is_some_and(|n| encapsulation_keys[i].len() != n)
        {
            return Err(CustodyEnvelopeError::Integrity);
        }
        total_len = total_len
            .checked_add(lp_encoded_len(shared_secrets[i])?)
            .and_then(|acc| acc.checked_add(lp_encoded_len(ciphertexts[i]).ok()?))
            .and_then(|acc| acc.checked_add(lp_encoded_len(encapsulation_keys[i]).ok()?))
            .ok_or(CustodyEnvelopeError::Integrity)?;
    }

    let count_u32 = u32::try_from(count).map_err(|_| CustodyEnvelopeError::Integrity)?;
    let count_be = count_u32.to_be_bytes();
    let mut secret_buf = SecretVec::with_exact_capacity(total_len);
    secret_buf
        .try_push_lp(MNE_COMBINER_DOMAIN)
        .map_err(|_| CustodyEnvelopeError::Integrity)?;

    secret_buf
        .try_extend_from_slice(&count_be)
        .map_err(|_| CustodyEnvelopeError::Integrity)?;
    for ss in shared_secrets {
        secret_buf
            .try_push_lp(ss)
            .map_err(|_| CustodyEnvelopeError::Integrity)?;
    }

    secret_buf
        .try_extend_from_slice(&count_be)
        .map_err(|_| CustodyEnvelopeError::Integrity)?;
    for ct in ciphertexts {
        secret_buf
            .try_push_lp(ct)
            .map_err(|_| CustodyEnvelopeError::Integrity)?;
    }

    secret_buf
        .try_extend_from_slice(&count_be)
        .map_err(|_| CustodyEnvelopeError::Integrity)?;
    for ek in encapsulation_keys {
        secret_buf
            .try_push_lp(ek)
            .map_err(|_| CustodyEnvelopeError::Integrity)?;
    }

    secret_buf
        .try_push_lp(context_transcript)
        .map_err(|_| CustodyEnvelopeError::Integrity)?;

    let mut combined = SecretBytes::from_array([0u8; 64]);
    sha3_512_into(secret_buf.as_slice(), combined.as_mut_array());
    Ok(combined)
}

fn build_expand_info(
    label: &[u8],
    direction: &str,
    context_transcript: &[u8],
) -> Result<Vec<u8>, CustodyEnvelopeError> {
    let mut info =
        Vec::with_capacity(label.len() + direction.len() + context_transcript.len() + 12);
    write_lp(&mut info, label).map_err(|_| CustodyEnvelopeError::Integrity)?;
    write_lp(&mut info, direction.as_bytes()).map_err(|_| CustodyEnvelopeError::Integrity)?;
    write_lp(&mut info, context_transcript).map_err(|_| CustodyEnvelopeError::Integrity)?;
    Ok(info)
}

/// Derive per-envelope AES-256-GCM key, 4-byte nonce prefix, and confirmation key according to
/// the selected [`EnvelopeSuite`] schedule.
///
/// # Errors
///
/// Returns [`CustodyEnvelopeError::Integrity`] on invalid identities, component mismatch,
/// invalid shared secrets, framing overflow, or KDF failure.
#[expect(
    clippy::too_many_arguments,
    reason = "Explicit key-schedule inputs prevent ambient cryptographic defaults"
)]
pub(crate) fn derive_envelope_keys(
    suite: EnvelopeSuite,
    sender_id: &str,
    receiver_id: &str,
    component_algorithms: &[&str],
    shared_secrets: &[&[u8]],
    ciphertexts: &[&[u8]],
    encapsulation_keys: &[&[u8]],
    context_transcript: &[u8],
) -> Result<EnvelopeKeys, CustodyEnvelopeError> {
    let direction =
        direction_label(sender_id, receiver_id).map_err(|_| CustodyEnvelopeError::Integrity)?;

    match suite {
        EnvelopeSuite::Mne3X25519MlKem768Hqc3 | EnvelopeSuite::Mne2X25519MlKem768 => {
            let z = combine_mne01_shared_secret(
                suite,
                component_algorithms,
                shared_secrets,
                ciphertexts,
                encapsulation_keys,
                context_transcript,
            )?;
            let salt =
                try_sha512(context_transcript).map_err(|_| CustodyEnvelopeError::Integrity)?;
            let prk = hkdf_extract_sha512(salt.as_bytes(), z.as_slice())
                .map_err(|_| CustodyEnvelopeError::Integrity)?;

            let cek_info = build_expand_info(MNE_CEK_LABEL, &direction, context_transcript)?;
            let nonce_info = build_expand_info(MNE_NONCE_LABEL, &direction, context_transcript)?;
            let confirm_info =
                build_expand_info(MNE_CONFIRM_LABEL, &direction, context_transcript)?;

            let mut cek = SecretBytes::from_array([0u8; 32]);
            let mut nonce_raw = SecretBytes::from_array([0u8; 4]);
            let mut confirm_secret = SecretBytes::from_array([0u8; 64]);

            hkdf_expand_sha512(prk.as_slice(), &cek_info, cek.as_mut_slice())
                .map_err(|_| CustodyEnvelopeError::Integrity)?;
            hkdf_expand_sha512(prk.as_slice(), &nonce_info, nonce_raw.as_mut_slice())
                .map_err(|_| CustodyEnvelopeError::Integrity)?;
            hkdf_expand_sha512(prk.as_slice(), &confirm_info, confirm_secret.as_mut_slice())
                .map_err(|_| CustodyEnvelopeError::Integrity)?;

            let nonce_prefix =
                EnvelopeNoncePrefix::from_derived_key_schedule(*nonce_raw.as_bytes());
            let confirm_key = ConfirmationKey::Sha512(confirm_secret);

            Ok(EnvelopeKeys {
                cek,
                nonce_prefix,
                confirm_key,
            })
        }
        EnvelopeSuite::Cnsa2MlKem1024Aes256Gcm => {
            let expected = suite.component_algorithms();
            check_component_order(expected, component_algorithms)
                .map_err(|_| CustodyEnvelopeError::Integrity)?;
            if shared_secrets.len() != 1
                || ciphertexts.len() != 1
                || encapsulation_keys.len() != 1
                || shared_secrets[0].len() != ML_KEM_1024_SHARED_SECRET_LEN
                || ciphertexts[0].len() != ML_KEM_1024_CIPHERTEXT_LEN
                || encapsulation_keys[0].len() != ML_KEM_1024_ENCAPSULATION_KEY_LEN
            {
                return Err(CustodyEnvelopeError::Integrity);
            }

            // Bind the HKDF-SHA-384 salt to the ML-KEM-1024 ciphertext, recipient encapsulation key,
            // and canonical context transcript using unambiguous length-prefixed framing.
            let mut salt_input = Vec::with_capacity(
                CNSA2_SALT_DOMAIN.len()
                    + ciphertexts[0].len()
                    + encapsulation_keys[0].len()
                    + context_transcript.len()
                    + 16,
            );
            push_lp(&mut salt_input, CNSA2_SALT_DOMAIN)?;
            push_lp(&mut salt_input, ciphertexts[0])?;
            push_lp(&mut salt_input, encapsulation_keys[0])?;
            push_lp(&mut salt_input, context_transcript)?;
            let salt = try_sha384(&salt_input).map_err(|_| CustodyEnvelopeError::Integrity)?;
            let prk = hkdf_extract_sha384(salt.as_bytes(), shared_secrets[0])
                .map_err(|_| CustodyEnvelopeError::Integrity)?;

            let cek_info = build_expand_info(CNSA2_CEK_LABEL, &direction, context_transcript)?;
            let nonce_info = build_expand_info(CNSA2_NONCE_LABEL, &direction, context_transcript)?;
            let confirm_info =
                build_expand_info(CNSA2_CONFIRM_LABEL, &direction, context_transcript)?;

            let mut cek = SecretBytes::from_array([0u8; 32]);
            let mut nonce_raw = SecretBytes::from_array([0u8; 4]);
            let mut confirm_secret = SecretBytes::from_array([0u8; 48]);

            hkdf_expand_sha384(prk.as_slice(), &cek_info, cek.as_mut_slice())
                .map_err(|_| CustodyEnvelopeError::Integrity)?;
            hkdf_expand_sha384(prk.as_slice(), &nonce_info, nonce_raw.as_mut_slice())
                .map_err(|_| CustodyEnvelopeError::Integrity)?;
            hkdf_expand_sha384(prk.as_slice(), &confirm_info, confirm_secret.as_mut_slice())
                .map_err(|_| CustodyEnvelopeError::Integrity)?;

            let nonce_prefix =
                EnvelopeNoncePrefix::from_derived_key_schedule(*nonce_raw.as_bytes());
            let confirm_key = ConfirmationKey::Sha384(confirm_secret);

            Ok(EnvelopeKeys {
                cek,
                nonce_prefix,
                confirm_key,
            })
        }
    }
}

/// Compute a role-separated confirmation MAC over `LP(role_label) || LP(transcript_digest)`.
///
/// # Errors
///
/// Returns [`CustodyEnvelopeError::Integrity`] if `role_label` or `transcript_digest` is empty or
/// violates LP bounds.
pub fn compute_confirmation_mac(
    key: &ConfirmationKey,
    role_label: &str,
    transcript_digest: &[u8],
) -> Result<Vec<u8>, CustodyEnvelopeError> {
    if role_label.is_empty() || transcript_digest.is_empty() {
        return Err(CustodyEnvelopeError::Integrity);
    }
    let mut msg = Vec::with_capacity(role_label.len() + transcript_digest.len() + 8);
    write_lp(&mut msg, role_label.as_bytes()).map_err(|_| CustodyEnvelopeError::Integrity)?;
    write_lp(&mut msg, transcript_digest).map_err(|_| CustodyEnvelopeError::Integrity)?;

    match key {
        ConfirmationKey::Sha512(secret) => {
            let mac = hmac_sha512(secret.as_slice(), &msg)
                .map_err(|_| CustodyEnvelopeError::Integrity)?;
            Ok(mac.as_slice().to_vec())
        }
        ConfirmationKey::Sha384(secret) => {
            let mac = hmac_sha384(secret.as_slice(), &msg)
                .map_err(|_| CustodyEnvelopeError::Integrity)?;
            Ok(mac.as_slice().to_vec())
        }
    }
}

/// Verify a role-separated confirmation MAC in constant time.
///
/// # Errors
///
/// Returns [`CustodyEnvelopeError::Integrity`] on any mismatch or invalid input.
pub fn verify_confirmation_mac(
    key: &ConfirmationKey,
    role_label: &str,
    transcript_digest: &[u8],
    observed_mac: &[u8],
) -> Result<(), CustodyEnvelopeError> {
    let expected = compute_confirmation_mac(key, role_label, transcript_digest)?;
    if ct_eq_slices(&expected, observed_mac) {
        Ok(())
    } else {
        Err(CustodyEnvelopeError::Integrity)
    }
}

/// Encode the authenticated chunk AAD:
/// `LP(public_header) || u64be(chunk_index) || u64be(plaintext_len) || [final_flag]`.
///
/// # Errors
///
/// Returns [`CustodyEnvelopeError::Integrity`] if `public_header` exceeds `MAX_LP_LEN`,
/// `chunk_index >= MAX_CHUNKS`, or `plaintext_len > MAX_CHUNK_PLAINTEXT_LEN`.
pub fn encode_chunk_aad(
    public_header: &[u8],
    chunk_index: u64,
    plaintext_len: u64,
    kind: ChunkKind,
) -> Result<Vec<u8>, CustodyEnvelopeError> {
    let max_chunk_u64 =
        u64::try_from(MAX_CHUNK_PLAINTEXT_LEN).map_err(|_| CustodyEnvelopeError::Integrity)?;
    if chunk_index >= MAX_CHUNKS || plaintext_len > max_chunk_u64 {
        return Err(CustodyEnvelopeError::Integrity);
    }
    let mut aad = Vec::with_capacity(public_header.len() + 21);
    write_lp(&mut aad, public_header).map_err(|_| CustodyEnvelopeError::Integrity)?;
    aad.extend_from_slice(&chunk_index.to_be_bytes());
    aad.extend_from_slice(&plaintext_len.to_be_bytes());
    aad.push(u8::from(kind == ChunkKind::Final));
    Ok(aad)
}

fn transcript_digest_for_suite(
    suite: EnvelopeSuite,
    public_header: &[u8],
) -> Result<Vec<u8>, CustodyEnvelopeError> {
    match suite {
        EnvelopeSuite::Mne3X25519MlKem768Hqc3 | EnvelopeSuite::Mne2X25519MlKem768 => {
            let d = try_sha512(public_header).map_err(|_| CustodyEnvelopeError::Integrity)?;
            Ok(d.as_bytes().to_vec())
        }
        EnvelopeSuite::Cnsa2MlKem1024Aes256Gcm => {
            let d = try_sha384(public_header).map_err(|_| CustodyEnvelopeError::Integrity)?;
            Ok(d.as_bytes().to_vec())
        }
    }
}

/// Seal `plaintext` into an authenticated [`EncryptedEnvelope`] using ordered KEM providers and
/// an AEAD cipher adapter.
///
/// `chunk_size` must satisfy `1 <= chunk_size <= MAX_CHUNK_PLAINTEXT_LEN`, and the total chunk
/// count must not exceed `MAX_CHUNKS` (`1_024`). Empty plaintext emits a single 0-byte
/// [`ChunkKind::Final`] chunk so the stream is always authenticated end to end.
///
/// # Security Boundary (Confidentiality vs. Sender Origin Authentication)
///
/// KEM-based sealing provides **confidentiality, ciphertext integrity, and direction-label binding**
/// (`sender_id -> receiver_id`), preventing relay/reflection swaps, but does **not** prove
/// asymmetric sender origin: any party holding `recipient_keys` can seal an envelope carrying any
/// `sender_id` and compute its valid `sender_confirmation_mac` from the encapsulated shared
/// secret. Callers that require cryptographic sender-origin authentication MUST wrap
/// [`EncryptedEnvelope::canonical_digest`] in a policy-verified
/// [`munio_crypto::verify::CoSignatureEnvelope`] (or transmit it over an authenticated channel).
///
/// # Errors
///
/// Returns [`CustodyEnvelopeError::Integrity`] on any component mismatch, chunk-bound violation,
/// KEM encapsulation error, key-schedule error, or AEAD failure.
#[expect(
    clippy::too_many_arguments,
    reason = "Explicit custody inputs prevent ambient cryptographic defaults"
)]
pub fn seal_envelope(
    suite: EnvelopeSuite,
    sender_id: &str,
    receiver_id: &str,
    public_header: &[u8],
    recipient_keys: &[RecipientPublicComponent],
    kem_providers: &[&dyn KemComponent],
    aead: &dyn AeadCipher,
    plaintext: &[u8],
    chunk_size: usize,
) -> Result<EncryptedEnvelope, CustodyEnvelopeError> {
    if chunk_size == 0 || chunk_size > MAX_CHUNK_PLAINTEXT_LEN {
        return Err(CustodyEnvelopeError::Integrity);
    }
    if aead.suite_id() != AEAD_SUITE_AES_256_GCM {
        return Err(CustodyEnvelopeError::Integrity);
    }

    let expected_algs = suite.component_algorithms();
    let key_algs: Vec<&str> = recipient_keys
        .iter()
        .map(|k| k.algorithm.as_str())
        .collect();
    let provider_algs: Vec<&str> = kem_providers.iter().map(|p| p.algorithm()).collect();
    check_component_order(expected_algs, &key_algs).map_err(|_| CustodyEnvelopeError::Integrity)?;
    check_component_order(expected_algs, &provider_algs)
        .map_err(|_| CustodyEnvelopeError::Integrity)?;

    let mut encap_outputs = Vec::with_capacity(expected_algs.len());
    for (key, provider) in recipient_keys.iter().zip(kem_providers.iter()) {
        if key.public_key.is_empty()
            || expected_public_key_len(&key.algorithm)
                .is_some_and(|expected| key.public_key.len() != expected)
        {
            return Err(CustodyEnvelopeError::Integrity);
        }
        let out = provider.encapsulate(&key.public_key)?;
        if out.ciphertext.is_empty()
            || expected_ciphertext_len(&key.algorithm)
                .is_some_and(|expected| out.ciphertext.len() != expected)
        {
            return Err(CustodyEnvelopeError::Integrity);
        }
        validate_component_shared_secret(&key.algorithm, out.shared_secret.as_slice())?;
        encap_outputs.push(out);
    }

    let ss_refs: Vec<&[u8]> = encap_outputs
        .iter()
        .map(|out| out.shared_secret.as_slice())
        .collect();
    let ct_refs: Vec<&[u8]> = encap_outputs
        .iter()
        .map(|out| out.ciphertext.as_slice())
        .collect();
    let ek_refs: Vec<&[u8]> = recipient_keys
        .iter()
        .map(|k| k.public_key.as_slice())
        .collect();

    let keys = derive_envelope_keys(
        suite,
        sender_id,
        receiver_id,
        expected_algs,
        &ss_refs,
        &ct_refs,
        &ek_refs,
        public_header,
    )?;

    let transcript_digest = transcript_digest_for_suite(suite, public_header)?;
    let sender_confirmation_mac =
        compute_confirmation_mac(&keys.confirm_key, CONFIRM_ROLE_SENDER, &transcript_digest)?;

    let total_chunks = if plaintext.is_empty() {
        1usize
    } else {
        plaintext.len().div_ceil(chunk_size)
    };
    let total_chunks_u64 =
        u64::try_from(total_chunks).map_err(|_| CustodyEnvelopeError::Integrity)?;
    if total_chunks_u64 > MAX_CHUNKS {
        return Err(CustodyEnvelopeError::Integrity);
    }

    let mut sequencer = SenderNonceSequencer::new(keys.nonce_prefix);
    let mut chunks = Vec::with_capacity(total_chunks);

    if plaintext.is_empty() {
        let (index, nonce) = sequencer.next_nonce(ChunkKind::Final)?;
        let aad = encode_chunk_aad(public_header, index, 0, ChunkKind::Final)?;
        let (ciphertext, tag) = aead.seal(&keys.cek, &nonce, &aad, b"")?;
        chunks.push(EncryptedChunk {
            index,
            kind: ChunkKind::Final,
            plaintext_len: 0,
            ciphertext,
            tag,
        });
    } else {
        for (i, slice) in plaintext.chunks(chunk_size).enumerate() {
            let kind = if i + 1 == total_chunks {
                ChunkKind::Final
            } else {
                ChunkKind::Intermediate
            };
            let (index, nonce) = sequencer.next_nonce(kind)?;
            let plain_len =
                u64::try_from(slice.len()).map_err(|_| CustodyEnvelopeError::Integrity)?;
            let aad = encode_chunk_aad(public_header, index, plain_len, kind)?;
            let (ciphertext, tag) = aead.seal(&keys.cek, &nonce, &aad, slice)?;
            chunks.push(EncryptedChunk {
                index,
                kind,
                plaintext_len: plain_len,
                ciphertext,
                tag,
            });
        }
    }

    let kem_components = expected_algs
        .iter()
        .zip(encap_outputs)
        .map(|(&alg, out)| KemCiphertextComponent {
            algorithm: String::from(alg),
            ciphertext: out.ciphertext,
        })
        .collect();

    Ok(EncryptedEnvelope {
        suite,
        sender_id: String::from(sender_id),
        receiver_id: String::from(receiver_id),
        public_header: public_header.to_vec(),
        kem_components,
        chunks,
        sender_confirmation_mac,
    })
}

/// Authenticate and decrypt an [`EncryptedEnvelope`], releasing plaintext **only** after KEM
/// decapsulation, confirmation MAC verification, every chunk's AEAD authentication, and
/// [`StreamCompletionTracker::finish`] succeed.
///
/// Any partial decrypted plaintext buffer is scrubbed before returning [`CustodyEnvelopeError::Integrity`].
///
/// # Security Boundary (Confidentiality vs. Sender Origin Authentication)
///
/// Verifying `sender_confirmation_mac` confirms that the encapsulator possessed the KEM shared
/// secret and bound `expected_sender_id -> expected_receiver_id` and `public_header` into the key
/// schedule; it does **not** cryptographically prove asymmetric sender origin, because any party
/// holding `recipient_public_keys` can encapsulate to the recipient while asserting
/// `expected_sender_id`. Callers requiring sender-origin authentication MUST additionally verify a
/// [`munio_crypto::verify::CoSignatureEnvelope`] over [`EncryptedEnvelope::canonical_digest`]
/// using [`munio_crypto::verify::verify_cosignature_envelope_with_policy`].
///
/// # Errors
///
/// Returns [`CustodyEnvelopeError::Integrity`] on any suite/identity/component mismatch,
/// decapsulation failure, confirmation MAC mismatch, chunk reordering/duplication/truncation/trailing,
/// AEAD authentication failure, or length mismatch.
#[expect(
    clippy::too_many_arguments,
    reason = "Explicit custody inputs prevent ambient cryptographic defaults"
)]
pub fn open_envelope(
    envelope: &EncryptedEnvelope,
    expected_suite: EnvelopeSuite,
    expected_sender_id: &str,
    expected_receiver_id: &str,
    recipient_public_keys: &[RecipientPublicComponent],
    recipient_secret_keys: &[RecipientSecretComponent],
    kem_providers: &[&dyn KemComponent],
    aead: &dyn AeadCipher,
) -> Result<SecretVec, CustodyEnvelopeError> {
    if envelope.suite != expected_suite
        || envelope.sender_id != expected_sender_id
        || envelope.receiver_id != expected_receiver_id
        || aead.suite_id() != AEAD_SUITE_AES_256_GCM
    {
        return Err(CustodyEnvelopeError::Integrity);
    }

    let expected_algs = expected_suite.component_algorithms();
    let ct_algs: Vec<&str> = envelope
        .kem_components
        .iter()
        .map(|c| c.algorithm.as_str())
        .collect();
    let pk_algs: Vec<&str> = recipient_public_keys
        .iter()
        .map(|k| k.algorithm.as_str())
        .collect();
    let sk_algs: Vec<&str> = recipient_secret_keys
        .iter()
        .map(|k| k.algorithm.as_str())
        .collect();
    let provider_algs: Vec<&str> = kem_providers.iter().map(|p| p.algorithm()).collect();

    check_component_order(expected_algs, &ct_algs).map_err(|_| CustodyEnvelopeError::Integrity)?;
    check_component_order(expected_algs, &pk_algs).map_err(|_| CustodyEnvelopeError::Integrity)?;
    check_component_order(expected_algs, &sk_algs).map_err(|_| CustodyEnvelopeError::Integrity)?;
    check_component_order(expected_algs, &provider_algs)
        .map_err(|_| CustodyEnvelopeError::Integrity)?;

    let total_plaintext = envelope.validate_chunk_structure()?;

    // Execute every component decapsulation before collapsing any failure into Integrity.
    let mut decapped = Vec::with_capacity(expected_algs.len());
    let mut decap_ok = true;
    for i in 0..expected_algs.len() {
        let invalid_pk_len = expected_public_key_len(&recipient_public_keys[i].algorithm)
            .is_some_and(|expected| recipient_public_keys[i].public_key.len() != expected);
        let invalid_ct_len = expected_ciphertext_len(&envelope.kem_components[i].algorithm)
            .is_some_and(|expected| envelope.kem_components[i].ciphertext.len() != expected);
        if recipient_public_keys[i].public_key.is_empty()
            || recipient_secret_keys[i].secret_key.is_empty()
            || envelope.kem_components[i].ciphertext.is_empty()
            || invalid_pk_len
            || invalid_ct_len
        {
            decap_ok = false;
            continue;
        }
        match kem_providers[i].decapsulate(
            recipient_secret_keys[i].secret_key.as_slice(),
            &envelope.kem_components[i].ciphertext,
        ) {
            Ok(ss) => {
                if validate_component_shared_secret(expected_algs[i], ss.as_slice()).is_ok() {
                    decapped.push(ss);
                } else {
                    decap_ok = false;
                }
            }
            Err(_) => {
                decap_ok = false;
            }
        }
    }
    if !decap_ok {
        return Err(CustodyEnvelopeError::Integrity);
    }

    let ss_refs: Vec<&[u8]> = decapped.iter().map(SecretVec::as_slice).collect();
    let ct_refs: Vec<&[u8]> = envelope
        .kem_components
        .iter()
        .map(|c| c.ciphertext.as_slice())
        .collect();
    let ek_refs: Vec<&[u8]> = recipient_public_keys
        .iter()
        .map(|k| k.public_key.as_slice())
        .collect();

    let keys = derive_envelope_keys(
        expected_suite,
        expected_sender_id,
        expected_receiver_id,
        expected_algs,
        &ss_refs,
        &ct_refs,
        &ek_refs,
        &envelope.public_header,
    )?;

    let transcript_digest = transcript_digest_for_suite(expected_suite, &envelope.public_header)?;
    verify_confirmation_mac(
        &keys.confirm_key,
        CONFIRM_ROLE_SENDER,
        &transcript_digest,
        &envelope.sender_confirmation_mac,
    )?;

    let mut tracker = StreamCompletionTracker::new(keys.nonce_prefix);
    let mut plaintext = SecretVec::with_exact_capacity(total_plaintext);
    for chunk in &envelope.chunks {
        let nonce = tracker
            .advance_chunk(chunk.index, chunk.kind)
            .map_err(|_| CustodyEnvelopeError::Integrity)?;
        let aad = encode_chunk_aad(
            &envelope.public_header,
            chunk.index,
            chunk.plaintext_len,
            chunk.kind,
        )?;
        let chunk_plain = aead.open(&keys.cek, &nonce, &aad, &chunk.ciphertext, &chunk.tag)?;
        let actual_len =
            u64::try_from(chunk_plain.len()).map_err(|_| CustodyEnvelopeError::Integrity)?;
        if actual_len != chunk.plaintext_len {
            return Err(CustodyEnvelopeError::Integrity);
        }
        plaintext
            .try_extend_from_slice(chunk_plain.as_slice())
            .map_err(|_| CustodyEnvelopeError::Integrity)?;
    }
    let _chunk_count = tracker
        .finish()
        .map_err(|_| CustodyEnvelopeError::Integrity)?;

    Ok(plaintext)
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(16)]
    #[kani::solver(cadical)]
    fn kani_sender_nonce_sequencer_strictly_monotonic_and_latches() {
        let prefix = EnvelopeNoncePrefix::from_derived_key_schedule(kani::any());
        let mut seq = SenderNonceSequencer::new(prefix);

        let k0 = if kani::any() {
            ChunkKind::Final
        } else {
            ChunkKind::Intermediate
        };
        let k1 = if kani::any() {
            ChunkKind::Final
        } else {
            ChunkKind::Intermediate
        };
        let k2 = if kani::any() {
            ChunkKind::Final
        } else {
            ChunkKind::Intermediate
        };

        let r0 = seq.next_nonce(k0);
        assert!(r0.is_ok());
        assert_eq!(seq.is_closed(), k0 == ChunkKind::Final);
        assert_eq!(seq.issued_count(), 1);

        let r1 = seq.next_nonce(k1);
        if k0 == ChunkKind::Final {
            assert_eq!(r1, Err(CustodyEnvelopeError::Integrity));
            assert!(seq.is_closed());
            assert_eq!(seq.issued_count(), 1);
        } else {
            assert!(r1.is_ok());
            assert_eq!(seq.is_closed(), k1 == ChunkKind::Final);
            assert_eq!(seq.issued_count(), 2);
            if let (Ok((i0, n0)), Ok((i1, n1))) = (r0, r1) {
                assert_eq!(i0, 0);
                assert_eq!(i1, 1);
                assert_ne!(n0, n1);
            }
        }

        let r2 = seq.next_nonce(k2);
        if k0 == ChunkKind::Final || k1 == ChunkKind::Final {
            assert_eq!(r2, Err(CustodyEnvelopeError::Integrity));
            assert!(seq.is_closed());
        } else {
            assert!(r2.is_ok());
            assert_eq!(seq.issued_count(), 3);
            if let (Ok((_, n0)), Ok((_, n1)), Ok((i2, n2))) = (r0, r1, r2) {
                assert_eq!(i2, 2);
                assert_ne!(n0, n2);
                assert_ne!(n1, n2);
            }
        }

        kani::cover!(k0 == ChunkKind::Final && r1.is_err());
        kani::cover!(k0 == ChunkKind::Intermediate && k1 == ChunkKind::Final && r2.is_err());
        kani::cover!(k0 == ChunkKind::Intermediate && k1 == ChunkKind::Intermediate && r2.is_ok());
    }
}

#[cfg(test)]
pub(crate) mod test_adapters {
    use alloc::format;
    use alloc::vec::Vec;

    use munio_crypto::digest::try_sha512_parts;

    use crate::kdf::{hkdf_expand_sha512, hmac_sha512_parts};

    use super::*;

    /// Deterministic pure-Rust test KEM adapter exercising the MNE-01 combiner and envelope
    /// sealing/opening state machine without external cryptographic dependencies.
    pub(crate) struct DeterministicTestKem {
        algorithm: &'static str,
        seed: u8,
        force_zero_ss: bool,
    }

    impl DeterministicTestKem {
        pub(crate) const fn new(algorithm: &'static str, seed: u8) -> Self {
            Self {
                algorithm,
                seed,
                force_zero_ss: false,
            }
        }

        pub(crate) const fn with_zero_shared_secret(algorithm: &'static str, seed: u8) -> Self {
            Self {
                algorithm,
                seed,
                force_zero_ss: true,
            }
        }

        fn expected_pk_len(algorithm: &str) -> usize {
            expected_public_key_len(algorithm).unwrap_or(32)
        }

        fn expected_ct_len(algorithm: &str) -> usize {
            expected_ciphertext_len(algorithm).unwrap_or(48)
        }

        fn derive_pk_bytes(algorithm: &str, sk: &[u8]) -> Result<Vec<u8>, CustodyEnvelopeError> {
            let d = try_sha512_parts(&[b"pk", algorithm.as_bytes(), sk])
                .map_err(|_| CustodyEnvelopeError::Integrity)?;
            let pk_len = Self::expected_pk_len(algorithm);
            let mut pk = vec![0xA5u8; pk_len];
            pk[..32].copy_from_slice(&d.as_bytes()[..32]);
            Ok(pk)
        }

        pub(crate) fn keypair(
            algorithm: &str,
            seed: u8,
        ) -> (RecipientPublicComponent, RecipientSecretComponent) {
            let sk = format!("test-sk-{algorithm}-{seed}").into_bytes();
            let pk = Self::derive_pk_bytes(algorithm, &sk).unwrap_or_default();
            (
                RecipientPublicComponent {
                    algorithm: String::from(algorithm),
                    public_key: pk,
                },
                RecipientSecretComponent {
                    algorithm: String::from(algorithm),
                    secret_key: SecretVec::new(sk),
                },
            )
        }
    }

    impl KemComponent for DeterministicTestKem {
        fn algorithm(&self) -> &'static str {
            self.algorithm
        }

        fn encapsulate(
            &self,
            recipient_public_key: &[u8],
        ) -> Result<KemEncapsulationOutput, CustodyEnvelopeError> {
            let pk_len = Self::expected_pk_len(self.algorithm);
            if recipient_public_key.len() != pk_len {
                return Err(CustodyEnvelopeError::Integrity);
            }
            let ephemeral = [self.seed; 16];
            let ct_len = Self::expected_ct_len(self.algorithm);
            let mut ciphertext = vec![0x5Au8; ct_len];
            ciphertext[..16].copy_from_slice(&ephemeral);
            let pk_bind_len = if ct_len >= 48 { 32 } else { 16 };
            ciphertext[16..16 + pk_bind_len].copy_from_slice(&recipient_public_key[..pk_bind_len]);
            let ss = if self.force_zero_ss {
                vec![0u8; 32]
            } else {
                let d = try_sha512_parts(&[
                    b"ss",
                    self.algorithm.as_bytes(),
                    recipient_public_key,
                    &ephemeral,
                ])
                .map_err(|_| CustodyEnvelopeError::Integrity)?;
                d.as_bytes()[..32].to_vec()
            };
            Ok(KemEncapsulationOutput {
                ciphertext,
                shared_secret: SecretVec::new(ss),
            })
        }

        fn decapsulate(
            &self,
            recipient_secret_key: &[u8],
            ciphertext: &[u8],
        ) -> Result<SecretVec, CustodyEnvelopeError> {
            let ct_len = Self::expected_ct_len(self.algorithm);
            if ciphertext.len() != ct_len {
                return Err(CustodyEnvelopeError::Integrity);
            }
            let expected_pk = Self::derive_pk_bytes(self.algorithm, recipient_secret_key)?;
            let pk_bind_len = if ct_len >= 48 { 32 } else { 16 };
            if !ct_eq_slices(
                &expected_pk[..pk_bind_len],
                &ciphertext[16..16 + pk_bind_len],
            ) {
                return Err(CustodyEnvelopeError::Integrity);
            }
            let d = try_sha512_parts(&[
                b"ss",
                self.algorithm.as_bytes(),
                &expected_pk,
                &ciphertext[..16],
            ])
            .map_err(|_| CustodyEnvelopeError::Integrity)?;
            Ok(SecretVec::new(d.as_bytes()[..32].to_vec()))
        }
    }

    /// Deterministic pure-Rust authenticated stream-cipher test adapter (XOR keystream + HMAC tag)
    /// used purely to test AEAD nonce/AAD/tag/stream invariants without external dependencies.
    pub(crate) struct DeterministicTestAead;

    impl DeterministicTestAead {
        fn derive_stream(
            key: &SecretBytes<32>,
            nonce: &[u8; 12],
            len: usize,
        ) -> Result<SecretVec, CustodyEnvelopeError> {
            let prk = hmac_sha512_parts(b"test-aead-prk", &[key.as_slice(), nonce])
                .map_err(|_| CustodyEnvelopeError::Integrity)?;
            SecretVec::try_from_filled(len, |stream| {
                hkdf_expand_sha512(prk.as_slice(), b"stream", stream)
                    .map_err(|_| CustodyEnvelopeError::Integrity)
            })
        }

        fn compute_tag(
            key: &SecretBytes<32>,
            nonce: &[u8; 12],
            aad: &[u8],
            ciphertext: &[u8],
        ) -> Result<[u8; AEAD_TAG_LEN], CustodyEnvelopeError> {
            let mac = hmac_sha512_parts(key.as_slice(), &[b"tag", nonce, aad, ciphertext])
                .map_err(|_| CustodyEnvelopeError::Integrity)?;
            let mut tag = [0u8; AEAD_TAG_LEN];
            tag.copy_from_slice(&mac.as_slice()[..AEAD_TAG_LEN]);
            Ok(tag)
        }
    }

    impl AeadCipher for DeterministicTestAead {
        fn suite_id(&self) -> &str {
            AEAD_SUITE_AES_256_GCM
        }

        fn seal(
            &self,
            key: &SecretBytes<32>,
            nonce: &[u8; 12],
            aad: &[u8],
            plaintext: &[u8],
        ) -> Result<(Vec<u8>, [u8; AEAD_TAG_LEN]), CustodyEnvelopeError> {
            let stream = Self::derive_stream(key, nonce, plaintext.len())?;
            let ciphertext: Vec<u8> = plaintext
                .iter()
                .zip(stream.as_slice().iter())
                .map(|(&p, &s)| p ^ s)
                .collect();
            let tag = Self::compute_tag(key, nonce, aad, &ciphertext)?;
            Ok((ciphertext, tag))
        }

        fn open(
            &self,
            key: &SecretBytes<32>,
            nonce: &[u8; 12],
            aad: &[u8],
            ciphertext: &[u8],
            tag: &[u8; AEAD_TAG_LEN],
        ) -> Result<SecretVec, CustodyEnvelopeError> {
            let expected_tag = Self::compute_tag(key, nonce, aad, ciphertext)?;
            if !ct_eq_slices(&expected_tag, tag) {
                return Err(CustodyEnvelopeError::Integrity);
            }
            let stream = Self::derive_stream(key, nonce, ciphertext.len())?;
            SecretVec::try_from_filled(ciphertext.len(), |out| {
                for ((dst, &c), &s) in out
                    .iter_mut()
                    .zip(ciphertext.iter())
                    .zip(stream.as_slice().iter())
                {
                    *dst = c ^ s;
                }
                Ok(())
            })
        }
    }

    use alloc::vec;
}

#[cfg(test)]
mod tests {
    use alloc::format;
    use alloc::vec;

    use super::test_adapters::{DeterministicTestAead, DeterministicTestKem};
    use super::*;

    fn suite_setup(
        suite: EnvelopeSuite,
    ) -> (
        Vec<RecipientPublicComponent>,
        Vec<RecipientSecretComponent>,
        Vec<DeterministicTestKem>,
    ) {
        let mut pks = Vec::new();
        let mut sks = Vec::new();
        let mut kems = Vec::new();
        for (idx, &alg) in suite.component_algorithms().iter().enumerate() {
            let seed = u8::try_from(idx + 1).unwrap_or(1);
            let (pk, sk) = DeterministicTestKem::keypair(alg, seed);
            pks.push(pk);
            sks.push(sk);
            kems.push(DeterministicTestKem::new(alg, seed));
        }
        (pks, sks, kems)
    }

    #[test]
    fn sender_nonce_sequencer_monotonic_latches_on_final_and_exhaustion()
    -> Result<(), CustodyEnvelopeError> {
        let prefix = EnvelopeNoncePrefix::from_derived_key_schedule([0x10, 0x20, 0x30, 0x40]);
        let mut seq = SenderNonceSequencer::new(prefix);
        assert!(!seq.is_closed());
        assert_eq!(seq.issued_count(), 0);

        let (i0, n0) = seq.next_nonce(ChunkKind::Intermediate)?;
        let (i1, n1) = seq.next_nonce(ChunkKind::Final)?;
        assert_eq!(i0, 0);
        assert_eq!(i1, 1);
        assert_ne!(n0, n1);
        assert!(seq.is_closed());
        assert_eq!(seq.issued_count(), 2);
        assert_eq!(
            seq.next_nonce(ChunkKind::Intermediate),
            Err(CustodyEnvelopeError::Integrity)
        );
        assert_eq!(
            seq.next_nonce(ChunkKind::Final),
            Err(CustodyEnvelopeError::Integrity)
        );

        // Exhausting MAX_CHUNKS latches closed permanently.
        let mut full = SenderNonceSequencer::new(prefix);
        for expected_idx in 0..MAX_CHUNKS {
            let (idx, _) = full.next_nonce(ChunkKind::Intermediate)?;
            assert_eq!(idx, expected_idx);
        }
        assert!(!full.is_closed());
        assert_eq!(
            full.next_nonce(ChunkKind::Final),
            Err(CustodyEnvelopeError::Integrity)
        );
        assert!(full.is_closed());
        assert_eq!(full.issued_count(), MAX_CHUNKS);
        Ok(())
    }

    #[test]
    fn mne01_combiner_rejects_all_zero_x25519_reordering_and_cnsa2()
    -> Result<(), CustodyEnvelopeError> {
        let ss_ok = [0x11u8; 32];
        let ss_zero = [0u8; 32];
        let ss_short = [0x11u8; 31];
        let ss_long = [0x11u8; 33];
        let ct_x25519 = [0x22u8; X25519_CIPHERTEXT_LEN];
        let ct_mlkem768 = [0x23u8; ML_KEM_768_CIPHERTEXT_LEN];
        let ct_hqc = [0x24u8; 48];
        let ek_x25519 = [0x33u8; X25519_PUBLIC_KEY_LEN];
        let ek_mlkem768 = [0x34u8; ML_KEM_768_ENCAPSULATION_KEY_LEN];
        let ek_hqc = [0x35u8; 48];

        // Valid MNE3 and MNE2 combiner calls succeed and differ across suites/contexts.
        let z_mne3_a = combine_mne01_shared_secret(
            EnvelopeSuite::Mne3X25519MlKem768Hqc3,
            &["x25519", "ml-kem-768", "hqc-3-r20261012"],
            &[&ss_ok, &ss_ok, &ss_ok],
            &[&ct_x25519, &ct_mlkem768, &ct_hqc],
            &[&ek_x25519, &ek_mlkem768, &ek_hqc],
            b"ctx-a",
        )?;
        let z_mne3_b = combine_mne01_shared_secret(
            EnvelopeSuite::Mne3X25519MlKem768Hqc3,
            &["x25519", "ml-kem-768", "hqc-3-r20261012"],
            &[&ss_ok, &ss_ok, &ss_ok],
            &[&ct_x25519, &ct_mlkem768, &ct_hqc],
            &[&ek_x25519, &ek_mlkem768, &ek_hqc],
            b"ctx-b",
        )?;
        assert!(!z_mne3_a.ct_eq(&z_mne3_b));

        // All-zero and wrong-length X25519 and ML-KEM-768 shared secrets are rejected.
        assert_eq!(
            combine_mne01_shared_secret(
                EnvelopeSuite::Mne2X25519MlKem768,
                &["x25519", "ml-kem-768"],
                &[&ss_zero, &ss_ok],
                &[&ct_x25519, &ct_mlkem768],
                &[&ek_x25519, &ek_mlkem768],
                b"ctx",
            )
            .err(),
            Some(CustodyEnvelopeError::Integrity)
        );
        assert_eq!(
            combine_mne01_shared_secret(
                EnvelopeSuite::Mne2X25519MlKem768,
                &["x25519", "ml-kem-768"],
                &[&ss_short, &ss_ok],
                &[&ct_x25519, &ct_mlkem768],
                &[&ek_x25519, &ek_mlkem768],
                b"ctx",
            )
            .err(),
            Some(CustodyEnvelopeError::Integrity)
        );
        for bad_mlkem768_ss in [&ss_short[..], &ss_long[..]] {
            assert_eq!(
                combine_mne01_shared_secret(
                    EnvelopeSuite::Mne2X25519MlKem768,
                    &["x25519", "ml-kem-768"],
                    &[&ss_ok, bad_mlkem768_ss],
                    &[&ct_x25519, &ct_mlkem768],
                    &[&ek_x25519, &ek_mlkem768],
                    b"ctx",
                )
                .err(),
                Some(CustodyEnvelopeError::Integrity)
            );
        }

        // Wrong ciphertext and encapsulation-key lengths for standardized components are rejected.
        let ct_x25519_bad = [0x22u8; X25519_CIPHERTEXT_LEN - 1];
        let ct_mlkem768_bad = [0x23u8; ML_KEM_768_CIPHERTEXT_LEN - 1];
        let ek_x25519_bad = [0x33u8; X25519_PUBLIC_KEY_LEN + 1];
        let ek_mlkem768_bad = [0x34u8; ML_KEM_768_ENCAPSULATION_KEY_LEN - 1];
        assert_eq!(
            combine_mne01_shared_secret(
                EnvelopeSuite::Mne2X25519MlKem768,
                &["x25519", "ml-kem-768"],
                &[&ss_ok, &ss_ok],
                &[&ct_x25519_bad, &ct_mlkem768],
                &[&ek_x25519, &ek_mlkem768],
                b"ctx",
            )
            .err(),
            Some(CustodyEnvelopeError::Integrity)
        );
        assert_eq!(
            combine_mne01_shared_secret(
                EnvelopeSuite::Mne2X25519MlKem768,
                &["x25519", "ml-kem-768"],
                &[&ss_ok, &ss_ok],
                &[&ct_x25519, &ct_mlkem768_bad],
                &[&ek_x25519, &ek_mlkem768],
                b"ctx",
            )
            .err(),
            Some(CustodyEnvelopeError::Integrity)
        );
        assert_eq!(
            combine_mne01_shared_secret(
                EnvelopeSuite::Mne2X25519MlKem768,
                &["x25519", "ml-kem-768"],
                &[&ss_ok, &ss_ok],
                &[&ct_x25519, &ct_mlkem768],
                &[&ek_x25519_bad, &ek_mlkem768],
                b"ctx",
            )
            .err(),
            Some(CustodyEnvelopeError::Integrity)
        );
        assert_eq!(
            combine_mne01_shared_secret(
                EnvelopeSuite::Mne2X25519MlKem768,
                &["x25519", "ml-kem-768"],
                &[&ss_ok, &ss_ok],
                &[&ct_x25519, &ct_mlkem768],
                &[&ek_x25519, &ek_mlkem768_bad],
                b"ctx",
            )
            .err(),
            Some(CustodyEnvelopeError::Integrity)
        );

        // Reordered components, mismatched slice counts, empty inputs, and CNSA2 are rejected.
        assert_eq!(
            combine_mne01_shared_secret(
                EnvelopeSuite::Mne2X25519MlKem768,
                &["ml-kem-768", "x25519"],
                &[&ss_ok, &ss_ok],
                &[&ct_mlkem768, &ct_x25519],
                &[&ek_mlkem768, &ek_x25519],
                b"ctx",
            )
            .err(),
            Some(CustodyEnvelopeError::Integrity)
        );
        assert_eq!(
            combine_mne01_shared_secret(
                EnvelopeSuite::Mne2X25519MlKem768,
                &["x25519", "ml-kem-768"],
                &[&ss_ok],
                &[&ct_x25519, &ct_mlkem768],
                &[&ek_x25519, &ek_mlkem768],
                b"ctx",
            )
            .err(),
            Some(CustodyEnvelopeError::Integrity)
        );
        assert_eq!(
            combine_mne01_shared_secret(
                EnvelopeSuite::Mne2X25519MlKem768,
                &["x25519", "ml-kem-768"],
                &[&ss_ok, &ss_ok],
                &[&[], &ct_mlkem768],
                &[&ek_x25519, &ek_mlkem768],
                b"ctx",
            )
            .err(),
            Some(CustodyEnvelopeError::Integrity)
        );
        assert_eq!(
            combine_mne01_shared_secret(
                EnvelopeSuite::Mne2X25519MlKem768,
                &["x25519", "ml-kem-768"],
                &[&ss_ok, &ss_ok],
                &[&ct_x25519, &ct_mlkem768],
                &[&ek_x25519, &[]],
                b"ctx",
            )
            .err(),
            Some(CustodyEnvelopeError::Integrity)
        );
        assert_eq!(
            combine_mne01_shared_secret(
                EnvelopeSuite::Mne2X25519MlKem768,
                &["x25519", "ml-kem-768"],
                &[&ss_ok, &[]],
                &[&ct_x25519, &ct_mlkem768],
                &[&ek_x25519, &ek_mlkem768],
                b"ctx",
            )
            .err(),
            Some(CustodyEnvelopeError::Integrity)
        );
        assert_eq!(
            combine_mne01_shared_secret(
                EnvelopeSuite::Cnsa2MlKem1024Aes256Gcm,
                &["ml-kem-1024"],
                &[&ss_ok],
                &[&[0x22u8; ML_KEM_1024_CIPHERTEXT_LEN]],
                &[&[0x33u8; ML_KEM_1024_ENCAPSULATION_KEY_LEN]],
                b"ctx",
            )
            .err(),
            Some(CustodyEnvelopeError::Integrity)
        );
        Ok(())
    }

    #[test]
    fn seal_and_open_roundtrip_across_all_three_envelope_suites_and_reject_tampering()
    -> Result<(), CustodyEnvelopeError> {
        let aead = DeterministicTestAead;
        let header = br#"{"v":1,"suite":"test"}"#;
        let payload = b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";

        for suite in EnvelopeSuite::ALL {
            let (pks, sks, kems) = suite_setup(suite);
            let kem_refs: Vec<&dyn KemComponent> =
                kems.iter().map(|k| k as &dyn KemComponent).collect();

            // Multi-chunk roundtrip (chunk_size = 16 -> 4 chunks).
            let env = seal_envelope(
                suite,
                "agent-01",
                "server-01",
                header,
                &pks,
                &kem_refs,
                &aead,
                payload,
                16,
            )?;
            assert_eq!(env.chunks.len(), 4);
            assert_eq!(env.chunks[3].kind, ChunkKind::Final);
            let expected_mac_len = match suite {
                EnvelopeSuite::Cnsa2MlKem1024Aes256Gcm => 48,
                EnvelopeSuite::Mne3X25519MlKem768Hqc3 | EnvelopeSuite::Mne2X25519MlKem768 => 64,
            };
            assert_eq!(env.sender_confirmation_mac.len(), expected_mac_len);

            let digest1 = env.canonical_digest()?;
            let digest2 = env.canonical_digest()?;
            assert_eq!(digest1, digest2);

            let opened = open_envelope(
                &env,
                suite,
                "agent-01",
                "server-01",
                &pks,
                &sks,
                &kem_refs,
                &aead,
            )?;
            assert_eq!(opened.as_slice(), payload);
            assert_eq!(
                format!("{opened:?}"),
                format!("SecretVec([REDACTED; {}])", payload.len())
            );

            // Empty payload roundtrip produces a single Final chunk.
            let empty_env = seal_envelope(
                suite,
                "agent-01",
                "server-01",
                header,
                &pks,
                &kem_refs,
                &aead,
                b"",
                16,
            )?;
            assert_eq!(empty_env.chunks.len(), 1);
            assert_eq!(empty_env.chunks[0].kind, ChunkKind::Final);
            let opened_empty = open_envelope(
                &empty_env,
                suite,
                "agent-01",
                "server-01",
                &pks,
                &sks,
                &kem_refs,
                &aead,
            )?;
            assert!(opened_empty.is_empty());

            // Tampering tests:
            // 1. Truncation (drop final chunk)
            let mut truncated = env.clone();
            truncated.chunks.pop();
            assert_eq!(
                open_envelope(
                    &truncated,
                    suite,
                    "agent-01",
                    "server-01",
                    &pks,
                    &sks,
                    &kem_refs,
                    &aead
                )
                .err(),
                Some(CustodyEnvelopeError::Integrity)
            );
            // 2. Trailing chunk after Final
            let mut trailing = env.clone();
            let mut extra = trailing.chunks[3].clone();
            extra.index = 4;
            trailing.chunks.push(extra);
            assert_eq!(
                open_envelope(
                    &trailing,
                    suite,
                    "agent-01",
                    "server-01",
                    &pks,
                    &sks,
                    &kem_refs,
                    &aead
                )
                .err(),
                Some(CustodyEnvelopeError::Integrity)
            );
            // 3. Reordered chunks
            let mut reordered = env.clone();
            reordered.chunks.swap(0, 1);
            assert_eq!(
                open_envelope(
                    &reordered,
                    suite,
                    "agent-01",
                    "server-01",
                    &pks,
                    &sks,
                    &kem_refs,
                    &aead
                )
                .err(),
                Some(CustodyEnvelopeError::Integrity)
            );
            // 4. Tag bit-flip
            let mut bad_tag = env.clone();
            bad_tag.chunks[1].tag[0] ^= 0x01;
            assert_ne!(bad_tag.canonical_digest()?, digest1);
            assert_eq!(
                open_envelope(
                    &bad_tag,
                    suite,
                    "agent-01",
                    "server-01",
                    &pks,
                    &sks,
                    &kem_refs,
                    &aead
                )
                .err(),
                Some(CustodyEnvelopeError::Integrity)
            );
            // 5. Public header tampering
            let mut bad_header = env.clone();
            bad_header.public_header.push(b' ');
            assert_eq!(
                open_envelope(
                    &bad_header,
                    suite,
                    "agent-01",
                    "server-01",
                    &pks,
                    &sks,
                    &kem_refs,
                    &aead
                )
                .err(),
                Some(CustodyEnvelopeError::Integrity)
            );
            // 6. Confirmation MAC tampering
            let mut bad_mac = env.clone();
            bad_mac.sender_confirmation_mac[0] ^= 0xff;
            assert_eq!(
                open_envelope(
                    &bad_mac,
                    suite,
                    "agent-01",
                    "server-01",
                    &pks,
                    &sks,
                    &kem_refs,
                    &aead
                )
                .err(),
                Some(CustodyEnvelopeError::Integrity)
            );
            // 7. Direction swap / wrong sender or receiver
            assert_eq!(
                open_envelope(
                    &env,
                    suite,
                    "server-01",
                    "agent-01",
                    &pks,
                    &sks,
                    &kem_refs,
                    &aead
                )
                .err(),
                Some(CustodyEnvelopeError::Integrity)
            );
            // 8. Wrong secret key decapsulation failure
            let mut bad_sks = Vec::new();
            for sk in &sks {
                let mut mutated = sk.secret_key.as_slice().to_vec();
                mutated[0] ^= 0x55;
                bad_sks.push(RecipientSecretComponent {
                    algorithm: sk.algorithm.clone(),
                    secret_key: SecretVec::new(mutated),
                });
            }
            assert_eq!(
                open_envelope(
                    &env,
                    suite,
                    "agent-01",
                    "server-01",
                    &pks,
                    &bad_sks,
                    &kem_refs,
                    &aead
                )
                .err(),
                Some(CustodyEnvelopeError::Integrity)
            );
        }

        // Reject all-zero X25519 output from KEM provider during seal_envelope.
        let (pks, _sks, _kems) = suite_setup(EnvelopeSuite::Mne2X25519MlKem768);
        let zero_x = DeterministicTestKem::with_zero_shared_secret("x25519", 1);
        let ok_ml = DeterministicTestKem::new("ml-kem-768", 2);
        let bad_providers: [&dyn KemComponent; 2] = [&zero_x, &ok_ml];
        assert_eq!(
            seal_envelope(
                EnvelopeSuite::Mne2X25519MlKem768,
                "agent-01",
                "server-01",
                header,
                &pks,
                &bad_providers,
                &aead,
                b"secret",
                16,
            ),
            Err(CustodyEnvelopeError::Integrity)
        );

        // Reject invalid chunk_size (0, > MAX_CHUNK_PLAINTEXT_LEN) and > MAX_CHUNKS payloads.
        let (pks_cnsa, _sks_cnsa, kems_cnsa) = suite_setup(EnvelopeSuite::Cnsa2MlKem1024Aes256Gcm);
        let cnsa_refs: Vec<&dyn KemComponent> =
            kems_cnsa.iter().map(|k| k as &dyn KemComponent).collect();
        assert_eq!(
            seal_envelope(
                EnvelopeSuite::Cnsa2MlKem1024Aes256Gcm,
                "a",
                "b",
                header,
                &pks_cnsa,
                &cnsa_refs,
                &aead,
                b"x",
                0,
            ),
            Err(CustodyEnvelopeError::Integrity)
        );
        assert_eq!(
            seal_envelope(
                EnvelopeSuite::Cnsa2MlKem1024Aes256Gcm,
                "a",
                "b",
                header,
                &pks_cnsa,
                &cnsa_refs,
                &aead,
                b"x",
                MAX_CHUNK_PLAINTEXT_LEN + 1,
            ),
            Err(CustodyEnvelopeError::Integrity)
        );
        let too_many_chunks = vec![0x42u8; usize::try_from(MAX_CHUNKS).unwrap_or(1024) + 1];
        assert_eq!(
            seal_envelope(
                EnvelopeSuite::Cnsa2MlKem1024Aes256Gcm,
                "a",
                "b",
                header,
                &pks_cnsa,
                &cnsa_refs,
                &aead,
                &too_many_chunks,
                1,
            ),
            Err(CustodyEnvelopeError::Integrity)
        );

        // Confirmation MAC edge cases, chunk AAD bounds, and error display.
        let confirm = ConfirmationKey::Sha512(SecretBytes::from_array([0x77; 64]));
        assert_eq!(
            compute_confirmation_mac(&confirm, "", b"digest"),
            Err(CustodyEnvelopeError::Integrity)
        );
        assert_eq!(
            compute_confirmation_mac(&confirm, CONFIRM_ROLE_RECEIVER, b""),
            Err(CustodyEnvelopeError::Integrity)
        );
        let mac_s = compute_confirmation_mac(&confirm, CONFIRM_ROLE_SENDER, b"digest")?;
        let mac_r = compute_confirmation_mac(&confirm, CONFIRM_ROLE_RECEIVER, b"digest")?;
        assert_ne!(mac_s, mac_r);
        verify_confirmation_mac(&confirm, CONFIRM_ROLE_RECEIVER, b"digest", &mac_r)?;
        assert_eq!(
            verify_confirmation_mac(&confirm, CONFIRM_ROLE_SENDER, b"digest", &mac_r),
            Err(CustodyEnvelopeError::Integrity)
        );

        assert_eq!(
            encode_chunk_aad(header, MAX_CHUNKS, 0, ChunkKind::Final),
            Err(CustodyEnvelopeError::Integrity)
        );
        assert_eq!(
            encode_chunk_aad(
                header,
                0,
                u64::try_from(MAX_CHUNK_PLAINTEXT_LEN + 1).unwrap_or(u64::MAX),
                ChunkKind::Final
            ),
            Err(CustodyEnvelopeError::Integrity)
        );
        // CNSA-2 key-schedule negative checks (wrong algorithm, FIPS 203 ML-KEM-1024 exact length
        // checks, wrong counts) and `seal_envelope` provider-order / recipient-key length checks.
        let valid_cnsa_ss = [0x11u8; ML_KEM_1024_SHARED_SECRET_LEN];
        let valid_cnsa_ct = [0x22u8; ML_KEM_1024_CIPHERTEXT_LEN];
        let valid_cnsa_ek = [0x33u8; ML_KEM_1024_ENCAPSULATION_KEY_LEN];
        assert!(
            derive_envelope_keys(
                EnvelopeSuite::Cnsa2MlKem1024Aes256Gcm,
                "a",
                "b",
                &["ml-kem-1024"],
                &[&valid_cnsa_ss],
                &[&valid_cnsa_ct],
                &[&valid_cnsa_ek],
                header,
            )
            .is_ok()
        );
        assert_eq!(
            derive_envelope_keys(
                EnvelopeSuite::Cnsa2MlKem1024Aes256Gcm,
                "a",
                "b",
                &["ml-kem-768"],
                &[&valid_cnsa_ss],
                &[&valid_cnsa_ct],
                &[&valid_cnsa_ek],
                header,
            )
            .err(),
            Some(CustodyEnvelopeError::Integrity)
        );
        for bad_ss_len in [
            0usize,
            ML_KEM_1024_SHARED_SECRET_LEN - 1,
            ML_KEM_1024_SHARED_SECRET_LEN + 1,
        ] {
            let bad_ss = vec![0x11u8; bad_ss_len];
            assert_eq!(
                derive_envelope_keys(
                    EnvelopeSuite::Cnsa2MlKem1024Aes256Gcm,
                    "a",
                    "b",
                    &["ml-kem-1024"],
                    &[&bad_ss],
                    &[&valid_cnsa_ct],
                    &[&valid_cnsa_ek],
                    header,
                )
                .err(),
                Some(CustodyEnvelopeError::Integrity)
            );
        }
        for bad_ct_len in [
            0usize,
            ML_KEM_1024_CIPHERTEXT_LEN - 1,
            ML_KEM_1024_CIPHERTEXT_LEN + 1,
        ] {
            let bad_ct = vec![0x22u8; bad_ct_len];
            assert_eq!(
                derive_envelope_keys(
                    EnvelopeSuite::Cnsa2MlKem1024Aes256Gcm,
                    "a",
                    "b",
                    &["ml-kem-1024"],
                    &[&valid_cnsa_ss],
                    &[&bad_ct],
                    &[&valid_cnsa_ek],
                    header,
                )
                .err(),
                Some(CustodyEnvelopeError::Integrity)
            );
        }
        for bad_ek_len in [
            0usize,
            ML_KEM_1024_ENCAPSULATION_KEY_LEN - 1,
            ML_KEM_1024_ENCAPSULATION_KEY_LEN + 1,
        ] {
            let bad_ek = vec![0x33u8; bad_ek_len];
            assert_eq!(
                derive_envelope_keys(
                    EnvelopeSuite::Cnsa2MlKem1024Aes256Gcm,
                    "a",
                    "b",
                    &["ml-kem-1024"],
                    &[&valid_cnsa_ss],
                    &[&valid_cnsa_ct],
                    &[&bad_ek],
                    header,
                )
                .err(),
                Some(CustodyEnvelopeError::Integrity)
            );
        }
        assert_eq!(
            derive_envelope_keys(
                EnvelopeSuite::Cnsa2MlKem1024Aes256Gcm,
                "a",
                "b",
                &["ml-kem-1024"],
                &[&valid_cnsa_ss, &valid_cnsa_ss],
                &[&valid_cnsa_ct],
                &[&valid_cnsa_ek],
                header,
            )
            .err(),
            Some(CustodyEnvelopeError::Integrity)
        );
        for bad_pk_len in [
            0usize,
            ML_KEM_1024_ENCAPSULATION_KEY_LEN - 1,
            ML_KEM_1024_ENCAPSULATION_KEY_LEN + 1,
        ] {
            let bad_pk = vec![RecipientPublicComponent {
                algorithm: String::from("ml-kem-1024"),
                public_key: vec![0xAAu8; bad_pk_len],
            }];
            assert_eq!(
                seal_envelope(
                    EnvelopeSuite::Cnsa2MlKem1024Aes256Gcm,
                    "a",
                    "b",
                    header,
                    &bad_pk,
                    &cnsa_refs,
                    &aead,
                    b"x",
                    16,
                ),
                Err(CustodyEnvelopeError::Integrity)
            );
        }
        let wrong_provider = [DeterministicTestKem::new("ml-kem-768", 1)];
        let wrong_provider_refs: Vec<&dyn KemComponent> = wrong_provider
            .iter()
            .map(|k| k as &dyn KemComponent)
            .collect();
        assert_eq!(
            seal_envelope(
                EnvelopeSuite::Cnsa2MlKem1024Aes256Gcm,
                "a",
                "b",
                header,
                &pks_cnsa,
                &wrong_provider_refs,
                &aead,
                b"x",
                16,
            ),
            Err(CustodyEnvelopeError::Integrity)
        );

        assert_eq!(
            format!("{}", CustodyEnvelopeError::Integrity),
            "custody envelope integrity error"
        );
        let dyn_err: &dyn core::error::Error = &CustodyEnvelopeError::Integrity;
        assert!(dyn_err.source().is_none());
        Ok(())
    }

    struct CountingPermissiveKem {
        alg: &'static str,
        encap_calls: core::sync::atomic::AtomicUsize,
        decap_calls: core::sync::atomic::AtomicUsize,
    }

    impl CountingPermissiveKem {
        const fn new(alg: &'static str) -> Self {
            Self {
                alg,
                encap_calls: core::sync::atomic::AtomicUsize::new(0),
                decap_calls: core::sync::atomic::AtomicUsize::new(0),
            }
        }

        fn encap_calls(&self) -> usize {
            self.encap_calls.load(core::sync::atomic::Ordering::Relaxed)
        }

        fn calls(&self) -> usize {
            self.decap_calls.load(core::sync::atomic::Ordering::Relaxed)
        }
    }

    impl KemComponent for CountingPermissiveKem {
        fn algorithm(&self) -> &'static str {
            self.alg
        }

        fn encapsulate(
            &self,
            _public_key: &[u8],
        ) -> Result<KemEncapsulationOutput, CustodyEnvelopeError> {
            self.encap_calls
                .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            let ct_len = expected_ciphertext_len(self.alg).unwrap_or(32);
            let ss_len = expected_shared_secret_len(self.alg).unwrap_or(32);
            Ok(KemEncapsulationOutput {
                shared_secret: SecretVec::new(vec![0x77; ss_len]),
                ciphertext: vec![0x88; ct_len],
            })
        }

        fn decapsulate(
            &self,
            _secret_key: &[u8],
            _ciphertext: &[u8],
        ) -> Result<SecretVec, CustodyEnvelopeError> {
            self.decap_calls
                .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            let ss_len = expected_shared_secret_len(self.alg).unwrap_or(32);
            Ok(SecretVec::new(vec![0x77; ss_len]))
        }
    }

    #[test]
    fn mne_boundary_guards_canonical_digest_and_fail_fast_open_invariants()
    -> Result<(), CustodyEnvelopeError> {
        let aead = DeterministicTestAead;
        let header = b"boundary-hdr";
        let kems_mne2 = [
            DeterministicTestKem::new("x25519", 1),
            DeterministicTestKem::new("ml-kem-768", 2),
        ];
        let kem_mne2_refs: Vec<&dyn KemComponent> =
            kems_mne2.iter().map(|k| k as &dyn KemComponent).collect();
        let pks_mne2 = vec![
            RecipientPublicComponent {
                algorithm: String::from("x25519"),
                public_key: vec![0x11; 32],
            },
            RecipientPublicComponent {
                algorithm: String::from("ml-kem-768"),
                public_key: vec![0x22; ML_KEM_768_ENCAPSULATION_KEY_LEN],
            },
        ];

        // Canonical digest encodes chunk kind explicitly: Intermediate = 0u8, Final = 1u8.
        let env_multi = seal_envelope(
            EnvelopeSuite::Mne2X25519MlKem768,
            "sender",
            "receiver",
            header,
            &pks_mne2,
            &kem_mne2_refs,
            &aead,
            b"abcdef",
            3,
        )?;
        assert_eq!(env_multi.chunks.len(), 2);
        let mut expected_canonical = Vec::new();
        push_lp(&mut expected_canonical, ENVELOPE_DIGEST_PREFIX)?;
        push_lp(&mut expected_canonical, env_multi.suite.as_str().as_bytes())?;
        push_lp(&mut expected_canonical, env_multi.sender_id.as_bytes())?;
        push_lp(&mut expected_canonical, env_multi.receiver_id.as_bytes())?;
        push_lp(&mut expected_canonical, &env_multi.public_header)?;
        expected_canonical.extend_from_slice(&2u32.to_be_bytes());
        for comp in &env_multi.kem_components {
            push_lp(&mut expected_canonical, comp.algorithm.as_bytes())?;
            push_lp(&mut expected_canonical, &comp.ciphertext)?;
        }
        expected_canonical.extend_from_slice(&2u32.to_be_bytes());
        for (idx, chunk) in env_multi.chunks.iter().enumerate() {
            expected_canonical.extend_from_slice(&chunk.index.to_be_bytes());
            expected_canonical.push(u8::from(idx == 1));
            expected_canonical.extend_from_slice(&chunk.plaintext_len.to_be_bytes());
            push_lp(&mut expected_canonical, &chunk.ciphertext)?;
            expected_canonical.extend_from_slice(&chunk.tag);
        }
        push_lp(&mut expected_canonical, &env_multi.sender_confirmation_mac)?;
        let expected_digest =
            try_sha512(&expected_canonical).map_err(|_| CustodyEnvelopeError::Integrity)?;
        assert_eq!(env_multi.canonical_digest()?, expected_digest);

        // Combiner encapsulation_keys length mismatch rejected independently.
        assert_eq!(
            combine_mne01_shared_secret(
                EnvelopeSuite::Mne2X25519MlKem768,
                &["x25519", "ml-kem-768"],
                &[&[0x11; 32], &[0x22; 32]],
                &[
                    &[0x33; X25519_CIPHERTEXT_LEN],
                    &[0x44; ML_KEM_768_CIPHERTEXT_LEN]
                ],
                &[&[0x55; X25519_PUBLIC_KEY_LEN]],
                header,
            )
            .err(),
            Some(CustodyEnvelopeError::Integrity)
        );

        // CNSA 2.0 derive_envelope_keys rejects wrong ciphertext or encapsulation-key counts independently.
        let cnsa_ss = [0x11u8; ML_KEM_1024_SHARED_SECRET_LEN];
        let cnsa_ct = [0x22u8; ML_KEM_1024_CIPHERTEXT_LEN];
        let cnsa_ek = [0x33u8; ML_KEM_1024_ENCAPSULATION_KEY_LEN];
        assert_eq!(
            derive_envelope_keys(
                EnvelopeSuite::Cnsa2MlKem1024Aes256Gcm,
                "a",
                "b",
                &["ml-kem-1024"],
                &[&cnsa_ss],
                &[&cnsa_ct, &cnsa_ct],
                &[&cnsa_ek],
                header,
            )
            .err(),
            Some(CustodyEnvelopeError::Integrity)
        );
        assert_eq!(
            derive_envelope_keys(
                EnvelopeSuite::Cnsa2MlKem1024Aes256Gcm,
                "a",
                "b",
                &["ml-kem-1024"],
                &[&cnsa_ss],
                &[&cnsa_ct],
                &[&cnsa_ek, &cnsa_ek],
                header,
            )
            .err(),
            Some(CustodyEnvelopeError::Integrity)
        );

        // encode_chunk_aad exact max plaintext length accepted and trailing kind flag byte exact.
        let max_len_u64 =
            u64::try_from(MAX_CHUNK_PLAINTEXT_LEN).map_err(|_| CustodyEnvelopeError::Integrity)?;
        let aad_inter = encode_chunk_aad(header, 0, max_len_u64, ChunkKind::Intermediate)?;
        let aad_final = encode_chunk_aad(header, 0, max_len_u64, ChunkKind::Final)?;
        assert_eq!(aad_inter.last().copied(), Some(0u8));
        assert_eq!(aad_final.last().copied(), Some(1u8));

        // seal_envelope exact MAX_CHUNK_PLAINTEXT_LEN and exact MAX_CHUNKS boundaries.
        let _ok_max_chunk_size = seal_envelope(
            EnvelopeSuite::Mne2X25519MlKem768,
            "sender",
            "receiver",
            header,
            &pks_mne2,
            &kem_mne2_refs,
            &aead,
            b"ok",
            MAX_CHUNK_PLAINTEXT_LEN,
        )?;
        let exact_max_chunks = seal_envelope(
            EnvelopeSuite::Mne2X25519MlKem768,
            "sender",
            "receiver",
            header,
            &pks_mne2,
            &kem_mne2_refs,
            &aead,
            &vec![0x42u8; 1_024],
            1,
        )?;
        assert_eq!(exact_max_chunks.chunks.len(), 1_024);
        for over_chunks in [1_025usize, 1_026usize] {
            assert_eq!(
                seal_envelope(
                    EnvelopeSuite::Mne2X25519MlKem768,
                    "sender",
                    "receiver",
                    header,
                    &pks_mne2,
                    &kem_mne2_refs,
                    &aead,
                    &vec![0x42u8; over_chunks],
                    1,
                ),
                Err(CustodyEnvelopeError::Integrity)
            );
        }

        // open_envelope fails fast before KEM decapsulation on sender/receiver mismatch,
        // empty component inputs, or wrong ML-KEM-1024 key/ciphertext lengths.
        let perm_kem = CountingPermissiveKem::new("ml-kem-1024");
        let perm_refs: [&dyn KemComponent; 1] = [&perm_kem];
        let pk_cnsa = vec![RecipientPublicComponent {
            algorithm: String::from("ml-kem-1024"),
            public_key: vec![0xAA; ML_KEM_1024_ENCAPSULATION_KEY_LEN],
        }];
        let sk_cnsa = vec![RecipientSecretComponent {
            algorithm: String::from("ml-kem-1024"),
            secret_key: SecretVec::new(vec![0xBB; 32]),
        }];
        let sealed_cnsa = seal_envelope(
            EnvelopeSuite::Cnsa2MlKem1024Aes256Gcm,
            "sender-1",
            "receiver-1",
            header,
            &pk_cnsa,
            &perm_refs,
            &aead,
            b"payload",
            16,
        )?;

        assert_eq!(
            open_envelope(
                &sealed_cnsa,
                EnvelopeSuite::Cnsa2MlKem1024Aes256Gcm,
                "wrong-sender",
                "receiver-1",
                &pk_cnsa,
                &sk_cnsa,
                &perm_refs,
                &aead,
            )
            .err(),
            Some(CustodyEnvelopeError::Integrity)
        );
        assert_eq!(perm_kem.calls(), 0);

        assert_eq!(
            open_envelope(
                &sealed_cnsa,
                EnvelopeSuite::Cnsa2MlKem1024Aes256Gcm,
                "sender-1",
                "wrong-receiver",
                &pk_cnsa,
                &sk_cnsa,
                &perm_refs,
                &aead,
            )
            .err(),
            Some(CustodyEnvelopeError::Integrity)
        );
        assert_eq!(perm_kem.calls(), 0);

        let empty_sk = vec![RecipientSecretComponent {
            algorithm: String::from("ml-kem-1024"),
            secret_key: SecretVec::new(Vec::new()),
        }];
        assert_eq!(
            open_envelope(
                &sealed_cnsa,
                EnvelopeSuite::Cnsa2MlKem1024Aes256Gcm,
                "sender-1",
                "receiver-1",
                &pk_cnsa,
                &empty_sk,
                &perm_refs,
                &aead,
            )
            .err(),
            Some(CustodyEnvelopeError::Integrity)
        );
        assert_eq!(perm_kem.calls(), 0);

        let mut empty_ct_env = sealed_cnsa.clone();
        empty_ct_env.kem_components[0].ciphertext.clear();
        assert_eq!(
            open_envelope(
                &empty_ct_env,
                EnvelopeSuite::Cnsa2MlKem1024Aes256Gcm,
                "sender-1",
                "receiver-1",
                &pk_cnsa,
                &sk_cnsa,
                &perm_refs,
                &aead,
            )
            .err(),
            Some(CustodyEnvelopeError::Integrity)
        );
        assert_eq!(perm_kem.calls(), 0);

        for bad_pk_len in [
            ML_KEM_1024_ENCAPSULATION_KEY_LEN - 1,
            ML_KEM_1024_ENCAPSULATION_KEY_LEN + 1,
        ] {
            let bad_pk = vec![RecipientPublicComponent {
                algorithm: String::from("ml-kem-1024"),
                public_key: vec![0xAA; bad_pk_len],
            }];
            assert_eq!(
                open_envelope(
                    &sealed_cnsa,
                    EnvelopeSuite::Cnsa2MlKem1024Aes256Gcm,
                    "sender-1",
                    "receiver-1",
                    &bad_pk,
                    &sk_cnsa,
                    &perm_refs,
                    &aead,
                )
                .err(),
                Some(CustodyEnvelopeError::Integrity)
            );
            assert_eq!(perm_kem.calls(), 0);
        }

        for bad_ct_len in [
            ML_KEM_1024_CIPHERTEXT_LEN - 1,
            ML_KEM_1024_CIPHERTEXT_LEN + 1,
        ] {
            let mut bad_ct_env = sealed_cnsa.clone();
            bad_ct_env.kem_components[0].ciphertext = vec![0x88; bad_ct_len];
            assert_eq!(
                open_envelope(
                    &bad_ct_env,
                    EnvelopeSuite::Cnsa2MlKem1024Aes256Gcm,
                    "sender-1",
                    "receiver-1",
                    &pk_cnsa,
                    &sk_cnsa,
                    &perm_refs,
                    &aead,
                )
                .err(),
                Some(CustodyEnvelopeError::Integrity)
            );
            assert_eq!(perm_kem.calls(), 0);
        }

        // open_envelope pre-validates chunk bounds (empty chunks, > MAX_CHUNKS, oversized
        // declared plaintext_len, ciphertext/plaintext_len mismatch, wrong index/kind) BEFORE
        // invoking any KEM provider.
        let mut empty_chunks_env = sealed_cnsa.clone();
        empty_chunks_env.chunks.clear();
        assert_eq!(
            open_envelope(
                &empty_chunks_env,
                EnvelopeSuite::Cnsa2MlKem1024Aes256Gcm,
                "sender-1",
                "receiver-1",
                &pk_cnsa,
                &sk_cnsa,
                &perm_refs,
                &aead,
            )
            .err(),
            Some(CustodyEnvelopeError::Integrity)
        );
        assert_eq!(perm_kem.calls(), 0);

        let mut too_many_chunks_env = sealed_cnsa.clone();
        let template_chunk = sealed_cnsa.chunks[0].clone();
        too_many_chunks_env.chunks =
            vec![template_chunk; usize::try_from(MAX_CHUNKS).unwrap_or(1_024) + 1];
        assert_eq!(
            open_envelope(
                &too_many_chunks_env,
                EnvelopeSuite::Cnsa2MlKem1024Aes256Gcm,
                "sender-1",
                "receiver-1",
                &pk_cnsa,
                &sk_cnsa,
                &perm_refs,
                &aead,
            )
            .err(),
            Some(CustodyEnvelopeError::Integrity)
        );
        assert_eq!(perm_kem.calls(), 0);

        let mut oversized_chunk_env = sealed_cnsa.clone();
        oversized_chunk_env.chunks[0].plaintext_len =
            u64::try_from(MAX_CHUNK_PLAINTEXT_LEN).unwrap_or(1_048_576) + 1;
        assert_eq!(
            open_envelope(
                &oversized_chunk_env,
                EnvelopeSuite::Cnsa2MlKem1024Aes256Gcm,
                "sender-1",
                "receiver-1",
                &pk_cnsa,
                &sk_cnsa,
                &perm_refs,
                &aead,
            )
            .err(),
            Some(CustodyEnvelopeError::Integrity)
        );
        assert_eq!(perm_kem.calls(), 0);

        let mut mismatched_len_env = sealed_cnsa.clone();
        mismatched_len_env.chunks[0].plaintext_len += 1;
        assert_eq!(
            open_envelope(
                &mismatched_len_env,
                EnvelopeSuite::Cnsa2MlKem1024Aes256Gcm,
                "sender-1",
                "receiver-1",
                &pk_cnsa,
                &sk_cnsa,
                &perm_refs,
                &aead,
            )
            .err(),
            Some(CustodyEnvelopeError::Integrity)
        );
        assert_eq!(perm_kem.calls(), 0);

        let mut bad_kind_env = sealed_cnsa.clone();
        bad_kind_env.chunks[0].kind = ChunkKind::Intermediate;
        assert_eq!(
            open_envelope(
                &bad_kind_env,
                EnvelopeSuite::Cnsa2MlKem1024Aes256Gcm,
                "sender-1",
                "receiver-1",
                &pk_cnsa,
                &sk_cnsa,
                &perm_refs,
                &aead,
            )
            .err(),
            Some(CustodyEnvelopeError::Integrity)
        );
        assert_eq!(perm_kem.calls(), 0);

        // Multi-chunk failure on a later chunk scrubs the fixed-capacity SecretVec cleanly.
        let sealed_two_chunks = seal_envelope(
            EnvelopeSuite::Cnsa2MlKem1024Aes256Gcm,
            "sender-1",
            "receiver-1",
            header,
            &pk_cnsa,
            &perm_refs,
            &aead,
            b"first-chunk-second-chunk",
            12,
        )?;
        assert_eq!(sealed_two_chunks.chunks.len(), 2);
        let mut tampered_second = sealed_two_chunks.clone();
        tampered_second.chunks[1].tag[0] ^= 0xFF;
        assert_eq!(
            open_envelope(
                &tampered_second,
                EnvelopeSuite::Cnsa2MlKem1024Aes256Gcm,
                "sender-1",
                "receiver-1",
                &pk_cnsa,
                &sk_cnsa,
                &perm_refs,
                &aead,
            )
            .err(),
            Some(CustodyEnvelopeError::Integrity)
        );

        Ok(())
    }

    #[test]
    fn exact_lp_chunk_count_chunk_size_and_empty_key_boundaries() -> Result<(), CustodyEnvelopeError>
    {
        // Exact MAX_LP_LEN boundary succeeds while MAX_LP_LEN + 1 fails closed.
        let exact_lp = vec![0u8; MAX_LP_LEN];
        assert_eq!(lp_encoded_len(&exact_lp), Ok(MAX_LP_LEN + 4));
        let mut lp_hasher = Sha512StreamHasher::new();
        assert_eq!(hash_lp(&mut lp_hasher, &exact_lp), Ok(()));
        drop(exact_lp);
        let over_lp = vec![0u8; MAX_LP_LEN + 1];
        assert_eq!(
            lp_encoded_len(&over_lp),
            Err(CustodyEnvelopeError::Integrity)
        );
        assert_eq!(
            hash_lp(&mut lp_hasher, &over_lp),
            Err(CustodyEnvelopeError::Integrity)
        );
        drop(over_lp);

        // Permissive KEM provider that would otherwise accept any public key confirms
        // seal_envelope enforces both empty-key rejection (all suites) and CNSA 2.0 exact key
        // length before invoking the provider.
        let aead = DeterministicTestAead;
        let mne3_accept = [
            CountingPermissiveKem::new("x25519"),
            CountingPermissiveKem::new("ml-kem-768"),
            CountingPermissiveKem::new("hqc-3-r20261012"),
        ];
        let mne3_accept_refs: [&dyn KemComponent; 3] =
            [&mne3_accept[0], &mne3_accept[1], &mne3_accept[2]];
        let mne3_empty_pk = [
            RecipientPublicComponent {
                algorithm: String::from("x25519"),
                public_key: Vec::new(),
            },
            RecipientPublicComponent {
                algorithm: String::from("ml-kem-768"),
                public_key: vec![0x33; ML_KEM_768_ENCAPSULATION_KEY_LEN],
            },
            RecipientPublicComponent {
                algorithm: String::from("hqc-3-r20261012"),
                public_key: vec![0x44; 32],
            },
        ];
        assert_eq!(
            seal_envelope(
                EnvelopeSuite::Mne3X25519MlKem768Hqc3,
                "sender-1",
                "receiver-1",
                b"hdr",
                &mne3_empty_pk,
                &mne3_accept_refs,
                &aead,
                b"ok",
                16,
            ),
            Err(CustodyEnvelopeError::Integrity)
        );
        assert_eq!(mne3_accept[0].encap_calls(), 0);
        assert_eq!(mne3_accept[0].calls(), 0);

        let cnsa_accept = CountingPermissiveKem::new("ml-kem-1024");
        let cnsa_accept_refs: [&dyn KemComponent; 1] = [&cnsa_accept];
        let cnsa_wrong_len_pk = [RecipientPublicComponent {
            algorithm: String::from("ml-kem-1024"),
            public_key: vec![0x55; 32],
        }];
        assert_eq!(
            seal_envelope(
                EnvelopeSuite::Cnsa2MlKem1024Aes256Gcm,
                "sender-1",
                "receiver-1",
                b"hdr",
                &cnsa_wrong_len_pk,
                &cnsa_accept_refs,
                &aead,
                b"ok",
                16,
            ),
            Err(CustodyEnvelopeError::Integrity)
        );
        assert_eq!(cnsa_accept.encap_calls(), 0);
        assert_eq!(cnsa_accept.calls(), 0);

        // Exact MAX_CHUNKS (1,024) round-trip succeeds through seal_envelope and open_envelope.
        let cnsa_pk = [RecipientPublicComponent {
            algorithm: String::from("ml-kem-1024"),
            public_key: vec![0x77; ML_KEM_1024_ENCAPSULATION_KEY_LEN],
        }];
        let cnsa_sk = [RecipientSecretComponent {
            algorithm: String::from("ml-kem-1024"),
            secret_key: SecretVec::new(vec![0x88; 32]),
        }];
        let max_chunks_usize = usize::try_from(MAX_CHUNKS).unwrap_or(1_024);
        let payload_max_chunks = vec![0xABu8; max_chunks_usize];
        let sealed_max_chunks = seal_envelope(
            EnvelopeSuite::Cnsa2MlKem1024Aes256Gcm,
            "sender-1",
            "receiver-1",
            b"hdr-max-chunks",
            &cnsa_pk,
            &cnsa_accept_refs,
            &aead,
            &payload_max_chunks,
            1,
        )?;
        assert_eq!(sealed_max_chunks.chunks.len(), max_chunks_usize);
        let opened_max_chunks = open_envelope(
            &sealed_max_chunks,
            EnvelopeSuite::Cnsa2MlKem1024Aes256Gcm,
            "sender-1",
            "receiver-1",
            &cnsa_pk,
            &cnsa_sk,
            &cnsa_accept_refs,
            &aead,
        )?;
        assert_eq!(opened_max_chunks.as_slice(), payload_max_chunks.as_slice());

        // Exact MAX_CHUNK_PLAINTEXT_LEN (1 MiB) single-chunk round-trip succeeds.
        // Uses a fast repeating-mask test AEAD so 1 MiB does not hit HKDF-Expand's 255*HashLen cap.
        struct FastLargeTestAead;
        impl AeadCipher for FastLargeTestAead {
            fn suite_id(&self) -> &str {
                AEAD_SUITE_AES_256_GCM
            }

            fn seal(
                &self,
                key: &SecretBytes<32>,
                nonce: &[u8; 12],
                aad: &[u8],
                plaintext: &[u8],
            ) -> Result<(Vec<u8>, [u8; AEAD_TAG_LEN]), CustodyEnvelopeError> {
                let mask = key.as_bytes()[0] ^ nonce[0];
                let ciphertext: Vec<u8> = plaintext.iter().map(|&b| b ^ mask).collect();
                let mut tag = [0u8; AEAD_TAG_LEN];
                tag[..12].copy_from_slice(nonce);
                tag[12] = u8::try_from(aad.len() & 0xFF).unwrap_or(0);
                tag[13] = mask;
                Ok((ciphertext, tag))
            }
            fn open(
                &self,
                key: &SecretBytes<32>,
                nonce: &[u8; 12],
                aad: &[u8],
                ciphertext: &[u8],
                tag: &[u8; AEAD_TAG_LEN],
            ) -> Result<SecretVec, CustodyEnvelopeError> {
                let mask = key.as_bytes()[0] ^ nonce[0];
                let mut expected = [0u8; AEAD_TAG_LEN];
                expected[..12].copy_from_slice(nonce);
                expected[12] = u8::try_from(aad.len() & 0xFF).unwrap_or(0);
                expected[13] = mask;
                if !ct_eq_slices(&expected, tag) {
                    return Err(CustodyEnvelopeError::Integrity);
                }
                SecretVec::try_from_filled(ciphertext.len(), |out| {
                    for (dst, &b) in out.iter_mut().zip(ciphertext.iter()) {
                        *dst = b ^ mask;
                    }
                    Ok(())
                })
            }
        }
        let fast_aead = FastLargeTestAead;
        let payload_max_chunk = vec![0xCDu8; MAX_CHUNK_PLAINTEXT_LEN];
        let sealed_max_chunk = seal_envelope(
            EnvelopeSuite::Cnsa2MlKem1024Aes256Gcm,
            "sender-1",
            "receiver-1",
            b"hdr-max-chunk",
            &cnsa_pk,
            &cnsa_accept_refs,
            &fast_aead,
            &payload_max_chunk,
            MAX_CHUNK_PLAINTEXT_LEN,
        )?;
        assert_eq!(sealed_max_chunk.chunks.len(), 1);
        assert_eq!(
            sealed_max_chunk.chunks[0].plaintext_len,
            u64::try_from(MAX_CHUNK_PLAINTEXT_LEN).unwrap_or(1_048_576)
        );
        let opened_max_chunk = open_envelope(
            &sealed_max_chunk,
            EnvelopeSuite::Cnsa2MlKem1024Aes256Gcm,
            "sender-1",
            "receiver-1",
            &cnsa_pk,
            &cnsa_sk,
            &cnsa_accept_refs,
            &fast_aead,
        )?;
        assert_eq!(opened_max_chunk.len(), MAX_CHUNK_PLAINTEXT_LEN);
        assert_eq!(opened_max_chunk.as_slice()[0], 0xCD);
        assert_eq!(
            opened_max_chunk.as_slice()[MAX_CHUNK_PLAINTEXT_LEN - 1],
            0xCD
        );

        Ok(())
    }

    #[test]
    fn key_schedules_match_independent_known_answer_vectors() -> Result<(), CustodyEnvelopeError> {
        fn hex_lower(bytes: &[u8]) -> String {
            const HEX: &[u8; 16] = b"0123456789abcdef";
            let mut out = String::with_capacity(bytes.len() * 2);
            for &b in bytes {
                out.push(HEX[usize::from(b >> 4)] as char);
                out.push(HEX[usize::from(b & 0x0f)] as char);
            }
            out
        }

        let sender = "sender-kat";
        let receiver = "receiver-kat";
        let ctx = b"munio-kat-public-header-v1";

        // 1. MNE-3 three-family combiner + HKDF-SHA-512 key-schedule KAT (standardized lengths).
        let ss1 = [0x11u8; X25519_SHARED_SECRET_LEN];
        let ss2 = [0x22u8; ML_KEM_768_SHARED_SECRET_LEN];
        let ss3 = [0x33u8; 64];
        let ct_x25519 = [0x51u8; X25519_CIPHERTEXT_LEN];
        let ct_mlkem768 = [0x52u8; ML_KEM_768_CIPHERTEXT_LEN];
        let ek_x25519 = [0x61u8; X25519_PUBLIC_KEY_LEN];
        let ek_mlkem768 = [0x62u8; ML_KEM_768_ENCAPSULATION_KEY_LEN];
        let mne3_algs = EnvelopeSuite::Mne3X25519MlKem768Hqc3.component_algorithms();
        let mne3_ss: [&[u8]; 3] = [&ss1, &ss2, &ss3];
        let mne3_ct: [&[u8]; 3] = [&ct_x25519, &ct_mlkem768, b"ct-hqc3"];
        let mne3_ek: [&[u8]; 3] = [&ek_x25519, &ek_mlkem768, b"ek-hqc3"];
        let z_mne3 = combine_mne01_shared_secret(
            EnvelopeSuite::Mne3X25519MlKem768Hqc3,
            mne3_algs,
            &mne3_ss,
            &mne3_ct,
            &mne3_ek,
            ctx,
        )?;
        assert_eq!(
            hex_lower(z_mne3.as_slice()),
            "a3f720ec6e04b5317fa6231ddc6f7ff6015933ed29b4fca7a3e1e0f7a44552d6db0497b3f6476087ffb3a90ffe35d167f3fe84109539b964eb925a42d9c15891"
        );
        let keys_mne3 = derive_envelope_keys(
            EnvelopeSuite::Mne3X25519MlKem768Hqc3,
            sender,
            receiver,
            mne3_algs,
            &mne3_ss,
            &mne3_ct,
            &mne3_ek,
            ctx,
        )?;
        assert_eq!(
            hex_lower(keys_mne3.cek.as_slice()),
            "7149c14ea07e38c0192cc6e3e43db359b003e64684d213f791195eae4f29d08c"
        );
        assert_eq!(hex_lower(&keys_mne3.nonce_prefix.as_bytes()), "8daec31f");
        match &keys_mne3.confirm_key {
            ConfirmationKey::Sha512(ck) => assert_eq!(
                hex_lower(ck.as_slice()),
                "0c009a1b4d2cf9608cfbb2658fc6c138f45f3b83a031463db0e7642596a219326f4c525408789fc014bbfd7ef8cf6fc5381e3ca388395403c72bc6a5382bc407"
            ),
            ConfirmationKey::Sha384(_) => return Err(CustodyEnvelopeError::Integrity),
        }

        // 2. MNE-2 two-family combiner + HKDF-SHA-512 key-schedule KAT (standardized lengths).
        let mne2_algs = EnvelopeSuite::Mne2X25519MlKem768.component_algorithms();
        let mne2_ss: [&[u8]; 2] = [&ss1, &ss2];
        let mne2_ct: [&[u8]; 2] = [&ct_x25519, &ct_mlkem768];
        let mne2_ek: [&[u8]; 2] = [&ek_x25519, &ek_mlkem768];
        let z_mne2 = combine_mne01_shared_secret(
            EnvelopeSuite::Mne2X25519MlKem768,
            mne2_algs,
            &mne2_ss,
            &mne2_ct,
            &mne2_ek,
            ctx,
        )?;
        assert_eq!(
            hex_lower(z_mne2.as_slice()),
            "3cb146d881a365dbdd7ba760d4cf3e376c7498dbac6b7f6eea3c3759acdb20594329a719a0037089c0522b61802016c25684fb016b9b8aec2580985d4eb732d6"
        );
        let keys_mne2 = derive_envelope_keys(
            EnvelopeSuite::Mne2X25519MlKem768,
            sender,
            receiver,
            mne2_algs,
            &mne2_ss,
            &mne2_ct,
            &mne2_ek,
            ctx,
        )?;
        assert_eq!(
            hex_lower(keys_mne2.cek.as_slice()),
            "e29cdaa9260e61c9c192065b26679e158422b6a7fc1b7b0b034140f3c824f44b"
        );
        assert_eq!(hex_lower(&keys_mne2.nonce_prefix.as_bytes()), "bd885682");
        match &keys_mne2.confirm_key {
            ConfirmationKey::Sha512(ck) => assert_eq!(
                hex_lower(ck.as_slice()),
                "30af00c6f4190eec0dcd09318edb9ba3fb68ab9a36199c2df8f6b6a2de77855c077f30af3e17b18826deafc008119b60bca2dc1ae9c90eb1feb38341fca529e0"
            ),
            ConfirmationKey::Sha384(_) => return Err(CustodyEnvelopeError::Integrity),
        }

        // 2b. Independent fixed-vector KAT for streaming EncryptedEnvelope::canonical_digest.
        let kat_env = EncryptedEnvelope {
            suite: EnvelopeSuite::Mne2X25519MlKem768,
            sender_id: String::from("kat-sender"),
            receiver_id: String::from("kat-receiver"),
            public_header: b"kat-header".to_vec(),
            kem_components: vec![
                KemCiphertextComponent {
                    algorithm: String::from("x25519"),
                    ciphertext: vec![0x11; X25519_CIPHERTEXT_LEN],
                },
                KemCiphertextComponent {
                    algorithm: String::from("ml-kem-768"),
                    ciphertext: vec![0x22; ML_KEM_768_CIPHERTEXT_LEN],
                },
            ],
            chunks: vec![
                EncryptedChunk {
                    index: 0,
                    kind: ChunkKind::Intermediate,
                    plaintext_len: 4,
                    ciphertext: b"c000".to_vec(),
                    tag: [0xA0; AEAD_TAG_LEN],
                },
                EncryptedChunk {
                    index: 1,
                    kind: ChunkKind::Final,
                    plaintext_len: 3,
                    ciphertext: b"c11".to_vec(),
                    tag: [0xB1; AEAD_TAG_LEN],
                },
            ],
            sender_confirmation_mac: vec![0xCC; 64],
        };
        assert_eq!(
            hex_lower(kat_env.canonical_digest()?.as_bytes()),
            "191e6b0b0dbda96e75a8183e980784120b6499761e690284b5401af62ec374bf4c0252699e19a83beddfbb0e54a3f51405416053c0df3389eb1d9d06e9f03433"
        );

        // 3. CNSA 2.0 ML-KEM-1024 + HKDF-SHA-384 key-schedule KAT.
        let cnsa_algs = EnvelopeSuite::Cnsa2MlKem1024Aes256Gcm.component_algorithms();
        let cnsa_ss = [0x44u8; ML_KEM_1024_SHARED_SECRET_LEN];
        let cnsa_ct = [0xAAu8; ML_KEM_1024_CIPHERTEXT_LEN];
        let cnsa_ek = [0xBBu8; ML_KEM_1024_ENCAPSULATION_KEY_LEN];
        let keys_cnsa = derive_envelope_keys(
            EnvelopeSuite::Cnsa2MlKem1024Aes256Gcm,
            sender,
            receiver,
            cnsa_algs,
            &[&cnsa_ss],
            &[&cnsa_ct],
            &[&cnsa_ek],
            ctx,
        )?;
        assert_eq!(
            hex_lower(keys_cnsa.cek.as_slice()),
            "f27ba7ed335bed952b9d6bd508a0bae1cdc42f2cf848a5ba5767d9775a1888f0"
        );
        assert_eq!(hex_lower(&keys_cnsa.nonce_prefix.as_bytes()), "2b3ca2a6");
        match &keys_cnsa.confirm_key {
            ConfirmationKey::Sha384(ck) => assert_eq!(
                hex_lower(ck.as_slice()),
                "42f2d02703f4e396c041483370884bf75a96a28cebad1cd5b007845041efeffda7838059b3f20cdbbcc0f2ff2a0f5fdf"
            ),
            ConfirmationKey::Sha512(_) => return Err(CustodyEnvelopeError::Integrity),
        }

        // Mutating either ML-KEM-1024 ciphertext or recipient encapsulation key MUST change all
        // derived CNSA 2.0 envelope keys (explicit transcript/key binding).
        let mut flipped_ct = cnsa_ct;
        flipped_ct[0] ^= 0x01;
        let keys_cnsa_ct_flip = derive_envelope_keys(
            EnvelopeSuite::Cnsa2MlKem1024Aes256Gcm,
            sender,
            receiver,
            cnsa_algs,
            &[&cnsa_ss],
            &[&flipped_ct],
            &[&cnsa_ek],
            ctx,
        )?;
        assert_ne!(keys_cnsa_ct_flip.cek.as_slice(), keys_cnsa.cek.as_slice());
        assert_ne!(
            keys_cnsa_ct_flip.nonce_prefix.as_bytes(),
            keys_cnsa.nonce_prefix.as_bytes()
        );

        let mut flipped_ek = cnsa_ek;
        flipped_ek[0] ^= 0x01;
        let keys_cnsa_ek_flip = derive_envelope_keys(
            EnvelopeSuite::Cnsa2MlKem1024Aes256Gcm,
            sender,
            receiver,
            cnsa_algs,
            &[&cnsa_ss],
            &[&cnsa_ct],
            &[&flipped_ek],
            ctx,
        )?;
        assert_ne!(keys_cnsa_ek_flip.cek.as_slice(), keys_cnsa.cek.as_slice());
        assert_ne!(
            keys_cnsa_ek_flip.nonce_prefix.as_bytes(),
            keys_cnsa.nonce_prefix.as_bytes()
        );

        Ok(())
    }

    #[test]
    fn origin_authentication_requires_cosignature_over_canonical_digest()
    -> Result<(), CustodyEnvelopeError> {
        use munio_crypto::digest::try_sha512_parts;
        use munio_crypto::registry::{
            AssuranceLabel, CryptoProfile, SignatureDomain, SignatureSuite,
        };
        use munio_crypto::roles::SignatureVerifier;
        use munio_crypto::verify::{
            PolicyVerifyError, TrustedComponentKey, VerifyError,
            verify_cosignature_envelope_with_policy,
        };

        use crate::sign::{
            CustodySignError, SignatureSigner, SigningComponentKey, sign_cosignature_envelope,
        };

        struct TestAuthSignerVerifier;
        impl TestAuthSignerVerifier {
            fn pk(alg: &str, sk: &[u8]) -> Vec<u8> {
                try_sha512_parts(&[b"origin-pk", alg.as_bytes(), sk])
                    .map(|d| d.as_bytes()[..32].to_vec())
                    .unwrap_or_default()
            }
            fn sig(alg: &str, pk: &[u8], msg: &[u8], ctx: Option<&[u8]>) -> Vec<u8> {
                let flag = [u8::from(ctx.is_some())];
                try_sha512_parts(&[
                    b"origin-sig",
                    alg.as_bytes(),
                    pk,
                    &flag,
                    ctx.unwrap_or(b""),
                    msg,
                ])
                .map(|d| d.as_bytes().to_vec())
                .unwrap_or_default()
            }
        }
        impl SignatureSigner for TestAuthSignerVerifier {
            fn sign_component(
                &self,
                algorithm: &str,
                secret_key: &[u8],
                message: &[u8],
                context: Option<&[u8]>,
            ) -> Result<Vec<u8>, CustodySignError> {
                let pk = Self::pk(algorithm, secret_key);
                Ok(Self::sig(algorithm, &pk, message, context))
            }
        }
        impl SignatureVerifier for TestAuthSignerVerifier {
            fn verify_component(
                &self,
                algorithm: &str,
                public_key: &[u8],
                message: &[u8],
                context: Option<&[u8]>,
                signature: &[u8],
            ) -> bool {
                Self::sig(algorithm, public_key, message, context) == signature
            }
        }

        let suite = EnvelopeSuite::Mne3X25519MlKem768Hqc3;
        let (k1_pk, k1_sk) = DeterministicTestKem::keypair("x25519", 31);
        let (k2_pk, k2_sk) = DeterministicTestKem::keypair("ml-kem-768", 32);
        let (k3_pk, k3_sk) = DeterministicTestKem::keypair("hqc-3-r20261012", 33);
        let recip_pks = [k1_pk, k2_pk, k3_pk];
        let recip_sks = [k1_sk, k2_sk, k3_sk];
        let p1 = DeterministicTestKem::new("x25519", 41);
        let p2 = DeterministicTestKem::new("ml-kem-768", 42);
        let p3 = DeterministicTestKem::new("hqc-3-r20261012", 43);
        let kems: [&dyn KemComponent; 3] = [&p1, &p2, &p3];
        let aead = DeterministicTestAead;

        // 1. Any holder of the recipient's public encapsulation keys can seal an envelope
        // claiming `sender_id = "alice"` and `open_envelope` succeeds (confidentiality/integrity
        // boundary only; KEM does not authenticate sender origin).
        let forged_env = seal_envelope(
            suite,
            "alice",
            "bob",
            b"hdr-forged",
            &recip_pks,
            &kems,
            &aead,
            b"spoofed-payload",
            16,
        )?;
        let opened_forged = open_envelope(
            &forged_env,
            suite,
            "alice",
            "bob",
            &recip_pks,
            &recip_sks,
            &kems,
            &aead,
        )?;
        assert_eq!(opened_forged.as_slice(), b"spoofed-payload");

        // 2. Authentic sender origin requires signing `EncryptedEnvelope::canonical_digest()` with
        // the sender's trusted co-signature key-set and verifying via policy-bound AND verification.
        let genuine_env = seal_envelope(
            suite,
            "alice",
            "bob",
            b"hdr-genuine",
            &recip_pks,
            &kems,
            &aead,
            b"authentic-payload",
            16,
        )?;
        let genuine_digest = genuine_env.canonical_digest()?;
        let forged_digest = forged_env.canonical_digest()?;
        assert_ne!(genuine_digest, forged_digest);

        let sig_suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let mut alice_sks = Vec::new();
        let mut alice_pks = Vec::new();
        let mut mallory_sks = Vec::new();
        for (i, &alg) in sig_suite.component_algorithms().iter().enumerate() {
            let key_id = alloc::format!("alice-{i}-{alg}");
            let a_sk = alloc::format!("alice-sk-{alg}").into_bytes();
            let a_pk = TestAuthSignerVerifier::pk(alg, &a_sk);
            let m_sk = alloc::format!("mallory-sk-{alg}").into_bytes();
            alice_sks.push(SigningComponentKey {
                algorithm: String::from(alg),
                key_id: key_id.clone(),
                secret_key: SecretVec::new(a_sk),
            });
            alice_pks.push(TrustedComponentKey {
                algorithm: String::from(alg),
                key_id: key_id.clone(),
                public_key: a_pk,
            });
            mallory_sks.push(SigningComponentKey {
                algorithm: String::from(alg),
                key_id,
                secret_key: SecretVec::new(m_sk),
            });
        }

        let sv = TestAuthSignerVerifier;
        let alice_sig = sign_cosignature_envelope(
            SignatureDomain::Delivery,
            sig_suite,
            genuine_digest.as_bytes(),
            &alice_sks,
            &sv,
        )
        .map_err(|_| CustodyEnvelopeError::Integrity)?;
        assert!(
            verify_cosignature_envelope_with_policy(
                &alice_sig,
                CryptoProfile::HybridDefenseInDepth,
                SignatureDomain::Delivery,
                sig_suite,
                0,
                None,
                None,
                None,
                Some(AssuranceLabel::FullDiversity),
                &alice_pks,
                &sv,
            )
            .is_ok()
        );

        // Mallory's signature over the forged envelope digest fails against Alice's trusted keys.
        let mallory_sig = sign_cosignature_envelope(
            SignatureDomain::Delivery,
            sig_suite,
            forged_digest.as_bytes(),
            &mallory_sks,
            &sv,
        )
        .map_err(|_| CustodyEnvelopeError::Integrity)?;
        assert_eq!(
            verify_cosignature_envelope_with_policy(
                &mallory_sig,
                CryptoProfile::HybridDefenseInDepth,
                SignatureDomain::Delivery,
                sig_suite,
                0,
                None,
                None,
                None,
                Some(AssuranceLabel::FullDiversity),
                &alice_pks,
                &sv,
            ),
            Err(PolicyVerifyError::Integrity(VerifyError::Integrity))
        );

        // Replaying Alice's genuine signature alongside the forged envelope fails digest binding.
        assert_ne!(
            alice_sig.canonical_subject.as_slice(),
            forged_digest.as_bytes()
        );
        Ok(())
    }

    #[test]
    fn standardized_kem_ciphertext_and_shared_secret_lengths_enforced_on_seal_and_open()
    -> Result<(), CustodyEnvelopeError> {
        struct OverrideLenKem {
            alg: &'static str,
            ct_len: usize,
            ss_len: usize,
            encap_calls: core::sync::atomic::AtomicUsize,
            decap_calls: core::sync::atomic::AtomicUsize,
        }
        impl OverrideLenKem {
            const fn new(alg: &'static str, ct_len: usize, ss_len: usize) -> Self {
                Self {
                    alg,
                    ct_len,
                    ss_len,
                    encap_calls: core::sync::atomic::AtomicUsize::new(0),
                    decap_calls: core::sync::atomic::AtomicUsize::new(0),
                }
            }
            fn encap_calls(&self) -> usize {
                self.encap_calls.load(core::sync::atomic::Ordering::Relaxed)
            }
            fn decap_calls(&self) -> usize {
                self.decap_calls.load(core::sync::atomic::Ordering::Relaxed)
            }
        }
        impl KemComponent for OverrideLenKem {
            fn algorithm(&self) -> &'static str {
                self.alg
            }
            fn encapsulate(
                &self,
                _recipient_public_key: &[u8],
            ) -> Result<KemEncapsulationOutput, CustodyEnvelopeError> {
                self.encap_calls
                    .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                Ok(KemEncapsulationOutput {
                    ciphertext: vec![0x42; self.ct_len],
                    shared_secret: SecretVec::new(vec![0x24; self.ss_len]),
                })
            }
            fn decapsulate(
                &self,
                _recipient_secret_key: &[u8],
                _ciphertext: &[u8],
            ) -> Result<SecretVec, CustodyEnvelopeError> {
                self.decap_calls
                    .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                Ok(SecretVec::new(vec![0x24; self.ss_len]))
            }
        }

        // Verify public helper table covers all standardized algorithms and returns None for
        // stop-gated / unknown algorithms.
        assert_eq!(
            expected_ciphertext_len("x25519"),
            Some(X25519_CIPHERTEXT_LEN)
        );
        assert_eq!(
            expected_ciphertext_len("ml-kem-768"),
            Some(ML_KEM_768_CIPHERTEXT_LEN)
        );
        assert_eq!(
            expected_ciphertext_len("ml-kem-1024"),
            Some(ML_KEM_1024_CIPHERTEXT_LEN)
        );
        assert_eq!(expected_ciphertext_len("hqc-3-r20261012"), None);
        assert_eq!(
            expected_shared_secret_len("x25519"),
            Some(X25519_SHARED_SECRET_LEN)
        );
        assert_eq!(
            expected_shared_secret_len("ml-kem-768"),
            Some(ML_KEM_768_SHARED_SECRET_LEN)
        );
        assert_eq!(
            expected_shared_secret_len("ml-kem-1024"),
            Some(ML_KEM_1024_SHARED_SECRET_LEN)
        );
        assert_eq!(expected_shared_secret_len("hqc-3-r20261012"), None);

        let aead = DeterministicTestAead;
        let (pks_mne2, sks_mne2, ok_kems_mne2) = suite_setup(EnvelopeSuite::Mne2X25519MlKem768);
        let ok_refs: Vec<&dyn KemComponent> = ok_kems_mne2
            .iter()
            .map(|k| k as &dyn KemComponent)
            .collect();
        let valid_mne2 = seal_envelope(
            EnvelopeSuite::Mne2X25519MlKem768,
            "s",
            "r",
            b"hdr",
            &pks_mne2,
            &ok_refs,
            &aead,
            b"hello",
            16,
        )?;

        // 1. seal_envelope rejects wrong ciphertext or shared-secret lengths from KEM providers
        // immediately before invoking subsequent components.
        let bad_x_ct = OverrideLenKem::new("x25519", X25519_CIPHERTEXT_LEN - 1, 32);
        let ok_ml_counted = OverrideLenKem::new("ml-kem-768", ML_KEM_768_CIPHERTEXT_LEN, 32);
        assert_eq!(
            seal_envelope(
                EnvelopeSuite::Mne2X25519MlKem768,
                "s",
                "r",
                b"hdr",
                &pks_mne2,
                &[&bad_x_ct, &ok_ml_counted],
                &aead,
                b"hello",
                16,
            ),
            Err(CustodyEnvelopeError::Integrity)
        );
        assert_eq!(bad_x_ct.encap_calls(), 1);
        assert_eq!(ok_ml_counted.encap_calls(), 0);

        let bad_ml_ct = OverrideLenKem::new("ml-kem-768", ML_KEM_768_CIPHERTEXT_LEN - 1, 32);
        let empty_ml_ct = OverrideLenKem::new("ml-kem-768", 0, 32);
        let bad_ml_ss = OverrideLenKem::new("ml-kem-768", ML_KEM_768_CIPHERTEXT_LEN, 31);
        for providers in [
            [&ok_kems_mne2[0] as &dyn KemComponent, &bad_ml_ct],
            [&ok_kems_mne2[0] as &dyn KemComponent, &empty_ml_ct],
            [&ok_kems_mne2[0] as &dyn KemComponent, &bad_ml_ss],
        ] {
            assert_eq!(
                seal_envelope(
                    EnvelopeSuite::Mne2X25519MlKem768,
                    "s",
                    "r",
                    b"hdr",
                    &pks_mne2,
                    &providers,
                    &aead,
                    b"hello",
                    16,
                ),
                Err(CustodyEnvelopeError::Integrity)
            );
        }

        // 2. open_envelope rejects wrong X25519 or ML-KEM-768 ciphertext lengths before invoking
        // the affected component's decapsulate, while still executing unaffected sibling
        // components so no per-component oracle leaks.
        for (comp_idx, bad_len) in [
            (0usize, X25519_CIPHERTEXT_LEN - 1),
            (0usize, X25519_CIPHERTEXT_LEN + 1),
            (1usize, ML_KEM_768_CIPHERTEXT_LEN - 1),
            (1usize, ML_KEM_768_CIPHERTEXT_LEN + 1),
        ] {
            let k0 = OverrideLenKem::new("x25519", X25519_CIPHERTEXT_LEN, 32);
            let k1 = OverrideLenKem::new("ml-kem-768", ML_KEM_768_CIPHERTEXT_LEN, 32);
            let refs: [&dyn KemComponent; 2] = [&k0, &k1];
            let mut bad_env = valid_mne2.clone();
            bad_env.kem_components[comp_idx].ciphertext = vec![0x55; bad_len];
            assert_eq!(
                open_envelope(
                    &bad_env,
                    EnvelopeSuite::Mne2X25519MlKem768,
                    "s",
                    "r",
                    &pks_mne2,
                    &sks_mne2,
                    &refs,
                    &aead,
                )
                .err(),
                Some(CustodyEnvelopeError::Integrity)
            );
            if comp_idx == 0 {
                assert_eq!(k0.decap_calls(), 0);
                assert_eq!(k1.decap_calls(), 1);
            } else {
                assert_eq!(k0.decap_calls(), 1);
                assert_eq!(k1.decap_calls(), 0);
            }
        }

        // 3. open_envelope rejects wrong decapsulated shared-secret lengths for ML-KEM-768 and
        // ML-KEM-1024.
        let ok_x = OverrideLenKem::new("x25519", X25519_CIPHERTEXT_LEN, 32);
        let bad_ml768_decap_ss = OverrideLenKem::new("ml-kem-768", ML_KEM_768_CIPHERTEXT_LEN, 33);
        assert_eq!(
            open_envelope(
                &valid_mne2,
                EnvelopeSuite::Mne2X25519MlKem768,
                "s",
                "r",
                &pks_mne2,
                &sks_mne2,
                &[&ok_x, &bad_ml768_decap_ss],
                &aead,
            )
            .err(),
            Some(CustodyEnvelopeError::Integrity)
        );
        assert_eq!(ok_x.decap_calls(), 1);
        assert_eq!(bad_ml768_decap_ss.decap_calls(), 1);

        let (pks_cnsa, sks_cnsa, kems_cnsa) = suite_setup(EnvelopeSuite::Cnsa2MlKem1024Aes256Gcm);
        let cnsa_refs: Vec<&dyn KemComponent> =
            kems_cnsa.iter().map(|k| k as &dyn KemComponent).collect();
        let valid_cnsa = seal_envelope(
            EnvelopeSuite::Cnsa2MlKem1024Aes256Gcm,
            "s",
            "r",
            b"hdr",
            &pks_cnsa,
            &cnsa_refs,
            &aead,
            b"hello",
            16,
        )?;
        let bad_cnsa_ct = OverrideLenKem::new("ml-kem-1024", ML_KEM_1024_CIPHERTEXT_LEN - 1, 32);
        assert_eq!(
            seal_envelope(
                EnvelopeSuite::Cnsa2MlKem1024Aes256Gcm,
                "s",
                "r",
                b"hdr",
                &pks_cnsa,
                &[&bad_cnsa_ct],
                &aead,
                b"hello",
                16,
            ),
            Err(CustodyEnvelopeError::Integrity)
        );
        let bad_cnsa_decap_ss = OverrideLenKem::new("ml-kem-1024", ML_KEM_1024_CIPHERTEXT_LEN, 31);
        assert_eq!(
            open_envelope(
                &valid_cnsa,
                EnvelopeSuite::Cnsa2MlKem1024Aes256Gcm,
                "s",
                "r",
                &pks_cnsa,
                &sks_cnsa,
                &[&bad_cnsa_decap_ss],
                &aead,
            )
            .err(),
            Some(CustodyEnvelopeError::Integrity)
        );
        assert_eq!(bad_cnsa_decap_ss.decap_calls(), 1);

        Ok(())
    }

    #[test]
    fn canonical_envelope_encode_decode_matches_digest_and_rejects_corruption()
    -> Result<(), CustodyEnvelopeError> {
        let aead = DeterministicTestAead;
        for suite in EnvelopeSuite::ALL {
            let (pks, _sks, kems) = suite_setup(suite);
            let kem_refs: Vec<&dyn KemComponent> =
                kems.iter().map(|k| k as &dyn KemComponent).collect();
            let env = seal_envelope(
                suite,
                "sender-canonical",
                "receiver-canonical",
                b"public-hdr-bytes",
                &pks,
                &kem_refs,
                &aead,
                b"multi-chunk canonical serialization payload",
                16,
            )?;
            let encoded = env.encode_canonical_bytes()?;
            let digest_from_stream = env.canonical_digest()?;
            let digest_from_bytes =
                try_sha512(&encoded).map_err(|_| CustodyEnvelopeError::Integrity)?;
            assert_eq!(digest_from_stream, digest_from_bytes);

            let decoded = EncryptedEnvelope::decode_canonical_bytes(&encoded)?;
            assert_eq!(decoded, env);
            assert_eq!(decoded.canonical_digest()?, digest_from_stream);

            // Trailing byte rejected.
            let mut trailing = encoded.clone();
            trailing.push(0x00);
            assert_eq!(
                EncryptedEnvelope::decode_canonical_bytes(&trailing),
                Err(CustodyEnvelopeError::Integrity)
            );
            // Truncated buffer rejected.
            assert_eq!(
                EncryptedEnvelope::decode_canonical_bytes(&encoded[..encoded.len() - 1]),
                Err(CustodyEnvelopeError::Integrity)
            );
        }

        // Corrupted prefix, unknown suite, invalid chunk kind, invalid UTF-8, and over-limit KEM count rejected.
        let (pks, _sks, kems) = suite_setup(EnvelopeSuite::Mne3X25519MlKem768Hqc3);
        let kem_refs: Vec<&dyn KemComponent> =
            kems.iter().map(|k| k as &dyn KemComponent).collect();
        let env = seal_envelope(
            EnvelopeSuite::Mne3X25519MlKem768Hqc3,
            "s",
            "r",
            b"h",
            &pks,
            &kem_refs,
            &aead,
            b"p",
            16,
        )?;
        let mut bad_prefix = env.encode_canonical_bytes()?;
        bad_prefix[5] ^= 0xFF;
        assert_eq!(
            EncryptedEnvelope::decode_canonical_bytes(&bad_prefix),
            Err(CustodyEnvelopeError::Integrity)
        );

        let mut bad_suite = Vec::new();
        push_lp(&mut bad_suite, ENVELOPE_DIGEST_PREFIX)?;
        push_lp(&mut bad_suite, b"unknown-suite")?;
        assert_eq!(
            EncryptedEnvelope::decode_canonical_bytes(&bad_suite),
            Err(CustodyEnvelopeError::Integrity)
        );

        let mut bad_utf8 = Vec::new();
        push_lp(&mut bad_utf8, ENVELOPE_DIGEST_PREFIX)?;
        push_lp(&mut bad_utf8, &[0xFF, 0xFE])?;
        assert_eq!(
            EncryptedEnvelope::decode_canonical_bytes(&bad_utf8),
            Err(CustodyEnvelopeError::Integrity)
        );

        let mut too_many_kems = Vec::new();
        push_lp(&mut too_many_kems, ENVELOPE_DIGEST_PREFIX)?;
        push_lp(
            &mut too_many_kems,
            EnvelopeSuite::Mne3X25519MlKem768Hqc3.as_str().as_bytes(),
        )?;
        push_lp(&mut too_many_kems, b"s")?;
        push_lp(&mut too_many_kems, b"r")?;
        push_lp(&mut too_many_kems, b"h")?;
        too_many_kems.extend_from_slice(&17_u32.to_be_bytes());
        assert_eq!(
            EncryptedEnvelope::decode_canonical_bytes(&too_many_kems),
            Err(CustodyEnvelopeError::Integrity)
        );

        let mut bad_chunk_kind = Vec::new();
        push_lp(&mut bad_chunk_kind, ENVELOPE_DIGEST_PREFIX)?;
        push_lp(
            &mut bad_chunk_kind,
            EnvelopeSuite::Mne3X25519MlKem768Hqc3.as_str().as_bytes(),
        )?;
        push_lp(&mut bad_chunk_kind, b"s")?;
        push_lp(&mut bad_chunk_kind, b"r")?;
        push_lp(&mut bad_chunk_kind, b"h")?;
        bad_chunk_kind.extend_from_slice(&0_u32.to_be_bytes());
        bad_chunk_kind.extend_from_slice(&1_u32.to_be_bytes());
        bad_chunk_kind.extend_from_slice(&0_u64.to_be_bytes());
        bad_chunk_kind.push(2);
        assert_eq!(
            EncryptedEnvelope::decode_canonical_bytes(&bad_chunk_kind),
            Err(CustodyEnvelopeError::Integrity)
        );

        let mut too_many_chunks = Vec::new();
        push_lp(&mut too_many_chunks, ENVELOPE_DIGEST_PREFIX)?;
        push_lp(
            &mut too_many_chunks,
            EnvelopeSuite::Mne3X25519MlKem768Hqc3.as_str().as_bytes(),
        )?;
        push_lp(&mut too_many_chunks, b"s")?;
        push_lp(&mut too_many_chunks, b"r")?;
        push_lp(&mut too_many_chunks, b"h")?;
        too_many_chunks.extend_from_slice(&0_u32.to_be_bytes());
        let over_chunks =
            u32::try_from(MAX_CHUNKS + 1).map_err(|_| CustodyEnvelopeError::Integrity)?;
        too_many_chunks.extend_from_slice(&over_chunks.to_be_bytes());
        assert_eq!(
            EncryptedEnvelope::decode_canonical_bytes(&too_many_chunks),
            Err(CustodyEnvelopeError::Integrity)
        );

        let mut over_lp = Vec::new();
        let over_len =
            u32::try_from(MAX_LP_LEN + 1).map_err(|_| CustodyEnvelopeError::Integrity)?;
        over_lp.extend_from_slice(&over_len.to_be_bytes());
        assert_eq!(
            EncryptedEnvelope::decode_canonical_bytes(&over_lp),
            Err(CustodyEnvelopeError::Integrity)
        );

        // Exact boundary counts (16 KEM components, `MAX_CHUNKS`, `MAX_LP_LEN`) are accepted.
        let mut exact_kems = Vec::new();
        push_lp(&mut exact_kems, ENVELOPE_DIGEST_PREFIX)?;
        push_lp(
            &mut exact_kems,
            EnvelopeSuite::Mne3X25519MlKem768Hqc3.as_str().as_bytes(),
        )?;
        push_lp(&mut exact_kems, b"s")?;
        push_lp(&mut exact_kems, b"r")?;
        push_lp(&mut exact_kems, b"h")?;
        exact_kems.extend_from_slice(&16_u32.to_be_bytes());
        for _ in 0..16usize {
            push_lp(&mut exact_kems, b"alg")?;
            push_lp(&mut exact_kems, b"ct")?;
        }
        exact_kems.extend_from_slice(&1_u32.to_be_bytes());
        exact_kems.extend_from_slice(&0_u64.to_be_bytes());
        exact_kems.push(1);
        exact_kems.extend_from_slice(&2_u64.to_be_bytes());
        push_lp(&mut exact_kems, b"ct")?;
        exact_kems.extend_from_slice(&[0u8; AEAD_TAG_LEN]);
        push_lp(&mut exact_kems, b"mac")?;
        let decoded_exact_kems = EncryptedEnvelope::decode_canonical_bytes(&exact_kems)?;
        assert_eq!(
            decoded_exact_kems.kem_components.len(),
            MAX_ENVELOPE_KEM_COMPONENTS
        );
        // Exact boundary passes both canonical encoding and digest; exceeding the cap fails closed
        // identically across canonical encoding and digest.
        assert_eq!(decoded_exact_kems.encode_canonical_bytes()?, exact_kems);
        let _ = decoded_exact_kems.canonical_digest()?;
        let mut over_kems_env = decoded_exact_kems;
        over_kems_env.kem_components.push(KemCiphertextComponent {
            algorithm: String::from("alg"),
            ciphertext: b"ct".to_vec(),
        });
        assert_eq!(
            over_kems_env.encode_canonical_bytes(),
            Err(CustodyEnvelopeError::Integrity)
        );
        assert_eq!(
            over_kems_env.canonical_digest(),
            Err(CustodyEnvelopeError::Integrity)
        );

        let mut exact_chunks = Vec::new();
        push_lp(&mut exact_chunks, ENVELOPE_DIGEST_PREFIX)?;
        push_lp(
            &mut exact_chunks,
            EnvelopeSuite::Mne3X25519MlKem768Hqc3.as_str().as_bytes(),
        )?;
        push_lp(&mut exact_chunks, b"s")?;
        push_lp(&mut exact_chunks, b"r")?;
        push_lp(&mut exact_chunks, b"h")?;
        exact_chunks.extend_from_slice(&0_u32.to_be_bytes());
        let exact_chunk_count =
            u32::try_from(MAX_CHUNKS).map_err(|_| CustodyEnvelopeError::Integrity)?;
        exact_chunks.extend_from_slice(&exact_chunk_count.to_be_bytes());
        for idx in 0..MAX_CHUNKS {
            exact_chunks.extend_from_slice(&idx.to_be_bytes());
            exact_chunks.push(u8::from(idx + 1 == MAX_CHUNKS));
            exact_chunks.extend_from_slice(&0_u64.to_be_bytes());
            push_lp(&mut exact_chunks, b"")?;
            exact_chunks.extend_from_slice(&[0u8; AEAD_TAG_LEN]);
        }
        push_lp(&mut exact_chunks, b"mac")?;
        let decoded_exact_chunks = EncryptedEnvelope::decode_canonical_bytes(&exact_chunks)?;
        assert_eq!(
            u64::try_from(decoded_exact_chunks.chunks.len())
                .map_err(|_| CustodyEnvelopeError::Integrity)?,
            MAX_CHUNKS
        );
        assert_eq!(decoded_exact_chunks.encode_canonical_bytes()?, exact_chunks);
        let _ = decoded_exact_chunks.canonical_digest()?;
        let mut over_chunks_env = decoded_exact_chunks;
        over_chunks_env.chunks.push(EncryptedChunk {
            index: MAX_CHUNKS,
            kind: ChunkKind::Final,
            plaintext_len: 0,
            ciphertext: Vec::new(),
            tag: [0u8; AEAD_TAG_LEN],
        });
        assert_eq!(
            over_chunks_env.encode_canonical_bytes(),
            Err(CustodyEnvelopeError::Integrity)
        );
        assert_eq!(
            over_chunks_env.canonical_digest(),
            Err(CustodyEnvelopeError::Integrity)
        );

        let mut exact_lp_buf = Vec::with_capacity(4 + MAX_LP_LEN);
        let exact_lp_len =
            u32::try_from(MAX_LP_LEN).map_err(|_| CustodyEnvelopeError::Integrity)?;
        exact_lp_buf.extend_from_slice(&exact_lp_len.to_be_bytes());
        exact_lp_buf.resize(4 + MAX_LP_LEN, 0x5A);
        let mut lp_offset = 0usize;
        let exact_lp_slice = read_lp_slice(&exact_lp_buf, &mut lp_offset)?;
        assert_eq!(exact_lp_slice.len(), MAX_LP_LEN);
        assert_eq!(lp_offset, 4 + MAX_LP_LEN);

        Ok(())
    }

    #[test]
    fn decode_canonical_bytes_rejects_malformed_chunk_structure() -> Result<(), CustodyEnvelopeError>
    {
        let valid_chunk =
            |index: u64, kind: ChunkKind, plaintext_len: u64, ct: &[u8]| EncryptedChunk {
                index,
                kind,
                plaintext_len,
                ciphertext: ct.to_vec(),
                tag: [0x11u8; AEAD_TAG_LEN],
            };
        let make_env = |chunks: Vec<EncryptedChunk>| EncryptedEnvelope {
            suite: EnvelopeSuite::Mne3X25519MlKem768Hqc3,
            sender_id: String::from("sender"),
            receiver_id: String::from("receiver"),
            public_header: b"hdr".to_vec(),
            kem_components: Vec::new(),
            chunks,
            sender_confirmation_mac: b"mac".to_vec(),
        };

        let encode_raw_unchecked =
            |env: &EncryptedEnvelope| -> Result<Vec<u8>, CustodyEnvelopeError> {
                let mut out = Vec::new();
                env.write_canonical_fields_unchecked(&mut out)?;
                Ok(out)
            };

        let over_max_len = u64::try_from(MAX_CHUNK_PLAINTEXT_LEN)
            .map_err(|_| CustodyEnvelopeError::Integrity)?
            + 1;
        let malformed_cases = [
            // 1. Empty chunk vector must be rejected.
            make_env(Vec::new()),
            // 2. Non-sequential chunk index (starts at 1 instead of 0).
            make_env(vec![valid_chunk(1, ChunkKind::Final, 2, b"ab")]),
            // 3. Missing Final marker on last chunk.
            make_env(vec![valid_chunk(0, ChunkKind::Intermediate, 2, b"ab")]),
            // 4. Premature Final marker followed by another chunk.
            make_env(vec![
                valid_chunk(0, ChunkKind::Final, 2, b"ab"),
                valid_chunk(1, ChunkKind::Final, 2, b"cd"),
            ]),
            // 5. Declared plaintext_len mismatch against ciphertext length.
            make_env(vec![valid_chunk(0, ChunkKind::Final, 4, b"ab")]),
            // 6. Declared plaintext_len above MAX_CHUNK_PLAINTEXT_LEN.
            make_env(vec![valid_chunk(0, ChunkKind::Final, over_max_len, b"ab")]),
        ];

        for malformed in &malformed_cases {
            // Canonical encoder, streaming canonical digest, and decoder must all reject
            // malformed chunk structures identically.
            assert_eq!(
                malformed.encode_canonical_bytes(),
                Err(CustodyEnvelopeError::Integrity)
            );
            assert_eq!(
                malformed.canonical_digest(),
                Err(CustodyEnvelopeError::Integrity)
            );
            let raw_wire = encode_raw_unchecked(malformed)?;
            assert_eq!(
                EncryptedEnvelope::decode_canonical_bytes(&raw_wire),
                Err(CustodyEnvelopeError::Integrity)
            );
        }

        // 7. Well-formed multi-chunk envelope decodes cleanly and preserves digest parity.
        let good = make_env(vec![
            valid_chunk(0, ChunkKind::Intermediate, 2, b"ab"),
            valid_chunk(1, ChunkKind::Final, 3, b"cde"),
        ]);
        let good_bytes = good.encode_canonical_bytes()?;
        let decoded = EncryptedEnvelope::decode_canonical_bytes(&good_bytes)?;
        assert_eq!(decoded, good);
        assert_eq!(decoded.canonical_digest()?, good.canonical_digest()?);
        assert_eq!(decoded.validate_chunk_structure()?, 5);
        Ok(())
    }

    #[test]
    fn seal_and_open_reject_mismatched_aead_suite() -> Result<(), CustodyEnvelopeError> {
        struct WrongSuiteAead(&'static str);
        impl AeadCipher for WrongSuiteAead {
            fn suite_id(&self) -> &str {
                self.0
            }

            fn seal(
                &self,
                key: &SecretBytes<32>,
                nonce: &[u8; 12],
                aad: &[u8],
                plaintext: &[u8],
            ) -> Result<(Vec<u8>, [u8; AEAD_TAG_LEN]), CustodyEnvelopeError> {
                DeterministicTestAead.seal(key, nonce, aad, plaintext)
            }

            fn open(
                &self,
                key: &SecretBytes<32>,
                nonce: &[u8; 12],
                aad: &[u8],
                ciphertext: &[u8],
                tag: &[u8; AEAD_TAG_LEN],
            ) -> Result<SecretVec, CustodyEnvelopeError> {
                DeterministicTestAead.open(key, nonce, aad, ciphertext, tag)
            }
        }

        let x25519 = DeterministicTestKem::new("x25519", 1);
        let mlkem768 = DeterministicTestKem::new("ml-kem-768", 2);
        let (x25519_pk, x25519_sk) = DeterministicTestKem::keypair("x25519", 1);
        let (mlkem_pk, mlkem_sk) = DeterministicTestKem::keypair("ml-kem-768", 2);
        let pks = vec![x25519_pk, mlkem_pk];
        let sks = vec![x25519_sk, mlkem_sk];
        let providers: [&dyn KemComponent; 2] = [&x25519, &mlkem768];
        let good_aead = DeterministicTestAead;

        let sealed = seal_envelope(
            EnvelopeSuite::Mne2X25519MlKem768,
            "sender-a",
            "receiver-b",
            b"hdr",
            &pks,
            &providers,
            &good_aead,
            b"secret payload",
            64,
        )?;

        for bad_suite in ["chacha20-poly1305", "", "AES-256-GCM"] {
            let wrong_aead = WrongSuiteAead(bad_suite);
            assert_eq!(
                seal_envelope(
                    EnvelopeSuite::Mne2X25519MlKem768,
                    "sender-a",
                    "receiver-b",
                    b"hdr",
                    &pks,
                    &providers,
                    &wrong_aead,
                    b"secret payload",
                    64,
                ),
                Err(CustodyEnvelopeError::Integrity)
            );
            assert_eq!(
                open_envelope(
                    &sealed,
                    EnvelopeSuite::Mne2X25519MlKem768,
                    "sender-a",
                    "receiver-b",
                    &pks,
                    &sks,
                    &providers,
                    &wrong_aead,
                )
                .err(),
                Some(CustodyEnvelopeError::Integrity)
            );
        }

        let opened = open_envelope(
            &sealed,
            EnvelopeSuite::Mne2X25519MlKem768,
            "sender-a",
            "receiver-b",
            &pks,
            &sks,
            &providers,
            &good_aead,
        )?;
        assert_eq!(opened.as_slice(), b"secret payload");
        Ok(())
    }
}
