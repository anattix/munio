# ADR-0007: MNE-01 Envelope Framing and Authenticated Stream Completion

- **Status:** Ratified
- **Owner:** `lead`
- **Decision ID:** `ADR-0007`

## Decision

`munio-contracts::envelope_frame` is the single production implementation of the MNE-01 envelope
framing primitives shared by all Munio senders and receivers:

1. **Length-Prefixed Field Encoding (`LP`):**
   - Each framed field is encoded as `u32be(len(payload)) || payload` with a hard cap of
     `MAX_LP_LEN = 16_777_216` bytes (16 MiB).
   - Exact decoders (`read_lp_exact`) reject truncated headers, oversized lengths, truncated
     bodies, and any trailing bytes with uniform `EnvelopeFrameError::Integrity`.
2. **Component-Order Validation:**
   - Hybrid KEM component lists (for example `["x25519", "ml-kem-768", "hqc-3"]`) are validated
     for exact non-empty, duplicate-free sequence equality (`check_component_order`).
3. **Injective Direction Labels:**
   - Direction labels are encoded as `sender + "->" + receiver` where both identities are
     non-empty printable ASCII (`0x21..=0x7E`), at most `255` bytes, and contain no `"->"`
     substring, making the separator position unique and unambiguous.
4. **Domain-Separated Chunk Nonces and Authenticated Stream Completion:**
   - A single MNE-01 payload stream admits at most `MAX_CHUNKS = 1_024` sequential chunks indexed
     `0..MAX_CHUNKS`.
   - Callers must derive both the per-envelope AEAD key and the 4-byte `EnvelopeNoncePrefix` from
     a fresh, domain-separated KDF expansion bound to the per-envelope hybrid KEM shared secret
     and transcript hash.
   - Each 12-byte AES-256-GCM nonce is constructed as `prefix || u64be(chunk_index | final_bit)`
     where `final_bit` is `0` for `ChunkKind::Intermediate` and `FINAL_CHUNK_NONCE_BIT = 1 << 63`
     for `ChunkKind::Final`. Because `chunk_index < 1_024`, intermediate and final chunk nonce
     domains are strictly disjoint for every prefix and valid index.
   - Receivers must drive decryption through `StreamCompletionTracker` (or an equivalent strict
     sequential state machine):
     - Chunks must arrive in exact sequential order `0, 1, ...` without gaps, duplicates, or
       reordering.
     - Any AEAD authentication failure immediately aborts and discards the stream.
     - Any chunk arriving after `ChunkKind::Final` is rejected.
     - EOF is refused unless a `ChunkKind::Final` chunk has been authenticated (`finish()` returns
       `Err(EnvelopeFrameError::Integrity)` for empty and truncated streams).
5. **Uniform Error Surface:**
   - `EnvelopeFrameError` is intentionally exhaustive with a single `Integrity` variant so
     decapsulation callers never leak fine-grained framing or component-order oracles.

## Alternatives Considered

- **Separate unauthenticated EOF detection:** Rejected because an adversary dropping trailing
  chunks after any authenticated intermediate chunk could silently truncate a payload.
- **Per-stream expected chunk count in AAD without a final-chunk nonce flag:** Deferred as a
  heavier streaming constraint (requires knowing total chunk count before encrypting chunk 0);
  binding `ChunkKind::Final` directly into bit 63 of the nonce supports single-pass streaming
  encryption while cryptographically preventing truncation and trailing-chunk injection.

## Migration & Rollback

All MNE-01 envelope encoders and decoders must bind `ChunkKind` via `chunk_nonce` and enforce
`StreamCompletionTracker::finish` before releasing plaintext as complete. Any future revision to
nonce layout or chunk bounds requires a new envelope suite identifier.
