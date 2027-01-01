//! Deterministic generative and mutation-fuzz tests for `munio-agent-proto` wire and framing
//! decoders.
//!
//! Uses an internal deterministic `SplitMix64` PRNG (zero external dependencies) to exercise
//! every Proto3 carrier, CAS JSON schema, and gRPC stream frame decoder against arbitrary,
//! structurally synthesized, truncated, bit-flipped, tag-permuted, and profile-mismatched inputs.

use std::collections::BTreeMap;

use munio_agent_proto::cas::{
    CasChunkCarrier, CasChunkEntry, CasChunkMetadata, CasChunkResponseCarrier, CasDigest,
    CasManifest, CasMerkleNode, digest_cas_chunk,
};
use munio_agent_proto::error::ProtoError;
use munio_agent_proto::framing::{
    GRPC_FRAME_HEADER_BYTES, GrpcFrameDecoder, decode_grpc_frame, encode_grpc_frame,
};
use munio_agent_proto::limits::{CAS_CHUNK_BYTES, MAX_FIELD_STRING_BYTES};
use munio_agent_proto::rpc::AgentRpcMethod;
use munio_agent_proto::wire::{
    CanonicalCarrier, DigestAlgorithm, ErrorCarrier, ErrorDetail, GoogleRpcStatus, ProtobufAny,
    ResponseCarrier, RetryClass, decode_varint_u64, encode_varint_u64,
};
use munio_crypto::registry::CryptoProfile;

/// Deterministic 64-bit SplitMix64 PRNG for reproducible generative testing with zero dependencies.
#[derive(Debug, Clone)]
struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_u8(&mut self) -> u8 {
        (self.next_u64() & 0xFF) as u8
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            return 0;
        }
        (self.next_u64() as usize) % bound
    }

    fn gen_bytes(&mut self, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            out.push(self.next_u8());
        }
        out
    }

    fn gen_ascii_ident(&mut self, min_len: usize, max_len: usize) -> String {
        const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789._-";
        let span = max_len.saturating_sub(min_len).saturating_add(1);
        let len = min_len.saturating_add(self.next_usize(span));
        let mut out = String::with_capacity(len);
        for _ in 0..len {
            let idx = self.next_usize(ALPHABET.len());
            out.push(char::from(ALPHABET[idx]));
        }
        out
    }

    /// Synthesize a Proto3-like sequence of tagged wire fields including edge tags, wire types,
    /// overlong varints, and occasional truncations.
    fn gen_structured_proto_bytes(&mut self) -> Vec<u8> {
        let field_count = 1 + self.next_usize(8);
        let mut out = Vec::new();
        for _ in 0..field_count {
            let tag: u64 = match self.next_usize(6) {
                0 => 0,
                1 => 1 + (self.next_u64() % 10),
                2 => 19_000 + (self.next_u64() % 1_000),
                3 => 536_870_911 + (self.next_u64() % 4),
                4 => 1 + (self.next_u64() % 32),
                _ => self.next_u64() & 0xFFFF,
            };
            let wt: u64 = self.next_u64() % 8;
            let key = (tag << 3) | wt;
            if self.next_usize(8) == 0 {
                // Intentionally emit an overlong varint key.
                out.push(((key & 0x7F) as u8) | 0x80);
                out.push(0x00);
            } else {
                encode_varint_u64(key, &mut out);
            }
            match wt {
                0 => encode_varint_u64(self.next_u64(), &mut out),
                1 => out.extend_from_slice(&self.gen_bytes(8)),
                2 => {
                    let payload_len = self.next_usize(36);
                    let declared_len = if self.next_usize(10) == 0 {
                        payload_len.saturating_add(1 + self.next_usize(16))
                    } else {
                        payload_len
                    };
                    encode_varint_u64(declared_len as u64, &mut out);
                    out.extend_from_slice(&self.gen_bytes(payload_len));
                }
                5 => out.extend_from_slice(&self.gen_bytes(4)),
                _ => {
                    let n = self.next_usize(8);
                    out.extend_from_slice(&self.gen_bytes(n));
                }
            }
        }
        out
    }

    /// Synthesize JSON-like UTF-8 strings (valid and malformed) to probe strict MCJ-1 decoders.
    fn gen_structured_json_bytes(&mut self) -> Vec<u8> {
        const KEYS: &[&str] = &[
            "chunks",
            "chunk_size",
            "chunk_index",
            "chunk_length",
            "chunk_digest",
            "manifest_digest",
            "total_bytes",
            "level",
            "children",
            "code",
            "message_key",
            "details",
            "correlation_id",
            "retry_class",
            "retry_after_ms",
            "extra",
        ];
        let mut s = String::from("{");
        let count = self.next_usize(6);
        for i in 0..count {
            if i > 0 {
                s.push(',');
            }
            if self.next_usize(5) == 0 {
                s.push(' ');
            }
            let key = KEYS[self.next_usize(KEYS.len())];
            s.push('"');
            s.push_str(key);
            s.push_str("\":");
            match self.next_usize(6) {
                0 => s.push_str(&(self.next_u64() % 16).to_string()),
                1 => s.push_str("[]"),
                2 => s.push_str("{}"),
                3 => {
                    s.push('"');
                    s.push_str(&self.gen_ascii_ident(0, 16));
                    s.push('"');
                }
                4 => s.push_str("null"),
                _ => s.push_str("true"),
            }
        }
        if self.next_usize(6) != 0 {
            s.push('}');
        }
        s.into_bytes()
    }
}

type RawProtoField = (u32, Vec<u8>);

/// Split a valid Proto3 message into `(tag, raw_field_bytes)` entries preserving exact wire bytes.
fn split_proto_fields(mut input: &[u8]) -> Result<Vec<RawProtoField>, Box<dyn std::error::Error>> {
    let mut fields = Vec::new();
    while !input.is_empty() {
        let start = input;
        let (key, key_len) = decode_varint_u64(input)?;
        let tag = u32::try_from(key >> 3)?;
        let wt = (key & 0x07) as u8;
        let after_key = &input[key_len..];
        let val_len = match wt {
            0 => decode_varint_u64(after_key)?.1,
            1 => 8,
            2 => {
                let (len, len_bytes) = decode_varint_u64(after_key)?;
                len_bytes
                    .checked_add(usize::try_from(len)?)
                    .ok_or("length overflow in test splitter")?
            }
            5 => 4,
            _ => return Err("unsupported wire type in test splitter".into()),
        };
        let total = key_len
            .checked_add(val_len)
            .ok_or("field length overflow in test splitter")?;
        if total > start.len() {
            return Err("truncated field in test splitter".into());
        }
        fields.push((tag, start[..total].to_vec()));
        input = &start[total..];
    }
    Ok(fields)
}

fn encode_unknown_bytes_field(tag: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    encode_varint_u64((u64::from(tag) << 3) | 2, &mut out);
    encode_varint_u64(payload.len() as u64, &mut out);
    out.extend_from_slice(payload);
    out
}

fn flip_one_bit(bytes: &[u8], rng: &mut SplitMix64) -> Vec<u8> {
    let mut mutated = bytes.to_vec();
    if !mutated.is_empty() {
        let byte_idx = rng.next_usize(mutated.len());
        let bit_mask = 1u8 << rng.next_usize(8);
        mutated[byte_idx] ^= bit_mask;
    }
    mutated
}

#[test]
fn generative_arbitrary_and_structured_bytes_never_panic_and_enforce_canonical_roundtrip()
-> Result<(), Box<dyn std::error::Error>> {
    const MAX_BYTES: u32 = 2_048;
    const SUPPORTED_EXTS: &[&str] = &["ext.alpha", "ext.beta"];
    const PROFILES: [CryptoProfile; 2] =
        [CryptoProfile::HybridDefenseInDepth, CryptoProfile::Cnsa2_0];

    let mut rng = SplitMix64::new(0x4D55_4E49_4F5F_5052);

    for case in 0..1_200usize {
        let input = match case % 3 {
            0 => {
                let len = rng.next_usize(192);
                rng.gen_bytes(len)
            }
            1 => rng.gen_structured_proto_bytes(),
            _ => rng.gen_structured_json_bytes(),
        };

        let hello_rpc = AgentRpcMethod::Hello.descriptor();
        for profile in PROFILES {
            if let Ok(carrier) = CanonicalCarrier::decode_and_verify(
                &input,
                MAX_BYTES,
                &hello_rpc,
                "AgentHello",
                SUPPORTED_EXTS,
                profile,
            ) {
                assert_eq!(carrier.encode(), input);
            }

            if let Ok(carrier) = CanonicalCarrier::decode_any_schema_and_verify(
                &input,
                MAX_BYTES,
                &hello_rpc,
                SUPPORTED_EXTS,
                profile,
            ) {
                assert_eq!(carrier.encode(), input);
            }

            if let Ok(resp) = ResponseCarrier::decode_and_verify(
                &input,
                MAX_BYTES,
                &hello_rpc,
                SUPPORTED_EXTS,
                profile,
            ) {
                assert_eq!(resp.encode(), input);
            }

            if let Ok(chunk) =
                CasChunkCarrier::decode_unbound(&input, MAX_BYTES, SUPPORTED_EXTS, profile)
            {
                assert_eq!(chunk.encode(), input);
            }

            if let Ok(chunk_resp) =
                CasChunkResponseCarrier::decode_unbound(&input, MAX_BYTES, SUPPORTED_EXTS, profile)
            {
                assert_eq!(chunk_resp.encode(), input);
            }
        }

        if let Ok((err_carrier, detail)) = ErrorCarrier::decode_and_verify(&input, MAX_BYTES) {
            assert_eq!(err_carrier.encode(), input);
            assert_eq!(
                detail.to_canonical_json_bytes()?,
                err_carrier.error_detail_bytes()
            );
        }

        if let Ok(any) = ProtobufAny::decode(&input, MAX_BYTES) {
            assert!(any.type_url().len() <= MAX_FIELD_STRING_BYTES);
            let reencoded = any.encode(MAX_BYTES)?;
            let redecoded = ProtobufAny::decode(&reencoded, MAX_BYTES)?;
            assert_eq!(redecoded, any);
        }

        if let Ok(status) = GoogleRpcStatus::decode(&input, MAX_BYTES) {
            let reencoded = status.encode(MAX_BYTES)?;
            let redecoded = GoogleRpcStatus::decode(&reencoded, MAX_BYTES)?;
            assert_eq!(redecoded, status);
        }

        if let Ok(manifest) = CasManifest::from_canonical_json_bytes(&input) {
            assert_eq!(manifest.to_canonical_json_bytes()?, input);
        }

        if let Ok(node) = CasMerkleNode::from_canonical_json_bytes(&input) {
            assert_eq!(node.to_canonical_json_bytes()?, input);
        }

        if let Ok(meta) = CasChunkMetadata::from_canonical_json_bytes(&input) {
            assert_eq!(meta.to_canonical_json_bytes()?, input);
        }

        if let Ok(payload) = decode_grpc_frame(&input, MAX_BYTES) {
            let reencoded = encode_grpc_frame(payload, MAX_BYTES)?;
            assert_eq!(reencoded, input);
        }

        let mut stream = GrpcFrameDecoder::new(MAX_BYTES)?;
        let _ = stream.push_and_drain_bounded(&input, 16);
        assert!(stream.buffered_len() <= (MAX_BYTES as usize) + GRPC_FRAME_HEADER_BYTES);
        let _ = stream.finish();
    }

    Ok(())
}

#[test]
fn generative_valid_carriers_reject_mutations_permutations_and_profile_downgrades()
-> Result<(), Box<dyn std::error::Error>> {
    const MAX_BYTES: u32 = 65_536;
    const SUPPORTED_EXTS: &[&str] = &["ext.alpha", "ext.beta", "ext.gamma"];

    let mut rng = SplitMix64::new(0xC0DE_CAFE_1234_5678);

    for iter in 0..96usize {
        let alg = if iter.is_multiple_of(2) {
            DigestAlgorithm::Sha256
        } else {
            DigestAlgorithm::Sha512
        };
        let req_id = format!("req-{iter}-{}", rng.gen_ascii_ident(4, 12));
        let exts: &[&str] = match iter % 4 {
            0 => &[],
            1 => &["ext.alpha"],
            2 => &["ext.alpha", "ext.beta"],
            _ => &["ext.alpha", "ext.beta", "ext.gamma"],
        };
        let raw_json = format!(
            r#"{{"z":{},"a":"{}","nested":{{"k":{}}}}}"#,
            rng.next_u64() % 100_000,
            rng.gen_ascii_ident(1, 20),
            rng.next_u64() % 1_000,
        );

        let hello_rpc = AgentRpcMethod::Hello.descriptor();
        let watch_work_rpc = AgentRpcMethod::WatchWork.descriptor();
        let carrier = CanonicalCarrier::build_verified(
            &hello_rpc,
            "AgentHello",
            &raw_json,
            alg,
            &req_id,
            exts,
        )?;
        let wire = carrier.encode();

        // Admitted profile decodes byte-exact.
        let decoded_hybrid = CanonicalCarrier::decode_and_verify(
            &wire,
            MAX_BYTES,
            &hello_rpc,
            "AgentHello",
            SUPPORTED_EXTS,
            CryptoProfile::HybridDefenseInDepth,
        )?;
        assert_eq!(decoded_hybrid, carrier);
        assert_eq!(decoded_hybrid.encode(), wire);

        // Cross-method replay across RPCs sharing `AgentHello` always fails closed.
        assert_eq!(
            CanonicalCarrier::decode_and_verify(
                &wire,
                MAX_BYTES,
                &watch_work_rpc,
                "AgentHello",
                SUPPORTED_EXTS,
                CryptoProfile::HybridDefenseInDepth,
            ),
            Err(ProtoError::DigestMismatch)
        );

        // CNSA 2.0 admits SHA-512 and rejects SHA-256 fail-closed.
        let cnsa_res = CanonicalCarrier::decode_and_verify(
            &wire,
            MAX_BYTES,
            &hello_rpc,
            "AgentHello",
            SUPPORTED_EXTS,
            CryptoProfile::Cnsa2_0,
        );
        match alg {
            DigestAlgorithm::Sha256 => {
                assert_eq!(
                    cnsa_res,
                    Err(ProtoError::CryptoPolicyViolation {
                        reason: "digest_algorithm_not_admitted_for_profile",
                    })
                );
            }
            DigestAlgorithm::Sha512 => {
                assert_eq!(cnsa_res?, carrier);
            }
        }

        // Random single-bit flips on a digest-protected CanonicalCarrier always fail closed.
        for _ in 0..8 {
            let flipped = flip_one_bit(&wire, &mut rng);
            assert!(
                CanonicalCarrier::decode_and_verify(
                    &flipped,
                    MAX_BYTES,
                    &hello_rpc,
                    "AgentHello",
                    SUPPORTED_EXTS,
                    CryptoProfile::HybridDefenseInDepth,
                )
                .is_err()
            );
        }

        // Random truncation always fails closed.
        if wire.len() > 1 {
            let cut = 1 + rng.next_usize(wire.len() - 1);
            assert!(
                CanonicalCarrier::decode_and_verify(
                    &wire[..cut],
                    MAX_BYTES,
                    &hello_rpc,
                    "AgentHello",
                    SUPPORTED_EXTS,
                    CryptoProfile::HybridDefenseInDepth,
                )
                .is_err()
            );
        }

        // Non-ascending tag permutations of valid scalar wire fields (tags 1..=5) always fail
        // with `non_canonical_field_order`, and swapping repeated `critical_extensions` (tag 6)
        // always fails with `unsorted_critical_extensions`.
        let fields = split_proto_fields(&wire)?;
        assert!(fields.len() >= 5);
        for _ in 0..4 {
            let mut permuted = fields.clone();
            let i = rng.next_usize(5);
            let mut j = rng.next_usize(5);
            while permuted[i].0 == permuted[j].0 {
                j = (j + 1) % 5;
            }
            permuted.swap(i, j);
            let mut perm_wire = Vec::with_capacity(wire.len());
            for (_, raw) in &permuted {
                perm_wire.extend_from_slice(raw);
            }
            assert_eq!(
                CanonicalCarrier::decode_and_verify(
                    &perm_wire,
                    MAX_BYTES,
                    &hello_rpc,
                    "AgentHello",
                    SUPPORTED_EXTS,
                    CryptoProfile::HybridDefenseInDepth,
                ),
                Err(ProtoError::MalformedProtobuf {
                    reason: "non_canonical_field_order",
                })
            );
        }
        if fields.len() >= 7 {
            let mut swapped_exts = fields.clone();
            swapped_exts.swap(5, 6);
            let mut ext_wire = Vec::with_capacity(wire.len());
            for (_, raw) in &swapped_exts {
                ext_wire.extend_from_slice(raw);
            }
            assert_eq!(
                CanonicalCarrier::decode_and_verify(
                    &ext_wire,
                    MAX_BYTES,
                    &hello_rpc,
                    "AgentHello",
                    SUPPORTED_EXTS,
                    CryptoProfile::HybridDefenseInDepth,
                ),
                Err(ProtoError::MalformedProtobuf {
                    reason: "unsorted_critical_extensions",
                })
            );
        }

        // Appended unknown Proto3 tag fails closed with `UnknownCarrierField`.
        let mut with_unknown = wire.clone();
        with_unknown.extend_from_slice(&encode_unknown_bytes_field(99, b"smuggled"));
        assert_eq!(
            CanonicalCarrier::decode_and_verify(
                &with_unknown,
                MAX_BYTES,
                &hello_rpc,
                "AgentHello",
                SUPPORTED_EXTS,
                CryptoProfile::HybridDefenseInDepth,
            ),
            Err(ProtoError::UnknownCarrierField { tag: 99 })
        );

        // ResponseCarrier::Success roundtrip, bit-flip, profile, and unknown-tag checks.
        let resp_carrier = CanonicalCarrier::build_verified(
            &hello_rpc,
            "AgentNegotiation",
            &raw_json,
            alg,
            &req_id,
            exts,
        )?;
        let resp = ResponseCarrier::success(resp_carrier);
        let resp_wire = resp.encode();
        assert_eq!(
            ResponseCarrier::decode_and_verify(
                &resp_wire,
                MAX_BYTES,
                &hello_rpc,
                SUPPORTED_EXTS,
                CryptoProfile::HybridDefenseInDepth,
            )?,
            resp
        );
        if alg == DigestAlgorithm::Sha256 {
            assert_eq!(
                ResponseCarrier::decode_and_verify(
                    &resp_wire,
                    MAX_BYTES,
                    &hello_rpc,
                    SUPPORTED_EXTS,
                    CryptoProfile::Cnsa2_0,
                ),
                Err(ProtoError::CryptoPolicyViolation {
                    reason: "digest_algorithm_not_admitted_for_profile",
                })
            );
        } else {
            assert_eq!(
                ResponseCarrier::decode_and_verify(
                    &resp_wire,
                    MAX_BYTES,
                    &hello_rpc,
                    SUPPORTED_EXTS,
                    CryptoProfile::Cnsa2_0,
                )?,
                resp
            );
        }
        let resp_flipped = flip_one_bit(&resp_wire, &mut rng);
        assert!(
            ResponseCarrier::decode_and_verify(
                &resp_flipped,
                MAX_BYTES,
                &hello_rpc,
                SUPPORTED_EXTS,
                CryptoProfile::HybridDefenseInDepth,
            )
            .is_err()
        );

        // CAS Manifest, Merkle Node, and CasChunkCarrier generative checks.
        let chunk_len = 1 + rng.next_usize(1_024);
        let chunk_data = rng.gen_bytes(chunk_len);
        let chunk_digest = digest_cas_chunk(&chunk_data, alg)?;
        let manifest = CasManifest {
            total_bytes: chunk_len as u64,
            chunk_size: CAS_CHUNK_BYTES,
            chunks: vec![CasChunkEntry {
                index: 0,
                digest: chunk_digest,
                length: u32::try_from(chunk_len)?,
            }],
        };
        let manifest_json = manifest.to_canonical_json_bytes()?;
        assert_eq!(
            CasManifest::from_canonical_json_bytes(&manifest_json)?,
            manifest
        );
        let manifest_digest = manifest.file_digest(alg)?;
        let verified_manifest = manifest
            .clone()
            .verify_into(&manifest_digest, CryptoProfile::HybridDefenseInDepth)?;
        if alg == DigestAlgorithm::Sha256 {
            assert_eq!(
                manifest
                    .clone()
                    .verify_into(&manifest_digest, CryptoProfile::Cnsa2_0),
                Err(ProtoError::CryptoPolicyViolation {
                    reason: "digest_algorithm_not_admitted_for_profile",
                })
            );
        } else {
            assert_eq!(
                manifest
                    .clone()
                    .verify_into(&manifest_digest, CryptoProfile::Cnsa2_0)?
                    .file_digest(),
                &manifest_digest
            );
        }

        let merkle = CasMerkleNode {
            level: 1,
            children: vec![manifest_digest],
        };
        let merkle_json = merkle.to_canonical_json_bytes()?;
        assert_eq!(
            CasMerkleNode::from_canonical_json_bytes(&merkle_json)?,
            merkle
        );
        let merkle_digest = merkle.node_digest()?;
        if alg == DigestAlgorithm::Sha256 {
            assert_eq!(
                merkle
                    .clone()
                    .verify_into(&merkle_digest, CryptoProfile::Cnsa2_0),
                Err(ProtoError::CryptoPolicyViolation {
                    reason: "digest_algorithm_not_admitted_for_profile",
                })
            );
        } else {
            assert_eq!(
                merkle
                    .clone()
                    .verify_into(&merkle_digest, CryptoProfile::Cnsa2_0)?
                    .node_digest(),
                &merkle_digest
            );
        }

        let chunk_carrier = CasChunkCarrier::build_verified(
            manifest_digest,
            0,
            chunk_data.clone(),
            alg,
            &req_id,
            exts,
        )?;
        let chunk_wire = chunk_carrier.encode();
        let unbound = CasChunkCarrier::decode_unbound(
            &chunk_wire,
            MAX_BYTES,
            SUPPORTED_EXTS,
            CryptoProfile::HybridDefenseInDepth,
        )?;
        assert_eq!(unbound.encode(), chunk_wire);
        let bound = unbound.bind_to_manifest(&verified_manifest)?;
        assert_eq!(bound.data(), chunk_data.as_slice());

        if alg == DigestAlgorithm::Sha256 {
            assert_eq!(
                CasChunkCarrier::decode_unbound(
                    &chunk_wire,
                    MAX_BYTES,
                    SUPPORTED_EXTS,
                    CryptoProfile::Cnsa2_0,
                ),
                Err(ProtoError::CryptoPolicyViolation {
                    reason: "digest_algorithm_not_admitted_for_profile",
                })
            );
        } else {
            let unbound_cnsa = CasChunkCarrier::decode_unbound(
                &chunk_wire,
                MAX_BYTES,
                SUPPORTED_EXTS,
                CryptoProfile::Cnsa2_0,
            )?;
            assert_eq!(unbound_cnsa.encode(), chunk_wire);
        }

        // Swapping tag 1 and tag 2 on CasChunkCarrier fails with `non_canonical_field_order`.
        let chunk_fields = split_proto_fields(&chunk_wire)?;
        assert_eq!(chunk_fields.len(), 2);
        let mut swapped_chunk_wire = Vec::with_capacity(chunk_wire.len());
        swapped_chunk_wire.extend_from_slice(&chunk_fields[1].1);
        swapped_chunk_wire.extend_from_slice(&chunk_fields[0].1);
        assert_eq!(
            CasChunkCarrier::decode_unbound(
                &swapped_chunk_wire,
                MAX_BYTES,
                SUPPORTED_EXTS,
                CryptoProfile::HybridDefenseInDepth,
            ),
            Err(ProtoError::MalformedProtobuf {
                reason: "non_canonical_field_order",
            })
        );

        // Single-bit flip on digest-protected CasChunkCarrier always fails closed.
        for _ in 0..4 {
            let flipped = flip_one_bit(&chunk_wire, &mut rng);
            assert!(
                CasChunkCarrier::decode_unbound(
                    &flipped,
                    MAX_BYTES,
                    SUPPORTED_EXTS,
                    CryptoProfile::HybridDefenseInDepth,
                )
                .is_err()
            );
        }

        // CasChunkResponseCarrier::Success roundtrip, bit-flip, and unknown-tag checks.
        let chunk_resp = CasChunkResponseCarrier::success(chunk_carrier);
        let chunk_resp_wire = chunk_resp.encode();
        let decoded_chunk_resp = CasChunkResponseCarrier::decode_unbound(
            &chunk_resp_wire,
            MAX_BYTES,
            SUPPORTED_EXTS,
            CryptoProfile::HybridDefenseInDepth,
        )?;
        assert_eq!(decoded_chunk_resp.encode(), chunk_resp_wire);
        let mut chunk_resp_unknown = chunk_resp_wire.clone();
        chunk_resp_unknown.extend_from_slice(&encode_unknown_bytes_field(99, b"extra"));
        assert_eq!(
            CasChunkResponseCarrier::decode_unbound(
                &chunk_resp_unknown,
                MAX_BYTES,
                SUPPORTED_EXTS,
                CryptoProfile::HybridDefenseInDepth,
            ),
            Err(ProtoError::UnknownCarrierField { tag: 99 })
        );

        // ErrorCarrier canonical roundtrip & unknown-tag rejection.
        let detail = ErrorDetail {
            code: format!("ERR_{iter}"),
            message_key: format!("msg.key.{iter}"),
            details: BTreeMap::new(),
            correlation_id: req_id,
            retry_class: RetryClass::Backoff,
            retry_after_ms: Some(100 + (rng.next_u64() % 5_000)),
        };
        let err_carrier = ErrorCarrier::from_detail(&detail)?;
        let err_wire = err_carrier.encode();
        let (decoded_err, decoded_detail) = ErrorCarrier::decode_and_verify(&err_wire, MAX_BYTES)?;
        assert_eq!(decoded_err, err_carrier);
        assert_eq!(decoded_detail, detail);
        let mut err_unknown = err_wire.clone();
        err_unknown.extend_from_slice(&encode_unknown_bytes_field(99, b"x"));
        assert_eq!(
            ErrorCarrier::decode_and_verify(&err_unknown, MAX_BYTES),
            Err(ProtoError::UnknownCarrierField { tag: 99 })
        );
        // If a bit-flip on unkeyed ErrorCarrier produces a syntactically valid ErrorDetail,
        // it must still satisfy exact canonical roundtrip and differ from the original.
        let err_flipped = flip_one_bit(&err_wire, &mut rng);
        if let Ok((flipped_ec, _)) = ErrorCarrier::decode_and_verify(&err_flipped, MAX_BYTES) {
            assert_eq!(flipped_ec.encode(), err_flipped);
            assert_ne!(flipped_ec, err_carrier);
        }

        // CasDigest string parsing rejects invalid lengths and uppercase hex consistently.
        let hex = manifest_digest.to_hex();
        assert_eq!(CasDigest::from_hex(&hex)?, manifest_digest);
        let upper = hex.to_ascii_uppercase();
        if upper != hex {
            assert!(CasDigest::from_hex(&upper).is_err());
        }
    }

    Ok(())
}

#[test]
fn generative_grpc_frame_decoder_split_and_poison_invariance()
-> Result<(), Box<dyn std::error::Error>> {
    const MAX_FRAME_BYTES: u32 = 512;
    let mut rng = SplitMix64::new(0xF00D_FACE_9876_5432);

    for _ in 0..80 {
        let frame_count = 1 + rng.next_usize(6);
        let mut expected_frames: Vec<Vec<u8>> = Vec::with_capacity(frame_count);
        let mut stream_bytes = Vec::new();
        for _ in 0..frame_count {
            let len = rng.next_usize((MAX_FRAME_BYTES as usize) + 1);
            let payload = rng.gen_bytes(len);
            let encoded = encode_grpc_frame(&payload, MAX_FRAME_BYTES)?;
            assert_eq!(
                decode_grpc_frame(&encoded, MAX_FRAME_BYTES)?,
                payload.as_slice()
            );
            stream_bytes.extend_from_slice(&encoded);
            expected_frames.push(payload);
        }

        // 1. Single-shot feed via decode_each.
        let mut single = GrpcFrameDecoder::new(MAX_FRAME_BYTES)?;
        let mut single_out = Vec::new();
        single.decode_each(&stream_bytes, |frame| {
            single_out.push(frame.to_vec());
            Ok(())
        })?;
        single.finish()?;
        assert_eq!(single_out, expected_frames);

        // 2. Randomized chunk partitionings (including zero-length chunks).
        for _ in 0..6 {
            let mut dec = GrpcFrameDecoder::new(MAX_FRAME_BYTES)?;
            let mut got = Vec::new();
            let mut offset = 0usize;
            while offset < stream_bytes.len() {
                let remaining = stream_bytes.len() - offset;
                let step = rng.next_usize(remaining.min(32) + 1);
                let chunk = &stream_bytes[offset..offset + step];
                dec.decode_each(chunk, |frame| {
                    got.push(frame.to_vec());
                    Ok(())
                })?;
                assert!(dec.buffered_len() <= (MAX_FRAME_BYTES as usize) + GRPC_FRAME_HEADER_BYTES);
                offset += step;
            }
            dec.finish()?;
            assert_eq!(got, expected_frames);
        }

        // 3. Bounded drain with randomized `max_frames` (`1..=4`).
        let mut bounded = GrpcFrameDecoder::new(MAX_FRAME_BYTES)?;
        let mut bounded_out = Vec::new();
        let mut slice = stream_bytes.as_slice();
        while !slice.is_empty() {
            let max_frames = 1 + rng.next_usize(4);
            let batch = bounded.push_and_drain_bounded(slice, max_frames)?;
            assert!(batch.frames.len() <= max_frames);
            assert!(bounded.buffered_len() <= (MAX_FRAME_BYTES as usize) + GRPC_FRAME_HEADER_BYTES);
            bounded_out.extend(batch.frames);
            slice = &slice[batch.bytes_consumed..];
        }
        bounded.finish()?;
        assert_eq!(bounded_out, expected_frames);

        // 4. Truncated stream ending mid-frame fails `finish()` with `trailing_partial_frame`.
        let partial_len = stream_bytes.len() - 1;
        let mut trunc = GrpcFrameDecoder::new(MAX_FRAME_BYTES)?;
        trunc.decode_each(&stream_bytes[..partial_len], |_| Ok(()))?;
        assert_eq!(
            trunc.finish(),
            Err(ProtoError::InvalidFrame {
                reason: "trailing_partial_frame",
            })
        );

        // 5. Malformed frame header (compressed or oversized) permanently poisons the decoder.
        let mut bad_stream = Vec::new();
        let prefix_valid = encode_grpc_frame(b"ok", MAX_FRAME_BYTES)?;
        bad_stream.extend_from_slice(&prefix_valid);
        if rng.next_usize(2) == 0 {
            let flag = 1u8.saturating_add(rng.next_u8() % 254);
            bad_stream.push(flag);
            bad_stream.extend_from_slice(&0u32.to_be_bytes());
        } else {
            bad_stream.push(0x00);
            let oversized = MAX_FRAME_BYTES + 1 + (rng.next_u64() as u32 % 1_024);
            bad_stream.extend_from_slice(&oversized.to_be_bytes());
        }
        let mut poisoned = GrpcFrameDecoder::new(MAX_FRAME_BYTES)?;
        let mut seen = Vec::new();
        let res = poisoned.decode_each(&bad_stream, |frame| {
            seen.push(frame.to_vec());
            Ok(())
        });
        assert!(res.is_err());
        assert_eq!(seen, vec![b"ok".to_vec()]);
        assert!(poisoned.is_poisoned());
        assert_eq!(poisoned.buffered_len(), 0);
        assert_eq!(
            poisoned.decode_each(&prefix_valid, |_| Ok(())),
            Err(ProtoError::InvalidFrame {
                reason: "decoder_poisoned",
            })
        );
        assert_eq!(
            poisoned.push_and_drain_bounded(&prefix_valid, 1),
            Err(ProtoError::InvalidFrame {
                reason: "decoder_poisoned",
            })
        );
        assert_eq!(
            poisoned.finish(),
            Err(ProtoError::InvalidFrame {
                reason: "decoder_poisoned",
            })
        );
    }

    Ok(())
}
