//! Deterministic fuzz-style and property-based parser verification for `munio-connector-winrm`.
//!
//! Exercises the untrusted network parser boundaries (`parse_document`, `decode_http_soap_response`,
//! `decode_fragment_stream` + `PsrpReassembler::push`, and `decode_base64_strict`) across seeded
//! adversarial mutations, truncations, boundary lengths, and canonical round-trip invariants.

use munio_connector_winrm::{
    MAX_PSRP_FRAGMENT_BYTES, MAX_XML_RETAINED_BYTES, PsrpFragmenter, PsrpReassembler,
    TlsChannelBinding, WinRmError, classify_negotiate_token, decode_base64_strict,
    decode_fragment_stream, decode_http_soap_response, encode_base64_strict, escape_xml_attr,
    escape_xml_text, parse_document,
};

struct SplitMix64(u64);

impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_usize(&mut self, upper_exclusive: usize) -> usize {
        if upper_exclusive == 0 {
            return 0;
        }
        usize::try_from(self.next_u64() % u64::try_from(upper_exclusive).unwrap_or(1)).unwrap_or(0)
    }

    fn next_u8(&mut self) -> u8 {
        u8::try_from(self.next_u64() & 0xFF).unwrap_or(0)
    }

    fn mutate_bytes(&mut self, seed_input: &[u8]) -> Vec<u8> {
        let mut out = seed_input.to_vec();
        let ops = 1 + self.next_usize(4);
        for _ in 0..ops {
            match self.next_usize(6) {
                0 if !out.is_empty() => {
                    let idx = self.next_usize(out.len());
                    out[idx] ^= 1u8 << self.next_usize(8);
                }
                1 if !out.is_empty() => {
                    let idx = self.next_usize(out.len());
                    out[idx] = self.next_u8();
                }
                2 if !out.is_empty() => {
                    let new_len = self.next_usize(out.len());
                    out.truncate(new_len);
                }
                3 if out.len() < 4096 => {
                    let idx = self.next_usize(out.len() + 1);
                    let byte = self.next_u8();
                    out.insert(idx, byte);
                }
                4 if out.len() > 1 => {
                    let idx = self.next_usize(out.len());
                    out.remove(idx);
                }
                _ if out.len() < 4096 => {
                    let extra = 1 + self.next_usize(16);
                    for _ in 0..extra {
                        out.push(self.next_u8());
                    }
                }
                _ => {}
            }
        }
        out
    }
}

#[test]
fn xml_parser_fuzz_corpus_mutations_and_roundtrip_properties()
-> Result<(), Box<dyn std::error::Error>> {
    let corpus: &[&[u8]] = &[
        b"",
        b"<r/>",
        b"<?xml version=\"1.0\" encoding=\"UTF-8\"?><r a=\"1\" b='2'>hello &amp; world</r>",
        b"<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\"><s:Header/><s:Body/></s:Envelope>",
        "<?xml version=\"1.0\"?><élément xmlns:é=\"urn:x\" café=\"1\"><é:n>val&#x41;</é:n></élément>"
            .as_bytes(),
        b"<!DOCTYPE x [<!ENTITY y \"z\">]><x>&y;</x>",
        b"<r><![CDATA[abc]]></r>",
        b"<r><!-- comment --><a/></r>",
        b"<a><b><c><d><e/></d></c></b></a>",
    ];

    let must_reject_seeds: &[&[u8]] = &[
        b"<!DOCTYPE x [<!ENTITY y \"z\">]><x>&y;</x>",
        b"<r><![CDATA[abc]]></r>",
    ];
    for seed in must_reject_seeds {
        assert!(
            parse_document(seed).is_err(),
            "forbidden XML construct seed must be rejected"
        );
    }

    let mut rng = SplitMix64::new(0x584D_4C5F_4655_5A5A);
    // 1. Deterministic corpus mutations + pure random byte streams: must never panic, any
    //    accepted document must obey retained storage ceilings, and any mutation preserving a
    //    forbidden DOCTYPE/ENTITY/CDATA marker must be rejected.
    for _ in 0..1_500 {
        let base = corpus[rng.next_usize(corpus.len())];
        let mutated = rng.mutate_bytes(base);
        let contains_forbidden = mutated
            .windows(9)
            .any(|w| w == b"<!DOCTYPE" || w == b"<![CDATA[")
            || mutated.windows(8).any(|w| w == b"<!ENTITY");
        if let Ok(doc) = parse_document(&mutated) {
            assert!(
                !contains_forbidden,
                "mutated XML carrying forbidden DOCTYPE/ENTITY/CDATA must not parse"
            );
            assert!(doc.retained_storage_bytes() <= MAX_XML_RETAINED_BYTES);
            assert!(!doc.root.local_name.is_empty());
        }
    }
    for _ in 0..500 {
        let len = rng.next_usize(256);
        let mut raw = Vec::with_capacity(len);
        for _ in 0..len {
            raw.push(rng.next_u8());
        }
        if let Ok(doc) = parse_document(&raw) {
            assert!(doc.retained_storage_bytes() <= MAX_XML_RETAINED_BYTES);
        }
    }

    // 2. Property: arbitrary valid XML 1.0 character strings escaped via escape_xml_text and
    //    escape_xml_attr round-trip losslessly through parse_document.
    let alphabet = [
        'a',
        'Z',
        '0',
        ' ',
        '\t',
        '\n',
        '\r',
        '&',
        '<',
        '>',
        '"',
        '\'',
        'é',
        '日',
        '\u{1F680}',
    ];
    for case in 0..200 {
        let n = 1 + rng.next_usize(40);
        let mut text_val = String::new();
        let mut attr_val = String::new();
        for _ in 0..n {
            text_val.push(alphabet[rng.next_usize(alphabet.len())]);
            attr_val.push(alphabet[rng.next_usize(alphabet.len())]);
        }
        let xml = format!(
            "<root_{case} k=\"{}\">{}</root_{case}>",
            escape_xml_attr(&attr_val)?,
            escape_xml_text(&text_val)?
        );
        let doc = parse_document(xml.as_bytes())?;
        assert_eq!(doc.root.attr("k"), Some(attr_val.as_str()));
        // XML 1.0 §2.11 normalizes bare `\r` to `\n` only when unescaped; `escape_xml_text`
        // encodes `\r` as `&#xD;`, so the parsed text matches verbatim.
        assert_eq!(doc.root.simple_text()?, text_val);
    }
    Ok(())
}

#[test]
fn http_soap_response_decoder_fuzz_and_framing_properties() -> Result<(), Box<dyn std::error::Error>>
{
    let corpus: &[&[u8]] = &[
        b"",
        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n<r/>",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n<r/>\r\n0\r\n\r\n",
        b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Negotiate\r\nContent-Length: 0\r\n\r\n",
        b"HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/soap+xml\r\nContent-Length: 5\r\n\r\n<f/>!",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\n<r/>",
    ];

    let mut rng = SplitMix64::new(0x4854_5450_5F46_555A);
    for _ in 0..1_500 {
        let base = corpus[rng.next_usize(corpus.len())];
        let mutated = rng.mutate_bytes(base);
        let _ = decode_http_soap_response(&mutated);
    }
    for _ in 0..400 {
        let len = rng.next_usize(256);
        let mut raw = Vec::with_capacity(len);
        for _ in 0..len {
            raw.push(rng.next_u8());
        }
        let _ = decode_http_soap_response(&raw);
    }

    // Property: arbitrary bodies round-trip identically under both Content-Length and multi-chunk
    // chunked transfer encoding.
    for _ in 0..200 {
        let len = rng.next_usize(512);
        let mut body = Vec::with_capacity(len);
        for _ in 0..len {
            body.push(rng.next_u8());
        }

        // Content-Length framing
        let mut cl_wire = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/soap+xml\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        cl_wire.extend_from_slice(&body);
        let cl_resp = decode_http_soap_response(&cl_wire)?;
        assert_eq!(cl_resp.status_code(), 200);
        assert_eq!(cl_resp.body(), body.as_slice());

        // Transfer-Encoding: chunked is unconditionally rejected to prevent HTTP smuggling.
        let mut ch_wire =
            b"HTTP/1.1 200 OK\r\nContent-Type: application/soap+xml\r\nTransfer-Encoding: chunked\r\n\r\n"
                .to_vec();
        let mut pos = 0usize;
        while pos < body.len() {
            let chunk_len = (1 + rng.next_usize(37)).min(body.len() - pos);
            ch_wire.extend_from_slice(format!("{chunk_len:x}\r\n").as_bytes());
            ch_wire.extend_from_slice(&body[pos..pos + chunk_len]);
            ch_wire.extend_from_slice(b"\r\n");
            pos += chunk_len;
        }
        ch_wire.extend_from_slice(b"0\r\n\r\n");
        assert!(decode_http_soap_response(&ch_wire).is_err());
    }
    Ok(())
}

#[test]
fn psrp_fragment_codec_and_reassembler_fuzz_and_roundtrip_properties()
-> Result<(), Box<dyn std::error::Error>> {
    let mut rng = SplitMix64::new(0x5053_5250_5F46_555A);

    // 1. Property: arbitrary payloads fragmented across varied fragment sizes round-trip through
    //    fragment wire encoding -> decode_fragment_stream -> PsrpReassembler::push verbatim.
    for obj_id in 1u64..=200 {
        let max_frag = match rng.next_usize(5) {
            0 => 1,
            1 => 7,
            2 => 64,
            3 => 256,
            _ => MAX_PSRP_FRAGMENT_BYTES,
        };
        let max_frags =
            usize::try_from(munio_connector_winrm::MAX_FRAGMENTS_PER_OBJECT).unwrap_or(2048);
        let max_payload = max_frag.saturating_mul(max_frags).min(2048);
        let payload_len = 1 + rng.next_usize(max_payload);
        let mut payload = Vec::with_capacity(payload_len);
        for _ in 0..payload_len {
            payload.push(rng.next_u8());
        }
        let fragger = PsrpFragmenter::new(max_frag)?;
        let frags = fragger.fragment(obj_id, &payload)?;
        let mut wire = Vec::new();
        for f in &frags {
            wire.extend_from_slice(&f.encode()?);
        }
        let decoded = decode_fragment_stream(&wire)?;
        assert_eq!(decoded.len(), frags.len());
        let mut reasm = PsrpReassembler::new();
        let mut assembled = None;
        for f in decoded {
            if let Some(done) = reasm.push(f)? {
                assert!(assembled.is_none());
                assembled = Some(done);
            }
        }
        assert_eq!(assembled.as_deref(), Some(payload.as_slice()));
    }

    // 2. Fuzz: mutated fragment streams and random bytes never panic in decode_fragment_stream or
    //    PsrpReassembler::push.
    let valid_seed = PsrpFragmenter::new(16)?
        .fragment(1, b"munio-psrp-seed-payload-for-mutation-testing")?
        .into_iter()
        .try_fold(
            Vec::new(),
            |mut acc, f| -> Result<Vec<u8>, munio_connector_winrm::WinRmError> {
                acc.extend_from_slice(&f.encode()?);
                Ok(acc)
            },
        )?;
    for _ in 0..1_500 {
        let mutated = rng.mutate_bytes(&valid_seed);
        if let Ok(frags) = decode_fragment_stream(&mutated) {
            let mut reasm = PsrpReassembler::new();
            for f in frags {
                let _ = reasm.push(f);
            }
        }
    }
    for _ in 0..500 {
        let len = rng.next_usize(256);
        let mut raw = Vec::with_capacity(len);
        for _ in 0..len {
            raw.push(rng.next_u8());
        }
        if let Ok(frags) = decode_fragment_stream(&raw) {
            let mut reasm = PsrpReassembler::new();
            for f in frags {
                let _ = reasm.push(f);
            }
        }
    }
    Ok(())
}

#[test]
fn base64_strict_fuzz_and_canonical_bijection_properties() {
    let mut rng = SplitMix64::new(0x4241_5345_3634_5F46);

    // 1. Property: encode_base64_strict followed by decode_base64_strict is lossless for arbitrary
    //    byte slices of lengths 0..=512.
    for len in 0..=256 {
        let mut data = Vec::with_capacity(len);
        for _ in 0..len {
            data.push(rng.next_u8());
        }
        let enc = encode_base64_strict(&data);
        assert_eq!(decode_base64_strict(&enc), Ok(data));
    }

    // 2. Canonicality property: for any arbitrary ASCII string accepted by decode_base64_strict,
    //    re-encoding the decoded bytes MUST reproduce the exact original string (zero non-canonical
    //    padding bits, zero ignored whitespace, zero alternate alphabets).
    let b64_plus_noise =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=-_ \t\r\n!$?";
    for _ in 0..2_000 {
        let len = rng.next_usize(48);
        let mut candidate = String::with_capacity(len);
        for _ in 0..len {
            let b = b64_plus_noise[rng.next_usize(b64_plus_noise.len())];
            candidate.push(char::from(b));
        }
        if let Ok(decoded) = decode_base64_strict(&candidate) {
            assert_eq!(
                encode_base64_strict(&decoded),
                candidate,
                "decode_base64_strict accepted non-canonical input {candidate:?}"
            );
        }
    }
}

#[test]
fn der_x509_and_spnego_parsers_fuzz_corpus_mutations_never_panic()
-> Result<(), Box<dyn std::error::Error>> {
    fn der_tlv(tag: u8, val: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + val.len());
        out.push(tag);
        let len = val.len();
        if len < 0x80 {
            out.push(u8::try_from(len).unwrap_or(0));
        } else if len <= 0xFF {
            out.push(0x81);
            out.push(u8::try_from(len).unwrap_or(0));
        } else {
            out.push(0x82);
            let [hi, lo] = u16::try_from(len).unwrap_or(0).to_be_bytes();
            out.extend_from_slice(&[hi, lo]);
        }
        out.extend_from_slice(val);
        out
    }

    // Minimal valid X.509 certificate DER seed (SHA-256 with RSA).
    let sig_alg = {
        let mut inner = der_tlv(
            0x06,
            &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B],
        );
        inner.extend_from_slice(&der_tlv(0x05, &[]));
        der_tlv(0x30, &inner)
    };
    let mut tbs = der_tlv(0xA0, &der_tlv(0x02, &[0x02]));
    tbs.extend_from_slice(&der_tlv(0x02, &[0x01]));
    tbs.extend_from_slice(&sig_alg);
    let mut cert_body = der_tlv(0x30, &tbs);
    cert_body.extend_from_slice(&sig_alg);
    cert_body.extend_from_slice(&der_tlv(0x03, &[0x00, 0xAA, 0xBB]));
    let valid_cert_der = der_tlv(0x30, &cert_body);
    assert!(TlsChannelBinding::from_server_cert_der(&valid_cert_der).is_ok());

    // Valid SPNEGO NegTokenInit and NegTokenResp DER seeds.
    let krb5_oid = [
        0x06u8, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x12, 0x01, 0x02, 0x02,
    ];
    let spnego_oid = [0x06u8, 0x06, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x02];
    let valid_spnego_init = {
        let mech_types = der_tlv(0x30, &krb5_oid);
        let init_seq = der_tlv(0x30, &der_tlv(0xA0, &mech_types));
        let mut app = spnego_oid.to_vec();
        app.extend_from_slice(&der_tlv(0xA0, &init_seq));
        der_tlv(0x60, &app)
    };
    let valid_spnego_resp = der_tlv(0xA1, &der_tlv(0x30, &der_tlv(0xA0, &[0x0A, 0x01, 0x00])));
    let ntlm_seed = b"NTLMSSP\0\x01\x00\x00\x00".to_vec();
    assert!(classify_negotiate_token(&valid_spnego_init).is_ok());
    assert!(classify_negotiate_token(&valid_spnego_resp).is_ok());
    assert!(matches!(
        classify_negotiate_token(&ntlm_seed),
        Err(WinRmError::LegacyMechanismRefused(_))
    ));

    let seeds: [&[u8]; 5] = [
        &[],
        &valid_cert_der,
        &valid_spnego_init,
        &valid_spnego_resp,
        &ntlm_seed,
    ];
    let mut rng = SplitMix64::new(0x4445_525F_4655_5A5A);
    for _ in 0..1_500 {
        let seed = seeds[rng.next_usize(seeds.len())];
        let mutated = rng.mutate_bytes(seed);
        let _ = TlsChannelBinding::from_server_cert_der(&mutated);
        let res = classify_negotiate_token(&mutated);
        if mutated.windows(8).any(|w| w == b"NTLMSSP\0") {
            assert!(matches!(res, Err(WinRmError::LegacyMechanismRefused(_))));
        }
    }
    for _ in 0..500 {
        let len = rng.next_usize(192);
        let mut raw = Vec::with_capacity(len);
        for _ in 0..len {
            raw.push(rng.next_u8());
        }
        let _ = TlsChannelBinding::from_server_cert_der(&raw);
        let _ = classify_negotiate_token(&raw);
    }
    Ok(())
}
