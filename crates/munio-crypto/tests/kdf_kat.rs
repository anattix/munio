//! External Known Answer Tests (KATs) for `munio_crypto::kdf`.
//!
//! Vectors are loaded from `tests/fixtures/pbkdf2_hmac_sha256_kat.tsv`, covering OpenSSL
//! PBKDF2-HMAC-SHA-256 vectors (RFC 6070 inputs, HMAC-SHA-256 PRF), the RFC 7677 §3 SCRAM-SHA-256
//! example, and edge-case extension vectors (empty inputs and >64-byte password/salt).

use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use munio_crypto::digest::try_sha256_parts_into;
use munio_crypto::kdf::{HmacSha256Key, hmac_sha256_into, pbkdf2_hmac_sha256_into};

fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn decode_hex_or_empty(raw: &str) -> Result<Vec<u8>, String> {
    if raw == "-" {
        return Ok(Vec::new());
    }
    let bytes = raw.as_bytes();
    let (chunks, remainder) = bytes.as_chunks::<2>();
    if !remainder.is_empty() {
        return Err(format!("odd-length hex string: {raw}"));
    }
    let mut out = Vec::with_capacity(chunks.len());
    for chunk in chunks {
        let hi = decode_nibble(chunk[0])?;
        let lo = decode_nibble(chunk[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn decode_nibble(byte: u8) -> Result<u8, String> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        other => Err(format!("invalid hex byte: {other:#04x}")),
    }
}

#[test]
fn pbkdf2_hmac_sha256_matches_openssl_and_rfc_7677_scram_kat_fixture() -> Result<(), String> {
    let fixture_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("pbkdf2_hmac_sha256_kat.tsv");
    let contents = fs::read_to_string(&fixture_path)
        .map_err(|err| format!("failed to read {}: {err}", fixture_path.display()))?;

    let mut vector_count = 0usize;
    let mut rfc7677_salted_password: Option<[u8; 32]> = None;

    for raw_line in contents.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() != 6 {
            return Err(format!("malformed KAT row (expected 6 columns): {line}"));
        }
        let label = cols[0];
        let password = decode_hex_or_empty(cols[1])?;
        let salt = decode_hex_or_empty(cols[2])?;
        let iterations: u32 = cols[3]
            .parse()
            .map_err(|err| format!("invalid iterations for {label}: {err}"))?;
        let dk_len: usize = cols[4]
            .parse()
            .map_err(|err| format!("invalid dk_len for {label}: {err}"))?;
        let expected_hex = cols[5];

        let mut derived = vec![0u8; dk_len];
        pbkdf2_hmac_sha256_into(&password, &salt, iterations, &mut derived)
            .map_err(|err| format!("PBKDF2 failed for {label}: {err}"))?;
        assert_eq!(to_hex(&derived), expected_hex, "mismatch on KAT {label}");

        if label == "rfc7677_scram" {
            let fixed: [u8; 32] = derived
                .as_slice()
                .try_into()
                .map_err(|err| format!("unexpected RFC 7677 derived length: {err}"))?;
            rfc7677_salted_password = Some(fixed);
        }
        vector_count += 1;
    }

    assert_eq!(vector_count, 8);
    let salted_password =
        rfc7677_salted_password.ok_or_else(|| "missing rfc7677_scram vector".to_owned())?;

    let salted_key = HmacSha256Key::try_new(&salted_password)
        .map_err(|err| format!("HmacSha256Key::try_new failed: {err}"))?;
    let mut client_key = [0u8; 32];
    salted_key
        .mac_into(b"Client Key", &mut client_key)
        .map_err(|err| format!("Client Key MAC failed: {err}"))?;
    let mut stored_key = [0u8; 32];
    assert!(try_sha256_parts_into(&[&client_key], &mut stored_key).is_ok());

    let auth_message = b"n=user,r=rOprNGfwEbeRWgbNEkqO,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096,c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0";
    let mut client_signature = [0u8; 32];
    hmac_sha256_into(&stored_key, auth_message, &mut client_signature)
        .map_err(|err| format!("ClientSignature MAC failed: {err}"))?;
    let mut client_proof = [0u8; 32];
    for idx in 0..32 {
        client_proof[idx] = client_key[idx] ^ client_signature[idx];
    }
    // RFC 7677 Section 3 ClientProof = base64("dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=")
    assert_eq!(
        to_hex(&client_proof),
        "747cdb65aa56224e2352137e52d7bdcad6a0f738df30782caa69a2cfb0277554"
    );

    let mut server_key = [0u8; 32];
    salted_key
        .mac_into(b"Server Key", &mut server_key)
        .map_err(|err| format!("Server Key MAC failed: {err}"))?;
    let mut server_signature = [0u8; 32];
    hmac_sha256_into(&server_key, auth_message, &mut server_signature)
        .map_err(|err| format!("ServerSignature MAC failed: {err}"))?;
    // RFC 7677 Section 3 ServerSignature = base64("6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=")
    assert_eq!(
        to_hex(&server_signature),
        "eabae24d1062db75a9451ff0b6ea7e98c8546549ff741e672d3251b2397de46e"
    );
    Ok(())
}
