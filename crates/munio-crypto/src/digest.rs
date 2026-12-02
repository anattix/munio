//! Public digest functions and domain-separated hashing helpers.

use munio_contracts::digest::{
    DOMAIN_CAS_OBJECT_SHA256, DOMAIN_PLAN_CANONICAL_SHA512, Sha3_512Digest, Sha256Digest,
    Sha512Digest,
};

use crate::sha3::Sha3_512Hasher;
use crate::sha256::Sha256Hasher;
use crate::sha512::Sha512Hasher;

/// Compute the FIPS 180-4 SHA-256 digest of `bytes`.
#[must_use]
pub fn sha256(bytes: &[u8]) -> Sha256Digest {
    let mut hasher = Sha256Hasher::new();
    hasher.update(bytes);
    Sha256Digest::from_bytes(hasher.finalize())
}

/// Compute the FIPS 180-4 SHA-512 digest of `bytes`.
#[must_use]
pub fn sha512(bytes: &[u8]) -> Sha512Digest {
    let mut hasher = Sha512Hasher::new();
    hasher.update(bytes);
    Sha512Digest::from_bytes(hasher.finalize())
}

/// Compute the FIPS 202 SHA3-512 digest of `bytes`.
#[must_use]
pub fn sha3_512(bytes: &[u8]) -> Sha3_512Digest {
    let mut hasher = Sha3_512Hasher::new();
    hasher.update(bytes);
    Sha3_512Digest::from_bytes(hasher.finalize())
}

/// Compute the domain-separated SHA-512 digest of canonical MCJ-1 plan bytes.
#[must_use]
pub fn digest_plan_canonical(canonical_bytes: &[u8]) -> Sha512Digest {
    let mut hasher = Sha512Hasher::new();
    hasher.update(DOMAIN_PLAN_CANONICAL_SHA512);
    hasher.update(canonical_bytes);
    Sha512Digest::from_bytes(hasher.finalize())
}

/// Compute the domain-separated SHA-256 digest of a content-addressed storage object.
#[must_use]
pub fn digest_cas_object(payload: &[u8]) -> Sha256Digest {
    let mut hasher = Sha256Hasher::new();
    hasher.update(DOMAIN_CAS_OBJECT_SHA256);
    hasher.update(payload);
    Sha256Digest::from_bytes(hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_nist_fips_180_4_vectors() {
        assert_eq!(
            sha256(b"").to_hex(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256(b"abc").to_hex(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq").to_hex(),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn sha512_matches_nist_fips_180_4_vectors() {
        assert_eq!(
            sha512(b"").to_hex(),
            "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
        );
        assert_eq!(
            sha512(b"abc").to_hex(),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
        assert_eq!(
            sha512(b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu").to_hex(),
            "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909"
        );
    }

    #[test]
    fn sha3_512_matches_nist_fips_202_vectors() {
        assert_eq!(
            sha3_512(b"").to_hex(),
            "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26"
        );
        assert_eq!(
            sha3_512(b"abc").to_hex(),
            "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"
        );
        // 200-byte multi-block input (crosses 72-byte rate boundary twice).
        let msg = [0xa3u8; 200];
        assert_eq!(
            sha3_512(&msg).to_hex(),
            "e76dfad22084a8b1467fcf2ffa58361bec7628edf5f3fdc0e4805dc48caeeca81b7c13c30adf52a3659584739a2df46be589c51ca1a4a8416df6545a1ce8ba00"
        );
    }

    #[test]
    fn domain_separated_digests_differ_from_raw_digests() {
        let payload = b"{\"schema_version\":1}";
        assert_ne!(digest_plan_canonical(payload), sha512(payload));
        assert_ne!(digest_cas_object(payload), sha256(payload));
    }

    #[test]
    fn streaming_multi_chunk_updates_match_single_shot() {
        let data = b"0123456789abcdef".repeat(20);
        let mut h256 = Sha256Hasher::new();
        let mut h512 = Sha512Hasher::new();
        let mut h3 = Sha3_512Hasher::new();
        for chunk in data.chunks(13) {
            h256.update(chunk);
            h512.update(chunk);
            h3.update(chunk);
        }
        assert_eq!(Sha256Digest::from_bytes(h256.finalize()), sha256(&data));
        assert_eq!(Sha512Digest::from_bytes(h512.finalize()), sha512(&data));
        assert_eq!(Sha3_512Digest::from_bytes(h3.finalize()), sha3_512(&data));
    }
}
