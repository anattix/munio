//! Public digest functions and domain-separated hashing helpers.

use munio_contracts::digest::{
    DOMAIN_CAS_OBJECT_SHA256, DOMAIN_PLAN_CANONICAL_SHA512, Sha3_512Digest, Sha256Digest,
    Sha512Digest,
};

use crate::sha3::Sha3_512Hasher;
use crate::sha256::Sha256Hasher;
use crate::sha512::Sha512Hasher;

/// Compute the SHA-256 digest of `bytes` (FIPS 180-4 algorithm; not CMVP-validated).
#[must_use]
pub fn sha256(bytes: &[u8]) -> Sha256Digest {
    let mut hasher = Sha256Hasher::new();
    hasher.update(bytes);
    Sha256Digest::from_bytes(hasher.finalize())
}

/// Compute the SHA-512 digest of `bytes` (FIPS 180-4 algorithm; not CMVP-validated).
#[must_use]
pub fn sha512(bytes: &[u8]) -> Sha512Digest {
    let mut hasher = Sha512Hasher::new();
    hasher.update(bytes);
    Sha512Digest::from_bytes(hasher.finalize())
}

/// Compute the SHA3-512 digest of `bytes` (FIPS 202 algorithm; not CMVP-validated).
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
    fn domain_separated_digests_match_exact_independent_kats() {
        assert_eq!(
            digest_plan_canonical(b"").to_hex(),
            "5250a024edc716c4576a4de376b73b349989bb72b6dc2bb94568970e493bb1d149c48ec1329df7e7c8e923bf237e5823db679e666f7a77aaf89128b6abb93831"
        );
        let payload = b"{\"schema_version\":1}";
        assert_eq!(
            digest_plan_canonical(payload).to_hex(),
            "8717b820fdf2bbc0fed0faf98805b43a9915ea68d45307183e0295de4ec71a3e230d8a80835039d90090d5c71230380dacca82dd0cfd71a6b9882c7fb4b157c8"
        );
        assert_ne!(digest_plan_canonical(payload), sha512(payload));

        assert_eq!(
            digest_cas_object(b"").to_hex(),
            "607bf03f48054224b037ab4ad40dfee7d603576ffba07e50e94c87a843cad2d9"
        );
        assert_eq!(
            digest_cas_object(b"hello").to_hex(),
            "c3ac29c9ae9d7b2be464ea2767ade435b66e56bc27233607db7bc34158912138"
        );
        assert_ne!(digest_cas_object(payload), sha256(payload));
    }

    #[test]
    fn padding_and_rate_boundary_lengths_match_independent_kats() {
        assert_eq!(
            sha256(&[b'a'; 55]).to_hex(),
            "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318"
        );
        assert_eq!(
            sha256(&[b'a'; 56]).to_hex(),
            "b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a"
        );
        assert_eq!(
            sha256(&[b'a'; 63]).to_hex(),
            "7d3e74a05d7db15bce4ad9ec0658ea98e3f06eeecf16b4c6fff2da457ddc2f34"
        );
        assert_eq!(
            sha256(&[b'a'; 64]).to_hex(),
            "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb"
        );
        assert_eq!(
            sha256(&[b'a'; 65]).to_hex(),
            "635361c48bb9eab14198e76ea8ab7f1a41685d6ad62aa9146d301d4f17eb0ae0"
        );

        assert_eq!(
            sha512(&[b'b'; 111]).to_hex(),
            "419c4a5a61a60515b115bc4c67f412b9d5e3a9b044451cccf91fd9cf917ff1488c05942ea6598d2fc40183befd85786cff8ac0bcd5fd7fff666968a198f22e21"
        );
        assert_eq!(
            sha512(&[b'b'; 112]).to_hex(),
            "fd29e3caf85c0e469f0f157a3d8dad942e776c4cf8fcd1e10fc5592af6024ade7e2c163a127cee9f6053311cae50c40d682260c8f1d4d2b63608a55a66e44f1d"
        );
        assert_eq!(
            sha512(&[b'b'; 127]).to_hex(),
            "1fb5054735807a95088312066bdd2acec2eb8f65454bf77873cdf93998f79c75fc0f229ab4a8ffe0bfd5310a3357272adcecb378d1f310ee43ed4a0634c6e5b8"
        );
        assert_eq!(
            sha512(&[b'b'; 128]).to_hex(),
            "fef679bea370b59c774dc497fa4435b9bd0e1d7f54dc24b4d0a55c16190d6e17da48c744ce7475b13565f533aab813430258db6734fb6acabc8549f9c35a7d1a"
        );
        assert_eq!(
            sha512(&[b'b'; 129]).to_hex(),
            "f2614faf8a38a9f4a8724556fb3757459e1e8a4780edb8cd071b5c57177019225fb06a530b88d0ab3639a62bf9b8e80bbe127cb23ce7e836c10cf8dbada192d5"
        );

        assert_eq!(
            sha3_512(&[b'c'; 71]).to_hex(),
            "1ce902a1b74ff0bae8f074e36b67823b15330dde7ca5c06bca266afecbaf5c6549c55e95be2cf6598b32358b79efcdc2a9d8685b554731b127f18c88834659c0"
        );
        assert_eq!(
            sha3_512(&[b'c'; 72]).to_hex(),
            "5f8bf33d230993483383cb13309189a753a339ed96790f79b456e1ae0bc3666006c566223cb44b6cfad75d5d8a582016360fb287c836f603a6735731e3866082"
        );
        assert_eq!(
            sha3_512(&[b'c'; 73]).to_hex(),
            "4f79776137117fd4dfbf65adbb1249af2309351f187193ece1f2ab6fe803597556a35d148debf1d303942fdfc0d06e157051cd10b5322ca2f11e8e42f1d9906b"
        );
    }

    #[test]
    fn streaming_multi_chunk_and_empty_updates_match_single_shot() {
        let data = b"0123456789abcdef".repeat(20);
        for chunk_size in [1usize, 7, 13, 64, 72, 128] {
            let mut h256 = Sha256Hasher::new();
            let mut h512 = Sha512Hasher::new();
            let mut h3 = Sha3_512Hasher::new();
            h256.update(b"");
            h512.update(b"");
            h3.update(b"");
            for chunk in data.chunks(chunk_size) {
                h256.update(chunk);
                h256.update(b"");
                h512.update(chunk);
                h512.update(b"");
                h3.update(chunk);
                h3.update(b"");
            }
            assert_eq!(Sha256Digest::from_bytes(h256.finalize()), sha256(&data));
            assert_eq!(Sha512Digest::from_bytes(h512.finalize()), sha512(&data));
            assert_eq!(Sha3_512Digest::from_bytes(h3.finalize()), sha3_512(&data));
        }
    }

    #[test]
    fn nist_cavp_one_million_a_long_message_vectors() {
        let chunk = [b'a'; 1000];
        let mut h256 = Sha256Hasher::new();
        let mut h512 = Sha512Hasher::new();
        let mut h3 = Sha3_512Hasher::new();
        for _ in 0..1000 {
            h256.update(&chunk);
            h512.update(&chunk);
            h3.update(&chunk);
        }
        assert_eq!(
            Sha256Digest::from_bytes(h256.finalize()).to_hex(),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
        assert_eq!(
            Sha512Digest::from_bytes(h512.finalize()).to_hex(),
            "e718483d0ce769644e2e42c7bc15b4638e1f98b13b2044285632a803afa973ebde0ff244877ea60a4cb0432ce577c31beb009c5c2c49aa2e4eadb217ad8cc09b"
        );
        assert_eq!(
            Sha3_512Digest::from_bytes(h3.finalize()).to_hex(),
            "3c3a876da14034ab60627c077bb98f7e120a2a5370212dffb3385a18d4f38859ed311d0a9d5141ce9cc5c66ee689b266a8aa18ace8282a0e0db596c90b0a7b87"
        );
    }

    #[test]
    fn nist_cavp_monte_carlo_1000_round_chained_vectors() {
        // SHA-256 1000-round CAVP Monte Carlo chain.
        let seed256 = *sha256(b"munio-cavp-monte-carlo-seed").as_bytes();
        let mut md256 = [seed256, seed256, seed256];
        for _ in 0..1000 {
            let mut h = Sha256Hasher::new();
            h.update(&md256[0]);
            h.update(&md256[1]);
            h.update(&md256[2]);
            let nxt = h.finalize();
            md256 = [md256[1], md256[2], nxt];
        }
        assert_eq!(
            Sha256Digest::from_bytes(md256[2]).to_hex(),
            "7e3a35b26bf22804f748f9a2854ce8bccb41adf1364b0a9ce5d570047705666d"
        );

        // SHA-512 1000-round CAVP Monte Carlo chain.
        let seed512 = *sha512(b"munio-cavp-monte-carlo-seed").as_bytes();
        let mut md512 = [seed512, seed512, seed512];
        for _ in 0..1000 {
            let mut h = Sha512Hasher::new();
            h.update(&md512[0]);
            h.update(&md512[1]);
            h.update(&md512[2]);
            let nxt = h.finalize();
            md512 = [md512[1], md512[2], nxt];
        }
        assert_eq!(
            Sha512Digest::from_bytes(md512[2]).to_hex(),
            "c5e316bdda3f57e9a99a145d2102e648b9241b67504788b67af86264123930dd2f08538fc0967584ac4117714c874904efcb3582afb35d3e9f90ec9c63ebc45f"
        );

        // SHA3-512 1000-round CAVP Monte Carlo chain.
        let mut md3 = *sha3_512(b"munio-cavp-monte-carlo-seed").as_bytes();
        for _ in 0..1000 {
            md3 = *sha3_512(&md3).as_bytes();
        }
        assert_eq!(
            Sha3_512Digest::from_bytes(md3).to_hex(),
            "cbcf58320c99ab244964ca4f93ebc99515f0cd4b7413962e7d0edf57a1d96c71c9a752be85eb1bda7d4ea0ec0eeb776c1e2170255ee1e042953545aa46abe8f4"
        );
    }
}
