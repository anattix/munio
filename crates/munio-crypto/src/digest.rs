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
    fn boundary_length_byte_vectors_match_reference_digests() {
        // Cross-check SHA-256 (64-byte block, 55/56 padding split),
        // SHA-512 (128-byte block, 111/112 padding split), and
        // SHA3-512 (72-byte Keccak rate) across every block/rate boundary.
        let cases: &[(usize, &str, &str, &str)] = &[
            (
                55,
                "bf914f015cb740a4f6e96e8fa7f74f2176690cbd8a680c31edaabe960010aac2",
                "eaf2985b1b655227ae381b5b98c0930f05fd867bdf3b961b62dd2652ead9dcb3a811b579595212bc375c61e52b473f5a4022e3a62a670b105750472d5d4b01ac",
                "5c875c29ee6521d4780ef6f3c8749cd08608ed3b5382f6b2fe41a8cd8aa7603f621f42974c640761c4ecb36624e801ae27da06895f0ea7ab2d8f5363f12149a6",
            ),
            (
                56,
                "00d0a20468c67ad008bc2eedefc80807244fe8ac10cd8b80daf4a4131507c7b9",
                "05aa0eb32a14358b57683cd4f1960109d99c6ee413337181e79f3a3da7bd5123020c1662eaf733db817a7beef3a64d0322bc2a3ee9b9dfb36fc9dac410ed127c",
                "93ecc8805ee9c008182934aeb18010a73e6112e0ca82ffe1972773086d447d409bd96608e5fa0d7f5a381fb0ff214d4ffa82d92bde69d1a281912d383293d876",
            ),
            (
                63,
                "3c1b4a8e85b28e59cebfd68ebd452e369762511123db8b33ca25c2b48c87e4e7",
                "bcafb584320bf979339888613a7c7879176e0c77f48cc97e3d2817a164992e53cd9cdbf1a4a36cb637949797bb9278ce5bf3679c1554ba45d3acbf807d704bc8",
                "3cbac76f6ce6ffa3c71fc0a7cacbed20c7ee9f3706c2dcd98406ec648839a73593b67f270683118c41f4ad665b9c0411f765d6087563900c1c4b750acc798a5c",
            ),
            (
                64,
                "b3789bd66f7c59090ef934647fa6fd1b0c559d4b883df09800c88e543cc538c0",
                "1470a5ccb4a4b9c650ae8b3ec4cfa37e367014b2a4dc0ff674eb9367b73458da85411eef90c30856c03d6a277d24ab3b78c3670f04ed9aa3835d0747c400c46f",
                "a8d35888b8080f4a54e9a3f6807f8110ce1aa72c92d52b1e467283ced031633dab902f9624b3f74f875119e43dfbf7e9528166e25c4814b585d8101f8c5b950d",
            ),
            (
                65,
                "a003c517e5f4e35f2ab551b38a0e68389f8bb3073c8abe920d4d7e9d4a7324e2",
                "fa97f72b65f0195b50d5a6f31dc572861aee91cc96154a6622140b89e35b37cf7df22e7abf27fe9a28c4a480d2b42caf8b61bf018bdf94bd772d9f7335398a22",
                "04322a49a8bce6a5d5bc98f9b7039e4de477be9251380e3119ad0c44969d6a712b557a5936e43f729be731c4767a9950f23b3a586a64612ff1c34d63aa28eed8",
            ),
            (
                71,
                "ab922da907960cd4e4e61927a23b2579f4173dc4f6892e0bee2d344700f0cc46",
                "e8c9f4c24c8e104f4f229d07e44bc02f39e10b0797ed9954e7746a9e66afaa3b4e6e0fefae934ea01f30893bcffcd10b7f98733edaf93c5c1f703479e0adbf81",
                "cee5e3ec5306fe9eebf716ae8e10bd5b91f1116822f0a87813af422af64c64f4ae492cfdd77ba7e208422391c76147e01356a8b7204fbbb84cab1b2de9aacbf4",
            ),
            (
                72,
                "a5bdc1c733f46f93fa7b9cf424a6c423b6c9d6a5ea9290297ec3e70eabb160e0",
                "2ffb0cfce06fe89abdb0108c4fbf98e50e8fbc740b8443c04b9b930d7720cdfcdf47828ab5a3026c3de7d7e9abdc6473e5ec178c4cee7bc177994d1099cbc569",
                "6c5a18a2fb7a69098818b4a3db68098ac28191af44c4bf8f38501e8ad249613edef4b5bd3f2b4ac1fbceff32f98f33418c7c86820fc70d6f898f46e1fda9078a",
            ),
            (
                73,
                "f14b6b85061cff95fb351835655db4747d86ac4073e1d7357ae9b4f0ffb27e41",
                "5bb45954d1c0af5bc44241a75877c9db0a68ee596fbe2ecb5af9cd3bdfe7e715a4833c6f0beadf6d9cfa7a621373e9e8cad3310aac7bc85531a39a23a6dc1de9",
                "ac0c6c9f1d71d71040db68279f4143bb7e98039249d842e84771978338da7bc5834e41f2f03944399961108f0da82ee3fe5f782b60f1525235962c9e1a338c4e",
            ),
            (
                111,
                "3c4c57337292b844062ab0c2dab52807ec8d4bd57376a6dad7e8586a4da946d6",
                "ba6a4a162e1af6202dbec059473edc7abe16c7503c43b88fbdd5c441d9eac0376aede3db9c423fff276073c08bb20b106fe17e147911f1565d2ea135a41c5f07",
                "f4fa7a77b61de65df8fc8ee9a6e50725b1405ac4390737636d4c759445150ee2feac08821a7835d7e41754a02644a497cf220b1277694d17da7b3d5b2722b74b",
            ),
            (
                112,
                "ddc95cd64d6a370d82339ee7d18cbcca28a19c594d47aa53a6d0c307a3af6e6c",
                "ec57c7981e53d79c7c37ed042af6cc3bbef5479def17d34049243312e0dfad04469ce856da3f03794272f9b9dcf8925aafa65b2c179875aa5b0649be5678e26e",
                "93447229bc0813a1671689e868f7f07307d1d783835c33cb54cb09f6798eee5c271f615b765b4be4300dfb9166e5e63cd20d92f04c12d8b4514e0ae3ef3a1176",
            ),
            (
                127,
                "99cbfc255a5517b9c493a8a2b214b7f27bbf67d26b9df946ef19cf31a1490988",
                "a957264dccd762c660c1b14c587ef3adf7813ea20a15ecc87b4b6355400d3be507a254eaa7d5847620fc76ba1444a7a0de9fccd2c77f85e4362d3f8b34263fd4",
                "b687eeede932ef3d953eaf8d6c767ca1667401cd49512fa7162bdfc63069c3432fc62c4821ac1ad2ef7674ca51c23d3e8262b5fa7cb7655720f5648f9f075778",
            ),
            (
                128,
                "88d13d4dadf6d93ee67daf4dba4a7dd9c99ffde5629cc0b986a48dbfb641f536",
                "a7356640cbe6b8d32a24effb945b4ba9fbebd053af0ac77dbcf00811c181cbe751b408469a40baadd3be78bd4a24f54b8ab3e5a6c13cc22b92b99b554ccab462",
                "17ee11ac85681b0e9d2271a4af6149c6d51d4b91f03a242f93072a94f1c80c02042d7086b8b3772b8cb63a3d1a429cdfc27dd10cb1e7a244de431fbd5e9f9035",
            ),
            (
                129,
                "6650615569f0ad8efb248abe2d04e951e947a07404be85d464ec947899e01ebd",
                "0f592932b7dfb69d7d06692fea79c2713dc5cc610768c27fc0ef48487f24648f99ed54cbf50e42fcdf5fb304dfef9b925dbaf284984b0c6bcb3062017067ddf3",
                "2e0b5ff3c723767d59cafcdfbbf6fbdf9972a6b6813208021c08f812747f3857a67ad05dd3882ef9cdebd01863991de0dc472162b4bbf556e2d55b662c6d224c",
            ),
            (
                144,
                "a3be26f3927af8e116b45621f9fa3b65b0d6b4d4538306df501aab722c1776f7",
                "ca3cd7b119267f7fb11de2ab2d08bf8b832d3ee2473de86405b911949b051c4260d6678bc759c7d068b4783c9a8d36162ed66f55aa63f7bef3e787fb5efd9723",
                "8838da0f4b46915df58168754c31c6053880f5c1065b7ac9a2d15378cb8ef4a49b251995299d4ed940e07e135c5a7ac72d25193b081da120716a3e132da510f0",
            ),
            (
                145,
                "3a8d4d48191a5a8e5817109514853e5a977b3058b3136012f5525affc83608f1",
                "14056afe13d3f564ace92325026e706f11ba1133f9a39b1fd46a214534bc41ad7f79c24c251dfe6d2e5b0f79817e958507bf561f8805053ffecbe0ac1bc0c0b0",
                "2a592cc841b7f542f5c2cd5a2ee1e4616e160acb166ade0bb18deaccc9cd63292e7d963af52da5da4c082bf7d2b0ddd7957fb3a9c940eadc88f94dee505e3195",
            ),
        ];

        for &(len, expected_256, expected_512, expected_3_512) in cases {
            let msg: alloc::vec::Vec<u8> = (0..len)
                .map(|i| u8::try_from((i * 37 + 13) & 0xff).unwrap_or(0))
                .collect();
            assert_eq!(sha256(&msg).to_hex(), expected_256, "sha256 len={len}");
            assert_eq!(sha512(&msg).to_hex(), expected_512, "sha512 len={len}");
            assert_eq!(
                sha3_512(&msg).to_hex(),
                expected_3_512,
                "sha3_512 len={len}"
            );
        }
    }

    #[test]
    fn chained_1000_round_regression_vectors() {
        // SHA-256 1000-round chained regression vector.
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

        // SHA-512 1000-round chained regression vector.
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

        // SHA3-512 1000-round chained regression vector.
        let mut md3 = *sha3_512(b"munio-cavp-monte-carlo-seed").as_bytes();
        for _ in 0..1000 {
            md3 = *sha3_512(&md3).as_bytes();
        }
        assert_eq!(
            Sha3_512Digest::from_bytes(md3).to_hex(),
            "cbcf58320c99ab244964ca4f93ebc99515f0cd4b7413962e7d0edf57a1d96c71c9a752be85eb1bda7d4ea0ec0eeb776c1e2170255ee1e042953545aa46abe8f4"
        );
    }

    #[test]
    fn shavs_and_sha3vs_procedure_multi_checkpoint_regression_vectors() {
        // Two consecutive 1000-iteration SHAVS §6.4 procedure regression checkpoints for SHA-256
        // (self-seeded, cross-verified against FIPS 180-4 reference implementations).
        let mut seed256: [u8; 32] = [
            0x69, 0x91, 0x16, 0x75, 0x80, 0x94, 0x27, 0x01, 0x2c, 0x94, 0x93, 0x34, 0x17, 0x63,
            0x21, 0x00, 0x69, 0x91, 0x16, 0x75, 0x80, 0x94, 0x27, 0x01, 0x2c, 0x94, 0x93, 0x34,
            0x17, 0x63, 0x21, 0x00,
        ];
        let expected_sha256 = [
            "c996be5f524873b0f309c10afec2b71f5f4e9eb5f0b54f18041fddc2deb64dc0",
            "b712698e9866048d66f62e22aa6f4df83d73edfbe2ee1963dce4b8d920b15324",
        ];
        for expected in expected_sha256 {
            let mut md = [seed256, seed256, seed256];
            for _ in 0..1000 {
                let mut h = Sha256Hasher::new();
                h.update(&md[0]);
                h.update(&md[1]);
                h.update(&md[2]);
                let nxt = h.finalize();
                md = [md[1], md[2], nxt];
            }
            seed256 = md[2];
            assert_eq!(Sha256Digest::from_bytes(seed256).to_hex(), expected);
        }

        // Two consecutive 1000-iteration SHAVS §6.4 procedure regression checkpoints for SHA-512
        // (self-seeded, cross-verified against FIPS 180-4 reference implementations).
        let mut seed512 = [0u8; 64];
        for (idx, slot) in seed512.iter_mut().enumerate() {
            *slot = u8::try_from(idx).unwrap_or(0);
        }
        let expected_sha512 = [
            "705eb05e5ead3dc93a48ae3cd520a4e55039d211c5c918b01acc9dc771a975e373db56450bd86669d91bc778d0ff787126d65a7c4488726d282ddec806e579a7",
            "6509b027d011a9040c8f5f950a03a9deded7394f4cc76dc19d8d41a42971903f7853def9853f2a2ac3fb44d3333fcc5e90d79ab785b6d2f8e334e51a9ec80dea",
        ];
        for expected in expected_sha512 {
            let mut md = [seed512, seed512, seed512];
            for _ in 0..1000 {
                let mut h = Sha512Hasher::new();
                h.update(&md[0]);
                h.update(&md[1]);
                h.update(&md[2]);
                let nxt = h.finalize();
                md = [md[1], md[2], nxt];
            }
            seed512 = md[2];
            assert_eq!(Sha512Digest::from_bytes(seed512).to_hex(), expected);
        }

        // Two consecutive 1000-iteration SHA3VS §6.2.3 procedure regression checkpoints for SHA3-512
        // (self-seeded, cross-verified against FIPS 202 reference implementations).
        let mut seed3 = [0u8; 64];
        for (idx, slot) in seed3.iter_mut().enumerate() {
            *slot = u8::try_from(idx).unwrap_or(0);
        }
        let expected_sha3 = [
            "02f6ddb90085c1b49d453884477f50264b8cfbaa52a8c8d82fe9aa1adc4704ecd13b03cf2c3779d2746084b9089cc4d23cb66b704dac16263c3603f3ad6914b6",
            "744feace4870ebc43fd4b585bee10752de228184bfc78c78227a4fc015c55cc6ef473661206ee284327f39b62eb1b67d12ee6c2cc886ea119f723607619330e9",
        ];
        for expected in expected_sha3 {
            let mut md = seed3;
            for _ in 0..1000 {
                md = *sha3_512(&md).as_bytes();
            }
            seed3 = md;
            assert_eq!(Sha3_512Digest::from_bytes(seed3).to_hex(), expected);
        }
    }
}
