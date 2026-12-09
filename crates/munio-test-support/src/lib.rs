//! Shared deterministic property-test harness for Munio workspace tests.
//!
//! Provides a dependency-free `SplitMix64` PRNG and strict, fail-closed parsing for
//! `MUNIO_FUZZ_SEED` and `MUNIO_FUZZ_ITERATIONS` so unit and integration property targets across
//! crates stay reproducible, bounded, and consistent without duplicating configuration parsers.

#![forbid(unsafe_code)]

use std::env::VarError;
use std::fmt;

/// Default iteration budget when `MUNIO_FUZZ_ITERATIONS` is not set.
pub const DEFAULT_ITERATIONS: usize = 256;

/// Documented hard upper bound for `MUNIO_FUZZ_ITERATIONS` to prevent accidental unbounded runs.
pub const MAX_ITERATIONS: usize = 1_048_576;

/// Environment variable selecting the base 64-bit property-test seed (decimal or `0x`/`0X` hex).
pub const ENV_FUZZ_SEED: &str = "MUNIO_FUZZ_SEED";

/// Environment variable selecting the bounded iteration count (`1..=MAX_ITERATIONS`).
pub const ENV_FUZZ_ITERATIONS: &str = "MUNIO_FUZZ_ITERATIONS";

/// Typed failure returned when explicitly supplied property-test environment variables are invalid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PropConfigError {
    var_name: &'static str,
    detail: String,
}

impl PropConfigError {
    fn new(var_name: &'static str, detail: impl Into<String>) -> Self {
        Self {
            var_name,
            detail: detail.into(),
        }
    }

    /// Name of the environment variable that failed validation.
    #[must_use]
    pub const fn var_name(&self) -> &'static str {
        self.var_name
    }

    /// Human-readable validation failure detail.
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.detail
    }
}

impl fmt::Display for PropConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid {}: {}", self.var_name, self.detail)
    }
}

impl std::error::Error for PropConfigError {}

/// Parse a strict `MUNIO_FUZZ_SEED` value (unsigned decimal or `0x`/`0X`-prefixed hexadecimal).
///
/// Rejects empty values, leading/trailing whitespace, sign prefixes, non-digit characters, and
/// `u64` overflow rather than silently falling back to defaults.
pub fn parse_seed_str(raw: &str) -> Result<u64, PropConfigError> {
    if raw.is_empty() {
        return Err(PropConfigError::new(
            ENV_FUZZ_SEED,
            "value must not be empty (expected decimal u64 or 0x/0X hex)",
        ));
    }
    if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(PropConfigError::new(
                ENV_FUZZ_SEED,
                format!("malformed hexadecimal seed {raw:?}"),
            ));
        }
        return u64::from_str_radix(hex, 16).map_err(|err| {
            PropConfigError::new(
                ENV_FUZZ_SEED,
                format!("hexadecimal seed {raw:?} out of u64 range: {err}"),
            )
        });
    }
    if !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(PropConfigError::new(
            ENV_FUZZ_SEED,
            format!("expected unsigned decimal or 0x/0X hex u64, got {raw:?}"),
        ));
    }
    raw.parse::<u64>().map_err(|err| {
        PropConfigError::new(
            ENV_FUZZ_SEED,
            format!("decimal seed {raw:?} out of u64 range: {err}"),
        )
    })
}

/// Parse a strict `MUNIO_FUZZ_ITERATIONS` value within `1..=MAX_ITERATIONS`.
///
/// Rejects empty values, zero, values exceeding [`MAX_ITERATIONS`], sign prefixes, whitespace,
/// and non-decimal input rather than silently falling back to defaults.
pub fn parse_iterations_str(raw: &str) -> Result<usize, PropConfigError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(PropConfigError::new(
            ENV_FUZZ_ITERATIONS,
            format!("expected unsigned decimal integer in 1..={MAX_ITERATIONS}, got {raw:?}"),
        ));
    }
    let parsed = raw.parse::<usize>().map_err(|err| {
        PropConfigError::new(
            ENV_FUZZ_ITERATIONS,
            format!("iteration count {raw:?} out of range: {err}"),
        )
    })?;
    if parsed == 0 || parsed > MAX_ITERATIONS {
        return Err(PropConfigError::new(
            ENV_FUZZ_ITERATIONS,
            format!("iteration count {parsed} outside allowed range 1..={MAX_ITERATIONS}"),
        ));
    }
    Ok(parsed)
}

/// Resolved, validated seed and iteration budget for one bounded property-test target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PropRunConfig {
    /// Base seed resolved from `MUNIO_FUZZ_SEED` or the target's default seed.
    pub base_seed: u64,
    /// Target-specific salt XORed into `base_seed` to separate sibling targets.
    pub domain_salt: u64,
    /// Bounded iteration count resolved from `MUNIO_FUZZ_ITERATIONS` or [`DEFAULT_ITERATIONS`].
    pub iterations: usize,
}

impl PropRunConfig {
    /// Resolve configuration from optional raw environment strings (used by tests and `from_env`).
    pub fn from_optional_strs(
        raw_seed: Option<&str>,
        raw_iterations: Option<&str>,
        default_seed: u64,
        domain_salt: u64,
    ) -> Result<Self, PropConfigError> {
        let base_seed = match raw_seed {
            Some(raw) => parse_seed_str(raw)?,
            None => default_seed,
        };
        let iterations = match raw_iterations {
            Some(raw) => parse_iterations_str(raw)?,
            None => DEFAULT_ITERATIONS,
        };
        Ok(Self {
            base_seed,
            domain_salt,
            iterations,
        })
    }

    /// Resolve configuration from process environment variables (`MUNIO_FUZZ_SEED`,
    /// `MUNIO_FUZZ_ITERATIONS`), failing closed on any explicitly supplied invalid or non-UTF-8
    /// setting.
    pub fn from_env(default_seed: u64, domain_salt: u64) -> Result<Self, PropConfigError> {
        let raw_seed = match std::env::var(ENV_FUZZ_SEED) {
            Ok(value) => Some(value),
            Err(VarError::NotPresent) => None,
            Err(VarError::NotUnicode(_)) => {
                return Err(PropConfigError::new(
                    ENV_FUZZ_SEED,
                    "environment variable contains non-UTF-8 bytes",
                ));
            }
        };
        let raw_iterations = match std::env::var(ENV_FUZZ_ITERATIONS) {
            Ok(value) => Some(value),
            Err(VarError::NotPresent) => None,
            Err(VarError::NotUnicode(_)) => {
                return Err(PropConfigError::new(
                    ENV_FUZZ_ITERATIONS,
                    "environment variable contains non-UTF-8 bytes",
                ));
            }
        };
        Self::from_optional_strs(
            raw_seed.as_deref(),
            raw_iterations.as_deref(),
            default_seed,
            domain_salt,
        )
    }

    /// Effective per-target seed (`base_seed ^ domain_salt`).
    #[must_use]
    pub const fn effective_seed(self) -> u64 {
        self.base_seed ^ self.domain_salt
    }

    /// Construct a deterministic `SplitMix64` PRNG initialized to [`Self::effective_seed`].
    #[must_use]
    pub const fn rng(self) -> DeterministicRng {
        DeterministicRng::new(self.effective_seed())
    }

    /// Emit a single-line reproduction summary to stderr with the effective seed and budget.
    pub fn announce(self, target: &str) {
        eprintln!(
            "munio-prop-target target={target} base_seed=0x{:016x} salt=0x{:016x} effective_seed=0x{:016x} iterations={}",
            self.base_seed,
            self.domain_salt,
            self.effective_seed(),
            self.iterations,
        );
    }
}

/// Dependency-free deterministic `SplitMix64` PRNG for reproducible property tests.
#[derive(Debug, Clone)]
pub struct DeterministicRng {
    state: u64,
}

impl DeterministicRng {
    /// Initialize a generator from an explicit 64-bit seed.
    #[must_use]
    pub const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    /// Produce the next 64-bit pseudorandom word.
    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// Produce a value in `0..upper_exclusive` (or `0` when `upper_exclusive <= 1`).
    pub fn next_usize(&mut self, upper_exclusive: usize) -> usize {
        if upper_exclusive <= 1 {
            return 0;
        }
        let bound = u64::try_from(upper_exclusive).unwrap_or(u64::MAX);
        usize::try_from(self.next_u64() % bound).unwrap_or(0)
    }

    /// Produce a pseudorandom boolean.
    pub fn next_bool(&mut self) -> bool {
        (self.next_u64() & 1) == 1
    }

    /// Produce a pseudorandom byte.
    pub fn next_u8(&mut self) -> u8 {
        u8::try_from(self.next_u64() & 0xff).unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        DEFAULT_ITERATIONS, DeterministicRng, ENV_FUZZ_ITERATIONS, ENV_FUZZ_SEED, MAX_ITERATIONS,
        PropRunConfig, parse_iterations_str, parse_seed_str,
    };

    #[test]
    fn parse_seed_accepts_decimal_and_both_hex_prefixes_and_rejects_invalid() {
        assert_eq!(parse_seed_str("0"), Ok(0));
        assert_eq!(parse_seed_str("42"), Ok(42));
        assert_eq!(parse_seed_str("18446744073709551615"), Ok(u64::MAX));
        assert_eq!(parse_seed_str("0x0"), Ok(0));
        assert_eq!(parse_seed_str("0X0"), Ok(0));
        assert_eq!(
            parse_seed_str("0xdeadBEEF01234567"),
            Ok(0xdead_beef_0123_4567)
        );
        assert_eq!(
            parse_seed_str("0XDEADbeef01234567"),
            Ok(0xdead_beef_0123_4567)
        );
        assert_eq!(parse_seed_str("0xffffffffffffffff"), Ok(u64::MAX));
        assert_eq!(parse_seed_str("0XFFFFFFFFFFFFFFFF"), Ok(u64::MAX));

        for invalid in [
            "",
            " ",
            " 1",
            "1 ",
            "+1",
            "-1",
            "0x",
            "0X",
            "0x+1",
            "0X-1",
            "0x1_0",
            "0x1g",
            "18446744073709551616",
            "0x10000000000000000",
            "not-a-seed",
        ] {
            let err = parse_seed_str(invalid);
            assert!(err.is_err(), "expected {invalid:?} to fail seed parsing");
            if let Err(e) = err {
                assert_eq!(e.var_name(), ENV_FUZZ_SEED);
                assert!(!e.detail().is_empty());
                assert!(e.to_string().contains(ENV_FUZZ_SEED));
            }
        }
    }

    #[test]
    fn parse_iterations_enforces_positive_bounded_budget() {
        assert_eq!(parse_iterations_str("1"), Ok(1));
        assert_eq!(parse_iterations_str("256"), Ok(256));
        assert_eq!(parse_iterations_str("16384"), Ok(16_384));
        assert_eq!(
            parse_iterations_str(&MAX_ITERATIONS.to_string()),
            Ok(MAX_ITERATIONS)
        );

        let over_max = (MAX_ITERATIONS + 1).to_string();
        for invalid in [
            "",
            "0",
            " 1",
            "1 ",
            "+1",
            "-1",
            "0x10",
            "abc",
            over_max.as_str(),
            "999999999999999999999999999999",
        ] {
            let err = parse_iterations_str(invalid);
            assert!(
                err.is_err(),
                "expected {invalid:?} to fail iteration parsing"
            );
            if let Err(e) = err {
                assert_eq!(e.var_name(), ENV_FUZZ_ITERATIONS);
                assert!(!e.detail().is_empty());
                assert!(e.to_string().contains(ENV_FUZZ_ITERATIONS));
            }
        }
    }

    #[test]
    fn config_falls_back_only_when_unset_and_rng_is_deterministic() {
        let default_cfg = PropRunConfig::from_optional_strs(None, None, 0x1234, 0x05);
        assert_eq!(
            default_cfg,
            Ok(PropRunConfig {
                base_seed: 0x1234,
                domain_salt: 0x05,
                iterations: DEFAULT_ITERATIONS,
            })
        );
        if let Ok(cfg) = default_cfg {
            assert_eq!(cfg.effective_seed(), 0x1234 ^ 0x05);
            cfg.announce("unit_test_target");
            let mut a = cfg.rng();
            let mut b = DeterministicRng::new(0x1234 ^ 0x05);
            for _ in 0..32 {
                assert_eq!(a.next_u64(), b.next_u64());
                assert_eq!(a.next_usize(17), b.next_usize(17));
                assert_eq!(a.next_bool(), b.next_bool());
                assert_eq!(a.next_u8(), b.next_u8());
            }
            assert_eq!(a.next_usize(0), 0);
            assert_eq!(a.next_usize(1), 0);
        }

        let explicit_cfg = PropRunConfig::from_optional_strs(Some("0XCAFE"), Some("64"), 1, 2);
        assert_eq!(
            explicit_cfg,
            Ok(PropRunConfig {
                base_seed: 0xCAFE,
                domain_salt: 2,
                iterations: 64,
            })
        );

        assert!(PropRunConfig::from_optional_strs(Some("bad"), None, 1, 2).is_err());
        assert!(PropRunConfig::from_optional_strs(None, Some("0"), 1, 2).is_err());
    }

    #[test]
    fn splitmix64_known_vectors_and_error_details_are_exact() {
        let empty_err = parse_seed_str("");
        assert!(empty_err.is_err());
        if let Err(err) = empty_err {
            assert!(err.detail().contains("must not be empty"));
        }

        let mut rng_u64 = DeterministicRng::new(0);
        assert_eq!(
            [
                rng_u64.next_u64(),
                rng_u64.next_u64(),
                rng_u64.next_u64(),
                rng_u64.next_u64(),
            ],
            [
                0xe220_a839_7b1d_cdaf,
                0x6e78_9e6a_a1b9_65f4,
                0x06c4_5d18_8009_454f,
                0xf88b_b8a8_724c_81ec,
            ]
        );

        let mut rng_usize = DeterministicRng::new(0);
        assert_eq!(
            [
                rng_usize.next_usize(17),
                rng_usize.next_usize(17),
                rng_usize.next_usize(17),
                rng_usize.next_usize(17),
            ],
            [12, 12, 9, 2]
        );

        let mut rng_bool = DeterministicRng::new(0);
        assert_eq!(
            [
                rng_bool.next_bool(),
                rng_bool.next_bool(),
                rng_bool.next_bool(),
                rng_bool.next_bool(),
            ],
            [true, false, true, false]
        );

        let mut rng_u8 = DeterministicRng::new(0);
        assert_eq!(
            [
                rng_u8.next_u8(),
                rng_u8.next_u8(),
                rng_u8.next_u8(),
                rng_u8.next_u8(),
            ],
            [0xaf, 0xf4, 0x4f, 0xec]
        );
    }
}
