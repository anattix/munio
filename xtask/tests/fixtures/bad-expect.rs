#![deny(clippy::expect_used)]

pub fn trigger_bad_expect(v: Option<u32>) -> u32 {
    v.expect("forbidden expect")
}
