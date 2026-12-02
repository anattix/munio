#![deny(clippy::unwrap_used)]

pub fn trigger_bad_unwrap(v: Option<u32>) -> u32 {
    v.unwrap()
}
