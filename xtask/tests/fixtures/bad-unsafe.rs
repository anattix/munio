#![forbid(unsafe_code)]

pub fn trigger_bad_unsafe() -> u32 {
    unsafe { 1 }
}
