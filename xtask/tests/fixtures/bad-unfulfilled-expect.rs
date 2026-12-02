#![deny(unfulfilled_lint_expectations)]

#[expect(dead_code, reason = "intentionally unfulfilled fixture")]
pub fn trigger_unfulfilled_expect() -> u32 {
    42
}
