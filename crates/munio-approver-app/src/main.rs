//! Thin composition-root binary for the isolated Munio approver and freshness-anchor host.

#![forbid(unsafe_code)]

use std::process::ExitCode;

fn main() -> ExitCode {
    ExitCode::from(munio_approver_app::run().code())
}
