//! Thin composition-root binary for the Munio CLI.

#![forbid(unsafe_code)]

use std::process::ExitCode;

fn main() -> ExitCode {
    ExitCode::from(munio_cli::run(&[]).code())
}
