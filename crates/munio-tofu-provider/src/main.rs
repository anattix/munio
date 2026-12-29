//! Thin composition-root binary for the native Rust Munio OpenTofu `tfplugin6` provider.

#![forbid(unsafe_code)]

use std::io::Write;
use std::process::ExitCode;

use munio_tofu_provider::handshake::PluginNetwork;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = munio_tofu_provider::run_with_io(
        &args,
        PluginNetwork::Tcp,
        "127.0.0.1:0",
        &|key| std::env::var(key).ok(),
        &mut |msg| {
            let _ = std::io::stdout().write_all(msg.as_bytes());
        },
    );
    ExitCode::from(code.code())
}
