//! Native Rust OpenTofu `tfplugin6` provider for the Munio public API.
//!
//! `munio-tofu-provider` implements the `go-plugin` 6-field AutoMTLS handshake, clean-room
//! Apache-2.0 protobuf wire framing and `DynamicValue` encoding, gRPC health state machine,
//! schema/secret-hygiene validation, and the full `tfplugin6` provider lifecycle strictly against
//! the Munio public API boundary (`munio-contracts` and `munio-crypto` only).
//!
//! # Example
//!
//! ```
//! use munio_tofu_provider::client::InMemoryPublicApiClient;
//! use munio_tofu_provider::provider::MunioTofuProvider;
//!
//! let provider = MunioTofuProvider::new(InMemoryPublicApiClient::new());
//! let schemas = provider.get_provider_schema();
//! assert_eq!(schemas.resource_schemas.len(), 8);
//! assert_eq!(schemas.data_source_schemas.len(), 4);
//! ```

#![forbid(unsafe_code)]

use munio_contracts::ids::MunioExitCode;

pub mod client;
pub mod error;
pub mod handshake;
pub mod protocol;
pub mod provider;
pub mod schema;

use crate::handshake::{
    HandshakeEnv, HandshakeLine, PLUGIN_CLIENT_CERT_ENV, PLUGIN_DISABLE_TLS_ENV,
    PLUGIN_PROTOCOL_VERSIONS_ENV, PluginNetwork, TF_PLUGIN_MAGIC_COOKIE_KEY,
    TF_PLUGIN_PROTOCOL_MAJOR, TF_PLUGIN_PROTOCOL_MINOR,
};

/// Execute the `terraform-provider-munio` process entry point using injected CLI arguments,
/// plugin bind parameters, environment lookup, and output sink (testable without spawning
/// processes or mutating global environment).
#[must_use]
pub fn run_with_io(
    args: &[String],
    network: PluginNetwork,
    listen_addr: &str,
    env_lookup: &dyn Fn(&str) -> Option<String>,
    write_out: &mut dyn FnMut(&str),
) -> MunioExitCode {
    if let Some(first) = args.first() {
        match first.as_str() {
            "--version" => {
                write_out(&format!(
                    "terraform-provider-munio {} (tfplugin{}.{})\n",
                    env!("CARGO_PKG_VERSION"),
                    TF_PLUGIN_PROTOCOL_MAJOR,
                    TF_PLUGIN_PROTOCOL_MINOR
                ));
                return MunioExitCode::Ok;
            }
            "--handshake-check" => {
                // Validate environment handshake requirements and emit deterministic status.
            }
            _ => {
                write_out(
                    "unsupported argument; launch via OpenTofu plugin protocol or --version\n",
                );
                return MunioExitCode::UsageError;
            }
        }
    }

    let disable_tls_requested = env_lookup(PLUGIN_DISABLE_TLS_ENV)
        .is_some_and(|v| !v.trim().is_empty() && v.trim() != "0" && v.trim() != "false");
    let env = HandshakeEnv {
        magic_cookie: env_lookup(TF_PLUGIN_MAGIC_COOKIE_KEY),
        client_cert_pem: env_lookup(PLUGIN_CLIENT_CERT_ENV),
        protocol_versions: env_lookup(PLUGIN_PROTOCOL_VERSIONS_ENV),
        disable_tls_requested,
    };

    let negotiated = match env.validate() {
        Ok(ok) => ok,
        Err(err) => {
            write_out(&format!("{err}\n"));
            return MunioExitCode::PolicyRefused;
        }
    };

    // Emit the canonical 6-field AutoMTLS handshake line bound to the negotiated certificate DER.
    let line = match HandshakeLine::new(network, listen_addr, negotiated.client_cert_der)
        .and_then(|l| l.format_line())
    {
        Ok(formatted) => formatted,
        Err(err) => {
            write_out(&format!("{err}\n"));
            return MunioExitCode::GeneralError;
        }
    };
    write_out(&format!("{line}\n"));
    MunioExitCode::Ok
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handshake::{TF_PLUGIN_MAGIC_COOKIE_VALUE, encode_raw_std_base64};

    fn sample_cert_pem() -> String {
        let raw = encode_raw_std_base64(&[0x30u8; 36]);
        format!("-----BEGIN CERTIFICATE-----\n{raw}\n-----END CERTIFICATE-----\n")
    }

    fn lookup_env(pairs: &[(&str, &str)], key: &str) -> Option<String> {
        pairs
            .iter()
            .find(|(k, _)| *k == key)
            .map(|(_, v)| (*v).to_owned())
    }

    #[test]
    fn cli_entry_point_handles_version_handshake_and_refusals() {
        let mut out = String::new();
        let code = run_with_io(
            &["--version".to_owned()],
            PluginNetwork::Tcp,
            "127.0.0.1:0",
            &|_| None,
            &mut |s| out.push_str(s),
        );
        assert_eq!(code, MunioExitCode::Ok);
        assert!(out.contains("terraform-provider-munio"));
        assert!(out.contains("tfplugin6.10"));

        let mut bad_arg_out = String::new();
        assert_eq!(
            run_with_io(
                &["--unknown".to_owned()],
                PluginNetwork::Tcp,
                "127.0.0.1:0",
                &|_| None,
                &mut |s| bad_arg_out.push_str(s),
            ),
            MunioExitCode::UsageError
        );
        assert!(bad_arg_out.contains("unsupported argument"));

        // Missing cookie / cert fails closed with PolicyRefused.
        let mut refuse_out = String::new();
        assert_eq!(
            run_with_io(
                &[],
                PluginNetwork::Tcp,
                "127.0.0.1:0",
                &|_| None,
                &mut |s| refuse_out.push_str(s),
            ),
            MunioExitCode::PolicyRefused
        );
        assert!(!refuse_out.is_empty());

        // Disabling plugin TLS fails closed even with valid cookie and cert.
        let pem = sample_cert_pem();
        let tls_pairs = [
            (TF_PLUGIN_MAGIC_COOKIE_KEY, TF_PLUGIN_MAGIC_COOKIE_VALUE),
            (PLUGIN_CLIENT_CERT_ENV, pem.as_str()),
            (PLUGIN_PROTOCOL_VERSIONS_ENV, "6"),
            (PLUGIN_DISABLE_TLS_ENV, "1"),
        ];
        let mut tls_out = String::new();
        assert_eq!(
            run_with_io(
                &["--handshake-check".to_owned()],
                PluginNetwork::Tcp,
                "127.0.0.1:0",
                &|k| lookup_env(&tls_pairs, k),
                &mut |s| tls_out.push_str(s),
            ),
            MunioExitCode::PolicyRefused
        );
        assert!(tls_out.contains("TLS"));

        // Blank or "0" disable_tls is not treated as disabling TLS.
        let zero_pairs = [
            (TF_PLUGIN_MAGIC_COOKIE_KEY, TF_PLUGIN_MAGIC_COOKIE_VALUE),
            (PLUGIN_CLIENT_CERT_ENV, pem.as_str()),
            (PLUGIN_PROTOCOL_VERSIONS_ENV, "6"),
            (PLUGIN_DISABLE_TLS_ENV, "0"),
        ];
        let mut zero_out = String::new();
        assert_eq!(
            run_with_io(
                &[],
                PluginNetwork::Tcp,
                "127.0.0.1:0",
                &|k| lookup_env(&zero_pairs, k),
                &mut |s| zero_out.push_str(s),
            ),
            MunioExitCode::Ok
        );
        assert!(HandshakeLine::parse_line(&zero_out).is_ok());

        let blank_pairs = [
            (TF_PLUGIN_MAGIC_COOKIE_KEY, TF_PLUGIN_MAGIC_COOKIE_VALUE),
            (PLUGIN_CLIENT_CERT_ENV, pem.as_str()),
            (PLUGIN_PROTOCOL_VERSIONS_ENV, "6"),
            (PLUGIN_DISABLE_TLS_ENV, "   "),
        ];
        let mut blank_out = String::new();
        assert_eq!(
            run_with_io(
                &[],
                PluginNetwork::Tcp,
                "127.0.0.1:0",
                &|k| lookup_env(&blank_pairs, k),
                &mut |s| blank_out.push_str(s),
            ),
            MunioExitCode::Ok
        );
        assert!(HandshakeLine::parse_line(&blank_out).is_ok());

        // Invalid listen address surfaces GeneralError cleanly.
        let bad_addr_pairs = [
            (TF_PLUGIN_MAGIC_COOKIE_KEY, TF_PLUGIN_MAGIC_COOKIE_VALUE),
            (PLUGIN_CLIENT_CERT_ENV, pem.as_str()),
            (PLUGIN_PROTOCOL_VERSIONS_ENV, "6"),
        ];
        let mut bad_addr_out = String::new();
        assert_eq!(
            run_with_io(
                &[],
                PluginNetwork::Tcp,
                "127.0.0.1:0|injected",
                &|k| lookup_env(&bad_addr_pairs, k),
                &mut |s| bad_addr_out.push_str(s),
            ),
            MunioExitCode::GeneralError
        );
        assert!(!bad_addr_out.is_empty());

        // Valid handshake emits a parseable 6-field AutoMTLS line.
        let ok_pairs = [
            (TF_PLUGIN_MAGIC_COOKIE_KEY, TF_PLUGIN_MAGIC_COOKIE_VALUE),
            (PLUGIN_CLIENT_CERT_ENV, pem.as_str()),
            (PLUGIN_PROTOCOL_VERSIONS_ENV, "5,6"),
            (PLUGIN_DISABLE_TLS_ENV, "false"),
        ];
        let mut ok_out = String::new();
        assert_eq!(
            run_with_io(
                &[],
                PluginNetwork::Tcp,
                "127.0.0.1:0",
                &|k| lookup_env(&ok_pairs, k),
                &mut |s| ok_out.push_str(s),
            ),
            MunioExitCode::Ok
        );
        let parsed = HandshakeLine::parse_line(&ok_out);
        assert!(parsed.is_ok());
    }
}
