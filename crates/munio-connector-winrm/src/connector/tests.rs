use std::cell::Cell;
use std::rc::Rc;

use munio_approver_verify::subject::ImpactClass;
use munio_crypto::digest::try_sha512;

use super::*;
use crate::WSMAN_SOAP_CONTENT_TYPE;
use crate::auth::{ClientCertBinding, KerberosSpnegoConfig};
use crate::psrp::MAX_PSRP_FRAGMENT_BYTES;
use crate::transport::ServerCertBindingMaterial;
use crate::wsman::WSMAN_FAULT_CODE_OPERATION_TIMEDOUT;
use crate::xml::parse_document;

const SOAP_NS: &str = "http://www.w3.org/2003/05/soap-envelope";
const WSA_NS: &str = "http://schemas.xmlsoap.org/ws/2004/08/addressing";
const WSMAN_NS: &str = "http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd";
const RSP_NS: &str = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell";
const FAULT_NS: &str = "http://schemas.microsoft.com/wbem/wsman/1/wsmanfault";

// Valid DER GSS-API SPNEGO client NegTokenInit (mechTypes=[KRB5_OID]).
const VALID_CLIENT_SPNEGO_HDR: &str = "Negotiate YBsGBisGAQUFAqARMA+gDTALBgkqhkiG9xIBAgI=";
// Valid DER SPNEGO NegTokenResp accept-completed carrying a GSS-API Kerberos 5 AP-REP token:
// 0xA1 0x1D 0x30 0x1B 0xA0 0x03 0x0A 0x01 0x00 0xA2 0x14 0x04 0x12
//   0x60 0x10 0x06 0x09 <KRB5 OID> 0x02 0x00 0x6F 0x01 0x00.
const VALID_SERVER_SPNEGO_COMPLETE: &str = "Negotiate oR0wG6ADCgEAohQEEmAQBgkqhkiG9xIBAgICAG8BAA==";
// Valid DER SPNEGO NegTokenResp accept-completed without responseToken (valid only on
// subsequent completion rounds after an earlier server reply, rejected on first HTTP 200):
// 0xA1 0x07 0x30 0x05 0xA0 0x03 0x0A 0x01 0x00.
const VALID_SERVER_SPNEGO_COMPLETE_NO_TOKEN: &str = "Negotiate oQcwBaADCgEA";
// Valid DER SPNEGO NegTokenResp accept-incomplete: 0xA1 0x07 0x30 0x05 0xA0 0x03 0x0A 0x01 0x01.
const VALID_SERVER_SPNEGO_CONTINUE: &str = "Negotiate oQcwBaADCgEB";
// Valid DER SPNEGO NegTokenResp reject: 0xA1 0x07 0x30 0x05 0xA0 0x03 0x0A 0x01 0x02.
const VALID_SERVER_SPNEGO_REJECT: &str = "Negotiate oQcwBaADCgEC";
// Valid DER SPNEGO NegTokenResp request-mic: 0xA1 0x07 0x30 0x05 0xA0 0x03 0x0A 0x01 0x03.
const VALID_SERVER_SPNEGO_REQUEST_MIC: &str = "Negotiate oQcwBaADCgED";

fn der_tlv(tag: u8, val: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if val.len() < 128 {
        out.push(u8::try_from(val.len()).unwrap_or(0));
    } else if val.len() <= 0xFF {
        out.push(0x81);
        out.push(u8::try_from(val.len()).unwrap_or(0));
    } else {
        out.push(0x82);
        let len_u16 = u16::try_from(val.len()).unwrap_or(0);
        out.extend_from_slice(&len_u16.to_be_bytes());
    }
    out.extend_from_slice(val);
    out
}

fn test_server_cert_der() -> Vec<u8> {
    // Minimal RFC 5280 v3 X.509 certificate signed with sha256WithRSAEncryption.
    let oid_sha256_rsa: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B];
    let mut alg_inner = der_tlv(0x06, oid_sha256_rsa);
    alg_inner.extend_from_slice(&der_tlv(0x05, &[]));
    let alg_id = der_tlv(0x30, &alg_inner);
    let mut tbs_inner = der_tlv(0xA0, &der_tlv(0x02, &[0x02]));
    tbs_inner.extend_from_slice(&der_tlv(0x02, &[0x01]));
    tbs_inner.extend_from_slice(&alg_id);
    tbs_inner.extend_from_slice(&der_tlv(0x04, b"munio-unit-test-winrm-server-leaf-der-v1"));
    let mut cert_inner = der_tlv(0x30, &tbs_inner);
    cert_inner.extend_from_slice(&alg_id);
    cert_inner.extend_from_slice(&der_tlv(0x03, &[0x00, 0x01, 0x02]));
    der_tlv(0x30, &cert_inner)
}

fn test_server_cert_pin() -> Result<Sha512Digest, WinRmError> {
    try_sha512(&test_server_cert_der()).map_err(|_| WinRmError::Transport("sha512 failed"))
}

fn test_live_obs(pin: Sha512Digest) -> WinRmTransportObservation {
    WinRmTransportObservation {
        tls_version: munio_execution::TlsVersion::Tls13,
        tls_named_group: String::from("X25519MLKEM768"),
        server_cert_sha512: Some(pin),
        server_cert_binding: Some(ServerCertBindingMaterial::Der {
            cert_der: test_server_cert_der(),
        }),
        server_chain_verified: true,
        server_hostname_verified_for: Some(String::from("win01.corp.example")),
        client_cert_sha512: None,
        client_issuer_sha512: None,
        tls12_cipher_suite: None,
        tls12_renegotiation_disabled: None,
        tls12_extended_master_secret: None,
    }
}

fn http_raw_resp(
    status: u16,
    www_auth: Option<&str>,
    content_type: Option<&str>,
    body: &[u8],
) -> Vec<u8> {
    let reason = match status {
        200 => "OK",
        401 => "Unauthorized",
        403 => "Forbidden",
        500 => "Internal Server Error",
        _ => "Status",
    };
    let mut head = format!("HTTP/1.1 {status} {reason}\r\n");
    if let Some(wa) = www_auth {
        head.push_str("WWW-Authenticate: ");
        head.push_str(wa);
        head.push_str("\r\n");
    }
    if let Some(ct) = content_type {
        head.push_str("Content-Type: ");
        head.push_str(ct);
        head.push_str("\r\n");
    }
    head.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
    let mut raw = head.into_bytes();
    raw.extend_from_slice(body);
    raw
}

fn bound_json(
    command: &str,
    target_id: &str,
    step_id: &str,
    plan_digest_hex: &str,
    invocation_nonce: &str,
    extra: &[(&str, JsonValue)],
) -> Result<String, WinRmError> {
    let mut map = BTreeMap::new();
    map.insert(
        String::from("command"),
        JsonValue::String(command.to_owned()),
    );
    map.insert(
        String::from("invocation_nonce"),
        JsonValue::String(invocation_nonce.to_owned()),
    );
    map.insert(
        String::from("plan_digest"),
        JsonValue::String(plan_digest_hex.to_owned()),
    );
    map.insert(
        String::from("step_id"),
        JsonValue::String(step_id.to_owned()),
    );
    map.insert(
        String::from("target_id"),
        JsonValue::String(target_id.to_owned()),
    );
    for (k, v) in extra {
        map.insert((*k).to_owned(), v.clone());
    }
    JsonValue::Object(map)
        .to_canonical_string()
        .map_err(|_| WinRmError::Validation("failed to serialize canonical bound JSON"))
}

fn wrap_soap(body_inner: &str) -> String {
    format!(
        "<s:Envelope xmlns:s=\"{SOAP_NS}\" xmlns:a=\"{WSA_NS}\" xmlns:w=\"{WSMAN_NS}\" xmlns:rsp=\"{RSP_NS}\" xmlns:f=\"{FAULT_NS}\">\
<s:Header><a:Action>__RESPONSE_ACTION__</a:Action><a:RelatesTo>__RELATES_TO__</a:RelatesTo></s:Header>\
<s:Body>{body_inner}</s:Body></s:Envelope>"
    )
}

#[test]
fn config_validation_timeouts_and_debug_redaction() -> Result<(), Box<dyn std::error::Error>> {
    let ep = WinRmEndpoint::parse("win01.corp.example:5986")?;
    let krb = WinRmAuthMechanism::KerberosSpnego(KerberosSpnegoConfig {
        service_principal: String::from("HTTP/win01.corp.example"),
        realm: String::from("CORP.EXAMPLE"),
        require_channel_binding: true,
        require_mutual_auth: true,
    });
    assert!(
        WinRmConnectorConfig::new(
            ep.clone(),
            krb.clone(),
            JeaEndpointPolicy::default_powershell(),
            1024,
            0,
            SecretBytes::from_array([1u8; 32]),
        )
        .is_err()
    );
    assert!(
        WinRmConnectorConfig::new(
            ep.clone(),
            krb.clone(),
            JeaEndpointPolicy::default_powershell(),
            1024,
            MAX_RECEIVE_ROUNDS_CEILING + 1,
            SecretBytes::from_array([1u8; 32]),
        )
        .is_err()
    );
    assert!(
        WinRmConnectorConfig::new(
            ep.clone(),
            krb.clone(),
            JeaEndpointPolicy::default_powershell(),
            1024,
            DEFAULT_MAX_RECEIVE_ROUNDS,
            SecretBytes::from_array([0u8; 32]),
        )
        .is_err()
    );
    assert!(
        WinRmConnectorConfig::new(
            ep.clone(),
            WinRmAuthMechanism::Ntlm,
            JeaEndpointPolicy::default_powershell(),
            1024,
            DEFAULT_MAX_RECEIVE_ROUNDS,
            SecretBytes::from_array([1u8; 32]),
        )
        .is_err()
    );

    let seed = [0xA5u8; 32];
    let mk_cfg = || {
        WinRmConnectorConfig::new(
            ep.clone(),
            krb.clone(),
            JeaEndpointPolicy::default_powershell(),
            MAX_PSRP_FRAGMENT_BYTES,
            DEFAULT_MAX_RECEIVE_ROUNDS,
            SecretBytes::from_array(seed),
        )
    };
    let cfg = mk_cfg()?;
    assert_eq!(cfg.endpoint(), &ep);
    assert_eq!(cfg.auth_mechanism(), &krb);
    assert_eq!(cfg.jea_policy(), &JeaEndpointPolicy::default_powershell());
    assert_eq!(cfg.max_fragment_bytes(), MAX_PSRP_FRAGMENT_BYTES);
    assert_eq!(cfg.max_receive_rounds(), DEFAULT_MAX_RECEIVE_ROUNDS);
    assert_eq!(cfg.connect_timeout_secs(), DEFAULT_CONNECT_TIMEOUT_SECS);
    assert_eq!(
        cfg.operation_timeout_secs(),
        DEFAULT_WSMAN_OPERATION_TIMEOUT_SECS
    );
    assert_eq!(
        cfg.receive_wall_budget_secs(),
        DEFAULT_RECEIVE_WALL_BUDGET_SECS
    );

    // Debug redacts nonce_seed completely.
    let dbg = format!("{cfg:?}");
    assert!(dbg.contains("[REDACTED]"));
    assert!(dbg.contains("connect_timeout_secs"));
    assert!(!dbg.contains("165"));
    assert!(!dbg.contains("0xa5"));

    // Connect timeout, operation timeout, and wall-budget builder bounds.
    assert!(mk_cfg()?.with_connect_timeout_secs(0).is_err());
    assert!(
        mk_cfg()?
            .with_connect_timeout_secs(MAX_CONNECT_TIMEOUT_SECS + 1)
            .is_err()
    );
    let cfg_c1 = mk_cfg()?.with_connect_timeout_secs(1)?;
    assert_eq!(cfg_c1.connect_timeout_secs(), 1);
    let cfg_cmax = mk_cfg()?.with_connect_timeout_secs(MAX_CONNECT_TIMEOUT_SECS)?;
    assert_eq!(cfg_cmax.connect_timeout_secs(), MAX_CONNECT_TIMEOUT_SECS);

    assert!(mk_cfg()?.with_operation_timeout_secs(0).is_err());
    assert!(
        mk_cfg()?
            .with_operation_timeout_secs(MAX_WSMAN_OPERATION_TIMEOUT_SECS + 1)
            .is_err()
    );
    let cfg_t1 = mk_cfg()?.with_operation_timeout_secs(1)?;
    assert_eq!(cfg_t1.operation_timeout_secs(), 1);
    let cfg_tmax = mk_cfg()?.with_operation_timeout_secs(MAX_WSMAN_OPERATION_TIMEOUT_SECS)?;
    assert_eq!(
        cfg_tmax.operation_timeout_secs(),
        MAX_WSMAN_OPERATION_TIMEOUT_SECS
    );

    assert!(mk_cfg()?.with_receive_wall_budget_secs(0).is_err());
    assert!(
        mk_cfg()?
            .with_receive_wall_budget_secs(MAX_RECEIVE_WALL_BUDGET_SECS + 1)
            .is_err()
    );
    let cfg_b1 = mk_cfg()?.with_receive_wall_budget_secs(1)?;
    assert_eq!(cfg_b1.receive_wall_budget_secs(), 1);
    let cfg_bmax = cfg.with_receive_wall_budget_secs(MAX_RECEIVE_WALL_BUDGET_SECS)?;
    assert_eq!(
        cfg_bmax.receive_wall_budget_secs(),
        MAX_RECEIVE_WALL_BUDGET_SECS
    );

    // Helpers: entropy validation and wall-clock deadline / timeout clamping boundaries.
    assert!(validate_instance_entropy([0u8; 32]).is_err());
    let mut non_zero = [0u8; 32];
    non_zero[31] = 1;
    assert_eq!(validate_instance_entropy(non_zero)?.as_bytes(), &non_zero);

    let base = Instant::now();
    let deadline = base + Duration::from_secs(10);
    // Sub-second remaining rounds up to 1s; mid remaining clamps configured_secs;
    // large remaining stays capped at configured_secs.
    assert_eq!(
        remaining_receive_timeout_secs(base + Duration::from_millis(9_500), deadline, 45)?,
        1
    );
    assert_eq!(
        remaining_receive_timeout_secs(base + Duration::from_secs(3), deadline, 45)?,
        7
    );
    assert_eq!(
        remaining_receive_timeout_secs(base, base + Duration::from_secs(120), 45)?,
        45
    );
    assert!(remaining_receive_timeout_secs(deadline, deadline, 45).is_err());
    assert!(
        remaining_receive_timeout_secs(deadline + Duration::from_secs(1), deadline, 45).is_err()
    );
    assert!(ensure_within_deadline(base + Duration::from_secs(9), deadline).is_ok());
    assert!(ensure_within_deadline(deadline, deadline).is_err());
    assert!(ensure_within_deadline(deadline + Duration::from_secs(1), deadline).is_err());
    assert!(ensure_within_connect_deadline(base + Duration::from_secs(9), deadline).is_ok());
    assert!(ensure_within_connect_deadline(deadline, deadline).is_err());
    assert!(ensure_within_connect_deadline(deadline + Duration::from_secs(1), deadline).is_err());
    Ok(())
}

#[test]
fn typed_command_clixml_schema_version_gating_and_psrp_escaping()
-> Result<(), Box<dyn std::error::Error>> {
    let valid_input = AgentlessStepInput {
        target_id: String::from("target-win-01"),
        step_id: String::from("step-patch-01"),
        impact_class: ImpactClass::StandardChange,
        plan_digest: Sha512Digest::from_bytes([0x42; 64]),
        sealed_refs: None,
    };
    let valid_nonce = "a1".repeat(32);
    for cmd in [
        TypedWinRmCommand::InvokeStep,
        TypedWinRmCommand::VerifyPostcondition,
        TypedWinRmCommand::ProbeBootIdentity,
    ] {
        let xml_23 = cmd.encode_create_pipeline_clixml(&valid_input, (2, 3), &valid_nonce)?;
        assert!(parse_document(xml_23.as_bytes()).is_ok());
        assert!(xml_23.contains(cmd.cmdlet_name()));
        assert!(xml_23.contains("<B N=\"IsScript\">false</B>"));
        assert!(xml_23.contains("<S N=\"N\">PayloadJson</S>"));
        assert!(xml_23.contains(&valid_nonce));
        assert!(xml_23.contains("N=\"HostInfo\""));
        assert!(xml_23.contains("N=\"ApartmentState\""));
        assert!(xml_23.contains("N=\"MergeInformation\""));
        assert!(!xml_23.contains("<TN"));

        let xml_24 = cmd.encode_create_pipeline_clixml(&valid_input, (2, 4), &valid_nonce)?;
        assert!(parse_document(xml_24.as_bytes()).is_ok());
        assert!(xml_24.contains("N=\"MergeInformation\""));

        assert!(
            cmd.encode_create_pipeline_clixml(&valid_input, (2, 2), &valid_nonce)
                .is_err()
        );
    }

    // Non-hex or wrong-length invocation_nonce fails closed.
    assert!(
        TypedWinRmCommand::InvokeStep
            .encode_create_pipeline_clixml(&valid_input, (2, 3), "short")
            .is_err()
    );
    assert!(
        TypedWinRmCommand::InvokeStep
            .encode_create_pipeline_clixml(&valid_input, (2, 3), &"A1".repeat(32))
            .is_err()
    );

    // Canonical identifier containing literal `_x0041_` sequence is PSRP-escaped cleanly.
    let mut tricky = valid_input.clone();
    tricky.step_id = String::from("step_x0041_literal");
    let xml_tricky = TypedWinRmCommand::InvokeStep.encode_create_pipeline_clixml(
        &tricky,
        (2, 3),
        &valid_nonce,
    )?;
    assert!(xml_tricky.contains("step_x005F_x0041_literal"));

    let mut bad_target = valid_input.clone();
    bad_target.target_id = String::from("bad;whoami");
    assert!(
        TypedWinRmCommand::InvokeStep
            .encode_create_pipeline_clixml(&bad_target, (2, 3), &valid_nonce)
            .is_err()
    );

    let mut bad_action = valid_input;
    bad_action.step_id = String::from("bad step");
    assert!(
        TypedWinRmCommand::InvokeStep
            .encode_create_pipeline_clixml(&bad_action, (2, 3), &valid_nonce)
            .is_err()
    );
    Ok(())
}

#[test]
fn structured_output_parsers_validate_status_and_digests_strictly()
-> Result<(), Box<dyn std::error::Error>> {
    let digest = Sha512Digest::from_bytes([0x5A; 64]);
    let hex = digest.to_hex();
    let plan_digest = Sha512Digest::from_bytes([0x19; 64]);
    let plan_hex = plan_digest.to_hex();
    let nonce = "b2".repeat(32);
    let input = AgentlessStepInput {
        target_id: String::from("target-win-01"),
        step_id: String::from("step-parse-01"),
        impact_class: ImpactClass::StandardChange,
        plan_digest,
        sealed_refs: None,
    };
    let exp_exec = ExpectedOutputBinding {
        command: TypedWinRmCommand::InvokeStep.cmdlet_name(),
        target_id: &input.target_id,
        step_id: &input.step_id,
        plan_digest_hex: plan_hex.clone(),
        invocation_nonce: &nonce,
    };
    let exp_post = ExpectedOutputBinding {
        command: TypedWinRmCommand::VerifyPostcondition.cmdlet_name(),
        target_id: &input.target_id,
        step_id: &input.step_id,
        plan_digest_hex: plan_hex.clone(),
        invocation_nonce: &nonce,
    };
    let exp_boot = ExpectedOutputBinding {
        command: TypedWinRmCommand::ProbeBootIdentity.cmdlet_name(),
        target_id: &input.target_id,
        step_id: &input.step_id,
        plan_digest_hex: plan_hex.clone(),
        invocation_nonce: &nonce,
    };

    let applied_json = bound_json(
        "Munio-InvokeTypedStep",
        "target-win-01",
        "step-parse-01",
        &plan_hex,
        &nonce,
        &[
            ("evidence_digest", JsonValue::String(hex.clone())),
            ("status", JsonValue::String(String::from("applied"))),
        ],
    )?;
    assert_eq!(
        parse_execute_step_output(&[applied_json], &exp_exec),
        Ok(ConnectorStepResult::Applied {
            evidence_digest: digest
        })
    );
    let reboot_json = bound_json(
        "Munio-InvokeTypedStep",
        "target-win-01",
        "step-parse-01",
        &plan_hex,
        &nonce,
        &[
            ("pre_reboot_boot_digest", JsonValue::String(hex.clone())),
            ("status", JsonValue::String(String::from("reboot_required"))),
        ],
    )?;
    assert_eq!(
        parse_execute_step_output(&[reboot_json], &exp_exec),
        Ok(ConnectorStepResult::RebootRequired {
            pre_reboot_boot_digest: digest
        })
    );
    let failed_json = bound_json(
        "Munio-InvokeTypedStep",
        "target-win-01",
        "step-parse-01",
        &plan_hex,
        &nonce,
        &[("status", JsonValue::String(String::from("failed")))],
    )?;
    assert_eq!(
        parse_execute_step_output(&[failed_json], &exp_exec),
        Ok(ConnectorStepResult::Failed)
    );
    assert!(parse_execute_step_output(&[], &exp_exec).is_err());
    assert!(parse_execute_step_output(&[String::from("not json")], &exp_exec).is_err());
    assert!(parse_execute_step_output(&[String::from("{}")], &exp_exec).is_err());
    assert!(
        parse_execute_step_output(
            &[bound_json(
                "Munio-InvokeTypedStep",
                "target-win-01",
                "step-parse-01",
                &plan_hex,
                &nonce,
                &[("status", JsonValue::String(String::from("applied")))],
            )?],
            &exp_exec,
        )
        .is_err()
    );
    assert!(
        parse_execute_step_output(
            &[bound_json(
                "Munio-InvokeTypedStep",
                "target-win-01",
                "step-parse-01",
                &plan_hex,
                &nonce,
                &[("status", JsonValue::String(String::from("unknown")))],
            )?],
            &exp_exec,
        )
        .is_err()
    );
    assert!(parse_execute_step_output(&[String::from("[]")], &exp_exec).is_err());
    assert!(
        parse_execute_step_output(
            &[bound_json(
                "Munio-InvokeTypedStep",
                "target-win-01",
                "step-parse-01",
                &plan_hex,
                &nonce,
                &[
                    (
                        "evidence_digest",
                        JsonValue::String(String::from("not-hex"))
                    ),
                    ("status", JsonValue::String(String::from("applied"))),
                ],
            )?],
            &exp_exec,
        )
        .is_err()
    );

    // Tampering ANY of the 5 invocation-binding fields fails closed with Integrity.
    for bad_binding in [
        bound_json(
            "Munio-VerifyPostcondition",
            "target-win-01",
            "step-parse-01",
            &plan_hex,
            &nonce,
            &[("status", JsonValue::String(String::from("failed")))],
        )?,
        bound_json(
            "Munio-InvokeTypedStep",
            "target-win-99",
            "step-parse-01",
            &plan_hex,
            &nonce,
            &[("status", JsonValue::String(String::from("failed")))],
        )?,
        bound_json(
            "Munio-InvokeTypedStep",
            "target-win-01",
            "step-other",
            &plan_hex,
            &nonce,
            &[("status", JsonValue::String(String::from("failed")))],
        )?,
        bound_json(
            "Munio-InvokeTypedStep",
            "target-win-01",
            "step-parse-01",
            &Sha512Digest::from_bytes([0x99; 64]).to_hex(),
            &nonce,
            &[("status", JsonValue::String(String::from("failed")))],
        )?,
        bound_json(
            "Munio-InvokeTypedStep",
            "target-win-01",
            "step-parse-01",
            &plan_hex,
            &"c3".repeat(32),
            &[("status", JsonValue::String(String::from("failed")))],
        )?,
    ] {
        assert!(matches!(
            parse_execute_step_output(&[bad_binding], &exp_exec),
            Err(WinRmError::Integrity(_))
        ));
    }

    assert_eq!(
        parse_postcondition_output(
            &[bound_json(
                "Munio-VerifyPostcondition",
                "target-win-01",
                "step-parse-01",
                &plan_hex,
                &nonce,
                &[
                    ("evidence_digest", JsonValue::String(hex.clone())),
                    ("status", JsonValue::String(String::from("verified"))),
                ],
            )?],
            &exp_post,
        ),
        Ok(PostconditionResult::Verified {
            evidence_digest: digest
        })
    );
    assert_eq!(
        parse_postcondition_output(
            &[bound_json(
                "Munio-VerifyPostcondition",
                "target-win-01",
                "step-parse-01",
                &plan_hex,
                &nonce,
                &[("status", JsonValue::String(String::from("failed")))],
            )?],
            &exp_post,
        ),
        Ok(PostconditionResult::Failed)
    );
    assert!(parse_postcondition_output(&[String::from("{}")], &exp_post).is_err());
    assert!(
        parse_postcondition_output(
            &[bound_json(
                "Munio-VerifyPostcondition",
                "target-win-01",
                "step-parse-01",
                &plan_hex,
                &nonce,
                &[("status", JsonValue::String(String::from("other")))],
            )?],
            &exp_post,
        )
        .is_err()
    );

    assert_eq!(
        parse_boot_probe_output(
            &[bound_json(
                "Munio-ProbeBootIdentity",
                "target-win-01",
                "step-parse-01",
                &plan_hex,
                &nonce,
                &[
                    ("boot_digest", JsonValue::String(hex.clone())),
                    ("effect_already_applied", JsonValue::Bool(true)),
                ],
            )?],
            &exp_boot,
        ),
        Ok(RebootBootObservation {
            boot_digest: digest,
            effect_already_applied: true,
        })
    );
    assert!(
        parse_boot_probe_output(
            &[bound_json(
                "Munio-ProbeBootIdentity",
                "target-win-01",
                "step-parse-01",
                &plan_hex,
                &nonce,
                &[("boot_digest", JsonValue::String(hex.clone()))],
            )?],
            &exp_boot,
        )
        .is_err()
    );

    // Non-canonical MCJ-1 JSON (whitespace or unsorted keys) MUST fail closed.
    assert!(
        parse_execute_step_output(
            &[format!(
                "{{\"status\":\"failed\",\"command\":\"Munio-InvokeTypedStep\",\"invocation_nonce\":\"{nonce}\",\"plan_digest\":\"{plan_hex}\",\"step_id\":\"step-parse-01\",\"target_id\":\"target-win-01\"}}"
            )],
            &exp_exec,
        )
        .is_err()
    );
    assert!(
        parse_execute_step_output(&[String::from("{ \"status\" : \"failed\" }")], &exp_exec)
            .is_err()
    );
    assert!(
        parse_postcondition_output(
            &[format!(
                "{{\"status\":\"failed\",\"command\":\"Munio-VerifyPostcondition\",\"invocation_nonce\":\"{nonce}\",\"plan_digest\":\"{plan_hex}\",\"step_id\":\"step-parse-01\",\"target_id\":\"target-win-01\"}}"
            )],
            &exp_post,
        )
        .is_err()
    );
    assert!(
        parse_boot_probe_output(
            &[format!(
                "{{\"effect_already_applied\":true,\"boot_digest\":\"{hex}\",\"command\":\"Munio-ProbeBootIdentity\",\"invocation_nonce\":\"{nonce}\",\"plan_digest\":\"{plan_hex}\",\"step_id\":\"step-parse-01\",\"target_id\":\"target-win-01\"}}"
            )],
            &exp_boot,
        )
        .is_err()
    );

    // Unknown extra keys MUST fail closed on every structured output variant.
    assert!(
        parse_execute_step_output(
            &[bound_json(
                "Munio-InvokeTypedStep",
                "target-win-01",
                "step-parse-01",
                &plan_hex,
                &nonce,
                &[
                    ("evidence_digest", JsonValue::String(hex.clone())),
                    ("extra", JsonValue::Bool(true)),
                    ("status", JsonValue::String(String::from("applied"))),
                ],
            )?],
            &exp_exec,
        )
        .is_err()
    );
    assert!(
        parse_execute_step_output(
            &[bound_json(
                "Munio-InvokeTypedStep",
                "target-win-01",
                "step-parse-01",
                &plan_hex,
                &nonce,
                &[
                    ("extra", JsonValue::Bool(true)),
                    ("pre_reboot_boot_digest", JsonValue::String(hex.clone())),
                    ("status", JsonValue::String(String::from("reboot_required"))),
                ],
            )?],
            &exp_exec,
        )
        .is_err()
    );
    assert!(
        parse_execute_step_output(
            &[bound_json(
                "Munio-InvokeTypedStep",
                "target-win-01",
                "step-parse-01",
                &plan_hex,
                &nonce,
                &[
                    ("extra", JsonValue::Bool(true)),
                    ("status", JsonValue::String(String::from("failed"))),
                ],
            )?],
            &exp_exec,
        )
        .is_err()
    );
    assert!(
        parse_postcondition_output(
            &[bound_json(
                "Munio-VerifyPostcondition",
                "target-win-01",
                "step-parse-01",
                &plan_hex,
                &nonce,
                &[
                    ("evidence_digest", JsonValue::String(hex.clone())),
                    ("extra", JsonValue::Bool(true)),
                    ("status", JsonValue::String(String::from("verified"))),
                ],
            )?],
            &exp_post,
        )
        .is_err()
    );
    assert!(
        parse_postcondition_output(
            &[bound_json(
                "Munio-VerifyPostcondition",
                "target-win-01",
                "step-parse-01",
                &plan_hex,
                &nonce,
                &[
                    ("extra", JsonValue::Bool(true)),
                    ("status", JsonValue::String(String::from("failed"))),
                ],
            )?],
            &exp_post,
        )
        .is_err()
    );
    assert!(
        parse_boot_probe_output(
            &[bound_json(
                "Munio-ProbeBootIdentity",
                "target-win-01",
                "step-parse-01",
                &plan_hex,
                &nonce,
                &[
                    ("boot_digest", JsonValue::String(hex)),
                    ("effect_already_applied", JsonValue::Bool(true)),
                    ("extra", JsonValue::Bool(true)),
                ],
            )?],
            &exp_boot,
        )
        .is_err()
    );
    Ok(())
}

struct FakeClock {
    now: Rc<Cell<Instant>>,
    unix_now: Rc<Cell<u64>>,
}

impl FakeClock {
    fn new(now: Rc<Cell<Instant>>) -> Self {
        let unix = SystemWinRmClock.now_unix().unwrap_or(1_700_000_100);
        Self {
            now,
            unix_now: Rc::new(Cell::new(unix)),
        }
    }

    fn with_unix(now: Rc<Cell<Instant>>, unix_now: Rc<Cell<u64>>) -> Self {
        Self { now, unix_now }
    }
}

impl WinRmClock for FakeClock {
    fn now(&self) -> Instant {
        self.now.get()
    }

    fn now_unix(&self) -> Result<u64, WinRmError> {
        Ok(self.unix_now.get())
    }
}

type ConnectClockAdvance = (Rc<Cell<Instant>>, Rc<Cell<u64>>, Duration);

struct StubTransport {
    responses: Vec<Vec<u8>>,
    seen_message_ids: Vec<String>,
    seen_auth_headers: Vec<Option<String>>,
    seen_envelopes: Vec<String>,
    seen_connect_deadlines: Vec<Instant>,
    seen_deadlines: Vec<Instant>,
    close_calls: usize,
    server_cert_pin: Sha512Digest,
    client_cert_obs: Option<(Sha512Digest, Sha512Digest)>,
    advance_clock_on_connect: Option<ConnectClockAdvance>,
    enforce_mtls_deadline_before_client_cert: bool,
    client_cert_emitted: bool,
    advance_clock_on_post: Option<(Rc<Cell<Instant>>, Vec<Duration>)>,
    fail_connection_lost_at: Option<usize>,
}

impl StubTransport {
    fn new(responses: Vec<Vec<u8>>, pin: Sha512Digest) -> Self {
        Self {
            responses,
            seen_message_ids: Vec::new(),
            seen_auth_headers: Vec::new(),
            seen_envelopes: Vec::new(),
            seen_connect_deadlines: Vec::new(),
            seen_deadlines: Vec::new(),
            close_calls: 0,
            server_cert_pin: pin,
            client_cert_obs: None,
            advance_clock_on_connect: None,
            enforce_mtls_deadline_before_client_cert: false,
            client_cert_emitted: false,
            advance_clock_on_post: None,
            fail_connection_lost_at: None,
        }
    }
}

impl WinRmTransport for StubTransport {
    type Connection = ();

    fn connect(
        &mut self,
        _endpoint: &WinRmEndpoint,
        _policy: &WinRmTlsPolicy,
        client_cert: Option<&crate::auth::ClientCertBinding>,
        deadline: Instant,
    ) -> Result<
        (
            Self::Connection,
            crate::transport::WinRmTransportObservation,
        ),
        WinRmError,
    > {
        self.seen_connect_deadlines.push(deadline);
        let mut clock_now = None;
        if let Some((clk, unix_clk, delta)) = &self.advance_clock_on_connect {
            let next = clk.get() + *delta;
            clk.set(next);
            unix_clk.set(unix_clk.get().saturating_add(delta.as_secs()));
            clock_now = Some(next);
        }
        if client_cert.is_some() {
            if self.enforce_mtls_deadline_before_client_cert
                && clock_now.is_some_and(|now| now >= deadline)
            {
                return Err(WinRmError::AuthFailed(
                    "stub mTLS transport aborted handshake before emitting client cert at deadline",
                ));
            }
            self.client_cert_emitted = true;
        }
        let mut obs = test_live_obs(self.server_cert_pin);
        if let Some((cert, issuer)) = self.client_cert_obs {
            obs.client_cert_sha512 = Some(cert);
            obs.client_issuer_sha512 = Some(issuer);
        }
        Ok(((), obs))
    }

    fn post_soap(
        &mut self,
        _conn: &mut Self::Connection,
        request: &HttpSoapRequest,
        deadline: Instant,
    ) -> Result<SecretVec, WinRmError> {
        self.seen_deadlines.push(deadline);
        let raw = request.as_bytes();
        let sep = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or(WinRmError::WsMan("stub missing HTTP separator"))?;
        let head = std::str::from_utf8(&raw[..sep])
            .map_err(|_| WinRmError::WsMan("stub non-UTF-8 HTTP head"))?;
        let soap_xml = &raw[sep + 4..];
        let mut auth_header: Option<String> = None;
        for line in head.split("\r\n").skip(1) {
            if let Some((name, val)) = line.split_once(':')
                && name.trim().eq_ignore_ascii_case("authorization")
            {
                auth_header = Some(val.trim().to_owned());
            }
        }
        self.seen_auth_headers.push(auth_header);
        if let Ok(s) = std::str::from_utf8(soap_xml) {
            self.seen_envelopes.push(s.to_owned());
        }
        let doc = parse_document(soap_xml)?;
        let header = doc.root.child_by_local("Header");
        let mid = header
            .and_then(|h| h.child_by_local("MessageID"))
            .map(|m| m.text.clone())
            .unwrap_or_default();
        let req_action = header
            .and_then(|h| h.child_by_local("Action"))
            .map(|a| a.text.clone())
            .unwrap_or_default();
        self.seen_message_ids.push(mid.clone());
        if let Some((clock, steps)) = &mut self.advance_clock_on_post
            && !steps.is_empty()
        {
            let delta = steps.remove(0);
            clock.set(clock.get() + delta);
        }
        if self.fail_connection_lost_at == Some(self.seen_message_ids.len()) {
            return Err(WinRmError::ConnectionLost("simulated socket drop"));
        }
        if self.responses.is_empty() {
            return Err(WinRmError::WsMan("stub transport ran out of responses"));
        }
        let resp = self.responses.remove(0);
        if let Some(rsep) = resp.windows(4).position(|w| w == b"\r\n\r\n")
            && let Ok(rhead) = std::str::from_utf8(&resp[..rsep])
            && let Ok(rbody) = std::str::from_utf8(&resp[rsep + 4..])
            && (rbody.contains("__RELATES_TO__") || rbody.contains("__RESPONSE_ACTION__"))
        {
            let resp_action = if rbody.contains("<s:Fault>") {
                String::from("http://schemas.dmtf.org/wbem/wsman/1/wsman/fault")
            } else if !req_action.is_empty() {
                format!("{req_action}Response")
            } else {
                String::from("http://schemas.xmlsoap.org/ws/2004/09/transfer/DeleteResponse")
            };
            let replaced_body = rbody
                .replace("__RELATES_TO__", &mid)
                .replace("__RESPONSE_ACTION__", &resp_action);
            let mut rebuilt_head = String::new();
            for (i, line) in rhead.split("\r\n").enumerate() {
                if i > 0 {
                    rebuilt_head.push_str("\r\n");
                }
                if line.to_ascii_lowercase().starts_with("content-length:") {
                    rebuilt_head.push_str(&format!("Content-Length: {}", replaced_body.len()));
                } else {
                    rebuilt_head.push_str(line);
                }
            }
            let mut out = rebuilt_head.into_bytes();
            out.extend_from_slice(b"\r\n\r\n");
            out.extend_from_slice(replaced_body.as_bytes());
            return Ok(SecretVec::new(out));
        }
        Ok(SecretVec::new(resp))
    }

    fn close(&mut self, _conn: Self::Connection) {
        self.close_calls += 1;
    }
}

struct StubAuth {
    challenge_rounds: usize,
    subsequent_calls: usize,
    return_none_on_step: bool,
    fail_mutual_auth: bool,
    mutual_auth_tokens: Vec<Option<Vec<u8>>>,
}

impl StubAuth {
    const fn new() -> Self {
        Self {
            challenge_rounds: 0,
            subsequent_calls: 0,
            return_none_on_step: false,
            fail_mutual_auth: false,
            mutual_auth_tokens: Vec::new(),
        }
    }
}

impl WinRmAuthProvider for StubAuth {
    fn initial_header(
        &mut self,
        mechanism: &WinRmAuthMechanism,
        _endpoint: &WinRmEndpoint,
        _credential: &BoundCredential,
        _channel_binding: &TlsChannelBinding,
    ) -> Result<Option<AuthHeader>, WinRmError> {
        match mechanism {
            WinRmAuthMechanism::KerberosSpnego(_) => Ok(Some(AuthHeader::new(SecretVec::new(
                VALID_CLIENT_SPNEGO_HDR.as_bytes().to_vec(),
            ))?)),
            WinRmAuthMechanism::ClientCertificate(_) => Ok(None),
            _ => Err(WinRmError::LegacyMechanismRefused("legacy")),
        }
    }

    fn step_challenge(
        &mut self,
        _mechanism: &WinRmAuthMechanism,
        _endpoint: &WinRmEndpoint,
        _credential: &BoundCredential,
        _channel_binding: &TlsChannelBinding,
        _server_challenge_token: Option<&[u8]>,
    ) -> Result<Option<AuthHeader>, WinRmError> {
        self.challenge_rounds += 1;
        if self.return_none_on_step {
            Ok(None)
        } else {
            Ok(Some(AuthHeader::new(SecretVec::new(
                VALID_CLIENT_SPNEGO_HDR.as_bytes().to_vec(),
            ))?))
        }
    }

    fn subsequent_request_header(
        &mut self,
        _mechanism: &WinRmAuthMechanism,
        _endpoint: &WinRmEndpoint,
        _credential: &BoundCredential,
        _channel_binding: &TlsChannelBinding,
    ) -> Result<Option<AuthHeader>, WinRmError> {
        self.subsequent_calls += 1;
        Ok(None)
    }

    fn verify_server_mutual_auth(
        &mut self,
        _mechanism: &WinRmAuthMechanism,
        server_negotiate_token: Option<&[u8]>,
    ) -> Result<(), WinRmError> {
        self.mutual_auth_tokens
            .push(server_negotiate_token.map(<[u8]>::to_vec));
        if self.fail_mutual_auth {
            return Err(WinRmError::AuthFailed("stub mutual auth rejected"));
        }
        Ok(())
    }
}

fn soap_ok_resp(xml: String) -> Vec<u8> {
    http_raw_resp(
        200,
        Some(VALID_SERVER_SPNEGO_COMPLETE),
        Some("application/soap+xml;charset=UTF-8"),
        xml.as_bytes(),
    )
}

fn operation_timeout_resp() -> Vec<u8> {
    let fault = wrap_soap(&format!(
        "<s:Fault>\
<s:Code><s:Value>s:Receiver</s:Value><s:Subcode><s:Value>w:TimedOut</s:Value></s:Subcode></s:Code>\
<s:Reason><s:Text xml:lang=\"en-US\">The WS-Management service cannot complete the operation within the time specified in OperationTimeout.</s:Text></s:Reason>\
<s:Detail><f:WSManFault Code=\"{WSMAN_FAULT_CODE_OPERATION_TIMEDOUT}\" Machine=\"win01.corp.example\"/></s:Detail>\
</s:Fault>"
    ));
    http_raw_resp(
        500,
        None,
        Some("application/soap+xml;charset=UTF-8"),
        fault.as_bytes(),
    )
}

fn encode_server_psrp_b64(obj_id: u64, msg: &PsrpMessage) -> Result<String, WinRmError> {
    let encoded = msg.encode();
    let frag = crate::psrp::PsrpFragment {
        object_id: obj_id,
        fragment_id: 0,
        flags: crate::psrp::PSRP_FLAG_START | crate::psrp::PSRP_FLAG_END,
        data: encoded,
    };
    Ok(crate::wsman::encode_base64_strict(&frag.encode()?))
}

fn make_appraisal_and_cred_for_step(
    pin: Sha512Digest,
    step_id: &str,
) -> Result<(VerifiedTransportAppraisal, BoundCredential, Sha512Digest), Box<dyn std::error::Error>>
{
    let now_unix = SystemWinRmClock.now_unix()?;
    let tenant_id = munio_contracts::ids::TenantId::parse("11111111-1111-4111-8111-111111111111")?;
    let profile = munio_execution::ConnectorProfile::new(
        tenant_id.clone(),
        String::from("prof-winrm-unit"),
        String::from("target-win-01"),
        ConnectorTransport::WinRmHttps,
        munio_execution::ConnectorCryptoFloor::Tls13HybridPqOrAuthorizedException,
        String::from("win01.corp.example:5986"),
        Some(pin),
        None,
        None,
        2,
        1,
    )?;
    let obs = test_live_obs(pin);
    let app_ctx = munio_execution::TransportAppraisalContext {
        tenant_id: &tenant_id,
        crypto_profile: munio_crypto::registry::CryptoProfile::HybridDefenseInDepth,
        target_id: "target-win-01",
        impact_class: ImpactClass::Observe,
        plan_digest: None,
        authorized_target_set: None,
        now_unix,
        min_epochs: munio_approver_verify::verifier::TrustedEpochFloors {
            min_trust_epoch: 0,
            min_revocation_epoch: 0,
            min_profile_epoch: 0,
            min_key_set_epoch: 0,
            min_recovery_generation: 0,
        },
        transport_exception: None,
        legacy_mechanism_exception: None,
    };
    let appraisal =
        munio_execution::appraise_transport_floor(&profile, &obs.to_appraisal_input(), &app_ctx)?;
    let plan_digest = Sha512Digest::from_bytes([0x11; 64]);
    let cred = BoundCredential::new(
        tenant_id,
        String::from("op-unit-1"),
        String::from("lease-unit-1"),
        plan_digest,
        String::from(step_id),
        String::from("target-win-01"),
        now_unix.saturating_sub(60),
        now_unix.saturating_add(600),
        Sha512Digest::from_bytes([0x22; 64]),
    )?;
    Ok((appraisal, cred, plan_digest))
}

fn make_appraisal_and_cred(
    pin: Sha512Digest,
) -> Result<(VerifiedTransportAppraisal, BoundCredential, Sha512Digest), Box<dyn std::error::Error>>
{
    make_appraisal_and_cred_for_step(pin, "step-boot-err")
}

#[test]
fn derive_guid_mixed_endian_v4_entropy_and_http500_soap_fault()
-> Result<(), Box<dyn std::error::Error>> {
    let ep = WinRmEndpoint::parse("win01.corp.example:5986")?;
    let pin = test_server_cert_pin()?;
    let krb = WinRmAuthMechanism::KerberosSpnego(KerberosSpnegoConfig {
        service_principal: String::from("HTTP/win01.corp.example"),
        realm: String::from("CORP.EXAMPLE"),
        require_channel_binding: true,
        require_mutual_auth: true,
    });
    let make_cfg = || -> Result<WinRmConnectorConfig, WinRmError> {
        WinRmConnectorConfig::new(
            ep.clone(),
            krb.clone(),
            JeaEndpointPolicy::default_powershell(),
            1024,
            3,
            SecretBytes::from_array([0x37; 32]),
        )
    };
    let fault_xml = wrap_soap(
        "<s:Fault><s:Code><s:Value>s:Receiver</s:Value><s:Subcode><s:Value>w:InternalError</s:Value></s:Subcode></s:Code>\
        <s:Reason><s:Text>shell crashed</s:Text></s:Reason></s:Fault>",
    )
    .into_bytes();
    let mut conn_a = WinRmConnector::new(
        make_cfg()?,
        StubTransport::new(
            vec![
                http_raw_resp(500, None, Some("application/soap+xml"), &fault_xml),
                http_raw_resp(500, None, None, &[]),
            ],
            pin,
        ),
        StubAuth::new(),
    )?;
    let conn_b = WinRmConnector::new(
        make_cfg()?,
        StubTransport::new(Vec::new(), pin),
        StubAuth::new(),
    )?;

    // 1. Two instances sharing the same nonce_seed MUST derive distinct GUIDs via OS entropy.
    assert_ne!(
        conn_a.derive_guid(b"munio-test", 1, 0)?,
        conn_b.derive_guid(b"munio-test", 1, 0)?
    );

    // 2. Verify keyed HMAC-SHA-256 KAT, .NET mixed-endian RFC 4122 v4 bit placement,
    //    and pairwise disjointness across all five production derivation domains.
    let mut saw_upper_7_nonzero = false;
    let mut saw_lower_7_nonzero = false;
    let mut saw_upper_8_nonzero = false;
    let mut saw_lower_8_nonzero = false;
    let mut key_material = [0u8; 64];
    key_material[..32].copy_from_slice(&[0x37; 32]);
    key_material[32..].copy_from_slice(conn_a.instance_entropy.as_bytes());
    let expected_hmac = munio_crypto::kdf::HmacSha256Key::try_new(&key_material)?;
    let test_domain = b"munio-test";
    let test_domain_len = u32::try_from(test_domain.len())?.to_be_bytes();
    for c in 0u64..32 {
        let g = conn_a.derive_guid(test_domain, 1, c)?;
        let mut raw_b = [0u8; 32];
        expected_hmac.mac_parts_into(
            &[
                WINRM_DERIVE_CONTEXT_PREFIX,
                &test_domain_len,
                test_domain,
                &1u64.to_be_bytes(),
                &c.to_be_bytes(),
            ],
            &mut raw_b,
        )?;
        let mut expected_guid = [0u8; 16];
        expected_guid.copy_from_slice(&raw_b[..16]);
        expected_guid[7] = (expected_guid[7] & 0x0F) | 0x40;
        expected_guid[8] = (expected_guid[8] & 0x3F) | 0x80;
        assert_eq!(g, expected_guid);
        let formatted = format_dotnet_guid_upper(&g);
        assert_eq!(formatted.as_bytes()[14], b'4');
        assert!(matches!(
            formatted.as_bytes()[19],
            b'8' | b'9' | b'A' | b'B'
        ));
        saw_upper_7_nonzero |= (raw_b[7] & 0xF0) != 0;
        saw_lower_7_nonzero |= (raw_b[7] & 0x0F) != 0;
        saw_upper_8_nonzero |= (raw_b[8] & 0xC0) != 0;
        saw_lower_8_nonzero |= (raw_b[8] & 0x3F) != 0;
    }
    assert!(
        saw_upper_7_nonzero && saw_lower_7_nonzero && saw_upper_8_nonzero && saw_lower_8_nonzero
    );

    // Exact KAT for derive_invocation_nonce and pairwise disjointness across all five domains.
    let inv_nonce = conn_a.derive_invocation_nonce(7, 11)?;
    let mut expected_inv_raw = [0u8; 32];
    let inv_domain = b"munio-psrp-inv-nonce";
    let inv_domain_len = u32::try_from(inv_domain.len())?.to_be_bytes();
    expected_hmac.mac_parts_into(
        &[
            WINRM_DERIVE_CONTEXT_PREFIX,
            &inv_domain_len,
            inv_domain,
            &7u64.to_be_bytes(),
            &11u64.to_be_bytes(),
        ],
        &mut expected_inv_raw,
    )?;
    let mut expected_inv_hex = String::with_capacity(64);
    for b in expected_inv_raw {
        use std::fmt::Write as _;
        let _ = write!(expected_inv_hex, "{b:02x}");
    }
    assert_eq!(inv_nonce, expected_inv_hex);

    let all_five_domains: [&[u8]; 5] = [
        b"munio-psrp-rpid",
        b"munio-psrp-pid",
        b"munio-wsman-mid",
        b"munio-wsman-del",
        b"munio-psrp-inv-nonce",
    ];
    let mut raw_outputs = std::collections::BTreeSet::new();
    let mut guid_outputs = std::collections::BTreeSet::new();
    for domain in all_five_domains {
        assert!(raw_outputs.insert(conn_a.derive_hmac_sha256(domain, 7, 11)?));
        assert!(guid_outputs.insert(conn_a.derive_guid(domain, 7, 11)?));
    }
    assert_eq!(raw_outputs.len(), 5);
    assert_eq!(guid_outputs.len(), 5);
    assert_ne!(
        conn_a.derive_hmac_sha256(b"munio-wsman", 7, 11)?,
        conn_a.derive_hmac_sha256(b"munio-wsman-mid", 7, 11)?
    );
    assert_ne!(
        conn_a.derive_hmac_sha256(b"munio-wsman-mid", 7, 11)?,
        conn_a.derive_hmac_sha256(b"munio-wsman-mid", 8, 11)?
    );
    assert_ne!(
        conn_a.derive_hmac_sha256(b"munio-wsman-mid", 7, 11)?,
        conn_a.derive_hmac_sha256(b"munio-wsman-mid", 7, 12)?
    );

    // 3. HTTP 500 with SOAP Fault surfaces WinRmError::SoapFault; empty body returns WsMan
    //    and marks the connection unusable.
    let dummy_soap = format!(
        "<s:Envelope xmlns:s=\"{SOAP_NS}\" xmlns:a=\"{WSA_NS}\"><s:Header><a:MessageID>uuid:1</a:MessageID></s:Header><s:Body/></s:Envelope>"
    );
    let mut unit_conn = ();
    let mut conn_unusable = false;
    let deadline = Instant::now() + Duration::from_secs(30);
    assert_eq!(
        conn_a
            .send_soap_checked(
                &mut unit_conn,
                &mut conn_unusable,
                None,
                dummy_soap.as_bytes(),
                "uuid:1",
                deadline
            )
            .err(),
        Some(WinRmError::SoapFault {
            code: String::from("w:InternalError"),
            reason: String::from("shell crashed"),
            wsman_fault_code: None,
        })
    );
    assert!(!conn_unusable);
    assert!(matches!(
        conn_a.send_soap_checked(
            &mut unit_conn,
            &mut conn_unusable,
            None,
            dummy_soap.as_bytes(),
            "uuid:1",
            deadline
        ),
        Err(WinRmError::WsMan(_))
    ));
    assert!(conn_unusable);
    // Once unusable, subsequent sends fail immediately with ConnectionLost.
    assert!(matches!(
        conn_a.send_soap_checked(
            &mut unit_conn,
            &mut conn_unusable,
            None,
            dummy_soap.as_bytes(),
            "uuid:1",
            deadline
        ),
        Err(WinRmError::ConnectionLost(_))
    ));
    Ok(())
}

#[test]
fn negotiate_401_continuation_no_ap_req_replay_and_operation_timeout_polling()
-> Result<(), Box<dyn std::error::Error>> {
    let ep = WinRmEndpoint::parse("win01.corp.example:5986")?;
    let pin = test_server_cert_pin()?;
    let (appraisal, cred, plan_digest) =
        make_appraisal_and_cred_for_step(pin, "step-timeout-poll")?;
    let krb = WinRmAuthMechanism::KerberosSpnego(KerberosSpnegoConfig {
        service_principal: String::from("HTTP/win01.corp.example"),
        realm: String::from("CORP.EXAMPLE"),
        require_channel_binding: true,
        require_mutual_auth: true,
    });
    let make_cfg = || -> Result<WinRmConnectorConfig, WinRmError> {
        WinRmConnectorConfig::new(
            ep.clone(),
            krb.clone(),
            JeaEndpointPolicy::default_powershell(),
            4096,
            4,
            SecretBytes::from_array([0x37; 32]),
        )?
        .with_operation_timeout_secs(45)
    };

    let mut engine = WinRmConnector::new(
        make_cfg()?,
        StubTransport::new(Vec::new(), pin),
        StubAuth::new(),
    )?;
    let rpid = engine.derive_guid(b"munio-psrp-rpid", 1, 0)?;
    let pid = engine.derive_guid(b"munio-psrp-pid", 1, 5)?;
    let inv_nonce = engine.derive_invocation_nonce(1, 5)?;
    let cmd_id = format_dotnet_guid_upper(&pid);

    let cap_b64 = encode_server_psrp_b64(
        1,
        &PsrpMessage::new(
            crate::psrp::PSRP_DESTINATION_CLIENT,
            crate::psrp::PSRP_MSG_SESSION_CAPABILITY,
            [0u8; 16],
            [0u8; 16],
            String::from("<Obj><MS><Version N=\"protocolversion\">2.3</Version></MS></Obj>"),
        )?,
    )?;
    let open_b64 = encode_server_psrp_b64(
        2,
        &PsrpMessage::new(
            crate::psrp::PSRP_DESTINATION_CLIENT,
            crate::psrp::PSRP_MSG_RUNSPACEPOOL_STATE,
            rpid,
            [0u8; 16],
            String::from("<Obj><MS><I32 N=\"RunspaceState\">2</I32></MS></Obj>"),
        )?,
    )?;
    let applied_digest = Sha512Digest::from_bytes([0x91; 64]);
    let step_json = bound_json(
        "Munio-InvokeTypedStep",
        "target-win-01",
        "step-timeout-poll",
        &plan_digest.to_hex(),
        &inv_nonce,
        &[
            (
                "evidence_digest",
                JsonValue::String(applied_digest.to_hex()),
            ),
            ("status", JsonValue::String(String::from("applied"))),
        ],
    )?;
    let out_b64 = encode_server_psrp_b64(
        3,
        &PsrpMessage::new(
            crate::psrp::PSRP_DESTINATION_CLIENT,
            crate::psrp::PSRP_MSG_PIPELINE_OUTPUT,
            rpid,
            pid,
            format!("<S>{}</S>", escape_xml_text(&step_json)?),
        )?,
    )?;
    let err_b64 = encode_server_psrp_b64(
        4,
        &PsrpMessage::new(
            crate::psrp::PSRP_DESTINATION_CLIENT,
            crate::psrp::PSRP_MSG_ERROR_RECORD,
            rpid,
            pid,
            String::from("<S>non-terminating advisory error</S>"),
        )?,
    )?;
    let done_b64 = encode_server_psrp_b64(
        5,
        &PsrpMessage::new(
            crate::psrp::PSRP_DESTINATION_CLIENT,
            crate::psrp::PSRP_MSG_PIPELINE_STATE,
            rpid,
            pid,
            String::from("<Obj><MS><I32 N=\"PipelineState\">4</I32></MS></Obj>"),
        )?,
    )?;

    let create_resp = wrap_soap("<rsp:Shell><rsp:ShellId>shell-unit-1</rsp:ShellId></rsp:Shell>");
    let recv_cap = wrap_soap(&format!(
        "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\">{cap_b64}</rsp:Stream></rsp:ReceiveResponse>"
    ));
    let recv_open = wrap_soap(&format!(
        "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\">{open_b64}</rsp:Stream></rsp:ReceiveResponse>"
    ));
    let cmd_resp = wrap_soap(&format!(
        "<rsp:CommandResponse><rsp:CommandId>{cmd_id}</rsp:CommandId></rsp:CommandResponse>"
    ));
    let recv_step_out = wrap_soap(&format!(
        "<rsp:ReceiveResponse>\
<rsp:Stream Name=\"stdout\" CommandId=\"{cmd_id}\">{out_b64}</rsp:Stream>\
<rsp:Stream Name=\"stdout\" CommandId=\"{cmd_id}\">{err_b64}</rsp:Stream>\
<rsp:Stream Name=\"stdout\" CommandId=\"{cmd_id}\">{done_b64}</rsp:Stream>\
</rsp:ReceiveResponse>"
    ));
    let empty_ok = wrap_soap("");

    // Sequence:
    // 1. Create -> HTTP 401 Negotiate continuation challenge
    // 2. Create retry -> HTTP 200 CreateResponse
    // 3. Open Receive #1 -> HTTP 500 WSMan OperationTimeout (continues!)
    // 4. Open Receive #2 -> SESSION_CAPABILITY
    // 5. Open Receive #3 -> RUNSPACEPOOL_STATE(Opened)
    // 6. Command -> CommandResponse
    // 7. Pipeline Receive #1 -> OperationTimeout (continues without resending Command!)
    // 8. Pipeline Receive #2 -> Output + non-terminating ErrorRecord + Completed
    // 9. Signal -> OK
    // 10. Delete -> OK
    engine.transport.responses = vec![
        http_raw_resp(401, Some(VALID_SERVER_SPNEGO_CONTINUE), None, &[]),
        soap_ok_resp(create_resp),
        operation_timeout_resp(),
        soap_ok_resp(recv_cap),
        soap_ok_resp(recv_open),
        soap_ok_resp(cmd_resp),
        operation_timeout_resp(),
        soap_ok_resp(recv_step_out),
        soap_ok_resp(empty_ok.clone()),
        soap_ok_resp(empty_ok),
    ];

    let mut sess = engine.acquire(&appraisal, &cred)?;
    assert_eq!(engine.auth_provider().challenge_rounds, 1);
    assert_eq!(sess.channel_binding().cert_hash().len(), 32);

    // Verify Authorization header sent ONLY on the 2 Create/Negotiate exchanges, NOT replayed
    // on subsequent Receive requests.
    assert_eq!(
        engine.transport.seen_auth_headers[0].as_deref(),
        Some(VALID_CLIENT_SPNEGO_HDR)
    );
    assert_eq!(
        engine.transport.seen_auth_headers[1].as_deref(),
        Some(VALID_CLIENT_SPNEGO_HDR)
    );
    assert_eq!(engine.transport.seen_auth_headers[2], None);
    assert_eq!(engine.transport.seen_auth_headers[3], None);
    assert_eq!(engine.transport.seen_auth_headers[4], None);
    // Verify configured OperationTimeout PT45S appears in envelopes.
    assert!(
        engine.transport.seen_envelopes[0]
            .contains("<w:OperationTimeout>PT45S</w:OperationTimeout>")
    );

    let step_input = AgentlessStepInput {
        target_id: String::from("target-win-01"),
        step_id: String::from("step-timeout-poll"),
        impact_class: ImpactClass::Observe,
        plan_digest,
        sealed_refs: None,
    };
    // Authoritative structured JSON wins over non-terminating ErrorRecord when Completed.
    let res = engine.execute_step(&mut sess, &step_input)?;
    assert_eq!(
        res,
        ConnectorStepResult::Applied {
            evidence_digest: applied_digest
        }
    );
    engine.release(sess);

    // Wall-clock budget exhaustion aborts Receive immediately before exhausting rounds.
    let cfg_zero_budget = make_cfg()?.with_receive_wall_budget_duration_for_test(Duration::ZERO);
    let mut budget_conn = WinRmConnector::new(
        cfg_zero_budget,
        StubTransport::new(
            vec![
                soap_ok_resp(wrap_soap(
                    "<rsp:Shell><rsp:ShellId>shell-budget</rsp:ShellId></rsp:Shell>",
                )),
                soap_ok_resp(wrap_soap("")),
            ],
            pin,
        ),
        StubAuth::new(),
    )?;
    assert!(matches!(
        budget_conn.acquire(&appraisal, &cred),
        Err(ExecutionError::Connector(_))
    ));
    Ok(())
}

#[test]
fn negotiate_401_failure_paths_and_delete_cleanup_seq() -> Result<(), Box<dyn std::error::Error>> {
    let ep = WinRmEndpoint::parse("win01.corp.example:5986")?;
    let pin = test_server_cert_pin()?;
    let (appraisal, cred, _) = make_appraisal_and_cred(pin)?;
    let krb = WinRmAuthMechanism::KerberosSpnego(KerberosSpnegoConfig {
        service_principal: String::from("HTTP/win01.corp.example"),
        realm: String::from("CORP.EXAMPLE"),
        require_channel_binding: true,
        require_mutual_auth: true,
    });
    let make_cfg = || -> Result<WinRmConnectorConfig, WinRmError> {
        WinRmConnectorConfig::new(
            ep.clone(),
            krb.clone(),
            JeaEndpointPolicy::default_powershell(),
            1024,
            2,
            SecretBytes::from_array([0x37; 32]),
        )
    };

    // 1. Exceeding MAX_NEGOTIATE_ROUNDS (401 on every round) fails closed.
    let endless_401 = (0..=MAX_NEGOTIATE_ROUNDS)
        .map(|_| http_raw_resp(401, Some(VALID_SERVER_SPNEGO_CONTINUE), None, &[]))
        .collect();
    let mut c_401_loop = WinRmConnector::new(
        make_cfg()?,
        StubTransport::new(endless_401, pin),
        StubAuth::new(),
    )?;
    assert!(matches!(
        c_401_loop.acquire(&appraisal, &cred),
        Err(ExecutionError::AuthDenied(_))
    ));
    assert_eq!(
        c_401_loop.auth_provider().challenge_rounds,
        MAX_NEGOTIATE_ROUNDS
    );

    // 2. HTTP 401 missing WWW-Authenticate fails closed.
    let mut c_401_nohdr = WinRmConnector::new(
        make_cfg()?,
        StubTransport::new(vec![http_raw_resp(401, None, None, &[])], pin),
        StubAuth::new(),
    )?;
    assert!(matches!(
        c_401_nohdr.acquire(&appraisal, &cred),
        Err(ExecutionError::AuthDenied(_))
    ));

    // 3. HTTP 401 when step_challenge returns Ok(None) fails closed.
    let mut auth_none = StubAuth::new();
    auth_none.return_none_on_step = true;
    let mut c_401_none = WinRmConnector::new(
        make_cfg()?,
        StubTransport::new(
            vec![http_raw_resp(
                401,
                Some(VALID_SERVER_SPNEGO_CONTINUE),
                None,
                &[],
            )],
            pin,
        ),
        auth_none,
    )?;
    assert!(matches!(
        c_401_none.acquire(&appraisal, &cred),
        Err(ExecutionError::AuthDenied(_))
    ));

    // 4. HTTP 403 on Create fails closed immediately without retrying.
    let mut c_403 = WinRmConnector::new(
        make_cfg()?,
        StubTransport::new(vec![http_raw_resp(403, None, None, &[])], pin),
        StubAuth::new(),
    )?;
    assert!(matches!(
        c_403.acquire(&appraisal, &cred),
        Err(ExecutionError::AuthDenied(_))
    ));

    // 5. HTTP 401 on ClientCertificate mTLS fails closed (no Negotiate continuation).
    let mtls_issuer = Sha512Digest::from_bytes([0x88; 64]);
    let mtls_cfg = WinRmConnectorConfig::new(
        ep.clone(),
        WinRmAuthMechanism::ClientCertificate(crate::auth::ClientCertBinding {
            cert_sha512: cred.material_digest(),
            issuer_sha512: mtls_issuer,
        }),
        JeaEndpointPolicy::default_powershell(),
        1024,
        2,
        SecretBytes::from_array([0x37; 32]),
    )?;
    let mut mtls_transport =
        StubTransport::new(vec![http_raw_resp(401, Some("Negotiate"), None, &[])], pin);
    mtls_transport.client_cert_obs = Some((cred.material_digest(), mtls_issuer));
    let mut c_mtls_401 = WinRmConnector::new(mtls_cfg, mtls_transport, StubAuth::new())?;
    assert!(matches!(
        c_mtls_401.acquire(&appraisal, &cred),
        Err(ExecutionError::AuthDenied(_))
    ));

    // 6. Failed RunspacePool open after 2 rounds sends Delete using seq + 1.
    let mut fail_open = WinRmConnector::new(
        make_cfg()?,
        StubTransport::new(Vec::new(), pin),
        StubAuth::new(),
    )?;
    let cap_b64 = encode_server_psrp_b64(
        1,
        &PsrpMessage::new(
            crate::psrp::PSRP_DESTINATION_CLIENT,
            crate::psrp::PSRP_MSG_SESSION_CAPABILITY,
            [0u8; 16],
            [0u8; 16],
            String::from("<Obj><MS><Version N=\"protocolversion\">2.3</Version></MS></Obj>"),
        )?,
    )?;
    fail_open.transport.responses = vec![
        soap_ok_resp(wrap_soap(
            "<rsp:Shell><rsp:ShellId>shell-unit-fail</rsp:ShellId></rsp:Shell>",
        )),
        soap_ok_resp(wrap_soap(&format!(
            "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\">{cap_b64}</rsp:Stream></rsp:ReceiveResponse>"
        ))),
        soap_ok_resp(wrap_soap("<rsp:ReceiveResponse/>")),
        soap_ok_resp(wrap_soap("")),
    ];
    assert!(fail_open.acquire(&appraisal, &cred).is_err());
    assert_eq!(fail_open.transport.seen_message_ids.len(), 4);
    let expected_del_mid = format_message_id(&fail_open.derive_guid(b"munio-wsman-del", 1, 4)?);
    assert_eq!(fail_open.transport.seen_message_ids[3], expected_del_mid);
    Ok(())
}

#[test]
fn probe_boot_identity_rejects_failed_or_empty_pipeline() -> Result<(), Box<dyn std::error::Error>>
{
    let ep = WinRmEndpoint::parse("win01.corp.example:5986")?;
    let pin = test_server_cert_pin()?;
    let (appraisal, cred, plan_digest) = make_appraisal_and_cred_for_step(pin, "step-boot-probe")?;
    let krb = WinRmAuthMechanism::KerberosSpnego(KerberosSpnegoConfig {
        service_principal: String::from("HTTP/win01.corp.example"),
        realm: String::from("CORP.EXAMPLE"),
        require_channel_binding: true,
        require_mutual_auth: true,
    });
    let make_cfg = || -> Result<WinRmConnectorConfig, WinRmError> {
        WinRmConnectorConfig::new(
            ep.clone(),
            krb.clone(),
            JeaEndpointPolicy::default_powershell(),
            4096,
            4,
            SecretBytes::from_array([0x42; 32]),
        )
    };
    let step_input = AgentlessStepInput {
        target_id: String::from("target-win-01"),
        step_id: String::from("step-boot-probe"),
        impact_class: ImpactClass::Observe,
        plan_digest,
        sealed_refs: None,
    };
    let boot_digest = Sha512Digest::from_bytes([0x77; 64]);

    // Case 1: PipelineState::Failed (5) with a valid JSON output MUST fail closed.
    let mut engine_failed = WinRmConnector::new(
        make_cfg()?,
        StubTransport::new(Vec::new(), pin),
        StubAuth::new(),
    )?;
    let rpid_1 = engine_failed.derive_guid(b"munio-psrp-rpid", 1, 0)?;
    let pid_1 = engine_failed.derive_guid(b"munio-psrp-pid", 1, 3)?;
    let nonce_1 = engine_failed.derive_invocation_nonce(1, 3)?;
    let cmd_id_1 = format_dotnet_guid_upper(&pid_1);
    let boot_json = bound_json(
        "Munio-ProbeBootIdentity",
        "target-win-01",
        "step-boot-probe",
        &plan_digest.to_hex(),
        &nonce_1,
        &[
            ("boot_digest", JsonValue::String(boot_digest.to_hex())),
            ("effect_already_applied", JsonValue::Bool(true)),
        ],
    )?;
    let cap_1 = encode_server_psrp_b64(
        1,
        &PsrpMessage::new(
            crate::psrp::PSRP_DESTINATION_CLIENT,
            crate::psrp::PSRP_MSG_SESSION_CAPABILITY,
            [0u8; 16],
            [0u8; 16],
            String::from("<Obj><MS><Version N=\"protocolversion\">2.3</Version></MS></Obj>"),
        )?,
    )?;
    let open_1 = encode_server_psrp_b64(
        2,
        &PsrpMessage::new(
            crate::psrp::PSRP_DESTINATION_CLIENT,
            crate::psrp::PSRP_MSG_RUNSPACEPOOL_STATE,
            rpid_1,
            [0u8; 16],
            String::from("<Obj><MS><I32 N=\"RunspaceState\">2</I32></MS></Obj>"),
        )?,
    )?;
    let out_1 = encode_server_psrp_b64(
        3,
        &PsrpMessage::new(
            crate::psrp::PSRP_DESTINATION_CLIENT,
            crate::psrp::PSRP_MSG_PIPELINE_OUTPUT,
            rpid_1,
            pid_1,
            format!("<S>{}</S>", crate::xml::escape_xml_text(&boot_json)?),
        )?,
    )?;
    let fail_state_1 = encode_server_psrp_b64(
        4,
        &PsrpMessage::new(
            crate::psrp::PSRP_DESTINATION_CLIENT,
            crate::psrp::PSRP_MSG_PIPELINE_STATE,
            rpid_1,
            pid_1,
            String::from("<Obj><MS><I32 N=\"PipelineState\">5</I32></MS></Obj>"),
        )?,
    )?;
    engine_failed.transport.responses = vec![
        soap_ok_resp(wrap_soap(
            "<rsp:Shell><rsp:ShellId>shell-boot-fail</rsp:ShellId></rsp:Shell>",
        )),
        soap_ok_resp(wrap_soap(&format!(
            "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\">{cap_1}</rsp:Stream><rsp:Stream Name=\"stdout\">{open_1}</rsp:Stream></rsp:ReceiveResponse>"
        ))),
        soap_ok_resp(wrap_soap(&format!(
            "<rsp:CommandResponse><rsp:CommandId>{cmd_id_1}</rsp:CommandId></rsp:CommandResponse>"
        ))),
        soap_ok_resp(wrap_soap(&format!(
            "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\" CommandId=\"{cmd_id_1}\">{out_1}</rsp:Stream><rsp:Stream Name=\"stdout\" CommandId=\"{cmd_id_1}\">{fail_state_1}</rsp:Stream></rsp:ReceiveResponse>"
        ))),
        soap_ok_resp(wrap_soap("<rsp:SignalResponse/>")),
        soap_ok_resp(wrap_soap("")),
    ];
    let mut sess_1 = engine_failed.acquire(&appraisal, &cred)?;
    let res_failed = engine_failed.probe_boot_identity(&mut sess_1, &step_input);
    assert!(
        matches!(res_failed, Err(ExecutionError::Connector(msg)) if msg.contains("boot-identity probe pipeline did not emit authoritative output")),
        "expected authoritative output error on Failed pipeline, got {res_failed:?}"
    );
    engine_failed.release(sess_1);

    // Case 2: PipelineState::Completed (4) with zero outputs MUST fail closed.
    let mut engine_empty = WinRmConnector::new(
        make_cfg()?,
        StubTransport::new(Vec::new(), pin),
        StubAuth::new(),
    )?;
    let rpid_2 = engine_empty.derive_guid(b"munio-psrp-rpid", 1, 0)?;
    let pid_2 = engine_empty.derive_guid(b"munio-psrp-pid", 1, 3)?;
    let cmd_id_2 = format_dotnet_guid_upper(&pid_2);
    let cap_2 = encode_server_psrp_b64(
        1,
        &PsrpMessage::new(
            crate::psrp::PSRP_DESTINATION_CLIENT,
            crate::psrp::PSRP_MSG_SESSION_CAPABILITY,
            [0u8; 16],
            [0u8; 16],
            String::from("<Obj><MS><Version N=\"protocolversion\">2.3</Version></MS></Obj>"),
        )?,
    )?;
    let open_2 = encode_server_psrp_b64(
        2,
        &PsrpMessage::new(
            crate::psrp::PSRP_DESTINATION_CLIENT,
            crate::psrp::PSRP_MSG_RUNSPACEPOOL_STATE,
            rpid_2,
            [0u8; 16],
            String::from("<Obj><MS><I32 N=\"RunspaceState\">2</I32></MS></Obj>"),
        )?,
    )?;
    let done_state_2 = encode_server_psrp_b64(
        3,
        &PsrpMessage::new(
            crate::psrp::PSRP_DESTINATION_CLIENT,
            crate::psrp::PSRP_MSG_PIPELINE_STATE,
            rpid_2,
            pid_2,
            String::from("<Obj><MS><I32 N=\"PipelineState\">4</I32></MS></Obj>"),
        )?,
    )?;
    engine_empty.transport.responses = vec![
        soap_ok_resp(wrap_soap(
            "<rsp:Shell><rsp:ShellId>shell-boot-empty</rsp:ShellId></rsp:Shell>",
        )),
        soap_ok_resp(wrap_soap(&format!(
            "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\">{cap_2}</rsp:Stream><rsp:Stream Name=\"stdout\">{open_2}</rsp:Stream></rsp:ReceiveResponse>"
        ))),
        soap_ok_resp(wrap_soap(&format!(
            "<rsp:CommandResponse><rsp:CommandId>{cmd_id_2}</rsp:CommandId></rsp:CommandResponse>"
        ))),
        soap_ok_resp(wrap_soap(&format!(
            "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\" CommandId=\"{cmd_id_2}\">{done_state_2}</rsp:Stream></rsp:ReceiveResponse>"
        ))),
        soap_ok_resp(wrap_soap("<rsp:SignalResponse/>")),
        soap_ok_resp(wrap_soap("")),
    ];
    let mut sess_2 = engine_empty.acquire(&appraisal, &cred)?;
    let res_empty = engine_empty.probe_boot_identity(&mut sess_2, &step_input);
    assert!(
        matches!(res_empty, Err(ExecutionError::Connector(msg)) if msg.contains("boot-identity probe pipeline did not emit authoritative output")),
        "expected authoritative output error on empty Completed pipeline, got {res_empty:?}"
    );
    engine_empty.release(sess_2);
    Ok(())
}

#[test]
fn send_soap_checked_maps_401_and_403_to_auth_failed() -> Result<(), Box<dyn std::error::Error>> {
    let ep = WinRmEndpoint::parse("win01.corp.example:5986")?;
    let pin = test_server_cert_pin()?;
    let krb = WinRmAuthMechanism::KerberosSpnego(KerberosSpnegoConfig {
        service_principal: String::from("HTTP/win01.corp.example"),
        realm: String::from("CORP.EXAMPLE"),
        require_channel_binding: true,
        require_mutual_auth: true,
    });
    let cfg = WinRmConnectorConfig::new(
        ep,
        krb,
        JeaEndpointPolicy::default_powershell(),
        1024,
        4,
        SecretBytes::from_array([0x42; 32]),
    )?;
    let req_xml = b"<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\"><s:Header><a:MessageID xmlns:a=\"http://schemas.xmlsoap.org/ws/2004/08/addressing\">uuid:00000000-0000-0000-0000-000000000001</a:MessageID></s:Header><s:Body/></s:Envelope>";
    let req_mid = "uuid:00000000-0000-0000-0000-000000000001";
    let responses = vec![
        http_raw_resp(401, None, None, &[]),
        http_raw_resp(403, None, None, &[]),
        http_raw_resp(500, None, None, &[]),
    ];
    let mut engine = WinRmConnector::new(cfg, StubTransport::new(responses, pin), StubAuth::new())?;
    let mut conn = ();
    let mut conn_unusable = false;
    let deadline = Instant::now() + Duration::from_secs(30);
    assert!(matches!(
        engine.send_soap_checked(
            &mut conn,
            &mut conn_unusable,
            None,
            req_xml,
            req_mid,
            deadline
        ),
        Err(WinRmError::AuthFailed(_))
    ));
    assert!(conn_unusable);
    conn_unusable = false;
    assert!(matches!(
        engine.send_soap_checked(
            &mut conn,
            &mut conn_unusable,
            None,
            req_xml,
            req_mid,
            deadline
        ),
        Err(WinRmError::AuthFailed(_))
    ));
    assert!(conn_unusable);
    conn_unusable = false;
    assert!(matches!(
        engine.send_soap_checked(
            &mut conn,
            &mut conn_unusable,
            None,
            req_xml,
            req_mid,
            deadline
        ),
        Err(WinRmError::WsMan(_))
    ));
    assert!(conn_unusable);
    Ok(())
}

#[test]
fn receive_deadline_clamps_operation_timeout_and_rejects_post_call_overrun()
-> Result<(), Box<dyn std::error::Error>> {
    let ep = WinRmEndpoint::parse("win01.corp.example:5986")?;
    let pin = test_server_cert_pin()?;
    let (appraisal, cred, plan_digest) = make_appraisal_and_cred_for_step(pin, "step-clock-clamp")?;
    let krb = WinRmAuthMechanism::KerberosSpnego(KerberosSpnegoConfig {
        service_principal: String::from("HTTP/win01.corp.example"),
        realm: String::from("CORP.EXAMPLE"),
        require_channel_binding: true,
        require_mutual_auth: true,
    });
    let make_cfg = || -> Result<WinRmConnectorConfig, WinRmError> {
        WinRmConnectorConfig::new(
            ep.clone(),
            krb.clone(),
            JeaEndpointPolicy::default_powershell(),
            4096,
            4,
            SecretBytes::from_array([0x51; 32]),
        )?
        .with_operation_timeout_secs(45)?
        .with_receive_wall_budget_secs(10)
    };

    // Case 1: Fake clock advances 3s during RunspacePool Receive #1 (OperationTimeout),
    // clamping Receive #2's <w:OperationTimeout> from PT45S down to PT7S, and passing a
    // finite deadline on EVERY SOAP call (Create, Receive, Command, Signal, Delete).
    let t0 = Instant::now();
    let clock_cell = Rc::new(Cell::new(t0));
    let mut engine = WinRmConnector::with_clock(
        make_cfg()?,
        StubTransport::new(Vec::new(), pin),
        StubAuth::new(),
        FakeClock::new(Rc::clone(&clock_cell)),
    )?;
    let rpid = engine.derive_guid(b"munio-psrp-rpid", 1, 0)?;
    let pid = engine.derive_guid(b"munio-psrp-pid", 1, 4)?;
    let inv_nonce = engine.derive_invocation_nonce(1, 4)?;
    let cmd_id = format_dotnet_guid_upper(&pid);
    let cap_b64 = encode_server_psrp_b64(
        1,
        &PsrpMessage::new(
            crate::psrp::PSRP_DESTINATION_CLIENT,
            crate::psrp::PSRP_MSG_SESSION_CAPABILITY,
            [0u8; 16],
            [0u8; 16],
            String::from("<Obj><MS><Version N=\"protocolversion\">2.3</Version></MS></Obj>"),
        )?,
    )?;
    let open_b64 = encode_server_psrp_b64(
        2,
        &PsrpMessage::new(
            crate::psrp::PSRP_DESTINATION_CLIENT,
            crate::psrp::PSRP_MSG_RUNSPACEPOOL_STATE,
            rpid,
            [0u8; 16],
            String::from("<Obj><MS><I32 N=\"RunspaceState\">2</I32></MS></Obj>"),
        )?,
    )?;
    let failed_clock_json = bound_json(
        "Munio-InvokeTypedStep",
        "target-win-01",
        "step-clock-clamp",
        &plan_digest.to_hex(),
        &inv_nonce,
        &[("status", JsonValue::String(String::from("failed")))],
    )?;
    let out_b64 = encode_server_psrp_b64(
        3,
        &PsrpMessage::new(
            crate::psrp::PSRP_DESTINATION_CLIENT,
            crate::psrp::PSRP_MSG_PIPELINE_OUTPUT,
            rpid,
            pid,
            format!("<S>{}</S>", escape_xml_text(&failed_clock_json)?),
        )?,
    )?;
    let done_b64 = encode_server_psrp_b64(
        4,
        &PsrpMessage::new(
            crate::psrp::PSRP_DESTINATION_CLIENT,
            crate::psrp::PSRP_MSG_PIPELINE_STATE,
            rpid,
            pid,
            String::from("<Obj><MS><I32 N=\"PipelineState\">4</I32></MS></Obj>"),
        )?,
    )?;
    engine.transport.responses = vec![
        soap_ok_resp(wrap_soap(
            "<rsp:Shell><rsp:ShellId>shell-clock-1</rsp:ShellId></rsp:Shell>",
        )),
        operation_timeout_resp(),
        soap_ok_resp(wrap_soap(&format!(
            "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\">{cap_b64}</rsp:Stream><rsp:Stream Name=\"stdout\">{open_b64}</rsp:Stream></rsp:ReceiveResponse>"
        ))),
        soap_ok_resp(wrap_soap(&format!(
            "<rsp:CommandResponse><rsp:CommandId>{cmd_id}</rsp:CommandId></rsp:CommandResponse>"
        ))),
        operation_timeout_resp(),
        soap_ok_resp(wrap_soap(&format!(
            "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\" CommandId=\"{cmd_id}\">{out_b64}</rsp:Stream><rsp:Stream Name=\"stdout\" CommandId=\"{cmd_id}\">{done_b64}</rsp:Stream></rsp:ReceiveResponse>"
        ))),
        soap_ok_resp(wrap_soap("<rsp:SignalResponse/>")),
        soap_ok_resp(wrap_soap("")),
    ];
    engine.transport.advance_clock_on_post = Some((
        Rc::clone(&clock_cell),
        vec![
            Duration::ZERO,         // Create
            Duration::from_secs(3), // Open Receive #1 (OperationTimeout) -> 7s remaining
            Duration::from_secs(1), // Open Receive #2 -> completes within 10s budget
            Duration::ZERO,         // Command
            Duration::from_secs(4), // Pipeline Receive #1 (OperationTimeout) -> 6s remaining
            Duration::from_secs(1), // Pipeline Receive #2 -> completes within 10s budget
            Duration::ZERO,         // Signal
            Duration::ZERO,         // Delete
        ],
    ));
    let mut sess = engine.acquire(&appraisal, &cred)?;
    // Open Receive #1 clamped 45s -> 10s; Open Receive #2 clamped 45s -> 7s.
    assert!(
        engine.transport.seen_envelopes[1]
            .contains("<w:OperationTimeout>PT10S</w:OperationTimeout>")
    );
    assert!(
        engine.transport.seen_envelopes[2]
            .contains("<w:OperationTimeout>PT7S</w:OperationTimeout>")
    );
    assert_eq!(
        engine.transport.seen_deadlines[0],
        t0 + Duration::from_secs(45) + EXCHANGE_RESPONSE_GRACE
    );
    assert_eq!(
        engine.transport.seen_deadlines[1],
        t0 + Duration::from_secs(10)
    );
    assert_eq!(
        engine.transport.seen_deadlines[2],
        t0 + Duration::from_secs(10)
    );

    let step_input = AgentlessStepInput {
        target_id: String::from("target-win-01"),
        step_id: String::from("step-clock-clamp"),
        impact_class: ImpactClass::Observe,
        plan_digest,
        sealed_refs: None,
    };
    assert_eq!(
        engine.execute_step(&mut sess, &step_input)?,
        ConnectorStepResult::Failed
    );
    // Pipeline Receive #1 clamped -> PT10S; Pipeline Receive #2 clamped -> PT6S.
    assert!(
        engine.transport.seen_envelopes[4]
            .contains("<w:OperationTimeout>PT10S</w:OperationTimeout>")
    );
    assert!(
        engine.transport.seen_envelopes[5]
            .contains("<w:OperationTimeout>PT6S</w:OperationTimeout>")
    );
    // Command at t0 + 4s gets operation_timeout_secs (45s) + EXCHANGE_RESPONSE_GRACE;
    // Receive gets min(op_timeout + grace, wall_budget=10s); Signal/Delete get 45s + grace.
    assert_eq!(
        engine.transport.seen_deadlines[3],
        t0 + Duration::from_secs(4 + 45) + EXCHANGE_RESPONSE_GRACE
    );
    assert_eq!(
        engine.transport.seen_deadlines[4],
        t0 + Duration::from_secs(4 + 10)
    );
    assert_eq!(
        engine.transport.seen_deadlines[5],
        t0 + Duration::from_secs(4 + 10)
    );
    assert_eq!(
        engine.transport.seen_deadlines[6],
        t0 + Duration::from_secs(9 + 45) + EXCHANGE_RESPONSE_GRACE
    );
    engine.release(sess);
    assert_eq!(
        engine.transport.seen_deadlines[7],
        t0 + Duration::from_secs(9 + 45) + EXCHANGE_RESPONSE_GRACE
    );

    // Case 2: Post-call overrun during RunspacePool Receive rejects even if the response
    // carried Opened, skips Delete because the connection is timed-out/unusable, and closes.
    let clock_overrun_open = Rc::new(Cell::new(Instant::now()));
    let mut engine_overrun_open = WinRmConnector::with_clock(
        make_cfg()?,
        StubTransport::new(Vec::new(), pin),
        StubAuth::new(),
        FakeClock::new(Rc::clone(&clock_overrun_open)),
    )?;
    let rpid_o = engine_overrun_open.derive_guid(b"munio-psrp-rpid", 1, 0)?;
    let cap_o = encode_server_psrp_b64(
        1,
        &PsrpMessage::new(
            crate::psrp::PSRP_DESTINATION_CLIENT,
            crate::psrp::PSRP_MSG_SESSION_CAPABILITY,
            [0u8; 16],
            [0u8; 16],
            String::from("<Obj><MS><Version N=\"protocolversion\">2.3</Version></MS></Obj>"),
        )?,
    )?;
    let open_o = encode_server_psrp_b64(
        2,
        &PsrpMessage::new(
            crate::psrp::PSRP_DESTINATION_CLIENT,
            crate::psrp::PSRP_MSG_RUNSPACEPOOL_STATE,
            rpid_o,
            [0u8; 16],
            String::from("<Obj><MS><I32 N=\"RunspaceState\">2</I32></MS></Obj>"),
        )?,
    )?;
    engine_overrun_open.transport.responses = vec![
        soap_ok_resp(wrap_soap(
            "<rsp:Shell><rsp:ShellId>shell-overrun-open</rsp:ShellId></rsp:Shell>",
        )),
        soap_ok_resp(wrap_soap(&format!(
            "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\">{cap_o}</rsp:Stream><rsp:Stream Name=\"stdout\">{open_o}</rsp:Stream></rsp:ReceiveResponse>"
        ))),
        soap_ok_resp(wrap_soap("")),
    ];
    engine_overrun_open.transport.advance_clock_on_post = Some((
        Rc::clone(&clock_overrun_open),
        vec![Duration::ZERO, Duration::from_secs(10), Duration::ZERO],
    ));
    assert!(matches!(
        engine_overrun_open.acquire(&appraisal, &cred),
        Err(ExecutionError::Connector(_))
    ));
    // Because the HTTP 200 Receive completed cleanly on the wire, the connection remains
    // usable for best-effort Delete cleanup, leaving zero orphaned shells.
    assert_eq!(engine_overrun_open.transport.seen_deadlines.len(), 3);
    assert!(
        engine_overrun_open
            .transport
            .seen_envelopes
            .iter()
            .any(|e| e.contains("transfer/Delete"))
    );
    assert!(engine_overrun_open.orphaned_shells().is_empty());
    assert_eq!(engine_overrun_open.transport_adapter().close_calls, 1);

    // Case 3: Post-call overrun during Command or pipeline Receive returns ConnectionLost
    // (uncertain post-dispatch execution outcome), sends best-effort Signal(Terminate) +
    // Delete on the still-synchronized HTTP connection, closes once, leaves zero orphaned
    // shells when cleanup succeeds, and poisons the session against further pipeline execution.
    let run_overrun_case = |advance_after_cmd: Duration,
                            recv_resp: Vec<u8>,
                            advance_after_recv: Duration,
                            expect_recv: bool|
     -> Result<(), Box<dyn std::error::Error>> {
        let clk = Rc::new(Cell::new(Instant::now()));
        let mut eng = WinRmConnector::with_clock(
            make_cfg()?,
            StubTransport::new(Vec::new(), pin),
            StubAuth::new(),
            FakeClock::new(Rc::clone(&clk)),
        )?;
        let rpid_c = eng.derive_guid(b"munio-psrp-rpid", 1, 0)?;
        let pid_c = eng.derive_guid(b"munio-psrp-pid", 1, 3)?;
        let cmd_id_c = format_dotnet_guid_upper(&pid_c);
        let cap_c = encode_server_psrp_b64(
            1,
            &PsrpMessage::new(
                crate::psrp::PSRP_DESTINATION_CLIENT,
                crate::psrp::PSRP_MSG_SESSION_CAPABILITY,
                [0u8; 16],
                [0u8; 16],
                String::from("<Obj><MS><Version N=\"protocolversion\">2.3</Version></MS></Obj>"),
            )?,
        )?;
        let open_c = encode_server_psrp_b64(
            2,
            &PsrpMessage::new(
                crate::psrp::PSRP_DESTINATION_CLIENT,
                crate::psrp::PSRP_MSG_RUNSPACEPOOL_STATE,
                rpid_c,
                [0u8; 16],
                String::from("<Obj><MS><I32 N=\"RunspaceState\">2</I32></MS></Obj>"),
            )?,
        )?;
        let mut responses = vec![
            soap_ok_resp(wrap_soap(
                "<rsp:Shell><rsp:ShellId>shell-overrun-pipe</rsp:ShellId></rsp:Shell>",
            )),
            soap_ok_resp(wrap_soap(&format!(
                "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\">{cap_c}</rsp:Stream><rsp:Stream Name=\"stdout\">{open_c}</rsp:Stream></rsp:ReceiveResponse>"
            ))),
            soap_ok_resp(wrap_soap(&format!(
                "<rsp:CommandResponse><rsp:CommandId>{cmd_id_c}</rsp:CommandId></rsp:CommandResponse>"
            ))),
        ];
        let mut advances = vec![Duration::ZERO, Duration::ZERO, advance_after_cmd];
        if expect_recv {
            responses.push(recv_resp);
            advances.push(advance_after_recv);
        }
        // Supply clean SignalResponse and DeleteResponse for post-overrun teardown.
        responses.push(soap_ok_resp(wrap_soap("<rsp:SignalResponse/>")));
        responses.push(soap_ok_resp(wrap_soap("")));
        advances.push(Duration::ZERO);
        advances.push(Duration::ZERO);
        eng.transport.responses = responses;
        eng.transport.advance_clock_on_post = Some((Rc::clone(&clk), advances));

        let mut sess_c = eng.acquire(&appraisal, &cred)?;
        assert_eq!(
            eng.execute_step(&mut sess_c, &step_input)?,
            ConnectorStepResult::ConnectionLost
        );
        assert!(sess_c.is_poisoned());
        assert_eq!(sess_c.pool_state(), RunspacePoolState::Closed);
        assert!(
            eng.transport
                .seen_envelopes
                .iter()
                .any(|e| e.contains("windows/shell/Signal"))
        );
        assert!(
            eng.transport
                .seen_envelopes
                .iter()
                .any(|e| e.contains("transfer/Delete"))
        );
        assert!(eng.orphaned_shells().is_empty());
        assert_eq!(eng.transport_adapter().close_calls, 1);
        let before_retry = eng.transport.seen_envelopes.len();
        assert!(eng.execute_step(&mut sess_c, &step_input).is_err());
        assert_eq!(eng.transport.seen_envelopes.len(), before_retry);
        eng.release(sess_c);
        assert_eq!(eng.transport_adapter().close_calls, 1);
        Ok(())
    };

    // 3a: Receive returns Ok after budget overrun -> Signal + Delete + close + poisoned.
    let recv_ok_overrun = soap_ok_resp(wrap_soap(
        "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\" CommandId=\"CMD\">AA==</rsp:Stream></rsp:ReceiveResponse>",
    ));
    run_overrun_case(
        Duration::ZERO,
        recv_ok_overrun,
        Duration::from_secs(10),
        true,
    )?;
    // 3b: Receive returns OperationTimeout after budget overrun -> Signal + Delete + close + poisoned.
    run_overrun_case(
        Duration::ZERO,
        operation_timeout_resp(),
        Duration::from_secs(10),
        true,
    )?;
    // 3c: Command exchange itself overruns before CommandResponse parsed -> Signal(requested
    // cmd_id) + Delete + close + poisoned; retry sends nothing.
    run_overrun_case(
        Duration::from_secs(45) + EXCHANGE_RESPONSE_GRACE,
        operation_timeout_resp(),
        Duration::ZERO,
        false,
    )?;

    // Case 4: Stalled Create exchange exceeding operation_timeout_secs + grace fails closed,
    // and recovers the mutually-authenticated ShellId into the orphan ledger when present.
    let clock_overrun_create = Rc::new(Cell::new(Instant::now()));
    let mut engine_overrun_create = WinRmConnector::with_clock(
        make_cfg()?,
        StubTransport::new(
            vec![soap_ok_resp(wrap_soap(
                "<rsp:Shell><rsp:ShellId>shell-overrun-create</rsp:ShellId></rsp:Shell>",
            ))],
            pin,
        ),
        StubAuth::new(),
        FakeClock::new(Rc::clone(&clock_overrun_create)),
    )?;
    engine_overrun_create.transport.advance_clock_on_post = Some((
        Rc::clone(&clock_overrun_create),
        vec![Duration::from_secs(45) + EXCHANGE_RESPONSE_GRACE],
    ));
    assert!(matches!(
        engine_overrun_create.acquire(&appraisal, &cred),
        Err(ExecutionError::Connector(_))
    ));
    assert_eq!(engine_overrun_create.orphaned_shells().len(), 1);
    assert_eq!(
        engine_overrun_create.orphaned_shells()[0].shell_id,
        Some(String::from("shell-overrun-create"))
    );
    assert_eq!(
        engine_overrun_create.orphaned_shells()[0].reason,
        "create_exchange_failed_after_transmission"
    );

    // Case 4b: Stalled Create HTTP 200 WITHOUT valid server mutual auth must NOT trust or
    // record the unauthenticated ShellId in the orphan ledger.
    let clock_overrun_unauth = Rc::new(Cell::new(Instant::now()));
    let mut engine_overrun_unauth = WinRmConnector::with_clock(
        make_cfg()?,
        StubTransport::new(
            vec![http_raw_resp(
                200,
                None,
                Some("application/soap+xml;charset=UTF-8"),
                wrap_soap(
                    "<rsp:Shell><rsp:ShellId>shell-unauthenticated</rsp:ShellId></rsp:Shell>",
                )
                .as_bytes(),
            )],
            pin,
        ),
        StubAuth::new(),
        FakeClock::new(Rc::clone(&clock_overrun_unauth)),
    )?;
    engine_overrun_unauth.transport.advance_clock_on_post = Some((
        Rc::clone(&clock_overrun_unauth),
        vec![Duration::from_secs(45) + EXCHANGE_RESPONSE_GRACE],
    ));
    assert!(matches!(
        engine_overrun_unauth.acquire(&appraisal, &cred),
        Err(ExecutionError::Connector(_))
    ));
    assert_eq!(engine_overrun_unauth.orphaned_shells().len(), 1);
    assert_eq!(engine_overrun_unauth.orphaned_shells()[0].shell_id, None);
    assert_eq!(
        engine_overrun_unauth.orphaned_shells()[0].reason,
        "create_exchange_failed_after_transmission"
    );
    Ok(())
}

#[test]
fn mutual_auth_gate_multi_fragment_send_stream_binding_and_counter_overflow()
-> Result<(), Box<dyn std::error::Error>> {
    let ep = WinRmEndpoint::parse("win01.corp.example:5986")?;
    let pin = test_server_cert_pin()?;
    let (appraisal, cred, plan_digest) =
        make_appraisal_and_cred_for_step(pin, "step-send-hardening")?;
    let krb = WinRmAuthMechanism::KerberosSpnego(KerberosSpnegoConfig {
        service_principal: String::from("HTTP/win01.corp.example"),
        realm: String::from("CORP.EXAMPLE"),
        require_channel_binding: true,
        require_mutual_auth: true,
    });
    let step_input = AgentlessStepInput {
        target_id: String::from("target-win-01"),
        step_id: String::from("step-send-hardening"),
        impact_class: ImpactClass::Observe,
        plan_digest,
        sealed_refs: None,
    };

    // 1. Permissive StubAuth MUST still fail closed on invalid/missing HTTP 200 mutual auth.
    for bad_www_auth in [
        None,
        Some("Negotiate"),
        Some("Negotiate TlRMTVNTUAACAAAAAAAAAAA="), // NTLMSSP
        Some("Negotiate not-valid-base64!!!"),
        Some("Basic dXNlcjpwYXNz"),
    ] {
        let cfg = WinRmConnectorConfig::new(
            ep.clone(),
            krb.clone(),
            JeaEndpointPolicy::default_powershell(),
            1024,
            2,
            SecretBytes::from_array([0x61; 32]),
        )?;
        let mut eng = WinRmConnector::new(
            cfg,
            StubTransport::new(
                vec![http_raw_resp(
                    200,
                    bad_www_auth,
                    Some("application/soap+xml;charset=UTF-8"),
                    wrap_soap("<rsp:Shell><rsp:ShellId>shell-ma</rsp:ShellId></rsp:Shell>")
                        .as_bytes(),
                )],
                pin,
            ),
            StubAuth::new(),
        )?;
        let err = eng.acquire(&appraisal, &cred).err();
        if matches!(
            bad_www_auth,
            Some("Basic dXNlcjpwYXNz" | "Negotiate TlRMTVNTUAACAAAAAAAAAAA=")
        ) {
            assert!(
                matches!(
                    err,
                    Some(ExecutionError::CapabilityUnavailable {
                        limit_id: Some(munio_execution::LIMIT_WINRM_LEGACY_MECH),
                        ..
                    })
                ),
                "expected CapabilityUnavailable(LIMIT_WINRM_LEGACY_MECH) for legacy www_authenticate={bad_www_auth:?}, got {err:?}"
            );
        } else {
            assert!(
                matches!(err, Some(ExecutionError::AuthDenied(_))),
                "expected AuthDenied for www_authenticate={bad_www_auth:?}, got {err:?}"
            );
        }
        assert!(eng.auth_provider().mutual_auth_tokens.is_empty());
        assert_eq!(eng.transport_adapter().close_calls, 1);
    }

    // 2. Multi-fragment CREATE_PIPELINE (max_fragment_bytes=1024 -> Command + 1 Send(End="true"))
    //    with case-insensitive CommandId matching, plus SendResponse failure poisoning.
    let cfg_1024 = WinRmConnectorConfig::new(
        ep.clone(),
        krb.clone(),
        JeaEndpointPolicy::default_powershell(),
        1024,
        4,
        SecretBytes::from_array([0x62; 32]),
    )?;
    let mut eng_mf = WinRmConnector::new(
        cfg_1024,
        StubTransport::new(Vec::new(), pin),
        StubAuth::new(),
    )?;
    let rpid = eng_mf.derive_guid(b"munio-psrp-rpid", 1, 0)?;
    let pid = eng_mf.derive_guid(b"munio-psrp-pid", 1, 3)?;
    let nonce_mf = eng_mf.derive_invocation_nonce(1, 3)?;
    let cmd_id_lower = format_dotnet_guid_upper(&pid).to_ascii_lowercase();
    let cap = encode_server_psrp_b64(
        1,
        &PsrpMessage::new(
            crate::psrp::PSRP_DESTINATION_CLIENT,
            crate::psrp::PSRP_MSG_SESSION_CAPABILITY,
            [0u8; 16],
            [0u8; 16],
            String::from("<Obj><MS><Version N=\"protocolversion\">2.3</Version></MS></Obj>"),
        )?,
    )?;
    let open = encode_server_psrp_b64(
        2,
        &PsrpMessage::new(
            crate::psrp::PSRP_DESTINATION_CLIENT,
            crate::psrp::PSRP_MSG_RUNSPACEPOOL_STATE,
            rpid,
            [0u8; 16],
            String::from("<Obj><MS><I32 N=\"RunspaceState\">2</I32></MS></Obj>"),
        )?,
    )?;
    let mf_failed_json = bound_json(
        "Munio-InvokeTypedStep",
        "target-win-01",
        "step-send-hardening",
        &plan_digest.to_hex(),
        &nonce_mf,
        &[("status", JsonValue::String(String::from("failed")))],
    )?;
    let out_msg = encode_server_psrp_b64(
        3,
        &PsrpMessage::new(
            crate::psrp::PSRP_DESTINATION_CLIENT,
            crate::psrp::PSRP_MSG_PIPELINE_OUTPUT,
            rpid,
            pid,
            format!("<S>{}</S>", escape_xml_text(&mf_failed_json)?),
        )?,
    )?;
    let done_msg = encode_server_psrp_b64(
        4,
        &PsrpMessage::new(
            crate::psrp::PSRP_DESTINATION_CLIENT,
            crate::psrp::PSRP_MSG_PIPELINE_STATE,
            rpid,
            pid,
            String::from("<Obj><MS><I32 N=\"PipelineState\">4</I32></MS></Obj>"),
        )?,
    )?;
    eng_mf.transport.responses = vec![
        soap_ok_resp(wrap_soap(
            "<rsp:Shell><rsp:ShellId>shell-mf</rsp:ShellId></rsp:Shell>",
        )),
        soap_ok_resp(wrap_soap(&format!(
            "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\">{cap}</rsp:Stream><rsp:Stream Name=\"stdout\">{open}</rsp:Stream></rsp:ReceiveResponse>"
        ))),
        // Echo lowercase GUID to verify case-insensitive CommandId match.
        soap_ok_resp(wrap_soap(&format!(
            "<rsp:CommandResponse><rsp:CommandId>{cmd_id_lower}</rsp:CommandId></rsp:CommandResponse>"
        ))),
        soap_ok_resp(wrap_soap("<rsp:SendResponse/>")),
        soap_ok_resp(wrap_soap(&format!(
            "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\" CommandId=\"{cmd_id_lower}\">{out_msg}</rsp:Stream><rsp:Stream Name=\"stdout\" CommandId=\"{cmd_id_lower}\">{done_msg}</rsp:Stream></rsp:ReceiveResponse>"
        ))),
        soap_ok_resp(wrap_soap("<rsp:SignalResponse/>")),
        soap_ok_resp(wrap_soap("")),
    ];
    let mut sess = eng_mf.acquire(&appraisal, &cred)?;
    assert_eq!(eng_mf.auth_provider().mutual_auth_tokens.len(), 1);
    assert!(eng_mf.auth_provider().mutual_auth_tokens[0].is_some());
    assert_eq!(
        eng_mf.execute_step(&mut sess, &step_input)?,
        ConnectorStepResult::Failed
    );
    assert!(!sess.is_poisoned());
    // Envelope 2 = Command (fragment 0 only), Envelope 3 = Send (fragment 1 with End="true").
    assert!(eng_mf.transport.seen_envelopes[2].contains("windows/shell/Command"));
    assert!(eng_mf.transport.seen_envelopes[3].contains("windows/shell/Send"));
    assert!(eng_mf.transport.seen_envelopes[3].contains("End=\"true\""));
    eng_mf.release(sess);

    // 3. CommandResponse CommandId mismatch rejects, terminates with requested cmd_id,
    //    retires shell + closes connection once, poisons session, and blocks retries.
    let cfg_mismatch = WinRmConnectorConfig::new(
        ep.clone(),
        krb.clone(),
        JeaEndpointPolicy::default_powershell(),
        4096,
        4,
        SecretBytes::from_array([0x63; 32]),
    )?;
    let mut eng_mm = WinRmConnector::new(
        cfg_mismatch,
        StubTransport::new(Vec::new(), pin),
        StubAuth::new(),
    )?;
    let rpid_m = eng_mm.derive_guid(b"munio-psrp-rpid", 1, 0)?;
    let pid_m = eng_mm.derive_guid(b"munio-psrp-pid", 1, 3)?;
    let expected_cid_m = format_dotnet_guid_upper(&pid_m);
    let open_m = encode_server_psrp_b64(
        2,
        &PsrpMessage::new(
            crate::psrp::PSRP_DESTINATION_CLIENT,
            crate::psrp::PSRP_MSG_RUNSPACEPOOL_STATE,
            rpid_m,
            [0u8; 16],
            String::from("<Obj><MS><I32 N=\"RunspaceState\">2</I32></MS></Obj>"),
        )?,
    )?;
    eng_mm.transport.responses = vec![
        soap_ok_resp(wrap_soap(
            "<rsp:Shell><rsp:ShellId>shell-mm</rsp:ShellId></rsp:Shell>",
        )),
        soap_ok_resp(wrap_soap(&format!(
            "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\">{cap}</rsp:Stream><rsp:Stream Name=\"stdout\">{open_m}</rsp:Stream></rsp:ReceiveResponse>"
        ))),
        soap_ok_resp(wrap_soap(
            "<rsp:CommandResponse><rsp:CommandId>WRONG-COMMAND-ID</rsp:CommandId></rsp:CommandResponse>",
        )),
        soap_ok_resp(wrap_soap("<rsp:SignalResponse/>")),
        soap_ok_resp(wrap_soap("")),
    ];
    let mut sess_m = eng_mm.acquire(&appraisal, &cred)?;
    assert_eq!(
        eng_mm.execute_step(&mut sess_m, &step_input)?,
        ConnectorStepResult::ConnectionLost
    );
    assert!(sess_m.is_poisoned());
    assert_eq!(sess_m.pool_state(), RunspacePoolState::Closed);
    assert!(
        eng_mm
            .transport
            .seen_envelopes
            .iter()
            .any(|e| { e.contains("windows/shell/Signal") && e.contains(&expected_cid_m) })
    );
    assert!(
        eng_mm
            .transport
            .seen_envelopes
            .iter()
            .any(|e| e.contains("transfer/Delete"))
    );
    assert_eq!(eng_mm.transport_adapter().close_calls, 1);
    let mm_before_retry = eng_mm.transport.seen_envelopes.len();
    assert!(eng_mm.execute_step(&mut sess_m, &step_input).is_err());
    assert_eq!(eng_mm.transport.seen_envelopes.len(), mm_before_retry);
    eng_mm.release(sess_m);
    assert_eq!(eng_mm.transport_adapter().close_calls, 1);

    // 4. ReceiveResponse missing CommandId or non-stdout stream name rejects, signals, and poisons.
    for bad_stream in [
        "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\">AA==</rsp:Stream></rsp:ReceiveResponse>",
        "<rsp:ReceiveResponse><rsp:Stream Name=\"stderr\" CommandId=\"__CMD__\">AA==</rsp:Stream></rsp:ReceiveResponse>",
    ] {
        let cfg_bs = WinRmConnectorConfig::new(
            ep.clone(),
            krb.clone(),
            JeaEndpointPolicy::default_powershell(),
            4096,
            4,
            SecretBytes::from_array([0x64; 32]),
        )?;
        let mut eng_bs =
            WinRmConnector::new(cfg_bs, StubTransport::new(Vec::new(), pin), StubAuth::new())?;
        let rpid_b = eng_bs.derive_guid(b"munio-psrp-rpid", 1, 0)?;
        let pid_b = eng_bs.derive_guid(b"munio-psrp-pid", 1, 3)?;
        let cid_b = format_dotnet_guid_upper(&pid_b);
        let open_b = encode_server_psrp_b64(
            2,
            &PsrpMessage::new(
                crate::psrp::PSRP_DESTINATION_CLIENT,
                crate::psrp::PSRP_MSG_RUNSPACEPOOL_STATE,
                rpid_b,
                [0u8; 16],
                String::from("<Obj><MS><I32 N=\"RunspaceState\">2</I32></MS></Obj>"),
            )?,
        )?;
        eng_bs.transport.responses = vec![
            soap_ok_resp(wrap_soap(
                "<rsp:Shell><rsp:ShellId>shell-bs</rsp:ShellId></rsp:Shell>",
            )),
            soap_ok_resp(wrap_soap(&format!(
                "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\">{cap}</rsp:Stream><rsp:Stream Name=\"stdout\">{open_b}</rsp:Stream></rsp:ReceiveResponse>"
            ))),
            soap_ok_resp(wrap_soap(&format!(
                "<rsp:CommandResponse><rsp:CommandId>{cid_b}</rsp:CommandId></rsp:CommandResponse>"
            ))),
            soap_ok_resp(wrap_soap(&bad_stream.replace("__CMD__", &cid_b))),
            soap_ok_resp(wrap_soap("<rsp:SignalResponse/>")),
            soap_ok_resp(wrap_soap("")),
        ];
        let mut sess_b = eng_bs.acquire(&appraisal, &cred)?;
        assert_eq!(
            eng_bs.execute_step(&mut sess_b, &step_input)?,
            ConnectorStepResult::ConnectionLost
        );
        assert!(sess_b.is_poisoned());
        assert!(
            eng_bs
                .transport
                .seen_envelopes
                .iter()
                .any(|e| e.contains("windows/shell/Signal"))
        );
        eng_bs.release(sess_b);
    }

    // 5. RunspacePool open Receive with non-stdout stream name fails closed and cleans up.
    let cfg_open_stderr = WinRmConnectorConfig::new(
        ep.clone(),
        krb.clone(),
        JeaEndpointPolicy::default_powershell(),
        4096,
        2,
        SecretBytes::from_array([0x65; 32]),
    )?;
    let mut eng_os = WinRmConnector::new(
        cfg_open_stderr,
        StubTransport::new(
            vec![
                soap_ok_resp(wrap_soap(
                    "<rsp:Shell><rsp:ShellId>shell-stderr</rsp:ShellId></rsp:Shell>",
                )),
                soap_ok_resp(wrap_soap(
                    "<rsp:ReceiveResponse><rsp:Stream Name=\"stderr\">AA==</rsp:Stream></rsp:ReceiveResponse>",
                )),
                soap_ok_resp(wrap_soap("")),
            ],
            pin,
        ),
        StubAuth::new(),
    )?;
    assert!(eng_os.acquire(&appraisal, &cred).is_err());
    assert_eq!(eng_os.transport_adapter().close_calls, 1);

    // 6. Send failure (missing SendResponse) triggers Signal(terminate) and poisons session.
    let cfg_sf = WinRmConnectorConfig::new(
        ep.clone(),
        krb.clone(),
        JeaEndpointPolicy::default_powershell(),
        1024,
        4,
        SecretBytes::from_array([0x66; 32]),
    )?;
    let mut eng_sf =
        WinRmConnector::new(cfg_sf, StubTransport::new(Vec::new(), pin), StubAuth::new())?;
    let rpid_s = eng_sf.derive_guid(b"munio-psrp-rpid", 1, 0)?;
    let pid_s = eng_sf.derive_guid(b"munio-psrp-pid", 1, 3)?;
    let cid_s = format_dotnet_guid_upper(&pid_s);
    let open_s = encode_server_psrp_b64(
        2,
        &PsrpMessage::new(
            crate::psrp::PSRP_DESTINATION_CLIENT,
            crate::psrp::PSRP_MSG_RUNSPACEPOOL_STATE,
            rpid_s,
            [0u8; 16],
            String::from("<Obj><MS><I32 N=\"RunspaceState\">2</I32></MS></Obj>"),
        )?,
    )?;
    eng_sf.transport.responses = vec![
        soap_ok_resp(wrap_soap(
            "<rsp:Shell><rsp:ShellId>shell-sf</rsp:ShellId></rsp:Shell>",
        )),
        soap_ok_resp(wrap_soap(&format!(
            "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\">{cap}</rsp:Stream><rsp:Stream Name=\"stdout\">{open_s}</rsp:Stream></rsp:ReceiveResponse>"
        ))),
        soap_ok_resp(wrap_soap(&format!(
            "<rsp:CommandResponse><rsp:CommandId>{cid_s}</rsp:CommandId></rsp:CommandResponse>"
        ))),
        soap_ok_resp(wrap_soap("")), // Invalid SendResponse (missing <rsp:SendResponse/>)
        soap_ok_resp(wrap_soap("<rsp:SignalResponse/>")),
        soap_ok_resp(wrap_soap("")),
    ];
    let mut sess_s = eng_sf.acquire(&appraisal, &cred)?;
    assert_eq!(
        eng_sf.execute_step(&mut sess_s, &step_input)?,
        ConnectorStepResult::ConnectionLost
    );
    assert!(sess_s.is_poisoned());
    assert!(
        eng_sf
            .transport
            .seen_envelopes
            .iter()
            .any(|e| e.contains("windows/shell/Signal"))
    );
    eng_sf.release(sess_s);

    // 7. session_counter overflow in acquire closes connection before returning Err.
    let cfg_ov = WinRmConnectorConfig::new(
        ep,
        krb,
        JeaEndpointPolicy::default_powershell(),
        4096,
        2,
        SecretBytes::from_array([0x67; 32]),
    )?;
    let mut eng_ov =
        WinRmConnector::new(cfg_ov, StubTransport::new(Vec::new(), pin), StubAuth::new())?;
    eng_ov.session_counter = u64::MAX;
    assert!(eng_ov.acquire(&appraisal, &cred).is_err());
    assert_eq!(eng_ov.transport_adapter().close_calls, 1);
    Ok(())
}

#[test]
fn command_dispatch_failures_poison_terminate_retire_and_block_retries()
-> Result<(), Box<dyn std::error::Error>> {
    let ep = WinRmEndpoint::parse("win01.corp.example:5986")?;
    let pin = test_server_cert_pin()?;
    let (appraisal, cred, plan_digest) = make_appraisal_and_cred_for_step(pin, "step-cmd-failure")?;
    let krb = WinRmAuthMechanism::KerberosSpnego(KerberosSpnegoConfig {
        service_principal: String::from("HTTP/win01.corp.example"),
        realm: String::from("CORP.EXAMPLE"),
        require_channel_binding: true,
        require_mutual_auth: true,
    });
    let step_input = AgentlessStepInput {
        target_id: String::from("target-win-01"),
        step_id: String::from("step-cmd-failure"),
        impact_class: ImpactClass::Observe,
        plan_digest,
        sealed_refs: None,
    };
    let cap = encode_server_psrp_b64(
        1,
        &PsrpMessage::new(
            crate::psrp::PSRP_DESTINATION_CLIENT,
            crate::psrp::PSRP_MSG_SESSION_CAPABILITY,
            [0u8; 16],
            [0u8; 16],
            String::from("<Obj><MS><Version N=\"protocolversion\">2.3</Version></MS></Obj>"),
        )?,
    )?;
    type TestConnector = WinRmConnector<StubTransport, StubAuth>;
    let make_eng =
        |seed_byte: u8| -> Result<(TestConnector, String, String), Box<dyn std::error::Error>> {
            let cfg = WinRmConnectorConfig::new(
                ep.clone(),
                krb.clone(),
                JeaEndpointPolicy::default_powershell(),
                4096,
                4,
                SecretBytes::from_array([seed_byte; 32]),
            )?;
            let eng =
                WinRmConnector::new(cfg, StubTransport::new(Vec::new(), pin), StubAuth::new())?;
            let rpid = eng.derive_guid(b"munio-psrp-rpid", 1, 0)?;
            let pid = eng.derive_guid(b"munio-psrp-pid", 1, 3)?;
            let open = encode_server_psrp_b64(
                2,
                &PsrpMessage::new(
                    crate::psrp::PSRP_DESTINATION_CLIENT,
                    crate::psrp::PSRP_MSG_RUNSPACEPOOL_STATE,
                    rpid,
                    [0u8; 16],
                    String::from("<Obj><MS><I32 N=\"RunspaceState\">2</I32></MS></Obj>"),
                )?,
            )?;
            Ok((eng, open, format_dotnet_guid_upper(&pid)))
        };

    // 1. Transport ConnectionLost on Command dispatch -> returns ConnectionLost, poisons and
    //    closes once WITHOUT issuing Signal/Delete on dead socket, retry sends zero envelopes.
    let (mut eng_cl, open_cl, _cid_cl) = make_eng(0x71)?;
    eng_cl.transport.responses = vec![
        soap_ok_resp(wrap_soap(
            "<rsp:Shell><rsp:ShellId>shell-cl</rsp:ShellId></rsp:Shell>",
        )),
        soap_ok_resp(wrap_soap(&format!(
            "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\">{cap}</rsp:Stream><rsp:Stream Name=\"stdout\">{open_cl}</rsp:Stream></rsp:ReceiveResponse>"
        ))),
    ];
    eng_cl.transport.fail_connection_lost_at = Some(3);
    let mut sess_cl = eng_cl.acquire(&appraisal, &cred)?;
    assert_eq!(
        eng_cl.execute_step(&mut sess_cl, &step_input)?,
        ConnectorStepResult::ConnectionLost
    );
    assert!(sess_cl.is_poisoned());
    assert_eq!(sess_cl.pool_state(), RunspacePoolState::Closed);
    assert_eq!(eng_cl.transport_adapter().close_calls, 1);
    assert!(
        !eng_cl
            .transport
            .seen_envelopes
            .iter()
            .any(|e| e.contains("windows/shell/Signal") || e.contains("transfer/Delete"))
    );
    let cl_before_retry = eng_cl.transport.seen_envelopes.len();
    assert!(eng_cl.execute_step(&mut sess_cl, &step_input).is_err());
    assert_eq!(eng_cl.transport.seen_envelopes.len(), cl_before_retry);
    assert!(matches!(
        eng_cl.send_session_soap_checked(
            &mut sess_cl,
            None,
            b"<s/>",
            "uuid:closed",
            Instant::now() + Duration::from_secs(5),
        ),
        Err(WinRmError::ConnectionLost(_))
    ));
    eng_cl.release(sess_cl);
    assert_eq!(eng_cl.transport_adapter().close_calls, 1);

    // 2. HTTP 500 SOAP Fault on Command dispatch -> returns ConnectionLost (uncertain
    //    post-dispatch outcome), Signal(requested cmd_id) + Delete + close once + poisoned +
    //    retry sends zero envelopes.
    let (mut eng_http, open_http, cid_http) = make_eng(0x72)?;
    let cmd_fault_body = wrap_soap(
        "<s:Fault><s:Code><s:Value>s:Receiver</s:Value><s:Subcode><s:Value>w:InternalError</s:Value></s:Subcode></s:Code>\
        <s:Reason><s:Text>transient fault</s:Text></s:Reason></s:Fault>",
    );
    let cmd_fault = http_raw_resp(
        500,
        None,
        Some("application/soap+xml;charset=UTF-8"),
        cmd_fault_body.as_bytes(),
    );
    eng_http.transport.responses = vec![
        soap_ok_resp(wrap_soap(
            "<rsp:Shell><rsp:ShellId>shell-http500</rsp:ShellId></rsp:Shell>",
        )),
        soap_ok_resp(wrap_soap(&format!(
            "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\">{cap}</rsp:Stream><rsp:Stream Name=\"stdout\">{open_http}</rsp:Stream></rsp:ReceiveResponse>"
        ))),
        cmd_fault,
        soap_ok_resp(wrap_soap("<rsp:SignalResponse/>")),
        soap_ok_resp(wrap_soap("")),
    ];
    let mut sess_http = eng_http.acquire(&appraisal, &cred)?;
    assert_eq!(
        eng_http.execute_step(&mut sess_http, &step_input)?,
        ConnectorStepResult::ConnectionLost
    );
    assert!(sess_http.is_poisoned());
    assert_eq!(sess_http.pool_state(), RunspacePoolState::Closed);
    assert!(
        eng_http
            .transport
            .seen_envelopes
            .iter()
            .any(|e| { e.contains("windows/shell/Signal") && e.contains(&cid_http) })
    );
    assert!(
        eng_http
            .transport
            .seen_envelopes
            .iter()
            .any(|e| e.contains("transfer/Delete"))
    );
    assert_eq!(eng_http.transport_adapter().close_calls, 1);
    let http_before_retry = eng_http.transport.seen_envelopes.len();
    assert!(eng_http.execute_step(&mut sess_http, &step_input).is_err());
    assert_eq!(eng_http.transport.seen_envelopes.len(), http_before_retry);
    eng_http.release(sess_http);
    assert_eq!(eng_http.transport_adapter().close_calls, 1);

    // 3. Invalid CommandResponse XML -> returns ConnectionLost + Signal(requested cmd_id) +
    //    Delete + close once + poisoned + retry sends zero envelopes.
    let (mut eng_bad, open_bad, cid_bad) = make_eng(0x73)?;
    eng_bad.transport.responses = vec![
        soap_ok_resp(wrap_soap(
            "<rsp:Shell><rsp:ShellId>shell-bad-cmd-resp</rsp:ShellId></rsp:Shell>",
        )),
        soap_ok_resp(wrap_soap(&format!(
            "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\">{cap}</rsp:Stream><rsp:Stream Name=\"stdout\">{open_bad}</rsp:Stream></rsp:ReceiveResponse>"
        ))),
        soap_ok_resp(wrap_soap("<rsp:UnexpectedNotCommandResponse/>")),
        soap_ok_resp(wrap_soap("<rsp:SignalResponse/>")),
        soap_ok_resp(wrap_soap("")),
    ];
    let mut sess_bad = eng_bad.acquire(&appraisal, &cred)?;
    assert_eq!(
        eng_bad.execute_step(&mut sess_bad, &step_input)?,
        ConnectorStepResult::ConnectionLost
    );
    assert!(sess_bad.is_poisoned());
    assert_eq!(sess_bad.pool_state(), RunspacePoolState::Closed);
    assert!(
        eng_bad
            .transport
            .seen_envelopes
            .iter()
            .any(|e| { e.contains("windows/shell/Signal") && e.contains(&cid_bad) })
    );
    assert!(
        eng_bad
            .transport
            .seen_envelopes
            .iter()
            .any(|e| e.contains("transfer/Delete"))
    );
    assert_eq!(eng_bad.transport_adapter().close_calls, 1);
    let bad_before_retry = eng_bad.transport.seen_envelopes.len();
    assert!(eng_bad.execute_step(&mut sess_bad, &step_input).is_err());
    assert_eq!(eng_bad.transport.seen_envelopes.len(), bad_before_retry);
    eng_bad.release(sess_bad);
    assert_eq!(eng_bad.transport_adapter().close_calls, 1);

    // 4. Transport ConnectionLost during active Receive -> returns ConnectionLost, poisons
    //    and closes once WITHOUT issuing Signal/Delete on dead socket.
    let (mut eng_rcl, open_rcl, cid_rcl) = make_eng(0x74)?;
    eng_rcl.transport.responses = vec![
        soap_ok_resp(wrap_soap(
            "<rsp:Shell><rsp:ShellId>shell-rcl</rsp:ShellId></rsp:Shell>",
        )),
        soap_ok_resp(wrap_soap(&format!(
            "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\">{cap}</rsp:Stream><rsp:Stream Name=\"stdout\">{open_rcl}</rsp:Stream></rsp:ReceiveResponse>"
        ))),
        soap_ok_resp(wrap_soap(&format!(
            "<rsp:CommandResponse><rsp:CommandId>{cid_rcl}</rsp:CommandId></rsp:CommandResponse>"
        ))),
    ];
    eng_rcl.transport.fail_connection_lost_at = Some(4);
    let mut sess_rcl = eng_rcl.acquire(&appraisal, &cred)?;
    assert_eq!(
        eng_rcl.execute_step(&mut sess_rcl, &step_input)?,
        ConnectorStepResult::ConnectionLost
    );
    assert!(sess_rcl.is_poisoned());
    assert_eq!(sess_rcl.pool_state(), RunspacePoolState::Closed);
    assert_eq!(eng_rcl.transport_adapter().close_calls, 1);
    assert!(
        !eng_rcl
            .transport
            .seen_envelopes
            .iter()
            .any(|e| e.contains("windows/shell/Signal") || e.contains("transfer/Delete"))
    );
    eng_rcl.release(sess_rcl);
    assert_eq!(eng_rcl.transport_adapter().close_calls, 1);
    Ok(())
}

#[test]
fn interleaved_two_session_lifecycle_isolates_identifier_namespaces()
-> Result<(), Box<dyn std::error::Error>> {
    let ep = WinRmEndpoint::parse("win01.corp.example:5986")?;
    let pin = test_server_cert_pin()?;
    let (appraisal, cred, plan_digest) = make_appraisal_and_cred_for_step(pin, "step-interleaved")?;
    let krb = WinRmAuthMechanism::KerberosSpnego(KerberosSpnegoConfig {
        service_principal: String::from("HTTP/win01.corp.example"),
        realm: String::from("CORP.EXAMPLE"),
        require_channel_binding: true,
        require_mutual_auth: true,
    });
    let step_input = AgentlessStepInput {
        target_id: String::from("target-win-01"),
        step_id: String::from("step-interleaved"),
        impact_class: ImpactClass::Observe,
        plan_digest,
        sealed_refs: None,
    };
    let cfg = WinRmConnectorConfig::new(
        ep,
        krb,
        JeaEndpointPolicy::default_powershell(),
        4096,
        4,
        SecretBytes::from_array([0x7A; 32]),
    )?;
    let mut eng = WinRmConnector::new(cfg, StubTransport::new(Vec::new(), pin), StubAuth::new())?;

    let rpid_1 = eng.derive_guid(b"munio-psrp-rpid", 1, 0)?;
    let rpid_2 = eng.derive_guid(b"munio-psrp-rpid", 2, 0)?;
    let pid_1 = eng.derive_guid(b"munio-psrp-pid", 1, 3)?;
    let pid_2 = eng.derive_guid(b"munio-psrp-pid", 2, 3)?;
    let nonce_1 = eng.derive_invocation_nonce(1, 3)?;
    let nonce_2 = eng.derive_invocation_nonce(2, 3)?;
    let cid_1 = format_dotnet_guid_upper(&pid_1);
    let cid_2 = format_dotnet_guid_upper(&pid_2);
    let expected_cmd_mid_1 = format_message_id(&eng.derive_guid(b"munio-wsman-mid", 1, 4)?);
    let expected_cmd_mid_2 = format_message_id(&eng.derive_guid(b"munio-wsman-mid", 2, 4)?);
    let expected_del_mid_1 = format_message_id(&eng.derive_guid(b"munio-wsman-del", 1, 7)?);
    let expected_del_mid_2 = format_message_id(&eng.derive_guid(b"munio-wsman-del", 2, 7)?);

    let cap = encode_server_psrp_b64(
        1,
        &PsrpMessage::new(
            crate::psrp::PSRP_DESTINATION_CLIENT,
            crate::psrp::PSRP_MSG_SESSION_CAPABILITY,
            [0u8; 16],
            [0u8; 16],
            String::from("<Obj><MS><Version N=\"protocolversion\">2.3</Version></MS></Obj>"),
        )?,
    )?;
    let open_1 = encode_server_psrp_b64(
        2,
        &PsrpMessage::new(
            crate::psrp::PSRP_DESTINATION_CLIENT,
            crate::psrp::PSRP_MSG_RUNSPACEPOOL_STATE,
            rpid_1,
            [0u8; 16],
            String::from("<Obj><MS><I32 N=\"RunspaceState\">2</I32></MS></Obj>"),
        )?,
    )?;
    let open_2 = encode_server_psrp_b64(
        2,
        &PsrpMessage::new(
            crate::psrp::PSRP_DESTINATION_CLIENT,
            crate::psrp::PSRP_MSG_RUNSPACEPOOL_STATE,
            rpid_2,
            [0u8; 16],
            String::from("<Obj><MS><I32 N=\"RunspaceState\">2</I32></MS></Obj>"),
        )?,
    )?;
    let json_1 = bound_json(
        "Munio-InvokeTypedStep",
        "target-win-01",
        "step-interleaved",
        &plan_digest.to_hex(),
        &nonce_1,
        &[("status", JsonValue::String(String::from("failed")))],
    )?;
    let out_1 = encode_server_psrp_b64(
        3,
        &PsrpMessage::new(
            crate::psrp::PSRP_DESTINATION_CLIENT,
            crate::psrp::PSRP_MSG_PIPELINE_OUTPUT,
            rpid_1,
            pid_1,
            format!("<S>{}</S>", escape_xml_text(&json_1)?),
        )?,
    )?;
    let done_1 = encode_server_psrp_b64(
        4,
        &PsrpMessage::new(
            crate::psrp::PSRP_DESTINATION_CLIENT,
            crate::psrp::PSRP_MSG_PIPELINE_STATE,
            rpid_1,
            pid_1,
            String::from("<Obj><MS><I32 N=\"PipelineState\">4</I32></MS></Obj>"),
        )?,
    )?;
    let json_2 = bound_json(
        "Munio-InvokeTypedStep",
        "target-win-01",
        "step-interleaved",
        &plan_digest.to_hex(),
        &nonce_2,
        &[("status", JsonValue::String(String::from("failed")))],
    )?;
    let out_2 = encode_server_psrp_b64(
        3,
        &PsrpMessage::new(
            crate::psrp::PSRP_DESTINATION_CLIENT,
            crate::psrp::PSRP_MSG_PIPELINE_OUTPUT,
            rpid_2,
            pid_2,
            format!("<S>{}</S>", escape_xml_text(&json_2)?),
        )?,
    )?;
    let done_2 = encode_server_psrp_b64(
        4,
        &PsrpMessage::new(
            crate::psrp::PSRP_DESTINATION_CLIENT,
            crate::psrp::PSRP_MSG_PIPELINE_STATE,
            rpid_2,
            pid_2,
            String::from("<Obj><MS><I32 N=\"PipelineState\">4</I32></MS></Obj>"),
        )?,
    )?;

    eng.transport.responses = vec![
        // Acquire sess_1 (session_id = 1)
        soap_ok_resp(wrap_soap(
            "<rsp:Shell><rsp:ShellId>shell-s1</rsp:ShellId></rsp:Shell>",
        )),
        soap_ok_resp(wrap_soap(&format!(
            "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\">{cap}</rsp:Stream><rsp:Stream Name=\"stdout\">{open_1}</rsp:Stream></rsp:ReceiveResponse>"
        ))),
        // Acquire sess_2 (session_id = 2) BEFORE running pipeline on sess_1!
        soap_ok_resp(wrap_soap(
            "<rsp:Shell><rsp:ShellId>shell-s2</rsp:ShellId></rsp:Shell>",
        )),
        soap_ok_resp(wrap_soap(&format!(
            "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\">{cap}</rsp:Stream><rsp:Stream Name=\"stdout\">{open_2}</rsp:Stream></rsp:ReceiveResponse>"
        ))),
        // Execute pipeline on sess_1 (must STILL use session_id = 1!)
        soap_ok_resp(wrap_soap(&format!(
            "<rsp:CommandResponse><rsp:CommandId>{cid_1}</rsp:CommandId></rsp:CommandResponse>"
        ))),
        soap_ok_resp(wrap_soap(&format!(
            "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\" CommandId=\"{cid_1}\">{out_1}</rsp:Stream><rsp:Stream Name=\"stdout\" CommandId=\"{cid_1}\">{done_1}</rsp:Stream></rsp:ReceiveResponse>"
        ))),
        soap_ok_resp(wrap_soap("<rsp:SignalResponse/>")),
        // Execute pipeline on sess_2 (must use session_id = 2!)
        soap_ok_resp(wrap_soap(&format!(
            "<rsp:CommandResponse><rsp:CommandId>{cid_2}</rsp:CommandId></rsp:CommandResponse>"
        ))),
        soap_ok_resp(wrap_soap(&format!(
            "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\" CommandId=\"{cid_2}\">{out_2}</rsp:Stream><rsp:Stream Name=\"stdout\" CommandId=\"{cid_2}\">{done_2}</rsp:Stream></rsp:ReceiveResponse>"
        ))),
        soap_ok_resp(wrap_soap("<rsp:SignalResponse/>")),
        // Release sess_1 then sess_2
        soap_ok_resp(wrap_soap("")),
        soap_ok_resp(wrap_soap("")),
    ];

    let mut sess_1 = eng.acquire(&appraisal, &cred)?;
    let mut sess_2 = eng.acquire(&appraisal, &cred)?;
    assert_eq!(
        eng.execute_step(&mut sess_1, &step_input)?,
        ConnectorStepResult::Failed
    );
    assert_eq!(
        eng.execute_step(&mut sess_2, &step_input)?,
        ConnectorStepResult::Failed
    );
    eng.release(sess_1);
    eng.release(sess_2);

    // Verify sess_1's Command and Delete MessageIDs remained anchored to session_id = 1,
    // and sess_2's remained anchored to session_id = 2, with zero collisions across all 12 IDs.
    assert_eq!(eng.transport.seen_message_ids[4], expected_cmd_mid_1);
    assert_eq!(eng.transport.seen_message_ids[7], expected_cmd_mid_2);
    assert_eq!(eng.transport.seen_message_ids[10], expected_del_mid_1);
    assert_eq!(eng.transport.seen_message_ids[11], expected_del_mid_2);
    let unique: std::collections::BTreeSet<&String> =
        eng.transport.seen_message_ids.iter().collect();
    assert_eq!(unique.len(), eng.transport.seen_message_ids.len());
    Ok(())
}

#[test]
fn uncorrelated_receive_operation_timeout_fault_fails_closed()
-> Result<(), Box<dyn std::error::Error>> {
    let ep = WinRmEndpoint::parse("win01.corp.example:5986")?;
    let pin = test_server_cert_pin()?;
    let (appraisal, cred, plan_digest) = make_appraisal_and_cred_for_step(pin, "step-fault-corr")?;
    let krb = WinRmAuthMechanism::KerberosSpnego(KerberosSpnegoConfig {
        service_principal: String::from("HTTP/win01.corp.example"),
        realm: String::from("CORP.EXAMPLE"),
        require_channel_binding: true,
        require_mutual_auth: true,
    });
    let step_input = AgentlessStepInput {
        target_id: String::from("target-win-01"),
        step_id: String::from("step-fault-corr"),
        impact_class: ImpactClass::Observe,
        plan_digest,
        sealed_refs: None,
    };
    let cap = encode_server_psrp_b64(
        1,
        &PsrpMessage::new(
            crate::psrp::PSRP_DESTINATION_CLIENT,
            crate::psrp::PSRP_MSG_SESSION_CAPABILITY,
            [0u8; 16],
            [0u8; 16],
            String::from("<Obj><MS><Version N=\"protocolversion\">2.3</Version></MS></Obj>"),
        )?,
    )?;
    let missing_relates_body = format!(
        "<s:Envelope xmlns:s=\"{SOAP_NS}\" xmlns:a=\"{WSA_NS}\" xmlns:f=\"{FAULT_NS}\">\
        <s:Header/><s:Body><s:Fault>\
        <s:Code><s:Value>s:Receiver</s:Value><s:Subcode><s:Value>w:TimedOut</s:Value></s:Subcode></s:Code>\
        <s:Reason><s:Text>Timed out.</s:Text></s:Reason>\
        <s:Detail><f:WSManFault Code=\"{WSMAN_FAULT_CODE_OPERATION_TIMEDOUT}\"/></s:Detail>\
        </s:Fault></s:Body></s:Envelope>"
    );
    let missing_relates_timeout = http_raw_resp(
        500,
        None,
        Some("application/soap+xml;charset=UTF-8"),
        missing_relates_body.as_bytes(),
    );
    let mismatched_relates_body = format!(
        "<s:Envelope xmlns:s=\"{SOAP_NS}\" xmlns:a=\"{WSA_NS}\" xmlns:f=\"{FAULT_NS}\">\
        <s:Header><a:RelatesTo>uuid:00000000-0000-0000-0000-000000000000</a:RelatesTo></s:Header>\
        <s:Body><s:Fault>\
        <s:Code><s:Value>s:Receiver</s:Value><s:Subcode><s:Value>w:TimedOut</s:Value></s:Subcode></s:Code>\
        <s:Reason><s:Text>Timed out.</s:Text></s:Reason>\
        <s:Detail><f:WSManFault Code=\"{WSMAN_FAULT_CODE_OPERATION_TIMEDOUT}\"/></s:Detail>\
        </s:Fault></s:Body></s:Envelope>"
    );
    let mismatched_relates_timeout = http_raw_resp(
        500,
        None,
        Some("application/soap+xml;charset=UTF-8"),
        mismatched_relates_body.as_bytes(),
    );

    // Both missing and mismatched RelatesTo on OperationTimeout MUST fail closed in both
    // RunspacePool open Receive and active pipeline Receive (never treated as idle poll).
    for (idx, bad_fault) in [missing_relates_timeout, mismatched_relates_timeout]
        .into_iter()
        .enumerate()
    {
        let seed_byte = u8::try_from(0x80 + idx).unwrap_or(0x80);
        // 1. RunspacePool open Receive rejects uncorrelated OperationTimeout immediately.
        let cfg_open = WinRmConnectorConfig::new(
            ep.clone(),
            krb.clone(),
            JeaEndpointPolicy::default_powershell(),
            4096,
            4,
            SecretBytes::from_array([seed_byte; 32]),
        )?;
        let mut eng_open = WinRmConnector::new(
            cfg_open,
            StubTransport::new(
                vec![
                    soap_ok_resp(wrap_soap(
                        "<rsp:Shell><rsp:ShellId>shell-uncorr-open</rsp:ShellId></rsp:Shell>",
                    )),
                    bad_fault.clone(),
                ],
                pin,
            ),
            StubAuth::new(),
        )?;
        assert!(eng_open.acquire(&appraisal, &cred).is_err());
        assert_eq!(eng_open.transport_adapter().close_calls, 1);

        // 2. Active pipeline Receive rejects uncorrelated OperationTimeout, returns
        //    ConnectionLost (uncertain post-dispatch outcome), retires and closes without
        //    reusing the desynchronized connection, and poisons the session.
        let cfg_pipe = WinRmConnectorConfig::new(
            ep.clone(),
            krb.clone(),
            JeaEndpointPolicy::default_powershell(),
            4096,
            4,
            SecretBytes::from_array([seed_byte + 0x10; 32]),
        )?;
        let mut eng_pipe = WinRmConnector::new(
            cfg_pipe,
            StubTransport::new(Vec::new(), pin),
            StubAuth::new(),
        )?;
        let rpid = eng_pipe.derive_guid(b"munio-psrp-rpid", 1, 0)?;
        let pid = eng_pipe.derive_guid(b"munio-psrp-pid", 1, 3)?;
        let cid = format_dotnet_guid_upper(&pid);
        let open = encode_server_psrp_b64(
            2,
            &PsrpMessage::new(
                crate::psrp::PSRP_DESTINATION_CLIENT,
                crate::psrp::PSRP_MSG_RUNSPACEPOOL_STATE,
                rpid,
                [0u8; 16],
                String::from("<Obj><MS><I32 N=\"RunspaceState\">2</I32></MS></Obj>"),
            )?,
        )?;
        eng_pipe.transport.responses = vec![
            soap_ok_resp(wrap_soap(
                "<rsp:Shell><rsp:ShellId>shell-uncorr-pipe</rsp:ShellId></rsp:Shell>",
            )),
            soap_ok_resp(wrap_soap(&format!(
                "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\">{cap}</rsp:Stream><rsp:Stream Name=\"stdout\">{open}</rsp:Stream></rsp:ReceiveResponse>"
            ))),
            soap_ok_resp(wrap_soap(&format!(
                "<rsp:CommandResponse><rsp:CommandId>{cid}</rsp:CommandId></rsp:CommandResponse>"
            ))),
            bad_fault,
        ];
        let mut sess = eng_pipe.acquire(&appraisal, &cred)?;
        assert_eq!(
            eng_pipe.execute_step(&mut sess, &step_input)?,
            ConnectorStepResult::ConnectionLost
        );
        assert!(sess.is_poisoned());
        assert_eq!(eng_pipe.transport_adapter().close_calls, 1);
        assert!(
            !eng_pipe
                .transport
                .seen_envelopes
                .iter()
                .any(|e| e.contains("windows/shell/Signal") || e.contains("transfer/Delete"))
        );
        eng_pipe.release(sess);
        assert_eq!(eng_pipe.transport_adapter().close_calls, 1);
    }
    Ok(())
}

#[test]
fn spnego_neg_state_framing_fault_and_shell_command_id_hardening()
-> Result<(), Box<dyn std::error::Error>> {
    let ep = WinRmEndpoint::parse("win01.corp.example:5986")?;
    let pin = test_server_cert_pin()?;
    let (appraisal, cred, plan_digest) = make_appraisal_and_cred_for_step(pin, "step-framing")?;
    let krb = WinRmAuthMechanism::KerberosSpnego(KerberosSpnegoConfig {
        service_principal: String::from("HTTP/win01.corp.example"),
        realm: String::from("CORP.EXAMPLE"),
        require_channel_binding: true,
        require_mutual_auth: true,
    });
    let make_cfg = |seed: u8| -> Result<WinRmConnectorConfig, WinRmError> {
        WinRmConnectorConfig::new(
            ep.clone(),
            krb.clone(),
            JeaEndpointPolicy::default_powershell(),
            4096,
            4,
            SecretBytes::from_array([seed; 32]),
        )
    };

    // 1. Repeated bare `401 Negotiate` after auth already started fails closed.
    let mut eng_bare = WinRmConnector::new(
        make_cfg(0x91)?,
        StubTransport::new(vec![http_raw_resp(401, Some("Negotiate"), None, &[])], pin),
        StubAuth::new(),
    )?;
    assert!(matches!(
        eng_bare.acquire(&appraisal, &cred),
        Err(ExecutionError::AuthDenied(_))
    ));

    // 2. HTTP 401 with SPNEGO Reject or AcceptCompleted fails closed.
    for bad_401 in [VALID_SERVER_SPNEGO_REJECT, VALID_SERVER_SPNEGO_COMPLETE] {
        let mut eng = WinRmConnector::new(
            make_cfg(0x92)?,
            StubTransport::new(vec![http_raw_resp(401, Some(bad_401), None, &[])], pin),
            StubAuth::new(),
        )?;
        assert!(matches!(
            eng.acquire(&appraisal, &cred),
            Err(ExecutionError::AuthDenied(_))
        ));
    }

    // 3. HTTP 200 mutual auth with SPNEGO AcceptIncomplete, RequestMic, or Reject fails closed.
    let ok_body = wrap_soap("<rsp:Shell><rsp:ShellId>shell-neg</rsp:ShellId></rsp:Shell>");
    for bad_200 in [
        VALID_SERVER_SPNEGO_CONTINUE,
        VALID_SERVER_SPNEGO_REQUEST_MIC,
        VALID_SERVER_SPNEGO_REJECT,
    ] {
        let mut eng = WinRmConnector::new(
            make_cfg(0x93)?,
            StubTransport::new(
                vec![http_raw_resp(
                    200,
                    Some(bad_200),
                    Some("application/soap+xml;charset=UTF-8"),
                    ok_body.as_bytes(),
                )],
                pin,
            ),
            StubAuth::new(),
        )?;
        assert!(matches!(
            eng.acquire(&appraisal, &cred),
            Err(ExecutionError::AuthDenied(_))
        ));
    }

    // 4. Malformed HTTP/1.1 raw framing mid-pipeline returns ConnectionLost, skips Signal and
    //    Delete on the desynchronized connection, closes once, and poisons the session.
    let mut eng_frame = WinRmConnector::new(
        make_cfg(0x94)?,
        StubTransport::new(Vec::new(), pin),
        StubAuth::new(),
    )?;
    let rpid = eng_frame.derive_guid(b"munio-psrp-rpid", 1, 0)?;
    let pid = eng_frame.derive_guid(b"munio-psrp-pid", 1, 3)?;
    let cid = format_dotnet_guid_upper(&pid);
    let cap = encode_server_psrp_b64(
        1,
        &PsrpMessage::new(
            crate::psrp::PSRP_DESTINATION_CLIENT,
            crate::psrp::PSRP_MSG_SESSION_CAPABILITY,
            [0u8; 16],
            [0u8; 16],
            String::from("<Obj><MS><Version N=\"protocolversion\">2.3</Version></MS></Obj>"),
        )?,
    )?;
    let open = encode_server_psrp_b64(
        2,
        &PsrpMessage::new(
            crate::psrp::PSRP_DESTINATION_CLIENT,
            crate::psrp::PSRP_MSG_RUNSPACEPOOL_STATE,
            rpid,
            [0u8; 16],
            String::from("<Obj><MS><I32 N=\"RunspaceState\">2</I32></MS></Obj>"),
        )?,
    )?;
    eng_frame.transport.responses = vec![
        soap_ok_resp(wrap_soap(
            "<rsp:Shell><rsp:ShellId>shell-frame</rsp:ShellId></rsp:Shell>",
        )),
        soap_ok_resp(wrap_soap(&format!(
            "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\">{cap}</rsp:Stream><rsp:Stream Name=\"stdout\">{open}</rsp:Stream></rsp:ReceiveResponse>"
        ))),
        soap_ok_resp(wrap_soap(&format!(
            "<rsp:CommandResponse><rsp:CommandId>{cid}</rsp:CommandId></rsp:CommandResponse>"
        ))),
        b"NOT-HTTP-1.1 GARBAGE\r\n\r\n".to_vec(),
    ];
    let step_input = AgentlessStepInput {
        target_id: String::from("target-win-01"),
        step_id: String::from("step-framing"),
        impact_class: ImpactClass::Observe,
        plan_digest,
        sealed_refs: None,
    };
    let mut sess_f = eng_frame.acquire(&appraisal, &cred)?;
    assert_eq!(
        eng_frame.execute_step(&mut sess_f, &step_input)?,
        ConnectorStepResult::ConnectionLost
    );
    assert!(sess_f.is_poisoned());
    assert_eq!(eng_frame.transport_adapter().close_calls, 1);
    assert!(
        !eng_frame
            .transport
            .seen_envelopes
            .iter()
            .any(|e| e.contains("windows/shell/Signal") || e.contains("transfer/Delete"))
    );
    eng_frame.release(sess_f);
    assert_eq!(eng_frame.transport_adapter().close_calls, 1);

    // 5. Shell-level ReceiveResponse stream carrying a CommandId attribute during acquire
    //    fails closed, sends Delete, and closes the connection.
    let mut eng_shell_cid = WinRmConnector::new(
        make_cfg(0x95)?,
        StubTransport::new(
            vec![
                soap_ok_resp(wrap_soap(
                    "<rsp:Shell><rsp:ShellId>shell-cid-attr</rsp:ShellId></rsp:Shell>",
                )),
                soap_ok_resp(wrap_soap(&format!(
                    "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\" CommandId=\"UNEXPECTED-CID\">{cap}</rsp:Stream></rsp:ReceiveResponse>"
                ))),
                soap_ok_resp(wrap_soap("")),
            ],
            pin,
        ),
        StubAuth::new(),
    )?;
    assert!(matches!(
        eng_shell_cid.acquire(&appraisal, &cred),
        Err(ExecutionError::Connector(_))
    ));
    assert!(
        eng_shell_cid
            .transport
            .seen_envelopes
            .iter()
            .any(|e| e.contains("transfer/Delete"))
    );
    assert_eq!(eng_shell_cid.transport_adapter().close_calls, 1);

    // 6. Client-initiator NegTokenInit, Kerberos AP-REQ, and first-reply NegTokenResp without
    //    negState are rejected on HTTP 401 and HTTP 200; subsequent-reply NegTokenResp without
    //    negState (after an earlier HTTP 401 AcceptIncomplete) succeeds on HTTP 200; and
    //    direct Kerberos AP-REP is rejected on HTTP 401 but succeeds on HTTP 200.
    let neg_init_hdr = "Negotiate YBsGBisGAQUFAqARMA+gDTALBgkqhkiG9xIBAgI=";
    let krb_ap_req_hdr = format!(
        "Negotiate {}",
        crate::wsman::encode_base64_strict(&[
            0x60, 16, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x12, 0x01, 0x02, 0x02, 0x01, 0x00,
            0x6E, 0x01, 0x00,
        ])
    );
    let krb_ap_rep_hdr = format!(
        "Negotiate {}",
        crate::wsman::encode_base64_strict(&[
            0x60, 16, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x12, 0x01, 0x02, 0x02, 0x02, 0x00,
            0x6F, 0x01, 0x00,
        ])
    );
    let resp_no_state_hdr = format!(
        "Negotiate {}",
        crate::wsman::encode_base64_strict(&[
            0xA1, 24, 0x30, 22, 0xA2, 20, 0x04, 18, 0x60, 16, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86,
            0xF7, 0x12, 0x01, 0x02, 0x02, 0x02, 0x00, 0x6F, 0x01, 0x00,
        ])
    );
    for bad_first_401 in [
        neg_init_hdr,
        krb_ap_req_hdr.as_str(),
        krb_ap_rep_hdr.as_str(),
        resp_no_state_hdr.as_str(),
    ] {
        let mut eng = WinRmConnector::new(
            make_cfg(0x96)?,
            StubTransport::new(
                vec![http_raw_resp(401, Some(bad_first_401), None, &[])],
                pin,
            ),
            StubAuth::new(),
        )?;
        assert!(matches!(
            eng.acquire(&appraisal, &cred),
            Err(ExecutionError::AuthDenied(_))
        ));
    }
    for bad_first_200 in [
        neg_init_hdr,
        krb_ap_req_hdr.as_str(),
        resp_no_state_hdr.as_str(),
    ] {
        let mut eng = WinRmConnector::new(
            make_cfg(0x97)?,
            StubTransport::new(
                vec![http_raw_resp(
                    200,
                    Some(bad_first_200),
                    Some("application/soap+xml;charset=UTF-8"),
                    ok_body.as_bytes(),
                )],
                pin,
            ),
            StubAuth::new(),
        )?;
        assert!(matches!(
            eng.acquire(&appraisal, &cred),
            Err(ExecutionError::AuthDenied(_))
        ));
    }
    // Subsequent-reply omitted negState on HTTP 200 after an earlier HTTP 401 continuation
    // token succeeds cleanly per RFC 4178 §4.2.2.
    let mut eng_subsequent = WinRmConnector::new(
        make_cfg(0x98)?,
        StubTransport::new(Vec::new(), pin),
        StubAuth::new(),
    )?;
    let rpid_sub = eng_subsequent.derive_guid(b"munio-psrp-rpid", 1, 0)?;
    let open_sub = encode_server_psrp_b64(
        2,
        &PsrpMessage::new(
            crate::psrp::PSRP_DESTINATION_CLIENT,
            crate::psrp::PSRP_MSG_RUNSPACEPOOL_STATE,
            rpid_sub,
            [0u8; 16],
            String::from("<Obj><MS><I32 N=\"RunspaceState\">2</I32></MS></Obj>"),
        )?,
    )?;
    eng_subsequent.transport.responses = vec![
        http_raw_resp(401, Some(VALID_SERVER_SPNEGO_CONTINUE), None, &[]),
        http_raw_resp(
            200,
            Some(&resp_no_state_hdr),
            Some("application/soap+xml;charset=UTF-8"),
            ok_body.as_bytes(),
        ),
        soap_ok_resp(wrap_soap(&format!(
            "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\">{cap}</rsp:Stream><rsp:Stream Name=\"stdout\">{open_sub}</rsp:Stream></rsp:ReceiveResponse>"
        ))),
        soap_ok_resp(wrap_soap("")),
    ];
    let sess_sub = eng_subsequent.acquire(&appraisal, &cred)?;
    eng_subsequent.release(sess_sub);

    // Direct Kerberos AP-REP on HTTP 200 mutual-authentication completion succeeds cleanly.
    let mut eng_krb_ap_rep = WinRmConnector::new(
        make_cfg(0x9A)?,
        StubTransport::new(Vec::new(), pin),
        StubAuth::new(),
    )?;
    let rpid_ap = eng_krb_ap_rep.derive_guid(b"munio-psrp-rpid", 1, 0)?;
    let open_ap = encode_server_psrp_b64(
        2,
        &PsrpMessage::new(
            crate::psrp::PSRP_DESTINATION_CLIENT,
            crate::psrp::PSRP_MSG_RUNSPACEPOOL_STATE,
            rpid_ap,
            [0u8; 16],
            String::from("<Obj><MS><I32 N=\"RunspaceState\">2</I32></MS></Obj>"),
        )?,
    )?;
    eng_krb_ap_rep.transport.responses = vec![
        http_raw_resp(
            200,
            Some(&krb_ap_rep_hdr),
            Some("application/soap+xml;charset=UTF-8"),
            ok_body.as_bytes(),
        ),
        soap_ok_resp(wrap_soap(&format!(
            "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\">{cap}</rsp:Stream><rsp:Stream Name=\"stdout\">{open_ap}</rsp:Stream></rsp:ReceiveResponse>"
        ))),
        soap_ok_resp(wrap_soap("")),
    ];
    let sess_ap = eng_krb_ap_rep.acquire(&appraisal, &cred)?;
    eng_krb_ap_rep.release(sess_ap);

    // 7. Partial uncompleted PSRP fragment left in `session.reassembler` when a pipeline
    //    completes keeps `session.is_poisoned() == true` and retires the session so it cannot
    //    be reused by subsequent steps.
    let mut eng_inflight = WinRmConnector::new(
        make_cfg(0x99)?,
        StubTransport::new(Vec::new(), pin),
        StubAuth::new(),
    )?;
    let rpid_inf = eng_inflight.derive_guid(b"munio-psrp-rpid", 1, 0)?;
    let pid_inf = eng_inflight.derive_guid(b"munio-psrp-pid", 1, 3)?;
    let cid_inf = format_dotnet_guid_upper(&pid_inf);
    let nonce_inf = eng_inflight.derive_invocation_nonce(1, 3)?;
    let open_inf = encode_server_psrp_b64(
        2,
        &PsrpMessage::new(
            crate::psrp::PSRP_DESTINATION_CLIENT,
            crate::psrp::PSRP_MSG_RUNSPACEPOOL_STATE,
            rpid_inf,
            [0u8; 16],
            String::from("<Obj><MS><I32 N=\"RunspaceState\">2</I32></MS></Obj>"),
        )?,
    )?;
    let ev_inf = Sha512Digest::from_bytes([0x66; 64]);
    let out_json_inf = bound_json(
        "Munio-InvokeTypedStep",
        "target-win-01",
        "step-inflight",
        &plan_digest.to_hex(),
        &nonce_inf,
        &[
            ("evidence_digest", JsonValue::String(ev_inf.to_hex())),
            ("status", JsonValue::String(String::from("applied"))),
        ],
    )?;
    let out_msg_inf = encode_server_psrp_b64(
        3,
        &PsrpMessage::new(
            crate::psrp::PSRP_DESTINATION_CLIENT,
            crate::psrp::PSRP_MSG_PIPELINE_OUTPUT,
            rpid_inf,
            pid_inf,
            format!("<S>{}</S>", escape_xml_text(&out_json_inf)?),
        )?,
    )?;
    let done_msg_inf = encode_server_psrp_b64(
        4,
        &PsrpMessage::new(
            crate::psrp::PSRP_DESTINATION_CLIENT,
            crate::psrp::PSRP_MSG_PIPELINE_STATE,
            rpid_inf,
            pid_inf,
            String::from("<Obj><MS><I32 N=\"PipelineState\">4</I32></MS></Obj>"),
        )?,
    )?;
    // Stalled START-only fragment (no END flag) appended on object_id 5 right before terminal
    // pipeline completion.
    let stalled_frag_b64 = crate::wsman::encode_base64_strict(
        &crate::psrp::PsrpFragment {
            object_id: 5,
            fragment_id: 0,
            flags: crate::psrp::PSRP_FLAG_START,
            data: vec![0xAA, 0xBB, 0xCC, 0xDD],
        }
        .encode()?,
    );
    eng_inflight.transport.responses = vec![
        soap_ok_resp(wrap_soap(
            "<rsp:Shell><rsp:ShellId>shell-inflight</rsp:ShellId></rsp:Shell>",
        )),
        soap_ok_resp(wrap_soap(&format!(
            "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\">{cap}</rsp:Stream><rsp:Stream Name=\"stdout\">{open_inf}</rsp:Stream></rsp:ReceiveResponse>"
        ))),
        soap_ok_resp(wrap_soap(&format!(
            "<rsp:CommandResponse><rsp:CommandId>{cid_inf}</rsp:CommandId></rsp:CommandResponse>"
        ))),
        soap_ok_resp(wrap_soap(&format!(
            "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\" CommandId=\"{cid_inf}\">{out_msg_inf}</rsp:Stream><rsp:Stream Name=\"stdout\" CommandId=\"{cid_inf}\">{stalled_frag_b64}</rsp:Stream><rsp:Stream Name=\"stdout\" CommandId=\"{cid_inf}\">{done_msg_inf}</rsp:Stream><rsp:CommandState CommandId=\"{cid_inf}\" State=\"http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done\"/></rsp:ReceiveResponse>"
        ))),
        soap_ok_resp(wrap_soap("")),
        soap_ok_resp(wrap_soap("")),
    ];
    let step_inf = AgentlessStepInput {
        target_id: String::from("target-win-01"),
        step_id: String::from("step-inflight"),
        impact_class: ImpactClass::StandardChange,
        plan_digest,
        sealed_refs: None,
    };
    let (appraisal_inf, cred_inf, _) = make_appraisal_and_cred_for_step(pin, "step-inflight")?;
    let mut sess_inf = eng_inflight.acquire(&appraisal_inf, &cred_inf)?;
    assert_eq!(
        eng_inflight.execute_step(&mut sess_inf, &step_inf)?,
        ConnectorStepResult::Applied {
            evidence_digest: ev_inf
        }
    );
    assert!(sess_inf.is_poisoned());
    assert_eq!(eng_inflight.transport_adapter().close_calls, 1);
    assert!(eng_inflight.execute_step(&mut sess_inf, &step_inf).is_err());
    eng_inflight.release(sess_inf);
    Ok(())
}

#[test]
fn receive_call_deadline_auth_unusable_orphan_tracking_and_command_state_binding()
-> Result<(), Box<dyn std::error::Error>> {
    let ep = WinRmEndpoint::parse("win01.corp.example:5986")?;
    let pin = test_server_cert_pin()?;
    let (appraisal, cred, plan_digest) =
        make_appraisal_and_cred_for_step(pin, "step-hardening-extra")?;
    let client_cert_obs = Some((cred.material_digest(), Sha512Digest::from_bytes([0x42; 64])));
    let make_transport = |responses: Vec<Vec<u8>>| {
        let mut transport = StubTransport::new(responses, pin);
        transport.client_cert_obs = client_cert_obs;
        transport
    };
    let cert_auth = WinRmAuthMechanism::ClientCertificate(ClientCertBinding {
        cert_sha512: cred.material_digest(),
        issuer_sha512: Sha512Digest::from_bytes([0x42; 64]),
    });
    let step_input = AgentlessStepInput {
        target_id: String::from("target-win-01"),
        step_id: String::from("step-hardening-extra"),
        impact_class: ImpactClass::Observe,
        plan_digest,
        sealed_refs: None,
    };

    // 1. Per-Receive deadline is clamped to min(now + op_timeout + grace, wall_deadline),
    //    strictly tighter than a larger wall budget.
    let t0 = Instant::now();
    let clk = Rc::new(Cell::new(t0));
    let cfg = WinRmConnectorConfig::new(
        ep.clone(),
        cert_auth.clone(),
        JeaEndpointPolicy::default_powershell(),
        MAX_PSRP_FRAGMENT_BYTES,
        DEFAULT_MAX_RECEIVE_ROUNDS,
        SecretBytes::from_array([0x61; 32]),
    )?
    .with_operation_timeout_secs(10)?
    .with_receive_wall_budget_secs(120)?;
    let mut eng = WinRmConnector::with_clock(
        cfg,
        make_transport(Vec::new()),
        StubAuth::new(),
        FakeClock::new(Rc::clone(&clk)),
    )?;
    let rpid = eng.derive_guid(b"munio-psrp-rpid", 1, 0)?;
    let pid = eng.derive_guid(b"munio-psrp-pid", 1, 3)?;
    let inv_nonce = eng.derive_invocation_nonce(1, 3)?;
    let cmd_id = format_dotnet_guid_upper(&pid);
    let cap_b64 = encode_server_psrp_b64(
        1,
        &PsrpMessage::new(
            crate::psrp::PSRP_DESTINATION_CLIENT,
            crate::psrp::PSRP_MSG_SESSION_CAPABILITY,
            [0u8; 16],
            [0u8; 16],
            String::from("<Obj><MS><Version N=\"protocolversion\">2.3</Version></MS></Obj>"),
        )?,
    )?;
    let open_b64 = encode_server_psrp_b64(
        2,
        &PsrpMessage::new(
            crate::psrp::PSRP_DESTINATION_CLIENT,
            crate::psrp::PSRP_MSG_RUNSPACEPOOL_STATE,
            rpid,
            [0u8; 16],
            String::from("<Obj><MS><I32 N=\"RunspaceState\">2</I32></MS></Obj>"),
        )?,
    )?;
    let ok_json = bound_json(
        "Munio-InvokeTypedStep",
        "target-win-01",
        "step-hardening-extra",
        &plan_digest.to_hex(),
        &inv_nonce,
        &[("status", JsonValue::String(String::from("failed")))],
    )?;
    let out_b64 = encode_server_psrp_b64(
        3,
        &PsrpMessage::new(
            crate::psrp::PSRP_DESTINATION_CLIENT,
            crate::psrp::PSRP_MSG_PIPELINE_OUTPUT,
            rpid,
            pid,
            format!("<S>{}</S>", escape_xml_text(&ok_json)?),
        )?,
    )?;
    let done_b64 = encode_server_psrp_b64(
        4,
        &PsrpMessage::new(
            crate::psrp::PSRP_DESTINATION_CLIENT,
            crate::psrp::PSRP_MSG_PIPELINE_STATE,
            rpid,
            pid,
            String::from("<Obj><MS><I32 N=\"PipelineState\">4</I32></MS></Obj>"),
        )?,
    )?;
    eng.transport.responses = vec![
        soap_ok_resp(wrap_soap(
            "<rsp:Shell><rsp:ShellId>sh-grace</rsp:ShellId></rsp:Shell>",
        )),
        soap_ok_resp(wrap_soap(&format!(
            "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\">{cap_b64}</rsp:Stream><rsp:Stream Name=\"stdout\">{open_b64}</rsp:Stream></rsp:ReceiveResponse>"
        ))),
        soap_ok_resp(wrap_soap(&format!(
            "<rsp:CommandResponse><rsp:CommandId>{cmd_id}</rsp:CommandId></rsp:CommandResponse>"
        ))),
        soap_ok_resp(wrap_soap(&format!(
            "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\" CommandId=\"{cmd_id}\">{out_b64}</rsp:Stream><rsp:Stream Name=\"stdout\" CommandId=\"{cmd_id}\">{done_b64}</rsp:Stream><rsp:CommandState CommandId=\"{cmd_id}\" State=\"http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done\"/></rsp:ReceiveResponse>"
        ))),
        soap_ok_resp(wrap_soap("<rsp:SignalResponse/>")),
        // Delete fails with HTTP 500 -> recorded as orphaned shell on release!
        b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n".to_vec(),
    ];
    eng.transport.advance_clock_on_post = Some((
        Rc::clone(&clk),
        vec![
            Duration::from_secs(12), // Create within 10s + 5s grace
            Duration::ZERO,
            Duration::ZERO,
            Duration::ZERO,
            Duration::ZERO,
            Duration::ZERO,
        ],
    ));
    let mut sess = eng.acquire(&appraisal, &cred)?;
    assert_eq!(
        eng.transport.seen_deadlines[0],
        t0 + Duration::from_secs(10) + EXCHANGE_RESPONSE_GRACE
    );
    // Open Receive gets min(t0+12 + 15, t0+12 + 120) = t0 + 27s (strictly < wall deadline).
    assert_eq!(
        eng.transport.seen_deadlines[1],
        t0 + Duration::from_secs(12 + 10) + EXCHANGE_RESPONSE_GRACE
    );
    assert_eq!(
        eng.execute_step(&mut sess, &step_input)?,
        ConnectorStepResult::Failed
    );
    // Pipeline Receive also gets op_timeout + grace (strictly < 120s wall deadline).
    assert_eq!(
        eng.transport.seen_deadlines[3],
        t0 + Duration::from_secs(12 + 10) + EXCHANGE_RESPONSE_GRACE
    );
    eng.release(sess);
    let orphans = eng.take_orphaned_shells();
    assert_eq!(orphans.len(), 1);
    assert_eq!(orphans[0].shell_id.as_deref(), Some("sh-grace"));
    assert_eq!(orphans[0].reason, "release_delete_failed");
    assert!(eng.orphaned_shells().is_empty());

    // 2. Mid-session HTTP 401/403 marks connection unusable (skipping follow-up Signal/Delete)
    //    and records an orphaned shell.
    for status_line in [
        "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Negotiate\r\nContent-Length: 0\r\n\r\n",
        "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n",
    ] {
        let mut eng_auth = WinRmConnector::new(
            WinRmConnectorConfig::new(
                ep.clone(),
                cert_auth.clone(),
                JeaEndpointPolicy::default_powershell(),
                MAX_PSRP_FRAGMENT_BYTES,
                DEFAULT_MAX_RECEIVE_ROUNDS,
                SecretBytes::from_array([0x62; 32]),
            )?,
            make_transport(Vec::new()),
            StubAuth::new(),
        )?;
        let rpid_a = eng_auth.derive_guid(b"munio-psrp-rpid", 1, 0)?;
        let cap_a = encode_server_psrp_b64(
            1,
            &PsrpMessage::new(
                crate::psrp::PSRP_DESTINATION_CLIENT,
                crate::psrp::PSRP_MSG_SESSION_CAPABILITY,
                [0u8; 16],
                [0u8; 16],
                String::from("<Obj><MS><Version N=\"protocolversion\">2.3</Version></MS></Obj>"),
            )?,
        )?;
        let open_a = encode_server_psrp_b64(
            2,
            &PsrpMessage::new(
                crate::psrp::PSRP_DESTINATION_CLIENT,
                crate::psrp::PSRP_MSG_RUNSPACEPOOL_STATE,
                rpid_a,
                [0u8; 16],
                String::from("<Obj><MS><I32 N=\"RunspaceState\">2</I32></MS></Obj>"),
            )?,
        )?;
        eng_auth.transport.responses = vec![
            soap_ok_resp(wrap_soap(
                "<rsp:Shell><rsp:ShellId>sh-auth-drop</rsp:ShellId></rsp:Shell>",
            )),
            soap_ok_resp(wrap_soap(&format!(
                "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\">{cap_a}</rsp:Stream><rsp:Stream Name=\"stdout\">{open_a}</rsp:Stream></rsp:ReceiveResponse>"
            ))),
            status_line.as_bytes().to_vec(),
        ];
        let mut sess_a = eng_auth.acquire(&appraisal, &cred)?;
        assert_eq!(
            eng_auth.execute_step(&mut sess_a, &step_input)?,
            ConnectorStepResult::ConnectionLost
        );
        // Connection marked unusable on 401/403 so neither Signal nor Delete is sent.
        assert_eq!(eng_auth.transport.seen_envelopes.len(), 3);
        assert_eq!(eng_auth.orphaned_shells().len(), 1);
        assert_eq!(
            eng_auth.orphaned_shells()[0].shell_id.as_deref(),
            Some("sh-auth-drop")
        );
        assert_eq!(eng_auth.orphaned_shells()[0].reason, "retire_conn_unusable");
        eng_auth.release(sess_a);
    }

    // 3. Shell-level ReceiveResponse with CommandState fails closed and deletes/tracks shell.
    let mut eng_shell_cs = WinRmConnector::new(
        WinRmConnectorConfig::new(
            ep.clone(),
            cert_auth.clone(),
            JeaEndpointPolicy::default_powershell(),
            MAX_PSRP_FRAGMENT_BYTES,
            DEFAULT_MAX_RECEIVE_ROUNDS,
            SecretBytes::from_array([0x63; 32]),
        )?,
        make_transport(vec![
            soap_ok_resp(wrap_soap(
                "<rsp:Shell><rsp:ShellId>sh-bad-cs</rsp:ShellId></rsp:Shell>",
            )),
            soap_ok_resp(wrap_soap(
                "<rsp:ReceiveResponse><rsp:CommandState CommandId=\"cmd-x\" State=\"http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Running\"/></rsp:ReceiveResponse>",
            )),
            soap_ok_resp(wrap_soap("")),
        ]),
        StubAuth::new(),
    )?;
    assert!(eng_shell_cs.acquire(&appraisal, &cred).is_err());
    assert!(eng_shell_cs.orphaned_shells().is_empty());

    // 4. Pipeline ReceiveResponse with mismatched or missing CommandState/@CommandId fails closed.
    for bad_cs in [
        "<rsp:CommandState State=\"http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Running\"/>",
        "<rsp:CommandState CommandId=\"wrong-cmd\" State=\"http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Running\"/>",
    ] {
        let mut eng_pipe_cs = WinRmConnector::new(
            WinRmConnectorConfig::new(
                ep.clone(),
                cert_auth.clone(),
                JeaEndpointPolicy::default_powershell(),
                MAX_PSRP_FRAGMENT_BYTES,
                DEFAULT_MAX_RECEIVE_ROUNDS,
                SecretBytes::from_array([0x64; 32]),
            )?,
            make_transport(Vec::new()),
            StubAuth::new(),
        )?;
        let rpid_p = eng_pipe_cs.derive_guid(b"munio-psrp-rpid", 1, 0)?;
        let pid_p = eng_pipe_cs.derive_guid(b"munio-psrp-pid", 1, 3)?;
        let cid_p = format_dotnet_guid_upper(&pid_p);
        let cap_p = encode_server_psrp_b64(
            1,
            &PsrpMessage::new(
                crate::psrp::PSRP_DESTINATION_CLIENT,
                crate::psrp::PSRP_MSG_SESSION_CAPABILITY,
                [0u8; 16],
                [0u8; 16],
                String::from("<Obj><MS><Version N=\"protocolversion\">2.3</Version></MS></Obj>"),
            )?,
        )?;
        let open_p = encode_server_psrp_b64(
            2,
            &PsrpMessage::new(
                crate::psrp::PSRP_DESTINATION_CLIENT,
                crate::psrp::PSRP_MSG_RUNSPACEPOOL_STATE,
                rpid_p,
                [0u8; 16],
                String::from("<Obj><MS><I32 N=\"RunspaceState\">2</I32></MS></Obj>"),
            )?,
        )?;
        eng_pipe_cs.transport.responses = vec![
            soap_ok_resp(wrap_soap(
                "<rsp:Shell><rsp:ShellId>sh-pipe-cs</rsp:ShellId></rsp:Shell>",
            )),
            soap_ok_resp(wrap_soap(&format!(
                "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\">{cap_p}</rsp:Stream><rsp:Stream Name=\"stdout\">{open_p}</rsp:Stream></rsp:ReceiveResponse>"
            ))),
            soap_ok_resp(wrap_soap(&format!(
                "<rsp:CommandResponse><rsp:CommandId>{cid_p}</rsp:CommandId></rsp:CommandResponse>"
            ))),
            soap_ok_resp(wrap_soap(&format!(
                "<rsp:ReceiveResponse>{bad_cs}</rsp:ReceiveResponse>"
            ))),
            soap_ok_resp(wrap_soap("<rsp:SignalResponse/>")),
            soap_ok_resp(wrap_soap("")),
        ];
        let mut sess_p = eng_pipe_cs.acquire(&appraisal, &cred)?;
        assert_eq!(
            eng_pipe_cs.execute_step(&mut sess_p, &step_input)?,
            ConnectorStepResult::ConnectionLost
        );
        assert!(sess_p.is_poisoned());
        eng_pipe_cs.release(sess_p);
    }

    // 5. Create parse failure & orphan queue overflow cap are tracked cleanly.
    let mut eng_ovf = WinRmConnector::new(
        WinRmConnectorConfig::new(
            ep,
            cert_auth,
            JeaEndpointPolicy::default_powershell(),
            MAX_PSRP_FRAGMENT_BYTES,
            DEFAULT_MAX_RECEIVE_ROUNDS,
            SecretBytes::from_array([0x65; 32]),
        )?,
        make_transport(vec![soap_ok_resp(wrap_soap("<rsp:Unexpected/>"))]),
        StubAuth::new(),
    )?;
    assert!(eng_ovf.acquire(&appraisal, &cred).is_err());
    assert_eq!(eng_ovf.orphaned_shells().len(), 1);
    assert_eq!(eng_ovf.orphaned_shells()[0].shell_id, None);
    assert_eq!(
        eng_ovf.orphaned_shells()[0].reason,
        "create_response_parse_failed"
    );
    for i in 0..(MAX_ORPHANED_SHELL_RECORDS + 3) {
        eng_ovf.record_orphaned_shell(i as u64, None, "synthetic_overflow");
    }
    assert_eq!(eng_ovf.orphaned_shells().len(), MAX_ORPHANED_SHELL_RECORDS);
    assert_eq!(eng_ovf.orphaned_shell_overflow_count(), 4);

    Ok(())
}

#[test]
fn orphan_tracking_all_failure_paths_and_json_root_validation()
-> Result<(), Box<dyn std::error::Error>> {
    let ep = WinRmEndpoint::parse("win01.corp.example:5986")?;
    let pin = test_server_cert_pin()?;
    let (appraisal, cred, plan_digest) =
        make_appraisal_and_cred_for_step(pin, "step-orphan-retire")?;
    let cert_auth = WinRmAuthMechanism::ClientCertificate(crate::auth::ClientCertBinding {
        cert_sha512: cred.material_digest(),
        issuer_sha512: Sha512Digest::from_bytes([0x67; 64]),
    });
    let make_transport = |responses: Vec<Vec<u8>>| {
        let mut t = StubTransport::new(responses, pin);
        t.client_cert_obs = Some((cred.material_digest(), Sha512Digest::from_bytes([0x67; 64])));
        t
    };

    // 1. Create exchange failure after transmission records an unknown-id orphaned shell.
    let mut t_create_fail = make_transport(Vec::new());
    t_create_fail.fail_connection_lost_at = Some(1);
    let mut eng_create_fail = WinRmConnector::new(
        WinRmConnectorConfig::new(
            ep.clone(),
            cert_auth.clone(),
            JeaEndpointPolicy::default_powershell(),
            MAX_PSRP_FRAGMENT_BYTES,
            DEFAULT_MAX_RECEIVE_ROUNDS,
            SecretBytes::from_array([0x68; 32]),
        )?,
        t_create_fail,
        StubAuth::new(),
    )?;
    assert!(eng_create_fail.acquire(&appraisal, &cred).is_err());
    assert_eq!(eng_create_fail.orphaned_shells().len(), 1);
    assert_eq!(eng_create_fail.orphaned_shells()[0].shell_id, None);
    assert_eq!(
        eng_create_fail.orphaned_shells()[0].reason,
        "create_exchange_failed_after_transmission"
    );

    // 2. Runspace open failure with unusable connection skips Delete and records orphan.
    let mut t_open_drop = make_transport(vec![soap_ok_resp(wrap_soap(
        "<rsp:Shell><rsp:ShellId>sh-open-conn-drop</rsp:ShellId></rsp:Shell>",
    ))]);
    t_open_drop.fail_connection_lost_at = Some(2);
    let mut eng_open_drop = WinRmConnector::new(
        WinRmConnectorConfig::new(
            ep.clone(),
            cert_auth.clone(),
            JeaEndpointPolicy::default_powershell(),
            MAX_PSRP_FRAGMENT_BYTES,
            DEFAULT_MAX_RECEIVE_ROUNDS,
            SecretBytes::from_array([0x69; 32]),
        )?,
        t_open_drop,
        StubAuth::new(),
    )?;
    assert!(eng_open_drop.acquire(&appraisal, &cred).is_err());
    assert_eq!(eng_open_drop.transport.seen_envelopes.len(), 2);
    assert_eq!(eng_open_drop.orphaned_shells().len(), 1);
    assert_eq!(
        eng_open_drop.orphaned_shells()[0].shell_id.as_deref(),
        Some("sh-open-conn-drop")
    );
    assert_eq!(
        eng_open_drop.orphaned_shells()[0].reason,
        "runspace_open_failed_conn_unusable"
    );

    // 3. Shell-level ReceiveResponse with non-stdout stream fails closed, and failed Delete
    //    records runspace_open_failed_delete_failed.
    let mut eng_open_del_fail = WinRmConnector::new(
        WinRmConnectorConfig::new(
            ep.clone(),
            cert_auth.clone(),
            JeaEndpointPolicy::default_powershell(),
            MAX_PSRP_FRAGMENT_BYTES,
            DEFAULT_MAX_RECEIVE_ROUNDS,
            SecretBytes::from_array([0x6A; 32]),
        )?,
        make_transport(vec![
            soap_ok_resp(wrap_soap(
                "<rsp:Shell><rsp:ShellId>sh-open-del-fail</rsp:ShellId></rsp:Shell>",
            )),
            soap_ok_resp(wrap_soap(
                "<rsp:ReceiveResponse><rsp:Stream Name=\"stderr\">AAAA</rsp:Stream></rsp:ReceiveResponse>",
            )),
            b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n".to_vec(),
        ]),
        StubAuth::new(),
    )?;
    assert!(eng_open_del_fail.acquire(&appraisal, &cred).is_err());
    assert_eq!(eng_open_del_fail.orphaned_shells().len(), 1);
    assert_eq!(
        eng_open_del_fail.orphaned_shells()[0].shell_id.as_deref(),
        Some("sh-open-del-fail")
    );
    assert_eq!(
        eng_open_del_fail.orphaned_shells()[0].reason,
        "runspace_open_failed_delete_failed"
    );

    // 4. Retiring an untrusted session when Delete fails records retire_delete_failed.
    let mut eng_retire_fail = WinRmConnector::new(
        WinRmConnectorConfig::new(
            ep,
            cert_auth,
            JeaEndpointPolicy::default_powershell(),
            MAX_PSRP_FRAGMENT_BYTES,
            DEFAULT_MAX_RECEIVE_ROUNDS,
            SecretBytes::from_array([0x6B; 32]),
        )?,
        make_transport(Vec::new()),
        StubAuth::new(),
    )?;
    let rpid = eng_retire_fail.derive_guid(b"munio-psrp-rpid", 1, 0)?;
    let pid = eng_retire_fail.derive_guid(b"munio-psrp-pid", 1, 3)?;
    let cid = format_dotnet_guid_upper(&pid);
    let cap_b64 = encode_server_psrp_b64(
        1,
        &PsrpMessage::new(
            crate::psrp::PSRP_DESTINATION_CLIENT,
            crate::psrp::PSRP_MSG_SESSION_CAPABILITY,
            [0u8; 16],
            [0u8; 16],
            String::from("<Obj><MS><Version N=\"protocolversion\">2.3</Version></MS></Obj>"),
        )?,
    )?;
    let open_b64 = encode_server_psrp_b64(
        2,
        &PsrpMessage::new(
            crate::psrp::PSRP_DESTINATION_CLIENT,
            crate::psrp::PSRP_MSG_RUNSPACEPOOL_STATE,
            rpid,
            [0u8; 16],
            String::from("<Obj><MS><I32 N=\"RunspaceState\">2</I32></MS></Obj>"),
        )?,
    )?;
    eng_retire_fail.transport.responses = vec![
        soap_ok_resp(wrap_soap(
            "<rsp:Shell><rsp:ShellId>sh-retire-del-fail</rsp:ShellId></rsp:Shell>",
        )),
        soap_ok_resp(wrap_soap(&format!(
            "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\">{cap_b64}</rsp:Stream><rsp:Stream Name=\"stdout\">{open_b64}</rsp:Stream></rsp:ReceiveResponse>"
        ))),
        soap_ok_resp(wrap_soap(&format!(
            "<rsp:CommandResponse><rsp:CommandId>{cid}</rsp:CommandId></rsp:CommandResponse>"
        ))),
        soap_ok_resp(wrap_soap(
            "<rsp:ReceiveResponse><rsp:CommandState State=\"http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Running\"/></rsp:ReceiveResponse>",
        )),
        soap_ok_resp(wrap_soap("<rsp:SignalResponse/>")),
        b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n".to_vec(),
    ];
    let step_input = AgentlessStepInput {
        target_id: String::from("target-win-01"),
        step_id: String::from("step-orphan-retire"),
        impact_class: ImpactClass::Observe,
        plan_digest,
        sealed_refs: None,
    };
    let mut sess = eng_retire_fail.acquire(&appraisal, &cred)?;
    assert_eq!(
        eng_retire_fail.execute_step(&mut sess, &step_input)?,
        ConnectorStepResult::ConnectionLost
    );
    assert!(sess.is_poisoned());
    assert_eq!(eng_retire_fail.orphaned_shells().len(), 1);
    assert_eq!(
        eng_retire_fail.orphaned_shells()[0].shell_id.as_deref(),
        Some("sh-retire-del-fail")
    );
    assert_eq!(
        eng_retire_fail.orphaned_shells()[0].reason,
        "retire_delete_failed"
    );
    eng_retire_fail.release(sess);

    // 5. require_single_json_object rejects non-object JSON roots and malformed JSON.
    assert!(require_single_json_object(&[String::from("[1,2]")]).is_err());
    assert!(require_single_json_object(&[String::from("{malformed")]).is_err());
    assert!(require_single_json_object(&[]).is_err());

    Ok(())
}

#[test]
fn credential_window_scope_binding_clock_uncertainty_and_first_reply_mutual_auth_token()
-> Result<(), Box<dyn std::error::Error>> {
    let ep = WinRmEndpoint::parse("win01.corp.example:5986")?;
    let pin = test_server_cert_pin()?;
    let krb = WinRmAuthMechanism::KerberosSpnego(KerberosSpnegoConfig {
        service_principal: String::from("HTTP/win01.corp.example"),
        realm: String::from("CORP.EXAMPLE"),
        require_channel_binding: true,
        require_mutual_auth: true,
    });
    let base_cfg = WinRmConnectorConfig::new(
        ep.clone(),
        krb.clone(),
        JeaEndpointPolicy::default_powershell(),
        MAX_PSRP_FRAGMENT_BYTES,
        4,
        SecretBytes::from_array([0x77; 32]),
    )?;
    assert_eq!(
        base_cfg.clock_uncertainty_secs(),
        DEFAULT_CLOCK_UNCERTAINTY_SECS
    );
    let cfg_max_unc = base_cfg.with_clock_uncertainty_secs(MAX_CLOCK_UNCERTAINTY_SECS)?;
    assert_eq!(
        cfg_max_unc.clock_uncertainty_secs(),
        MAX_CLOCK_UNCERTAINTY_SECS
    );
    assert!(format!("{cfg_max_unc:?}").contains("clock_uncertainty_secs: 300"));
    assert_eq!(
        WinRmConnectorConfig::new(
            ep.clone(),
            krb.clone(),
            JeaEndpointPolicy::default_powershell(),
            MAX_PSRP_FRAGMENT_BYTES,
            4,
            SecretBytes::from_array([0x77; 32]),
        )?
        .with_clock_uncertainty_secs(MAX_CLOCK_UNCERTAINTY_SECS + 1)
        .err(),
        Some(WinRmError::Validation(
            "winrm clock_uncertainty_secs exceeds MAX_CLOCK_UNCERTAINTY_SECS ceiling"
        ))
    );

    // system_time_to_unix_secs rejects pre-epoch SystemTime and accepts post-epoch.
    assert!(system_time_to_unix_secs(UNIX_EPOCH + Duration::from_secs(42)).is_ok());
    assert_eq!(
        system_time_to_unix_secs(UNIX_EPOCH - Duration::from_secs(1)),
        Err(WinRmError::Validation("system clock precedes Unix epoch"))
    );

    let (appraisal, _default_cred, plan_digest) =
        make_appraisal_and_cred_for_step(pin, "step-cred-scope")?;
    let tenant_id = munio_contracts::ids::TenantId::parse("11111111-1111-4111-8111-111111111111")?;
    let cred = BoundCredential::new(
        tenant_id,
        String::from("op-window"),
        String::from("lease-window"),
        plan_digest,
        String::from("step-cred-scope"),
        String::from("target-win-01"),
        1_700_000_000,
        1_700_000_300,
        Sha512Digest::from_bytes([0x22; 64]),
    )?;

    // verify_bound_credential_window exact boundaries and checked arithmetic.
    assert!(verify_bound_credential_window(&cred, 1_700_000_000, 0).is_ok());
    assert!(verify_bound_credential_window(&cred, 1_700_000_299, 0).is_ok());
    assert!(verify_bound_credential_window(&cred, 1_699_999_999, 0).is_err());
    assert!(verify_bound_credential_window(&cred, 1_700_000_300, 0).is_err());
    assert!(verify_bound_credential_window(&cred, 1_700_000_010, 10).is_ok());
    assert!(verify_bound_credential_window(&cred, 1_700_000_009, 10).is_err());
    assert!(verify_bound_credential_window(&cred, 1_700_000_289, 10).is_ok());
    assert!(verify_bound_credential_window(&cred, 1_700_000_290, 10).is_err());
    assert!(verify_bound_credential_window(&cred, 5, 10).is_err());
    assert!(verify_bound_credential_window(&cred, u64::MAX - 5, 10).is_err());

    // acquire() fails closed BEFORE touching transport when credential is expired or not yet active.
    for bad_now in [
        1_699_999_999u64,
        1_700_000_009,
        1_700_000_290,
        1_700_000_300,
    ] {
        let clk = Rc::new(Cell::new(Instant::now()));
        let unix_clk = Rc::new(Cell::new(bad_now));
        let cfg = WinRmConnectorConfig::new(
            ep.clone(),
            krb.clone(),
            JeaEndpointPolicy::default_powershell(),
            MAX_PSRP_FRAGMENT_BYTES,
            4,
            SecretBytes::from_array([0x78; 32]),
        )?
        .with_clock_uncertainty_secs(10)?;
        let mut eng = WinRmConnector::with_clock(
            cfg,
            StubTransport::new(Vec::new(), pin),
            StubAuth::new(),
            FakeClock::with_unix(clk, unix_clk),
        )?;
        assert!(matches!(
            eng.acquire(&appraisal, &cred),
            Err(ExecutionError::AuthDenied(_))
        ));
        assert!(eng.transport.seen_envelopes.is_empty());
        assert_eq!(eng.transport.close_calls, 0);
    }

    // First-reply HTTP 200 SPNEGO AcceptCompleted WITHOUT responseToken fails closed;
    // multi-round HTTP 401 AcceptIncomplete -> HTTP 200 AcceptCompleted without responseToken succeeds.
    let mut eng_no_tok = WinRmConnector::with_clock(
        WinRmConnectorConfig::new(
            ep.clone(),
            krb.clone(),
            JeaEndpointPolicy::default_powershell(),
            MAX_PSRP_FRAGMENT_BYTES,
            4,
            SecretBytes::from_array([0x79; 32]),
        )?,
        StubTransport::new(
            vec![http_raw_resp(
                200,
                Some(VALID_SERVER_SPNEGO_COMPLETE_NO_TOKEN),
                Some(WSMAN_SOAP_CONTENT_TYPE),
                wrap_soap("<rsp:Shell><rsp:ShellId>sh-no-tok</rsp:ShellId></rsp:Shell>").as_bytes(),
            )],
            pin,
        ),
        StubAuth::new(),
        FakeClock::with_unix(
            Rc::new(Cell::new(Instant::now())),
            Rc::new(Cell::new(1_700_000_100)),
        ),
    )?;
    assert!(matches!(
        eng_no_tok.acquire(&appraisal, &cred),
        Err(ExecutionError::AuthDenied(_))
    ));

    let clk_ok = Rc::new(Cell::new(Instant::now()));
    let unix_ok = Rc::new(Cell::new(1_700_000_100));
    let mut eng = WinRmConnector::with_clock(
        WinRmConnectorConfig::new(
            ep,
            krb,
            JeaEndpointPolicy::default_powershell(),
            MAX_PSRP_FRAGMENT_BYTES,
            4,
            SecretBytes::from_array([0x7A; 32]),
        )?
        .with_clock_uncertainty_secs(10)?,
        StubTransport::new(Vec::new(), pin),
        StubAuth::new(),
        FakeClock::with_unix(Rc::clone(&clk_ok), Rc::clone(&unix_ok)),
    )?;
    let rpid = eng.derive_guid(b"munio-psrp-rpid", 1, 0)?;
    let cap_b64 = encode_server_psrp_b64(
        1,
        &PsrpMessage::new(
            crate::psrp::PSRP_DESTINATION_CLIENT,
            crate::psrp::PSRP_MSG_SESSION_CAPABILITY,
            [0u8; 16],
            [0u8; 16],
            String::from("<Obj><MS><Version N=\"protocolversion\">2.3</Version></MS></Obj>"),
        )?,
    )?;
    let open_b64 = encode_server_psrp_b64(
        2,
        &PsrpMessage::new(
            crate::psrp::PSRP_DESTINATION_CLIENT,
            crate::psrp::PSRP_MSG_RUNSPACEPOOL_STATE,
            rpid,
            [0u8; 16],
            String::from("<Obj><MS><I32 N=\"RunspaceState\">2</I32></MS></Obj>"),
        )?,
    )?;
    eng.transport.responses = vec![
        http_raw_resp(401, Some(VALID_SERVER_SPNEGO_CONTINUE), None, &[]),
        http_raw_resp(
            200,
            Some(VALID_SERVER_SPNEGO_COMPLETE_NO_TOKEN),
            Some(WSMAN_SOAP_CONTENT_TYPE),
            wrap_soap("<rsp:Shell><rsp:ShellId>sh-scope-1</rsp:ShellId></rsp:Shell>").as_bytes(),
        ),
        soap_ok_resp(wrap_soap(&format!(
            "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\">{cap_b64}</rsp:Stream><rsp:Stream Name=\"stdout\">{open_b64}</rsp:Stream></rsp:ReceiveResponse>"
        ))),
        soap_ok_resp(wrap_soap("")),
    ];
    let mut sess = eng.acquire(&appraisal, &cred)?;
    let envelopes_after_acquire = eng.transport.seen_envelopes.len();

    // Scope mismatches on plan_digest, step_id, and target_id fail closed pre-dispatch with
    // Integrity without poisoning the session or dispatching a WS-Man Command.
    let wrong_plan = AgentlessStepInput {
        target_id: String::from("target-win-01"),
        step_id: String::from("step-cred-scope"),
        impact_class: ImpactClass::Observe,
        plan_digest: Sha512Digest::from_bytes([0x99; 64]),
        sealed_refs: None,
    };
    assert!(matches!(
        eng.execute_step(&mut sess, &wrong_plan),
        Err(ExecutionError::IntegrityMismatch(_))
    ));
    let wrong_step = AgentlessStepInput {
        target_id: String::from("target-win-01"),
        step_id: String::from("step-other"),
        impact_class: ImpactClass::Observe,
        plan_digest,
        sealed_refs: None,
    };
    assert!(matches!(
        eng.verify_postcondition(&mut sess, &wrong_step),
        Err(ExecutionError::IntegrityMismatch(_))
    ));
    let wrong_target = AgentlessStepInput {
        target_id: String::from("target-win-02"),
        step_id: String::from("step-cred-scope"),
        impact_class: ImpactClass::Observe,
        plan_digest,
        sealed_refs: None,
    };
    assert!(matches!(
        eng.probe_boot_identity(&mut sess, &wrong_target),
        Err(ExecutionError::IntegrityMismatch(_))
    ));
    assert!(!sess.is_poisoned());
    assert_eq!(eng.transport.seen_envelopes.len(), envelopes_after_acquire);

    // Mid-session credential expiry (including uncertainty boundary) fails closed pre-dispatch
    // with AuthDenied without dispatching a WS-Man Command, and release skips Delete with the
    // expired credential and records the orphaned shell instead.
    unix_ok.set(1_700_000_290);
    let matching_input = AgentlessStepInput {
        target_id: String::from("target-win-01"),
        step_id: String::from("step-cred-scope"),
        impact_class: ImpactClass::Observe,
        plan_digest,
        sealed_refs: None,
    };
    assert!(matches!(
        eng.execute_step(&mut sess, &matching_input),
        Err(ExecutionError::AuthDenied(_))
    ));
    assert!(!sess.is_poisoned());
    assert_eq!(eng.transport.seen_envelopes.len(), envelopes_after_acquire);
    eng.release(sess);
    assert_eq!(eng.transport.seen_envelopes.len(), envelopes_after_acquire);
    assert_eq!(eng.orphaned_shells().len(), 1);
    assert_eq!(
        eng.orphaned_shells()[0].shell_id,
        Some(String::from("sh-scope-1"))
    );

    Ok(())
}

#[test]
fn continuous_credential_lifetime_caps_deadlines_and_blocks_post_expiry_rounds()
-> Result<(), Box<dyn std::error::Error>> {
    let ep = WinRmEndpoint::parse("win01.corp.example:5986")?;
    let pin = test_server_cert_pin()?;
    let (appraisal, base_cred, plan_digest) =
        make_appraisal_and_cred_for_step(pin, "step-cred-life")?;
    let cred = BoundCredential::new(
        base_cred.tenant_id().clone(),
        base_cred.operation_id().to_owned(),
        base_cred.lease_id().to_owned(),
        plan_digest,
        base_cred.step_id().to_owned(),
        base_cred.target_id().to_owned(),
        1_700_000_000,
        1_700_000_030,
        base_cred.material_digest(),
    )?;
    let krb = WinRmAuthMechanism::KerberosSpnego(KerberosSpnegoConfig {
        service_principal: String::from("HTTP/win01.corp.example"),
        realm: String::from("CORP.EXAMPLE"),
        require_channel_binding: true,
        require_mutual_auth: true,
    });
    let make_cfg = || -> Result<WinRmConnectorConfig, WinRmError> {
        WinRmConnectorConfig::new(
            ep.clone(),
            krb.clone(),
            JeaEndpointPolicy::default_powershell(),
            MAX_PSRP_FRAGMENT_BYTES,
            4,
            SecretBytes::from_array([0x7B; 32]),
        )?
        .with_operation_timeout_secs(60)?
        .with_receive_wall_budget_secs(120)?
        .with_clock_uncertainty_secs(10)
    };

    // 1. Credential deadline caps Create exchange deadline to remaining 10s (expires 30 -
    //    (now 10 + uncertainty 10) = 10s), and expiry during 401 Negotiate continuation aborts
    //    before sending a second round.
    let t0 = Instant::now();
    let clk_401 = Rc::new(Cell::new(t0));
    let unix_401 = Rc::new(Cell::new(1_700_000_010));
    let mut eng_401 = WinRmConnector::with_clock(
        make_cfg()?,
        StubTransport::new(
            vec![http_raw_resp(
                401,
                Some(VALID_SERVER_SPNEGO_CONTINUE),
                None,
                &[],
            )],
            pin,
        ),
        StubAuth::new(),
        FakeClock::with_unix(Rc::clone(&clk_401), Rc::clone(&unix_401)),
    )?;
    eng_401.transport.advance_clock_on_post =
        Some((Rc::clone(&clk_401), vec![Duration::from_secs(10)]));
    assert!(matches!(
        eng_401.acquire(&appraisal, &cred),
        Err(ExecutionError::AuthDenied(_))
    ));
    assert_eq!(
        eng_401.transport.seen_deadlines,
        vec![t0 + Duration::from_secs(10)]
    );
    assert_eq!(eng_401.transport.seen_envelopes.len(), 1);
    assert_eq!(eng_401.auth_provider().challenge_rounds, 0);

    // 2. Credential expiring during RunspacePool Receive open aborts open, skips Delete with
    //    the expired credential, and records the opened ShellId in the orphan ledger.
    let t1 = Instant::now();
    let clk_open = Rc::new(Cell::new(t1));
    let unix_open = Rc::new(Cell::new(1_700_000_010));
    let mut eng_open = WinRmConnector::with_clock(
        make_cfg()?,
        StubTransport::new(
            vec![
                soap_ok_resp(wrap_soap(
                    "<rsp:Shell><rsp:ShellId>shell-cred-exp-open</rsp:ShellId></rsp:Shell>",
                )),
                operation_timeout_resp(),
            ],
            pin,
        ),
        StubAuth::new(),
        FakeClock::with_unix(Rc::clone(&clk_open), Rc::clone(&unix_open)),
    )?;
    eng_open.transport.advance_clock_on_post = Some((
        Rc::clone(&clk_open),
        vec![Duration::from_secs(2), Duration::from_secs(8)],
    ));
    assert!(matches!(
        eng_open.acquire(&appraisal, &cred),
        Err(ExecutionError::Connector(_)) | Err(ExecutionError::AuthDenied(_))
    ));
    assert_eq!(eng_open.transport.seen_envelopes.len(), 2);
    assert!(
        !eng_open
            .transport
            .seen_envelopes
            .iter()
            .any(|e| e.contains("transfer/Delete"))
    );
    assert_eq!(eng_open.orphaned_shells().len(), 1);
    assert_eq!(
        eng_open.orphaned_shells()[0].shell_id,
        Some(String::from("shell-cred-exp-open"))
    );

    // 3. Credential expiring after Command dispatch returns ConnectionLost, skips Signal and
    //    Delete with the expired credential, poisons the session, and records orphan.
    let t2 = Instant::now();
    let clk_pipe = Rc::new(Cell::new(t2));
    let unix_pipe = Rc::new(Cell::new(1_700_000_010));
    let mut eng_pipe = WinRmConnector::with_clock(
        make_cfg()?,
        StubTransport::new(Vec::new(), pin),
        StubAuth::new(),
        FakeClock::with_unix(Rc::clone(&clk_pipe), Rc::clone(&unix_pipe)),
    )?;
    let rpid_p = eng_pipe.derive_guid(b"munio-psrp-rpid", 1, 0)?;
    let pid_p = eng_pipe.derive_guid(b"munio-psrp-pid", 1, 3)?;
    let cmd_id_p = format_dotnet_guid_upper(&pid_p);
    let cap_p = encode_server_psrp_b64(
        1,
        &PsrpMessage::new(
            crate::psrp::PSRP_DESTINATION_CLIENT,
            crate::psrp::PSRP_MSG_SESSION_CAPABILITY,
            [0u8; 16],
            [0u8; 16],
            String::from("<Obj><MS><Version N=\"protocolversion\">2.3</Version></MS></Obj>"),
        )?,
    )?;
    let open_p = encode_server_psrp_b64(
        2,
        &PsrpMessage::new(
            crate::psrp::PSRP_DESTINATION_CLIENT,
            crate::psrp::PSRP_MSG_RUNSPACEPOOL_STATE,
            rpid_p,
            [0u8; 16],
            String::from("<Obj><MS><I32 N=\"RunspaceState\">2</I32></MS></Obj>"),
        )?,
    )?;
    eng_pipe.transport.responses = vec![
        soap_ok_resp(wrap_soap(
            "<rsp:Shell><rsp:ShellId>shell-cred-exp-pipe</rsp:ShellId></rsp:Shell>",
        )),
        soap_ok_resp(wrap_soap(&format!(
            "<rsp:ReceiveResponse><rsp:Stream Name=\"stdout\">{cap_p}</rsp:Stream><rsp:Stream Name=\"stdout\">{open_p}</rsp:Stream></rsp:ReceiveResponse>"
        ))),
        soap_ok_resp(wrap_soap(&format!(
            "<rsp:CommandResponse><rsp:CommandId>{cmd_id_p}</rsp:CommandId></rsp:CommandResponse>"
        ))),
    ];
    eng_pipe.transport.advance_clock_on_post = Some((
        Rc::clone(&clk_pipe),
        vec![Duration::ZERO, Duration::ZERO, Duration::from_secs(10)],
    ));
    let mut sess_p = eng_pipe.acquire(&appraisal, &cred)?;
    let step_input = AgentlessStepInput {
        target_id: String::from("target-win-01"),
        step_id: String::from("step-cred-life"),
        impact_class: ImpactClass::Observe,
        plan_digest,
        sealed_refs: None,
    };
    assert_eq!(
        eng_pipe.execute_step(&mut sess_p, &step_input)?,
        ConnectorStepResult::ConnectionLost
    );
    assert!(sess_p.is_poisoned());
    assert_eq!(eng_pipe.transport.seen_envelopes.len(), 3);
    assert_eq!(eng_pipe.auth_provider().subsequent_calls, 2);
    assert!(
        !eng_pipe
            .transport
            .seen_envelopes
            .iter()
            .any(|e| e.contains("windows/shell/Signal") || e.contains("transfer/Delete"))
    );
    assert_eq!(eng_pipe.orphaned_shells().len(), 1);
    assert_eq!(
        eng_pipe.orphaned_shells()[0].shell_id,
        Some(String::from("shell-cred-exp-pipe"))
    );

    // 4. Post-expiry HTTP 200 Create response recovers ShellId into the orphan ledger ONLY
    //    when both the first-reply SPNEGO token rules and provider mutual-auth verification
    //    succeed.
    let ok_body_rec =
        wrap_soap("<rsp:Shell><rsp:ShellId>shell-post-exp-rec</rsp:ShellId></rsp:Shell>");
    for (hdr, fail_ma, expected_shell) in [
        (
            VALID_SERVER_SPNEGO_COMPLETE,
            false,
            Some(String::from("shell-post-exp-rec")),
        ),
        (VALID_SERVER_SPNEGO_COMPLETE_NO_TOKEN, false, None),
        (VALID_SERVER_SPNEGO_COMPLETE, true, None),
    ] {
        let t3 = Instant::now();
        let clk_rec = Rc::new(Cell::new(t3));
        let unix_rec = Rc::new(Cell::new(1_700_000_010));
        let mut auth_rec = StubAuth::new();
        auth_rec.fail_mutual_auth = fail_ma;
        let mut eng_rec = WinRmConnector::with_clock(
            make_cfg()?,
            StubTransport::new(
                vec![http_raw_resp(
                    200,
                    Some(hdr),
                    Some("application/soap+xml;charset=UTF-8"),
                    ok_body_rec.as_bytes(),
                )],
                pin,
            ),
            auth_rec,
            FakeClock::with_unix(Rc::clone(&clk_rec), Rc::clone(&unix_rec)),
        )?;
        eng_rec.transport.advance_clock_on_post =
            Some((Rc::clone(&clk_rec), vec![Duration::from_secs(10)]));
        assert!(matches!(
            eng_rec.acquire(&appraisal, &cred),
            Err(ExecutionError::AuthDenied(_))
        ));
        assert_eq!(eng_rec.orphaned_shells().len(), 1);
        assert_eq!(eng_rec.orphaned_shells()[0].shell_id, expected_shell);
    }
    Ok(())
}

#[test]
fn connect_deadline_bounds_handshake_timeout_and_mtls_credential_expiry()
-> Result<(), Box<dyn std::error::Error>> {
    let ep = WinRmEndpoint::parse("win01.corp.example:5986")?;
    let pin = test_server_cert_pin()?;
    let (appraisal, base_cred, plan_digest) =
        make_appraisal_and_cred_for_step(pin, "step-connect-timeout")?;
    let cert_digest = Sha512Digest::from_bytes([0x61; 64]);
    let issuer_digest = Sha512Digest::from_bytes([0x62; 64]);
    let krb = WinRmAuthMechanism::KerberosSpnego(KerberosSpnegoConfig {
        service_principal: String::from("HTTP/win01.corp.example"),
        realm: String::from("CORP.EXAMPLE"),
        require_channel_binding: true,
        require_mutual_auth: true,
    });
    let mtls = WinRmAuthMechanism::ClientCertificate(ClientCertBinding {
        cert_sha512: cert_digest,
        issuer_sha512: issuer_digest,
    });

    // 1. connect_timeout (5s) < remaining credential lifetime (60s): connect receives
    //    `t0 + 5s`, and a handshake finishing at `t0 + 5s` fails closed with Transport error,
    //    closes the connection, and transmits zero SOAP requests.
    let long_cred = BoundCredential::new(
        base_cred.tenant_id().clone(),
        base_cred.operation_id().to_owned(),
        base_cred.lease_id().to_owned(),
        plan_digest,
        base_cred.step_id().to_owned(),
        base_cred.target_id().to_owned(),
        1_700_000_000,
        1_700_000_060,
        base_cred.material_digest(),
    )?;
    let t0 = Instant::now();
    let clk0 = Rc::new(Cell::new(t0));
    let unix0 = Rc::new(Cell::new(1_700_000_000));
    let cfg_timeout = WinRmConnectorConfig::new(
        ep.clone(),
        krb,
        JeaEndpointPolicy::default_powershell(),
        1024,
        DEFAULT_MAX_RECEIVE_ROUNDS,
        SecretBytes::from_array([0x91; 32]),
    )?
    .with_connect_timeout_secs(5)?;
    let mut eng_timeout = WinRmConnector::with_clock(
        cfg_timeout,
        StubTransport::new(Vec::new(), pin),
        StubAuth::new(),
        FakeClock::with_unix(Rc::clone(&clk0), Rc::clone(&unix0)),
    )?;
    eng_timeout.transport.advance_clock_on_connect =
        Some((Rc::clone(&clk0), Rc::clone(&unix0), Duration::from_secs(5)));
    assert!(matches!(
        eng_timeout.acquire(&appraisal, &long_cred),
        Err(ExecutionError::Connector(_))
    ));
    assert_eq!(
        eng_timeout.transport.seen_connect_deadlines,
        vec![t0 + Duration::from_secs(5)]
    );
    assert_eq!(eng_timeout.transport.close_calls, 1);
    assert!(eng_timeout.transport.seen_message_ids.is_empty());

    // 2. Cooperative mTLS adapter clamps connect_deadline to `credential_deadline` (10s < 30s)
    //    and aborts before emitting the client certificate once the handshake crosses expiry.
    let short_cred = BoundCredential::new(
        base_cred.tenant_id().clone(),
        base_cred.operation_id().to_owned(),
        base_cred.lease_id().to_owned(),
        plan_digest,
        base_cred.step_id().to_owned(),
        base_cred.target_id().to_owned(),
        1_700_000_000,
        1_700_000_010,
        cert_digest,
    )?;
    let t1 = Instant::now();
    let clk1 = Rc::new(Cell::new(t1));
    let unix1 = Rc::new(Cell::new(1_700_000_000));
    let cfg_mtls = WinRmConnectorConfig::new(
        ep.clone(),
        mtls.clone(),
        JeaEndpointPolicy::default_powershell(),
        1024,
        DEFAULT_MAX_RECEIVE_ROUNDS,
        SecretBytes::from_array([0x92; 32]),
    )?
    .with_connect_timeout_secs(30)?;
    let mut transport_coop = StubTransport::new(Vec::new(), pin);
    transport_coop.client_cert_obs = Some((cert_digest, issuer_digest));
    transport_coop.advance_clock_on_connect =
        Some((Rc::clone(&clk1), Rc::clone(&unix1), Duration::from_secs(10)));
    transport_coop.enforce_mtls_deadline_before_client_cert = true;
    let mut eng_coop = WinRmConnector::with_clock(
        cfg_mtls,
        transport_coop,
        StubAuth::new(),
        FakeClock::with_unix(Rc::clone(&clk1), Rc::clone(&unix1)),
    )?;
    assert!(matches!(
        eng_coop.acquire(&appraisal, &short_cred),
        Err(ExecutionError::AuthDenied(_))
    ));
    assert_eq!(
        eng_coop.transport.seen_connect_deadlines,
        vec![t1 + Duration::from_secs(10)]
    );
    assert!(!eng_coop.transport.client_cert_emitted);
    assert!(eng_coop.transport.seen_message_ids.is_empty());

    // 3. Non-cooperative mTLS adapter that still returns a connection past `credential_deadline`
    //    is rejected post-connect with `AuthDenied`, the connection is closed, and zero SOAP
    //    requests are sent.
    let t2 = Instant::now();
    let clk2 = Rc::new(Cell::new(t2));
    let unix2 = Rc::new(Cell::new(1_700_000_000));
    let cfg_mtls_post = WinRmConnectorConfig::new(
        ep,
        mtls,
        JeaEndpointPolicy::default_powershell(),
        1024,
        DEFAULT_MAX_RECEIVE_ROUNDS,
        SecretBytes::from_array([0x93; 32]),
    )?
    .with_connect_timeout_secs(30)?;
    let mut transport_post = StubTransport::new(Vec::new(), pin);
    transport_post.client_cert_obs = Some((cert_digest, issuer_digest));
    transport_post.advance_clock_on_connect =
        Some((Rc::clone(&clk2), Rc::clone(&unix2), Duration::from_secs(10)));
    let mut eng_post = WinRmConnector::with_clock(
        cfg_mtls_post,
        transport_post,
        StubAuth::new(),
        FakeClock::with_unix(Rc::clone(&clk2), Rc::clone(&unix2)),
    )?;
    assert!(matches!(
        eng_post.acquire(&appraisal, &short_cred),
        Err(ExecutionError::AuthDenied(_))
    ));
    assert_eq!(
        eng_post.transport.seen_connect_deadlines,
        vec![t2 + Duration::from_secs(10)]
    );
    assert_eq!(eng_post.transport.close_calls, 1);
    assert!(eng_post.transport.seen_message_ids.is_empty());
    Ok(())
}
