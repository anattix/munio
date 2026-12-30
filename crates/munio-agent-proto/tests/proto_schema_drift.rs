//! Structural drift test verifying that `api/proto/munio/agent/v1/agent.proto` and
//! `api/proto/munio/cas/v1/cas.proto` stay aligned with the Rust RPC catalog and Proto3 carrier
//! contracts in `munio-agent-proto`.
//!
//! Comments (`// ...` and `/* ... */`) are stripped prior to structural parsing, and exact
//! message fields, field numbers, `oneof` arms, and `service` RPC declarations are asserted
//! against the Rust catalog so commented-out, renumbered, missing, or extra declarations fail.

use std::collections::BTreeMap;
use std::path::PathBuf;

use munio_agent_proto::rpc::{AgentRpcMethod, CasRpcMethod, RpcStreamMode};

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedField {
    repeated: bool,
    field_type: String,
    name: String,
    number: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct ParsedMessage {
    fields: Vec<ParsedField>,
    oneofs: BTreeMap<String, Vec<ParsedField>>,
    reserved_ranges: Vec<(u32, u32)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedRpc {
    name: String,
    request_type: String,
    response_type: String,
    server_streaming: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct ParsedProto {
    syntax: Option<String>,
    package: Option<String>,
    messages: BTreeMap<String, ParsedMessage>,
    services: BTreeMap<String, Vec<ParsedRpc>>,
}

fn repo_root() -> Result<PathBuf, Box<dyn std::error::Error>> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let root = manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .ok_or("failed to resolve repository root from CARGO_MANIFEST_DIR")?;
    Ok(root.to_path_buf())
}

fn strip_proto_comments(input: &str) -> Result<String, String> {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    let mut in_string = false;

    while i < bytes.len() {
        if in_string {
            let b = bytes[i];
            out.push(char::from(b));
            if b == b'\\' && i + 1 < bytes.len() {
                i += 1;
                out.push(char::from(bytes[i]));
            } else if b == b'"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        if bytes[i] == b'"' {
            in_string = true;
            out.push('"');
            i += 1;
            continue;
        }
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            let mut closed = false;
            while i + 1 < bytes.len() {
                if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    i += 2;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return Err("unterminated block comment in proto file".to_string());
            }
            out.push(' ');
            continue;
        }
        out.push(char::from(bytes[i]));
        i += 1;
    }

    if in_string {
        return Err("unterminated string literal in proto file".to_string());
    }
    Ok(out)
}

fn tokenize(src: &str) -> Result<Vec<String>, String> {
    let mut tokens = Vec::new();
    let bytes = src.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if matches!(b, b'{' | b'}' | b'(' | b')' | b';' | b'=' | b',') {
            tokens.push(char::from(b).to_string());
            i += 1;
            continue;
        }
        if b == b'"' {
            let start = i;
            i += 1;
            while i < bytes.len() && bytes[i] != b'"' {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                } else {
                    i += 1;
                }
            }
            if i >= bytes.len() {
                return Err("unterminated quoted token".to_string());
            }
            i += 1;
            tokens.push(src[start..i].to_string());
            continue;
        }
        let start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && !matches!(bytes[i], b'{' | b'}' | b'(' | b')' | b';' | b'=' | b',')
        {
            i += 1;
        }
        tokens.push(src[start..i].to_string());
    }
    Ok(tokens)
}

fn expect_tok(tokens: &[String], pos: &mut usize, expected: &str) -> Result<(), String> {
    match tokens.get(*pos) {
        Some(actual) if actual == expected => {
            *pos += 1;
            Ok(())
        }
        Some(actual) => Err(format!("expected `{expected}`, found `{actual}`")),
        None => Err(format!("unexpected EOF expecting `{expected}`")),
    }
}

fn next_tok(tokens: &[String], pos: &mut usize) -> Result<String, String> {
    let tok = tokens
        .get(*pos)
        .ok_or_else(|| "unexpected EOF while reading token".to_string())?
        .clone();
    *pos += 1;
    Ok(tok)
}

fn parse_field(tokens: &[String], pos: &mut usize) -> Result<ParsedField, String> {
    let first = next_tok(tokens, pos)?;
    let (repeated, field_type) = if first == "repeated" {
        (true, next_tok(tokens, pos)?)
    } else {
        (false, first)
    };
    let name = next_tok(tokens, pos)?;
    expect_tok(tokens, pos, "=")?;
    let num_str = next_tok(tokens, pos)?;
    let number = num_str
        .parse::<u32>()
        .map_err(|_| format!("invalid field number `{num_str}`"))?;
    expect_tok(tokens, pos, ";")?;
    Ok(ParsedField {
        repeated,
        field_type,
        name,
        number,
    })
}

fn parse_message_body(tokens: &[String], pos: &mut usize) -> Result<ParsedMessage, String> {
    expect_tok(tokens, pos, "{")?;
    let mut msg = ParsedMessage::default();
    while let Some(tok) = tokens.get(*pos) {
        if tok == "}" {
            *pos += 1;
            return Ok(msg);
        }
        if tok == "oneof" {
            *pos += 1;
            let oneof_name = next_tok(tokens, pos)?;
            expect_tok(tokens, pos, "{")?;
            let mut arms = Vec::new();
            while let Some(inner) = tokens.get(*pos) {
                if inner == "}" {
                    *pos += 1;
                    break;
                }
                let field = parse_field(tokens, pos)?;
                if field.repeated {
                    return Err("repeated field forbidden inside oneof".to_string());
                }
                arms.push(field);
            }
            if msg.oneofs.insert(oneof_name.clone(), arms).is_some() {
                return Err(format!("duplicate oneof `{oneof_name}`"));
            }
        } else if tok == "reserved" {
            *pos += 1;
            loop {
                let start_str = next_tok(tokens, pos)?;
                let start = start_str
                    .parse::<u32>()
                    .map_err(|_| format!("invalid reserved start `{start_str}`"))?;
                let end = if tokens.get(*pos).map(String::as_str) == Some("to") {
                    *pos += 1;
                    let end_str = next_tok(tokens, pos)?;
                    end_str
                        .parse::<u32>()
                        .map_err(|_| format!("invalid reserved end `{end_str}`"))?
                } else {
                    start
                };
                if end < start {
                    return Err(format!("inverted reserved range `{start} to {end}`"));
                }
                msg.reserved_ranges.push((start, end));
                match tokens.get(*pos).map(String::as_str) {
                    Some(",") => {
                        *pos += 1;
                    }
                    Some(";") => {
                        *pos += 1;
                        break;
                    }
                    other => {
                        return Err(format!(
                            "expected `,` or `;` in reserved statement, found `{other:?}`"
                        ));
                    }
                }
            }
        } else {
            msg.fields.push(parse_field(tokens, pos)?);
        }
    }
    Err("unterminated message block".to_string())
}

fn parse_service_body(tokens: &[String], pos: &mut usize) -> Result<Vec<ParsedRpc>, String> {
    expect_tok(tokens, pos, "{")?;
    let mut rpcs = Vec::new();
    while let Some(tok) = tokens.get(*pos) {
        if tok == "}" {
            *pos += 1;
            return Ok(rpcs);
        }
        expect_tok(tokens, pos, "rpc")?;
        let name = next_tok(tokens, pos)?;
        expect_tok(tokens, pos, "(")?;
        let request_type = next_tok(tokens, pos)?;
        expect_tok(tokens, pos, ")")?;
        expect_tok(tokens, pos, "returns")?;
        expect_tok(tokens, pos, "(")?;
        let first_resp = next_tok(tokens, pos)?;
        let (server_streaming, response_type) = if first_resp == "stream" {
            (true, next_tok(tokens, pos)?)
        } else {
            (false, first_resp)
        };
        expect_tok(tokens, pos, ")")?;
        expect_tok(tokens, pos, ";")?;
        rpcs.push(ParsedRpc {
            name,
            request_type,
            response_type,
            server_streaming,
        });
    }
    Err("unterminated service block".to_string())
}

fn parse_proto(src: &str) -> Result<ParsedProto, String> {
    let clean = strip_proto_comments(src)?;
    let tokens = tokenize(&clean)?;
    let mut pos = 0usize;
    let mut proto = ParsedProto::default();

    while pos < tokens.len() {
        match tokens[pos].as_str() {
            "syntax" => {
                pos += 1;
                expect_tok(&tokens, &mut pos, "=")?;
                let val = next_tok(&tokens, &mut pos)?;
                expect_tok(&tokens, &mut pos, ";")?;
                let unquoted = val
                    .strip_prefix('"')
                    .and_then(|s| s.strip_suffix('"'))
                    .ok_or_else(|| format!("unquoted syntax literal `{val}`"))?;
                if proto.syntax.replace(unquoted.to_string()).is_some() {
                    return Err("duplicate syntax declaration".to_string());
                }
            }
            "package" => {
                pos += 1;
                let pkg = next_tok(&tokens, &mut pos)?;
                expect_tok(&tokens, &mut pos, ";")?;
                if proto.package.replace(pkg).is_some() {
                    return Err("duplicate package declaration".to_string());
                }
            }
            "message" => {
                pos += 1;
                let name = next_tok(&tokens, &mut pos)?;
                let body = parse_message_body(&tokens, &mut pos)?;
                if proto.messages.insert(name.clone(), body).is_some() {
                    return Err(format!("duplicate message `{name}`"));
                }
            }
            "service" => {
                pos += 1;
                let name = next_tok(&tokens, &mut pos)?;
                let rpcs = parse_service_body(&tokens, &mut pos)?;
                if proto.services.insert(name.clone(), rpcs).is_some() {
                    return Err(format!("duplicate service `{name}`"));
                }
            }
            other => {
                return Err(format!("unexpected top-level proto token `{other}`"));
            }
        }
    }

    Ok(proto)
}

fn canonical_carrier_base_messages() -> BTreeMap<String, ParsedMessage> {
    let expected_canonical = ParsedMessage {
        fields: vec![
            ParsedField {
                repeated: false,
                field_type: "string".to_string(),
                name: "schema_id".to_string(),
                number: 1,
            },
            ParsedField {
                repeated: false,
                field_type: "bytes".to_string(),
                name: "canonical_bytes".to_string(),
                number: 2,
            },
            ParsedField {
                repeated: false,
                field_type: "string".to_string(),
                name: "digest_algorithm".to_string(),
                number: 3,
            },
            ParsedField {
                repeated: false,
                field_type: "bytes".to_string(),
                name: "digest_bytes".to_string(),
                number: 4,
            },
            ParsedField {
                repeated: false,
                field_type: "string".to_string(),
                name: "request_id".to_string(),
                number: 5,
            },
            ParsedField {
                repeated: true,
                field_type: "string".to_string(),
                name: "critical_extensions".to_string(),
                number: 6,
            },
        ],
        oneofs: BTreeMap::new(),
        reserved_ranges: Vec::new(),
    };

    let expected_error = ParsedMessage {
        fields: vec![ParsedField {
            repeated: false,
            field_type: "bytes".to_string(),
            name: "error_detail_bytes".to_string(),
            number: 7,
        }],
        oneofs: BTreeMap::new(),
        reserved_ranges: vec![(1, 6)],
    };

    let mut expected_oneofs = BTreeMap::new();
    expected_oneofs.insert(
        "outcome".to_string(),
        vec![
            ParsedField {
                repeated: false,
                field_type: "CanonicalCarrier".to_string(),
                name: "success".to_string(),
                number: 1,
            },
            ParsedField {
                repeated: false,
                field_type: "ErrorCarrier".to_string(),
                name: "error".to_string(),
                number: 2,
            },
        ],
    );
    let expected_response = ParsedMessage {
        fields: Vec::new(),
        oneofs: expected_oneofs,
        reserved_ranges: Vec::new(),
    };

    let mut expected_messages = BTreeMap::new();
    expected_messages.insert("CanonicalCarrier".to_string(), expected_canonical);
    expected_messages.insert("ErrorCarrier".to_string(), expected_error);
    expected_messages.insert("ResponseCarrier".to_string(), expected_response);
    expected_messages
}

fn assert_agent_carrier_messages(parsed: &ParsedProto) {
    assert_eq!(parsed.messages, canonical_carrier_base_messages());
}

fn assert_cas_carrier_messages(parsed: &ParsedProto) {
    let mut expected_messages = canonical_carrier_base_messages();
    expected_messages.insert(
        "CasChunkCarrier".to_string(),
        ParsedMessage {
            fields: vec![
                ParsedField {
                    repeated: false,
                    field_type: "CanonicalCarrier".to_string(),
                    name: "metadata".to_string(),
                    number: 1,
                },
                ParsedField {
                    repeated: false,
                    field_type: "bytes".to_string(),
                    name: "chunk_data".to_string(),
                    number: 2,
                },
            ],
            oneofs: BTreeMap::new(),
            reserved_ranges: Vec::new(),
        },
    );
    let mut chunk_resp_oneofs = BTreeMap::new();
    chunk_resp_oneofs.insert(
        "outcome".to_string(),
        vec![
            ParsedField {
                repeated: false,
                field_type: "CasChunkCarrier".to_string(),
                name: "success".to_string(),
                number: 1,
            },
            ParsedField {
                repeated: false,
                field_type: "ErrorCarrier".to_string(),
                name: "error".to_string(),
                number: 2,
            },
        ],
    );
    expected_messages.insert(
        "CasChunkResponseCarrier".to_string(),
        ParsedMessage {
            fields: Vec::new(),
            oneofs: chunk_resp_oneofs,
            reserved_ranges: Vec::new(),
        },
    );
    assert_eq!(parsed.messages, expected_messages);
}

#[test]
fn agent_and_cas_proto_files_structurally_match_rust_rpc_catalog_and_carriers()
-> Result<(), Box<dyn std::error::Error>> {
    let root = repo_root()?;
    let agent_proto = std::fs::read_to_string(root.join("api/proto/munio/agent/v1/agent.proto"))?;
    let cas_proto = std::fs::read_to_string(root.join("api/proto/munio/cas/v1/cas.proto"))?;

    let parsed_agent = parse_proto(&agent_proto)?;
    assert_eq!(parsed_agent.syntax.as_deref(), Some("proto3"));
    assert_eq!(parsed_agent.package.as_deref(), Some("munio.agent.v1"));
    assert_agent_carrier_messages(&parsed_agent);

    let expected_agent_rpcs: Vec<ParsedRpc> = AgentRpcMethod::ALL
        .iter()
        .map(|method| {
            let desc = method.descriptor();
            let name = desc
                .path
                .rsplit('/')
                .next()
                .ok_or("missing RPC name in path")?
                .to_string();
            Ok::<_, &'static str>(ParsedRpc {
                name,
                request_type: "CanonicalCarrier".to_string(),
                response_type: desc.response_carrier.as_proto_type().to_string(),
                server_streaming: desc.stream_mode == RpcStreamMode::ServerStream,
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    let mut expected_agent_services = BTreeMap::new();
    expected_agent_services.insert("AgentService".to_string(), expected_agent_rpcs);
    assert_eq!(parsed_agent.services, expected_agent_services);

    let parsed_cas = parse_proto(&cas_proto)?;
    assert_eq!(parsed_cas.syntax.as_deref(), Some("proto3"));
    assert_eq!(parsed_cas.package.as_deref(), Some("munio.cas.v1"));
    assert_cas_carrier_messages(&parsed_cas);

    let expected_cas_rpcs: Vec<ParsedRpc> = CasRpcMethod::ALL
        .iter()
        .map(|method| {
            let desc = method.descriptor();
            let name = desc
                .path
                .rsplit('/')
                .next()
                .ok_or("missing RPC name in path")?
                .to_string();
            Ok::<_, &'static str>(ParsedRpc {
                name,
                request_type: "CanonicalCarrier".to_string(),
                response_type: desc.response_carrier.as_proto_type().to_string(),
                server_streaming: desc.stream_mode == RpcStreamMode::ServerStream,
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    let mut expected_cas_services = BTreeMap::new();
    expected_cas_services.insert("CasService".to_string(), expected_cas_rpcs);
    assert_eq!(parsed_cas.services, expected_cas_services);

    Ok(())
}

#[test]
fn structural_parser_strips_comments_and_catches_extra_or_renumbered_entries()
-> Result<(), Box<dyn std::error::Error>> {
    let commented = r#"
        // Leading comment with fake rpc Ghost(CanonicalCarrier) returns (ResponseCarrier);
        syntax = "proto3";
        package munio.cas.v1;
        /* Block comment with fake field:
           string schema_id = 99;
        */
        message CanonicalCarrier { string schema_id = 1; }
        service CasService {
            // rpc CommentedOut(CanonicalCarrier) returns (ResponseCarrier);
            rpc GetManifest(CanonicalCarrier) returns (ResponseCarrier);
            /* rpc BlockCommented(CanonicalCarrier) returns (ResponseCarrier); */
        }
    "#;
    let parsed = parse_proto(commented)?;
    assert_eq!(parsed.package.as_deref(), Some("munio.cas.v1"));
    let rpcs = parsed
        .services
        .get("CasService")
        .ok_or("missing CasService")?;
    assert_eq!(rpcs.len(), 1);
    assert_eq!(rpcs[0].name, "GetManifest");
    let canonical = parsed
        .messages
        .get("CanonicalCarrier")
        .ok_or("missing CanonicalCarrier")?;
    assert_eq!(canonical.fields.len(), 1);
    assert_eq!(canonical.fields[0].number, 1);

    // Unterminated block comment fails closed.
    assert!(parse_proto("syntax = \"proto3\"; /* unterminated").is_err());

    Ok(())
}
