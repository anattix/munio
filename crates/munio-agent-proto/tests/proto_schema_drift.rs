//! Drift test verifying that `api/proto/munio/agent/v1/agent.proto` and
//! `api/proto/munio/cas/v1/cas.proto` stay aligned with the Rust RPC catalog and Proto3 carrier
//! contracts in `munio-agent-proto`.

use std::path::PathBuf;

use munio_agent_proto::rpc::{AgentRpcMethod, CasRpcMethod, RpcStreamMode};

fn repo_root() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .map_or_else(|| manifest_dir.clone(), PathBuf::from)
}

#[test]
fn agent_and_cas_proto_files_match_rust_rpc_catalog_and_carriers() {
    let root = repo_root();
    let agent_proto = std::fs::read_to_string(root.join("api/proto/munio/agent/v1/agent.proto"))
        .unwrap_or_default();
    let cas_proto =
        std::fs::read_to_string(root.join("api/proto/munio/cas/v1/cas.proto")).unwrap_or_default();

    assert!(agent_proto.contains("syntax = \"proto3\";"));
    assert!(agent_proto.contains("package munio.agent.v1;"));
    assert!(agent_proto.contains("service AgentService {"));

    assert!(cas_proto.contains("syntax = \"proto3\";"));
    assert!(cas_proto.contains("package munio.cas.v1;"));
    assert!(cas_proto.contains("service CasService {"));

    for proto in [&agent_proto, &cas_proto] {
        assert!(proto.contains("string schema_id = 1;"));
        assert!(proto.contains("bytes canonical_bytes = 2;"));
        assert!(proto.contains("string digest_algorithm = 3;"));
        assert!(proto.contains("bytes digest_bytes = 4;"));
        assert!(proto.contains("string request_id = 5;"));
        assert!(proto.contains("repeated string critical_extensions = 6;"));
        assert!(proto.contains("bytes error_detail_bytes = 7;"));
        assert!(proto.contains("oneof outcome {"));
        assert!(proto.contains("CanonicalCarrier success = 1;"));
        assert!(proto.contains("ErrorCarrier error = 2;"));
    }

    for method in AgentRpcMethod::ALL {
        let desc = method.descriptor();
        let rpc_name = desc.path.rsplit('/').next().unwrap_or_default();
        let expected_sig = match desc.stream_mode {
            RpcStreamMode::Unary => {
                format!("rpc {rpc_name}(CanonicalCarrier) returns (ResponseCarrier);")
            }
            RpcStreamMode::ServerStream => {
                format!("rpc {rpc_name}(CanonicalCarrier) returns (stream ResponseCarrier);")
            }
        };
        assert!(
            agent_proto.contains(&expected_sig),
            "missing RPC declaration `{expected_sig}` in agent.proto"
        );
    }

    for method in CasRpcMethod::ALL {
        let desc = method.descriptor();
        let rpc_name = desc.path.rsplit('/').next().unwrap_or_default();
        let expected_sig = format!("rpc {rpc_name}(CanonicalCarrier) returns (ResponseCarrier);");
        assert!(
            cas_proto.contains(&expected_sig),
            "missing RPC declaration `{expected_sig}` in cas.proto"
        );
    }
}
