//! Wire contracts, canonical Protobuf carriers, gRPC-over-H3/H2 framing, session negotiation,
//! relay hop envelopes, and content-addressed storage (CAS) verification for `munio.agent.v1`
//! and `munio.cas.v1`.
//!
//! `munio-agent-proto` is `#![no_std]` (with `alloc`), forbids `unsafe` code, performs zero
//! network or filesystem I/O, and introduces zero third-party dependencies beyond
//! `munio-contracts` and `munio-crypto`.
//!
//! # Example
//!
//! ```
//! use munio_agent_proto::framing::{decode_grpc_frame, encode_grpc_frame};
//! use munio_agent_proto::limits::DEFAULT_MAX_MESSAGE_BYTES;
//! use munio_agent_proto::rpc::AgentRpcMethod;
//! use munio_agent_proto::wire::{CanonicalCarrier, DigestAlgorithm};
//! use munio_crypto::registry::CryptoProfile;
//!
//! let hello_rpc = AgentRpcMethod::Hello.descriptor();
//! let carrier = CanonicalCarrier::build_verified(
//!     &hello_rpc,
//!     hello_rpc.request_schema,
//!     r#"{"b":2,"a":1}"#,
//!     DigestAlgorithm::Sha256,
//!     "req-001",
//!     &[],
//! )
//! .expect("carrier builds");
//! let wire = carrier.encode();
//! let frame = encode_grpc_frame(&wire, DEFAULT_MAX_MESSAGE_BYTES).expect("frame encodes");
//! let payload = decode_grpc_frame(&frame, DEFAULT_MAX_MESSAGE_BYTES).expect("frame decodes");
//! let decoded = CanonicalCarrier::decode_and_verify(
//!     payload,
//!     DEFAULT_MAX_MESSAGE_BYTES,
//!     &hello_rpc,
//!     hello_rpc.request_schema,
//!     &[],
//!     CryptoProfile::HybridDefenseInDepth,
//! )
//! .expect("carrier verifies");
//! assert_eq!(decoded.canonical_bytes(), br#"{"a":1,"b":2}"#);
//! ```

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod cas;
pub mod error;
pub mod framing;
pub mod limits;
pub mod rpc;
pub mod session;
pub mod wire;
