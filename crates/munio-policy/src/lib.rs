//! GPO-class desired-state policy compiler, fail-closed three-way prune engine, and compliance
//! pack governance for Munio.
//!
//! # Architecture
//!
//! - [`document`]: Constrained typed `munio.policy/0.1` revision model, MCJ-1 canonicalization,
//!   resource schema pinning, executable-expression rejection, and bounded three-valued Kleene
//!   target predicate evaluation.
//! - [`scope`]: Single-tenant acyclic scope tree (`Tenant -> Organization -> Site -> Department ->
//!   Unit` with `Device`/`User` leaves), `block_inheritance` depth computation, and assignment
//!   resolution.
//! - [`compiler`]: Deterministic policy compiler front-end enforcing OS mechanism ownership and
//!   coexistence rules, explicit `AutoCorrect` authorization, unassignment handling, and
//!   kernel-normalized [`munio_contracts::plan::CompiledPlan`] emission via [`munio_kernel::merge`]
//!   and [`munio_kernel::planner::compile_plan`].
//! - [`prune`]: Fail-closed three-way prune over desired scope `D`, authenticated ownership ledger
//!   `L`, and observed host state `O` with compare-and-swap apply validation and verified deletion
//!   tombstones.
//! - [`compliance`]: Fourteen-pack compliance catalog, distribution-rights admission, ID-only
//!   third-party prose guard, permitted claim templates, longest-wins retention/legal-hold
//!   arbitration, Evidence `0.2` projections, and deterministic OSCAL `1.2.x` export.
//! - [`crypto_adapter`]: Reference `munio-crypto` verifier adapter (`PolicyCryptoVerifier`)
//!   implementing all seven policy cryptographic verifier ports with strict role separation and
//!   per-authority grant authorization.
//!
//! # Example
//!
//! ```
//! use std::collections::{BTreeMap, BTreeSet};
//! use munio_policy::document::{AttributeValue, TargetPredicate, TriBool};
//!
//! let schema: BTreeSet<String> = ["os.family".to_owned()].into_iter().collect();
//! let pred = TargetPredicate::Eq {
//!     attribute: "os.family".to_owned(),
//!     expected: AttributeValue::Text("linux".to_owned()),
//! };
//! let missing_facts = BTreeMap::new();
//! let outcome = pred.evaluate(&schema, &missing_facts);
//! assert_eq!(outcome, Ok(TriBool::Unknown));
//! assert!(outcome.map_or(false, |v| !v.authorizes_targeting()));
//! ```

#![forbid(unsafe_code)]

pub mod compiler;
pub mod compliance;
pub mod crypto_adapter;
pub mod document;
pub mod error;
pub mod prune;
pub mod scope;
