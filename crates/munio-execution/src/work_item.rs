//! Work-item verification boundary enforcing clear/sealed mutex, delivery co-signature policy,
//! authenticated plan action/target projection, sealed-envelope reference binding, retained signed
//! authorization bounds, lease/horizon constraints, capability matching, safety gates, and
//! independent hardware quorum.

use alloc::borrow::ToOwned;
use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::borrow::Borrow;
use core::cmp::Ordering;
use core::fmt;

use munio_approver_verify::enrollment::{ApprovalPolicy, ApproverSetSnapshot};
use munio_approver_verify::plan::{
    ActionImpactClassifier, derive_minimum_impact_class_with_classifier,
    parse_plan_execution_window,
};
use munio_approver_verify::subject::{
    AuthorityScope, AuthorizationSubject, ExecutionWindow, ImpactClass, checked_mcj1_u64,
};
use munio_approver_verify::verifier::{
    SignedApproval, VerificationContext, VerifiedQuorum, verify_quorum,
};
use munio_contracts::digest::Sha512Digest;
use munio_contracts::ids::{TenantId, is_canonical_identifier};
use munio_contracts::mcj1::{JsonValue, Mcj1Error, Mcj1ParseSink, parse_with_sink};
use munio_contracts::plan::{
    ActionKind, CompiledPlan, PLAN_SCHEMA_VERSION, PlanAction, PlanCodecError, PlanSnapshot,
};
use munio_contracts::protection::{EncryptedEnvelopeRef, PayloadClass};
use munio_crypto::digest::try_sha512;
use munio_crypto::registry::{
    AssuranceLabel, CryptoProfile, GovernanceTrustRootBinding, PolicyDecision, SignatureDomain,
    SignatureSuite, VerifiedProfileException, VerifiedProfileSelection,
};
use munio_crypto::roles::SignatureVerifier;
use munio_crypto::verify::{
    CoSignatureEnvelope, TrustedComponentKey, verify_cosignature_envelope_with_policy,
};
use munio_kernel::exec_state::OperationStepKind;
use munio_kernel::lease::LeaseError;

use crate::aggregates::{
    ConnectorTransport, ExecutionLease, MAX_EXECUTION_LEASE_DURATION_SECS, validate_host_endpoint,
};
use crate::error::ExecutionError;

/// Normative subject-type identifier bound into canonical work-item delivery binding subjects.
pub const DELIVERY_BINDING_SUBJECT_TYPE: &str = "munio/execution/delivery-binding/v1";

/// Normative schema version bound into canonical work-item delivery binding subjects.
pub const DELIVERY_BINDING_SCHEMA_VERSION: &str = "0.2";

/// Plan action metadata key carrying an authenticated [`VerifiedConnectorTargetBinding`].
pub const CONNECTOR_TARGET_BINDING_KEY: &str = "connector_target_binding";

/// Plan action metadata key carrying an authenticated SHA-512 commitment (`"sha512:<hex>"`) over
/// the exact host-adapter [`crate::host_ipc::TypedHostAction`] and canonical MCJ-1 `params`
/// authorized for this plan step.
pub const HOST_STEP_COMMITMENT_KEY: &str = "host_step_commitment";

/// Maximum number of sealed payload references admitted in a single sealed [`WorkItem`].
pub const MAX_SEALED_PAYLOADS: usize = 64;

#[cfg(test)]
const TEST_SENTINEL_CANONICAL_OK: &[u8] = b"sentinel-canon-ok-9f3a";
#[cfg(test)]
const TEST_SENTINEL_PENDING_ACTION: &[u8] = b"sentinel-pending-act-7c2e";
#[cfg(test)]
const TEST_SENTINEL_CTOR_ERROR: &[u8] = b"sentinel-ctor-err-4b8d";
#[cfg(test)]
const TEST_SENTINEL_PROJECTED_ACTION: &[u8] = b"sentinel-proj-act-6a1f";
#[cfg(test)]
const TEST_SENTINEL_BINDING_HOST: &[u8] = b"sentinel-bind-host-3e9c";
#[cfg(test)]
const TEST_SENTINEL_BINDING_EXC: &[u8] = b"sentinel-bind-exc-2d4a";
#[cfg(test)]
const TEST_SENTINEL_BINDING_LEG: &[u8] = b"sentinel-bind-leg-8b5e";
#[cfg(test)]
const TEST_SENTINEL_PARSER_ERR: &[u8] = b"sentinel-parser-err-5e1c";
#[cfg(test)]
const TEST_SENTINEL_DUP_KEY: &[u8] = b"sentinel-dup-key-6d2b";
#[cfg(test)]
const TEST_SENTINEL_PENDING_KEY: &[u8] = b"sentinel-pend-key-1a9f";
#[cfg(test)]
const TEST_SENTINEL_GROW_STR: &[u8] = b"sentinel-grow-str-8c4d";

#[cfg(test)]
static TEST_SCRUBBED_CANONICAL_OK: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);
#[cfg(test)]
static TEST_SCRUBBED_PENDING_ACTION: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);
#[cfg(test)]
static TEST_SCRUBBED_CTOR_ERROR: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);
#[cfg(test)]
static TEST_SCRUBBED_PROJECTED_ACTION: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);
#[cfg(test)]
static TEST_SCRUBBED_BINDING_HOST: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);
#[cfg(test)]
static TEST_SCRUBBED_BINDING_EXC: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);
#[cfg(test)]
static TEST_SCRUBBED_BINDING_LEG: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);
#[cfg(test)]
static TEST_SCRUBBED_PARSER_ERR: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);
#[cfg(test)]
static TEST_SCRUBBED_DUP_KEY: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);
#[cfg(test)]
static TEST_SCRUBBED_PENDING_KEY: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);
#[cfg(test)]
static TEST_SCRUBBED_GROW_STR: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);
#[cfg(test)]
static TEST_NONZERO_AFTER_ZEROIZE: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);

#[cfg(test)]
fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

#[cfg(test)]
fn observe_zeroize_sentinels(buf: &[u8]) {
    if contains_subslice(buf, TEST_SENTINEL_CANONICAL_OK) {
        TEST_SCRUBBED_CANONICAL_OK.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    }
    if contains_subslice(buf, TEST_SENTINEL_PENDING_ACTION) {
        TEST_SCRUBBED_PENDING_ACTION.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    }
    if contains_subslice(buf, TEST_SENTINEL_CTOR_ERROR) {
        TEST_SCRUBBED_CTOR_ERROR.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    }
    if contains_subslice(buf, TEST_SENTINEL_PROJECTED_ACTION) {
        TEST_SCRUBBED_PROJECTED_ACTION.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    }
    if contains_subslice(buf, TEST_SENTINEL_BINDING_HOST) {
        TEST_SCRUBBED_BINDING_HOST.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    }
    if contains_subslice(buf, TEST_SENTINEL_BINDING_EXC) {
        TEST_SCRUBBED_BINDING_EXC.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    }
    if contains_subslice(buf, TEST_SENTINEL_BINDING_LEG) {
        TEST_SCRUBBED_BINDING_LEG.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    }
    if contains_subslice(buf, TEST_SENTINEL_PARSER_ERR) {
        TEST_SCRUBBED_PARSER_ERR.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    }
    if contains_subslice(buf, TEST_SENTINEL_DUP_KEY) {
        TEST_SCRUBBED_DUP_KEY.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    }
    if contains_subslice(buf, TEST_SENTINEL_PENDING_KEY) {
        TEST_SCRUBBED_PENDING_KEY.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    }
    if contains_subslice(buf, TEST_SENTINEL_GROW_STR) {
        TEST_SCRUBBED_GROW_STR.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    }
}

fn zeroize_bytes(buf: &mut [u8]) {
    #[cfg(test)]
    observe_zeroize_sentinels(buf);
    buf.fill(0);
    #[cfg(test)]
    if buf.iter().any(|&b| b != 0) {
        TEST_NONZERO_AFTER_ZEROIZE.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    }
    let _ = core::hint::black_box(&*buf);
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

fn zeroize_vec(buf: &mut Vec<u8>) {
    let cap = buf.capacity();
    // Extend in place to full allocated capacity so spare bytes that previously held plaintext are
    // also overwritten before clearing, without using `unsafe`.
    buf.resize(cap, 0);
    zeroize_bytes(buf.as_mut_slice());
    buf.clear();
}

pub(crate) fn zeroize_string(s: &mut String) {
    let mut bytes = core::mem::take(s).into_bytes();
    zeroize_vec(&mut bytes);
}

fn zeroize_plan_codec_error(err: &mut PlanCodecError) {
    match err {
        PlanCodecError::DuplicateActionId(s) | PlanCodecError::ConflictingConvergeTarget(s) => {
            zeroize_string(s);
        }
        _ => {}
    }
}

fn zeroize_json_value(value: &mut JsonValue) {
    match value {
        JsonValue::String(s) => zeroize_string(s),
        JsonValue::Array(items) => {
            for item in items.iter_mut() {
                zeroize_json_value(item);
            }
            items.clear();
        }
        JsonValue::Object(map) => {
            while let Some((mut key, mut val)) = map.pop_first() {
                zeroize_string(&mut key);
                zeroize_json_value(&mut val);
            }
        }
        JsonValue::Null | JsonValue::Bool(_) | JsonValue::Int(_) => {}
    }
}

fn zeroize_plan_action(action: &mut PlanAction) {
    zeroize_string(&mut action.action_id);
    zeroize_string(&mut action.target);
    while let Some((mut key, mut val)) = action.extra_fields.pop_first() {
        zeroize_string(&mut key);
        zeroize_json_value(&mut val);
    }
}

fn zeroize_plan_snapshot(snapshot: &mut PlanSnapshot) {
    zeroize_string(&mut snapshot.plan_id);
    for action in &mut snapshot.actions {
        zeroize_plan_action(action);
    }
    snapshot.actions.clear();
    while let Some((mut key, mut val)) = snapshot.extra_fields.pop_first() {
        zeroize_string(&mut key);
        zeroize_json_value(&mut val);
    }
}

fn zeroize_compiled_plan(plan: CompiledPlan) {
    let (mut snapshot, mut canonical_json) = plan.into_parts();
    zeroize_plan_snapshot(&mut snapshot);
    zeroize_string(&mut canonical_json);
}

#[cfg(test)]
static SCRUBBED_STRING_DROPS: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);

#[cfg(test)]
static SCRUBBED_COMPILED_PLAN_DROPS: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);

#[cfg(test)]
static SCRUBBED_PLAN_SNAPSHOT_DROPS: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);

struct ScrubbingString(Option<String>);

impl ScrubbingString {
    fn with_capacity(capacity: usize) -> Self {
        Self(Some(String::with_capacity(capacity)))
    }

    fn as_str(&self) -> &str {
        self.0.as_deref().unwrap_or("")
    }

    #[cfg(test)]
    fn capacity(&self) -> usize {
        self.0.as_ref().map_or(0, String::capacity)
    }

    fn push(&mut self, ch: char) {
        let buf = self.0.get_or_insert_with(String::new);
        let needed = buf.len().saturating_add(ch.len_utf8());
        if buf.capacity().checked_sub(needed).is_none() {
            let next_cap = needed.checked_next_power_of_two().unwrap_or(needed).max(16);
            let mut grown = String::with_capacity(next_cap);
            grown.push_str(buf.as_str());
            grown.push(ch);
            let mut old = core::mem::replace(buf, grown);
            zeroize_string(&mut old);
        } else {
            buf.push(ch);
        }
    }

    fn into_string(mut self) -> String {
        self.0.take().unwrap_or_default()
    }
}

impl Borrow<str> for ScrubbingString {
    fn borrow(&self) -> &str {
        self.as_str()
    }
}

impl PartialEq for ScrubbingString {
    fn eq(&self, other: &Self) -> bool {
        self.as_str() == other.as_str()
    }
}

impl Eq for ScrubbingString {}

impl PartialOrd for ScrubbingString {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ScrubbingString {
    fn cmp(&self, other: &Self) -> Ordering {
        self.as_str().cmp(other.as_str())
    }
}

impl Drop for ScrubbingString {
    fn drop(&mut self) {
        if let Some(mut s) = self.0.take() {
            zeroize_string(&mut s);
            #[cfg(test)]
            SCRUBBED_STRING_DROPS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        }
    }
}

struct ScrubbingArray(Vec<ScrubbingNode>);

impl ScrubbingArray {
    const fn new() -> Self {
        Self(Vec::new())
    }

    fn push(&mut self, value: ScrubbingNode) {
        if self.0.len() == self.0.capacity() {
            let next_cap = self
                .0
                .capacity()
                .checked_mul(2)
                .unwrap_or(self.0.len().saturating_add(1))
                .max(4);
            let mut grown = Vec::with_capacity(next_cap);
            let mut old = core::mem::take(&mut self.0);
            for slot in &mut old {
                let moved = core::mem::replace(slot, ScrubbingNode::Int(0));
                let _ = core::hint::black_box(&*slot);
                *slot = ScrubbingNode::Null;
                grown.push(moved);
            }
            old.clear();
            drop(old);
            self.0 = grown;
        }
        self.0.push(value);
    }

    fn len(&self) -> usize {
        self.0.len()
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn reverse(&mut self) {
        self.0.reverse();
    }

    fn pop(&mut self) -> Option<ScrubbingNode> {
        self.0.pop()
    }

    fn into_json_vec(mut self) -> Vec<JsonValue> {
        let mut out = Vec::with_capacity(self.0.len());
        self.0.reverse();
        while let Some(item) = self.0.pop() {
            out.push(item.into_json_value());
        }
        out
    }
}

struct ScrubbingObject(BTreeMap<ScrubbingString, ScrubbingNode>);

impl ScrubbingObject {
    const fn new() -> Self {
        Self(BTreeMap::new())
    }

    fn contains_key(&self, key: &str) -> bool {
        self.0.contains_key(key)
    }

    fn insert(&mut self, key: ScrubbingString, value: ScrubbingNode) {
        let _ = self.0.insert(key, value);
    }

    fn remove(&mut self, key: &str) -> Option<ScrubbingNode> {
        self.0.remove(key)
    }

    fn into_json_map(mut self) -> BTreeMap<String, JsonValue> {
        let mut out = BTreeMap::new();
        while let Some((key, val)) = self.0.pop_first() {
            let _ = out.insert(key.into_string(), val.into_json_value());
        }
        out
    }
}

enum ScrubbingNode {
    Null,
    Bool(bool),
    Int(i64),
    String(ScrubbingString),
    Array(ScrubbingArray),
    Object(ScrubbingObject),
}

impl ScrubbingNode {
    fn into_json_value(self) -> JsonValue {
        match self {
            Self::Null => JsonValue::Null,
            Self::Bool(b) => JsonValue::Bool(b),
            Self::Int(n) => JsonValue::Int(n),
            Self::String(s) => JsonValue::String(s.into_string()),
            Self::Array(arr) => JsonValue::Array(arr.into_json_vec()),
            Self::Object(obj) => JsonValue::Object(obj.into_json_map()),
        }
    }
}

struct ScrubbingMcj1Sink;

impl Mcj1ParseSink for ScrubbingMcj1Sink {
    type StringBuf = ScrubbingString;
    type Key = ScrubbingString;
    type Array = ScrubbingArray;
    type Object = ScrubbingObject;
    type Value = ScrubbingNode;

    fn string_begin(&mut self, max_decoded_bytes: usize) -> Self::StringBuf {
        ScrubbingString::with_capacity(max_decoded_bytes)
    }

    fn string_push(&mut self, buf: &mut Self::StringBuf, ch: char) {
        buf.push(ch);
    }

    fn string_finish_key(&mut self, buf: Self::StringBuf) -> Self::Key {
        buf
    }

    fn string_finish_value(&mut self, buf: Self::StringBuf) -> Self::Value {
        ScrubbingNode::String(buf)
    }

    fn null(&mut self) -> Self::Value {
        ScrubbingNode::Null
    }

    fn bool(&mut self, value: bool) -> Self::Value {
        ScrubbingNode::Bool(value)
    }

    fn int(&mut self, value: i64) -> Self::Value {
        ScrubbingNode::Int(value)
    }

    fn array_begin(&mut self) -> Self::Array {
        ScrubbingArray::new()
    }

    fn array_push(&mut self, array: &mut Self::Array, value: Self::Value) {
        array.push(value);
    }

    fn array_finish(&mut self, array: Self::Array) -> Self::Value {
        ScrubbingNode::Array(array)
    }

    fn object_begin(&mut self) -> Self::Object {
        ScrubbingObject::new()
    }

    fn object_insert(
        &mut self,
        object: &mut Self::Object,
        key: Self::Key,
        value: Self::Value,
    ) -> Result<(), Mcj1Error> {
        if object.contains_key(key.as_str()) {
            drop(key);
            drop(value);
            // Return an empty key diagnostic so zero decrypted key bytes escape into an
            // un-scrubbed error allocation.
            return Err(Mcj1Error::DuplicateKey(String::new()));
        }
        object.insert(key, value);
        Ok(())
    }

    fn object_finish(&mut self, object: Self::Object) -> Self::Value {
        ScrubbingNode::Object(object)
    }
}

struct ScrubbingPlanSnapshot(Option<PlanSnapshot>);

impl Drop for ScrubbingPlanSnapshot {
    fn drop(&mut self) {
        if let Some(mut snap) = self.0.take() {
            zeroize_plan_snapshot(&mut snap);
            #[cfg(test)]
            SCRUBBED_PLAN_SNAPSHOT_DROPS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        }
    }
}

struct ScrubbingCompiledPlan(Option<CompiledPlan>);

impl ScrubbingCompiledPlan {
    fn try_as_plan(&self) -> Result<&CompiledPlan, ExecutionError> {
        self.0.as_ref().ok_or(ExecutionError::Validation(
            "sealed decrypted plan buffer has already been scrubbed",
        ))
    }
}

impl Drop for ScrubbingCompiledPlan {
    fn drop(&mut self) {
        if let Some(plan) = self.0.take() {
            zeroize_compiled_plan(plan);
            #[cfg(test)]
            SCRUBBED_COMPILED_PLAN_DROPS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        }
    }
}

fn parse_scrubbing_compiled_plan(bytes: &[u8]) -> Result<ScrubbingCompiledPlan, ExecutionError> {
    let json = core::str::from_utf8(bytes).map_err(|_| {
        ExecutionError::Validation("sealed decrypted plan bytes are not valid UTF-8")
    })?;
    let mut sink = ScrubbingMcj1Sink;
    let raw = parse_with_sink(json, &mut sink).map_err(|_| {
        ExecutionError::Validation("sealed decrypted plan bytes are not valid canonical MCJ-1")
    })?;

    let ScrubbingNode::Object(mut map) = raw else {
        return Err(ExecutionError::Validation(
            "sealed decrypted plan root must be a JSON object",
        ));
    };

    let schema_version = match map.remove("schema_version") {
        Some(ScrubbingNode::Int(v)) if v == PLAN_SCHEMA_VERSION => v,
        Some(_) | None => {
            return Err(ExecutionError::Validation(
                "sealed decrypted plan has missing or unsupported schema_version",
            ));
        }
    };
    let tenant_id = match map.remove("tenant_id") {
        Some(ScrubbingNode::String(s)) => TenantId::parse(s.as_str()).map_err(|_| {
            ExecutionError::Validation("sealed decrypted plan has invalid tenant_id")
        })?,
        Some(_) => {
            return Err(ExecutionError::Validation(
                "sealed decrypted plan has non-string tenant_id",
            ));
        }
        None => {
            return Err(ExecutionError::Validation(
                "sealed decrypted plan is missing tenant_id",
            ));
        }
    };
    let plan_id = match map.remove("plan_id") {
        Some(ScrubbingNode::String(s)) => s,
        Some(_) => {
            return Err(ExecutionError::Validation(
                "sealed decrypted plan has non-string plan_id",
            ));
        }
        None => {
            return Err(ExecutionError::Validation(
                "sealed decrypted plan is missing plan_id",
            ));
        }
    };

    let Some(ScrubbingNode::Array(mut raw_actions)) = map.remove("actions") else {
        return Err(ExecutionError::Validation(
            "sealed decrypted plan actions must be a non-empty array",
        ));
    };

    let mut snap_guard = ScrubbingPlanSnapshot(Some(PlanSnapshot {
        schema_version,
        tenant_id,
        plan_id: plan_id.into_string(),
        actions: Vec::with_capacity(raw_actions.len()),
        extra_fields: BTreeMap::new(),
    }));

    if raw_actions.is_empty() {
        return Err(ExecutionError::Validation(
            "sealed decrypted plan must contain at least one action",
        ));
    }

    // Pop actions from the reversed scrubbing array so any unvisited entries remain owned inside
    // `raw_actions` (`ScrubbingArray`) and are scrubbed automatically on early error.
    raw_actions.reverse();
    while let Some(entry) = raw_actions.pop() {
        let ScrubbingNode::Object(mut amap) = entry else {
            return Err(ExecutionError::Validation(
                "sealed decrypted plan action entry must be a JSON object",
            ));
        };
        let action_id = match amap.remove("action_id") {
            Some(ScrubbingNode::String(s)) => {
                if !is_canonical_identifier(s.as_str()) {
                    return Err(ExecutionError::Validation(
                        "sealed decrypted plan action has non-canonical action_id",
                    ));
                }
                s
            }
            Some(_) => {
                return Err(ExecutionError::Validation(
                    "sealed decrypted plan action has non-string action_id",
                ));
            }
            None => {
                return Err(ExecutionError::Validation(
                    "sealed decrypted plan action is missing action_id",
                ));
            }
        };
        let target = match amap.remove("target") {
            Some(ScrubbingNode::String(s)) => {
                if !is_canonical_identifier(s.as_str()) {
                    return Err(ExecutionError::Validation(
                        "sealed decrypted plan action has non-canonical target",
                    ));
                }
                s
            }
            Some(_) => {
                return Err(ExecutionError::Validation(
                    "sealed decrypted plan action has non-string target",
                ));
            }
            None => {
                return Err(ExecutionError::Validation(
                    "sealed decrypted plan action is missing target",
                ));
            }
        };
        let kind = match amap.remove("kind") {
            Some(ScrubbingNode::String(s)) => ActionKind::parse(s.as_str()).ok_or(
                ExecutionError::Validation("sealed decrypted plan action has invalid kind"),
            )?,
            Some(_) => {
                return Err(ExecutionError::Validation(
                    "sealed decrypted plan action has non-string kind",
                ));
            }
            None => {
                return Err(ExecutionError::Validation(
                    "sealed decrypted plan action is missing kind",
                ));
            }
        };
        let priority = match amap.remove("priority") {
            Some(ScrubbingNode::Int(n)) => n,
            Some(_) => {
                return Err(ExecutionError::Validation(
                    "sealed decrypted plan action has non-integer priority",
                ));
            }
            None => {
                return Err(ExecutionError::Validation(
                    "sealed decrypted plan action is missing priority",
                ));
            }
        };
        let action = PlanAction {
            action_id: action_id.into_string(),
            target: target.into_string(),
            kind,
            priority,
            extra_fields: amap.into_json_map(),
        };
        if let Some(ref mut snap) = snap_guard.0 {
            snap.actions.push(action);
        }
    }

    // Validate action_id uniqueness and single-converge-per-target using borrowed slices so zero
    // un-scrubbed identifier clones are allocated; on error `snap_guard` scrubs all actions.
    if let Some(ref snap) = snap_guard.0 {
        let mut seen_action_ids: BTreeSet<&str> = BTreeSet::new();
        let mut seen_converge_targets: BTreeSet<&str> = BTreeSet::new();
        for action in &snap.actions {
            if !seen_action_ids.insert(action.action_id.as_str()) {
                return Err(ExecutionError::Validation(
                    "sealed decrypted plan contains duplicate action_id",
                ));
            }
            if action.kind == ActionKind::Converge
                && !seen_converge_targets.insert(action.target.as_str())
            {
                return Err(ExecutionError::Validation(
                    "sealed decrypted plan contains conflicting converge actions on the same target",
                ));
            }
        }
    }

    if let Some(ref mut snap) = snap_guard.0 {
        snap.extra_fields = map.into_json_map();
    }

    let snapshot = snap_guard.0.take().ok_or(ExecutionError::Validation(
        "sealed decrypted plan snapshot was unexpectedly absent",
    ))?;
    let plan = match CompiledPlan::from_snapshot_or_return(snapshot) {
        Ok(plan) => plan,
        Err(boxed) => {
            let (mut err, returned_snapshot) = *boxed;
            snap_guard.0 = Some(returned_snapshot);
            zeroize_plan_codec_error(&mut err);
            return Err(ExecutionError::Validation(
                "sealed decrypted plan snapshot failed normalization",
            ));
        }
    };
    Ok(ScrubbingCompiledPlan(Some(plan)))
}

/// Borrowed sealed-envelope references bound into canonical work-item delivery authentication.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeliverySealedPayloadRefs<'a> {
    /// Reference to the sealed plan envelope (`PayloadClass::PlanWithSealedRefs`).
    pub sealed_plan_ref: &'a EncryptedEnvelopeRef,
    /// Ordered non-empty slice of protected sealed payload references bound to the same tenant.
    pub sealed_payloads: &'a [EncryptedEnvelopeRef],
}

fn encode_encrypted_envelope_ref(
    reference: &EncryptedEnvelopeRef,
) -> Result<JsonValue, ExecutionError> {
    let epoch = checked_mcj1_u64(reference.recipient_keyset_epoch()).map_err(|_| {
        ExecutionError::Validation(
            "sealed envelope recipient_keyset_epoch exceeds MCJ-1 safe range",
        )
    })?;
    let mut obj = BTreeMap::new();
    obj.insert(
        String::from("suite_id"),
        JsonValue::String(reference.suite_id().to_owned()),
    );
    obj.insert(
        String::from("payload_class"),
        JsonValue::String(reference.payload_class().as_str().to_owned()),
    );
    obj.insert(
        String::from("tenant_id"),
        JsonValue::String(reference.tenant_id().as_str().to_owned()),
    );
    obj.insert(
        String::from("recipient_keyset_id"),
        JsonValue::String(reference.recipient_keyset_id().to_owned()),
    );
    obj.insert(
        String::from("recipient_keyset_epoch"),
        JsonValue::Int(epoch),
    );
    obj.insert(
        String::from("envelope_digest"),
        JsonValue::String(format!("sha512:{}", reference.envelope_digest().to_hex())),
    );
    Ok(JsonValue::Object(obj))
}

/// Encode the canonical MCJ-1 delivery binding subject signed in [`SignatureDomain::Delivery`].
///
/// Cryptographically binds `tenant_id`, `operation_id`, `step_id`, `target_id`, `plan_digest`,
/// payload mode (and, for sealed items, the canonical ordered representation of
/// `sealed_plan_ref` and every `sealed_payloads` entry), every field of `lease`, and sorted
/// `required_capabilities` so a signed plan cannot be redirected to another executor or target,
/// replayed with a newly minted lease, stripped of capability requirements, or paired with
/// substituted sealed-envelope references.
///
/// # Errors
///
/// Returns [`ExecutionError::Validation`] if identifiers are non-canonical, sealed payload list is
/// empty, or integers exceed the MCJ-1 safe range; [`ExecutionError::AuthDenied`] if `lease` or
/// sealed references do not match `(tenant_id, operation_id, step_id)`; or
/// [`ExecutionError::CryptoProfileUnavailable`] if `sealed_plan_ref` does not carry
/// [`PayloadClass::PlanWithSealedRefs`].
#[expect(
    clippy::too_many_arguments,
    reason = "Canonical delivery subject binds tenant, operation, step, target, plan, impact class, lease, capabilities, and sealed envelope references"
)]
pub fn encode_delivery_binding_subject(
    tenant_id: &TenantId,
    operation_id: &str,
    step_id: &str,
    target_id: &str,
    plan_digest: Sha512Digest,
    impact_class: ImpactClass,
    lease: &ExecutionLease,
    required_capabilities: &BTreeSet<String>,
    sealed_refs: Option<DeliverySealedPayloadRefs<'_>>,
) -> Result<Vec<u8>, ExecutionError> {
    if tenant_id.is_nil() {
        return Err(ExecutionError::Validation(
            "delivery binding tenant_id must not be the nil UUID",
        ));
    }
    if !is_canonical_identifier(operation_id) {
        return Err(ExecutionError::Validation(
            "delivery binding operation_id must be a canonical identifier",
        ));
    }
    if !is_canonical_identifier(step_id) {
        return Err(ExecutionError::Validation(
            "delivery binding step_id must be a canonical identifier",
        ));
    }
    if !is_canonical_identifier(target_id) {
        return Err(ExecutionError::Validation(
            "delivery binding target_id must be a canonical identifier",
        ));
    }
    if !required_capabilities
        .iter()
        .all(|cap| is_canonical_identifier(cap))
    {
        return Err(ExecutionError::Validation(
            "delivery binding required_capabilities must be canonical identifiers",
        ));
    }
    if lease.tenant_id() != tenant_id
        || lease.operation_id() != operation_id
        || lease.step_id() != step_id
    {
        return Err(ExecutionError::AuthDenied(
            "execution lease binding does not match work item tenant/operation/step",
        ));
    }

    let epoch = lease.epoch_state();
    let mcj1_u64 = |v: u64| {
        checked_mcj1_u64(v).map_err(|_| {
            ExecutionError::Validation("delivery binding integer field exceeds MCJ-1 safe range")
        })
    };

    let mut lease_obj = BTreeMap::new();
    lease_obj.insert(
        String::from("lease_id"),
        JsonValue::String(lease.lease_id().to_owned()),
    );
    lease_obj.insert(
        String::from("executor_id"),
        JsonValue::String(lease.executor_id().to_owned()),
    );
    lease_obj.insert(
        String::from("campaign_epoch"),
        JsonValue::Int(mcj1_u64(epoch.campaign_epoch)?),
    );
    lease_obj.insert(
        String::from("recovery_generation"),
        JsonValue::Int(mcj1_u64(epoch.recovery_generation)?),
    );
    lease_obj.insert(
        String::from("issued_at_unix"),
        JsonValue::Int(mcj1_u64(epoch.window.issued_at_unix)?),
    );
    lease_obj.insert(
        String::from("expires_at_unix"),
        JsonValue::Int(mcj1_u64(epoch.window.expires_at_unix)?),
    );
    lease_obj.insert(
        String::from("max_duration_secs"),
        JsonValue::Int(mcj1_u64(epoch.window.max_duration_secs)?),
    );
    lease_obj.insert(
        String::from("max_offline_secs"),
        JsonValue::Int(mcj1_u64(lease.max_offline_secs())?),
    );
    lease_obj.insert(
        String::from("strict_stop"),
        JsonValue::Bool(lease.is_strict_stop()),
    );

    let mut map = BTreeMap::new();
    map.insert(
        String::from("subject_type"),
        JsonValue::String(String::from(DELIVERY_BINDING_SUBJECT_TYPE)),
    );
    map.insert(
        String::from("schema_version"),
        JsonValue::String(String::from(DELIVERY_BINDING_SCHEMA_VERSION)),
    );
    map.insert(
        String::from("tenant_id"),
        JsonValue::String(tenant_id.as_str().to_owned()),
    );
    map.insert(
        String::from("operation_id"),
        JsonValue::String(operation_id.to_owned()),
    );
    map.insert(
        String::from("step_id"),
        JsonValue::String(step_id.to_owned()),
    );
    map.insert(
        String::from("target_id"),
        JsonValue::String(target_id.to_owned()),
    );
    map.insert(
        String::from("plan_digest"),
        JsonValue::String(format!("sha512:{}", plan_digest.to_hex())),
    );
    map.insert(
        String::from("impact_class"),
        JsonValue::String(String::from(impact_class.as_str())),
    );
    map.insert(String::from("lease"), JsonValue::Object(lease_obj));
    map.insert(
        String::from("required_capabilities"),
        JsonValue::Array(
            required_capabilities
                .iter()
                .map(|cap| JsonValue::String(cap.clone()))
                .collect(),
        ),
    );

    match sealed_refs {
        None => {
            map.insert(
                String::from("payload_mode"),
                JsonValue::String(String::from("clear")),
            );
        }
        Some(refs) => {
            if refs.sealed_plan_ref.payload_class() != PayloadClass::PlanWithSealedRefs {
                return Err(ExecutionError::CryptoProfileUnavailable {
                    limit_id: None,
                    reason: "sealed_plan_ref must carry payload class plan-with-sealed-refs",
                });
            }
            if refs.sealed_plan_ref.tenant_id() != tenant_id {
                return Err(ExecutionError::AuthDenied(
                    "sealed_plan_ref tenant_id does not match work item tenant_id",
                ));
            }
            if refs.sealed_payloads.is_empty() {
                return Err(ExecutionError::Validation(
                    "sealed work item must reference at least one sealed payload",
                ));
            }
            if refs.sealed_payloads.len() > MAX_SEALED_PAYLOADS {
                return Err(ExecutionError::Validation(
                    "sealed work item exceeds maximum sealed payload reference count",
                ));
            }
            let mut encoded_payloads = Vec::with_capacity(refs.sealed_payloads.len());
            for payload_ref in refs.sealed_payloads {
                if payload_ref.tenant_id() != tenant_id {
                    return Err(ExecutionError::AuthDenied(
                        "sealed payload tenant_id does not match work item tenant_id",
                    ));
                }
                encoded_payloads.push(encode_encrypted_envelope_ref(payload_ref)?);
            }
            map.insert(
                String::from("payload_mode"),
                JsonValue::String(String::from("sealed")),
            );
            map.insert(
                String::from("sealed_plan_ref"),
                encode_encrypted_envelope_ref(refs.sealed_plan_ref)?,
            );
            map.insert(
                String::from("sealed_payloads"),
                JsonValue::Array(encoded_payloads),
            );
        }
    }

    let canonical = JsonValue::Object(map).to_canonical_string().map_err(|_| {
        ExecutionError::Validation("failed to canonicalize delivery binding subject")
    })?;
    Ok(canonical.into_bytes())
}

/// Origin discriminator rejecting archival-only authorization records at execution time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WorkItemOrigin {
    /// Current work-item delivery envelope admitted for verification.
    Current,
    /// Legacy archival `plan_authorization_envelope` permitted for audit playback only and
    /// unconditionally rejected for live execution (exit 8).
    LegacyPlanAuthorizationEnvelope,
}

/// Decrypted canonical compiled plan buffer for sealed work items that redacts plaintext in
/// [`fmt::Debug`] output and overwrites its canonical JSON bytes (including allocated spare
/// capacity) with zeros on [`Drop`].
///
/// Every retained parsed representation created during construction or scoped inspection is held
/// in an internal scrub-on-drop guard so owned decrypted plan strings, map keys, and canonical
/// buffers are overwritten on both success and error paths.
///
/// # Best-Effort Heap Scrubbing Boundary
///
/// Scrubbing is best-effort within pure safe Rust (`#![forbid(unsafe_code)]`) without a custom
/// zeroizing global allocator:
/// - MCJ-1 parsing for sealed plans runs through a dedicated scrub-aware sink
///   ([`munio_contracts::mcj1::parse_with_sink`]) that pre-sizes string buffers from the raw JSON
///   span, scrubs any defensive reallocation, and owns every parsed string, key, array, and object
///   in scrub-on-drop guards so malformed-input parse failures (including duplicate keys, invalid
///   escapes, truncated containers, and budget/depth limit rejections) scrub all parser-owned
///   plaintext allocations before returning;
/// - owned final allocations held by [`ZeroizingSealedPlan`], [`VerifiedPlanAction`],
///   [`VerifiedConnectorTargetBinding`], and internal scrub guards are explicitly overwritten
///   across full allocated capacity before deallocation;
/// - container internal metadata allocated by `alloc::collections::BTreeMap` nodes (not the owned
///   string buffers themselves) is not intercepted without a custom zeroizing global allocator; and
/// - callers that invoke [`VerifiedConnectorTargetBinding::to_json_value`] obtain ordinary
///   unscrubbed [`JsonValue`] copies and must avoid calling that helper on sensitive sealed
///   verification paths.
#[derive(Clone)]
pub struct ZeroizingSealedPlan {
    canonical_json_bytes: Vec<u8>,
}

impl PartialEq for ZeroizingSealedPlan {
    fn eq(&self, other: &Self) -> bool {
        if self.canonical_json_bytes.len() != other.canonical_json_bytes.len() {
            return false;
        }
        let mut diff = 0u8;
        for (a, b) in self
            .canonical_json_bytes
            .iter()
            .zip(other.canonical_json_bytes.iter())
        {
            diff |= *a ^ *b;
        }
        core::hint::black_box(diff) == 0
    }
}

impl Eq for ZeroizingSealedPlan {}

impl ZeroizingSealedPlan {
    /// Copy a decrypted [`CompiledPlan`]'s canonical MCJ-1 UTF-8 bytes into a zeroizing buffer.
    ///
    /// Note: this borrows `plan` and therefore does **not** scrub the caller-owned [`CompiledPlan`]
    /// allocation. Production decryption paths should construct a [`ZeroizingSealedPlan`] directly
    /// from owned decrypted bytes via [`Self::from_canonical_bytes`] so no un-scrubbed
    /// [`CompiledPlan`] escapes into caller memory.
    #[must_use]
    pub fn from_compiled_plan(plan: &CompiledPlan) -> Self {
        Self {
            canonical_json_bytes: plan.canonical_bytes().to_vec(),
        }
    }

    /// Validate and wrap owned canonical MCJ-1 UTF-8 compiled plan bytes in a zeroizing buffer.
    ///
    /// Every parsed intermediate JSON/plan allocation is held in a scrub-on-drop guard and
    /// overwritten before returning on both success and failure. On validation error, `bytes`
    /// (including allocated spare capacity) is explicitly zeroized before returning.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Validation`] if `bytes` is not valid UTF-8, fails canonical
    /// [`PlanSnapshot`] parsing/normalization, or does not equal its canonical MCJ-1 encoding.
    pub fn from_canonical_bytes(mut bytes: Vec<u8>) -> Result<Self, ExecutionError> {
        let matches_canonical = parse_scrubbing_compiled_plan(&bytes).and_then(|scrubbed| {
            let plan = scrubbed.try_as_plan()?;
            if plan.canonical_bytes() == bytes.as_slice() {
                Ok(())
            } else {
                Err(ExecutionError::Validation(
                    "sealed decrypted plan bytes are not a valid canonical CompiledPlan",
                ))
            }
        });
        if matches_canonical.is_err() {
            zeroize_vec(&mut bytes);
            return Err(ExecutionError::Validation(
                "sealed decrypted plan bytes are not a valid canonical CompiledPlan",
            ));
        }
        Ok(Self {
            canonical_json_bytes: bytes,
        })
    }

    /// Byte length of the wrapped canonical compiled plan.
    #[must_use]
    pub fn byte_len(&self) -> usize {
        self.canonical_json_bytes.len()
    }

    /// Parse the wrapped canonical bytes into a scrub-on-drop [`CompiledPlan`] for the duration of
    /// `f`, guaranteeing that every owned plaintext string, map key, and canonical JSON buffer in
    /// the parsed plan is scrubbed before returning on both `Ok` and `Err`.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Validation`] if decoding fails, or propagates the error returned
    /// by `f`.
    pub fn with_compiled_plan<R>(
        &self,
        f: impl FnOnce(&CompiledPlan) -> Result<R, ExecutionError>,
    ) -> Result<R, ExecutionError> {
        let scrubbed = self.parse_scrubbing()?;
        let plan = scrubbed.try_as_plan()?;
        f(plan)
    }

    fn parse_scrubbing(&self) -> Result<ScrubbingCompiledPlan, ExecutionError> {
        parse_scrubbing_compiled_plan(&self.canonical_json_bytes)
    }
}

#[cfg(test)]
static ZEROIZING_SEALED_PLAN_DROPS: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);

impl Drop for ZeroizingSealedPlan {
    fn drop(&mut self) {
        zeroize_vec(&mut self.canonical_json_bytes);
        #[cfg(test)]
        if self.canonical_json_bytes.is_empty() {
            ZEROIZING_SEALED_PLAN_DROPS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        }
    }
}

impl fmt::Debug for ZeroizingSealedPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ZeroizingSealedPlan")
            .field("canonical_json_bytes", &"<redacted>")
            .finish()
    }
}

/// Mutually exclusive (`oneOf`) clear vs sealed work-item payload carrier.
#[derive(Clone, PartialEq, Eq)]
pub enum WorkItemPayload {
    /// Clear canonical plan carrier (permitted only when no sealed payload references exist).
    Clear {
        /// Normalized compiled plan whose canonical MCJ-1 digest is verified.
        compiled_plan: CompiledPlan,
    },
    /// Sealed plan carrier referencing an `mne3` `PlanWithSealedRefs` envelope and one or more
    /// tenant-bound protected sealed payloads.
    Sealed {
        /// Reference to the sealed plan envelope (`PayloadClass::PlanWithSealedRefs`).
        sealed_plan_ref: Box<EncryptedEnvelopeRef>,
        /// Non-empty list of protected sealed payload references bound to the same tenant.
        sealed_payloads: Vec<EncryptedEnvelopeRef>,
        /// Expected SHA-512 digest of the canonical compiled plan.
        plan_digest: Sha512Digest,
        /// Decrypted canonical compiled plan held in a redacting, zeroizing buffer when
        /// independent verification must inspect plan actions.
        decrypted_plan: Option<ZeroizingSealedPlan>,
    },
}

impl fmt::Debug for WorkItemPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Clear { compiled_plan } => f
                .debug_struct("Clear")
                .field("compiled_plan", compiled_plan)
                .finish(),
            Self::Sealed {
                sealed_plan_ref,
                sealed_payloads,
                plan_digest,
                decrypted_plan,
            } => f
                .debug_struct("Sealed")
                .field("sealed_plan_ref", sealed_plan_ref)
                .field("sealed_payloads", sealed_payloads)
                .field("plan_digest", plan_digest)
                .field(
                    "decrypted_plan",
                    &decrypted_plan.as_ref().map(|_| "<redacted>"),
                )
                .finish(),
        }
    }
}

/// Pre-execution safety-gate outcome supplied to [`verify_work_item`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SafetyGateVerdict {
    /// All safety assertions are fresh, verified, and clear.
    Allow,
    /// Safety gate observed an active unsafe condition (`blocked`).
    Blocked(&'static str),
    /// Safety gate observed missing, stale, conflicting, or unverified state (`safety-unknown`).
    SafetyUnknown(&'static str),
}

/// Independent tenant hardware quorum artifacts verified for high-impact steps.
#[derive(Clone, Copy)]
pub struct QuorumAuthorizationBundle<'a> {
    /// Signer-independent authorization subject.
    pub subject: &'a AuthorizationSubject,
    /// Authenticated approver-set snapshot.
    pub snapshot: &'a ApproverSetSnapshot,
    /// Authenticated tenant approval policy.
    pub policy: &'a ApprovalPolicy,
    /// Distinct human approver signatures and hardware activation assertions.
    pub approvals: &'a [SignedApproval],
    /// Executor-side cryptographic verification context.
    pub verification_ctx: &'a VerificationContext<'a>,
}

/// Unverified work item presented to an agent or agentless executor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkItem {
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Logical operation identifier shared across attempts.
    pub operation_id: String,
    /// Step identifier matching the approved `action_id` within the compiled plan.
    pub step_id: String,
    /// Canonical target identifier matching the approved `target` within the compiled plan.
    pub target_id: String,
    /// Step impact classification.
    pub impact_class: ImpactClass,
    /// Origin record class (legacy archival records are refused).
    pub origin: WorkItemOrigin,
    /// Mutually exclusive clear or sealed payload carrier.
    pub payload: WorkItemPayload,
    /// Bound execution lease.
    pub lease: ExecutionLease,
    /// Capabilities required from the executor.
    pub required_capabilities: BTreeSet<String>,
    /// Delivery-domain composite co-signature envelope bound to the canonical delivery subject.
    pub delivery_envelope: CoSignatureEnvelope,
}

/// Executor verification context passed to [`verify_work_item`].
#[derive(Clone, Copy)]
pub struct WorkItemVerificationContext<'a> {
    /// Canonical identifier of the local executor verifying this work item (must equal
    /// `item.lease.executor_id()`).
    pub local_executor_id: &'a str,
    /// Current local clock timestamp (Unix seconds).
    pub now_unix: u64,
    /// Conservative symmetric clock uncertainty in whole seconds (ceiling of ms uncertainty).
    pub clock_uncertainty_secs: u64,
    /// Whether the executor is currently disconnected from the authority.
    pub offline: bool,
    /// Elapsed offline duration in seconds.
    pub offline_elapsed_secs: u64,
    /// Optional external horizon (`min(plan_expiry, window_end, safety_expiry)`).
    pub external_horizon_unix: Option<u64>,
    /// Minimum authoritative campaign epoch enforced on `item.lease`.
    pub min_campaign_epoch: u64,
    /// Minimum authoritative recovery generation enforced on `item.lease`.
    pub min_recovery_generation: u64,
    /// Trusted verifier-supplied maximum duration ceiling (seconds) enforced on `item.lease`
    /// (clamped to [`crate::aggregates::MAX_EXECUTION_LEASE_DURATION_SECS`]).
    pub max_lease_duration_secs: u64,
    /// Safety gate verdict evaluated before execution.
    pub safety_verdict: SafetyGateVerdict,
    /// Capabilities actually supported by the executor.
    pub available_capabilities: &'a BTreeSet<String>,
    /// Trusted action impact classifier used to independently derive the minimum impact class from
    /// the compiled plan before deciding quorum admission.
    pub impact_classifier: &'a dyn ActionImpactClassifier,
    /// Active cryptographic profile.
    pub crypto_profile: CryptoProfile,
    /// Expected delivery co-signature suite.
    pub expected_delivery_suite: SignatureSuite,
    /// Active cryptographic profile epoch.
    pub profile_epoch: u64,
    /// Optional verified profile selection witness.
    pub profile_selection: Option<&'a VerifiedProfileSelection>,
    /// Optional verified profile exception witness.
    pub profile_exception: Option<&'a VerifiedProfileException>,
    /// Optional expected governance trust-root binding.
    pub expected_trust_root: Option<&'a GovernanceTrustRootBinding>,
    /// Optional observed assurance label on the delivery envelope.
    pub observed_assurance_label: Option<AssuranceLabel>,
    /// Trusted delivery-signing component public keys.
    pub delivery_trusted_keys: &'a [TrustedComponentKey],
    /// Pure-Rust signature verification provider.
    pub signature_verifier: &'a dyn SignatureVerifier,
    /// Independent tenant hardware quorum bundle (mandatory when
    /// `item.impact_class.requires_tenant_quorum()`).
    pub quorum_bundle: Option<QuorumAuthorizationBundle<'a>>,
}

impl WorkItemVerificationContext<'_> {
    /// Return the effective maximum lease duration ceiling clamped to
    /// [`MAX_EXECUTION_LEASE_DURATION_SECS`].
    #[must_use]
    pub fn effective_max_lease_duration_secs(&self) -> u64 {
        self.max_lease_duration_secs
            .min(MAX_EXECUTION_LEASE_DURATION_SECS)
    }
}

/// Authenticated agentless connector target binding projected from a compiled plan action's
/// `connector_target_binding` field.
///
/// Because canonical `CompiledPlan` bytes are SHA-512 committed inside both
/// [`SignatureDomain::Delivery`] and [`SignatureDomain::TenantAuthorization`] quorum envelopes,
/// binding `(transport, host_endpoint, pinned_host_identity, transport_exception_id,
/// legacy_mechanism_exception_id)` inside the plan prevents substituting an unsigned
/// [`crate::aggregates::ConnectorProfile`], silently attaching a transport or legacy-mechanism
/// exception not approved by the plan, or rerouting an authorized step to another same-tenant host.
///
/// Custom [`fmt::Debug`] redacts sealed endpoint and exception identifiers so plaintext target
/// details never leak into diagnostic logs.
#[derive(Clone, PartialEq, Eq)]
pub struct VerifiedConnectorTargetBinding {
    transport: ConnectorTransport,
    host_endpoint: String,
    pinned_host_identity: Option<Sha512Digest>,
    transport_exception_id: Option<String>,
    legacy_mechanism_exception_id: Option<String>,
}

impl fmt::Debug for VerifiedConnectorTargetBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiedConnectorTargetBinding")
            .field("transport", &self.transport)
            .field("host_endpoint", &"<redacted>")
            .field(
                "has_pinned_host_identity",
                &self.pinned_host_identity.is_some(),
            )
            .field(
                "has_transport_exception_id",
                &self.transport_exception_id.is_some(),
            )
            .field(
                "has_legacy_mechanism_exception_id",
                &self.legacy_mechanism_exception_id.is_some(),
            )
            .finish()
    }
}

impl VerifiedConnectorTargetBinding {
    /// Construct a validated [`VerifiedConnectorTargetBinding`] with no transport downgrade or
    /// legacy-mechanism exception bound.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Validation`] if `host_endpoint` is invalid, or
    /// [`ExecutionError::UnknownHostIdentity`] if `transport == ConnectorTransport::Ssh` and
    /// `pinned_host_identity` is absent.
    pub fn new(
        transport: ConnectorTransport,
        mut host_endpoint: String,
        pinned_host_identity: Option<Sha512Digest>,
    ) -> Result<Self, ExecutionError> {
        if let Err(err) = validate_host_endpoint(&host_endpoint) {
            zeroize_string(&mut host_endpoint);
            return Err(err);
        }
        if matches!(transport, ConnectorTransport::Ssh) && pinned_host_identity.is_none() {
            zeroize_string(&mut host_endpoint);
            return Err(ExecutionError::UnknownHostIdentity);
        }
        Ok(Self {
            transport,
            host_endpoint,
            pinned_host_identity,
            transport_exception_id: None,
            legacy_mechanism_exception_id: None,
        })
    }

    /// Attach a canonical `transport_exception_id` committed inside the signed plan action.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Validation`] if `transport_exception_id` is not a canonical
    /// identifier.
    pub fn with_transport_exception_id(
        mut self,
        mut transport_exception_id: String,
    ) -> Result<Self, ExecutionError> {
        if !is_canonical_identifier(&transport_exception_id) {
            zeroize_string(&mut transport_exception_id);
            return Err(ExecutionError::Validation(
                "connector_target_binding transport_exception_id must be a canonical identifier",
            ));
        }
        self.transport_exception_id = Some(transport_exception_id);
        Ok(self)
    }

    /// Attach a canonical `legacy_mechanism_exception_id` committed inside the signed plan action.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Validation`] if `legacy_mechanism_exception_id` is not a canonical
    /// identifier.
    pub fn with_legacy_mechanism_exception_id(
        mut self,
        mut legacy_mechanism_exception_id: String,
    ) -> Result<Self, ExecutionError> {
        if !is_canonical_identifier(&legacy_mechanism_exception_id) {
            zeroize_string(&mut legacy_mechanism_exception_id);
            return Err(ExecutionError::Validation(
                "connector_target_binding legacy_mechanism_exception_id must be a canonical identifier",
            ));
        }
        self.legacy_mechanism_exception_id = Some(legacy_mechanism_exception_id);
        Ok(self)
    }

    /// Encode this binding as canonical MCJ-1 [`JsonValue`] suitable for placing under
    /// [`CONNECTOR_TARGET_BINDING_KEY`] in [`munio_contracts::plan::PlanAction::extra_fields`].
    #[must_use]
    pub fn to_json_value(&self) -> JsonValue {
        let mut obj = BTreeMap::new();
        obj.insert(
            String::from("transport"),
            JsonValue::String(String::from(self.transport.as_str())),
        );
        obj.insert(
            String::from("host_endpoint"),
            JsonValue::String(self.host_endpoint.clone()),
        );
        if let Some(pin) = self.pinned_host_identity {
            obj.insert(
                String::from("pinned_host_identity"),
                JsonValue::String(format!("sha512:{}", pin.to_hex())),
            );
        }
        if let Some(ref exception_id) = self.transport_exception_id {
            obj.insert(
                String::from("transport_exception_id"),
                JsonValue::String(exception_id.clone()),
            );
        }
        if let Some(ref legacy_id) = self.legacy_mechanism_exception_id {
            obj.insert(
                String::from("legacy_mechanism_exception_id"),
                JsonValue::String(legacy_id.clone()),
            );
        }
        JsonValue::Object(obj)
    }

    /// Approved agentless connector transport.
    #[must_use]
    pub const fn transport(&self) -> ConnectorTransport {
        self.transport
    }

    /// Approved remote host endpoint authority.
    #[must_use]
    pub fn host_endpoint(&self) -> &str {
        &self.host_endpoint
    }

    /// Approved pre-enrolled host-identity SHA-512 pin (mandatory for SSH).
    #[must_use]
    pub const fn pinned_host_identity(&self) -> Option<Sha512Digest> {
        self.pinned_host_identity
    }

    /// Approved transport downgrade exception identifier committed inside the plan, when present.
    #[must_use]
    pub fn transport_exception_id(&self) -> Option<&str> {
        self.transport_exception_id.as_deref()
    }

    /// Approved legacy-mechanism exception identifier committed inside the plan, when present.
    #[must_use]
    pub fn legacy_mechanism_exception_id(&self) -> Option<&str> {
        self.legacy_mechanism_exception_id.as_deref()
    }
}

impl Drop for VerifiedConnectorTargetBinding {
    fn drop(&mut self) {
        zeroize_string(&mut self.host_endpoint);
        if let Some(ref mut s) = self.transport_exception_id {
            zeroize_string(s);
        }
        if let Some(ref mut s) = self.legacy_mechanism_exception_id {
            zeroize_string(s);
        }
    }
}

/// Authenticated projection of the single approved [`munio_contracts::plan::PlanAction`] bound to a
/// [`VerifiedWorkItem`] and its derived [`OperationStepKind`].
///
/// Custom [`fmt::Debug`] redacts action, target, and nested connector target binding identifiers so
/// sealed plan content cannot leak when inspected through `VerifiedWorkItem` or permit accessors.
#[derive(Clone, PartialEq, Eq)]
pub struct VerifiedPlanAction {
    action_id: String,
    target: String,
    kind: ActionKind,
    impact_class: ImpactClass,
    step_kind: OperationStepKind,
    connector_target_binding: Option<VerifiedConnectorTargetBinding>,
    host_step_commitment: Option<Sha512Digest>,
}

impl fmt::Debug for VerifiedPlanAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiedPlanAction")
            .field("action_id", &"<redacted>")
            .field("target", &"<redacted>")
            .field("kind", &self.kind)
            .field("impact_class", &self.impact_class)
            .field("step_kind", &self.step_kind)
            .field("connector_target_binding", &self.connector_target_binding)
            .field(
                "host_step_commitment",
                &self.host_step_commitment.map(|_| "<redacted>"),
            )
            .finish()
    }
}

impl VerifiedPlanAction {
    /// Approved canonical action identifier (equals `step_id`).
    #[must_use]
    pub fn action_id(&self) -> &str {
        &self.action_id
    }

    /// Approved canonical target identifier bound in the compiled plan.
    #[must_use]
    pub fn target(&self) -> &str {
        &self.target
    }

    /// Approved plan action operation kind.
    #[must_use]
    pub const fn kind(&self) -> ActionKind {
        self.kind
    }

    /// Independently derived impact class for this action.
    #[must_use]
    pub const fn impact_class(&self) -> ImpactClass {
        self.impact_class
    }

    /// Authoritative [`OperationStepKind`] derived fail-closed from this verified plan action.
    #[must_use]
    pub const fn step_kind(&self) -> OperationStepKind {
        self.step_kind
    }

    /// Authenticated agentless connector target binding projected from this plan action, when
    /// present (mandatory for agentless connector execution).
    #[must_use]
    pub const fn connector_target_binding(&self) -> Option<&VerifiedConnectorTargetBinding> {
        self.connector_target_binding.as_ref()
    }

    /// Authenticated domain-separated SHA-512 host step commitment projected from this plan
    /// action, when present (mandatory for privileged local host-adapter dispatch).
    #[must_use]
    pub const fn host_step_commitment(&self) -> Option<Sha512Digest> {
        self.host_step_commitment
    }

    #[cfg(test)]
    pub(crate) fn for_test(
        action_id: String,
        target: String,
        kind: ActionKind,
        impact_class: ImpactClass,
        step_kind: OperationStepKind,
    ) -> Self {
        Self {
            action_id,
            target,
            kind,
            impact_class,
            step_kind,
            connector_target_binding: None,
            host_step_commitment: None,
        }
    }
}

impl Drop for VerifiedPlanAction {
    fn drop(&mut self) {
        zeroize_string(&mut self.action_id);
        zeroize_string(&mut self.target);
    }
}

/// Scrub-on-drop wrapper around an authenticated `action_id -> VerifiedPlanAction` projection map
/// so retained map keys (in addition to every [`VerifiedPlanAction`] value) are overwritten on
/// drop across both success and error paths.
///
/// Custom [`fmt::Debug`] redacts all map keys and values to prevent sealed action details from
/// leaking into diagnostic output.
#[derive(Default, Clone, PartialEq, Eq)]
pub(crate) struct ScrubbingApprovedActions(BTreeMap<String, VerifiedPlanAction>);

impl fmt::Debug for ScrubbingApprovedActions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScrubbingApprovedActions")
            .field("count", &self.0.len())
            .field("entries", &"<redacted>")
            .finish()
    }
}

impl ScrubbingApprovedActions {
    pub(crate) const fn new() -> Self {
        Self(BTreeMap::new())
    }

    pub(crate) const fn as_map(&self) -> &BTreeMap<String, VerifiedPlanAction> {
        &self.0
    }

    pub(crate) fn insert(
        &mut self,
        key: String,
        value: VerifiedPlanAction,
    ) -> Option<VerifiedPlanAction> {
        self.0.insert(key, value)
    }

    pub(crate) fn get(&self, key: &str) -> Option<&VerifiedPlanAction> {
        self.0.get(key)
    }

    pub(crate) fn into_map(mut self) -> BTreeMap<String, VerifiedPlanAction> {
        core::mem::take(&mut self.0)
    }
}

impl Drop for ScrubbingApprovedActions {
    fn drop(&mut self) {
        while let Some((mut key, action)) = self.0.pop_first() {
            zeroize_string(&mut key);
            drop(action);
        }
    }
}

/// Opaque witness carrying delivery-authenticated sealed-envelope references from a verified
/// sealed [`WorkItem`].
///
/// Constructible exclusively via [`verify_work_item`], so consumers cannot substitute arbitrary
/// envelope references after verification.
///
/// ```compile_fail
/// use munio_execution::work_item::VerifiedSealedEnvelopeRefs;
///
/// fn cannot_forge(v: VerifiedSealedEnvelopeRefs) {
///     let _ = VerifiedSealedEnvelopeRefs { ..v };
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedSealedEnvelopeRefs {
    sealed_plan_ref: EncryptedEnvelopeRef,
    sealed_payloads: Vec<EncryptedEnvelopeRef>,
}

impl VerifiedSealedEnvelopeRefs {
    /// Delivery-authenticated sealed plan envelope reference (`PayloadClass::PlanWithSealedRefs`).
    #[must_use]
    pub const fn sealed_plan_ref(&self) -> &EncryptedEnvelopeRef {
        &self.sealed_plan_ref
    }

    /// Delivery-authenticated ordered sealed payload references.
    #[must_use]
    pub fn sealed_payloads(&self) -> &[EncryptedEnvelopeRef] {
        &self.sealed_payloads
    }
}

/// Retained intersection of signed authorization time bounds (plan execution window and/or verified
/// hardware quorum validity window).
///
/// Enforced conservatively with symmetric `clock_uncertainty_secs` at verification, permit
/// consumption, and live dispatch so an absent or later caller horizon can never relax a signed
/// cutoff.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignedAuthorizationBounds {
    not_before_unix: Option<u64>,
    expires_at_unix: Option<u64>,
}

impl SignedAuthorizationBounds {
    #[cfg(test)]
    pub(crate) const fn unbounded_for_test() -> Self {
        Self {
            not_before_unix: None,
            expires_at_unix: None,
        }
    }

    fn from_windows(
        plan_window: Option<&ExecutionWindow>,
        quorum: Option<&VerifiedQuorum>,
    ) -> Result<Self, ExecutionError> {
        let mut not_before: Option<u64> = None;
        let mut expires_at: Option<u64> = None;

        let mut tighten = |start: u64, end: u64| {
            not_before = Some(match not_before {
                Some(prev) => prev.max(start),
                None => start,
            });
            expires_at = Some(match expires_at {
                Some(prev) => prev.min(end),
                None => end,
            });
        };

        if let Some(window) = plan_window {
            tighten(window.start_unix_secs(), window.end_unix_secs());
        }
        if let Some(q) = quorum {
            tighten(q.issued_at(), q.expires_at());
            if let Some(q_window) = &q.plan_view().execution_window {
                tighten(q_window.start_unix_secs(), q_window.end_unix_secs());
            }
        }

        if let (Some(start), Some(end)) = (not_before, expires_at)
            && end <= start
        {
            return Err(ExecutionError::Lease(LeaseError::InvalidLeaseWindow));
        }

        Ok(Self {
            not_before_unix: not_before,
            expires_at_unix: expires_at,
        })
    }

    /// Inclusive lower timestamp bound (maximum of signed execution-window start and quorum
    /// issuance), when present.
    #[must_use]
    pub const fn not_before_unix(&self) -> Option<u64> {
        self.not_before_unix
    }

    /// Exclusive upper timestamp bound (minimum of signed execution-window end and quorum expiry),
    /// when present.
    #[must_use]
    pub const fn expires_at_unix(&self) -> Option<u64> {
        self.expires_at_unix
    }

    /// Clamp an optional caller-supplied external horizon so it can never relax
    /// [`Self::expires_at_unix`].
    #[must_use]
    pub fn clamp_external_horizon(&self, external_horizon_unix: Option<u64>) -> Option<u64> {
        match (self.expires_at_unix, external_horizon_unix) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }

    /// Enforce retained signed bounds conservatively against `(now_unix, clock_uncertainty_secs)`.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Lease`] (`ClockUncertaintyOverflow`, `LeaseNotActive`, or
    /// `HorizonExceeded`) if `now_unix +/- clock_uncertainty_secs` overflows or falls outside the
    /// retained signed bounds.
    pub fn validate_at(
        &self,
        now_unix: u64,
        clock_uncertainty_secs: u64,
    ) -> Result<(), ExecutionError> {
        let (Some(start), Some(end)) = (self.not_before_unix, self.expires_at_unix) else {
            return Ok(());
        };
        let earliest = now_unix
            .checked_sub(clock_uncertainty_secs)
            .ok_or(ExecutionError::Lease(LeaseError::ClockUncertaintyOverflow))?;
        let latest = now_unix
            .checked_add(clock_uncertainty_secs)
            .ok_or(ExecutionError::Lease(LeaseError::ClockUncertaintyOverflow))?;
        if earliest < start {
            return Err(ExecutionError::Lease(LeaseError::LeaseNotActive));
        }
        if latest >= end {
            return Err(ExecutionError::Lease(LeaseError::HorizonExceeded));
        }
        Ok(())
    }
}

pub(crate) struct VerifiedWorkItemPermitParts {
    pub(crate) tenant_id: TenantId,
    pub(crate) operation_id: String,
    pub(crate) step_id: String,
    pub(crate) target_id: String,
    pub(crate) plan_digest: Sha512Digest,
    pub(crate) crypto_profile: CryptoProfile,
    pub(crate) impact_class: ImpactClass,
    pub(crate) verified_action: VerifiedPlanAction,
    pub(crate) approved_actions: ScrubbingApprovedActions,
    pub(crate) auth_bounds: SignedAuthorizationBounds,
    pub(crate) verified_sealed_refs: Option<VerifiedSealedEnvelopeRefs>,
    pub(crate) lease: ExecutionLease,
    pub(crate) verified_quorum: Option<VerifiedQuorum>,
}

/// Opaque, non-cloneable witness proving that a [`WorkItem`] passed all delivery, payload,
/// action/target projection, signed-bound, safety, lease, capability, and independent tenant
/// quorum checks.
///
/// ```compile_fail
/// use munio_execution::work_item::VerifiedWorkItem;
///
/// fn cannot_clone(v: VerifiedWorkItem) {
///     let _ = v.clone();
/// }
/// ```
///
/// ```compile_fail
/// use munio_execution::work_item::VerifiedWorkItem;
///
/// fn cannot_forge(v: VerifiedWorkItem) {
///     let _ = VerifiedWorkItem { ..v };
/// }
/// ```
#[derive(PartialEq, Eq)]
pub struct VerifiedWorkItem {
    tenant_id: TenantId,
    operation_id: String,
    step_id: String,
    target_id: String,
    plan_digest: Sha512Digest,
    crypto_profile: CryptoProfile,
    impact_class: ImpactClass,
    verified_action: VerifiedPlanAction,
    approved_actions: ScrubbingApprovedActions,
    auth_bounds: SignedAuthorizationBounds,
    verified_sealed_refs: Option<VerifiedSealedEnvelopeRefs>,
    lease: ExecutionLease,
    delivery_policy_decision: PolicyDecision,
    verified_quorum: Option<VerifiedQuorum>,
}

impl fmt::Debug for VerifiedWorkItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut s = f.debug_struct("VerifiedWorkItem");
        s.field("tenant_id", &self.tenant_id)
            .field("operation_id", &self.operation_id)
            .field("step_id", &self.step_id)
            .field("target_id", &self.target_id)
            .field("plan_digest", &self.plan_digest)
            .field("crypto_profile", &self.crypto_profile)
            .field("impact_class", &self.impact_class);
        if self.verified_sealed_refs.is_some() {
            s.field("verified_action", &"<redacted>")
                .field("approved_actions", &"<redacted>");
        } else {
            s.field("verified_action", &self.verified_action)
                .field("approved_actions", &self.approved_actions);
        }
        s.field("auth_bounds", &self.auth_bounds)
            .field("verified_sealed_refs", &self.verified_sealed_refs)
            .field("lease", &self.lease)
            .field("delivery_policy_decision", &self.delivery_policy_decision)
            .field("verified_quorum", &self.verified_quorum)
            .finish()
    }
}

impl VerifiedWorkItem {
    /// Verified owning tenant identifier.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Verified logical operation identifier.
    #[must_use]
    pub fn operation_id(&self) -> &str {
        &self.operation_id
    }

    /// Verified step identifier (matches [`Self::verified_action`]'s `action_id`).
    #[must_use]
    pub fn step_id(&self) -> &str {
        &self.step_id
    }

    /// Verified target identifier (matches [`Self::verified_action`]'s `target`).
    #[must_use]
    pub fn target_id(&self) -> &str {
        &self.target_id
    }

    /// Authoritative SHA-512 digest of the canonical compiled plan.
    #[must_use]
    pub const fn plan_digest(&self) -> Sha512Digest {
        self.plan_digest
    }

    /// Cryptographic profile verified for this work item's delivery policy.
    #[must_use]
    pub const fn crypto_profile(&self) -> CryptoProfile {
        self.crypto_profile
    }

    /// Verified effective impact class of the step (at least the minimum derived from the compiled
    /// plan).
    #[must_use]
    pub const fn impact_class(&self) -> ImpactClass {
        self.impact_class
    }

    /// Authenticated projection of the single approved plan action matched by `(step_id, target_id)`.
    #[must_use]
    pub const fn verified_action(&self) -> &VerifiedPlanAction {
        &self.verified_action
    }

    /// Complete authenticated map of all approved actions (`action_id -> VerifiedPlanAction`) in
    /// the compiled plan for operation-scoped permit ledger enforcement.
    #[must_use]
    pub const fn approved_actions(&self) -> &BTreeMap<String, VerifiedPlanAction> {
        self.approved_actions.as_map()
    }

    /// Retained intersection of signed authorization validity and plan execution-window bounds.
    #[must_use]
    pub const fn auth_bounds(&self) -> SignedAuthorizationBounds {
        self.auth_bounds
    }

    /// Delivery-authenticated sealed-envelope references (`Some` iff the work item was sealed).
    #[must_use]
    pub const fn verified_sealed_refs(&self) -> Option<&VerifiedSealedEnvelopeRefs> {
        self.verified_sealed_refs.as_ref()
    }

    /// Delivery-authenticated, executor-bound [`ExecutionLease`] verified with this work item.
    #[must_use]
    pub const fn lease(&self) -> &ExecutionLease {
        &self.lease
    }

    /// Cryptographic policy decision produced for the delivery envelope.
    #[must_use]
    pub const fn delivery_policy_decision(&self) -> PolicyDecision {
        self.delivery_policy_decision
    }

    /// Verified independent tenant hardware quorum proof, when required or provided.
    #[must_use]
    pub const fn verified_quorum(&self) -> Option<&VerifiedQuorum> {
        self.verified_quorum.as_ref()
    }

    /// Consume this witness into its verified parts for single-use execution permit minting.
    pub(crate) fn into_permit_parts(self) -> VerifiedWorkItemPermitParts {
        VerifiedWorkItemPermitParts {
            tenant_id: self.tenant_id,
            operation_id: self.operation_id,
            step_id: self.step_id,
            target_id: self.target_id,
            plan_digest: self.plan_digest,
            crypto_profile: self.crypto_profile,
            impact_class: self.impact_class,
            verified_action: self.verified_action,
            approved_actions: self.approved_actions,
            auth_bounds: self.auth_bounds,
            verified_sealed_refs: self.verified_sealed_refs,
            lease: self.lease,
            verified_quorum: self.verified_quorum,
        }
    }
}

fn parse_connector_transport_str(raw: &str) -> Result<ConnectorTransport, ExecutionError> {
    match raw {
        "winrm-https" => Ok(ConnectorTransport::WinRmHttps),
        "winrm-kerberos-http" => Ok(ConnectorTransport::WinRmKerberosHttp),
        "ssh" => Ok(ConnectorTransport::Ssh),
        "api" => Ok(ConnectorTransport::Api),
        _ => Err(ExecutionError::Validation(
            "unrecognized transport inside connector_target_binding",
        )),
    }
}

fn parse_optional_connector_target_binding(
    extra: &BTreeMap<String, JsonValue>,
) -> Result<Option<VerifiedConnectorTargetBinding>, ExecutionError> {
    let Some(raw) = extra.get(CONNECTOR_TARGET_BINDING_KEY) else {
        return Ok(None);
    };
    let JsonValue::Object(map) = raw else {
        return Err(ExecutionError::Validation(
            "connector_target_binding must be a JSON object",
        ));
    };
    for key in map.keys() {
        if !matches!(
            key.as_str(),
            "transport"
                | "host_endpoint"
                | "pinned_host_identity"
                | "transport_exception_id"
                | "legacy_mechanism_exception_id"
        ) {
            return Err(ExecutionError::Validation(
                "connector_target_binding contains an unrecognized field",
            ));
        }
    }
    let transport = match map.get("transport") {
        Some(JsonValue::String(s)) => parse_connector_transport_str(s)?,
        _ => {
            return Err(ExecutionError::Validation(
                "connector_target_binding requires a string transport field",
            ));
        }
    };
    let host_endpoint_ref = match map.get("host_endpoint") {
        Some(JsonValue::String(s)) => s.as_str(),
        _ => {
            return Err(ExecutionError::Validation(
                "connector_target_binding requires a string host_endpoint field",
            ));
        }
    };
    let pinned_host_identity = match map.get("pinned_host_identity") {
        None => None,
        Some(JsonValue::String(s)) => {
            let hex = s.strip_prefix("sha512:").ok_or(ExecutionError::Validation(
                "connector_target_binding pinned_host_identity must be prefixed with sha512:",
            ))?;
            let digest = Sha512Digest::from_hex(hex).map_err(|_| {
                ExecutionError::Validation(
                    "connector_target_binding pinned_host_identity has invalid SHA-512 hex",
                )
            })?;
            Some(digest)
        }
        Some(_) => {
            return Err(ExecutionError::Validation(
                "connector_target_binding pinned_host_identity must be a string",
            ));
        }
    };
    let mut binding = VerifiedConnectorTargetBinding::new(
        transport,
        host_endpoint_ref.to_owned(),
        pinned_host_identity,
    )?;
    match map.get("transport_exception_id") {
        None => {}
        Some(JsonValue::String(s)) => {
            binding = binding.with_transport_exception_id(s.clone())?;
        }
        Some(_) => {
            return Err(ExecutionError::Validation(
                "connector_target_binding transport_exception_id must be a string",
            ));
        }
    }
    match map.get("legacy_mechanism_exception_id") {
        None => {}
        Some(JsonValue::String(s)) => {
            binding = binding.with_legacy_mechanism_exception_id(s.clone())?;
        }
        Some(_) => {
            return Err(ExecutionError::Validation(
                "connector_target_binding legacy_mechanism_exception_id must be a string",
            ));
        }
    }
    Ok(Some(binding))
}

fn parse_optional_host_step_commitment(
    extra: &BTreeMap<String, JsonValue>,
) -> Result<Option<Sha512Digest>, ExecutionError> {
    let Some(raw) = extra.get(HOST_STEP_COMMITMENT_KEY) else {
        return Ok(None);
    };
    let JsonValue::String(s) = raw else {
        return Err(ExecutionError::Validation(
            "host_step_commitment must be a string",
        ));
    };
    let hex = s.strip_prefix("sha512:").ok_or(ExecutionError::Validation(
        "host_step_commitment must be prefixed with sha512:",
    ))?;
    let digest = Sha512Digest::from_hex(hex)
        .map_err(|_| ExecutionError::Validation("host_step_commitment has invalid SHA-512 hex"))?;
    Ok(Some(digest))
}

fn parse_optional_impact_metadata(
    extra: &BTreeMap<String, JsonValue>,
) -> Result<Option<ImpactClass>, ExecutionError> {
    match extra.get("impact_class") {
        None => Ok(None),
        Some(JsonValue::String(raw)) => {
            ImpactClass::parse(raw)
                .map(Some)
                .ok_or(ExecutionError::Validation(
                    "unrecognized impact_class inside compiled plan metadata",
                ))
        }
        Some(_) => Err(ExecutionError::Validation(
            "non-string impact_class inside compiled plan metadata",
        )),
    }
}

fn derive_step_kind(action_kind: ActionKind, action_impact: ImpactClass) -> OperationStepKind {
    match action_kind {
        ActionKind::Observe | ActionKind::Verify => {
            if action_impact >= ImpactClass::Destructive {
                OperationStepKind::Destructive
            } else {
                OperationStepKind::NonDestructive
            }
        }
        // Every state-mutating `Converge` action (and any future `#[non_exhaustive]` variant)
        // fails closed as `Destructive` so started attempts cannot silently re-execute after
        // indeterminate outcomes without explicit reconciliation.
        _ => OperationStepKind::Destructive,
    }
}

fn project_verified_plan_actions(
    plan: &CompiledPlan,
    step_id: &str,
    target_id: &str,
    classifier: &dyn ActionImpactClassifier,
) -> Result<(VerifiedPlanAction, ScrubbingApprovedActions), ExecutionError> {
    let plan_impact = parse_optional_impact_metadata(&plan.snapshot().extra_fields)?;
    let mut approved_actions = ScrubbingApprovedActions::new();
    for action in &plan.snapshot().actions {
        let mut action_impact = classifier.classify_action(action)?;
        if action.kind == ActionKind::Converge {
            action_impact = action_impact.max(ImpactClass::DisruptiveChange);
        }
        if let Some(pi) = plan_impact {
            action_impact = action_impact.max(pi);
        }
        if let Some(explicit) = parse_optional_impact_metadata(&action.extra_fields)? {
            action_impact = action_impact.max(explicit);
        }
        let step_kind = derive_step_kind(action.kind, action_impact);
        let connector_target_binding =
            parse_optional_connector_target_binding(&action.extra_fields)?;
        let host_step_commitment = parse_optional_host_step_commitment(&action.extra_fields)?;
        let projected = VerifiedPlanAction {
            action_id: action.action_id.clone(),
            target: action.target.clone(),
            kind: action.kind,
            impact_class: action_impact,
            step_kind,
            connector_target_binding,
            host_step_commitment,
        };
        if approved_actions
            .insert(action.action_id.clone(), projected)
            .is_some()
        {
            return Err(ExecutionError::AuthDenied(
                "compiled plan contains ambiguous duplicate action_id",
            ));
        }
    }
    let Some(matched) = approved_actions.get(step_id).cloned() else {
        return Err(ExecutionError::AuthDenied(
            "work item step_id does not match any action in authenticated compiled plan",
        ));
    };
    if matched.target != target_id {
        return Err(ExecutionError::AuthDenied(
            "work item target_id does not match authenticated compiled plan action target",
        ));
    }
    Ok((matched, approved_actions))
}

/// Independently verify a [`WorkItem`] prior to staging or executing any step.
///
/// Enforces fail-closed:
/// 1. rejection of archival [`WorkItemOrigin::LegacyPlanAuthorizationEnvelope`] (exit 8);
/// 2. non-nil tenant, canonical operation/step/target/executor/capability identifiers, and exact
///    lease binding (including `item.lease.executor_id() == ctx.local_executor_id`);
/// 3. safety gate verdict (`Blocked` / `SafetyUnknown` halt before execution);
/// 4. clear/sealed `oneOf` payload validation, tenant/plan-digest binding, and mandatory
///    authenticated canonical `CompiledPlan` presence (for both `Clear` and `Sealed`);
/// 5. independent derivation of the minimum impact class from the canonical plan via
///    `ctx.impact_classifier`, rejecting any understated `item.impact_class`, plus exact single
///    matching `(action_id == item.step_id, target == item.target_id)` projection;
/// 6. exact binding of `delivery_envelope.canonical_subject` and `subject_sha512` to
///    [`encode_delivery_binding_subject`] (binding `tenant_id`, `operation_id`, `step_id`,
///    `target_id`, `plan_digest`, all `lease` fields, `required_capabilities`, and ordered
///    sealed-envelope references), followed by strict AND-verification via
///    [`verify_cosignature_envelope_with_policy`] in [`SignatureDomain::Delivery`];
/// 7. executor capability coverage;
/// 8. independent tenant hardware quorum via [`verify_quorum`] whenever
///    `effective_impact.requires_tenant_quorum()` (or when a quorum bundle is explicitly provided);
///    and
/// 9. conservative enforcement of retained signed authorization bounds (plan execution window
///    intersected with verified quorum window), execution lease window, clock-uncertainty, offline
///    budget, strict-stop, and clamped external horizon.
///
/// # Errors
///
/// Returns the typed [`ExecutionError`] identifying the first failed invariant.
pub fn verify_work_item(
    item: &WorkItem,
    ctx: &WorkItemVerificationContext<'_>,
) -> Result<VerifiedWorkItem, ExecutionError> {
    if matches!(item.origin, WorkItemOrigin::LegacyPlanAuthorizationEnvelope) {
        return Err(ExecutionError::CryptoProfileUnavailable {
            limit_id: None,
            reason: "legacy plan_authorization_envelope is archival only and refused for execution",
        });
    }
    if item.tenant_id.is_nil() {
        return Err(ExecutionError::Validation(
            "work item tenant_id must not be the nil UUID",
        ));
    }
    if !is_canonical_identifier(&item.operation_id) {
        return Err(ExecutionError::Validation(
            "work item operation_id must be a canonical identifier",
        ));
    }
    if !is_canonical_identifier(&item.step_id) {
        return Err(ExecutionError::Validation(
            "work item step_id must be a canonical identifier",
        ));
    }
    if !is_canonical_identifier(&item.target_id) {
        return Err(ExecutionError::Validation(
            "work item target_id must be a canonical identifier",
        ));
    }
    if !is_canonical_identifier(ctx.local_executor_id) {
        return Err(ExecutionError::Validation(
            "local_executor_id must be a canonical identifier",
        ));
    }
    if !item
        .required_capabilities
        .iter()
        .all(|cap| is_canonical_identifier(cap))
    {
        return Err(ExecutionError::Validation(
            "work item required_capabilities must be canonical identifiers",
        ));
    }
    if item.lease.tenant_id() != &item.tenant_id
        || item.lease.operation_id() != item.operation_id
        || item.lease.step_id() != item.step_id
    {
        return Err(ExecutionError::AuthDenied(
            "execution lease binding does not match work item tenant/operation/step",
        ));
    }
    if item.lease.executor_id() != ctx.local_executor_id {
        return Err(ExecutionError::AuthDenied(
            "execution lease executor_id does not match local executor",
        ));
    }

    match ctx.safety_verdict {
        SafetyGateVerdict::Allow => {}
        SafetyGateVerdict::Blocked(reason) => return Err(ExecutionError::SafetyBlocked(reason)),
        SafetyGateVerdict::SafetyUnknown(reason) => {
            return Err(ExecutionError::SafetyUnknown(reason));
        }
    }

    enum PlanRef<'a> {
        Borrowed(&'a CompiledPlan),
        Scrubbing(ScrubbingCompiledPlan),
    }

    impl PlanRef<'_> {
        fn try_as_plan(&self) -> Result<&CompiledPlan, ExecutionError> {
            match self {
                Self::Borrowed(p) => Ok(p),
                Self::Scrubbing(p) => p.try_as_plan(),
            }
        }
    }

    let (plan_digest, plan_ref, delivery_sealed_refs, verified_sealed_refs) = match &item.payload {
        WorkItemPayload::Clear { compiled_plan } => {
            if compiled_plan.snapshot().tenant_id != item.tenant_id {
                return Err(ExecutionError::AuthDenied(
                    "compiled plan tenant_id does not match work item tenant_id",
                ));
            }
            let digest = try_sha512(compiled_plan.canonical_bytes()).map_err(|_| {
                ExecutionError::CryptoProfileUnavailable {
                    limit_id: None,
                    reason: "failed to hash canonical compiled plan",
                }
            })?;
            (digest, PlanRef::Borrowed(compiled_plan), None, None)
        }
        WorkItemPayload::Sealed {
            sealed_plan_ref,
            sealed_payloads,
            plan_digest,
            decrypted_plan,
        } => {
            if sealed_plan_ref.payload_class() != PayloadClass::PlanWithSealedRefs {
                return Err(ExecutionError::CryptoProfileUnavailable {
                    limit_id: None,
                    reason: "sealed_plan_ref must carry payload class plan-with-sealed-refs",
                });
            }
            if sealed_plan_ref.tenant_id() != &item.tenant_id {
                return Err(ExecutionError::AuthDenied(
                    "sealed_plan_ref tenant_id does not match work item tenant_id",
                ));
            }
            if sealed_payloads.is_empty() {
                return Err(ExecutionError::Validation(
                    "sealed work item must reference at least one sealed payload",
                ));
            }
            if sealed_payloads.len() > MAX_SEALED_PAYLOADS {
                return Err(ExecutionError::Validation(
                    "sealed work item exceeds maximum sealed payload reference count",
                ));
            }
            for payload_ref in sealed_payloads {
                if payload_ref.tenant_id() != &item.tenant_id {
                    return Err(ExecutionError::AuthDenied(
                        "sealed payload tenant_id does not match work item tenant_id",
                    ));
                }
            }
            let Some(sealed_plan) = decrypted_plan.as_ref() else {
                return Err(ExecutionError::AuthDenied(
                    "decrypted canonical compiled plan is required to derive minimum impact class",
                ));
            };
            let scrubbed_plan = sealed_plan.parse_scrubbing()?;
            let plan = scrubbed_plan.try_as_plan()?;
            if plan.snapshot().tenant_id != item.tenant_id {
                return Err(ExecutionError::AuthDenied(
                    "decrypted plan tenant_id does not match work item tenant_id",
                ));
            }
            let computed = try_sha512(plan.canonical_bytes()).map_err(|_| {
                ExecutionError::CryptoProfileUnavailable {
                    limit_id: None,
                    reason: "failed to hash decrypted canonical compiled plan",
                }
            })?;
            if computed != *plan_digest {
                return Err(ExecutionError::IntegrityMismatch(
                    "decrypted plan digest does not match sealed work item plan_digest",
                ));
            }
            (
                *plan_digest,
                PlanRef::Scrubbing(scrubbed_plan),
                Some(DeliverySealedPayloadRefs {
                    sealed_plan_ref: sealed_plan_ref.as_ref(),
                    sealed_payloads: sealed_payloads.as_slice(),
                }),
                Some(VerifiedSealedEnvelopeRefs {
                    sealed_plan_ref: sealed_plan_ref.as_ref().clone(),
                    sealed_payloads: sealed_payloads.clone(),
                }),
            )
        }
    };
    let plan = plan_ref.try_as_plan()?;

    let derived_impact = derive_minimum_impact_class_with_classifier(plan, ctx.impact_classifier)?;
    if item.impact_class < derived_impact {
        return Err(ExecutionError::AuthDenied(
            "work item impact_class understates minimum impact class derived from compiled plan",
        ));
    }
    let effective_impact = item.impact_class.max(derived_impact);
    let (verified_action, approved_actions) =
        project_verified_plan_actions(plan, &item.step_id, &item.target_id, ctx.impact_classifier)?;
    let plan_window = parse_plan_execution_window(plan)?;

    let expected_delivery_subject = encode_delivery_binding_subject(
        &item.tenant_id,
        &item.operation_id,
        &item.step_id,
        &item.target_id,
        plan_digest,
        item.impact_class,
        &item.lease,
        &item.required_capabilities,
        delivery_sealed_refs,
    )?;
    let expected_delivery_sha512 = try_sha512(&expected_delivery_subject).map_err(|_| {
        ExecutionError::CryptoProfileUnavailable {
            limit_id: None,
            reason: "failed to hash canonical delivery binding subject",
        }
    })?;
    if item.delivery_envelope.canonical_subject != expected_delivery_subject
        || item.delivery_envelope.subject_sha512 != expected_delivery_sha512
    {
        return Err(ExecutionError::IntegrityMismatch(
            "delivery co-signature subject does not match canonical work-item binding",
        ));
    }

    let delivery_policy_decision = verify_cosignature_envelope_with_policy(
        &item.delivery_envelope,
        ctx.crypto_profile,
        SignatureDomain::Delivery,
        ctx.expected_delivery_suite,
        ctx.profile_epoch,
        ctx.profile_selection,
        ctx.profile_exception,
        ctx.expected_trust_root,
        ctx.observed_assurance_label,
        ctx.delivery_trusted_keys,
        ctx.signature_verifier,
    )?;

    if !item
        .required_capabilities
        .iter()
        .all(|cap| ctx.available_capabilities.contains(cap))
    {
        return Err(ExecutionError::CapabilityUnavailable {
            limit_id: None,
            reason: "executor does not advertise all required work item capabilities",
        });
    }

    let verified_quorum = match (
        &ctx.quorum_bundle,
        effective_impact.requires_tenant_quorum(),
    ) {
        (None, true) => {
            return Err(ExecutionError::AuthDenied(
                "high-impact work item requires independent tenant hardware quorum authorization",
            ));
        }
        (None, false) => None,
        (Some(bundle), _) => {
            if bundle.verification_ctx.now != ctx.now_unix {
                return Err(ExecutionError::AuthDenied(
                    "quorum verification timestamp does not match work item evaluation clock",
                ));
            }
            if bundle.verification_ctx.expected_domain != SignatureDomain::TenantAuthorization
                || bundle.verification_ctx.expected_authority != AuthorityScope::Tenant
            {
                return Err(ExecutionError::AuthDenied(
                    "work item quorum verification requires TenantAuthorization domain and Tenant authority",
                ));
            }
            let pinned_quorum_ctx = VerificationContext {
                logical_operation: bundle.verification_ctx.logical_operation,
                expected_authority: AuthorityScope::Tenant,
                expected_domain: SignatureDomain::TenantAuthorization,
                expected_approver_set_digest: bundle.verification_ctx.expected_approver_set_digest,
                expected_approval_policy_digest: bundle
                    .verification_ctx
                    .expected_approval_policy_digest,
                min_epochs: bundle.verification_ctx.min_epochs,
                now: ctx.now_unix,
                impact_classifier: ctx.impact_classifier,
                profile_selection: bundle.verification_ctx.profile_selection,
                profile_exception: bundle.verification_ctx.profile_exception,
                expected_trust_root: bundle.verification_ctx.expected_trust_root,
                verifier: bundle.verification_ctx.verifier,
            };
            let verified = verify_quorum(
                bundle.subject,
                plan,
                bundle.snapshot,
                bundle.policy,
                bundle.approvals,
                &pinned_quorum_ctx,
            )?;
            if verified.logical_operation() != item.operation_id
                || verified.plan_view().impact_class < effective_impact
            {
                return Err(ExecutionError::AuthDenied(
                    "verified tenant quorum does not match work item operation or impact class",
                ));
            }
            Some(verified)
        }
    };

    let epoch_state = item.lease.epoch_state();
    if epoch_state.campaign_epoch < ctx.min_campaign_epoch {
        return Err(ExecutionError::Lease(LeaseError::CampaignEpochRegression {
            current: ctx.min_campaign_epoch,
            candidate: epoch_state.campaign_epoch,
        }));
    }
    if epoch_state.recovery_generation < ctx.min_recovery_generation {
        return Err(ExecutionError::Lease(
            LeaseError::RecoveryGenerationRegression {
                current: ctx.min_recovery_generation,
                candidate: epoch_state.recovery_generation,
            },
        ));
    }
    let auth_bounds =
        SignedAuthorizationBounds::from_windows(plan_window.as_ref(), verified_quorum.as_ref())?;
    auth_bounds.validate_at(ctx.now_unix, ctx.clock_uncertainty_secs)?;
    let clamped_horizon = auth_bounds.clamp_external_horizon(ctx.external_horizon_unix);
    item.lease.validate_at_with_max_duration(
        ctx.now_unix,
        ctx.clock_uncertainty_secs,
        ctx.offline,
        ctx.offline_elapsed_secs,
        clamped_horizon,
        ctx.effective_max_lease_duration_secs(),
    )?;

    Ok(VerifiedWorkItem {
        tenant_id: item.tenant_id.clone(),
        operation_id: item.operation_id.clone(),
        step_id: item.step_id.clone(),
        target_id: item.target_id.clone(),
        plan_digest,
        crypto_profile: ctx.crypto_profile,
        impact_class: effective_impact,
        verified_action,
        approved_actions,
        auth_bounds,
        verified_sealed_refs,
        lease: item.lease.clone(),
        delivery_policy_decision,
        verified_quorum,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn zeroize_bytes_overwrites_entire_slice_with_zeros() {
        let mut buf = b"sensitive-sealed-plan-plaintext".to_vec();
        zeroize_bytes(&mut buf);
        assert!(buf.iter().all(|&b| b == 0));
    }

    #[test]
    fn zeroizing_sealed_plan_drop_scrubs_canonical_buffer_and_parsed_allocations() {
        let mut spare_vec = Vec::with_capacity(64);
        spare_vec.extend_from_slice(b"secret-payload-with-spare-capacity");
        spare_vec.truncate(14);
        zeroize_vec(&mut spare_vec);
        assert!(spare_vec.is_empty());
        assert_eq!(spare_vec.capacity(), 64);

        let before = ZEROIZING_SEALED_PLAN_DROPS.load(core::sync::atomic::Ordering::Relaxed);
        {
            let _sealed = ZeroizingSealedPlan {
                canonical_json_bytes: b"{\"plan\":\"secret\"}".to_vec(),
            };
        }
        let after = ZEROIZING_SEALED_PLAN_DROPS.load(core::sync::atomic::Ordering::Relaxed);
        assert!(after > before);

        let before_strings = SCRUBBED_STRING_DROPS.load(core::sync::atomic::Ordering::Relaxed);
        let err = ZeroizingSealedPlan::from_canonical_bytes(
            b"{\"plan_id\":\"secret-p\",\"schema_version\":99}".to_vec(),
        );
        assert!(err.is_err());
        let after_strings = SCRUBBED_STRING_DROPS.load(core::sync::atomic::Ordering::Relaxed);
        assert!(after_strings > before_strings);

        let canonical_plan = CompiledPlan::from_snapshot(PlanSnapshot {
            schema_version: PLAN_SCHEMA_VERSION,
            tenant_id: TenantId::from_bytes([0x11; 16]),
            plan_id: String::from("plan-scrub-test"),
            actions: vec![PlanAction {
                action_id: String::from("act-1"),
                target: String::from("host-1"),
                kind: ActionKind::Observe,
                priority: 1,
                extra_fields: BTreeMap::new(),
            }],
            extra_fields: BTreeMap::new(),
        });
        assert!(canonical_plan.is_ok());
        if let Ok(plan) = canonical_plan {
            let before_plans =
                SCRUBBED_COMPILED_PLAN_DROPS.load(core::sync::atomic::Ordering::Relaxed);
            let sealed = ZeroizingSealedPlan::from_canonical_bytes(plan.canonical_bytes().to_vec());
            assert!(sealed.is_ok());
            let after_create =
                SCRUBBED_COMPILED_PLAN_DROPS.load(core::sync::atomic::Ordering::Relaxed);
            assert!(after_create > before_plans);

            if let Ok(sealed_plan) = sealed {
                let inspected =
                    sealed_plan.with_compiled_plan(|p| Ok(p.snapshot().plan_id.clone()));
                assert_eq!(inspected, Ok(String::from("plan-scrub-test")));
                let after_inspect =
                    SCRUBBED_COMPILED_PLAN_DROPS.load(core::sync::atomic::Ordering::Relaxed);
                assert!(after_inspect > after_create);
            }

            // Non-canonical whitespace input still scrubs the parsed plan before returning Err.
            let mut non_canonical = b" ".to_vec();
            non_canonical.extend_from_slice(plan.canonical_bytes());
            let before_non_canon =
                SCRUBBED_COMPILED_PLAN_DROPS.load(core::sync::atomic::Ordering::Relaxed);
            assert!(ZeroizingSealedPlan::from_canonical_bytes(non_canonical).is_err());
            let after_non_canon =
                SCRUBBED_COMPILED_PLAN_DROPS.load(core::sync::atomic::Ordering::Relaxed);
            assert!(after_non_canon > before_non_canon);
        }
    }

    #[test]
    fn zeroizing_sealed_plan_parser_rejects_malformed_inputs_and_overflow_epochs() {
        let tid = TenantId::from_bytes([0x22; 16]);
        let tid_str = tid.as_str();

        // Invalid UTF-8, invalid MCJ-1, and non-object root.
        assert!(matches!(
            ZeroizingSealedPlan::from_canonical_bytes(vec![0xFF, 0xFE]),
            Err(ExecutionError::Validation(_))
        ));
        assert!(matches!(
            ZeroizingSealedPlan::from_canonical_bytes(b"{".to_vec()),
            Err(ExecutionError::Validation(_))
        ));
        assert!(matches!(
            ZeroizingSealedPlan::from_canonical_bytes(b"[]".to_vec()),
            Err(ExecutionError::Validation(_))
        ));

        // Missing/invalid top-level fields and action fields.
        let malformed_payloads: [String; 22] = [
            String::from("{}"),
            String::from("{\"schema_version\":1}"),
            String::from("{\"schema_version\":1,\"tenant_id\":123}"),
            String::from("{\"schema_version\":1,\"tenant_id\":\"not-a-uuid\"}"),
            format!("{{\"schema_version\":1,\"tenant_id\":\"{tid_str}\"}}"),
            format!("{{\"schema_version\":1,\"tenant_id\":\"{tid_str}\",\"plan_id\":123}}"),
            format!("{{\"schema_version\":1,\"tenant_id\":\"{tid_str}\",\"plan_id\":\"bad id!\"}}"),
            format!(
                "{{\"schema_version\":1,\"tenant_id\":\"{tid_str}\",\"plan_id\":\"p1\",\"actions\":1}}"
            ),
            format!(
                "{{\"schema_version\":1,\"tenant_id\":\"{tid_str}\",\"plan_id\":\"p1\",\"actions\":[]}}"
            ),
            format!(
                "{{\"schema_version\":1,\"tenant_id\":\"{tid_str}\",\"plan_id\":\"p1\",\"actions\":[1]}}"
            ),
            format!(
                "{{\"schema_version\":1,\"tenant_id\":\"{tid_str}\",\"plan_id\":\"p1\",\"actions\":[{{}}]}}"
            ),
            format!(
                "{{\"schema_version\":1,\"tenant_id\":\"{tid_str}\",\"plan_id\":\"p1\",\"actions\":[{{\"action_id\":1}}]}}"
            ),
            format!(
                "{{\"schema_version\":1,\"tenant_id\":\"{tid_str}\",\"plan_id\":\"p1\",\"actions\":[{{\"action_id\":\"bad!\"}}]}}"
            ),
            format!(
                "{{\"schema_version\":1,\"tenant_id\":\"{tid_str}\",\"plan_id\":\"p1\",\"actions\":[{{\"action_id\":\"a1\"}}]}}"
            ),
            format!(
                "{{\"schema_version\":1,\"tenant_id\":\"{tid_str}\",\"plan_id\":\"p1\",\"actions\":[{{\"action_id\":\"a1\",\"target\":1}}]}}"
            ),
            format!(
                "{{\"schema_version\":1,\"tenant_id\":\"{tid_str}\",\"plan_id\":\"p1\",\"actions\":[{{\"action_id\":\"a1\",\"target\":\"bad!\"}}]}}"
            ),
            format!(
                "{{\"schema_version\":1,\"tenant_id\":\"{tid_str}\",\"plan_id\":\"p1\",\"actions\":[{{\"action_id\":\"a1\",\"target\":\"h1\"}}]}}"
            ),
            format!(
                "{{\"schema_version\":1,\"tenant_id\":\"{tid_str}\",\"plan_id\":\"p1\",\"actions\":[{{\"action_id\":\"a1\",\"target\":\"h1\",\"kind\":1}}]}}"
            ),
            format!(
                "{{\"schema_version\":1,\"tenant_id\":\"{tid_str}\",\"plan_id\":\"p1\",\"actions\":[{{\"action_id\":\"a1\",\"target\":\"h1\",\"kind\":\"bogus\"}}]}}"
            ),
            format!(
                "{{\"schema_version\":1,\"tenant_id\":\"{tid_str}\",\"plan_id\":\"p1\",\"actions\":[{{\"action_id\":\"a1\",\"target\":\"h1\",\"kind\":\"observe\"}}]}}"
            ),
            format!(
                "{{\"schema_version\":1,\"tenant_id\":\"{tid_str}\",\"plan_id\":\"p1\",\"actions\":[{{\"action_id\":\"a1\",\"target\":\"h1\",\"kind\":\"observe\",\"priority\":\"high\"}}]}}"
            ),
            format!(
                "{{\"schema_version\":1,\"tenant_id\":\"{tid_str}\",\"plan_id\":\"p1\",\"actions\":[{{\"action_id\":\"a1\",\"target\":\"h1\",\"kind\":\"observe\",\"priority\":1}},{{\"action_id\":\"a1\",\"target\":\"h2\",\"kind\":\"observe\",\"priority\":2}}]}}"
            ),
        ];
        for raw in malformed_payloads {
            assert!(
                matches!(
                    ZeroizingSealedPlan::from_canonical_bytes(raw.into_bytes()),
                    Err(ExecutionError::Validation(_))
                ),
                "expected Validation error for malformed sealed plan"
            );
        }

        // Conflicting converge actions on the same target drop and scrub the partial snapshot.
        let before_snap_drops =
            SCRUBBED_PLAN_SNAPSHOT_DROPS.load(core::sync::atomic::Ordering::Relaxed);
        let converge_conflict = format!(
            "{{\"schema_version\":1,\"tenant_id\":\"{tid_str}\",\"plan_id\":\"p1\",\"actions\":[{{\"action_id\":\"a1\",\"target\":\"h1\",\"kind\":\"converge\",\"priority\":1}},{{\"action_id\":\"a2\",\"target\":\"h1\",\"kind\":\"converge\",\"priority\":2}}]}}"
        );
        assert!(matches!(
            ZeroizingSealedPlan::from_canonical_bytes(converge_conflict.into_bytes()),
            Err(ExecutionError::Validation(_))
        ));
        let after_snap_drops =
            SCRUBBED_PLAN_SNAPSHOT_DROPS.load(core::sync::atomic::Ordering::Relaxed);
        assert!(after_snap_drops > before_snap_drops);

        // Two non-converge (observe) actions on the same target are permitted.
        let dual_observe = CompiledPlan::from_snapshot(PlanSnapshot {
            schema_version: PLAN_SCHEMA_VERSION,
            tenant_id: tid.clone(),
            plan_id: String::from("plan-dual-observe"),
            actions: vec![
                PlanAction {
                    action_id: String::from("act-obs-1"),
                    target: String::from("host-shared"),
                    kind: ActionKind::Observe,
                    priority: 1,
                    extra_fields: BTreeMap::new(),
                },
                PlanAction {
                    action_id: String::from("act-obs-2"),
                    target: String::from("host-shared"),
                    kind: ActionKind::Observe,
                    priority: 2,
                    extra_fields: BTreeMap::new(),
                },
            ],
            extra_fields: BTreeMap::new(),
        });
        assert!(dual_observe.is_ok());
        if let Ok(plan) = dual_observe {
            let sealed = ZeroizingSealedPlan::from_canonical_bytes(plan.canonical_bytes().to_vec());
            assert!(sealed.is_ok());
        }

        // CompiledPlan::from_snapshot normalization failure (nil tenant_id).
        let nil_tid = TenantId::nil();
        let nil_tenant_plan = format!(
            "{{\"schema_version\":1,\"tenant_id\":\"{}\",\"plan_id\":\"p1\",\"actions\":[{{\"action_id\":\"a1\",\"target\":\"h1\",\"kind\":\"observe\",\"priority\":1}}]}}",
            nil_tid.as_str()
        );
        assert!(matches!(
            ZeroizingSealedPlan::from_canonical_bytes(nil_tenant_plan.into_bytes()),
            Err(ExecutionError::Validation(_))
        ));

        // encode_encrypted_envelope_ref rejects recipient_keyset_epoch exceeding MCJ-1 safe range.
        let digest = try_sha512(b"epoch-overflow");
        assert!(digest.is_ok());
        if let Ok(d) = digest {
            let env_ref = EncryptedEnvelopeRef::new(
                munio_contracts::protection::MNE3_SUITE_ID,
                PayloadClass::PlanWithSealedRefs,
                tid,
                String::from("ks/overflow"),
                u64::MAX,
                d,
            );
            assert!(env_ref.is_ok());
            if let Ok(r) = env_ref {
                assert!(matches!(
                    encode_encrypted_envelope_ref(&r),
                    Err(ExecutionError::Validation(_))
                ));
            }
        }
    }

    #[test]
    fn sealed_plan_scrubbing_overwrites_sentinels_across_success_pending_error_ctor_error_and_projections()
    -> Result<(), ExecutionError> {
        let tid = TenantId::parse("11111111-1111-4111-8111-111111111111")
            .map_err(|_| ExecutionError::Validation("invalid test tenant"))?;
        let tid_str = tid.as_str();

        // 1. Successful canonicalization scrubs all parsed intermediate allocations and the outer
        // ZeroizingSealedPlan buffer on drop (no un-scrubbed cloned JsonValue tree).
        let before_ok = TEST_SCRUBBED_CANONICAL_OK.load(core::sync::atomic::Ordering::Relaxed);
        let ok_plan = CompiledPlan::from_snapshot(PlanSnapshot {
            schema_version: PLAN_SCHEMA_VERSION,
            tenant_id: tid.clone(),
            plan_id: String::from("sentinel-canon-ok-9f3a"),
            actions: vec![PlanAction {
                action_id: String::from("act-ok-1"),
                target: String::from("host-ok-1"),
                kind: ActionKind::Observe,
                priority: 1,
                extra_fields: BTreeMap::new(),
            }],
            extra_fields: BTreeMap::new(),
        })
        .map_err(|_| ExecutionError::Validation("failed to build ok plan"))?;
        {
            let sealed =
                ZeroizingSealedPlan::from_canonical_bytes(ok_plan.canonical_bytes().to_vec())?;
            let after_ctor = TEST_SCRUBBED_CANONICAL_OK.load(core::sync::atomic::Ordering::Relaxed);
            // Both the parsed PlanSnapshot's plan_id and CompiledPlan's canonical JSON were
            // scrubbed during construction, before `sealed` itself drops.
            assert!(after_ctor >= before_ok + 2);
            drop(sealed);
        }
        let after_drop = TEST_SCRUBBED_CANONICAL_OK.load(core::sync::atomic::Ordering::Relaxed);
        assert!(after_drop >= before_ok + 3);

        // 2. Early rejection in the action loop scrubs all remaining pending actions inside
        // `actions_raw` rather than dropping them un-scrubbed via an iterator.
        let before_pending =
            TEST_SCRUBBED_PENDING_ACTION.load(core::sync::atomic::Ordering::Relaxed);
        let pending_err_json = format!(
            "{{\"schema_version\":1,\"tenant_id\":\"{tid_str}\",\"plan_id\":\"p-pend\",\"actions\":[{{\"action_id\":\"bad!\",\"target\":\"h1\",\"kind\":\"observe\",\"priority\":1}},{{\"action_id\":\"sentinel-pending-act-7c2e\",\"target\":\"h2\",\"kind\":\"observe\",\"priority\":2}}]}}"
        );
        assert!(matches!(
            ZeroizingSealedPlan::from_canonical_bytes(pending_err_json.into_bytes()),
            Err(ExecutionError::Validation(_))
        ));
        let after_pending =
            TEST_SCRUBBED_PENDING_ACTION.load(core::sync::atomic::Ordering::Relaxed);
        // Scrubbed in both `actions_raw` (pending entry) and the rejected raw byte buffer.
        assert!(after_pending >= before_pending + 2);

        // 3. Constructor error in `CompiledPlan::from_snapshot_or_return` (non-canonical plan_id)
        // returns the PlanSnapshot into `snap_guard` and scrubs its owned fields before returning.
        let before_ctor_err = TEST_SCRUBBED_CTOR_ERROR.load(core::sync::atomic::Ordering::Relaxed);
        let ctor_err_json = format!(
            "{{\"actions\":[{{\"action_id\":\"a1\",\"kind\":\"observe\",\"priority\":1,\"target\":\"h1\"}}],\"plan_id\":\"sentinel-ctor-err-4b8d \",\"schema_version\":1,\"tenant_id\":\"{}\"}}",
            tid.as_str()
        );
        assert!(matches!(
            parse_scrubbing_compiled_plan(ctor_err_json.as_bytes()),
            Err(ExecutionError::Validation(
                "sealed decrypted plan snapshot failed normalization"
            ))
        ));
        assert!(matches!(
            ZeroizingSealedPlan::from_canonical_bytes(ctor_err_json.into_bytes()),
            Err(ExecutionError::Validation(
                "sealed decrypted plan bytes are not a valid canonical CompiledPlan"
            ))
        ));
        let after_ctor_err = TEST_SCRUBBED_CTOR_ERROR.load(core::sync::atomic::Ordering::Relaxed);
        // Scrubbed in both `snap_guard` (returned snapshot) and the rejected raw byte buffer.
        assert!(after_ctor_err >= before_ctor_err + 2);

        // Also cover `zeroize_plan_codec_error` scrubbing of owned error strings.
        let mut dup_err =
            PlanCodecError::DuplicateActionId(String::from("sentinel-ctor-err-4b8d-dup"));
        zeroize_plan_codec_error(&mut dup_err);
        assert_eq!(dup_err, PlanCodecError::DuplicateActionId(String::new()));
        let mut conflict_err =
            PlanCodecError::ConflictingConvergeTarget(String::from("sentinel-ctor-err-4b8d-tgt"));
        zeroize_plan_codec_error(&mut conflict_err);
        assert_eq!(
            conflict_err,
            PlanCodecError::ConflictingConvergeTarget(String::new())
        );

        // 4. Retained projections (`VerifiedPlanAction`, `VerifiedConnectorTargetBinding`, and
        // `ScrubbingApprovedActions` map keys) overwrite all owned strings on Drop.
        let before_proj =
            TEST_SCRUBBED_PROJECTED_ACTION.load(core::sync::atomic::Ordering::Relaxed);
        let before_host = TEST_SCRUBBED_BINDING_HOST.load(core::sync::atomic::Ordering::Relaxed);
        let before_exc = TEST_SCRUBBED_BINDING_EXC.load(core::sync::atomic::Ordering::Relaxed);
        let before_leg = TEST_SCRUBBED_BINDING_LEG.load(core::sync::atomic::Ordering::Relaxed);
        {
            let binding = VerifiedConnectorTargetBinding::new(
                ConnectorTransport::WinRmHttps,
                String::from("sentinel-bind-host-3e9c.example:5986"),
                None,
            )?
            .with_transport_exception_id(String::from("sentinel-bind-exc-2d4a"))?
            .with_legacy_mechanism_exception_id(String::from("sentinel-bind-leg-8b5e"))?;
            let mut action_extra = BTreeMap::new();
            action_extra.insert(
                String::from(CONNECTOR_TARGET_BINDING_KEY),
                binding.to_json_value(),
            );
            let plan = CompiledPlan::from_snapshot(PlanSnapshot {
                schema_version: PLAN_SCHEMA_VERSION,
                tenant_id: tid,
                plan_id: String::from("plan-proj-scrub"),
                actions: vec![PlanAction {
                    action_id: String::from("sentinel-proj-act-6a1f"),
                    target: String::from("host-proj"),
                    kind: ActionKind::Observe,
                    priority: 1,
                    extra_fields: action_extra,
                }],
                extra_fields: BTreeMap::new(),
            })
            .map_err(|_| ExecutionError::Validation("failed to compile projection test plan"))?;
            struct StaticObsClassifier;
            impl ActionImpactClassifier for StaticObsClassifier {
                fn classify_action(
                    &self,
                    _action: &PlanAction,
                ) -> Result<ImpactClass, munio_approver_verify::error::ApproverError>
                {
                    Ok(ImpactClass::Observe)
                }
            }
            let (matched, approved) = project_verified_plan_actions(
                &plan,
                "sentinel-proj-act-6a1f",
                "host-proj",
                &StaticObsClassifier,
            )?;
            drop(matched);
            drop(approved);
            drop(binding);
        }
        assert!(
            TEST_SCRUBBED_PROJECTED_ACTION.load(core::sync::atomic::Ordering::Relaxed)
                >= before_proj + 3
        );
        assert!(
            TEST_SCRUBBED_BINDING_HOST.load(core::sync::atomic::Ordering::Relaxed)
                >= before_host + 3
        );
        assert!(
            TEST_SCRUBBED_BINDING_EXC.load(core::sync::atomic::Ordering::Relaxed) >= before_exc + 3
        );
        assert!(
            TEST_SCRUBBED_BINDING_LEG.load(core::sync::atomic::Ordering::Relaxed) >= before_leg + 3
        );
        assert_eq!(
            TEST_NONZERO_AFTER_ZEROIZE.load(core::sync::atomic::Ordering::Relaxed),
            0
        );
        Ok(())
    }

    #[test]
    fn scrubbing_mcj1_sink_scrubs_parser_allocations_on_all_error_paths() {
        use core::sync::atomic::Ordering;
        use munio_contracts::mcj1::{MCJ1_MAX_DEPTH, MCJ1_MAX_NODES, MCJ1_MAX_STRING_BYTES};

        // 1. Trailing data after valid root object scrubs all parsed strings on Drop.
        let before = TEST_SCRUBBED_PARSER_ERR.load(Ordering::Relaxed);
        let trailing = r#"{"secret":"sentinel-parser-err-5e1c"} trailing"#;
        assert!(matches!(
            parse_scrubbing_compiled_plan(trailing.as_bytes()),
            Err(ExecutionError::Validation(
                "sealed decrypted plan bytes are not valid canonical MCJ-1"
            ))
        ));
        assert!(TEST_SCRUBBED_PARSER_ERR.load(Ordering::Relaxed) > before);

        // 2. Duplicate key scrubs BOTH the original entry and the duplicate key/value AND returns
        //    an empty duplicate-key diagnostic string (zero plaintext leaked in the error).
        let before_dup = TEST_SCRUBBED_DUP_KEY.load(Ordering::Relaxed);
        let dup_json = r#"{"sentinel-dup-key-6d2b":"v1","sentinel-dup-key-6d2b":"v2"}"#;
        let mut sink = ScrubbingMcj1Sink;
        let dup_err = parse_with_sink(dup_json, &mut sink);
        assert!(matches!(
            dup_err,
            Err(Mcj1Error::DuplicateKey(ref key)) if key.is_empty()
        ));
        assert!(TEST_SCRUBBED_DUP_KEY.load(Ordering::Relaxed) >= before_dup + 2);

        // 3. Invalid escape inside string scrubs the partially decoded string buffer.
        let before = TEST_SCRUBBED_PARSER_ERR.load(Ordering::Relaxed);
        let bad_escape = r#"{"k":"sentinel-parser-err-5e1c\q"}"#;
        assert!(parse_scrubbing_compiled_plan(bad_escape.as_bytes()).is_err());
        assert!(TEST_SCRUBBED_PARSER_ERR.load(Ordering::Relaxed) > before);

        // 4. Unescaped control character inside string scrubs the partial string buffer.
        let before = TEST_SCRUBBED_PARSER_ERR.load(Ordering::Relaxed);
        let ctrl = "{\"k\":\"sentinel-parser-err-5e1c\x01\"}";
        assert!(parse_scrubbing_compiled_plan(ctrl.as_bytes()).is_err());
        assert!(TEST_SCRUBBED_PARSER_ERR.load(Ordering::Relaxed) > before);

        // 5. Truncated string scrubs the partial string buffer.
        let before = TEST_SCRUBBED_PARSER_ERR.load(Ordering::Relaxed);
        let trunc_str = r#"{"k":"sentinel-parser-err-5e1c"#;
        assert!(parse_scrubbing_compiled_plan(trunc_str.as_bytes()).is_err());
        assert!(TEST_SCRUBBED_PARSER_ERR.load(Ordering::Relaxed) > before);

        // 6. Missing colon after object key scrubs the pending key held in the parser frame.
        let before_pend = TEST_SCRUBBED_PENDING_KEY.load(Ordering::Relaxed);
        let missing_colon = r#"{"sentinel-pend-key-1a9f" 123}"#;
        assert!(parse_scrubbing_compiled_plan(missing_colon.as_bytes()).is_err());
        assert!(TEST_SCRUBBED_PENDING_KEY.load(Ordering::Relaxed) > before_pend);

        // 7. Truncated array/object scrubs already-parsed sibling values inside active frames.
        let before = TEST_SCRUBBED_PARSER_ERR.load(Ordering::Relaxed);
        let trunc_arr = r#"{"arr":["sentinel-parser-err-5e1c","more""#;
        assert!(parse_scrubbing_compiled_plan(trunc_arr.as_bytes()).is_err());
        assert!(TEST_SCRUBBED_PARSER_ERR.load(Ordering::Relaxed) > before);

        // 8. Depth limit exceeded scrubs previously parsed strings in outer frames.
        let before = TEST_SCRUBBED_PARSER_ERR.load(Ordering::Relaxed);
        let mut deep = String::from(r#"{"keep":"sentinel-parser-err-5e1c","deep":"#);
        for _ in 0..=MCJ1_MAX_DEPTH {
            deep.push('[');
        }
        assert!(parse_scrubbing_compiled_plan(deep.as_bytes()).is_err());
        assert!(TEST_SCRUBBED_PARSER_ERR.load(Ordering::Relaxed) > before);

        // 9. Node budget exceeded scrubs earlier strings in active frames.
        let before = TEST_SCRUBBED_PARSER_ERR.load(Ordering::Relaxed);
        let mut many_nodes = String::from(r#"["sentinel-parser-err-5e1c""#);
        for _ in 0..=MCJ1_MAX_NODES {
            many_nodes.push_str(",0");
        }
        many_nodes.push(']');
        assert!(parse_scrubbing_compiled_plan(many_nodes.as_bytes()).is_err());
        assert!(TEST_SCRUBBED_PARSER_ERR.load(Ordering::Relaxed) > before);

        // 10. String byte budget exceeded scrubs earlier strings and the partial offending string.
        let before = TEST_SCRUBBED_PARSER_ERR.load(Ordering::Relaxed);
        let mut over_budget = String::from(r#"["sentinel-parser-err-5e1c",""#);
        over_budget.extend(core::iter::repeat_n('a', MCJ1_MAX_STRING_BYTES));
        over_budget.push_str("\"]");
        assert!(parse_scrubbing_compiled_plan(over_budget.as_bytes()).is_err());
        assert!(TEST_SCRUBBED_PARSER_ERR.load(Ordering::Relaxed) > before);

        // 11. Defensive scrub-on-grow in ScrubbingString scrubs the superseded buffer when capacity
        //     is exceeded.
        let before_grow = TEST_SCRUBBED_GROW_STR.load(Ordering::Relaxed);
        {
            let mut s = ScrubbingString::with_capacity(4);
            for ch in "sentinel-grow-str-8c4d-extra-bytes-to-force-reallocation".chars() {
                s.push(ch);
            }
            assert!(TEST_SCRUBBED_GROW_STR.load(Ordering::Relaxed) > before_grow);
            drop(s);
        }
        assert!(TEST_SCRUBBED_GROW_STR.load(Ordering::Relaxed) >= before_grow + 2);

        // 12. Defensive growth in ScrubbingArray preserves every item and scrubs all items on drop.
        let before = TEST_SCRUBBED_PARSER_ERR.load(Ordering::Relaxed);
        let mut arr_json = String::from("[");
        for i in 0..10usize {
            if i > 0 {
                arr_json.push(',');
            }
            arr_json.push_str("\"sentinel-parser-err-5e1c\"");
        }
        arr_json.push(']');
        let mut arr_sink = ScrubbingMcj1Sink;
        let parsed = parse_with_sink(&arr_json, &mut arr_sink);
        assert!(parsed.is_ok());
        drop(parsed);
        assert!(TEST_SCRUBBED_PARSER_ERR.load(Ordering::Relaxed) >= before + 10);

        assert_eq!(TEST_NONZERO_AFTER_ZEROIZE.load(Ordering::Relaxed), 0);
        assert!(SCRUBBED_STRING_DROPS.load(Ordering::Relaxed) > 0);
    }

    #[test]
    fn scrubbing_primitives_exact_capacity_equality_and_array_ops() {
        // Exact capacity boundary: pushing up to capacity does not reallocate; exceeding grows.
        let mut exact = ScrubbingString::with_capacity(4);
        assert_eq!(exact.capacity(), 4);
        exact.push('a');
        assert_eq!(exact.capacity(), 4);
        exact.push('b');
        exact.push('c');
        exact.push('d');
        assert_eq!(exact.capacity(), 4);
        assert_eq!(exact.as_str(), "abcd");
        exact.push('e');
        assert!(exact.capacity() >= 16);
        assert_eq!(exact.as_str(), "abcde");

        // PartialEq distinguishes equal vs unequal ScrubbingString values.
        let mut same = ScrubbingString::with_capacity(5);
        for ch in "abcde".chars() {
            same.push(ch);
        }
        let mut diff = ScrubbingString::with_capacity(5);
        for ch in "abcfg".chars() {
            diff.push(ch);
        }
        assert!(exact == same);
        assert!(exact != diff);

        // ScrubbingArray::is_empty, len, reverse, and pop preserve element order.
        let mut arr = ScrubbingArray::new();
        assert!(arr.is_empty());
        assert_eq!(arr.len(), 0);
        arr.push(ScrubbingNode::Int(10));
        arr.push(ScrubbingNode::Int(20));
        assert!(!arr.is_empty());
        assert_eq!(arr.len(), 2);
        arr.reverse();
        assert!(matches!(arr.pop(), Some(ScrubbingNode::Int(10))));
        assert!(matches!(arr.pop(), Some(ScrubbingNode::Int(20))));
        assert!(arr.is_empty());
        assert_eq!(arr.len(), 0);
    }
}
