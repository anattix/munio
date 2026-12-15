//! Short-lived transport PKI issuance policies, strict SPIFFE X.509-SVID validation, CSR
//! proof-of-possession verification, issued X.509 v3 leaf verification, and bounded session
//! revalidation.

use core::fmt;
use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use munio_contracts::digest::Sha256Digest;
use munio_contracts::ids::TenantId;
use munio_crypto::digest::try_sha256;
use munio_crypto::roles::SignatureVerifier;

use crate::codec::{
    OID_ED25519, OID_ML_DSA_65, OID_ML_DSA_87, ParsedX509CaCert, ParsedX509Cert, decode_pem,
    encode_pem, normalize_serial_hex, parse_pkcs10_csr, parse_x509_v3_ca_cert, parse_x509_v3_cert,
    validate_der_x509_name_der,
};
use crate::error::SecretsError;

/// Maximum admitted leaf certificate TTL (`24` hours).
pub const MAX_LEAF_TTL_SECS: u64 = 86_400;

/// Maximum admitted byte length of a complete SPIFFE ID URI (`spiffe://<trust-domain>/<path>`).
pub const MAX_SPIFFE_ID_LEN: usize = 2048;

/// Default bounded `notBefore` backdate tolerance (`60` seconds) accommodating OpenBao 2.2.0's
/// default 30-second `not_before_duration` clock-skew backdate while still bounding total leaf
/// lifetime within [`PkiIssuancePolicy::max_leaf_ttl_secs`].
pub const DEFAULT_MAX_NOT_BEFORE_BACKDATE_SECS: u64 = 60;

/// Default maximum permitted wall-clock delay (`30` seconds) between sending a CSR signing request
/// and receiving the signed certificate response.
pub const DEFAULT_MAX_SIGNING_DELAY_SECS: u64 = 30;

/// Default bounded forward clock-skew tolerance (`5` seconds) when comparing a CA-stamped
/// `notBefore` or `notAfter` against the local trusted clock.
pub const DEFAULT_MAX_FUTURE_CLOCK_SKEW_SECS: u64 = 5;

/// Failure category returned by the shared X.509 leaf-to-CA chain validator so PKI issuance
/// and SPIFFE authentication preserve their domain-specific [`SecretsError`] variants while
/// enforcing identical cryptographic and structural chain rules.
pub(crate) enum X509ChainError {
    /// A CA certificate in the chain is not valid across the requested verification window.
    Expired(&'static str),
    /// A structural, policy, algorithm-match, key-uniqueness, validity-nesting, path-length, or
    /// cryptographic signature invariant failed.
    Invalid(&'static str),
}

/// Shared strict X.509 v3 certificate-chain validator used by both
/// [`PkiIssuancePolicy::verify_issued_certificate`] and SPIFFE X.509-SVID workload authentication.
///
/// Enforces across every link (`leaf -> issuing_ca -> ... -> top_ca`):
/// - CA validity across `[validity_window_start_secs, validity_window_end_secs]`
/// - Issuer/subject DN linkage and AuthorityKeyIdentifier/SubjectKeyIdentifier key-id linkage
///   whenever both extensions are present on a link (including self-signed root self-linkage)
/// - Distinct SubjectPublicKeyInfo across every child/issuer link (forbidding key reuse)
/// - Policy-allowed signature algorithms
/// - Child signature algorithm matching issuer SPKI algorithm (and self-signed root self-match)
/// - Cryptographic signature verification via `verifier`
/// - Strict child-within-issuer validity nesting (`child.not_before >= issuer.not_before` and
///   `child.not_after <= issuer.not_after`) and positive leaf validity window
/// - `BasicConstraints pathLenConstraint` enforcement on every parent CA
/// - Mandatory self-signed root verification when `require_self_signed_root` is `true` (and
///   whenever `top_ca` is self-issued)
pub(crate) fn verify_x509_chain(
    leaf: &ParsedX509Cert<'_>,
    parsed_chain: &[ParsedX509CaCert<'_>],
    allowed_signature_algorithms: &BTreeSet<PkiSignatureAlgorithm>,
    require_self_signed_root: bool,
    validity_window_start_secs: u64,
    validity_window_end_secs: u64,
    verifier: &dyn SignatureVerifier,
) -> Result<(), X509ChainError> {
    let Some(issuing_ca) = parsed_chain.first() else {
        return Err(X509ChainError::Invalid("CA chain must not be empty"));
    };
    let window_start = i64::try_from(validity_window_start_secs)
        .map_err(|_| X509ChainError::Invalid("verification window start exceeds signed range"))?;
    let window_end = i64::try_from(validity_window_end_secs)
        .map_err(|_| X509ChainError::Invalid("verification window end exceeds signed range"))?;

    for ca in parsed_chain {
        // RFC 5280 §4.1.2.5: certificate validity intervals are inclusive at both `notBefore`
        // and `notAfter`.
        if window_start < ca.not_before_secs || window_end > ca.not_after_secs {
            return Err(X509ChainError::Expired(
                "CA chain certificate is not valid across the verification window",
            ));
        }
        if !ca.eku_constraint.permits(&leaf.ekus) {
            return Err(X509ChainError::Invalid(
                "CA chain certificate extKeyUsage does not permit leaf certificate EKUs",
            ));
        }
    }

    for i in 0..parsed_chain.len() {
        for j in (i + 1)..parsed_chain.len() {
            if parsed_chain[i].spki_der == parsed_chain[j].spki_der {
                return Err(X509ChainError::Invalid(
                    "CA chain certificates must not reuse identical SubjectPublicKeyInfo",
                ));
            }
        }
    }

    for i in 1..parsed_chain.len() {
        let child = &parsed_chain[i - 1];
        let issuer = &parsed_chain[i];
        if child.issuer_der != issuer.subject_der {
            return Err(X509ChainError::Invalid(
                "CA chain certificate issuer DN does not match parent subject DN",
            ));
        }
        // RFC 5280 §4.2.1.2 / §6.1 policy: this explicit-chain validator always verifies ordered
        // DN linkage and cryptographic signatures across every certificate link regardless of
        // optional SKI/AKI extension presence; whenever both AKI and SKI are present, exact
        // key-identifier equality is additionally enforced.
        if let (Some(child_aki), Some(issuer_ski)) = (
            child.authority_key_identifier,
            issuer.subject_key_identifier,
        ) && child_aki != issuer_ski
        {
            return Err(X509ChainError::Invalid(
                "CA chain certificate AuthorityKeyIdentifier does not match parent SubjectKeyIdentifier",
            ));
        }
        if !allowed_signature_algorithms.contains(&child.signature_algorithm) {
            return Err(X509ChainError::Invalid(
                "CA chain certificate signature algorithm is not permitted by policy",
            ));
        }
        if child.signature_algorithm != issuer.spki_algorithm {
            return Err(X509ChainError::Invalid(
                "CA chain certificate signature algorithm does not match parent CA key algorithm",
            ));
        }
        if !verifier.verify_component(
            child.signature_algorithm.as_str(),
            issuer.public_key_bytes,
            child.tbs_der,
            child.signature_algorithm.x509_signature_context(),
            child.signature_bytes,
        ) {
            return Err(X509ChainError::Invalid(
                "CA chain certificate cryptographic signature verification failed",
            ));
        }
        if child.not_before_secs < issuer.not_before_secs
            || child.not_after_secs > issuer.not_after_secs
        {
            return Err(X509ChainError::Invalid(
                "CA chain certificate validity extends outside parent CA validity",
            ));
        }
        if let Some(max_intermediates) = issuer.path_len_constraint {
            // RFC 5280 §4.2.1.9 / §6.1.4(l): `pathLenConstraint` bounds the number of
            // non-self-issued intermediate CA certificates following `issuer` in the path
            // (`parsed_chain[..i]`); self-issued CA rollover certificates do not consume depth.
            let non_self_issued_intermediates = parsed_chain[..i]
                .iter()
                .filter(|intermediate| intermediate.issuer_der != intermediate.subject_der)
                .count();
            let intermediate_count =
                u32::try_from(non_self_issued_intermediates).unwrap_or(u32::MAX);
            if intermediate_count > max_intermediates {
                return Err(X509ChainError::Invalid(
                    "CA chain exceeds parent CA BasicConstraints pathLenConstraint",
                ));
            }
        }
    }

    if let Some(top) = parsed_chain.last() {
        if top.issuer_der == top.subject_der {
            if let (Some(top_aki), Some(top_ski)) =
                (top.authority_key_identifier, top.subject_key_identifier)
                && top_aki != top_ski
            {
                return Err(X509ChainError::Invalid(
                    "self-signed root CA AuthorityKeyIdentifier does not match its SubjectKeyIdentifier",
                ));
            }
            if !allowed_signature_algorithms.contains(&top.signature_algorithm) {
                return Err(X509ChainError::Invalid(
                    "self-signed root CA signature algorithm is not permitted by policy",
                ));
            }
            if top.signature_algorithm != top.spki_algorithm {
                return Err(X509ChainError::Invalid(
                    "self-signed root CA signature algorithm does not match its public key algorithm",
                ));
            }
            if !verifier.verify_component(
                top.signature_algorithm.as_str(),
                top.public_key_bytes,
                top.tbs_der,
                top.signature_algorithm.x509_signature_context(),
                top.signature_bytes,
            ) {
                return Err(X509ChainError::Invalid(
                    "self-signed root CA signature verification failed",
                ));
            }
        } else if require_self_signed_root {
            return Err(X509ChainError::Invalid(
                "CA chain trust anchor root must be self-issued",
            ));
        }
    }

    if leaf.issuer_der != issuing_ca.subject_der {
        return Err(X509ChainError::Invalid(
            "leaf certificate issuer DN does not match issuing CA subject DN",
        ));
    }
    if let (Some(leaf_aki), Some(issuer_ski)) = (
        leaf.authority_key_identifier,
        issuing_ca.subject_key_identifier,
    ) && leaf_aki != issuer_ski
    {
        return Err(X509ChainError::Invalid(
            "leaf certificate AuthorityKeyIdentifier does not match issuing CA SubjectKeyIdentifier",
        ));
    }
    if parsed_chain.iter().any(|ca| ca.spki_der == leaf.spki_der) {
        return Err(X509ChainError::Invalid(
            "leaf certificate must not reuse any CA public key in the chain",
        ));
    }
    if !allowed_signature_algorithms.contains(&leaf.signature_algorithm) {
        return Err(X509ChainError::Invalid(
            "leaf certificate signature algorithm is not permitted by policy",
        ));
    }
    if !allowed_signature_algorithms.contains(&leaf.spki_algorithm) {
        return Err(X509ChainError::Invalid(
            "leaf certificate public key algorithm is not permitted by policy",
        ));
    }
    if leaf.signature_algorithm != issuing_ca.spki_algorithm {
        return Err(X509ChainError::Invalid(
            "leaf certificate signature algorithm does not match issuing CA key algorithm",
        ));
    }
    if !verifier.verify_component(
        leaf.signature_algorithm.as_str(),
        issuing_ca.public_key_bytes,
        leaf.tbs_der,
        leaf.signature_algorithm.x509_signature_context(),
        leaf.signature_bytes,
    ) {
        return Err(X509ChainError::Invalid(
            "leaf certificate signature verification against issuing CA failed",
        ));
    }
    if leaf.not_after_secs <= leaf.not_before_secs {
        return Err(X509ChainError::Invalid(
            "leaf certificate validity window is inverted or zero",
        ));
    }
    if leaf.not_before_secs < issuing_ca.not_before_secs
        || leaf.not_after_secs > issuing_ca.not_after_secs
    {
        return Err(X509ChainError::Invalid(
            "leaf certificate validity window extends outside issuing CA validity",
        ));
    }

    Ok(())
}

/// Trusted local timing window bracketing a PKI signing round-trip (`[request_sent_at_secs,
/// response_received_at_secs]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IssuanceTimingWindow {
    /// Trusted local Unix timestamp captured immediately before dispatching the signing request.
    pub request_sent_at_secs: u64,
    /// Trusted local Unix timestamp captured immediately after receiving the signed certificate.
    pub response_received_at_secs: u64,
}

impl IssuanceTimingWindow {
    /// Construct a validated monotonic issuance timing window.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::PkiConstraintViolation`] if `response_received_at_secs <
    /// request_sent_at_secs`.
    pub const fn new(
        request_sent_at_secs: u64,
        response_received_at_secs: u64,
    ) -> Result<Self, SecretsError> {
        if response_received_at_secs < request_sent_at_secs {
            return Err(SecretsError::PkiConstraintViolation(
                "PKI issuance timing window is inverted",
            ));
        }
        Ok(Self {
            request_sent_at_secs,
            response_received_at_secs,
        })
    }

    /// Construct a zero-latency timing window at `now_secs`.
    #[must_use]
    pub const fn exact(now_secs: u64) -> Self {
        Self {
            request_sent_at_secs: now_secs,
            response_received_at_secs: now_secs,
        }
    }

    /// Observed round-trip elapsed time in seconds.
    #[must_use]
    pub const fn elapsed_secs(self) -> u64 {
        self.response_received_at_secs
            .saturating_sub(self.request_sent_at_secs)
    }
}

/// Maximum admitted authenticated session lifetime before mandatory revalidation (`1` hour).
pub const MAX_SESSION_LIFETIME_SECS: u64 = 3_600;

/// Maximum admitted CA certificates in an issued `ca_chain` response.
/// Maximum admitted CA chain length (`8` certificates) for transport PKI issuance.
pub(crate) const MAX_CA_CHAIN_LEN: usize = 8;

/// Closed registry of signature algorithms permitted for PKCS#10 CSR proof-of-possession and
/// X.509 v3 transport leaf/issuing-CA verification.
///
/// Identifiers map to the canonical lowercase algorithm names consumed by `munio-crypto`'s
/// [`SignatureVerifier`] contract rather than raw OID strings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PkiSignatureAlgorithm {
    /// Ed25519 (`1.3.101.112`, RFC 8410).
    Ed25519,
    /// ML-DSA-65 (`2.16.840.1.101.3.4.3.18`, FIPS 204).
    MlDsa65,
    /// ML-DSA-87 (`2.16.840.1.101.3.4.3.19`, FIPS 204).
    MlDsa87,
}

impl PkiSignatureAlgorithm {
    /// Signature context passed to [`SignatureVerifier::verify_component`] for X.509 / PKCS#10
    /// DER, JOSE compact JWS, and SPIFFE proof-of-possession verification.
    ///
    /// FIPS 204 / RFC 9881 pure ML-DSA signatures require the explicit empty context
    /// (`Some(&[])`), whereas pure Ed25519 (RFC 8410 / RFC 8037) has no context string (`None`).
    #[must_use]
    pub const fn x509_signature_context(self) -> Option<&'static [u8]> {
        match self {
            Self::Ed25519 => None,
            Self::MlDsa65 | Self::MlDsa87 => Some(&[]),
        }
    }

    /// Canonical lowercase algorithm identifier expected by [`SignatureVerifier::verify_component`].
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ed25519 => "ed25519",
            Self::MlDsa65 => "ml-dsa-65",
            Self::MlDsa87 => "ml-dsa-87",
        }
    }

    /// Canonical DER OID content octets for this signature algorithm.
    #[must_use]
    pub const fn oid_der(self) -> &'static [u8] {
        match self {
            Self::Ed25519 => OID_ED25519,
            Self::MlDsa65 => OID_ML_DSA_65,
            Self::MlDsa87 => OID_ML_DSA_87,
        }
    }

    /// Canonical raw public-key byte length for this signature algorithm (RFC 8410 / FIPS 204).
    #[must_use]
    pub const fn public_key_len(self) -> usize {
        match self {
            Self::Ed25519 => 32,
            Self::MlDsa65 => 1_952,
            Self::MlDsa87 => 2_592,
        }
    }

    /// Canonical raw signature byte length for this signature algorithm (RFC 8410 / FIPS 204).
    #[must_use]
    pub const fn signature_len(self) -> usize {
        match self {
            Self::Ed25519 => 64,
            Self::MlDsa65 => 3_309,
            Self::MlDsa87 => 4_627,
        }
    }

    /// Standard policy allowlist covering Ed25519 and FIPS 204 ML-DSA-65/87.
    #[must_use]
    pub fn default_allowed() -> BTreeSet<Self> {
        BTreeSet::from([Self::Ed25519, Self::MlDsa65, Self::MlDsa87])
    }

    pub(crate) fn from_oid_der(oid: &[u8]) -> Result<Self, SecretsError> {
        if oid == OID_ED25519 {
            Ok(Self::Ed25519)
        } else if oid == OID_ML_DSA_65 {
            Ok(Self::MlDsa65)
        } else if oid == OID_ML_DSA_87 {
            Ok(Self::MlDsa87)
        } else {
            Err(SecretsError::PkiConstraintViolation(
                "unsupported X.509 or PKCS#10 signature algorithm OID",
            ))
        }
    }
}

/// Closed registry of Extended Key Usages permitted on delivery-scoped transport leaf certificates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CertEku {
    /// mTLS client authentication.
    ClientAuth,
    /// mTLS server authentication.
    ServerAuth,
}

impl CertEku {
    /// Canonical lowercase wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ClientAuth => "client-auth",
            Self::ServerAuth => "server-auth",
        }
    }
}

/// Validated SPIFFE X.509-SVID URI split into trust domain and normalized workload path.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ParsedSpiffeId {
    trust_domain: String,
    path: String,
}

impl ParsedSpiffeId {
    /// Strictly parse a canonical `spiffe://<trust-domain>/<path>` workload identity URI.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::PkiConstraintViolation`] on any malformed scheme, trust domain,
    /// traversal segment, or disallowed character.
    pub fn parse(raw: &str) -> Result<Self, SecretsError> {
        if raw.len() > MAX_SPIFFE_ID_LEN {
            return Err(SecretsError::PkiConstraintViolation(
                "SPIFFE URI exceeds 2048-byte maximum length",
            ));
        }
        let Some(rest) = raw.strip_prefix("spiffe://") else {
            return Err(SecretsError::PkiConstraintViolation(
                "SPIFFE URI must start with spiffe://",
            ));
        };
        let Some(slash_idx) = rest.find('/') else {
            return Err(SecretsError::PkiConstraintViolation(
                "SPIFFE URI must include a workload path",
            ));
        };
        let (domain, path) = rest.split_at(slash_idx);
        validate_trust_domain(domain)?;
        validate_spiffe_path(path)?;
        Ok(Self {
            trust_domain: String::from(domain),
            path: String::from(path),
        })
    }

    /// SPIFFE trust domain component.
    #[must_use]
    pub fn trust_domain(&self) -> &str {
        &self.trust_domain
    }

    /// Leading-slash normalized workload path.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }
}

impl fmt::Display for ParsedSpiffeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "spiffe://{}{}", self.trust_domain, self.path)
    }
}

fn validate_trust_domain(domain: &str) -> Result<(), SecretsError> {
    if domain.is_empty()
        || domain.len() > 255
        || domain.starts_with('.')
        || domain.ends_with('.')
        || domain.starts_with('-')
        || domain.ends_with('-')
        || domain.contains("..")
        || !domain.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'_')
        })
    {
        return Err(SecretsError::PkiConstraintViolation(
            "SPIFFE trust domain is malformed",
        ));
    }
    Ok(())
}

pub(crate) fn validate_spiffe_path(path: &str) -> Result<(), SecretsError> {
    let Some(stripped) = path.strip_prefix('/') else {
        return Err(SecretsError::PkiConstraintViolation(
            "SPIFFE path must begin with /",
        ));
    };
    if stripped.is_empty() || path.len() > MAX_SPIFFE_ID_LEN {
        return Err(SecretsError::PkiConstraintViolation(
            "SPIFFE path must be non-empty and bounded",
        ));
    }
    for segment in stripped.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(SecretsError::PkiConstraintViolation(
                "SPIFFE path contains empty or traversal segment",
            ));
        }
        if !segment
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(SecretsError::PkiConstraintViolation(
                "SPIFFE path contains disallowed characters",
            ));
        }
    }
    Ok(())
}

/// Strictly parse and authorize a SPIFFE X.509-SVID URI against an expected trust domain and
/// segment-boundary path prefix allowlist.
///
/// # Errors
///
/// Returns [`SecretsError::PkiConstraintViolation`] on any malformed URI, mismatched trust domain,
/// or unauthorized path prefix.
pub fn validate_x509_svid_claim(
    spiffe_uri: &str,
    expected_trust_domain: &str,
    allowed_prefixes: &BTreeSet<String>,
) -> Result<ParsedSpiffeId, SecretsError> {
    validate_trust_domain(expected_trust_domain)?;
    let parsed = ParsedSpiffeId::parse(spiffe_uri)?;
    if parsed.trust_domain() != expected_trust_domain {
        return Err(SecretsError::PkiConstraintViolation(
            "SPIFFE trust domain does not match policy trust domain",
        ));
    }
    let prefix_ok = allowed_prefixes.iter().any(|prefix| {
        parsed.path() == prefix
            || parsed
                .path()
                .strip_prefix(prefix.as_str())
                .is_some_and(|tail| tail.starts_with('/'))
    });
    if !prefix_ok {
        return Err(SecretsError::PkiConstraintViolation(
            "SPIFFE path is not authorized by PKI issuance policy",
        ));
    }
    Ok(parsed)
}

/// Subject Distinguished Name policy enforced on both submitted PKCS#10 CSRs and issued X.509 v3
/// leaf certificates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PkiSubjectPolicy {
    /// Require an empty X.509 `Name` (`SEQUENCE {}`) per the SPIFFE X.509-SVID profile so identity
    /// is carried exclusively in the critical URI SAN without arbitrary Common Names.
    RequireEmpty,
    /// Require exact byte-for-byte DER match against a policy-validated non-empty X.509 `Name`
    /// template (`SEQUENCE OF RelativeDistinguishedName`).
    ExactDer(Vec<u8>),
}

impl PkiSubjectPolicy {
    /// Validate this subject policy configuration fail-closed.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::PkiConstraintViolation`] if an [`Self::ExactDer`] template is empty
    /// or not a canonical DER-encoded X.509 `Name`.
    pub fn validate(&self) -> Result<(), SecretsError> {
        match self {
            Self::RequireEmpty => Ok(()),
            Self::ExactDer(der) => validate_der_x509_name_der(der, false),
        }
    }

    pub(crate) fn matches(&self, subject_der: &[u8]) -> bool {
        match self {
            Self::RequireEmpty => subject_der == [0x30, 0x00],
            Self::ExactDer(expected) => {
                subject_der != [0x30, 0x00] && subject_der == expected.as_slice()
            }
        }
    }
}

/// Cryptographically parsed and policy-validated PKCS#10 CSR produced exclusively by
/// [`PkiIssuancePolicy::validate_csr`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedPkiCsr {
    spiffe_id: ParsedSpiffeId,
    subject_der: Vec<u8>,
    ekus: BTreeSet<CertEku>,
    spki_der: Vec<u8>,
    csr_pem: String,
}

impl ValidatedPkiCsr {
    /// Verified SPIFFE X.509-SVID parsed from the CSR's `SubjectAlternativeName` extension.
    #[must_use]
    pub const fn spiffe_id(&self) -> &ParsedSpiffeId {
        &self.spiffe_id
    }

    /// Verified DER X.509 `Name` subject extracted from the CSR.
    #[must_use]
    pub fn subject_der(&self) -> &[u8] {
        &self.subject_der
    }

    /// Verified Extended Key Usages parsed from the CSR's `extKeyUsage` extension.
    #[must_use]
    pub const fn ekus(&self) -> &BTreeSet<CertEku> {
        &self.ekus
    }

    /// Verified DER `SubjectPublicKeyInfo` extracted from the CSR.
    #[must_use]
    pub fn spki_der(&self) -> &[u8] {
        &self.spki_der
    }

    /// Canonical PEM-encoded PKCS#10 CSR forwarded to OpenBao's `sign/<role>` endpoint.
    #[must_use]
    pub fn csr_pem(&self) -> &str {
        &self.csr_pem
    }
}

/// Structurally parse a DER PKCS#10 CSR (enforcing pre-allocation size caps and strict DER
/// extension rules) and extract its canonical [`ParsedSpiffeId`] **before** invoking expensive
/// proof-of-possession signature verification or backend network calls.
pub(crate) fn extract_csr_spiffe_id_structural(
    csr_der_bytes: &[u8],
) -> Result<ParsedSpiffeId, SecretsError> {
    if csr_der_bytes.is_empty() {
        return Err(SecretsError::PkiConstraintViolation(
            "CSR DER payload must not be empty",
        ));
    }
    let parsed = parse_pkcs10_csr(csr_der_bytes)?;
    ParsedSpiffeId::parse(&parsed.uri_san)
}

/// Fail-closed issuance policy for short-lived transport leaf certificates.
///
/// CA certificates are unconditionally forbidden, private keys must be proved via CSR
/// proof-of-possession signature verification (server-side key generation is structurally
/// unrepresentable), both `serverAuth` and `clientAuth` EKUs are required for SPIFFE X.509-SVID
/// compatibility, and leaf TTL is capped at 24 hours.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PkiIssuancePolicy {
    trust_domain: String,
    allowed_spiffe_path_prefixes: BTreeSet<String>,
    allowed_ekus: BTreeSet<CertEku>,
    allowed_signature_algorithms: BTreeSet<PkiSignatureAlgorithm>,
    subject_policy: PkiSubjectPolicy,
    max_leaf_ttl_secs: u64,
    max_not_before_backdate_secs: u64,
    max_signing_delay_secs: u64,
    max_future_clock_skew_secs: u64,
}

impl PkiIssuancePolicy {
    /// Construct and validate a transport PKI issuance policy.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::PkiConstraintViolation`] if trust domain, path prefixes, EKU
    /// allowlist, signature algorithm allowlist, or TTL ceiling fail validation.
    pub fn new(
        trust_domain: impl Into<String>,
        allowed_spiffe_path_prefixes: BTreeSet<String>,
        allowed_ekus: BTreeSet<CertEku>,
        allowed_signature_algorithms: BTreeSet<PkiSignatureAlgorithm>,
        max_leaf_ttl_secs: u64,
    ) -> Result<Self, SecretsError> {
        let trust_domain = trust_domain.into();
        validate_trust_domain(&trust_domain)?;
        if allowed_spiffe_path_prefixes.is_empty() {
            return Err(SecretsError::PkiConstraintViolation(
                "PKI policy requires at least one allowed SPIFFE path prefix",
            ));
        }
        for prefix in &allowed_spiffe_path_prefixes {
            validate_spiffe_path(prefix)?;
        }
        if !allowed_ekus.contains(&CertEku::ServerAuth)
            || !allowed_ekus.contains(&CertEku::ClientAuth)
        {
            return Err(SecretsError::PkiConstraintViolation(
                "SPIFFE X.509-SVID PKI policy must allow both serverAuth and clientAuth EKUs",
            ));
        }
        if allowed_signature_algorithms.is_empty() {
            return Err(SecretsError::PkiConstraintViolation(
                "PKI policy requires at least one allowed signature algorithm",
            ));
        }
        if max_leaf_ttl_secs == 0 || max_leaf_ttl_secs > MAX_LEAF_TTL_SECS {
            return Err(SecretsError::PkiConstraintViolation(
                "PKI max_leaf_ttl_secs must be within 1..=86400 seconds",
            ));
        }
        let max_not_before_backdate_secs =
            DEFAULT_MAX_NOT_BEFORE_BACKDATE_SECS.min(max_leaf_ttl_secs - 1);
        let max_signing_delay_secs = DEFAULT_MAX_SIGNING_DELAY_SECS.min(max_leaf_ttl_secs - 1);
        let max_future_clock_skew_secs =
            DEFAULT_MAX_FUTURE_CLOCK_SKEW_SECS.min(max_leaf_ttl_secs - 1);
        Ok(Self {
            trust_domain,
            allowed_spiffe_path_prefixes,
            allowed_ekus,
            allowed_signature_algorithms,
            subject_policy: PkiSubjectPolicy::RequireEmpty,
            max_leaf_ttl_secs,
            max_not_before_backdate_secs,
            max_signing_delay_secs,
            max_future_clock_skew_secs,
        })
    }

    /// Override the X.509 Subject Distinguished Name policy enforced on both CSRs and issued leaf
    /// certificates (defaults to [`PkiSubjectPolicy::RequireEmpty`]).
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::PkiConstraintViolation`] if `subject_policy` carries a malformed or
    /// empty [`PkiSubjectPolicy::ExactDer`] template.
    pub fn with_subject_policy(
        mut self,
        subject_policy: PkiSubjectPolicy,
    ) -> Result<Self, SecretsError> {
        subject_policy.validate()?;
        self.subject_policy = subject_policy;
        Ok(self)
    }

    /// Configured X.509 Subject Distinguished Name policy.
    #[must_use]
    pub const fn subject_policy(&self) -> &PkiSubjectPolicy {
        &self.subject_policy
    }

    /// Override the bounded `notBefore` backdate tolerance in seconds.
    ///
    /// Must remain strictly smaller than [`Self::max_leaf_ttl_secs`] so backdating can never
    /// consume the entire policy leaf lifetime ceiling.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::PkiConstraintViolation`] if `max_not_before_backdate_secs >=
    /// self.max_leaf_ttl_secs()`.
    pub fn with_max_not_before_backdate_secs(
        mut self,
        max_not_before_backdate_secs: u64,
    ) -> Result<Self, SecretsError> {
        if max_not_before_backdate_secs >= self.max_leaf_ttl_secs {
            return Err(SecretsError::PkiConstraintViolation(
                "PKI max_not_before_backdate_secs must be strictly less than max_leaf_ttl_secs",
            ));
        }
        self.max_not_before_backdate_secs = max_not_before_backdate_secs;
        Ok(self)
    }

    /// Override the maximum permitted CSR signing round-trip delay in seconds.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::PkiConstraintViolation`] if `max_signing_delay_secs >=
    /// self.max_leaf_ttl_secs()`.
    pub fn with_max_signing_delay_secs(
        mut self,
        max_signing_delay_secs: u64,
    ) -> Result<Self, SecretsError> {
        if max_signing_delay_secs >= self.max_leaf_ttl_secs {
            return Err(SecretsError::PkiConstraintViolation(
                "PKI max_signing_delay_secs must be strictly less than max_leaf_ttl_secs",
            ));
        }
        self.max_signing_delay_secs = max_signing_delay_secs;
        Ok(self)
    }

    /// Override the bounded forward clock-skew tolerance in seconds.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::PkiConstraintViolation`] if `max_future_clock_skew_secs >=
    /// self.max_leaf_ttl_secs()`.
    pub fn with_max_future_clock_skew_secs(
        mut self,
        max_future_clock_skew_secs: u64,
    ) -> Result<Self, SecretsError> {
        if max_future_clock_skew_secs >= self.max_leaf_ttl_secs {
            return Err(SecretsError::PkiConstraintViolation(
                "PKI max_future_clock_skew_secs must be strictly less than max_leaf_ttl_secs",
            ));
        }
        self.max_future_clock_skew_secs = max_future_clock_skew_secs;
        Ok(self)
    }

    /// Configured SPIFFE trust domain.
    #[must_use]
    pub fn trust_domain(&self) -> &str {
        &self.trust_domain
    }

    /// Configured signature algorithm allowlist for CSR and issued leaf verification.
    #[must_use]
    pub const fn allowed_signature_algorithms(&self) -> &BTreeSet<PkiSignatureAlgorithm> {
        &self.allowed_signature_algorithms
    }

    /// Configured leaf TTL ceiling (`<= 86_400`).
    #[must_use]
    pub const fn max_leaf_ttl_secs(&self) -> u64 {
        self.max_leaf_ttl_secs
    }

    /// Configured bounded `notBefore` backdate tolerance in seconds (`< max_leaf_ttl_secs`).
    #[must_use]
    pub const fn max_not_before_backdate_secs(&self) -> u64 {
        self.max_not_before_backdate_secs
    }

    /// Configured maximum permitted signing round-trip delay in seconds (`< max_leaf_ttl_secs`).
    #[must_use]
    pub const fn max_signing_delay_secs(&self) -> u64 {
        self.max_signing_delay_secs
    }

    /// Configured bounded forward clock-skew tolerance in seconds (`< max_leaf_ttl_secs`).
    #[must_use]
    pub const fn max_future_clock_skew_secs(&self) -> u64 {
        self.max_future_clock_skew_secs
    }

    /// Parse a workload PKCS#10 DER CSR, verify its signature algorithm policy, proof-of-possession
    /// signature, and public key fingerprint, reject any CA/keyCertSign/cRLSign/non-URI
    /// SAN/unknown-critical extension, and authorize the extracted SPIFFE X.509-SVID and EKUs
    /// against this policy fail-closed.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::PkiConstraintViolation`] on any structural, cryptographic, or policy
    /// violation.
    pub fn validate_csr(
        &self,
        request: &PkiCsrRequest,
        verifier: &dyn SignatureVerifier,
    ) -> Result<ValidatedPkiCsr, SecretsError> {
        if request.tenant_id.is_nil() {
            return Err(SecretsError::PkiConstraintViolation(
                "PKI CSR tenant_id must not be nil",
            ));
        }
        if request.csr_der_bytes.is_empty() {
            return Err(SecretsError::PkiConstraintViolation(
                "CSR DER payload must not be empty",
            ));
        }
        if request.requested_ttl_secs == 0 || request.requested_ttl_secs > self.max_leaf_ttl_secs {
            return Err(SecretsError::PkiConstraintViolation(
                "requested leaf TTL exceeds policy ceiling",
            ));
        }

        let parsed = parse_pkcs10_csr(&request.csr_der_bytes)?;
        if !self.subject_policy.matches(parsed.subject_der) {
            return Err(SecretsError::PkiConstraintViolation(
                "CSR subject Distinguished Name violates PKI issuance subject policy",
            ));
        }
        if !self
            .allowed_signature_algorithms
            .contains(&parsed.signature_algorithm)
        {
            return Err(SecretsError::PkiConstraintViolation(
                "CSR signature algorithm is not permitted by PKI issuance policy",
            ));
        }
        let spki_digest = try_sha256(parsed.spki_der).map_err(|_| {
            SecretsError::PkiConstraintViolation("failed to hash CSR SubjectPublicKeyInfo")
        })?;
        if spki_digest != request.public_key_fingerprint {
            return Err(SecretsError::PkiConstraintViolation(
                "CSR SubjectPublicKeyInfo SHA-256 does not match public_key_fingerprint",
            ));
        }
        // Reject disallowed EKUs and SPIFFE policy violations BEFORE expensive signature
        // verification.
        if !parsed.ekus.contains(&CertEku::ServerAuth)
            || !parsed.ekus.contains(&CertEku::ClientAuth)
            || !parsed.ekus.is_subset(&self.allowed_ekus)
        {
            return Err(SecretsError::PkiConstraintViolation(
                "CSR Extended Key Usages must include both serverAuth and clientAuth within policy allowlist",
            ));
        }
        let spiffe_id = validate_x509_svid_claim(
            &parsed.uri_san,
            &self.trust_domain,
            &self.allowed_spiffe_path_prefixes,
        )?;
        if !verifier.verify_component(
            parsed.signature_algorithm.as_str(),
            parsed.public_key_bytes,
            parsed.tbs_der,
            parsed.signature_algorithm.x509_signature_context(),
            parsed.signature_bytes,
        ) {
            return Err(SecretsError::PkiConstraintViolation(
                "CSR proof-of-possession signature verification failed",
            ));
        }
        let csr_pem = encode_pem("CERTIFICATE REQUEST", &request.csr_der_bytes);

        Ok(ValidatedPkiCsr {
            spiffe_id,
            subject_der: parsed.subject_der.to_vec(),
            ekus: parsed.ekus,
            spki_der: parsed.spki_der.to_vec(),
            csr_pem,
        })
    }

    /// Re-validate `request` against this policy, then decode and cryptographically verify an
    /// issued X.509 v3 leaf certificate PEM and its entire `ca_chain_pem` returned by OpenBao or a
    /// Vault-compatible PKI backend against the pinned issuing CA certificate, policy ceilings,
    /// and reported response fields.
    ///
    /// Re-validating `request` internally eliminates any possibility of verifying an issued leaf
    /// against a stale [`ValidatedPkiCsr`] minted under a different policy, tenant, or request.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::PkiConstraintViolation`] if the CSR, issuing CA, CA chain links,
    /// leaf signature, SPIFFE X.509-SVID extensions, serial, validity window, or TTL bounds fail
    /// verification.
    #[expect(
        clippy::too_many_arguments,
        reason = "Explicit verification inputs bind CSR request, leaf/CA certificates, pinned CA trust anchor, verifier, and issuance timing window"
    )]
    pub fn verify_issued_leaf_certificate(
        &self,
        request: &PkiCsrRequest,
        certificate_pem: &str,
        issuing_ca_pem: &str,
        ca_chain_pem: Vec<String>,
        pinned_ca_anchor: &PinnedCaTrustAnchor,
        reported_serial: &str,
        reported_expiration_secs: Option<u64>,
        trust_bundle_epoch: u64,
        verifier: &dyn SignatureVerifier,
        timing: IssuanceTimingWindow,
    ) -> Result<IssuedLeafCertificate, SecretsError> {
        let validated_csr = self.validate_csr(request, verifier)?;
        self.verify_issued_leaf_certificate_with_validated_csr(
            request,
            &validated_csr,
            certificate_pem,
            issuing_ca_pem,
            ca_chain_pem,
            pinned_ca_anchor,
            reported_serial,
            reported_expiration_secs,
            trust_bundle_epoch,
            verifier,
            timing,
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "Internal helper shares exact verification pipeline with transport callers that already validated the exact same request under this policy"
    )]
    pub(crate) fn verify_issued_leaf_certificate_with_validated_csr(
        &self,
        request: &PkiCsrRequest,
        validated_csr: &ValidatedPkiCsr,
        certificate_pem: &str,
        issuing_ca_pem: &str,
        ca_chain_pem: Vec<String>,
        pinned_ca_anchor: &PinnedCaTrustAnchor,
        reported_serial: &str,
        reported_expiration_secs: Option<u64>,
        trust_bundle_epoch: u64,
        verifier: &dyn SignatureVerifier,
        timing: IssuanceTimingWindow,
    ) -> Result<IssuedLeafCertificate, SecretsError> {
        if timing.response_received_at_secs < timing.request_sent_at_secs {
            return Err(SecretsError::PkiConstraintViolation(
                "PKI issuance timing window is inverted",
            ));
        }
        if timing.elapsed_secs() > self.max_signing_delay_secs {
            return Err(SecretsError::PkiConstraintViolation(
                "PKI issuance round-trip delay exceeds policy ceiling",
            ));
        }
        if pinned_ca_anchor.is_all_zero() {
            return Err(SecretsError::PkiConstraintViolation(
                "pinned CA certificate SHA-256 digest must not be all-zero",
            ));
        }
        if ca_chain_pem.is_empty() || ca_chain_pem.len() > MAX_CA_CHAIN_LEN {
            return Err(SecretsError::PkiConstraintViolation(
                "issued leaf certificate CA chain must contain 1..=8 certificates",
            ));
        }

        let issuing_ca_der = decode_pem(issuing_ca_pem, "CERTIFICATE")?;
        let _ = parse_x509_v3_ca_cert(&issuing_ca_der)?;

        let mut chain_ders = Vec::with_capacity(ca_chain_pem.len());
        for chain_pem in &ca_chain_pem {
            chain_ders.push(decode_pem(chain_pem, "CERTIFICATE")?);
        }
        if chain_ders[0] != issuing_ca_der {
            return Err(SecretsError::PkiConstraintViolation(
                "CA chain must begin with the issuing CA certificate",
            ));
        }

        let require_self_signed_root = match pinned_ca_anchor {
            PinnedCaTrustAnchor::IssuingCaCertSha256(expected_digest) => {
                if chain_ders.len() != 1 {
                    return Err(SecretsError::PkiConstraintViolation(
                        "issuing-CA-pinned trust anchor forbids unauthenticated ancestor certificates in ca_chain_pem; use RootCaCertSha256 for multi-CA chains",
                    ));
                }
                let observed_digest = try_sha256(&issuing_ca_der).map_err(|_| {
                    SecretsError::PkiConstraintViolation(
                        "failed to hash issuing CA DER certificate",
                    )
                })?;
                if observed_digest != *expected_digest {
                    return Err(SecretsError::PkiConstraintViolation(
                        "issuing CA DER certificate does not match pinned trust-bundle CA digest",
                    ));
                }
                false
            }
            PinnedCaTrustAnchor::RootCaCertSha256(expected_digest) => {
                let Some(root_ca_der) = chain_ders.last() else {
                    return Err(SecretsError::PkiConstraintViolation(
                        "issued leaf certificate CA chain must not be empty",
                    ));
                };
                let observed_digest = try_sha256(root_ca_der).map_err(|_| {
                    SecretsError::PkiConstraintViolation("failed to hash root CA DER certificate")
                })?;
                if observed_digest != *expected_digest {
                    return Err(SecretsError::PkiConstraintViolation(
                        "root CA DER certificate does not match pinned trust-bundle root CA digest",
                    ));
                }
                true
            }
        };

        let mut parsed_chain = Vec::with_capacity(chain_ders.len());
        for chain_der in &chain_ders {
            parsed_chain.push(parse_x509_v3_ca_cert(chain_der)?);
        }

        let cert_der = decode_pem(certificate_pem, "CERTIFICATE")?;
        let cert = parse_x509_v3_cert(&cert_der)?;

        verify_x509_chain(
            &cert,
            &parsed_chain,
            &self.allowed_signature_algorithms,
            require_self_signed_root,
            timing.request_sent_at_secs,
            timing.response_received_at_secs,
            verifier,
        )
        .map_err(|err| match err {
            X509ChainError::Expired(msg) | X509ChainError::Invalid(msg) => {
                SecretsError::PkiConstraintViolation(msg)
            }
        })?;

        if cert.spki_der != validated_csr.spki_der() {
            return Err(SecretsError::PkiConstraintViolation(
                "issued leaf certificate public key does not match submitted CSR",
            ));
        }
        if cert.subject_der != validated_csr.subject_der()
            || !self.subject_policy.matches(cert.subject_der)
        {
            return Err(SecretsError::PkiConstraintViolation(
                "issued leaf certificate subject Distinguished Name violates submitted CSR or PKI subject policy",
            ));
        }
        let expected_uri = validated_csr.spiffe_id().to_string();
        if cert.uri_san != expected_uri {
            return Err(SecretsError::PkiConstraintViolation(
                "issued leaf certificate SPIFFE URI SAN does not match submitted CSR",
            ));
        }
        // `validate_csr` already enforces `validated_csr.ekus().is_subset(&self.allowed_ekus)`, so
        // exact equality with `validated_csr.ekus()` enforces both CSR binding and policy allowlist.
        if cert.ekus != *validated_csr.ekus() {
            return Err(SecretsError::PkiConstraintViolation(
                "issued leaf certificate EKUs do not match validated CSR and policy",
            ));
        }
        let normalized_reported_serial = normalize_serial_hex(reported_serial)?;
        if normalized_reported_serial != cert.serial_hex_lower {
            return Err(SecretsError::PkiConstraintViolation(
                "issued leaf certificate serial number does not match backend response",
            ));
        }
        let leaf_not_before_secs = u64::try_from(cert.not_before_secs).map_err(|_| {
            SecretsError::PkiConstraintViolation(
                "issued leaf certificate notBefore predates Unix epoch",
            )
        })?;
        let leaf_not_after_secs = u64::try_from(cert.not_after_secs).map_err(|_| {
            SecretsError::PkiConstraintViolation(
                "issued leaf certificate notAfter predates Unix epoch",
            )
        })?;
        if let Some(expected_exp) = reported_expiration_secs
            && expected_exp != leaf_not_after_secs
        {
            return Err(SecretsError::PkiConstraintViolation(
                "issued leaf certificate notAfter does not match backend expiration field",
            ));
        }
        if leaf_not_after_secs <= timing.response_received_at_secs {
            return Err(SecretsError::PkiConstraintViolation(
                "issued leaf certificate is already expired upon receipt",
            ));
        }
        let max_allowed_not_before = timing
            .response_received_at_secs
            .saturating_add(self.max_future_clock_skew_secs);
        if leaf_not_before_secs > max_allowed_not_before {
            return Err(SecretsError::PkiConstraintViolation(
                "issued leaf certificate notBefore exceeds bounded forward clock-skew tolerance",
            ));
        }
        if timing
            .request_sent_at_secs
            .saturating_sub(leaf_not_before_secs)
            > self.max_not_before_backdate_secs
        {
            return Err(SecretsError::PkiConstraintViolation(
                "issued leaf certificate notBefore backdate exceeds policy tolerance",
            ));
        }
        let max_allowed_not_after = timing
            .response_received_at_secs
            .saturating_add(request.requested_ttl_secs)
            .saturating_add(self.max_future_clock_skew_secs);
        if leaf_not_after_secs > max_allowed_not_after {
            return Err(SecretsError::PkiConstraintViolation(
                "issued leaf certificate expiration exceeds requested TTL from issuance window",
            ));
        }
        let lifetime = leaf_not_after_secs - leaf_not_before_secs;
        if lifetime > self.max_leaf_ttl_secs {
            return Err(SecretsError::PkiConstraintViolation(
                "issued leaf certificate total lifetime exceeds policy TTL ceiling",
            ));
        }

        let metadata = IssuedLeafCertMetadata::new(
            cert.serial_hex_lower,
            request.tenant_id.clone(),
            cert.uri_san,
            cert.ekus,
            trust_bundle_epoch,
            leaf_not_before_secs,
            lifetime,
        )?;

        let canonical_certificate_pem = encode_pem("CERTIFICATE", &cert_der);
        let canonical_issuing_ca_pem = encode_pem("CERTIFICATE", &issuing_ca_der);
        let canonical_ca_chain_pem = chain_ders
            .iter()
            .map(|der| encode_pem("CERTIFICATE", der))
            .collect();

        Ok(IssuedLeafCertificate {
            metadata,
            certificate_der: cert_der,
            certificate_pem: canonical_certificate_pem,
            issuing_ca_der,
            issuing_ca_pem: canonical_issuing_ca_pem,
            ca_chain_pem: canonical_ca_chain_pem,
        })
    }
}

/// Full-certificate DER SHA-256 trust anchor pinned for verifying an issued transport leaf
/// certificate chain.
///
/// Pinning the complete X.509 v3 DER certificate (rather than only `SubjectPublicKeyInfo`) binds
/// the CA's public key, subject DN, validity window, `BasicConstraints` (`pathLenConstraint`),
/// and `ExtendedKeyUsage` constraints against key-reuse substitution.
///
/// # Trust anchor vs. presented chain material
///
/// - [`Self::IssuingCaCertSha256`] pins **only** the issuing CA certificate and rejects any extra
///   unauthenticated ancestor certificates in `ca_chain_pem` (`ca_chain_pem.len() == 1`).
/// - [`Self::RootCaCertSha256`] pins an independently trusted self-signed root CA and validates
///   the complete intermediate chain up to that root. Callers presenting chains in TLS handshakes
///   must still treat only their independently configured trust anchor as a trust root, not every
///   intermediate certificate in [`IssuedLeafCertificate::ca_chain_pem`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PinnedCaTrustAnchor {
    /// Pin the full X.509 v3 DER certificate of the issuing CA (`SHA-256(issuing_ca_der)`),
    /// permitting no unauthenticated ancestor certificates above it (`ca_chain_pem.len() == 1`).
    IssuingCaCertSha256(Sha256Digest),
    /// Pin the full X.509 v3 DER certificate of the self-signed root CA (`SHA-256(root_ca_der)`),
    /// requiring a complete verified chain from leaf through issuing CA to that self-signed root.
    RootCaCertSha256(Sha256Digest),
}

impl PinnedCaTrustAnchor {
    /// Underlying SHA-256 certificate digest.
    #[must_use]
    pub const fn digest(&self) -> &Sha256Digest {
        match self {
            Self::IssuingCaCertSha256(digest) | Self::RootCaCertSha256(digest) => digest,
        }
    }

    /// Returns `true` when the pinned certificate digest is all-zero.
    #[must_use]
    pub fn is_all_zero(&self) -> bool {
        *self.digest() == Sha256Digest::from_bytes([0u8; 32])
    }
}

/// Complete, cryptographically verified short-lived transport leaf certificate bundle returned by
/// [`PkiIssuancePolicy::verify_issued_leaf_certificate`] and
/// [`crate::provider::SecretsProvider::issue_leaf_certificate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuedLeafCertificate {
    metadata: IssuedLeafCertMetadata,
    certificate_der: Vec<u8>,
    certificate_pem: String,
    issuing_ca_der: Vec<u8>,
    issuing_ca_pem: String,
    ca_chain_pem: Vec<String>,
}

impl IssuedLeafCertificate {
    /// Verified non-secret leaf certificate metadata.
    ///
    /// Metadata is read-only by reference so callers cannot swap metadata between issued
    /// certificates while leaving the verified DER/PEM bytes unchanged. Revocation is performed
    /// through shared atomic handles via [`IssuedLeafCertMetadata::revoke`] or
    /// [`IssuedLeafCertMetadata::revocation_handle`].
    ///
    /// ```compile_fail,E0599
    /// use munio_secrets::pki::{IssuedLeafCertMetadata, IssuedLeafCertificate};
    ///
    /// fn replace_metadata(cert: &mut IssuedLeafCertificate, other: IssuedLeafCertMetadata) {
    ///     *cert.metadata_mut() = other;
    /// }
    /// ```
    ///
    /// ```compile_fail,E0616
    /// use munio_secrets::pki::{IssuedLeafCertMetadata, IssuedLeafCertificate};
    ///
    /// fn replace_metadata_field(cert: &mut IssuedLeafCertificate, other: IssuedLeafCertMetadata) {
    ///     cert.metadata = other;
    /// }
    /// ```
    #[must_use]
    pub const fn metadata(&self) -> &IssuedLeafCertMetadata {
        &self.metadata
    }

    /// Verified leaf X.509 v3 certificate in DER format.
    #[must_use]
    pub fn certificate_der(&self) -> &[u8] {
        &self.certificate_der
    }

    /// Verified leaf X.509 v3 certificate in PEM format.
    #[must_use]
    pub fn certificate_pem(&self) -> &str {
        &self.certificate_pem
    }

    /// Verified pinned issuing CA X.509 v3 certificate in DER format.
    #[must_use]
    pub fn issuing_ca_der(&self) -> &[u8] {
        &self.issuing_ca_der
    }

    /// Verified pinned issuing CA X.509 v3 certificate in PEM format.
    #[must_use]
    pub fn issuing_ca_pem(&self) -> &str {
        &self.issuing_ca_pem
    }

    /// Verified CA chain PEM blocks authenticated under the caller's [`PinnedCaTrustAnchor`].
    ///
    /// Under [`PinnedCaTrustAnchor::IssuingCaCertSha256`], this contains exclusively the single
    /// pinned issuing CA certificate. Under [`PinnedCaTrustAnchor::RootCaCertSha256`], this
    /// contains the ordered chain from the issuing CA up to the pinned self-signed root CA.
    /// Consumers must not promote intermediate chain certificates to independent trust anchors.
    #[must_use]
    pub fn ca_chain_pem(&self) -> &[String] {
        &self.ca_chain_pem
    }
}

/// Workload Certificate Signing Request submitted for short-lived transport leaf issuance.
///
/// SPIFFE URI SAN, Extended Key Usages, CA constraints, and proof of local private-key possession
/// are never trusted from caller booleans or metadata fields; they are parsed and cryptographically
/// verified directly from `csr_der_bytes`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PkiCsrRequest {
    /// Non-nil tenant owning the requesting workload.
    pub tenant_id: TenantId,
    /// Requested validity period in seconds (`1..=86_400`).
    pub requested_ttl_secs: u64,
    /// SHA-256 fingerprint of the DER `SubjectPublicKeyInfo` inside `csr_der_bytes`.
    pub public_key_fingerprint: Sha256Digest,
    /// Raw DER-encoded PKCS#10 CSR bytes.
    pub csr_der_bytes: Vec<u8>,
}

/// Shared authoritative revocation handle bound to an [`IssuedLeafCertMetadata`].
///
/// Invoking [`Self::revoke`] atomically marks the originating leaf certificate metadata and every
/// clone derived from it as revoked.
#[derive(Debug, Clone)]
pub struct LeafCertRevocationHandle {
    serial_number: String,
    tenant_id: TenantId,
    revoked: Arc<AtomicBool>,
}

impl LeafCertRevocationHandle {
    /// Certificate serial number bound to this revocation handle.
    #[must_use]
    pub fn serial_number(&self) -> &str {
        &self.serial_number
    }

    /// Tenant bound to this revocation handle.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Atomically revoke the associated leaf certificate across all clones.
    pub fn revoke(&self) {
        self.revoked.store(true, Ordering::SeqCst);
    }

    /// Returns `true` if the associated leaf certificate has been revoked.
    #[must_use]
    pub fn is_revoked(&self) -> bool {
        self.revoked.load(Ordering::SeqCst)
    }
}

/// Non-secret metadata for an issued and verified short-lived transport leaf certificate.
///
/// Revocation state is backed by shared atomic state so revoking an issued leaf certificate or
/// its [`LeafCertRevocationHandle`] immediately invalidates every cloned metadata handle.
#[derive(Debug, Clone)]
pub struct IssuedLeafCertMetadata {
    serial_number: String,
    tenant_id: TenantId,
    spiffe_uri: String,
    ekus: BTreeSet<CertEku>,
    trust_bundle_epoch: u64,
    issued_at_secs: u64,
    ttl_secs: u64,
    revoked: Arc<AtomicBool>,
}

impl PartialEq for IssuedLeafCertMetadata {
    fn eq(&self, other: &Self) -> bool {
        self.serial_number == other.serial_number
            && self.tenant_id == other.tenant_id
            && self.spiffe_uri == other.spiffe_uri
            && self.ekus == other.ekus
            && self.trust_bundle_epoch == other.trust_bundle_epoch
            && self.issued_at_secs == other.issued_at_secs
            && self.ttl_secs == other.ttl_secs
            && self.is_revoked() == other.is_revoked()
    }
}

impl Eq for IssuedLeafCertMetadata {}

impl IssuedLeafCertMetadata {
    /// Construct validated metadata for an issued leaf certificate exclusively from verified
    /// certificate issuance paths within this crate.
    pub(crate) fn new(
        serial_number: impl Into<String>,
        tenant_id: TenantId,
        spiffe_uri: impl Into<String>,
        ekus: BTreeSet<CertEku>,
        trust_bundle_epoch: u64,
        issued_at_secs: u64,
        ttl_secs: u64,
    ) -> Result<Self, SecretsError> {
        let serial_number = serial_number.into();
        let spiffe_uri = spiffe_uri.into();
        if serial_number.is_empty() {
            return Err(SecretsError::PkiConstraintViolation(
                "issued leaf certificate serial_number must not be empty",
            ));
        }
        if tenant_id.is_nil() {
            return Err(SecretsError::PkiConstraintViolation(
                "issued leaf certificate tenant_id must not be nil",
            ));
        }
        let _ = ParsedSpiffeId::parse(&spiffe_uri)?;
        if !ekus.contains(&CertEku::ServerAuth) || !ekus.contains(&CertEku::ClientAuth) {
            return Err(SecretsError::PkiConstraintViolation(
                "issued leaf certificate must carry both serverAuth and clientAuth EKUs",
            ));
        }
        if trust_bundle_epoch == 0 {
            return Err(SecretsError::PkiConstraintViolation(
                "trust_bundle_epoch must be >= 1",
            ));
        }
        if ttl_secs == 0 || ttl_secs > MAX_LEAF_TTL_SECS {
            return Err(SecretsError::PkiConstraintViolation(
                "issued leaf certificate TTL must be within 1..=86400 seconds",
            ));
        }
        let _expires =
            issued_at_secs
                .checked_add(ttl_secs)
                .ok_or(SecretsError::PkiConstraintViolation(
                    "issued leaf certificate expiry overflow",
                ))?;
        Ok(Self {
            serial_number,
            tenant_id,
            spiffe_uri,
            ekus,
            trust_bundle_epoch,
            issued_at_secs,
            ttl_secs,
            revoked: Arc::new(AtomicBool::new(false)),
        })
    }

    /// Certificate serial number (canonical lowercase hex).
    #[must_use]
    pub fn serial_number(&self) -> &str {
        &self.serial_number
    }

    /// Tenant bound to this leaf certificate.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// SPIFFE X.509-SVID URI bound to this leaf certificate.
    #[must_use]
    pub fn spiffe_uri(&self) -> &str {
        &self.spiffe_uri
    }

    /// Issued Extended Key Usages.
    #[must_use]
    pub const fn ekus(&self) -> &BTreeSet<CertEku> {
        &self.ekus
    }

    /// Trust bundle epoch active at issuance.
    #[must_use]
    pub const fn trust_bundle_epoch(&self) -> u64 {
        self.trust_bundle_epoch
    }

    /// Exclusive expiry timestamp (`issued_at + ttl`).
    #[must_use]
    pub const fn expires_at_secs(&self) -> u64 {
        self.issued_at_secs + self.ttl_secs
    }

    /// Renewal threshold at two-thirds of the leaf TTL (`issued_at + (ttl * 2) / 3`).
    #[must_use]
    pub const fn renewal_threshold_secs(&self) -> u64 {
        self.issued_at_secs + ((self.ttl_secs * 2) / 3)
    }

    /// Returns `true` when the certificate has reached or passed two-thirds of its TTL.
    #[must_use]
    pub const fn needs_renewal(&self, now_secs: u64) -> bool {
        now_secs >= self.renewal_threshold_secs()
    }

    /// Returns `true` iff the certificate is unrevoked and `now_secs` lies within `[issued, expires)`.
    #[must_use]
    pub fn is_valid_at(&self, now_secs: u64) -> bool {
        !self.is_revoked() && now_secs >= self.issued_at_secs && now_secs < self.expires_at_secs()
    }

    /// Obtain a shared [`LeafCertRevocationHandle`] bound to this leaf certificate.
    #[must_use]
    pub fn revocation_handle(&self) -> LeafCertRevocationHandle {
        LeafCertRevocationHandle {
            serial_number: self.serial_number.clone(),
            tenant_id: self.tenant_id.clone(),
            revoked: Arc::clone(&self.revoked),
        }
    }

    /// Mark this leaf certificate as revoked across all clones.
    pub fn revoke(&self) {
        self.revoked.store(true, Ordering::SeqCst);
    }

    /// Returns `true` if this leaf certificate has been revoked.
    #[must_use]
    pub fn is_revoked(&self) -> bool {
        self.revoked.load(Ordering::SeqCst)
    }
}

/// Explicit session revalidation inputs verifying trust-bundle epoch, revocation, RLS tenant
/// continuity, and bounded session/leaf lifetimes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionRevalidationState {
    /// Tenant authenticated when the session opened.
    pub session_tenant_id: TenantId,
    /// Active database/service RLS tenant context for the current request.
    pub active_rls_tenant_id: TenantId,
    /// Trust bundle epoch bound when the session opened.
    pub session_trust_bundle_epoch: u64,
    /// Current authoritative trust bundle epoch.
    pub current_trust_bundle_epoch: u64,
    /// Whether the session's leaf certificate has been revoked.
    pub leaf_revoked: bool,
    /// Session start timestamp in epoch seconds.
    pub session_started_at_secs: u64,
    /// Configured maximum session lifetime (`1..=3600` seconds).
    pub session_max_lifetime_secs: u64,
    /// Leaf certificate issuance timestamp in epoch seconds.
    pub leaf_issued_at_secs: u64,
    /// Leaf certificate exclusive expiry timestamp in epoch seconds.
    pub leaf_expires_at_secs: u64,
}

impl SessionRevalidationState {
    /// Revalidate an active transport session fail-closed.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::SessionRevalidationFailed`] on any tenant/RLS mismatch, certificate
    /// revocation, trust-bundle epoch drift, session lifetime ceiling violation, or expiry.
    pub fn revalidate(&self, now_secs: u64) -> Result<(), SecretsError> {
        if self.session_tenant_id.is_nil() || self.session_tenant_id != self.active_rls_tenant_id {
            return Err(SecretsError::SessionRevalidationFailed(
                "session tenant does not match active RLS tenant context",
            ));
        }
        if self.leaf_revoked {
            return Err(SecretsError::SessionRevalidationFailed(
                "session leaf certificate has been revoked",
            ));
        }
        if self.session_trust_bundle_epoch == 0
            || self.session_trust_bundle_epoch != self.current_trust_bundle_epoch
        {
            return Err(SecretsError::SessionRevalidationFailed(
                "session trust bundle epoch no longer matches active bundle",
            ));
        }
        if self.session_max_lifetime_secs == 0
            || self.session_max_lifetime_secs > MAX_SESSION_LIFETIME_SECS
        {
            return Err(SecretsError::SessionRevalidationFailed(
                "session lifetime policy exceeds 3600-second maximum",
            ));
        }
        let session_expires = self
            .session_started_at_secs
            .checked_add(self.session_max_lifetime_secs)
            .ok_or(SecretsError::SessionRevalidationFailed(
                "session expiry timestamp overflow",
            ))?;
        if now_secs < self.session_started_at_secs || now_secs >= session_expires {
            return Err(SecretsError::SessionRevalidationFailed(
                "session has exceeded its bounded lifetime",
            ));
        }
        if now_secs < self.leaf_issued_at_secs || now_secs >= self.leaf_expires_at_secs {
            return Err(SecretsError::SessionRevalidationFailed(
                "session leaf certificate is outside its validity window",
            ));
        }
        Ok(())
    }
}
